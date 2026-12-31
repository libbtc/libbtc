/**********************************************************************
 * Copyright (c) 2016 Jonas Schnelli                                  *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#define _DEFAULT_SOURCE 1 /* for strnlen, which strict C99 hides on Linux */

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <btc/chainparams.h>
#include <btc/memory.h>
#include <btc/protocol.h>
#include <btc/serialize.h>
#include <btc/utils.h>
#include "utest.h"

#include <event2/util.h>

void test_protocol(void)
{
    /* get new string buffer */
    cstring* version_msg_cstr = cstr_new_sz(256);
    cstring* inv_msg_cstr = cstr_new_sz(256);

    struct sockaddr_in test_sa, test_sa_check;
    memset(&test_sa, 0, sizeof(test_sa));
    memset(&test_sa_check, 0, sizeof(test_sa_check));
    test_sa.sin_family = AF_INET;
    struct sockaddr_in6 test_sa6, test_sa6_check;
    test_sa6.sin6_family = AF_INET6;
    test_sa6.sin6_port = htons(1024);
    evutil_inet_pton(AF_INET, "10.0.0.1", &test_sa.sin_addr); // store IP in antelope

    char i6buf[1024];
    memset(&i6buf, 0, 1024);

    evutil_inet_pton(AF_INET6, "::1", &test_sa6.sin6_addr);
    btc_p2p_address ipv6Test;
    btc_p2p_address_init(&ipv6Test);
    btc_addr_to_p2paddr((struct sockaddr*)&test_sa6, &ipv6Test);
    btc_p2paddr_to_addr(&ipv6Test, (struct sockaddr*)&test_sa6_check);
    memset(&i6buf, 0, 1024);
    u_assert_int_eq(test_sa6.sin6_port, test_sa6_check.sin6_port);

    /* copy socket_addr to p2p addr */
    btc_p2p_address fromAddr;
    btc_p2p_address_init(&fromAddr);
    btc_p2p_address toAddr;
    btc_p2p_address_init(&toAddr);
    btc_addr_to_p2paddr((struct sockaddr*)&test_sa, &toAddr);
    btc_p2paddr_to_addr(&toAddr, (struct sockaddr*)&test_sa_check);
    u_assert_int_eq(test_sa.sin_port, test_sa_check.sin_port);
    evutil_inet_ntop(AF_INET, &test_sa_check.sin_addr, i6buf, 1024);
    u_assert_str_eq(i6buf, "10.0.0.1");

    /* create a inv message struct */
    btc_p2p_inv_msg inv_msg, inv_msg_check;
    memset(&inv_msg, 0, sizeof(inv_msg));

    uint256 hash = {0};

    btc_p2p_msg_inv_init(&inv_msg, 1, hash);
    btc_p2p_msg_inv_ser(&inv_msg, inv_msg_cstr);

    struct const_buffer buf_inv = {inv_msg_cstr->str, inv_msg_cstr->len};
    u_assert_int_eq(btc_p2p_msg_inv_deser(&inv_msg_check, &buf_inv), true);
    u_assert_int_eq(inv_msg_check.type, 1);
    u_assert_mem_eq(inv_msg_check.hash, inv_msg.hash, sizeof(inv_msg.hash));
    cstr_free(inv_msg_cstr, true);

    /* create a version message struct */
    btc_p2p_version_msg version_msg;
    memset(&version_msg, 0, sizeof(version_msg));

    /* create a serialized version message */
    btc_p2p_msg_version_init(&version_msg, &fromAddr, &toAddr, "client", false);
    btc_p2p_msg_version_ser(&version_msg, version_msg_cstr);

    /* create p2p message */
    cstring* p2p_msg = btc_p2p_message_new((unsigned const char*)&btc_chainparams_main.netmagic, BTC_MSG_VERSION, version_msg_cstr->str, version_msg_cstr->len);

    struct const_buffer buf = {p2p_msg->str, p2p_msg->len};
    btc_p2p_msg_hdr hdr;
    btc_p2p_deser_msghdr(&hdr, &buf);

    u_assert_mem_eq(hdr.netmagic, &btc_chainparams_main.netmagic, 4);
    u_assert_str_eq(hdr.command, BTC_MSG_VERSION);
    u_assert_int_eq(hdr.data_len, version_msg_cstr->len);
    u_assert_int_eq(buf.len, hdr.data_len);
    u_assert_int_eq(buf.len, hdr.data_len);
    u_assert_mem_eq(buf.p, version_msg_cstr->str, hdr.data_len);

    btc_p2p_version_msg v_msg_check;
    u_assert_int_eq(btc_p2p_msg_version_deser(&v_msg_check, &buf), true);

    u_assert_int_eq(v_msg_check.version, BTC_PROTOCOL_VERSION);
    u_assert_str_eq(v_msg_check.useragent, "client");
    u_assert_int_eq(v_msg_check.start_height, 0);

    cstr_free(p2p_msg, true);
    cstr_free(version_msg_cstr, true);

    /* getheaders */
    uint256 genesis_hash = {0x00, 0x00, 0x00, 0x00, 0x00, 0x19, 0xd6, 0x68, 0x9c, 0x08, 0x5a, 0xe1, 0x65, 0x83, 0x1e, 0x93, 0x4f, 0xf7, 0x63, 0xae, 0x46, 0xa2, 0xa6, 0xc1, 0x72, 0xb3, 0xf1, 0xb6, 0x0a, 0x8c, 0xe2, 0x6f};
    vector* blocklocators = vector_new(1, NULL);
    vector_add(blocklocators, genesis_hash);
    cstring* getheader_msg = cstr_new_sz(256);
    btc_p2p_msg_getheaders(blocklocators, NULL, getheader_msg);
    p2p_msg = btc_p2p_message_new((unsigned const char*)&btc_chainparams_main.netmagic, BTC_MSG_GETHEADERS, getheader_msg->str, getheader_msg->len);

    buf.p = p2p_msg->str;
    buf.len = p2p_msg->len;
    btc_p2p_deser_msghdr(&hdr, &buf);
    u_assert_str_eq(hdr.command, BTC_MSG_GETHEADERS);
    u_assert_int_eq(hdr.data_len, getheader_msg->len);

    uint256 hashstop_check;
    vector* blocklocators_check = vector_new(1, free);
    btc_p2p_deser_msg_getheaders(blocklocators_check, hashstop_check, &buf);
    static const uint256 no_stop_hash = {0};
    u_assert_mem_eq(no_stop_hash, hashstop_check, sizeof(hashstop_check));
    uint8_t* hash_loc_0 = vector_idx(blocklocators_check, 0);
    u_assert_mem_eq(genesis_hash, hash_loc_0, sizeof(genesis_hash));

    /* cleanup */
    cstr_free(getheader_msg, true);
    vector_free(blocklocators, true);
    vector_free(blocklocators_check, true);
    cstr_free(p2p_msg, true);
}

/* the port is in network byte order, unlike all other numbers */
void test_protocol_address(void)
{
    static const uint8_t expected[30] = {
        0x04, 0x03, 0x02, 0x01, /* time */
        0x09, 0, 0, 0, 0, 0, 0, 0, /* services */
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1, /* 10.0.0.1 */
        0x20, 0x8d}; /* 8333 */
    btc_p2p_address addr, addr_check;
    btc_p2p_address_init(&addr);
    addr.time = 0x01020304;
    addr.services = 9;
    memcpy(addr.ip, expected + 12, sizeof(addr.ip));
    addr.port = 8333;

    cstring* s = cstr_new_sz(sizeof(expected));
    btc_p2p_ser_addr(BTC_PROTOCOL_VERSION, &addr, s);
    u_assert_int_eq(s->len, sizeof(expected));
    u_assert_mem_eq(s->str, expected, sizeof(expected));

    /* and back, also to the type of the system */
    struct const_buffer buf = {s->str, s->len};
    u_assert_int_eq(btc_p2p_deser_addr(BTC_PROTOCOL_VERSION, &addr_check, &buf), true);
    u_assert_int_eq(addr_check.port, 8333);
    struct sockaddr_storage storage;
    memset(&storage, 0, sizeof(storage));
    btc_p2paddr_to_addr(&addr_check, (struct sockaddr*)&storage);
    u_assert_int_eq(ntohs(((struct sockaddr_in*)&storage)->sin_port), 8333);

    /* too short */
    for (size_t len = 0; len < sizeof(expected); len++) {
        buf.p = expected;
        buf.len = len;
        u_assert_int_eq(btc_p2p_deser_addr(BTC_PROTOCOL_VERSION, &addr_check, &buf), false);
    }
    cstr_free(s, true);
}

/* whether the header of a message with this command field is valid */
static bool command_is_valid(const char command[12])
{
    btc_p2p_msg_hdr hdr;
    cstring* msg = btc_p2p_message_new(btc_chainparams_main.netmagic, "ping", NULL, 0);
    memcpy(msg->str + 4, command, 12);
    struct const_buffer buf = {msg->str, msg->len};
    memset(&hdr, 0xff, sizeof(hdr));
    btc_p2p_deser_msghdr(&hdr, &buf);
    /* a string in any case, even if the message has no zero */
    const bool terminated = hdr.command[BTC_P2P_COMMAND_SIZE] == 0 && memcmp(hdr.command, command, 12) == 0;
    const bool valid = btc_p2p_msghdr_is_valid(&hdr, btc_chainparams_main.netmagic);
    cstr_free(msg, true);
    return terminated && valid;
}

void test_protocol_msghdr(void)
{
    u_assert_int_eq(command_is_valid("ping\0\0\0\0\0\0\0"), true);
    u_assert_int_eq(command_is_valid("getcfcheckpt"), true); /* uses all 12 characters */
    u_assert_int_eq(command_is_valid("\0\0\0\0\0\0\0\0\0\0\0"), true); /* Bitcoin Core accepts it too */
    u_assert_int_eq(command_is_valid("ping\0\0\0\0\0\0\0x"), false); /* something after the end */
    u_assert_int_eq(command_is_valid("pi\x1bng\0\0\0\0\0\0"), false);
    u_assert_int_eq(command_is_valid("pi\x7fng\0\0\0\0\0\0"), false);
    u_assert_int_eq(command_is_valid("pi\x80ng\0\0\0\0\0\0"), false);

    btc_p2p_msg_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.netmagic, btc_chainparams_main.netmagic, sizeof(hdr.netmagic));
    hdr.data_len = BTC_MAX_P2P_MSG_SIZE;
    u_assert_int_eq(btc_p2p_msghdr_is_valid(&hdr, btc_chainparams_main.netmagic), true);
    u_assert_int_eq(btc_p2p_msghdr_is_valid(&hdr, btc_chainparams_test.netmagic), false);
    hdr.data_len++;
    u_assert_int_eq(btc_p2p_msghdr_is_valid(&hdr, btc_chainparams_main.netmagic), false);

    /* the checksum covers the payload, and only that */
    cstring* msg = btc_p2p_message_new(btc_chainparams_main.netmagic, "ping", "12345678", 8);
    struct const_buffer buf = {msg->str, msg->len};
    btc_p2p_deser_msghdr(&hdr, &buf);
    u_assert_int_eq(btc_p2p_msg_checksum_ok(&hdr, buf.p), true);
    u_assert_int_eq(btc_p2p_msg_checksum_ok(&hdr, "12345679"), false);
    hdr.data_len = 7;
    u_assert_int_eq(btc_p2p_msg_checksum_ok(&hdr, buf.p), false);
    cstr_free(msg, true);
}

/* BIP37: the last byte of a version message is optional */
void test_protocol_version_relay(void)
{
    btc_p2p_version_msg msg, check;
    btc_p2p_msg_version_init(&msg, NULL, NULL, "client", false);
    cstring* s = cstr_new_sz(256);
    btc_p2p_msg_version_ser(&msg, s);

    struct const_buffer buf = {s->str, s->len};
    u_assert_int_eq(btc_p2p_msg_version_deser(&check, &buf), true);
    u_assert_int_eq(check.relay, false);
    u_assert_int_eq(buf.len, 0);

    buf.p = s->str;
    buf.len = s->len - 1;
    u_assert_int_eq(btc_p2p_msg_version_deser(&check, &buf), true);
    u_assert_int_eq(check.relay, true);
    u_assert_int_eq(buf.len, 0);

    /* everything in front of it isn't */
    for (size_t len = 0; len < s->len - 1; len++) {
        buf.p = s->str;
        buf.len = len;
        u_assert_int_eq(btc_p2p_msg_version_deser(&check, &buf), false);
    }
    cstr_free(s, true);
}

/* the largest values that are accepted, and the first ones that aren't */
void test_protocol_limits(void)
{
    u_assert_int_eq(command_is_valid("a ~\0\0\0\0\0\0\0\0"), true); /* 0x20 and 0x7e */
    u_assert_int_eq(command_is_valid("a\x1f\0\0\0\0\0\0\0\0\0"), false);

    /* a name of 127 characters fits, a longer one isn't sent */
    char name[129];
    memset(name, 'a', sizeof(name));
    name[127] = 0;
    btc_p2p_version_msg msg, check;
    memset(&msg, 0xff, sizeof(msg));
    btc_p2p_msg_version_init(&msg, NULL, NULL, name, false);
    u_assert_str_eq(msg.useragent, name);
    name[127] = 'a';
    name[128] = 0;
    btc_p2p_msg_version_init(&msg, NULL, NULL, name, false);
    u_assert_str_eq(msg.useragent, "");

    /* a peer can send up to 1024 bytes, and the first 127 are kept */
    cstring* s = cstr_new_sz(256);
    btc_p2p_msg_version_ser(&msg, s);
    const size_t name_position = s->len - 6; /* then the length 0, the height and the relay byte */
    for (uint16_t len = 1024; len <= 1025; len++) {
        cstring* longer = cstr_new_buf(s->str, name_position);
        ser_varlen(longer, len);
        for (uint16_t i = 0; i < len; i++)
            cstr_append_c(longer, i == 126 ? 'y' : 'x');
        cstr_append_buf(longer, s->str + name_position + 1, 5);
        struct const_buffer buf = {longer->str, longer->len};
        memset(&check, 0xff, sizeof(check));
        u_assert_int_eq(btc_p2p_msg_version_deser(&check, &buf), len == 1024);
        if (len == 1024) {
            u_assert_int_eq((int)strlen(check.useragent), 127);
            u_assert_int_eq(check.useragent[126], 'y');
            u_assert_int_eq(buf.len, 0);
        }
        cstr_free(longer, true);
    }
    cstr_free(s, true);

    /* a locator with as many hashes as the data has, but then the last hash is missing */
    const uint32_t max_count = 101; /* like in Bitcoin Core */
    for (uint32_t count = max_count - 1; count <= max_count + 1; count++) {
        cstring* getheaders = cstr_new_sz(4096);
        ser_s32(getheaders, BTC_PROTOCOL_VERSION);
        ser_varlen(getheaders, count);
        for (uint32_t i = 0; i < (count + 1) * BTC_HASH_LENGTH; i++)
            cstr_append_c(getheaders, (char)i);
        for (int missing = 0; missing <= 1; missing++) {
            uint256 stop;
            vector* locator = vector_new(1, btc_free);
            struct const_buffer buf = {getheaders->str, getheaders->len - (size_t)missing};
            u_assert_int_eq(btc_p2p_deser_msg_getheaders(locator, stop, &buf), count <= max_count && !missing);
            if (count > max_count)
                u_assert_int_eq((int)locator->len, 0);
            vector_free(locator, true);
        }
        cstr_free(getheaders, true);
    }
}

static cstring* cstr_from_hex(const char* hex)
{
    int outlen = 0;
    uint8_t* bin = btc_malloc(strlen(hex) / 2 + 1);
    utils_hex_to_bin(hex, bin, strlen(hex), &outlen);
    cstring* s = cstr_new_buf(bin, outlen);
    btc_free(bin);
    return s;
}

/* regression tests for the findings about protocol.c in SECURITY_REVIEW.md */
void test_sec_protocol(void)
{
    /* user agent: always terminated, nothing but the user agent gets serialized */
    char ua[201];
    memset(ua, 'a', sizeof(ua));
    ua[200] = 0;
    btc_p2p_version_msg msg, msg2;
    memset(&msg, 0xff, sizeof(msg));
    ua[127] = 0;
    btc_p2p_msg_version_init(&msg, NULL, NULL, ua, false);
    u_assert_int_eq(strnlen(msg.useragent, sizeof(msg.useragent)), 127);
    ua[127] = 'a';
    memset(&msg, 0xff, sizeof(msg));
    btc_p2p_msg_version_init(&msg, NULL, NULL, ua, false);
    u_assert_int_eq(strnlen(msg.useragent, sizeof(msg.useragent)), 0);

    cstring* s = cstr_new_sz(512);
    btc_p2p_msg_version_ser(&msg, s);
    /* replace the (empty) user agent at offset 80 with 200 chars */
    cstring* s2 = cstr_new_buf(s->str, 80);
    ser_str(s2, ua, 200);
    cstr_append_buf(s2, s->str + 81, s->len - 81);
    struct const_buffer buf = {s2->str, s2->len};
    u_assert_int_eq(btc_p2p_msg_version_deser(&msg2, &buf), true);
    u_assert_int_eq(strnlen(msg2.useragent, sizeof(msg2.useragent)), 127);
    u_assert_int_eq(buf.len, 0);
    cstr_free(s, true);
    cstr_free(s2, true);

    u_assert_is_null(btc_p2p_message_new(btc_chainparams_main.netmagic, "a command with 28 characters", NULL, 0));
    s = btc_p2p_message_new(btc_chainparams_main.netmagic, "twelve_chars", NULL, 0);
    u_assert_int_eq(s->len, 24);
    btc_p2p_msg_hdr hdr;
    memset(&hdr, 0xff, sizeof(hdr));
    buf.p = s->str;
    buf.len = 23;
    btc_p2p_deser_msghdr(&hdr, &buf);
    u_assert_int_eq(hdr.data_len, 0);
    cstr_free(s, true);

    /* getheaders with a lot of announced, but missing locators */
    static const char* getheaders[] = {"7e110100feffffffff", "7e110100fe00000002", "7e11010065", "7e11010001"};
    for (size_t i = 0; i < sizeof(getheaders) / sizeof(getheaders[0]); i++) {
        s = cstr_from_hex(getheaders[i]);
        buf.p = s->str;
        buf.len = s->len;
        vector* locators = vector_new(1, btc_free);
        uint256 stop;
        u_assert_int_eq(btc_p2p_deser_msg_getheaders(locators, stop, &buf), false);
        u_assert_int_eq(locators->len, 0);
        vector_free(locators, true);
        cstr_free(s, true);
    }

    struct sockaddr_storage sa;
    btc_p2p_address addr;
    btc_p2p_address_init(&addr);
    memset(&sa, 0, sizeof(sa));
    btc_p2paddr_to_addr(&addr, (struct sockaddr*)&sa);
    u_assert_int_eq(sa.ss_family, AF_INET6);
    addr.ip[10] = addr.ip[11] = 0xff;
    btc_p2paddr_to_addr(&addr, (struct sockaddr*)&sa);
    u_assert_int_eq(sa.ss_family, AF_INET);
}
