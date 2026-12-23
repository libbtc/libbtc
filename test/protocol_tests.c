/**********************************************************************
 * Copyright (c) 2016 Jonas Schnelli                                  *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <btc/chainparams.h>
#include <btc/protocol.h>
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
