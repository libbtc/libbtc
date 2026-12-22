/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Fuzz target for the parsers of P2P messages. The input is one message with
   its header, exactly as it is sent over the network, so recorded traffic can
   be used as a seed. The checksum in the header is ignored here, otherwise the
   fuzzer couldn't change anything.

   This covers the functions in protocol.c, block.c and tx.c. The message
   handlers in net.c and netspv.c are not covered, see doc/fuzzing.md. */

#include <btc/block.h>
#include <btc/memory.h>
#include <btc/protocol.h>
#include <btc/serialize.h>
#include <btc/tx.h>

#include <string.h>

#include "fuzz.h"

#define PROTOCOL_VERSION 70014

/* what has been read since start has to be the same as what has been written */
static void check_same(cstring* written, const void* start, const struct const_buffer* now)
{
    const size_t len = (size_t)((const uint8_t*)now->p - (const uint8_t*)start);
    FUZZ_CHECK(written->len == len && memcmp(written->str, start, len) == 0);
    cstr_resize(written, 0);
}

static void read_version(struct const_buffer* buf, cstring* s)
{
    btc_p2p_version_msg msg, again;
    if (!btc_p2p_msg_version_deser(&msg, buf))
        return;
    FUZZ_CHECK(msg.useragent[sizeof(msg.useragent) - 1] == 0);
    /* Long user agents are cut off, so the bytes can be different. But the
       written message must be readable, and writing it again changes nothing. */
    btc_p2p_msg_version_ser(&msg, s);
    struct const_buffer written = {s->str, s->len};
    FUZZ_CHECK(btc_p2p_msg_version_deser(&again, &written));
    FUZZ_CHECK(written.len == (msg.version > 70001 ? 0 : 1)); /* the relay flag doesn't exist before */
    FUZZ_CHECK(strcmp(msg.useragent, again.useragent) == 0 && msg.start_height == again.start_height && msg.relay == again.relay);
    cstring* s2 = cstr_new_sz(s->len);
    btc_p2p_msg_version_ser(&again, s2);
    FUZZ_CHECK(cstr_equal(s, s2));
    cstr_free(s2, true);
}

static void read_inv(struct const_buffer* buf, cstring* s)
{
    uint32_t count;
    btc_p2p_inv_msg inv;
    if (!deser_varlen(&count, buf))
        return;
    for (uint32_t i = 0; i < count; i++) {
        const void* start = buf->p;
        if (!btc_p2p_msg_inv_deser(&inv, buf))
            return;
        btc_p2p_msg_inv_ser(&inv, s);
        check_same(s, start, buf);
    }
}

static void read_addr(struct const_buffer* buf, cstring* s)
{
    uint32_t count;
    if (!deser_varlen(&count, buf))
        return;
    for (uint32_t i = 0; i < count; i++) {
        const void* start = buf->p;
        btc_p2p_address addr, again;
        struct sockaddr_storage sock;
        btc_p2p_address_init(&addr);
        if (!btc_p2p_deser_addr(PROTOCOL_VERSION, &addr, buf))
            return;
        btc_p2p_ser_addr(PROTOCOL_VERSION, &addr, s);
        check_same(s, start, buf);

        /* to the type of the operating system and back */
        memset(&sock, 0, sizeof(sock));
        btc_p2p_address_init(&again);
        btc_p2paddr_to_addr(&addr, (struct sockaddr*)&sock);
        btc_addr_to_p2paddr((struct sockaddr*)&sock, &again);
        FUZZ_CHECK(memcmp(addr.ip, again.ip, sizeof(addr.ip)) == 0 && addr.port == again.port);
    }
}

static void read_getheaders(struct const_buffer* buf, cstring* s)
{
    const uint8_t* start = buf->p;
    vector* locators = vector_new(8, btc_free);
    uint256 stop;
    if (btc_p2p_deser_msg_getheaders(locators, stop, buf)) {
        const size_t len = (size_t)((const uint8_t*)buf->p - start);
        btc_p2p_msg_getheaders(locators, stop, s);
        /* the first 4 bytes are our own version */
        FUZZ_CHECK(s->len == len && memcmp(s->str + 4, start + 4, len - 4) == 0);
    }
    vector_free(locators, true);
}

static btc_bool read_header(struct const_buffer* buf, cstring* s)
{
    const void* start = buf->p;
    btc_block_header* header = btc_block_header_new();
    const btc_bool ok = btc_block_header_deserialize(header, buf);
    if (ok) {
        uint256 hash, expected;
        FUZZ_CHECK(btc_block_header_hash(header, hash));
        btc_hash(start, 80, expected);
        FUZZ_CHECK(memcmp(hash, expected, sizeof(hash)) == 0);
        btc_block_header_serialize(s, header);
        check_same(s, start, buf);
    }
    btc_block_header_free(header);
    return ok;
}

static void read_headers(struct const_buffer* buf, cstring* s)
{
    uint32_t count, tx_count;
    if (!deser_varlen(&count, buf))
        return;
    for (uint32_t i = 0; i < count; i++)
        if (!read_header(buf, s) || !deser_varlen(&tx_count, buf))
            return;
}

static btc_bool read_tx(struct const_buffer* buf, cstring* s)
{
    const void* start = buf->p;
    btc_tx* tx = btc_tx_new();
    size_t consumed = 0;
    const btc_bool ok = btc_tx_deserialize(buf->p, buf->len, tx, &consumed, true);
    if (ok) {
        FUZZ_CHECK(deser_skip(buf, consumed));
        btc_tx_serialize(s, tx, true);
        check_same(s, start, buf);
    }
    btc_tx_free(tx);
    return ok;
}

static void read_block(struct const_buffer* buf, cstring* s)
{
    uint32_t count;
    if (!read_header(buf, s) || !deser_varlen(&count, buf))
        return;
    for (uint32_t i = 0; i < count; i++)
        if (!read_tx(buf, s))
            return;
}

/* our own messages can be read again */
static void check_message(const btc_p2p_msg_hdr* hdr, const char* command, const struct const_buffer* payload)
{
    btc_p2p_msg_hdr again;
    cstring* msg = btc_p2p_message_new(hdr->netmagic, command, payload->p, (uint32_t)payload->len);
    FUZZ_CHECK(msg != NULL && msg->len == BTC_P2P_HDRSZ + payload->len);
    struct const_buffer buf = {msg->str, msg->len};
    btc_p2p_deser_msghdr(&again, &buf);
    FUZZ_CHECK(memcmp(again.netmagic, hdr->netmagic, sizeof(again.netmagic)) == 0);
    FUZZ_CHECK(strncmp(again.command, command, sizeof(again.command)) == 0);
    FUZZ_CHECK(again.data_len == payload->len && buf.len == payload->len);
    FUZZ_CHECK(buf.len == 0 || memcmp(buf.p, payload->p, buf.len) == 0);
    cstr_free(msg, true);
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    struct const_buffer buf = {data, size};
    btc_p2p_msg_hdr hdr;
    char command[sizeof(hdr.command) + 1] = {0}; /* without a NUL if it uses all 12 characters */

    btc_p2p_deser_msghdr(&hdr, &buf);
    if (size < BTC_P2P_HDRSZ) {
        FUZZ_CHECK(buf.len == size && hdr.data_len == 0);
        return 0;
    }
    memcpy(command, hdr.command, sizeof(hdr.command));
    check_message(&hdr, command, &buf);

    cstring* s = cstr_new_sz(256);
    if (strcmp(command, BTC_MSG_VERSION) == 0)
        read_version(&buf, s);
    else if (strcmp(command, BTC_MSG_INV) == 0 || strcmp(command, BTC_MSG_GETDATA) == 0)
        read_inv(&buf, s);
    else if (strcmp(command, "addr") == 0)
        read_addr(&buf, s);
    else if (strcmp(command, BTC_MSG_GETHEADERS) == 0 || strcmp(command, BTC_MSG_GETBLOCKS) == 0)
        read_getheaders(&buf, s);
    else if (strcmp(command, BTC_MSG_HEADERS) == 0)
        read_headers(&buf, s);
    else if (strcmp(command, BTC_MSG_BLOCK) == 0)
        read_block(&buf, s);
    else if (strcmp(command, BTC_MSG_TX) == 0)
        read_tx(&buf, s);
    cstr_free(s, true);
    return 0;
}
