/**********************************************************************
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include "p2p_test_peer.h"
#include "test_chain.h"

#include <btc/block.h>
#include <btc/memory.h>
#include <btc/protocol.h>
#include <btc/serialize.h>
#include <btc/utils.h>
#include <btc/vector.h>

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <event2/listener.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* genesis_block_hex =
    "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c"
    "01"
    "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000";

void test_peer_send(test_peer* peer, const char* command, const void* payload, size_t len)
{
    cstring* msg = btc_p2p_message_new(peer->chain->netmagic, command, payload, (uint32_t)len);
    bufferevent_write(peer->bev, msg->str, msg->len);
    cstr_free(msg, true);
}

static void peer_send(test_peer* peer, const char* command, const cstring* payload)
{
    test_peer_send(peer, command, payload ? payload->str : NULL, payload ? payload->len : 0);
}

static void peer_send_version(test_peer* peer)
{
    btc_p2p_version_msg version;
    btc_p2p_msg_version_init(&version, NULL, NULL, "test peer", true);
    version.services = BTC_NODE_NETWORK;
    version.start_height = 1000000; /* higher than the latest checkpoint */

    cstring* payload = cstr_new_sz(256);
    btc_p2p_msg_version_ser(&version, payload);
    peer_send(peer, BTC_MSG_VERSION, payload);
    cstr_free(payload, true);
}

static const char ping_nonce[8] = {1, 2, 3, 4, 5, 6, 7, 8};

static void peer_send_ping(test_peer* peer)
{
    cstring* payload = cstr_new_buf(ping_nonce, sizeof(ping_nonce));
    peer_send(peer, BTC_MSG_PING, payload);
    cstr_free(payload, true);
}

static void peer_send_headers(test_peer* peer, struct const_buffer* getheaders)
{
    uint256 stop_hash;
    btc_block_header header;
    memset(&header, 0, sizeof(header));
    header.bits = TEST_EASY_BITS;

    vector* locators = vector_new(1, free);
    if (btc_p2p_deser_msg_getheaders(locators, stop_hash, getheaders) && locators->len > 0) {
        memcpy(header.prev_block, vector_idx(locators, 0), BTC_HASH_LENGTH);
        header.version = 1;
        header.timestamp = 1500000000; /* far enough in the past to not start the block download */

        cstring* payload = cstr_new_sz(2048);
        ser_varlen(payload, TEST_PEER_HEADERS);
        for (unsigned int i = 0; i < TEST_PEER_HEADERS; i++) {
            uint256 hash;
            test_mine_header(&header, hash);
            btc_block_header_serialize(payload, &header);
            ser_varlen(payload, 0); /* amount of transactions */
            memcpy(header.prev_block, hash, BTC_HASH_LENGTH);
            header.timestamp += 600;
        }
        peer_send(peer, BTC_MSG_HEADERS, payload);
        cstr_free(payload, true);
    }
    vector_free(locators, true);
}

static void peer_send_inv(test_peer* peer)
{
    uint256 hash;
    btc_p2p_inv_msg inv;
    memcpy(hash, peer->chain->genesisblockhash, BTC_HASH_LENGTH);
    btc_p2p_msg_inv_init(&inv, BTC_INV_TYPE_BLOCK, hash);

    cstring* payload = cstr_new_sz(64);
    ser_varlen(payload, 1);
    btc_p2p_msg_inv_ser(&inv, payload);
    peer_send(peer, BTC_MSG_INV, payload);
    cstr_free(payload, true);
}

static void peer_read_cb(struct bufferevent* bev, void* ctx)
{
    test_peer* peer = (test_peer*)ctx;
    struct evbuffer* input = bufferevent_get_input(bev);

    while (evbuffer_get_length(input) >= BTC_P2P_HDRSZ) {
        uint8_t hdr_data[24];
        btc_p2p_msg_hdr hdr;
        evbuffer_copyout(input, hdr_data, sizeof(hdr_data));
        struct const_buffer hdr_buf = {hdr_data, sizeof(hdr_data)};
        btc_p2p_deser_msghdr(&hdr, &hdr_buf);

        const size_t msg_len = (size_t)BTC_P2P_HDRSZ + hdr.data_len;
        if (evbuffer_get_length(input) < msg_len)
            return; /* wait for the rest of the message */

        struct const_buffer payload = {evbuffer_pullup(input, msg_len) + BTC_P2P_HDRSZ, hdr.data_len};
        if (peer->on_message && peer->on_message(peer, hdr.command, &payload)) {
            /* the test has done everything */
        } else if (strcmp(hdr.command, BTC_MSG_VERSION) == 0) {
            peer_send_version(peer);
            peer_send(peer, BTC_MSG_VERACK, NULL);
            peer_send_ping(peer);
        } else if (strcmp(hdr.command, BTC_MSG_PONG) == 0) {
            if (payload.len == sizeof(ping_nonce) && memcmp(payload.p, ping_nonce, sizeof(ping_nonce)) == 0)
                peer->pongs++;
        } else if (strcmp(hdr.command, BTC_MSG_GETHEADERS) == 0) {
            peer_send_headers(peer, &payload);
        } else if (strcmp(hdr.command, BTC_MSG_GETBLOCKS) == 0) {
            peer_send_inv(peer);
        } else if (strcmp(hdr.command, BTC_MSG_GETDATA) == 0) {
            peer_send(peer, BTC_MSG_BLOCK, peer->genesis_block);
        }
        evbuffer_drain(input, msg_len);
    }
}

static void peer_accept_cb(struct evconnlistener* listener, evutil_socket_t fd, struct sockaddr* addr, int socklen, void* ctx)
{
    (void)(addr);
    (void)(socklen);
    test_peer* peer = (test_peer*)ctx;
    peer->connections++;
    if (peer->bev) {
        evutil_closesocket(fd);
        return;
    }
    peer->bev = bufferevent_socket_new(evconnlistener_get_base(listener), fd, BEV_OPT_CLOSE_ON_FREE);
    bufferevent_setcb(peer->bev, peer_read_cb, NULL, NULL, peer);
    bufferevent_enable(peer->bev, EV_READ | EV_WRITE);
}

static test_peer* peer_new(struct event_base* base, const btc_chainparams* chain, const struct sockaddr* addr, socklen_t addrlen)
{
    test_peer* peer = btc_calloc(1, sizeof(*peer));
    peer->chain = chain;

    peer->genesis_block = cstr_new_sz(strlen(genesis_block_hex) / 2 + 1);
    int len = 0;
    utils_hex_to_bin(genesis_block_hex, (unsigned char*)peer->genesis_block->str, strlen(genesis_block_hex), &len);
    peer->genesis_block->len = len;

    /* the port is 0, so the system chooses a free one */
    struct sockaddr_storage bound;
    socklen_t boundlen = sizeof(bound);
    peer->listener = evconnlistener_new_bind(base, peer_accept_cb, peer, LEV_OPT_CLOSE_ON_FREE, -1, addr, (int)addrlen);
    if (!peer->listener || getsockname(evconnlistener_get_fd(peer->listener), (struct sockaddr*)&bound, &boundlen) != 0) {
        test_peer_free(peer);
        return NULL;
    }
    if (addr->sa_family == AF_INET6)
        snprintf(peer->ipport, sizeof(peer->ipport), "[::1]:%d", ntohs(((struct sockaddr_in6*)&bound)->sin6_port));
    else
        snprintf(peer->ipport, sizeof(peer->ipport), "127.0.0.1:%d", ntohs(((struct sockaddr_in*)&bound)->sin_port));
    return peer;
}

test_peer* test_peer_new(struct event_base* base, const btc_chainparams* chain)
{
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return peer_new(base, chain, (struct sockaddr*)&addr, sizeof(addr));
}

test_peer* test_peer_new_ipv6(struct event_base* base, const btc_chainparams* chain)
{
    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_addr.s6_addr[15] = 1; /* ::1 */
    return peer_new(base, chain, (struct sockaddr*)&addr, sizeof(addr));
}

void test_peer_free(test_peer* peer)
{
    if (!peer)
        return;
    if (peer->bev)
        bufferevent_free(peer->bev);
    if (peer->listener)
        evconnlistener_free(peer->listener);
    cstr_free(peer->genesis_block, true);
    btc_free(peer);
}
