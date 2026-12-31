/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The download of many blocks, with nodes that don't need a socket */

#include <btc/blockscan.h>

#include <string.h>
#include <time.h>

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>

#include <btc/memory.h>
#include <btc/protocol.h>
#include <btc/serialize.h>
#include <btc/tx.h>
#include <btc/utils.h>

#include "alloc_count.h"
#include "test_chain.h"
#include "utest.h"

#define BLOCKS 50
#define WINDOW 16
#define PER_NODE 4
#define MAX_NODES 8

typedef struct {
    btc_block_scanner* scanner;
    btc_node_group* group;
    test_block* chain[BLOCKS];
    btc_chain_entry entries[BLOCKS];
    btc_node* node[MAX_NODES];
    struct bufferevent* other_end[MAX_NODES];
    int node_count;

    /* the requests that a node hasn't answered yet, position in the chain and nonce of the ping */
    int requests[MAX_NODES][BLOCKS];
    uint8_t nonces[MAX_NODES][BLOCKS][8];
    int request_count[MAX_NODES];

    size_t done;    /* how often the callback was called */
    size_t stop_at; /* it returns false for this block */
    int wrong;      /* anything unexpected */
} world;

static bool on_block(void* ctx, size_t position, const btc_block* block)
{
    world* w = ctx;
    const btc_tx* coinbase = vector_idx(block->txs, 0);
    const btc_tx_out* out = vector_idx(coinbase->vout, 0);
    w->wrong += position != w->done || memcmp(block->hash, w->chain[position]->hash, sizeof(uint256)) != 0;
    w->wrong += out->value != (int64_t)(position + 1) * 1000;
    w->done++;
    return position != w->stop_at;
}

static void world_start(world* w, size_t count)
{
    btc_block_header genesis;
    memset(w, 0, sizeof(*w));
    w->stop_at = BLOCKS;
    test_genesis_header(&btc_chainparams_regtest, &genesis);
    for (uint32_t i = 0; i < BLOCKS; i++) {
        w->chain[i] = test_block_new(i > 0 ? &w->chain[i - 1]->header : &genesis, 1400000000 + i * 600, i + 1, i % 3 + 1);
        memcpy(w->entries[i].hash, w->chain[i]->hash, sizeof(uint256));
    }
    w->scanner = btc_block_scanner_new(&btc_chainparams_regtest, false);
    w->group = btc_block_scanner_get_nodegroup(w->scanner);
    btc_block_scanner_set_blocks(w->scanner, w->entries, count, on_block, w);
}

static void world_stop(world* w)
{
    for (int i = 0; i < w->node_count; i++)
        bufferevent_free(w->other_end[i]);
    btc_block_scanner_free(w->scanner);
    for (int i = 0; i < BLOCKS; i++)
        test_block_free(w->chain[i]);
}

static void receive(world* w, int node, const char* command, const void* data, size_t len)
{
    cstring* msg = btc_p2p_message_new(btc_chainparams_regtest.netmagic, command, data, (uint32_t)len);
    btc_node_receive(w->node[node], msg->str, msg->len);
    cstr_free(msg, true);
}

/* read what the scanner has sent to all nodes. Every request is followed by a ping */
static void read_requests(world* w)
{
    event_base_loop(w->group->event_base, EVLOOP_NONBLOCK);
    for (int i = 0; i < w->node_count; i++) {
        struct evbuffer* input = bufferevent_get_input(w->other_end[i]);
        uint8_t raw[BTC_P2P_HDRSZ], payload[2000];
        while (evbuffer_remove(input, raw, sizeof(raw)) == (int)sizeof(raw)) {
            struct const_buffer buf = {raw, sizeof(raw)};
            btc_p2p_msg_hdr hdr;
            btc_p2p_deser_msghdr(&hdr, &buf);
            if (hdr.data_len > sizeof(payload)) {
                w->wrong++;
                return;
            }
            evbuffer_remove(input, payload, hdr.data_len);
            int* count = &w->request_count[i];
            if (strcmp(hdr.command, BTC_MSG_GETDATA) == 0) {
                static const uint8_t start[5] = {1, 2, 0, 0, 0x40}; /* one block with its witnesses */
                int position = 0;
                while (position < BLOCKS && memcmp(w->entries[position].hash, payload + 5, sizeof(uint256)) != 0)
                    position++;
                w->wrong += hdr.data_len != 37 || memcmp(payload, start, sizeof(start)) != 0 || position == BLOCKS;
                w->requests[i][*count] = position;
            } else if (strcmp(hdr.command, BTC_MSG_PING) == 0) {
                memcpy(w->nonces[i][*count], payload, 8);
                (*count)++;
            } else if (strcmp(hdr.command, BTC_MSG_VERACK) != 0) {
                w->wrong++;
            }
        }
    }
}

static int add_node(world* w)
{
    struct bufferevent* pair[2];
    const int id = w->node_count++;
    bufferevent_pair_new(w->group->event_base, BEV_OPT_CLOSE_ON_FREE, pair);
    btc_node* node = btc_node_new();
    btc_node_group_add_node(w->group, node);
    node->event_bev = pair[0];
    node->state = NODE_CONNECTED;
    w->node[id] = node;
    w->other_end[id] = pair[1];
    bufferevent_enable(pair[0], EV_READ | EV_WRITE);
    bufferevent_enable(pair[1], EV_READ | EV_WRITE);

    btc_p2p_version_msg version;
    btc_p2p_msg_version_init(&version, NULL, NULL, "peer", true);
    version.services = BTC_NODE_NETWORK;
    cstring* payload = cstr_new_sz(200);
    btc_p2p_msg_version_ser(&version, payload);
    receive(w, id, BTC_MSG_VERSION, payload->str, payload->len);
    cstr_free(payload, true);
    receive(w, id, BTC_MSG_VERACK, NULL, 0);
    read_requests(w);
    return id;
}

static void send_block(world* w, int node, int position)
{
    receive(w, node, BTC_MSG_BLOCK, w->chain[position]->raw->str, w->chain[position]->raw->len);
}

/* the node answers its request with this index, with the block and the pong or only with the pong */
static void answer(world* w, int node, int index, bool has_block)
{
    uint8_t nonce[8];
    const int position = w->requests[node][index];
    memcpy(nonce, w->nonces[node][index], sizeof(nonce));
    const int behind = --w->request_count[node] - index;
    memmove(&w->requests[node][index], &w->requests[node][index + 1], (size_t)behind * sizeof(w->requests[0][0]));
    memmove(&w->nonces[node][index], &w->nonces[node][index + 1], (size_t)behind * sizeof(nonce));
    if (has_block)
        send_block(w, node, position);
    receive(w, node, BTC_MSG_PONG, nonce, sizeof(nonce));
    read_requests(w);
}

static bool is_connected(const world* w, int node)
{
    return (w->node[node]->state & NODE_CONNECTED) != 0;
}

static bool is_finished(const world* w, enum btc_scan_result result)
{
    return btc_block_scanner_get_result(w->scanner) == result && (w->group->should_connect_to_more_nodes_cb(w->node[0]) == false);
}

static void timer(world* w, int node, uint64_t seconds)
{
    uint64_t now = (uint64_t)time(NULL) + seconds;
    w->group->periodic_timer_cb(w->node[node], &now);
    read_requests(w);
}

/* the blocks arrive in a random order from several nodes, and leave the scanner in the right one */
void test_scan_order(void)
{
    static const size_t counts[] = {1, 2, WINDOW - 1, WINDOW, WINDOW + 1, BLOCKS};
    uint32_t seed = 1;
    alloc_count_start();
    for (size_t i = 0; i < 30; i++) {
        world w;
        const size_t count = counts[i % (sizeof(counts) / sizeof(counts[0]))];
        world_start(&w, count);
        const int nodes = 1 + (int)i / 6;
        for (int j = 0; j < nodes; j++)
            add_node(&w);
        for (int steps = 0; w.done < count && steps < 1000; steps++) {
            seed = seed * 1103515245 + 12345;
            const int node = (int)(seed >> 16) % nodes;
            w.wrong += w.request_count[node] > PER_NODE;
            for (int j = 0; j < w.request_count[node]; j++)
                w.wrong += w.requests[node][j] < (int)w.done || w.requests[node][j] >= (int)w.done + WINDOW;
            if (w.request_count[node] > 0)
                answer(&w, node, (int)(seed >> 24) % w.request_count[node], true);
        }
        const bool finished = is_finished(&w, BTC_SCAN_OK);
        const size_t done = w.done;
        const int wrong = w.wrong;
        const bool connected = is_connected(&w, 0);
        world_stop(&w);
        u_assert_int_eq((int)done, (int)count);
        u_assert_int_eq(wrong, 0);
        u_assert_int_eq(finished, true);
        u_assert_int_eq(connected, false); /* this ends the event loop */
    }
    btc_block_scanner_free(NULL);
    const long in_use = alloc_count_in_use();
    alloc_count_stop();
    u_assert_int_eq((int)in_use, 0);
}

/* the requests are shared, and don't go further than the window */
void test_scan_requests(void)
{
    world w;
    world_start(&w, BLOCKS);
    u_assert_int_eq(btc_block_scanner_get_result(w.scanner), BTC_SCAN_NO_NODES);
    for (int i = 0; i < 5; i++)
        add_node(&w);
    for (int i = 0; i < 4; i++) {
        u_assert_int_eq(w.request_count[i], PER_NODE);
        for (int j = 0; j < PER_NODE; j++)
            u_assert_int_eq(w.requests[i][j], i * PER_NODE + j);
    }
    u_assert_int_eq(w.request_count[4], 0);

    /* everything except for the first one. The scanner has to wait */
    for (int i = 0; i < 4; i++) {
        while (w.request_count[i] > (i == 0))
            answer(&w, i, w.request_count[i] - 1, true);
    }
    u_assert_int_eq((int)w.done, 0);
    u_assert_int_eq(w.request_count[1] + w.request_count[2] + w.request_count[3] + w.request_count[4], 0);

    /* blocks that nobody has asked for: already there, outside of the window, and unknown */
    send_block(&w, 1, 5);
    send_block(&w, 1, WINDOW);
    receive(&w, 1, BTC_MSG_BLOCK, w.chain[0]->raw->str, 80);
    u_assert_int_eq((int)w.done, 0);
    u_assert_int_eq(is_connected(&w, 1), false); /* this was the right header without its transactions */

    answer(&w, 0, 0, true);
    u_assert_int_eq((int)w.done, WINDOW);
    u_assert_int_eq(w.request_count[0] + w.request_count[2] + w.request_count[3] + w.request_count[4], WINDOW);

    /* an answer also counts if it comes from another node */
    const int position = w.requests[0][0];
    send_block(&w, 2, position);
    u_assert_int_eq((int)w.done, position == WINDOW ? WINDOW + 1 : WINDOW);
    answer(&w, 0, 0, true); /* the same again, and then the pong */
    u_assert_int_eq(is_connected(&w, 0) && is_connected(&w, 2), true);
    u_assert_int_eq(w.wrong, 0);
    world_stop(&w);

    /* nothing to do */
    world_start(&w, 0);
    u_assert_int_eq(btc_block_scanner_run(w.scanner), BTC_SCAN_OK);
    world_stop(&w);
}

void test_scan_bad_nodes(void)
{
    world w;
    world_start(&w, BLOCKS);
    const int bad = add_node(&w);
    const int good = add_node(&w);
    u_assert_int_eq(w.requests[bad][0], 0);
    u_assert_int_eq(w.requests[good][0], PER_NODE);

    /* the transactions of another block. Its requests go to other nodes */
    cstring* wrong = cstr_new_buf(w.chain[0]->raw->str, 80);
    cstr_append_buf(wrong, w.chain[3]->raw->str + 80, w.chain[3]->raw->len - 80);
    receive(&w, bad, BTC_MSG_BLOCK, wrong->str, wrong->len);
    cstr_free(wrong, true);
    u_assert_int_eq((w.node[bad]->state & NODE_MISBEHAVED) != 0 && !is_connected(&w, bad), true);
    const int next = add_node(&w);
    u_assert_int_eq(w.request_count[next], PER_NODE);
    u_assert_int_eq(w.requests[next][0], 0);

    receive(&w, next, BTC_MSG_BLOCK, w.chain[0]->raw->str, 79);
    u_assert_int_eq((w.node[next]->state & NODE_MISBEHAVED) != 0, true);

    /* the other side closes the connection */
    const int lost = add_node(&w);
    u_assert_int_eq(w.requests[lost][0], 0);
    w.node[lost]->state = NODE_ERRORED | NODE_DISCONNECTED_FROM_REMOTE_PEER;
    btc_node_connection_state_changed(w.node[lost]);
    read_requests(&w);
    u_assert_int_eq(w.request_count[good], PER_NODE); /* it has enough to do */
    answer(&w, good, 0, true);
    u_assert_int_eq(w.requests[good][PER_NODE - 1], 0); /* the first one that is free */

    /* a wrong pong means nothing */
    receive(&w, good, BTC_MSG_PONG, "12345678", 8);
    receive(&w, good, BTC_MSG_PONG, "1", 1);
    u_assert_int_eq(is_connected(&w, good), true);
    u_assert_int_eq(w.wrong, 0);
    u_assert_int_eq((int)w.done, 0);
    world_stop(&w);
}

void test_scan_not_found(void)
{
    world w;
    world_start(&w, BLOCKS);
    for (int i = 0; i < 3; i++) {
        add_node(&w);
        u_assert_int_eq(w.requests[i][0], 0);
        u_assert_int_eq(is_finished(&w, BTC_SCAN_NOT_FOUND), false);
        answer(&w, i, 0, false);
        u_assert_int_eq(is_connected(&w, i), false);
    }
    u_assert_int_eq(is_finished(&w, BTC_SCAN_NOT_FOUND), true);
    u_assert_int_eq((int)w.done + w.wrong, 0);
    world_stop(&w);

    /* two nodes don't have it, the third one does. What came before isn't lost */
    world_start(&w, 3);
    add_node(&w);
    answer(&w, 0, 1, true);
    answer(&w, 0, 0, false);
    add_node(&w);
    answer(&w, 1, 0, false);
    add_node(&w);
    u_assert_int_eq(w.request_count[2], 2);
    answer(&w, 2, 0, true);
    answer(&w, 2, 0, true);
    u_assert_int_eq(is_finished(&w, BTC_SCAN_OK), true);
    u_assert_int_eq((int)w.done, 3);
    u_assert_int_eq(w.wrong, 0);
    world_stop(&w);
}

void test_scan_stop(void)
{
    world w;
    world_start(&w, BLOCKS);
    w.stop_at = 2;
    add_node(&w);
    answer(&w, 0, 1, true);
    answer(&w, 0, 1, true);
    answer(&w, 0, 1, true);
    u_assert_int_eq((int)w.done, 0);
    answer(&w, 0, 0, true);
    u_assert_int_eq((int)w.done, 3); /* not the fourth one, although it is there */
    u_assert_int_eq(is_finished(&w, BTC_SCAN_STOPPED), true);
    u_assert_int_eq(w.wrong, 0);
    world_stop(&w);
}

void test_scan_timeout(void)
{
    world w;
    world_start(&w, BLOCKS);
    const int slow = add_node(&w);
    const int fast = add_node(&w);

    /* every node has work, so 15 seconds are no problem */
    timer(&w, slow, 17);
    timer(&w, slow, 119);
    u_assert_int_eq(is_connected(&w, slow), true);
    timer(&w, slow, 123);
    u_assert_int_eq((w.node[slow]->state & NODE_TIMEOUT) != 0 && !is_connected(&w, slow), true);
    u_assert_int_eq(is_connected(&w, fast), true);
    world_stop(&w);

    /* the others wait for the first block */
    world_start(&w, BLOCKS);
    add_node(&w);
    add_node(&w);
    while (w.request_count[fast] > 0)
        answer(&w, fast, 0, true);
    u_assert_int_eq(w.request_count[slow], PER_NODE);
    timer(&w, slow, 13);
    timer(&w, fast, 17);
    u_assert_int_eq(is_connected(&w, slow) && is_connected(&w, fast), true);
    timer(&w, slow, 17);
    u_assert_int_eq((w.node[slow]->state & NODE_TIMEOUT) != 0 && !is_connected(&w, slow), true);
    u_assert_int_eq(w.request_count[fast], PER_NODE);
    u_assert_int_eq(w.requests[fast][0], 0);

    /* the next one gets twice the time */
    const int other = add_node(&w);
    u_assert_int_eq(w.request_count[other], 0);
    timer(&w, fast, 17);
    timer(&w, fast, 28);
    u_assert_int_eq(is_connected(&w, fast), true);
    timer(&w, fast, 32);
    u_assert_int_eq(is_connected(&w, fast), false);
    u_assert_int_eq(w.request_count[other], PER_NODE);

    /* nobody is left. The time is limited, also after many nodes */
    timer(&w, other, 100);
    u_assert_int_eq(is_connected(&w, other), true);
    u_assert_int_eq((int)w.done + w.wrong, 0);
    world_stop(&w);

    /* the only node has fewer blocks than it could take. Nobody waits for them, so it has the two minutes */
    world_start(&w, PER_NODE - 1);
    add_node(&w);
    u_assert_int_eq(w.request_count[slow], PER_NODE - 1);
    timer(&w, slow, 17);
    timer(&w, slow, 119);
    u_assert_int_eq(is_connected(&w, slow), true);
    timer(&w, slow, 123);
    u_assert_int_eq((w.node[slow]->state & NODE_TIMEOUT) != 0 && !is_connected(&w, slow), true);
    world_stop(&w);

    /* the same with a second node that has enough to do: it couldn't take the block */
    world_start(&w, 2 * PER_NODE);
    add_node(&w);
    add_node(&w);
    for (int i = 0; i < PER_NODE - 1; i++)
        answer(&w, slow, 0, true);
    u_assert_int_eq(w.request_count[slow], 1);
    u_assert_int_eq(w.request_count[fast], PER_NODE);
    timer(&w, slow, 17);
    timer(&w, slow, 119);
    u_assert_int_eq(is_connected(&w, slow) && is_connected(&w, fast), true);
    u_assert_int_eq((int)w.done, PER_NODE - 1);
    u_assert_int_eq(w.wrong, 0);
    world_stop(&w);
}
