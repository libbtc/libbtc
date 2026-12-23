#include <btc/netspv.h>

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>

#include <btc/block.h>
#include <btc/hash.h>
#include <btc/headersdb_file.h>
#include <btc/memory.h>
#include <btc/net.h>
#include <btc/protocol.h>
#include <btc/serialize.h>
#include <btc/tx.h>
#include <btc/utils.h>

#include "alloc_count.h"
#include "p2p_test_peer.h"
#include "test_chain.h"
#include "utest.h"

/* Syncs the headers of one "headers" message from a local peer */

static bool test_spv_header_message_processed(struct btc_spv_client_* client, btc_node* node, btc_blockindex* newtip)
{
    (void)node;
    (void)newtip;
    /* leave the event loop once this callback returns; nodes are disconnected in btc_spv_client_free */
    event_base_loopbreak(client->nodegroup->event_base);
    /* returning false stops requesting more headers */
    return false;
}

void test_netspv(void)
{
    unlink("headers.db");
    btc_spv_client* client = btc_spv_client_new(&btc_chainparams_regtest, true, false);
    client->header_message_processed = test_spv_header_message_processed;
    u_assert_int_eq(btc_spv_client_load(client, "headers.db"), true);

    test_peer* peer = test_peer_new(client->nodegroup->event_base, client->chainparams);
    u_assert_int_eq(peer != NULL, true);
    btc_spv_client_discover_peers(client, peer->ipport);

    /* never hang if something goes wrong */
    struct timeval timeout = {60, 0};
    event_base_loopexit(client->nodegroup->event_base, &timeout);
    btc_spv_client_runloop(client);
    const uint32_t height = client->headers_db->getchaintip(client->headers_db_ctx)->height;

    test_peer_free(peer);
    btc_spv_client_free(client);
    u_assert_int_eq(height, TEST_PEER_HEADERS);

    /* a new client continues with the stored headers */
    client = btc_spv_client_new(&btc_chainparams_regtest, true, false);
    u_assert_int_eq(btc_spv_client_load(client, "headers.db"), true);
    const uint32_t loaded_height = client->headers_db->getchaintip(client->headers_db_ctx)->height;
    btc_spv_client_free(client);
    unlink("headers.db");
    u_assert_int_eq(loaded_height, TEST_PEER_HEADERS);
}

/* ======== a chain and nodes without sockets ======== */

/* blocks 1 to OLD_BLOCKS are too old to be interesting, the others are from the last hour */
#define OLD_BLOCKS 30
#define MAX_BLOCKS 700
#define MAX_TEST_NODES 4

typedef struct {
    btc_spv_client* client;
    test_block* chain[MAX_BLOCKS + 1]; /* [0] is NULL, it would be the genesis block */
    int height;

    /* the test calls btc_node_receive, and reads the answers from other_end */
    btc_node* node[MAX_TEST_NODES];
    struct bufferevent* other_end[MAX_TEST_NODES];
    int node_count;
    char command[16];  /* the last message a node has sent */
    cstring* payload;

    /* what the application was told */
    int completed;
    int headers;
    int header_messages;
    int blocks;
    uint32_t last_block_height;
    int txs;
    int wrong; /* anything unexpected */
    btc_node* disconnect; /* in the callback of a transaction */
    bool stop; /* disconnect everything as soon as the sync is completed */
} world;

static void world_completed(btc_spv_client* client)
{
    world* w = client->sync_transaction_ctx;
    w->completed++;
    if (w->stop)
        btc_node_group_shutdown(client->nodegroup);
}

static void world_header(btc_spv_client* client)
{
    ((world*)client->sync_transaction_ctx)->headers++;
}

static bool world_header_message(btc_spv_client* client, btc_node* node, btc_blockindex* tip)
{
    world* w = client->sync_transaction_ctx;
    w->header_messages++;
    w->wrong += !node || tip != client->headers_db->getchaintip(client->headers_db_ctx);
    return true;
}

static void world_block(btc_spv_client* client, btc_node* node, btc_blockindex* index, uint32_t tx_count, size_t size)
{
    world* w = client->sync_transaction_ctx;
    w->blocks++;
    w->last_block_height = index->height;
    w->wrong += !node || tx_count == 0 || size <= 80;
}

static void world_tx(void* ctx, btc_tx* tx, unsigned int pos, btc_blockindex* index)
{
    world* w = ctx;
    const btc_tx_out* out = vector_idx(tx->vout, 0);
    w->txs++;
    w->wrong += index->height != w->last_block_height || out->value % 1000 != pos || out->value / 1000 % 10000 != index->height;
    if (w->disconnect)
        btc_node_disconnect(w->disconnect);
}

/* a block after prev, 0 means after the genesis block. fork makes it different from the normal one */
static test_block* new_block(const btc_block_header* prev, int height, int fork, uint32_t tx_count)
{
    btc_block_header genesis;
    test_genesis_header(&btc_chainparams_regtest, &genesis);
    const uint32_t timestamp = height <= OLD_BLOCKS ? 1400000000 + (uint32_t)height * 600 : (uint32_t)time(NULL) - 3600 + (uint32_t)(height - OLD_BLOCKS);
    return test_block_new(prev ? prev : &genesis, timestamp, (uint32_t)(height + fork * 10000), tx_count);
}

static void world_start(world* w, int height)
{
    memset(w, 0, sizeof(*w));
    w->height = height;
    for (int i = 1; i <= height; i++)
        w->chain[i] = new_block(i > 1 ? &w->chain[i - 1]->header : NULL, i, 0, (uint32_t)i % 5 + 1);
    w->payload = cstr_new_sz(100);
    w->client = btc_spv_client_new(&btc_chainparams_regtest, false, true);
    w->client->sync_transaction_ctx = w;
    w->client->sync_transaction = world_tx;
    w->client->sync_completed = world_completed;
    w->client->header_connected = world_header;
    w->client->header_message_processed = world_header_message;
    w->client->block_connected = world_block;
}

static void world_stop(world* w)
{
    for (int i = 0; i < w->node_count; i++)
        bufferevent_free(w->other_end[i]);
    btc_spv_client_free(w->client);
    for (int i = 1; i <= w->height; i++)
        test_block_free(w->chain[i]);
    cstr_free(w->payload, true);
}

static uint32_t tip_height(world* w)
{
    return w->client->headers_db->getchaintip(w->client->headers_db_ctx)->height;
}

static bool receive(world* w, int node, const char* command, const void* data, size_t len)
{
    cstring* msg = btc_p2p_message_new(btc_chainparams_regtest.netmagic, command, data, (uint32_t)len);
    const bool connected = btc_node_receive(w->node[node], msg->str, msg->len);
    cstr_free(msg, true);
    return connected;
}

/* the next message that a node has sent to its peer, "" if there is none */
static const char* sent(world* w, int node)
{
    struct evbuffer* input = bufferevent_get_input(w->other_end[node]);
    event_base_loop(w->client->nodegroup->event_base, EVLOOP_NONBLOCK);
    w->command[0] = 0;
    cstr_resize(w->payload, 0);
    if (evbuffer_get_length(input) >= BTC_P2P_HDRSZ) {
        uint8_t raw[BTC_P2P_HDRSZ];
        struct const_buffer buf = {raw, sizeof(raw)};
        btc_p2p_msg_hdr hdr;
        evbuffer_remove(input, raw, sizeof(raw));
        btc_p2p_deser_msghdr(&hdr, &buf);
        snprintf(w->command, sizeof(w->command), "%s", hdr.command);
        cstr_resize(w->payload, hdr.data_len);
        evbuffer_remove(input, w->payload->str, hdr.data_len);
    }
    return w->command;
}

/* a new connection, the peer claims to have start_height blocks */
static int add_node(world* w, int start_height)
{
    struct bufferevent* pair[2];
    const int id = w->node_count++;
    bufferevent_pair_new(w->client->nodegroup->event_base, BEV_OPT_CLOSE_ON_FREE, pair);
    btc_node* node = btc_node_new();
    btc_node_group_add_node(w->client->nodegroup, node);
    node->event_bev = pair[0];
    node->state = NODE_CONNECTED;
    w->node[id] = node;
    w->other_end[id] = pair[1];
    bufferevent_enable(pair[0], EV_READ | EV_WRITE);
    bufferevent_enable(pair[1], EV_READ | EV_WRITE);

    btc_p2p_version_msg version;
    btc_p2p_msg_version_init(&version, NULL, NULL, "peer", true);
    version.services = BTC_NODE_NETWORK;
    version.start_height = start_height;
    cstring* payload = cstr_new_sz(200);
    btc_p2p_msg_version_ser(&version, payload);
    receive(w, id, BTC_MSG_VERSION, payload->str, payload->len);
    cstr_free(payload, true);
    receive(w, id, BTC_MSG_VERACK, NULL, 0);
    w->wrong += strcmp(sent(w, id), BTC_MSG_VERACK) != 0;
    return id;
}

/* the client sends getheaders and getblocks with the current tip */
static bool asks_for(world* w, int node, const char* command)
{
    if (strcmp(sent(w, node), command) != 0)
        return false;
    vector* locator = vector_new(1, btc_free);
    uint256 stop;
    struct const_buffer buf = {w->payload->str, w->payload->len};
    const bool ok = btc_p2p_deser_msg_getheaders(locator, stop, &buf) && locator->len > 0 &&
                    memcmp(vector_idx(locator, 0), w->client->headers_db->getchaintip(w->client->headers_db_ctx)->hash, sizeof(uint256)) == 0;
    vector_free(locator, true);
    return ok;
}

/* the client requests exactly the blocks from first to last */
static bool asks_for_blocks(world* w, int node, int first, int last)
{
    if (strcmp(sent(w, node), BTC_MSG_GETDATA) != 0)
        return false;
    struct const_buffer buf = {w->payload->str, w->payload->len};
    uint32_t count;
    if (!deser_varlen(&count, &buf) || (int)count != last - first + 1)
        return false;
    for (int i = first; i <= last; i++) {
        btc_p2p_inv_msg item;
        if (!btc_p2p_msg_inv_deser(&item, &buf) || item.type != BTC_INV_TYPE_BLOCK || memcmp(item.hash, w->chain[i]->hash, sizeof(uint256)) != 0)
            return false;
    }
    return buf.len == 0;
}

static bool receive_headers(world* w, int node, int first, int last)
{
    cstring* payload = cstr_new_sz(1000);
    ser_varlen(payload, (uint32_t)(last - first + 1));
    for (int i = first; i <= last; i++) {
        btc_block_header_serialize(payload, &w->chain[i]->header);
        ser_varlen(payload, 0);
    }
    const bool connected = receive(w, node, BTC_MSG_HEADERS, payload->str, payload->len);
    cstr_free(payload, true);
    return connected;
}

static void add_inv(cstring* payload, uint32_t type, const uint256 hash)
{
    btc_p2p_inv_msg item;
    btc_p2p_msg_inv_init(&item, type, hash);
    btc_p2p_msg_inv_ser(&item, payload);
}

static bool receive_inv(world* w, int node, int first, int last)
{
    cstring* payload = cstr_new_sz(1000);
    ser_varlen(payload, (uint32_t)(last - first + 1));
    for (int i = first; i <= last; i++)
        add_inv(payload, BTC_INV_TYPE_BLOCK, w->chain[i]->hash);
    const bool connected = receive(w, node, BTC_MSG_INV, payload->str, payload->len);
    cstr_free(payload, true);
    return connected;
}

static bool receive_block(world* w, int node, const test_block* block)
{
    return receive(w, node, BTC_MSG_BLOCK, block->raw->str, block->raw->len);
}

static void receive_blocks(world* w, int node, int first, int last)
{
    for (int i = first; i <= last; i++)
        receive_block(w, node, w->chain[i]);
}

/* sync everything up to height with one node */
static void sync_up_to(world* w, int node, int height)
{
    w->wrong += !asks_for(w, node, BTC_MSG_GETHEADERS);
    receive_headers(w, node, 1, height);
    if (height > OLD_BLOCKS) {
        w->wrong += !asks_for(w, node, BTC_MSG_GETBLOCKS);
        receive_inv(w, node, OLD_BLOCKS + 1, height);
        w->wrong += !asks_for_blocks(w, node, OLD_BLOCKS + 1, height);
        receive_blocks(w, node, OLD_BLOCKS + 1, height);
    }
    w->wrong += (int)tip_height(w) != height;
}

/* the periodic check, now is in seconds from now */
static void timer(world* w, int node, uint64_t seconds)
{
    uint64_t now = time(NULL) + seconds;
    w->client->last_statecheck_time = 0;
    w->client->nodegroup->periodic_timer_cb(w->node[node], &now);
}

/* headers of the old blocks, then complete blocks, then new blocks as soon as they are announced */
void test_spv_sync(void)
{
    world w;
    alloc_count_start();
    world_start(&w, OLD_BLOCKS + 12);
    const int node = add_node(&w, OLD_BLOCKS + 10);
    sync_up_to(&w, node, OLD_BLOCKS + 10);
    u_assert_int_eq(w.wrong, 0);
    u_assert_int_eq(w.header_messages, 1);
    u_assert_int_eq(w.headers, OLD_BLOCKS + 10);
    u_assert_int_eq(w.blocks, 10);
    u_assert_int_eq(w.txs, 30);
    u_assert_int_eq(w.completed, 1);
    u_assert_str_eq(sent(&w, node), "");

    /* a new block, and one more while that isn't complete */
    receive_inv(&w, node, w.height - 1, w.height - 1);
    u_assert_int_eq(asks_for_blocks(&w, node, w.height - 1, w.height - 1), true);
    receive_inv(&w, node, w.height, w.height);
    u_assert_str_eq(sent(&w, node), "");
    receive_blocks(&w, node, w.height - 1, w.height - 1);
    u_assert_int_eq(asks_for(&w, node, BTC_MSG_GETBLOCKS), true);
    receive_inv(&w, node, w.height, w.height);
    u_assert_int_eq(asks_for_blocks(&w, node, w.height, w.height), true);
    receive_blocks(&w, node, w.height, w.height);
    u_assert_int_eq(tip_height(&w), w.height);
    u_assert_int_eq(w.blocks, 12);
    u_assert_int_eq(w.wrong, 0);
    u_assert_int_eq(w.completed, 1); /* only once */
    u_assert_int_eq(w.client->sync_node == NULL, true);
    u_assert_str_eq(sent(&w, node), "");
    world_stop(&w);
    btc_spv_client_free(NULL);
    const long in_use = alloc_count_in_use();
    alloc_count_stop();
    u_assert_int_eq((int)in_use, 0);
}

/* C-1, H-8: nothing of a block is used unless all of it is valid */
void test_spv_invalid_block(void)
{
    enum { TESTS = 13 };
    for (int test = 0; test < TESTS; test++) {
        world w;
        world_start(&w, OLD_BLOCKS + 1);
        const int node = add_node(&w, w.height);
        const int other = add_node(&w, w.height);
        test_block_free(w.chain[w.height]);

        /* the block has 4 transactions, some of these cases need others */
        test_block* block = new_block(&w.chain[OLD_BLOCKS]->header, OLD_BLOCKS + 1, 0, 4);
        btc_tx* txs[8];
        for (uint32_t i = 0; i < 8; i++)
            txs[i] = test_tx_new(OLD_BLOCKS + 1, i);
        if (test == 1) { /* two coinbase transactions */
            btc_tx* swap = txs[2];
            txs[2] = test_tx_new(99, 0);
            btc_tx_free(swap);
        } else if (test == 2) { /* no coinbase transaction */
            btc_tx* swap = txs[0];
            txs[0] = test_tx_new(99, 1);
            btc_tx_free(swap);
        } else if (test == 3) { /* CVE-2012-2459: 3 transactions with the last one repeated, the root is correct */
            btc_tx_copy(txs[3], txs[2]);
        } else if (test == 4) { /* empty */
            block->tx_count = 0;
        }
        test_block_finish(block, txs);
        for (int i = 0; i < 8; i++)
            btc_tx_free(txs[i]);
        w.chain[w.height] = block;

        /* these change the block after it was mined. The first transaction starts at 81 */
        uint8_t* raw = (uint8_t*)block->raw->str;
        const size_t len = block->raw->len;
        size_t sent_len = len;
        if (test == 5)
            raw[len - 10] ^= 1; /* a different amount */
        else if (test == 6)
            raw[80] = 3; /* one transaction less than it contains */
        else if (test == 7)
            raw[80] = 5;
        else if (test == 8)
            memcpy(raw + 80, "\xfe\xff\xff\xff\x01", 5); /* 33 million transactions */
        else if (test == 9)
            sent_len = len - 1;
        else if (test == 10)
            sent_len = 81;
        else if (test == 11)
            sent_len = 80;
        else if (test == 12)
            cstr_append_c(block->raw, 0);
        if (test == 12)
            sent_len = len + 1;

        w.wrong += !asks_for(&w, node, BTC_MSG_GETHEADERS);
        receive_headers(&w, node, 1, w.height);
        w.wrong += !asks_for(&w, node, BTC_MSG_GETBLOCKS);
        receive_inv(&w, node, w.height, w.height);
        w.wrong += !asks_for_blocks(&w, node, w.height, w.height);
        const bool connected = receive(&w, node, BTC_MSG_BLOCK, block->raw->str, sent_len);
        const bool misbehaved = (w.node[node]->state & NODE_MISSBEHAVED) != 0;
        const bool asks_other = asks_for(&w, other, BTC_MSG_GETBLOCKS);
        const int height = (int)tip_height(&w);
        const int blocks = w.blocks, transactions = w.txs, wrong = w.wrong;
        world_stop(&w);

        u_assert_int_eq(wrong, 0);
        /* the first one is valid, to check the test */
        u_assert_int_eq(connected, test == 0);
        u_assert_int_eq(misbehaved, test != 0);
        u_assert_int_eq(asks_other, test != 0);
        u_assert_int_eq(height, test == 0 ? OLD_BLOCKS + 1 : OLD_BLOCKS);
        u_assert_int_eq(blocks, test == 0 ? 1 : 0);
        u_assert_int_eq(transactions, test == 0 ? 4 : 0);
    }
}

/* H-9: the list has to be complete, and only blocks are requested */
void test_spv_inv(void)
{
    world w;
    uint256 random = {1, 2, 3};
    world_start(&w, OLD_BLOCKS + 620);
    const int first = OLD_BLOCKS + 1;
    const int node = add_node(&w, w.height);
    u_assert_int_eq(asks_for(&w, node, BTC_MSG_GETHEADERS), true);
    receive_headers(&w, node, 1, w.height);
    u_assert_int_eq(asks_for(&w, node, BTC_MSG_GETBLOCKS), true);

    /* transactions aren't the answer, and other types are skipped */
    cstring* inv = cstr_new_sz(100);
    ser_varlen(inv, 1);
    add_inv(inv, BTC_INV_TYPE_TX, random);
    receive(&w, node, BTC_MSG_INV, inv->str, inv->len);
    u_assert_str_eq(sent(&w, node), "");
    cstr_resize(inv, 0);
    ser_varlen(inv, 5);
    add_inv(inv, BTC_INV_TYPE_TX, random);
    add_inv(inv, BTC_INV_TYPE_BLOCK, w.chain[5]->hash); /* known */
    add_inv(inv, BTC_INV_TYPE_BLOCK, w.chain[first]->hash);
    add_inv(inv, BTC_INV_TYPE_BLOCK, w.chain[first]->hash); /* repeated */
    add_inv(inv, BTC_INV_TYPE_BLOCK, w.chain[first + 1]->hash);
    receive(&w, node, BTC_MSG_INV, inv->str, inv->len);
    u_assert_int_eq(asks_for_blocks(&w, node, first, first + 1), true);
    receive_blocks(&w, node, first, first + 1);

    /* at most 500 at the same time */
    u_assert_int_eq(asks_for(&w, node, BTC_MSG_GETBLOCKS), true);
    receive_inv(&w, node, first + 2, w.height);
    u_assert_int_eq(asks_for_blocks(&w, node, first + 2, first + 501), true);
    receive_blocks(&w, node, first + 2, first + 501);
    u_assert_int_eq(asks_for(&w, node, BTC_MSG_GETBLOCKS), true);
    receive_inv(&w, node, first + 502, w.height);
    u_assert_int_eq(asks_for_blocks(&w, node, first + 502, w.height), true);
    u_assert_int_eq(w.completed, 0);
    receive_blocks(&w, node, first + 502, w.height);
    u_assert_int_eq(w.completed, 1);
    u_assert_int_eq(w.wrong, 0);
    world_stop(&w);

    /* the count doesn't fit to the size */
    static const uint8_t counts[][5] = {{0}, {2}, {0xfe, 0xff, 0xff, 0xff, 0xff}, {0xfd, 0x51, 0xc3}, {0xff}};
    static const size_t count_size[] = {1, 1, 5, 3, 1};
    for (int i = 0; i < 5; i++) {
        world_start(&w, 1);
        add_node(&w, 0);
        cstr_resize(inv, 0);
        cstr_append_buf(inv, counts[i], count_size[i]);
        add_inv(inv, BTC_INV_TYPE_BLOCK, random);
        const bool connected = receive(&w, 0, BTC_MSG_INV, inv->str, inv->len);
        const uint32_t state = w.node[0]->state;
        world_stop(&w);
        u_assert_int_eq(connected, false);
        u_assert_int_eq(state, NODE_MISSBEHAVED | NODE_DISCONNECTED);
    }
    cstr_free(inv, true);
}

/* data is only accepted from the node that was asked for it */
void test_spv_unsolicited(void)
{
    world w;
    world_start(&w, OLD_BLOCKS + 3);
    const int node = add_node(&w, w.height);
    const int other = add_node(&w, w.height);
    u_assert_int_eq(asks_for(&w, node, BTC_MSG_GETHEADERS), true);
    u_assert_str_eq(sent(&w, other), ""); /* one is enough */

    u_assert_int_eq(receive_headers(&w, other, 1, 10), true);
    u_assert_int_eq(receive_block(&w, node, w.chain[1]), true);
    u_assert_int_eq(receive_block(&w, other, w.chain[1]), true);
    u_assert_int_eq(tip_height(&w), 0);
    receive_headers(&w, node, 1, w.height);
    u_assert_int_eq(asks_for(&w, node, BTC_MSG_GETBLOCKS), true);
    u_assert_int_eq(receive_headers(&w, node, w.height - 2, w.height), true); /* again */
    u_assert_int_eq(receive_block(&w, node, w.chain[w.height - 2]), true); /* the right one, but too early */
    u_assert_int_eq(tip_height(&w), OLD_BLOCKS);
    receive_inv(&w, node, w.height - 2, w.height);
    u_assert_int_eq(asks_for_blocks(&w, node, w.height - 2, w.height), true);
    u_assert_int_eq(receive_block(&w, other, w.chain[w.height - 2]), true);
    u_assert_int_eq(tip_height(&w), OLD_BLOCKS);
    receive_blocks(&w, node, w.height - 2, w.height);
    u_assert_int_eq(receive_block(&w, node, w.chain[w.height]), true); /* twice */
    u_assert_int_eq(w.blocks, 3);
    u_assert_int_eq(tip_height(&w), w.height);
    u_assert_int_eq(w.completed, 1);

    /* a block without its header */
    u_assert_int_eq(receive(&w, node, BTC_MSG_BLOCK, w.chain[1]->raw->str, 79), false);
    u_assert_int_eq(w.wrong, 0);
    world_stop(&w);
}

/* the first problem ends the message, and a different node continues */
void test_spv_invalid_headers(void)
{
    for (int test = 0; test < 7; test++) {
        world w;
        world_start(&w, 20);
        const int node = add_node(&w, w.height);
        const int other = add_node(&w, w.height);
        cstring* payload = cstr_new_sz(1000);
        int expected = 10;
        w.wrong += !asks_for(&w, node, BTC_MSG_GETHEADERS);
        if (test == 5) {
            ser_varlen(payload, 2001); /* too many */
            cstr_resize(payload, 3 + 2001 * 81);
            memset(payload->str + 3, 0, 2001 * 81);
            expected = 0;
        } else {
            ser_varlen(payload, 20);
            for (int i = 1; i <= 20; i++) {
                btc_block_header header = w.chain[i]->header;
                if (i == 11 && test == 0)
                    header.bits--; /* invalid */
                if (i == 11 && test == 1)
                    header = w.chain[12]->header; /* there is a gap */
                btc_block_header_serialize(payload, &header);
                ser_varlen(payload, i == 11 && test == 2 ? 1 : 0); /* a header has no transactions */
            }
            if (test == 3)
                cstr_append_c(payload, 0);
            if (test == 4)
                cstr_resize(payload, payload->len - 1);
            if (test == 3 || test == 4)
                expected = 0;
        }
        if (test == 6) { /* nothing in common with our chain */
            cstr_free(payload, true);
            payload = cstr_new_sz(100);
            ser_varlen(payload, 1);
            btc_block_header_serialize(payload, &w.chain[5]->header);
            ser_varlen(payload, 0);
            expected = 0;
        }
        const bool connected = receive(&w, node, BTC_MSG_HEADERS, payload->str, payload->len);
        const uint32_t state = w.node[node]->state;
        const int height = (int)tip_height(&w);
        const bool asks_other = asks_for(&w, other, BTC_MSG_GETHEADERS);
        receive_headers(&w, other, 1, 20);
        const int height_after = (int)tip_height(&w);
        const int wrong = w.wrong, completed = w.completed;
        cstr_free(payload, true);
        world_stop(&w);
        u_assert_int_eq(connected, false);
        u_assert_int_eq(state & (NODE_MISSBEHAVED | NODE_ERRORED | NODE_DISCONNECTED), test == 6 ? NODE_ERRORED | NODE_DISCONNECTED : NODE_MISSBEHAVED | NODE_DISCONNECTED);
        u_assert_int_eq(height, expected);
        u_assert_int_eq(asks_other, true);
        u_assert_int_eq(height_after, 20);
        u_assert_int_eq(completed, 1);
        u_assert_int_eq(wrong, 0);
    }
}

/* nodes that claim to have more than they do, or send the same again and again, must not cause a loop */
void test_spv_no_endless_requests(void)
{
    world w;
    world_start(&w, OLD_BLOCKS + 3);
    int node = add_node(&w, 1000000);
    u_assert_int_eq(asks_for(&w, node, BTC_MSG_GETHEADERS), true);
    receive_headers(&w, node, 1, 20);
    u_assert_int_eq(tip_height(&w), 20);
    u_assert_str_eq(sent(&w, node), "");
    u_assert_int_eq(w.completed, 1);

    /* an announcement restarts it. The answer has no headers */
    receive_inv(&w, node, w.height, w.height);
    u_assert_int_eq(asks_for(&w, node, BTC_MSG_GETHEADERS), true);
    receive(&w, node, BTC_MSG_HEADERS, "\0", 1);
    u_assert_str_eq(sent(&w, node), "");

    /* only known blocks as the answer to getblocks */
    receive_inv(&w, node, w.height, w.height);
    u_assert_int_eq(asks_for(&w, node, BTC_MSG_GETHEADERS), true);
    receive_headers(&w, node, 21, w.height);
    u_assert_int_eq(asks_for(&w, node, BTC_MSG_GETBLOCKS), true);
    receive_inv(&w, node, 10, 20);
    u_assert_str_eq(sent(&w, node), "");
    u_assert_int_eq(w.client->sync_node == NULL, true);
    world_stop(&w);

    /* a full message leads to the next request, but only if the chain gets longer */
    world_start(&w, 1);
    node = add_node(&w, 1);
    u_assert_int_eq(asks_for(&w, node, BTC_MSG_GETHEADERS), true);
    cstring* payload = cstr_new_sz(170000);
    ser_varlen(payload, 2000);
    btc_block_header header;
    test_genesis_header(&btc_chainparams_regtest, &header);
    for (uint32_t i = 0; i < 2000; i++) {
        btc_block_header next;
        uint256 hash;
        test_next_header(&header, i, &next, hash);
        btc_block_header_serialize(payload, &next);
        ser_varlen(payload, 0);
        header = next;
    }
    receive(&w, node, BTC_MSG_HEADERS, payload->str, payload->len);
    u_assert_int_eq(tip_height(&w), 2000);
    u_assert_int_eq(asks_for(&w, node, BTC_MSG_GETHEADERS), true);
    /* the last 100 headers are known, so this is valid. But there is nothing new */
    cstring* known = cstr_new_sz(170000);
    ser_varlen(known, 2000);
    for (int i = 0; i < 2000; i++)
        cstr_append_buf(known, payload->str + 3 + 81 * (1900 + i % 100), 81);
    receive(&w, node, BTC_MSG_HEADERS, known->str, known->len);
    const bool still_connected = w.node[node]->state == NODE_CONNECTED;
    const bool silent = sent(&w, node)[0] == 0;
    cstr_free(known, true);
    cstr_free(payload, true);
    world_stop(&w);
    u_assert_int_eq(still_connected, true);
    u_assert_int_eq(silent, true);
}

/* a node has announced a block that we got from a different one. Much later, when the header isn't in memory any
   more, this must not look like a new block */
void test_spv_old_announcement(void)
{
    world w;
    const int first = OLD_BLOCKS + 1;
    world_start(&w, OLD_BLOCKS + 250);
    add_node(&w, w.height);
    add_node(&w, 0);
    receive_headers(&w, 0, 1, w.height);
    receive_inv(&w, 0, first, w.height);
    receive_inv(&w, 1, first, first);
    receive_blocks(&w, 0, first, w.height);
    u_assert_int_eq(tip_height(&w), w.height);
    u_assert_int_eq(w.client->headers_db->find(w.client->headers_db_ctx, w.chain[first]->hash) == NULL, true);
    timer(&w, 1, 10);
    u_assert_str_eq(sent(&w, 1), "");
    u_assert_int_eq(w.client->sync_node == NULL, true);
    u_assert_int_eq(w.wrong, 0);
    world_stop(&w);
}

/* A late timestamp is what starts the download of complete blocks. It needs a proof of work like everything
   else, otherwise a peer could make us download the whole chain */
void test_spv_start_of_blocks(void)
{
    world w;
    world_start(&w, OLD_BLOCKS + 1);
    const int node = add_node(&w, w.height);
    const int other = add_node(&w, w.height);
    btc_block_header header = w.chain[1]->header;
    header.timestamp = (uint32_t)time(NULL);
    header.bits--;
    cstring* payload = cstr_new_sz(100);
    ser_varlen(payload, 1);
    btc_block_header_serialize(payload, &header);
    ser_varlen(payload, 0);
    receive(&w, node, BTC_MSG_HEADERS, payload->str, payload->len);
    cstr_free(payload, true);
    u_assert_int_eq((w.node[node]->state & NODE_MISSBEHAVED) != 0, true);
    u_assert_int_eq(w.client->stateflags, SPV_HEADER_SYNC_FLAG);
    u_assert_int_eq(asks_for(&w, other, BTC_MSG_GETHEADERS), true);

    /* the first new block isn't stored as a header, otherwise its transactions would be missed */
    receive_headers(&w, other, 1, w.height);
    u_assert_int_eq(tip_height(&w), OLD_BLOCKS);
    u_assert_int_eq(w.client->stateflags, SPV_FULLBLOCK_SYNC_FLAG);
    world_stop(&w);

    /* everything is interesting */
    world_start(&w, 3);
    w.client->oldest_item_of_interest = 5; /* and this doesn't become negative */
    add_node(&w, w.height);
    u_assert_int_eq(asks_for(&w, node, BTC_MSG_GETBLOCKS), true);
    receive_inv(&w, node, 1, 3);
    u_assert_int_eq(asks_for_blocks(&w, node, 1, 3), true);
    receive_blocks(&w, node, 1, 3);
    u_assert_int_eq(w.blocks, 3);
    u_assert_int_eq(w.wrong, 0);
    world_stop(&w);
}

/* the node that doesn't answer is replaced, and not the one whose timer has noticed it */
void test_spv_timeout(void)
{
    world w;
    world_start(&w, OLD_BLOCKS + 3);
    add_node(&w, w.height);
    add_node(&w, w.height);
    add_node(&w, w.height);
    u_assert_int_eq(asks_for(&w, 0, BTC_MSG_GETHEADERS), true);
    timer(&w, 1, 50);
    u_assert_int_eq(w.node[0]->state, NODE_CONNECTED | NODE_HEADERSYNC);
    timer(&w, 1, 70);
    u_assert_int_eq(w.node[0]->state, NODE_ERRORED | NODE_TIMEOUT | NODE_DISCONNECTED);
    u_assert_int_eq(asks_for(&w, 1, BTC_MSG_GETHEADERS), true);
    receive_headers(&w, 1, 1, w.height);

    /* the same with blocks: it sends one of three */
    u_assert_int_eq(asks_for(&w, 1, BTC_MSG_GETBLOCKS), true);
    receive_inv(&w, 1, w.height - 2, w.height);
    u_assert_int_eq(asks_for_blocks(&w, 1, w.height - 2, w.height), true);
    w.client->last_request_time -= 50;
    receive_blocks(&w, 1, w.height - 2, w.height - 2); /* starts the time again */
    timer(&w, 2, 110);
    u_assert_int_eq(w.node[1]->state, NODE_CONNECTED | NODE_BLOCKSYNC);
    timer(&w, 2, 130);
    u_assert_int_eq(w.node[1]->state, NODE_ERRORED | NODE_TIMEOUT | NODE_DISCONNECTED);
    u_assert_int_eq(asks_for(&w, 2, BTC_MSG_GETBLOCKS), true);
    receive_inv(&w, 2, w.height - 1, w.height);
    u_assert_int_eq(asks_for_blocks(&w, 2, w.height - 1, w.height), true);
    receive_blocks(&w, 2, w.height - 1, w.height);
    u_assert_int_eq(w.completed, 1);

    /* nothing was requested, so there is no timeout */
    timer(&w, 2, 1000);
    u_assert_int_eq(w.node[2]->state, NODE_CONNECTED);
    u_assert_int_eq(w.blocks, 3);
    u_assert_int_eq(w.wrong, 0);
    world_stop(&w);
}

/* the connection ends in the middle of the download */
void test_spv_disconnect(void)
{
    world w;
    world_start(&w, OLD_BLOCKS + 3);
    add_node(&w, w.height);
    add_node(&w, w.height);
    u_assert_int_eq(asks_for(&w, 0, BTC_MSG_GETHEADERS), true);
    receive_headers(&w, 0, 1, w.height);
    u_assert_int_eq(asks_for(&w, 0, BTC_MSG_GETBLOCKS), true);
    receive_inv(&w, 0, w.height - 2, w.height);
    btc_node_disconnect(w.node[0]);
    timer(&w, 1, 10);
    u_assert_int_eq(asks_for(&w, 1, BTC_MSG_GETBLOCKS), true);
    receive_inv(&w, 1, w.height - 2, w.height);
    u_assert_int_eq(asks_for_blocks(&w, 1, w.height - 2, w.height), true);

    /* a callback does it: the application still gets the rest of this block */
    const test_block* block = w.chain[w.height - 2];
    u_assert_int_eq(block->tx_count > 1, true);
    w.disconnect = w.node[1];
    u_assert_int_eq(receive_block(&w, 1, block), false);
    u_assert_int_eq(w.txs, (int)block->tx_count);
    u_assert_int_eq(w.wrong, 0);
    world_stop(&w);

    /* everything ends as soon as the sync is completed */
    world_start(&w, 5);
    w.stop = true;
    add_node(&w, w.height);
    u_assert_int_eq(receive_headers(&w, 0, 1, 5), false);
    u_assert_int_eq(w.completed, 1);
    world_stop(&w);
}

/* the last node could hide new blocks, so two of them have to agree. Except if there is only one */
void test_spv_completed(void)
{
    world w;
    world_start(&w, 5);
    btc_node* pending = btc_node_new();
    btc_node_group_add_node(w.client->nodegroup, pending);
    pending->state = NODE_CONNECTING;
    add_node(&w, 5);
    receive_headers(&w, 0, 1, 5);
    u_assert_int_eq(tip_height(&w), 5);
    u_assert_int_eq(w.completed, 0);
    add_node(&w, 4); /* doesn't have the last block yet, but it doesn't have more either */
    u_assert_int_eq(w.completed, 1);
    world_stop(&w);

    world_start(&w, 5);
    pending = btc_node_new();
    btc_node_group_add_node(w.client->nodegroup, pending);
    pending->state = NODE_CONNECTING;
    add_node(&w, 0);
    u_assert_int_eq(w.completed, 0);
    pending->state = NODE_ERRORED | NODE_DISCONNECTED;
    timer(&w, 0, 10);
    u_assert_int_eq(w.completed, 1);
    world_stop(&w);

    /* the second node has more */
    world_start(&w, 5);
    add_node(&w, 3);
    add_node(&w, 5);
    receive_headers(&w, 0, 1, 3);
    u_assert_int_eq(w.completed, 0);
    u_assert_int_eq(asks_for(&w, 1, BTC_MSG_GETHEADERS), true);
    receive_headers(&w, 1, 4, 5);
    u_assert_int_eq(w.completed, 1);
    world_stop(&w);
}

/* a node announces a block whose parent we don't have */
void test_spv_missed_block(void)
{
    world w;
    world_start(&w, OLD_BLOCKS + 5);
    add_node(&w, OLD_BLOCKS + 2);
    sync_up_to(&w, 0, OLD_BLOCKS + 2);
    receive_inv(&w, 0, w.height, w.height);
    u_assert_int_eq(asks_for_blocks(&w, 0, w.height, w.height), true);
    receive_blocks(&w, 0, w.height, w.height);
    u_assert_int_eq(w.blocks, 2);
    u_assert_int_eq(asks_for(&w, 0, BTC_MSG_GETBLOCKS), true);
    receive_inv(&w, 0, w.height - 2, w.height);
    u_assert_int_eq(asks_for_blocks(&w, 0, w.height - 2, w.height), true);
    receive_blocks(&w, 0, w.height - 2, w.height);
    u_assert_int_eq(w.blocks, 5);
    u_assert_int_eq(w.wrong, 0);
    world_stop(&w);

    /* it has a different chain: don't download the same blocks forever */
    world_start(&w, OLD_BLOCKS + 5);
    add_node(&w, w.height);
    receive_headers(&w, 0, 1, w.height);
    receive_inv(&w, 0, w.height - 1, w.height); /* without the first ones */
    receive_block(&w, 0, w.chain[w.height - 1]);
    u_assert_int_eq(w.node[0]->state, NODE_ERRORED | NODE_DISCONNECTED);
    u_assert_int_eq(w.blocks, 0);
    world_stop(&w);
}

/* the time of this block is only valid later */
void test_spv_block_from_the_future(void)
{
    world w;
    world_start(&w, OLD_BLOCKS + 2);
    test_block_free(w.chain[w.height]);
    w.chain[w.height] = test_block_new(&w.chain[w.height - 1]->header, (uint32_t)time(NULL) + 3 * 60 * 60, (uint32_t)w.height, 1);
    add_node(&w, w.height);
    u_assert_int_eq(asks_for(&w, 0, BTC_MSG_GETHEADERS), true);
    receive_headers(&w, 0, 1, w.height);
    u_assert_int_eq(asks_for(&w, 0, BTC_MSG_GETBLOCKS), true);
    receive_inv(&w, 0, w.height - 1, w.height);
    u_assert_int_eq(asks_for_blocks(&w, 0, w.height - 1, w.height), true);
    receive_blocks(&w, 0, w.height - 1, w.height);
    u_assert_int_eq(tip_height(&w), w.height - 1);
    u_assert_int_eq(w.blocks, 1);
    u_assert_int_eq(w.node[0]->state, NODE_CONNECTED); /* maybe our clock is wrong */
    u_assert_str_eq(sent(&w, 0), "");
    world_stop(&w);
}

void test_spv_reorganization(void)
{
    world w;
    world_start(&w, OLD_BLOCKS + 3);
    add_node(&w, w.height);
    sync_up_to(&w, 0, w.height);

    /* replaces the last two blocks */
    test_block* fork[3];
    fork[0] = new_block(&w.chain[w.height - 2]->header, w.height - 1, 1, 2);
    fork[1] = new_block(&fork[0]->header, w.height, 1, 2);
    fork[2] = new_block(&fork[1]->header, w.height + 1, 1, 2);
    cstring* inv = cstr_new_sz(200);
    ser_varlen(inv, 3);
    for (int i = 0; i < 3; i++)
        add_inv(inv, BTC_INV_TYPE_BLOCK, fork[i]->hash);
    receive(&w, 0, BTC_MSG_INV, inv->str, inv->len);
    cstr_free(inv, true);
    u_assert_str_eq(sent(&w, 0), BTC_MSG_GETDATA);
    for (int i = 0; i < 3; i++) {
        const btc_blockindex* tip = w.client->headers_db->getchaintip(w.client->headers_db_ctx);
        u_assert_mem_eq(tip->hash, w.chain[w.height]->hash, sizeof(uint256));
        receive_block(&w, 0, fork[i]);
    }
    const btc_blockindex* tip = w.client->headers_db->getchaintip(w.client->headers_db_ctx);
    u_assert_mem_eq(tip->hash, fork[2]->hash, sizeof(uint256));
    u_assert_int_eq(tip->height, w.height + 1);
    u_assert_int_eq(w.blocks, 6);
    u_assert_int_eq(w.wrong, 0);
    for (int i = 0; i < 3; i++)
        test_block_free(fork[i]);
    world_stop(&w);
}

/* the main chain starts at the last checkpoint that is old enough */
void test_spv_checkpoint(void)
{
    const size_t count = sizeof(btc_mainnet_checkpoint_array) / sizeof(btc_mainnet_checkpoint_array[0]);
    const btc_checkpoint* checkpoints = btc_mainnet_checkpoint_array;
    const struct {
        uint64_t oldest_item;
        bool use_checkpoints;
        uint32_t height;
    } tests[] = {
        {(uint64_t)time(NULL), true, checkpoints[count - 1].height},
        {(uint64_t)time(NULL), false, 0},
        {checkpoints[5].timestamp + 7200, true, checkpoints[4].height},
        {checkpoints[5].timestamp + 7201, true, checkpoints[5].height},
        {checkpoints[1].timestamp, true, 0},
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        btc_spv_client* client = btc_spv_client_new(&btc_chainparams_main, false, true);
        const bool by_default = client->use_checkpoints;
        client->oldest_item_of_interest = tests[i].oldest_item;
        client->use_checkpoints = tests[i].use_checkpoints;
        btc_net_spv_request_headers(client);
        const uint32_t height = client->headers_db->getchaintip(client->headers_db_ctx)->height;
        btc_spv_client_free(client);
        u_assert_int_eq(by_default, true);
        u_assert_int_eq(height, tests[i].height);
    }
}
