/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/blockscan.h>

#include <string.h>
#include <time.h>

#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/protocol.h>

#include "net_utils.h"

/* Blocks are requested up to this distance from the next one that is passed on. It limits the memory, and how much
   the other nodes can do while one of them is slow */
#define WINDOW_SIZE 16
#define NODES 4
#define MAX_REQUESTS_PER_NODE (WINDOW_SIZE / NODES)

static const size_t BLOCK_HEADER_SIZE = 80;
/* a node that hasn't sent any block for this time is replaced. A block can have 4 MB */
static const uint64_t MAX_RESPONSE_TIME_S = 120;
/* The same, but if the others have nothing to do, because they wait for the block of this node. The time doubles
   with each replaced node: maybe it is our own connection that is slow. It gets shorter again with each block */
static const uint64_t MIN_STALL_TIME_S = 15;
/* a node could claim that a block doesn't exist, so ask others too */
static const int MAX_NOT_FOUND = 3;

/* a block in the window */
typedef struct {
    btc_node* node; /* that was asked for it, or NULL */
    uint64_t time;  /* of the request, or of the last block that the node has sent since then */
    uint8_t ping_nonce[8];
    int not_found;    /* number of nodes that don't have it */
    btc_block* block; /* NULL until it has arrived */
} scan_slot;

struct btc_block_scanner_ {
    btc_node_group* nodegroup;
    const btc_chain_entry* blocks;
    size_t count;
    btc_block_scanner_cb callback;
    void* ctx;

    size_t next; /* the callback was called for all blocks before this one */
    scan_slot window[WINDOW_SIZE]; /* the block at a position is in window[position % WINDOW_SIZE] */
    uint64_t stall_time;
    bool finished;
    enum btc_scan_result result;
};

static size_t window_end(const btc_block_scanner* scanner)
{
    return scanner->count - scanner->next < WINDOW_SIZE ? scanner->count : scanner->next + WINDOW_SIZE;
}

static scan_slot* slot_at(btc_block_scanner* scanner, size_t position)
{
    return &scanner->window[position % WINDOW_SIZE];
}

static void finish(btc_block_scanner* scanner, enum btc_scan_result result)
{
    scanner->finished = true;
    scanner->result = result;
    btc_node_group_shutdown(scanner->nodegroup); /* this ends the event loop */
}

/* =================================== */
/* REQUESTS */
/* =================================== */

/* the node with the fewest requests, NULL if none can take another one. except is never chosen, it can be NULL */
static btc_node* choose_node(const btc_block_scanner* scanner, const btc_node* except)
{
    btc_node* best = NULL;
    int best_requests = MAX_REQUESTS_PER_NODE;
    const vector* nodes = scanner->nodegroup->nodes;
    for (size_t i = 0; i < nodes->len; i++) {
        btc_node* node = vector_idx(nodes, i);
        int requests = 0;
        if (node == except || !node_is_ready(node))
            continue;
        for (int j = 0; j < WINDOW_SIZE; j++)
            requests += scanner->window[j].node == node;
        if (requests < best_requests) {
            best = node;
            best_requests = requests;
        }
    }
    return best;
}

/* ask for all blocks in the window that nobody was asked for */
static void request_blocks(btc_block_scanner* scanner)
{
    for (size_t position = scanner->next; !scanner->finished && position < window_end(scanner); position++) {
        scan_slot* slot = slot_at(scanner, position);
        if (slot->node || slot->block)
            continue;
        btc_node* node = choose_node(scanner, NULL);
        if (!node)
            return;
        slot->node = node;
        slot->time = (uint64_t)time(NULL);
        node_request_block(node, scanner->blocks[position].hash, slot->ping_nonce);
    }
}

/* The node is useless for us, state is the reason. This calls on_state_changed, which asks other nodes */
static void replace_node(btc_block_scanner* scanner, btc_node* node, uint32_t state, const char* reason)
{
    scanner->nodegroup->log_write_cb("Node %d: %s\n", node->nodeid, reason);
    node->state |= state;
    btc_node_connection_state_changed(node);
}

static void check_timeout(btc_block_scanner* scanner, btc_node* node, uint64_t now)
{
    bool all_requested = true;
    for (size_t position = scanner->next; position < window_end(scanner); position++) {
        const scan_slot* slot = slot_at(scanner, position);
        if (slot->node == node && slot->time + MAX_RESPONSE_TIME_S < now) {
            replace_node(scanner, node, NODE_ERRORED | NODE_TIMEOUT, "no answer in time");
            return;
        }
        all_requested = all_requested && (slot->node || slot->block);
    }
    /* The others only wait if one of them could take another block. The node itself doesn't count: it can have
       less than it could take, and still be the only one */
    const scan_slot* slot = slot_at(scanner, scanner->next);
    const bool is_late = slot->node == node && slot->time + scanner->stall_time < now;
    if (all_requested && is_late && choose_node(scanner, node)) {
        scanner->stall_time = 2 * scanner->stall_time < MAX_RESPONSE_TIME_S ? 2 * scanner->stall_time : MAX_RESPONSE_TIME_S;
        replace_node(scanner, node, NODE_ERRORED | NODE_TIMEOUT, "the others wait for its block");
    }
}

/* =================================== */
/* ANSWERS */
/* =================================== */

/* call the callback for all blocks whose turn it is */
static void pass_on_blocks(btc_block_scanner* scanner)
{
    while (scanner->next < scanner->count && slot_at(scanner, scanner->next)->block) {
        scan_slot* slot = slot_at(scanner, scanner->next);
        btc_block* block = slot->block;
        memset(slot, 0, sizeof(*slot));
        const bool ok = scanner->callback(scanner->ctx, scanner->next, block);
        btc_block_free(block);
        scanner->next++;
        if (!ok) {
            finish(scanner, BTC_SCAN_STOPPED);
            return;
        }
    }
    if (scanner->next == scanner->count)
        finish(scanner, BTC_SCAN_OK);
    else
        request_blocks(scanner);
}

static void handle_block(btc_block_scanner* scanner, btc_node* node, const struct const_buffer* buf)
{
    uint256 hash;
    if (buf->len < BLOCK_HEADER_SIZE) {
        replace_node(scanner, node, NODE_MISBEHAVED, "invalid block message");
        return;
    }
    /* It doesn't matter who was asked for it. Nodes also send new blocks without a request */
    btc_hash(buf->p, BLOCK_HEADER_SIZE, hash);
    size_t position = scanner->next;
    while (position < window_end(scanner) && memcmp(scanner->blocks[position].hash, hash, sizeof(hash)) != 0)
        position++;
    if (position == window_end(scanner) || slot_at(scanner, position)->block)
        return;

    btc_block* block = btc_block_deserialize(buf->p, buf->len);
    if (!block) {
        replace_node(scanner, node, NODE_MISBEHAVED, "the transactions of the block don't match its header");
        return;
    }
    slot_at(scanner, position)->block = block;
    slot_at(scanner, position)->node = NULL;
    for (int i = 0; i < WINDOW_SIZE; i++) {
        if (scanner->window[i].node == node)
            scanner->window[i].time = (uint64_t)time(NULL);
    }
    if (scanner->stall_time > MIN_STALL_TIME_S)
        scanner->stall_time--;
    pass_on_blocks(scanner);
}

/* A node answers in the right order. So if the "pong" comes before the block, it doesn't have it */
static void handle_pong(btc_block_scanner* scanner, btc_node* node, const struct const_buffer* buf)
{
    for (int i = 0; i < WINDOW_SIZE; i++) {
        scan_slot* slot = &scanner->window[i];
        if (slot->node != node || buf->len != sizeof(slot->ping_nonce) || memcmp(buf->p, slot->ping_nonce, sizeof(slot->ping_nonce)) != 0)
            continue;
        if (++slot->not_found >= MAX_NOT_FOUND)
            finish(scanner, BTC_SCAN_NOT_FOUND);
        else
            replace_node(scanner, node, NODE_ERRORED, "doesn't have the block");
        return;
    }
}

static void on_message(btc_node* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf)
{
    btc_block_scanner* scanner = node->nodegroup->ctx;
    if (scanner->finished)
        return;
    if (strcmp(hdr->command, BTC_MSG_BLOCK) == 0)
        handle_block(scanner, node, buf);
    else if (strcmp(hdr->command, BTC_MSG_PONG) == 0)
        handle_pong(scanner, node, buf);
}

static void on_handshake_done(btc_node* node)
{
    request_blocks(node->nodegroup->ctx);
}

static void on_state_changed(btc_node* node)
{
    btc_block_scanner* scanner = node->nodegroup->ctx;
    for (int i = 0; i < WINDOW_SIZE; i++) {
        if (scanner->window[i].node == node && !node_is_ready(node))
            scanner->window[i].node = NULL;
    }
    request_blocks(scanner);
}

static bool on_timer(btc_node* node, uint64_t* now)
{
    btc_block_scanner* scanner = node->nodegroup->ctx;
    if (!scanner->finished && node_is_ready(node))
        check_timeout(scanner, node, *now);
    return true;
}

static bool should_connect_more(btc_node* node)
{
    return !((btc_block_scanner*)node->nodegroup->ctx)->finished;
}

/* =================================== */
/* INTERFACE */
/* =================================== */

btc_block_scanner* btc_block_scanner_new(const btc_chainparams* chain, bool debug)
{
    btc_node_group* group = btc_node_group_new(chain);
    if (!group)
        return NULL;
    btc_block_scanner* scanner = btc_calloc(1, sizeof(*scanner));
    scanner->nodegroup = group;
    scanner->stall_time = MIN_STALL_TIME_S;
    scanner->result = BTC_SCAN_NO_NODES;
    group->ctx = scanner;
    group->desired_amount_connected_nodes = NODES;
    group->postcmd_cb = on_message;
    group->handshake_done_cb = on_handshake_done;
    group->node_connection_state_changed_cb = on_state_changed;
    group->should_connect_to_more_nodes_cb = should_connect_more;
    group->periodic_timer_cb = on_timer;
    if (debug)
        group->log_write_cb = net_write_log_printf;
    return scanner;
}

void btc_block_scanner_free(btc_block_scanner* scanner)
{
    if (!scanner)
        return;
    btc_node_group_free(scanner->nodegroup);
    for (int i = 0; i < WINDOW_SIZE; i++)
        btc_block_free(scanner->window[i].block);
    btc_free(scanner);
}

btc_node_group* btc_block_scanner_get_nodegroup(btc_block_scanner* scanner)
{
    return scanner->nodegroup;
}

void btc_block_scanner_set_blocks(btc_block_scanner* scanner, const btc_chain_entry* blocks, size_t count, btc_block_scanner_cb callback, void* ctx)
{
    scanner->blocks = blocks;
    scanner->count = count;
    scanner->callback = callback;
    scanner->ctx = ctx;
}

enum btc_scan_result btc_block_scanner_run(btc_block_scanner* scanner)
{
    if (scanner->count == 0)
        return BTC_SCAN_OK;
    btc_node_group_connect_next_nodes(scanner->nodegroup);
    btc_node_group_event_loop(scanner->nodegroup);
    return scanner->result;
}

enum btc_scan_result btc_block_scanner_get_result(const btc_block_scanner* scanner)
{
    return scanner->result;
}
