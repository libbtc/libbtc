/*

 The MIT License (MIT)

 Copyright (c) 2016 Jonas Schnelli

 Permission is hereby granted, free of charge, to any person obtaining
 a copy of this software and associated documentation files (the "Software"),
 to deal in the Software without restriction, including without limitation
 the rights to use, copy, modify, merge, publish, distribute, sublicense,
 and/or sell copies of the Software, and to permit persons to whom the
 Software is furnished to do so, subject to the following conditions:

 The above copyright notice and this permission notice shall be included
 in all copies or substantial portions of the Software.

 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
 OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 OTHER DEALINGS IN THE SOFTWARE.

*/

#include <btc/netspv.h>

#include <inttypes.h>
#include <string.h>
#include <time.h>

#include <btc/block.h>
#include <btc/buffer.h>
#include <btc/cstr.h>
#include <btc/hash.h>
#include <btc/headersdb_file.h>
#include <btc/memory.h>
#include <btc/protocol.h>
#include <btc/serialize.h>
#include <btc/utils.h>
#include <btc/validation.h>

/* a node that doesn't answer for this time is replaced. A block can have 4 MB */
static const unsigned int HEADERS_MAX_RESPONSE_TIME = 60;
static const unsigned int BLOCK_MAX_RESPONSE_TIME = 120;
static const unsigned int MIN_TIME_DELTA_FOR_STATE_CHECK = 5;
/* The time in a block can be wrong. So we scan the blocks from 2 hours before the oldest item, like the wallet of
   Bitcoin Core */
static const uint64_t SCAN_START_GAP_S = 2 * 60 * 60;
/* two nodes have to agree that there are no more blocks, if we have more than one */
static const unsigned int COMPLETED_WHEN_NUM_NODES_AT_SAME_HEIGHT = 2;
/* also the maximum in the answer to a getblocks message */
static const size_t MAX_REQUESTED_BLOCKS = 500;
/* one input, one output and no scripts */
static const size_t MIN_TX_SIZE = 60;
static const size_t INV_ITEM_SIZE = 36;
static const size_t BLOCK_HEADER_SIZE = 80;

static bool btc_net_spv_node_timer_callback(btc_node* node, uint64_t* now);
static void btc_net_spv_post_cmd(btc_node* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf);
static void btc_net_spv_node_handshake_done(btc_node* node);

/* =================================== */
/* CLIENT */
/* =================================== */

btc_spv_client* btc_spv_client_new(const btc_chainparams* params, bool debug, bool headers_memonly)
{
    btc_node_group* group = btc_node_group_new(params);
    if (!group)
        return NULL;

    btc_spv_client* client = btc_calloc(1, sizeof(*client));
    client->nodegroup = group;
    client->chainparams = group->chainparams;
    client->oldest_item_of_interest = time(NULL) - 5 * 60;
    client->stateflags = SPV_HEADER_SYNC_FLAG;
    client->use_checkpoints = client->chainparams == &btc_chainparams_main;
    client->requested_blocks = vector_new(1, btc_free);

    group->ctx = client;
    group->desired_amount_connected_nodes = 3; /* TODO */
    group->postcmd_cb = btc_net_spv_post_cmd;
    group->handshake_done_cb = btc_net_spv_node_handshake_done;
    group->periodic_timer_cb = btc_net_spv_node_timer_callback;
    if (debug)
        group->log_write_cb = net_write_log_printf;

    client->headers_db = &btc_headers_db_interface_file;
    client->headers_db_ctx = client->headers_db->init(client->chainparams, headers_memonly);
    return client;
}

void btc_spv_client_free(btc_spv_client* client)
{
    if (!client)
        return;
    btc_node_group_free(client->nodegroup);
    client->headers_db->free(client->headers_db_ctx);
    vector_free(client->requested_blocks, true);
    btc_free(client);
}

bool btc_spv_client_load(btc_spv_client* client, const char* file_path)
{
    return client && client->headers_db->load(client->headers_db_ctx, file_path);
}

bool btc_spv_client_discover_peers(btc_spv_client* client, const char* ips)
{
    return btc_node_group_add_peers_by_ip_or_seed(client->nodegroup, ips);
}

void btc_spv_client_runloop(btc_spv_client* client)
{
    btc_node_group_connect_next_nodes(client->nodegroup);
    btc_node_group_event_loop(client->nodegroup);
}

static btc_blockindex* chain_tip(btc_spv_client* client)
{
    return client->headers_db->getchaintip(client->headers_db_ctx);
}

/* blocks with a later timestamp have to be downloaded */
static uint64_t scan_start_time(const btc_spv_client* client)
{
    return client->oldest_item_of_interest > SCAN_START_GAP_S ? client->oldest_item_of_interest - SCAN_START_GAP_S : 0;
}

static bool is_downloading_blocks(const btc_spv_client* client)
{
    return (client->stateflags & SPV_FULLBLOCK_SYNC_FLAG) != 0;
}

/* =================================== */
/* CHOICE OF THE NODE */
/* =================================== */

static bool is_ready(const btc_node* node)
{
    return (node->state & NODE_CONNECTED) != 0 && node->version_handshake;
}

static bool has_announced_block(btc_spv_client* client, const btc_node* node)
{
    static const uint256 none = {0};
    return memcmp(node->announced_block, none, sizeof(none)) != 0 &&
           !client->headers_db->find(client->headers_db_ctx, node->announced_block);
}

static void forget_announced_block(btc_spv_client* client, const uint256 hash)
{
    for (size_t i = 0; i < client->nodegroup->nodes->len; i++) {
        btc_node* node = vector_idx(client->nodegroup->nodes, i);
        if (memcmp(node->announced_block, hash, sizeof(uint256)) == 0)
            memset(node->announced_block, 0, sizeof(uint256));
    }
}

/* The node doesn't have what it has claimed. Without this, it would be asked again and again */
static void set_nothing_new(btc_spv_client* client, btc_node* node)
{
    const uint32_t height = chain_tip(client)->height;
    if (node->bestknownheight > height)
        node->bestknownheight = height;
    memset(node->announced_block, 0, sizeof(uint256));
}

static void start_request(btc_spv_client* client, btc_node* node, uint32_t state)
{
    client->sync_node = node;
    client->last_request_time = time(NULL);
    node->state |= state;
}

/* the node has sent everything, or it won't do it any more */
static void end_request(btc_spv_client* client)
{
    if (client->sync_node)
        client->sync_node->state &= ~(uint32_t)(NODE_HEADERSYNC | NODE_BLOCKSYNC);
    client->sync_node = NULL;
    vector_resize(client->requested_blocks, 0);
}

/* try a different node, this one violates the protocol */
static void misbehave(btc_spv_client* client, btc_node* node, const char* reason)
{
    client->nodegroup->log_write_cb("Node %d: %s\n", node->nodeid, reason);
    if (client->sync_node == node)
        end_request(client);
    btc_node_missbehave(node);
    btc_net_spv_request_headers(client);
}

/* try a different node, this one is useless for us. But that isn't necessarily its fault */
static void replace_node(btc_spv_client* client, btc_node* node, uint32_t state, const char* reason)
{
    client->nodegroup->log_write_cb("Node %d: %s\n", node->nodeid, reason);
    if (client->sync_node == node)
        end_request(client);
    node->state |= NODE_ERRORED | state;
    btc_node_connection_state_changed(node);
    btc_net_spv_request_headers(client);
}

/* =================================== */
/* REQUESTS */
/* =================================== */

static void send_message(btc_node* node, const char* command, const cstring* payload)
{
    cstring* msg = btc_p2p_message_new(node->nodegroup->chainparams->netmagic, command, payload->str, (uint32_t)payload->len);
    btc_node_send(node, msg);
    cstr_free(msg, true);
}

/* nobody is interested in old blocks, so don't start at the genesis block */
static void start_at_checkpoint(btc_spv_client* client)
{
    if (!client->use_checkpoints || client->chainparams != &btc_chainparams_main || chain_tip(client)->height != 0)
        return;
    /* the first one is the genesis block */
    for (size_t i = sizeof(btc_mainnet_checkpoint_array) / sizeof(btc_mainnet_checkpoint_array[0]) - 1; i > 0; i--) {
        const btc_checkpoint* checkpoint = &btc_mainnet_checkpoint_array[i];
        if (checkpoint->timestamp < scan_start_time(client) && client->headers_db->set_checkpoint_start(client->headers_db_ctx, checkpoint)) {
            client->nodegroup->log_write_cb("Start at the checkpoint with height %" PRIu32 "\n", checkpoint->height);
            return;
        }
    }
}

/* ask for what comes after our best chain. The answer to getblocks is an inv message */
static void request_next(btc_spv_client* client, btc_node* node)
{
    const bool blocks = is_downloading_blocks(client);
    vector* locator = vector_new(1, btc_free);
    cstring* payload = cstr_new_sz(1024);
    client->headers_db->fill_blocklocator_tip(client->headers_db_ctx, locator);
    btc_p2p_msg_getheaders(locator, NULL, payload);
    start_request(client, node, blocks ? NODE_BLOCKSYNC : NODE_HEADERSYNC);
    client->requested_by_locator = true;
    send_message(node, blocks ? BTC_MSG_GETBLOCKS : BTC_MSG_GETHEADERS, payload);
    cstr_free(payload, true);
    vector_free(locator, true);
}

static void request_blocks(btc_node* node, const vector* hashes)
{
    cstring* payload = cstr_new_sz(9 + hashes->len * INV_ITEM_SIZE);
    ser_varlen(payload, (uint32_t)hashes->len);
    for (size_t i = 0; i < hashes->len; i++) {
        btc_p2p_inv_msg item;
        btc_p2p_msg_inv_init(&item, BTC_INV_TYPE_BLOCK, vector_idx(hashes, i));
        btc_p2p_msg_inv_ser(&item, payload);
    }
    node->nodegroup->log_write_cb("Requesting %u blocks from node %d\n", (unsigned int)hashes->len, node->nodeid);
    send_message(node, BTC_MSG_GETDATA, payload);
    cstr_free(payload, true);
}

/* called if no node has more blocks than we do */
static void check_completed(btc_spv_client* client)
{
    unsigned int agree = 0;
    unsigned int undecided = 0;
    if (client->called_sync_completed)
        return;
    for (size_t i = 0; i < client->nodegroup->nodes->len; i++) {
        const btc_node* node = vector_idx(client->nodegroup->nodes, i);
        if (is_ready(node))
            agree++;
        else if ((node->state & (NODE_CONNECTED | NODE_CONNECTING)) != 0)
            undecided++;
    }
    if (agree == 0 || (agree < COMPLETED_WHEN_NUM_NODES_AT_SAME_HEIGHT && undecided > 0))
        return;
    client->called_sync_completed = true;
    if (client->sync_completed)
        client->sync_completed(client);
}

bool btc_net_spv_request_headers(btc_spv_client* client)
{
    if (client->sync_node) {
        if (is_ready(client->sync_node))
            return true;
        end_request(client); /* the connection has ended */
    }

    start_at_checkpoint(client);
    if (chain_tip(client)->header.timestamp > scan_start_time(client))
        client->stateflags = SPV_FULLBLOCK_SYNC_FLAG;

    for (size_t i = 0; i < client->nodegroup->nodes->len; i++) {
        btc_node* node = vector_idx(client->nodegroup->nodes, i);
        if (is_ready(node) && (node->bestknownheight > chain_tip(client)->height || has_announced_block(client, node))) {
            request_next(client, node);
            return true;
        }
    }
    check_completed(client);
    return false;
}

static void check_timeout(btc_spv_client* client, uint64_t now)
{
    const unsigned int max_time = is_downloading_blocks(client) ? BLOCK_MAX_RESPONSE_TIME : HEADERS_MAX_RESPONSE_TIME;
    if (client->sync_node && is_ready(client->sync_node) && client->last_request_time + max_time < now)
        replace_node(client, client->sync_node, NODE_TIMEOUT, "no answer in time");
}

static bool btc_net_spv_node_timer_callback(btc_node* node, uint64_t* now)
{
    btc_spv_client* client = (btc_spv_client*)node->nodegroup->ctx;

    /* do a state check only every <n> seconds */
    if (client->last_statecheck_time + MIN_TIME_DELTA_FOR_STATE_CHECK < *now) {
        client->last_statecheck_time = *now;
        check_timeout(client, *now);
        btc_net_spv_request_headers(client);
    }

    /* return true = run internal timer logic (ping, disconnect-timeout, etc.) */
    return true;
}

static void btc_net_spv_node_handshake_done(btc_node* node)
{
    btc_net_spv_request_headers((btc_spv_client*)node->nodegroup->ctx);
}

/* =================================== */
/* ANSWERS */
/* =================================== */

static size_t find_requested_block(const btc_spv_client* client, const uint256 hash)
{
    size_t i = 0;
    while (i < client->requested_blocks->len && memcmp(vector_idx(client->requested_blocks, i), hash, sizeof(uint256)) != 0)
        i++;
    return i;
}

/* a list of blocks: the answer to getblocks, or the announcement of a new one */
static void handle_inv(btc_spv_client* client, btc_node* node, struct const_buffer* buf)
{
    uint32_t count;
    if (!deser_varlen(&count, buf) || count > BTC_MAX_INV_SIZE || buf->len != count * INV_ITEM_SIZE) {
        misbehave(client, node, "invalid inv message");
        return;
    }

    /* the answer to getblocks has to come before anything else can be requested */
    const bool is_free = !client->sync_node || (client->sync_node == node && client->requested_blocks->len == 0);
    const bool can_request = is_downloading_blocks(client) && is_free;
    const bool is_answer = client->sync_node == node && can_request;
    bool any_block = false;
    vector* wanted = client->requested_blocks;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t type;
        uint256 hash;
        deser_u32(&type, buf);
        deser_u256(hash, buf);
        if (type != BTC_INV_TYPE_BLOCK)
            continue;
        any_block = true;
        if (client->headers_db->find(client->headers_db_ctx, hash))
            continue;
        if (!can_request) {
            memcpy(node->announced_block, hash, sizeof(hash)); /* later */
        } else if (wanted->len < MAX_REQUESTED_BLOCKS && find_requested_block(client, hash) == wanted->len) {
            uint8_t* copy = btc_malloc(sizeof(uint256));
            memcpy(copy, hash, sizeof(uint256));
            vector_add(wanted, copy);
        }
    }
    if (!any_block)
        return; /* only transactions */

    if (can_request && wanted->len > 0) {
        start_request(client, node, NODE_BLOCKSYNC);
        client->requested_by_locator = is_answer;
        request_blocks(node, wanted);
        return;
    }
    if (is_answer) {
        end_request(client);
        set_nothing_new(client, node);
    }
    btc_net_spv_request_headers(client);
}

/* the header of a node can't be used, neither can anything after it */
static void handle_refused_header(btc_spv_client* client, btc_node* node, enum btc_headers_db_result result)
{
    switch (result) {
    case BTC_HEADER_NO_PARENT:
        replace_node(client, node, 0, "its chain has nothing in common with our last headers");
        break;
    case BTC_HEADER_POSTPONED:
        client->nodegroup->log_write_cb("Can't use a header of node %d yet, is the time of this computer correct?\n", node->nodeid);
        end_request(client);
        set_nothing_new(client, node);
        btc_net_spv_request_headers(client);
        break;
    default:
        misbehave(client, node, "invalid header");
        break;
    }
}

static void commit_headers(btc_spv_client* client)
{
    if (!client->headers_db->commit(client->headers_db_ctx))
        client->nodegroup->log_write_cb("Can't write the headers to the disk, the new ones will be lost\n");
}

static void handle_headers(btc_spv_client* client, btc_node* node, struct const_buffer* buf)
{
    if (client->sync_node != node || (node->state & NODE_HEADERSYNC) == 0) {
        client->nodegroup->log_write_cb("Ignoring headers of node %d that weren't requested\n", node->nodeid);
        return;
    }

    /* each header has 80 bytes, and the amount of transactions, which is always 0 */
    uint32_t count;
    if (!deser_varlen(&count, buf) || count > MAX_HEADERS_RESULTS || buf->len != count * (BLOCK_HEADER_SIZE + 1)) {
        misbehave(client, node, "invalid headers message");
        return;
    }
    client->nodegroup->log_write_cb("Got %" PRIu32 " headers from node %d\n", count, node->nodeid);

    const uint32_t old_height = chain_tip(client)->height;
    uint32_t last_height = old_height; /* of the node */
    enum btc_headers_db_result result = BTC_HEADER_KNOWN;
    for (uint32_t i = 0; i < count; i++) {
        btc_block_header header;
        btc_blockindex* index = NULL;
        uint8_t tx_count;
        btc_block_header_deserialize(&header, buf);
        deser_bytes(&tx_count, buf, 1);
        const bool needs_block = header.timestamp > scan_start_time(client);
        if (tx_count != 0)
            result = BTC_HEADER_INVALID;
        else if (needs_block)
            result = client->headers_db->check_hdr(client->headers_db_ctx, &header);
        else
            result = client->headers_db->connect_hdr(client->headers_db_ctx, &header, &index);
        /* only the first one can start somewhere else */
        if (result == BTC_HEADER_NO_PARENT && i > 0)
            result = BTC_HEADER_INVALID;
        if (result != BTC_HEADER_CONNECTED && result != BTC_HEADER_KNOWN)
            break;
        if (needs_block && result == BTC_HEADER_CONNECTED) {
            /* from here on we need the complete blocks, which contain the headers */
            client->nodegroup->log_write_cb("Start loading blocks after height %" PRIu32 "\n", chain_tip(client)->height);
            client->stateflags = SPV_FULLBLOCK_SYNC_FLAG;
            break;
        }
        if (index)
            last_height = index->height;
        if (result == BTC_HEADER_CONNECTED && client->header_connected)
            client->header_connected(client);
    }
    commit_headers(client);

    btc_blockindex* tip = chain_tip(client);
    client->nodegroup->log_write_cb("Chaintip at height %" PRIu32 "\n", tip->height);
    if (result != BTC_HEADER_CONNECTED && result != BTC_HEADER_KNOWN) {
        handle_refused_header(client, node, result);
        return;
    }

    end_request(client);
    if (!is_downloading_blocks(client)) {
        /* A full message means that there are more. This has to end at some point, so it only counts if we
           have a longer chain now */
        if (count == MAX_HEADERS_RESULTS && tip->height > old_height) {
            if (node->bestknownheight <= last_height)
                node->bestknownheight = last_height + 1;
        } else {
            set_nothing_new(client, node);
        }
    }

    /* call the header message processed callback and allow canceling the further logic commands */
    if (client->header_message_processed && !client->header_message_processed(client, node, tip))
        return;
    btc_net_spv_request_headers(client);
}

/* Check the transactions of a block before anything is done with them. buf starts after the header.
   txs_out are the transactions, without the count */
static bool check_transactions(const btc_block_header* header, struct const_buffer buf, uint32_t* count_out, struct const_buffer* txs_out)
{
    if (!deser_varlen(count_out, &buf) || *count_out == 0 || *count_out > buf.len / MIN_TX_SIZE)
        return false;
    *txs_out = buf;

    uint256* hashes = btc_malloc(*count_out * sizeof(uint256));
    bool valid = true;
    for (uint32_t i = 0; i < *count_out && valid; i++) {
        size_t size = 0;
        btc_tx* tx = btc_tx_new();
        /* the first transaction creates the new coins, and no other one */
        valid = btc_tx_deserialize(buf.p, buf.len, tx, &size, true) && deser_skip(&buf, size) &&
                btc_tx_is_coinbase(tx) == (i == 0);
        if (valid)
            btc_tx_hash(tx, hashes[i]);
        btc_tx_free(tx);
    }

    uint256 root;
    valid = valid && buf.len == 0 && btc_merkle_root(hashes, *count_out, root) && memcmp(root, header->merkle_root, sizeof(root)) == 0;
    btc_free(hashes);
    return valid;
}

static void report_block(btc_spv_client* client, btc_node* node, btc_blockindex* index, struct const_buffer txs, uint32_t count, size_t size)
{
    if (client->header_connected)
        client->header_connected(client);
    if (client->block_connected)
        client->block_connected(client, node, index, count, size);
    if (!client->sync_transaction)
        return;
    for (uint32_t i = 0; i < count; i++) {
        size_t tx_size = 0;
        btc_tx* tx = btc_tx_new();
        btc_tx_deserialize(txs.p, txs.len, tx, &tx_size, true); /* has worked before */
        deser_skip(&txs, tx_size);
        client->sync_transaction(client->sync_transaction_ctx, tx, i, index);
        btc_tx_free(tx);
    }
}

static void handle_block(btc_spv_client* client, btc_node* node, struct const_buffer* buf)
{
    const size_t size = buf->len;
    btc_block_header header;
    uint256 hash;
    if (!btc_block_header_deserialize(&header, buf)) {
        misbehave(client, node, "invalid block message");
        return;
    }
    btc_block_header_hash(&header, hash);
    const size_t position = client->sync_node == node ? find_requested_block(client, hash) : 0;
    if (client->sync_node != node || position == client->requested_blocks->len) {
        client->nodegroup->log_write_cb("Ignoring a block of node %d that wasn't requested\n", node->nodeid);
        return;
    }
    vector_remove_idx(client->requested_blocks, position);
    client->last_request_time = time(NULL);

    uint32_t tx_count;
    struct const_buffer txs;
    if (!check_transactions(&header, *buf, &tx_count, &txs)) {
        misbehave(client, node, "the transactions of a block don't match its header");
        return;
    }

    btc_blockindex* index;
    const enum btc_headers_db_result result = client->headers_db->connect_hdr(client->headers_db_ctx, &header, &index);
    if (result == BTC_HEADER_NO_PARENT && !client->requested_by_locator) {
        /* It has announced this block, but we have missed the one before. Ask for everything that is missing */
        client->nodegroup->log_write_cb("Node %d has more new blocks\n", node->nodeid);
        end_request(client);
        request_next(client, node);
        return;
    }
    if (result != BTC_HEADER_CONNECTED && result != BTC_HEADER_KNOWN) {
        handle_refused_header(client, node, result);
        return;
    }

    if (node->bestknownheight < index->height)
        node->bestknownheight = index->height;
    forget_announced_block(client, hash);
    if (result == BTC_HEADER_CONNECTED) {
        report_block(client, node, index, txs, tx_count, size);
        /* not earlier, otherwise a crash could make us skip the transactions */
        commit_headers(client);
    }
    if (client->sync_node == node && client->requested_blocks->len == 0) {
        end_request(client);
        btc_net_spv_request_headers(client);
    }
}

static void btc_net_spv_post_cmd(btc_node* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf)
{
    btc_spv_client* client = (btc_spv_client*)node->nodegroup->ctx;
    if (strcmp(hdr->command, BTC_MSG_INV) == 0)
        handle_inv(client, node, buf);
    else if (strcmp(hdr->command, BTC_MSG_HEADERS) == 0)
        handle_headers(client, node, buf);
    else if (strcmp(hdr->command, BTC_MSG_BLOCK) == 0)
        handle_block(client, node, buf);
}
