/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Fuzz target for the network client, net.c, netspv.c and headersdb_file.c.
   The input is what two peers send to an SPV client on regtest: messages with
   their headers, one after the other. No sockets are used.

   A fuzzer can't calculate hashes, so this is done here before the client gets
   the input. Data that already contains the right hashes isn't changed:

   - The network and the checksum of each message are corrected. The checksum in
     the input tells how the message is sent instead, see enum options.
   - In a header, the hash of the previous block can be a number (see below):
     0 is the last header or block of the input, 1 the one before it, and so on.
     If the target or the nonce is 0, a valid one is used.
   - In a block, a merkle root of 0 is replaced by the right one.
   - In an inv message, the hash can be a number as well: 0 is the next block
     of the input, 1 the one after it, and so on.

   A number is a hash with a value in its first byte, and zeros in the others.

   The time is only used in a few places. An input has the same effect on every
   day, unless it contains a timestamp between now and the year 2106. */

#include <btc/block.h>
#include <btc/cstr.h>
#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/net.h>
#include <btc/netspv.h>
#include <btc/protocol.h>
#include <btc/serialize.h>
#include <btc/tx.h>
#include <btc/validation.h>

#include <string.h>
#include <time.h>

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>

#include "fuzz.h"

#define NODES 2
#define MAX_HASHES 512
#define EASY_BITS 0x207fffff
#define HEADER_SIZE 80
/* blocks after this time are downloaded */
#define SCAN_START 1400000000
/* longer than all timeouts */
#define LONG_TIME_S 600

/* flags in the first byte of the checksum. The second byte is the size of the pieces that arrive, 0 is everything */
enum options {
    OPTION_SECOND_NODE = (1 << 0), /* this peer sends the message */
    OPTION_UNCHANGED = (1 << 1),   /* don't correct the header, it is most likely invalid */
    OPTION_TIMEOUT = (1 << 2),     /* the peers have been silent for a long time before this message */
    OPTION_JOIN = (1 << 3),        /* the next message arrives together with this one, from the same peer */
};

typedef struct {
    btc_spv_client* client;
    btc_node* node[NODES];
    struct bufferevent* other_end[NODES];
    int completed;
    bool was_requested; /* the message that is processed at the moment is a block the client has asked for */

    /* the block that is reported at the moment */
    btc_blockindex* index;
    uint32_t tx_count;
    uint32_t next_tx;
    uint256 merkle_root;
    uint256* tx_hashes;
} world;

typedef struct {
    uint256 hash[MAX_HASHES];
    size_t position[MAX_HASHES]; /* of the message in the input */
    size_t count;
} hash_list;

/* =================================== */
/* CORRECTION OF THE INPUT */
/* =================================== */

/* returns false if the hash isn't a number */
static bool read_number(const uint8_t* hash, size_t* number_out)
{
    static const uint8_t zeros[31] = {0};
    *number_out = hash[0];
    return memcmp(hash + 1, zeros, sizeof(zeros)) == 0;
}

static void add_hash(hash_list* list, const uint256 hash, size_t position)
{
    if (list->count == MAX_HASHES)
        return;
    memcpy(list->hash[list->count], hash, sizeof(uint256));
    list->position[list->count++] = position;
}

/* headers starts with the genesis block, so it is never empty */
static void correct_header(uint8_t* raw, hash_list* headers, uint256 hash_out)
{
    btc_block_header header;
    struct const_buffer buf = {raw, HEADER_SIZE};
    size_t number;
    btc_block_header_deserialize(&header, &buf);
    if (read_number(header.prev_block, &number) && number < headers->count)
        memcpy(header.prev_block, headers->hash[headers->count - 1 - number], sizeof(uint256));
    if (header.bits == 0)
        header.bits = EASY_BITS;
    /* two attempts are enough on average */
    const bool search = header.nonce == 0 && header.bits == EASY_BITS;
    btc_block_header_hash(&header, hash_out);
    while (search && !btc_check_proof_of_work(hash_out, header.bits, &btc_chainparams_regtest)) {
        header.nonce++;
        btc_block_header_hash(&header, hash_out);
    }

    cstring* s = cstr_new_sz(HEADER_SIZE);
    btc_block_header_serialize(s, &header);
    memcpy(raw, s->str, HEADER_SIZE);
    cstr_free(s, true);
}

static void correct_headers(uint8_t* payload, size_t len, hash_list* headers, size_t position)
{
    struct const_buffer buf = {payload, len};
    uint32_t count;
    if (!deser_varlen(&count, &buf))
        return;
    uint8_t* raw = payload + (len - buf.len);
    for (size_t left = buf.len; count > 0 && left >= HEADER_SIZE + 1; count--, left -= HEADER_SIZE + 1, raw += HEADER_SIZE + 1) {
        uint256 hash;
        correct_header(raw, headers, hash);
        add_hash(headers, hash, position);
    }
}

/* the merkle root of a block, false if it can't be read */
static bool calculate_merkle_root(const uint8_t* payload, size_t len, uint256 root_out)
{
    struct const_buffer buf = {payload + HEADER_SIZE, len - HEADER_SIZE};
    uint32_t count;
    if (!deser_varlen(&count, &buf) || count == 0 || count > len)
        return false;
    uint256* hashes = btc_malloc(count * sizeof(uint256));
    uint32_t i = 0;
    for (; i < count; i++) {
        size_t size = 0;
        btc_tx* tx = btc_tx_new();
        const bool ok = btc_tx_deserialize(buf.p, buf.len, tx, &size, true) && deser_skip(&buf, size);
        if (ok)
            btc_tx_hash(tx, hashes[i]);
        btc_tx_free(tx);
        if (!ok)
            break;
    }
    if (i == count)
        btc_merkle_root(hashes, count, root_out); /* false is only a warning */
    btc_free(hashes);
    return i == count;
}

static void correct_block(uint8_t* payload, size_t len, hash_list* headers, hash_list* blocks, size_t position)
{
    static const uint256 none = {0};
    uint8_t* root = payload + 36;
    uint256 hash, right;
    if (len < HEADER_SIZE)
        return;
    if (memcmp(root, none, sizeof(none)) == 0 && calculate_merkle_root(payload, len, right))
        memcpy(root, right, sizeof(right));
    correct_header(payload, headers, hash);
    add_hash(headers, hash, position);
    add_hash(blocks, hash, position);
}

static void correct_inv(uint8_t* payload, size_t len, const hash_list* blocks, size_t position)
{
    struct const_buffer buf = {payload, len};
    uint32_t count;
    size_t next = 0;
    if (!deser_varlen(&count, &buf))
        return;
    while (next < blocks->count && blocks->position[next] < position)
        next++;
    uint8_t* raw = payload + (len - buf.len);
    for (size_t left = buf.len; count > 0 && left >= 36; count--, left -= 36, raw += 36) {
        size_t number;
        if (read_number(raw + 4, &number) && next + number < blocks->count)
            memcpy(raw + 4, blocks->hash[next + number], sizeof(uint256));
    }
}

/* the message at a position of the input, returns the size of its payload. It is less than in the header
   if the input ends before */
static size_t read_message(const cstring* input, size_t position, btc_p2p_msg_hdr* hdr)
{
    struct const_buffer buf = {input->str + position, input->len - position};
    btc_p2p_deser_msghdr(hdr, &buf);
    return hdr->data_len < buf.len ? hdr->data_len : buf.len;
}

static void correct_input(cstring* input)
{
    hash_list* headers = btc_calloc(1, sizeof(*headers));
    hash_list* blocks = btc_calloc(1, sizeof(*blocks));
    btc_p2p_msg_hdr hdr;
    add_hash(headers, btc_chainparams_regtest.genesisblockhash, 0);

    /* the blocks have to be complete before an inv message can contain their hashes */
    for (int pass = 0; pass < 2; pass++) {
        for (size_t pos = 0, len; input->len - pos >= BTC_P2P_HDRSZ; pos += BTC_P2P_HDRSZ + len) {
            uint8_t* payload = (uint8_t*)input->str + pos + BTC_P2P_HDRSZ;
            len = read_message(input, pos, &hdr);
            if (pass == 0 && strcmp(hdr.command, BTC_MSG_HEADERS) == 0)
                correct_headers(payload, len, headers, pos);
            else if (pass == 0 && strcmp(hdr.command, BTC_MSG_BLOCK) == 0)
                correct_block(payload, len, headers, blocks, pos);
            else if (pass == 1 && strcmp(hdr.command, BTC_MSG_INV) == 0)
                correct_inv(payload, len, blocks, pos);
        }
    }
    btc_free(headers);
    btc_free(blocks);
}

/* =================================== */
/* CHECKS */
/* =================================== */

static uint32_t tip_height(const world* w)
{
    return w->client->headers_db->getchaintip(w->client->headers_db_ctx)->height;
}

/* the application gets all transactions of a block, in the right order */
static void check_block_is_complete(world* w)
{
    if (!w->index)
        return;
    uint256 root;
    FUZZ_CHECK(w->next_tx == w->tx_count);
    FUZZ_CHECK(btc_merkle_root(w->tx_hashes, w->tx_count, root));
    FUZZ_CHECK(memcmp(root, w->merkle_root, sizeof(root)) == 0);
    btc_free(w->tx_hashes);
    w->tx_hashes = NULL;
    w->index = NULL;
}

/* called before the client gets a message */
static bool before_message(btc_node* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf)
{
    const btc_spv_client* client = node->nodegroup->ctx;
    world* w = client->sync_transaction_ctx;
    uint256 hash;
    FUZZ_CHECK(buf->len == hdr->data_len);
    w->was_requested = false;
    if (strcmp(hdr->command, BTC_MSG_BLOCK) != 0 || buf->len < HEADER_SIZE || client->sync_node != node)
        return true;
    btc_hash(buf->p, HEADER_SIZE, hash);
    for (size_t i = 0; i < client->requested_blocks->len; i++)
        w->was_requested |= memcmp(vector_idx(client->requested_blocks, i), hash, sizeof(hash)) == 0;
    return true;
}

static void block_connected(btc_spv_client* client, btc_node* node, btc_blockindex* index, uint32_t tx_count, size_t size)
{
    world* w = client->sync_transaction_ctx;
    check_block_is_complete(w);
    FUZZ_CHECK(w->was_requested);
    FUZZ_CHECK(tx_count > 0 && size > HEADER_SIZE);
    FUZZ_CHECK(client->sync_node == node && (node->state & NODE_BLOCKSYNC) != 0);
    FUZZ_CHECK(client->headers_db->find(client->headers_db_ctx, index->hash) == index);
    w->index = index;
    w->tx_count = tx_count;
    w->next_tx = 0;
    memcpy(w->merkle_root, index->header.merkle_root, sizeof(uint256));
    w->tx_hashes = btc_malloc(tx_count * sizeof(uint256));
}

static void sync_transaction(void* ctx, btc_tx* tx, unsigned int pos, btc_blockindex* index)
{
    world* w = ctx;
    FUZZ_CHECK(w->index == index && pos == w->next_tx && pos < w->tx_count);
    FUZZ_CHECK(btc_tx_is_coinbase(tx) == (pos == 0));
    btc_tx_hash(tx, w->tx_hashes[w->next_tx++]);
}

static void sync_completed(btc_spv_client* client)
{
    world* w = client->sync_transaction_ctx;
    check_block_is_complete(w);
    w->completed++;
    FUZZ_CHECK(w->completed == 1);
}

/* from the tip to the genesis block */
static void check_chain(const world* w)
{
    const btc_blockindex* index = w->client->headers_db->getchaintip(w->client->headers_db_ctx);
    for (; index->prev; index = index->prev) {
        uint256 hash;
        btc_block_header_hash(&index->header, hash);
        FUZZ_CHECK(memcmp(hash, index->hash, sizeof(hash)) == 0);
        FUZZ_CHECK(index->header.bits == EASY_BITS && btc_check_proof_of_work(hash, index->header.bits, &btc_chainparams_regtest));
        FUZZ_CHECK(memcmp(index->header.prev_block, index->prev->hash, sizeof(hash)) == 0);
        FUZZ_CHECK(index->height == index->prev->height + 1);
    }
    FUZZ_CHECK(index->height == 0 && memcmp(index->hash, btc_chainparams_regtest.genesisblockhash, sizeof(uint256)) == 0);
}

static bool is_ready(const btc_node* node)
{
    return (node->state & NODE_CONNECTED) != 0 && node->version_handshake;
}

/* one node is used at a time, and the client only waits if there is nothing to do */
static void check_state(const world* w)
{
    const btc_spv_client* client = w->client;
    const btc_node* sync_node = client->sync_node;
    static const uint256 none = {0};
    FUZZ_CHECK(client->requested_blocks->len <= 500);
    FUZZ_CHECK(sync_node || client->requested_blocks->len == 0);
    for (int i = 0; i < NODES; i++) {
        const btc_node* node = w->node[i];
        const uint32_t syncs = node->state & (NODE_HEADERSYNC | NODE_BLOCKSYNC);
        FUZZ_CHECK(!node->receiving);
        FUZZ_CHECK((node->state & NODE_CONNECTED) != 0 || (!node->event_bev && node->recvBuffer->len == 0));
        FUZZ_CHECK(node == sync_node ? (syncs == NODE_HEADERSYNC || syncs == NODE_BLOCKSYNC) : syncs == 0);
        if (sync_node || !is_ready(node))
            continue;
        FUZZ_CHECK(node->bestknownheight <= tip_height(w));
        FUZZ_CHECK(memcmp(node->announced_block, none, sizeof(none)) == 0 ||
                   client->headers_db->find(client->headers_db_ctx, node->announced_block) != NULL);
    }
}

/* reads what the client has sent to a peer, it has to be valid */
static void check_sent(world* w, int id)
{
    struct evbuffer* input = bufferevent_get_input(w->other_end[id]);
    for (size_t len; (len = evbuffer_get_length(input)) > 0;) {
        const uint8_t* raw = evbuffer_pullup(input, -1);
        struct const_buffer buf = {raw, len};
        btc_p2p_msg_hdr hdr;
        btc_p2p_deser_msghdr(&hdr, &buf);
        FUZZ_CHECK(btc_p2p_msghdr_is_valid(&hdr, btc_chainparams_regtest.netmagic));
        FUZZ_CHECK(buf.len >= hdr.data_len && btc_p2p_msg_checksum_ok(&hdr, buf.p));
        buf.len = hdr.data_len;
        if (strcmp(hdr.command, BTC_MSG_GETDATA) == 0) {
            uint32_t count;
            FUZZ_CHECK(deser_varlen(&count, &buf) && count > 0 && count <= 500 && buf.len == count * 36);
        } else if (strcmp(hdr.command, BTC_MSG_GETHEADERS) == 0 || strcmp(hdr.command, BTC_MSG_GETBLOCKS) == 0) {
            vector* locator = vector_new(8, btc_free);
            uint256 stop;
            FUZZ_CHECK(btc_p2p_deser_msg_getheaders(locator, stop, &buf) && buf.len == 0 && locator->len > 0);
            vector_free(locator, true);
        } else {
            FUZZ_CHECK(strcmp(hdr.command, BTC_MSG_VERACK) == 0 || strcmp(hdr.command, BTC_MSG_PONG) == 0);
        }
        evbuffer_drain(input, BTC_P2P_HDRSZ + hdr.data_len);
    }
}

static void check_everything(world* w)
{
    check_block_is_complete(w);
    check_state(w);
    check_chain(w);
    event_base_loop(w->client->nodegroup->event_base, EVLOOP_NONBLOCK); /* sends the messages */
    for (int i = 0; i < NODES; i++)
        check_sent(w, i);
}

/* =================================== */
/* CLIENT */
/* =================================== */

static void world_start(world* w)
{
    memset(w, 0, sizeof(*w));
    w->client = btc_spv_client_new(&btc_chainparams_regtest, false, true);
    FUZZ_CHECK(w->client != NULL);
    w->client->oldest_item_of_interest = SCAN_START + 2 * 60 * 60;
    w->client->sync_transaction_ctx = w;
    w->client->nodegroup->parse_cmd_cb = before_message;
    w->client->block_connected = block_connected;
    w->client->sync_transaction = sync_transaction;
    w->client->sync_completed = sync_completed;
    for (int i = 0; i < NODES; i++) {
        struct bufferevent* pair[2];
        FUZZ_CHECK(bufferevent_pair_new(w->client->nodegroup->event_base, BEV_OPT_CLOSE_ON_FREE, pair) == 0);
        w->node[i] = btc_node_new();
        btc_node_group_add_node(w->client->nodegroup, w->node[i]);
        w->node[i]->event_bev = pair[0];
        w->node[i]->state = NODE_CONNECTED;
        w->other_end[i] = pair[1];
        bufferevent_enable(pair[0], EV_READ | EV_WRITE);
        bufferevent_enable(pair[1], EV_READ | EV_WRITE);
    }
}

static void world_stop(world* w)
{
    for (int i = 0; i < NODES; i++)
        bufferevent_free(w->other_end[i]);
    btc_spv_client_free(w->client);
}

/* the periodic check of the client, after nothing has arrived for a long time */
static void run_timer(world* w)
{
    const btc_node* waiting_for = w->client->sync_node;
    uint64_t now = (uint64_t)time(NULL) + LONG_TIME_S;
    w->client->last_statecheck_time = 0;
    w->client->nodegroup->periodic_timer_cb(w->node[0], &now);
    w->client->last_statecheck_time = 0;
    FUZZ_CHECK(!waiting_for || !is_ready(waiting_for));
}

/* sends one or more messages, returns the position after them */
static size_t send_to_client(world* w, cstring* input, size_t start)
{
    uint8_t* raw = (uint8_t*)input->str + start;
    uint8_t options[2], join = OPTION_JOIN;
    size_t len = 0;
    memcpy(options, raw + 20, sizeof(options));
    while (join && input->len - start - len >= BTC_P2P_HDRSZ) {
        btc_p2p_msg_hdr hdr;
        uint8_t* message = raw + len;
        const size_t payload_len = read_message(input, start + len, &hdr);
        join = message[20] & OPTION_JOIN;
        if ((message[20] & OPTION_UNCHANGED) == 0) {
            uint256 hash;
            btc_hash(message + BTC_P2P_HDRSZ, payload_len, hash);
            memcpy(message, btc_chainparams_regtest.netmagic, 4);
            memcpy(message + 20, hash, 4);
        }
        len += BTC_P2P_HDRSZ + payload_len;
    }

    if ((options[0] & OPTION_TIMEOUT) != 0) {
        run_timer(w);
        check_everything(w);
    }
    btc_node* node = w->node[(options[0] & OPTION_SECOND_NODE) != 0];
    const bool was_connected = (node->state & NODE_CONNECTED) != 0;
    const size_t piece = options[1] ? options[1] : len;
    bool connected = was_connected;
    for (size_t pos = 0; pos < len; pos += piece)
        connected = btc_node_receive(node, raw + pos, piece < len - pos ? piece : len - pos);
    FUZZ_CHECK(connected == ((node->state & NODE_CONNECTED) != 0));
    FUZZ_CHECK(was_connected || !connected);
    return start + len;
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    world w;
    cstring* input = cstr_new_buf(data, size);
    correct_input(input);
    world_start(&w);
    for (size_t pos = 0; input->len - pos >= BTC_P2P_HDRSZ;) {
        pos = send_to_client(&w, input, pos);
        check_everything(&w);
    }
    /* a peer that doesn't answer never stops the client */
    run_timer(&w);
    check_everything(&w);
    FUZZ_CHECK(!w.client->sync_node || is_ready(w.client->sync_node));
    world_stop(&w);
    cstr_free(input, true);
    return 0;
}
