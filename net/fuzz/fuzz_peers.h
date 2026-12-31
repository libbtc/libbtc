/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Common parts of fuzz_scan.c and fuzz_fetch.c: a chain of blocks, and peers that the library talks to. No
   sockets are used, a peer is the other end of a pair of buffers, like in fuzz_net.c.

   What a peer answers depends on what it was asked for: a block needs the right hash, and a "pong" the nonce
   of the "ping". No fuzzer can guess them. So the input isn't what the peers send, but what they do: a list of
   steps with 4 bytes each.

     byte 0   bits 0 to 2: what happens, see enum step_kind
              bits 3 to 5: the form of a block or of headers, see enum form
              bits 6 and 7: the highest bits of a position in them, for FORM_CHANGED and FORM_CUT
     byte 1   the peer, modulo the number of peers
     byte 2   depends on the step
     byte 3   depends on the step, and the lowest bits of the position

   The chain is always the same. It has blocks with and without witnesses, and some of them are from before
   SegWit, so they are also valid without their witnesses. */

#ifndef LIBBTC_FUZZ_PEERS_H
#define LIBBTC_FUZZ_PEERS_H

#include <btc/block.h>
#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/hash.h>
#include <btc/headersdb.h>
#include <btc/memory.h>
#include <btc/net.h>
#include <btc/netblock.h>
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

#define BLOCKS 40
#define OLD_BLOCKS 8    /* the first ones are from before SegWit */
#define MAX_TXS 5       /* of a block */
#define STEP_SIZE 4
#define MAX_PEERS 10    /* that the input can add */
#define HONEST_PEERS 8  /* that come when the input has ended */
#define MAX_REQUESTS 64 /* that are remembered for a peer */
#define HEADER_SIZE 80
#define NONCE_SIZE 8
/* a peer has this time for an answer */
#define MAX_RESPONSE_TIME_S 120
/* longer than every timeout */
#define LONG_TIME_S 130

enum step_kind {
    STEP_ADD,     /* a new peer connects */
    STEP_HELLO,   /* the handshake of the peer */
    STEP_ANSWER,  /* The peer answers one of the requests that it has got, byte 2 selects it. Headers: at most as
                     many as byte 3 says, modulo MAX_HEADERS. A "pong" before the block means "I don't have it" */
    STEP_BLOCK,   /* the peer sends the block with the number of byte 2, asked or not */
    STEP_HEADERS, /* the peer sends headers, from the block of byte 2 on, as many as for STEP_ANSWER */
    STEP_WAIT,    /* nothing arrives for the seconds of byte 2 */
    STEP_CLOSE,   /* the connection of the peer ends */
    STEP_OTHER,   /* another message, byte 2 selects it, see send_other */
};

enum form {
    FORM_RIGHT,
    FORM_STRIPPED, /* a block without its witnesses, or no headers at all */
    FORM_CHANGED,  /* one bit at the position is different */
    FORM_CUT,      /* it ends at the position */
    FORM_FORGED,   /* Headers of another chain: each one follows the one before it, like the right ones do. Or the
                      transactions of the block behind such a header */
    FORM_COUNT,
};

#define MAX_HEADERS 12 /* in a message of a step, so that a position reaches all of them */

typedef struct {
    enum step_kind kind;
    enum form form;
    size_t position;
    uint8_t peer, a, b;
} step;

static inline step read_step(const uint8_t* data)
{
    step s;
    s.kind = (enum step_kind)(data[0] & 7);
    s.form = (enum form)((data[0] >> 3 & 7) % FORM_COUNT);
    s.position = (size_t)(data[0] >> 6) << 8 | data[3];
    s.peer = data[1];
    s.a = data[2];
    s.b = data[3];
    return s;
}

/* =================================== */
/* CHAIN */
/* =================================== */

static const btc_chainparams* const CHAIN = &btc_chainparams_regtest;

/* The block with the number b has the height b + 1, the genesis block is in front of it */
static cstring* chain_block[BLOCKS];    /* as a peer sends it */
static cstring* chain_stripped[BLOCKS]; /* without the witnesses, this is the same for a block that has none */
static btc_block_header chain_header[BLOCKS];
static btc_chain_entry chain_entry[BLOCKS];

static inline bool is_old(int b)
{
    return b < OLD_BLOCKS;
}

static inline btc_tx* chain_tx(int b, int position, bool with_witness)
{
    btc_tx* tx = btc_tx_new();
    btc_tx_in* in = btc_tx_in_new();
    uint160 key;
    memset(key, b + 1, sizeof(key));
    if (position == 0) {
        /* the height, like BIP34 */
        const uint8_t script[3] = {2, (uint8_t)(b + 1), 0};
        in->prevout.n = UINT32_MAX;
        in->script_sig = cstr_new_buf(script, sizeof(script));
    } else {
        memset(in->prevout.hash, 0x40 + position, sizeof(in->prevout.hash));
        in->prevout.n = (uint32_t)b;
        in->script_sig = cstr_new_sz(1);
        for (int i = 0; with_witness && i < position; i++) {
            uint8_t item[72];
            memset(item, i + b, sizeof(item));
            vector_add(in->witness_stack, cstr_new_buf(item, (size_t)(1 + 23 * i)));
        }
    }
    vector_add(tx->vin, in);
    btc_tx_add_p2pkh_hash160_out(tx, 1000 + position, key);
    return tx;
}

/* an output with the hash of all witnesses, and the value that it depends on in the witness of the coinbase (BIP141) */
static inline void add_commitment(btc_tx** txs, int count)
{
    static const uint8_t reserved[BTC_HASH_LENGTH] = {0};
    uint8_t data[2 * BTC_HASH_LENGTH], script[6 + BTC_HASH_LENGTH] = {0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};
    uint256 hashes[MAX_TXS], root;
    memset(hashes[0], 0, sizeof(uint256));
    for (int i = 1; i < count; i++)
        btc_tx_witness_hash(txs[i], hashes[i]);
    FUZZ_CHECK(btc_merkle_root(hashes, (size_t)count, root));
    memcpy(data, root, BTC_HASH_LENGTH);
    memcpy(data + BTC_HASH_LENGTH, reserved, BTC_HASH_LENGTH);
    btc_hash(data, sizeof(data), script + 6);

    btc_tx_out* out = btc_tx_out_new();
    out->script_pubkey = cstr_new_buf(script, sizeof(script));
    vector_add(txs[0]->vout, out);
    vector_add(((btc_tx_in*)vector_idx(txs[0]->vin, 0))->witness_stack, cstr_new_buf(reserved, sizeof(reserved)));
}

static inline void build_chain(void)
{
    uint256 prev;
    memcpy(prev, CHAIN->genesisblockhash, sizeof(prev));
    for (int b = 0; b < BLOCKS; b++) {
        /* 0: no witnesses, 1: witnesses and a commitment to them, 2: only the commitment */
        const int kind = b % 3;
        const int count = 1 + b % MAX_TXS;
        btc_tx* txs[MAX_TXS];
        uint256 hashes[MAX_TXS];
        for (int i = 0; i < count; i++)
            txs[i] = chain_tx(b, i, kind == 1);
        if (kind != 0)
            add_commitment(txs, count);

        btc_block_header* header = &chain_header[b];
        memset(header, 0, sizeof(*header));
        header->version = 4;
        memcpy(header->prev_block, prev, sizeof(prev));
        for (int i = 0; i < count; i++)
            btc_tx_hash(txs[i], hashes[i]);
        FUZZ_CHECK(btc_merkle_root(hashes, (size_t)count, header->merkle_root));
        header->timestamp = (is_old(b) ? 1400000000u : 1600000000u) + (uint32_t)b * 600;
        header->bits = 0x207fffff;
        header->nonce = (uint32_t)b;
        btc_block_header_hash(header, prev);
        memcpy(chain_entry[b].hash, prev, sizeof(prev));
        chain_entry[b].timestamp = header->timestamp;

        chain_block[b] = cstr_new_sz(1024);
        chain_stripped[b] = cstr_new_sz(1024);
        btc_block_header_serialize(chain_block[b], header);
        btc_block_header_serialize(chain_stripped[b], header);
        ser_varlen(chain_block[b], (uint32_t)count);
        ser_varlen(chain_stripped[b], (uint32_t)count);
        for (int i = 0; i < count; i++) {
            btc_tx_serialize(chain_block[b], txs[i], true);
            btc_tx_serialize(chain_stripped[b], txs[i], false);
            btc_tx_free(txs[i]);
        }
        FUZZ_CHECK((chain_block[b]->len == chain_stripped[b]->len) == (kind == 0));
    }
}

/* the number of the block with this hash, -1 if there is none */
static inline int find_block(const uint8_t* hash)
{
    for (int b = 0; b < BLOCKS; b++) {
        if (memcmp(chain_entry[b].hash, hash, BTC_HASH_LENGTH) == 0)
            return b;
    }
    return -1;
}

/* What the library has made of a block has to be what the chain contains. Only an old block may have lost its
   witnesses on the way */
static inline void check_block(const btc_block* block, int b)
{
    cstring* s = cstr_new_sz(1024);
    btc_block_header_serialize(s, &block->header);
    ser_varlen(s, (uint32_t)block->txs->len);
    for (size_t i = 0; i < block->txs->len; i++)
        btc_tx_serialize(s, vector_idx(block->txs, i), true);
    const cstring* right = is_old(b) && s->len == chain_stripped[b]->len ? chain_stripped[b] : chain_block[b];
    FUZZ_CHECK(s->len == right->len && memcmp(s->str, right->str, s->len) == 0);
    FUZZ_CHECK(block->size == s->len && memcmp(block->hash, chain_entry[b].hash, BTC_HASH_LENGTH) == 0);
    cstr_free(s, true);
}

/* =================================== */
/* PEERS */
/* =================================== */

enum request_kind {
    REQUEST_BLOCK,
    REQUEST_HEADERS,
    REQUEST_PING,
};

/* what a peer was asked for and hasn't answered yet */
typedef struct {
    enum request_kind kind;
    uint8_t data[BTC_HASH_LENGTH];  /* the hash of the block, the hash that the headers follow, or the nonce */
    enum request_kind about_kind;   /* REQUEST_PING: the request in front of it */
    uint8_t about[BTC_HASH_LENGTH]; /* and its data */
    bool answered;                  /* REQUEST_PING: the peer has sent what that request asked for */
    bool is_new;                    /* nobody has looked at it yet */
} request;

typedef struct {
    btc_node* node;
    struct bufferevent* other_end;
    request requests[MAX_REQUESTS];
    size_t request_count;
    size_t all_requests; /* that the peer has got since it has connected */
    bool asked[BLOCKS];  /* it has got a request for this block, answered or not */
    request last;        /* the one before the next "ping" */
    /* the other chain of this peer, see FORM_FORGED: its last header, and the number of the block after it */
    uint256 forged_hash;
    int forged_next;
} peer;

typedef struct {
    btc_node_group* group;
    peer peers[MAX_PEERS + HONEST_PEERS];
    size_t peer_count;
} world;

static inline bool is_connected(const peer* p)
{
    return (p->node->state & NODE_CONNECTED) != 0;
}

/* connected, and the handshake is complete */
static inline bool is_ready(const peer* p)
{
    return is_connected(p) && p->node->version_handshake;
}

/* An honest peer sends the block or the headers, and then the "pong". If the "pong" comes first, it says "I don't
   have it". Call this when the peer has sent the right answer to a request of this kind with this hash */
static inline void mark_answered(peer* p, enum request_kind kind, const uint8_t* hash)
{
    for (size_t i = 0; i < p->request_count; i++) {
        request* r = &p->requests[i];
        if (r->kind == REQUEST_PING && r->about_kind == kind && memcmp(r->about, hash, BTC_HASH_LENGTH) == 0)
            r->answered = true;
    }
}

static inline bool add_peer(world* w, size_t limit)
{
    if (w->peer_count >= limit)
        return false;
    peer* p = &w->peers[w->peer_count++];
    struct bufferevent* pair[2];
    memset(p, 0, sizeof(*p));
    FUZZ_CHECK(bufferevent_pair_new(w->group->event_base, BEV_OPT_CLOSE_ON_FREE, pair) == 0);
    p->node = btc_node_new();
    btc_node_group_add_node(w->group, p->node);
    p->node->event_bev = pair[0];
    p->node->state = NODE_CONNECTED;
    p->other_end = pair[1];
    bufferevent_enable(pair[0], EV_READ | EV_WRITE);
    bufferevent_enable(pair[1], EV_READ | EV_WRITE);
    return true;
}

static inline void free_peers(world* w)
{
    for (size_t i = 0; i < w->peer_count; i++)
        bufferevent_free(w->peers[i].other_end);
}

/* the library gets a message of this peer */
static inline bool receive(peer* p, const char* command, const void* payload, size_t len)
{
    cstring* msg = btc_p2p_message_new(CHAIN->netmagic, command, payload, (uint32_t)len);
    const bool was_connected = is_connected(p);
    const bool connected = btc_node_receive(p->node, msg->str, msg->len);
    cstr_free(msg, true);
    FUZZ_CHECK(connected == is_connected(p) && (was_connected || !connected));
    return connected;
}

static inline void send_hello(peer* p)
{
    btc_p2p_version_msg version;
    cstring* payload = cstr_new_sz(128);
    btc_p2p_msg_version_init(&version, NULL, NULL, "/peer/", true);
    version.services = BTC_NODE_NETWORK;
    version.start_height = BLOCKS;
    btc_p2p_msg_version_ser(&version, payload);
    if (receive(p, BTC_MSG_VERSION, payload->str, payload->len))
        receive(p, BTC_MSG_VERACK, NULL, 0);
    cstr_free(payload, true);
}

/* changes a message like the form says */
static inline void apply_form(cstring* msg, enum form form, size_t position, size_t first)
{
    if (msg->len <= first)
        return;
    position = first + position % (msg->len - first);
    if (form == FORM_CHANGED)
        msg->str[position] ^= 1;
    else if (form == FORM_CUT)
        cstr_resize(msg, position);
}

/* true if the library has to accept the block in this form */
static inline bool is_complete(int b, enum form form)
{
    const bool has_witnesses = chain_block[b]->len != chain_stripped[b]->len;
    return form == FORM_RIGHT || (form == FORM_STRIPPED && (is_old(b) || !has_witnesses));
}

/* FORM_CHANGED and FORM_CUT leave the header as it is, otherwise it would be a block that nobody waits for.
   FORM_FORGED is such a block */
static inline void send_block(peer* p, int b, enum form form, size_t position)
{
    cstring* msg = cstr_new_cstr(form == FORM_STRIPPED ? chain_stripped[b] : chain_block[b]);
    if (is_complete(b, form) && is_connected(p))
        mark_answered(p, REQUEST_BLOCK, chain_entry[b].hash);
    apply_form(msg, form, position, HEADER_SIZE);
    if (form == FORM_FORGED)
        msg->str[HEADER_SIZE - 1] ^= 0x40; /* the nonce */
    receive(p, BTC_MSG_BLOCK, msg->str, msg->len);
    cstr_free(msg, true);
}

/* Headers from the block first on. FORM_FORGED: after is the hash that the peer was asked to continue with. If it
   is the last header of its other chain, that one goes on, otherwise a new one starts behind the right block.
   Returns true if the message is a valid one without headers, which means "I have no more" */
static inline bool send_headers(peer* p, const uint8_t* after, int first, int count, enum form form, size_t position)
{
    cstring* msg = cstr_new_sz(1024);
    uint256 prev;
    if (form == FORM_FORGED && after && p->forged_next > 0 && memcmp(after, p->forged_hash, sizeof(uint256)) == 0) {
        first = p->forged_next;
        memcpy(prev, p->forged_hash, sizeof(prev));
    } else if (first < BLOCKS) {
        memcpy(prev, chain_header[first].prev_block, sizeof(prev));
    }
    if (count > BLOCKS - first)
        count = BLOCKS - first;
    if (form == FORM_STRIPPED)
        count = 0;
    ser_varlen(msg, (uint32_t)count);
    for (int b = first; b < first + count; b++) {
        btc_block_header header = chain_header[b];
        if (form == FORM_FORGED) {
            header.nonce ^= 0x40000000;
            memcpy(header.prev_block, prev, sizeof(prev));
            btc_block_header_hash(&header, prev);
        }
        btc_block_header_serialize(msg, &header);
        ser_varlen(msg, 0);
    }
    if (form == FORM_FORGED && count > 0) {
        memcpy(p->forged_hash, prev, sizeof(prev));
        p->forged_next = first + count;
    }
    apply_form(msg, form, position, 0);
    const bool nothing = count == 0 && form != FORM_CHANGED && form != FORM_CUT && is_connected(p);
    receive(p, BTC_MSG_HEADERS, msg->str, msg->len);
    cstr_free(msg, true);
    return nothing;
}

/* messages that nobody has asked for, valid ones and others */
static inline void send_other(peer* p, uint8_t which, uint8_t value)
{
    static const char* const commands[] = {BTC_MSG_PONG, BTC_MSG_PING, BTC_MSG_BLOCK, BTC_MSG_HEADERS,
                                           BTC_MSG_INV, BTC_MSG_VERSION, BTC_MSG_VERACK, "notfound"};
    static const uint8_t sizes[] = {0, 8, 36, 37, 79, 80, 81, 90};
    uint8_t payload[90];
    memset(payload, value, sizeof(payload));
    receive(p, commands[which % 8], payload, sizes[which / 8 % 8]);
}

static inline void add_request(peer* p, const request* r)
{
    /* a peer that never answers doesn't need the oldest ones any more */
    if (p->request_count == MAX_REQUESTS)
        memmove(&p->requests[0], &p->requests[1], --p->request_count * sizeof(request));
    p->requests[p->request_count++] = *r;
    p->all_requests++;
}

static inline bool take_request(peer* p, size_t which, request* out)
{
    if (p->request_count == 0)
        return false;
    which %= p->request_count;
    *out = p->requests[which];
    p->request_count--;
    memmove(&p->requests[which], &p->requests[which + 1], (p->request_count - which) * sizeof(request));
    return true;
}

/* Read what the library has sent to the peers. Everything has to be a valid message, and nothing else than a
   request for one block or for headers, a "ping" after it, or a part of the handshake. A request only goes to a
   peer that has completed the handshake */
static inline void collect_requests(world* w)
{
    event_base_loop(w->group->event_base, EVLOOP_NONBLOCK); /* sends the messages */
    for (size_t i = 0; i < w->peer_count; i++) {
        peer* p = &w->peers[i];
        struct evbuffer* input = bufferevent_get_input(p->other_end);
        for (size_t len; (len = evbuffer_get_length(input)) > 0;) {
            FUZZ_CHECK(len >= BTC_P2P_HDRSZ);
            const uint8_t* raw = evbuffer_pullup(input, -1);
            struct const_buffer buf = {raw, len};
            btc_p2p_msg_hdr hdr;
            request r;
            btc_p2p_deser_msghdr(&hdr, &buf);
            FUZZ_CHECK(btc_p2p_msghdr_is_valid(&hdr, CHAIN->netmagic));
            FUZZ_CHECK(buf.len >= hdr.data_len && btc_p2p_msg_checksum_ok(&hdr, buf.p));
            buf.len = hdr.data_len;
            memset(&r, 0, sizeof(r));
            r.is_new = true;
            FUZZ_CHECK(p->node->version_handshake || strcmp(hdr.command, BTC_MSG_VERSION) == 0 ||
                       strcmp(hdr.command, BTC_MSG_VERACK) == 0);
            if (strcmp(hdr.command, BTC_MSG_GETDATA) == 0) {
                uint32_t count, type;
                FUZZ_CHECK(deser_varlen(&count, &buf) && count == 1 && deser_u32(&type, &buf));
                FUZZ_CHECK(type == MSG_WITNESS_BLOCK && buf.len == BTC_HASH_LENGTH);
                r.kind = REQUEST_BLOCK;
                memcpy(r.data, buf.p, BTC_HASH_LENGTH);
                if (find_block(r.data) >= 0)
                    p->asked[find_block(r.data)] = true;
                p->last = r;
                add_request(p, &r);
            } else if (strcmp(hdr.command, BTC_MSG_GETHEADERS) == 0) {
                static const uint256 none = {0};
                vector* locator = vector_new(1, btc_free);
                uint256 stop;
                FUZZ_CHECK(btc_p2p_deser_msg_getheaders(locator, stop, &buf) && buf.len == 0 && locator->len == 1);
                FUZZ_CHECK(memcmp(stop, none, sizeof(none)) == 0);
                r.kind = REQUEST_HEADERS;
                memcpy(r.data, vector_idx(locator, 0), BTC_HASH_LENGTH);
                vector_free(locator, true);
                p->last = r;
                add_request(p, &r);
            } else if (strcmp(hdr.command, BTC_MSG_PING) == 0) {
                FUZZ_CHECK(buf.len == NONCE_SIZE);
                r.kind = REQUEST_PING;
                memcpy(r.data, buf.p, NONCE_SIZE);
                r.about_kind = p->last.kind;
                memcpy(r.about, p->last.data, BTC_HASH_LENGTH);
                add_request(p, &r);
            } else {
                FUZZ_CHECK(strcmp(hdr.command, BTC_MSG_VERSION) == 0 || strcmp(hdr.command, BTC_MSG_VERACK) == 0 ||
                           strcmp(hdr.command, BTC_MSG_PONG) == 0);
            }
            evbuffer_drain(input, BTC_P2P_HDRSZ + hdr.data_len);
        }
    }
}

static inline void close_connection(peer* p)
{
    if (!is_connected(p))
        return;
    /* like net.c when the connection has ended */
    p->node->state = NODE_ERRORED | NODE_DISCONNECTED | NODE_DISCONNECTED_FROM_REMOTE_PEER;
    btc_node_connection_state_changed(p->node);
}

/* When the library has finished, it has ended all connections, which also ends its event loop */
static inline void check_all_closed(const world* w)
{
    for (size_t i = 0; i < w->peer_count; i++)
        FUZZ_CHECK(!is_connected(&w->peers[i]));
}

#endif /* LIBBTC_FUZZ_PEERS_H */
