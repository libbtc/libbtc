/**********************************************************************
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Live test of the networking code against random peers of the Bitcoin network.
   Not deterministic and therefore not part of ctest, run it manually, best with
   ASan and UBSan.

   Every round connects to new peers in one of two modes:
     blocks  handshake, ping, headers from a random starting point, one block
     spv     let the SPV client sync a few thousand headers

   Only faults of libbtc are failures: crashes, sanitizer errors, hangs and wrong
   results. Peers that are unreachable, slow or misbehave are only counted.

   Everything a peer sends is written to a file before libbtc handles it. The
   files of a round are deleted if nothing suspicious happened, so they are
   available after a crash. */

#define _DEFAULT_SOURCE 1 /* for POSIX functions, which strict C99 hides on Linux */

#include <btc/block.h>
#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/net.h>
#include <btc/netspv.h>
#include <btc/protocol.h>
#include <btc/serialize.h>
#include <btc/tx.h>
#include <btc/utils.h>
#include <btc/vector.h>

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>

#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAX_PEERS 32
#define SPV_HEADER_MESSAGES 3
#define HEADER_SIZE 80

enum round_mode {
    MODE_MIXED,
    MODE_BLOCKS,
    MODE_SPV
};

/* where to start with the headers, additionally to the checkpoints of libbtc
   (which end before SegWit) */
static const char* const recent_blocks[] = {
    "0000000000000000001c8018d9cb3b742ef25114f27563e3fc4a1902167f9893", /* 481824, SegWit */
    "0000000000000000000687bca986194dc2c1f949318629b44bb54ec0a94d8244", /* 709632, Taproot */
    "0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5", /* 840000, 4th halving */
};

typedef struct {
    btc_node* node; /* not owned */
    char ipport[64];
    bool attached; /* connected and recording */
    bool finished;
    FILE* record;
    char record_path[512];
    cstring* stream; /* received bytes that libbtc hasn't delivered as messages yet */
    size_t cursor;   /* start of the next message in stream */
    bool handling; /* libbtc is handling a message, more can be waiting */
    bool reported; /* undelivered message */

    /* blocks mode */
    uint256 start_hash;
    uint256 block_hash;
    uint64_t ping_nonce;
    bool block_requested, got_block, got_pong;
} live_peer;

static struct {
    /* options */
    int rounds, peers, timeout;
    enum round_mode mode;
    uint64_t seed;
    const char* ips;
    const char* dir;
    bool keep, verbose;

    uint64_t rng;
    char run_id[64];

    /* current round */
    int round;
    bool spv;
    bool suspicious; /* keep the files */
    FILE* log;
    char log_path[512];
    btc_node_group* group;
    btc_spv_client* client;
    void (*spv_postcmd)(struct btc_node_* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf);
    live_peer peer[MAX_PEERS];
    int peer_count;
    int spv_messages;
    bool complete;
} live;

static struct {
    int failures;
    int tried, connected, handshakes, completed;
    int connect_errors, closed_by_peer, misbehaved, not_full_node, bad_checksums, bad_data;
    int spv_rounds, spv_completed, incomplete_rounds;
    uint64_t messages, bytes, headers, blocks, block_bytes, txs, witness_txs;
} stats;

/* ======== helpers ======== */

/* splitmix64, so that the decisions of a run can be repeated with -s */
static uint64_t rng_next(void)
{
    uint64_t z = (live.rng += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static unsigned int rng_range(unsigned int n)
{
    return (unsigned int)(rng_next() % n);
}

/* print to the terminal, every line starts with the time. The text contains data
   of the peers (e.g. the user agent), so don't let control characters through. */
static void print_verbose(const char* text)
{
    static bool line_start = true;
    for (; *text; text++) {
        const unsigned char c = (unsigned char)*text;
        if (line_start) {
            char timestr[16];
            const time_t now = time(NULL);
            strftime(timestr, sizeof(timestr), "%H:%M:%S", localtime(&now));
            printf("%s ", timestr);
        }
        line_start = c == '\n';
        if (c == '\n' || (c >= 0x20 && c < 0x7f))
            putchar(c);
        else
            printf("\\x%02x", c);
    }
}

static int write_log(const char* format, ...)
{
    va_list args;
    if (!live.log)
        return 0;
    va_start(args, format);
    vfprintf(live.log, format, args);
    va_end(args);
    fflush(live.log); /* must be complete after a crash */

    if (live.verbose) {
        char text[2048];
        va_start(args, format);
        vsnprintf(text, sizeof(text), format, args);
        va_end(args);
        print_verbose(text);
    }
    return 1;
}

static void report(const char* type, const live_peer* peer, const char* format, va_list args)
{
    char text[512];
    vsnprintf(text, sizeof(text), format, args);
    if (!live.verbose) /* otherwise write_log prints it */
        printf("  %s round %d%s%s: %s\n", type, live.round, peer ? ", peer " : "", peer ? peer->ipport : "", text);
    write_log("### %s %s: %s\n", type, peer ? peer->ipport : "", text);
}

/* a fault of libbtc */
static void fail(const live_peer* peer, const char* format, ...)
{
    va_list args;
    va_start(args, format);
    report("FAILED", peer, format, args);
    va_end(args);
    stats.failures++;
    live.suspicious = true;
}

/* most likely a fault of the peer, but worth a look */
static void suspect(const live_peer* peer, const char* format, ...)
{
    va_list args;
    va_start(args, format);
    report("SUSPICIOUS", peer, format, args);
    va_end(args);
    live.suspicious = true;
}

static bool is_command(const btc_p2p_msg_hdr* hdr, const char* command)
{
    return strncmp(hdr->command, command, sizeof(hdr->command)) == 0;
}

static live_peer* peer_of(const btc_node* node)
{
    return &live.peer[node->nodeid - 1];
}

static struct event_base* current_base(void)
{
    return live.group->event_base;
}

/* no more interest in this peer, stop if it was the last one */
static void finish_peer(live_peer* peer)
{
    if (peer->finished)
        return;
    peer->finished = true;
    for (int i = 0; i < live.peer_count; i++) {
        if (!live.peer[i].finished)
            return;
    }
    if (!live.spv)
        live.complete = true;
    event_base_loopbreak(current_base());
}

static void send_message(btc_node* node, const char* command, const void* data, uint32_t len)
{
    cstring* msg = btc_p2p_message_new(node->nodegroup->chainparams->netmagic, command, data, len);
    btc_node_send(node, msg);
    cstr_free(msg, true);
}

/* ======== independent view on the received data ======== */

/* size of the complete message at the cursor, 0 if there is none */
static size_t pending_message(const live_peer* peer, btc_p2p_msg_hdr* hdr)
{
    const size_t available = peer->stream->len - peer->cursor;
    struct const_buffer buf = {peer->stream->str + peer->cursor, available};
    if (available < BTC_P2P_HDRSZ)
        return 0;
    btc_p2p_deser_msghdr(hdr, &buf);
    if (hdr->data_len > BTC_MAX_P2P_MSG_SIZE || available - BTC_P2P_HDRSZ < hdr->data_len)
        return 0;
    return (size_t)BTC_P2P_HDRSZ + hdr->data_len;
}

/* libbtc has to deliver every complete message at once, as long as we are
   interested in the peer. This also detects if libbtc loses its position in the
   stream and blames the peer. Wrong network magic really is a fault of the peer. */
static void check_nothing_pending(live_peer* peer)
{
    btc_p2p_msg_hdr hdr;
    if (!peer->finished && !peer->handling && !peer->reported && pending_message(peer, &hdr) > 0 &&
        memcmp(hdr.netmagic, btc_chainparams_main.netmagic, sizeof(hdr.netmagic)) == 0) {
        fail(peer, "a complete message (%u bytes) was not delivered", hdr.data_len);
        peer->reported = true;
    }
}

/* called when data was received, before the read callback of libbtc */
static void received_cb(struct evbuffer* buffer, const struct evbuffer_cb_info* info, void* arg)
{
    live_peer* peer = (live_peer*)arg;
    if (info->n_added == 0)
        return;

    peer->handling = false; /* the read callback is done with the last data */
    check_nothing_pending(peer);

    struct evbuffer_ptr pos;
    cstr_alloc_minsize(peer->stream, peer->stream->len + info->n_added);
    char* dest = peer->stream->str + peer->stream->len;
    if (evbuffer_ptr_set(buffer, &pos, info->orig_size, EVBUFFER_PTR_SET) != 0 ||
        evbuffer_copyout_from(buffer, &pos, dest, info->n_added) != (ev_ssize_t)info->n_added) {
        fprintf(stderr, "Can't read the received data\n");
        exit(2);
    }
    peer->stream->len += info->n_added;
    stats.bytes += info->n_added;
    if (peer->record) {
        fwrite(dest, 1, info->n_added, peer->record);
        fflush(peer->record);
    }
}

/* libbtc delivers a message: it has to be exactly the next one in the stream */
static bool parse_cmd(struct btc_node_* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf)
{
    live_peer* peer = peer_of(node);
    btc_p2p_msg_hdr expected;
    const size_t size = pending_message(peer, &expected);
    const char* payload = peer->stream->str + peer->cursor + BTC_P2P_HDRSZ;
    stats.messages++;

    if (size == 0 || memcmp(&expected, hdr, sizeof(expected)) != 0 || buf->len != hdr->data_len ||
        memcmp(buf->p, payload, hdr->data_len) != 0) {
        fail(peer, "delivered message doesn't match the received data");
        btc_node_disconnect(node);
        finish_peer(peer);
        return false;
    }

    uint256 checksum;
    btc_hash((const unsigned char*)payload, hdr->data_len, checksum);
    if (memcmp(checksum, hdr->hash, sizeof(hdr->hash)) != 0) {
        stats.bad_checksums++;
        suspect(peer, "message with a wrong checksum");
    }

    peer->handling = true;
    peer->cursor += size;
    if (peer->cursor == peer->stream->len) {
        peer->stream->len = 0;
        peer->cursor = 0;
    }
    return true;
}

/* ======== headers and blocks ======== */

typedef struct {
    uint32_t count;
    uint256 prev; /* the block before the first header */
    uint256 last;
    uint256 picked;
} headers_info;

/* parse a headers message, picks the header with the index pick % count
   returns false if it is malformed or not a chain */
static bool parse_headers(struct const_buffer buf, unsigned int pick, headers_info* info)
{
    memset(info, 0, sizeof(*info));
    if (!deser_varlen(&info->count, &buf) || info->count > MAX_HEADERS_RESULTS)
        return false;
    for (uint32_t i = 0; i < info->count; i++) {
        struct const_buffer raw = buf;
        btc_block_header header;
        uint256 hash;
        uint32_t tx_count;
        if (!btc_block_header_deserialize(&header, &buf) || !deser_varlen(&tx_count, &buf))
            return false;
        btc_hash(raw.p, HEADER_SIZE, hash);
        if (i == 0)
            memcpy(info->prev, header.prev_block, sizeof(uint256));
        else if (memcmp(info->last, header.prev_block, sizeof(uint256)) != 0)
            return false;
        memcpy(info->last, hash, sizeof(uint256));
        if (i == pick % info->count)
            memcpy(info->picked, hash, sizeof(uint256));
    }
    return buf.len == 0;
}

static void merkle_root(uint8_t* hashes, size_t count, uint256 root)
{
    while (count > 1) {
        for (size_t i = 0; i < count; i += 2) {
            uint8_t pair[2 * BTC_HASH_LENGTH];
            memcpy(pair, hashes + i * BTC_HASH_LENGTH, BTC_HASH_LENGTH);
            memcpy(pair + BTC_HASH_LENGTH, hashes + (i + 1 < count ? i + 1 : i) * BTC_HASH_LENGTH, BTC_HASH_LENGTH);
            btc_hash(pair, sizeof(pair), hashes + i / 2 * BTC_HASH_LENGTH);
        }
        count = (count + 1) / 2;
    }
    memcpy(root, hashes, BTC_HASH_LENGTH);
}

/* The hash of the header is the one we have requested. The transactions have to
   parse, serialize to the same bytes and match the merkle root of the header. */
static void check_block(live_peer* peer, struct const_buffer buf)
{
    const size_t block_size = buf.len;
    btc_block_header header;
    uint32_t tx_count;
    if (!btc_block_header_deserialize(&header, &buf) || !deser_varlen(&tx_count, &buf) ||
        tx_count == 0 || tx_count > buf.len) {
        fail(peer, "can't parse the block");
        return;
    }

    uint8_t* hashes = btc_malloc((size_t)tx_count * BTC_HASH_LENGTH);
    uint32_t i;
    for (i = 0; i < tx_count; i++) {
        size_t consumed = 0;
        btc_tx* tx = btc_tx_new();
        cstring* ser = cstr_new_sz(1024);
        bool ok = btc_tx_deserialize(buf.p, buf.len, tx, &consumed, true) && consumed > 0 && consumed <= buf.len;
        if (ok) {
            btc_tx_serialize(ser, tx, true);
            btc_tx_hash(tx, hashes + (size_t)i * BTC_HASH_LENGTH);
            /* version, then 0x00 instead of the number of inputs */
            if (consumed > 4 && ((const uint8_t*)buf.p)[4] == 0)
                stats.witness_txs++;
            ok = ser->len == consumed && memcmp(ser->str, buf.p, consumed) == 0;
        }
        cstr_free(ser, true);
        btc_tx_free(tx);
        if (!ok) {
            fail(peer, "transaction %u of %u doesn't parse or doesn't serialize to the same bytes", i, tx_count);
            break;
        }
        deser_skip(&buf, consumed);
    }
    if (i == tx_count) {
        uint256 root;
        merkle_root(hashes, tx_count, root);
        if (buf.len != 0)
            fail(peer, "%zu bytes left after the last transaction", buf.len);
        else if (memcmp(root, header.merkle_root, sizeof(root)) != 0)
            fail(peer, "wrong merkle root");
    }
    btc_free(hashes);

    stats.blocks++;
    stats.block_bytes += block_size;
    stats.txs += tx_count;
}

/* ======== blocks mode ======== */

static void choose_start(uint256 hash)
{
    const unsigned int recent = sizeof(recent_blocks) / sizeof(recent_blocks[0]);
    const unsigned int checkpoints = sizeof(btc_mainnet_checkpoint_array) / sizeof(btc_mainnet_checkpoint_array[0]);
    /* half of the peers get a recent one, these blocks are more interesting */
    const char* hex = rng_range(2) ? recent_blocks[rng_range(recent)] : btc_mainnet_checkpoint_array[rng_range(checkpoints)].hash;
    utils_uint256_sethex((char*)hex, hash);
}

static void blocks_start(live_peer* peer, btc_node* node)
{
    peer->ping_nonce = rng_next();
    send_message(node, BTC_MSG_PING, &peer->ping_nonce, sizeof(peer->ping_nonce));

    vector* locator = vector_new(1, NULL);
    vector_add(locator, peer->start_hash);
    cstring* payload = cstr_new_sz(256);
    btc_p2p_msg_getheaders(locator, NULL, payload);
    send_message(node, BTC_MSG_GETHEADERS, payload->str, payload->len);
    cstr_free(payload, true);
    vector_free(locator, true);
}

static void blocks_message(live_peer* peer, btc_node* node, btc_p2p_msg_hdr* hdr, struct const_buffer payload)
{
    if (is_command(hdr, BTC_MSG_PONG)) {
        /* libbtc also sends pings, ignore the answers to these */
        if (payload.len == sizeof(peer->ping_nonce) && memcmp(payload.p, &peer->ping_nonce, payload.len) == 0)
            peer->got_pong = true;
    } else if (is_command(hdr, BTC_MSG_HEADERS) && !peer->block_requested) {
        headers_info info;
        if (!parse_headers(payload, (unsigned int)rng_next(), &info) || info.count == 0 ||
            memcmp(info.prev, peer->start_hash, sizeof(uint256)) != 0) {
            /* e.g. an announcement of a new block or a peer that is still syncing */
            stats.bad_data++;
            write_log("### unexpected headers from %s\n", peer->ipport);
            return;
        }
        stats.headers += info.count;

        btc_p2p_inv_msg inv;
        memcpy(peer->block_hash, info.picked, sizeof(uint256));
        btc_p2p_msg_inv_init(&inv, rng_range(4) ? MSG_WITNESS_BLOCK : MSG_BLOCK, peer->block_hash);
        cstring* getdata = cstr_new_sz(64);
        ser_varlen(getdata, 1);
        btc_p2p_msg_inv_ser(&inv, getdata);
        send_message(node, BTC_MSG_GETDATA, getdata->str, getdata->len);
        cstr_free(getdata, true);
        peer->block_requested = true;
    } else if (is_command(hdr, BTC_MSG_BLOCK) && peer->block_requested && !peer->got_block) {
        uint256 hash;
        if (payload.len < HEADER_SIZE)
            return;
        btc_hash(payload.p, HEADER_SIZE, hash);
        if (memcmp(hash, peer->block_hash, sizeof(hash)) != 0) {
            stats.bad_data++;
            suspect(peer, "sent a block we haven't requested");
            return;
        }
        check_block(peer, payload);
        peer->got_block = true;
    } else if (is_command(hdr, "notfound") && peer->block_requested) {
        btc_node_disconnect(node);
        finish_peer(peer);
        return;
    }

    if (peer->got_block && peer->got_pong) {
        stats.completed++;
        btc_node_disconnect(node);
        finish_peer(peer);
    }
}

/* ======== spv mode ======== */

static void spv_message(live_peer* peer, btc_node* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf)
{
    if (!is_command(hdr, BTC_MSG_HEADERS)) {
        live.spv_postcmd(node, hdr, buf);
        return;
    }

    headers_info info;
    const bool valid = parse_headers(*buf, 0, &info);
    const btc_blockindex* tip = live.client->headers_db->getchaintip(live.client->headers_db_ctx);
    const uint32_t height = tip->height;
    const bool connects = valid && info.count > 0 && memcmp(info.prev, tip->hash, sizeof(uint256)) == 0;

    live.spv_postcmd(node, hdr, buf);

    if (!connects) {
        stats.bad_data++;
        write_log("### unexpected headers from %s\n", peer->ipport);
        return;
    }
    tip = live.client->headers_db->getchaintip(live.client->headers_db_ctx);
    if (tip->height != height + info.count || memcmp(tip->hash, info.last, sizeof(uint256)) != 0)
        fail(peer, "wrong chain tip after %u valid headers: height %u, expected %u", info.count, tip->height, height + info.count);
    stats.headers += info.count;
    if (++live.spv_messages == SPV_HEADER_MESSAGES) {
        live.complete = true;
        event_base_loopbreak(current_base());
    }
}

/* ======== callbacks of the node group ======== */

static void handle_message(live_peer* peer, btc_node* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf)
{
    if (peer->finished)
        return;

    if (is_command(hdr, BTC_MSG_VERSION))
        return;
    if (is_command(hdr, BTC_MSG_VERACK)) {
        stats.handshakes++;
        if (!live.spv)
            blocks_start(peer, node);
        return;
    }
    if (live.spv) {
        spv_message(peer, node, hdr, buf);
    } else {
        blocks_message(peer, node, hdr, *buf);
    }
}

/* libbtc calls this at the end of the handling of a message, if the peer is still connected */
static void postcmd(struct btc_node_* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf)
{
    live_peer* peer = peer_of(node);
    handle_message(peer, node, hdr, buf);
    peer->handling = false;
}

static void state_changed(struct btc_node_* node)
{
    live_peer* peer = peer_of(node);
    if (node->state & (NODE_MISSBEHAVED | NODE_ERRORED))
        check_nothing_pending(peer);
    if (node->state & NODE_MISSBEHAVED) {
        stats.misbehaved++;
        suspect(peer, "libbtc marked the peer as misbehaving");
        finish_peer(peer);
    } else if (node->state & NODE_ERRORED) {
        if (node->version_received && !(node->services & BTC_NODE_NETWORK))
            stats.not_full_node++; /* libbtc disconnects from peers that don't have the full chain */
        else if (peer->attached)
            stats.closed_by_peer++;
        else
            stats.connect_errors++;
        finish_peer(peer);
    } else if ((node->state & NODE_CONNECTED) && !peer->attached) {
        /* peers don't send anything before they have received our version */
        peer->attached = true;
        stats.connected++;
        peer->record = fopen(peer->record_path, "wb");
        if (!peer->record)
            fprintf(stderr, "Can't write %s\n", peer->record_path);
        evbuffer_add_cb(bufferevent_get_input(node->event_bev), received_cb, peer);
    }
}

/* ======== rounds ======== */

static void hang_handler(int sig)
{
    (void)(sig);
    static const char msg[] = "FAILED: libbtc hangs, the files of this round are kept\n";
    const ssize_t written = write(STDOUT_FILENO, msg, sizeof(msg) - 1);
    (void)written;
    abort();
}

/* fill the pool of unused peers in random order */
static void fill_pool(vector* pool)
{
    if (live.ips) {
        for (const char* ip = live.ips + strspn(live.ips, ", "); *ip; ip += strspn(ip, ", ")) {
            const size_t len = strcspn(ip, ", ");
            char* copy = btc_calloc(1, len + 1);
            memcpy(copy, ip, len);
            vector_add(pool, copy);
            ip += len;
        }
    } else {
        for (size_t i = 0; i < sizeof(btc_chainparams_main.dnsseeds) / sizeof(btc_chainparams_main.dnsseeds[0]); i++)
            btc_get_peers_from_dns(btc_chainparams_main.dnsseeds[i].domain, pool, btc_chainparams_main.default_port, AF_INET);
    }
    for (size_t i = pool->len; i > 1; i--) {
        const size_t j = rng_range((unsigned int)i);
        void* tmp = pool->data[i - 1];
        pool->data[i - 1] = pool->data[j];
        pool->data[j] = tmp;
    }
}

/* returns false if there are no peers */
static bool run_round(vector* pool)
{
    live.spv = live.mode == MODE_SPV || (live.mode == MODE_MIXED && rng_range(3) == 0);
    live.suspicious = live.complete = false;
    live.spv_messages = 0;
    live.peer_count = 0;
    memset(live.peer, 0, sizeof(live.peer));

    if (pool->len == 0)
        fill_pool(pool);
    if (pool->len == 0)
        return false;

    snprintf(live.log_path, sizeof(live.log_path), "%s/%s-r%04d.log", live.dir, live.run_id, live.round);
    live.log = fopen(live.log_path, "w");
    if (!live.log) {
        fprintf(stderr, "Can't write %s: %s\n", live.log_path, strerror(errno));
        exit(2);
    }
    write_log("### seed %" PRIu64 ", round %d, mode %s\n", live.seed, live.round, live.spv ? "spv" : "blocks");

    if (live.spv) {
        live.client = btc_spv_client_new(&btc_chainparams_main, false, true);
        live.group = live.client->nodegroup;
        live.spv_postcmd = live.group->postcmd_cb;
        stats.spv_rounds++;
    } else {
        live.client = NULL;
        live.group = btc_node_group_new(&btc_chainparams_main);
        live.group->desired_amount_connected_nodes = live.peers;
    }
    live.group->log_write_cb = write_log;
    live.group->parse_cmd_cb = parse_cmd;
    live.group->postcmd_cb = postcmd;
    live.group->node_connection_state_changed_cb = state_changed;

    while (live.peer_count < live.peers && pool->len > 0) {
        char* ipport = vector_idx(pool, pool->len - 1);
        live_peer* peer = &live.peer[live.peer_count];
        btc_node* node = btc_node_new();
        if (btc_node_set_ipport(node, ipport)) {
            btc_node_group_add_node(live.group, node);
            live.peer_count++;
            peer->node = node;
            peer->stream = cstr_new_sz(4096);
            snprintf(peer->ipport, sizeof(peer->ipport), "%s", ipport);
            snprintf(peer->record_path, sizeof(peer->record_path), "%s/%s-r%04d-p%02d.bin", live.dir, live.run_id, live.round, node->nodeid);
            choose_start(peer->start_hash);
            write_log("### peer %d: %s\n", node->nodeid, ipport);
        } else {
            fprintf(stderr, "Ignoring invalid address %s\n", ipport);
            btc_node_free(node);
        }
        vector_remove_idx(pool, pool->len - 1);
    }
    stats.tried += live.peer_count;

    const int connected = stats.connected, handshakes = stats.handshakes, completed = stats.completed;
    const uint64_t headers = stats.headers;
    const time_t start = time(NULL);

    /* the loop has to end on its own, the alarm only fires if a callback hangs */
    alarm(live.timeout + 60);
    struct timeval timeout = {live.timeout, 0};
    event_base_loopexit(current_base(), &timeout);
    if (live.peer_count > 0) {
        if (live.client)
            btc_spv_client_runloop(live.client);
        else {
            btc_node_group_connect_next_nodes(live.group);
            btc_node_group_event_loop(live.group);
        }
    }

    for (int i = 0; i < live.peer_count; i++) {
        check_nothing_pending(&live.peer[i]);
        live.peer[i].node = NULL;
    }
    if (live.client)
        btc_spv_client_free(live.client); /* also frees the node group */
    else
        btc_node_group_free(live.group);
    live.client = NULL;
    live.group = NULL;
    alarm(0);

    if (live.spv && live.complete)
        stats.spv_completed++;
    if (!live.complete)
        stats.incomplete_rounds++;
    printf("round %d (%s): %d peers, %d connected, %d handshakes, ", live.round, live.spv ? "spv" : "blocks",
           live.peer_count, stats.connected - connected, stats.handshakes - handshakes);
    if (live.spv)
        printf("%" PRIu64 " headers", stats.headers - headers);
    else
        printf("%d blocks and pongs", stats.completed - completed);
    printf(", %d s%s\n", (int)(time(NULL) - start), live.complete ? "" : " (not completed)");

    fclose(live.log);
    live.log = NULL;
    const bool keep = live.keep || live.suspicious;
    if (!keep)
        unlink(live.log_path);
    for (int i = 0; i < live.peer_count; i++) {
        live_peer* peer = &live.peer[i];
        cstr_free(peer->stream, true);
        if (peer->record) {
            fclose(peer->record);
            if (!keep)
                unlink(peer->record_path);
        }
    }
    if (keep)
        printf("  files: %s/%s-r%04d*\n", live.dir, live.run_id, live.round);
    return true;
}

static void print_stats(void)
{
    printf("\nPeers:    %d tried, %d connected, %d handshakes\n", stats.tried, stats.connected, stats.handshakes);
    printf("          %d not reachable, %d closed the connection, %d not a full node\n", stats.connect_errors, stats.closed_by_peer, stats.not_full_node);
    printf("          %d misbehaving, %d wrong checksums, %d unexpected headers or blocks\n", stats.misbehaved, stats.bad_checksums, stats.bad_data);
    printf("Received: %" PRIu64 " messages, %.1f MB, %" PRIu64 " headers\n", stats.messages, stats.bytes / 1e6, stats.headers);
    printf("Blocks:   %" PRIu64 " (%.1f MB) with %" PRIu64 " transactions, %" PRIu64 " with witness\n", stats.blocks, stats.block_bytes / 1e6, stats.txs, stats.witness_txs);
    printf("Rounds:   %d of %d SPV rounds completed, %d rounds hit the timeout or ran out of peers\n", stats.spv_completed, stats.spv_rounds, stats.incomplete_rounds);
    printf("Failures: %d\n", stats.failures);
}

static void usage(const char* name)
{
    printf("Usage: %s [options]\n"
           "Tests the networking code against random peers of the Bitcoin network.\n\n"
           "  -n <rounds>   amount of rounds (default: 5)\n"
           "  -p <peers>    peers per round, 1 to %d (default: 8)\n"
           "  -t <seconds>  maximum duration of a round (default: 30)\n"
           "  -m <mode>     blocks, spv or mixed (default: mixed)\n"
           "  -i <ip:port>  use these peers (comma separated) instead of the DNS seed\n"
           "  -s <seed>     repeat the random decisions of an earlier run\n"
           "  -o <dir>      directory for the recordings (default: livetest-data)\n"
           "  -k            keep the recordings of all rounds\n"
           "  -q            quiet, don't print the log to the terminal\n\n"
           "Exit code: 0 = no failure, 1 = libbtc failed, 2 = could not test (no peers)\n",
           name, MAX_PEERS);
}

static int parse_number(const char* str, int min, int max)
{
    char* end;
    const long value = strtol(str, &end, 10);
    if (*str == 0 || *end != 0 || value < min || value > max) {
        fprintf(stderr, "Invalid number %s (%d to %d)\n", str, min, max);
        exit(2);
    }
    return (int)value;
}

int main(int argc, char* argv[])
{
    int opt;
    live.rounds = 5;
    live.peers = 8;
    live.timeout = 30;
    live.mode = MODE_MIXED;
    live.dir = "livetest-data";
    live.verbose = true;
    live.seed = ((uint64_t)time(NULL) << 16) ^ (uint64_t)getpid();

    while ((opt = getopt(argc, argv, "n:p:t:m:i:s:o:kqh")) != -1) {
        switch (opt) {
        case 'n': live.rounds = parse_number(optarg, 1, 1000000); break;
        case 'p': live.peers = parse_number(optarg, 1, MAX_PEERS); break;
        case 't': live.timeout = parse_number(optarg, 1, 3600); break;
        case 'i': live.ips = optarg; break;
        case 's': live.seed = strtoull(optarg, NULL, 10); break;
        case 'o': live.dir = optarg; break;
        case 'k': live.keep = true; break;
        case 'q': live.verbose = false; break;
        case 'm':
            if (strcmp(optarg, "blocks") == 0)
                live.mode = MODE_BLOCKS;
            else if (strcmp(optarg, "spv") == 0)
                live.mode = MODE_SPV;
            else if (strcmp(optarg, "mixed") != 0) {
                usage(argv[0]);
                return 2;
            }
            break;
        default:
            usage(argv[0]);
            return opt == 'h' ? 0 : 2;
        }
    }

    setvbuf(stdout, NULL, _IOLBF, 0);
    live.rng = live.seed;
    /* recordings of earlier runs are never overwritten */
    snprintf(live.run_id, sizeof(live.run_id), "%lld-%d", (long long)time(NULL), (int)getpid());
    if (mkdir(live.dir, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "Can't create %s: %s\n", live.dir, strerror(errno));
        return 2;
    }
    signal(SIGALRM, hang_handler);
    printf("seed %" PRIu64 ", recordings in %s/%s-*\n", live.seed, live.dir, live.run_id);

    vector* pool = vector_new(64, btc_free);
    for (live.round = 1; live.round <= live.rounds; live.round++) {
        if (!run_round(pool)) {
            fprintf(stderr, "No peers found\n");
            break;
        }
    }
    vector_free(pool, true);
    rmdir(live.dir); /* only works if it is empty */

    print_stats();
    if (stats.failures > 0)
        return 1;
    return stats.handshakes > 0 ? 0 : 2;
}
