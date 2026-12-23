#include <btc/block.h>
#include <btc/hash.h>
#include <btc/headersdb_file.h>
#include <btc/net.h>
#include <btc/netspv.h>
#include <btc/utils.h>
#include "utest.h"

#include <event2/event.h>
#include <unistd.h>

#include "alloc_count.h"
#include "p2p_test_peer.h"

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
    /* the client starts at the latest checkpoint */
    const size_t checkpoints = sizeof(btc_mainnet_checkpoint_array) / sizeof(btc_mainnet_checkpoint_array[0]);
    const uint32_t start_height = btc_mainnet_checkpoint_array[checkpoints - 1].height;

    unlink("headers.db");
    btc_spv_client* client = btc_spv_client_new(&btc_chainparams_main, true, false);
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
    u_assert_int_eq(height, start_height + TEST_PEER_HEADERS);

    /* a new client continues with the stored headers */
    client = btc_spv_client_new(&btc_chainparams_main, true, false);
    u_assert_int_eq(btc_spv_client_load(client, "headers.db"), true);
    const uint32_t loaded_height = client->headers_db->getchaintip(client->headers_db_ctx)->height;
    btc_spv_client_free(client);
    unlink("headers.db");
    u_assert_int_eq(loaded_height, start_height + TEST_PEER_HEADERS);
}

static bool can_load_headers(const char* path)
{
    btc_headers_db* db = btc_headers_db_new(&btc_chainparams_main, false);
    const bool ok = btc_headers_db_load(db, path);
    btc_headers_db_free(db);
    return ok;
}

/* the version in the file is a little endian number with 4 bytes */
void test_headersdb_file_version(void)
{
    static const char* path = "headers_version_test.db";
    static const uint8_t expected[8] = {0xa8, 0xf0, 0x11, 0xc5, 0x01, 0x00, 0x00, 0x00};
    uint8_t start[8] = {0};

    unlink(path);
    u_assert_int_eq(can_load_headers(path), true); /* creates it */
    FILE* file = fopen(path, "rb");
    u_assert_int_eq(file != NULL && fread(start, sizeof(start), 1, file) == 1, 1);
    fclose(file);
    u_assert_mem_eq(start, expected, sizeof(expected));
    u_assert_int_eq(can_load_headers(path), true);

    /* a newer version is refused, no matter which of the bytes is different */
    for (int i = 4; i < 8; i++) {
        memcpy(start, expected, sizeof(start));
        start[i] = 2;
        file = fopen(path, "r+b");
        u_assert_int_eq(file != NULL && fwrite(start, sizeof(start), 1, file) == 1, 1);
        fclose(file);
        u_assert_int_eq(can_load_headers(path), false);
    }
    unlink(path);
}

/* Writes a header (80 bytes) on top of prev, and its hash. Nothing checks the proof
   of work. Headers with different ids are different */
static void make_header(const uint256 prev, uint32_t id, uint8_t* out, uint256 hash)
{
    memset(out, 0, 80);
    out[0] = 1; /* version */
    memcpy(out + 4, prev, BTC_HASH_LENGTH);
    for (int i = 0; i < 4; i++)
        out[76 + i] = (uint8_t)(id >> (8 * i));
    btc_hash(out, 80, hash);
}

static btc_blockindex* connect_header(btc_headers_db* db, const uint8_t* header, size_t len, bool* connected)
{
    struct const_buffer buf = {header, len};
    *connected = true; /* has to be set in any case */
    return btc_headers_db_connect_hdr(db, &buf, false, connected);
}

/* returns whether the header has been connected, and whether the result describes it */
static bool connects(btc_headers_db* db, const uint8_t* header, const uint256 hash, uint32_t height)
{
    bool connected;
    const btc_blockindex* index = connect_header(db, header, 80, &connected);
    return connected && index && index->height == height && index->header.nonce == ((uint32_t)header[76] | (uint32_t)header[77] << 8) &&
           memcmp(index->hash, hash, BTC_HASH_LENGTH) == 0 && memcmp(index->header.prev_block, header + 4, BTC_HASH_LENGTH) == 0;
}

#define TEST_HEADERS 300

/* what happens to headers on top of the chain, on a fork, that are already known, and that don't fit */
void test_headersdb_connect(void)
{
    static uint8_t headers[TEST_HEADERS][80];
    static uint256 hashes[TEST_HEADERS];
    uint8_t header[80], other[80];
    uint256 hash, other_hash;
    bool connected;

    btc_headers_db* db = btc_headers_db_new(&btc_chainparams_main, true);
    btc_blockindex* genesis = btc_headersdb_getchaintip(db);
    for (int i = 0; i < 10; i++) {
        make_header(i ? hashes[i - 1] : genesis->hash, i, headers[i], hashes[i]);
        u_assert_int_eq(connects(db, headers[i], hashes[i], i + 1), true);
        u_assert_mem_eq(btc_headersdb_getchaintip(db)->hash, hashes[i], BTC_HASH_LENGTH);
    }
    btc_blockindex* tip = btc_headersdb_getchaintip(db);

    /* too short */
    for (size_t len = 0; len < 80; len++) {
        u_assert_int_eq(connect_header(db, headers[0], len, &connected) == NULL, true);
        u_assert_int_eq(connected, false);
    }

    /* the previous header is unknown: the result describes the header, but it isn't part of the chain */
    memset(hash, 0x55, sizeof(hash));
    make_header(hash, 77, header, hash);
    btc_blockindex* index = connect_header(db, header, 80, &connected);
    u_assert_int_eq(connected, false);
    u_assert_int_eq(index != NULL, true);
    u_assert_mem_eq(index->hash, hash, BTC_HASH_LENGTH);
    u_assert_mem_eq(index->header.prev_block, header + 4, BTC_HASH_LENGTH);
    u_assert_int_eq(index->header.nonce, 77);
    u_assert_int_eq(index->height, 0);
    u_assert_int_eq(index->prev == NULL, true);
    u_assert_int_eq(btc_headersdb_find(db, hash) == NULL, true);

    /* nor does a header connect to one that didn't connect */
    make_header(hash, 78, other, other_hash);
    index = connect_header(db, other, 80, &connected);
    u_assert_int_eq(connected, false);
    u_assert_mem_eq(index->hash, other_hash, BTC_HASH_LENGTH);
    u_assert_int_eq(btc_headersdb_getchaintip(db) == tip, true);

    /* known headers connect again, but change nothing */
    for (int i = 1; i < 10; i++) {
        const btc_blockindex* known = btc_headersdb_find(db, hashes[i]);
        u_assert_int_eq(known != NULL, true);
        u_assert_int_eq(connects(db, headers[i], hashes[i], i + 1), true);
        u_assert_int_eq(btc_headersdb_find(db, hashes[i]) == known, true);
        u_assert_int_eq(btc_headersdb_getchaintip(db) == tip, true);
    }

    /* a fork that starts below the tip becomes the chain as soon as it is longer */
    make_header(hashes[8], 1000, header, hash);
    u_assert_int_eq(connects(db, header, hash, 10), true);
    u_assert_int_eq(btc_headersdb_getchaintip(db) == tip, true);
    make_header(hash, 1001, other, other_hash);
    u_assert_int_eq(connects(db, other, other_hash, 11), true);
    index = btc_headersdb_getchaintip(db);
    u_assert_mem_eq(index->hash, other_hash, BTC_HASH_LENGTH);
    u_assert_mem_eq(index->prev->hash, hash, BTC_HASH_LENGTH);
    u_assert_mem_eq(index->prev->prev->hash, hashes[8], BTC_HASH_LENGTH);

    /* go back below the fork, and continue with a header that is known from the other side */
    u_assert_int_eq(btc_headersdb_disconnect_tip(db), true);
    u_assert_int_eq(btc_headersdb_disconnect_tip(db), true);
    u_assert_mem_eq(btc_headersdb_getchaintip(db)->hash, hashes[8], BTC_HASH_LENGTH);
    u_assert_int_eq(btc_headersdb_find(db, hash) == NULL, true);
    u_assert_int_eq(connects(db, headers[9], hashes[9], 10), true);
    index = btc_headersdb_getchaintip(db);
    u_assert_mem_eq(index->hash, hashes[9], BTC_HASH_LENGTH);
    u_assert_mem_eq(index->prev->hash, hashes[8], BTC_HASH_LENGTH);

    /* only the last headers stay in memory */
    for (int i = 10; i < TEST_HEADERS; i++) {
        make_header(hashes[i - 1], i, headers[i], hashes[i]);
        u_assert_int_eq(connects(db, headers[i], hashes[i], i + 1), true);
    }
    int in_memory = 0;
    for (index = btc_headersdb_getchaintip(db); index; index = index->prev) {
        u_assert_mem_eq(index->hash, hashes[TEST_HEADERS - 1 - in_memory], BTC_HASH_LENGTH);
        u_assert_int_eq(index->height, TEST_HEADERS - in_memory);
        u_assert_int_eq(btc_headersdb_find(db, index->hash) == index, true);
        in_memory++;
    }
    u_assert_int_eq(in_memory, 146);
    u_assert_int_eq(btc_headersdb_find(db, hashes[0]) == NULL, true);
    btc_headers_db_free(db);
}

/* a peer can send as many useless headers as it wants, they must not need memory */
void test_headersdb_memory(void)
{
    static uint8_t headers[TEST_HEADERS][80];
    static uint256 hashes[TEST_HEADERS];
    uint8_t header[80];
    uint256 unknown, hash;
    bool connected = false;

    alloc_count_start();
    btc_headers_db* db = btc_headers_db_new(&btc_chainparams_main, true);
    for (int i = 0; i < TEST_HEADERS; i++) {
        make_header(i ? hashes[i - 1] : btc_headersdb_getchaintip(db)->hash, i, headers[i], hashes[i]);
        connect_header(db, headers[i], 80, &connected);
    }
    const uint32_t height = btc_headersdb_getchaintip(db)->height;
    const long before = alloc_count_in_use();

    for (int i = 0; i < 100; i++)
        connect_header(db, headers[0], i % 80, &connected); /* too short */
    const long after_short = alloc_count_in_use();

    memset(unknown, 0x55, sizeof(unknown));
    for (int i = 0; i < 100; i++) {
        make_header(unknown, i, header, hash);
        connect_header(db, header, 80, &connected);
    }
    const long after_unknown = alloc_count_in_use();

    for (int i = 0; i < 100; i++)
        connect_header(db, headers[TEST_HEADERS - 1 - i], 80, &connected); /* already known */
    const long after_known = alloc_count_in_use();

    /* from the tip back to a sibling that is already known */
    make_header(hashes[TEST_HEADERS - 2], 1000, header, hash);
    connect_header(db, header, 80, &connected);
    btc_headersdb_disconnect_tip(db);
    connect_header(db, header, 80, &connected);
    const bool sibling_is_tip = memcmp(btc_headersdb_getchaintip(db)->hash, hash, BTC_HASH_LENGTH) == 0;
    const long after_sibling = alloc_count_in_use();
    btc_headers_db_free(db);
    const long after_free = alloc_count_in_use();
    alloc_count_stop();

    u_assert_int_eq(height, TEST_HEADERS);
    u_assert_int_eq((int)(after_short - before), 0);
    u_assert_int_eq((int)(after_unknown - before), 0);
    u_assert_int_eq((int)(after_known - before), 0);
    u_assert_int_eq(connected && sibling_is_tip, true);
    u_assert_int_eq((int)(after_sibling - before), 0);
    u_assert_int_eq((int)after_free, 0);
}
