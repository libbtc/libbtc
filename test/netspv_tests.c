#include "utest.h"
#include <btc/block.h>
#include <btc/headersdb_file.h>
#include <btc/net.h>
#include <btc/netspv.h>
#include <btc/utils.h>

#include <event2/event.h>
#include <unistd.h>

#include "p2p_test_peer.h"

/* Syncs the headers of one "headers" message from a local peer */

static btc_bool test_spv_header_message_processed(struct btc_spv_client_ *client, btc_node *node, btc_blockindex *newtip) {
    (void)node;
    (void)newtip;
    /* leave the event loop once this callback returns; nodes are disconnected in btc_spv_client_free */
    event_base_loopbreak(client->nodegroup->event_base);
    /* returning false stops requesting more headers */
    return false;
}

void test_netspv()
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

static btc_bool can_load_headers(const char* path)
{
    btc_headers_db* db = btc_headers_db_new(&btc_chainparams_main, false);
    const btc_bool ok = btc_headers_db_load(db, path);
    btc_headers_db_free(db);
    return ok;
}

/* the version in the file is a little endian number with 4 bytes */
void test_headersdb_file_version()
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
