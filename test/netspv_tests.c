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
