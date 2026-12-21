#include "utest.h"
#include <btc/block.h>
#include <btc/net.h>
#include <btc/netspv.h>

#include <event2/event.h>
#include <unistd.h>

/* Stop after the first headers message (peers send up to MAX_HEADERS_RESULTS =
   2000 headers per message, starting at the latest checkpoint) instead of
   syncing the whole chain. */

void test_spv_sync_completed(btc_spv_client* client) {
    printf("Sync completed, at height %d\n", client->headers_db->getchaintip(client->headers_db_ctx)->height);
    event_base_loopbreak(client->nodegroup->event_base);
}

btc_bool test_spv_header_message_processed(struct btc_spv_client_ *client, btc_node *node, btc_blockindex *newtip) {
    UNUSED(node);
    if (newtip) {
        printf("New headers tip height %d\n", newtip->height);
        printf("Got first headers message, stopping\n");
        /* leave the event loop once this callback returns; nodes are disconnected in btc_spv_client_free */
        event_base_loopbreak(client->nodegroup->event_base);
        /* returning false stops requesting more headers */
        return false;
    }
    return true;
}

void test_netspv()
{
    unlink("headers.db");
    btc_spv_client* client = btc_spv_client_new(&btc_chainparams_main, true, false);
    client->header_message_processed = test_spv_header_message_processed;
    client->sync_completed = test_spv_sync_completed;

    btc_spv_client_load(client, "headers.db");

    printf("Discover peers...");
    btc_spv_client_discover_peers(client, NULL);
    printf("done\n");
    printf("Start interacting with the p2p network...\n");
    btc_spv_client_runloop(client);
    u_assert_int_eq(client->headers_db->getchaintip(client->headers_db_ctx)->height > 0, true);
    btc_spv_client_free(client);
    unlink("headers.db");
}
