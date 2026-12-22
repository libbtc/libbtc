#define _DEFAULT_SOURCE 1 /* for sigaction, which strict C99 hides on Linux */

#include "utest.h"
#include <btc/block.h>
#include <btc/net.h>
#include <btc/utils.h>
#include <btc/serialize.h>
#include <btc/tx.h>

#include <event2/event.h>

#include "p2p_test_peer.h"

/* what happened during the test */
static struct {
    int handshakes;
    int headers;
    int blocks;
} net_test;

static void send_message(btc_node *node, const char *command, const void *data, uint32_t len)
{
    cstring *p2p_msg = btc_p2p_message_new(node->nodegroup->chainparams->netmagic, command, data, len);
    btc_node_send(node, p2p_msg);
    cstr_free(p2p_msg, true);
}

/* getheaders and getblocks have the same format */
static void send_locator_message(btc_node *node, const char *command)
{
    vector *blocklocators = vector_new(1, NULL);
    vector_add(blocklocators, (void *)node->nodegroup->chainparams->genesisblockhash);

    cstring *msg = cstr_new_sz(256);
    btc_p2p_msg_getheaders(blocklocators, NULL, msg);
    send_message(node, command, msg->str, msg->len);

    cstr_free(msg, true);
    vector_free(blocklocators, true);
}

static void handshake_done(btc_node *node)
{
    net_test.handshakes++;
    send_locator_message(node, BTC_MSG_GETHEADERS);
}

static void postcmd(btc_node *node, btc_p2p_msg_hdr *hdr, struct const_buffer *buf)
{
    if (strcmp(hdr->command, BTC_MSG_HEADERS) == 0) {
        uint32_t count;
        if (deser_varlen(&count, buf))
            net_test.headers += count;
        send_locator_message(node, BTC_MSG_GETBLOCKS);
    } else if (strcmp(hdr->command, BTC_MSG_INV) == 0) {
        /* request everything the peer has announced */
        send_message(node, BTC_MSG_GETDATA, buf->p, hdr->data_len);
    } else if (strcmp(hdr->command, BTC_MSG_BLOCK) == 0) {
        btc_block_header header;
        uint256 hash;
        uint32_t tx_count;
        size_t consumed = 0;
        btc_tx *tx = btc_tx_new();
        if (btc_block_header_deserialize(&header, buf) &&
            btc_block_header_hash(&header, hash) &&
            memcmp(hash, node->nodegroup->chainparams->genesisblockhash, sizeof(hash)) == 0 &&
            deser_varlen(&tx_count, buf) && tx_count == 1 &&
            btc_tx_deserialize(buf->p, buf->len, tx, &consumed, true) && consumed == buf->len)
            net_test.blocks++;
        btc_tx_free(tx);

        btc_node_disconnect(node);
        event_base_loopbreak(node->nodegroup->event_base);
    }
}

static void add_node(btc_node_group *group, const char *ipport)
{
    btc_node *node = btc_node_new();
    btc_node_set_ipport(node, ipport);
    btc_node_group_add_node(group, node);
}

void test_net_basics_plus_download_block(void)
{
    memset(&net_test, 0, sizeof(net_test));

    btc_node_group *group = btc_node_group_new(NULL);
    group->desired_amount_connected_nodes = 1;
    group->log_write_cb = net_write_log_printf;
    group->postcmd_cb = postcmd;
    group->handshake_done_cb = handshake_done;

    test_peer *peer = test_peer_new(group->event_base, group->chainparams);
    u_assert_int_eq(peer != NULL, true);

    /* the working node comes last: nodes that can't be reached must not prevent
       a connection to the others */
    add_node(group, "224.0.0.1:1"); /* multicast, fails immediately */
    add_node(group, "127.0.0.1:1"); /* connection refused */
    add_node(group, peer->ipport);
    u_assert_int_eq(btc_node_group_connect_next_nodes(group), true);

    /* never hang if something goes wrong */
    struct timeval timeout = {60, 0};
    event_base_loopexit(group->event_base, &timeout);
    btc_node_group_event_loop(group);

    const int pongs = peer->pongs;
    test_peer_free(peer);
    btc_node_group_free(group); //will also free the nodes structures from the heap

    u_assert_int_eq(net_test.handshakes, 1);
    u_assert_int_eq(net_test.headers, TEST_PEER_HEADERS);
    u_assert_int_eq(net_test.blocks, 1);
    u_assert_int_eq(pongs, 1);
}

#ifndef _WIN32
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

static void write_to_closed_socket_cb(evutil_socket_t fd, short event, void *ctx)
{
    (void)(fd);
    (void)(event);
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0)
        return;
    close(fds[1]);
    *(bool *)ctx = (write(fds[0], "x", 1) == -1);
    close(fds[0]);
}
#endif

/* a peer that closes the connection must not terminate the process */
void test_net_sigpipe(void)
{
#ifndef _WIN32
    /* the default action, the process may have been started with SIGPIPE ignored */
    struct sigaction action, old_action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = SIG_DFL;
    sigaction(SIGPIPE, &action, &old_action);

    bool write_failed = false;
    struct timeval now = {0, 0};

    btc_node_group *group = btc_node_group_new(NULL);
    event_base_once(group->event_base, -1, EV_TIMEOUT, write_to_closed_socket_cb, &write_failed, &now);
    btc_node_group_event_loop(group);
    btc_node_group_free(group);

    /* the event loop has to restore the setting of the application */
    sigaction(SIGPIPE, &old_action, &action);
    u_assert_int_eq(write_failed, true);
    u_assert_int_eq(action.sa_handler == SIG_DFL, true);
#endif
}
