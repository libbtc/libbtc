#define _DEFAULT_SOURCE 1 /* for sigaction, which strict C99 hides on Linux */

#include <btc/block.h>
#include <btc/net.h>
#include <btc/serialize.h>
#include <btc/tx.h>
#include <btc/utils.h>
#include "utest.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>

#include "alloc_count.h"
#include "p2p_test_peer.h"

/* what happened during the test */
static struct {
    int handshakes;
    int headers;
    int blocks;
} net_test;

static void send_message(btc_node* node, const char* command, const void* data, uint32_t len)
{
    cstring* p2p_msg = btc_p2p_message_new(node->nodegroup->chainparams->netmagic, command, data, len);
    btc_node_send(node, p2p_msg);
    cstr_free(p2p_msg, true);
}

/* getheaders and getblocks have the same format */
static void send_locator_message(btc_node* node, const char* command)
{
    vector* blocklocators = vector_new(1, NULL);
    vector_add(blocklocators, (void*)node->nodegroup->chainparams->genesisblockhash);

    cstring* msg = cstr_new_sz(256);
    btc_p2p_msg_getheaders(blocklocators, NULL, msg);
    send_message(node, command, msg->str, msg->len);

    cstr_free(msg, true);
    vector_free(blocklocators, true);
}

static void handshake_done(btc_node* node)
{
    net_test.handshakes++;
    send_locator_message(node, BTC_MSG_GETHEADERS);
}

static void postcmd(btc_node* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf)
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
        btc_tx* tx = btc_tx_new();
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

static void add_node(btc_node_group* group, const char* ipport)
{
    btc_node* node = btc_node_new();
    btc_node_set_ipport(node, ipport);
    btc_node_group_add_node(group, node);
}

void test_net_basics_plus_download_block(void)
{
    memset(&net_test, 0, sizeof(net_test));

    btc_node_group* group = btc_node_group_new(NULL);
    group->desired_amount_connected_nodes = 1;
    group->log_write_cb = net_write_log_printf;
    group->postcmd_cb = postcmd;
    group->handshake_done_cb = handshake_done;

    test_peer* peer = test_peer_new(group->event_base, group->chainparams);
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
    btc_node_group_free(group); // will also free the nodes structures from the heap

    u_assert_int_eq(net_test.handshakes, 1);
    u_assert_int_eq(net_test.headers, TEST_PEER_HEADERS);
    u_assert_int_eq(net_test.blocks, 1);
    u_assert_int_eq(pongs, 1);
}

#ifndef _WIN32
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

static void write_to_closed_socket_cb(evutil_socket_t fd, short event, void* ctx)
{
    (void)(fd);
    (void)(event);
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0)
        return;
    close(fds[1]);
    *(bool*)ctx = (write(fds[0], "x", 1) == -1);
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

    btc_node_group* group = btc_node_group_new(NULL);
    event_base_once(group->event_base, -1, EV_TIMEOUT, write_to_closed_socket_cb, &write_failed, &now);
    btc_node_group_event_loop(group);
    btc_node_group_free(group);

    /* the event loop has to restore the setting of the application */
    sigaction(SIGPIPE, &old_action, &action);
    u_assert_int_eq(write_failed, true);
    u_assert_int_eq(action.sa_handler == SIG_DFL, true);
#endif
}

/* ======== one node without a socket ======== */

/* A connected node. The test calls btc_node_receive and reads the answers from other_end */
typedef struct {
    btc_node_group* group;
    btc_node* node;
    struct bufferevent* other_end;
    cstring* parsed; /* what parse_cmd_cb got: "command:size " for each message */
    cstring* posted; /* the same for postcmd_cb */
    int handshakes;
    int state_changes;
    unsigned int sum; /* of the bytes that were read after disconnecting */
    const char* disconnect_at; /* disconnect in the callback for this command */
    bool disconnect_in_parse;
} fake_node;

static void append_message(cstring* list, const btc_p2p_msg_hdr* hdr, const struct const_buffer* buf)
{
    char text[64];
    snprintf(text, sizeof(text), "%s:%u ", hdr->command, (unsigned int)buf->len);
    cstr_append_buf(list, text, strlen(text));
}

/* a callback can still read the message after it has disconnected the node */
static void fake_read_all(fake_node* fake, const struct const_buffer* buf)
{
    for (size_t i = 0; i < buf->len; i++)
        fake->sum += ((const uint8_t*)buf->p)[i];
}

static bool fake_parse_cmd(btc_node* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf)
{
    fake_node* fake = node->nodegroup->ctx;
    append_message(fake->parsed, hdr, buf);
    if (fake->disconnect_in_parse && strcmp(hdr->command, fake->disconnect_at) == 0) {
        btc_node_disconnect(node);
        fake_read_all(fake, buf);
    }
    deser_skip(buf, buf->len); /* must not have an influence on the others */
    return true;
}

static void fake_postcmd(btc_node* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf)
{
    fake_node* fake = node->nodegroup->ctx;
    append_message(fake->posted, hdr, buf);
    if (fake->disconnect_at && !fake->disconnect_in_parse && strcmp(hdr->command, fake->disconnect_at) == 0) {
        btc_node_group_shutdown(node->nodegroup);
        fake_read_all(fake, buf);
    }
}

static void fake_handshake_done(btc_node* node)
{
    fake_node* fake = node->nodegroup->ctx;
    fake->handshakes++;
}

static void fake_state_changed(btc_node* node)
{
    fake_node* fake = node->nodegroup->ctx;
    fake->state_changes++;
}

static void fake_node_start(fake_node* fake)
{
    memset(fake, 0, sizeof(*fake));
    fake->group = btc_node_group_new(&btc_chainparams_main);
    fake->group->ctx = fake;
    fake->group->parse_cmd_cb = fake_parse_cmd;
    fake->group->postcmd_cb = fake_postcmd;
    fake->group->handshake_done_cb = fake_handshake_done;
    fake->group->node_connection_state_changed_cb = fake_state_changed;
    fake->parsed = cstr_new_sz(64);
    fake->posted = cstr_new_sz(64);

    struct bufferevent* pair[2];
    bufferevent_pair_new(fake->group->event_base, BEV_OPT_CLOSE_ON_FREE, pair);
    fake->node = btc_node_new();
    btc_node_set_ipport(fake->node, "127.0.0.1:8333");
    btc_node_group_add_node(fake->group, fake->node);
    fake->node->event_bev = pair[0];
    fake->node->state = NODE_CONNECTED;
    bufferevent_enable(pair[0], EV_READ | EV_WRITE);
    bufferevent_enable(pair[1], EV_READ | EV_WRITE);
    fake->other_end = pair[1];
}

static void fake_node_stop(fake_node* fake)
{
    bufferevent_free(fake->other_end);
    btc_node_group_free(fake->group);
    cstr_free(fake->parsed, true);
    cstr_free(fake->posted, true);
}

/* the commands the node has sent since the last call, "command:size " for each message */
static void fake_node_sent(fake_node* fake, char* text, size_t size)
{
    struct evbuffer* input = bufferevent_get_input(fake->other_end);
    struct const_buffer buf;
    size_t len = 0;
    text[0] = 0;
    event_base_loop(fake->group->event_base, EVLOOP_NONBLOCK);
    buf.len = evbuffer_get_length(input);
    buf.p = evbuffer_pullup(input, -1);
    while (buf.len >= BTC_P2P_HDRSZ && len < size) {
        btc_p2p_msg_hdr hdr;
        btc_p2p_deser_msghdr(&hdr, &buf);
        deser_skip(&buf, hdr.data_len);
        len += snprintf(text + len, size - len, "%s:%u ", hdr.command, hdr.data_len);
    }
    evbuffer_drain(input, evbuffer_get_length(input));
}

static void add_message(cstring* stream, const char* command, const void* data, size_t len)
{
    cstring* msg = btc_p2p_message_new(btc_chainparams_main.netmagic, command, data, (uint32_t)len);
    cstr_append_cstr(stream, msg);
    cstr_free(msg, true);
}

static void add_version(cstring* stream, uint64_t services, int32_t height)
{
    btc_p2p_version_msg msg;
    btc_p2p_msg_version_init(&msg, NULL, NULL, "a \x1b[31mpeer", true);
    msg.services = services;
    msg.start_height = height;
    cstring* payload = cstr_new_sz(256);
    btc_p2p_msg_version_ser(&msg, payload);
    add_message(stream, BTC_MSG_VERSION, payload->str, payload->len);
    cstr_free(payload, true);
}

static cstring* new_handshake(void)
{
    cstring* stream = cstr_new_sz(1024);
    add_version(stream, BTC_NODE_NETWORK, 1234);
    add_message(stream, BTC_MSG_VERACK, NULL, 0);
    return stream;
}

/* H-10: every callback gets exactly one message, no matter how the data arrives */
void test_net_receive_framing(void)
{
    static const char expected[] = "version:97 verack:0 ping:8 unknown:300 getcfcheckpt:3 inv:0 ";
    uint8_t data[300];
    char sent[64];
    memset(data, 'x', sizeof(data));

    cstring* stream = new_handshake();
    add_message(stream, BTC_MSG_PING, "12345678", 8);
    add_message(stream, "unknown", data, sizeof(data));
    add_message(stream, BTC_MSG_GETCFCHECKPT, "abc", 3);
    add_message(stream, BTC_MSG_INV, NULL, 0);

    for (size_t piece = 1; piece <= stream->len; piece += piece < 50 ? 1 : 37) {
        fake_node fake;
        fake_node_start(&fake);
        bool connected = true;
        for (size_t pos = 0; pos < stream->len; pos += piece) {
            const size_t len = stream->len - pos < piece ? stream->len - pos : piece;
            connected = connected && btc_node_receive(fake.node, stream->str + pos, len);
        }
        const size_t left = fake.node->recvBuffer->len;
        const bool same = strcmp(fake.parsed->str, expected) == 0 && strcmp(fake.posted->str, expected) == 0;
        const int handshakes = fake.handshakes;
        const unsigned int height = fake.node->bestknownheight;
        fake_node_sent(&fake, sent, sizeof(sent));
        fake_node_stop(&fake);

        u_assert_int_eq(connected, true);
        u_assert_int_eq(same, true);
        u_assert_int_eq((int)left, 0);
        u_assert_int_eq(handshakes, 1);
        u_assert_int_eq(height, 1234);
        u_assert_str_eq(sent, "verack:0 pong:8 ");
    }
    cstr_free(stream, true);
}

/* sends a handshake and then the data, returns true if the peer was thrown out without a callback for the data */
static bool is_refused(const void* data, size_t len)
{
    fake_node fake;
    fake_node_start(&fake);
    cstring* stream = new_handshake();
    const bool handshake = btc_node_receive(fake.node, stream->str, stream->len);
    cstr_append_buf(stream, data, len);
    cstr_resize(fake.parsed, 0);
    const bool connected = btc_node_receive(fake.node, data, len);
    const bool refused = handshake && !connected && fake.parsed->len == 0 && fake.state_changes == 1 &&
                         fake.node->state == (NODE_MISBEHAVED | NODE_DISCONNECTED) && !fake.node->event_bev &&
                         fake.node->recvBuffer->len == 0 && !btc_node_receive(fake.node, "x", 1);
    cstr_free(stream, true);
    fake_node_stop(&fake);
    return refused;
}

void test_net_receive_invalid(void)
{
    cstring* msg = btc_p2p_message_new(btc_chainparams_main.netmagic, BTC_MSG_PONG, "12345678", 8);
    u_assert_int_eq(is_refused(msg->str, msg->len), false);
    u_assert_int_eq(is_refused(msg->str, msg->len - 1), false); /* not complete yet */

    /* a different network, a character after the end of the command, the checksum, the payload */
    static const uint8_t positions[] = {0, 3, 15, 20, 23, 24, 31};
    for (size_t i = 0; i < sizeof(positions); i++) {
        msg->str[positions[i]] ^= 1;
        u_assert_int_eq(is_refused(msg->str, msg->len), true);
        msg->str[positions[i]] ^= 1;
    }

    /* Too large: refused at once, and not after 4 MB have been stored */
    const uint32_t sizes[] = {BTC_MAX_P2P_MSG_SIZE, BTC_MAX_P2P_MSG_SIZE + 1, 0xffffffff};
    for (int i = 0; i < 3; i++) {
        for (int byte = 0; byte < 4; byte++)
            msg->str[16 + byte] = (char)(sizes[i] >> (8 * byte));
        u_assert_int_eq(is_refused(msg->str, BTC_P2P_HDRSZ), i > 0);
    }
    cstr_free(msg, true);

    /* a ping needs 8 bytes. Before the messages were separated, it took them from the next one */
    cstring* stream = cstr_new_sz(64);
    add_message(stream, BTC_MSG_PING, NULL, 0);
    add_message(stream, BTC_MSG_PONG, "12345678", 8);
    fake_node fake;
    char sent[64];
    fake_node_start(&fake);
    cstring* handshake = new_handshake();
    btc_node_receive(fake.node, handshake->str, handshake->len);
    fake_node_sent(&fake, sent, sizeof(sent));
    const bool connected = btc_node_receive(fake.node, stream->str, stream->len);
    const bool only_ping = strcmp(fake.parsed->str, "version:97 verack:0 ping:0 ") == 0;
    fake_node_stop(&fake);
    cstr_free(handshake, true);
    cstr_free(stream, true);
    u_assert_int_eq(connected, false);
    u_assert_int_eq(only_ping, true);
}

/* what happens if messages arrive in the wrong order or twice */
void test_net_handshake(void)
{
    fake_node fake;
    char sent[64];
    cstring* stream = cstr_new_sz(1024);

    /* nothing is accepted before the handshake, but it isn't an error */
    fake_node_start(&fake);
    add_message(stream, BTC_MSG_PING, "12345678", 8);
    add_message(stream, BTC_MSG_INV, "x", 1);
    add_version(stream, BTC_NODE_NETWORK | BTC_NODE_COMPACT_FILTERS, -5);
    add_message(stream, BTC_MSG_INV, "x", 1);
    u_assert_int_eq(btc_node_receive(fake.node, stream->str, stream->len), true);
    u_assert_str_eq(fake.parsed->str, "ping:8 inv:1 version:97 inv:1 ");
    u_assert_str_eq(fake.posted->str, "version:97 ");
    fake_node_sent(&fake, sent, sizeof(sent));
    u_assert_str_eq(sent, "verack:0 ");
    u_assert_int_eq(fake.node->version_handshake, false);
    u_assert_int_eq(fake.node->bestknownheight, 0); /* and not 4 billion */
    u_assert_int_eq((int)fake.node->services, BTC_NODE_NETWORK | BTC_NODE_COMPACT_FILTERS);

    /* repeated messages have no effect */
    cstr_resize(stream, 0);
    add_message(stream, BTC_MSG_VERACK, NULL, 0);
    add_message(stream, BTC_MSG_VERACK, NULL, 0);
    add_version(stream, BTC_NODE_NETWORK, 77);
    add_message(stream, BTC_MSG_INV, "x", 1);
    cstr_resize(fake.posted, 0);
    u_assert_int_eq(btc_node_receive(fake.node, stream->str, stream->len), true);
    u_assert_int_eq(fake.handshakes, 1);
    u_assert_int_eq(fake.node->bestknownheight, 0);
    u_assert_str_eq(fake.posted->str, "verack:0 verack:0 version:97 inv:1 ");
    fake_node_sent(&fake, sent, sizeof(sent));
    u_assert_str_eq(sent, "");
    fake_node_stop(&fake);

    /* verack without version */
    fake_node_start(&fake);
    cstr_resize(stream, 0);
    add_message(stream, BTC_MSG_VERACK, NULL, 0);
    u_assert_int_eq(btc_node_receive(fake.node, stream->str, stream->len), false);
    u_assert_int_eq(fake.node->state, NODE_MISBEHAVED | NODE_DISCONNECTED);
    u_assert_int_eq(fake.handshakes, 0);
    fake_node_stop(&fake);

    /* a version message that is too short */
    fake_node_start(&fake);
    cstr_resize(stream, 0);
    add_message(stream, BTC_MSG_VERSION, "1234", 4);
    u_assert_int_eq(btc_node_receive(fake.node, stream->str, stream->len), false);
    u_assert_int_eq(fake.node->state, NODE_MISBEHAVED | NODE_DISCONNECTED);
    fake_node_stop(&fake);

    /* a node without the full chain is useless, but it hasn't done anything wrong */
    fake_node_start(&fake);
    cstr_resize(stream, 0);
    add_version(stream, BTC_NODE_COMPACT_FILTERS, 100);
    add_message(stream, BTC_MSG_VERACK, NULL, 0);
    u_assert_int_eq(btc_node_receive(fake.node, stream->str, stream->len), false);
    u_assert_int_eq(fake.node->state, NODE_ERRORED | NODE_DISCONNECTED);
    u_assert_int_eq(fake.state_changes, 1);
    u_assert_int_eq(fake.handshakes, 0);
    u_assert_str_eq(fake.posted->str, "");
    fake_node_stop(&fake);
    cstr_free(stream, true);
}

/* a callback can disconnect the node while it handles a message */
void test_net_disconnect_in_callback(void)
{
    static const char* commands[] = {BTC_MSG_VERSION, BTC_MSG_VERACK, BTC_MSG_PING, "large"};
    static const char* expected[] = {"version:97 ", "version:97 verack:0 ", "version:97 verack:0 ping:8 ", "version:97 verack:0 ping:8 large:100000 "};
    uint8_t* large = btc_calloc(1, 100000);
    memset(large, 1, 100000);
    cstring* stream = new_handshake();
    add_message(stream, BTC_MSG_PING, "12345678", 8);
    add_message(stream, "large", large, 100000);
    add_message(stream, BTC_MSG_INV, NULL, 0);
    btc_free(large);

    for (int i = 0; i < 8; i++) {
        fake_node fake;
        fake_node_start(&fake);
        fake.disconnect_at = commands[i / 2];
        fake.disconnect_in_parse = i % 2;
        const bool connected = btc_node_receive(fake.node, stream->str, stream->len);
        const bool stopped = strcmp(fake.parsed->str, expected[i / 2]) == 0;
        const bool clean = fake.node->state == NODE_DISCONNECTED && !fake.node->event_bev && fake.node->recvBuffer->len == 0;
        const int state_changes = fake.state_changes;
        const unsigned int sum = fake.sum;
        fake_node_stop(&fake);
        if (i >= 6)
            u_assert_int_eq(sum, 100000);
        u_assert_int_eq(connected, false);
        u_assert_int_eq(stopped, true);
        u_assert_int_eq(clean, true);
        u_assert_int_eq(state_changes, 0); /* the application did it, so it doesn't have to be told */
    }
    cstr_free(stream, true);
}

/* the memory for the data of a peer is limited, and doesn't stay longer than necessary */
void test_net_receive_memory(void)
{
    const size_t size = 3000000;
    uint8_t* data = btc_calloc(1, size);
    cstring* large = cstr_new_sz(size + 100);
    add_message(large, "unknown", data, size);
    btc_free(data);
    cstring* handshake = new_handshake();

    alloc_count_start();
    fake_node fake;
    fake_node_start(&fake);
    bool ok = btc_node_receive(fake.node, handshake->str, handshake->len);
    const long before = alloc_count_in_use();
    for (int i = 0; i < 3; i++)
        ok = ok && btc_node_receive(fake.node, large->str, large->len);
    const size_t after_message = fake.node->recvBuffer->alloc;

    /* the connection ends in the middle of a message */
    ok = ok && btc_node_receive(fake.node, large->str, large->len - 1);
    const size_t during_message = fake.node->recvBuffer->alloc;
    btc_node_disconnect(fake.node);
    const size_t after_disconnect = fake.node->recvBuffer->alloc;
    const long after = alloc_count_in_use();
    fake_node_stop(&fake);
    const long after_free = alloc_count_in_use();
    alloc_count_stop();

    cstr_free(handshake, true);
    cstr_free(large, true);
    u_assert_int_eq(ok, true);
    u_assert_int_eq(during_message >= size, true);
    u_assert_int_eq(after_message <= 65536, true);
    u_assert_int_eq(after_disconnect <= 65536, true);
    u_assert_int_eq((int)(after - before), 0);
    u_assert_int_eq((int)after_free, 0);
}

/* messages that can't be sent */
void test_net_send_errors(void)
{
    fake_node fake;
    char sent[64];
    fake_node_start(&fake);
    cstring* msg = btc_p2p_message_new(btc_chainparams_main.netmagic, BTC_MSG_VERACK, NULL, 0);
    fake.group->log_write_cb = net_write_log_printf;

    u_assert_int_eq(btc_node_send(fake.node, btc_p2p_message_new(btc_chainparams_main.netmagic, "command is too long", NULL, 0)), false);
    cstring* short_data = cstr_new_buf("abc", 3); /* must not read a command from it for the log */
    u_assert_int_eq(btc_node_send(fake.node, short_data), true);
    cstr_free(short_data, true);
    event_base_loop(fake.group->event_base, EVLOOP_NONBLOCK);
    u_assert_int_eq((int)evbuffer_get_length(bufferevent_get_input(fake.other_end)), 3);
    evbuffer_drain(bufferevent_get_input(fake.other_end), 3);
    u_assert_int_eq(btc_node_send(fake.node, msg), true);
    fake_node_sent(&fake, sent, sizeof(sent));
    u_assert_str_eq(sent, "verack:0 ");

    btc_node_disconnect(fake.node);
    u_assert_int_eq(btc_node_send(fake.node, msg), false);
    fake_node_stop(&fake);
    cstr_free(msg, true);
    btc_node_free(NULL);
    btc_node_group_free(NULL);
}

/* ======== nodes with a socket ======== */

/* runs the loop until condition is true, or for 60 seconds. With valgrind next to other jobs, test_net_unread_answers
   needs more than 30 */
#define RUN_UNTIL(base, condition)                         \
    do {                                                   \
        const time_t start_ = time(NULL);                  \
        while (!(condition) && time(NULL) - start_ < 60) { \
            const struct timeval tick_ = {0, 10000};       \
            event_base_loopexit((base), &tick_);           \
            event_base_dispatch(base);                     \
        }                                                  \
    } while (0)

static bool peer_is_silent(test_peer* peer, const char* command, const struct const_buffer* payload)
{
    (void)peer;
    (void)command;
    (void)payload;
    return true;
}

static bool peer_sends_garbage(test_peer* peer, const char* command, const struct const_buffer* payload)
{
    (void)payload;
    if (strcmp(command, BTC_MSG_VERSION) == 0)
        bufferevent_write(peer->bev, "HTTP/1.1 400 Bad Request\r\n\r\n", 28);
    return true;
}

static bool peer_hangs_up(test_peer* peer, const char* command, const struct const_buffer* payload)
{
    (void)command;
    (void)payload;
    shutdown(bufferevent_getfd(peer->bev), 2); /* both directions */
    return true;
}

static uint64_t skip_time; /* seconds */

static bool timer_in_the_future(btc_node* node, uint64_t* now)
{
    (void)node;
    *now += skip_time;
    return true;
}

/* A node that fails for any reason gets replaced by the next one. Before, that only happened after an error of
   the socket: three peers that violate the protocol were enough to leave the client without a connection */
void test_net_replaces_failed_nodes(void)
{
    btc_node_group* group = btc_node_group_new(NULL);
    group->desired_amount_connected_nodes = 1;
    group->periodic_timer_cb = timer_in_the_future;
    skip_time = 0;

    /* in groups of 3, because the client connects to 3 candidates if it needs 1 */
    test_peer* peers[10];
    for (int i = 0; i < 10; i++) {
        peers[i] = test_peer_new(group->event_base, group->chainparams);
        u_assert_int_eq(peers[i] != NULL, true);
        add_node(group, peers[i]->ipport);
        peers[i]->on_message = i < 3 ? peer_sends_garbage : i < 6 ? peer_hangs_up :
                                                        i < 9     ? peer_is_silent :
                                                                    NULL;
    }
    u_assert_int_eq(btc_node_group_connect_next_nodes(group), true);
    RUN_UNTIL(group->event_base, btc_node_group_amount_of_connected_nodes(group, NODE_CONNECTED) == 3 && peers[8]->connections > 0);
    for (size_t i = 0; i < 9; i++) {
        const btc_node* node = vector_idx(group->nodes, i);
        const uint32_t expected = i < 3 ? NODE_MISBEHAVED | NODE_DISCONNECTED :
                                  i < 6 ? NODE_ERRORED | NODE_DISCONNECTED | NODE_DISCONNECTED_FROM_REMOTE_PEER :
                                          NODE_CONNECTED;
        /* how the system reports the end of the connection isn't always the same */
        u_assert_int_eq(node->state & ~(uint32_t)NODE_DISCONNECTED_FROM_REMOTE_PEER, expected & ~(uint32_t)NODE_DISCONNECTED_FROM_REMOTE_PEER);
    }
    u_assert_int_eq(peers[9]->connections, 0); /* not needed yet */

    /* these three never finish the handshake. The timers don't have to be waited for */
    skip_time = 50;
    for (size_t i = 6; i < 9; i++)
        event_active(((btc_node*)vector_idx(group->nodes, i))->timer_event, EV_TIMEOUT, 1);
    event_base_loop(group->event_base, EVLOOP_NONBLOCK);
    u_assert_int_eq(btc_node_group_amount_of_connected_nodes(group, NODE_CONNECTED), 3);
    skip_time = 70;
    for (size_t i = 6; i < 9; i++)
        event_active(((btc_node*)vector_idx(group->nodes, i))->timer_event, EV_TIMEOUT, 1);
    event_base_loop(group->event_base, EVLOOP_NONBLOCK);
    skip_time = 0;
    for (size_t i = 6; i < 9; i++)
        u_assert_int_eq(((btc_node*)vector_idx(group->nodes, i))->state, NODE_ERRORED | NODE_TIMEOUT | NODE_DISCONNECTED);

    const btc_node* last = vector_idx(group->nodes, 9);
    RUN_UNTIL(group->event_base, last->version_handshake);
    u_assert_int_eq(last->version_handshake, true);

    /* nobody is left */
    group->desired_amount_connected_nodes = 2;
    u_assert_int_eq(btc_node_group_connect_next_nodes(group), false);

    /* the loop ends without connections */
    btc_node_group_shutdown(group);
    for (int i = 0; i < 10; i++)
        test_peer_free(peers[i]);
    btc_node_group_event_loop(group);
    btc_node_group_free(group);
}

static int ready_nodes(const btc_node_group* group)
{
    int count = 0;
    for (size_t i = 0; i < group->nodes->len; i++) {
        const btc_node* node = vector_idx(group->nodes, i);
        count += (node->state & NODE_CONNECTED) != 0 && node->version_handshake;
    }
    return count;
}

static int open_connections(btc_node_group* group)
{
    return btc_node_group_amount_of_connected_nodes(group, NODE_CONNECTED) + btc_node_group_amount_of_connected_nodes(group, NODE_CONNECTING);
}

/* More nodes are tried than necessary, but only the desired number stays connected. The others aren't lost: they
   replace the ones that fail, until all of them have failed */
void test_net_surplus_nodes(void)
{
    enum { PEERS = 6 };
    for (int desired = 1; desired <= 2; desired++) {
        btc_node_group* group = btc_node_group_new(NULL);
        group->desired_amount_connected_nodes = desired;
        test_peer* peers[PEERS];
        for (int i = 0; i < PEERS; i++) {
            peers[i] = test_peer_new(group->event_base, group->chainparams);
            u_assert_int_eq(peers[i] != NULL, true);
            add_node(group, peers[i]->ipport);
        }
        u_assert_int_eq(btc_node_group_connect_next_nodes(group), true);
        u_assert_int_eq(open_connections(group), desired * 3);

        for (int failed = 0; failed < PEERS; failed++) {
            const int expected = desired < PEERS - failed ? desired : PEERS - failed;
            RUN_UNTIL(group->event_base, ready_nodes(group) == expected && open_connections(group) == expected);
            u_assert_int_eq(ready_nodes(group), expected);
            u_assert_int_eq(open_connections(group), expected);
            u_assert_int_eq(btc_node_group_connect_next_nodes(group), expected == desired);

            btc_node* node = NULL;
            for (size_t i = 0; i < group->nodes->len; i++) {
                btc_node* other = vector_idx(group->nodes, i);
                if ((other->state & NODE_CONNECTED) != 0)
                    node = other;
                else if ((other->state & NODE_MISBEHAVED) == 0)
                    u_assert_int_eq(other->state == 0 && !other->version_received && !other->event_bev && !other->timer_event, true);
            }
            u_assert_int_eq(node != NULL, true);
            btc_node_misbehave(node);
        }
        u_assert_int_eq(open_connections(group), 0);
        for (int i = 0; i < PEERS; i++)
            test_peer_free(peers[i]);
        btc_node_group_free(group);
    }
}

/* Nodes of the same network are only used if there are no others. Nothing leaves the computer, and the event loop
   doesn't run, so it doesn't matter that nobody answers */
void test_net_different_networks(void)
{
    static const char* const addresses[] = {"127.0.0.1:1", "127.0.0.2:1", "127.0.3.1:1", "127.1.0.1:1", "127.1.0.2:1", "127.2.0.1:1", "127.3.0.1:1", "127.0.0.3:1"};
    enum { NODES = sizeof(addresses) / sizeof(addresses[0]) };
    /* which nodes are used after each call. One node needs 3 candidates */
    static const char* const expected[] = {"1..1.1..", "1..1.11.", "1111111."};
    static const int desired[] = {1, 1, 2};
    btc_node_group* group = btc_node_group_new(NULL);
    for (int i = 0; i < NODES; i++)
        add_node(group, addresses[i]);
    for (int step = 0; step < 3; step++) {
        group->desired_amount_connected_nodes = desired[step];
        if (step == 1) {
            /* a node that has failed doesn't occupy its network, but the others still do */
            btc_node* failed = vector_idx(group->nodes, 5);
            btc_node_disconnect(failed);
            failed->state |= NODE_ERRORED;
        }
        u_assert_int_eq(btc_node_group_connect_next_nodes(group), true);
        char used[NODES + 1] = "";
        for (int i = 0; i < NODES; i++)
            used[i] = ((btc_node*)vector_idx(group->nodes, i))->state != 0 ? '1' : '.';
        u_assert_str_eq(used, expected[step]);
    }
    btc_node_group_free(group);

    /* IPv6, and both versions together. ::1 can be missing, but the attempt is enough */
    static const char* const addresses6[] = {"[::1]:1", "[::1]:2", "127.0.0.1:1", "127.0.0.1:2", "127.1.0.1:1"};
    group = btc_node_group_new(NULL);
    group->desired_amount_connected_nodes = 1;
    for (size_t i = 0; i < sizeof(addresses6) / sizeof(addresses6[0]); i++)
        add_node(group, addresses6[i]);
    ((btc_node*)vector_idx(group->nodes, 0))->state = NODE_CONNECTED;
    group->desired_amount_connected_nodes = 2;
    u_assert_int_eq(btc_node_group_connect_next_nodes(group), true);
    /* 127.0.0.1:1 and 127.1.0.1:1 are first, then the others in their order */
    u_assert_int_eq(((btc_node*)vector_idx(group->nodes, 1))->state != 0, true);
    u_assert_int_eq(((btc_node*)vector_idx(group->nodes, 2))->state, NODE_CONNECTING);
    u_assert_int_eq(((btc_node*)vector_idx(group->nodes, 4))->state, NODE_CONNECTING);
    ((btc_node*)vector_idx(group->nodes, 0))->state = 0;
    btc_node_group_free(group);
}

static char last_log[512];

static int keep_log(const char* format, ...)
{
    va_list args;
    va_start(args, format);
    vsnprintf(last_log, sizeof(last_log), format, args);
    va_end(args);
    return 1;
}

/* the log shows what is requested */
void test_net_log_getdata(void)
{
#define ONES "1111111111111111111111111111111111111111111111111111111111"
    static const struct {
        uint32_t type;
        uint32_t count;
        const char* details;
    } tests[] = {
        {BTC_INV_TYPE_BLOCK, 1, " (block 332211" ONES ")\n"},
        {MSG_WITNESS_BLOCK, 1, " (block with witness 332211" ONES ")\n"},
        {MSG_WITNESS_TX, 1, " (transaction with witness 332211" ONES ")\n"},
        {BTC_INV_TYPE_CMPCT_BLOCK, 1, " (compact block 332211" ONES ")\n"},
        {BTC_INV_TYPE_BLOCK, 3, " (3 items, the first: block 332211" ONES ")\n"},
        {5, 1, " (unknown type 332211" ONES ")\n"},
        {0xffffffff, 1, " (unknown type with witness 332211" ONES ")\n"},
        {BTC_INV_TYPE_BLOCK, 0, "\n"},
    };
    uint256 hash;
    memset(hash, 0x11, sizeof(hash));
    hash[31] = 0x33;
    hash[30] = 0x22;
    fake_node fake;
    fake_node_start(&fake);
    fake.group->log_write_cb = keep_log;
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        char expected[256];
        btc_p2p_inv_msg item;
        cstring* payload = cstr_new_sz(200);
        btc_p2p_msg_inv_init(&item, tests[i].type, hash);
        ser_varlen(payload, tests[i].count);
        for (uint32_t j = 0; j < tests[i].count; j++)
            btc_p2p_msg_inv_ser(&item, payload);
        send_message(fake.node, BTC_MSG_GETDATA, payload->str, payload->len);
        snprintf(expected, sizeof(expected), "sending message to node 1: getdata%s", tests[i].details);
        u_assert_str_eq(last_log, expected);

        cstring* stream = cstr_new_sz(200);
        add_message(stream, BTC_MSG_GETDATA, payload->str, payload->len);
        btc_node_receive(fake.node, stream->str, stream->len);
        snprintf(expected, sizeof(expected), "received command from node 1: getdata%s", tests[i].details);
        u_assert_str_eq(last_log, expected);
        cstr_free(stream, true);

        /* nothing for other commands, or if it is incomplete */
        send_message(fake.node, BTC_MSG_INV, payload->str, payload->len);
        u_assert_str_eq(last_log, "sending message to node 1: inv\n");
        send_message(fake.node, BTC_MSG_GETDATA, payload->str, payload->len < 36 ? 0 : 36);
        u_assert_str_eq(last_log, "sending message to node 1: getdata\n");
        cstr_free(payload, true);
    }
    fake_node_stop(&fake);
}

/* no answer within 10 seconds, simulated with a node that is never told about its connection. On Linux, a local
   connection is complete immediately, so it isn't enough to ignore the socket */
void test_net_connect_timeout(void)
{
    btc_node_group* group = btc_node_group_new(NULL);
    group->periodic_timer_cb = timer_in_the_future;
    test_peer* peer = test_peer_new(group->event_base, group->chainparams);
    add_node(group, peer->ipport);
    btc_node* node = vector_idx(group->nodes, 0);
    u_assert_int_eq(btc_node_group_connect_next_nodes(group), true);
    u_assert_int_eq(node->state, NODE_CONNECTING);
    bufferevent_setcb(node->event_bev, NULL, NULL, NULL, NULL);

    skip_time = 5;
    event_active(node->timer_event, EV_TIMEOUT, 1);
    event_base_loop(group->event_base, EVLOOP_NONBLOCK);
    const uint32_t state_before = node->state;
    skip_time = 15;
    if (node->timer_event)
        event_active(node->timer_event, EV_TIMEOUT, 1);
    event_base_loop(group->event_base, EVLOOP_NONBLOCK);
    skip_time = 0;
    const uint32_t state_after = node->state;
    test_peer_free(peer);
    btc_node_group_free(group);
    u_assert_int_eq(state_before, NODE_CONNECTING);
    u_assert_int_eq(state_after, NODE_ERRORED | NODE_TIMEOUT | NODE_DISCONNECTED);
}

static void set_socket_buffer(struct bufferevent* bev, int option, int size)
{
    setsockopt(bufferevent_getfd(bev), SOL_SOCKET, option, (const void*)&size, sizeof(size));
}

/* the socket of the client only takes a little, so that the rest stays in the memory of libbtc */
static void use_small_socket_buffer(btc_node* node)
{
    if ((node->state & NODE_CONNECTED) && node->event_bev)
        set_socket_buffer(node->event_bev, SO_SNDBUF, 4096);
}

#define TEST_PINGS 150000

static bool peer_floods(test_peer* peer, const char* command, const struct const_buffer* payload)
{
    int* pongs = peer->ctx;
    (void)payload;
    if (strcmp(command, BTC_MSG_PONG) == 0)
        (*pongs)++;
    if (strcmp(command, BTC_MSG_VERACK) != 0)
        return strcmp(command, BTC_MSG_VERSION) != 0; /* the usual handshake */

    /* and now many questions, without reading the answers */
    set_socket_buffer(peer->bev, SO_RCVBUF, 4096);
    bufferevent_disable(peer->bev, EV_READ);
    for (int i = 0; i < TEST_PINGS; i++)
        test_peer_send(peer, BTC_MSG_PING, "12345678", 8);
    return true;
}

/* a peer that doesn't read our answers can't fill the memory */
void test_net_unread_answers(void)
{
    int pongs = 0;
    btc_node_group* group = btc_node_group_new(NULL);
    group->node_connection_state_changed_cb = use_small_socket_buffer;
    group->periodic_timer_cb = timer_in_the_future;
    skip_time = 0;
    test_peer* peer = test_peer_new(group->event_base, group->chainparams);
    peer->on_message = peer_floods;
    peer->ctx = &pongs;
    add_node(group, peer->ipport);
    btc_node* node = vector_idx(group->nodes, 0);
    btc_node_group_connect_next_nodes(group);

    RUN_UNTIL(group->event_base, node->time_read_paused > 0);
    u_assert_int_eq(node->time_read_paused > 0, true);
    for (int i = 0; i < 20; i++)
        event_base_loop(group->event_base, EVLOOP_NONBLOCK);
    /* the limit, and the answers to what was already in the receive buffer */
    u_assert_int_eq(evbuffer_get_length(bufferevent_get_output(node->event_bev)) < 1200000, true);
    u_assert_int_eq(node->state, NODE_CONNECTED);

    /* it continues as soon as the peer reads, and nothing gets lost (one ping belongs to the usual handshake) */
    set_socket_buffer(node->event_bev, SO_SNDBUF, 1 << 18); /* Linux is very slow with small buffers */
    set_socket_buffer(peer->bev, SO_RCVBUF, 1 << 18);
    bufferevent_enable(peer->bev, EV_READ);
    RUN_UNTIL(group->event_base, pongs == TEST_PINGS + 1);
    u_assert_int_eq(pongs, TEST_PINGS + 1);
    u_assert_int_eq(node->time_read_paused == 0, true);

    /* a peer that never reads gets disconnected */
    node->time_read_paused = time(NULL);
    skip_time = 50;
    event_active(node->timer_event, EV_TIMEOUT, 1);
    event_base_loop(group->event_base, EVLOOP_NONBLOCK);
    u_assert_int_eq(node->state, NODE_CONNECTED);
    node->time_read_paused = time(NULL);
    skip_time = 70;
    event_active(node->timer_event, EV_TIMEOUT, 1);
    event_base_loop(group->event_base, EVLOOP_NONBLOCK);
    skip_time = 0;
    u_assert_int_eq(node->state, NODE_ERRORED | NODE_TIMEOUT | NODE_DISCONNECTED);

    test_peer_free(peer);
    btc_node_group_free(group);
}

/* IPv6 addresses didn't fit into the struct */
void test_net_addresses(void)
{
    char ipport[BTC_IPPORT_MAX_SIZE];
    btc_node* node = btc_node_new();
    u_assert_int_eq(btc_node_get_ipport(node, ipport, sizeof(ipport)), false);
    u_assert_str_eq(ipport, "");

    static const char* valid[] = {"1.2.3.4:8333", "255.255.255.255:65535", "[2001:db8::1]:18333", "[2001:db8:1111:2222:3333:4444:5555:6666]:65535"};
    for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        u_assert_int_eq(btc_node_set_ipport(node, valid[i]), true);
        u_assert_int_eq(btc_node_get_ipport(node, ipport, sizeof(ipport)), true);
        u_assert_str_eq(ipport, valid[i]);
    }
    u_assert_int_eq(btc_node_get_ipport(node, ipport, strlen(valid[3])), false); /* no room for the NUL */

    /* the old address stays */
    static const char* invalid[] = {"", "1.2.3:8333", "1.2.3.4:65536", "[2001:db8::1:8333", "localhost:8333"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++)
        u_assert_int_eq(btc_node_set_ipport(node, invalid[i]), false);
    u_assert_int_eq(btc_node_set_ipport(node, NULL), false);
    u_assert_int_eq(btc_node_get_ipport(node, ipport, sizeof(ipport)), true);
    u_assert_str_eq(ipport, valid[3]);
    btc_node_free(node);
}

void test_net_ipv6(void)
{
    btc_node_group* group = btc_node_group_new(NULL);
    test_peer* peer = test_peer_new_ipv6(group->event_base, group->chainparams);
    if (peer) {
        add_node(group, peer->ipport);
        const btc_node* node = vector_idx(group->nodes, 0);
        btc_node_group_connect_next_nodes(group);
        RUN_UNTIL(group->event_base, node->version_handshake);
        u_assert_int_eq(node->version_handshake, true);
    } else {
        printf("this system has no IPv6, skipped\n");
    }
    test_peer_free(peer);
    btc_node_group_free(group);
}

void test_net_address_list(void)
{
    char ipport[BTC_IPPORT_MAX_SIZE];
    char too_long[200];
    alloc_count_start();
    btc_node_group* group = btc_node_group_new(NULL);
    u_assert_int_eq(btc_node_group_add_peers_by_ip_or_seed(group, ""), false);
    u_assert_int_eq(btc_node_group_add_peers_by_ip_or_seed(group, " , ,"), false);
    u_assert_int_eq(btc_node_group_add_peers_by_ip_or_seed(group, "localhost:8333,1.2.3.4:99999"), false);

    /* the buffer for one address had 64 bytes, but no place for the zero at the end */
    for (size_t len = 60; len < sizeof(too_long); len++) {
        memset(too_long, '1', len);
        too_long[len] = 0;
        u_assert_int_eq(btc_node_group_add_peers_by_ip_or_seed(group, too_long), false);
    }
    /* and what didn't fit was cut off: this must not become the port 8333 */
    snprintf(too_long, sizeof(too_long), "1.2.3.4:%051d%s", 0, "83339");
    u_assert_int_eq(btc_node_group_add_peers_by_ip_or_seed(group, too_long), false);
    u_assert_int_eq((int)group->nodes->len, 0);

    u_assert_int_eq(btc_node_group_add_peers_by_ip_or_seed(group, "1.2.3.4:8333,, 1.2.3.4:8334 [2001:DB8:0::1]:8333,bad,1.2.3.4:8333,"), true);
    u_assert_int_eq((int)group->nodes->len, 3);
    btc_node_get_ipport(vector_idx(group->nodes, 2), ipport, sizeof(ipport));
    u_assert_str_eq(ipport, "[2001:db8::1]:8333");

    /* the port of the chain */
    u_assert_int_eq(btc_node_group_add_peers_by_ip_or_seed(group, "1.2.3.4"), false);
    u_assert_int_eq(btc_node_group_add_peers_by_ip_or_seed(group, "5.6.7.8 2001:db8::2 [2001:db8::3]"), true);
    static const char* expected[] = {"5.6.7.8:8333", "[2001:db8::2]:8333", "[2001:db8::3]:8333"};
    u_assert_int_eq((int)group->nodes->len, 6);
    for (size_t i = 0; i < 3; i++) {
        btc_node_get_ipport(vector_idx(group->nodes, 3 + i), ipport, sizeof(ipport));
        u_assert_str_eq(ipport, expected[i]);
    }

    /* nothing new, IPv6 addresses can be written in different ways */
    u_assert_int_eq(btc_node_group_add_peers_by_ip_or_seed(group, "[2001:db8:0:0:0:0:0:1]:8333 1.2.3.4:8334"), false);
    u_assert_int_eq((int)group->nodes->len, 6);
    btc_node_group_free(group);
    const long in_use = alloc_count_in_use();
    alloc_count_stop();
    u_assert_int_eq((int)in_use, 0);
}

/* "localhost" doesn't need a DNS server */
void test_net_dns(void)
{
    alloc_count_start();
    vector* ips = vector_new(1, btc_free);
    u_assert_int_eq(btc_get_peers_from_dns(NULL, ips, 8333, AF_INET), 0);
    u_assert_int_eq(btc_get_peers_from_dns("", ips, 8333, AF_INET), 0);
    u_assert_int_eq(btc_get_peers_from_dns("localhost", NULL, 8333, AF_INET), 0);
    u_assert_int_eq(btc_get_peers_from_dns("localhost", ips, 8333, 12345), 0);
    u_assert_int_eq(btc_get_peers_from_dns("localhost", ips, 0, AF_INET), 0);
    u_assert_int_eq(btc_get_peers_from_dns("localhost", ips, 65536, AF_INET), 0);
    u_assert_int_eq(btc_get_peers_from_dns("localhost", ips, -2147483647, AF_INET), 0); /* was a buffer overflow */
    u_assert_int_eq((int)ips->len, 0);

    u_assert_int_eq(btc_get_peers_from_dns("localhost", ips, 65535, AF_INET) > 0, true);
    u_assert_str_eq((char*)vector_idx(ips, 0), "127.0.0.1:65535");
    vector_resize(ips, 0);

    /* the family was ignored. Not every system has an IPv6 address for this name */
    const int found = btc_get_peers_from_dns("localhost", ips, 8333, AF_INET6);
    u_assert_int_eq((int)ips->len, found);
    for (size_t i = 0; i < ips->len; i++)
        u_assert_int_eq(((char*)vector_idx(ips, i))[0], '[');
    vector_free(ips, true);

    /* all seeds are used, no matter where in the array they are, and every address only once */
    btc_chainparams* chain = btc_malloc(sizeof(*chain));
    memcpy(chain, &btc_chainparams_regtest, sizeof(*chain)); /* some fields are const */
    btc_node_group* group = btc_node_group_new(chain);
    u_assert_int_eq(btc_node_group_add_peers_by_ip_or_seed(group, NULL), false); /* no seeds */
    snprintf(chain->dnsseeds[2].domain, sizeof(chain->dnsseeds[2].domain), "localhost");
    snprintf(chain->dnsseeds[7].domain, sizeof(chain->dnsseeds[7].domain), "localhost");
    u_assert_int_eq(btc_node_group_add_peers_by_ip_or_seed(group, NULL), true);
    const size_t count = group->nodes->len;
    int ipv4 = 0;
    for (size_t i = 0; i < count; i++) {
        char ipport[BTC_IPPORT_MAX_SIZE];
        btc_node_get_ipport(vector_idx(group->nodes, i), ipport, sizeof(ipport));
        ipv4 += strcmp(ipport, "127.0.0.1:18444") == 0;
    }
    u_assert_int_eq(ipv4 <= 1, true);
    u_assert_int_eq(btc_node_group_add_peers_by_ip_or_seed(group, NULL), false);
    u_assert_int_eq((int)group->nodes->len, (int)count);
    btc_free(chain);
    btc_node_group_free(group);
    const long in_use = alloc_count_in_use();
    alloc_count_stop();
    u_assert_int_eq((int)in_use, 0);

    /* the real seeds */
    u_assert_str_eq(btc_chainparams_main.dnsseeds[6].domain, "seed.bitcoin.wiz.biz");
    u_assert_str_eq(btc_chainparams_main.dnsseeds[7].domain, "");
    u_assert_str_eq(btc_chainparams_test.dnsseeds[3].domain, "testnet-seed.bluematt.me");
    u_assert_str_eq(btc_chainparams_test.dnsseeds[4].domain, "");
}
