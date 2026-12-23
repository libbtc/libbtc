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

/* sigaction and getaddrinfo are part of POSIX, Linux hides them in strict C99. Has
   to be the first line of code. */
#define _DEFAULT_SOURCE 1

#include <btc/net.h>

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#endif

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <btc/buffer.h>
#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/memory.h>
#include <btc/protocol.h>
#include <btc/serialize.h>
#include <btc/utils.h>

static const int BTC_PERIODICAL_NODE_TIMER_S = 3;
static const unsigned int BTC_PING_INTERVAL_S = 180;
static const unsigned int BTC_CONNECT_TIMEOUT_S = 10;
/* from the start of the connection until the peer has sent "version" and "verack" */
static const unsigned int BTC_HANDSHAKE_TIMEOUT_S = 60;
/* how long a peer may leave our answers unread */
static const unsigned int BTC_SEND_TIMEOUT_S = 60;
/* with more unsent data than this, nothing is read from the peer, so that it can't ask for more */
static const size_t BTC_MAX_UNSENT_SIZE = 1000000;
/* a larger receive buffer is given back after the large message is done */
static const size_t BTC_MAX_IDLE_BUFFER_SIZE = 65536;
/* how many addresses of one DNS seed are used */
static const int BTC_MAX_PEERS_PER_SEED = 64;
/* how many DNS seeds should answer */
static const int BTC_MIN_SEEDS = 3;

int net_write_log_printf(const char* format, ...)
{
    va_list args;
    va_start(args, format);
    printf("DEBUG :");
    vprintf(format, args);
    va_end(args);
    return 1;
}

static int net_write_log_null(const char* format, ...)
{
    (void)format;
    return 1;
}

static bool node_is_connected(const btc_node* node)
{
    return (node->state & NODE_CONNECTED) == NODE_CONNECTED;
}

/* ends a connection, and connects to a different node if necessary */
static void node_fail(btc_node* node, uint32_t reason)
{
    node->state = NODE_ERRORED | reason;
    btc_node_connection_state_changed(node);
}

/* =================================== */
/* CALLBACKS OF LIBEVENT */
/* =================================== */

static void read_cb(struct bufferevent* bev, void* ctx)
{
    btc_node* node = (btc_node*)ctx;
    struct evbuffer* input = bufferevent_get_input(bev);
    struct evbuffer_iovec chunk;

    /* btc_node_receive copies the data. If it returns false, bev doesn't belong to the node any more */
    while (evbuffer_peek(input, -1, NULL, &chunk, 1) > 0) {
        if (!btc_node_receive(node, chunk.iov_base, chunk.iov_len))
            return;
        evbuffer_drain(input, chunk.iov_len);
    }
}

/* everything has been sent */
static void write_cb(struct bufferevent* bev, void* ctx)
{
    btc_node* node = (btc_node*)ctx;
    if (node->time_read_paused > 0) {
        node->time_read_paused = 0;
        bufferevent_enable(bev, EV_READ);
    }
}

static void event_cb(struct bufferevent* bev, short type, void* ctx)
{
    (void)bev;
    btc_node* node = (btc_node*)ctx;
    btc_node_group* group = node->nodegroup;

    if (type & BEV_EVENT_CONNECTED) {
        group->log_write_cb("Successfully connected to node %d.\n", node->nodeid);
        node->state |= NODE_CONNECTED;
        node->state &= ~NODE_CONNECTING;
        btc_node_connection_state_changed(node);
    } else if (type & BEV_EVENT_EOF) {
        group->log_write_cb("Disconnected from the remote peer %d.\n", node->nodeid);
        node_fail(node, NODE_DISCONNECTED | NODE_DISCONNECTED_FROM_REMOTE_PEER);
    } else if (type & BEV_EVENT_ERROR) {
        group->log_write_cb("Error connecting to node %d.\n", node->nodeid);
        node_fail(node, NODE_DISCONNECTED);
    }
    group->log_write_cb("Connected nodes: %d\n", btc_node_group_amount_of_connected_nodes(group, NODE_CONNECTED));
}

static void node_send_ping(btc_node* node)
{
    uint8_t nonce[8];
    btc_cheap_random_bytes(nonce, sizeof(nonce));
    cstring* pingmsg = btc_p2p_message_new(node->nodegroup->chainparams->netmagic, BTC_MSG_PING, nonce, sizeof(nonce));
    btc_node_send(node, pingmsg);
    cstr_free(pingmsg, true);
}

static void node_periodical_timer(evutil_socket_t fd, short event, void* ctx)
{
    (void)fd;
    (void)event;
    btc_node* node = (btc_node*)ctx;
    btc_node_group* group = node->nodegroup;
    uint64_t now = time(NULL);

    /* pass data to the callback and give it a chance to cancel the call */
    if (group->periodic_timer_cb && !group->periodic_timer_cb(node, &now))
        return;

    if ((node->state & NODE_CONNECTING) == NODE_CONNECTING) {
        if (node->time_started_con + BTC_CONNECT_TIMEOUT_S < now) {
            group->log_write_cb("Timeout connecting to node %d.\n", node->nodeid);
            node_fail(node, NODE_TIMEOUT);
        }
        return;
    }
    if (!node_is_connected(node)) /* the callback has disconnected it */
        return;

    if (!node->version_handshake) {
        if (node->time_started_con + BTC_HANDSHAKE_TIMEOUT_S < now) {
            group->log_write_cb("No handshake in time with node %d.\n", node->nodeid);
            node_fail(node, NODE_TIMEOUT);
        }
    } else if (node->time_read_paused > 0) {
        if (node->time_read_paused + BTC_SEND_TIMEOUT_S < now) {
            group->log_write_cb("Node %d doesn't read our messages.\n", node->nodeid);
            node_fail(node, NODE_TIMEOUT);
        }
    } else if (node->lastping + BTC_PING_INTERVAL_S < now) {
        node_send_ping(node);
        node->lastping = now;
    }
}

/* =================================== */
/* NODES */
/* =================================== */

btc_node* btc_node_new(void)
{
    btc_node* node = btc_calloc(1, sizeof(*node));
    node->recvBuffer = cstr_new_sz(BTC_P2P_MESSAGE_CHUNK_SIZE);
    return node;
}

bool btc_node_set_ipport(btc_node* node, const char* ipport)
{
    struct sockaddr_storage addr;
    int outlen = (int)sizeof(addr);
    memset(&addr, 0, sizeof(addr));

    /* 0 == no error */
    if (!ipport || evutil_parse_sockaddr_port(ipport, (struct sockaddr*)&addr, &outlen) != 0)
        return false;
    node->addr = addr;
    return true;
}

/* writes the address as text, BTC_IPPORT_MAX_SIZE bytes are always enough */
static bool sockaddr_to_ipport(const struct sockaddr* addr, unsigned int port, char* str, size_t size)
{
    char ip[INET6_ADDRSTRLEN];
    const bool ipv6 = addr->sa_family == AF_INET6;
    const void* binary = ipv6 ? (const void*)&((const struct sockaddr_in6*)addr)->sin6_addr : (const void*)&((const struct sockaddr_in*)addr)->sin_addr;

    if (size > 0)
        str[0] = 0;
    if ((!ipv6 && addr->sa_family != AF_INET) || !evutil_inet_ntop(addr->sa_family, binary, ip, sizeof(ip)))
        return false;
    const int len = snprintf(str, size, ipv6 ? "[%s]:%u" : "%s:%u", ip, port);
    return len > 0 && (size_t)len < size;
}

bool btc_node_get_ipport(const btc_node* node, char* ipport_out, size_t size)
{
    const bool ipv6 = node->addr.ss_family == AF_INET6;
    const uint16_t port = ipv6 ? ((const struct sockaddr_in6*)&node->addr)->sin6_port : ((const struct sockaddr_in*)&node->addr)->sin_port;
    return sockaddr_to_ipport((const struct sockaddr*)&node->addr, ntohs(port), ipport_out, size);
}

static void btc_node_release_events(btc_node* node)
{
    if (node->event_bev) {
        bufferevent_free(node->event_bev);
        node->event_bev = NULL;
    }

    if (node->timer_event) {
        event_free(node->timer_event); /* also removes it from the loop */
        node->timer_event = NULL;
    }
}

/* A peer can make us store almost 4 MB. Don't keep a buffer of this size for longer than necessary */
static void node_shrink_buffer(btc_node* node)
{
    if (node->recvBuffer->alloc > BTC_MAX_IDLE_BUFFER_SIZE && node->recvBuffer->len <= BTC_P2P_MESSAGE_CHUNK_SIZE) {
        cstring* smaller = cstr_new_buf(node->recvBuffer->str, node->recvBuffer->len);
        cstr_free(node->recvBuffer, true);
        node->recvBuffer = smaller;
    }
}

bool btc_node_missbehave(btc_node* node)
{
    node->nodegroup->log_write_cb("Mark node %d as misbehaved\n", node->nodeid);
    node->state |= NODE_MISSBEHAVED;
    btc_node_connection_state_changed(node);
    return false;
}

void btc_node_disconnect(btc_node* node)
{
    if ((node->state & (NODE_CONNECTED | NODE_CONNECTING)) != 0) {
        node->nodegroup->log_write_cb("Disconnect node %d\n", node->nodeid);
    }
    /* release buffer and timer event */
    btc_node_release_events(node);

    node->state &= ~NODE_CONNECTING;
    node->state &= ~NODE_CONNECTED;
    node->state |= NODE_DISCONNECTED;

    node->time_started_con = 0;
    node->time_read_paused = 0;

    if (!node->receiving) {
        cstr_resize(node->recvBuffer, 0);
        node_shrink_buffer(node);
    }
}

void btc_node_free(btc_node* node)
{
    if (!node)
        return;
    btc_node_disconnect(node);
    cstr_free(node->recvBuffer, true);
    btc_free(node);
}

static void btc_node_free_cb(void* obj)
{
    btc_node_free((btc_node*)obj);
}

/* =================================== */
/* NODE GROUPS */
/* =================================== */

btc_node_group* btc_node_group_new(const btc_chainparams* chainparams)
{
    btc_node_group* node_group = btc_calloc(1, sizeof(*node_group));
    node_group->event_base = event_base_new();
    if (!node_group->event_base) {
        btc_free(node_group);
        return NULL;
    }

    node_group->nodes = vector_new(1, btc_node_free_cb);
    node_group->chainparams = (chainparams ? chainparams : &btc_chainparams_main);
    snprintf(node_group->clientstr, sizeof(node_group->clientstr), "libbtc 0.1");
    node_group->log_write_cb = net_write_log_null;
    node_group->desired_amount_connected_nodes = 3;

    return node_group;
}

void btc_node_group_shutdown(btc_node_group* group)
{
    for (size_t i = 0; i < group->nodes->len; i++) {
        btc_node* node = vector_idx(group->nodes, i);
        btc_node_disconnect(node);
    }
}

void btc_node_group_free(btc_node_group* group)
{
    if (!group)
        return;

    /* free the nodes first: their bufferevents and timers belong to the event base */
    vector_free(group->nodes, true);
    event_base_free(group->event_base);
    btc_free(group);
}

void btc_node_group_event_loop(btc_node_group* group)
{
#ifndef _WIN32
    /* writing to a connection that was reset by the peer raises SIGPIPE, which
       terminates the process by default. Ignore it while the loop is running
       (the write then fails with EPIPE), but respect a handler of the application */
    struct sigaction old_action;
    bool ignore_sigpipe = (sigaction(SIGPIPE, NULL, &old_action) == 0 &&
                           !(old_action.sa_flags & SA_SIGINFO) && old_action.sa_handler == SIG_DFL);
    if (ignore_sigpipe) {
        struct sigaction action = old_action;
        action.sa_handler = SIG_IGN;
        sigaction(SIGPIPE, &action, NULL);
    }
#endif

    event_base_dispatch(group->event_base);

#ifndef _WIN32
    if (ignore_sigpipe)
        sigaction(SIGPIPE, &old_action, NULL);
#endif
}

void btc_node_group_add_node(btc_node_group* group, btc_node* node)
{
    vector_add(group->nodes, node);
    node->nodegroup = group;
    node->nodeid = (int)group->nodes->len;
}

int btc_node_group_amount_of_connected_nodes(btc_node_group* group, enum NODE_STATE state)
{
    int cnt = 0;
    for (size_t i = 0; i < group->nodes->len; i++) {
        btc_node* node = vector_idx(group->nodes, i);
        if ((node->state & state) == state)
            cnt++;
    }
    return cnt;
}

/* the size of the address, connect() doesn't accept a larger one on every system */
static int node_addr_size(const btc_node* node)
{
    switch (node->addr.ss_family) {
    case AF_INET: return (int)sizeof(struct sockaddr_in);
    case AF_INET6: return (int)sizeof(struct sockaddr_in6);
    default: return 0;
    }
}

/* returns false if the connection has failed immediately, for example without a route to the node */
static bool node_connect(btc_node* node)
{
    btc_node_group* group = node->nodegroup;
    const struct timeval interval = {BTC_PERIODICAL_NODE_TIMER_S, 0};

    /* Everything has to be ready before the call, because it may already call event_cb */
    node->time_started_con = time(NULL);
    node->state |= NODE_CONNECTING;
    node->event_bev = bufferevent_socket_new(group->event_base, -1, BEV_OPT_CLOSE_ON_FREE);
    node->timer_event = event_new(group->event_base, -1, EV_TIMEOUT | EV_PERSIST, node_periodical_timer, node);
    if (node_addr_size(node) > 0 && node->event_bev && node->timer_event && event_add(node->timer_event, &interval) == 0) {
        bufferevent_setcb(node->event_bev, read_cb, write_cb, event_cb, node);
        bufferevent_enable(node->event_bev, EV_READ | EV_WRITE);
        if (bufferevent_socket_connect(node->event_bev, (struct sockaddr*)&node->addr, node_addr_size(node)) == 0)
            return true;
    }
    btc_node_disconnect(node);
    node->state |= NODE_ERRORED;
    return false;
}

bool btc_node_group_connect_next_nodes(btc_node_group* group)
{
    int missing = group->desired_amount_connected_nodes - btc_node_group_amount_of_connected_nodes(group, NODE_CONNECTED);
    if (missing <= 0)
        return true;

    /* many nodes can't be reached, so try more of them at the same time */
    int64_t connect_amount = (int64_t)missing * 3 - btc_node_group_amount_of_connected_nodes(group, NODE_CONNECTING);
    if (connect_amount <= 0)
        return true;

    bool connected_at_least_to_one_node = false;
    const uint32_t used = NODE_CONNECTED | NODE_CONNECTING | NODE_DISCONNECTED | NODE_ERRORED;
    for (size_t i = 0; i < group->nodes->len && connect_amount > 0; i++) {
        btc_node* node = vector_idx(group->nodes, i);
        if ((node->state & used) != 0)
            continue;

        group->log_write_cb("Trying to connect to %d...\n", node->nodeid);
        if (!node_connect(node)) {
            group->log_write_cb("Error connecting to node %d.\n", node->nodeid);
            continue;
        }
        connected_at_least_to_one_node = true;
        connect_amount--;
    }
    /* node group misses a node to connect to */
    return connected_at_least_to_one_node;
}

void btc_node_connection_state_changed(btc_node* node)
{
    btc_node_group* group = node->nodegroup;
    if (group->node_connection_state_changed_cb)
        group->node_connection_state_changed_cb(node);

    if ((node->state & (NODE_ERRORED | NODE_MISSBEHAVED)) != 0) {
        /* this node isn't used again */
        btc_node_disconnect(node);

        /* connect to more nodes if required */
        if (group->should_connect_to_more_nodes_cb && !group->should_connect_to_more_nodes_cb(node))
            return;
        const int used = btc_node_group_amount_of_connected_nodes(group, NODE_CONNECTED) +
                         btc_node_group_amount_of_connected_nodes(group, NODE_CONNECTING);
        if (used < group->desired_amount_connected_nodes)
            btc_node_group_connect_next_nodes(group);
    } else if (node_is_connected(node)) {
        btc_node_send_version(node);
    }
}

/* =================================== */
/* MESSAGES */
/* =================================== */

bool btc_node_receive(btc_node* node, const void* data, size_t len)
{
    if (!node_is_connected(node) || !cstr_append_buf(node->recvBuffer, data, len))
        return false;

    /* the callbacks can disconnect the node, but recvBuffer has to stay until the end of this function */
    size_t done = 0;
    node->receiving = true;
    while (node_is_connected(node) && node->recvBuffer->len - done >= BTC_P2P_HDRSZ) {
        struct const_buffer buf = {node->recvBuffer->str + done, node->recvBuffer->len - done};
        btc_p2p_msg_hdr hdr;
        btc_p2p_deser_msghdr(&hdr, &buf);
        if (!btc_p2p_msghdr_is_valid(&hdr, node->nodegroup->chainparams->netmagic)) {
            btc_node_missbehave(node);
            break;
        }
        if (buf.len < hdr.data_len)
            break; /* wait for the rest */
        if (!btc_p2p_msg_checksum_ok(&hdr, buf.p)) {
            btc_node_missbehave(node);
            break;
        }

        /* only this message, not what comes after it */
        buf.len = hdr.data_len;
        btc_node_parse_message(node, &hdr, &buf);
        done += BTC_P2P_HDRSZ + hdr.data_len;
    }
    node->receiving = false;

    const bool connected = node_is_connected(node);
    if (!connected)
        done = node->recvBuffer->len;
    if (done > 0)
        cstr_erase(node->recvBuffer, 0, (ssize_t)done);
    node_shrink_buffer(node);
    return connected;
}

bool btc_node_send(btc_node* node, const cstring* data)
{
    if (!data || !node_is_connected(node) || !node->event_bev)
        return false;

    if (data->len >= BTC_P2P_HDRSZ)
        node->nodegroup->log_write_cb("sending message to node %d: %.*s\n", node->nodeid, BTC_P2P_COMMAND_SIZE, data->str + 4);
    if (bufferevent_write(node->event_bev, data->str, data->len) != 0)
        return false;

    /* the peer has to read our answers before it can ask for more, otherwise they would fill the memory */
    if (node->time_read_paused == 0 && evbuffer_get_length(bufferevent_get_output(node->event_bev)) > BTC_MAX_UNSENT_SIZE) {
        node->time_read_paused = time(NULL);
        bufferevent_disable(node->event_bev, EV_READ);
    }
    return true;
}

void btc_node_send_version(btc_node* node)
{
    if (!node)
        return;

    /* get new string buffer */
    cstring* version_msg_cstr = cstr_new_sz(256);

    /* copy socket_addr to p2p addr */
    btc_p2p_address fromAddr;
    btc_p2p_address_init(&fromAddr);
    btc_p2p_address toAddr;
    btc_p2p_address_init(&toAddr);
    btc_addr_to_p2paddr((const struct sockaddr*)&node->addr, &toAddr);

    /* create a serialized version message */
    btc_p2p_version_msg version_msg;
    btc_p2p_msg_version_init(&version_msg, &fromAddr, &toAddr, node->nodegroup->clientstr, true);
    btc_p2p_msg_version_ser(&version_msg, version_msg_cstr);

    /* create p2p message */
    cstring* p2p_msg = btc_p2p_message_new(node->nodegroup->chainparams->netmagic, BTC_MSG_VERSION, version_msg_cstr->str, version_msg_cstr->len);

    /* send message */
    btc_node_send(node, p2p_msg);

    /* cleanup */
    cstr_free(version_msg_cstr, true);
    cstr_free(p2p_msg, true);
}

/* the text of a peer could contain control characters for the terminal */
static void make_printable(char* text)
{
    for (; *text; text++) {
        if (*text < 0x20 || *text > 0x7e)
            *text = '?';
    }
}

static bool node_handle_version(btc_node* node, struct const_buffer* buf)
{
    btc_p2p_version_msg msg;
    if (!btc_p2p_msg_version_deser(&msg, buf))
        return btc_node_missbehave(node);
    if (node->version_received)
        return true; /* only the first one counts */

    make_printable(msg.useragent);
    node->nodegroup->log_write_cb("Connected to node %d: %s (%d)\n", node->nodeid, msg.useragent, msg.start_height);
    node->version_received = true;
    node->services = msg.services;
    node->bestknownheight = msg.start_height > 0 ? (unsigned int)msg.start_height : 0;

    if ((msg.services & BTC_NODE_NETWORK) != BTC_NODE_NETWORK) {
        node->nodegroup->log_write_cb("Node %d doesn't have the full chain\n", node->nodeid);
        node_fail(node, NODE_DISCONNECTED);
        return false;
    }

    /* confirm version via verack */
    cstring* verack = btc_p2p_message_new(node->nodegroup->chainparams->netmagic, BTC_MSG_VERACK, NULL, 0);
    btc_node_send(node, verack);
    cstr_free(verack, true);
    return true;
}

static bool node_handle_verack(btc_node* node)
{
    if (!node->version_received)
        return btc_node_missbehave(node);
    if (node->version_handshake)
        return true;

    /* execute callback and inform that the node is ready for custom message logic */
    node->version_handshake = true;
    if (node->nodegroup->handshake_done_cb)
        node->nodegroup->handshake_done_cb(node);
    return node_is_connected(node);
}

/* send the same bytes back */
static bool node_handle_ping(btc_node* node, struct const_buffer* buf)
{
    uint8_t nonce[8];
    if (!deser_bytes(nonce, buf, sizeof(nonce)))
        return btc_node_missbehave(node);

    cstring* pongmsg = btc_p2p_message_new(node->nodegroup->chainparams->netmagic, BTC_MSG_PONG, nonce, sizeof(nonce));
    btc_node_send(node, pongmsg);
    cstr_free(pongmsg, true);
    return true;
}

bool btc_node_parse_message(btc_node* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf)
{
    btc_node_group* group = node->nodegroup;
    group->log_write_cb("received command from node %d: %s\n", node->nodeid, hdr->command);

    /* everybody gets the complete payload, no matter what the others have read */
    struct const_buffer payload = *buf;

    /* the callback can decide to run the internal base message logic */
    const bool internal_logic = !group->parse_cmd_cb || group->parse_cmd_cb(node, hdr, &payload);
    if (!node_is_connected(node))
        return false;

    const bool is_version = strcmp(hdr->command, BTC_MSG_VERSION) == 0;
    const bool is_verack = strcmp(hdr->command, BTC_MSG_VERACK) == 0;
    if (internal_logic) {
        payload = *buf;
        if (is_version && !node_handle_version(node, &payload))
            return false;
        if (is_verack && !node_handle_verack(node))
            return false;
        if (node->version_handshake && strcmp(hdr->command, BTC_MSG_PING) == 0 && !node_handle_ping(node, &payload))
            return false;
    }

    /* pass data to the "post command" callback */
    if (group->postcmd_cb && (node->version_handshake || is_version || is_verack)) {
        payload = *buf;
        group->postcmd_cb(node, hdr, &payload);
    }
    return node_is_connected(node);
}

/* =================================== */
/* DNS */
/* =================================== */

int btc_get_peers_from_dns(const char* seed, vector* ips_out, int port, int family)
{
    if (!seed || !seed[0] || !ips_out || port < 1 || port > 65535 ||
        (family != AF_INET && family != AF_INET6 && family != AF_UNSPEC))
        return 0;

    struct evutil_addrinfo hints;
    struct evutil_addrinfo* addresses = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    if (family == AF_UNSPEC)
        hints.ai_flags = EVUTIL_AI_ADDRCONFIG; /* only what this computer can use */
    if (evutil_getaddrinfo(seed, NULL, &hints, &addresses) != 0)
        return 0;

    int added = 0;
    for (const struct evutil_addrinfo* address = addresses; address && added < BTC_MAX_PEERS_PER_SEED; address = address->ai_next) {
        char ipport[BTC_IPPORT_MAX_SIZE];
        if (!sockaddr_to_ipport(address->ai_addr, (unsigned int)port, ipport, sizeof(ipport)))
            continue;
        char* copy = btc_malloc(strlen(ipport) + 1);
        memcpy(copy, ipport, strlen(ipport) + 1);
        if (!vector_add(ips_out, copy)) {
            btc_free(copy);
            break;
        }
        added++;
    }
    evutil_freeaddrinfo(addresses);
    return added;
}

/* random order, so that a single seed can't choose the peers by the order of its answer */
static void shuffle(void** items, size_t count)
{
    for (size_t i = count; i > 1; i--) {
        uint32_t random;
        btc_cheap_random_bytes((uint8_t*)&random, sizeof(random));
        void** other = &items[random % i];
        void* tmp = items[i - 1];
        items[i - 1] = *other;
        *other = tmp;
    }
}

/* returns false if the address is invalid, or if the group already has it */
static bool group_add_address(btc_node_group* group, const char* ipport)
{
    char wanted[BTC_IPPORT_MAX_SIZE];
    char existing[BTC_IPPORT_MAX_SIZE];
    btc_node* node = btc_node_new();
    bool usable = btc_node_set_ipport(node, ipport);
    /* both types have the port at a different place */
    uint16_t* port = node->addr.ss_family == AF_INET6 ? &((struct sockaddr_in6*)&node->addr)->sin6_port : &((struct sockaddr_in*)&node->addr)->sin_port;
    if (usable && *port == 0)
        *port = htons((uint16_t)group->chainparams->default_port);
    usable = usable && btc_node_get_ipport(node, wanted, sizeof(wanted));
    for (size_t i = 0; usable && i < group->nodes->len; i++) {
        const btc_node* other = vector_idx(group->nodes, i);
        usable = !btc_node_get_ipport(other, existing, sizeof(existing)) || strcmp(wanted, existing) != 0;
    }
    if (!usable) {
        btc_node_free(node);
        return false;
    }
    btc_node_group_add_node(group, node);
    return true;
}

static bool group_add_peers_from_seeds(btc_node_group* group)
{
    const btc_chainparams* chain = group->chainparams;
    void* seeds[sizeof(chain->dnsseeds) / sizeof(chain->dnsseeds[0])];
    size_t seed_count = 0;
    for (size_t i = 0; i < sizeof(seeds) / sizeof(seeds[0]); i++) {
        if (chain->dnsseeds[i].domain[0])
            seeds[seed_count++] = (void*)chain->dnsseeds[i].domain;
    }
    shuffle(seeds, seed_count);

    /* more than one, because a single seed could answer with nothing but its own nodes */
    vector* addresses = vector_new(64, btc_free);
    int answers = 0;
    for (size_t i = 0; i < seed_count && answers < BTC_MIN_SEEDS; i++) {
        const int found = btc_get_peers_from_dns(seeds[i], addresses, chain->default_port, AF_UNSPEC);
        group->log_write_cb("%d addresses from the DNS seed %s\n", found, (const char*)seeds[i]);
        if (found > 0)
            answers++;
    }

    bool added = false;
    shuffle(addresses->data, addresses->len);
    for (size_t i = 0; i < addresses->len; i++) {
        if (group_add_address(group, vector_idx(addresses, i)))
            added = true;
    }
    vector_free(addresses, true);
    return added;
}

bool btc_node_group_add_peers_by_ip_or_seed(btc_node_group* group, const char* ips)
{
    if (!ips)
        return group_add_peers_from_seeds(group);

    bool added = false;
    while (*ips) {
        /* one address, without the spaces around it */
        ips += strspn(ips, ", ");
        const size_t len = strcspn(ips, ", ");
        char ipport[BTC_IPPORT_MAX_SIZE];
        if (len > 0 && len < sizeof(ipport)) {
            memcpy(ipport, ips, len);
            ipport[len] = 0;
            if (group_add_address(group, ipport))
                added = true;
            else
                group->log_write_cb("Invalid or repeated address: %s\n", ipport);
        } else if (len > 0) {
            group->log_write_cb("Too long for an address\n");
        }
        ips += len;
    }
    return added;
}
