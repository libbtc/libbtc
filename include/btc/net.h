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

#ifndef __LIBBTC_NET_H__
#define __LIBBTC_NET_H__

#include "btc.h"
#include "buffer.h"
#include "chainparams.h"
#include "cstr.h"
#include "protocol.h"
#include "vector.h"

LIBBTC_BEGIN_DECL

/* lets the compiler check the arguments of the log functions */
#if defined(__GNUC__) && !defined(_WIN32)
#define LIBBTC_PRINTF_FORMAT(format_pos, args_pos) __attribute__((format(printf, format_pos, args_pos)))
#else
#define LIBBTC_PRINTF_FORMAT(format_pos, args_pos) /* empty */
#endif

static const unsigned int BTC_P2P_MESSAGE_CHUNK_SIZE = 4096;

enum NODE_STATE {
    NODE_CONNECTING = (1 << 0),
    NODE_CONNECTED = (1 << 1),
    NODE_ERRORED = (1 << 2),
    NODE_TIMEOUT = (1 << 3),
    NODE_HEADERSYNC = (1 << 4),
    NODE_BLOCKSYNC = (1 << 5),
    NODE_MISSBEHAVED = (1 << 6),
    NODE_DISCONNECTED = (1 << 7),
    NODE_DISCONNECTED_FROM_REMOTE_PEER = (1 << 8),
};

/* A group of nodes that share one event loop. Everything happens in the thread that
   runs the loop, there are no locks.

   Callbacks may disconnect nodes, and may stop the loop. But they must not free a node
   or the group, because the caller still works with them. */
struct btc_node_;
typedef struct btc_node_group_ {
    void* ctx; /* for the application, useful together with the callbacks */
    struct event_base* event_base;
    vector* nodes; /* the nodes of the group, which owns them */
    char clientstr[1024];
    int desired_amount_connected_nodes;
    const btc_chainparams* chainparams;

    /* callbacks, all of them can be NULL except for the log */

    /* log function, does nothing by default. The text contains data of the peers, but no control characters */
    int (*log_write_cb)(const char* format, ...) LIBBTC_PRINTF_FORMAT(1, 2);
    /* called for every message with a valid header and checksum, also before the handshake. buf is the payload.
       Return false to skip the internal logic (version, verack and ping) */
    bool (*parse_cmd_cb)(struct btc_node_* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf);
    /* called after the internal logic, if the node is still connected. buf is the payload.
       Before the end of the handshake, only "version" and "verack" get here */
    void (*postcmd_cb)(struct btc_node_* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf);
    /* called if a node was connected, or if its connection ends for another reason than btc_node_disconnect */
    void (*node_connection_state_changed_cb)(struct btc_node_* node);
    /* called after the connection to a node has ended, return false to not connect to another one */
    bool (*should_connect_to_more_nodes_cb)(struct btc_node_* node);
    /* called once per node, from now on it accepts all messages */
    void (*handshake_done_cb)(struct btc_node_* node);
    /* called every few seconds for each node, return false to skip the internal logic (timeouts and pings) */
    bool (*periodic_timer_cb)(struct btc_node_* node, uint64_t* time);
} btc_node_group;

/* a peer, and the connection to it */
typedef struct btc_node_ {
    struct sockaddr_storage addr; /* IPv4 or IPv6 */
    struct bufferevent* event_bev;
    struct event* timer_event;
    btc_node_group* nodegroup;
    int nodeid;
    uint64_t lastping;
    uint64_t time_started_con;
    uint64_t time_read_paused; /* since when we don't read, because the peer doesn't read our answers. 0: we do */

    cstring* recvBuffer; /* the start of a message that isn't complete yet */
    bool receiving; /* btc_node_receive is working with recvBuffer */
    uint64_t services; /* flags of the peer, see enum service_bits */
    uint32_t state; /* flags of enum NODE_STATE */
    bool version_received;
    bool version_handshake; /* the handshake is complete */

    /* what the peer claims to have */
    unsigned int bestknownheight;
    uint256 announced_block; /* the last new block it has announced to the SPV client, or zero */

    uint32_t hints; /* can be used for user defined state */
} btc_node;

/* log function that prints to stdout */
LIBBTC_API int net_write_log_printf(const char* format, ...) LIBBTC_PRINTF_FORMAT(1, 2);

/* =================================== */
/* NODES */
/* =================================== */

/* create new node object */
LIBBTC_API btc_node* btc_node_new(void);
LIBBTC_API void btc_node_free(btc_node* node);

//! set the address of a node, "1.2.3.4:8333" or "[2001:db8::1]:8333"
//! returns false if it can't be parsed, host names aren't resolved. Without a port, it is 0
LIBBTC_API bool btc_node_set_ipport(btc_node* node, const char* ipport);

/* room for "[IPv6 address]:port" and a NUL */
#define BTC_IPPORT_MAX_SIZE 64

//! write the address of a node in the format of btc_node_set_ipport, size is the size of ipport_out
//! returns false (and an empty string) if the node has no address, and also if it doesn't fit
LIBBTC_API bool btc_node_get_ipport(const btc_node* node, char* ipport_out, size_t size);

//! disconnect a node, it isn't used again. Doesn't call a callback and doesn't connect to another node
LIBBTC_API void btc_node_disconnect(btc_node* node);

//! disconnect a node that has violated the protocol, and connect to another one if necessary
//! always returns false
LIBBTC_API bool btc_node_missbehave(btc_node* node);

//! process bytes that were received from the peer, in pieces of any size
//! Calls the callbacks of the group for every complete message. Only a message that isn't complete yet is stored.
//! returns false if the node isn't connected (any more), for example because the data was invalid
LIBBTC_API bool btc_node_receive(btc_node* node, const void* data, size_t len);

/* =================================== */
/* NODE GROUPS */
/* =================================== */

/* create a new node group */
LIBBTC_API btc_node_group* btc_node_group_new(const btc_chainparams* chainparams);
LIBBTC_API void btc_node_group_free(btc_node_group* group);

/* disconnect all peers */
LIBBTC_API void btc_node_group_shutdown(btc_node_group* group);

/* add a node to a node group */
LIBBTC_API void btc_node_group_add_node(btc_node_group* group, btc_node* node);

/* start node groups event loop */
LIBBTC_API void btc_node_group_event_loop(btc_node_group* group);

//! connect to more nodes, if there are less than desired_amount_connected_nodes
//! returns false if that isn't possible, because all known nodes have been used
LIBBTC_API bool btc_node_group_connect_next_nodes(btc_node_group* group);

/* get the amount of connected nodes */
LIBBTC_API int btc_node_group_amount_of_connected_nodes(btc_node_group* group, enum NODE_STATE state);

/* sends version command to node */
LIBBTC_API void btc_node_send_version(btc_node* node);

//! send a message of btc_p2p_message_new to a node, data still belongs to the caller
//! returns false if data is NULL or the node isn't connected
LIBBTC_API bool btc_node_send(btc_node* node, const cstring* data);

//! handle one message, buf must be exactly its payload. btc_node_receive calls it with checked messages
//! returns false if the node isn't connected any more
LIBBTC_API bool btc_node_parse_message(btc_node* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf);

//! has to be called after node->state was changed: calls the callback, sends our version to a connected
//! node, and replaces one with NODE_ERRORED or NODE_MISSBEHAVED
LIBBTC_API void btc_node_connection_state_changed(btc_node* node);

/* =================================== */
/* DNS */
/* =================================== */

//! add nodes to a group, either from a list of addresses, or from the DNS seeds of the chain if ips is NULL
//! ips is separated by commas or spaces: "1.2.3.4:8333, [2001:db8::1]:8333". Without a port, it is the default one
//! of the chain. Invalid and repeated addresses are skipped. The DNS seeds are asked with blocking calls, which can take a few seconds.
//! returns false if no node was added
LIBBTC_API bool btc_node_group_add_peers_by_ip_or_seed(btc_node_group* group, const char* ips);

//! get addresses from a DNS seed. They are added to ips_out as strings "ip:port", use vector_new(…, btc_free)
//! family is AF_INET, AF_INET6 or AF_UNSPEC (what this computer can use)
//! returns the number of added addresses, 0 after an error
LIBBTC_API int btc_get_peers_from_dns(const char* seed, vector* ips_out, int port, int family);

LIBBTC_END_DECL

#endif // __LIBBTC_NET_H__
