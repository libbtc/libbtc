/*

 The MIT License (MIT)

 Copyright (c) 2015 Jonas Schnelli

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

#ifndef __LIBBTC_NETSPV_H__
#define __LIBBTC_NETSPV_H__

#include "blockchain.h"
#include "btc.h"
#include "headersdb.h"
#include "net.h"
#include "tx.h"
#include "vector.h"

LIBBTC_BEGIN_DECL

/* A client that downloads the chain from full nodes: the headers of old blocks, and complete blocks as soon as
   they could contain something of interest.

   All headers are checked (proof of work, difficulty, time), and so are the transactions of a block (against
   the merkle root in its header). The client can't check if a transaction is valid. It relies on the proof of
   work for this, so payments need confirmations. It also can't know if all its peers hide newer blocks. */

enum SPV_CLIENT_STATE {
    SPV_HEADER_SYNC_FLAG = (1 << 0), /* download headers, this is how it starts */
    SPV_FULLBLOCK_SYNC_FLAG = (1 << 1), /* download blocks, stays like this */
};

typedef struct btc_spv_client_ {
    btc_node_group* nodegroup;
    uint64_t oldest_item_of_interest; /* oldest key birthday (or similar), 5 minutes ago by default */
    bool use_checkpoints; /* if false, the client will create a headers chain starting from genesis */
    const btc_chainparams* chainparams;
    int stateflags; /* one of enum SPV_CLIENT_STATE */
    uint64_t last_statecheck_time;
    bool called_sync_completed;

    void* headers_db_ctx; /* flexible headers db context */
    const btc_headers_db_interface* headers_db; /* headers db interface */

    /* Data is requested from one node at a time, everything that wasn't requested is ignored */
    btc_node* sync_node; /* NULL if there is nothing to do */
    uint64_t last_request_time; /* or the last time a part of the answer has arrived */
    vector* requested_blocks; /* hashes of blocks that haven't arrived yet */
    bool requested_by_locator; /* these blocks follow a known one, and weren't announced as new */

    /* callbacks, all of them can be NULL. They may disconnect nodes, but not free anything */
    /* ========= */

    /* callback when a header was connected, with or without its block. It can be part of a fork */
    void (*header_connected)(struct btc_spv_client_* client);

    /* callback called when no connected node has more blocks than we do
       will be called only once, new blocks arrive after that */
    void (*sync_completed)(struct btc_spv_client_* client);

    /* callback when the header message has been processed */
    /* return false will abort further logic (like continue loading headers, etc.) */
    bool (*header_message_processed)(struct btc_spv_client_* client, btc_node* node, btc_blockindex* newtip);

    /* callback for each downloaded block, before the ones for its transactions. size is in bytes */
    void (*block_connected)(struct btc_spv_client_* client, btc_node* node, btc_blockindex* blockindex, uint32_t tx_count, size_t size);

    /* callback, executed on each transaction of a downloaded block. tx is only valid during the call.
       After a reorganization, this contains blocks that aren't part of the best chain any more */
    void (*sync_transaction)(void* ctx, btc_tx* tx, unsigned int pos, btc_blockindex* blockindex);
    void* sync_transaction_ctx;
} btc_spv_client;

//! debug prints the log to stdout. The headers aren't stored in a file with headers_memonly
//! returns NULL if libevent can't be initialized
LIBBTC_API btc_spv_client* btc_spv_client_new(const btc_chainparams* params, bool debug, bool headers_memonly);
LIBBTC_API void btc_spv_client_free(btc_spv_client* client);

//! load the eventually existing headers db, NULL is the default path
//! returns false if the file can't be used, headers_db->last_error tells why
LIBBTC_API bool btc_spv_client_load(btc_spv_client* client, const char* file_path);

//! discover peers or set peers by IP(s), see btc_node_group_add_peers_by_ip_or_seed
//! returns false if there are none
LIBBTC_API bool btc_spv_client_discover_peers(btc_spv_client* client, const char* ips);

//! start the spv client main run loop
//! returns when all connections have ended and no other node is left. btc_node_group_shutdown ends it earlier
LIBBTC_API void btc_spv_client_runloop(btc_spv_client* client);

//! request headers or blocks from a node, if one of them has something new. Is called automatically
//! returns true if there is something to download, also if this was already in progress
LIBBTC_API bool btc_net_spv_request_headers(btc_spv_client* client);

LIBBTC_END_DECL

#endif // __LIBBTC_NETSPV_H__
