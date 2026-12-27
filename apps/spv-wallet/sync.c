/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include "sync.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <btc/blockscan.h>
#include <btc/headersdb.h>
#include <btc/memory.h>
#include <btc/net.h>
#include <btc/netblock.h>
#include <btc/netspv.h>

/* If the download of the blocks takes longer, there can be new ones at the end */
static const double SYNC_AGAIN_S = 60;

/* the hashes of the best chain, from one height to the tip */
typedef struct chain_hashes_ {
    btc_chain_entry* entries;
    size_t count;
    uint32_t start;
} chain_hashes;

void format_time(uint32_t timestamp, char* text_out, size_t size)
{
    const time_t time = timestamp;
    const struct tm* tm = gmtime(&time);
    if (!tm || strftime(text_out, size, "%Y-%m-%d %H:%M:%S", tm) == 0)
        text_out[0] = 0;
}

/* =================================== */
/* HEADERS */
/* =================================== */

static bool on_headers(btc_spv_client* client, btc_node* node, btc_blockindex* newtip)
{
    (void)client;
    (void)node;
    fprintf(stderr, "Headers up to block %" PRIu32 "\n", newtip->height);
    return true;
}

static void on_headers_completed(btc_spv_client* client)
{
    btc_node_group_shutdown(client->nodegroup);
}

/* Get all new headers, and return the complete chain. The entries have to be freed after success */
static bool sync_headers(const btc_wallet* wallet, const sync_options* options, chain_hashes* chain_out)
{
    btc_spv_client* client = btc_spv_client_new(options->chain, options->debug, false);
    if (!client) {
        fprintf(stderr, "Error: could not initialize the network\n");
        return false;
    }
    const btc_headers_db_interface* db = client->headers_db;
    client->headers_only = true;
    client->oldest_item_of_interest = btc_wallet_get_scan_start_time(wallet); /* selects the checkpoint */
    client->nodegroup->desired_amount_connected_nodes = 3;
    client->header_message_processed = on_headers;
    client->sync_completed = on_headers_completed;

    bool ok = false;
    if (!btc_spv_client_load(client, options->headers_file)) {
        fprintf(stderr, "Error: %s: %s\n", options->headers_file, db->last_error(client->headers_db_ctx));
    } else if (!btc_spv_client_discover_peers(client, options->ips)) {
        fprintf(stderr, "Error: no nodes found\n");
    } else {
        fprintf(stderr, "Get the headers...\n");
        btc_spv_client_runloop(client);
        if (!client->called_sync_completed) {
            fprintf(stderr, "Error: no connection is left, and not all headers are here\n");
        } else {
            chain_out->start = db->get_start_height(client->headers_db_ctx);
            chain_out->entries = db->get_chain(client->headers_db_ctx, chain_out->start, &chain_out->count);
            ok = chain_out->entries && chain_out->count > 0;
            if (!ok) {
                /* last_error is only for the function that loads the file */
                fprintf(stderr, "Error: can't read the headers in %s\n", options->headers_file);
                btc_free(chain_out->entries);
            }
        }
    }
    btc_spv_client_free(client);
    return ok;
}

static bool get_chain_hash(void* ctx, uint32_t height, uint256 hash_out)
{
    const chain_hashes* chain = ctx;
    if (height < chain->start || height - chain->start >= chain->count)
        return false;
    memcpy(hash_out, chain->entries[height - chain->start].hash, BTC_HASH_LENGTH);
    return true;
}

/* =================================== */
/* BLOCKS */
/* =================================== */

typedef struct scan_state_ {
    btc_wallet* wallet;
    btc_error error;
    uint32_t first_height;
    size_t count;
    time_t last_print;
} scan_state;

static bool on_block(void* ctx, size_t position, const btc_block* block)
{
    scan_state* state = ctx;
    const uint32_t height = state->first_height + (uint32_t)position;
    state->error = btc_wallet_add_block(state->wallet, height, &block->header, block->txs);
    if (state->error)
        return false;

    /* at most one line per second, but always the last one */
    const time_t now = time(NULL);
    if (now != state->last_print || position + 1 == state->count) {
        char date[32];
        format_time(block->header.timestamp, date, sizeof(date));
        fprintf(stderr, "Block %" PRIu32 " (%s UTC), %lu of %lu\n", height, date, (unsigned long)position + 1, (unsigned long)state->count);
        state->last_print = now;
    }
    return true;
}

/* download these blocks and add them to the wallet */
static bool scan_blocks(btc_wallet* wallet, const sync_options* options, uint32_t first_height, const btc_chain_entry* blocks, size_t count)
{
    scan_state state = {wallet, BTC_OK, first_height, count, 0};
    btc_block_scanner* scanner = btc_block_scanner_new(options->chain, options->debug);
    if (!scanner) {
        fprintf(stderr, "Error: could not initialize the network\n");
        return false;
    }
    btc_block_scanner_set_blocks(scanner, blocks, count, on_block, &state);
    enum btc_scan_result result = BTC_SCAN_NO_NODES;
    fprintf(stderr, "Get %lu blocks...\n", (unsigned long)count);
    if (btc_node_group_add_peers_by_ip_or_seed(btc_block_scanner_get_nodegroup(scanner), options->ips))
        result = btc_block_scanner_run(scanner);
    btc_block_scanner_free(scanner);

    /* also after an error, the finished blocks aren't needed again */
    const btc_error error = btc_wallet_flush(wallet);
    if (!state.error)
        state.error = error;
    if (state.error)
        fprintf(stderr, "Error: the wallet can't store the block: %s\n", btc_error_to_str(state.error));
    else if (result == BTC_SCAN_NOT_FOUND)
        fprintf(stderr, "Error: the nodes don't have the next block, try again later\n");
    else if (result == BTC_SCAN_NO_NODES)
        fprintf(stderr, "Error: no connection is left, and not all blocks are here. Try again to continue\n");
    return !state.error && result == BTC_SCAN_OK;
}

/* Give all blocks to the wallet that it doesn't have yet */
static bool sync_blocks(btc_wallet* wallet, const sync_options* options, chain_hashes* chain)
{
    /* All blocks since the wallet was created have to be there, otherwise payments could be missing, or its known
       blocks would look like a reorganization */
    const uint32_t start_time = btc_wallet_get_scan_start_time(wallet);
    if (chain->start > 0 && chain->entries[0].timestamp >= start_time) {
        fprintf(stderr, "Error: the wallet is older than the first header in %s. Use another file with --headers\n", options->headers_file);
        return false;
    }

    uint32_t undone;
    const uint32_t tip = chain->start + (uint32_t)chain->count - 1;
    btc_error error = btc_wallet_follow_chain(wallet, tip, get_chain_hash, chain, &undone);
    if (undone > 0)
        fprintf(stderr, "Reorganization: %" PRIu32 " blocks aren't part of the chain any more\n", undone);

    size_t position = 0;
    btc_wallet_block last;
    if (!error)
        error = btc_wallet_get_last_block(wallet, &last);
    if (!error) {
        if (last.height >= tip)
            return true;
        position = last.height + 1 - chain->start;
    } else if (error == BTC_ERR_NOT_FOUND) {
        while (position < chain->count && chain->entries[position].timestamp < start_time)
            position++;
    } else {
        fprintf(stderr, "Error: %s\n", btc_error_to_str(error));
        return false;
    }
    if (position == chain->count)
        return true; /* there is no block since the wallet was created */
    return scan_blocks(wallet, options, chain->start + (uint32_t)position, chain->entries + position, chain->count - position);
}

bool sync_wallet(btc_wallet* wallet, const sync_options* options)
{
    while (true) {
        chain_hashes chain = {NULL, 0, 0};
        if (!sync_headers(wallet, options, &chain))
            return false;
        const time_t begin = time(NULL);
        const bool ok = sync_blocks(wallet, options, &chain);
        btc_free(chain.entries);
        if (!ok || difftime(time(NULL), begin) < SYNC_AGAIN_S)
            return ok;
    }
}
