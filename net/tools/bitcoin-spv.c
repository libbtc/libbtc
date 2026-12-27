/*

 The MIT License (MIT)

 Copyright (c) 2017 Jonas Schnelli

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

#include <getopt.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <btc/base58.h>
#include <btc/chainparams.h>
#include <btc/ecc.h>
#include <btc/hash.h>
#include <btc/headersdb.h>
#include <btc/memory.h>
#include <btc/net.h>
#include <btc/netblock.h>
#include <btc/netspv.h>
#include <btc/script.h>
#include <btc/segwit_addr.h>
#include <btc/tx.h>
#include <btc/utils.h>

static const struct option long_options[] = {
    {"testnet", no_argument, NULL, 't'},
    {"regtest", no_argument, NULL, 'r'},
    {"ips", required_argument, NULL, 'i'},
    {"debug", no_argument, NULL, 'd'},
    {"maxnodes", required_argument, NULL, 'm'},
    {"dbfile", required_argument, NULL, 'f'},
    {"continuous", no_argument, NULL, 'c'},
    {"version", no_argument, NULL, 'v'},
    {NULL, 0, NULL, 0}};

static void print_version(void)
{
    printf("Version: libbtc %s\n", btc_version());
}

static const btc_checkpoint* last_checkpoint(void)
{
    return &btc_mainnet_checkpoint_array[sizeof(btc_mainnet_checkpoint_array) / sizeof(btc_mainnet_checkpoint_array[0]) - 1];
}

static void print_usage(void)
{
    print_version();
    printf("Usage: bitcoin-spv [options] scan\n");
    printf("       bitcoin-spv [options] getblock <height or hash> [txid]\n");
    printf("\nCommands:\n");
    printf("  scan                   get the headers of the block chain from other nodes, and the complete blocks of\n");
    printf("                         the last two hours\n");
    printf("  getblock               download one block, and print it with all its transactions. With a txid, only\n");
    printf("                         this transaction is printed. A height above the last checkpoint (%" PRIu32 ") needs the\n", last_checkpoint()->height);
    printf("                         headers, so the first time takes a few minutes. A hash doesn't need them\n");
    printf("\nOptions:\n");
    printf("  -t, --testnet          use testnet3\n");
    printf("  -r, --regtest          use a local test network\n");
    printf("  -i, --ips <ip:port,..> connect to these nodes (default: random ones)\n");
    printf("  -m, --maxnodes <n>     stay connected to this number of nodes (default: 3). More are tried at the start\n");
    printf("  -f, --dbfile <file>    file for the headers, 0 or no: only in memory (default: headers.db)\n");
    printf("  -c, --continuous       wait for new blocks after the sync\n");
    printf("  -d, --debug            print what happens\n");
    printf("  -v, --version          print the version\n");
    printf("\nExamples: \n");
    printf("Sync up to the chain tip and stores all headers in headers.db (quit once synced):\n");
    printf("> bitcoin-spv scan\n\n");
    printf("Sync up, show debug info, don't store headers in file (only in memory), wait for new blocks:\n");
    printf("> bitcoin-spv -d -f 0 -c scan\n\n");
    printf("Print block 170, and only the first payment with bitcoins, which is in it:\n");
    printf("> bitcoin-spv getblock 170\n");
    printf("> bitcoin-spv getblock 170 f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16\n\n");
}

static void format_time(uint32_t timestamp, char* str_out, size_t size)
{
    const time_t time = timestamp;
    const struct tm* tm = gmtime(&time);
    if (!tm || strftime(str_out, size, "%Y-%m-%d %H:%M:%S UTC", tm) == 0)
        str_out[0] = 0;
}

/* =================================== */
/* SCAN */
/* =================================== */

static bool spv_header_message_processed(btc_spv_client* client, btc_node* node, btc_blockindex* newtip)
{
    (void)client;
    (void)node;
    printf("New headers tip height %" PRIu32 "\n", newtip->height);
    return true;
}

static void spv_block_connected(btc_spv_client* client, btc_node* node, btc_blockindex* blockindex, uint32_t tx_count, size_t size)
{
    (void)client;
    (void)node;
    char date[32];
    format_time(blockindex->header.timestamp, date, sizeof(date));
    printf("Downloaded new block with size %lu at height %" PRIu32 " (%s, transactions: %" PRIu32 ")\n", (unsigned long)size, blockindex->height, date, tx_count);
}

static bool quit_when_synced = true;
static void spv_sync_completed(btc_spv_client* client)
{
    printf("Sync completed, at height %" PRIu32 "\n", client->headers_db->getchaintip(client->headers_db_ctx)->height);
    if (quit_when_synced) {
        btc_node_group_shutdown(client->nodegroup);
    } else {
        printf("Waiting for new blocks...\n");
    }
}

static bool is_only_in_memory(const char* dbfile)
{
    return strcmp(dbfile, "0") == 0 || strcmp(dbfile, "no") == 0;
}

/* returns false if the chain could not be synced */
static bool scan(const btc_chainparams* chain, const char* ips, const char* dbfile, int maxnodes, bool debug)
{
    const bool only_in_memory = is_only_in_memory(dbfile);
    btc_spv_client* client = btc_spv_client_new(chain, debug, only_in_memory);
    if (!client) {
        printf("Error: could not initialize the network\n");
        return false;
    }
    client->nodegroup->desired_amount_connected_nodes = maxnodes;
    client->header_message_processed = spv_header_message_processed;
    client->block_connected = spv_block_connected;
    client->sync_completed = spv_sync_completed;

    bool synced = false;
    if (!btc_spv_client_load(client, dbfile)) {
        printf("Error: %s: %s\n", dbfile, client->headers_db->last_error(client->headers_db_ctx));
    } else {
        printf("Discover peers...\n");
        if (!btc_spv_client_discover_peers(client, ips)) {
            printf("Error: no peers found\n");
        } else {
            printf("Connecting to the p2p network...\n");
            btc_spv_client_runloop(client);
            synced = client->called_sync_completed;
            if (!synced)
                printf("Error: no connection is left, and the sync isn't completed\n");
        }
    }
    btc_spv_client_free(client);
    return synced;
}

/* =================================== */
/* GETBLOCK: PRINT */
/* =================================== */

static void print_hex(const char* name, const cstring* data)
{
    char* hex = btc_malloc(data->len * 2 + 1);
    utils_bin_to_hex((const unsigned char*)data->str, data->len, hex);
    printf("%s: %s\n", name, hex);
    btc_free(hex);
}

/* hashes are printed in the opposite order of their bytes */
static void hash_to_hex(const uint256 hash, char hex_out[2 * BTC_HASH_LENGTH + 1])
{
    utils_bin_to_hex(hash, BTC_HASH_LENGTH, hex_out);
    utils_reverse_hex(hex_out, 2 * BTC_HASH_LENGTH);
}

static void print_hash(const char* name, const uint256 hash)
{
    char hex[2 * BTC_HASH_LENGTH + 1];
    hash_to_hex(hash, hex);
    printf("%s: %s\n", name, hex);
}

static bool hash_from_hex(const char* hex, uint256 hash_out)
{
    uint8_t bytes[BTC_HASH_LENGTH];
    int len = 0;
    if (strlen(hex) != 2 * BTC_HASH_LENGTH)
        return false;
    utils_hex_to_bin(hex, bytes, 2 * BTC_HASH_LENGTH, &len);
    if (len != BTC_HASH_LENGTH)
        return false;
    for (int i = 0; i < BTC_HASH_LENGTH; i++)
        hash_out[i] = bytes[BTC_HASH_LENGTH - 1 - i];
    return true;
}

/* returns false if there is no address for this type of script */
static bool get_address(const btc_chainparams* chain, const cstring* script, char address_out[BTC_ADDRESS_MAX_SIZE])
{
    uint8_t version, program[40];
    int len = 0;
    if (btc_script_is_witnessprogram(script, &version, program, &len))
        return btc_segwit_addr_encode(address_out, chain->bech32_hrp, version, program, (size_t)len) == 1;

    vector* data = vector_new(1, btc_free);
    const enum btc_tx_out_type type = btc_script_classify(script, data);
    bool ok = false;
    if (type == BTC_TX_PUBKEYHASH)
        ok = btc_p2pkh_addr_from_hash160(vector_idx(data, 0), chain, address_out, BTC_ADDRESS_MAX_SIZE);
    else if (type == BTC_TX_SCRIPTHASH)
        ok = btc_p2sh_addr_from_hash160(vector_idx(data, 0), chain, address_out, BTC_ADDRESS_MAX_SIZE);
    vector_free(data, true);
    return ok;
}

static void print_transaction(const btc_chainparams* chain, btc_tx* tx, size_t position, bool with_raw)
{
    uint256 hash;
    cstring* raw = cstr_new_sz(1024);
    cstring* stripped = cstr_new_sz(1024);
    btc_tx_serialize(raw, tx, true);
    btc_tx_serialize(stripped, tx, false);
    const size_t weight = 3 * stripped->len + raw->len;

    printf("transaction %lu\n", (unsigned long)position);
    btc_tx_hash(tx, hash);
    print_hash("  txid", hash);
    if (btc_tx_has_witness(tx)) {
        btc_hash((const uint8_t*)raw->str, raw->len, hash);
        print_hash("  hash with witness", hash);
    }
    printf("  version: %" PRId32 "\n", tx->version);
    printf("  locktime: %" PRIu32 "\n", tx->locktime);
    printf("  size: %lu bytes, %lu vbytes\n", (unsigned long)raw->len, (unsigned long)(weight + 3) / 4);
    for (size_t i = 0; i < tx->vin->len; i++) {
        const btc_tx_in* in = vector_idx(tx->vin, i);
        if (btc_tx_is_coinbase(tx)) {
            printf("  input %lu: new coins, sequence %" PRIu32 "\n", (unsigned long)i, in->sequence);
        } else {
            char hex[2 * BTC_HASH_LENGTH + 1];
            hash_to_hex(in->prevout.hash, hex);
            printf("  input %lu: %s:%" PRIu32 ", sequence %" PRIu32 "\n", (unsigned long)i, hex, in->prevout.n, in->sequence);
        }
        if (in->script_sig->len > 0)
            print_hex("    script", in->script_sig);
        for (size_t j = 0; in->witness_stack && j < in->witness_stack->len; j++)
            print_hex("    witness", vector_idx(in->witness_stack, j));
    }
    for (size_t i = 0; i < tx->vout->len; i++) {
        const btc_tx_out* out = vector_idx(tx->vout, i);
        char address[BTC_ADDRESS_MAX_SIZE];
        /* a valid block has no negative amounts, but nobody has checked that */
        const uint64_t amount = out->value < 0 ? 0 - (uint64_t)out->value : (uint64_t)out->value;
        printf("  output %lu: %s%" PRIu64 ".%08" PRIu64 " BTC, %s\n", (unsigned long)i, out->value < 0 ? "-" : "", amount / 100000000,
               amount % 100000000, btc_tx_out_type_to_str(btc_script_classify(out->script_pubkey, NULL)));
        if (get_address(chain, out->script_pubkey, address))
            printf("    address: %s\n", address);
        print_hex("    script", out->script_pubkey);
    }
    if (with_raw)
        print_hex("  raw", raw);
    cstr_free(raw, true);
    cstr_free(stripped, true);
}

/* known_height can be NULL */
static void print_block(const btc_chainparams* chain, const btc_block* block, const uint32_t* known_height)
{
    char date[32];
    uint32_t height;
    format_time(block->header.timestamp, date, sizeof(date));
    print_hash("block", block->hash);
    if (known_height)
        printf("height: %" PRIu32 "\n", *known_height);
    else if (btc_block_get_height(block, &height))
        printf("height: %" PRIu32 " (from the coinbase transaction)\n", height);
    print_hash("previous block", block->header.prev_block);
    print_hash("merkle root", block->header.merkle_root);
    printf("time: %s (%" PRIu32 ")\n", date, block->header.timestamp);
    printf("version: 0x%08" PRIx32 "\n", (uint32_t)block->header.version);
    printf("bits: 0x%08" PRIx32 "\n", block->header.bits);
    printf("nonce: %" PRIu32 "\n", block->header.nonce);
    printf("size: %lu bytes\n", (unsigned long)block->size);
    printf("transactions: %lu\n", (unsigned long)block->txs->len);
    for (size_t i = 0; i < block->txs->len; i++) {
        printf("\n");
        print_transaction(chain, vector_idx(block->txs, i), i, false);
    }
}

/* returns false if the block doesn't contain it */
static bool print_single_transaction(const btc_chainparams* chain, const btc_block* block, const uint256 txid)
{
    for (size_t i = 0; i < block->txs->len; i++) {
        uint256 hash;
        btc_tx* tx = vector_idx(block->txs, i);
        btc_tx_hash(tx, hash);
        if (memcmp(hash, txid, sizeof(hash)) == 0) {
            print_transaction(chain, tx, i, true);
            return true;
        }
    }
    return false;
}

/* =================================== */
/* GETBLOCK: DOWNLOAD */
/* =================================== */

/* The end of the chain can still change, so sync a few headers more than necessary */
static const uint32_t HEADERS_AFTER_BLOCK = 6;
static uint32_t wanted_height;

static void getblock_header_connected(btc_spv_client* client)
{
    const uint32_t height = client->headers_db->getchaintip(client->headers_db_ctx)->height;
    if (height >= HEADERS_AFTER_BLOCK && height - HEADERS_AFTER_BLOCK >= wanted_height)
        btc_node_group_shutdown(client->nodegroup);
}

static bool getblock_header_message(btc_spv_client* client, btc_node* node, btc_blockindex* newtip)
{
    (void)client;
    (void)node;
    fprintf(stderr, "Headers up to height %" PRIu32 "\n", newtip->height);
    return true;
}

static void getblock_sync_completed(btc_spv_client* client)
{
    btc_node_group_shutdown(client->nodegroup);
}

/* Get the hash from the headers. If they aren't in the file yet, they are downloaded.
   returns false after an error, which is already printed */
static bool get_hash_of_height(const btc_chainparams* chain, const char* ips, const char* dbfile, int maxnodes, bool debug, uint32_t height, uint256 hash_out)
{
    btc_spv_client* client = btc_spv_client_new(chain, debug, is_only_in_memory(dbfile));
    if (!client) {
        fprintf(stderr, "Error: could not initialize the network\n");
        return false;
    }
    const btc_headers_db_interface* db = client->headers_db;
    wanted_height = height;
    client->nodegroup->desired_amount_connected_nodes = maxnodes;
    client->header_connected = getblock_header_connected;
    client->header_message_processed = getblock_header_message;
    client->sync_completed = getblock_sync_completed;

    bool ok = btc_spv_client_load(client, dbfile);
    if (!ok)
        fprintf(stderr, "Error: %s: %s\n", dbfile, db->last_error(client->headers_db_ctx));
    const uint32_t tip = db->getchaintip(client->headers_db_ctx)->height;
    if (ok && (tip < height || tip - height < HEADERS_AFTER_BLOCK)) {
        fprintf(stderr, "Get the headers...\n");
        ok = btc_spv_client_discover_peers(client, ips);
        if (ok)
            btc_spv_client_runloop(client);
        else
            fprintf(stderr, "Error: no peers found\n");
    }
    if (ok && !db->get_hash(client->headers_db_ctx, height, hash_out)) {
        const uint32_t new_tip = db->getchaintip(client->headers_db_ctx)->height;
        ok = false;
        if (new_tip >= height)
            fprintf(stderr, "Error: old headers are only available with a file, see --dbfile\n");
        else if (client->called_sync_completed)
            fprintf(stderr, "Error: the last block has the height %" PRIu32 "\n", new_tip);
        else
            fprintf(stderr, "Error: no connection is left, and the sync isn't completed\n");
    }
    btc_spv_client_free(client);
    return ok;
}

/* which is a height or a hash, txid can be NULL. The progress goes to stderr, stdout only gets the result.
   returns false after an error */
static bool getblock(const btc_chainparams* chain, const char* ips, const char* dbfile, int maxnodes, bool debug, const char* which, const char* txid_hex)
{
    uint256 hash, txid;
    uint32_t height = 0;
    const btc_checkpoint* start = NULL;
    const btc_checkpoint* end = NULL;
    const bool is_hash = hash_from_hex(which, hash);
    if (!is_hash) {
        char* rest;
        const unsigned long number = strtoul(which, &rest, 10);
        if (which[0] < '0' || which[0] > '9' || *rest || strlen(which) > 9) {
            fprintf(stderr, "Error: %s is neither a height nor the hash of a block\n", which);
            return false;
        }
        height = (uint32_t)number;
    }
    if (txid_hex && !hash_from_hex(txid_hex, txid)) {
        fprintf(stderr, "Error: %s isn't a transaction id\n", txid_hex);
        return false;
    }

    /* old blocks don't need the headers in the file, the checkpoints are enough */
    const bool use_checkpoints = !is_hash && btc_find_checkpoints(chain, height, &start, &end);
    if (!is_hash && !use_checkpoints && !get_hash_of_height(chain, ips, dbfile, maxnodes, debug, height, hash))
        return false;

    btc_block_fetcher* fetcher = btc_block_fetcher_new(chain, debug);
    if (!fetcher) {
        fprintf(stderr, "Error: could not initialize the network\n");
        return false;
    }
    if (use_checkpoints)
        btc_block_fetcher_set_height(fetcher, start, end, height);
    else
        btc_block_fetcher_set_hash(fetcher, hash);
    fetcher->nodegroup->desired_amount_connected_nodes = maxnodes;

    bool ok = false;
    fprintf(stderr, "Get the block...\n");
    if (!btc_node_group_add_peers_by_ip_or_seed(fetcher->nodegroup, ips)) {
        fprintf(stderr, "Error: no peers found\n");
    } else {
        switch (btc_block_fetcher_run(fetcher)) {
        case BTC_FETCH_OK:
            ok = true;
            break;
        case BTC_FETCH_NOT_FOUND:
            fprintf(stderr, "Error: the nodes don't have this block\n");
            break;
        case BTC_FETCH_NO_NODES:
            fprintf(stderr, "Error: no node has sent the block\n");
            break;
        }
    }
    if (ok && !txid_hex) {
        print_block(chain, fetcher->block, is_hash ? NULL : &height);
    } else if (ok && !print_single_transaction(chain, fetcher->block, txid)) {
        fprintf(stderr, "Error: the block doesn't contain this transaction\n");
        ok = false;
    }
    btc_block_fetcher_free(fetcher);
    return ok;
}

int main(int argc, char* argv[])
{
    int long_index = 0;
    int opt = 0;
    const char* ips = NULL;
    bool debug = false;
    int maxnodes = 3;
    const char* dbfile = "headers.db";
    const btc_chainparams* chain = &btc_chainparams_main;

    /* get arguments */
    while ((opt = getopt_long_only(argc, argv, "i:ctrdvm:f:", long_options, &long_index)) != -1) {
        switch (opt) {
        case 'c':
            quit_when_synced = false;
            break;
        case 't':
            chain = &btc_chainparams_test;
            break;
        case 'r':
            chain = &btc_chainparams_regtest;
            break;
        case 'd':
            debug = true;
            break;
        case 'i':
            ips = optarg;
            break;
        case 'm':
            maxnodes = (int)strtol(optarg, (char**)NULL, 10);
            break;
        case 'f':
            dbfile = optarg;
            break;
        case 'v':
            print_version();
            return EXIT_SUCCESS;
        default:
            print_usage();
            return EXIT_FAILURE;
        }
    }

    const int args = argc - optind;
    const bool is_scan = args == 1 && strcmp(argv[optind], "scan") == 0;
    const bool is_getblock = (args == 2 || args == 3) && strcmp(argv[optind], "getblock") == 0;
    if (!is_scan && !is_getblock) {
        print_usage();
        return EXIT_FAILURE;
    }
    if (maxnodes <= 0 || maxnodes > 100) {
        printf("Error: maxnodes must be between 1 and 100\n");
        return EXIT_FAILURE;
    }

    if (!btc_ecc_start()) {
        printf("Error: no random numbers\n");
        return EXIT_FAILURE;
    }
    const bool ok = is_scan ? scan(chain, ips, dbfile, maxnodes, debug) :
                              getblock(chain, ips, dbfile, maxnodes, debug, argv[optind + 1], args == 3 ? argv[optind + 2] : NULL);
    btc_ecc_stop();
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
