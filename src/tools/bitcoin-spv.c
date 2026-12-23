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

#include "libbtc-config.h"

#include <getopt.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <btc/chainparams.h>
#include <btc/ecc.h>
#include <btc/net.h>
#include <btc/netspv.h>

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
    printf("Version: %s %s\n", PACKAGE_NAME, PACKAGE_VERSION);
}

static void print_usage(void)
{
    print_version();
    printf("Usage: bitcoin-spv [options] scan\n");
    printf("Gets the headers of the block chain from other nodes, and the complete blocks of the last two hours.\n");
    printf("\nOptions:\n");
    printf("  -t, --testnet          use testnet3\n");
    printf("  -r, --regtest          use a local test network\n");
    printf("  -i, --ips <ip:port,..> connect to these nodes (default: random ones)\n");
    printf("  -m, --maxnodes <n>     connect to this number of nodes (default: 3)\n");
    printf("  -f, --dbfile <file>    file for the headers, 0 or no: only in memory (default: headers.db)\n");
    printf("  -c, --continuous       wait for new blocks after the sync\n");
    printf("  -d, --debug            print what happens\n");
    printf("  -v, --version          print the version\n");
    printf("\nExamples: \n");
    printf("Sync up to the chain tip and stores all headers in headers.db (quit once synced):\n");
    printf("> bitcoin-spv scan\n\n");
    printf("Sync up, show debug info, don't store headers in file (only in memory), wait for new blocks:\n");
    printf("> bitcoin-spv -d -f 0 -c scan\n\n");
}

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
    char date[32] = "";
    const time_t timestamp = blockindex->header.timestamp;
    const struct tm* tm = gmtime(&timestamp);
    if (tm)
        strftime(date, sizeof(date), "%Y-%m-%d %H:%M:%S UTC", tm);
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

/* returns false if the chain could not be synced */
static bool scan(const btc_chainparams* chain, const char* ips, const char* dbfile, int maxnodes, bool debug)
{
    const bool only_in_memory = strcmp(dbfile, "0") == 0 || strcmp(dbfile, "no") == 0;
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

    if (optind != argc - 1 || strcmp(argv[optind], "scan") != 0) {
        print_usage();
        return EXIT_FAILURE;
    }
    if (maxnodes <= 0 || maxnodes > 100) {
        printf("Error: maxnodes must be between 1 and 100\n");
        return EXIT_FAILURE;
    }

    btc_ecc_start();
    const bool ok = scan(chain, ips, dbfile, maxnodes, debug);
    btc_ecc_stop();
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
