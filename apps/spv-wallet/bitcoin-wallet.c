/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The command line of the wallet. Results go to stdout, everything else to stderr, so that a script can read it */

#include <getopt.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <btc/address.h>
#include <btc/btc.h>
#include <btc/chainparams.h>
#include <btc/ecc.h>
#include <btc/error.h>
#include <btc/memory.h>
#include <btc/tx.h>
#include <btc/wallet.h>

#include "password.h"
#include "sync.h"

#define COIN 100000000

static const struct option long_options[] = {
    {"testnet", no_argument, NULL, 't'},
    {"regtest", no_argument, NULL, 'r'},
    {"wallet", required_argument, NULL, 'w'},
    {"headers", required_argument, NULL, 'f'},
    {"ips", required_argument, NULL, 'i'},
    {"debug", no_argument, NULL, 'd'},
    {"details", no_argument, NULL, 'D'}, /* no short option, like the next two */
    {"verify", no_argument, NULL, 'V'},
    {"format", required_argument, NULL, 'F'},
    {"version", no_argument, NULL, 'v'},
    {"help", no_argument, NULL, 'h'},
    {NULL, 0, NULL, 0}};

/* what a command does, sync_options has the rest */
typedef struct command_options_ {
    bool details;
    bool verify;
    const char* address; /* the argument of addressinfo */
    const char* format;  /* only for create, NULL: the default */
} command_options;

static void print_version(void)
{
    printf("Version: libbtc %s\n", btc_version());
}

static void print_usage(FILE* out)
{
    fprintf(out, "Usage: bitcoin-wallet [options] <command> [address]\n");
    fprintf(out, "\nA wallet for receiving bitcoins. EXPERIMENTAL, NOT FOR REAL FUNDS: it can't spend them yet.\n");
    fprintf(out, "Without a password, everybody who can read the wallet file can.\n");
    fprintf(out, "\nCommands:\n");
    fprintf(out, "  create                 make a new wallet with a random key, and with a password if you want\n");
    fprintf(out, "  checkpassword          test if you still know the password, and if the file was changed\n");
    fprintf(out, "  sync                   get the headers of the block chain, and all blocks since the last sync\n");
    fprintf(out, "  getbalance             print the total balance\n");
    fprintf(out, "  getnewaddress          print an address (P2WPKH) that was never used\n");
    fprintf(out, "  listaddresses          print all addresses, with the amount that each one has received\n");
    fprintf(out, "  addressinfo <address>  print what the wallet knows about an old or new address, or an error if it isn't its own\n");
    fprintf(out, "  listunspent            print the outputs that aren't spent: confirmations, amount, address, output\n");
    fprintf(out, "  listtransactions       print all transactions: time, confirmations, change of the balance, id\n");
    fprintf(out, "\nOptions:\n");
    fprintf(out, "  -t, --testnet          use testnet3\n");
    fprintf(out, "  -r, --regtest          use a local test network\n");
    fprintf(out, "  -w, --wallet <file>    default: wallet.db, wallet-testnet.db or wallet-regtest.db\n");
    fprintf(out, "  -f, --headers <file>   default: headers.db, headers-testnet.db or headers-regtest.db\n");
    fprintf(out, "  -i, --ips <ip:port,..> connect to these nodes (default: random ones)\n");
    fprintf(out, "  -d, --debug            print what the network client does\n");
    fprintf(out, "      --details          getnewaddress, listaddresses: also print the type and the path of the key\n");
    fprintf(out, "      --verify           getnewaddress, listaddresses, addressinfo: ask for the password, and test if the addresses\n");
    fprintf(out, "                         really belong to the key of the wallet. Otherwise somebody could have changed the file\n");
    fprintf(out, "      --format <format>  create: the format of the wallet file, logdb (default) or sqlite\n");
    fprintf(out, "  -v, --version          print the version\n");
    fprintf(out, "  -h, --help             print this text\n");
    fprintf(out, "\nIn a script, the password is the first line of stdin. An empty line means no password.\n");
}

/* =================================== */
/* OUTPUT */
/* =================================== */

/* an amount in BTC, all digits. sign: also print a plus */
static void print_amount(int64_t amount, bool sign)
{
    const uint64_t absolute = amount < 0 ? 0 - (uint64_t)amount : (uint64_t)amount;
    printf("%s%" PRIu64 ".%08" PRIu64 " BTC", amount < 0 ? "-" : (sign ? "+" : ""), absolute / COIN, absolute % COIN);
}

static void print_txid(const uint256 txid)
{
    char hex[BTC_HASH_LENGTH * 2 + 1];
    btc_txid_to_hex(txid, hex, sizeof(hex));
    printf("%s", hex);
}

static const char* get_type_name(btc_address_type type)
{
    static const char* const names[] = {"P2PKH", "P2SH-P2WPKH", "P2WPKH", "P2TR"}; /* the order of btc_address_type */
    return names[type];
}

/* the wallet doesn't know what has happened after its last block */
static void print_last_block(btc_wallet* wallet)
{
    btc_wallet_block last;
    char date[32];
    if (btc_wallet_get_last_block(wallet, &last)) {
        fprintf(stderr, "No block is known yet, use the command sync\n");
        return;
    }
    format_time(last.timestamp, date, sizeof(date));
    fprintf(stderr, "Up to block %" PRIu32 " (%s UTC)\n", last.height, date);
}

static uint32_t get_confirmations(btc_wallet* wallet, uint32_t height)
{
    btc_wallet_block last;
    return btc_wallet_get_last_block(wallet, &last) || last.height < height ? 0 : last.height - height + 1;
}

/* =================================== */
/* COMMANDS */
/* =================================== */

/* Returns false, like the functions that use it. Their errors are always printed. name: the file or the address */
static bool print_error(const char* name, btc_error error)
{
    fprintf(stderr, "Error: %s: %s\n", name, btc_error_to_str(error));
    if (error == BTC_ERR_UNSUPPORTED_FORMAT)
        fprintf(stderr, "Build it with the CMake option -DWITH_SQLITE=ON\n");
    return false;
}

/* returns false if there is no such format */
static bool find_format(const char* name, btc_wallet_format* format_out)
{
    *format_out = BTC_WALLET_FORMAT_LOGDB;
    if (!name || strcmp(name, "logdb") == 0)
        return true;
    *format_out = BTC_WALLET_FORMAT_SQLITE;
    return strcmp(name, "sqlite") == 0;
}

static bool create_wallet(const char* wallet_file, btc_wallet_format format, const btc_chainparams* chain)
{
    /* btc_wallet_create refuses to overwrite a file too, but nobody should have to invent a password first */
    FILE* file = fopen(wallet_file, "rb");
    if (file) {
        fclose(file);
        return print_error(wallet_file, BTC_ERR_FILE_EXISTS);
    }

    char password[PASSWORD_SIZE];
    if (!read_password(true, password))
        return false;
    btc_wallet* wallet;
    btc_error error = btc_wallet_create(wallet_file, format, chain, password, &wallet);
    btc_mem_zero(password, sizeof(password));
    if (error)
        return print_error(wallet_file, error);
    const bool is_encrypted = btc_wallet_is_encrypted(wallet);
    error = btc_wallet_close(wallet);
    if (error)
        return print_error(wallet_file, error);
    fprintf(stderr, "Created %s. %s\n", wallet_file,
            is_encrypted ? "Nobody can restore a lost password, so test it sometimes with the command checkpassword." :
                           "The key in it isn't encrypted, so don't let anybody read this file.");
    return true;
}

/* Asks for the password. If it is correct and the wallet has the right public key, all addresses of this open wallet
   belong to the master key */
static bool check_password(btc_wallet* wallet, const char* wallet_file)
{
    if (!btc_wallet_is_encrypted(wallet)) {
        fprintf(stderr, "Error: %s has no password, the key in it isn't encrypted. If you have set one, somebody has changed the file, so don't use its addresses\n", wallet_file);
        return false;
    }
    char password[PASSWORD_SIZE];
    if (!read_password(false, password))
        return false;
    char* descriptor;
    const btc_error error = btc_wallet_get_private_descriptor(wallet, password, &descriptor);
    btc_mem_zero(password, sizeof(password));
    if (descriptor)
        btc_mem_zero(descriptor, strlen(descriptor)); /* only the result matters */
    btc_free(descriptor);
    if (error == BTC_ERR_INVALID_DATA) {
        fprintf(stderr, "Error: somebody has changed %s. Don't use its addresses, they could belong to somebody else\n", wallet_file);
        return false;
    }
    return error ? print_error(wallet_file, error) : true;
}

static btc_error get_balance(btc_wallet* wallet, const command_options* options)
{
    (void)options;
    btc_wallet_balance balance;
    const btc_error error = btc_wallet_get_balance(wallet, &balance);
    if (error)
        return error;
    print_last_block(wallet);
    print_amount(balance.available + balance.immature, false);
    printf("\n");
    if (balance.immature > 0) {
        print_amount(balance.immature, false);
        printf(" of it are new coins from mining, which can't be spent yet\n");
    }
    return BTC_OK;
}

/* the end of a line with an address */
static void print_details(const btc_wallet_address* address, const command_options* options)
{
    if (options->details)
        printf("  %s  %s", get_type_name(address->type), address->path);
    printf("\n");
}

static btc_error get_new_address(btc_wallet* wallet, const command_options* options)
{
    char text[BTC_ADDRESS_MAX_SIZE];
    btc_wallet_address address;
    btc_error error = btc_wallet_get_new_address(wallet, text, sizeof(text));
    if (!error)
        error = btc_wallet_find_address(wallet, text, &address);
    if (error)
        return error;
    if (options->verify)
        fprintf(stderr, "The address is verified\n");
    printf("%s", address.address);
    print_details(&address, options);
    return BTC_OK;
}

static btc_error list_addresses(btc_wallet* wallet, const command_options* options)
{
    btc_wallet_address* addresses;
    size_t count;
    const btc_error error = btc_wallet_get_addresses(wallet, &addresses, &count);
    if (error)
        return error;
    if (options->verify)
        fprintf(stderr, "The addresses are verified\n");
    print_last_block(wallet);
    for (size_t i = 0; i < count; i++) {
        printf("%s  ", addresses[i].address);
        print_amount(addresses[i].received, false);
        print_details(&addresses[i], options);
    }
    btc_free(addresses);
    return BTC_OK;
}

static bool print_unknown_address(btc_wallet* wallet, const char* wallet_file, const command_options* options)
{
    btc_wallet_address* addresses;
    size_t count;
    const btc_error error = btc_wallet_get_addresses(wallet, &addresses, &count);
    if (error)
        return print_error(wallet_file, error);
    btc_free(addresses);
    /* an old backup doesn't know how many there are */
    fprintf(stderr, "Error: %s isn't one of the first %zu addresses of %s\n", options->address, count + BTC_WALLET_LOOKUP_WINDOW, wallet_file);
    if (options->verify)
        fprintf(stderr, "Don't use it. It only belongs to you if a newer copy of the file has given it out\n");
    return false;
}

static bool print_address_info(btc_wallet* wallet, const char* wallet_file, const command_options* options)
{
    btc_wallet_address address;
    const btc_error error = btc_wallet_find_address(wallet, options->address, &address);
    if (error == BTC_ERR_INVALID_ADDRESS || error == BTC_ERR_WRONG_NETWORK)
        return print_error(options->address, error);
    /* also for an unknown address: if the file was changed, the user has to know that first */
    if (options->verify && !check_password(wallet, wallet_file))
        return false;
    if (error == BTC_ERR_NOT_FOUND)
        return print_unknown_address(wallet, wallet_file, options);
    if (error)
        return print_error(wallet_file, error);

    print_last_block(wallet);
    printf("address:   %s\n", address.address);
    printf("type:      %s\n", get_type_name(address.type));
    printf("path:      %s\n", address.path);
    printf("received:  ");
    print_amount(address.received, false);
    printf("\nverified:  %s\n", options->verify ? "yes" : "no");
    if (address.change)
        fprintf(stderr, "This address is only for the change of your own transactions, don't give it to anybody\n");
    else if (!address.given_out)
        fprintf(stderr, "Warning: %s hasn't given out this address yet. It could be an old backup, then getnewaddress returns used addresses again\n", wallet_file);
    return true;
}

static btc_error list_unspent(btc_wallet* wallet, const command_options* options)
{
    (void)options;
    btc_wallet_output* outputs;
    size_t count;
    const btc_error error = btc_wallet_get_outputs(wallet, false, &outputs, &count);
    if (error)
        return error;
    print_last_block(wallet);
    for (size_t i = 0; i < count; i++) {
        printf("%" PRIu32 "  ", get_confirmations(wallet, outputs[i].height));
        print_amount(outputs[i].value, false);
        printf("  %s  ", outputs[i].address);
        print_txid(outputs[i].txid);
        printf(":%" PRIu32 "%s\n", outputs[i].n, outputs[i].immature ? "  (new coins, can't be spent yet)" : "");
    }
    btc_free(outputs);
    return BTC_OK;
}

static btc_error list_transactions(btc_wallet* wallet, const command_options* options)
{
    (void)options;
    btc_wallet_tx* txs;
    size_t count;
    const btc_error error = btc_wallet_get_transactions(wallet, &txs, &count);
    if (error)
        return error;
    print_last_block(wallet);
    for (size_t i = 0; i < count; i++) {
        char date[32];
        format_time(txs[i].timestamp, date, sizeof(date));
        printf("%s UTC  %" PRIu32 "  ", date, get_confirmations(wallet, txs[i].height));
        print_amount(txs[i].received - txs[i].spent, true);
        printf("  ");
        print_txid(txs[i].txid);
        printf("%s\n", txs[i].coinbase ? "  (new coins)" : "");
    }
    btc_free(txs);
    return BTC_OK;
}

static const struct {
    const char* name;
    btc_error (*run)(btc_wallet* wallet, const command_options* options);
    bool has_details; /* accepts --details */
    bool has_verify;
} commands[] = {
    {"create", NULL, false, false}, /* the first four are special */
    {"sync", NULL, false, false},
    {"checkpassword", NULL, false, false},
    {"addressinfo", NULL, false, true},
    {"getbalance", get_balance, false, false},
    {"getnewaddress", get_new_address, true, true},
    {"listaddresses", list_addresses, true, true},
    {"listunspent", list_unspent, false, false},
    {"listtransactions", list_transactions, false, false},
};
static const int COMMAND_CREATE = 0;
static const int COMMAND_SYNC = 1;
static const int COMMAND_CHECK_PASSWORD = 2;
static const int COMMAND_ADDRESS_INFO = 3;

/* returns -1 if it doesn't exist */
static int find_command(const char* name)
{
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
        if (strcmp(commands[i].name, name) == 0)
            return (int)i;
    }
    return -1;
}

static bool run_command(int command, const char* wallet_file, const sync_options* sync, const command_options* options)
{
    if (command == COMMAND_CREATE) {
        btc_wallet_format format;
        find_format(options->format, &format); /* main has checked the name */
        return create_wallet(wallet_file, format, sync->chain);
    }

    btc_wallet* wallet;
    btc_error error = btc_wallet_open(wallet_file, sync->chain, &wallet);
    if (error) {
        print_error(wallet_file, error);
        if (error == BTC_ERR_FILE)
            fprintf(stderr, "Use the command create to make a new wallet\n");
        return false;
    }

    bool ok = true;
    if (command == COMMAND_SYNC) {
        ok = sync_wallet(wallet, sync);
        if (ok)
            print_last_block(wallet);
    } else if (command == COMMAND_CHECK_PASSWORD) {
        ok = check_password(wallet, wallet_file);
        if (ok)
            printf("The password is correct\n");
    } else if (command == COMMAND_ADDRESS_INFO) {
        ok = print_address_info(wallet, wallet_file, options);
    } else if (options->verify && !check_password(wallet, wallet_file)) {
        ok = false; /* before the command, so that it doesn't use up a new address */
    } else {
        error = commands[command].run(wallet, options);
    }
    const btc_error close_error = btc_wallet_close(wallet);
    if (!error)
        error = close_error;
    return error ? print_error(wallet_file, error) : ok;
}

int main(int argc, char* argv[])
{
    int opt;
    const char* wallet_file = NULL;
    sync_options options = {&btc_chainparams_main, NULL, NULL, false};
    command_options output = {false, false, NULL, NULL};
    btc_wallet_format format;

    while ((opt = getopt_long_only(argc, argv, "trw:f:i:dvh", long_options, NULL)) != -1) {
        switch (opt) {
        case 't':
            options.chain = &btc_chainparams_test;
            break;
        case 'r':
            options.chain = &btc_chainparams_regtest;
            break;
        case 'w':
            wallet_file = optarg;
            break;
        case 'f':
            options.headers_file = optarg;
            break;
        case 'i':
            options.ips = optarg;
            break;
        case 'd':
            options.debug = true;
            break;
        case 'D':
            output.details = true;
            break;
        case 'V':
            output.verify = true;
            break;
        case 'F':
            output.format = optarg;
            break;
        case 'v':
            print_version();
            return EXIT_SUCCESS;
        case 'h':
            print_usage(stdout);
            return EXIT_SUCCESS;
        default:
            print_usage(stderr);
            return EXIT_FAILURE;
        }
    }
    const int command = optind < argc ? find_command(argv[optind]) : -1;
    const int arguments = command == COMMAND_ADDRESS_INFO ? 2 : 1; /* with the command */
    if (command < 0 || argc - optind != arguments || (output.details && !commands[command].has_details) ||
        (output.verify && !commands[command].has_verify) || (output.format && command != COMMAND_CREATE) || !find_format(output.format, &format)) {
        print_usage(stderr);
        return EXIT_FAILURE;
    }

    if (command == COMMAND_ADDRESS_INFO)
        output.address = argv[optind + 1];

    /* each network has its own files */
    const bool is_testnet = options.chain == &btc_chainparams_test;
    const bool is_regtest = options.chain == &btc_chainparams_regtest;
    if (!wallet_file)
        wallet_file = is_testnet ? "wallet-testnet.db" : (is_regtest ? "wallet-regtest.db" : "wallet.db");
    if (!options.headers_file)
        options.headers_file = is_testnet ? "headers-testnet.db" : (is_regtest ? "headers-regtest.db" : "headers.db");

    if (!btc_ecc_start()) {
        fprintf(stderr, "Error: the system has no random numbers\n");
        return EXIT_FAILURE;
    }
    bool ok = run_command(command, wallet_file, &options, &output);
    /* an address that nobody can see is an error too */
    if (fflush(stdout) != 0 || ferror(stdout)) {
        fprintf(stderr, "Error: could not write the output\n");
        ok = false;
    }
    btc_ecc_stop();
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
