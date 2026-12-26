/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Runs the transaction builder for regtest_builder.py, which sends the results to a Bitcoin node.

   regtest_builder_helper addresses <private key>   the P2PKH, P2SH-P2WPKH, P2WPKH and P2TR address
   regtest_builder_helper sign                      reads one call of the builder per line:
       input <txid> <vout> <amount> <address>
       output <address> <amount>
       data <hex>
       change <address> <fee rate>
       dust                                      allows outputs below the dust limit
       sequence <number>
       locktime <number>
       height <number>                           of the last block, for the lock time against fee sniping
       key <private key>
     The output is the fee, the change, the largest virtual size and the transaction, or
     "error: " and the reason */

#include <btc/address.h>
#include <btc/ecc.h>
#include <btc/memory.h>
#include <btc/txbuilder.h>
#include <btc/utils.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            exit(1);                                                        \
        }                                                                   \
    } while (0)

/* a macro, because the address of something in a DLL isn't a constant in C */
#define chain (&btc_chainparams_regtest)

static btc_key parse_key(const char* hex)
{
    btc_key key;
    int size = 0;
    CHECK(strlen(hex) == 2 * sizeof(key.privkey));
    utils_hex_to_bin(hex, key.privkey, (int)strlen(hex), &size);
    CHECK(size == sizeof(key.privkey));
    return key;
}

static void print_addresses(const char* key_hex)
{
    const btc_key key = parse_key(key_hex);
    btc_pubkey pubkey;
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_pubkey_init(&pubkey);
    CHECK(btc_pubkey_from_key(&key, &pubkey));
    for (int type = BTC_ADDRESS_P2PKH; type <= BTC_ADDRESS_P2TR; type++) {
        CHECK(!btc_address_from_pubkey(&pubkey, (btc_address_type)type, chain, address, sizeof(address)));
        printf("%s\n", address);
    }
}

/* Errors are not checked here, the builder remembers the first one */
static void call(btc_txbuilder* builder, const char* line)
{
    char text[161], address[100];
    long long amount;
    unsigned int number;
    if (sscanf(line, "input %64s %u %lld %99s", text, &number, &amount, address) == 4) {
        uint256 txid;
        CHECK(!btc_txid_from_hex(text, txid));
        btc_txbuilder_add_input(builder, txid, number, amount, address);
    } else if (sscanf(line, "output %99s %lld", address, &amount) == 2) {
        btc_txbuilder_add_output(builder, address, amount);
    } else if (sscanf(line, "data %160s", text) == 1) {
        uint8_t data[80];
        int size = 0;
        utils_hex_to_bin(text, data, (int)strlen(text), &size);
        btc_txbuilder_add_data(builder, data, (size_t)size);
    } else if (sscanf(line, "change %99s %lld", address, &amount) == 2) {
        btc_txbuilder_set_change(builder, address, amount);
    } else if (!strcmp(line, "dust\n")) {
        btc_txbuilder_allow_dust(builder, true);
    } else if (sscanf(line, "sequence %u", &number) == 1) {
        btc_txbuilder_set_sequence(builder, number);
    } else if (sscanf(line, "locktime %u", &number) == 1) {
        btc_txbuilder_set_locktime(builder, number);
    } else if (sscanf(line, "height %u", &number) == 1) {
        btc_txbuilder_prevent_fee_sniping(builder, number);
    } else if (sscanf(line, "key %64s", text) == 1) {
        const btc_key key = parse_key(text);
        btc_txbuilder_add_key(builder, &key);
    } else {
        fprintf(stderr, "unknown call: %s\n", line);
        exit(1);
    }
}

static void sign(void)
{
    char line[300];
    int64_t fee, change;
    size_t vsize;
    char* hex;
    btc_tx* tx;
    btc_txbuilder* builder = btc_txbuilder_new(chain);
    while (fgets(line, sizeof(line), stdin))
        call(builder, line);

    btc_error error = btc_txbuilder_get_fee(builder, &fee, &change, &vsize);
    if (!error)
        error = btc_txbuilder_sign(builder, &tx);
    btc_txbuilder_free(builder);
    if (error) {
        printf("error: %s\n", btc_error_to_str(error));
        return;
    }
    CHECK(!btc_tx_to_hex(tx, &hex));
    printf("%lld %lld %u %s\n", (long long)fee, (long long)change, (unsigned int)vsize, hex);
    btc_free(hex);
    btc_tx_free(tx);
}

int main(int argc, char* argv[])
{
    CHECK(btc_ecc_start());
    if (argc == 3 && !strcmp(argv[1], "addresses")) {
        print_addresses(argv[2]);
    } else if (argc == 2 && !strcmp(argv[1], "sign")) {
        sign();
    } else {
        fprintf(stderr, "Usage: regtest_builder_helper addresses <private key> | sign, see regtest_builder.py\n");
        return 1;
    }
    btc_ecc_stop();
    return 0;
}
