/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Reads descriptors for regtest_descriptor.py, which compares the results with Bitcoin Core.

   Every line on the standard input is a command, with a tab between the parts. The answer is one line too:
       keys <seed>                      xprv, xpub, WIF, public key, uncompressed public key
       account <xprv> <type> <account>  the descriptor of an account: public text, private text. The type is
                                        a value of btc_address_type
       read <index> <text>              the text with its checksum (added if there is none), 1 for a range,
                                        number of paths, 1 with private keys, public text, private text, and
                                        the address for each path. The index only matters for a range
   Instead of a result, there can be "error <number of btc_error> <its text>" */

#include <btc/address.h>
#include <btc/bip32.h>
#include <btc/descriptor.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/memory.h>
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

static void print_result(btc_error error, const char* text)
{
    if (error)
        printf("error %d %s", (int)error, btc_error_to_str(error));
    else
        printf("%s", text);
}

static void print_keys(const char* seed_hex)
{
    uint8_t seed[32], pubkey[33], uncompressed[65];
    int seed_len;
    btc_hdnode node;
    btc_key key;
    char xprv[128], xpub[128], wif[64], pubkey_hex[67], uncompressed_hex[131];
    size_t wif_size = sizeof(wif), len = sizeof(pubkey), uncompressed_len = sizeof(uncompressed);
    CHECK(strlen(seed_hex) == 64);
    utils_hex_to_bin(seed_hex, seed, 64, &seed_len);
    CHECK(seed_len == 32 && btc_hdnode_from_seed(seed, sizeof(seed), &node));
    memcpy(key.privkey, node.private_key, sizeof(key.privkey));
    CHECK(btc_hdnode_serialize_private(&node, chain, xprv, sizeof(xprv)));
    CHECK(btc_hdnode_serialize_public(&node, chain, xpub, sizeof(xpub)));
    CHECK(btc_privkey_encode_wif(&key, chain, wif, &wif_size));
    btc_ecc_get_pubkey(key.privkey, pubkey, &len, true);
    btc_ecc_get_pubkey(key.privkey, uncompressed, &uncompressed_len, false);
    CHECK(len == 33 && uncompressed_len == 65);
    utils_bin_to_hex(pubkey, len, pubkey_hex);
    utils_bin_to_hex(uncompressed, uncompressed_len, uncompressed_hex);
    printf("%s\t%s\t%s\t%s\t%s", xprv, xpub, wif, pubkey_hex, uncompressed_hex);
}

static void print_texts(const btc_descriptor* descriptor)
{
    char* text;
    btc_error error = btc_descriptor_to_text(descriptor, &text);
    print_result(error, text);
    btc_free(text);
    printf("\t");
    error = btc_descriptor_to_private_text(descriptor, &text);
    print_result(error, text);
    btc_free(text);
}

static void print_account(char* arguments)
{
    char *type = strchr(arguments, '\t'), *account = type ? strchr(type + 1, '\t') : NULL;
    btc_hdnode master;
    btc_descriptor* descriptor;
    CHECK(account);
    *type++ = 0;
    *account++ = 0;
    CHECK(btc_hdnode_deserialize(arguments, chain, &master));
    CHECK(btc_descriptor_from_master_key(&master, (btc_address_type)atoi(type), (uint32_t)strtoul(account, NULL, 10), chain, &descriptor) == BTC_OK);
    print_texts(descriptor);
    btc_descriptor_free(descriptor);
}

static void read_descriptor(char* arguments)
{
    char *text = strchr(arguments, '\t'), *complete = NULL;
    btc_descriptor* descriptor = NULL;
    CHECK(text);
    *text++ = 0;
    const uint32_t index = (uint32_t)strtoul(arguments, NULL, 10);
    btc_error error = BTC_OK;
    if (!strchr(text, '#')) {
        error = btc_descriptor_add_checksum(text, &complete);
        text = complete;
    }
    if (!error)
        error = btc_descriptor_from_text(text, chain, &descriptor, NULL);
    print_result(error, text);
    if (!error) {
        printf("\t%d\t%d\t%d\t", btc_descriptor_is_range(descriptor), (int)btc_descriptor_get_path_count(descriptor), btc_descriptor_has_private_key(descriptor));
        print_texts(descriptor);
        for (size_t path = 0; path < btc_descriptor_get_path_count(descriptor); path++) {
            char address[BTC_ADDRESS_MAX_SIZE];
            error = btc_descriptor_get_address(descriptor, path, btc_descriptor_is_range(descriptor) ? index : 0, address, sizeof(address));
            printf("\t");
            print_result(error, address);
        }
    }
    btc_descriptor_free(descriptor);
    btc_free(complete);
}

int main(void)
{
    static char line[100000];
    btc_ecc_start();
    while (fgets(line, sizeof(line), stdin)) {
        size_t len = strlen(line);
        CHECK(len > 0 && line[len - 1] == '\n');
        line[len - 1] = 0;
        if (strncmp(line, "keys\t", 5) == 0)
            print_keys(line + 5);
        else if (strncmp(line, "account\t", 8) == 0)
            print_account(line + 8);
        else if (strncmp(line, "read\t", 5) == 0)
            read_descriptor(line + 5);
        else
            CHECK(!"unknown command");
        printf("\n");
        fflush(stdout);
    }
    btc_ecc_stop();
    return 0;
}
