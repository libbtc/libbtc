/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Fuzz target for addresses, Base58 and Bech32. The input is used twice: as a
   string that somebody typed in, and as binary data that gets encoded. The
   second one is necessary, because a fuzzer can't guess a valid checksum. */

#include <btc/base58.h>
#include <btc/chainparams.h>
#include <btc/ecc_key.h>
#include <btc/memory.h>
#include <btc/script.h>
#include <btc/segwit_addr.h>
#include <btc/tx.h>

#include <string.h>

#include "fuzz.h"

static const btc_chainparams* const chains[] = {&btc_chainparams_main, &btc_chainparams_test, &btc_chainparams_regtest};
#define CHAINS (sizeof(chains) / sizeof(chains[0]))

static void check_base58check(const char* str)
{
    uint8_t data[128], small[128];
    char again[256];
    const int len = btc_base58_decode_check(str, data, sizeof(data));
    if (len == 0)
        return;

    /* there is only one string for the same data */
    FUZZ_CHECK(len > 4 && len <= (int)sizeof(data) + 4);
    FUZZ_CHECK(btc_base58_encode_check(data, len - 4, again, sizeof(again)) == (int)strlen(str) + 1);
    FUZZ_CHECK(strcmp(str, again) == 0);

    /* a buffer of the right size is enough, one byte less is an error */
    FUZZ_CHECK(btc_base58_decode_check(str, small, (size_t)len - 4) == len && memcmp(small, data, (size_t)len - 4) == 0);
    FUZZ_CHECK(btc_base58_decode_check(str, small, (size_t)len - 5) == 0);
}

static void check_segwit(const char* str, const btc_chainparams* chain)
{
    int version = -1;
    uint8_t program[40];
    size_t len = 0;
    char again[128];
    if (!btc_segwit_addr_decode(&version, program, &len, chain->bech32_hrp, str))
        return;

    /* there is only one address, apart from upper and lower case */
    FUZZ_CHECK(version >= 0 && version <= 16 && len >= 2 && len <= sizeof(program));
    FUZZ_CHECK(btc_segwit_addr_encode(again, chain->bech32_hrp, version, program, len));
    FUZZ_CHECK(strlen(again) == strlen(str));
    for (size_t i = 0; str[i]; i++)
        FUZZ_CHECK(again[i] == (str[i] >= 'A' && str[i] <= 'Z' ? str[i] - 'A' + 'a' : str[i]));
}

/* pays to an address and compares the script with the address */
static int check_address(const char* str, const btc_chainparams* chain)
{
    btc_tx* tx = btc_tx_new();
    vector* found = vector_new(1, btc_free);
    char again[BTC_ADDRESS_MAX_SIZE] = "";
    const btc_bool valid = btc_tx_add_address_out(tx, chain, 1234, str);

    FUZZ_CHECK(tx->vout->len == (valid ? 1 : 0));
    if (valid) {
        const btc_tx_out* out = vector_idx(tx->vout, 0);
        FUZZ_CHECK(out->value == 1234);
        const enum btc_tx_out_type type = btc_script_classify(out->script_pubkey, found);
        if (type == BTC_TX_PUBKEYHASH) {
            FUZZ_CHECK(btc_p2pkh_addr_from_hash160(vector_idx(found, 0), chain, again, sizeof(again)) && strcmp(str, again) == 0);
        } else if (type == BTC_TX_SCRIPTHASH) {
            FUZZ_CHECK(btc_p2sh_addr_from_hash160(vector_idx(found, 0), chain, again, sizeof(again)) && strcmp(str, again) == 0);
        } else {
            uint8_t version, program[40];
            int len;
            FUZZ_CHECK(btc_script_is_witnessprogram(out->script_pubkey, &version, program, &len));
            check_segwit(str, chain);
        }
    }
    vector_free(found, true);
    btc_tx_free(tx);
    return valid;
}

static void check_string(const uint8_t* data, size_t size)
{
    char* str = malloc(size + 1); /* the exact size, so that ASan finds reads behind the end */
    FUZZ_CHECK(str != NULL);
    if (size)
        memcpy(str, data, size);
    str[size] = 0;

    check_base58check(str);
    int valid[CHAINS];
    for (size_t i = 0; i < CHAINS; i++) {
        check_segwit(str, chains[i]);
        valid[i] = check_address(str, chains[i]);
    }
    FUZZ_CHECK(!valid[0] || (!valid[1] && !valid[2])); /* mainnet and testnet are never the same */
    free(str);
}

/* arbitrary data, also without a checksum and with leading zeros */
static void check_base58(const uint8_t* data, size_t size)
{
    uint8_t decoded[256];
    char str[2 * sizeof(decoded)];
    size_t len = sizeof(str), decoded_len = size;
    if (size == 0 || size > sizeof(decoded))
        return;
    FUZZ_CHECK(btc_base58_encode(str, &len, data, size) && len == strlen(str) + 1);
    FUZZ_CHECK(btc_base58_decode(decoded, &decoded_len, str));
    FUZZ_CHECK(decoded_len == size && memcmp(decoded, data, size) == 0);

    /* the exact size is enough, one byte less is an error */
    size_t exact = len;
    FUZZ_CHECK(btc_base58_encode(str, &exact, data, size));
    exact = len - 1;
    FUZZ_CHECK(!btc_base58_encode(str, &exact, data, size));

    if (size <= 128) {
        FUZZ_CHECK(btc_base58_encode_check(data, (int)size, str, sizeof(str)) > 0);
        check_base58check(str);
        for (size_t i = 0; i < CHAINS; i++)
            check_address(str, chains[i]);
    }
}

/* first byte: version, the rest: witness program */
static void check_segwit_encode(const uint8_t* data, size_t size)
{
    static const char charset[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    char str[128];
    if (size < 1)
        return;
    for (size_t i = 0; i < CHAINS; i++) {
        const char* hrp = chains[i]->bech32_hrp;
        const int version = data[0] % 18;
        const size_t len = size - 1;
        const int defined = version <= 16 && len >= 2 && len <= 40 && (version > 0 || len == 20 || len == 32);
        FUZZ_CHECK((btc_segwit_addr_encode(str, hrp, version, data + 1, len) != 0) == defined);
        if (!defined)
            continue;
        FUZZ_CHECK(check_address(str, chains[i]));

        /* The checksum finds every single wrong character. Which one is changed
           depends on the input. */
        const size_t first = strlen(hrp) + 1;
        const size_t pos = first + data[size - 1] % (strlen(str) - first);
        const char* digit = strchr(charset, str[pos]);
        FUZZ_CHECK(digit != NULL);
        str[pos] = charset[((size_t)(digit - charset) + 1 + data[size - 2] % 31) % 32];
        FUZZ_CHECK(!check_address(str, chains[i]));
    }
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > 1024)
        return 0; /* Base58 is quadratic */
    check_string(data, size);
    check_base58(data, size);
    check_segwit_encode(data, size);
    return 0;
}
