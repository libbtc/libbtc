/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Taproot (BIP340, BIP341, BIP342, BIP86), checked with official vectors */

#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/memory.h>
#include <btc/serialize.h>
#include <btc/tx.h>
#include <btc/utils.h>
#include <btc/vector.h>

#include <stdint.h>
#include <string.h>

#include "taproot_vectors.h"
#include "utest.h"

#define COUNT(table) (sizeof(table) / sizeof((table)[0]))

static cstring* cstr_from_hex(const char* hex)
{
    int outlen = 0;
    uint8_t* bin = btc_malloc(strlen(hex) / 2 + 1);
    utils_hex_to_bin(hex, bin, strlen(hex), &outlen);
    cstring* s = cstr_new_buf(bin, outlen);
    btc_free(bin);
    return s;
}

static int cstr_is_hex(const cstring* s, const char* hex)
{
    cstring* expected = cstr_from_hex(hex);
    int ret = cstr_equal(s, expected);
    cstr_free(expected, true);
    return ret;
}

/* returns NULL if hex isn't exactly one transaction */
static btc_tx* tx_from_hex(const char* hex)
{
    cstring* s = cstr_from_hex(hex);
    btc_tx* tx = btc_tx_new();
    size_t consumed = 0;
    if (!btc_tx_deserialize((const unsigned char*)s->str, s->len, tx, &consumed, true) || consumed != s->len) {
        btc_tx_free(tx);
        tx = NULL;
    }
    cstr_free(s, true);
    return tx;
}

static void free_tx_out(void* tx_out)
{
    btc_tx_out_free((btc_tx_out*)tx_out);
}

/* a vector of btc_tx_out, NULL if hex is not a list of outputs */
static vector* outputs_from_hex(const char* hex)
{
    cstring* s = cstr_from_hex(hex);
    struct const_buffer buf = {s->str, s->len};
    vector* outputs = vector_new(8, free_tx_out);
    while (outputs && buf.len) {
        btc_tx_out* out = btc_tx_out_new();
        vector_add(outputs, out);
        if (!deser_s64(&out->value, &buf) || !deser_varstr(&out->script_pubkey, &buf)) {
            vector_free(outputs, true);
            outputs = NULL;
        }
    }
    cstr_free(s, true);
    return outputs;
}

/* 1 if the transaction has the input, and there is one spent output for each input */
static int spend_is_complete(const char* tx_hex, const char* outputs_hex, int index)
{
    btc_tx* tx = tx_from_hex(tx_hex);
    vector* outputs = outputs_from_hex(outputs_hex);
    int ret = tx && outputs && outputs->len == tx->vin->len && index >= 0 && (size_t)index < tx->vin->len;
    if (outputs)
        vector_free(outputs, true);
    if (tx)
        btc_tx_free(tx);
    return ret;
}

/* the tables are complete, and libbtc can read the transactions in them */
void test_taproot_vectors()
{
    size_t i;

    u_assert_int_eq(COUNT(bip340_vectors), 19);
    u_assert_int_eq(COUNT(bip341_outputs), 7);
    u_assert_int_eq(COUNT(bip341_inputs), 7);
    u_assert_int_eq(COUNT(bip86_addresses), 3);
    u_assert_int_eq(strncmp(bip86_root_key, "xprv", 4), 0);
    u_assert_int_eq(strncmp(bip86_account_xprv, "xprv", 4), 0);
    u_assert_int_eq(strncmp(bip86_account_xpub, "xpub", 4), 0);

    for (i = 0; i < COUNT(bip341_inputs); i++)
        u_assert_int_eq(spend_is_complete(bip341_transaction.unsigned_tx, bip341_transaction.spent_outputs, bip341_inputs[i].index), 1);
    u_assert_int_eq(spend_is_complete(bip341_transaction.signed_tx, bip341_transaction.spent_outputs, 0), 1);

    for (i = 0; i < COUNT(core_spends); i++) {
        if (!spend_is_complete(core_spends[i].tx, core_spends[i].spent_outputs, core_spends[i].index)) {
            printf("core_spends[%d], %s\n", (int)i, core_spends[i].comment);
            u_assert_int_eq(0, 1);
        }
    }
}

static void check_address(const char* address, const char* script)
{
    btc_tx* tx = btc_tx_new();
    btc_bool added = btc_tx_add_address_out(tx, &btc_chainparams_main, 1000, address);
    int same = added && tx->vout->len == 1 && cstr_is_hex(((btc_tx_out*)vector_idx(tx->vout, 0))->script_pubkey, script);
    btc_tx_free(tx);
    u_assert_int_eq(added, true);
    u_assert_int_eq(same, 1);
}

/* paying to a Taproot address */
void test_taproot_pay_to_address()
{
    size_t i;
    for (i = 0; i < COUNT(bip341_outputs); i++)
        check_address(bip341_outputs[i].address, bip341_outputs[i].script);
    for (i = 0; i < COUNT(bip86_addresses); i++)
        check_address(bip86_addresses[i].address, bip86_addresses[i].script);
}
