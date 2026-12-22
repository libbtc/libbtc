/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Taproot (BIP340, BIP341, BIP342, BIP86), checked with official vectors */

#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/ecc.h>
#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/random.h>
#include <btc/serialize.h>
#include <btc/sha2.h>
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

/* 1 if hex has exactly len bytes, which are then in out */
static int bytes_from_hex(uint8_t* out, size_t len, const char* hex)
{
    int outlen = 0;
    if (strlen(hex) != 2 * len)
        return 0;
    utils_hex_to_bin(hex, out, strlen(hex), &outlen);
    return outlen == (int)len;
}

static int is_zero(const uint8_t* data, size_t len)
{
    while (len && data[len - 1] == 0)
        len--;
    return len == 0;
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

void test_taproot_tagged_hash()
{
    /* the state after the two tag hashes, constants from libsecp256k1 (schnorrsig/main_impl.h) */
    static const struct {
        const char* tag;
        uint32_t state[8];
    } midstates[] = {
        {"BIP0340/nonce", {0x46615b35, 0xf4bfbff7, 0x9f8dc671, 0x83627ab3, 0x60217180, 0x57358661, 0x21a29e54, 0x68b07b4c}},
        {"BIP0340/aux", {0x24dd3219, 0x4eba7e70, 0xca0fabb9, 0x0fa3166d, 0x3afbe4b1, 0x4c44df97, 0x4aac2739, 0x249e850a}},
        {"BIP0340/challenge", {0x9cecba11, 0x23925381, 0x11679112, 0xd1627e0f, 0x97c87550, 0x003cc765, 0x90f61164, 0x33e9b66a}},
    };
    btc_sha256_ctx ctx;
    uint256 hash, hash_parts;
    size_t i;

    for (i = 0; i < COUNT(midstates); i++) {
        btc_sha256_init_tagged(&ctx, midstates[i].tag);
        u_assert_mem_eq(ctx.state, midstates[i].state, sizeof(ctx.state));
        u_assert_int_eq(ctx.bytes, 64);
    }

    /* the tweak is the tagged hash of the internal key and the Merkle root, if there is one */
    for (i = 0; i < COUNT(bip341_outputs); i++) {
        cstring* data = cstr_from_hex(bip341_outputs[i].internal_key);
        cstring* root = cstr_from_hex(bip341_outputs[i].merkle_root);
        cstring* tweak = cstr_from_hex(bip341_outputs[i].tweak);

        btc_sha256_init_tagged(&ctx, "TapTweak");
        btc_sha256_update(&ctx, (const uint8_t*)data->str, data->len);
        btc_sha256_update(&ctx, (const uint8_t*)root->str, root->len);
        btc_sha256_final(&ctx, hash_parts);

        cstr_append_buf(data, root->str, root->len);
        btc_tagged_hash("TapTweak", (const uint8_t*)data->str, data->len, hash);

        int same = tweak->len == sizeof(hash) && !memcmp(hash, tweak->str, sizeof(hash));
        cstr_free(data, true);
        cstr_free(root, true);
        cstr_free(tweak, true);
        u_assert_int_eq(same, 1);
        u_assert_mem_eq(hash_parts, hash, sizeof(hash));
    }
}

void test_schnorr_bip340()
{
    uint8_t key[32], xonly[32], expected_xonly[32], aux[32], sig[64], expected_sig[64];
    uint256 msg;
    int signed_count = 0, verified_count = 0;
    size_t i;

    for (i = 0; i < COUNT(bip340_vectors); i++) {
        /* 15 to 18 have messages of other lengths. Bitcoin only signs hashes, so
           libbtc can't do it. The tests of libsecp256k1 have them. */
        if (!bytes_from_hex(msg, 32, bip340_vectors[i].msg)) {
            u_assert_int_eq(i >= 15, 1);
            continue;
        }
        u_assert_int_eq(bytes_from_hex(expected_xonly, 32, bip340_vectors[i].xonly), 1);
        u_assert_int_eq(bytes_from_hex(expected_sig, 64, bip340_vectors[i].sig), 1);
        u_assert_int_eq(btc_ecc_schnorr_verify(expected_xonly, msg, expected_sig), bip340_vectors[i].valid);
        /* 5: not on the curve, 14: larger than the field size */
        u_assert_int_eq(btc_ecc_verify_xonly_pubkey(expected_xonly), i != 5 && i != 14);
        verified_count++;

        if (!bip340_vectors[i].private_key[0])
            continue;
        u_assert_int_eq(bytes_from_hex(key, 32, bip340_vectors[i].private_key), 1);
        u_assert_int_eq(bytes_from_hex(aux, 32, bip340_vectors[i].aux_rand), 1);
        u_assert_int_eq(btc_ecc_get_xonly_pubkey(key, xonly, NULL), true);
        u_assert_mem_eq(xonly, expected_xonly, 32);
        u_assert_int_eq(btc_ecc_schnorr_sign(key, msg, aux, sig), true);
        u_assert_mem_eq(sig, expected_sig, 64);
        if (is_zero(aux, 32)) {
            u_assert_int_eq(btc_ecc_schnorr_sign(key, msg, NULL, sig), true);
            u_assert_mem_eq(sig, expected_sig, 64);
        }
        signed_count++;
    }
    u_assert_int_eq(verified_count, 15);
    u_assert_int_eq(signed_count, 4);
}

void test_schnorr_keys()
{
    static const char* invalid_keys[] = {
        "0000000000000000000000000000000000000000000000000000000000000000",
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", /* the group order */
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    };
    uint8_t key[32], xonly[32], aux[32], sig[64], sig_other_aux[64], pubkey[33];
    uint256 msg;
    int parity, seen[2] = {0, 0};
    size_t i, len;

    for (i = 0; i < 100; i++) {
        do {
            u_assert_int_eq(btc_random_bytes(key, 32, 0), true);
        } while (!btc_ecc_verify_privatekey(key));
        u_assert_int_eq(btc_random_bytes(msg, 32, 0), true);
        u_assert_int_eq(btc_random_bytes(aux, 32, 0), true);

        /* the same point as the compressed public key: 02 or 03, then X */
        len = sizeof(pubkey);
        u_assert_int_eq(btc_ecc_get_pubkey(key, pubkey, &len, true), true);
        u_assert_int_eq(btc_ecc_get_xonly_pubkey(key, xonly, &parity), true);
        u_assert_mem_eq(xonly, pubkey + 1, 32);
        u_assert_int_eq(parity, pubkey[0] - 2);
        u_assert_int_eq(btc_ecc_verify_xonly_pubkey(xonly), true);
        seen[parity] = 1;

        u_assert_int_eq(btc_ecc_schnorr_sign(key, msg, aux, sig), true);
        u_assert_int_eq(btc_ecc_schnorr_verify(xonly, msg, sig), true);
        u_assert_int_eq(btc_ecc_schnorr_sign(key, msg, NULL, sig_other_aux), true);
        u_assert_int_eq(btc_ecc_schnorr_verify(xonly, msg, sig_other_aux), true);
        u_assert_int_eq(memcmp(sig, sig_other_aux, 64) != 0, 1);

        /* one changed bit in the signature, the hash or the key */
        sig[i % 64] ^= 1 << (i % 8);
        u_assert_int_eq(btc_ecc_schnorr_verify(xonly, msg, sig), false);
        sig[i % 64] ^= 1 << (i % 8);
        msg[i % 32] ^= 1 << (i % 8);
        u_assert_int_eq(btc_ecc_schnorr_verify(xonly, msg, sig), false);
        msg[i % 32] ^= 1 << (i % 8);
        xonly[i % 32] ^= 1 << (i % 8);
        u_assert_int_eq(btc_ecc_schnorr_verify(xonly, msg, sig), false);
    }
    /* not both: a chance of 1 in 2^99 */
    u_assert_int_eq(seen[0] && seen[1], 1);

    for (i = 0; i < COUNT(invalid_keys); i++) {
        u_assert_int_eq(bytes_from_hex(key, 32, invalid_keys[i]), 1);
        memset(xonly, 0xab, sizeof(xonly));
        memset(sig, 0xab, sizeof(sig));
        parity = 1;
        u_assert_int_eq(btc_ecc_get_xonly_pubkey(key, xonly, &parity), false);
        u_assert_int_eq(is_zero(xonly, sizeof(xonly)) && parity == 0, 1);
        u_assert_int_eq(btc_ecc_schnorr_sign(key, msg, aux, sig), false);
        u_assert_int_eq(is_zero(sig, sizeof(sig)), 1);
    }
}

/* before btc_ecc_start, creating a key or a signature fails, it doesn't abort. Verifying works. */
void test_schnorr_without_context()
{
    uint8_t key[32], xonly[32], sig[64], expected_xonly[32], expected_sig[64];
    uint256 msg;
    int parity = 1;

    u_assert_int_eq(bytes_from_hex(key, 32, bip340_vectors[1].private_key), 1);
    u_assert_int_eq(bytes_from_hex(expected_xonly, 32, bip340_vectors[1].xonly), 1);
    u_assert_int_eq(bytes_from_hex(msg, 32, bip340_vectors[1].msg), 1);
    u_assert_int_eq(bytes_from_hex(expected_sig, 64, bip340_vectors[1].sig), 1);
    memset(xonly, 0xab, sizeof(xonly));
    memset(sig, 0xab, sizeof(sig));

    btc_ecc_stop();
    btc_bool got_key = btc_ecc_get_xonly_pubkey(key, xonly, &parity);
    btc_bool got_sig = btc_ecc_schnorr_sign(key, msg, NULL, sig);
    btc_bool key_valid = btc_ecc_verify_xonly_pubkey(expected_xonly);
    btc_bool sig_valid = btc_ecc_schnorr_verify(expected_xonly, msg, expected_sig);
    msg[0] ^= 1;
    btc_bool other_msg_valid = btc_ecc_schnorr_verify(expected_xonly, msg, expected_sig);
    btc_bool started = btc_ecc_start();

    u_assert_int_eq(started, true);
    u_assert_int_eq(got_key, false);
    u_assert_int_eq(is_zero(xonly, sizeof(xonly)) && parity == 0, 1);
    u_assert_int_eq(got_sig, false);
    u_assert_int_eq(is_zero(sig, sizeof(sig)), 1);
    u_assert_int_eq(key_valid, true);
    u_assert_int_eq(sig_valid, true);
    u_assert_int_eq(other_msg_valid, false);
}
