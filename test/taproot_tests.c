/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Taproot (BIP340, BIP341, BIP342, BIP86, BIP371, BIP373, BIP386, BIP387), checked with official vectors */

#include <btc/address.h>
#include <btc/base58.h>
#include <btc/bip32.h>
#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/random.h>
#include <btc/ripemd160.h>
#include <btc/script.h>
#include <btc/segwit_addr.h>
#include <btc/serialize.h>
#include <btc/sha2.h>
#include <btc/taproot.h>
#include <btc/tx.h>
#include <btc/utils.h>
#include <btc/vector.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* CI uses the file with all spends of Bitcoin Core, see make_taproot_vectors.py */
#ifdef TAPROOT_VECTORS_FILE
#include TAPROOT_VECTORS_FILE
#else
#include "taproot_vectors.h"
#endif
#include "utest.h"

#include "../src/secp256k1/include/secp256k1_schnorrsig.h"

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

static void free_leaves(btc_tapleaf* leaves, int count)
{
    while (count-- > 0)
        cstr_free((cstring*)leaves[count].script, true);
}

/* the check of BIP341: does the output key commit to the script? */
static int control_block_fits(const uint8_t* output_key, const char* control_hex, const char* script_hex)
{
    cstring* control = cstr_from_hex(control_hex);
    cstring* script = cstr_from_hex(script_hex);
    const int ret = btc_taproot_verify_control_block(output_key, control, script);
    cstr_free(script, true);
    cstr_free(control, true);
    return ret;
}

/* the tables are complete, and libbtc can read the transactions in them */
void test_taproot_vectors(void)
{
    size_t i;

    u_assert_int_eq(COUNT(bip340_vectors), 19);
    u_assert_int_eq(COUNT(bip341_outputs), 7);
    u_assert_int_eq(COUNT(bip341_inputs), 7);
    u_assert_int_eq(COUNT(bip86_addresses), 3);
    u_assert_int_eq(COUNT(descriptors) > 11, 1);
    u_assert_int_eq(COUNT(key_io_valid), 70);
    u_assert_int_eq(COUNT(key_io_invalid), 70);
    u_assert_int_eq(strncmp(bip86_root_xprv, "xprv", 4), 0);
    u_assert_int_eq(strncmp(bip86_root_xpub, "xpub", 4), 0);
    u_assert_int_eq(strncmp(bip86_account_xprv, "xprv", 4), 0);
    u_assert_int_eq(strncmp(bip86_account_xpub, "xpub", 4), 0);

    for (i = 0; i < COUNT(bip341_inputs); i++)
        u_assert_int_eq(spend_is_complete(bip341_transaction.unsigned_tx, bip341_transaction.spent_outputs, bip341_inputs[i].index), 1);
    u_assert_int_eq(spend_is_complete(bip341_transaction.signed_tx, bip341_transaction.spent_outputs, 0), 1);

    for (i = 0; i < COUNT(taproot_spends); i++) {
        if (!spend_is_complete(taproot_spends[i].tx, taproot_spends[i].spent_outputs, taproot_spends[i].index)) {
            printf("taproot_spends[%d], %s\n", (int)i, taproot_spends[i].comment);
            u_assert_int_eq(0, 1);
        }
    }
}

static void check_address(const char* address, const char* script)
{
    btc_tx* tx = btc_tx_new();
    bool added = btc_tx_add_address_out(tx, &btc_chainparams_main, 1000, address);
    int same = added && tx->vout->len == 1 && cstr_is_hex(((btc_tx_out*)vector_idx(tx->vout, 0))->script_pubkey, script);
    btc_tx_free(tx);
    u_assert_int_eq(added, true);
    u_assert_int_eq(same, 1);
}

/* paying to a Taproot address */
void test_taproot_pay_to_address(void)
{
    size_t i;
    for (i = 0; i < COUNT(bip341_outputs); i++)
        check_address(bip341_outputs[i].address, bip341_outputs[i].script);
    for (i = 0; i < COUNT(bip86_addresses); i++)
        check_address(bip86_addresses[i].address, bip86_addresses[i].script);
}

void test_taproot_tagged_hash(void)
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

void test_schnorr_bip340(void)
{
    uint8_t key[32], xonly[32], expected_xonly[32], aux[32], sig[64], expected_sig[64];
    uint256 msg;
    int signed_count = 0, verified_count = 0;
    size_t i;

    for (i = 0; i < COUNT(bip340_vectors); i++) {
        /* 15 to 18 have messages of other lengths, see test_schnorr_bip340_lengths */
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

/* The vectors with messages of other lengths. Bitcoin only signs hashes, so the functions
   of libbtc don't have a length. This tests the libsecp256k1 that is part of libbtc. */
void test_schnorr_bip340_lengths(void)
{
    static const size_t lengths[] = {0, 1, 17, 100};
    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    size_t i;
    for (i = 0; i < COUNT(lengths); i++) {
        uint8_t key[32], xonly[32], aux[32], sig[64], expected_sig[64];
        secp256k1_keypair keypair;
        secp256k1_xonly_pubkey pubkey;
        secp256k1_schnorrsig_extraparams params = SECP256K1_SCHNORRSIG_EXTRAPARAMS_INIT;
        const uint8_t empty = 0;
        params.ndata = aux;
        u_assert_int_eq(bip340_vectors[15 + i].valid, 1);
        u_assert_int_eq(bytes_from_hex(key, 32, bip340_vectors[15 + i].private_key), 1);
        u_assert_int_eq(bytes_from_hex(xonly, 32, bip340_vectors[15 + i].xonly), 1);
        u_assert_int_eq(bytes_from_hex(aux, 32, bip340_vectors[15 + i].aux_rand), 1);
        u_assert_int_eq(bytes_from_hex(expected_sig, 64, bip340_vectors[15 + i].sig), 1);
        cstring* msg = cstr_from_hex(bip340_vectors[15 + i].msg);
        const uint8_t* data = msg->len ? (const uint8_t*)msg->str : &empty;
        const size_t len = msg->len;
        const int ok = secp256k1_keypair_create(ctx, &keypair, key) &&
                       secp256k1_schnorrsig_sign_custom(ctx, sig, data, len, &keypair, &params) &&
                       secp256k1_xonly_pubkey_parse(ctx, &pubkey, xonly) &&
                       secp256k1_schnorrsig_verify(ctx, expected_sig, data, len, &pubkey);
        cstr_free(msg, true);
        u_assert_int_eq(len, lengths[i]);
        u_assert_int_eq(ok, 1);
        u_assert_mem_eq(sig, expected_sig, 64);
    }
    u_assert_int_eq(COUNT(bip340_vectors), 15 + i);
    secp256k1_context_destroy(ctx);
}

void test_schnorr_keys(void)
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
void test_schnorr_without_context(void)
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
    bool got_key = btc_ecc_get_xonly_pubkey(key, xonly, &parity);
    bool got_sig = btc_ecc_schnorr_sign(key, msg, NULL, sig);
    bool key_valid = btc_ecc_verify_xonly_pubkey(expected_xonly);
    bool sig_valid = btc_ecc_schnorr_verify(expected_xonly, msg, expected_sig);
    msg[0] ^= 1;
    bool other_msg_valid = btc_ecc_schnorr_verify(expected_xonly, msg, expected_sig);
    bool started = btc_ecc_start();

    u_assert_int_eq(started, true);
    u_assert_int_eq(got_key, false);
    u_assert_int_eq(is_zero(xonly, sizeof(xonly)) && parity == 0, 1);
    u_assert_int_eq(got_sig, false);
    u_assert_int_eq(is_zero(sig, sizeof(sig)), 1);
    u_assert_int_eq(key_valid, true);
    u_assert_int_eq(sig_valid, true);
    u_assert_int_eq(other_msg_valid, false);
}

/* a random valid private key */
static bool random_key(uint8_t* key)
{
    do {
        if (!btc_random_bytes(key, 32, 0))
            return false;
    } while (!btc_ecc_verify_privatekey(key));
    return true;
}

void test_taproot_tweak_vectors(void)
{
    uint8_t internal_key[32], root[32], output_key[32], expected[32], key[32], tweaked[32], xonly[32];
    int parity, key_parity;
    size_t i;

    for (i = 0; i < COUNT(bip341_outputs); i++) {
        const bool has_root = bytes_from_hex(root, 32, bip341_outputs[i].merkle_root);
        u_assert_int_eq(has_root, bip341_outputs[i].leaf_count > 0);
        u_assert_int_eq(bytes_from_hex(internal_key, 32, bip341_outputs[i].internal_key), 1);
        u_assert_int_eq(bytes_from_hex(expected, 32, bip341_outputs[i].output_key), 1);
        u_assert_int_eq(btc_taproot_tweak_pubkey(internal_key, has_root ? root : NULL, output_key, &parity), true);
        u_assert_mem_eq(output_key, expected, 32);
        /* the lowest bit of a control block is the parity of the output key */
        if (has_root) {
            const char digit = bip341_outputs[i].leaves[0].control_block[1];
            u_assert_int_eq(digit == '0' || digit == '1' || digit == 'a' || digit == 'b', 1);
            u_assert_int_eq(parity, digit == '1' || digit == 'b');
        }
        u_assert_int_eq(btc_taproot_tweak_pubkey(internal_key, has_root ? root : NULL, output_key, NULL), true);
    }

    for (i = 0; i < COUNT(bip341_inputs); i++) {
        const bool has_root = bytes_from_hex(root, 32, bip341_inputs[i].merkle_root);
        u_assert_int_eq(bytes_from_hex(key, 32, bip341_inputs[i].private_key), 1);
        u_assert_int_eq(bytes_from_hex(internal_key, 32, bip341_inputs[i].internal_key), 1);
        u_assert_int_eq(bytes_from_hex(expected, 32, bip341_inputs[i].tweaked_private_key), 1);
        u_assert_int_eq(btc_taproot_tweak_privkey(key, has_root ? root : NULL, tweaked), true);
        u_assert_mem_eq(tweaked, expected, 32);

        u_assert_int_eq(btc_ecc_get_xonly_pubkey(tweaked, xonly, &key_parity), true);
        u_assert_int_eq(btc_taproot_tweak_pubkey(internal_key, has_root ? root : NULL, output_key, &parity), true);
        u_assert_mem_eq(output_key, xonly, 32);
        u_assert_int_eq(parity, key_parity);
    }

    for (i = 0; i < COUNT(bip86_addresses); i++) {
        u_assert_int_eq(bytes_from_hex(internal_key, 32, bip86_addresses[i].internal_key), 1);
        u_assert_int_eq(bytes_from_hex(expected, 32, bip86_addresses[i].output_key), 1);
        u_assert_int_eq(btc_taproot_tweak_pubkey(internal_key, NULL, output_key, NULL), true);
        u_assert_mem_eq(output_key, expected, 32);
    }
}

/* tweaking the private key and tweaking the public key have to fit together */
void test_taproot_tweak_random(void)
{
    uint8_t key[32], root[32], internal_key[32], output_key[32], tweaked[32], xonly[32];
    int internal_parity, parity, key_parity, seen[2][2] = {{0, 0}, {0, 0}};
    int i;

    for (i = 0; i < 1000; i++) {
        const uint8_t* merkle_root = i % 4 ? root : NULL;
        u_assert_int_eq(random_key(key), true);
        u_assert_int_eq(btc_random_bytes(root, 32, 0), true);
        u_assert_int_eq(btc_ecc_get_xonly_pubkey(key, internal_key, &internal_parity), true);
        u_assert_int_eq(btc_taproot_tweak_pubkey(internal_key, merkle_root, output_key, &parity), true);
        u_assert_int_eq(btc_taproot_tweak_privkey(key, merkle_root, tweaked), true);
        u_assert_int_eq(btc_ecc_get_xonly_pubkey(tweaked, xonly, &key_parity), true);
        u_assert_mem_eq(output_key, xonly, 32);
        u_assert_int_eq(parity, key_parity);
        seen[internal_parity][parity]++;

        /* in place */
        u_assert_int_eq(btc_taproot_tweak_privkey(key, merkle_root, key), true);
        u_assert_mem_eq(key, tweaked, 32);
        u_assert_int_eq(btc_taproot_tweak_pubkey(internal_key, merkle_root, internal_key, NULL), true);
        u_assert_mem_eq(internal_key, output_key, 32);
    }
    u_assert_int_eq(seen[0][0] && seen[0][1] && seen[1][0] && seen[1][1], 1);
}

/* both functions have to refuse the tweak and return zeros */
static int tweak_is_refused(const uint8_t* key, const uint8_t* tweak)
{
    uint8_t xonly[32], xonly_out[32], key_out[32];
    int parity = 1;
    memset(xonly_out, 0xab, 32);
    memset(key_out, 0xab, 32);
    return btc_ecc_get_xonly_pubkey(key, xonly, NULL) &&
           !btc_ecc_xonly_tweak_add(xonly, tweak, xonly_out, &parity) && is_zero(xonly_out, 32) && parity == 0 &&
           !btc_ecc_private_key_xonly_tweak_add(key, tweak, key_out) && is_zero(key_out, 32);
}

static void no_random_init(void);
static bool failing_random_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed);

/* H + r * G. The expected keys were calculated with a small program in Python that only uses the formulas */
void test_taproot_unspendable_key(void)
{
    static const struct {
        const char *r, *key;
    } tests[] = {
        {"0000000000000000000000000000000000000000000000000000000000000001", "337b7285fc31a330c3e05d10c1cbbc009bf37c9c5dcf192adfd221bc8450d79a"},
        {"0000000000000000000000000000000000000000000000000000000000000002", "c84c98d5aecd3429a8de4db7c637ec94eca192407d1e387b81e76c7a354564f2"},
        {"0000000000000000000000000000000000000000000000000000000000000003", "63ed256bcac0f48fabdd28184aaf0dc05c5d0019bf88ab78f842c437b5159830"},
        {"7840a1619f99ef3989fe08829fde470a97b7d709d797e60352a1c5c0040b273a", "32615da5d12c828a1444fa74dcbb9d59accbc5392598dd9be5d9e7fc18b12f11"},
        /* the largest number, H - G */
        {"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140", "1d325d840aeb50fe036fc4a3dc5d3d75e24d4e534de2d2d07b3ea30bcea2bf71"}};
    static const char* const invalid[] = {
        "0000000000000000000000000000000000000000000000000000000000000000",
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
    static const uint8_t zero[32] = {0};
    uint8_t r[32], key[32], expected[32], last[32];

    for (size_t i = 0; i < COUNT(tests); i++) {
        u_assert_int_eq(bytes_from_hex(r, 32, tests[i].r) && bytes_from_hex(expected, 32, tests[i].key), 1);
        u_assert_int_eq(btc_taproot_get_unspendable_key(r, key), true);
        u_assert_mem_eq(key, expected, 32);
    }
    for (size_t i = 0; i < COUNT(invalid); i++) {
        memset(key, 0xaa, sizeof(key));
        u_assert_int_eq(bytes_from_hex(r, 32, invalid[i]), 1);
        u_assert_int_eq(btc_taproot_get_unspendable_key(r, key), false);
        u_assert_mem_eq(key, zero, 32);
    }

    /* random ones: always different, and r leads to the same key */
    memcpy(last, btc_taproot_unspendable_key, sizeof(last));
    for (int i = 0; i < 20; i++) {
        u_assert_int_eq(btc_taproot_generate_unspendable_key(r, key), true);
        u_assert_int_eq(memcmp(key, last, 32) != 0, 1);
        u_assert_int_eq(btc_ecc_verify_xonly_pubkey(key), true);
        u_assert_int_eq(btc_taproot_get_unspendable_key(r, expected), true);
        u_assert_mem_eq(key, expected, 32);
        memcpy(last, key, sizeof(last));
    }
    const btc_rnd_mapper failing = {no_random_init, failing_random_bytes};
    memset(r, 0xaa, sizeof(r));
    btc_rnd_set_mapper(failing);
    const bool ok = btc_taproot_generate_unspendable_key(r, key);
    btc_rnd_set_mapper_default();
    u_assert_int_eq(ok, false);
    u_assert_mem_eq(r, zero, 32);
    u_assert_mem_eq(key, zero, 32);
}

void test_taproot_tweak_invalid(void)
{
    static const char order[] = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
    uint8_t key[32] = {0}, tweak[32], xonly[32], out[32];
    int parity, seen[2] = {0, 0};
    uint8_t i;

    /* the tweak has to be smaller than the group order */
    key[31] = 5;
    u_assert_int_eq(bytes_from_hex(tweak, 32, order), 1);
    u_assert_int_eq(tweak_is_refused(key, tweak), 1);
    memset(tweak, 0xff, 32);
    u_assert_int_eq(tweak_is_refused(key, tweak), 1);

    /* the result can't be zero. The key counts as negated if Y is odd, so the
       tweak that belongs to the key d is n - d for an even Y, and d for an odd Y */
    for (i = 1; i <= 20; i++) {
        key[31] = i;
        u_assert_int_eq(btc_ecc_get_xonly_pubkey(key, xonly, &parity), true);
        if (parity) {
            memcpy(tweak, key, 32);
        } else {
            u_assert_int_eq(bytes_from_hex(tweak, 32, order), 1);
            tweak[31] -= i;
        }
        seen[parity] = 1;
        u_assert_int_eq(tweak_is_refused(key, tweak), 1);
        tweak[31]--; /* the next one is valid */
        u_assert_int_eq(btc_ecc_xonly_tweak_add(xonly, tweak, out, NULL), true);
        u_assert_int_eq(btc_ecc_private_key_xonly_tweak_add(key, tweak, out), true);
    }
    u_assert_int_eq(seen[0] && seen[1], 1);

    /* a public key that isn't on the curve, and one that is larger than the field size */
    for (i = 5; i <= 14; i += 9) {
        u_assert_int_eq(bytes_from_hex(xonly, 32, bip340_vectors[i].xonly), 1);
        memset(out, 0xab, 32);
        parity = 1;
        u_assert_int_eq(btc_taproot_tweak_pubkey(xonly, NULL, out, &parity), false);
        u_assert_int_eq(is_zero(out, 32) && parity == 0, 1);
    }

    /* an invalid private key */
    memset(key, 0, 32);
    memset(out, 0xab, 32);
    u_assert_int_eq(btc_taproot_tweak_privkey(key, NULL, out), false);
    u_assert_int_eq(is_zero(out, 32), 1);
}

/* before btc_ecc_start, only the public key can be tweaked */
void test_taproot_tweak_without_context(void)
{
    uint8_t key[32], xonly[32], expected[32], out[32], key_out[32];
    u_assert_int_eq(bytes_from_hex(key, 32, bip341_inputs[0].private_key), 1);
    u_assert_int_eq(bytes_from_hex(xonly, 32, bip341_outputs[0].internal_key), 1);
    u_assert_int_eq(bytes_from_hex(expected, 32, bip341_outputs[0].output_key), 1);
    memset(key_out, 0xab, 32);

    btc_ecc_stop();
    bool pubkey_ok = btc_taproot_tweak_pubkey(xonly, NULL, out, NULL);
    bool privkey_ok = btc_taproot_tweak_privkey(key, NULL, key_out);
    bool tweak_ok = btc_ecc_private_key_xonly_tweak_add(key, xonly, key);
    bool started = btc_ecc_start();

    u_assert_int_eq(started, true);
    u_assert_int_eq(pubkey_ok, true);
    u_assert_mem_eq(out, expected, 32);
    u_assert_int_eq(privkey_ok, false);
    u_assert_int_eq(is_zero(key_out, 32), 1);
    u_assert_int_eq(tweak_ok, false);
    u_assert_int_eq(is_zero(key, 32), 1);
}

/* the script is Taproot, and the data in it is the output key */
static int is_p2tr(const char* script_hex, const char* output_key)
{
    cstring* script = cstr_from_hex(script_hex);
    vector* data = vector_new(1, btc_free);
    uint8_t key[32];
    int ret = bytes_from_hex(key, 32, output_key) &&
              btc_script_classify(script, NULL) == BTC_TX_WITNESS_V1_TAPROOT &&
              btc_script_classify(script, data) == BTC_TX_WITNESS_V1_TAPROOT &&
              data->len == 1 && !memcmp(vector_idx(data, 0), key, 32);

    /* and the output key gives the same script */
    cstring* built = cstr_new_sz(34);
    ret = ret && btc_script_build_witnessprogram(built, 1, key, 32) && cstr_equal(built, script);
    cstr_free(built, true);
    vector_free(data, true);
    cstr_free(script, true);
    return ret;
}

void test_taproot_script_type(void)
{
#define KEY31 "a5c5a5c5a5c5a5c5a5c5a5c5a5c5a5c5a5c5a5c5a5c5a5c5a5c5a5c5a5c5a5"
    static const struct {
        const char* script;
        enum btc_tx_out_type type;
    } others[] = {
        {"511f" KEY31, BTC_TX_NONSTANDARD},               /* 31 bytes */
        {"5121" KEY31 "c5c5", BTC_TX_NONSTANDARD},        /* 33 bytes */
        {"0020" KEY31 "c5", BTC_TX_WITNESS_V0_SCRIPTHASH}, /* version 0 */
        {"0010a5c5a5c5a5c5a5c5a5c5a5c5a5c5a5c5", BTC_TX_NONSTANDARD}, /* version 0, 16 bytes */
        {"5220" KEY31 "c5", BTC_TX_NONSTANDARD},          /* version 2 */
        {"514c20" KEY31 "c5", BTC_TX_NONSTANDARD},        /* OP_PUSHDATA1 */
        {"010120" KEY31 "c5", BTC_TX_NONSTANDARD},        /* the version as data */
        {"5120" KEY31, BTC_TX_NONSTANDARD},               /* one byte is missing */
        {"5120" KEY31 "c551", BTC_TX_NONSTANDARD},        /* followed by OP_1 */
    };
    size_t i;

    for (i = 0; i < COUNT(bip341_outputs); i++)
        u_assert_int_eq(is_p2tr(bip341_outputs[i].script, bip341_outputs[i].output_key), 1);
    for (i = 0; i < COUNT(bip86_addresses); i++)
        u_assert_int_eq(is_p2tr(bip86_addresses[i].script, bip86_addresses[i].output_key), 1);

    for (i = 0; i < COUNT(others); i++) {
        cstring* script = cstr_from_hex(others[i].script);
        enum btc_tx_out_type type = btc_script_classify(script, NULL);
        cstr_free(script, true);
        u_assert_int_eq(type, others[i].type);
    }

    u_assert_str_eq(btc_tx_out_type_to_str(BTC_TX_WITNESS_V1_TAPROOT), "TX_WITNESS_V1_TAPROOT");
    u_assert_str_eq(btc_tx_out_type_to_str(BTC_TX_WITNESS_V0_SCRIPTHASH), "TX_WITNESS_V0_SCRIPTHASH");
    u_assert_str_eq(btc_tx_out_type_to_str(BTC_TX_NULL_DATA), "TX_NULL_DATA");
    u_assert_str_eq(btc_tx_out_type_to_str(BTC_TX_NONSTANDARD), "TX_NONSTANDARD");
    /* the older values have to stay the same for existing users */
    u_assert_int_eq(BTC_TX_WITNESS_V0_SCRIPTHASH, 6);
    u_assert_int_eq(BTC_TX_WITNESS_V1_TAPROOT, 7);
    u_assert_int_eq(OP_CHECKSIGADD, 0xba);
}

/* btc_tx_sign_input creates ECDSA signatures, which are never valid for Taproot */
void test_taproot_no_ecdsa(void)
{
    btc_tx* tx = tx_from_hex(bip341_transaction.signed_tx);
    cstring* script = cstr_from_hex(bip341_outputs[0].script);
    cstring* after = cstr_new_sz(1024);
    uint8_t compact[64] = {0}, der[73] = {0};
    int derlen = 0;
    btc_key key;

    u_assert_int_eq(tx != NULL, 1);
    bool has_key = bytes_from_hex(key.privkey, 32, bip341_inputs[0].private_key);
    enum btc_tx_sign_result res = btc_tx_sign_input(tx, script, 1000, &key, 0, SIGHASH_ALL, compact, der, &derlen);
    btc_tx_serialize(after, tx, true);
    int unchanged = cstr_is_hex(after, bip341_transaction.signed_tx);
    btc_tx_free(tx);
    cstr_free(script, true);
    cstr_free(after, true);

    u_assert_int_eq(has_key, true);
    u_assert_int_eq(res, BTC_SIGN_UNKNOWN_SCRIPT_TYPE);
    u_assert_int_eq(unchanged, 1);
    u_assert_int_eq(derlen == 0 && is_zero(compact, sizeof(compact)) && is_zero(der, sizeof(der)), 1);
}

void test_taproot_address(void)
{
    const struct {
        const btc_chainparams* chain;
        const char* prefix;
    } chains[] = {{&btc_chainparams_main, "bc1p"}, {&btc_chainparams_test, "tb1p"}, {&btc_chainparams_regtest, "bcrt1p"}};
    char address[BTC_ADDRESS_MAX_SIZE];
    uint8_t key[32];
    btc_pubkey pubkey;
    size_t i;

    for (i = 0; i < COUNT(bip341_outputs); i++) {
        u_assert_int_eq(bytes_from_hex(key, 32, bip341_outputs[i].output_key), 1);
        u_assert_int_eq(btc_p2tr_addr_from_output_key(key, &btc_chainparams_main, address), true);
        u_assert_str_eq(address, bip341_outputs[i].address);
    }

    /* the address of an internal key without scripts, whatever the first byte says about Y */
    btc_pubkey_init(&pubkey);
    pubkey.compressed = true;
    for (i = 0; i < COUNT(bip86_addresses); i++) {
        u_assert_int_eq(bytes_from_hex(pubkey.pubkey + 1, 32, bip86_addresses[i].internal_key), 1);
        for (pubkey.pubkey[0] = 2; pubkey.pubkey[0] <= 3; pubkey.pubkey[0]++) {
            u_assert_int_eq(btc_pubkey_getaddr_p2tr(&pubkey, &btc_chainparams_main, address), true);
            u_assert_str_eq(address, bip86_addresses[i].address);
        }
    }

    /* the other networks: paying to the address results in the same output key */
    u_assert_int_eq(bytes_from_hex(key, 32, bip341_outputs[0].output_key), 1);
    for (i = 0; i < COUNT(chains); i++) {
        u_assert_int_eq(btc_p2tr_addr_from_output_key(key, chains[i].chain, address), true);
        u_assert_int_eq(strncmp(address, chains[i].prefix, strlen(chains[i].prefix)), 0);
        btc_tx* tx = btc_tx_new();
        int same = btc_tx_add_address_out(tx, chains[i].chain, 1000, address) &&
                   cstr_is_hex(((btc_tx_out*)vector_idx(tx->vout, 0))->script_pubkey, bip341_outputs[0].script);
        btc_tx_free(tx);
        u_assert_int_eq(same, 1);
    }

    /* no address for: an unknown first byte, a key that isn't on the curve, uncompressed keys */
    pubkey.pubkey[0] = 5;
    strcpy(address, "x");
    u_assert_int_eq(btc_pubkey_getaddr_p2tr(&pubkey, &btc_chainparams_main, address), false);
    u_assert_str_eq(address, "");
    pubkey.pubkey[0] = 2;
    u_assert_int_eq(bytes_from_hex(pubkey.pubkey + 1, 32, bip340_vectors[5].xonly), 1);
    strcpy(address, "x");
    u_assert_int_eq(btc_pubkey_getaddr_p2tr(&pubkey, &btc_chainparams_main, address), false);
    u_assert_str_eq(address, "");
    size_t len = sizeof(pubkey.pubkey);
    key[0] = 1;
    u_assert_int_eq(btc_ecc_get_pubkey(key, pubkey.pubkey, &len, false), true);
    pubkey.compressed = false;
    strcpy(address, "x");
    u_assert_int_eq(btc_pubkey_getaddr_p2tr(&pubkey, &btc_chainparams_main, address), false);
    u_assert_str_eq(address, "");
}

void test_taproot_bip86(void)
{
    btc_hdnode root, account, account_pub, node;
    char str[128];
    size_t i;

    u_assert_int_eq(btc_hdnode_deserialize(bip86_root_xprv, &btc_chainparams_main, &root), true);
    u_assert_int_eq(btc_hdnode_deserialize(bip86_account_xprv, &btc_chainparams_main, &account), true);
    u_assert_int_eq(btc_hdnode_deserialize(bip86_account_xpub, &btc_chainparams_main, &account_pub), true);
    u_assert_int_eq(btc_hdnode_has_privkey(&account_pub), false);

    u_assert_int_eq(btc_hd_generate_key(&node, "m/86'/0'/0'", root.private_key, root.chain_code, false), true);
    u_assert_int_eq(btc_hdnode_serialize_private(&node, &btc_chainparams_main, str, sizeof(str)), true);
    u_assert_str_eq(str, bip86_account_xprv);
    u_assert_int_eq(btc_hdnode_serialize_public(&node, &btc_chainparams_main, str, sizeof(str)), true);
    u_assert_str_eq(str, bip86_account_xpub);
    u_assert_int_eq(btc_hdnode_serialize_public(&root, &btc_chainparams_main, str, sizeof(str)), true);
    u_assert_str_eq(str, bip86_root_xpub);

    for (i = 0; i < COUNT(bip86_addresses); i++) {
        const char* path = bip86_addresses[i].path;
        char account_path[16] = "m";
        u_assert_int_eq(strncmp(path, "m/86'/0'/0'/", 12), 0);
        strncat(account_path, path + 11, sizeof(account_path) - 2);

        /* from the root key, from the account's private key, and from its public key */
        u_assert_int_eq(btc_hd_generate_key(&node, path, root.private_key, root.chain_code, false), true);
        u_assert_int_eq(btc_hdnode_serialize_private(&node, &btc_chainparams_main, str, sizeof(str)), true);
        u_assert_str_eq(str, bip86_addresses[i].xprv);
        u_assert_int_eq(btc_hdnode_serialize_public(&node, &btc_chainparams_main, str, sizeof(str)), true);
        u_assert_str_eq(str, bip86_addresses[i].xpub);
        u_assert_int_eq(btc_hdnode_get_p2tr_address(&node, &btc_chainparams_main, str, sizeof(str)), true);
        u_assert_str_eq(str, bip86_addresses[i].address);
        u_assert_int_eq(btc_hd_generate_key(&node, account_path, account.private_key, account.chain_code, false), true);
        u_assert_int_eq(btc_hdnode_get_p2tr_address(&node, &btc_chainparams_main, str, sizeof(str)), true);
        u_assert_str_eq(str, bip86_addresses[i].address);
        u_assert_int_eq(btc_hd_generate_key(&node, account_path, account_pub.public_key, account_pub.chain_code, true), true);
        u_assert_int_eq(btc_hdnode_has_privkey(&node), false);
        u_assert_int_eq(btc_hdnode_get_p2tr_address(&node, &btc_chainparams_main, str, sizeof(str)), true);
        u_assert_str_eq(str, bip86_addresses[i].address);
    }

    /* 62 characters and the NUL */
    u_assert_int_eq(btc_hdnode_get_p2tr_address(&node, &btc_chainparams_main, str, 63), true);
    u_assert_int_eq(btc_hdnode_get_p2tr_address(&node, &btc_chainparams_main, str, 62), false);
    u_assert_str_eq(str, "");
    u_assert_int_eq(btc_hdnode_get_p2tr_address(&node, &btc_chainparams_main, str, 0), false);
    u_assert_int_eq(btc_hdnode_get_p2tr_address(&node, &btc_chainparams_main, NULL, 100), false);
    memset(&node, 0, sizeof(node));
    u_assert_int_eq(btc_hdnode_get_p2tr_address(&node, &btc_chainparams_main, str, sizeof(str)), false);
    u_assert_str_eq(str, "");
}

/* sign with the tweaked private key, verify with the output key */
void test_taproot_tweaked_signature(void)
{
    uint8_t key[32], tweaked[32], internal_key[32], output_key[32], expected[32], root[32], sig[64], expected_sig[64];
    uint256 hash;
    size_t i;
    int j;

    for (i = 0; i < COUNT(bip341_inputs); i++) {
        const bool has_root = bytes_from_hex(root, 32, bip341_inputs[i].merkle_root);
        const char* witness = bip341_inputs[i].witness;
        uint8_t data[64];

        u_assert_int_eq(bytes_from_hex(key, 32, bip341_inputs[i].private_key), 1);
        u_assert_int_eq(bytes_from_hex(expected, 32, bip341_inputs[i].internal_key), 1);
        u_assert_int_eq(btc_ecc_get_xonly_pubkey(key, internal_key, NULL), true);
        u_assert_mem_eq(internal_key, expected, 32);

        memcpy(data, internal_key, 32);
        memcpy(data + 32, root, 32);
        btc_tagged_hash("TapTweak", data, has_root ? 64 : 32, hash);
        u_assert_int_eq(bytes_from_hex(expected, 32, bip341_inputs[i].tweak), 1);
        u_assert_mem_eq(hash, expected, 32);

        cstring* sigmsg = cstr_from_hex(bip341_inputs[i].sigmsg);
        btc_tagged_hash("TapSighash", (const uint8_t*)sigmsg->str, sigmsg->len, hash);
        cstr_free(sigmsg, true);
        u_assert_int_eq(bytes_from_hex(expected, 32, bip341_inputs[i].sighash), 1);
        u_assert_mem_eq(hash, expected, 32);

        /* the witness is the signature and the hash type, if that isn't 0 */
        char sig_hex[129] = {0};
        u_assert_int_eq(strlen(witness), bip341_inputs[i].hashtype ? 130 : 128);
        strncat(sig_hex, witness, 128);
        u_assert_int_eq(bytes_from_hex(expected_sig, 64, sig_hex), 1);
        u_assert_int_eq(btc_taproot_tweak_privkey(key, has_root ? root : NULL, tweaked), true);
        u_assert_int_eq(btc_ecc_schnorr_sign(tweaked, hash, NULL, sig), true);
        u_assert_mem_eq(sig, expected_sig, 64);
        u_assert_int_eq(btc_taproot_tweak_pubkey(internal_key, has_root ? root : NULL, output_key, NULL), true);
        u_assert_int_eq(btc_ecc_schnorr_verify(output_key, hash, sig), true);
        u_assert_int_eq(btc_ecc_schnorr_verify(internal_key, hash, sig), false);
    }

    /* like key_tests.cpp in Bitcoin Core: the keys of BIP340, each one with 10 Merkle roots */
    for (i = 0; i < COUNT(bip340_vectors) && bip340_vectors[i].private_key[0]; i++) {
        u_assert_int_eq(bytes_from_hex(key, 32, bip340_vectors[i].private_key), 1);
        u_assert_int_eq(btc_ecc_get_xonly_pubkey(key, internal_key, NULL), true);
        for (j = 0; j < 10; j++) {
            const uint8_t* merkle_root = j ? root : NULL;
            u_assert_int_eq(btc_random_bytes(root, 32, 0), true);
            u_assert_int_eq(btc_random_bytes(hash, 32, 0), true);
            u_assert_int_eq(btc_taproot_tweak_privkey(key, merkle_root, tweaked), true);
            u_assert_int_eq(btc_taproot_tweak_pubkey(internal_key, merkle_root, output_key, NULL), true);
            u_assert_int_eq(btc_ecc_schnorr_sign(tweaked, hash, NULL, sig), true);
            u_assert_int_eq(btc_ecc_schnorr_verify(output_key, hash, sig), true);
        }
    }
    u_assert_int_eq(i, 4);
}

/* output keys that commit to scripts */
void test_taproot_commitment(void)
{
    uint8_t output_key[32], internal_key[32], expected[32], hash[32];
    int fit_count = 0, bad_count = 0, other_version_count = 0, root_count = 0, control_count = 0;
    size_t i;
    int j;

    for (i = 0; i < COUNT(bip341_outputs); i++) {
        btc_tapleaf leaves[TAPROOT_MAX_LEAVES];
        u_assert_int_eq(bytes_from_hex(output_key, 32, bip341_outputs[i].output_key), 1);
        for (j = 0; j < bip341_outputs[i].leaf_count; j++) {
            const struct bip341_leaf* leaf = &bip341_outputs[i].leaves[j];
            cstring* script = cstr_from_hex(leaf->script);
            leaves[j] = (btc_tapleaf){(uint8_t)leaf->depth, (uint8_t)leaf->version, script};
            u_assert_int_eq(btc_tapleaf_hash((uint8_t)leaf->version, script, hash), true);
            u_assert_int_eq(bytes_from_hex(expected, 32, leaf->leaf_hash), 1);
            u_assert_mem_eq(hash, expected, 32);
            u_assert_int_eq(control_block_fits(output_key, leaf->control_block, leaf->script), 1);
        }
        if (j) {
            u_assert_int_eq(btc_taproot_merkle_root(leaves, j, hash), true);
            u_assert_int_eq(bytes_from_hex(expected, 32, bip341_outputs[i].merkle_root), 1);
            u_assert_mem_eq(hash, expected, 32);
            root_count++;
            /* the control blocks, byte for byte */
            const int leaf_count = j;
            u_assert_int_eq(bytes_from_hex(internal_key, 32, bip341_outputs[i].internal_key), 1);
            cstring* control = cstr_new_sz(33);
            for (j = 0; j < leaf_count; j++) {
                u_assert_int_eq(btc_taproot_control_block(leaves, leaf_count, j, internal_key, control), true);
                u_assert_int_eq(cstr_is_hex(control, bip341_outputs[i].leaves[j].control_block), 1);
                control_count++;
            }
            cstr_free(control, true);
        }
        free_leaves(leaves, j);
    }

    u_assert_int_eq(root_count, 6);
    u_assert_int_eq(control_count, 12);

    /* spends with any script, also of leaf versions without a meaning so far */
    for (i = 0; i < COUNT(taproot_spends); i++) {
        const struct taproot_spend* spend = &taproot_spends[i];
        if (!spend->script[0])
            continue;
        vector* outputs = outputs_from_hex(spend->spent_outputs);
        u_assert_int_eq(outputs != NULL, 1);
        const cstring* script_pubkey = ((btc_tx_out*)vector_idx(outputs, spend->index))->script_pubkey;
        const int is_taproot = btc_script_classify(script_pubkey, NULL) == BTC_TX_WITNESS_V1_TAPROOT;
        const int fits = is_taproot &&
                         control_block_fits((const uint8_t*)script_pubkey->str + 2, spend->control_block, spend->script);
        vector_free(outputs, true);
        if (fits != spend->commitment)
            printf("taproot_spends[%d], %s\n", (int)i, spend->comment);
        u_assert_int_eq(is_taproot, 1);
        u_assert_int_eq(fits, spend->commitment);
        fit_count += fits;
        bad_count += !fits;
        other_version_count += fits && strncmp(spend->control_block, "c0", 2) && strncmp(spend->control_block, "c1", 2);
    }
    u_assert_int_eq(fit_count > 100 && bad_count > 5 && other_version_count > 5, 1);
}

/* keys and script trees in PSBTs */
void test_taproot_psbt_keys(void)
{
    uint8_t internal_key[32], root[32], key[32];
    int j, count[3] = {0, 0, 0};
    size_t i;
    for (i = 0; i < COUNT(psbt_keys); i++) {
        const struct psbt_key* row = &psbt_keys[i];
        const bool has_root = bytes_from_hex(root, 32, row->merkle_root);
        btc_tapleaf leaves[TAPROOT_MAX_LEAVES];
        for (j = 0; j < row->leaf_count; j++)
            leaves[j] = (btc_tapleaf){(uint8_t)row->leaves[j].depth, (uint8_t)row->leaves[j].version, cstr_from_hex(row->leaves[j].script)};
        if (row->leaf_count) {
            u_assert_int_eq(has_root, false);
            const bool ok = btc_taproot_merkle_root(leaves, j, root);
            free_leaves(leaves, j);
            u_assert_int_eq(ok, true);
        }
        u_assert_int_eq(bytes_from_hex(internal_key, 32, row->internal_key), 1);
        u_assert_int_eq(btc_taproot_tweak_pubkey(internal_key, has_root || row->leaf_count ? root : NULL, key, NULL), true);
        cstring* script = cstr_new_sz(34);
        btc_script_build_witnessprogram(script, 1, key, 32);
        const int same = cstr_is_hex(script, row->script);
        cstr_free(script, true);
        u_assert_int_eq(same, 1);
        count[row->leaf_count ? 2 : has_root]++;
    }
    /* without scripts, with a Merkle root, with leaves */
    u_assert_int_eq(count[0] && count[1] && count[2], 1);
}

/* the constants in script_tests.cpp of Bitcoin Core, which writes hashes in reverse order */
void test_taproot_core_tree_hashes(void)
{
    static const struct {
        uint8_t version;
        const char* hash;
    } leaves[] = {
        {0xc0, "edbc10c272a1215dcdcc11d605b9027b5ad6ed97cd45521203f136767b5b9c06"},
        {0xc2, "8b5c4f90ae6bf76e259dbef5d8a59df06359c391b59263741b25eca76451b27a"},
    };
    uint256 a, b, hash, expected;
    size_t i;
    cstring* script = cstr_new("foobar");
    for (i = 0; i < COUNT(leaves); i++) {
        utils_uint256_sethex(leaves[i].hash, expected);
        u_assert_int_eq(btc_tapleaf_hash(leaves[i].version, script, hash), true);
        u_assert_mem_eq(hash, expected, 32);
    }
    cstr_free(script, true);

    utils_uint256_sethex("8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7", a);
    utils_uint256_sethex("f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a", b);
    utils_uint256_sethex("a64c5b7b943315f9b805d7a7296bedfcfd08919270a1f7a1466e98f8693d8cd9", expected);
    btc_tapbranch_hash(a, b, hash);
    u_assert_mem_eq(hash, expected, 32);
    /* the order doesn't matter, and the result can overwrite an input */
    btc_tapbranch_hash(b, a, a);
    u_assert_mem_eq(a, expected, 32);
}

/* the x-only key of a key in a descriptor, see struct descriptor_leaf */
static bool descriptor_key(const char* key, int index, uint8_t* xonly)
{
    const size_t len = strlen(key);
    btc_hdnode node, child;
    char str[128] = {0}, path[64] = "m";
    btc_key privkey;

    if (len == 64)
        return bytes_from_hex(xonly, 32, key) && btc_ecc_verify_xonly_pubkey(xonly);
    if (len == 66) {
        uint8_t compressed[33];
        if (!bytes_from_hex(compressed, 33, key) || !btc_ecc_verify_pubkey(compressed, true))
            return false;
        memcpy(xonly, compressed + 1, 32);
        return true;
    }
    if (strncmp(key, "xprv", 4) && strncmp(key, "xpub", 4))
        return btc_privkey_decode_wif(key, &btc_chainparams_main, &privkey) &&
               btc_ecc_get_xonly_pubkey(privkey.privkey, xonly, NULL);

    const size_t key_len = strcspn(key, "/");
    if (key_len >= sizeof(str))
        return false;
    memcpy(str, key, key_len);
    if (!btc_hdnode_deserialize(str, &btc_chainparams_main, &node))
        return false;
    if (key[key_len]) {
        /* "*" is only at the end, or before the last character */
        const bool is_public = !btc_hdnode_has_privkey(&node);
        const char* rest = key + key_len;
        const size_t fixed = strcspn(rest, "*");
        if (snprintf(path, sizeof(path), "m%.*s", (int)fixed, rest) >= (int)sizeof(path) - 8)
            return false;
        if (rest[fixed])
            snprintf(path + strlen(path), 8, "%d%s", index, rest + fixed + 1);
        if (!btc_hd_generate_key(&child, path, is_public ? node.public_key : node.private_key, node.chain_code, is_public))
            return false;
        node = child;
    }
    if (btc_hdnode_has_privkey(&node))
        return btc_ecc_get_xonly_pubkey(node.private_key, xonly, NULL);
    memcpy(xonly, node.public_key + 1, 32);
    return true;
}

static int compare_keys(const void* a, const void* b)
{
    return memcmp(a, b, 32);
}

/* returns NULL if there is something wrong with the keys */
static cstring* descriptor_leaf_script(const struct descriptor_leaf* leaf, int index)
{
    uint8_t keys[TAPROOT_MAX_KEYS][32];
    uint256 hash;
    uint160 hash160;
    cstring* script = cstr_new_sz(128);
    size_t count, i;

    for (count = 0; leaf->keys[count]; count++) {
        if (!descriptor_key(leaf->keys[count], index, keys[count])) {
            cstr_free(script, true);
            return NULL;
        }
    }
    if (!strcmp(leaf->type, "sortedmulti_a"))
        qsort(keys, count, 32, compare_keys);

    if (!strcmp(leaf->type, "pkh")) {
        btc_hash_sngl_sha256(keys[0], 32, hash);
        btc_ripemd160(hash, sizeof(hash), hash160);
        btc_script_build_p2pkh(script, hash160);
        return script;
    }
    if (!strcmp(leaf->type, "l:pk")) {
        btc_script_append_op(script, OP_IF);
        btc_script_append_op(script, OP_0);
        btc_script_append_op(script, OP_ELSE);
    }
    for (i = 0; i < count; i++) {
        btc_script_append_pushdata(script, keys[i], 32);
        btc_script_append_op(script, i ? OP_CHECKSIGADD : OP_CHECKSIG);
    }
    if (!strcmp(leaf->type, "l:pk"))
        btc_script_append_op(script, OP_ENDIF);
    if (leaf->threshold) {
        btc_script_append_op(script, btc_encode_op_n(leaf->threshold));
        btc_script_append_op(script, OP_NUMEQUAL);
    }
    return script;
}

/* the output script of a descriptor is the expected one */
static int descriptor_is_correct(const struct descriptor* desc, int index)
{
    uint8_t key[32];
    uint256 root;
    btc_tapleaf leaves[TAPROOT_MAX_LEAVES];
    int i;

    /* a leaf without a script is refused by btc_taproot_merkle_root */
    for (i = 0; i < desc->leaf_count; i++)
        leaves[i] = (btc_tapleaf){(uint8_t)desc->leaves[i].depth, BTC_TAPSCRIPT_LEAF_VERSION, descriptor_leaf_script(&desc->leaves[i], index)};
    const bool has_root = btc_taproot_merkle_root(leaves, i, root);
    free_leaves(leaves, i);
    if (!descriptor_key(desc->key, index, key) || !has_root != !desc->leaf_count ||
        (!desc->raw && !btc_taproot_tweak_pubkey(key, has_root ? root : NULL, key, NULL)))
        return 0;

    cstring* built = cstr_new_sz(34);
    int ret = btc_script_build_witnessprogram(built, 1, key, 32) && cstr_is_hex(built, desc->scripts[index]);
    cstr_free(built, true);
    return ret;
}

void test_taproot_descriptors(void)
{
    /* BIP386, invalid: an uncompressed private and public key */
    static const char uncompressed_wif[] = "5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss";
    static const char uncompressed_pubkey[] = "04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"
                                              "5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235";
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_key key;
    btc_pubkey pubkey;
    size_t i;
    int index;

    for (i = 0; i < COUNT(descriptors); i++) {
        for (index = 0; index < (int)COUNT(descriptors[i].scripts) && descriptors[i].scripts[index]; index++) {
            const int correct = descriptor_is_correct(&descriptors[i], index);
            if (!correct)
                printf("descriptors[%d], %s, %s, script %d\n", (int)i, descriptors[i].source, descriptors[i].key, index);
            u_assert_int_eq(correct, 1);
        }
        u_assert_int_eq(index == 1 || index == 3, 1);
    }

    u_assert_int_eq(btc_privkey_decode_wif(uncompressed_wif, &btc_chainparams_main, &key), false);
    btc_pubkey_init(&pubkey);
    u_assert_int_eq(bytes_from_hex(pubkey.pubkey, 65, uncompressed_pubkey), 1);
    u_assert_int_eq(btc_pubkey_is_valid(&pubkey), true);
    u_assert_int_eq(btc_pubkey_getaddr_p2tr(&pubkey, &btc_chainparams_main, address), false);
}

/* a tree with a hidden branch, script_standard_tests.cpp in Bitcoin Core, and
   the address of the script OP_1, test_framework/address.py */
void test_taproot_core_trees(void)
{
    static const char hidden[] = "686bd8afc06d4296d2356974739204780594eff7a260aa362aea6b656170fe31";
    static const struct descriptor_leaf leaf_1 = {.type = "pk", .keys = {"c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"}};
    static const struct descriptor_leaf leaf_2 = {.type = "pk", .keys = {"f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"}};
    char address[BTC_ADDRESS_MAX_SIZE];
    uint8_t key[32];
    uint256 hash, node;
    cstring* script;

    script = descriptor_leaf_script(&leaf_2, 0);
    u_assert_int_eq(script != NULL, 1);
    u_assert_int_eq(btc_tapleaf_hash(BTC_TAPSCRIPT_LEAF_VERSION, script, hash), true);
    cstr_free(script, true);
    u_assert_int_eq(bytes_from_hex(node, 32, hidden), 1);
    btc_tapbranch_hash(hash, node, node);
    script = descriptor_leaf_script(&leaf_1, 0);
    u_assert_int_eq(script != NULL, 1);
    u_assert_int_eq(btc_tapleaf_hash(BTC_TAPSCRIPT_LEAF_VERSION, script, hash), true);
    cstr_free(script, true);
    btc_tapbranch_hash(node, hash, node);

    u_assert_int_eq(bytes_from_hex(key, 32, "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"), 1);
    u_assert_int_eq(btc_taproot_tweak_pubkey(key, node, key, NULL), true);
    u_assert_int_eq(btc_p2tr_addr_from_output_key(key, &btc_chainparams_main, address), true);
    u_assert_str_eq(address, "bc1pj6gaw944fy0xpmzzu45ugqde4rz7mqj5kj0tg8kmr5f0pjq8vnaqgynnge");

    script = cstr_from_hex("51");
    u_assert_int_eq(btc_tapleaf_hash(BTC_TAPSCRIPT_LEAF_VERSION, script, hash), true);
    cstr_free(script, true);
    memset(key, 0, 32);
    key[31] = 1;
    u_assert_int_eq(btc_taproot_tweak_pubkey(key, hash, key, NULL), true);
    u_assert_int_eq(btc_p2tr_addr_from_output_key(key, &btc_chainparams_regtest, address), true);
    u_assert_str_eq(address, "bcrt1p9yfmy5h72durp7zrhlw9lf7jpwjgvwdg0jr0lqmmjtgg83266lqsekaqka");
}

/* 1 if a tree with these depths has a Merkle root, and -1 if an error doesn't clear it */
static int depths_are_valid(const uint8_t* depths, size_t count)
{
    static const char script_data[] = {OP_1};
    btc_tapleaf leaves[256];
    uint256 root;
    size_t i;
    cstring* script = cstr_new_buf(script_data, sizeof(script_data));
    for (i = 0; i < count; i++)
        leaves[i] = (btc_tapleaf){depths[i], BTC_TAPSCRIPT_LEAF_VERSION, script};
    memset(root, 0xff, sizeof(root));
    const bool ok = btc_taproot_merkle_root(leaves, count, root);
    cstr_free(script, true);
    return ok ? !is_zero(root, 32) : (is_zero(root, 32) ? 0 : -1);
}

/* the depths in script_standard_tests.cpp of Bitcoin Core */
void test_taproot_tree_depths(void)
{
    /* all lists with up to 3 depths from 0 to 2, only these are valid */
    static const uint8_t valid[][4] = {{1, 0}, {2, 1, 1}, {3, 1, 2, 2}, {3, 2, 2, 1}}; /* with the length in front */
    uint8_t depths[256];
    size_t count, i, j;
    int code, k, valid_count = 0;
    for (count = 1; count <= 3; count++) {
        for (code = 0; code < (count == 1 ? 3 : (count == 2 ? 9 : 27)); code++) {
            int expected = 0, rest = code;
            for (i = 0; i < count; i++, rest /= 3)
                depths[i] = (uint8_t)(rest % 3);
            for (j = 0; j < COUNT(valid); j++)
                expected |= valid[j][0] == count && !memcmp(valid[j] + 1, depths, count);
            u_assert_int_eq(depths_are_valid(depths, count), expected);
            valid_count += expected;
        }
    }
    u_assert_int_eq(valid_count, 4);

    /* in Bitcoin Core, no leaves are valid too. Here, a Merkle root needs a script */
    u_assert_int_eq(depths_are_valid(depths, 0), 0);

    /* a complicated one: 2,2,2, 3 to 12, 3 times 14, 15 to 28, 7 times 31, 32 to 127, 2 times 128 */
    count = 0;
    depths[count++] = 2;
    depths[count++] = 2;
    for (k = 2; k <= 12; k++)
        depths[count++] = (uint8_t)k;
    for (k = 0; k < 3; k++)
        depths[count++] = 14;
    for (k = 15; k <= 28; k++)
        depths[count++] = (uint8_t)k;
    for (k = 0; k < 7; k++)
        depths[count++] = 31;
    for (k = 32; k <= 128; k++)
        depths[count++] = (uint8_t)k;
    depths[count++] = 128;
    u_assert_int_eq(depths_are_valid(depths, count), 1);
    u_assert_int_eq(depths_are_valid(depths, count - 1), 0);
    u_assert_int_eq(depths_are_valid(depths + 1, count - 1), 0);

    /* the deepest trees: the deepest pair on the left and on the right side */
    for (i = 0; i < 129; i++)
        depths[i] = (uint8_t)(i ? 129 - i : 128);
    u_assert_int_eq(depths_are_valid(depths, 129), 1);
    for (i = 0; i < 129; i++)
        depths[i] = (uint8_t)(i < 128 ? i + 1 : 128);
    u_assert_int_eq(depths_are_valid(depths, 129), 1);
    /* one more */
    for (i = 0; i < 130; i++)
        depths[i] = (uint8_t)(i ? 130 - i : 129);
    u_assert_int_eq(depths_are_valid(depths, 130), 0);
    for (i = 0; i < 130; i++)
        depths[i] = (uint8_t)(i < 129 ? i + 1 : 129);
    u_assert_int_eq(depths_are_valid(depths, 130), 0);
    /* 256 scripts, each with depth 8 */
    memset(depths, 8, sizeof(depths));
    u_assert_int_eq(depths_are_valid(depths, 256), 1);
    u_assert_int_eq(depths_are_valid(depths, 255), 0);
    /* more unfinished nodes than a tree can have, they must not be collected */
    for (i = 0; i < 256; i++)
        depths[i] = (uint8_t)(2 - i % 2);
    u_assert_int_eq(depths_are_valid(depths, 256), 0);
}

/* leaves that are not valid, and the internal key without a private key */
void test_taproot_tree_errors(void)
{
    uint8_t point[65], hash[32];
    uint256 root;
    int versions = 0, version;
    cstring* script = cstr_new_sz(1);
    btc_tapleaf leaves[2] = {{1, BTC_TAPSCRIPT_LEAF_VERSION, script}, {1, BTC_TAPSCRIPT_LEAF_VERSION, script}};

    u_assert_int_eq(btc_taproot_merkle_root(leaves, 2, root), true); /* an empty script is valid */
    for (version = 0; version < 256; version++) {
        leaves[1].leaf_version = (uint8_t)version;
        const bool ok = btc_taproot_merkle_root(leaves, 2, root);
        u_assert_int_eq(ok, version % 2 == 0 && version != 0x50);
        u_assert_int_eq(is_zero(root, 32), !ok);
        versions += ok;
    }
    u_assert_int_eq(versions, 127);
    leaves[1] = leaves[0];
    leaves[0].script = NULL;
    u_assert_int_eq(btc_taproot_merkle_root(leaves, 2, root), false);
    u_assert_int_eq(btc_taproot_merkle_root(NULL, 2, root), false);
    u_assert_int_eq(btc_taproot_merkle_root(NULL, 0, root), false);
    cstr_free(script, true);

    /* BIP341: H is the point with SHA256 of the uncompressed point G as X */
    u_assert_int_eq(bytes_from_hex(point, 65, "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                                              "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"),
                    1);
    btc_hash_sngl_sha256(point, sizeof(point), hash);
    u_assert_mem_eq(btc_taproot_unspendable_key, hash, 32);
    u_assert_int_eq(btc_ecc_verify_xonly_pubkey(btc_taproot_unspendable_key), true);
}

/* every leaf of trees with different forms, and everything that doesn't belong to it */
void test_taproot_control_block(void)
{
    static const uint8_t trees[][8] = {{1, 0}, {2, 1, 1}, {3, 1, 2, 2}, {4, 2, 2, 2, 2}, {5, 3, 3, 2, 2, 2}, {6, 1, 3, 4, 5, 5, 2}}; /* with the length in front */
    uint8_t internal_key[32], output_key[32], invalid_key[32];
    uint256 root;
    size_t t, i, pos;
    cstring* control = cstr_new_sz(33);
    cstring* scripts[7];

    u_assert_int_eq(random_key(internal_key) && btc_ecc_get_xonly_pubkey(internal_key, internal_key, NULL), true);
    memset(invalid_key, 0xff, sizeof(invalid_key));
    for (i = 0; i < COUNT(scripts); i++) {
        scripts[i] = cstr_new_sz(1);
        btc_script_append_op(scripts[i], (enum opcodetype)(OP_1 + i));
    }
    for (t = 0; t < COUNT(trees); t++) {
        btc_tapleaf leaves[7];
        const size_t count = trees[t][0];
        for (i = 0; i < count; i++)
            leaves[i] = (btc_tapleaf){trees[t][i + 1], (uint8_t)(BTC_TAPSCRIPT_LEAF_VERSION + 2 * i), scripts[i]};
        u_assert_int_eq(btc_taproot_merkle_root(leaves, count, root), true);
        u_assert_int_eq(btc_taproot_tweak_pubkey(internal_key, root, output_key, NULL), true);
        for (i = 0; i < count; i++) {
            u_assert_int_eq(btc_taproot_control_block(leaves, count, i, internal_key, control), true);
            u_assert_int_eq(control->len, 33 + 32 * (size_t)leaves[i].depth);
            u_assert_int_eq((uint8_t)control->str[0] & 0xfe, leaves[i].leaf_version);
            u_assert_mem_eq(control->str + 1, internal_key, 32);
            u_assert_int_eq(btc_taproot_verify_control_block(output_key, control, leaves[i].script), true);
            /* another script, and another output */
            u_assert_int_eq(btc_taproot_verify_control_block(output_key, control, scripts[(i + 1) % 7]), false);
            u_assert_int_eq(btc_taproot_verify_control_block(root, control, leaves[i].script), false);
            /* one wrong bit in each byte */
            for (pos = 0; pos < control->len; pos++) {
                control->str[pos] ^= 1;
                u_assert_int_eq(btc_taproot_verify_control_block(output_key, control, leaves[i].script), false);
                control->str[pos] ^= 1;
            }
            cstr_append_c(control, 0);
            u_assert_int_eq(btc_taproot_verify_control_block(output_key, control, leaves[i].script), false);
            for (pos = 0; pos < 31; pos++)
                cstr_append_c(control, 0);
            u_assert_int_eq(btc_taproot_verify_control_block(output_key, control, leaves[i].script), false);
        }
        u_assert_int_eq(btc_taproot_control_block(leaves, count, count, internal_key, control), false);
        u_assert_int_eq(control->len, 0);
        cstr_append_c(control, 1);
        u_assert_int_eq(btc_taproot_control_block(leaves, count, 0, invalid_key, control), false);
        u_assert_int_eq(control->len, 0);
        leaves[count - 1].depth++;
        cstr_append_c(control, 1);
        u_assert_int_eq(btc_taproot_control_block(leaves, count, 0, internal_key, control), false);
        u_assert_int_eq(control->len, 0);
    }
    u_assert_int_eq(btc_taproot_control_block(NULL, 1, 0, internal_key, control), false);

    /* the largest and the smallest one */
    btc_tapleaf deep[129];
    for (i = 0; i < COUNT(deep); i++)
        deep[i] = (btc_tapleaf){(uint8_t)(i < 128 ? i + 1 : 128), BTC_TAPSCRIPT_LEAF_VERSION, scripts[i % 7]};
    u_assert_int_eq(btc_taproot_merkle_root(deep, COUNT(deep), root), true);
    u_assert_int_eq(btc_taproot_tweak_pubkey(internal_key, root, output_key, NULL), true);
    u_assert_int_eq(btc_taproot_control_block(deep, COUNT(deep), 128, internal_key, control), true);
    u_assert_int_eq(control->len, 33 + 32 * 128);
    u_assert_int_eq(btc_taproot_verify_control_block(output_key, control, scripts[128 % 7]), true);
    /* with one more hash than allowed. The output key belongs to it, so only the length is wrong */
    memset(root, 0, sizeof(root));
    cstr_resize(control, 33);
    btc_tapleaf_hash(BTC_TAPSCRIPT_LEAF_VERSION, scripts[0], root);
    control->str[0] = (char)BTC_TAPSCRIPT_LEAF_VERSION;
    for (i = 0; i < 129; i++) {
        uint256 node = {(uint8_t)i};
        int parity;
        btc_tapbranch_hash(root, node, root);
        cstr_append_buf(control, node, sizeof(node));
        u_assert_int_eq(btc_taproot_tweak_pubkey(internal_key, root, output_key, &parity), true);
        control->str[0] = (char)(BTC_TAPSCRIPT_LEAF_VERSION | parity);
        u_assert_int_eq(btc_taproot_verify_control_block(output_key, control, scripts[0]), i < 128);
        if (i == 0) {
            /* one byte is missing. It would be zero, as the byte behind the control block */
            cstr_resize(control, control->len - 1);
            u_assert_int_eq(btc_taproot_verify_control_block(output_key, control, scripts[0]), false);
            cstr_append_c(control, 0);
        }
    }
    cstr_resize(control, 32);
    u_assert_int_eq(btc_taproot_verify_control_block(output_key, control, scripts[0]), false);
    u_assert_int_eq(btc_taproot_verify_control_block(output_key, NULL, scripts[0]), false);
    cstr_resize(control, 33);
    u_assert_int_eq(btc_taproot_verify_control_block(output_key, control, NULL), false);
    u_assert_int_eq(btc_taproot_verify_control_block(NULL, control, scripts[0]), false);
    cstr_free(control, true);
    for (i = 0; i < COUNT(scripts); i++)
        cstr_free(scripts[i], true);
}

static const btc_chainparams* chain_by_name(const char* name)
{
    if (!strcmp(name, "main"))
        return &btc_chainparams_main;
    if (!strcmp(name, "regtest"))
        return &btc_chainparams_regtest;
    /* testnet4 and signet have the same addresses as testnet */
    return !strcmp(name, "test") || !strcmp(name, "testnet4") || !strcmp(name, "signet") ? &btc_chainparams_test : NULL;
}

/* 1 if the address is valid. Then script_hex is the output script, unless it's NULL. */
static int address_is_valid(const char* address, const btc_chainparams* chain, const char* script_hex)
{
    btc_tx* tx = btc_tx_new();
    cstring* script = cstr_new("old content");
    int ret = btc_tx_add_address_out(tx, chain, 1000, address);
    const btc_error err = btc_address_to_script(address, chain, script);
    /* both functions have the same result */
    if (ret != (err == BTC_OK) || (ret ? !cstr_equal(script, ((btc_tx_out*)vector_idx(tx->vout, 0))->script_pubkey) : script->len != 0 || tx->vout->len != 0))
        ret = -1;
    if (ret == 1 && script_hex)
        ret = cstr_is_hex(script, script_hex);
    cstr_free(script, true);
    btc_tx_free(tx);
    return ret;
}

/* 1 if the output script gives the address */
static int script_has_address(const char* script_hex, const btc_chainparams* chain, const char* address)
{
    char str[128] = "";
    cstring* script = cstr_from_hex(script_hex);
    const uint8_t* data = (const uint8_t*)script->str;
    switch (btc_script_classify(script, NULL)) {
    case BTC_TX_PUBKEYHASH:
        btc_p2pkh_addr_from_hash160(data + 3, chain, str, sizeof(str));
        break;
    case BTC_TX_SCRIPTHASH:
        btc_p2sh_addr_from_hash160(data + 2, chain, str, sizeof(str));
        break;
    case BTC_TX_WITNESS_V1_TAPROOT:
        btc_p2tr_addr_from_output_key(data + 2, chain, str);
        break;
    default:
        btc_segwit_addr_encode(str, chain->bech32_hrp, data[0] ? data[0] - 0x50 : 0, data + 2, script->len - 2);
    }
    char str2[BTC_ADDRESS_MAX_SIZE];
    const btc_error err = btc_address_from_script(script, chain, str2, sizeof(str2));
    cstr_free(script, true);
    return !strcmp(str, address) && err == BTC_OK && !strcmp(str2, address);
}

/* the addresses and private keys of key_io_tests.cpp in Bitcoin Core */
void test_core_key_io(void)
{
    const btc_chainparams* chains[] = {&btc_chainparams_main, &btc_chainparams_test, &btc_chainparams_regtest};
    int taproot_count = 0, wif_count = 0;
    btc_key key;
    uint8_t expected[32];
    char str[128];
    size_t i, j;

    for (i = 0; i < COUNT(key_io_valid); i++) {
        const struct key_io* k = &key_io_valid[i];
        const btc_chainparams* chain = chain_by_name(k->chain);
        const btc_chainparams* other = chain == &btc_chainparams_main ? &btc_chainparams_test : &btc_chainparams_main;
        u_assert_int_eq(chain != NULL, 1);

        if (k->is_privkey) {
            /* keys for uncompressed public keys are refused, see btc_privkey_decode_wif */
            u_assert_int_eq(btc_privkey_decode_wif(k->str, chain, &key), k->is_compressed);
            u_assert_int_eq(btc_privkey_decode_wif(k->str, other, &key), false);
            u_assert_int_eq(address_is_valid(k->str, chain, NULL), 0);
            if (k->is_compressed) {
                size_t len = sizeof(str);
                u_assert_int_eq(bytes_from_hex(expected, 32, k->payload), 1);
                u_assert_int_eq(btc_privkey_decode_wif(k->str, chain, &key), true);
                u_assert_mem_eq(key.privkey, expected, 32);
                u_assert_int_eq(btc_privkey_encode_wif(&key, chain, str, &len), true);
                u_assert_str_eq(str, k->str);
                wif_count++;
            }
            continue;
        }

        const int valid = address_is_valid(k->str, chain, k->payload) && script_has_address(k->payload, chain, k->str);
        if (!valid)
            printf("key_io_valid[%d], %s\n", (int)i, k->str);
        u_assert_int_eq(valid, 1);
        u_assert_int_eq(address_is_valid(k->str, other, NULL), 0);
        u_assert_int_eq(btc_privkey_decode_wif(k->str, chain, &key), false);
        taproot_count += strlen(k->payload) == 68 && !strncmp(k->payload, "5120", 4);

        /* upper case is allowed for Bech32, but it means something else in Base58 */
        u_assert_int_eq(strlen(k->str) < sizeof(str), 1);
        strcpy(str, k->str);
        for (j = 0; str[j]; j++) {
            if ((str[j] >= 'a' && str[j] <= 'z') || (str[j] >= 'A' && str[j] <= 'Z'))
                str[j] ^= 0x20;
        }
        u_assert_int_eq(address_is_valid(str, chain, k->any_case ? k->payload : NULL), k->any_case);
    }
    u_assert_int_eq(taproot_count, 8);
    u_assert_int_eq(wif_count > 0, 1);

    for (i = 0; i < COUNT(key_io_invalid); i++) {
        for (j = 0; j < COUNT(chains); j++) {
            const int refused = !address_is_valid(key_io_invalid[i], chains[j], NULL) &&
                                !btc_privkey_decode_wif(key_io_invalid[i], chains[j], &key);
            if (!refused)
                printf("key_io_invalid[%d], %s\n", (int)i, key_io_invalid[i]);
            u_assert_int_eq(refused, 1);
        }
    }
}

/* Addresses in the functional tests of Bitcoin Core that aren't in BIP173, BIP350 or key_io_*.json */
void test_core_addresses(void)
{
    static const struct {
        const char* chain;
        const char* address;
        const char* script; /* NULL: invalid */
    } addresses[] = {
        /* rpc_validateaddress.py */
        {"main", "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3", "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"},
        {"main", "bc1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvses5wp4dt", "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"},
        {"main", "bc1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvses7epu4h", "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"},
        {"main", "bc1pfeessrawgf", "51024e73"},
        {"main", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", NULL},
        {"main", "BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2", NULL},
        {"main", "bc1rw5uspcuh", NULL},
        {"main", "bc10w508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kw5rljs90", NULL},
        {"main", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3t4", NULL},
        {"main", "bc1zw508d6qejxtdg4y5r3zarvaryvqyzf3du", NULL},
        {"test", "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7", NULL},
        {"test", "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3pjxtptv", NULL},
        /* rpc_decodescript.json, test_framework/segwit_addr.py */
        {"regtest", "bcrt1pamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhqz6nvlh", "5120eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"},
        {"regtest", "bcrt1pamhqk96edn", "5102eeee"},
        {"regtest", "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6", "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"},
        /* feature "anchor outputs": script_util.py, rpc_decodescript.py, BIP433 */
        {"regtest", "bcrt1pfeesnyr2tx", "51024e73"},
        {"test", "tb1pfees9rn5nz", "51024e73"},
        /* rpc_invalid_address_message.py, which doesn't list the scripts */
        {"regtest", "bcrt1qtmp74ayg7p24uslctssvjm06q5phz4yrxucgnv", ""},
        {"regtest", "bcrt1p424qxxyd0r", ""},
        {"regtest", "BCRT1QPLMTZKC2XHARPPZDLNPAQL78RSHJ68U33RAH7R", ""},
        {"regtest", "bcrt1qdg3myrgvzw7ml9q0ejxhlkyxm7vl9r56yzkfgvzclrf4hkpx9yfqhpsuks", ""},
        {"regtest", "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn", ""},
        {"regtest", "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqdmchcc", NULL},
        {"regtest", "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7k35mrzd", NULL},
        {"regtest", "bcrt130xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqynjegk", NULL},
        {"regtest", "bcrt1s0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav25430mtr", NULL},
        {"regtest", "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kqqq5k3my", NULL},
        {"regtest", "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx", NULL},
        {"regtest", "bcrt1q049edschfnwystcqnsvyfpj23mpsg3jcedq9xv049edschfnwystcqnsvyfpj23mpsg3jcedq9xv049edschfnwystcqnsvyfpj23m", NULL},
        {"regtest", "bcrt1q049edschfnwystcqnsvyfpj23mpsg3jcedq9xv", NULL},
        {"regtest", "BCRT1QPLMTZKC2XHARPPZDLNPAQL78RSHJ68U32RAH7R", NULL},
        {"regtest", "bcrt1qax9suht3qv95sw33xavx8crpxduefdrsvgsklu", NULL},
        {"regtest", "bcrtq049ldschfnwystcqnsvyfpj23mpsg3jcedq9xv", NULL},
        {"regtest", "bcrt1q04oldschfnwystcqnsvyfpj23mpsg3jcedq9xv", NULL},
        {"regtest", "bcrt1qdg3myrgvzw7ml8q0ejxhlkyxn7vl9r56yzkfgvzclrf4hkpx9yfqhpsuks", NULL},
        {"regtest", "bcrt1ptmp74ayg7p24uslctssvjm06q5phz4yrxucgnv", NULL},
        {"regtest", "17VZNX1SN5NtKa8UQFxwQbFeFc3iqRYhem", NULL},
        {"regtest", "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJJfn", NULL},
        {"regtest", "2VKf7XKMrp4bVNVmuRbyCewkP8FhGLP2E54LHDPakr9Sq5mtU2", NULL},
        {"regtest", "asfah14i8fajz0123f", NULL},
        {"regtest", "1q049ldschfnwystcqnsvyfpj23mpsg3jcedq9xv", NULL},
    };
    size_t i;

    for (i = 0; i < COUNT(addresses); i++) {
        const char* script = addresses[i].script;
        const int valid = address_is_valid(addresses[i].address, chain_by_name(addresses[i].chain), script && script[0] ? script : NULL);
        if (valid != (script != NULL))
            printf("%s\n", addresses[i].address);
        u_assert_int_eq(valid, script != NULL);
        if (script && script[0])
            u_assert_int_eq(script_has_address(script, chain_by_name(addresses[i].chain), addresses[i].address), 1);
    }

    /* mocks/signer.py and wallet_signer.py: the address of an internal key */
    btc_pubkey pubkey;
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_pubkey_init(&pubkey);
    pubkey.compressed = true;
    pubkey.pubkey[0] = 2;
    u_assert_int_eq(bytes_from_hex(pubkey.pubkey + 1, 32, "c97dc3f4420402e01a113984311bf4a1b8de376cac0bdcfaf1b3ac81f13433c7"), 1);
    u_assert_int_eq(btc_pubkey_getaddr_p2tr(&pubkey, &btc_chainparams_test, address), true);
    u_assert_str_eq(address, "tb1phw4cgpt6cd30kz9k4wkpwm872cdvhss29jga2xpmftelhqll62mscq0k4g");
    u_assert_int_eq(btc_pubkey_getaddr_p2tr(&pubkey, &btc_chainparams_regtest, address), true);
    u_assert_str_eq(address, "bcrt1phw4cgpt6cd30kz9k4wkpwm872cdvhss29jga2xpmftelhqll62ms4e9sqj");
}

/* the transaction of BIP341 with its spent outputs, returns NULL if it can't be read */
static btc_tx* bip341_tx(vector** spent_outputs)
{
    btc_tx* tx = tx_from_hex(bip341_transaction.unsigned_tx);
    *spent_outputs = outputs_from_hex(bip341_transaction.spent_outputs);
    return *spent_outputs ? tx : NULL;
}

static int cache_is_bip341(const btc_tx_sighash_cache* cache)
{
    btc_tx_sighash_cache expected;
    return bytes_from_hex(expected.prevouts, 32, bip341_transaction.hash_prevouts) &&
           bytes_from_hex(expected.amounts, 32, bip341_transaction.hash_amounts) &&
           bytes_from_hex(expected.script_pubkeys, 32, bip341_transaction.hash_script_pubkeys) &&
           bytes_from_hex(expected.sequences, 32, bip341_transaction.hash_sequences) &&
           bytes_from_hex(expected.outputs, 32, bip341_transaction.hash_outputs) &&
           !memcmp(cache, &expected, sizeof(expected));
}

/* 1 if it fails, and nothing of the old content is left */
static int cache_is_refused(const btc_tx* tx, const vector* spent_outputs)
{
    btc_tx_sighash_cache cache;
    memset(&cache, 0xab, sizeof(cache));
    return !btc_tx_sighash_cache_init(&cache, tx, spent_outputs) && is_zero((const uint8_t*)&cache, sizeof(cache));
}

void test_taproot_sighash_cache(void)
{
    /* the lengths where the encoding of the length changes */
    static const size_t script_sizes[] = {0, 1, 252, 253, 254, 65535, 65536, 70000};
    btc_tx_sighash_cache cache, changed;
    uint256 hash;
    vector* spent;
    size_t i;
    btc_tx* tx = bip341_tx(&spent);
    u_assert_int_eq(tx != NULL, 1);
    u_assert_int_eq(tx->vin->len, 9);

    u_assert_int_eq(btc_tx_sighash_cache_init(&cache, tx, spent), true);
    u_assert_int_eq(cache_is_bip341(&cache), 1);

    /* signatures don't change the hashes: one cache is enough for all inputs */
    btc_tx* signed_tx = tx_from_hex(bip341_transaction.signed_tx);
    u_assert_int_eq(btc_tx_sighash_cache_init(&changed, signed_tx, spent), true);
    u_assert_mem_eq(&changed, &cache, sizeof(cache));
    btc_tx_free(signed_tx);

    /* each part of the transaction changes one hash */
    btc_tx_in* in = vector_idx(tx->vin, 8);
    btc_tx_out* out = vector_idx(tx->vout, 1);
    btc_tx_out* spent_out = vector_idx(spent, 8);
    in->prevout.n ^= 1u << 31;
    in->sequence ^= 1u << 31;
    out->value ^= (int64_t)1 << 62;
    spent_out->value ^= (int64_t)1 << 62;
    spent_out->script_pubkey->str[33] ^= 1;
    u_assert_int_eq(btc_tx_sighash_cache_init(&changed, tx, spent), true);
    u_assert_int_eq(memcmp(changed.prevouts, cache.prevouts, 32) != 0, 1);
    u_assert_int_eq(memcmp(changed.sequences, cache.sequences, 32) != 0, 1);
    u_assert_int_eq(memcmp(changed.outputs, cache.outputs, 32) != 0, 1);
    u_assert_int_eq(memcmp(changed.amounts, cache.amounts, 32) != 0, 1);
    u_assert_int_eq(memcmp(changed.script_pubkeys, cache.script_pubkeys, 32) != 0, 1);

    /* a missing script, a missing output, and one that is too many */
    cstring* script = spent_out->script_pubkey;
    spent_out->script_pubkey = NULL;
    u_assert_int_eq(cache_is_refused(tx, spent), 1);
    spent_out->script_pubkey = script;
    vector_add(spent, NULL);
    u_assert_int_eq(cache_is_refused(tx, spent), 1);
    vector_add(tx->vin, btc_tx_in_new());
    u_assert_int_eq(cache_is_refused(tx, spent), 1);
    vector_resize(spent, 9);
    u_assert_int_eq(cache_is_refused(tx, spent), 1);
    u_assert_int_eq(cache_is_refused(tx, NULL), 1);
    u_assert_int_eq(cache_is_refused(NULL, spent), 1);
    btc_tx empty = {0};
    u_assert_int_eq(cache_is_refused(&empty, spent), 1);
    empty.vin = tx->vin;
    u_assert_int_eq(cache_is_refused(&empty, spent), 1);
    vector_free(spent, true);
    btc_tx_free(tx);

    for (i = 0; i < COUNT(script_sizes); i++) {
        tx = btc_tx_new();
        spent = vector_new(1, free_tx_out);
        vector_add(tx->vin, btc_tx_in_new());
        vector_add(tx->vout, btc_tx_out_new());
        vector_add(spent, btc_tx_out_new());
        script = cstr_new_sz(script_sizes[i]);
        while (script->len < script_sizes[i])
            cstr_append_c(script, (char)script->len);
        ((btc_tx_out*)vector_idx(spent, 0))->script_pubkey = script;
        ((btc_tx_out*)vector_idx(tx->vout, 0))->script_pubkey = script_sizes[i] ? cstr_new_cstr(script) : NULL;
        u_assert_int_eq(btc_tx_sighash_cache_init(&cache, tx, spent), true);

        cstring* s = cstr_new_sz(16);
        ser_s64(s, 0);
        ser_varstr(s, script);
        btc_hash_sngl_sha256((const uint8_t*)s->str, s->len, hash);
        u_assert_mem_eq(cache.outputs, hash, 32);
        btc_hash_sngl_sha256((const uint8_t*)s->str + 8, s->len - 8, hash);
        u_assert_mem_eq(cache.script_pubkeys, hash, 32);
        cstr_free(s, true);
        vector_free(spent, true);
        btc_tx_free(tx);
    }
}

/* 1 if the function fails with and without cache, and the hash is zeroed */
static int sighash_is_refused(const btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, int hashtype)
{
    uint256 hash, hash_cached;
    memset(hash, 0xab, sizeof(hash));
    memset(hash_cached, 0xab, sizeof(hash_cached));
    return !btc_tx_sighash_taproot(tx, spent_outputs, NULL, index, hashtype, hash) && is_zero(hash, sizeof(hash)) &&
           !btc_tx_sighash_taproot(tx, spent_outputs, cache, index, hashtype, hash_cached) && is_zero(hash_cached, sizeof(hash_cached));
}

void test_taproot_sighash(void)
{
    static const int valid_types[] = {0, 1, 2, 3, 0x81, 0x82, 0x83};
    btc_tx_sighash_cache cache;
    uint256 hash, expected;
    vector* spent;
    size_t i, j;
    int hashtype, seen = 0;
    btc_tx* tx = bip341_tx(&spent);
    u_assert_int_eq(tx != NULL, 1);
    u_assert_int_eq(btc_tx_sighash_cache_init(&cache, tx, spent), true);

    for (i = 0; i < COUNT(bip341_inputs); i++) {
        const struct bip341_input* in = &bip341_inputs[i];
        for (j = 0; j < COUNT(valid_types); j++)
            seen |= (in->hashtype == valid_types[j]) << j;
        u_assert_int_eq(bytes_from_hex(expected, 32, in->sighash), 1);
        u_assert_int_eq(btc_tx_sighash_taproot(tx, spent, &cache, in->index, in->hashtype, hash), true);
        u_assert_mem_eq(hash, expected, 32);
        u_assert_int_eq(btc_tx_sighash_taproot(tx, spent, NULL, in->index, in->hashtype, hash), true);
        u_assert_mem_eq(hash, expected, 32);
    }

    u_assert_int_eq(seen, 0x7f); /* the table has every type */

    /* input 0 is P2TR and has an output with the same index */
    for (hashtype = -300; hashtype < 600; hashtype++) {
        int valid = 0;
        for (i = 0; i < COUNT(valid_types); i++)
            valid |= hashtype == valid_types[i];
        if (valid) {
            u_assert_int_eq(btc_tx_sighash_taproot(tx, spent, &cache, 0, hashtype, hash), true);
        } else {
            u_assert_int_eq(sighash_is_refused(tx, spent, &cache, 0, hashtype), 1);
        }
    }

    /* 2 outputs, so input 3 has none for SIGHASH_SINGLE. Input 2 is P2PKH, input 5 P2WPKH, input 9 doesn't exist */
    u_assert_int_eq(tx->vout->len, 2);
    u_assert_int_eq(btc_tx_sighash_taproot(tx, spent, &cache, 1, SIGHASH_SINGLE, hash), true);
    u_assert_int_eq(sighash_is_refused(tx, spent, &cache, 3, SIGHASH_SINGLE), 1);
    u_assert_int_eq(sighash_is_refused(tx, spent, &cache, 3, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY), 1);
    u_assert_int_eq(sighash_is_refused(tx, spent, &cache, 2, SIGHASH_ALL), 1);
    u_assert_int_eq(sighash_is_refused(tx, spent, &cache, 5, SIGHASH_ALL), 1);
    u_assert_int_eq(sighash_is_refused(tx, spent, &cache, 9, SIGHASH_ALL), 1);
    u_assert_int_eq(sighash_is_refused(tx, spent, &cache, SIZE_MAX, SIGHASH_ALL), 1);

    u_assert_int_eq(sighash_is_refused(NULL, spent, &cache, 0, SIGHASH_ALL), 1);
    u_assert_int_eq(sighash_is_refused(tx, NULL, &cache, 0, SIGHASH_ALL), 1);
    btc_tx incomplete = *tx;
    incomplete.vin = NULL;
    u_assert_int_eq(sighash_is_refused(&incomplete, spent, &cache, 0, SIGHASH_ALL), 1);
    incomplete.vin = tx->vin;
    incomplete.vout = NULL;
    u_assert_int_eq(sighash_is_refused(&incomplete, spent, &cache, 0, SIGHASH_ALL), 1);

    /* scripts that are almost P2TR, no script, no output, and one output that is missing */
    btc_tx_out* spent_out = vector_idx(spent, 8);
    cstring* script = spent_out->script_pubkey;
    script->str[0] = OP_2;
    u_assert_int_eq(sighash_is_refused(tx, spent, &cache, 8, SIGHASH_ALL), 1);
    script->str[0] = OP_1;
    script->str[1] = 31;
    u_assert_int_eq(sighash_is_refused(tx, spent, &cache, 8, SIGHASH_ALL), 1);
    script->str[1] = 32;
    u_assert_int_eq(btc_tx_sighash_taproot(tx, spent, &cache, 8, SIGHASH_ALL, hash), true);
    cstr_append_c(script, 0);
    u_assert_int_eq(sighash_is_refused(tx, spent, &cache, 8, SIGHASH_ALL), 1);
    spent_out->script_pubkey = NULL;
    u_assert_int_eq(sighash_is_refused(tx, spent, &cache, 8, SIGHASH_ALL), 1);
    spent_out->script_pubkey = script;
    vector_resize(spent, 8);
    u_assert_int_eq(sighash_is_refused(tx, spent, &cache, 0, SIGHASH_ALL), 1);
    vector_add(spent, NULL);
    u_assert_int_eq(sighash_is_refused(tx, spent, &cache, 8, SIGHASH_ALL), 1);

    vector_free(spent, true);
    btc_tx_free(tx);
}

/* 1 if the signature is valid, checked with the hash of libbtc, and -1 if the cache changes
   the hash. leaf_hash is NULL for the key path. */
static int signature_is_valid(const btc_tx* tx, const vector* spent, const btc_tx_sighash_cache* cache, int index, const uint8_t* leaf_hash, const struct taproot_signature* signature)
{
    uint256 hash, hash_cached;
    uint8_t key[32];
    bool ok, ok_cached;
    int ret = 0;
    cstring* sig = cstr_from_hex(signature->sig);
    /* 64 bytes, or 65 with a hash type that isn't SIGHASH_DEFAULT */
    if (bytes_from_hex(key, 32, signature->key) && (sig->len == 64 || (sig->len == 65 && sig->str[64] != SIGHASH_DEFAULT))) {
        const int hashtype = sig->len == 65 ? (uint8_t)sig->str[64] : SIGHASH_DEFAULT;
        if (leaf_hash) {
            ok = btc_tx_sighash_tapscript(tx, spent, NULL, index, hashtype, leaf_hash, signature->codesep_pos, hash);
            ok_cached = btc_tx_sighash_tapscript(tx, spent, cache, index, hashtype, leaf_hash, signature->codesep_pos, hash_cached);
        } else {
            ok = btc_tx_sighash_taproot(tx, spent, NULL, index, hashtype, hash);
            ok_cached = btc_tx_sighash_taproot(tx, spent, cache, index, hashtype, hash_cached);
        }
        if (ok != ok_cached || memcmp(hash, hash_cached, 32))
            ret = -1;
        else
            ret = ok && btc_ecc_schnorr_verify(key, hash, (const uint8_t*)sig->str);
    }
    cstr_free(sig, true);
    return ret;
}

/* signatures of Bitcoin Core and in PSBTs, with the key and with scripts */
void test_taproot_signatures(void)
{
    int hashtypes[2] = {0, 0}, invalid[2] = {0, 0}, codesep = 0, long_scripts = 0;
    size_t i;
    int j;
    for (i = 0; i < COUNT(taproot_spends); i++) {
        const struct taproot_spend* spend = &taproot_spends[i];
        const int path = spend->script[0] != 0;
        btc_tx* tx = tx_from_hex(spend->tx);
        vector* spent = outputs_from_hex(spend->spent_outputs);
        btc_tx_sighash_cache cache;
        uint256 leaf_hash;
        int wrong = 0;
        u_assert_int_eq(tx && spent && btc_tx_sighash_cache_init(&cache, tx, spent), true);
        if (path && spend->signature_count) {
            cstring* script = cstr_from_hex(spend->script);
            u_assert_int_eq(btc_tapleaf_hash(BTC_TAPSCRIPT_LEAF_VERSION, script, leaf_hash), true);
            cstr_free(script, true);
        }
        for (j = 0; j < spend->signature_count; j++) {
            const struct taproot_signature* signature = &spend->signatures[j];
            const char* hashtype = strlen(signature->sig) == 130 ? signature->sig + 128 : "00";
            const int valid = signature_is_valid(tx, spent, &cache, spend->index, path ? leaf_hash : NULL, signature);
            wrong += valid != signature->valid;
            /* with the key, nothing else can be wrong */
            wrong += !path && valid != spend->valid;
            if (valid) {
                hashtypes[path] |= 1 << ((hashtype[1] - '0') + (hashtype[0] == '8' ? 4 : 0));
                codesep |= signature->codesep_pos < 32 ? 1 << signature->codesep_pos : 0;
                long_scripts += strlen(spend->script) >= 2 * 253;
            }
            invalid[path] += !valid;
        }
        vector_free(spent, true);
        btc_tx_free(tx);
        if (wrong)
            printf("taproot_spends[%d], %s\n", (int)i, spend->comment);
        u_assert_int_eq(wrong, 0);
    }
    /* bits 0 to 3 are the hash types 0 to 3, bits 5 to 7 are 0x81 to 0x83 */
    u_assert_int_eq(hashtypes[0], 0xef);
    u_assert_int_eq(hashtypes[1], 0xef);
    u_assert_int_eq(invalid[0] > 0 && invalid[1] > 0, 1);
    u_assert_int_eq(codesep & (1 << 3) && codesep & (1 << 6), 1);
    u_assert_int_eq(long_scripts > 0, 1);
}

/* outputs that aren't P2TR: other witness versions and lengths, P2SH with a Taproot
   program inside, and old scripts */
void test_taproot_other_spends(void)
{
    static const uint256 leaf_hash = {1};
    btc_tx_sighash_cache cache;
    uint256 hash;
    size_t i;
    for (i = 0; i < COUNT(other_spends); i++) {
        const struct other_spend* spend = &other_spends[i];
        btc_tx* tx = tx_from_hex(spend->tx);
        vector* spent = outputs_from_hex(spend->spent_outputs);
        u_assert_int_eq(tx && spent && btc_tx_sighash_cache_init(&cache, tx, spent), true);
        const btc_tx_out* out = vector_idx(spent, spend->index);
        const int ok = btc_script_classify(out->script_pubkey, NULL) != BTC_TX_WITNESS_V1_TAPROOT &&
                       sighash_is_refused(tx, spent, &cache, spend->index, SIGHASH_ALL) &&
                       !btc_tx_sighash_tapscript(tx, spent, &cache, spend->index, SIGHASH_ALL, leaf_hash, 0, hash);
        vector_free(spent, true);
        btc_tx_free(tx);
        if (!ok)
            printf("other_spends[%d], %s\n", (int)i, spend->comment);
        u_assert_int_eq(ok, 1);
    }
}

void test_taproot_tapscript_sighash(void)
{
    static const uint32_t positions[] = {0, 1, 255, 256, 65536, BTC_TAPSCRIPT_NO_CODESEPARATOR};
    uint256 leaf_hash, hash, other;
    vector* spent;
    size_t i;
    int version;
    btc_tx* tx = bip341_tx(&spent);
    u_assert_int_eq(tx != NULL, 1);
    cstring* script = cstr_from_hex("51");

    /* only even versions, and not 0x50, the first byte of an annex */
    for (version = 0; version < 256; version++) {
        const int valid = !(version & 1) && version != 0x50;
        memset(leaf_hash, 0xab, sizeof(leaf_hash));
        u_assert_int_eq(btc_tapleaf_hash((uint8_t)version, script, leaf_hash), valid);
        u_assert_int_eq(is_zero(leaf_hash, sizeof(leaf_hash)), !valid);
    }
    u_assert_int_eq(btc_tapleaf_hash(BTC_TAPSCRIPT_LEAF_VERSION, NULL, leaf_hash), false);
    u_assert_int_eq(is_zero(leaf_hash, sizeof(leaf_hash)), 1);
    u_assert_int_eq(btc_tapleaf_hash(BTC_TAPSCRIPT_LEAF_VERSION, script, leaf_hash), true);
    cstr_free(script, true);

    /* the path, the script and the position of OP_CODESEPARATOR change the hash */
    u_assert_int_eq(btc_tx_sighash_tapscript(tx, spent, NULL, 0, SIGHASH_ALL, leaf_hash, 0, hash), true);
    u_assert_int_eq(btc_tx_sighash_taproot(tx, spent, NULL, 0, SIGHASH_ALL, other), true);
    u_assert_int_eq(memcmp(hash, other, 32) != 0, 1);
    u_assert_int_eq(btc_tx_sighash_tapscript(tx, spent, NULL, 0, SIGHASH_ALL, leaf_hash, BTC_TAPSCRIPT_NO_CODESEPARATOR, other), true);
    u_assert_int_eq(memcmp(hash, other, 32) != 0, 1);
    leaf_hash[31] ^= 1;
    u_assert_int_eq(btc_tx_sighash_tapscript(tx, spent, NULL, 0, SIGHASH_ALL, leaf_hash, 0, other), true);
    u_assert_int_eq(memcmp(hash, other, 32) != 0, 1);

    /* Position 0 isn't in the official vectors, apart from spends with an annex. So this is
       the message of BIP341 for input 4, with the extension of BIP342 written by hand. */
    for (i = 0; i < COUNT(positions); i++) {
        cstring* msg = cstr_from_hex(bip341_inputs[3].sigmsg);
        const uint8_t key_version = 0;
        u_assert_int_eq(bip341_inputs[3].index, 4);
        u_assert_int_eq(msg->len, 1 + 174);
        msg->str[msg->len - 5] = 2; /* spend type, followed by the index of the input */
        ser_u256(msg, leaf_hash);
        ser_bytes(msg, &key_version, 1);
        ser_u32(msg, positions[i]);
        btc_tagged_hash("TapSighash", (const uint8_t*)msg->str, msg->len, other);
        cstr_free(msg, true);
        u_assert_int_eq(btc_tx_sighash_tapscript(tx, spent, NULL, 4, SIGHASH_DEFAULT, leaf_hash, positions[i], hash), true);
        u_assert_mem_eq(hash, other, 32);
        /* the same buffer for both hashes */
        memcpy(other, leaf_hash, sizeof(other));
        u_assert_int_eq(btc_tx_sighash_tapscript(tx, spent, NULL, 4, SIGHASH_DEFAULT, other, positions[i], other), true);
        u_assert_mem_eq(other, hash, 32);
    }

    /* no leaf hash, and the same errors as for the key path */
    memset(hash, 0xab, sizeof(hash));
    u_assert_int_eq(btc_tx_sighash_tapscript(tx, spent, NULL, 0, SIGHASH_ALL, NULL, 0, hash), false);
    u_assert_int_eq(is_zero(hash, sizeof(hash)), 1);
    memset(hash, 0xab, sizeof(hash));
    u_assert_int_eq(btc_tx_sighash_tapscript(tx, spent, NULL, 0, 4, leaf_hash, 0, hash), false);
    u_assert_int_eq(is_zero(hash, sizeof(hash)), 1);

    vector_free(spent, true);
    btc_tx_free(tx);
}

static void no_random_init(void) {}

static bool zero_random_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)update_seed;
    memset(buf, 0, len);
    return true;
}

static bool failing_random_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)buf;
    (void)len;
    (void)update_seed;
    return false;
}

static cstring* serialize_tx(const btc_tx* tx)
{
    cstring* s = cstr_new_sz(1024);
    btc_tx_serialize(s, tx, true);
    return s;
}

static int witness_is_hex(const btc_tx* tx, size_t index, const char* hex)
{
    const btc_tx_in* in = vector_idx(tx->vin, index);
    return in->witness_stack->len == 1 && cstr_is_hex(vector_idx(in->witness_stack, 0), hex);
}

/* The ECDSA signature with the hash type of a P2PKH or P2WPKH input, len becomes its length */
static const uint8_t* ecdsa_signature(const btc_tx_in* in, size_t* len)
{
    if (in->witness_stack->len) {
        const cstring* sig = vector_idx(in->witness_stack, 0);
        *len = sig->len;
        return (const uint8_t*)sig->str;
    }
    *len = (uint8_t)in->script_sig->str[0]; /* a push */
    return (const uint8_t*)in->script_sig->str + 1;
}

/* The signed transaction of BIP341, byte for byte. The Schnorr signatures were created with
   zeros as random data. Inputs 2 (P2PKH) and 5 (P2WPKH) belong to the private keys 1 and 3.
   BIP341 took their first ECDSA signature, also if its R was high. libbtc doesn't create these,
   so such an input is only compared after a check of the new signature. */
void test_taproot_sign_bip341(void)
{
    static const btc_rnd_mapper zeros = {no_random_init, zero_random_bytes};
    btc_tx_sighash_cache cache;
    vector* spent;
    size_t i;
    int with_cache, root_count = 0, high_r_count = 0;
    btc_tx* signed_tx = tx_from_hex(bip341_transaction.signed_tx);
    btc_tx* tx = bip341_tx(&spent);
    u_assert_int_eq(tx && signed_tx, 1);
    u_assert_int_eq(btc_tx_sighash_cache_init(&cache, tx, spent), true);

    /* the second time replaces the signatures of the first time */
    for (with_cache = 1; with_cache >= 0; with_cache--) {
        for (i = 0; i < COUNT(bip341_inputs); i++) {
            const struct bip341_input* in = &bip341_inputs[i];
            btc_key key;
            uint8_t root[32];
            const bool has_root = bytes_from_hex(root, 32, in->merkle_root);
            u_assert_int_eq(bytes_from_hex(key.privkey, 32, in->private_key), 1);
            btc_rnd_set_mapper(zeros);
            const enum btc_tx_sign_result res =
                has_root ? btc_tx_sign_taproot_key(tx, spent, with_cache ? &cache : NULL, in->index, &key, root, in->hashtype) :
                           btc_tx_sign_input_prevouts(tx, spent, with_cache ? &cache : NULL, in->index, &key, in->hashtype);
            root_count += has_root;
            btc_rnd_set_mapper_default();
            u_assert_int_eq(res, BTC_SIGN_OK);
            u_assert_int_eq(witness_is_hex(tx, in->index, in->witness), 1);
        }
    }

    for (i = 0; i < 2; i++) {
        btc_key key = {{0}};
        key.privkey[31] = i ? 3 : 1;
        const size_t index = i ? 5 : 2;
        u_assert_int_eq(btc_tx_sign_input_prevouts(tx, spent, &cache, index, &key, SIGHASH_ALL), BTC_SIGN_OK);

        btc_tx_in* in = vector_idx(tx->vin, index);
        size_t len, expected_len;
        const uint8_t* sig = ecdsa_signature(in, &len);
        const uint8_t* expected_sig = ecdsa_signature(vector_idx(signed_tx->vin, index), &expected_len);
        if (len != expected_len || memcmp(sig, expected_sig, len)) {
            /* 30 <length> 02 <length of R> <R>, a high R starts with a zero */
            u_assert_int_eq(expected_sig[3], 33);
            u_assert_int_eq(sig[3] <= 32, true);
            high_r_count++;

            uint256 hash;
            btc_pubkey pubkey;
            const btc_tx_out* out = vector_idx(spent, index);
            u_assert_int_eq(btc_tx_sighash(tx, out->script_pubkey, index, SIGHASH_ALL, out->value,
                                           i ? SIGVERSION_WITNESS_V0 : SIGVERSION_BASE, hash),
                            true);
            u_assert_int_eq(btc_pubkey_from_key(&key, &pubkey), true);
            u_assert_int_eq(btc_pubkey_verify_sig(&pubkey, hash, sig, len - 1), true);
            u_assert_int_eq(btc_pubkey_verify_sig(&pubkey, hash, expected_sig, expected_len - 1), true);
            btc_tx_in_copy(in, vector_idx(signed_tx->vin, index));
        }
    }
    u_assert_int_eq(high_r_count, 1);
    u_assert_int_eq(root_count > 0 && root_count < 2 * (int)COUNT(bip341_inputs), 1);
    u_assert_int_eq(tx->vin->len, COUNT(bip341_inputs) + 2);
    cstring* ser = serialize_tx(tx);
    cstring* expected = serialize_tx(signed_tx);
    const int same = cstr_equal(ser, expected);
    cstr_free(ser, true);
    cstr_free(expected, true);
    vector_free(spent, true);
    btc_tx_free(tx);
    btc_tx_free(signed_tx);
    u_assert_int_eq(same, 1);
}

/* not a btc_tx_sign_result, something is different after an error that has to stay the same */
#define CHANGED 1

/* the result of an error, or CHANGED if the transaction has changed */
static int sign_error(btc_tx* tx, const vector* spent, size_t index, const btc_key* key, const uint8_t* root, int hashtype)
{
    cstring* before = serialize_tx(tx);
    const int res = btc_tx_sign_taproot_key(tx, spent, NULL, index, key, root, hashtype);
    cstring* after = serialize_tx(tx);
    const int same = cstr_equal(before, after);
    cstr_free(before, true);
    cstr_free(after, true);
    return same ? res : CHANGED;
}

void test_taproot_sign_errors(void)
{
    static const btc_rnd_mapper no_random = {no_random_init, failing_random_bytes};
    const struct bip341_input* vector_in = &bip341_inputs[1]; /* an input with scripts */
    const size_t index = vector_in->index;
    btc_key key, other_key, zero_key = {{0}};
    uint8_t root[32], sig[65];
    uint256 hash;
    vector* spent;
    int res, i;
    btc_tx* tx = bip341_tx(&spent);
    u_assert_int_eq(tx != NULL, 1);
    u_assert_int_eq(bytes_from_hex(key.privkey, 32, vector_in->private_key), 1);
    u_assert_int_eq(bytes_from_hex(other_key.privkey, 32, bip341_inputs[0].private_key), 1);
    u_assert_int_eq(bytes_from_hex(root, 32, vector_in->merkle_root), 1);

    /* First without witness, then with an existing signature: an error doesn't remove it. */
    for (i = 0; i < 2; i++) {
        u_assert_int_eq(sign_error(tx, spent, index, &other_key, root, SIGHASH_ALL), BTC_SIGN_NO_KEY_MATCH);
        u_assert_int_eq(sign_error(tx, spent, index, &key, NULL, SIGHASH_ALL), BTC_SIGN_NO_KEY_MATCH);
        root[31] ^= 1;
        u_assert_int_eq(sign_error(tx, spent, index, &key, root, SIGHASH_ALL), BTC_SIGN_NO_KEY_MATCH);
        root[31] ^= 1;
        u_assert_int_eq(sign_error(tx, spent, index, &zero_key, root, SIGHASH_ALL), BTC_SIGN_INVALID_KEY);
        u_assert_int_eq(sign_error(tx, spent, index, NULL, root, SIGHASH_ALL), BTC_SIGN_INVALID_KEY);
        u_assert_int_eq(sign_error(tx, spent, index, &key, root, SIGHASH_ANYONECANPAY), BTC_SIGN_SIGHASH_FAILED);
        u_assert_int_eq(sign_error(tx, spent, index, &key, root, 0x100 | SIGHASH_ALL), BTC_SIGN_SIGHASH_FAILED);
        u_assert_int_eq(sign_error(tx, spent, 3, &key, root, SIGHASH_SINGLE), BTC_SIGN_SIGHASH_FAILED);
        u_assert_int_eq(sign_error(tx, spent, 2, &key, root, SIGHASH_ALL), BTC_SIGN_UNKNOWN_SCRIPT_TYPE); /* P2PKH */
        u_assert_int_eq(sign_error(tx, spent, 9, &key, root, SIGHASH_ALL), BTC_SIGN_INPUTINDEX_OUT_OF_RANGE);
        u_assert_int_eq(sign_error(tx, NULL, index, &key, root, SIGHASH_ALL), BTC_SIGN_INVALID_TX_OR_SCRIPT);
        u_assert_int_eq(btc_tx_sign_taproot_key(NULL, spent, NULL, index, &key, root, SIGHASH_ALL), BTC_SIGN_INVALID_TX_OR_SCRIPT);

        btc_rnd_set_mapper(no_random);
        res = sign_error(tx, spent, index, &key, root, SIGHASH_ALL);
        btc_rnd_set_mapper_default();
        u_assert_int_eq(res, BTC_SIGN_FAILED);

        btc_ecc_stop();
        res = sign_error(tx, spent, index, &key, root, SIGHASH_ALL);
        const bool started = btc_ecc_start();
        u_assert_int_eq(started, true);
        u_assert_int_eq(res, BTC_SIGN_FAILED);

        u_assert_int_eq(btc_tx_sign_taproot_key(tx, spent, NULL, index, &key, root, SIGHASH_DEFAULT), BTC_SIGN_OK);
    }

    /* signing again gives another signature, because of the random data. Both are valid. */
    btc_tx_in* in = vector_idx(tx->vin, index);
    const uint8_t* output_key = (const uint8_t*)((btc_tx_out*)vector_idx(spent, index))->script_pubkey->str + 2;
    u_assert_int_eq(btc_tx_sighash_taproot(tx, spent, NULL, index, SIGHASH_DEFAULT, hash), true);
    cstring* item = vector_idx(in->witness_stack, 0);
    u_assert_int_eq(item->len, 64);
    memcpy(sig, item->str, 64);
    u_assert_int_eq(btc_ecc_schnorr_verify(output_key, hash, sig), true);
    u_assert_int_eq(btc_tx_sign_taproot_key(tx, spent, NULL, index, &key, root, SIGHASH_DEFAULT), BTC_SIGN_OK);
    u_assert_int_eq(in->witness_stack->len, 1);
    item = vector_idx(in->witness_stack, 0);
    u_assert_int_eq(item->len, 64);
    u_assert_int_eq(memcmp(sig, item->str, 64) != 0, 1);
    u_assert_int_eq(btc_ecc_schnorr_verify(output_key, hash, (const uint8_t*)item->str), true);

    /* an input without a witness stack, and one with a script sig, which would make the spend invalid */
    vector_free(in->witness_stack, true);
    in->witness_stack = NULL;
    cstr_free(in->script_sig, true);
    in->script_sig = cstr_new("old");
    u_assert_int_eq(btc_tx_sign_taproot_key(tx, spent, NULL, index, &key, root, SIGHASH_ALL), BTC_SIGN_OK);
    u_assert_int_eq(in->script_sig->len, 0);
    u_assert_int_eq(in->witness_stack->len, 1);
    item = vector_idx(in->witness_stack, 0);
    u_assert_int_eq(item->len, 65);
    u_assert_int_eq(item->str[64], SIGHASH_ALL);

    vector_free(spent, true);
    btc_tx_free(tx);
}

/* from an address to a signed input, without scripts as in BIP86, with an input from btc_tx_in_new */
void test_taproot_sign_bip86(void)
{
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_key key;
    btc_pubkey pubkey;
    uint256 hash;
    btc_tx* tx = btc_tx_new();
    btc_tx* funding = btc_tx_new();
    btc_privkey_init(&key);
    btc_pubkey_init(&pubkey);
    u_assert_int_eq(btc_privkey_gen(&key), true);
    u_assert_int_eq(btc_pubkey_from_key(&key, &pubkey), true);
    u_assert_int_eq(btc_pubkey_getaddr_p2tr(&pubkey, &btc_chainparams_main, address), true);
    u_assert_int_eq(btc_tx_add_address_out(funding, &btc_chainparams_main, 5000, address), true);
    vector_add(tx->vin, btc_tx_in_new());
    u_assert_int_eq(btc_tx_add_address_out(tx, &btc_chainparams_main, 4000, address), true);

    /* the outputs of the funding transaction are the spent outputs */
    u_assert_int_eq(btc_tx_sign_taproot_key(tx, funding->vout, NULL, 0, &key, NULL, SIGHASH_DEFAULT), BTC_SIGN_OK);
    const cstring* sig = vector_idx(((btc_tx_in*)vector_idx(tx->vin, 0))->witness_stack, 0);
    const cstring* script = ((btc_tx_out*)vector_idx(funding->vout, 0))->script_pubkey;
    u_assert_int_eq(btc_tx_sighash_taproot(tx, funding->vout, NULL, 0, SIGHASH_DEFAULT, hash), true);
    u_assert_int_eq(btc_ecc_schnorr_verify((const uint8_t*)script->str + 2, hash, (const uint8_t*)sig->str), true);
    btc_tx_free(tx);
    btc_tx_free(funding);
}

/* the result of an error, or CHANGED if the transaction has changed */
static int prevouts_error(btc_tx* tx, const vector* spent, size_t index, const btc_key* key, int hashtype)
{
    cstring* before = serialize_tx(tx);
    const int res = btc_tx_sign_input_prevouts(tx, spent, NULL, index, key, hashtype);
    cstring* after = serialize_tx(tx);
    const int same = cstr_equal(before, after);
    cstr_free(before, true);
    cstr_free(after, true);
    return same ? res : CHANGED;
}

/* a transaction with one input of each type, the last one is a type that libbtc can't sign */
void test_sign_input_prevouts(void)
{
    static const int hashtypes[] = {SIGHASH_DEFAULT, SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ALL | SIGHASH_ANYONECANPAY,
                                    SIGHASH_NONE | SIGHASH_ANYONECANPAY, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY};
    btc_tx_sighash_cache cache;
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_key key, other_key;
    btc_pubkey pubkey;
    uint160 hash160;
    size_t i, j;
    btc_tx* tx = btc_tx_new();
    btc_tx* reference = btc_tx_new();
    btc_tx* funding = btc_tx_new();
    vector* spent = funding->vout;

    btc_privkey_init(&key);
    btc_privkey_init(&other_key);
    btc_pubkey_init(&pubkey);
    u_assert_int_eq(btc_privkey_gen(&key) && btc_privkey_gen(&other_key) && btc_pubkey_from_key(&key, &pubkey), true);
    u_assert_int_eq(btc_tx_add_p2pkh_out(funding, 1000, &pubkey), true);
    u_assert_int_eq(btc_pubkey_getaddr_p2wpkh(&pubkey, &btc_chainparams_main, address), true);
    u_assert_int_eq(btc_tx_add_address_out(funding, &btc_chainparams_main, 2000, address), true);
    u_assert_int_eq(btc_pubkey_getaddr_p2sh_p2wpkh(&pubkey, &btc_chainparams_main, address), true);
    u_assert_int_eq(btc_tx_add_address_out(funding, &btc_chainparams_main, 3000, address), true);
    u_assert_int_eq(btc_pubkey_getaddr_p2tr(&pubkey, &btc_chainparams_main, address), true);
    u_assert_int_eq(btc_tx_add_address_out(funding, &btc_chainparams_main, 4000, address), true);
    u_assert_int_eq(btc_tx_add_data_out(funding, 0, (const uint8_t*)"data", 4), true);
    btc_pubkey_get_hash160(&pubkey, hash160);
    for (i = 0; i < spent->len; i++) {
        btc_tx_in* in = btc_tx_in_new();
        in->prevout.n = (uint32_t)i;
        vector_add(tx->vin, in);
        u_assert_int_eq(btc_tx_add_p2pkh_hash160_out(tx, 500, hash160), true);
    }
    btc_tx_copy(reference, tx);
    u_assert_int_eq(btc_tx_sighash_cache_init(&cache, tx, spent), true);

    /* without and with the cache */
    for (j = 0; j < 2 * COUNT(hashtypes); j++) {
        const int hashtype = hashtypes[j / 2];
        for (i = 0; i < 3; i++) {
            /* ECDSA signatures have no random data: the same as from btc_tx_sign_input */
            const btc_tx_out* out = vector_idx(spent, i);
            u_assert_int_eq(btc_tx_sign_input_prevouts(tx, spent, j & 1 ? &cache : NULL, i, &key, hashtype), BTC_SIGN_OK);
            u_assert_int_eq(btc_tx_sign_input(reference, out->script_pubkey, (uint64_t)out->value, &key, (int)i, hashtype ? hashtype : SIGHASH_ALL, NULL, NULL, NULL), BTC_SIGN_OK);
        }
        cstring* ser = serialize_tx(tx);
        cstring* expected = serialize_tx(reference);
        const int same = cstr_equal(ser, expected);
        cstr_free(ser, true);
        cstr_free(expected, true);
        u_assert_int_eq(same, 1);
    }

    /* Only the other types replace SIGHASH_DEFAULT, and nothing is replaced for Taproot. SIGHASH_ALL covers the same,
       but it is another hash, and the signature contains the type */
    for (j = 0; j < COUNT(hashtypes); j++) {
        const int hashtype = hashtypes[j];
        uint8_t output_key[32];
        uint256 hash_ok, hash_other;
        for (i = 0; i < 4; i++) {
            u_assert_int_eq(btc_tx_sign_input_prevouts(tx, spent, NULL, i, &key, hashtype), BTC_SIGN_OK);
            const btc_tx_in* in = vector_idx(tx->vin, i);
            const cstring* sig = i ? vector_idx(in->witness_stack, 0) : in->script_sig;
            const size_t len = i ? sig->len : (size_t)(uint8_t)sig->str[0] + 1;
            if (i < 3) {
                u_assert_int_eq((uint8_t)sig->str[len - 1], hashtype == SIGHASH_DEFAULT ? SIGHASH_ALL : hashtype);
                continue;
            }
            u_assert_int_eq(len, hashtype == SIGHASH_DEFAULT ? 64 : 65);
            u_assert_int_eq(hashtype == SIGHASH_DEFAULT || (uint8_t)sig->str[64] == hashtype, 1);
            memcpy(output_key, ((const btc_tx_out*)vector_idx(spent, 3))->script_pubkey->str + 2, 32);
            u_assert_int_eq(btc_tx_sighash_taproot(tx, spent, NULL, 3, hashtype, hash_ok), true);
            u_assert_int_eq(btc_tx_sighash_taproot(tx, spent, NULL, 3, hashtype == SIGHASH_DEFAULT ? SIGHASH_ALL : SIGHASH_DEFAULT, hash_other), true);
            u_assert_int_eq(btc_ecc_schnorr_verify(output_key, hash_ok, (const uint8_t*)sig->str), true);
            u_assert_int_eq(btc_ecc_schnorr_verify(output_key, hash_other, (const uint8_t*)sig->str), false);
        }
    }

    /* with an outdated cache, the SegWit signatures are those of the old transaction. P2PKH doesn't use it */
    ((btc_tx_in*)vector_idx(tx->vin, 4))->sequence--;
    for (i = 0; i < 3; i++) {
        const btc_tx_out* out = vector_idx(spent, i);
        u_assert_int_eq(btc_tx_sign_input(reference, out->script_pubkey, (uint64_t)out->value, &key, (int)i, SIGHASH_ALL, NULL, NULL, NULL), BTC_SIGN_OK);
        u_assert_int_eq(btc_tx_sign_input_prevouts(tx, spent, &cache, i, &key, SIGHASH_ALL), BTC_SIGN_OK);
        const vector* witness = ((btc_tx_in*)vector_idx(tx->vin, i))->witness_stack;
        const vector* old_witness = ((btc_tx_in*)vector_idx(reference->vin, i))->witness_stack;
        u_assert_int_eq(witness->len, i ? 2 : 0);
        u_assert_int_eq(!i || cstr_equal(vector_idx(witness, 0), vector_idx(old_witness, 0)), 1);
    }
    ((btc_tx_in*)vector_idx(tx->vin, 4))->sequence++;

    /* more inputs than outputs: SIGHASH_SINGLE is possible for SegWit version 0, but not for P2PKH */
    vector_resize(tx->vout, 1);
    u_assert_int_eq(btc_tx_sighash_cache_init(&cache, tx, spent), true);
    for (i = 1; i < 3; i++) {
        uint256 hash_single;
        cstring* script_code = cstr_new_sz(25);
        btc_script_build_p2pkh(script_code, hash160);
        u_assert_int_eq(btc_tx_sighash(tx, script_code, (unsigned int)i, SIGHASH_SINGLE, i * 1000 + 1000, SIGVERSION_WITNESS_V0, hash_single), true);
        cstr_free(script_code, true);
        u_assert_int_eq(btc_tx_sign_input_prevouts(tx, spent, &cache, i, &key, SIGHASH_SINGLE), BTC_SIGN_OK);
        const cstring* sig_der = vector_idx(((btc_tx_in*)vector_idx(tx->vin, i))->witness_stack, 0);
        u_assert_int_eq(btc_pubkey_verify_sig(&pubkey, hash_single, (unsigned char*)sig_der->str, (int)sig_der->len - 1), true);
    }
    uint256 hash;
    /* one more P2PKH input, also without an output at its index */
    vector_add(tx->vin, btc_tx_in_new());
    u_assert_int_eq(btc_tx_add_p2pkh_out(funding, 1000, &pubkey), true);
    u_assert_int_eq(prevouts_error(tx, spent, 5, &key, SIGHASH_SINGLE), BTC_SIGN_SIGHASH_FAILED);
    /* a push without its data */
    cstring* malformed = cstr_new_buf("\x4c", 1);
    u_assert_int_eq(btc_tx_sighash(tx, malformed, 0, SIGHASH_ALL, 0, SIGVERSION_BASE, hash), false);
    cstr_free(malformed, true);
    vector_resize(tx->vin, 5);
    vector_resize(spent, 5);
    u_assert_int_eq(btc_tx_sign_input_prevouts(tx, spent, NULL, 3, &key, SIGHASH_DEFAULT), BTC_SIGN_OK);
    const cstring* sig = vector_idx(((btc_tx_in*)vector_idx(tx->vin, 3))->witness_stack, 0);
    u_assert_int_eq(sig->len, 64);
    u_assert_int_eq(btc_tx_sighash_taproot(tx, spent, NULL, 3, SIGHASH_DEFAULT, hash), true);
    u_assert_int_eq(btc_ecc_schnorr_verify((const uint8_t*)((btc_tx_out*)vector_idx(spent, 3))->script_pubkey->str + 2, hash, (const uint8_t*)sig->str), true);

    /* an error doesn't change the signatures */
    for (i = 0; i < 4; i++) {
        u_assert_int_eq(prevouts_error(tx, spent, i, &other_key, SIGHASH_ALL), BTC_SIGN_NO_KEY_MATCH);
        u_assert_int_eq(prevouts_error(tx, spent, i, NULL, SIGHASH_ALL), BTC_SIGN_INVALID_KEY);
        u_assert_int_eq(prevouts_error(tx, spent, i, &key, SIGHASH_ANYONECANPAY), BTC_SIGN_SIGHASH_FAILED);
        u_assert_int_eq(prevouts_error(tx, spent, i, &key, 0x100 | SIGHASH_ALL), BTC_SIGN_SIGHASH_FAILED);
    }
    u_assert_int_eq(prevouts_error(tx, spent, 4, &key, SIGHASH_ALL), BTC_SIGN_UNKNOWN_SCRIPT_TYPE);
    u_assert_int_eq(prevouts_error(tx, spent, 5, &key, SIGHASH_ALL), BTC_SIGN_INPUTINDEX_OUT_OF_RANGE);
    u_assert_int_eq(prevouts_error(tx, NULL, 0, &key, SIGHASH_ALL), BTC_SIGN_INVALID_TX_OR_SCRIPT);
    u_assert_int_eq(btc_tx_sign_input_prevouts(NULL, spent, NULL, 0, &key, SIGHASH_ALL), BTC_SIGN_INVALID_TX_OR_SCRIPT);
    /* an output is missing: it isn't needed for P2PKH, but the vector is not the right one */
    vector_resize(spent, 4);
    u_assert_int_eq(prevouts_error(tx, spent, 0, &key, SIGHASH_ALL), BTC_SIGN_INVALID_TX_OR_SCRIPT);

    btc_tx_free(tx);
    btc_tx_free(reference);
    btc_tx_free(funding);
}

/* The scripts of a wallet with 3 keys: 2 of them, or the third one alone. The last one has two parts
   with OP_CODESEPARATOR in between. */
struct tapscripts {
    btc_key keys[3];
    uint8_t pubkeys[3][32];
    uint8_t output_key[32];
    btc_tapleaf leaves[3];
    cstring* control_blocks[3];
    uint256 leaf_hashes[3];
};

static int tapscripts_init(struct tapscripts* w)
{
    static const uint8_t depths[] = {1, 2, 2};
    uint256 root;
    int i;
    cstring* scripts[3];
    for (i = 0; i < 3; i++) {
        scripts[i] = cstr_new_sz(64);
        w->control_blocks[i] = cstr_new_sz(33);
        if (!btc_privkey_gen(&w->keys[i]) || !btc_ecc_get_xonly_pubkey(w->keys[i].privkey, w->pubkeys[i], NULL))
            return 0;
    }
    /* <key> OP_CHECKSIG */
    btc_script_append_pushdata(scripts[0], w->pubkeys[2], 32);
    btc_script_append_op(scripts[0], OP_CHECKSIG);
    /* <key 0> OP_CHECKSIG <key 1> OP_CHECKSIGADD <key 2> OP_CHECKSIGADD 2 OP_NUMEQUAL */
    for (i = 0; i < 3; i++) {
        btc_script_append_pushdata(scripts[1], w->pubkeys[i], 32);
        btc_script_append_op(scripts[1], i ? OP_CHECKSIGADD : OP_CHECKSIG);
    }
    btc_script_append_op(scripts[1], OP_2);
    btc_script_append_op(scripts[1], OP_NUMEQUAL);
    /* <key 0> OP_CHECKSIGVERIFY OP_CODESEPARATOR <key 1> OP_CHECKSIG: the position of OP_CODESEPARATOR is 2 */
    btc_script_append_pushdata(scripts[2], w->pubkeys[0], 32);
    btc_script_append_op(scripts[2], OP_CHECKSIGVERIFY);
    btc_script_append_op(scripts[2], OP_CODESEPARATOR);
    btc_script_append_pushdata(scripts[2], w->pubkeys[1], 32);
    btc_script_append_op(scripts[2], OP_CHECKSIG);

    int ok = 1;
    for (i = 0; i < 3; i++) {
        w->leaves[i] = (btc_tapleaf){depths[i], BTC_TAPSCRIPT_LEAF_VERSION, scripts[i]};
        ok &= btc_tapleaf_hash(BTC_TAPSCRIPT_LEAF_VERSION, scripts[i], w->leaf_hashes[i]) != 0;
    }
    for (i = 0; i < 3; i++)
        ok &= btc_taproot_control_block(w->leaves, 3, i, btc_taproot_unspendable_key, w->control_blocks[i]) != 0;
    return ok && btc_taproot_merkle_root(w->leaves, 3, root) &&
           btc_taproot_tweak_pubkey(btc_taproot_unspendable_key, root, w->output_key, NULL);
}

/* the signature is valid for this key of the wallet, script and position */
static int tapscript_sig_is_valid(const struct tapscripts* w, const btc_tx* tx, const vector* spent, size_t index, int leaf, uint32_t codesep_pos, int key, int hashtype, const cstring* sig)
{
    uint256 hash;
    return sig->len == (hashtype == SIGHASH_DEFAULT ? 64 : 65) && (sig->len == 64 || (uint8_t)sig->str[64] == hashtype) &&
           btc_tx_sighash_tapscript(tx, spent, NULL, index, hashtype, w->leaf_hashes[leaf], codesep_pos, hash) &&
           btc_ecc_schnorr_verify(w->pubkeys[key], hash, (const uint8_t*)sig->str);
}

static int witness_item_is(const btc_tx* tx, size_t index, size_t item, const cstring* expected)
{
    const btc_tx_in* in = vector_idx(tx->vin, index);
    return item < in->witness_stack->len && cstr_equal(vector_idx(in->witness_stack, item), expected);
}

void test_taproot_sign_script(void)
{
    static const int hashtypes[] = {SIGHASH_DEFAULT, SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE, 0x81, 0x82, 0x83};
    const uint32_t none = BTC_TAPSCRIPT_NO_CODESEPARATOR;
    struct tapscripts w;
    btc_tx_sighash_cache cache;
    vector* spent;
    size_t i;
    int j;
    cstring* sig = cstr_new("old content");
    cstring* sig2 = cstr_new_sz(65);
    cstring* empty = cstr_new_sz(1);
    btc_tx* tx = bip341_tx(&spent);
    u_assert_int_eq(tx != NULL, 1);
    u_assert_int_eq(tapscripts_init(&w), 1);

    /* input 0 spends the output of the wallet */
    btc_tx_out* out = vector_idx(spent, 0);
    cstr_resize(out->script_pubkey, 0);
    u_assert_int_eq(btc_script_build_witnessprogram(out->script_pubkey, 1, w.output_key, 32), true);
    u_assert_int_eq(btc_tx_sighash_cache_init(&cache, tx, spent), true);
    cstring* before = serialize_tx(tx);

    /* one key, with every hash type */
    for (i = 0; i < COUNT(hashtypes); i++) {
        u_assert_int_eq(btc_tx_sign_tapscript(tx, spent, i % 2 ? &cache : NULL, 0, &w.keys[2], w.leaf_hashes[0], none, hashtypes[i], sig), BTC_SIGN_OK);
        u_assert_int_eq(tapscript_sig_is_valid(&w, tx, spent, 0, 0, none, 2, hashtypes[i], sig), 1);
    }
    /* only for this script, this position and this key */
    u_assert_int_eq(btc_tx_sign_tapscript(tx, spent, NULL, 0, &w.keys[2], w.leaf_hashes[0], none, SIGHASH_DEFAULT, sig), BTC_SIGN_OK);
    u_assert_int_eq(tapscript_sig_is_valid(&w, tx, spent, 0, 1, none, 2, SIGHASH_DEFAULT, sig), 0);
    u_assert_int_eq(tapscript_sig_is_valid(&w, tx, spent, 0, 0, 0, 2, SIGHASH_DEFAULT, sig), 0);
    u_assert_int_eq(tapscript_sig_is_valid(&w, tx, spent, 0, 0, none, 1, SIGHASH_DEFAULT, sig), 0);
    /* random data makes every signature different */
    u_assert_int_eq(btc_tx_sign_tapscript(tx, spent, NULL, 0, &w.keys[2], w.leaf_hashes[0], none, SIGHASH_DEFAULT, sig2), BTC_SIGN_OK);
    u_assert_int_eq(cstr_equal(sig, sig2), 0);
    /* signing doesn't change the transaction */
    cstring* after = serialize_tx(tx);
    u_assert_int_eq(cstr_equal(before, after), 1);
    cstr_free(after, true);

    vector* stack = vector_new(3, NULL);
    vector_add(stack, sig);
    u_assert_int_eq(btc_tx_set_tapscript_witness(tx, spent, 0, stack, w.leaves[0].script, w.control_blocks[0]), true);
    btc_tx_in* in = vector_idx(tx->vin, 0);
    u_assert_int_eq(in->witness_stack->len, 3);
    u_assert_int_eq(witness_item_is(tx, 0, 0, sig) && witness_item_is(tx, 0, 1, w.leaves[0].script) && witness_item_is(tx, 0, 2, w.control_blocks[0]), 1);

    /* keys 0 and 2 of 3. The signature for the first key is on the top of the stack, so it is the last one */
    u_assert_int_eq(btc_tx_sign_tapscript(tx, spent, &cache, 0, &w.keys[2], w.leaf_hashes[1], none, SIGHASH_DEFAULT, sig), BTC_SIGN_OK);
    u_assert_int_eq(btc_tx_sign_tapscript(tx, spent, &cache, 0, &w.keys[0], w.leaf_hashes[1], none, SIGHASH_ALL, sig2), BTC_SIGN_OK);
    vector_resize(stack, 0);
    vector_add(stack, sig);
    vector_add(stack, empty);
    vector_add(stack, sig2);
    cstr_free(in->script_sig, true);
    in->script_sig = cstr_new("old"); /* would make the spend invalid */
    u_assert_int_eq(btc_tx_set_tapscript_witness(tx, spent, 0, stack, w.leaves[1].script, w.control_blocks[1]), true);
    u_assert_int_eq(in->script_sig->len, 0);
    u_assert_int_eq(in->witness_stack->len, 5);
    for (j = 0; j < 3; j++) {
        const cstring* item = vector_idx(in->witness_stack, 2 - j);
        u_assert_int_eq(tapscript_sig_is_valid(&w, tx, spent, 0, 1, none, j, j ? SIGHASH_DEFAULT : SIGHASH_ALL, item), j != 1);
        u_assert_int_eq(item->len, j == 0 ? 65 : (j == 1 ? 0 : 64));
    }
    u_assert_int_eq(witness_item_is(tx, 0, 3, w.leaves[1].script) && witness_item_is(tx, 0, 4, w.control_blocks[1]), 1);

    /* OP_CODESEPARATOR: the first key signs without a position, the second one with position 2 */
    u_assert_int_eq(btc_tx_sign_tapscript(tx, spent, &cache, 0, &w.keys[0], w.leaf_hashes[2], none, SIGHASH_DEFAULT, sig), BTC_SIGN_OK);
    u_assert_int_eq(btc_tx_sign_tapscript(tx, spent, &cache, 0, &w.keys[1], w.leaf_hashes[2], 2, SIGHASH_DEFAULT, sig2), BTC_SIGN_OK);
    u_assert_int_eq(tapscript_sig_is_valid(&w, tx, spent, 0, 2, none, 0, SIGHASH_DEFAULT, sig), 1);
    u_assert_int_eq(tapscript_sig_is_valid(&w, tx, spent, 0, 2, 2, 1, SIGHASH_DEFAULT, sig2), 1);
    u_assert_int_eq(tapscript_sig_is_valid(&w, tx, spent, 0, 2, none, 1, SIGHASH_DEFAULT, sig2), 0);
    vector_resize(stack, 0);
    vector_add(stack, sig2);
    vector_add(stack, sig);
    /* an input without a witness and without a script sig */
    vector_free(in->witness_stack, true);
    in->witness_stack = NULL;
    cstr_free(in->script_sig, true);
    in->script_sig = NULL;
    u_assert_int_eq(btc_tx_set_tapscript_witness(tx, spent, 0, stack, w.leaves[2].script, w.control_blocks[2]), true);
    u_assert_int_eq(in->witness_stack->len, 4);
    u_assert_int_eq(witness_item_is(tx, 0, 0, sig2) && witness_item_is(tx, 0, 1, sig), 1);

    /* the old witness as the stack of the new one, and no stack at all */
    u_assert_int_eq(btc_tx_set_tapscript_witness(tx, spent, 0, in->witness_stack, w.leaves[0].script, w.control_blocks[0]), true);
    u_assert_int_eq(in->witness_stack->len, 6);
    u_assert_int_eq(witness_item_is(tx, 0, 0, sig2) && witness_item_is(tx, 0, 3, w.control_blocks[2]) && witness_item_is(tx, 0, 5, w.control_blocks[0]), 1);
    u_assert_int_eq(btc_tx_set_tapscript_witness(tx, spent, 0, NULL, w.leaves[0].script, w.control_blocks[0]), true);
    u_assert_int_eq(in->witness_stack->len, 2);

    /* errors don't change the transaction */
    cstr_free(before, true);
    before = serialize_tx(tx);
    u_assert_int_eq(btc_tx_set_tapscript_witness(tx, spent, 0, stack, w.leaves[0].script, w.control_blocks[1]), false);
    u_assert_int_eq(btc_tx_set_tapscript_witness(tx, spent, 0, stack, w.leaves[1].script, w.control_blocks[0]), false);
    u_assert_int_eq(btc_tx_set_tapscript_witness(tx, spent, 1, stack, w.leaves[0].script, w.control_blocks[0]), false); /* another P2TR output */
    u_assert_int_eq(btc_tx_set_tapscript_witness(tx, spent, 2, stack, w.leaves[0].script, w.control_blocks[0]), false); /* P2PKH */
    u_assert_int_eq(btc_tx_set_tapscript_witness(tx, spent, 9, stack, w.leaves[0].script, w.control_blocks[0]), false);
    u_assert_int_eq(btc_tx_set_tapscript_witness(tx, NULL, 0, stack, w.leaves[0].script, w.control_blocks[0]), false);
    u_assert_int_eq(btc_tx_set_tapscript_witness(tx, spent, 0, stack, NULL, w.control_blocks[0]), false);
    u_assert_int_eq(btc_tx_set_tapscript_witness(tx, spent, 0, stack, w.leaves[0].script, NULL), false);
    vector_add(stack, NULL);
    u_assert_int_eq(btc_tx_set_tapscript_witness(tx, spent, 0, stack, w.leaves[0].script, w.control_blocks[0]), false);
    after = serialize_tx(tx);
    u_assert_int_eq(cstr_equal(before, after), 1);
    cstr_free(after, true);
    cstr_free(before, true);

    cstr_free(sig, true);
    cstr_free(sig2, true);
    cstr_free(empty, true);
    vector_free(stack, true);
    for (j = 0; j < 3; j++) {
        cstr_free((cstring*)w.leaves[j].script, true);
        cstr_free(w.control_blocks[j], true);
    }
    vector_free(spent, true);
    btc_tx_free(tx);
}

/* the result of an error, or CHANGED if there is still a signature */
static int tapscript_error(const btc_tx* tx, const vector* spent, size_t index, const btc_key* key, const uint8_t* leaf_hash, int hashtype)
{
    cstring* sig = cstr_new("old signature");
    const int res = btc_tx_sign_tapscript(tx, spent, NULL, index, key, leaf_hash, BTC_TAPSCRIPT_NO_CODESEPARATOR, hashtype, sig);
    const int empty = sig->len == 0;
    cstr_free(sig, true);
    return empty ? res : CHANGED;
}

void test_taproot_sign_script_errors(void)
{
    static const btc_rnd_mapper no_random = {no_random_init, failing_random_bytes};
    static const uint256 leaf_hash = {1};
    btc_key key, zero_key = {{0}};
    vector* spent;
    int res;
    btc_tx* tx = bip341_tx(&spent);
    u_assert_int_eq(tx != NULL, 1);
    u_assert_int_eq(btc_privkey_gen(&key), true);

    u_assert_int_eq(tapscript_error(tx, spent, 0, &zero_key, leaf_hash, SIGHASH_ALL), BTC_SIGN_INVALID_KEY);
    u_assert_int_eq(tapscript_error(tx, spent, 0, NULL, leaf_hash, SIGHASH_ALL), BTC_SIGN_INVALID_KEY);
    u_assert_int_eq(tapscript_error(tx, spent, 0, &key, NULL, SIGHASH_ALL), BTC_SIGN_SIGHASH_FAILED);
    u_assert_int_eq(tapscript_error(tx, spent, 0, &key, leaf_hash, SIGHASH_ANYONECANPAY), BTC_SIGN_SIGHASH_FAILED);
    u_assert_int_eq(tapscript_error(tx, spent, 3, &key, leaf_hash, SIGHASH_SINGLE), BTC_SIGN_SIGHASH_FAILED);
    u_assert_int_eq(tapscript_error(tx, spent, 2, &key, leaf_hash, SIGHASH_ALL), BTC_SIGN_UNKNOWN_SCRIPT_TYPE);
    u_assert_int_eq(tapscript_error(tx, spent, 9, &key, leaf_hash, SIGHASH_ALL), BTC_SIGN_INPUTINDEX_OUT_OF_RANGE);
    u_assert_int_eq(tapscript_error(tx, NULL, 0, &key, leaf_hash, SIGHASH_ALL), BTC_SIGN_INVALID_TX_OR_SCRIPT);

    btc_rnd_set_mapper(no_random);
    res = tapscript_error(tx, spent, 0, &key, leaf_hash, SIGHASH_ALL);
    btc_rnd_set_mapper_default();
    u_assert_int_eq(res, BTC_SIGN_FAILED);
    btc_ecc_stop();
    res = tapscript_error(tx, spent, 0, &key, leaf_hash, SIGHASH_ALL);
    const bool started = btc_ecc_start();
    u_assert_int_eq(started, true);
    u_assert_int_eq(res, BTC_SIGN_FAILED);

    vector_free(spent, true);
    btc_tx_free(tx);
}
