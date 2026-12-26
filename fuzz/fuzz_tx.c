/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Fuzz target for transactions. The input is a serialized transaction and
   nothing else, so every real transaction can be used as a seed. Values that
   select what to test (which input, which hash type) come from the lock time. */

#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/hash.h>
#include <btc/script.h>
#include <btc/serialize.h>
#include <btc/sha2.h>
#include <btc/taproot.h>
#include <btc/tx.h>
#include <btc/vector.h>

#include <string.h>

#include "fuzz.h"

/* A second implementation of the signature hashes, written from BIP143, BIP341 and
   from the description of the original algorithm. It writes the data into a buffer
   and hashes that, while the library hashes it piece by piece, with other functions. */
static void hash_and_free(cstring* s, uint256 out)
{
    btc_hash((const uint8_t*)s->str, s->len, out);
    cstr_free(s, true);
}

static void append_outpoint(cstring* s, const btc_tx_in* in)
{
    ser_u256(s, in->prevout.hash);
    ser_u32(s, in->prevout.n);
}

static void append_output(cstring* s, const btc_tx_out* out)
{
    ser_s64(s, out->value);
    ser_varstr(s, out->script_pubkey);
}

static void reference_sighash_witness(const btc_tx* tx, cstring* script, unsigned int index, int hashtype, uint64_t amount, uint256 out)
{
    const int anyone = hashtype & SIGHASH_ANYONECANPAY, type = hashtype & 0x1f;
    const btc_tx_in* in = vector_idx(tx->vin, index);
    uint256 prevouts = {0}, sequences = {0}, outputs = {0};

    if (!anyone) {
        cstring* s = cstr_new_sz(0);
        for (size_t i = 0; i < tx->vin->len; i++)
            append_outpoint(s, vector_idx(tx->vin, i));
        hash_and_free(s, prevouts);
    }
    if (!anyone && type != SIGHASH_SINGLE && type != SIGHASH_NONE) {
        cstring* s = cstr_new_sz(0);
        for (size_t i = 0; i < tx->vin->len; i++)
            ser_u32(s, ((btc_tx_in*)vector_idx(tx->vin, i))->sequence);
        hash_and_free(s, sequences);
    }
    if (type == SIGHASH_SINGLE ? index < tx->vout->len : type != SIGHASH_NONE) {
        cstring* s = cstr_new_sz(0);
        for (size_t i = 0; i < tx->vout->len; i++)
            if (type != SIGHASH_SINGLE || i == index)
                append_output(s, vector_idx(tx->vout, i));
        hash_and_free(s, outputs);
    }

    cstring* s = cstr_new_sz(0);
    ser_s32(s, tx->version);
    ser_u256(s, prevouts);
    ser_u256(s, sequences);
    append_outpoint(s, in);
    ser_varstr(s, script);
    ser_u64(s, amount);
    ser_u32(s, in->sequence);
    ser_u256(s, outputs);
    ser_u32(s, tx->locktime);
    ser_s32(s, hashtype);
    hash_and_free(s, out);
}

/* returns false if there is no valid hash */
static int reference_sighash_legacy(const btc_tx* tx, const cstring* script, unsigned int index, int hashtype, uint256 out)
{
    const int anyone = hashtype & SIGHASH_ANYONECANPAY, type = hashtype & 0x1f;
    const int none = type == SIGHASH_NONE, single = type == SIGHASH_SINGLE;
    cstring* clean = cstr_new_sz(0); /* script without OP_CODESEPARATOR */

    if ((script->len && !btc_script_copy_without_op_codeseparator(script, clean)) || (single && index >= tx->vout->len)) {
        cstr_free(clean, true);
        return false;
    }

    cstring* s = cstr_new_sz(0);
    ser_s32(s, tx->version);
    ser_varlen(s, anyone ? 1 : tx->vin->len);
    for (size_t i = 0; i < tx->vin->len; i++) {
        const btc_tx_in* in = vector_idx(tx->vin, i);
        if (anyone && i != index)
            continue;
        append_outpoint(s, in);
        ser_varstr(s, i == index ? clean : NULL);
        ser_u32(s, i != index && (none || single) ? 0 : in->sequence);
    }
    ser_varlen(s, none ? 0 : (single ? index + 1 : tx->vout->len));
    for (size_t i = 0; i < tx->vout->len; i++) {
        if (none || (single && i > index))
            break;
        if (single && i < index) {
            ser_s64(s, -1);
            ser_varlen(s, 0);
        } else {
            append_output(s, vector_idx(tx->vout, i));
        }
    }
    ser_u32(s, tx->locktime);
    ser_s32(s, hashtype);
    cstr_free(clean, true);
    hash_and_free(s, out);
    return true;
}

static void check_sighash(const btc_tx* tx, cstring* script, unsigned int index)
{
    /* the last one is arbitrary: old blocks contain undefined hash types */
    const int hashtypes[] = {
        SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ALL | SIGHASH_ANYONECANPAY,
        SIGHASH_NONE | SIGHASH_ANYONECANPAY, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY, (int)tx->locktime};
    const uint64_t amount = (uint64_t)tx->locktime * 100000007;

    for (size_t i = 0; i < sizeof(hashtypes) / sizeof(hashtypes[0]); i++) {
        uint256 hash = {0}, expected = {0};
        if (hashtypes[i] == SIGHASH_DEFAULT) {
            /* only for Taproot */
            FUZZ_CHECK(!btc_tx_sighash(tx, script, index, SIGHASH_DEFAULT, amount, SIGVERSION_WITNESS_V0, hash));
            FUZZ_CHECK(!btc_tx_sighash(tx, script, index, SIGHASH_DEFAULT, amount, SIGVERSION_BASE, hash));
            continue;
        }
        FUZZ_CHECK(btc_tx_sighash(tx, script, index, hashtypes[i], amount, SIGVERSION_WITNESS_V0, hash));
        reference_sighash_witness(tx, script, index, hashtypes[i], amount, expected);
        FUZZ_CHECK(memcmp(hash, expected, sizeof(hash)) == 0);

        const int ok = reference_sighash_legacy(tx, script, index, hashtypes[i], expected);
        FUZZ_CHECK((btc_tx_sighash(tx, script, index, hashtypes[i], amount, SIGVERSION_BASE, hash) != 0) == ok);
        FUZZ_CHECK(!ok || memcmp(hash, expected, sizeof(hash)) == 0);
    }
}

static void sha256_and_free(cstring* s, uint256 out)
{
    btc_sha256_raw((const uint8_t*)s->str, s->len, out);
    cstr_free(s, true);
}

/* the start of a tagged hash */
static void append_tag(cstring* s, const char* name)
{
    uint256 tag;
    btc_sha256_raw((const uint8_t*)name, strlen(name), tag);
    ser_u256(s, tag);
    ser_u256(s, tag);
}

/* SigMsg and the tagged hash as in BIP341, returns false if there is no valid hash.
   leaf_script is NULL for the key path, otherwise the extension of BIP342 is added. */
static int reference_sighash_taproot(const btc_tx* tx, const vector* spent, size_t index, int hashtype, cstring* leaf_script, uint32_t codesep_pos, uint256 out)
{
    const btc_tx_in* in = vector_idx(tx->vin, index);
    const btc_tx_out* spent_out = vector_idx(spent, index);
    const int type = hashtype & 3, anyone = hashtype & 0x80;
    const uint8_t zero = 0, hashtype_byte = (uint8_t)hashtype, spend_type = leaf_script ? 2 : 0, leaf_version = 0xc0;
    uint256 part;
    size_t i;

    if ((hashtype & ~0x83) || hashtype == 0x80 || (type == 3 && index >= tx->vout->len))
        return false;
    if (btc_script_classify(spent_out->script_pubkey, NULL) != BTC_TX_WITNESS_V1_TAPROOT)
        return false;

    cstring* s = cstr_new_sz(0);
    append_tag(s, "TapSighash");
    ser_bytes(s, &zero, 1);
    ser_bytes(s, &hashtype_byte, 1);
    ser_s32(s, tx->version);
    ser_u32(s, tx->locktime);
    if (!anyone) {
        cstring* parts[4];
        for (i = 0; i < 4; i++)
            parts[i] = cstr_new_sz(0);
        for (i = 0; i < tx->vin->len; i++) {
            const btc_tx_out* spent_i = vector_idx(spent, i);
            append_outpoint(parts[0], vector_idx(tx->vin, i));
            ser_s64(parts[1], spent_i->value);
            ser_varstr(parts[2], spent_i->script_pubkey);
            ser_u32(parts[3], ((btc_tx_in*)vector_idx(tx->vin, i))->sequence);
        }
        for (i = 0; i < 4; i++) {
            sha256_and_free(parts[i], part);
            ser_u256(s, part);
        }
    }
    if (type < 2) {
        cstring* outputs = cstr_new_sz(0);
        for (i = 0; i < tx->vout->len; i++)
            append_output(outputs, vector_idx(tx->vout, i));
        sha256_and_free(outputs, part);
        ser_u256(s, part);
    }
    ser_bytes(s, &spend_type, 1);
    if (anyone) {
        append_outpoint(s, in);
        append_output(s, spent_out);
        ser_u32(s, in->sequence);
    } else {
        ser_u32(s, (uint32_t)index);
    }
    if (type == 3) {
        cstring* output = cstr_new_sz(0);
        append_output(output, vector_idx(tx->vout, index));
        sha256_and_free(output, part);
        ser_u256(s, part);
    }
    if (leaf_script) {
        cstring* leaf = cstr_new_sz(0);
        append_tag(leaf, "TapLeaf");
        ser_bytes(leaf, &leaf_version, 1);
        ser_varstr(leaf, leaf_script);
        sha256_and_free(leaf, part);
        ser_u256(s, part);
        ser_bytes(s, &zero, 1);
        ser_u32(s, codesep_pos);
    }
    sha256_and_free(s, out);
    return true;
}

static void free_tx_out(void* tx_out)
{
    btc_tx_out_free((btc_tx_out*)tx_out);
}

/* One spent output for each input: the scripts are those of the outputs, or P2TR
   with this key. The input at index always gets P2TR. */
static vector* make_spent_outputs(const btc_tx* tx, size_t index, const uint8_t* output_key)
{
    vector* spent = vector_new(tx->vin->len, free_tx_out);
    for (size_t i = 0; i < tx->vin->len; i++) {
        const btc_tx_out* out = i < tx->vout->len ? vector_idx(tx->vout, i) : NULL;
        btc_tx_out* spent_out = btc_tx_out_new();
        spent_out->value = (int64_t)(tx->locktime * (uint64_t)100000007 + i);
        if (i != index && out && out->script_pubkey) {
            spent_out->script_pubkey = cstr_new_cstr(out->script_pubkey);
        } else {
            spent_out->script_pubkey = cstr_new_sz(34);
            btc_script_build_witnessprogram(spent_out->script_pubkey, 1, output_key, 32);
        }
        vector_add(spent, spent_out);
    }
    return spent;
}

static void check_sighash_taproot(const btc_tx* tx, cstring* script, size_t index)
{
    /* the last one is arbitrary */
    const int hashtypes[] = {0, 1, 2, 3, 0x81, 0x82, 0x83, (int)tx->locktime};
    const btc_tx_in* in = vector_idx(tx->vin, index);
    vector* spent = make_spent_outputs(tx, index, in->prevout.hash);
    btc_tx_sighash_cache cache;
    uint256 leaf_hash;
    FUZZ_CHECK(btc_tapleaf_hash(BTC_TAPSCRIPT_LEAF_VERSION, script, leaf_hash));
    FUZZ_CHECK(btc_tx_sighash_cache_init(&cache, tx, spent));

    for (size_t i = 0; i < sizeof(hashtypes) / sizeof(hashtypes[0]); i++) {
        /* the last input can have any script */
        for (size_t j = index;; j = tx->vin->len - 1) {
            uint256 hash, cached, expected = {0};
            const int ok = reference_sighash_taproot(tx, spent, j, hashtypes[i], NULL, 0, expected);
            FUZZ_CHECK((btc_tx_sighash_taproot(tx, spent, NULL, j, hashtypes[i], hash) != 0) == ok);
            FUZZ_CHECK((btc_tx_sighash_taproot(tx, spent, &cache, j, hashtypes[i], cached) != 0) == ok);
            FUZZ_CHECK(memcmp(hash, expected, sizeof(hash)) == 0);
            FUZZ_CHECK(memcmp(cached, expected, sizeof(cached)) == 0);

            const uint32_t codesep_pos = i ? tx->locktime : BTC_TAPSCRIPT_NO_CODESEPARATOR;
            FUZZ_CHECK(reference_sighash_taproot(tx, spent, j, hashtypes[i], script, codesep_pos, expected) == ok);
            FUZZ_CHECK((btc_tx_sighash_tapscript(tx, spent, NULL, j, hashtypes[i], leaf_hash, codesep_pos, hash) != 0) == ok);
            FUZZ_CHECK((btc_tx_sighash_tapscript(tx, spent, &cache, j, hashtypes[i], leaf_hash, codesep_pos, cached) != 0) == ok);
            FUZZ_CHECK(memcmp(hash, expected, sizeof(hash)) == 0);
            FUZZ_CHECK(memcmp(cached, expected, sizeof(cached)) == 0);
            if (j == tx->vin->len - 1)
                break;
        }
    }
    vector_free(spent, true);
}

static cstring* serialized(const btc_tx* tx)
{
    cstring* s = cstr_new_sz(256);
    btc_tx_serialize(s, tx, true);
    return s;
}

/* signs one input and verifies the signature */
static void check_sign(btc_tx* tx, const cstring* script, unsigned int index)
{
    static const btc_key key = {{0x11, 0x22, 0x33}};
    const enum btc_tx_out_type type = btc_script_classify(script, NULL);
    unsigned char der[73];
    uint256 hash;
    uint8_t compact[64];
    int derlen = 0;
    btc_pubkey pubkey;

    if (type == BTC_TX_NONSTANDARD || type == BTC_TX_NULL_DATA)
        return; /* the signature would be the same as for the other unknown types */

    static const uint8_t zero[71] = {0};
    cstring* before = serialized(tx);
    enum btc_tx_sign_result res = btc_tx_sign_input(tx, script, 1000, &key, (int)index, SIGHASH_ALL, compact, der, &derlen);
    if (res != BTC_SIGN_OK) {
        /* the transaction stays the same */
        cstring* now = serialized(tx);
        FUZZ_CHECK(cstr_equal(before, now));
        cstr_free(now, true);
    }
    cstr_free(before, true);
    FUZZ_CHECK(btc_pubkey_from_key(&key, &pubkey));

    const bool known = type == BTC_TX_PUBKEYHASH || type == BTC_TX_WITNESS_V0_PUBKEYHASH || type == BTC_TX_SCRIPTHASH;
    if (!known) {
        /* only a signature in the buffers, and not even that for SegWit */
        FUZZ_CHECK(res == BTC_SIGN_UNKNOWN_SCRIPT_TYPE);
        FUZZ_CHECK((derlen == 0) == (type == BTC_TX_WITNESS_V1_TAPROOT || type == BTC_TX_WITNESS_V0_SCRIPTHASH));
        if (derlen == 0)
            return;
        FUZZ_CHECK(btc_tx_sighash(tx, script, index, SIGHASH_ALL, 1000, SIGVERSION_BASE, hash));
        FUZZ_CHECK(der[derlen - 1] == SIGHASH_ALL && btc_pubkey_verify_sig(&pubkey, hash, der, derlen - 1));
        return;
    }

    FUZZ_CHECK(res == BTC_SIGN_OK || res == BTC_SIGN_NO_KEY_MATCH);
    if (res == BTC_SIGN_NO_KEY_MATCH) {
        FUZZ_CHECK(derlen == 0 && !memcmp(compact, zero, sizeof(compact)) && !memcmp(der, zero, sizeof(zero)));

        /* the same script for the right key */
        cstring* own_script = cstr_new_sz(25);
        uint160 key_hash;
        btc_pubkey_get_hash160(&pubkey, key_hash);
        if (type == BTC_TX_PUBKEYHASH) {
            btc_script_build_p2pkh(own_script, key_hash);
        } else {
            btc_script_build_p2wpkh(own_script, key_hash);
            if (type == BTC_TX_SCRIPTHASH) {
                btc_script_get_scripthash(own_script, key_hash);
                btc_script_build_p2sh(own_script, key_hash);
            }
        }
        res = btc_tx_sign_input(tx, own_script, 1000, &key, (int)index, SIGHASH_ALL, compact, der, &derlen);
        FUZZ_CHECK(res == BTC_SIGN_OK);
        if (type == BTC_TX_PUBKEYHASH) {
            FUZZ_CHECK(btc_tx_sighash(tx, own_script, index, SIGHASH_ALL, 1000, SIGVERSION_BASE, hash));
            FUZZ_CHECK(btc_pubkey_verify_sig(&pubkey, hash, der, derlen - 1));
        }
        cstr_free(own_script, true);
    }
    FUZZ_CHECK(derlen > 1 && derlen <= 71 && der[derlen - 1] == SIGHASH_ALL);
    const btc_tx_in* in = vector_idx(tx->vin, index);
    FUZZ_CHECK(in->witness_stack->len == (type == BTC_TX_PUBKEYHASH ? 0 : 2));
    FUZZ_CHECK((in->script_sig->len == 0) == (type == BTC_TX_WITNESS_V0_PUBKEYHASH));
}

/* signs one input that spends a P2WPKH or P2SH-P2WPKH output, with or without a cache, and verifies the signature */
static void check_sign_segwit(btc_tx* tx, size_t index)
{
    static const int hashtypes[] = {0, 1, 2, 3, 0x81, 0x82, 0x83};
    static const btc_key key = {{0x11, 0x22, 0x33}};
    const int hashtype = hashtypes[tx->locktime % 7];
    const btc_tx_in* in = vector_idx(tx->vin, index);
    btc_pubkey pubkey;
    uint160 pubkey_hash, script_hash;
    uint256 hash;
    btc_tx_sighash_cache cache;
    cstring* script_code = cstr_new_sz(25);

    btc_pubkey_init(&pubkey);
    FUZZ_CHECK(btc_pubkey_from_key(&key, &pubkey));
    btc_pubkey_get_hash160(&pubkey, pubkey_hash);
    btc_script_build_p2pkh(script_code, pubkey_hash);

    vector* spent = make_spent_outputs(tx, index, in->prevout.hash);
    btc_tx_out* spent_out = vector_idx(spent, index);
    cstr_resize(spent_out->script_pubkey, 0);
    btc_script_build_p2wpkh(spent_out->script_pubkey, pubkey_hash);
    if (tx->locktime & 1) {
        btc_script_get_scripthash(spent_out->script_pubkey, script_hash);
        cstr_resize(spent_out->script_pubkey, 0);
        btc_script_build_p2sh(spent_out->script_pubkey, script_hash);
    }

    FUZZ_CHECK(btc_tx_sighash_cache_init(&cache, tx, spent));
    FUZZ_CHECK(btc_tx_sign_input_prevouts(tx, spent, tx->locktime & 2 ? &cache : NULL, index, &key, hashtype) == BTC_SIGN_OK);
    reference_sighash_witness(tx, script_code, (unsigned int)index, hashtype ? hashtype : SIGHASH_ALL, (uint64_t)spent_out->value, hash);
    FUZZ_CHECK(in->script_sig->len == (tx->locktime & 1 ? 23 : 0) && in->witness_stack->len == 2);
    const cstring* sig = vector_idx(in->witness_stack, 0);
    FUZZ_CHECK((uint8_t)sig->str[sig->len - 1] == (hashtype ? hashtype : SIGHASH_ALL));
    FUZZ_CHECK(btc_pubkey_verify_sig(&pubkey, hash, (unsigned char*)sig->str, (int)sig->len - 1));

    vector_free(spent, true);
    cstr_free(script_code, true);
}

/* signs one input that spends a Taproot output, and verifies the signature */
static void check_sign_taproot(btc_tx* tx, size_t index)
{
    static const int hashtypes[] = {0, 1, 2, 3, 0x81, 0x82, 0x83};
    static const btc_key key = {{0x11, 0x22, 0x33}};
    const int hashtype = hashtypes[tx->locktime % 7];
    btc_tx_in* in = vector_idx(tx->vin, index);
    /* the Merkle root can have any value */
    const uint8_t* merkle_root = tx->locktime & 1 ? in->prevout.hash : NULL;
    uint8_t internal_key[32], output_key[32];
    uint256 hash;

    FUZZ_CHECK(btc_ecc_get_xonly_pubkey(key.privkey, internal_key, NULL));
    FUZZ_CHECK(btc_taproot_tweak_pubkey(internal_key, merkle_root, output_key, NULL));
    vector* spent = make_spent_outputs(tx, index, output_key);
    const int ok = reference_sighash_taproot(tx, spent, index, hashtype, NULL, 0, hash);

    FUZZ_CHECK(btc_tx_sign_taproot_key(tx, spent, NULL, index, &key, merkle_root, hashtype) == (ok ? BTC_SIGN_OK : BTC_SIGN_SIGHASH_FAILED));
    if (ok) {
        const cstring* sig = vector_idx(in->witness_stack, 0);
        FUZZ_CHECK(in->witness_stack->len == 1 && in->script_sig->len == 0);
        FUZZ_CHECK(sig->len == (hashtype ? 65 : 64) && (!hashtype || (uint8_t)sig->str[64] == hashtype));
        FUZZ_CHECK(btc_ecc_schnorr_verify(output_key, hash, (const uint8_t*)sig->str));
    }

    /* the output key is not the internal key */
    cstring* before = cstr_new_sz(256);
    cstring* now = cstr_new_sz(256);
    btc_tx_serialize(before, tx, true);
    btc_tx_out* spent_out = vector_idx(spent, index);
    memcpy(spent_out->script_pubkey->str + 2, internal_key, 32);
    FUZZ_CHECK(btc_tx_sign_taproot_key(tx, spent, NULL, index, &key, merkle_root, SIGHASH_ALL) == BTC_SIGN_NO_KEY_MATCH);
    btc_tx_serialize(now, tx, true);
    FUZZ_CHECK(cstr_equal(before, now));
    cstr_free(before, true);
    cstr_free(now, true);
    vector_free(spent, true);
}

/* signs one input that spends a Taproot output with a script. The script can be anything,
   it doesn't have to contain the key. */
static void check_sign_tapscript(btc_tx* tx, const cstring* script, size_t index)
{
    static const int hashtypes[] = {0, 1, 2, 3, 0x81, 0x82, 0x83};
    static const btc_key key = {{0x11, 0x22, 0x33}};
    const int hashtype = hashtypes[tx->locktime % 7];
    const btc_tapleaf leaf = {0, BTC_TAPSCRIPT_LEAF_VERSION, script};
    btc_tx_in* in = vector_idx(tx->vin, index);
    uint8_t pubkey[32], output_key[32];
    uint256 leaf_hash, hash;
    cstring* sig = cstr_new_sz(65);
    cstring* control = cstr_new_sz(33);
    vector* stack = vector_new(1, NULL);

    FUZZ_CHECK(btc_ecc_get_xonly_pubkey(key.privkey, pubkey, NULL));
    FUZZ_CHECK(btc_taproot_merkle_root(&leaf, 1, leaf_hash));
    FUZZ_CHECK(btc_taproot_tweak_pubkey(btc_taproot_unspendable_key, leaf_hash, output_key, NULL));
    FUZZ_CHECK(btc_taproot_control_block(&leaf, 1, 0, btc_taproot_unspendable_key, control));
    vector* spent = make_spent_outputs(tx, index, output_key);
    const int ok = reference_sighash_taproot(tx, spent, index, hashtype, (cstring*)script, tx->locktime, hash);

    FUZZ_CHECK(btc_tx_sign_tapscript(tx, spent, NULL, index, &key, leaf_hash, tx->locktime, hashtype, sig) == (ok ? BTC_SIGN_OK : BTC_SIGN_SIGHASH_FAILED));
    FUZZ_CHECK(sig->len == (!ok ? 0 : (hashtype ? 65 : 64)));
    FUZZ_CHECK(!ok || btc_ecc_schnorr_verify(pubkey, hash, (const uint8_t*)sig->str));
    vector_add(stack, sig);
    FUZZ_CHECK(btc_tx_set_tapscript_witness(tx, spent, index, stack, script, control));
    FUZZ_CHECK(in->script_sig->len == 0 && in->witness_stack->len == 3);
    FUZZ_CHECK(cstr_equal(vector_idx(in->witness_stack, 0), sig));
    FUZZ_CHECK(cstr_equal(vector_idx(in->witness_stack, 1), script));
    FUZZ_CHECK(cstr_equal(vector_idx(in->witness_stack, 2), control));

    vector_free(spent, true);
    vector_free(stack, true);
    cstr_free(control, true);
    cstr_free(sig, true);
}

/* signs inputs of all types, only if the key matches: the spent outputs have the scripts of the transaction */
static void check_sign_prevouts(btc_tx* tx, size_t index)
{
    static const btc_key key = {{0x11, 0x22, 0x33}};
    uint8_t output_key[32];
    FUZZ_CHECK(btc_ecc_get_xonly_pubkey(key.privkey, output_key, NULL));
    FUZZ_CHECK(btc_taproot_tweak_pubkey(output_key, NULL, output_key, NULL));
    vector* spent = make_spent_outputs(tx, index, output_key);
    /* the first ones and the P2TR output, a transaction can have many inputs */
    for (size_t i = 0; i < tx->vin->len; i++) {
        if (i >= 4 && i != index)
            continue;
        const btc_tx_out* out = vector_idx(spent, i);
        const enum btc_tx_out_type type = btc_script_classify(out->script_pubkey, NULL);
        cstring* before = cstr_new_sz(256);
        cstring* now = cstr_new_sz(256);
        btc_tx_serialize(before, tx, true);
        const enum btc_tx_sign_result res = btc_tx_sign_input_prevouts(tx, spent, NULL, i, &key, SIGHASH_DEFAULT);
        btc_tx_serialize(now, tx, true);
        FUZZ_CHECK(i != index || res == BTC_SIGN_OK);
        if (res != BTC_SIGN_OK) {
            const bool known = type == BTC_TX_PUBKEYHASH || type == BTC_TX_SCRIPTHASH || type == BTC_TX_WITNESS_V0_PUBKEYHASH || type == BTC_TX_WITNESS_V1_TAPROOT;
            FUZZ_CHECK(res == (known ? BTC_SIGN_NO_KEY_MATCH : BTC_SIGN_UNKNOWN_SCRIPT_TYPE));
            FUZZ_CHECK(cstr_equal(before, now));
        }
        cstr_free(before, true);
        cstr_free(now, true);
    }
    vector_free(spent, true);
}

static void test_tx(const uint8_t* data, size_t size, bool allow_witness)
{
    btc_tx* tx = btc_tx_new();
    btc_tx* copy = btc_tx_new();
    cstring* s = cstr_new_sz(size);
    size_t consumed = SIZE_MAX;
    uint256 txid, hash;

    if (!btc_tx_deserialize(data, size, tx, &consumed, allow_witness)) {
        FUZZ_CHECK(consumed == 0);
        goto out;
    }

    /* there is only one way to serialize a transaction */
    FUZZ_CHECK(consumed <= size);
    btc_tx_serialize(s, tx, allow_witness);
    FUZZ_CHECK(s->len == consumed && memcmp(s->str, data, consumed) == 0);
    FUZZ_CHECK(allow_witness || !btc_tx_has_witness(tx));

    /* a copy is the same transaction */
    btc_tx_copy(copy, tx);
    cstr_resize(s, 0);
    btc_tx_serialize(s, copy, allow_witness);
    FUZZ_CHECK(s->len == consumed && memcmp(s->str, data, consumed) == 0);

    /* the size, without serializing the transaction. s has the witnesses, if there are any */
    btc_hash((const uint8_t*)s->str, s->len, hash);
    btc_tx_witness_hash(tx, txid);
    FUZZ_CHECK(memcmp(txid, hash, sizeof(txid)) == 0);
    const size_t total_size = s->len;
    cstr_resize(s, 0);
    btc_tx_serialize(s, tx, false);
    FUZZ_CHECK(btc_tx_get_weight(tx) == 3 * s->len + total_size);
    FUZZ_CHECK(4 * btc_tx_get_vsize(tx) >= 3 * s->len + total_size && 4 * btc_tx_get_vsize(tx) < 3 * s->len + total_size + 4);

    /* the txid doesn't include the witness */
    cstr_resize(s, 0);
    btc_tx_serialize(s, tx, false);
    btc_hash((const uint8_t*)s->str, s->len, hash);
    btc_tx_hash(tx, txid);
    FUZZ_CHECK(memcmp(txid, hash, sizeof(txid)) == 0);

    btc_tx_is_coinbase(tx);
    if (tx->vin->len > 0) {
        const unsigned int index = tx->locktime % tx->vin->len;
        cstring* script = tx->vout->len > 0 ? ((btc_tx_out*)vector_idx(tx->vout, 0))->script_pubkey :
                                              ((btc_tx_in*)vector_idx(tx->vin, 0))->script_sig;
        check_sighash(tx, script, index);
        check_sighash_taproot(tx, script, index);
        /* an input that doesn't exist */
        FUZZ_CHECK(!btc_tx_sighash(tx, script, tx->vin->len, SIGHASH_ALL, 0, SIGVERSION_BASE, hash));
        check_sign(copy, script, index);
        check_sign_segwit(copy, index);
        check_sign_taproot(copy, index);
        check_sign_tapscript(copy, script, index);
        check_sign_prevouts(copy, index);
    }

out:
    cstr_free(s, true);
    btc_tx_free(copy);
    btc_tx_free(tx);
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    FUZZ_CHECK(btc_ecc_start());
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    test_tx(data, size, true);
    test_tx(data, size, false);
    return 0;
}
