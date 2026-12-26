/*

 The MIT License (MIT)

 Copyright (c) 2015 Jonas Schnelli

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

/* Signing the inputs of a transaction */

#include <btc/tx.h>

#include <limits.h>
#include <string.h>

#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/memory.h>
#include <btc/random.h>
#include <btc/serialize.h>
#include <btc/taproot.h>

#include "tx_internal.h"

const char* btc_tx_sign_result_to_str(const enum btc_tx_sign_result result)
{
    if (result == BTC_SIGN_OK) {
        return "OK";
    } else if (result == BTC_SIGN_INVALID_TX_OR_SCRIPT) {
        return "INVALID_TX_OR_SCRIPT";
    } else if (result == BTC_SIGN_INPUTINDEX_OUT_OF_RANGE) {
        return "INPUTINDEX_OUT_OF_RANGE";
    } else if (result == BTC_SIGN_INVALID_KEY) {
        return "INVALID_KEY";
    } else if (result == BTC_SIGN_NO_KEY_MATCH) {
        return "NO_KEY_MATCH";
    } else if (result == BTC_SIGN_UNKNOWN_SCRIPT_TYPE) {
        return "SIGN_UNKNOWN_SCRIPT_TYPE";
    } else if (result == BTC_SIGN_SIGHASH_FAILED) {
        return "SIGHASH_FAILED";
    } else if (result == BTC_SIGN_FAILED) {
        return "SIGN_FAILED";
    }
    return "UNKNOWN"; /* not a value of the enum */
}

/* the largest ECDSA signature: DER with a low R and a low S, and the hash type */
#define MAX_ECDSA_SIG_SIZE 71

/* adds a copy of the data to a witness */
static bool witness_add(vector* witness, const void* data, size_t len)
{
    cstring* item = cstr_new_buf(data, len);
    if (item && vector_add(witness, item))
        return true;
    cstr_free(item, true);
    return false;
}

/* The hash in the script of a P2PKH, P2SH or P2WPKH output, NULL for all other scripts */
static const uint8_t* hash160_in_script(const cstring* script, enum btc_tx_out_type type)
{
    const uint8_t* data = (const uint8_t*)script->str;
    if (type == BTC_TX_PUBKEYHASH && script->len == 25)
        return data + 3; /* OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG */
    if (type == BTC_TX_SCRIPTHASH && script->len == 23)
        return data + 2; /* OP_HASH160 <20 bytes> OP_EQUAL */
    if (type == BTC_TX_WITNESS_V0_PUBKEYHASH && script->len == 22)
        return data + 2; /* OP_0 <20 bytes> */
    return NULL;
}

static bool is_witness_program(const cstring* script)
{
    uint8_t version, program[40];
    int len;
    return btc_script_is_witnessprogram(script, &version, program, &len);
}

/* sign_unknown: also create a signature if the type of a legacy script is unknown, see btc_tx_sign_input
   The last four parameters may be NULL. sigder_out needs MAX_ECDSA_SIG_SIZE bytes */
static enum btc_tx_sign_result sign_input(btc_tx* tx, const cstring* script, uint64_t amount, const btc_key* privkey, int inputindex, int sighashtype, bool sign_unknown, const btc_tx_sighash_cache* cache, uint8_t* sigcompact_out, uint8_t* sigder_out, int* sigder_len_out)
{
    /* after an error, there is no signature */
    if (sigcompact_out)
        memset(sigcompact_out, 0, 64);
    if (sigder_out)
        memset(sigder_out, 0, MAX_ECDSA_SIG_SIZE);
    if (sigder_len_out)
        *sigder_len_out = 0;

    if (!tx || !tx->vin || !script)
        return BTC_SIGN_INVALID_TX_OR_SCRIPT;
    /* the signature only has room for one byte, and undefined types are not relayed by the network */
    const int base_type = sighashtype & ~SIGHASH_ANYONECANPAY;
    if (base_type != SIGHASH_ALL && base_type != SIGHASH_NONE && base_type != SIGHASH_SINGLE)
        return BTC_SIGN_SIGHASH_FAILED;
    if (inputindex < 0 || (size_t)inputindex >= tx->vin->len)
        return BTC_SIGN_INPUTINDEX_OUT_OF_RANGE;
    btc_pubkey pubkey;
    if (!btc_privkey_is_valid(privkey) || !btc_pubkey_from_key(privkey, &pubkey))
        return BTC_SIGN_INVALID_KEY;

    const enum btc_tx_out_type type = btc_script_classify(script, NULL);
    const uint8_t* expected_hash = hash160_in_script(script, type);
    /* All SegWit outputs need a signature of a different hash, so one of the original algorithm is never valid */
    if (!expected_hash && (!sign_unknown || is_witness_program(script)))
        return BTC_SIGN_UNKNOWN_SCRIPT_TYPE;

    /* The scripts that belong to the key. P2WPKH signs the script of P2PKH (BIP143). For P2SH, the only
       redeem script that can be created from the key is the one of P2SH-P2WPKH */
    uint160 hash;
    uint8_t p2pkh[25] = {OP_DUP, OP_HASH160, sizeof(hash)};
    uint8_t p2wpkh[22] = {OP_0, sizeof(hash)};
    btc_pubkey_get_hash160(&pubkey, hash);
    memcpy(p2pkh + 3, hash, sizeof(hash));
    p2pkh[23] = OP_EQUALVERIFY;
    p2pkh[24] = OP_CHECKSIG;
    memcpy(p2wpkh + 2, hash, sizeof(hash));
    const cstring script_code = {(char*)p2pkh, sizeof(p2pkh), sizeof(p2pkh)};
    const cstring redeem_script = {(char*)p2wpkh, sizeof(p2wpkh), sizeof(p2wpkh)};
    if (type == BTC_TX_SCRIPTHASH)
        btc_script_get_scripthash(&redeem_script, hash);

    /* a signature of the wrong key is never valid */
    if (expected_hash && memcmp(expected_hash, hash, sizeof(hash)) != 0)
        return BTC_SIGN_NO_KEY_MATCH;

    uint256 sighash;
    const bool is_segwit = expected_hash && type != BTC_TX_PUBKEYHASH;
    if (!btc_tx_sighash_internal(tx, is_segwit ? &script_code : script, inputindex, sighashtype, amount,
                                 is_segwit ? SIGVERSION_WITNESS_V0 : SIGVERSION_BASE, cache, sighash))
        return BTC_SIGN_SIGHASH_FAILED;

    uint8_t compact[64], der[MAX_ECDSA_SIG_SIZE];
    size_t compact_len = 0, der_len = sizeof(der) - 1;
    if (!btc_key_sign_hash_compact(privkey, sighash, compact, &compact_len) || compact_len != sizeof(compact) ||
        !btc_ecc_compact_to_der_normalized(compact, der, &der_len))
        return BTC_SIGN_FAILED;
    der[der_len++] = (uint8_t)sighashtype;

    if (expected_hash) {
        cstring* script_sig = cstr_new_sz(is_segwit ? 1 + sizeof(p2wpkh) : 2 + sizeof(der) + sizeof(pubkey.pubkey));
        vector* witness = vector_new(2, btc_tx_in_witness_stack_free_cb);
        bool ok = script_sig && witness;
        if (ok && type == BTC_TX_PUBKEYHASH) {
            ok = cstr_append_c(script_sig, (char)der_len) && cstr_append_buf(script_sig, der, der_len) &&
                 cstr_append_c(script_sig, BTC_ECKEY_COMPRESSED_LENGTH) &&
                 cstr_append_buf(script_sig, pubkey.pubkey, BTC_ECKEY_COMPRESSED_LENGTH);
        } else if (ok) {
            /* the script sig stays empty for P2WPKH */
            if (type == BTC_TX_SCRIPTHASH)
                ok = cstr_append_c(script_sig, sizeof(p2wpkh)) && cstr_append_cstr(script_sig, &redeem_script);
            ok = ok && witness_add(witness, der, der_len) && witness_add(witness, pubkey.pubkey, BTC_ECKEY_COMPRESSED_LENGTH);
        }
        if (!ok) {
            cstr_free(script_sig, true);
            if (witness)
                vector_free(witness, true);
            return BTC_SIGN_FAILED;
        }

        /* replace the old ones, an input can already have a signature */
        btc_tx_in* tx_in = vector_idx(tx->vin, inputindex);
        cstr_free(tx_in->script_sig, true);
        if (tx_in->witness_stack)
            vector_free(tx_in->witness_stack, true);
        tx_in->script_sig = script_sig;
        tx_in->witness_stack = witness;
    }

    if (sigcompact_out)
        memcpy(sigcompact_out, compact, sizeof(compact));
    if (sigder_out)
        memcpy(sigder_out, der, der_len);
    if (sigder_len_out)
        *sigder_len_out = (int)der_len;
    return expected_hash ? BTC_SIGN_OK : BTC_SIGN_UNKNOWN_SCRIPT_TYPE;
}

enum btc_tx_sign_result btc_tx_sign_input(btc_tx* tx_in_out, const cstring* script, uint64_t amount, const btc_key* privkey, int inputindex, int sighashtype, uint8_t* sigcompact_out, uint8_t* sigder_out, int* sigder_len_out)
{
    return sign_input(tx_in_out, script, amount, privkey, inputindex, sighashtype, true, NULL, sigcompact_out, sigder_out, sigder_len_out);
}

/* the checks that signing with the key and with a script have in common */
static enum btc_tx_sign_result check_taproot_input(const btc_tx* tx, const vector* spent_outputs, size_t index, const btc_key* key)
{
    if (!btc_tx_spent_outputs_are_complete(tx, spent_outputs))
        return BTC_SIGN_INVALID_TX_OR_SCRIPT;
    if (index >= tx->vin->len)
        return BTC_SIGN_INPUTINDEX_OUT_OF_RANGE;
    if (!btc_tx_taproot_output_key(vector_idx(spent_outputs, index)))
        return BTC_SIGN_UNKNOWN_SCRIPT_TYPE;
    return btc_privkey_is_valid(key) ? BTC_SIGN_OK : BTC_SIGN_INVALID_KEY;
}

/* returns a signature with 64 bytes, or 65 with the hash type, or NULL if it fails */
static cstring* schnorr_sign(const uint8_t* private_key, const uint256 hash, int sighashtype)
{
    uint8_t sig[65], aux_rand[32];
    const bool ok = btc_random_bytes(aux_rand, sizeof(aux_rand), 0) && btc_ecc_schnorr_sign(private_key, hash, aux_rand, sig);
    btc_mem_zero(aux_rand, sizeof(aux_rand));
    sig[64] = (uint8_t)sighashtype;
    return ok ? cstr_new_buf(sig, sighashtype == SIGHASH_DEFAULT ? 64 : 65) : NULL;
}

/* takes the ownership of the witness. The script sig of a witness program is empty */
static void set_witness(btc_tx_in* tx_in, vector* witness)
{
    if (tx_in->script_sig)
        cstr_resize(tx_in->script_sig, 0);
    if (tx_in->witness_stack)
        vector_free(tx_in->witness_stack, true);
    tx_in->witness_stack = witness;
}

enum btc_tx_sign_result btc_tx_sign_taproot_key(btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, const btc_key* key, const uint8_t* merkle_root, int sighashtype)
{
    uint256 hash;
    uint8_t tweaked[32], tweaked_pubkey[32];
    cstring* sig = NULL;
    enum btc_tx_sign_result res = check_taproot_input(tx, spent_outputs, index, key);
    if (res != BTC_SIGN_OK)
        return res;
    if (!btc_tx_sighash_taproot(tx, spent_outputs, cache, index, sighashtype, hash))
        return BTC_SIGN_SIGHASH_FAILED;

    res = BTC_SIGN_FAILED;
    if (btc_taproot_tweak_privkey(key->privkey, merkle_root, tweaked) && btc_ecc_get_xonly_pubkey(tweaked, tweaked_pubkey, NULL)) {
        /* only sign if this is the key of the output */
        if (memcmp(tweaked_pubkey, btc_tx_taproot_output_key(vector_idx(spent_outputs, index)), sizeof(tweaked_pubkey)) != 0)
            res = BTC_SIGN_NO_KEY_MATCH;
        else if ((sig = schnorr_sign(tweaked, hash, sighashtype)))
            res = BTC_SIGN_OK;
    }
    btc_mem_zero(tweaked, sizeof(tweaked));
    if (res != BTC_SIGN_OK)
        return res;

    vector* witness = vector_new(1, btc_tx_in_witness_stack_free_cb);
    vector_add(witness, sig);
    set_witness(vector_idx(tx->vin, index), witness);
    return BTC_SIGN_OK;
}

enum btc_tx_sign_result btc_tx_sign_tapscript(const btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, const btc_key* key, const uint256 leaf_hash, uint32_t codesep_pos, int sighashtype, cstring* signature)
{
    uint256 hash;
    cstr_resize(signature, 0);
    const enum btc_tx_sign_result res = check_taproot_input(tx, spent_outputs, index, key);
    if (res != BTC_SIGN_OK)
        return res;
    if (!btc_tx_sighash_tapscript(tx, spent_outputs, cache, index, sighashtype, leaf_hash, codesep_pos, hash))
        return BTC_SIGN_SIGHASH_FAILED;
    cstring* sig = schnorr_sign(key->privkey, hash, sighashtype);
    if (!sig)
        return BTC_SIGN_FAILED;
    cstr_append_cstr(signature, sig);
    cstr_free(sig, true);
    return BTC_SIGN_OK;
}

bool btc_tx_set_tapscript_witness(btc_tx* tx, const vector* spent_outputs, size_t index, const vector* stack, const cstring* script, const cstring* control_block)
{
    size_t i;
    if (!btc_tx_spent_outputs_are_complete(tx, spent_outputs) || index >= tx->vin->len)
        return false;
    const uint8_t* output_key = btc_tx_taproot_output_key(vector_idx(spent_outputs, index));
    if (!output_key || !btc_taproot_verify_control_block(output_key, control_block, script))
        return false;
    for (i = 0; stack && i < stack->len; i++)
        if (!vector_idx(stack, i))
            return false;

    /* copy first: the items can be those of the old witness */
    vector* witness = vector_new(i + 2, btc_tx_in_witness_stack_free_cb);
    for (i = 0; stack && i < stack->len; i++)
        vector_add(witness, cstr_new_cstr(vector_idx(stack, i)));
    vector_add(witness, cstr_new_cstr(script));
    vector_add(witness, cstr_new_cstr(control_block));
    set_witness(vector_idx(tx->vin, index), witness);
    return true;
}

enum btc_tx_sign_result btc_tx_sign_input_prevouts(btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, const btc_key* key, int sighashtype)
{
    if (!btc_tx_spent_outputs_are_complete(tx, spent_outputs))
        return BTC_SIGN_INVALID_TX_OR_SCRIPT;
    if (index >= tx->vin->len || index > INT_MAX)
        return BTC_SIGN_INPUTINDEX_OUT_OF_RANGE;
    const btc_tx_out* spent = vector_idx(spent_outputs, index);
    if (btc_tx_taproot_output_key(spent))
        return btc_tx_sign_taproot_key(tx, spent_outputs, cache, index, key, NULL, sighashtype);
    /* only Taproot has SIGHASH_DEFAULT, which means the same as SIGHASH_ALL */
    return sign_input(tx, spent->script_pubkey, (uint64_t)spent->value, key, (int)index, sighashtype == SIGHASH_DEFAULT ? SIGHASH_ALL : sighashtype, false, cache, NULL, NULL, NULL);
}
