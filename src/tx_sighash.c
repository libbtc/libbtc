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

/* The hashes that a signature commits to: the original one, SegWit version 0 (BIP143), and Taproot (BIP341, BIP342) */

#include <btc/tx.h>

#include <string.h>

#include <btc/hash.h>
#include <btc/serialize.h>
#include <btc/sha2.h>

#include "serialize_internal.h"
#include "tx_internal.h"

static void sha256_update_outpoint(btc_sha256_ctx* ctx, const btc_tx_in* tx_in)
{
    btc_sha256_update(ctx, tx_in->prevout.hash, sizeof(tx_in->prevout.hash));
    btc_sha256_update_le(ctx, tx_in->prevout.n, 4);
}

static void sha256_update_output(btc_sha256_ctx* ctx, const btc_tx_out* tx_out)
{
    btc_sha256_update_le(ctx, (uint64_t)tx_out->value, 8);
    btc_sha256_update_varstr(ctx, tx_out->script_pubkey);
}

/* The next three hashes are the same for all inputs. BIP341 signs them like this,
   and BIP143 signs their SHA256, which is the double SHA256 of the data. */
static void sha256_prevouts(const btc_tx* tx, uint256 hash)
{
    btc_sha256_ctx ctx;
    btc_sha256_init(&ctx);
    for (size_t i = 0; i < tx->vin->len; i++)
        sha256_update_outpoint(&ctx, vector_idx(tx->vin, i));
    btc_sha256_final(&ctx, hash);
}

static void sha256_sequences(const btc_tx* tx, uint256 hash)
{
    btc_sha256_ctx ctx;
    btc_sha256_init(&ctx);
    for (size_t i = 0; i < tx->vin->len; i++) {
        const btc_tx_in* tx_in = vector_idx(tx->vin, i);
        btc_sha256_update_le(&ctx, tx_in->sequence, 4);
    }
    btc_sha256_final(&ctx, hash);
}

static void sha256_outputs(const btc_tx* tx, uint256 hash)
{
    btc_sha256_ctx ctx;
    btc_sha256_init(&ctx);
    for (size_t i = 0; i < tx->vout->len; i++)
        sha256_update_output(&ctx, vector_idx(tx->vout, i));
    btc_sha256_final(&ctx, hash);
}

/* the hash of BIP143, for inputs that spend a witness program of version 0. cache may be NULL */
static void sighash_witness_v0(const btc_tx* tx, const cstring* script_code, size_t index, int hashtype, uint64_t amount, const btc_tx_sighash_cache* cache, uint256 hash)
{
    const btc_tx_in* tx_in = vector_idx(tx->vin, index);
    const int base_type = hashtype & 0x1f;
    const bool all_inputs = !(hashtype & SIGHASH_ANYONECANPAY);
    const bool all_outputs = base_type != SIGHASH_SINGLE && base_type != SIGHASH_NONE;
    btc_sha256_ctx ctx;
    /* hashes that the signature doesn't commit to stay zero */
    uint256 prevouts = {0}, sequences = {0}, outputs = {0};

    if (all_inputs) {
        if (!cache)
            sha256_prevouts(tx, prevouts);
        btc_sha256_raw(cache ? cache->prevouts : prevouts, sizeof(uint256), prevouts);
    }
    if (all_inputs && all_outputs) {
        if (!cache)
            sha256_sequences(tx, sequences);
        btc_sha256_raw(cache ? cache->sequences : sequences, sizeof(uint256), sequences);
    }
    if (all_outputs) {
        if (!cache)
            sha256_outputs(tx, outputs);
        btc_sha256_raw(cache ? cache->outputs : outputs, sizeof(uint256), outputs);
    } else if (base_type == SIGHASH_SINGLE && index < tx->vout->len) {
        btc_sha256_init(&ctx);
        sha256_update_output(&ctx, vector_idx(tx->vout, index));
        btc_sha256_final(&ctx, outputs);
        btc_sha256_raw(outputs, sizeof(uint256), outputs);
    }

    btc_sha256_init(&ctx);
    btc_sha256_update_le(&ctx, (uint32_t)tx->version, 4);
    btc_sha256_update(&ctx, prevouts, sizeof(prevouts));
    btc_sha256_update(&ctx, sequences, sizeof(sequences));
    sha256_update_outpoint(&ctx, tx_in);
    btc_sha256_update_varstr(&ctx, script_code);
    btc_sha256_update_le(&ctx, amount, 8);
    btc_sha256_update_le(&ctx, tx_in->sequence, 4);
    btc_sha256_update(&ctx, outputs, sizeof(outputs));
    btc_sha256_update_le(&ctx, tx->locktime, 4);
    btc_sha256_update_le(&ctx, (uint32_t)hashtype, 4);
    btc_sha256_final(&ctx, hash);
    btc_sha256_raw(hash, sizeof(uint256), hash);
}

/* The hash for inputs without a witness. It is the hash of the serialized transaction after some changes:
   only the signed input has a script (the one of the spent output), and what the signature doesn't commit
   to is left out or blank.

   This repeats the order of the fields in btc_tx_serialize on purpose. Changing a copy of the transaction
   and serializing that would avoid it, but every input that gets signed needs this hash. For a transaction
   with 100 inputs, hashing the fields directly is 5 times faster than a full copy and needs 56 bytes of heap
   instead of 25 KB. Even a copy that shares all scripts takes 1.6 times as long and needs 16 KB. */
static bool sighash_legacy(const btc_tx* tx, const cstring* script_code, size_t index, int hashtype, uint256 hash)
{
    const int base_type = hashtype & 0x1f;
    const bool all_outputs = base_type != SIGHASH_SINGLE && base_type != SIGHASH_NONE;
    const bool only_this_input = (hashtype & SIGHASH_ANYONECANPAY) != 0;
    const size_t first_input = only_this_input ? index : 0;
    const size_t end_input = only_this_input ? index + 1 : tx->vin->len;
    static const btc_tx_out blank = {-1, NULL};
    size_t outputs = tx->vout->len;
    btc_sha256_ctx ctx;

    if (base_type == SIGHASH_NONE) {
        outputs = 0;
    } else if (base_type == SIGHASH_SINGLE) {
        /* the output with the same index as the input has to exist, and the ones after it are left out */
        if (index >= outputs)
            return false;
        outputs = index + 1;
    }

    cstring* clean_script = cstr_new_sz(script_code->len);
    if (script_code->len > 0 && !btc_script_copy_without_op_codeseparator(script_code, clean_script)) {
        /* malformed scripts can't be spent, don't sign for them */
        cstr_free(clean_script, true);
        return false;
    }

    btc_sha256_init(&ctx);
    btc_sha256_update_le(&ctx, (uint32_t)tx->version, 4);
    btc_sha256_update_varlen(&ctx, (uint32_t)(end_input - first_input));
    for (size_t i = first_input; i < end_input; i++) {
        const btc_tx_in* tx_in = vector_idx(tx->vin, i);
        sha256_update_outpoint(&ctx, tx_in);
        btc_sha256_update_varstr(&ctx, i == index ? clean_script : NULL);
        /* if not all outputs are signed, the others can update their inputs at will */
        btc_sha256_update_le(&ctx, i == index || all_outputs ? tx_in->sequence : 0, 4);
    }
    btc_sha256_update_varlen(&ctx, (uint32_t)outputs);
    for (size_t i = 0; i < outputs; i++)
        sha256_update_output(&ctx, i == index || all_outputs ? vector_idx(tx->vout, i) : &blank);
    btc_sha256_update_le(&ctx, tx->locktime, 4);
    btc_sha256_update_le(&ctx, (uint32_t)hashtype, 4);
    btc_sha256_final(&ctx, hash);
    btc_sha256_raw(hash, sizeof(uint256), hash);

    cstr_free(clean_script, true);
    return true;
}

bool btc_tx_sighash_internal(const btc_tx* tx_to, const cstring* fromPubKey, unsigned int in_num, int hashtype, const uint64_t amount, const enum btc_sig_version sigversion, const btc_tx_sighash_cache* cache, uint256 hash)
{
    btc_hash_clear(hash);
    /* SIGHASH_DEFAULT only exists for Taproot. Here it would be another hash than the one for SIGHASH_ALL,
       and nodes don't relay such a signature */
    if (hashtype == SIGHASH_DEFAULT || !tx_to->vin || !tx_to->vout || in_num >= tx_to->vin->len)
        return false;

    if (sigversion == SIGVERSION_WITNESS_V0) {
        sighash_witness_v0(tx_to, fromPubKey, in_num, hashtype, amount, cache, hash);
        return true;
    }
    return sighash_legacy(tx_to, fromPubKey, in_num, hashtype, hash);
}

bool btc_tx_sighash(const btc_tx* tx_to, const cstring* fromPubKey, unsigned int in_num, int hashtype, const uint64_t amount, const enum btc_sig_version sigversion, uint256 hash)
{
    return btc_tx_sighash_internal(tx_to, fromPubKey, in_num, hashtype, amount, sigversion, NULL, hash);
}

bool btc_tx_spent_outputs_are_complete(const btc_tx* tx, const vector* spent_outputs)
{
    if (!tx || !tx->vin || !tx->vout || !spent_outputs || spent_outputs->len != tx->vin->len)
        return false;
    for (size_t i = 0; i < spent_outputs->len; i++) {
        const btc_tx_out* spent = vector_idx(spent_outputs, i);
        if (!spent || !spent->script_pubkey)
            return false;
    }
    return true;
}

bool btc_tx_sighash_cache_init(btc_tx_sighash_cache* cache, const btc_tx* tx, const vector* spent_outputs)
{
    btc_sha256_ctx amounts, script_pubkeys;

    if (!btc_tx_spent_outputs_are_complete(tx, spent_outputs)) {
        memset(cache, 0, sizeof(*cache));
        return false;
    }

    btc_sha256_init(&amounts);
    btc_sha256_init(&script_pubkeys);
    for (size_t i = 0; i < spent_outputs->len; i++) {
        const btc_tx_out* spent = vector_idx(spent_outputs, i);
        btc_sha256_update_le(&amounts, (uint64_t)spent->value, 8);
        btc_sha256_update_varstr(&script_pubkeys, spent->script_pubkey);
    }
    sha256_prevouts(tx, cache->prevouts);
    btc_sha256_final(&amounts, cache->amounts);
    btc_sha256_final(&script_pubkeys, cache->script_pubkeys);
    sha256_sequences(tx, cache->sequences);
    sha256_outputs(tx, cache->outputs);
    return true;
}

const uint8_t* btc_tx_taproot_output_key(const btc_tx_out* tx_out)
{
    const cstring* script = tx_out ? tx_out->script_pubkey : NULL;
    if (!script || script->len != 34 || (uint8_t)script->str[0] != OP_1 || script->str[1] != 32)
        return NULL;
    return (const uint8_t*)script->str + 2;
}

/* leaf_hash is NULL for the key path */
static bool sighash_taproot(const btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, int hashtype, const uint8_t* leaf_hash, uint32_t codesep_pos, uint256 hash)
{
    const int base_type = hashtype & ~SIGHASH_ANYONECANPAY;
    const bool anyone_can_pay = hashtype != base_type;
    btc_tx_sighash_cache own_cache;
    btc_sha256_ctx ctx;

    btc_hash_clear(hash);
    if (hashtype != SIGHASH_DEFAULT && base_type != SIGHASH_ALL && base_type != SIGHASH_NONE && base_type != SIGHASH_SINGLE)
        return false;
    if (!cache) {
        if (!btc_tx_sighash_cache_init(&own_cache, tx, spent_outputs))
            return false;
        cache = &own_cache;
    }
    /* with a cache, only the parts that are used here are checked, to not check all outputs for each input */
    if (!tx || !tx->vin || !tx->vout || !spent_outputs || spent_outputs->len != tx->vin->len || index >= tx->vin->len)
        return false;
    const btc_tx_in* tx_in = vector_idx(tx->vin, index);
    const btc_tx_out* spent = vector_idx(spent_outputs, index);
    if (!btc_tx_taproot_output_key(spent) || (base_type == SIGHASH_SINGLE && index >= tx->vout->len))
        return false;

    btc_sha256_init_tagged(&ctx, "TapSighash");
    btc_sha256_update_le(&ctx, 0, 1); /* epoch */
    btc_sha256_update_le(&ctx, (uint64_t)hashtype, 1);
    btc_sha256_update_le(&ctx, (uint32_t)tx->version, 4);
    btc_sha256_update_le(&ctx, tx->locktime, 4);
    if (!anyone_can_pay) {
        btc_sha256_update(&ctx, cache->prevouts, sizeof(cache->prevouts));
        btc_sha256_update(&ctx, cache->amounts, sizeof(cache->amounts));
        btc_sha256_update(&ctx, cache->script_pubkeys, sizeof(cache->script_pubkeys));
        btc_sha256_update(&ctx, cache->sequences, sizeof(cache->sequences));
    }
    if (base_type == SIGHASH_DEFAULT || base_type == SIGHASH_ALL)
        btc_sha256_update(&ctx, cache->outputs, sizeof(cache->outputs));
    btc_sha256_update_le(&ctx, leaf_hash ? 2 : 0, 1); /* spend type, the lowest bit is for an annex */
    if (anyone_can_pay) {
        sha256_update_outpoint(&ctx, tx_in);
        sha256_update_output(&ctx, spent);
        btc_sha256_update_le(&ctx, tx_in->sequence, 4);
    } else {
        btc_sha256_update_le(&ctx, index, 4);
    }
    if (base_type == SIGHASH_SINGLE) {
        btc_sha256_ctx single;
        uint256 single_hash;
        btc_sha256_init(&single);
        sha256_update_output(&single, vector_idx(tx->vout, index));
        btc_sha256_final(&single, single_hash);
        btc_sha256_update(&ctx, single_hash, sizeof(single_hash));
    }
    if (leaf_hash) {
        btc_sha256_update(&ctx, leaf_hash, BTC_HASH_LENGTH);
        btc_sha256_update_le(&ctx, 0, 1); /* key version */
        btc_sha256_update_le(&ctx, codesep_pos, 4);
    }
    btc_sha256_final(&ctx, hash);
    return true;
}

bool btc_tx_sighash_taproot(const btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, int hashtype, uint256 hash)
{
    return sighash_taproot(tx, spent_outputs, cache, index, hashtype, NULL, 0, hash);
}

bool btc_tx_sighash_tapscript(const btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, int hashtype, const uint256 leaf_hash, uint32_t codesep_pos, uint256 hash)
{
    uint256 leaf;
    if (!leaf_hash) {
        /* not a key path hash by accident */
        btc_hash_clear(hash);
        return false;
    }
    /* hash can be the same buffer */
    memcpy(leaf, leaf_hash, sizeof(leaf));
    return sighash_taproot(tx, spent_outputs, cache, index, hashtype, leaf, codesep_pos, hash);
}
