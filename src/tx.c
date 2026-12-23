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

#include <inttypes.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <btc/base58.h>
#include <btc/ecc.h>
#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/random.h>
#include <btc/segwit_addr.h>
#include <btc/serialize.h>
#include <btc/sha2.h>
#include <btc/taproot.h>
#include <btc/tx.h>
#include <btc/utils.h>

void btc_tx_in_free(btc_tx_in* tx_in)
{
    if (!tx_in)
        return;

    memset(&tx_in->prevout.hash, 0, sizeof(tx_in->prevout.hash));
    tx_in->prevout.n = 0;

    if (tx_in->script_sig) {
        cstr_free(tx_in->script_sig, true);
        tx_in->script_sig = NULL;
    }

    if (tx_in->witness_stack) {
        vector_free(tx_in->witness_stack, true);
        tx_in->witness_stack = NULL;
    }

    memset(tx_in, 0, sizeof(*tx_in));
    btc_free(tx_in);
}

// callback for vector free function
void btc_tx_in_free_cb(void* data)
{
    if (!data)
        return;

    btc_tx_in* tx_in = data;
    btc_tx_in_free(tx_in);
}

void btc_tx_in_witness_stack_free_cb(void* data)
{
    if (!data)
        return;

    cstring* stack_item = data;
    cstr_free(stack_item, true);
}

btc_tx_in* btc_tx_in_new(void)
{
    btc_tx_in* tx_in;
    tx_in = btc_calloc(1, sizeof(*tx_in));
    memset(&tx_in->prevout, 0, sizeof(tx_in->prevout));
    tx_in->sequence = UINT32_MAX;

    tx_in->witness_stack = vector_new(0, btc_tx_in_witness_stack_free_cb); /* legacy inputs never fill it */
    return tx_in;
}

void btc_tx_out_free(btc_tx_out* tx_out)
{
    if (!tx_out)
        return;
    tx_out->value = 0;

    if (tx_out->script_pubkey) {
        cstr_free(tx_out->script_pubkey, true);
        tx_out->script_pubkey = NULL;
    }

    memset(tx_out, 0, sizeof(*tx_out));
    btc_free(tx_out);
}

void btc_tx_out_free_cb(void* data)
{
    if (!data)
        return;

    btc_tx_out* tx_out = data;
    btc_tx_out_free(tx_out);
}

btc_tx_out* btc_tx_out_new(void)
{
    btc_tx_out* tx_out;
    tx_out = btc_calloc(1, sizeof(*tx_out));

    return tx_out;
}

void btc_tx_free(btc_tx* tx)
{
    if (!tx)
        return;

    if (tx->vin)
        vector_free(tx->vin, true);

    if (tx->vout)
        vector_free(tx->vout, true);

    btc_free(tx);
}

btc_tx* btc_tx_new(void)
{
    btc_tx* tx;
    tx = btc_calloc(1, sizeof(*tx));
    tx->vin = vector_new(8, btc_tx_in_free_cb);
    tx->vout = vector_new(8, btc_tx_out_free_cb);
    tx->version = 1;
    tx->locktime = 0;
    return tx;
}

bool btc_tx_in_deserialize(btc_tx_in* tx_in, struct const_buffer* buf)
{
    if (!deser_u256(tx_in->prevout.hash, buf))
        return false;
    if (!deser_u32(&tx_in->prevout.n, buf))
        return false;
    if (!deser_varstr(&tx_in->script_sig, buf))
        return false;
    if (!deser_u32(&tx_in->sequence, buf))
        return false;
    return true;
}

bool btc_tx_out_deserialize(btc_tx_out* tx_out, struct const_buffer* buf)
{
    if (!deser_s64(&tx_out->value, buf))
        return false;
    if (!deser_varstr(&tx_out->script_pubkey, buf))
        return false;
    return true;
}

/* smallest possible serialized size of an input (outpoint, empty script, sequence)
   and of an output (value, empty script) */
enum {
    BTC_TX_IN_MIN_SIZE = 32 + 4 + 1 + 4,
    BTC_TX_OUT_MIN_SIZE = 8 + 1,
};

static bool btc_tx_deserialize_witness(btc_tx_in* tx_in, struct const_buffer* buf)
{
    uint32_t vlen;
    if (!deser_varlen(&vlen, buf))
        return false;

    /* each item needs at least one byte for its length */
    if (vlen > buf->len)
        return false;

    for (uint32_t i = 0; i < vlen; i++) {
        cstring* witness_item = NULL;
        if (!deser_varstr(&witness_item, buf))
            return false;
        vector_add(tx_in->witness_stack, witness_item); // vector is responsible for freeing the items memory
    }
    return true;
}

int btc_tx_deserialize(const unsigned char* tx_serialized, size_t inlen, btc_tx* tx, size_t* consumed_length, bool allow_witness)
{
    struct const_buffer buf = {tx_serialized, inlen};
    if (consumed_length)
        *consumed_length = 0;

    // tx needs to be initialized
    if (!deser_s32(&tx->version, &buf))
        return false;

    uint32_t vlen;
    if (!deser_varlen(&vlen, &buf))
        return false;

    uint8_t flags = 0;
    bool has_vout = true;
    if (vlen == 0 && allow_witness) {
        /* We read a dummy or an empty vin. */
        if (!deser_bytes(&flags, &buf, 1))
            return false;
        if (flags != 0) {
            // contains witness, deser the vin len
            if (!deser_varlen(&vlen, &buf))
                return false;
        } else {
            // empty vin, the byte we just read was the length of an empty vout
            has_vout = false;
        }
    }

    /* don't allocate memory for elements that can't be part of the buffer */
    if (vlen > buf.len / BTC_TX_IN_MIN_SIZE)
        return false;

    uint32_t i;
    for (i = 0; i < vlen; i++) {
        btc_tx_in* tx_in = btc_tx_in_new();

        if (!btc_tx_in_deserialize(tx_in, &buf)) {
            btc_tx_in_free(tx_in);
            return false;
        } else {
            vector_add(tx->vin, tx_in);
        }
    }

    if (has_vout) {
        if (!deser_varlen(&vlen, &buf))
            return false;
        if (vlen > buf.len / BTC_TX_OUT_MIN_SIZE)
            return false;
        for (i = 0; i < vlen; i++) {
            btc_tx_out* tx_out = btc_tx_out_new();

            if (!btc_tx_out_deserialize(tx_out, &buf)) {
                btc_tx_out_free(tx_out);
                return false;
            } else {
                vector_add(tx->vout, tx_out);
            }
        }
    }

    if (flags & 1) {
        /* The witness flag is present, and we support witnesses. */
        flags ^= 1;
        for (size_t j = 0; j < tx->vin->len; j++) {
            if (!btc_tx_deserialize_witness(vector_idx(tx->vin, j), &buf))
                return false;
        }
        if (!btc_tx_has_witness(tx)) {
            /* It's illegal to encode witnesses when all witness stacks are empty. */
            return false;
        }
    }
    if (flags) {
        /* Unknown flag in the serialization */
        return false;
    }

    if (!deser_u32(&tx->locktime, &buf))
        return false;

    if (consumed_length)
        *consumed_length = inlen - buf.len;
    return true;
}

void btc_tx_in_serialize(cstring* s, const btc_tx_in* tx_in)
{
    ser_u256(s, tx_in->prevout.hash);
    ser_u32(s, tx_in->prevout.n);
    ser_varstr(s, tx_in->script_sig);
    ser_u32(s, tx_in->sequence);
}

void btc_tx_out_serialize(cstring* s, const btc_tx_out* tx_out)
{
    ser_s64(s, tx_out->value);
    ser_varstr(s, tx_out->script_pubkey);
}

bool btc_tx_has_witness(const btc_tx* tx)
{
    if (!tx->vin)
        return false;

    for (size_t i = 0; i < tx->vin->len; i++) {
        btc_tx_in* tx_in = vector_idx(tx->vin, i);
        if (tx_in->witness_stack != NULL && tx_in->witness_stack->len > 0) {
            return true;
        }
    }
    return false;
}

void btc_tx_serialize(cstring* s, const btc_tx* tx, bool allow_witness)
{
    ser_s32(s, tx->version);
    uint8_t flags = 0;
    // Consistency check
    if (allow_witness) {
        /* Check whether witnesses need to be serialized. */
        if (btc_tx_has_witness(tx)) {
            flags |= 1;
        }
    }
    if (flags) {
        /* Use extended format in case witnesses are to be serialized. */
        uint8_t dummy = 0;
        ser_bytes(s, &dummy, 1);
        ser_bytes(s, &flags, 1);
    }

    ser_varlen(s, tx->vin ? tx->vin->len : 0);

    unsigned int i;
    if (tx->vin) {
        for (i = 0; i < tx->vin->len; i++) {
            btc_tx_in* tx_in;

            tx_in = vector_idx(tx->vin, i);
            btc_tx_in_serialize(s, tx_in);
        }
    }

    ser_varlen(s, tx->vout ? tx->vout->len : 0);

    if (tx->vout) {
        for (i = 0; i < tx->vout->len; i++) {
            btc_tx_out* tx_out;

            tx_out = vector_idx(tx->vout, i);
            btc_tx_out_serialize(s, tx_out);
        }
    }

    if (flags & 1) {
        // serialize the witness stack
        if (tx->vin) {
            for (i = 0; i < tx->vin->len; i++) {
                btc_tx_in* tx_in;
                tx_in = vector_idx(tx->vin, i);
                /* every input needs a witness stack size, also if there is no stack */
                size_t stack_len = tx_in->witness_stack ? tx_in->witness_stack->len : 0;
                ser_varlen(s, stack_len);
                for (size_t j = 0; j < stack_len; j++) {
                    cstring* item = vector_idx(tx_in->witness_stack, j);
                    ser_varstr(s, item);
                }
            }
        }
    }

    ser_u32(s, tx->locktime);
}

void btc_tx_hash(const btc_tx* tx, uint256 hashout)
{
    cstring* txser = cstr_new_sz(1024);
    btc_tx_serialize(txser, tx, false);

    btc_hash((const uint8_t*)txser->str, txser->len, hashout);
    cstr_free(txser, true);
}

void btc_tx_in_copy(btc_tx_in* dest, const btc_tx_in* src)
{
    memcpy(&dest->prevout, &src->prevout, sizeof(dest->prevout));
    dest->sequence = src->sequence;

    if (!src->script_sig)
        dest->script_sig = NULL;
    else {
        dest->script_sig = cstr_new_sz(src->script_sig->len);
        cstr_append_buf(dest->script_sig,
                        src->script_sig->str,
                        src->script_sig->len);
    }

    if (!src->witness_stack)
        dest->witness_stack = NULL;
    else {
        dest->witness_stack = vector_new(src->witness_stack->len, btc_tx_in_witness_stack_free_cb);
        for (unsigned int i = 0; i < src->witness_stack->len; i++) {
            cstring* witness_item = vector_idx(src->witness_stack, i);
            cstring* item_cpy = cstr_new_cstr(witness_item);
            vector_add(dest->witness_stack, item_cpy);
        }
    }
}

void btc_tx_out_copy(btc_tx_out* dest, const btc_tx_out* src)
{
    dest->value = src->value;

    if (!src->script_pubkey)
        dest->script_pubkey = NULL;
    else {
        dest->script_pubkey = cstr_new_sz(src->script_pubkey->len);
        cstr_append_buf(dest->script_pubkey,
                        src->script_pubkey->str,
                        src->script_pubkey->len);
    }
}

void btc_tx_copy(btc_tx* dest, const btc_tx* src)
{
    if (dest == src)
        return;

    dest->version = src->version;
    dest->locktime = src->locktime;

    if (dest->vin) {
        vector_free(dest->vin, true);
        dest->vin = NULL;
    }
    if (dest->vout) {
        vector_free(dest->vout, true);
        dest->vout = NULL;
    }

    if (src->vin) {
        unsigned int i;

        dest->vin = vector_new(src->vin->len, btc_tx_in_free_cb);

        for (i = 0; i < src->vin->len; i++) {
            btc_tx_in *tx_in_old, *tx_in_new;

            tx_in_old = vector_idx(src->vin, i);
            tx_in_new = btc_calloc(1, sizeof(*tx_in_new));
            btc_tx_in_copy(tx_in_new, tx_in_old);
            vector_add(dest->vin, tx_in_new);
        }
    }

    if (src->vout) {
        unsigned int i;

        dest->vout = vector_new(src->vout->len,
                                btc_tx_out_free_cb);

        for (i = 0; i < src->vout->len; i++) {
            btc_tx_out *tx_out_old, *tx_out_new;

            tx_out_old = vector_idx(src->vout, i);
            tx_out_new = btc_calloc(1, sizeof(*tx_out_new));
            btc_tx_out_copy(tx_out_new, tx_out_old);
            vector_add(dest->vout, tx_out_new);
        }
    }
}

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
    if (script_code->len > 0 && !btc_script_copy_without_op_codeseperator(script_code, clean_script)) {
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

/* cache (may be NULL) is only used for SIGVERSION_WITNESS_V0 */
static bool sighash(const btc_tx* tx_to, const cstring* fromPubKey, unsigned int in_num, int hashtype, const uint64_t amount, const enum btc_sig_version sigversion, const btc_tx_sighash_cache* cache, uint256 hash)
{
    if (!tx_to->vin || !tx_to->vout || in_num >= tx_to->vin->len)
        return false;

    if (sigversion == SIGVERSION_WITNESS_V0) {
        sighash_witness_v0(tx_to, fromPubKey, in_num, hashtype, amount, cache, hash);
        return true;
    }
    return sighash_legacy(tx_to, fromPubKey, in_num, hashtype, hash);
}

bool btc_tx_sighash(const btc_tx* tx_to, const cstring* fromPubKey, unsigned int in_num, int hashtype, const uint64_t amount, const enum btc_sig_version sigversion, uint256 hash)
{
    return sighash(tx_to, fromPubKey, in_num, hashtype, amount, sigversion, NULL, hash);
}

/* Taproot (BIP341) commits to all spent outputs, so there must be one for each input */
static bool spent_outputs_are_complete(const btc_tx* tx, const vector* spent_outputs)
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

    if (!spent_outputs_are_complete(tx, spent_outputs)) {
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

/* returns the output key (32 bytes) of a P2TR output, or NULL */
static const uint8_t* taproot_output_key(const btc_tx_out* tx_out)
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
    if (!taproot_output_key(spent) || (base_type == SIGHASH_SINGLE && index >= tx->vout->len))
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

bool btc_tx_add_data_out(btc_tx* tx, const int64_t amount, const uint8_t* data, const size_t datalen)
{
    if (datalen > 80 || amount < 0)
        return false;

    btc_tx_out* tx_out = btc_tx_out_new();

    tx_out->script_pubkey = cstr_new_sz(datalen + 3); /* OP_RETURN, up to 2 bytes for the push */
    btc_script_append_op(tx_out->script_pubkey, OP_RETURN);
    btc_script_append_pushdata(tx_out->script_pubkey, (unsigned char*)data, datalen);

    tx_out->value = amount;

    vector_add(tx->vout, tx_out);

    return true;
}

bool btc_tx_add_puzzle_out(btc_tx* tx, const int64_t amount, const uint8_t* puzzle, const size_t puzzlelen)
{
    /* OP_HASH256 results in 32 bytes, anything else could never be spent */
    if (puzzlelen != BTC_HASH_LENGTH || amount < 0)
        return false;

    btc_tx_out* tx_out = btc_tx_out_new();

    tx_out->script_pubkey = cstr_new_sz(puzzlelen + 3); /* OP_HASH256, push, OP_EQUAL */
    btc_script_append_op(tx_out->script_pubkey, OP_HASH256);
    btc_script_append_pushdata(tx_out->script_pubkey, (unsigned char*)puzzle, puzzlelen);
    btc_script_append_op(tx_out->script_pubkey, OP_EQUAL);
    tx_out->value = amount;

    vector_add(tx->vout, tx_out);

    return true;
}

bool btc_tx_add_address_out(btc_tx* tx, const btc_chainparams* chain, int64_t amount, const char* address)
{
    if (!address || amount < 0)
        return false;

    /* base58: version byte + hash160, other lengths are not an address
       (btc_base58_decode_check includes the 4 checksum bytes in the length) */
    uint8_t buf[128];
    if (btc_base58_decode_check(address, buf, sizeof(buf)) == 1 + sizeof(uint160) + 4) {
        if (buf[0] == chain->b58prefix_pubkey_address)
            return btc_tx_add_p2pkh_hash160_out(tx, amount, &buf[1]);
        if (buf[0] == chain->b58prefix_script_address)
            return btc_tx_add_p2sh_hash160_out(tx, amount, &buf[1]);
        return false;
    }

    /* bech32 (witness version 0) or bech32m (version 1-16) */
    int version = 0;
    uint8_t program[40] = {0};
    size_t programlen = 0;
    if (btc_segwit_addr_decode(&version, program, &programlen, chain->bech32_hrp, address) != 1)
        return false;

    btc_tx_out* tx_out = btc_tx_out_new();
    tx_out->script_pubkey = cstr_new_sz(programlen + 2); /* version and push */
    if (!btc_script_build_witnessprogram(tx_out->script_pubkey, version, program, programlen)) {
        btc_tx_out_free(tx_out);
        return false;
    }
    tx_out->value = amount;
    vector_add(tx->vout, tx_out);
    return true;
}

bool btc_tx_add_p2pkh_hash160_out(btc_tx* tx, int64_t amount, uint160 hash160)
{
    if (amount < 0)
        return false;

    btc_tx_out* tx_out = btc_tx_out_new();

    tx_out->script_pubkey = cstr_new_sz(sizeof(uint160) + 5); /* four opcodes and the push */
    btc_script_build_p2pkh(tx_out->script_pubkey, hash160);

    tx_out->value = amount;

    vector_add(tx->vout, tx_out);

    return true;
}

bool btc_tx_add_p2sh_hash160_out(btc_tx* tx, int64_t amount, uint160 hash160)
{
    if (amount < 0)
        return false;

    btc_tx_out* tx_out = btc_tx_out_new();

    tx_out->script_pubkey = cstr_new_sz(sizeof(uint160) + 3); /* two opcodes and the push */
    btc_script_build_p2sh(tx_out->script_pubkey, hash160);

    tx_out->value = amount;

    vector_add(tx->vout, tx_out);

    return true;
}

bool btc_tx_add_p2pkh_out(btc_tx* tx, int64_t amount, const btc_pubkey* pubkey)
{
    uint160 hash160;
    btc_pubkey_get_hash160(pubkey, hash160);
    return btc_tx_add_p2pkh_hash160_out(tx, amount, hash160);
}

bool btc_tx_outpoint_is_null(btc_tx_outpoint* tx)
{
    return btc_hash_is_empty(tx->hash) && tx->n == UINT32_MAX;
}

bool btc_tx_is_coinbase(btc_tx* tx)
{
    if (tx->vin && tx->vin->len == 1) {
        btc_tx_in* vin = vector_idx(tx->vin, 0);

        return btc_tx_outpoint_is_null(&vin->prevout);
    }
    return false;
}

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
    return "UNKOWN";
}

/* maximal size of a DER encoded signature (without hashtype) */
#define BTC_TX_MAX_DER_SIG_SIZE 72

/* any_script: also sign if the key doesn't match or if the type of the script is unknown, see btc_tx_sign_input
   cache may be NULL */
static enum btc_tx_sign_result sign_input(btc_tx* tx_in_out, const cstring* script, uint64_t amount, const btc_key* privkey, int inputindex, int sighashtype, bool any_script, const btc_tx_sighash_cache* cache, uint8_t* sigcompact_out, uint8_t* sigder_out, int* sigder_len_out)
{
    if (!tx_in_out || !tx_in_out->vin || !script) {
        return BTC_SIGN_INVALID_TX_OR_SCRIPT;
    }
    // the signature only has room for one byte, and undefined types are not relayed by the network
    const int base_type = sighashtype & ~SIGHASH_ANYONECANPAY;
    if (base_type != SIGHASH_ALL && base_type != SIGHASH_NONE && base_type != SIGHASH_SINGLE) {
        return BTC_SIGN_SIGHASH_FAILED;
    }
    if (inputindex < 0 || (size_t)inputindex >= tx_in_out->vin->len) {
        return BTC_SIGN_INPUTINDEX_OUT_OF_RANGE;
    }
    if (!btc_privkey_is_valid(privkey)) {
        return BTC_SIGN_INVALID_KEY;
    }
    // calculate pubkey
    btc_pubkey pubkey;
    btc_pubkey_init(&pubkey);
    if (!btc_pubkey_from_key(privkey, &pubkey) || !btc_pubkey_is_valid(&pubkey)) {
        return BTC_SIGN_INVALID_KEY;
    }
    enum btc_tx_sign_result res = BTC_SIGN_OK;

    cstring* script_sign = cstr_new_cstr(script); // copy the script because we may modify it
    btc_tx_in* tx_in = vector_idx(tx_in_out->vin, inputindex);
    vector* script_pushes = vector_new(1, btc_free);

    cstring* witness_set_scriptsig = NULL; // required in order to set the P2SH-P2WPKH scriptSig
    enum btc_tx_out_type type = btc_script_classify(script, script_pushes);
    enum btc_sig_version sig_version = SIGVERSION_BASE;
    if (type == BTC_TX_WITNESS_V1_TAPROOT) {
        // needs a Schnorr signature of a different hash, an ECDSA signature is never valid
        vector_free(script_pushes, true);
        cstr_free(script_sign, true);
        return BTC_SIGN_UNKNOWN_SCRIPT_TYPE;
    }
    if (type == BTC_TX_SCRIPTHASH) {
        // p2sh script, need the redeem script
        // the only one we can create on our own is the p2sh-p2wpkh of the given key
        cstring* redeem_script = cstr_new_sz(22);
        uint160 keyhash, redeem_script_hash;
        btc_pubkey_get_hash160(&pubkey, keyhash);
        btc_script_build_p2wpkh(redeem_script, keyhash);
        btc_script_get_scripthash(redeem_script, redeem_script_hash);
        cstr_free(redeem_script, true);
        if (script_pushes->len != 1 || memcmp(vector_idx(script_pushes, 0), redeem_script_hash, sizeof(uint160)) != 0) {
            res = BTC_SIGN_NO_KEY_MATCH; // sign anyways
        }

        vector_free(script_pushes, true);
        script_pushes = vector_new(1, btc_free);
        type = BTC_TX_WITNESS_V0_PUBKEYHASH;
        uint8_t* hash160 = btc_calloc(1, 20);
        btc_pubkey_get_hash160(&pubkey, hash160);
        vector_add(script_pushes, hash160);

        // set the script sig
        witness_set_scriptsig = cstr_new_sz(22);
        uint8_t version = 0;
        ser_varlen(witness_set_scriptsig, 22);
        ser_bytes(witness_set_scriptsig, &version, 1);
        ser_varlen(witness_set_scriptsig, 20);
        ser_bytes(witness_set_scriptsig, hash160, 20);
    }
    if (type == BTC_TX_PUBKEYHASH && script_pushes->len == 1) {
        // check if given private key matches the script
        uint160 hash160;
        btc_pubkey_get_hash160(&pubkey, hash160);
        uint160* hash160_in_script = vector_idx(script_pushes, 0);
        if (memcmp(hash160_in_script, hash160, sizeof(hash160)) != 0) {
            res = BTC_SIGN_NO_KEY_MATCH; // sign anyways
        }
    } else if (type == BTC_TX_WITNESS_V0_PUBKEYHASH && script_pushes->len == 1) {
        uint160* hash160_in_script = vector_idx(script_pushes, 0);
        sig_version = SIGVERSION_WITNESS_V0;

        // check if given private key matches the script
        uint160 hash160;
        btc_pubkey_get_hash160(&pubkey, hash160);
        if (memcmp(hash160_in_script, hash160, sizeof(hash160)) != 0) {
            res = BTC_SIGN_NO_KEY_MATCH; // sign anyways
        }

        cstr_resize(script_sign, 0);
        btc_script_build_p2pkh(script_sign, *hash160_in_script);
    } else {
        // unknown script, however, still try to create a signature (don't apply though)
        res = BTC_SIGN_UNKNOWN_SCRIPT_TYPE;
    }
    vector_free(script_pushes, true);
    if (res != BTC_SIGN_OK && !any_script) {
        cstr_free(witness_set_scriptsig, true);
        cstr_free(script_sign, true);
        return res;
    }

    uint256 hash;
    memset(hash, 0, sizeof(hash));
    if (!sighash(tx_in_out, script_sign, inputindex, sighashtype, amount, sig_version, cache, hash)) {
        cstr_free(witness_set_scriptsig, true);
        cstr_free(script_sign, true);
        return BTC_SIGN_SIGHASH_FAILED;
    }
    cstr_free(script_sign, true);
    // sign compact
    uint8_t sig[64];
    size_t siglen = 0;
    // form normalized DER signature & hashtype
    // the length of a DER signature varies (r and s have no leading zeros)
    unsigned char sigder_plus_hashtype[BTC_TX_MAX_DER_SIG_SIZE + 1];
    size_t sigderlen = BTC_TX_MAX_DER_SIG_SIZE;
    if (!btc_key_sign_hash_compact(privkey, hash, sig, &siglen) || siglen != sizeof(sig) ||
        !btc_ecc_compact_to_der_normalized(sig, sigder_plus_hashtype, &sigderlen)) {
        cstr_free(witness_set_scriptsig, true);
        return BTC_SIGN_FAILED;
    }
    sigder_plus_hashtype[sigderlen] = sighashtype;
    sigderlen += 1; //+hashtype
    if (sigcompact_out) {
        memcpy(sigcompact_out, sig, siglen);
    }
    if (sigder_out) {
        memcpy(sigder_out, sigder_plus_hashtype, sigderlen);
    }
    if (sigder_len_out) {
        *sigder_len_out = sigderlen;
    }

    // replace an existing signature instead of appending a second one
    // (inputs created with btc_tx_in_new have no script_sig)
    if (type == BTC_TX_PUBKEYHASH || type == BTC_TX_WITNESS_V0_PUBKEYHASH) {
        if (tx_in->script_sig) {
            cstr_resize(tx_in->script_sig, 0);
        } else {
            tx_in->script_sig = cstr_new_sz(128);
        }
        if (tx_in->witness_stack) {
            vector_resize(tx_in->witness_stack, 0);
        } else {
            tx_in->witness_stack = vector_new(2, btc_tx_in_witness_stack_free_cb);
        }
    }

    // apply signature depending on script type
    if (type == BTC_TX_PUBKEYHASH) {
        // apply DER sig
        ser_varlen(tx_in->script_sig, sigderlen);
        ser_bytes(tx_in->script_sig, sigder_plus_hashtype, sigderlen);

        // apply pubkey
        ser_varlen(tx_in->script_sig, pubkey.compressed ? BTC_ECKEY_COMPRESSED_LENGTH : BTC_ECKEY_UNCOMPRESSED_LENGTH);
        ser_bytes(tx_in->script_sig, pubkey.pubkey, pubkey.compressed ? BTC_ECKEY_COMPRESSED_LENGTH : BTC_ECKEY_UNCOMPRESSED_LENGTH);
    } else if (type == BTC_TX_WITNESS_V0_PUBKEYHASH) {
        // the script sig stays empty for native witness programs
        if (witness_set_scriptsig) {
            // apend the script sig in case of P2SH-P2WPKH
            cstr_append_cstr(tx_in->script_sig, witness_set_scriptsig);
            cstr_free(witness_set_scriptsig, true);
        }

        // fill witness stack (DER sig, pubkey)
        cstring* witness_item = cstr_new_buf(sigder_plus_hashtype, sigderlen);
        vector_add(tx_in->witness_stack, witness_item);

        witness_item = cstr_new_buf(pubkey.pubkey, pubkey.compressed ? BTC_ECKEY_COMPRESSED_LENGTH : BTC_ECKEY_UNCOMPRESSED_LENGTH);
        vector_add(tx_in->witness_stack, witness_item);
    } else {
        // append nothing
        res = BTC_SIGN_UNKNOWN_SCRIPT_TYPE;
    }

    return res;
}

enum btc_tx_sign_result btc_tx_sign_input(btc_tx* tx_in_out, const cstring* script, uint64_t amount, const btc_key* privkey, int inputindex, int sighashtype, uint8_t* sigcompact_out, uint8_t* sigder_out, int* sigder_len_out)
{
    return sign_input(tx_in_out, script, amount, privkey, inputindex, sighashtype, true, NULL, sigcompact_out, sigder_out, sigder_len_out);
}

/* the checks that signing with the key and with a script have in common */
static enum btc_tx_sign_result check_taproot_input(const btc_tx* tx, const vector* spent_outputs, size_t index, const btc_key* key)
{
    if (!spent_outputs_are_complete(tx, spent_outputs))
        return BTC_SIGN_INVALID_TX_OR_SCRIPT;
    if (index >= tx->vin->len)
        return BTC_SIGN_INPUTINDEX_OUT_OF_RANGE;
    if (!taproot_output_key(vector_idx(spent_outputs, index)))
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
        if (memcmp(tweaked_pubkey, taproot_output_key(vector_idx(spent_outputs, index)), sizeof(tweaked_pubkey)) != 0)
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
    if (!spent_outputs_are_complete(tx, spent_outputs) || index >= tx->vin->len)
        return false;
    const uint8_t* output_key = taproot_output_key(vector_idx(spent_outputs, index));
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
    if (!spent_outputs_are_complete(tx, spent_outputs))
        return BTC_SIGN_INVALID_TX_OR_SCRIPT;
    if (index >= tx->vin->len || index > INT_MAX)
        return BTC_SIGN_INPUTINDEX_OUT_OF_RANGE;
    const btc_tx_out* spent = vector_idx(spent_outputs, index);
    if (taproot_output_key(spent))
        return btc_tx_sign_taproot_key(tx, spent_outputs, cache, index, key, NULL, sighashtype);
    /* only Taproot has SIGHASH_DEFAULT, which means the same as SIGHASH_ALL */
    return sign_input(tx, spent->script_pubkey, (uint64_t)spent->value, key, (int)index, sighashtype == SIGHASH_DEFAULT ? SIGHASH_ALL : sighashtype, false, cache, NULL, NULL, NULL);
}
