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

#include <btc/tx.h>

#include <limits.h>
#include <string.h>

#include <btc/address.h>
#include <btc/buffer.h>
#include <btc/ecc_key.h>
#include <btc/memory.h>
#include <btc/serialize.h>
#include <btc/sha2.h>
#include <btc/utils.h>

#include "crypto_common.h"
#include "tx_internal.h"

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
static void btc_tx_in_free_cb(void* data)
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

static void btc_tx_out_free_cb(void* data)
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

static bool btc_tx_in_deserialize(btc_tx_in* tx_in, struct const_buffer* buf)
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

static bool btc_tx_out_deserialize(btc_tx_out* tx_out, struct const_buffer* buf)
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

/* Where a transaction is written to: into a string, or directly into a hash, which needs no memory.
   So the format is only described once. The other pointer is NULL */
typedef struct {
    cstring* string;
    btc_sha256_ctx* sha256;
} tx_writer;

static void write_bytes(const tx_writer* writer, const void* data, size_t len)
{
    if (writer->sha256)
        btc_sha256_update(writer->sha256, data, len);
    else
        cstr_append_buf(writer->string, data, len);
}

/* the lowest len bytes of a number in little endian */
static void write_number(const tx_writer* writer, uint64_t value, size_t len)
{
    uint8_t bytes[sizeof(value)];
    write_le64(bytes, value);
    write_bytes(writer, bytes, len);
}

/* a CompactSize. No count or length in a transaction needs more than 32 bits */
static void write_varlen(const tx_writer* writer, size_t len)
{
    if (len >= 253)
        write_number(writer, len < 0x10000 ? 253 : 254, 1);
    write_number(writer, len, len < 253 ? 1 : (len < 0x10000 ? 2 : 4));
}

/* a string with its length, NULL is an empty one */
static void write_varstr(const tx_writer* writer, const cstring* s)
{
    const size_t len = s ? s->len : 0;
    write_varlen(writer, len);
    if (len)
        write_bytes(writer, s->str, len);
}

static void write_tx(const tx_writer* writer, const btc_tx* tx, bool allow_witness)
{
    const size_t inputs = tx->vin ? tx->vin->len : 0, outputs = tx->vout ? tx->vout->len : 0;
    const bool has_witness = allow_witness && btc_tx_has_witness(tx);

    write_number(writer, (uint32_t)tx->version, 4);
    if (has_witness) {
        write_number(writer, 0, 1); /* marker: a transaction can't have 0 inputs */
        write_number(writer, 1, 1); /* flag */
    }
    write_varlen(writer, inputs);
    for (size_t i = 0; i < inputs; i++) {
        const btc_tx_in* tx_in = vector_idx(tx->vin, i);
        write_bytes(writer, tx_in->prevout.hash, sizeof(tx_in->prevout.hash));
        write_number(writer, tx_in->prevout.n, 4);
        write_varstr(writer, tx_in->script_sig);
        write_number(writer, tx_in->sequence, 4);
    }
    write_varlen(writer, outputs);
    for (size_t i = 0; i < outputs; i++) {
        const btc_tx_out* tx_out = vector_idx(tx->vout, i);
        write_number(writer, (uint64_t)tx_out->value, 8);
        write_varstr(writer, tx_out->script_pubkey);
    }
    for (size_t i = 0; has_witness && i < inputs; i++) {
        /* every input needs the number of its items, also if there is no stack */
        const vector* stack = ((const btc_tx_in*)vector_idx(tx->vin, i))->witness_stack;
        const size_t items = stack ? stack->len : 0;
        write_varlen(writer, items);
        for (size_t j = 0; j < items; j++)
            write_varstr(writer, vector_idx(stack, j));
    }
    write_number(writer, tx->locktime, 4);
}

void btc_tx_serialize(cstring* s, const btc_tx* tx, bool allow_witness)
{
    const tx_writer writer = {s, NULL};
    write_tx(&writer, tx, allow_witness);
}

/* the size of a CompactSize, see ser_varlen */
static size_t varlen_size(size_t len)
{
    return len < 253 ? 1 : (len < 0x10000 ? 3 : 5);
}

/* the size of a string together with its length, see ser_varstr */
static size_t varstr_size(const cstring* s)
{
    const size_t len = s ? s->len : 0;
    return varlen_size(len) + len;
}

/* the size without the witnesses. witness_out: what btc_tx_serialize adds for them */
static size_t get_sizes(const btc_tx* tx, size_t* witness_out)
{
    const size_t inputs = tx->vin ? tx->vin->len : 0, outputs = tx->vout ? tx->vout->len : 0;
    size_t base = 4 + varlen_size(inputs) + varlen_size(outputs) + 4; /* version and lock time */
    size_t witness = 0;

    for (size_t i = 0; i < inputs; i++) {
        const btc_tx_in* tx_in = vector_idx(tx->vin, i);
        base += 32 + 4 + varstr_size(tx_in->script_sig) + 4; /* outpoint and sequence */
    }
    for (size_t i = 0; i < outputs; i++) {
        const btc_tx_out* tx_out = vector_idx(tx->vout, i);
        base += 8 + varstr_size(tx_out->script_pubkey);
    }
    if (btc_tx_has_witness(tx)) {
        witness = 2; /* marker and flag */
        for (size_t i = 0; i < inputs; i++) {
            const vector* stack = ((const btc_tx_in*)vector_idx(tx->vin, i))->witness_stack;
            const size_t items = stack ? stack->len : 0;
            witness += varlen_size(items);
            for (size_t j = 0; j < items; j++)
                witness += varstr_size(vector_idx(stack, j));
        }
    }
    *witness_out = witness;
    return base;
}

/* serializes into a new string, which gets the right size at once */
static cstring* serialize_new(const btc_tx* tx, bool allow_witness)
{
    size_t witness;
    const size_t base = get_sizes(tx, &witness);
    cstring* data = cstr_new_sz(base + (allow_witness ? witness : 0));
    btc_tx_serialize(data, tx, allow_witness);
    return data;
}

static void hash_tx(const btc_tx* tx, bool allow_witness, uint256 hash_out)
{
    btc_sha256_ctx ctx;
    const tx_writer writer = {NULL, &ctx};
    btc_sha256_init(&ctx);
    write_tx(&writer, tx, allow_witness);
    btc_sha256_final(&ctx, hash_out);
    btc_sha256_raw(hash_out, sizeof(uint256), hash_out);
}

void btc_tx_hash(const btc_tx* tx, uint256 hashout)
{
    hash_tx(tx, false, hashout);
}

void btc_tx_witness_hash(const btc_tx* tx, uint256 hash_out)
{
    hash_tx(tx, true, hash_out);
}

size_t btc_tx_get_weight(const btc_tx* tx)
{
    size_t witness;
    const size_t base = get_sizes(tx, &witness);
    return 4 * base + witness;
}

size_t btc_tx_get_vsize(const btc_tx* tx)
{
    return (btc_tx_get_weight(tx) + 3) / 4;
}

btc_error btc_tx_from_hex(const char* hex, btc_tx** tx_out)
{
    if (!tx_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *tx_out = NULL;
    if (!hex)
        return BTC_ERR_INVALID_ARGUMENT;
    const size_t hex_len = strlen(hex);
    if (hex_len == 0 || hex_len > INT_MAX)
        return BTC_ERR_INVALID_DATA;

    uint8_t* data = btc_malloc(hex_len / 2 + 1);
    btc_tx* tx = btc_tx_new();
    int len = 0; /* stays 0 if it isn't hexadecimal */
    size_t consumed = 0;
    utils_hex_to_bin(hex, data, (int)hex_len, &len);
    const bool ok = len > 0 && btc_tx_deserialize(data, (size_t)len, tx, &consumed, true) && consumed == (size_t)len;
    btc_free(data);
    if (!ok) {
        btc_tx_free(tx);
        return BTC_ERR_INVALID_DATA;
    }
    *tx_out = tx;
    return BTC_OK;
}

btc_error btc_tx_to_hex(const btc_tx* tx, char** hex_out)
{
    if (!hex_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *hex_out = NULL;
    if (!tx)
        return BTC_ERR_INVALID_ARGUMENT;

    cstring* data = serialize_new(tx, true);
    *hex_out = btc_malloc(data->len * 2 + 1);
    utils_bin_to_hex((const unsigned char*)data->str, data->len, *hex_out);
    cstr_free(data, true);
    return BTC_OK;
}

btc_error btc_txid_to_hex(const uint256 txid, char* hex_out, size_t hex_size)
{
    uint256 reversed;
    if (!hex_out || hex_size == 0)
        return BTC_ERR_INVALID_ARGUMENT;
    hex_out[0] = 0;
    if (!txid)
        return BTC_ERR_INVALID_ARGUMENT;
    if (hex_size < BTC_TXID_HEX_SIZE)
        return BTC_ERR_BUFFER_TOO_SMALL;
    for (size_t i = 0; i < sizeof(reversed); i++)
        reversed[i] = txid[sizeof(reversed) - 1 - i];
    utils_bin_to_hex(reversed, sizeof(reversed), hex_out);
    return BTC_OK;
}

btc_error btc_txid_from_hex(const char* hex, uint256 txid_out)
{
    uint256 reversed;
    int len = 0;
    if (!txid_out)
        return BTC_ERR_INVALID_ARGUMENT;
    memset(txid_out, 0, sizeof(reversed));
    if (!hex)
        return BTC_ERR_INVALID_ARGUMENT;
    if (strlen(hex) == BTC_TXID_HEX_SIZE - 1)
        utils_hex_to_bin(hex, reversed, BTC_TXID_HEX_SIZE - 1, &len);
    if (len != sizeof(reversed))
        return BTC_ERR_INVALID_DATA;
    for (size_t i = 0; i < sizeof(reversed); i++)
        txid_out[i] = reversed[sizeof(reversed) - 1 - i];
    return BTC_OK;
}

void btc_tx_in_copy(btc_tx_in* dest, const btc_tx_in* src)
{
    if (dest == src)
        return;

    cstr_free(dest->script_sig, true);
    vector_free(dest->witness_stack, true);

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
    if (dest == src)
        return;

    cstr_free(dest->script_pubkey, true);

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

    cstring* script = cstr_new_sz(25); /* P2PKH, only witness programs with 32 bytes or more need to grow */
    if (btc_address_to_script(address, chain, script) != BTC_OK) {
        cstr_free(script, true);
        return false;
    }
    btc_tx_out* tx_out = btc_tx_out_new();
    tx_out->script_pubkey = script;
    tx_out->value = amount;
    vector_add(tx->vout, tx_out);
    return true;
}

bool btc_tx_add_p2pkh_hash160_out(btc_tx* tx, int64_t amount, const uint160 hash160)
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

bool btc_tx_add_p2sh_hash160_out(btc_tx* tx, int64_t amount, const uint160 hash160)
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

bool btc_tx_outpoint_is_null(const btc_tx_outpoint* tx)
{
    return btc_hash_is_empty(tx->hash) && tx->n == UINT32_MAX;
}

bool btc_tx_is_coinbase(const btc_tx* tx)
{
    if (tx->vin && tx->vin->len == 1) {
        const btc_tx_in* vin = vector_idx(tx->vin, 0);

        return btc_tx_outpoint_is_null(&vin->prevout);
    }
    return false;
}
