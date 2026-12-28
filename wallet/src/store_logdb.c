/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The wallet in an append-only file. This is only the translation between records and bytes, doc/logdb.md has a table of
   them. logdb.c does the rest */

#include "store.h"

#include <stdio.h>
#include <string.h>

#include <btc/buffer.h>
#include <btc/cstr.h>
#include <btc/memory.h>
#include <btc/serialize.h>

#include "logdb.h"

/* The types of the records. Older versions refuse a file with an unknown one, so a new type needs nothing else */
enum {
    RECORD_WALLET = 1,
    RECORD_SECRET = 2,
    RECORD_NEXT_INDEX = 3,
    RECORD_TX = 4,
    RECORD_BLOCK = 5,
    RECORD_UNDO = 6
};

/* what the secret is: nothing, or WALLET_SECRET_TYPE */
static const uint8_t SECRET_NONE = 0;
static const uint8_t SECRET_DESCRIPTOR = 1;
/* how it is encrypted */
static const uint8_t ENCRYPTION_NONE = 0;
static const uint8_t ENCRYPTION_SCRYPT = 1; /* scrypt makes the key for ChaCha20-Poly1305 */

/* The keys are exactly the first commit, and never appear again. So nothing that is written later can replace them */
static const size_t KEY_RECORD_COUNT = 2;

/* an output of RECORD_TX: position, branch, index of the key */
static const size_t OUTPUT_SIZE = 4 + 1 + 4;

typedef struct logdb_store_ {
    wallet_store base; /* has to be the first one */
    btc_logdb* db;
} logdb_store;

/* =================================== */
/* KEYS */
/* =================================== */

static btc_error add_keys(btc_logdb* db, const wallet_keys* keys)
{
    const wallet_secret* secret = &keys->secret;
    cstring* data = cstr_new_sz(sizeof(*keys) + 64); /* it never grows, that would leave a copy of the key in the memory */
    ser_bytes(data, keys->genesis, sizeof(keys->genesis));
    ser_u64(data, keys->birthday);
    ser_bytes(data, keys->descriptor, strlen(keys->descriptor));
    btc_error error = btc_logdb_add(db, RECORD_WALLET, data->str, data->len);

    cstr_resize(data, 0);
    ser_bytes(data, secret->exists ? &SECRET_DESCRIPTOR : &SECRET_NONE, 1);
    ser_bytes(data, secret->is_encrypted ? &ENCRYPTION_SCRYPT : &ENCRYPTION_NONE, 1);
    if (secret->is_encrypted) {
        ser_bytes(data, secret->salt, sizeof(secret->salt));
        ser_u32(data, secret->scrypt_n);
        ser_u32(data, secret->scrypt_r);
        ser_u32(data, secret->scrypt_p);
    }
    ser_bytes(data, secret->value, secret->length);
    if (!error)
        error = btc_logdb_add(db, RECORD_SECRET, data->str, data->len);
    btc_mem_zero(data->str, data->len);
    cstr_free(data, true);
    return error;
}

static btc_error parse_wallet(struct const_buffer* data, wallet_keys* keys_out)
{
    if (!deser_u256(keys_out->genesis, data) || !deser_u64(&keys_out->birthday, data) || data->len >= sizeof(keys_out->descriptor))
        return BTC_ERR_INVALID_DATA;
    /* the 0 at the end is already there, but there can't be another one */
    if (memchr(data->p, 0, data->len))
        return BTC_ERR_INVALID_DATA;
    memcpy(keys_out->descriptor, data->p, data->len);
    return BTC_OK;
}

static btc_error parse_secret(struct const_buffer* data, wallet_secret* secret_out)
{
    uint8_t type, encryption;
    if (!deser_bytes(&type, data, 1) || !deser_bytes(&encryption, data, 1))
        return BTC_ERR_INVALID_DATA;
    if (type > SECRET_DESCRIPTOR || encryption > ENCRYPTION_SCRYPT)
        return BTC_ERR_NEWER_VERSION;
    if (type == SECRET_NONE)
        return encryption == ENCRYPTION_NONE && data->len == 0 ? BTC_OK : BTC_ERR_INVALID_DATA;
    secret_out->exists = true;
    secret_out->is_encrypted = encryption == ENCRYPTION_SCRYPT;
    if (secret_out->is_encrypted && (!deser_bytes(secret_out->salt, data, WALLET_SALT_LENGTH) || !deser_u32(&secret_out->scrypt_n, data) ||
                                     !deser_u32(&secret_out->scrypt_r, data) || !deser_u32(&secret_out->scrypt_p, data)))
        return BTC_ERR_INVALID_DATA;
    if (data->len >= sizeof(secret_out->value))
        return BTC_ERR_INVALID_DATA;
    memcpy(secret_out->value, data->p, data->len);
    secret_out->length = data->len;
    return BTC_OK;
}

typedef struct key_reader_ {
    wallet_keys* keys;
    size_t count; /* of the records */
} key_reader;

/* ctx is the key_reader. Both records have to be there, in this order */
static btc_error read_key_record(void* ctx, uint8_t type, const uint8_t* data, size_t size)
{
    key_reader* reader = ctx;
    struct const_buffer buffer = {data, size};
    const size_t position = reader->count++;
    if (type > RECORD_UNDO || type == 0)
        return BTC_ERR_NEWER_VERSION;
    if (position == 0 && type == RECORD_WALLET)
        return parse_wallet(&buffer, reader->keys);
    if (position == 1 && type == RECORD_SECRET)
        return parse_secret(&buffer, &reader->keys->secret);
    return BTC_ERR_INVALID_DATA;
}

static btc_error logdb_read_keys(wallet_store* base, wallet_keys* keys_out)
{
    logdb_store* store = (logdb_store*)base;
    key_reader reader = {keys_out, 0};
    memset(keys_out, 0, sizeof(*keys_out));
    btc_error error = btc_logdb_read_first(store->db, read_key_record, &reader);
    if (!error && reader.count != KEY_RECORD_COUNT)
        error = BTC_ERR_INVALID_DATA;
    if (error)
        btc_mem_zero(keys_out, sizeof(*keys_out));
    return error;
}

/* =================================== */
/* RECORDS */
/* =================================== */

static void ser_key(cstring* data, const wallet_key* key)
{
    const uint8_t branch = (uint8_t)key->branch;
    ser_bytes(data, &branch, 1);
    ser_u32(data, key->index);
}

static bool deser_key(wallet_key* key_out, struct const_buffer* data)
{
    uint8_t branch;
    if (!deser_bytes(&branch, data, 1) || !deser_u32(&key_out->index, data))
        return false;
    key_out->branch = branch;
    return branch < WALLET_BRANCH_COUNT;
}

static btc_error logdb_add(wallet_store* base, const wallet_record* record)
{
    logdb_store* store = (logdb_store*)base;
    uint8_t type = 0;
    cstring* data = cstr_new_sz(64);
    switch (record->type) {
    case WALLET_RECORD_NEXT_INDEX:
        type = RECORD_NEXT_INDEX;
        ser_key(data, &record->next_key);
        break;
    case WALLET_RECORD_TX:
        type = RECORD_TX;
        ser_u32(data, record->tx.height);
        ser_u32(data, record->tx.position);
        ser_u32(data, record->tx.timestamp);
        ser_u32(data, (uint32_t)record->tx.output_count);
        for (size_t i = 0; i < record->tx.output_count; i++) {
            ser_u32(data, record->tx.outputs[i].n);
            ser_key(data, &record->tx.outputs[i].key);
        }
        ser_bytes(data, record->tx.raw, record->tx.raw_size);
        break;
    case WALLET_RECORD_BLOCK:
        type = RECORD_BLOCK;
        ser_u32(data, record->block.height);
        ser_u256(data, record->block.hash);
        ser_u32(data, record->block.timestamp);
        break;
    case WALLET_RECORD_UNDO:
        type = RECORD_UNDO;
        ser_u32(data, record->undo_height);
        break;
    }
    const btc_error error = type ? btc_logdb_add(store->db, type, data->str, data->len) : BTC_ERR_INVALID_ARGUMENT;
    cstr_free(data, true);
    return error;
}

typedef struct record_reader_ {
    wallet_record_cb callback;
    void* ctx;
    size_t count; /* of the records */
} record_reader;

static btc_error read_tx(struct const_buffer* data, const record_reader* reader)
{
    wallet_record record = {.type = WALLET_RECORD_TX};
    uint32_t count;
    if (!deser_u32(&record.tx.height, data) || !deser_u32(&record.tx.position, data) || !deser_u32(&record.tx.timestamp, data) ||
        !deser_u32(&count, data) || count > data->len / OUTPUT_SIZE)
        return BTC_ERR_INVALID_DATA;
    wallet_record_output* outputs = btc_calloc((size_t)count + 1, sizeof(*outputs)); /* never 0 */
    bool valid = true;
    for (uint32_t i = 0; i < count; i++)
        valid = valid && deser_u32(&outputs[i].n, data) && deser_key(&outputs[i].key, data);
    record.tx.outputs = outputs;
    record.tx.output_count = count;
    record.tx.raw = data->p;
    record.tx.raw_size = data->len;
    const btc_error error = valid ? reader->callback(reader->ctx, &record) : BTC_ERR_INVALID_DATA;
    btc_free(outputs);
    return error;
}

/* ctx is the record_reader */
static btc_error read_record(void* ctx, uint8_t type, const uint8_t* data, size_t size)
{
    record_reader* reader = ctx;
    struct const_buffer buffer = {data, size};
    wallet_record record = {.type = WALLET_RECORD_NEXT_INDEX};
    bool valid = false;
    const bool is_key = reader->count < KEY_RECORD_COUNT;
    reader->count++;
    if (is_key)
        return BTC_OK; /* logdb_read_keys has checked them */

    switch (type) {
    case RECORD_WALLET:
    case RECORD_SECRET:
        return BTC_ERR_INVALID_DATA;
    case RECORD_NEXT_INDEX:
        valid = deser_key(&record.next_key, &buffer);
        break;
    case RECORD_TX:
        return read_tx(&buffer, reader);
    case RECORD_BLOCK:
        record.type = WALLET_RECORD_BLOCK;
        valid = deser_u32(&record.block.height, &buffer) && deser_u256(record.block.hash, &buffer) && deser_u32(&record.block.timestamp, &buffer);
        break;
    case RECORD_UNDO:
        record.type = WALLET_RECORD_UNDO;
        valid = deser_u32(&record.undo_height, &buffer);
        break;
    default:
        return BTC_ERR_NEWER_VERSION;
    }
    return valid && buffer.len == 0 ? reader->callback(reader->ctx, &record) : BTC_ERR_INVALID_DATA;
}

static btc_error logdb_load(wallet_store* base, wallet_record_cb callback, void* ctx, bool* incomplete_out)
{
    logdb_store* store = (logdb_store*)base;
    record_reader reader = {callback, ctx, 0};
    return btc_logdb_read(store->db, read_record, &reader, incomplete_out);
}

static btc_error logdb_commit(wallet_store* base)
{
    return btc_logdb_commit(((logdb_store*)base)->db);
}

static void logdb_rollback(wallet_store* base)
{
    btc_logdb_discard(((logdb_store*)base)->db);
}

/* =================================== */
/* OPEN AND CLOSE */
/* =================================== */

static void logdb_close(wallet_store* base)
{
    btc_logdb_close(((logdb_store*)base)->db);
    btc_free(base);
}

static wallet_store* new_store(btc_logdb* db)
{
    logdb_store* store = btc_calloc(1, sizeof(*store));
    store->base.methods = &btc_wallet_store_logdb;
    store->db = db;
    return &store->base;
}

static btc_error logdb_create(const char* path, const wallet_keys* keys, wallet_store** store_out)
{
    *store_out = NULL;
    btc_logdb* db;
    btc_error error = btc_logdb_create(path, &db);
    if (error)
        return error;
    error = add_keys(db, keys);
    if (!error)
        error = btc_logdb_commit(db);
    if (error) {
        btc_logdb_close(db);
        remove(path); /* it has never contained anything useful */
        return error;
    }
    *store_out = new_store(db);
    return BTC_OK;
}

/* the wallet asks this format last, so a file that has another one is just invalid */
static btc_error logdb_open(const char* path, wallet_store** store_out)
{
    *store_out = NULL;
    btc_logdb* db;
    const btc_error error = btc_logdb_open(path, &db);
    if (!error)
        *store_out = new_store(db);
    return error;
}

const wallet_store_methods btc_wallet_store_logdb = {
    .create = logdb_create,
    .open = logdb_open,
    .read_keys = logdb_read_keys,
    .load = logdb_load,
    .add = logdb_add,
    .commit = logdb_commit,
    .rollback = logdb_rollback,
    .close = logdb_close,
};
