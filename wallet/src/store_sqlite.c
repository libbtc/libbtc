/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The wallet in a SQLite file. The records are rows of tables here, so that other programs can read them */

/* open, close and unlink are part of POSIX, Linux hides them in strict C99. Has to be the first line of code */
#define _DEFAULT_SOURCE 1

#include "store.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

#include <sqlite3.h>

#include <btc/memory.h>
#include <btc/tx.h>

/* "lbtc", so that programs like "file" can recognize it */
#define APPLICATION_ID 0x6c627463
/* Older versions of libbtc can't open a file with a higher number. A change of SCHEMA needs a new one, see check_schema */
#define SCHEMA_VERSION 2

/* the first bytes of every SQLite file, with the 0 at the end */
static const char SQLITE_MAGIC[16] = "SQLite format 3";

/* A transaction is only here if it has an output for us, or spends one. When a block is undone, its transactions are
   deleted, and SQLite does the rest: their outputs disappear, and what they have spent is unspent again */
static const char* const SCHEMA =
    "CREATE TABLE meta (key TEXT PRIMARY KEY NOT NULL, value NOT NULL) WITHOUT ROWID;"
    /* The private key. The type says what the value is, so that there can be other ones later. Now it is 'descriptor', the
       text of the descriptor with its private key, or 'none' with an empty value. Without a salt, it isn't encrypted */
    "CREATE TABLE secrets (id INTEGER PRIMARY KEY CHECK (id = 0), type TEXT NOT NULL, value NOT NULL,"
    "  salt BLOB, scrypt_n INTEGER, scrypt_r INTEGER, scrypt_p INTEGER);"
    "CREATE TRIGGER secrets_update BEFORE UPDATE ON secrets BEGIN SELECT RAISE(ABORT, 'a key never changes'); END;"
    "CREATE TRIGGER secrets_delete BEFORE DELETE ON secrets BEGIN SELECT RAISE(ABORT, 'a key is never deleted'); END;"
    /* the last blocks, to recognize a reorganization */
    "CREATE TABLE blocks (height INTEGER PRIMARY KEY, hash BLOB NOT NULL CHECK (length(hash) = 32), time INTEGER NOT NULL);"
    "CREATE TABLE txs (txid BLOB PRIMARY KEY NOT NULL CHECK (length(txid) = 32), height INTEGER NOT NULL,"
    "  position INTEGER NOT NULL, time INTEGER NOT NULL, raw BLOB NOT NULL) WITHOUT ROWID;"
    "CREATE INDEX txs_height ON txs (height, position);"
    /* The wallet calculates value and spent_by from the transactions, they are here for other programs */
    "CREATE TABLE outputs (txid BLOB NOT NULL REFERENCES txs (txid) ON DELETE CASCADE, n INTEGER NOT NULL,"
    "  value INTEGER NOT NULL CHECK (value BETWEEN 0 AND 2100000000000000),"
    "  branch INTEGER NOT NULL CHECK (branch IN (0, 1)), key_index INTEGER NOT NULL,"
    "  spent_by BLOB REFERENCES txs (txid) ON DELETE SET NULL, PRIMARY KEY (txid, n)) WITHOUT ROWID;"
    "CREATE INDEX outputs_spent_by ON outputs (spent_by);";

/* the keys in the table meta, for each branch */
static const char* const NEXT_INDEX_NAMES[WALLET_BRANCH_COUNT] = {"next_index", "next_change_index"};

typedef struct sqlite_store_ {
    wallet_store base; /* has to be the first one */
    sqlite3* db;
} sqlite_store;

/* =================================== */
/* STATEMENTS */
/* =================================== */

static btc_error error_from_sqlite(int code)
{
    switch (code & 0xff) { /* without the details */
    case SQLITE_OK:
    case SQLITE_ROW:
    case SQLITE_DONE:
        return BTC_OK;
    case SQLITE_BUSY:
    case SQLITE_LOCKED:
        return BTC_ERR_FILE_IN_USE;
    case SQLITE_CORRUPT:
    case SQLITE_NOTADB:
    case SQLITE_CONSTRAINT:
    case SQLITE_MISMATCH:
    case SQLITE_ERROR: /* a table is missing */
        return BTC_ERR_INVALID_DATA;
    default:
        return BTC_ERR_FILE;
    }
}

static btc_error run_sql(sqlite_store* store, const char* sql)
{
    return error_from_sqlite(sqlite3_exec(store->db, sql, NULL, NULL, NULL));
}

/* returns NULL after an error, which finish_statement reports. All sqlite3 functions accept NULL */
static sqlite3_stmt* prepare(sqlite_store* store, const char* sql)
{
    sqlite3_stmt* statement = NULL;
    sqlite3_prepare_v2(store->db, sql, -1, &statement, NULL);
    return statement;
}

/* the data has to stay valid until the statement is finished */
static void bind_hash(sqlite3_stmt* statement, int position, const uint256 hash)
{
    sqlite3_bind_blob(statement, position, hash, BTC_HASH_LENGTH, SQLITE_STATIC);
}

/* true if there is a (next) row */
static bool next_row(sqlite3_stmt* statement)
{
    return statement && sqlite3_step(statement) == SQLITE_ROW;
}

/* free a statement, and return the error of the last step */
static btc_error finish_statement(sqlite_store* store, sqlite3_stmt* statement)
{
    if (!statement)
        return error_from_sqlite(sqlite3_errcode(store->db));
    return error_from_sqlite(sqlite3_finalize(statement));
}

/* run a statement that has no result */
static btc_error execute(sqlite_store* store, sqlite3_stmt* statement)
{
    next_row(statement);
    return finish_statement(store, statement);
}

static bool read_hash(sqlite3_stmt* statement, int column, uint256 hash_out)
{
    const void* data = sqlite3_column_blob(statement, column);
    if (!data || sqlite3_column_bytes(statement, column) != BTC_HASH_LENGTH)
        return false;
    memcpy(hash_out, data, BTC_HASH_LENGTH);
    return true;
}

/* returns false if the number doesn't fit */
static bool read_u32(sqlite3_stmt* statement, int column, uint32_t* value_out)
{
    const sqlite3_int64 value = sqlite3_column_int64(statement, column);
    *value_out = (uint32_t)value;
    return value >= 0 && value <= UINT32_MAX && sqlite3_column_type(statement, column) == SQLITE_INTEGER;
}

static btc_error set_meta(sqlite_store* store, const char* key, sqlite3_int64 value)
{
    sqlite3_stmt* statement = prepare(store, "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)");
    sqlite3_bind_text(statement, 1, key, -1, SQLITE_STATIC);
    sqlite3_bind_int64(statement, 2, value);
    return execute(store, statement);
}

static btc_error get_meta(sqlite_store* store, const char* key, sqlite3_int64* value_out)
{
    sqlite3_stmt* statement = prepare(store, "SELECT value FROM meta WHERE key = ? AND typeof(value) = 'integer'");
    sqlite3_bind_text(statement, 1, key, -1, SQLITE_STATIC);
    const bool found = next_row(statement);
    *value_out = found ? sqlite3_column_int64(statement, 0) : 0;
    const btc_error error = finish_statement(store, statement);
    return error || found ? error : BTC_ERR_INVALID_DATA;
}

/* the value of a pragma, or -1 */
static sqlite3_int64 get_pragma(sqlite_store* store, const char* sql, btc_error* error_out)
{
    sqlite3_stmt* statement = prepare(store, sql);
    const sqlite3_int64 value = next_row(statement) ? sqlite3_column_int64(statement, 0) : -1;
    *error_out = finish_statement(store, statement);
    return value;
}

/* =================================== */
/* CHANGES */
/* =================================== */

/* the first record after a commit starts a transaction */
static btc_error begin(sqlite_store* store)
{
    return sqlite3_get_autocommit(store->db) ? run_sql(store, "BEGIN IMMEDIATE") : BTC_OK;
}

static btc_error sqlite_commit(wallet_store* base)
{
    sqlite_store* store = (sqlite_store*)base;
    return sqlite3_get_autocommit(store->db) ? BTC_OK : run_sql(store, "COMMIT");
}

static void sqlite_rollback(wallet_store* base)
{
    sqlite_store* store = (sqlite_store*)base;
    /* after some errors, SQLite has already done it */
    if (!sqlite3_get_autocommit(store->db))
        run_sql(store, "ROLLBACK");
}

/* NULL if it isn't a complete transaction */
static btc_tx* parse_tx(const uint8_t* raw, size_t size, uint256 txid_out)
{
    size_t used = 0;
    btc_tx* tx = btc_tx_new();
    if (!raw || !btc_tx_deserialize(raw, size, tx, &used, true) || used != size) {
        btc_tx_free(tx);
        return NULL;
    }
    btc_tx_hash(tx, txid_out);
    return tx;
}

static btc_error add_tx(sqlite_store* store, const wallet_record* record)
{
    uint256 txid;
    btc_tx* tx = parse_tx(record->tx.raw, record->tx.raw_size, txid);
    if (!tx)
        return BTC_ERR_INVALID_DATA;
    sqlite3_stmt* statement = prepare(store, "INSERT INTO txs (txid, height, position, time, raw) VALUES (?, ?, ?, ?, ?)");
    bind_hash(statement, 1, txid);
    sqlite3_bind_int64(statement, 2, record->tx.height);
    sqlite3_bind_int64(statement, 3, record->tx.position);
    sqlite3_bind_int64(statement, 4, record->tx.timestamp);
    sqlite3_bind_blob64(statement, 5, record->tx.raw, record->tx.raw_size, SQLITE_STATIC);
    btc_error error = execute(store, statement);

    for (size_t i = 0; i < record->tx.output_count && !error; i++) {
        const wallet_record_output* output = &record->tx.outputs[i];
        if (output->n >= tx->vout->len) {
            error = BTC_ERR_INVALID_DATA;
            break;
        }
        statement = prepare(store, "INSERT INTO outputs (txid, n, value, branch, key_index) VALUES (?, ?, ?, ?, ?)");
        bind_hash(statement, 1, txid);
        sqlite3_bind_int64(statement, 2, output->n);
        sqlite3_bind_int64(statement, 3, ((const btc_tx_out*)vector_idx(tx->vout, output->n))->value);
        sqlite3_bind_int64(statement, 4, output->key.branch);
        sqlite3_bind_int64(statement, 5, output->key.index);
        error = execute(store, statement);
    }
    for (size_t i = 0; i < tx->vin->len && !error; i++) {
        const btc_tx_in* in = vector_idx(tx->vin, i);
        statement = prepare(store, "UPDATE outputs SET spent_by = ? WHERE txid = ? AND n = ?");
        bind_hash(statement, 1, txid);
        bind_hash(statement, 2, in->prevout.hash);
        sqlite3_bind_int64(statement, 3, in->prevout.n);
        error = execute(store, statement);
    }
    btc_tx_free(tx);
    return error;
}

static btc_error add_block(sqlite_store* store, const btc_wallet_block* block)
{
    sqlite3_stmt* statement = prepare(store, "INSERT INTO blocks (height, hash, time) VALUES (?, ?, ?)");
    sqlite3_bind_int64(statement, 1, block->height);
    bind_hash(statement, 2, block->hash);
    sqlite3_bind_int64(statement, 3, block->timestamp);
    const btc_error error = execute(store, statement);
    if (error)
        return error;
    /* the wallet only needs the last ones */
    statement = prepare(store, "DELETE FROM blocks WHERE height < ?");
    sqlite3_bind_int64(statement, 1, (sqlite3_int64)block->height - BTC_WALLET_MAX_REORG);
    return execute(store, statement);
}

static btc_error undo(sqlite_store* store, uint32_t height)
{
    sqlite3_stmt* statement = prepare(store, "DELETE FROM txs WHERE height >= ?");
    sqlite3_bind_int64(statement, 1, height);
    const btc_error error = execute(store, statement);
    if (error)
        return error;
    statement = prepare(store, "DELETE FROM blocks WHERE height >= ?");
    sqlite3_bind_int64(statement, 1, height);
    return execute(store, statement);
}

static btc_error sqlite_add(wallet_store* base, const wallet_record* record)
{
    sqlite_store* store = (sqlite_store*)base;
    const btc_error error = begin(store);
    if (error)
        return error;
    switch (record->type) {
    case WALLET_RECORD_NEXT_INDEX:
        if (record->next_key.branch >= WALLET_BRANCH_COUNT)
            return BTC_ERR_INVALID_ARGUMENT;
        return set_meta(store, NEXT_INDEX_NAMES[record->next_key.branch], record->next_key.index);
    case WALLET_RECORD_TX:
        return add_tx(store, record);
    case WALLET_RECORD_BLOCK:
        return add_block(store, &record->block);
    case WALLET_RECORD_UNDO:
        return undo(store, record->undo_height);
    }
    return BTC_ERR_INVALID_ARGUMENT;
}

/* =================================== */
/* LOADING */
/* =================================== */

static btc_error load_next_index(sqlite_store* store, uint32_t branch, wallet_record_cb callback, void* ctx)
{
    sqlite3_int64 value;
    const btc_error error = get_meta(store, NEXT_INDEX_NAMES[branch], &value);
    if (error)
        return error;
    if (value < 0 || value > UINT32_MAX)
        return BTC_ERR_INVALID_DATA;
    wallet_record record = {.type = WALLET_RECORD_NEXT_INDEX, .next_key = {branch, (uint32_t)value}};
    return callback(ctx, &record);
}

/* The outputs of one transaction. The statement is used again for the next one */
static btc_error load_outputs(sqlite3_stmt* statement, const uint256 txid, size_t max_count, wallet_record_output* list, size_t* count_out)
{
    size_t count = 0;
    bool valid = true;
    bind_hash(statement, 1, txid);
    while (valid && next_row(statement)) {
        valid = count < max_count && read_u32(statement, 0, &list[count].n) && read_u32(statement, 1, &list[count].key.branch) &&
                read_u32(statement, 2, &list[count].key.index) && list[count].key.branch < WALLET_BRANCH_COUNT;
        count++;
    }
    const btc_error error = error_from_sqlite(sqlite3_reset(statement));
    *count_out = error || !valid ? 0 : count;
    return error || valid ? error : BTC_ERR_INVALID_DATA;
}

static btc_error load_tx(sqlite3_stmt* statement, sqlite3_stmt* outputs_statement, wallet_record_cb callback, void* ctx)
{
    uint256 stored_txid, txid;
    wallet_record record = {.type = WALLET_RECORD_TX};
    record.tx.raw = sqlite3_column_blob(statement, 4);
    record.tx.raw_size = (size_t)sqlite3_column_bytes(statement, 4);
    if (!read_hash(statement, 0, stored_txid) || !read_u32(statement, 1, &record.tx.height) ||
        !read_u32(statement, 2, &record.tx.position) || !read_u32(statement, 3, &record.tx.timestamp))
        return BTC_ERR_INVALID_DATA;
    btc_tx* tx = parse_tx(record.tx.raw, record.tx.raw_size, txid);
    if (!tx)
        return BTC_ERR_INVALID_DATA;
    const size_t max_outputs = tx->vout->len;
    btc_tx_free(tx);
    if (memcmp(stored_txid, txid, BTC_HASH_LENGTH) != 0)
        return BTC_ERR_INVALID_DATA;

    wallet_record_output* outputs = btc_calloc(max_outputs + 1, sizeof(*outputs)); /* never 0 */
    btc_error error = load_outputs(outputs_statement, txid, max_outputs, outputs, &record.tx.output_count);
    record.tx.outputs = outputs;
    if (!error)
        error = callback(ctx, &record);
    btc_free(outputs);
    return error;
}

static btc_error load_block(sqlite3_stmt* statement, wallet_record_cb callback, void* ctx)
{
    wallet_record record = {.type = WALLET_RECORD_BLOCK};
    if (!read_u32(statement, 0, &record.block.height) || !read_hash(statement, 1, record.block.hash) ||
        !read_u32(statement, 2, &record.block.timestamp))
        return BTC_ERR_INVALID_DATA;
    return callback(ctx, &record);
}

static btc_error load_txs(sqlite_store* store, wallet_record_cb callback, void* ctx)
{
    btc_error error = BTC_OK;
    sqlite3_stmt* outputs_statement = prepare(store, "SELECT n, branch, key_index FROM outputs WHERE txid = ? ORDER BY n");
    if (!outputs_statement)
        return finish_statement(store, NULL);
    sqlite3_stmt* statement = prepare(store, "SELECT txid, height, position, time, raw FROM txs ORDER BY height, position");
    while (!error && next_row(statement))
        error = load_tx(statement, outputs_statement, callback, ctx);
    const btc_error statement_error = finish_statement(store, statement);
    sqlite3_finalize(outputs_statement); /* its errors are already known */
    return error ? error : statement_error;
}

static btc_error load_blocks(sqlite_store* store, wallet_record_cb callback, void* ctx)
{
    btc_error error = BTC_OK;
    sqlite3_stmt* statement = prepare(store, "SELECT height, hash, time FROM blocks ORDER BY height");
    while (!error && next_row(statement))
        error = load_block(statement, callback, ctx);
    const btc_error statement_error = finish_statement(store, statement);
    return error ? error : statement_error;
}

/* what was undone isn't in the tables any more, so there is no such record */
static btc_error sqlite_load(wallet_store* base, wallet_record_cb callback, void* ctx, bool* incomplete_out)
{
    sqlite_store* store = (sqlite_store*)base;
    *incomplete_out = false; /* SQLite can always tell the difference between incomplete and damaged */
    btc_error error = BTC_OK;
    for (uint32_t branch = 0; branch < WALLET_BRANCH_COUNT && !error; branch++)
        error = load_next_index(store, branch, callback, ctx);
    if (!error)
        error = load_txs(store, callback, ctx);
    if (!error)
        error = load_blocks(store, callback, ctx);
    return error;
}

/* =================================== */
/* KEYS */
/* =================================== */

static const char SECRET_NONE[] = "none";

static btc_error write_secret(sqlite_store* store, const wallet_secret* secret)
{
    /* what isn't bound is NULL */
    sqlite3_stmt* statement = prepare(store, "INSERT INTO secrets (id, type, value, salt, scrypt_n, scrypt_r, scrypt_p) VALUES (0, ?, ?, ?, ?, ?, ?)");
    sqlite3_bind_text(statement, 1, secret->exists ? WALLET_SECRET_TYPE : SECRET_NONE, -1, SQLITE_STATIC);
    if (secret->is_encrypted) {
        sqlite3_bind_blob(statement, 2, secret->value, (int)secret->length, SQLITE_STATIC);
        sqlite3_bind_blob(statement, 3, secret->salt, sizeof(secret->salt), SQLITE_STATIC);
        sqlite3_bind_int64(statement, 4, secret->scrypt_n);
        sqlite3_bind_int64(statement, 5, secret->scrypt_r);
        sqlite3_bind_int64(statement, 6, secret->scrypt_p);
    } else {
        sqlite3_bind_text(statement, 2, (const char*)secret->value, (int)secret->length, SQLITE_STATIC);
    }
    return execute(store, statement);
}

static btc_error read_secret(sqlite_store* store, wallet_secret* secret_out)
{
    btc_error result = BTC_ERR_INVALID_DATA;
    sqlite3_stmt* statement = prepare(store, "SELECT type, value, salt, scrypt_n, scrypt_r, scrypt_p FROM secrets WHERE id = 0");
    if (next_row(statement)) {
        const char* type = (const char*)sqlite3_column_text(statement, 0);
        const void* value = sqlite3_column_blob(statement, 1);
        const int length = sqlite3_column_bytes(statement, 1);
        if (type && strcmp(type, SECRET_NONE) == 0) {
            result = length == 0 && sqlite3_column_type(statement, 2) == SQLITE_NULL ? BTC_OK : BTC_ERR_INVALID_DATA;
        } else if (type && strcmp(type, WALLET_SECRET_TYPE) != 0) {
            result = BTC_ERR_NEWER_VERSION;
        } else if (type && value && length < (int)sizeof(secret_out->value)) {
            memcpy(secret_out->value, value, (size_t)length);
            secret_out->length = (size_t)length;
            secret_out->exists = true;
            secret_out->is_encrypted = sqlite3_column_type(statement, 2) != SQLITE_NULL;
            result = BTC_OK;
        }
    }
    if (!result && secret_out->is_encrypted) {
        const void* salt = sqlite3_column_blob(statement, 2);
        if (salt && sqlite3_column_bytes(statement, 2) == WALLET_SALT_LENGTH && read_u32(statement, 3, &secret_out->scrypt_n) &&
            read_u32(statement, 4, &secret_out->scrypt_r) && read_u32(statement, 5, &secret_out->scrypt_p))
            memcpy(secret_out->salt, salt, WALLET_SALT_LENGTH);
        else
            result = BTC_ERR_INVALID_DATA;
    }
    const btc_error error = finish_statement(store, statement);
    return error ? error : result;
}

static btc_error read_descriptor(sqlite_store* store, char descriptor_out[WALLET_MAX_DESCRIPTOR_SIZE])
{
    sqlite3_stmt* statement = prepare(store, "SELECT value FROM meta WHERE key = 'descriptor'");
    const char* text = next_row(statement) ? (const char*)sqlite3_column_text(statement, 0) : NULL;
    const bool valid = text && strlen(text) < WALLET_MAX_DESCRIPTOR_SIZE;
    if (valid)
        strcpy(descriptor_out, text);
    const btc_error error = finish_statement(store, statement);
    return error || valid ? error : BTC_ERR_INVALID_DATA;
}

static btc_error read_genesis(sqlite_store* store, uint256 genesis_out)
{
    sqlite3_stmt* statement = prepare(store, "SELECT value FROM meta WHERE key = 'genesis'");
    const bool valid = next_row(statement) && read_hash(statement, 0, genesis_out);
    const btc_error error = finish_statement(store, statement);
    return error || valid ? error : BTC_ERR_INVALID_DATA;
}

static btc_error sqlite_read_keys(wallet_store* base, wallet_keys* keys_out)
{
    sqlite_store* store = (sqlite_store*)base;
    sqlite3_int64 birthday = 0;
    memset(keys_out, 0, sizeof(*keys_out));
    btc_error error = read_genesis(store, keys_out->genesis);
    if (!error)
        error = read_descriptor(store, keys_out->descriptor);
    if (!error)
        error = get_meta(store, "birthday", &birthday);
    if (!error)
        error = read_secret(store, &keys_out->secret);
    keys_out->birthday = birthday > 0 ? (uint64_t)birthday : 0;
    if (error)
        btc_mem_zero(keys_out, sizeof(*keys_out));
    return error;
}

/* =================================== */
/* OPEN AND CLOSE */
/* =================================== */

/* Is it a SQLite file? Never open the file without SQLite for this: when a process closes a file, it loses all of its
   fcntl locks on this file, also those of another connection. SQLite knows that and waits. This also doesn't read a
   journal yet, which could belong to another file with the same name */
static bool has_sqlite_format(sqlite_store* store)
{
    char start[sizeof(SQLITE_MAGIC)];
    sqlite3_file* file = NULL;
    return sqlite3_file_control(store->db, "main", SQLITE_FCNTL_FILE_POINTER, &file) == SQLITE_OK && file && file->pMethods &&
           file->pMethods->xRead(file, start, sizeof(start), 0) == SQLITE_OK && memcmp(start, SQLITE_MAGIC, sizeof(start)) == 0;
}

/* settings that aren't stored in the file */
static btc_error configure(sqlite_store* store)
{
    sqlite3_busy_timeout(store->db, 500); /* ms, a program could be closing the file right now */
    /* Lose nothing after a crash or a power failure, overwrite what is deleted, and lock the file until it is closed.
       A journal can contain everything that the file contains, and SQLite gives it the same permissions */
    return run_sql(store, "PRAGMA foreign_keys = ON;"
                          "PRAGMA secure_delete = ON;"
                          "PRAGMA synchronous = EXTRA;"
                          "PRAGMA fullfsync = ON;"
                          "PRAGMA temp_store = MEMORY;"
                          "PRAGMA trusted_schema = OFF;"
                          "PRAGMA locking_mode = EXCLUSIVE;"
                          "BEGIN EXCLUSIVE; COMMIT");
}

/* A trigger or a view can change or hide what the wallet writes later, and a table without its constraints takes what
   isn't accepted when the file is loaded. So the tables, indexes and triggers have to be those of a new file */
static btc_error check_schema(sqlite_store* store)
{
    static const char* const query = "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name";
    sqlite3* fresh = NULL;
    sqlite3_stmt* expected = NULL;
    if (sqlite3_open(":memory:", &fresh) != SQLITE_OK || sqlite3_exec(fresh, SCHEMA, NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(fresh, query, -1, &expected, NULL) != SQLITE_OK) {
        sqlite3_close(fresh);
        return BTC_ERR_FILE;
    }
    sqlite3_stmt* found = prepare(store, query);
    bool same = true;
    for (;;) {
        const bool has_expected = sqlite3_step(expected) == SQLITE_ROW;
        const bool has_found = next_row(found);
        same = has_expected == has_found;
        for (int column = 0; column < 4 && same && has_found; column++) {
            /* the indexes that SQLite creates itself have no text */
            const char* a = (const char*)sqlite3_column_text(expected, column);
            const char* b = (const char*)sqlite3_column_text(found, column);
            same = a && b ? strcmp(a, b) == 0 : !a && !b;
        }
        if (!same || !has_found)
            break;
    }
    sqlite3_finalize(expected);
    sqlite3_close(fresh);
    const btc_error error = finish_statement(store, found);
    return error || same ? error : BTC_ERR_INVALID_DATA;
}

static btc_error check_file(sqlite_store* store)
{
    btc_error error;
    const sqlite3_int64 id = get_pragma(store, "PRAGMA application_id", &error);
    if (error)
        return error;
    if (id != APPLICATION_ID)
        return BTC_ERR_INVALID_DATA;
    const sqlite3_int64 version = get_pragma(store, "PRAGMA user_version", &error);
    if (error)
        return error;
    if (version != SCHEMA_VERSION)
        return version > SCHEMA_VERSION ? BTC_ERR_NEWER_VERSION : BTC_ERR_INVALID_DATA;
    error = check_schema(store);
    if (error)
        return error;

    /* the text "ok" is the only row if there is no error */
    sqlite3_stmt* statement = prepare(store, "PRAGMA integrity_check(1)");
    const bool intact = next_row(statement) && sqlite3_column_text(statement, 0) && strcmp((const char*)sqlite3_column_text(statement, 0), "ok") == 0;
    error = finish_statement(store, statement);
    if (error)
        return error;
    statement = prepare(store, "PRAGMA foreign_key_check");
    const bool inconsistent = next_row(statement);
    error = finish_statement(store, statement);
    if (error)
        return error;
    return intact && !inconsistent ? BTC_OK : BTC_ERR_INVALID_DATA;
}

static btc_error fill_new_file(sqlite_store* store, const wallet_keys* keys)
{
    char pragmas[100];
    snprintf(pragmas, sizeof(pragmas), "PRAGMA application_id = %d; PRAGMA user_version = %d", APPLICATION_ID, SCHEMA_VERSION);
    btc_error error = begin(store);
    if (!error)
        error = run_sql(store, pragmas);
    if (!error)
        error = run_sql(store, SCHEMA);
    if (!error) {
        sqlite3_stmt* statement = prepare(store, "INSERT INTO meta (key, value) VALUES ('genesis', ?), ('descriptor', ?)");
        bind_hash(statement, 1, keys->genesis);
        sqlite3_bind_text(statement, 2, keys->descriptor, -1, SQLITE_STATIC);
        error = execute(store, statement);
    }
    if (!error)
        error = set_meta(store, "birthday", (sqlite3_int64)keys->birthday);
    for (uint32_t branch = 0; branch < WALLET_BRANCH_COUNT && !error; branch++)
        error = set_meta(store, NEXT_INDEX_NAMES[branch], 0);
    if (!error)
        error = write_secret(store, &keys->secret);
    return error ? error : sqlite_commit(&store->base);
}

static void sqlite_close(wallet_store* base)
{
    sqlite_store* store = (sqlite_store*)base;
    if (store->db) /* NULL if there was no memory for it */
        sqlite_rollback(base);
    sqlite3_close(store->db);
    btc_free(store);
}

/* the file has to exist, SQLite must not create it */
static btc_error connect(const char* path, sqlite_store** store_out)
{
    sqlite_store* store = btc_calloc(1, sizeof(*store));
    store->base.methods = &btc_wallet_store_sqlite;
    *store_out = store;
    return error_from_sqlite(sqlite3_open_v2(path, &store->db, SQLITE_OPEN_READWRITE, NULL));
}

/* an empty file that only its owner can read. SQLite would use the permissions of all other files */
static btc_error create_file(const char* path)
{
#ifdef _WIN32
    const int fd = _open(path, _O_CREAT | _O_EXCL | _O_RDWR | _O_BINARY, _S_IREAD | _S_IWRITE);
#else
    const int fd = open(path, O_CREAT | O_EXCL | O_RDWR, S_IRUSR | S_IWUSR);
#endif
    if (fd < 0)
        return errno == EEXIST ? BTC_ERR_FILE_EXISTS : BTC_ERR_FILE;
#ifdef _WIN32
    _close(fd);
#else
    close(fd);
#endif
    return BTC_OK;
}

static btc_error sqlite_create(const char* path, const wallet_keys* keys, wallet_store** store_out)
{
    *store_out = NULL;
    btc_error error = create_file(path);
    if (error)
        return error;
    sqlite_store* store;
    error = connect(path, &store);
    if (!error)
        error = configure(store);
    if (!error)
        error = fill_new_file(store, keys);
    if (!error)
        error = check_file(store);
    if (error) {
        sqlite_close(&store->base);
        remove(path); /* it has never contained anything useful */
        return error;
    }
    *store_out = &store->base;
    return BTC_OK;
}

static btc_error sqlite_open(const char* path, wallet_store** store_out)
{
    *store_out = NULL;
    sqlite_store* store;
    btc_error error = connect(path, &store);
    const bool is_sqlite = !error && has_sqlite_format(store);
    if (is_sqlite)
        error = configure(store);
    if (is_sqlite && !error)
        error = check_file(store);
    if (error || !is_sqlite) {
        sqlite_close(&store->base);
        return error;
    }
    *store_out = &store->base;
    return BTC_OK;
}

const wallet_store_methods btc_wallet_store_sqlite = {
    .create = sqlite_create,
    .open = sqlite_open,
    .read_keys = sqlite_read_keys,
    .load = sqlite_load,
    .add = sqlite_add,
    .commit = sqlite_commit,
    .rollback = sqlite_rollback,
    .close = sqlite_close,
};
