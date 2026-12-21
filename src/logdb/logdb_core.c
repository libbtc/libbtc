/*

 The MIT License (MIT)

 Copyright (c) 2016 Jonas Schnelli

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

#include <logdb/logdb.h>
#include <logdb/logdb_memdb_llist.h>
#include <logdb/logdb_memdb_rbtree.h>
#include <btc/memory.h>
#include <btc/serialize.h>

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

/* reduce sha256 hash to 16 bytes for checksum */
#define kLOGDB_DEFAULT_HASH_LEN 16
#define kLOGDB_DEFAULT_VERSION 1
#define kLOGDB_READ_CHUNK 65536

static const unsigned char file_hdr_magic[4] = {0xF9, 0xAA, 0x03, 0xBA}; /* header magic */
static const unsigned char record_magic[8] = {0x88, 0x61, 0xAD, 0xFC, 0x5A, 0x11, 0x22, 0xF8}; /* record magic */


logdb_log_db* logdb_new_internal()
{
    logdb_log_db* db;
    db = btc_calloc(1, sizeof(*db));
    db->mem_mapper = NULL;
    db->cache_head = NULL;
    db->hashlen = kLOGDB_DEFAULT_HASH_LEN;
    db->version = kLOGDB_DEFAULT_VERSION;
    db->support_flags = 0; /* reserved for future changes */
    btc_sha256_init(&db->hashctx);

    return db;
}

logdb_log_db* logdb_new()
{
    logdb_log_db* db = logdb_new_internal();

    /* use a linked list for default memory mapping */
    /* Will be slow */
    logdb_set_memmapper(db, &logdb_llistdb_mapper, NULL);

    return db;
}

logdb_log_db* logdb_rbtree_new()
{
    logdb_log_db* db = logdb_new_internal();

    /* use a red black tree as default memory mapping */
    logdb_set_memmapper(db, &logdb_rbtree_mapper, NULL);
    return db;
}

logdb_txn* logdb_txn_new()
{
    logdb_txn* txn;
    txn = btc_calloc(1, sizeof(*txn));
    txn->txn_head = NULL;
    return txn;
}

void logdb_free_txn_records(logdb_txn* txn)
{
    /* free the unwritten records list */
    logdb_record *rec = txn->txn_head;
    while (rec)
    {
        logdb_record *prev_rec = rec->prev;
        logdb_record_free(rec);
        rec = prev_rec;
    }
    txn->txn_head = NULL;
}

void logdb_txn_free(logdb_txn* txn)
{
    if (!txn)
        return;

    logdb_free_txn_records(txn);
    btc_free(txn);
}

void logdb_set_memmapper(logdb_log_db* db, logdb_memmapper *mapper, void *ctx)
{
    /* allow the previos memory mapper to do a cleanup */
    if (db->mem_mapper && db->mem_mapper->cleanup_cb)
        db->mem_mapper->cleanup_cb(db->cb_ctx);
    db->cb_ctx = NULL;

    db->mem_mapper = mapper;
    if (db->mem_mapper && db->mem_mapper->init_cb)
        db->mem_mapper->init_cb(db);

    if (ctx)
        db->cb_ctx = ctx;
}

void logdb_free_cachelist(logdb_log_db* db)
{
    /* free the unwritten records list */
    logdb_record *rec = db->cache_head;
    while (rec)
    {
        logdb_record *prev_rec = rec->prev;
        logdb_record_free(rec);
        rec = prev_rec;
    }
    db->cache_head = NULL;
}

void logdb_free(logdb_log_db* db)
{
    if (!db)
        return;

    if (db->file)
    {
        fclose(db->file);
        db->file = NULL;
    }

    logdb_free_cachelist(db);

    /* allow the memory mapper to do a cleanup */
    if (db->mem_mapper && db->mem_mapper->cleanup_cb)
        db->mem_mapper->cleanup_cb(db->cb_ctx);

    btc_free(db);
}

static logdb_bool logdb_load_failed(logdb_log_db* handle, enum logdb_error *error, enum logdb_error code)
{
    /* close the file, new records must not get appended to a database we could not read */
    if (handle->file)
    {
        fclose(handle->file);
        handle->file = NULL;
    }
    if (error != NULL)
        *error = code;
    return false;
}

static logdb_bool logdb_write_header(logdb_log_db* handle)
{
    /* write header magic, version & support flags */
    uint32_t v;
    if (fwrite(file_hdr_magic, 4, 1, handle->file) != 1)
        return false;
    v = htole32(handle->version);
    if (fwrite(&v, sizeof(v), 1, handle->file) != 1) /* uint32_t, LE */
        return false;
    v = htole32(handle->support_flags);
    if (fwrite(&v, sizeof(v), 1, handle->file) != 1) /* uint32_t, LE */
        return false;
    return fflush(handle->file) == 0;
}

static logdb_bool logdb_read_header(logdb_log_db* handle)
{
    /* read file magic, version, etc. */
    unsigned char buf[4];
    uint32_t v;
    if (fread(buf, 4, 1, handle->file) != 1 || memcmp(buf, file_hdr_magic, 4) != 0)
        return false;

    /* read and set version */
    if (fread(&v, sizeof(v), 1, handle->file) != 1)
        return false;
    handle->version = le32toh(v);

    /* read and set support flags */
    if (fread(&v, sizeof(v), 1, handle->file) != 1)
        return false;
    handle->support_flags = le32toh(v);
    return true;
}

logdb_bool logdb_load(logdb_log_db* handle, const char *file_path, logdb_bool create, enum logdb_error *error)
{
    logdb_record *rec;
    enum logdb_error record_error = LOGDB_SUCCESS;

    if (handle->file != NULL)
    {
        /* keep the open file */
        if (error != NULL)
            *error = LOGDB_ERROR_FILE_ALREADY_OPEN;
        return false;
    }

    /* the checksums are chained, always start from the beginning */
    btc_sha256_init(&handle->hashctx);

    handle->file = fopen(file_path, create ? "w+b" : "r+b");
    if (handle->file == NULL)
        return logdb_load_failed(handle, error, LOGDB_ERROR_FOPEN_FAILED);

    if (create)
    {
        if (!logdb_write_header(handle))
            return logdb_load_failed(handle, error, LOGDB_ERROR_DATASTREAM_ERROR);
    }
    else
    {
        if (!logdb_read_header(handle))
            return logdb_load_failed(handle, error, LOGDB_ERROR_WRONG_FILE_FORMAT);

        rec = logdb_record_new();
        while (logdb_record_deser_from_file(rec, handle, &record_error))
        {
            /* if a memory mapping function was provided,
             pass the record together with the context to
             this function.
             */
            if (handle->mem_mapper && handle->mem_mapper->append_cb)
                handle->mem_mapper->append_cb(handle->cb_ctx, true, rec);
        }
        logdb_record_free(rec);

        if (record_error != LOGDB_SUCCESS)
            return logdb_load_failed(handle, error, record_error);

        /* a file positioning call is required when switching from reading to writing */
        if (fseek(handle->file, 0, SEEK_END) != 0)
            return logdb_load_failed(handle, error, LOGDB_ERROR_DATASTREAM_ERROR);
    }

    if (error != NULL)
        *error = LOGDB_SUCCESS;
    return true;
}

logdb_bool logdb_flush(logdb_log_db* db)
{
    logdb_record *flush_rec;
    logdb_record *rec;
    btc_sha256_ctx hashctx_start;
    long file_start;
    logdb_bool success = true;

    if (!db->file)
        return false;

    /* state for a rollback */
    hashctx_start = db->hashctx;
    file_start = ftell(db->file);
    if (file_start < 0)
        return false;

    flush_rec = db->cache_head;

    /* search deepest non written record */
    while (flush_rec != NULL)
    {
        if (flush_rec->written == true)
        {
            flush_rec = flush_rec->next;
            break;
        }

        if (flush_rec->prev != NULL)
            flush_rec = flush_rec->prev;
        else
            break;
    }

    /* write records */
    for (rec = flush_rec; rec != NULL && success; rec = rec->next)
        success = logdb_write_record(db, rec);

    /* write errors (disk full, etc.) may only show up when the buffer gets written */
    if (fflush(db->file) != 0)
        success = false;

    if (!success)
    {
        /* keep the records in the cache and remove what we have written so far, this allows to try it again */
        db->hashctx = hashctx_start;
        clearerr(db->file);
        logdb_bool restored = fseek(db->file, file_start, SEEK_SET) == 0;
#ifndef _WIN32
        if (ftruncate(fileno(db->file), file_start) != 0)
            restored = false;
#endif
        if (!restored)
        {
            /* unknown file state, don't touch it anymore */
            fclose(db->file);
            db->file = NULL;
        }
        return false;
    }

    for (rec = flush_rec; rec != NULL; rec = rec->next)
        rec->written = true;

    /*reset cache list
      no need to longer cache the written records
    */
    logdb_free_cachelist(db);

    return true;
}

void logdb_delete(logdb_log_db* db, logdb_txn *txn, cstring *key)
{
    if (key == NULL)
        return;

    /* A NULL value will result in a delete-mode record */
    logdb_append(db, txn, key, NULL);
}

void logdb_append(logdb_log_db* db, logdb_txn *txn, cstring *key, cstring *val)
{
    logdb_record *rec;
    logdb_record *current_head;

    if (key == NULL)
        return;
    
    rec = logdb_record_new();
    logdb_record_set(rec, key, val);
    if (txn)
        current_head = txn->txn_head;
    else
        current_head = db->cache_head;

    /* if the list is NOT empty, link the current head */
    if (current_head != NULL)
        current_head->next = rec;

    /* link to previous element */
    rec->prev = current_head;

    /* set the current head */
    if (txn)
        txn->txn_head = rec;
    else
        db->cache_head = rec;

    /* update mem mapped database (only non TXN) */
    if (db->mem_mapper && db->mem_mapper->append_cb &&!txn)
        db->mem_mapper->append_cb(db->cb_ctx, false, rec);
}

void logdb_txn_commit(logdb_log_db* db, logdb_txn *txn)
{
    logdb_record *work_head = txn->txn_head;
    /* search deepest non written record */
    while (work_head != NULL)
    {
        if (work_head->prev != NULL)
            work_head = work_head->prev;
        else
            break;
    }
    /* write records */
    while (work_head != NULL)
    {
        logdb_append(db, NULL, work_head->key, work_head->value);
        work_head = work_head->next;
    }
}

cstring * logdb_find_cache(logdb_log_db* db, cstring *key)
{
    return logdb_record_find_desc(db->cache_head, key);
}

cstring * logdb_find(logdb_log_db* db, cstring *key)
{
    if (db->mem_mapper && db->mem_mapper->find_cb)
        return db->mem_mapper->find_cb(db, key);

    return NULL;
}

size_t logdb_count_keys(logdb_log_db* db)
{
    if (db->mem_mapper && db->mem_mapper->size_cb)
        return db->mem_mapper->size_cb(db);

    return 0;
}

size_t logdb_cache_size(logdb_log_db* db)
{
    return logdb_record_height(db->cache_head);
}

logdb_bool logdb_write_record(logdb_log_db* db, logdb_record *rec)
{
    btc_sha256_ctx ctx = db->hashctx;
    btc_sha256_ctx ctx_final;
    uint8_t hash[BTC_SHA256_DIGEST_LENGTH];

    /* serialize record to buffer */
    cstring *serbuf = cstr_new_sz(1024);
    logdb_record_ser(rec, serbuf);

    /* create hash of the body */
    btc_sha256_raw((const uint8_t*)serbuf->str, serbuf->len, hash);

    /* write record header */
    if (fwrite(record_magic, 8, 1, db->file) != 1) {
        cstr_free(serbuf, true);
        return false;
    }
    btc_sha256_update(&ctx, record_magic, 8);

    /* write partial hash as body checksum&indicator (body start) */
    if (fwrite(hash, db->hashlen, 1, db->file) != 1) {
        cstr_free(serbuf, true);
        return false;
    }
    btc_sha256_update(&ctx, hash, db->hashlen);

    /* write the body */
    if (fwrite(serbuf->str, serbuf->len, 1, db->file) != 1) {
        cstr_free(serbuf, true);
        return false;
    }
    btc_sha256_update(&ctx, (uint8_t *)serbuf->str, serbuf->len);

    /* write partial hash as body checksum&indicator (body end) */
    if (fwrite(hash, db->hashlen, 1, db->file) != 1) {
        cstr_free(serbuf, true);
        return false;
    }
    btc_sha256_update(&ctx, hash, db->hashlen);
    
    cstr_free(serbuf, true);

    ctx_final = ctx;
    btc_sha256_final(&ctx_final, hash);
    if (fwrite(hash, db->hashlen, 1, db->file) != 1)
        return false;
    db->hashctx = ctx;

    return true;
}

/* read a string with a length that can't be trusted: the buffer only grows with the available data */
static logdb_bool logdb_read_str(FILE *file, cstring *str, size_t len)
{
    cstr_resize(str, 0);
    while (str->len < len)
    {
        size_t pos = str->len;
        size_t chunk = len - pos;
        if (chunk > kLOGDB_READ_CHUNK)
            chunk = kLOGDB_READ_CHUNK;
        if (!cstr_resize(str, pos + chunk))
            return false;
        if (fread(str->str + pos, 1, chunk, file) != chunk)
            return false;
    }
    return true;
}

logdb_bool logdb_record_deser_from_file(logdb_record* rec, logdb_log_db *db, enum logdb_error *error)
{
    uint32_t len = 0;
    btc_sha256_ctx ctx = db->hashctx; /* prepare a copy of context that allows rollback */
    btc_sha256_ctx ctx_final;
    uint8_t magic_buf[8];
    uint8_t hashcheck[BTC_SHA256_DIGEST_LENGTH];
    unsigned char check[BTC_SHA256_DIGEST_LENGTH];

    /* prepate a buffer for the raw varint data */
    uint8_t readbuf[BTC_VARLEN_MAX_SIZE];
    size_t buflen = sizeof(readbuf);
    size_t magic_len;

    *error = LOGDB_SUCCESS;

    /* read record magic */
    magic_len = fread(magic_buf, 1, sizeof(magic_buf), db->file);
    if (magic_len == 0 && !ferror(db->file))
    {
        /* end of file reached */
        return false;
    }
    if (magic_len != sizeof(magic_buf) || memcmp(magic_buf, record_magic, sizeof(magic_buf)) != 0)
    {
        *error = LOGDB_ERROR_DATASTREAM_ERROR;
        return false;
    }
    btc_sha256_update(&ctx, magic_buf, 8);

    /* read start hash/magic per record */
    if (fread(hashcheck, db->hashlen, 1, db->file) != 1)
    {
        *error = LOGDB_ERROR_DATASTREAM_ERROR;
        return false;
    }
    btc_sha256_update(&ctx, hashcheck, db->hashlen);

    /* read record mode (write / delete) */
    if (fread(&rec->mode, 1, 1, db->file) != 1 ||
        (rec->mode != RECORD_TYPE_WRITE && rec->mode != RECORD_TYPE_ERASE))
    {
        *error = LOGDB_ERROR_DATASTREAM_ERROR;
        return false;
    }

    btc_sha256_update(&ctx, (const uint8_t *)&rec->mode, 1);

    /* key */
    if (!deser_varlen_file(&len, db->file, readbuf, &buflen))
    {
        *error = LOGDB_ERROR_DATASTREAM_ERROR;
        return false;
    }

    btc_sha256_update(&ctx, readbuf, buflen);

    if (!logdb_read_str(db->file, rec->key, len))
    {
        *error = LOGDB_ERROR_DATASTREAM_ERROR;
        return false;
    }

    btc_sha256_update(&ctx, (const uint8_t *)rec->key->str, len);

    /* the record gets reused, don't keep the value of the previous one */
    cstr_resize(rec->value, 0);

    if (rec->mode == RECORD_TYPE_WRITE)
    {
        /* read value (not for delete mode) */
        buflen = sizeof(readbuf);
        if (!deser_varlen_file(&len, db->file, readbuf, &buflen))
        {
            *error = LOGDB_ERROR_DATASTREAM_ERROR;
            return false;
        }

        btc_sha256_update(&ctx, readbuf, buflen);

        if (!logdb_read_str(db->file, rec->value, len))
        {
            *error = LOGDB_ERROR_DATASTREAM_ERROR;
            return false;
        }

        btc_sha256_update(&ctx, (const uint8_t *)rec->value->str, len);
    }

    /* read start hash/magic per record */
    if (fread(hashcheck, db->hashlen, 1, db->file) != 1)
    {
        /* very likely end of file reached */
        *error = LOGDB_ERROR_DATASTREAM_ERROR;
        return false;
    }
    btc_sha256_update(&ctx, hashcheck, db->hashlen);

    /* generate final checksum in a context copy */
    ctx_final = ctx;
    btc_sha256_final(&ctx_final, hashcheck);

    /* read checksum from file, compare */
    if (fread(check, 1, db->hashlen, db->file) != db->hashlen)
    {
        *error = LOGDB_ERROR_DATASTREAM_ERROR;
        return false;
    }

    if (memcmp(hashcheck,check,(size_t)db->hashlen) != 0)
    {
        *error = LOGDB_ERROR_CHECKSUM;
        return false;
    }

    /* mark record as written because we have
      just loaded it from disk */
    rec->written = true;

    /* update sha256 context */
    db->hashctx = ctx;
    return true;
}
