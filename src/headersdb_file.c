/*

 The MIT License (MIT)

 Copyright (c) 2017 Jonas Schnelli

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

#include <btc/headersdb_file.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <btc/block.h>
#include <btc/buffer.h>
#include <btc/cstr.h>
#include <btc/memory.h>
#include <btc/serialize.h>
#include <btc/utils.h>
#include <btc/validation.h>

#include "crypto_common.h"

static const unsigned char file_hdr_magic[4] = {0xA8, 0xF0, 0x11, 0xC5}; /* header magic */
static const uint32_t current_version = 1;

#define FILE_START_SIZE 8    /* magic and version */
#define RECORD_SIZE 116      /* hash, height and header */
#define HASH_TABLE_SIZE 256  /* a power of 2 */
#define MEDIAN_TIME_BLOCKS 11

/* The last headers stay in memory, a reorganization can't be longer than this. Old headers are not removed
   one by one but in groups */
static const uint32_t BTC_HEADERS_IN_MEMORY = 144;
static const uint32_t BTC_HEADERS_TO_REMOVE = 36;
/* limit for forks, they are cheap to create on test networks */
static const size_t BTC_MAX_HEADERS_IN_MEMORY = 5000;
/* the time of a header can be 2 hours in the future */
static const int64_t BTC_MAX_FUTURE_TIME_S = 2 * 60 * 60;
/* with pow_allow_min_difficulty, a block with the lowest difficulty is valid after this time */
static const uint32_t BTC_MIN_DIFFICULTY_DELAY_S = 20 * 60;

typedef struct header_entry {
    btc_blockindex index; /* has to be the first one, see entry_of */
    uint256 chainwork;    /* of the chain up to this header */

    /* what is necessary to calculate the next difficulty, without the headers of the last two weeks */
    uint32_t interval_time; /* time of the first block of the interval */
    uint32_t interval_bits; /* the last target that isn't an exception for test networks */

    struct header_entry* next; /* with the same place in the hash table */
} header_entry;

typedef struct {
    const btc_chainparams* chainparams;
    header_entry* table[HASH_TABLE_SIZE];
    size_t count;

    header_entry* tip;
    uint32_t bottom_height; /* there is nothing below in memory */
    uint256 start_hash; /* genesis or checkpoint */
    uint32_t start_height;

    bool use_file;
    FILE* file;
    bool write_failed;
    const char* error;
} headers_db;

/* =================================== */
/* HEADERS IN MEMORY */
/* =================================== */

static header_entry* entry_of(btc_blockindex* index)
{
    return (header_entry*)index;
}

/* The first bytes of a hash are random. The last ones are zero because of the proof of work */
static header_entry** table_slot(headers_db* db, const uint256 hash)
{
    return &db->table[hash[0] % HASH_TABLE_SIZE];
}

static header_entry* find_entry(headers_db* db, const uint256 hash)
{
    header_entry* entry = *table_slot(db, hash);
    while (entry && memcmp(entry->index.hash, hash, BTC_HASH_LENGTH) != 0)
        entry = entry->next;
    return entry;
}

static header_entry* add_entry(headers_db* db, const btc_block_header* header, const uint256 hash, header_entry* parent)
{
    header_entry* entry = btc_calloc(1, sizeof(*entry));
    header_entry** slot = table_slot(db, hash);
    entry->next = *slot;
    *slot = entry;
    db->count++;

    btc_block_header_copy(&entry->index.header, header);
    memcpy(entry->index.hash, hash, BTC_HASH_LENGTH);
    entry->interval_time = header->timestamp;
    entry->interval_bits = header->bits;
    if (parent) {
        entry->index.prev = &parent->index;
        entry->index.height = parent->index.height + 1;
        memcpy(entry->chainwork, parent->chainwork, sizeof(entry->chainwork));
        if (entry->index.height % BTC_DIFFICULTY_INTERVAL != 0) {
            entry->interval_time = parent->interval_time;
            if (header->bits == db->chainparams->pow_limit_bits)
                entry->interval_bits = parent->interval_bits;
        }
    }
    btc_chainwork_add(entry->chainwork, header->bits);
    return entry;
}

/* remove all headers below min_height */
static void remove_entries(headers_db* db, uint32_t min_height)
{
    for (int i = 0; i < HASH_TABLE_SIZE; i++) {
        header_entry** place = &db->table[i];
        while (*place) {
            header_entry* entry = *place;
            if (entry->index.height < min_height) {
                *place = entry->next;
                btc_free(entry);
                db->count--;
                continue;
            }
            if (entry->index.height == min_height)
                entry->index.prev = NULL; /* removed now, or already before */
            place = &entry->next;
        }
    }
    db->bottom_height = min_height;
}

/* replace everything by the first header of the chain */
static void set_start(headers_db* db, const btc_block_header* header, const uint256 hash, uint32_t height)
{
    remove_entries(db, UINT32_MAX);
    db->tip = add_entry(db, header, hash, NULL);
    db->tip->index.height = height;
    db->bottom_height = height;
    db->start_height = height;
    memcpy(db->start_hash, hash, BTC_HASH_LENGTH);
}

/* =================================== */
/* CONSENSUS RULES */
/* =================================== */

static uint32_t expected_bits(const headers_db* db, const header_entry* parent, uint32_t timestamp)
{
    const btc_block_header* last = &parent->index.header;
    if ((parent->index.height + 1) % BTC_DIFFICULTY_INTERVAL == 0)
        return btc_next_target_bits(parent->interval_time, last->timestamp, last->bits, db->chainparams);
    if (!db->chainparams->pow_allow_min_difficulty)
        return last->bits;
    if (timestamp > (uint64_t)last->timestamp + BTC_MIN_DIFFICULTY_DELAY_S)
        return db->chainparams->pow_limit_bits;
    return parent->interval_bits;
}

/* the time has to be later than the median of the last 11 blocks */
static bool is_time_too_old(const header_entry* parent, uint32_t timestamp)
{
    uint32_t times[MEDIAN_TIME_BLOCKS]; /* sorted */
    int count = 0;
    const btc_blockindex* index = &parent->index;
    for (; index && count < MEDIAN_TIME_BLOCKS; index = index->prev) {
        int i = count++;
        for (; i > 0 && times[i - 1] > index->header.timestamp; i--)
            times[i] = times[i - 1];
        times[i] = index->header.timestamp;
    }
    /* directly after a checkpoint, the blocks before it are unknown */
    if (count < MEDIAN_TIME_BLOCKS && parent->index.height + 1 != (uint32_t)count)
        return false;
    return timestamp <= times[count / 2];
}

static bool contradicts_checkpoint(const headers_db* db, uint32_t height, const uint256 hash)
{
    if (height % BTC_DIFFICULTY_INTERVAL != 0 || memcmp(db->chainparams->genesisblockhash, btc_chainparams_main.genesisblockhash, BTC_HASH_LENGTH) != 0)
        return false;
    for (size_t i = 0; i < sizeof(btc_mainnet_checkpoint_array) / sizeof(btc_mainnet_checkpoint_array[0]); i++) {
        if (btc_mainnet_checkpoint_array[i].height == height) {
            uint256 expected;
            utils_uint256_sethex((char*)btc_mainnet_checkpoint_array[i].hash, expected);
            return memcmp(expected, hash, BTC_HASH_LENGTH) != 0;
        }
    }
    return false;
}

static bool is_valid(const headers_db* db, const header_entry* parent, const btc_block_header* header, const uint256 hash)
{
    return btc_check_proof_of_work(hash, header->bits, db->chainparams) &&
           header->bits == expected_bits(db, parent, header->timestamp) &&
           !is_time_too_old(parent, header->timestamp) &&
           !contradicts_checkpoint(db, parent->index.height + 1, hash);
}

/* =================================== */
/* FILE */
/* =================================== */

/* after a gap in the file, the headers behind it couldn't be loaded any more */
static void stop_writing(headers_db* db)
{
    fclose(db->file);
    db->file = NULL;
    db->write_failed = true;
}

static void write_header(headers_db* db, const btc_blockindex* index)
{
    if (!db->file)
        return;

    cstring* record = cstr_new_sz(RECORD_SIZE + 1);
    ser_u256(record, index->hash);
    ser_u32(record, index->height);
    btc_block_header_serialize(record, &index->header);
    if (fwrite(record->str, record->len, 1, db->file) != 1)
        stop_writing(db);
    cstr_free(record, true);
}

/* what would happen to a header that isn't in memory */
static enum btc_headers_db_result check_new_header(const headers_db* db, const header_entry* parent, const btc_block_header* header, const uint256 hash, bool loading)
{
    if (!parent)
        return BTC_HEADER_NO_PARENT;
    if (!is_valid(db, parent, header, hash))
        return BTC_HEADER_INVALID;
    if (!loading && header->timestamp > (int64_t)time(NULL) + BTC_MAX_FUTURE_TIME_S)
        return BTC_HEADER_POSTPONED;
    if (db->count >= BTC_MAX_HEADERS_IN_MEMORY && parent != db->tip)
        return BTC_HEADER_POSTPONED;
    return BTC_HEADER_CONNECTED;
}

static enum btc_headers_db_result connect_header(headers_db* db, const btc_block_header* header, bool loading, btc_blockindex** index_out)
{
    uint256 hash;
    btc_block_header_hash(header, hash);
    *index_out = NULL;

    header_entry* entry = find_entry(db, hash);
    const bool is_new = !entry;
    if (is_new) {
        header_entry* parent = find_entry(db, header->prev_block);
        const enum btc_headers_db_result result = check_new_header(db, parent, header, hash, loading);
        if (result != BTC_HEADER_CONNECTED)
            return result;
        entry = add_entry(db, header, hash, parent);
        if (!loading)
            write_header(db, &entry->index);
    }
    *index_out = &entry->index;

    /* the first one wins if there are two chains with the same work */
    const bool is_best = btc_target_compare(entry->chainwork, db->tip->chainwork) > 0;
    if (is_best) {
        db->tip = entry;
        if (entry->index.height > db->bottom_height + BTC_HEADERS_IN_MEMORY + BTC_HEADERS_TO_REMOVE)
            remove_entries(db, entry->index.height - BTC_HEADERS_IN_MEMORY);
    }
    return is_new || is_best ? BTC_HEADER_CONNECTED : BTC_HEADER_KNOWN;
}

static bool set_checkpoint(headers_db* db, const btc_checkpoint* checkpoint)
{
    btc_block_header header;
    uint256 hash;
    if (db->count != 1 || checkpoint->height % BTC_DIFFICULTY_INTERVAL != 0)
        return false;

    /* the rest of the header is unknown, but not necessary to continue the chain */
    memset(&header, 0, sizeof(header));
    header.timestamp = checkpoint->timestamp;
    header.bits = checkpoint->target;
    utils_uint256_sethex((char*)checkpoint->hash, hash);
    set_start(db, &header, hash, checkpoint->height);
    return true;
}

/* the first header of a file belongs to the genesis block or to a checkpoint */
static bool find_start(headers_db* db, const btc_block_header* first)
{
    if (memcmp(first->prev_block, db->start_hash, BTC_HASH_LENGTH) == 0)
        return true;
    if (memcmp(db->chainparams->genesisblockhash, btc_chainparams_main.genesisblockhash, BTC_HASH_LENGTH) != 0)
        return false;
    for (size_t i = 0; i < sizeof(btc_mainnet_checkpoint_array) / sizeof(btc_mainnet_checkpoint_array[0]); i++) {
        uint256 hash;
        utils_uint256_sethex((char*)btc_mainnet_checkpoint_array[i].hash, hash);
        if (memcmp(first->prev_block, hash, BTC_HASH_LENGTH) == 0)
            return set_checkpoint(db, &btc_mainnet_checkpoint_array[i]);
    }
    return false;
}

/* returns an error, or NULL */
static const char* read_records(headers_db* db)
{
    uint8_t record[RECORD_SIZE];
    long end = FILE_START_SIZE; /* of the records that can be used */
    while (fread(record, sizeof(record), 1, db->file) == 1) {
        struct const_buffer buf = {record + BTC_HASH_LENGTH + 4, sizeof(record) - BTC_HASH_LENGTH - 4};
        btc_block_header header;
        btc_blockindex* index;
        uint256 hash;
        btc_block_header_deserialize(&header, &buf);
        btc_block_header_hash(&header, hash);
        const bool damaged = memcmp(hash, record, BTC_HASH_LENGTH) != 0;
        if (end == FILE_START_SIZE && (damaged || !find_start(db, &header)))
            return "the headers file is damaged or belongs to a different chain";
        if (damaged || connect_header(db, &header, true, &index) == BTC_HEADER_INVALID)
            break;
        end += RECORD_SIZE;
    }
    if (ferror(db->file))
        return "can't read the headers file";

    /* Continue after the last valid record. This is also necessary to write after reading */
    return fseek(db->file, end, SEEK_SET) == 0 ? NULL : "can't write the headers file";
}

/* returns an error, or NULL */
static const char* open_file(headers_db* db, const char* path)
{
    uint8_t start[FILE_START_SIZE];
    db->file = fopen(path, "r+b");
    if (!db->file && errno == ENOENT)
        db->file = fopen(path, "w+b");
    if (!db->file)
        return "can't open or create the headers file";

    const size_t len = fread(start, 1, sizeof(start), db->file);
    if (len == 0 && !ferror(db->file)) {
        memcpy(start, file_hdr_magic, sizeof(file_hdr_magic));
        write_le32(start + sizeof(file_hdr_magic), current_version);
        if (fseek(db->file, 0, SEEK_SET) != 0 || fwrite(start, sizeof(start), 1, db->file) != 1 || !btc_file_commit(db->file))
            return "can't write the headers file";
        return NULL;
    }
    if (len != sizeof(start) || memcmp(start, file_hdr_magic, sizeof(file_hdr_magic)) != 0)
        return "this isn't a headers file";
    if (read_le32(start + sizeof(file_hdr_magic)) > current_version)
        return "the headers file was written by a newer version";
    return read_records(db);
}

/* =================================== */
/* INTERFACE */
/* =================================== */

static void set_genesis(headers_db* db)
{
    const btc_chainparams* chain = db->chainparams;
    btc_block_header header;
    memset(&header, 0, sizeof(header));
    header.version = 1;
    memcpy(header.merkle_root, chain->genesis_merkle_root, sizeof(header.merkle_root));
    header.timestamp = chain->genesis_timestamp;
    header.bits = chain->pow_limit_bits;
    header.nonce = chain->genesis_nonce;
    set_start(db, &header, chain->genesisblockhash, 0);
}

static void* headers_db_init(const btc_chainparams* chainparams, bool inmem_only)
{
    headers_db* db = btc_calloc(1, sizeof(*db));
    db->chainparams = chainparams;
    db->use_file = !inmem_only;
    db->error = "";
    set_genesis(db);
    return db;
}

static void headers_db_free(void* ctx)
{
    headers_db* db = ctx;
    if (!db)
        return;
    if (db->file)
        fclose(db->file);
    remove_entries(db, UINT32_MAX);
    btc_free(db);
}

static bool headers_db_load(void* ctx, const char* filename)
{
    headers_db* db = ctx;
    if (!db->use_file)
        return true;
    if (db->file || db->count != 1) {
        db->error = "there are already headers";
        return false;
    }

    cstring* path = cstr_new(filename);
    if (!filename) {
        btc_get_default_datadir(path);
        cstr_append_buf(path, "/headers.db", strlen("/headers.db"));
    }
    const char* error = open_file(db, path->str);
    cstr_free(path, true);
    if (error) {
        db->error = error;
        if (db->file)
            fclose(db->file);
        db->file = NULL;
        set_genesis(db);
    }
    return !error;
}

static void headers_db_fill_blocklocator(void* ctx, vector* blocklocators)
{
    headers_db* db = ctx;
    const btc_blockindex* index = &db->tip->index;
    const uint8_t* last = NULL;
    uint32_t step = 1;
    /* the last 10 headers, then with larger and larger gaps */
    for (int count = 1; index; count++) {
        uint8_t* hash = btc_malloc(BTC_HASH_LENGTH);
        memcpy(hash, index->hash, BTC_HASH_LENGTH);
        vector_add(blocklocators, hash);
        last = hash;
        if (count >= 10)
            step *= 2;
        for (uint32_t i = 0; index && i < step; i++)
            index = index->prev;
    }
    if (memcmp(last, db->start_hash, BTC_HASH_LENGTH) != 0) {
        uint8_t* hash = btc_malloc(BTC_HASH_LENGTH);
        memcpy(hash, db->start_hash, BTC_HASH_LENGTH);
        vector_add(blocklocators, hash);
    }
}

static enum btc_headers_db_result headers_db_connect(void* ctx, const btc_block_header* header, btc_blockindex** index_out)
{
    return connect_header(ctx, header, false, index_out);
}

static enum btc_headers_db_result headers_db_check(void* ctx, const btc_block_header* header)
{
    headers_db* db = ctx;
    uint256 hash;
    btc_block_header_hash(header, hash);
    if (find_entry(db, hash))
        return BTC_HEADER_KNOWN;
    return check_new_header(db, find_entry(db, header->prev_block), header, hash, false);
}

static btc_blockindex* headers_db_get_tip(void* ctx)
{
    headers_db* db = ctx;
    return &db->tip->index;
}

static btc_blockindex* headers_db_find(void* ctx, const uint256 hash)
{
    header_entry* entry = find_entry(ctx, hash);
    return entry ? &entry->index : NULL;
}

static bool headers_db_disconnect_tip(void* ctx)
{
    headers_db* db = ctx;
    if (!db->tip->index.prev)
        return false;
    db->tip = entry_of(db->tip->index.prev);
    return true;
}

static bool headers_db_has_checkpoint_start(void* ctx)
{
    const headers_db* db = ctx;
    return db->start_height != 0;
}

static bool headers_db_set_checkpoint_start(void* ctx, const btc_checkpoint* checkpoint)
{
    return set_checkpoint(ctx, checkpoint);
}

static bool headers_db_commit(void* ctx)
{
    headers_db* db = ctx;
    if (db->file && !btc_file_commit(db->file))
        stop_writing(db);
    return !db->write_failed;
}

static const char* headers_db_last_error(void* ctx)
{
    const headers_db* db = ctx;
    return db->error;
}

const btc_headers_db_interface btc_headers_db_interface_file = {
    headers_db_init,
    headers_db_free,
    headers_db_load,
    headers_db_fill_blocklocator,
    headers_db_connect,
    headers_db_check,
    headers_db_get_tip,
    headers_db_find,
    headers_db_disconnect_tip,
    headers_db_has_checkpoint_start,
    headers_db_set_checkpoint_start,
    headers_db_commit,
    headers_db_last_error};
