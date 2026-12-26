/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* fork and kill aren't part of C, Linux hides them in strict C99. Has to be the first line of code */
#define _DEFAULT_SOURCE 1

#include "logdb.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifndef _WIN32
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <btc/cstr.h>
#include <btc/memory.h>
#include <btc/serialize.h>
#include <btc/sha2.h>
#include <btc/utils.h>

#include "alloc_count.h"
#include "utest.h"

#define TEST_FILE "logdb_tests.db"
#define OTHER_FILE "logdb_tests_other.db"

#define FILE_HEADER_SIZE 32
#define COMMIT_HEADER_SIZE 24

/* The example in doc/logdb.md, calculated with a Python script. The salt is 00 01 02 ... 0b */
static const char EXAMPLE_HEADER[] = "6c6f6764620d0a1a01000000000102030405060708090a0b9d371aeee02111ef";
static const char EXAMPLE_COMMIT_1[] = "010000000f0000009e228b1590494d67f07586211d087a75010500000068656c6c6f0200000000";
static const char EXAMPLE_COMMIT_2[] = "02000000090000006c70bea2ce09d6c9c131b67cc579331e0304000000000102ff";

/* =================================== */
/* HELPERS */
/* =================================== */

static uint32_t random_state = 2463534242u;

/* always the same numbers, so that a failure can be repeated */
static uint32_t random_below(uint32_t limit)
{
    random_state ^= random_state << 13;
    random_state ^= random_state >> 17;
    random_state ^= random_state << 5;
    return random_state % limit;
}

static void write_file(const char* path, const void* data, size_t size)
{
    FILE* file = fopen(path, "wb");
    assert(file);
    const size_t written = fwrite(data, 1, size, file);
    assert(written == size);
    (void)written;
    fclose(file);
}

static cstring* read_file(const char* path)
{
    char buffer[4096];
    size_t size;
    cstring* data = cstr_new_sz(sizeof(buffer));
    FILE* file = fopen(path, "rb");
    assert(file);
    while ((size = fread(buffer, 1, sizeof(buffer), file)) > 0)
        cstr_append_buf(data, buffer, size);
    fclose(file);
    return data;
}

static bool file_equals(const char* path, const cstring* expected)
{
    cstring* data = read_file(path);
    const bool equal = cstr_equal(data, expected);
    cstr_free(data, true);
    return equal;
}

static void append_hex(cstring* s, const char* hex)
{
    cstr_append_buf(s, u_hex_to_uint8(hex), strlen(hex) / 2);
}

/* The functions below write the format without logdb.c. SHA256(salt, data), first 8 bytes */
static void append_checksum(cstring* s, const char* salt, const void* data, size_t size)
{
    uint8_t hash[BTC_SHA256_DIGEST_LENGTH];
    cstring* text = cstr_new_buf(salt, salt ? 12 : 0);
    cstr_append_buf(text, data, size);
    btc_sha256_raw((const uint8_t*)text->str, text->len, hash);
    cstr_append_buf(s, hash, 8);
    cstr_free(text, true);
}

static cstring* new_file(uint32_t version, const char salt[13])
{
    cstring* file = cstr_new_buf("logdb\r\n\x1a", 8);
    ser_u32(file, version);
    cstr_append_buf(file, salt, 12);
    append_checksum(file, NULL, file->str, 24);
    return file;
}

/* the salt is in the header of the file */
static void append_commit(cstring* file, uint32_t number, const cstring* content)
{
    char salt[12];
    memcpy(salt, file->str + 12, sizeof(salt));
    cstring* header = cstr_new_sz(COMMIT_HEADER_SIZE);
    ser_u32(header, number);
    ser_u32(header, (uint32_t)content->len);
    cstring* text = cstr_new_cstr(header);
    cstr_append_cstr(text, content);
    append_checksum(header, salt, text->str, text->len);
    append_checksum(header, salt, header->str, header->len);
    cstr_append_cstr(file, header);
    cstr_append_cstr(file, content);
    cstr_free(text, true);
    cstr_free(header, true);
}

/* this is also how the tests remember what they have read */
static btc_error append_record(void* ctx, uint8_t type, const uint8_t* data, size_t size)
{
    cstring* log = ctx;
    cstr_append_c(log, (char)type);
    ser_u32(log, (uint32_t)size);
    cstr_append_buf(log, data, size);
    return BTC_OK;
}

/* A file with several commits, and the records in it */
#define SAMPLE_COMMITS 6

typedef struct sample_ {
    cstring* file;
    cstring* log;
    /* of the file and the log after each commit. [0] is without any */
    size_t file_sizes[SAMPLE_COMMITS + 1];
    size_t log_sizes[SAMPLE_COMMITS + 1];
} sample;

/* the last commit has one more record with this size */
static void init_sample(sample* s, size_t last_size)
{
    s->file = new_file(1, "sample salt!");
    s->log = cstr_new_sz(0);
    s->file_sizes[0] = s->file->len;
    s->log_sizes[0] = 0;
    for (uint32_t i = 1; i <= SAMPLE_COMMITS; i++) {
        cstring* content = cstr_new_sz(0);
        for (uint32_t j = 0; j < 1 + i % 3; j++) {
            uint8_t data[40];
            memset(data, (int)(16 * i + j), sizeof(data));
            append_record(content, (uint8_t)(i + j), data, (i * 7 + j * 13) % sizeof(data));
        }
        if (i == SAMPLE_COMMITS && last_size > 0) {
            uint8_t* data = btc_malloc(last_size);
            for (size_t j = 0; j < last_size; j++)
                data[j] = (uint8_t)random_below(256);
            append_record(content, 77, data, last_size);
            btc_free(data);
        }
        append_commit(s->file, i, content);
        cstr_append_cstr(s->log, content);
        s->file_sizes[i] = s->file->len;
        s->log_sizes[i] = s->log->len;
        cstr_free(content, true);
    }
}

static void free_sample(sample* s)
{
    cstr_free(s->file, true);
    cstr_free(s->log, true);
}

static bool log_equals(const cstring* log, const sample* s, size_t commits)
{
    return log->len == s->log_sizes[commits] && memcmp(log->str, s->log->str, log->len) == 0;
}

/* The records of the file, after an error those before it. incomplete_out can be NULL */
static btc_error read_path(const char* path, cstring* log, bool* incomplete_out)
{
    btc_logdb* db = (btc_logdb*)&db; /* has to become NULL */
    bool incomplete = false;
    cstr_resize(log, 0);
    btc_error error = btc_logdb_open(path, &db);
    assert((error != BTC_OK) == (db == NULL));
    if (!error)
        error = btc_logdb_read(db, append_record, log, &incomplete);
    btc_logdb_close(db);
    if (incomplete_out)
        *incomplete_out = incomplete;
    return error;
}

static btc_error open_error(const cstring* file)
{
    cstring* log = cstr_new_sz(0);
    write_file(TEST_FILE, file->str, file->len);
    const btc_error error = read_path(TEST_FILE, log, NULL);
    cstr_free(log, true);
    return error;
}

/* The file has to contain this many commits of the sample, and maybe a rest. Then the next commit replaces the rest */
static bool recovers(const cstring* file, const sample* s, size_t commits, bool expected_incomplete)
{
    btc_logdb* db;
    bool incomplete;
    write_file(TEST_FILE, file->str, file->len);
    if (btc_logdb_open(TEST_FILE, &db))
        return false;
    cstring* log = cstr_new_sz(0);
    bool ok = !btc_logdb_read(db, append_record, log, &incomplete) && log_equals(log, s, commits) && incomplete == expected_incomplete;
    /* only reading doesn't change anything */
    ok = ok && file_equals(TEST_FILE, file);
    ok = ok && !btc_logdb_add(db, 9, "next", 4) && !btc_logdb_commit(db);

    cstring* expected = cstr_new_buf(s->file->str, s->file_sizes[commits]);
    cstring* content = cstr_new_sz(0);
    append_record(content, 9, (const uint8_t*)"next", 4);
    append_commit(expected, (uint32_t)commits + 1, content);
    ok = ok && file_equals(TEST_FILE, expected);
    cstr_free(content, true);
    cstr_free(expected, true);
    cstr_free(log, true);
    btc_logdb_close(db);
    return ok;
}

/* the file can be opened, but not read. Nothing can write to it then */
static bool refuses(const cstring* file)
{
    btc_logdb* db;
    bool incomplete = true;
    write_file(TEST_FILE, file->str, file->len);
    if (btc_logdb_open(TEST_FILE, &db))
        return false;
    cstring* log = cstr_new_sz(0);
    bool ok = btc_logdb_read(db, append_record, log, &incomplete) == BTC_ERR_INVALID_DATA && !incomplete;
    ok = ok && !btc_logdb_add(db, 9, "next", 4) && btc_logdb_commit(db) == BTC_ERR_FILE && file_equals(TEST_FILE, file);
    cstr_free(log, true);
    btc_logdb_close(db);
    return ok;
}

/* =================================== */
/* SYSTEM */
/* =================================== */

/* the functions that the library normally uses */
static btc_logdb_system get_real_system(void)
{
    const btc_logdb_system* current = btc_logdb_get_system();
    btc_logdb_set_system(NULL);
    const btc_logdb_system real = *btc_logdb_get_system();
    btc_logdb_set_system(current);
    return real;
}

/* waiting for the disk takes most of the time, and only a power failure could show if it works */
static bool sync_nothing(int fd)
{
    (void)fd;
    return true;
}

static void use_fast_system(void)
{
    static btc_logdb_system system;
    system = get_real_system();
    system.sync = sync_nothing;
    btc_logdb_set_system(&system);
}

/* The calls are counted, and the one with the number fail_at fails. All later ones too if the disk is broken */
static unsigned int system_calls;
static unsigned int fail_at;
static bool disk_broken;
static unsigned int write_part; /* how many quarters of the data are written before the error */
static bool sync_has_failed;

static bool next_call_fails(void)
{
    system_calls++;
    return system_calls == fail_at || (disk_broken && system_calls > fail_at);
}

static bool failing_write(int fd, const uint8_t* data, size_t size)
{
    const btc_logdb_system real = get_real_system();
    if (!next_call_fails())
        return real.write(fd, data, size);
    real.write(fd, data, size * write_part / 4);
    return false;
}

static bool failing_truncate(int fd, size_t size)
{
    return !next_call_fails() && get_real_system().truncate(fd, size);
}

static bool failing_sync(int fd)
{
    (void)fd;
    if (!next_call_fails())
        return true;
    sync_has_failed = true;
    return false;
}

/* number 0: nothing fails, but the calls are counted */
static void use_failing_system(unsigned int number, bool broken, unsigned int part)
{
    static btc_logdb_system system;
    system = get_real_system();
    system.write = failing_write;
    system.truncate = failing_truncate;
    system.sync = failing_sync;
    btc_logdb_set_system(&system);
    system_calls = 0;
    fail_at = number;
    disk_broken = broken;
    write_part = part;
    sync_has_failed = false;
}

static void clean_up(void)
{
    btc_logdb_set_system(NULL);
    remove(TEST_FILE);
    remove(OTHER_FILE);
}

/* =================================== */
/* TESTS */
/* =================================== */

/* the bytes are the ones in the documentation, for reading and for writing */
void test_logdb_example(void)
{
    btc_logdb* db;
    bool incomplete;
    cstring* log = cstr_new_sz(0);
    cstring* file = cstr_new_sz(0);
    append_hex(file, EXAMPLE_HEADER);
    append_hex(file, EXAMPLE_COMMIT_1);
    write_file(TEST_FILE, file->str, file->len);

    u_assert_int_eq(btc_logdb_open(TEST_FILE, &db), BTC_OK);
    u_assert_int_eq(btc_logdb_read(db, append_record, log, &incomplete), BTC_OK);
    u_assert_int_eq(incomplete, false);
    u_assert_int_eq((int)log->len, 15);
    u_assert_mem_eq(log->str, "\x01\x05\x00\x00\x00hello\x02\x00\x00\x00\x00", 15);
    u_assert_int_eq(btc_logdb_add(db, 3, "\x00\x01\x02\xff", 4), BTC_OK);
    u_assert_int_eq(btc_logdb_commit(db), BTC_OK);
    btc_logdb_close(db);
    append_hex(file, EXAMPLE_COMMIT_2);
    u_assert_int_eq(file_equals(TEST_FILE, file), true);

    /* the functions of this test have to write the same */
    cstring* own = new_file(1, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b");
    append_commit(own, 1, log);
    cstr_resize(log, 0);
    append_record(log, 3, (const uint8_t*)"\x00\x01\x02\xff", 4);
    append_commit(own, 2, log);
    u_assert_int_eq(cstr_equal(own, file), true);

    cstr_free(own, true);
    cstr_free(file, true);
    cstr_free(log, true);
    clean_up();
}

void test_logdb_create(void)
{
    btc_logdb* db = (btc_logdb*)&db;
    btc_logdb* other = (btc_logdb*)&other;
    cstring* log = cstr_new_sz(0);
    cstring* expected = cstr_new_sz(0);
    clean_up();

    u_assert_int_eq(btc_logdb_open(TEST_FILE, &db), BTC_ERR_FILE);
    u_assert_is_null(db);
    db = (btc_logdb*)&db;
    u_assert_int_eq(btc_logdb_create("missing_directory/file", &db), BTC_ERR_FILE);
    u_assert_is_null(db);
    u_assert_int_eq(btc_logdb_create(TEST_FILE, &db), BTC_OK);
    u_assert_int_eq(btc_logdb_create(TEST_FILE, &other), BTC_ERR_FILE_EXISTS);
    u_assert_is_null(other);
#ifndef _WIN32
    struct stat info;
    u_assert_int_eq(stat(TEST_FILE, &info), 0);
    u_assert_int_eq(info.st_mode & 0777, 0600);
#endif

    /* without a record there is nothing to write, and the file isn't valid yet */
    u_assert_int_eq(btc_logdb_commit(db), BTC_OK);
    btc_logdb_close(db);
    u_assert_int_eq(read_path(TEST_FILE, log, NULL), BTC_ERR_INVALID_DATA);
    remove(TEST_FILE);

    u_assert_int_eq(btc_logdb_create("./" TEST_FILE, &db), BTC_OK);
    u_assert_int_eq(btc_logdb_add(db, 1, "a", 1), BTC_OK);
    u_assert_int_eq(btc_logdb_add(db, 2, "bc", 2), BTC_OK);
    u_assert_int_eq(btc_logdb_commit(db), BTC_OK);
    /* the same handle can read it */
    bool incomplete = true;
    append_record(expected, 1, (const uint8_t*)"a", 1);
    append_record(expected, 2, (const uint8_t*)"bc", 2);
    u_assert_int_eq(btc_logdb_read(db, append_record, log, &incomplete), BTC_OK);
    u_assert_int_eq(incomplete, false);
    u_assert_int_eq(cstr_equal(log, expected), true);
    btc_logdb_close(db);

    /* each file has another salt */
    cstring* file = read_file(TEST_FILE);
    u_assert_int_eq(btc_logdb_create(OTHER_FILE, &db), BTC_OK);
    u_assert_int_eq(btc_logdb_add(db, 1, "a", 1), BTC_OK);
    u_assert_int_eq(btc_logdb_commit(db), BTC_OK);
    btc_logdb_close(db);
    cstring* other_file = read_file(OTHER_FILE);
    u_assert_mem_eq(file->str, other_file->str, 12);
    u_assert_int_eq(memcmp(file->str + 12, other_file->str + 12, 12) != 0, true);

    btc_logdb_close(NULL);
    cstr_free(other_file, true);
    cstr_free(file, true);
    cstr_free(expected, true);
    cstr_free(log, true);
    clean_up();
}

static btc_error stop_at_type_2(void* ctx, uint8_t type, const uint8_t* data, size_t size)
{
    (void)data;
    (void)size;
    ++*(int*)ctx;
    return type == 2 ? BTC_ERR_NEWER_VERSION : BTC_OK;
}

void test_logdb_records(void)
{
    static const size_t SIZES[] = {0, 1, 5000, 100000};
    btc_logdb* db;
    bool incomplete;
    uint8_t* data = btc_malloc(100000);
    cstring* log = cstr_new_sz(0);
    cstring* expected = cstr_new_sz(0);
    clean_up();
    use_fast_system();
    for (size_t i = 0; i < 100000; i++)
        data[i] = (uint8_t)random_below(256);

    u_assert_int_eq(btc_logdb_create(TEST_FILE, &db), BTC_OK);
    size_t first_size = 0;
    for (int type = 0; type < 256; type++) {
        const size_t size = SIZES[type % 4];
        u_assert_int_eq(btc_logdb_add(db, (uint8_t)type, data, size), BTC_OK);
        append_record(expected, (uint8_t)type, data, size);
        if (type % 5 == 0)
            u_assert_int_eq(btc_logdb_commit(db), BTC_OK);
        if (type == 0)
            first_size = expected->len;
    }
    u_assert_int_eq(btc_logdb_commit(db), BTC_OK);

    /* these are never written */
    u_assert_int_eq(btc_logdb_add(db, 1, data, 100), BTC_OK);
    btc_logdb_discard(db);
    u_assert_int_eq(btc_logdb_commit(db), BTC_OK);
    u_assert_int_eq(btc_logdb_add(db, 1, data, 100), BTC_OK);
    u_assert_int_eq(btc_logdb_read(db, append_record, log, &incomplete), BTC_OK);
    u_assert_int_eq(cstr_equal(log, expected), true);
    u_assert_int_eq(btc_logdb_commit(db), BTC_OK);
    u_assert_int_eq(btc_logdb_add(db, 1, data, 100), BTC_OK);
    btc_logdb_close(db);

    u_assert_int_eq(btc_logdb_open(TEST_FILE, &db), BTC_OK);
    /* nobody knows yet where the next commit belongs */
    u_assert_int_eq(btc_logdb_add(db, 1, data, 100), BTC_OK);
    u_assert_int_eq(btc_logdb_commit(db), BTC_ERR_FILE);
    u_assert_int_eq(btc_logdb_add(db, 1, data, 100), BTC_OK);
    cstr_resize(log, 0);
    u_assert_int_eq(btc_logdb_read(db, append_record, log, &incomplete), BTC_OK);
    u_assert_int_eq(cstr_equal(log, expected), true);
    cstr_resize(log, 0);
    u_assert_int_eq(btc_logdb_read_first(db, append_record, log), BTC_OK);
    u_assert_int_eq(log->len == first_size && memcmp(log->str, expected->str, first_size) == 0, true);

    /* the error of the caller, after the types 0, 1 and 2. Then nothing can be written until it was read */
    int count = 0;
    u_assert_int_eq(btc_logdb_read(db, stop_at_type_2, &count, &incomplete), BTC_ERR_NEWER_VERSION);
    u_assert_int_eq(count, 3);
    u_assert_int_eq(btc_logdb_add(db, 1, data, 100), BTC_OK);
    u_assert_int_eq(btc_logdb_commit(db), BTC_ERR_FILE);
    cstr_resize(log, 0);
    u_assert_int_eq(btc_logdb_read(db, append_record, log, &incomplete), BTC_OK);
    u_assert_int_eq(cstr_equal(log, expected), true);
    u_assert_int_eq(btc_logdb_add(db, 2, "x", 1), BTC_OK);
    u_assert_int_eq(btc_logdb_commit(db), BTC_OK);
    append_record(expected, 2, (const uint8_t*)"x", 1);
    btc_logdb_close(db);
    u_assert_int_eq(read_path(TEST_FILE, log, NULL), BTC_OK);
    u_assert_int_eq(cstr_equal(log, expected), true);

    btc_free(data);
    cstr_free(expected, true);
    cstr_free(log, true);
    clean_up();
}

/* a crash can leave a file of any length */
void test_logdb_cut(void)
{
    sample s;
    use_fast_system();
    init_sample(&s, 0);
    size_t commits = 0;
    for (size_t size = 0; size <= s.file->len; size++) {
        cstring* file = cstr_new_buf(s.file->str, size);
        if (commits < SAMPLE_COMMITS && size == s.file_sizes[commits + 1])
            commits++;
        if (size < FILE_HEADER_SIZE) {
            u_assert_int_eq(open_error(file), BTC_ERR_INVALID_DATA);
        } else if (commits == 0) {
            u_assert_int_eq(refuses(file), true);
        } else {
            u_assert_int_eq(recovers(file, &s, commits, size > s.file_sizes[commits]), true);
        }
        cstr_free(file, true);
    }
    u_assert_int_eq((int)commits, SAMPLE_COMMITS);
    free_sample(&s);
    clean_up();
}

/* Damage is always found. Only in the last commit, it looks the same as an interrupted write */
void test_logdb_changed_bytes(void)
{
    static const uint8_t CHANGES[] = {0x01, 0x80, 0xff};
    sample s;
    use_fast_system();
    init_sample(&s, 0);
    for (size_t i = 0; i < s.file->len; i++) {
        for (size_t j = 0; j < sizeof(CHANGES); j++) {
            s.file->str[i] ^= (char)CHANGES[j];
            if (i < FILE_HEADER_SIZE) {
                u_assert_int_eq(open_error(s.file), BTC_ERR_INVALID_DATA);
            } else if (i < s.file_sizes[SAMPLE_COMMITS - 1]) {
                u_assert_int_eq(refuses(s.file), true);
            } else {
                u_assert_int_eq(recovers(s.file, &s, SAMPLE_COMMITS - 1, true), true);
            }
            s.file->str[i] ^= (char)CHANGES[j];
        }
    }
    free_sample(&s);
    clean_up();
}

/* After a power failure, any part of the last write can be missing. There are zeros instead, or what was on the disk
   before. The commits before are never touched */
void test_logdb_missing_sectors(void)
{
    static const size_t SECTOR_SIZES[] = {64, 512, 4096};
    sample s;
    use_fast_system();
    init_sample(&s, 9000);
    const size_t start = s.file_sizes[SAMPLE_COMMITS - 1];
    unsigned int complete = 0;
    for (int i = 0; i < 600; i++) {
        const size_t sector_size = SECTOR_SIZES[i % 3];
        cstring* file = cstr_new_cstr(s.file);
        /* more or less damage */
        const uint32_t rarity = 1 + random_below(sector_size == 64 ? 200 : 6);
        for (size_t sector = start / sector_size; sector * sector_size < file->len; sector++) {
            if (random_below(rarity) != 0)
                continue;
            const uint32_t kind = random_below(3);
            for (size_t j = sector * sector_size; j < (sector + 1) * sector_size && j < file->len; j++) {
                if (j >= start)
                    file->str[j] = kind == 0 ? 0 : (kind == 1 ? (char)random_below(256) : s.file->str[j % start]);
            }
        }
        if (random_below(4) == 0)
            cstr_resize(file, start + random_below((uint32_t)(file->len - start) + 1));
        const bool equal = cstr_equal(file, s.file);
        complete += equal;
        u_assert_int_eq(recovers(file, &s, equal ? SAMPLE_COMMITS : SAMPLE_COMMITS - 1, !equal && file->len > start), true);
        cstr_free(file, true);
    }
    u_assert_int_eq(complete > 0 && complete < 300, true); /* the test has seen both */
    free_sample(&s);
    clean_up();
}

/* the checksums are right, but a program with a mistake has written the file */
void test_logdb_invalid_content(void)
{
    sample s;
    cstring* content = cstr_new_sz(0);
    use_fast_system();
    init_sample(&s, 0);

    /* the version. It only counts if the checksum is right */
    cstring* file = new_file(2, "sample salt!");
    append_record(content, 1, (const uint8_t*)"x", 1);
    append_commit(file, 1, content);
    u_assert_int_eq(open_error(file), BTC_ERR_NEWER_VERSION);
    file->str[24] ^= 1;
    u_assert_int_eq(open_error(file), BTC_ERR_INVALID_DATA);
    cstr_free(file, true);
    file = new_file(0, "sample salt!");
    append_commit(file, 1, content);
    u_assert_int_eq(open_error(file), BTC_ERR_INVALID_DATA);
    cstr_free(file, true);
    file = new_file(1, "sample salt!");
    append_commit(file, 1, content);
    u_assert_int_eq(open_error(file), BTC_OK);
    cstr_free(file, true);

    /* another kind of file with the same layout */
    file = cstr_new_buf("logdc\r\n\x1a\x01\0\0\0sample salt!", 24);
    append_checksum(file, NULL, file->str, 24);
    append_commit(file, 1, content);
    u_assert_int_eq(open_error(file), BTC_ERR_INVALID_DATA);
    cstr_free(file, true);

    /* Commits without a record, with an incomplete header of a record, and with one that is too long */
    static const struct {
        const char* data;
        size_t size;
    } CONTENTS[] = {{"", 0}, {"\x01\x00\x00\x00", 4}, {"\x01\x01\x00\x00\x00", 5}, {"\x01\x00\x00\x00\x00\x02", 6}, {"\x01\xff\xff\xff\xffx", 6}};
    for (size_t i = 0; i < sizeof(CONTENTS) / sizeof(CONTENTS[0]); i++) {
        cstring* invalid = cstr_new_buf(CONTENTS[i].data, CONTENTS[i].size);
        file = new_file(1, "sample salt!");
        append_commit(file, 1, invalid);
        u_assert_int_eq(refuses(file), true);
        btc_logdb* db;
        u_assert_int_eq(btc_logdb_open(TEST_FILE, &db), BTC_OK);
        cstring* log = cstr_new_sz(0);
        u_assert_int_eq(btc_logdb_read_first(db, append_record, log), BTC_ERR_INVALID_DATA);
        cstr_free(log, true);
        btc_logdb_close(db);
        cstr_free(file, true);

        file = cstr_new_cstr(s.file);
        append_commit(file, SAMPLE_COMMITS + 1, invalid);
        u_assert_int_eq(refuses(file), true);
        cstr_free(file, true);
        cstr_free(invalid, true);
    }

    /* one commit is missing, also if many are missing */
    static const uint32_t LATER[] = {SAMPLE_COMMITS + 2, SAMPLE_COMMITS + 3, 1000000};
    for (size_t i = 0; i < sizeof(LATER) / sizeof(LATER[0]); i++) {
        file = cstr_new_cstr(s.file);
        append_commit(file, LATER[i], content);
        u_assert_int_eq(refuses(file), true);
        /* it is also found behind something else */
        cstr_resize(file, s.file->len);
        cstr_append_buf(file, "something", 9);
        append_commit(file, LATER[i], content);
        cstr_append_buf(file, "else", 4);
        u_assert_int_eq(refuses(file), true);
        /* its header is enough */
        cstr_resize(file, file->len - 4 - content->len);
        u_assert_int_eq(refuses(file), true);
        cstr_resize(file, file->len - 1);
        u_assert_int_eq(recovers(file, &s, SAMPLE_COMMITS, true), true);
        cstr_free(file, true);
    }
    /* the last one again, or the first one */
    static const uint32_t EARLIER[] = {SAMPLE_COMMITS, 1, 0};
    for (size_t i = 0; i < sizeof(EARLIER) / sizeof(EARLIER[0]); i++) {
        file = cstr_new_cstr(s.file);
        append_commit(file, EARLIER[i], content);
        u_assert_int_eq(recovers(file, &s, SAMPLE_COMMITS, true), true);
        cstr_free(file, true);
    }

    /* commits of another file never count, neither the next one nor a later one. Such a file can also be in a record */
    cstring* other = new_file(1, "another salt");
    append_commit(other, SAMPLE_COMMITS + 1, content);
    append_commit(other, SAMPLE_COMMITS + 2, content);
    file = cstr_new_cstr(s.file);
    cstr_append_buf(file, other->str + FILE_HEADER_SIZE, other->len - FILE_HEADER_SIZE);
    u_assert_int_eq(recovers(file, &s, SAMPLE_COMMITS, true), true);
    cstr_resize(file, s.file->len);
    cstr_resize(content, 0);
    append_record(content, 1, (const uint8_t*)other->str, other->len);
    append_commit(file, SAMPLE_COMMITS + 1, content);
    cstr_resize(file, file->len - 1);
    u_assert_int_eq(recovers(file, &s, SAMPLE_COMMITS, true), true);

    cstr_free(file, true);
    cstr_free(other, true);
    cstr_free(content, true);
    free_sample(&s);
    clean_up();
}

void test_logdb_max_size(void)
{
    btc_logdb* db;
    bool incomplete;
    uint8_t data[200] = {0};
    cstring* log = cstr_new_sz(0);
    clean_up();
    use_fast_system();
    btc_logdb_system system = *btc_logdb_get_system();
    system.max_file_size = 200;
    btc_logdb_set_system(&system);

    u_assert_int_eq(btc_logdb_create(TEST_FILE, &db), BTC_OK);
    u_assert_int_eq(btc_logdb_add(db, 1, data, 200 - 32 - 24 - 5 + 1), BTC_ERR_FILE);
    u_assert_int_eq(btc_logdb_add(db, 1, data, 201), BTC_ERR_FILE);
    u_assert_int_eq(btc_logdb_add(db, 1, data, SIZE_MAX), BTC_ERR_FILE);
    u_assert_int_eq(btc_logdb_add(db, 1, data, 100), BTC_OK); /* 161 bytes in the file */
    u_assert_int_eq(btc_logdb_commit(db), BTC_OK);
    u_assert_int_eq(btc_logdb_add(db, 2, data, 11), BTC_OK); /* one too much */
    u_assert_int_eq(btc_logdb_commit(db), BTC_ERR_FILE);
    u_assert_int_eq(btc_logdb_add(db, 3, data, 10), BTC_OK);
    u_assert_int_eq(btc_logdb_commit(db), BTC_OK);
    u_assert_int_eq(btc_logdb_read(db, append_record, log, &incomplete), BTC_OK);
    u_assert_int_eq((int)log->len, 105 + 15);

    system.max_file_size = 199;
    u_assert_int_eq(btc_logdb_read(db, append_record, log, &incomplete), BTC_ERR_INVALID_DATA);
    u_assert_int_eq(btc_logdb_read_first(db, append_record, log), BTC_ERR_INVALID_DATA);
    btc_logdb_close(db);
    cstr_free(log, true);
    clean_up();
}

/* Has the file these records, as another program sees it after a crash? */
static bool disk_equals(const cstring* expected, bool* incomplete_out)
{
    cstring* log = cstr_new_sz(0);
    cstring* file = read_file(TEST_FILE);
    write_file(OTHER_FILE, file->str, file->len);
    const bool equal = !read_path(OTHER_FILE, log, incomplete_out) && cstr_equal(log, expected);
    cstr_free(file, true);
    cstr_free(log, true);
    return equal;
}

/* Five commits, and one call of the system fails, or also all later ones in the same commit. *reached_out is false if there
   were fewer calls */
static void run_with_failure(unsigned int number, bool broken, unsigned int part, bool read_again, bool* reached_out)
{
    btc_logdb* db;
    bool incomplete;
    bool sync_failed = false;
    cstring* log = cstr_new_sz(0);
    cstring* expected = cstr_new_sz(0);
    clean_up();
    use_failing_system(number, broken, part);
    *reached_out = false;
    u_assert_int_eq(btc_logdb_create(TEST_FILE, &db), BTC_OK);
    for (uint8_t i = 0; i < 5; i++) {
        /* each commit is shorter, so that it doesn't cover the rest of the one before */
        const uint8_t data[50] = {i};
        const size_t size = sizeof(data) - i * 9;
        const size_t size_before = expected->len;
        const unsigned int calls = system_calls;
        u_assert_int_eq(btc_logdb_add(db, i, data, size), BTC_OK);
        const btc_error error = btc_logdb_commit(db);
        if (sync_failed) {
            /* this handle never writes again, and doesn't even try it */
            u_assert_int_eq(error, BTC_ERR_FILE);
            u_assert_int_eq((int)(system_calls - calls), 0);
            u_assert_int_eq(disk_equals(expected, &incomplete), true);
            continue;
        }
        const bool fails_now = !*reached_out && system_calls >= number;
        u_assert_int_eq(error, fails_now ? BTC_ERR_FILE : BTC_OK);
        if (!fails_now) {
            append_record(expected, i, data, size);
            u_assert_int_eq(disk_equals(expected, &incomplete), true);
            u_assert_int_eq(incomplete, false);
            continue;
        }

        *reached_out = true;
        sync_failed = sync_has_failed;
        use_failing_system(0, false, 0);
        if (i == 0)
            break; /* there is no valid file, the caller has to delete it */
        if (disk_equals(expected, &incomplete)) {
            /* the rest only stays if it couldn't be removed */
            u_assert_int_eq(broken || !incomplete, true);
        } else {
            /* the commit is complete, but nobody knows if it stays on the disk. It couldn't be removed either */
            u_assert_int_eq(broken && (sync_failed || part == 4), true);
            append_record(expected, i, data, size);
            u_assert_int_eq(disk_equals(expected, &incomplete), true);
        }
        if (read_again) {
            cstr_resize(log, 0);
            u_assert_int_eq(btc_logdb_read(db, append_record, log, &incomplete), BTC_OK);
            u_assert_int_eq(cstr_equal(log, expected), true);
        } else if (!sync_failed) {
            /* the next commit replaces the one that failed, also if it is complete */
            cstr_resize(expected, size_before);
        }
    }
    btc_logdb_close(db);
    cstr_free(expected, true);
    cstr_free(log, true);
}

/* a full or broken disk, at every call of the system */
void test_logdb_failures(void)
{
    /* write and sync of each of the 5 commits, and sync of the directory of the new file. Windows can't do the last one */
#ifdef _WIN32
    const int calls = 10;
#else
    const int calls = 11;
#endif
    for (int broken = 0; broken < 2; broken++) {
        for (int read_again = 0; read_again < 2; read_again++) {
            for (unsigned int part = 0; part <= 4; part++) {
                unsigned int number = 0;
                bool reached = true;
                while (reached && number < 100)
                    run_with_failure(++number, broken != 0, part, read_again != 0, &reached);
                u_assert_int_eq((int)number, calls + 1); /* the first one that is never reached */
            }
        }
    }
    clean_up();
}

/* the rest of an interrupted write has to be cut off first, and this can fail too */
void test_logdb_failed_truncate(void)
{
    btc_logdb* db;
    bool incomplete;
    sample s;
    init_sample(&s, 0);
    cstring* log = cstr_new_sz(0);
    write_file(TEST_FILE, s.file->str, s.file->len - 1);
    use_failing_system(1, false, 0);
    u_assert_int_eq(btc_logdb_open(TEST_FILE, &db), BTC_OK);
    u_assert_int_eq(btc_logdb_read(db, append_record, log, &incomplete), BTC_OK);
    u_assert_int_eq(incomplete, true);
    u_assert_int_eq(btc_logdb_add(db, 1, "x", 1), BTC_OK);
    u_assert_int_eq(btc_logdb_commit(db), BTC_ERR_FILE);
    u_assert_int_eq((int)system_calls, 1); /* nothing was written */
    cstr_resize(log, 0);
    u_assert_int_eq(btc_logdb_read(db, append_record, log, &incomplete), BTC_OK);
    u_assert_int_eq(incomplete, true);
    u_assert_int_eq(log_equals(log, &s, SAMPLE_COMMITS - 1), true);

    /* the next attempt works */
    u_assert_int_eq(btc_logdb_add(db, 1, "x", 1), BTC_OK);
    u_assert_int_eq(btc_logdb_commit(db), BTC_OK);
    u_assert_int_eq((int)system_calls, 4);
    btc_logdb_close(db);
    append_record(log, 1, (const uint8_t*)"x", 1);
    cstring* found = cstr_new_sz(0);
    u_assert_int_eq(read_path(TEST_FILE, found, &incomplete), BTC_OK);
    u_assert_int_eq(incomplete, false);
    u_assert_int_eq(cstr_equal(found, log), true);
    cstr_free(found, true);
    cstr_free(log, true);
    free_sample(&s);
    clean_up();
}

/* the real functions, with a file that can't be written */
void test_logdb_real_system(void)
{
    btc_logdb_set_system(NULL);
    const btc_logdb_system* system = btc_logdb_get_system();
    u_assert_int_eq(system->write(-1, (const uint8_t*)"x", 1), false);
    u_assert_int_eq(system->truncate(-1, 0), false);
    u_assert_int_eq(system->sync(-1), false);
}

void test_logdb_lock(void)
{
    btc_logdb* db;
    btc_logdb* other = (btc_logdb*)&other;
    cstring* log = cstr_new_sz(0);
    clean_up();
    use_fast_system();

    /* in the same program, for a new and for an old file */
    u_assert_int_eq(btc_logdb_create(TEST_FILE, &db), BTC_OK);
    u_assert_int_eq(btc_logdb_add(db, 1, "x", 1), BTC_OK);
    u_assert_int_eq(btc_logdb_commit(db), BTC_OK);
    u_assert_int_eq(btc_logdb_open(TEST_FILE, &other), BTC_ERR_FILE_IN_USE);
    u_assert_is_null(other);
    btc_logdb_close(db);
    u_assert_int_eq(btc_logdb_open(TEST_FILE, &db), BTC_OK);
    u_assert_int_eq(btc_logdb_open(TEST_FILE, &other), BTC_ERR_FILE_IN_USE);

    /* a copy for a backup is possible */
    cstring* file = read_file(TEST_FILE);
    write_file(OTHER_FILE, file->str, file->len);
    u_assert_int_eq(read_path(OTHER_FILE, log, NULL), BTC_OK);
    /* and reading it didn't remove the lock */
    u_assert_int_eq(btc_logdb_open(TEST_FILE, &other), BTC_ERR_FILE_IN_USE);
    btc_logdb_close(db);
    u_assert_int_eq(read_path(TEST_FILE, log, NULL), BTC_OK);

    /* an error while opening removes it too */
    file->str[0] = 'x';
    u_assert_int_eq(open_error(file), BTC_ERR_INVALID_DATA);
    u_assert_int_eq(open_error(file), BTC_ERR_INVALID_DATA);
    cstr_free(file, true);
    cstr_free(log, true);
    clean_up();
}

#ifndef _WIN32
/* another process has the file, and is killed */
void test_logdb_lock_of_process(void)
{
    btc_logdb* db;
    cstring* log = cstr_new_sz(0);
    int channel[2];
    char byte = 0;
    clean_up();
    use_fast_system();
    u_assert_int_eq(pipe(channel), 0);
    const pid_t child = fork();
    if (child == 0) {
        const bool ok = !btc_logdb_create(TEST_FILE, &db) && !btc_logdb_add(db, 1, "x", 1) && !btc_logdb_commit(db);
        byte = ok ? 'y' : 'n';
        if (write(channel[1], &byte, 1) == 1)
            sleep(60);
        _exit(1);
    }
    u_assert_int_eq(child > 0, true);
    u_assert_int_eq((int)read(channel[0], &byte, 1), 1);
    u_assert_int_eq(byte, 'y');
    u_assert_int_eq(btc_logdb_open(TEST_FILE, &db), BTC_ERR_FILE_IN_USE);
    u_assert_int_eq(kill(child, SIGKILL), 0);
    u_assert_int_eq(waitpid(child, NULL, 0) == child, true);
    u_assert_int_eq(read_path(TEST_FILE, log, NULL), BTC_OK);
    u_assert_int_eq((int)log->len, 6);
    close(channel[0]);
    close(channel[1]);
    cstr_free(log, true);
    clean_up();
}

/* A program waits for the lock, and the file is replaced in the meantime. It must not get the old one, because everything
   that it writes there would be lost */
void test_logdb_replaced_file(void)
{
    sample s;
    btc_logdb* db;
    clean_up();
    use_fast_system();
    init_sample(&s, 0);
    write_file(TEST_FILE, s.file->str, s.file_sizes[1]);
    write_file(OTHER_FILE, s.file->str, s.file_sizes[2]);
    u_assert_int_eq(btc_logdb_open(TEST_FILE, &db), BTC_OK);
    const pid_t child = fork();
    if (child == 0) {
        cstring* log = cstr_new_sz(0);
        btc_logdb_close(db); /* only this copy, the lock belongs to both */
        const bool ok = !read_path(TEST_FILE, log, NULL) && log_equals(log, &s, 2);
        cstr_free(log, true);
        _exit(ok ? 0 : 1);
    }
    int status = -1;
    u_assert_int_eq(child > 0, true);
    usleep(150000);
    u_assert_int_eq(rename(OTHER_FILE, TEST_FILE), 0);
    btc_logdb_close(db);
    u_assert_int_eq(waitpid(child, &status, 0) == child, true);
    u_assert_int_eq(status, 0);
    free_sample(&s);
    clean_up();
}
#endif

void test_logdb_no_leaks(void)
{
    sample s;
    bool reached;
    alloc_count_start();
    use_fast_system();
    init_sample(&s, 100);
    recovers(s.file, &s, SAMPLE_COMMITS, false);
    s.file->str[FILE_HEADER_SIZE] ^= 1;
    refuses(s.file);
    s.file->str[0] ^= 1;
    open_error(s.file);
    free_sample(&s);
    for (unsigned int number = 1; number < 12; number++)
        run_with_failure(number, false, 2, true, &reached);
    alloc_count_stop();
    u_assert_int_eq((int)alloc_count_in_use(), 0);
    clean_up();
}
