/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/wallet.h>

#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#ifdef WITH_SQLITE
#include <sqlite3.h>
#endif

#include <btc/chacha20poly1305.h>
#include <btc/memory.h>
#include <btc/random.h>
#include <btc/script.h>
#include <btc/scrypt.h>
#include <btc/serialize.h>
#include <btc/utils.h>

#include "alloc_count.h"
#include "logdb.h"
#include "utest.h"

#define WALLET_FILE "wallet_tests.db"
#define COPY_FILE "wallet_tests_copy.db"
#define PASSWORD "correct horse ~!"
/* The first account of the test vectors in BIP84, "abandon abandon ... about": with the master key, with the private key of the
   account, and with its public key. All of them have the same addresses. The texts and checksums were calculated without
   libbtc, like those below */
#define MASTER_DESCRIPTOR "wpkh(xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu/84h/0h/0h/<0;1>/*)#ypwgz9n9"
#define ACCOUNT_DESCRIPTOR "wpkh([73c5da0a/84h/0h/0h]xprv9ybY78BftS5UGANki6oSifuQEjkpyAC8ZmBvBNTshQnCBcxnefjHS7buPMkkqhcRzmoGZ5bokx7GuyDAiktd5HemohAU4wV1ZPMDRmLpBMm/<0;1>/*)#aeunql2k"
#define PUBLIC_DESCRIPTOR "wpkh([73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)#qf45pmyh"
/* the same for other networks */
#define TEST_MASTER_DESCRIPTOR "wpkh(tprv8ZgxMBicQKsPe5YMU9gHen4Ez3ApihUfykaqUorj9t6FDqy3nP6eoXiAo2ssvpAjoLroQxHqr3R5nE3a5dU3DHTjTgJDd7zrbniJr6nrCzd/84h/1h/0h/<0;1>/*)#h78h3fpg"
#define TEST_PUBLIC_DESCRIPTOR "wpkh([73c5da0a/84h/1h/0h]tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M/<0;1>/*)#lxek0ef2"
/* another wallet, with the master key of the first test vector in BIP32 */
#define OTHER_MASTER_DESCRIPTOR "wpkh(xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/84h/0h/0h/<0;1>/*)#xrfujdhd"
#define OTHER_PUBLIC_DESCRIPTOR "wpkh([3442193e/84h/0h/0h]xpub6C1HVMz946r433QEjZGpYYWYcspxXXBPys5PBGkmQboRXE6RLfFiStEkKbWKCZaPgDrzZh9nUEunxuiuy6MNdw23du2Ek7GoKYMJVH8eK5E/<0;1>/*)#m8yy595j"

/* the keys in MASTER_DESCRIPTOR and ACCOUNT_DESCRIPTOR */
#define MASTER_KEY "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu"
#define PUBLIC_KEY "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V"
#define ACCOUNT_KEY "xprv9ybY78BftS5UGANki6oSifuQEjkpyAC8ZmBvBNTshQnCBcxnefjHS7buPMkkqhcRzmoGZ5bokx7GuyDAiktd5HemohAU4wV1ZPMDRmLpBMm"

static const uint64_t BIRTHDAY = 1700000000;
static const int64_t COIN = 100000000;

/* All tests run with both formats, except for those that change the content of a file */
static btc_wallet_format test_format = BTC_WALLET_FORMAT_LOGDB;

void set_wallet_test_format(btc_wallet_format format)
{
    test_format = format;
}

/* =================================== */
/* HELPERS */
/* =================================== */

static void remove_files(void)
{
    remove(WALLET_FILE);
    remove(WALLET_FILE "-journal");
    remove(COPY_FILE);
    remove(COPY_FILE "-journal");
}

/* the seed of the test vectors in BIP84, "abandon abandon ... about" */
static void get_master(btc_hdnode* master_out)
{
    const uint8_t* seed = u_hex_to_uint8("5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
                                         "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4");
    const bool ok = btc_hdnode_from_seed(seed, 64, master_out);
    assert(ok);
    (void)ok;
}

/* always the same keys, in a new file. password can be NULL */
static btc_wallet* create_wallet_with_password(const char* password)
{
    btc_wallet* wallet = NULL;
    remove_files();
    const btc_error error = btc_wallet_create_from_descriptor(WALLET_FILE, test_format, &btc_chainparams_main, MASTER_DESCRIPTOR, BIRTHDAY, password, &wallet);
    assert(!error && wallet);
    (void)error;
    return wallet;
}

static btc_wallet* create_wallet(void)
{
    return create_wallet_with_password(NULL);
}

/* false if it fails */
static bool reopen(btc_wallet** wallet)
{
    return !btc_wallet_close(*wallet) && !btc_wallet_open(WALLET_FILE, &btc_chainparams_main, wallet);
}

/* what the file looks like if the program crashes right now */
static bool copy_file(const char* from, const char* to)
{
    char buffer[4096];
    size_t size;
    FILE* in = fopen(from, "rb");
    if (!in)
        return false;
    FILE* out = fopen(to, "wb");
    assert(out);
    while ((size = fread(buffer, 1, sizeof(buffer), in)) > 0) {
        const size_t written = fwrite(buffer, 1, size, out);
        assert(written == size);
        (void)written;
    }
    fclose(in);
    fclose(out);
    return true;
}

#ifdef WITH_SQLITE
/* run SQL without the wallet, only for BTC_WALLET_FORMAT_SQLITE */
static bool change_file(const char* sql)
{
    sqlite3* db;
    bool ok = sqlite3_open(WALLET_FILE, &db) == SQLITE_OK;
    ok = ok && sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
    sqlite3_close(db);
    return ok;
}
#endif

static void free_record(void* record)
{
    cstr_free(record, true);
}

static btc_error collect_record(void* ctx, uint8_t type, const uint8_t* data, size_t size)
{
    cstring* record = cstr_new_sz(size + 1);
    ser_bytes(record, &type, 1);
    ser_bytes(record, data, size);
    vector_add(ctx, record);
    return BTC_OK;
}

/* All records in a file of BTC_WALLET_FORMAT_LOGDB, as a list of cstring. The first byte is the type */
static vector* read_records(const char* path)
{
    btc_logdb* db;
    bool incomplete;
    vector* records = vector_new(8, free_record);
    btc_error error = btc_logdb_open(path, &db);
    assert(!error);
    error = btc_logdb_read(db, collect_record, records, &incomplete);
    assert(!error && !incomplete);
    (void)error;
    btc_logdb_close(db);
    return records;
}

/* a new file with these records and right checksums. The first commit has first_count of them, the second one the rest */
static void write_records(const char* path, const vector* records, size_t first_count)
{
    btc_logdb* db;
    remove(path);
    btc_error error = btc_logdb_create(path, &db);
    for (size_t i = 0; i < records->len && !error; i++) {
        const cstring* record = vector_idx(records, i);
        error = btc_logdb_add(db, (uint8_t)record->str[0], record->str + 1, record->len - 1);
        if (!error && i + 1 == first_count)
            error = btc_logdb_commit(db);
    }
    if (!error)
        error = btc_logdb_commit(db);
    assert(!error);
    (void)error;
    btc_logdb_close(db);
}

/* Can the private descriptor be read? -1 if it isn't the expected one, or if there is a text in spite of an error */
static int private_key_error(btc_wallet* wallet, const char* password, const char* expected)
{
    char* text = (char*)&text;
    const btc_error error = btc_wallet_get_private_descriptor(wallet, password, &text);
    if (error)
        return text ? -1 : (int)error;
    const bool same = text && strcmp(text, expected) == 0;
    btc_free(text);
    return same ? BTC_OK : -1;
}

static btc_error open_error(const btc_chainparams* chain)
{
    btc_wallet* wallet = (btc_wallet*)&wallet; /* has to become NULL */
    const btc_error error = btc_wallet_open(WALLET_FILE, chain, &wallet);
    assert((error != BTC_OK) == (wallet == NULL));
    btc_wallet_close(wallet);
    return error;
}

/* a block with transactions, they are added with the functions below */
typedef struct test_block_ {
    btc_block_header header;
    vector* txs;
} test_block;

static uint32_t next_nonce = 1;

static void free_tx(void* tx)
{
    btc_tx_free(tx);
}

static btc_tx* add_tx(test_block* block)
{
    btc_tx* tx = btc_tx_new();
    tx->locktime = next_nonce++; /* so that every txid is different */
    vector_add(block->txs, tx);
    return tx;
}

static void add_input(btc_tx* tx, const uint256 txid, uint32_t n)
{
    btc_tx_in* in = btc_tx_in_new();
    memcpy(in->prevout.hash, txid, sizeof(uint256));
    in->prevout.n = n;
    in->script_sig = cstr_new_sz(1);
    vector_add(tx->vin, in);
}

static void add_foreign_input(btc_tx* tx)
{
    uint256 txid;
    memset(txid, 0x77, sizeof(txid));
    add_input(tx, txid, next_nonce++);
}

/* pay to key m/84h/0h/0h/change/index of the wallet. change is 0 or 1 */
static void pay_to_branch(btc_tx* tx, int change, uint32_t index, int64_t value)
{
    static btc_hdnode parents[2];
    static bool has_parents = false;
    uint8_t script[22] = {OP_0, 20};
    if (!has_parents) {
        btc_hdnode master;
        get_master(&master);
        const btc_error error = btc_hdnode_derive(&master, "m/84h/0h/0h/0", &parents[0]);
        const btc_error error2 = btc_hdnode_derive(&master, "m/84h/0h/0h/1", &parents[1]);
        assert(!error && !error2);
        (void)error;
        (void)error2;
        has_parents = true;
    }
    btc_hdnode node = parents[change];
    const bool ok = btc_hdnode_public_ckd(&node, index);
    assert(ok);
    (void)ok;
    btc_hdnode_get_hash160(&node, script + 2);
    btc_tx_out* out = btc_tx_out_new();
    out->value = value;
    out->script_pubkey = cstr_new_buf(script, sizeof(script));
    vector_add(tx->vout, out);
}

/* an address that the wallet gives out */
static void pay_to_key(btc_tx* tx, uint32_t index, int64_t value)
{
    pay_to_branch(tx, 0, index, value);
}

static void pay_to_others(btc_tx* tx, int64_t value)
{
    uint160 hash;
    memset(hash, 0x55, sizeof(hash));
    btc_tx_add_p2pkh_hash160_out(tx, value, hash);
}

/* a block with only a coinbase transaction. prev can be NULL */
static test_block* new_block(const test_block* prev)
{
    test_block* block = btc_calloc(1, sizeof(*block));
    block->header.version = 4;
    block->header.timestamp = (uint32_t)BIRTHDAY + next_nonce;
    block->header.nonce = next_nonce++;
    if (prev)
        btc_block_header_hash(&prev->header, block->header.prev_block);
    block->txs = vector_new(4, free_tx);
    static const uint256 zero = {0};
    btc_tx* coinbase = add_tx(block);
    add_input(coinbase, zero, UINT32_MAX);
    pay_to_others(coinbase, 3 * COIN);
    return block;
}

static void free_block(void* data)
{
    test_block* block = data;
    if (block)
        vector_free(block->txs, true);
    btc_free(block);
}

static btc_error add_block(btc_wallet* wallet, uint32_t height, const test_block* block)
{
    return btc_wallet_add_block(wallet, height, &block->header, block->txs);
}

/* add empty blocks after the last one of the chain (test_block), whose position is the height */
static bool add_empty_blocks(btc_wallet* wallet, vector* chain, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        test_block* block = new_block(chain->len ? vector_idx(chain, chain->len - 1) : NULL);
        vector_add(chain, block);
        if (add_block(wallet, (uint32_t)chain->len - 1, block))
            return false;
    }
    return true;
}

static bool get_chain_hash(void* ctx, uint32_t height, uint256 hash_out)
{
    const vector* chain = ctx;
    return height < chain->len && btc_block_header_hash(&((const test_block*)vector_idx(chain, height))->header, hash_out);
}

static int64_t available(btc_wallet* wallet)
{
    btc_wallet_balance balance;
    return btc_wallet_get_balance(wallet, &balance) ? -1 : balance.available;
}

static int64_t immature(btc_wallet* wallet)
{
    btc_wallet_balance balance;
    return btc_wallet_get_balance(wallet, &balance) ? -1 : balance.immature;
}

/* -1 if there is no block */
static int last_height(btc_wallet* wallet)
{
    btc_wallet_block block;
    return btc_wallet_get_last_block(wallet, &block) ? -1 : (int)block.height;
}

static size_t count_txs(btc_wallet* wallet)
{
    btc_wallet_tx* txs;
    size_t count;
    if (btc_wallet_get_transactions(wallet, &txs, &count))
        return SIZE_MAX;
    btc_free(txs);
    return count;
}

/* =================================== */
/* FILE */
/* =================================== */

void test_wallet_create(void)
{
    btc_wallet* wallet;
    char address[BTC_ADDRESS_MAX_SIZE], address2[BTC_ADDRESS_MAX_SIZE];
    btc_wallet_block block;
    remove_files();

    /* every wallet has its own key */
    const uint32_t now = (uint32_t)time(NULL);
    u_assert_int_eq(btc_wallet_create(WALLET_FILE, test_format, &btc_chainparams_main, NULL, &wallet), BTC_OK);
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
    u_assert_mem_eq(address, "bc1q", 4);
    u_assert_int_eq(btc_wallet_get_scan_start_time(wallet) >= now - 7200, true);
    u_assert_int_eq(btc_wallet_get_scan_start_time(wallet) <= (uint32_t)time(NULL) - 7200, true);
    u_assert_int_eq(btc_wallet_get_last_block(wallet, &block), BTC_ERR_NOT_FOUND);
    u_assert_int_eq(available(wallet) == 0 && immature(wallet) == 0, true);
    u_assert_int_eq(btc_wallet_close(wallet), BTC_OK);

    /* an existing file is never changed */
    btc_wallet* second = wallet;
    u_assert_int_eq(btc_wallet_create(WALLET_FILE, test_format, &btc_chainparams_main, NULL, &second), BTC_ERR_FILE_EXISTS);
    u_assert_int_eq(second == NULL, true);
    u_assert_int_eq(open_error(&btc_chainparams_main), BTC_OK);

    u_assert_int_eq(btc_wallet_create(COPY_FILE, test_format, &btc_chainparams_main, NULL, &wallet), BTC_OK);
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address2, sizeof(address2)), BTC_OK);
    u_assert_int_eq(strcmp(address, address2) != 0, true);
    btc_wallet_close(wallet);

    u_assert_int_eq(btc_wallet_create("no/such/directory/wallet.db", test_format, &btc_chainparams_main, NULL, &wallet), BTC_ERR_FILE);
    u_assert_int_eq(btc_wallet_create("no such format", (btc_wallet_format)2, &btc_chainparams_main, NULL, &wallet), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(wallet == NULL, true);
    u_assert_int_eq(btc_wallet_open("no such format", &btc_chainparams_main, &wallet), BTC_ERR_FILE);

    /* the first bytes tell which format it is */
    static const char* const starts[] = {"logdb\r\n\x1a", "SQLite format 3"};
    char start[16] = "";
    FILE* file = fopen(WALLET_FILE, "rb");
    u_assert_int_eq((int)fread(start, 1, 8, file), 8);
    fclose(file);
    u_assert_mem_eq(start, starts[test_format], 8);

    /* the start of the scan can't be negative */
    remove_files();
    u_assert_int_eq(btc_wallet_create_from_descriptor(WALLET_FILE, test_format, &btc_chainparams_main, MASTER_DESCRIPTOR, 7199, NULL, &wallet), BTC_OK);
    u_assert_uint32_eq(btc_wallet_get_scan_start_time(wallet), 0);
    btc_wallet_close(wallet);
    remove_files();
}

void test_wallet_open(void)
{
    remove_files();
    u_assert_int_eq(open_error(&btc_chainparams_main), BTC_ERR_FILE);
    /* it wasn't created by the attempt */
    FILE* file = fopen(WALLET_FILE, "rb");
    u_assert_int_eq(file == NULL, true);

    btc_wallet* wallet = create_wallet();
    u_assert_uint32_eq(btc_wallet_get_scan_start_time(wallet), BIRTHDAY - 7200);
    u_assert_int_eq(reopen(&wallet), true);
    u_assert_uint32_eq(btc_wallet_get_scan_start_time(wallet), BIRTHDAY - 7200);
    btc_wallet_close(wallet);

    u_assert_int_eq(open_error(&btc_chainparams_test), BTC_ERR_WRONG_NETWORK);
    u_assert_int_eq(open_error(&btc_chainparams_regtest), BTC_ERR_WRONG_NETWORK);
    u_assert_int_eq(open_error(&btc_chainparams_main), BTC_OK);
    u_assert_int_eq(btc_wallet_close(NULL), BTC_OK);
    remove_files();
}

/* only the owner can read the file, whatever the umask is */
void test_wallet_file_mode(void)
{
#ifndef _WIN32
    struct stat info;
    const mode_t old_mask = umask(0);
    btc_wallet* wallet = create_wallet();
    umask(old_mask);
    u_assert_int_eq(stat(WALLET_FILE, &info), 0);
    u_assert_int_eq(info.st_mode & 0777, 0600);

    /* SQLite has a journal while something is stored */
    test_block* block = new_block(NULL);
    u_assert_int_eq(add_block(wallet, 0, block), BTC_OK);
    u_assert_int_eq(stat(WALLET_FILE "-journal", &info), test_format == BTC_WALLET_FORMAT_SQLITE ? 0 : -1);
    u_assert_int_eq(info.st_mode & 0777, 0600);
    free_block(block);
    btc_wallet_close(wallet);
    remove_files();
#endif
}

/* does a file contain these bytes? */
static bool file_contains(const char* path, const void* data, size_t len)
{
    static uint8_t content[1 << 18];
    FILE* file = fopen(path, "rb");
    assert(file);
    const size_t size = fread(content, 1, sizeof(content), file);
    assert(size > 0 && size < sizeof(content));
    fclose(file);
    for (size_t i = 0; i + len <= size; i++) {
        if (memcmp(content + i, data, len) == 0)
            return true;
    }
    return false;
}

static bool is_zero(const void* data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (((const uint8_t*)data)[i] != 0)
            return false;
    }
    return true;
}

void test_wallet_password(void)
{
    btc_hdnode master;
    btc_wallet* wallet;
    char *text, expected[BTC_ADDRESS_MAX_SIZE], address[BTC_ADDRESS_MAX_SIZE];
    get_master(&master);

    /* without a password */
    wallet = create_wallet_with_password("");
    u_assert_int_eq(btc_wallet_is_encrypted(wallet), false);
    u_assert_int_eq(btc_wallet_get_new_address(wallet, expected, sizeof(expected)), BTC_OK);
    u_assert_int_eq(private_key_error(wallet, NULL, MASTER_DESCRIPTOR), BTC_OK);
    u_assert_int_eq(private_key_error(wallet, "", MASTER_DESCRIPTOR), BTC_OK);
    u_assert_int_eq(private_key_error(wallet, PASSWORD, NULL), BTC_ERR_NOT_ENCRYPTED);
    /* missing arguments */
    u_assert_int_eq(private_key_error(NULL, NULL, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_get_private_descriptor(wallet, NULL, NULL), BTC_ERR_INVALID_ARGUMENT);
    btc_wallet_close(wallet);
    u_assert_int_eq(file_contains(WALLET_FILE, MASTER_DESCRIPTOR, strlen(MASTER_DESCRIPTOR)), true);

    /* The same key with a password. Everything else works without it */
    wallet = create_wallet_with_password(PASSWORD);
    u_assert_int_eq(btc_wallet_is_encrypted(wallet), true);
    u_assert_int_eq(reopen(&wallet), true);
    u_assert_int_eq(btc_wallet_is_encrypted(wallet), true);
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
    u_assert_str_eq(address, expected);
    test_block* block = new_block(NULL);
    pay_to_key(add_tx(block), 0, COIN);
    add_foreign_input(vector_idx(block->txs, 1));
    u_assert_int_eq(add_block(wallet, 0, block), BTC_OK);
    u_assert_int_eq(available(wallet) == COIN, true);
    free_block(block);

    alloc_count_start();
    const btc_error error = btc_wallet_get_private_descriptor(wallet, PASSWORD, &text);
    if (!error)
        btc_free(text);
    alloc_count_stop();
    u_assert_int_eq(error, BTC_OK);
    u_assert_int_eq((int)alloc_count_in_use(), 0);
    u_assert_int_eq(private_key_error(wallet, PASSWORD, MASTER_DESCRIPTOR), BTC_OK);

    static const char* const wrong[] = {NULL, "", "correct horse ~", "correct horse ~!!", "Correct horse ~!"};
    for (size_t i = 0; i < sizeof(wrong) / sizeof(wrong[0]); i++)
        u_assert_int_eq(private_key_error(wallet, wrong[i], NULL), BTC_ERR_WRONG_PASSWORD);

    /* neither the key nor the password is in the file, or in the journal */
    test_block* next = new_block(NULL);
    btc_wallet_forget_blocks(wallet);
    u_assert_int_eq(add_block(wallet, 5, next), BTC_OK);
    free_block(next);
    u_assert_int_eq(copy_file(test_format == BTC_WALLET_FORMAT_SQLITE ? WALLET_FILE "-journal" : WALLET_FILE, COPY_FILE), true);
    btc_wallet_close(wallet);
    static const char* const files[] = {WALLET_FILE, COPY_FILE};
    for (size_t i = 0; i < 2; i++) {
        u_assert_int_eq(file_contains(files[i], "xprv", 4), false);
        u_assert_int_eq(file_contains(files[i], &MASTER_DESCRIPTOR[40], 20), false);
        u_assert_int_eq(file_contains(files[i], &MASTER_DESCRIPTOR[90], 20), false);
        u_assert_int_eq(file_contains(files[i], master.private_key, 16), false);
        u_assert_int_eq(file_contains(files[i], master.chain_code, 16), false);
        u_assert_int_eq(file_contains(files[i], PASSWORD, strlen(PASSWORD)), false);
    }
    u_assert_int_eq(file_contains(WALLET_FILE, "xpub", 4), true); /* the search works */
    remove_files();
}

/* what isn't allowed as a password leaves no file behind */
void test_wallet_invalid_password(void)
{
    static const char* const invalid[] = {"p\xc3\xa4ssword", "pass\tword", "password\n", "\x7f", "\x1f", "\xff"};
    btc_wallet* wallet;
    remove_files();
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        wallet = (btc_wallet*)&wallet;
        u_assert_int_eq(btc_wallet_create(WALLET_FILE, test_format, &btc_chainparams_main, invalid[i], &wallet), BTC_ERR_INVALID_PASSWORD);
        u_assert_int_eq(wallet == NULL, true);
        u_assert_int_eq(btc_wallet_create_from_descriptor(WALLET_FILE, test_format, &btc_chainparams_main, MASTER_DESCRIPTOR, 0, invalid[i], &wallet), BTC_ERR_INVALID_PASSWORD);
        u_assert_int_eq(open_error(&btc_chainparams_main), BTC_ERR_FILE);
    }
}

static void no_random_init(void)
{
}

static bool no_random_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)buf;
    (void)len;
    (void)update_seed;
    return false;
}

/* every file has its own salt */
void test_wallet_salt(void)
{
    btc_wallet* wallet;
    btc_wallet_close(create_wallet_with_password(PASSWORD));
    u_assert_int_eq(btc_wallet_create_from_descriptor(COPY_FILE, test_format, &btc_chainparams_main, MASTER_DESCRIPTOR, BIRTHDAY, PASSWORD, &wallet), BTC_OK);
    btc_wallet_close(wallet);

    if (test_format == BTC_WALLET_FORMAT_SQLITE) {
#ifdef WITH_SQLITE
        /* fails if the salts or the encrypted keys are the same */
        u_assert_int_eq(change_file("ATTACH '" COPY_FILE "' AS copy; CREATE TEMP TABLE same (n CHECK (n = 0));"
                                    "INSERT INTO same SELECT count(*) FROM main.secrets a, copy.secrets b WHERE a.salt = b.salt OR a.value = b.value;"
                                    "INSERT INTO same SELECT count(*) - 1 FROM main.secrets a, copy.secrets b WHERE a.scrypt_n = b.scrypt_n AND length(a.salt) = 16"),
                        true);
#endif
    } else {
        vector* records = read_records(WALLET_FILE);
        vector* records2 = read_records(COPY_FILE);
        const cstring *a = vector_idx(records, 1), *b = vector_idx(records2, 1);
        u_assert_int_eq(a->len == b->len, true);
        u_assert_mem_eq(a->str, "\x02\x01\x01", 3);      /* type of the record, descriptor, scrypt */
        u_assert_mem_eq(a->str + 19, b->str + 19, 12);   /* parameters of scrypt */
        u_assert_int_eq(memcmp(a->str + 3, b->str + 3, 16) != 0, true);
        u_assert_int_eq(memcmp(a->str + 31, b->str + 31, 16) != 0, true);
        vector_free(records, true);
        vector_free(records2, true);
    }
    remove_files();

    const btc_rnd_mapper mapper = {no_random_init, no_random_bytes};
    btc_rnd_set_mapper(mapper);
    const btc_error error = btc_wallet_create_from_descriptor(WALLET_FILE, test_format, &btc_chainparams_main, MASTER_DESCRIPTOR, 0, PASSWORD, &wallet);
    btc_rnd_set_mapper_default();
    u_assert_int_eq(error, BTC_ERR_RANDOM);
    u_assert_int_eq(wallet == NULL, true);
    u_assert_int_eq(open_error(&btc_chainparams_main), BTC_ERR_FILE);
}

/* a mapper that only has memory for scrypt a limited number of times, and counts the blocks that aren't freed */
static int large_blocks_left, blocks_in_use;

static void* malloc_few_large(size_t size)
{
    if (size >= 100000000 && large_blocks_left-- <= 0)
        return NULL;
    blocks_in_use++;
    return malloc(size);
}

static void* calloc_counted(size_t count, size_t size)
{
    blocks_in_use++;
    return calloc(count, size);
}

static void* realloc_counted(void* ptr, size_t size)
{
    blocks_in_use += !ptr;
    return realloc(ptr, size);
}

static void free_counted(void* ptr)
{
    blocks_in_use -= ptr != NULL;
    free(ptr);
}

/* A new wallet decrypts its key once as a test. If that fails, there is no wallet */
void test_wallet_test_of_new_key(void)
{
    btc_wallet* wallet;
    remove_files();
    const btc_mem_mapper mapper = {malloc_few_large, calloc_counted, realloc_counted, free_counted};
    /* 0: it can't be encrypted. 1: it can't be decrypted again */
    for (int i = 0; i < 3; i++) {
        large_blocks_left = i;
        blocks_in_use = 0;
        btc_mem_set_mapper(mapper);
        const btc_error error = btc_wallet_create_from_descriptor(WALLET_FILE, test_format, &btc_chainparams_main, MASTER_DESCRIPTOR, 0, PASSWORD, &wallet);
        btc_mem_set_mapper_default();
        u_assert_int_eq(error, i < 2 ? BTC_ERR_INVALID_DATA : BTC_OK);
        u_assert_int_eq(wallet == NULL, i < 2);
        u_assert_int_eq(blocks_in_use == 0, i < 2);
        if (error)
            u_assert_int_eq(open_error(&btc_chainparams_main), BTC_ERR_FILE);
    }
    btc_wallet_close(wallet);
    remove_files();
}

#ifdef WITH_SQLITE
/* a damaged or changed file with a password */
void test_wallet_damaged_secret(void)
{
    static const struct {
        const char* sql;
        btc_error open_error;
        btc_error key_error;
    } tests[] = {
        {"UPDATE secrets SET value = zeroblob(160)", BTC_OK, BTC_ERR_WRONG_PASSWORD},
        {"UPDATE secrets SET value = x'00'", BTC_OK, BTC_ERR_WRONG_PASSWORD},
        {"UPDATE secrets SET salt = zeroblob(16)", BTC_OK, BTC_ERR_WRONG_PASSWORD},
        {"UPDATE secrets SET scrypt_n = 16", BTC_OK, BTC_ERR_WRONG_PASSWORD},
        {"UPDATE secrets SET scrypt_n = 131071", BTC_OK, BTC_ERR_INVALID_DATA},
        {"UPDATE secrets SET scrypt_p = 0", BTC_OK, BTC_ERR_INVALID_DATA},
        {"UPDATE secrets SET scrypt_n = 2097152", BTC_ERR_INVALID_DATA, BTC_OK}, /* 2 GB */
        {"UPDATE secrets SET scrypt_n = 'many'", BTC_ERR_INVALID_DATA, BTC_OK},
        {"UPDATE secrets SET scrypt_r = 65", BTC_ERR_INVALID_DATA, BTC_OK},
        {"UPDATE secrets SET scrypt_r = NULL", BTC_ERR_INVALID_DATA, BTC_OK},
        /* n * r is allowed, but r * p would need 8 GB. The second one is just above the limit */
        {"UPDATE secrets SET scrypt_n = 2, scrypt_r = 4194304, scrypt_p = 16", BTC_ERR_INVALID_DATA, BTC_OK},
        {"UPDATE secrets SET scrypt_n = 2, scrypt_r = 65", BTC_ERR_INVALID_DATA, BTC_OK},
        {"UPDATE secrets SET scrypt_n = 2, scrypt_r = 64, scrypt_p = 16", BTC_OK, BTC_ERR_WRONG_PASSWORD},
        {"UPDATE secrets SET scrypt_p = 17", BTC_ERR_INVALID_DATA, BTC_OK},
        {"UPDATE secrets SET scrypt_p = 'many'", BTC_ERR_INVALID_DATA, BTC_OK},
        {"UPDATE secrets SET scrypt_p = -1", BTC_ERR_INVALID_DATA, BTC_OK},
        {"UPDATE secrets SET salt = zeroblob(15)", BTC_ERR_INVALID_DATA, BTC_OK},
        {"UPDATE secrets SET salt = zeroblob(17)", BTC_ERR_INVALID_DATA, BTC_OK},
        {"UPDATE secrets SET salt = ''", BTC_ERR_INVALID_DATA, BTC_OK},
        {"UPDATE secrets SET salt = NULL", BTC_ERR_INVALID_DATA, BTC_OK}, /* then the value has to be readable */
        {"UPDATE secrets SET type = 'words'", BTC_ERR_NEWER_VERSION, BTC_OK},
        {"UPDATE secrets SET type = 'none'", BTC_ERR_INVALID_DATA, BTC_OK},
        {"UPDATE secrets SET type = 'none', salt = NULL", BTC_ERR_INVALID_DATA, BTC_OK},
        {"UPDATE secrets SET type = 'none', value = ''", BTC_ERR_INVALID_DATA, BTC_OK},
        {"UPDATE secrets SET type = 'none', value = '', salt = NULL", BTC_OK, BTC_ERR_NO_KEY},
        /* a private key would be readable */
        {"UPDATE meta SET value = '" OTHER_MASTER_DESCRIPTOR "' WHERE key = 'descriptor'", BTC_ERR_INVALID_DATA, BTC_OK},
        /* the whole wallet was replaced by one without a password */
        {"UPDATE secrets SET value = '" OTHER_MASTER_DESCRIPTOR "', salt = NULL; UPDATE meta SET value = '" OTHER_PUBLIC_DESCRIPTOR "' WHERE key = 'descriptor'", BTC_OK, BTC_ERR_NOT_ENCRYPTED},
        {"UPDATE meta SET value = hex(zeroblob(1500)) WHERE key = 'descriptor'", BTC_ERR_INVALID_DATA, BTC_OK}, /* too long */
        {"UPDATE secrets SET value = '" PUBLIC_DESCRIPTOR "', salt = NULL", BTC_ERR_INVALID_DATA, BTC_OK},      /* not private */
        /* old payments wouldn't be found */
        {"UPDATE meta SET value = 1700000001 WHERE key = 'birthday'", BTC_OK, BTC_ERR_INVALID_DATA},
        {"UPDATE meta SET value = 0 WHERE key = 'birthday'", BTC_OK, BTC_ERR_INVALID_DATA},
        {"UPDATE meta SET value = 1700000000 WHERE key = 'birthday'", BTC_OK, BTC_OK}, /* as it was */
        /* Somebody wants to get the payments. It is noticed as soon as there is a password */
        {"UPDATE meta SET value = '" OTHER_PUBLIC_DESCRIPTOR "' WHERE key = 'descriptor'", BTC_OK, BTC_ERR_INVALID_DATA},
    };
    btc_wallet_close(create_wallet_with_password(PASSWORD));
    u_assert_int_eq(copy_file(WALLET_FILE, COPY_FILE), true);
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        btc_wallet* wallet;
        u_assert_int_eq(copy_file(COPY_FILE, WALLET_FILE), true);
        if (strncmp(tests[i].sql, "UPDATE secrets", 14) == 0)
            u_assert_int_eq(change_file(tests[i].sql), false); /* a trigger prevents it */
        u_assert_int_eq(change_file("DROP TRIGGER secrets_update"), true);
        u_assert_int_eq(change_file(tests[i].sql), true);
        const btc_error error = btc_wallet_open(WALLET_FILE, &btc_chainparams_main, &wallet);
        const btc_error key_error = error ? BTC_OK : private_key_error(wallet, PASSWORD, MASTER_DESCRIPTOR);
        if (error != tests[i].open_error || key_error != tests[i].key_error)
            printf("%s\n", tests[i].sql);
        u_assert_int_eq(error, tests[i].open_error);
        u_assert_int_eq(key_error, tests[i].key_error);
        btc_wallet_close(wallet);
    }
    remove_files();
}
#endif

void test_wallet_locked(void)
{
    btc_wallet* wallet = create_wallet();
    u_assert_int_eq(open_error(&btc_chainparams_main), BTC_ERR_FILE_IN_USE);
    btc_wallet_close(wallet);
    u_assert_int_eq(open_error(&btc_chainparams_main), BTC_OK);
    remove_files();
}

void test_wallet_other_files(void)
{
    /* an empty one and a text */
    remove_files();
    FILE* file = fopen(WALLET_FILE, "wb");
    fclose(file);
    u_assert_int_eq(open_error(&btc_chainparams_main), BTC_ERR_INVALID_DATA);
    file = fopen(WALLET_FILE, "wb");
    for (int i = 0; i < 1000; i++)
        fputs("not a wallet", file);
    fclose(file);
    u_assert_int_eq(open_error(&btc_chainparams_main), BTC_ERR_INVALID_DATA);
    remove_files();
}

#ifdef WITH_SQLITE
void test_wallet_damaged_file(void)
{
    static const struct {
        const char* sql;
        btc_error error;
    } tests[] = {
        {"PRAGMA application_id = 0", BTC_ERR_INVALID_DATA},
        {"PRAGMA user_version = 0", BTC_ERR_INVALID_DATA},
        {"PRAGMA user_version = 1", BTC_ERR_INVALID_DATA},
        {"PRAGMA user_version = 3", BTC_ERR_NEWER_VERSION},
        {"DELETE FROM meta WHERE key = 'genesis'", BTC_ERR_INVALID_DATA},
        {"DELETE FROM meta WHERE key = 'birthday'", BTC_ERR_INVALID_DATA},
        {"DELETE FROM meta WHERE key = 'next_index'", BTC_ERR_INVALID_DATA},
        {"DELETE FROM meta WHERE key = 'next_change_index'", BTC_ERR_INVALID_DATA},
        {"UPDATE meta SET value = 2147483648 WHERE key = 'next_change_index'", BTC_ERR_INVALID_DATA},
        {"UPDATE meta SET value = 'many' WHERE key = 'next_index'", BTC_ERR_INVALID_DATA},
        {"UPDATE meta SET value = -1 WHERE key = 'next_index'", BTC_ERR_INVALID_DATA},
        {"UPDATE meta SET value = 2147483648 WHERE key = 'next_index'", BTC_ERR_INVALID_DATA},
        {"DROP TABLE secrets", BTC_ERR_INVALID_DATA},
        {"DROP TABLE outputs", BTC_ERR_INVALID_DATA},
        {"DROP TRIGGER secrets_update; UPDATE secrets SET value = 'wpkh(xprv'", BTC_ERR_INVALID_DATA},
        {"DROP TRIGGER secrets_update; UPDATE secrets SET value = ''", BTC_ERR_INVALID_DATA},
        {"DROP TRIGGER secrets_update; UPDATE secrets SET value = zeroblob(1000)", BTC_ERR_INVALID_DATA},
        {"DROP TRIGGER secrets_update; UPDATE secrets SET type = 'words'", BTC_ERR_NEWER_VERSION},
        {"DROP TRIGGER secrets_update; UPDATE secrets SET salt = zeroblob(16)", BTC_ERR_INVALID_DATA},
        {"UPDATE meta SET value = value || x'00' WHERE key = 'genesis'", BTC_ERR_INVALID_DATA},
        {"UPDATE meta SET value = 4294967296 WHERE key = 'next_index'", BTC_ERR_INVALID_DATA}, /* 0 with 32 bits */
        {"DELETE FROM meta WHERE key = 'descriptor'", BTC_ERR_INVALID_DATA},
        {"UPDATE meta SET value = 'wpkh(xpub' WHERE key = 'descriptor'", BTC_ERR_INVALID_DATA},
        /* a private key, and the public key of another wallet (vector 1 of BIP32) */
        {"UPDATE meta SET value = (SELECT value FROM secrets) WHERE key = 'descriptor'", BTC_ERR_INVALID_DATA},
        {"UPDATE meta SET value = '" OTHER_PUBLIC_DESCRIPTOR "' WHERE key = 'descriptor'", BTC_ERR_INVALID_DATA},
        {"DROP TRIGGER secrets_delete; DELETE FROM secrets", BTC_ERR_INVALID_DATA},
        {"INSERT INTO outputs (txid, n, value, branch, key_index) VALUES (zeroblob(32), 0, 1, 0, 0)", BTC_ERR_INVALID_DATA},
        {"INSERT INTO blocks VALUES (-1, zeroblob(32), 0)", BTC_ERR_INVALID_DATA},
        {"INSERT INTO blocks VALUES (4294967296, zeroblob(32), 0)", BTC_ERR_INVALID_DATA},
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        btc_wallet_close(create_wallet());
        u_assert_int_eq(change_file(tests[i].sql), true);
        const btc_error error = open_error(&btc_chainparams_main);
        if (error != tests[i].error)
            printf("%s\n", tests[i].sql);
        u_assert_int_eq(error, tests[i].error);
    }

    /* the key can't be changed or deleted by accident */
    btc_wallet_close(create_wallet());
    u_assert_int_eq(change_file("UPDATE secrets SET value = ''"), false);
    u_assert_int_eq(change_file("DELETE FROM secrets"), false);
    u_assert_int_eq(change_file("INSERT INTO secrets (id, type, value) VALUES (1, 'descriptor', '')"), false);
    u_assert_int_eq(open_error(&btc_chainparams_main), BTC_OK);

    /* overwrite each page of the file, except the first one */
    btc_wallet_close(create_wallet());
    struct stat info;
    u_assert_int_eq(stat(WALLET_FILE, &info), 0);
    for (long offset = 4096; offset < (long)info.st_size; offset += 4096) {
        btc_wallet_close(create_wallet());
        FILE* file = fopen(WALLET_FILE, "r+b");
        fseek(file, offset, SEEK_SET);
        for (int i = 0; i < 4096; i++)
            fputc(0xa5, file);
        fclose(file);
        u_assert_int_eq(open_error(&btc_chainparams_main), BTC_ERR_INVALID_DATA);
    }
    remove_files();
}

/* the wallet notices if the transactions and blocks in the file don't fit together */
void test_wallet_damaged_content(void)
{
    static const struct {
        const char* sql;
        btc_error error;
    } tests[] = {
        {"UPDATE blocks SET time = 1", BTC_OK},
        {"UPDATE txs SET raw = zeroblob(100)", BTC_ERR_INVALID_DATA},
        {"UPDATE txs SET raw = x''", BTC_ERR_INVALID_DATA},
        {"UPDATE txs SET raw = raw || x'00'", BTC_ERR_INVALID_DATA},
        {"UPDATE txs SET raw = (SELECT raw FROM txs WHERE height = 2) WHERE height = 1", BTC_ERR_INVALID_DATA},
        /* the txid of another transaction */
        {"UPDATE outputs SET txid = zeroblob(32) WHERE spent_by IS NULL; UPDATE outputs SET spent_by = zeroblob(32) WHERE spent_by IS NOT NULL; UPDATE txs SET txid = zeroblob(32) WHERE height = 2", BTC_ERR_INVALID_DATA},
        {"UPDATE txs SET position = -1", BTC_ERR_INVALID_DATA},
        {"UPDATE txs SET time = 'now'", BTC_ERR_INVALID_DATA},
        {"UPDATE txs SET height = 3 WHERE height = 2", BTC_ERR_INVALID_DATA}, /* there is no such block */
        {"UPDATE txs SET height = 1, position = 1", BTC_ERR_INVALID_DATA},    /* two at the same place */
        {"UPDATE meta SET value = 0 WHERE key = 'next_index'", BTC_ERR_INVALID_DATA}, /* this one was given out */
        {"UPDATE meta SET value = 2 WHERE key = 'next_change_index'", BTC_ERR_INVALID_DATA},
        {"UPDATE meta SET value = 4 WHERE key = 'next_change_index'", BTC_OK},
        {"UPDATE outputs SET branch = 1 - branch", BTC_ERR_INVALID_DATA},
        {"UPDATE outputs SET branch = 1 WHERE branch = 0", BTC_ERR_INVALID_DATA},
        {"UPDATE outputs SET branch = 0 WHERE branch = 1", BTC_ERR_INVALID_DATA},
        {"PRAGMA ignore_check_constraints = ON; UPDATE outputs SET branch = 2 WHERE branch = 1", BTC_ERR_INVALID_DATA},
        {"PRAGMA ignore_check_constraints = ON; UPDATE outputs SET branch = -1 WHERE branch = 1", BTC_ERR_INVALID_DATA},
        {"UPDATE outputs SET key_index = 1", BTC_ERR_INVALID_DATA},
        {"UPDATE outputs SET key_index = 100000", BTC_ERR_INVALID_DATA},
        {"UPDATE outputs SET key_index = -1", BTC_ERR_INVALID_DATA},
        {"UPDATE outputs SET n = 0", BTC_ERR_INVALID_DATA}, /* this one isn't ours */
        {"UPDATE outputs SET n = 2", BTC_ERR_INVALID_DATA},
        {"INSERT INTO outputs (txid, n, value, branch, key_index) SELECT txid, 5, 1, 0, 0 FROM outputs", BTC_ERR_INVALID_DATA},
        /* more rows than the transaction has outputs */
        {"INSERT INTO outputs (txid, n, value, branch, key_index) SELECT txid, 0, 1, 0, 0 FROM outputs UNION ALL SELECT txid, 2, 1, 0, 0 FROM outputs UNION ALL SELECT txid, 3, 1, 0, 0 FROM outputs", BTC_ERR_INVALID_DATA},
        {"DELETE FROM blocks", BTC_ERR_INVALID_DATA},
        {"DELETE FROM blocks WHERE height = 1", BTC_ERR_INVALID_DATA},
        {"DELETE FROM blocks WHERE height = 2", BTC_ERR_INVALID_DATA},
    };
    btc_wallet* wallet = create_wallet();
    vector* chain = vector_new(4, free_block);
    uint256 txid;
    u_assert_int_eq(add_empty_blocks(wallet, chain, 1), true);
    for (uint32_t height = 1; height <= 2; height++) { /* one that receives, and one that spends */
        test_block* block = new_block(vector_idx(chain, height - 1));
        btc_tx* tx = add_tx(block);
        if (height == 1) {
            add_foreign_input(tx);
            pay_to_others(tx, 3);
            pay_to_key(tx, 0, 5);
            btc_tx_hash(tx, txid);
        } else {
            add_input(tx, txid, 1);
            pay_to_others(tx, 4);
            pay_to_branch(tx, 1, 2, 1); /* the change */
        }
        vector_add(chain, block);
        u_assert_int_eq(add_block(wallet, height, block), BTC_OK);
    }
    btc_wallet_close(wallet);
    vector_free(chain, true);
    u_assert_int_eq(copy_file(WALLET_FILE, COPY_FILE), true);
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        u_assert_int_eq(copy_file(COPY_FILE, WALLET_FILE), true);
        u_assert_int_eq(change_file(tests[i].sql), true);
        const btc_error error = open_error(&btc_chainparams_main);
        if (error != tests[i].error)
            printf("%s\n", tests[i].sql);
        u_assert_int_eq(error, tests[i].error);
    }

    /* the value and what has spent an output are calculated from the transactions */
    u_assert_int_eq(copy_file(COPY_FILE, WALLET_FILE), true);
    u_assert_int_eq(change_file("UPDATE outputs SET value = 1000, spent_by = NULL"), true);
    btc_wallet_output* outputs;
    size_t count;
    u_assert_int_eq(btc_wallet_open(WALLET_FILE, &btc_chainparams_main, &wallet), BTC_OK);
    u_assert_int_eq(btc_wallet_get_outputs(wallet, true, &outputs, &count), BTC_OK);
    u_assert_int_eq(count == 2 && outputs[0].value == 5 && outputs[0].spent && outputs[1].value == 1 && !outputs[1].spent, true);
    btc_free(outputs);
    btc_wallet_close(wallet);
    remove_files();
}
#endif

#ifdef WITH_SQLITE
/* the first number that a statement returns, or -1. Only while the wallet is closed */
static sqlite3_int64 query_file(const char* sql)
{
    sqlite3* db;
    sqlite3_stmt* statement = NULL;
    sqlite3_int64 result = -1;
    if (sqlite3_open(WALLET_FILE, &db) == SQLITE_OK && sqlite3_prepare_v2(db, sql, -1, &statement, NULL) == SQLITE_OK &&
        sqlite3_step(statement) == SQLITE_ROW)
        result = sqlite3_column_int64(statement, 0);
    sqlite3_finalize(statement);
    sqlite3_close(db);
    return result;
}

/* The wallet calculates value and spent_by itself, but other programs read them. Blocks are only kept as long as a
   reorganization can need them */
void test_wallet_tables(void)
{
    btc_wallet* wallet = create_wallet();
    vector* chain = vector_new(4, free_block);
    uint256 txid;
    u_assert_int_eq(add_empty_blocks(wallet, chain, 1), true);
    /* block 1 pays to two keys, and the second input of block 2 spends the second one of these outputs */
    test_block* block = new_block(vector_idx(chain, 0));
    btc_tx* tx = add_tx(block);
    add_foreign_input(tx);
    pay_to_others(tx, 3);
    pay_to_key(tx, 0, 5);
    pay_to_key(tx, 1, 6);
    btc_tx_hash(tx, txid);
    vector_add(chain, block);
    u_assert_int_eq(add_block(wallet, 1, block), BTC_OK);
    block = new_block(block);
    tx = add_tx(block);
    add_foreign_input(tx);
    add_input(tx, txid, 2);
    pay_to_others(tx, 4);
    vector_add(chain, block);
    u_assert_int_eq(add_block(wallet, 2, block), BTC_OK);
    u_assert_int_eq(btc_wallet_close(wallet), BTC_OK);
    u_assert_int_eq((int)query_file("SELECT count(*) FROM outputs"), 2);
    u_assert_int_eq((int)query_file("SELECT count(*) FROM outputs WHERE n = 1 AND value = 5 AND branch = 0 AND key_index = 0 AND spent_by IS NULL"), 1);
    u_assert_int_eq((int)query_file("SELECT count(*) FROM outputs JOIN txs ON txs.txid = spent_by WHERE n = 2 AND value = 6 AND branch = 0 AND key_index = 1 AND height = 2"), 1);

    /* without block 2, nothing is spent */
    u_assert_int_eq(btc_wallet_open(WALLET_FILE, &btc_chainparams_main, &wallet), BTC_OK);
    vector_resize(chain, 2);
    vector_add(chain, new_block(vector_idx(chain, 1)));
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 2, get_chain_hash, chain, NULL), BTC_OK);
    u_assert_int_eq(btc_wallet_close(wallet), BTC_OK);
    u_assert_int_eq((int)query_file("SELECT count(*) FROM outputs WHERE spent_by IS NULL"), 2);
    u_assert_int_eq((int)query_file("SELECT count(*) FROM txs"), 1);
    u_assert_int_eq((int)query_file("SELECT max(height) FROM blocks"), 1);

    /* the old blocks are deleted, their transactions aren't */
    u_assert_int_eq(btc_wallet_open(WALLET_FILE, &btc_chainparams_main, &wallet), BTC_OK);
    vector_resize(chain, 2);
    u_assert_int_eq(add_empty_blocks(wallet, chain, BTC_WALLET_MAX_REORG + 5), true);
    u_assert_int_eq(btc_wallet_close(wallet), BTC_OK);
    u_assert_int_eq((int)query_file("SELECT count(*) FROM blocks"), BTC_WALLET_MAX_REORG + 1);
    u_assert_int_eq((int)query_file("SELECT min(height) FROM blocks"), 6);
    u_assert_int_eq((int)query_file("SELECT count(*) FROM txs"), 1);

    /* a time before 1970 means that all blocks are needed */
    u_assert_int_eq(change_file("UPDATE meta SET value = -5 WHERE key = 'birthday'"), true);
    u_assert_int_eq(btc_wallet_open(WALLET_FILE, &btc_chainparams_main, &wallet), BTC_OK);
    u_assert_uint32_eq(btc_wallet_get_scan_start_time(wallet), 0);
    btc_wallet_close(wallet);
    vector_free(chain, true);
    remove_files();
}
#endif

/* A closed wallet with an address, a payment to it in block 1, and one that spends it in block 2, with change to key 2.
   Block 3 was undone.
   Returns the chain, or NULL after an error */
static vector* create_sample_wallet(void)
{
    char address[BTC_ADDRESS_MAX_SIZE];
    uint256 txid;
    vector* chain = vector_new(4, free_block);
    btc_wallet* wallet = create_wallet();
    bool ok = !btc_wallet_get_new_address(wallet, address, sizeof(address)) && add_empty_blocks(wallet, chain, 1);
    for (uint32_t height = 1; height <= 2 && ok; height++) {
        test_block* block = new_block(vector_idx(chain, height - 1));
        btc_tx* tx = add_tx(block);
        if (height == 1) {
            add_foreign_input(tx);
            pay_to_others(tx, 3);
            pay_to_key(tx, 0, 5);
            pay_to_key(tx, 7, 6);
            btc_tx_hash(tx, txid);
        } else {
            add_input(tx, txid, 1);
            pay_to_others(tx, 4);
            pay_to_branch(tx, 1, 2, 1); /* the change */
        }
        vector_add(chain, block);
        ok = !add_block(wallet, height, block);
    }
    ok = ok && add_empty_blocks(wallet, chain, 1);
    vector_resize(chain, 3);
    vector_add(chain, new_block(vector_idx(chain, 2)));
    ok = ok && !btc_wallet_follow_chain(wallet, 3, get_chain_hash, chain, NULL);
    ok = !btc_wallet_close(wallet) && ok;
    if (!ok) {
        vector_free(chain, true);
        return NULL;
    }
    return chain;
}

/* the records of the sample have to be the ones in doc/logdb.md */
void test_wallet_records(void)
{
    vector* chain = create_sample_wallet();
    u_assert_int_eq(chain != NULL, true);
    vector* expected = vector_new(16, free_record);
    vector* records = read_records(WALLET_FILE);
    /* the types in the right order. The payment to key 7 and the change have moved the indexes */
    static const char TYPES[] = {1, 2, 3, 5, 3, 4, 5, 3, 4, 5, 5, 6};
    u_assert_int_eq((int)records->len, (int)sizeof(TYPES));
    for (size_t i = 0; i < sizeof(TYPES); i++)
        u_assert_int_eq(((cstring*)vector_idx(records, i))->str[0], TYPES[i]);

    /* WALLET */
    cstring* record = cstr_new("\x01");
    ser_bytes(record, btc_chainparams_main.genesisblockhash, 32);
    ser_u64(record, BIRTHDAY);
    ser_bytes(record, PUBLIC_DESCRIPTOR, strlen(PUBLIC_DESCRIPTOR));
    vector_add(expected, record);
    /* SECRET without a password */
    record = cstr_new_buf("\x02\x01\x00", 3);
    ser_bytes(record, MASTER_DESCRIPTOR, strlen(MASTER_DESCRIPTOR));
    vector_add(expected, record);
    /* NEXT_INDEX */
    record = cstr_new_buf("\x03\x00\x01\x00\x00\x00", 6);
    vector_add(expected, record);
    record = cstr_new_buf("\x03\x00\x08\x00\x00\x00", 6);
    vector_add(expected, record);
    record = cstr_new_buf("\x03\x01\x03\x00\x00\x00", 6); /* for the change */
    vector_add(expected, record);
    /* TX: position of the output, branch and index of its key */
    for (uint32_t height = 1; height <= 2; height++) {
        const test_block* block = vector_idx(chain, height);
        record = cstr_new("\x04");
        ser_u32(record, height);
        ser_u32(record, 1);
        ser_u32(record, block->header.timestamp);
        if (height == 1)
            ser_bytes(record, "\x02\x00\x00\x00"
                              "\x01\x00\x00\x00\x00\x00\x00\x00\x00"
                              "\x02\x00\x00\x00\x00\x07\x00\x00\x00",
                      22);
        else
            ser_bytes(record, "\x01\x00\x00\x00"
                              "\x01\x00\x00\x00\x01\x02\x00\x00\x00",
                      13);
        btc_tx_serialize(record, vector_idx(block->txs, 1), true);
        vector_add(expected, record);
        /* BLOCK */
        uint256 hash;
        btc_block_header_hash(&block->header, hash);
        record = cstr_new("\x05");
        ser_u32(record, height);
        ser_bytes(record, hash, 32);
        ser_u32(record, block->header.timestamp);
        vector_add(expected, record);
    }
    /* UNDO */
    record = cstr_new_buf("\x06\x03\x00\x00\x00", 5);
    vector_add(expected, record);

    static const size_t POSITIONS[] = {0, 1, 2, 4, 7, 5, 6, 8, 9, 11};
    for (size_t i = 0; i < expected->len; i++)
        u_assert_int_eq(cstr_equal(vector_idx(records, POSITIONS[i]), vector_idx(expected, i)), true);
    vector_free(expected, true);
    vector_free(records, true);
    vector_free(chain, true);
    remove_files();
}

/* 500 bytes. With the text before it, that is more than the wallet has space for */
#define HEX_50 "41414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141" \
               "41"
#define LONG_HEX HEX_50 HEX_50 HEX_50 HEX_50 HEX_50 HEX_50 HEX_50 HEX_50 HEX_50 HEX_50

/* records that a wallet never writes, with right checksums */
void test_wallet_damaged_records(void)
{
    static const struct {
        size_t record;     /* the position in TYPES, see above. The new bytes replace those of the record */
        long offset;       /* in the record, the type is at 0. -1: at the end, -2: a new record before it */
        const char* bytes; /* as hex */
        long new_size;     /* of the record, -1: as it is, 0: there is no record */
        btc_error error;
    } tests[] = {
        {0, 0, "", -1, BTC_OK},
        /* WALLET */
        {0, 1, "00", -1, BTC_ERR_WRONG_NETWORK},
        {0, 33, "0000000000000000", -1, BTC_OK}, /* the birthday isn't known */
        {0, 41, "00", -1, BTC_ERR_INVALID_DATA},
        {0, 60, "00", -1, BTC_ERR_INVALID_DATA},
        {0, -1, "00", -1, BTC_ERR_INVALID_DATA},
        {0, -1, "41", -1, BTC_ERR_INVALID_DATA},
        {0, -1, LONG_HEX, -1, BTC_ERR_INVALID_DATA},
        {0, 0, "", (long)sizeof(PUBLIC_DESCRIPTOR) - 1 + 40, BTC_ERR_INVALID_DATA},
        {0, 0, "", 41, BTC_ERR_INVALID_DATA},
        {0, 0, "", 40, BTC_ERR_INVALID_DATA},
        {0, 0, "", 1, BTC_ERR_INVALID_DATA},
        {0, 0, "", 0, BTC_ERR_INVALID_DATA},
        {0, 0, "03", -1, BTC_ERR_INVALID_DATA},
        {0, 0, "07", -1, BTC_ERR_NEWER_VERSION},
        {0, -2, "0301000000", -1, BTC_ERR_INVALID_DATA},
        /* SECRET */
        {1, 1, "02", -1, BTC_ERR_NEWER_VERSION}, /* another type of secret */
        {1, 1, "00", -1, BTC_ERR_INVALID_DATA}, /* no private key, but there is one */
        {1, 1, "0000", 3, BTC_OK},              /* watch-only */
        {1, 1, "0000", 4, BTC_ERR_INVALID_DATA},
        {1, 1, "0001", 3, BTC_ERR_INVALID_DATA},
        {1, 1, "0002", 3, BTC_ERR_NEWER_VERSION},
        {1, 1, "00", 2, BTC_ERR_INVALID_DATA},
        {1, 2, "02", -1, BTC_ERR_NEWER_VERSION}, /* another encryption */
        {1, 2, "01", -1, BTC_ERR_INVALID_DATA},  /* scrypt with letters as its parameters */
        {1, 20, "41", -1, BTC_ERR_INVALID_DATA},
        {1, -1, "00", -1, BTC_ERR_INVALID_DATA},
        {1, -1, "0041", -1, BTC_ERR_INVALID_DATA},
        {1, -1, LONG_HEX, -1, BTC_ERR_INVALID_DATA},
        {1, 0, "", (long)sizeof(MASTER_DESCRIPTOR) - 1 + 2, BTC_ERR_INVALID_DATA},
        {1, 0, "", 3, BTC_ERR_INVALID_DATA},
        {1, 0, "", 2, BTC_ERR_INVALID_DATA},
        {1, 0, "", 1, BTC_ERR_INVALID_DATA},
        {1, 0, "", 0, BTC_ERR_INVALID_DATA},
        {1, 0, "07", -1, BTC_ERR_NEWER_VERSION},
        /* the keys are only in the first commit */
        {2, -2, "01", -1, BTC_ERR_INVALID_DATA},
        {2, -2, "020100", -1, BTC_ERR_INVALID_DATA},
        /* NEXT_INDEX */
        {2, 2, "02", -1, BTC_OK},
        {2, 2, "09", -1, BTC_ERR_INVALID_DATA}, /* the next record is smaller */
        {2, 2, "00000080", -1, BTC_ERR_INVALID_DATA},
        {2, 1, "01", -1, BTC_OK}, /* the other branch */
        {2, 1, "02", -1, BTC_ERR_INVALID_DATA},
        {2, 1, "ff", -1, BTC_ERR_INVALID_DATA},
        {2, -1, "00", -1, BTC_ERR_INVALID_DATA},
        {2, 0, "", 5, BTC_ERR_INVALID_DATA}, /* like in version 1 */
        {2, 0, "", 2, BTC_ERR_INVALID_DATA},
        {2, 0, "", 1, BTC_ERR_INVALID_DATA},
        {2, 0, "", 0, BTC_OK},
        {4, 2, "07", -1, BTC_ERR_INVALID_DATA}, /* the payment to key 7 needs an 8 */
        {4, 2, "09", -1, BTC_OK},
        {4, 1, "01", -1, BTC_ERR_INVALID_DATA},
        {4, 0, "", 0, BTC_ERR_INVALID_DATA},
        {7, 2, "02", -1, BTC_ERR_INVALID_DATA}, /* the same for the change to key 2 */
        {7, 2, "04", -1, BTC_OK},
        {7, 1, "00", -1, BTC_ERR_INVALID_DATA},
        {7, 0, "", 0, BTC_ERR_INVALID_DATA},
        {9, -2, "030102000000", -1, BTC_ERR_INVALID_DATA}, /* smaller than the 3 before it */
        {9, -2, "030103000000", -1, BTC_OK},
        /* types of a newer version */
        {2, -2, "07", -1, BTC_ERR_NEWER_VERSION},
        {2, -2, "00", -1, BTC_ERR_NEWER_VERSION},
        {2, -2, "ff00", -1, BTC_ERR_NEWER_VERSION},
        /* BLOCK */
        {3, 5, "00", -1, BTC_OK}, /* nobody knows the right hash */
        {3, 1, "01", -1, BTC_ERR_INVALID_DATA},
        {3, -1, "00", -1, BTC_ERR_INVALID_DATA},
        {3, 0, "", 40, BTC_ERR_INVALID_DATA},
        {3, 0, "", 5, BTC_ERR_INVALID_DATA},
        {3, 0, "", 1, BTC_ERR_INVALID_DATA},
        {6, 0, "", 0, BTC_ERR_INVALID_DATA},
        /* TX */
        {5, 1, "02", -1, BTC_ERR_INVALID_DATA},        /* another block */
        {5, 13, "03", -1, BTC_ERR_INVALID_DATA},       /* the number of the outputs */
        {5, 13, "01", -1, BTC_ERR_INVALID_DATA},
        {5, 13, "ffffffff", -1, BTC_ERR_INVALID_DATA},
        {5, 17, "00", -1, BTC_ERR_INVALID_DATA},       /* not ours */
        {5, 17, "02", -1, BTC_ERR_INVALID_DATA},       /* the same output again */
        {5, 17, "03", -1, BTC_ERR_INVALID_DATA},
        {5, 21, "01", -1, BTC_ERR_INVALID_DATA},       /* another branch */
        {5, 21, "02", -1, BTC_ERR_INVALID_DATA},
        {5, 22, "01", -1, BTC_ERR_INVALID_DATA},       /* another key */
        {5, 22, "ffffffff", -1, BTC_ERR_INVALID_DATA},
        {8, 21, "00", -1, BTC_ERR_INVALID_DATA},
        {8, 21, "ff", -1, BTC_ERR_INVALID_DATA},
        {8, 22, "03", -1, BTC_ERR_INVALID_DATA},
        {5, 17, "020000000007000000", -1, BTC_ERR_INVALID_DATA}, /* both entries are the same */
        {5, 116, "06", -1, BTC_OK}, /* the amount of the first one: 6 instead of 5, the highest one, and one more */
        {5, 116, "0040075af0750700", -1, BTC_OK},
        {5, 116, "0140075af0750700", -1, BTC_ERR_INVALID_DATA},
        {5, 116, "ffffffffffffffff", -1, BTC_ERR_INVALID_DATA},
        {5, 35, "ffffffffff", -1, BTC_ERR_INVALID_DATA},
        {5, -1, "00", -1, BTC_ERR_INVALID_DATA},
        {5, 0, "", 60, BTC_ERR_INVALID_DATA},
        {5, 0, "", 35, BTC_ERR_INVALID_DATA},
        {5, 0, "", 34, BTC_ERR_INVALID_DATA},
        {5, 0, "", 25, BTC_ERR_INVALID_DATA},
        {5, 0, "", 17, BTC_ERR_INVALID_DATA},
        {5, 0, "", 16, BTC_ERR_INVALID_DATA},
        {5, 0, "", 1, BTC_ERR_INVALID_DATA},
        {5, 0, "", 0, BTC_OK}, /* the next one spends nothing then, which is harmless */
        /* UNDO */
        {11, 1, "02", -1, BTC_OK},
        {11, 1, "00", -1, BTC_OK},
        {11, 1, "ffffffff", -1, BTC_OK},
        {11, -1, "00", -1, BTC_ERR_INVALID_DATA},
        {11, 0, "", 4, BTC_ERR_INVALID_DATA},
        {11, 0, "", 0, BTC_OK},
    };
    vector* chain = create_sample_wallet();
    u_assert_int_eq(chain != NULL, true);
    u_assert_int_eq(copy_file(WALLET_FILE, COPY_FILE), true);

    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        vector* records = read_records(COPY_FILE);
        vector* changed = vector_new(records->len + 1, NULL);
        const size_t size = strlen(tests[i].bytes) / 2;
        const uint8_t* bytes = u_hex_to_uint8(tests[i].bytes);
        cstring* inserted = cstr_new_buf(bytes, size);
        size_t first_count = 2;
        u_assert_int_eq((int)records->len, 12);
        for (size_t j = 0; j < records->len; j++) {
            cstring* record = vector_idx(records, j);
            if (j == tests[i].record) {
                if (tests[i].offset == -2) {
                    vector_add(changed, inserted);
                    first_count += j < 2;
                } else if (tests[i].offset == -1) {
                    ser_bytes(record, bytes, size);
                } else {
                    memcpy(record->str + tests[i].offset, bytes, size);
                }
                if (tests[i].new_size >= 0)
                    cstr_resize(record, (size_t)tests[i].new_size);
                if (record->len == 0) {
                    first_count -= j < 2;
                    continue;
                }
            }
            vector_add(changed, record);
        }
        write_records(WALLET_FILE, changed, first_count);
        const btc_error error = open_error(&btc_chainparams_main);
        if (error != tests[i].error)
            printf("record %d, offset %ld, %s, size %ld\n", (int)tests[i].record, tests[i].offset, tests[i].bytes, tests[i].new_size);
        u_assert_int_eq(error, tests[i].error);
        cstr_free(inserted, true);
        vector_free(changed, true);
        vector_free(records, true);
    }

    /* the last block is missing, but its transaction is there */
    vector* records = read_records(COPY_FILE);
    vector_resize(records, 10);
    write_records(WALLET_FILE, records, 2);
    u_assert_int_eq(open_error(&btc_chainparams_main), BTC_OK);
    vector_resize(records, 9);
    write_records(WALLET_FILE, records, 2);
    u_assert_int_eq(open_error(&btc_chainparams_main), BTC_ERR_INVALID_DATA);
    vector_free(records, true);

    /* the first commit has to contain both keys, and nothing else */
    records = read_records(COPY_FILE);
    for (size_t first_count = 1; first_count <= records->len; first_count++) {
        write_records(WALLET_FILE, records, first_count);
        u_assert_int_eq(open_error(&btc_chainparams_main), first_count == 2 ? BTC_OK : BTC_ERR_INVALID_DATA);
    }
    vector_free(records, true);
    vector_free(chain, true);
    remove_files();
}

/* opens a watch-only wallet with this public descriptor in its file. A text without a # gets its checksum */
static btc_error descriptor_record_error(const char* descriptor)
{
    char* complete = NULL;
    if (!strchr(descriptor, '#') && btc_descriptor_add_checksum(descriptor, &complete) != BTC_OK)
        return BTC_ERR_INVALID_ARGUMENT;
    vector* records = vector_new(2, free_record);
    cstring* record = cstr_new("\x01");
    ser_bytes(record, btc_chainparams_main.genesisblockhash, 32);
    ser_u64(record, BIRTHDAY);
    cstr_append_buf(record, complete ? complete : descriptor, strlen(complete ? complete : descriptor));
    vector_add(records, record);
    vector_add(records, cstr_new_buf("\x02\x00\x00", 3));
    write_records(WALLET_FILE, records, 2);
    vector_free(records, true);
    btc_free(complete);
    return open_error(&btc_chainparams_main);
}

/* Without a private key, nothing else shows that the public descriptor can't be right */
void test_wallet_damaged_descriptor(void)
{
    u_assert_int_eq(descriptor_record_error(PUBLIC_DESCRIPTOR), BTC_OK);
    u_assert_int_eq(descriptor_record_error("wpkh(" PUBLIC_KEY "/<0;1>/*)"), BTC_OK);
    u_assert_int_eq(descriptor_record_error("wpkh(" PUBLIC_KEY "/<0;1>/*)#"), BTC_ERR_INVALID_DATA);
    u_assert_int_eq(descriptor_record_error("pkh(" PUBLIC_KEY "/<0;1>/*)"), BTC_ERR_INVALID_DATA);
    u_assert_int_eq(descriptor_record_error("wpkh(" PUBLIC_KEY "/0/*)"), BTC_ERR_INVALID_DATA);
    u_assert_int_eq(descriptor_record_error("wpkh(" PUBLIC_KEY "/<0;1>)"), BTC_ERR_INVALID_DATA);
    u_assert_int_eq(descriptor_record_error(TEST_PUBLIC_DESCRIPTOR), BTC_ERR_INVALID_DATA);
    u_assert_int_eq(descriptor_record_error(MASTER_DESCRIPTOR), BTC_ERR_INVALID_DATA);
    /* longer than all the memory for the keys */
    char text[3001];
    memset(text, '#', sizeof(text) - 1);
    text[sizeof(text) - 1] = 0;
    u_assert_int_eq(descriptor_record_error(text), BTC_ERR_INVALID_DATA);

    /* the public descriptor instead of the private one */
    btc_wallet_close(create_wallet());
    vector* records = read_records(WALLET_FILE);
    cstring* secret = vector_idx(records, 1);
    cstr_resize(secret, 3);
    ser_bytes(secret, PUBLIC_DESCRIPTOR, strlen(PUBLIC_DESCRIPTOR));
    write_records(WALLET_FILE, records, 2);
    u_assert_int_eq(open_error(&btc_chainparams_main), BTC_ERR_INVALID_DATA);
    vector_free(records, true);
    remove_files();
}

/* the same as test_wallet_damaged_secret */
void test_wallet_damaged_secret_record(void)
{
    static const struct {
        size_t offset; /* in the record, the type is at 0 */
        const char* bytes;
        size_t new_size; /* 0: as it is */
        btc_error open_error;
        btc_error key_error;
    } tests[] = {
        {0, "", 0, BTC_OK, BTC_OK},
        {31, "0000", 0, BTC_OK, BTC_ERR_WRONG_PASSWORD}, /* the value */
        {0, "", 32, BTC_OK, BTC_ERR_WRONG_PASSWORD},
        {0, "", 31, BTC_OK, BTC_ERR_WRONG_PASSWORD},
        {0, "", 30, BTC_ERR_INVALID_DATA, BTC_OK},
        {3, "0000", 0, BTC_OK, BTC_ERR_WRONG_PASSWORD},     /* the salt */
        {19, "10000000", 0, BTC_OK, BTC_ERR_WRONG_PASSWORD}, /* N, r and p */
        {19, "ffff0100", 0, BTC_OK, BTC_ERR_INVALID_DATA},
        {19, "00002000", 0, BTC_ERR_INVALID_DATA, BTC_OK}, /* 2 GB */
        {23, "41000000", 0, BTC_ERR_INVALID_DATA, BTC_OK},
        {27, "00000000", 0, BTC_OK, BTC_ERR_INVALID_DATA},
        {27, "11000000", 0, BTC_ERR_INVALID_DATA, BTC_OK},
        {2, "00", 0, BTC_ERR_INVALID_DATA, BTC_OK}, /* then the value has to be readable */
    };
    btc_wallet_close(create_wallet_with_password(PASSWORD));
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        btc_wallet* wallet;
        vector* records = read_records(WALLET_FILE);
        cstring* secret = vector_idx(records, 1);
        u_assert_int_eq((int)secret->len, 1 + 2 + 16 + 12 + (int)strlen(MASTER_DESCRIPTOR) + 16);
        memcpy(secret->str + tests[i].offset, u_hex_to_uint8(tests[i].bytes), strlen(tests[i].bytes) / 2);
        if (tests[i].new_size > 0)
            cstr_resize(secret, tests[i].new_size);
        write_records(COPY_FILE, records, 2);
        vector_free(records, true);
        const btc_error error = btc_wallet_open(COPY_FILE, &btc_chainparams_main, &wallet);
        const btc_error key_error = error ? BTC_OK : private_key_error(wallet, PASSWORD, MASTER_DESCRIPTOR);
        if (error != tests[i].open_error || key_error != tests[i].key_error)
            printf("test %d\n", (int)i);
        u_assert_int_eq(error, tests[i].open_error);
        u_assert_int_eq(key_error, tests[i].key_error);
        btc_wallet_close(wallet);
    }

    /* Somebody wants to get the payments. It is noticed as soon as there is a password */
    vector* records = read_records(WALLET_FILE);
    cstring* keys = vector_idx(records, 0);
    cstr_resize(keys, 41);
    ser_bytes(keys, OTHER_PUBLIC_DESCRIPTOR, strlen(OTHER_PUBLIC_DESCRIPTOR));
    write_records(COPY_FILE, records, 2);
    vector_free(records, true);
    btc_wallet* wallet;
    u_assert_int_eq(btc_wallet_open(COPY_FILE, &btc_chainparams_main, &wallet), BTC_OK);
    u_assert_int_eq(private_key_error(wallet, PASSWORD, NULL), BTC_ERR_INVALID_DATA);
    btc_wallet_close(wallet);
    remove_files();
}

/* The key and the additional data of the encryption, like doc/wallet.md describes them and without the code of the wallet */
static cstring* get_encryption(const vector* records, uint8_t key_out[BTC_CHACHA20POLY1305_KEY_LENGTH])
{
    const cstring *keys = vector_idx(records, 0), *secret = vector_idx(records, 1);
    if (!btc_scrypt((const uint8_t*)PASSWORD, strlen(PASSWORD), (const uint8_t*)secret->str + 3, 16, 131072, 8, 1, key_out, BTC_CHACHA20POLY1305_KEY_LENGTH))
        return NULL;
    cstring* additional = cstr_new("descriptor");
    ser_bytes(additional, keys->str + 1, 32 + 8);   /* genesis block, time */
    ser_bytes(additional, secret->str + 19, 3 * 4); /* N, r, p */
    ser_bytes(additional, keys->str + 41, keys->len - 41);
    return additional;
}

/* the encryption depends on everything in the first commit */
void test_wallet_bound_records(void)
{
    static const uint8_t nonce[BTC_CHACHA20POLY1305_NONCE_LENGTH] = {0};
    uint8_t key[BTC_CHACHA20POLY1305_KEY_LENGTH];
    char text[sizeof(MASTER_DESCRIPTOR)] = "";
    btc_wallet* wallet;
    btc_wallet_close(create_wallet_with_password(PASSWORD));

    vector* records = read_records(WALLET_FILE);
    const cstring* secret = vector_idx(records, 1);
    cstring* additional = get_encryption(records, key);
    u_assert_int_eq((int)secret->len, 31 + (int)strlen(MASTER_DESCRIPTOR) + 16);
    u_assert_int_eq(btc_chacha20poly1305_decrypt(key, nonce, (const uint8_t*)additional->str, additional->len, (const uint8_t*)secret->str + 31, secret->len - 31, (uint8_t*)text), true);
    u_assert_str_eq(text, MASTER_DESCRIPTOR);
    cstr_free(additional, true);
    vector_free(records, true);

    /* Every byte of the time is part of it. With a wrong password, the password is the error */
    for (size_t i = 33; i < 41; i++) {
        records = read_records(WALLET_FILE);
        ((cstring*)vector_idx(records, 0))->str[i] ^= 1;
        write_records(COPY_FILE, records, 2);
        vector_free(records, true);
        u_assert_int_eq(btc_wallet_open(COPY_FILE, &btc_chainparams_main, &wallet), BTC_OK);
        u_assert_int_eq(private_key_error(wallet, PASSWORD, NULL), BTC_ERR_INVALID_DATA);
        if (i == 33)
            u_assert_int_eq(private_key_error(wallet, "wrong", NULL), BTC_ERR_WRONG_PASSWORD);
        btc_wallet_close(wallet);
    }

    /* a damaged value can't be told apart from a wrong password */
    records = read_records(WALLET_FILE);
    ((cstring*)vector_idx(records, 1))->str[31] ^= 1;
    write_records(COPY_FILE, records, 2);
    vector_free(records, true);
    u_assert_int_eq(btc_wallet_open(COPY_FILE, &btc_chainparams_main, &wallet), BTC_OK);
    u_assert_int_eq(private_key_error(wallet, PASSWORD, NULL), BTC_ERR_WRONG_PASSWORD);
    btc_wallet_close(wallet);

    /* moved to another network, together with a public descriptor for it */
    records = read_records(WALLET_FILE);
    cstring* keys = vector_idx(records, 0);
    memcpy(keys->str + 1, btc_chainparams_test.genesisblockhash, 32);
    cstr_resize(keys, 41);
    ser_bytes(keys, TEST_PUBLIC_DESCRIPTOR, strlen(TEST_PUBLIC_DESCRIPTOR));
    write_records(COPY_FILE, records, 2);
    vector_free(records, true);
    u_assert_int_eq(btc_wallet_open(COPY_FILE, &btc_chainparams_test, &wallet), BTC_OK);
    u_assert_int_eq(private_key_error(wallet, PASSWORD, NULL), BTC_ERR_INVALID_DATA);
    btc_wallet_close(wallet);

    /* the test networks have the same kind of keys, so only the encryption knows that a wallet was moved to another one */
    remove_files();
    u_assert_int_eq(btc_wallet_create_from_descriptor(WALLET_FILE, test_format, &btc_chainparams_test, TEST_MASTER_DESCRIPTOR, BIRTHDAY, PASSWORD, &wallet), BTC_OK);
    btc_wallet_close(wallet);
    records = read_records(WALLET_FILE);
    memcpy(((cstring*)vector_idx(records, 0))->str + 1, btc_chainparams_regtest.genesisblockhash, 32);
    write_records(COPY_FILE, records, 2);
    vector_free(records, true);
    u_assert_int_eq(btc_wallet_open(COPY_FILE, &btc_chainparams_regtest, &wallet), BTC_OK);
    u_assert_int_eq(private_key_error(wallet, PASSWORD, NULL), BTC_ERR_INVALID_DATA);
    btc_wallet_close(wallet);

    /* Only somebody with the password can calculate the right tag. Even then, the addresses have to belong to the key */
    remove_files();
    btc_wallet_close(create_wallet_with_password(PASSWORD));
    records = read_records(WALLET_FILE);
    keys = vector_idx(records, 0);
    cstr_resize(keys, 41);
    ser_bytes(keys, OTHER_PUBLIC_DESCRIPTOR, strlen(OTHER_PUBLIC_DESCRIPTOR));
    additional = get_encryption(records, key);
    u_assert_int_eq(btc_chacha20poly1305_encrypt(key, nonce, (const uint8_t*)additional->str, additional->len, (const uint8_t*)MASTER_DESCRIPTOR, strlen(MASTER_DESCRIPTOR), (uint8_t*)((cstring*)vector_idx(records, 1))->str + 31), true);
    cstr_free(additional, true);
    write_records(COPY_FILE, records, 2);
    vector_free(records, true);
    u_assert_int_eq(btc_wallet_open(COPY_FILE, &btc_chainparams_main, &wallet), BTC_OK);
    u_assert_int_eq(private_key_error(wallet, PASSWORD, NULL), BTC_ERR_INVALID_DATA);
    btc_wallet_close(wallet);
    remove_files();
}

/* The last commit contains an address that was given out, and is damaged later. It looks like an interrupted write, so the
   wallet can be opened, but leaves out one address */
void test_wallet_damaged_last_commit(void)
{
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_wallet_address details;
    /* 1: something else is written before the next address, and replaces the damaged commit */
    for (int with_block = 0; with_block < 2; with_block++) {
        btc_wallet* wallet = create_wallet();
        for (int i = 0; i < 3; i++)
            u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
        btc_wallet_close(wallet);
        FILE* file = fopen(WALLET_FILE, "r+b");
        fseek(file, -1, SEEK_END);
        fputc(0xa5, file);
        fclose(file);

        u_assert_int_eq(btc_wallet_open(WALLET_FILE, &btc_chainparams_main, &wallet), BTC_OK);
        if (with_block) {
            test_block* block = new_block(NULL);
            u_assert_int_eq(add_block(wallet, 0, block), BTC_OK);
            free_block(block);
        }
        u_assert_int_eq(reopen(&wallet), true);
        u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
        u_assert_int_eq(btc_wallet_find_address(wallet, address, &details), BTC_OK);
        u_assert_uint32_eq(details.index, 3);
        btc_wallet_close(wallet);
        u_assert_int_eq(open_error(&btc_chainparams_main), BTC_OK);
    }
    remove_files();
}

static bool failing_write(int fd, const uint8_t* data, size_t size)
{
    (void)fd;
    (void)data;
    (void)size;
    return false;
}

/* a full disk leaves no file behind */
void test_wallet_failed_create(void)
{
    btc_wallet* wallet = (btc_wallet*)&wallet;
    btc_logdb_system system = *btc_logdb_get_system();
    system.write = failing_write;
    remove_files();
    btc_logdb_set_system(&system);
    const btc_error error = btc_wallet_create(WALLET_FILE, test_format, &btc_chainparams_main, NULL, &wallet);
    btc_logdb_set_system(NULL);
    u_assert_int_eq(error, BTC_ERR_FILE);
    u_assert_int_eq(wallet == NULL, true);
    u_assert_int_eq(fopen(WALLET_FILE, "rb") == NULL, true);
}

/* the file is damaged while it is open, and an invalid block needs it again */
void test_wallet_damaged_while_open(void)
{
    btc_wallet* wallet = create_wallet();
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_wallet_block last;
    btc_wallet_balance balance;
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
    test_block* block = new_block(NULL);
    u_assert_int_eq(add_block(wallet, 0, block), BTC_OK);
    FILE* file = fopen(WALLET_FILE, "r+b");
    fseek(file, 40, SEEK_SET);
    fputc(0xa5, file);
    fclose(file);
    u_assert_int_eq(copy_file(WALLET_FILE, COPY_FILE), true);

    test_block* invalid = new_block(block);
    pay_to_key(vector_idx(invalid->txs, 0), 0, -1);
    u_assert_int_eq(add_block(wallet, 1, invalid), BTC_ERR_INVALID_AMOUNT);
    /* the wallet doesn't know its content any more, and never writes again */
    u_assert_int_eq(btc_wallet_get_last_block(wallet, &last), BTC_ERR_INVALID_DATA);
    u_assert_int_eq(btc_wallet_get_balance(wallet, &balance), BTC_ERR_INVALID_DATA);
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_ERR_INVALID_DATA);
    u_assert_int_eq(btc_wallet_flush(wallet), BTC_ERR_INVALID_DATA);
    u_assert_int_eq(add_block(wallet, 0, block), BTC_ERR_INVALID_DATA);
    btc_wallet_close(wallet);
    free_block(invalid);
    free_block(block);
    file = fopen(WALLET_FILE, "rb");
    FILE* copy = fopen(COPY_FILE, "rb");
    int a, b;
    do {
        a = fgetc(file);
        b = fgetc(copy);
        u_assert_int_eq(a, b);
    } while (a != EOF);
    fclose(file);
    fclose(copy);
    remove_files();
}

#ifndef WITH_SQLITE
/* a SQLite file isn't just invalid, and it isn't changed */
void test_wallet_without_sqlite(void)
{
    btc_wallet* wallet = (btc_wallet*)&wallet;
    remove_files();
    u_assert_int_eq(btc_wallet_create_from_descriptor(WALLET_FILE, BTC_WALLET_FORMAT_SQLITE, &btc_chainparams_main, MASTER_DESCRIPTOR, 0, NULL, &wallet), BTC_ERR_UNSUPPORTED_FORMAT);
    u_assert_int_eq(wallet == NULL, true);
    u_assert_int_eq(open_error(&btc_chainparams_main), BTC_ERR_FILE);

    static const char CONTENT[100] = "SQLite format 3";
    static const size_t SIZES[] = {100, 16, 15};
    for (size_t i = 0; i < 3; i++) {
        FILE* file = fopen(WALLET_FILE, "wb");
        fwrite(CONTENT, 1, SIZES[i], file);
        fclose(file);
        u_assert_int_eq(open_error(&btc_chainparams_main), SIZES[i] >= 16 ? BTC_ERR_UNSUPPORTED_FORMAT : BTC_ERR_INVALID_DATA);
    }
    remove_files();
}
#endif

/* =================================== */
/* ADDRESSES */
/* =================================== */

void test_wallet_addresses(void)
{
    btc_wallet* wallet = create_wallet();
    btc_wallet_address* list;
    size_t count;
    char address[BTC_ADDRESS_MAX_SIZE];
    u_assert_int_eq(btc_wallet_get_addresses(wallet, &list, &count), BTC_OK);
    u_assert_int_eq(list == NULL && count == 0, true);

    /* the test vectors of BIP84 */
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
    u_assert_str_eq(address, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    u_assert_int_eq(reopen(&wallet), true);

    /* no address is lost if the buffer is too small */
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address, 42), BTC_ERR_BUFFER_TOO_SMALL);
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address, 0), BTC_ERR_BUFFER_TOO_SMALL);
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address, 43), BTC_OK);
    u_assert_str_eq(address, "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");

    /* it is on the disk before we see it, also if the program crashes now */
    u_assert_int_eq(copy_file(WALLET_FILE, COPY_FILE), true);
    btc_wallet* copy;
    u_assert_int_eq(btc_wallet_open(COPY_FILE, &btc_chainparams_main, &copy), BTC_OK);
    u_assert_int_eq(btc_wallet_get_addresses(copy, &list, &count), BTC_OK);
    btc_free(list);
    u_assert_int_eq(count, 2);
    btc_wallet_close(copy);

    test_block* block = new_block(NULL);
    btc_tx* tx = add_tx(block);
    add_foreign_input(tx);
    pay_to_key(tx, 1, 5);
    pay_to_key(tx, 1, 6);
    u_assert_int_eq(add_block(wallet, 0, block), BTC_OK);
    free_block(block);
    u_assert_int_eq(btc_wallet_get_addresses(wallet, &list, &count), BTC_OK);
    u_assert_int_eq(count, 2);
    u_assert_uint32_eq(list[0].index, 0);
    u_assert_str_eq(list[0].address, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    u_assert_int_eq(list[0].received == 0, true);
    u_assert_uint32_eq(list[1].index, 1);
    u_assert_str_eq(list[1].address, "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");
    u_assert_int_eq(list[1].received == 11, true);
    btc_free(list);
    btc_wallet_close(wallet);

    /* the other networks have another path */
    remove_files();
    u_assert_int_eq(btc_wallet_create_from_descriptor(WALLET_FILE, test_format, &btc_chainparams_test, TEST_MASTER_DESCRIPTOR, 0, NULL, &wallet), BTC_OK);
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
    u_assert_str_eq(address, "tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl");
    btc_wallet_close(wallet);
    remove_files();
    u_assert_int_eq(btc_wallet_create_from_descriptor(WALLET_FILE, test_format, &btc_chainparams_regtest, TEST_MASTER_DESCRIPTOR, 0, NULL, &wallet), BTC_OK);
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
    u_assert_mem_eq(address, "bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9p", 38);
    btc_wallet_close(wallet);
    remove_files();
}

/* The address of a path, calculated from the private master key and without the code of the wallet */
static void derive_address(const btc_chainparams* chain, const char* path, char address_out[BTC_ADDRESS_MAX_SIZE])
{
    btc_hdnode master, node;
    btc_pubkey pubkey;
    get_master(&master);
    u_assert_int_eq(btc_hdnode_derive(&master, path, &node), BTC_OK);
    btc_pubkey_init(&pubkey);
    pubkey.compressed = true;
    memcpy(pubkey.pubkey, node.public_key, BTC_ECKEY_COMPRESSED_LENGTH);
    u_assert_int_eq(btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2WPKH, chain, address_out, BTC_ADDRESS_MAX_SIZE), BTC_OK);
}

/* Creates a wallet and closes it. A text without a # gets its checksum. -1 if there is a wallet or a file in spite of an error */
static int create_error(const btc_chainparams* chain, const char* descriptor, const char* password)
{
    btc_wallet* wallet = (btc_wallet*)&wallet;
    char* complete = NULL;
    remove_files();
    if (!strchr(descriptor, '#') && btc_descriptor_add_checksum(descriptor, &complete) != BTC_OK)
        return -1;
    const btc_error error = btc_wallet_create_from_descriptor(WALLET_FILE, test_format, chain, complete ? complete : descriptor, 0, password, &wallet);
    btc_free(complete);
    if ((error != BTC_OK) != (wallet == NULL))
        return -1;
    btc_wallet_close(wallet);
    return error && open_error(chain) != BTC_ERR_FILE ? -1 : (int)error;
}

/* different descriptors of the same keys */
void test_wallet_descriptor(void)
{
    static const char* const ADDRESSES[] = {"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"};
    static const char* const DESCRIPTORS[] = {MASTER_DESCRIPTOR, ACCOUNT_DESCRIPTOR};
    char *text, address[BTC_ADDRESS_MAX_SIZE];
    btc_wallet* wallet;
    btc_wallet_address info;
    for (size_t i = 0; i < 2; i++) {
        u_assert_int_eq(create_error(&btc_chainparams_main, DESCRIPTORS[i], i == 0 ? NULL : PASSWORD), BTC_OK);
        u_assert_int_eq(btc_wallet_open(WALLET_FILE, &btc_chainparams_main, &wallet), BTC_OK);
        u_assert_int_eq(btc_wallet_get_descriptor(wallet, &text), BTC_OK);
        u_assert_str_eq(text, PUBLIC_DESCRIPTOR);
        btc_free(text);
        u_assert_int_eq(private_key_error(wallet, i == 0 ? NULL : PASSWORD, DESCRIPTORS[i]), BTC_OK);
        for (size_t j = 0; j < 2; j++) {
            u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
            u_assert_str_eq(address, ADDRESSES[j]);
        }
        u_assert_int_eq(btc_wallet_find_address(wallet, "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el", &info), BTC_OK);
        u_assert_int_eq(info.change && info.index == 0, true);
        u_assert_str_eq(info.path, "m/84h/0h/0h/1/0");
        btc_wallet_close(wallet);
    }

    /* a new wallet has the same form, and its private descriptor is a backup */
    remove_files();
    char* backup;
    u_assert_int_eq(btc_wallet_create(WALLET_FILE, test_format, &btc_chainparams_regtest, NULL, &wallet), BTC_OK);
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
    u_assert_int_eq(btc_wallet_find_address(wallet, address, &info), BTC_OK);
    u_assert_str_eq(info.path, "m/84h/1h/0h/0/0");
    u_assert_int_eq(btc_wallet_get_descriptor(wallet, &text), BTC_OK);
    u_assert_int_eq(btc_wallet_get_private_descriptor(wallet, NULL, &backup), BTC_OK);
    btc_wallet_close(wallet);
    u_assert_int_eq(strncmp(backup, "wpkh(tprv8ZgxMBicQKsP", 21), 0); /* a master key */
    u_assert_int_eq(strstr(backup, "/84h/1h/0h/<0;1>/*)#") != NULL, true);
    u_assert_int_eq(strstr(text, "/84h/1h/0h]tpub") != NULL && !strstr(text, "tprv"), true);
    remove_files();
    u_assert_int_eq(btc_wallet_create_from_descriptor(WALLET_FILE, test_format, &btc_chainparams_regtest, backup, 0, NULL, &wallet), BTC_OK);
    u_assert_int_eq(btc_wallet_find_address(wallet, address, &info), BTC_OK);
    u_assert_int_eq(info.change || info.index != 0, false);
    btc_free(backup);
    btc_free(text);

    /* arguments */
    text = (char*)&text;
    u_assert_int_eq(btc_wallet_get_descriptor(NULL, &text), BTC_ERR_INVALID_ARGUMENT);
    u_assert_is_null(text);
    u_assert_int_eq(btc_wallet_get_descriptor(wallet, NULL), BTC_ERR_INVALID_ARGUMENT);
    btc_wallet_close(wallet);
    wallet = (btc_wallet*)&wallet;
    u_assert_int_eq(btc_wallet_create_from_descriptor(COPY_FILE, test_format, &btc_chainparams_main, NULL, 0, NULL, &wallet), BTC_ERR_INVALID_ARGUMENT);
    u_assert_is_null(wallet);
    u_assert_int_eq(btc_wallet_create_from_descriptor(COPY_FILE, test_format, NULL, MASTER_DESCRIPTOR, 0, NULL, &wallet), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_create(COPY_FILE, test_format, NULL, NULL, &wallet), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_create_from_descriptor(COPY_FILE, test_format, &btc_chainparams_main, MASTER_DESCRIPTOR, (uint64_t)INT64_MAX + 1, NULL, &wallet), BTC_ERR_INVALID_ARGUMENT);
    remove_files();
}

/* the paths are those of the descriptor, and not always the ones of BIP84 */
void test_wallet_descriptor_paths(void)
{
    static const struct {
        const char* descriptor;
        const char* receive; /* from the master key, and as the wallet shows it for index 0 */
        const char* change;
        const char* shown;
    } tests[] = {
        {"wpkh(" MASTER_KEY "/<0;1>/*)", "m/0/0", "m/1/0", "m/0/0"},
        {"wpkh(" MASTER_KEY "/<1;0>/*)", "m/1/0", "m/0/0", "m/1/0"},
        {"wpkh(" MASTER_KEY "/84'/0'/7'/<0;1>/*)", "m/84h/0h/7h/0/0", "m/84h/0h/7h/1/0", "m/84h/0h/7h/0/0"},
        {"wpkh(" MASTER_KEY "/1h/<5;9>/3/*)", "m/1h/5/3/0", "m/1h/9/3/0", "m/1h/5/3/0"},
        {"wpkh(" ACCOUNT_KEY "/<0;1>/*)", "m/84h/0h/0h/0/0", "m/84h/0h/0h/1/0", "0/0"}, /* no origin */
        {"wpkh(" PUBLIC_KEY "/<0;1>/*)", "m/84h/0h/0h/0/0", "m/84h/0h/0h/1/0", "0/0"},
    };
    char expected[BTC_ADDRESS_MAX_SIZE], address[BTC_ADDRESS_MAX_SIZE];
    btc_wallet* wallet;
    btc_wallet_address info;
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        u_assert_int_eq(create_error(&btc_chainparams_main, tests[i].descriptor, NULL), BTC_OK);
        u_assert_int_eq(btc_wallet_open(WALLET_FILE, &btc_chainparams_main, &wallet), BTC_OK);
        u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
        derive_address(&btc_chainparams_main, tests[i].receive, expected);
        u_assert_str_eq(address, expected);
        u_assert_int_eq(btc_wallet_find_address(wallet, address, &info), BTC_OK);
        u_assert_str_eq(info.path, tests[i].shown);
        derive_address(&btc_chainparams_main, tests[i].change, expected);
        u_assert_int_eq(btc_wallet_find_address(wallet, expected, &info), BTC_OK);
        u_assert_int_eq(info.change && info.index == 0, true);
        btc_wallet_close(wallet);
    }
    remove_files();
}

static void add_text(cstring* content, const char* format, ...)
{
    char text[400];
    va_list args;
    va_start(args, format);
    vsnprintf(text, sizeof(text), format, args);
    va_end(args);
    cstr_append_buf(content, text, strlen(text));
}

/* everything that an application can see, except for the private key. NULL after an error */
static cstring* get_content(btc_wallet* wallet)
{
    cstring* content = cstr_new_sz(2000);
    btc_wallet_balance balance;
    btc_wallet_address* addresses = NULL;
    btc_wallet_output* outputs = NULL;
    btc_wallet_tx* txs = NULL;
    size_t address_count, output_count, tx_count;
    char hash[65], hash2[65], *text = NULL;
    if (!btc_wallet_get_descriptor(wallet, &text) && !btc_wallet_get_balance(wallet, &balance) &&
        !btc_wallet_get_addresses(wallet, &addresses, &address_count) &&
        !btc_wallet_get_outputs(wallet, true, &outputs, &output_count) && !btc_wallet_get_transactions(wallet, &txs, &tx_count)) {
        add_text(content, "%s, block %d, %lld + %lld\n", text, last_height(wallet), (long long)balance.available, (long long)balance.immature);
        for (size_t i = 0; i < address_count; i++)
            add_text(content, "%s %s %lld\n", addresses[i].address, addresses[i].path, (long long)addresses[i].received);
        for (size_t i = 0; i < output_count; i++) {
            utils_bin_to_hex(outputs[i].txid, 32, hash);
            utils_bin_to_hex(outputs[i].spent_by, 32, hash2);
            add_text(content, "%s:%u %s %d/%u %lld, block %u, %d, %d %s\n", hash, (unsigned)outputs[i].n, outputs[i].address, outputs[i].change,
                     (unsigned)outputs[i].key_index, (long long)outputs[i].value, (unsigned)outputs[i].height, outputs[i].immature, outputs[i].spent, hash2);
        }
        for (size_t i = 0; i < tx_count; i++) {
            utils_bin_to_hex(txs[i].txid, 32, hash);
            add_text(content, "%s block %u, +%lld -%lld\n", hash, (unsigned)txs[i].height, (long long)txs[i].received, (long long)txs[i].spent);
        }
    } else {
        cstr_free(content, true);
        content = NULL;
    }
    btc_free(text);
    btc_free(addresses);
    btc_free(outputs);
    btc_free(txs);
    return content;
}

/* a wallet with only the public key sees the same as one with the private key */
void test_wallet_watch_only(void)
{
    btc_wallet *wallet, *hot;
    char address[BTC_ADDRESS_MAX_SIZE], address2[BTC_ADDRESS_MAX_SIZE], *text;
    remove_files();
    u_assert_int_eq(btc_wallet_create_from_descriptor(COPY_FILE, test_format, &btc_chainparams_main, MASTER_DESCRIPTOR, BIRTHDAY, NULL, &hot), BTC_OK);
    u_assert_int_eq(btc_wallet_has_private_key(hot), true);
    u_assert_int_eq(btc_wallet_create_from_descriptor(WALLET_FILE, test_format, &btc_chainparams_main, PUBLIC_DESCRIPTOR, BIRTHDAY, "", &wallet), BTC_OK);

    /* a block with payments, and one that spends them and has change */
    uint256 txid;
    test_block* block1 = new_block(NULL);
    btc_tx* tx = add_tx(block1);
    add_foreign_input(tx);
    pay_to_key(tx, 0, 5 * COIN);
    pay_to_key(tx, 4, 6 * COIN);
    btc_tx_hash(tx, txid);
    test_block* block2 = new_block(block1);
    tx = add_tx(block2);
    add_input(tx, txid, 1);
    pay_to_others(tx, 2 * COIN);
    pay_to_branch(tx, 1, 0, 3 * COIN);
    for (int i = 0; i < 2; i++) { /* new, and after it was closed */
        u_assert_int_eq(btc_wallet_has_private_key(wallet), false);
        u_assert_int_eq(btc_wallet_is_encrypted(wallet), false);
        u_assert_int_eq(private_key_error(wallet, NULL, NULL), BTC_ERR_NO_KEY);
        u_assert_int_eq(private_key_error(wallet, "", NULL), BTC_ERR_NO_KEY);
        u_assert_int_eq(private_key_error(wallet, PASSWORD, NULL), BTC_ERR_NO_KEY);
        u_assert_int_eq(btc_wallet_get_descriptor(wallet, &text), BTC_OK);
        u_assert_str_eq(text, PUBLIC_DESCRIPTOR);
        btc_free(text);
        u_assert_int_eq(btc_wallet_get_scan_start_time(wallet) == BIRTHDAY - 7200, true);
        u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
        u_assert_int_eq(btc_wallet_get_new_address(hot, address2, sizeof(address2)), BTC_OK);
        u_assert_str_eq(address, address2);
        u_assert_int_eq(add_block(wallet, 7 + (uint32_t)i, i == 0 ? block1 : block2), BTC_OK);
        u_assert_int_eq(add_block(hot, 7 + (uint32_t)i, i == 0 ? block1 : block2), BTC_OK);
        u_assert_int_eq(available(wallet) == (i == 0 ? 11 : 8) * COIN, true);
        for (int j = 0; j < 2; j++) {
            cstring *content = get_content(wallet), *hot_content = get_content(hot);
            u_assert_int_eq(content && hot_content && cstr_equal(content, hot_content), true);
            cstr_free(content, true);
            cstr_free(hot_content, true);
            u_assert_int_eq(reopen(&wallet), true);
        }
    }
    free_block(block1);
    free_block(block2);
    btc_wallet_close(hot);
    btc_wallet_close(wallet);
    u_assert_int_eq(file_contains(COPY_FILE, "xprv", 4), true); /* the search works */
    u_assert_int_eq(file_contains(WALLET_FILE, "prv", 3), false);
    u_assert_int_eq(file_contains(WALLET_FILE, PUBLIC_DESCRIPTOR, strlen(PUBLIC_DESCRIPTOR)), true);

    /* a password would protect nothing */
    u_assert_int_eq(create_error(&btc_chainparams_main, PUBLIC_DESCRIPTOR, PASSWORD), BTC_ERR_NO_KEY);
    u_assert_int_eq(create_error(&btc_chainparams_test, TEST_PUBLIC_DESCRIPTOR, NULL), BTC_OK);
    remove_files();
}

/* what the wallet can't use leaves no file behind */
void test_wallet_invalid_descriptor(void)
{
    static const struct {
        const char* descriptor;
        btc_error error;
    } tests[] = {
        /* the text */
        {"wpkh(" MASTER_KEY "/<0;1>/*)#", BTC_ERR_WRONG_CHECKSUM},
        {"wpkh(" MASTER_KEY "/84h/0h/1h/<0;1>/*)#ypwgz9n9", BTC_ERR_WRONG_CHECKSUM},
        {MASTER_DESCRIPTOR " ", BTC_ERR_WRONG_CHECKSUM},
        {TEST_MASTER_DESCRIPTOR, BTC_ERR_WRONG_NETWORK},
        /* other types */
        {"pkh(" MASTER_KEY "/<0;1>/*)", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"sh(wpkh(" MASTER_KEY "/<0;1>/*))", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"tr(" MASTER_KEY "/<0;1>/*)", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"wsh(pk(" MASTER_KEY "/<0;1>/*))", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"wsh(multi(1," MASTER_KEY "/<0;1>/*," ACCOUNT_KEY "/<0;1>/*))", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"raw(0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2)", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"addr(bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu)", BTC_ERR_UNSUPPORTED_SCRIPT},
        /* no change, or only one address */
        {"wpkh(" MASTER_KEY "/84h/0h/0h/0/*)", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"wpkh(" MASTER_KEY "/84h/0h/0h/<0;1>)", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"wpkh(" MASTER_KEY ")", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"wpkh(" MASTER_KEY "/<0;1;2>/*)", BTC_ERR_UNSUPPORTED_SCRIPT},
        /* one public key isn't enough for the addresses */
        {"wpkh(" MASTER_KEY "/<0h;1h>/*)", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"wpkh(" MASTER_KEY "/<0;1>/0h/*)", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"wpkh(" MASTER_KEY "/<0;1>/*h)", BTC_ERR_NO_KEY},
        {"wpkh(" PUBLIC_KEY "/<0;1>/*h)", BTC_ERR_NO_KEY},
        {"wpkh(" PUBLIC_KEY "/<0;1>)", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"wpkh(" PUBLIC_KEY "/0/*)", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"pkh(" PUBLIC_KEY "/<0;1>/*)", BTC_ERR_UNSUPPORTED_SCRIPT},
        {TEST_PUBLIC_DESCRIPTOR, BTC_ERR_WRONG_NETWORK},
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        const int error = create_error(&btc_chainparams_main, tests[i].descriptor, NULL);
        if (error != (int)tests[i].error)
            printf("%s\n", tests[i].descriptor);
        u_assert_int_eq(error, tests[i].error);
    }
    btc_wallet* wallet;
    u_assert_int_eq(btc_wallet_create_from_descriptor(WALLET_FILE, test_format, &btc_chainparams_main, "wpkh(" MASTER_KEY "/<0;1>/*)", 0, NULL, &wallet), BTC_ERR_MISSING_CHECKSUM);
    u_assert_int_eq(open_error(&btc_chainparams_main), BTC_ERR_FILE);
    remove_files();
}

static void check_address(btc_wallet* wallet, const char* text, uint32_t index, const char* path, bool given_out, int64_t received)
{
    btc_wallet_address found;
    memset(&found, 0xaa, sizeof(found));
    u_assert_int_eq(btc_wallet_find_address(wallet, text, &found), BTC_OK);
    u_assert_uint32_eq(found.index, index);
    u_assert_int_eq(found.type, BTC_ADDRESS_P2WPKH);
    u_assert_str_eq(found.path, path);
    u_assert_int_eq(found.change, strncmp(path + strlen("m/84h/0h/0h"), "/1/", 3) == 0);
    u_assert_int_eq(found.given_out, given_out);
    u_assert_int_eq(found.received == received, true);
}

/* the error, or -1 if there is a result in spite of it */
static int find_error(btc_wallet* wallet, const char* text)
{
    btc_wallet_address found;
    memset(&found, 0xaa, sizeof(found));
    const btc_error error = btc_wallet_find_address(wallet, text, &found);
    return is_zero(&found, sizeof(found)) ? (int)error : -1;
}

void test_wallet_find_address(void)
{
    /* not static: with a DLL, the address of btc_chainparams_main isn't a constant */
    const struct {
        const btc_chainparams* chain;
        const char* descriptor;
        const char* account;
    } networks[] = {{&btc_chainparams_main, MASTER_DESCRIPTOR, "m/84h/0h/0h"},
                    {&btc_chainparams_test, TEST_MASTER_DESCRIPTOR, "m/84h/1h/0h"},
                    {&btc_chainparams_regtest, TEST_MASTER_DESCRIPTOR, "m/84h/1h/0h"}};
    btc_hdnode master;
    btc_wallet* wallet;
    btc_wallet_address* list;
    size_t count;
    char path[BTC_DESCRIPTOR_PATH_MAX_SIZE], address[BTC_ADDRESS_MAX_SIZE], expected[BTC_ADDRESS_MAX_SIZE];
    get_master(&master);
    for (size_t i = 0; i < sizeof(networks) / sizeof(networks[0]); i++) {
        remove_files();
        u_assert_int_eq(btc_wallet_create_from_descriptor(WALLET_FILE, test_format, networks[i].chain, networks[i].descriptor, 0, NULL, &wallet), BTC_OK);
        for (int k = 0; k < 3; k++)
            u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
        /* 3 are given out, and 100 more are known */
        for (uint32_t k = 0; k <= 103; k++) {
            snprintf(path, sizeof(path), "%s/0/%u", networks[i].account, (unsigned)k);
            derive_address(networks[i].chain, path, expected);
            if (k < 103)
                check_address(wallet, expected, k, path, k < 3, 0);
            else
                u_assert_int_eq(find_error(wallet, expected), BTC_ERR_NOT_FOUND);
            /* and 100 for change */
            snprintf(path, sizeof(path), "%s/1/%u", networks[i].account, (unsigned)k);
            derive_address(networks[i].chain, path, expected);
            if (k < 100)
                check_address(wallet, expected, k, path, false, 0);
            else
                u_assert_int_eq(find_error(wallet, expected), BTC_ERR_NOT_FOUND);
        }
        /* there is no third branch */
        snprintf(path, sizeof(path), "%s/2/0", networks[i].account);
        derive_address(networks[i].chain, path, expected);
        u_assert_int_eq(find_error(wallet, expected), BTC_ERR_NOT_FOUND);
        /* the list contains the same */
        u_assert_int_eq(btc_wallet_get_addresses(wallet, &list, &count), BTC_OK);
        u_assert_int_eq(count, 3);
        for (size_t k = 0; k < count; k++)
            check_address(wallet, list[k].address, (uint32_t)k, list[k].path, true, 0);
        u_assert_str_eq(list[2].address, address);
        u_assert_int_eq(list[2].type, BTC_ADDRESS_P2WPKH);
        u_assert_int_eq(list[2].given_out, true);
        btc_free(list);
        btc_wallet_close(wallet);
    }

    /* an address of BIP84, with payments. What another address gets doesn't count */
    static const char* const second = "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g";
    wallet = create_wallet();
    test_block* block = new_block(NULL);
    btc_tx* tx = add_tx(block);
    add_foreign_input(tx);
    pay_to_key(tx, 1, 5);
    pay_to_key(tx, 1, 6);
    pay_to_key(tx, 0, 100);
    u_assert_int_eq(add_block(wallet, 0, block), BTC_OK);
    free_block(block);
    check_address(wallet, second, 1, "m/84h/0h/0h/0/1", true, 11);
    /* the same address in a QR code */
    check_address(wallet, "BC1QNJG0JD8228AQ7EGYZACY8CYS3KNF9XVRERKF9G", 1, "m/84h/0h/0h/0/1", true, 11);

    /* other ones: BIP49, BIP86 and BIP44 with the same master key, and the hash of our key as a P2PKH address */
    u_assert_int_eq(find_error(wallet, "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf"), BTC_ERR_NOT_FOUND);
    u_assert_int_eq(find_error(wallet, "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"), BTC_ERR_NOT_FOUND);
    u_assert_int_eq(find_error(wallet, "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"), BTC_ERR_NOT_FOUND);
    btc_pubkey pubkey;
    btc_hdnode node;
    btc_hdnode_derive(&master, "m/84h/0h/0h/0/1", &node);
    btc_pubkey_init(&pubkey);
    pubkey.compressed = true;
    memcpy(pubkey.pubkey, node.public_key, BTC_ECKEY_COMPRESSED_LENGTH);
    u_assert_int_eq(btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2PKH, &btc_chainparams_main, address, sizeof(address)), BTC_OK);
    u_assert_int_eq(find_error(wallet, address), BTC_ERR_NOT_FOUND);

    u_assert_int_eq(find_error(wallet, "tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl"), BTC_ERR_WRONG_NETWORK);
    /* the last letter is wrong, both cases are mixed, or it isn't an address at all */
    u_assert_int_eq(find_error(wallet, "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9q"), BTC_ERR_INVALID_ADDRESS);
    u_assert_int_eq(find_error(wallet, "bc1Qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"), BTC_ERR_INVALID_ADDRESS);
    u_assert_int_eq(find_error(wallet, ""), BTC_ERR_INVALID_ADDRESS);
    u_assert_int_eq(find_error(wallet, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(find_error(NULL, second), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_find_address(wallet, second, NULL), BTC_ERR_INVALID_ARGUMENT);
    btc_wallet_close(wallet);

    remove_files();
}

/* =================================== */
/* BLOCKS */
/* =================================== */

void test_wallet_receive_and_spend(void)
{
    btc_wallet* wallet = create_wallet();
    btc_wallet_output* outputs;
    btc_wallet_tx* txs;
    size_t count;
    uint256 txid1, txid2;

    /* the first block can have any height */
    test_block* block1 = new_block(NULL);
    btc_tx* tx = add_tx(block1);
    add_foreign_input(tx);
    pay_to_others(tx, 7);
    pay_to_key(tx, 0, 2 * COIN);
    pay_to_key(tx, 3, 5 * COIN);
    btc_tx_hash(tx, txid1);
    /* spent in the same block that creates it */
    btc_tx* spend = add_tx(block1);
    add_foreign_input(spend);
    add_input(spend, txid1, 2);
    pay_to_others(spend, 4 * COIN);
    pay_to_key(spend, 1, COIN);
    btc_tx_hash(spend, txid2);
    u_assert_int_eq(add_block(wallet, 800000, block1), BTC_OK);
    u_assert_int_eq(last_height(wallet), 800000);
    u_assert_int_eq(available(wallet) == 3 * COIN, true);

    for (int i = 0; i < 2; i++) { /* before and after it was closed */
        u_assert_int_eq(btc_wallet_get_outputs(wallet, true, &outputs, &count), BTC_OK);
        u_assert_int_eq(count, 3);
        u_assert_mem_eq(outputs[0].txid, txid1, 32);
        u_assert_uint32_eq(outputs[0].n, 1);
        u_assert_int_eq(outputs[0].value == 2 * COIN, true);
        u_assert_str_eq(outputs[0].address, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
        u_assert_uint32_eq(outputs[0].key_index, 0);
        u_assert_uint32_eq(outputs[0].height, 800000);
        u_assert_int_eq(outputs[0].spent || outputs[0].immature, false);
        u_assert_uint32_eq(outputs[1].n, 2);
        u_assert_uint32_eq(outputs[1].key_index, 3);
        u_assert_int_eq(outputs[1].spent, true);
        u_assert_mem_eq(outputs[1].spent_by, txid2, 32);
        u_assert_mem_eq(outputs[2].txid, txid2, 32);
        btc_free(outputs);
        u_assert_int_eq(btc_wallet_get_outputs(wallet, false, &outputs, &count), BTC_OK);
        u_assert_int_eq(count, 2);
        u_assert_uint32_eq(outputs[0].n, 1);
        u_assert_mem_eq(outputs[1].txid, txid2, 32);
        btc_free(outputs);

        u_assert_int_eq(btc_wallet_get_transactions(wallet, &txs, &count), BTC_OK);
        u_assert_int_eq(count, 2);
        u_assert_mem_eq(txs[0].txid, txid1, 32);
        u_assert_uint32_eq(txs[0].height, 800000);
        u_assert_uint32_eq(txs[0].timestamp, block1->header.timestamp);
        u_assert_int_eq(txs[0].received == 7 * COIN && txs[0].spent == 0 && !txs[0].coinbase, true);
        u_assert_mem_eq(txs[1].txid, txid2, 32);
        u_assert_int_eq(txs[1].received == COIN && txs[1].spent == 5 * COIN, true);
        btc_free(txs);
        u_assert_int_eq(reopen(&wallet), true);
    }

    /* a transaction that only spends. Another output with the same txid isn't ours */
    test_block* block2 = new_block(block1);
    btc_tx* other = add_tx(block2);
    add_input(other, txid1, 0);
    pay_to_others(other, 1);
    spend = add_tx(block2);
    add_input(spend, txid1, 1);
    add_input(spend, txid2, 1);
    pay_to_others(spend, 3 * COIN);
    u_assert_int_eq(add_block(wallet, 800001, block2), BTC_OK);
    u_assert_int_eq(available(wallet) == 0, true);
    u_assert_int_eq(btc_wallet_get_outputs(wallet, false, &outputs, &count), BTC_OK);
    u_assert_int_eq(outputs == NULL && count == 0, true);
    u_assert_int_eq(count_txs(wallet), 3);

    /* the complete transaction is stored */
    btc_tx* stored;
    uint256 hash;
    u_assert_int_eq(btc_wallet_get_transaction(wallet, txid2, &stored), BTC_OK);
    btc_tx_hash(stored, hash);
    u_assert_mem_eq(hash, txid2, 32);
    u_assert_int_eq(stored->vin->len, 2);
    btc_tx_free(stored);
    btc_tx_hash(other, hash);
    u_assert_int_eq(btc_wallet_get_transaction(wallet, hash, &stored), BTC_ERR_NOT_FOUND);
    u_assert_int_eq(stored == NULL, true);

    free_block(block1);
    free_block(block2);
    btc_wallet_close(wallet);
    remove_files();
}

void test_wallet_coinbase(void)
{
    btc_wallet* wallet = create_wallet();
    vector* chain = vector_new(200, free_block);
    test_block* block = new_block(NULL);
    pay_to_key(vector_idx(block->txs, 0), 0, 3 * COIN);
    btc_tx* tx = add_tx(block);
    add_foreign_input(tx);
    pay_to_key(tx, 0, 1);
    vector_add(chain, block);
    u_assert_int_eq(add_block(wallet, 0, block), BTC_OK);
    u_assert_int_eq(available(wallet) == 1 && immature(wallet) == 3 * COIN, true);

    btc_wallet_output* outputs;
    size_t count;
    u_assert_int_eq(add_empty_blocks(wallet, chain, 99), true);
    u_assert_int_eq(available(wallet) == 1 && immature(wallet) == 3 * COIN, true);
    u_assert_int_eq(btc_wallet_get_outputs(wallet, false, &outputs, &count), BTC_OK);
    u_assert_int_eq(count == 2 && outputs[0].immature && !outputs[1].immature, true);
    btc_free(outputs);

    u_assert_int_eq(add_empty_blocks(wallet, chain, 1), true);
    u_assert_int_eq(available(wallet) == 3 * COIN + 1 && immature(wallet) == 0, true);
    u_assert_int_eq(btc_wallet_get_outputs(wallet, false, &outputs, &count), BTC_OK);
    u_assert_int_eq(count == 2 && !outputs[0].immature && !outputs[1].immature, true);
    btc_free(outputs);

    btc_wallet_tx* txs;
    u_assert_int_eq(btc_wallet_get_transactions(wallet, &txs, &count), BTC_OK);
    u_assert_int_eq(count == 2 && txs[0].coinbase && !txs[1].coinbase, true);
    btc_free(txs);

    vector_free(chain, true);
    btc_wallet_close(wallet);
    remove_files();
}

void test_wallet_block_order(void)
{
    btc_wallet* wallet = create_wallet();
    vector* chain = vector_new(8, free_block);
    u_assert_int_eq(add_empty_blocks(wallet, chain, 3), true);
    test_block* next = new_block(vector_idx(chain, 2));
    test_block* wrong = new_block(vector_idx(chain, 1));
    u_assert_int_eq(add_block(wallet, 4, next), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(add_block(wallet, 2, next), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(add_block(wallet, 3, wrong), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(add_block(wallet, 2, vector_idx(chain, 2)), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(last_height(wallet), 2);
    u_assert_int_eq(add_block(wallet, 3, next), BTC_OK);

    btc_wallet_block last;
    uint256 hash;
    u_assert_int_eq(reopen(&wallet), true);
    u_assert_int_eq(btc_wallet_get_last_block(wallet, &last), BTC_OK);
    btc_block_header_hash(&next->header, hash);
    u_assert_uint32_eq(last.height, 3);
    u_assert_uint32_eq(last.timestamp, next->header.timestamp);
    u_assert_mem_eq(last.hash, hash, 32);
    free_block(next);
    free_block(wrong);
    vector_free(chain, true);
    btc_wallet_close(wallet);
    remove_files();
}

/* open what would be left after a crash, and return its last height. -2 if that fails */
static int height_after_crash(void)
{
    btc_wallet* copy;
    remove(COPY_FILE);
    remove(COPY_FILE "-journal");
    copy_file(WALLET_FILE "-journal", COPY_FILE "-journal"); /* not always there */
    if (!copy_file(WALLET_FILE, COPY_FILE) || btc_wallet_open(COPY_FILE, &btc_chainparams_main, &copy))
        return -2;
    const int height = last_height(copy);
    btc_wallet_close(copy);
    return height;
}

void test_wallet_flush(void)
{
    btc_wallet* wallet = create_wallet();
    vector* chain = vector_new(8, free_block);
    u_assert_int_eq(btc_wallet_flush(wallet), BTC_OK);
    u_assert_int_eq(add_empty_blocks(wallet, chain, 3), true);
    u_assert_int_eq(btc_wallet_flush(wallet), BTC_OK);
    u_assert_int_eq(height_after_crash(), 2);

    /* a block with a transaction is stored at once, with those before it */
    u_assert_int_eq(add_empty_blocks(wallet, chain, 2), true);
    test_block* block = new_block(vector_idx(chain, 4));
    pay_to_key(vector_idx(block->txs, 0), 0, 1);
    vector_add(chain, block);
    u_assert_int_eq(add_block(wallet, 5, block), BTC_OK);
    u_assert_int_eq(height_after_crash(), 5);

    /* so is a new address */
    char address[BTC_ADDRESS_MAX_SIZE];
    u_assert_int_eq(add_empty_blocks(wallet, chain, 1), true);
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
    u_assert_int_eq(height_after_crash(), 6);
    vector_free(chain, true);
    btc_wallet_close(wallet);
    remove_files();
}

/* payments to addresses that this file doesn't know, because another copy of it has given them out */
void test_wallet_lookup_window(void)
{
    btc_wallet* wallet = create_wallet();
    btc_wallet_address* list;
    size_t count;
    char address[BTC_ADDRESS_MAX_SIZE];
    test_block* block1 = new_block(NULL);
    btc_tx* tx = add_tx(block1);
    add_foreign_input(tx);
    pay_to_key(tx, BTC_WALLET_LOOKUP_WINDOW, 1); /* one too far */
    u_assert_int_eq(add_block(wallet, 0, block1), BTC_OK);
    u_assert_int_eq(available(wallet) == 0, true);

    /* each one is only in the window because of the next one */
    test_block* block2 = new_block(block1);
    tx = add_tx(block2);
    add_foreign_input(tx);
    pay_to_key(tx, 3 * BTC_WALLET_LOOKUP_WINDOW - 1, 4);
    pay_to_key(tx, 2 * BTC_WALLET_LOOKUP_WINDOW - 1, 2);
    tx = add_tx(block2);
    add_foreign_input(tx);
    pay_to_key(tx, BTC_WALLET_LOOKUP_WINDOW - 1, 1);
    u_assert_int_eq(add_block(wallet, 1, block2), BTC_OK);
    u_assert_int_eq(available(wallet) == 7, true);

    /* the next address is behind them */
    u_assert_int_eq(reopen(&wallet), true);
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
    u_assert_int_eq(btc_wallet_get_addresses(wallet, &list, &count), BTC_OK);
    u_assert_int_eq(count, 3 * BTC_WALLET_LOOKUP_WINDOW + 1);
    u_assert_str_eq(list[count - 1].address, address);
    u_assert_int_eq(list[count - 2].received == 4, true);
    btc_free(list);
    free_block(block1);
    free_block(block2);
    btc_wallet_close(wallet);
    remove_files();
}

/* Another program with the same master key spends an output, and the change goes to m/84h/0h/0h/1/i */
void test_wallet_change(void)
{
    static const char* const FIRST_CHANGE = "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"; /* the test vector of BIP84 */
    btc_wallet* wallet = create_wallet();
    btc_wallet_output* outputs;
    btc_wallet_tx* txs;
    btc_wallet_address* list;
    size_t count;
    char address[BTC_ADDRESS_MAX_SIZE], second[BTC_ADDRESS_MAX_SIZE];
    uint256 txid1, txid2;
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
    check_address(wallet, FIRST_CHANGE, 0, "m/84h/0h/0h/1/0", false, 0);

    /* the index of the change is larger than all others, so the branches can't be mixed up */
    test_block* block1 = new_block(NULL);
    btc_tx* tx = add_tx(block1);
    add_foreign_input(tx);
    pay_to_key(tx, 0, 10 * COIN);
    btc_tx_hash(tx, txid1);
    test_block* block2 = new_block(block1);
    tx = add_tx(block2);
    add_input(tx, txid1, 0);
    pay_to_branch(tx, 1, 0, 6 * COIN);
    pay_to_others(tx, COIN);
    pay_to_branch(tx, 1, 5, 2 * COIN);
    btc_tx_hash(tx, txid2);
    u_assert_int_eq(add_block(wallet, 0, block1), BTC_OK);
    u_assert_int_eq(add_block(wallet, 1, block2), BTC_OK);

    for (int i = 0; i < 2; i++) { /* before and after it was closed */
        u_assert_int_eq(available(wallet) == 8 * COIN, true);
        u_assert_int_eq(btc_wallet_get_outputs(wallet, true, &outputs, &count), BTC_OK);
        u_assert_int_eq((int)count, 3);
        u_assert_int_eq(outputs[0].spent && !outputs[0].change && outputs[0].key_index == 0, true);
        u_assert_str_eq(outputs[0].address, address);
        u_assert_int_eq(!outputs[1].spent && outputs[1].change && outputs[1].key_index == 0 && outputs[1].n == 0, true);
        u_assert_str_eq(outputs[1].address, FIRST_CHANGE);
        u_assert_int_eq(!outputs[2].spent && outputs[2].change && outputs[2].key_index == 5 && outputs[2].n == 2, true);
        btc_free(outputs);
        /* only the payment and the fee are gone */
        u_assert_int_eq(btc_wallet_get_transactions(wallet, &txs, &count), BTC_OK);
        u_assert_int_eq(count == 2 && txs[1].received == 8 * COIN && txs[1].spent == 10 * COIN, true);
        btc_free(txs);
        /* nobody should give out an address for change, so it isn't in the list */
        u_assert_int_eq(btc_wallet_get_addresses(wallet, &list, &count), BTC_OK);
        u_assert_int_eq(count == 1 && !list[0].change && list[0].received == 10 * COIN, true);
        btc_free(list);
        check_address(wallet, FIRST_CHANGE, 0, "m/84h/0h/0h/1/0", true, 6 * COIN);
        check_address(wallet, address, 0, "m/84h/0h/0h/0/0", true, 10 * COIN);
        u_assert_int_eq(reopen(&wallet), true);
    }

    /* Each branch has its own window. The last key is only in it because of the one before */
    test_block* block3 = new_block(block2);
    tx = add_tx(block3);
    add_foreign_input(tx);
    pay_to_branch(tx, 1, 5 + 2 * BTC_WALLET_LOOKUP_WINDOW, 3);
    pay_to_branch(tx, 1, 5 + BTC_WALLET_LOOKUP_WINDOW, 2);
    pay_to_key(tx, 1 + BTC_WALLET_LOOKUP_WINDOW, 1); /* one too far */
    u_assert_int_eq(add_block(wallet, 2, block3), BTC_OK);
    u_assert_int_eq(available(wallet) == 8 * COIN + 5, true);
    u_assert_int_eq(btc_wallet_get_new_address(wallet, second, sizeof(second)), BTC_OK);
    check_address(wallet, second, 1, "m/84h/0h/0h/0/1", true, 0);

    /* A change can be spent, and comes back when the block disappears */
    test_block* block4 = new_block(block3);
    tx = add_tx(block4);
    add_input(tx, txid2, 0);
    pay_to_others(tx, 6 * COIN);
    u_assert_int_eq(add_block(wallet, 3, block4), BTC_OK);
    u_assert_int_eq(available(wallet) == 2 * COIN + 5, true);
    vector* chain = vector_new(4, NULL);
    vector_add(chain, block1);
    vector_add(chain, block2);
    vector_add(chain, block3);
    test_block* other = new_block(block3);
    vector_add(chain, other);
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 3, get_chain_hash, chain, NULL), BTC_OK);
    u_assert_int_eq(available(wallet) == 8 * COIN + 5, true);
    u_assert_int_eq(btc_wallet_forget_blocks(wallet), BTC_OK);
    u_assert_int_eq(available(wallet) == 0, true);
    check_address(wallet, FIRST_CHANGE, 0, "m/84h/0h/0h/1/0", true, 0); /* the index never gets smaller */
    vector_free(chain, true);
    free_block(block1);
    free_block(block2);
    free_block(block3);
    free_block(block4);
    free_block(other);
    btc_wallet_close(wallet);
    remove_files();
}

/* a block with an error changes nothing */
void test_wallet_invalid_blocks(void)
{
    btc_wallet* wallet = create_wallet();
    uint256 txid;
    test_block* block1 = new_block(NULL);
    btc_tx* tx = add_tx(block1);
    add_foreign_input(tx);
    pay_to_key(tx, 0, 5);
    btc_tx_hash(tx, txid);
    u_assert_int_eq(add_block(wallet, 10, block1), BTC_OK);

    static const int64_t amounts[] = {-1, INT64_MIN, INT64_MAX, 21000000 * (int64_t)100000000 + 1};
    for (size_t i = 0; i < sizeof(amounts) / sizeof(amounts[0]); i++) {
        test_block* block2 = new_block(block1);
        tx = add_tx(block2);
        add_input(tx, txid, 0);
        pay_to_key(tx, 50, 1);
        pay_to_key(tx, 1, amounts[i]);
        u_assert_int_eq(add_block(wallet, 11, block2), BTC_ERR_INVALID_AMOUNT);
        free_block(block2);
        u_assert_int_eq(last_height(wallet), 10);
        u_assert_int_eq(available(wallet) == 5, true);
        u_assert_int_eq(count_txs(wallet), 1);
    }

    /* spent twice, or the same transaction again */
    test_block* block2 = new_block(block1);
    for (int i = 0; i < 2; i++) {
        tx = add_tx(block2);
        add_input(tx, txid, 0);
        pay_to_key(tx, 2, 1);
    }
    u_assert_int_eq(add_block(wallet, 11, block2), BTC_ERR_INVALID_DATA);
    free_block(block2);
    block2 = new_block(block1);
    vector_add(block2->txs, vector_idx(block1->txs, 1));
    u_assert_int_eq(add_block(wallet, 11, block2), BTC_ERR_INVALID_DATA);
    vector_resize(block2->txs, 1); /* frees the transaction of block1 */
    block1->txs->len = 1;
    u_assert_int_eq(available(wallet) == 5, true);

    /* the same input twice, and a payment that is only in the lookup window because of this block */
    test_block* block3 = new_block(block1);
    tx = add_tx(block3);
    add_input(tx, txid, 0);
    add_input(tx, txid, 0);
    pay_to_key(tx, BTC_WALLET_LOOKUP_WINDOW, 1);
    u_assert_int_eq(add_block(wallet, 11, block3), BTC_ERR_INVALID_DATA);
    free_block(block3);
    block3 = new_block(block1);
    tx = add_tx(block3);
    add_foreign_input(tx);
    pay_to_key(tx, BTC_WALLET_LOOKUP_WINDOW + 20, 3);
    u_assert_int_eq(add_block(wallet, 11, block3), BTC_OK);
    free_block(block3);
    u_assert_int_eq(available(wallet) == 5, true); /* the refused block has changed nothing */
    uint32_t undone;
    vector* chain = vector_new(12, NULL);
    for (int i = 0; i < 12; i++)
        vector_add(chain, i == 11 ? block2 : block1);
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 11, get_chain_hash, chain, &undone), BTC_OK);
    u_assert_uint32_eq(undone, 1);
    vector_free(chain, true);

    /* the wallet still works, and none of the keys counts as used */
    u_assert_int_eq(add_block(wallet, 11, block2), BTC_OK);
    btc_wallet_address* list;
    size_t count;
    u_assert_int_eq(btc_wallet_get_addresses(wallet, &list, &count), BTC_OK);
    btc_free(list);
    u_assert_int_eq(count, 1);
    free_block(block1);
    free_block(block2);
    btc_wallet_close(wallet);
    remove_files();
}

/* The sum of all payments fits into 64 bits, also if the same ones are undone or loaded again many times */
void test_wallet_large_sum(void)
{
    btc_wallet* wallet = create_wallet();
    vector* chain = vector_new(64, free_block);
    btc_error error = BTC_OK;
    u_assert_int_eq(add_empty_blocks(wallet, chain, 1), true);
    u_assert_int_eq(btc_wallet_flush(wallet), BTC_OK); /* an invalid block also removes what isn't on the disk yet */
    for (int i = 0; i < 100; i++) {
        /* 99 times the highest amount, then again without this block. Every second block is invalid */
        test_block* block = new_block(vector_idx(chain, 0));
        for (uint32_t key = 0; key < 99; key++)
            pay_to_key(vector_idx(block->txs, 0), key, 21000000 * COIN);
        if (i % 2 == 0)
            pay_to_key(vector_idx(block->txs, 0), 0, -1);
        u_assert_int_eq(add_block(wallet, 1, block), i % 2 == 0 ? BTC_ERR_INVALID_AMOUNT : BTC_OK);
        free_block(block);
        vector_resize(chain, 1);
        vector_add(chain, new_block(vector_idx(chain, 0)));
        u_assert_int_eq(btc_wallet_follow_chain(wallet, 1, get_chain_hash, chain, NULL), BTC_OK);
        u_assert_int_eq(last_height(wallet), 0);
        u_assert_int_eq(available(wallet) == 0, true);
    }
    /* more than that can't exist, and isn't accepted */
    vector_resize(chain, 1);
    for (uint32_t height = 1; height < 50 && !error; height++) {
        test_block* block = new_block(vector_idx(chain, height - 1));
        for (uint32_t key = 0; key < 100; key++)
            pay_to_key(vector_idx(block->txs, 0), key, 21000000 * COIN);
        vector_add(chain, block);
        error = add_block(wallet, height, block);
    }
    u_assert_int_eq(error, BTC_ERR_INVALID_DATA);
    u_assert_int_eq(last_height(wallet), 43); /* 4,392 payments are possible */
    vector_free(chain, true);
    btc_wallet_close(wallet);
    remove_files();
}

void test_wallet_reorg(void)
{
    btc_wallet* wallet = create_wallet();
    vector* chain = vector_new(16, free_block);
    uint256 txid;
    uint32_t undone = 99;
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 0, get_chain_hash, chain, &undone), BTC_OK);
    u_assert_uint32_eq(undone, 0);

    u_assert_int_eq(add_empty_blocks(wallet, chain, 5), true);
    test_block* block = new_block(vector_idx(chain, 4)); /* height 5 */
    btc_tx* tx = add_tx(block);
    add_foreign_input(tx);
    pay_to_key(tx, 0, 5);
    btc_tx_hash(tx, txid);
    vector_add(chain, block);
    u_assert_int_eq(add_block(wallet, 5, block), BTC_OK);
    block = new_block(block);
    tx = add_tx(block);
    add_input(tx, txid, 0);
    pay_to_key(tx, 1, 3);
    vector_add(chain, block);
    u_assert_int_eq(add_block(wallet, 6, block), BTC_OK);
    u_assert_int_eq(add_empty_blocks(wallet, chain, 1), true);
    u_assert_int_eq(available(wallet) == 3, true);

    /* the same chain, or a shorter one */
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 7, get_chain_hash, chain, &undone), BTC_OK);
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 4, get_chain_hash, chain, &undone), BTC_OK);
    u_assert_uint32_eq(undone, 0);
    u_assert_int_eq(last_height(wallet), 7);

    /* other blocks from height 6 on: the first payment is unspent again */
    vector_resize(chain, 6);
    vector_add(chain, new_block(vector_idx(chain, 5)));
    vector_add(chain, new_block(vector_idx(chain, 6)));
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 7, get_chain_hash, chain, &undone), BTC_OK);
    u_assert_uint32_eq(undone, 2);
    u_assert_int_eq(last_height(wallet), 5);
    u_assert_int_eq(available(wallet) == 5, true);
    u_assert_int_eq(count_txs(wallet), 1);
    u_assert_int_eq(reopen(&wallet), true);
    u_assert_int_eq(last_height(wallet), 5);
    u_assert_int_eq(add_block(wallet, 6, vector_idx(chain, 6)), BTC_OK);
    u_assert_int_eq(add_block(wallet, 7, vector_idx(chain, 7)), BTC_OK);

    /* and now from height 5 on. The address stays used */
    vector_resize(chain, 5);
    u_assert_int_eq(add_empty_blocks(wallet, chain, 1), false);
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 5, get_chain_hash, chain, NULL), BTC_OK);
    u_assert_int_eq(last_height(wallet), 4);
    u_assert_int_eq(available(wallet) == 0, true);
    u_assert_int_eq(count_txs(wallet), 0);
    u_assert_int_eq(add_block(wallet, 5, vector_idx(chain, 5)), BTC_OK);
    btc_wallet_address* list;
    size_t count;
    u_assert_int_eq(btc_wallet_get_addresses(wallet, &list, &count), BTC_OK);
    btc_free(list);
    u_assert_int_eq(count, 2);
    vector_free(chain, true);
    btc_wallet_close(wallet);
    remove_files();
}

/* knows no block below height 3 */
static bool get_some_hashes(void* ctx, uint32_t height, uint256 hash_out)
{
    return height >= 3 && get_chain_hash(ctx, height, hash_out);
}

/* The application can't read a hash. That doesn't mean that the block isn't part of the chain any more */
void test_wallet_reorg_unknown_hash(void)
{
    btc_wallet* wallet = create_wallet();
    vector* chain = vector_new(16, free_block);
    uint32_t undone = 99;
    u_assert_int_eq(add_empty_blocks(wallet, chain, 5), true);
    test_block* block = new_block(vector_idx(chain, 4));
    pay_to_key(vector_idx(block->txs, 0), 0, 5);
    vector_add(chain, block);
    u_assert_int_eq(add_block(wallet, 5, block), BTC_OK);

    vector* empty = vector_new(1, NULL);
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 5, get_chain_hash, empty, &undone), BTC_ERR_NOT_FOUND);
    u_assert_uint32_eq(undone, 0);
    vector_free(empty, true);

    /* blocks 3 to 5 are different, and block 2 is unknown */
    vector* other = vector_new(16, free_block);
    for (int i = 0; i < 6; i++)
        vector_add(other, new_block(i > 0 ? vector_idx(other, i - 1) : NULL));
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 5, get_some_hashes, other, &undone), BTC_ERR_NOT_FOUND);
    u_assert_uint32_eq(undone, 0);
    u_assert_int_eq(last_height(wallet), 5);
    u_assert_int_eq(immature(wallet) == 5, true);

    /* it is enough to know the last common one */
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 5, get_some_hashes, chain, &undone), BTC_OK);
    u_assert_uint32_eq(undone, 0);
    vector_free(other, true);
    vector_free(chain, true);
    btc_wallet_close(wallet);
    remove_files();
}

/* only some of the blocks are kept. If none of them is left, the wallet starts again */
void test_wallet_reorg_everything(void)
{
    btc_wallet* wallet = create_wallet();
    vector* chain = vector_new(2000, free_block);
    test_block* block = new_block(NULL);
    pay_to_key(vector_idx(block->txs, 0), 0, 5);
    vector_add(chain, block);
    u_assert_int_eq(add_block(wallet, 0, block), BTC_OK);
    u_assert_int_eq(add_empty_blocks(wallet, chain, BTC_WALLET_MAX_REORG + 20), true);
    u_assert_int_eq(available(wallet) == 5, true);

    /* the oldest one that is still there: tip - BTC_WALLET_MAX_REORG */
    uint32_t undone;
    vector_resize(chain, 21);
    vector_add(chain, new_block(vector_idx(chain, 20)));
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 21, get_chain_hash, chain, &undone), BTC_OK);
    u_assert_uint32_eq(undone, BTC_WALLET_MAX_REORG);
    u_assert_int_eq(last_height(wallet), 20);
    u_assert_int_eq(immature(wallet) == 5, true); /* again */

    vector_resize(chain, 20);
    vector_add(chain, new_block(vector_idx(chain, 19)));
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 20, get_chain_hash, chain, &undone), BTC_OK);
    u_assert_uint32_eq(undone, 1);
    u_assert_int_eq(last_height(wallet), -1);
    u_assert_int_eq(count_txs(wallet), 0);
    u_assert_int_eq(add_block(wallet, 0, vector_idx(chain, 0)), BTC_OK);
    u_assert_int_eq(immature(wallet) == 5, true);
    vector_free(chain, true);
    btc_wallet_close(wallet);
    remove_files();
}

/* A node that is far behind has a chain that ends before the oldest block the wallet has kept. This tells nothing
   about the blocks of the wallet, so they stay */
void test_wallet_chain_ends_before_kept_blocks(void)
{
    btc_wallet* wallet = create_wallet();
    vector* chain = vector_new(2000, free_block);
    test_block* block = new_block(NULL);
    pay_to_key(vector_idx(block->txs, 0), 0, 5);
    vector_add(chain, block);
    u_assert_int_eq(add_block(wallet, 0, block), BTC_OK);
    u_assert_int_eq(add_empty_blocks(wallet, chain, BTC_WALLET_MAX_REORG + 20), true);
    u_assert_int_eq(available(wallet) == 5, true);
    u_assert_int_eq(count_txs(wallet), 1);

    /* the oldest block that is still there has the height 20: one block more is enough, and one block less isn't */
    uint32_t undone = 99;
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 20, get_chain_hash, chain, &undone), BTC_OK);
    u_assert_uint32_eq(undone, 0);
    u_assert_int_eq(last_height(wallet), BTC_WALLET_MAX_REORG + 20);
    undone = 99;
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 19, get_chain_hash, chain, &undone), BTC_OK);
    u_assert_uint32_eq(undone, 0);
    u_assert_int_eq(last_height(wallet), BTC_WALLET_MAX_REORG + 20);
    u_assert_int_eq(available(wallet) == 5, true);
    u_assert_int_eq(count_txs(wallet), 1);
    undone = 99;
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 0, get_chain_hash, chain, &undone), BTC_OK);
    u_assert_uint32_eq(undone, 0);
    u_assert_int_eq(last_height(wallet), BTC_WALLET_MAX_REORG + 20);

    /* it is also true after the file was read again */
    u_assert_int_eq(reopen(&wallet), true);
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 19, get_chain_hash, chain, &undone), BTC_OK);
    u_assert_uint32_eq(undone, 0);
    u_assert_int_eq(last_height(wallet), BTC_WALLET_MAX_REORG + 20);
    u_assert_int_eq(available(wallet) == 5, true);

    /* a chain that reaches the kept blocks and has another one there is still a reorganization */
    vector_resize(chain, 20);
    vector_add(chain, new_block(vector_idx(chain, 19)));
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 20, get_chain_hash, chain, &undone), BTC_OK);
    u_assert_uint32_eq(undone, BTC_WALLET_MAX_REORG + 1);
    u_assert_int_eq(last_height(wallet), -1);
    u_assert_int_eq(count_txs(wallet), 0);
    vector_free(chain, true);
    btc_wallet_close(wallet);
    remove_files();
}

void test_wallet_forget_blocks(void)
{
    btc_wallet* wallet = create_wallet();
    char address[BTC_ADDRESS_MAX_SIZE], address2[BTC_ADDRESS_MAX_SIZE];
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address, sizeof(address)), BTC_OK);
    test_block* block = new_block(NULL);
    btc_tx* tx = add_tx(block);
    add_foreign_input(tx);
    pay_to_key(tx, 0, 5);
    u_assert_int_eq(add_block(wallet, 5, block), BTC_OK);
    u_assert_int_eq(btc_wallet_forget_blocks(wallet), BTC_OK);
    u_assert_int_eq(last_height(wallet), -1);
    u_assert_int_eq(available(wallet) == 0, true);
    u_assert_int_eq(btc_wallet_get_new_address(wallet, address2, sizeof(address2)), BTC_OK);
    u_assert_int_eq(strcmp(address, address2) != 0, true);
    u_assert_int_eq(add_block(wallet, 5, block), BTC_OK);
    u_assert_int_eq(available(wallet) == 5, true);

    /* this one only spends */
    uint256 txid;
    btc_tx_hash(tx, txid);
    test_block* block2 = new_block(block);
    tx = add_tx(block2);
    add_input(tx, txid, 0);
    pay_to_others(tx, 4);
    u_assert_int_eq(add_block(wallet, 6, block2), BTC_OK);
    u_assert_int_eq(available(wallet) == 0, true);
    u_assert_int_eq(count_txs(wallet), 2);
    free_block(block2);
    free_block(block);
    btc_wallet_close(wallet);
    remove_files();
}

void test_wallet_arguments(void)
{
    btc_wallet* wallet = create_wallet();
    btc_wallet* other = NULL;
    char address[BTC_ADDRESS_MAX_SIZE] = "x";
    size_t count;
    uint256 txid = {0};
    test_block* block = new_block(NULL);
    void* list;
    u_assert_int_eq(btc_wallet_create(NULL, test_format, &btc_chainparams_main, NULL, &other), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_create("", test_format, &btc_chainparams_main, NULL, &other), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_create(COPY_FILE, test_format, NULL, NULL, &other), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_create(COPY_FILE, test_format, &btc_chainparams_main, NULL, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_create_from_descriptor(COPY_FILE, test_format, &btc_chainparams_main, NULL, 0, NULL, &other), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_create_from_descriptor(COPY_FILE, test_format, &btc_chainparams_main, MASTER_DESCRIPTOR, UINT64_MAX, NULL, &other), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_open(NULL, &btc_chainparams_main, &other), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_open(WALLET_FILE, NULL, &other), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_open(WALLET_FILE, &btc_chainparams_main, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_get_new_address(NULL, address, sizeof(address)), BTC_ERR_INVALID_ARGUMENT);
    u_assert_str_eq(address, "");
    u_assert_int_eq(btc_wallet_get_new_address(wallet, NULL, 100), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_get_addresses(wallet, NULL, &count), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_get_outputs(wallet, true, (btc_wallet_output**)&list, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_get_transactions(NULL, (btc_wallet_tx**)&list, &count), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_get_transaction(wallet, txid, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_get_balance(wallet, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_get_last_block(wallet, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_flush(NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_forget_blocks(NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_follow_chain(wallet, 0, NULL, NULL, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_add_block(wallet, 0, NULL, block->txs), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_wallet_add_block(wallet, 0, &block->header, NULL), BTC_ERR_INVALID_ARGUMENT);
    free_block(block);
    btc_wallet_close(wallet);
    remove_files();
}

void test_wallet_no_leaks(void)
{
    alloc_count_start();
    test_wallet_find_address();
    test_wallet_receive_and_spend();
    test_wallet_change();
    test_wallet_invalid_blocks();
    test_wallet_reorg();
    if (test_format == BTC_WALLET_FORMAT_LOGDB)
        test_wallet_damaged_records();
#ifdef WITH_SQLITE
    else
        test_wallet_damaged_file();
#endif
    const long in_use = alloc_count_in_use();
    alloc_count_stop();
    u_assert_int_eq((int)in_use, 0);
}

/* =================================== */
/* RANDOM BLOCKS */
/* =================================== */

/* always the same numbers (xorshift) */
static uint32_t random_state = 2463534242u;

static uint32_t random_below(uint32_t limit)
{
    random_state ^= random_state << 13;
    random_state ^= random_state >> 17;
    random_state ^= random_state << 5;
    return random_state % limit;
}

/* what the wallet should contain, without SQL: calculated from the whole chain every time */
#define MODEL_MAX 4000
typedef struct model_ {
    btc_wallet_output outputs[MODEL_MAX];
    size_t output_count;
    btc_wallet_tx txs[MODEL_MAX];
    size_t tx_count;
} model;

/* The test only pays to these keys: the first half of them are addresses, and the others are for change */
#define MODEL_KEYS 120

static void pay_to_model_key(btc_tx* tx, uint32_t key, int64_t value)
{
    pay_to_branch(tx, key >= MODEL_KEYS / 2, key % (MODEL_KEYS / 2), value);
}

static void get_model_hashes(uint160* hashes)
{
    btc_tx* tx = btc_tx_new();
    for (uint32_t i = 0; i < MODEL_KEYS; i++) {
        pay_to_model_key(tx, i, 0);
        memcpy(hashes[i], ((btc_tx_out*)vector_idx(tx->vout, i))->script_pubkey->str + 2, 20);
    }
    btc_tx_free(tx);
}

static void build_model(model* m, const vector* chain, uint160* hashes)
{
    m->output_count = 0;
    m->tx_count = 0;
    for (size_t height = 0; height < chain->len; height++) {
        const test_block* block = vector_idx(chain, height);
        for (size_t t = 0; t < block->txs->len; t++) {
            const btc_tx* tx = vector_idx(block->txs, t);
            btc_wallet_tx entry;
            bool relevant = false;
            memset(&entry, 0, sizeof(entry));
            btc_tx_hash(tx, entry.txid);
            entry.height = (uint32_t)height;
            entry.timestamp = block->header.timestamp;
            entry.coinbase = t == 0;
            for (size_t i = 0; i < tx->vin->len; i++) {
                const btc_tx_in* in = vector_idx(tx->vin, i);
                for (size_t o = 0; o < m->output_count; o++) {
                    btc_wallet_output* out = &m->outputs[o];
                    if (out->n != in->prevout.n || memcmp(out->txid, in->prevout.hash, 32) != 0)
                        continue;
                    out->spent = true;
                    memcpy(out->spent_by, entry.txid, 32);
                    entry.spent += out->value;
                    relevant = true;
                }
            }
            for (size_t n = 0; n < tx->vout->len; n++) {
                const btc_tx_out* tx_out = vector_idx(tx->vout, n);
                for (uint32_t k = 0; k < MODEL_KEYS; k++) {
                    if (tx_out->script_pubkey->len != 22 || memcmp(tx_out->script_pubkey->str + 2, hashes[k], 20) != 0)
                        continue;
                    assert(m->output_count < MODEL_MAX);
                    btc_wallet_output* out = &m->outputs[m->output_count++];
                    memset(out, 0, sizeof(*out));
                    memcpy(out->txid, entry.txid, 32);
                    out->n = (uint32_t)n;
                    out->value = tx_out->value;
                    out->change = k >= MODEL_KEYS / 2;
                    out->key_index = k % (MODEL_KEYS / 2);
                    out->height = (uint32_t)height;
                    out->immature = t == 0 && chain->len - height <= 100;
                    entry.received += tx_out->value;
                    relevant = true;
                }
            }
            if (relevant) {
                assert(m->tx_count < MODEL_MAX);
                m->txs[m->tx_count++] = entry;
            }
        }
    }
}

/* 0 if the wallet contains the same, otherwise a number that tells what is different */
static int compare_with_model(btc_wallet* wallet, const model* m, size_t chain_length)
{
    btc_wallet_output* outputs;
    btc_wallet_tx* txs;
    size_t count, unspent = 0;
    int64_t sums[2] = {0, 0};
    int result = 0;
    if (last_height(wallet) != (int)chain_length - 1)
        return 1;
    if (btc_wallet_get_outputs(wallet, true, &outputs, &count))
        return 2;
    if (count != m->output_count)
        result = 3;
    for (size_t i = 0; i < count && !result; i++) {
        const btc_wallet_output *a = &outputs[i], *b = &m->outputs[i];
        if (memcmp(a->txid, b->txid, 32) != 0 || a->n != b->n || a->value != b->value || a->change != b->change || a->key_index != b->key_index || a->height != b->height)
            result = 4;
        if (a->spent != b->spent || a->immature != b->immature || memcmp(a->spent_by, b->spent_by, 32) != 0)
            result = 5;
        if (!b->spent) {
            sums[b->immature] += b->value;
            unspent++;
        }
    }
    btc_free(outputs);
    if (result)
        return result;
    if (btc_wallet_get_outputs(wallet, false, &outputs, &count) || count != unspent)
        return 6;
    btc_free(outputs);
    if (available(wallet) != sums[0] || immature(wallet) != sums[1])
        return 7;
    if (btc_wallet_get_transactions(wallet, &txs, &count))
        return 8;
    if (count != m->tx_count)
        result = 9;
    for (size_t i = 0; i < count && !result; i++) {
        const btc_wallet_tx *a = &txs[i], *b = &m->txs[i];
        if (memcmp(a->txid, b->txid, 32) != 0 || a->height != b->height || a->timestamp != b->timestamp || a->coinbase != b->coinbase ||
            a->received != b->received || a->spent != b->spent)
            result = 10;
    }
    btc_free(txs);
    return result;
}

/* a block that pays to us and spends our outputs, also those of the same block */
static test_block* random_block(const vector* chain, const model* m)
{
    test_block* block = new_block(chain->len ? vector_idx(chain, chain->len - 1) : NULL);
    bool spent[MODEL_MAX] = {false};
    if (random_below(4) == 0)
        pay_to_model_key(vector_idx(block->txs, 0), random_below(MODEL_KEYS), 1 + random_below(1000000));
    for (uint32_t count = random_below(4); count > 0; count--) {
        btc_tx* tx = add_tx(block);
        const btc_tx* previous = vector_idx(block->txs, block->txs->len - 2);
        add_foreign_input(tx);
        for (uint32_t i = random_below(4); i > 0 && m->output_count > 0; i--) {
            const size_t o = random_below((uint32_t)m->output_count);
            if (m->outputs[o].spent || spent[o])
                continue;
            spent[o] = true;
            add_input(tx, m->outputs[o].txid, m->outputs[o].n);
        }
        /* only the next transaction can do this, so nothing is spent twice */
        if (random_below(2) == 0 && previous->vout->len > 0) {
            uint256 txid;
            btc_tx_hash(previous, txid);
            add_input(tx, txid, random_below((uint32_t)previous->vout->len));
        }
        for (uint32_t i = random_below(4); i > 0; i--) {
            if (random_below(3) == 0)
                pay_to_others(tx, random_below(1000));
            else
                pay_to_model_key(tx, random_below(MODEL_KEYS), random_below(1000000));
        }
    }
    return block;
}

void test_wallet_random(void)
{
    static model m;
    uint160 hashes[MODEL_KEYS];
    btc_wallet* wallet = create_wallet();
    vector* chain = vector_new(400, free_block);
    get_model_hashes(hashes);

    for (int step = 0; step < 250; step++) {
        const uint32_t action = random_below(20);
        if (action == 0) {
            u_assert_int_eq(reopen(&wallet), true);
        } else if (action <= 2 && chain->len > 0) {
            /* replace the last blocks by others, sometimes all of them */
            const uint32_t depth = 1 + random_below(random_below(10) == 0 ? (uint32_t)chain->len : 5);
            const size_t keep = depth < chain->len ? chain->len - depth : 0;
            uint32_t undone;
            const uint32_t expected = (uint32_t)(chain->len - keep);
            vector_resize(chain, keep);
            build_model(&m, chain, hashes);
            vector_add(chain, random_block(chain, &m));
            u_assert_int_eq(btc_wallet_follow_chain(wallet, (uint32_t)keep, get_chain_hash, chain, &undone), BTC_OK);
            u_assert_uint32_eq(undone, expected);
            u_assert_int_eq(add_block(wallet, (uint32_t)keep, vector_idx(chain, keep)), BTC_OK);
        } else if (action == 3) {
            u_assert_int_eq(add_empty_blocks(wallet, chain, random_below(60)), true);
        } else {
            vector_add(chain, random_block(chain, &m));
            u_assert_int_eq(add_block(wallet, (uint32_t)chain->len - 1, vector_idx(chain, chain->len - 1)), BTC_OK);
        }
        build_model(&m, chain, hashes);
        const int difference = compare_with_model(wallet, &m, chain->len);
        if (difference)
            printf("step %d\n", step);
        u_assert_int_eq(difference, 0);
    }
    u_assert_int_eq(m.output_count > 20, true);
    vector_free(chain, true);
    btc_wallet_close(wallet);
    remove_files();
}

/* =================================== */
/* RANDOM CRASHES */
/* =================================== */

static btc_logdb_system real_system;
static uint32_t crash_address_count;  /* the number of addresses that were given out before */
static uint32_t address_count;
static bool crashes, failures;
static bool sync_has_failed;

static bool crashing_write(int fd, const uint8_t* data, size_t size)
{
    const size_t part = random_below((uint32_t)size + 1);
    if (crashes) {
        /* what a crash leaves right now */
        copy_file(WALLET_FILE, COPY_FILE);
        FILE* file = fopen(COPY_FILE, "ab");
        fwrite(data, 1, part, file);
        fclose(file);
        crash_address_count = address_count;
    }
    if (!failures || random_below(5) != 0)
        return real_system.write(fd, data, size);
    real_system.write(fd, data, part);
    return false;
}

static bool crashing_truncate(int fd, size_t size)
{
    return (!failures || random_below(5) != 0) && real_system.truncate(fd, size);
}

static bool crashing_sync(int fd)
{
    (void)fd;
    const bool failed = failures && random_below(20) == 0;
    sync_has_failed = sync_has_failed || failed;
    return !failed;
}

/* What a program does after the start: undo the blocks that are gone, and add those that are missing */
static bool add_missing_blocks(btc_wallet* wallet, vector* chain)
{
    if (btc_wallet_follow_chain(wallet, (uint32_t)chain->len - 1, get_chain_hash, chain, NULL))
        return false;
    for (size_t height = (size_t)(last_height(wallet) + 1); height < chain->len; height++) {
        if (add_block(wallet, (uint32_t)height, vector_idx(chain, height)))
            return false;
    }
    return !btc_wallet_flush(wallet);
}

/* its index, or -1 after an error */
static int64_t get_new_index(btc_wallet* wallet)
{
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_wallet_address details;
    if (btc_wallet_get_new_address(wallet, address, sizeof(address)) || btc_wallet_find_address(wallet, address, &details))
        return -1;
    return details.index;
}

/* The program is killed at any write, or the disk has errors. The wallet always finds everything again, and never gives
   out an address twice. Only for BTC_WALLET_FORMAT_LOGDB */
static void run_crashes(bool with_failures)
{
    static model m;
    uint160 hashes[MODEL_KEYS];
    unsigned int crash_count = 0, failure_count = 0, reopen_count = 0;
    btc_wallet* wallet = create_wallet();
    vector* chain = vector_new(400, free_block);
    get_model_hashes(hashes);
    real_system = *btc_logdb_get_system();
    const btc_logdb_system system = {crashing_write, crashing_truncate, crashing_sync, real_system.max_file_size};
    btc_logdb_set_system(&system);
    address_count = 0; /* one more than the last index that was given out */
    build_model(&m, chain, hashes);

    for (int step = 0; step < 200; step++) {
        const uint32_t action = random_below(10);
        bool ok = true;
        remove(COPY_FILE);
        crashes = !with_failures;
        failures = with_failures;
        sync_has_failed = false;
        if (action == 0) {
            const int64_t index = get_new_index(wallet);
            ok = index >= 0;
            u_assert_int_eq(!ok || index >= address_count, true);
            if (ok)
                address_count = (uint32_t)index + 1;
        } else {
            if (action == 1 && chain->len > 0) {
                vector_resize(chain, chain->len - 1 - random_below(chain->len > 5 ? 5 : (uint32_t)chain->len));
                build_model(&m, chain, hashes);
            }
            for (uint32_t i = random_below(3) + 1; i > 0; i--) {
                vector_add(chain, random_block(chain, &m));
                build_model(&m, chain, hashes);
            }
            ok = add_missing_blocks(wallet, chain);
        }
        crashes = false;
        failures = false;

        if (!ok) {
            /* go on with the same wallet, or open it again if it can't write any more */
            failure_count++;
            u_assert_int_eq(with_failures, true);
            if (sync_has_failed) {
                reopen_count++;
                btc_wallet_close(wallet); /* can return the error again */
                u_assert_int_eq(btc_wallet_open(WALLET_FILE, &btc_chainparams_main, &wallet), BTC_OK);
            }
        }
        if (chain->len > 0) {
            u_assert_int_eq(add_missing_blocks(wallet, chain), true);
            u_assert_int_eq(compare_with_model(wallet, &m, chain->len), 0);
        }

        /* the other half of the program, that was killed */
        FILE* file = fopen(COPY_FILE, "rb");
        if (!file)
            continue;
        fclose(file);
        btc_wallet* copy;
        crash_count++;
        u_assert_int_eq(btc_wallet_open(COPY_FILE, &btc_chainparams_main, &copy), BTC_OK);
        u_assert_int_eq(get_new_index(copy) >= crash_address_count, true);
        if (chain->len > 0) {
            u_assert_int_eq(add_missing_blocks(copy, chain), true);
            u_assert_int_eq(compare_with_model(copy, &m, chain->len), 0);
        }
        u_assert_int_eq(btc_wallet_close(copy), BTC_OK);
        u_assert_int_eq(btc_wallet_open(COPY_FILE, &btc_chainparams_main, &copy), BTC_OK);
        u_assert_int_eq(chain->len == 0 || compare_with_model(copy, &m, chain->len) == 0, true);
        btc_wallet_close(copy);
    }
    btc_logdb_set_system(NULL);
    /* the test has seen enough of everything */
    u_assert_int_eq(address_count > 10, true);
    u_assert_int_eq(with_failures ? failure_count > 25 && reopen_count > 5 : crash_count > 150, true);
    vector_free(chain, true);
    btc_wallet_close(wallet);
    remove_files();
}

void test_wallet_crashes(void)
{
    run_crashes(false);
}

void test_wallet_failures(void)
{
    run_crashes(true);
}
