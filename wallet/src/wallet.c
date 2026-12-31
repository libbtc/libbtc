/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/wallet.h>

#include <stdio.h>
#include <string.h>
#include <time.h>

#include <btc/chacha20poly1305.h>
#include <btc/cstr.h>
#include <btc/descriptor.h>
#include <btc/memory.h>
#include <btc/random.h>
#include <btc/script.h>
#include <btc/scrypt.h>
#include <btc/serialize.h>

#include "crypto_common.h"
#include "store.h"

/* like the wallet of Bitcoin Core */
static const uint64_t SCAN_START_GAP_S = 2 * 60 * 60;
/* Bitcoin Core also waits one block longer than necessary before it spends new coins */
static const uint32_t COINBASE_MATURITY = 100;
/* writing to the disk is slow, so it isn't done for each block without a transaction for us */
static const uint64_t MAX_COMMIT_DELAY_S = 5;
/* Indexes from 2^31 on are for hardened keys, but the wallet can't have that many keys. Their list has up to twice the
   necessary size, and its table has twice as many slots as the list: the number of slots has to fit into 32 bits, and
   the sizes in bytes into size_t. That is up to 40 bytes per key for the list, and 16 for the table */
static const uint32_t MAX_KEYS = SIZE_MAX / 64 < 0x40000000 ? (uint32_t)(SIZE_MAX / 64) : 0x40000000;
static const int64_t MAX_MONEY = 21000000 * (int64_t)100000000;

/* 128 MB of memory, and about 0.1 to 0.5 seconds. They are stored in the file, so new files can use more later */
static const uint32_t SCRYPT_N = 1 << 17;
static const uint32_t SCRYPT_R = 8;
static const uint32_t SCRYPT_P = 1;
/* A damaged file must not use all memory of the computer: n * r for 1 GB. scrypt also needs memory for r * p, which is
   only small if r is limited too */
static const uint64_t MAX_SCRYPT_N_R = 1 << 23;
static const uint32_t MAX_SCRYPT_R = 64;
static const uint32_t MAX_SCRYPT_P = 16;

/* type, genesis block, birthday, N, r and p, public descriptor */
#define MAX_ADDITIONAL_DATA (sizeof(WALLET_SECRET_TYPE) + BTC_HASH_LENGTH + 8 + 3 * 4 + WALLET_MAX_DESCRIPTOR_SIZE)

static const uint32_t NOT_SPENT = UINT32_MAX;

/* Finds the position of a hash in a list whose elements start with it. Open addressing: a slot is 0, or the
   position + 1. At least half of the slots are empty, and their number is a power of 2 */
typedef struct hash_table_ {
    size_t element_size;
    size_t hash_size;
    uint32_t* slots;
    uint32_t slot_count;
} hash_table;

/* A transaction is only here if it has an output for us, or spends one */
typedef struct stored_tx_ {
    uint256 txid; /* has to be the first one, see hash_table */
    uint32_t height;
    uint32_t position; /* in the block */
    uint32_t timestamp;
    uint32_t first_output; /* position in the list of all outputs */
    uint32_t output_count;
    cstring* raw;
} stored_tx;

typedef struct stored_output_ {
    uint32_t tx; /* position in the list of all transactions */
    uint32_t n;
    wallet_key key;
    uint32_t spent_by; /* position of a transaction, or NOT_SPENT */
    int64_t value;
} stored_output;

/* the keys with the same path except for the last number, see WALLET_BRANCH_RECEIVE */
typedef struct key_branch_ {
    uint32_t next_index; /* the first unused key, which is the next new address */

    /* HASH160 of all public keys that we watch, the position is the index of the key */
    uint160* key_hashes;
    uint32_t key_count;
    uint32_t key_alloc;
    hash_table key_table;
} key_branch;

struct btc_wallet_ {
    wallet_store* store;
    const btc_chainparams* chain;
    char* descriptor_text;      /* as in the file, only with the public key */
    btc_descriptor* descriptor; /* the same */
    bool has_private_key;
    bool is_encrypted;
    uint64_t birthday;
    btc_error error; /* the content couldn't be loaded any more, so there is nothing below. See check_wallet */

    /* Everything below is the result of the records. The file has the same ones, except for those since the last commit.
       It only changes in the functions apply_... */
    key_branch branches[WALLET_BRANCH_COUNT];

    /* in the order of the chain */
    stored_tx* txs;
    uint32_t tx_count;
    hash_table tx_table;
    stored_output* outputs;
    uint32_t output_count;
    int64_t total_received; /* limits the sum of any outputs, so nothing can overflow */

    /* the last blocks, to recognize a reorganization. Older ones are in front of first_block, until they are removed */
    btc_wallet_block* blocks;
    uint32_t first_block;
    uint32_t block_count; /* with the old ones */

    bool has_changes; /* something isn't on the disk yet */
    uint64_t change_time;
};

static char* copy_text(const char* text)
{
    const size_t size = strlen(text) + 1;
    return memcpy(btc_malloc(size), text, size);
}

/* =================================== */
/* LISTS */
/* =================================== */

/* room for one more element at the end of a list */
static void* grow_list(void* list, size_t count, size_t element_size)
{
    /* the size is doubled at 0, 1, 2, 4, 8, ... */
    return count & (count - 1) ? list : btc_realloc(list, (count ? 2 * count : 1) * element_size);
}

/* The slot with this hash, or the empty one where it belongs. list is the one that the table was filled with */
static uint32_t* find_slot(const hash_table* table, const void* list, const uint8_t* hash)
{
    /* the bytes of the hash are random, and the table is never full */
    uint32_t i = read_le32(hash) & (table->slot_count - 1);
    while (table->slots[i] != 0 && memcmp((const uint8_t*)list + (table->slots[i] - 1) * table->element_size, hash, table->hash_size) != 0)
        i = (i + 1) & (table->slot_count - 1);
    return &table->slots[i];
}

/* A new table for the first count elements of the list. There is space for max_count */
static void fill_table(hash_table* table, const void* list, uint32_t count, uint32_t max_count)
{
    table->slot_count = 256;
    while (table->slot_count / 2 < max_count)
        table->slot_count *= 2;
    btc_free(table->slots);
    table->slots = btc_calloc(table->slot_count, sizeof(uint32_t));
    for (uint32_t i = 0; i < count; i++)
        *find_slot(table, list, (const uint8_t*)list + i * table->element_size) = i + 1;
}

/* =================================== */
/* KEYS */
/* =================================== */

static bool find_key(const btc_wallet* wallet, const uint8_t* hash, wallet_key* key_out)
{
    for (uint32_t i = 0; i < WALLET_BRANCH_COUNT; i++) {
        const key_branch* branch = &wallet->branches[i];
        const uint32_t slot = *find_slot(&branch->key_table, branch->key_hashes, hash);
        if (slot != 0) {
            key_out->branch = i;
            key_out->index = slot - 1;
            return true;
        }
    }
    return false;
}

/* the hash of the public key in a P2WPKH script (version 0 and 20 bytes), or NULL if it is another script */
static const uint8_t* get_key_hash(const cstring* script)
{
    const bool is_p2wpkh = script && script->len == 2 + sizeof(uint160) && script->str[0] == OP_0 && script->str[1] == sizeof(uint160);
    return is_p2wpkh ? (const uint8_t*)script->str + 2 : NULL;
}

static btc_error derive_key_hash(const btc_descriptor* descriptor, uint32_t branch, uint32_t index, uint160 hash_out)
{
    cstring* script = cstr_new_sz(64);
    btc_error error = btc_descriptor_get_script(descriptor, branch, index, script);
    const uint8_t* hash = get_key_hash(script);
    if (!error && hash)
        memcpy(hash_out, hash, sizeof(uint160));
    else if (!error)
        error = BTC_ERR_UNSUPPORTED_SCRIPT;
    cstr_free(script, true);
    return error;
}

/* derive all keys of a branch up to the end of the lookup window */
static btc_error derive_keys(btc_wallet* wallet, uint32_t branch_number, uint32_t next_index)
{
    key_branch* branch = &wallet->branches[branch_number];
    if (next_index > MAX_KEYS - BTC_WALLET_LOOKUP_WINDOW)
        return BTC_ERR_INVALID_DATA;
    const uint32_t count = next_index + BTC_WALLET_LOOKUP_WINDOW;
    if (count > branch->key_alloc) {
        uint32_t alloc = 256;
        while (alloc < count)
            alloc *= 2;
        branch->key_hashes = btc_realloc(branch->key_hashes, (size_t)alloc * sizeof(uint160));
        branch->key_alloc = alloc;
        fill_table(&branch->key_table, branch->key_hashes, branch->key_count, alloc);
    }
    for (; branch->key_count < count; branch->key_count++) {
        uint8_t* hash = branch->key_hashes[branch->key_count];
        const btc_error error = derive_key_hash(wallet->descriptor, branch_number, branch->key_count, hash);
        if (error)
            return error; /* there is no key with this index, the probability is 2^-127 */
        *find_slot(&branch->key_table, branch->key_hashes, hash) = branch->key_count + 1;
    }
    return BTC_OK;
}

/* the key that the script of an output pays to */
static bool find_key_of_script(const btc_wallet* wallet, const cstring* script, wallet_key* key_out)
{
    const uint8_t* hash = get_key_hash(script);
    return hash && find_key(wallet, hash, key_out);
}

static btc_error get_address(const btc_wallet* wallet, const wallet_key* key, char* address_out, size_t address_size)
{
    static const uint8_t start[2] = {OP_0, sizeof(uint160)};
    cstring* script = cstr_new_sz(sizeof(start) + sizeof(uint160));
    ser_bytes(script, start, sizeof(start));
    ser_bytes(script, wallet->branches[key->branch].key_hashes[key->index], sizeof(uint160));
    const btc_error error = btc_address_from_script(script, wallet->chain, address_out, address_size);
    cstr_free(script, true);
    return error;
}

/* =================================== */
/* RECORDS */
/* =================================== */

/* Every change of the wallet is one of the records in store.h. The functions apply_... change the content of the
   memory, for a new record and for one from the file, so both have the same result. They don't trust the file. After
   an error, the content can be incomplete, and has to be loaded again */

static bool has_last_block(const btc_wallet* wallet)
{
    return wallet->block_count > wallet->first_block;
}

/* only if there is one */
static const btc_wallet_block* get_last_block(const btc_wallet* wallet)
{
    return &wallet->blocks[wallet->block_count - 1];
}

/* NULL if it isn't here */
static const stored_tx* find_tx(const btc_wallet* wallet, const uint256 txid)
{
    const uint32_t slot = *find_slot(&wallet->tx_table, wallet->txs, txid);
    return slot != 0 ? &wallet->txs[slot - 1] : NULL;
}

/* our output that this input spends, or NULL */
static stored_output* find_spent_output(const btc_wallet* wallet, const btc_tx_in* in)
{
    const stored_tx* tx = find_tx(wallet, in->prevout.hash);
    for (uint32_t i = 0; tx && i < tx->output_count; i++) {
        stored_output* output = &wallet->outputs[tx->first_output + i];
        if (output->n == in->prevout.n)
            return output;
    }
    return NULL;
}

static bool is_valid_amount(int64_t value)
{
    return value >= 0 && value <= MAX_MONEY;
}

static btc_error apply_next_index(btc_wallet* wallet, const wallet_key* next_key)
{
    if (next_key->branch >= WALLET_BRANCH_COUNT)
        return BTC_ERR_INVALID_DATA;
    key_branch* branch = &wallet->branches[next_key->branch];
    if (next_key->index < branch->next_index)
        return BTC_ERR_INVALID_DATA;
    branch->next_index = next_key->index;
    return derive_keys(wallet, next_key->branch, next_key->index);
}

static btc_error apply_outputs(btc_wallet* wallet, const wallet_record* record, const btc_tx* tx)
{
    for (size_t i = 0; i < record->tx.output_count; i++) {
        const wallet_record_output* entry = &record->tx.outputs[i];
        wallet_key key;
        if (entry->n >= tx->vout->len || (i > 0 && entry->n <= record->tx.outputs[i - 1].n))
            return BTC_ERR_INVALID_DATA;
        const btc_tx_out* out = vector_idx(tx->vout, entry->n);
        if (!find_key_of_script(wallet, out->script_pubkey, &key) || key.branch != entry->key.branch || key.index != entry->key.index)
            return BTC_ERR_INVALID_DATA;
        /* find_new_keys has moved the index before. Otherwise, the wallet would give out a used address */
        if (key.index >= wallet->branches[key.branch].next_index)
            return BTC_ERR_INVALID_DATA;
        if (!is_valid_amount(out->value) || out->value > INT64_MAX - wallet->total_received)
            return BTC_ERR_INVALID_DATA;
        wallet->total_received += out->value;
        wallet->outputs = grow_list(wallet->outputs, wallet->output_count, sizeof(*wallet->outputs));
        const stored_output output = {wallet->tx_count, entry->n, key, NOT_SPENT, out->value};
        wallet->outputs[wallet->output_count++] = output;
    }
    return BTC_OK;
}

static btc_error apply_parsed_tx(btc_wallet* wallet, const wallet_record* record, const btc_tx* tx)
{
    stored_tx entry;
    memset(&entry, 0, sizeof(entry));
    btc_tx_hash(tx, entry.txid);
    entry.height = record->tx.height;
    entry.position = record->tx.position;
    entry.timestamp = record->tx.timestamp;
    entry.first_output = wallet->output_count;
    entry.output_count = (uint32_t)record->tx.output_count;

    if (wallet->tx_count > 0) {
        const stored_tx* last = &wallet->txs[wallet->tx_count - 1];
        if (entry.height < last->height || (entry.height == last->height && entry.position <= last->position))
            return BTC_ERR_INVALID_DATA;
    }
    if ((has_last_block(wallet) && entry.height <= get_last_block(wallet)->height) || find_tx(wallet, entry.txid))
        return BTC_ERR_INVALID_DATA;

    for (size_t i = 0; i < tx->vin->len; i++) {
        stored_output* spent = find_spent_output(wallet, vector_idx(tx->vin, i));
        if (!spent)
            continue;
        if (spent->spent_by != NOT_SPENT)
            return BTC_ERR_INVALID_DATA; /* a valid chain can't spend it twice */
        spent->spent_by = wallet->tx_count;
    }
    const btc_error error = apply_outputs(wallet, record, tx);
    if (error)
        return error;

    entry.raw = cstr_new_buf(record->tx.raw, record->tx.raw_size);
    wallet->txs = grow_list(wallet->txs, wallet->tx_count, sizeof(*wallet->txs));
    wallet->txs[wallet->tx_count++] = entry;
    if (wallet->tx_count > wallet->tx_table.slot_count / 2)
        fill_table(&wallet->tx_table, wallet->txs, wallet->tx_count, 2 * wallet->tx_count);
    else
        *find_slot(&wallet->tx_table, wallet->txs, entry.txid) = wallet->tx_count;
    return BTC_OK;
}

static btc_error apply_tx(btc_wallet* wallet, const wallet_record* record)
{
    size_t used = 0;
    btc_error error = BTC_ERR_INVALID_DATA;
    btc_tx* tx = btc_tx_new();
    if (record->tx.raw && btc_tx_deserialize(record->tx.raw, record->tx.raw_size, tx, &used, true) && used == record->tx.raw_size)
        error = apply_parsed_tx(wallet, record, tx);
    btc_tx_free(tx);
    return error;
}

static btc_error apply_block(btc_wallet* wallet, const btc_wallet_block* block)
{
    if (has_last_block(wallet) && block->height != (uint64_t)get_last_block(wallet)->height + 1)
        return BTC_ERR_INVALID_DATA;
    wallet->blocks = grow_list(wallet->blocks, wallet->block_count, sizeof(*wallet->blocks));
    wallet->blocks[wallet->block_count++] = *block;

    /* the last block stays, also if all others are undone */
    if (wallet->block_count - wallet->first_block > BTC_WALLET_MAX_REORG + 1)
        wallet->first_block++;
    if (wallet->first_block > BTC_WALLET_MAX_REORG) {
        wallet->block_count -= wallet->first_block;
        memmove(wallet->blocks, wallet->blocks + wallet->first_block, wallet->block_count * sizeof(*wallet->blocks));
        wallet->first_block = 0;
    }
    return BTC_OK;
}

static btc_error apply_undo(btc_wallet* wallet, uint32_t height)
{
    while (has_last_block(wallet) && get_last_block(wallet)->height >= height)
        wallet->block_count--;
    while (wallet->tx_count > 0 && wallet->txs[wallet->tx_count - 1].height >= height)
        cstr_free(wallet->txs[--wallet->tx_count].raw, true);
    while (wallet->output_count > 0 && wallet->outputs[wallet->output_count - 1].tx >= wallet->tx_count)
        wallet->total_received -= wallet->outputs[--wallet->output_count].value;
    for (uint32_t i = 0; i < wallet->output_count; i++) {
        if (wallet->outputs[i].spent_by >= wallet->tx_count)
            wallet->outputs[i].spent_by = NOT_SPENT;
    }
    fill_table(&wallet->tx_table, wallet->txs, wallet->tx_count, wallet->tx_count);
    return BTC_OK;
}

/* ctx is the wallet */
static btc_error apply_record(void* ctx, const wallet_record* record)
{
    btc_wallet* wallet = ctx;
    switch (record->type) {
    case WALLET_RECORD_NEXT_INDEX:
        return apply_next_index(wallet, &record->next_key);
    case WALLET_RECORD_TX:
        return apply_tx(wallet, record);
    case WALLET_RECORD_BLOCK:
        return apply_block(wallet, &record->block);
    case WALLET_RECORD_UNDO:
        return apply_undo(wallet, record->undo_height);
    }
    return BTC_ERR_INVALID_DATA;
}

/* =================================== */
/* CHANGES */
/* =================================== */

static void free_txs(btc_wallet* wallet)
{
    while (wallet->tx_count > 0)
        cstr_free(wallet->txs[--wallet->tx_count].raw, true);
}

/* as if the wallet was new. The memory of the lists stays */
static void reset_state(btc_wallet* wallet)
{
    free_txs(wallet);
    wallet->output_count = 0;
    wallet->total_received = 0;
    wallet->first_block = 0;
    wallet->block_count = 0;
    wallet->has_changes = false;
    fill_table(&wallet->tx_table, wallet->txs, 0, 0);
    for (uint32_t i = 0; i < WALLET_BRANCH_COUNT; i++) {
        key_branch* branch = &wallet->branches[i];
        branch->next_index = 0;
        branch->key_count = 0;
        fill_table(&branch->key_table, branch->key_hashes, 0, branch->key_alloc);
    }
}

/* a change in memory, and in the file after the next commit */
static btc_error change(btc_wallet* wallet, const wallet_record* record)
{
    const btc_error error = apply_record(wallet, record);
    if (error)
        return error;
    if (!wallet->has_changes) {
        wallet->has_changes = true;
        wallet->change_time = (uint64_t)time(NULL);
    }
    return wallet->store->methods->add(wallet->store, record);
}

static btc_error change_next_index(btc_wallet* wallet, uint32_t branch, uint32_t next_index)
{
    const wallet_record record = {.type = WALLET_RECORD_NEXT_INDEX, .next_key = {branch, next_index}};
    return change(wallet, &record);
}

/* read everything from the file that can change */
static btc_error load_state(btc_wallet* wallet)
{
    bool incomplete;
    reset_state(wallet);
    btc_error error = BTC_OK;
    for (uint32_t i = 0; i < WALLET_BRANCH_COUNT && !error; i++)
        error = derive_keys(wallet, i, 0);
    if (!error)
        error = wallet->store->methods->load(wallet->store, apply_record, wallet, &incomplete);
    if (error)
        return error;
    /* the block of a transaction can't be missing */
    if (wallet->tx_count > 0 && (!has_last_block(wallet) || get_last_block(wallet)->height < wallet->txs[wallet->tx_count - 1].height))
        return BTC_ERR_INVALID_DATA;
    /* What is missing could have been a new address that somebody already knows. So it is left out. Everything else is
       found in the blocks again */
    const uint32_t next_index = wallet->branches[WALLET_BRANCH_RECEIVE].next_index;
    if (incomplete && next_index < MAX_KEYS - BTC_WALLET_LOOKUP_WINDOW)
        return change_next_index(wallet, WALLET_BRANCH_RECEIVE, next_index + 1);
    return BTC_OK;
}

/* go back to what is on the disk. Returns the error that is the reason */
static btc_error cancel(btc_wallet* wallet, btc_error error)
{
    wallet->store->methods->rollback(wallet->store);
    wallet->error = load_state(wallet);
    if (wallet->error)
        reset_state(wallet);
    return error;
}

static btc_error commit(btc_wallet* wallet)
{
    if (!wallet->has_changes)
        return BTC_OK;
    const btc_error error = wallet->store->methods->commit(wallet->store);
    if (error)
        return cancel(wallet, error);
    wallet->has_changes = false;
    return BTC_OK;
}

/* the first thing in every function that needs the content */
static btc_error check_wallet(const btc_wallet* wallet)
{
    return wallet ? wallet->error : BTC_ERR_INVALID_ARGUMENT;
}

btc_error btc_wallet_flush(btc_wallet* wallet)
{
    const btc_error error = check_wallet(wallet);
    return error ? error : commit(wallet);
}

/* =================================== */
/* DESCRIPTOR */
/* =================================== */

static bool is_mainnet(const btc_chainparams* chain)
{
    return memcmp(chain->genesisblockhash, btc_chainparams_main.genesisblockhash, BTC_HASH_LENGTH) == 0;
}

/* The first account of BIP84. It contains the master key and not only the one of the account, so this text is a complete
   backup. text_out has to be erased */
static btc_error describe_master_key(const btc_hdnode* master, const btc_chainparams* chain, char** text_out)
{
    char key[128], text[WALLET_MAX_DESCRIPTOR_SIZE];
    *text_out = NULL;
    btc_error error = BTC_ERR_INVALID_KEY;
    if (btc_hdnode_serialize_private(master, chain, key, sizeof(key))) {
        snprintf(text, sizeof(text), "wpkh(%s/84h/%dh/0h/<0;1>/*)", key, is_mainnet(chain) ? 0 : 1);
        error = btc_descriptor_add_checksum(text, text_out);
    }
    btc_mem_zero(key, sizeof(key));
    btc_mem_zero(text, sizeof(text));
    return error;
}

/* Everything that isn't supported yet has another script, or no addresses for change. Then the balance would be wrong */
static btc_error check_public_descriptor(const btc_descriptor* descriptor)
{
    btc_error error = BTC_OK;
    if (!btc_descriptor_is_range(descriptor) || btc_descriptor_get_path_count(descriptor) != WALLET_BRANCH_COUNT)
        return BTC_ERR_UNSUPPORTED_SCRIPT;
    for (uint32_t i = 0; i < WALLET_BRANCH_COUNT && !error; i++) {
        uint160 hash;
        error = derive_key_hash(descriptor, i, 0, hash);
    }
    return error;
}

/* the text without private keys, to be freed. Also checks if the wallet can use it */
static btc_error get_public_text(const btc_descriptor* descriptor, const btc_chainparams* chain, char** text_out)
{
    btc_descriptor* public_descriptor = NULL;
    btc_error error = btc_descriptor_to_text(descriptor, text_out);
    if (!error)
        error = btc_descriptor_from_text(*text_out, chain, &public_descriptor, NULL);
    if (!error)
        error = check_public_descriptor(public_descriptor);
    btc_descriptor_free(public_descriptor);
    if (error) {
        btc_free(*text_out);
        *text_out = NULL;
    }
    return error;
}

/* =================================== */
/* PRIVATE KEY */
/* =================================== */

/* Everything that isn't encrypted, but must not change either: the additional data of ChaCha20-Poly1305, see doc/wallet.md.
   The salt isn't here, because the key depends on it. Returns the size */
static size_t get_additional_data(const wallet_keys* keys, uint8_t data_out[MAX_ADDITIONAL_DATA])
{
    const size_t type_length = strlen(WALLET_SECRET_TYPE), descriptor_length = strlen(keys->descriptor);
    uint8_t* p = data_out;
    memcpy(p, WALLET_SECRET_TYPE, type_length);
    p += type_length;
    memcpy(p, keys->genesis, BTC_HASH_LENGTH);
    p += BTC_HASH_LENGTH;
    write_le64(p, keys->birthday);
    write_le32(p + 8, keys->secret.scrypt_n);
    write_le32(p + 12, keys->secret.scrypt_r);
    write_le32(p + 16, keys->secret.scrypt_p);
    p += 20;
    memcpy(p, keys->descriptor, descriptor_length); /* the only one without a fixed size is the last one */
    return (size_t)(p - data_out) + descriptor_length;
}

/* The same key and nonce must never encrypt two messages. Every key is only used once, because of its new salt */
static const uint8_t NONCE[BTC_CHACHA20POLY1305_NONCE_LENGTH] = {0};

static bool get_encryption_key(const wallet_secret* secret, const char* password, uint8_t key_out[BTC_CHACHA20POLY1305_KEY_LENGTH])
{
    return btc_scrypt((const uint8_t*)password, strlen(password), secret->salt, sizeof(secret->salt), secret->scrypt_n, secret->scrypt_r, secret->scrypt_p, key_out, BTC_CHACHA20POLY1305_KEY_LENGTH);
}

/* the other fields of keys have to be complete, because the encryption depends on them */
static btc_error encrypt_secret(wallet_keys* keys, const char* password)
{
    wallet_secret* secret = &keys->secret;
    uint8_t key[BTC_CHACHA20POLY1305_KEY_LENGTH], additional[MAX_ADDITIONAL_DATA];
    const size_t additional_size = get_additional_data(keys, additional);
    const bool ok = get_encryption_key(secret, password, key) &&
                    btc_chacha20poly1305_encrypt(key, NONCE, additional, additional_size, secret->value, secret->length, secret->value);
    secret->length += BTC_CHACHA20POLY1305_TAG_LENGTH;
    btc_mem_zero(key, sizeof(key));
    return ok ? BTC_OK : BTC_ERR_INVALID_DATA;
}

/* The tag is wrong. If the key still gives a descriptor with the right checksum, the password isn't the reason: somebody
   has changed the additional data. Nobody should search for another password then */
static bool is_right_key(const uint8_t* key, const wallet_secret* secret, const btc_chainparams* chain)
{
    char text[sizeof(secret->value)] = {0};
    btc_descriptor* descriptor;
    if (secret->length < BTC_CHACHA20POLY1305_TAG_LENGTH)
        return false;
    /* encrypting twice is the same as decrypting, but without a check. The new tag behind the text isn't necessary */
    const size_t length = secret->length - BTC_CHACHA20POLY1305_TAG_LENGTH;
    btc_error error = BTC_ERR_INVALID_DATA;
    if (btc_chacha20poly1305_encrypt(key, NONCE, NULL, 0, secret->value, length, (uint8_t*)text)) {
        text[length] = 0;
        /* the checksum comes first, so a text for another network is right too */
        error = btc_descriptor_from_text(text, chain, &descriptor, NULL);
        btc_descriptor_free(descriptor);
    }
    btc_mem_zero(text, sizeof(text));
    return error == BTC_OK || error == BTC_ERR_WRONG_NETWORK;
}

/* BTC_ERR_INVALID_DATA: the password is right, but something else was changed */
static btc_error decrypt_secret(wallet_keys* keys, const btc_chainparams* chain, const char* password)
{
    wallet_secret* secret = &keys->secret;
    uint8_t key[BTC_CHACHA20POLY1305_KEY_LENGTH], additional[MAX_ADDITIONAL_DATA], text[sizeof(secret->value)] = {0};
    const size_t additional_size = get_additional_data(keys, additional);
    btc_error error = BTC_OK;
    if (!get_encryption_key(secret, password, key))
        return BTC_ERR_INVALID_DATA;
    if (!btc_chacha20poly1305_decrypt(key, NONCE, additional, additional_size, secret->value, secret->length, text))
        error = is_right_key(key, secret, chain) ? BTC_ERR_INVALID_DATA : BTC_ERR_WRONG_PASSWORD;
    btc_mem_zero(key, sizeof(key));
    /* The text is shorter than the encrypted value, so there is a 0 behind it. After an error, everything is 0 */
    secret->length = error ? 0 : secret->length - BTC_CHACHA20POLY1305_TAG_LENGTH;
    memset(secret->value, 0, sizeof(secret->value));
    memcpy(secret->value, text, secret->length);
    btc_mem_zero(text, sizeof(text));
    return error;
}

/* password can be NULL. The other fields of keys have to be complete */
static btc_error make_secret(const btc_descriptor* descriptor, const char* password, wallet_keys* keys)
{
    wallet_secret* secret_out = &keys->secret;
    if (!btc_descriptor_has_private_key(descriptor))
        return password ? BTC_ERR_NO_KEY : BTC_OK; /* nobody should believe that something is encrypted */
    char* text;
    const btc_error error = btc_descriptor_to_private_text(descriptor, &text);
    if (error)
        return error;
    secret_out->exists = true;
    const size_t length = strlen(text);
    const bool fits = length < WALLET_MAX_DESCRIPTOR_SIZE;
    if (fits)
        memcpy(secret_out->value, text, length);
    btc_mem_zero(text, length);
    btc_free(text);
    if (!fits)
        return BTC_ERR_UNSUPPORTED_SCRIPT; /* impossible with one key */
    secret_out->length = length;
    if (!password)
        return BTC_OK;
    secret_out->is_encrypted = true;
    secret_out->scrypt_n = SCRYPT_N;
    secret_out->scrypt_r = SCRYPT_R;
    secret_out->scrypt_p = SCRYPT_P;
    if (!btc_random_bytes(secret_out->salt, sizeof(secret_out->salt), 0))
        return BTC_ERR_RANDOM;
    return encrypt_secret(keys, password);
}

/* everything that never changes in a new file. keys_out has to be erased, also after an error */
static btc_error make_keys(const btc_chainparams* chain, const char* descriptor_text, uint64_t birthday, const char* password, wallet_keys* keys_out)
{
    btc_descriptor* descriptor;
    char* text = NULL;
    memset(keys_out, 0, sizeof(*keys_out));
    memcpy(keys_out->genesis, chain->genesisblockhash, BTC_HASH_LENGTH);
    keys_out->birthday = birthday;
    btc_error error = btc_descriptor_from_text(descriptor_text, chain, &descriptor, NULL);
    if (!error)
        error = get_public_text(descriptor, chain, &text);
    if (!error && strlen(text) >= sizeof(keys_out->descriptor))
        error = BTC_ERR_UNSUPPORTED_SCRIPT; /* impossible with one key */
    if (!error) {
        strcpy(keys_out->descriptor, text);
        error = make_secret(descriptor, password, keys_out);
    }
    btc_free(text);
    btc_descriptor_free(descriptor);
    return error;
}

static bool is_valid_secret(const wallet_secret* secret)
{
    return !secret->is_encrypted || ((uint64_t)secret->scrypt_n * secret->scrypt_r <= MAX_SCRYPT_N_R &&
                                     secret->scrypt_r <= MAX_SCRYPT_R && secret->scrypt_p <= MAX_SCRYPT_P);
}

bool btc_wallet_has_private_key(const btc_wallet* wallet)
{
    return wallet->has_private_key;
}

bool btc_wallet_is_encrypted(const btc_wallet* wallet)
{
    return wallet->is_encrypted;
}

btc_error btc_wallet_get_descriptor(const btc_wallet* wallet, char** text_out)
{
    if (!text_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *text_out = wallet ? copy_text(wallet->descriptor_text) : NULL;
    return wallet ? BTC_OK : BTC_ERR_INVALID_ARGUMENT;
}

/* Do the addresses belong to this private descriptor? If somebody has changed the public one in the file, they are paid */
static btc_error check_private_text(const btc_wallet* wallet, const char* private_text)
{
    btc_descriptor* descriptor;
    char* text = NULL;
    bool ok = !btc_descriptor_from_text(private_text, wallet->chain, &descriptor, NULL);
    ok = ok && btc_descriptor_has_private_key(descriptor) && !btc_descriptor_to_text(descriptor, &text) && strcmp(text, wallet->descriptor_text) == 0;
    btc_free(text);
    btc_descriptor_free(descriptor);
    return ok ? BTC_OK : BTC_ERR_INVALID_DATA;
}

btc_error btc_wallet_get_private_descriptor(btc_wallet* wallet, const char* password, char** text_out)
{
    if (!text_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *text_out = NULL;
    if (!wallet)
        return BTC_ERR_INVALID_ARGUMENT;

    /* it is read again every time, so that it doesn't stay in memory */
    wallet_keys keys;
    wallet_secret* secret = &keys.secret;
    btc_error error = wallet->store->methods->read_keys(wallet->store, &keys);
    if (!error && !secret->exists)
        error = BTC_ERR_NO_KEY;
    if (!error && !is_valid_secret(secret))
        error = BTC_ERR_INVALID_DATA;
    if (!error && secret->is_encrypted)
        error = password ? decrypt_secret(&keys, wallet->chain, password) : BTC_ERR_WRONG_PASSWORD;
    else if (!error && password && password[0])
        error = BTC_ERR_NOT_ENCRYPTED; /* somebody could have replaced the encrypted key with another one */
    /* there can't be a 0 in the text */
    if (!error && strlen((const char*)secret->value) != secret->length)
        error = BTC_ERR_INVALID_DATA;
    if (!error)
        error = check_private_text(wallet, (const char*)secret->value);
    if (!error)
        *text_out = copy_text((const char*)secret->value);
    btc_mem_zero(&keys, sizeof(keys));
    return error;
}

/* Is the private key the right one, and can it be decrypted? The result is only the error */
static btc_error test_private_key(btc_wallet* wallet, const char* password)
{
    char* text;
    const btc_error error = btc_wallet_get_private_descriptor(wallet, password, &text);
    if (text)
        btc_mem_zero(text, strlen(text));
    btc_free(text);
    return error;
}

/* load the public descriptor, and check as much as possible without the password */
static btc_error load_keys(btc_wallet* wallet)
{
    wallet_keys keys;
    btc_error error = wallet->store->methods->read_keys(wallet->store, &keys);
    if (!error && memcmp(keys.genesis, wallet->chain->genesisblockhash, BTC_HASH_LENGTH) != 0)
        error = BTC_ERR_WRONG_NETWORK;
    /* a changed file could have a private key there */
    if (!error && (btc_descriptor_from_text(keys.descriptor, wallet->chain, &wallet->descriptor, NULL) ||
                   btc_descriptor_has_private_key(wallet->descriptor) || check_public_descriptor(wallet->descriptor)))
        error = BTC_ERR_INVALID_DATA;
    if (!error && !is_valid_secret(&keys.secret))
        error = BTC_ERR_INVALID_DATA;
    if (!error)
        wallet->descriptor_text = copy_text(keys.descriptor);
    wallet->birthday = keys.birthday;
    wallet->has_private_key = keys.secret.exists;
    wallet->is_encrypted = keys.secret.is_encrypted;
    btc_mem_zero(&keys, sizeof(keys));
    return error || !wallet->has_private_key || wallet->is_encrypted ? error : test_private_key(wallet, NULL);
}

/* =================================== */
/* OPEN AND CLOSE */
/* =================================== */

static void free_wallet(btc_wallet* wallet)
{
    free_txs(wallet);
    btc_free(wallet->txs);
    btc_free(wallet->tx_table.slots);
    btc_free(wallet->outputs);
    btc_free(wallet->blocks);
    for (uint32_t i = 0; i < WALLET_BRANCH_COUNT; i++) {
        btc_free(wallet->branches[i].key_hashes);
        btc_free(wallet->branches[i].key_table.slots);
    }
    btc_free(wallet->descriptor_text);
    btc_descriptor_free(wallet->descriptor);
    wallet->store->methods->close(wallet->store);
    btc_mem_zero(wallet, sizeof(*wallet));
    btc_free(wallet);
}

/* The store belongs to the wallet now, after an error it is closed */
static btc_error load_wallet(wallet_store* store, const btc_chainparams* chain, btc_wallet** wallet_out)
{
    btc_wallet* wallet = btc_calloc(1, sizeof(*wallet));
    wallet->store = store;
    wallet->chain = chain;
    for (uint32_t i = 0; i < WALLET_BRANCH_COUNT; i++) {
        wallet->branches[i].key_table.element_size = sizeof(uint160);
        wallet->branches[i].key_table.hash_size = sizeof(uint160);
    }
    wallet->tx_table.element_size = sizeof(stored_tx);
    wallet->tx_table.hash_size = sizeof(uint256);
    btc_error error = load_keys(wallet);
    if (!error)
        error = load_state(wallet);
    if (error) {
        free_wallet(wallet);
        return error;
    }
    *wallet_out = wallet;
    return BTC_OK;
}

/* other characters can have different bytes on another computer */
static bool is_valid_password(const char* password)
{
    for (; *password; password++) {
        if (*password < ' ' || *password > '~')
            return false;
    }
    return true;
}

static btc_error find_store(btc_wallet_format format, const wallet_store_methods** methods_out)
{
    switch (format) {
    case BTC_WALLET_FORMAT_LOGDB:
        *methods_out = &btc_wallet_store_logdb;
        return BTC_OK;
    case BTC_WALLET_FORMAT_SQLITE:
#ifdef WITH_SQLITE
        *methods_out = &btc_wallet_store_sqlite;
        return BTC_OK;
#else
        return BTC_ERR_UNSUPPORTED_FORMAT;
#endif
    }
    return BTC_ERR_INVALID_ARGUMENT;
}

/* The first bytes of the file decide */
static btc_error open_store(const char* path, wallet_store** store_out)
{
#ifdef WITH_SQLITE
    /* SQLite looks at them itself, because nobody else should open its files, see has_sqlite_format */
    const btc_error error = btc_wallet_store_sqlite.open(path, store_out);
    return error || *store_out ? error : btc_wallet_store_logdb.open(path, store_out);
#else
    static const char SQLITE_MAGIC[16] = "SQLite format 3"; /* with the 0 at the end */
    char start[sizeof(SQLITE_MAGIC)];
    const btc_error error = btc_wallet_store_logdb.open(path, store_out);
    if (error != BTC_ERR_INVALID_DATA)
        return error;
    /* it isn't damaged if it only needs another build of libbtc */
    FILE* file = fopen(path, "rb");
    const bool is_sqlite = file && fread(start, 1, sizeof(start), file) == sizeof(start) && memcmp(start, SQLITE_MAGIC, sizeof(start)) == 0;
    if (file)
        fclose(file);
    return is_sqlite ? BTC_ERR_UNSUPPORTED_FORMAT : error;
#endif
}

btc_error btc_wallet_create_from_descriptor(const char* path, btc_wallet_format format, const btc_chainparams* chain, const char* descriptor, uint64_t birthday, const char* password, btc_wallet** wallet_out)
{
    if (!wallet_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *wallet_out = NULL;
    if (!path || !path[0] || !chain || !descriptor || birthday > INT64_MAX)
        return BTC_ERR_INVALID_ARGUMENT;
    if (password && !password[0])
        password = NULL;
    if (password && !is_valid_password(password))
        return BTC_ERR_INVALID_PASSWORD;
    const wallet_store_methods* methods;
    const btc_error format_error = find_store(format, &methods);
    if (format_error)
        return format_error;

    /* The encryption takes some time, so it comes before the file. Otherwise, a program that is interrupted would leave
       a file behind that can't be used */
    wallet_keys keys;
    wallet_store* store = NULL;
    btc_error error = make_keys(chain, descriptor, birthday, password, &keys);
    if (!error)
        error = methods->create(path, &keys, &store);
    btc_mem_zero(&keys, sizeof(keys));
    if (error)
        return error;

    error = load_wallet(store, chain, wallet_out);
    /* Is the encrypted key in the new file really the one of its addresses? An error of the memory during the encryption
       would make it useless, and nobody would notice it before the bitcoins are lost */
    if (!error && password && test_private_key(*wallet_out, password)) {
        error = BTC_ERR_INVALID_DATA; /* the password itself can't be wrong */
        free_wallet(*wallet_out);
        *wallet_out = NULL;
    }
    if (error)
        remove(path); /* it has never contained anything useful */
    return error;
}

btc_error btc_wallet_create(const char* path, btc_wallet_format format, const btc_chainparams* chain, const char* password, btc_wallet** wallet_out)
{
    btc_hdnode master;
    char* descriptor = NULL;
    if (!wallet_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *wallet_out = NULL;
    if (!chain)
        return BTC_ERR_INVALID_ARGUMENT;
    btc_error error = btc_hdnode_generate(&master);
    if (!error)
        error = describe_master_key(&master, chain, &descriptor);
    if (!error)
        error = btc_wallet_create_from_descriptor(path, format, chain, descriptor, (uint64_t)time(NULL), password, wallet_out);
    btc_mem_zero(&master, sizeof(master));
    if (descriptor)
        btc_mem_zero(descriptor, strlen(descriptor));
    btc_free(descriptor);
    return error;
}

btc_error btc_wallet_open(const char* path, const btc_chainparams* chain, btc_wallet** wallet_out)
{
    if (!wallet_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *wallet_out = NULL;
    if (!path || !path[0] || !chain)
        return BTC_ERR_INVALID_ARGUMENT;
    wallet_store* store;
    const btc_error error = open_store(path, &store);
    return error ? error : load_wallet(store, chain, wallet_out);
}

btc_error btc_wallet_close(btc_wallet* wallet)
{
    if (!wallet)
        return BTC_OK;
    const btc_error error = commit(wallet);
    free_wallet(wallet);
    return error;
}

/* =================================== */
/* ADDRESSES */
/* =================================== */

btc_error btc_wallet_get_new_address(btc_wallet* wallet, char* address_out, size_t address_size)
{
    if (address_out && address_size > 0)
        address_out[0] = 0;
    btc_error error = check_wallet(wallet);
    if (error)
        return error;
    if (!address_out)
        return BTC_ERR_INVALID_ARGUMENT;
    char address[BTC_ADDRESS_MAX_SIZE];
    const wallet_key key = {WALLET_BRANCH_RECEIVE, wallet->branches[WALLET_BRANCH_RECEIVE].next_index};
    error = get_address(wallet, &key, address, sizeof(address));
    if (error)
        return error;
    if (strlen(address) >= address_size)
        return BTC_ERR_BUFFER_TOO_SMALL;

    error = change_next_index(wallet, key.branch, key.index + 1);
    if (error)
        return cancel(wallet, error);
    /* nobody may see the address before this, otherwise it could be given out again after a crash */
    error = commit(wallet);
    if (!error)
        memcpy(address_out, address, strlen(address) + 1);
    return error;
}

/* everything except for the amount, which is 0 */
static btc_error describe_address(const btc_wallet* wallet, const wallet_key* key, btc_wallet_address* address_out)
{
    memset(address_out, 0, sizeof(*address_out));
    address_out->change = key->branch == WALLET_BRANCH_CHANGE;
    address_out->index = key->index;
    address_out->type = BTC_ADDRESS_P2WPKH;
    address_out->given_out = key->index < wallet->branches[key->branch].next_index;
    const btc_error error = btc_descriptor_get_key_path(wallet->descriptor, key->branch, key->index, address_out->path, sizeof(address_out->path));
    return error ? error : get_address(wallet, key, address_out->address, sizeof(address_out->address));
}

btc_error btc_wallet_get_addresses(btc_wallet* wallet, btc_wallet_address** addresses_out, size_t* count_out)
{
    btc_error error = check_wallet(wallet);
    if (error)
        return error;
    if (!addresses_out || !count_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *addresses_out = NULL;
    *count_out = 0;
    const uint32_t count = wallet->branches[WALLET_BRANCH_RECEIVE].next_index;
    if (count == 0)
        return BTC_OK;

    btc_wallet_address* list = btc_calloc(count, sizeof(*list));
    for (uint32_t i = 0; i < count && !error; i++) {
        const wallet_key key = {WALLET_BRANCH_RECEIVE, i};
        error = describe_address(wallet, &key, &list[i]);
    }
    if (error) {
        btc_free(list);
        return error;
    }
    for (uint32_t i = 0; i < wallet->output_count; i++) {
        /* a key behind the last address isn't used, find_new_keys moves the next index */
        const stored_output* output = &wallet->outputs[i];
        if (output->key.branch == WALLET_BRANCH_RECEIVE && output->key.index < count)
            list[output->key.index].received += output->value;
    }
    *addresses_out = list;
    *count_out = count;
    return BTC_OK;
}

btc_error btc_wallet_find_address(btc_wallet* wallet, const char* address, btc_wallet_address* address_out)
{
    if (!address_out)
        return BTC_ERR_INVALID_ARGUMENT;
    memset(address_out, 0, sizeof(*address_out));
    btc_error error = check_wallet(wallet);
    if (error)
        return error;
    if (!address)
        return BTC_ERR_INVALID_ARGUMENT;

    /* compare the scripts, because the same address can also be written in capital letters */
    wallet_key key;
    cstring* script = cstr_new_sz(64);
    error = btc_address_to_script(address, wallet->chain, script);
    if (!error && !find_key_of_script(wallet, script, &key))
        error = BTC_ERR_NOT_FOUND;
    cstr_free(script, true);
    if (error)
        return error;

    btc_wallet_address found;
    error = describe_address(wallet, &key, &found);
    if (error)
        return error;
    for (uint32_t i = 0; i < wallet->output_count; i++) {
        const stored_output* output = &wallet->outputs[i];
        if (output->key.branch == key.branch && output->key.index == key.index)
            found.received += output->value;
    }
    *address_out = found;
    return BTC_OK;
}

/* =================================== */
/* BLOCKS */
/* =================================== */

btc_error btc_wallet_get_last_block(btc_wallet* wallet, btc_wallet_block* block_out)
{
    const btc_error error = check_wallet(wallet);
    if (error)
        return error;
    if (!block_out)
        return BTC_ERR_INVALID_ARGUMENT;
    if (!has_last_block(wallet)) {
        memset(block_out, 0, sizeof(*block_out));
        return BTC_ERR_NOT_FOUND;
    }
    *block_out = *get_last_block(wallet);
    return BTC_OK;
}

uint32_t btc_wallet_get_scan_start_time(const btc_wallet* wallet)
{
    if (wallet->birthday <= SCAN_START_GAP_S)
        return 0;
    const uint64_t start = wallet->birthday - SCAN_START_GAP_S;
    return start < UINT32_MAX ? (uint32_t)start : UINT32_MAX;
}

/* If somebody pays to a key that we haven't given out, this file is older than another copy of it, or another program uses
   the same descriptor. So don't give out the keys up to this one, and look further. A payment to one of the new keys can
   be in the same block, even before */
static btc_error find_new_keys(btc_wallet* wallet, const vector* txs)
{
    uint32_t next_index[WALLET_BRANCH_COUNT];
    for (uint32_t i = 0; i < WALLET_BRANCH_COUNT; i++)
        next_index[i] = wallet->branches[i].next_index;
    bool has_new_keys;
    do {
        for (size_t i = 0; i < txs->len; i++) {
            const btc_tx* tx = vector_idx(txs, i);
            for (size_t n = 0; n < tx->vout->len; n++) {
                wallet_key key;
                if (find_key_of_script(wallet, ((const btc_tx_out*)vector_idx(tx->vout, n))->script_pubkey, &key) && key.index >= next_index[key.branch])
                    next_index[key.branch] = key.index + 1;
            }
        }
        has_new_keys = false;
        for (uint32_t i = 0; i < WALLET_BRANCH_COUNT; i++) {
            key_branch* branch = &wallet->branches[i];
            const uint32_t key_count = branch->key_count;
            const btc_error error = derive_keys(wallet, i, next_index[i]);
            if (error)
                return error;
            has_new_keys = has_new_keys || branch->key_count != key_count;
        }
    } while (has_new_keys);
    for (uint32_t i = 0; i < WALLET_BRANCH_COUNT; i++) {
        const btc_error error = next_index[i] != wallet->branches[i].next_index ? change_next_index(wallet, i, next_index[i]) : BTC_OK;
        if (error)
            return error;
    }
    return BTC_OK;
}

static bool spends_our_output(const btc_wallet* wallet, const btc_tx* tx)
{
    for (size_t i = 0; i < tx->vin->len; i++) {
        if (find_spent_output(wallet, vector_idx(tx->vin, i)))
            return true;
    }
    return false;
}

/* The outputs for the wallet. The list is NULL if there are none */
static btc_error find_our_outputs(const btc_wallet* wallet, const btc_tx* tx, wallet_record_output** list_out, size_t* count_out)
{
    wallet_record_output* list = NULL;
    size_t count = 0;
    *list_out = NULL;
    *count_out = 0;
    for (size_t n = 0; n < tx->vout->len; n++) {
        const btc_tx_out* out = vector_idx(tx->vout, n);
        wallet_key key;
        if (!find_key_of_script(wallet, out->script_pubkey, &key))
            continue;
        if (!is_valid_amount(out->value)) {
            btc_free(list);
            return BTC_ERR_INVALID_AMOUNT;
        }
        list = grow_list(list, count, sizeof(*list));
        list[count].n = (uint32_t)n;
        list[count++].key = key;
    }
    *list_out = list;
    *count_out = count;
    return BTC_OK;
}

static btc_error store_tx(btc_wallet* wallet, const btc_wallet_block* block, size_t position, const btc_tx* tx, bool* relevant_out)
{
    wallet_record_output* outputs;
    wallet_record record = {.type = WALLET_RECORD_TX};
    *relevant_out = false;
    btc_error error = find_our_outputs(wallet, tx, &outputs, &record.tx.output_count);
    if (error)
        return error;
    if (record.tx.output_count > 0 || spends_our_output(wallet, tx)) {
        cstring* raw = cstr_new_sz(1024);
        btc_tx_serialize(raw, tx, true);
        record.tx.height = block->height;
        record.tx.position = (uint32_t)position;
        record.tx.timestamp = block->timestamp;
        record.tx.raw = (const uint8_t*)raw->str;
        record.tx.raw_size = raw->len;
        record.tx.outputs = outputs;
        error = change(wallet, &record);
        cstr_free(raw, true);
        *relevant_out = true;
    }
    btc_free(outputs);
    return error;
}

static btc_error store_block(btc_wallet* wallet, const btc_wallet_block* block, const vector* txs, bool* any_relevant_out)
{
    *any_relevant_out = false;
    btc_error error = find_new_keys(wallet, txs);
    for (size_t i = 0; i < txs->len && !error; i++) {
        bool relevant;
        error = store_tx(wallet, block, i, vector_idx(txs, i), &relevant);
        *any_relevant_out = *any_relevant_out || relevant;
    }
    if (error)
        return error;
    const wallet_record record = {.type = WALLET_RECORD_BLOCK, .block = *block};
    return change(wallet, &record);
}

btc_error btc_wallet_add_block(btc_wallet* wallet, uint32_t height, const btc_block_header* header, const vector* txs)
{
    btc_error error = check_wallet(wallet);
    if (error)
        return error;
    if (!header || !txs)
        return BTC_ERR_INVALID_ARGUMENT;
    if (has_last_block(wallet)) {
        const btc_wallet_block* last = get_last_block(wallet);
        if (height != (uint64_t)last->height + 1 || memcmp(header->prev_block, last->hash, BTC_HASH_LENGTH) != 0)
            return BTC_ERR_INVALID_ARGUMENT;
    }

    btc_wallet_block block;
    block.height = height;
    block.timestamp = header->timestamp;
    btc_block_header_hash(header, block.hash);
    bool relevant;
    error = store_block(wallet, &block, txs, &relevant);
    if (error)
        return cancel(wallet, error);

    const uint64_t now = (uint64_t)time(NULL);
    const bool is_time = now < wallet->change_time || now - wallet->change_time >= MAX_COMMIT_DELAY_S;
    return relevant || is_time ? commit(wallet) : BTC_OK;
}

/* undo all blocks from this height on */
static btc_error remove_blocks(btc_wallet* wallet, uint32_t height)
{
    const wallet_record record = {.type = WALLET_RECORD_UNDO, .undo_height = height};
    const btc_error error = change(wallet, &record);
    return error ? cancel(wallet, error) : commit(wallet);
}

btc_error btc_wallet_forget_blocks(btc_wallet* wallet)
{
    const btc_error error = check_wallet(wallet);
    return error ? error : remove_blocks(wallet, 0);
}

btc_error btc_wallet_follow_chain(btc_wallet* wallet, uint32_t tip_height, btc_wallet_get_hash_cb get_hash, void* ctx, uint32_t* undone_out)
{
    if (undone_out)
        *undone_out = 0;
    const btc_error error = check_wallet(wallet);
    if (error)
        return error;
    if (!get_hash)
        return BTC_ERR_INVALID_ARGUMENT;
    if (!has_last_block(wallet))
        return BTC_OK;

    /* the highest block that both have */
    const uint32_t first = wallet->blocks[wallet->first_block].height;
    const uint32_t last = get_last_block(wallet)->height;
    uint32_t common = 0;
    bool found = false;
    for (uint32_t i = wallet->block_count; i > wallet->first_block && !found; i--) {
        const btc_wallet_block* block = &wallet->blocks[i - 1];
        uint256 chain_hash;
        common = block->height;
        if (common > tip_height)
            continue;
        /* the chain has a block there, so this is an error, and no reason to undo anything */
        if (!get_hash(ctx, common, chain_hash))
            return BTC_ERR_NOT_FOUND;
        found = memcmp(block->hash, chain_hash, BTC_HASH_LENGTH) == 0;
    }
    if (found && (common == last || common == tip_height))
        return BTC_OK; /* the chain is longer, or it ends before our last block */
    if (!found && tip_height < first)
        return BTC_OK; /* it ends before the oldest block that is kept, so nothing is known about our blocks */
    if (undone_out)
        *undone_out = found ? last - common : last - first + 1;
    return remove_blocks(wallet, found ? common + 1 : 0);
}

/* =================================== */
/* MONEY */
/* =================================== */

/* new coins from mining can't be spent yet */
static bool is_immature(const btc_wallet* wallet, const stored_tx* tx)
{
    return tx->position == 0 && get_last_block(wallet)->height - tx->height < COINBASE_MATURITY;
}

btc_error btc_wallet_get_balance(btc_wallet* wallet, btc_wallet_balance* balance_out)
{
    const btc_error error = check_wallet(wallet);
    if (error)
        return error;
    if (!balance_out)
        return BTC_ERR_INVALID_ARGUMENT;
    memset(balance_out, 0, sizeof(*balance_out));
    for (uint32_t i = 0; i < wallet->output_count; i++) {
        const stored_output* output = &wallet->outputs[i];
        if (output->spent_by == NOT_SPENT)
            *(is_immature(wallet, &wallet->txs[output->tx]) ? &balance_out->immature : &balance_out->available) += output->value;
    }
    return BTC_OK;
}

btc_error btc_wallet_get_outputs(btc_wallet* wallet, bool with_spent, btc_wallet_output** outputs_out, size_t* count_out)
{
    btc_error error = check_wallet(wallet);
    if (error)
        return error;
    if (!outputs_out || !count_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *outputs_out = NULL;
    *count_out = 0;
    btc_wallet_output* list = NULL;
    size_t count = 0;
    for (uint32_t i = 0; i < wallet->output_count && !error; i++) {
        const stored_output* output = &wallet->outputs[i];
        const stored_tx* tx = &wallet->txs[output->tx];
        const bool spent = output->spent_by != NOT_SPENT;
        if (spent && !with_spent)
            continue;
        list = grow_list(list, count, sizeof(*list));
        btc_wallet_output* out = &list[count++];
        memset(out, 0, sizeof(*out));
        memcpy(out->txid, tx->txid, sizeof(out->txid));
        out->n = output->n;
        out->value = output->value;
        out->change = output->key.branch == WALLET_BRANCH_CHANGE;
        out->key_index = output->key.index;
        out->height = tx->height;
        out->immature = is_immature(wallet, tx);
        out->spent = spent;
        if (spent)
            memcpy(out->spent_by, wallet->txs[output->spent_by].txid, sizeof(out->spent_by));
        error = get_address(wallet, &output->key, out->address, sizeof(out->address));
    }
    if (error) {
        btc_free(list);
        return error;
    }
    *outputs_out = list;
    *count_out = count;
    return BTC_OK;
}

btc_error btc_wallet_get_transactions(btc_wallet* wallet, btc_wallet_tx** txs_out, size_t* count_out)
{
    const btc_error error = check_wallet(wallet);
    if (error)
        return error;
    if (!txs_out || !count_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *txs_out = NULL;
    *count_out = 0;
    if (wallet->tx_count == 0)
        return BTC_OK;
    btc_wallet_tx* list = btc_calloc(wallet->tx_count, sizeof(*list));
    for (uint32_t i = 0; i < wallet->tx_count; i++) {
        const stored_tx* tx = &wallet->txs[i];
        memcpy(list[i].txid, tx->txid, sizeof(list[i].txid));
        list[i].height = tx->height;
        list[i].timestamp = tx->timestamp;
        list[i].coinbase = tx->position == 0;
    }
    for (uint32_t i = 0; i < wallet->output_count; i++) {
        const stored_output* output = &wallet->outputs[i];
        list[output->tx].received += output->value;
        if (output->spent_by != NOT_SPENT)
            list[output->spent_by].spent += output->value;
    }
    *txs_out = list;
    *count_out = wallet->tx_count;
    return BTC_OK;
}

btc_error btc_wallet_get_transaction(btc_wallet* wallet, const uint256 txid, btc_tx** tx_out)
{
    if (!tx_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *tx_out = NULL;
    const btc_error error = check_wallet(wallet);
    if (error)
        return error;
    if (!txid)
        return BTC_ERR_INVALID_ARGUMENT;
    const stored_tx* stored = find_tx(wallet, txid);
    if (!stored)
        return BTC_ERR_NOT_FOUND;
    btc_tx* tx = btc_tx_new();
    /* it was already parsed once when the wallet was loaded, so this can't fail */
    if (!btc_tx_deserialize((const uint8_t*)stored->raw->str, stored->raw->len, tx, NULL, true)) {
        btc_tx_free(tx);
        return BTC_ERR_INVALID_DATA;
    }
    *tx_out = tx;
    return BTC_OK;
}
