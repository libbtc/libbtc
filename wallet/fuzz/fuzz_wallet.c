/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Fuzz target for the file of the wallet: logdb.c, store_logdb.c and wallet.c.
   The input is a list of records. This target makes a file of them, opens it as
   a wallet, adds a block, and opens it again.

   A fuzzer can't calculate checksums, so the frames of doc/logdb.md are written
   here. The input consists of:

   - 1 byte with options, see below
   - 1 byte: this number of bytes is cut off at the end of the file
   - records: type (1 byte), size (2 bytes, little endian), data. Two types have
     neither a size nor data: 0xff is the end of a commit, and 0xfe damages the
     commit

   Two values of a record are corrected:

   - In a transaction, the hash of the first input can be a number, which is its
     first byte, followed by zeros: 0 is the last transaction of the input, 1 the
     one before it, and so on.
   - The next index is limited, because each key takes some time.

   For some files, this target knows that the wallet has to refuse them. If the
   wallet opens a file, its content has to fit together. */

/* getpid isn't part of C, Linux hides it in strict C99. Has to be the first line of code */
#define _DEFAULT_SOURCE 1

#include <btc/address.h>
#include <btc/cstr.h>
#include <btc/ecc.h>
#include <btc/memory.h>
#include <btc/serialize.h>
#include <btc/sha2.h>
#include <btc/tx.h>
#include <btc/wallet.h>

#include <string.h>

#ifdef _WIN32
#include <process.h>
#define getpid _getpid
#else
#include <unistd.h>
#endif

#include "fuzz.h"

enum options {
    OPTION_KEYS = (1 << 0), /* the first commit of the input contains the keys. Otherwise, they are always the same ones */
    OPTION_RAW = (1 << 1),  /* the rest of the input follows directly after the header of the file */
    OPTION_LENGTH = (1 << 2) /* the last record is as long as its size says, although there is less data */
};

#define COMMIT_END 0xff
#define COMMIT_DAMAGED 0xfe
#define COMMIT_HEADER_SIZE 24
#define RECORD_WALLET 1
#define RECORD_SECRET 2
#define RECORD_NEXT_INDEX 3
#define RECORD_TX 4
#define RECORD_BLOCK 5
#define RECORD_UNDO 6
#define MAX_NEXT_INDEX 120 /* more than BTC_WALLET_LOOKUP_WINDOW */
#define MAX_KEYS 0x80000000
#define BRANCHES 2    /* 0 for addresses, 1 for change */
#define OUTPUT_SIZE 9 /* of our outputs in RECORD_TX: position, branch, index of the key */
#define MAX_TXS 256
#define MAX_COMMITS 4096
#define MAX_MONEY (21000000 * (int64_t)100000000)
#define SALT "fuzz_wallet!"

static char path[256];
static cstring* default_keys; /* the records of the first commit */

static uint32_t read_u32(const char* data)
{
    const uint8_t* bytes = (const uint8_t*)data;
    return bytes[0] | (uint32_t)bytes[1] << 8 | (uint32_t)bytes[2] << 16 | (uint32_t)bytes[3] << 24;
}

static void write_u32(char* data, uint32_t value)
{
    for (int i = 0; i < 4; i++)
        data[i] = (char)(value >> (8 * i));
}

/* =================================== */
/* FILE */
/* =================================== */

static void add_record(cstring* content, uint8_t type, const void* data, size_t size)
{
    ser_bytes(content, &type, 1);
    ser_u32(content, (uint32_t)size);
    ser_bytes(content, data, size);
}

static void add_checksum(cstring* s, const char* data, size_t size, const cstring* content)
{
    uint8_t hash[BTC_SHA256_DIGEST_LENGTH];
    btc_sha256_ctx ctx;
    btc_sha256_init(&ctx);
    btc_sha256_update(&ctx, (const uint8_t*)SALT, 12);
    btc_sha256_update(&ctx, (const uint8_t*)data, size);
    if (content)
        btc_sha256_update(&ctx, (const uint8_t*)content->str, content->len);
    btc_sha256_final(&ctx, hash);
    ser_bytes(s, hash, 8);
}

static cstring* new_file(void)
{
    uint8_t hash[BTC_SHA256_DIGEST_LENGTH];
    cstring* file = cstr_new_buf("logdb\r\n\x1a", 8);
    ser_u32(file, 1);
    ser_bytes(file, SALT, 12);
    btc_sha256_raw((const uint8_t*)file->str, file->len, hash);
    ser_bytes(file, hash, 8);
    return file;
}

static void add_commit(cstring* file, uint32_t number, const cstring* content)
{
    cstring* header = cstr_new_sz(COMMIT_HEADER_SIZE);
    ser_u32(header, number);
    ser_u32(header, (uint32_t)content->len);
    add_checksum(header, header->str, 8, content);
    add_checksum(header, header->str, 16, NULL);
    cstr_append_cstr(file, header);
    cstr_append_cstr(file, content);
    cstr_free(header, true);
}

static void write_file(const cstring* data)
{
    FILE* file = fopen(path, "wb");
    FUZZ_CHECK(file && fwrite(data->str, 1, data->len, file) == data->len);
    FUZZ_CHECK(fclose(file) == 0);
}

static bool file_equals(const cstring* expected)
{
    cstring* data = cstr_new_sz(expected->len + 1);
    FILE* file = fopen(path, "rb");
    FUZZ_CHECK(file);
    const size_t size = fread(data->str, 1, expected->len + 1, file);
    fclose(file);
    const bool equal = size == expected->len && memcmp(data->str, expected->str, size) == 0;
    cstr_free(data, true);
    return equal;
}

/* =================================== */
/* INPUT */
/* =================================== */

/* what this target knows about the file, without the code of the library */
typedef struct {
    uint256 tx_hashes[MAX_TXS];
    size_t tx_count;
    uint32_t next_index[BRANCHES];
    bool is_first_commit; /* it has the keys, so the rules for all other records don't apply */
    bool is_refused;      /* the wallet has to refuse the file, if it gets to this commit */
    bool is_damaged;      /* the commit has a wrong checksum */
} file_state;

typedef struct {
    size_t start;
    size_t end;
    bool is_refused;
    bool is_damaged;
} commit_info;

/* false if the wallet has to refuse the transaction */
static bool prepare_tx(char* data, size_t size, file_state* state)
{
    static const char zeros[31] = {0};
    if (size < 16)
        return false;
    const uint32_t output_count = read_u32(data + 12);
    if (output_count > (size - 16) / OUTPUT_SIZE)
        return false;
    char* raw = data + 16 + OUTPUT_SIZE * output_count;
    const size_t raw_size = size - 16 - OUTPUT_SIZE * output_count;
    /* version, number of the inputs, hash. Not for a transaction with witnesses */
    if (raw_size >= 37 && memcmp(raw + 6, zeros, sizeof(zeros)) == 0 && (uint8_t)raw[5] < state->tx_count)
        memcpy(raw + 5, state->tx_hashes[state->tx_count - 1 - (uint8_t)raw[5]], sizeof(uint256));

    btc_tx* tx = btc_tx_new();
    size_t used;
    const bool valid = btc_tx_deserialize((const uint8_t*)raw, raw_size, tx, &used, true) && used == raw_size;
    if (valid && state->tx_count < MAX_TXS)
        btc_tx_hash(tx, state->tx_hashes[state->tx_count++]);
    btc_tx_free(tx);
    return valid;
}

/* Corrects a record. False if the wallet has to refuse it. True doesn't mean that it is valid */
static bool prepare_record(uint8_t type, char* data, size_t size, file_state* state)
{
    uint32_t branch, index;
    switch (type) {
    case RECORD_NEXT_INDEX:
        if (size < 5 || (uint8_t)data[0] >= BRANCHES || read_u32(data + 1) >= MAX_KEYS)
            return false;
        branch = (uint8_t)data[0];
        index = read_u32(data + 1) % MAX_NEXT_INDEX;
        write_u32(data + 1, index);
        if (size != 5 || index < state->next_index[branch])
            return false;
        state->next_index[branch] = index;
        return true;
    case RECORD_TX:
        return prepare_tx(data, size, state);
    case RECORD_BLOCK:
        return size == 40;
    case RECORD_UNDO:
        return size == 4;
    default: /* the keys are only in the first commit, everything else is unknown */
        return false;
    }
}

/* adds a commit to the file, and to the list as long as there is space */
static void end_commit(cstring* file, cstring* content, file_state* state, commit_info* commits, size_t* count, uint32_t number)
{
    const commit_info commit = {file->len, file->len + COMMIT_HEADER_SIZE + content->len, state->is_refused || content->len == 0, state->is_damaged};
    add_commit(file, number, content);
    if (state->is_damaged)
        file->str[file->len - 1] ^= 1;
    if (*count < MAX_COMMITS)
        commits[(*count)++] = commit;
    state->is_first_commit = state->is_refused = state->is_damaged = false;
    cstr_resize(content, 0);
}

/* does the wallet have to refuse a file of this size? See "Reading" in doc/logdb.md */
static bool has_to_be_refused(const commit_info* commits, size_t count, size_t size)
{
    for (size_t i = 0; i < count; i++) {
        if (commits[i].end > size || commits[i].is_damaged) /* the first one, or there is the header of a later one */
            return i == 0 || (i + 1 < count && commits[i + 1].start + COMMIT_HEADER_SIZE <= size);
        if (commits[i].is_refused)
            return true;
    }
    return count == 0;
}

static cstring* make_file(const uint8_t* data, size_t size, bool* refused_out)
{
    static file_state state;
    static commit_info commits[MAX_COMMITS];
    size_t count = 0;
    uint32_t number = 1;
    cstring* file = new_file();
    *refused_out = size < 2;
    if (size < 2)
        return file;
    const uint8_t options = data[0], cut = data[1];
    data += 2;
    size -= 2;
    if (options & OPTION_RAW) {
        ser_bytes(file, data, size);
        return file;
    }

    memset(&state, 0, sizeof(state));
    cstring* content = cstr_new_sz(size);
    if (!(options & OPTION_KEYS)) {
        cstr_append_cstr(content, default_keys);
        end_commit(file, content, &state, commits, &count, number++);
    } else {
        state.is_first_commit = true;
    }
    while (size > 0) {
        const uint8_t type = data[0];
        if (type == COMMIT_END) {
            end_commit(file, content, &state, commits, &count, number++);
        } else if (type == COMMIT_DAMAGED) {
            state.is_damaged = true;
        }
        if (type == COMMIT_END || type == COMMIT_DAMAGED) {
            data++;
            size--;
            continue;
        }
        if (size < 3)
            break;
        const size_t stated_length = data[1] | (size_t)data[2] << 8;
        const size_t length = stated_length < size - 3 ? stated_length : size - 3;
        add_record(content, type, data + 3, length);
        const bool valid = prepare_record(type, content->str + content->len - length, length, &state);
        state.is_refused = state.is_refused || (!valid && !state.is_first_commit);
        data += 3 + length;
        size -= 3 + length;
        if (stated_length > length && (options & OPTION_LENGTH)) {
            write_u32(content->str + content->len - length - 4, (uint32_t)stated_length);
            state.is_refused = true;
        }
    }
    if (content->len > 0)
        end_commit(file, content, &state, commits, &count, number);
    cstr_free(content, true);
    cstr_resize(file, file->len > cut ? file->len - cut : 0);
    *refused_out = has_to_be_refused(commits, count, file->len);
    return file;
}

/* =================================== */
/* CHECKS */
/* =================================== */

/* compares the outputs with the transactions */
static void check_outputs(btc_wallet* wallet, const btc_wallet_tx* list, size_t tx_count, const btc_wallet_output* outputs, size_t count)
{
    btc_tx** txs = calloc(tx_count + 1, sizeof(*txs));
    FUZZ_CHECK(txs);
    for (size_t i = 0; i < tx_count; i++) {
        FUZZ_CHECK(!btc_wallet_get_transaction(wallet, list[i].txid, &txs[i]));
        for (size_t j = 0; j < i; j++)
            FUZZ_CHECK(memcmp(list[i].txid, list[j].txid, sizeof(uint256)) != 0);
    }
    for (size_t i = 0; i < count; i++) {
        const btc_wallet_output* output = &outputs[i];
        size_t position = 0, spent_count = 0;
        for (size_t j = 0; j < i; j++)
            FUZZ_CHECK(output->n != outputs[j].n || memcmp(output->txid, outputs[j].txid, sizeof(uint256)) != 0);
        while (position < tx_count && memcmp(list[position].txid, output->txid, sizeof(uint256)) != 0)
            position++;
        FUZZ_CHECK(position < tx_count && output->n < txs[position]->vout->len);

        /* the key of the output, found in another way */
        btc_wallet_address address;
        FUZZ_CHECK(!btc_wallet_find_address(wallet, output->address, &address) && address.given_out);
        FUZZ_CHECK(address.change == output->change && address.index == output->key_index && address.received >= output->value);

        const btc_tx_out* out = vector_idx(txs[position]->vout, output->n);
        btc_tx* expected = btc_tx_new();
        FUZZ_CHECK(btc_tx_add_address_out(expected, &btc_chainparams_main, output->value, output->address));
        FUZZ_CHECK(cstr_equal(((const btc_tx_out*)vector_idx(expected->vout, 0))->script_pubkey, out->script_pubkey));
        btc_tx_free(expected);
        FUZZ_CHECK(output->value == out->value && output->value >= 0 && output->value <= MAX_MONEY);

        for (size_t j = position + 1; j < tx_count; j++) {
            for (size_t k = 0; k < txs[j]->vin->len; k++) {
                const btc_tx_in* in = vector_idx(txs[j]->vin, k);
                if (in->prevout.n != output->n || memcmp(in->prevout.hash, output->txid, sizeof(uint256)) != 0)
                    continue;
                spent_count++;
                FUZZ_CHECK(output->spent && memcmp(output->spent_by, list[j].txid, sizeof(uint256)) == 0);
            }
        }
        FUZZ_CHECK(spent_count == (output->spent ? 1 : 0));
    }
    for (size_t i = 0; i < tx_count; i++)
        btc_tx_free(txs[i]);
    free(txs);
}

/* Everything that the wallet knows, as bytes. The parts have to fit together */
static cstring* get_content(btc_wallet* wallet)
{
    cstring* s = cstr_new_sz(1000);
    btc_wallet_block last;
    btc_wallet_balance balance;
    btc_wallet_address* addresses;
    btc_wallet_output* outputs;
    btc_wallet_tx* txs;
    size_t tx_count, count;
    int64_t sum = 0, received = 0, change = 0, all_received = 0;

    memset(&last, 0, sizeof(last));
    const btc_error error = btc_wallet_get_last_block(wallet, &last);
    FUZZ_CHECK(!error || error == BTC_ERR_NOT_FOUND);
    ser_u32(s, (uint32_t)error);
    ser_u32(s, last.height);
    ser_u256(s, last.hash);
    ser_u32(s, last.timestamp);

    FUZZ_CHECK(!btc_wallet_get_transactions(wallet, &txs, &tx_count));
    FUZZ_CHECK(tx_count == 0 || !error);
    for (size_t i = 0; i < tx_count; i++) {
        btc_tx* tx;
        uint256 txid;
        FUZZ_CHECK(!btc_wallet_get_transaction(wallet, txs[i].txid, &tx));
        btc_tx_hash(tx, txid);
        FUZZ_CHECK(memcmp(txid, txs[i].txid, sizeof(txid)) == 0);
        btc_tx_free(tx);
        FUZZ_CHECK(txs[i].height <= last.height && (i == 0 || txs[i].height >= txs[i - 1].height));
        FUZZ_CHECK(txs[i].received >= 0 && txs[i].spent >= 0);
        sum += txs[i].received - txs[i].spent;
        all_received += txs[i].received;
        ser_u256(s, txid);
        ser_u32(s, txs[i].height);
        ser_u32(s, txs[i].timestamp);
        ser_u64(s, (uint64_t)txs[i].received);
        ser_u64(s, (uint64_t)txs[i].spent);
    }

    /* the balance is the same in three ways */
    FUZZ_CHECK(!btc_wallet_get_balance(wallet, &balance));
    FUZZ_CHECK(balance.available >= 0 && balance.immature >= 0 && balance.available + balance.immature == sum);
    FUZZ_CHECK(!btc_wallet_get_outputs(wallet, true, &outputs, &count));
    for (size_t i = 0; i < count; i++) {
        received += outputs[i].value;
        if (outputs[i].change)
            change += outputs[i].value;
        if (!outputs[i].spent)
            sum -= outputs[i].value;
        ser_u256(s, outputs[i].txid);
        ser_u32(s, outputs[i].n);
        ser_u64(s, (uint64_t)outputs[i].value);
        ser_str(s, outputs[i].address, sizeof(outputs[i].address));
        ser_u32(s, outputs[i].immature | outputs[i].spent << 1 | outputs[i].change << 2);
        ser_u32(s, outputs[i].key_index);
        ser_u256(s, outputs[i].spent_by);
    }
    FUZZ_CHECK(sum == 0 && received == all_received);
    check_outputs(wallet, txs, tx_count, outputs, count);
    btc_free(outputs);
    btc_free(txs);

    FUZZ_CHECK(!btc_wallet_get_addresses(wallet, &addresses, &count));
    for (size_t i = 0; i < count; i++) {
        FUZZ_CHECK(!addresses[i].change && addresses[i].given_out);
        received -= addresses[i].received;
        ser_str(s, addresses[i].address, sizeof(addresses[i].address));
    }
    FUZZ_CHECK(received == change); /* the addresses for change aren't in the list */
    btc_free(addresses);
    return s;
}

/* a block that pays to a new address and spends the first output */
static void add_block(btc_wallet* wallet)
{
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_wallet_address details;
    btc_wallet_block last;
    btc_wallet_output* outputs;
    btc_block_header header;
    size_t count;
    memset(&header, 0, sizeof(header));
    FUZZ_CHECK(!btc_wallet_get_new_address(wallet, address, sizeof(address)));
    FUZZ_CHECK(!btc_wallet_find_address(wallet, address, &details) && details.given_out && details.received == 0);

    const bool has_block = !btc_wallet_get_last_block(wallet, &last);
    if (has_block && last.height == UINT32_MAX)
        return;
    if (has_block)
        memcpy(header.prev_block, last.hash, sizeof(uint256));
    btc_tx* tx = btc_tx_new();
    btc_tx_in* in = btc_tx_in_new();
    memset(in->prevout.hash, 0x11, sizeof(uint256));
    in->script_sig = cstr_new_sz(1);
    FUZZ_CHECK(!btc_wallet_get_outputs(wallet, false, &outputs, &count));
    if (count > 0) {
        memcpy(in->prevout.hash, outputs[0].txid, sizeof(uint256));
        in->prevout.n = outputs[0].n;
    }
    btc_free(outputs);
    vector_add(tx->vin, in);
    FUZZ_CHECK(btc_tx_add_address_out(tx, &btc_chainparams_main, 1000, address));
    vector* txs = vector_new(1, NULL);
    vector_add(txs, tx);
    FUZZ_CHECK(!btc_wallet_add_block(wallet, has_block ? last.height + 1 : 7, &header, txs));
    FUZZ_CHECK(!btc_wallet_find_address(wallet, address, &details) && details.received == 1000);
    vector_free(txs, true);
    btc_tx_free(tx);
}

/* =================================== */
/* TARGET */
/* =================================== */

static void remove_file(void)
{
    remove(path);
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    /* the master key of the vectors in BIP84. The addresses in the inputs belong to it, see make_seeds.py */
    static const char public_text[] = "wpkh([73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)#qf45pmyh";
    static const char private_text[] = "wpkh(xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu/84h/0h/0h/<0;1>/*)#ypwgz9n9";
    FUZZ_CHECK(btc_ecc_start());

    default_keys = cstr_new_sz(500);
    cstring* data = cstr_new_sz(200);
    ser_u256(data, btc_chainparams_main.genesisblockhash);
    ser_u64(data, 1700000000);
    ser_bytes(data, public_text, strlen(public_text));
    add_record(default_keys, RECORD_WALLET, data->str, data->len);
    cstr_resize(data, 0);
    ser_bytes(data, "\x01\x00", 2); /* a descriptor, not encrypted */
    ser_bytes(data, private_text, strlen(private_text));
    add_record(default_keys, RECORD_SECRET, data->str, data->len);
    cstr_free(data, true);

    /* several processes can run at the same time */
    const char* directory = getenv("TMPDIR");
    snprintf(path, sizeof(path), "%s/fuzz_wallet_%ld.db", directory ? directory : "/tmp", (long)getpid());
    atexit(remove_file);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    btc_wallet* wallet;
    char *public_text, *private_text;
    bool refused;
    cstring* file = make_file(data, size, &refused);
    write_file(file);
    btc_error error = btc_wallet_open(path, &btc_chainparams_main, &wallet);
    /* only opening never changes the file */
    FUZZ_CHECK(file_equals(file));
    cstr_free(file, true);
    FUZZ_CHECK(error || !refused);
    if (error) {
        FUZZ_CHECK(!wallet);
        FUZZ_CHECK(error == BTC_ERR_INVALID_DATA || error == BTC_ERR_NEWER_VERSION || error == BTC_ERR_WRONG_NETWORK);
        return 0;
    }

    /* a private key is never in the public text */
    FUZZ_CHECK(!btc_wallet_get_descriptor(wallet, &public_text));
    FUZZ_CHECK(!strstr(public_text, "prv"));
    btc_free(public_text);
    error = btc_wallet_get_private_descriptor(wallet, NULL, &private_text);
    FUZZ_CHECK(error == (!btc_wallet_has_private_key(wallet) ? BTC_ERR_NO_KEY : btc_wallet_is_encrypted(wallet) ? BTC_ERR_WRONG_PASSWORD :
                                                                                                                  BTC_OK));
    FUZZ_CHECK(!error == !!private_text);
    btc_free(private_text);
    cstr_free(get_content(wallet), true);
    add_block(wallet);

    /* the content of the memory and the one of the file have to be the same */
    cstring* before = get_content(wallet);
    FUZZ_CHECK(!btc_wallet_close(wallet));
    FUZZ_CHECK(!btc_wallet_open(path, &btc_chainparams_main, &wallet));
    cstring* after = get_content(wallet);
    FUZZ_CHECK(cstr_equal(before, after));
    cstr_free(before, true);
    cstr_free(after, true);
    FUZZ_CHECK(!btc_wallet_close(wallet));
    return 0;
}
