/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Fuzz target for blocks: btc_block_deserialize and btc_block_get_height, the first half of netblock.c. The
   input is a block with its witnesses, exactly as a peer sends it, so real blocks can be used as seeds.

   A fuzzer can't calculate hashes, so two of them are corrected before the library gets the input, like in
   fuzz_net.c. Everything else stays as it is:

   - A merkle root of 0 in the header is replaced by the right one, also if something follows the block.
   - A witness commitment of 0 in the coinbase transaction is replaced by the right one. If the value that it
     depends on has the wrong size or isn't alone, its first 32 bytes are used: then only this rule is broken.

   The target contains the rules for a block again, written from BIP141, BIP34 and CVE-2012-2459, without the
   functions of netblock.c and validation.c. The library has to accept every block that follows them, and no
   other one. What it has made of a block has to become the same bytes again.

   The rules say nothing about a transaction without inputs or outputs. Such a block is invalid, but it is not
   the job of this library to notice that, so it may accept or refuse it.

   Every block is tested a second time without its witnesses. A peer can send it like this, and all hashes in
   the header stay the same. */

#include <btc/block.h>
#include <btc/cstr.h>
#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/netblock.h>
#include <btc/serialize.h>
#include <btc/tx.h>

#include <string.h>

#include "fuzz.h"

#define HEADER_SIZE 80
#define ROOT_OFFSET 36      /* of the merkle root in a header */
#define MIN_TX_SIZE 10      /* version, two empty lists and the lock time */
#define COMMITMENT_SIZE 38  /* of the script with it */
/* blocks before this time are also valid without their witnesses, see btc_block_deserialize */
#define SEGWIT_TIME 1503626400u

static const uint8_t COMMITMENT_START[6] = {0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};
static const uint256 ZERO = {0};

typedef struct {
    btc_block_header header;
    uint32_t count;
    btc_tx** txs;
    size_t* offsets; /* of the transactions in the input, and of the end of the last one */
    uint256* ids;    /* the hashes without the witnesses */
    uint256* wids;   /* and with them: the hashes of the bytes in the input */
} block_parts;

static void free_parts(block_parts* p)
{
    for (uint32_t i = 0; i < p->count && p->txs; i++)
        btc_tx_free(p->txs[i]);
    btc_free(p->txs);
    btc_free(p->offsets);
    btc_free(p->ids);
    btc_free(p->wids);
}

static void hash_tx(const cstring* raw, block_parts* p, uint32_t i)
{
    btc_tx_hash(p->txs[i], p->ids[i]);
    btc_hash((const uint8_t*)raw->str + p->offsets[i], p->offsets[i + 1] - p->offsets[i], p->wids[i]);
}

/* A header, the number of transactions, and that many of them. Returns false if the input doesn't start with
   that, free_parts is necessary in both cases */
static bool read_parts(const cstring* raw, block_parts* p)
{
    struct const_buffer buf = {raw->str, raw->len};
    memset(p, 0, sizeof(*p));
    if (!btc_block_header_deserialize(&p->header, &buf) || !deser_varlen(&p->count, &buf) || p->count == 0 ||
        p->count > buf.len / MIN_TX_SIZE) {
        p->count = 0;
        return false;
    }
    p->txs = btc_calloc(p->count, sizeof(*p->txs));
    p->offsets = btc_calloc((size_t)p->count + 1, sizeof(*p->offsets));
    p->ids = btc_calloc(p->count, sizeof(*p->ids));
    p->wids = btc_calloc(p->count, sizeof(*p->wids));
    for (uint32_t i = 0; i < p->count; i++) {
        size_t size = 0;
        p->txs[i] = btc_tx_new();
        p->offsets[i] = raw->len - buf.len;
        if (!btc_tx_deserialize(buf.p, buf.len, p->txs[i], &size, true) || !deser_skip(&buf, size))
            return false;
        p->offsets[i + 1] = raw->len - buf.len;
        hash_tx(raw, p, i);
    }
    return true;
}

/* =================================== */
/* THE RULES AGAIN */
/* =================================== */

/* The hash of a part of the merkle tree: the 2^height leaves from first on, or fewer at the end. A node without a
   neighbour is paired with itself. If two neighbours are equal, the same root also belongs to a shorter list,
   which makes it useless (CVE-2012-2459): *unique gets false then.
   The library goes from the leaves to the root, this function goes the other way */
static void hash_tree(const uint256* leaves, size_t count, size_t first, int height, bool* unique, uint8_t* hash_out)
{
    if (height == 0) {
        memcpy(hash_out, leaves[first], BTC_HASH_LENGTH);
        return;
    }
    const size_t half = (size_t)1 << (height - 1);
    uint8_t pair[2 * BTC_HASH_LENGTH];
    hash_tree(leaves, count, first, height - 1, unique, pair);
    if (first + half < count) {
        hash_tree(leaves, count, first + half, height - 1, unique, pair + BTC_HASH_LENGTH);
        if (memcmp(pair, pair + BTC_HASH_LENGTH, BTC_HASH_LENGTH) == 0)
            *unique = false;
    } else {
        memcpy(pair + BTC_HASH_LENGTH, pair, BTC_HASH_LENGTH);
    }
    btc_hash(pair, sizeof(pair), hash_out);
}

static bool merkle_root(const uint256* leaves, size_t count, uint256 root_out)
{
    bool unique = true;
    int height = 0;
    while (((size_t)1 << height) < count)
        height++;
    hash_tree(leaves, count, 0, height, &unique, root_out);
    return unique;
}

static bool is_coinbase(const btc_tx* tx)
{
    if (tx->vin->len != 1)
        return false;
    const btc_tx_in* in = vector_idx(tx->vin, 0);
    return in->prevout.n == UINT32_MAX && memcmp(in->prevout.hash, ZERO, sizeof(ZERO)) == 0;
}

static bool has_witness(const block_parts* p, uint32_t i)
{
    return memcmp(p->ids[i], p->wids[i], BTC_HASH_LENGTH) != 0;
}

/* BIP141: the last output of the coinbase with a script that starts like this. Returns NULL if there is none */
static cstring* find_commitment(const btc_tx* coinbase, size_t* index_out)
{
    cstring* found = NULL;
    for (size_t i = 0; i < coinbase->vout->len; i++) {
        cstring* script = ((const btc_tx_out*)vector_idx(coinbase->vout, i))->script_pubkey;
        if (script && script->len >= COMMITMENT_SIZE &&
            memcmp(script->str, COMMITMENT_START, sizeof(COMMITMENT_START)) == 0) {
            found = script;
            *index_out = i;
        }
    }
    return found;
}

/* BIP141: the hash of the merkle root of all hashes with witnesses, where the one of the coinbase counts as 0,
   and of the only value in the witness of the coinbase, which has 32 bytes. Returns false if the coinbase doesn't
   have that value. The hash is calculated in any case, from what is there */
static bool calculate_commitment(const block_parts* p, uint256 hash_out)
{
    const vector* stack = ((const btc_tx_in*)vector_idx(p->txs[0]->vin, 0))->witness_stack;
    const cstring* value = stack && stack->len > 0 ? vector_idx(stack, 0) : NULL;
    uint8_t data[2 * BTC_HASH_LENGTH] = {0};
    uint256* leaves = btc_malloc(p->count * sizeof(uint256));
    memcpy(leaves, p->wids, p->count * sizeof(uint256));
    memset(leaves[0], 0, sizeof(uint256));
    merkle_root(leaves, p->count, data); /* equal neighbours are only a problem of the other tree */
    if (value)
        memcpy(data + BTC_HASH_LENGTH, value->str, value->len < BTC_HASH_LENGTH ? value->len : BTC_HASH_LENGTH);
    btc_hash(data, sizeof(data), hash_out);
    btc_free(leaves);
    return value && stack->len == 1 && value->len == BTC_HASH_LENGTH;
}

static bool is_valid(const block_parts* p, size_t size)
{
    /* nothing follows the last transaction */
    if (p->offsets[p->count] != size)
        return false;
    /* the first transaction creates the new coins, and no other one */
    for (uint32_t i = 0; i < p->count; i++) {
        if (is_coinbase(p->txs[i]) != (i == 0))
            return false;
    }
    uint256 root;
    if (!merkle_root(p->ids, p->count, root) || memcmp(root, p->header.merkle_root, sizeof(root)) != 0)
        return false;

    /* Nothing else protects the witnesses: a peer could change or remove them, and all hashes above stay the same */
    bool any = false;
    for (uint32_t i = 0; i < p->count; i++)
        any = any || has_witness(p, i);
    size_t index;
    uint256 commitment;
    const cstring* script = find_commitment(p->txs[0], &index);
    if (!any)
        return !script || p->header.timestamp < SEGWIT_TIME;
    return script && calculate_commitment(p, commitment) &&
           memcmp(script->str + sizeof(COMMITMENT_START), commitment, sizeof(commitment)) == 0;
}

/* BIP34: the script of the coinbase starts with the height, as a number of the script language */
static bool read_height(const block_parts* p, uint32_t* height_out)
{
    const cstring* script = ((const btc_tx_in*)vector_idx(p->txs[0]->vin, 0))->script_sig;
    if (p->header.version < 2 || !script || script->len == 0)
        return false;
    const uint8_t* bytes = (const uint8_t*)script->str;
    const size_t size = bytes[0];
    if (size >= 0x51 && size <= 0x60) { /* 1 to 16 have their own opcodes */
        *height_out = (uint32_t)size - 0x50;
        return true;
    }
    if (size < 1 || size > 4 || script->len <= size || bytes[size] >= 0x80) /* the last one would make it negative */
        return false;
    *height_out = 0;
    for (size_t i = 1; i <= size; i++)
        *height_out |= (uint32_t)bytes[i] << (8 * (i - 1));
    return true;
}

/* =================================== */
/* CORRECTION OF THE INPUT */
/* =================================== */

static size_t varlen_size(size_t value)
{
    if (value < 0xfd)
        return 1;
    return value <= 0xffff ? 3 : 5;
}

/* where the hash of the commitment is in the input */
static size_t commitment_offset(const block_parts* p, size_t index)
{
    const btc_tx* coinbase = p->txs[0];
    size_t pos = p->offsets[0] + 4 + (has_witness(p, 0) ? 2 : 0) + varlen_size(coinbase->vin->len);
    for (size_t i = 0; i < coinbase->vin->len; i++) {
        const cstring* script = ((const btc_tx_in*)vector_idx(coinbase->vin, i))->script_sig;
        const size_t len = script ? script->len : 0;
        pos += BTC_HASH_LENGTH + 4 + varlen_size(len) + len + 4;
    }
    pos += varlen_size(coinbase->vout->len);
    for (size_t i = 0; i <= index; i++) {
        const cstring* script = ((const btc_tx_out*)vector_idx(coinbase->vout, i))->script_pubkey;
        pos += 8 + varlen_size(script->len) + (i < index ? script->len : sizeof(COMMITMENT_START));
    }
    return pos;
}

static void correct_input(cstring* raw, block_parts* p)
{
    size_t index;
    uint256 hash;
    cstring* script = is_coinbase(p->txs[0]) ? find_commitment(p->txs[0], &index) : NULL;
    if (script && memcmp(script->str + sizeof(COMMITMENT_START), ZERO, sizeof(ZERO)) == 0) {
        const size_t offset = commitment_offset(p, index);
        calculate_commitment(p, hash);
        /* this also checks that a transaction is written like it was read */
        FUZZ_CHECK(offset + sizeof(hash) <= p->offsets[1]);
        FUZZ_CHECK(memcmp(raw->str + offset - sizeof(COMMITMENT_START), script->str, COMMITMENT_SIZE) == 0);
        memcpy(raw->str + offset, hash, sizeof(hash));
        memcpy(script->str + sizeof(COMMITMENT_START), hash, sizeof(hash));
        hash_tx(raw, p, 0);
    }
    if (memcmp(p->header.merkle_root, ZERO, sizeof(ZERO)) == 0) {
        merkle_root(p->ids, p->count, p->header.merkle_root);
        memcpy(raw->str + ROOT_OFFSET, p->header.merkle_root, sizeof(uint256));
    }
}

/* =================================== */
/* TEST */
/* =================================== */

static void check_block(const btc_block* block, const cstring* raw, const block_parts* p)
{
    uint256 hash;
    cstring* s = cstr_new_sz(raw->len);
    btc_hash((const uint8_t*)raw->str, HEADER_SIZE, hash);
    FUZZ_CHECK(memcmp(block->hash, hash, sizeof(hash)) == 0);
    FUZZ_CHECK(block->size == raw->len && block->txs->len == p->count);

    btc_block_header_serialize(s, &block->header);
    ser_varlen(s, (uint32_t)block->txs->len);
    for (size_t i = 0; i < block->txs->len; i++)
        btc_tx_serialize(s, vector_idx(block->txs, i), true);
    FUZZ_CHECK(s->len == raw->len && memcmp(s->str, raw->str, s->len) == 0);
    cstr_free(s, true);

    uint32_t height = 0, expected = 0;
    const bool has_height = btc_block_get_height(block, &height);
    FUZZ_CHECK(has_height == read_height(p, &expected) && height == expected);
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    return 0;
}

/* If stripped_out isn't NULL, it gets the block without the witnesses, or nothing if raw isn't a block */
static void test_block(cstring* raw, cstring* stripped_out)
{
    block_parts parts;
    const bool readable = read_parts(raw, &parts);
    if (readable)
        correct_input(raw, &parts);
    const bool valid = readable && is_valid(&parts, raw->len);

    btc_block* block = btc_block_deserialize((const uint8_t*)raw->str, raw->len);
    if (block) {
        FUZZ_CHECK(valid);
        check_block(block, raw, &parts);
    } else if (valid) {
        /* only allowed for a transaction that can't exist */
        bool complete = true;
        for (uint32_t i = 0; i < parts.count; i++)
            complete = complete && parts.txs[i]->vin->len > 0 && parts.txs[i]->vout->len > 0;
        FUZZ_CHECK(!complete);
    }

    if (readable && stripped_out) {
        btc_block_header_serialize(stripped_out, &parts.header);
        ser_varlen(stripped_out, parts.count);
        for (uint32_t i = 0; i < parts.count; i++)
            btc_tx_serialize(stripped_out, parts.txs[i], false);
    }
    btc_block_free(block);
    free_parts(&parts);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    cstring* raw = cstr_new_buf(data, size);
    cstring* stripped = cstr_new_sz(size);
    test_block(raw, stripped);
    if (stripped->len > 0 && (stripped->len != raw->len || memcmp(stripped->str, raw->str, raw->len) != 0))
        test_block(stripped, NULL);
    cstr_free(stripped, true);
    cstr_free(raw, true);
    return 0;
}
