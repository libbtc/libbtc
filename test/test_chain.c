/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include "test_chain.h"

#include <string.h>

#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/serialize.h>
#include <btc/validation.h>

void test_mine_header(btc_block_header* header, uint256 hash_out)
{
    uint256 target;
    btc_target_from_bits(header->bits, target);
    for (;; header->nonce++) {
        btc_block_header_hash(header, hash_out);
        if (btc_target_compare(hash_out, target) <= 0)
            return;
    }
}

void test_genesis_header(const btc_chainparams* chain, btc_block_header* header)
{
    memset(header, 0, sizeof(*header));
    header->version = 1;
    memcpy(header->merkle_root, chain->genesis_merkle_root, sizeof(uint256));
    header->timestamp = chain->genesis_timestamp;
    header->bits = chain->pow_limit_bits;
    header->nonce = chain->genesis_nonce;
}

void test_next_header(const btc_block_header* prev, uint32_t id, btc_block_header* header, uint256 hash_out)
{
    const uint32_t timestamp = prev->timestamp + 600;
    uint256 prev_hash;
    btc_block_header_hash(prev, prev_hash);
    memset(header, 0, sizeof(*header));
    header->version = 4;
    memcpy(header->prev_block, prev_hash, sizeof(uint256));
    for (int i = 0; i < 4; i++)
        header->merkle_root[i] = (uint8_t)(id >> (8 * i));
    header->timestamp = timestamp;
    header->bits = TEST_EASY_BITS;
    test_mine_header(header, hash_out);
}

btc_tx* test_tx_new(uint32_t id, uint32_t i)
{
    btc_tx* tx = btc_tx_new();
    btc_tx_in* in = btc_tx_in_new();
    if (i == 0)
        in->prevout.n = 0xffffffff; /* with the hash 0, this is a coinbase */
    else
        memset(in->prevout.hash, 0x11, sizeof(uint256));
    in->script_sig = cstr_new_buf(&id, sizeof(id));
    vector_add(tx->vin, in);

    btc_tx_out* out = btc_tx_out_new();
    out->value = (int64_t)id * 1000 + i;
    out->script_pubkey = cstr_new_buf("\x51", 1);
    vector_add(tx->vout, out);
    return tx;
}

void test_block_finish(test_block* block, btc_tx** txs)
{
    uint256* hashes = btc_malloc((block->tx_count + 1) * sizeof(uint256));
    for (uint32_t i = 0; i < block->tx_count; i++)
        btc_tx_hash(txs[i], hashes[i]);
    btc_merkle_root(hashes, block->tx_count, block->header.merkle_root);
    btc_free(hashes);
    test_mine_header(&block->header, block->hash);

    cstr_free(block->raw, true);
    block->raw = cstr_new_sz(256);
    btc_block_header_serialize(block->raw, &block->header);
    ser_varlen(block->raw, block->tx_count);
    for (uint32_t i = 0; i < block->tx_count; i++)
        btc_tx_serialize(block->raw, txs[i], true);
}

test_block* test_block_new(const btc_block_header* prev, uint32_t timestamp, uint32_t id, uint32_t tx_count)
{
    test_block* block = btc_calloc(1, sizeof(*block));
    block->header.version = 4;
    btc_block_header_hash(prev, block->header.prev_block);
    block->header.timestamp = timestamp;
    block->header.bits = TEST_EASY_BITS;
    block->tx_count = tx_count;

    btc_tx** txs = btc_malloc((tx_count + 1) * sizeof(*txs));
    for (uint32_t i = 0; i < tx_count; i++)
        txs[i] = test_tx_new(id, i);
    test_block_finish(block, txs);
    for (uint32_t i = 0; i < tx_count; i++)
        btc_tx_free(txs[i]);
    btc_free(txs);
    return block;
}

void test_block_free(void* block)
{
    if (!block)
        return;
    cstr_free(((test_block*)block)->raw, true);
    btc_free(block);
}
