/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include "test_chain.h"

#include <string.h>

#include <btc/hash.h>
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
