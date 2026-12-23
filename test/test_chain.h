/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Creates valid headers and blocks for the tests. Only for chains with an easy target, like regtest */

#ifndef __LIBBTC_TEST_CHAIN_H__
#define __LIBBTC_TEST_CHAIN_H__

#include <btc/block.h>
#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/tx.h>

/* the easiest target, two attempts are enough on average */
#define TEST_EASY_BITS 0x207fffff

/* search a nonce with a valid proof of work, starting with the one of the header */
void test_mine_header(btc_block_header* header, uint256 hash_out);

/* the first block of a chain */
void test_genesis_header(const btc_chainparams* chain, btc_block_header* header);

/* header becomes the one after prev, 10 minutes later. Different ids lead to different headers */
void test_next_header(const btc_block_header* prev, uint32_t id, btc_block_header* header, uint256 hash_out);

typedef struct {
    btc_block_header header;
    uint256 hash;
    uint32_t tx_count;
    cstring* raw; /* the payload of a block message */
} test_block;

/* a block with valid proof of work and merkle root. The first output of transaction i has the value
   id * 1000 + i, so different ids lead to different blocks */
test_block* test_block_new(const btc_block_header* prev, uint32_t timestamp, uint32_t id, uint32_t tx_count);
void test_block_free(void* block);

/* one of the transactions above */
btc_tx* test_tx_new(uint32_t id, uint32_t i);

/* calculate the merkle root of tx_count transactions, search the nonce and serialize the block */
void test_block_finish(test_block* block, btc_tx** txs);

#endif // __LIBBTC_TEST_CHAIN_H__
