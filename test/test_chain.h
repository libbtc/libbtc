/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Creates valid headers for the tests. Only for chains with an easy target, like regtest */

#ifndef __LIBBTC_TEST_CHAIN_H__
#define __LIBBTC_TEST_CHAIN_H__

#include <btc/block.h>
#include <btc/chainparams.h>

/* the easiest target, two attempts are enough on average */
#define TEST_EASY_BITS 0x207fffff

/* search a nonce with a valid proof of work, starting with the one of the header */
void test_mine_header(btc_block_header* header, uint256 hash_out);

/* the first block of a chain */
void test_genesis_header(const btc_chainparams* chain, btc_block_header* header);

/* header becomes the one after prev, 10 minutes later. Different ids lead to different headers */
void test_next_header(const btc_block_header* prev, uint32_t id, btc_block_header* header, uint256 hash_out);

#endif // __LIBBTC_TEST_CHAIN_H__
