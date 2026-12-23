/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/headersdb_file.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__unix__) || defined(__APPLE__)
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#endif

#include <btc/block.h>
#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/utils.h>
#include <btc/validation.h>

#include "alloc_count.h"
#include "test_chain.h"
#include "utest.h"

static const btc_headers_db_interface* const hdb = &btc_headers_db_interface_file;
static const char* const test_path = "headers_test.db";

/* the first three headers after the last checkpoint of the main chain (403201 to 403203) */
static const char* const mainnet_headers[] = {
    "04000000016d3bace973bf9ab0ea8ce834f75a5ef5b4685c2a27c4000000000000000000f8095b01"
    "bc7fc4ea4caf06eb65aadcd00cc5122e28e63bc48df4ef9d46d7a13366cfeb56c3a40618658761fb",
    "04000000f4e339fb65b99f1cc630cac33db48bbb669e1a16c1f995050000000000000000fc3e0da9"
    "571c5e9919c25f84d9c6aa60f91d098090811ebd5c923e07311e7499c5d0eb56c3a40618436d6888",
    "040000002d9f890cca467e66fc1225a76a67f883c838663121e9730300000000000000006c525fa7"
    "2a92897eae3b3fb9ea5051ea95142f3e6c447055a2e5023d20d298b669d5eb56c3a40618bbd9afca"};

/* headers[0] is the genesis block of regtest, headers[i] is at height i */
#define TEST_HEADERS 400
static btc_block_header headers[TEST_HEADERS];
static uint256 hashes[TEST_HEADERS];

static void make_headers(void)
{
    test_genesis_header(&btc_chainparams_regtest, &headers[0]);
    btc_block_header_hash(&headers[0], hashes[0]);
    for (uint32_t i = 1; i < TEST_HEADERS; i++)
        test_next_header(&headers[i - 1], i, &headers[i], hashes[i]);
}

/* checking a header before must have the same result, and no influence */
static enum btc_headers_db_result connect_hdr(void* db, const btc_block_header* header)
{
    btc_blockindex* index;
    const btc_blockindex* tip = hdb->getchaintip(db);
    const enum btc_headers_db_result checked = hdb->check_hdr(db, header);
    const bool same_tip = hdb->getchaintip(db) == tip;
    const enum btc_headers_db_result result = hdb->connect_hdr(db, header, &index);
    /* with disconnect_tip, a known header can become the tip again */
    if (!same_tip || (checked != result && !(checked == BTC_HEADER_KNOWN && result == BTC_HEADER_CONNECTED)))
        abort();
    return result;
}

static bool is_tip(void* db, const uint256 hash)
{
    return memcmp(hdb->getchaintip(db)->hash, hash, BTC_HASH_LENGTH) == 0;
}

static void* new_db_with_headers(int count, bool inmem_only)
{
    void* db = hdb->init(&btc_chainparams_regtest, inmem_only);
    for (int i = 1; i <= count; i++)
        connect_hdr(db, &headers[i]);
    return db;
}

void test_headersdb_connect(void)
{
    make_headers();
    void* db = hdb->init(&btc_chainparams_regtest, true);
    btc_blockindex* index = hdb->getchaintip(db);
    u_assert_int_eq(index->height, 0);
    u_assert_int_eq(index->prev == NULL, true);
    u_assert_mem_eq(index->hash, btc_chainparams_regtest.genesisblockhash, BTC_HASH_LENGTH);
    u_assert_int_eq(hdb->has_checkpoint_start(db), false);
    u_assert_int_eq(hdb->load(db, "not used"), true);
    u_assert_int_eq(hdb->commit(db), true);

    /* the genesis block is a normal header, some peers send it */
    u_assert_int_eq(connect_hdr(db, &headers[0]), BTC_HEADER_KNOWN);

    for (int i = 1; i <= 10; i++) {
        index = NULL;
        u_assert_int_eq(hdb->connect_hdr(db, &headers[i], &index), BTC_HEADER_CONNECTED);
        u_assert_int_eq(index == hdb->getchaintip(db) && index == hdb->find(db, hashes[i]), true);
        u_assert_int_eq(index->height, i);
        u_assert_mem_eq(index->hash, hashes[i], BTC_HASH_LENGTH);
        u_assert_mem_eq(index->prev->hash, hashes[i - 1], BTC_HASH_LENGTH);
        u_assert_int_eq(memcmp(&index->header, &headers[i], sizeof(headers[i])), 0);
    }

    /* known headers change nothing */
    for (int i = 0; i <= 10; i++) {
        index = NULL;
        u_assert_int_eq(hdb->connect_hdr(db, &headers[i], &index), BTC_HEADER_KNOWN);
        u_assert_int_eq(index && index == hdb->find(db, hashes[i]), true);
        u_assert_int_eq(is_tip(db, hashes[10]), true);
    }

    /* the one before it is missing */
    index = hdb->getchaintip(db);
    u_assert_int_eq(hdb->connect_hdr(db, &headers[12], &index), BTC_HEADER_NO_PARENT);
    u_assert_int_eq(index == NULL, true);
    u_assert_int_eq(hdb->find(db, hashes[12]) == NULL, true);
    u_assert_int_eq(connect_hdr(db, &headers[13]), BTC_HEADER_NO_PARENT);
    u_assert_int_eq(connect_hdr(db, &headers[11]), BTC_HEADER_CONNECTED);
    u_assert_int_eq(connect_hdr(db, &headers[12]), BTC_HEADER_CONNECTED);
    hdb->free(db);
    hdb->free(NULL);
}

/* the chain with the most work wins, and not the longest one */
void test_headersdb_fork(void)
{
    btc_block_header fork[12];
    uint256 fork_hash[12];
    make_headers();
    void* db = new_db_with_headers(10, true);
    memcpy(&fork[8], &headers[8], sizeof(fork[8]));
    for (uint32_t i = 9; i < 12; i++)
        test_next_header(&fork[i - 1], 1000 + i, &fork[i], fork_hash[i]);

    u_assert_int_eq(connect_hdr(db, &fork[9]), BTC_HEADER_CONNECTED);
    u_assert_int_eq(connect_hdr(db, &fork[10]), BTC_HEADER_CONNECTED);
    u_assert_int_eq(is_tip(db, hashes[10]), true); /* the same work, so the first one stays */
    u_assert_int_eq(connect_hdr(db, &fork[11]), BTC_HEADER_CONNECTED);
    const btc_blockindex* index = hdb->getchaintip(db);
    u_assert_mem_eq(index->hash, fork_hash[11], BTC_HASH_LENGTH);
    u_assert_int_eq(index->height, 11);
    u_assert_mem_eq(index->prev->prev->hash, fork_hash[9], BTC_HASH_LENGTH);
    u_assert_mem_eq(index->prev->prev->prev->hash, hashes[8], BTC_HASH_LENGTH);

    /* go back below the fork, and continue on the other side */
    for (int i = 0; i < 3; i++)
        u_assert_int_eq(hdb->disconnect_tip(db), true);
    u_assert_int_eq(is_tip(db, hashes[8]), true);
    u_assert_int_eq(connect_hdr(db, &headers[8]), BTC_HEADER_KNOWN);
    u_assert_int_eq(connect_hdr(db, &headers[9]), BTC_HEADER_CONNECTED);
    u_assert_int_eq(connect_hdr(db, &headers[10]), BTC_HEADER_CONNECTED);
    u_assert_int_eq(is_tip(db, hashes[10]), true);
    u_assert_mem_eq(hdb->getchaintip(db)->prev->hash, hashes[9], BTC_HASH_LENGTH);

    /* back to the start, and not further */
    for (int i = 0; i < 10; i++)
        u_assert_int_eq(hdb->disconnect_tip(db), true);
    u_assert_int_eq(hdb->disconnect_tip(db), false);
    u_assert_int_eq(is_tip(db, hashes[0]), true);
    hdb->free(db);

    /* Difficult blocks are worth more: with the rules of testnet, a fork with 1 block at the interval's
       difficulty beats several with the minimum difficulty */
    btc_chainparams* chain = btc_malloc(sizeof(*chain));
    memcpy(chain, &btc_chainparams_regtest, sizeof(*chain));
    const btc_checkpoint start = {2016, "00000000000000000000000000000000000000000000000000000000000000ff", 1400000000, 0x200fffff};
    db = hdb->init(chain, true);
    u_assert_int_eq(hdb->set_checkpoint_start(db, &start), true);
    btc_block_header easy, difficult;
    uint256 easy_hash, difficult_hash;
    memset(&easy, 0, sizeof(easy));
    easy.prev_block[0] = 0xff;
    easy.timestamp = start.timestamp;
    memcpy(&difficult, &easy, sizeof(difficult));
    for (int i = 0; i < 4; i++) {
        easy.timestamp += 1201;
        easy.bits = TEST_EASY_BITS;
        test_mine_header(&easy, easy_hash);
        u_assert_int_eq(connect_hdr(db, &easy), BTC_HEADER_CONNECTED);
        u_assert_int_eq(is_tip(db, easy_hash), true);
        memcpy(easy.prev_block, easy_hash, sizeof(easy_hash));
    }
    difficult.timestamp += 1200;
    difficult.bits = start.target;
    test_mine_header(&difficult, difficult_hash);
    u_assert_int_eq(connect_hdr(db, &difficult), BTC_HEADER_CONNECTED);
    u_assert_int_eq(is_tip(db, difficult_hash), true);
    u_assert_int_eq(hdb->getchaintip(db)->height, 2017);
    hdb->free(db);
    btc_free(chain);
}

/* only the last headers stay in memory */
void test_headersdb_pruning(void)
{
    btc_block_header fork[TEST_HEADERS];
    uint256 fork_hash[TEST_HEADERS];
    make_headers();
    void* db = new_db_with_headers(100, true);
    /* a fork that starts here, and gets one header for every header of the chain */
    memcpy(&fork[100], &headers[100], sizeof(fork[100]));
    for (int i = 101; i < TEST_HEADERS; i++) {
        test_next_header(&fork[i - 1], 1000, &fork[i], fork_hash[i]);
        u_assert_int_eq(connect_hdr(db, &headers[i]), BTC_HEADER_CONNECTED);
        u_assert_int_eq(connect_hdr(db, &fork[i]), BTC_HEADER_CONNECTED);
        u_assert_int_eq(is_tip(db, hashes[i]), true);

        /* every header is complete, and the last one is valid too */
        for (int side = 0; side < 2; side++) {
            const btc_blockindex* index = hdb->find(db, side ? fork_hash[i] : hashes[i]);
            int count = 0;
            for (; index; index = index->prev) {
                const int height = i - count++;
                if ((int)index->height != height || memcmp(index->hash, side && height > 100 ? fork_hash[height] : hashes[height], BTC_HASH_LENGTH) != 0)
                    u_assert_int_eq(height, -1);
            }
            u_assert_int_eq(count == i + 1 || (count >= 145 && count <= 181), true);
        }
    }
    u_assert_int_eq(hdb->find(db, hashes[100]) == NULL, true);
    u_assert_int_eq(hdb->find(db, fork_hash[101]) == NULL, true);
    u_assert_int_eq(connect_hdr(db, &headers[101]), BTC_HEADER_NO_PARENT);

    /* the fork can still win, although its start is gone */
    btc_block_header next;
    uint256 next_hash;
    test_next_header(&fork[TEST_HEADERS - 1], 0, &next, next_hash);
    u_assert_int_eq(connect_hdr(db, &next), BTC_HEADER_CONNECTED);
    u_assert_int_eq(is_tip(db, next_hash), true);
    int count = 0;
    while (hdb->disconnect_tip(db))
        count++;
    u_assert_int_eq(count >= 144 && count <= 181, true);
    hdb->free(db);
}

/* C-2: before, a peer could invent any headers */
void test_headersdb_rules(void)
{
    btc_block_header header;
    uint256 hash;
    btc_blockindex* index;
    make_headers();
    void* db = new_db_with_headers(20, true);

    /* no proof of work */
    test_next_header(&headers[20], 1, &header, hash);
    do {
        header.nonce++;
        btc_block_header_hash(&header, hash);
    } while (btc_check_proof_of_work(hash, header.bits, &btc_chainparams_regtest));
    index = hdb->getchaintip(db);
    u_assert_int_eq(hdb->connect_hdr(db, &header, &index), BTC_HEADER_INVALID);
    u_assert_int_eq(index == NULL, true);
    u_assert_int_eq(hdb->find(db, hash) == NULL, true);

    /* a target that isn't the expected one, although it is more difficult */
    test_next_header(&headers[20], 1, &header, hash);
    header.bits = 0x207ffffe;
    test_mine_header(&header, hash);
    u_assert_int_eq(connect_hdr(db, &header), BTC_HEADER_INVALID);
    header.bits = 0x2100ffff;
    test_mine_header(&header, hash);
    u_assert_int_eq(connect_hdr(db, &header), BTC_HEADER_INVALID);

    /* the median of the last 11 timestamps is the one of header 15 */
    test_next_header(&headers[20], 1, &header, hash);
    header.timestamp = headers[15].timestamp;
    test_mine_header(&header, hash);
    u_assert_int_eq(connect_hdr(db, &header), BTC_HEADER_INVALID);
    header.timestamp++;
    test_mine_header(&header, hash);
    u_assert_int_eq(connect_hdr(db, &header), BTC_HEADER_CONNECTED);

    /* the last 11 timestamps aren't in order any more, and their median is this one */
    btc_block_header next;
    test_next_header(&header, 1, &next, hash);
    next.timestamp = headers[15].timestamp + 1;
    test_mine_header(&next, hash);
    u_assert_int_eq(connect_hdr(db, &next), BTC_HEADER_INVALID);
    next.timestamp++;
    test_mine_header(&next, hash);
    u_assert_int_eq(connect_hdr(db, &next), BTC_HEADER_CONNECTED);

    /* More than two hours in the future: maybe our clock is wrong, so the peer isn't to blame */
    test_next_header(&headers[20], 2, &header, hash);
    header.timestamp = (uint32_t)time(NULL) + 2 * 60 * 60 + 60;
    test_mine_header(&header, hash);
    u_assert_int_eq(connect_hdr(db, &header), BTC_HEADER_POSTPONED);
    header.timestamp -= 120;
    test_mine_header(&header, hash);
    u_assert_int_eq(connect_hdr(db, &header), BTC_HEADER_CONNECTED);
    hdb->free(db);

    /* at the start of the chain, there are less than 11 timestamps */
    db = hdb->init(&btc_chainparams_regtest, true);
    test_next_header(&headers[0], 1, &header, hash);
    header.timestamp = headers[0].timestamp;
    test_mine_header(&header, hash);
    u_assert_int_eq(connect_hdr(db, &header), BTC_HEADER_INVALID);
    header.timestamp++;
    test_mine_header(&header, hash);
    u_assert_int_eq(connect_hdr(db, &header), BTC_HEADER_CONNECTED);
    hdb->free(db);
}

/* calculates the target like Bitcoin Core (pow.cpp), from the list of all headers */
static uint32_t reference_bits(const btc_chainparams* chain, const btc_block_header* list, int height, uint32_t timestamp)
{
    const btc_block_header* last = &list[height - 1];
    if (height % 2016 != 0) {
        if (chain->pow_allow_min_difficulty) {
            if (timestamp > last->timestamp + 20 * 60)
                return chain->pow_limit_bits;
            int i = height - 1;
            while (i > 0 && i % 2016 != 0 && list[i].bits == chain->pow_limit_bits)
                i--;
            return list[i].bits;
        }
        return last->bits;
    }
    return btc_next_target_bits(list[height - 2016].timestamp, last->timestamp, last->bits, chain);
}

/* three changes of the difficulty, with the rules of the main chain and the ones of testnet */
void test_headersdb_difficulty(void)
{
    enum { COUNT = 3 * 2016 + 20 };
    btc_block_header* list = btc_malloc(COUNT * sizeof(*list));
    btc_chainparams* chain = btc_malloc(sizeof(*chain));
    memcpy(chain, &btc_chainparams_regtest, sizeof(*chain));
    chain->pow_no_retargeting = false;
    for (int testnet = 0; testnet < 2; testnet++) {
        chain->pow_allow_min_difficulty = testnet == 1;
        void* db = hdb->init(chain, true);
        test_genesis_header(chain, &list[0]);
        int changes = 0;
        int exceptions = 0;
        uint32_t random = 1;
        for (int i = 1; i < COUNT; i++) {
            btc_block_header* header = &list[i];
            uint256 hash;
            memset(header, 0, sizeof(*header));
            btc_block_header_hash(&list[i - 1], header->prev_block);
            /* 0 to 1023 seconds, which is too fast, and sometimes much longer */
            random = random * 1103515245 + 12345;
            header->timestamp = list[i - 1].timestamp + (random >> 16 & 1023) + 1 + ((random >> 8 & 15) == 0 ? 1200 : 0);
            header->bits = reference_bits(chain, list, i, header->timestamp);

            /* nothing else is accepted */
            const uint32_t bits = header->bits;
            const uint32_t others[] = {chain->pow_limit_bits, list[i - 1].bits, bits - 1};
            for (int k = 0; k < 3; k++) {
                if (others[k] == bits)
                    continue;
                header->bits = others[k];
                test_mine_header(header, hash);
                if (connect_hdr(db, header) != BTC_HEADER_INVALID)
                    u_assert_int_eq(i, -1);
            }
            header->bits = bits;
            header->nonce = 0;
            test_mine_header(header, hash);
            if (connect_hdr(db, header) != BTC_HEADER_CONNECTED || !is_tip(db, hash))
                u_assert_int_eq(i, -1);
            if (i % 2016 == 0 && bits != list[i - 1].bits)
                changes++;
            if (i % 2016 != 0 && bits != list[i - 1].bits)
                exceptions++;
        }
        u_assert_int_eq(changes, 3);
        u_assert_int_eq(exceptions > 50, testnet == 1);
        hdb->free(db);
    }
    btc_free(chain);
    btc_free(list);
}

/* a peer can send as many useless headers as it wants, they must not need memory */
void test_headersdb_memory(void)
{
    make_headers();
    btc_block_header header;
    uint256 hash;
    alloc_count_start();
    void* db = new_db_with_headers(300, true);
    const long before = alloc_count_in_use();
    int wrong = 0;
    for (int i = 0; i < 100; i++) {
        test_next_header(&headers[350 + i % 10], (uint32_t)i, &header, hash);
        wrong += connect_hdr(db, &header) != BTC_HEADER_NO_PARENT;
        wrong += connect_hdr(db, &headers[300 - i]) != BTC_HEADER_KNOWN;
        test_next_header(&headers[290], (uint32_t)i, &header, hash);
        header.bits--;
        wrong += connect_hdr(db, &header) != BTC_HEADER_INVALID;
    }
    const long after = alloc_count_in_use();

    /* forks are cheap on test networks */
    int connected = 0;
    for (uint32_t i = 0; i < 6000; i++) {
        test_next_header(&headers[300], 100000 + i, &header, hash);
        const enum btc_headers_db_result result = connect_hdr(db, &header);
        connected += result == BTC_HEADER_CONNECTED;
        wrong += result != BTC_HEADER_CONNECTED && result != BTC_HEADER_POSTPONED;
    }
    /* the best chain can still grow. One of the forks is the tip now */
    test_next_header(&hdb->getchaintip(db)->header, 1, &header, hash);
    const bool still_grows = connect_hdr(db, &header) == BTC_HEADER_CONNECTED && is_tip(db, hash);
    hdb->free(db);
    const long after_free = alloc_count_in_use();
    alloc_count_stop();

    u_assert_int_eq(wrong, 0);
    u_assert_int_eq((int)(after - before), 0);
    u_assert_int_eq(connected > 4500 && connected < 5000, true);
    u_assert_int_eq(still_grows, true);
    u_assert_int_eq((int)after_free, 0);
}

static void mainnet_header(int i, btc_block_header* header)
{
    uint8_t raw[80];
    int len;
    utils_hex_to_bin(mainnet_headers[i], raw, strlen(mainnet_headers[i]), &len);
    struct const_buffer buf = {raw, sizeof(raw)};
    btc_block_header_deserialize(header, &buf);
}

void test_headersdb_checkpoint(void)
{
    const size_t count = sizeof(btc_mainnet_checkpoint_array) / sizeof(btc_mainnet_checkpoint_array[0]);
    const btc_checkpoint* last = &btc_mainnet_checkpoint_array[count - 1];
    btc_block_header real[3];
    uint256 hash;
    for (int i = 0; i < 3; i++)
        mainnet_header(i, &real[i]);

    unlink(test_path);
    void* db = hdb->init(&btc_chainparams_main, false);
    u_assert_int_eq(hdb->load(db, test_path), true);
    u_assert_int_eq(connect_hdr(db, &real[0]), BTC_HEADER_NO_PARENT);
    btc_checkpoint odd = *last; /* the difficulty of the next headers would be unknown */
    odd.height++;
    u_assert_int_eq(hdb->set_checkpoint_start(db, &odd), false);
    u_assert_int_eq(hdb->set_checkpoint_start(db, last), true);
    u_assert_int_eq(hdb->has_checkpoint_start(db), true);
    u_assert_int_eq(hdb->getchaintip(db)->height, last->height);
    u_assert_int_eq(hdb->find(db, btc_chainparams_main.genesisblockhash) == NULL, true);
    for (int i = 0; i < 3; i++)
        u_assert_int_eq(connect_hdr(db, &real[i]), BTC_HEADER_CONNECTED);
    u_assert_int_eq(hdb->getchaintip(db)->height, last->height + 3);
    u_assert_int_eq(hdb->set_checkpoint_start(db, last), false); /* too late */
    hdb->free(db);

    /* the file doesn't contain the checkpoint, only what comes after it */
    db = hdb->init(&btc_chainparams_main, false);
    u_assert_int_eq(hdb->load(db, test_path), true);
    u_assert_int_eq(hdb->getchaintip(db)->height, last->height + 3);
    u_assert_int_eq(hdb->has_checkpoint_start(db), true);
    hdb->free(db);
    unlink(test_path);

    /* a chain that doesn't contain a checkpoint is invalid, no matter how much work it has */
    btc_chainparams* chain = btc_malloc(sizeof(*chain));
    memcpy(chain, &btc_chainparams_regtest, sizeof(*chain));
    memcpy(chain->genesisblockhash, btc_chainparams_main.genesisblockhash, sizeof(uint256));
    memcpy(chain->genesis_merkle_root, btc_chainparams_main.genesis_merkle_root, sizeof(uint256));
    db = hdb->init(chain, true);
    const btc_checkpoint before = {btc_mainnet_checkpoint_array[1].height - BTC_DIFFICULTY_INTERVAL, "ff", 1300000000, TEST_EASY_BITS};
    u_assert_int_eq(hdb->set_checkpoint_start(db, &before), true);
    btc_block_header header;
    memset(&header, 0, sizeof(header));
    header.prev_block[0] = 0xff;
    header.timestamp = before.timestamp;
    header.bits = TEST_EASY_BITS;
    for (int i = 1; i <= BTC_DIFFICULTY_INTERVAL; i++) {
        header.timestamp += 600;
        test_mine_header(&header, hash);
        const enum btc_headers_db_result result = connect_hdr(db, &header);
        if (result != (i < BTC_DIFFICULTY_INTERVAL ? BTC_HEADER_CONNECTED : BTC_HEADER_INVALID))
            u_assert_int_eq(i, -1);
        memcpy(header.prev_block, hash, sizeof(hash));
    }
    hdb->free(db);
    btc_free(chain);
}

static long file_size(const char* path)
{
    FILE* file = fopen(path, "rb");
    if (!file)
        return -1;
    fseek(file, 0, SEEK_END);
    const long size = ftell(file);
    fclose(file);
    return size;
}

/* returns the height after loading a file, -1 if it is refused */
static int loaded_height(const btc_chainparams* chain, const char* path)
{
    void* db = hdb->init(chain, false);
    const bool loaded = hdb->load(db, path);
    const int height = (int)hdb->getchaintip(db)->height;
    const bool has_error = hdb->last_error(db)[0] != 0;
    hdb->free(db);
    if (loaded == has_error)
        return -2;
    return loaded ? height : -1;
}

void test_headersdb_file(void)
{
    static const uint8_t expected_start[8] = {0xa8, 0xf0, 0x11, 0xc5, 0x01, 0x00, 0x00, 0x00};
    uint8_t start[8] = {0};
    btc_block_header header;
    uint256 hash;
    make_headers();

    unlink(test_path);
    u_assert_int_eq(loaded_height(&btc_chainparams_regtest, test_path), 0); /* creates it */
    FILE* file = fopen(test_path, "rb");
    u_assert_int_eq(file != NULL && fread(start, sizeof(start), 1, file) == 1, 1);
    fclose(file);
    u_assert_mem_eq(start, expected_start, sizeof(start));
    u_assert_int_eq((int)file_size(test_path), 8);

    void* db = hdb->init(&btc_chainparams_regtest, false);
    u_assert_int_eq(hdb->load(db, test_path), true);
    u_assert_int_eq(hdb->load(db, test_path), false); /* only once */
    for (int i = 1; i <= 350; i++)
        u_assert_int_eq(connect_hdr(db, &headers[i]), BTC_HEADER_CONNECTED);
    u_assert_int_eq(connect_hdr(db, &headers[350]), BTC_HEADER_KNOWN); /* isn't written again */
    test_next_header(&headers[340], 1, &header, hash);
    u_assert_int_eq(connect_hdr(db, &header), BTC_HEADER_CONNECTED); /* a fork is */
    u_assert_int_eq(hdb->commit(db), true);
    u_assert_int_eq((int)file_size(test_path), 8 + 116 * 351);
    u_assert_int_eq(hdb->disconnect_tip(db), true);
    hdb->free(db);

    /* continue */
    db = hdb->init(&btc_chainparams_regtest, false);
    u_assert_int_eq(hdb->load(db, test_path), true);
    u_assert_int_eq(is_tip(db, hashes[350]), true);
    u_assert_int_eq(hdb->find(db, hash) != NULL, true);
    for (int i = 351; i < TEST_HEADERS; i++)
        u_assert_int_eq(connect_hdr(db, &headers[i]), BTC_HEADER_CONNECTED);
    hdb->free(db);
    u_assert_int_eq((int)file_size(test_path), 8 + 116 * TEST_HEADERS);
    u_assert_int_eq(loaded_height(&btc_chainparams_regtest, test_path), TEST_HEADERS - 1);
    unlink(test_path);
}

static uint8_t* read_file(const char* path, size_t* len)
{
    *len = (size_t)file_size(path);
    uint8_t* data = btc_malloc(*len);
    FILE* file = fopen(path, "rb");
    if (fread(data, 1, *len, file) != *len)
        *len = 0;
    fclose(file);
    return data;
}

static void write_file(const char* path, const uint8_t* data, size_t len)
{
    FILE* file = fopen(path, "wb");
    if (len > 0)
        fwrite(data, 1, len, file);
    fclose(file);
}

static void create_file(int count)
{
    unlink(test_path);
    void* db = hdb->init(&btc_chainparams_regtest, false);
    hdb->load(db, test_path);
    for (int i = 1; i <= count; i++)
        connect_hdr(db, &headers[i]);
    hdb->free(db);
}

/* after a crash or an error of the disk, everything up to the first problem can be used */
void test_headersdb_file_damaged(void)
{
    make_headers();
    create_file(10);
    size_t len;
    uint8_t* good = read_file(test_path, &len);
    u_assert_int_eq((int)len, 8 + 116 * 10);
    uint8_t* bad = btc_malloc(len);

    /* the last record isn't complete, new ones have to replace it */
    for (size_t missing = 1; missing <= 116; missing += 23) {
        write_file(test_path, good, len - missing);
        void* db = hdb->init(&btc_chainparams_regtest, false);
        u_assert_int_eq(hdb->load(db, test_path), true);
        u_assert_int_eq(is_tip(db, hashes[9]), true);
        connect_hdr(db, &headers[10]);
        connect_hdr(db, &headers[11]);
        hdb->free(db);
        u_assert_int_eq((int)file_size(test_path), 8 + 116 * 11);
        u_assert_int_eq(loaded_height(&btc_chainparams_regtest, test_path), 11);
    }

    /* a wrong byte in the hash or in the header of record 5. The records after it are overwritten */
    static const size_t positions[] = {0, 31, 36, 40, 72, 104, 108, 112, 115};
    for (size_t i = 0; i < sizeof(positions) / sizeof(positions[0]); i++) {
        memcpy(bad, good, len);
        bad[8 + 116 * 5 + positions[i]] ^= 1;
        write_file(test_path, bad, len);
        void* db = hdb->init(&btc_chainparams_regtest, false);
        u_assert_int_eq(hdb->load(db, test_path), true);
        u_assert_int_eq(is_tip(db, hashes[5]), true);
        connect_hdr(db, &headers[6]);
        hdb->free(db);
        u_assert_int_eq(loaded_height(&btc_chainparams_regtest, test_path), 10);
    }

    /* a header with the right hash, but without proof of work */
    btc_block_header header;
    uint256 hash;
    struct const_buffer buf = {good + 8 + 116 * 9 + 36, 80};
    btc_block_header_deserialize(&header, &buf);
    do {
        header.nonce++;
        btc_block_header_hash(&header, hash);
    } while (btc_check_proof_of_work(hash, header.bits, &btc_chainparams_regtest));
    memcpy(bad, good, len);
    memcpy(bad + 8 + 116 * 9, hash, sizeof(hash));
    for (int i = 0; i < 4; i++)
        bad[len - 4 + i] = (uint8_t)(header.nonce >> (8 * i));
    write_file(test_path, bad, len);
    u_assert_int_eq(loaded_height(&btc_chainparams_regtest, test_path), 9);

    btc_free(good);
    btc_free(bad);
    unlink(test_path);
}

/* files that aren't ours must stay as they are */
void test_headersdb_file_refused(void)
{
    make_headers();
    create_file(3);
    size_t len, len_after;
    uint8_t* good = read_file(test_path, &len);
    uint8_t* bad = btc_malloc(len);

    for (int test = 0; test < 9; test++) {
        size_t bad_len = len;
        const btc_chainparams* chain = &btc_chainparams_regtest;
        memcpy(bad, good, len);
        if (test < 4)
            bad[4 + test] = 2; /* a newer version, no matter which of the bytes is different */
        else if (test == 4)
            bad[3] ^= 1; /* not the magic number */
        else if (test == 5)
            bad_len = 7;
        else if (test == 6)
            bad[8 + 50] ^= 1; /* no valid header at all */
        else if (test == 7)
            chain = &btc_chainparams_main; /* from a different network */
        else
            chain = &btc_chainparams_test;
        write_file(test_path, bad, bad_len);

        void* db = hdb->init(chain, false);
        const bool loaded = hdb->load(db, test_path);
        const uint32_t height = hdb->getchaintip(db)->height;
        /* nothing is written if the application ignores the error */
        if (test < 7)
            connect_hdr(db, &headers[1]);
        hdb->free(db);
        u_assert_int_eq(loaded, false);
        u_assert_int_eq(height, 0);
        uint8_t* after = read_file(test_path, &len_after);
        const bool same = len_after == bad_len && memcmp(after, bad, bad_len) == 0;
        btc_free(after);
        u_assert_int_eq(same, true);
    }
    btc_free(bad);
    btc_free(good);
    unlink(test_path);
    u_assert_int_eq(loaded_height(&btc_chainparams_regtest, "does/not/exist.db"), -1); /* was a crash */
    u_assert_int_eq(loaded_height(&btc_chainparams_regtest, "."), -1);
}

/* a full disk: the client can continue, and the file stays valid */
void test_headersdb_file_write_error(void)
{
#if defined(__unix__) || defined(__APPLE__)
    make_headers();
    create_file(5);
    void* db = hdb->init(&btc_chainparams_regtest, false);
    u_assert_int_eq(hdb->load(db, test_path), true);

    struct rlimit limit, small;
    getrlimit(RLIMIT_FSIZE, &limit);
    small = limit;
    small.rlim_cur = 8 + 116 * 7 + 50; /* in the middle of a record */
    void (*old_handler)(int) = signal(SIGXFSZ, SIG_IGN);
    setrlimit(RLIMIT_FSIZE, &small);
    for (int i = 6; i <= 10; i++)
        connect_hdr(db, &headers[i]);
    const bool committed = hdb->commit(db);
    const long size = file_size(test_path);
    setrlimit(RLIMIT_FSIZE, &limit);
    signal(SIGXFSZ, old_handler);

    /* there is space again, but the missing part would make the rest useless */
    const bool connected = connect_hdr(db, &headers[11]) == BTC_HEADER_CONNECTED && is_tip(db, hashes[11]);
    const bool committed_again = hdb->commit(db);
    hdb->free(db);
    u_assert_int_eq(committed, false);
    u_assert_int_eq(connected, true);
    u_assert_int_eq(committed_again, false);
    u_assert_int_eq((int)file_size(test_path), (int)size);
    const int height = loaded_height(&btc_chainparams_regtest, test_path);
    u_assert_int_eq(height >= 5 && height <= 11, true);

    /* a file that can only be read */
    if (geteuid() != 0) {
        chmod(test_path, 0400);
        u_assert_int_eq(loaded_height(&btc_chainparams_regtest, test_path), -1);
        chmod(test_path, 0600);
    }
    unlink(test_path);
#endif
    u_assert_int_eq(btc_file_commit(NULL), false);
}

void test_headersdb_locator(void)
{
    make_headers();
    for (int count = 0; count < 300; count += count < 20 ? 1 : 93) {
        void* db = new_db_with_headers(count, true);
        vector* locator = vector_new(1, btc_free);
        hdb->fill_blocklocator_tip(db, locator);
        int height = count;
        for (size_t i = 0; i + 1 < locator->len; i++) {
            u_assert_mem_eq(vector_idx(locator, i), hashes[height], BTC_HASH_LENGTH);
            height -= i < 9 ? 1 : 2 << (i - 9);
        }
        /* always down to the start of the chain, even if that isn't in memory */
        u_assert_mem_eq(vector_idx(locator, locator->len - 1), hashes[0], BTC_HASH_LENGTH);
        u_assert_int_eq((int)locator->len <= 20, true);
        u_assert_int_eq((int)locator->len >= (count < 10 ? count + 1 : 10), true);
        vector_free(locator, true);
        hdb->free(db);
    }
}
