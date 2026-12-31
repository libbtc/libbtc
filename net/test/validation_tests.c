/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Most of the expected values are from the unit tests of Bitcoin Core (arith_uint256_tests.cpp,
   pow_tests.cpp and merkle_tests.cpp) or from the block chain. */

#include <btc/validation.h>

#include <stdio.h>
#include <string.h>

#include <btc/block.h>
#include <btc/hash.h>
#include <btc/utils.h>

#include "utest.h"

/* a number in the usual notation: highest byte first */
static void number_from_hex(const char* hex, uint256 out)
{
    utils_uint256_sethex(hex, out);
}

static void assert_number(const uint256 number, const char* hex)
{
    uint256 expected;
    number_from_hex(hex, expected);
    u_assert_mem_eq(number, expected, sizeof(uint256));
}

void test_validation_target_bits(void)
{
    static const struct {
        uint32_t bits;
        const char* target; /* NULL: invalid */
        uint32_t encoded;   /* the shortest form */
    } tests[] = {
        {0x1d00ffff, "00000000ffff0000000000000000000000000000000000000000000000000000", 0x1d00ffff},
        {0x207fffff, "7fffff0000000000000000000000000000000000000000000000000000000000", 0x207fffff},
        {0x1b0404cb, "00000000000404cb000000000000000000000000000000000000000000000000", 0x1b0404cb},
        {0x01123456, "0000000000000000000000000000000000000000000000000000000000000012", 0x01120000},
        {0x02123456, "0000000000000000000000000000000000000000000000000000000000001234", 0x02123400},
        {0x03123456, "0000000000000000000000000000000000000000000000000000000000123456", 0x03123456},
        {0x04123456, "0000000000000000000000000000000000000000000000000000000012345600", 0x04123456},
        {0x05009234, "0000000000000000000000000000000000000000000000000000000092340000", 0x05009234},
        {0x02008000, "0000000000000000000000000000000000000000000000000000000000000080", 0x02008000},
        {0x20123456, "1234560000000000000000000000000000000000000000000000000000000000", 0x20123456},
        {0x2100ffff, "ffff000000000000000000000000000000000000000000000000000000000000", 0x2100ffff},
        {0x220000ff, "ff00000000000000000000000000000000000000000000000000000000000000", 0x2100ff00},
        /* zero */
        {0, NULL, 0},
        {0x00123456, NULL, 0},
        {0x01003456, NULL, 0},
        {0x02000056, NULL, 0},
        {0x03000000, NULL, 0},
        {0xff000000, NULL, 0},
        /* negative */
        {0x01fedcba, NULL, 0},
        {0x04923456, NULL, 0},
        {0x1d80ffff, NULL, 0},
        /* too large */
        {0x21010000, NULL, 0},
        {0x22000100, NULL, 0},
        {0x23000001, NULL, 0},
        {0xff123456, NULL, 0},
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        uint256 target;
        memset(target, 0x55, sizeof(target));
        u_assert_int_eq(btc_target_from_bits(tests[i].bits, target), tests[i].target != NULL);
        assert_number(target, tests[i].target ? tests[i].target : "0000000000000000000000000000000000000000000000000000000000000000");
        u_assert_uint32_eq(btc_target_to_bits(target), tests[i].encoded);
    }

    uint256 a = {0};
    uint256 b = {0};
    u_assert_int_eq(btc_target_compare(a, b), 0);
    a[0] = 0xff;
    b[31] = 1; /* the most significant byte */
    u_assert_int_eq(btc_target_compare(a, b), -1);
    u_assert_int_eq(btc_target_compare(b, a), 1);
    u_assert_int_eq(btc_target_compare(b, b), 0);
}

void test_validation_next_target(void)
{
    const btc_chainparams* chain = &btc_chainparams_main;

    /* blocks 32256, 0 (nothing is easier than the limit), 66528 (4 times as difficult), 46368 (4 times as easy) */
    u_assert_uint32_eq(btc_next_target_bits(1261130161, 1262152739, 0x1d00ffff, chain), 0x1d00d86a);
    u_assert_uint32_eq(btc_next_target_bits(1231006505, 1233061996, 0x1d00ffff, chain), 0x1d00ffff);
    u_assert_uint32_eq(btc_next_target_bits(1279008237, 1279297671, 0x1c05a3f4, chain), 0x1c0168fd);
    u_assert_uint32_eq(btc_next_target_bits(1263163443, 1269211443, 0x1c387f6f, chain), 0x1d00e1fd);

    /* the time can go backwards, and doesn't fit into a signed number with 32 bits */
    u_assert_uint32_eq(btc_next_target_bits(1279297671, 1279008237, 0x1c05a3f4, chain), 0x1c0168fd);
    u_assert_uint32_eq(btc_next_target_bits(0, 0xffffffff, 0x1c05a3f4, chain), 0x1c168fd0);
    u_assert_uint32_eq(btc_next_target_bits(0xffffffff, 0, 0x1c05a3f4, chain), 0x1c0168fd);
    /* exactly two weeks */
    u_assert_uint32_eq(btc_next_target_bits(1500000000, 1500000000 + 1209600, 0x1c05a3f4, chain), 0x1c05a3f4);

    u_assert_uint32_eq(btc_next_target_bits(1279008237, 1279297671, 0x1c05a3f4, &btc_chainparams_test), 0x1c0168fd);
    u_assert_uint32_eq(btc_next_target_bits(1279008237, 1279297671, 0x207fffff, &btc_chainparams_regtest), 0x207fffff);

    /* the product needs more than 256 bits */
    btc_chainparams easy = btc_chainparams_regtest;
    easy.pow_no_retargeting = false;
    u_assert_uint32_eq(btc_next_target_bits(0, BTC_DIFFICULTY_TIMESPAN * 2, 0x207fffff, &easy), 0x207fffff);
    u_assert_uint32_eq(btc_next_target_bits(0, BTC_DIFFICULTY_TIMESPAN * 2, 0x20123456, &easy), 0x202468ac);
    u_assert_uint32_eq(btc_next_target_bits(0, BTC_DIFFICULTY_TIMESPAN / 2, 0x207fffff, &easy), 0x203fffff);
    /* all of the target is in the lowest 32 bits */
    u_assert_uint32_eq(btc_next_target_bits(0, BTC_DIFFICULTY_TIMESPAN / 2, 0x03123456, &easy), 0x03091a2b);
    u_assert_uint32_eq(btc_next_target_bits(0, BTC_DIFFICULTY_TIMESPAN * 2, 0x03123456, &easy), 0x032468ac);
    /* and not a target that isn't valid */
    u_assert_uint32_eq(btc_next_target_bits(0, BTC_DIFFICULTY_TIMESPAN, 0xffffffff, chain), 0x1d00ffff);
}

void test_validation_chainwork(void)
{
    uint256 work = {0};
    u_assert_int_eq(btc_chainwork_add(work, 0x1d00ffff), true);
    assert_number(work, "0000000000000000000000000000000000000000000000000000000100010001");
    u_assert_int_eq(btc_chainwork_add(work, 0x1d00ffff), true);
    assert_number(work, "0000000000000000000000000000000000000000000000000000000200020002");

    /* the first 32256 blocks have the lowest difficulty, "getblockheader" of Bitcoin Core knows the sum */
    memset(work, 0, sizeof(work));
    for (int i = 0; i < 32256; i++)
        btc_chainwork_add(work, 0x1d00ffff);
    assert_number(work, "00000000000000000000000000000000000000000000000000007e007e007e00");

    memset(work, 0, sizeof(work));
    u_assert_int_eq(btc_chainwork_add(work, 0x207fffff), true);
    assert_number(work, "0000000000000000000000000000000000000000000000000000000000000002");

    /* the most difficult target is 1 */
    memset(work, 0, sizeof(work));
    u_assert_int_eq(btc_chainwork_add(work, 0x01010000), true);
    assert_number(work, "8000000000000000000000000000000000000000000000000000000000000000");
    u_assert_int_eq(btc_chainwork_add(work, 0x01010000), false); /* too large */
    assert_number(work, "8000000000000000000000000000000000000000000000000000000000000000");
    u_assert_int_eq(btc_chainwork_add(work, 0), false);
    u_assert_int_eq(btc_chainwork_add(work, 0x04923456), false);
    assert_number(work, "8000000000000000000000000000000000000000000000000000000000000000");
}

/* the parameters describe the first block of each chain completely */
void test_validation_proof_of_work(void)
{
    const btc_chainparams* chains[] = {&btc_chainparams_main, &btc_chainparams_test, &btc_chainparams_regtest};
    for (int i = 0; i < 3; i++) {
        btc_block_header header;
        uint256 hash;
        memset(&header, 0, sizeof(header));
        header.version = 1;
        memcpy(header.merkle_root, chains[i]->genesis_merkle_root, sizeof(uint256));
        header.timestamp = chains[i]->genesis_timestamp;
        header.nonce = chains[i]->genesis_nonce;
        header.bits = chains[i]->pow_limit_bits;
        btc_block_header_hash(&header, hash);
        u_assert_mem_eq(hash, chains[i]->genesisblockhash, sizeof(hash));
        u_assert_int_eq(btc_check_proof_of_work(hash, header.bits, chains[i]), true);

        header.nonce++;
        btc_block_header_hash(&header, hash);
        hash[31] |= 0x80;
        u_assert_int_eq(btc_check_proof_of_work(hash, header.bits, chains[i]), false);
    }

    uint256 hash;
    number_from_hex("00000000000404cb000000000000000000000000000000000000000000000000", hash);
    u_assert_int_eq(btc_check_proof_of_work(hash, 0x1b0404cb, &btc_chainparams_main), true); /* equal is enough */
    hash[0] = 1;
    u_assert_int_eq(btc_check_proof_of_work(hash, 0x1b0404cb, &btc_chainparams_main), false);

    /* a header can't choose any target it wants */
    memset(hash, 0, sizeof(hash));
    u_assert_int_eq(btc_check_proof_of_work(hash, 0x1d00ffff, &btc_chainparams_main), true);
    u_assert_int_eq(btc_check_proof_of_work(hash, 0x1d010000, &btc_chainparams_main), false);
    u_assert_int_eq(btc_check_proof_of_work(hash, 0x207fffff, &btc_chainparams_main), false);
    u_assert_int_eq(btc_check_proof_of_work(hash, 0x207fffff, &btc_chainparams_regtest), true);
    u_assert_int_eq(btc_check_proof_of_work(hash, 0x2100ffff, &btc_chainparams_regtest), false);
    u_assert_int_eq(btc_check_proof_of_work(hash, 0x1d80ffff, &btc_chainparams_main), false);
    u_assert_int_eq(btc_check_proof_of_work(hash, 0, &btc_chainparams_main), false);
}

/* the definition, without the tricks to save memory */
static void simple_merkle_root(uint256* level, size_t count, uint256 root)
{
    while (count > 1) {
        if (count % 2) {
            memcpy(level[count], level[count - 1], sizeof(uint256));
            count++;
        }
        for (size_t i = 0; i < count / 2; i++) {
            uint8_t pair[64];
            memcpy(pair, level[2 * i], 32);
            memcpy(pair + 32, level[2 * i + 1], 32);
            btc_hash(pair, sizeof(pair), level[i]);
        }
        count /= 2;
    }
    memcpy(root, level[0], sizeof(uint256));
}

void test_validation_merkle_root(void)
{
    static uint256 hashes[70];
    static uint256 copy[72];
    uint256 root, expected;

    /* block 100000 has 4 transactions */
    static const char* txids[] = {
        "8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87",
        "fff2525b8931402dd09222c50775608f75787bd2b87e56995a7bdd30f79702c4",
        "6359f0868171b1d194cbee1af2f16ea598ae8fad666d9b012c8ed2b79a236ec4",
        "e9a66845e05d5abc0ad04ec80f774a7e585c6e8db975962d069a522137b80c1d"};
    for (int i = 0; i < 4; i++)
        number_from_hex(txids[i], hashes[i]);
    u_assert_int_eq(btc_merkle_root(hashes, 4, root), true);
    assert_number(root, "f3e94742aca4b5ef85488dc37c06c3282295ffec960994b2c0d5ac2a25a95766");

    u_assert_int_eq(btc_merkle_root(hashes, 0, root), false);

    for (size_t count = 1; count <= 70; count++) {
        for (size_t i = 0; i < count; i++)
            btc_hash((const uint8_t*)&i, sizeof(i), hashes[i]);
        memcpy(copy, hashes, count * sizeof(uint256));
        simple_merkle_root(copy, count, expected);
        u_assert_int_eq(btc_merkle_root(hashes, count, root), true);
        u_assert_mem_eq(root, expected, sizeof(root));

        /* CVE-2012-2459: repeating the last transactions gives the same root. size is the size of the
           subtree that has no partner */
        for (size_t size = 1; size < count; size *= 2) {
            if (count % (2 * size) != size || count + size > 70)
                continue;
            for (size_t i = 0; i < count + size; i++) {
                const size_t id = i < count ? i : i - size;
                btc_hash((const uint8_t*)&id, sizeof(id), hashes[i]);
            }
            u_assert_int_eq(btc_merkle_root(hashes, count + size, root), false);
            u_assert_mem_eq(root, expected, sizeof(root));
            break;
        }
    }
}
