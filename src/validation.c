/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/validation.h>

#include <string.h>

#include <btc/hash.h>

#include "crypto_common.h"

/* a number with 256 bits, the lowest 32 bits first */
#define WORDS 8
typedef struct {
    uint32_t word[WORDS];
} number;

static number number_read(const uint256 bytes)
{
    number n;
    for (int i = 0; i < WORDS; i++)
        n.word[i] = read_le32(bytes + 4 * i);
    return n;
}

static void number_write(const number* n, uint256 bytes)
{
    for (int i = 0; i < WORDS; i++)
        write_le32(bytes + 4 * i, n->word[i]);
}

/* returns the carry */
static uint32_t number_add(number* a, const number* b)
{
    uint64_t sum = 0;
    for (int i = 0; i < WORDS; i++) {
        sum += (uint64_t)a->word[i] + b->word[i];
        a->word[i] = (uint32_t)sum;
        sum >>= 32;
    }
    return (uint32_t)sum;
}

static void number_add_small(number* a, uint32_t b)
{
    const number n = {{b}};
    number_add(a, &n);
}

/* returns what didn't fit */
static uint32_t number_multiply(number* a, uint32_t b)
{
    uint64_t product = 0;
    for (int i = 0; i < WORDS; i++) {
        product += (uint64_t)a->word[i] * b;
        a->word[i] = (uint32_t)product;
        product >>= 32;
    }
    return (uint32_t)product;
}

/* high are the bits above the 256 of a, and has to be smaller than b */
static void number_divide_small(number* a, uint32_t high, uint32_t b)
{
    uint64_t rest = high;
    for (int i = WORDS - 1; i >= 0; i--) {
        rest = rest << 32 | a->word[i];
        a->word[i] = (uint32_t)(rest / b);
        rest %= b;
    }
}

static int number_compare(const number* a, const number* b)
{
    for (int i = WORDS - 1; i >= 0; i--) {
        if (a->word[i] != b->word[i])
            return a->word[i] < b->word[i] ? -1 : 1;
    }
    return 0;
}

/* a / b bit by bit, like on paper. b must not be zero */
static number number_divide(const number* a, const number* b)
{
    number quotient = {{0}};
    number rest = {{0}};
    for (int bit = 256 - 1; bit >= 0; bit--) {
        /* move the next bit of a into the rest */
        const uint32_t carry = number_multiply(&rest, 2);
        rest.word[0] |= (a->word[bit / 32] >> (bit % 32)) & 1;
        if (carry || number_compare(&rest, b) >= 0) {
            int64_t difference = 0;
            for (int i = 0; i < WORDS; i++) {
                difference += (int64_t)rest.word[i] - b->word[i];
                rest.word[i] = (uint32_t)difference;
                difference = difference < 0 ? -1 : 0;
            }
            quotient.word[bit / 32] |= 1U << (bit % 32);
        }
    }
    return quotient;
}

/* The highest byte of the compact form is the size of the number in bytes, the other three are its first bytes.
   The highest bit of them is a sign, so 0x80 needs an additional zero: 0x03008000 is wrong, 0x04008000 not */
bool btc_target_from_bits(uint32_t bits, uint256 target_out)
{
    const int size = (int)(bits >> 24);
    const uint32_t first = bits & 0x007fffff;
    bool any = false;

    memset(target_out, 0, sizeof(uint256));
    if (bits & 0x00800000)
        return false;
    for (int i = 0; i < 3; i++) {
        const uint8_t byte = (uint8_t)(first >> (8 * i));
        const int position = size - 3 + i;
        if (byte == 0 || position < 0) /* positions below 0 are cut off */
            continue;
        if (position >= (int)sizeof(uint256)) {
            memset(target_out, 0, sizeof(uint256));
            return false;
        }
        target_out[position] = byte;
        any = true;
    }
    return any;
}

uint32_t btc_target_to_bits(const uint256 target)
{
    int size = (int)sizeof(uint256);
    while (size > 0 && target[size - 1] == 0)
        size--;

    uint32_t first = 0;
    for (int i = 1; i <= 3; i++)
        first = first << 8 | (size >= i ? target[size - i] : 0);
    if (first & 0x00800000) { /* this would be the sign */
        first >>= 8;
        size++;
    }
    return (uint32_t)size << 24 | first;
}

int btc_target_compare(const uint256 a, const uint256 b)
{
    const number number_a = number_read(a);
    const number number_b = number_read(b);
    return number_compare(&number_a, &number_b);
}

bool btc_check_proof_of_work(const uint256 hash, uint32_t bits, const btc_chainparams* chainparams)
{
    uint256 target;
    uint256 limit;
    return btc_target_from_bits(bits, target) && btc_target_from_bits(chainparams->pow_limit_bits, limit) &&
           btc_target_compare(target, limit) <= 0 && btc_target_compare(hash, target) <= 0;
}

bool btc_chainwork_add(uint256 work, uint32_t bits)
{
    uint256 target;
    if (!btc_target_from_bits(bits, target))
        return false;

    /* 2^256 / (target + 1) doesn't fit into 256 bits, but it is the same as ~target / (target + 1) + 1.
       target + 1 can't overflow, because not more than 23 bits of a target are set */
    number divisor = number_read(target);
    number inverse;
    for (int i = 0; i < WORDS; i++)
        inverse.word[i] = ~divisor.word[i];
    number_add_small(&divisor, 1);
    number block_work = number_divide(&inverse, &divisor);
    number_add_small(&block_work, 1);

    number sum = number_read(work);
    if (number_add(&sum, &block_work) != 0)
        return false;
    number_write(&sum, work);
    return true;
}

uint32_t btc_next_target_bits(uint32_t first_time, uint32_t last_time, uint32_t bits, const btc_chainparams* chainparams)
{
    if (chainparams->pow_no_retargeting)
        return bits;

    /* at most 4 times easier or more difficult */
    int64_t timespan = (int64_t)last_time - first_time;
    if (timespan < BTC_DIFFICULTY_TIMESPAN / 4)
        timespan = BTC_DIFFICULTY_TIMESPAN / 4;
    if (timespan > BTC_DIFFICULTY_TIMESPAN * 4)
        timespan = BTC_DIFFICULTY_TIMESPAN * 4;

    uint256 target;
    uint256 limit;
    if (!btc_target_from_bits(bits, target) || !btc_target_from_bits(chainparams->pow_limit_bits, limit))
        return chainparams->pow_limit_bits;
    number n = number_read(target);
    const uint32_t high = number_multiply(&n, (uint32_t)timespan);
    if (high >= BTC_DIFFICULTY_TIMESPAN)
        return chainparams->pow_limit_bits; /* the result has more than 256 bits */
    number_divide_small(&n, high, BTC_DIFFICULTY_TIMESPAN);
    number_write(&n, target);
    return btc_target_compare(target, limit) > 0 ? chainparams->pow_limit_bits : btc_target_to_bits(target);
}

bool btc_merkle_root(uint256* hashes, size_t count, uint256 root_out)
{
    bool unique = true;
    if (count == 0)
        return false;

    while (count > 1) {
        /* the result of each pair moves to the front, the last one is paired with itself if necessary */
        for (size_t i = 0; i < count; i += 2) {
            uint8_t pair[2 * BTC_HASH_LENGTH];
            const size_t other = i + 1 < count ? i + 1 : i;
            if (other != i && memcmp(hashes[i], hashes[other], BTC_HASH_LENGTH) == 0)
                unique = false;
            memcpy(pair, hashes[i], BTC_HASH_LENGTH);
            memcpy(pair + BTC_HASH_LENGTH, hashes[other], BTC_HASH_LENGTH);
            btc_hash(pair, sizeof(pair), hashes[i / 2]);
        }
        count = (count + 1) / 2;
    }
    memcpy(root_out, hashes[0], BTC_HASH_LENGTH);
    return unique;
}
