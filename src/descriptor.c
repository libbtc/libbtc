/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/descriptor.h>

#include <string.h>

#include <btc/memory.h>

#define CHECKSUM_LENGTH 8

/* One step of the checksum in BIP380, a BCH code with 5 bits per symbol */
static uint64_t checksum_add(uint64_t checksum, unsigned int symbol)
{
    static const uint64_t generator[5] = {0xf5dee51989, 0xa9fdca3312, 0x1bab10e32d, 0x3706b1677a, 0x644d626ffd};
    const unsigned int top = (unsigned int)(checksum >> 35);
    checksum = (checksum & 0x7ffffffff) << 5 ^ symbol;
    for (size_t i = 0; i < 5; i++)
        if (top >> i & 1)
            checksum ^= generator[i];
    return checksum;
}

/* Returns the number of characters that were used: less than len if the next one isn't allowed. Then there is no result */
static size_t calculate_checksum(const char* text, size_t len, char checksum_out[CHECKSUM_LENGTH])
{
    /* three groups with 32 characters each */
    static const char input_chars[] = "0123456789()[],'/*abcdefgh@:$%{}"
                                      "IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
                                      "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
    static const char output_chars[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    uint64_t checksum = 1;
    unsigned int groups = 0;

    for (size_t i = 0; i < len; i++) {
        const char* found = text[i] ? strchr(input_chars, text[i]) : NULL;
        if (!found)
            return i;
        /* The position in the group is a symbol. The groups of three characters are another one */
        const unsigned int position = (unsigned int)(found - input_chars);
        checksum = checksum_add(checksum, position % 32);
        groups = groups * 3 + position / 32;
        if (i % 3 == 2) {
            checksum = checksum_add(checksum, groups);
            groups = 0;
        }
    }
    if (len % 3 != 0)
        checksum = checksum_add(checksum, groups);
    for (size_t i = 0; i < CHECKSUM_LENGTH; i++)
        checksum = checksum_add(checksum, 0);
    checksum ^= 1;

    for (size_t i = 0; i < CHECKSUM_LENGTH; i++)
        checksum_out[i] = output_chars[checksum >> (5 * (CHECKSUM_LENGTH - 1 - i)) & 31];
    return len;
}

btc_error btc_descriptor_add_checksum(const char* text, char** text_out)
{
    char checksum[CHECKSUM_LENGTH];
    if (!text_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *text_out = NULL;
    if (!text)
        return BTC_ERR_INVALID_ARGUMENT;

    const size_t len = strlen(text);
    if (len == 0 || strchr(text, '#') || calculate_checksum(text, len, checksum) != len)
        return BTC_ERR_INVALID_DATA;
    char* result = btc_malloc(len + 1 + CHECKSUM_LENGTH + 1);
    memcpy(result, text, len);
    result[len] = '#';
    memcpy(result + len + 1, checksum, CHECKSUM_LENGTH);
    result[len + 1 + CHECKSUM_LENGTH] = 0;
    *text_out = result;
    return BTC_OK;
}
