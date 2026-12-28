/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/descriptor.h>

#include <btc/memory.h>

#include "alloc_count.h"
#include "descriptor_vectors.h"
#include "utest.h"

#define ARRAYLEN(array) (sizeof(array) / sizeof((array)[0]))

/* the 95 printable characters of ASCII, all of them are allowed */
#define ALL_CHARACTERS " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"

/* Copies the checksum of the text without one, or an empty string if there was an error */
static void get_checksum(const char* text, char checksum_out[9])
{
    char* result = NULL;
    checksum_out[0] = 0;
    if (btc_descriptor_add_checksum(text, &result) == BTC_OK && strlen(result) == strlen(text) + 9 &&
        memcmp(result, text, strlen(text)) == 0 && result[strlen(text)] == '#')
        memcpy(checksum_out, result + strlen(text) + 1, 9);
    btc_free(result);
}

void test_descriptor_checksum(void)
{
    /* from BIP380, the tests of Bitcoin Core, and calculated with the Python code in BIP380: all characters except
       for #, and one to three characters, because every third one is special */
    static const struct {
        const char* text;
        const char* checksum;
    } vectors[] = {
        {"raw(deadbeef)", "89f8spxm"},
        {" !\"$%&'()*+,-./0123456789:;<=>\?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~", "0q8en7me"},
        {"0", "xvgvxlhq"},
        {"0I", "ykg9q9vh"},
        {"0Ii", "r5256sks"},
    };
    char checksum[9];
    for (size_t i = 0; i < ARRAYLEN(vectors); i++) {
        get_checksum(vectors[i].text, checksum);
        u_assert_str_eq(checksum, vectors[i].checksum);
    }

    /* the few vectors of Bitcoin Core that have a checksum */
    int count = 0;
    for (size_t i = 0; i < ARRAYLEN(descriptor_vectors); i++) {
        const char* end = strchr(descriptor_vectors[i].text, '#');
        if (!end)
            continue;
        char* text = btc_calloc(1, strlen(descriptor_vectors[i].text) + 1);
        memcpy(text, descriptor_vectors[i].text, (size_t)(end - descriptor_vectors[i].text));
        get_checksum(text, checksum);
        btc_free(text);
        u_assert_str_eq(checksum, end + 1);
        count++;
    }
    u_assert_int_eq(count, 2);
}

/* every wrong character has to be found, also every wrong pair of neighbours */
void test_descriptor_checksum_errors(void)
{
    static const char text[] = "wpkh([d34db33f/84h/0h/0h]xpub/<0;1>/*)";
    static const char all[] = ALL_CHARACTERS;
    char expected[9], checksum[9], changed[sizeof(text)];
    u_assert_int_eq(strlen(all), 95);
    get_checksum(text, expected);
    u_assert_int_eq(strlen(expected), 8);
    for (size_t i = 0; i < strlen(text); i++) {
        for (size_t j = 0; j < strlen(all); j++) {
            memcpy(changed, text, sizeof(text));
            changed[i] = all[j];
            get_checksum(changed, checksum);
            if (all[j] == '#') {
                u_assert_str_eq(checksum, "");
            } else {
                u_assert_int_eq(strlen(checksum), 8);
                u_assert_int_eq(strcmp(checksum, expected) == 0, all[j] == text[i]);
            }
        }
        memcpy(changed, text, sizeof(text));
        if (i > 0 && text[i] != text[i - 1]) {
            changed[i] = text[i - 1];
            changed[i - 1] = text[i];
            get_checksum(changed, checksum);
            u_assert_int_eq(strlen(checksum), 8);
            u_assert_str_not_eq(checksum, expected);
        }
    }

    /* bytes that no descriptor can have, at the beginning, in the middle and at the end */
    for (int c = 1; c < 256; c++) {
        for (int position = 0; position < 3; position++) {
            char short_text[] = "abc";
            char* result = (char*)short_text;
            short_text[position] = (char)c;
            const bool allowed = c >= 0x20 && c <= 0x7e && c != '#';
            u_assert_int_eq(btc_descriptor_add_checksum(short_text, &result), allowed ? BTC_OK : BTC_ERR_INVALID_DATA);
            u_assert_int_eq(result != NULL, allowed);
            btc_free(result);
        }
    }

    char* result = (char*)text;
    u_assert_int_eq(btc_descriptor_add_checksum("", &result), BTC_ERR_INVALID_DATA);
    u_assert_is_null(result);
    result = (char*)text;
    u_assert_int_eq(btc_descriptor_add_checksum("raw(deadbeef)#89f8spxm", &result), BTC_ERR_INVALID_DATA);
    u_assert_is_null(result);
    result = (char*)text;
    u_assert_int_eq(btc_descriptor_add_checksum(NULL, &result), BTC_ERR_INVALID_ARGUMENT);
    u_assert_is_null(result);
    u_assert_int_eq(btc_descriptor_add_checksum(text, NULL), BTC_ERR_INVALID_ARGUMENT);
}
