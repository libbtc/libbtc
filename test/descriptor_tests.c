/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/descriptor.h>

#include <stdlib.h>

#include <btc/address.h>
#include <btc/bip32.h>
#include <btc/bip39.h>
#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/ripemd160.h>
#include <btc/script.h>
#include <btc/taproot.h>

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

#define PUBKEY "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600"
#define UNCOMPRESSED "04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235"
#define XONLY "a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"
#define WIF "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1"
#define UNCOMPRESSED_WIF "5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss"
#define XPUB "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB"
#define XPRV "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U"
#define TESTNET_ADDRESS "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"

/* Reads a descriptor. The vectors have no checksum, so it is added here. NULL after an error */
static btc_descriptor* parse_for(const char* text, const btc_chainparams* chain, btc_error* error_out, size_t* position_out)
{
    btc_descriptor* descriptor = NULL;
    char* complete = NULL;
    if (strchr(text, '#')) {
        *error_out = btc_descriptor_from_text(text, chain, &descriptor, position_out);
        return descriptor;
    }
    *error_out = btc_descriptor_add_checksum(text, &complete);
    if (!*error_out)
        *error_out = btc_descriptor_from_text(complete, chain, &descriptor, position_out);
    btc_free(complete);
    return descriptor;
}

static btc_descriptor* parse(const char* text, btc_error* error_out)
{
    return parse_for(text, &btc_chainparams_main, error_out, NULL);
}

static btc_error parse_error(const char* text)
{
    btc_error error;
    btc_descriptor* descriptor = parse(text, &error);
    if ((descriptor == NULL) != (error != BTC_OK))
        return (btc_error)-1;
    btc_descriptor_free(descriptor);
    return error;
}

/* the script as hexadecimal text, to be freed. After an error, it is an empty text */
static char* script_hex(const btc_descriptor* descriptor, size_t path, uint32_t index, btc_error* error_out)
{
    cstring* script = cstr_new("old");
    *error_out = btc_descriptor_get_script(descriptor, path, index, script);
    char* hex = btc_calloc(1, 2 * script->len + 1);
    utils_bin_to_hex((const unsigned char*)script->str, script->len, hex);
    cstr_free(script, true);
    return hex;
}

/* returns false if the vector failed */
static bool check_scripts(const struct descriptor_vector* v, const char* text)
{
    btc_error error;
    btc_descriptor* descriptor = parse(text, &error);
    bool ok = descriptor != NULL;
    ok = ok && btc_descriptor_is_range(descriptor) == (strchr(text, '*') != NULL);
    ok = ok && btc_descriptor_get_path_count(descriptor) == (strchr(text, '<') ? 2 : 1);
    ok = ok && btc_descriptor_has_private_key(descriptor) == (strstr(text, "xprv") || strstr(text, "(L") || strstr(text, "(K") || strstr(text, "]L") || strstr(text, ",K") || strstr(text, ",L"));
    for (int i = 0; ok && i < v->script_count; i++) {
        char* hex = script_hex(descriptor, 0, (uint32_t)i, &error);
        if (v->needs_private_key)
            ok = error == BTC_ERR_NO_KEY && strlen(hex) == 0;
        else
            ok = error == BTC_OK && strcmp(hex, v->scripts[i]) == 0;
        btc_free(hex);
    }
    btc_descriptor_free(descriptor);
    if (!ok)
        printf("%s: %s\n", v->source, text);
    return ok;
}

void test_descriptor_vectors(void)
{
    alloc_count_start();
    size_t with_scripts = 0;
    for (size_t i = 0; i < ARRAYLEN(descriptor_vectors); i++) {
        const struct descriptor_vector* v = &descriptor_vectors[i];
        u_assert_int_eq(check_scripts(v, v->text), true);
        with_scripts += v->script_count > 0;
        /* both marks for hardened steps mean the same */
        if (strchr(v->text, '\'') && !strchr(v->text, '#')) {
            char* text = btc_calloc(1, strlen(v->text) + 1);
            memcpy(text, v->text, strlen(v->text));
            for (char* c = text; *c; c++)
                if (*c == '\'')
                    *c = 'h';
            const bool ok = check_scripts(v, text);
            btc_free(text);
            u_assert_int_eq(ok, true);
        }
    }
    u_assert_int_eq(with_scripts, 115);

    /* <a;b> is the same as two descriptors */
    for (size_t i = 0; i < ARRAYLEN(descriptor_paths_vectors); i++) {
        const struct descriptor_paths_vector* v = &descriptor_paths_vectors[i];
        btc_error error, single_error;
        btc_descriptor* descriptor = parse(v->text, &error);
        u_assert_int_eq(error, BTC_OK);
        for (size_t path = 0; path < 2; path++) {
            btc_descriptor* single = parse(v->paths[path], &error);
            u_assert_int_eq(error, BTC_OK);
            for (uint32_t index = 0; index < (btc_descriptor_is_range(single) ? 3 : 1); index++) {
                char* hex = script_hex(descriptor, path, index, &error);
                char* single_hex = script_hex(single, 0, index, &single_error);
                u_assert_int_eq(error, single_error);
                u_assert_int_eq(error == BTC_OK || error == BTC_ERR_NO_KEY, true);
                u_assert_str_eq(hex, single_hex);
                btc_free(hex);
                btc_free(single_hex);
            }
            btc_descriptor_free(single);
        }
        btc_descriptor_free(descriptor);
    }

    for (size_t i = 0; i < ARRAYLEN(descriptor_over_limit_vectors); i++)
        u_assert_int_eq(parse_error(descriptor_over_limit_vectors[i].text), BTC_ERR_UNSUPPORTED_SCRIPT);
    for (size_t i = 0; i < ARRAYLEN(descriptor_uncompressed_vectors); i++)
        u_assert_int_eq(parse_error(descriptor_uncompressed_vectors[i].text), BTC_ERR_INVALID_KEY);
    for (size_t i = 0; i < ARRAYLEN(descriptor_invalid_vectors); i++) {
        const btc_error error = parse_error(descriptor_invalid_vectors[i].text);
        if (error <= BTC_OK)
            printf("%s\n", descriptor_invalid_vectors[i].text);
        u_assert_int_eq(error > BTC_OK, true);
    }
    u_assert_int_eq(alloc_count_in_use(), 0);
    alloc_count_stop();
}

/* no part of a descriptor from the beginning is one itself */
void test_descriptor_incomplete(void)
{
    for (size_t i = 0; i < ARRAYLEN(descriptor_vectors); i += 9) {
        const char* text = descriptor_vectors[i].text;
        char* part = btc_calloc(1, strlen(text) + 1);
        for (size_t len = 1; len < strlen(text) && text[len - 1] != '#'; len++) {
            if (text[len] == '#')
                break;
            memcpy(part, text, len);
            part[len] = 0;
            u_assert_int_eq(parse_error(part) > BTC_OK, true);
        }
        btc_free(part);
    }
}

void test_descriptor_position(void)
{
    /* the mistake is where the second part begins */
    static const struct {
        const char* before;
        const char* after;
        btc_error error;
    } vectors[] = {
        {"", "()", BTC_ERR_INVALID_DATA},
        {"", " pk(" PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"", "PK(" PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"", "pk[" PUBKEY "]", BTC_ERR_INVALID_DATA},
        {"", "combo(" PUBKEY ")", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"", "rawtr(" PUBKEY ")", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"wsh(", "or_d(pk(" PUBKEY "),older(10))", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"wsh(", "v:pk(" PUBKEY "))", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"tr(", "musig(" PUBKEY "," PUBKEY "))", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"wsh(", "wpkh(" PUBKEY "))", BTC_ERR_INVALID_DATA},
        {"sh(", "sh(pk(" PUBKEY ")))", BTC_ERR_INVALID_DATA},
        {"wsh(", "sh(pk(" PUBKEY ")))", BTC_ERR_INVALID_DATA},
        {"sh(wsh(", "wsh(pk(" PUBKEY "))))", BTC_ERR_INVALID_DATA},
        {"sh(", "tr(" XONLY "))", BTC_ERR_INVALID_DATA},
        {"sh(", PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"pk(" PUBKEY, "", BTC_ERR_INVALID_DATA},
        {"pk(" PUBKEY, "/0)", BTC_ERR_INVALID_DATA},
        {"pk(" PUBKEY, "," PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"pk(" PUBKEY ")", ")", BTC_ERR_INVALID_DATA},
        {"sh(wsh(pk(" PUBKEY "))", "", BTC_ERR_INVALID_DATA},
        {"sh(wsh(pk(" PUBKEY ")))", ")", BTC_ERR_INVALID_DATA},
        {"wpkh(" PUBKEY ")", " ", BTC_ERR_INVALID_DATA},
        /* keys */
        {"pk(", ")", BTC_ERR_INVALID_DATA},
        {"pk(", " " PUBKEY ")", BTC_ERR_INVALID_KEY},
        {"pk(", XONLY ")", BTC_ERR_INVALID_KEY},
        {"pk(", "0" PUBKEY ")", BTC_ERR_INVALID_KEY},
        {"pk(", "05a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)", BTC_ERR_INVALID_KEY},
        {"tr(", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)", BTC_ERR_INVALID_KEY},
        {"tr(", UNCOMPRESSED ")", BTC_ERR_INVALID_KEY},
        {"sh(wpkh(", UNCOMPRESSED "))", BTC_ERR_INVALID_KEY},
        {"wsh(pkh(", UNCOMPRESSED "))", BTC_ERR_INVALID_KEY},
        {"pkh(", UNCOMPRESSED "00)", BTC_ERR_INVALID_KEY},
        {"pkh([d34db33f]", UNCOMPRESSED_WIF ")", BTC_ERR_INVALID_KEY},
        {"pkh(" WIF, "/0)", BTC_ERR_INVALID_DATA},
        {"pkh(", XPUB "1)", BTC_ERR_INVALID_KEY},
        {"pkh(", "xpub/0)", BTC_ERR_INVALID_KEY},
        /* origin */
        {"pk([", "d34db33)" PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"pk([", "d34db33g]" PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"pk([d34db33f", "0]" PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"pk([d34db33f/", "]" PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"pk([d34db33f/", "m/0]" PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"pk([d34db33f/", "*]" PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"pk([d34db33f/0", "H]" PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"pk([d34db33f/0h", "'/1]" PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"pk([d34db33f]", "[d34db33f]" PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"pk([d34db33f]", ")", BTC_ERR_INVALID_DATA},
        /* paths */
        {"pk(" XPUB "/", ")", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/", "/0)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/0", "p)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/0", "H/1)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/", "h)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/", "-1)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/", " 1)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/", "2147483648)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/", "4294967296)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/", "18446744073709551616)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/*", "/0)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/*h", "h)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/*", "H)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/<0;", "0>/*)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/<0h;", "0'>/*)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/<0;1", ")", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/<0", ">/*)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/<", "*;1>)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/<0;1", ";2>/*)", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"pk(" XPUB "/<0;1>/<", "0;1>)", BTC_ERR_INVALID_DATA},
        {"pk(" XPUB "/<0;1>", "0)", BTC_ERR_INVALID_DATA},
        /* the limits, together with the origin */
        {"pk(" XPUB "/1/2/3/4/5/6/7/8/", "*)", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"pk([d34db33f/1/2/3/4]" XPUB "/5/6/7/8/", "9)", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"pk([d34db33f/1/2/3/4/5/6/7/8/", "9]" PUBKEY ")", BTC_ERR_UNSUPPORTED_SCRIPT},
        /* network */
        {"addr(", TESTNET_ADDRESS ")", BTC_ERR_WRONG_NETWORK},
        {"wpkh(", "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA)", BTC_ERR_WRONG_NETWORK},
        {"wpkh([d34db33f/84h/1h/0h]", "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B/0)", BTC_ERR_WRONG_NETWORK},
        /* addr and raw */
        {"addr(", ")", BTC_ERR_INVALID_ADDRESS},
        {"addr(", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyv)", BTC_ERR_INVALID_ADDRESS},
        {"addr(", XPUB XPUB ")", BTC_ERR_INVALID_ADDRESS},
        {"sh(", "addr(" TESTNET_ADDRESS "))", BTC_ERR_INVALID_DATA},
        {"raw(", ")", BTC_ERR_INVALID_DATA},
        {"raw(", "abc)", BTC_ERR_INVALID_DATA},
        {"raw(ab", " cd)", BTC_ERR_INVALID_DATA},
        {"raw(ab", "xy)", BTC_ERR_INVALID_DATA},
        {"wsh(", "raw(ab))", BTC_ERR_INVALID_DATA},
        /* several keys */
        {"multi(", ")", BTC_ERR_INVALID_DATA},
        {"multi(", XPUB ")", BTC_ERR_INVALID_DATA},
        {"multi(", "0," PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"multi(", "2," PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"multi(", "257," PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"multi(", "4294967297," PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"multi(", "1)", BTC_ERR_INVALID_DATA},
        {"multi(1", "h," PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"multi(1,", ")", BTC_ERR_INVALID_DATA},
        {"multi(1,", " " PUBKEY ")", BTC_ERR_INVALID_KEY},
        {"multi(1," PUBKEY ",", ")", BTC_ERR_INVALID_DATA},
        {"multi(1," PUBKEY, "", BTC_ERR_INVALID_DATA},
        {"multi(1," PUBKEY "," PUBKEY "," PUBKEY ",", PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"sortedmulti(1," PUBKEY "," PUBKEY "," PUBKEY ",", PUBKEY ")", BTC_ERR_INVALID_DATA},
        {"wsh(multi(1," PUBKEY ")", "", BTC_ERR_INVALID_DATA},
        {"wsh(multi(1," PUBKEY ",", UNCOMPRESSED "))", BTC_ERR_INVALID_KEY},
        {"wsh(", "multi_a(1," PUBKEY "))", BTC_ERR_INVALID_DATA},
        {"wsh(", "sortedmulti_a(1," PUBKEY "))", BTC_ERR_INVALID_DATA},
        {"tr(", "multi(1," PUBKEY "))", BTC_ERR_INVALID_KEY},
        {"wsh(multi(1," XPUB "/<0;1>/*,", "musig(" PUBKEY ")))", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"wsh(", "thresh", BTC_ERR_INVALID_DATA},
        /* trees */
        {"tr(" XONLY ",", ")", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",", XONLY ")", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",", " pk(" XONLY "))", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",", "wpkh(" PUBKEY "))", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",", "multi(1," PUBKEY "))", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",", "sortedmulti(1," PUBKEY "))", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",", "sh(pk(" PUBKEY ")))", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",", "tr(" XONLY "))", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",", "and_v(v:pk(" XONLY "),older(1)))", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"tr(" XONLY ",pk(", UNCOMPRESSED "))", BTC_ERR_INVALID_KEY},
        {"tr(" XONLY ",pk(", "musig(" XONLY ")))", BTC_ERR_UNSUPPORTED_SCRIPT},
        {"tr(" XONLY ",pk(" XONLY ")", "", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",pk(" XONLY ")", ",pk(" XONLY "))", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",pk(" XONLY ")", "})", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",{", "})", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",{pk(" XONLY ")", "})", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",{pk(" XONLY "),", "})", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",{pk(" XONLY "),pk(" XONLY ")", ")", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",{pk(" XONLY "),pk(" XONLY ")", ",pk(" XONLY ")})", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",{pk(" XONLY "),pk(" XONLY ")}", "})", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",{{pk(" XONLY "),pk(" XONLY ")}", "})", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",{pk(" XONLY "),{pk(" XONLY "),pk(" XONLY ")}", ")", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",multi_a(", "0," XONLY "))", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",multi_a(", "2," XONLY "))", BTC_ERR_INVALID_DATA},
        {"tr(" XONLY ",{{{{{{{{{{{{{{", "{pk(" XONLY ")", BTC_ERR_UNSUPPORTED_SCRIPT},
    };
    for (size_t i = 0; i < ARRAYLEN(vectors); i++) {
        char text[1000];
        size_t position = 9999;
        btc_error error;
        snprintf(text, sizeof(text), "%s%s", vectors[i].before, vectors[i].after);
        btc_descriptor* descriptor = parse_for(text, &btc_chainparams_main, &error, &position);
        u_assert_is_null(descriptor);
        u_assert_int_eq(error, vectors[i].error);
        u_assert_int_eq(position, strlen(vectors[i].before));
    }

    /* the checksum */
    static const struct {
        const char* text;
        btc_error error;
        size_t position;
    } checksums[] = {
        /* from BIP380 */
        {"raw(deadbeef)#89f8spxm", BTC_OK, 0},
        {"raw(deadbeef)", BTC_ERR_MISSING_CHECKSUM, 13},
        {"raw(deadbeef)#", BTC_ERR_WRONG_CHECKSUM, 14},
        {"raw(deadbeef)#89f8spxmx", BTC_ERR_WRONG_CHECKSUM, 14},
        {"raw(deadbeef)#89f8spx", BTC_ERR_WRONG_CHECKSUM, 14},
        {"raw(deedbeef)#89f8spxm", BTC_ERR_WRONG_CHECKSUM, 14},
        {"raw(deedbeef)##9f8spxm", BTC_ERR_WRONG_CHECKSUM, 14},
        {"raw(\xc3\x9c)#00000000", BTC_ERR_INVALID_DATA, 4},
        /* more */
        {"raw(deadbeef)#89F8SPXM", BTC_ERR_WRONG_CHECKSUM, 14},
        {"raw(deadbeef)#99f8spxm", BTC_ERR_WRONG_CHECKSUM, 14},
        {"raw(deadbeef)#89f8spxq", BTC_ERR_WRONG_CHECKSUM, 14},
        {"raw(deadbeef)#89f8spxm\n", BTC_ERR_WRONG_CHECKSUM, 14},
        {"raw(deadbeef)\n", BTC_ERR_INVALID_DATA, 13},
        {"#", BTC_ERR_WRONG_CHECKSUM, 1},
        {"", BTC_ERR_MISSING_CHECKSUM, 0},
    };
    for (size_t i = 0; i < ARRAYLEN(checksums); i++) {
        btc_descriptor* descriptor = (btc_descriptor*)&i;
        size_t position = 9999;
        u_assert_int_eq(btc_descriptor_from_text(checksums[i].text, &btc_chainparams_main, &descriptor, &position), checksums[i].error);
        u_assert_int_eq(position, checksums[i].position);
        u_assert_int_eq(descriptor != NULL, checksums[i].error == BTC_OK);
        btc_descriptor_free(descriptor);
    }
}

/* the address at an index, an empty text after an error */
static const char* get_address(const char* text, const btc_chainparams* chain, size_t path, uint32_t index)
{
    static char address[BTC_ADDRESS_MAX_SIZE];
    btc_error error;
    btc_descriptor* descriptor = parse_for(text, chain, &error, NULL);
    address[0] = 'x';
    if (descriptor)
        error = btc_descriptor_get_address(descriptor, path, index, address, sizeof(address));
    btc_descriptor_free(descriptor);
    if (error && address[0])
        return "not empty";
    return address;
}

void test_descriptor_addresses(void)
{
    /* the words in BIP49, BIP84 and BIP86 */
    btc_hdnode master;
    char xprv[128], tprv[128], text[300];
    u_assert_int_eq(btc_hdnode_from_mnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", NULL, &master), BTC_OK);
    u_assert_int_eq(btc_hdnode_serialize_private(&master, &btc_chainparams_main, xprv, sizeof(xprv)), true);
    u_assert_int_eq(btc_hdnode_serialize_private(&master, &btc_chainparams_test, tprv, sizeof(tprv)), true);

    snprintf(text, sizeof(text), "wpkh(%s/84h/0h/0h/<0;1>/*)", xprv);
    u_assert_str_eq(get_address(text, &btc_chainparams_main, 0, 0), "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    u_assert_str_eq(get_address(text, &btc_chainparams_main, 0, 1), "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");
    u_assert_str_eq(get_address(text, &btc_chainparams_main, 1, 0), "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el");
    snprintf(text, sizeof(text), "tr(%s/86h/0h/0h/<0;1>/*)", xprv);
    u_assert_str_eq(get_address(text, &btc_chainparams_main, 0, 0), "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr");
    u_assert_str_eq(get_address(text, &btc_chainparams_main, 0, 1), "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh");
    u_assert_str_eq(get_address(text, &btc_chainparams_main, 1, 0), "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7");
    snprintf(text, sizeof(text), "sh(wpkh(%s/49h/1h/0h/<0;1>/*))", tprv);
    u_assert_str_eq(get_address(text, &btc_chainparams_test, 0, 0), "2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2");
    u_assert_str_eq(get_address(text, &btc_chainparams_regtest, 0, 0), "2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2");
    snprintf(text, sizeof(text), "wpkh(%s/0)", tprv);
    u_assert_int_eq(strncmp(get_address(text, &btc_chainparams_test, 0, 0), "tb1q", 4), 0);
    u_assert_int_eq(strncmp(get_address(text, &btc_chainparams_regtest, 0, 0), "bcrt1q", 6), 0);

    /* addresses of all types */
    static const char* const addresses[] = {"1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "3PUNyaW7M55oKWJ3kDukwk9bsKvryra15j", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"};
    for (size_t i = 0; i < ARRAYLEN(addresses); i++) {
        snprintf(text, sizeof(text), "addr(%s)", addresses[i]);
        u_assert_str_eq(get_address(text, &btc_chainparams_main, 0, 0), addresses[i]);
    }
    u_assert_str_eq(get_address("raw(0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2)", &btc_chainparams_main, 0, 0), "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
}

void test_descriptor_index(void)
{
    char address[BTC_ADDRESS_MAX_SIZE], expected[BTC_ADDRESS_MAX_SIZE], text[300];
    btc_hdnode master, node;
    btc_error error;

    /* the largest index, hardened or not, compared with the functions of bip32.h */
    static const struct {
        const char* text;
        const char* path;
        uint32_t index;
    } paths[] = {
        {"wpkh(" XPRV "/*)", "m/2147483647", 0x7fffffff},
        {"wpkh(" XPRV "/*h)", "m/2147483647h", 0x7fffffff},
        {"wpkh(" XPUB "/*)", "m/2147483647", 0x7fffffff},
        {"wpkh(" XPRV "/*')", "m/0h", 0},
        {"wpkh(" XPRV "/2147483647h/007/*)", "m/2147483647h/7/5", 5},
        {"wpkh([d34db33f/1/2/3/4]" XPUB "/5/6/7/*)", "m/5/6/7/8", 8},
        {"wpkh([d34db33f/1/2/3/4]" XPUB "/5/6/7/8)", "m/5/6/7/8", 0},
        {"wpkh(" XPUB "/1/2/3/4/5/6/7/*)", "m/1/2/3/4/5/6/7/1", 1},
        {"wpkh(" XPUB ")", "m/", 0},
    };
    u_assert_int_eq(btc_hdnode_deserialize(XPRV, &btc_chainparams_main, &master), true);
    for (size_t i = 0; i < ARRAYLEN(paths); i++) {
        btc_pubkey pubkey = {.compressed = true};
        u_assert_int_eq(btc_hdnode_derive(&master, paths[i].path, &node), BTC_OK);
        memcpy(pubkey.pubkey, node.public_key, sizeof(node.public_key));
        u_assert_int_eq(btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2WPKH, &btc_chainparams_main, expected, sizeof(expected)), BTC_OK);
        u_assert_str_eq(get_address(paths[i].text, &btc_chainparams_main, 0, paths[i].index), expected);
    }

    btc_descriptor* range = parse("wpkh(" XPUB "/<0;1>/*)", &error);
    btc_descriptor* paths_only = parse("wpkh(" XPUB "/<0;1>)", &error);
    btc_descriptor* single = parse("wpkh(" XPUB "/0)", &error);
    btc_descriptor* raw = parse("raw(6a)", &error);
    btc_descriptor* hardened = parse("wpkh(" XPUB "/*h)", &error);
    cstring* script = cstr_new("old");
    static const struct {
        int which;
        size_t path;
        uint32_t index;
        btc_error error;
    } calls[] = {
        {0, 0, 0x7fffffff, BTC_OK},
        {0, 1, 0x7fffffff, BTC_OK},
        {0, 2, 0, BTC_ERR_INVALID_ARGUMENT},
        {0, SIZE_MAX, 0, BTC_ERR_INVALID_ARGUMENT},
        {0, 0, 0x80000000, BTC_ERR_INVALID_ARGUMENT},
        {0, 0, 0xffffffff, BTC_ERR_INVALID_ARGUMENT},
        {1, 1, 0, BTC_OK},
        {1, 0, 1, BTC_ERR_INVALID_ARGUMENT},
        {2, 0, 0, BTC_OK},
        {2, 0, 1, BTC_ERR_INVALID_ARGUMENT},
        {2, 1, 0, BTC_ERR_INVALID_ARGUMENT},
        {3, 0, 0, BTC_OK},
        {3, 0, 1, BTC_ERR_INVALID_ARGUMENT},
        {3, 1, 0, BTC_ERR_INVALID_ARGUMENT},
        {4, 0, 0, BTC_ERR_NO_KEY},
    };
    const btc_descriptor* const all[] = {range, paths_only, single, raw, hardened};
    for (size_t i = 0; i < ARRAYLEN(calls); i++) {
        cstr_append_c(script, 'x');
        u_assert_int_eq(btc_descriptor_get_script(all[calls[i].which], calls[i].path, calls[i].index, script), calls[i].error);
        u_assert_int_eq(script->len > 0, calls[i].error == BTC_OK);
        address[0] = 'x';
        error = btc_descriptor_get_address(all[calls[i].which], calls[i].path, calls[i].index, address, sizeof(address));
        u_assert_int_eq(error, calls[i].which == 3 && !calls[i].error ? BTC_ERR_UNSUPPORTED_SCRIPT : calls[i].error);
        u_assert_int_eq(address[0] == 0, error != BTC_OK);
    }

    /* arguments */
    u_assert_int_eq(btc_descriptor_get_script(NULL, 0, 0, script), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_descriptor_get_script(single, 0, 0, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_descriptor_get_address(NULL, 0, 0, address, sizeof(address)), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_descriptor_get_address(single, 0, 0, NULL, sizeof(address)), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_descriptor_get_address(single, 0, 0, address, 0), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_descriptor_get_address(single, 0, 0, address, 42), BTC_ERR_BUFFER_TOO_SMALL);
    u_assert_str_eq(address, "");
    u_assert_int_eq(btc_descriptor_get_address(single, 0, 0, address, 43), BTC_OK);
    u_assert_int_eq(btc_descriptor_is_range(NULL), false);
    u_assert_int_eq(btc_descriptor_get_path_count(NULL), 0);
    u_assert_int_eq(btc_descriptor_has_private_key(NULL), false);
    btc_descriptor* result = range;
    u_assert_int_eq(btc_descriptor_from_text(NULL, &btc_chainparams_main, &result, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_is_null(result);
    u_assert_int_eq(btc_descriptor_from_text("raw(deadbeef)#89f8spxm", NULL, &result, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_is_null(result);
    u_assert_int_eq(btc_descriptor_from_text("raw(deadbeef)#89f8spxm", &btc_chainparams_main, NULL, NULL), BTC_ERR_INVALID_ARGUMENT);
    btc_descriptor_free(NULL);

    for (size_t i = 0; i < ARRAYLEN(all); i++)
        btc_descriptor_free((btc_descriptor*)all[i]);

    /* a key can't be deeper than 255 */
    for (uint32_t depth = 253; depth <= 255; depth++) {
        char xpub[128];
        node = master;
        node.depth = depth;
        u_assert_int_eq(btc_hdnode_serialize_public(&node, &btc_chainparams_main, xpub, sizeof(xpub)), true);
        snprintf(text, sizeof(text), "wpkh(%s/0/*)", xpub);
        btc_descriptor* descriptor = parse(text, &error);
        u_assert_int_eq(descriptor != NULL, true);
        u_assert_int_eq(btc_descriptor_get_script(descriptor, 0, 0, script), depth == 253 ? BTC_OK : BTC_ERR_INVALID_KEY);
        btc_descriptor_free(descriptor);
    }

    /* raw has a limit of its own */
    for (size_t len = 519; len <= 521; len++) {
        char* long_text = btc_calloc(1, 2 * len + 10);
        memcpy(long_text, "raw(", 4);
        memset(long_text + 4, 'a', 2 * len);
        long_text[4 + 2 * len] = ')';
        btc_descriptor* descriptor = parse(long_text, &error);
        u_assert_int_eq(error, len <= BTC_DESCRIPTOR_MAX_RAW_SIZE ? BTC_OK : BTC_ERR_UNSUPPORTED_SCRIPT);
        if (descriptor) {
            u_assert_int_eq(btc_descriptor_get_script(descriptor, 0, 0, script), BTC_OK);
            u_assert_int_eq(script->len, len);
            u_assert_int_eq((unsigned char)script->str[len - 1], 0xaa);
        }
        btc_descriptor_free(descriptor);
        btc_free(long_text);
    }
    cstr_free(script, true);
}

/* the path as text. After an error, it is an empty text */
static const char* key_path(const char* text, size_t path, uint32_t index, btc_error* error_out)
{
    static char result[BTC_DESCRIPTOR_PATH_MAX_SIZE];
    btc_descriptor* descriptor = parse(text, error_out);
    memset(result, 'x', sizeof(result));
    if (descriptor)
        *error_out = btc_descriptor_get_key_path(descriptor, path, index, result, sizeof(result));
    btc_descriptor_free(descriptor);
    return result;
}

void test_descriptor_key_path(void)
{
    /* the xpub of the account m/84h/0h/0h in BIP84, so it isn't a master key */
#define ACCOUNT "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V"
#define LONG_STEPS "/2147483647h/2147483646h/2147483645h/2147483644h/2147483643h/2147483642h/2147483641h"
    static const struct {
        const char* text;
        size_t path;
        uint32_t index;
        btc_error error;
        const char* expected;
    } vectors[] = {
        /* with an origin */
        {"wpkh([73c5da0a/84h/0h/0h]" ACCOUNT "/<0;1>/*)", 0, 5, BTC_OK, "m/84h/0h/0h/0/5"},
        {"wpkh([73c5da0a/84h/0h/0h]" ACCOUNT "/<0;1>/*)", 1, 0, BTC_OK, "m/84h/0h/0h/1/0"},
        {"wpkh([73c5da0a/84'/0'/0']" ACCOUNT "/<7;3>/*)", 0, 0x7fffffff, BTC_OK, "m/84h/0h/0h/7/2147483647"},
        {"wpkh([73c5da0a/84'/0'/0']" ACCOUNT "/<7;3>/*)", 1, 1, BTC_OK, "m/84h/0h/0h/3/1"},
        {"tr([73c5da0a]" ACCOUNT "/*)", 0, 1, BTC_OK, "m/1"},
        {"pkh([d34db33f/1/2h]" PUBKEY ")", 0, 0, BTC_OK, "m/1/2h"},
        {"pkh([d34db33f/1/2h]" WIF ")", 0, 0, BTC_OK, "m/1/2h"},
        {"pkh([d34db33f]" PUBKEY ")", 0, 0, BTC_OK, "m"},
        /* a master key */
        {"wpkh(" XPRV "/84h/0h/0h/<0;1>/*)", 1, 9, BTC_OK, "m/84h/0h/0h/1/9"},
        {"sh(wpkh(" XPUB "/<1h;2h>/3/*h))", 1, 4, BTC_OK, "m/2h/3/4h"},
        {"sh(wpkh(" XPUB "/<1h;2h>/3/*h))", 0, 4, BTC_OK, "m/1h/3/4h"},
        {"wpkh(" XPUB ")", 0, 0, BTC_OK, "m"},
        /* nobody knows where the key comes from */
        {"wpkh(" ACCOUNT "/<0;1>/*)", 1, 5, BTC_OK, "1/5"},
        {"wpkh(" ACCOUNT "/*)", 0, 0, BTC_OK, "0"},
        {"wpkh(" ACCOUNT "/7)", 0, 0, BTC_OK, "7"},
        {"wpkh(" ACCOUNT ")", 0, 0, BTC_ERR_NOT_FOUND, ""},
        {"pkh(" PUBKEY ")", 0, 0, BTC_ERR_NOT_FOUND, ""},
        {"pk(" WIF ")", 0, 0, BTC_ERR_NOT_FOUND, ""},
        /* the longest ones */
        {"wpkh(" XPUB LONG_STEPS "/*h)", 0, 0x7fffffff, BTC_OK, "m" LONG_STEPS "/2147483647h"},
        {"wpkh([73c5da0a" LONG_STEPS "/1h]" ACCOUNT ")", 0, 0, BTC_OK, "m" LONG_STEPS "/1h"},
        /* no key, or several */
        {"raw(6a)", 0, 0, BTC_ERR_UNSUPPORTED_SCRIPT, ""},
        {"addr(bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu)", 0, 0, BTC_ERR_UNSUPPORTED_SCRIPT, ""},
        {"wsh(multi(1," XPUB "/0/*," ACCOUNT "/0/*))", 0, 0, BTC_ERR_UNSUPPORTED_SCRIPT, ""},
        {"tr(" XPUB "/0/*,pk(" ACCOUNT "/0/*))", 0, 0, BTC_ERR_UNSUPPORTED_SCRIPT, ""},
        /* the same rules as for the address */
        {"wpkh(" ACCOUNT "/<0;1>/*)", 2, 0, BTC_ERR_INVALID_ARGUMENT, ""},
        {"wpkh(" ACCOUNT "/<0;1>/*)", 0, 0x80000000, BTC_ERR_INVALID_ARGUMENT, ""},
        {"wpkh(" ACCOUNT "/0/*)", 1, 0, BTC_ERR_INVALID_ARGUMENT, ""},
        {"wpkh(" ACCOUNT "/<0;1>)", 0, 1, BTC_ERR_INVALID_ARGUMENT, ""},
    };
    btc_error error;
    for (size_t i = 0; i < ARRAYLEN(vectors); i++) {
        u_assert_str_eq(key_path(vectors[i].text, vectors[i].path, vectors[i].index, &error), vectors[i].expected);
        u_assert_int_eq(error, vectors[i].error);
    }

    /* the public form has the same path. Its origin begins at the master key */
    char* text;
    btc_descriptor* descriptor = parse("wpkh(" XPRV "/84h/0h/0h/<0;1>/*)", &error);
    u_assert_int_eq(btc_descriptor_to_text(descriptor, &text), BTC_OK);
    btc_descriptor_free(descriptor);
    *strchr(text, '#') = 0;
    u_assert_str_eq(key_path(text, 1, 9, &error), "m/84h/0h/0h/1/9");
    btc_free(text);

    /* the size, and the arguments */
    char path[8] = "xxxxxxx";
    descriptor = parse("wpkh(" ACCOUNT "/<0;1>/*)", &error);
    u_assert_int_eq(btc_descriptor_get_key_path(descriptor, 0, 123, path, 5), BTC_ERR_BUFFER_TOO_SMALL);
    u_assert_int_eq(memcmp(path, "\0xxxxxx", 8), 0);
    u_assert_int_eq(btc_descriptor_get_key_path(descriptor, 0, 123, path, 6), BTC_OK);
    u_assert_int_eq(memcmp(path, "0/123\0x", 8), 0);
    u_assert_int_eq(btc_descriptor_get_key_path(descriptor, 0, 0, path, 0), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_descriptor_get_key_path(descriptor, 0, 0, NULL, 8), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_descriptor_get_key_path(NULL, 0, 0, path, sizeof(path)), BTC_ERR_INVALID_ARGUMENT);
    u_assert_str_eq(path, "");
    btc_descriptor_free(descriptor);
#undef ACCOUNT
#undef LONG_STEPS
}

/* Memory that remembers its size, and looks for the private key before it is freed */
static uint8_t secret_key[32];
static int leaked_secrets, freed_blocks;

static void* secret_malloc(size_t size)
{
    uint64_t* block = calloc(1, size + 16);
    if (!block)
        abort();
    block[0] = size;
    return block + 2;
}

static void* secret_calloc(size_t count, size_t size)
{
    return secret_malloc(count * size);
}

static bool contains_secret(const uint8_t* data, size_t size)
{
    for (size_t i = 0; i < size; i++)
        if ((size - i >= sizeof(secret_key) && memcmp(data + i, secret_key, sizeof(secret_key)) == 0) || (size - i >= 60 && memcmp(data + i, XPRV, 60) == 0))
            return true;
    return false;
}

static void secret_free(void* data)
{
    if (!data)
        return;
    uint64_t* block = (uint64_t*)data - 2;
    leaked_secrets += contains_secret(data, (size_t)block[0]);
    freed_blocks++;
    free(block);
}

static void* secret_realloc(void* data, size_t size)
{
    void* result = secret_malloc(size);
    if (data) {
        const size_t old_size = (size_t)((uint64_t*)data)[-2];
        memcpy(result, data, old_size < size ? old_size : size);
        secret_free(data);
    }
    return result;
}

void test_descriptor_secrets(void)
{
    static const btc_mem_mapper mapper = {secret_malloc, secret_calloc, secret_realloc, secret_free};
    btc_hdnode master;
    char address[BTC_ADDRESS_MAX_SIZE], *text, *invalid;
    u_assert_int_eq(btc_hdnode_deserialize(XPRV, &btc_chainparams_main, &master), true);
    memcpy(secret_key, master.private_key, sizeof(secret_key));
    u_assert_int_eq(btc_descriptor_add_checksum("wpkh(" XPRV "/84h/0h/0h/<0;1>/*)", &text), BTC_OK);
    u_assert_int_eq(btc_descriptor_add_checksum("wpkh(" XPRV "/84h/0H/0h/<0;1>/*)", &invalid), BTC_OK);

    leaked_secrets = freed_blocks = 0;
    btc_mem_set_mapper(mapper);
    btc_descriptor *descriptor, *none;
    btc_error error = btc_descriptor_from_text(text, &btc_chainparams_main, &descriptor, NULL);
    if (!error)
        error = btc_descriptor_get_address(descriptor, 0, 0, address, sizeof(address));
    /* the test itself works: the key is in the memory of the descriptor */
    const bool found = descriptor && contains_secret((const uint8_t*)descriptor, (size_t)((uint64_t*)descriptor)[-2]);
    btc_descriptor_free(descriptor);
    const btc_error invalid_error = btc_descriptor_from_text(invalid, &btc_chainparams_main, &none, NULL);
    const btc_error network_error = btc_descriptor_from_text(text, &btc_chainparams_test, &none, NULL);
    btc_mem_set_mapper_default();
    btc_free(text);
    btc_free(invalid);
    u_assert_int_eq(error, BTC_OK);
    u_assert_int_eq(invalid_error, BTC_ERR_INVALID_DATA);
    u_assert_int_eq(network_error, BTC_ERR_WRONG_NETWORK);
    u_assert_int_eq(found, true);
    u_assert_int_eq(freed_blocks > 5, true);
    u_assert_int_eq(leaked_secrets, 0);

    /* without btc_ecc_start() there are errors, but no wrong addresses */
    btc_ecc_stop();
    const btc_error public_error = parse_error("wpkh(" XPUB "/0/*)"), private_error = parse_error("wpkh(" XPRV "/0/*)");
    const bool is_empty = get_address("wpkh(" XPUB "/0/*)", &btc_chainparams_main, 0, 0)[0] == 0;
    btc_ecc_start();
    u_assert_int_eq(public_error, BTC_OK);
    u_assert_int_eq(private_error, BTC_ERR_INVALID_KEY);
    u_assert_int_eq(is_empty, true);
}

/* the keys 1 * G, 2 * G and so on, as a list with a comma before each of them */
static void append_keys(cstring* text, size_t count, bool compressed)
{
    for (size_t i = 1; i <= count; i++) {
        uint8_t private_key[32] = {0}, pubkey[65];
        char hex[131];
        size_t len = compressed ? 33 : 65;
        private_key[31] = (uint8_t)i;
        btc_ecc_get_pubkey(private_key, pubkey, &len, compressed);
        utils_bin_to_hex(pubkey, len, hex);
        cstr_append_c(text, ',');
        cstr_append_buf(text, hex, 2 * len);
    }
}

/* Reads multi with this number of keys, and all of the texts around it */
static btc_descriptor* parse_multi(const char* before, size_t threshold, size_t keys, bool compressed, const char* after, btc_error* error_out)
{
    char number[24];
    cstring* text = cstr_new(before);
    snprintf(number, sizeof(number), "%d", (int)threshold);
    cstr_append_buf(text, number, strlen(number));
    append_keys(text, keys, compressed);
    cstr_append_buf(text, after, strlen(after));
    btc_descriptor* descriptor = parse(text->str, error_out);
    cstr_free(text, true);
    return descriptor;
}

void test_descriptor_multi(void)
{
    static const struct {
        const char* before;
        const char* after;
        size_t max_keys, max_uncompressed;
        btc_error above; /* the error if there is one key more */
    } types[] = {
        {"multi(", ")", 3, 3, BTC_ERR_INVALID_DATA},
        {"sortedmulti(", ")", 3, 3, BTC_ERR_INVALID_DATA},
        {"sh(multi(", "))", 15, 7, BTC_ERR_INVALID_DATA},
        {"sh(sortedmulti(", "))", 15, 7, BTC_ERR_INVALID_DATA},
        {"wsh(multi(", "))", 16, 0, BTC_ERR_UNSUPPORTED_SCRIPT},
        {"wsh(sortedmulti(", "))", 16, 0, BTC_ERR_UNSUPPORTED_SCRIPT},
        {"sh(wsh(multi(", ")))", 16, 0, BTC_ERR_UNSUPPORTED_SCRIPT},
        {"sh(wsh(sortedmulti(", ")))", 16, 0, BTC_ERR_UNSUPPORTED_SCRIPT},
    };
    cstring *script = cstr_new_sz(0), *redeem = cstr_new_sz(0), *witness = cstr_new_sz(0);
    btc_error error;
    for (size_t t = 0; t < ARRAYLEN(types); t++) {
        for (size_t keys = 1; keys <= 18; keys++) {
            for (size_t threshold = 0; threshold <= keys + 1; threshold++) {
                btc_descriptor* descriptor = parse_multi(types[t].before, threshold, keys, true, types[t].after, &error);
                const bool valid = threshold >= 1 && threshold <= keys && keys <= types[t].max_keys;
                u_assert_int_eq(error, valid ? BTC_OK : keys > types[t].max_keys ? types[t].above :
                                                                                   BTC_ERR_INVALID_DATA);
                u_assert_int_eq(descriptor != NULL, valid);
                if (!valid)
                    continue;
                u_assert_int_eq(btc_descriptor_get_script(descriptor, 0, 0, script), BTC_OK);
                u_assert_int_eq(btc_descriptor_get_inner_scripts(descriptor, 0, 0, redeem, witness), BTC_OK);
                /* the numbers in the innermost script */
                const cstring* inner = strstr(types[t].before, "wsh(") ? witness : strstr(types[t].before, "sh(") ? redeem :
                                                                                                                    script;
                u_assert_int_eq(inner->len, 3 + 34 * keys);
                u_assert_int_eq((unsigned char)inner->str[0], 0x50 + threshold);
                u_assert_int_eq((unsigned char)inner->str[inner->len - 2], 0x50 + keys);
                u_assert_int_eq((unsigned char)inner->str[inner->len - 1], OP_CHECKMULTISIG);
                btc_descriptor_free(descriptor);
            }
            btc_descriptor* descriptor = parse_multi(types[t].before, 1, keys, false, types[t].after, &error);
            u_assert_int_eq(error, keys <= types[t].max_uncompressed ? BTC_OK : types[t].max_uncompressed ? BTC_ERR_INVALID_DATA :
                                                                                                            BTC_ERR_INVALID_KEY);
            btc_descriptor_free(descriptor);
        }
    }

    /* sortedmulti: every order of three keys gives the same script, and multi six different ones */
    static const char* const keys[3] = {XPUB "/0/*", "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/<0;1>/*", XPUB "/1/*"};
    static const int orders[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
    unsigned int found_orders = 0;
    for (uint32_t index = 0; index < 40; index++) {
        char* first = NULL;
        char* multi[6];
        for (int i = 0; i < 6; i++) {
            char text[500];
            snprintf(text, sizeof(text), "sortedmulti(2,%s,%s,%s)", keys[orders[i][0]], keys[orders[i][1]], keys[orders[i][2]]);
            btc_descriptor* sorted = parse(text, &error);
            u_assert_int_eq(error, BTC_OK);
            btc_descriptor* unsorted = parse(text + strlen("sorted"), &error);
            u_assert_int_eq(error, BTC_OK);
            char* hex = script_hex(sorted, index % 2, index, &error);
            multi[i] = script_hex(unsorted, index % 2, index, &error);
            btc_descriptor_free(sorted);
            btc_descriptor_free(unsorted);
            if (!first) {
                first = hex;
                /* the keys really are in the right order */
                u_assert_int_eq(strlen(first), 2 * (3 + 3 * 34));
                u_assert_int_eq(strncmp(first + 4, first + 4 + 68, 66) < 0 && strncmp(first + 4 + 68, first + 4 + 2 * 68, 66) < 0, true);
            } else {
                u_assert_str_eq(hex, first);
                btc_free(hex);
            }
        }
        int equal = 0;
        for (int i = 0; i < 6; i++) {
            if (strcmp(multi[i], first) == 0) {
                equal++;
                found_orders |= 1u << i;
            }
            btc_free(multi[i]);
        }
        u_assert_int_eq(equal, 1);
        btc_free(first);
    }
    /* so the keys were sorted for each index, and not once for the descriptor */
    u_assert_int_eq(found_orders, 0x3f);

    /* two keys that start with the same four bytes */
    static const char* const similar[] = {
        "sortedmulti(1,021e6f903a0a534fbfc8c741c1ffc5e6d69c56b08fc2779c369f48759cf04dca03,021e6f90087063cf45a6c5736b3809a7c7090e1dff9e0f33bddd73cb9ae73f59e1)",
        "sortedmulti(1,021e6f90087063cf45a6c5736b3809a7c7090e1dff9e0f33bddd73cb9ae73f59e1,021e6f903a0a534fbfc8c741c1ffc5e6d69c56b08fc2779c369f48759cf04dca03)",
    };
    for (size_t i = 0; i < ARRAYLEN(similar); i++) {
        btc_descriptor* descriptor = parse(similar[i], &error);
        char* hex = script_hex(descriptor, 0, 0, &error);
        u_assert_str_eq(hex, "5121021e6f90087063cf45a6c5736b3809a7c7090e1dff9e0f33bddd73cb9ae73f59e121021e6f903a0a534fbfc8c741c1ffc5e6d69c56b08fc2779c369f48759cf04dca0352ae");
        btc_free(hex);
        btc_descriptor_free(descriptor);
    }

    /* the same key twice */
    u_assert_int_eq(parse_error("wsh(multi(2," PUBKEY "," PUBKEY "))"), BTC_OK);
    u_assert_int_eq(parse_error("wsh(sortedmulti(2," PUBKEY "," PUBKEY "))"), BTC_OK);
    cstr_free(script, true);
    cstr_free(redeem, true);
    cstr_free(witness, true);
}

/* every combination of an expression in two others, with the ones that are allowed */
void test_descriptor_nesting(void)
{
    static const char* const outer[] = {"%s", "sh(%s)", "wsh(%s)", "sh(wsh(%s))", "wsh(sh(%s))", "sh(sh(%s))", "wsh(wsh(%s))", "tr(%s)", "pk(%s)", "multi(1,%s)", "addr(%s)", "raw(%s)"};
    static const struct {
        const char* text;
        const char* allowed; /* one letter for each entry in outer */
    } inner[] = {
        {"pk(" PUBKEY ")", "yyyynnnnnnnn"},
        {"pkh(" PUBKEY ")", "yyyynnnnnnnn"},
        {"wpkh(" PUBKEY ")", "yynnnnnnnnnn"},
        {"multi(1," PUBKEY ")", "yyyynnnnnnnn"},
        {"sortedmulti(1," PUBKEY ")", "yyyynnnnnnnn"},
        {"tr(" XONLY ")", "ynnnnnnnnnnn"},
        {"tr(" XONLY ",multi_a(1," XONLY "))", "ynnnnnnnnnnn"},
        {"multi_a(1," PUBKEY ")", "nnnnnnnnnnnn"},
        {"sortedmulti_a(1," PUBKEY ")", "nnnnnnnnnnnn"},
        {"addr(1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2)", "ynnnnnnnnnnn"},
        {"raw(6a)", "ynnnnnnnnnnn"},
        {PUBKEY, "nnnnnnnyyyny"},
    };
    cstring *script = cstr_new_sz(0), *redeem = cstr_new("old"), *witness = cstr_new("old");
    for (size_t i = 0; i < ARRAYLEN(inner); i++) {
        for (size_t o = 0; o < ARRAYLEN(outer); o++) {
            char text[400];
            btc_error error;
            snprintf(text, sizeof(text), outer[o], inner[i].text);
            btc_descriptor* descriptor = parse(text, &error);
            u_assert_int_eq(descriptor != NULL, inner[i].allowed[o] == 'y');
            if (!descriptor)
                continue;

            /* the output has the hash of the redeem script, and that one the hash of the witness script */
            uint8_t hash[32], expected[34];
            u_assert_int_eq(btc_descriptor_get_script(descriptor, 0, 0, script), BTC_OK);
            u_assert_int_eq(btc_descriptor_get_inner_scripts(descriptor, 0, 0, redeem, witness), BTC_OK);
            u_assert_int_eq(redeem->len > 0, strncmp(text, "sh(", 3) == 0);
            u_assert_int_eq(witness->len > 0, strstr(text, "wsh(") != NULL);
            if (witness->len > 0) {
                const cstring* program = redeem->len > 0 ? redeem : script;
                btc_hash_sngl_sha256((const unsigned char*)witness->str, witness->len, hash);
                expected[0] = 0;
                expected[1] = 32;
                memcpy(expected + 2, hash, 32);
                u_assert_int_eq(program->len, 34);
                u_assert_mem_eq(program->str, expected, 34);
            }
            if (redeem->len > 0) {
                btc_hash_sngl_sha256((const unsigned char*)redeem->str, redeem->len, hash);
                expected[0] = OP_HASH160;
                expected[1] = 20;
                btc_ripemd160(hash, 32, expected + 2);
                expected[22] = OP_EQUAL;
                u_assert_int_eq(script->len, 23);
                u_assert_mem_eq(script->str, expected, 23);
            }

            /* one of the two is enough */
            const size_t redeem_len = redeem->len, witness_len = witness->len;
            u_assert_int_eq(btc_descriptor_get_inner_scripts(descriptor, 0, 0, NULL, NULL), BTC_OK);
            u_assert_int_eq(btc_descriptor_get_inner_scripts(descriptor, 0, 0, redeem, NULL), BTC_OK);
            u_assert_int_eq(btc_descriptor_get_inner_scripts(descriptor, 0, 0, NULL, witness), BTC_OK);
            u_assert_int_eq(redeem->len, redeem_len);
            u_assert_int_eq(witness->len, witness_len);
            u_assert_int_eq(btc_descriptor_get_inner_scripts(descriptor, 0, 1, redeem, witness), BTC_ERR_INVALID_ARGUMENT);
            u_assert_int_eq(redeem->len + witness->len, 0);
            btc_descriptor_free(descriptor);
        }
    }

    /* no part of the result if one of the keys fails */
    btc_error error;
    btc_descriptor* descriptor = parse("sh(wsh(multi(1," PUBKEY "," XPUB "/*h)))", &error);
    u_assert_int_eq(error, BTC_OK);
    cstr_append_c(redeem, 'x');
    cstr_append_c(witness, 'x');
    u_assert_int_eq(btc_descriptor_get_inner_scripts(descriptor, 0, 0, redeem, witness), BTC_ERR_NO_KEY);
    u_assert_int_eq(redeem->len + witness->len, 0);
    u_assert_int_eq(btc_descriptor_get_script(descriptor, 0, 0, script), BTC_ERR_NO_KEY);
    u_assert_int_eq(script->len, 0);
    btc_descriptor_free(descriptor);
    u_assert_int_eq(btc_descriptor_get_inner_scripts(NULL, 0, 0, redeem, witness), BTC_ERR_INVALID_ARGUMENT);
    cstr_free(script, true);
    cstr_free(redeem, true);
    cstr_free(witness, true);
}

/* the x-only key number * G */
static void get_xonly(size_t number, uint8_t xonly_out[32])
{
    uint8_t private_key[32] = {0};
    private_key[31] = (uint8_t)number;
    btc_ecc_get_xonly_pubkey(private_key, xonly_out, NULL);
}

/* Writes a tree with this number of scripts, and calculates its Merkle root in the simplest way, with recursion. Each
   script has a key and a type of its own. shape selects how the scripts are divided: the first digit for this branch, the
   others for those below */
static void write_tree(cstring* text, size_t scripts, unsigned int* shape, size_t* next_key, uint256 root_out)
{
    if (scripts > 1) {
        const size_t left = 1 + *shape % (scripts - 1);
        uint256 a, b;
        *shape /= (unsigned int)(scripts - 1);
        cstr_append_c(text, '{');
        write_tree(text, left, shape, next_key, a);
        cstr_append_c(text, ',');
        write_tree(text, scripts - left, shape, next_key, b);
        cstr_append_c(text, '}');
        btc_tapbranch_hash(a, b, root_out);
        return;
    }
    uint8_t xonly[32], hash[32];
    char hex[65], leaf[100];
    const size_t type = *next_key % 3;
    get_xonly(*next_key, xonly);
    utils_bin_to_hex(xonly, 32, hex);
    snprintf(leaf, sizeof(leaf), type == 0 ? "pk(%s)" : type == 1 ? "pkh(%s)" :
                                                                    "multi_a(1,%s)",
             hex);
    cstr_append_buf(text, leaf, strlen(leaf));
    cstring* script = cstr_new_sz(64);
    if (type == 1) {
        btc_hash_sngl_sha256(xonly, 32, hash);
        cstr_append_buf(script, "\x76\xa9\x14", 3);
        cstr_resize(script, 23);
        btc_ripemd160(hash, 32, (uint8_t*)script->str + 3);
        cstr_append_buf(script, "\x88\xac", 2);
    } else {
        cstr_append_c(script, 32);
        cstr_append_buf(script, xonly, 32);
        cstr_append_buf(script, "\xac\x51\x9c", type == 0 ? 1 : 3);
    }
    btc_tapleaf_hash(BTC_TAPSCRIPT_LEAF_VERSION, script, root_out);
    cstr_free(script, true);
    (*next_key)++;
}

static bool tree_is_correct(size_t scripts, unsigned int shape)
{
    uint8_t internal_key[32], expected[34] = {0x51, 32};
    char hex[65];
    uint256 root;
    size_t next_key = 2;
    btc_error error;
    get_xonly(1, internal_key);
    utils_bin_to_hex(internal_key, 32, hex);
    cstring* text = cstr_new("tr(");
    cstr_append_buf(text, hex, 64);
    cstr_append_c(text, ',');
    write_tree(text, scripts, &shape, &next_key, root);
    cstr_append_c(text, ')');
    btc_descriptor* descriptor = parse(text->str, &error);
    cstring* script = cstr_new_sz(0);
    if (!error)
        error = btc_descriptor_get_script(descriptor, 0, 0, script);
    const bool ok = !error && btc_taproot_tweak_pubkey(internal_key, root, expected + 2, NULL) && script->len == 34 && memcmp(script->str, expected, 34) == 0;
    btc_descriptor_free(descriptor);
    cstr_free(script, true);
    cstr_free(text, true);
    return ok;
}

void test_descriptor_trees(void)
{
    /* Every shape with up to 6 scripts. Some numbers give the same one, 5! is enough for all */
    for (size_t scripts = 1; scripts <= 6; scripts++)
        for (unsigned int shape = 0; shape < 120; shape++)
            u_assert_int_eq(tree_is_correct(scripts, shape), true);
    /* the deepest ones, to the left and to the right, and others with the maximum of 15 scripts */
    u_assert_int_eq(tree_is_correct(15, 0), true);
    u_assert_int_eq(tree_is_correct(15, 0xffffffff), true);
    for (unsigned int i = 1; i < 200; i++)
        u_assert_int_eq(tree_is_correct(15, i * 21000011), true);

    static const char* const deep[] = {"{pk(" XONLY "),", "}", "{", ",pk(" XONLY ")}"};
    for (size_t side = 0; side < 2; side++) {
        for (size_t depth = 13; depth <= 15; depth++) {
            cstring* text = cstr_new("tr(" XONLY ",");
            btc_error error;
            for (size_t i = 0; i < depth; i++)
                cstr_append_buf(text, deep[2 * side], strlen(deep[2 * side]));
            cstr_append_buf(text, "pk(" XONLY ")", 68);
            for (size_t i = 0; i < depth; i++)
                cstr_append_buf(text, deep[2 * side + 1], strlen(deep[2 * side + 1]));
            cstr_append_c(text, ')');
            btc_descriptor* descriptor = parse(text->str, &error);
            u_assert_int_eq(error, depth <= 14 ? BTC_OK : BTC_ERR_UNSUPPORTED_SCRIPT);
            btc_descriptor_free(descriptor);
            cstr_free(text, true);
        }
    }

    /* multi_a: every number of keys and signatures, compared with a script that is built here */
    for (size_t keys = 1; keys <= 16; keys++) {
        for (size_t threshold = 0; threshold <= keys + 1; threshold++) {
            btc_error error;
            char number[60];
            uint8_t xonly[32], expected[34] = {0x51, 32};
            uint256 root;
            cstring* text = cstr_new("tr(" XONLY ",multi_a(");
            cstring* leaf = cstr_new_sz(0);
            cstring* script = cstr_new_sz(0);
            snprintf(number, sizeof(number), "%d", (int)threshold);
            cstr_append_buf(text, number, strlen(number));
            append_keys(text, keys, true);
            cstr_append_buf(text, "))", 2);
            for (size_t i = 1; i <= keys; i++) {
                get_xonly(i, xonly);
                cstr_append_c(leaf, 32);
                cstr_append_buf(leaf, xonly, 32);
                cstr_append_buf(leaf, i == 1 ? "\xac" : "\xba", 1);
            }
            cstr_append_c(leaf, (char)(0x50 + threshold));
            cstr_append_buf(leaf, "\x9c", 1);
            btc_descriptor* descriptor = parse(text->str, &error);
            const bool valid = threshold >= 1 && threshold <= keys && keys <= 15;
            u_assert_int_eq(error, valid ? BTC_OK : keys > 15 ? BTC_ERR_UNSUPPORTED_SCRIPT :
                                                                BTC_ERR_INVALID_DATA);
            if (valid) {
                utils_hex_to_bin(XONLY, xonly, 64, &(int){0});
                btc_tapleaf_hash(BTC_TAPSCRIPT_LEAF_VERSION, leaf, root);
                u_assert_int_eq(btc_taproot_tweak_pubkey(xonly, root, expected + 2, NULL), true);
                u_assert_int_eq(btc_descriptor_get_script(descriptor, 0, 0, script), BTC_OK);
                u_assert_int_eq(script->len, 34);
                u_assert_mem_eq(script->str, expected, 34);
            }
            btc_descriptor_free(descriptor);
            cstr_free(text, true);
            cstr_free(leaf, true);
            cstr_free(script, true);
        }
    }

    /* sortedmulti_a doesn't look at the parity, which is the first byte of a compressed key */
    static const char* const keys[3] = {XPUB "/0/*", XPUB "/1/*", XPUB "/<2;3>/*"};
    static const int orders[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
    int different = 0;
    unsigned int found_orders = 0;
    for (uint32_t index = 0; index < 40; index++) {
        char *first = NULL, *multi[6];
        btc_error error;
        for (int i = 0; i < 6; i++) {
            char text[700];
            btc_descriptor* descriptor;
            snprintf(text, sizeof(text), "tr(" XONLY ",sortedmulti_a(2,%s,%s,%s))", keys[orders[i][0]], keys[orders[i][1]], keys[orders[i][2]]);
            descriptor = parse(text, &error);
            char* hex = script_hex(descriptor, index % 2, index, &error);
            u_assert_int_eq(error, BTC_OK);
            btc_descriptor_free(descriptor);
            snprintf(text, sizeof(text), "tr(" XONLY ",multi_a(2,%s,%s,%s))", keys[orders[i][0]], keys[orders[i][1]], keys[orders[i][2]]);
            descriptor = parse(text, &error);
            multi[i] = script_hex(descriptor, index % 2, index, &error);
            u_assert_int_eq(error, BTC_OK);
            btc_descriptor_free(descriptor);
            if (first) {
                u_assert_str_eq(hex, first);
                btc_free(hex);
            } else {
                first = hex;
            }
        }
        /* the order that has to be the right one, from the keys in pk */
        char* scripts[3];
        for (int i = 0; i < 3; i++) {
            char text[200];
            snprintf(text, sizeof(text), "pk(%s)", keys[i]);
            btc_descriptor* descriptor = parse(text, &error);
            scripts[i] = script_hex(descriptor, i == 2 ? index % 2 : 0, index, &error);
            btc_descriptor_free(descriptor);
        }
        for (int i = 0; i < 6; i++) {
            const char *a = scripts[orders[i][0]], *b = scripts[orders[i][1]], *c = scripts[orders[i][2]];
            const bool is_sorted = strcmp(a + 4, b + 4) < 0 && strcmp(b + 4, c + 4) < 0;
            u_assert_int_eq(strcmp(multi[i], first) == 0, is_sorted);
            if (is_sorted) {
                found_orders |= 1u << i;
                different += strcmp(a, b) > 0 || strcmp(b, c) > 0;
            }
        }
        for (int i = 0; i < 6; i++)
            btc_free(multi[i]);
        for (int i = 0; i < 3; i++)
            btc_free(scripts[i]);
        btc_free(first);
    }
    u_assert_int_eq(found_orders, 0x3f);
    /* with the parity, the order would have been another one */
    u_assert_int_eq(different > 5, true);

    /* one key without its private key is enough for an error, wherever it is */
    static const char* const incomplete[] = {
        "tr(" XPUB "/*h,{pk(" XONLY "),pk(" XONLY ")})",
        "tr(" XONLY ",{pk(" XPUB "/*h),pk(" XONLY ")})",
        "tr(" XONLY ",{pk(" XONLY "),pk(" XPUB "/*h)})",
        "tr(" XONLY ",multi_a(1," XPUB "/*h," XONLY "))",
        "wsh(multi(1," XPUB "/*h," PUBKEY "))",
        /* Bitcoin Core would use the private key of the other one, because it belongs to the xpub */
        "wsh(multi(1," XPUB "/1h," XPRV "))",
        "sh(wpkh(" XPUB "/*h))",
        "sh(wsh(sortedmulti(1," PUBKEY "," XPUB "/*h)))",
    };
    for (size_t i = 0; i < ARRAYLEN(incomplete); i++) {
        btc_error error;
        btc_descriptor* descriptor = parse(incomplete[i], &error);
        cstring* script = cstr_new("old");
        cstring* redeem = cstr_new("old");
        cstring* witness = cstr_new("old");
        u_assert_int_eq(error, BTC_OK);
        u_assert_int_eq(btc_descriptor_get_script(descriptor, 0, 0, script), BTC_ERR_NO_KEY);
        u_assert_int_eq(script->len, 0);
        u_assert_int_eq(btc_descriptor_get_inner_scripts(descriptor, 0, 0, redeem, witness), BTC_ERR_NO_KEY);
        u_assert_int_eq(redeem->len + witness->len, 0);
        cstr_free(script, true);
        cstr_free(redeem, true);
        cstr_free(witness, true);
        btc_descriptor_free(descriptor);
    }
}

/* A wallet calculates many addresses, so they should need little memory: two allocations for the script, one for the
   keys, and three more for each script in a tree and one for the list of them. Base58 needs one more */
void test_descriptor_allocations(void)
{
    const struct {
        const char* text;
        size_t count;
    } cases[] = {
        {"pkh(" XPUB "/*)", 4},
        {"wpkh(" XPUB "/*)", 3},
        {"sh(wpkh(" XPUB "/*))", 4},
        /* the script grows, but only once */
        {"wsh(multi(2," XPUB "/0/*," XPUB "/1/*," XPUB "/2/*," XPUB "/3/*," XPUB "/4/*," XPUB "/5/*," XPUB "/6/*))", 4},
        {"tr(" XPUB "/*)", 2},
        {"tr(" XPUB "/*,pk(" XPUB "/1))", 6},
        {"tr(" XPUB "/*,{pk(" XPUB "/1),pk(" XPUB "/2)})", 9},
    };
    for (size_t i = 0; i < ARRAYLEN(cases); i++) {
        char address[BTC_ADDRESS_MAX_SIZE];
        btc_error error;
        btc_descriptor* descriptor = parse(cases[i].text, &error);
        u_assert_int_eq(error, BTC_OK);
        alloc_count_start();
        error = btc_descriptor_get_address(descriptor, 0, 7, address, sizeof(address));
        const size_t count = alloc_count_requests();
        const btc_error inner_error = btc_descriptor_get_inner_scripts(descriptor, 0, 7, NULL, NULL);
        const long in_use = alloc_count_in_use();
        alloc_count_stop();
        btc_descriptor_free(descriptor);
        u_assert_int_eq(error, BTC_OK);
        u_assert_int_eq(inner_error, BTC_OK);
        u_assert_int_eq(count, cases[i].count);
        u_assert_int_eq(in_use, 0);
    }
}

/* Reads a text and writes it again, with or without the private keys. NULL after an error */
static char* rewrite(const char* text, bool with_private_keys, btc_error* error_out)
{
    char* result = (char*)text;
    btc_descriptor* descriptor = parse(text, error_out);
    if (!descriptor)
        return NULL;
    *error_out = with_private_keys ? btc_descriptor_to_private_text(descriptor, &result) : btc_descriptor_to_text(descriptor, &result);
    btc_descriptor_free(descriptor);
    return result;
}

/* both have the same scripts, for each path and some indexes */
static bool same_scripts(const char* a_text, const char* b_text)
{
    btc_error a_error, b_error;
    btc_descriptor *a = parse(a_text, &a_error), *b = parse(b_text, &b_error);
    bool same = a && b && btc_descriptor_is_range(a) == btc_descriptor_is_range(b) && btc_descriptor_get_path_count(a) == btc_descriptor_get_path_count(b);
    for (size_t path = 0; same && path < btc_descriptor_get_path_count(a); path++) {
        for (uint32_t index = 0; same && index < (btc_descriptor_is_range(a) ? 3 : 1); index++) {
            char *a_hex = script_hex(a, path, index, &a_error), *b_hex = script_hex(b, path, index, &b_error);
            same = a_error == b_error && strcmp(a_hex, b_hex) == 0;
            btc_free(a_hex);
            btc_free(b_hex);
        }
    }
    btc_descriptor_free(a);
    btc_descriptor_free(b);
    return same;
}

/* xprv, tprv or a WIF, wherever it is in the text */
static bool contains_private_key(const char* text)
{
    static const char base58[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    btc_key key;
    for (; *text; text++) {
        const size_t len = strspn(text, base58);
        if (len >= 107 && strncmp(text + 1, "prv", 3) == 0)
            return true;
        if (len == 52 || len == 51) {
            char wif[53] = {0};
            memcpy(wif, text, len);
            if (btc_privkey_decode_wif(wif, &btc_chainparams_main, &key) || btc_privkey_decode_wif(wif, &btc_chainparams_test, &key))
                return true;
        }
    }
    return false;
}

void test_descriptor_write(void)
{
    btc_error error;
    /* the public texts of Bitcoin Core */
    for (size_t i = 0; i < ARRAYLEN(descriptor_public_vectors); i++) {
        const struct descriptor_public_vector* v = &descriptor_public_vectors[i];
        char* text = rewrite(v->text, false, &error);
        u_assert_int_eq(error, BTC_OK);
        const size_t len = strcspn(v->public_text, "#");
        const bool ok = strlen(text) == len + 9 && strncmp(text, v->public_text, len) == 0 && (!v->public_text[len] || strcmp(text, v->public_text) == 0);
        if (!ok)
            printf("%s\n%s\n", text, v->public_text);
        btc_free(text);
        u_assert_int_eq(ok, true);
    }

    /* all others: the scripts are the same as before, and no private key is in the public text */
    int with_private_key = 0;
    for (size_t i = 0; i < ARRAYLEN(descriptor_vectors) + ARRAYLEN(descriptor_paths_vectors); i++) {
        const char* text = i < ARRAYLEN(descriptor_vectors) ? descriptor_vectors[i].text : descriptor_paths_vectors[i - ARRAYLEN(descriptor_vectors)].text;
        char* public_text = rewrite(text, false, &error);
        const bool is_private = contains_private_key(text);
        if (error == BTC_ERR_UNSUPPORTED_SCRIPT) {
            /* there is a hardened step in <> */
            u_assert_is_null(public_text);
            u_assert_int_eq(is_private && strchr(text, '<'), true);
        } else {
            u_assert_int_eq(error, BTC_OK);
            u_assert_int_eq(contains_private_key(public_text), false);
            if (strstr(public_text, "/*h") && is_private) {
                char* hex;
                btc_descriptor* descriptor = parse(public_text, &error);
                u_assert_int_eq(error, BTC_OK);
                hex = script_hex(descriptor, 0, 0, &error);
                u_assert_int_eq(error, BTC_ERR_NO_KEY);
                btc_free(hex);
                btc_descriptor_free(descriptor);
            } else {
                if (!same_scripts(text, public_text))
                    printf("%s\n%s\n", text, public_text);
                u_assert_int_eq(same_scripts(text, public_text), true);
            }
            /* writing it once more changes nothing */
            char* again = rewrite(public_text, false, &error);
            u_assert_str_eq(again, public_text);
            btc_free(again);
            btc_free(public_text);
        }

        /* the private text is the original one, always with h, and without zeros at the beginning of a number */
        char* private_text = rewrite(text, true, &error);
        u_assert_int_eq(error, is_private ? BTC_OK : BTC_ERR_NO_KEY);
        u_assert_int_eq(private_text != NULL, is_private);
        if (!is_private)
            continue;
        with_private_key++;
        char* expected = btc_calloc(1, strlen(text) + 1);
        size_t len = 0;
        for (const char* c = text; *c && *c != '#'; c++)
            expected[len++] = *c == '\'' ? 'h' : *c;
        u_assert_int_eq(strlen(private_text), len + 9);
        u_assert_int_eq(strncmp(private_text, expected, len), 0);
        u_assert_int_eq(same_scripts(text, private_text), true);
        btc_free(expected);
        btc_free(private_text);
    }
    u_assert_int_eq(with_private_key > 50, true);

    static const struct {
        const char* text;
        const char* public_text; /* NULL if it isn't possible */
        const char* private_text;
    } vectors[] = {
        /* one xpub can't stand for two paths */
        {"wpkh(" XPRV "/<0h;1>)", NULL, "wpkh(" XPRV "/<0h;1>)"},
        {"wpkh(" XPRV "/<0;1h>/*)", NULL, "wpkh(" XPRV "/<0;1h>/*)"},
        {"wpkh(" XPRV "/<0;1>/2h/*)", NULL, "wpkh(" XPRV "/<0;1>/2h/*)"},
        {"tr(" XONLY ",{pk(" XONLY "),pk(" XPRV "/<0;1>/2h)})", NULL, "tr(" XONLY ",{pk(" XONLY "),pk(" XPRV "/<0;1>/2h)})"},
        /* with a hardened star, the path stays complete, like in Bitcoin Core */
        {"wpkh(" XPRV "/<0h;1>/2'/*')", "wpkh(" XPUB "/<0h;1>/2h/*h)", "wpkh(" XPRV "/<0h;1>/2h/*h)"},
        /* an xpub with a hardened step stays what it is */
        {"wpkh(" XPUB "/0'/<1;2'>/*)", "wpkh(" XPUB "/0h/<1;2h>/*)", NULL},
        /* only one of the keys is private */
        {"wsh(multi(1," XPUB "/0/*," WIF "," PUBKEY "))", "wsh(multi(1," XPUB "/0/*,03" XONLY "," PUBKEY "))", "wsh(multi(1," XPUB "/0/*," WIF "," PUBKEY "))"},
        {"tr([D34DB33F/1/0002']" WIF ",sortedmulti_a(01,02" XONLY "," XONLY "))", "tr([d34db33f/1/2h]" XONLY ",sortedmulti_a(1,02" XONLY "," XONLY "))", "tr([d34db33f/1/2h]" WIF ",sortedmulti_a(1,02" XONLY "," XONLY "))"},
        {"pk([d34db33f]" XPUB ")", "pk([d34db33f]" XPUB ")", NULL},
        {"pkh(" UNCOMPRESSED ")", "pkh(" UNCOMPRESSED ")", NULL},
        {"raw(DEADbeef)", "raw(deadbeef)", NULL},
        {"addr(BC1QCR8TE4KR609GCAWUTMRZA0J4XV80JY8Z306FYU)", "addr(bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu)", NULL},
        {"addr(3PUNyaW7M55oKWJ3kDukwk9bsKvryra15j)", "addr(3PUNyaW7M55oKWJ3kDukwk9bsKvryra15j)", NULL},
    };
    for (size_t i = 0; i < ARRAYLEN(vectors); i++) {
        char* public_text = rewrite(vectors[i].text, false, &error);
        u_assert_int_eq(error, vectors[i].public_text ? BTC_OK : BTC_ERR_UNSUPPORTED_SCRIPT);
        u_assert_int_eq(public_text != NULL, vectors[i].public_text != NULL);
        if (public_text) {
            u_assert_int_eq(contains_private_key(public_text), false);
            if (!strstr(public_text, "/*h"))
                u_assert_int_eq(same_scripts(public_text, vectors[i].text), true);
            u_assert_int_eq(strlen(public_text), strlen(vectors[i].public_text) + 9);
            u_assert_int_eq(strncmp(public_text, vectors[i].public_text, strlen(vectors[i].public_text)), 0);
        }
        btc_free(public_text);
        char* private_text = rewrite(vectors[i].text, true, &error);
        u_assert_int_eq(error, vectors[i].private_text ? BTC_OK : BTC_ERR_NO_KEY);
        u_assert_int_eq(private_text != NULL, vectors[i].private_text != NULL);
        if (private_text) {
            u_assert_int_eq(strlen(private_text), strlen(vectors[i].private_text) + 9);
            u_assert_int_eq(strncmp(private_text, vectors[i].private_text, strlen(vectors[i].private_text)), 0);
        }
        btc_free(private_text);
    }

    /* The origin gets all steps up to the last hardened one. The fingerprint of XPRV is bd16bee5, see the vectors of
       Bitcoin Core */
    static const struct {
        const char* origin;
        const char* path;
        const char* public_origin;
        const char* derived; /* the path of the xpub */
        const char* public_path;
    } origins[] = {
        {"", "/84h/0h/0h/<0;1>/*", "[bd16bee5/84h/0h/0h]", "m/84h/0h/0h", "/<0;1>/*"},
        {"", "/0/1h/2/<3;4h>/*h", "", "m/", "/0/1h/2/<3;4h>/*h"},
        {"", "/0/1h/2/3h/4/<5;6>/7/*", "[bd16bee5/0/1h/2/3h]", "m/0/1h/2/3h", "/4/<5;6>/7/*"},
        {"[d34db33f/5]", "/0/1h/2", "[d34db33f/5/0/1h]", "m/0/1h", "/2"},
        {"[d34db33f/5h/6h]", "/7/*", "[d34db33f/5h/6h]", "m/", "/7/*"},
        {"[d34db33f]", "/2147483647h", "[d34db33f/2147483647h]", "m/2147483647h", ""},
    };
    btc_hdnode master, node;
    u_assert_int_eq(btc_hdnode_deserialize(XPRV, &btc_chainparams_main, &master), true);
    for (size_t i = 0; i < ARRAYLEN(origins); i++) {
        char text[300], expected[300], xpub[128];
        u_assert_int_eq(btc_hdnode_derive(&master, origins[i].derived, &node), BTC_OK);
        u_assert_int_eq(btc_hdnode_serialize_public(&node, &btc_chainparams_main, xpub, sizeof(xpub)), true);
        snprintf(text, sizeof(text), "wpkh(%s" XPRV "%s)", origins[i].origin, origins[i].path);
        snprintf(expected, sizeof(expected), "wpkh(%s%s%s)", origins[i].public_origin, xpub, origins[i].public_path);
        char* public_text = rewrite(text, false, &error);
        u_assert_int_eq(error, BTC_OK);
        u_assert_int_eq(strlen(public_text), strlen(expected) + 9);
        u_assert_int_eq(strncmp(public_text, expected, strlen(expected)), 0);
        btc_free(public_text);
    }

    /* the shape of a tree survives */
    for (unsigned int i = 0; i < 100; i++) {
        unsigned int shape = i * 21000011;
        size_t next_key = 2;
        uint256 root;
        cstring* text = cstr_new("tr(" XONLY ",");
        write_tree(text, 1 + i % 15, &shape, &next_key, root);
        cstr_append_c(text, ')');
        char* written = rewrite(text->str, false, &error);
        u_assert_int_eq(strlen(written), text->len + 9);
        u_assert_int_eq(strncmp(written, text->str, text->len), 0);
        btc_free(written);
        cstr_free(text, true);
    }

    /* test networks */
    char tprv[128], text[300], *public_text, *private_text;
    u_assert_int_eq(btc_hdnode_serialize_private(&master, &btc_chainparams_test, tprv, sizeof(tprv)), true);
    snprintf(text, sizeof(text), "wsh(multi(1,%s/1h/*,cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA))", tprv);
    btc_descriptor* descriptor = parse_for(text, &btc_chainparams_test, &error, NULL);
    u_assert_int_eq(error, BTC_OK);
    u_assert_int_eq(btc_descriptor_to_text(descriptor, &public_text), BTC_OK);
    u_assert_int_eq(btc_descriptor_to_private_text(descriptor, &private_text), BTC_OK);
    u_assert_int_eq(strncmp(public_text, "wsh(multi(1,[bd16bee5/1h]tpub", 29), 0);
    u_assert_int_eq(contains_private_key(public_text), false);
    u_assert_int_eq(strncmp(private_text, text, strlen(text)), 0);
    btc_free(public_text);
    btc_free(private_text);

    /* arguments */
    public_text = text;
    u_assert_int_eq(btc_descriptor_to_text(NULL, &public_text), BTC_ERR_INVALID_ARGUMENT);
    u_assert_is_null(public_text);
    public_text = text;
    u_assert_int_eq(btc_descriptor_to_private_text(NULL, &public_text), BTC_ERR_INVALID_ARGUMENT);
    u_assert_is_null(public_text);
    u_assert_int_eq(btc_descriptor_to_text(descriptor, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_descriptor_to_private_text(descriptor, NULL), BTC_ERR_INVALID_ARGUMENT);
    btc_descriptor_free(descriptor);
}

/* the longest texts: all limits at the same time. The memory has to be enough from the beginning */
void test_descriptor_write_secrets(void)
{
    static const btc_mem_mapper mapper = {secret_malloc, secret_calloc, secret_realloc, secret_free};
    static const struct {
        const char* before;
        const char* key;
        const char* after;
        size_t keys;
    } vectors[] = {
        {"sh(wsh(sortedmulti(16", ",[d34db33f/2147483647h/2147483647h]" XPRV "/2147483647h/2147483647h/2147483647h/2147483647/<2147483646;2147483647>/*", ")))", 16},
        {"tr(" XPRV "/<2147483646h;2147483647h>/2147483647h/*h,sortedmulti_a(15", "," XPRV "/2147483647h/2147483647h/2147483647h/2147483647h/2147483647h/2147483647h/<2147483646h;2147483647h>/*h", "))", 15},
        {"wpkh(" XPRV "/<0h;1h>/*", "", ")", 1},
        {"tr(" XONLY ",{pk(" WIF "),pk(" XPRV "/1/*", "", ")})", 1},
        {"sh(multi(1,", UNCOMPRESSED "," UNCOMPRESSED "," UNCOMPRESSED "," UNCOMPRESSED "," UNCOMPRESSED "," UNCOMPRESSED "," XPRV, "))", 1},
    };
    btc_hdnode master;
    u_assert_int_eq(btc_hdnode_deserialize(XPRV, &btc_chainparams_main, &master), true);
    memcpy(secret_key, master.private_key, sizeof(secret_key));
    for (size_t i = 0; i < ARRAYLEN(vectors); i++) {
        cstring* text = cstr_new(vectors[i].before);
        for (size_t j = 0; j < vectors[i].keys; j++)
            cstr_append_buf(text, vectors[i].key, strlen(vectors[i].key));
        cstr_append_buf(text, vectors[i].after, strlen(vectors[i].after));
        btc_error error;
        btc_descriptor* descriptor = parse(text->str, &error);
        u_assert_int_eq(error, BTC_OK);

        char *public_text, *private_text;
        leaked_secrets = freed_blocks = 0;
        btc_mem_set_mapper(mapper);
        const btc_error public_error = btc_descriptor_to_text(descriptor, &public_text);
        const btc_error private_error = btc_descriptor_to_private_text(descriptor, &private_text);
        const int leaked = leaked_secrets;
        const bool same = private_text && strncmp(private_text, text->str, text->len) == 0;
        const bool is_public = !public_text || !contains_private_key(public_text);
        btc_free(public_text);
        btc_free(private_text);
        /* the test itself works: the private text wasn't erased */
        const int found = leaked_secrets;
        btc_mem_set_mapper_default();
        u_assert_int_eq(public_error, strstr(vectors[i].before, "wpkh(") ? BTC_ERR_UNSUPPORTED_SCRIPT : BTC_OK);
        u_assert_int_eq(private_error, BTC_OK);
        u_assert_int_eq(same, true);
        u_assert_int_eq(is_public, true);
        u_assert_int_eq(leaked, 0);
        u_assert_int_eq(found, 1);
        btc_descriptor_free(descriptor);
        cstr_free(text, true);
    }

    /* Every number of keys and steps. A text that has to move while it grows leaves a copy of the keys */
    for (size_t keys = 1; keys <= 15; keys++) {
        for (size_t steps = 0; steps <= 7; steps++) {
            cstring* text = cstr_new("tr(" XONLY ",multi_a(1");
            btc_error error;
            for (size_t i = 0; i < keys; i++) {
                cstr_append_buf(text, "," XPRV, strlen(XPRV) + 1);
                for (size_t j = 0; j < steps; j++)
                    cstr_append_buf(text, "/2147483647h", 12);
                cstr_append_buf(text, "/*", 2);
            }
            cstr_append_buf(text, "))", 2);
            btc_descriptor* descriptor = parse(text->str, &error);
            u_assert_int_eq(error, BTC_OK);
            char* private_text;
            leaked_secrets = 0;
            btc_mem_set_mapper(mapper);
            const btc_error private_error = btc_descriptor_to_private_text(descriptor, &private_text);
            const int leaked = leaked_secrets;
            btc_free(private_text);
            btc_mem_set_mapper_default();
            u_assert_int_eq(private_error, BTC_OK);
            u_assert_int_eq(leaked, 0);
            btc_descriptor_free(descriptor);
            cstr_free(text, true);
        }
    }
}

void test_descriptor_account(void)
{
    /* the words in BIP49, BIP84 and BIP86. The addresses are from there, and the fingerprint is the one of this seed */
    btc_hdnode master, node;
    btc_descriptor* descriptor;
    u_assert_int_eq(btc_hdnode_from_mnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", NULL, &master), BTC_OK);
    const struct {
        btc_address_type type;
        const btc_chainparams* chain;
        const char* addresses[3]; /* receiving 0 and 1, change 0. NULL if it isn't in the BIP */
    } vectors[] = {
        {BTC_ADDRESS_P2WPKH, &btc_chainparams_main, {"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g", "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"}},
        {BTC_ADDRESS_P2TR, &btc_chainparams_main, {"bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr", "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh", "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7"}},
        {BTC_ADDRESS_P2SH_P2WPKH, &btc_chainparams_test, {"2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2", NULL, NULL}},
        {BTC_ADDRESS_P2SH_P2WPKH, &btc_chainparams_regtest, {"2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2", NULL, NULL}},
    };
    char address[BTC_ADDRESS_MAX_SIZE];
    for (size_t i = 0; i < ARRAYLEN(vectors); i++) {
        u_assert_int_eq(btc_descriptor_from_master_key(&master, vectors[i].type, 0, vectors[i].chain, &descriptor), BTC_OK);
        for (size_t j = 0; j < 3; j++) {
            if (!vectors[i].addresses[j])
                continue;
            u_assert_int_eq(btc_descriptor_get_address(descriptor, j / 2, j % 2, address, sizeof(address)), BTC_OK);
            u_assert_str_eq(address, vectors[i].addresses[j]);
        }
        btc_descriptor_free(descriptor);
    }

    /* all types, networks and some accounts, compared with the functions for keys and addresses */
    const btc_chainparams* const chains[] = {&btc_chainparams_main, &btc_chainparams_test, &btc_chainparams_regtest};
    static const struct {
        btc_address_type type;
        int purpose;
        const char* before;
        const char* after;
    } types[] = {
        {BTC_ADDRESS_P2PKH, 44, "pkh(", ")"},
        {BTC_ADDRESS_P2SH_P2WPKH, 49, "sh(wpkh(", "))"},
        {BTC_ADDRESS_P2WPKH, 84, "wpkh(", ")"},
        {BTC_ADDRESS_P2TR, 86, "tr(", ")"},
    };
    static const uint32_t accounts[] = {0, 1, 0x7fffffff};
    for (size_t i = 0; i < ARRAYLEN(chains) * ARRAYLEN(types) * ARRAYLEN(accounts); i++) {
        const btc_chainparams* chain = chains[i % 3];
        const uint32_t account = accounts[i / 3 % 3];
        const size_t t = i / 9;
        char path[80], expected[300], key[128], *text;
        const int coin = i % 3 == 0 ? 0 : 1;
        u_assert_int_eq(btc_descriptor_from_master_key(&master, types[t].type, account, chain, &descriptor), BTC_OK);
        u_assert_int_eq(btc_descriptor_is_range(descriptor), true);
        u_assert_int_eq(btc_descriptor_get_path_count(descriptor), 2);
        u_assert_int_eq(btc_descriptor_has_private_key(descriptor), true);

        /* the texts. 73c5da0a is the fingerprint of these words in many other projects */
        snprintf(path, sizeof(path), "m/%dh/%dh/%uh", types[t].purpose, coin, (unsigned int)account);
        u_assert_int_eq(btc_hdnode_derive(&master, path, &node), BTC_OK);
        for (int is_private = 0; is_private < 2; is_private++) {
            u_assert_int_eq(is_private ? btc_hdnode_serialize_private(&node, chain, key, sizeof(key)) : btc_hdnode_serialize_public(&node, chain, key, sizeof(key)), true);
            snprintf(expected, sizeof(expected), "%s[73c5da0a/%s]%s/<0;1>/*%s", types[t].before, path + 2, key, types[t].after);
            u_assert_int_eq(is_private ? btc_descriptor_to_private_text(descriptor, &text) : btc_descriptor_to_text(descriptor, &text), BTC_OK);
            u_assert_int_eq(strlen(text), strlen(expected) + 9);
            u_assert_int_eq(strncmp(text, expected, strlen(expected)), 0);
            btc_free(text);
        }

        for (size_t j = 0; j < 4; j++) {
            const uint32_t index = j < 2 ? 0 : 0x7fffffff;
            char expected_address[BTC_ADDRESS_MAX_SIZE];
            btc_pubkey pubkey = {.compressed = true};
            snprintf(path, sizeof(path), "m/%dh/%dh/%uh/%d/%u", types[t].purpose, coin, (unsigned int)account, (int)(j % 2), (unsigned int)index);
            u_assert_int_eq(btc_hdnode_derive(&master, path, &node), BTC_OK);
            memcpy(pubkey.pubkey, node.public_key, sizeof(node.public_key));
            u_assert_int_eq(btc_address_from_pubkey(&pubkey, types[t].type, chain, expected_address, sizeof(expected_address)), BTC_OK);
            u_assert_int_eq(btc_descriptor_get_address(descriptor, j % 2, index, address, sizeof(address)), BTC_OK);
            u_assert_str_eq(address, expected_address);
        }
        btc_descriptor_free(descriptor);
    }

    /* the network is recognized by its content, and not by the address of the constant */
    btc_chainparams copy = btc_chainparams_main;
    char* text;
    u_assert_int_eq(btc_descriptor_from_master_key(&master, BTC_ADDRESS_P2WPKH, 0, &copy, &descriptor), BTC_OK);
    u_assert_int_eq(btc_descriptor_to_text(descriptor, &text), BTC_OK);
    u_assert_int_eq(strstr(text, "/84h/0h/0h]xpub") != NULL, true);
    btc_free(text);
    btc_descriptor_free(descriptor);

    /* a master key with a wrong public key still has the right fingerprint */
    node = master;
    memset(node.public_key, 0, sizeof(node.public_key));
    u_assert_int_eq(btc_descriptor_from_master_key(&node, BTC_ADDRESS_P2WPKH, 0, &btc_chainparams_main, &descriptor), BTC_OK);
    u_assert_int_eq(btc_descriptor_to_text(descriptor, &text), BTC_OK);
    u_assert_int_eq(strncmp(text, "wpkh([73c5da0a/84h/0h/0h]", 25), 0);
    btc_free(text);
    btc_descriptor_free(descriptor);

    /* errors */
    btc_hdnode child, public_master = master, invalid = master;
    memset(public_master.private_key, 0, sizeof(public_master.private_key));
    memset(invalid.private_key, 0xff, sizeof(invalid.private_key));
    u_assert_int_eq(btc_hdnode_derive(&master, "m/84h/0h/0h", &child), BTC_OK);
    const struct {
        const btc_hdnode* master;
        int type;
        uint32_t account;
        const btc_chainparams* chain;
        btc_error error;
    } calls[] = {
        {&child, BTC_ADDRESS_P2WPKH, 0, &btc_chainparams_main, BTC_ERR_INVALID_KEY},
        {&public_master, BTC_ADDRESS_P2WPKH, 0, &btc_chainparams_main, BTC_ERR_NO_KEY},
        {&invalid, BTC_ADDRESS_P2WPKH, 0, &btc_chainparams_main, BTC_ERR_INVALID_KEY},
        {&master, 4, 0, &btc_chainparams_main, BTC_ERR_INVALID_ARGUMENT},
        {&master, BTC_ADDRESS_P2WPKH, 0x80000000, &btc_chainparams_main, BTC_ERR_INVALID_ARGUMENT},
        {&master, BTC_ADDRESS_P2WPKH, 0, NULL, BTC_ERR_INVALID_ARGUMENT},
        {NULL, BTC_ADDRESS_P2WPKH, 0, &btc_chainparams_main, BTC_ERR_INVALID_ARGUMENT},
    };
    alloc_count_start();
    for (size_t i = 0; i < ARRAYLEN(calls); i++) {
        descriptor = (btc_descriptor*)&master;
        u_assert_int_eq(btc_descriptor_from_master_key(calls[i].master, (btc_address_type)calls[i].type, calls[i].account, calls[i].chain, &descriptor), calls[i].error);
        u_assert_is_null(descriptor);
    }
    u_assert_int_eq(alloc_count_in_use(), 0);
    alloc_count_stop();
    u_assert_int_eq(btc_descriptor_from_master_key(&master, BTC_ADDRESS_P2WPKH, 0, &btc_chainparams_main, NULL), BTC_ERR_INVALID_ARGUMENT);
}
