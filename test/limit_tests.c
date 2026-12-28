/**********************************************************************
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <string.h>

#include <btc/base58.h>
#include <btc/bip32.h>
#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/descriptor.h>
#include <btc/memory.h>
#include <btc/script.h>
#include <btc/segwit_addr.h>
#include <btc/tx.h>
#include <btc/vector.h>

#include "utest.h"

/* the largest values that are accepted, and the first ones that aren't */
void test_limits(void)
{
    /* every digit in a path, and the last index before the hardened ones */
    btc_hdnode master, expected, node;
    const uint8_t seed[16] = {1, 2, 3};
    u_assert_int_eq(btc_hdnode_from_seed(seed, sizeof(seed), &master), true);
    expected = master;
    u_assert_int_eq(btc_hdnode_private_ckd(&expected, 9), true);
    u_assert_int_eq(btc_hdnode_private_ckd_prime(&expected, 1234567890), true);
    u_assert_int_eq(btc_hdnode_private_ckd(&expected, 0x7fffffff), true);
    u_assert_int_eq(btc_hdnode_derive(&master, "m/9/1234567890h/2147483647", &node), BTC_OK);
    u_assert_mem_eq(&node, &expected, sizeof(node));
    u_assert_int_eq(btc_hdnode_derive(&master, "m/9/1234567890h/2147483648", &node) != BTC_OK, true);
    u_assert_int_eq(btc_hdnode_derive(&master, "m/:", &node) != BTC_OK, true); /* the character after '9' */

    /* the first byte that is behind the table of the digits */
    uint8_t data[8];
    size_t size = sizeof(data);
    u_assert_int_eq(btc_base58_decode(data, &size, "2\x7f"), false);
    size = sizeof(data);
    u_assert_int_eq(btc_base58_decode(data, &size, "2\x80"), false);
    size = sizeof(data);
    u_assert_int_eq(btc_base58_decode(data, &size, "2z"), true);

    /* an address has up to 90 characters: 18 or 19 of them here, the separator, 65 for the program and 6 for the checksum */
    char address[128];
    uint8_t program[40], decoded[40];
    size_t decoded_len = 0;
    int version = -1;
    memset(program, 0x5a, sizeof(program));
    u_assert_int_eq(btc_segwit_addr_encode(address, "abcdefghijklmnopqr", 1, program, sizeof(program)), 1);
    u_assert_int_eq((int)strlen(address), 90);
    u_assert_int_eq(btc_segwit_addr_decode(&version, decoded, &decoded_len, "abcdefghijklmnopqr", address), 1);
    u_assert_int_eq(version, 1);
    u_assert_int_eq((int)decoded_len, 40);
    u_assert_mem_eq(decoded, program, sizeof(program));
    u_assert_int_eq(btc_segwit_addr_encode(address, "abcdefghijklmnopqrs", 1, program, sizeof(program)), 0);

    /* the smallest opcode for each size */
    static const struct {
        size_t size;
        const char* start;
        size_t start_len;
    } pushes[] = {
        {75, "\x4b", 1},
        {76, "\x4c\x4c", 2},
        {255, "\x4c\xff", 2},
        {256, "\x4d\x00\x01", 3},
        {65535, "\x4d\xff\xff", 3},
        {65536, "\x4e\x00\x00\x01\x00", 5},
    };
    uint8_t* bytes = btc_calloc(1, 65536);
    for (size_t i = 0; i < sizeof(pushes) / sizeof(pushes[0]); i++) {
        cstring* script = cstr_new_sz(16);
        btc_script_append_pushdata(script, bytes, pushes[i].size);
        u_assert_int_eq(script->len, pushes[i].start_len + pushes[i].size);
        u_assert_mem_eq(script->str, pushes[i].start, pushes[i].start_len);
        cstr_free(script, true);
    }
    btc_free(bytes);

    /* nothing, and everything up to the end */
    cstring* s = cstr_new("abcdef");
    u_assert_int_eq(cstr_erase(s, 2, 0), 1);
    u_assert_str_eq(s->str, "abcdef");
    u_assert_int_eq(cstr_erase(s, 2, 5), 0);
    u_assert_int_eq(cstr_erase(s, 6, 1), 0);
    u_assert_str_eq(s->str, "abcdef");
    u_assert_int_eq(cstr_erase(s, 2, 4), 1);
    u_assert_str_eq(s->str, "ab");
    u_assert_int_eq(s->len, 2);
    cstr_free(s, true);
}

#define LIMIT_PUBKEY "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"

/* the text of an address with the letters of one case changed to the other one */
static void change_case(char* text, bool to_upper, char except)
{
    for (; *text; text++) {
        if (*text == except)
            continue;
        if (to_upper && *text >= 'a' && *text <= 'z')
            *text = (char)(*text - 'a' + 'A');
        else if (!to_upper && *text >= 'A' && *text <= 'Z')
            *text = (char)(*text - 'A' + 'a');
    }
}

static bool decodes(const char* hrp, const char* address)
{
    uint8_t program[40];
    size_t len = 0;
    int version = -1;
    return btc_segwit_addr_decode(&version, program, &len, hrp, address) == 1;
}

/* the first and the last character of each range in a bech32 address */
void test_limits_bech32(void)
{
    static const struct {
        const char* hrp;
        int valid;
    } prefixes[] = {{"!", 1}, {"~", 1}, {"@", 1}, {"[", 1}, {"a", 1}, {"z", 1}, {" ", 0}, {"\x7f", 0}, {"A", 0}, {"Z", 0}};
    char address[128], changed[128];
    uint8_t program[20];
    for (size_t i = 0; i < sizeof(program); i++)
        program[i] = (uint8_t)(i * 9); /* its text has an 'a' and a 'z' */
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        u_assert_int_eq(btc_segwit_addr_encode(address, prefixes[i].hrp, 0, program, sizeof(program)), prefixes[i].valid);
        if (prefixes[i].valid)
            u_assert_int_eq(decodes(prefixes[i].hrp, address), true);
    }
    /* something has to be in front of the separator */
    u_assert_int_eq(btc_segwit_addr_encode(address, "", 0, program, sizeof(program)), 1);
    u_assert_int_eq(address[0], '1');
    u_assert_int_eq(decodes("", address), false);

    /* all in upper case is the same address, a single character in the other case is refused */
    static const char* const letters[] = {"a", "z"};
    for (size_t i = 0; i < 2; i++) {
        const char lower = letters[i][0];
        const char upper = (char)(lower - 'a' + 'A');
        u_assert_int_eq(btc_segwit_addr_encode(address, letters[i], 0, program, sizeof(program)), 1);
        strcpy(changed, address);
        change_case(changed, true, 0);
        u_assert_int_eq(decodes(letters[i], changed), true);
        /* in the prefix */
        changed[0] = lower;
        u_assert_int_eq(decodes(letters[i], changed), false);
        strcpy(changed, address);
        changed[0] = upper;
        u_assert_int_eq(decodes(letters[i], changed), false);
        /* and behind it */
        u_assert_int_eq(btc_segwit_addr_encode(address, "2", 0, program, sizeof(program)), 1);
        u_assert_int_eq(strchr(address + 2, lower) != NULL, true);
        strcpy(changed, address);
        change_case(changed, true, lower);
        u_assert_int_eq(decodes("2", changed), false);
        strcpy(changed, address);
        *strchr(changed + 2, lower) = upper;
        u_assert_int_eq(decodes("2", changed), false);
    }

    /* 8 characters are 5 bytes. One more has 5 bits that belong to nothing */
    u_assert_int_eq(decodes("bc", "bc1pllllllllphfqh3"), true);
    u_assert_int_eq(decodes("bc", "bc1pllllllllqywkqd2"), false);
}

static btc_error parse_descriptor(const char* text)
{
    char* with_checksum = NULL;
    btc_descriptor* descriptor = NULL;
    btc_error error = btc_descriptor_add_checksum(text, &with_checksum);
    if (!error)
        error = btc_descriptor_from_text(with_checksum, &btc_chainparams_main, &descriptor, NULL);
    btc_descriptor_free(descriptor);
    btc_free(with_checksum);
    return error;
}

/* sizes that are exactly enough */
void test_limits_sizes(void)
{
    /* base58: the text and its 0 */
    const uint8_t data[4] = {0, 1, 2, 3};
    char text[16], address[BTC_ADDRESS_MAX_SIZE];
    size_t size = sizeof(text);
    u_assert_int_eq(btc_base58_encode(text, &size, data, sizeof(data)), true);
    const size_t needed = strlen(text) + 1;
    u_assert_int_eq(size, needed);
    size = needed;
    u_assert_int_eq(btc_base58_encode(text, &size, data, sizeof(data)), true);
    size = needed - 1;
    u_assert_int_eq(btc_base58_encode(text, &size, data, sizeof(data)), false);
    u_assert_int_eq(size, needed);
    u_assert_int_eq(btc_base58_encode_check(data, 0, text, sizeof(text)) > 0, true); /* only the checksum */
    uint160 hash = {0};
    u_assert_int_eq(btc_p2pkh_addr_from_hash160(hash, &btc_chainparams_main, address, 5), false);
    u_assert_int_eq(btc_p2sh_addr_from_hash160(hash, &btc_chainparams_main, address, 5), false);

    /* a key: no seed, and no space for the text */
    btc_hdnode node;
    u_assert_int_eq(btc_hdnode_from_seed(data, 0, &node), false);
    u_assert_int_eq(btc_hdnode_from_seed(data, sizeof(data), &node), true);
    text[0] = 'x';
    u_assert_int_eq(btc_hdnode_serialize_public(&node, &btc_chainparams_main, text, 0), false);
    u_assert_int_eq(btc_hdnode_serialize_private(&node, &btc_chainparams_main, text, 0), false);
    u_assert_int_eq(btc_hdnode_get_p2pkh_address(&node, &btc_chainparams_main, text, 0), false);
    u_assert_int_eq(text[0], 'x');

    /* a string gets the next power of two that has space for the 0 */
    cstring* s = cstr_new_sz(7);
    u_assert_int_eq(s->alloc, 8);
    cstr_free(s, true);
    s = cstr_new_sz(8);
    u_assert_int_eq(s->alloc, 16);

    /* a script of 10000 bytes can be spent, a longer one can't */
    cstr_resize(s, 10000);
    memset(s->str, 0x51, s->len);
    u_assert_int_eq(btc_script_get_dust_limit(s) > 0, true);
    cstr_append_c(s, 0x51);
    u_assert_int_eq(btc_script_get_dust_limit(s) > 0, false);
    cstr_free(s, true);

    /* an output can have no value, but not less */
    btc_tx* tx = btc_tx_new();
    uint256 puzzle = {0};
    u_assert_int_eq(btc_tx_add_puzzle_out(tx, 0, puzzle, sizeof(puzzle)), true);
    u_assert_int_eq(btc_tx_add_puzzle_out(tx, -1, puzzle, sizeof(puzzle)), false);
    u_assert_int_eq(btc_tx_add_p2pkh_hash160_out(tx, 0, hash), true);
    u_assert_int_eq(btc_tx_add_p2pkh_hash160_out(tx, -1, hash), false);
    u_assert_int_eq(btc_tx_add_p2sh_hash160_out(tx, 0, hash), true);
    u_assert_int_eq(btc_tx_add_p2sh_hash160_out(tx, -1, hash), false);
    u_assert_int_eq(btc_tx_add_address_out(tx, &btc_chainparams_main, 0, "1111111111111111111114oLvT2"), true);
    u_assert_int_eq(btc_tx_add_address_out(tx, &btc_chainparams_main, -1, "1111111111111111111114oLvT2"), false);
    u_assert_int_eq(tx->vout->len, 4);
    btc_tx_free(tx);

    /* a vector that is full: the first element, one that isn't there, and all elements */
    int elements[9];
    vector* vec = vector_new(8, NULL);
    for (int i = 0; i < 8; i++)
        vector_add(vec, &elements[i]);
    u_assert_int_eq(vec->alloc, 8);
    u_assert_int_eq((int)vector_find(vec, &elements[8]), -1);
    u_assert_int_eq(vector_remove(vec, &elements[0]), true);
    u_assert_int_eq(vec->len, 7);
    vector_free(vec, true);
    vec = vector_new(8, NULL);
    u_assert_int_eq(vector_resize(vec, 8), true);
    u_assert_int_eq(vec->alloc, 8);
    vector_free(vec, true);

    /* three keys without a script hash around them, not four */
    u_assert_int_eq(parse_descriptor("multi(1," LIMIT_PUBKEY "," LIMIT_PUBKEY "," LIMIT_PUBKEY ")"), BTC_OK);
    u_assert_int_eq(parse_descriptor("multi(1," LIMIT_PUBKEY "," LIMIT_PUBKEY "," LIMIT_PUBKEY "," LIMIT_PUBKEY ")"), BTC_ERR_INVALID_DATA);
}
