/**********************************************************************
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <string.h>

#include <btc/base58.h>
#include <btc/bip32.h>
#include <btc/cstr.h>
#include <btc/script.h>
#include <btc/segwit_addr.h>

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
