/**********************************************************************
 * Copyright (c) 2014-present The Bitcoin Core developers             *
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The RIPEMD160 and HMAC vectors are from src/test/crypto_tests.cpp of
   Bitcoin Core v32.1. They cover the RFC 4231 cases and keys that are one
   byte shorter, equal and one byte longer than a block. */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <btc/base58.h>
#include <btc/hash.h>
#include <btc/hmac.h>
#include <btc/ripemd160.h>
#include <btc/sha2.h>
#include <btc/utils.h>

#include "../src/sha256_impl.h"
#include "utest.h"

struct ripemd160_vector {
    const char* msg;
    const char* digest_hex;
};

static const struct ripemd160_vector ripemd160_vectors[] = {
    {"",
     "9c1185a5c5e9fc54612808977ee8f548b2258d31"},
    {"abc",
     "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"},
    {"message digest",
     "5d0689ef49d2fae572b881b123a85ffa21595f36"},
    {"secure hash algorithm",
     "20397528223b6a5f4cbc2808aba0464e645544f9"},
    {"RIPEMD160 is considered to be safe",
     "a7d78608c7af8a8e728778e81576870734122b66"},
    {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "12a053384a9c0c88e405a06c27dcf49ada62eb2b"},
    {"For this sample, this 63-byte string will be used as input data",
     "de90dbfee14b63fb5abf27c2ad4a82aaa5f27a11"},
    {"This is exactly 64 bytes long, not counting the terminating byte",
     "eda31d51d3a623b81e19eb02e24ff65d27d67b37"}
};

struct hmac_vector {
    const char* key_hex;
    const char* msg_hex;
    const char* mac_hex;
};

static const struct hmac_vector hmac_sha256_vectors[] = {
    {"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
     "4869205468657265",
     "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"},
    {"4a656665",
     "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
     "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"},
    {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
     "dddd",
     "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"},
    {"0102030405060708090a0b0c0d0e0f10111213141516171819",
     "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
     "cdcd",
     "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"},
    {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d2048617368204b6579"
     "204669727374",
     "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"},
    {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "5468697320697320612074657374207573696e672061206c6172676572207468616e20626c6f636b2d73697a65206b65"
     "7920616e642061206c6172676572207468616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565"
     "647320746f20626520686173686564206265666f7265206265696e6720757365642062792074686520484d414320616c"
     "676f726974686d2e",
     "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"},
    {"4a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a656665"
     "4a6566654a6566654a6566654a6566",
     "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
     "9de4b546756c83516720a4ad7fe7bdbeac4298c6fdd82b15f895a6d10b0769a6"},
    {"4a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a656665"
     "4a6566654a6566654a6566654a656665",
     "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
     "528c609a4c9254c274585334946b7c2661bad8f1fc406b20f6892478d19163dd"},
    {"4a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a656665"
     "4a6566654a6566654a6566654a6566654a",
     "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
     "d06af337f359a2330deffb8e3cbe4b5b7aa8ca1f208528cdbd245d5dc63c4483"}
};

static const struct hmac_vector hmac_sha512_vectors[] = {
    {"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
     "4869205468657265",
     "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4"
     "be9d914eeb61f1702e696c203a126854"},
    {"4a656665",
     "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
     "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fd"
     "caeab1a34d4a6b4b636e070a38bce737"},
    {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
     "dddd",
     "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807"
     "b946a337bee8942674278859e13292fb"},
    {"0102030405060708090a0b0c0d0e0f10111213141516171819",
     "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
     "cdcd",
     "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063"
     "a5f19741120c4f2de2adebeb10a298dd"},
    {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d2048617368204b6579"
     "204669727374",
     "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e52"
     "95e64f73f63f0aec8b915a985d786598"},
    {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "5468697320697320612074657374207573696e672061206c6172676572207468616e20626c6f636b2d73697a65206b65"
     "7920616e642061206c6172676572207468616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565"
     "647320746f20626520686173686564206265666f7265206265696e6720757365642062792074686520484d414320616c"
     "676f726974686d2e",
     "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15"
     "134676fb6de0446065c97440fa8c6a58"},
    {"4a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a656665"
     "4a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a656665"
     "4a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566",
     "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
     "267424dfb8eeb999f3e5ec39a4fe9fd14c923e6187e0897063e5c9e02b2e624ac04413e762977df71a9fb5d562b37f89"
     "dfdfb930fce2ed1fa783bbc2a203d80e"},
    {"4a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a656665"
     "4a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a656665"
     "4a6566654a6566654a6566654a6566654a6566654a6566654a6566654a656665",
     "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
     "43aaac07bb1dd97c82c04df921f83b16a68d76815cd1a30d3455ad43a3d804842bb35462be42cc2e4b5902de4d204c1c"
     "66d93b47d1383e3e13a3788687d61258"},
    {"4a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a656665"
     "4a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a656665"
     "4a6566654a6566654a6566654a6566654a6566654a6566654a6566654a6566654a",
     "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
     "0b273325191cfc1b4b71d5075c8fcad67696309d292b1dad2cd23983a35feb8efb29795e79f2ef27f68cb1e16d76178c"
     "307a67beaad9456fac5fdffeadb16e2c"}
};

#define ARRAYLEN(a) (sizeof(a) / sizeof((a)[0]))
#define MILLION 1000000

static void check_hex(const uint8_t* bin, size_t len, const char* hex)
{
    char out[BTC_SHA512_DIGEST_LENGTH * 2 + 1];
    utils_bin_to_hex(bin, len, out);
    u_assert_str_eq(out, hex);
}

void test_ripemd160(void)
{
    uint8_t hash[20];
    size_t i;
    for (i = 0; i < ARRAYLEN(ripemd160_vectors); i++) {
        const char* msg = ripemd160_vectors[i].msg;
        btc_ripemd160((const uint8_t*)msg, strlen(msg), hash);
        check_hex(hash, sizeof(hash), ripemd160_vectors[i].digest_hex);
    }
}

/* one million times 'a' (FIPS 180-2 and the RIPEMD-160 paper) */
void test_hash_million_a(void)
{
    uint8_t hash[BTC_SHA512_DIGEST_LENGTH];
    uint8_t* msg = malloc(MILLION);
    u_assert_int_eq(msg != NULL, true);
    memset(msg, 'a', MILLION);

    btc_sha256_raw(msg, MILLION, hash);
    check_hex(hash, 32, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    btc_sha512_raw(msg, MILLION, hash);
    check_hex(hash, 64,
              "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
              "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b");
    btc_ripemd160(msg, MILLION, hash);
    check_hex(hash, 20, "52783243c1697bdbe16d37f97f68f08325dc1528");
    free(msg);
}

/* every split position of messages around the block borders, and a digest written over its own input */
void test_hash_streaming(void)
{
    uint8_t msg[300], expected[BTC_SHA512_DIGEST_LENGTH], hash[BTC_SHA512_DIGEST_LENGTH], copy[300];
    size_t len, split;
    for (len = 0; len < sizeof(msg); len++)
        msg[len] = (uint8_t)(len * 7 + 1);

    for (len = 0; len <= sizeof(msg); len++) {
        btc_sha256_raw(msg, len, expected);
        for (split = 0; split <= len; split++) {
            btc_sha256_ctx ctx;
            btc_sha256_init(&ctx);
            btc_sha256_update(&ctx, msg, split);
            btc_sha256_update(&ctx, msg + split, len - split);
            btc_sha256_final(&ctx, hash);
            u_assert_int_eq(memcmp(hash, expected, BTC_SHA256_DIGEST_LENGTH), 0);
        }
        btc_sha512_raw(msg, len, expected);
        for (split = 0; split <= len; split++) {
            btc_sha512_ctx ctx;
            btc_sha512_init(&ctx);
            btc_sha512_update(&ctx, msg, split);
            btc_sha512_update(&ctx, msg + split, len - split);
            btc_sha512_final(&ctx, hash);
            u_assert_int_eq(memcmp(hash, expected, BTC_SHA512_DIGEST_LENGTH), 0);
        }
        if (len >= BTC_SHA512_DIGEST_LENGTH) {
            memcpy(copy, msg, len);
            btc_sha512_raw(copy, len, copy);
            u_assert_int_eq(memcmp(copy, expected, BTC_SHA512_DIGEST_LENGTH), 0);
            memcpy(copy, msg, len);
            btc_sha256_raw(msg, len, expected);
            btc_sha256_raw(copy, len, copy);
            u_assert_int_eq(memcmp(copy, expected, BTC_SHA256_DIGEST_LENGTH), 0);
            memcpy(copy, msg, len);
            btc_ripemd160(msg, len, expected);
            btc_ripemd160(copy, len, copy);
            u_assert_int_eq(memcmp(copy, expected, 20), 0);
        }
    }
}

/* the implementation for this CPU has to match the portable one */
void test_sha256_implementations(void)
{
    static const uint32_t init[8] = {1, 2, 3, 4, 5, 6, 7, 0xffffffff};
    btc_sha256_transform_fn detected = btc_sha256_detect();
    uint8_t msg[64 * 9 + 16];
    size_t blocks, offset, i;

#if defined(ENABLE_ARM_SHANI) && defined(__APPLE__)
    /* all of these CPUs have the instructions, so don't fall back silently */
    u_assert_int_eq(detected != btc_sha256_transform_portable, true);
#endif
    for (i = 0; i < sizeof(msg); i++)
        msg[i] = (uint8_t)(i * 31 + (i >> 3));
    for (blocks = 0; blocks <= 9; blocks++) {
        for (offset = 0; offset < 16; offset++) {
            uint32_t a[8], b[8];
            memcpy(a, init, sizeof(a));
            memcpy(b, init, sizeof(b));
            detected(a, msg + offset, blocks);
            btc_sha256_transform_portable(b, msg + offset, blocks);
            u_assert_int_eq(memcmp(a, b, sizeof(a)), 0);
        }
    }
}

void test_hmac(void)
{
    uint8_t key[200], msg[200], mac[BTC_SHA512_DIGEST_LENGTH];
    int keylen, msglen;
    size_t i;
    for (i = 0; i < ARRAYLEN(hmac_sha256_vectors); i++) {
        const struct hmac_vector* v = &hmac_sha256_vectors[i];
        utils_hex_to_bin(v->key_hex, key, strlen(v->key_hex), &keylen);
        utils_hex_to_bin(v->msg_hex, msg, strlen(v->msg_hex), &msglen);
        btc_hmac_sha256(key, keylen, msg, msglen, mac);
        check_hex(mac, 32, v->mac_hex);
    }
    for (i = 0; i < ARRAYLEN(hmac_sha512_vectors); i++) {
        const struct hmac_vector* v = &hmac_sha512_vectors[i];
        utils_hex_to_bin(v->key_hex, key, strlen(v->key_hex), &keylen);
        utils_hex_to_bin(v->msg_hex, msg, strlen(v->msg_hex), &msglen);
        btc_hmac_sha512(key, keylen, msg, msglen, mac);
        check_hex(mac, 64, v->mac_hex);
    }
    /* empty key and empty message */
    btc_hmac_sha256(key, 0, msg, 0, mac);
    check_hex(mac, 32, "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad");
    btc_hmac_sha512(key, 0, msg, 0, mac);
    check_hex(mac, 64,
              "b936cee86c9f87aa5d3c6f2e84cb5a4239a5fe50480a6ec66b70ab5b1f4ac673"
              "0c6c515421b327ec1d69402e53dfb49ad7381eb067b338fd7b0cb22247225d47");
}

void test_base58_limits(void)
{
    uint8_t data[140], out[140];
    char str[256], small[8];
    size_t len, outlen;

    /* leading zeros are kept, for all lengths and in both directions */
    for (len = 0; len <= 60; len++) {
        size_t strsize = sizeof(str);
        memset(data, 0, sizeof(data));
        if (len > 5)
            memset(data + 5, 0xff, len - 5);
        u_assert_int_eq(btc_base58_encode(str, &strsize, data, len), true);
        u_assert_int_eq(strsize, strlen(str) + 1);
        u_assert_int_eq(strspn(str, "1"), len < 5 ? len : 5);
        outlen = sizeof(out);
        u_assert_int_eq(btc_base58_decode(out, &outlen, str), true);
        u_assert_int_eq(outlen, len);
        /* the result is at the end of the buffer */
        u_assert_int_eq(memcmp(out + sizeof(out) - outlen, data, len), 0);
        /* a buffer of exactly the right size works, one byte less fails */
        if (len > 0) {
            outlen = len;
            u_assert_int_eq(btc_base58_decode(out, &outlen, str), true);
            u_assert_int_eq(memcmp(out, data, len), 0);
            outlen = len - 1;
            u_assert_int_eq(btc_base58_decode(out, &outlen, str), false);
        }
    }

    /* too small string buffer: fails and returns the size that is needed */
    memset(data, 0xff, sizeof(data));
    outlen = sizeof(small);
    u_assert_int_eq(btc_base58_encode(small, &outlen, data, 25), false);
    u_assert_int_eq(outlen, 36);

    /* the check functions accept up to 128 bytes */
    len = btc_base58_encode_check(data, 128, str, sizeof(str));
    u_assert_int_eq(len, strlen(str) + 1);
    u_assert_int_eq(btc_base58_encode_check(data, 129, str, sizeof(str)), 0);
    btc_base58_encode_check(data, 128, str, sizeof(str));
    u_assert_int_eq(btc_base58_decode_check(str, out, sizeof(out)), 128 + 4);
    u_assert_int_eq(memcmp(out, data, 128), 0);
    u_assert_int_eq(btc_base58_decode_check(str, out, 127), 0);

    /* not part of the alphabet */
    outlen = sizeof(out);
    u_assert_int_eq(btc_base58_decode(out, &outlen, "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN0"), false);
    outlen = sizeof(out);
    u_assert_int_eq(btc_base58_decode(out, &outlen, "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN\xc3\xa4"), false);
    /* wrong checksum, whitespace, nothing but a checksum */
    u_assert_int_eq(btc_base58_decode_check("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", out, sizeof(out)), 25);
    u_assert_int_eq(btc_base58_decode_check("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3", out, sizeof(out)), 0);
    u_assert_int_eq(btc_base58_decode_check(" 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", out, sizeof(out)), 0);
    u_assert_int_eq(btc_base58_decode_check("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2 ", out, sizeof(out)), 0);
    u_assert_int_eq(btc_base58_decode_check("3QJmnh", out, sizeof(out)), 0);
}
