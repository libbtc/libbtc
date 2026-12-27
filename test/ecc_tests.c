/**********************************************************************
 * Copyright (c) 2015 Jonas Schnelli                                  *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/hash.h>
#include <btc/random.h>

#include <btc/utils.h>
#include "utest.h"

void test_ecc(void)
{
    unsigned char r_buf[32];
    memset(r_buf, 0, 32);
    btc_random_init();

    while (btc_ecc_verify_privatekey(r_buf) == 0) {
        u_assert_int_eq(btc_random_bytes(r_buf, 32, 0), true);
    }

    memset(r_buf, 0xFF, 32);
    u_assert_int_eq(btc_ecc_verify_privatekey(r_buf), 0); // secp256k1 overflow

    uint8_t pub_key33[33], pub_key33_invalid[33], pub_key65[65], pub_key65_invalid[65];

    memcpy(pub_key33, u_hex_to_uint8("02fcba7ecf41bc7e1be4ee122d9d22e3333671eb0a3a87b5cdf099d59874e1940f"), 33);
    memcpy(pub_key33_invalid, u_hex_to_uint8("999999999941bc7e1be4ee122d9d22e3333671eb0a3a87b5cdf099d59874e1940f"), 33);
    memcpy(pub_key65, u_hex_to_uint8("044054fd18aeb277aeedea01d3f3986ff4e5be18092a04339dcf4e524e2c0a09746c7083ed2097011b1223a17a644e81f59aa3de22dac119fd980b36a8ff29a244"), 65);
    memcpy(pub_key65_invalid, u_hex_to_uint8("044054fd18aeb277aeedea01d3f3986ff4e5be18092a04339dcf4e524e2c0a09746c7083ed2097011b1223a17a644e81f59aa3de22dac119fd980b39999f29a244"), 65);

    u_assert_int_eq(btc_ecc_verify_pubkey(pub_key33, 1), 1);
    u_assert_int_eq(btc_ecc_verify_pubkey(pub_key65, 0), 1);

    u_assert_int_eq(btc_ecc_verify_pubkey(pub_key33_invalid, 1), 0);
    u_assert_int_eq(btc_ecc_verify_pubkey(pub_key65_invalid, 0), 0);

    btc_key key;
    btc_privkey_init(&key);
    assert(btc_privkey_is_valid(&key) == 0);
    btc_privkey_gen(&key);

    uint8_t* hash = u_hex_to_uint8((const char*)"26db47a48a10b9b0b697b793f5c0231aa35fe192c9d063d7b03a55e3c302850a");
    unsigned char sig[74];
    size_t outlen = 74;
    btc_key_sign_hash(&key, hash, sig, &outlen);

    uint8_t sigcomp[64];
    unsigned char sigder[74];
    size_t sigderlen = 74;
    u_assert_int_eq(btc_ecc_der_to_compact(sig, outlen, sigcomp), true);
    u_assert_int_eq(btc_ecc_compact_to_der_normalized(sigcomp, sigder, &sigderlen), true);
    u_assert_int_eq(outlen, sigderlen);
    u_assert_int_eq(memcmp(sig, sigder, sigderlen), 0);
}

void test_ecc_pubkey_decompress(void)
{
    static const uint8_t zero[65] = {0};
    uint8_t compressed[33], uncompressed[65], result[66];
    size_t len;

    /* the public key of the private key 1 has an even Y. The other point with this X has the Y p - Y */
    memcpy(uncompressed, u_hex_to_uint8("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"), 65);
    memcpy(compressed, uncompressed, 33);
    compressed[0] = 2;
    memset(result, 0xaa, sizeof(result));
    u_assert_int_eq(btc_ecc_pubkey_decompress(compressed, result), true);
    u_assert_mem_eq(result, uncompressed, 65);
    u_assert_int_eq(result[65], 0xaa);
    memcpy(uncompressed + 33, u_hex_to_uint8("b7c52588d95c3b9aa25b0403f1eef75702e84bb7597aabe663b82f6f04ef2777"), 32);
    compressed[0] = 3;
    u_assert_int_eq(btc_ecc_pubkey_decompress(compressed, result), true);
    u_assert_mem_eq(result, uncompressed, 65);

    /* in the same buffer */
    memcpy(result, compressed, 33);
    u_assert_int_eq(btc_ecc_pubkey_decompress(result, result), true);
    u_assert_mem_eq(result, uncompressed, 65);

    /* the same as directly from the private key */
    bool odd = false, even = false;
    for (int i = 0; i < 100 || !odd || !even; i++) {
        btc_key key;
        u_assert_int_eq(btc_privkey_gen(&key), true);
        len = sizeof(compressed);
        u_assert_int_eq(btc_ecc_get_pubkey(key.privkey, compressed, &len, true), true);
        len = sizeof(uncompressed);
        u_assert_int_eq(btc_ecc_get_pubkey(key.privkey, uncompressed, &len, false), true);
        u_assert_int_eq(btc_ecc_pubkey_decompress(compressed, result), true);
        u_assert_mem_eq(result, uncompressed, 65);
        odd = odd || compressed[0] == 3;
        even = even || compressed[0] == 2;
    }

    /* a wrong first byte, also that of an uncompressed key */
    static const uint8_t wrong[] = {0, 1, 4, 5, 6, 7, 0xff};
    for (size_t i = 0; i < sizeof(wrong); i++) {
        compressed[0] = wrong[i];
        memset(result, 0xaa, sizeof(result));
        u_assert_int_eq(btc_ecc_pubkey_decompress(compressed, result), false);
        u_assert_mem_eq(result, zero, 65);
        u_assert_int_eq(result[65], 0xaa);
    }

    /* no point has the X 5, and an X can't be larger than the field */
    memset(compressed, 0, sizeof(compressed));
    compressed[0] = 2;
    compressed[32] = 5;
    u_assert_int_eq(btc_ecc_pubkey_decompress(compressed, result), false);
    memset(compressed + 1, 0xff, 32);
    u_assert_int_eq(btc_ecc_pubkey_decompress(compressed, result), false);
    u_assert_mem_eq(result, zero, 65);
}

/* The first two are from Bitcoin Core (key_tests.cpp). The others were calculated with a small program in
   Python that only uses the formulas of RFC 6979 and ECDSA, and the rule of Bitcoin Core: as long as the
   first bit of R is set, sign again with a counter as the additional data for the nonce. */
void test_ecc_low_r(void)
{
    static const struct {
        int attempts; /* before R was low, for information */
        const char *key, *hash, *der;
    } vectors[] = {
        {0, "12b004fff7f4b69ef8650e767f18f11ede158148b425660723b9f9a66e61f747",
         "5255683da567900bfd3e786ed8836a4e7763c221bf1ac20ece2a5171b9199e8a",
         "304402205dbbddda71772d95ce91cd2d14b592cfbc1dd0aabd6a394b6c2d377bbe59d31d022014ddda21494a4e221f0824f0b8b924c43fa43c0ad57dccdaa11f81a6bd4582f6"},
        {0, "b524c28b61c9b2c49b2c7dd4c2d75887abb78768c054bd7c01af4029f6c0d117",
         "5255683da567900bfd3e786ed8836a4e7763c221bf1ac20ece2a5171b9199e8a",
         "3044022052d8a32079c11e79db95af63bb9600c5b04f21a9ca33dc129c2bfa8ac9dc1cd5022061d8ae5e0f6c1a16bde3719c64c2fd70e404b6428ab9a69566962e8771b5944d"},
        {0, "a819408ce5010ca2e09ef59ac3d89f5ff8595d02b524e61bf8afa894a95d594f",
         "42a98f3d3ee09518c8e23699af60fa6d97bb457436a68142b342d2395ecfe405",
         "3044022025eee22706bcc69fe6f2722ac8a1a733f12eae00371f6089bb628028465c6cd90220568e34f99ef6259d783b55460a4d2d403c54b3c2ffbd2347bd569adf9183e959"},
        {1, "8174099687a26621f4e2cdd7cc03b3dacedb3fb962255b1aafd033cabe831530",
         "289e5175e02c788c2d442cfe81d6be0533d8c13e253ef763fda45d37accfe4d4",
         "30440220172e17c4503052889472c998a03bd6318dba6f5f3cc3cc49ed5c933e3bca549a022038990765a8f9064344936c78699feeca0ab09a5d893b3dbb2e893c0e98a69631"},
        {6, "8dfad052fee5c62957d3ebe1752219a02f45634b2c32a6ac408b26ffcedfb7da",
         "cd682266d91f196c09590f35c003fa8aaf01321dcb8cb675c6bc1d70c5b6822b",
         "3044022059232805d77f9e6f0a5364b6a58a9e7d9f9c7966c74cfa2b8468c756ed8c4a1c0220087909006eb804cab82149969489124a4ad3d63645981352f075343597c986bb"},
        {2, "1e3f92d0f678eb83b0bf93855d90699d8ae5dfb4ae023bdf352bd8d93f2060b1",
         "f6bca2ea669a35112ab2a8292f5a88c675cc265e0b7af2e0ae1b9fe080be108f",
         "304402204bef9236f53bd861ab23836dae7b09ca34d757fadb5a8a19a404510e08a815c30220567ac1eeed0519b68503db91a7895da4098f97fb5e2d5b2b301e84d350893666"},
        {3, "aa9289d9eb73a66807b3df01bdc5dd9cef06ee67798469aa03111fa679fd6fff",
         "3427f966c6bd2242c57bacd06e34907c44ffd9a22226ae2e9ed7f8d897bd34c1",
         "304402201e06567b2d56c3db87b59cbb28ab2248a4f509319a2ac315bc1e94d6484c3ba702204ef04172acb0fa770a8f8bd2aefbcfa81c5b8c7df9090678325fdd767571b656"},
        {4, "3671f84859cef1f2c2f3b7cf2d834c4d2c79ff3890135dfff752367e7186bf72",
         "1f65129d3394f77f3278385557f3e14ca6756f86acbcb653b2b7f7b65b572de6",
         "304402200ae809a22bea63362a2a8d9daf680f6403f8be693d1561e485cd86fe4bf0905202201332b763aba88bfcd89d6d587ef78149415b864b799b33e0ccb1071728231c6e"},
        {5, "d43d966374e674084f9b94c581f709f543fe863253055ce5fb8b3115b771f448",
         "f3f54a2493e0a23fd1f6c869efe1e750de34c1bb432407389e359a89ca8e0365",
         "3044022079ab21a8ae509683780705f25eeb8d76467339b6caff7c07ef2b6d6daa2ab37c02206328ac3dc08027819adb49d1015dac3cda102053b2a420e430376ff234254ac7"},
        {0, "b239e808c0a8205716e3146e5010c36608a0ba8b33fbe58c57aea0ef65f5b8cb",
         "3c40d6c0f4c9ad3175ea7881445b0267f5fe31ec755eb7009fc1b5325e994af6",
         "3043021f5907e44a87edb80acb52d0e216d54ad182fe151a698947c03cd2d4c6f8fadc0220111cd5cd5ea0b79c0ab1cdb05f14690009bf406891d510ce8569073546e1906b"}};
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        btc_key key;
        uint256 hash;
        uint8_t sig[72], compact[64], converted[64];
        size_t len = 70; /* always enough */
        memcpy(key.privkey, u_hex_to_uint8(vectors[i].key), sizeof(key.privkey));
        memcpy(hash, u_hex_to_uint8(vectors[i].hash), sizeof(hash));
        u_assert_int_eq(btc_key_sign_hash(&key, hash, sig, &len), true);
        u_assert_str_eq(u_uint8_to_hex(sig, len), vectors[i].der);

        /* the compact format has the same signature */
        u_assert_int_eq(btc_ecc_der_to_compact(sig, len, converted), true);
        u_assert_int_eq(btc_key_sign_hash_compact(&key, hash, compact, &len), true);
        u_assert_mem_eq(compact, converted, 64);

        /* recoverable signatures always use the first attempt, like those of Bitcoin Core */
        int recid;
        u_assert_int_eq(btc_key_sign_hash_compact_recoverable(&key, hash, compact, &len, &recid), true);
        u_assert_int_eq(memcmp(compact, converted, 64) == 0, vectors[i].attempts == 0);
        u_assert_int_eq(compact[0] < 0x80, vectors[i].attempts == 0);
    }
}
