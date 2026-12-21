/*

 The MIT License (MIT)

 Copyright (c) 2014-present The Bitcoin Core developers
 Copyright (c) 2026 libbtc developers

 Permission is hereby granted, free of charge, to any person obtaining
 a copy of this software and associated documentation files (the "Software"),
 to deal in the Software without restriction, including without limitation
 the rights to use, copy, modify, merge, publish, distribute, sublicense,
 and/or sell copies of the Software, and to permit persons to whom the
 Software is furnished to do so, subject to the following conditions:

 The above copyright notice and this permission notice shall be included
 in all copies or substantial portions of the Software.

 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
 OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 OTHER DEALINGS IN THE SOFTWARE.

*/

/* C port of src/crypto/hmac_sha256.cpp and src/crypto/hmac_sha512.cpp of Bitcoin Core v32.1 */

#include <btc/hmac.h>

#include <string.h>

#include <btc/memory.h>
#include <btc/sha2.h>

void btc_hmac_sha256(const uint8_t* key, size_t keylen, const uint8_t* msg, size_t msglen, uint8_t hmac[BTC_SHA256_DIGEST_LENGTH])
{
    btc_sha256_ctx inner, outer;
    uint8_t rkey[BTC_SHA256_BLOCK_LENGTH] = {0};
    uint8_t temp[BTC_SHA256_DIGEST_LENGTH];
    size_t n;

    if (keylen > sizeof(rkey))
        btc_sha256_raw(key, keylen, rkey);
    else if (keylen > 0)
        memcpy(rkey, key, keylen);

    for (n = 0; n < sizeof(rkey); n++)
        rkey[n] ^= 0x5c;
    btc_sha256_init(&outer);
    btc_sha256_update(&outer, rkey, sizeof(rkey));

    for (n = 0; n < sizeof(rkey); n++)
        rkey[n] ^= 0x5c ^ 0x36;
    btc_sha256_init(&inner);
    btc_sha256_update(&inner, rkey, sizeof(rkey));
    btc_mem_zero(rkey, sizeof(rkey));

    /* btc_sha256_final also erases the contexts */
    btc_sha256_update(&inner, msg, msglen);
    btc_sha256_final(&inner, temp);
    btc_sha256_update(&outer, temp, sizeof(temp));
    btc_sha256_final(&outer, hmac);
    btc_mem_zero(temp, sizeof(temp));
}

void btc_hmac_sha512(const uint8_t* key, size_t keylen, const uint8_t* msg, size_t msglen, uint8_t hmac[BTC_SHA512_DIGEST_LENGTH])
{
    btc_sha512_ctx inner, outer;
    uint8_t rkey[BTC_SHA512_BLOCK_LENGTH] = {0};
    uint8_t temp[BTC_SHA512_DIGEST_LENGTH];
    size_t n;

    if (keylen > sizeof(rkey))
        btc_sha512_raw(key, keylen, rkey);
    else if (keylen > 0)
        memcpy(rkey, key, keylen);

    for (n = 0; n < sizeof(rkey); n++)
        rkey[n] ^= 0x5c;
    btc_sha512_init(&outer);
    btc_sha512_update(&outer, rkey, sizeof(rkey));

    for (n = 0; n < sizeof(rkey); n++)
        rkey[n] ^= 0x5c ^ 0x36;
    btc_sha512_init(&inner);
    btc_sha512_update(&inner, rkey, sizeof(rkey));
    btc_mem_zero(rkey, sizeof(rkey));

    /* btc_sha512_final also erases the contexts */
    btc_sha512_update(&inner, msg, msglen);
    btc_sha512_final(&inner, temp);
    btc_sha512_update(&outer, temp, sizeof(temp));
    btc_sha512_final(&outer, hmac);
    btc_mem_zero(temp, sizeof(temp));
}
