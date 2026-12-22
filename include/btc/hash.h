/*

 The MIT License (MIT)

 Copyright (c) 2015 Jonas Schnelli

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

#ifndef __LIBBTC_HASH_H__
#define __LIBBTC_HASH_H__

#include "btc.h"
#include "cstr.h"
#include "memory.h"
#include "sha2.h"
#include "vector.h"

LIBBTC_BEGIN_DECL

static inline btc_bool btc_hash_is_empty(uint256 hash)
{
    return hash[0] == 0 && !memcmp(hash, hash + 1, BTC_HASH_LENGTH - 1);
}

static inline void btc_hash_clear(uint256 hash)
{
    memset(hash, 0, BTC_HASH_LENGTH);
}

static inline btc_bool btc_hash_equal(uint256 hash_a, uint256 hash_b)
{
    return (memcmp(hash_a, hash_b, BTC_HASH_LENGTH) == 0);
}

static inline void btc_hash_set(uint256 hash_dest, const uint256 hash_src)
{
    memcpy(hash_dest, hash_src, BTC_HASH_LENGTH);
}

//bitcoin double sha256 hash
static inline void btc_hash(const unsigned char* datain, size_t length, uint256 hashout)
{
    btc_sha256_raw(datain, length, hashout);
    btc_sha256_raw(hashout, BTC_SHA256_DIGEST_LENGTH, hashout);
}

//single sha256 hash
static inline void btc_hash_sngl_sha256(const unsigned char* datain, size_t length, uint256 hashout)
{
    btc_sha256_raw(datain, length, hashout);
}

//tagged hash (BIP340), tag is a string like "TapTweak"
static inline void btc_tagged_hash(const char* tag, const unsigned char* datain, size_t length, uint256 hashout)
{
    btc_sha256_ctx ctx;
    btc_sha256_init_tagged(&ctx, tag);
    btc_sha256_update(&ctx, datain, length);
    btc_sha256_final(&ctx, hashout);
}

LIBBTC_END_DECL

#endif // __LIBBTC_HASH_H__
