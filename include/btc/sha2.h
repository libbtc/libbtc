/*

 The MIT License (MIT)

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

#ifndef __LIBBTC_SHA2_H__
#define __LIBBTC_SHA2_H__

#include "btc.h"

#include <stddef.h>
#include <stdint.h>

#define BTC_SHA256_BLOCK_LENGTH 64
#define BTC_SHA256_DIGEST_LENGTH 32
#define BTC_SHA512_BLOCK_LENGTH 128
#define BTC_SHA512_DIGEST_LENGTH 64

LIBBTC_BEGIN_DECL

typedef struct btc_sha256_ctx_ {
    uint32_t state[8];
    uint64_t bytes;
    uint8_t buffer[BTC_SHA256_BLOCK_LENGTH];
} btc_sha256_ctx;

typedef struct btc_sha512_ctx_ {
    uint64_t state[8];
    uint64_t bytes;
    uint8_t buffer[BTC_SHA512_BLOCK_LENGTH];
} btc_sha512_ctx;

/* - a context can be copied to continue from the same position more than once
   - final erases the context, call init before using it again
   - raw hashes a single buffer, digest and data may overlap */
LIBBTC_API void btc_sha256_init(btc_sha256_ctx* ctx);
LIBBTC_API void btc_sha256_update(btc_sha256_ctx* ctx, const uint8_t* data, size_t len);
LIBBTC_API void btc_sha256_final(btc_sha256_ctx* ctx, uint8_t digest[BTC_SHA256_DIGEST_LENGTH]);
LIBBTC_API void btc_sha256_raw(const uint8_t* data, size_t len, uint8_t digest[BTC_SHA256_DIGEST_LENGTH]);

/* starts a tagged hash (BIP340): SHA256(SHA256(tag) || SHA256(tag) || data)
   continue with update and final, tag is a string like "TapLeaf" */
LIBBTC_API void btc_sha256_init_tagged(btc_sha256_ctx* ctx, const char* tag);

LIBBTC_API void btc_sha512_init(btc_sha512_ctx* ctx);
LIBBTC_API void btc_sha512_update(btc_sha512_ctx* ctx, const uint8_t* data, size_t len);
LIBBTC_API void btc_sha512_final(btc_sha512_ctx* ctx, uint8_t digest[BTC_SHA512_DIGEST_LENGTH]);
LIBBTC_API void btc_sha512_raw(const uint8_t* data, size_t len, uint8_t digest[BTC_SHA512_DIGEST_LENGTH]);

LIBBTC_END_DECL

#endif // __LIBBTC_SHA2_H__
