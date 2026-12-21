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

#ifndef __LIBBTC_HMAC_H__
#define __LIBBTC_HMAC_H__

#include "btc.h"
#include "sha2.h"

LIBBTC_BEGIN_DECL

LIBBTC_API void btc_hmac_sha256(const uint8_t* key, size_t keylen, const uint8_t* msg, size_t msglen, uint8_t hmac[BTC_SHA256_DIGEST_LENGTH]);
LIBBTC_API void btc_hmac_sha512(const uint8_t* key, size_t keylen, const uint8_t* msg, size_t msglen, uint8_t hmac[BTC_SHA512_DIGEST_LENGTH]);

LIBBTC_END_DECL

#endif // __LIBBTC_HMAC_H__
