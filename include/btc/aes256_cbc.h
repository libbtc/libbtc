/*
 The MIT License (MIT)

 Copyright (c) 2016 Jonas Schnelli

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

#ifndef __LIBBTC_AES256_CBC_H__
#define __LIBBTC_AES256_CBC_H__

#include "btc.h"

#define AES_BLOCK_SIZE 16

LIBBTC_BEGIN_DECL

/* AES256 in CBC mode, returns the amount of bytes written to out or 0 on failure
   - encrypt: out needs room for size rounded up to the next multiple of 16 (pad = 0: size must be a multiple of 16,
     pad = 1: PKCS#7 padding, always adds 1-16 bytes)
   - decrypt: out needs room for size bytes (also if the padding gets removed) and must not overlap with data,
     the content of out must not be used if 0 was returned
   CBC provides no authentication: use a MAC over iv + ciphertext and check it before calling aes256_cbc_decrypt */
LIBBTC_API int aes256_cbc_encrypt(const unsigned char aes_key[32], const unsigned char iv[AES_BLOCK_SIZE], const unsigned char* data, int size, int pad, unsigned char* out);
LIBBTC_API int aes256_cbc_decrypt(const unsigned char aes_key[32], const unsigned char iv[AES_BLOCK_SIZE], const unsigned char* data, int size, int pad, unsigned char* out);

LIBBTC_END_DECL

#endif // __LIBBTC_AES256_CBC_H__
