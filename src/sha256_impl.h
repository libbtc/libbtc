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

/* internal: the implementations of the SHA-256 compression function */

#ifndef __LIBBTC_SHA256_IMPL_H__
#define __LIBBTC_SHA256_IMPL_H__

#include <stddef.h>
#include <stdint.h>

/* updates the state s with a number of 64-byte blocks, chunk has no alignment requirement */
typedef void (*btc_sha256_transform_fn)(uint32_t* s, const unsigned char* chunk, size_t blocks);

void btc_sha256_transform_portable(uint32_t* s, const unsigned char* chunk, size_t blocks);

/* only compiled if the compiler supports them (ENABLE_ARM_SHANI, ENABLE_X86_SHANI),
   only allowed to be called if the CPU supports them: use btc_sha256_detect */
void btc_sha256_transform_arm_shani(uint32_t* s, const unsigned char* chunk, size_t blocks);
void btc_sha256_transform_x86_shani(uint32_t* s, const unsigned char* chunk, size_t blocks);

/* returns the fastest implementation that this CPU supports and that passes a self test */
btc_sha256_transform_fn btc_sha256_detect(void);

#endif // __LIBBTC_SHA256_IMPL_H__
