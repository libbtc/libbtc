/*

 The MIT License (MIT)

 Copyright (c) 2018-present The Bitcoin Core developers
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

/* C port of src/crypto/sha256_x86_shani.cpp of Bitcoin Core v32.1.

   Based on https://github.com/noloader/SHA-Intrinsics/blob/master/sha256-x86.c,
   Written and placed in public domain by Jeffrey Walton.
   Based on code from Intel, and by Sean Gulley for the miTLS project. */

#include <immintrin.h>

#include "sha256_impl.h"

#define ALWAYS_INLINE static inline __attribute__((always_inline))

static const uint8_t MASK[16] __attribute__((aligned(16))) = {0x03, 0x02, 0x01, 0x00, 0x07, 0x06, 0x05, 0x04, 0x0b, 0x0a, 0x09, 0x08, 0x0f, 0x0e, 0x0d, 0x0c};

ALWAYS_INLINE void quad_round(__m128i* state0, __m128i* state1, __m128i m, uint64_t k1, uint64_t k0)
{
    const __m128i msg = _mm_add_epi32(m, _mm_set_epi64x(k1, k0));
    *state1 = _mm_sha256rnds2_epu32(*state1, *state0, msg);
    *state0 = _mm_sha256rnds2_epu32(*state0, *state1, _mm_shuffle_epi32(msg, 0x0e));
}

ALWAYS_INLINE void shift_message_a(__m128i* m0, __m128i m1)
{
    *m0 = _mm_sha256msg1_epu32(*m0, m1);
}

ALWAYS_INLINE void shift_message_c(const __m128i* m0, __m128i m1, __m128i* m2)
{
    *m2 = _mm_sha256msg2_epu32(_mm_add_epi32(*m2, _mm_alignr_epi8(m1, *m0, 4)), m1);
}

ALWAYS_INLINE void shift_message_b(__m128i* m0, __m128i m1, __m128i* m2)
{
    shift_message_c(m0, m1, m2);
    shift_message_a(m0, m1);
}

ALWAYS_INLINE void shuffle(__m128i* s0, __m128i* s1)
{
    const __m128i t1 = _mm_shuffle_epi32(*s0, 0xB1);
    const __m128i t2 = _mm_shuffle_epi32(*s1, 0x1B);
    *s0 = _mm_alignr_epi8(t1, t2, 0x08);
    *s1 = _mm_blend_epi16(t2, t1, 0xF0);
}

ALWAYS_INLINE void unshuffle(__m128i* s0, __m128i* s1)
{
    const __m128i t1 = _mm_shuffle_epi32(*s0, 0x1B);
    const __m128i t2 = _mm_shuffle_epi32(*s1, 0xB1);
    *s0 = _mm_blend_epi16(t1, t2, 0xF0);
    *s1 = _mm_alignr_epi8(t2, t1, 0x08);
}

ALWAYS_INLINE __m128i load(const unsigned char* in)
{
    return _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)in), _mm_load_si128((const __m128i*)MASK));
}

void btc_sha256_transform_x86_shani(uint32_t* s, const unsigned char* chunk, size_t blocks)
{
    __m128i m0, m1, m2, m3, s0, s1, so0, so1;

    /* Load state */
    s0 = _mm_loadu_si128((const __m128i*)s);
    s1 = _mm_loadu_si128((const __m128i*)(s + 4));
    shuffle(&s0, &s1);

    while (blocks--) {
        /* Remember old state */
        so0 = s0;
        so1 = s1;

        /* Load data and transform */
        m0 = load(chunk);
        quad_round(&s0, &s1, m0, 0xe9b5dba5b5c0fbcfull, 0x71374491428a2f98ull);
        m1 = load(chunk + 16);
        quad_round(&s0, &s1, m1, 0xab1c5ed5923f82a4ull, 0x59f111f13956c25bull);
        shift_message_a(&m0, m1);
        m2 = load(chunk + 32);
        quad_round(&s0, &s1, m2, 0x550c7dc3243185beull, 0x12835b01d807aa98ull);
        shift_message_a(&m1, m2);
        m3 = load(chunk + 48);
        quad_round(&s0, &s1, m3, 0xc19bf1749bdc06a7ull, 0x80deb1fe72be5d74ull);
        shift_message_b(&m2, m3, &m0);
        quad_round(&s0, &s1, m0, 0x240ca1cc0fc19dc6ull, 0xefbe4786E49b69c1ull);
        shift_message_b(&m3, m0, &m1);
        quad_round(&s0, &s1, m1, 0x76f988da5cb0a9dcull, 0x4a7484aa2de92c6full);
        shift_message_b(&m0, m1, &m2);
        quad_round(&s0, &s1, m2, 0xbf597fc7b00327c8ull, 0xa831c66d983e5152ull);
        shift_message_b(&m1, m2, &m3);
        quad_round(&s0, &s1, m3, 0x1429296706ca6351ull, 0xd5a79147c6e00bf3ull);
        shift_message_b(&m2, m3, &m0);
        quad_round(&s0, &s1, m0, 0x53380d134d2c6dfcull, 0x2e1b213827b70a85ull);
        shift_message_b(&m3, m0, &m1);
        quad_round(&s0, &s1, m1, 0x92722c8581c2c92eull, 0x766a0abb650a7354ull);
        shift_message_b(&m0, m1, &m2);
        quad_round(&s0, &s1, m2, 0xc76c51A3c24b8b70ull, 0xa81a664ba2bfe8a1ull);
        shift_message_b(&m1, m2, &m3);
        quad_round(&s0, &s1, m3, 0x106aa070f40e3585ull, 0xd6990624d192e819ull);
        shift_message_b(&m2, m3, &m0);
        quad_round(&s0, &s1, m0, 0x34b0bcb52748774cull, 0x1e376c0819a4c116ull);
        shift_message_b(&m3, m0, &m1);
        quad_round(&s0, &s1, m1, 0x682e6ff35b9cca4full, 0x4ed8aa4a391c0cb3ull);
        shift_message_c(&m0, m1, &m2);
        quad_round(&s0, &s1, m2, 0x8cc7020884c87814ull, 0x78a5636f748f82eeull);
        shift_message_c(&m1, m2, &m3);
        quad_round(&s0, &s1, m3, 0xc67178f2bef9A3f7ull, 0xa4506ceb90befffaull);

        /* Combine with old state */
        s0 = _mm_add_epi32(s0, so0);
        s1 = _mm_add_epi32(s1, so1);

        /* Advance */
        chunk += 64;
    }

    unshuffle(&s0, &s1);
    _mm_storeu_si128((__m128i*)s, s0);
    _mm_storeu_si128((__m128i*)(s + 4), s1);
}
