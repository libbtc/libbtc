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

/* C port of src/crypto/sha256.cpp of Bitcoin Core v32.1.
   The multi-lane double SHA256 functions for merkle trees are left out */

#include <btc/sha2.h>

#include <string.h>

#include <btc/memory.h>

#include "crypto_common.h"
#include "sha256_impl.h"

#if defined(ENABLE_X86_SHANI)
#include <cpuid.h>
#elif defined(ENABLE_ARM_SHANI) && defined(__linux__)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#elif defined(ENABLE_ARM_SHANI) && defined(__APPLE__)
#include <sys/types.h>
#include <sys/sysctl.h>
#endif

#define Ch(x, y, z) ((z) ^ ((x) & ((y) ^ (z))))
#define Maj(x, y, z) (((x) & (y)) | ((z) & ((x) | (y))))
#define Sigma0(x) (((x) >> 2 | (x) << 30) ^ ((x) >> 13 | (x) << 19) ^ ((x) >> 22 | (x) << 10))
#define Sigma1(x) (((x) >> 6 | (x) << 26) ^ ((x) >> 11 | (x) << 21) ^ ((x) >> 25 | (x) << 7))
#define sigma0(x) (((x) >> 7 | (x) << 25) ^ ((x) >> 18 | (x) << 14) ^ ((x) >> 3))
#define sigma1(x) (((x) >> 17 | (x) << 15) ^ ((x) >> 19 | (x) << 13) ^ ((x) >> 10))

/* One round of SHA-256. k contains an assignment, so it must be evaluated exactly once. */
#define Round(a, b, c, d, e, f, g, h, k)                          \
    do {                                                          \
        uint32_t t1 = (h) + Sigma1(e) + Ch((e), (f), (g)) + (k);  \
        uint32_t t2 = Sigma0(a) + Maj((a), (b), (c));             \
        (d) += t1;                                                \
        (h) = t1 + t2;                                            \
    } while (0)

static const uint32_t sha256_init_state[8] = {
    0x6a09e667ul, 0xbb67ae85ul, 0x3c6ef372ul, 0xa54ff53aul, 0x510e527ful, 0x9b05688cul, 0x1f83d9abul, 0x5be0cd19ul};

/* Perform a number of SHA-256 transformations, processing 64-byte chunks. */
void btc_sha256_transform_portable(uint32_t* s, const unsigned char* chunk, size_t blocks)
{
    while (blocks--) {
        uint32_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
        uint32_t w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15;

        Round(a, b, c, d, e, f, g, h, 0x428a2f98 + (w0 = read_be32(chunk + 0)));
        Round(h, a, b, c, d, e, f, g, 0x71374491 + (w1 = read_be32(chunk + 4)));
        Round(g, h, a, b, c, d, e, f, 0xb5c0fbcf + (w2 = read_be32(chunk + 8)));
        Round(f, g, h, a, b, c, d, e, 0xe9b5dba5 + (w3 = read_be32(chunk + 12)));
        Round(e, f, g, h, a, b, c, d, 0x3956c25b + (w4 = read_be32(chunk + 16)));
        Round(d, e, f, g, h, a, b, c, 0x59f111f1 + (w5 = read_be32(chunk + 20)));
        Round(c, d, e, f, g, h, a, b, 0x923f82a4 + (w6 = read_be32(chunk + 24)));
        Round(b, c, d, e, f, g, h, a, 0xab1c5ed5 + (w7 = read_be32(chunk + 28)));
        Round(a, b, c, d, e, f, g, h, 0xd807aa98 + (w8 = read_be32(chunk + 32)));
        Round(h, a, b, c, d, e, f, g, 0x12835b01 + (w9 = read_be32(chunk + 36)));
        Round(g, h, a, b, c, d, e, f, 0x243185be + (w10 = read_be32(chunk + 40)));
        Round(f, g, h, a, b, c, d, e, 0x550c7dc3 + (w11 = read_be32(chunk + 44)));
        Round(e, f, g, h, a, b, c, d, 0x72be5d74 + (w12 = read_be32(chunk + 48)));
        Round(d, e, f, g, h, a, b, c, 0x80deb1fe + (w13 = read_be32(chunk + 52)));
        Round(c, d, e, f, g, h, a, b, 0x9bdc06a7 + (w14 = read_be32(chunk + 56)));
        Round(b, c, d, e, f, g, h, a, 0xc19bf174 + (w15 = read_be32(chunk + 60)));

        Round(a, b, c, d, e, f, g, h, 0xe49b69c1 + (w0 += sigma1(w14) + w9 + sigma0(w1)));
        Round(h, a, b, c, d, e, f, g, 0xefbe4786 + (w1 += sigma1(w15) + w10 + sigma0(w2)));
        Round(g, h, a, b, c, d, e, f, 0x0fc19dc6 + (w2 += sigma1(w0) + w11 + sigma0(w3)));
        Round(f, g, h, a, b, c, d, e, 0x240ca1cc + (w3 += sigma1(w1) + w12 + sigma0(w4)));
        Round(e, f, g, h, a, b, c, d, 0x2de92c6f + (w4 += sigma1(w2) + w13 + sigma0(w5)));
        Round(d, e, f, g, h, a, b, c, 0x4a7484aa + (w5 += sigma1(w3) + w14 + sigma0(w6)));
        Round(c, d, e, f, g, h, a, b, 0x5cb0a9dc + (w6 += sigma1(w4) + w15 + sigma0(w7)));
        Round(b, c, d, e, f, g, h, a, 0x76f988da + (w7 += sigma1(w5) + w0 + sigma0(w8)));
        Round(a, b, c, d, e, f, g, h, 0x983e5152 + (w8 += sigma1(w6) + w1 + sigma0(w9)));
        Round(h, a, b, c, d, e, f, g, 0xa831c66d + (w9 += sigma1(w7) + w2 + sigma0(w10)));
        Round(g, h, a, b, c, d, e, f, 0xb00327c8 + (w10 += sigma1(w8) + w3 + sigma0(w11)));
        Round(f, g, h, a, b, c, d, e, 0xbf597fc7 + (w11 += sigma1(w9) + w4 + sigma0(w12)));
        Round(e, f, g, h, a, b, c, d, 0xc6e00bf3 + (w12 += sigma1(w10) + w5 + sigma0(w13)));
        Round(d, e, f, g, h, a, b, c, 0xd5a79147 + (w13 += sigma1(w11) + w6 + sigma0(w14)));
        Round(c, d, e, f, g, h, a, b, 0x06ca6351 + (w14 += sigma1(w12) + w7 + sigma0(w15)));
        Round(b, c, d, e, f, g, h, a, 0x14292967 + (w15 += sigma1(w13) + w8 + sigma0(w0)));

        Round(a, b, c, d, e, f, g, h, 0x27b70a85 + (w0 += sigma1(w14) + w9 + sigma0(w1)));
        Round(h, a, b, c, d, e, f, g, 0x2e1b2138 + (w1 += sigma1(w15) + w10 + sigma0(w2)));
        Round(g, h, a, b, c, d, e, f, 0x4d2c6dfc + (w2 += sigma1(w0) + w11 + sigma0(w3)));
        Round(f, g, h, a, b, c, d, e, 0x53380d13 + (w3 += sigma1(w1) + w12 + sigma0(w4)));
        Round(e, f, g, h, a, b, c, d, 0x650a7354 + (w4 += sigma1(w2) + w13 + sigma0(w5)));
        Round(d, e, f, g, h, a, b, c, 0x766a0abb + (w5 += sigma1(w3) + w14 + sigma0(w6)));
        Round(c, d, e, f, g, h, a, b, 0x81c2c92e + (w6 += sigma1(w4) + w15 + sigma0(w7)));
        Round(b, c, d, e, f, g, h, a, 0x92722c85 + (w7 += sigma1(w5) + w0 + sigma0(w8)));
        Round(a, b, c, d, e, f, g, h, 0xa2bfe8a1 + (w8 += sigma1(w6) + w1 + sigma0(w9)));
        Round(h, a, b, c, d, e, f, g, 0xa81a664b + (w9 += sigma1(w7) + w2 + sigma0(w10)));
        Round(g, h, a, b, c, d, e, f, 0xc24b8b70 + (w10 += sigma1(w8) + w3 + sigma0(w11)));
        Round(f, g, h, a, b, c, d, e, 0xc76c51a3 + (w11 += sigma1(w9) + w4 + sigma0(w12)));
        Round(e, f, g, h, a, b, c, d, 0xd192e819 + (w12 += sigma1(w10) + w5 + sigma0(w13)));
        Round(d, e, f, g, h, a, b, c, 0xd6990624 + (w13 += sigma1(w11) + w6 + sigma0(w14)));
        Round(c, d, e, f, g, h, a, b, 0xf40e3585 + (w14 += sigma1(w12) + w7 + sigma0(w15)));
        Round(b, c, d, e, f, g, h, a, 0x106aa070 + (w15 += sigma1(w13) + w8 + sigma0(w0)));

        Round(a, b, c, d, e, f, g, h, 0x19a4c116 + (w0 += sigma1(w14) + w9 + sigma0(w1)));
        Round(h, a, b, c, d, e, f, g, 0x1e376c08 + (w1 += sigma1(w15) + w10 + sigma0(w2)));
        Round(g, h, a, b, c, d, e, f, 0x2748774c + (w2 += sigma1(w0) + w11 + sigma0(w3)));
        Round(f, g, h, a, b, c, d, e, 0x34b0bcb5 + (w3 += sigma1(w1) + w12 + sigma0(w4)));
        Round(e, f, g, h, a, b, c, d, 0x391c0cb3 + (w4 += sigma1(w2) + w13 + sigma0(w5)));
        Round(d, e, f, g, h, a, b, c, 0x4ed8aa4a + (w5 += sigma1(w3) + w14 + sigma0(w6)));
        Round(c, d, e, f, g, h, a, b, 0x5b9cca4f + (w6 += sigma1(w4) + w15 + sigma0(w7)));
        Round(b, c, d, e, f, g, h, a, 0x682e6ff3 + (w7 += sigma1(w5) + w0 + sigma0(w8)));
        Round(a, b, c, d, e, f, g, h, 0x748f82ee + (w8 += sigma1(w6) + w1 + sigma0(w9)));
        Round(h, a, b, c, d, e, f, g, 0x78a5636f + (w9 += sigma1(w7) + w2 + sigma0(w10)));
        Round(g, h, a, b, c, d, e, f, 0x84c87814 + (w10 += sigma1(w8) + w3 + sigma0(w11)));
        Round(f, g, h, a, b, c, d, e, 0x8cc70208 + (w11 += sigma1(w9) + w4 + sigma0(w12)));
        Round(e, f, g, h, a, b, c, d, 0x90befffa + (w12 += sigma1(w10) + w5 + sigma0(w13)));
        Round(d, e, f, g, h, a, b, c, 0xa4506ceb + (w13 += sigma1(w11) + w6 + sigma0(w14)));
        Round(c, d, e, f, g, h, a, b, 0xbef9a3f7 + (w14 + sigma1(w12) + w7 + sigma0(w15)));
        Round(b, c, d, e, f, g, h, a, 0xc67178f2 + (w15 + sigma1(w13) + w8 + sigma0(w0)));

        s[0] += a;
        s[1] += b;
        s[2] += c;
        s[3] += d;
        s[4] += e;
        s[5] += f;
        s[6] += g;
        s[7] += h;
        chunk += 64;
    }
}

#if defined(ENABLE_X86_SHANI) || defined(ENABLE_ARM_SHANI)

static int sha256_self_test(btc_sha256_transform_fn fn)
{
    /* Some random input data to test with */
    static const unsigned char data[641] =
        "-" // Intentionally not aligned
        "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do "
        "eiusmod tempor incididunt ut labore et dolore magna aliqua. Et m"
        "olestie ac feugiat sed lectus vestibulum mattis ullamcorper. Mor"
        "bi blandit cursus risus at ultrices mi tempus imperdiet nulla. N"
        "unc congue nisi vita suscipit tellus mauris. Imperdiet proin fer"
        "mentum leo vel orci. Massa tempor nec feugiat nisl pretium fusce"
        " id velit. Telus in metus vulputate eu scelerisque felis. Mi tem"
        "pus imperdiet nulla malesuada pellentesque. Tristique magna sit.";
    /* Expected output state for hashing the i*64 first input bytes above (excluding SHA256 padding). */
    static const uint32_t result[9][8] = {
        {0x6a09e667ul, 0xbb67ae85ul, 0x3c6ef372ul, 0xa54ff53aul, 0x510e527ful, 0x9b05688cul, 0x1f83d9abul, 0x5be0cd19ul},
        {0x91f8ec6bul, 0x4da10fe3ul, 0x1c9c292cul, 0x45e18185ul, 0x435cc111ul, 0x3ca26f09ul, 0xeb954caeul, 0x402a7069ul},
        {0xcabea5acul, 0x374fb97cul, 0x182ad996ul, 0x7bd69cbful, 0x450ff900ul, 0xc1d2be8aul, 0x6a41d505ul, 0xe6212dc3ul},
        {0xbcff09d6ul, 0x3e76f36eul, 0x3ecb2501ul, 0x78866e97ul, 0xe1c1e2fdul, 0x32f4eafful, 0x8aa6c4e5ul, 0xdfc024bcul},
        {0xa08c5d94ul, 0x0a862f93ul, 0x6b7f2f40ul, 0x8f9fae76ul, 0x6d40439ful, 0x79dcee0cul, 0x3e39ff3aul, 0xdc3bdbb1ul},
        {0x216a0895ul, 0x9f1a3662ul, 0xe99946f9ul, 0x87ba4364ul, 0x0fb5db2cul, 0x12bed3d3ul, 0x6689c0c7ul, 0x292f1b04ul},
        {0xca3067f8ul, 0xbc8c2656ul, 0x37cb7e0dul, 0x9b6b8b0ful, 0x46dc380bul, 0xf1287f57ul, 0xc42e4b23ul, 0x3fefe94dul},
        {0x3e4c4039ul, 0xbb6fca8cul, 0x6f27d2f7ul, 0x301e44a4ul, 0x8352ba14ul, 0x5769ce37ul, 0x48a1155ful, 0xc0e1c4c6ul},
        {0xfe2fa9ddul, 0x69d0862bul, 0x1ae0db23ul, 0x471f9244ul, 0xf55c0145ul, 0xc30f9c3bul, 0x40a84ea0ul, 0x5b8a266cul},
    };
    size_t i;
    for (i = 0; i <= 8; ++i) {
        uint32_t state[8];
        memcpy(state, sha256_init_state, sizeof(state));
        fn(state, data + 1, i);
        if (memcmp(state, result[i], sizeof(state)) != 0)
            return 0;
    }
    return 1;
}

#if defined(ENABLE_X86_SHANI)
static int sha256_cpu_supported(void)
{
    unsigned int eax, ebx, ecx, edx;
    if (__get_cpuid_max(0, NULL) < 7)
        return 0;
    __cpuid_count(1, 0, eax, ebx, ecx, edx);
    if (!((ecx >> 9) & 1) || !((ecx >> 19) & 1)) /* SSSE3, SSE4.1 */
        return 0;
    __cpuid_count(7, 0, eax, ebx, ecx, edx);
    return (ebx >> 29) & 1; /* SHA */
}
#define sha256_transform_hw btc_sha256_transform_x86_shani
#else
static int sha256_cpu_supported(void)
{
#if defined(__linux__)
    return (getauxval(AT_HWCAP) & HWCAP_SHA2) != 0;
#elif defined(__APPLE__)
    int val = 0;
    size_t len = sizeof(val);
    return sysctlbyname("hw.optional.arm.FEAT_SHA256", &val, &len, NULL, 0) == 0 && val != 0;
#else
    return 0;
#endif
}
#define sha256_transform_hw btc_sha256_transform_arm_shani
#endif

btc_sha256_transform_fn btc_sha256_detect(void)
{
    if (sha256_cpu_supported() && sha256_self_test(sha256_transform_hw))
        return sha256_transform_hw;
    return btc_sha256_transform_portable;
}

/* The first call detects the implementation. Threads that do this at the same
   time all store the same value, so a relaxed atomic pointer is sufficient. */
static void sha256_transform_first(uint32_t* s, const unsigned char* chunk, size_t blocks);
static btc_sha256_transform_fn sha256_transform_ptr = sha256_transform_first;

static void sha256_transform_first(uint32_t* s, const unsigned char* chunk, size_t blocks)
{
    btc_sha256_transform_fn fn = btc_sha256_detect();
    __atomic_store_n(&sha256_transform_ptr, fn, __ATOMIC_RELAXED);
    fn(s, chunk, blocks);
}

static inline void sha256_transform(uint32_t* s, const unsigned char* chunk, size_t blocks)
{
    __atomic_load_n(&sha256_transform_ptr, __ATOMIC_RELAXED)(s, chunk, blocks);
}

#else

btc_sha256_transform_fn btc_sha256_detect(void)
{
    return btc_sha256_transform_portable;
}
#define sha256_transform btc_sha256_transform_portable

#endif

void btc_sha256_init(btc_sha256_ctx* ctx)
{
    memcpy(ctx->state, sha256_init_state, sizeof(ctx->state));
    ctx->bytes = 0;
}

void btc_sha256_update(btc_sha256_ctx* ctx, const uint8_t* data, size_t len)
{
    size_t bufsize = ctx->bytes % 64;
    if (len == 0)
        return;
    ctx->bytes += len;
    if (bufsize && len >= 64 - bufsize) {
        /* Fill the buffer, and process it. */
        memcpy(ctx->buffer + bufsize, data, 64 - bufsize);
        data += 64 - bufsize;
        len -= 64 - bufsize;
        sha256_transform(ctx->state, ctx->buffer, 1);
        bufsize = 0;
    }
    if (len >= 64) {
        /* Process full chunks directly from the source. */
        size_t blocks = len / 64;
        sha256_transform(ctx->state, data, blocks);
        data += 64 * blocks;
        len -= 64 * blocks;
    }
    if (len > 0) {
        /* Fill the buffer with what remains. */
        memcpy(ctx->buffer + bufsize, data, len);
    }
}

void btc_sha256_final(btc_sha256_ctx* ctx, uint8_t digest[BTC_SHA256_DIGEST_LENGTH])
{
    size_t bufsize = ctx->bytes % 64;
    int i;
    ctx->buffer[bufsize++] = 0x80;
    if (bufsize > 56) {
        memset(ctx->buffer + bufsize, 0, 64 - bufsize);
        sha256_transform(ctx->state, ctx->buffer, 1);
        bufsize = 0;
    }
    memset(ctx->buffer + bufsize, 0, 56 - bufsize);
    write_be64(ctx->buffer + 56, ctx->bytes << 3);
    sha256_transform(ctx->state, ctx->buffer, 1);
    for (i = 0; i < 8; i++)
        write_be32(digest + 4 * i, ctx->state[i]);
    btc_mem_zero(ctx, sizeof(*ctx));
}

void btc_sha256_raw(const uint8_t* data, size_t len, uint8_t digest[BTC_SHA256_DIGEST_LENGTH])
{
    btc_sha256_ctx ctx;
    btc_sha256_init(&ctx);
    btc_sha256_update(&ctx, data, len);
    btc_sha256_final(&ctx, digest);
}

void btc_sha256_init_tagged(btc_sha256_ctx* ctx, const char* tag)
{
    uint8_t tag_hash[BTC_SHA256_DIGEST_LENGTH];
    btc_sha256_raw((const uint8_t*)tag, strlen(tag), tag_hash);
    btc_sha256_init(ctx);
    btc_sha256_update(ctx, tag_hash, sizeof(tag_hash));
    btc_sha256_update(ctx, tag_hash, sizeof(tag_hash));
}
