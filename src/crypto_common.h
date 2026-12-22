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

/* Reading and writing integers with a fixed byte order. This works on any
   platform and for any alignment, and compilers turn it into a single
   load/store (and byte swap).

   Use these functions for everything that leaves the process (hashes,
   transactions, messages, files). Never copy an integer directly with memcpy or
   &value: this has the byte order of the CPU, so it is wrong on some of them. */

#ifndef __LIBBTC_CRYPTO_COMMON_H__
#define __LIBBTC_CRYPTO_COMMON_H__

#include <stdint.h>

static inline uint32_t read_be32(const unsigned char* p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | (uint32_t)p[3];
}

static inline uint16_t read_le16(const unsigned char* p)
{
    return (uint16_t)((uint32_t)p[1] << 8 | (uint32_t)p[0]);
}

static inline uint32_t read_le32(const unsigned char* p)
{
    return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | (uint32_t)p[0];
}

static inline uint64_t read_be64(const unsigned char* p)
{
    return (uint64_t)p[0] << 56 | (uint64_t)p[1] << 48 | (uint64_t)p[2] << 40 | (uint64_t)p[3] << 32 |
           (uint64_t)p[4] << 24 | (uint64_t)p[5] << 16 | (uint64_t)p[6] << 8 | (uint64_t)p[7];
}

static inline uint64_t read_le64(const unsigned char* p)
{
    return (uint64_t)read_le32(p + 4) << 32 | (uint64_t)read_le32(p);
}

static inline void write_be32(unsigned char* p, uint32_t x)
{
    p[0] = (unsigned char)(x >> 24);
    p[1] = (unsigned char)(x >> 16);
    p[2] = (unsigned char)(x >> 8);
    p[3] = (unsigned char)x;
}

static inline void write_le16(unsigned char* p, uint16_t x)
{
    p[0] = (unsigned char)x;
    p[1] = (unsigned char)(x >> 8);
}

static inline void write_le32(unsigned char* p, uint32_t x)
{
    p[0] = (unsigned char)x;
    p[1] = (unsigned char)(x >> 8);
    p[2] = (unsigned char)(x >> 16);
    p[3] = (unsigned char)(x >> 24);
}

static inline void write_be64(unsigned char* p, uint64_t x)
{
    write_be32(p, (uint32_t)(x >> 32));
    write_be32(p + 4, (uint32_t)x);
}

static inline void write_le64(unsigned char* p, uint64_t x)
{
    write_le32(p, (uint32_t)x);
    write_le32(p + 4, (uint32_t)(x >> 32));
}

#endif // __LIBBTC_CRYPTO_COMMON_H__
