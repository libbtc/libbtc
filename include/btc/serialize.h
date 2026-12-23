/*

 The MIT License (MIT)

 Copyright (c) 2012 exMULTI, Inc.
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

#ifndef __LIBBTC_SERIALIZE_H__
#define __LIBBTC_SERIALIZE_H__

#include "btc.h"
#include "buffer.h"
#include "cstr.h"
#include "sha2.h"

LIBBTC_BEGIN_DECL

/* largest length or count accepted by deser_varlen (MAX_SIZE in Bitcoin Core) */
#define BTC_MAX_SERIALIZED_SIZE 0x02000000

/* largest encoding of a varlen (prefix byte + 64bit value) */
#define BTC_VARLEN_MAX_SIZE 9

LIBBTC_API void ser_bytes(cstring* s, const void* p, size_t len);
LIBBTC_API void ser_u16(cstring* s, uint16_t v_);
LIBBTC_API void ser_u32(cstring* s, uint32_t v_);
LIBBTC_API void ser_u64(cstring* s, uint64_t v_);
LIBBTC_API void ser_u256(cstring* s, const unsigned char* v_);
LIBBTC_API void ser_varlen(cstring* s, uint32_t vlen);
LIBBTC_API void ser_str(cstring* s, const char* s_in, size_t maxlen);
LIBBTC_API void ser_varstr(cstring* s, cstring* s_in);

LIBBTC_API void ser_s32(cstring* s, int32_t v_);

LIBBTC_API void ser_s64(cstring* s, int64_t v_);

/* the same encodings, but directly into a hash, without a buffer: the lowest len bytes
   of a number in little endian, a CompactSize, and a string with its length (NULL is an empty string) */
void btc_sha256_update_le(btc_sha256_ctx* ctx, uint64_t value, size_t len);
void btc_sha256_update_varlen(btc_sha256_ctx* ctx, uint32_t vlen);
void btc_sha256_update_varstr(btc_sha256_ctx* ctx, const cstring* s);

LIBBTC_API int deser_skip(struct const_buffer* buf, size_t len);
LIBBTC_API int deser_bytes(void* po, struct const_buffer* buf, size_t len);
LIBBTC_API int deser_u16(uint16_t* vo, struct const_buffer* buf);
LIBBTC_API int deser_u32(uint32_t* vo, struct const_buffer* buf);
LIBBTC_API int deser_s32(int32_t* vo, struct const_buffer* buf);
LIBBTC_API int deser_u64(uint64_t* vo, struct const_buffer* buf);
LIBBTC_API int deser_u256(uint256 vo, struct const_buffer* buf);

/* deserialize a CompactSize, rejects non-canonical encodings and values above BTC_MAX_SERIALIZED_SIZE
   lo is 0 if the deserialization fails (also for the file variants) */
LIBBTC_API int deser_varlen(uint32_t* lo, struct const_buffer* buf);
/* the file variants accept canonical values up to UINT32_MAX */
LIBBTC_API int deser_varlen_from_file(uint32_t* lo, FILE* file);
/* additionally stores the raw encoding in rawdata, use a buffer of BTC_VARLEN_MAX_SIZE bytes
   buflen_inout is the size of rawdata (in) and the amount of bytes stored (out) */
LIBBTC_API int deser_varlen_file(uint32_t* lo, FILE* file, uint8_t* rawdata, size_t* buflen_inout);
/* maxlen is the size of the buffer so, longer strings get truncated to maxlen-1 characters + NUL */
LIBBTC_API int deser_str(char* so, struct const_buffer* buf, size_t maxlen);
LIBBTC_API int deser_varstr(cstring** so, struct const_buffer* buf);

LIBBTC_API int deser_s64(int64_t* vo, struct const_buffer* buf);

LIBBTC_END_DECL

#endif // __LIBBTC_SERIALIZE_H__
