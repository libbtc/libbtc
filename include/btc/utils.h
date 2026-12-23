/*

 The MIT License (MIT)

 Copyright (c) 2015 Douglas J. Bakkum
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

#ifndef __LIBBTC_UTILS_H__
#define __LIBBTC_UTILS_H__

#include "btc.h"
#include "cstr.h"
#include "memory.h"

#define TO_UINT8_HEX_BUF_LEN 2048
#define VARINT_LEN 20

#define strlens(s) (s == NULL ? 0 : strlen(s))

LIBBTC_BEGIN_DECL

LIBBTC_API void utils_clear_buffers(void);
/* out must have room for inLen / 2 bytes
   outLen is set to 0 if str has an odd length or contains a non-hex character */
LIBBTC_API void utils_hex_to_bin(const char* str, unsigned char* out, int inLen, int* outLen);
/* hex_out must have room for inlen * 2 + 1 characters */
LIBBTC_API void utils_bin_to_hex(const unsigned char* bin_in, size_t inlen, char* hex_out);
/* these two return a static buffer (not thread safe), invalid hex characters are read as 0
   use utils_clear_buffers after converting secrets */
LIBBTC_API uint8_t* utils_hex_to_uint8(const char* str);
LIBBTC_API char* utils_uint8_to_hex(const uint8_t* bin, size_t l);
/* does nothing if len is odd */
LIBBTC_API void utils_reverse_hex(char* h, int len);
LIBBTC_API void utils_uint256_sethex(char* psz, uint8_t* out);
LIBBTC_API void btc_cheap_random_bytes(uint8_t* buf, uint32_t len);
LIBBTC_API void btc_get_default_datadir(cstring* path_out);

//! write everything to the disk, and wait until it is there
//! returns false after an error, or if file is NULL
LIBBTC_API bool btc_file_commit(FILE* file);

/* substitute for the GNU only tdestroy: removes all nodes of a tsearch tree
   and calls freekey (may be NULL) for each key */
LIBBTC_API void btc_btree_tdestroy(void* root, void (*freekey)(void*));

LIBBTC_END_DECL

#endif // __LIBBTC_UTILS_H__
