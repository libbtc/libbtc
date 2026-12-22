/**
 * Copyright (c) 2013-2014 Tomas Dzetkulic
 * Copyright (c) 2013-2014 Pavol Rusnak
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included
 * in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 * OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
 * OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 * ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 * OTHER DEALINGS IN THE SOFTWARE.
 */

#ifndef __LIBBTC_BASE58_H__
#define __LIBBTC_BASE58_H__

#include "btc.h"

#include <btc/chainparams.h>

#include <stdint.h>

LIBBTC_BEGIN_DECL

//!returns the length of the string including the NUL, or 0 on failure (max. 128 bytes of data)
LIBBTC_API int btc_base58_encode_check(const uint8_t* data, int len, char* str, int strsize);
//!returns the length of the decoded data PLUS 4 (checksum), or 0 on failure
//!only the data without the checksum gets written, always compare the result with the length you expect
LIBBTC_API int btc_base58_decode_check(const char* str, uint8_t* data, size_t datalen);

LIBBTC_API int btc_base58_encode(char* b58, size_t* b58sz, const void* data, size_t binsz);
LIBBTC_API int btc_base58_decode(void* bin, size_t* binszp, const char* b58);

LIBBTC_API btc_bool btc_p2pkh_addr_from_hash160(const uint160 hashin, const btc_chainparams* chain, char *addrout, int len);
LIBBTC_API btc_bool btc_p2sh_addr_from_hash160(const uint160 hashin, const btc_chainparams* chain, char* addrout, int len);
LIBBTC_API btc_bool btc_p2wpkh_addr_from_hash160(const uint160 hashin, const btc_chainparams* chain, char *addrout);
//!output_key is the tweaked key (32 bytes), see btc_taproot_tweak_pubkey. It isn't checked: nobody
//!can spend from the address of an invalid key. addrout must have room for BTC_ADDRESS_MAX_SIZE bytes
LIBBTC_API btc_bool btc_p2tr_addr_from_output_key(const uint8_t* output_key, const btc_chainparams* chain, char *addrout);

LIBBTC_END_DECL

#endif // __LIBBTC_BASE58_H__
