/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

//! @file
//! @ingroup primitives
//! PBKDF2 (RFC 8018): a key from a password. For new things, btc_scrypt() is better, because it also needs memory.

#ifndef __LIBBTC_PBKDF2_H__
#define __LIBBTC_PBKDF2_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

//! Write out_len bytes to out, with HMAC-SHA256.
//!
//! @param password can be `NULL` if password_len is 0
//! @param salt can be `NULL` if salt_len is 0
//! @param iterations how much work it is
//! @return false (and out is unchanged) if a pointer is missing, if iterations is 0, or for more than 2^32 - 1 blocks of
//!   32 bytes
LIBBTC_API bool btc_pbkdf2_hmac_sha256(const uint8_t* password, size_t password_len, const uint8_t* salt, size_t salt_len, uint32_t iterations, uint8_t* out, size_t out_len);
//! The same as btc_pbkdf2_hmac_sha256(), but with HMAC-SHA512 and blocks of 64 bytes.
//!
//! The seed of a BIP39 mnemonic is a result of this function. For English words, use btc_mnemonic_to_seed(), which also
//! checks them. For others, the password is the mnemonic and the salt is `mnemonic` and the passphrase, both normalized
//! with NFKD, with 2048 iterations and 64 bytes.
LIBBTC_API bool btc_pbkdf2_hmac_sha512(const uint8_t* password, size_t password_len, const uint8_t* salt, size_t salt_len, uint32_t iterations, uint8_t* out, size_t out_len);

LIBBTC_END_DECL

#endif // __LIBBTC_PBKDF2_H__
