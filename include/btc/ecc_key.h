/*

 The MIT License (MIT)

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

//! @file
//! @ingroup blocks
//! Private and public keys: create them, convert them to text (WIF) and to addresses, and sign with them.
//!
//! The functions that calculate a public key, sign or verify need btc_ecc_start(). A signature signs a hash and not a
//! text. For a transaction, the functions of tx.h calculate this hash.

#ifndef __LIBBTC_ECC_KEY_H__
#define __LIBBTC_ECC_KEY_H__

#include "btc.h"
#include "chainparams.h"

LIBBTC_BEGIN_DECL

//! Size of a buffer that can store every address, incl. the NUL
#define BTC_ADDRESS_MAX_SIZE 100

//! A private key. Erase it with btc_privkey_cleanse() after use.
typedef struct btc_key_ {
    uint8_t privkey[BTC_ECKEY_PKEY_LENGTH]; //!< the number, big endian
} btc_key;

//! A public key.
typedef struct btc_pubkey_ {
    bool compressed;                               //!< true: 33 bytes, false: 65 bytes
    uint8_t pubkey[BTC_ECKEY_UNCOMPRESSED_LENGTH]; //!< starts with 2 or 3 if it is compressed, otherwise with 4
} btc_pubkey;

//! Set a private key to zeros, which isn't a valid key.
LIBBTC_API void btc_privkey_init(btc_key* privkey);
//! Is it a valid key? Every number from 1 to the order of the curve minus 1 is.
LIBBTC_API bool btc_privkey_is_valid(const btc_key* privkey);
//! Erase a private key. The compiler can't leave this out, other than `memset`.
LIBBTC_API void btc_privkey_cleanse(btc_key* privkey);
//! Create a new private key from random numbers.
//!
//! @return false (and a zeroed key) if the system has no random numbers. Always check it
LIBBTC_API bool btc_privkey_gen(btc_key* privkey);
//! Does the public key belong to the private key? It calculates the public key again and compares it.
//!
//! @return also false if one of the keys is invalid, or without btc_ecc_start()
LIBBTC_API bool btc_privkey_verify_pubkey(const btc_key* privkey, const btc_pubkey* pubkey);

//! Get the usual text of a private key (WIF), for a compressed public key.
//!
//! @param strsize_inout the size of the buffer, at least 53 bytes. It doesn't change
//! @return false (and an empty string) if the key is invalid or if the buffer is too small
LIBBTC_API bool btc_privkey_encode_wif(const btc_key* privkey, const btc_chainparams* chain, char* privkey_wif, size_t* strsize_inout);
//! Read the usual text of a private key (WIF).
//!
//! WIFs of uncompressed keys are not supported and get refused: `btc_key` doesn't store the difference, so the addresses
//! would be the wrong ones.
//!
//! @param privkey doesn't change if it fails
//! @return false if the text or the key is invalid, or if it belongs to another chain
LIBBTC_API bool btc_privkey_decode_wif(const char* privkey_wif, const btc_chainparams* chain, btc_key* privkey);

//! Set a public key to zeros, which isn't a valid key.
LIBBTC_API void btc_pubkey_init(btc_pubkey* pubkey);

//! Get the length of a public key from its first byte.
//!
//! @return 33 (compressed), 65 (uncompressed), or 0 if no public key starts with this byte
LIBBTC_API unsigned int btc_pubkey_get_length(unsigned char ch_header);

//! Is it a point on the curve? Doesn't need btc_ecc_start().
LIBBTC_API bool btc_pubkey_is_valid(const btc_pubkey* pubkey);
//! Erase a public key. It isn't a secret, but it can show which addresses belong together.
LIBBTC_API void btc_pubkey_cleanse(btc_pubkey* pubkey);
//! Calculate the public key of a private key. It is always compressed.
//!
//! @param pubkey_inout only written, despite its name
//! @return false (and a zeroed public key) if the private key is invalid, or without btc_ecc_start()
LIBBTC_API bool btc_pubkey_from_key(const btc_key* privkey, btc_pubkey* pubkey_inout);

//! Get the hash of a public key (SHA256 and RIPEMD160), which is in its P2PKH and P2WPKH addresses.
LIBBTC_API void btc_pubkey_get_hash160(const btc_pubkey* pubkey, uint160 hash160);

//! Get a public key as hexadecimal text.
//!
//! @param strsize the size of str: at least 67 bytes for a compressed and 131 bytes for an uncompressed key. It becomes
//!   the length of the text without the NUL
//! @return false if the buffer is too small
LIBBTC_API bool btc_pubkey_get_hex(const btc_pubkey* pubkey, char* str, size_t* strsize);

//! Sign a hash with ECDSA. The result has the DER format, which transactions use.
//!
//! The nonce comes from the key and the hash (RFC 6979), so the same input results in the same signature. R and S are
//! low, see btc_ecc_sign().
//!
//! This function and the next two verify the new signature before they return it. One with a calculation error, for
//! example because of a hardware fault, could reveal the private key.
//!
//! @param sigout needs 70 bytes. Its first 72 bytes are zeroed if it fails
//! @param outlen the size of sigout. It becomes the length of the signature, or 0 if it fails
//! @return false if the private key is invalid, the buffer is too small, or the new signature is wrong
LIBBTC_API bool btc_key_sign_hash(const btc_key* privkey, const uint256 hash, unsigned char* sigout, size_t* outlen);

//! Sign a hash with ECDSA. The result has the compact format, which always has 64 bytes.
//!
//! @param sigout needs 64 bytes. Zeroed if it fails
//! @param outlen becomes 64, or 0 if it fails. **The size of the buffer isn't checked**
//! @return false if the private key is invalid or the new signature is wrong
LIBBTC_API bool btc_key_sign_hash_compact(const btc_key* privkey, const uint256 hash, unsigned char* sigout, size_t* outlen);

//! The same as btc_key_sign_hash_compact(), with a number that makes it possible to calculate the public key. The
//! signature can be another one, because its R isn't always low.
//!
//! @param recid gets the recovery ID, 0 to 3, for btc_key_sign_recover_pubkey(), or -1 if it fails
LIBBTC_API bool btc_key_sign_hash_compact_recoverable(const btc_key* privkey, const uint256 hash, unsigned char* sigout, size_t* outlen, int* recid);

//! Calculate the public key that has created a signature. Compare it with the expected one, because almost every
//! signature results in some key.
//!
//! @param sig a compact signature with 64 bytes
//! @param recid from btc_key_sign_hash_compact_recoverable()
//! @param pubkey always compressed. It doesn't change if it fails
//! @return false if there is no such key
LIBBTC_API bool btc_key_sign_recover_pubkey(const unsigned char* sig, const uint256 hash, int recid, btc_pubkey* pubkey);

//! Verify an ECDSA signature.
//!
//! Only the lower one of the two possible values for S is accepted, the same rule that nodes have for relaying.
//!
//! @param sigder in the DER format, without the hash type that it has in a transaction
//! @return true if it is valid. False also without btc_ecc_start()
LIBBTC_API bool btc_pubkey_verify_sig(const btc_pubkey* pubkey, const uint256 hash, const unsigned char* sigder, size_t len);

//! Get the P2SH-P2WPKH address (`3...`). btc_address_from_pubkey() does the same for all types, and checks more.
//!
//! These four functions only check the first byte of the public key, see btc_pubkey_is_valid().
//!
//! @param addrout needs BTC_ADDRESS_MAX_SIZE bytes
//! @return false (and an empty string) if the public key is malformed or uncompressed
LIBBTC_API bool btc_pubkey_getaddr_p2sh_p2wpkh(const btc_pubkey* pubkey, const btc_chainparams* chain, char* addrout);
//! Get the P2PKH address (`1...`).
//!
//! @param addrout needs BTC_ADDRESS_MAX_SIZE bytes
//! @return false (and an empty string) if the public key is malformed
LIBBTC_API bool btc_pubkey_getaddr_p2pkh(const btc_pubkey* pubkey, const btc_chainparams* chain, char* addrout);
//! Get the P2WPKH address (`bc1q...`).
//!
//! @param addrout needs BTC_ADDRESS_MAX_SIZE bytes
//! @return false (and an empty string) if the public key is malformed or uncompressed
LIBBTC_API bool btc_pubkey_getaddr_p2wpkh(const btc_pubkey* pubkey, const btc_chainparams* chain, char* addrout);
//! Get the Taproot address without scripts (`bc1p...`, BIP86).
//!
//! @param pubkey the internal key. The address contains the tweaked key
//! @param addrout needs BTC_ADDRESS_MAX_SIZE bytes
//! @return false (and an empty string) if the public key is invalid or uncompressed
LIBBTC_API bool btc_pubkey_getaddr_p2tr(const btc_pubkey* pubkey, const btc_chainparams* chain, char* addrout);

LIBBTC_END_DECL

#endif // __LIBBTC_ECC_KEY_H__
