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
//! @ingroup primitives
//! The elliptic curve secp256k1: public keys, ECDSA and Schnorr signatures, and tweaks. ecc_key.h is easier to use.
//!
//! Private keys, tweaks and x-only public keys have 32 bytes, big endian. A private key or a tweak isn't valid if it is
//! not less than the order of the curve. A private key can't be 0 either.
//!
//! An x-only public key is the X coordinate of a point (BIP340). It stands for the point with the even Y. Taproot uses
//! such keys and Schnorr signatures.
//!
//! The functions that say so need btc_ecc_start(), and return false without it. No pointer can be `NULL`, unless noted
//! otherwise.

#ifndef __LIBBTC_ECC_H__
#define __LIBBTC_ECC_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

//! Prepare the library for calculations with private keys.
//!
//! Call it once at the start of the program, from the main thread and before other threads use libbtc. More calls do
//! nothing and return true, they aren't counted. After it, several threads can use the library, each with its own
//! objects.
//!
//! It concerns all users of libbtc in the process. So only the application should call it, and never another library.
//!
//! It uses random numbers to protect private keys against side-channel attacks.
//!
//! @return false if there are no random numbers or not enough memory
LIBBTC_API bool btc_ecc_start(void);

//! Free what btc_ecc_start() has allocated. A single call is enough.
//!
//! Call it from the main thread, when no other thread uses libbtc any more. Like btc_ecc_start(), it is only for the
//! application.
LIBBTC_API void btc_ecc_stop(void);

//! Get the public key of a private key. Needs btc_ecc_start().
//!
//! @param public_key 33 bytes for a compressed key, otherwise 65. Zeroed if the private key is invalid
//! @param public_key_len the size of the buffer, it becomes the length of the key
//! @return false if the private key is invalid or the buffer is too small
LIBBTC_API bool btc_ecc_get_pubkey(const uint8_t* private_key, uint8_t* public_key, size_t* public_key_len, bool compressed);

//! Add a tweak to a private key.
//!
//! @param private_key gets the result. Don't use it if it fails, its value is undefined then
//! @return false if the key, the tweak or the result is invalid
LIBBTC_API bool btc_ecc_private_key_tweak_add(uint8_t* private_key, const uint8_t* tweak);

//! Add tweak * G to a public key. The result belongs to the private key of btc_ecc_private_key_tweak_add(). Needs
//! btc_ecc_start().
//!
//! @param public_key_inout a compressed key (33 bytes), gets the result. It doesn't change if it fails
//! @return false if the key, the tweak or the result is invalid
LIBBTC_API bool btc_ecc_public_key_tweak_add(uint8_t* public_key_inout, const uint8_t* tweak);

//! Is it a valid private key?
LIBBTC_API bool btc_ecc_verify_privatekey(const uint8_t* private_key);

//! Is it a valid public key? It has to be a point on the curve.
//!
//! @param compressed true: 33 bytes, false: 65 bytes
LIBBTC_API bool btc_ecc_verify_pubkey(const uint8_t* public_key, bool compressed);

//! Convert a compressed public key to the uncompressed format. Old addresses can contain the hash of this one.
//!
//! @param public_key 33 bytes
//! @param public_key_out needs 65 bytes. Can be the same buffer as public_key. Zeroed if it fails
//! @return false if the key isn't valid
LIBBTC_API bool btc_ecc_pubkey_decompress(const uint8_t* public_key, uint8_t* public_key_out);

//! Create an ECDSA signature in the DER format. Needs btc_ecc_start().
//!
//! The same key and hash always give the same signature (RFC 6979). It has a low S, as nodes require, and a low R, which
//! makes it one byte shorter in half of the cases. Bitcoin Core creates exactly the same signatures.
//!
//! All functions that sign verify the new signature before they return it. One with a calculation error, for example
//! because of a hardware fault, could reveal the private key.
//!
//! @param sigder 70 bytes are always enough, and usually needed. They are zeroed if it fails
//! @param outlen the size of the buffer, it becomes the length of the signature. 0 if it fails
//! @return false if the private key is invalid, the buffer is too small, or the new signature is wrong
LIBBTC_API bool btc_ecc_sign(const uint8_t* private_key, const uint256 hash, unsigned char* sigder, size_t* outlen);

//! Create an ECDSA signature in the compact format: R and S, 32 bytes each. Needs btc_ecc_start().
//!
//! @param sigcomp needs 64 bytes. Zeroed if it fails
//! @param outlen only gets the length, 64, or 0 if it fails. The size of the buffer isn't checked
//! @return false if the private key is invalid or the new signature is wrong
LIBBTC_API bool btc_ecc_sign_compact(const uint8_t* private_key, const uint256 hash, unsigned char* sigcomp, size_t* outlen);

//! The same as btc_ecc_sign_compact(), with a number that makes it possible to get the public key from the signature.
//!
//! R isn't always low here, because it doesn't make this format shorter. So the signature can be another one than that
//! of btc_ecc_sign_compact(). Bitcoin Core does the same.
//!
//! @param sigcomprec needs 64 bytes. The number isn't a part of it. Zeroed if it fails
//! @param outlen only gets the length, 64, or 0 if it fails. The size of the buffer isn't checked
//! @param recid gets the number, 0 to 3, or -1 if it fails
//! @return false if the private key is invalid or the new signature is wrong
//! @see btc_ecc_recover_pubkey()
LIBBTC_API bool btc_ecc_sign_compact_recoverable(const uint8_t* private_key, const uint256 hash, unsigned char* sigcomprec, size_t* outlen, int* recid);

//! Get the public key from a signature of btc_ecc_sign_compact_recoverable(). Needs btc_ecc_start().
//!
//! Compare the result with the key or address you expect. Nearly every signature leads to some key.
//!
//! @param sigrec 64 bytes
//! @param public_key always gets a compressed key
//! @param outlen the size of the buffer, at least 33. It becomes the length of the key
//! @return false if there is no key for this signature, or if recid or the size is wrong
LIBBTC_API bool btc_ecc_recover_pubkey(const unsigned char* sigrec, const uint256 hash, const int recid, uint8_t* public_key, size_t* outlen);

//! Convert an ECDSA signature from the compact format to DER, and change it to a low S if necessary.
//!
//! @param sigcomp_in 64 bytes
//! @param sigder_out 72 bytes are always enough
//! @param sigder_len_out the size of the buffer, it becomes the length of the signature
//! @return false if R or S is too large, or if the buffer is too small
LIBBTC_API bool btc_ecc_compact_to_der_normalized(const unsigned char* sigcomp_in, unsigned char* sigder_out, size_t* sigder_len_out);

//! Convert an ECDSA signature from DER to the compact format. It doesn't change S.
//!
//! @param sigder_in without the byte for the signature hash type, which it has in a transaction
//! @param sigcomp_out needs 64 bytes
//! @return false if it isn't valid DER
LIBBTC_API bool btc_ecc_der_to_compact(const unsigned char* sigder_in, size_t sigder_len, unsigned char* sigcomp_out);

//! Verify an ECDSA signature in the DER format. Needs btc_ecc_start().
//!
//! @param compressed the format of the public key, true: 33 bytes, false: 65 bytes
//! @param sigder without the byte for the signature hash type, which it has in a transaction
//! @return false if the signature is wrong, has a high S, or if the key isn't valid
LIBBTC_API bool btc_ecc_verify_sig(const uint8_t* public_key, bool compressed, const uint256 hash, const unsigned char* sigder, size_t siglen);

//! Is it a valid x-only public key? About half of all numbers are.
LIBBTC_API bool btc_ecc_verify_xonly_pubkey(const uint8_t* xonly);

//! Get the x-only public key of a private key. Needs btc_ecc_start().
//!
//! @param xonly zeroed if it fails
//! @param parity 1 if the public key has an odd Y, otherwise 0. May be `NULL`
//! @return false if the private key is invalid
LIBBTC_API bool btc_ecc_get_xonly_pubkey(const uint8_t* private_key, uint8_t* xonly, int* parity);

//! Create a Schnorr signature (BIP340). Needs btc_ecc_start().
//!
//! @param aux_rand32 32 new random bytes, they protect the key against side-channel attacks. `NULL` is the same as 32
//!   zeros: still secure, but without this protection
//! @param sig64 64 bytes, zeroed if it fails
//! @return false if the private key is invalid or the new signature is wrong
LIBBTC_API bool btc_ecc_schnorr_sign(const uint8_t* private_key, const uint256 hash, const uint8_t* aux_rand32, uint8_t* sig64);

//! Verify a Schnorr signature (BIP340).
//!
//! @param sig64 without the byte for the signature hash type, which it can have in a transaction
//! @return false if the signature is wrong or the key isn't valid
LIBBTC_API bool btc_ecc_schnorr_verify(const uint8_t* xonly, const uint256 hash, const uint8_t* sig64);

//! Add tweak * G to an x-only public key. For Taproot, btc_taproot_tweak_pubkey() is easier.
//!
//! @param xonly_out the result, x-only again. Can be the same buffer as xonly. Zeroed if it fails
//! @param parity 1 if the result has an odd Y, otherwise 0. May be `NULL`
//! @return false if the key, the tweak or the result is invalid
LIBBTC_API bool btc_ecc_xonly_tweak_add(const uint8_t* xonly, const uint8_t* tweak, uint8_t* xonly_out, int* parity);

//! Add a tweak to the private key of an x-only public key. The result belongs to the key of btc_ecc_xonly_tweak_add().
//! Needs btc_ecc_start().
//!
//! The private key is negated first if its public key has an odd Y.
//!
//! @param private_key_out can be the same buffer as private_key. Zeroed if it fails
//! @return false if the key, the tweak or the result is invalid
LIBBTC_API bool btc_ecc_private_key_xonly_tweak_add(const uint8_t* private_key, const uint8_t* tweak, uint8_t* private_key_out);

LIBBTC_END_DECL

#endif // __LIBBTC_ECC_H__
