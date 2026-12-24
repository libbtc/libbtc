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

#ifndef __LIBBTC_ECC_H__
#define __LIBBTC_ECC_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

//! init static ecc context
//! returns false if the context could not be created or randomized (system RNG failure)
//! functions that need the context return false until this function has succeeded
LIBBTC_API bool btc_ecc_start(void);

//! destroys the static ecc context
LIBBTC_API void btc_ecc_stop(void);

//! get public key from given private key
//! returns false (and a zeroed public key) if the private key is invalid
LIBBTC_API bool btc_ecc_get_pubkey(const uint8_t* private_key, uint8_t* public_key, size_t* public_key_len, bool compressed);

//! ec mul tweak on given private key
LIBBTC_API bool btc_ecc_private_key_tweak_add(uint8_t* private_key, const uint8_t* tweak);

//! ec mul tweak on given public key
LIBBTC_API bool btc_ecc_public_key_tweak_add(uint8_t* public_key_inout, const uint8_t* tweak);

//! verifies a given 32byte key
LIBBTC_API bool btc_ecc_verify_privatekey(const uint8_t* private_key);

//! verifies a given public key (compressed[33] or uncompressed[65] bytes)
LIBBTC_API bool btc_ecc_verify_pubkey(const uint8_t* public_key, bool compressed);

//! create a DER signature (72-74 bytes) with private key
LIBBTC_API bool btc_ecc_sign(const uint8_t* private_key, const uint256 hash, unsigned char* sigder, size_t* outlen);

//! create a compact (64bytes) signature with private key
LIBBTC_API bool btc_ecc_sign_compact(const uint8_t* private_key, const uint256 hash, unsigned char* sigcomp, size_t* outlen);

//! create a compact recoverable signature with private key (64bytes, the recovery id gets stored in recid)
LIBBTC_API bool btc_ecc_sign_compact_recoverable(const uint8_t* private_key, const uint256 hash, unsigned char* sigcomprec, size_t* outlen, int* recid);

//! recover a pubkey from a signature (64bytes) and recid (0-3)
LIBBTC_API bool btc_ecc_recover_pubkey(const unsigned char* sigrec, const uint256 hash, const int recid, uint8_t* public_key, size_t* outlen);

//! converts (and normalized) a compact signature to DER
LIBBTC_API bool btc_ecc_compact_to_der_normalized(unsigned char* sigcomp_in, unsigned char* sigder_out, size_t* sigder_len_out);

//! convert DER signature to compact
LIBBTC_API bool btc_ecc_der_to_compact(unsigned char* sigder_in, size_t sigder_len, unsigned char* sigcomp_out);

//! verify DER signature with public key
LIBBTC_API bool btc_ecc_verify_sig(const uint8_t* public_key, bool compressed, const uint256 hash, unsigned char* sigder, size_t siglen);

/* X-only public keys and Schnorr signatures (BIP340), for Taproot. An x-only
   public key is the X coordinate (32 bytes), it stands for the point with the even Y. */

//! verifies a given x-only public key (32 bytes)
LIBBTC_API bool btc_ecc_verify_xonly_pubkey(const uint8_t* xonly);

//! get x-only public key (32 bytes) from given private key
//! parity (may be NULL) is 1 if the public key of the private key has an odd Y, otherwise 0
//! returns false (and a zeroed public key) if the private key is invalid
LIBBTC_API bool btc_ecc_get_xonly_pubkey(const uint8_t* private_key, uint8_t* xonly, int* parity);

//! create a Schnorr signature (64 bytes) with private key
//! aux_rand32 should be 32 fresh random bytes, they protect the key against side-channel attacks
//! NULL is the same as 32 zero bytes: still secure, but without this protection
//! the signature is verified before it is returned; if anything fails, returns false and a zeroed signature
LIBBTC_API bool btc_ecc_schnorr_sign(const uint8_t* private_key, const uint256 hash, const uint8_t* aux_rand32, uint8_t* sig64);

//! verify Schnorr signature (64 bytes) with x-only public key
LIBBTC_API bool btc_ecc_schnorr_verify(const uint8_t* xonly, const uint256 hash, const uint8_t* sig64);

//! add tweak * G to an x-only public key, the result is x-only again
//! parity (may be NULL) is 1 if the result has an odd Y, otherwise 0
//! returns false (and a zeroed result) if the key or the tweak is invalid
LIBBTC_API bool btc_ecc_xonly_tweak_add(const uint8_t* xonly, const uint8_t* tweak, uint8_t* xonly_out, int* parity);

//! the same for the private key, which is negated first if its public key has an odd Y
//! private_key_out can be the same buffer as private_key
LIBBTC_API bool btc_ecc_private_key_xonly_tweak_add(const uint8_t* private_key, const uint8_t* tweak, uint8_t* private_key_out);

LIBBTC_API btc_bool btc_ecc_serialize_pubkey(const uint8_t* public_key, btc_bool compressed, unsigned char* output);

LIBBTC_END_DECL

#endif // __LIBBTC_ECC_H__
