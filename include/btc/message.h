/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

//! @file
//! @ingroup tasks
//! Sign a text with the private key of an address, and verify such a signature.
//!
//! This is the "Bitcoin Signed Message" format of Bitcoin Core (`signmessage`, `signmessagewithprivkey` and
//! `verifymessage`). Both create the same signatures and accept the same ones. It only exists for P2PKH addresses
//! (`1...`).
//!
//! A signature proves that somebody with the private key has signed this message at some time. It says nothing about the
//! bitcoins of the address, and everybody who has seen the signature can show it again. So the message should say what
//! it is for, and contain something new from the one who verifies it.
//!
//! A message consists of bytes, and can contain zeros. A different encoding or line break is a different message.

#ifndef __LIBBTC_MESSAGE_H__
#define __LIBBTC_MESSAGE_H__

#include "btc.h"
#include "chainparams.h"
#include "ecc_key.h"
#include "error.h"

LIBBTC_BEGIN_DECL

//! Size of a buffer for a signature, incl. the NUL. Every signature has 88 characters
#define BTC_MESSAGE_SIGNATURE_SIZE 89

//! Get the hash that is signed. It starts with a fixed text, so a message can't be a transaction.
//!
//! @param message can't be `NULL`, also if message_len is 0
LIBBTC_API void btc_message_hash(const char* message, size_t message_len, uint256 hash_out);

//! Sign a message. The signature belongs to the P2PKH address of the key, see btc_address_from_pubkey(). Needs
//! btc_ecc_start().
//!
//! The same key and message always give the same signature. It is valid for the address of the key on every network.
//!
//! @param signature_out needs BTC_MESSAGE_SIGNATURE_SIZE bytes. The signature as text (Base64), empty if it fails
//! @return
//! - BTC_ERR_INVALID_KEY: the private key isn't valid
//! - BTC_ERR_SIGNING_FAILED: the new signature is wrong, or btc_ecc_start() is missing
LIBBTC_API btc_error btc_message_sign(const btc_key* key, const char* message, size_t message_len, char* signature_out, size_t signature_size);

//! Verify the signature of a message. Needs btc_ecc_start().
//!
//! This function returns a `bool`, like all others that verify a signature, and not a #btc_error, where 0 is success. To
//! find out if the address is the problem, use btc_address_to_script().
//!
//! Anybody can change a valid signature into another one that is also valid for the same message, so don't use it as a
//! unique ID.
//!
//! @param address a P2PKH address, also one of an uncompressed public key
//! @param signature the text from btc_message_sign() or from another wallet, without spaces or line breaks
//! @return true if the signature is valid. False also for all other types of addresses, for an address of another
//!   network, if a parameter is `NULL`, or without btc_ecc_start()
LIBBTC_API bool btc_message_verify(const char* address, const btc_chainparams* chain, const char* signature, const char* message, size_t message_len);

LIBBTC_END_DECL

#endif // __LIBBTC_MESSAGE_H__
