/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

//! @file
//! @ingroup tasks
//! Seed words (BIP39): 12 to 24 English words as the backup of a wallet.
//!
//! The words stand for random data and a short checksum. Only the English word list is supported, because the BIP
//! advises against all others.
//!
//! btc_mnemonic_to_seed() turns them into the seed of the master key. This is the only way that other wallets know.
//!
//! Capital letters, tabs, line breaks and additional spaces don't matter in words that a function gets. Every word has to
//! be complete.
//!
//! **Who knows the words can spend everything.** Erase them with btc_mem_zero() as soon as they aren't needed any more.

#ifndef __LIBBTC_BIP39_H__
#define __LIBBTC_BIP39_H__

#include "btc.h"
#include "error.h"

LIBBTC_BEGIN_DECL

//! Size of a buffer that is always large enough for the words, incl. the NUL: 24 words with 8 letters, and the spaces
#define BTC_MNEMONIC_MAX_SIZE 216
//! Size of the random data of 24 words in bytes
#define BTC_MNEMONIC_MAX_ENTROPY 32
//! Size of the seed in bytes, for every number of words
#define BTC_MNEMONIC_SEED_SIZE 64

//! Check words that somebody has typed.
//!
//! The checksum doesn't find every mistake. With 12 words, 1 of 16 wrong words isn't noticed, with 24 words 1 of 256.
//!
//! @param word_out can be `NULL`. After BTC_ERR_UNKNOWN_WORD, the number of the first unknown word, from 1 on. Otherwise 0
//! @return
//! - BTC_ERR_INVALID_DATA: there aren't 12, 15, 18, 21 or 24 words
//! - BTC_ERR_UNKNOWN_WORD: a word isn't in the list
//! - BTC_ERR_WRONG_CHECKSUM: all words are in the list, but at least one is wrong, or the order
LIBBTC_API btc_error btc_mnemonic_check(const char* mnemonic, size_t* word_out);

//! Get the words for random data.
//!
//! @param entropy **has to be random and secret**, never something that a person has made up
//! @param entropy_len 16, 20, 24, 28 or 32 bytes for 12, 15, 18, 21 or 24 words
//! @param mnemonic_out small letters, with one space between two words. An empty string after an error
//! @param mnemonic_size BTC_MNEMONIC_MAX_SIZE is always enough
LIBBTC_API btc_error btc_mnemonic_from_entropy(const uint8_t* entropy, size_t entropy_len, char* mnemonic_out, size_t mnemonic_size);

//! Get the random data back from the words.
//!
//! **This isn't the seed** of the master key, see btc_mnemonic_to_seed().
//!
//! @param entropy_out zeroed after an error, and behind the data if there are less than 24 words
//! @param entropy_len_out 16, 20, 24, 28 or 32, and 0 after an error
//! @return the same errors as btc_mnemonic_check()
LIBBTC_API btc_error btc_mnemonic_to_entropy(const char* mnemonic, uint8_t entropy_out[BTC_MNEMONIC_MAX_ENTROPY], size_t* entropy_len_out);

//! Get the seed of the master key, for btc_hdnode_from_seed().
//!
//! **A wrong passphrase isn't an error**, because every passphrase has its own valid seed. It leads to another, empty
//! wallet. Neither the words nor libbtc can tell which one is right.
//!
//! BIP39 allows any words, but this function refuses them if btc_mnemonic_check() does. btc_pbkdf2_hmac_sha512() can
//! calculate the seed of other words.
//!
//! @param passphrase an additional secret, which isn't a part of the words. `NULL` and an empty text are the same. Here,
//!   every character counts, also spaces and capital letters
//! @param seed_out zeroed after an error
//! @return
//! - BTC_ERR_INVALID_PASSWORD: the passphrase has characters that aren't printable ASCII. They can be encoded in more than
//!   one way, so the same text could lead to different wallets
//! - the same errors as btc_mnemonic_check()
LIBBTC_API btc_error btc_mnemonic_to_seed(const char* mnemonic, const char* passphrase, uint8_t seed_out[BTC_MNEMONIC_SEED_SIZE]);

LIBBTC_END_DECL

#endif // __LIBBTC_BIP39_H__
