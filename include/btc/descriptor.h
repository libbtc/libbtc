/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

//! @file
//! @ingroup tasks
//! Output descriptors (BIP380): a line of text that says exactly which scripts belong to a wallet.
//!
//! For example, this is an account with P2WPKH addresses (shortened):
//!
//!     wpkh([d34db33f/84h/0h/0h]xpub6.../<0;1>/*)#checksum
//!
//! It has the public key of the account, and where that key comes from: the fingerprint of the master key and the path.
//! `<0;1>` stands for two paths, 0 for receiving and 1 for change, and `/*` for one address per index.
//!
//! Supported expressions: `pk`, `pkh`, `wpkh`, `sh`, `wsh`, `multi`, `sortedmulti`, `addr`, `raw`, and `tr`, also with a
//! tree of `pk`, `pkh`, `multi_a` and `sortedmulti_a`. Everything else is BTC_ERR_UNSUPPORTED_SCRIPT, for example
//! Miniscript. Uncompressed private keys are refused like everywhere in libbtc.
//!
//! The limits below are lower than those of Bitcoin, to need little memory also for a descriptor that somebody else has
//! made. Above them, the result is BTC_ERR_UNSUPPORTED_SCRIPT too.
//!
//! `multi` can have up to 3 keys if it isn't in `sh` or `wsh`, and 15 compressed keys in `sh`. **The same key twice is
//! allowed, and then one person has two signatures.**
//!
//! **The origin of a key is only a claim.** Nobody can check the part in `[]` without the private key.

#ifndef __LIBBTC_DESCRIPTOR_H__
#define __LIBBTC_DESCRIPTOR_H__

#include "address.h"
#include "bip32.h"
#include "btc.h"
#include "chainparams.h"
#include "cstr.h"
#include "error.h"

LIBBTC_BEGIN_DECL

//! The limit for the keys in a descriptor
#define BTC_DESCRIPTOR_MAX_KEYS 16
//! The limit for the steps from the master key to a key, those of the origin and `/*` included
#define BTC_DESCRIPTOR_MAX_STEPS 8
//! The limit for the values in `<0;1>`
#define BTC_DESCRIPTOR_MAX_PATHS 2
//! The limit for the script in `raw`, in bytes
#define BTC_DESCRIPTOR_MAX_RAW_SIZE 520
//! Enough for every path of btc_descriptor_get_key_path(), with the 0 at the end
#define BTC_DESCRIPTOR_PATH_MAX_SIZE 100

//! A descriptor that was read. It can contain private keys. Several threads can use it at the same time
typedef struct btc_descriptor_ btc_descriptor;

//! Append the checksum to a descriptor that has none, for example because somebody has typed it.
//!
//! This only checks the characters, and not if the descriptor makes sense.
//!
//! @param text without `#`
//! @param text_out free it with btc_free(), `NULL` after an error. Erase it before, if it contains private keys
//! @return BTC_ERR_INVALID_DATA: the text is empty, already has a checksum, or a character that no descriptor can have
LIBBTC_API btc_error btc_descriptor_add_checksum(const char* text, char** text_out);

//! Read a descriptor. Nothing is corrected, not even a space or a capital letter.
//!
//! Private keys need btc_ecc_start(), and so do the addresses and scripts of an xpub or xprv.
//!
//! @param text with its checksum
//! @param chain the network of all keys and addresses. It isn't copied, so it has to stay valid
//! @param descriptor_out free it with btc_descriptor_free(), `NULL` after an error
//! @param position_out where the mistake is, 0 for the first character. Can be `NULL`. 0 if there is no error
//! @return
//! - BTC_ERR_MISSING_CHECKSUM, BTC_ERR_WRONG_CHECKSUM
//! - BTC_ERR_INVALID_DATA: a typing error, or an expression where it isn't allowed
//! - BTC_ERR_UNSUPPORTED_SCRIPT: an unknown expression, or more than one of the limits above
//! - BTC_ERR_INVALID_KEY: also for an uncompressed key where only compressed ones are allowed
//! - BTC_ERR_INVALID_ADDRESS
//! - BTC_ERR_WRONG_NETWORK: a key or an address of another network
LIBBTC_API btc_error btc_descriptor_from_text(const char* text, const btc_chainparams* chain, btc_descriptor** descriptor_out, size_t* position_out);

//! Create the descriptor of an account, which other wallets use too: BIP44 for BTC_ADDRESS_P2PKH, BIP49 for
//! BTC_ADDRESS_P2SH_P2WPKH, BIP84 for BTC_ADDRESS_P2WPKH, or BIP86 for BTC_ADDRESS_P2TR.
//!
//! Path 0 is for receiving, and 1 for change. The private key in it is the one of the account, and not the master key.
//! Needs btc_ecc_start().
//!
//! @param master from btc_hdnode_from_seed() or btc_hdnode_from_mnemonic(), for example
//! @param account 0 for the first one
//! @param chain the path has `0h` for the main network and `1h` for all others. It isn't copied, so it has to stay valid
//! @param descriptor_out free it with btc_descriptor_free(), `NULL` after an error
//! @return
//! - BTC_ERR_NO_KEY: master is only a public key
//! - BTC_ERR_INVALID_KEY: master isn't a master key, but was derived from one. No other wallet would find the coins
LIBBTC_API btc_error btc_descriptor_from_master_key(const btc_hdnode* master, btc_address_type type, uint32_t account, const btc_chainparams* chain, btc_descriptor** descriptor_out);

//! Free a descriptor and erase its private keys. `NULL` is allowed.
LIBBTC_API void btc_descriptor_free(btc_descriptor* descriptor);

//! Does it have one script for each index (`/*`), and not only a single one?
LIBBTC_API bool btc_descriptor_is_range(const btc_descriptor* descriptor);

//! Get the number of paths: 2 if there is `<0;1>`, otherwise 1.
LIBBTC_API size_t btc_descriptor_get_path_count(const btc_descriptor* descriptor);

//! Does it contain at least one private key?
LIBBTC_API bool btc_descriptor_has_private_key(const btc_descriptor* descriptor);

//! Get an address.
//!
//! @param path which value of `<0;1>`: 0 for receiving, 1 for change. Has to be 0 if there is only one path
//! @param index 0 to 0x7fffffff, for `/*`. Has to be 0 if the descriptor isn't a range. Otherwise, an application that
//!   counts up would get the same address again and again
//! @param address_out BTC_ADDRESS_MAX_SIZE is always enough. Empty after an error
//! @return
//! - BTC_ERR_INVALID_ARGUMENT: also if the path or the index isn't possible
//! - BTC_ERR_UNSUPPORTED_SCRIPT: this script has no address, for example `pk`
//! - BTC_ERR_NO_KEY: a hardened step after an xpub. It doesn't matter if its private key is somewhere else in the text
//! - BTC_ERR_INVALID_KEY: this index has no key (try the next one, it practically never happens), or the path is too long
LIBBTC_API btc_error btc_descriptor_get_address(const btc_descriptor* descriptor, size_t path, uint32_t index, char* address_out, size_t address_size);

//! The same as btc_descriptor_get_address(), but with the script of the output (scriptPubKey).
//!
//! @param script_out gets replaced, empty after an error
LIBBTC_API btc_error btc_descriptor_get_script(const btc_descriptor* descriptor, size_t path, uint32_t index, cstring* script_out);

//! Get the scripts that aren't in the output, but only their hash. Without them, nobody can spend it.
//!
//! The arguments and errors are those of btc_descriptor_get_address(). Both scripts can be `NULL`. They get replaced, and
//! are empty after an error.
//!
//! @param redeem_script_out the script in `sh`, otherwise empty. For `sh(wpkh(...))` and `sh(wsh(...))`, it is a witness
//!   program
//! @param witness_script_out the script in `wsh`, otherwise empty
LIBBTC_API btc_error btc_descriptor_get_inner_scripts(const btc_descriptor* descriptor, size_t path, uint32_t index, cstring* redeem_script_out, cstring* witness_script_out);

//! Get the path of the key of an address as text, for a descriptor with only one key.
//!
//! It starts with `m`, like `m/84h/0h/0h/0/5`, if there is an origin, or if the key is a master key. Otherwise, nobody knows
//! where the key comes from, and the path begins behind it, like `0/5`. This doesn't calculate anything, so hardened steps
//! need no private key.
//!
//! @param path the same as for btc_descriptor_get_address(), and so is the index
//! @param text_out BTC_DESCRIPTOR_PATH_MAX_SIZE is always enough. Empty after an error
//! @return
//! - BTC_ERR_INVALID_ARGUMENT: also if the path or the index isn't possible
//! - BTC_ERR_UNSUPPORTED_SCRIPT: there are several keys, or none
//! - BTC_ERR_NOT_FOUND: the descriptor doesn't say anything about the path
LIBBTC_API btc_error btc_descriptor_get_key_path(const btc_descriptor* descriptor, size_t path, uint32_t index, char* text_out, size_t text_size);

//! Write a descriptor with public keys only, and with its checksum. Whoever has this text sees all addresses, but can't
//! spend anything.
//!
//! The hardened steps after a private key are calculated, because nobody could do that with the public key. So an xprv
//! with the path `/84h/0h/0h/<0;1>/*` gets an xpub with the origin `[fingerprint/84h/0h/0h]` and the path `/<0;1>/*`.
//! Hardened steps are always written with `h`. With `/*h`, the text is valid, but has no addresses without the private key.
//!
//! @param text_out free it with btc_free(), `NULL` after an error
//! @return
//! - BTC_ERR_UNSUPPORTED_SCRIPT: there is a hardened step in `<0;1>` or behind it. Write a descriptor for each path then
//! - BTC_ERR_INVALID_KEY: one of the hardened steps has no key (practically impossible), or without btc_ecc_start()
LIBBTC_API btc_error btc_descriptor_to_text(const btc_descriptor* descriptor, char** text_out);

//! Write a descriptor with its private keys. **Whoever has this text can spend everything.** For everything else than a
//! backup, use btc_descriptor_to_text().
//!
//! Keys that are public in the descriptor stay public.
//!
//! @param text_out erase it with btc_mem_zero() and free it with btc_free(), `NULL` after an error
//! @return BTC_ERR_NO_KEY: there is no private key at all
LIBBTC_API btc_error btc_descriptor_to_private_text(const btc_descriptor* descriptor, char** text_out);

LIBBTC_END_DECL

#endif // __LIBBTC_DESCRIPTOR_H__
