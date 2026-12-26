/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

//! @file
//! @ingroup blocks
//! Taproot (BIP341): output keys, script trees and control blocks.
//!
//! An output contains the output key. It is the internal key, the key of the owner, tweaked with the Merkle root of the
//! scripts. The output can be spent with a signature of the tweaked private key, or with a script.
//!
//! merkle_root (32 bytes) is `NULL` if there are no scripts, as in BIP86.
//!
//! A script tree is a list of its scripts from left to right, each with its depth: the number of branches between the
//! script and the root. A single script has the depth 0. For example, the depths 1, 2, 2 are this tree:
//!
//!     root
//!     +-- A
//!     +-- branch
//!         +-- B
//!         +-- C
//!
//! A script with a low depth is cheaper to use, so the most likely one should be at the top.

#ifndef __LIBBTC_TAPROOT_H__
#define __LIBBTC_TAPROOT_H__

#include "btc.h"
#include "cstr.h"

LIBBTC_BEGIN_DECL

//! Get the output key from the internal key.
//!
//! @param internal_key x-only, 32 bytes
//! @param merkle_root 32 bytes, or `NULL` without scripts
//! @param output_key 32 bytes, zeroed if it fails
//! @param parity 1 if the output key has an odd Y, otherwise 0. Spending with a script needs it. May be `NULL`
//! @return false if the internal key is invalid
LIBBTC_API bool btc_taproot_tweak_pubkey(const uint8_t* internal_key, const uint8_t* merkle_root, uint8_t* output_key, int* parity);

//! Get the private key of the output key from the private key of the internal key.
//!
//! btc_tx_sign_taproot_key() does this itself. Needs btc_ecc_start().
//!
//! @param merkle_root 32 bytes, or `NULL` without scripts
//! @param tweaked_private_key 32 bytes, can be the same buffer as private_key. Zeroed if it fails
//! @return false if the private key is invalid
LIBBTC_API bool btc_taproot_tweak_privkey(const uint8_t* private_key, const uint8_t* merkle_root, uint8_t* tweaked_private_key);

//! The leaf version of scripts with the rules of BIP342 (Tapscript), the only one with a meaning so far
#define BTC_TAPSCRIPT_LEAF_VERSION 0xc0

//! Get the hash (TapLeaf) of a script. If there is only one script, it is also the Merkle root.
//!
//! @param leaf_version usually BTC_TAPSCRIPT_LEAF_VERSION
//! @param hash zeroed if it fails
//! @return false for the versions that BIP341 doesn't allow: odd numbers and 0x50
LIBBTC_API bool btc_tapleaf_hash(uint8_t leaf_version, const cstring* script, uint256 hash);

//! Get the hash (TapBranch) of two nodes of a script tree.
//!
//! The order of the two doesn't matter, and hash can be one of them.
LIBBTC_API void btc_tapbranch_hash(const uint256 a, const uint256 b, uint256 hash);

//! The maximal depth of a script in a tree
#define BTC_TAPROOT_MAX_DEPTH 128

//! A script in a script tree. The order in the list and the depths describe the tree, see the top of this page.
typedef struct btc_tapleaf_ {
    uint8_t depth;         //!< the number of branches between the script and the root
    uint8_t leaf_version;  //!< BTC_TAPSCRIPT_LEAF_VERSION
    const cstring* script; //!< the raw bytes of the script
} btc_tapleaf;

//! Get the Merkle root of a script tree, for btc_taproot_tweak_pubkey() and btc_tx_sign_taproot_key().
//!
//! Needs about 4 KB of stack.
//!
//! @param root zeroed if it fails
//! @return false if there are no leaves, if the depths are not those of a complete tree, or if a leaf is not valid, see
//!   btc_tapleaf_hash()
LIBBTC_API bool btc_taproot_merkle_root(const btc_tapleaf* leaves, size_t count, uint256 root);

//! The point H of BIP341 (x-only, 32 bytes). Nobody knows its private key.
//!
//! As an internal key, it makes an output that can only be spent with a script. There are three ways to get such a key:
//!
//! - btc_taproot_unspendable_key, H itself: there is nothing to remember. But each spend with a script contains the
//!   internal key, so everybody sees then that there was no other way to spend the output.
//! - btc_taproot_get_unspendable_key() with r from a hardened path of an HD wallet: the best choice for a wallet. The key
//!   looks like every other one, and can be calculated again from the seed.
//! - btc_taproot_generate_unspendable_key() with a random r: the key looks like every other one too, but **r or the key
//!   has to be stored for each output. Without them, nobody can spend it any more.**
//!
//! An output has to be spent with the internal key that it was created with. The scripts are always necessary too, and
//! the seed alone isn't enough to calculate them.
LIBBTC_API extern const uint8_t btc_taproot_unspendable_key[32];

//! Create an internal key for an output that can only be spent with a script: H + r * G, with a random number r.
//!
//! Nobody knows the private key of the result, not even somebody who knows r. It looks like every other key, so a spend
//! doesn't reveal that there was no other way to spend the output. Use a new one for each output.
//!
//! **Keep r or the key together with the scripts.** The control block contains the internal key, so without it, nobody
//! can spend the output any more. A wallet can use btc_taproot_get_unspendable_key() instead, and has nothing more to
//! store then.
//!
//! @param r_out 32 bytes. With r, you can prove to somebody else that the key is unspendable: they calculate it again with
//!   btc_taproot_get_unspendable_key(). Zeroed if it fails
//! @param internal_key x-only, 32 bytes. Zeroed if it fails
//! @return false without random numbers
LIBBTC_API bool btc_taproot_generate_unspendable_key(uint8_t* r_out, uint8_t* internal_key);

//! The same as btc_taproot_generate_unspendable_key(), with a given r.
//!
//! For a wallet, r should be the private key of a path that is only used for this, with another index for each output, for
//! example `m/1000h/5h`. Then the seed is enough to calculate the key again. Each step of the path has to be hardened,
//! because r may be shown to others, see btc_taproot_generate_unspendable_key().
//!
//! @param r 32 bytes, not zero and less than the order of the curve
//! @param internal_key x-only, 32 bytes. Zeroed if it fails
//! @return false if r is invalid
LIBBTC_API bool btc_taproot_get_unspendable_key(const uint8_t* r, uint8_t* internal_key);

//! Get the control block, which proves that a script belongs to an output.
//!
//! It is in the witness of a spend with a script, see btc_tx_set_tapscript_witness(). It has the internal key and the
//! hashes on the way from the script to the Merkle root, 33 + 32 * depth bytes. Needs about 4 KB of stack.
//!
//! @param leaf_index the position of the script in leaves
//! @param internal_key x-only, 32 bytes, the same as for btc_taproot_tweak_pubkey()
//! @param control_block has to exist, its old content is replaced. Empty if it fails
//! @return false if btc_taproot_merkle_root() fails, or if the index or the key is invalid
LIBBTC_API bool btc_taproot_control_block(const btc_tapleaf* leaves, size_t count, size_t leaf_index, const uint8_t* internal_key, cstring* control_block);

//! Does the output key belong to this script? This is the check of BIP341. The script itself isn't checked.
//!
//! @param output_key 32 bytes
LIBBTC_API bool btc_taproot_verify_control_block(const uint8_t* output_key, const cstring* control_block, const cstring* script);

LIBBTC_END_DECL

#endif // __LIBBTC_TAPROOT_H__
