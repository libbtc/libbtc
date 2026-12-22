/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#ifndef __LIBBTC_TAPROOT_H__
#define __LIBBTC_TAPROOT_H__

#include "btc.h"
#include "cstr.h"

LIBBTC_BEGIN_DECL

/* Taproot (BIP341). An output contains the output key. It is the internal key,
   the key of the owner, tweaked with the Merkle root of the scripts. The output
   can be spent with a signature of the tweaked private key, or with a script.

   merkle_root (32 bytes) is NULL if there are no scripts, as in BIP86. */

//!get the output key (32 bytes) from the internal key (x-only, 32 bytes)
//!parity (may be NULL) is 1 if the output key has an odd Y, otherwise 0. Spending with a script needs it
//!returns false (and a zeroed output key) if the internal key is invalid
LIBBTC_API btc_bool btc_taproot_tweak_pubkey(const uint8_t* internal_key, const uint8_t* merkle_root, uint8_t* output_key, int* parity);

//!get the private key of the output key from the private key of the internal key, needs btc_ecc_start
//!tweaked_private_key can be the same buffer as private_key
//!returns false (and a zeroed tweaked key) if the private key is invalid
LIBBTC_API btc_bool btc_taproot_tweak_privkey(const uint8_t* private_key, const uint8_t* merkle_root, uint8_t* tweaked_private_key);

//!the leaf version of scripts with the rules of BIP342 (Tapscript), the only one with a meaning so far
#define BTC_TAPSCRIPT_LEAF_VERSION 0xc0

//!get the hash (TapLeaf) of a script. If there is only one script, it is also the Merkle root
//!returns false (and a zeroed hash) for the versions that BIP341 doesn't allow: odd numbers and 0x50
LIBBTC_API btc_bool btc_tapleaf_hash(uint8_t leaf_version, const cstring* script, uint256 hash);

//!get the hash (TapBranch) of two nodes of a script tree. Their order doesn't matter, and hash can be one of them
LIBBTC_API void btc_tapbranch_hash(const uint256 a, const uint256 b, uint256 hash);

//!the maximal depth of a script in a tree
#define BTC_TAPROOT_MAX_DEPTH 128

/* A script tree is a list of its scripts from left to right, each with its depth: the
   number of branches between the script and the root. A single script has the depth 0.
   For example, the depths 1, 2, 2 are this tree:

         root
        /    \
       A     /\
            B  C

   A script with a low depth is cheaper to use, so the most likely one should be at the top. */
typedef struct btc_tapleaf_ {
    uint8_t depth;
    uint8_t leaf_version; /* BTC_TAPSCRIPT_LEAF_VERSION */
    const cstring* script;
} btc_tapleaf;

//!get the Merkle root of a script tree, for btc_taproot_tweak_pubkey and btc_tx_sign_taproot_key
//!returns false (and a zeroed root) if there are no leaves, if the depths are not those of a complete tree,
//!or if a leaf is not valid, see btc_tapleaf_hash. Needs about 4 KB of stack
LIBBTC_API btc_bool btc_taproot_merkle_root(const btc_tapleaf* leaves, size_t count, uint256 root);

//!the internal key (x-only, 32 bytes) for outputs that can only be spent with a script. It is the point H of BIP341.
//!Nobody knows its private key. With this key, everybody who sees a spend knows that there is only the script tree
LIBBTC_API extern const uint8_t btc_taproot_unspendable_key[32];

/* The control block is in the witness of a spend with a script. It has the internal key and
   the hashes on the way from the script to the Merkle root, 33 + 32 * depth bytes. */

//!get the control block for the script at leaf_index, its old content is replaced
//!internal_key: x-only, 32 bytes, the same as for btc_taproot_tweak_pubkey
//!returns false (and an empty control block) if btc_taproot_merkle_root fails, or if the index or the key is invalid
LIBBTC_API btc_bool btc_taproot_control_block(const btc_tapleaf* leaves, size_t count, size_t leaf_index, const uint8_t* internal_key, cstring* control_block);

//!the check of BIP341: does the output key (32 bytes) belong to this script? The script itself isn't checked
LIBBTC_API btc_bool btc_taproot_verify_control_block(const uint8_t* output_key, const cstring* control_block, const cstring* script);

LIBBTC_END_DECL

#endif // __LIBBTC_TAPROOT_H__
