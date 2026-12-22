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

LIBBTC_END_DECL

#endif // __LIBBTC_TAPROOT_H__
