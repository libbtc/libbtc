/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/taproot.h>

#include <btc/ecc.h>
#include <btc/hash.h>
#include <btc/serialize.h>
#include <btc/sha2.h>

#include <string.h>

static void taproot_tweak(const uint8_t* internal_key, const uint8_t* merkle_root, uint256 tweak)
{
    btc_sha256_ctx ctx;
    btc_sha256_init_tagged(&ctx, "TapTweak");
    btc_sha256_update(&ctx, internal_key, 32);
    if (merkle_root)
        btc_sha256_update(&ctx, merkle_root, 32);
    btc_sha256_final(&ctx, tweak);
}

btc_bool btc_taproot_tweak_pubkey(const uint8_t* internal_key, const uint8_t* merkle_root, uint8_t* output_key, int* parity)
{
    uint256 tweak;
    taproot_tweak(internal_key, merkle_root, tweak);
    return btc_ecc_xonly_tweak_add(internal_key, tweak, output_key, parity);
}

btc_bool btc_taproot_tweak_privkey(const uint8_t* private_key, const uint8_t* merkle_root, uint8_t* tweaked_private_key)
{
    uint8_t internal_key[32];
    uint256 tweak;
    if (!btc_ecc_get_xonly_pubkey(private_key, internal_key, NULL)) {
        memset(tweaked_private_key, 0, 32);
        return false;
    }
    taproot_tweak(internal_key, merkle_root, tweak);
    return btc_ecc_private_key_xonly_tweak_add(private_key, tweak, tweaked_private_key);
}

btc_bool btc_tapleaf_hash(uint8_t leaf_version, const cstring* script, uint256 hash)
{
    btc_sha256_ctx ctx;
    if (!script || (leaf_version & 1) || leaf_version == 0x50) {
        btc_hash_clear(hash);
        return false;
    }
    btc_sha256_init_tagged(&ctx, "TapLeaf");
    btc_sha256_update_le(&ctx, leaf_version, 1);
    btc_sha256_update_varstr(&ctx, script);
    btc_sha256_final(&ctx, hash);
    return true;
}
