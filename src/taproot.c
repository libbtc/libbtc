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

const uint8_t btc_taproot_unspendable_key[32] = {
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0};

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

void btc_tapbranch_hash(const uint256 a, const uint256 b, uint256 hash)
{
    const btc_bool swap = memcmp(a, b, BTC_HASH_LENGTH) > 0;
    btc_sha256_ctx ctx;
    btc_sha256_init_tagged(&ctx, "TapBranch");
    btc_sha256_update(&ctx, swap ? b : a, BTC_HASH_LENGTH);
    btc_sha256_update(&ctx, swap ? a : b, BTC_HASH_LENGTH);
    btc_sha256_final(&ctx, hash);
}

btc_bool btc_taproot_merkle_root(const btc_tapleaf* leaves, size_t count, uint256 root)
{
    /* The nodes that wait for their right side. Their depth increases from one to the
       next, so there can't be more than one for each depth. */
    uint256 nodes[BTC_TAPROOT_MAX_DEPTH + 1];
    uint8_t depths[BTC_TAPROOT_MAX_DEPTH + 1];
    size_t len = 0, i;

    btc_hash_clear(root);
    if (!leaves)
        return false;
    for (i = 0; i < count; i++) {
        uint256 node;
        uint8_t depth = leaves[i].depth;
        /* A deeper node on the left would never get its right side, and nothing can follow the root. */
        if (depth > BTC_TAPROOT_MAX_DEPTH || (len && (depth < depths[len - 1] || depths[len - 1] == 0)) ||
            !btc_tapleaf_hash(leaves[i].leaf_version, leaves[i].script, node))
            return false;
        while (len && depths[len - 1] == depth) {
            btc_tapbranch_hash(nodes[--len], node, node);
            depth--;
        }
        memcpy(nodes[len], node, sizeof(node));
        depths[len++] = depth;
    }
    if (len != 1 || depths[0] != 0)
        return false;
    memcpy(root, nodes[0], BTC_HASH_LENGTH);
    return true;
}
