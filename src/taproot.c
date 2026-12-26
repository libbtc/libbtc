/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/taproot.h>

#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/hash.h>
#include <btc/sha2.h>

#include <string.h>

#include "serialize_internal.h"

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

bool btc_taproot_get_unspendable_key(const uint8_t* r, uint8_t* internal_key)
{
    /* the same range as a private key. Zero would result in H itself */
    if (!btc_ecc_verify_privatekey(r)) {
        memset(internal_key, 0, 32);
        return false;
    }
    return btc_ecc_xonly_tweak_add(btc_taproot_unspendable_key, r, internal_key, NULL);
}

bool btc_taproot_generate_unspendable_key(uint8_t* r_out, uint8_t* internal_key)
{
    btc_key r;
    const bool ok = btc_privkey_gen(&r) && btc_taproot_get_unspendable_key(r.privkey, internal_key);
    memset(r_out, 0, 32);
    if (ok)
        memcpy(r_out, r.privkey, 32);
    else
        memset(internal_key, 0, 32);
    btc_privkey_cleanse(&r);
    return ok;
}

bool btc_taproot_tweak_pubkey(const uint8_t* internal_key, const uint8_t* merkle_root, uint8_t* output_key, int* parity)
{
    uint256 tweak;
    taproot_tweak(internal_key, merkle_root, tweak);
    return btc_ecc_xonly_tweak_add(internal_key, tweak, output_key, parity);
}

bool btc_taproot_tweak_privkey(const uint8_t* private_key, const uint8_t* merkle_root, uint8_t* tweaked_private_key)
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

bool btc_tapleaf_hash(uint8_t leaf_version, const cstring* script, uint256 hash)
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
    const bool swap = memcmp(a, b, BTC_HASH_LENGTH) > 0;
    btc_sha256_ctx ctx;
    btc_sha256_init_tagged(&ctx, "TapBranch");
    btc_sha256_update(&ctx, swap ? b : a, BTC_HASH_LENGTH);
    btc_sha256_update(&ctx, swap ? a : b, BTC_HASH_LENGTH);
    btc_sha256_final(&ctx, hash);
}

/* path (may be NULL): the hashes that are needed to get from the leaf at leaf_index to the root are appended */
static bool merkle_root(const btc_tapleaf* leaves, size_t count, size_t leaf_index, cstring* path, uint256 root)
{
    /* The nodes that wait for their right side. Their depth increases from one to the
       next, so there can't be more than one for each depth. */
    uint256 nodes[BTC_TAPROOT_MAX_DEPTH + 1];
    uint8_t depths[BTC_TAPROOT_MAX_DEPTH + 1];
    size_t len = 0, i;
    size_t leaf_node = SIZE_MAX; /* the index of the node with this leaf */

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
        if (i == leaf_index)
            leaf_node = len;
        while (len && depths[len - 1] == depth) {
            len--;
            /* the other side of the branch */
            if (path && leaf_node == len + 1) {
                cstr_append_buf(path, nodes[len], sizeof(node));
                leaf_node = len;
            } else if (path && leaf_node == len) {
                cstr_append_buf(path, node, sizeof(node));
            }
            btc_tapbranch_hash(nodes[len], node, node);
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

bool btc_taproot_merkle_root(const btc_tapleaf* leaves, size_t count, uint256 root)
{
    return merkle_root(leaves, count, 0, NULL, root);
}

bool btc_taproot_control_block(const btc_tapleaf* leaves, size_t count, size_t leaf_index, const uint8_t* internal_key, cstring* control_block)
{
    uint8_t output_key[32];
    uint256 root;
    int parity;

    cstr_resize(control_block, 0);
    if (!leaves || leaf_index >= count)
        return false;
    cstr_append_c(control_block, 0); /* the parity is only known at the end */
    cstr_append_buf(control_block, internal_key, 32);
    if (!merkle_root(leaves, count, leaf_index, control_block, root) ||
        !btc_taproot_tweak_pubkey(internal_key, root, output_key, &parity)) {
        cstr_resize(control_block, 0);
        return false;
    }
    control_block->str[0] = (char)(leaves[leaf_index].leaf_version | parity);
    return true;
}

bool btc_taproot_verify_control_block(const uint8_t* output_key, const cstring* control_block, const cstring* script)
{
    uint8_t key[32];
    uint256 hash;
    size_t pos;
    int parity;

    if (!output_key || !control_block || control_block->len < 33 || (control_block->len - 33) % 32 != 0 ||
        control_block->len > 33 + 32 * BTC_TAPROOT_MAX_DEPTH)
        return false;
    const uint8_t* data = (const uint8_t*)control_block->str;
    if (!btc_tapleaf_hash(data[0] & 0xfe, script, hash))
        return false;
    for (pos = 33; pos < control_block->len; pos += 32)
        btc_tapbranch_hash(hash, data + pos, hash);
    return btc_taproot_tweak_pubkey(data + 1, hash, key, &parity) && parity == (data[0] & 1) &&
           memcmp(key, output_key, sizeof(key)) == 0;
}
