/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Fuzz target for the script trees of Taproot. The input is used twice: as a list
   of scripts (depth, leaf version, length of the script, script), and as a control
   block. */

#include <btc/ecc.h>
#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/serialize.h>
#include <btc/taproot.h>

#include <string.h>

#include "fuzz.h"

#define MAX_LEAVES 512

/* A second implementation, written from BIP341. It goes through the tree from the
   root to the leaves, and hashes a copy of the data. */
static void reference_hash(const char* tag, cstring* data, uint256 out)
{
    uint256 tag_hash;
    cstring* s = cstr_new_sz(64 + data->len);
    btc_hash_sngl_sha256((const uint8_t*)tag, strlen(tag), tag_hash);
    ser_u256(s, tag_hash);
    ser_u256(s, tag_hash);
    cstr_append_cstr(s, data);
    btc_hash_sngl_sha256((const uint8_t*)s->str, s->len, out);
    cstr_free(s, true);
    cstr_free(data, true);
}

static int reference_leaf(uint8_t version, const cstring* script, uint256 out)
{
    cstring* s = cstr_new_sz(script->len + 10);
    ser_bytes(s, &version, 1);
    ser_varstr(s, (cstring*)script);
    reference_hash("TapLeaf", s, out);
    return version % 2 == 0 && version != 0x50;
}

static void reference_branch(const uint8_t* a, const uint8_t* b, uint256 out)
{
    cstring* s = cstr_new_sz(64);
    const int a_first = memcmp(a, b, 32) < 0;
    ser_bytes(s, a_first ? a : b, 32);
    ser_bytes(s, a_first ? b : a, 32);
    reference_hash("TapBranch", s, out);
}

/* the hash of the node at this depth that starts with the leaf at *pos */
static int reference_node(const btc_tapleaf* leaves, size_t count, size_t* pos, int depth, uint256 out)
{
    uint256 left, right;
    if (*pos >= count || depth > 128 || leaves[*pos].depth < depth)
        return 0;
    if (leaves[*pos].depth == depth) {
        const btc_tapleaf* leaf = &leaves[(*pos)++];
        return reference_leaf(leaf->leaf_version, leaf->script, out);
    }
    if (!reference_node(leaves, count, pos, depth + 1, left) || !reference_node(leaves, count, pos, depth + 1, right))
        return 0;
    reference_branch(left, right, out);
    return 1;
}

/* A bit that is selected by the input. Everything in a spend is needed, so the
   control block must not fit any more after a change. */
static void check_changed_bits(const uint8_t* output_key, cstring* control, cstring* script, uint32_t random)
{
    uint8_t key[32];
    char* byte = &control->str[random / 8 % control->len];
    *byte ^= (char)(1 << random % 8);
    FUZZ_CHECK(!btc_taproot_verify_control_block(output_key, control, script));
    *byte ^= (char)(1 << random % 8);

    memcpy(key, output_key, 32);
    key[random / 8 % 32] ^= (uint8_t)(1 << random % 8);
    FUZZ_CHECK(!btc_taproot_verify_control_block(key, control, script));

    if (script->len) {
        byte = &script->str[random / 8 % script->len];
        *byte ^= (char)(1 << random % 8);
        FUZZ_CHECK(!btc_taproot_verify_control_block(output_key, control, script));
        *byte ^= (char)(1 << random % 8);
    }
    FUZZ_CHECK(btc_taproot_verify_control_block(output_key, control, script));
}

static void test_tree(const uint8_t* data, size_t size)
{
    btc_tapleaf* leaves = btc_calloc(MAX_LEAVES, sizeof(*leaves));
    uint256 seed, root, expected = {0};
    size_t count = 0, pos = 0, i;
    uint8_t output_key[32];
    int parity = 0;

    btc_hash_sngl_sha256(data, size, seed);
    while (count < MAX_LEAVES && size - pos >= 3 && data[pos + 2] <= size - pos - 3) {
        leaves[count].depth = data[pos];
        leaves[count].leaf_version = data[pos + 1];
        leaves[count++].script = cstr_new_buf(data + pos + 3, data[pos + 2]);
        pos += 3 + (size_t)data[pos + 2];
    }

    pos = 0;
    const int valid = reference_node(leaves, count, &pos, 0, expected) && pos == count;
    if (!valid)
        memset(expected, 0, sizeof(expected));
    FUZZ_CHECK((btc_taproot_merkle_root(leaves, count, root) != 0) == valid);
    FUZZ_CHECK(memcmp(root, expected, sizeof(root)) == 0);
    FUZZ_CHECK(btc_taproot_tweak_pubkey(btc_taproot_unspendable_key, root, output_key, &parity));

    /* not for all leaves of a large tree, that would take too long */
    cstring* control = cstr_new("old content");
    for (i = 0; i < count; i += 1 + count / 8) {
        cstring* script = (cstring*)leaves[i].script;
        FUZZ_CHECK((btc_taproot_control_block(leaves, count, i, btc_taproot_unspendable_key, control) != 0) == valid);
        FUZZ_CHECK(control->len == (valid ? 33 + 32 * (size_t)leaves[i].depth : 0));
        if (!valid)
            break;
        FUZZ_CHECK((uint8_t)control->str[0] == (leaves[i].leaf_version | parity));
        FUZZ_CHECK(memcmp(control->str + 1, btc_taproot_unspendable_key, 32) == 0);
        check_changed_bits(output_key, control, script, seed[i % 28] | (uint32_t)seed[i % 28 + 1] << 8 | (uint32_t)seed[i % 28 + 2] << 16);
    }
    FUZZ_CHECK(!btc_taproot_control_block(leaves, count, count, btc_taproot_unspendable_key, control));

    cstr_free(control, true);
    for (i = 0; i < count; i++)
        cstr_free((cstring*)leaves[i].script, true);
    btc_free(leaves);
}

/* Any control block, with the output key that belongs to it. If only the length is wrong,
   the key is there too: the missing bytes of the last hash are zeros. */
static void test_control_block(const uint8_t* data, size_t size)
{
    cstring* control = cstr_new_buf(data, size);
    cstring* script = cstr_new_buf(data, size % 7);
    uint8_t output_key[32] = {0};
    uint256 hash;
    int parity = 0;

    int valid = size >= 33 && size <= 33 + 128 * 32 && (size - 33) % 32 == 0;
    if (size >= 33) {
        valid &= reference_leaf(data[0] & 0xfe, script, hash);
        for (size_t pos = 33; pos < size; pos += 32) {
            uint256 node = {0};
            memcpy(node, data + pos, size - pos < 32 ? size - pos : 32);
            reference_branch(hash, node, hash);
        }
        valid &= btc_taproot_tweak_pubkey(data + 1, hash, output_key, &parity) != 0;
    }
    const btc_bool fits = btc_taproot_verify_control_block(output_key, control, script);
    FUZZ_CHECK((fits != 0) == (valid && parity == (data[0] & 1)));
    if (size) {
        control->str[0] ^= 1;
        FUZZ_CHECK((btc_taproot_verify_control_block(output_key, control, script) != 0) == (valid && !fits));
    }
    cstr_free(control, true);
    cstr_free(script, true);
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    FUZZ_CHECK(btc_ecc_start());
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    test_tree(data, size);
    test_control_block(data, size);
    return 0;
}
