/**
 * Copyright (c) 2013-2014 Tomas Dzetkulic
 * Copyright (c) 2013-2014 Pavol Rusnak
 * Copyright (c) 2015 Douglas J. Bakkum
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included
 * in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 * OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
 * OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 * ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 * OTHER DEALINGS IN THE SOFTWARE.
 */

#include <btc/bip32.h>

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <btc/base58.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/hash.h>
#include <btc/hmac.h>
#include <btc/memory.h>
#include <btc/random.h>
#include <btc/ripemd160.h>
#include <btc/sha2.h>
#include <btc/utils.h>

// write 4 big endian bytes
static void write_be(uint8_t* data, uint32_t x)
{
    data[0] = x >> 24;
    data[1] = x >> 16;
    data[2] = x >> 8;
    data[3] = x;
}

// read 4 big endian bytes
static uint32_t read_be(const uint8_t* data)
{
    return (((uint32_t)data[0]) << 24) |
           (((uint32_t)data[1]) << 16) |
           (((uint32_t)data[2]) << 8) |
           (((uint32_t)data[3]));
}

#define BTC_BIP32_SERIALIZED_SIZE 78

btc_hdnode* btc_hdnode_new(void)
{
    btc_hdnode* hdnode;
    hdnode = btc_calloc(1, sizeof(*hdnode));
    return hdnode;
}

btc_hdnode* btc_hdnode_copy(const btc_hdnode* hdnode)
{
    btc_hdnode* newnode = btc_hdnode_new();

    newnode->depth = hdnode->depth;
    newnode->fingerprint = hdnode->fingerprint;
    newnode->child_num = hdnode->child_num;
    memcpy(newnode->chain_code, hdnode->chain_code, sizeof(hdnode->chain_code));
    memcpy(newnode->private_key, hdnode->private_key, sizeof(hdnode->private_key));
    memcpy(newnode->public_key, hdnode->public_key, sizeof(hdnode->public_key));

    return newnode;
}

void btc_hdnode_free(btc_hdnode* hdnode)
{
    if (!hdnode)
        return;

    btc_mem_zero(hdnode, sizeof(*hdnode));
    btc_free(hdnode);
}

bool btc_hdnode_from_seed(const uint8_t* seed, int seed_len, btc_hdnode* out)
{
    uint8_t I[BTC_ECKEY_PKEY_LENGTH + BTC_BIP32_CHAINCODE_SIZE];
    bool ret;

    memset(out, 0, sizeof(btc_hdnode));
    if (!seed || seed_len <= 0)
        return false;

    btc_hmac_sha512((const uint8_t*)"Bitcoin seed", 12, seed, seed_len, I);
    memcpy(out->private_key, I, BTC_ECKEY_PKEY_LENGTH);
    memcpy(out->chain_code, I + BTC_ECKEY_PKEY_LENGTH, BTC_BIP32_CHAINCODE_SIZE);
    btc_mem_zero(I, sizeof(I));

    /* fails if the private key is invalid */
    ret = btc_hdnode_fill_public_key(out);
    if (!ret)
        btc_mem_zero(out, sizeof(*out));
    return ret;
}

/* first 32 bits of the hash160 of the public key */
static uint32_t btc_hdnode_get_fingerprint(const btc_hdnode* node)
{
    uint160 hash160;
    btc_hdnode_get_hash160(node, hash160);
    return read_be(hash160);
}

/* inout is left untouched if the derivation fails */
bool btc_hdnode_public_ckd(btc_hdnode* inout, uint32_t i)
{
    uint8_t data[BTC_ECKEY_COMPRESSED_LENGTH + 4];
    uint8_t I[BTC_ECKEY_PKEY_LENGTH + BTC_BIP32_CHAINCODE_SIZE];
    btc_hdnode child;
    bool ret = false;

    if (i & 0x80000000) // private derivation
        return false;
    if (inout->depth >= BTC_BIP32_MAX_DEPTH)
        return false;

    memcpy(data, inout->public_key, BTC_ECKEY_COMPRESSED_LENGTH);
    write_be(data + BTC_ECKEY_COMPRESSED_LENGTH, i);
    btc_hmac_sha512(inout->chain_code, BTC_BIP32_CHAINCODE_SIZE, data, sizeof(data), I);

    memset(&child, 0, sizeof(child));
    child.depth = inout->depth + 1;
    child.fingerprint = btc_hdnode_get_fingerprint(inout);
    child.child_num = i;
    memcpy(child.chain_code, I + BTC_ECKEY_PKEY_LENGTH, BTC_BIP32_CHAINCODE_SIZE);
    memcpy(child.public_key, inout->public_key, BTC_ECKEY_COMPRESSED_LENGTH);

    if (btc_ecc_public_key_tweak_add(child.public_key, I)) {
        *inout = child;
        ret = true;
    }

    btc_mem_zero(data, sizeof(data));
    btc_mem_zero(I, sizeof(I));
    btc_mem_zero(&child, sizeof(child));
    return ret;
}

/* inout is left untouched if the derivation fails */
bool btc_hdnode_private_ckd(btc_hdnode* inout, uint32_t i)
{
    uint8_t data[1 + BTC_ECKEY_PKEY_LENGTH + 4];
    uint8_t I[BTC_ECKEY_PKEY_LENGTH + BTC_BIP32_CHAINCODE_SIZE];
    btc_hdnode child;
    bool ret = false;

    if (inout->depth >= BTC_BIP32_MAX_DEPTH)
        return false;
    /* also refuses public-only nodes, their private key is zero */
    if (!btc_ecc_verify_privatekey(inout->private_key))
        return false;

    if (i & 0x80000000) { // private derivation
        data[0] = 0;
        memcpy(data + 1, inout->private_key, BTC_ECKEY_PKEY_LENGTH);
    } else { // public derivation
        memcpy(data, inout->public_key, BTC_ECKEY_COMPRESSED_LENGTH);
    }
    write_be(data + BTC_ECKEY_COMPRESSED_LENGTH, i);
    btc_hmac_sha512(inout->chain_code, BTC_BIP32_CHAINCODE_SIZE, data, sizeof(data), I);

    memset(&child, 0, sizeof(child));
    child.depth = inout->depth + 1;
    child.fingerprint = btc_hdnode_get_fingerprint(inout);
    child.child_num = i;
    memcpy(child.chain_code, I + BTC_ECKEY_PKEY_LENGTH, BTC_BIP32_CHAINCODE_SIZE);
    memcpy(child.private_key, inout->private_key, BTC_ECKEY_PKEY_LENGTH);

    /* fails if I_L >= n or if the resulting key is zero */
    if (btc_ecc_private_key_tweak_add(child.private_key, I) &&
        btc_hdnode_fill_public_key(&child)) {
        *inout = child;
        ret = true;
    }

    btc_mem_zero(data, sizeof(data));
    btc_mem_zero(I, sizeof(I));
    btc_mem_zero(&child, sizeof(child));
    return ret;
}

bool btc_hdnode_fill_public_key(btc_hdnode* node)
{
    size_t outsize = BTC_ECKEY_COMPRESSED_LENGTH;
    return btc_ecc_get_pubkey(node->private_key, node->public_key, &outsize, true);
}

static bool btc_hdnode_serialize(const btc_hdnode* node, uint32_t version, char use_public, char* str, int strsize)
{
    uint8_t node_data[BTC_BIP32_SERIALIZED_SIZE];
    int ret;

    if (!str || strsize <= 0)
        return false;
    str[0] = 0;
    if (node->depth > BTC_BIP32_MAX_DEPTH)
        return false;

    write_be(node_data, version);
    node_data[4] = node->depth;
    write_be(node_data + 5, node->fingerprint);
    write_be(node_data + 9, node->child_num);
    memcpy(node_data + 13, node->chain_code, BTC_BIP32_CHAINCODE_SIZE);
    if (use_public) {
        memcpy(node_data + 45, node->public_key, BTC_ECKEY_COMPRESSED_LENGTH);
    } else {
        node_data[45] = 0;
        memcpy(node_data + 46, node->private_key, BTC_ECKEY_PKEY_LENGTH);
    }
    ret = btc_base58_encode_check(node_data, sizeof(node_data), str, strsize);
    btc_mem_zero(node_data, sizeof(node_data));
    return ret > 0;
}

bool btc_hdnode_serialize_public(const btc_hdnode* node, const btc_chainparams* chain, char* str, int strsize)
{
    return btc_hdnode_serialize(node, chain->b58prefix_bip32_pubkey, 1, str, strsize);
}

bool btc_hdnode_serialize_private(const btc_hdnode* node, const btc_chainparams* chain, char* str, int strsize)
{
    return btc_hdnode_serialize(node, chain->b58prefix_bip32_privkey, 0, str, strsize);
}

void btc_hdnode_get_hash160(const btc_hdnode* node, uint160 hash160_out)
{
    uint256 hashout;
    btc_hash_sngl_sha256(node->public_key, BTC_ECKEY_COMPRESSED_LENGTH, hashout);
    btc_ripemd160(hashout, sizeof(hashout), hash160_out);
}

bool btc_hdnode_get_p2pkh_address(const btc_hdnode* node, const btc_chainparams* chain, char* str, int strsize)
{
    uint160 hash160;
    if (!str || strsize <= 0)
        return false;
    str[0] = 0;
    btc_hdnode_get_hash160(node, hash160);
    return btc_p2pkh_addr_from_hash160(hash160, chain, str, strsize);
}

bool btc_hdnode_get_p2tr_address(const btc_hdnode* node, const btc_chainparams* chain, char* str, int strsize)
{
    btc_pubkey pubkey;
    char address[BTC_ADDRESS_MAX_SIZE];
    if (!str || strsize <= 0)
        return false;
    str[0] = 0;
    btc_pubkey_init(&pubkey);
    pubkey.compressed = true;
    memcpy(pubkey.pubkey, node->public_key, BTC_ECKEY_COMPRESSED_LENGTH);
    if (!btc_pubkey_getaddr_p2tr(&pubkey, chain, address) || strlen(address) >= (size_t)strsize)
        return false;
    memcpy(str, address, strlen(address) + 1);
    return true;
}

bool btc_hdnode_get_pub_hex(const btc_hdnode* node, char* str, size_t* strsize)
{
    btc_pubkey pubkey;
    btc_pubkey_init(&pubkey);
    memcpy(&pubkey.pubkey, node->public_key, BTC_ECKEY_COMPRESSED_LENGTH);
    pubkey.compressed = true;

    return btc_pubkey_get_hex(&pubkey, str, strsize);
}

bool btc_hdnode_deserialize(const char* str, const btc_chainparams* chain, btc_hdnode* node)
{
    uint8_t node_data[128];
    bool ret = false;

    memset(node, 0, sizeof(btc_hdnode));

    /* btc_base58_decode_check includes the 4 checksum bytes in the length */
    if (!str || btc_base58_decode_check(str, node_data, sizeof(node_data)) != BTC_BIP32_SERIALIZED_SIZE + 4)
        goto out;

    node->depth = node_data[4];
    node->fingerprint = read_be(node_data + 5);
    node->child_num = read_be(node_data + 9);
    memcpy(node->chain_code, node_data + 13, BTC_BIP32_CHAINCODE_SIZE);

    /* a master key has neither a parent nor an index */
    if (node->depth == 0 && (node->fingerprint != 0 || node->child_num != 0))
        goto out;

    uint32_t version = read_be(node_data);
    if (version == chain->b58prefix_bip32_pubkey) { // public node
        memcpy(node->public_key, node_data + 45, BTC_ECKEY_COMPRESSED_LENGTH);
        ret = btc_ecc_verify_pubkey(node->public_key, true);
    } else if (version == chain->b58prefix_bip32_privkey) { // private node
        if (node_data[45] != 0) // invalid data
            goto out;
        memcpy(node->private_key, node_data + 46, BTC_ECKEY_PKEY_LENGTH);
        ret = btc_hdnode_fill_public_key(node); // fails if the private key is invalid
    }

out:
    btc_mem_zero(node_data, sizeof(node_data));
    if (!ret)
        btc_mem_zero(node, sizeof(*node));
    return ret;
}

/* Parses the next "<index>[p|h|H|']" element of a keypath and moves the path
   pointer behind the element and its separator.
   Indexes >= 2^31 are refused, they would alias hardened keys. */
static bool keypath_next_index(const char** path, uint32_t* index)
{
    const char* p = *path;
    uint64_t idx = 0;

    if (*p < '0' || *p > '9')
        return false;
    for (; *p >= '0' && *p <= '9'; p++) {
        idx = idx * 10 + (uint64_t)(*p - '0');
        if (idx >= 0x80000000)
            return false;
    }

    if (*p == 'p' || *p == 'h' || *p == 'H' || *p == '\'') {
        idx |= 0x80000000;
        p++;
    }

    if (*p == '/')
        p++;
    else if (*p != 0)
        return false;

    *path = p;
    *index = (uint32_t)idx;
    return true;
}

/* node is only changed if there is no error */
static btc_error derive_path(btc_hdnode* node, const char* path)
{
    btc_hdnode work = *node;
    btc_error err = BTC_OK;
    const bool is_private = btc_hdnode_has_privkey(node);

    if (!path || path[0] != 'm' || path[1] != '/')
        err = BTC_ERR_INVALID_ARGUMENT;
    else
        path += 2;
    while (!err && *path) {
        uint32_t index;
        if (!keypath_next_index(&path, &index) || work.depth >= BTC_BIP32_MAX_DEPTH)
            err = BTC_ERR_INVALID_ARGUMENT;
        else if (!is_private && (index & 0x80000000))
            err = BTC_ERR_NO_KEY;
        else if (!(is_private ? btc_hdnode_private_ckd(&work, index) : btc_hdnode_public_ckd(&work, index)))
            err = BTC_ERR_INVALID_KEY;
    }
    if (!err)
        *node = work;
    btc_mem_zero(&work, sizeof(work));
    return err;
}

btc_error btc_hdnode_generate(btc_hdnode* node_out)
{
    uint8_t seed[32];
    btc_error err = BTC_OK;
    if (!node_out)
        return BTC_ERR_INVALID_ARGUMENT;

    memset(node_out, 0, sizeof(*node_out));
    if (!btc_random_bytes(seed, sizeof(seed), true))
        err = BTC_ERR_RANDOM;
    else if (!btc_hdnode_from_seed(seed, sizeof(seed), node_out))
        err = BTC_ERR_INVALID_KEY;
    btc_mem_zero(seed, sizeof(seed));
    return err;
}

btc_error btc_hdnode_derive(const btc_hdnode* parent, const char* path, btc_hdnode* child_out)
{
    btc_hdnode node;
    btc_error err;
    if (!child_out)
        return BTC_ERR_INVALID_ARGUMENT;

    if (!parent) {
        err = BTC_ERR_INVALID_ARGUMENT;
    } else {
        node = *parent; /* child_out can be the same */
        /* what a failed function leaves behind is a zeroed node */
        err = btc_ecc_verify_pubkey(node.public_key, true) ? derive_path(&node, path) : BTC_ERR_INVALID_KEY;
    }
    if (err)
        btc_mem_zero(child_out, sizeof(*child_out));
    else
        *child_out = node;
    btc_mem_zero(&node, sizeof(node));
    return err;
}

bool btc_hd_generate_key(btc_hdnode* node, const char* keypath, const uint8_t* keymaster, const uint8_t* chaincode, bool usepubckd)
{
    btc_hdnode work;
    bool ret;

    memset(&work, 0, sizeof(work));
    memcpy(work.chain_code, chaincode, BTC_BIP32_CHAINCODE_SIZE);
    if (usepubckd) {
        memcpy(work.public_key, keymaster, BTC_ECKEY_COMPRESSED_LENGTH);
        ret = btc_ecc_verify_pubkey(work.public_key, true);
    } else {
        memcpy(work.private_key, keymaster, BTC_ECKEY_PKEY_LENGTH);
        ret = btc_hdnode_fill_public_key(&work);
    }
    ret = ret && derive_path(&work, keypath) == BTC_OK;

    /* never hand out a partly derived key */
    if (ret)
        *node = work;
    else
        btc_mem_zero(node, sizeof(*node));
    btc_mem_zero(&work, sizeof(work));
    return ret;
}

bool btc_hdnode_has_privkey(const btc_hdnode* node)
{
    int i;
    for (i = 0; i < BTC_ECKEY_PKEY_LENGTH; ++i) {
        if (node->private_key[i] != 0)
            return true;
    }
    return false;
}
