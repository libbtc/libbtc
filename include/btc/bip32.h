/**
 * Copyright (c) 2013-2014 Tomas Dzetkulic
 * Copyright (c) 2013-2014 Pavol Rusnak
 * Copyright (c) 2015 Douglas J. Bakkum
 * Copyright (c) 2015 Jonas Schnelli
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

//! @file
//! @ingroup tasks
//! Hierarchical deterministic keys (BIP32): one master key, from which all other keys are derived.
//!
//! btc_hdnode_generate() or btc_hdnode_deserialize() make a node, btc_hdnode_derive() gets the keys from it. A node
//! with a private key can derive all keys. A node with only a public key (xpub) can derive the public keys that aren't
//! hardened, so a server can create addresses without being able to spend from them.
//!
//! All functions that derive a key or calculate a public key need btc_ecc_start(). A node contains secrets: erase it
//! with btc_mem_zero(), or free it with btc_hdnode_free(), which does the same.

#ifndef __LIBBTC_BIP32_H__
#define __LIBBTC_BIP32_H__

#include "btc.h"
#include "chainparams.h"
#include "error.h"

#include <stdint.h>

//! Size of the chain code in bytes
#define BTC_BIP32_CHAINCODE_SIZE 32
//! The largest depth of a node, because it is serialized as a single byte
#define BTC_BIP32_MAX_DEPTH 255

LIBBTC_BEGIN_DECL

//! A key of the tree, together with what is necessary to derive its children.
typedef struct
{
    uint32_t depth;                                  //!< 0 for the master key, 1 for its children, and so on
    uint32_t fingerprint;                            //!< of the parent, 0 for the master key
    uint32_t child_num;                              //!< the index, from 0x80000000 on for hardened keys
    uint8_t chain_code[BTC_BIP32_CHAINCODE_SIZE];    //!< needed to derive children, together with the key
    uint8_t private_key[BTC_ECKEY_PKEY_LENGTH];      //!< zeros if the node only has a public key
    uint8_t public_key[BTC_ECKEY_COMPRESSED_LENGTH]; //!< always compressed
} btc_hdnode;

//! Replace the node X with its hardened child I, see btc_hdnode_private_ckd()
#define btc_hdnode_private_ckd_prime(X, I) btc_hdnode_private_ckd((X), ((I) | 0x80000000))

//! Get a node that contains only zeros, to be freed with btc_hdnode_free().
//!
//! A `btc_hdnode` on the stack works just as well.
LIBBTC_API btc_hdnode* btc_hdnode_new(void);
//! Get a new node with the same content, to be freed with btc_hdnode_free().
LIBBTC_API btc_hdnode* btc_hdnode_copy(const btc_hdnode* hdnode);
//! Erase and free a node. `NULL` is allowed.
LIBBTC_API void btc_hdnode_free(btc_hdnode* node);

//! Replace the node with its child i, and use only the public key for that.
//!
//! The result has no private key, also if the node had one.
//!
//! @param inout doesn't change if the derivation fails
//! @param i less than 0x80000000, because hardened keys need the private key
//! @return false for a hardened key, or if the node has the depth BTC_BIP32_MAX_DEPTH or an invalid key
LIBBTC_API bool btc_hdnode_public_ckd(btc_hdnode* inout, uint32_t i);

//! Create a master key from 32 random bytes.
//!
//! @param node_out zeroed after an error
//! @return BTC_ERR_RANDOM if the system has no random numbers, BTC_ERR_INVALID_KEY without btc_ecc_start()
LIBBTC_API btc_error btc_hdnode_generate(btc_hdnode* node_out);

//! Derive a child, a grandchild, and so on.
//!
//! The result has a private key if parent has one, otherwise only the public key.
//!
//! @param path starts with `m/`, which stands for parent, also if it isn't a master key. Indexes < 2^31 follow,
//!   separated by a slash. The suffixes `'` `h` `H` `p` all stand for a hardened key: `m/84h/0h/0h/0/5`. `m/` alone
//!   returns the parent
//! @param child_out can be the same node as parent. It is zeroed after an error
//! @return
//! - BTC_ERR_INVALID_ARGUMENT: the path isn't valid, or it goes deeper than BTC_BIP32_MAX_DEPTH
//! - BTC_ERR_NO_KEY: the path has a hardened key, but parent is only a public key
//! - BTC_ERR_INVALID_KEY: the key of parent isn't valid, or btc_ecc_start() is missing
LIBBTC_API btc_error btc_hdnode_derive(const btc_hdnode* parent, const char* path, btc_hdnode* child_out);

//! Create the master key of a seed. The same seed always results in the same key.
//!
//! @param seed 16 to 64 random bytes according to BIP32. Only an empty seed is refused
//! @param out zeroed if it fails
//! @return false without a seed, without btc_ecc_start(), or for the practically impossible case that the seed has no
//!   valid key
LIBBTC_API bool btc_hdnode_from_seed(const uint8_t* seed, int seed_len, btc_hdnode* out);

//! Replace the node with its child i, using the private key.
//!
//! @param inout doesn't change if the derivation fails
//! @param i from 0x80000000 on for a hardened key, see btc_hdnode_private_ckd_prime()
//! @return false if the node has no private key or the depth BTC_BIP32_MAX_DEPTH
LIBBTC_API bool btc_hdnode_private_ckd(btc_hdnode* inout, uint32_t i);

//! Calculate the public key from the private key of the node. Only necessary after changing the private key yourself.
//!
//! @return false (and a zeroed public key) if the private key is invalid
LIBBTC_API bool btc_hdnode_fill_public_key(btc_hdnode* node);

//! Encode the public part of a node as text (xpub, on test networks tpub).
//!
//! @param str 112 bytes are enough. An empty string if it fails
//! @param strsize the size of str
//! @return false if the buffer is too small
LIBBTC_API bool btc_hdnode_serialize_public(const btc_hdnode* node, const btc_chainparams* chain, char* str, int strsize);

//! Encode a node with its private key as text (xprv, on test networks tprv). Who knows it can spend everything.
//!
//! It doesn't check whether there is a private key, see btc_hdnode_has_privkey(). Without one, the text is useless.
//!
//! @param str 112 bytes are enough. An empty string if it fails
//! @param strsize the size of str
//! @return false if the buffer is too small
LIBBTC_API bool btc_hdnode_serialize_private(const btc_hdnode* node, const btc_chainparams* chain, char* str, int strsize);

//! Get the hash of the public key (SHA256 and RIPEMD160), which is in its P2PKH and P2WPKH addresses.
LIBBTC_API void btc_hdnode_get_hash160(const btc_hdnode* node, uint160 hash160_out);

//! Get the P2PKH address (`1...`). btc_address_from_pubkey() supports all types.
//!
//! @param str 35 bytes are enough. An empty string if it fails
//! @return false if the buffer is too small. The public key isn't checked
LIBBTC_API bool btc_hdnode_get_p2pkh_address(const btc_hdnode* node, const btc_chainparams* chain, char* str, int strsize);

//! Get the Taproot address without scripts (BIP86). The usual path is `m/86h/0h/account_h/change/index`.
//!
//! @param str BTC_ADDRESS_MAX_SIZE bytes are enough. An empty string if it fails
//! @return false if the public key is invalid or if the buffer is too small
LIBBTC_API bool btc_hdnode_get_p2tr_address(const btc_hdnode* node, const btc_chainparams* chain, char* str, int strsize);

//! Get the public key as hexadecimal text.
//!
//! @param strsize the size of str, at least 67. It becomes the length of the text without the NUL, which is 66
//! @return false if the buffer is too small
LIBBTC_API bool btc_hdnode_get_pub_hex(const btc_hdnode* node, char* str, size_t* strsize);

//! Decode an xpub or xprv, on test networks tpub or tprv.
//!
//! An xprv needs btc_ecc_start().
//!
//! @param node zeroed if it fails
//! @return false if the encoding or the key is invalid, or if it belongs to another chain
LIBBTC_API bool btc_hdnode_deserialize(const char* str, const btc_chainparams* chain, btc_hdnode* node);

//! Derive a node from the raw key and the chain code of a master key.
//!
//! btc_hdnode_derive() is easier to use, and correct for every node. This function counts the depth from 0.
//!
//! @param node zeroed if it fails
//! @param keypath see btc_hdnode_derive()
//! @param keymaster the private key (32 bytes), or the compressed public key (33 bytes) if usepubckd is true
//! @param chaincode BTC_BIP32_CHAINCODE_SIZE bytes
//! @param usepubckd only use public keys. Then the path can't have hardened keys
//! @return false if the key or the path is invalid
LIBBTC_API bool btc_hd_generate_key(btc_hdnode* node, const char* keypath, const uint8_t* keymaster, const uint8_t* chaincode, bool usepubckd);

//! Does the node have a private key? Otherwise, it only has a public one.
LIBBTC_API bool btc_hdnode_has_privkey(const btc_hdnode* node);

LIBBTC_END_DECL

#endif // __LIBBTC_BIP32_H__
