/**********************************************************************
 * Copyright (c) 2016 Jonas Schnelli                                  *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include "commontools.h"

#include <btc/base58.h>
#include <btc/bip32.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/memory.h>
#include <btc/random.h>
#include <btc/serialize.h>
#include <btc/tx.h>
#include <btc/utils.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool addresses_from_pubkey(const btc_chainparams* chain, const char* pubkey_hex, char* p2pkh_address, char* p2sh_p2wpkh_address, char* p2wpkh_address, char* p2tr_address)
{
    if (!pubkey_hex || strlen(pubkey_hex) != BTC_ECKEY_COMPRESSED_LENGTH * 2)
        return false;

    btc_pubkey pubkey;
    btc_pubkey_init(&pubkey);
    pubkey.compressed = true;

    int outlen = 0;
    utils_hex_to_bin(pubkey_hex, pubkey.pubkey, BTC_ECKEY_COMPRESSED_LENGTH * 2, &outlen);
    if (outlen != BTC_ECKEY_COMPRESSED_LENGTH || !btc_pubkey_is_valid(&pubkey))
        return false;

    return btc_pubkey_getaddr_p2pkh(&pubkey, chain, p2pkh_address) &&
           btc_pubkey_getaddr_p2sh_p2wpkh(&pubkey, chain, p2sh_p2wpkh_address) &&
           btc_pubkey_getaddr_p2wpkh(&pubkey, chain, p2wpkh_address) &&
           btc_pubkey_getaddr_p2tr(&pubkey, chain, p2tr_address);
}

bool pubkey_from_privatekey(const btc_chainparams* chain, const char* privkey_wif, char* pubkey_hex, size_t* sizeout)
{
    btc_key key;
    btc_privkey_init(&key);
    if (!btc_privkey_decode_wif(privkey_wif, chain, &key))
        return false;

    btc_pubkey pubkey;
    btc_pubkey_init(&pubkey);
    bool ret = btc_pubkey_from_key(&key, &pubkey) &&
               btc_pubkey_get_hex(&pubkey, pubkey_hex, sizeout);
    btc_privkey_cleanse(&key);
    btc_pubkey_cleanse(&pubkey);
    return ret;
}

bool gen_privatekey(const btc_chainparams* chain, char* privkey_wif, size_t strsize_wif, char* privkey_hex_or_null)
{
    btc_key key;
    btc_privkey_init(&key);
    bool ret = btc_privkey_gen(&key) &&
               btc_privkey_encode_wif(&key, chain, privkey_wif, &strsize_wif);

    // also export the hex privkey if use had passed in a valid pointer
    // will always export 32 bytes
    if (ret && privkey_hex_or_null != NULL)
        utils_bin_to_hex(key.privkey, BTC_ECKEY_PKEY_LENGTH, privkey_hex_or_null);
    btc_privkey_cleanse(&key);
    return ret;
}

bool hd_gen_master(const btc_chainparams* chain, char* masterkeyhex, size_t strsize)
{
    btc_hdnode node;
    uint8_t seed[32];
    bool ret = btc_random_bytes(seed, sizeof(seed), true) &&
               btc_hdnode_from_seed(seed, sizeof(seed), &node) &&
               btc_hdnode_serialize_private(&node, chain, masterkeyhex, strsize);
    btc_mem_zero(seed, sizeof(seed));
    btc_mem_zero(&node, sizeof(node));
    return ret;
}

bool hd_print_node(const btc_chainparams* chain, const char* nodeser)
{
    btc_hdnode node;
    if (!nodeser || !btc_hdnode_deserialize(nodeser, chain, &node))
        return false;

    bool ret = false;
    char privkey_wif[128] = {0};
    char pubkey_hex[128] = {0};
    char extpub[128] = {0};
    char addr_p2pkh[BTC_ADDRESS_MAX_SIZE] = {0};
    char addr_p2sh_p2wpkh[BTC_ADDRESS_MAX_SIZE] = {0};
    char addr_p2wpkh[BTC_ADDRESS_MAX_SIZE] = {0};
    char addr_p2tr[BTC_ADDRESS_MAX_SIZE] = {0};
    btc_key key;
    btc_privkey_init(&key);

    /* collect everything before printing, there should be no partial output */
    const bool has_privkey = btc_hdnode_has_privkey(&node);
    if (has_privkey) {
        size_t wifsize = sizeof(privkey_wif);
        memcpy(key.privkey, node.private_key, BTC_ECKEY_PKEY_LENGTH);
        if (!btc_privkey_encode_wif(&key, chain, privkey_wif, &wifsize))
            goto out;
    }

    btc_pubkey pubkey;
    btc_pubkey_init(&pubkey);
    pubkey.compressed = true;
    memcpy(pubkey.pubkey, node.public_key, BTC_ECKEY_COMPRESSED_LENGTH);

    size_t hexsize = sizeof(pubkey_hex);
    if (!btc_pubkey_getaddr_p2pkh(&pubkey, chain, addr_p2pkh) ||
        !btc_pubkey_getaddr_p2sh_p2wpkh(&pubkey, chain, addr_p2sh_p2wpkh) ||
        !btc_pubkey_getaddr_p2wpkh(&pubkey, chain, addr_p2wpkh) ||
        !btc_pubkey_getaddr_p2tr(&pubkey, chain, addr_p2tr) ||
        !btc_hdnode_get_pub_hex(&node, pubkey_hex, &hexsize) ||
        !btc_hdnode_serialize_public(&node, chain, extpub, sizeof(extpub)))
        goto out;

    printf("ext key: %s\n", nodeser);
    if (has_privkey)
        printf("privatekey WIF: %s\n", privkey_wif);
    printf("depth: %u\n", (unsigned int)node.depth);
    printf("child index: %u\n", (unsigned int)node.child_num);
    printf("p2pkh address: %s\n", addr_p2pkh);
    printf("p2sh-p2wpkh address: %s\n", addr_p2sh_p2wpkh);
    printf("p2wpkh address: %s\n", addr_p2wpkh);
    printf("p2tr address: %s\n", addr_p2tr);
    printf("pubkey hex: %s\n", pubkey_hex);
    printf("extended pubkey: %s\n", extpub);
    ret = true;

out:
    btc_privkey_cleanse(&key);
    btc_mem_zero(privkey_wif, sizeof(privkey_wif));
    btc_mem_zero(&node, sizeof(node));
    return ret;
}

bool hd_derive(const btc_chainparams* chain, const char* masterkey, const char* keypath, char* extkeyout, size_t extkeyout_size)
{
    if (!keypath || !masterkey || !extkeyout)
        return false;

    btc_hdnode node, nodenew;
    if (!btc_hdnode_deserialize(masterkey, chain, &node))
        return false;

    // check if we only have the publickey
    const bool pubckd = !btc_hdnode_has_privkey(&node);

    // derive child key, use pubckd or privckd
    bool ret = btc_hd_generate_key(&nodenew, keypath, pubckd ? node.public_key : node.private_key, node.chain_code, pubckd);

    if (ret) {
        /* btc_hd_generate_key treats the given key as master key (depth 0) */
        if (nodenew.depth == 0) {
            nodenew = node;
        } else if (nodenew.depth > BTC_BIP32_MAX_DEPTH - node.depth) {
            ret = false;
        } else {
            nodenew.depth += node.depth;
        }
    }

    if (ret) {
        ret = pubckd ? btc_hdnode_serialize_public(&nodenew, chain, extkeyout, extkeyout_size) :
                       btc_hdnode_serialize_private(&nodenew, chain, extkeyout, extkeyout_size);
    }
    btc_mem_zero(&node, sizeof(node));
    btc_mem_zero(&nodenew, sizeof(nodenew));
    return ret;
}
