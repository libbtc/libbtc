/*

 The MIT License (MIT)

 Copyright (c) 2015 Jonas Schnelli

 Permission is hereby granted, free of charge, to any person obtaining
 a copy of this software and associated documentation files (the "Software"),
 to deal in the Software without restriction, including without limitation
 the rights to use, copy, modify, merge, publish, distribute, sublicense,
 and/or sell copies of the Software, and to permit persons to whom the
 Software is furnished to do so, subject to the following conditions:

 The above copyright notice and this permission notice shall be included
 in all copies or substantial portions of the Software.

 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
 OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 OTHER DEALINGS IN THE SOFTWARE.

*/

#include <btc/ecc_key.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <btc/base58.h>
#include <btc/chainparams.h>
#include <btc/ecc.h>
#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/random.h>
#include <btc/ripemd160.h>
#include <btc/script.h>
#include <btc/taproot.h>
#include <btc/utils.h>

void btc_privkey_init(btc_key* privkey)
{
    memset(&privkey->privkey, 0, BTC_ECKEY_PKEY_LENGTH);
}

bool btc_privkey_is_valid(const btc_key* privkey)
{
    if (!privkey) {
        return false;
    }
    return btc_ecc_verify_privatekey(privkey->privkey);
}

void btc_privkey_cleanse(btc_key* privkey)
{
    btc_mem_zero(&privkey->privkey, BTC_ECKEY_PKEY_LENGTH);
}

bool btc_privkey_gen(btc_key* privkey)
{
    if (privkey == NULL)
        return false;

    do {
        const bool res = btc_random_bytes(privkey->privkey, BTC_ECKEY_PKEY_LENGTH, 0);
        if (!res) {
            /* never leave something behind that could be used as key */
            btc_privkey_cleanse(privkey);
            return false;
        }
    } while (btc_ecc_verify_privatekey(privkey->privkey) == 0);
    return true;
}

bool btc_privkey_verify_pubkey(const btc_key* privkey, const btc_pubkey* pubkey)
{
    uint8_t expected[BTC_ECKEY_UNCOMPRESSED_LENGTH];
    size_t len = pubkey->compressed ? BTC_ECKEY_COMPRESSED_LENGTH : BTC_ECKEY_UNCOMPRESSED_LENGTH;
    if (!btc_ecc_get_pubkey(privkey->privkey, expected, &len, pubkey->compressed))
        return false;

    /* the hybrid format is an uncompressed key, but its first byte also tells if Y is odd */
    if (!pubkey->compressed && pubkey->pubkey[0] == (0x06 | (expected[len - 1] & 1)))
        expected[0] = pubkey->pubkey[0];
    return memcmp(expected, pubkey->pubkey, len) == 0;
}

bool btc_privkey_encode_wif(const btc_key* privkey, const btc_chainparams* chain, char* privkey_wif, size_t* strsize_inout)
{
    uint8_t pkeybase58c[34];

    if (*strsize_inout == 0)
        return false;
    privkey_wif[0] = 0;
    if (!btc_privkey_is_valid(privkey) || *strsize_inout > INT_MAX)
        return false;

    pkeybase58c[0] = chain->b58prefix_secret_address;
    pkeybase58c[33] = 1; /* always use compressed keys */

    memcpy(&pkeybase58c[1], privkey->privkey, BTC_ECKEY_PKEY_LENGTH);
    int ret = btc_base58_encode_check(pkeybase58c, sizeof(pkeybase58c), privkey_wif, (int)*strsize_inout);
    btc_mem_zero(pkeybase58c, sizeof(pkeybase58c));
    return ret > 0;
}

bool btc_privkey_decode_wif(const char* privkey_wif, const btc_chainparams* chain, btc_key* privkey)
{
    /* version byte, private key, compression flag */
    const int payload_len = 1 + BTC_ECKEY_PKEY_LENGTH + 1;
    uint8_t privkey_data[128];
    bool ret = false;

    if (!privkey_wif || !privkey)
        return false;

    /* btc_base58_decode_check includes the 4 checksum bytes in the length.
       WIFs without the compression flag are refused: btc_key can't store the
       flag, so the public key and all addresses would be the wrong ones. */
    if (btc_base58_decode_check(privkey_wif, privkey_data, sizeof(privkey_data)) == payload_len + 4 &&
        privkey_data[0] == chain->b58prefix_secret_address &&
        privkey_data[payload_len - 1] == 1 &&
        btc_ecc_verify_privatekey(&privkey_data[1])) {
        memcpy(privkey->privkey, &privkey_data[1], BTC_ECKEY_PKEY_LENGTH);
        ret = true;
    }
    btc_mem_zero(privkey_data, sizeof(privkey_data));
    return ret;
}

void btc_pubkey_init(btc_pubkey* pubkey)
{
    if (pubkey == NULL)
        return;

    memset(pubkey->pubkey, 0, BTC_ECKEY_UNCOMPRESSED_LENGTH);
    pubkey->compressed = false;
}

unsigned int btc_pubkey_get_length(unsigned char ch_header)
{
    if (ch_header == 2 || ch_header == 3)
        return BTC_ECKEY_COMPRESSED_LENGTH;
    if (ch_header == 4 || ch_header == 6 || ch_header == 7)
        return BTC_ECKEY_UNCOMPRESSED_LENGTH;
    return 0;
}

bool btc_pubkey_is_valid(const btc_pubkey* pubkey)
{
    return btc_ecc_verify_pubkey(pubkey->pubkey, pubkey->compressed);
}

void btc_pubkey_cleanse(btc_pubkey* pubkey)
{
    if (pubkey == NULL)
        return;

    btc_mem_zero(pubkey->pubkey, BTC_ECKEY_UNCOMPRESSED_LENGTH);
}

void btc_pubkey_get_hash160(const btc_pubkey* pubkey, uint160 hash160)
{
    uint256 hashout;
    btc_hash_sngl_sha256(pubkey->pubkey, pubkey->compressed ? BTC_ECKEY_COMPRESSED_LENGTH : BTC_ECKEY_UNCOMPRESSED_LENGTH, hashout);

    btc_ripemd160(hashout, sizeof(hashout), hash160);
}

bool btc_pubkey_get_hex(const btc_pubkey* pubkey, char* str, size_t* strsize)
{
    const size_t len = pubkey->compressed ? BTC_ECKEY_COMPRESSED_LENGTH : BTC_ECKEY_UNCOMPRESSED_LENGTH;
    /* two characters per byte and the NUL */
    if (*strsize < len * 2 + 1)
        return false;
    utils_bin_to_hex(pubkey->pubkey, len, str);
    *strsize = len * 2;
    return true;
}

bool btc_pubkey_from_key(const btc_key* privkey, btc_pubkey* pubkey_inout)
{
    if (pubkey_inout == NULL || privkey == NULL)
        return false;

    size_t in_out_len = BTC_ECKEY_COMPRESSED_LENGTH;

    btc_pubkey_init(pubkey_inout);
    pubkey_inout->compressed = true;
    return btc_ecc_get_pubkey(privkey->privkey, pubkey_inout->pubkey, &in_out_len, true);
}

bool btc_key_sign_hash(const btc_key* privkey, const uint256 hash, unsigned char* sigout, size_t* outlen)
{
    return btc_ecc_sign(privkey->privkey, hash, sigout, outlen);
}

bool btc_key_sign_hash_compact(const btc_key* privkey, const uint256 hash, unsigned char* sigout, size_t* outlen)
{
    return btc_ecc_sign_compact(privkey->privkey, hash, sigout, outlen);
}

bool btc_key_sign_hash_compact_recoverable(const btc_key* privkey, const uint256 hash, unsigned char* sigout, size_t* outlen, int* recid)
{
    return btc_ecc_sign_compact_recoverable(privkey->privkey, hash, sigout, outlen, recid);
}

bool btc_key_sign_recover_pubkey(const unsigned char* sig, const uint256 hash, int recid, btc_pubkey* pubkey)
{
    uint8_t pubkeybuf[128];
    size_t outlen = 128;
    if (!btc_ecc_recover_pubkey(sig, hash, recid, pubkeybuf, &outlen) || outlen > BTC_ECKEY_UNCOMPRESSED_LENGTH) {
        return false;
    }
    memset(pubkey->pubkey, 0, sizeof(pubkey->pubkey));
    memcpy(pubkey->pubkey, pubkeybuf, outlen);
    pubkey->compressed = (outlen == BTC_ECKEY_COMPRESSED_LENGTH);
    return true;
}

bool btc_pubkey_verify_sig(const btc_pubkey* pubkey, const uint256 hash, const unsigned char* sigder, size_t len)
{
    return btc_ecc_verify_sig(pubkey->pubkey, pubkey->compressed, hash, sigder, len);
}

/* An all-zero public key is what a failed key derivation leaves behind. It must
   not turn into an address that looks valid but that nobody can spend from.
   (this is only a check of the format, see btc_pubkey_is_valid) */
static bool pubkey_has_valid_header(const btc_pubkey* pubkey)
{
    return btc_pubkey_get_length(pubkey->pubkey[0]) ==
           (pubkey->compressed ? BTC_ECKEY_COMPRESSED_LENGTH : BTC_ECKEY_UNCOMPRESSED_LENGTH);
}

bool btc_pubkey_getaddr_p2sh_p2wpkh(const btc_pubkey* pubkey, const btc_chainparams* chain, char* addrout)
{
    addrout[0] = 0;
    /* segwit is only defined for compressed public keys */
    if (!pubkey->compressed || !pubkey_has_valid_header(pubkey))
        return false;

    cstring* p2wphk_script = cstr_new_sz(22);
    uint160 keyhash;
    btc_pubkey_get_hash160(pubkey, keyhash);
    btc_script_build_p2wpkh(p2wphk_script, keyhash);

    uint160 scripthash;
    btc_script_get_scripthash(p2wphk_script, scripthash);
    cstr_free(p2wphk_script, true);

    return btc_p2sh_addr_from_hash160(scripthash, chain, addrout, BTC_ADDRESS_MAX_SIZE);
}

bool btc_pubkey_getaddr_p2pkh(const btc_pubkey* pubkey, const btc_chainparams* chain, char* addrout)
{
    addrout[0] = 0;
    if (!pubkey_has_valid_header(pubkey))
        return false;

    uint160 hash160;
    btc_pubkey_get_hash160(pubkey, hash160);
    return btc_p2pkh_addr_from_hash160(hash160, chain, addrout, BTC_ADDRESS_MAX_SIZE);
}

bool btc_pubkey_getaddr_p2wpkh(const btc_pubkey* pubkey, const btc_chainparams* chain, char* addrout)
{
    addrout[0] = 0;
    /* segwit is only defined for compressed public keys */
    if (!pubkey->compressed || !pubkey_has_valid_header(pubkey))
        return false;

    uint160 hash160;
    btc_pubkey_get_hash160(pubkey, hash160);
    return btc_p2wpkh_addr_from_hash160(hash160, chain, addrout);
}

bool btc_pubkey_getaddr_p2tr(const btc_pubkey* pubkey, const btc_chainparams* chain, char* addrout)
{
    addrout[0] = 0;
    /* the same rule as for segwit version 0, BIP86 derives compressed public keys */
    if (!pubkey->compressed || !pubkey_has_valid_header(pubkey))
        return false;

    /* without the first byte, the public key is x-only */
    uint8_t output_key[32];
    if (!btc_taproot_tweak_pubkey(pubkey->pubkey + 1, NULL, output_key, NULL))
        return false;
    return btc_p2tr_addr_from_output_key(output_key, chain, addrout);
}
