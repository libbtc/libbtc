/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Fuzz target for keys and signatures. The first byte of the input selects a
   test, the rest is its data. libFuzzer learns quickly which values exist. */

#include <btc/base58.h>
#include <btc/bip32.h>
#include <btc/bip39.h>
#include <btc/chainparams.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/hash.h>
#include <btc/message.h>
#include <btc/pbkdf2.h>
#include <btc/serialize.h>
#include <btc/sha2.h>
#include <btc/taproot.h>

#include <string.h>

#include "../src/bip39_words.h"
#include "fuzz.h"

static const btc_chainparams* const chains[] = {&btc_chainparams_main, &btc_chainparams_test, &btc_chainparams_regtest};
#define CHAINS (sizeof(chains) / sizeof(chains[0]))

static int is_zero(const void* data, size_t size)
{
    const uint8_t* p = data;
    for (size_t i = 0; i < size; i++)
        if (p[i])
            return false;
    return true;
}

static int same_node(const btc_hdnode* a, const btc_hdnode* b)
{
    return a->depth == b->depth && a->fingerprint == b->fingerprint && a->child_num == b->child_num &&
           memcmp(a->chain_code, b->chain_code, sizeof(a->chain_code)) == 0 &&
           memcmp(a->private_key, b->private_key, sizeof(a->private_key)) == 0 &&
           memcmp(a->public_key, b->public_key, sizeof(a->public_key)) == 0;
}

/* the Taproot address of a node, from the tweaked private key. A watch-only
   wallet with the xpub has to get the same address. */
static void check_p2tr_address(const btc_hdnode* private, const btc_hdnode* public)
{
    char address[BTC_ADDRESS_MAX_SIZE], expected[BTC_ADDRESS_MAX_SIZE];
    uint8_t tweaked[32], output_key[32];
    FUZZ_CHECK(btc_taproot_tweak_privkey(private->private_key, NULL, tweaked));
    FUZZ_CHECK(btc_ecc_get_xonly_pubkey(tweaked, output_key, NULL));
    FUZZ_CHECK(btc_p2tr_addr_from_output_key(output_key, chains[0], expected));
    FUZZ_CHECK(btc_hdnode_get_p2tr_address(public, chains[0], address, sizeof(address)));
    FUZZ_CHECK(strcmp(address, expected) == 0);
}

/* extended keys (xpub, xprv) and private keys in the wallet import format */
static void check_key_string(const char* str)
{
    for (size_t i = 0; i < CHAINS; i++) {
        btc_hdnode node;
        char again[128];
        if (btc_hdnode_deserialize(str, chains[i], &node)) {
            /* the prefix decides whether it is a private or a public key */
            const bool private = btc_hdnode_has_privkey(&node);
            FUZZ_CHECK(private ? btc_hdnode_serialize_private(&node, chains[i], again, sizeof(again)) :
                                 btc_hdnode_serialize_public(&node, chains[i], again, sizeof(again)));
            FUZZ_CHECK(strcmp(str, again) == 0);
            FUZZ_CHECK(btc_ecc_verify_pubkey(node.public_key, true));
            FUZZ_CHECK(!private || btc_ecc_verify_privatekey(node.private_key));
            FUZZ_CHECK(btc_hdnode_get_p2pkh_address(&node, chains[i], again, sizeof(again)));
            FUZZ_CHECK(btc_hdnode_get_p2tr_address(&node, chains[i], again, sizeof(again)));
        } else {
            FUZZ_CHECK(is_zero(&node, sizeof(node)));
        }

        btc_key key;
        btc_privkey_init(&key);
        if (btc_privkey_decode_wif(str, chains[i], &key)) {
            size_t len = sizeof(again);
            FUZZ_CHECK(btc_privkey_is_valid(&key));
            FUZZ_CHECK(btc_privkey_encode_wif(&key, chains[i], again, &len) && strcmp(str, again) == 0);
        } else {
            FUZZ_CHECK(is_zero(&key, sizeof(key)));
        }
    }
}

/* the same with a valid checksum, which a fuzzer can't guess */
static void check_key_payload(const uint8_t* data, size_t size)
{
    char str[256];
    if (size > 0 && size <= 128) {
        FUZZ_CHECK(btc_base58_encode_check(data, (int)size, str, sizeof(str)) > 0);
        check_key_string(str);
    }
}

/* derives the same path with the private and with the public key */
static void check_keypath(const char* path)
{
    static const uint8_t seed[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    btc_hdnode master, private, public;
    size_t levels = 0;
    for (const char* p = path; *p; p++)
        levels += *p == '/';
    if (levels > 6)
        return; /* only slow */

    FUZZ_CHECK(btc_hdnode_from_seed(seed, sizeof(seed), &master));
    const bool private_ok = btc_hd_generate_key(&private, path, master.private_key, master.chain_code, false);
    const bool public_ok = btc_hd_generate_key(&public, path, master.public_key, master.chain_code, true);
    /* hardened keys can't be derived from a public key, everything else can */
    const int hardened = strpbrk(path, "phH'") != NULL;
    FUZZ_CHECK(public_ok ? private_ok && !hardened : !private_ok || hardened);
    FUZZ_CHECK(private_ok || is_zero(&private, sizeof(private)));
    FUZZ_CHECK(public_ok || is_zero(&public, sizeof(public)));
    /* for a master key, both functions do the same */
    btc_hdnode child;
    FUZZ_CHECK((btc_hdnode_derive(&master, path, &child) == BTC_OK) == private_ok && same_node(&child, &private));
    master = child;
    FUZZ_CHECK(btc_hdnode_derive(&child, "m/", &child) == (private_ok ? BTC_OK : BTC_ERR_INVALID_KEY) && same_node(&child, &master));
    if (private_ok)
        FUZZ_CHECK(path[0] == 'm' && private.depth <= levels);
    if (public_ok) {
        check_p2tr_address(&private, &public);
        memset(private.private_key, 0, sizeof(private.private_key));
        FUZZ_CHECK(same_node(&private, &public));
    }
}

/* one derivation step of an arbitrary key: private key, chain code, index */
static void check_derive(const uint8_t* data, size_t size)
{
    btc_hdnode private, public, before;
    if (size < 68)
        return;
    memset(&private, 0, sizeof(private));
    memcpy(private.private_key, data, 32);
    memcpy(private.chain_code, data + 32, 32);
    const uint32_t index = (uint32_t)data[64] << 24 | (uint32_t)data[65] << 16 | (uint32_t)data[66] << 8 | data[67];

    if (!btc_hdnode_fill_public_key(&private)) {
        FUZZ_CHECK(!btc_ecc_verify_privatekey(data));
        before = private;
        FUZZ_CHECK(!btc_hdnode_private_ckd(&private, index));
        FUZZ_CHECK(same_node(&private, &before));
        return;
    }
    before = public = private;
    memset(public.private_key, 0, sizeof(public.private_key));

    const bool ok = btc_hdnode_private_ckd(&private, index);
    FUZZ_CHECK(ok || same_node(&private, &before));
    if (index & 0x80000000) {
        FUZZ_CHECK(!btc_hdnode_public_ckd(&public, index));
    } else {
        FUZZ_CHECK(btc_hdnode_public_ckd(&public, index) == ok);
        if (ok)
            check_p2tr_address(&private, &public);
        memset(private.private_key, 0, sizeof(private.private_key));
        FUZZ_CHECK(!ok || same_node(&private, &public));
    }
}

static void check_pubkey(const uint8_t* data, size_t size)
{
    btc_pubkey pubkey;
    char str[BTC_ADDRESS_MAX_SIZE], hex[131];
    size_t hexlen = sizeof(hex);
    if (size != BTC_ECKEY_COMPRESSED_LENGTH && size != BTC_ECKEY_UNCOMPRESSED_LENGTH)
        return;
    btc_pubkey_init(&pubkey);
    memcpy(pubkey.pubkey, data, size);
    pubkey.compressed = size == BTC_ECKEY_COMPRESSED_LENGTH;

    const bool valid = btc_pubkey_is_valid(&pubkey);
    FUZZ_CHECK(!valid || btc_pubkey_get_length(data[0]) == size);
    FUZZ_CHECK(btc_pubkey_get_hex(&pubkey, hex, &hexlen) && hexlen == 2 * size && strlen(hex) == hexlen);
    /* addresses need the right format, SegWit addresses a compressed key */
    const int format = btc_pubkey_get_length(data[0]) == size;
    FUZZ_CHECK((btc_pubkey_getaddr_p2pkh(&pubkey, chains[0], str) != 0) == format);
    FUZZ_CHECK((btc_pubkey_getaddr_p2wpkh(&pubkey, chains[0], str) != 0) == (format && pubkey.compressed));
    FUZZ_CHECK((btc_pubkey_getaddr_p2sh_p2wpkh(&pubkey, chains[0], str) != 0) == (format && pubkey.compressed));
    /* tweaking for Taproot needs a point on the curve */
    FUZZ_CHECK((btc_pubkey_getaddr_p2tr(&pubkey, chains[0], str) != 0) == (valid && pubkey.compressed));
}

/* private key, hash and tweak: sign, verify, recover */
static void check_sign(const uint8_t* data, size_t size)
{
    btc_key key;
    btc_pubkey pubkey, recovered;
    uint256 hash;
    uint8_t der[74], compact[64], again[64];
    size_t derlen = sizeof(der), len = sizeof(compact);
    int recid = -1;
    if (size < 64)
        return;
    memcpy(key.privkey, data, 32);
    memcpy(hash, data + 32, 32);

    const bool valid = btc_privkey_is_valid(&key);
    FUZZ_CHECK(btc_pubkey_from_key(&key, &pubkey) == valid);
    FUZZ_CHECK(btc_key_sign_hash(&key, hash, der, &derlen) == valid);
    if (!valid)
        return;
    FUZZ_CHECK(derlen <= 70 && btc_pubkey_verify_sig(&pubkey, hash, der, (int)derlen));
    FUZZ_CHECK(btc_key_sign_hash_compact_recoverable(&key, hash, compact, &len, &recid) && len == sizeof(compact));
    /* the first signature signs again until R is low, the second one doesn't */
    FUZZ_CHECK(btc_ecc_der_to_compact(der, derlen, again) && again[0] < 0x80);
    FUZZ_CHECK((memcmp(compact, again, sizeof(compact)) == 0) == (compact[0] < 0x80));
    FUZZ_CHECK(btc_key_sign_recover_pubkey(compact, hash, recid, &recovered));
    FUZZ_CHECK(recovered.compressed && memcmp(recovered.pubkey, pubkey.pubkey, BTC_ECKEY_COMPRESSED_LENGTH) == 0);
    hash[0] ^= 1;
    FUZZ_CHECK(!btc_pubkey_verify_sig(&pubkey, hash, der, (int)derlen));
}

/* private key, hash and tweak for Taproot. The hash is also the Merkle root. */
static void check_taproot(const uint8_t* data, size_t size)
{
    uint8_t xonly[32], output_key[32], again[32], tweaked[32], sig[64];
    int parity, again_parity;
    if (size < 96)
        return;
    const uint8_t *key = data, *hash = data + 32, *tweak = data + 64;

    const bool valid = btc_ecc_verify_privatekey(key);
    FUZZ_CHECK(btc_ecc_get_xonly_pubkey(key, xonly, &parity) == valid);
    FUZZ_CHECK(btc_ecc_schnorr_sign(key, hash, tweak, sig) == valid);
    if (!valid) {
        FUZZ_CHECK(is_zero(xonly, sizeof(xonly)) && is_zero(sig, sizeof(sig)));
        FUZZ_CHECK(!btc_taproot_tweak_privkey(key, hash, tweaked) && is_zero(tweaked, sizeof(tweaked)));
        return;
    }
    FUZZ_CHECK(btc_ecc_schnorr_verify(xonly, hash, sig));
    sig[tweak[0] % 64] ^= 1;
    FUZZ_CHECK(!btc_ecc_schnorr_verify(xonly, hash, sig));

    /* the tweaked private key belongs to the tweaked public key */
    const bool tweak_ok = btc_ecc_xonly_tweak_add(xonly, tweak, output_key, &parity);
    FUZZ_CHECK(btc_ecc_private_key_xonly_tweak_add(key, tweak, tweaked) == tweak_ok);
    if (tweak_ok) {
        FUZZ_CHECK(btc_ecc_get_xonly_pubkey(tweaked, again, &again_parity));
        FUZZ_CHECK(memcmp(output_key, again, 32) == 0 && parity == again_parity);
    } else {
        FUZZ_CHECK(is_zero(output_key, 32) && is_zero(tweaked, 32));
    }

    /* a hash that isn't a valid tweak can't be found */
    FUZZ_CHECK(btc_taproot_tweak_pubkey(xonly, hash, output_key, &parity));
    FUZZ_CHECK(btc_taproot_tweak_privkey(key, hash, tweaked));
    FUZZ_CHECK(btc_ecc_get_xonly_pubkey(tweaked, again, &again_parity));
    FUZZ_CHECK(memcmp(output_key, again, 32) == 0 && parity == again_parity);
}

/* an arbitrary DER signature */
static void check_der(const uint8_t* data, size_t size)
{
    uint8_t compact[64], again[64], der[72], in[128];
    size_t derlen = sizeof(der);
    if (size > sizeof(in))
        return;
    memcpy(in, data, size);
    if (!btc_ecc_der_to_compact(in, size, compact))
        return;
    /* the normalized form doesn't change any more */
    FUZZ_CHECK(btc_ecc_compact_to_der_normalized(compact, der, &derlen) && derlen <= sizeof(der));
    FUZZ_CHECK(btc_ecc_der_to_compact(der, derlen, compact));
    uint8_t der2[72];
    size_t derlen2 = sizeof(der2);
    FUZZ_CHECK(btc_ecc_compact_to_der_normalized(compact, der2, &derlen2));
    FUZZ_CHECK(derlen == derlen2 && memcmp(der, der2, derlen) == 0);
    FUZZ_CHECK(btc_ecc_der_to_compact(der2, derlen2, again) && memcmp(compact, again, sizeof(compact)) == 0);
}

/* hash, compact signature, recovery id: whatever gets recovered has to fit */
static void check_recover(const uint8_t* data, size_t size)
{
    btc_pubkey pubkey;
    uint256 hash;
    uint8_t compact[64], der[72];
    size_t derlen = sizeof(der);
    if (size < 97)
        return;
    memcpy(hash, data, 32);
    memcpy(compact, data + 32, 64);
    if (!btc_key_sign_recover_pubkey(compact, hash, (int)data[96] - 4, &pubkey))
        return;
    FUZZ_CHECK(data[96] >= 4 && data[96] < 8);
    FUZZ_CHECK(btc_pubkey_is_valid(&pubkey));
    FUZZ_CHECK(btc_ecc_compact_to_der_normalized(compact, der, &derlen));
    FUZZ_CHECK(btc_pubkey_verify_sig(&pubkey, hash, der, (int)derlen));
}

/* the signature as text. The library has the same for this length only */
static void to_base64(const uint8_t* data65, char* text89)
{
    static const char chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint8_t data[66] = {0};
    memcpy(data, data65, 65);
    for (size_t i = 0; i < 22; i++) {
        const uint8_t* in = data + 3 * i;
        text89[4 * i] = chars[in[0] >> 2];
        text89[4 * i + 1] = chars[(in[0] & 3) << 4 | in[1] >> 4];
        text89[4 * i + 2] = chars[(in[1] & 15) << 2 | in[2] >> 6];
        text89[4 * i + 3] = chars[in[2] & 63];
    }
    text89[87] = '=';
    text89[88] = 0;
}

/* private key and message: sign, verify, and verify something else */
static void check_message(const uint8_t* data, size_t size)
{
    btc_key key;
    btc_pubkey pubkey;
    char address[BTC_ADDRESS_MAX_SIZE], signature[BTC_MESSAGE_SIGNATURE_SIZE], message[512];
    if (size < 33)
        return;
    memcpy(key.privkey, data, 32);
    const size_t len = size - 32;
    memcpy(message, data + 32, len);

    const bool valid = btc_privkey_is_valid(&key);
    FUZZ_CHECK(btc_message_sign(&key, message, len, signature, sizeof(signature)) == (valid ? BTC_OK : BTC_ERR_INVALID_KEY));
    FUZZ_CHECK(strlen(signature) == (valid ? 88 : 0));
    if (!valid)
        return;
    FUZZ_CHECK(btc_pubkey_from_key(&key, &pubkey) && btc_pubkey_getaddr_p2pkh(&pubkey, chains[0], address));
    FUZZ_CHECK(btc_message_verify(address, chains[0], signature, message, len));
    FUZZ_CHECK(!btc_message_verify(address, chains[0], signature, message, len - 1));
    message[data[0] % len] ^= 1;
    FUZZ_CHECK(!btc_message_verify(address, chains[0], signature, message, len));
}

/* a signature with its header, and a message: if a key can be recovered, the signature belongs to its address */
static void check_message_signature(const uint8_t* data, size_t size)
{
    btc_pubkey pubkey;
    uint256 hash;
    char address[BTC_ADDRESS_MAX_SIZE], signature[BTC_MESSAGE_SIGNATURE_SIZE];
    if (size < 65)
        return;
    const char* message = (const char*)data + 65;
    const size_t len = size - 65;

    /* the hash again, with other functions */
    cstring* s = cstr_new_sz(0);
    ser_str(s, "Bitcoin Signed Message:\n", 100);
    ser_varlen(s, len);
    ser_bytes(s, message, len);
    btc_hash((const uint8_t*)s->str, s->len, hash);
    cstr_free(s, true);

    to_base64(data, signature);
    const int header = (data[0] + 256 - 27) % 8;
    const bool recovered = btc_key_sign_recover_pubkey(data + 1, hash, header % 4, &pubkey);
    if (!recovered) {
        FUZZ_CHECK(!btc_message_verify("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", chains[0], signature, message, len));
        return;
    }
    char other_address[BTC_ADDRESS_MAX_SIZE];
    FUZZ_CHECK(btc_pubkey_getaddr_p2pkh(&pubkey, chains[0], address));
    FUZZ_CHECK(btc_ecc_pubkey_decompress(pubkey.pubkey, pubkey.pubkey));
    pubkey.compressed = false;
    FUZZ_CHECK(btc_pubkey_is_valid(&pubkey) && btc_pubkey_getaddr_p2pkh(&pubkey, chains[0], other_address));
    FUZZ_CHECK(btc_message_verify(address, chains[0], signature, message, len) == (header >= 4));
    FUZZ_CHECK(btc_message_verify(other_address, chains[0], signature, message, len) == (header < 4));

    /* there is only one text for each signature */
    const char* valid_address = header >= 4 ? address : other_address;
    signature[86]++;
    FUZZ_CHECK(!btc_message_verify(valid_address, chains[0], signature, message, len));
    signature[86]--;
    signature[87] = 'A';
    FUZZ_CHECK(!btc_message_verify(valid_address, chains[0], signature, message, len));
}

/* the word list, its content is checked by the unit tests */
static const char* mnemonic_words[2048];

static void init_mnemonic_words(void)
{
    const char* word = NULL;
    for (size_t i = 0; i < 2048; i++) {
        word = i % BIP39_WORDS_PER_ROW == 0 ? bip39_words[i / BIP39_WORDS_PER_ROW] : word + strlen(word) + 1;
        mnemonic_words[i] = word;
    }
}

static size_t find_mnemonic_word(const char* word)
{
    size_t index = 0;
    while (index < 2048 && strcmp(mnemonic_words[index], word) != 0)
        index++;
    return index;
}

/* Seed words again: every bit is a byte, and the words are strings. Returns the length of the entropy, or 0 if the checksum is wrong */
static size_t mnemonic_entropy(const size_t* indexes, size_t count, uint8_t* entropy)
{
    uint8_t bits[24 * 11], hash[32];
    for (size_t i = 0; i < count * 11; i++)
        bits[i] = indexes[i / 11] >> (10 - i % 11) & 1;
    const size_t checksum_len = count / 3, entropy_bits = checksum_len * 32;
    memset(entropy, 0, BTC_MNEMONIC_MAX_ENTROPY);
    for (size_t i = 0; i < entropy_bits; i++)
        entropy[i / 8] = (uint8_t)(entropy[i / 8] + bits[i] * (128 >> i % 8));
    btc_sha256_raw(entropy, entropy_bits / 8, hash);
    for (size_t i = 0; i < checksum_len; i++)
        if (bits[entropy_bits + i] != (hash[0] & 128 >> i ? 1 : 0))
            return 0;
    return entropy_bits / 8;
}

/* any text as seed words */
static void check_mnemonic(const char* str)
{
    uint8_t entropy[BTC_MNEMONIC_MAX_ENTROPY], expected_entropy[BTC_MNEMONIC_MAX_ENTROPY] = {0};
    char words[513], expected_mnemonic[513] = "", mnemonic[BTC_MNEMONIC_MAX_SIZE];
    size_t indexes[24], count = 0, unknown = 0, unknown_word = 99, entropy_len = 99, expected_len = 0;
    btc_error expected = BTC_OK;

    strcpy(words, str);
    for (char* c = words; *c; c++) {
        static const char upper[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        const char* pos = strchr(upper, *c);
        if (pos)
            *c = "abcdefghijklmnopqrstuvwxyz"[pos - upper];
    }
    for (char* word = strtok(words, " \t\r\n"); word && !expected; word = strtok(NULL, " \t\r\n")) {
        const size_t index = find_mnemonic_word(word);
        if (count == 24) {
            expected = BTC_ERR_INVALID_DATA;
        } else if (index == 2048) {
            expected = BTC_ERR_UNKNOWN_WORD;
            unknown = count + 1;
        } else {
            indexes[count++] = index;
            if (count > 1)
                strcat(expected_mnemonic, " ");
            strcat(expected_mnemonic, word);
        }
    }
    if (!expected && count != 12 && count != 15 && count != 18 && count != 21 && count != 24)
        expected = BTC_ERR_INVALID_DATA;
    if (!expected && (expected_len = mnemonic_entropy(indexes, count, expected_entropy)) == 0) {
        expected = BTC_ERR_WRONG_CHECKSUM;
        memset(expected_entropy, 0, sizeof(expected_entropy));
    }

    FUZZ_CHECK(btc_mnemonic_check(str, &unknown_word) == expected);
    FUZZ_CHECK(unknown_word == unknown);
    FUZZ_CHECK(btc_mnemonic_to_entropy(str, entropy, &entropy_len) == expected);
    FUZZ_CHECK(entropy_len == expected_len && memcmp(entropy, expected_entropy, sizeof(entropy)) == 0);
    if (!expected) {
        FUZZ_CHECK(btc_mnemonic_from_entropy(entropy, entropy_len, mnemonic, sizeof(mnemonic)) == BTC_OK);
        FUZZ_CHECK(strcmp(mnemonic, expected_mnemonic) == 0);
    }
    if (!expected && str[0] == '\t') { /* rarely, because it takes much longer than everything else */
        uint8_t seed[BTC_MNEMONIC_SEED_SIZE], expected_seed[BTC_MNEMONIC_SEED_SIZE];
        FUZZ_CHECK(btc_pbkdf2_hmac_sha512((const uint8_t*)expected_mnemonic, strlen(expected_mnemonic), (const uint8_t*)"mnemonic", 8, 2048, expected_seed, sizeof(expected_seed)));
        FUZZ_CHECK(btc_mnemonic_to_seed(str, NULL, seed) == BTC_OK && memcmp(seed, expected_seed, sizeof(seed)) == 0);
    }
}

/* Random data to seed words and back, and to the seed. The first byte is the length of the passphrase, which is behind the random data.
   The seed takes much longer than everything else, so there is only one without a passphrase or with a short one */
static void check_entropy(const uint8_t* data, size_t size)
{
    char mnemonic[BTC_MNEMONIC_MAX_SIZE], passphrase[8] = "", salt[16];
    uint8_t entropy[BTC_MNEMONIC_MAX_ENTROPY], seed[BTC_MNEMONIC_SEED_SIZE], expected[BTC_MNEMONIC_SEED_SIZE] = {0};
    size_t indexes[24], count = 0, entropy_len;
    if (size < 1)
        return;
    const size_t passphrase_len = *data++;
    size--;
    const bool with_seed = passphrase_len < sizeof(passphrase) && passphrase_len <= size;
    if (with_seed) {
        size -= passphrase_len;
        memcpy(passphrase, data + size, passphrase_len);
    }

    const bool valid = size == 16 || size == 20 || size == 24 || size == 28 || size == 32;
    FUZZ_CHECK(btc_mnemonic_from_entropy(data, size, mnemonic, sizeof(mnemonic)) == (valid ? BTC_OK : BTC_ERR_INVALID_ARGUMENT));
    FUZZ_CHECK((mnemonic[0] != 0) == valid);
    if (!valid)
        return;
    FUZZ_CHECK(btc_mnemonic_to_entropy(mnemonic, entropy, &entropy_len) == BTC_OK);
    FUZZ_CHECK(entropy_len == size && memcmp(entropy, data, size) == 0);

    char words[BTC_MNEMONIC_MAX_SIZE];
    strcpy(words, mnemonic);
    for (char* word = strtok(words, " "); word; word = strtok(NULL, " ")) {
        const size_t index = find_mnemonic_word(word);
        FUZZ_CHECK(index < 2048 && count < 24);
        indexes[count++] = index;
    }
    FUZZ_CHECK(count == size / 4 * 3 && mnemonic_entropy(indexes, count, entropy) == size && memcmp(entropy, data, size) == 0);

    if (!with_seed)
        return;
    bool printable = true;
    for (const char* c = passphrase; *c; c++)
        printable = printable && strchr(" !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~", *c);
    if (printable) {
        strcpy(salt, "mnemonic");
        strcat(salt, passphrase);
        FUZZ_CHECK(btc_pbkdf2_hmac_sha512((const uint8_t*)mnemonic, strlen(mnemonic), (const uint8_t*)salt, strlen(salt), 2048, expected, sizeof(expected)));
    }
    FUZZ_CHECK(btc_mnemonic_to_seed(mnemonic, passphrase, seed) == (printable ? BTC_OK : BTC_ERR_INVALID_PASSWORD));
    FUZZ_CHECK(memcmp(seed, expected, sizeof(seed)) == 0);
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    FUZZ_CHECK(btc_ecc_start());
    init_mnemonic_words();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    char str[513];
    if (size < 1 || size > sizeof(str))
        return 0;
    const uint8_t test = *data++;
    size--;
    memcpy(str, data, size);
    str[size] = 0;

    switch (test) {
    case 0: check_key_string(str); break;
    case 1: check_key_payload(data, size); break;
    case 2: check_keypath(str); break;
    case 3: check_derive(data, size); break;
    case 4: check_pubkey(data, size); break;
    case 5: check_sign(data, size); break;
    case 6: check_der(data, size); break;
    case 7: check_recover(data, size); break;
    case 8: check_taproot(data, size); break;
    case 9: check_message(data, size); break;
    case 10: check_message_signature(data, size); break;
    case 11: check_mnemonic(str); break;
    case 12: check_entropy(data, size); break;
    }
    return 0;
}
