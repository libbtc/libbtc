/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The operations of bench_btc.c with libwally-core, to compare the two. Not a
   part of the normal build, doc/benchmarks.md explains how to compile it.

   The operations have to do the same work, and the APIs are not the same:
   - Signing results in a compact signature, verification needs one. DER is
     one more function call. ecdsa_sign and ecdsa_verify include it, because
     the functions of libbtc work with DER.
   - bip32_*_child: libwally calculates the hash160 of the child, libbtc the
     one of the parent. That is one hash160 for each level in both cases.
   - sign_tx: btc_tx_sign_input only gets the private key, so the calculation
     of the public key is included here as well.

   One difference stays in sign_tx_taproot: libbtc compares the key with the
   spent output and gets new random numbers from the system for each signature.
   With libwally both are up to the application, and not included here. */

#include <wally_address.h>
#include <wally_bip32.h>
#include <wally_core.h>
#include <wally_crypto.h>
#include <wally_map.h>
#include <wally_script.h>
#include <wally_transaction.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench.h"
#include "bench_data.h"

/* ---- hashes ---- */

typedef struct {
    const uint8_t* data;
    size_t len;
    uint8_t out[64];
} hash_data;

static int do_sha256(void* p)
{
    hash_data* d = p;
    return wally_sha256(d->data, d->len, d->out, SHA256_LEN) == WALLY_OK;
}

static int do_sha256d(void* p)
{
    hash_data* d = p;
    return wally_sha256d(d->data, d->len, d->out, SHA256_LEN) == WALLY_OK;
}

static int do_sha512(void* p)
{
    hash_data* d = p;
    return wally_sha512(d->data, d->len, d->out, SHA512_LEN) == WALLY_OK;
}

static int do_ripemd160(void* p)
{
    hash_data* d = p;
    return wally_ripemd160(d->data, d->len, d->out, RIPEMD160_LEN) == WALLY_OK;
}

static int do_hmac_sha512(void* p)
{
    hash_data* d = p;
    return wally_hmac_sha512(bench_msghash, sizeof(bench_msghash), d->data, d->len, d->out, HMAC_SHA512_LEN) == WALLY_OK;
}

static int do_hash160(void* p)
{
    hash_data* d = p;
    return wally_hash160(d->data, d->len, d->out, HASH160_LEN) == WALLY_OK;
}

static void bench_hashes(void)
{
    uint8_t* data = bench_malloc(BENCH_1MB);
    memset(data, 0x5a, BENCH_1MB);
    hash_data large = {data, BENCH_1MB, {0}};
    hash_data header = {data, 80, {0}};
    hash_data key = {bench_pubkey, sizeof(bench_pubkey), {0}};
    hash_data ckd = {data, 37, {0}};
    hash_data digest = {data, 32, {0}};

    bench_run("sha256_1mb", do_sha256, &large, large.len);
    bench_run("sha256d_80b", do_sha256d, &header, 0);
    bench_run("sha512_1mb", do_sha512, &large, large.len);
    bench_run("hmac_sha512_37b", do_hmac_sha512, &ckd, 0);
    bench_run("ripemd160_32b", do_ripemd160, &digest, 0);
    bench_run("hash160_33b", do_hash160, &key, 0);
    bench_free(data);
}

/* ---- ECDSA ---- */

typedef struct {
    uint8_t der[EC_SIGNATURE_DER_MAX_LEN];
    size_t derlen;
    uint8_t recoverable[EC_SIGNATURE_RECOVERABLE_LEN];
} sig_data;

static int do_pubkey_create(void* p)
{
    uint8_t pubkey[33];
    (void)p;
    return wally_ec_public_key_from_private_key(bench_privkey, 32, pubkey, sizeof(pubkey)) == WALLY_OK &&
           !memcmp(pubkey, bench_pubkey, sizeof(pubkey));
}

static int do_sign(void* p)
{
    sig_data* d = p;
    uint8_t sig[EC_SIGNATURE_LEN];
    return wally_ec_sig_from_bytes(bench_privkey, 32, bench_msghash, 32, EC_FLAG_ECDSA, sig, sizeof(sig)) == WALLY_OK &&
           wally_ec_sig_to_der(sig, sizeof(sig), d->der, sizeof(d->der), &d->derlen) == WALLY_OK;
}

static int do_verify(void* p)
{
    sig_data* d = p;
    uint8_t sig[EC_SIGNATURE_LEN];
    return wally_ec_sig_from_der(d->der, d->derlen, sig, sizeof(sig)) == WALLY_OK &&
           wally_ec_sig_verify(bench_pubkey, 33, bench_msghash, 32, EC_FLAG_ECDSA, sig, sizeof(sig)) == WALLY_OK;
}

static int do_sign_recoverable(void* p)
{
    sig_data* d = p;
    return wally_ec_sig_from_bytes(bench_privkey, 32, bench_msghash, 32, EC_FLAG_ECDSA | EC_FLAG_RECOVERABLE,
                                   d->recoverable, sizeof(d->recoverable)) == WALLY_OK;
}

static int do_recover(void* p)
{
    sig_data* d = p;
    uint8_t pubkey[33];
    return wally_ec_sig_to_public_key(bench_msghash, 32, d->recoverable, sizeof(d->recoverable), pubkey, sizeof(pubkey)) == WALLY_OK &&
           !memcmp(pubkey, bench_pubkey, sizeof(pubkey));
}

static void bench_ecdsa(void)
{
    sig_data d;
    bench_check(do_sign(&d) && do_sign_recoverable(&d), "signing failed");
    bench_run("pubkey_create", do_pubkey_create, NULL, 0);
    bench_run("ecdsa_sign", do_sign, &d, 0);
    bench_run("ecdsa_verify", do_verify, &d, 0);
    bench_run("ecdsa_sign_recoverable", do_sign_recoverable, &d, 0);
    bench_run("ecdsa_recover", do_recover, &d, 0);
}

/* ---- Schnorr signatures ---- */

/* like in libbtc, this includes verifying the new signature */
static int do_schnorr_sign(void* p)
{
    return wally_ec_sig_from_bytes_aux(bench_privkey, 32, bench_msghash, 32, bench_aux_rand, 32, EC_FLAG_SCHNORR,
                                       p, EC_SIGNATURE_LEN) == WALLY_OK;
}

static int do_schnorr_verify(void* p)
{
    return wally_ec_sig_verify(bench_pubkey + 1, 32, bench_msghash, 32, EC_FLAG_SCHNORR, p, EC_SIGNATURE_LEN) == WALLY_OK;
}

static void bench_schnorr(void)
{
    uint8_t sig[EC_SIGNATURE_LEN];
    bench_check(do_schnorr_sign(sig), "signing failed");
    bench_run("schnorr_sign", do_schnorr_sign, sig, 0);
    bench_run("schnorr_verify", do_schnorr_verify, sig, 0);
}

/* ---- BIP32 ---- */

static int do_bip32_seed(void* p)
{
    struct ext_key key;
    (void)p;
    return bip32_key_from_seed(bench_seed, sizeof(bench_seed), BIP32_VER_MAIN_PRIVATE, 0, &key) == WALLY_OK;
}

static int do_bip32_private_child(void* p)
{
    struct ext_key key;
    return bip32_key_from_parent(p, 1, BIP32_FLAG_KEY_PRIVATE, &key) == WALLY_OK;
}

static int do_bip32_public_child(void* p)
{
    struct ext_key key;
    return bip32_key_from_parent(p, 1, BIP32_FLAG_KEY_PUBLIC, &key) == WALLY_OK;
}

static int do_bip32_path(void* p)
{
    struct ext_key key;
    return bip32_key_from_parent_path_str(p, "m/84'/0'/0'/0/0", 0, BIP32_FLAG_KEY_PRIVATE, &key) == WALLY_OK;
}

static int do_xpub_encode(void* p)
{
    char* str = NULL;
    int ret = bip32_key_to_base58(p, BIP32_FLAG_KEY_PUBLIC, &str) == WALLY_OK && !strcmp(str, bench_xpub);
    wally_free_string(str);
    return ret;
}

static int do_xpub_decode(void* p)
{
    struct ext_key key;
    (void)p;
    return bip32_key_from_base58(bench_xpub, &key) == WALLY_OK;
}

static void bench_bip32(void)
{
    struct ext_key master, master_pub;
    bench_check(bip32_key_from_seed(bench_seed, sizeof(bench_seed), BIP32_VER_MAIN_PRIVATE, 0, &master) == WALLY_OK &&
                    bip32_key_from_base58(bench_xpub, &master_pub) == WALLY_OK,
                "BIP32 seed failed");
    bench_run("bip32_from_seed", do_bip32_seed, NULL, 0);
    bench_run("bip32_private_child", do_bip32_private_child, &master, 0);
    /* with a private parent, libwally would derive the private child first */
    bench_run("bip32_public_child", do_bip32_public_child, &master_pub, 0);
    bench_run("bip32_path_5_levels", do_bip32_path, &master, 0);
    bench_run("xpub_encode", do_xpub_encode, &master, 0);
    bench_run("xpub_decode", do_xpub_decode, NULL, 0);
}

/* ---- addresses ---- */

static int do_p2pkh_encode(void* p)
{
    uint8_t data[21];
    char* addr = NULL;
    (void)p;
    data[0] = WALLY_ADDRESS_VERSION_P2PKH_MAINNET;
    memcpy(data + 1, bench_hash160, 20);
    int ret = wally_base58_from_bytes(data, sizeof(data), BASE58_FLAG_CHECKSUM, &addr) == WALLY_OK && !strcmp(addr, bench_p2pkh);
    wally_free_string(addr);
    return ret;
}

static int do_p2pkh_decode(void* p)
{
    uint8_t data[25];
    size_t len = 0;
    (void)p;
    return wally_base58_to_bytes(bench_p2pkh, BASE58_FLAG_CHECKSUM, data, sizeof(data), &len) == WALLY_OK &&
           len == 21 && !memcmp(data + 1, bench_hash160, 20);
}

static int do_p2wpkh_encode(void* p)
{
    uint8_t program[22] = {0, 20};
    char* addr = NULL;
    (void)p;
    memcpy(program + 2, bench_hash160, 20);
    int ret = wally_addr_segwit_from_bytes(program, sizeof(program), "bc", 0, &addr) == WALLY_OK && !strcmp(addr, bench_p2wpkh);
    wally_free_string(addr);
    return ret;
}

static int do_p2wpkh_decode(void* p)
{
    uint8_t script[WALLY_SEGWIT_ADDRESS_PUBKEY_MAX_LEN];
    size_t len = 0;
    (void)p;
    return wally_addr_segwit_to_bytes(bench_p2wpkh, "bc", 0, script, sizeof(script), &len) == WALLY_OK &&
           len == 22 && !memcmp(script + 2, bench_hash160, 20);
}

/* from the public key, so it includes the tweak */
static int do_p2tr_address(void* p)
{
    uint8_t script[WALLY_SCRIPTPUBKEY_P2TR_LEN];
    size_t len = 0;
    char* addr = NULL;
    (void)p;
    int ret = wally_scriptpubkey_p2tr_from_bytes(bench_pubkey, sizeof(bench_pubkey), 0, script, sizeof(script), &len) == WALLY_OK &&
              wally_addr_segwit_from_bytes(script, len, "bc", 0, &addr) == WALLY_OK && !strcmp(addr, bench_p2tr);
    wally_free_string(addr);
    return ret;
}

static int do_wif_decode(void* p)
{
    uint8_t key[32];
    (void)p;
    return wally_wif_to_bytes(bench_wif, WALLY_ADDRESS_VERSION_WIF_MAINNET, WALLY_WIF_FLAG_COMPRESSED, key, sizeof(key)) == WALLY_OK &&
           key[31] == 1;
}

static void bench_addresses(void)
{
    bench_run("p2pkh_encode", do_p2pkh_encode, NULL, 0);
    bench_run("p2pkh_decode", do_p2pkh_decode, NULL, 0);
    bench_run("p2wpkh_encode", do_p2wpkh_encode, NULL, 0);
    bench_run("p2wpkh_decode", do_p2wpkh_decode, NULL, 0);
    bench_run("p2tr_address", do_p2tr_address, NULL, 0);
    bench_run("wif_decode", do_wif_decode, NULL, 0);
}

/* ---- scripts ---- */

typedef struct {
    uint8_t script[128];
    size_t len;
    size_t type;
} script_data;

static int do_classify(void* p)
{
    script_data* d = p;
    size_t type = 0;
    return wally_scriptpubkey_get_type(d->script, d->len, &type) == WALLY_OK && type == d->type;
}

static size_t make_scripts(script_data* p2pkh, script_data* p2wpkh, script_data* multisig, const uint8_t* hash160)
{
    uint8_t* s = p2pkh->script;
    *s++ = OP_DUP;
    *s++ = OP_HASH160;
    *s++ = 20;
    s = bench_put(s, hash160, 20);
    *s++ = OP_EQUALVERIFY;
    *s++ = OP_CHECKSIG;
    p2pkh->len = (size_t)(s - p2pkh->script);
    p2pkh->type = WALLY_SCRIPT_TYPE_P2PKH;

    s = p2wpkh->script;
    *s++ = 0;
    *s++ = 20;
    s = bench_put(s, hash160, 20);
    p2wpkh->len = (size_t)(s - p2wpkh->script);
    p2wpkh->type = WALLY_SCRIPT_TYPE_P2WPKH;

    s = multisig->script;
    *s++ = OP_2;
    for (int i = 0; i < 3; i++) {
        *s++ = sizeof(bench_pubkey);
        s = bench_put(s, bench_pubkey, sizeof(bench_pubkey));
    }
    *s++ = OP_3;
    *s++ = OP_CHECKMULTISIG;
    multisig->len = (size_t)(s - multisig->script);
    multisig->type = WALLY_SCRIPT_TYPE_MULTISIG;
    return multisig->len;
}

static void bench_scripts(void)
{
    script_data p2pkh, p2wpkh, multisig;
    make_scripts(&p2pkh, &p2wpkh, &multisig, bench_hash160);
    bench_run("classify_p2pkh", do_classify, &p2pkh, 0);
    bench_run("classify_p2wpkh", do_classify, &p2wpkh, 0);
    bench_run("classify_2of3_multisig", do_classify, &multisig, 0);
}

/* ---- transactions ---- */

typedef struct {
    uint8_t* raw;
    size_t rawlen;
    struct wally_tx* tx;
    unsigned int inputs;
    script_data* script; /* P2PKH script, also the script code of P2WPKH */
    int segwit;
    int taproot;
    /* for the functions with a cache */
    struct wally_map* spent_scripts;
    struct wally_map* spent_values;
    struct wally_map* cache;
} tx_data;

static int do_tx_parse(void* p)
{
    tx_data* d = p;
    struct wally_tx* tx = NULL;
    int ret = wally_tx_from_bytes(d->raw, d->rawlen, 0, &tx) == WALLY_OK;
    wally_tx_free(tx);
    return ret;
}

static int do_tx_serialize(void* p)
{
    tx_data* d = p;
    size_t size = 0, written = 0;
    if (wally_tx_get_length(d->tx, WALLY_TX_FLAG_USE_WITNESS, &size) != WALLY_OK)
        return 0;
    uint8_t* out = bench_malloc(size);
    int ret = wally_tx_to_bytes(d->tx, WALLY_TX_FLAG_USE_WITNESS, out, size, &written) == WALLY_OK &&
              written == d->rawlen && !memcmp(out, d->raw, d->rawlen);
    bench_free(out);
    return ret;
}

static int do_txid(void* p)
{
    tx_data* d = p;
    uint8_t hash[32];
    return wally_tx_get_txid(d->tx, hash, sizeof(hash)) == WALLY_OK;
}

static int sighash(const struct wally_tx* tx, const tx_data* d, size_t input, uint8_t* hash)
{
    return wally_tx_get_btc_signature_hash(tx, input, d->script->script, d->script->len, d->segwit ? 1000000 : 0,
                                           WALLY_SIGHASH_ALL, d->segwit ? WALLY_TX_FLAG_USE_WITNESS : 0, hash, 32) == WALLY_OK;
}

static int do_sighash(void* p)
{
    tx_data* d = p;
    uint8_t hash[32];
    return sighash(d->tx, d, d->inputs - 1, hash);
}

/* signs a whole transaction, starting with the serialized one */
static int do_sign_tx(void* p)
{
    tx_data* d = p;
    struct wally_tx* tx = NULL;
    int ret = wally_tx_from_bytes(d->raw, d->rawlen, 0, &tx) == WALLY_OK;
    for (unsigned int i = 0; ret && i < d->inputs; i++) {
        uint8_t hash[32], sig[EC_SIGNATURE_LEN], pubkey[33];
        /* btc_tx_sign_input gets only the private key as well */
        ret = wally_ec_public_key_from_private_key(bench_privkey, 32, pubkey, sizeof(pubkey)) == WALLY_OK &&
              sighash(tx, d, i, hash) &&
              wally_ec_sig_from_bytes(bench_privkey, 32, hash, 32, EC_FLAG_ECDSA, sig, sizeof(sig)) == WALLY_OK;
        if (ret && d->segwit) {
            struct wally_tx_witness_stack* witness = NULL;
            ret = wally_witness_p2wpkh_from_sig(pubkey, sizeof(pubkey), sig, sizeof(sig), WALLY_SIGHASH_ALL, &witness) == WALLY_OK &&
                  wally_tx_set_input_witness(tx, i, witness) == WALLY_OK;
            wally_tx_witness_stack_free(witness);
        } else if (ret) {
            uint8_t script[WALLY_SCRIPTSIG_P2PKH_MAX_LEN];
            size_t len = 0;
            ret = wally_scriptsig_p2pkh_from_sig(pubkey, sizeof(pubkey), sig, sizeof(sig), WALLY_SIGHASH_ALL, script, sizeof(script), &len) == WALLY_OK &&
                  wally_tx_set_input_script(tx, i, script, len) == WALLY_OK;
        }
    }
    wally_tx_free(tx);
    return ret;
}

static int sighash_cached(const struct wally_tx* tx, const tx_data* d, size_t input, struct wally_map* cache, uint8_t* hash)
{
    return wally_tx_get_input_signature_hash(tx, input, d->spent_scripts, NULL, d->spent_values,
                                             d->taproot ? NULL : d->script->script, d->taproot ? 0 : d->script->len,
                                             0, WALLY_NO_CODESEPARATOR, NULL, 0, NULL, 0,
                                             d->taproot ? WALLY_SIGHASH_DEFAULT : WALLY_SIGHASH_ALL,
                                             d->taproot ? WALLY_SIGTYPE_SW_V1 : WALLY_SIGTYPE_SW_V0, cache, hash, 32) == WALLY_OK;
}

/* the hash for one more input, after the cache was filled */
static int do_sighash_taproot(void* p)
{
    tx_data* d = p;
    uint8_t hash[32];
    return sighash_cached(d->tx, d, d->inputs - 1, d->cache, hash);
}

/* the same as do_sign_tx, but with the spent outputs and one cache for all inputs */
static int do_sign_tx_cached(void* p)
{
    tx_data* d = p;
    struct wally_tx* tx = NULL;
    struct wally_map* cache = NULL;
    int ret = wally_tx_from_bytes(d->raw, d->rawlen, 0, &tx) == WALLY_OK && wally_map_init_alloc(16, NULL, &cache) == WALLY_OK;
    for (unsigned int i = 0; ret && i < d->inputs; i++) {
        uint8_t hash[32], sig[EC_SIGNATURE_LEN], pubkey[33], tweaked[32];
        struct wally_tx_witness_stack* witness = NULL;
        ret = sighash_cached(tx, d, i, cache, hash);
        if (ret && d->taproot) {
            ret = wally_ec_private_key_bip341_tweak(bench_privkey, 32, NULL, 0, 0, tweaked, sizeof(tweaked)) == WALLY_OK &&
                  wally_ec_sig_from_bytes_aux(tweaked, 32, hash, 32, bench_aux_rand, 32, EC_FLAG_SCHNORR, sig, sizeof(sig)) == WALLY_OK &&
                  wally_witness_p2tr_from_sig(sig, sizeof(sig), &witness) == WALLY_OK;
        } else if (ret) {
            ret = wally_ec_public_key_from_private_key(bench_privkey, 32, pubkey, sizeof(pubkey)) == WALLY_OK &&
                  wally_ec_sig_from_bytes(bench_privkey, 32, hash, 32, EC_FLAG_ECDSA, sig, sizeof(sig)) == WALLY_OK &&
                  wally_witness_p2wpkh_from_sig(pubkey, sizeof(pubkey), sig, sizeof(sig), WALLY_SIGHASH_ALL, &witness) == WALLY_OK;
        }
        ret = ret && wally_tx_set_input_witness(tx, i, witness) == WALLY_OK;
        wally_tx_witness_stack_free(witness);
    }
    wally_map_free(cache);
    wally_tx_free(tx);
    return ret;
}

static void bench_transactions_cached(tx_data* d, const script_data* p2wpkh)
{
    static const unsigned int sizes[] = {1, 10, 100, 1000};
    static const uint64_t value = 1000000;
    char name[64];
    uint8_t p2tr[WALLY_SCRIPTPUBKEY_P2TR_LEN];
    uint8_t hash[32];
    size_t len = 0;
    bench_check(wally_scriptpubkey_p2tr_from_bytes(bench_pubkey, sizeof(bench_pubkey), 0, p2tr, sizeof(p2tr), &len) == WALLY_OK, "P2TR script failed");

    for (d->taproot = 0; d->taproot <= 1; d->taproot++) {
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
            d->inputs = sizes[i];
            d->rawlen = bench_make_tx(d->raw, d->inputs, 2, 0);
            int ok = wally_tx_from_bytes(d->raw, d->rawlen, 0, &d->tx) == WALLY_OK &&
                     wally_map_init_alloc(d->inputs, NULL, &d->spent_scripts) == WALLY_OK &&
                     wally_map_init_alloc(d->inputs, NULL, &d->spent_values) == WALLY_OK &&
                     wally_map_init_alloc(16, NULL, &d->cache) == WALLY_OK;
            for (unsigned int j = 0; ok && j < d->inputs; j++) {
                ok = wally_map_add_integer(d->spent_scripts, j, d->taproot ? p2tr : p2wpkh->script, d->taproot ? len : p2wpkh->len) == WALLY_OK &&
                     wally_map_add_integer(d->spent_values, j, (const uint8_t*)&value, sizeof(value)) == WALLY_OK;
            }
            bench_check(ok && sighash_cached(d->tx, d, 0, d->cache, hash), "preparing the transaction failed");
            if (d->taproot) {
                snprintf(name, sizeof(name), "sighash_taproot_%uin", d->inputs);
                bench_run(name, do_sighash_taproot, d, 0);
            }
            if (d->inputs <= 100) {
                snprintf(name, sizeof(name), "sign_tx_%s_%uin", d->taproot ? "taproot" : "segwit_cached", d->inputs);
                bench_run(name, do_sign_tx_cached, d, 0);
            }
            wally_map_free(d->cache);
            wally_map_free(d->spent_values);
            wally_map_free(d->spent_scripts);
            wally_tx_free(d->tx);
        }
    }
}

static void bench_transactions(void)
{
    static const unsigned int sizes[] = {1, 10, 100, 1000};
    char name[64];
    uint8_t hash160[20];
    script_data p2pkh, p2wpkh, multisig;
    bench_check(wally_hash160(bench_pubkey, sizeof(bench_pubkey), hash160, sizeof(hash160)) == WALLY_OK, "hash160 failed");
    make_scripts(&p2pkh, &p2wpkh, &multisig, hash160);

    tx_data d;
    memset(&d, 0, sizeof(d));
    d.raw = bench_malloc(BENCH_TX_SIZE(1000, 2));
    d.script = &p2pkh;

    d.inputs = 2;
    d.rawlen = bench_make_tx(d.raw, d.inputs, 2, 1);
    bench_check(wally_tx_from_bytes(d.raw, d.rawlen, 0, &d.tx) == WALLY_OK, "parsing the transaction failed");
    bench_run("tx_parse_2in_2out", do_tx_parse, &d, d.rawlen);
    bench_run("tx_serialize_2in_2out", do_tx_serialize, &d, d.rawlen);
    bench_run("txid_2in_2out", do_txid, &d, 0);
    wally_tx_free(d.tx);

    for (d.segwit = 0; d.segwit <= 1; d.segwit++) {
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
            d.inputs = sizes[i];
            d.rawlen = bench_make_tx(d.raw, d.inputs, 2, 0);
            bench_check(wally_tx_from_bytes(d.raw, d.rawlen, 0, &d.tx) == WALLY_OK, "parsing the transaction failed");
            snprintf(name, sizeof(name), "sighash_%s_%uin", d.segwit ? "segwit" : "legacy", d.inputs);
            bench_run(name, do_sighash, &d, 0);
            if (d.inputs <= 100) {
                snprintf(name, sizeof(name), "sign_tx_%s_%uin", d.segwit ? "segwit" : "legacy", d.inputs);
                bench_run(name, do_sign_tx, &d, 0);
            }
            wally_tx_free(d.tx);
        }
    }
    bench_transactions_cached(&d, &p2wpkh);
    bench_free(d.raw);
}

int main(int argc, char* argv[])
{
    static const uint8_t entropy[WALLY_SECP_RANDOMIZE_LEN] = {1}; /* blinding doesn't change the speed */
    struct wally_operations ops;

    bench_init(argc, argv, "libwally-core");
    bench_check(wally_init(0) == WALLY_OK, "wally_init failed");
    memset(&ops, 0, sizeof(ops));
    ops.struct_size = sizeof(ops);
    bench_check(wally_get_operations(&ops) == WALLY_OK, "wally_get_operations failed");
    ops.malloc_fn = bench_malloc;
    ops.free_fn = bench_free;
    bench_check(wally_set_operations(&ops) == WALLY_OK, "wally_set_operations failed");
    bench_check(wally_secp_randomize(entropy, sizeof(entropy)) == WALLY_OK, "wally_secp_randomize failed");

    bench_hashes();
    bench_ecdsa();
    bench_schnorr();
    bench_bip32();
    bench_addresses();
    bench_scripts();
    bench_transactions();

    wally_cleanup(0);
    return bench_finish();
}
