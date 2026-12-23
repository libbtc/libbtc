/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Benchmarks of the core library. bench_wally.c has the same operations for
   libwally-core, keep the names and the data the same. */

#include <btc/base58.h>
#include <btc/bip32.h>
#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/hash.h>
#include <btc/hmac.h>
#include <btc/memory.h>
#include <btc/ripemd160.h>
#include <btc/script.h>
#include <btc/segwit_addr.h>
#include <btc/sha2.h>
#include <btc/taproot.h>
#include <btc/tx.h>

#include <stdio.h>
#include <string.h>

#include "bench.h"
#include "bench_data.h"

static const btc_chainparams* chain = &btc_chainparams_main;
static const btc_mem_mapper mem_mapper = {bench_malloc, bench_calloc, bench_realloc, bench_free};

/* ---- hashes ---- */

typedef struct {
    const uint8_t* data;
    size_t len;
    uint8_t out[64];
} hash_data;

static int do_sha256(void* p)
{
    hash_data* d = p;
    btc_sha256_raw(d->data, d->len, d->out);
    return 1;
}

static int do_sha256d(void* p)
{
    hash_data* d = p;
    btc_hash(d->data, d->len, d->out);
    return 1;
}

static int do_sha512(void* p)
{
    hash_data* d = p;
    btc_sha512_raw(d->data, d->len, d->out);
    return 1;
}

static int do_ripemd160(void* p)
{
    hash_data* d = p;
    btc_ripemd160(d->data, (uint32_t)d->len, d->out);
    return 1;
}

static int do_hmac_sha512(void* p)
{
    hash_data* d = p;
    btc_hmac_sha512(bench_msghash, sizeof(bench_msghash), d->data, d->len, d->out);
    return 1;
}

static int do_hash160(void* p)
{
    hash_data* d = p;
    uint8_t sha[32];
    btc_sha256_raw(d->data, d->len, sha);
    btc_ripemd160(sha, sizeof(sha), d->out);
    return 1;
}

static void bench_hashes(void)
{
    uint8_t* data = btc_malloc(BENCH_1MB);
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
    btc_free(data);
}

/* ---- ECDSA ---- */

typedef struct {
    uint8_t der[74];
    size_t derlen;
    uint8_t compact[64];
    int recid;
} sig_data;

static int do_ecc_start(void* p)
{
    (void)p;
    btc_ecc_stop();
    return btc_ecc_start();
}

static int do_pubkey_create(void* p)
{
    uint8_t pubkey[33];
    size_t len = sizeof(pubkey);
    (void)p;
    return btc_ecc_get_pubkey(bench_privkey, pubkey, &len, true) && !memcmp(pubkey, bench_pubkey, sizeof(pubkey));
}

static int do_sign(void* p)
{
    sig_data* d = p;
    d->derlen = sizeof(d->der);
    return btc_ecc_sign(bench_privkey, bench_msghash, d->der, &d->derlen);
}

static int do_verify(void* p)
{
    sig_data* d = p;
    return btc_ecc_verify_sig(bench_pubkey, true, bench_msghash, d->der, d->derlen);
}

static int do_sign_recoverable(void* p)
{
    sig_data* d = p;
    size_t len = sizeof(d->compact);
    return btc_ecc_sign_compact_recoverable(bench_privkey, bench_msghash, d->compact, &len, &d->recid);
}

static int do_recover(void* p)
{
    sig_data* d = p;
    uint8_t pubkey[33];
    size_t len = sizeof(pubkey);
    return btc_ecc_recover_pubkey(d->compact, bench_msghash, d->recid, pubkey, &len) &&
           !memcmp(pubkey, bench_pubkey, sizeof(pubkey));
}

static void bench_ecdsa(void)
{
    sig_data d;
    bench_check(do_sign(&d) && do_sign_recoverable(&d), "signing failed");
    bench_run("ecc_start", do_ecc_start, NULL, 0);
    bench_run("pubkey_create", do_pubkey_create, NULL, 0);
    bench_run("ecdsa_sign", do_sign, &d, 0);
    bench_run("ecdsa_verify", do_verify, &d, 0);
    bench_run("ecdsa_sign_recoverable", do_sign_recoverable, &d, 0);
    bench_run("ecdsa_recover", do_recover, &d, 0);
}

/* ---- Schnorr signatures ---- */

/* this includes verifying the new signature */
static int do_schnorr_sign(void* p)
{
    return btc_ecc_schnorr_sign(bench_privkey, bench_msghash, bench_aux_rand, p);
}

static int do_schnorr_verify(void* p)
{
    return btc_ecc_schnorr_verify(bench_pubkey + 1, bench_msghash, p);
}

static void bench_schnorr(void)
{
    uint8_t sig[64];
    bench_check(do_schnorr_sign(sig), "signing failed");
    bench_run("schnorr_sign", do_schnorr_sign, sig, 0);
    bench_run("schnorr_verify", do_schnorr_verify, sig, 0);
}

/* ---- BIP32 ---- */

static int do_bip32_seed(void* p)
{
    btc_hdnode node;
    (void)p;
    return btc_hdnode_from_seed(bench_seed, sizeof(bench_seed), &node);
}

static int do_bip32_private_child(void* p)
{
    btc_hdnode node = *(const btc_hdnode*)p;
    return btc_hdnode_private_ckd(&node, 1);
}

static int do_bip32_public_child(void* p)
{
    btc_hdnode node = *(const btc_hdnode*)p;
    return btc_hdnode_public_ckd(&node, 1);
}

static int do_bip32_path(void* p)
{
    const btc_hdnode* master = p;
    btc_hdnode node;
    return btc_hd_generate_key(&node, "m/84'/0'/0'/0/0", master->private_key, master->chain_code, false);
}

static int do_xpub_encode(void* p)
{
    char str[112];
    return btc_hdnode_serialize_public(p, chain, str, sizeof(str)) && !strcmp(str, bench_xpub);
}

static int do_xpub_decode(void* p)
{
    btc_hdnode node;
    (void)p;
    return btc_hdnode_deserialize(bench_xpub, chain, &node);
}

static void bench_bip32(void)
{
    btc_hdnode master;
    bench_check(btc_hdnode_from_seed(bench_seed, sizeof(bench_seed), &master), "BIP32 seed failed");
    bench_run("bip32_from_seed", do_bip32_seed, NULL, 0);
    bench_run("bip32_private_child", do_bip32_private_child, &master, 0);
    bench_run("bip32_public_child", do_bip32_public_child, &master, 0);
    bench_run("bip32_path_5_levels", do_bip32_path, &master, 0);
    bench_run("xpub_encode", do_xpub_encode, &master, 0);
    bench_run("xpub_decode", do_xpub_decode, NULL, 0);
}

/* ---- addresses ---- */

static int do_p2pkh_encode(void* p)
{
    char addr[BTC_ADDRESS_MAX_SIZE];
    (void)p;
    return btc_p2pkh_addr_from_hash160(bench_hash160, chain, addr, sizeof(addr)) && !strcmp(addr, bench_p2pkh);
}

static int do_p2pkh_decode(void* p)
{
    uint8_t data[128];
    (void)p;
    return btc_base58_decode_check(bench_p2pkh, data, sizeof(data)) == 25 && !memcmp(data + 1, bench_hash160, 20);
}

static int do_p2wpkh_encode(void* p)
{
    char addr[BTC_ADDRESS_MAX_SIZE];
    (void)p;
    return btc_p2wpkh_addr_from_hash160(bench_hash160, chain, addr) && !strcmp(addr, bench_p2wpkh);
}

static int do_p2wpkh_decode(void* p)
{
    uint8_t program[40];
    size_t len = 0;
    int version = -1;
    (void)p;
    return btc_segwit_addr_decode(&version, program, &len, chain->bech32_hrp, bench_p2wpkh) &&
           version == 0 && len == 20 && !memcmp(program, bench_hash160, 20);
}

/* from the public key, so it includes the tweak */
static int do_p2tr_address(void* p)
{
    char addr[BTC_ADDRESS_MAX_SIZE];
    return btc_pubkey_getaddr_p2tr(p, chain, addr) && !strcmp(addr, bench_p2tr);
}

static int do_wif_decode(void* p)
{
    btc_key key;
    (void)p;
    return btc_privkey_decode_wif(bench_wif, chain, &key) && key.privkey[31] == 1;
}

static btc_pubkey make_pubkey(void)
{
    btc_pubkey pubkey;
    btc_pubkey_init(&pubkey);
    pubkey.compressed = true;
    memcpy(pubkey.pubkey, bench_pubkey, sizeof(bench_pubkey));
    return pubkey;
}

static void bench_addresses(void)
{
    btc_pubkey pubkey = make_pubkey();
    bench_run("p2pkh_encode", do_p2pkh_encode, NULL, 0);
    bench_run("p2pkh_decode", do_p2pkh_decode, NULL, 0);
    bench_run("p2wpkh_encode", do_p2wpkh_encode, NULL, 0);
    bench_run("p2wpkh_decode", do_p2wpkh_decode, NULL, 0);
    bench_run("p2tr_address", do_p2tr_address, &pubkey, 0);
    bench_run("wif_decode", do_wif_decode, NULL, 0);
}

/* ---- scripts ---- */

typedef struct {
    cstring* script;
    enum btc_tx_out_type type;
} script_data;

static int do_classify(void* p)
{
    script_data* d = p;
    return btc_script_classify(d->script, NULL) == d->type;
}

static void bench_scripts(void)
{
    script_data p2pkh = {cstr_new_sz(25), BTC_TX_PUBKEYHASH};
    script_data p2wpkh = {cstr_new_sz(22), BTC_TX_WITNESS_V0_PUBKEYHASH};
    script_data multisig = {cstr_new_sz(105), BTC_TX_MULTISIG};
    btc_script_build_p2pkh(p2pkh.script, bench_hash160);
    btc_script_build_p2wpkh(p2wpkh.script, bench_hash160);
    btc_script_append_op(multisig.script, OP_2);
    for (int i = 0; i < 3; i++)
        btc_script_append_pushdata(multisig.script, bench_pubkey, sizeof(bench_pubkey));
    btc_script_append_op(multisig.script, OP_3);
    btc_script_append_op(multisig.script, OP_CHECKMULTISIG);

    bench_run("classify_p2pkh", do_classify, &p2pkh, 0);
    bench_run("classify_p2wpkh", do_classify, &p2wpkh, 0);
    bench_run("classify_2of3_multisig", do_classify, &multisig, 0);
    cstr_free(p2pkh.script, true);
    cstr_free(p2wpkh.script, true);
    cstr_free(multisig.script, true);
}

/* ---- transactions ---- */

typedef struct {
    uint8_t* raw;
    size_t rawlen;
    btc_tx* tx;
    unsigned int inputs;
    cstring* script; /* scriptPubKey (legacy) or script code (SegWit) */
    enum btc_sig_version sigversion;
    vector* spent_outputs;
    btc_tx_sighash_cache cache;
    btc_key key;
} tx_data;

static int do_tx_parse(void* p)
{
    tx_data* d = p;
    btc_tx* tx = btc_tx_new();
    size_t consumed = 0;
    int ret = btc_tx_deserialize(d->raw, d->rawlen, tx, &consumed, true) && consumed == d->rawlen;
    btc_tx_free(tx);
    return ret;
}

static int do_tx_serialize(void* p)
{
    tx_data* d = p;
    cstring* s = cstr_new_sz(1024);
    btc_tx_serialize(s, d->tx, true);
    int ret = s->len == d->rawlen && !memcmp(s->str, d->raw, d->rawlen);
    cstr_free(s, true);
    return ret;
}

static int do_txid(void* p)
{
    tx_data* d = p;
    uint256 hash;
    btc_tx_hash(d->tx, hash);
    return 1;
}

static int do_sighash(void* p)
{
    tx_data* d = p;
    uint256 hash;
    return btc_tx_sighash(d->tx, d->script, d->inputs - 1, SIGHASH_ALL, 1000000, d->sigversion, hash);
}

/* signs a whole transaction, starting with the serialized one */
static int do_sign_tx(void* p)
{
    tx_data* d = p;
    int ret = 1;
    btc_tx* tx = btc_tx_new();
    if (!btc_tx_deserialize(d->raw, d->rawlen, tx, NULL, true))
        ret = 0;
    for (unsigned int i = 0; ret && i < d->inputs; i++)
        ret = btc_tx_sign_input(tx, d->script, 1000000, &d->key, i, SIGHASH_ALL, NULL, NULL, NULL) == BTC_SIGN_OK;
    btc_tx_free(tx);
    return ret;
}

/* the hash for one more input, after the cache was filled */
static int do_sighash_taproot(void* p)
{
    tx_data* d = p;
    uint256 hash;
    return btc_tx_sighash_taproot(d->tx, d->spent_outputs, &d->cache, d->inputs - 1, SIGHASH_DEFAULT, hash);
}

/* the same as do_sign_tx, but with the spent outputs and one cache for all inputs */
static int do_sign_tx_cached(void* p)
{
    tx_data* d = p;
    btc_tx_sighash_cache cache;
    btc_tx* tx = btc_tx_new();
    int ret = btc_tx_deserialize(d->raw, d->rawlen, tx, NULL, true) &&
              btc_tx_sighash_cache_init(&cache, tx, d->spent_outputs);
    for (unsigned int i = 0; ret && i < d->inputs; i++)
        ret = btc_tx_sign_input_prevouts(tx, d->spent_outputs, &cache, i, &d->key, SIGHASH_DEFAULT) == BTC_SIGN_OK;
    btc_tx_free(tx);
    return ret;
}

static void free_output(void* output)
{
    btc_tx_out_free(output);
}

static vector* make_spent_outputs(const cstring* script, unsigned int count)
{
    vector* outputs = vector_new(count, free_output);
    for (unsigned int i = 0; i < count; i++) {
        btc_tx_out* out = btc_tx_out_new();
        out->value = 1000000;
        out->script_pubkey = cstr_new_cstr(script);
        vector_add(outputs, out);
    }
    return outputs;
}

static void bench_transactions(void)
{
    static const unsigned int sizes[] = {1, 10, 100, 1000};
    char name[64];
    uint160 hash160;
    uint8_t output_key[32];
    btc_pubkey pubkey = make_pubkey();
    btc_pubkey_get_hash160(&pubkey, hash160);
    bench_check(btc_taproot_tweak_pubkey(bench_pubkey + 1, NULL, output_key, NULL), "tweaking the key failed");
    cstring* p2pkh = cstr_new_sz(25);
    cstring* p2wpkh = cstr_new_sz(22);
    btc_script_build_p2pkh(p2pkh, hash160);
    btc_script_build_p2wpkh(p2wpkh, hash160);
    cstring* p2tr = cstr_new_sz(34);
    btc_script_build_witnessprogram(p2tr, 1, output_key, sizeof(output_key));

    tx_data d;
    memset(&d, 0, sizeof(d));
    memcpy(d.key.privkey, bench_privkey, sizeof(bench_privkey));
    d.raw = btc_malloc(BENCH_TX_SIZE(1000, 2));

    /* a typical payment, with witness */
    d.inputs = 2;
    d.rawlen = bench_make_tx(d.raw, d.inputs, 2, 1);
    d.tx = btc_tx_new();
    bench_check(btc_tx_deserialize(d.raw, d.rawlen, d.tx, NULL, true), "parsing the transaction failed");
    bench_run("tx_parse_2in_2out", do_tx_parse, &d, d.rawlen);
    bench_run("tx_serialize_2in_2out", do_tx_serialize, &d, d.rawlen);
    bench_run("txid_2in_2out", do_txid, &d, 0);
    btc_tx_free(d.tx);

    /* how does the cost of one signature grow with the size of the transaction? */
    for (int segwit = 0; segwit <= 1; segwit++) {
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
            d.inputs = sizes[i];
            d.rawlen = bench_make_tx(d.raw, d.inputs, 2, 0);
            d.tx = btc_tx_new();
            bench_check(btc_tx_deserialize(d.raw, d.rawlen, d.tx, NULL, true), "parsing the transaction failed");
            d.script = p2pkh; /* also the script code of P2WPKH */
            d.sigversion = segwit ? SIGVERSION_WITNESS_V0 : SIGVERSION_BASE;
            snprintf(name, sizeof(name), "sighash_%s_%uin", segwit ? "segwit" : "legacy", d.inputs);
            bench_run(name, do_sighash, &d, 0);
            if (d.inputs <= 100) {
                d.script = segwit ? p2wpkh : p2pkh;
                snprintf(name, sizeof(name), "sign_tx_%s_%uin", segwit ? "segwit" : "legacy", d.inputs);
                bench_run(name, do_sign_tx, &d, 0);
            }
            btc_tx_free(d.tx);
        }
    }

    /* the same with one cache for all inputs: here, the cost shouldn't grow */
    for (int taproot = 0; taproot <= 1; taproot++) {
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
            d.inputs = sizes[i];
            d.rawlen = bench_make_tx(d.raw, d.inputs, 2, 0);
            d.tx = btc_tx_new();
            d.spent_outputs = make_spent_outputs(taproot ? p2tr : p2wpkh, d.inputs);
            bench_check(btc_tx_deserialize(d.raw, d.rawlen, d.tx, NULL, true) &&
                            btc_tx_sighash_cache_init(&d.cache, d.tx, d.spent_outputs),
                        "preparing the transaction failed");
            if (taproot) {
                snprintf(name, sizeof(name), "sighash_taproot_%uin", d.inputs);
                bench_run(name, do_sighash_taproot, &d, 0);
            }
            if (d.inputs <= 100) {
                snprintf(name, sizeof(name), "sign_tx_%s_%uin", taproot ? "taproot" : "segwit_cached", d.inputs);
                bench_run(name, do_sign_tx_cached, &d, 0);
            }
            vector_free(d.spent_outputs, true);
            btc_tx_free(d.tx);
        }
    }
    btc_free(d.raw);
    cstr_free(p2pkh, true);
    cstr_free(p2wpkh, true);
    cstr_free(p2tr, true);
}

int main(int argc, char* argv[])
{
    bench_init(argc, argv, "libbtc");
    btc_mem_set_mapper(mem_mapper);
    bench_check(btc_ecc_start(), "starting the ECC context failed");

    bench_hashes();
    bench_ecdsa();
    bench_schnorr();
    bench_bip32();
    bench_addresses();
    bench_scripts();
    bench_transactions();

    btc_ecc_stop();
    return bench_finish();
}
