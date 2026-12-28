/*

 The MIT License (MIT)

 Copyright (c) 2016 Jonas Schnelli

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

#include "bitcointool_help.h"

#include <btc/address.h>
#include <btc/bip32.h>
#include <btc/bip39.h>
#include <btc/chainparams.h>
#include <btc/descriptor.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/memory.h>
#include <btc/message.h>
#include <btc/script.h>
#include <btc/serialize.h>
#include <btc/tx.h>
#include <btc/utils.h>

#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* options without a short form */
enum {
    OPT_INPUTS = 256,
    OPT_OUTPUTS,
    OPT_MESSAGE,
    OPT_ADDRESS,
    OPT_SIGNATURE,
    OPT_MNEMONIC,
    OPT_PASSPHRASE,
    OPT_WORDS,
    OPT_DESCRIPTOR,
    OPT_RANGE,
    OPT_TYPE,
    OPT_ACCOUNT,
    OPT_HELP
};

#define EXTKEY_SIZE 112 /* of an extended key as text */

static struct option long_options[] =
    {
        {"privkey", required_argument, NULL, 'p'},
        {"pubkey", required_argument, NULL, 'k'},
        {"keypath", required_argument, NULL, 'm'},
        {"command", required_argument, NULL, 'c'},
        {"testnet", no_argument, NULL, 't'},
        {"regtest", no_argument, NULL, 'r'},
        {"version", no_argument, NULL, 'v'},
        {"txhex", required_argument, NULL, 'x'},
        {"scripthex", required_argument, NULL, 's'},
        {"inputindex", required_argument, NULL, 'i'},
        {"sighashtype", required_argument, NULL, 'h'},
        {"amount", required_argument, NULL, 'a'},
        {"prevouts", required_argument, NULL, 'o'},
        {"inputs", required_argument, NULL, OPT_INPUTS},
        {"outputs", required_argument, NULL, OPT_OUTPUTS},
        {"message", required_argument, NULL, OPT_MESSAGE},
        {"address", required_argument, NULL, OPT_ADDRESS},
        {"signature", required_argument, NULL, OPT_SIGNATURE},
        {"mnemonic", required_argument, NULL, OPT_MNEMONIC},
        {"passphrase", required_argument, NULL, OPT_PASSPHRASE},
        {"words", required_argument, NULL, OPT_WORDS},
        {"descriptor", required_argument, NULL, OPT_DESCRIPTOR},
        {"range", required_argument, NULL, OPT_RANGE},
        {"type", required_argument, NULL, OPT_TYPE},
        {"account", required_argument, NULL, OPT_ACCOUNT},
        {"help", no_argument, NULL, OPT_HELP},
        {NULL, 0, NULL, 0}};

static void print_version(void)
{
    printf("Version: libbtc %s\n", btc_version());
}

/* after a wrong or incomplete command line */
static void print_hint(void)
{
    printf("Use bitcointool --help for a list of all commands\n");
}

static bool showError(const char* er)
{
    printf("Error: %s\n", er);
    btc_ecc_stop();
    return true;
}

/* strict decimal parser, refuses everything strtoll would silently accept (no digits, trailing characters, overflows) */
static bool parse_number(const char* str, int64_t min, int64_t max, int64_t* out)
{
    char* end = NULL;
    errno = 0;
    long long val = strtoll(str, &end, 10);
    if (end == str || *end != 0 || errno != 0 || val < min || val > max)
        return false;
    *out = val;
    return true;
}

/* hex to a cstring, returns NULL if it is empty or not valid */
static cstring* parse_hex(const char* hex, size_t len)
{
    int outlen = 0;
    if (len == 0 || len > INT_MAX)
        return NULL;
    uint8_t* data = btc_malloc(len / 2 + 1);
    utils_hex_to_bin(hex, data, (int)len, &outlen);
    cstring* s = outlen > 0 ? cstr_new_buf(data, outlen) : NULL;
    btc_free(data);
    return s;
}

/* copies len characters and terminates the string, returns false if the buffer is too small */
static bool copy_part(char* out, size_t outsize, const char* str, size_t len)
{
    if (len >= outsize)
        return false;
    memcpy(out, str, len);
    out[len] = 0;
    return true;
}

/* adds an output for amount:address or amount:scripthex */
static bool parse_prevout(btc_tx* tx, const btc_chainparams* chain, const char* str, size_t len)
{
    char amount_str[24], address[BTC_ADDRESS_MAX_SIZE];
    int64_t amount;
    const size_t amount_len = strcspn(str, ":,");
    if (amount_len >= len || !copy_part(amount_str, sizeof(amount_str), str, amount_len) || !parse_number(amount_str, 0, BTC_MAX_MONEY, &amount))
        return false;
    str += amount_len + 1;
    len -= amount_len + 1;
    /* the address first: it has a checksum, so a script is never taken for an address */
    if (copy_part(address, sizeof(address), str, len) && btc_tx_add_address_out(tx, chain, amount, address))
        return true;
    cstring* script = parse_hex(str, len);
    if (!script)
        return false;
    btc_tx_out* out = btc_tx_out_new();
    out->script_pubkey = script;
    out->value = amount;
    vector_add(tx->vout, out);
    return true;
}

/* A comma separated list of prevouts to a transaction that only has these outputs, returns
   NULL if something is wrong */
static btc_tx* parse_prevouts(const btc_chainparams* chain, const char* str)
{
    btc_tx* tx = btc_tx_new();
    for (;;) {
        const size_t len = strcspn(str, ",");
        if (!parse_prevout(tx, chain, str, len)) {
            btc_tx_free(tx);
            return NULL;
        }
        if (str[len] == 0)
            return tx;
        str += len + 1;
    }
}

static void print_hex(const char* name, const void* data, size_t len)
{
    char* hex = btc_malloc(len * 2 + 1);
    utils_bin_to_hex((unsigned char*)data, len, hex);
    printf("%s: %s\n", name, hex);
    btc_free(hex);
}

/* hashes are printed like in Bitcoin Core, in the reverse byte order */
static void print_hash(const char* name, const uint256 hash)
{
    char hex[BTC_TXID_HEX_SIZE];
    btc_txid_to_hex(hash, hex, sizeof(hex));
    printf("%s: %s\n", name, hex);
}

static void print_tx(const char* name, const btc_tx* tx)
{
    char* hex;
    if (btc_tx_to_hex(tx, &hex) == BTC_OK)
        printf("%s: %s\n", name, hex);
    btc_free(hex);
}

/* prints all addresses of a key, or nothing after an error. names: one for each btc_address_type */
static bool print_addresses(const btc_pubkey* pubkey, const btc_chainparams* chain, const char* const names[4])
{
    char addresses[4][BTC_ADDRESS_MAX_SIZE];
    for (int type = BTC_ADDRESS_P2PKH; type <= BTC_ADDRESS_P2TR; type++)
        if (btc_address_from_pubkey(pubkey, (btc_address_type)type, chain, addresses[type], sizeof(addresses[type])))
            return false;
    for (int type = BTC_ADDRESS_P2PKH; type <= BTC_ADDRESS_P2TR; type++)
        printf("%s address: %s\n", names[type], addresses[type]);
    return true;
}

static const char* const address_names[4] = {"p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr"};

/* The hash that btc_tx_sign_input signs. P2WPKH signs the script code of BIP143, and P2SH is
   the P2SH-P2WPKH of the key, so it needs the key. */
static bool ecdsa_sighash(const btc_tx* tx, const cstring* script, uint64_t amount, const btc_key* key, int index, int sighashtype, uint256 hash)
{
    const enum btc_tx_out_type type = btc_script_classify(script, NULL);
    uint160 hash160;
    if (type == BTC_TX_WITNESS_V0_PUBKEYHASH) {
        memcpy(hash160, script->str + 2, sizeof(hash160));
    } else if (type == BTC_TX_SCRIPTHASH) {
        btc_pubkey pubkey;
        btc_pubkey_init(&pubkey);
        if (!key || !btc_pubkey_from_key(key, &pubkey))
            return false;
        btc_pubkey_get_hash160(&pubkey, hash160);
    } else {
        return btc_tx_sighash(tx, script, index, sighashtype, amount, SIGVERSION_BASE, hash);
    }
    cstring* script_code = cstr_new_sz(25);
    btc_script_build_p2pkh(script_code, hash160);
    const bool ok = btc_tx_sighash(tx, script_code, index, sighashtype, amount, SIGVERSION_WITNESS_V0, hash);
    cstr_free(script_code, true);
    return ok;
}

/* spent_outputs is NULL if only the script and the amount of this input are known.
   Returns an error, or NULL */
static const char* print_and_sign(btc_tx* tx, const cstring* script, const uint64_t* amount, const vector* spent_outputs, int index, int sighashtype, const btc_key* key)
{
    const enum btc_tx_out_type type = btc_script_classify(script, NULL);
    const bool is_taproot = type == BTC_TX_WITNESS_V1_TAPROOT;
    const bool is_segwit = type == BTC_TX_WITNESS_V0_PUBKEYHASH || type == BTC_TX_SCRIPTHASH;
    uint256 sighash;

    if (is_taproot && !spent_outputs)
        return "Taproot signs the amounts and scripts of all inputs (use --prevouts instead of -s and -a)";
    /* SIGHASH_DEFAULT only exists for Taproot, btc_tx_sign_input_prevouts replaces it with SIGHASH_ALL */
    if (sighashtype < 0 || (sighashtype == SIGHASH_DEFAULT && spent_outputs))
        sighashtype = is_taproot ? SIGHASH_DEFAULT : SIGHASH_ALL;
    const bool hash_ok = is_taproot ? btc_tx_sighash_taproot(tx, spent_outputs, NULL, index, sighashtype, sighash) :
                                      ecdsa_sighash(tx, script, amount ? *amount : 0, key, index, sighashtype, sighash);
    if (!hash_ok && !(type == BTC_TX_SCRIPTHASH && !key))
        return "Creating the signature hash failed (invalid script or sighashtype)";

    print_hex("script", script->str, script->len);
    printf("script-type: %s\n", btc_tx_out_type_to_str(type));
    printf("inputindex: %d\n", index);
    printf("sighashtype: %d\n", sighashtype);
    if (is_segwit && !amount)
        printf("!!!Warning: the amount is part of the hash and is missing, 0 is used (use -a or --prevouts)\n");
    if (hash_ok) {
        print_hash("hash", sighash);
    } else {
        printf("hash: unknown, P2SH needs the private key\n");
    }
    if (!key) {
        printf("No private key provided, signing will not happen\n");
        return NULL;
    }

    if (spent_outputs) {
        const enum btc_tx_sign_result res = btc_tx_sign_input_prevouts(tx, spent_outputs, NULL, index, key, sighashtype);
        if (res != BTC_SIGN_OK) {
            printf("!!!Sign error:%s\n", btc_tx_sign_result_to_str(res));
            return "No signature created";
        }
        printf("\nSignature created:\n");
        if (is_taproot) {
            const cstring* sig = vector_idx(((btc_tx_in*)vector_idx(tx->vin, index))->witness_stack, 0);
            print_hex("signature Schnorr", sig->str, sig->len);
        }
    } else {
        uint8_t sigcompact[64] = {0};
        int sigderlen = 0;
        uint8_t sigder_plus_hashtype[75] = {0};
        const enum btc_tx_sign_result res = btc_tx_sign_input(tx, script, amount ? *amount : 0, key, index, sighashtype, sigcompact, sigder_plus_hashtype, &sigderlen);
        if (res != BTC_SIGN_OK)
            printf("!!!Sign error:%s\n", btc_tx_sign_result_to_str(res));
        if (sigderlen == 0) {
            /* there are results where a signature gets created regardless of the error */
            return "No signature created";
        }
        printf("\nSignature created:\n");
        print_hex("signature compact", sigcompact, sizeof(sigcompact));
        print_hex("signature DER (+hashtype)", sigder_plus_hashtype, sigderlen);
    }
    print_tx("signed TX", tx);
    return NULL;
}

/* returns an error, or NULL */
static const char* parse_tx(const char* txhex, btc_tx** tx_out)
{
    if (strlen(txhex) > 1024 * 100) // don't accept tx larger then 100kb
        return "tx too large (max 100kb)";
    return btc_tx_from_hex(txhex, tx_out) == BTC_OK ? NULL : "Invalid tx hex";
}

/* txid:index,txid:index,... returns an error, or NULL */
static const char* add_inputs(btc_tx* tx, const char* str)
{
    static const char* const format_error = "Invalid inputs (use TXID:INDEX,TXID:INDEX,...)";
    for (;;) {
        char txid_hex[BTC_TXID_HEX_SIZE], index_str[16];
        uint256 txid;
        int64_t index;
        const size_t len = strcspn(str, ","), txid_len = strcspn(str, ":,");
        if (txid_len >= len || !copy_part(txid_hex, sizeof(txid_hex), str, txid_len) || btc_txid_from_hex(txid_hex, txid) != BTC_OK ||
            !copy_part(index_str, sizeof(index_str), str + txid_len + 1, len - txid_len - 1) || !parse_number(index_str, 0, UINT32_MAX, &index))
            return format_error;

        btc_tx_in* in = btc_tx_in_new();
        memcpy(in->prevout.hash, txid, sizeof(uint256));
        in->prevout.n = (uint32_t)index;
        for (size_t i = 0; i < tx->vin->len; i++) {
            const btc_tx_in* other = vector_idx(tx->vin, i);
            if (other->prevout.n == in->prevout.n && memcmp(other->prevout.hash, in->prevout.hash, sizeof(uint256)) == 0) {
                btc_tx_in_free(in);
                return "The same input is used twice";
            }
        }
        vector_add(tx->vin, in);
        if (str[len] == 0)
            return NULL;
        str += len + 1;
    }
}

/* address:amount,address:amount,data:hex,... returns an error, or NULL */
static const char* add_outputs(btc_tx* tx, const btc_chainparams* chain, const char* str)
{
    int64_t total = 0;
    for (;;) {
        char name[BTC_ADDRESS_MAX_SIZE], amount_str[24];
        const size_t len = strcspn(str, ","), name_len = strcspn(str, ":,");
        if (name_len >= len || !copy_part(name, sizeof(name), str, name_len))
            return "Invalid outputs (use ADDRESS:AMOUNT,ADDRESS:AMOUNT,... with the amounts in satoshis, or data:HEX)";
        const char* value = str + name_len + 1;
        const size_t value_len = len - name_len - 1;

        if (strcmp(name, "data") == 0) {
            cstring* data = parse_hex(value, value_len);
            const bool ok = data && btc_tx_add_data_out(tx, 0, (const uint8_t*)data->str, data->len);
            cstr_free(data, true);
            if (!ok)
                return "Invalid data (use 1 to 80 bytes as hex)";
        } else {
            int64_t amount;
            if (!copy_part(amount_str, sizeof(amount_str), value, value_len) || !parse_number(amount_str, 0, BTC_MAX_MONEY, &amount))
                return "Invalid amount (use satoshis)";
            total += amount;
            if (total > BTC_MAX_MONEY)
                return "The outputs have more than 21 million bitcoins";
            if (!btc_tx_add_address_out(tx, chain, amount, name))
                return "Invalid address, or an address of another network";
        }
        if (str[len] == 0)
            return NULL;
        str += len + 1;
    }
}

static void print_txid(const btc_tx* tx)
{
    uint256 txid;
    btc_tx_hash(tx, txid);
    print_hash("txid", txid);
}

/* returns false after an error, which is already printed */
static bool createtx_command(const btc_chainparams* chain, const char* inputs, const char* outputs)
{
    const char* error = "Missing inputs or outputs (use --inputs and --outputs)";
    btc_tx* tx = btc_tx_new();
    tx->version = 2;
    if (inputs && outputs && !(error = add_inputs(tx, inputs)))
        error = add_outputs(tx, chain, outputs);
    if (!error) {
        print_txid(tx);
        printf("The txid changes with the signature of a P2PKH or P2SH input\n");
        print_tx("unsigned TX", tx);
    }
    btc_tx_free(tx);
    if (error)
        showError(error);
    return !error;
}

/* returns false after an error, which is already printed */
static bool decodetx_command(const char* txhex)
{
    btc_tx* tx = NULL;
    const char* error = txhex ? parse_tx(txhex, &tx) : "Missing tx-hex (use -x)";
    if (!error) {
        print_txid(tx);
        printf("version: %d\n", (int)tx->version);
        printf("locktime: %u\n", (unsigned int)tx->locktime);
        for (size_t i = 0; i < tx->vin->len; i++) {
            const btc_tx_in* in = vector_idx(tx->vin, i);
            char name[32];
            snprintf(name, sizeof(name), "input %u txid", (unsigned int)i);
            print_hash(name, in->prevout.hash);
            printf("input %u: index %u, sequence %u, scriptSig %u bytes, witness %u items\n", (unsigned int)i, (unsigned int)in->prevout.n,
                   (unsigned int)in->sequence, (unsigned int)(in->script_sig ? in->script_sig->len : 0), (unsigned int)(in->witness_stack ? in->witness_stack->len : 0));
        }
        for (size_t i = 0; i < tx->vout->len; i++) {
            const btc_tx_out* out = vector_idx(tx->vout, i);
            char name[32];
            printf("output %u: %lld satoshis, %s\n", (unsigned int)i, (long long)out->value, btc_tx_out_type_to_str(btc_script_classify(out->script_pubkey, NULL)));
            snprintf(name, sizeof(name), "output %u script", (unsigned int)i);
            print_hex(name, out->script_pubkey->str, out->script_pubkey->len);
        }
    }
    btc_tx_free(tx);
    if (error)
        showError(error);
    return !error;
}

/* returns false after an error, which is already printed */
static bool sign_command(const btc_chainparams* chain, const char* txhex, const char* scripthex, const uint64_t* amount, const char* prevouts, int index, int sighashtype, const char* pkey)
{
    const char* error = NULL;
    btc_tx* tx = NULL;
    cstring* script = NULL;
    btc_tx* spent_tx = NULL; /* only its outputs are used */
    uint64_t spent_amount = 0;
    btc_key key;
    btc_privkey_init(&key);

    if (!txhex || (!scripthex && !prevouts))
        error = "Missing tx-hex, or script-hex or prevouts (use -x, and -s or --prevouts)";
    else if (prevouts && (scripthex || amount))
        error = "The script and the amount are already in the prevouts (use either --prevouts, or -s and -a)";
    else if ((error = parse_tx(txhex, &tx)))
        ;
    else if ((size_t)index >= tx->vin->len)
        error = "Inputindex out of range";
    else if (prevouts && !(spent_tx = parse_prevouts(chain, prevouts)))
        error = "Invalid prevouts (use AMOUNT:SCRIPTHEX,... or AMOUNT:ADDRESS,... with the amounts in satoshis)";
    else if (spent_tx && spent_tx->vout->len != tx->vin->len)
        error = "Wrong number of prevouts, each input needs one, in the order of the inputs";
    else if (!spent_tx && !(script = parse_hex(scripthex, strlen(scripthex))))
        error = "Invalid script hex";
    else if (pkey && !btc_privkey_decode_wif(pkey, chain, &key))
        error = "Invalid wif privkey";
    if (!error) {
        const vector* spent_outputs = spent_tx ? spent_tx->vout : NULL;
        const btc_tx_out* spent = spent_outputs ? vector_idx(spent_outputs, index) : NULL;
        if (spent) {
            spent_amount = (uint64_t)spent->value;
            amount = &spent_amount;
        }
        error = print_and_sign(tx, spent ? spent->script_pubkey : script, amount, spent_outputs, index, sighashtype, pkey ? &key : NULL);
    }

    btc_privkey_cleanse(&key);
    btc_tx_free(tx);
    btc_tx_free(spent_tx);
    cstr_free(script, true);
    if (error)
        showError(error);
    return !error;
}

/* returns an error, or NULL */
static const char* pubfrompriv_command(const btc_chainparams* chain, char* wif)
{
    btc_key key;
    btc_pubkey pubkey;
    char pubkey_hex[BTC_ECKEY_COMPRESSED_LENGTH * 2 + 1];
    size_t size = sizeof(pubkey_hex);

    btc_privkey_init(&key);
    btc_pubkey_init(&pubkey);
    bool ok = btc_privkey_decode_wif(wif, chain, &key) &&
              btc_pubkey_from_key(&key, &pubkey) &&
              btc_pubkey_get_hex(&pubkey, pubkey_hex, &size);
    btc_privkey_cleanse(&key);
    /* the command line is visible for other programs. Also if there is a typo in the key */
    btc_mem_zero(wif, strlen(wif));
    if (ok) {
        printf("pubkey: %s\n", pubkey_hex);
        ok = print_addresses(&pubkey, chain, address_names);
    }
    return ok ? NULL : "Operation failed";
}

/* returns an error, or NULL */
static const char* addrfrompub_command(const btc_chainparams* chain, const char* pubkey_hex)
{
    static const char* const names[4] = {"p2pkh", "p2sh-p2wpkh", "p2wpkh (bc1 / bech32)", "p2tr (bc1p / bech32m)"};
    btc_pubkey pubkey;
    int size = 0;
    btc_pubkey_init(&pubkey);
    pubkey.compressed = true;
    if (strlen(pubkey_hex) == BTC_ECKEY_COMPRESSED_LENGTH * 2)
        utils_hex_to_bin(pubkey_hex, pubkey.pubkey, BTC_ECKEY_COMPRESSED_LENGTH * 2, &size);
    /* print_addresses checks the key */
    return size == BTC_ECKEY_COMPRESSED_LENGTH && print_addresses(&pubkey, chain, names) ? NULL : "Operation failed, invalid pubkey";
}

/* returns an error, or NULL */
static const char* genkey_command(const btc_chainparams* chain)
{
    btc_key key;
    char wif[128], hex[BTC_ECKEY_PKEY_LENGTH * 2 + 1];
    size_t size = sizeof(wif);
    btc_privkey_init(&key);
    const bool ok = btc_privkey_gen(&key) && btc_privkey_encode_wif(&key, chain, wif, &size);
    if (ok) {
        utils_bin_to_hex(key.privkey, BTC_ECKEY_PKEY_LENGTH, hex);
        printf("privatekey WIF: %s\n", wif);
        printf("privatekey HEX: %s\n", hex);
    }
    btc_privkey_cleanse(&key);
    btc_mem_zero(wif, sizeof(wif));
    btc_mem_zero(hex, sizeof(hex));
    return ok ? NULL : "Generating a private key failed";
}

/* returns an error, or NULL */
static const char* hdgenmaster_command(const btc_chainparams* chain)
{
    btc_hdnode node;
    char extkey[EXTKEY_SIZE];
    const bool ok = btc_hdnode_generate(&node) == BTC_OK && btc_hdnode_serialize_private(&node, chain, extkey, sizeof(extkey));
    if (ok)
        printf("masterkey: %s\n", extkey);
    btc_mem_zero(&node, sizeof(node));
    btc_mem_zero(extkey, sizeof(extkey));
    return ok ? NULL : "Generating a master key failed";
}

/* returns an error, or NULL */
static const char* genmnemonic_command(size_t word_count)
{
    char mnemonic[BTC_MNEMONIC_MAX_SIZE];
    const btc_error error = btc_mnemonic_generate(word_count, mnemonic, sizeof(mnemonic));
    if (!error)
        printf("mnemonic: %s\n", mnemonic);
    btc_mem_zero(mnemonic, sizeof(mnemonic));
    if (error == BTC_ERR_INVALID_ARGUMENT)
        return "Invalid number of words (use 12 or 24)";
    return error ? "Generating the words failed" : NULL;
}

/* passphrase can be NULL. returns an error, or NULL */
static const char* hdfrommnemonic_command(const btc_chainparams* chain, char* mnemonic, char* passphrase)
{
    static char unknown_word[64];
    size_t word;
    btc_hdnode node;
    char extkey[EXTKEY_SIZE];
    btc_mnemonic_check(mnemonic, &word); /* only for the number of the word */
    const btc_error error = btc_hdnode_from_mnemonic(mnemonic, passphrase, &node);
    const bool ok = !error && btc_hdnode_serialize_private(&node, chain, extkey, sizeof(extkey));
    if (ok)
        printf("masterkey: %s\n", extkey);
    btc_mem_zero(&node, sizeof(node));
    btc_mem_zero(extkey, sizeof(extkey));
    btc_mem_zero(mnemonic, strlen(mnemonic)); /* see pubfrompriv_command */
    if (passphrase)
        btc_mem_zero(passphrase, strlen(passphrase));

    if (error == BTC_ERR_UNKNOWN_WORD) {
        snprintf(unknown_word, sizeof(unknown_word), "Word %u is not in the English word list", (unsigned int)word);
        return unknown_word;
    }
    if (error == BTC_ERR_WRONG_CHECKSUM)
        return "The checksum is wrong, check all words and their order";
    if (error == BTC_ERR_INVALID_DATA)
        return "Wrong number of words (12, 15, 18, 21 or 24 are possible)";
    if (error == BTC_ERR_INVALID_PASSWORD)
        return "The passphrase can only have printable ASCII characters";
    return ok ? NULL : "Creating the master key failed";
}

/* prints nothing after an error */
static bool print_hdnode(const btc_chainparams* chain, const btc_hdnode* node)
{
    char extkey[EXTKEY_SIZE], extpub[EXTKEY_SIZE], wif[128], pubkey_hex[BTC_ECKEY_COMPRESSED_LENGTH * 2 + 1];
    size_t wif_size = sizeof(wif), hex_size = sizeof(pubkey_hex);
    const bool has_privkey = btc_hdnode_has_privkey(node);
    btc_key key;
    btc_pubkey pubkey;

    btc_privkey_init(&key);
    memcpy(key.privkey, node->private_key, BTC_ECKEY_PKEY_LENGTH);
    btc_pubkey_init(&pubkey);
    pubkey.compressed = true;
    memcpy(pubkey.pubkey, node->public_key, BTC_ECKEY_COMPRESSED_LENGTH);

    bool ok = btc_pubkey_is_valid(&pubkey) &&
              btc_hdnode_get_pub_hex(node, pubkey_hex, &hex_size) &&
              btc_hdnode_serialize_public(node, chain, extpub, sizeof(extpub)) &&
              (!has_privkey || (btc_hdnode_serialize_private(node, chain, extkey, sizeof(extkey)) &&
                                btc_privkey_encode_wif(&key, chain, wif, &wif_size)));
    if (ok) {
        printf("ext key: %s\n", has_privkey ? extkey : extpub);
        if (has_privkey)
            printf("privatekey WIF: %s\n", wif);
        printf("depth: %u\n", (unsigned int)node->depth);
        printf("child index: %u\n", (unsigned int)node->child_num);
        ok = print_addresses(&pubkey, chain, address_names);
        printf("pubkey hex: %s\n", pubkey_hex);
        printf("extended pubkey: %s\n", extpub);
    }
    btc_privkey_cleanse(&key);
    btc_mem_zero(extkey, sizeof(extkey));
    btc_mem_zero(wif, sizeof(wif));
    return ok;
}

static bool hdprintkey_command(const btc_chainparams* chain, const char* extkey)
{
    btc_hdnode node;
    const bool ok = btc_hdnode_deserialize(extkey, chain, &node) && print_hdnode(chain, &node);
    btc_mem_zero(&node, sizeof(node));
    return ok;
}

static bool derive_and_print(const btc_chainparams* chain, const char* extkey, const char* keypath)
{
    btc_hdnode node;
    const bool ok = btc_hdnode_deserialize(extkey, chain, &node) &&
                    btc_hdnode_derive(&node, keypath, &node) == BTC_OK &&
                    print_hdnode(chain, &node);
    btc_mem_zero(&node, sizeof(node));
    return ok;
}

/* returns an error, or NULL */
static const char* signmessage_command(const btc_chainparams* chain, char* wif, const char* message)
{
    btc_key key;
    btc_pubkey pubkey;
    char address[BTC_ADDRESS_MAX_SIZE], signature[BTC_MESSAGE_SIGNATURE_SIZE];

    btc_privkey_init(&key);
    const bool key_ok = btc_privkey_decode_wif(wif, chain, &key);
    const bool ok = key_ok &&
                    btc_pubkey_from_key(&key, &pubkey) &&
                    btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2PKH, chain, address, sizeof(address)) == BTC_OK &&
                    btc_message_sign(&key, message, strlen(message), signature, sizeof(signature)) == BTC_OK;
    btc_privkey_cleanse(&key);
    btc_mem_zero(wif, strlen(wif)); /* see pubfrompriv_command */
    if (!key_ok)
        return "Invalid wif privkey";
    if (!ok)
        return "No signature created";
    printf("address: %s\n", address);
    printf("signature: %s\n", signature);
    return NULL;
}

/* returns an error, or NULL if the signature is valid */
static const char* verifymessage_command(const btc_chainparams* chain, const char* address, const char* signature, const char* message)
{
    cstring* script = cstr_new_sz(34);
    const btc_error address_error = btc_address_to_script(address, chain, script);
    const bool is_p2pkh = btc_script_classify(script, NULL) == BTC_TX_PUBKEYHASH;
    cstr_free(script, true);
    if (address_error)
        return "Invalid address, or an address of another network";
    if (!is_p2pkh)
        return "Only P2PKH addresses can sign messages";
    if (!btc_message_verify(address, chain, signature, message, strlen(message)))
        return "The signature is not valid for this address and message";
    printf("The signature is valid\n");
    return NULL;
}

static const char* descriptor_error_to_str(btc_error error)
{
    switch (error) {
    case BTC_ERR_MISSING_CHECKSUM:
        return "The descriptor has no checksum (descriptorinfo shows it)";
    case BTC_ERR_WRONG_CHECKSUM:
        return "The checksum is wrong, so there is a mistake somewhere in the descriptor";
    case BTC_ERR_UNSUPPORTED_SCRIPT:
        return "Unknown expression, or larger than the limits of libbtc";
    case BTC_ERR_INVALID_KEY:
        return "Invalid key, or an uncompressed one where it isn't allowed";
    case BTC_ERR_INVALID_ADDRESS:
        return "Invalid address";
    case BTC_ERR_WRONG_NETWORK:
        return "A key or an address of another network (see --testnet and --regtest)";
    default:
        return "Invalid descriptor";
    }
}

/* Also if there is a mistake in the key. So this is true for everything that is longer than a Base58 address, except
   for hex, Bech32 and extended public keys */
static bool may_have_private_key(const char* text)
{
    while (*text) {
        size_t len = 0;
        bool is_hex = true, has_capital = false;
        for (; isalnum((unsigned char)text[len]); len++) {
            is_hex = is_hex && isxdigit((unsigned char)text[len]);
            has_capital = has_capital || isupper((unsigned char)text[len]);
        }
        const bool is_public = strncmp(text, "xpub", 4) == 0 || strncmp(text, "tpub", 4) == 0;
        if (len > 35 && !is_hex && has_capital && !is_public)
            return true;
        text += len > 0 ? len : 1;
    }
    return false;
}

/* shows the place of the mistake, with the characters around it */
static void show_descriptor_error(const char* text, btc_error error, size_t position)
{
    const size_t before = 30, len = strlen(text);
    const size_t start = position > before ? position - before : 0;
    showError(descriptor_error_to_str(error));
    /* a checksum doesn't say where the mistake is */
    if (error == BTC_ERR_MISSING_CHECKSUM || error == BTC_ERR_WRONG_CHECKSUM)
        return;
    printf("At character %u", (unsigned int)position + 1);
    if (may_have_private_key(text)) {
        printf(" (the text isn't shown, because it may have a private key)\n");
        return;
    }
    printf(":\n  ");
    for (size_t i = start; i < len && i < start + 2 * before; i++)
        putchar(isprint((unsigned char)text[i]) ? text[i] : '?');
    printf("\n  %*s^\n", (int)(position - start), "");
}

/* what descriptoraddresses can show, or NULL after an unexpected error */
static const char* describe_addresses(const btc_descriptor* descriptor)
{
    char address[BTC_ADDRESS_MAX_SIZE];
    const bool is_range = btc_descriptor_is_range(descriptor);
    switch (btc_descriptor_get_address(descriptor, 0, 0, address, sizeof(address))) {
    case BTC_OK:
        if (btc_descriptor_get_path_count(descriptor) > 1)
            return is_range ? "for receiving and for change, one for each index" : "one for receiving and one for change";
        return is_range ? "one for each index" : "one";
    case BTC_ERR_UNSUPPORTED_SCRIPT:
        return "none, this type of script has no address";
    case BTC_ERR_NO_KEY:
        return "unknown, a hardened step (h) after a public key needs the private key";
    default:
        return NULL;
    }
}

/* returns false after an error, which is already printed */
static bool descriptorinfo_command(const btc_chainparams* chain, char* text)
{
    btc_descriptor* descriptor;
    char *with_checksum, *public_text = NULL;
    size_t position;
    btc_descriptor_add_checksum(text, &with_checksum); /* NULL if there is one, or a wrong character, which is found below */
    btc_error error = btc_descriptor_from_text(with_checksum ? with_checksum : text, chain, &descriptor, &position);
    if (error) {
        show_descriptor_error(text, error, position);
    } else {
        const char* addresses = describe_addresses(descriptor);
        error = btc_descriptor_to_text(descriptor, &public_text);
        if (error == BTC_ERR_UNSUPPORTED_SCRIPT) {
            showError("There is no public form with a hardened step (h) in <;> or behind it. Use a descriptor for each path");
        } else if (error || !addresses) {
            showError("Deriving the keys failed");
            error = BTC_ERR_INVALID_KEY;
        } else {
            printf("descriptor: %s\n", public_text);
            printf("private keys: %s\n", btc_descriptor_has_private_key(descriptor) ? "yes, the line above only has the public keys" : "no");
            printf("addresses: %s\n", addresses);
            if (with_checksum)
                printf("missing checksum: %s (at the end of your text)\n", strchr(with_checksum, '#'));
        }
    }
    if (with_checksum)
        btc_mem_zero(with_checksum, strlen(with_checksum));
    btc_free(with_checksum);
    btc_free(public_text);
    btc_descriptor_free(descriptor);
    btc_mem_zero(text, strlen(text)); /* see pubfrompriv_command */
    return !error;
}

/* N or FROM-TO */
static bool parse_range(const char* str, int64_t* from, int64_t* to)
{
    char number[16];
    const size_t len = strcspn(str, "-");
    if (!copy_part(number, sizeof(number), str, len) || !parse_number(number, 0, INT32_MAX, from))
        return false;
    *to = *from;
    return !str[len] || parse_number(str + len + 1, *from, INT32_MAX, to);
}

/* range is NULL if there is no such option. returns an error, or NULL */
static const char* print_descriptor_addresses(const btc_descriptor* descriptor, const char* range)
{
    static const char* const names[2] = {"receiving", "change"};
    int64_t from = 0, to = 0;
    const bool is_range = btc_descriptor_is_range(descriptor);
    const size_t path_count = btc_descriptor_get_path_count(descriptor);
    if (range && !is_range)
        return "This descriptor has no index (/*), so it can't have a range";
    if (is_range && !parse_range(range ? range : "0-4", &from, &to))
        return "Invalid range (use FROM-TO, from 0 to 2147483647)";
    for (size_t path = 0; path < path_count; path++) {
        for (int64_t i = from; i <= to; i++) {
            char address[BTC_ADDRESS_MAX_SIZE];
            const btc_error error = btc_descriptor_get_address(descriptor, path, (uint32_t)i, address, sizeof(address));
            if (error == BTC_ERR_UNSUPPORTED_SCRIPT)
                return "This type of script has no address";
            if (error == BTC_ERR_NO_KEY)
                return "A hardened step (h) after a public key needs the private key";
            if (error)
                return "Deriving a key failed";
            printf("%s", path_count > 1 ? names[path] : "address");
            if (is_range)
                printf(" %u", (unsigned int)i);
            printf(": %s\n", address);
        }
    }
    return NULL;
}

/* returns false after an error, which is already printed */
static bool descriptoraddresses_command(const btc_chainparams* chain, char* text, const char* range)
{
    btc_descriptor* descriptor;
    size_t position;
    const btc_error error = btc_descriptor_from_text(text, chain, &descriptor, &position);
    const char* message = NULL;
    if (error)
        show_descriptor_error(text, error, position);
    else if ((message = print_descriptor_addresses(descriptor, range)))
        showError(message);
    btc_descriptor_free(descriptor);
    btc_mem_zero(text, strlen(text)); /* see pubfrompriv_command */
    return !error && !message;
}

/* returns an error, or NULL */
static const char* hddescriptor_command(const btc_chainparams* chain, char* extkey, const char* type_name, uint32_t account)
{
    static const char* const type_names[4] = {"pkh", "sh-wpkh", "wpkh", "tr"}; /* one for each btc_address_type */
    btc_hdnode master;
    btc_descriptor* descriptor = NULL;
    char* text = NULL;
    int type = BTC_ADDRESS_P2PKH;
    while (type <= BTC_ADDRESS_P2TR && strcmp(type_name, type_names[type]) != 0)
        type++;
    const bool key_ok = btc_hdnode_deserialize(extkey, chain, &master);
    btc_mem_zero(extkey, strlen(extkey)); /* see pubfrompriv_command */
    btc_error error = BTC_ERR_INVALID_ARGUMENT;
    if (key_ok && type <= BTC_ADDRESS_P2TR) {
        error = btc_descriptor_from_master_key(&master, (btc_address_type)type, account, chain, &descriptor);
        if (!error && !(error = btc_descriptor_to_text(descriptor, &text)))
            printf("descriptor: %s\n", text);
    }
    btc_mem_zero(&master, sizeof(master));
    btc_descriptor_free(descriptor);
    btc_free(text);

    if (!key_ok)
        return "Invalid extended key, or a key of another network";
    if (type > BTC_ADDRESS_P2TR)
        return "Invalid type (use pkh, sh-wpkh, wpkh or tr)";
    if (error == BTC_ERR_NO_KEY)
        return "This is a public key, but only the private master key can derive an account";
    if (error == BTC_ERR_INVALID_KEY)
        return "This key was derived from a master key. Use the master key itself";
    return error ? "Deriving the account failed" : NULL;
}

int main(int argc, char* argv[])
{
    int long_index = 0;
    int opt = 0;
    char* pkey = 0;
    char* pubkey = 0;
    char* cmd = 0;
    char* keypath = 0;
    char* txhex = 0;
    char* scripthex = 0;
    int inputindex = 0;
    int sighashtype = -1; /* not set */
    int64_t number = 0;
    uint64_t amount = 0;
    bool has_amount = false;
    char* prevouts = 0;
    char* inputs = 0;
    char* outputs = 0;
    char* message = 0;
    char* address = 0;
    char* signature = 0;
    char* mnemonic = 0;
    char* passphrase = 0;
    size_t word_count = 24;
    char* descriptor = 0;
    char* range = 0;
    char* type = "wpkh";
    uint32_t account = 0;
    bool help = false;
    const btc_chainparams* chain = &btc_chainparams_main;

    /* -h is the sighashtype if a number follows, otherwise the help. At the end nothing follows,
       which would be an error for getopt */
    if (argc > 1 && strcmp(argv[argc - 1], "-h") == 0) {
        help = true;
        argv[--argc] = NULL;
    }

    /* get arguments */
    while ((opt = getopt_long_only(argc, argv, "h:i:s:x:p:k:a:o:m:c:trv", long_options, &long_index)) != -1) {
        switch (opt) {
        case 'p':
            pkey = optarg;
            if (strlen(pkey) < 50)
                return showError("Private key must be WIF encoded");
            break;
        case 'c':
            cmd = optarg;
            break;
        case 'm':
            keypath = optarg;
            break;
        case 'k':
            pubkey = optarg;
            break;
        case 't':
            chain = &btc_chainparams_test;
            break;
        case 'r':
            chain = &btc_chainparams_regtest;
            break;
        case 'v':
            print_version();
            exit(EXIT_SUCCESS);
            break;
        case 'x':
            txhex = optarg;
            break;
        case 's':
            scripthex = optarg;
            break;
        case 'i':
            if (!parse_number(optarg, 0, INT_MAX, &number))
                return showError("Invalid inputindex");
            inputindex = (int)number;
            break;
        case 'h':
            if (help_has_command(optarg)) {
                help = true;
                cmd = optarg;
                break;
            }
            if (!parse_number(optarg, 0, 0xff, &number))
                return showError("Invalid sighashtype");
            sighashtype = (int)number;
            break;
        case 'a':
            if (!parse_number(optarg, 0, BTC_MAX_MONEY, &number))
                return showError("Invalid amount (use satoshis)");
            amount = (uint64_t)number;
            has_amount = true;
            break;
        case 'o':
            prevouts = optarg;
            break;
        case OPT_HELP:
            help = true;
            break;
        case OPT_INPUTS:
            inputs = optarg;
            break;
        case OPT_OUTPUTS:
            outputs = optarg;
            break;
        case OPT_MESSAGE:
            message = optarg;
            break;
        case OPT_ADDRESS:
            address = optarg;
            break;
        case OPT_SIGNATURE:
            signature = optarg;
            break;
        case OPT_MNEMONIC:
            mnemonic = optarg;
            break;
        case OPT_PASSPHRASE:
            passphrase = optarg;
            break;
        case OPT_WORDS:
            if (!parse_number(optarg, 0, INT_MAX, &number))
                return showError("Invalid number of words (use 12 or 24)");
            word_count = (size_t)number;
            break;
        case OPT_DESCRIPTOR:
            descriptor = optarg;
            break;
        case OPT_RANGE:
            range = optarg;
            break;
        case OPT_TYPE:
            type = optarg;
            break;
        case OPT_ACCOUNT:
            if (!parse_number(optarg, 0, INT32_MAX, &number))
                return showError("Invalid account (use 0 for the first one)");
            account = (uint32_t)number;
            break;
        default:
            /* getopt has already printed what is wrong */
            print_hint();
            exit(EXIT_FAILURE);
        }
    }

    if (help) {
        if (!cmd && optind < argc)
            cmd = argv[optind]; /* --help COMMAND */
        if (!cmd) {
            print_version();
            help_print_overview();
        } else if (!help_print_command(cmd)) {
            showError("Unknown command");
            print_hint();
            return 1;
        }
        return 0;
    }
    if (!cmd) {
        print_version();
        print_hint();
        exit(EXIT_FAILURE);
    }

    /* start ECC context */
    if (!btc_ecc_start())
        return showError("Initializing the ECC context failed");

    const char* pkey_error = "Missing extended key (use -p)";
    const char* descriptor_missing = "Missing descriptor (use --descriptor)";
    const char* error = NULL;

    if (strcmp(cmd, "pubfrompriv") == 0) {
        if (!pkey)
            return showError(pkey_error);
        error = pubfrompriv_command(chain, pkey);
    } else if (strcmp(cmd, "addrfrompub") == 0 || strcmp(cmd, "p2pkhaddrfrompub") == 0) {
        if (!pubkey)
            return showError("Missing public key (use -k)");
        error = addrfrompub_command(chain, pubkey);
    } else if (strcmp(cmd, "genkey") == 0) {
        error = genkey_command(chain);
    } else if (strcmp(cmd, "hdgenmaster") == 0) {
        error = hdgenmaster_command(chain);
    } else if (strcmp(cmd, "genmnemonic") == 0) {
        /* otherwise, somebody could think that the words already contain it */
        if (passphrase)
            return showError("The words don't depend on the passphrase (use it with hdfrommnemonic)");
        error = genmnemonic_command(word_count);
    } else if (strcmp(cmd, "hdfrommnemonic") == 0) {
        if (!mnemonic)
            return showError("Missing seed words (use --mnemonic)");
        error = hdfrommnemonic_command(chain, mnemonic, passphrase);
    } else if (strcmp(cmd, "hdprintkey") == 0) {
        if (!pkey)
            return showError(pkey_error);
        if (!hdprintkey_command(chain, pkey))
            return showError("Failed. Probably invalid extended key.\n");
    } else if (strcmp(cmd, "hdderive") == 0) {
        if (!pkey)
            return showError(pkey_error);
        if (!keypath)
            return showError("Missing keypath (use -m)");

        // check if we derive a range of keys
        unsigned int maxlen = 1024;
        int posanum = -1;
        int posbnum = -1;
        int end = -1;
        uint64_t from = 0;
        uint64_t to = 0;

        static char digits[] = "0123456789";
        for (unsigned int i = 0; i < strlen(keypath); i++) {
            if (i > maxlen) {
                break;
            }
            if (posanum > -1 && posbnum == -1) {
                if (keypath[i] == '-') {
                    if (i - posanum >= 9) {
                        break;
                    }
                    posbnum = i + 1;
                    char buf[9] = {0};
                    memcpy(buf, &keypath[posanum], i - posanum);
                    from = strtoull(buf, NULL, 10);
                } else if (!strchr(digits, keypath[i])) {
                    posanum = -1;
                    break;
                }
            } else if (posanum > -1 && posbnum > -1) {
                if (keypath[i] == ']' || keypath[i] == ')') {
                    if (i - posbnum >= 9) {
                        break;
                    }
                    char buf[9] = {0};
                    memcpy(buf, &keypath[posbnum], i - posbnum);
                    to = strtoull(buf, NULL, 10);
                    end = i + 1;
                    break;
                } else if (!strchr(digits, keypath[i])) {
                    posbnum = -1;
                    posanum = -1;
                    break;
                }
            }
            if (keypath[i] == '[' || keypath[i] == '(') {
                posanum = i + 1;
            }
        }

        if (end > -1 && from <= to) {
            for (uint64_t i = from; i <= to; i++) {
                /* prefix, index and suffix */
                size_t keypathnew_size = strlen(keypath) + 32;
                char* keypathnew = btc_malloc(keypathnew_size);
                snprintf(keypathnew, keypathnew_size, "%.*s%llu%s", posanum - 1, keypath, (unsigned long long)i, &keypath[end]);

                const bool derived = derive_and_print(chain, pkey, keypathnew);
                btc_free(keypathnew);
                if (!derived)
                    return showError("Deriving child key failed\n");
            }
        } else {
            if (!derive_and_print(chain, pkey, keypath))
                return showError("Deriving child key failed\n");
        }
    } else if (strcmp(cmd, "hddescriptor") == 0) {
        if (!pkey)
            return showError("Missing master key (use -p)");
        error = hddescriptor_command(chain, pkey, type, account);
    } else if (strcmp(cmd, "descriptorinfo") == 0) {
        if (!descriptor || !*descriptor)
            return showError(descriptor_missing);
        if (!descriptorinfo_command(chain, descriptor))
            return 1;
    } else if (strcmp(cmd, "descriptoraddresses") == 0) {
        if (!descriptor || !*descriptor)
            return showError(descriptor_missing);
        if (!descriptoraddresses_command(chain, descriptor, range))
            return 1;
    } else if (strcmp(cmd, "sign") == 0) {
        if (!sign_command(chain, txhex, scripthex, has_amount ? &amount : NULL, prevouts, inputindex, sighashtype, pkey))
            return 1;
    } else if (strcmp(cmd, "createtx") == 0) {
        if (!createtx_command(chain, inputs, outputs))
            return 1;
    } else if (strcmp(cmd, "decodetx") == 0) {
        if (!decodetx_command(txhex))
            return 1;
    } else if (strcmp(cmd, "signmessage") == 0) {
        if (!pkey || !message)
            return showError("Missing private key or message (use -p and --message)");
        error = signmessage_command(chain, pkey, message);
    } else if (strcmp(cmd, "verifymessage") == 0) {
        if (!address || !signature || !message)
            return showError("Missing address, signature or message (use --address, --signature and --message)");
        error = verifymessage_command(chain, address, signature, message);
    } else if (strcmp(cmd, "comp2der") == 0) {
        if (!scripthex || strlen(scripthex) != 128) {
            return showError("Missing signature or invalid length (use hex, 128 chars == 64 bytes)\n");
        }

        int outlen = 0;
        uint8_t sig_comp[64 + 1];
        printf("%s\n", scripthex);
        utils_hex_to_bin(scripthex, sig_comp, strlen(scripthex), &outlen);

        unsigned char sigder[74];
        size_t sigderlen = 74;

        if (outlen != 64 || !btc_ecc_compact_to_der_normalized(sig_comp, sigder, &sigderlen))
            return showError("Invalid signature");
        char hexbuf[sizeof(sigder) * 2 + 1];
        utils_bin_to_hex(sigder, sigderlen, hexbuf);
        printf("DER: %s\n", hexbuf);
    } else if (strcmp(cmd, "bip32maintotest") == 0) {
        if (!pkey)
            return showError(pkey_error);
        btc_hdnode node;
        if (!btc_hdnode_deserialize(pkey, chain, &node))
            return showError("Invalid extended key");

        char extkey[200];
        if (btc_hdnode_has_privkey(&node)) {
            if (!btc_hdnode_serialize_private(&node, &btc_chainparams_test, extkey, sizeof(extkey)))
                return showError("Serializing the extended key failed");
            printf("xpriv: %s\n", extkey);
        }
        if (!btc_hdnode_serialize_public(&node, &btc_chainparams_test, extkey, sizeof(extkey)))
            return showError("Serializing the extended key failed");
        printf("xpub: %s\n", extkey);
        btc_mem_zero(extkey, sizeof(extkey));
        btc_mem_zero(&node, sizeof(node));
    } else {
        showError("Unknown command");
        print_hint();
        return 1;
    }
    if (error)
        return showError(error);

    btc_ecc_stop();

    return 0;
}
