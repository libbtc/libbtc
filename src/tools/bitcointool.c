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

#include "libbtc-config.h"

#include "commontools.h"

#include <btc/bip32.h>
#include <btc/chainparams.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/memory.h>
#include <btc/script.h>
#include <btc/serialize.h>
#include <btc/tx.h>
#include <btc/utils.h>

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
    OPT_OUTPUTS
};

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
        {NULL, 0, NULL, 0}};

static void print_version(void)
{
    printf("Version: %s %s\n", PACKAGE_NAME, PACKAGE_VERSION);
}

static void print_usage(void)
{
    print_version();
    printf("Usage: bitcointool (-m|-keypath <bip_keypath>) (-k|-pubkey <publickey>) (-p|-privkey <privatekey>) (-t[--testnet]) (-r[--regtest]) -c <command>\n");
    printf("Available commands: pubfrompriv (requires -p WIF), addrfrompub (requires -k HEX), genkey, hdgenmaster, hdprintkey (requires -p), hdderive (requires -m and -p), createtx (requires --inputs TXID:INDEX,... and --outputs ADDRESS:AMOUNT,... with the amounts in satoshis, data:HEX is an OP_RETURN output. What the outputs don't use is the fee), decodetx (requires -x TXHEX), sign (requires -x TXHEX and either --prevouts AMOUNT:SCRIPTHEX,... or AMOUNT:ADDRESS,... with all spent outputs, or -s SCRIPTHEX and -a amount in satoshis, which isn't enough for Taproot. Optional -p WIF, -i inputindex, -h sighashtype), comp2der (requires -s 64 byte signature HEX), bip32maintotest (requires -p) \n");
    printf("\nExamples: \n");
    printf("Generate a testnet privatekey in WIF/HEX format:\n");
    printf("> bitcointool -c genkey --testnet\n\n");
    printf("> bitcointool -c pubfrompriv -p KzLzeMteBxy8aPPDCeroWdkYPctafGapqBAmWQwdvCkgKniH9zw6\n\n");
}

#define MAX_AMOUNT 2100000000000000LL /* 21 million bitcoins in satoshis */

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
    if (amount_len >= len || !copy_part(amount_str, sizeof(amount_str), str, amount_len) || !parse_number(amount_str, 0, MAX_AMOUNT, &amount))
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
    char hex[sizeof(uint256) * 2 + 1];
    utils_bin_to_hex((unsigned char*)hash, sizeof(uint256), hex);
    utils_reverse_hex(hex, sizeof(uint256) * 2);
    printf("%s: %s\n", name, hex);
}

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
    cstring* signed_tx = cstr_new_sz(1024);
    btc_tx_serialize(signed_tx, tx, true);
    print_hex("signed TX", signed_tx->str, signed_tx->len);
    cstr_free(signed_tx, true);
    return NULL;
}

/* returns an error, or NULL */
static const char* parse_tx(const char* txhex, btc_tx* tx)
{
    size_t consumed = 0;
    if (strlen(txhex) > 1024 * 100) // don't accept tx larger then 100kb
        return "tx too large (max 100kb)";
    cstring* data = parse_hex(txhex, strlen(txhex));
    const bool ok = data && btc_tx_deserialize((const unsigned char*)data->str, data->len, tx, &consumed, true) && consumed == data->len;
    cstr_free(data, true);
    return ok ? NULL : "Invalid tx hex";
}

/* txid:index,txid:index,... returns an error, or NULL */
static const char* add_inputs(btc_tx* tx, const char* str)
{
    static const char* const format_error = "Invalid inputs (use TXID:INDEX,TXID:INDEX,...)";
    for (;;) {
        char txid[sizeof(uint256) * 2 + 1], index_str[16];
        int64_t index;
        const size_t len = strcspn(str, ","), txid_len = strcspn(str, ":,");
        if (txid_len != sizeof(txid) - 1 || txid_len >= len ||
            !copy_part(txid, sizeof(txid), str, txid_len) || strspn(txid, "0123456789abcdefABCDEF") != txid_len ||
            !copy_part(index_str, sizeof(index_str), str + txid_len + 1, len - txid_len - 1) || !parse_number(index_str, 0, UINT32_MAX, &index))
            return format_error;

        btc_tx_in* in = btc_tx_in_new();
        utils_uint256_sethex(txid, in->prevout.hash);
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
            if (!copy_part(amount_str, sizeof(amount_str), value, value_len) || !parse_number(amount_str, 0, MAX_AMOUNT, &amount))
                return "Invalid amount (use satoshis)";
            total += amount;
            if (total > MAX_AMOUNT)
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
        cstring* serialized = cstr_new_sz(1024);
        btc_tx_serialize(serialized, tx, true);
        print_txid(tx);
        printf("The txid changes with the signature of a P2PKH or P2SH input\n");
        print_hex("unsigned TX", serialized->str, serialized->len);
        cstr_free(serialized, true);
    }
    btc_tx_free(tx);
    if (error)
        showError(error);
    return !error;
}

/* returns false after an error, which is already printed */
static bool decodetx_command(const char* txhex)
{
    btc_tx* tx = btc_tx_new();
    const char* error = txhex ? parse_tx(txhex, tx) : "Missing tx-hex (use -x)";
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
    btc_tx* tx = btc_tx_new();
    cstring* script = NULL;
    btc_tx* spent_tx = NULL; /* only its outputs are used */
    uint64_t spent_amount = 0;
    btc_key key;
    btc_privkey_init(&key);

    if (!txhex || (!scripthex && !prevouts))
        error = "Missing tx-hex, or script-hex or prevouts (use -x, and -s or --prevouts)";
    else if (prevouts && (scripthex || amount))
        error = "The script and the amount are already in the prevouts (use either --prevouts, or -s and -a)";
    else if ((error = parse_tx(txhex, tx)))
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
    const btc_chainparams* chain = &btc_chainparams_main;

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
            if (!parse_number(optarg, 0, 0xff, &number))
                return showError("Invalid sighashtype");
            sighashtype = (int)number;
            break;
        case 'a':
            if (!parse_number(optarg, 0, MAX_AMOUNT, &number))
                return showError("Invalid amount (use satoshis)");
            amount = (uint64_t)number;
            has_amount = true;
            break;
        case 'o':
            prevouts = optarg;
            break;
        case OPT_INPUTS:
            inputs = optarg;
            break;
        case OPT_OUTPUTS:
            outputs = optarg;
            break;
        default:
            print_usage();
            exit(EXIT_FAILURE);
        }
    }

    if (!cmd) {
        /* exit if no command was provided */
        print_usage();
        exit(EXIT_FAILURE);
    }

    /* start ECC context */
    if (!btc_ecc_start())
        return showError("Initializing the ECC context failed");

    const char* pkey_error = "Missing extended key (use -p)";

    if (strcmp(cmd, "pubfrompriv") == 0) {
        /* output compressed hex pubkey from hex privkey */

        size_t sizeout = 128;
        char pubkey_hex[sizeout];
        if (!pkey)
            return showError(pkey_error);
        if (!pubkey_from_privatekey(chain, pkey, pubkey_hex, &sizeout))
            return showError("Operation failed");

        /* clean memory of private key */
        btc_mem_zero(pkey, strlen(pkey));

        /* give out hex pubkey */
        printf("pubkey: %s\n", pubkey_hex);

        /* give out p2pkh address */
        char address_p2pkh[sizeout];
        char address_p2sh_p2wpkh[sizeout];
        char address_p2wpkh[sizeout];
        char address_p2tr[sizeout];
        if (!addresses_from_pubkey(chain, pubkey_hex, address_p2pkh, address_p2sh_p2wpkh, address_p2wpkh, address_p2tr))
            return showError("Operation failed");
        printf("p2pkh address: %s\n", address_p2pkh);
        printf("p2sh-p2wpkh address: %s\n", address_p2sh_p2wpkh);
        printf("p2wpkh address: %s\n", address_p2wpkh);
        printf("p2tr address: %s\n", address_p2tr);

        /* clean memory */
        memset(pubkey_hex, 0, strlen(pubkey_hex));
        memset(address_p2pkh, 0, strlen(address_p2pkh));
        memset(address_p2sh_p2wpkh, 0, strlen(address_p2sh_p2wpkh));
        memset(address_p2tr, 0, strlen(address_p2tr));
    } else if (strcmp(cmd, "addrfrompub") == 0 || strcmp(cmd, "p2pkhaddrfrompub") == 0) {
        /* get p2pkh address from pubkey */

        size_t sizeout = 128;
        char address_p2pkh[sizeout];
        char address_p2sh_p2wpkh[sizeout];
        char address_p2wpkh[sizeout];
        char address_p2tr[sizeout];
        if (!pubkey)
            return showError("Missing public key (use -k)");
        if (!addresses_from_pubkey(chain, pubkey, address_p2pkh, address_p2sh_p2wpkh, address_p2wpkh, address_p2tr))
            return showError("Operation failed, invalid pubkey");
        printf("p2pkh address: %s\n", address_p2pkh);
        printf("p2sh-p2wpkh address: %s\n", address_p2sh_p2wpkh);
        printf("p2wpkh (bc1 / bech32) address: %s\n", address_p2wpkh);
        printf("p2tr (bc1p / bech32m) address: %s\n", address_p2tr);

        memset(pubkey, 0, strlen(pubkey));
        memset(address_p2pkh, 0, strlen(address_p2pkh));
        memset(address_p2sh_p2wpkh, 0, strlen(address_p2sh_p2wpkh));
        memset(address_p2tr, 0, strlen(address_p2tr));
    } else if (strcmp(cmd, "genkey") == 0) {
        size_t sizeout = 128;
        char newprivkey_wif[sizeout];
        char newprivkey_hex[sizeout];

        /* generate a new private key */
        if (!gen_privatekey(chain, newprivkey_wif, sizeout, newprivkey_hex))
            return showError("Generating a private key failed");
        printf("privatekey WIF: %s\n", newprivkey_wif);
        printf("privatekey HEX: %s\n", newprivkey_hex);
        btc_mem_zero(newprivkey_wif, sizeout);
        btc_mem_zero(newprivkey_hex, sizeout);
    } else if (strcmp(cmd, "hdgenmaster") == 0) {
        size_t sizeout = 128;
        char masterkey[sizeout];

        /* generate a new hd master key */
        if (!hd_gen_master(chain, masterkey, sizeout))
            return showError("Generating a master key failed");
        printf("masterkey: %s\n", masterkey);
        btc_mem_zero(masterkey, sizeout);
    } else if (strcmp(cmd, "hdprintkey") == 0) {
        if (!pkey)
            return showError(pkey_error);
        if (!hd_print_node(chain, pkey))
            return showError("Failed. Probably invalid extended key.\n");
    } else if (strcmp(cmd, "hdderive") == 0) {
        if (!pkey)
            return showError(pkey_error);
        if (!keypath)
            return showError("Missing keypath (use -m)");
        size_t sizeout = 128;
        char newextkey[sizeout];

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

                bool derived = hd_derive(chain, pkey, keypathnew, newextkey, sizeout) &&
                               hd_print_node(chain, newextkey);
                btc_free(keypathnew);
                if (!derived)
                    return showError("Deriving child key failed\n");
            }
        } else {
            if (!hd_derive(chain, pkey, keypath, newextkey, sizeout) ||
                !hd_print_node(chain, newextkey))
                return showError("Deriving child key failed\n");
        }
        btc_mem_zero(newextkey, sizeout);
    } else if (strcmp(cmd, "sign") == 0) {
        if (!sign_command(chain, txhex, scripthex, has_amount ? &amount : NULL, prevouts, inputindex, sighashtype, pkey))
            return 1;
    } else if (strcmp(cmd, "createtx") == 0) {
        if (!createtx_command(chain, inputs, outputs))
            return 1;
    } else if (strcmp(cmd, "decodetx") == 0) {
        if (!decodetx_command(txhex))
            return 1;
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
        return showError("Unknown command");
    }

    btc_ecc_stop();

    return 0;
}
