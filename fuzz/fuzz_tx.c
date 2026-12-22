/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Fuzz target for transactions. The input is a serialized transaction and
   nothing else, so every real transaction can be used as a seed. Values that
   select what to test (which input, which hash type) come from the lock time. */

#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/hash.h>
#include <btc/script.h>
#include <btc/serialize.h>
#include <btc/tx.h>

#include <string.h>

#include "fuzz.h"

/* A second implementation of the signature hash, written from BIP143 and from
   the description of the original algorithm. It writes the hashed data directly
   instead of changing a copy of the transaction, so that it doesn't share the
   mistakes of btc_tx_sighash. */
static void hash_and_free(cstring* s, uint256 out)
{
    btc_hash((const uint8_t*)s->str, s->len, out);
    cstr_free(s, true);
}

static void append_outpoint(cstring* s, const btc_tx_in* in)
{
    ser_u256(s, in->prevout.hash);
    ser_u32(s, in->prevout.n);
}

static void append_output(cstring* s, const btc_tx_out* out)
{
    ser_s64(s, out->value);
    ser_varstr(s, out->script_pubkey);
}

static void reference_sighash_witness(const btc_tx* tx, cstring* script, unsigned int index, int hashtype, uint64_t amount, uint256 out)
{
    const int anyone = hashtype & SIGHASH_ANYONECANPAY, type = hashtype & 0x1f;
    const btc_tx_in* in = vector_idx(tx->vin, index);
    uint256 prevouts = {0}, sequences = {0}, outputs = {0};

    if (!anyone) {
        cstring* s = cstr_new_sz(0);
        for (size_t i = 0; i < tx->vin->len; i++)
            append_outpoint(s, vector_idx(tx->vin, i));
        hash_and_free(s, prevouts);
    }
    if (!anyone && type != SIGHASH_SINGLE && type != SIGHASH_NONE) {
        cstring* s = cstr_new_sz(0);
        for (size_t i = 0; i < tx->vin->len; i++)
            ser_u32(s, ((btc_tx_in*)vector_idx(tx->vin, i))->sequence);
        hash_and_free(s, sequences);
    }
    if (type == SIGHASH_SINGLE ? index < tx->vout->len : type != SIGHASH_NONE) {
        cstring* s = cstr_new_sz(0);
        for (size_t i = 0; i < tx->vout->len; i++)
            if (type != SIGHASH_SINGLE || i == index)
                append_output(s, vector_idx(tx->vout, i));
        hash_and_free(s, outputs);
    }

    cstring* s = cstr_new_sz(0);
    ser_s32(s, tx->version);
    ser_u256(s, prevouts);
    ser_u256(s, sequences);
    append_outpoint(s, in);
    ser_varstr(s, script);
    ser_u64(s, amount);
    ser_u32(s, in->sequence);
    ser_u256(s, outputs);
    ser_u32(s, tx->locktime);
    ser_s32(s, hashtype);
    hash_and_free(s, out);
}

/* returns false if there is no valid hash */
static int reference_sighash_legacy(const btc_tx* tx, const cstring* script, unsigned int index, int hashtype, uint256 out)
{
    const int anyone = hashtype & SIGHASH_ANYONECANPAY, type = hashtype & 0x1f;
    const int none = type == SIGHASH_NONE, single = type == SIGHASH_SINGLE;
    cstring* clean = cstr_new_sz(0); /* script without OP_CODESEPARATOR */

    if ((script->len && !btc_script_copy_without_op_codeseperator(script, clean)) || (single && index >= tx->vout->len)) {
        cstr_free(clean, true);
        return false;
    }

    cstring* s = cstr_new_sz(0);
    ser_s32(s, tx->version);
    ser_varlen(s, anyone ? 1 : tx->vin->len);
    for (size_t i = 0; i < tx->vin->len; i++) {
        const btc_tx_in* in = vector_idx(tx->vin, i);
        if (anyone && i != index)
            continue;
        append_outpoint(s, in);
        ser_varstr(s, i == index ? clean : NULL);
        ser_u32(s, i != index && (none || single) ? 0 : in->sequence);
    }
    ser_varlen(s, none ? 0 : (single ? index + 1 : tx->vout->len));
    for (size_t i = 0; i < tx->vout->len; i++) {
        if (none || (single && i > index))
            break;
        if (single && i < index) {
            ser_s64(s, -1);
            ser_varlen(s, 0);
        } else {
            append_output(s, vector_idx(tx->vout, i));
        }
    }
    ser_u32(s, tx->locktime);
    ser_s32(s, hashtype);
    cstr_free(clean, true);
    hash_and_free(s, out);
    return true;
}

static void check_sighash(const btc_tx* tx, cstring* script, unsigned int index)
{
    /* the last one is arbitrary: old blocks contain undefined hash types */
    const int hashtypes[] = {
        SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ALL | SIGHASH_ANYONECANPAY,
        SIGHASH_NONE | SIGHASH_ANYONECANPAY, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY, (int)tx->locktime};
    const uint64_t amount = (uint64_t)tx->locktime * 100000007;

    for (size_t i = 0; i < sizeof(hashtypes) / sizeof(hashtypes[0]); i++) {
        uint256 hash = {0}, expected = {0};
        FUZZ_CHECK(btc_tx_sighash(tx, script, index, hashtypes[i], amount, SIGVERSION_WITNESS_V0, hash));
        reference_sighash_witness(tx, script, index, hashtypes[i], amount, expected);
        FUZZ_CHECK(memcmp(hash, expected, sizeof(hash)) == 0);

        const int ok = reference_sighash_legacy(tx, script, index, hashtypes[i], expected);
        FUZZ_CHECK((btc_tx_sighash(tx, script, index, hashtypes[i], amount, SIGVERSION_BASE, hash) != 0) == ok);
        FUZZ_CHECK(!ok || memcmp(hash, expected, sizeof(hash)) == 0);
    }
}

/* signs one input and verifies the signature */
static void check_sign(btc_tx* tx, const cstring* script, unsigned int index)
{
    static const btc_key key = {{0x11, 0x22, 0x33}};
    const enum btc_tx_out_type type = btc_script_classify(script, NULL);
    unsigned char der[73];
    uint256 hash;
    uint8_t compact[64];
    int derlen = 0;
    btc_pubkey pubkey;

    if (type == BTC_TX_NONSTANDARD)
        return; /* the signature would be the same as for the other unknown types */

    cstring* before = cstr_new_sz(256);
    btc_tx_serialize(before, tx, true);
    const enum btc_tx_sign_result res = btc_tx_sign_input(tx, script, 1000, &key, (int)index, SIGHASH_ALL, compact, der, &derlen);
    if (type == BTC_TX_WITNESS_V1_TAPROOT) {
        /* no ECDSA signature, and the transaction stays the same */
        cstring* now = cstr_new_sz(256);
        btc_tx_serialize(now, tx, true);
        FUZZ_CHECK(res == BTC_SIGN_UNKNOWN_SCRIPT_TYPE && derlen == 0);
        FUZZ_CHECK(cstr_equal(before, now));
        cstr_free(now, true);
        cstr_free(before, true);
        return;
    }
    cstr_free(before, true);
    FUZZ_CHECK(res == BTC_SIGN_OK || res == BTC_SIGN_NO_KEY_MATCH || res == BTC_SIGN_UNKNOWN_SCRIPT_TYPE);
    FUZZ_CHECK(derlen > 1 && derlen <= (int)sizeof(der) && der[derlen - 1] == SIGHASH_ALL);

    if (type == BTC_TX_PUBKEYHASH) {
        FUZZ_CHECK(btc_tx_sighash(tx, script, index, SIGHASH_ALL, 1000, SIGVERSION_BASE, hash));
        FUZZ_CHECK(btc_pubkey_from_key(&key, &pubkey));
        FUZZ_CHECK(btc_pubkey_verify_sig(&pubkey, hash, der, derlen - 1));
    }
    if (type == BTC_TX_WITNESS_V0_PUBKEYHASH || type == BTC_TX_SCRIPTHASH) {
        const btc_tx_in* in = vector_idx(tx->vin, index);
        FUZZ_CHECK(in->witness_stack->len == 2);
        FUZZ_CHECK((in->script_sig->len == 0) == (type == BTC_TX_WITNESS_V0_PUBKEYHASH));
    }
}

static void test_tx(const uint8_t* data, size_t size, btc_bool allow_witness)
{
    btc_tx* tx = btc_tx_new();
    btc_tx* copy = btc_tx_new();
    cstring* s = cstr_new_sz(size);
    size_t consumed = SIZE_MAX;
    uint256 txid, hash;

    if (!btc_tx_deserialize(data, size, tx, &consumed, allow_witness)) {
        FUZZ_CHECK(consumed == 0);
        goto out;
    }

    /* there is only one way to serialize a transaction */
    FUZZ_CHECK(consumed <= size);
    btc_tx_serialize(s, tx, allow_witness);
    FUZZ_CHECK(s->len == consumed && memcmp(s->str, data, consumed) == 0);
    FUZZ_CHECK(allow_witness || !btc_tx_has_witness(tx));

    /* a copy is the same transaction */
    btc_tx_copy(copy, tx);
    cstr_resize(s, 0);
    btc_tx_serialize(s, copy, allow_witness);
    FUZZ_CHECK(s->len == consumed && memcmp(s->str, data, consumed) == 0);

    /* the txid doesn't include the witness */
    cstr_resize(s, 0);
    btc_tx_serialize(s, tx, false);
    btc_hash((const uint8_t*)s->str, s->len, hash);
    btc_tx_hash(tx, txid);
    FUZZ_CHECK(memcmp(txid, hash, sizeof(txid)) == 0);

    btc_tx_is_coinbase(tx);
    if (tx->vin->len > 0) {
        const unsigned int index = tx->locktime % tx->vin->len;
        cstring* script = tx->vout->len > 0 ? ((btc_tx_out*)vector_idx(tx->vout, 0))->script_pubkey :
                                              ((btc_tx_in*)vector_idx(tx->vin, 0))->script_sig;
        check_sighash(tx, script, index);
        /* an input that doesn't exist */
        FUZZ_CHECK(!btc_tx_sighash(tx, script, tx->vin->len, SIGHASH_ALL, 0, SIGVERSION_BASE, hash));
        check_sign(copy, script, index);
    }

out:
    cstr_free(s, true);
    btc_tx_free(copy);
    btc_tx_free(tx);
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
    test_tx(data, size, true);
    test_tx(data, size, false);
    return 0;
}
