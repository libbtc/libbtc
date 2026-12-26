/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Fuzz target for scripts. The input is a script. */

#include <btc/memory.h>
#include <btc/script.h>

#include <string.h>

#include "fuzz.h"

/* length of a public key according to its first byte */
static size_t pubkey_size(uint8_t header)
{
    if (header == 2 || header == 3)
        return 33;
    return header == 4 || header == 6 || header == 7 ? 65 : 0;
}

/* returns the length of a push of a public key at the start of p, or 0 */
static size_t pubkey_push(const uint8_t* p, size_t n)
{
    return n >= 2 && p[0] && p[0] == pubkey_size(p[1]) && n >= (size_t)p[0] + 1 ? (size_t)p[0] + 1 : 0;
}

/* A second implementation of btc_script_classify, which compares the bytes. The
   data that is part of the script starts at *found. */
static enum btc_tx_out_type reference_classify(const uint8_t* p, size_t n, const uint8_t** found, size_t* found_len)
{
    *found = NULL;
    *found_len = 0;
    if (n == 25 && p[0] == OP_DUP && p[1] == OP_HASH160 && p[2] == 20 && p[23] == OP_EQUALVERIFY && p[24] == OP_CHECKSIG) {
        *found = p + 3;
        *found_len = 20;
        return BTC_TX_PUBKEYHASH;
    }
    if (n == 23 && p[0] == OP_HASH160 && p[1] == 20 && p[22] == OP_EQUAL) {
        *found = p + 2;
        *found_len = 20;
        return BTC_TX_SCRIPTHASH;
    }
    if ((n == 22 && p[0] == OP_0 && p[1] == 20) || (n == 34 && p[0] == OP_0 && p[1] == 32)) {
        *found = p + 2;
        *found_len = n - 2;
        return n == 22 ? BTC_TX_WITNESS_V0_PUBKEYHASH : BTC_TX_WITNESS_V0_SCRIPTHASH;
    }
    if (n == 34 && p[0] == OP_1 && p[1] == 32) {
        *found = p + 2;
        *found_len = 32;
        return BTC_TX_WITNESS_V1_TAPROOT;
    }
    if (n > 2 && pubkey_push(p, n) == n - 1 && p[n - 1] == OP_CHECKSIG) {
        *found = p + 1;
        *found_len = n - 2;
        return BTC_TX_PUBKEY;
    }
    if (n > 3 && p[0] >= OP_1 && p[0] <= OP_16) {
        size_t pos = 1, keys = 0, len;
        while ((len = pubkey_push(p + pos, n - pos)) > 0) {
            pos += len;
            keys++;
        }
        if (pos + 2 == n && keys >= 1 && keys <= 16 && p[pos] == OP_1 + keys - 1 && p[pos + 1] == OP_CHECKMULTISIG && p[0] <= p[pos])
            return BTC_TX_MULTISIG;
    }
    if (n > 0 && p[0] == OP_RETURN) {
        size_t pos = 1;
        while (pos < n && p[pos] <= OP_16) {
            const uint8_t op = p[pos++];
            const size_t size_len = op == OP_PUSHDATA1 ? 1 : (op == OP_PUSHDATA2 ? 2 : (op == OP_PUSHDATA4 ? 4 : 0));
            size_t len = op < OP_PUSHDATA1 ? op : 0;
            if (n - pos < size_len)
                return BTC_TX_NONSTANDARD;
            for (size_t i = 0; i < size_len; i++)
                len |= (size_t)p[pos + i] << (8 * i);
            pos += size_len;
            if (n - pos < len)
                return BTC_TX_NONSTANDARD;
            pos += len;
        }
        if (pos == n)
            return BTC_TX_NULL_DATA;
    }
    return BTC_TX_NONSTANDARD;
}

/* the list of operations has to describe the script completely */
static void check_ops(const cstring* script)
{
    const uint8_t* p = (const uint8_t*)script->str;
    vector* ops = vector_new(8, btc_script_op_free_cb);
    cstring* expected = cstr_new_sz(script->len); /* without OP_CODESEPARATOR */
    cstring* stripped = cstr_new_sz(script->len);
    const bool valid = btc_script_get_ops(script, ops);
    size_t pos = 0;

    for (size_t i = 0; i < ops->len; i++) {
        const btc_script_op* op = vector_idx(ops, i);
        const size_t start = pos;
        size_t len = op->op, prefix = 0;
        FUZZ_CHECK(pos < script->len && p[pos] == op->op);
        pos++;
        if (op->op == OP_PUSHDATA1)
            prefix = 1;
        else if (op->op == OP_PUSHDATA2)
            prefix = 2;
        else if (op->op == OP_PUSHDATA4)
            prefix = 4;
        else if (op->op > OP_PUSHDATA4)
            len = 0;
        if (prefix) {
            len = 0;
            FUZZ_CHECK(script->len - pos >= prefix);
            for (size_t j = 0; j < prefix; j++)
                len |= (size_t)p[pos + j] << (8 * j);
            pos += prefix;
        }
        FUZZ_CHECK(op->datalen == len && script->len - pos >= len);
        FUZZ_CHECK(len == 0 || memcmp(op->data, p + pos, len) == 0);
        pos += len;
        if (op->op != OP_CODESEPARATOR)
            cstr_append_buf(expected, p + start, pos - start);
    }
    /* invalid scripts stop at the first operation that can't be read */
    FUZZ_CHECK(valid ? pos == script->len && script->len > 0 : pos < script->len || script->len == 0);

    FUZZ_CHECK(btc_script_copy_without_op_codeseparator(script, stripped) == valid);
    FUZZ_CHECK(!valid || cstr_equal(expected, stripped));

    cstr_free(stripped, true);
    cstr_free(expected, true);
    vector_free(ops, true);
}

static void check_classify(const cstring* script)
{
    const uint8_t* found;
    size_t found_len;
    vector* data = vector_new(1, btc_free);
    const enum btc_tx_out_type type = btc_script_classify(script, data);

    FUZZ_CHECK(type == reference_classify((const uint8_t*)script->str, script->len, &found, &found_len));
    FUZZ_CHECK(type == btc_script_classify(script, NULL));
    FUZZ_CHECK(data->len == (found ? 1 : 0));
    FUZZ_CHECK(!found || memcmp(vector_idx(data, 0), found, found_len) == 0);
    btc_tx_out_type_to_str(type);
    vector_free(data, true);
}

static void check_witness_program(const cstring* script)
{
    uint8_t version, program[40];
    int len;
    if (!btc_script_is_witnessprogram(script, &version, program, &len))
        return;

    /* the same program has to result in the same script */
    cstring* rebuilt = cstr_new_sz(42);
    const int defined = version > 0 || len == 20 || len == 32;
    FUZZ_CHECK((btc_script_build_witnessprogram(rebuilt, version, program, (size_t)len) != 0) == defined);
    FUZZ_CHECK(!defined || cstr_equal(script, rebuilt));
    cstr_free(rebuilt, true);
}

/* what has been pushed can be read again */
static void check_push(const uint8_t* data, size_t size)
{
    cstring* script = cstr_new_sz(size + 5);
    vector* ops = vector_new(1, btc_script_op_free_cb);
    btc_script_append_pushdata(script, data, size);
    FUZZ_CHECK(btc_script_get_ops(script, ops) && ops->len == 1);
    const btc_script_op* op = vector_idx(ops, 0);
    FUZZ_CHECK(op->datalen == size && (size == 0 || memcmp(op->data, data, size) == 0));
    vector_free(ops, true);
    cstr_free(script, true);
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    cstring* script = cstr_new_buf(data, size);
    check_ops(script);
    check_classify(script);
    check_witness_program(script);
    check_push(data, size);
    cstr_free(script, true);
    return 0;
}
