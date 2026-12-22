/*

 The MIT License (MIT)

 Copyright 2012 exMULTI, Inc.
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

#include <btc/script.h>

#include <string.h>

#include <btc/buffer.h>
#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/ripemd160.h>
#include <btc/serialize.h>

#include "crypto_common.h"


/* Reads one opcode and, for push operations, the length of the pushed data.
   On success, data_len bytes are guaranteed to be available in buf. */
static btc_bool btc_script_read_op(struct const_buffer* buf, unsigned char* opcode, uint32_t* data_len)
{
    *data_len = 0;
    if (!deser_bytes(opcode, buf, 1))
        return false;

    if (*opcode < OP_PUSHDATA1) {
        *data_len = *opcode;
    } else if (*opcode == OP_PUSHDATA1) {
        uint8_t v8;
        if (!deser_bytes(&v8, buf, 1))
            return false;
        *data_len = v8;
    } else if (*opcode == OP_PUSHDATA2) {
        uint16_t v16;
        if (!deser_u16(&v16, buf))
            return false;
        *data_len = v16;
    } else if (*opcode == OP_PUSHDATA4) {
        if (!deser_u32(data_len, buf))
            return false;
    }
    return *data_len <= buf->len;
}

btc_bool btc_script_copy_without_op_codeseperator(const cstring* script_in, cstring* script_out)
{
    if (script_in->len == 0)
        return false; /* EOF */

    struct const_buffer buf = {script_in->str, script_in->len};
    while (buf.len > 0) {
        const unsigned char* op_start = buf.p;
        unsigned char opcode;
        uint32_t data_len;

        if (!btc_script_read_op(&buf, &opcode, &data_len) || !deser_skip(&buf, data_len))
            return false;

        /* copy the opcode together with its push length and data */
        if (opcode != OP_CODESEPARATOR)
            cstr_append_buf(script_out, op_start, (const unsigned char*)buf.p - op_start);
    }

    return true;
}

btc_script_op* btc_script_op_new()
{
    btc_script_op* script_op;
    script_op = btc_calloc(1, sizeof(btc_script_op));

    return script_op;
}


void btc_script_op_free(btc_script_op* script_op)
{
    if (script_op->data) {
        btc_free(script_op->data);
        script_op->data = NULL;
    }
    script_op->datalen = 0;
    script_op->op = OP_0;
}

void btc_script_op_free_cb(void* data)
{
    if (!data)
        return;

    btc_script_op* script_op = data;
    btc_script_op_free(script_op);

    btc_free(script_op);
}

btc_bool btc_script_get_ops(const cstring* script_in, vector* ops_out)
{
    if (script_in->len == 0)
        return false; /* EOF */

    struct const_buffer buf = {script_in->str, script_in->len};
    while (buf.len > 0) {
        unsigned char opcode;
        uint32_t data_len;
        if (!btc_script_read_op(&buf, &opcode, &data_len))
            return false;

        btc_script_op* op = btc_script_op_new();
        op->op = opcode;
        if (data_len > 0) {
            op->data = btc_malloc(data_len);
            deser_bytes(op->data, &buf, data_len);
            op->datalen = data_len;
        }
        vector_add(ops_out, op);
    }

    return true;
}

/* The standard scripts are exact byte templates. The same data pushed with
   OP_PUSHDATA1/2/4 is a different script (consensus rules do not treat it as P2SH). */
static inline btc_bool btc_script_is_direct_push(const btc_script_op* op)
{
    return op->op < OP_PUSHDATA1 && op->datalen == (size_t)op->op;
}

static btc_bool btc_script_is_op(const btc_script_op* op, enum opcodetype opcode)
{
    return (op->op == opcode);
}

static btc_bool btc_script_is_op_pubkey(const btc_script_op* op)
{
    if (!btc_script_is_direct_push(op))
        return false;
    if (op->datalen != BTC_ECKEY_COMPRESSED_LENGTH && op->datalen != BTC_ECKEY_UNCOMPRESSED_LENGTH)
        return false;
    if (btc_pubkey_get_length(op->data[0]) != op->datalen) {
        return false;
    }
    return true;
}

static btc_bool btc_script_is_op_pubkeyhash(const btc_script_op* op)
{
    if (!btc_script_is_direct_push(op))
        return false;
    if (op->datalen != 20)
        return false;
    return true;
}

// OP_PUBKEY, OP_CHECKSIG
btc_bool btc_script_is_pubkey(const vector* ops, vector* data_out)
{
    if ((ops->len == 2) &&
            btc_script_is_op(vector_idx(ops, 1), OP_CHECKSIG) &&
            btc_script_is_op_pubkey(vector_idx(ops, 0))) {
        if (data_out) {
            //copy the full pubkey (33 or 65) in case of a non empty vector
            const btc_script_op* op = vector_idx(ops, 0);
            uint8_t* buffer = btc_calloc(1, op->datalen);
            memcpy(buffer, op->data, op->datalen);
            vector_add(data_out, buffer);
        }
        return true;
    }
    return false;
}

// OP_DUP, OP_HASH160, OP_PUBKEYHASH, OP_EQUALVERIFY, OP_CHECKSIG,
btc_bool btc_script_is_pubkeyhash(const vector* ops, vector* data_out)
{
    if ((ops->len == 5) &&
        btc_script_is_op(vector_idx(ops, 0), OP_DUP) &&
        btc_script_is_op(vector_idx(ops, 1), OP_HASH160) &&
        btc_script_is_op_pubkeyhash(vector_idx(ops, 2)) &&
        btc_script_is_op(vector_idx(ops, 3), OP_EQUALVERIFY) &&
        btc_script_is_op(vector_idx(ops, 4), OP_CHECKSIG)) {
        if (data_out) {
            //copy the data (hash160) in case of a non empty vector
            const btc_script_op* op = vector_idx(ops, 2);
            uint8_t* buffer = btc_calloc(1, sizeof(uint160));
            memcpy(buffer, op->data, sizeof(uint160));
            vector_add(data_out, buffer);
        }
        return true;
    }
    return false;
}

// OP_HASH160, OP_PUBKEYHASH, OP_EQUAL
btc_bool btc_script_is_scripthash(const vector* ops, vector* data_out)
{
    if ((ops->len == 3) &&
            btc_script_is_op(vector_idx(ops, 0), OP_HASH160) &&
            btc_script_is_op_pubkeyhash(vector_idx(ops, 1)) &&
            btc_script_is_op(vector_idx(ops, 2), OP_EQUAL)) {

        if (data_out) {
            //copy the data (hash160) in case of a non empty vector
            const btc_script_op* op = vector_idx(ops, 1);
            uint8_t* buffer = btc_calloc(1, sizeof(uint160));
            memcpy(buffer, op->data, sizeof(uint160));
            vector_add(data_out, buffer);
        }

        return true;
    }
    return false;
}

/* returns the number 1-16 that OP_1-OP_16 stands for, 0 for all other opcodes */
static unsigned int btc_script_op_smallint(const btc_script_op* op)
{
    return (op->op >= OP_1 && op->op <= OP_16) ? op->op - OP_1 + 1 : 0;
}

btc_bool btc_script_is_multisig(const vector* ops)
{
    if ((ops->len < 4) || (ops->len > (16 + 3)) ||
        !btc_script_is_op(vector_idx(ops, ops->len - 1), OP_CHECKMULTISIG))
        return false;

    /* m-of-n: 1 <= m <= n, and n must be the amount of public keys */
    const unsigned int m = btc_script_op_smallint(vector_idx(ops, 0));
    const unsigned int n = btc_script_op_smallint(vector_idx(ops, ops->len - 2));
    if (m == 0 || m > n || n != ops->len - 3)
        return false;

    unsigned int i;
    for (i = 1; i < (ops->len - 2); i++)
        if (!btc_script_is_op_pubkey(vector_idx(ops, i)))
            return false;

    return true;
}

enum btc_tx_out_type btc_script_classify_ops(const vector* ops)
{
    if (btc_script_is_pubkeyhash(ops, NULL))
        return BTC_TX_PUBKEYHASH;
    if (btc_script_is_scripthash(ops, NULL))
        return BTC_TX_SCRIPTHASH;
    if (btc_script_is_pubkey(ops, NULL))
        return BTC_TX_PUBKEY;
    if (btc_script_is_multisig(ops))
        return BTC_TX_MULTISIG;

    return BTC_TX_NONSTANDARD;
}

enum btc_tx_out_type btc_script_classify(const cstring* script, vector* data_out)
{
    //INFO: could be speed up by not forming a vector
    //      and directly parse the script cstring

    enum btc_tx_out_type tx_out_type = BTC_TX_NONSTANDARD;
    vector* ops = vector_new(10, btc_script_op_free_cb);
    if (!btc_script_get_ops(script, ops)) {
        /* a script that can't be parsed can't be spent */
        vector_free(ops, true);
        return BTC_TX_NONSTANDARD;
    }

    if (btc_script_is_pubkeyhash(ops, data_out))
        tx_out_type = BTC_TX_PUBKEYHASH;
    if (btc_script_is_scripthash(ops, data_out))
        tx_out_type = BTC_TX_SCRIPTHASH;
    if (btc_script_is_pubkey(ops, data_out))
        tx_out_type = BTC_TX_PUBKEY;
    if (btc_script_is_multisig(ops))
        tx_out_type = BTC_TX_MULTISIG;
    uint8_t version = 0;
    uint8_t witness_program[40] = {0};
    int witness_program_len = 0;
    if (btc_script_is_witnessprogram(script, &version, witness_program, &witness_program_len)) {
        enum btc_tx_out_type witness_type = BTC_TX_NONSTANDARD;
        if (version == 0 && witness_program_len == 20)
            witness_type = BTC_TX_WITNESS_V0_PUBKEYHASH;
        else if (version == 0 && witness_program_len == 32)
            witness_type = BTC_TX_WITNESS_V0_SCRIPTHASH;
        else if (version == 1 && witness_program_len == 32)
            witness_type = BTC_TX_WITNESS_V1_TAPROOT;
        if (witness_type != BTC_TX_NONSTANDARD) {
            tx_out_type = witness_type;
            if (data_out) {
                uint8_t *witness_program_cpy = btc_calloc(1, witness_program_len);
                memcpy(witness_program_cpy, witness_program, witness_program_len);
                vector_add(data_out, witness_program_cpy);
            }
        }
    }
    vector_free(ops, true);
    return tx_out_type;
}


enum opcodetype btc_encode_op_n(const int n)
{
    if (n < 0 || n > 16)
        return OP_INVALIDOPCODE;
    if (n == 0)
        return OP_0;
    return (enum opcodetype)(OP_1 + n - 1);
}


void btc_script_append_op(cstring* script_in, enum opcodetype op)
{
    /* don't append &op, its first byte is only the opcode on little endian hosts */
    cstr_append_c(script_in, (char)op);
}


void btc_script_append_pushdata(cstring* script_in, const unsigned char* data, const size_t datalen)
{
    if (datalen < OP_PUSHDATA1) {
        cstr_append_c(script_in, (char)datalen);
    } else if (datalen <= 0xff) {
        btc_script_append_op(script_in, OP_PUSHDATA1);
        cstr_append_c(script_in, (char)datalen);
    } else if (datalen <= 0xffff) {
        btc_script_append_op(script_in, OP_PUSHDATA2);
        uint8_t v[2];
        write_le16(v, (uint16_t)datalen);
        cstr_append_buf(script_in, v, sizeof(v));
    } else {
        btc_script_append_op(script_in, OP_PUSHDATA4);
        uint8_t v[4];
        write_le32(v, (uint32_t)datalen);
        cstr_append_buf(script_in, v, sizeof(v));
    }
    cstr_append_buf(script_in, data, datalen);
}

btc_bool btc_script_build_multisig(cstring* script_in, const unsigned int required_signatures, const vector* pubkeys_chars)
{
    cstr_resize(script_in, 0); //clear script

    /* everything else than 1 <= m <= n can never (or by everyone) be spent */
    if (required_signatures < 1 || required_signatures > pubkeys_chars->len || pubkeys_chars->len > 16)
        return false;
    btc_script_append_op(script_in, btc_encode_op_n(required_signatures));

    int i;
    for (i = 0; i < (int)pubkeys_chars->len; i++) {
        btc_pubkey* pkey = pubkeys_chars->data[i];
        btc_script_append_pushdata(script_in, pkey->pubkey, (pkey->compressed ? BTC_ECKEY_COMPRESSED_LENGTH : BTC_ECKEY_UNCOMPRESSED_LENGTH));
    }

    btc_script_append_op(script_in, btc_encode_op_n((int)pubkeys_chars->len));
    btc_script_append_op(script_in, OP_CHECKMULTISIG);

    return true;
}

btc_bool btc_script_build_p2pkh(cstring* script_in, const uint160 hash160)
{
    cstr_resize(script_in, 0); //clear script

    btc_script_append_op(script_in, OP_DUP);
    btc_script_append_op(script_in, OP_HASH160);


    btc_script_append_pushdata(script_in, (unsigned char*)hash160, sizeof(uint160));
    btc_script_append_op(script_in, OP_EQUALVERIFY);
    btc_script_append_op(script_in, OP_CHECKSIG);

    return true;
}

btc_bool btc_script_build_p2wpkh(cstring* script_in, const uint160 hash160)
{
    cstr_resize(script_in, 0); //clear script

    btc_script_append_op(script_in, OP_0);
    btc_script_append_pushdata(script_in, (unsigned char*)hash160, sizeof(uint160));

    return true;
}

btc_bool btc_script_build_witnessprogram(cstring* script_in, const int version, const uint8_t* program, const size_t programlen)
{
    cstr_resize(script_in, 0); //clear script

    if (version < 0 || version > 16 || programlen < 2 || programlen > 40)
        return false;
    /* only P2WPKH and P2WSH are defined for version 0 */
    if (version == 0 && programlen != 20 && programlen != 32)
        return false;

    btc_script_append_op(script_in, btc_encode_op_n(version));
    btc_script_append_pushdata(script_in, program, programlen);

    return true;
}

btc_bool btc_script_build_p2sh(cstring* script_in, const uint160 hash160)
{
    cstr_resize(script_in, 0); //clear script
    btc_script_append_op(script_in, OP_HASH160);
    btc_script_append_pushdata(script_in, (unsigned char*)hash160, sizeof(uint160));
    btc_script_append_op(script_in, OP_EQUAL);

    return true;
}

btc_bool btc_script_get_scripthash(const cstring* script_in, uint160 scripthash)
{
    if (!script_in) {
        return false;
    }
    uint256 hash;
    btc_hash_sngl_sha256((const unsigned char *)script_in->str, script_in->len, hash);
    btc_ripemd160(hash, sizeof(hash), scripthash);

    return true;
}

const char * btc_tx_out_type_to_str(const enum btc_tx_out_type type) {
    if (type == BTC_TX_PUBKEY) {
        return "TX_PUBKEY";
    }
    else if (type == BTC_TX_PUBKEYHASH) {
        return "TX_PUBKEYHASH";
    }
    else if (type == BTC_TX_SCRIPTHASH) {
        return "TX_SCRIPTHASH";
    }
    else if (type == BTC_TX_MULTISIG) {
        return "TX_MULTISIG";
    }
    else if (type == BTC_TX_WITNESS_V0_PUBKEYHASH) {
        return "TX_WITNESS_V0_PUBKEYHASH";
    }
    else if (type == BTC_TX_WITNESS_V0_SCRIPTHASH) {
        return "TX_WITNESS_V0_SCRIPTHASH";
    }
    else if (type == BTC_TX_WITNESS_V1_TAPROOT) {
        return "TX_WITNESS_V1_TAPROOT";
    }
    else {
        return "TX_NONSTANDARD";
    }
}

// A witness program is any valid script that consists of a 1-byte push opcode
// followed by a data push between 2 and 40 bytes.
btc_bool btc_script_is_witnessprogram(const cstring* script, uint8_t* version_out, uint8_t *program_out, int *programm_len_out)
{
    if (!script || !version_out || !program_out || !programm_len_out) {
        return false;
    }
    if (script->len < 4 || script->len > 42) {
        return false;
    }
    const uint8_t* data = (const uint8_t*)script->str;
    if (data[0] != OP_0 && (data[0] < OP_1 || data[0] > OP_16)) {
        return false;
    }
    if ((size_t)data[1] + 2 != script->len) {
        return false;
    }
    *version_out = (data[0] == OP_0) ? 0 : data[0] - OP_1 + 1;
    memcpy(program_out, data + 2, script->len - 2);
    *programm_len_out = (int)(script->len - 2);
    return true;
}
