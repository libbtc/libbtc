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

//! @file
//! @ingroup blocks
//! Scripts: build the usual ones, take a script apart, and find out its type.
//!
//! A script is a cstring with the raw bytes. libbtc doesn't execute scripts, so it can't tell whether an input is allowed
//! to spend an output. The functions that build a script replace the content of the string, the ones with `append` in
//! their name add something at its end.

#ifndef __LIBBTC_SCRIPT_H__
#define __LIBBTC_SCRIPT_H__

#include "btc.h"
#include "cstr.h"
#include "ecc_key.h"
#include "vector.h"

LIBBTC_BEGIN_DECL

//! The algorithm for the signature hash, for btc_tx_sighash()
enum btc_sig_version {
    SIGVERSION_BASE = 0,       //!< the original one, for inputs without a witness
    SIGVERSION_WITNESS_V0 = 1, //!< for SegWit version 0 (BIP143)
};

//! The part of the transaction that a signature commits to. SIGHASH_ANYONECANPAY can be added to the others.
enum {
    SIGHASH_DEFAULT = 0,         //!< only for Taproot, the same as SIGHASH_ALL, but the signature is one byte shorter
    SIGHASH_ALL = 1,             //!< all inputs and all outputs. The usual one
    SIGHASH_NONE = 2,            //!< all inputs, but no output. Everybody can change where the coins go
    SIGHASH_SINGLE = 3,          //!< all inputs, and the output with the same index as the input
    SIGHASH_ANYONECANPAY = 0x80, //!< only this input, others can be added
};

//! The opcodes of a script. The values from 0x01 to 0x4b have no name, they push this number of bytes.
enum opcodetype {
    // push value
    OP_0 = 0x00,
    OP_FALSE = OP_0,
    OP_PUSHDATA1 = 0x4c,
    OP_PUSHDATA2 = 0x4d,
    OP_PUSHDATA4 = 0x4e,
    OP_1NEGATE = 0x4f,
    OP_RESERVED = 0x50,
    OP_1 = 0x51,
    OP_TRUE = OP_1,
    OP_2 = 0x52,
    OP_3 = 0x53,
    OP_4 = 0x54,
    OP_5 = 0x55,
    OP_6 = 0x56,
    OP_7 = 0x57,
    OP_8 = 0x58,
    OP_9 = 0x59,
    OP_10 = 0x5a,
    OP_11 = 0x5b,
    OP_12 = 0x5c,
    OP_13 = 0x5d,
    OP_14 = 0x5e,
    OP_15 = 0x5f,
    OP_16 = 0x60,

    // control
    OP_NOP = 0x61,
    OP_VER = 0x62,
    OP_IF = 0x63,
    OP_NOTIF = 0x64,
    OP_VERIF = 0x65,
    OP_VERNOTIF = 0x66,
    OP_ELSE = 0x67,
    OP_ENDIF = 0x68,
    OP_VERIFY = 0x69,
    OP_RETURN = 0x6a,

    // stack ops
    OP_TOALTSTACK = 0x6b,
    OP_FROMALTSTACK = 0x6c,
    OP_2DROP = 0x6d,
    OP_2DUP = 0x6e,
    OP_3DUP = 0x6f,
    OP_2OVER = 0x70,
    OP_2ROT = 0x71,
    OP_2SWAP = 0x72,
    OP_IFDUP = 0x73,
    OP_DEPTH = 0x74,
    OP_DROP = 0x75,
    OP_DUP = 0x76,
    OP_NIP = 0x77,
    OP_OVER = 0x78,
    OP_PICK = 0x79,
    OP_ROLL = 0x7a,
    OP_ROT = 0x7b,
    OP_SWAP = 0x7c,
    OP_TUCK = 0x7d,

    // splice ops
    OP_CAT = 0x7e,
    OP_SUBSTR = 0x7f,
    OP_LEFT = 0x80,
    OP_RIGHT = 0x81,
    OP_SIZE = 0x82,

    // bit logic
    OP_INVERT = 0x83,
    OP_AND = 0x84,
    OP_OR = 0x85,
    OP_XOR = 0x86,
    OP_EQUAL = 0x87,
    OP_EQUALVERIFY = 0x88,
    OP_RESERVED1 = 0x89,
    OP_RESERVED2 = 0x8a,

    // numeric
    OP_1ADD = 0x8b,
    OP_1SUB = 0x8c,
    OP_2MUL = 0x8d,
    OP_2DIV = 0x8e,
    OP_NEGATE = 0x8f,
    OP_ABS = 0x90,
    OP_NOT = 0x91,
    OP_0NOTEQUAL = 0x92,

    OP_ADD = 0x93,
    OP_SUB = 0x94,
    OP_MUL = 0x95,
    OP_DIV = 0x96,
    OP_MOD = 0x97,
    OP_LSHIFT = 0x98,
    OP_RSHIFT = 0x99,

    OP_BOOLAND = 0x9a,
    OP_BOOLOR = 0x9b,
    OP_NUMEQUAL = 0x9c,
    OP_NUMEQUALVERIFY = 0x9d,
    OP_NUMNOTEQUAL = 0x9e,
    OP_LESSTHAN = 0x9f,
    OP_GREATERTHAN = 0xa0,
    OP_LESSTHANOREQUAL = 0xa1,
    OP_GREATERTHANOREQUAL = 0xa2,
    OP_MIN = 0xa3,
    OP_MAX = 0xa4,

    OP_WITHIN = 0xa5,

    // crypto
    OP_RIPEMD160 = 0xa6,
    OP_SHA1 = 0xa7,
    OP_SHA256 = 0xa8,
    OP_HASH160 = 0xa9,
    OP_HASH256 = 0xaa,
    OP_CODESEPARATOR = 0xab,
    OP_CHECKSIG = 0xac,
    OP_CHECKSIGVERIFY = 0xad,
    OP_CHECKMULTISIG = 0xae,
    OP_CHECKMULTISIGVERIFY = 0xaf,

    // expansion
    OP_NOP1 = 0xb0,
    OP_NOP2 = 0xb1,
    OP_CHECKLOCKTIMEVERIFY = OP_NOP2,
    OP_NOP3 = 0xb2,
    OP_NOP4 = 0xb3,
    OP_NOP5 = 0xb4,
    OP_NOP6 = 0xb5,
    OP_NOP7 = 0xb6,
    OP_NOP8 = 0xb7,
    OP_NOP9 = 0xb8,
    OP_NOP10 = 0xb9,

    // only in Tapscript (BIP342)
    OP_CHECKSIGADD = 0xba,

    OP_INVALIDOPCODE = 0xff,
};

//! The types of output scripts.
enum btc_tx_out_type {
    BTC_TX_INVALID = -1,          //!< not used
    BTC_TX_NONSTANDARD,           //!< everything else, for example future versions of SegWit
    BTC_TX_PUBKEY,                //!< P2PK: a public key and OP_CHECKSIG
    BTC_TX_PUBKEYHASH,            //!< P2PKH
    BTC_TX_SCRIPTHASH,            //!< P2SH, also P2SH-P2WPKH, because the output doesn't show the difference
    BTC_TX_MULTISIG,              //!< m of n public keys, directly in the output
    BTC_TX_WITNESS_V0_PUBKEYHASH, //!< P2WPKH
    BTC_TX_WITNESS_V0_SCRIPTHASH, //!< P2WSH
    BTC_TX_WITNESS_V1_TAPROOT,    //!< P2TR
    BTC_TX_NULL_DATA,             //!< OP_RETURN, alone or followed by pushes of data. Nobody can spend it. That is true for
                                  //!< every script that starts with OP_RETURN, but the others are BTC_TX_NONSTANDARD
};

//! One operation of a script.
typedef struct btc_script_op_ {
    enum opcodetype op;  //!< the opcode. For a push of up to 75 bytes, it is their number
    unsigned char* data; //!< what a push puts on the stack, otherwise `NULL`
    size_t datalen;      //!< the size of data
} btc_script_op;

//! Append a script to another one, but leave out every OP_CODESEPARATOR.
//!
//! @return false if the script is empty or malformed. Then scriptout is incomplete
LIBBTC_API bool btc_script_copy_without_op_codeseparator(const cstring* scriptin, cstring* scriptout);

//! Create an operation that contains only zeros, to be freed with btc_script_op_free().
LIBBTC_API btc_script_op* btc_script_op_new(void);
//! Free an operation and its data. `NULL` is allowed.
LIBBTC_API void btc_script_op_free(btc_script_op* script_op);
//! The same as btc_script_op_free(), as a parameter for vector_new().
LIBBTC_API void btc_script_op_free_cb(void* data);
//! Take a script apart.
//!
//! @param ops_out gets a btc_script_op* for each operation. Create it with `vector_new(8, btc_script_op_free_cb)`
//! @return false if the script is empty or malformed. Then ops_out contains the valid operations up to that point
LIBBTC_API bool btc_script_get_ops(const cstring* script_in, vector* ops_out);

//! Find out the type from the operations of a script. btc_script_classify() is better, because this one doesn't recognize
//! SegWit and Taproot.
//!
//! @param ops see btc_script_get_ops()
LIBBTC_API enum btc_tx_out_type btc_script_classify_ops(const vector* ops);
//! Find out the type of an output script.
//!
//! @param data_out gets the hash or the public key in the script, for Taproot the output key (32 bytes). For
//!   BTC_TX_MULTISIG, BTC_TX_NULL_DATA and BTC_TX_NONSTANDARD, it gets nothing. Create it with `vector_new(1, btc_free)`. May be `NULL`
LIBBTC_API enum btc_tx_out_type btc_script_classify(const cstring* script, vector* data_out);

//! Get the opcode that pushes a small number, OP_0 to OP_16.
//!
//! @return OP_INVALIDOPCODE if n isn't between 0 and 16
LIBBTC_API enum opcodetype btc_encode_op_n(const int n);
//! Append an opcode.
LIBBTC_API void btc_script_append_op(cstring* script_in, enum opcodetype op);
//! Append a push of data, with the shortest opcode for its length.
//!
//! Nodes don't relay a transaction that pushes a single byte with a value from 1 to 16 this way. Use btc_encode_op_n()
//! and btc_script_append_op() for small numbers.
LIBBTC_API void btc_script_append_pushdata(cstring* script_in, const unsigned char* data, const size_t datalen);

//! Build a script that needs the signatures of several keys (OP_CHECKMULTISIG), usually for P2SH or P2WSH.
//!
//! @param required_signatures between 1 and the number of public keys
//! @param pubkeys_chars up to 16 btc_pubkey*. The signatures need the same order later. P2SH only has room for 15
//!   compressed keys
//! @return false (and an empty script) if one of the numbers is wrong
LIBBTC_API bool btc_script_build_multisig(cstring* script_in, const unsigned int required_signatures, const vector* pubkeys_chars);
//! Build the script of a P2PKH output.
//!
//! @param hash160 of the public key, see btc_pubkey_get_hash160()
//! @return always true
LIBBTC_API bool btc_script_build_p2pkh(cstring* script, const uint160 hash160);
//! Build the script of a P2WPKH output.
//!
//! @param hash160 of the compressed public key, see btc_pubkey_get_hash160()
//! @return always true
LIBBTC_API bool btc_script_build_p2wpkh(cstring* script, const uint160 hash160);
//! Build the script of a SegWit output of any version.
//!
//! For P2WSH, the version is 0 and the program is the SHA256 of the witness script, see btc_hash_sngl_sha256().
//!
//! @param version 0 to 16
//! @param program for Taproot (version 1), the output key
//! @param programlen 2 to 40 bytes, for version 0 only 20 or 32
//! @return false (and an empty script) if the version or the length isn't allowed
LIBBTC_API bool btc_script_build_witnessprogram(cstring* script, const int version, const uint8_t* program, const size_t programlen);
//! Build the script of a P2SH output.
//!
//! @param hash160 of the redeem script, see btc_script_get_scripthash()
//! @return always true
LIBBTC_API bool btc_script_build_p2sh(cstring* script_in, const uint160 hash160);
//! Get the hash of a redeem script (SHA256 and RIPEMD160), for P2SH.
//!
//! P2WSH needs another one, see btc_script_build_witnessprogram().
//!
//! @return false if script_in is `NULL`
LIBBTC_API bool btc_script_get_scripthash(const cstring* script_in, uint160 scripthash);

//! Get the smallest amount that nodes relay in an output with this script, with the default settings of Bitcoin Core.
//!
//! @return 546 satoshis for P2PKH, 540 for P2SH, 294 for P2WPKH, 330 for P2WSH and P2TR, 0 for OP_RETURN
LIBBTC_API int64_t btc_script_get_dust_limit(const cstring* script);

//! Get the name of a type, for example `TX_PUBKEYHASH`. Never `NULL`.
LIBBTC_API const char* btc_tx_out_type_to_str(const enum btc_tx_out_type type);

//! Is it the script of a SegWit output, of any version? This includes Taproot.
//!
//! None of the pointers can be `NULL`. The results don't change if it returns false.
//!
//! @param version_out 0 to 16
//! @param program_out needs 40 bytes
//! @param program_len_out 2 to 40
LIBBTC_API bool btc_script_is_witnessprogram(const cstring* script, uint8_t* version_out, uint8_t* program_out, int* program_len_out);

LIBBTC_END_DECL

#endif // __LIBBTC_SCRIPT_H__
