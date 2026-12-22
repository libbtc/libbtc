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

#ifndef __LIBBTC_TX_H__
#define __LIBBTC_TX_H__

#include "btc.h"
#include "chainparams.h"
#include "cstr.h"
#include "hash.h"
#include "script.h"
#include "vector.h"

LIBBTC_BEGIN_DECL

typedef struct btc_script_ {
    int* data;
    size_t limit;   // Total size of the vector
    size_t current; //Number of vectors in it at present
} btc_script;

typedef struct btc_tx_outpoint_ {
    uint256 hash;
    uint32_t n;
} btc_tx_outpoint;

typedef struct btc_tx_in_ {
    btc_tx_outpoint prevout;
    cstring* script_sig;
    uint32_t sequence;
    vector* witness_stack;
} btc_tx_in;

typedef struct btc_tx_out_ {
    int64_t value;
    cstring* script_pubkey;
} btc_tx_out;

typedef struct btc_tx_ {
    int32_t version;
    vector* vin;
    vector* vout;
    uint32_t locktime;
} btc_tx;


//!create a new tx input
LIBBTC_API btc_tx_in* btc_tx_in_new();
LIBBTC_API void btc_tx_in_free(btc_tx_in* tx_in);
LIBBTC_API void btc_tx_in_copy(btc_tx_in* dest, const btc_tx_in* src);

//!create a new tx output
LIBBTC_API btc_tx_out* btc_tx_out_new();
LIBBTC_API void btc_tx_out_free(btc_tx_out* tx_out);
LIBBTC_API void btc_tx_out_copy(btc_tx_out* dest, const btc_tx_out* src);

//!create a new tx input
LIBBTC_API btc_tx* btc_tx_new();
LIBBTC_API void btc_tx_free(btc_tx* tx);
LIBBTC_API void btc_tx_copy(btc_tx* dest, const btc_tx* src);

//!deserialize/parse a p2p serialized bitcoin transaction
LIBBTC_API int btc_tx_deserialize(const unsigned char* tx_serialized, size_t inlen, btc_tx* tx, size_t* consumed_length, btc_bool allow_witness);

//!serialize a lbc bitcoin data structure into a p2p serialized buffer
LIBBTC_API void btc_tx_serialize(cstring* s, const btc_tx* tx, btc_bool allow_witness);

LIBBTC_API void btc_tx_hash(const btc_tx* tx, uint8_t* hashout);

LIBBTC_API btc_bool btc_tx_sighash(const btc_tx* tx_to, const cstring* fromPubKey, unsigned int in_num, int hashtype, const uint64_t amount, const enum btc_sig_version sigversion, uint8_t* hash);

/* The hashes in the signatures of Taproot (BIP341) and SegWit version 0 (BIP143) that
   are the same for all inputs. With a cache, they are calculated once per transaction
   and not once per signature.

   Scripts and witnesses of the inputs are not part of these hashes, so one cache is
   enough to sign all inputs. After every other change of the transaction or of the
   spent outputs, it has to be initialized again: with an outdated cache, a signature
   is invalid, or it signs the old transaction. */
typedef struct btc_tx_sighash_cache_ {
    uint256 prevouts;
    uint256 amounts;
    uint256 script_pubkeys;
    uint256 sequences;
    uint256 outputs;
} btc_tx_sighash_cache;

//!spent_outputs: the outputs that the transaction spends, one btc_tx_out per input, in the order of the inputs
//!returns false (and a zeroed cache) if the number of outputs is wrong or if an output has no script
LIBBTC_API btc_bool btc_tx_sighash_cache_init(btc_tx_sighash_cache* cache, const btc_tx* tx, const vector* spent_outputs);

//!the hash that is signed to spend a Taproot output (BIP341) with its key
//!cache may be NULL, then it is calculated here
//!fails for an undefined hashtype, for SIGHASH_SINGLE without an output at the same index, if the spent output
//!of this input isn't P2TR, and if there isn't exactly one spent output for each input
//!returns false (and a zeroed hash) if it fails
LIBBTC_API btc_bool btc_tx_sighash_taproot(const btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, int hashtype, uint256 hash);

//!codesep_pos if no OP_CODESEPARATOR was executed
#define BTC_TAPSCRIPT_NO_CODESEPARATOR 0xffffffff

//!the hash that is signed to spend a Taproot output with a script (BIP342), fails like btc_tx_sighash_taproot
//!leaf_hash: the hash of the script, see btc_tapleaf_hash. hash can be the same buffer
//!codesep_pos: position of the last OP_CODESEPARATOR that is executed before the signature is checked.
//!Every opcode counts as one, also a push with its data, and the first one has the position 0
LIBBTC_API btc_bool btc_tx_sighash_tapscript(const btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, int hashtype, const uint256 leaf_hash, uint32_t codesep_pos, uint256 hash);

//!add an output for a P2PKH, P2SH or segwit (all witness versions) address
//!returns true if, and only if, the output has been added
LIBBTC_API btc_bool btc_tx_add_address_out(btc_tx* tx, const btc_chainparams* chain, int64_t amount, const char* address);
LIBBTC_API btc_bool btc_tx_add_p2sh_hash160_out(btc_tx* tx, int64_t amount, uint160 hash160);
LIBBTC_API btc_bool btc_tx_add_p2pkh_hash160_out(btc_tx* tx, int64_t amount, uint160 hash160);
LIBBTC_API btc_bool btc_tx_add_p2pkh_out(btc_tx* tx, int64_t amount, const btc_pubkey* pubkey);

LIBBTC_API btc_bool btc_tx_add_data_out(btc_tx* tx, const int64_t amount, const uint8_t *data, const size_t datalen);
//!puzzle must be a (32 bytes) double SHA256 hash
LIBBTC_API btc_bool btc_tx_add_puzzle_out(btc_tx* tx, const int64_t amount, const uint8_t *puzzle, const size_t puzzlelen);

LIBBTC_API btc_bool btc_tx_outpoint_is_null(btc_tx_outpoint* tx);
LIBBTC_API btc_bool btc_tx_is_coinbase(btc_tx* tx);

LIBBTC_API btc_bool btc_tx_has_witness(const btc_tx *tx);

enum btc_tx_sign_result {
    BTC_SIGN_UNKNOWN = 0,
    BTC_SIGN_INVALID_KEY = -2,
    BTC_SIGN_NO_KEY_MATCH = -3, //the key doesn't match the script. btc_tx_sign_input signs anyways, the other functions don't
    BTC_SIGN_SIGHASH_FAILED = -4,
    BTC_SIGN_UNKNOWN_SCRIPT_TYPE = -5,
    BTC_SIGN_INVALID_TX_OR_SCRIPT = -6,
    BTC_SIGN_INPUTINDEX_OUT_OF_RANGE = -7,
    BTC_SIGN_FAILED = -8,
    BTC_SIGN_OK = 1,
};
const char* btc_tx_sign_result_to_str(const enum btc_tx_sign_result result);

//!sign an input of a transaction and apply the signature (replaces an existing one)
//!script is the scriptPubKey of the spent output: P2PKH, P2WPKH or P2SH-P2WPKH (others only result in a signature)
//!Taproot is refused with BTC_SIGN_UNKNOWN_SCRIPT_TYPE, without a signature, see btc_tx_sign_taproot_key
//!sigcompact_out (64 bytes), sigder_out (DER signature + hashtype, at least 73 bytes) and sigder_len may be NULL
enum btc_tx_sign_result btc_tx_sign_input(btc_tx *tx_in_out, const cstring *script, uint64_t amount, const btc_key *privkey, int inputindex, int sighashtype, uint8_t *sigcompact_out, uint8_t *sigder_out, int *sigder_len);

//!sign an input that spends a Taproot output with its key (BIP341), and set the witness (replaces an existing one)
//!spent_outputs and cache (may be NULL): see btc_tx_sighash_cache_init
//!key: the private key of the internal key, it gets tweaked here
//!merkle_root: 32 bytes, or NULL if the output has no scripts (BIP86). The scripts can't be found out from the output
//!sighashtype: SIGHASH_DEFAULT for all inputs and outputs (64 bytes), or another type (65 bytes)
//!needs btc_ecc_start and the system RNG
//!everything other than BTC_SIGN_OK is an error, and the transaction stays unchanged. BTC_SIGN_NO_KEY_MATCH means
//!that the key and the merkle_root together don't belong to the output
LIBBTC_API enum btc_tx_sign_result btc_tx_sign_taproot_key(btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, const btc_key* key, const uint8_t* merkle_root, int sighashtype);

//!create the signature of one key for a script (BIP342). It doesn't change the transaction, so several people can
//!sign the same input, each with an own copy. btc_tx_set_tapscript_witness puts the signatures together
//!key: the private key of an x-only public key in the script. It isn't tweaked, and it isn't checked if the script has it
//!leaf_hash and codesep_pos: see btc_tx_sighash_tapscript, usually BTC_TAPSCRIPT_NO_CODESEPARATOR
//!signature: 64 bytes for SIGHASH_DEFAULT, otherwise 65. The old content is replaced, after an error it is empty
//!needs btc_ecc_start and the system RNG
LIBBTC_API enum btc_tx_sign_result btc_tx_sign_tapscript(const btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, const btc_key* key, const uint256 leaf_hash, uint32_t codesep_pos, int sighashtype, cstring* signature);

//!set the witness of an input that spends a Taproot output with a script (replaces an existing one)
//!stack: what the script gets (cstring*), the last item is on the top. May be NULL if the script needs nothing.
//!OP_CHECKSIG and OP_CHECKSIGADD take an empty item for "no signature". The items are copied
//!control_block: see btc_taproot_control_block
//!returns false, without a change, if the script and the control block don't belong to the spent output. The script
//!is not executed: whether the items fulfil it, only a node can tell
LIBBTC_API btc_bool btc_tx_set_tapscript_witness(btc_tx* tx, const vector* spent_outputs, size_t index, const vector* stack, const cstring* script, const cstring* control_block);

//!sign an input of any type that libbtc can sign with a single key, and apply the signature (replaces an existing one)
//!P2PKH, P2WPKH, P2SH-P2WPKH, and P2TR without scripts (BIP86)
//!the script and the amount come from spent_outputs, see btc_tx_sighash_cache_init. cache (may be NULL) isn't used for P2PKH
//!sighashtype: SIGHASH_DEFAULT for all inputs and outputs, it becomes SIGHASH_ALL if the output isn't P2TR
//!everything other than BTC_SIGN_OK is an error, and the transaction stays unchanged. So, other than with
//!btc_tx_sign_input, it's possible to try several keys: a wrong one results in BTC_SIGN_NO_KEY_MATCH
LIBBTC_API enum btc_tx_sign_result btc_tx_sign_input_prevouts(btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, const btc_key* key, int sighashtype);

LIBBTC_END_DECL

#endif // __LIBBTC_TX_H__
