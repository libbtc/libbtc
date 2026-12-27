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
//! @ingroup tasks
//! Transactions: parse, build, serialize and sign them.
//!
//! btc_tx_from_hex() and btc_tx_to_hex() are the easiest way to read and write a transaction. To create one that pays
//! somebody, start with txbuilder.h. The functions here are for everything else: own scripts, other hash types, and
//! several signers.
//!
//! All amounts are in satoshis. Hashes have the byte order of the network. The usual text of a transaction ID is
//! reversed, see btc_txid_to_hex().

#ifndef __LIBBTC_TX_H__
#define __LIBBTC_TX_H__

#include "btc.h"
#include "chainparams.h"
#include "cstr.h"
#include "error.h"
#include "hash.h"
#include "script.h"
#include "vector.h"

LIBBTC_BEGIN_DECL

//! All bitcoins that will ever exist, in satoshis. No amount can be larger
#define BTC_MAX_MONEY 2100000000000000LL

//! Nodes don't relay larger transactions, a miner has to get them directly
#define BTC_MAX_STANDARD_TX_WEIGHT 400000

//! Not used by any function. A script is a cstring.
typedef struct btc_script_ {
    int* data;      //!< not used
    size_t limit;   //!< Total size of the vector
    size_t current; //!< Number of vectors in it at present
} btc_script;

//! Points to an output of another transaction.
typedef struct btc_tx_outpoint_ {
    uint256 hash; //!< the transaction ID, in the byte order of the network
    uint32_t n;   //!< the index of the output
} btc_tx_outpoint;

//! An input of a transaction.
typedef struct btc_tx_in_ {
    btc_tx_outpoint prevout; //!< the output that it spends
    cstring* script_sig;     //!< can be `NULL`, which is the same as an empty one
    uint32_t sequence;       //!< 0xffffffff is final, see btc_txbuilder_set_sequence()
    vector* witness_stack;   //!< the items are cstring*, the last one is on the top. Without a witness, it is empty
} btc_tx_in;

//! An output of a transaction.
typedef struct btc_tx_out_ {
    int64_t value;          //!< the amount in satoshis
    cstring* script_pubkey; //!< the condition to spend it. `NULL` in a new output
} btc_tx_out;

//! A transaction.
typedef struct btc_tx_ {
    int32_t version;   //!< usually 2
    vector* vin;       //!< the inputs, btc_tx_in*
    vector* vout;      //!< the outputs, btc_tx_out*
    uint32_t locktime; //!< see btc_txbuilder_set_locktime()
} btc_tx;

//! Create an input that is final and has neither a script nor a witness.
//!
//! @return free it with btc_tx_in_free(). After adding it to the vin of a transaction, the transaction does that
LIBBTC_API btc_tx_in* btc_tx_in_new(void);
//! Free an input with its script and witness. `NULL` is allowed.
LIBBTC_API void btc_tx_in_free(btc_tx_in* tx_in);
//! Copy everything.
//!
//! @param dest has to be an initialized input, its old script and witness are freed
LIBBTC_API void btc_tx_in_copy(btc_tx_in* dest, const btc_tx_in* src);

//! Create an output with the amount 0 and without a script.
//!
//! @return free it with btc_tx_out_free(). After adding it to the vout of a transaction, the transaction does that
LIBBTC_API btc_tx_out* btc_tx_out_new(void);
//! Free an output with its script. `NULL` is allowed.
LIBBTC_API void btc_tx_out_free(btc_tx_out* tx_out);
//! Copy everything.
//!
//! @param dest has to be an initialized output, its old script is freed
LIBBTC_API void btc_tx_out_copy(btc_tx_out* dest, const btc_tx_out* src);

//! Create a transaction with version 1, and without inputs and outputs.
//!
//! @return free it with btc_tx_free()
LIBBTC_API btc_tx* btc_tx_new(void);
//! Free a transaction with all its inputs and outputs. `NULL` is allowed.
LIBBTC_API void btc_tx_free(btc_tx* tx);
//! Copy everything.
//!
//! @param dest has to be an initialized transaction, for example from btc_tx_new(). Its old inputs and outputs are freed
LIBBTC_API void btc_tx_copy(btc_tx* dest, const btc_tx* src);

//! Parse a transaction in the format of the network. btc_tx_from_hex() is easier to use.
//!
//! @param tx a new transaction from btc_tx_new(). If it fails, it can contain a part of the inputs and outputs, so it
//!   can only be freed
//! @param consumed_length the size of the transaction, 0 if it fails. There can be other data behind it. May be `NULL`
//! @param allow_witness should be true. False is for a format without witnesses, where a transaction without inputs is
//!   possible
//! @return 1, or 0 if the data isn't a transaction
LIBBTC_API int btc_tx_deserialize(const unsigned char* tx_serialized, size_t inlen, btc_tx* tx, size_t* consumed_length, bool allow_witness);

//! Append a transaction in the format of the network. btc_tx_to_hex() is easier to use.
//!
//! @param s gets the data at its end
//! @param allow_witness false leaves the witnesses out. The hash of this data is the transaction ID
LIBBTC_API void btc_tx_serialize(cstring* s, const btc_tx* tx, bool allow_witness);

//! Get the transaction ID: the double SHA256 of the transaction without the witnesses.
//!
//! @param hashout in the byte order of the network, see btc_txid_to_hex()
LIBBTC_API void btc_tx_hash(const btc_tx* tx, uint256 hashout);

//! Get the wtxid (BIP141): the hash with the witnesses. Without a witness, it's equal to the transaction ID.
LIBBTC_API void btc_tx_witness_hash(const btc_tx* tx, uint256 hash_out);

//! Get the weight (BIP141): 4 for each byte, but only 1 for the bytes of the witnesses.
LIBBTC_API size_t btc_tx_get_weight(const btc_tx* tx);

//! Get the virtual size: a quarter of the weight, rounded up. Fee rates are per virtual byte.
LIBBTC_API size_t btc_tx_get_vsize(const btc_tx* tx);

//! Parse a transaction, with or without witnesses.
//!
//! @param tx_out free it with btc_tx_free(), `NULL` after an error
//! @return BTC_ERR_INVALID_DATA: not hexadecimal, not a transaction, or there is something behind it
LIBBTC_API btc_error btc_tx_from_hex(const char* hex, btc_tx** tx_out);

//! Serialize a transaction, with the witnesses if there are any.
//!
//! @param hex_out free it with btc_free(), `NULL` after an error
LIBBTC_API btc_error btc_tx_to_hex(const btc_tx* tx, char** hex_out);

//! The size of a transaction ID as text: 64 characters and the NUL
#define BTC_TXID_HEX_SIZE 65

//! Convert a transaction ID to the usual text, which has the bytes in reverse order.
//!
//! It also works for the hash of a block.
//!
//! @param hex_out an empty string after an error
//! @param hex_size at least BTC_TXID_HEX_SIZE
LIBBTC_API btc_error btc_txid_to_hex(const uint256 txid, char* hex_out, size_t hex_size);

//! Convert the usual text of a transaction ID to the byte order of the network.
//!
//! @param hex exactly 64 characters
//! @param txid_out zeroed after an error
//! @return BTC_ERR_INVALID_DATA if the text has another length or isn't hexadecimal
LIBBTC_API btc_error btc_txid_from_hex(const char* hex, uint256 txid_out);

//! Get the hash that is signed to spend an output with ECDSA: the original algorithm, or SegWit version 0 (BIP143).
//!
//! For Taproot, use btc_tx_sighash_taproot() or btc_tx_sighash_tapscript().
//!
//! @param fromPubKey the script that is executed: the scriptPubKey of the spent output, the redeem script for P2SH, or the
//!   witness script for P2WSH. For P2WPKH, it is the P2PKH script of the same key hash
//! @param in_num the index of the input
//! @param hashtype SIGHASH_ALL, SIGHASH_NONE or SIGHASH_SINGLE, alone or together with SIGHASH_ANYONECANPAY. Other values
//!   except for 0 work too, because old blocks contain them, but nodes don't relay such signatures any more
//! @param amount the value of the spent output. Not used by SIGVERSION_BASE, whose signatures don't commit to it
//! @param hash zeroed if it fails
//! @return false if there is no such input, or for SIGHASH_DEFAULT. This type only exists for Taproot, so it is almost
//!   always a mistake here. A few old transactions have a signature with it, these can't be verified. For
//!   SIGVERSION_BASE also false if the script is malformed, or for SIGHASH_SINGLE without an output at the same index
LIBBTC_API bool btc_tx_sighash(const btc_tx* tx_to, const cstring* fromPubKey, unsigned int in_num, int hashtype, const uint64_t amount, const enum btc_sig_version sigversion, uint256 hash);

//! The part of the signature hashes that is the same for all inputs, for Taproot (BIP341) and SegWit version 0 (BIP143).
//!
//! With a cache, it is calculated once per transaction and not once per signature.
//!
//! Scripts and witnesses of the inputs are not part of these hashes, so one cache is enough to sign all inputs. After
//! every other change of the transaction or of the spent outputs, it has to be initialized again: with an outdated
//! cache, a signature is invalid, or it signs the old transaction.
typedef struct btc_tx_sighash_cache_ {
    uint256 prevouts;       //!< the outputs that the inputs point to
    uint256 amounts;        //!< of the spent outputs
    uint256 script_pubkeys; //!< of the spent outputs
    uint256 sequences;      //!< of the inputs
    uint256 outputs;        //!< of the transaction
} btc_tx_sighash_cache;

//! Fill a cache for signing.
//!
//! @param cache zeroed if it fails
//! @param spent_outputs the outputs that the transaction spends, one btc_tx_out* per input, in the order of the inputs
//! @return false if the number of outputs is wrong or if an output has no script
LIBBTC_API bool btc_tx_sighash_cache_init(btc_tx_sighash_cache* cache, const btc_tx* tx, const vector* spent_outputs);

//! Get the hash that is signed to spend a Taproot output with its key (BIP341).
//!
//! @param spent_outputs see btc_tx_sighash_cache_init()
//! @param cache may be `NULL`, then it is calculated here
//! @param index of the input
//! @param hashtype SIGHASH_DEFAULT, or the same types as for btc_tx_sighash()
//! @param hash zeroed if it fails
//! @return false for an undefined hashtype, for SIGHASH_SINGLE without an output at the same index, if the spent output
//!   of this input isn't P2TR, and if there isn't exactly one spent output for each input
LIBBTC_API bool btc_tx_sighash_taproot(const btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, int hashtype, uint256 hash);

//! The codesep_pos if no OP_CODESEPARATOR was executed
#define BTC_TAPSCRIPT_NO_CODESEPARATOR 0xffffffff

//! Get the hash that is signed to spend a Taproot output with a script (BIP342).
//!
//! The other parameters and the result are the same as for btc_tx_sighash_taproot().
//!
//! @param leaf_hash the hash of the script, see btc_tapleaf_hash(). hash can be the same buffer
//! @param codesep_pos position of the last OP_CODESEPARATOR that is executed before the signature is checked, usually
//!   BTC_TAPSCRIPT_NO_CODESEPARATOR. Every opcode counts as one, also a push with its data, and the first one has the
//!   position 0
LIBBTC_API bool btc_tx_sighash_tapscript(const btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, int hashtype, const uint256 leaf_hash, uint32_t codesep_pos, uint256 hash);

//! Add an output for an address of any type: P2PKH, P2SH or SegWit (all witness versions).
//!
//! @return true if, and only if, the output has been added. btc_address_to_script() returns the reason
LIBBTC_API bool btc_tx_add_address_out(btc_tx* tx, const btc_chainparams* chain, int64_t amount, const char* address);
//! Add a P2SH output.
//!
//! @param hash160 of the redeem script, see btc_script_get_scripthash()
//! @return false for a negative amount
LIBBTC_API bool btc_tx_add_p2sh_hash160_out(btc_tx* tx, int64_t amount, const uint160 hash160);
//! Add a P2PKH output for the hash of a public key.
//!
//! @param hash160 see btc_pubkey_get_hash160()
//! @return false for a negative amount
LIBBTC_API bool btc_tx_add_p2pkh_hash160_out(btc_tx* tx, int64_t amount, const uint160 hash160);
//! Add a P2PKH output for a public key.
//!
//! @param pubkey isn't checked, see btc_pubkey_is_valid()
//! @return false for a negative amount
LIBBTC_API bool btc_tx_add_p2pkh_out(btc_tx* tx, int64_t amount, const btc_pubkey* pubkey);

//! Add an OP_RETURN output with data. Its amount is lost, so it is usually 0.
//!
//! @param datalen at most 80 bytes
//! @return false for more data or a negative amount
LIBBTC_API bool btc_tx_add_data_out(btc_tx* tx, const int64_t amount, const uint8_t* data, const size_t datalen);
//! Add an output that everybody can spend who knows the data with this hash. It needs no signature.
//!
//! As soon as somebody spends it, everybody can see the data and use it for another transaction. Don't use it for
//! amounts that matter.
//!
//! @param puzzle the double SHA256 of the data, see btc_hash()
//! @param puzzlelen has to be 32
//! @return false for another length or a negative amount
LIBBTC_API bool btc_tx_add_puzzle_out(btc_tx* tx, const int64_t amount, const uint8_t* puzzle, const size_t puzzlelen);

//! Is it the outpoint of a coinbase transaction, which spends no output? The hash is zero and the index 0xffffffff.
LIBBTC_API bool btc_tx_outpoint_is_null(const btc_tx_outpoint* tx);
//! Is it the first transaction of a block, which pays the miner?
LIBBTC_API bool btc_tx_is_coinbase(const btc_tx* tx);

//! Does at least one input have a witness?
LIBBTC_API bool btc_tx_has_witness(const btc_tx* tx);

//! The result of the functions that sign. **Compare it with BTC_SIGN_OK**, because the errors aren't 0 either.
enum btc_tx_sign_result {
    BTC_SIGN_UNKNOWN = 0,                  //!< not used
    BTC_SIGN_INVALID_KEY = -2,             //!< the private key is invalid. Except for P2TR, also without btc_ecc_start()
    BTC_SIGN_NO_KEY_MATCH = -3,            //!< the key doesn't belong to the script
    BTC_SIGN_SIGHASH_FAILED = -4,          //!< the hash type is undefined, or impossible for this input
    BTC_SIGN_UNKNOWN_SCRIPT_TYPE = -5,     //!< the function can't sign for this type of script
    BTC_SIGN_INVALID_TX_OR_SCRIPT = -6,    //!< something is missing, or the number of spent outputs is wrong
    BTC_SIGN_INPUTINDEX_OUT_OF_RANGE = -7, //!< there is no such input
    BTC_SIGN_FAILED = -8,                  //!< for example without random numbers. For P2TR, also without btc_ecc_start()
    BTC_SIGN_OK = 1,                       //!< the only success
};
//! Get the name of a result, for a log. Never `NULL`.
LIBBTC_API const char* btc_tx_sign_result_to_str(const enum btc_tx_sign_result result);

//! Sign an input with ECDSA and apply the signature. btc_tx_sign_input_prevouts() is easier to use and safer.
//!
//! An existing signature is replaced. Needs btc_ecc_start(). The script sig and the witness are new objects then, so
//! don't use old pointers to them any more.
//!
//! It can also create a signature for another legacy script, for example multisig. The transaction doesn't change then,
//! the result is BTC_SIGN_UNKNOWN_SCRIPT_TYPE, and the signature is in the buffers. The application has to check that the
//! key belongs to the script, and to assemble the input.
//!
//! @param script the scriptPubKey of the spent output: P2PKH, P2WPKH or P2SH-P2WPKH. Or another legacy script, for example
//!   the redeem script of P2SH multisig. **Never pass the redeem script of P2SH-P2WPKH**: the result is BTC_SIGN_OK, as
//!   for P2WPKH, but the script sig is missing, so the input is invalid
//! @param amount the value of the spent output. A wrong one makes a SegWit signature invalid
//! @param sighashtype not SIGHASH_DEFAULT, which only exists for Taproot
//! @param sigcompact_out 64 bytes for the signature without the hash type. May be `NULL`
//! @param sigder_out the DER signature with the hash type, needs 71 bytes. May be `NULL`
//! @param sigder_len gets the length of sigder_out, 0 if there is no signature. May be `NULL`
//! @return everything other than BTC_SIGN_OK is an error, and the transaction stays unchanged. The buffers are zeroed then,
//!   except for BTC_SIGN_UNKNOWN_SCRIPT_TYPE. This result has no signature either for P2WSH, P2TR and future SegWit outputs
LIBBTC_API enum btc_tx_sign_result btc_tx_sign_input(btc_tx* tx_in_out, const cstring* script, uint64_t amount, const btc_key* privkey, int inputindex, int sighashtype, uint8_t* sigcompact_out, uint8_t* sigder_out, int* sigder_len);

//! Sign an input that spends a Taproot output with its key (BIP341), and set the witness.
//!
//! An existing witness is replaced. Needs btc_ecc_start() and random numbers.
//!
//! @param spent_outputs see btc_tx_sighash_cache_init()
//! @param cache may be `NULL`, see btc_tx_sighash_cache_init()
//! @param key the private key of the internal key, it gets tweaked here
//! @param merkle_root 32 bytes, or `NULL` if the output has no scripts (BIP86). The scripts can't be found out from the
//!   output
//! @param sighashtype SIGHASH_DEFAULT for all inputs and outputs (64 bytes), or another type (65 bytes). SIGHASH_ALL
//!   means the same as SIGHASH_DEFAULT, but it is another hash, and the signature has 65 bytes. It is never replaced
//! @return everything other than BTC_SIGN_OK is an error, and the transaction stays unchanged. BTC_SIGN_NO_KEY_MATCH
//!   means that the key and the merkle_root together don't belong to the output
LIBBTC_API enum btc_tx_sign_result btc_tx_sign_taproot_key(btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, const btc_key* key, const uint8_t* merkle_root, int sighashtype);

//! Create the signature of one key for a script (BIP342).
//!
//! It doesn't change the transaction, so several people can sign the same input, each with an own copy.
//! btc_tx_set_tapscript_witness() puts the signatures together. Needs btc_ecc_start() and random numbers.
//!
//! @param spent_outputs see btc_tx_sighash_cache_init()
//! @param cache may be `NULL`, see btc_tx_sighash_cache_init()
//! @param key the private key of an x-only public key in the script. It isn't tweaked, and it isn't checked if the
//!   script has it
//! @param leaf_hash the hash of the script, see btc_tapleaf_hash()
//! @param codesep_pos usually BTC_TAPSCRIPT_NO_CODESEPARATOR, see btc_tx_sighash_tapscript()
//! @param signature has to exist, its old content is replaced. 64 bytes for SIGHASH_DEFAULT, otherwise 65. After an
//!   error it is empty
LIBBTC_API enum btc_tx_sign_result btc_tx_sign_tapscript(const btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, const btc_key* key, const uint256 leaf_hash, uint32_t codesep_pos, int sighashtype, cstring* signature);

//! Set the witness of an input that spends a Taproot output with a script. An existing one is replaced.
//!
//! The script is not executed: whether the items fulfil it, only a node can tell.
//!
//! @param stack what the script gets (cstring*), the last item is on the top. The items are copied. May be `NULL` if the
//!   script needs nothing. OP_CHECKSIG and OP_CHECKSIGADD take an empty item for "no signature"
//! @param control_block see btc_taproot_control_block()
//! @return false, without a change, if the script and the control block don't belong to the spent output
LIBBTC_API bool btc_tx_set_tapscript_witness(btc_tx* tx, const vector* spent_outputs, size_t index, const vector* stack, const cstring* script, const cstring* control_block);

//! Sign an input of any type that libbtc can sign with a single key, and apply the signature.
//!
//! These types are P2PKH, P2WPKH, P2SH-P2WPKH, and P2TR without scripts (BIP86). An existing signature is replaced.
//! Needs btc_ecc_start(), and random numbers for P2TR.
//!
//! @param spent_outputs the script and the amount come from here, see btc_tx_sighash_cache_init()
//! @param cache may be `NULL`, see btc_tx_sighash_cache_init(). It isn't used for P2PKH
//! @param sighashtype SIGHASH_DEFAULT for all inputs and outputs. The other output types don't have it, so only for them it
//!   becomes SIGHASH_ALL. Every other type is used as it is, also SIGHASH_ALL for P2TR
//! @return everything other than BTC_SIGN_OK is an error, and the transaction stays unchanged. So it's
//!   possible to try several keys: a wrong one results in BTC_SIGN_NO_KEY_MATCH
LIBBTC_API enum btc_tx_sign_result btc_tx_sign_input_prevouts(btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, const btc_key* key, int sighashtype);

LIBBTC_END_DECL

#endif // __LIBBTC_TX_H__
