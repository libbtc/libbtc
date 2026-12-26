/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

//! @file
//! @ingroup tasks
//! Create and sign a transaction: from inputs, outputs and a fee rate to the signed transaction.
//!
//! Call btc_txbuilder_new(), add inputs, outputs, the change and the keys, then btc_txbuilder_sign(). Only this last
//! result has to be checked: the builder remembers the first error of all calls, and doesn't create a transaction
//! after it. The builder doesn't choose the inputs, and doesn't know if somebody has already spent them.
//!
//! All amounts are in satoshis. A fee rate is in satoshis per 1,000 virtual bytes, so 5000 is 5 sat/vB.
//! **Amounts of inputs have to come from a source that you trust.** What the outputs don't use is the fee, so a wrong
//! amount can cost money.

#ifndef __LIBBTC_TXBUILDER_H__
#define __LIBBTC_TXBUILDER_H__

#include "btc.h"
#include "chainparams.h"
#include "cstr.h"
#include "ecc_key.h"
#include "error.h"
#include "tx.h"

LIBBTC_BEGIN_DECL

//! A transaction that isn't finished yet, with its keys. Must not be used by several threads at once
typedef struct btc_txbuilder_ btc_txbuilder;

//! The default limit for the fee, 0.1 BTC, the same as in Bitcoin Core. See btc_txbuilder_set_fee_limit()
#define BTC_TXBUILDER_MAX_FEE 10000000
//! The default limit for the fee rate, 0.1 BTC per 1,000 virtual bytes, the same as in Bitcoin Core
#define BTC_TXBUILDER_MAX_FEE_RATE 10000000

//! Start a transaction with version 2, and without inputs and outputs.
//!
//! @param chain the network of all addresses. It isn't copied, so it has to stay valid
//! @return the builder, free it with btc_txbuilder_free(). `NULL` if chain is `NULL`
LIBBTC_API btc_txbuilder* btc_txbuilder_new(const btc_chainparams* chain);

//! Free the builder and erase its private keys. `NULL` is allowed.
LIBBTC_API void btc_txbuilder_free(btc_txbuilder* builder);

//! Spend an output.
//!
//! The builder can sign P2PKH, P2WPKH, P2TR without scripts (BIP86), and P2SH if it is the P2SH-P2WPKH address of a
//! key.
//!
//! @param txid in the byte order of the network, see btc_txid_from_hex()
//! @param vout the index of the output in its transaction
//! @param amount what the output is worth
//! @param address the address that the output pays to
//! @return
//! - BTC_ERR_DUPLICATE_INPUT
//! - BTC_ERR_UNSUPPORTED_SCRIPT: all other types of outputs
//! - BTC_ERR_INVALID_AMOUNT: also if all inputs together have more than BTC_MAX_MONEY
//! - BTC_ERR_INVALID_ADDRESS, BTC_ERR_WRONG_NETWORK
LIBBTC_API btc_error btc_txbuilder_add_input(btc_txbuilder* builder, const uint256 txid, uint32_t vout, int64_t amount, const char* address);

//! The same as btc_txbuilder_add_input(), but with the script of the output instead of its address.
//!
//! @param script the scriptPubKey, it gets copied
//! @return see btc_txbuilder_add_input()
LIBBTC_API btc_error btc_txbuilder_add_input_script(btc_txbuilder* builder, const uint256 txid, uint32_t vout, int64_t amount, const cstring* script);

//! Pay to an address. The outputs keep their order, and the change goes to a random position between them.
//!
//! Nodes don't relay a transaction with an output below the dust limit, see btc_script_get_dust_limit(). So the builder
//! refuses it, unless btc_txbuilder_allow_dust() was called before.
//!
//! @return
//! - BTC_ERR_INVALID_AMOUNT: also if all outputs together have more than BTC_MAX_MONEY
//! - BTC_ERR_DUST
//! - BTC_ERR_INVALID_ADDRESS, BTC_ERR_WRONG_NETWORK
LIBBTC_API btc_error btc_txbuilder_add_output(btc_txbuilder* builder, const char* address, int64_t amount);

//! Pay to any script, also one that has no address.
//!
//! @param script the scriptPubKey, it gets copied. The builder doesn't check if it is useful
//! @return BTC_ERR_INVALID_AMOUNT or BTC_ERR_DUST, see btc_txbuilder_add_output()
LIBBTC_API btc_error btc_txbuilder_add_output_script(btc_txbuilder* builder, const cstring* script, int64_t amount);

//! Accept outputs below the dust limit, or refuse them again, which is the default.
//!
//! Such a transaction has to go directly to a miner. The exception is ephemeral dust: Bitcoin Core 31 and later relay it
//! if a single output is below the limit, if it pays no fee, and if it is sent in a package with the transaction that
//! spends this output.
//!
//! This concerns the outputs that are added afterwards. The change is never below the limit.
LIBBTC_API btc_error btc_txbuilder_allow_dust(btc_txbuilder* builder, bool allow);

//! Add an OP_RETURN output with data and without an amount.
//!
//! @param size 1 to 80 bytes, otherwise the result is BTC_ERR_INVALID_ARGUMENT
LIBBTC_API btc_error btc_txbuilder_add_data(btc_txbuilder* builder, const uint8_t* data, size_t size);

//! Send what remains after the outputs and the fee to this address, with one more output.
//!
//! This output has a random position, so that nobody can recognize the change by its place. The position is chosen
//! once for each builder, so all functions agree on it. See btc_txbuilder_get_change_position() and
//! btc_txbuilder_set_change_position().
//!
//! The size is known before signing, except for a few bytes. The largest possible size is used, so the real fee rate
//! is never lower. If the change is less than the dust limit, there is no such output, and it becomes part of the fee.
//!
//! **Without a change address, the complete difference between inputs and outputs is the fee.**
//!
//! Needs random numbers. Without them, btc_txbuilder_sign() and the functions before it return BTC_ERR_RANDOM.
//!
//! @param fee_rate satoshis per 1,000 virtual bytes, so 5000 is 5 sat/vB
//! @return BTC_ERR_INVALID_ADDRESS, BTC_ERR_WRONG_NETWORK, or BTC_ERR_INVALID_ARGUMENT if the fee rate is negative or
//!   impossible
LIBBTC_API btc_error btc_txbuilder_set_change(btc_txbuilder* builder, const char* address, int64_t fee_rate);

//! Put the change at a fixed position instead of a random one.
//!
//! This is only for a protocol that needs a certain order, or for a test. **Otherwise, everybody who knows the
//! application also knows which output is the change.** No random numbers are necessary then.
//!
//! @param position 0 for the first output. If there are not enough outputs, the change is the last one, so SIZE_MAX is
//!   always the last position
LIBBTC_API btc_error btc_txbuilder_set_change_position(btc_txbuilder* builder, size_t position);

//! Refuse to create a transaction with a higher fee (BTC_ERR_FEE_TOO_HIGH). This finds a forgotten change address.
//!
//! The defaults are BTC_TXBUILDER_MAX_FEE and BTC_TXBUILDER_MAX_FEE_RATE.
//!
//! @param max_fee satoshis
//! @param max_fee_rate satoshis per 1,000 virtual bytes. For both, BTC_MAX_MONEY turns the limit off
LIBBTC_API btc_error btc_txbuilder_set_fee_limit(btc_txbuilder* builder, int64_t max_fee, int64_t max_fee_rate);

//! Set the sequence of all inputs, also of those that are added later.
//!
//! The default is 0xfffffffd: a transaction with a higher fee can replace this one (BIP125), and the lock time is
//! active. It is not active if the sequence is 0xffffffff.
LIBBTC_API btc_error btc_txbuilder_set_sequence(btc_txbuilder* builder, uint32_t sequence);

//! Set the first moment when the transaction is valid. The default is 0, which is always.
//!
//! @param locktime below 500000000 the height of the last block that can't contain it, from there on a time in seconds
//!   since 1970
LIBBTC_API btc_error btc_txbuilder_set_locktime(btc_txbuilder* builder, uint32_t locktime);

//! Set the lock time so that only the next block and the ones after it can contain the transaction.
//!
//! Otherwise, a miner could replace the last block to get the fees of new transactions too (*fee sniping*). Bitcoin
//! Core does this for all its transactions, so it also makes them look alike. Like there, one of ten transactions gets
//! a lock time that is up to 99 blocks lower, which helps those that are sent late for another reason.
//!
//! Needs random numbers. It has no effect if the sequence is 0xffffffff, see btc_txbuilder_set_sequence().
//!
//! @param height the height of the last block of the best chain. **If it is too high, nodes refuse the transaction
//!   until then.** Don't call this function if the height isn't up to date, because an old one stands out.
//!   Bitcoin Core uses a lock time of 0 if the last block is older than 8 hours
//! @return BTC_ERR_INVALID_ARGUMENT if this can't be a height (500000000 or more), or BTC_ERR_RANDOM
LIBBTC_API btc_error btc_txbuilder_prevent_fee_sniping(btc_txbuilder* builder, uint32_t height);

//! Add a private key. The builder finds out which inputs it belongs to.
//!
//! Needs btc_ecc_start().
//!
//! @param key the builder keeps a copy until btc_txbuilder_free()
//! @return BTC_ERR_INVALID_KEY, also without btc_ecc_start()
LIBBTC_API btc_error btc_txbuilder_add_key(btc_txbuilder* builder, const btc_key* key);

//! Find out what the transaction will be, for example to show it before signing.
//!
//! Each of the pointers for the results can be `NULL`. After an error, the results are 0.
//!
//! @param fee_out the fee in satoshis
//! @param change_out the amount of the change, 0 if there is no such output
//! @param vsize_out the largest possible size with signatures, in virtual bytes
//! @return the same errors as btc_txbuilder_sign(), apart from those of the keys
LIBBTC_API btc_error btc_txbuilder_get_fee(const btc_txbuilder* builder, int64_t* fee_out, int64_t* change_out, size_t* vsize_out);

//! Find out which output of the transaction is the change, for example to remember it in a wallet.
//!
//! Call it when all outputs were added, because each of them can move the change.
//!
//! @param position_out the index in the outputs of the transaction, SIZE_MAX after an error
//! @return
//! - BTC_ERR_NOT_FOUND: there is no change, because there is no address for it, or because it would be dust
//! - the same errors as btc_txbuilder_get_fee()
LIBBTC_API btc_error btc_txbuilder_get_change_position(const btc_txbuilder* builder, size_t* position_out);

//! Create the transaction without signatures, for example to sign it with the functions of tx.h.
//!
//! The fee is calculated for signatures of this library, which have a low R. Other software and hardware wallets may
//! create ECDSA signatures that are one byte longer. Then the real fee rate can be a bit lower than the requested one,
//! so don't use the lowest rate that nodes relay.
//!
//! @param tx_out free it with btc_tx_free(), `NULL` after an error
//! @return the same errors as btc_txbuilder_sign(), apart from those of the keys
LIBBTC_API btc_error btc_txbuilder_create(const btc_txbuilder* builder, btc_tx** tx_out);

//! Create the transaction and sign all inputs, with SIGHASH_DEFAULT for P2TR and SIGHASH_ALL for the others.
//!
//! Needs btc_ecc_start(), and random numbers for P2TR and for the position of the change. The builder doesn't change, so
//! it can be used again.
//!
//! @param tx_out free it with btc_tx_free(), `NULL` after an error
//! @return
//! - the first error of all calls before
//! - BTC_ERR_INVALID_ARGUMENT: no inputs, or no outputs and no change
//! - BTC_ERR_INSUFFICIENT_FUNDS, BTC_ERR_FEE_TOO_HIGH, BTC_ERR_TX_TOO_LARGE
//! - BTC_ERR_NO_KEY: there is an input that none of the keys belongs to
//! - BTC_ERR_RANDOM: there is no random number for the position of the change
//! - BTC_ERR_SIGNING_FAILED
LIBBTC_API btc_error btc_txbuilder_sign(const btc_txbuilder* builder, btc_tx** tx_out);

LIBBTC_END_DECL

#endif // __LIBBTC_TXBUILDER_H__
