/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

//! @file
//! @ingroup tasks
//! The result of all functions that return a btc_error.

#ifndef __LIBBTC_ERROR_H__
#define __LIBBTC_ERROR_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

//! The result of a function. BTC_OK is 0, so `if (error)` is true for errors.
//!
//! The comment of a function only describes the errors that say something about its input. In addition, each function
//! can return BTC_ERR_INVALID_ARGUMENT for a missing parameter, and BTC_ERR_BUFFER_TOO_SMALL if it writes to a buffer.
//! New values are added at the end.
typedef enum btc_error_ {
    BTC_OK = 0,                 //!< no error
    BTC_ERR_INVALID_ARGUMENT,   //!< a parameter is missing or out of range
    BTC_ERR_BUFFER_TOO_SMALL,   //!< nothing was written, except for an empty string
    BTC_ERR_INVALID_DATA,       //!< the text or the serialized data can't be parsed
    BTC_ERR_INVALID_KEY,        //!< the private or public key isn't valid, or can't be used for this
    BTC_ERR_INVALID_ADDRESS,    //!< also if the checksum is wrong
    BTC_ERR_WRONG_NETWORK,      //!< valid, but for another chain
    BTC_ERR_INVALID_AMOUNT,     //!< negative, or more than 21 million bitcoins
    BTC_ERR_DUPLICATE_INPUT,    //!< the same output would be spent twice
    BTC_ERR_INSUFFICIENT_FUNDS, //!< the inputs are worth less than the outputs and the fee
    BTC_ERR_FEE_TOO_HIGH,       //!< more than the limit, maybe the change was forgotten
    BTC_ERR_NO_KEY,             //!< the private key that is necessary for this isn't there
    BTC_ERR_UNSUPPORTED_SCRIPT, //!< libbtc doesn't know how to do this with this type of script
    BTC_ERR_SIGNING_FAILED,     //!< also if there are no random numbers for the signature
    BTC_ERR_RANDOM,             //!< the system has no random numbers
    BTC_ERR_TX_TOO_LARGE,       //!< nodes don't relay a transaction with a weight of more than BTC_MAX_STANDARD_TX_WEIGHT
    BTC_ERR_NOT_FOUND,          //!< what was searched for isn't there
    BTC_ERR_FILE,               //!< the file doesn't exist, or can't be read or written. Maybe the disk is full
    BTC_ERR_FILE_EXISTS,        //!< nothing is overwritten
    BTC_ERR_FILE_IN_USE,        //!< another program has locked it
    BTC_ERR_NEWER_VERSION,      //!< a newer version of libbtc has written it
    BTC_ERR_INVALID_PASSWORD,   //!< a new password has characters that aren't printable ASCII
    BTC_ERR_WRONG_PASSWORD,     //!< or it is missing, or what it protects is damaged
    BTC_ERR_NOT_ENCRYPTED,      //!< there is a password, but nothing that it protects. Maybe somebody has changed the file
    BTC_ERR_UNSUPPORTED_FORMAT, //!< the file needs SQLite, but libbtc was built without it
    BTC_ERR_DUST,               //!< an output with so little that nodes don't relay the transaction
    BTC_ERR_UNKNOWN_WORD,       //!< a seed word isn't in the list
    BTC_ERR_WRONG_CHECKSUM,     //!< of seed words or of a descriptor: at least one word or character is wrong, or the order
    BTC_ERR_MISSING_CHECKSUM,   //!< a descriptor has none, see btc_descriptor_add_checksum()
} btc_error;

//! Get a short description in English, without a capital letter and a full stop. Never `NULL`.
LIBBTC_API const char* btc_error_to_str(btc_error error);

LIBBTC_END_DECL

#endif // __LIBBTC_ERROR_H__
