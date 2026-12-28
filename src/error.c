/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/error.h>

const char* btc_error_to_str(btc_error error)
{
    /* without a default, so that the compiler finds a missing value */
    switch (error) {
    case BTC_OK:
        return "no error";
    case BTC_ERR_INVALID_ARGUMENT:
        return "invalid argument";
    case BTC_ERR_BUFFER_TOO_SMALL:
        return "the buffer is too small";
    case BTC_ERR_INVALID_DATA:
        return "invalid data";
    case BTC_ERR_INVALID_KEY:
        return "invalid key";
    case BTC_ERR_INVALID_ADDRESS:
        return "invalid address";
    case BTC_ERR_WRONG_NETWORK:
        return "this belongs to another network";
    case BTC_ERR_INVALID_AMOUNT:
        return "invalid amount";
    case BTC_ERR_DUPLICATE_INPUT:
        return "the same input is used twice";
    case BTC_ERR_INSUFFICIENT_FUNDS:
        return "the inputs are not enough for the outputs and the fee";
    case BTC_ERR_FEE_TOO_HIGH:
        return "the fee is too high";
    case BTC_ERR_NO_KEY:
        return "the private key is missing";
    case BTC_ERR_UNSUPPORTED_SCRIPT:
        return "this type of script is not supported";
    case BTC_ERR_SIGNING_FAILED:
        return "signing failed";
    case BTC_ERR_RANDOM:
        return "no random numbers available";
    case BTC_ERR_TX_TOO_LARGE:
        return "the transaction is too large";
    case BTC_ERR_NOT_FOUND:
        return "not found";
    case BTC_ERR_FILE:
        return "the file can't be read or written";
    case BTC_ERR_FILE_EXISTS:
        return "the file already exists";
    case BTC_ERR_FILE_IN_USE:
        return "the file is used by another program";
    case BTC_ERR_NEWER_VERSION:
        return "this was written by a newer version";
    case BTC_ERR_INVALID_PASSWORD:
        return "a password can only have printable ASCII characters";
    case BTC_ERR_WRONG_PASSWORD:
        return "wrong password";
    case BTC_ERR_NOT_ENCRYPTED:
        return "there is a password, but the key isn't encrypted";
    case BTC_ERR_UNSUPPORTED_FORMAT:
        return "this format needs SQLite, but libbtc was built without it";
    case BTC_ERR_DUST:
        return "the amount is below the dust limit";
    case BTC_ERR_UNKNOWN_WORD:
        return "a word is not in the list";
    case BTC_ERR_WRONG_CHECKSUM:
        return "the checksum is wrong, check for typing errors and the order";
    case BTC_ERR_MISSING_CHECKSUM:
        return "the checksum is missing";
    }
    return "unknown error";
}
