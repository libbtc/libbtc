/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

//! @file
//! @ingroup tasks
//! Output descriptors (BIP380): a line of text that says exactly which scripts belong to a wallet.

#ifndef __LIBBTC_DESCRIPTOR_H__
#define __LIBBTC_DESCRIPTOR_H__

#include "btc.h"
#include "error.h"

LIBBTC_BEGIN_DECL

//! Append the checksum to a descriptor that has none, for example because somebody has typed it.
//!
//! This only checks the characters, and not if the descriptor makes sense.
//!
//! @param text without `#`
//! @param text_out free it with btc_free(), `NULL` after an error. Erase it before, if it contains private keys
//! @return BTC_ERR_INVALID_DATA: the text is empty, already has a checksum, or a character that no descriptor can have
LIBBTC_API btc_error btc_descriptor_add_checksum(const char* text, char** text_out);

LIBBTC_END_DECL

#endif // __LIBBTC_DESCRIPTOR_H__
