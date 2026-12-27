/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/message.h>

#include <string.h>

#include <btc/address.h>
#include <btc/cstr.h>
#include <btc/ecc.h>
#include <btc/sha2.h>

#include "serialize_internal.h"

/* A signature has a header, R and S. The header is 27 + the recovery ID (0 to 3), and + 4 if the address belongs to the
   compressed public key */
#define SIGNATURE_LENGTH 65
#define HEADER_BASE 27
#define HEADER_COMPRESSED 4

static const char base64_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* 65 bytes are 86 characters with 6 bits, one with the last 4 bits, and a = to get a multiple of 4 */
static void encode_signature(const uint8_t* data, char* text)
{
    uint32_t bits = 0;
    int count = 0;
    for (size_t i = 0; i < SIGNATURE_LENGTH; i++) {
        bits = (bits << 8) | data[i];
        for (count += 8; count >= 6; count -= 6)
            *text++ = base64_chars[(bits >> (count - 6)) & 0x3f];
    }
    *text++ = base64_chars[(bits << (6 - count)) & 0x3f];
    *text++ = '=';
    *text = 0;
}

/* There is only one text for a signature. Everything else is refused, like in Bitcoin Core */
static bool decode_signature(const char* text, uint8_t* data)
{
    const size_t len = BTC_MESSAGE_SIGNATURE_SIZE - 2; /* without = and NUL */
    uint32_t bits = 0;
    int count = 0;
    if (strlen(text) != len + 1 || text[len] != '=')
        return false;
    for (size_t i = 0; i < len; i++) {
        const char* pos = strchr(base64_chars, text[i]);
        if (!pos)
            return false;
        bits = (bits << 6) | (uint32_t)(pos - base64_chars);
        count += 6;
        if (count >= 8) {
            count -= 8;
            *data++ = (uint8_t)(bits >> count);
        }
    }
    /* the two bits that are left */
    return (bits & 3) == 0;
}

void btc_message_hash(const char* message, size_t message_len, uint256 hash_out)
{
    static const char magic[] = "Bitcoin Signed Message:\n";
    btc_sha256_ctx ctx;
    btc_sha256_init(&ctx);
    btc_sha256_update_varlen(&ctx, sizeof(magic) - 1);
    btc_sha256_update(&ctx, (const uint8_t*)magic, sizeof(magic) - 1);
    btc_sha256_update_varlen(&ctx, message_len);
    btc_sha256_update(&ctx, (const uint8_t*)message, message_len);
    btc_sha256_final(&ctx, hash_out);
    btc_sha256_raw(hash_out, BTC_SHA256_DIGEST_LENGTH, hash_out);
}

btc_error btc_message_sign(const btc_key* key, const char* message, size_t message_len, char* signature_out, size_t signature_size)
{
    uint256 hash;
    uint8_t signature[SIGNATURE_LENGTH];
    size_t len;
    int recid;
    if (!signature_out || signature_size == 0)
        return BTC_ERR_INVALID_ARGUMENT;
    signature_out[0] = 0;
    if (!key || !message)
        return BTC_ERR_INVALID_ARGUMENT;
    if (signature_size < BTC_MESSAGE_SIGNATURE_SIZE)
        return BTC_ERR_BUFFER_TOO_SMALL;
    if (!btc_privkey_is_valid(key))
        return BTC_ERR_INVALID_KEY;

    btc_message_hash(message, message_len, hash);
    /* it also checks that the public key can be recovered */
    if (!btc_key_sign_hash_compact_recoverable(key, hash, signature + 1, &len, &recid))
        return BTC_ERR_SIGNING_FAILED;
    signature[0] = (uint8_t)(HEADER_BASE + HEADER_COMPRESSED + recid); /* btc_key only has compressed public keys */
    encode_signature(signature, signature_out);
    return BTC_OK;
}

/* the public key that has signed the message, in the format that the header says */
static bool recover_pubkey(const char* signature_text, const char* message, size_t message_len, btc_pubkey* pubkey)
{
    uint256 hash;
    uint8_t signature[SIGNATURE_LENGTH];
    if (!decode_signature(signature_text, signature))
        return false;

    /* Only three bits count, also if the header isn't one of 27 to 34. Bitcoin Core does the same */
    const unsigned int flags = (unsigned int)signature[0] - HEADER_BASE;
    btc_message_hash(message, message_len, hash);
    if (!btc_key_sign_recover_pubkey(signature + 1, hash, (int)(flags & 3), pubkey))
        return false;
    if (flags & HEADER_COMPRESSED)
        return true;
    pubkey->compressed = false;
    return btc_ecc_pubkey_decompress(pubkey->pubkey, pubkey->pubkey);
}

bool btc_message_verify(const char* address, const btc_chainparams* chain, const char* signature, const char* message, size_t message_len)
{
    btc_pubkey pubkey;
    if (!address || !chain || !signature || !message)
        return false;

    /* Nearly every signature leads to some public key, so the comparison is what verifies it. It also refuses all other
       types of addresses, because their scripts are different */
    cstring* expected = cstr_new_sz(34);
    cstring* script = cstr_new_sz(25);
    const bool valid = btc_address_to_script(address, chain, expected) == BTC_OK &&
                       recover_pubkey(signature, message, message_len, &pubkey) &&
                       btc_address_script_from_pubkey(&pubkey, BTC_ADDRESS_P2PKH, script) == BTC_OK &&
                       cstr_equal(expected, script);
    cstr_free(expected, true);
    cstr_free(script, true);
    return valid;
}
