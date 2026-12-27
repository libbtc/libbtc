/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Prove that you have the private key of an address, with a signed message. Bitcoin Core and other wallets can verify it */

#include <btc/address.h>
#include <btc/chainparams.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/error.h>
#include <btc/message.h>

#include <stdio.h>
#include <string.h>

/* everybody knows this key, it is the number 1. Never use it for real bitcoins */
static const char* EXAMPLE_KEY = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

/* [sign] */
/* The owner of the key signs. The signature belongs to the P2PKH address of the key */
static btc_error sign(const char* wif, const char* message, char* address, size_t address_size, char* signature, size_t signature_size)
{
    btc_key key;
    btc_pubkey pubkey;
    btc_error error = BTC_ERR_INVALID_KEY;
    if (btc_privkey_decode_wif(wif, &btc_chainparams_main, &key) && btc_pubkey_from_key(&key, &pubkey))
        error = btc_message_sign(&key, message, strlen(message), signature, signature_size);
    btc_privkey_cleanse(&key);
    if (!error)
        error = btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2PKH, &btc_chainparams_main, address, address_size);
    return error;
}
/* [sign] */

/* [verify] */
/* Somebody else verifies it, and only needs the address. The result is a bool, true is a valid signature */
static bool verify(const char* address, const char* signature, const char* message)
{
    return btc_message_verify(address, &btc_chainparams_main, signature, message, strlen(message));
}
/* [verify] */

int main(void)
{
    /* the purpose, and a number that the other side has just chosen. So nobody can use the signature again */
    static const char* message = "Login to example.com, number 7f3a91c04be2";
    char address[BTC_ADDRESS_MAX_SIZE], signature[BTC_MESSAGE_SIGNATURE_SIZE];

    btc_error error = btc_ecc_start() ? BTC_OK : BTC_ERR_RANDOM;
    if (!error)
        error = sign(EXAMPLE_KEY, message, address, sizeof(address), signature, sizeof(signature));
    if (error) {
        fprintf(stderr, "%s\n", btc_error_to_str(error));
        return 1;
    }

    const bool valid = verify(address, signature, message);
    const bool other_valid = verify(address, signature, "Login to example.com, number 000000000000");
    btc_ecc_stop();
    printf("address: %s\nmessage: %s\nsignature: %s\n", address, message, signature);
    printf("this message: %s\nanother message: %s\n", valid ? "valid" : "not valid", other_valid ? "valid" : "not valid");
    return valid && !other_valid ? 0 : 1;
}
