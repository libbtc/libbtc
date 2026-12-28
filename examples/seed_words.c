/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Seed words (BIP39): create them, check what somebody has typed, and get the first address of the wallet */

#include <btc/address.h>
#include <btc/bip32.h>
#include <btc/bip39.h>
#include <btc/chainparams.h>
#include <btc/ecc.h>
#include <btc/error.h>
#include <btc/memory.h>

#include <stdio.h>
#include <string.h>

/* the words of the examples in BIP84 and BIP86. Never use them for real bitcoins */
#define ELEVEN_WORDS "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
static const char* EXAMPLE_WORDS = ELEVEN_WORDS "about";

/* [check] */
/* Tell the user what is wrong with the words. BTC_OK doesn't mean that they are the right ones */
static btc_error check_words(const char* words)
{
    size_t unknown_word;
    btc_error error = btc_mnemonic_check(words, &unknown_word);
    if (error == BTC_ERR_UNKNOWN_WORD)
        printf("word %u is not in the list\n", (unsigned int)unknown_word);
    else if (error == BTC_ERR_WRONG_CHECKSUM)
        printf("a word is wrong, or the order\n");
    else if (error)
        printf("12, 15, 18, 21 or 24 words are necessary\n");
    else
        printf("the words are valid\n");
    return error;
}
/* [check] */

/* [new_words] */
/* New words for a new wallet. It can receive bitcoins as soon as the user has written them down and typed them in again */
static btc_error new_words(void)
{
    char words[BTC_MNEMONIC_MAX_SIZE];
    btc_error error = btc_mnemonic_generate(12, words, sizeof(words));
    if (!error) {
        /* show the words to the user here, and let them type the words in again */
        error = check_words(words);
    }
    btc_mem_zero(words, sizeof(words));
    return error;
}
/* [new_words] */

/* [first_address] */
/* From the words to the first address (BIP84). passphrase is NULL if the wallet has none */
static btc_error first_address(const char* words, const char* passphrase, char* address, size_t address_size)
{
    btc_hdnode node;
    btc_pubkey pubkey = {.compressed = true};
    btc_error error = btc_hdnode_from_mnemonic(words, passphrase, &node);
    if (!error)
        error = btc_hdnode_derive(&node, "m/84h/0h/0h/0/0", &node);
    if (!error) {
        memcpy(pubkey.pubkey, node.public_key, sizeof(node.public_key));
        error = btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2WPKH, &btc_chainparams_main, address, address_size);
    }
    btc_mem_zero(&node, sizeof(node));
    return error;
}
/* [first_address] */

int main(void)
{
    /* the second one has a typing error, the third one the wrong last word */
    static const char* const typed[] = {ELEVEN_WORDS "About\n", ELEVEN_WORDS "abuot", ELEVEN_WORDS "above"};
    static const char* const passphrases[] = {NULL, "stove", "Stove"};
    char address[BTC_ADDRESS_MAX_SIZE];

    btc_error error = btc_ecc_start() ? new_words() : BTC_ERR_RANDOM;
    for (size_t i = 0; !error && i < sizeof(typed) / sizeof(typed[0]); i++)
        check_words(typed[i]);

    /* every passphrase leads to another wallet, and none of them is wrong */
    for (size_t i = 0; !error && i < sizeof(passphrases) / sizeof(passphrases[0]); i++) {
        error = first_address(EXAMPLE_WORDS, passphrases[i], address, sizeof(address));
        if (!error)
            printf("passphrase %s: %s\n", passphrases[i] ? passphrases[i] : "(none)", address);
    }
    btc_ecc_stop();
    if (error)
        fprintf(stderr, "%s\n", btc_error_to_str(error));
    return error ? 1 : 0;
}
