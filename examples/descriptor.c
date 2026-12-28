/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Output descriptors: write the one of an account, get its addresses, and an address that needs 2 of 3 keys */

#include <btc/descriptor.h>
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
static const char* EXAMPLE_WORDS = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/* [account] */
/* The descriptor of the first account (BIP84), without private keys. Free text_out with btc_free() */
static btc_error account_descriptor(const char* words, char** text_out)
{
    btc_hdnode master;
    btc_descriptor* descriptor = NULL;
    btc_error error = btc_hdnode_from_mnemonic(words, NULL, &master);
    if (!error)
        error = btc_descriptor_from_master_key(&master, BTC_ADDRESS_P2WPKH, 0, &btc_chainparams_main, &descriptor);
    if (!error)
        error = btc_descriptor_to_text(descriptor, text_out);
    btc_mem_zero(&master, sizeof(master));
    btc_descriptor_free(descriptor);
    return error;
}
/* [account] */

/* [addresses] */
/* The first addresses of each path: 0 is for receiving, 1 for change */
static btc_error print_addresses(const char* text)
{
    btc_descriptor* descriptor;
    size_t position;
    btc_error error = btc_descriptor_from_text(text, &btc_chainparams_main, &descriptor, &position);
    if (error) {
        printf("refused at character %u: %s\n", (unsigned int)position + 1, btc_error_to_str(error));
        return error;
    }
    const uint32_t count = btc_descriptor_is_range(descriptor) ? 2 : 1;
    for (size_t path = 0; path < btc_descriptor_get_path_count(descriptor); path++) {
        for (uint32_t i = 0; !error && i < count; i++) {
            char address[BTC_ADDRESS_MAX_SIZE];
            error = btc_descriptor_get_address(descriptor, path, i, address, sizeof(address));
            if (!error)
                printf("%s %u: %s\n", path == 0 ? "receiving" : "change", (unsigned int)i, address);
        }
    }
    btc_descriptor_free(descriptor);
    return error;
}
/* [addresses] */

/* [multisig] */
/* Three people have a key each (BIP48), and two of them have to sign. This is the text that all three use. Before they pay
   to an address, everybody checks on their own device that their key is in it. The keys belong to public example words */
static const char* const MULTISIG = "wsh(sortedmulti(2,"
                                    "[73c5da0a/48h/0h/0h/2h]xpub6DkFAXWQ2dHxq2vatrt9qyA3bXYU4ToWQwCHbf5XB2mSTexcHZCeKS1VZYcPoBd5X8yVcbXFHJR9R8UCVpt82VX1VhR28mCyxUFL4r6KFrf/<0;1>/*,"
                                    "[b8688df1/48h/0h/0h/2h]xpub6FQya7zGhR92kacYsNnjreouvnHJMpXYsUXnW6NJJAJRCKsa26TzDy4LdnGhEurr3d6y1J8PJ7EEMKQp74XTqYvmGJNogYXSKDszYHtF8mX/<0;1>/*,"
                                    "[3f635a63/48h/0h/0h/2h]xpub6FHZCoNb3tg3o1GAJQxSwgFNF8mLRtTk2GgkF7n5rwzoxBhUEdFWa8cyZRHqytAzKZWsKz8627cQEMCCfR5GDSv6yXegqirpgDUX41Pxybr/<0;1>/*))";

static btc_error print_multisig_addresses(void)
{
    char* text;
    btc_error error = btc_descriptor_add_checksum(MULTISIG, &text);
    if (!error) {
        printf("%s\n", strrchr(text, '#')); /* only against typing errors: everybody has to compare the complete text */
        error = print_addresses(text);
    }
    btc_free(text);
    return error;
}
/* [multisig] */

int main(void)
{
    char* text = NULL;
    btc_error error = btc_ecc_start() ? account_descriptor(EXAMPLE_WORDS, &text) : BTC_ERR_RANDOM;
    if (!error) {
        printf("%s\n", text);
        error = print_addresses(text);
    }
    if (!error) {
        text[6] ^= 1; /* a wrong character, here in the fingerprint of the master key. This must not give an address */
        error = print_addresses(text) == BTC_ERR_WRONG_CHECKSUM ? BTC_OK : BTC_ERR_INVALID_DATA;
    }
    btc_free(text);
    if (!error)
        error = print_multisig_addresses();
    btc_ecc_stop();
    if (error)
        fprintf(stderr, "%s\n", btc_error_to_str(error));
    return error ? 1 : 0;
}
