/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Create and sign a transaction with the builder: one input, one recipient, and the rest goes back as change */

#include <btc/chainparams.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/error.h>
#include <btc/memory.h>
#include <btc/tx.h>
#include <btc/txbuilder.h>

#include <inttypes.h>
#include <stdio.h>

/* everybody knows this key, it is the number 1. Never use it for real bitcoins */
static const char* EXAMPLE_KEY = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
static const char* MY_ADDRESS = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
static const char* MY_CHANGE_ADDRESS = "bc1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5sspknck9";
/* an application gets the height of the last block from its node or server */
#define BLOCK_HEIGHT 900000

/* [pay] */
/* Spend an output of 100000 satoshis that belongs to the key. hex_out has to be freed with btc_free */
static btc_error pay(const btc_key* key, const uint256 txid, const char* recipient, int64_t amount, char** hex_out)
{
    btc_tx* tx = NULL;
    int64_t fee, change;
    size_t vsize;

    btc_txbuilder* builder = btc_txbuilder_new(&btc_chainparams_main);
    btc_txbuilder_add_input(builder, txid, 0, 100000, MY_ADDRESS); /* what the output is worth, and its address */
    btc_txbuilder_add_output(builder, recipient, amount);
    btc_txbuilder_set_change(builder, MY_CHANGE_ADDRESS, 5000); /* 5000 satoshis per 1000 virtual bytes */
    btc_txbuilder_prevent_fee_sniping(builder, BLOCK_HEIGHT); /* only if the height is up to date */
    btc_txbuilder_add_key(builder, key);

    /* the builder remembers the first error, so the functions above need no check */
    btc_error error = btc_txbuilder_get_fee(builder, &fee, &change, &vsize);
    if (!error) {
        /* an application asks the user here */
        printf("fee: %" PRId64 " satoshis for %u virtual bytes, change: %" PRId64 "\n", fee, (unsigned int)vsize, change);
        error = btc_txbuilder_sign(builder, &tx);
    }
    btc_txbuilder_free(builder);
    if (!error)
        error = btc_tx_to_hex(tx, hex_out);
    btc_tx_free(tx);
    return error;
}
/* [pay] */

int main(void)
{
    static const char* recipient = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
    btc_key key;
    uint256 txid;
    char* hex = NULL;

    if (!btc_ecc_start() || !btc_privkey_decode_wif(EXAMPLE_KEY, &btc_chainparams_main, &key))
        return 1;
    /* there is no such transaction */
    btc_error error = btc_txid_from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", txid);
    if (!error)
        error = pay(&key, txid, recipient, 60000, &hex);
    if (!error) {
        /* A node takes this text with sendrawtransaction. It isn't printed here, because the
           position of the change and the lock time are random */
        btc_tx* tx;
        error = btc_tx_from_hex(hex, &tx);
        if (!error)
            printf("signed, with %u input and %u outputs\n", (unsigned int)tx->vin->len, (unsigned int)tx->vout->len);
        btc_tx_free(tx);
        btc_free(hex);
    }
    if (!error) {
        /* nothing is left for the fee */
        const btc_error expected = pay(&key, txid, recipient, 100000, &hex);
        printf("100000 satoshis: %s\n", btc_error_to_str(expected));
        error = expected == BTC_ERR_INSUFFICIENT_FUNDS ? BTC_OK : BTC_ERR_INVALID_DATA;
    }
    btc_privkey_cleanse(&key);
    btc_ecc_stop();
    if (error)
        fprintf(stderr, "%s\n", btc_error_to_str(error));
    return error ? 1 : 0;
}
