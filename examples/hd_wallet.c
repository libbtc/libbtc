/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* An HD wallet: one master key for all keys (BIP32), and addresses from the public key of an account */

#include <btc/address.h>
#include <btc/bip32.h>
#include <btc/chainparams.h>
#include <btc/ecc.h>
#include <btc/error.h>
#include <btc/memory.h>

#include <stdio.h>
#include <string.h>

/* the master key of the examples in BIP84 and BIP86. Never use it for real bitcoins */
static const char* EXAMPLE_XPRV = "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu";

/* [master] */
/* A new master key, as a text (xprv). It is the backup of the whole wallet: whoever knows it can spend everything */
static btc_error new_master(char* xprv, int xprv_size)
{
    btc_hdnode master;
    btc_error error = btc_hdnode_generate(&master);
    if (!error && !btc_hdnode_serialize_private(&master, &btc_chainparams_main, xprv, xprv_size))
        error = BTC_ERR_BUFFER_TOO_SMALL;
    btc_mem_zero(&master, sizeof(master));
    return error;
}
/* [master] */

/* [account] */
/* The public key of an account. The path has hardened keys (h), so this needs the private master key */
static btc_error get_account(const btc_hdnode* master, const char* path, char* xpub, int xpub_size)
{
    btc_hdnode account;
    btc_error error = btc_hdnode_derive(master, path, &account);
    if (!error && !btc_hdnode_serialize_public(&account, &btc_chainparams_main, xpub, xpub_size))
        error = BTC_ERR_BUFFER_TOO_SMALL;
    btc_mem_zero(&account, sizeof(account));
    return error;
}
/* [account] */

/* [watch_only] */
/* An address of the account, without any private key: change is 0 for receiving and 1 for change */
static btc_error get_address(const char* xpub, int change, int index, btc_address_type type, char* address, size_t address_size)
{
    btc_hdnode node;
    btc_pubkey pubkey = {.compressed = true};
    char path[32];
    if (!btc_hdnode_deserialize(xpub, &btc_chainparams_main, &node))
        return BTC_ERR_INVALID_DATA;
    snprintf(path, sizeof(path), "m/%d/%d", change, index);
    btc_error error = btc_hdnode_derive(&node, path, &node);
    if (error)
        return error;
    memcpy(pubkey.pubkey, node.public_key, sizeof(node.public_key));
    return btc_address_from_pubkey(&pubkey, type, &btc_chainparams_main, address, address_size);
}
/* [watch_only] */

static btc_error print_account(const btc_hdnode* master, const char* path, btc_address_type type)
{
    char xpub[112];
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_error error = get_account(master, path, xpub, sizeof(xpub));
    if (!error)
        printf("%s: %s\n", path, xpub);
    for (int i = 0; !error && i < 3; i++) {
        /* two addresses for receiving, and one for change */
        error = get_address(xpub, i / 2, i % 2, type, address, sizeof(address));
        if (!error)
            printf("  /%d/%d %s\n", i / 2, i % 2, address);
    }
    return error;
}

int main(void)
{
    char xprv[112];
    btc_hdnode master;
    btc_error error = btc_ecc_start() ? new_master(xprv, sizeof(xprv)) : BTC_ERR_INVALID_KEY;
    btc_mem_zero(xprv, sizeof(xprv));

    if (!error && !btc_hdnode_deserialize(EXAMPLE_XPRV, &btc_chainparams_main, &master))
        error = BTC_ERR_INVALID_DATA;
    if (!error) {
        error = print_account(&master, "m/84h/0h/0h", BTC_ADDRESS_P2WPKH);
        if (!error)
            error = print_account(&master, "m/86h/0h/0h", BTC_ADDRESS_P2TR);
        btc_mem_zero(&master, sizeof(master));
    }
    btc_ecc_stop();
    if (error)
        fprintf(stderr, "%s\n", btc_error_to_str(error));
    return error ? 1 : 0;
}
