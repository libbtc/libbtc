/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* A program that does what a signing device does, and nothing else: derive a
   key from a seed (BIP32, BIP84), sign the input of a transaction, and return
   the serialized result. contrib/size_report.py measures its size, which is
   the real cost of using libbtc: the linker leaves out the unused parts. */

#include <btc/bip32.h>
#include <btc/ecc.h>
#include <btc/hash.h>
#include <btc/ripemd160.h>
#include <btc/tx.h>

#include <string.h>

#include "bench_data.h"

int main(void)
{
    uint8_t raw[BENCH_TX_SIZE(1, 2)];
    const size_t rawlen = bench_make_tx(raw, 1, 2, 0);
    btc_hdnode master, node;
    btc_key key;
    uint160 hash160;
    int ret = 1;

    if (!btc_ecc_start())
        return 1;
    btc_tx* tx = btc_tx_new();
    cstring* script = cstr_new_sz(22);
    cstring* out = cstr_new_sz(512);

    if (btc_hdnode_from_seed(bench_seed, sizeof(bench_seed), &master) &&
        btc_hd_generate_key(&node, "m/84'/0'/0'/0/0", master.private_key, master.chain_code, false) &&
        btc_tx_deserialize(raw, rawlen, tx, NULL, true)) {
        btc_hdnode_get_hash160(&node, hash160);
        btc_script_build_p2wpkh(script, hash160);
        memcpy(key.privkey, node.private_key, sizeof(key.privkey));
        if (btc_tx_sign_input(tx, script, 1000000, &key, 0, SIGHASH_ALL, NULL, NULL, NULL) == BTC_SIGN_OK) {
            btc_tx_serialize(out, tx, true);
            ret = out->len <= rawlen; /* the witness has been added */
        }
    }

    btc_privkey_cleanse(&key);
    btc_mem_zero(&master, sizeof(master));
    btc_mem_zero(&node, sizeof(node));
    cstr_free(out, true);
    cstr_free(script, true);
    btc_tx_free(tx);
    btc_ecc_stop();
    return ret;
}
