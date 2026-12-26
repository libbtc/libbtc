/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* A Taproot output with two scripts: the owner can spend it at any time, and the heir from block 1000000 on */

#include <btc/base58.h>
#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/script.h>
#include <btc/taproot.h>
#include <btc/tx.h>
#include <btc/vector.h>

#include <stdio.h>

/* everybody knows these keys, they are the numbers 1 and 2. Never use them for real bitcoins */
static const btc_key OWNER = {{[31] = 1}};
static const btc_key HEIR = {{[31] = 2}};

/* A wallet derives another number for each output from its seed, with a hardened path. It can also be a random one from
   btc_taproot_generate_unspendable_key(), which has to be stored: without it, nobody can spend the output */
static const uint8_t R[32] = {[31] = 3};

/* [scripts] */
/* <key> OP_CHECKSIG. With a lock, <block 1000000> OP_CHECKLOCKTIMEVERIFY OP_DROP comes first */
static bool make_script(cstring* script, const btc_key* key, bool lock)
{
    static const unsigned char height[] = {0x40, 0x42, 0x0f}; /* 1000000, little endian */
    uint8_t xonly[32];
    if (!btc_ecc_get_xonly_pubkey(key->privkey, xonly, NULL))
        return false;
    if (lock) {
        btc_script_append_pushdata(script, height, sizeof(height));
        btc_script_append_op(script, OP_CHECKLOCKTIMEVERIFY);
        btc_script_append_op(script, OP_DROP);
    }
    btc_script_append_pushdata(script, xonly, sizeof(xonly));
    btc_script_append_op(script, OP_CHECKSIG);
    return true;
}
/* [scripts] */

/* [address] */
/* The address of an output with these scripts. Nobody can spend it with a key alone, because nobody knows the private key
   of this internal key */
static bool get_address(const btc_tapleaf* leaves, size_t count, uint8_t* internal_key, uint8_t* output_key, char* address)
{
    uint256 merkle_root;
    return btc_taproot_get_unspendable_key(R, internal_key) &&
           btc_taproot_merkle_root(leaves, count, merkle_root) &&
           btc_taproot_tweak_pubkey(internal_key, merkle_root, output_key, NULL) &&
           btc_p2tr_addr_from_output_key(output_key, &btc_chainparams_main, address);
}
/* [address] */

/* [spend] */
/* Sign the first input with the key of a script, and add the script and the proof that it belongs to the output */
static bool spend(btc_tx* tx, const vector* spent_outputs, const btc_tapleaf* leaves, size_t count, const uint8_t* internal_key, size_t leaf, const btc_key* key)
{
    uint256 leaf_hash;
    cstring* signature = cstr_new_sz(65);
    cstring* control_block = cstr_new_sz(65);
    vector* stack = vector_new(1, NULL);
    vector_add(stack, signature);
    bool ok = btc_tapleaf_hash(leaves[leaf].leaf_version, leaves[leaf].script, leaf_hash) &&
              btc_tx_sign_tapscript(tx, spent_outputs, NULL, 0, key, leaf_hash, BTC_TAPSCRIPT_NO_CODESEPARATOR, SIGHASH_DEFAULT, signature) == BTC_SIGN_OK &&
              btc_taproot_control_block(leaves, count, leaf, internal_key, control_block) &&
              btc_tx_set_tapscript_witness(tx, spent_outputs, 0, stack, leaves[leaf].script, control_block);
    vector_free(stack, true);
    cstr_free(control_block, true);
    cstr_free(signature, true);
    return ok;
}
/* [spend] */

int main(void)
{
    uint8_t internal_key[32], output_key[32];
    char address[BTC_ADDRESS_MAX_SIZE];
    cstring* owner_script = cstr_new_sz(64);
    cstring* heir_script = cstr_new_sz(64);
    btc_tx* tx = btc_tx_new();
    vector* spent_outputs = vector_new(1, NULL);
    btc_tx_out* spent = btc_tx_out_new();
    btc_tx_in* in = btc_tx_in_new();

    bool ok = btc_ecc_start() && make_script(owner_script, &OWNER, false) && make_script(heir_script, &HEIR, true);
    /* [tree] */
    const btc_tapleaf leaves[] = {
        {1, BTC_TAPSCRIPT_LEAF_VERSION, owner_script},
        {1, BTC_TAPSCRIPT_LEAF_VERSION, heir_script},
    };
    /* [tree] */
    ok = ok && get_address(leaves, 2, internal_key, output_key, address);
    if (ok)
        printf("%s\n", address);

    /* the output of a transaction that doesn't exist */
    spent->value = 100000;
    spent->script_pubkey = cstr_new_sz(34);
    ok = ok && btc_script_build_witnessprogram(spent->script_pubkey, 1, output_key, sizeof(output_key));
    vector_add(spent_outputs, spent);
    tx->version = 2;
    tx->locktime = 1000000;    /* the script of the heir needs it */
    in->sequence = 0xfffffffd; /* 0xffffffff would turn the lock time off */
    in->prevout.hash[0] = 1;
    vector_add(tx->vin, in);
    ok = ok && btc_tx_add_address_out(tx, &btc_chainparams_main, 99000, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu") &&
         spend(tx, spent_outputs, leaves, 2, internal_key, 1, &HEIR);
    if (ok)
        printf("signed by the heir: %u virtual bytes, %u items in the witness\n", (unsigned int)btc_tx_get_vsize(tx), (unsigned int)in->witness_stack->len);

    btc_tx_free(tx);
    vector_free(spent_outputs, true);
    btc_tx_out_free(spent);
    cstr_free(owner_script, true);
    cstr_free(heir_script, true);
    btc_ecc_stop();
    return ok ? 0 : 1;
}
