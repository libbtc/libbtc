# Taproot

libbtc can create Taproot addresses and spend from them, with the key or with a script. The application writes the scripts itself. libbtc doesn't execute them, so it can't tell whether a signature is enough to spend an output.

| Header | Functions |
|---|---|
| `ecc_key.h`, `bip32.h` | `btc_pubkey_getaddr_p2tr` and `btc_hdnode_get_p2tr_address`: the address of a key without scripts (BIP86) |
| `taproot.h` | `btc_taproot_tweak_pubkey` and `btc_taproot_tweak_privkey`: from the internal key to the output key, with or without a Merkle root |
| `base58.h` | `btc_p2tr_addr_from_output_key`: the address of an output key |
| `ecc.h` | X-only public keys, Schnorr signatures (BIP340) and the tweaking of keys |
| `taproot.h` | `btc_taproot_merkle_root` and `btc_taproot_control_block`: from a list of scripts to the Merkle root and to the proof that a script belongs to it |
| `taproot.h` | `btc_taproot_verify_control_block`: check this proof |
| `taproot.h` | `btc_taproot_generate_unspendable_key`: an internal key for outputs that can only be spent with a script |
| `tx.h` | `btc_tx_sign_input_prevouts`: sign an input of any type that needs a single key |
| `tx.h` | `btc_tx_sign_taproot_key`: sign an input with the key, if the output also has scripts |
| `tx.h` | `btc_tx_sign_tapscript` and `btc_tx_set_tapscript_witness`: create the signatures for a script, and put the witness together |
| `tx.h` | `btc_tx_sighash_taproot` and `btc_tx_sighash_tapscript`: the hash to sign, for the key (BIP341) and for a script (BIP342) |
| `tx.h` | `btc_tx_sighash_cache_init`: the part of these hashes that all inputs share, also those with SegWit version 0 |
| `taproot.h` | `btc_tapleaf_hash`: the hash of a script, which is part of the signature hash. If there is only one script, it is also the Merkle root |
| `taproot.h` | `btc_tapbranch_hash`: the hash of two branches, for trees with a part of which only the hash is known |
| `hash.h` | `btc_tagged_hash`: the hash function of BIP340, for other tags |

The address of a key without scripts is as easy as the other types, see [Keys and addresses](keys-and-addresses.md): `btc_address_from_pubkey` with `BTC_ADDRESS_P2TR`. In a wallet, it has the path `m/86h/0h/0h/0/0`.

There are two different keys, and they are easy to mix up. The *internal key* belongs to the owner. The *output key* is in the address, and is the internal key after tweaking. `btc_pubkey_getaddr_p2tr` takes the internal key and tweaks it, `btc_p2tr_addr_from_output_key` takes the output key and doesn't change it. `btc_tx_sign_taproot_key` takes the private key of the internal key.

Spending with the key works like for the other types, see [Signing](transactions.md#signing).

## Scripts

An output can have up to 2^128 scripts in a tree, and only the one that is used becomes public. The tree is a list of the scripts from left to right with their depths. This is a tree with two scripts:

<!-- snippet: examples/taproot_scripts.c tree -->
```c
const btc_tapleaf leaves[] = {
    {1, BTC_TAPSCRIPT_LEAF_VERSION, owner_script},
    {1, BTC_TAPSCRIPT_LEAF_VERSION, heir_script},
};
```

And the address of the output:

<!-- snippet: examples/taproot_scripts.c address -->
```c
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
```

Here, nobody can spend with the key, because nobody knows the private key of the internal key. With an own key instead of it, `btc_tx_sign_taproot_key` can spend the output too.

There are three ways to get such an internal key. The functions take each of them, so the application decides:

| Internal key | What a spend with a script shows | What has to be stored, in addition to the scripts |
|---|---|---|
| `btc_taproot_unspendable_key`, the point `H` of BIP341 | There was no other way to spend the output | Nothing |
| `btc_taproot_get_unspendable_key`, `H + r * G` with `r` from an HD wallet | Nothing, the key looks like every other one | Nothing, the seed of the wallet is enough |
| `btc_taproot_generate_unspendable_key`, `H + r * G` with a random `r` | Nothing, the key looks like every other one | **`r` or the internal key, for each output. Without them, nobody can spend it** |

* BIP341 recommends `H + r * G`, because a spend with a script contains the internal key. Nobody knows the private key of `H`, so nobody knows the one of the result either, not even somebody who knows `r`.
* **A wallet should derive `r` from its seed.** It is the private key of a path that is only used for this, with another index for each output. Every step of this path has to be hardened, for example `m/1000h/5h`: a private key of a path that isn't hardened, together with the extended public key above it, reveals the private key above it, and you may want to show `r` to somebody. So a wallet that only has an extended public key can't calculate `r`.
* If several people have to know that nobody can spend with the key, give them `r`. They calculate the key with `btc_taproot_get_unspendable_key`.
* **The scripts are always necessary to spend the output, and the seed alone isn't enough to calculate them.** They can contain keys of other people or a lock time, for example. Store them, or everything that is needed to build them again.

The scripts of the example are `<x-only public key> OP_CHECKSIG`, the second one with a lock time. `btc_script_append_pushdata` and `btc_script_append_op` build them:

<!-- snippet: examples/taproot_scripts.c scripts -->
```c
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
```

To spend the output with one of the scripts:

<!-- snippet: examples/taproot_scripts.c spend -->
```c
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
```

* The key in a script isn't tweaked. `btc_tx_sign_tapscript` doesn't check if the script contains it.
* If a script needs several signatures, each signer calls `btc_tx_sign_tapscript` with an own copy of the transaction. One of them puts all signatures into the stack. The last item is on the top, so the signature for the **first** key in the script comes **last**. Signers of a script with `OP_CHECKSIGADD` who don't sign get an empty item.
* `btc_tx_set_tapscript_witness` only accepts a control block that belongs to the output. It doesn't check the signatures.
* `btc_taproot_merkle_root` and `btc_taproot_control_block` need about 4 KB of stack, because a tree can be 128 levels deep.
