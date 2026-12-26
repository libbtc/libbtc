# Transactions

## Creating a transaction

The builder is the easiest way: from inputs, outputs and a fee rate to the signed transaction. This spends one output, pays to an address, and sends the rest back:

<!-- snippet: examples/create_tx.c pay -->
```c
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
```

The output of [create_tx.c](../examples/create_tx.c), which calls it twice:

<!-- snippet: examples/create_tx.txt -->
```
fee: 765 satoshis for 153 virtual bytes, change: 39235
signed, with 1 input and 2 outputs
100000 satoshis: the inputs are not enough for the outputs and the fee
```

* **Only the last result has to be checked.** The builder remembers the first error, and doesn't create a transaction after it.
* `btc_txbuilder_get_fee` returns the fee, the change and the size before anything is signed, so an application can show them to the user.
* The builder doesn't choose the inputs, and doesn't know if they are already spent. That is the task of a wallet.
* `btc_txid_from_hex` converts a transaction ID. The usual text shows the bytes in reverse order.
* **Without a change address, everything that the outputs don't use is the fee.**
* Nodes don't relay a transaction with an output that is so small that spending it isn't worth it (*dust*). `btc_script_get_dust_limit` returns the limit, which depends on the type of the output: 294 satoshis for P2WPKH, 330 for P2TR, 546 for P2PKH. If the change is below it, the builder adds it to the fee. An output of your own below it is refused with `BTC_ERR_DUST`, so check the amount when the user enters it. `btc_txbuilder_allow_dust` turns that off. This is for a transaction that goes directly to a miner, or for *ephemeral dust*: Bitcoin Core 31 and later relay a transaction with a single output below the limit if it pays no fee, and is sent in a package with the transaction that spends this output.
* The change goes to a random position between the other outputs, which keep their order. So nobody can recognize it by its place. `btc_txbuilder_get_change_position` returns the position. If a protocol needs a certain order, call `btc_txbuilder_set_change_position`.
* **Use a new address for each change.** With the address that the inputs come from, the position doesn't hide anything. An address of the same type as the one of the recipient is better than another one, for the same reason.
* `btc_txbuilder_prevent_fee_sniping` sets the lock time to the height of the last block, like Bitcoin Core does. Then a miner gains nothing if they try to replace this block to get the fees of newer transactions. **Only call it if the application knows the current height**: with a height that is too high, nodes refuse the transaction, and one that is too low stands out. If the last block is older than 8 hours, Bitcoin Core uses 0, which is the default of the builder. `btc_txbuilder_set_locktime` sets any other lock time.
* The inputs signal that a transaction with a higher fee can replace this one (BIP125). `btc_txbuilder_set_sequence` changes that.
* The amounts have to come from a source that you trust, see [Signing](#signing). As a protection against mistakes, the builder refuses a fee of more than 0.1 BTC, or of more than 0.1 BTC per 1,000 virtual bytes, like Bitcoin Core. `btc_txbuilder_set_fee_limit` changes that.
* It signs inputs with a single key: P2PKH, P2SH-P2WPKH, P2WPKH, and P2TR without scripts. For everything else, `btc_txbuilder_create` returns the transaction without signatures, or use the functions of `tx.h`.

## Reading a transaction

`btc_tx_from_hex` parses a transaction, with or without witnesses. This prints its ID, its inputs, and the type, the amount and the address of each output:

<!-- snippet: examples/decode_tx.c decode -->
```c
static btc_error print_tx(const char* hex)
{
    btc_tx* tx;
    uint256 hash;
    char txid[BTC_TXID_HEX_SIZE];
    btc_error error = btc_tx_from_hex(hex, &tx);
    if (error)
        return error;

    btc_tx_hash(tx, hash);
    btc_txid_to_hex(hash, txid, sizeof(txid));
    printf("txid %s, %u virtual bytes\n", txid, (unsigned int)btc_tx_get_vsize(tx));

    for (size_t i = 0; i < tx->vin->len; i++) {
        const btc_tx_in* in = vector_idx(tx->vin, i);
        btc_txid_to_hex(in->prevout.hash, txid, sizeof(txid));
        printf("input  %u: output %" PRIu32 " of %s\n", (unsigned int)i, in->prevout.n, txid);
    }
    for (size_t i = 0; i < tx->vout->len; i++) {
        const btc_tx_out* out = vector_idx(tx->vout, i);
        char address[BTC_ADDRESS_MAX_SIZE];
        /* some scripts have no address, for example OP_RETURN with data */
        if (btc_address_from_script(out->script_pubkey, &btc_chainparams_main, address, sizeof(address)) != BTC_OK)
            snprintf(address, sizeof(address), "no address");
        printf("output %u: %" PRId64 " satoshis, %s, %s\n", (unsigned int)i, out->value,
               btc_tx_out_type_to_str(btc_script_classify(out->script_pubkey, NULL)), address);
    }
    btc_tx_free(tx);
    return BTC_OK;
}
```

The result for the transaction above:

<!-- snippet: examples/decode_tx.txt -->
```
txid 83198e82b66e9e8e77c0d8d027164e75fb9b1b3394fce378d7db39d490e5eb28, 153 virtual bytes
input  0: output 0 of 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
output 0: 60000 satoshis, TX_WITNESS_V0_PUBKEYHASH, bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
output 1: 39235 satoshis, TX_WITNESS_V1_TAPROOT, bc1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5sspknck9
```

* The amounts of the inputs aren't part of a transaction. They are in the outputs of the transactions before, so the fee can't be calculated from the transaction alone.
* The transaction ID is calculated without the witnesses (`btc_tx_hash`). `btc_tx_witness_hash` includes them.
* Parsing doesn't check if the transaction is valid.

## Signing

Without the builder, `btc_tx_sign_input_prevouts` signs one input of a transaction. A Taproot signature commits to the amounts and scripts of **all** outputs that the transaction spends, also for the inputs of other people. So the functions need a vector with one `btc_tx_out` for each input, in the same order. This example signs all inputs of a transaction with the same key. They can have different types: P2PKH, P2WPKH, P2SH-P2WPKH and P2TR without scripts (BIP86).

<!-- snippet: examples/sign_inputs.c sign -->
```c
/* spent_outputs: the output that each input spends (btc_tx_out*), in the order of the inputs. Its amounts and scripts have
   to come from a source you trust */
static bool sign_all(btc_tx* tx, const vector* spent_outputs, const btc_key* key)
{
    btc_tx_sighash_cache cache;
    if (!btc_tx_sighash_cache_init(&cache, tx, spent_outputs))
        return false;
    for (size_t i = 0; i < tx->vin->len; i++) {
        enum btc_tx_sign_result result = btc_tx_sign_input_prevouts(tx, spent_outputs, &cache, i, key, SIGHASH_DEFAULT);
        if (result != BTC_SIGN_OK) {
            fprintf(stderr, "input %u: %s\n", (unsigned int)i, btc_tx_sign_result_to_str(result));
            return false;
        }
    }
    return true;
}
```

And this adds an input together with the output that it spends:

<!-- snippet: examples/sign_inputs.c add_input -->
```c
/* Add an input, and remember the output that it spends */
static bool add_input(btc_tx* tx, vector* spent_outputs, const uint256 txid, uint32_t n, int64_t amount, const cstring* script)
{
    btc_tx_in* in = btc_tx_in_new();
    btc_hash_set(in->prevout.hash, txid);
    in->prevout.n = n;
    in->sequence = 0xfffffffd; /* a transaction with a higher fee can replace this one */
    vector_add(tx->vin, in);

    btc_tx_out* spent = btc_tx_out_new();
    spent->value = amount;
    spent->script_pubkey = cstr_new_cstr(script);
    return vector_add(spent_outputs, spent);
}
```

* `SIGHASH_DEFAULT` signs all inputs and outputs, and only exists for Taproot. For P2PKH, P2WPKH and P2SH-P2WPKH, `btc_tx_sign_input_prevouts` uses `SIGHASH_ALL` instead, which means the same. This is the only replacement: if you ask for `SIGHASH_ALL`, a Taproot input gets exactly that, with a signature of 65 bytes instead of 64. The functions for single steps don't replace anything, `btc_tx_sign_input` and `btc_tx_sighash` refuse `SIGHASH_DEFAULT`.
* If a Taproot output has scripts, use `btc_tx_sign_taproot_key` with their Merkle root. The application has to know it, because the output doesn't show it.
* The cache is used for Taproot and for SegWit version 0. It can be `NULL` too. Then each signature calculates the shared hashes again, which is slow for a transaction with many inputs. After a change of the transaction or of the spent outputs, the cache has to be initialized again. Signatures don't count as a change.
* If the key doesn't belong to the output, all functions return `BTC_SIGN_NO_KEY_MATCH`. After any error, the transaction is the same as before, so it's possible to try several keys.
* The scripts and amounts of the spent outputs have to come from a source that you trust, for example your own node. **A wrong amount can cost money.** A Taproot signature commits to all of them, so it is invalid if one is wrong. The other types don't have this protection: a P2WPKH or P2SH-P2WPKH signature only commits to the amount of its own input, and a P2PKH signature to no amount at all. If an output is worth more than you were told, such a signature can still be valid, and the difference is lost as a fee.
