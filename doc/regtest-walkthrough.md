# libbtc and Bitcoin Core: a walkthrough

This document follows some coins from the first key to the last spend. libbtc creates the keys, the addresses and the transactions. Bitcoin Core is the other side: it pays, checks and mines. If both agree, libbtc does it right.

It is the output of [test/regtest_walkthrough.py](../test/regtest_walkthrough.py), made with Bitcoin Core 32.1.0. **Don't edit it.** Every command was really executed, and every line with a ✓ is a check that has passed. To run it yourself, see the [README](../README.md#walkthrough-with-bitcoin-core).

Transactions are shortened with `...`. All amounts are in satoshis, 100,000,000 of them are one bitcoin.

**The private keys in this document are public. Never use them for real coins.**

## 1. A private network

`regtest` is a mode of Bitcoin Core for tests. The network consists only of this one node, there are no real coins, and a new block takes no time to mine. Apart from that, the rules are those of the main network.

The node needs a wallet, and coins to spend. Every block pays 50 bitcoins to its miner, but they can only be spent after 100 more blocks. So 101 blocks are needed to get the first 50 bitcoins.

```
$ bitcoin-cli -regtest createwallet core
{
  "name": "core"
}
```

```
$ bitcoin-cli -regtest generatetoaddress 101 bcrt1qs23pqeamsl7rqlecgjlap6dfa8srzzqr7dkgtx
[ 101 block hashes ]
```

```
$ bitcoin-cli -regtest -rpcwallet=core getbalance
50.0
```

✓ Core has 50 bitcoins

## 2. Keys and addresses

A wallet doesn't store thousands of keys. It stores one master key and derives all others from it (BIP32). libbtc creates a random one:

```
$ bitcointool -c hdgenmaster --regtest
masterkey: tprv8ZgxMBicQKsPcupHegn491qMGo467xpPynvfkfAzFguzzJrPUeSgTp4q5euDM2CY7aJ6pFZTb8tipg9BJcPmDJ74iiVZncu5W7PrZ3e4F1G
```

The path says which key is derived. Wallets agree on `m / type / network / account / change / index`, so that another wallet finds the same coins with the same master key. The network is 1 for all test networks. The `h` marks a hardened step, which is only possible with the private key.

This is the first key for P2WPKH (BIP84):

```
$ bitcointool -c hdderive --regtest -m m/84h/1h/0h/0/0 -p tprv8ZgxMBicQKsPcupHegn491qMGo467xpPynvfkfAzFguzzJrPUeSgTp4q5euDM2CY7aJ6pFZTb8tipg9BJcPmDJ74iiVZncu5W7PrZ3e4F1G
ext key: tprv8k2WvD8aZvmkNEcnq1SCMuroZokBnAJHeZsTimtKyicUWkk4UMUEwtd88SJ5zCQ5fQHiE6rJeaSgD3x2KoMtpbteYWH4rTWqvx7HcyJooQ5
privatekey WIF: cVdCeP3yRVKBVCxj37BUwUqG3audoLoUddsDzY6YBMy71RG9yiVz
depth: 5
child index: 0
p2pkh address: mikfn7kLRjTj7im6ApkbzGne6tagNT3FWX
p2sh-p2wpkh address: 2MvPrdibEnLRnGLX597X2RRb93AQCWw2rK2
p2wpkh address: bcrt1qywqxnuyz7g7pq5jpxwuv3zyxcc9k57ce29eepg
p2tr address: bcrt1puyzaasxker80r7dsee6upsdemwhvwkv9e8ycn86sqpjcclx0xlnqp6ll06
pubkey hex: 03ad8bd5aaa710e9e9829575a48e8b34a9645ae8a7910f5f432b60f03fc2fbd24e
extended pubkey: tpubDGiZ4dApiJTRFheaif6nmKWv8qG7wVVCDsUF1HvdPzQsMEzq6kHq8PEzJagU2fofcnpy9FVWowzvxEkfJA5HdQzdBYqc12wWVEVCEYtcn8c
```

The tool prints all four types of addresses for each key. An address is a short form of the script that locks the coins. By convention, each type uses keys from its own path:

| Type | Path | The output contains | First address |
| --- | --- | --- | --- |
| p2pkh | `m/44h/1h/0h/0/0` | the hash of the public key | `muGMgQ4xoctTGkGKHJHpBioiGCuzhBNKXt` |
| p2sh-p2wpkh | `m/49h/1h/0h/0/0` | the hash of a script, which contains the hash of the public key | `2Myvz41ME2QmQp41QRBMNxY5sdzaK6ycys6` |
| p2wpkh | `m/84h/1h/0h/0/0` | the hash of the public key | `bcrt1qywqxnuyz7g7pq5jpxwuv3zyxcc9k57ce29eepg` |
| p2tr | `m/86h/1h/0h/0/0` | a tweaked public key | `bcrt1pqawzqel7d2nhk84wumxm4lew07q49ndtumllr73l259ty9ejszeql4kh2n` |

Now the important part. The extended **public** key of the account (`m/84h/1h/0h`) can derive the same addresses, but no private key. We give only this key to Bitcoin Core, in a descriptor. It is a wallet that can watch the coins, but not spend them.

```
$ bitcoin-cli -regtest createwallet watch true true
{
  "name": "watch"
}
```

✓ p2pkh: Core derives the same three addresses as libbtc

✓ p2pkh: libbtc gets the same from the public key

✓ p2sh-p2wpkh: Core derives the same three addresses as libbtc

✓ p2sh-p2wpkh: libbtc gets the same from the public key

```
$ bitcoin-cli -regtest deriveaddresses 'wpkh(tpubDDVz6c3LuTka8G1cxu6W6NZ9mbgktQyTd3Aiw6Uh9q1xQTnXPPc3yhg7ocfeJh62JBUUMoRf1Zcue1a1XHcBxQFmSTHruZYLcr4DvybpUfk/0/*)#78j774mm' '[0, 2]'
[
  "bcrt1qywqxnuyz7g7pq5jpxwuv3zyxcc9k57ce29eepg",
  "bcrt1qxck0ukcaz6cprtf7fhc6e584p7kwm7qr85lj0j",
  "bcrt1qnlak3445fjuanm5fvus675wtxntnk02t3rzk8a"
]
```

✓ p2wpkh: Core derives the same three addresses as libbtc

✓ p2wpkh: libbtc gets the same from the public key

✓ p2tr: Core derives the same three addresses as libbtc

✓ p2tr: libbtc gets the same from the public key

## 3. The other direction

libbtc can also read the keys of Bitcoin Core. Core tells the path of a new address:

```
$ bitcoin-cli -regtest -rpcwallet=core getaddressinfo bcrt1q894stzxhle7pk7vu0qlhxp26e7cjs8mw2mknl5
{
  "address": "bcrt1q894stzxhle7pk7vu0qlhxp26e7cjs8mw2mknl5",
  "hdkeypath": "m/84h/1h/0h/0/1"
}
```

With the master key of Core's wallet, libbtc gets to the same address:

```
$ bitcointool -c hdderive --regtest -m m/84h/1h/0h/0/1 -p tprv8ZgxMBicQKsPdj7Tg1XsH7y5YMgF4npkt6kyiV7gU8eATcZPPQPnV4cubt2HbkyCFTUfbss1fVVY9evQgJCqiNeo1yYpK1nu44drCjNYqnN
ext key: tprv8jSJw7pRnERk18T6XT2TNPyVjGyPwf4j9yWjHdpDegWJHLLEp8YJhcfcFExtBjfz3J3L6oUmVXfVNZ9xNkBZYrRVyDtnbG82jKq4jgTcoiW
privatekey WIF: cTSdvd98MWLzb89BTrsZpxmXf3spcWKSe4uGjqzuYJfqu7yzQTtz
depth: 5
child index: 1
p2pkh address: mkkZ1yqkmpdvkHr2zpZxB6Wavoigunx8e1
p2sh-p2wpkh address: 2Mv5HQaH1w3uzXr3adEZp9xeLyhbWpTxpmY
p2wpkh address: bcrt1q894stzxhle7pk7vu0qlhxp26e7cjs8mw2mknl5
p2tr address: bcrt1pv9k4serdhq69g7y6e46gmj26d4g0eq7dgqqf39fgapy90msph5aqef39ms
pubkey hex: 027c91faa0f8be1529ca2a91bd9353eea1c6908ecf684dc6f1c365dab7d64c377d
extended pubkey: tpubDG8M5Xrfvc7QtbUtR6h3modcJJVL6zFdjH7Wa9rX4xJh7pb1SXMtt7HURMXdA7FjSmGG4Pz2dFTyCa51bgC3BBTovESs4FaawYy9U99cXY9
```

✓ The address of Core's wallet

Single keys without a master key are exchanged in the wallet import format (WIF). It has a checksum and says for which network the key is.

```
$ bitcointool -c genkey --regtest
privatekey WIF: cV4uPdMNkwvgq9sTedi7564v5twUrCveshb6pL3rRE2SPtCP1uzz
privatekey HEX: df5ec48d9eef4392952cbf2aa37243814f799a7bfaf2a1b6622e9372072607b2
```

```
$ bitcointool -c pubfrompriv --regtest -p cV4uPdMNkwvgq9sTedi7564v5twUrCveshb6pL3rRE2SPtCP1uzz
pubkey: 03219c6c0c41818e6de0bfa80521976c8769ad2c51610639a81e29cc5468647205
p2pkh address: mmU4QcCv1yuGKeQSmKe6QE1X9dbMRRAroj
p2sh-p2wpkh address: 2NBmK1eWJL12n3B3hE7AYBevJfTigL1WKYG
p2wpkh address: bcrt1qg9zfc9y74q2cylp9d48srxyzqqw9reynyqgxk7
p2tr address: bcrt1ptqwz426t3w2j0qr9xlfeyt4909563vnzsw2ep29fwp2n493lg4lsm759s9
```

✓ p2pkh: Core reads the key and gets the same address

✓ p2sh-p2wpkh: Core reads the key and gets the same address

✓ p2wpkh: Core reads the key and gets the same address

✓ p2tr: Core reads the key and gets the same address

## 4. Bitcoin Core pays libbtc

Core sends 100,000 satoshis to three addresses of each type, all with one transaction. Then it mines a block.

```
$ bitcoin-cli -regtest -rpcwallet=core sendmany '' '{"muGMgQ4xoctTGkGKHJHpBioiGCuzhBNKXt": "0.00100000", "muWPGZjxniYJvDuhsBETmkmMohwHu76qxt": "0.00100000", "mjRaeVDwJkb41DwHSJVwPo4SEcWwFrxkPc": "0.00100000", "2Myvz41ME2QmQp41QRBMNxY5sdzaK6ycys6": "0.00100000", "2MsHW5taMZZ2kdWmBgRSmZtQCLHdCsqU45m": "0.00100000", "2NEC9c3PuNN6f5WUyy3wfMWD2BgbMZJz8pW": "0.00100000", "bcrt1qywqxnuyz7g7pq5jpxwuv3zyxcc9k57ce29eepg": "0.00100000", "bcrt1qxck0ukcaz6cprtf7fhc6e584p7kwm7qr85lj0j": "0.00100000", "bcrt1qnlak3445fjuanm5fvus675wtxntnk02t3rzk8a": "0.00100000", "bcrt1pqawzqel7d2nhk84wumxm4lew07q49ndtumllr73l259ty9ejszeql4kh2n": "0.00100000", "bcrt1phj9wz837ez3vq32plvkcamju37ntd9pv5vpe7w8rvmkyntt7qw8qyg3hrg": "0.00100000", "bcrt1plw7x2hymk5cc349zzwqtgg9fw4q8k357w09xhckpl8uptaygeywstppfvf": "0.00100000"}'
e6a193e40554a89ba60d4bd1c327fc59ecc1f95ced5fe89115ea65fb2e7bbffc
```

To spend an output, a wallet has to know four things about it: the ID of the transaction, its index in there, the amount, and the script or address. Core can search the outputs that aren't spent yet:

```
$ bitcoin-cli -regtest scantxoutset start '["addr(bcrt1qywqxnuyz7g7pq5jpxwuv3zyxcc9k57ce29eepg)"]'
[
  {
    "txid": "e6a193e40554a89ba60d4bd1c327fc59ecc1f95ced5fe89115ea65fb2e7bbffc",
    "vout": 9,
    "scriptPubKey": "0014238069f082f23c10524133b8c88886c60b6a7b19",
    "amount": 0.001
  }
]
```

✓ All 12 coins are there

✓ The wallet that only watches has 1,200,000 satoshis

## 5. Spend one coin of each type

A spend has three steps: create the transaction, sign each input, and send it. Here is a complete one for P2WPKH.

**Create.** The input is the ID and the index of the coin. There is no field for the fee: it is what the outputs don't use. Here the miner gets 1,000 satoshis. If you forget the change output, the miner gets that as well.

```
$ bitcointool -c createtx --regtest --inputs e6a193e40554a89ba60d4bd1c327fc59ecc1f95ced5fe89115ea65fb2e7bbffc:9 --outputs bcrt1quuns3x9cmy6thvza7qlzv2kvjg6ue3mus20m08:99000
txid: a43ba74f3aa3aaff7510690aa2b29655c00c727a74c075f891756dabdfd50117
The txid changes with the signature of a P2PKH or P2SH input
unsigned TX: 0200000001fcbf7b2efb65ea1591e85f...35ccc77c00000000
```

**Sign.** The tool needs the amount and the address of the coin, because they are not in the transaction. `--prevouts` has them for all inputs, in the same order.

```
$ bitcointool -c sign --regtest -x 0200000001fcbf7b2efb65ea1591e85f...35ccc77c00000000 --prevouts 100000:bcrt1qywqxnuyz7g7pq5jpxwuv3zyxcc9k57ce29eepg -i 0 -p cVdCeP3yRVKBVCxj37BUwUqG3audoLoUddsDzY6YBMy71RG9yiVz
script: 0014238069f082f23c10524133b8c88886c60b6a7b19
script-type: TX_WITNESS_V0_PUBKEYHASH
inputindex: 0
sighashtype: 1
hash: 52fdee0600ecb4860a1b21a2494f6a7a8443a2d75e82220051ebdcd77ce6ed38

Signature created:
signed TX: 02000000000101fcbf7b2efb65ea1591...c2fbd24e00000000
```

**Look at it.** The signature is in the witness now, and the ID is still the same as before:

```
$ bitcointool -c decodetx -x 02000000000101fcbf7b2efb65ea1591...c2fbd24e00000000
txid: a43ba74f3aa3aaff7510690aa2b29655c00c727a74c075f891756dabdfd50117
version: 2
locktime: 0
input 0 txid: e6a193e40554a89ba60d4bd1c327fc59ecc1f95ced5fe89115ea65fb2e7bbffc
input 0: index 9, sequence 4294967295, scriptSig 0 bytes, witness 2 items
output 0: 99000 satoshis, TX_WITNESS_V0_PUBKEYHASH
output 0 script: 0014e7270898b8d934bbb05df03e262acc9235ccc77c
```

✓ p2wpkh: `decodetx` and Core's `decoderawtransaction` read the same

✓ The signature in the witness doesn't change the txid

The commands for the other types are the same:

✓ p2pkh: `decodetx` and Core's `decoderawtransaction` read the same

✓ p2sh-p2wpkh: `decodetx` and Core's `decoderawtransaction` read the same

✓ p2tr: `decodetx` and Core's `decoderawtransaction` read the same

They differ in where the signature is and in what it covers. Core verifies them without sending them (`testmempoolaccept`):

| Type | Signature | It also covers | Bytes | Virtual size | Fee |
| --- | --- | --- | --- | --- | --- |
| p2pkh | ECDSA, in the scriptSig | not the amount of the coin | 188 | 188 | 1000 |
| p2sh-p2wpkh | ECDSA, in the witness | the amount of this coin | 215 | 133 | 1000 |
| p2wpkh | ECDSA, in the witness | the amount of this coin | 192 | 110 | 1000 |
| p2tr | Schnorr, in the witness | the amounts and scripts of all coins | 150 | 99 | 1000 |

✓ Core accepts all four, and the fees are as planned

Miners are paid by virtual size, where a byte in the witness only counts as a quarter. This is why the newer types are cheaper, even though the transactions aren't much smaller.

## 6. Send them over the P2P network

Bitcoin nodes don't push transactions to each other. A node announces the ID (`inv`), the other one asks for it if it doesn't have it yet (`getdata`), and only then the transaction is sent (`tx`). `bitcoin-send-tx` does this with libbtc's own network code. On the main network, it finds nodes by itself, here it gets the address of ours:

```
$ bitcoin-send-tx --regtest -i 127.0.0.1:61567 0200000001fcbf7b2efb65ea1591e85f...d5bd8db600000000
Start broadcasting transaction: bf7b2abcbaf194b235891062a10e13bb75b53abf047b5779628716da50e61ca1 with timeout 15 seconds
Trying to connect to nodes...
Successfully connected to peer 1 (127.0.0.1)
tx successfully sent to node 1


Result:
=============
Max nodes to connect to: 10
Successfully connected to nodes: 1
Informed nodes: 1
Requested from nodes: 1
Seen on other nodes: 0
```

✓ p2pkh: Core has it in its mempool

✓ p2sh-p2wpkh: Core has it in its mempool

✓ p2wpkh: Core has it in its mempool

✓ p2tr: Core has it in its mempool

Then a miner puts them into a block:

✓ The block has all four

✓ Core's wallet got the coins

## 7. All types in one transaction

A transaction can spend coins of different types together. Each input is signed on its own, so the tool runs four times, each time with the result of the run before. All of them need the complete list of coins, because the Taproot signature covers the amounts and scripts of all inputs.

This transaction has three outputs: a payment to Core, the change back to a new Taproot address of libbtc, and an `OP_RETURN` output. The last one holds a few bytes of data and can never be spent. The change goes to the path `/1/0`, where wallets keep their change addresses.

```
$ bitcointool -c createtx --regtest --inputs e6a193e40554a89ba60d4bd1c327fc59ecc1f95ced5fe89115ea65fb2e7bbffc:10,e6a193e40554a89ba60d4bd1c327fc59ecc1f95ced5fe89115ea65fb2e7bbffc:11,e6a193e40554a89ba60d4bd1c327fc59ecc1f95ced5fe89115ea65fb2e7bbffc:5,e6a193e40554a89ba60d4bd1c327fc59ecc1f95ced5fe89115ea65fb2e7bbffc:1 --outputs bcrt1prnz6t7hvd6e6fza2wehzgpa8pag929xr2nl2tehmrsm53pduc4ts4h4ls9:250000,bcrt1p8srsvge7u94zm8lkdzsrmhf0wlptx7wgxy9j5x2pvexk7evc43dq0dlcq2:148000,data:6c6962627463
txid: 4c70da67613fd61da02f21fff24c3354ea43fbe71640030750b36c85407c247b
The txid changes with the signature of a P2PKH or P2SH input
unsigned TX: 0200000004fcbf7b2efb65ea1591e85f...6262746300000000
```

```
$ bitcointool -c sign --regtest -x 0200000004fcbf7b2efb65ea1591e85f...6262746300000000 --prevouts 100000:muWPGZjxniYJvDuhsBETmkmMohwHu76qxt,100000:2MsHW5taMZZ2kdWmBgRSmZtQCLHdCsqU45m,100000:bcrt1qxck0ukcaz6cprtf7fhc6e584p7kwm7qr85lj0j,100000:bcrt1phj9wz837ez3vq32plvkcamju37ntd9pv5vpe7w8rvmkyntt7qw8qyg3hrg -i 0 -p cPFQc3riKVW4VAbAicxQnnGK8MPGZdqoGkK7kd3rmNdL97Phnxft
script: 76a91499763149e9d27b783a01ba330d27722360c826c088ac
script-type: TX_PUBKEYHASH
inputindex: 0
sighashtype: 1
hash: ee0d0ba24647015047d7d2c0280b2f951133938301f2497a4d74071b174aa9b5

Signature created:
signed TX: 0200000004fcbf7b2efb65ea1591e85f...6262746300000000
```

```
$ bitcointool -c decodetx -x 02000000000104fcbf7b2efb65ea1591...cc56da4100000000
txid: 574199fade11dfe6a85d6b6dce860d346e1ecf57ff44222500933289772093c1
version: 2
locktime: 0
input 0 txid: e6a193e40554a89ba60d4bd1c327fc59ecc1f95ced5fe89115ea65fb2e7bbffc
input 0: index 10, sequence 4294967295, scriptSig 106 bytes, witness 0 items
input 1 txid: e6a193e40554a89ba60d4bd1c327fc59ecc1f95ced5fe89115ea65fb2e7bbffc
input 1: index 11, sequence 4294967295, scriptSig 23 bytes, witness 2 items
input 2 txid: e6a193e40554a89ba60d4bd1c327fc59ecc1f95ced5fe89115ea65fb2e7bbffc
input 2: index 5, sequence 4294967295, scriptSig 0 bytes, witness 2 items
input 3 txid: e6a193e40554a89ba60d4bd1c327fc59ecc1f95ced5fe89115ea65fb2e7bbffc
input 3: index 1, sequence 4294967295, scriptSig 0 bytes, witness 1 items
output 0: 250000 satoshis, TX_WITNESS_V1_TAPROOT
output 0 script: 51201cc5a5faec6eb3a48baa766e2407a70f505514c354fea5e6fb1c374885bcc557
output 1: 148000 satoshis, TX_WITNESS_V1_TAPROOT
output 1 script: 51203c0706233ee16a2d9ff668a03ddd2f77c2b379c8310b2a1941664d6f6598ac5a
output 2: 0 satoshis, TX_NONSTANDARD
output 2 script: 6a066c6962627463
```

✓ All types: `decodetx` and Core's `decoderawtransaction` read the same

This time, the ID is a different one than that of the unsigned transaction. The first input is P2PKH, and its signature is part of the ID. The second one, P2SH-P2WPKH, also adds a script there. So wait for the last signature before you use the ID.

✓ The txid has changed

✓ All types: Core has it in its mempool

✓ It is in the next block

✓ Core's wallet got the payment

✓ The wallet that only watches has 548,000 satoshis

## 8. Spend the change

The change is a coin like any other. libbtc has made it itself, so it knows the ID, the index and the amount without asking a node.

✓ Change: `decodetx` and Core's `decoderawtransaction` read the same

✓ Change: Core has it in its mempool

✓ Core's wallet got the change

Only the four coins that weren't used are left:

✓ The wallet that only watches has 400,000 satoshis

## 9. What a node refuses

A test that only sees valid transactions would also pass if the node accepted everything. So here are some wrong ones.

**Somebody changes the amount of an output after signing.** The signature covers the outputs, so it isn't valid any more:

| Type | Answer of Core |
| --- | --- |
| p2pkh | mempool-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG operation) |
| p2sh-p2wpkh | mempool-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG operation) |
| p2wpkh | mempool-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG operation) |
| p2tr | mempool-script-verify-flag-failed (Invalid Schnorr signature) |

✓ Core refuses all four because of the signature

"Signature must be zero" sounds strange. It is a rule for scripts that go on after a failed check: only an empty signature may fail. So it means that this one is wrong.

**The wallet signs with a wrong amount of the coin.** Here it believes that the coin has one satoshi more:

| Type | Answer of Core |
| --- | --- |
| p2pkh | accepted |
| p2sh-p2wpkh | mempool-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG operation) |
| p2wpkh | mempool-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG operation) |
| p2tr | mempool-script-verify-flag-failed (Invalid Schnorr signature) |

✓ Core accepts only P2PKH

The old signatures don't cover the amount of the coin, so a wallet doesn't notice if somebody lies about it, and pays the difference as a fee. SegWit has fixed this for the signed input, and Taproot for all inputs.

**A coin is spent a second time.** The transaction is correct, but the coin from chapter 5 is gone:

✓ Core doesn't find the coin

**The key belongs to another address.** This never gets to a node, because libbtc already refuses to sign:

```
$ bitcointool -c sign --regtest -x 0200000001fcbf7b2efb65ea1591e85f...c0d86a2700000000 --prevouts 100000:bcrt1plw7x2hymk5cc349zzwqtgg9fw4q8k357w09xhckpl8uptaygeywstppfvf -p cUfGBAd8hQs5khydbXuJeXn4TrCrRwNpP298uXxnrz9hCxh8gCFz
script: 5120fbbc655c9bb53188d4a21380b420a975407b469e73ca6be2c1f9f815f488c91d
script-type: TX_WITNESS_V1_TAPROOT
inputindex: 0
sighashtype: 0
hash: 88b8434a51e4d1c0f6c000f43c480f45f9a7284da943dcc07d9c159dfac4830d
!!!Sign error:NO_KEY_MATCH
Error: No signature created
```

✓ There is no signature

## 10. Read the block chain

`bitcoin-spv` gets the chain over the P2P network. It first downloads the headers of the blocks, which are only 80 bytes each. When it gets to the blocks of the last hour, it continues with complete blocks. All of ours are that new.

```
$ bitcoin-spv --regtest -f 0 -i 127.0.0.1:61567 scan
Discover peers...done
Connecting to the p2p network...
New headers tip height 1
Downloaded new block with size 212 at height 2 (Wed Dec 23 10:39:32 2026)
Start parsing 1 transactions...done (took 0 secs)
Downloaded new block with size 212 at height 3 (Wed Dec 23 10:39:32 2026)
...
Downloaded new block with size 294 at height 105 (Wed Dec 23 10:40:34 2026)
Start parsing 2 transactions...done (took 0 secs)
Sync completed, at height 105
```

✓ In memory: blocks 2 to 105, in the right order

✓ In memory: the sync ends at Core's height

✓ With a new headers.db: blocks 2 to 105, in the right order

✓ With a new headers.db: the sync ends at Core's height

The headers are in `headers.db` now, so the next run only gets what is new. We mine another block first: if there is nothing new, `bitcoin-spv` waits until a second node confirms that, and we only have one.

✓ With the headers.db of the last run: blocks 106 to 106, in the right order

✓ With the headers.db of the last run: the sync ends at Core's height

**Don't trust the result.** This client is experimental. It doesn't check the proof of work, and it doesn't compare the transactions with the header. A malicious node could invent blocks and payments. See C-1 and C-2 in [SECURITY_REVIEW.md](../SECURITY_REVIEW.md).

## 11. What is not in here

* **Taproot with scripts, and all hash types:** [test/regtest_taproot.py](../test/regtest_taproot.py) tests them with the C functions of libbtc, `bitcointool` doesn't have them.
* **P2WSH and multisig:** libbtc can't sign them completely yet.
* **The wallet of libbtc:** it is experimental and doesn't work yet.
* **Applications in C:** [doc/architecture.md](architecture.md) shows how to use the library.

All 48 checks have passed.
