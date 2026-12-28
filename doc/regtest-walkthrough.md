# libbtc and Bitcoin Core: a walkthrough

This document follows some coins from the first key to the last spend. libbtc creates the keys, the addresses and the transactions. Bitcoin Core is the other side: it pays, checks and mines. If both agree, libbtc does it right.

It is the output of [test/regtest_walkthrough.py](../test/regtest_walkthrough.py), made with Bitcoin Core 32.1.0. **Don't edit it.** Every command was really executed, and every line with a ✓ is a check that has passed. To run it yourself, see [Testing](testing.md#walkthrough-with-bitcoin-core).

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
$ bitcoin-cli -regtest generatetoaddress 101 bcrt1q2nkef7qh3y4uq2w00m2m4ycnc2uy9rg4xg3qf2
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
masterkey: tprv8ZgxMBicQKsPdABQvLeSKYpy89ePo941FUrPh2VuZaofKkc5HRujDyGVbktggTFSFYVJpa2hKkFieNdrVPxtdopWJtg2EpyUjBJiRhumRDB
```

The path says which key is derived. Wallets agree on `m / type / network / account / change / index`, so that another wallet finds the same coins with the same master key. The network is 1 for all test networks. The `h` marks a hardened step, which is only possible with the private key.

This is the first key for P2WPKH (BIP84):

```
$ bitcointool -c hdderive --regtest -m m/84h/1h/0h/0/0 -p tprv8ZgxMBicQKsPdABQvLeSKYpy89ePo941FUrPh2VuZaofKkc5HRujDyGVbktggTFSFYVJpa2hKkFieNdrVPxtdopWJtg2EpyUjBJiRhumRDB
ext key: tprv8kMDHdjxZwMjCn2YeU4Yj79WWMAbki8GgSahMdkLrqyMHkoK2FAe15QgoYD4VjQE1CRBGSS938uMhHQK9gWzziqgmLEo9D751xxKcrBK5Dw
privatekey WIF: cTvB7ZxT8oKJFDgT16m58NZfsLibA36tiS4bRBffjyx2NvW65WaE
depth: 5
child index: 0
p2pkh address: mvPsVcDVYHi9DMCrCTaAfqrPgASz4BJMN6
p2sh-p2wpkh address: 2NA4WZHem5pcoJ9GXzG9QnC3yyRSH2xzcNz
p2wpkh address: bcrt1q5ve00tu6kj4x8lnnpwl8tje4cet9qe4y6zcrv9
p2tr address: bcrt1p5vqxtkseek6jgmc5mtygqmmv4fcp4ne0sztxscch84fgc0tvgckq0x55h6
pubkey hex: 02267f3a1353e5248111991affa856b7c79df8f04f7708ac558f483180f8361d73
extended pubkey: tpubDH3FS3nCiK3Q6F4LY7j98Wod5NgXv3KBFkBUe9neH7mk8F45edzEBa2Yye1eyktZrPJiy5kPzFdjsxYbtcbZ8SB9vpV1V3zLktfqoQHxnYX
```

The tool prints all four types of addresses for each key. An address is a short form of the script that locks the coins. By convention, each type uses keys from its own path:

| Type | Path | The output contains | First address |
| --- | --- | --- | --- |
| p2pkh | `m/44h/1h/0h/0/0` | the hash of the public key | `n3fX8xKos1ytKoGCgHP4MFhCRFE4C2GgjV` |
| p2sh-p2wpkh | `m/49h/1h/0h/0/0` | the hash of a script, which contains the hash of the public key | `2NGWHWX7UWh8j22oG3LjNQLmPPsPH9SBs1U` |
| p2wpkh | `m/84h/1h/0h/0/0` | the hash of the public key | `bcrt1q5ve00tu6kj4x8lnnpwl8tje4cet9qe4y6zcrv9` |
| p2tr | `m/86h/1h/0h/0/0` | a tweaked public key | `bcrt1p58nkr6semq2t96zllwjasqq8mj56gp9y7n72leflnxs87qux3yzq3q6cxl` |

Now the important part. The extended **public** key of the account (`m/84h/1h/0h`) can derive the same addresses, but no private key. A [descriptor](descriptors.md) is a line of text with this key, where it comes from, and the type of the addresses:

```
$ bitcointool -c hddescriptor --regtest --type wpkh -p tprv8ZgxMBicQKsPdABQvLeSKYpy89ePo941FUrPh2VuZaofKkc5HRujDyGVbktggTFSFYVJpa2hKkFieNdrVPxtdopWJtg2EpyUjBJiRhumRDB
descriptor: wpkh([bd117e23/84h/1h/0h]tpubDDmAz1GhnmiNMLKNpVrDt5Rft3JhzxBxYiV2YbzENiyiFMqJUSAwCGGEuZLm21NvGUM1FrRaATABqCMhT94H2EzbRJ1jYgX8Dpp4RKwf5p4/<0;1>/*)#z67j5ax5
```

`<0;1>` stands for the addresses for receiving and those for change, and the end is a checksum. We give this text to Bitcoin Core, once for each type. It is a wallet that can watch the coins, but not spend them.

```
$ bitcoin-cli -regtest createwallet watch true true
{
  "name": "watch"
}
```

✓ p2pkh: Core derives the same addresses as libbtc, three for receiving and three for change

✓ p2pkh: libbtc gets the same from the descriptor

✓ p2sh-p2wpkh: Core derives the same addresses as libbtc, three for receiving and three for change

✓ p2sh-p2wpkh: libbtc gets the same from the descriptor

```
$ bitcoin-cli -regtest deriveaddresses 'wpkh([bd117e23/84h/1h/0h]tpubDDmAz1GhnmiNMLKNpVrDt5Rft3JhzxBxYiV2YbzENiyiFMqJUSAwCGGEuZLm21NvGUM1FrRaATABqCMhT94H2EzbRJ1jYgX8Dpp4RKwf5p4/<0;1>/*)#z67j5ax5' '[0, 2]'
[
  [
    "bcrt1q5ve00tu6kj4x8lnnpwl8tje4cet9qe4y6zcrv9",
    "bcrt1q75f7thmke56lpl4mty6vsuvd8sprdnpkvvhd08",
    "bcrt1q4f5zkgs7gzgl4s40ka64hr0g33nwf775lhggqx"
  ],
  [
    "bcrt1qy7j0qsxykkjqhd26svwtw6h49mtypv6urtl02z",
    "bcrt1qwhk2huwhtfexrd6vf6aazvpw3f8xq3w07hxlk8",
    "bcrt1qmd8y3092xfu4vdhrdccw6m9yn9xxzsthjh5dfn"
  ]
]
```

✓ p2wpkh: Core derives the same addresses as libbtc, three for receiving and three for change

```
$ bitcointool -c descriptoraddresses --regtest --range 0-2 --descriptor 'wpkh([bd117e23/84h/1h/0h]tpubDDmAz1GhnmiNMLKNpVrDt5Rft3JhzxBxYiV2YbzENiyiFMqJUSAwCGGEuZLm21NvGUM1FrRaATABqCMhT94H2EzbRJ1jYgX8Dpp4RKwf5p4/<0;1>/*)#z67j5ax5'
receiving 0: bcrt1q5ve00tu6kj4x8lnnpwl8tje4cet9qe4y6zcrv9
receiving 1: bcrt1q75f7thmke56lpl4mty6vsuvd8sprdnpkvvhd08
receiving 2: bcrt1q4f5zkgs7gzgl4s40ka64hr0g33nwf775lhggqx
change 0: bcrt1qy7j0qsxykkjqhd26svwtw6h49mtypv6urtl02z
change 1: bcrt1qwhk2huwhtfexrd6vf6aazvpw3f8xq3w07hxlk8
change 2: bcrt1qmd8y3092xfu4vdhrdccw6m9yn9xxzsthjh5dfn
```

✓ p2wpkh: libbtc gets the same from the descriptor

✓ p2tr: Core derives the same addresses as libbtc, three for receiving and three for change

✓ p2tr: libbtc gets the same from the descriptor

```
$ bitcoin-cli -regtest -rpcwallet=watch importdescriptors '[{"desc": "wpkh([bd117e23/84h/1h/0h]tpubDDmAz1GhnmiNMLKNpVrDt5Rft3JhzxBxYiV2YbzENiyiFMqJUSAwCGGEuZLm21NvGUM1FrRaATABqCMhT94H2EzbRJ1jYgX8Dpp4RKwf5p4/<0;1>/*)#z67j5ax5", "timestamp": "now", "active": true, "range": [0, 9]}]'
[
  {
    "success": true
  }
]
```

## 3. The other direction

libbtc can also read the keys of Bitcoin Core. Core tells the path of a new address:

```
$ bitcoin-cli -regtest -rpcwallet=core getaddressinfo bcrt1qkesq0uqzwud8k2v5ga8c5a92dmcslztapxgf56
{
  "address": "bcrt1qkesq0uqzwud8k2v5ga8c5a92dmcslztapxgf56",
  "hdkeypath": "m/84h/1h/0h/0/1"
}
```

With the master key of Core's wallet, libbtc gets to the same address:

```
$ bitcointool -c hdderive --regtest -m m/84h/1h/0h/0/1 -p tprv8ZgxMBicQKsPdi3pVWNr6oJb6gPv1y4DKoDCFqkYSrNJvRoPsLoGhCV4sTwLNyeHkDSwL1vHEx9UJEdzXW6W4jtKf74ibPCac7dwJLg1i8r
ext key: tprv8kFWwGzbAuanZfy3KeRfVyumaSKUT8E2P4G9ktufrGj3aLhwenf61xeobxksjgxbd4WvVyky1Sh1EyuNDKDh6LyKGSmgXxfHzvKfw5m8Bc9
privatekey WIF: cNCQzyHDfkKap78zaDBKasd8WgRBTzp2qiJYoMzoNjnfWYSXCjbo
depth: 5
child index: 1
p2pkh address: mx9GKKRSxc2gbx1tQXCnu2SX55Gbx1v7wN
p2sh-p2wpkh address: 2NAduzWsxjEHT3eX2t8DbG43XtUkqNp2VRB
p2wpkh address: bcrt1qkesq0uqzwud8k2v5ga8c5a92dmcslztapxgf56
p2tr address: bcrt1pu3xah2pgvav9g5gmc7uxm2e82jv0mmjhfe64psrt5wac8n93v5vs7v4g6s
pubkey hex: 029b8ebf8b5a20670beb7f09ff314b214ce97f614667b1f9c6b638a18d8a1645b9
extended pubkey: tpubDGwZ5h2qKHGTT8zqDJ6FuPZt9TqQcTQvxMrw3QwyGYXSQpxiHBUgCTGfn6kBvCpCNMa66nGrksM326CjbZm9ew5Y5gXPrg8CGJjAuYBFkde
```

✓ The address of Core's wallet

Single keys without a master key are exchanged in the wallet import format (WIF). It has a checksum and says for which network the key is.

```
$ bitcointool -c genkey --regtest
privatekey WIF: cQVTgfBzX9KzQ33kZPDXJ7LYrwGHoD8GW52gxZNkkF8bxsdoULmD
privatekey HEX: 56d0eee0972fa31519dbe9f437950e5e443aad7623975e3b068d0edb152caad2
```

```
$ bitcointool -c pubfrompriv --regtest -p cQVTgfBzX9KzQ33kZPDXJ7LYrwGHoD8GW52gxZNkkF8bxsdoULmD
pubkey: 03313682b19e9fd5b89f17d059023af57e5e842fc8dc1250eddd9c13a34262a25a
p2pkh address: msff3GghmoTZJtJeGiwNA42arbQCmm8HDH
p2sh-p2wpkh address: 2N9FyTJEQzQvkTfQGiPFNfN68Vnhr2Fm9p4
p2wpkh address: bcrt1qs4rdju6lvy7wsn0gepm97vkcwycvrfp3ggqzl6
p2tr address: bcrt1p98h2jqk93f90rk0t5xrj58zn70znxppmh2jh8wgyr0umaapnn3xsjp2wtn
```

✓ p2pkh: Core reads the key and gets the same address

✓ p2sh-p2wpkh: Core reads the key and gets the same address

✓ p2wpkh: Core reads the key and gets the same address

✓ p2tr: Core reads the key and gets the same address

## 4. Bitcoin Core pays libbtc

Core sends 100,000 satoshis to three addresses of each type, all with one transaction. Then it mines a block.

```
$ bitcoin-cli -regtest -rpcwallet=core sendmany '' '{"n3fX8xKos1ytKoGCgHP4MFhCRFE4C2GgjV": "0.00100000", "mx9svWJznMvWpNsSmZaSyQKmNqEWPqW23Y": "0.00100000", "mwH7zkKaqiXHxAywKG8FEEMHf4R9KUQ5TQ": "0.00100000", "2NGWHWX7UWh8j22oG3LjNQLmPPsPH9SBs1U": "0.00100000", "2MtuKvUndkvG9c6q65RCkyCTNBK3vpZvvbY": "0.00100000", "2MzkuGwUKnQJh2LKJK9ishNpWcF3tKdnF4k": "0.00100000", "bcrt1q5ve00tu6kj4x8lnnpwl8tje4cet9qe4y6zcrv9": "0.00100000", "bcrt1q75f7thmke56lpl4mty6vsuvd8sprdnpkvvhd08": "0.00100000", "bcrt1q4f5zkgs7gzgl4s40ka64hr0g33nwf775lhggqx": "0.00100000", "bcrt1p58nkr6semq2t96zllwjasqq8mj56gp9y7n72leflnxs87qux3yzq3q6cxl": "0.00100000", "bcrt1puu5lkzv9nxwwsayevfasgdlz0n05vsmtv5du2f5rs24eumx3gmsqsx7h23": "0.00100000", "bcrt1pc3hkm5uhmvqe7xkgl0zlcg0jr3zqkccv8z3f2gppcrd8jc395krqvtrke8": "0.00100000"}'
f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4
```

To spend an output, a wallet has to know four things about it: the ID of the transaction, its index in there, the amount, and the script or address. Core can search the outputs that aren't spent yet:

```
$ bitcoin-cli -regtest scantxoutset start '["addr(bcrt1q5ve00tu6kj4x8lnnpwl8tje4cet9qe4y6zcrv9)"]'
[
  {
    "txid": "f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4",
    "vout": 8,
    "scriptPubKey": "0014a332f7af9ab4aa63fe730bbe75cb35c6565066a4",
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
$ bitcointool -c createtx --regtest --inputs f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4:8 --outputs bcrt1qenzf3p8774lzhafg7ru82x7sa0us7f63juld4m:99000
txid: 990be4d402ad6ab6d567d1eaf8bd9d004074e472299b1e9b9a1e70d3c4619c63
The txid changes with the signature of a P2PKH or P2SH input
unsigned TX: 0200000001e49274ba7d765b089eb07f...f90f275100000000
```

**Sign.** The tool needs the amount and the address of the coin, because they are not in the transaction. `--prevouts` has them for all inputs, in the same order.

```
$ bitcointool -c sign --regtest -x 0200000001e49274ba7d765b089eb07f...f90f275100000000 --prevouts 100000:bcrt1q5ve00tu6kj4x8lnnpwl8tje4cet9qe4y6zcrv9 -i 0 -p cTvB7ZxT8oKJFDgT16m58NZfsLibA36tiS4bRBffjyx2NvW65WaE
script: 0014a332f7af9ab4aa63fe730bbe75cb35c6565066a4
script-type: TX_WITNESS_V0_PUBKEYHASH
inputindex: 0
sighashtype: 1
hash: 264a4c6226ab457447f80eb93739def8f5c3550c19c0ab211b409c474508c183

Signature created:
signed TX: 02000000000101e49274ba7d765b089e...f8361d7300000000
```

**Look at it.** The signature is in the witness now, and the ID is still the same as before:

```
$ bitcointool -c decodetx -x 02000000000101e49274ba7d765b089e...f8361d7300000000
txid: 990be4d402ad6ab6d567d1eaf8bd9d004074e472299b1e9b9a1e70d3c4619c63
version: 2
locktime: 0
input 0 txid: f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4
input 0: index 8, sequence 4294967295, scriptSig 0 bytes, witness 2 items
output 0: 99000 satoshis, TX_WITNESS_V0_PUBKEYHASH
output 0 script: 0014ccc49884fef57e2bf528f0f8751bd0ebf90f2751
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
| p2sh-p2wpkh | ECDSA, in the witness | the amount of this coin | 214 | 133 | 1000 |
| p2wpkh | ECDSA, in the witness | the amount of this coin | 191 | 110 | 1000 |
| p2tr | Schnorr, in the witness | the amounts and scripts of all coins | 150 | 99 | 1000 |

✓ Core accepts all four, and the fees are as planned

Miners are paid by virtual size, where a byte in the witness only counts as a quarter. This is why the newer types are cheaper, even though the transactions aren't much smaller.

## 6. Send them over the P2P network

Bitcoin nodes don't push transactions to each other. A node announces the ID (`inv`), the other one asks for it if it doesn't have it yet (`getdata`), and only then the transaction is sent (`tx`). `bitcoin-send-tx` does this with libbtc's own network code. On the main network, it finds nodes by itself, here it gets the address of ours:

```
$ bitcoin-send-tx --regtest -i 127.0.0.1:51093 0200000001e49274ba7d765b089eb07f...a478a0f100000000
Start broadcasting transaction: 511c90871c5f17c0f7e048b460acd92cc941da5560492adab3ac3edd0a203ba5 with timeout 15 seconds
Trying to connect to nodes...
Successfully connected to peer 1 (127.0.0.1:51093)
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
$ bitcointool -c createtx --regtest --inputs f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4:6,f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4:10,f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4:4,f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4:9 --outputs bcrt1p8h9xzp8nvzqxrt8xkxt79nlt7l8pmzlyjardl0zy5rucckhe0dqqktveaw:250000,bcrt1p4gd8nd2pauc2d6dunxqxxcvvujrv96n0dujulz9l3h2ewguqjrqqqtzx2c:148000,data:6c6962627463
txid: cd86828ad1bc052ec1c5991caa95277eee92b5a156ca7ec6a2a84feb97088047
The txid changes with the signature of a P2PKH or P2SH input
unsigned TX: 0200000004e49274ba7d765b089eb07f...6262746300000000
```

```
$ bitcointool -c sign --regtest -x 0200000004e49274ba7d765b089eb07f...6262746300000000 --prevouts 100000:mx9svWJznMvWpNsSmZaSyQKmNqEWPqW23Y,100000:2MtuKvUndkvG9c6q65RCkyCTNBK3vpZvvbY,100000:bcrt1q75f7thmke56lpl4mty6vsuvd8sprdnpkvvhd08,100000:bcrt1puu5lkzv9nxwwsayevfasgdlz0n05vsmtv5du2f5rs24eumx3gmsqsx7h23 -i 0 -p cUfFiBJUd5i5Q2HzaBMZx7j6wxzEkWMnWuciKxZAQpUPAnEArdR9
script: 76a914b67dc1042c171e62fadc3dc0b384be8af340e1d888ac
script-type: TX_PUBKEYHASH
inputindex: 0
sighashtype: 1
hash: ec438462ac800d2250a81f05d8f1a0003c486370f469d3988fab851d781cdc1a

Signature created:
signed TX: 0200000004e49274ba7d765b089eb07f...6262746300000000
```

```
$ bitcointool -c decodetx -x 02000000000104e49274ba7d765b089e...4620296000000000
txid: e2047f6b3a06519d7cf021fe99f5a2705c20b515b4c1a6dda4b37feb90b79267
version: 2
locktime: 0
input 0 txid: f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4
input 0: index 6, sequence 4294967295, scriptSig 106 bytes, witness 0 items
input 1 txid: f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4
input 1: index 10, sequence 4294967295, scriptSig 23 bytes, witness 2 items
input 2 txid: f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4
input 2: index 4, sequence 4294967295, scriptSig 0 bytes, witness 2 items
input 3 txid: f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4
input 3: index 9, sequence 4294967295, scriptSig 0 bytes, witness 1 items
output 0: 250000 satoshis, TX_WITNESS_V1_TAPROOT
output 0 script: 51203dca6104f3608061ace6b197e2cfebf7ce1d8be49746dfbc44a0f98c5af97b40
output 1: 148000 satoshis, TX_WITNESS_V1_TAPROOT
output 1 script: 5120aa1a79b541ef30a6e9bc998063618ce486c2ea6f6f25cf88bf8dd597238090c0
output 2: 0 satoshis, TX_NULL_DATA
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
$ bitcointool -c sign --regtest -x 0200000001e49274ba7d765b089eb07f...406468db00000000 --prevouts 100000:bcrt1pc3hkm5uhmvqe7xkgl0zlcg0jr3zqkccv8z3f2gppcrd8jc395krqvtrke8 -p cVzJM3Bfd5o2qBfGXpK1BTW5FbH9fNeq5qo5yntPw69TU4CgGXhp
script: 5120c46f6dd397db019f1ac8fbc5fc21f21c440b630c38a2952021c0da796225a586
script-type: TX_WITNESS_V1_TAPROOT
inputindex: 0
sighashtype: 0
hash: cc78103dcaba371a8fdcb0e5aa55c687671d8007990b737cd5653f87579a469d
!!!Sign error:NO_KEY_MATCH
Error: No signature created
```

✓ There is no signature

## 10. Read the block chain

`bitcoin-spv` gets the chain over the P2P network. It first downloads the headers of the blocks, which are only 80 bytes each. When it gets to the blocks of the last two hours, it continues with complete blocks. All of ours are that new.

```
$ bitcoin-spv --regtest -f 0 -i 127.0.0.1:51093 scan
Discover peers...
Connecting to the p2p network...
New headers tip height 0
Downloaded new block with size 212 at height 1 (2026-12-28 02:21:43 UTC, transactions: 1)
Downloaded new block with size 212 at height 2 (2026-12-28 02:21:44 UTC, transactions: 1)
Downloaded new block with size 212 at height 3 (2026-12-28 02:21:44 UTC, transactions: 1)
...
Downloaded new block with size 618 at height 104 (2026-12-28 02:22:18 UTC, transactions: 2)
Downloaded new block with size 294 at height 105 (2026-12-28 02:22:22 UTC, transactions: 2)
Sync completed, at height 105
```

✓ In memory: blocks 1 to 105, in the right order

✓ In memory: the sync ends at Core's height

✓ With a new headers.db: blocks 1 to 105, in the right order

✓ With a new headers.db: the sync ends at Core's height

The headers are in `headers.db` now, so the next run only gets what is new. We mine another block first.

✓ With the headers.db of the last run: blocks 106 to 106, in the right order

✓ With the headers.db of the last run: the sync ends at Core's height

✓ With the headers.db of the last run, and nothing new: no block is downloaded

✓ With the headers.db of the last run, and nothing new: the sync ends at Core's height

`getblock` downloads a single block, by its height or by its hash, and prints it with all its transactions. The hash of the block proves that the node has sent the right one. With a txid, it only prints this transaction:

```
$ bitcoin-spv --regtest -i 127.0.0.1:51093 getblock 104 e2047f6b3a06519d7cf021fe99f5a2705c20b515b4c1a6dda4b37feb90b79267
transaction 1
  txid: e2047f6b3a06519d7cf021fe99f5a2705c20b515b4c1a6dda4b37feb90b79267
  hash with witness: a5f90f44258e5517a6970f434d4a2da7d998a0d0971b98cba46ceca5a23de5d9
  version: 2
  locktime: 0
  size: 689 bytes, 477 vbytes
  input 0: f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4:6, sequence 4294967295
    script: 47304402207442df66d2f33eaeda315b...c77542df31c07aae
  input 1: f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4:10, sequence 4294967295
    script: 160014e2f3e93e71a5e6ed9ae809778e1b9debb33f217c
    witness: 30440220410e1f69cb54f77c9de8df9b...a2f53ce4a443e501
    witness: 035d9818bee396d9538ea0013e67d8a5c15828d3ba276d15ab3a73dd0136d14438
  input 2: f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4:4, sequence 4294967295
    witness: 3044022028e8970c9237d8a40126dab9...55a69e3c9d4ed701
    witness: 03706bf07a2d89edec28b5f05a825801b0f316a985acadbfd13811b114dce77518
  input 3: f05f7ccaba46dc9fd7a10f915e929e843e1ab0f8877fb09e085b767dba7492e4:9, sequence 4294967295
    witness: 915595261de35c55a19440c4901ea75a...b4bdf36e46202960
  output 0: 0.00250000 BTC, TX_WITNESS_V1_TAPROOT
    address: bcrt1p8h9xzp8nvzqxrt8xkxt79nlt7l8pmzlyjardl0zy5rucckhe0dqqktveaw
    script: 51203dca6104f3608061ace6b197e2cfebf7ce1d8be49746dfbc44a0f98c5af97b40
  output 1: 0.00148000 BTC, TX_WITNESS_V1_TAPROOT
    address: bcrt1p4gd8nd2pauc2d6dunxqxxcvvujrv96n0dujulz9l3h2ewguqjrqqqtzx2c
    script: 5120aa1a79b541ef30a6e9bc998063618ce486c2ea6f6f25cf88bf8dd597238090c0
  output 2: 0.00000000 BTC, TX_NULL_DATA
    script: 6a066c6962627463
  raw: 02000000000104e49274ba7d765b089e...4620296000000000
```

✓ The transaction is the same as in Core

✓ All blocks have the same content as in Core, by height and by hash

The client checks the proof of work of every header, and compares the transactions of a block with it. It can't check if a transaction is valid, and it can't know if a node hides something. This client is still experimental. [SECURITY_REVIEW.md](../SECURITY_REVIEW.md) lists what is missing.

## 11. What is not in here

* **Taproot with scripts, and all hash types:** [test/regtest_taproot.py](../test/regtest_taproot.py) tests them with the C functions of libbtc, `bitcointool` doesn't have them.
* **P2WSH and multisig:** libbtc can't sign them completely yet.
* **The wallet of libbtc:** it can only receive. [wallet.md](wallet.md) explains it.
* **Applications in C:** [Transactions](transactions.md) shows how to use the library.

All 52 checks have passed.
