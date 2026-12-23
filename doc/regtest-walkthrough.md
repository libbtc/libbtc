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
$ bitcoin-cli -regtest generatetoaddress 101 bcrt1qnt3ll6n3wdtjjylr785t6n20vfcwrurmavmd3l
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
masterkey: tprv8ZgxMBicQKsPd4inSidD6Lcyjd9GXcYBETzqvbmYzuai3ynvpecZfhq153iojnaHDN5PMe8rgyvHwS112M58adiEKSGPiuZbm8EFaEuufHr
```

The path says which key is derived. Wallets agree on `m / type / network / account / change / index`, so that another wallet finds the same coins with the same master key. The network is 1 for all test networks. The `h` marks a hardened step, which is only possible with the private key.

This is the first key for P2WPKH (BIP84):

```
$ bitcointool -c hdderive --regtest -m m/84h/1h/0h/0/0 -p tprv8ZgxMBicQKsPd4inSidD6Lcyjd9GXcYBETzqvbmYzuai3ynvpecZfhq153iojnaHDN5PMe8rgyvHwS112M58adiEKSGPiuZbm8EFaEuufHr
ext key: tprv8jXnGe5uU4YmRebr3PyHw2rZ1Y2v3YvS4SUTaXZ8axkUNuHyU9gXsoDmKZA75Kw7m7vgnyWN3PFiZsAWYQEkXF8T18JDQSZhqpaAwFzQFj1
privatekey WIF: cTrYPWVc8MdQbEXAC55d8eL2gWkR3yKJkHWtkxXKYCC1dyuiHBHQ
depth: 5
child index: 0
p2pkh address: mkpYP9RiCR3kKy2cNtyBtuVcXHUzwhV6Na
p2sh-p2wpkh address: 2NC6vE9Ch4FGjsPLkBjv2CjoFg7VZ7rmhk8
p2wpkh address: bcrt1q8gkz0surf7qy94enzwjaszgx6ekdlyufuzejkk
p2tr address: bcrt1p9ztyq7qd9pd237wrzh76mccywxlpdx9um3z5frfqzvf8xlzn2d2sy2t4m7
pubkey hex: 03a85f026d3980222a111a4eef4e3a1ece65d231361a94906196b25a5e30a3e61e
extended pubkey: tpubDGDpR489cSESK7ddw3dtLSWfaZYrCt7Ldk5Es3bS1EYsDPYk6YW84HqdVhuTwNko45wuvX7b61ihEYS2tpFzbkWY8EsAikBeC63GxNj3su4
```

The tool prints all four types of addresses for each key. An address is a short form of the script that locks the coins. By convention, each type uses keys from its own path:

| Type | Path | The output contains | First address |
| --- | --- | --- | --- |
| p2pkh | `m/44h/1h/0h/0/0` | the hash of the public key | `mg8kyZc3VyudFBGVT2aDScPATMUQ8qvzuk` |
| p2sh-p2wpkh | `m/49h/1h/0h/0/0` | the hash of a script, which contains the hash of the public key | `2N1y2P1DpxZqrrwnytSwGqvXHEd5v2wDV29` |
| p2wpkh | `m/84h/1h/0h/0/0` | the hash of the public key | `bcrt1q8gkz0surf7qy94enzwjaszgx6ekdlyufuzejkk` |
| p2tr | `m/86h/1h/0h/0/0` | a tweaked public key | `bcrt1pmunfnr83wdfrz8mvrekdjpk3t63pa3rj0lkm7tjnxprm6g2jpwhs50ffvk` |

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
$ bitcoin-cli -regtest deriveaddresses 'wpkh(tpubDCymfMmWxskhzj1ch1TYFiepTPR2SMxg7ChurhiXHvZBQfdpRWQAKYzR6GtioyAaVgcy6Vi8ymVz2UiyKpuL9GgYirCh49YJ6KEZRKuQdnj/0/*)#vsv97mhg' '[0, 2]'
[
  "bcrt1q8gkz0surf7qy94enzwjaszgx6ekdlyufuzejkk",
  "bcrt1q6jvr9udewzr7fjc444jrymcwfsp72xrrgcdk0m",
  "bcrt1qv8zwjr7ttv3232ytunjeu6lnxnr4753vdl4nsc"
]
```

✓ p2wpkh: Core derives the same three addresses as libbtc

✓ p2wpkh: libbtc gets the same from the public key

✓ p2tr: Core derives the same three addresses as libbtc

✓ p2tr: libbtc gets the same from the public key

## 3. The other direction

libbtc can also read the keys of Bitcoin Core. Core tells the path of a new address:

```
$ bitcoin-cli -regtest -rpcwallet=core getaddressinfo bcrt1qzpfknm5zvqfzjjsapqpnv2vc59q6ykfrakyqax
{
  "address": "bcrt1qzpfknm5zvqfzjjsapqpnv2vc59q6ykfrakyqax",
  "hdkeypath": "m/84h/1h/0h/0/1"
}
```

With the master key of Core's wallet, libbtc gets to the same address:

```
$ bitcointool -c hdderive --regtest -m m/84h/1h/0h/0/1 -p tprv8ZgxMBicQKsPeekcyLVMb5mU9DH7rBp6Yuvv5UyukTa9f8jHFqstyP69THR51jXb3mK5mTSvEM7NvFaeNHdwbF6FtbyWfQNEUCHbeJKkQBV
ext key: tprv8jyvjjMukt7NEWe5r77vLnRBCSeaKoAVeC47mNm3K8wVh5SiBGQ6Mugh3FUXXFBESLNcEKV4iW61USk9azAL3usSL3jBuh7iPp8867WqhW1
privatekey WIF: cTNnuMkLEumcc3jpVJiDW5KNgjCeHjeYH6Uso4epfpgZu7vKCxzv
depth: 5
child index: 1
p2pkh address: mh1H2pFNGoACmAf6fCWTQHXJnzdQRy72sp
p2sh-p2wpkh address: 2N2PkkSS9uKDxKJ4cvejHmPDYDjVp17BKf9
p2wpkh address: bcrt1qzpfknm5zvqfzjjsapqpnv2vc59q6ykfrakyqax
p2tr address: bcrt1pv4zcdqr7whl86e9a3xelsn0f2s82mfga4d6jq8ysqgu2uaxrptrq3h0an8
pubkey hex: 03066391154f9102c2aa66024ab3021b30749cf9aaf3b2658ae73e0d7969d934e3
extended pubkey: tpubDGfxt9Q9uFo37yfsjknWkC5HmUAWV8MQDVeu3toLjQjtXZhUofDgYQJZDP6qR6sgJ9A9EB3aijMhkCVSqrJScPwiJW7qipBetzTxhSKKmyR
```

✓ The address of Core's wallet

Single keys without a master key are exchanged in the wallet import format (WIF). It has a checksum and says for which network the key is.

```
$ bitcointool -c genkey --regtest
privatekey WIF: cTwgNhAWrGTg1A3NWSwBojkhaawt8mQ2X7zwwnpnWJA3ibA4jLww
privatekey HEX: bdd0f788647302957d6b90e8f30049dd923a8fdecaa7ac6ccca899a3ad64db27
```

```
$ bitcointool -c pubfrompriv --regtest -p cTwgNhAWrGTg1A3NWSwBojkhaawt8mQ2X7zwwnpnWJA3ibA4jLww
pubkey: 039a81834ca7eb9be92ece463c1a2788f8416927fe6575fc50c258a22c5bf77d5a
p2pkh address: mmzpePUo14cm29cpF284H8NuUSzeTaw7jq
p2sh-p2wpkh address: 2MxaXvWbtydkAPb9soBaXyCE1KwDonMLLMD
p2wpkh address: bcrt1qgutqgfu42rmxrsrhq773vvfcwnrdx2tgmd4urw
p2tr address: bcrt1p8lce2f6luyarnuv67fhffx200ec22ujl36up8ec6q7zxq4txg2ksezak3z
```

✓ p2pkh: Core reads the key and gets the same address

✓ p2sh-p2wpkh: Core reads the key and gets the same address

✓ p2wpkh: Core reads the key and gets the same address

✓ p2tr: Core reads the key and gets the same address

## 4. Bitcoin Core pays libbtc

Core sends 100,000 satoshis to three addresses of each type, all with one transaction. Then it mines a block.

```
$ bitcoin-cli -regtest -rpcwallet=core sendmany '' '{"mg8kyZc3VyudFBGVT2aDScPATMUQ8qvzuk": "0.00100000", "miMtuV4B6PoJNo6ojE2YxwnGxxAKSwvWvY": "0.00100000", "mpZMnkt9FysSrDMCRfQq8FKwhuoj35Yq4V": "0.00100000", "2N1y2P1DpxZqrrwnytSwGqvXHEd5v2wDV29": "0.00100000", "2MynyCuX2DLYSBkyBBGSN2uhh3JH3gJ4z7d": "0.00100000", "2N1xameAhLPugEwFypgkpbXLL9bfuACQB5M": "0.00100000", "bcrt1q8gkz0surf7qy94enzwjaszgx6ekdlyufuzejkk": "0.00100000", "bcrt1q6jvr9udewzr7fjc444jrymcwfsp72xrrgcdk0m": "0.00100000", "bcrt1qv8zwjr7ttv3232ytunjeu6lnxnr4753vdl4nsc": "0.00100000", "bcrt1pmunfnr83wdfrz8mvrekdjpk3t63pa3rj0lkm7tjnxprm6g2jpwhs50ffvk": "0.00100000", "bcrt1phvjmd5ghdwmgcc49nppwdmlrnw6prsfnxuggk69katglsh9rsezqxchaux": "0.00100000", "bcrt1pq4r4p8vd20xmvh7ta4dpsmfhwdnvv5yew5vgh6s99z7ceqcvqufqzfvxt8": "0.00100000"}'
99d2037b24d562eda5505ba0789f6fe2b4bf2c7dd6bef74c83bfec9cc7554ffe
```

To spend an output, a wallet has to know four things about it: the ID of the transaction, its index in there, the amount, and the script or address. Core can search the outputs that aren't spent yet:

```
$ bitcoin-cli -regtest scantxoutset start '["addr(bcrt1q8gkz0surf7qy94enzwjaszgx6ekdlyufuzejkk)"]'
[
  {
    "txid": "99d2037b24d562eda5505ba0789f6fe2b4bf2c7dd6bef74c83bfec9cc7554ffe",
    "vout": 12,
    "scriptPubKey": "00143a2c27c3834f8042d73313a5d80906d66cdf9389",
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
$ bitcointool -c createtx --regtest --inputs 99d2037b24d562eda5505ba0789f6fe2b4bf2c7dd6bef74c83bfec9cc7554ffe:12 --outputs bcrt1qurwl0kde38s4cwtlc6fkv7u04xw5wt8jgpjv0t:99000
txid: 22c32368eda94cbc888b9197c1aed37ce3ac8ab4286056cfc28faa2a7bbc4781
The txid changes with the signature of a P2PKH or P2SH input
unsigned TX: 0200000001fe4f55c79cecbf834cf7be...9d472cf200000000
```

**Sign.** The tool needs the amount and the address of the coin, because they are not in the transaction. `--prevouts` has them for all inputs, in the same order.

```
$ bitcointool -c sign --regtest -x 0200000001fe4f55c79cecbf834cf7be...9d472cf200000000 --prevouts 100000:bcrt1q8gkz0surf7qy94enzwjaszgx6ekdlyufuzejkk -i 0 -p cTrYPWVc8MdQbEXAC55d8eL2gWkR3yKJkHWtkxXKYCC1dyuiHBHQ
script: 00143a2c27c3834f8042d73313a5d80906d66cdf9389
script-type: TX_WITNESS_V0_PUBKEYHASH
inputindex: 0
sighashtype: 1
hash: 29aa0f4b6b06196148980005bbedd24dc351fdcef37e5b5f9eb23f845a58d3bc

Signature created:
signed TX: 02000000000101fe4f55c79cecbf834c...30a3e61e00000000
```

**Look at it.** The signature is in the witness now, and the ID is still the same as before:

```
$ bitcointool -c decodetx -x 02000000000101fe4f55c79cecbf834c...30a3e61e00000000
txid: 22c32368eda94cbc888b9197c1aed37ce3ac8ab4286056cfc28faa2a7bbc4781
version: 2
locktime: 0
input 0 txid: 99d2037b24d562eda5505ba0789f6fe2b4bf2c7dd6bef74c83bfec9cc7554ffe
input 0: index 12, sequence 4294967295, scriptSig 0 bytes, witness 2 items
output 0: 99000 satoshis, TX_WITNESS_V0_PUBKEYHASH
output 0 script: 0014e0ddf7d9b989e15c397fc693667b8fa99d472cf2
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
| p2pkh | ECDSA, in the scriptSig | not the amount of the coin | 189 | 189 | 1000 |
| p2sh-p2wpkh | ECDSA, in the witness | the amount of this coin | 214 | 133 | 1000 |
| p2wpkh | ECDSA, in the witness | the amount of this coin | 191 | 110 | 1000 |
| p2tr | Schnorr, in the witness | the amounts and scripts of all coins | 150 | 99 | 1000 |

✓ Core accepts all four, and the fees are as planned

Miners are paid by virtual size, where a byte in the witness only counts as a quarter. This is why the newer types are cheaper, even though the transactions aren't much smaller.

## 6. Send them over the P2P network

Bitcoin nodes don't push transactions to each other. A node announces the ID (`inv`), the other one asks for it if it doesn't have it yet (`getdata`), and only then the transaction is sent (`tx`). `bitcoin-send-tx` does this with libbtc's own network code. On the main network, it finds nodes by itself, here it gets the address of ours:

```
$ bitcoin-send-tx --regtest -i 127.0.0.1:52163 0200000001fe4f55c79cecbf834cf7be...8048663200000000
Start broadcasting transaction: a555109ec68239e648a08910c8843ff29cfac92f4dc7d8c4038409504ab2403d with timeout 15 seconds
Trying to connect to nodes...
Successfully connected to peer 1 (127.0.0.1:52163)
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
$ bitcointool -c createtx --regtest --inputs 99d2037b24d562eda5505ba0789f6fe2b4bf2c7dd6bef74c83bfec9cc7554ffe:11,99d2037b24d562eda5505ba0789f6fe2b4bf2c7dd6bef74c83bfec9cc7554ffe:7,99d2037b24d562eda5505ba0789f6fe2b4bf2c7dd6bef74c83bfec9cc7554ffe:10,99d2037b24d562eda5505ba0789f6fe2b4bf2c7dd6bef74c83bfec9cc7554ffe:8 --outputs bcrt1pv7y2dtqhfpq08sl7ekq33zkn8jk3cpuplqpjp2ll3tx223ax9tns736zqt:250000,bcrt1pkq3zznsac6uqk3tfykmxjl2tu989ka6sj67kpd3ztt793zmeljssr3sp74:148000,data:6c6962627463
txid: 58ebfc15448ed68066cfcfbe90c57f4ed0ec3668ad132479f048ae9fe7f86d22
The txid changes with the signature of a P2PKH or P2SH input
unsigned TX: 0200000004fe4f55c79cecbf834cf7be...6262746300000000
```

```
$ bitcointool -c sign --regtest -x 0200000004fe4f55c79cecbf834cf7be...6262746300000000 --prevouts 100000:miMtuV4B6PoJNo6ojE2YxwnGxxAKSwvWvY,100000:2MynyCuX2DLYSBkyBBGSN2uhh3JH3gJ4z7d,100000:bcrt1q6jvr9udewzr7fjc444jrymcwfsp72xrrgcdk0m,100000:bcrt1phvjmd5ghdwmgcc49nppwdmlrnw6prsfnxuggk69katglsh9rsezqxchaux -i 0 -p cVnzvfrpeKme6kMgz21tTU9rZNWHCaTW8jK22kp968iJqPkSgJDP
script: 76a9141f31cdf9c6879c210ed58f9ab1585383dcd0d43c88ac
script-type: TX_PUBKEYHASH
inputindex: 0
sighashtype: 1
hash: 129f896c29d6e65a5b479568f033b87d3f611b86ebc1bf135221d7fd06b8c013

Signature created:
signed TX: 0200000004fe4f55c79cecbf834cf7be...6262746300000000
```

```
$ bitcointool -c decodetx -x 02000000000104fe4f55c79cecbf834c...8a6b659200000000
txid: c1da907e0beaecbef61161818224f41129fbefae54de3ee6dd133566efafc959
version: 2
locktime: 0
input 0 txid: 99d2037b24d562eda5505ba0789f6fe2b4bf2c7dd6bef74c83bfec9cc7554ffe
input 0: index 11, sequence 4294967295, scriptSig 106 bytes, witness 0 items
input 1 txid: 99d2037b24d562eda5505ba0789f6fe2b4bf2c7dd6bef74c83bfec9cc7554ffe
input 1: index 7, sequence 4294967295, scriptSig 23 bytes, witness 2 items
input 2 txid: 99d2037b24d562eda5505ba0789f6fe2b4bf2c7dd6bef74c83bfec9cc7554ffe
input 2: index 10, sequence 4294967295, scriptSig 0 bytes, witness 2 items
input 3 txid: 99d2037b24d562eda5505ba0789f6fe2b4bf2c7dd6bef74c83bfec9cc7554ffe
input 3: index 8, sequence 4294967295, scriptSig 0 bytes, witness 1 items
output 0: 250000 satoshis, TX_WITNESS_V1_TAPROOT
output 0 script: 51206788a6ac174840f3c3fecd81188ad33cad1c0781f80320abff8acca547a62ae7
output 1: 148000 satoshis, TX_WITNESS_V1_TAPROOT
output 1 script: 5120b022214e1dc6b80b456925b6697d4be14e5b775096bd60b6225afc588b79fca1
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
$ bitcointool -c sign --regtest -x 0200000001fe4f55c79cecbf834cf7be...c01c8e5800000000 --prevouts 100000:bcrt1pq4r4p8vd20xmvh7ta4dpsmfhwdnvv5yew5vgh6s99z7ceqcvqufqzfvxt8 -p cPkFU5rFCjc7kCtNDMn55GeVNo1wpoK62SKqqd8jLNyUuWzqrEfC
script: 51200547509d8d53cdb65fcbed5a186d377366c6509975188bea0528bd8c830c0712
script-type: TX_WITNESS_V1_TAPROOT
inputindex: 0
sighashtype: 0
hash: 3a313b24dc0e311f284d176ed92ab86bd5e63b8740456276590888c632618d59
!!!Sign error:NO_KEY_MATCH
Error: No signature created
```

✓ There is no signature

## 10. Read the block chain

`bitcoin-spv` gets the chain over the P2P network. It first downloads the headers of the blocks, which are only 80 bytes each. When it gets to the blocks of the last two hours, it continues with complete blocks. All of ours are that new.

```
$ bitcoin-spv --regtest -f 0 -i 127.0.0.1:52163 scan
Discover peers...
Connecting to the p2p network...
New headers tip height 0
Downloaded new block with size 212 at height 1 (2026-12-23 23:10:40 UTC, transactions: 1)
Downloaded new block with size 212 at height 2 (2026-12-23 23:10:41 UTC, transactions: 1)
Downloaded new block with size 212 at height 3 (2026-12-23 23:10:41 UTC, transactions: 1)
...
Downloaded new block with size 618 at height 104 (2026-12-23 23:11:08 UTC, transactions: 2)
Downloaded new block with size 294 at height 105 (2026-12-23 23:11:11 UTC, transactions: 2)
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

The client checks the proof of work of every header, and compares the transactions of a block with it. It can't check if a transaction is valid, and it can't know if a node hides something. This client is still experimental. [SECURITY_REVIEW.md](../SECURITY_REVIEW.md) lists what is missing.

## 11. What is not in here

* **Taproot with scripts, and all hash types:** [test/regtest_taproot.py](../test/regtest_taproot.py) tests them with the C functions of libbtc, `bitcointool` doesn't have them.
* **P2WSH and multisig:** libbtc can't sign them completely yet.
* **The wallet of libbtc:** it is experimental and doesn't work yet.
* **Applications in C:** [doc/architecture.md](architecture.md) shows how to use the library.

All 50 checks have passed.
