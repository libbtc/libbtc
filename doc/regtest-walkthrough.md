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
$ bitcoin-cli -regtest generatetoaddress 101 bcrt1qalqmxad92uqycr9ltn6gr6l5ku3vv6svq8kxne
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
masterkey: tprv8ZgxMBicQKsPdiH9mX6sRQ2q51LrCyGjx8pyrdfMh5iroXo2sfkGLjFcTcpK3QVqR4yutPdDNQmNZDvUX1aDi9vyN2tju3zs7FuetdGG2wy
```

The path says which key is derived. Wallets agree on `m / type / network / account / change / index`, so that another wallet finds the same coins with the same master key. The network is 1 for all test networks. The `h` marks a hardened step, which is only possible with the private key.

This is the first key for P2WPKH (BIP84):

```
$ bitcointool -c hdderive --regtest -m m/84h/1h/0h/0/0 -p tprv8ZgxMBicQKsPdiH9mX6sRQ2q51LrCyGjx8pyrdfMh5iroXo2sfkGLjFcTcpK3QVqR4yutPdDNQmNZDvUX1aDi9vyN2tju3zs7FuetdGG2wy
ext key: tprv8kfo12pVRvsaHQhVo6K3vzrovPJsMe3tETzoeh2StwefsL2FEeZ5sYEw8nmuGciRQqhgFio94r97xxx6Yv9VVn2GhQ12t3edu8wng1uZd6K
privatekey WIF: cP7ej9LWywciH7Za1D78yS786iSviYkaHQiPQa9wwcxwas8sbSMS
depth: 5
child index: 0
p2pkh address: murooKtGhFpdZvycCc47Rp1ejy7yoAJn38
p2sh-p2wpkh address: 2N2rEqytyMHzx53T5bhUR8EcukWZonEE3gx
p2wpkh address: bcrt1qn4f06x52ynnphlqyy3agd6v4t8a37gm20yglzx
p2tr address: bcrt1p8aef64423tf5x83mkt26r3tun3nq9ef40wgjx3ckm8wxys9xsdlq6us200
pubkey hex: 0262f8f7868c093704f2cca7b0f67861ee567052d2186996075b4ec3a326606570
extended pubkey: tpubDHMq9SrjaJZFAsjHgjyeLQWvVQpoWyEnombawD4kKDT4hpH1s3Ng42roJv8EVr4DXGU31sarx6LaqVWg8aJukDTYzsAM2WKKJL9ttH1qnjQ
```

The tool prints all four types of addresses for each key. An address is a short form of the script that locks the coins. By convention, each type uses keys from its own path:

| Type | Path | The output contains | First address |
| --- | --- | --- | --- |
| p2pkh | `m/44h/1h/0h/0/0` | the hash of the public key | `mr9YSdDe7UvhdEqUFC92CtYQThN4SACJJr` |
| p2sh-p2wpkh | `m/49h/1h/0h/0/0` | the hash of a script, which contains the hash of the public key | `2N1Xs1hNnuYXrnAjREhLAz4Ziv6BNAznTiF` |
| p2wpkh | `m/84h/1h/0h/0/0` | the hash of the public key | `bcrt1qn4f06x52ynnphlqyy3agd6v4t8a37gm20yglzx` |
| p2tr | `m/86h/1h/0h/0/0` | a tweaked public key | `bcrt1p0jdrnk3zmrm67xqar0chp8jerdxl4u487vjhcajyyg3usy7j4wcqgwxk52` |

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
$ bitcoin-cli -regtest deriveaddresses 'wpkh(tpubDC33MtXPndyXFyF9pGmggs2hh8UZnV8T3NWJS75ZSerd31MsEd2qGfz8Lz7RBwD6DztaEobP4qfEi8eZR6caqGpiKfKEBjU8QTpbzstfAsR/0/*)#tjdj2l96' '[0, 2]'
[
  "bcrt1qn4f06x52ynnphlqyy3agd6v4t8a37gm20yglzx",
  "bcrt1qjn0g4yhxz7yttre206ns8vd57x23zjdtwtvhk7",
  "bcrt1qwf06xvssrsrt39a4ayer33ap3ymzmkak948yjh"
]
```

✓ p2wpkh: Core derives the same three addresses as libbtc

✓ p2wpkh: libbtc gets the same from the public key

✓ p2tr: Core derives the same three addresses as libbtc

✓ p2tr: libbtc gets the same from the public key

## 3. The other direction

libbtc can also read the keys of Bitcoin Core. Core tells the path of a new address:

```
$ bitcoin-cli -regtest -rpcwallet=core getaddressinfo bcrt1qxsd80rr8wajm4zlqc935xzyzapkq2jdnudmke7
{
  "address": "bcrt1qxsd80rr8wajm4zlqc935xzyzapkq2jdnudmke7",
  "hdkeypath": "m/84h/1h/0h/0/1"
}
```

With the master key of Core's wallet, libbtc gets to the same address:

```
$ bitcointool -c hdderive --regtest -m m/84h/1h/0h/0/1 -p tprv8ZgxMBicQKsPeZxsJBN6mNBspgHRnBQrCW2MajZLpNDBVMGSShaQMwuq6nqc5kZcSaQ3chtEoFpivmpdUskBZGevMNCJNW6u5BC449XyL2R
ext key: tprv8k7K68msiQ5pPUpdZH4G8Rv6oPdZ6jynr5EqpVjEdm69zdpXghtboXCuHjASF7Gr5TjQ1YRUQTWPTKyuNydnd9XSV7rE855GnQKxEUBL8XC
privatekey WIF: cPzyDQXDgYeoGriDPKjiJGcqpGkYJWbEazWEBijK9GStc6rirCTC
depth: 5
child index: 1
p2pkh address: mkGT8zEfyb8XiAvR8Ci4W5FT8tSxd55vEB
p2sh-p2wpkh address: 2MtLsGiou5WAWCRUTtKQ4XzGvvFDPH18hTV
p2wpkh address: bcrt1qxsd80rr8wajm4zlqc935xzyzapkq2jdnudmke7
p2tr address: bcrt1pvsn0x53yggnqv285zwqxwdcxns0e7d2cm2natk7g4w7uj6x554uszz7ddf
pubkey hex: 02aecaf1e2934c1bd080fad5ffd920299721b9c2560d50e2c47cd49e3f81f3f16b
extended pubkey: tpubDGoMEYp7rmmVGwrRSvirXqaDNR9VG5AhRNqd71mY42tYq85JK6iBz1pmTrtXqYExxHCX6NjDevimCfQ5WRYwopnLJW9N1HUEE2obddjSHY8
```

✓ The address of Core's wallet

Single keys without a master key are exchanged in the wallet import format (WIF). It has a checksum and says for which network the key is.

```
$ bitcointool -c genkey --regtest
privatekey WIF: cTpRqEX5uGgac675ANUTj9tYp4ZShScqdy7ba1v2X4fuHRWLaGHt
privatekey HEX: ba1612ee7d85b03ba6ab029027df43bd5fc99cb6e61d6e4439b71c1fb4ececfa
```

```
$ bitcointool -c pubfrompriv --regtest -p cTpRqEX5uGgac675ANUTj9tYp4ZShScqdy7ba1v2X4fuHRWLaGHt
pubkey: 03ccb37da59b165a379deb1045408d4df7ebfccb5a548bff1b6bb67cb42a4ef3c4
p2pkh address: n3yQukq91xNNLDyppcukcxJpJ551cjcmaP
p2sh-p2wpkh address: 2NDHN51zB44Qx6Eoj8btsrujLHrBjfQNnHS
p2wpkh address: bcrt1q7efue0ak45s65cwrtj5pnsc02p9zhd78n50mwr
p2tr address: bcrt1p37s7ge4a4wp2z2dyrs6cljd6fmlcpmtzy984rfyvg7yk8d7wp5nsldftwj
```

✓ p2pkh: Core reads the key and gets the same address

✓ p2sh-p2wpkh: Core reads the key and gets the same address

✓ p2wpkh: Core reads the key and gets the same address

✓ p2tr: Core reads the key and gets the same address

## 4. Bitcoin Core pays libbtc

Core sends 100,000 satoshis to three addresses of each type, all with one transaction. Then it mines a block.

```
$ bitcoin-cli -regtest -rpcwallet=core sendmany '' '{"mr9YSdDe7UvhdEqUFC92CtYQThN4SACJJr": "0.00100000", "n4TJRoE9Qkcap5t28L9dNam3by3DPPM9wq": "0.00100000", "mivQk96TnXP4JgegFVCNcA6LYwsvfysLrR": "0.00100000", "2N1Xs1hNnuYXrnAjREhLAz4Ziv6BNAznTiF": "0.00100000", "2NF5JMGA5mzyfen7ZMgBY3HTWjGB1eZtc9f": "0.00100000", "2N7w5QQrhKkCw6Jit4Hh3HWodNML6sV3d6B": "0.00100000", "bcrt1qn4f06x52ynnphlqyy3agd6v4t8a37gm20yglzx": "0.00100000", "bcrt1qjn0g4yhxz7yttre206ns8vd57x23zjdtwtvhk7": "0.00100000", "bcrt1qwf06xvssrsrt39a4ayer33ap3ymzmkak948yjh": "0.00100000", "bcrt1p0jdrnk3zmrm67xqar0chp8jerdxl4u487vjhcajyyg3usy7j4wcqgwxk52": "0.00100000", "bcrt1pudyu49c22zen64dzr7c6yktn8maqky8pxaykm5shttayc7x3q5lsytdjes": "0.00100000", "bcrt1p9k4g5ferhcvlf2pth8aemqpwm9mt8qnjmunce0d4ugtytdght66qzq6jfl": "0.00100000"}'
cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e
```

To spend an output, a wallet has to know four things about it: the ID of the transaction, its index in there, the amount, and the script or address. Core can search the outputs that aren't spent yet:

```
$ bitcoin-cli -regtest scantxoutset start '["addr(bcrt1qn4f06x52ynnphlqyy3agd6v4t8a37gm20yglzx)"]'
[
  {
    "txid": "cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e",
    "vout": 1,
    "scriptPubKey": "00149d52fd1a8a24e61bfc04247a86e99559fb1f236a",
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
$ bitcointool -c createtx --regtest --inputs cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e:1 --outputs bcrt1q5awxlwhgzk0vc0cue4zuhnwq9g7yrz5mfnndch:99000
txid: 6f295a09e92a067e643f6cda7bc99329618fbe5d7faca5f1f255375357080ac5
The txid changes with the signature of a P2PKH or P2SH input
unsigned TX: 02000000013ef202479d2b92054568c2...3c418a9b00000000
```

**Sign.** The tool needs the amount and the address of the coin, because they are not in the transaction. `--prevouts` has them for all inputs, in the same order.

```
$ bitcointool -c sign --regtest -x 02000000013ef202479d2b92054568c2...3c418a9b00000000 --prevouts 100000:bcrt1qn4f06x52ynnphlqyy3agd6v4t8a37gm20yglzx -i 0 -p cP7ej9LWywciH7Za1D78yS786iSviYkaHQiPQa9wwcxwas8sbSMS
script: 00149d52fd1a8a24e61bfc04247a86e99559fb1f236a
script-type: TX_WITNESS_V0_PUBKEYHASH
inputindex: 0
sighashtype: 1
hash: bd48258358a2aac8c46062d8e8663ec4272c0c753dd1befa58e19527c77ff81f

Signature created:
signed TX: 020000000001013ef202479d2b920545...2660657000000000
```

**Look at it.** The signature is in the witness now, and the ID is still the same as before:

```
$ bitcointool -c decodetx -x 020000000001013ef202479d2b920545...2660657000000000
txid: 6f295a09e92a067e643f6cda7bc99329618fbe5d7faca5f1f255375357080ac5
version: 2
locktime: 0
input 0 txid: cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e
input 0: index 1, sequence 4294967295, scriptSig 0 bytes, witness 2 items
output 0: 99000 satoshis, TX_WITNESS_V0_PUBKEYHASH
output 0 script: 0014a75c6fbae8159ecc3f1ccd45cbcdc02a3c418a9b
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
$ bitcoin-send-tx --regtest -i 127.0.0.1:54982 02000000013ef202479d2b92054568c2...7a40a15500000000
Start broadcasting transaction: 9c38547b9f6a108f3c6ae199096b7f76733f7b4e8c8c367237f83c8b44627640 with timeout 15 seconds
Trying to connect to nodes...
Successfully connected to peer 1 (127.0.0.1:54982)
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
$ bitcointool -c createtx --regtest --inputs cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e:10,cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e:4,cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e:8,cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e:12 --outputs bcrt1pytu4gyr8hay5e4rrgf223g9mcvngkzmv5fj9p8jcql06y6ltmvdqcamgf6:250000,bcrt1p0t0fcdx9qp7fz70xv0z6mdgkmy66de8msax9qph7q2q4lmpacesqrhhe0n:148000,data:6c6962627463
txid: da0f6a5ec0767d1b84416c947166c63ab2f527c2cacd20bb6e2670a81afdebaf
The txid changes with the signature of a P2PKH or P2SH input
unsigned TX: 02000000043ef202479d2b92054568c2...6262746300000000
```

```
$ bitcointool -c sign --regtest -x 02000000043ef202479d2b92054568c2...6262746300000000 --prevouts 100000:n4TJRoE9Qkcap5t28L9dNam3by3DPPM9wq,100000:2NF5JMGA5mzyfen7ZMgBY3HTWjGB1eZtc9f,100000:bcrt1qjn0g4yhxz7yttre206ns8vd57x23zjdtwtvhk7,100000:bcrt1pudyu49c22zen64dzr7c6yktn8maqky8pxaykm5shttayc7x3q5lsytdjes -i 0 -p cVeCKb19T68MMJQDeLzsdgDDYTcS8sQaxHpCUPPAnPRnB2QQ727q
script: 76a914fb9a0929955cc1da1c2d763eb996266a965328fa88ac
script-type: TX_PUBKEYHASH
inputindex: 0
sighashtype: 1
hash: 37ded9a00feeb35dc5adb1b36656eabd56365abacae3287918a95e5a5a098613

Signature created:
signed TX: 02000000043ef202479d2b92054568c2...6262746300000000
```

```
$ bitcointool -c decodetx -x 020000000001043ef202479d2b920545...24ea480b00000000
txid: b519fff3ded80868243f4153757c759542f8ac43447e02f429d468ce097d3074
version: 2
locktime: 0
input 0 txid: cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e
input 0: index 10, sequence 4294967295, scriptSig 107 bytes, witness 0 items
input 1 txid: cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e
input 1: index 4, sequence 4294967295, scriptSig 23 bytes, witness 2 items
input 2 txid: cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e
input 2: index 8, sequence 4294967295, scriptSig 0 bytes, witness 2 items
input 3 txid: cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e
input 3: index 12, sequence 4294967295, scriptSig 0 bytes, witness 1 items
output 0: 250000 satoshis, TX_WITNESS_V1_TAPROOT
output 0 script: 512022f9541067bf494cd4634254a8a0bbc3268b0b6ca264509e5807dfa26bebdb1a
output 1: 148000 satoshis, TX_WITNESS_V1_TAPROOT
output 1 script: 51207ade9c34c5007c9179e663c5adb516d935a6e4fb874c5006fe02815fec3dc660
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
$ bitcointool -c sign --regtest -x 02000000013ef202479d2b92054568c2...7ef8877d00000000 --prevouts 100000:bcrt1p9k4g5ferhcvlf2pth8aemqpwm9mt8qnjmunce0d4ugtytdght66qzq6jfl -p cNhwPF9RJvDegSiJGYtRtRg4w15Wwf7ok8pBpf3o2Gw44wrNbhh6
script: 51202daa8a2723be19f4a82bb9fb9d802ed976b38272df278cbdb5e21645b5175eb4
script-type: TX_WITNESS_V1_TAPROOT
inputindex: 0
sighashtype: 0
hash: 6d1e3586bb310110abe94fa3b7b62f6e14faa2059325f6b285620c2643d9e015
!!!Sign error:NO_KEY_MATCH
Error: No signature created
```

✓ There is no signature

## 10. Read the block chain

`bitcoin-spv` gets the chain over the P2P network. It first downloads the headers of the blocks, which are only 80 bytes each. When it gets to the blocks of the last two hours, it continues with complete blocks. All of ours are that new.

```
$ bitcoin-spv --regtest -f 0 -i 127.0.0.1:54982 scan
Discover peers...
Connecting to the p2p network...
New headers tip height 0
Downloaded new block with size 212 at height 1 (2026-12-24 01:30:12 UTC, transactions: 1)
Downloaded new block with size 212 at height 2 (2026-12-24 01:30:13 UTC, transactions: 1)
Downloaded new block with size 212 at height 3 (2026-12-24 01:30:13 UTC, transactions: 1)
...
Downloaded new block with size 619 at height 104 (2026-12-24 01:30:42 UTC, transactions: 2)
Downloaded new block with size 294 at height 105 (2026-12-24 01:30:45 UTC, transactions: 2)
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
$ bitcoin-spv --regtest -i 127.0.0.1:54982 getblock 104 b519fff3ded80868243f4153757c759542f8ac43447e02f429d468ce097d3074
transaction 1
  txid: b519fff3ded80868243f4153757c759542f8ac43447e02f429d468ce097d3074
  hash with witness: a581a41322ddc607568750319652b93c71cce340df10a65bc17a6ff9cd2d9fb9
  version: 2
  locktime: 0
  size: 692 bytes, 479 vbytes
  input 0: cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e:10, sequence 4294967295
    script: 483045022100e43b0ea13a5a5acf0553...ab5cc55e3aff0447
  input 1: cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e:4, sequence 4294967295
    script: 160014f68b132cf45e8a39bb0740854f8ced629c8f96f9
    witness: 3045022100af66e3456c1660ffe0750d...515c8f4f7bb2bc01
    witness: 03393d4801d3a3cf9f9df95aed9faaf9da6cbc3e828564f3f3bcbfe19551a4c3d0
  input 2: cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e:8, sequence 4294967295
    witness: 304502210094d6a69e32718793af8fde...be641423d64dca01
    witness: 038c838e45f1d0b4b0ef136653f60ad8b546a8346d33921481430dd9a25b8d6632
  input 3: cc1325725c0ac72426b27852854a2fe1a611a9537ac2684505922b9d4702f23e:12, sequence 4294967295
    witness: 578b2e08b38d9c95b298c498d3734349...de5065cf24ea480b
  output 0: 0.00250000 BTC, TX_WITNESS_V1_TAPROOT
    address: bcrt1pytu4gyr8hay5e4rrgf223g9mcvngkzmv5fj9p8jcql06y6ltmvdqcamgf6
    script: 512022f9541067bf494cd4634254a8a0bbc3268b0b6ca264509e5807dfa26bebdb1a
  output 1: 0.00148000 BTC, TX_WITNESS_V1_TAPROOT
    address: bcrt1p0t0fcdx9qp7fz70xv0z6mdgkmy66de8msax9qph7q2q4lmpacesqrhhe0n
    script: 51207ade9c34c5007c9179e663c5adb516d935a6e4fb874c5006fe02815fec3dc660
  output 2: 0.00000000 BTC, TX_NULL_DATA
    script: 6a066c6962627463
  raw: 020000000001043ef202479d2b920545...24ea480b00000000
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
