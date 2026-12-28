# Command line tools

## bitcointool

The examples assume you are in the `build/` directory.

    ./bitcointool --help
    ./bitcointool -h sign

The first command lists all commands, the second one shows the options of a single command and an example that you can run. With a number, `-h` is the short form of `--sighashtype`.

### Generate a new private key in WIF and hex format

    ./bitcointool -command genkey
    > privatekey WIF: KwmAqzEiP7nJbQi6ofQywSEad4j5b9BXDJvyypQDDLSvrV6wACG8
    > privatekey HEX: 102f1d9d91fa1c8d816ef469e74c1153a6b453d2a991e77fe187e5514a7b18ac

### Get the public key and addresses for a WIF-encoded private key

    ./bitcointool -command pubfrompriv -p KwmAqzEiP7nJbQi6ofQywSEad4j5b9BXDJvyypQDDLSvrV6wACG8
    > pubkey: 023d86ca58e2519cce1729b4d36dfe5a053ad5f4ae6f7ef9360bee4e657f7e41c9
    > p2pkh address: 1N5ZkjyabcZLLHMweJrSkn3qedsPGzAx9m
    > p2sh-p2wpkh address: 38mD71aoxeQ1oGZwkYevVTNdcnFkMprL5p
    > p2wpkh address: bc1quum6t2p3nrzqrupr8jjd73u2995mghqf0w5psc
    > p2tr address: bc1pl523klzlfpkwj8hzl0wgn26nh57rcnuglu2rwefw3ncc9zcn40vs0qllkz

### Get the addresses for a hex-encoded compressed public key

    ./bitcointool -command addrfrompub -pubkey 023d86ca58e2519cce1729b4d36dfe5a053ad5f4ae6f7ef9360bee4e657f7e41c9
    > p2pkh address: 1N5ZkjyabcZLLHMweJrSkn3qedsPGzAx9m
    > p2sh-p2wpkh address: 38mD71aoxeQ1oGZwkYevVTNdcnFkMprL5p
    > p2wpkh (bc1 / bech32) address: bc1quum6t2p3nrzqrupr8jjd73u2995mghqf0w5psc
    > p2tr (bc1p / bech32m) address: bc1pl523klzlfpkwj8hzl0wgn26nh57rcnuglu2rwefw3ncc9zcn40vs0qllkz

### Generate a new BIP32 master key

    ./bitcointool -command hdgenmaster
    > masterkey: xprv9s21ZrQH143K3C5hLMq2Upsh8mf9Z1p5C4QuXJkiodSSihp324YnWpFfRjvP7gqocJKz4oakVwZn5cUgRYTHtNRvGqU5DU2Gn8MPM9jHvfC

### Generate new seed words

    ./bitcointool -command genmnemonic -words 12
    > mnemonic: legal winner thank year wave sausage worth useful legal winner thank yellow

These are the words of BIP39, which most wallets use as the backup of the master key. Without `-words`, there are 24 of them. [Seed words](keys-and-addresses.md#seed-words) explains what to look out for.

### Get the master key of seed words

    ./bitcointool -command hdfrommnemonic -mnemonic "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    > masterkey: xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu

    ./bitcointool -command hdfrommnemonic -mnemonic "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" -passphrase TREZOR
    > masterkey: xprv9s21ZrQH143K3h3fDYiay8mocZ3afhfULfb5GX8kCBdno77K4HiA15Tg23wpbeF1pLfs1c5SPmYHrEpTuuRhxMwvKDwqdKiGJS9XFKzUsAF

* Words of other wallets work too, if they are English: 12, 15, 18, 21 or 24. If a word is wrong, the tool says which one, or that the checksum is wrong.
* **A wrong passphrase isn't an error.** It leads to another master key, and so to an empty wallet.
* The passphrase can only have printable ASCII characters.
* `hdderive` gets the addresses from the master key.
* **Never do this with the words of a real wallet.** Other users of the computer may see the command line, and the shell stores it in its history.

### Print an HD node

    ./bitcointool -command hdprintkey -privkey xprv9s21ZrQH143K3C5hLMq2Upsh8mf9Z1p5C4QuXJkiodSSihp324YnWpFfRjvP7gqocJKz4oakVwZn5cUgRYTHtNRvGqU5DU2Gn8MPM9jHvfC
    > ext key: xprv9s21ZrQH143K3C5hLMq2Upsh8mf9Z1p5C4QuXJkiodSSihp324YnWpFfRjvP7gqocJKz4oakVwZn5cUgRYTHtNRvGqU5DU2Gn8MPM9jHvfC
    > privatekey WIF: KzE5iaj3i472w31Yp4cq2KL9cd4Sw1bLFWaMJAg4AxGpiyXJuvow
    > depth: 0
    > child index: 0
    > p2pkh address: 1Fh1zA8mD6S2LBbCqdViEGuV3oDhggX3k4
    > p2sh-p2wpkh address: 3KLAYnXWUMVces7H69xyoSwrnwMtdh5efd
    > p2wpkh address: bc1q5y3n3kszgzl6yql0qfdnu0uuclw0sdl8jtt97v
    > p2tr address: bc1pav9avzxp68jwwz742asm4hnxgk9srrjttqfe7sutyt40ftfgjhtst79xg2
    > pubkey hex: 0394a83fcfa131afc47a3fcd1d32db399a0ffa7e68844546b2df7ed9f5ebd07b09
    > extended pubkey: xpub661MyMwAqRbcFgAASPN2qxpRgoVdxUXvZHLWKhALMxyRbW9BZbs34ca9H3LrdsKxdMD4o5Fc7eqDg19cRTj3V9dCCeM4R1DRn8DvUq3rMva

### Derive a child key (here the second hardened child at depth 1)

    ./bitcointool -command hdderive -keypath m/1h -privkey xprv9s21ZrQH143K3C5hLMq2Upsh8mf9Z1p5C4QuXJkiodSSihp324YnWpFfRjvP7gqocJKz4oakVwZn5cUgRYTHtNRvGqU5DU2Gn8MPM9jHvfC
    > ext key: xprv9v5qiRbzrbhUzAVBdtfqi1tQx5tiRJ2jpNtAw8bRec8sTivLw55H85SoRTizNdx2JSVL4sNxmjvseASZkwpUopby3iGiJWnVH3Wjg2GkjrD
    > privatekey WIF: KxiecnchpoNFV5XW6z1MDKnhicAkYXsYLJEZajHfuhQg5fzARGSt
    > depth: 1
    > child index: 2147483649
    > p2pkh address: 1DFBGZdcADGTcWwDEgf15RGPqnjmW2gokC
    > p2sh-p2wpkh address: 31sUoT7sFsm3epTjoV6DYn9FNt2VEsAZAF
    > p2wpkh address: bc1qse870z82v6a409gvy72lymm0mgjtzfxy5sr0ws
    > p2tr address: bc1ppn4md7kf4vxxljkxct2w4srh2j0ajx2mf92d3s83q9qscq2f83pqsdwn7m
    > pubkey hex: 0203a85ec401e66a218bf1583112599ee2a1268ebc90d91b7f457c87a50f2b011b
    > extended pubkey: xpub695C7w8tgyFnCeZejvCr59q9W7jCpkkbBbomjX13CwfrLXFVUcPXfsmHGiSfpYds2JuHrXAFEoikMX6725W8VgrVL5x4ojBw9QFAPgtdw1G

### Get the first Taproot address of a wallet (BIP86)

    ./bitcointool -command hdderive -keypath m/86h/0h/0h/0/0 -privkey xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu
    > ext key: xprvA449goEeU9okwCzzZaxiy475EQGQzBkc65su82nXEvcwzfSskb2hAt2WymrjyRL6kpbVTGL3cKtp9herYXSjjQ1j4stsXXiRF7kXkCacK3T
    > privatekey WIF: KyRv5iFPHG7iB5E4CqvMzH3WFJVhbfYK4VY7XAedd9Ys69mEsPLQ
    > depth: 5
    > child index: 0
    > p2pkh address: 1NsJS4DAHLcegD63trZurmkLm23TRAujXd
    > p2sh-p2wpkh address: 39oRj36VbCJdky8wsPCT5FMQNRUUekuoUr
    > p2wpkh address: bc1qalwlmdxd2ggue4290ekzxl9tetg56neexr6amw
    > p2tr address: bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr
    > pubkey hex: 03cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115
    > extended pubkey: xpub6H3W6JmYJXN49h5TfcVjLC3onS6uPeUTTJoVvRC8oG9vsTn2J8LwigLzq5tHbrwAzH9DGo6ThGUdWsqce8dGfwHVBxSbixjDADGGdzF7t2B

This is the example of BIP86. The `p2tr address` is the one to use with this path, the next addresses have the paths `m/86h/0h/0h/0/1`, `m/86h/0h/0h/0/2` and so on.

### Get the descriptor of an account

    ./bitcointool -command hddescriptor -type wpkh -account 0 -privkey xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu
    > descriptor: wpkh([73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)#qf45pmyh

A descriptor says exactly which addresses belong to a wallet, see [Descriptors](descriptors.md). This one is the first account of BIP84, with the receiving addresses (`0`) and the change addresses (`1`).

* `-type` is `pkh` (BIP44), `sh-wpkh` (BIP49), `wpkh` (BIP84) or `tr` (BIP86, Taproot). Without it, the type is `wpkh`.
* `-privkey` has to be the master key. The tool refuses a key that was derived from one, because no other wallet would find the coins.
* The result only has the public key of the account. Bitcoin Core can import it (`importdescriptors`) and watch the coins, but not spend them. **Whoever has it sees all addresses of the account.**

### Check a descriptor

    ./bitcointool -command descriptorinfo -descriptor "wpkh([73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)"
    > descriptor: wpkh([73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)#qf45pmyh
    > private keys: no
    > addresses: for receiving and for change, one for each index
    > missing checksum: #qf45pmyh (at the end of your text)

* If the checksum (`#...`) is missing, the tool shows it. **It can't know if the rest is right**, so compare the text with its source before you add the checksum.
* If there is a mistake, the tool prints an error and the place, and the exit code is 1.
* The first line never has a private key. If there is one in your text, you get the public key instead.

### Get the addresses of a descriptor

    ./bitcointool -command descriptoraddresses -range 0-1 -descriptor "wpkh([73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)#qf45pmyh"
    > receiving 0: bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
    > receiving 1: bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g
    > change 0: bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el
    > change 1: bc1qggnasd834t54yulsep6fta8lpjekv4zj6gv5rf

* The descriptor needs its checksum. Without a valid one, there are no addresses.
* `-range` has the first and the last index. Without it, you get the first five.

### Create a transaction

    ./bitcointool -command createtx -inputs 201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201:0 -outputs bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4:99000
    > txid: 4029189548de2a58a17ca63c1989eee76539580e73614583b562883b0771646d
    > The txid changes with the signature of a P2PKH or P2SH input
    > unsigned TX: 02000000010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f200000000000ffffffff01b882010000000000160014751e76e8199196d454941c45d1b3a323f1433bd600000000

* `-inputs` has the ID and the index of every output to spend: `txid:index,txid:index`.
* `-outputs` has the addresses and the amounts in satoshis: `address:amount,address:amount`. `data:hex` adds an `OP_RETURN` output with up to 80 bytes.
* **What the outputs don't use is the fee.** The tool doesn't know the amounts of the inputs, so it can't warn you if you forget the change.

### Show a transaction

    ./bitcointool -command decodetx -txhex 02000000010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f200000000000ffffffff01b882010000000000160014751e76e8199196d454941c45d1b3a323f1433bd600000000
    > txid: 4029189548de2a58a17ca63c1989eee76539580e73614583b562883b0771646d
    > version: 2
    > locktime: 0
    > input 0 txid: 201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201
    > input 0: index 0, sequence 4294967295, scriptSig 0 bytes, witness 0 items
    > output 0: 99000 satoshis, TX_WITNESS_V0_PUBKEYHASH
    > output 0 script: 0014751e76e8199196d454941c45d1b3a323f1433bd6

### Sign an input of a transaction

    ./bitcointool -command sign -txhex 02000000010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f200000000000fdffffff01b882010000000000160014751e76e8199196d454941c45d1b3a323f1433bd600000000 -prevouts 100000:5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c -privkey KyRv5iFPHG7iB5E4CqvMzH3WFJVhbfYK4VY7XAedd9Ys69mEsPLQ
    > script: 5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c
    > script-type: TX_WITNESS_V1_TAPROOT
    > inputindex: 0
    > sighashtype: 0
    > hash: e9bab95b3012e4e2fd7482054d96eb4c3e303332b5399cfc57cc8687c190528d
    >
    > Signature created:
    > signature Schnorr: 8eb218e5e350088734da4b28537d2237570d9124413700a371ed736527d1931b9a1bca47ce36d708afc275775d305c4d8565f1ee384bda4b8a361566b841c423
    > signed TX: 020000000001010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f200000000000fdffffff01b882010000000000160014751e76e8199196d454941c45d1b3a323f1433bd601408eb218e5e350088734da4b28537d2237570d9124413700a371ed736527d1931b9a1bca47ce36d708afc275775d305c4d8565f1ee384bda4b8a361566b841c42300000000

This spends an output of the Taproot address above. It also works for P2PKH, P2WPKH and P2SH-P2WPKH.

* `-prevouts` has the amount in satoshis and the script of **every** output that the transaction spends, in the order of the inputs: `amount:script,amount:script`. Instead of a script, you can use its address. A Taproot signature commits to all of them.
* The command signs one input, the first one or the one of `-inputindex`. For the next one, use the signed transaction as the new `-txhex`.
* Without `-privkey`, it only prints the hash. The hash has the byte order of Bitcoin Core, which is the reverse of the one in the BIPs.
* A Taproot signature contains random data, so it is different each time.
* An output with scripts can't be spent this way, because the tool can't know them. Applications can do it, see [taproot.md](taproot.md#scripts).
* **Other users of the computer may see a private key on the command line**, and the shell stores it in its history. Don't do this with keys that matter.

### Sign a message

    ./bitcointool -command signmessage -message "Trust no one" -privkey KwmAqzEiP7nJbQi6ofQywSEad4j5b9BXDJvyypQDDLSvrV6wACG8
    > address: 1N5ZkjyabcZLLHMweJrSkn3qedsPGzAx9m
    > signature: H4Zymw4ac7KqQbI7qbwj5bP91LaOdv02RprTmPVHOD19epMUs5AEvw+NUQpa8nm6iBxMiAREx5O6iFzeTYDlWic=

This is the same signature that `signmessagewithprivkey` of Bitcoin Core creates. It belongs to the P2PKH address of the key (`1...`), because this format doesn't exist for other types of addresses. [Sign a message](keys-and-addresses.md#sign-a-message) explains what a signature proves, and what it doesn't.

### Verify a signed message

    ./bitcointool -command verifymessage -address 1N5ZkjyabcZLLHMweJrSkn3qedsPGzAx9m -signature H4Zymw4ac7KqQbI7qbwj5bP91LaOdv02RprTmPVHOD19epMUs5AEvw+NUQpa8nm6iBxMiAREx5O6iFzeTYDlWic= -message "Trust no one"
    > The signature is valid

* The result is the same as that of `verifymessage` in Bitcoin Core. If the signature isn't valid, the tool prints an error and the exit code is 1.
* The message has to be exactly the same, including spaces and line breaks. On Windows, the command line can change characters that aren't ASCII, so another program would sign different bytes.

Add `--testnet` or `--regtest` to any command to use that network.

## bitcoin-send-tx

Needs a build with `WITH_NET`. This tool broadcasts a raw transaction to peers, which it gets from a DNS seed or from a list of IP:port pairs you specify. It connects to up to six peers, sends the transaction to two of them and listens on the others to check whether the transaction gets relayed back. The exit code is 1 if no peer has requested the transaction.

### Send a raw transaction to random peers on mainnet

    ./bitcoin-send-tx <txhex>

### Send a raw transaction to random peers on testnet and show debug output

    ./bitcoin-send-tx -d -t <txhex>

### Send a raw transaction to specific peers on mainnet, with debug output and a 5-second timeout

    ./bitcoin-send-tx -d -s 5 -i 192.168.1.110:8333,127.0.0.1:8333 <txhex>

## bitcoin-spv

Needs a build with `WITH_NET`. A simple SPV client that syncs block headers from the P2P network.

### Sync to the chain tip, store the headers in headers.db and quit

    ./bitcoin-spv scan

### Sync with debug output, keep the headers in memory only and keep waiting for new blocks

    ./bitcoin-spv -d -f 0 -c scan

### Download a single block, and print it with all its transactions

    ./bitcoin-spv getblock 170
    ./bitcoin-spv getblock 00000000d1145790a8694403d4063f323d499e655c83426834d4ce2f8dd4a2ee

Only one of its transactions, with its raw data:

    ./bitcoin-spv getblock 170 f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16

A hash is enough to get the block directly. So is a height up to the last checkpoint (967,680) on mainnet. A later height needs the headers: the first time, downloading them to `headers.db` takes a few minutes. Only the result goes to stdout, the progress and errors go to stderr. The transaction has to be in this block, the P2P network can't search for it.
