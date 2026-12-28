# Testing

```
cd build
ctest --output-on-failure
```

`ctest` runs the unit tests (`./tests`, and `./tests_net` and `./tests_wallet` if these parts are built) and, if Python 3 is available, the CLI tests (`tooltests.py`, `net/test/tooltests_net.py` for the tools of `btc_net`, and `tooltests_wallet.py` for `bitcoin-wallet`). With `WITH_EXAMPLES`, it also compares the output of the [examples](getting-started.md#examples) with the expected one. With `WITH_BENCH` and `WITH_FUZZ` it runs every benchmark once and all inputs of the fuzz targets. The tests don't need internet access, the network tests use a local peer.

## Test vectors for Taproot

The unit tests use the official vectors for all parts of Taproot that libbtc has:

| Source | Tested |
|---|---|
| BIP340 | All 19 signatures. The 4 with a message that isn't 32 bytes long only test the libsecp256k1 in libbtc, because Bitcoin signs hashes |
| BIP341 | Output keys, addresses, script trees, control blocks, signature hashes, and the complete signed transaction, byte for byte |
| BIP86, BIP386, BIP387 | Keys, addresses and output scripts |
| BIP371, BIP373 | Keys, script trees and signatures in the PSBTs. libbtc can't read PSBTs, so `make_taproot_vectors.py` takes them apart |
| Bitcoin Core | `script_assets_test.json`: 2,230 valid and invalid spends of Taproot outputs, and 771 spends of other outputs, which must not be taken for Taproot |
| Bitcoin Core | 3 spends from the main network, the hashes of script trees, descriptors, addresses and private keys from the other tests |

BIP342 has no vectors of its own, but many of the spends of Bitcoin Core use its rules.

All spends of `script_assets_test.json` together are 6.7 MB of C code. The repository only has the smallest ones of each kind (237 spends, without two kinds that are too large), and CI also runs the tests with all of them. CI keeps the generated file in a cache, and only downloads the vectors again if the script has changed or the cache is gone. To do that yourself:

```
python3 test/make_taproot_vectors.py --all all_vectors.h
cmake -S . -B build -DTAPROOT_VECTORS=all_vectors.h
```

`make_taproot_vectors.py` also writes `test/taproot_vectors.h`. It downloads the vectors from fixed versions of the BIPs and of Bitcoin Core, and checks their SHA256.

What these tests can't check:

* **The result of a script.** libbtc has no script interpreter, [Bitcoin Core](#transactions-with-bitcoin-core) has to help there. The tests check that a script belongs to the output, and each signature in it. If a spend is only invalid because of another rule of the script, they don't notice it.
* **Signatures with an annex**, which libbtc doesn't support. The tests only check that the script belongs to the output.
* **Spends with the rules of Taproot switched off.** `make_taproot_vectors.py` leaves them out, because they are always valid.
* **MuSig2 and Miniscript**, which libbtc doesn't have.

## Test vectors for seed words

`test/make_bip39_vectors.py` writes the word list of the library (`src/bip39_words.h`) and the vectors for the unit tests (`test/bip39_vectors.h`). It downloads both from fixed versions, and checks their SHA256.

The 24 official vectors of BIP39 have gaps: there are only 12, 18 and 24 words, and the passphrase is always the same one. The script calculates 28 more vectors with the hash functions of Python, for all lengths, without a passphrase and with all printable characters. `tooltests.py` does the same with random words. The unit tests also calculate the SHA256 of all 2,048 words, as the functions of the library return them, and try every word at every position of a mnemonic.

Bitcoin Core doesn't know BIP39, so it can't be used for a comparison. The reference implementation of BIP39, [python-mnemonic](https://github.com/trezor/python-mnemonic), can. It got the same words and master keys for 100,000 random cases. That was done once by hand and isn't part of the tests, because it needs another package.

## Test vectors for descriptors

`test/make_descriptor_vectors.py` writes `test/descriptor_vectors.h`, with the vectors of BIP380 to BIP383, BIP385 to BIP387 and BIP389, and those of Bitcoin Core. It downloads them from fixed versions, and checks their SHA256. There are 145 valid descriptors, 10 with two paths, 96 with the text after the hardened steps are calculated, and 141 invalid ones. 17 more are valid, but libbtc refuses them because of its [limits](descriptors.md#what-is-supported), or because of an uncompressed private key.

The script counts what it leaves out: descriptors with expressions that libbtc doesn't have, such as Miniscript. `tooltests.py` uses the same vectors for `bitcointool`, and calculates the checksums again with Python.

The vectors have few long scripts and trees. So the unit tests also build all kinds of nesting, all numbers of keys and signatures, and trees up to the limit. For everything else, there is the comparison with random descriptors in the next section.

## Transactions with Bitcoin Core

libbtc doesn't execute scripts, so its own tests can't prove that a transaction is valid. `regtest_taproot.py` starts a private test network (`regtest`) of [Bitcoin Core](https://bitcoincore.org/en/download/) for that. The node has to accept and mine 29 transactions made with libbtc: with the key and with scripts, with all hash types, and one with P2TR, P2WPKH, P2SH-P2WPKH and P2PKH inputs together. It has to refuse 10 wrong ones.

```
BITCOIND=bitcoin-32.1/bin/bitcoind python3 test/regtest_taproot.py build
BITCOIND=bitcoin-32.1/bin/bitcoind python3 test/regtest_builder.py build
BITCOIND=bitcoin-32.1/bin/bitcoind python3 test/regtest_message.py build
BITCOIND=bitcoin-32.1/bin/bitcoind python3 test/regtest_descriptor.py build
BITCOIND=bitcoin-32.1/bin/bitcoind python3 apps/spv-wallet/test/regtest_wallet.py build
```

`regtest_builder.py` does the same with 84 transactions of the transaction builder, 60 of them random. The node also has to calculate the same fee, a size that isn't larger than the one of the builder, and the same dust limits.

`regtest_message.py` compares [signed messages](keys-and-addresses.md#sign-a-message) and uses `bitcointool` for it. libbtc and Bitcoin Core have to create the same signatures for random keys and messages. For 1,800 more signatures, most of them damaged, both have to give the same answer. Among them are all values of the first byte, and signatures of uncompressed keys.

`regtest_descriptor.py` compares descriptors (`btc/descriptor.h`). For 2,000 random ones, libbtc and Bitcoin Core have to calculate the same checksums and addresses, and Bitcoin Core has to read what libbtc writes. Then each descriptor is damaged, and both have to accept it or both refuse it. A wallet of Bitcoin Core has to write the same public texts, create the same four accounts for its master key, and find payments to addresses of libbtc. More descriptors are possible as an option, see the top of the file. The largest run so far had 100,000 descriptors with 327,000 addresses, and no difference.

`regtest_wallet.py` needs a build with `WITH_APPS`. It pays to `bitcoin-wallet`, spends the coins with a wallet of Bitcoin Core that has the same master key, and throws blocks away. `bitcoin-wallet` has to find the same outputs and transactions as Bitcoin Core, and print the same type, path and received amount for each address. It also watches a wallet that Bitcoin Core has created, with its public descriptor.

The first three take a few seconds, the last one about a minute. They aren't part of `ctest`, CI has a job for them. The nodes use a temporary directory and have no connection to other nodes. If you run a node on the same computer, it isn't touched.

## Walkthrough with Bitcoin Core

`regtest_walkthrough.py` is a test and a document at the same time. It uses the tools like a person would: it creates keys and addresses of all types, gets coins from Bitcoin Core, spends them, sends the transactions over the P2P network and reads the blocks. It explains each step, prints the real commands, and compares every result with Bitcoin Core. [regtest-walkthrough.md](regtest-walkthrough.md) is the output of one run.

It needs a build with `WITH_NET` and takes about 40 seconds:

```
cmake -S . -B build -DWITH_NET=ON
cmake --build build -j
BITCOIND=bitcoin-32.1/bin/bitcoind python3 test/regtest_walkthrough.py build
```

Neither `ctest` nor CI runs it. So run it after changes to the tools, to signing or to the network code. If the output has changed, add `--markdown doc/regtest-walkthrough.md` to update the document. It is only written if all checks pass.

## Live network test

`livetest` tests the networking code against random peers of the Bitcoin network (Linux and macOS). It is built with the tests if `WITH_NET` is on, but `ctest` doesn't run it, because the result depends on the peers. It is most useful in a build with sanitizers:

```
CFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all" cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DWITH_NET=ON
cmake --build build-asan
build-asan/livetest -n 20
```

Every round connects to 8 new peers from the DNS seed. It either downloads headers and a block from each of them, or syncs headers with the SPV client. Unreachable or misbehaving peers are only counted, failures are faults of libbtc. The log and everything the peers have sent is kept in `livetest-data/` if a round fails, crashes or looks suspicious. The log is also printed to the terminal, use `-q` to only see the results. See `livetest -h` for all options.
