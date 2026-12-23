<img src="https://libbtc.github.io/images/libbtc/logo@2x.png" alt="libbtc logo" style="width:64px;"/>

libbtc – a fast, clean and small Bitcoin C library
==================================================

What is libbtc?
---------------

libbtc is a small and portable C library for Bitcoin keys, addresses, scripts, transactions and signing. Its core needs nothing but a C library. A P2P client and a wallet are available as separate, experimental add-ons for research.

| Part | Status | Dependencies |
|---|---|---|
| `libbtc`, the core | Stable, but the API still changes between versions | none ([libsecp256k1](https://github.com/bitcoin-core/secp256k1) is included as a git subtree) |
| `libbtc_net`, P2P and SPV client | **Experimental.** It checks the proof of work and the transactions of every block. [What is missing](SECURITY_REVIEW.md#08-the-network-client) | [libevent](https://github.com/libevent/libevent) |
| `libbtc_wallet` | **Experimental, not for real funds.** Balances don't work, keys are stored unencrypted | none |
| `bitcointool` and other tools | Examples | |

The experimental parts are off by default. [SECURITY_REVIEW.md](SECURITY_REVIEW.md) lists the known problems.

Features
--------

* Private and public keys, WIF
* ECDSA signing and verification, including recoverable signatures, with libsecp256k1
* Schnorr signatures and x-only public keys (BIP340), tagged hashes, key tweaking, script trees and control blocks for Taproot (BIP341)
* BIP32 hierarchical deterministic keys
* Addresses: P2PKH, P2SH-P2WPKH, P2WPKH and P2TR (Taproot without scripts, BIP86) from a key. Paying to all types, including Taproot (Bech32 and Bech32m)
* Transactions: create, parse, serialize, and calculate the signature hash (original, SegWit version 0, and Taproot with BIP341 and BIP342)
* Signing of P2PKH, P2WPKH and P2SH-P2WPKH inputs, and of P2TR inputs with the key (BIP341) or with a script (BIP342). For other legacy scripts, such as multisig, libbtc calculates the signature, but doesn't assemble the input
* Scripts: parse, build and find out the type
* SHA-256 (with the CPU instructions of x86_64 and arm64), SHA-512, HMAC and RIPEMD-160, ported from Bitcoin Core
* AES-256-CBC in constant time ([ctaes](https://github.com/bitcoin-core/ctaes))

### What is missing

A complete library for the same purpose would also have these parts. The list compares libbtc with the building blocks of Bitcoin Core and with what wallet libraries usually offer:

| Area | Missing |
|---|---|
| Taproot | Functions that build common scripts, for example for multiple signers. The application writes the script itself. `bitcointool` can only spend Taproot outputs without scripts |
| Script signing | Complete inputs for multisig, P2WSH, P2SH-P2WSH and P2SH with any redeem script. SegWit scripts need `btc_tx_sighash`, and the witness has to be assembled by the application |
| ECDSA signing | Verifying each new signature as a protection against hardware faults, smaller signatures (low R), a protocol against leaking keys through the nonce (anti-exfil) |
| Partially signed transactions | PSBT version 0 and 2 (BIP174, BIP370), with the fields for Taproot (BIP371) and MuSig2 (BIP373) |
| Descriptors | Output descriptors (BIP380 to BIP387), Miniscript (BIP379) |
| Multiple signers | MuSig2 (BIP327) |
| Keys and backups | Seed words (BIP39), derived entropy (BIP85), encrypted keys (BIP38), WIF of uncompressed keys (refused on purpose) |
| Signed messages | "Bitcoin Signed Message" |
| Addresses and scripts | Address from a script, functions for P2WSH addresses, recognizing `OP_RETURN` and P2A outputs |
| Transactions | `wtxid`, weight and virtual size, a cache for `btc_tx_sighash` when the application signs SegWit scripts of many inputs (`btc_tx_sign_input_prevouts` has one) |
| Blocks | Merkle root and merkle proofs, checking the proof of work, compact block filters (BIP158) |
| Cryptography | ECDH, PBKDF2, scrypt, HKDF, ChaCha20-Poly1305, SipHash |
| Network formats | Encrypted transport (BIP324), `addrv2` (BIP155) |
| Networks | Signet, testnet4 |

libsecp256k1 in `src/secp256k1` already contains MuSig2, ECDH and the key exchange of BIP324, but libbtc doesn't enable these modules yet.

Not planned: a full node, a mempool or a script interpreter.

Facts
-----

| | | Details |
|---|---|---|
| Size | 1.39 MB of code and tables, or 150 KB with the `small` profile. A program that derives a key and signs a transaction needs 103 KB | [doc/benchmarks.md](doc/benchmarks.md) |
| Memory | Signing a transaction with one input takes about 2.8 KB of stack and 0.8 KB of heap for SegWit, and 5.8 KB of stack and 0.7 KB of heap for Taproot | [doc/benchmarks.md](doc/benchmarks.md) |
| Speed | 15 µs to sign and 24 µs to verify (AMD Ryzen 7 7700) | [doc/benchmarks.md](doc/benchmarks.md) |
| Tests | The unit tests execute 93% of the lines and 85% of the branches of the core. They include the official vectors of BIP32, BIP86, BIP143, BIP340, BIP341, BIP350, BIP386, BIP387, NIST and RFC 4231, the Taproot data in the PSBTs of BIP371 and BIP373, and the addresses, private keys and Taproot spends of Bitcoin Core's tests. See [the Taproot vectors](#test-vectors-for-taproot) | [test/](test/) |
| Fuzzing | Six targets for everything that parses foreign data in the core and in the P2P messages | [doc/fuzzing.md](doc/fuzzing.md) |
| Portability | C99 without compiler extensions. Linux, macOS, Windows (MinGW), the BSDs and WebAssembly, 32 and 64 bit, little and big endian | [doc/architecture.md](doc/architecture.md#platforms) |
| CI | Linux (x86-64, arm64, 32 bit and big endian), Windows, FreeBSD and WebAssembly on every push, macOS once a day. ASan, UBSan and Valgrind, which also checks for memory leaks | [ci.yml](.github/workflows/ci.yml), [macos.yml](.github/workflows/macos.yml) |

Known limits: libbtc ends the process if it runs out of memory, unless you provide your own allocator. It has not been used on a microcontroller yet, see [Platforms](doc/architecture.md#platforms).

Documentation
-------------

* [doc/architecture.md](doc/architecture.md): the parts, how to link them, what they need from the system, the supported platforms, and what changed for existing users
* [doc/regtest-walkthrough.md](doc/regtest-walkthrough.md): from the first key to the last spend with the command line tools, checked by Bitcoin Core
* [doc/benchmarks.md](doc/benchmarks.md): speed, memory and size, and how they are measured
* [doc/fuzzing.md](doc/fuzzing.md): how the fuzz targets work, and what they don't cover
* [doc/code-style.md](doc/code-style.md): the code style, and how to format your changes
* [SECURITY_REVIEW.md](SECURITY_REVIEW.md): the findings of a review, and their status

Use of AI
---------

This project uses [Claude](https://claude.com) Opus 5.6 or newer, to write and review code, update documentation and for security reviews and code style.

Building
--------

libbtc is built with [CMake](https://cmake.org) (3.13 or newer) and a C99 compiler. libevent is needed only for the networking code (`WITH_NET`, off by default).

### Install dependencies

#### macOS

Install the Xcode command line tools and, with [Homebrew](https://brew.sh), CMake and libevent:

```
xcode-select --install
brew install cmake libevent
```

The Homebrew build of CMake finds libraries installed with Homebrew automatically. If you use a CMake from another source, point it at Homebrew by adding `-DCMAKE_PREFIX_PATH="$(brew --prefix)"` to the configure command below.

#### Debian / Ubuntu

```
sudo apt-get install build-essential cmake libevent-dev
```

#### OpenBSD

```
doas pkg_add cmake libevent
```

#### FreeBSD

```
pkg install cmake libevent
```

#### WebAssembly

See [Platforms](doc/architecture.md#platforms).

#### Other systems

Please open a pull request to add the instructions for your system.

### Compile

The core library, `bitcointool` and the unit tests:

```
cmake -S . -B build
cmake --build build -j
```

The library (`libbtc.a`), the tool and the unit test binary (`tests`) are placed in `build/`. This build needs no other libraries.

Everything, including the experimental P2P client and wallet:

```
cmake -S . -B build -DWITH_NET=ON -DWITH_WALLET=ON
cmake --build build -j
```

This adds `libbtc_net.a`, `libbtc_wallet.a`, `bitcoin-send-tx` and `bitcoin-spv`. [doc/architecture.md](doc/architecture.md) explains the parts and how to link them.

Only the library:

```
cmake -S . -B build -DWITH_TOOLS=OFF -DBUILD_TESTING=OFF
cmake --build build -j
```

### Build options

Pass these to the first `cmake` command as `-D<OPTION>=<value>`:

| Option              | Default          | Description                                                         |
|---------------------|------------------|---------------------------------------------------------------------|
| `WITH_NET`          | `OFF`            | Build `libbtc_net`, the P2P and SPV client (experimental, requires libevent) |
| `WITH_WALLET`       | `OFF`            | Build `libbtc_wallet` (experimental, not for real funds)            |
| `WITH_TOOLS`        | `ON`             | The `bitcointool` CLI (plus `bitcoin-send-tx` and `bitcoin-spv` if `WITH_NET` is on) |
| `BUILD_TESTING`     | `ON`             | Build the unit tests                                                |
| `BUILD_SHARED_LIBS` | `OFF`            | Build shared libraries instead of static ones                       |
| `LIBBTC_PROFILE`    | `fast`           | `fast` (1.4 MB) or `small` (150 KB), sets the defaults of the next three options |
| `CMAKE_BUILD_TYPE`  | `RelWithDebInfo` / `MinSizeRel` | `Debug`, `Release`, `RelWithDebInfo` or `MinSizeRel` |
| `ECMULT_WINDOW_SIZE` | `15` / `4`      | Size of the table for verifying signatures, 2 (128 bytes) to 15 (1 MiB) |
| `ECMULT_GEN_KB`     | `86` / `2`       | Size of the table for signing in KiB: 2, 22 or 86                   |
| `RANDOM_DEVICE`     | `/dev/urandom`   | Device to read random data from                                     |
| `WITH_BENCH`        | `OFF`            | Build `bench_btc`, which measures speed and memory, see [doc/benchmarks.md](doc/benchmarks.md) |
| `WITH_FUZZ`         | `OFF`            | Build the fuzz targets, see [doc/fuzzing.md](doc/fuzzing.md)        |
| `WITH_SHA256_HW`    | `ON`             | Use the SHA256 instructions of arm64 and x86_64 CPUs, detected at runtime |
| `WITH_FORTIFY`      | `ON`             | Use `_FORTIFY_SOURCE` in optimized builds (not on Windows)          |

The `small` profile is made for devices with little memory. It gives the same results, but on a desktop CPU it needs about 40% more time to verify and 50% more to sign:

```
cmake -S . -B build-small -DLIBBTC_PROFILE=small
```

If the size of your program matters, link it with `-Wl,--gc-sections` (macOS: `-Wl,-dead_strip`), so that it only contains the functions it uses. [doc/benchmarks.md](doc/benchmarks.md) has all measurements, and explains the tables.

### Run the tests

```
cd build
ctest --output-on-failure
```

`ctest` runs the unit tests (`./tests`) and, if Python 3 is available, the CLI tests (`tooltests.py`). With `WITH_BENCH` and `WITH_FUZZ` it also runs every benchmark once and all inputs of the fuzz targets. The tests don't need internet access, the network tests use a local peer.

#### Test vectors for Taproot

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

All spends of `script_assets_test.json` together are 6.7 MB of C code. The repository only has the smallest ones of each kind (237 spends, without two kinds that are too large), and CI also runs the tests with all of them. To do that yourself:

```
python3 test/make_taproot_vectors.py --all all_vectors.h
cmake -S . -B build -DTAPROOT_VECTORS=all_vectors.h
```

`make_taproot_vectors.py` also writes `test/taproot_vectors.h`. It downloads the vectors from fixed versions of the BIPs and of Bitcoin Core, and checks their SHA256.

What these tests can't check:

* **The result of a script.** libbtc has no script interpreter, [Bitcoin Core](#taproot-with-bitcoin-core) has to help there. The tests check that a script belongs to the output, and each signature in it. If a spend is only invalid because of another rule of the script, they don't notice it.
* **Signatures with an annex**, which libbtc doesn't support. The tests only check that the script belongs to the output.
* **Spends with the rules of Taproot switched off.** `make_taproot_vectors.py` leaves them out, because they are always valid.
* **MuSig2 and Miniscript**, which libbtc doesn't have.

#### Taproot with Bitcoin Core

libbtc doesn't execute scripts, so its own tests can't prove that a transaction is valid. `regtest_taproot.py` starts a private test network (`regtest`) of [Bitcoin Core](https://bitcoincore.org/en/download/) for that. The node has to accept and mine 29 transactions made with libbtc: with the key and with scripts, with all hash types, and one with P2TR, P2WPKH, P2SH-P2WPKH and P2PKH inputs together. It has to refuse 10 wrong ones.

```
BITCOIND=bitcoin-32.1/bin/bitcoind python3 test/regtest_taproot.py build
```

This takes a few seconds and isn't part of `ctest`, CI has a job for it. The node uses a temporary directory and has no connection to other nodes. If you run a node on the same computer, it isn't touched.

#### Walkthrough with Bitcoin Core

`regtest_walkthrough.py` is a test and a document at the same time. It uses the tools like a person would: it creates keys and addresses of all types, gets coins from Bitcoin Core, spends them, sends the transactions over the P2P network and reads the blocks. It explains each step, prints the real commands, and compares every result with Bitcoin Core. [doc/regtest-walkthrough.md](doc/regtest-walkthrough.md) is the output of one run.

It needs a build with `WITH_NET` and takes about 40 seconds:

```
cmake -S . -B build -DWITH_NET=ON
cmake --build build -j
BITCOIND=bitcoin-32.1/bin/bitcoind python3 test/regtest_walkthrough.py build
```

Neither `ctest` nor CI runs it. So run it after changes to the tools, to signing or to the network code. If the output has changed, add `--markdown doc/regtest-walkthrough.md` to update the document. It is only written if all checks pass.

#### Live network test

`livetest` tests the networking code against random peers of the Bitcoin network (Linux and macOS). It is built with the tests if `WITH_NET` is on, but `ctest` doesn't run it, because the result depends on the peers. It is most useful in a build with sanitizers:

```
CFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all" cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DWITH_NET=ON
cmake --build build-asan
build-asan/livetest -n 20
```

Every round connects to 8 new peers from the DNS seed. It either downloads headers and a block from each of them, or syncs headers with the SPV client. Unreachable or misbehaving peers are only counted, failures are faults of libbtc. The log and everything the peers have sent is kept in `livetest-data/` if a round fails, crashes or looks suspicious. The log is also printed to the terminal, use `-q` to only see the results. See `livetest -h` for all options.

### Format the code

```
contrib/format.sh
```

Run this before you commit C code. It needs clang-format 23, and CI refuses code that isn't formatted. [doc/code-style.md](doc/code-style.md) explains the style, how to install clang-format, and how git can check it for you.

### Install

```
sudo cmake --install build
```

This installs the libraries, their headers, the CLI tools and a `.pc` file for pkg-config for each library into `/usr/local`. Choose a different location with `--prefix <dir>`.

### Cross-compiling

The `depends/` system builds libevent for another target. Build it for the target host, then point CMake at the result, for example for 64-bit Windows:

```
make -C depends HOST=x86_64-w64-mingw32
cmake -S . -B build-win64 \
    -DWITH_NET=ON \
    -DCMAKE_SYSTEM_NAME=Windows \
    -DCMAKE_C_COMPILER=x86_64-w64-mingw32-gcc \
    -DCMAKE_FIND_ROOT_PATH="$PWD/depends/x86_64-w64-mingw32" \
    -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY \
    -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY
cmake --build build-win64 -j
```

The bitcointool CLI
-------------------

The examples assume you are in the `build/` directory.

    ./bitcointool --help
    ./bitcointool -h sign

The first command lists all commands, the second one shows the options of a single command and an example that you can run. With a number, `-h` is the short form of `--sighashtype`.

##### Generate a new private key in WIF and hex format

    ./bitcointool -command genkey
    > privatekey WIF: KwmAqzEiP7nJbQi6ofQywSEad4j5b9BXDJvyypQDDLSvrV6wACG8
    > privatekey HEX: 102f1d9d91fa1c8d816ef469e74c1153a6b453d2a991e77fe187e5514a7b18ac

##### Get the public key and addresses for a WIF-encoded private key

    ./bitcointool -command pubfrompriv -p KwmAqzEiP7nJbQi6ofQywSEad4j5b9BXDJvyypQDDLSvrV6wACG8
    > pubkey: 023d86ca58e2519cce1729b4d36dfe5a053ad5f4ae6f7ef9360bee4e657f7e41c9
    > p2pkh address: 1N5ZkjyabcZLLHMweJrSkn3qedsPGzAx9m
    > p2sh-p2wpkh address: 38mD71aoxeQ1oGZwkYevVTNdcnFkMprL5p
    > p2wpkh address: bc1quum6t2p3nrzqrupr8jjd73u2995mghqf0w5psc
    > p2tr address: bc1pl523klzlfpkwj8hzl0wgn26nh57rcnuglu2rwefw3ncc9zcn40vs0qllkz

##### Get the addresses for a hex-encoded compressed public key

    ./bitcointool -command addrfrompub -pubkey 023d86ca58e2519cce1729b4d36dfe5a053ad5f4ae6f7ef9360bee4e657f7e41c9
    > p2pkh address: 1N5ZkjyabcZLLHMweJrSkn3qedsPGzAx9m
    > p2sh-p2wpkh address: 38mD71aoxeQ1oGZwkYevVTNdcnFkMprL5p
    > p2wpkh (bc1 / bech32) address: bc1quum6t2p3nrzqrupr8jjd73u2995mghqf0w5psc
    > p2tr (bc1p / bech32m) address: bc1pl523klzlfpkwj8hzl0wgn26nh57rcnuglu2rwefw3ncc9zcn40vs0qllkz

##### Generate a new BIP32 master key

    ./bitcointool -command hdgenmaster
    > masterkey: xprv9s21ZrQH143K3C5hLMq2Upsh8mf9Z1p5C4QuXJkiodSSihp324YnWpFfRjvP7gqocJKz4oakVwZn5cUgRYTHtNRvGqU5DU2Gn8MPM9jHvfC

##### Print an HD node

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

##### Derive a child key (here the second hardened child at depth 1)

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

##### Get the first Taproot address of a wallet (BIP86)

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

##### Create a transaction

    ./bitcointool -command createtx -inputs 201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201:0 -outputs bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4:99000
    > txid: 4029189548de2a58a17ca63c1989eee76539580e73614583b562883b0771646d
    > The txid changes with the signature of a P2PKH or P2SH input
    > unsigned TX: 02000000010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f200000000000ffffffff01b882010000000000160014751e76e8199196d454941c45d1b3a323f1433bd600000000

* `-inputs` has the ID and the index of every output to spend: `txid:index,txid:index`.
* `-outputs` has the addresses and the amounts in satoshis: `address:amount,address:amount`. `data:hex` adds an `OP_RETURN` output with up to 80 bytes.
* **What the outputs don't use is the fee.** The tool doesn't know the amounts of the inputs, so it can't warn you if you forget the change.

##### Show a transaction

    ./bitcointool -command decodetx -txhex 02000000010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f200000000000ffffffff01b882010000000000160014751e76e8199196d454941c45d1b3a323f1433bd600000000
    > txid: 4029189548de2a58a17ca63c1989eee76539580e73614583b562883b0771646d
    > version: 2
    > locktime: 0
    > input 0 txid: 201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201
    > input 0: index 0, sequence 4294967295, scriptSig 0 bytes, witness 0 items
    > output 0: 99000 satoshis, TX_WITNESS_V0_PUBKEYHASH
    > output 0 script: 0014751e76e8199196d454941c45d1b3a323f1433bd6

##### Sign an input of a transaction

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
* An output with scripts can't be spent this way, because the tool can't know them. Applications can do it, see [doc/architecture.md](doc/architecture.md#taproot).
* **Other users of the computer may see a private key on the command line**, and the shell stores it in its history. Don't do this with keys that matter.

Add `--testnet` or `--regtest` to any command to use that network.

The bitcoin-send-tx CLI
-----------------------

Needs a build with `WITH_NET`. This tool broadcasts a raw transaction to peers, which it gets from a DNS seed or from a list of IP:port pairs you specify. It connects to up to six peers, sends the transaction to two of them and listens on the others to check whether the transaction gets relayed back. The exit code is 1 if no peer has requested the transaction.

##### Send a raw transaction to random peers on mainnet

    ./bitcoin-send-tx <txhex>

##### Send a raw transaction to random peers on testnet and show debug output

    ./bitcoin-send-tx -d -t <txhex>

##### Send a raw transaction to specific peers on mainnet, with debug output and a 5-second timeout

    ./bitcoin-send-tx -d -s 5 -i 192.168.1.110:8333,127.0.0.1:8333 <txhex>

The bitcoin-spv CLI
-------------------

Needs a build with `WITH_NET`. A simple SPV client that syncs block headers from the P2P network.

##### Sync to the chain tip, store the headers in headers.db and quit

    ./bitcoin-spv scan

##### Sync with debug output, keep the headers in memory only and keep waiting for new blocks

    ./bitcoin-spv -d -f 0 -c scan
