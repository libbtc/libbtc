<img src="https://libbtc.github.io/images/libbtc/logo@2x.png" alt="libbtc logo" style="width:64px;"/>

libbtc – a fast, clean and small Bitcoin C library
==================================================

What is libbtc?
---------------

libbtc is a very portable C library for creating and manipulating Bitcoin data structures and for interacting with the peer-to-peer network.

Features
--------

* Generating and storing private and public keys
* ECDSA secp256k1 signing and verification (through [libsecp256k1](https://github.com/bitcoin-core/secp256k1), included as a git subtree)
* Recoverable signatures (including recovering the public key from a signature)
* BIP32 hierarchical deterministic key derivation
* Transaction creation, manipulation, signing and (de)serialization, including P2PKH, P2SH and multisig
* Address generation (P2PKH, P2SH-P2WPKH, bech32 P2WPKH)
* Base58Check encoding
* Native implementations of SHA-256, SHA-512, HMAC-SHA512 and RIPEMD-160, tested against the NIST test vectors
* Native constant-time AES (256-CBC) implementation, tested against the NIST test vectors
* Event-based Bitcoin P2P client that connects to multiple nodes from a single thread (requires [libevent](https://github.com/libevent/libevent))

Why libbtc?
-----------

* No external dependencies unless you need the P2P network client ([libsecp256k1](https://github.com/bitcoin-core/secp256k1) is bundled as a git subtree)
* The P2P network client depends only on [libevent](https://github.com/libevent/libevent), which is very portable
* Optimized for microcontrollers and low-memory environments
* Nearly full test coverage
* Free of memory leaks (checked with Valgrind in CI)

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
| `LIBBTC_PROFILE`    | `fast`           | `fast` (1.4 MB) or `small` (135 KB), sets the defaults of the next three options |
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

`ctest` runs the unit tests (`./tests`) and, if Python 3 is available, the CLI tests (`tooltests.py`). The tests don't need internet access, the network tests use a local peer.

#### Live network test

`livetest` tests the networking code against random peers of the Bitcoin network (Linux and macOS). It is built with the tests if `WITH_NET` is on, but `ctest` doesn't run it, because the result depends on the peers. It is most useful in a build with sanitizers:

```
CFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all" cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DWITH_NET=ON
cmake --build build-asan
build-asan/livetest -n 20
```

Every round connects to 8 new peers from the DNS seed. It either downloads headers and a block from each of them, or syncs headers with the SPV client. Unreachable or misbehaving peers are only counted, failures are faults of libbtc. The log and everything the peers have sent is kept in `livetest-data/` if a round fails, crashes or looks suspicious. The log is also printed to the terminal, use `-q` to only see the results. See `livetest -h` for all options.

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

##### Generate a new private key in WIF and hex format

    ./bitcointool -command genkey
    > privatekey WIF: KwmAqzEiP7nJbQi6ofQywSEad4j5b9BXDJvyypQDDLSvrV6wACG8
    > privatekey HEX: 102f1d9d91fa1c8d816ef469e74c1153a6b453d2a991e77fe187e5514a7b18ac

##### Get the public key and addresses for a WIF-encoded private key

    ./bitcointool -command pubfrompriv -p KwmAqzEiP7nJbQi6ofQywSEad4j5b9BXDJvyypQDDLSvrV6wACG8
    > pubkey: 023d86ca58e2519cce1729b4d36dfe5a053ad5f4ae6f7ef9360bee4e657f7e41c9
    > p2pkh address: 1N5ZkjyabcZLLHMweJrSkn3qedsPGzAx9m
    > p2sh-p2wpkh address: 38mD71aoxeQ1oGZwkYevVTNdcnFkMprL5p

##### Get the addresses for a hex-encoded compressed public key

    ./bitcointool -command addrfrompub -pubkey 023d86ca58e2519cce1729b4d36dfe5a053ad5f4ae6f7ef9360bee4e657f7e41c9
    > p2pkh address: 1N5ZkjyabcZLLHMweJrSkn3qedsPGzAx9m
    > p2sh-p2wpkh address: 38mD71aoxeQ1oGZwkYevVTNdcnFkMprL5p
    > p2wpkh (bc1 / bech32) address: bc1quum6t2p3nrzqrupr8jjd73u2995mghqf0w5psc

##### Generate a new BIP32 master key

    ./bitcointool -command hdgenmaster
    > masterkey: xprv9s21ZrQH143K3C5hLMq2Upsh8mf9Z1p5C4QuXJkiodSSihp324YnWpFfRjvP7gqocJKz4oakVwZn5cUgRYTHtNRvGqU5DU2Gn8MPM9jHvfC

##### Print an HD node

    ./bitcointool -command hdprintkey -privkey xprv9s21ZrQH143K3C5hLMq2Upsh8mf9Z1p5C4QuXJkiodSSihp324YnWpFfRjvP7gqocJKz4oakVwZn5cUgRYTHtNRvGqU5DU2Gn8MPM9jHvfC
    > ext key: xprv9s21ZrQH143K3C5hLMq2Upsh8mf9Z1p5C4QuXJkiodSSihp324YnWpFfRjvP7gqocJKz4oakVwZn5cUgRYTHtNRvGqU5DU2Gn8MPM9jHvfC
    > depth: 0
    > child index: 0
    > p2pkh address: 1Fh1zA8mD6S2LBbCqdViEGuV3oDhggX3k4
    > pubkey hex: 0394a83fcfa131afc47a3fcd1d32db399a0ffa7e68844546b2df7ed9f5ebd07b09
    > extended pubkey: xpub661MyMwAqRbcFgAASPN2qxpRgoVdxUXvZHLWKhALMxyRbW9BZbs34ca9H3LrdsKxdMD4o5Fc7eqDg19cRTj3V9dCCeM4R1DRn8DvUq3rMva

##### Derive a child key (here the second hardened child at depth 1)

    ./bitcointool -command hdderive -keypath m/1h -privkey xprv9s21ZrQH143K3C5hLMq2Upsh8mf9Z1p5C4QuXJkiodSSihp324YnWpFfRjvP7gqocJKz4oakVwZn5cUgRYTHtNRvGqU5DU2Gn8MPM9jHvfC
    > ext key: xprv9v5qiRbzrbhUzAVBdtfqi1tQx5tiRJ2jpNtAw8bRec8sTivLw55H85SoRTizNdx2JSVL4sNxmjvseASZkwpUopby3iGiJWnVH3Wjg2GkjrD
    > depth: 1
    > p2pkh address: 1DFBGZdcADGTcWwDEgf15RGPqnjmW2gokC
    > pubkey hex: 0203a85ec401e66a218bf1583112599ee2a1268ebc90d91b7f457c87a50f2b011b
    > extended pubkey: xpub695C7w8tgyFnCeZejvCr59q9W7jCpkkbBbomjX13CwfrLXFVUcPXfsmHGiSfpYds2JuHrXAFEoikMX6725W8VgrVL5x4ojBw9QFAPgtdw1G

Add `--testnet` or `--regtest` to any command to use that network.

The bitcoin-send-tx CLI
-----------------------

Needs a build with `WITH_NET`. This tool broadcasts a raw transaction to peers, which it gets from a DNS seed or from a list of IP:port pairs you specify. It connects to up to six peers, sends the transaction to two of them and listens on the others to check whether the transaction gets relayed back.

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
