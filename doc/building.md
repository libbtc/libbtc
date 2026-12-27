# Building

libbtc is built with [CMake](https://cmake.org) (3.13 or newer) and a C99 compiler. libevent is needed only for the networking code (`WITH_NET`), and SQLite only for wallet files in its format (`WITH_SQLITE`). Both are off by default.

## Install dependencies

### macOS

Install the Xcode command line tools and, with [Homebrew](https://brew.sh), CMake and libevent. SQLite is part of macOS:

```
xcode-select --install
brew install cmake libevent
```

The Homebrew build of CMake finds libraries installed with Homebrew automatically. If you use a CMake from another source, point it at Homebrew by adding `-DCMAKE_PREFIX_PATH="$(brew --prefix)"` to the configure command below.

### Debian / Ubuntu

```
sudo apt-get install build-essential cmake libevent-dev
```

For `WITH_SQLITE`, also `libsqlite3-dev`.

### OpenBSD

```
doas pkg_add cmake libevent
```

### FreeBSD

```
pkg install cmake libevent
```

### WebAssembly

See [Platforms](architecture.md#platforms).

### Other systems

Please open a pull request to add the instructions for your system.

## Compile

The core library, `bitcointool` and the unit tests:

```
cmake -S . -B build
cmake --build build -j
```

The library (`libbtc.a`), the tool and the unit test binary (`tests`) are placed in `build/`. This build needs no other libraries.

Everything, including the experimental P2P client and wallet:

```
cmake -S . -B build -DWITH_NET=ON -DWITH_WALLET=ON -DWITH_APPS=ON
cmake --build build -j
```

This adds `libbtc_net.a`, `libbtc_wallet.a`, `bitcoin-send-tx`, `bitcoin-spv` and `bitcoin-wallet`. [architecture.md](architecture.md) explains the parts and how to link them.

Only the library:

```
cmake -S . -B build -DWITH_TOOLS=OFF -DBUILD_TESTING=OFF
cmake --build build -j
```

[Testing](testing.md) explains how to run the tests.

## Build options

Pass these to the first `cmake` command as `-D<OPTION>=<value>`:

| Option              | Default          | Description                                                         |
|---------------------|------------------|---------------------------------------------------------------------|
| `WITH_NET`          | `OFF`            | Build `libbtc_net`, the P2P and SPV client (experimental, requires libevent) |
| `WITH_WALLET`       | `OFF`            | Build `libbtc_wallet` (experimental, not for real funds) |
| `WITH_SQLITE`       | `OFF`            | `libbtc_wallet` can also use files in the format of SQLite, see [wallet.md](wallet.md#the-file) (requires SQLite) |
| `WITH_APPS`         | `OFF`            | Build `bitcoin-wallet` (experimental, not for real funds, needs `WITH_NET` and `WITH_WALLET`) |
| `WITH_TOOLS`        | `ON`             | The `bitcointool` CLI (plus `bitcoin-send-tx` and `bitcoin-spv` if `WITH_NET` is on) |
| `BUILD_TESTING`     | `ON`             | Build the unit tests                                                |
| `BUILD_SHARED_LIBS` | `OFF`            | Build shared libraries instead of static ones                       |
| `LIBBTC_PROFILE`    | `fast`           | `fast` (1.4 MB) or `small` (160 KB), sets the defaults of the next three options |
| `CMAKE_BUILD_TYPE`  | `RelWithDebInfo` / `MinSizeRel` | `Debug`, `Release`, `RelWithDebInfo` or `MinSizeRel` |
| `ECMULT_WINDOW_SIZE` | `15` / `4`      | Size of the table for verifying signatures, 2 (128 bytes) to 15 (1 MiB) |
| `ECMULT_GEN_KB`     | `86` / `2`       | Size of the table for signing in KiB: 2, 22 or 86                   |
| `RANDOM_DEVICE`     |                  | Device to read random data from, instead of asking the operating system |
| `WITH_EXAMPLES`     | `OFF`            | Build the programs in [examples/](../examples), see [Getting started](getting-started.md#examples) |
| `WITH_BENCH`        | `OFF`            | Build `bench_btc`, which measures speed and memory, see [benchmarks.md](benchmarks.md) |
| `WITH_FUZZ`         | `OFF`            | Build the fuzz targets, see [fuzzing.md](fuzzing.md)        |
| `WITH_SHA256_HW`    | `ON`             | Use the SHA256 instructions of arm64 and x86_64 CPUs, detected at runtime |
| `WITH_FORTIFY`      | `ON`             | Use `_FORTIFY_SOURCE` in optimized builds (not on Windows)          |

The `small` profile is made for devices with little memory. It gives the same results, but on a desktop CPU it needs about 45% more time to verify and 55% more to sign:

```
cmake -S . -B build-small -DLIBBTC_PROFILE=small
```

If the size of your program matters, link it with `-Wl,--gc-sections` (macOS: `-Wl,-dead_strip`), so that it only contains the functions it uses. [benchmarks.md](benchmarks.md) has all measurements, and explains the tables.

## Install

```
sudo cmake --install build
```

This installs the libraries, their headers, the CLI tools and a `.pc` file for pkg-config for each library into `/usr/local`. `COPYING` and `THIRD_PARTY_NOTICES` are in `share/doc/libbtc`. A program that contains libbtc has to be distributed with both. For a different location, add `-DCMAKE_INSTALL_PREFIX=<dir>` to the first `cmake` command. `cmake --install build --prefix <dir>` also copies the files there, but the `.pc` files still contain the old location.

## Cross-compiling

The core has no dependencies, so it only needs the compiler for the other system, here for 64-bit ARM Linux:

```
cmake -S . -B build-arm64 \
    -DCMAKE_SYSTEM_NAME=Linux \
    -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
    -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc
cmake --build build-arm64 -j
```

`WITH_NET=ON` also needs libevent for that system. Build it first:

```
git clone --depth 1 --branch release-2.1.13-stable https://github.com/libevent/libevent build-libevent/src
cmake -S build-libevent/src -B build-libevent/build \
    -DCMAKE_SYSTEM_NAME=Linux \
    -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
    -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc \
    -DCMAKE_INSTALL_PREFIX="$PWD/build-libevent/arm64" \
    -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
    -DEVENT__LIBRARY_TYPE=STATIC \
    -DEVENT__DISABLE_OPENSSL=ON \
    -DEVENT__DISABLE_TESTS=ON \
    -DEVENT__DISABLE_SAMPLES=ON \
    -DEVENT__DISABLE_BENCHMARK=ON
cmake --build build-libevent/build -j --target install
```

Then add `-DWITH_NET=ON -DCMAKE_PREFIX_PATH="$PWD/build-libevent/arm64"` to the first command. For Windows, use `-DCMAKE_SYSTEM_NAME=Windows` and `x86_64-w64-mingw32-gcc`, but without `WITH_NET`: networking [isn't supported there](architecture.md#platforms).

For iOS, use a Mac with Xcode. The command line tools can't be built for it, so turn them off:

```
cmake -S . -B build-ios \
    -DCMAKE_SYSTEM_NAME=iOS \
    -DCMAKE_OSX_ARCHITECTURES=arm64 \
    -DCMAKE_OSX_DEPLOYMENT_TARGET=15.0 \
    -DWITH_TOOLS=OFF \
    -DBUILD_TESTING=OFF
cmake --build build-ios -j
```

Add `build-ios/libbtc.a` to your Xcode project, and the directory `include` to its header search paths. The simulator needs a library of its own: use another build directory, and add `-DCMAKE_OSX_SYSROOT=iphonesimulator`. CI doesn't test iOS.
