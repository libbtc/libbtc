# Architecture

libbtc is three libraries, a few example tools and an app. This document explains where the borders are, why they are there, and how to link the parts.

## The parts

```
   bitcointool   bitcoin-wallet   bitcoin-send-tx, bitcoin-spv
        |          |       |          |
        |          |       +-------+  |
        |          v               v  v
        |      btc_wallet          btc_net  ------> libevent
        |          |  \- - > SQLite   |          (only with WITH_SQLITE=ON)
        |          |                  |
        v          v                  v
   +------------------------------------------+
   |                   btc                    |
   |  keys, addresses, scripts, transactions, |
   |  signing, hashes, serialization          |
   |        (libsecp256k1 is part of it)      |
   +------------------------------------------+
                       |
                       v
                   C library
```

| Library | CMake target and option | Status | Depends on | What to expect |
|---|---|---|---|---|
| `libbtc` | `btc`, always built | stable | the C library | Reviewed, fuzzed, tested with the official vectors of the BIPs |
| `libbtc_net` | `btc_net`, `WITH_NET=ON` | **experimental** | `btc`, libevent | Checks everything a peer sends, tested against malicious peers. New and not used much yet. The API is going to change |
| `libbtc_wallet` | `btc_wallet`, `WITH_WALLET=ON` | **experimental** | `btc`. SQLite only with `WITH_SQLITE=ON` | **Not for real funds.** It can only receive. New, and not used much yet. See [wallet.md](wallet.md) |

Three rules keep the parts independent:

1. **The core knows nothing about the other two.** Nothing in `src/` includes a header of `btc_net` or `btc_wallet`, or has `#ifdef WITH_NET`. The core contains exactly the same code, whether the other two are built or not. It can even be built and tested if the directories `net/` and `wallet/` are deleted, and CI does that.
2. **`btc_net` and `btc_wallet` don't know each other.** An application connects them: the block scanner of `btc_net` calls a callback for every block, and the wallet has a function that takes its header and its transactions. [sync.c](../apps/spv-wallet/sync.c) does that.
3. **The example tools use only the public API.** So they also show how to use it.

### Directories

The core is the product, so it is at the top. Each of the other parts has a directory with everything that belongs to it:

```
include/btc/ src/ tools/ test/ fuzz/ bench/      the core and bitcointool
net/     include/btc/ src/ tools/ test/ fuzz/    btc_net, bitcoin-send-tx and bitcoin-spv
wallet/  include/btc/ src/ test/ fuzz/           btc_wallet
apps/                                            programs that connect the parts: bitcoin-wallet
contrib/ doc/                                    for all parts
```

For an application, all headers are in `<btc/...>`, no matter which part they belong to. `test/` and `fuzz/` also have a few files that the tests of all parts share.

**What may be added to the core:** code without input and output, without stored state, and without other libraries. What a program doesn't use isn't linked into it, so more functions don't make small programs larger. Sockets, files and databases don't belong there.

**Where a program belongs:** in the directory of the highest part that it needs. `bitcointool` only needs the core. `bitcoin-spv` needs the core and `btc_net`, so it is in `net/tools/`. A program that connects `btc_net` and `btc_wallet`, like `bitcoin-wallet`, is an app.

### Why the experimental parts are off by default

A default setting is a recommendation. [SECURITY_REVIEW.md](../SECURITY_REVIEW.md) lists what is still open in the networking and wallet code:

* The network client was rewritten in large parts. It checks the proof of work and the transactions of every block, but it only finds its peers with DNS seeds, and [some other things](../SECURITY_REVIEW.md#08-the-network-client) are missing.
* **The wallet is new.** Nobody has reviewed it yet, and it can't spend. The master key is only encrypted if the user wants a password.

Whoever wants to sign a transaction shouldn't get this code without asking for it. It also adds the only external dependencies.

### Why one repository

The parts could also have their own repositories. But the API of the core still changes, and such a change often needs one in the other parts too. In one repository, that is one commit with one run of the tests. Separate repositories start to make sense when the API of the core has been stable for some releases, and a part has its own maintainer or its own releases.

### Why separate libraries, and not one library with options

With one library, `libbtc.a` could contain anything from "only the core" to "everything", depending on how it was built. An application couldn't rely on `-lbtc`, and the claim "the core has no dependencies" couldn't be checked. Now the linker checks it: the core contains no reference to `btc_net`, `btc_wallet`, libevent or SQLite, otherwise `bitcointool` wouldn't link in a default build.

## What the core uses from the system

A library that should run on small devices and inside other programs has to be modest. These are all external symbols of `libbtc.a` (Linux x86_64, GCC 12, default options):

| Purpose | Functions | Comment |
|---|---|---|
| Memory | `malloc`, `calloc`, `realloc`, `free` | Can be replaced with `btc_mem_set_mapper` |
| Random numbers | `getrandom`, `getentropy` or `BCryptGenRandom` | Without these functions, or if the option `RANDOM_DEVICE` is set, it reads a device with `open`, `fstat`, `read` and `close`. Can be replaced with `btc_rnd_set_mapper` |
| Strings and memory blocks | `memcpy`, `memcmp`, `strlen`, ... | |
| Out of memory | `fprintf`, `exit` | See below |
| Errors in the use of libsecp256k1 | `fprintf`, `abort` | Only after a bug in the caller or broken hardware |

To repeat the measurement:

```
nm build/libbtc.a | awk '/ U /{print $2}' | sort -u > undefined
nm build/libbtc.a | awk '/ [TDRBVW] /{print $3}' | sort -u > defined
comm -23 undefined defined
```

**libbtc ends the process when it runs out of memory.** The default allocator in [memory.c](../src/memory.c) prints a message and calls `exit`. This is a decision, for these reasons:

* A failed allocation can never lead to a wrong result, for example a script or a transaction without one of its parts.
* Otherwise, almost every function could fail, also one that only appends a byte to a script. Each caller would have to check that, and a forgotten check is more dangerous than the end of the program.
* It almost never happens on a desktop or a server, because libbtc mostly needs small blocks. Bitcoin Core also ends when it runs out of memory.

An application that wants to react sets [its own allocator](getting-started.md#memory-and-random-numbers-of-your-own) with `btc_mem_set_mapper`. It can erase its keys and save its data there, and then end the program or restart the device. It must not return `NULL`, because libbtc doesn't check for that everywhere.

## Platforms

libbtc is written in C99 and compiled without compiler extensions (`-std=c99`). The public headers also work in C11, C17, C23 and C++11 or newer.

| Platform | Status |
|---|---|
| Linux, x86_64 and arm64 | The core and networking are tested in CI |
| Linux, 32 bit and big endian (s390x) | The core is tested in CI |
| macOS, arm64 | The core and networking are tested in CI once a day, not on every push |
| Windows, MinGW-w64 | The core is tested in CI. Networking isn't supported, and neither is `bitcoin-wallet`. Nobody has tested Visual Studio |
| FreeBSD | The core is tested in CI |
| WebAssembly (WASI) | The core is tested in CI, see below |
| NetBSD, OpenBSD | Only compiled, not tested. NetBSD has no `getopt_long_only`, so build with `-DWITH_TOOLS=OFF` there |
| Microcontrollers | Not supported yet. [random.c](../src/random.c) needs `open`, `fstat` and `read`, even if the application provides its own random numbers and allocator. Without an operating system, they can be empty functions that return an error |

The wallet is tested wherever the core is, except for WebAssembly and OpenBSD/NetBSD. On Windows, the path of its file must only contain ASCII characters.

### Rules for portable code

* **Byte order:** everything that leaves the process, such as hashes, transactions, messages and files, has a fixed byte order. Use `ser_u32` and similar functions, or `write_le32` and `read_le32` of [crypto_common.h](../src/crypto_common.h). They work with shifts, so they don't need to know the byte order of the CPU. Never copy an integer with `memcpy` or `&value`. This works on your computer and fails on another one.
* **Functions of the system:** Linux hides everything that isn't part of C99. A file that needs POSIX functions starts with `#define _DEFAULT_SOURCE 1`, before the first `#include`. Without it, constants like `O_CLOEXEC` can be missing without an error.
* **Windows:** check `_WIN32`. `WIN32` is missing in strict C99.
* **Booleans:** use `bool` and don't compare with `true`.

### WebAssembly

With the [WASI SDK](https://github.com/WebAssembly/wasi-sdk) and Node.js, from the root directory of libbtc:

```
cmake -S . -B build-wasm -DWITH_TOOLS=OFF \
  -DCMAKE_TOOLCHAIN_FILE=/path/to/wasi-sdk/share/cmake/wasi-sdk-p1.cmake \
  -DCMAKE_CROSSCOMPILING_EMULATOR="node;--no-warnings;$PWD/test/run_wasi.mjs"
cmake --build build-wasm -j
ctest --test-dir build-wasm --output-on-failure
```

The random numbers come from `getentropy`, which the runtime has to provide: the function `random_get` of WASI. If it is missing, `btc_ecc_start` returns `false`. The application can also use [a source of its own](getting-started.md#memory-and-random-numbers-of-your-own).

## Using the libraries

With pkg-config. The networking and wallet packages pull in the core:

```
cc app.c $(pkg-config --cflags --libs libbtc)
cc app.c $(pkg-config --cflags --libs --static libbtc_net)      # static libraries: adds libevent
cc app.c $(pkg-config --cflags --libs libbtc_net libbtc_wallet) # shared libraries
```

As a part of another CMake project. Include paths and dependencies come with the targets:

```cmake
add_subdirectory(libbtc)
target_link_libraries(app PRIVATE btc)      # or btc_net, btc_wallet
```

The order matters for static libraries without these tools: `-lbtc_net -lbtc_wallet -lbtc -levent_core`, users before the libraries they use. With `WITH_SQLITE=ON`, add `-lsqlite3` at the end.

## Which functions to use

The core has functions for simple and for unusual tasks. Start with the first ones, and only go further down if they don't fit:

| Level | Headers | For |
|---|---|---|
| Complete tasks | `txbuilder.h`, `address.h`, `message.h`, `bip39.h`, `descriptor.h`, `btc_hdnode_generate` and `btc_hdnode_derive` in `bip32.h`, `btc_tx_from_hex`, `btc_tx_to_hex`, `btc_txid_from_hex` and `btc_txid_to_hex` in `tx.h` | Applications that create keys, seed words and addresses, watch the addresses of a wallet, pay, and sign messages |
| Building blocks | `tx.h`, `script.h`, `taproot.h`, `ecc_key.h`, `bip32.h`, `base58.h`, `segwit_addr.h` | Own scripts, other hash types, everything with more than one signer |
| Primitives | `ecc.h`, `hash.h`, `chacha20poly1305.h`, `scrypt.h`, `pbkdf2.h`, `serialize.h`, `cstr.h`, `vector.h` | Protocols that libbtc doesn't know |

The functions for complete tasks only use public functions of the levels below, so an application can always replace one of them by its own code. They have a few rules in common:

* The result is a `btc_error` (`error.h`), and `BTC_OK` is 0. `btc_error_to_str` returns a text for it. The only exception is `btc_message_verify`, which returns `true` for a valid signature. With a `btc_error`, a wrong signature would look like a valid one in a simple `if`.
* Outputs come last, and a buffer has its size next to it. After an error, outputs are empty or `NULL`.
* Nothing is printed, and nothing is stored between two calls, except in the builder. Private keys are erased, also after an error.
