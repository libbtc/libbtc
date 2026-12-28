<img src="doc/theme/logo.png" alt="libbtc logo" style="width:64px;"/>

libbtc – a fast, clean and small Bitcoin C library
==================================================

**[Documentation](https://libbtc.github.io/libbtc/)** · [Getting started](doc/getting-started.md) · [Examples](examples)

What is libbtc?
---------------

libbtc is a small and portable C library for Bitcoin keys, addresses, scripts, transactions and signing. Its core needs nothing but a C library. A P2P client and a wallet are available as separate, experimental add-ons for research.

| Part | Status | Dependencies |
|---|---|---|
| `libbtc`, the core | Stable, but the API still changes between versions | none ([libsecp256k1](https://github.com/bitcoin-core/secp256k1) is included as a git subtree) |
| `libbtc_net`, P2P and SPV client | **Experimental.** It checks the proof of work and the transactions of every block. [What is missing](SECURITY_REVIEW.md#08-the-network-client) | [libevent](https://github.com/libevent/libevent) |
| `libbtc_wallet` | **Experimental, not for real funds.** It can only receive. Its keys come from a [descriptor](doc/descriptors.md): with an xpub it is watch-only, and a private key can be encrypted with a password. See [doc/wallet.md](doc/wallet.md) | none, or [SQLite](https://sqlite.org) if you want its format too |
| `bitcoin-wallet`, an app | **Experimental, not for real funds.** Receives bitcoins, or watches the addresses of another wallet, and finds the payments in the blocks of the P2P network. See [doc/wallet.md](doc/wallet.md) | libevent |
| `bitcointool` and other tools | Examples | |

The experimental parts are off by default, and each of them has its own directory: `net/`, `wallet/` and `apps/`. Everything else is the core. [SECURITY_REVIEW.md](SECURITY_REVIEW.md) lists the known problems.

Quick start
-----------

You need [CMake](https://cmake.org) and a C compiler. This builds the library, `bitcointool` and the tests, starts the tests, and installs everything to `/usr/local`:

```
cmake -S . -B build
cmake --build build -j
(cd build && ctest)
sudo cmake --install build
```

This program creates an address from the public key of an account:

<!-- snippet: examples/first_program.c program -->
```c
#include <btc/address.h>
#include <btc/bip32.h>
#include <btc/chainparams.h>
#include <btc/ecc.h>
#include <btc/error.h>

#include <stdio.h>
#include <string.h>

int main(void)
{
    static const char* xpub = "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";
    btc_hdnode account, child;
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_pubkey pubkey = {.compressed = true};

    if (!btc_ecc_start()) {
        fprintf(stderr, "no random numbers\n");
        return 1;
    }
    btc_error error = BTC_ERR_INVALID_DATA;
    if (btc_hdnode_deserialize(xpub, &btc_chainparams_main, &account))
        error = btc_hdnode_derive(&account, "m/0/0", &child);
    if (!error) {
        memcpy(pubkey.pubkey, child.public_key, sizeof(child.public_key));
        error = btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2WPKH, &btc_chainparams_main, address, sizeof(address));
    }
    btc_ecc_stop();

    if (error) {
        fprintf(stderr, "%s\n", btc_error_to_str(error));
        return 1;
    }
    puts(address);
    return 0;
}
```

```
$ cc first_program.c $(pkg-config --cflags --libs libbtc) -o first_program && ./first_program
bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
```

[Getting started](doc/getting-started.md) explains it, and has the rules for errors, memory and secrets. The directory [examples/](examples) has more programs, for example [create_tx.c](examples/create_tx.c), which creates and signs a transaction.

Features
--------

* Private and public keys, WIF
* ECDSA signing and verification, including recoverable signatures, with libsecp256k1. Each new signature is verified before it is returned, as a protection against hardware faults, and has a low R, which saves a byte
* Schnorr signatures and x-only public keys (BIP340), tagged hashes, key tweaking, script trees and control blocks for Taproot (BIP341)
* BIP32 hierarchical deterministic keys
* Seed words (BIP39): 12 to 24 English words as the backup of a master key, with an optional passphrase
* Output descriptors (BIP380 to BIP383, BIP385 to BIP387 and BIP389): read them, write them, and get their scripts and addresses, also for multisig and for Taproot with scripts
* Addresses: P2PKH, P2SH-P2WPKH, P2WPKH and P2TR (Taproot without scripts, BIP86) from a key. All types, including P2WSH and future versions of SegWit (Bech32 and Bech32m), from and to an output script
* Transactions: create, parse, serialize, get the weight and the virtual size, and calculate the signature hash (original, SegWit version 0, and Taproot with BIP341 and BIP342)
* Signing of P2PKH, P2WPKH and P2SH-P2WPKH inputs, and of P2TR inputs with the key (BIP341) or with a script (BIP342). For other legacy scripts, such as multisig, libbtc calculates the signature, but doesn't assemble the input
* A transaction builder: from inputs, outputs and a fee rate to the signed transaction, with the change at a random position, with limits for the fee, without dust, and with a lock time against fee sniping
* Signed messages: the format of `signmessage` and `verifymessage` in Bitcoin Core, for P2PKH addresses
* Scripts: parse, build and find out the type
* SHA-256 (with the CPU instructions of x86_64 and arm64), SHA-512, HMAC and RIPEMD-160, ported from Bitcoin Core
* Encryption with ChaCha20-Poly1305 (RFC 8439), also ported from Bitcoin Core
* Keys from passwords with scrypt (RFC 7914), and PBKDF2 for standards that need it

### What is missing

A complete library for the same purpose would also have these parts. The list compares libbtc with the building blocks of Bitcoin Core and with what wallet libraries usually offer:

| Area | Missing |
|---|---|
| Taproot | Functions that build common scripts, for example for multiple signers. The application puts them together from opcodes and keys. The library can sign for outputs with scripts, but the command line tool `bitcointool` can't |
| Script signing | Complete inputs for multisig, P2WSH, P2SH-P2WSH and P2SH with any redeem script. SegWit scripts need `btc_tx_sighash`, and the witness has to be assembled by the application |
| ECDSA signing | A protocol against leaking keys through the nonce (anti-exfil) |
| Partially signed transactions | PSBT version 0 and 2 (BIP174, BIP370), with the fields for Taproot (BIP371) and MuSig2 (BIP373) |
| Descriptors | Miniscript (BIP379), `combo` (BIP384), `musig` (BIP390), more than 16 keys, and finding out which descriptor a script belongs to |
| Multiple signers | MuSig2 (BIP327) |
| Keys and backups | Derived entropy (BIP85), encrypted keys (BIP38), private keys with uncompressed public keys (refused on purpose). Seed words (BIP39) are supported, but only in English, and only with ASCII passphrases |
| Signed messages | BIP322, which addresses other than P2PKH need |
| Addresses and scripts | A function that builds the script of a P2WSH output, recognizing P2A outputs |
| Transactions | A cache for `btc_tx_sighash` when the application signs SegWit scripts of many inputs (`btc_tx_sign_input_prevouts` has one) |
| Blocks | Merkle root and merkle proofs, checking the proof of work, compact block filters (BIP158) |
| Cryptography | ECDH, HKDF, SipHash |
| Network formats | Encrypted transport (BIP324), `addrv2` (BIP155) |
| Networks | Signet, testnet4 |

libsecp256k1 in `src/secp256k1` already contains MuSig2, ECDH and the key exchange of BIP324, but libbtc doesn't enable these modules yet.

Not planned: a full node, a mempool or a script interpreter.

Facts
-----

| | | Details |
|---|---|---|
| Size | 1.44 MB of code and tables, or 189 KB with the `small` profile. A program that derives a key and signs a transaction needs 106 KB | [doc/benchmarks.md](doc/benchmarks.md) |
| Memory | Signing a transaction with one input takes about 6.3 KB of stack and 0.9 KB of heap for SegWit, and 5.8 KB of stack and 0.7 KB of heap for Taproot | [doc/benchmarks.md](doc/benchmarks.md) |
| Speed | 62 µs to sign, including the verification of the new signature, and 24 µs to verify (AMD Ryzen 7 7700) | [doc/benchmarks.md](doc/benchmarks.md) |
| Tests | The unit tests execute 95% of the lines and 89% of the branches of the core. They include the official vectors of BIP32, BIP39, BIP86, BIP143, BIP340, BIP341, BIP350, BIP380 to BIP383, BIP385 to BIP387, BIP389, NIST, RFC 4231, RFC 7914 and RFC 8439, the Taproot data in the PSBTs of BIP371 and BIP373, and the addresses, private keys, descriptors, signed messages and Taproot spends of Bitcoin Core's tests. See [Testing](doc/testing.md) | [test/](test/) |
| Fuzzing | Thirteen targets for everything that reads foreign data in the core and from the P2P network, for the transaction builder, and for the file of the wallet | [doc/fuzzing.md](doc/fuzzing.md) |
| Portability | C99 without compiler extensions. Linux, macOS, Windows (MinGW), the BSDs and WebAssembly, 32 and 64 bit, little and big endian | [doc/architecture.md](doc/architecture.md#platforms) |
| CI | Linux (x86-64, arm64, 32 bit and big endian), Windows, FreeBSD and WebAssembly on every push, macOS once a day. ASan, UBSan and Valgrind, which also checks for memory leaks | [ci.yml](.github/workflows/ci.yml), [macos.yml](.github/workflows/macos.yml) |

Known limits: libbtc ends the process if it runs out of memory, unless you provide your own allocator. It has not been used on a microcontroller yet, see [Platforms](doc/architecture.md#platforms).

Documentation
-------------

The website [libbtc.github.io/libbtc](https://libbtc.github.io/libbtc/) has all of these pages, and a description of every function.

Use the library:

* [Getting started](doc/getting-started.md): the first program, the rules for all functions, and a list of the examples
* [Keys and addresses](doc/keys-and-addresses.md): single keys, HD wallets, seed words, and how to check an address
* [Descriptors](doc/descriptors.md): all addresses of a wallet in one line of text, also for several signers
* [Transactions](doc/transactions.md): create, read and sign them
* [Taproot](doc/taproot.md): addresses, and how to spend with the key or with a script
* [Network](doc/network.md): how to download blocks with `libbtc_net` (experimental)
* [Building](doc/building.md): dependencies, all options, and cross-compiling
* [Command line tools](doc/tools.md): `bitcointool`, `bitcoin-send-tx` and `bitcoin-spv`
* [Changes for existing users](doc/migration.md)

Work on the library:

* [Architecture](doc/architecture.md): the parts, how to link them, what they need from the system, and the supported platforms
* [Testing](doc/testing.md): the tests, and what they can't check
* [Walkthrough with Bitcoin Core](doc/regtest-walkthrough.md): from the first key to the last spend with the command line tools, checked by Bitcoin Core
* [Benchmarks](doc/benchmarks.md): speed, memory and size, and how they are measured
* [Fuzzing](doc/fuzzing.md): how the fuzz targets work, and what they don't cover
* [Code style](doc/code-style.md): the rules for code and documentation. Run `contrib/format.sh` before you commit
* [Wallet](doc/wallet.md) and [the format of its file](doc/logdb.md) (experimental)
* [SECURITY_REVIEW.md](SECURITY_REVIEW.md): the findings of a review, and their status

Use of AI
---------

This project uses [Claude](https://claude.com) Opus 5.6 or newer, to write and review code, update documentation and for security reviews and code style.

License
-------

libbtc is released under the terms of the MIT license, see [COPYING](COPYING). Some files contain code of other authors, also under the MIT license. [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) has their copyright notices. If you distribute a program that contains libbtc, include both files.
