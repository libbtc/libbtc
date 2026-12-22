# Architecture

libbtc is three libraries and a few example tools. This document explains where the borders are, why they are there, and how to use the parts.

## The parts

```
   bitcointool            bitcoin-send-tx, bitcoin-spv
        |                             |
        |                             v
        |      btc_wallet          btc_net  ------> libevent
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
| `libbtc_net` | `btc_net`, `WITH_NET=ON` | **experimental** | `btc`, libevent | The SPV client trusts its peers, see below. The API is going to change |
| `libbtc_wallet` | `btc_wallet`, `WITH_WALLET=ON` | **experimental** | `btc` | **Not for real funds.** It is going to be rewritten |

Three rules keep the parts independent:

1. **The core knows nothing about the other two.** Nothing in `src/` that belongs to `btc` includes a header of `btc_net` or `btc_wallet`, or has `#ifdef WITH_NET`. The core contains exactly the same code, whether the other two are built or not.
2. **`btc_net` and `btc_wallet` don't know each other.** An application connects them: the network client calls a callback for every transaction, and the wallet offers a function that fits.
3. **The example tools use only the public API.** Code that is shared by the tools and the tests, but isn't useful in a library, is in `src/tools/commontools.c`. It is compiled into the programs.

### Why the experimental parts are off by default

A default setting is a recommendation. [SECURITY_REVIEW.md](../SECURITY_REVIEW.md) lists what is still open in the networking and wallet code. The two most important examples:

* The SPV client doesn't check the proof of work of block headers and doesn't compare the transactions of a block with its merkle root. **Every peer can invent payments** (C-1 and C-2).
* The wallet frees a transaction twice when it is added (H-1), and it stores all private keys unencrypted (H-3).

Whoever wants to sign a transaction shouldn't get this code without asking for it. It also adds the only external dependency.

### Why separate libraries, and not one library with options

With one library, `libbtc.a` could contain anything from "only the core" to "everything", depending on how it was built. An application couldn't rely on `-lbtc`, and the claim "the core has no dependencies" couldn't be checked. Now the linker checks it: the core contains no reference to `btc_net`, `btc_wallet` or libevent, otherwise `bitcointool` wouldn't link in a default build.

## What the core uses from the system

A library that should run on small devices and inside other programs has to be modest. These are all external symbols of `libbtc.a` (Linux x86_64, GCC 12, default options):

| Purpose | Functions | Comment |
|---|---|---|
| Memory | `malloc`, `calloc`, `realloc`, `free` | Can be replaced with `btc_mem_set_mapper` |
| Random numbers | `open`, `read`, `close` | Only reads `RANDOM_DEVICE`. Can be replaced with `btc_rnd_set_mapper` |
| Strings and memory blocks | `memcpy`, `memcmp`, `strlen`, ... | |
| Out of memory | `fprintf`, `exit` | See below |
| Errors in the use of libsecp256k1 | `fprintf`, `abort` | Only after a bug in the caller or broken hardware |
| Helpers for the other two libraries | `fread`, `fflush`, `fdatasync`, `getenv`, `tdelete` | `deser_varlen_file`, `btc_file_commit`, `btc_get_default_datadir`, `btc_btree_tdestroy`. No other function of the core calls them |

To repeat the measurement:

```
nm build/libbtc.a | awk '/ U /{print $2}' | sort -u > undefined
nm build/libbtc.a | awk '/ [TDRBVW] /{print $3}' | sort -u > defined
comm -23 undefined defined
```

**Known gap: the core ends the process when it runs out of memory.** The default allocator in [memory.c](../src/memory.c) prints a message and calls `exit`. This is safe (a failed allocation is never used), but a library shouldn't make that decision. A custom allocator can handle the situation in its own way, for example with `longjmp` or a reset of the device. It must not return `NULL`, because many functions can't report that. Changing this means that every function that allocates needs a way to report an error. It is tracked as L-8 in the security review.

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

The order matters for static libraries without these tools: `-lbtc_net -lbtc_wallet -lbtc -levent_core`, users before the libraries they use.

## Taproot

libbtc can create Taproot addresses and spend from them with the key. For scripts, it has the signature hash, but **no script trees and control blocks yet**. The application has to provide them.

| Header | Functions |
|---|---|
| `ecc_key.h`, `bip32.h` | `btc_pubkey_getaddr_p2tr` and `btc_hdnode_get_p2tr_address`: the address of a key without scripts (BIP86) |
| `taproot.h` | `btc_taproot_tweak_pubkey` and `btc_taproot_tweak_privkey`: from the internal key to the output key, with or without a Merkle root |
| `base58.h` | `btc_p2tr_addr_from_output_key`: the address of an output key |
| `ecc.h` | X-only public keys, Schnorr signatures (BIP340) and the tweaking of keys |
| `tx.h` | `btc_tx_sign_taproot_key`: sign an input with the key |
| `tx.h` | `btc_tx_sighash_taproot` and `btc_tx_sighash_tapscript`: the hash to sign, for the key (BIP341) and for a script (BIP342) |
| `tx.h` | `btc_tx_sighash_cache_init`: the part of these hashes that all inputs share |
| `taproot.h` | `btc_tapleaf_hash`: the hash of a script, which is part of the signature hash. If there is only one script, it is also the Merkle root |
| `hash.h` | `btc_tagged_hash`, for example for the hash of two branches (`TapBranch`) |

The first address of a wallet:

```c
btc_hdnode root, node;
char address[BTC_ADDRESS_MAX_SIZE];

btc_ecc_start();
if (btc_hdnode_deserialize(xprv, &btc_chainparams_main, &root) &&
    btc_hd_generate_key(&node, "m/86h/0h/0h/0/0", root.private_key, root.chain_code, false) &&
    btc_hdnode_get_p2tr_address(&node, &btc_chainparams_main, address, sizeof(address)))
    puts(address);
btc_ecc_stop();
```

There are two different keys, and they are easy to mix up. The *internal key* belongs to the owner. The *output key* is in the address, and is the internal key after tweaking. `btc_pubkey_getaddr_p2tr` takes the internal key and tweaks it, `btc_p2tr_addr_from_output_key` takes the output key and doesn't change it. `btc_tx_sign_taproot_key` takes the private key of the internal key.

### Signing

A Taproot signature commits to the amounts and scripts of **all** outputs that the transaction spends, also for the inputs of other people. So the functions need a vector with one `btc_tx_out` for each input, in the same order. This example signs all inputs of a transaction with the same key:

```c
btc_bool sign_all(btc_tx* tx, const vector* spent_outputs, const btc_key* key)
{
    btc_tx_sighash_cache cache;
    if (!btc_tx_sighash_cache_init(&cache, tx, spent_outputs))
        return false;
    for (size_t i = 0; i < tx->vin->len; i++)
        if (btc_tx_sign_taproot_key(tx, spent_outputs, &cache, i, key, NULL, SIGHASH_DEFAULT) != BTC_SIGN_OK)
            return false;
    return true;
}
```

* `NULL` in front of the hash type is the Merkle root. It means that the output has no scripts, as in BIP86. Otherwise, the application has to know the Merkle root, because the output doesn't show it.
* The cache can be `NULL` too. Then each signature calculates the shared hashes again, which is slow for a transaction with many inputs. After a change of the transaction or of the spent outputs, the cache has to be initialized again. Signatures don't count as a change.
* If the key doesn't belong to the output, `btc_tx_sign_taproot_key` returns `BTC_SIGN_NO_KEY_MATCH` and doesn't sign. `btc_tx_sign_input` returns the same result, but signs anyway.
* The address and amount of a spent output have to come from a source that you trust, for example your own node. With a wrong value, the signature is invalid.

## Changes for existing users

These changes break the API or the build of an application. They are collected for version 0.2.

| Before | Now |
|---|---|
| A plain `cmake` build contained networking and wallet | Add `-DWITH_NET=ON -DWITH_WALLET=ON` |
| `-lbtc` for everything | `-lbtc_net` and `-lbtc_wallet` in front of `-lbtc` |
| `<btc/tool.h>` (`gen_privatekey`, `hd_derive`, ...) | Not part of the library any more. These were helpers for `bitcointool`, one of them printed to stdout. Use `ecc_key.h` and `bip32.h`, [commontools.c](../src/tools/commontools.c) shows how |
| `safe_malloc` | `btc_malloc`, which can use a custom allocator |
| `<logdb/*.h>` | Removed, see [liblogdb](https://github.com/liblogdb/liblogdb) |
| `WITH_LOGDB` | Removed |
| `btc_script_classify` returned `BTC_TX_NONSTANDARD` for a Taproot output | It returns the new type `BTC_TX_WITNESS_V1_TAPROOT`. The other values are the same as before |
| `btc_tx_sign_input` returned a useless ECDSA signature for a Taproot output | It returns `BTC_SIGN_UNKNOWN_SCRIPT_TYPE` and doesn't sign |
| `bitcointool` printed no Taproot address | `pubfrompriv`, `addrfrompub`, `hdprintkey` and `hdderive` print an additional line with it, which matters if a script reads the output |

A build directory remembers its options. In an existing one, networking and wallet stay enabled until you change it.
