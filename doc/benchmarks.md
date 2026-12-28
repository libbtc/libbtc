# Benchmarks and size

How fast is libbtc, how much memory does it need, and what is in the binary? This document has the numbers, explains how they were measured, and what they don't tell. Everything can be repeated with the tools in this repository.

Contents: [Summary](#summary) · [Profiles](#two-profiles-fast-and-small) · [Size](#size) · [Speed](#speed) · [Memory](#memory) · [Comparison](#comparison-with-libwally-core-and-bitcoin-core) · [What we learned](#what-we-learned) · [Method](#method) · [Repeat it](#repeat-the-measurements)

## Summary

* The core library has **1.44 MB** of code and constants, or **189 KB** in the `small` profile. A program that derives a key and signs a transaction needs 1.33 MB or **106 KB**.
* 73% of the size of the `fast` profile is a single table of 1 MiB, which speeds up the verification of signatures.
* The `small` profile is 7.6 times smaller. On a desktop CPU, verifying takes 44% and signing 55% longer.
* On Ryzen, an ECDSA signature takes 62 µs, and verifying one 24 µs. Calculating the signature is only [a part of it](#what-we-learned): libbtc tries again until R is low, and verifies the result.
* Creating or verifying an ECDSA signature needs about 5.4 KB of stack. Signing a transaction with one input takes 6.3 KB of stack and 0.9 KB of heap for SegWit, and 5.8 KB and 0.7 KB for Taproot.
* Compared with libwally-core, the single elliptic curve operations take the same time (both use libsecp256k1). libbtc is much faster at SHA256 and Base58 and at the hash for legacy inputs, and slower at reading and writing transactions, because it allocates memory in many small pieces. On Ryzen, signing a complete transaction with ECDSA takes 2.1 to 2.8 times as long, because libwally does neither of the two additional steps by default. With Taproot, it takes 29% to 30% longer, because libbtc calculates the public key more often than necessary.

The numbers of libbtc are from 2026-12-27, version 0.1 (development version) with libsecp256k1 v0.8.0. The ones of libwally-core and Bitcoin Core, and the tables for the window sizes, are from 2026-12-21.

| Name in this document | CPU | System | Compiler |
|---|---|---|---|
| Ryzen | AMD Ryzen 7 7700 | Debian 12, Linux 6.1 | GCC 12.2 |
| M4 | Apple M4 Max | macOS | Apple clang 21 |

Neither of them is a microcontroller. **libbtc has not been measured on one yet**, and the relations between the numbers will be different there.

## Two profiles: fast and small

```
cmake -S . -B build                             # fast, the default
cmake -S . -B build-small -DLIBBTC_PROFILE=small
```

A profile is a set of defaults for three settings. Each one can be changed on its own, for example `-DLIBBTC_PROFILE=small -DECMULT_WINDOW_SIZE=8`.

| Setting | `fast` | `small` | Meaning |
|---|---|---|---|
| `CMAKE_BUILD_TYPE` | `RelWithDebInfo` (`-O2`) | `MinSizeRel` (`-Os`) | Optimization of the compiler |
| `ECMULT_WINDOW_SIZE` | 15 (1 MiB) | 4 (512 bytes) | Table for verifying and for deriving public keys |
| `ECMULT_GEN_KB` | 86 | 2 | Table for signing and for creating public keys, in KiB |

**The results are identical**, only time and size change. Both profiles run the same tests.

### What the tables are

The slow part of elliptic curve cryptography is the multiplication of a point with a number of 256 bits. It consists of about 256 doublings and many additions. The number of additions gets smaller if multiples of the point are known in advance. For the generator point G, which is the same for all of Bitcoin, they can be calculated when the library is written, and be part of the binary.

* **Verifying** calculates `a*G + b*P`. The table for G contains odd multiples of G and of 2^128 * G. `ECMULT_WINDOW_SIZE` is the number of bits that are looked up at once. Each step doubles the table and saves less than the one before. The table for the public key P can't be prepared, so it is always small and is calculated on the stack.
* **Signing** calculates `k*G`, and k is a secret. The time and the memory access must not depend on it. Therefore every lookup reads *all* entries of a block of the table, which limits its useful size.

### Which window size?

Time of one ECDSA verification (Ryzen, `-O2`, signing table 86 KiB):

| `ECMULT_WINDOW_SIZE` | Table | µs | Compared with 15 |
|---|---|---|---|
| 2 | 128 B | 33.9 | +42% |
| 3 | 256 B | 31.3 | +31% |
| **4 (`small`)** | 512 B | 29.2 | +22% |
| 5 | 1 KiB | 28.1 | +18% |
| 6 | 2 KiB | 26.2 | +10% |
| 7 | 4 KiB | 26.2 | +10% |
| 8 | 8 KiB | 25.0 | +5% |
| 9 | 16 KiB | 24.7 | +3% |
| 10 | 32 KiB | 24.7 | +3% |
| 11 | 64 KiB | 24.2 | +1% |
| 12 | 128 KiB | 24.1 | +1% |
| 13 | 256 KiB | 23.9 | 0% |
| 14 | 512 KiB | 24.2 | +1% |
| **15 (`fast`)** | 1 MiB | 23.9 | |

And one ECDSA signature, by the size of the signing table. This is a single attempt, and the signature isn't verified:

| `ECMULT_GEN_KB` | µs | Compared with 86 |
|---|---|---|
| **2 (`small`)** | 17.5 | +16% |
| 22 | 15.7 | +4% |
| **86 (`fast`)** | 15.1 | |

The last 768 KiB of the table are worth less than the noise of this measurement. The benchmark even favours large tables: it does nothing else, so the table stays in the cache of the CPU. In a real program it competes with other data.

We still keep 15 and 86 as the defaults, because they are the defaults of libsecp256k1, which its developers test the most. **If the size of the binary matters at all, `-DECMULT_WINDOW_SIZE=8` is the better choice:** 1 MB less for about 5%.

## Size

Bytes of the static library, Linux x86_64, GCC 12:

| Part | `fast` | `small` |
|---|---|---|
| libsecp256k1, tables | 1,136,640 | 2,560 |
| libsecp256k1, code | 149,584 | 55,307 |
| Hashes and encryption (SHA256, SHA512, RIPEMD160, HMAC, ChaCha20-Poly1305, scrypt, PBKDF2) | 50,391 | 44,449 |
| Keys, addresses, seed words, descriptors and signed messages | 59,281 | 52,337 |
| Transactions, scripts, blocks | 32,015 | 25,923 |
| Containers, memory, random numbers, utilities | 7,464 | 6,182 |
| Taproot | 2,820 | 2,601 |
| **`libbtc.a`, constant** | **1,438,195** | **189,359** |
| `libbtc.a`, static RAM | 400 | 432 |
| **Program that signs, constant** | **1,333,500** | **105,794** |
| Program that signs, static RAM | 1,072 | 1,104 |

*Constant* is code and constant data. A microcontroller keeps it in flash memory. *Static RAM* is data that can change. Debug information isn't counted, because it isn't loaded.

The *program that signs* is [size_sign.c](../bench/size_sign.c). It does what a signing device does: derive a key from a seed (BIP84), parse a transaction, sign it and serialize the result. An empty program has 1,737 bytes in the same measurement.

13 KB of the keys and addresses are the word list of BIP39, and descriptors need 15 KB, or 12 KB in the `small` profile. A program that doesn't use them doesn't contain them, like this one: it has exactly the same size as before both were added.

### Why the program is smaller than the library

A linker takes whole object files from a static library. One used function in `utils.c` brings all the others with it. The flags `-ffunction-sections -fdata-sections` give each function its own section, and `-Wl,--gc-sections` removes the sections nobody uses. libbtc is compiled this way, but **the application has to use the linker flag too**, otherwise it has no effect. On macOS the flag is `-Wl,-dead_strip`, and the compiler doesn't need any.

| `bitcointool`, Linux | without | with |
|---|---|---|
| `fast` | 1,470,678 | 1,447,352 |
| `small` | 218,562 | 200,702 |

### Other influences

| Variant | `libbtc.a`, constant |
|---|---|
| `small` | 189,359 |
| `small`, without SHA256 CPU instructions (`WITH_SHA256_HW=OFF`) | 186,915 |
| `small` with `-fcf-protection=full`, which Ubuntu enables by default | 191,978 |
| `small` with clang 14 instead of GCC 12 | 293,961 |
| tables of `small`, but `-O3` (`Release`) | 344,819 |

The compiler matters as much as the options. In particular, `-Os` of clang still inlines a lot of the field arithmetic of libsecp256k1. Try more than one compiler if you need the smallest result.

### Limits in CI

CI builds both profiles on Linux and fails if one of them gets larger than this:

| | `fast` | `small` |
|---|---|---|
| Library | 1,470,000 | 195,000 |
| Static RAM of the library | 5,120 | 5,120 |
| Program that signs | 1,360,000 | 115,000 |

The numbers in CI are larger than the ones above, because Ubuntu has a newer compiler and enables more hardening flags by default. The size of the library depends on the version of GCC, here with the packages of Ubuntu 24.04 and 26.04:

| `libbtc.a`, constant | `fast` | `small` |
|---|---|---|
| GCC 12 (Debian 12, like above) | 1,438,195 | 189,359 |
| GCC 13 | 1,444,976 | 191,213 |
| GCC 14 | 1,463,472 | 192,241 |
| GCC 15 | 1,462,084 | 191,736 |

So a limit needs some space above the size with GCC 12, otherwise CI fails without any growth.

A limit is not a goal. It is there to make growth a decision: whoever needs more changes the limit in [ci.yml](../.github/workflows/ci.yml), and explains why.

## Speed

Median time of one operation in nanoseconds. Lower is better.

| Operation | Ryzen `fast` | Ryzen `small` | Ryzen libwally | M4 `fast` | M4 `small` | M4 libwally |
|---|---|---|---|---|---|---|
| `sha256_1mb` | 392,691 | 392,861 | 1,722,127 | 346,367 | 343,543 | 1,579,625 |
| `sha256d_80b` | 85.4 | 105 | 368 | 68.7 | 68.9 | 327 |
| `sha512_1mb` | 1,172,494 | 1,182,131 | 3,145,174 | 1,055,844 | 1,059,156 | 1,004,516 |
| `hmac_sha512_37b` | 639 | 752 | 1,685 | 554 | 567 | 546 |
| `ripemd160_32b` | 92.9 | 108 | 106 | 93.2 | 97.5 | 90.7 |
| `hash160_33b` | 126 | 145 | 233 | 121 | 124 | 205 |
| `ecc_start` | 18,464 | 27,020 | - | 13,939 | 16,715 | - |
| `pubkey_create` | 10,864 | 18,765 | 10,848 | 7,530 | 8,782 | 7,353 |
| `ecdsa_sign` | 62,030 | 95,850 | 15,106 | 42,653 | 50,404 | 11,366 |
| `ecdsa_verify` | 23,766 | 34,141 | 23,797 | 13,849 | 17,483 | 14,070 |
| `ecdsa_sign_recoverable` | 50,290 | 77,078 | 15,061 | 34,114 | 40,367 | 11,410 |
| `ecdsa_recover` | 24,403 | 35,318 | 24,646 | 14,690 | 17,827 | 14,693 |
| `schnorr_sign` | 43,367 | 68,506 | 43,665 | 27,667 | 33,673 | 27,396 |
| `schnorr_verify` | 23,574 | 33,355 | 23,828 | 13,950 | 17,132 | 13,987 |
| `bip32_from_seed` | 11,692 | 19,590 | 12,896 | 8,070 | 9,333 | 8,146 |
| `bip32_private_child` | 11,874 | 19,756 | 12,944 | 8,237 | 9,562 | 8,159 |
| `bip32_public_child` | 19,610 | 28,216 | 20,922 | 12,325 | 15,426 | 12,578 |
| `bip32_path_5_levels` | 70,306 | 117,514 | 64,214 | 48,825 | 56,458 | 40,382 |
| `xpub_encode` | 479 | 861 | 4,807 | 580 | 582 | 5,201 |
| `xpub_decode` | 3,413 | 3,876 | 4,211 | 2,745 | 2,763 | 3,354 |
| `p2pkh_encode` | 160 | 256 | 659 | 163 | 173 | 684 |
| `p2pkh_decode` | 167 | 201 | 343 | 217 | 204 | 354 |
| `p2wpkh_encode` | 112 | 115 | 164 | 217 | 202 | 256 |
| `p2wpkh_decode` | 126 | 155 | 144 | 117 | 262 | 132 |
| `p2tr_address` | 18,029 | 27,246 | 18,667 | 11,573 | 15,122 | 11,905 |
| `wif_decode` | 250 | 306 | 460 | 287 | 289 | 445 |
| `classify_p2pkh` | 38.7 | 43.6 | 5.0 | 24.8 | 28.1 | 3.6 |
| `classify_p2wpkh` | 21.0 | 24.6 | 5.2 | 14.3 | 15.9 | 3.3 |
| `classify_2of3_multisig` | 50.9 | 55.0 | 11.4 | 32.4 | 36.5 | 4.1 |
| `tx_parse_2in_2out` | 469 | 528 | 447 | 524 | 578 | 336 |
| `tx_serialize_2in_2out` | 196 | 222 | 60.4 | 153 | 192 | 65.3 |
| `txid_2in_2out` | 147 | 195 | 504 | 140 | 142 | 461 |
| `sighash_legacy_1in` | 231 | 262 | 513 | 196 | 202 | 470 |
| `sign_tx_legacy_1in` | 73,612 | 114,709 | 26,754 | 51,424 | 59,883 | 19,719 |
| `sighash_legacy_10in` | 498 | 562 | 1,255 | 404 | 413 | 1,161 |
| `sign_tx_legacy_10in` | 723,161 | 1,124,650 | 273,878 | 502,109 | 585,539 | 202,883 |
| `sighash_legacy_100in` | 3,088 | 3,532 | 8,453 | 2,273 | 2,338 | 7,782 |
| `sign_tx_legacy_100in` | 7,562,337 | 11,655,754 | 3,450,911 | 5,227,688 | 6,096,375 | 2,673,500 |
| `sighash_legacy_1000in` | 29,246 | 33,336 | 81,134 | 21,101 | 21,899 | 74,560 |
| `sighash_segwit_1in` | 429 | 468 | 1,387 | 312 | 346 | 1,262 |
| `sign_tx_segwit_1in` | 73,730 | 114,165 | 27,859 | 51,572 | 59,760 | 20,625 |
| `sighash_segwit_10in` | 650 | 716 | 1,998 | 487 | 519 | 1,842 |
| `sign_tx_segwit_10in` | 754,461 | 1,173,292 | 283,470 | 527,039 | 613,320 | 211,516 |
| `sighash_segwit_100in` | 3,098 | 3,381 | 8,941 | 2,292 | 2,325 | 8,318 |
| `sign_tx_segwit_100in` | 7,405,249 | 11,437,752 | 3,532,800 | 5,135,812 | 5,980,312 | 2,749,969 |
| `sighash_segwit_1000in` | 27,285 | 29,881 | 77,471 | 20,188 | 20,250 | 72,128 |
| `sign_tx_segwit_cached_1in` | 73,843 | 114,302 | 28,019 | 51,596 | 59,800 | 20,780 |
| `sign_tx_segwit_cached_10in` | 751,008 | 1,170,434 | 270,577 | 524,930 | 610,719 | 199,141 |
| `sign_tx_segwit_cached_100in` | 7,132,257 | 11,144,834 | 2,708,704 | 4,923,062 | 5,765,625 | 1,993,312 |
| `sighash_taproot_1in` | 182 | 201 | 390 | 140 | 144 | 349 |
| `sign_tx_taproot_1in` | 93,674 | 151,161 | 72,724 | 62,144 | 75,562 | 46,502 |
| `sighash_taproot_10in` | 182 | 203 | 404 | 140 | 144 | 356 |
| `sign_tx_taproot_10in` | 935,036 | 1,508,968 | 716,560 | 617,453 | 752,398 | 457,859 |
| `sighash_taproot_100in` | 182 | 201 | 610 | 140 | 144 | 444 |
| `sign_tx_taproot_100in` | 9,362,763 | 15,106,435 | 7,203,758 | 6,189,000 | 7,522,875 | 4,596,812 |
| `sighash_taproot_1000in` | 182 | 201 | 2,702 | 140 | 144 | 1,410 |

What the names mean:

| Name | Operation |
|---|---|
| `sha256_1mb`, `sha512_1mb` | Hash of 1,000,000 bytes |
| `sha256d_80b` | Double SHA256 of a block header |
| `hmac_sha512_37b` | The hash of one BIP32 step |
| `hash160_33b` | RIPEMD160 of SHA256 of a public key |
| `ecc_start` | `btc_ecc_stop` and `btc_ecc_start`, including the randomization of the context |
| `pubkey_create` | Public key of a private key |
| `ecdsa_sign`, `ecdsa_verify` | With a DER signature and a serialized public key, including the conversion |
| `schnorr_sign`, `schnorr_verify` | BIP340. Signing includes verifying the new signature |
| `bip32_*_child` | One derivation step |
| `bip32_path_5_levels` | From the master key to `m/84'/0'/0'/0/0`, including parsing the path |
| `p2pkh_encode`, ... | Address from a hash, and back |
| `p2tr_address` | Taproot address from a public key, including the tweak |
| `classify_*` | Find out the type of a script |
| `tx_*`, `txid_*` | A transaction with 2 inputs, 2 outputs and witness data |
| `sighash_*_Nin` | The hash that gets signed, for **one** input of a transaction with N inputs |
| `sighash_taproot_Nin` | The same with a `btc_tx_sighash_cache` that is already filled |
| `sign_tx_*_Nin` | Parse a transaction with N inputs and sign **all** of them |
| `sign_tx_segwit_cached_Nin`, `sign_tx_taproot_Nin` | The same with one `btc_tx_sighash_cache` and `btc_tx_sign_input_prevouts` |

Half the distance between the fastest and the slowest sample is typically 0.3% (at most 4%) on Ryzen and 1.7% (at most 25%) on M4. The M4 is a laptop with other programs, and libwally was measured on another day. Use the Ryzen columns to compare the two, and don't read anything into small differences.

## Memory

For a single operation with the `fast` profile on Ryzen. *Heap* is the largest amount in use at the same time, *allocations* is how often memory was requested.

| Operation | libbtc heap | allocations | stack | libwally heap | allocations | stack |
|---|---|---|---|---|---|---|
| `sha256_1mb` | 0 | 0 | 224 | 0 | 0 | 328 |
| `hmac_sha512_37b` | 0 | 0 | 1,032 | 0 | 0 | 1,216 |
| `ripemd160_32b` | 0 | 0 | 376 | 0 | 0 | 372 |
| `hash160_33b` | 0 | 0 | 440 | 0 | 0 | 436 |
| `pubkey_create` | 0 | 0 | 1,648 | 0 | 0 | 1,536 |
| `ecdsa_sign` | 0 | 0 | 5,376 | 0 | 0 | 2,144 |
| `ecdsa_verify` | 0 | 0 | 5,200 | 0 | 0 | 5,344 |
| `ecdsa_recover` | 0 | 0 | 5,264 | 0 | 0 | 5,408 |
| `schnorr_sign` | 0 | 0 | 5,168 | 0 | 0 | 5,360 |
| `schnorr_verify` | 0 | 0 | 5,056 | 0 | 0 | 5,280 |
| `bip32_from_seed` | 0 | 0 | 1,856 | 0 | 0 | 1,872 |
| `bip32_private_child` | 0 | 0 | 2,064 | 0 | 0 | 1,792 |
| `bip32_public_child` | 0 | 0 | 5,264 | 0 | 0 | 5,232 |
| `bip32_path_5_levels` | 0 | 0 | 2,432 | 0 | 0 | 3,280 |
| `xpub_encode` | 112 | 1 | 816 | 112 | 1 | 1,160 |
| `xpub_decode` | 132 | 1 | 1,472 | 0 | 0 | 1,568 |
| `p2pkh_encode` | 36 | 1 | 704 | 35 | 1 | 1,064 |
| `p2pkh_decode` | 132 | 1 | 704 | 0 | 0 | 784 |
| `p2wpkh_encode` | 0 | 0 | 256 | 43 | 1 | 496 |
| `p2wpkh_decode` | 0 | 0 | 352 | 0 | 0 | 784 |
| `p2tr_address` | 0 | 0 | 5,296 | 63 | 1 | 5,232 |
| `wif_decode` | 132 | 1 | 816 | 0 | 0 | 928 |
| `classify_p2pkh` | 0 | 0 | 896 | 0 | 0 | 104 |
| `classify_p2wpkh` | 0 | 0 | 896 | 0 | 0 | 104 |
| `classify_2of3_multisig` | 0 | 0 | 896 | 0 | 0 | 104 |
| `tx_parse_2in_2out` | 1,232 | 29 | 512 | 628 | 13 | 528 |
| `tx_serialize_2in_2out` | 2,072 | 2 | 368 | 370 | 1 | 272 |
| `txid_2in_2out` | 0 | 0 | 432 | 0 | 0 | 2,552 |
| `sighash_legacy_1in` | 56 | 2 | 528 | 0 | 0 | 1,048 |
| `sign_tx_legacy_1in` | 872 | 21 | 6,080 | 343 | 6 | 2,432 |
| `sighash_legacy_10in` | 56 | 2 | 528 | 0 | 0 | 1,048 |
| `sign_tx_legacy_10in` | 4,896 | 112 | 6,080 | 1,950 | 15 | 2,432 |
| `sighash_legacy_100in` | 56 | 2 | 512 | 0 | 0 | 1,048 |
| `sign_tx_legacy_100in` | 45,392 | 1,015 | 6,080 | 18,010 | 105 | 2,432 |
| `sighash_legacy_1000in` | 56 | 2 | 512 | 0 | 0 | 1,048 |
| `sighash_segwit_1in` | 0 | 0 | 696 | 0 | 0 | 1,256 |
| `sign_tx_segwit_1in` | 888 | 23 | 6,080 | 558 | 13 | 2,432 |
| `sighash_segwit_10in` | 0 | 0 | 696 | 0 | 0 | 1,256 |
| `sign_tx_segwit_10in` | 5,056 | 132 | 6,080 | 2,650 | 85 | 2,432 |
| `sighash_segwit_100in` | 0 | 0 | 696 | 0 | 0 | 1,256 |
| `sign_tx_segwit_100in` | 46,992 | 1,215 | 6,080 | 23,572 | 805 | 2,432 |
| `sighash_segwit_1000in` | 0 | 0 | 696 | 0 | 0 | 1,256 |
| `sign_tx_segwit_cached_1in` | 888 | 23 | 6,288 | 1,198 | 18 | 2,336 |
| `sign_tx_segwit_cached_10in` | 5,056 | 132 | 6,288 | 3,290 | 90 | 2,336 |
| `sign_tx_segwit_cached_100in` | 46,992 | 1,215 | 6,288 | 24,212 | 810 | 2,336 |
| `sighash_taproot_1in` | 0 | 0 | 928 | 0 | 0 | 1,000 |
| `sign_tx_taproot_1in` | 744 | 19 | 5,824 | 1,252 | 19 | 5,632 |
| `sighash_taproot_10in` | 0 | 0 | 928 | 0 | 0 | 1,000 |
| `sign_tx_taproot_10in` | 3,904 | 92 | 5,824 | 2,836 | 73 | 5,632 |
| `sighash_taproot_100in` | 0 | 0 | 928 | 0 | 0 | 1,000 |
| `sign_tx_taproot_100in` | 35,760 | 815 | 5,824 | 18,676 | 613 | 5,632 |
| `sighash_taproot_1000in` | 0 | 0 | 928 | 0 | 0 | 1,000 |

What this doesn't include: the heap header of `malloc` (usually 8 to 16 bytes for each allocation), and 216 bytes for the context of libsecp256k1, which exists once per process.

The `small` profile needs the same heap. Its stack is almost the same too, except for verifying (4,712 instead of 5,200 bytes) and signing (5,512 instead of 6,080 bytes for a SegWit input, 5,352 instead of 5,824 for Taproot).

### Memory and time for descriptors

The benchmark doesn't have them. These numbers come from a separate program, with the `fast` profile on Ryzen. The last two are the largest ones that libbtc accepts. *Descriptor* is the heap that it needs until it is freed.

| | Descriptor | Heap for one address | Stack | 1,000 addresses |
|---|---|---|---|---|
| Account with P2WPKH addresses | 296 | 162 | 6,008 | 39 ms |
| Account with P2TR addresses | 296 | 88 | 5,784 | 57 ms |
| 2-of-3 multisig in P2WSH | 776 | 438 | 6,008 | 117 ms |
| 16-of-16 multisig in P2WSH, 7 steps for each key | 2,696 | 2,296 | 6,008 | 2.5 s |
| P2TR with 16 keys in 15 scripts, 7 steps for each key | 2,696 | 1,722 | 6,008 | 2.5 s |

Almost all the time goes into the keys. Each step of a path after the xpub takes 20 µs, so an account needs two of them for an address. libbtc could keep the key before the last step, and would need half the time. It doesn't, so that several threads can use the same descriptor, and because 39 µs for an address are fast enough. Reading the largest descriptor needs 2.8 KB of heap, and writing it 8.3 KB.

Most of the stack is for the last step of the path, which needs 5,192 bytes. With the `small` profile, an address needs up to 5,440 bytes of stack and the same heap.

## Comparison with libwally-core and Bitcoin Core

### libwally-core

[libwally-core](https://github.com/ElementsProject/libwally-core) 1.6.1 is the closest relative: a C library for wallets, with a bundled libsecp256k1. It is in the tables above. It was compiled with the same compiler, `-O2`, the same table sizes and without support for Elements. Both programs use the same test data and the same framework, and they compare their results with the same expected values.

The operations are the same, the APIs are not. This is what to keep in mind:

* Signatures: libwally works with compact signatures. The benchmark adds the conversion from and to DER, because libbtc works with DER.
* `bip32_*_child`: libwally calculates the hash160 of the child, libbtc the one of the parent. That is one hash per step in both cases.
* libwally offers more than libbtc (PSBT, descriptors, BIP39, and others), so the size of the two libraries isn't compared here.
* Schnorr signatures: both libraries verify a new signature before they return it.
* ECDSA signatures: only libbtc does that, and only libbtc tries again until R is low. libwally can do the second one with a flag, which wasn't used here.
* `sign_tx_taproot_Nin`: libbtc also compares the key with the spent output, and gets new random numbers from the system for each signature. With libwally, the application does that, and the benchmark doesn't include it.
* `sighash_taproot_Nin` and the names with `cached`: libwally has a cache too, and it is used here.
* SHA256: libwally has SSE4 code for x86_64, which was active on Ryzen, and portable C for other CPUs. It doesn't use the SHA256 instructions that both CPUs have. It can use Mbed TLS instead of its own code, which wasn't measured.

### Bitcoin Core

[Bitcoin Core](https://github.com/bitcoin/bitcoin) v32.1, `bench_bitcoin`, on the M4. Core's benchmarks measure different units of work, so only these can be compared:

| Operation | libbtc `fast` | Bitcoin Core | Comment |
|---|---|---|---|
| SHA256, MB/s | 2,887 | 2,868 | Both use the instructions of the CPU |
| SHA512, MB/s | 947 | 939 | Both plain C or C++ |
| Verify a P2WPKH input, ns | 13,849 + about 310 | 15,046 | libbtc: `ecdsa_verify` + `sighash_segwit_1in`. Core: the whole script interpreter |

`SignTransactionECDSA` of Core takes 60,735 ns, compared with 51,572 ns for `sign_tx_segwit_1in`. Both sign again until the signature is one byte shorter ("low R"), and verify it. **This doesn't mean that libbtc is faster.** Core does more: it also looks up the key, and runs the finished script.

## What we learned

**Elliptic curves: nothing to win.** All three projects use the same library, and the differences are within the noise. The only choice is between speed and size.

**A safe ECDSA signature takes four times as long as a fast one.** One attempt takes 15 µs on Ryzen. A low R needs two on average, which saves a byte. Then libbtc calculates the public key (11 µs) and verifies the signature (24 µs). This protects the key: a signature with a calculation error, for example because of a hardware fault, can reveal it. `btc_tx_sign_input` calculates the public key once more, to compare it with the output. A wallet signs rarely, so this is worth its time.

**The hash for legacy inputs is quadratic.** The cost of `sighash_legacy_Nin` grows with N, and it is needed N times. Going from 10 to 100 inputs makes the hash 6 times more expensive (498 to 3,088 ns), and there are 10 times as many. That is a property of Bitcoin. BIP143 and BIP341 were made so that the common hashes can be calculated once. `btc_tx_sighash_cache` keeps them: a Taproot input then takes 182 ns, in a transaction with 1 or with 1,000 inputs. This is what it means for signing 100 SegWit inputs (Ryzen):

| | µs | Heap | Allocations |
|---|---|---|---|
| `btc_tx_sign_input` | 7,405 | 46,992 | 1,215 |
| `btc_tx_sign_input_prevouts` with the cache | 7,132 | 46,992 | 1,215 |

So the cache saves about 2.7 µs for each of these inputs, and the difference grows with the size of the transaction.

**Hashing directly is worth it.** All signature hashes pass the fields of the transaction to SHA256 directly, without a serialized copy. The hash for SegWit and Taproot inputs doesn't need the heap at all. The one for legacy inputs only needs 56 bytes for the script, also with 1,000 inputs, and takes 36% to 45% of the time of libwally (Ryzen).

**Parsing still makes too many small allocations.** A transaction with two inputs takes 29 of them, libwally needs 13. On a small device this also fragments the heap. A single block for each transaction would be better, but the structs are part of the public API, and applications change them.

**Signing a Taproot input calculates too many public keys.** `sign_tx_taproot_1in` takes 94 µs on Ryzen, libwally needs 73 µs. libbtc calculates the internal public key twice. It calculates the output key three times: while tweaking, to compare it with the spent output, and again for the signature. libwally calculates the first one once and the second one twice. Each of the two additional calculations takes 11 µs. The functions for the single steps would have to pass on the key pair to avoid that.

**`btc_script_classify` prefers simple code.** It splits the script into a list of operations on the stack and compares the list with patterns, without the heap. libwally compares the bytes, which is 4 to 8 times faster. For P2PKH that is a difference of 34 ns for each output. Comparing the bytes would need a second copy of all patterns, because `btc_script_classify_ops` works with the list.

**`btc_hd_generate_key` does unnecessary work.** It derives the public key of the master key first, even if only the private key of the child is needed. That is one more multiplication for every call, which explains the difference in `bip32_path_5_levels` (70.3 instead of about 60 µs).

**Base58 and SHA256 are good.** Encoding an extended public key takes 479 ns, a tenth of the time of libwally. SHA256 uses the instructions of the CPU and is as fast as in Bitcoin Core.

**`small` loses about half of its speed to `-Os`, not to the small tables.** On Ryzen, the small tables alone make verifying 22% slower, together with `-Os` it is 44%. For a single attempt to sign, it was 16% and 47%. If there is a bit more space, `-O2` with small tables is a good compromise.

**Hashes and encryption are 25% of the small library.** SHA256, SHA512 and RIPEMD160 are unrolled for speed. A compact version could save about 20 KB in the `small` profile (an estimate, not measured).

## Method

`bench_btc` measures single operations of the public API. The framework is in [bench.c](../bench/bench.c), about 300 lines of C without dependencies, and the operations are in [bench_btc.c](../bench/bench_btc.c).

### Time

1. The operation runs once without being measured, so that caches are filled and lazily bound symbols are resolved.
2. The number of repetitions is doubled until one sample takes at least 20 ms (50 ms with `--long`). This makes the resolution of the clock and the cost of reading it irrelevant.
3. 11 samples are taken (51 with `--long`). The result is the **median**. Unlike the average, it isn't affected by a few samples that were interrupted by another program.
4. The CSV output also has the fastest and the slowest sample. The normal output shows half of their distance in percent.

**Every operation checks its result**, for example against a known address. A benchmark of a function that fails right at the start would show great numbers. It also prevents the compiler from removing the operation.

What can go wrong: laptops get slower when they get warm or run on battery, CPUs change their clock frequency, and other programs compete for the caches. Compare only numbers from the same computer, and repeat a measurement before you believe a difference of a few percent.

### Heap

`bench_btc` replaces the allocator of libbtc with `btc_mem_set_mapper`. Its allocator adds up the sizes. The peak is measured relative to the start of the operation. libwally has the same feature (`wally_set_operations`).

### Stack

There is no function that returns how much stack was used, but it can be made visible:

1. Reserve 1 MiB of memory and fill it with the byte `0xa5`.
2. Start a thread that uses this memory as its stack, and run the operation in it.
3. Look for the first byte that has changed, starting at the unused end.
4. Do the same with an operation that does nothing, and subtract the result.

Embedded developers call this *stack painting*. Two details turned out to be important. A thread needs stack for its own start, which would hide everything that uses less. Therefore 16 KiB are used up before the operation starts. And these 16 KiB have to be written completely, because compilers make an array smaller if only a part of it is used. Test functions with arrays of 16, 104, 1,000 and 10,000 bytes were measured as 32, 128, 1,024 and 10,016 bytes on Linux, and as 48, 136, 1,048 and 10,048 bytes on macOS, so the error is below 50 bytes.

The result is the usage for *this* input. It is not a proven maximum. A tool that analyses the call graph would be needed for that (`-fstack-usage` of GCC is a start). The stack isn't measured on Windows and in builds with sanitizers.

### Size

[size_report.py](../contrib/size_report.py) adds up the output of the `size` command for the object files. *Constant* is `text` + `data`, *static RAM* is `data` + `bss`. Initialized variables count twice, because their initial values have to be stored as well.

## Repeat the measurements

```
cmake -S . -B build-bench -DWITH_BENCH=ON
cmake --build build-bench -j
build-bench/bench_btc                      # everything, about 30 seconds
build-bench/bench_btc ecdsa                # only names that contain "ecdsa"
build-bench/bench_btc --long --csv > result.csv
python3 contrib/size_report.py build-bench # Linux or another system with ELF files
```

`ctest` runs all benchmarks once with `--quick`. That only checks that they work. CI never judges the time: the computers there are shared, and their speed changes from run to run.

For another target, the size can be measured without running anything:

```
SIZE=arm-none-eabi-size python3 contrib/size_report.py build-arm
```

The raw results of the tables above are in [doc/benchmarks/](benchmarks/). For libbtc, `bench_btc --long --csv` ran three times, and each line is the one of the run with the median time. This removes disturbances that last longer than one operation. For libwally, a file is the output of one run.

### libwally-core

[bench_wally.c](../bench/bench_wally.c) isn't part of the normal build, because libbtc shouldn't depend on another library to measure itself. These commands compile it with libwally's single-file build, in a directory next to the source code of libbtc:

```
git clone --recurse-submodules --branch release_1.6.1 https://github.com/ElementsProject/libwally-core wally
mkdir config
cat > config/config.h <<EOF
#define HAVE_INLINE_ASM 1
#define HAVE_MMAP 1
#define HAVE_POSIX_MEMALIGN 1
#define HAVE_SYS_MMAN_H 1
#define HAVE_UNALIGNED_ACCESS 1
#define HAVE_UNISTD_H 1
#ifdef __linux__
#define HAVE_BYTESWAP_H 1
#define HAVE_EXPLICIT_BZERO 1
#else
#define HAVE_MEMSET_S 1
#endif
EOF
FLAGS="-std=gnu99 -O2 -w -D_GNU_SOURCE -DWALLY_ABI_NO_ELEMENTS -DECMULT_WINDOW_SIZE=15 -DCOMB_BLOCKS=43 -DCOMB_TEETH=6
    -Iconfig -Iwally -Iwally/include -Iwally/src -Iwally/src/ccan -Iwally/src/secp256k1/include"
cc $FLAGS -c wally/src/amalgamation/combined.c -o wally.o
cc $FLAGS -Ilibbtc/bench libbtc/bench/bench.c libbtc/bench/bench_wally.c wally.o -pthread -o bench_wally
./bench_wally --long --csv
```

### Bitcoin Core

```
cmake -S . -B build -DBUILD_BENCH=ON
cmake --build build -j
build/bin/bench_bitcoin -filter='SHA256.*|SHA512|SignTransactionECDSA|VerifyScriptP2WPKH'
```
