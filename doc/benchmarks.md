# Benchmarks and size

How fast is libbtc, how much memory does it need, and what is in the binary? This document has the numbers, explains how they were measured, and what they don't tell. Everything can be repeated with the tools in this repository.

Contents: [Summary](#summary) · [Profiles](#two-profiles-fast-and-small) · [Size](#size) · [Speed](#speed) · [Memory](#memory) · [Comparison](#comparison-with-libwally-core-and-bitcoin-core) · [What we learned](#what-we-learned) · [Method](#method) · [Repeat it](#repeat-the-measurements)

## Summary

* The core library has **1.40 MB** of code and constants, or about **160 KB** in the `small` profile ([partly calculated](#size)). A program that derives a key and signs a transaction needs 1.33 MB or **103 KB**.
* 76% of the size of the `fast` profile is a single table of 1 MiB, which speeds up the verification of signatures.
* The `small` profile is 9 times smaller. On a desktop CPU, verifying takes 42% and signing 47% longer.
* An ECDSA signature needs about 2.1 KB of stack, verifying one about 5.2 KB. Signing a transaction with one input takes 2.8 KB of stack and 0.8 KB of heap for SegWit, and 5.8 KB and 0.7 KB for Taproot. Tweaking the key and verifying the new signature need as much stack there as verifying an ECDSA signature.
* Compared with libwally-core, elliptic curve operations take the same time (both use libsecp256k1). libbtc is much faster at SHA256 and Base58 and at the hash for legacy inputs, and slower at reading and writing transactions, because it allocates memory in many small pieces. On Ryzen, signing a complete transaction takes 6% to 11% longer with SegWit or a few legacy inputs, and 33% to 35% longer with Taproot, where libbtc calculates the public key more often than necessary. With 100 legacy inputs, or 100 SegWit inputs without a cache, libbtc is faster (6% and 8%).

The numbers of libbtc are from 2026-12-23, version 0.1 (development version) with libsecp256k1 v0.8.0. The ones of libwally-core and Bitcoin Core, and the tables for the window sizes, are from 2026-12-21.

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

And one ECDSA signature, by the size of the signing table:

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
| libsecp256k1, code | 149,309 | 55,287 |
| Hashes (SHA256, SHA512, RIPEMD160, HMAC) | 39,164 | 37,362 |
| Keys and addresses | 24,709 | 22,056 |
| Transactions, scripts, blocks | 23,151 | 19,516 |
| Containers, memory, random numbers, utilities | 6,851 | 5,741 |
| Taproot | 2,468 | 2,267 |
| **`libbtc.a`, constant** | **1,382,292** | **144,789** |
| `libbtc.a`, static RAM | 4,912 | 4,944 |
| **Program that signs, constant** | **1,327,343** | **103,489** |
| Program that signs, static RAM | 1,056 | 1,088 |

Four things have changed since this measurement, and none of the numbers in this section was measured again on Linux:

* **AES was removed.** The table is already without it. The numbers for `libbtc.a` in the next two sections still contain about 5 KB of it.
* **The transaction builder, `address.h` and the other functions for complete tasks were added.** They aren't in the table. On macOS arm64, they make the `small` library 7.5 KB larger. The summary adds this to the number above, so 145 KB become about 152 KB. A program that doesn't use these functions doesn't get larger.
* **The functions with static hex buffers were removed.** The library needs 4 KB less static RAM. For Linux with clang 22 (cross-compiled), it went from 4,488 to 392 bytes in the `fast` profile, and from 4,512 to 416 in the `small` one. The constant part changed by less than 0.2%.
* **ChaCha20-Poly1305, scrypt and PBKDF2 were added.** With the same compiler, they make the library 9.4 KB larger in the `fast` profile, and 7.5 KB in the `small` one. The summary adds this too. Here as well, a program that doesn't use them doesn't get larger.

*Constant* is code and constant data. A microcontroller keeps it in flash memory. *Static RAM* is data that can change. Debug information isn't counted, because it isn't loaded.

The *program that signs* is [size_sign.c](../bench/size_sign.c). It does what a signing device does: derive a key from a seed (BIP84), parse a transaction, sign it and serialize the result. An empty program has 1,737 bytes in the same measurement.

### Why the program is smaller than the library

A linker takes whole object files from a static library. One used function in `utils.c` brings all the others with it. The flags `-ffunction-sections -fdata-sections` give each function its own section, and `-Wl,--gc-sections` removes the sections nobody uses. libbtc is compiled this way, but **the application has to use the linker flag too**, otherwise it has no effect. On macOS the flag is `-Wl,-dead_strip`, and the compiler doesn't need any.

| `bitcointool`, Linux | without | with |
|---|---|---|
| `fast` | 1,407,293 | 1,375,222 |
| `small` | 165,179 | 140,906 |

### Other influences

| Variant | `libbtc.a`, constant |
|---|---|
| `small` | 150,161 |
| `small`, without SHA256 CPU instructions (`WITH_SHA256_HW=OFF`) | 147,717 |
| `small` with `-fcf-protection=full -fstack-clash-protection`, which Ubuntu enables by default. CMake sets the second one on Linux since then | 152,309 |
| `small` with clang 14 instead of GCC 12 | 253,662 |
| tables of `small`, but `-O3` (`Release`) | 306,214 |

The compiler matters as much as the options. In particular, `-Os` of clang still inlines a lot of the field arithmetic of libsecp256k1. Try more than one compiler if you need the smallest result.

### Limits in CI

CI builds both profiles on Linux and fails if one of them gets larger than this:

| | `fast` | `small` |
|---|---|---|
| Library | 1,430,000 | 165,000 |
| Static RAM of the library | 5,120 | 5,120 |
| Program that signs | 1,360,000 | 115,000 |

The numbers in CI are larger than the ones above, because Ubuntu 26.04 has GCC 15 and enables more hardening flags by default. This adds about 1%.

A limit is not a goal. It is there to make growth a decision: whoever needs more changes the limit in [ci.yml](../.github/workflows/ci.yml), and explains why.

## Speed

Median time of one operation in nanoseconds. Lower is better.

| Operation | Ryzen `fast` | Ryzen `small` | Ryzen libwally | M4 `fast` | M4 `small` | M4 libwally |
|---|---|---|---|---|---|---|
| `sha256_1mb` | 392,507 | 392,823 | 1,722,127 | 343,930 | 357,688 | 1,579,625 |
| `sha256d_80b` | 85.8 | 101 | 368 | 70.4 | 70.5 | 327 |
| `sha512_1mb` | 1,184,520 | 1,174,296 | 3,145,174 | 1,043,984 | 1,102,578 | 1,004,516 |
| `hmac_sha512_37b` | 642 | 716 | 1,685 | 548 | 580 | 546 |
| `ripemd160_32b` | 93.5 | 108 | 106 | 93.0 | 100 | 90.7 |
| `hash160_33b` | 128 | 147 | 233 | 121 | 128 | 205 |
| `ecc_start` | 20,966 | 28,801 | - | 21,238 | 24,562 | - |
| `pubkey_create` | 10,986 | 18,274 | 10,848 | 7,544 | 9,055 | 7,353 |
| `ecdsa_sign` | 15,126 | 22,276 | 15,106 | 11,759 | 13,308 | 11,366 |
| `ecdsa_verify` | 23,546 | 33,410 | 23,797 | 13,760 | 17,522 | 14,070 |
| `ecdsa_sign_recoverable` | 15,138 | 22,497 | 15,061 | 11,429 | 13,453 | 11,410 |
| `ecdsa_recover` | 24,487 | 35,477 | 24,646 | 14,574 | 18,169 | 14,693 |
| `schnorr_sign` | 43,711 | 67,518 | 43,665 | 27,789 | 34,352 | 27,396 |
| `schnorr_verify` | 23,680 | 33,330 | 23,828 | 13,948 | 17,704 | 13,987 |
| `bip32_from_seed` | 11,808 | 18,944 | 12,896 | 8,062 | 9,731 | 8,146 |
| `bip32_private_child` | 11,983 | 19,182 | 12,944 | 8,409 | 9,821 | 8,159 |
| `bip32_public_child` | 19,689 | 28,172 | 20,922 | 12,378 | 15,717 | 12,578 |
| `bip32_path_5_levels` | 71,071 | 114,034 | 64,214 | 48,492 | 58,794 | 40,382 |
| `xpub_encode` | 484 | 861 | 4,807 | 587 | 599 | 5,201 |
| `xpub_decode` | 3,432 | 3,874 | 4,211 | 2,744 | 2,809 | 3,354 |
| `p2pkh_encode` | 162 | 257 | 659 | 162 | 179 | 684 |
| `p2pkh_decode` | 170 | 204 | 343 | 219 | 209 | 354 |
| `p2wpkh_encode` | 112 | 115 | 164 | 234 | 210 | 256 |
| `p2wpkh_decode` | 127 | 153 | 144 | 120 | 272 | 132 |
| `p2tr_address` | 18,111 | 27,214 | 18,667 | 11,602 | 15,228 | 11,905 |
| `wif_decode` | 260 | 311 | 460 | 297 | 292 | 445 |
| `classify_p2pkh` | 39.1 | 46.7 | 5.0 | 26.1 | 28.4 | 3.6 |
| `classify_p2wpkh` | 23.3 | 26.5 | 5.2 | 15.0 | 17.0 | 3.3 |
| `classify_2of3_multisig` | 52.8 | 58.3 | 11.4 | 33.6 | 38.3 | 4.1 |
| `tx_parse_2in_2out` | 506 | 578 | 447 | 566 | 642 | 336 |
| `tx_serialize_2in_2out` | 204 | 215 | 60.4 | 165 | 184 | 65.3 |
| `txid_2in_2out` | 244 | 257 | 504 | 217 | 226 | 461 |
| `sighash_legacy_1in` | 237 | 268 | 513 | 207 | 209 | 470 |
| `sign_tx_legacy_1in` | 29,718 | 45,230 | 26,754 | 22,538 | 24,981 | 19,719 |
| `sighash_legacy_10in` | 504 | 564 | 1,255 | 418 | 426 | 1,161 |
| `sign_tx_legacy_10in` | 297,981 | 452,961 | 273,878 | 224,551 | 249,000 | 202,883 |
| `sighash_legacy_100in` | 3,104 | 3,558 | 8,453 | 2,379 | 2,374 | 7,782 |
| `sign_tx_legacy_100in` | 3,235,512 | 4,820,694 | 3,450,911 | 2,486,125 | 2,676,438 | 2,673,500 |
| `sighash_legacy_1000in` | 29,324 | 33,604 | 81,134 | 22,401 | 21,960 | 74,560 |
| `sighash_segwit_1in` | 424 | 470 | 1,387 | 345 | 344 | 1,262 |
| `sign_tx_segwit_1in` | 30,060 | 45,440 | 27,859 | 23,084 | 25,102 | 20,625 |
| `sighash_segwit_10in` | 652 | 718 | 1,998 | 524 | 521 | 1,842 |
| `sign_tx_segwit_10in` | 300,917 | 454,738 | 283,470 | 229,621 | 253,863 | 211,516 |
| `sighash_segwit_100in` | 3,114 | 3,408 | 8,941 | 2,397 | 2,406 | 8,318 |
| `sign_tx_segwit_100in` | 3,248,206 | 4,817,956 | 3,532,800 | 2,516,719 | 2,731,375 | 2,749,969 |
| `sighash_segwit_1000in` | 27,439 | 30,026 | 77,471 | 21,190 | 21,052 | 72,128 |
| `sign_tx_segwit_cached_1in` | 30,097 | 45,600 | 28,019 | 23,114 | 25,704 | 20,780 |
| `sign_tx_segwit_cached_10in` | 297,652 | 452,337 | 270,577 | 229,824 | 251,324 | 199,141 |
| `sign_tx_segwit_cached_100in` | 2,977,162 | 4,522,978 | 2,708,704 | 2,271,344 | 2,512,344 | 1,993,312 |
| `sighash_taproot_1in` | 183 | 201 | 390 | 145 | 148 | 349 |
| `sign_tx_taproot_1in` | 96,688 | 152,470 | 72,724 | 75,168 | 85,015 | 46,502 |
| `sighash_taproot_10in` | 183 | 201 | 404 | 153 | 148 | 356 |
| `sign_tx_taproot_10in` | 964,433 | 1,523,703 | 716,560 | 765,188 | 838,500 | 457,859 |
| `sighash_taproot_100in` | 183 | 201 | 610 | 151 | 148 | 444 |
| `sign_tx_taproot_100in` | 9,646,052 | 15,226,457 | 7,203,758 | 7,614,750 | 8,360,000 | 4,596,812 |
| `sighash_taproot_1000in` | 183 | 201 | 2,702 | 151 | 148 | 1,410 |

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

Half the distance between the fastest and the slowest sample is typically 0.3% (at most 8%) on Ryzen and 3% to 4% on M4. The M4 is a laptop that ran on battery next to other programs, and single samples took much longer there. In particular, it was busier than when libwally was measured, so libbtc looks up to 10% slower next to libwally in the M4 columns than it is. Use the Ryzen columns to compare the two, and don't read anything into small differences.

## Memory

For a single operation with the `fast` profile on Ryzen. *Heap* is the largest amount in use at the same time, *allocations* is how often memory was requested.

| Operation | libbtc heap | allocations | stack | libwally heap | allocations | stack |
|---|---|---|---|---|---|---|
| `sha256_1mb` | 0 | 0 | 224 | 0 | 0 | 328 |
| `hmac_sha512_37b` | 0 | 0 | 1,000 | 0 | 0 | 1,216 |
| `ripemd160_32b` | 0 | 0 | 392 | 0 | 0 | 372 |
| `hash160_33b` | 0 | 0 | 456 | 0 | 0 | 436 |
| `pubkey_create` | 0 | 0 | 1,648 | 0 | 0 | 1,536 |
| `ecdsa_sign` | 0 | 0 | 2,096 | 0 | 0 | 2,144 |
| `ecdsa_verify` | 0 | 0 | 5,200 | 0 | 0 | 5,344 |
| `ecdsa_recover` | 0 | 0 | 5,264 | 0 | 0 | 5,408 |
| `schnorr_sign` | 0 | 0 | 5,168 | 0 | 0 | 5,360 |
| `schnorr_verify` | 0 | 0 | 5,056 | 0 | 0 | 5,280 |
| `bip32_from_seed` | 0 | 0 | 1,856 | 0 | 0 | 1,872 |
| `bip32_private_child` | 0 | 0 | 2,064 | 0 | 0 | 1,792 |
| `bip32_public_child` | 0 | 0 | 5,264 | 0 | 0 | 5,232 |
| `bip32_path_5_levels` | 0 | 0 | 2,240 | 0 | 0 | 3,280 |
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
| `tx_parse_2in_2out` | 1,232 | 29 | 544 | 628 | 13 | 528 |
| `tx_serialize_2in_2out` | 2,072 | 2 | 368 | 370 | 1 | 272 |
| `txid_2in_2out` | 2,072 | 2 | 416 | 0 | 0 | 2,552 |
| `sighash_legacy_1in` | 56 | 2 | 528 | 0 | 0 | 1,048 |
| `sign_tx_legacy_1in` | 668 | 23 | 2,656 | 343 | 6 | 2,432 |
| `sighash_legacy_10in` | 56 | 2 | 512 | 0 | 0 | 1,048 |
| `sign_tx_legacy_10in` | 2,964 | 132 | 2,656 | 1,950 | 15 | 2,432 |
| `sighash_legacy_100in` | 56 | 2 | 528 | 0 | 0 | 1,048 |
| `sign_tx_legacy_100in` | 26,180 | 1,215 | 2,656 | 18,010 | 105 | 2,432 |
| `sighash_legacy_1000in` | 56 | 2 | 528 | 0 | 0 | 1,048 |
| `sighash_segwit_1in` | 0 | 0 | 696 | 0 | 0 | 1,256 |
| `sign_tx_segwit_1in` | 800 | 25 | 2,656 | 558 | 13 | 2,432 |
| `sighash_segwit_10in` | 0 | 0 | 696 | 0 | 0 | 1,256 |
| `sign_tx_segwit_10in` | 4,752 | 152 | 2,656 | 2,650 | 85 | 2,432 |
| `sighash_segwit_100in` | 0 | 0 | 696 | 0 | 0 | 1,256 |
| `sign_tx_segwit_100in` | 44,528 | 1,415 | 2,656 | 23,572 | 805 | 2,432 |
| `sighash_segwit_1000in` | 0 | 0 | 696 | 0 | 0 | 1,256 |
| `sign_tx_segwit_cached_1in` | 800 | 25 | 2,816 | 1,198 | 18 | 2,336 |
| `sign_tx_segwit_cached_10in` | 4,752 | 152 | 2,816 | 3,290 | 90 | 2,336 |
| `sign_tx_segwit_cached_100in` | 44,528 | 1,415 | 2,816 | 24,212 | 810 | 2,336 |
| `sighash_taproot_1in` | 0 | 0 | 928 | 0 | 0 | 1,000 |
| `sign_tx_taproot_1in` | 744 | 19 | 5,776 | 1,252 | 19 | 5,632 |
| `sighash_taproot_10in` | 0 | 0 | 928 | 0 | 0 | 1,000 |
| `sign_tx_taproot_10in` | 3,904 | 92 | 5,776 | 2,836 | 73 | 5,632 |
| `sighash_taproot_100in` | 0 | 0 | 928 | 0 | 0 | 1,000 |
| `sign_tx_taproot_100in` | 35,760 | 815 | 5,776 | 18,676 | 613 | 5,632 |
| `sighash_taproot_1000in` | 0 | 0 | 928 | 0 | 0 | 1,000 |

What this doesn't include: the heap header of `malloc` (usually 8 to 16 bytes for each allocation), and 216 bytes for the context of libsecp256k1, which exists once per process and uses `malloc` directly.

`txid_2in_2out` was measured before the library calculated the size of a transaction in advance. Now it needs 280 bytes of heap instead of 2,072.

The `small` profile needs the same heap. Its stack is almost the same too, except for verifying (4,712 instead of 5,200 bytes) and signing Taproot inputs (5,304 instead of 5,776 bytes).

## Comparison with libwally-core and Bitcoin Core

### libwally-core

[libwally-core](https://github.com/ElementsProject/libwally-core) 1.6.1 is the closest relative: a C library for wallets, with a bundled libsecp256k1. It is in the tables above. It was compiled with the same compiler, `-O2`, the same table sizes and without support for Elements. Both programs use the same test data and the same framework, and they compare their results with the same expected values.

The operations are the same, the APIs are not. This is what to keep in mind:

* Signatures: libwally works with compact signatures. The benchmark adds the conversion from and to DER, because libbtc works with DER.
* `bip32_*_child`: libwally calculates the hash160 of the child, libbtc the one of the parent. That is one hash per step in both cases.
* libwally offers more than libbtc (PSBT, descriptors, BIP39, and others), so the size of the two libraries isn't compared here.
* Schnorr signatures: both libraries verify a new signature before they return it.
* `sign_tx_taproot_Nin`: libbtc also compares the key with the spent output, and gets new random numbers from the system for each signature. With libwally, the application does that, and the benchmark doesn't include it.
* `sighash_taproot_Nin` and the names with `cached`: libwally has a cache too, and it is used here.
* SHA256: libwally has SSE4 code for x86_64, which was active on Ryzen, and portable C for other CPUs. It doesn't use the SHA256 instructions that both CPUs have. It can use Mbed TLS instead of its own code, which wasn't measured.

### Bitcoin Core

[Bitcoin Core](https://github.com/bitcoin/bitcoin) v32.1, `bench_bitcoin`, on the M4. Core's benchmarks measure different units of work, so only these can be compared:

| Operation | libbtc `fast` | Bitcoin Core | Comment |
|---|---|---|---|
| SHA256, MB/s | 2,908 | 2,868 | Both use the instructions of the CPU |
| SHA512, MB/s | 958 | 939 | Both plain C or C++ |
| Verify a P2WPKH input, ns | 13,760 + about 340 | 15,046 | libbtc: `ecdsa_verify` + `sighash_segwit_1in`. Core: the whole script interpreter |

`SignTransactionECDSA` of Core takes 60,735 ns, compared with 23,084 ns for `sign_tx_segwit_1in`. **This doesn't mean that libbtc is faster.** Core does more: it looks up the key, signs again until the signature is one byte shorter ("low R"), verifies the signature, and runs the finished script. When this was measured, libbtc did nothing of that for ECDSA. Now it does the second and the third. Verifying a new signature protects the key against faults of the hardware and is worth its time.

## What we learned

**Elliptic curves: nothing to win.** All three projects use the same library, and the differences are within the noise. The only choice is between speed and size.

**The hash for legacy inputs is quadratic.** The cost of `sighash_legacy_Nin` grows with N, and it is needed N times. Going from 10 to 100 inputs makes the hash 6 times more expensive (504 to 3,104 ns), and there are 10 times as many. That is a property of Bitcoin. BIP143 and BIP341 were made so that the common hashes can be calculated once. `btc_tx_sighash_cache` keeps them: a Taproot input then takes 183 ns, in a transaction with 1 or with 1,000 inputs. This is what it means for signing 100 SegWit inputs (Ryzen):

| | µs | Heap | Allocations |
|---|---|---|---|
| `btc_tx_sign_input` | 3,248 | 44,528 | 1,415 |
| `btc_tx_sign_input_prevouts` with the cache | 2,977 | 44,528 | 1,415 |

So the cache saves about 2.7 µs for each of these inputs, and the difference grows with the size of the transaction.

**Hashing directly is worth it.** All signature hashes pass the fields of the transaction to SHA256 directly, without a serialized copy. The hash for SegWit and Taproot inputs doesn't need the heap at all. The one for legacy inputs only needs 56 bytes for the script, also with 1,000 inputs, and takes 36% to 46% of the time of libwally (Ryzen).

**Parsing still makes too many small allocations.** A transaction with two inputs takes 29 of them, libwally needs 13. On a small device this also fragments the heap. A single block for each transaction would be better, but the structs are part of the public API, and applications change them.

**Signing a Taproot input calculates too many public keys.** `sign_tx_taproot_1in` takes 97 µs on Ryzen, libwally needs 73 µs. libbtc calculates the internal public key twice. It calculates the output key three times: while tweaking, to compare it with the spent output, and again for the signature. libwally calculates the first one once and the second one twice. Each of the two additional calculations takes 11 µs. The functions for the single steps would have to pass on the key pair to avoid that.

**`btc_script_classify` prefers simple code.** It splits the script into a list of operations on the stack and compares the list with patterns, without the heap. libwally compares the bytes, which is 4 to 8 times faster. For P2PKH that is a difference of 34 ns for each output. Comparing the bytes would need a second copy of all patterns, because `btc_script_classify_ops` works with the list.

**`btc_hd_generate_key` does unnecessary work.** It derives the public key of the master key first, even if only the private key of the child is needed. That is one more multiplication for every call, which explains the difference in `bip32_path_5_levels` (71.1 instead of about 60 µs).

**Base58 and SHA256 are good.** Encoding an extended public key takes 484 ns, a tenth of the time of libwally. SHA256 uses the instructions of the CPU and is as fast as in Bitcoin Core.

**`small` loses about half of its speed to `-Os`, not to the small tables.** On Ryzen, the small tables alone make verifying 22% slower, together with `-Os` it is 42%. For signing it is 16% and 47%. If there is a bit more space, `-O2` with small tables is a good compromise.

**Hashes are 25% of the small library.** SHA256, SHA512 and RIPEMD160 are unrolled for speed. A compact version could save about 20 KB in the `small` profile (an estimate, not measured).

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
