# Benchmarks and size

How fast is libbtc, how much memory does it need, and what is in the binary? This document has the numbers, explains how they were measured, and what they don't tell. Everything can be repeated with the tools in this repository.

Contents: [Summary](#summary) · [Profiles](#two-profiles-fast-and-small) · [Size](#size) · [Speed](#speed) · [Memory](#memory) · [Comparison](#comparison-with-libwally-core-and-bitcoin-core) · [What we learned](#what-we-learned) · [Method](#method) · [Repeat it](#repeat-the-measurements)

## Summary

* The core library has **1.39 MB** of code and constants, or **150 KB** in the `small` profile. A program that derives a key and signs a transaction needs 1.33 MB or **104 KB**.
* 76% of the size of the `fast` profile is a single table of 1 MiB, which speeds up the verification of signatures.
* The `small` profile is almost 10 times smaller. On a desktop CPU, verifying takes 42% and signing 53% longer.
* Signing needs about 2.6 KB of stack, verifying about 5.2 KB. Signing a transaction with one input needs 2.2 KB of heap.
* Compared with libwally-core, elliptic curve operations take the same time (both use libsecp256k1). libbtc is much faster at SHA256 and Base58, and slower at everything that touches transactions: it allocates too much memory in too many small pieces.

The numbers are from 2026-12-21, libbtc 0.1 (development version) with libsecp256k1 v0.8.0.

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
| Keys and addresses | 24,651 | 21,989 |
| Transactions, scripts, blocks | 22,672 | 19,059 |
| Containers, memory, random numbers, utilities | 6,781 | 5,752 |
| AES | 6,325 | 5,372 |
| Taproot | 2,460 | 2,266 |
| **`libbtc.a`, constant** | **1,388,002** | **149,647** |
| `libbtc.a`, static RAM | 4,912 | 4,944 |
| **Program that signs, constant** | **1,327,999** | **103,925** |
| Program that signs, static RAM | 1,056 | 1,088 |

*Constant* is code and constant data. A microcontroller keeps it in flash memory. *Static RAM* is data that can change. Debug information isn't counted, because it isn't loaded.

The *program that signs* is [size_sign.c](../bench/size_sign.c). It does what a signing device does: derive a key from a seed (BIP84), parse a transaction, sign it and serialize the result. An empty program has 1,737 bytes in the same measurement.

### Why the program is smaller than the library

A linker takes whole object files from a static library. One used function in `utils.c` brings all the others with it. The flags `-ffunction-sections -fdata-sections` give each function its own section, and `-Wl,--gc-sections` removes the sections nobody uses. libbtc is compiled this way, but **the application has to use the linker flag too**, otherwise it has no effect. On macOS the flag is `-Wl,-dead_strip`, and the compiler doesn't need any.

| `bitcointool`, Linux | without | with |
|---|---|---|
| `fast` | 1,406,830 | 1,376,357 |
| `small` | 164,732 | 141,815 |

### Other influences

| Variant | `libbtc.a`, constant |
|---|---|
| `small` | 149,647 |
| `small`, without SHA256 CPU instructions (`WITH_SHA256_HW=OFF`) | 147,203 |
| `small` with `-fcf-protection=full -fstack-clash-protection`, which Ubuntu enables by default | 151,803 |
| `small` with clang 14 instead of GCC 12 | 252,890 |
| tables of `small`, but `-O3` (`Release`) | 305,172 |

The compiler matters as much as the options. In particular, `-Os` of clang still inlines a lot of the field arithmetic of libsecp256k1. Try more than one compiler if you need the smallest result.

### Limits in CI

CI builds both profiles on Linux and fails if one of them gets larger than this:

| | `fast` | `small` |
|---|---|---|
| Library | 1,400,000 | 155,000 |
| Static RAM of the library | 5,120 | 5,120 |
| Program that signs | 1,360,000 | 115,000 |

A limit is not a goal. It is there to make growth a decision: whoever needs more changes the limit in [ci.yml](../.github/workflows/ci.yml), and explains why.

## Speed

Median time of one operation in nanoseconds. Lower is better.

| Operation | Ryzen `fast` | Ryzen `small` | Ryzen libwally | M4 `fast` | M4 `small` | M4 libwally |
|---|---|---|---|---|---|---|
| `sha256_1mb` | 392,498 | 392,870 | 1,727,280 | 346,664 | 353,020 | 1,605,219 |
| `sha256d_80b` | 85.3 | 105 | 370 | 71.2 | 67.1 | 333 |
| `sha512_1mb` | 1,177,431 | 1,176,243 | 3,129,298 | 1,103,016 | 1,061,688 | 1,020,969 |
| `hmac_sha512_37b` | 638 | 714 | 1,722 | 576 | 562 | 556 |
| `ripemd160_32b` | 92.9 | 109 | 107 | 98.5 | 96.2 | 91.2 |
| `hash160_33b` | 127 | 146 | 233 | 125 | 124 | 210 |
| `ecc_start` | 20,889 | 29,212 | - | 21,984 | 23,433 | - |
| `pubkey_create` | 10,912 | 18,654 | 10,898 | 7,652 | 8,745 | 7,393 |
| `ecdsa_sign` | 15,068 | 22,984 | 15,301 | 11,749 | 12,852 | 11,513 |
| `ecdsa_verify` | 23,460 | 33,395 | 23,990 | 14,150 | 17,051 | 14,071 |
| `ecdsa_sign_recoverable` | 15,066 | 22,922 | 15,277 | 11,733 | 12,870 | 11,474 |
| `ecdsa_recover` | 24,522 | 33,899 | 24,848 | 15,055 | 17,793 | 14,804 |
| `bip32_from_seed` | 11,780 | 19,459 | 12,954 | 8,154 | 9,322 | 8,189 |
| `bip32_private_child` | 11,921 | 19,813 | 13,034 | 8,311 | 9,506 | 8,254 |
| `bip32_public_child` | 19,612 | 28,302 | 21,038 | 12,560 | 15,476 | 12,505 |
| `bip32_path_5_levels` | 70,549 | 117,256 | 64,618 | 49,157 | 56,161 | 40,508 |
| `xpub_encode` | 482 | 858 | 4,808 | 594 | 579 | 5,190 |
| `xpub_decode` | 3,433 | 3,873 | 4,224 | 2,771 | 2,718 | 3,343 |
| `p2pkh_encode` | 162 | 255 | 652 | 163 | 173 | 677 |
| `p2pkh_decode` | 169 | 202 | 347 | 216 | 203 | 350 |
| `p2wpkh_encode` | 112 | 115 | 164 | 218 | 202 | 249 |
| `p2wpkh_decode` | 127 | 154 | 145 | 120 | 263 | 133 |
| `wif_decode` | 253 | 312 | 470 | 291 | 287 | 446 |
| `classify_p2pkh` | 125 | 134 | 4.5 | 157 | 168 | 3.6 |
| `classify_p2wpkh` | 73.7 | 79.9 | 4.7 | 102 | 102 | 3.3 |
| `classify_2of3_multisig` | 164 | 178 | 12.4 | 222 | 242 | 4.1 |
| `tx_parse_2in_2out` | 499 | 543 | 464 | 547 | 611 | 349 |
| `tx_serialize_2in_2out` | 219 | 209 | 60.9 | 152 | 183 | 66.3 |
| `txid_2in_2out` | 246 | 256 | 506 | 197 | 210 | 458 |
| `sighash_legacy_1in` | 560 | 633 | 515 | 634 | 694 | 469 |
| `sign_tx_legacy_1in` | 30,064 | 46,220 | 27,074 | 22,735 | 25,127 | 19,691 |
| `sighash_legacy_10in` | 1,516 | 1,792 | 1,259 | 1,678 | 1,811 | 1,162 |
| `sign_tx_legacy_10in` | 310,428 | 472,332 | 277,162 | 236,148 | 260,785 | 202,871 |
| `sighash_legacy_100in` | 16,990 | 18,500 | 8,420 | 12,014 | 12,972 | 7,802 |
| `sign_tx_legacy_100in` | 4,781,768 | 6,596,713 | 3,486,960 | 3,452,188 | 3,760,375 | 2,677,219 |
| `sighash_legacy_1000in` | 163,129 | 183,752 | 80,532 | 112,727 | 124,359 | 74,241 |
| `sighash_segwit_1in` | 763 | 864 | 1,402 | 850 | 919 | 1,249 |
| `sign_tx_segwit_1in` | 30,259 | 46,335 | 28,231 | 22,998 | 25,432 | 20,611 |
| `sighash_segwit_10in` | 1,663 | 2,006 | 2,018 | 1,863 | 1,974 | 1,831 |
| `sign_tx_segwit_10in` | 313,612 | 477,378 | 286,897 | 241,000 | 266,043 | 210,168 |
| `sighash_segwit_100in` | 15,912 | 17,760 | 8,995 | 11,862 | 12,782 | 8,252 |
| `sign_tx_segwit_100in` | 5,240,502 | 7,060,972 | 3,567,771 | 3,770,188 | 4,144,000 | 2,747,469 |
| `sighash_segwit_1000in` | 153,079 | 171,416 | 77,948 | 111,045 | 119,193 | 71,540 |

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

Half the distance between the fastest and the slowest sample is typically 0.2% (at most 3.5%) on Ryzen and 2% (at most 10%) on M4. Don't read anything into smaller differences.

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
| `ecdsa_recover` | 0 | 0 | 5,408 | 0 | 0 | 5,408 |
| `bip32_from_seed` | 0 | 0 | 1,856 | 0 | 0 | 1,872 |
| `bip32_private_child` | 0 | 0 | 2,064 | 0 | 0 | 1,792 |
| `bip32_public_child` | 0 | 0 | 5,248 | 0 | 0 | 5,232 |
| `bip32_path_5_levels` | 0 | 0 | 2,240 | 0 | 0 | 3,280 |
| `xpub_encode` | 112 | 1 | 816 | 112 | 1 | 1,160 |
| `xpub_decode` | 132 | 1 | 1,472 | 0 | 0 | 1,568 |
| `p2pkh_encode` | 36 | 1 | 704 | 35 | 1 | 1,064 |
| `p2pkh_decode` | 132 | 1 | 704 | 0 | 0 | 784 |
| `p2wpkh_encode` | 0 | 0 | 256 | 43 | 1 | 496 |
| `p2wpkh_decode` | 0 | 0 | 352 | 0 | 0 | 784 |
| `wif_decode` | 132 | 1 | 800 | 0 | 0 | 928 |
| `classify_p2pkh` | 300 | 8 | 400 | 0 | 0 | 104 |
| `classify_p2wpkh` | 228 | 5 | 352 | 0 | 0 | 104 |
| `classify_2of3_multisig` | 403 | 11 | 384 | 0 | 0 | 104 |
| `tx_parse_2in_2out` | 1,232 | 29 | 544 | 628 | 13 | 528 |
| `tx_serialize_2in_2out` | 2,072 | 2 | 368 | 370 | 1 | 272 |
| `txid_2in_2out` | 2,072 | 2 | 416 | 0 | 0 | 2,552 |
| `sighash_legacy_1in` | 1,632 | 26 | 624 | 0 | 0 | 1,048 |
| `sign_tx_legacy_1in` | 2,248 | 56 | 2,592 | 343 | 6 | 2,432 |
| `sighash_legacy_10in` | 3,136 | 71 | 640 | 0 | 0 | 1,048 |
| `sign_tx_legacy_10in` | 6,976 | 912 | 2,592 | 1,950 | 15 | 2,432 |
| `sighash_legacy_100in` | 25,600 | 524 | 688 | 0 | 0 | 1,048 |
| `sign_tx_legacy_100in` | 64,928 | 54,315 | 2,592 | 18,010 | 105 | 2,432 |
| `sighash_legacy_1000in` | 234,112 | 5,027 | 896 | 0 | 0 | 1,048 |
| `sighash_segwit_1in` | 1,608 | 28 | 688 | 0 | 0 | 1,256 |
| `sign_tx_segwit_1in` | 2,224 | 58 | 2,592 | 558 | 13 | 2,432 |
| `sighash_segwit_10in` | 3,400 | 73 | 672 | 0 | 0 | 1,256 |
| `sign_tx_segwit_10in` | 10,128 | 1,112 | 2,592 | 2,650 | 85 | 2,432 |
| `sighash_segwit_100in` | 24,648 | 525 | 708 | 0 | 0 | 1,256 |
| `sign_tx_segwit_100in` | 92,752 | 74,215 | 2,592 | 23,572 | 805 | 2,432 |
| `sighash_segwit_1000in` | 266,056 | 5,031 | 656 | 0 | 0 | 1,256 |

What this doesn't include: the heap header of `malloc` (usually 8 to 16 bytes for each allocation), and 216 bytes for the context of libsecp256k1, which exists once per process and uses `malloc` directly.

The `small` profile needs the same heap. Its stack is almost the same too, except for verifying (4,712 instead of 5,200 bytes).

## Comparison with libwally-core and Bitcoin Core

### libwally-core

[libwally-core](https://github.com/ElementsProject/libwally-core) 1.6.1 is the closest relative: a C library for wallets, with a bundled libsecp256k1. It is in the tables above. It was compiled with the same compiler, `-O2`, the same table sizes and without support for Elements. Both programs use the same test data and the same framework, and they compare their results with the same expected values.

The operations are the same, the APIs are not. This is what to keep in mind:

* Signatures: libwally works with compact signatures. The benchmark adds the conversion from and to DER, because libbtc works with DER.
* `bip32_*_child`: libwally calculates the hash160 of the child, libbtc the one of the parent. That is one hash per step in both cases.
* libwally offers more than libbtc (PSBT, descriptors, Taproot, BIP39, and others), so the size of the two libraries isn't compared here.
* SHA256: libwally has SSE4 code for x86_64, which was active on Ryzen, and portable C for other CPUs. It doesn't use the SHA256 instructions that both CPUs have. It can use Mbed TLS instead of its own code, which wasn't measured.

### Bitcoin Core

[Bitcoin Core](https://github.com/bitcoin/bitcoin) v32.1, `bench_bitcoin`, on the M4. Core's benchmarks measure different units of work, so only these can be compared:

| Operation | libbtc `fast` | Bitcoin Core | Comment |
|---|---|---|---|
| SHA256, MB/s | 2,885 | 2,868 | Both use the instructions of the CPU |
| SHA512, MB/s | 907 | 939 | Both plain C or C++ |
| Verify a P2WPKH input, ns | 14,150 + about 850 | 15,046 | libbtc: `ecdsa_verify` + `sighash_segwit_1in`. Core: the whole script interpreter |

`SignTransactionECDSA` of Core takes 60,735 ns, compared with 22,998 ns for `sign_tx_segwit_1in`. **This doesn't mean that libbtc is faster.** Core does more: it looks up the key, signs again until the signature is one byte shorter ("low R"), verifies the signature, and runs the finished script. libbtc does nothing of that. Verifying a new signature protects the key against faults of the hardware and is worth its time.

## What we learned

**Elliptic curves: nothing to win.** All three projects use the same library, and the differences are within the noise. The only choice is between speed and size.

**The hash for the signature is quadratic.** The cost of `sighash_*_Nin` grows with N, and it is needed N times. Going from 10 to 100 inputs makes the hash 10 times more expensive (1,663 to 15,912 ns), and there are 10 times as many. With 100 inputs, 30% of the time for signing is hashing, not cryptography. For legacy inputs that is a property of Bitcoin. For SegWit it is a property of our code: BIP143 was made so that the common hashes can be calculated once. `btc_tx_sighash` calculates them again for every input. libwally does too in this benchmark, but without copying the transaction, so it needs half the time. The planned fix is a cache for each transaction, which Taproot needs as well.

**Too many small allocations.** Parsing a transaction with two inputs takes 29 allocations, and signing one with 100 inputs takes 74,215. `btc_tx_sighash` copies the whole transaction for each input. On a small device this also fragments the heap.

**`btc_script_classify` is 20 to 40 times slower than necessary.** It first splits the script into a list of operations and then compares the list with patterns. libwally compares the bytes, without any allocation. It is a matter of 125 ns, but a scan of the block chain calls it for every output.

**`btc_hd_generate_key` does unnecessary work.** It derives the public key of the master key first, even if only the private key of the child is needed. That is one more multiplication for every call, which explains the difference in `bip32_path_5_levels` (70.5 instead of about 60 µs).

**Base58 and SHA256 are good.** Encoding an extended public key takes 482 ns, a tenth of the time of libwally. SHA256 uses the instructions of the CPU and is as fast as in Bitcoin Core.

**`small` loses about half of its speed to `-Os`, not to the small tables.** On Ryzen, the small tables alone make verifying 22% slower, together with `-Os` it is 42%. For signing it is 16% and 53%. If there is a bit more space, `-O2` with small tables is a good compromise.

**Hashes are 26% of the small library.** SHA256, SHA512 and RIPEMD160 are unrolled for speed. A compact version could save about 20 KB in the `small` profile (an estimate, not measured).

None of this has been changed yet. These numbers are the baseline for the next steps.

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

The raw results of the tables above are in [doc/benchmarks/](benchmarks/). Every file is the output of `--long --csv`.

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
