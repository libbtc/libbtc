# libbtc Security Review

**Scope:** all first-party C code that the CMake build compiled at the reviewed commit: `src/*.c`, `src/logdb/*.c`, `src/tools/*.c` and `include/btc/*.h`. I also read the parts of vendored `trezor-crypto` that libbtc called (base58, segwit_addr, hasher, memzero) and the libsecp256k1 glue. I did not audit libsecp256k1 itself. `logdb` and `trezor-crypto` have been removed since.
**Commit reviewed:** `92c44b2` (master), 2026-12-21.
**Status of the findings:** branch `wallet-encryption`, 2026-12-23 (see [section 0](#0-status-after-the-fixes))

---

## 0. Status after the fixes

The core library, the network client and the wallet are fixed. Sections 1 to 6 and Appendix A describe the reviewed commit `92c44b2`, and their links lead to the code of that commit. Many files have moved since, see [0.5](#05-split-into-three-libraries). The status below each heading describes the current code.

**In scope:** keys, BIP32, base58/bech32, scripts, transactions, signing, serialization, RNG, memory helpers, AES (removed since), the P2P message codec (`protocol.c`), `bitcointool`, option parsing of `bitcoin-send-tx`, CMake and tests.
**Fixed in a second step:** the network client (`net.c`, `netspv.c`, `headersdb_file.c`, `bitcoin-spv.c`, `bitcoin-send-tx.c`). The SPV client, its headers database and the handling of connections were rewritten. All findings about them are fixed, except for a part of M-21 (see [0.8](#08-the-network-client)).
**Fixed in a third step:** the wallet (`wallet.c`), which was rewritten, see [0.10](#010-the-wallet). **Do not rely on it for real funds:** it is new, and nobody has reviewed it yet. The network client is safe to run against malicious peers as far as we know, but it hasn't been used much, so it stays experimental.

| Severity | Total | Fixed | Partly fixed | Deferred | Accepted |
|---|---|---|---|---|---|
| Critical | 2 | 2 | 0 | 0 | 0 |
| High | 12 | 12 | 0 | 0 | 0 |
| Medium | 22 | 20 | 2 | 0 | 0 |
| Low / Info | 25 | 21 | 3 | 0 | 1 |

While fixing, 35 more issues were found (1 high, 13 medium, 21 low), all fixed. See [section 7](#7-additional-findings).

### 0.1 Still open in the core

* `utils_hex_to_bin` and `utils_bin_to_hex` do not know the size of the output buffer. The `btc_pubkey_getaddr_*` functions expect `BTC_ADDRESS_MAX_SIZE` (100) bytes.

### 0.2 API and behaviour changes

* These functions were `void` and now return `bool`: `btc_ecc_start` (header), `btc_ecc_get_pubkey`, `btc_pubkey_from_key`, `btc_privkey_encode_wif`, `btc_hdnode_fill_public_key`, `btc_hdnode_serialize_public`, `btc_hdnode_serialize_private`, `btc_hdnode_get_p2pkh_address`. Existing calls still compile, but should check the result.
* WIFs of uncompressed keys are refused. `btc_key` cannot store that flag, so the derived addresses were wrong.
* `btc_pubkey_get_hex` needs a buffer of 67 bytes (was 66).
* `btc_tx_sign_input` returns the new code `BTC_SIGN_FAILED` if signing fails, and `BTC_SIGN_NO_KEY_MATCH` for a P2SH script that is not the P2SH-P2WPKH of the key.
* `deser_varlen` refuses non-canonical values and values above 0x02000000. The result is 0 on failure.
* `utils_hex_to_bin` returns length 0 for invalid hex instead of replacing invalid characters with 0.
* `struct btc_btree_node` is gone, `btc_btree_tdestroy` became a normal library function (and later an internal one of the wallet), `btc_decode_op_n` was removed, `btc_script_build_witnessprogram` was added.
* `bitcointool`: wrong numbers, unknown commands and trailing transaction data are errors. `hdderive` keeps the depth of the parent key. `hdprintkey` prints the real P2WPKH address.
* CMake: `-fstack-protector-strong`, `_FORTIFY_SOURCE=2` (option `WITH_FORTIFY`), RELRO/now link flags on Linux and other Unix systems, implicit function declarations and insecure format strings are errors.

* Network client: `btc_spv_client_discover_peers` returns `bool`, false if there is no usable address. An address without a port gets the default one of the chain. `btc_node_receive` is new and takes the bytes of a peer without a socket. [doc/migration.md](doc/migration.md) has the complete list.
* The strings of `btc_get_peers_from_dns` have to be freed with `btc_free`.
* The headers database has a new interface in `headersdb.h`. `headersdb_file.h` only contains `btc_headers_db_interface_file`. The format of the file is the same, but headers in it are checked while loading.
* `bitcoin-spv`: every option that needs a value gets one now, `--timeout` was removed, and the exit code is 1 after an error.
* Together with the new wallet: random numbers come from a function of the system instead of `/dev/urandom`, `utils_hex_to_uint8` and `utils_uint8_to_hex` are gone (static buffers), `btc_script_op_free` also frees the operation, and `btc_tx_in_copy` and `btc_tx_out_copy` free the old content of the destination.

### 0.3 How the fixes were checked

The fixes were first checked on macOS arm64 with Apple clang 21, as listed here. Since then, CI runs the tests on every push: on Linux with GCC and clang, with ASan/UBSan and valgrind, on 32 bit, arm64 and big endian (s390x), on Windows (MinGW, without networking), FreeBSD and WebAssembly. All 23 jobs passed for `41a473d6`. **Visual Studio is not tested.**

The commits of the branch `wallet` were tested before their first run in CI: on macOS arm64 (release, ASan/UBSan, shared libraries) and on Debian 12 x86-64 (GCC 12 and clang 14, ASan/UBSan, valgrind, without the SHA instructions, without networking), and with Bitcoin Core 32.1 on macOS. For Windows, 32 bit and s390x, they were only compiled.

* The unit tests pass in the default build and under ASan/UBSan, where the original suite aborted. `tooltests.py` passes with the default build. The regression tests for the findings are in [test/security_tests.c](test/security_tests.c).
* Official test vectors were added: BIP143, BIP350 addresses and BIP32 vector 5 (invalid keys).
* 19 proof-of-concept cases, most of them for the additional findings, were run before and after the fixes. The in-scope cases of [Appendix A](#appendix-a--proof-of-concept-results) are covered by the new unit tests.
* A mutation fuzzer ran for 60 to 90 seconds per target and seed under ASan/UBSan (transactions, scripts, keys and addresses, P2P messages, logdb) without a finding. Parsed transactions had to serialize to the identical bytes, and both logdb backends were compared with a simple model. Coverage-guided fuzzing was added later, see [0.7](#07-fuzz-targets).
* `leaks` reports no leaks for the unit tests and the fuzz targets.
* Builds without wallet, tools and/or networking compile (5 combinations). The unit tests also pass in the three without networking.

### 0.4 Removal of trezor-crypto

`src/trezor-crypto` was replaced by a small C port of the hash functions of Bitcoin Core v32.1 (`sha256*.c`, `sha512.c`, `hmac.c`, `ripemd160.c`) and our own `base58.c`. `segwit_addr.c` was moved to `src/`, including the bech32m patch. This fixed N-23, N-24 and N-25.

| Old API | New API |
|---|---|
| `sha256_Init/Update/Final/Raw`, `SHA256_CTX` | `btc_sha256_init/update/final/raw`, `btc_sha256_ctx` |
| `sha512_Init/Update/Final/Raw`, `SHA512_CTX` | `btc_sha512_init/update/final/raw`, `btc_sha512_ctx` |
| `SHA256_DIGEST_LENGTH`, `SHA256_BLOCK_LENGTH`, same for SHA512 | with the prefix `BTC_` |
| `hmac_sha256`, `hmac_sha512` | `btc_hmac_sha256`, `btc_hmac_sha512` |
| `segwit_addr_encode`, `segwit_addr_decode` | `btc_segwit_addr_encode`, `btc_segwit_addr_decode` |
| SHA1, `*_End`, `*_Data`, `*_Transform`, `*_prepare`, streaming HMAC, `bech32_encode/decode`, `trezor-crypto/*.h` | removed |

The order of the arguments did not change.

How it was checked:

* 1.3 million comparisons with random data between the new code, trezor-crypto and (hashes only) Bitcoin Core v32.1, without a difference. This includes invalid base58 and bech32 strings, and was repeated with the portable SHA256 and under AddressSanitizer.
* ThreadSanitizer reports data races in the old HMAC code and none in the new code.
* The SHA256 instructions of x86_64 were tested on a Ryzen 7 7700. At runtime they are only used if they pass a self test.

### 0.5 Split into three libraries

The networking and wallet code is not part of `libbtc` any more. It is in `libbtc_net` and `libbtc_wallet`, and both are off by default. See [doc/architecture.md](doc/architecture.md). None of the findings was fixed by this.

Later, each of the two got its own directory, `net/` and `wallet/`, with its headers, tests and tools. `bitcointool` is in `tools/`. `tx.c` was divided into `tx.c`, `tx_sighash.c` and `tx_sign.c`. The code of the functions didn't change with that.

### 0.6 Removal of logdb

`src/logdb` was removed. Nothing used it any more: the wallet writes its own file, and `headersdb.h` only included the headers. It also didn't provide the crash safety it was meant for: a file with one incomplete record at the end was refused as a whole, and nothing was synced to disk.

The findings about logdb (M-16, N-2, N-3, N-4, N-11, N-12) stay in this document, but the code and its tests only exist in the git history and in [liblogdb](https://github.com/liblogdb/liblogdb). The wallet uses a new append-only file with the same name and nothing else in common, see [doc/logdb.md](doc/logdb.md). It ignores an incomplete write at the end, and waits until the data is on the disk.

### 0.7 Fuzz targets

Ten libFuzzer targets cover transactions, scripts, addresses, keys, descriptors, Taproot, the transaction builder, the P2P message parsers (`protocol.c`), the network client (`net.c`, `netspv.c`, `headersdb_file.c`) and the file of the wallet (`logdb.c`, `store_logdb.c`, `wallet.c`), with a short run in CI. The longest run had 135 million inputs under ASan/UBSan, without a finding. (The transaction builder and descriptors came later, and only had a short run.) To check the targets themselves, ten deliberate mistakes were built into a copy of the library, and all were found. See [doc/fuzzing.md](doc/fuzzing.md). Not covered are the functions that download single blocks or many of them (`netblock.c`, `blockscan.c`).

### 0.8 The network client

What it does now:

* Every message has to have the right network, size and checksum. A handler gets exactly the bytes of its message. Before the handshake, everything else is ignored.
* Every header needs a valid proof of work, the right difficulty, and a time after the median of the last 11 blocks. It must not contradict a checkpoint. The chain with the most work wins.
* The transactions of a block are compared with the merkle root of its header before the application gets any of them.
* Only data that was requested from this peer is used. A peer that doesn't answer or breaks the rules is replaced.
* Memory is limited: one message per peer (4 MB), 1 MB of answers that a peer doesn't read, and 5,000 headers.
* The client prefers peers of different networks (the first 16 bits of an IPv4 address, 32 bits for IPv6), because it is easy to run many nodes with similar addresses.

What an SPV client can't do: it can't check if a transaction is valid, only that miners have put work into its block. **Payments need confirmations.**

What is missing:

* **There is no minimum for the total work.** The last checkpoint is block 967,680 from September 2026, so an attacker has to start with the difficulty of that time. That helps less with every year without a new one. If all peers of a new client belong to an attacker, their chain is accepted, as long as its difficulty follows the rules. An honest peer is enough to prevent it, because its chain has more work.
* The peers come from DNS seeds at every start, nothing is remembered (M-21). An attacker who controls all of them can hide new blocks.
* Forks longer than about 144 blocks aren't followed. The application isn't told that a block isn't part of the best chain any more, it has to compare the chain itself. The wallet does that (`btc_wallet_follow_chain`).
* The connection isn't encrypted, BIP324 is missing.
* On Windows, networking doesn't work, because `WSAStartup` isn't called.

How it was checked:

* The unit tests cover every finding. They use peers in the same process, no internet. Of 77 deliberate mistakes in a copy of the code, the tests found 74. The other three only matter after an error of the disk, or only limit an allocation.
* The calculations (proof of work, difficulty, merkle root) gave the same result as an implementation in Python in 200,000 random comparisons.
* A sync with the real network: all headers from block 403,201 to 981,342 are valid for the new code, and the blocks of the last hours were downloaded.
* The fuzz target `fuzz_net`, see [doc/fuzzing.md](doc/fuzzing.md), and `net/test/live_peers.c` with random peers under ASan.

### 0.9 Functions for complete tasks

The core got new functions after the review: a transaction builder (`txbuilder.h`), `address.h`, `btc_hdnode_generate` and `btc_hdnode_derive`, and transactions from and to hex. They were compared with the kinds of findings in this document:

* Results of the random number generator, of signing and of key derivation are checked. After an error, there is no key and no transaction, and private keys are erased.
* The builder refuses invalid keys, addresses of another network, the same input twice, amounts above 21 million bitcoins (also in total), and a fee above 0.1 BTC or 0.1 BTC per 1,000 virtual bytes. It also refuses outputs below the dust limit, see 0.11. It remembers the first error, so a missing output can't become a fee by accident.
* **It can't check the amounts of the inputs.** They have to come from a trusted source. Only P2TR signatures commit to all of them, see [Signing](doc/transactions.md#signing).
* Every buffer comes with its size, and none of the functions uses the static buffers of `utils.c`.
* `message.h` signs messages, and was added on 27 December 2026. It uses the existing functions for recoverable signatures, which verify each new one. `btc_message_verify` returns a `bool` and not a `btc_error`, because a wrong signature would look like a valid one in `if (btc_message_verify(...))` otherwise. It accepts exactly what Bitcoin Core accepts, including a high S and unusual values of the first byte. So there is more than one valid signature for a message, and **an application must not use the signature as a unique ID**.
* `bip39.h` creates and reads seed words, and was added on 27 December 2026. The worst mistake would be a seed that no other wallet gets from the same words, so there are some rules. There is no seed if the checksum is wrong, although BIP39 only asks for a warning. PBKDF2 never gets the input, but the words written again, so spaces and capital letters can't change the seed. Passphrases with characters other than printable ASCII are refused, because they need a Unicode normalization. The entropy, the words, the salt and the seed are erased, also after an error. The search always reads the complete word list, but this is **no guarantee against side channels**. libbtc can't notice a wrong passphrase, because BIP39 has no check for it.
* `descriptor.h` reads and writes output descriptors, and was added on 27 December 2026. The worst mistakes would be an address that looks right but that nobody can spend from, and a private key in a text that is meant to be public. So there are no addresses without a valid checksum, an index or a path that doesn't exist is an error, nothing is corrected while reading, and only one function writes private keys. The descriptor of an account can only be created from a master key. The memory is limited (16 keys, 8 steps), and there is no recursion over the input. Private keys are erased, also after an error. **What it can't check:** the origin of a key (`[...]`) is only a claim, and the same key can be there twice. Everybody who takes part in a wallet with several signers has to [check both](doc/descriptors.md#several-signers).

Bitcoin Core accepted 84 transactions of the builder, 60 of them random, and calculated the same fees and dust limits (`test/regtest_builder.py`). It also creates the same signed messages, and gives the same answer for about 1,800 valid and damaged ones (`test/regtest_message.py`). For seed words, the reference implementation `python-mnemonic` got the same words and master keys in 100,000 random cases, and the tests found 62 of 64 deliberate mistakes in `bip39.c`. The other two make no difference. For descriptors, Bitcoin Core got the same addresses for 100,000 random ones, and gave the same answer for damaged ones (`test/regtest_descriptor.py`), except for the [documented differences](doc/descriptors.md#bitcoin-core). The unit tests found 202 of 215 deliberate mistakes in `descriptor.c`. Six of the others only skip erasing a secret, and seven make no difference. The review found two small problems, which are fixed: `bitcointool -c pubfrompriv` left a refused private key on the command line, and transactions were written into a buffer that was larger than necessary.

### 0.10 The wallet

It was written again from scratch, first on top of SQLite. Now its default is an append-only file, [logdb](doc/logdb.md), and SQLite is optional. [doc/wallet.md](doc/wallet.md) explains how it works and how it was checked. **Nobody but the author (an AI) has reviewed it yet.** What to know about its security:

* **The private key is only encrypted if there is a password (H-3).** Without one, only the permissions of the file protect it, and Windows doesn't get any. This is the default on purpose, because a lost password means lost bitcoins.
* The password goes through scrypt (N = 2^17, r = 8, p = 1), with a random salt. ChaCha20-Poly1305 encrypts the key with the result. Both are part of the core and give the same results as OpenSSL in random comparisons. The plain text never gets into the code for the file, so neither the file nor a journal of SQLite contains it.
* **The addresses, transactions and the public descriptor aren't encrypted.** They can't be used for spending. If somebody replaces the public key in the file, new addresses belong to them. An encrypted wallet notices this when the password is used: with `checkpassword`, or with the option `--verify` for an address. An unencrypted one notices it when it is opened, but not if the private key was replaced too.
* The encryption also covers the public descriptor, the network, the time of the creation and the settings of scrypt, as additional data. Without that, somebody could change the time, and the wallet would never find old payments.
* **A watch-only wallet has nothing to compare with.** Whoever can write to its file can replace all addresses, and only the original descriptor shows it. If somebody replaces a file with a private key by a watch-only one, `checkpassword` and `--verify` return an error, but the other commands don't notice it.
* scrypt settings in a file that would need more than 1 GB of memory are refused.
* The wallet trusts the application that gives it the blocks. It only refuses a block that doesn't follow the last one, impossible amounts, and an output that is spent twice.
* **The checksums in the file only find accidents.** Somebody who can write to it can also calculate them. The keys are only accepted in the first commit, so a later record can't replace them.
* With SQLite, it uses fixed statements with bound parameters. No text of a transaction becomes part of a statement.
* A payment to a key in the lookup window moves the index of the next address. Only somebody who knows the public descriptor can calculate these addresses, so a stranger can't use this to waste them.
* `bitcoin-wallet` prints the private key only with `getdescriptor --private`, after it has asked for the password, if there is one. It reads the password and an imported descriptor only from stdin, not from the command line, and hides both in a terminal. It inherits the limits of the network client, see [0.8](#08-the-network-client): if all nodes belong to an attacker, they can hide payments.

### 0.11 Review of the documentation

In December 2026, another language model reviewed the library with its documentation as the only source, and reported 14 issues (ISS-01 to ISS-14). Each one was compared with the code before it was changed.

| ID | Issue | Result |
|---|---|---|
| ISS-01 | A new ECDSA signature wasn't verified. One with a calculation error, for example because of a hardware fault, can reveal the private key | ✅ Fixed. All functions that sign with ECDSA verify the signature now, those for Schnorr signatures did it before. `test/ecc_fault_tests.c` signs with a libsecp256k1 that makes mistakes on purpose, and expects that no signature is returned |
| ISS-03 | If the key didn't belong to the output, `btc_tx_sign_input` returned an error, but put the invalid signature into the transaction anyway | ✅ Fixed. After an error, the transaction is the same as before, and the buffers for the signature are zeroed. The old behaviour was documented and on purpose, but no other function did it |
| ISS-05 | The example for scripts used the point H of BIP341 as the internal key. Each spend then shows that there was no other way to spend the output | ✅ Fixed. `btc_taproot_generate_unspendable_key` creates `H + r * G` with a random `r`, as BIP341 recommends, and the example uses such a key |
| ISS-06 | `OP_RETURN` outputs had the same type as unknown scripts, so an application couldn't tell that nobody can spend them | ✅ Fixed. There is a new type `BTC_TX_NULL_DATA`, with the same rule as in Bitcoin Core |
| ISS-07 | libbtc doesn't implement BIP39, but an example shows how to get the key of such words with PBKDF2. It didn't say that BIP39 needs normalized Unicode (NFKD). A passphrase with other characters than ASCII could result in another key than in other wallets | ✅ Fixed. The guide explains it, and the example only accepts ASCII, because libbtc can't normalize text |
| ISS-08 | `BTC_SIGN_OK` was 1 and the errors were negative, so `if (result)` was always true. `btc_error` uses 0 for success | ✅ Fixed. `BTC_SIGN_OK` is 0. All error codes use 0 for success now, and a `bool` is `true` for success. [Getting started](doc/getting-started.md#errors) has a table |
| ISS-09 | The wallet only watched the addresses that it gives out, and its file had no place for the keys of BIP84 for change. If another wallet spent coins with the same master key, the change was missing in the balance | ✅ Fixed. The wallet watches both paths of its descriptor, for a new wallet `m/84h/0h/0h/0/i` and `m/84h/0h/0h/1/i`, and both formats of the file store the branch of each key. Compared with Bitcoin Core (`regtest_wallet.py`) |
| ISS-11 (dust) | The transaction builder accepted outputs below the dust limit. Nodes don't relay such a transaction | ✅ Fixed. It refuses them with `BTC_ERR_DUST`, unless `btc_txbuilder_allow_dust` was called |
| ISS-11 (order) | The change was always the last output, so everybody could recognize it | ✅ Fixed. It gets a random position, like in Bitcoin Core. `btc_txbuilder_set_change_position` sets a fixed one |
| ISS-11 (lock time) | The lock time of a new transaction is 0, so miners could use its fee to replace the last block (fee sniping), and it looks different from those of Bitcoin Core | ✅ Added: `btc_txbuilder_prevent_fee_sniping`, with the rule of Bitcoin Core. The application has to call it, because only the application knows the height of the last block |
| ISS-13 | `btc_tx_sign_input_prevouts` replaces `SIGHASH_DEFAULT` with `SIGHASH_ALL` if the output isn't P2TR. That could hide a mistake, and must never happen the other way round | ✅ Fixed. It didn't happen the other way round, now a test proves it and the documentation says it. The replacement itself is useful for transactions with inputs of several types, so it stays. `btc_tx_sighash` calculated a hash for the type 0, now it refuses it |
| ISS-14 | ECDSA signatures had 71 or 72 bytes with the hash type, depending on R. That wastes half a byte on average, and shows which software has created a transaction | ✅ Fixed. libbtc signs again until R is low, exactly like Bitcoin Core. Both create the same signatures now, which the test vectors of Bitcoin Core and of a separate implementation in Python confirm |

---

## 1. Summary (original review)

**This describes the reviewed commit `92c44b2`, not the current code.** For the current state, see [section 0](#0-status-after-the-fixes).

The code base has many memory-safety bugs. It also has two design gaps that break the SPV security model completely.

* **The SPV client trusts any single peer completely.** Block headers are never checked for proof-of-work, and block transactions are never checked against the merkle root. A peer can feed a fake chain and fake "confirmed" transactions, which are passed straight to the wallet callback. Both are confirmed with a PoC.
* **The network parsers are not framed correctly.** Every message handler gets the whole rest of the receive buffer instead of `hdr.data_len` bytes. Several handlers loop up to 2^32 times on a count the peer chooses and never stop when the buffer runs out. One 85-byte `block` message makes the client run its transaction loop millions of times. Both are confirmed with PoCs.
* **The wallet has a use-after-free and double free on every `btc_wallet_add_wtx_move()` call.** It also prints the master xpriv to stdout, stores every xpriv unencrypted in a world-readable file, and uses a record format in which bytes from an attacker's transaction can be read back as a new master key.
* **Untrusted input is parsed without length checks.** This applies to xpubs, base58 addresses, segwit addresses, WIF strings, scripts, the logdb file and the wallet file. The results are heap and stack overflows and over-reads, uninitialized memory being used as key material, and funds being sent to the wrong scripts.
* **Hardening that the code relies on is compiled out.** The CMake default build (`RelWithDebInfo`) defines `NDEBUG`. That removes every `assert()` the code uses as a safety check, including the RNG short-read check.

### Severity overview

| Severity | Count | Confirmed by PoC / sanitizer |
|---|---|---|
| Critical | 2 | 2 |
| High | 12 | 9 |
| Medium | 22 | 13 |
| Low / Info | 25+ | 3 |

### Threat model used for rating

| Input source | Trust | Examples |
|---|---|---|
| P2P peers | **Untrusted, remote** | every message parsed in `net.c` and `netspv.c` |
| User-supplied strings | Semi-trusted (often pasted from third parties) | addresses, xpubs, WIFs, tx hex, scripts |
| Local files | Semi-trusted (can be swapped, synced or shared) | `wallet.db`, `headers.db`, logdb files |
| API callers | Trusted, but the API should fail safely | `cstr_*`, `vector_*`, `utils_*` |

---

## 2. Method

1. I read every first-party source file line by line and followed each buffer and allocation from where it is created, through serialization and parsing, to where it is freed.
2. I built the library and tests with `-fsanitize=address,undefined` (CMake Debug, Apple clang 21, arm64).
3. I ran the existing unit tests under the sanitizers. UBSan stopped on [bip32.c:172](https://github.com/libbtc/libbtc/blob/92c44b2050/src/bip32.c#L172) and ASan stopped on a stack overflow in [test/tx_tests.c:952](https://github.com/libbtc/libbtc/blob/92c44b2050/test/tx_tests.c#L952).
4. I wrote 24 small proof-of-concept programs against the public API and the real entry points (`read_cb`, `logdb_load`, `btc_wallet_load`, `btc_net_spv_post_cmd`). Findings marked **[PoC ✔]** reproduced under ASan/UBSan or produced the wrong result shown. The PoC sources are summarized in [Appendix A](#appendix-a--proof-of-concept-results).
5. I checked the glibc `tsearch` node layout against the glibc source (`misc/tsearch.c`, master).

---

## 3. Critical

### C-1 SPV block handler does not verify the merkle root, so fabricated transactions reach the wallet  **[PoC ✔]**
> **Status: ✅ Fixed.** All transactions of a block have to parse, only the first one may be a coinbase, and they have to match the merkle root (including the check for CVE-2012-2459) before the application sees any of them. Only blocks that were requested are accepted, and only from the node that was asked

**Where:** [netspv.c:409-465](https://github.com/libbtc/libbtc/blob/92c44b2050/src/netspv.c#L409-L465)

When a `block` message arrives, the handler connects the header, then parses `amount_of_txs` transactions from the payload and passes each one to `client->sync_transaction()`. It never computes the merkle root of the parsed transactions or compares it with `header.merkle_root`. The block also does not have to be one we asked for: any connected peer can send one.

**Impact:** any peer can make the wallet see arbitrary "confirmed" payments.

**PoC:** a mainnet block on top of genesis, with merkle root `0xEE…EE` and no proof-of-work, carrying one fabricated transaction that pays 21,000,000 BTC:
```
Start parsing 1 transactions...  sync_transaction(pos=0): vin=1 vout=1 value=2100000000000000
```
**Fix:** compute the merkle root (txids, double-SHA256 tree, including the CVE-2012-2459 duplicate-leaf check) and reject the block if it differs. Only accept blocks that were requested, and only from the peer they were requested from. Check that the payload length equals the bytes consumed.

### C-2 Headers are accepted without proof-of-work; the chain with the most headers wins  **[PoC ✔]**
> **Status: ✅ Fixed.** Every header needs a valid proof of work and exactly the difficulty that the consensus rules demand. Its time is checked (median of the last 11 blocks, at most 2 hours in the future), and the checkpoints. The chain with the most work wins. The rules were checked with 578,144 headers of the main chain (from the last checkpoint at that time, 403,200, to height 981,344). Headers can only be compared with the last ~144 ones, so a longer reorganization is not possible

**Where:** [headersdb_file.c:236-248](https://github.com/libbtc/libbtc/blob/92c44b2050/src/headersdb_file.c#L236-L248) (`/* TODO: check claimed PoW */`, `/* TODO: ... most work (instead of height) */`)

`btc_headers_db_connect_hdr()` only checks that `prev_block` links to a known header. It never checks `nBits` against the difficulty rules, never checks `hash <= target`, and picks the best chain by height instead of cumulative work. `fork_from_block` lets a fork attach to any header still in memory.

**Impact:** any peer can build an unlimited fake chain for free, reorganize the client onto it, and (together with C-1) back fabricated transactions with any number of "confirmations". This removes the entire security basis of SPV.

**PoC:** 5 garbage headers with `bits=0x207fffff` and `nonce=1234` connect on top of mainnet genesis: `fake mainnet headers connected without PoW: 5, tip height now 5`.

**Fix:** validate `hash <= target(nBits)`, validate `nBits` against the retarget rules (or at least against the minimum work of the checkpoint), track cumulative chainwork and select by work, and enforce checkpoints. Also enforce timestamp rules (median-time-past, future limit).

---

## 4. High

### H-1 `btc_wallet_add_wtx_move()`: use-after-free and double free on every call  **[PoC ✔]**
> **Status: ✅ Fixed.** The wallet was rewritten, this code is gone

**Where:** [wallet.c:533-542](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L533-L542)

```c
btc_wtx* checkwtx = tsearch(wtx, &wallet->wtxes_rbtree, btc_wtx_compare);
if (checkwtx) {                                  // always true (tsearch returns the node it inserted)
    checkwtx = *(btc_wtx **)checkwtx;            // == wtx when newly inserted
    tdelete(checkwtx, ...);
    btc_wallet_wtx_free(checkwtx);               // frees the caller's wtx
    btc_wtx* checkwtx = tsearch(wtx, ...);       // re-inserts the dangling pointer
}
```
`tsearch` returns non-NULL both when it inserts and when it finds an existing node. When the wtx is new, the code frees the object it just inserted and puts the freed pointer back into the tree. Later `tfind` calls read freed memory, and `btc_wallet_free()` frees it a second time.

ASan: `attempting double-free ... btc_btree_tdestroy utils.h:72 ← btc_wallet_free wallet.c:247`, first freed at `btc_wallet_add_wtx_move wallet.c:538`.

Also in this function: the `fwrite` result check is inverted ([wallet.c:524](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L524)), so it prints "Writing master private key record failed" when the write *succeeds*. `tx_hash_cache` is never computed, so callers must set it, otherwise all wtxs compare equal.

**Fix:** use `tfind` first. If an entry exists, replace the key in place (`*(btc_wtx**)node = wtx`) and free the old one. Otherwise `tsearch` once.

### H-2 Master private key printed to stdout
> **Status: ✅ Fixed.** The new wallet prints nothing

**Where:** [wallet.c:357](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L357) (on every load) and [wallet.c:421](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L421) (on set). **[PoC ✔]** (`xpriv: xprv9s21ZrQH143K2dgs…` is printed on create and again on reload)

`printf("xpriv: %s\n", strbuf)` is debug output left in library code. Anything that captures stdout (logs, terminals, CI, journald) receives the master key.

**Fix:** remove it.

### H-3 Wallet file stores every private key in plaintext, with the default file mode
> **Status: ✅ Fixed.** The master key is encrypted if the wallet has a password, see [0.10](#010-the-wallet). It is the only private key in the file, the file has mode 0600, the account is hardened (BIP84), and the buffers are wiped

**Where:** [wallet.c:305](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L305), [417-429](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L417-L429), [449-453](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L449-L453), [173-179](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L173-L179)

* The master key is written as a plain xpriv.
* The `PUBKEYCACHE` records (the name suggests public data) contain `btc_hdnode_serialize_private()` of every child, so each child **xpriv** is on disk.
* `fopen(..., "a+b")` creates the file `0666 & ~umask`, which is usually `0644`, so it is world-readable.
* Children are derived non-hardened, directly from the master (`m/k`, [wallet.c:441](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L441)). Anyone who obtains one child private key plus the master xpub can compute the master private key.
* The `strbuf` and `record` buffers holding xprivs are never wiped.

**Fix:** create the file with `open(..., O_CREAT|O_EXCL, 0600)`. Encrypt secrets (for example AES-256 with a KDF-derived key plus a MAC, or an AEAD). Store public data only in the pubkey cache. Use a hardened account level (BIP44/84). Wipe the buffers.

### H-4 Wallet records are not length-framed and unknown types are not skipped: transaction bytes can be parsed as a master key
> **Status: ✅ Fixed.** Every record has a type and a length, in both formats. A transaction can't become a key, and there is exactly one master key, which can't be changed

**Where:** loader [wallet.c:341-391](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L341-L391); TX writer [wallet.c:520-527](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L520-L527)

The loader reads one `rectype` byte and handles only `MASTERKEY (0)` and `PUBKEYCACHE (1)`. A `TX (2)` record, written by `btc_wallet_add_wtx_move`, has no length prefix, so the loader cannot skip it. It goes back to reading byte by byte *inside the serialized transaction* and treats any `0x00` byte as the start of a `MASTERKEY` record. Every `MASTERKEY` record **replaces** `wallet->masterkey` (the previous one leaks without being wiped).

The serialized transaction is attacker-controlled: output scripts, `OP_RETURN` data, amounts and the height all come from the sender. An attacker can craft a payment so that, when the wallet is reloaded, a `0x00, <varlen>, "xprv…"` sequence inside it is read as a new master key. The wallet would then derive addresses from the attacker's key. Today this path is reachable only through the API (the tool's wallet code is disabled, see L-20), but the file format makes it a key-substitution primitive.

**Fix:** use a framed record format (`type | varint length | payload | checksum/MAC`). Skip unknown types by length. Reject a second master key. Ideally authenticate the file (see H-3).

### H-5 `btc_hdnode_deserialize()`: decoded length never checked, so heap over-read and uninitialized key material  **[PoC ✔]**
> **Status: ✅ Fixed.** Exactly 78 bytes, valid key or curve point required, buffer wiped

**Where:** [bip32.c:273-305](https://github.com/libbtc/libbtc/blob/92c44b2050/src/bip32.c#L273-L305)

`node_data = btc_malloc(strlen(str))` holds the base58check-decoded payload, but nothing checks that the payload is 78 bytes. The code then reads `node_data + 45` (33 bytes), `+46` (32), `+13` (32) and `+9`.

A short string with a valid checksum and the right 4-byte version (`0488B21E` + 1 byte = `4M9CmcmWsFs4`, 12 chars) reads past the 12-byte heap allocation. Strings of medium length read *uninitialized* heap that becomes the chain code and public or private key.

ASan: `heap-buffer-overflow READ of size 33 … btc_hdnode_deserialize bip32.c:287`.

Also in this function:
* The private key is never range-checked (`btc_ecc_verify_privatekey`), and the public key is never checked to be on the curve (the comment admits this).
* `node_data`, which holds the private key, is freed without being wiped.
* `btc_malloc(0)` is called for an empty string.

**Fix:** require `decoded_len == 78`. Validate the key byte, the private key range and the public key point. Wipe the buffer before freeing it.

### H-6 `btc_tx_add_address_out()`: base58 payload length never checked  **[PoC ✔]**
> **Status: ✅ Fixed.** Exactly 21 bytes required

**Where:** [tx.c:676-683](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tx.c#L676-L683)

If the decode succeeds and `buf[0]` matches the P2PKH or P2SH prefix, `&buf[1]` is used as a 20-byte hash with no check that the payload is 21 bytes. A 2-byte payload with a valid checksum (address `18Vkf4bM`) makes the code read 20 bytes from a short, partly uninitialized heap buffer and build a P2PKH output to whatever bytes are there. Payloads that are too long are silently truncated. Either way, **funds go to a hash nobody controls.**

ASan: `heap-buffer-overflow READ of size 20 … btc_tx_add_address_out tx.c:680`.

**Fix:** require exactly 21 bytes.

### H-7 `btc_tx_add_address_out()`: segwit version ignored, P2WSH dropped, wrong return value  **[PoC ✔]**
> **Status: ✅ Fixed.** Output uses the real witness version, bech32m added, return value matches what was done

**Where:** [tx.c:684-701](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tx.c#L684-L701), [segwit_addr.c](https://github.com/libbtc/libbtc/blob/92c44b2050/src/trezor-crypto/segwit_addr.c)

* `version` is decoded and then ignored. A **v1** address with a 20-byte program (`bc1pzyg3…ue7zmf`) becomes a v0 **P2WPKH** output (`0014 1111…`). That pays to a different script, so the funds are burned.
* 32-byte programs (P2WSH, and Taproot if it were bech32m) are silently ignored.
* On every bech32 path the function returns **`false`, even after adding the output**. A caller that retries or treats this as an error gets duplicate or unexpected outputs.
* The vendored decoder implements BIP173 bech32 only, not BIP350 **bech32m**. v1+ addresses with a bech32 checksum are accepted, and v1+ addresses with a correct bech32m checksum are rejected.

**Fix:** build `OP_n <program>` from the real version. Require v0 programs to be 20 or 32 bytes. Implement bech32m for v≥1. Return `true` on success.

### H-8 SPV `block` handler: transaction count is unbounded and the loop never advances on failure  **[PoC ✔]**
> **Status: ✅ Fixed.** The count is limited by the size of the message, and the first transaction that can't be parsed makes the block invalid. Then no callback is called and the node is disconnected

**Where:** [netspv.c:419-454](https://github.com/libbtc/libbtc/blob/92c44b2050/src/netspv.c#L419-L454)

`amount_of_txs` is a varint the peer chooses (up to 2^32, after the truncation in M-15). Inside the loop:
* `btc_tx_deserialize()` failing only prints an error.
* `consumedlength` stays 0, so `deser_skip(buf, 0)` never moves the buffer forward.
* The partly parsed or empty `tx` is **still passed to `sync_transaction()`**.

An 85-byte message therefore makes the client allocate, parse and invoke the callback up to 4 billion times, freezing the event loop, and the wallet receives garbage transactions.

**PoC:** a block claiming 2,097,152 transactions with no transaction data produced 2,097,152 callback invocations. 0xFFFFFFFF transactions would take about 2048 times longer.

**Fix:** bound the count by the remaining bytes (each tx is at least 60 bytes) and by `MAX_BLOCK_WEIGHT`. Stop on the first parse failure and treat the peer as misbehaving. Never call the callback for a tx that failed to parse.

### H-9 SPV `inv` handler: unbounded loop, ignored return values, and the receive buffer is echoed back
> **Status: ✅ Fixed.** The count (at most 50,000) has to match the size of the message. The client builds its own `getdata` message with at most 500 blocks that it doesn't know

**Where:** [netspv.c:366-407](https://github.com/libbtc/libbtc/blob/92c44b2050/src/netspv.c#L366-L407)

* `deser_varlen()`, `deser_u32()`, `deser_u256()` and `deser_skip()` are not checked. A 4-byte message `FE FF FF FF FF` (the varint 0xFFFFFFFF) loops about 4.3 billion times doing nothing useful (CPU DoS). `type` is read uninitialized once the buffer runs out.
* `original_inv = {buf->p, buf->len}` is the whole remaining receive buffer (see H-10), and it is sent back to the peer as the `getdata` payload. Following messages are reflected to the peer, and the peer can make us send up to about 32 MB per `inv`.
* `MSG_TX` entries are requested as well. There is no limit (Bitcoin Core allows 50,000 per `inv`).

**Fix:** check every `deser_*` result. Bound `count` by `MAX_INV_SZ` and by `buf->len / 36`. Build a new `getdata` containing only the block entries.

### H-10 Messages are not framed: handlers see the whole remaining receive buffer; checksum never verified  **[PoC ✔]**
> **Status: ✅ Fixed.** `btc_node_receive` checks the header (network, command, at most 4 MB) and the checksum before a message is used, and every handler and callback gets exactly the payload. Before the handshake, only `version` and `verack` are handled

**Where:** [net.c:101](https://github.com/libbtc/libbtc/blob/92c44b2050/src/net.c#L101) (`struct const_buffer cmd_data_buf = {buf.p, buf.len};`), [net.c:82-119](https://github.com/libbtc/libbtc/blob/92c44b2050/src/net.c#L82-L119)

The buffer passed to `btc_node_parse_message()` and to every callback (`parse_cmd_cb`, `postcmd_cb`) has length `buf.len`, which is everything still in `recvBuffer`, not `hdr.data_len`. Every parser can therefore read into the following messages, and truncated messages are never detected. The 4-byte checksum (`hdr.hash`) is never compared with the payload either.

**PoC:** a `ping` with an empty payload followed by an 8-byte message. The ping handler is given 32 bytes, takes its nonce from the next message, and answers with a `pong` (32 bytes sent back to the peer).
```
parse_cb: cmd='ping' hdr.data_len=0 but handler buffer len=32
bytes sent back to peer: 32
```
**Fix:** `cmd_data_buf = {buf.p, hdr.data_len}`. Verify the checksum (or at least reject on mismatch). Treat trailing unconsumed payload as malformed.

### H-11 `btc_btree_tdestroy()` assumes a tsearch node layout that glibc does not use, so Linux shutdown crashes or corrupts the heap
> **Status: ✅ Fixed.** Uses only `tdelete`, no assumption about the node layout. Tested on macOS, Linux (glibc) and FreeBSD

**Where:** [utils.h:57-74](https://github.com/libbtc/libbtc/blob/92c44b2050/include/btc/utils.h#L57-L74); used by [headersdb_file.c:93](https://github.com/libbtc/libbtc/blob/92c44b2050/src/headersdb_file.c#L93) and [wallet.c:247-248](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L247-L248)

The function casts glibc's private tree node to `{void* key; node* left; node* right;}`. Current glibc (`misc/tsearch.c`, `USE_MALLOC_LOW_BIT 1`) defines:
```c
typedef struct node_t { const void *key; uintptr_t left_node; /* Includes whether the node is red in low-bit. */ uintptr_t right_node; } *node;
```
For every red node, `r->left` is `pointer | 1`. The recursion dereferences a misaligned pointer and then calls `btc_free(pointer|1)`. Result: abort or heap corruption in `btc_spv_client_free()` / `btc_wallet_free()` on any glibc system. It "works" on macOS/BSD by luck. The function also frees libc-allocated nodes with `btc_free`, which mismatches the allocator when a custom `btc_mem_mapper` is installed.

**Fix:** use `tdestroy()` where it exists (glibc), or use the project's own `red_black_tree.c`, or keep a separate list of owned objects. Never depend on libc's internal node layout.

### H-12 RNG failures are invisible in release builds
> **Status: ✅ Fixed.** Unbuffered read loop, failure is returned, wiped and checked by all core callers. Since then, it also uses `getrandom`, `getentropy` or `BCryptGenRandom`, as recommended below. They wait until the system has enough entropy after booting. A device is only read if `RANDOM_DEVICE` is set, or if the system has none of these functions, and only after a check that it is a device

**Where:** [random.c:98-106](https://github.com/libbtc/libbtc/blob/92c44b2050/src/random.c#L98-L106), [commontools.c:82](https://github.com/libbtc/libbtc/blob/92c44b2050/src/commontools.c#L82), [ecc_libsecp256k1.c:13-30](https://github.com/libbtc/libbtc/blob/92c44b2050/src/ecc_libsecp256k1.c#L13-L30)

* `fread` short reads are caught only by `assert(len_read == len)`. The default CMake build (`RelWithDebInfo`) defines `NDEBUG`, so a short read returns `true` with a partly **uninitialized** key buffer. The Windows branch likewise only `assert`s `CryptAcquireContextW` and uses an uninitialized handle if it fails.
* `gen_privatekey()` ignores `btc_privkey_gen()`'s result. If `/dev/urandom` cannot be opened (chroot, sandbox, fd exhaustion), the tool prints the **all-zero** private key as WIF and hex and reports success.
* `btc_ecc_start()`'s result (context randomization) is ignored by every caller (see M-13).
* `fopen`/`fread` buffer up to 4 KiB of random data inside libc and never wipe it.

**Fix:** use `getentropy()`/`getrandom()`/`arc4random_buf()` (or `BCryptGenRandom`), loop until the full length is read, return an error on failure, and make every caller check it. Never `assert` on security conditions.

---

## 5. Medium

### M-1 Peer user agent stored without a NUL terminator, then printed with `%s`  **[PoC ✔]**
> **Status: ✅ Fixed.** Always terminated, `ser_str` limited to the field size

[protocol.c:200-212](https://github.com/libbtc/libbtc/blob/92c44b2050/src/protocol.c#L200-L212) copies `min(ua_len,128)` bytes into `useragent[128]` with no terminator. [net.c:490](https://github.com/libbtc/libbtc/blob/92c44b2050/src/net.c#L490) logs it with `%s`, which reads into `start_height`, `relay` and past the struct on the stack. PoC: `useragent strlen = 133 (field is 128)`. Also, `btc_p2p_msg_version_init` ([protocol.c:159-160](https://github.com/libbtc/libbtc/blob/92c44b2050/src/protocol.c#L159-L160)) does not terminate a 127-char `strSubVer`, and `ser_str(..., 1024)` ([protocol.c:174](https://github.com/libbtc/libbtc/blob/92c44b2050/src/protocol.c#L174)) reads up to 1024 bytes from a 128-byte field, so stack contents can be **sent to peers**.
**Fix:** copy at most 127 bytes and terminate. Use `sizeof(useragent)` as the `ser_str` limit.

### M-2 Message command not NUL-terminated: `%s` and `strcmp` read past the stack variable  **[PoC ✔]**
> **Status: ✅ Fixed.** `btc_p2p_msg_hdr.command` has 13 bytes and is always terminated. `btc_p2p_msghdr_is_valid` refuses characters that aren't printable, and anything after the end of the command

`hdr->command` is 12 bytes. A peer can fill all 12 with non-NUL bytes. [net.c:473](https://github.com/libbtc/libbtc/blob/92c44b2050/src/net.c#L473) (log), [net.c:481-502](https://github.com/libbtc/libbtc/blob/92c44b2050/src/net.c#L481-L502), [netspv.c:366-554](https://github.com/libbtc/libbtc/blob/92c44b2050/src/netspv.c#L366-L554) and [bitcoin-send-tx.c:239-266](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tools/bitcoin-send-tx.c#L239-L266) use `%s`/`strcmp`. ASan (with logging enabled): `stack-buffer-overflow READ … read_cb net.c:55 'hdr' (line 79) <== overflows this variable`.
**Fix:** reject commands that are not NUL-padded (Bitcoin Core rule), or copy into a 13-byte buffer. Compare with `strncmp(…, 12)`.

### M-3 Unconnected and duplicate headers are leaked: remote memory exhaustion
> **Status: ✅ Fixed.** Nothing is leaked, headers need a valid proof of work, and at most 5,000 are kept in memory. The first bad header ends the message and the connection. Headers are only accepted from the node that was asked for them

[headersdb_file.c:213-214](https://github.com/libbtc/libbtc/blob/92c44b2050/src/headersdb_file.c#L213-L214) (deserialize fails: leak) and [285-292](https://github.com/libbtc/libbtc/blob/92c44b2050/src/headersdb_file.c#L285-L292) (not connected: the allocated `blockindex` is returned and nobody frees it). Duplicates are not inserted by `tsearch` but are still returned (leaked). In [netspv.c:477-504](https://github.com/libbtc/libbtc/blob/92c44b2050/src/netspv.c#L477-L504), after `btc_node_missbehave()` the loop **keeps processing** the rest of the headers from the misbehaving peer. One 32 MB `headers` message leaks about 400k blockindexes (roughly 70 MB). Every downloaded block also leaks one (its header is already known, so it takes the "fork" path). Headers and blocks are accepted unsolicited and before the version handshake.
**Fix:** free on every non-connected path. Stop processing on the first bad header. Accept headers only from the peer they were requested from and only after the handshake.

### M-4 `getheaders` deserialization allocates whatever the peer asks for
> **Status: ✅ Fixed.** At most 101 locators, bounded by the remaining bytes; overflow checks in `vector.c`

[protocol.c:269](https://github.com/libbtc/libbtc/blob/92c44b2050/src/protocol.c#L269): `vector_resize(blocklocators, vsize)` with `vsize` up to 2^32. `vector_grow` ([vector.c:82-98](https://github.com/libbtc/libbtc/blob/92c44b2050/src/vector.c#L82-L98)) then calls `realloc(new_alloc*8)` (32 GB), and `btc_realloc` failure calls `exit(-1)`. On 32-bit, `new_alloc*sizeof(void*)` overflows: the result is either an infinite loop (`new_alloc` wraps to 0) or a small buffer with a huge recorded `alloc`, which then leads to a heap overflow in `vector_add`.
**Fix:** bound `vsize` (Bitcoin Core: 101 locators) and by `buf->len/32`. Add overflow checks in `vector_grow`/`vector_new`.

### M-5 `btc_script_copy_without_op_codeseperator()`: stack over-read, uninitialized heap in the output, oversized allocation  **[PoC ✔]**
> **Status: ✅ Fixed.** Copies the raw operations, fails on malformed scripts

[script.c:39-93](https://github.com/libbtc/libbtc/blob/92c44b2050/src/script.c#L39-L93)
* [script.c:74](https://github.com/libbtc/libbtc/blob/92c44b2050/src/script.c#L74): `cstr_append_buf(script_out, &v32, 5)` reads 5 bytes from a 4-byte `uint32_t`, so a stray stack byte goes into the sighash preimage. ASan: `stack-buffer-overflow READ of size 5`.
* [script.c:79-84](https://github.com/libbtc/libbtc/blob/92c44b2050/src/script.c#L79-L84): `btc_malloc(data_len)` with `data_len` taken from the script (up to 4 GB; the `assert` is compiled out). The result of `deser_bytes()` is ignored, so for a truncated push **uninitialized heap** is appended (PoC: 4-byte input → 260-byte output).
* A zero-length `PUSHDATA1/2/4` gets its opcode written twice.
* Lengths are copied in host byte order (wrong on big-endian).

**Fix:** append exactly 1/2/4 length bytes. Check `data_len <= buf.len` before allocating. Copy directly from the input buffer.

### M-6 `btc_script_classify()` ignores parse failure, so truncated (unspendable) scripts count as P2PKH  **[PoC ✔]**
> **Status: ✅ Fixed.** Parse failure gives `NONSTANDARD`

[script.c:318](https://github.com/libbtc/libbtc/blob/92c44b2050/src/script.c#L318) ignores the return value of `btc_script_get_ops()`. `DUP HASH160 <20> EQUALVERIFY CHECKSIG PUSHDATA1 0xff` (truncated) is classified as `TX_PUBKEYHASH`. `btc_wallet_txout_is_mine` would credit an output that can never be spent. Also in `btc_script_get_ops` ([script.c:164](https://github.com/libbtc/libbtc/blob/92c44b2050/src/script.c#L164)): a script ending in `OP_0` fails to parse, and the `goto err_out` after `vector_add` ([script.c:172-175](https://github.com/libbtc/libbtc/blob/92c44b2050/src/script.c#L172-L175)) would double-free `op` if it were ever reached.
**Fix:** return `NONSTANDARD` when parsing fails. Better, match P2PKH/P2SH/P2WPKH against their exact byte templates.

### M-7 BIP143 sighash wrong for `SIGHASH_SINGLE` and `SIGHASH_NONE`  **[PoC ✔]**
> **Status: ✅ Fixed.** All 13 signature hashes of the official BIP143 examples match

[tx.c:503-521](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tx.c#L503-L521)
* Lines 506-508 set `hash_outputs` to the hash of *all* outputs whenever `!ANYONECANPAY`. For `NONE`, nothing resets it to zero.
* Line 519 writes the `SINGLE` output hash into **`hash`** (the function's output parameter) instead of `hash_outputs`.

PoC: changing an unrelated output changes both the `SINGLE` and the `NONE` sighash, which BIP143 forbids. Every SegWit signature with these sighash types is invalid. With `SINGLE|ANYONECANPAY`, `hash_outputs` is zero.
**Fix:** follow BIP143 exactly. Add the BIP143 test vectors to the tests.

### M-8 `btc_tx_sign_input()`: wrong output condition, unchecked signing, NULL dereference, unchecked P2SH assumption
> **Status: ✅ Fixed.** Signing results checked, NULL outputs and API-created inputs work, P2SH hash is compared, signing again replaces

[tx.c:786-922](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tx.c#L786-L922)
* [tx.c:883](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tx.c#L883): `if (sigcompact_out) memcpy(sigder_out, …)` checks the wrong pointer, so `sigder_out == NULL` crashes and is otherwise never filled.
* [tx.c:870-882](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tx.c#L870-L882): the results of `btc_key_sign_hash_compact()` and `btc_ecc_compact_to_der_normalized()` are ignored (the `assert`s are compiled out). If DER conversion fails, `sigderlen` stays 75 and `sigder_plus_hashtype[75] = …` writes one byte past the 75-byte stack array. 76 bytes are then copied out.
* `btc_tx_in_new()` never allocates `script_sig`, so [tx.c:893](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tx.c#L893) and the sighash path [tx.c:554](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tx.c#L554) dereference NULL for inputs built through the API.
* Any P2SH script is assumed to be P2SH-P2WPKH without checking the redeem-script hash ([tx.c:812-829](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tx.c#L812-L829)).
* Signing an input again appends a second signature and witness instead of replacing them.
* `vector_new(1, free)` frees `btc_calloc` memory with libc `free`.

### M-9 BIP32 index aliasing  **[PoC ✔]**
> **Status: ✅ Fixed.** Indexes >= 2^31 refused, no `strtok`

[bip32.c:357-369](https://github.com/libbtc/libbtc/blob/92c44b2050/src/bip32.c#L357-L369) accepts indices up to `UINT32_MAX`. `m/2147483648` is silently hardened (equal to `m/0'`), and `m/2147483649'` equals `m/1'`. PoC: both pairs give the same key. Paths that look different derive the same key, and non-hardened paths with large indices become hardened without notice.
**Fix:** reject `idx >= 0x80000000`. Also: `strtok` is not reentrant ([bip32.c:342](https://github.com/libbtc/libbtc/blob/92c44b2050/src/bip32.c#L342)), so use `strtok_r`. A lone `'` is accepted as `0'`.

### M-10 BIP32 derivation failures are hidden
> **Status: ✅ Fixed.** Derivation works on a copy, the node is unchanged on failure

* [bip32.c:138-139](https://github.com/libbtc/libbtc/blob/92c44b2050/src/bip32.c#L138-L139): `if (!tweak_add) failed = false;` should be `true`. On failure the node keeps the parent public key with the child chain code and reports success.
* [bip32.c:185-188](https://github.com/libbtc/libbtc/blob/92c44b2050/src/bip32.c#L185-L188): returns early when `I_L >= n` *after* overwriting `chain_code` and `private_key` (which now holds `I_L`), without wiping the parent key in `data`/`p`.
* [bip32.c:205](https://github.com/libbtc/libbtc/blob/92c44b2050/src/bip32.c#L205): always `return true`, even when the tweak failed. That includes `private_ckd` on a public-only node, which returns success with a zero key.
* [bip32.c:129](https://github.com/libbtc/libbtc/blob/92c44b2050/src/bip32.c#L129), [172](https://github.com/libbtc/libbtc/blob/92c44b2050/src/bip32.c#L172): `fingerprint[0] << 24` overflows a signed int (UBSan reports this during the normal test run).

The probability of the cryptographic failure cases is negligible. The public-only-node case and the API contract are not.

### M-11 Invalid private keys accepted and turned into plausible addresses  **[PoC ✔]**
> **Status: ✅ Fixed.** Strict WIF length, flag and key range; pubkey functions return a status

* `btc_privkey_decode_wif()` ([ecc_key.c:110-134](https://github.com/libbtc/libbtc/blob/92c44b2050/src/ecc_key.c#L110-L134)) does not check that the key is in `[1, n-1]`, does not check the decoded length (33 vs 34), and does not check the compression flag. Uncompressed WIFs are silently treated as compressed, which gives the wrong address.
* `btc_ecc_get_pubkey()` ([ecc_libsecp256k1.c:44-60](https://github.com/libbtc/libbtc/blob/92c44b2050/src/ecc_libsecp256k1.c#L44-L60)) is `void`: on failure it leaves an all-zero public key. `btc_pubkey_from_key` marks that key compressed, and the address helpers turn it into a real-looking address.

PoC: the WIF of key 0 is accepted. `btc_privkey_is_valid` = 0, yet the derived address is `14p5cGy5DZmtNMQwTQiytBvxMVuTmFMSyU`. Funds sent there are lost.
* [ecc_key.c:131](https://github.com/libbtc/libbtc/blob/92c44b2050/src/ecc_key.c#L131): `btc_mem_zero(privkey_data, sizeof(privkey_data))` wipes `sizeof(uint8_t*)` = **8 bytes**, so 25+ bytes of the private key stay in freed heap.

### M-12 `btc_wallet_find_hdnode_byaddr()`: heap buffer overflow (write)  **[PoC ✔]**
> **Status: ✅ Fixed.** The function is gone. The new wallet compares the 20 bytes of a P2WPKH script

[wallet.c:493-503](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L493-L503): `btc_malloc(strlen(addr))` followed by `memset(hashdata, 0, 20)`. Any address shorter than 20 characters writes past the allocation (ASan: `WRITE of size 20`). The decoded length and version byte are not checked either, so a short address reads beyond the buffer and P2SH addresses match P2PKH keys.

### M-13 `btc_ecc_start()`: prototype mismatch, result ignored, missing-context checks compiled out
> **Status: ✅ Fixed.** Prototype corrected, header included, missing context and invalid `recid` return false

[ecc.h:37](https://github.com/libbtc/libbtc/blob/92c44b2050/include/btc/ecc.h#L37) declares `void btc_ecc_start(void)`, but [ecc_libsecp256k1.c:13](https://github.com/libbtc/libbtc/blob/92c44b2050/src/ecc_libsecp256k1.c#L13) defines `btc_bool`. That is undefined behaviour, and the compiler cannot catch it because the .c file does not include its header. No caller can see that context creation or randomization failed. The `seed` is not wiped. Every `assert(secp256k1_ctx)` is compiled out, so using the API without calling `btc_ecc_start()` passes NULL into libsecp256k1 and crashes. `btc_ecc_recover_pubkey()` passes `recid` to libsecp256k1 unchecked; libsecp256k1's `ARG_CHECK(0<=recid<=3)` then **calls `abort()`**, which is a DoS if `recid` ever comes from input.

### M-14 Wallet loader: string not NUL-terminated, leaks, index not restored
> **Status: ✅ Fixed.** The loader is gone. The index of the next address is on the disk before the address is given out, and a damaged file is refused

[wallet.c:341-391](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L341-L391)
* `PUBKEYCACHE`: `char strbuf[1024]` is neither zeroed nor terminated. `ser_str` never writes a NUL, yet `btc_hdnode_deserialize(strbuf)` calls `strlen` on it and reads uninitialized stack, so loading succeeds or fails depending on whatever is on the stack. `len == 1024` is accepted, which guarantees an over-read.
* `MASTERKEY`: `len == 196` is accepted, filling the buffer with no terminator, and it is then `printf`'d and `strlen`'d.
* [wallet.c:376](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L376) leaks `whdnode` on error. A second master key leaks the first without wiping it.
* `fopen` is not checked ([wallet.c:305](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L305)), so `fwrite(NULL)` crashes.
* `next_childindex` is never restored on load, so after a restart the wallet **derives the same addresses again** (address reuse). `btc_wallet_next_key()` can then return a duplicate node that the tree does not own.

### M-15 Varint parsing: 64-bit lengths truncated, non-canonical encodings accepted, no maximum
> **Status: ✅ Fixed.** Canonical encodings only, limit 0x02000000, no truncation; witness items no longer reserve 1 KiB

[serialize.c:170-198](https://github.com/libbtc/libbtc/blob/92c44b2050/src/serialize.c#L170-L198) (and the `_file` variants): the `0xFF` case truncates `uint64` to `uint32`, so `0x1_00000005` decodes as 5. Non-canonical encodings (`FD 05 00`) are accepted, and there is no `MAX_SIZE` (0x02000000) check. This allows parse ambiguities and malleability, and it feeds the unbounded loops in H-8, H-9 and M-4.
**Related, amplification:** witness parsing ([tx.c:227-239](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tx.c#L227-L239)) allocates `cstr_new_sz(1024)`, a cstring header and a vector slot for every 1-byte witness item, roughly 50-100× memory amplification. With the 32 MB message limit that is several GB, and `btc_malloc` then calls `exit(-1)`.

### M-16 logdb: one-byte stack overflow, unbounded lengths, unchecked resize  **[PoC ✔]**
> **Status: ✅ Fixed.** 9 byte buffer, strings were read in chunks, magic and mode were checked. logdb was removed later

* [logdb_core.c:422-423](https://github.com/libbtc/libbtc/blob/92c44b2050/src/logdb/logdb_core.c#L422-L423) + [serialize.c:249-276](https://github.com/libbtc/libbtc/blob/92c44b2050/src/serialize.c#L249-L276): `readbuf[4]` is passed to `deser_varlen_file()`. That function checks `>= 4` but writes `1 + 4` bytes for `0xFE`/`0xFF`. ASan, through the real `logdb_load()`: `stack-buffer-overflow WRITE … logdb_record_deser_from_file logdb_core.c:453`. For `0xFF` it also stores only 4 of the 8 bytes, so the record hash covers different bytes than the file.
* [logdb_core.c:461-462](https://github.com/libbtc/libbtc/blob/92c44b2050/src/logdb/logdb_core.c#L461-L462), [482-483](https://github.com/libbtc/libbtc/blob/92c44b2050/src/logdb/logdb_core.c#L482-L483): the result of `cstr_resize(rec->key, len)` (len up to 4 GB, from the file) is ignored. With a custom allocator that returns NULL, `fread(..., len)` then writes into the old small buffer (heap overflow). With `len >= 2^31`, `cstr_alloc_min_sz` hits `1 << 31/32` (signed-overflow UB, then an infinite loop, see L-6).
* The checksum is a truncated SHA-256 (detects corruption only, not tampering). The `0xFF` truncation means records ≥ 4 GB cannot round-trip.

### M-17 `cstr_erase()` accepts negative lengths  **[PoC ✔]**
> **Status: ✅ Fixed.** Negative lengths refused

[cstr.c:203](https://github.com/libbtc/libbtc/blob/92c44b2050/src/cstr.c#L203): `if ((len >= 0) && (len > old_tail))` lets `len < 0` through. `memmove(&s->str[pos], &s->str[pos+len], old_tail - len)` reads before the buffer and writes past its end, and `s->len -= len` grows the length. ASan: heap-buffer-overflow.

### M-18 `btc_p2p_message_new()`: stack overflow with commands longer than 12 bytes  **[PoC ✔]**
> **Status: ✅ Fixed.** Returns NULL for commands longer than 12 characters

[protocol.c:63-65](https://github.com/libbtc/libbtc/blob/92c44b2050/src/protocol.c#L63-L65): `memcpy(command_null, command, strlen(command))` into `char[12]`. Today all commands are internal constants, but the function is public API. Also `BTC_P2P_HDRSZ + data_len` can overflow `uint32`.

### M-19 `btc_pubkey_get_hex()`: off-by-one  **[PoC ✔]**
> **Status: ✅ Fixed.** 67 (131 for uncompressed) bytes required, uncompressed keys printed completely

[ecc_key.c:182](https://github.com/libbtc/libbtc/blob/92c44b2050/src/ecc_key.c#L182) accepts `*strsize == 66`, but `utils_bin_to_hex` writes 67 bytes (66 hex characters plus the NUL). The header comment even says "at least 66". It also always prints 33 bytes, even for uncompressed keys.

### M-20 Peer-address handling in net.c
> **Status: ✅ Fixed.** `btc_node.addr` has room for IPv6. Addresses that are invalid, repeated or too long are skipped, `btc_get_peers_from_dns` checks the port and respects `family`, and nothing leaks

* [net.c:589-603](https://github.com/libbtc/libbtc/blob/92c44b2050/src/net.c#L589-L603): `working_str[64]` can be filled completely (`offset < sizeof`) with no terminator. `evutil_parse_sockaddr_port` then reads past it.
* [net.c:527-528](https://github.com/libbtc/libbtc/blob/92c44b2050/src/net.c#L527-L528): `sprintf(def_port, "%d", port)` into `char[6]`. The check is only `port > 99999`, so a negative port overflows the buffer.
* `btc_node.addr` is a 16-byte `struct sockaddr`, so IPv6 is silently impossible. `btc_p2paddr_to_addr` writes a 28-byte `sockaddr_in6` into whatever it is given and never sets `sa_family`.
* Nodes whose address fails to parse are leaked, and `ips_dns` leaks when the seed list is empty.

### M-21 Eclipse-friendly peer discovery
> **Status: 🟡 Partly fixed.** The addresses come from at least three DNS seeds (if they answer), which are chosen at random out of 7 (testnet3: 4), and are used in random order. Nodes of different networks (the first 16 bits of an IPv4 address) are used first. Still open: there is no address manager, so every start depends on the DNS seeds. A check for connections to ourselves isn't necessary, because the client doesn't accept any

[chainparams.c:40,53](https://github.com/libbtc/libbtc/blob/92c44b2050/src/chainparams.c#L40): exactly **one** DNS seed per network, resolved over plain DNS. The `family` argument is ignored (always `AF_INET`, [net.c:531](https://github.com/libbtc/libbtc/blob/92c44b2050/src/net.c#L531)). There is no address manager, no network-group diversity, and no self-connection nonce check. Together with C-1 and C-2, whoever controls that one seed's DNS answer (or the network path to it) controls everything the client believes.

### M-22 Private keys are not reliably erased
> **Status: 🟡 Partly fixed.** Core, tools and wallet wipe with `btc_mem_zero`, and the static hex buffers are gone. `cstr_free` doesn't wipe (the wallet wipes the two that contain a key itself), and SQLite keeps a copy of the master key in its memory while a wallet without a password is open

* `memset` right before `free` or before a function returns is removed by optimizing compilers (dead-store elimination): `btc_hdnode_free` ([bip32.c:84-90](https://github.com/libbtc/libbtc/blob/92c44b2050/src/bip32.c#L84-L90)), `btc_hdnode_from_seed`, `btc_hdnode_private_ckd`, `hd_gen_master` ([commontools.c:101-103](https://github.com/libbtc/libbtc/blob/92c44b2050/src/commontools.c#L101-L103)) and others. Use `btc_mem_zero`/`memzero`.
* Not wiped at all: `node_data` in `btc_hdnode_serialize` ([bip32.c:218-230](https://github.com/libbtc/libbtc/blob/92c44b2050/src/bip32.c#L218-L230)), the decoded buffer in `btc_hdnode_deserialize`, `btc_wallet_free` (`btc_free(wallet->masterkey)` instead of `btc_hdnode_free`, [wallet.c:245](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L245)), tree-owned `whdnode->hdnode`s (leaked, never wiped), `cstr_free` (frees xpriv strings without wiping), `utils_hex_to_uint8`/`utils_uint8_to_hex` static global buffers (keep hex keys for the life of the process), AES key schedule and `mixed` in `aes256_cbc.c`, `hd_print_node` (`pkeybase58c`, `privkey_wif`, `node`), `hd_derive`, and the `btc_key` in `bitcointool sign`.
* With `HAVE_MEMSET_S`, `btc_mem_zero` has **no `return`** ([memory.c:117-121](https://github.com/libbtc/libbtc/blob/92c44b2050/src/memory.c#L117-L121)), which is undefined behaviour.

---

## 6. Low / Informational

| ID | Location | Issue |
|---|---|---|
| L-1 | [serialize.c:296-321](https://github.com/libbtc/libbtc/blob/92c44b2050/src/serialize.c#L296-L321) | `deser_str(…, maxlen=0)` writes `so[-1]` (UBSan: pointer overflow) **[PoC ✔]**. `len == maxlen` silently drops the last character. |
| L-2 | [serialize.c:205,246](https://github.com/libbtc/libbtc/blob/92c44b2050/src/serialize.c#L205) | `const unsigned char bufp[8]` is written through a cast that discards `const` (undefined behaviour; clang warns). |
| L-3 | [utils.c:174-184](https://github.com/libbtc/libbtc/blob/92c44b2050/src/utils.c#L174-L184) | `utils_reverse_hex` with an odd `len` reads `copy[-1]` and overwrites the NUL **[PoC ✔]**. |
| L-4 | [utils.c:81-110](https://github.com/libbtc/libbtc/blob/92c44b2050/src/utils.c#L81-L110) | `utils_hex_to_bin`: no output size, no hex validation (invalid characters become 0), a negative `inLen` makes `memset` run with a huge size. `utils_bin_to_hex` needs a `2n+1` buffer, a contract the repo's own test gets wrong (ASan: [test/tx_tests.c:952](https://github.com/libbtc/libbtc/blob/92c44b2050/test/tx_tests.c#L952) `hexbuf[64]`). |
| L-5 | [utils.c:253-259](https://github.com/libbtc/libbtc/blob/92c44b2050/src/utils.c#L253-L259) | `btc_cheap_random_bytes` uses `srand(time(NULL))`+`rand()`, so version and ping nonces are predictable, and it reseeds the process-wide `rand()` on every call. |
| L-6 | [cstr.c:9-33](https://github.com/libbtc/libbtc/blob/92c44b2050/src/cstr.c#L9-L33), [137-147](https://github.com/libbtc/libbtc/blob/92c44b2050/src/cstr.c#L137-L147) | `unsigned int al_sz = 1 << shift`: signed overflow at shift 31 and an infinite loop for sizes ≥ 2^31. `s->len + sz` can overflow. `cstr_new_buf(NULL,0)` calls `memcpy(NULL)`. |
| L-7 | [vector.c](https://github.com/libbtc/libbtc/blob/92c44b2050/src/vector.c) | `vector_new`/`vector_grow` can loop forever or overflow (`alloc*2`, `alloc*sizeof(void*)`). `vector_remove_range` has a `pos+len` overflow. `vector_resize` (grow) never updates `len`. No NULL checks. |
| L-8 | [memory.c:70-110](https://github.com/libbtc/libbtc/blob/92c44b2050/src/memory.c#L70-L110) | The library calls `exit(-1)` on allocation failure (and on `malloc(0)`/`realloc(p,0)` returning NULL on some libcs). With a custom mapper, NULL returns are unchecked almost everywhere. Mixed allocators: `vector_new(…, free)` ([tx.c:807](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tx.c#L807), [wallet.c:222,613](https://github.com/libbtc/libbtc/blob/92c44b2050/src/wallet.c#L222), [net.c:568](https://github.com/libbtc/libbtc/blob/92c44b2050/src/net.c#L568), [netspv.c:261](https://github.com/libbtc/libbtc/blob/92c44b2050/src/netspv.c#L261)) and logdb's raw `calloc/free`. |
| L-9 | [tx.c:156,182,191](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tx.c#L156) | `btc_tx_deserialize` ignores the results of `deser_u256(prevout)`, `deser_s32(version)` and `deser_bytes(flags)`, so it continues parsing misaligned on truncated input. It accepts "witness" flags with empty witnesses. `btc_tx_out_deserialize` failure uses `btc_free` instead of `_free`. |
| L-10 | [tx.c:320-334](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tx.c#L320-L334) | When some inputs have `witness_stack == NULL`, the witness serialization skips their count and emits an invalid transaction. |
| L-11 | [hash.h:38-41](https://github.com/libbtc/libbtc/blob/92c44b2050/include/btc/hash.h#L38-L41) | `btc_hash_is_empty` compares only 20 of 32 bytes (affects `btc_tx_is_coinbase`). `btc_tx_outpoint_is_null` is a stub that always returns `true` ([tx.c:744-748](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tx.c#L744-L748)). |
| L-12 | [script.c:388-410](https://github.com/libbtc/libbtc/blob/92c44b2050/src/script.c#L388-L410) | `btc_script_build_multisig` allows `m=0` and `m>n`, producing unspendable outputs. `btc_script_is_multisig` doesn't check that `m ≤ n == #keys`. |
| L-13 | [script.c:363-385](https://github.com/libbtc/libbtc/blob/92c44b2050/src/script.c#L363-L385) | Opcodes and push lengths are written as "the first byte of an `int`/`size_t`", which is wrong on big-endian hosts. `sha2.h` defaults `BYTE_ORDER` to little-endian. |
| L-14 | [ecc_key.c:238-266](https://github.com/libbtc/libbtc/blob/92c44b2050/src/ecc_key.c#L238-L266), [bip32.c:216-259](https://github.com/libbtc/libbtc/blob/92c44b2050/src/bip32.c#L216-L259) | Address and xpub/xpriv encoders ignore encoding failure. `btc_pubkey_getaddr_*` hard-code a 100-byte output buffer and return `true` even when encoding fails, leaving the caller's buffer uninitialized. `btc_privkey_encode_wif` relies on an `assert`. |
| L-15 | [headersdb_file.c:100-197](https://github.com/libbtc/libbtc/blob/92c44b2050/src/headersdb_file.c#L100-L197) | `return -1` from a `btc_bool` function becomes 255, which callers read as success. `fopen` result not checked (NULL `fwrite`). A leftover "test hack" skips headers at height ≥ 1,120,874. The version check reads one byte (`le32toh(*(uint8_t*)…)`). An `fsync` per header makes sync extremely slow. |
| L-16 | [netspv.c:168,181,471,515](https://github.com/libbtc/libbtc/blob/92c44b2050/src/netspv.c#L168), [headersdb_file.c:195](https://github.com/libbtc/libbtc/blob/92c44b2050/src/headersdb_file.c#L195) | Mismatched format specifiers (`%d` for `int64_t`/`uint64_t`, `%ld` for `uint32_t`/`size_t`) are undefined behaviour. `ctime()` is not thread-safe and can return NULL. The library prints directly to stdout. |
| L-17 | [net.c:386](https://github.com/libbtc/libbtc/blob/92c44b2050/src/net.c#L386) | `event_new(base, 0, …)` registers fd **0** (stdin) for the timer; it should be `-1`. `bufferevent_socket_new` result not checked. |
| L-18 | [aes256_cbc.c](https://github.com/libbtc/libbtc/blob/92c44b2050/src/aes256_cbc.c) | CBC with no authentication (a padding oracle if ever used on untrusted ciphertext). `int` sizes (a negative `size` gives a near-infinite pad loop). Implicit output-size contract. Key schedule not wiped. |
| L-19 | [segwit_addr.c](https://github.com/libbtc/libbtc/blob/92c44b2050/src/trezor-crypto/segwit_addr.c) / vendoring | No bech32m (BIP350). libsecp256k1 is pinned to a 2021 commit (`0793399`) and trezor-crypto to `915b3db`; update both and track upstream advisories. Exported trezor symbol names (`sha256_Raw`, `hmac_sha512`, …) can clash with other copies of trezor-crypto in the same process. |
| L-20 | [bitcoin-spv.c:169](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tools/bitcoin-spv.c#L169) | `#if WITH_WALLEt` (typo) means the wallet integration in the tool is never compiled. [bitcoin-spv.c:166](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tools/bitcoin-spv.c#L166): `dbfile[0]=='n' && dbfile[0]=='o'` is always false. |
| L-21 | tools `long_options` | `txhex`, `scripthex`, `inputindex`, `sighashtype`, `amount`, `ips`, `timeout`, `maxnodes` and `dbfile` are declared `no_argument` but read `optarg`, so the long forms pass NULL to `strtol` and crash, or silently drop `--ips`. |
| L-22 | [bitcointool.c](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tools/bitcointool.c) | Private keys are passed on the command line (visible in `ps` and shell history; the `memset(argv)` is too late). `amount = (int)strtoll(...)` truncates amounts ≥ 21.47 BTC, so SegWit signatures are invalid ([141](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tools/bitcointool.c#L141)). `keypathnew` is not NUL-terminated, so `strlen` over-reads the stack ([290-298](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tools/bitcointool.c#L290-L298)). `sign` without `-p` calls `strlen(NULL)` ([364](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tools/bitcointool.c#L364)). `bip32maintotest` without `-p` crashes and `return false` gives exit status 0. `comp2der` and `hdgenmaster` print uninitialized stack when the call fails. A script hex of unbounded length goes into a stack VLA ([338](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tools/bitcointool.c#L338)). |
| L-23 | [commontools.c:135](https://github.com/libbtc/libbtc/blob/92c44b2050/src/commontools.c#L135) | `hd_print_node` prints the P2PKH address with the label "p2wpkh address", which misleads users. `hd_derive` resets depth, fingerprint and child number, so derived xpubs have wrong metadata. `addresses_from_pubkey` writes an `int` through a `(int*)&size_t` cast. |
| L-24 | [bitcoin-send-tx.c:174](https://github.com/libbtc/libbtc/blob/92c44b2050/src/tools/bitcoin-send-tx.c#L174) | A negative `--timeout` becomes a huge `unsigned int`, so the tool never times out. |
| L-25 | general | `strtok` in library code. Static global hex buffers make the library thread-unsafe. `btc_mem_set_mapper`/`btc_rnd_set_mapper` globals are not synchronized. |

---

### Status of the low / informational findings

| ID | Status | Note |
|---|---|---|
| L-1 | ✅ Fixed |  |
| L-2 | ✅ Fixed |  |
| L-3 | ✅ Fixed |  |
| L-4 | 🟡 Partly fixed | invalid hex and odd or negative lengths give an empty result; the output size is still the caller's responsibility |
| L-5 | ✅ Fixed | uses the system RNG |
| L-6 | ✅ Fixed |  |
| L-7 | ✅ Fixed | `vector_resize` still only reserves memory when growing, now documented (an existing test expects it) |
| L-8 | ⚪ Accepted | zero-size and allocator mix-ups fixed in the core and in the network code. The library still exits when out of memory, which is a decision, see [architecture.md](doc/architecture.md#what-the-core-uses-from-the-system) |
| L-9 | ✅ Fixed |  |
| L-10 | ✅ Fixed |  |
| L-11 | ✅ Fixed |  |
| L-12 | ✅ Fixed |  |
| L-13 | ✅ Fixed | scripts and hash functions don't depend on the byte order of the host, tested on s390x |
| L-14 | ✅ Fixed |  |
| L-15 | ✅ Fixed | rewritten. A file that cannot be used is refused and stays as it is, a damaged end is replaced, and the file is synced once per message instead of per header |
| L-16 | ✅ Fixed | the compiler checks the format of all log messages now, and the library prints nothing by itself |
| L-17 | ✅ Fixed | the timer has no file descriptor, and failed calls of libevent end the connection |
| L-18 | ✅ Fixed | AES was removed, no part of the library used it |
| L-19 | ✅ Fixed | bech32m added; trezor-crypto removed and all of its symbol names are gone; libsecp256k1 updated to v0.8.0 |
| L-20 | ✅ Fixed | the code for the wallet that was never compiled is gone, `-f 0` and `-f no` keep the headers in memory |
| L-21 | ✅ Fixed | the long options of all tools work, and unknown ones are errors |
| L-22 | 🟡 Partly fixed | everything but the keys on the command line, which stay visible in `ps` |
| L-23 | ✅ Fixed |  |
| L-24 | ✅ Fixed | values <= 0 refused |
| L-25 | 🟡 Partly fixed | no `strtok` and no static hex buffers left; the mapper globals are still not thread-safe |

---

## 7. Additional findings

Found while fixing the library, N-26 and later in the network client. All of them are fixed. ✔ means that the problem was reproduced with the original code.

| ID | Severity | Where | Issue | PoC |
|---|---|---|---|---|
| N-1 | Medium | `btc_tx_sign_input` | Asserted that a DER signature has at least 70 bytes. Valid signatures are sometimes shorter (about 1 of 256), so Debug builds aborted at random while signing. | ✔ |
| N-2 | Medium | `logdb_memdb_rbtree.c` | Overwriting a key inserted a duplicate. After writing v1..v4, `find` returned v2 and the count was 4. After a delete, an old value (v3) came back. | ✔ |
| N-3 | Medium | `logdb_flush` | Ignored write errors: on an unwritable file it returned success and dropped the unsaved records. Now it returns false, keeps the records, and restores the file so that the flush can be repeated. | ✔ |
| N-4 | Medium | `logdb_load(create)` | Appended a second header to an existing file, which made the database unreadable. It now overwrites the file, as the example code always claimed. | ✔ |
| N-5 | Medium | `cstr_append_buf` | Use-after-free when a string is appended to itself and the buffer has to grow. | ✔ |
| N-6 | Medium | `btc_hd_generate_key` | With a public key, `private_key` of the result was never set. `btc_hdnode_has_privkey` could return true, and `hd_derive` would then serialize uninitialized stack memory as an xpriv. | ✔ |
| N-7 | Medium | `btc_pubkey_getaddr_p2wpkh`, `_p2sh_p2wpkh` | Created segwit addresses for uncompressed public keys. Spending from them is non-standard, so funds could be stuck. | ✔ |
| N-8 | Low | `random.c` | Defining `TESTING` replaced all randomness, including key generation, with `rand()`. Removed. |  |
| N-9 | Low | `btc_hdnode_deserialize` | Accepted invalid extended keys of BIP32 test vector 5 (version and key type mismatch, depth 0 with a parent fingerprint or index). | ✔ |
| N-10 | Low | `btc_hdnode_*_ckd` | A depth above 255 was serialized modulo 256. A key path of 1024 or more characters aborted Debug builds. | ✔ |
| N-11 | Low | `logdb_delete` | NULL dereference when deleting from an empty linked-list database. | ✔ |
| N-12 | Low | `logdb_record_deser_from_file` | The record magic was read but never compared, unknown record modes were accepted, and a partial record header at the end of the file was treated as a clean end. | ✔ |
| N-13 | Low | `btc_script_classify` | Hashes and keys pushed with `OP_PUSHDATA1/2/4` were classified as P2PKH or P2SH. Consensus rules do not treat such a script as P2SH. | ✔ |
| N-14 | Low | `btc_tx_add_puzzle_out` | Accepted hashes shorter than 32 bytes, which can never be spent. | ✔ |
| N-15 | Low | `btc_base58_decode_check` | Always failed when the output buffer was larger than 128 bytes. | ✔ |
| N-16 | Low | `btc_tx_deserialize` | A transaction with no inputs and no outputs failed to parse with `allow_witness`. Handled as in Bitcoin Core now. | ✔ |
| N-17 | Low | `btc_ecc_sign_compact_recoverable` | Reported 65 bytes but wrote 64. | ✔ |
| N-18 | Low | `btc_ecc_start` | A second call leaked the first context. |  |
| N-19 | Low | `btc_tx_sign_input` | A `sighashtype` that does not fit into one byte was truncated in the signature but hashed in full. Only ALL, NONE, SINGLE and their ANYONECANPAY variants are accepted now (and DEFAULT for Taproot). |  |
| N-20 | Low | `btc_get_default_datadir` | Windows: read `HOMEDRIVE` twice instead of `HOMEPATH` and could call `strlen(NULL)`. CI compiles the fix on Windows, but no test covers it. |  |
| N-21 | Low | tests | The logdb and red-black tree tests were compiled but never run, which hid N-2. Several tests used buffers one byte too small. | ✔ |
| N-22 | Low | `bitcointool` | Unknown commands exited with status 0. `sign` ignored trailing bytes after the transaction. | ✔ |
| N-23 | **High** | trezor-crypto `hmac.c` | HMAC-SHA512 kept the key pad in a `static` buffer. Threads deriving BIP32 keys at the same time got **wrong keys without an error**: 112 of 6000 derivations with 4 threads. Funds sent to such a key could be lost. | ✔ |
| N-24 | Medium | trezor-crypto `base58.c` | Decoded private keys (WIF, xprv) were left on the stack. |  |
| N-25 | Low | trezor-crypto `base58.c` | `btc_base58_encode` and `btc_base58_decode` used stack arrays with a size chosen by the caller, so large inputs could overflow the stack. |  |
| N-26 | Medium | `netspv.c` | If a peer didn't answer in time, the client could disconnect a different one. It then waited for the first one forever. |  |
| N-27 | Medium | `netspv.c` | A known block counted as a new one. Its transactions were reported to the application again whenever a peer sent it. |  |
| N-28 | Medium | `headersdb_file.c` | Only the last 145 headers stayed in memory, but the headers of a fork could still point to one that was freed. |  |
| N-29 | Medium | `net.c` | A peer that sends requests, but doesn't read the answers, could fill the memory. |  |
| N-30 | Medium | `net.c` | A peer that never finished the handshake kept its connection forever. A few of them could block the client. |  |
| N-31 | Low | `net.c` | A peer that was disconnected for its behaviour wasn't replaced. |  |
| N-32 | Low | `netspv.c` | The transactions of the first new block after the headers weren't reported, only its header was used. | ✔ |
| N-33 | Low | `headersdb_file.c` | The first header of a file was used without a check, so a file of a different chain was accepted. |  |
| N-34 | Low | `bitcoin-spv` | The long options lost their value: `--ips` and `--dbfile` were ignored, `--maxnodes` crashed. |  |
| N-35 | Low | `bitcoin-send-tx` | Answered every request with the transaction, also if the peer had asked for a different one. |  |

---

## 8. Hardening recommendations (beyond the individual fixes)

This list only contains what is still open.

1. **Fail closed, without `assert`.** The core and `net.c` have no `assert` any more. New checks should be real ones: release builds define `NDEBUG` and remove every `assert`.
2. **Finish the SPV security model.** [0.8](#08-the-network-client) lists what is missing: newer checkpoints or a minimum chain work, a peer manager that remembers good nodes, a callback for blocks that aren't part of the best chain any more, and later BIP157/158 filters and BIP324.
3. **Add more compiler and runtime hardening in CMake.** Already set: `-fstack-protector-strong`, `_FORTIFY_SOURCE=2`, `-fstack-clash-protection` (not on macOS and Windows), RELRO/now, `-Wall -Wextra -Wstrict-prototypes -Wmissing-prototypes -Wvla -Wformat=2`, and errors for implicit declarations and insecure format strings. Still missing: `-Wconversion`, `-D_FORTIFY_SOURCE=3` (GCC older than 12 warns about it), `-ftrivial-auto-var-init=zero`, and a check that the tools are linked as PIE.
4. **Make the API safer.** Every function that writes into a caller buffer should take its size and return an error or the length written. [0.1](#01-still-open-in-the-core) lists the most important ones that don't.

---

## Appendix A – Proof-of-concept results

Built against `libbtc.a` with `-fsanitize=address,undefined -O0 -g`. Each case runs in its own process.

| # | Target | Result |
|---|---|---|
| 1 | `btc_hdnode_deserialize("4M9CmcmWsFs4")` | ASan heap-buffer-overflow READ 33 @ bip32.c:287 (H-5) |
| 2 | `btc_tx_add_address_out("18Vkf4bM")` | ASan heap-buffer-overflow READ 20 @ tx.c:680 (H-6) |
| 3 | `btc_tx_add_address_out(v1 bech32, 20-byte program)` | Output `0014…` (v0 P2WPKH) and return value `0` (H-7) |
| 4 | `btc_wallet_find_hdnode_byaddr("abc")` | ASan heap-buffer-overflow WRITE 20 @ wallet.c:494 (M-12) |
| 5 | `btc_wallet_add_wtx_move` + `btc_wallet_free` | ASan double-free; first free @ wallet.c:538 (H-1) |
| 6 | `btc_pubkey_get_hex(…, strsize=66)` | ASan heap-buffer-overflow WRITE 1 @ utils.c:154 (M-19) |
| 7 | `copy_without_op_codeseperator(4e 01000000 aa)` | ASan stack-buffer-overflow READ 5 @ script.c:74 (M-5) |
| 8 | `copy_without_op_codeseperator(4d 0001 aa)` | 4-byte input becomes 260-byte output of uninitialized heap (M-5) |
| 9 | `deser_varlen_file(4-byte buffer, FE…)` | ASan heap-buffer-overflow WRITE @ serialize.c:274 (M-16) |
| 10 | `cstr_erase(s, 2, -4)` | UBSan pointer overflow plus ASan heap-buffer-overflow @ cstr.c:206 (M-17) |
| 11 | `utils_reverse_hex(h, 3)` | ASan heap-buffer-overflow READ @ utils.c:180 (L-3) |
| 12 | `btc_p2p_msg_version_deser` with a 200-byte UA | `strlen(useragent) = 133` for a 128-byte field (M-1) |
| 13 | `deser_str(…, maxlen=0)` | UBSan pointer overflow @ serialize.c:318 (L-1) |
| 14 | `btc_p2p_message_new(…, 28-char command)` | ASan stack-buffer-overflow WRITE 28 @ protocol.c:65 (M-18) |
| 15 | `btc_hd_generate_key` aliasing | `m/1' == m/2147483649'`, `m/0' == m/2147483648` (M-9) |
| 16 | 5 garbage headers on mainnet genesis | All connected; tip height 5 (C-2) |
| 17a | `block` with fake tx, merkle root `EE…` | `sync_transaction` receives the 21M BTC output (C-1) |
| 17b | 85-byte `block`, tx count 0x200000 | 2,097,152 callback calls for zero transactions (H-8) |
| 18 | `btc_script_classify(P2PKH + truncated push)` | `TX_PUBKEYHASH` (M-6) |
| 19 | BIP143 `SINGLE`/`NONE` with an unrelated output changed | Both sighashes change (M-7) |
| 20 | WIF of private key 0 | Accepted; address `14p5cGy5…` (M-11) |
| 21 | `read_cb`: empty `ping` + next msg | Handler sees 32 bytes; `pong` sent using the next message's bytes (H-10) |
| 22 | `read_cb`: 12-char command, logging on | ASan stack-buffer-overflow READ past `hdr` @ net.c:473 (M-2) |
| 23 | `logdb_load` with varint prefix `FE` | ASan stack-buffer-overflow WRITE @ logdb_core.c:453 (M-16) |
| 24 | `btc_wallet_load` round trip | Master xpriv printed to stdout on create and on reload (H-2) |

Existing test suite under ASan/UBSan: UB at bip32.c:172 (M-10), a zero-size VLA at test/tx_tests.c:935, and a stack-buffer-overflow at test/tx_tests.c:952 (an undersized `hexbuf`; a test bug that shows the L-4 contract problem).
