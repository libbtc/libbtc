# Fuzzing

libbtc reads data that somebody else controls: transactions, scripts, addresses, keys, network messages and files. A fuzzer generates millions of such inputs, most of them broken in some way, and checks that nothing bad happens. This document explains how it works in this project, how to run it, and what it doesn't cover.

## Quick start

With clang on Linux, which includes libFuzzer:

```
CC=clang CFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer" \
    cmake -S . -B build-fuzz -DWITH_FUZZ=ON -DWITH_NET=ON -DWITH_WALLET=ON
cmake --build build-fuzz -j
mkdir new
build-fuzz/fuzz_tx -max_total_time=600 -use_value_profile=1 new fuzz/corpus/tx
```

The fuzzer reads the known inputs from both directories and writes new interesting ones to the first one (`new`). It ends after 10 minutes, or as soon as it finds a problem.

| Target | Input | Needs |
|---|---|---|
| `fuzz_tx` | A serialized transaction | |
| `fuzz_script` | A script | |
| `fuzz_address` | An address as text, and binary data that gets encoded | |
| `fuzz_key` | Extended keys, WIF, derivation paths, public keys, ECDSA and Schnorr signatures, signed messages, seed words, key tweaking for Taproot. The first byte selects the test | |
| `fuzz_descriptor` | An output descriptor without its checksum. Some characters stand for a key, for example `$` for an xpub. The first byte selects the network and the index | |
| `fuzz_taproot` | A Taproot script tree, as a list of scripts with their depths. The same bytes are also used as a control block | |
| `fuzz_txbuilder` | A list of calls of the transaction builder: inputs, outputs, change, keys and limits | |
| `fuzz_p2p` | A P2P message with its header | `WITH_NET` |
| `fuzz_net` | What two peers send to an SPV client: P2P messages, one after the other | `WITH_NET` |
| `fuzz_block` | A block with its witnesses, as a peer sends it | `WITH_NET` |
| `fuzz_scan` | What the peers of a block scanner do, as a list of steps: connect, answer a request, send something else, stay silent, leave | `WITH_NET` |
| `fuzz_fetch` | The same for the download of a single block, by its hash or by its height | `WITH_NET` |
| `fuzz_wallet` | The file of a wallet, as a list of records. Then the wallet adds a block and opens the file again | `WITH_WALLET` |

If the configure step says `Fuzzing engine: none, only for replaying inputs`, your compiler doesn't have libFuzzer. See [Without libFuzzer](#without-libfuzzer).

## How it works

### Coverage-guided fuzzing

Random bytes are rejected by the first check of a parser. The code behind it would never be tested. libFuzzer solves this with feedback: the compiler adds a counter to every branch (`-fsanitize=fuzzer-no-link`). libFuzzer changes a known input a little and runs it. If a new branch was reached, the changed input is kept and becomes the base for further changes. Step by step, the inputs get deeper into the code.

`-use_value_profile=1` additionally observes comparisons. An input that matches 3 of 4 expected bytes counts as progress, although it takes the same branch as one that matches none.

### What is a bug?

A fuzzer only notices a crash. Something has to turn a mistake into a crash:

1. **Sanitizers** do it for memory errors and undefined behaviour. Without them, reading one byte too many usually has no visible effect.
2. **`FUZZ_CHECK`** does it for wrong results. This is where most of the work in [fuzz/](../fuzz/) is. A wallet library that never crashes but calculates a wrong hash is worthless.

What is the right result for an input nobody has seen before? There are three ways to know something about it:

| Method | Example |
|---|---|
| **Round trip:** convert there and back | A parsed transaction has to be serialized to exactly the same bytes. A decoded address has to be encoded to the same text |
| **Two ways to the same result** | A child key derived from the private key and one derived from the public key have to fit together. A public key recovered from a signature has to verify it |
| **A second implementation** | `fuzz_tx` contains the signature hashes again, written directly from BIP143, BIP341, BIP342 and the original rules. `fuzz_taproot` calculates the Merkle root from the root to the leaves, the library does it from the leaves to the root. `fuzz_script` contains the classification of scripts again, as a comparison of bytes. `fuzz_key` reads seed words again, with one byte for each bit. `fuzz_descriptor` contains the rules of the BIPs again, as a recursive parser that writes the scripts directly from the input. `fuzz_txbuilder` adds up the amounts and measures the signed transaction. `fuzz_block` contains the rules for a block again: the merkle tree from the root to the leaves, the commitment to the witnesses (BIP141) and the height (BIP34) |

The second implementations are slower or simpler than the ones in the library, and share no code with them where it matters. They will be most useful when the library gets faster versions of these functions: the fuzzers compare the new code with them for millions of transactions.

### Checksums

An address ends with a checksum. The chance to guess it is 1 to 4 billion, so a fuzzer that only changes the text of an address would never get behind this check. Therefore `fuzz_address` and `fuzz_key` also use the input as *data*, add the right checksum, and pass on the result. This is how an extended key with an invalid public key gets tested.

A descriptor has a checksum of its own, and the keys in it have one too, or are points on the curve. `fuzz_descriptor` adds the first one, and replaces single characters by keys. So the fuzzer only has to find the structure, and the inputs stay short.

`fuzz_p2p` ignores the checksum in the message header for the same reason.

A block chain is the extreme case: a block contains the hash of the one before it, the merkle root of its transactions, and needs a proof of work. `fuzz_net` therefore corrects the input before the client gets it. A field that is 0 is replaced by the right value, for example the merkle root, and a hash can be written as "the block before the last one". The fuzzer can then change transactions, move blocks and build forks, and still gets a chain that a real client would accept. Everything that isn't 0 stays wrong if it is wrong.

`fuzz_block` does the same for a single block: a merkle root of 0 and a witness commitment of 0 are replaced by the right values. The library then has to accept the block if it follows the rules of the target, and refuse it otherwise.

The download of blocks goes one step further (`blockscan.c` and the second half of `netblock.c`). The library asks a peer for a block by its hash, and sends a ping with a random number after each request: the answer to the ping without the block means "I don't have it". No input can contain such answers. So the input of `fuzz_scan` and `fuzz_fetch` is not what the peers send, but what they do, as a list of steps with 4 bytes each: a peer connects, completes the handshake, answers one of its requests, sends a block or headers that nobody has asked for, stays silent for some seconds, or leaves. A block or the headers can be right, without witnesses, different in one bit, cut, or from another chain. The chain behind it is always the same: 40 blocks with and without witnesses, some of them from before SegWit.

After the last step, honest peers connect and the others stay silent. Now the download has to come to an end. Before that, the two targets check after every step: Has the application got each block once, in the right order, with exactly the transactions and witnesses of the chain? Is everything that the library sends a valid request for something that is still missing, to a peer that has completed the handshake? Did three peers say "I don't have it" if that is the result? Is a silent peer replaced after two minutes, and not too early? And for a single block: Is the hash of the block at a height only used after the headers have reached the next checkpoint? Could a peer that wasn't asked change anything?

The file of a wallet has a checksum for every commit. `fuzz_wallet` gets the records only, and writes the file around them. A transaction can spend "the transaction before the last one", because nobody can guess its hash either. Two types that don't exist in a real file damage a commit or end it.

This target knows some of the rules in [logdb.md](logdb.md), without using the code of the library, and checks that the wallet refuses a file that breaks one. If the wallet opens the file, the target compares the outputs with the transactions, and the balance with both. After the wallet has added a block and was opened again, it has to know exactly the same as before. Opening alone must never change the file.

`fuzz_net` also checks more than memory errors. After every message: Is the chain valid from the tip to the genesis block? Did the application only get complete blocks that were requested, with transactions that match the header? Is everything that the client sends a valid message? Does the client still wait for something if a peer has more blocks, and does it replace a peer that doesn't answer?

### Seeds and corpus

A *seed* is an input made by hand. It shows the fuzzer a format that would take long to guess. The *corpus* is the collection of all inputs that reach something different.

[fuzz/corpus/](../fuzz/corpus/), [net/fuzz/corpus/](../net/fuzz/corpus/) for the targets of `btc_net`, and [wallet/fuzz/corpus/](../wallet/fuzz/corpus/) for the one of the wallet contain both:

* Files with a readable name are seeds. [make_seeds.py](../fuzz/make_seeds.py) writes them, and is the place to read or change them.
* Files with 40 hexadecimal digits were found by libFuzzer. The name is the SHA1 of the content.

The inputs that were found are reduced to the smallest set that still reaches every branch. Together with the seeds, that makes 969 files with 161 KB of data. A larger corpus would help a long fuzzing session a bit, but it would be a burden for the repository.

## Regression tests

A build with `-DWITH_FUZZ=ON` adds one test per target to `ctest`. They run every input in the corpus once, which takes about a second. Combined with a sanitizer build, this is a normal unit test with 969 unusual inputs.

Every input that ever caused a crash belongs into the corpus, with a name that says what was wrong.

## In CI

* The job with ASan and UBSan runs the regression tests.
* Thirteen jobs run libFuzzer for two minutes each. This finds mistakes that are easy to reach. It doesn't replace a long run.

If a job fails, the input is attached to it as an artifact.

## When it finds something

The fuzzer writes the input to a file, for example `crash-da39a3ee...`, and prints where the problem is.

```
build-fuzz/fuzz_tx crash-da39a3ee...                           # repeat it
build-fuzz/fuzz_tx -minimize_crash=1 -runs=100000 crash-da...  # make the input smaller
```

1. Find out which one is wrong: the library, or the check in the fuzz target.
2. If the library is wrong in a way that others could exploit, don't publish the input before the fix.
3. Fix it, and add a unit test that explains the case.
4. Add the input to the corpus, to `make_seeds.py` if it can be written down in a readable form.

## Without libFuzzer

GCC, Apple's clang and some packages of clang don't have it. The targets are then linked with [standalone.c](../fuzz/standalone.c), a small driver with the same command line:

```
build-fuzz/fuzz_tx fuzz/corpus/tx                          # run all inputs once
build-fuzz/fuzz_tx -runs=1000000 -seed=7 fuzz/corpus/tx    # and a million random changes of them
```

It knows nothing about coverage, so it doesn't get better over time. But it works with every compiler. It is useful to check another compiler, CPU or operating system. If something crashes, the input is written to `crash-input`.

**macOS:** the LLVM of Homebrew includes libFuzzer (`brew install llvm`, then use its `clang`; not tested by us). libFuzzer can also be compiled from the source code of LLVM, and used with Apple's clang. This is how the local runs for this document were made:

```
git clone --depth 1 --branch llvmorg-23.1.8 https://github.com/llvm/llvm-project
(cd llvm-project/compiler-rt/lib/fuzzer && CXX=clang ./build.sh)
CC=clang CFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all" \
    cmake -S . -B build-fuzz -DWITH_FUZZ=ON -DWITH_NET=ON -DWITH_WALLET=ON \
    -DLIB_FUZZING_ENGINE="$PWD/llvm-project/compiler-rt/lib/fuzzer/libFuzzer.a;-lc++"
```

**Other engines:** `LIB_FUZZING_ENGINE` takes the library or the flag of every engine that calls `LLVMFuzzerTestOneInput`, for example honggfuzz or AFL++. Set the instrumentation it needs with `CC` and `CFLAGS`. Only libFuzzer was tested.

## Results

### Do the fuzzers find bugs?

A fuzzer that never reports anything is either proof of good code, or broken. To find out, 17 mistakes were built into a copy of the library, one at a time. Each one is a mistake that somebody could really make.

*Replay* means that the input in the corpus alone finds the mistake. libFuzzer ran three times with different random numbers, and without the seeds that were made for these mistakes (Apple M4 Max): for up to 60 seconds without four of the seeds, `fuzz_net` for up to 30 seconds with only three of them.

| Target | Mistake | Replay | libFuzzer |
|---|---|---|---|
| `script` | A push operation may be longer than the script | yes | 0.1 s |
| `tx` | BIP143: the sequences are hashed with `ANYONECANPAY` | yes | 0.1 s |
| `tx` | Original algorithm: wrong sequence of the inputs in front of the signed one | yes | 0.1 s |
| `tx` | A length may be written with more bytes than necessary | yes | 0.1 to 9.6 s |
| `address` | Bech32 is accepted where Bech32m is required | yes | 0.1 s |
| `address` | The buffer of the Base58 encoder is too small | yes | 0.1 s |
| `key` | An extended key may have additional bytes | yes | 0.1 s |
| `key` | The index 2^31 is accepted in a path, and becomes a hardened one | yes | 0.1 s |
| `p2p` | An IPv6 address is taken for an IPv4 address | yes | 0.1 s |
| `p2p` | The user agent may be longer than the buffer for it | yes | **only in 1 of 3 runs** |
| `net` | The merkle root of a block isn't compared | yes | 0.1 to 0.5 s |
| `net` | A block that wasn't requested is used | yes | 0.2 s |
| `net` | The client doesn't continue after an answer without new blocks | yes | 0.7 to 1.1 s |
| `net` | A handler also sees the message after its own | yes | 0.2 s |
| `net` | The proof of work of a header isn't checked | yes | 0.4 s |
| `net` | A peer that doesn't answer isn't replaced | yes | 0.1 s |
| `net` | The size of an `inv` message isn't checked | **no** | **not found** |

The first version of the seeds missed four of the first ten in a replay, so they got a seed. The user agent is the most instructive one. To find it, the fuzzer has to write a length above 1024, and also provide that many bytes. Nothing on the way there looks like progress. **Limits need a seed on both sides.** The fuzzer doesn't find them reliably.

The first version of `fuzz_net` missed three mistakes in a replay. A crash wouldn't have been the consequence of any of them, so it got a check for each. The last row is still missed: without the check, the client uses variables that nobody has set, which only MemorySanitizer reports. A unit test covers it (`test_spv_inv`).

The tests for seed words in `fuzz_key` were checked with 64 mistakes in `bip39.c`. The seeds alone find 50 of them in a replay. Two of the others make no difference, and the rest is in functions that the target doesn't call, or only shows with a buffer that is too small or with a leak check. The unit tests find all 62 that make a difference.

`fuzz_descriptor` was checked with 202 mistakes in `descriptor.c`. The first version only compared the library with itself: the scripts of a descriptor with those of the text that it writes. The seeds found just 69 of the mistakes, because a hardened step that gets lost while reading is also lost in the written text. With the second implementation and some more seeds, the corpus finds 134. The unit tests find 189, and none of the other 13 changes a result: six of them don't erase a secret, and the rest makes no difference.

`fuzz_wallet` was tested in the same way, with 14 mistakes in `logdb.c`, `store_logdb.c` and `wallet.c`. The first version found only 5 of them in a replay, because it didn't know that the wallet has to refuse a file. The corpus finds all of them now. libFuzzer got only two of the seeds and 25 seconds, two times:

| Mistake | libFuzzer |
|---|---|
| The size of a commit may be a bit larger than the file | 7.9 and 8.2 s |
| The rest of an interrupted write isn't cut off before the next commit | 0.7 and 5.7 s |
| A record may have additional bytes | 0.7 and 0.9 s |
| The amount of an output isn't checked | 1.7 and 5.5 s |
| The block of the last transaction may be missing | 8.5 and 12.8 s |
| A transaction may have additional bytes | 3.5 s in one of two runs |
| An output may be in the list twice | 19.3 s in one of two runs |
| The size of a record may be larger than the commit. A damaged commit in the middle is ignored. The next index gets smaller. An output is spent twice. An undone transaction still spends an output. A transaction is there twice. An address that was paid wasn't given out | **not found** |

Three more were left out, because they have no effect that the target could see. In two cases, a later check refuses the same file.

`fuzz_block`, `fuzz_scan` and `fuzz_fetch` got the same test, with 46 mistakes in `netblock.c` and `blockscan.c`. Here libFuzzer only started with the plain seeds of a target, which show the format and no special case: `four-transactions` and `witnesses`, `honest`, `by-hash` and `by-height`. It ran three times for up to 60 seconds (Linux x86_64, clang 18, two of these runs at the same time on two cores):

| Target | Mistake | Replay | libFuzzer |
|---|---|---|---|
| `block` | The merkle root isn't compared with the header. The witnesses aren't compared with the commitment. A new block is accepted without its witnesses. Bytes after the last transaction are accepted | yes | 0.1 to 0.4 s |
| `block` | Witnesses without a commitment are accepted | yes | 0.2 to 0.8 s |
| `block` | The height of a block with version 1 is read | yes | 0.9 to 1.2 s |
| `block` | Equal neighbours in the merkle tree are accepted | yes | 0.4 to 9.4 s |
| `block` | A negative height is accepted | yes | 0.5 to 13.5 s |
| `block` | A second coinbase is accepted | yes | 12.2 to 26.8 s |
| `block` | A commitment in a longer script isn't seen | yes | 14.0 to 27.3 s |
| `block` | The first commitment counts instead of the last one. The value in the witness of the coinbase may be longer. The witness of the coinbase may have more values. A block with the smallest transactions is refused. A height may have 5 bytes. The opcode for 16 isn't read as a height | yes | **not found** |
| `scan` | A block that has to wait doesn't end its request. A peer that doesn't answer is never replaced. The scan ends one block too early. The requests to a peer that has left are never repeated. One peer without the block is enough for "not found". A pong with any content counts as "not found". A peer is asked before its handshake | yes | 0.1 to 0.2 s |
| `scan` | A peer is replaced for the others before the time for it has passed | yes | 0.1 to 0.4 s |
| `scan` | The scan goes on after the application has stopped it | yes | 0.3 to 2.1 s |
| `scan` | A peer has one minute for an answer instead of two | yes | 0.7 to 3.3 s |
| `scan` | A block that is already waiting for its turn is taken again | yes | 0.3 to 7.3 s |
| `scan` | The window is one block too long | yes | 1.2 to 11.0 s |
| `scan` | The "not found" answers for a block also count for a later one | yes | **not found** |
| `scan` | A peer is also replaced for the others if nobody else can take its block | **no** | **not found** |
| `fetch` | A pong with any content counts as "not found". A peer that doesn't answer is never replaced. The next peer continues after the headers of the peer before. A peer without the block counts twice. A height after the second checkpoint is accepted. The hash of the block after the wanted one is taken. A peer is asked before its handshake. A peer that completes its handshake isn't asked | yes | 0.1 s |
| `fetch` | A peer has one minute for an answer instead of two | yes | 0.2 to 0.6 s |
| `fetch` | The messages of a peer that wasn't asked are used | yes | 3.1 to 9.3 s |
| `fetch` | The witnesses of a block aren't compared with the commitment | yes | 2.2 to 10.9 s |
| `fetch` | The last header isn't compared with the second checkpoint | yes | 7.4 to 19.0 s |
| `fetch` | A peer is replaced one second too early | yes | 4.8 to 30.4 s |
| `fetch` | A block is accepted before the headers have reached the second checkpoint | yes | 7.2 to 39.5 s |
| `fetch` | A header doesn't have to follow the one before it | yes | 22.5 to 40.8 s |
| `fetch` | Headers are also accepted after the second checkpoint was reached | yes | 7.9 to 47.4 s |

The corpus finds 45 of them, and libFuzzer 38 in each of its runs. The first version of the seeds missed seven in a replay. Six of them got a seed: five need something at the right moment, for example a block between two messages with headers, and one needs the other side of a limit. The seventh had a seed, a block with a byte behind it. But the target only corrected the merkle root of a block with nothing behind it, so the library refused the seed for another reason. What libFuzzer doesn't find in a minute are special forms of the coinbase transaction, and "not found" answers at the right places.

The first version of `fuzz_scan` didn't know how long a peer may be silent, and missed the one minute. Now it checks the limits that don't depend on the other peers. The last row of `scan` is still missed: the scanner replaces a slow peer earlier if the others wait for its block, and the target doesn't know which peer could take another block.

### What was found in libbtc

| Where | Runs | Findings |
|---|---|---|
| macOS arm64, libFuzzer with ASan and UBSan, 3 processes per target for 500 seconds | 57 million | none |
| Linux x86_64, GCC 12 with ASan and UBSan, standalone driver | 5 million | none |
| macOS arm64, libFuzzer with ASan and UBSan, after Taproot addresses were added (without `fuzz_p2p`) | 5 million | none |
| The same, only `fuzz_tx`, while the Taproot signature hash and signing were added | 2 million | none |
| The same, `fuzz_taproot`, after script trees and control blocks were added | 2.9 million | none |
| The same, `fuzz_tx`, after spending with a script was added | 0.3 million | none |
| macOS arm64, all six targets with the finished Taproot code, 3 processes per target for 500 seconds | 135 million | none |
| macOS arm64, `fuzz_net` after the network client was rewritten, 3 processes for 500 seconds | 17.8 million | none |
| Linux x86_64, `fuzz_net` with GCC 12, ASan, UBSan and LeakSanitizer, standalone driver | 1.5 million | none |
| macOS arm64, `fuzz_txbuilder`, standalone driver, 46,000 of the runs with ASan and UBSan | 0.3 million | none |
| macOS arm64, `fuzz_descriptor`, libFuzzer with ASan and UBSan, 8 processes for 55 seconds | 3.7 million | none |
| macOS arm64, `fuzz_wallet`, libFuzzer with ASan and UBSan, 6 processes for 500 seconds | 0.2 million | see below |
| Linux x86_64, `fuzz_wallet` with GCC 12, ASan, UBSan and LeakSanitizer, standalone driver | 10,000 | none |
| Linux x86_64, `fuzz_block`, libFuzzer of clang 18 with ASan and UBSan for 600 seconds | 8.6 million | none |
| The same, `fuzz_scan` | 0.23 million | none |
| The same, `fuzz_fetch` | 0.8 million | none |
| Linux x86_64, these three targets with GCC 13, ASan, UBSan and LeakSanitizer, standalone driver | 2.7 million | none |

In the run with 135 million inputs, `fuzz_tx` only did 1.3 million of them: it is the slowest target, because each run creates and verifies several signatures.

`fuzz_txbuilder` only ran with the simple driver so far, which doesn't look for new branches. A long run with libFuzzer is still missing.

`fuzz_wallet` is slow, because each input derives several hundred keys and waits for the disk. The first inputs showed that the wallet accepted a file with a payment to an address that wasn't given out, and would then have given it out as a new one. The wallet never writes such a file. Now it refuses it.

`fuzz_scan` is slow as well, about 400 inputs per second: each one creates an event loop and its connections. Every check that failed in the first runs of the three targets for blocks was a mistake of the target. Most of them were about the time. The targets tell the library a later time, and then a peer that got its request a moment ago looks late too.

Nothing else was found, because a [security review](../SECURITY_REVIEW.md) had fixed this code before. It lists what such a fuzzer would have found otherwise.

### Coverage

Lines that were executed by the first 432 inputs. The rows from `txbuilder.c` on were measured later, with all inputs for the core or the wallet, and `netblock.c` and `blockscan.c` with those of their three targets:

| File | Lines | File | Lines |
|---|---|---|---|
| `segwit_addr.c` | 97% | `bip32.c` | 86% |
| `base58.c` | 97% | `protocol.c` | 79% |
| `script.c` | 89% | `serialize.c` | 79% |
| `tx.c`, `tx_sighash.c`, `tx_sign.c` | 87% | `ecc_libsecp256k1.c` | 81% |
| `block.c` | 85% | `ecc_key.c` | 76% |
| `taproot.c` | 99% | `netspv.c` | 93% |
| `headersdb_file.c` | 55% | `net.c` | 42% |
| `txbuilder.c` | 91% | `address.c` | 90% |
| `logdb.c` | 75% | `store_logdb.c` | 76% |
| `wallet.c` | 72% | `netblock.c` | 92% |
| `blockscan.c` | 94% | | |

What is missing are mostly functions that don't read foreign data (reading from files, building special outputs, random keys), and error paths that need a missing context. An executed line is not a tested line, so take these numbers only as a hint where nothing has been tested at all.

To repeat the measurement with clang:

```
CC=clang CFLAGS="-O0 -g -fprofile-instr-generate -fcoverage-mapping" \
    cmake -S . -B build-cov -DWITH_FUZZ=ON -DWITH_NET=ON -DWITH_WALLET=ON -DCMAKE_BUILD_TYPE=Debug
cmake --build build-cov -j
LLVM_PROFILE_FILE=tx.profraw build-cov/fuzz_tx -runs=0 fuzz/corpus/tx
llvm-profdata merge -o tx.profdata tx.profraw
llvm-cov show build-cov/fuzz_tx -instr-profile=tx.profdata src/tx.c src/tx_sighash.c src/tx_sign.c
```

## What is not covered

* **Sockets, timers and DNS** in `net.c`, and the file of the headers database. `fuzz_net` uses neither of them, the unit tests do. A message with 2,000 headers is also too long for a fuzzer.
* **The event loops of the block scanner and of the block fetcher**, `btc_block_scanner_run` and `btc_block_fetcher_run`, and the search for the checkpoints around a height. The unit tests check them.
* **When the block scanner replaces a peer for the others.** A peer has two minutes for a block, but only 15 seconds or more if all others wait for it. `fuzz_scan` executes this rule, and checks its limits: nobody is replaced in the first 15 seconds, and a peer with other blocks has the two minutes. It doesn't check whether the others really wait. The scanner also reads the clock itself. The target tells it a later time, so a wait of exactly the length of a limit can go both ways if a second begins during the run.
* **A wallet in a SQLite file.** SQLite parses it, and is fuzzed by its own developers. Behind that, the wallet uses the same code for both formats.
* **Blocks for the wallet.** `fuzz_wallet` only adds a simple one. The network client has already parsed and checked those from the network.
* **libsecp256k1.** It has its own tests and is only used through its public functions.
* **Timing.** Whether the time of an operation depends on a secret can't be seen with this method.
* **32-bit and big-endian CPUs.** Nobody has run the targets there yet.

## Adding a target

1. Write `fuzz/fuzz_<name>.c`, or in `net/fuzz/` or `wallet/fuzz/` for code of these parts, with `LLVMFuzzerInitialize` and `LLVMFuzzerTestOneInput`. Use the format of real data as input, without additional bytes for the fuzzer if possible. Then real data can be used as seeds.
2. Think about what has to be true for every input, and check it with `FUZZ_CHECK`. Without such a check, a target finds memory errors only.
3. The same input must always do the same: no time, no random numbers, no state that is left behind.
4. Limit the size of the input if the code is slower than linear.
5. Add it with `LIBBTC_ADD_FUZZ_TARGET` to the [CMakeLists.txt](../CMakeLists.txt) of the same part, and to the job in [ci.yml](../.github/workflows/ci.yml), and seeds to [make_seeds.py](../fuzz/make_seeds.py).
6. Build a mistake into the library and look if the target finds it.

To add what a long run has found, reduced to the inputs that reach new branches:

```
build-fuzz/fuzz_tx -use_counters=0 -set_cover_merge=1 fuzz/corpus/tx new
```
