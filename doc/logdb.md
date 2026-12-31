# logdb: the append-only file

logdb is the default file format of [the wallet](wallet.md): a file that only grows at its end. After a crash or a power failure, the last change is there completely or not at all, and everything before it is untouched.

This document is complete enough to write another program that reads the files. There is one already, [contrib/logdb.py](../contrib/logdb.py): it prints the content of a file. The code of libbtc is in [logdb.c](../wallet/src/logdb.c), and its interface in [logdb.h](../wallet/src/logdb.h). It isn't a part of the public interface.

**The format can change without notice until the first release of libbtc, and later between releases.** Then this document changes too, but maybe not the version number in the file. See [Changes of the format](wallet.md#changes-of-the-format).

* [The idea](#the-idea)
* [The format](#the-format), with an [example](#example)
* [The records of the wallet](#the-records-of-the-wallet)
* [Reading](#reading)
* [Writing](#writing)
* [Lock](#lock)
* [What it doesn't do](#what-it-doesnt-do)
* [How it was tested](#how-it-was-tested)

## The idea

* **A record** is a type (one byte) and some data. logdb doesn't know what they mean.
* **A commit** is one or more records that belong together. It is the smallest thing that can be written.
* **There is no search.** The application reads all records once when it opens the file, and keeps what it needs in memory. If a value changes, it writes a new record, and the later one counts.

So it fits small amounts of data that rarely change. If the data doesn't fit into memory, or needs an index, use a database.

## The format

All numbers are unsigned and little endian. There are no gaps and no padding. "Checksum" always means the **first 8 bytes of SHA256**, one round.

**The file starts with a header of 32 bytes.** It never changes.

| Position | Size | Content |
|---|---|---|
| 0 | 8 | `6c 6f 67 64 62 0d 0a 1a`, this is `"logdb\r\n\x1a"` |
| 8 | 4 | version of the format: 1 |
| 12 | 12 | salt: random, different in each file |
| 24 | 8 | checksum of the 24 bytes before |

**The commits follow.** Each one has a header of 24 bytes:

| Position | Size | Content |
|---|---|---|
| 0 | 4 | number of the commit: 1, 2, 3, ... |
| 4 | 4 | size of the content in bytes |
| 8 | 8 | checksum of: salt, the 8 bytes before, content |
| 16 | 8 | checksum of: salt, the 16 bytes before |
| 24 | | content |

**The content is one or more records:**

| Position | Size | Content |
|---|---|---|
| 0 | 1 | type |
| 1 | 4 | size of the data in bytes, can be 0 |
| 5 | | data |

A file has at most 1 GB (2^30 bytes).

### Why it looks like this

* **`\r\n\x1a` at the start:** a program that converts line breaks destroys these bytes, so the reason is easy to see.
* **The header has two checksums.** The second one only covers the header. So a damaged size can be told apart from damaged content, and a header can be recognized at any position. [Reading](#reading) needs this.
* **The salt** is a part of every checksum. After a power failure, a file can contain old blocks of the disk, maybe from another logdb file. Their checksums are wrong here. And nobody can prepare data that looks like a commit of this file, for example in a transaction.
* **SHA256, not CRC32.** It misses 1 of 2^64 random errors instead of 1 of 2^32, and libbtc already has it. The time doesn't matter: a checksum takes less than a microsecond for a small commit, and waiting for the disk takes milliseconds.

The checksums only find accidents. Somebody who can change the file can also calculate new checksums.

### Versions

These rules apply from one release to the next, see [Changes of the format](wallet.md#changes-of-the-format).

The version only changes if older programs can't read the commits any more. The header of the file stays the same in all versions, so a program can always tell a newer file (`BTC_ERR_NEWER_VERSION`) from a damaged one (`BTC_ERR_INVALID_DATA`). A new type of record doesn't need a new version. The application decides what it does with a type that it doesn't know.

### Example

A file with two commits, 104 bytes. The salt is `00 01 02 ... 0b`, a real one is random. The unit test `test_logdb_example` uses the same bytes.

```
6c6f6764620d0a1a 01000000 000102030405060708090a0b 9d371aeee02111ef    header
01000000 0f000000 9e228b1590494d67 f07586211d087a75                    commit 1, 15 bytes
    01 05000000 68656c6c6f                                             type 1, "hello"
    02 00000000                                                        type 2, empty
02000000 09000000 6c70bea2ce09d6c9 c131b67cc579331e                    commit 2, 9 bytes
    03 04000000 000102ff                                               type 3, 4 bytes
```

## The records of the wallet

[store_logdb.c](../wallet/src/store_logdb.c) translates between these records and the wallet. Sizes are in bytes, and the last field takes the rest of the record.

| Type | Name | Data |
|---|---|---|
| 1 | `WALLET` | Hash of the genesis block (32), time of the creation (8), public [descriptor](descriptors.md) as text |
| 2 | `SECRET` | What it is (1), encryption (1). Only if it is encrypted: salt (16), N (4), r (4), p (4). Then the value |
| 3 | `NEXT_INDEX` | Branch (1), index of the first unused key in it (4) |
| 4 | `TX` | Height of the block (4), position in the block (4), time of the block (4), number of our outputs (4). For each one: its position in the transaction (4), branch (1) and index (4) of its key. Then the complete transaction |
| 5 | `BLOCK` | Height (4), hash (32), time (4) |
| 6 | `UNDO` | Height (4) |

* **The first commit is always `WALLET` and `SECRET`,** in this order and nothing else. They are an error anywhere else, so nothing that is written later can replace the key.
* **`SECRET`:** the first byte is 1 for the descriptor with the private key as text. It is 0 for a watch-only wallet, then the encryption is 0 too, and there is no value. The encryption is 0 for none, or 1 for scrypt and ChaCha20-Poly1305. [wallet.md](wallet.md#the-password) explains how to decrypt it, and which values of N, r and p are allowed. The encryption depends on every byte of both records, so none of them can be changed without the password.
* **The branch and the index** say which key of the descriptor it is. The first path in `<0;1>` is branch 0, the second one is branch 1, and the index replaces the `*`. The branch is 0 for the addresses that are given out, and 1 for [change](wallet.md#keys-and-addresses). Other values are an error.
* **`NEXT_INDEX`** never gets smaller, for each of the two branches. It is 0 if there is no such record. The wallet keeps the hashes of all keys of a branch up to 100 after this index in memory, and refuses an index for which they would be more than 2^30 (2^26 - 1 if `size_t` has 32 bits).
* **`TX`** comes before the `BLOCK` that contains it, in the order of the block. The outputs are sorted by their position. Transactions that only spend have none. The indexes of the keys are smaller than the last `NEXT_INDEX` of their branch: if somebody pays to an address that wasn't given out, a new `NEXT_INDEX` comes first. The amounts, and which output is spent, follow from the transactions.
* **`BLOCK`** is the block after the last one. The first one, and the first one after everything was undone, can have any height.
* **`UNDO`** removes all blocks and transactions with this height or a higher one. What they have spent is unspent again.
* Hashes and transactions have the same bytes as in the P2P protocol. Programs usually show a hash in the reverse order.
* **An unknown type** of a record, a secret or an encryption comes from a newer version of libbtc: `BTC_ERR_NEWER_VERSION`.

**The state of the wallet is the result of all records, one after the other.** Only the last 1,001 blocks matter, older ones are ignored.

**After an interrupted write,** the wallet leaves out one address. The last commit could also have been complete and damaged later, and then somebody could already know the address in it. Everything else is found in the blocks again.

## Reading

1. Check the first 8 bytes and the checksum of the header, then the version.
2. Read the commits one after the other. A commit is valid if
   * its header is complete, and the checksum of the header is right,
   * its number is the expected one,
   * its content is complete, and the checksum of the content is right.
3. If the file ends directly after a valid commit, everything is fine.
4. Otherwise, there is something that isn't a valid commit. Its number would be `k`:

| | Result |
|---|---|
| `k` is 1 | **The file is damaged.** It was already complete before anybody could use it |
| There is a valid header with a number larger than `k`, at any later position | **The file is damaged** |
| Everything else | **The last write was interrupted.** Ignore the rest, the state is the one after commit `k - 1` |

A damaged file (`BTC_ERR_INVALID_DATA`) is never changed, so that it can still be repaired.

**The second row is important.** A commit is only written when the one before is safe on the disk. So if there is a later one, a crash can't be the reason that this one isn't valid. A program that just stops at the first commit that isn't valid would delete everything behind one wrong bit.

To find such a header, check every byte position, not only the ones where a commit is expected: the size could be the part that is damaged. The checksum has to be calculated only if the number is possible. It is larger than `k`, but not by more than the number of commits that fit into a file (2^30 / 24).

A valid commit without a record, or with a record that is longer than the commit, is also `BTC_ERR_INVALID_DATA`. Only a program with a mistake can write this.

**One case can't be decided:** if the *last* commit is damaged later, it looks like an interrupted write. `btc_logdb_read` tells the application if there was a rest (`incomplete_out`), so that it can be careful.

## Writing

1. Collect the records in memory.
2. If there is a rest behind the last valid commit, cut it off.
3. Write the commit at the end with one call.
4. Wait until it is on the disk. Only then tell the caller that it worked.

**A new file** is created with the mode 0600. Its header and the first commit are written together, and then the directory is written to the disk too, because it contains the name of the file. Until then, there is no valid file, and the caller has to delete it after an error. A program that is killed in these milliseconds can leave a file behind that can't be opened.

**Waiting for the disk** is `fsync`, on macOS `F_FULLFSYNC`, and on Windows `FlushFileBuffers`. With `fsync` on macOS, the data can still be in the cache of the disk. This is most of the time that a commit takes, about 4 ms on a Mac with an SSD. Write several records in one commit if they can wait.

It isn't necessary to wait after step 2. If parts of the rest appear again after a power failure, they never contain a commit with a higher number than the new one.

**Errors:**

| | |
|---|---|
| Writing fails, for example because the disk is full | What was written is cut off again. The next commit can work |
| Cutting off fails too | The next commit tries it again. If the program ends before, the rest is ignored when the file is opened |
| Waiting for the disk fails | The commit is cut off, and nothing else can be written until the file is opened again. Linux can forget the data that it couldn't write, and then report a success for the second attempt |

The records of a failed commit are gone. The application has to read the file again, or remember what it was.

## Lock

The file is locked for as long as it is open, so only one program can use it: **nobody else can write or read it** with libbtc at this time. `btc_logdb_open` waits for up to half a second, then it returns `BTC_ERR_FILE_IN_USE`. This also happens if the same program opens the file twice.

* The system removes the lock if the program crashes. There is no lock file that somebody has to delete.
* Other programs don't know about the lock. **A copy for a backup is always possible,** and at worst its last commit is incomplete.
* It is `flock` on Linux, macOS and the BSDs. Windows locks one byte at position 2^62 with `LockFileEx`, because it really refuses to read what is locked.
* `fcntl` isn't used. Its locks don't stop the same program, and they disappear when it closes any other handle of the file.
* After waiting, the program checks that the locked file still has this name. Another one could have replaced the file, and everything written to the old one would be lost.
* Network drives are only safe if they support these locks. If `flock` isn't supported at all, the file can't be opened.

Several readers at the same time would be possible with a shared lock, without a change of the format. Nothing needs it yet.

## What it doesn't do

* **It never gets smaller.** Old values stay in the file. The plan is to write a new file with only the current values, and then to rename it.
* **It doesn't protect against changes on purpose,** see above.
* **It can't notice if complete commits are missing at the end,** for example because somebody has restored an old backup.
* **It doesn't repair damage in the middle.** It only finds it. Keep a backup.
* **It doesn't encrypt anything.** The application has to do this before.
* **It can't help if the disk lies** about what it has written.

## How it was tested

[logdb_tests.c](../wallet/test/logdb_tests.c) writes and checks the format with its own code:

| Test | Has to give |
|---|---|
| The file is cut at every length | The state after the last complete commit. Then the next commit works |
| Every byte is changed in 3 ways | An error. In the last commit, the state before it |
| Random parts of the last commit are missing or old: 64, 512 and 4,096 bytes | The state before it |
| Every call of the system fails once, or the disk stays broken | The state before or after the commit |
| Commits are missing, repeated, from another file, or have invalid content and right checksums | See [Reading](#reading) |
| The file is open in the same program, in another one, in one that was killed, or it is replaced | See [Lock](#lock) |

The wallet has its own tests with this format in [wallet_tests.c](../wallet/test/wallet_tests.c). They write records that the wallet never writes, with right checksums. They kill it at more than 150 random writes, let random calls of the system fail, and compare the wallet with a second implementation after each one. All blocks are found again, and no address is given out twice.

`tooltests_wallet.py` reads the files of `bitcoin-wallet` with [contrib/logdb.py](../contrib/logdb.py), which was written with this document. It calculates the same blocks, transactions and unspent outputs as the program.

The fuzz target `fuzz_wallet` opens files with any records and right checksums, see [fuzzing.md](fuzzing.md).

Nothing here has pulled the plug of a real computer.
