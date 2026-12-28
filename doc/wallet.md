# The wallet

`libbtc_wallet` receives bitcoins and stores them in a file. **It is experimental, so don't use it for real funds. It can't spend anything yet.**

**The format of the wallet file can change at any time, without notice.** This applies to both formats, logdb and SQLite. libbtc has no release yet, so expect that a newer commit can't open your `wallet.db` any more, and use it at your own risk. See [Changes of the format](#changes-of-the-format).

It has one master key and only one type of address, P2WPKH (`bc1q...`). An application gives it complete blocks, and the wallet keeps the transactions that belong to its keys. It has no networking of its own. [wallet.h](../wallet/include/btc/wallet.h) describes every function.

`bitcoin-wallet` is the program that connects it with the network client of `libbtc_net`. Most people only need this program.

## The program bitcoin-wallet

It needs libevent, and isn't built by default:

```
cmake -S . -B build -DWITH_NET=ON -DWITH_WALLET=ON -DWITH_APPS=ON
cmake --build build -j
cd build
```

```
$ ./bitcoin-wallet create
Password (press return for a wallet without encryption):
Repeat the password:
Created wallet.db. Nobody can restore a lost password, so test it sometimes with the command checkpassword.
$ ./bitcoin-wallet getnewaddress
bc1qa33jmm7veu732kdz42ury2dkpe7zkjrnzehgwv
$ ./bitcoin-wallet sync
Get the headers...
Headers up to block 981398
Get 13 blocks...
Block 981398 (2026-12-24 05:37:49 UTC), 13 of 13
Up to block 981398 (2026-12-24 05:37:49 UTC)
$ ./bitcoin-wallet getbalance
Up to block 981398 (2026-12-24 05:37:49 UTC)
0.00000000 BTC
```

| Command | What it does |
|---|---|
| `create` | Makes a new wallet, with a [password](#the-password) if you want. It never overwrites a file. `--format sqlite` selects the other [format of the file](#the-file) |
| `checkpassword` | Tests if you still know the password, and if somebody has [changed the file](#verify-an-address). No other command needs the password, except with `--verify` |
| `sync` | Gets the headers of the block chain, and all blocks since the last sync |
| `getbalance` | The total balance, up to the block of the last sync. It includes the [change](#keys-and-addresses) |
| `getnewaddress` | The next address that was never used. `--verify` and `--details` are possible |
| `listaddresses` | All addresses that were given out, with the amount that each one has received. Those for change aren't in the list. `--verify` and `--details` are possible |
| `addressinfo <address>` | The type, the path and the received amount of one address, old or new. An error if it doesn't belong to the wallet. `--verify` is possible |
| `listunspent` | The outputs that aren't spent |
| `listtransactions` | All transactions, also those that only spend |

* **How `sync` works:** the headers come first, from the last checkpoint before the wallet was created. Then it undoes the blocks that aren't part of the best chain any more, and downloads the next ones from several nodes at the same time. No block is stored, only the transactions of the wallet. `sync` prints at most one line per second, so it doesn't show every block.
* **It downloads complete blocks,** so no node learns the addresses. But that is about 250 MB for each day. If it is interrupted, the next `sync` continues where it was.
* **It can't check if a transaction is valid,** only that miners have put work into its block. So wait for some confirmations. `listunspent` and `listtransactions` print their number. [The security review](../SECURITY_REVIEW.md#08-the-network-client) lists what else the network client can't do.
* **Files:** `wallet.db` and `headers.db` in the current directory. `headers.db` is the same file that `bitcoin-spv` uses. It can be deleted, `sync` gets it again. The test networks (`--testnet`, `--regtest`) have their own files. `--wallet` and `--headers` select others.
* **The password** isn't visible while you type it. There is no option for it, because the shell would store it in its history. In a script, it is the first line of stdin. Without any line, `create` fails. **An empty line makes a wallet without a password,** also if it comes from a mistake, such as a variable that isn't set. So a script that needs a password has to check that it isn't empty:

  ```
  ./bitcoin-wallet create < password.txt
  ```
* **In scripts:** results go to stdout, messages and errors to stderr. The exit code is 1 after an error.
* Bitcoin Core also has a program with the name `bitcoin-wallet`. Only one of them can be in the same directory.

### Verify an address

The public key in the file isn't encrypted, so somebody who can write to the file could replace it. Then `getnewaddress` prints an address of the attacker. With `--verify`, the program asks for the password and compares the addresses with the master key. If something is wrong, it prints no address. This is a good idea before somebody pays a larger amount:

```
$ ./bitcoin-wallet getnewaddress --verify
Password:
The address is verified
bc1qa33jmm7veu732kdz42ury2dkpe7zkjrnzehgwv
```

`listaddresses --verify` does the same for all addresses. **For an address that you have already given to somebody, use `addressinfo --verify`.** If the file was changed at that time and restored later, the wallet is right again, but this address still belongs to the attacker:

```
$ ./bitcoin-wallet addressinfo --verify bc1qr583w2swedy2acd7rung055k8t3n7udp7vyzyg
Password:
Error: bc1qr583w2swedy2acd7rung055k8t3n7udp7vyzyg isn't one of the first 101 addresses of wallet.db
Don't use it. It only belongs to you if a newer copy of the file has given it out
```

* `--details` adds the type and the path of the key to each line, for example `P2WPKH  m/84h/0h/0h/0/5`. `addressinfo` always prints them.
* `addressinfo` also knows the next 100 addresses, which another copy of the file could have given out. Then it prints a warning.
* A wallet without a password can't be verified, because somebody could have replaced its key too. `--verify` is an error then.
* `--verify` doesn't help if there is malware on the computer. It could change what is on the screen, and record the password.

## Keys and addresses

* `btc_wallet_create` makes a random master key and remembers the time. No block from before that time (minus two hours, because the time in a block can be wrong) can contain a payment to it, so none of them has to be downloaded.
* The addresses have the path `m/84h/0h/0h/0/i` of BIP84, on test networks `m/84h/1h/0h/0/i`. Every other wallet with BIP84 finds the same ones with the same master key.
* **Change:** the wallet can't spend yet, but another wallet can do it with the same master key, for example Bitcoin Core. It sends the change to an address with the path `m/84h/0h/0h/1/i`. The wallet also watches these addresses. Otherwise, the change would be missing in the balance after such a payment. `btc_wallet_output` and `btc_wallet_address` have the field `change` for them. `btc_wallet_get_new_address` and `btc_wallet_get_addresses` never return one, because nobody else should pay to it.
* `btc_wallet_get_new_address` returns the next address. The new index is on the disk before the application gets the address, so no address is given out twice, even after a power failure.
* The wallet also watches the next 100 keys (`BTC_WALLET_LOOKUP_WINDOW`) behind the last used one, for addresses and for change separately. It finds payments to addresses that an old backup of the file doesn't know yet, and then doesn't give them out again. These keys are derived when the file is opened, and not stored.
* Other paths aren't watched: no other account, and no other type of address (`m/44h`, `m/49h` or `m/86h`). If another wallet uses them with the same master key, these coins are missing here.

## The password

A password encrypts the master key. It is optional, because a lost password means lost bitcoins, and **nobody can restore it**. Without a password, the master key is in the file as plain text.

* **Only the private key needs the password** (`btc_wallet_get_private_descriptor`). Addresses, blocks and the balance work without it, because the file also contains the public descriptor.
* **Only the master key is encrypted.** Somebody who gets a copy of the file can't spend anything, but sees all addresses and payments, also the future ones.
* **A weak password can be guessed.** [scrypt](https://www.rfc-editor.org/rfc/rfc7914) makes each attempt expensive: it needs 128 MB of memory and about 0.1 to 0.5 seconds. That doesn't help if the password is short or a common word, and the wallet doesn't warn about it.
* **Only printable ASCII characters are allowed.** The same letter with an accent can be stored in different ways, so a password that is typed on another computer could be a different one.
* **A new wallet is tested:** `create` decrypts the key once and compares it with the addresses. If that fails, for example because of defective memory, there is an error and no file.
* **A changed file is only noticed when the password is used.** Somebody who can write to the file could replace the public key, and get all payments to new addresses. Or change the time of the creation, so that old payments are never found. The encryption of the private key depends on all of this, so `checkpassword` and `btc_wallet_get_private_descriptor` return an error if anything was changed (`BTC_ERR_INVALID_DATA`, and not a wrong password). They also calculate the public descriptor again and compare it. And they refuse a password if the key in the file isn't encrypted, because the whole wallet could have been replaced.
  * All commands without `--verify` work without the password, so they can't notice it. `getnewaddress` would print an address of the attacker, and `getbalance` would show the payments to it. See [Verify an address](#verify-an-address).
  * `checkpassword` only tests the file as it is now, not the addresses from before. `addressinfo --verify` tests one of them.
  * Without a password, the wallet compares the key and the addresses whenever it is opened. That doesn't help if both were replaced.
* The password can't be changed, and an existing wallet can't be encrypted later. Create a new wallet for this.

An encrypted key can also be decrypted without libbtc, with any library that has these two functions. The parameters are in the record `SECRET` of [logdb](logdb.md#the-records-of-the-wallet), or in the table `secrets` of SQLite:

```
key            = scrypt(password, salt, N, r, p, 32 bytes)
"wpkh(xprv..." = ChaCha20-Poly1305 decrypt(key, nonce = 12 zero bytes, additional data, value)
```

The last 16 bytes of `value` are the tag. The nonce is always zero, because each key is only used once: every file has its own random salt.

The additional data is what must not change, one after the other and without gaps:

| Size | Content |
|---|---|
| 10 | The text `descriptor` |
| 32 | The hash of the genesis block, with the same bytes as in the file |
| 8 | The time of the creation, little endian like the other numbers |
| 4 + 4 + 4 | N, r and p |
| the rest | The public descriptor as text, with its checksum |

If somebody has changed one of them, the private key can still be decrypted: ChaCha20 without Poly1305 (the first block of the key stream has the number 1) doesn't check anything. The checksum at the end of the descriptor shows if the password was right.

**The settings of scrypt come from the file,** so a prepared one could use all memory of the computer. libbtc refuses a file (`BTC_ERR_INVALID_DATA`) before it calculates anything, unless

* N is a power of 2, at least 2, and smaller than 65,536 if r is 1,
* r is 1 to 64, and p is 1 to 16,
* N * r is at most 2^23, which is 1 GB of memory.

New files have N = 131,072, r = 8 and p = 1, which is 128 MB.

## Blocks

`btc_wallet_add_block` expects the blocks in the right order, without gaps. The wallet compares the hash of the previous block, but it doesn't check the proof of work or the merkle root. The network client does that.

* Of a block with a payment, the wallet stores the complete transactions that belong to it, and forgets the others.
* A spent output isn't deleted. It gets the ID of the transaction that has spent it, so the history stays complete.
* New coins from mining can't be spent for 100 blocks. The balance shows them separately.
* The hashes of the last 1,000 blocks are stored. After a reorganization, `btc_wallet_follow_chain` finds the last common block and undoes everything after it: the transactions disappear, and what they had spent is unspent again. If none of the 1,000 blocks is part of the chain any more, the wallet starts from the beginning. If the hash of a block is missing, for example because the headers can't be read, nothing is undone, and there is an error.
* Unconfirmed transactions aren't stored.

## The file

There are two formats. Both can do the same, and the file knows which one it is:

| | `BTC_WALLET_FORMAT_LOGDB`, the default | `BTC_WALLET_FORMAT_SQLITE` |
|---|---|---|
| What it is | A file that only grows at its end, see [logdb.md](logdb.md) | A [SQLite](https://sqlite.org) database |
| Needs | Nothing | SQLite, and the CMake option `-DWITH_SQLITE=ON` |
| Good for | Everything | Looking at the content with SQL |
| `bitcoin-wallet create` | `--format logdb`, or nothing | `--format sqlite` |
| A new wallet | 0.4 KB | 32 KB |
| Each block | 69 bytes, or 45 if several are written together. They stay in the file, so one year needs up to 3.6 MB | Only the last 1,000 stay |

A build without `WITH_SQLITE` refuses a SQLite file with `BTC_ERR_UNSUPPORTED_FORMAT`, and doesn't change it. A wallet can't be converted from one format to the other yet. The difference is only in the file: the wallet keeps its transactions and the last blocks in memory, and calculates the balance from them.

Only the master key is irreplaceable. The rest can be found again in the blocks.

* **Who can read it:** only the user who has created it (mode 0600). Windows uses the permissions of the directory. Without a password, a copy of the file, for example in a backup, is enough to spend the coins.
* **Crashes:** a block is stored completely or not at all. The wallet waits until the data is really on the disk. Blocks without a transaction for the wallet are written together every few seconds. After a crash, they are downloaded again.
* **One program at a time:** the file is locked while it is open, so nobody else can write or read it with libbtc. After waiting for half a second, there is `BTC_ERR_FILE_IN_USE`.
* **When it is opened,** the whole file is checked for damage. A file of another network, or of a newer version of the format, is refused and stays as it is.
* **After an error of the disk,** the wallet goes back to what is in the file, and can still be used. If waiting for the disk has failed, it has to be opened again before it can write.
* **Backup:** close the wallet, then copy the file. Nobody can spend with an encrypted copy without the password, but everybody can see its addresses and payments. A `wallet.db-journal` next to a SQLite file belongs to a crash. Don't delete it, SQLite needs it to repair the file.

### Changes of the format

Only releases of libbtc give guarantees about the format of the file, for logdb and for SQLite. **There is no release yet, so there are no guarantees at all.**

* **Between releases,** which includes every commit until the first one, both formats can break without notice. There may be no new version number, no error that explains it, and no way to convert the file.
* **From one release to the next,** a change of a format gets a new version number and a way to upgrade. This starts with the first release. Files from commits between releases aren't covered.

It has already happened: a SQLite file from before the encryption of the master key is refused, see [migration.md](migration.md).

So before you update libbtc, make a backup of the file and write down the commit that you have used. Only this commit is sure to open it. An application can also get the descriptor with the private key with `btc_wallet_get_private_descriptor`, and create a new wallet from it with `btc_wallet_create_from_descriptor`. `bitcoin-wallet` has no command for that yet.

### Look into the file

[contrib/logdb.py](../contrib/logdb.py) prints all records of the default format. It doesn't need libbtc, and never prints the master key:

```
$ contrib/logdb.py wallet.db
Commit 1
  WALLET      genesis block 0000...e26f, created 2026-12-24 05:36:12 UTC, wpkh([73c5da0a/84h/0h/0h]xpub.../<0;1>/*)#qf45pmyh
  SECRET      type 1, encrypted, salt 5c0f..., N 131072, r 8, p 1
Commit 2
  NEXT_INDEX  address 1
```

For a SQLite file, there is the program `sqlite3`. These are the tables:

| Table | Content |
|---|---|
| `meta` | The genesis block of the network, the time of the creation, the public [descriptor](descriptors.md), the index of the next address (`next_index`) and of the next one for change (`next_change_index`) |
| `secrets` | The descriptor with the private key (`descriptor`), or `none` for a watch-only wallet, encrypted if there is a password. Triggers refuse to change or delete it |
| `blocks` | Height, hash and time of the last blocks |
| `txs` | The transactions of the wallet, with their block |
| `outputs` | The outputs that belong to the wallet, and what has spent them. The last two numbers of the path are `branch` (0 for addresses, 1 for change) and `key_index` |

### Another format

[store.h](../wallet/src/store.h) is the border between the wallet and its file. A format is a table of eight functions that store records and return them in the same order. It knows nothing about keys or balances.

## How it was checked

The unit tests compare the wallet with a simple second implementation, after each of 250 random steps: blocks with payments, reorganizations, and closing and opening the file. They run with both formats, and also open damaged files and copies from the middle of a change. [logdb.md](logdb.md#how-it-was-tested) has more about crashes and errors of the disk. They try wrong passwords, and change every part of an encrypted key. Of 80 deliberate mistakes in a copy of the code, the tests found all.

`apps/spv-wallet/test/tooltests_wallet.py` tests the program with a node that is written in Python, as part of `ctest`. It does this with both formats, and kills the program at random times: no address is printed twice. A second implementation of [logdb](logdb.md) in Python calculates the unspent outputs from the file, and gets the same ones. For `--verify`, it replaces the public key or the whole wallet, takes an address, and restores the file. It also types passwords into a terminal, and interrupts the program there. Of 27 deliberate mistakes in the prompt and the commands for the password, it found 26. The other one, Ctrl-Z, was tested by hand. `regtest_wallet.py` in the same directory compares it with Bitcoin Core: 31 payments, 13 spends and 4 reorganizations. Bitcoin Core selected the address for the change in 10 of the spends. After each step, the wallet had the same outputs as the UTXO set of the node, and the same transactions as a wallet of Bitcoin Core with the same master key. At the end, the type, the path and the received amount of all 106 addresses were the same too.
