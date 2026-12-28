# Apps

Complete programs that connect several parts of libbtc:

| Directory | Program | What it does |
|---|---|---|
| `spv-wallet/` | `bitcoin-wallet` | A wallet for receiving bitcoins or for watching another wallet, with its own connection to the Bitcoin network. **Experimental, not for real funds.** [doc/wallet.md](../doc/wallet.md) explains it |

```
cmake -S . -B build -DWITH_NET=ON -DWITH_WALLET=ON -DWITH_APPS=ON
cmake --build build -j
```

An app is a project of its own that happens to be in this repository:

* It only uses the public headers of the libraries, nothing from `src/`.
* It is off by default (`WITH_APPS`), and it can also be built outside of this repository, with an installed libbtc: `cmake -S apps/spv-wallet -B build-wallet`. If libbtc isn't in a standard directory, set `PKG_CONFIG_PATH` before. With shared libraries, add `-DBUILD_SHARED_LIBS=ON`.
* It connects the network client with the wallet, because these two don't know each other. What every client needs belongs into one of the libraries.
* If it becomes a product with its own users and releases, it moves to its own repository.

Small programs for a single task aren't apps. They are in `tools/` and `net/tools/`, next to the library that they use. [doc/architecture.md](../doc/architecture.md#directories) explains the difference.
