# Changes for existing users

These changes break the API or the build of an application. They are collected for version 0.2.

| Before | Now |
|---|---|
| A plain `cmake` build contained networking and wallet | Add `-DWITH_NET=ON -DWITH_WALLET=ON` |
| `-lbtc` for everything | `-lbtc_net` and `-lbtc_wallet` in front of `-lbtc` |
| `<btc/tool.h>` (`gen_privatekey`, `hd_derive`, ...) | Not part of the library any more. These were helpers for `bitcointool`, one of them printed to stdout. Use `ecc_key.h`, `address.h` and `bip32.h`, [bitcointool.c](../tools/bitcointool.c) shows how |
| `safe_malloc` | `btc_malloc`, which can use a custom allocator |
| `btc_file_commit`, `btc_get_default_datadir`, `btc_btree_tdestroy`, `btc_cheap_random_bytes`, `deser_varlen_file`, `deser_varlen_from_file`, `BTC_VARLEN_MAX_SIZE` | Not part of the library any more. Only the other two libraries used them, and have their own now. `btc_random_bytes` and `deser_varlen` remain |
| `<btc/aes256_cbc.h>`, `<btc/ctaes.h>` | Removed. No part of the library used AES, and CBC doesn't protect data against changes. Use [ctaes](https://github.com/bitcoin-core/ctaes) or libsodium |
| `<logdb/*.h>` | Removed, see [liblogdb](https://github.com/liblogdb/liblogdb) |
| `WITH_LOGDB` | Removed |
| `btc_bool`, a `uint8_t` | `bool` of `<stdbool.h>`. Replace the name, and compile the application again, because parameters are passed differently. A pointer to an `uint8_t` isn't accepted any more. Callbacks, such as those of `btc_rnd_mapper`, must return `bool` |
| `btc.h` defined `true` and `false` | They come from `<stdbool.h>` |
| `btc_tx_new()` and other functions without parameters accepted any arguments | The compiler reports an error |
| `<btc/portable_endian.h>` (`htole32`, `be64toh`, ...), which `serialize.h` included | Removed. On Windows, `serialize.h` doesn't include `winsock2.h` any more either. Use the functions of your system, or shifts like in [crypto_common.h](../src/crypto_common.h) |
| `btc_script_classify` returned `BTC_TX_NONSTANDARD` for a Taproot output | It returns the new type `BTC_TX_WITNESS_V1_TAPROOT`. The other values are the same as before |
| `btc_script_classify` and `btc_script_classify_ops` returned `BTC_TX_NONSTANDARD` for an `OP_RETURN` output | They return the new type `BTC_TX_NULL_DATA`, whose name is `TX_NULL_DATA` in the output of `bitcointool` and `bitcoin-spv`. The rule is the one of Bitcoin Core: only pushes of data may follow |
| `btc_tx_sign_input` returned a useless ECDSA signature for a Taproot or P2WSH output | It returns `BTC_SIGN_UNKNOWN_SCRIPT_TYPE` and doesn't sign |
| `btc_tx_sign_input` returned `BTC_SIGN_NO_KEY_MATCH` if the key didn't belong to the output, but signed anyway | It returns the same result, and doesn't sign. The transaction stays unchanged, and the buffers for the signature are zeroed. For another legacy script, there is still a signature in the buffers. If it signs, it replaces the objects `script_sig` and `witness_stack` of the input instead of using them again, so old pointers to them are invalid |
| `btc_tx_sighash` calculated a hash for the type 0, and left the hash as it was after an error | 0 is `SIGHASH_DEFAULT`, which only exists for Taproot, so it returns false. The few old transactions that have a signature with this type can't be verified any more. After an error, the hash is zeroed |
| `BTC_SIGN_OK` was 1, and there was an unused `BTC_SIGN_UNKNOWN` with the value 0 | `BTC_SIGN_OK` is 0, like `BTC_OK`, and `BTC_SIGN_UNKNOWN` was removed. Code that compares with `BTC_SIGN_OK` only has to be compiled again. **Look for code that uses the number**, such as `== 1` or `if (result)` |
| `btc_script_copy_without_op_codeseperator` | `btc_script_copy_without_op_codeseparator` |
| `BTC_MIN`, `BTC_MAX`, `VARINT_LEN`, `MAX_SCRIPT_SIZE`, `OP_SMALLINTEGER`, `OP_PUBKEYS`, `OP_PUBKEYHASH`, `OP_PUBKEY` | Removed, nothing used them |
| Shared libraries also exported internal functions and those of libsecp256k1 | They only export the functions of the public headers. Link to libsecp256k1 if you use it. On Windows, an application that uses the DLL needs `-DLIBBTC_SHARED`, which CMake and pkg-config add. The address of `btc_chainparams_main` isn't a constant then, so it can't be used in the initializer of a `static` variable |
| `ser_varlen` and `btc_ripemd160` took an `uint32_t`, `btc_pubkey_verify_sig` an `int` | `uint64_t` and `size_t`. Longer values were cut off before |
| `utils_hex_to_uint8`, `utils_uint8_to_hex`, `utils_clear_buffers` | Removed. They used the same buffer for all callers, so they weren't thread-safe, and secrets stayed in it. Use `utils_hex_to_bin` and `utils_bin_to_hex` with a buffer of your own |
| Random numbers came from the device `/dev/urandom` | They come from a function of the system. An existing build directory keeps using the device until you pass `-DRANDOM_DEVICE=`. Windows needs `-lbcrypt` instead of `-ladvapi32` |
| `cstr_compare` compared signed bytes on some platforms | It always compares unsigned bytes, like `memcmp` |
| `btc_script_op_free` only freed the data of an operation | It frees the operation too, like all other functions with this name. `NULL` is allowed |
| `btc_tx_in_copy` and `btc_tx_out_copy` leaked the old content of the destination | They free it, so the destination has to be initialized, for example with `btc_tx_in_new` or zeros |
| `btc_ecc_sign`, `btc_ecc_sign_compact`, `btc_ecc_sign_compact_recoverable` and the same functions of `ecc_key.h` left their output as it was after an error | The signature is zeroed, its length is 0 and the recovery ID is -1. They also verify the new signature. Together with the low R (see the next line), signing takes about four times as long, and about three times for recoverable signatures |
| ECDSA signatures had 70 or 71 bytes in the DER format, or 71 or 72 with the hash type | They have a low R now, so they need at most 70, or 71 with the hash type. **The same key and hash give another signature than before in half of the cases**, which matters for tests with fixed values. Recoverable signatures are the same as before |
| `bitcointool` printed no Taproot address | `pubfrompriv`, `addrfrompub`, `hdprintkey` and `hdderive` print an additional line with it, which matters if a script reads the output |
| `bitcointool -c sign` always printed the hash of the original algorithm | It prints the hash that gets signed, which is a different one for P2WPKH and P2SH-P2WPKH. Without the private key, the one of P2SH is unknown |
| `bitcointool -c sign` printed a hash for a Taproot script (`-s`) | It returns an error, use `--prevouts` |

These changes only concern `libbtc_net`:

| Before | Now |
|---|---|
| `btc_spv_client_discover_peers` returned nothing, `btc_node_group_add_peers_by_ip_or_seed` almost always true | Both return false if there is no usable address |
| The strings of `btc_get_peers_from_dns` were freed with `free` | They need `btc_free` |
| An address without a port couldn't be used | It gets the default port of the chain |
| `btc_node.addr` was a `struct sockaddr`, IPv4 only | `struct sockaddr_storage`. `btc_node_get_ipport` writes it as text |
| `parse_cmd_cb` and `postcmd_cb` got the rest of the receive buffer | They get exactly the payload of one message. Messages before the end of the handshake aren't passed on to `postcmd_cb`, except for `version` and `verack` |
| `btc_node_missbehave`, `NODE_MISSBEHAVED` | `btc_node_misbehave`, `NODE_MISBEHAVED` |
| `btc_node_misbehave` only disconnected the node | It also connects to another one if necessary |
| The SPV client reported a transaction as soon as it arrived | Only after the complete block was checked. The new callback `block_connected` is called before |
| `bitcoin-spv` and the SPV client printed blocks to stdout | Only `bitcoin-spv` does. The library writes nothing except for the log |
| `<btc/headersdb_file.h>` contained the functions of the database | Only `btc_headers_db_interface_file`. The interface in `headersdb.h` has changed (a backend of your own also needs `get_hash`, `get_chain` and `get_start_height`), the file format hasn't |
| Up to three times `desired_amount_connected_nodes` stayed connected | The surplus is closed as soon as enough nodes have completed the handshake. These nodes are used again if another one fails |
| `btc_checkpoint` and `btc_mainnet_checkpoint_array` were in `<btc/chainparams.h>` and `libbtc` | In `<btc/checkpoints.h>` and `libbtc_net` |
| `NULLHASH`, `MSG_TYPE_MASK` | Removed |
| `bitcoin-spv --timeout` had no effect | Removed |

`libbtc_wallet` was rewritten. No function and no file of the old one can be used any more. The old wallet couldn't read its own files reliably, so there is no conversion. Its master key is at the beginning of the file as text (`xprv...`), and its keys had the path `m/i`.

A `wallet.db` from before the encryption of the master key is refused too, and stays unchanged. Its table `secrets` contains the master key as text.

The wallet also finds the [change](wallet.md#keys-and-addresses) that another wallet with the same master key gets (`m/84h/0h/0h/1/i`). `btc_wallet_output` and `btc_wallet_address` have the new field `change`: `key_index` or `index` alone doesn't identify a key any more.

`btc_wallet_create_from_key` and `btc_wallet_get_master_key` are replaced by `btc_wallet_create_from_descriptor` and `btc_wallet_get_private_descriptor`: the file contains a [descriptor](descriptors.md) now, and no older file can be opened.

`btc_wallet_create` has a new parameter for the [format of the file](wallet.md#the-file). `BTC_WALLET_FORMAT_LOGDB` is the default for new wallets, `BTC_WALLET_FORMAT_SQLITE` is the format from before. **Existing files need the CMake option `-DWITH_SQLITE=ON`,** which is off by default. Without it, there is the new error `BTC_ERR_UNSUPPORTED_FORMAT`, and the file stays as it is.

A build directory remembers its options. In an existing one, networking and wallet stay enabled until you change it.
