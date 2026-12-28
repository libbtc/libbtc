/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

//! @file
//! @ingroup wallet_api
//! A wallet for receiving bitcoins, stored in one file. It can't spend them yet. **Not for real funds.**
//!
//! Its keys are described by an output descriptor, see descriptor.h. For now, that is always one for P2WPKH addresses
//! (`bc1q...`), with a path for receiving and one for change:
//!
//!     wpkh([d34db33f/84h/0h/0h]xprv.../<0;1>/*)#checksum
//!
//! A new wallet has a random master key and the paths of BIP84. The application adds complete blocks, one after the other.
//! The wallet stores the transactions that pay to its keys or spend from them, and forgets the rest:
//!
//! @code{.c}
//! btc_wallet* wallet;
//! char address[BTC_ADDRESS_MAX_SIZE];
//! btc_error error = btc_wallet_create("wallet.db", BTC_WALLET_FORMAT_LOGDB, &btc_chainparams_main, password, &wallet);
//! if (!error)
//!     error = btc_wallet_get_new_address(wallet, address, sizeof(address));
//! ... btc_wallet_add_block(wallet, height, &header, txs) ...
//! btc_wallet_close(wallet);
//! @endcode
//!
//! A password encrypts the private key, and only the key: the addresses, the transactions and the balance stay readable.
//! Everything works without the password, except for btc_wallet_get_private_descriptor(). **Without a password, the private
//! key is stored in plain text.** Then everybody who can read the file can spend the bitcoins. Only the user who has created the
//! file has access to it (mode 0600, not on Windows). **A lost password can't be restored.**
//!
//! The file is locked as long as the wallet is open: nobody else can write or read it with libbtc, but it can be copied.
//! After a crash or a power failure, it contains everything up to the last change that was written. An address that was
//! given out is never lost. A wallet object must not be used by several threads at once.

#ifndef __LIBBTC_WALLET_H__
#define __LIBBTC_WALLET_H__

#include <btc/address.h>
#include <btc/block.h>
#include <btc/btc.h>
#include <btc/chainparams.h>
#include <btc/descriptor.h>
#include <btc/error.h>
#include <btc/tx.h>
#include <btc/vector.h>

LIBBTC_BEGIN_DECL

//! The wallet also watches this number of keys after the last address it has given out. An address can be missing in the
//! file if it is an old backup
#define BTC_WALLET_LOOKUP_WINDOW 100

//! The number of blocks that can be undone. Older ones are forgotten, but not their transactions
#define BTC_WALLET_MAX_REORG 1000

//! An open wallet. Its content isn't public.
typedef struct btc_wallet_ btc_wallet;

/* =================================== */
/* FILE */
/* =================================== */

//! The format of the file. Both can do the same. A wallet can't be converted from one to the other.
typedef enum btc_wallet_format_ {
    BTC_WALLET_FORMAT_LOGDB = 0, //!< the default: a small file that only grows at its end
    BTC_WALLET_FORMAT_SQLITE     //!< a SQLite database, for example to search it with SQL. Only if libbtc was built with
                                 //!< `WITH_SQLITE`, otherwise there is BTC_ERR_UNSUPPORTED_FORMAT
} btc_wallet_format;

//! Create a wallet with a new random master key, and the first account of BIP84: `m/84h/0h/0h`, or `m/84h/1h/0h` on test
//! networks.
//!
//! btc_wallet_get_private_descriptor() returns its backup. It contains the master key and not only the one of the account.
//!
//! A password needs 128 MB of memory for a moment. The encrypted key is decrypted again as a test. No file is left after an
//! error.
//!
//! @param path the file must not exist
//! @param password only printable ASCII characters. `NULL` or an empty text for a wallet that isn't encrypted. It can't be
//!   changed later
//! @param wallet_out has to be closed with btc_wallet_close(). `NULL` after an error
//! @return
//!   - BTC_ERR_FILE_EXISTS
//!   - BTC_ERR_INVALID_PASSWORD: a character isn't allowed
//!   - BTC_ERR_INVALID_DATA: the test of the encrypted key has failed
LIBBTC_API btc_error btc_wallet_create(const char* path, btc_wallet_format format, const btc_chainparams* chain, const char* password, btc_wallet** wallet_out);

//! The same as btc_wallet_create(), with the keys of an existing wallet.
//!
//! With a public key (`xpub...`), the wallet is watch-only: it finds all payments, but can never spend them.
//!
//! @param descriptor `wpkh(KEY/<0;1>/*)` with its checksum. KEY can have an origin and more steps. The first path is for
//!   receiving, the second one for change. Erase the text with btc_mem_zero() after use if it has a private key
//! @param birthday the time when the key was created, as seconds since 1970. No earlier block is searched for its
//!   transactions. 0 if it isn't known
//! @return also the errors of btc_descriptor_from_text(), which can tell where the mistake is, and
//!   - BTC_ERR_UNSUPPORTED_SCRIPT: another type of descriptor, or one without the two paths and the star. Without a path for
//!     change, the balance could be wrong
//!   - BTC_ERR_NO_KEY: there is a password, but no private key that it could encrypt. Or the star is hardened, so that nobody
//!     could get the addresses without the private key
LIBBTC_API btc_error btc_wallet_create_from_descriptor(const char* path, btc_wallet_format format, const btc_chainparams* chain, const char* descriptor, uint64_t birthday, const char* password, btc_wallet** wallet_out);

//! Open an existing wallet, without its password. The file knows its format.
//!
//! @param wallet_out has to be closed with btc_wallet_close(). `NULL` after an error
//! @return
//!   - BTC_ERR_FILE: the file doesn't exist or can't be used
//!   - BTC_ERR_FILE_IN_USE: it is open somewhere else, also after waiting for half a second
//!   - BTC_ERR_INVALID_DATA: it isn't a wallet, or it is damaged. Then it isn't changed
//!   - BTC_ERR_WRONG_NETWORK, BTC_ERR_NEWER_VERSION, BTC_ERR_UNSUPPORTED_FORMAT
LIBBTC_API btc_error btc_wallet_open(const char* path, const btc_chainparams* chain, btc_wallet** wallet_out);

//! Write everything and free the wallet, also after an error. `NULL` is allowed.
LIBBTC_API btc_error btc_wallet_close(btc_wallet* wallet);

//! Write the last blocks to the disk.
//!
//! The wallet does it itself when it closes, for each new address, for each block with a transaction for it, and after a
//! few seconds.
LIBBTC_API btc_error btc_wallet_flush(btc_wallet* wallet);

//! Is there a private key in the file? Otherwise, the wallet is watch-only.
LIBBTC_API bool btc_wallet_has_private_key(const btc_wallet* wallet);

//! Does btc_wallet_get_private_descriptor() need a password? Always false for a watch-only wallet.
LIBBTC_API bool btc_wallet_is_encrypted(const btc_wallet* wallet);

//! Get the descriptor with the public key and its checksum. Another wallet that knows it can watch the same addresses, but
//! can't spend anything.
//!
//! It has the usual form of btc_descriptor_to_text(), also if the wallet was created from another one.
//!
//! @param text_out free it with btc_free(), `NULL` after an error
LIBBTC_API btc_error btc_wallet_get_descriptor(const btc_wallet* wallet, char** text_out);

//! Get the descriptor with the private key, for a backup or to test the password. **Whoever has this text can spend
//! everything.**
//!
//! After a success, all addresses of this open wallet belong to the private key, the old ones and the next ones: they aren't
//! in the file, the wallet calculates them from the public descriptor.
//!
//! @param password `NULL` or an empty text for a wallet that isn't encrypted. Otherwise, this needs 128 MB of memory and
//!   some time on purpose
//! @param text_out erase it with btc_mem_zero() and free it with btc_free(), `NULL` after an error
//! @return
//!   - BTC_ERR_NO_KEY: the wallet is watch-only. If it had a private key before, **don't use its addresses**, somebody has
//!     replaced the file
//!   - BTC_ERR_WRONG_PASSWORD: also if it is `NULL`, or if the encrypted key is damaged
//!   - BTC_ERR_NOT_ENCRYPTED: there is a password, but the wallet has none. If it had one before, **don't use its
//!     addresses**, somebody has replaced the key
//!   - BTC_ERR_INVALID_DATA: the password is right, but somebody has changed the public descriptor, the birthday or the
//!     network in the file. **Don't use its addresses.** Also if the file is damaged, or if a memory mapper returns `NULL`
LIBBTC_API btc_error btc_wallet_get_private_descriptor(btc_wallet* wallet, const char* password, char** text_out);

/* =================================== */
/* ADDRESSES */
/* =================================== */

//! Get the next address that was never used.
//!
//! It is on the disk before this function returns, so the same address is never returned twice.
//!
//! @param address_size BTC_ADDRESS_MAX_SIZE is always enough
LIBBTC_API btc_error btc_wallet_get_new_address(btc_wallet* wallet, char* address_out, size_t address_size);

//! An address of the wallet.
typedef struct btc_wallet_address_ {
    bool change;                         //!< for the change of an own transaction, the second path of the descriptor
    uint32_t index;                      //!< the last number of the path
    char address[BTC_ADDRESS_MAX_SIZE];  //!< the address as text
    btc_address_type type;               //!< always BTC_ADDRESS_P2WPKH for now
    char path[BTC_DESCRIPTOR_PATH_MAX_SIZE]; //!< like `m/84h/0h/0h/0/5`, see btc_descriptor_get_key_path()
    bool given_out;                      //!< btc_wallet_get_new_address() has returned it, or it was already used
    int64_t received;                    //!< in satoshis, in total, including what was spent
} btc_wallet_address;

//! Get all addresses that were given out, starting with the first one.
//!
//! Addresses for change aren't here, because nobody else should pay to them. btc_wallet_get_outputs() has their outputs.
//!
//! @param addresses_out free the list with btc_free(). It is `NULL` if it is empty
LIBBTC_API btc_error btc_wallet_get_addresses(btc_wallet* wallet, btc_wallet_address** addresses_out, size_t* count_out);

//! Does this address belong to the wallet?
//!
//! It also finds the next BTC_WALLET_LOOKUP_WINDOW ones, see given_out: another copy of the file could have returned them.
//! And it finds the addresses for change, see #btc_wallet_address.
//! To be sure that nobody has changed the file, also call btc_wallet_get_private_descriptor() with the password.
//!
//! @param address_out after an error, it only contains zeros
//! @return
//!   - BTC_ERR_NOT_FOUND: it isn't one of these addresses
//!   - BTC_ERR_INVALID_ADDRESS, BTC_ERR_WRONG_NETWORK
LIBBTC_API btc_error btc_wallet_find_address(btc_wallet* wallet, const char* address, btc_wallet_address* address_out);

/* =================================== */
/* BLOCKS */
/* =================================== */

//! A block that the wallet has seen.
typedef struct btc_wallet_block_ {
    uint32_t height;    //!< its height
    uint256 hash;       //!< its hash
    uint32_t timestamp; //!< its time, seconds since 1970
} btc_wallet_block;

//! Get the last block that was added.
//!
//! @return BTC_ERR_NOT_FOUND: there is none. Start with the first block with a time >= btc_wallet_get_scan_start_time()
LIBBTC_API btc_error btc_wallet_get_last_block(btc_wallet* wallet, btc_wallet_block* block_out);

//! Get the time from which on blocks are necessary: 2 hours before the key was created, because the time in a block
//! can be wrong.
LIBBTC_API uint32_t btc_wallet_get_scan_start_time(const btc_wallet* wallet);

//! Add the next block of the chain with all its transactions.
//!
//! The wallet doesn't check the proof of work and the merkle root, so only add blocks from a source that does, like the
//! block scanner in blockscan.h.
//!
//! After an error, nothing of this block is stored. If it wasn't one of the first two, the blocks since the last flush can
//! be missing too, so ask for the last block again.
//!
//! @param txs btc_tx*
//! @return
//!   - BTC_ERR_INVALID_ARGUMENT: the block doesn't follow the last one. See btc_wallet_follow_chain()
//!   - BTC_ERR_INVALID_AMOUNT: an output for the wallet has an impossible amount
//!   - BTC_ERR_FILE, BTC_ERR_INVALID_DATA
LIBBTC_API btc_error btc_wallet_add_block(btc_wallet* wallet, uint32_t height, const btc_block_header* header, const vector* txs);

//! Gets the hash of a block of the best chain. Returns false if it can't, for example because of an error of the disk. It is
//! never called for a block after the tip.
typedef bool (*btc_wallet_get_hash_cb)(void* ctx, uint32_t height, uint256 hash_out);

//! Undo all blocks that aren't part of the best chain any more, after a reorganization.
//!
//! Their transactions are removed, and what they have spent is unspent again. Then continue with the block after
//! btc_wallet_get_last_block(). If all known blocks are different, the wallet starts from the beginning. If the chain only
//! ends earlier, nothing changes. This is also true if it ends before all known blocks: nothing can be compared then, and
//! a node that is far behind must not look like a reorganization.
//!
//! @param tip_height the last block of the best chain
//! @param ctx for the callback
//! @param undone_out the number of blocks, can be `NULL`
//! @return BTC_ERR_NOT_FOUND: get_hash returned false. Nothing was undone, because nobody knows whether it is necessary
LIBBTC_API btc_error btc_wallet_follow_chain(btc_wallet* wallet, uint32_t tip_height, btc_wallet_get_hash_cb get_hash, void* ctx, uint32_t* undone_out);

//! Forget all blocks and transactions, to search them again. The addresses stay.
LIBBTC_API btc_error btc_wallet_forget_blocks(btc_wallet* wallet);

/* =================================== */
/* MONEY */
/* =================================== */

//! The balance, in satoshis. The total is the sum of both.
typedef struct btc_wallet_balance_ {
    int64_t available; //!< without the next one
    int64_t immature;  //!< new coins from mining. They can be spent after 100 more blocks
} btc_wallet_balance;

//! Get the balance after the last block that was added.
LIBBTC_API btc_error btc_wallet_get_balance(btc_wallet* wallet, btc_wallet_balance* balance_out);

//! An output that belongs to the wallet.
typedef struct btc_wallet_output_ {
    uint256 txid;                       //!< the transaction, see btc_txid_to_hex()
    uint32_t n;                         //!< the position of the output in the transaction
    int64_t value;                      //!< in satoshis
    char address[BTC_ADDRESS_MAX_SIZE]; //!< the address that was paid
    bool change;                        //!< the change of an own transaction, see #btc_wallet_address
    uint32_t key_index;                 //!< the index of this address, see #btc_wallet_address
    uint32_t height;                    //!< of the block with the transaction
    bool immature;                      //!< new coins from mining that can't be spent yet
    bool spent;                         //!< a transaction in a block has spent it
    uint256 spent_by;                   //!< this transaction, or zeros
} btc_wallet_output;

//! Get the outputs that belong to the wallet, in the order of the chain.
//!
//! @param with_spent false: only the ones that aren't spent
//! @param outputs_out free the list with btc_free(). It is `NULL` if it is empty
LIBBTC_API btc_error btc_wallet_get_outputs(btc_wallet* wallet, bool with_spent, btc_wallet_output** outputs_out, size_t* count_out);

//! A transaction that belongs to the wallet.
typedef struct btc_wallet_tx_ {
    uint256 txid;       //!< see btc_txid_to_hex()
    uint32_t height;    //!< of the block
    uint32_t timestamp; //!< of the block
    bool coinbase;      //!< it creates new coins
    int64_t received;   //!< the outputs for the wallet, in satoshis
    int64_t spent;      //!< the outputs of the wallet that it spends. The balance has changed by received - spent
} btc_wallet_tx;

//! Get the transactions that belong to the wallet, in the order of the chain.
//!
//! @param txs_out free the list with btc_free(). It is `NULL` if it is empty
LIBBTC_API btc_error btc_wallet_get_transactions(btc_wallet* wallet, btc_wallet_tx** txs_out, size_t* count_out);

//! Get a complete transaction.
//!
//! @param tx_out free it with btc_tx_free()
//! @return BTC_ERR_NOT_FOUND: it doesn't belong to the wallet
LIBBTC_API btc_error btc_wallet_get_transaction(btc_wallet* wallet, const uint256 txid, btc_tx** tx_out);

LIBBTC_END_DECL

#endif // __LIBBTC_WALLET_H__
