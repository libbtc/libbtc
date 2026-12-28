/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The border between the wallet and the format of its file.

   A store only keeps records, and returns them later. The wallet has everything in memory, calculates the balance and
   decides which transactions belong to it, so this isn't part of a store. To add a format, implement the functions of
   wallet_store_methods, and add it to find_store and open_store in wallet.c.

   A new wallet consists of its keys, which never change. Everything after them is a list of records: */

#ifndef __LIBBTC_WALLET_STORE_H__
#define __LIBBTC_WALLET_STORE_H__

#include <btc/btc.h>
#include <btc/chacha20poly1305.h>
#include <btc/error.h>
#include <btc/wallet.h>

/* with the 0 at the end. The text of a descriptor with one key has less than 270 characters */
#define WALLET_MAX_DESCRIPTOR_SIZE 512
#define WALLET_SALT_LENGTH 16
/* What the secret is: the descriptor with its private key, as text. Part of the encryption, so it can't be changed */
#define WALLET_SECRET_TYPE "descriptor"

/* The private descriptor, encrypted or not. If it isn't, everything after is_encrypted is 0. If there is none, the wallet
   can only watch its addresses, and everything is 0 */
typedef struct wallet_secret_ {
    bool exists;
    uint8_t value[WALLET_MAX_DESCRIPTOR_SIZE + BTC_CHACHA20POLY1305_TAG_LENGTH + 1]; /* the last byte is always 0 */
    size_t length;
    bool is_encrypted;
    uint8_t salt[WALLET_SALT_LENGTH];
    uint32_t scrypt_n;
    uint32_t scrypt_r;
    uint32_t scrypt_p;
} wallet_secret;

/* erase it after use, it can contain the private key as text */
typedef struct wallet_keys_ {
    uint256 genesis; /* of the block chain that it belongs to */
    uint64_t birthday;
    char descriptor[WALLET_MAX_DESCRIPTOR_SIZE]; /* only with the public key, and with its checksum */
    wallet_secret secret;
} wallet_keys;

/* The keys are in two branches, the two paths of the descriptor. The numbers are part of the files */
enum { WALLET_BRANCH_RECEIVE = 0, /* the first value of <0;1>, for the addresses that are given out */
       WALLET_BRANCH_CHANGE = 1,  /* the second one, for the change of our own transactions */
       WALLET_BRANCH_COUNT = 2 };

/* index is the number for the star of the descriptor */
typedef struct wallet_key_ {
    uint32_t branch;
    uint32_t index;
} wallet_key;

typedef enum wallet_record_type_ {
    WALLET_RECORD_NEXT_INDEX, /* the first unused key of a branch. It never gets smaller. 0 if there is no such record */
    WALLET_RECORD_TX,         /* a transaction of the next block */
    WALLET_RECORD_BLOCK,      /* the next block, after its transactions */
    WALLET_RECORD_UNDO        /* forget all blocks and transactions from a height on */
} wallet_record_type;

/* an output that belongs to the wallet */
typedef struct wallet_record_output_ {
    uint32_t n;
    wallet_key key;
} wallet_record_output;

typedef struct wallet_record_ {
    wallet_record_type type;
    /* only the fields of this type are used */
    wallet_key next_key;
    uint32_t undo_height;
    btc_wallet_block block;
    struct {
        uint32_t height;
        uint32_t position; /* in the block */
        uint32_t timestamp;
        const uint8_t* raw; /* serialized, with the witnesses */
        size_t raw_size;
        const wallet_record_output* outputs; /* sorted by n */
        size_t output_count;
    } tx;
} wallet_record;

//! everything in the record is only valid until the function returns. An error stops the loading, and is returned
typedef btc_error (*wallet_record_cb)(void* ctx, const wallet_record* record);

typedef struct wallet_store_methods_ wallet_store_methods;

/* the first member of the struct of each format */
typedef struct wallet_store_ {
    const wallet_store_methods* methods;
} wallet_store;

/* The file stays locked from create or open to close, so that no other program can read or write it.

   If a function fails, its output is NULL or 0. After an error of add or commit, call rollback */
struct wallet_store_methods_ {
    //! A new file that only its owner can read. BTC_ERR_FILE_EXISTS. After an error, it doesn't exist
    btc_error (*create)(const char* path, const wallet_keys* keys, wallet_store** store_out);

    //! BTC_OK and NULL: the file has another format. BTC_ERR_FILE, BTC_ERR_FILE_IN_USE, BTC_ERR_INVALID_DATA,
    //! BTC_ERR_NEWER_VERSION
    btc_error (*open)(const char* path, wallet_store** store_out);

    //! It only checks that the values have the right form
    btc_error (*read_keys)(wallet_store* store, wallet_keys* keys_out);

    //! Everything up to the last commit, so not what was only added. Has to be called once before add.
    //! A format can combine records, for example leave out what was undone.
    //! incomplete_out: the last commit wasn't written completely, or it is damaged, and is missing
    btc_error (*load)(wallet_store* store, wallet_record_cb callback, void* ctx, bool* incomplete_out);

    //! append a record. It doesn't have to be on the disk before commit
    btc_error (*add)(wallet_store* store, const wallet_record* record);

    //! Everything since the last commit is on the disk when this returns, or nothing of it
    btc_error (*commit)(wallet_store* store);

    //! forget what was added since the last commit
    void (*rollback)(wallet_store* store);

    //! the same, then unlock the file and free the store
    void (*close)(wallet_store* store);
};

extern const wallet_store_methods btc_wallet_store_logdb;
extern const wallet_store_methods btc_wallet_store_sqlite; /* only if WITH_SQLITE is defined */

#endif // __LIBBTC_WALLET_STORE_H__
