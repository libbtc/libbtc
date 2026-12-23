/*

 The MIT License (MIT)

 Copyright (c) 2015 Jonas Schnelli

 Permission is hereby granted, free of charge, to any person obtaining
 a copy of this software and associated documentation files (the "Software"),
 to deal in the Software without restriction, including without limitation
 the rights to use, copy, modify, merge, publish, distribute, sublicense,
 and/or sell copies of the Software, and to permit persons to whom the
 Software is furnished to do so, subject to the following conditions:

 The above copyright notice and this permission notice shall be included
 in all copies or substantial portions of the Software.

 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
 OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 OTHER DEALINGS IN THE SOFTWARE.

*/

#ifndef __LIBBTC_HEADERSDB_H__
#define __LIBBTC_HEADERSDB_H__

#include "blockchain.h"
#include "btc.h"
#include "chainparams.h"
#include "vector.h"

LIBBTC_BEGIN_DECL

/* what happened to a header */
enum btc_headers_db_result {
    BTC_HEADER_CONNECTED, /* it is new. Or it was already known, and is the tip again after disconnect_tip */
    BTC_HEADER_KNOWN,     /* nothing has changed */
    BTC_HEADER_NO_PARENT, /* the header before it is unknown, or too old */
    BTC_HEADER_INVALID,   /* it violates the consensus rules, an honest peer doesn't send it */
    BTC_HEADER_POSTPONED, /* its time is too far in the future, or there are too many forks */
};

/* headers database interface, flexible function pointers in
   order to support multiple backends

   The database checks the proof of work and the difficulty of every header. The tip is the
   end of the chain with the most work.

   A btc_blockindex belongs to the database. It is valid until the next header is connected,
   and only the last headers stay in memory: prev is NULL at the end of them. */
typedef struct btc_headers_db_interface_ {
    /* init database handler, the chain consists of the genesis block */
    void* (*init)(const btc_chainparams* chainparams, bool inmem_only);

    /* deallocs database handler */
    void (*free)(void* db);

    /* loads the headers of a file, and creates it if it doesn't exist. Has to be called before anything
       is connected. NULL means headers.db in the directory of Bitcoin Core. Does nothing if inmem_only.
       Returns false if the file can't be used, it isn't modified in this case */
    bool (*load)(void* db, const char* filename);

    /* add hashes of the chain to a vector_new(…, btc_free), from the tip back to the start */
    void (*fill_blocklocator_tip)(void* db, vector* blocklocators);

    /* add a header. index_out is NULL unless the result is BTC_HEADER_CONNECTED or BTC_HEADER_KNOWN */
    enum btc_headers_db_result (*connect_hdr)(void* db, const btc_block_header* header, btc_blockindex** index_out);

    /* check a header without adding it. The result is what connect_hdr would return, or BTC_HEADER_KNOWN for
       all known headers */
    enum btc_headers_db_result (*check_hdr)(void* db, const btc_block_header* header);

    /* get the chain tip, never NULL */
    btc_blockindex* (*getchaintip)(void* db);

    /* get a header by its hash, NULL if it isn't in memory. It can be part of a fork */
    btc_blockindex* (*find)(void* db, const uint256 hash);

    /* go back to the header before the tip, returns false if it isn't in memory. The old tip is only forgotten
       as the tip: connecting it again works, and it is also the tip after the next load */
    bool (*disconnect_tip)(void* db);

    /* returns true if the chain starts at a checkpoint and not at the genesis block */
    bool (*has_checkpoint_start)(void* db);

    /* start at a checkpoint instead of the genesis block, its height must be a multiple of
       BTC_DIFFICULTY_INTERVAL. Returns false if there are already other headers */
    bool (*set_checkpoint_start)(void* db, const btc_checkpoint* checkpoint);

    /* make sure that all headers are on the disk. This is slow, call it once after connecting many headers.
       Returns false if a header couldn't be written since the start, then the rest is only in memory */
    bool (*commit)(void* db);

    /* why load has failed, never NULL */
    const char* (*last_error)(void* db);
} btc_headers_db_interface;

LIBBTC_END_DECL

#endif // __LIBBTC_HEADERSDB_H__
