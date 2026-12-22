/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Input for the benchmarks. All libraries get the same data. */

#ifndef LIBBTC_BENCH_DATA_H
#define LIBBTC_BENCH_DATA_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define BENCH_1MB 1000000

/* the private key 0x0101..01 and its public key */
static const uint8_t bench_privkey[32] = {
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1};
static const uint8_t bench_pubkey[33] = {
    0x03, 0x1b, 0x84, 0xc5, 0x56, 0x7b, 0x12, 0x64, 0x40, 0x99, 0x5d, 0x3e, 0xd5, 0xaa, 0xba, 0x05, 0x65,
    0xd7, 0x1e, 0x18, 0x34, 0x60, 0x48, 0x19, 0xff, 0x9c, 0x17, 0xf5, 0xe9, 0xd5, 0xdd, 0x07, 0x8f};

/* a message hash, and the seed of test vector 1 of BIP32 */
static const uint8_t bench_msghash[32] = {
    0xde, 0xad, 0xbe, 0xef, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
static const uint8_t bench_aux_rand[32] = {0x42}; /* for Schnorr signatures, blinding doesn't change the speed */
static const uint8_t bench_seed[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
static const char* const bench_xpub =
    "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

/* both pay to 751e76e8199196d454941c45d1b3a323f1433bd6, the hash of the public key of private key 1 */
static const uint8_t bench_hash160[20] = {
    0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94, 0x1c, 0x45, 0xd1, 0xb3, 0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6};
static const char* const bench_p2pkh = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
static const char* const bench_p2wpkh = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
/* the Taproot address of bench_pubkey (BIP86) */
static const char* const bench_p2tr = "bc1p33wm0auhr9kkahzd6l0kqj85af4cswn276hsxg6zpz85xe2r0y8syx4e5t";
static const char* const bench_wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

static uint8_t* bench_put(uint8_t* p, const void* data, size_t len)
{
    memcpy(p, data, len);
    return p + len;
}

static uint8_t* bench_put_count(uint8_t* p, unsigned int count)
{
    if (count < 253) {
        *p++ = (uint8_t)count;
    } else { /* up to 65535 */
        *p++ = 253;
        *p++ = count & 0xff;
        *p++ = (count >> 8) & 0xff;
    }
    return p;
}

#define BENCH_TX_SIZE(inputs, outputs) (32 + 160 * (size_t)(inputs) + 32 * (size_t)(outputs))

/* Writes a serialized transaction with P2WPKH outputs. With has_witness, every
   input has a witness of a P2WPKH spend (a 71 byte signature and a public key,
   not valid). Returns the size, out needs BENCH_TX_SIZE bytes. */
static size_t bench_make_tx(uint8_t* out, unsigned int inputs, unsigned int outputs, int has_witness)
{
    static const uint8_t version[4] = {2, 0, 0, 0}, zero[4] = {0}, sequence[4] = {0xfd, 0xff, 0xff, 0xff};
    static const uint8_t segwit_marker[2] = {0, 1};
    static const uint8_t value[8] = {0x40, 0x42, 0x0f, 0, 0, 0, 0, 0}; /* 0.01 BTC */
    uint8_t hash[32], sig[71];
    uint8_t* p = bench_put(out, version, 4);

    if (has_witness)
        p = bench_put(p, segwit_marker, 2);
    p = bench_put_count(p, inputs);
    for (unsigned int i = 0; i < inputs; i++) {
        memset(hash, 0x11, sizeof(hash));
        hash[0] = i & 0xff;
        hash[1] = (i >> 8) & 0xff;
        p = bench_put(p, hash, sizeof(hash));
        p = bench_put(p, zero, 4);
        *p++ = 0; /* empty scriptSig */
        p = bench_put(p, sequence, 4);
    }
    p = bench_put_count(p, outputs);
    for (unsigned int i = 0; i < outputs; i++) {
        p = bench_put(p, value, 8);
        *p++ = 22;
        *p++ = 0;
        *p++ = 20;
        p = bench_put(p, bench_hash160, 20);
    }
    if (has_witness) {
        memset(sig, 0x30, sizeof(sig));
        for (unsigned int i = 0; i < inputs; i++) {
            *p++ = 2;
            *p++ = sizeof(sig);
            p = bench_put(p, sig, sizeof(sig));
            *p++ = sizeof(bench_pubkey);
            p = bench_put(p, bench_pubkey, sizeof(bench_pubkey));
        }
    }
    p = bench_put(p, zero, 4);
    return (size_t)(p - out);
}

#endif /* LIBBTC_BENCH_DATA_H */
