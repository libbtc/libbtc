/**********************************************************************
 * Copyright (c) 2026 Jonas Schnelli                                  *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Tests that a signature with a calculation error is never returned. This file contains a second copy
   of src/ecc_libsecp256k1.c, which uses a libsecp256k1 that makes mistakes. */

#include <stdio.h>
#include <string.h>

#include <btc/btc.h>
#include <btc/ecc_key.h>
#include <btc/memory.h>
#include <btc/random.h>

#include "../src/secp256k1/include/secp256k1.h"
#include "../src/secp256k1/include/secp256k1_extrakeys.h"
#include "../src/secp256k1/include/secp256k1_recovery.h"
#include "../src/secp256k1/include/secp256k1_schnorrsig.h"

#include "utest.h"

enum {
    FAULT_NONE,
    FAULT_KEY,   /* another private key */
    FAULT_HASH,  /* another hash */
    FAULT_NONCE, /* the signature doesn't fit to the nonce */
    FAULT_PUBKEY,
    FAULT_RECID,
    FAULT_HIGH_R, /* R is never low */
    FAULT_COUNT
};

static int fault = FAULT_NONE;
static unsigned int faults_made;

/* changes a copy of 32 bytes if this fault is active */
static const unsigned char* faulty_copy(const unsigned char* data, int type, unsigned char* copy)
{
    memcpy(copy, data, 32);
    if (fault == type) {
        copy[31] ^= 4;
        faults_made++;
    }
    return copy;
}

static int faulty_ecdsa_sign(const secp256k1_context* ctx, secp256k1_ecdsa_signature* sig, const unsigned char* hash,
                             const unsigned char* key, secp256k1_nonce_function noncefp, const void* ndata)
{
    unsigned char a[32], b[32], compact[64];
    if (!secp256k1_ecdsa_sign(ctx, sig, faulty_copy(hash, FAULT_HASH, a), faulty_copy(key, FAULT_KEY, b), noncefp, ndata))
        return 0;
    /* R stays the same and S is wrong, this is the kind that reveals the key */
    if (fault != FAULT_NONCE && fault != FAULT_HIGH_R)
        return 1;
    if (fault == FAULT_HIGH_R) {
        faults_made++;
        return secp256k1_ecdsa_signature_serialize_compact(ctx, compact, sig) && memset(compact, 0x80, 1) &&
               secp256k1_ecdsa_signature_parse_compact(ctx, sig, compact);
    }
    return secp256k1_ecdsa_signature_serialize_compact(ctx, compact, sig) &&
           faulty_copy(compact + 32, FAULT_NONCE, a) && memcpy(compact + 32, a, 32) &&
           secp256k1_ecdsa_signature_parse_compact(ctx, sig, compact);
}

static int faulty_ecdsa_sign_recoverable(const secp256k1_context* ctx, secp256k1_ecdsa_recoverable_signature* sig,
                                         const unsigned char* hash, const unsigned char* key,
                                         secp256k1_nonce_function noncefp, const void* ndata)
{
    unsigned char a[32], b[32], compact[64];
    int recid;
    if (!secp256k1_ecdsa_sign_recoverable(ctx, sig, faulty_copy(hash, FAULT_HASH, a), faulty_copy(key, FAULT_KEY, b), noncefp, ndata))
        return 0;
    if (fault != FAULT_NONCE && fault != FAULT_RECID)
        return 1;
    secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx, compact, &recid, sig);
    memcpy(compact + 32, faulty_copy(compact + 32, FAULT_NONCE, a), 32);
    if (fault == FAULT_RECID) {
        recid ^= 1;
        faults_made++;
    }
    return secp256k1_ecdsa_recoverable_signature_parse_compact(ctx, sig, compact, recid);
}

static int faulty_schnorrsig_sign32(const secp256k1_context* ctx, unsigned char* sig64, const unsigned char* hash,
                                    const secp256k1_keypair* keypair, const unsigned char* aux)
{
    unsigned char a[32], key[32];
    secp256k1_keypair other;
    if (!secp256k1_keypair_sec(ctx, key, keypair) ||
        !secp256k1_keypair_create(ctx, &other, faulty_copy(key, FAULT_KEY, a)) ||
        !secp256k1_schnorrsig_sign32(ctx, sig64, faulty_copy(hash, FAULT_HASH, a), &other, aux))
        return 0;
    memcpy(sig64 + 32, faulty_copy(sig64 + 32, FAULT_NONCE, a), 32);
    return 1;
}

static int faulty_ec_pubkey_create(const secp256k1_context* ctx, secp256k1_pubkey* pubkey, const unsigned char* key)
{
    unsigned char a[32];
    return secp256k1_ec_pubkey_create(ctx, pubkey, faulty_copy(key, FAULT_PUBKEY, a));
}

/* The names of the copy. None of its functions is exported or comes from a DLL. */
#undef LIBBTC_API
#define LIBBTC_API static inline
#define btc_ecc_start faulty_start
#define btc_ecc_stop faulty_stop
#define btc_ecc_get_pubkey faulty_get_pubkey
#define btc_ecc_private_key_tweak_add faulty_private_key_tweak_add
#define btc_ecc_public_key_tweak_add faulty_public_key_tweak_add
#define btc_ecc_verify_privatekey faulty_verify_privatekey
#define btc_ecc_verify_pubkey faulty_verify_pubkey
#define btc_ecc_pubkey_decompress faulty_pubkey_decompress
#define btc_ecc_sign faulty_sign
#define btc_ecc_sign_compact faulty_sign_compact
#define btc_ecc_sign_compact_recoverable faulty_sign_compact_recoverable
#define btc_ecc_recover_pubkey faulty_recover_pubkey
#define btc_ecc_compact_to_der_normalized faulty_compact_to_der_normalized
#define btc_ecc_der_to_compact faulty_der_to_compact
#define btc_ecc_verify_sig faulty_verify_sig
#define btc_ecc_verify_xonly_pubkey faulty_verify_xonly_pubkey
#define btc_ecc_get_xonly_pubkey faulty_get_xonly_pubkey
#define btc_ecc_schnorr_sign faulty_schnorr_sign
#define btc_ecc_schnorr_verify faulty_schnorr_verify
#define btc_ecc_xonly_tweak_add faulty_xonly_tweak_add
#define btc_ecc_private_key_xonly_tweak_add faulty_private_key_xonly_tweak_add
#define secp256k1_ecdsa_sign faulty_ecdsa_sign
#define secp256k1_ecdsa_sign_recoverable faulty_ecdsa_sign_recoverable
#define secp256k1_schnorrsig_sign32 faulty_schnorrsig_sign32
#define secp256k1_ec_pubkey_create faulty_ec_pubkey_create
#include "../src/ecc_libsecp256k1.c"

/* signs with all functions, and checks that they either succeed or don't return anything */
static void check_all(const uint8_t* key, const uint256 hash, bool ecdsa, bool recoverable, bool schnorr)
{
    static const uint8_t zero[73] = {0};
    uint8_t sig[73], expected[73];
    size_t len, expected_len = sizeof(expected);
    int recid = 7, expected_recid = 0;

#define CHECK_SIGNED(CALL, OK, SIZE, CORRECT)                          \
    do {                                                               \
        memset(sig, 0xaa, sizeof(sig));                                \
        u_assert_int_eq(CALL, OK);                                     \
        u_assert_mem_eq(sig, (OK) ? (CORRECT) : zero, (size_t)(SIZE)); \
    } while (0)

    /* the functions of the library, which are not faulty */
    btc_key good_key;
    memcpy(good_key.privkey, key, sizeof(good_key.privkey));
    u_assert_int_eq(btc_key_sign_hash(&good_key, hash, expected, &expected_len), true);
    len = 70;
    CHECK_SIGNED(faulty_sign(key, hash, sig, &len), ecdsa, ecdsa ? expected_len : 70, expected);
    u_assert_int_eq(len, ecdsa ? expected_len : 0);

    u_assert_int_eq(btc_key_sign_hash_compact(&good_key, hash, expected, &expected_len), true);
    CHECK_SIGNED(faulty_sign_compact(key, hash, sig, &len), ecdsa, 64, expected);
    u_assert_int_eq(len, ecdsa ? 64 : 0);

    u_assert_int_eq(btc_key_sign_hash_compact_recoverable(&good_key, hash, expected, &expected_len, &expected_recid), true);
    CHECK_SIGNED(faulty_sign_compact_recoverable(key, hash, sig, &len, &recid), recoverable, 64, expected);
    u_assert_int_eq(len, recoverable ? 64 : 0);
    u_assert_int_eq(recid, recoverable ? expected_recid : -1);

    uint8_t xonly[32];
    memset(sig, 0xaa, sizeof(sig));
    u_assert_int_eq(faulty_schnorr_sign(key, hash, NULL, sig), schnorr);
    if (schnorr) {
        const int active = fault;
        fault = FAULT_NONE;
        u_assert_int_eq(faulty_get_xonly_pubkey(key, xonly, NULL), true);
        u_assert_int_eq(faulty_schnorr_verify(xonly, hash, sig), true);
        fault = active;
    } else {
        u_assert_mem_eq(sig, zero, 64);
    }
}

void test_ecc_faults(void)
{
    uint8_t key[32];
    uint256 hash;
    size_t len = 70;
    uint8_t sig[70];

    /* no signature without a context */
    memset(key, 0x11, sizeof(key));
    memset(hash, 0x22, sizeof(hash));
    memset(sig, 0xaa, sizeof(sig));
    u_assert_int_eq(faulty_sign(key, hash, sig, &len), false);
    u_assert_int_eq(len, 0);
    u_assert_int_eq(sig[0] | sig[69], 0);

    u_assert_int_eq(faulty_start(), true);
    for (int i = 0; i < 20; i++) {
        u_assert_int_eq(btc_random_bytes(key, sizeof(key), 0), true);
        u_assert_int_eq(btc_random_bytes(hash, sizeof(hash), 0), true);
        key[0] &= 0x7f; /* always valid */

        fault = FAULT_NONE;
        check_all(key, hash, true, true, true);
        for (int type = FAULT_NONE + 1; type < FAULT_COUNT; type++) {
            fault = type;
            faults_made = 0;
            /* A wrong recovery ID and a high R only matter for one kind of signature. Signing with Schnorr
               gets the public key from the calculation that is used for signing (secp256k1_keypair_create) */
            check_all(key, hash, type == FAULT_RECID, type == FAULT_HIGH_R, type >= FAULT_PUBKEY);
            u_assert_int_eq(faults_made > 0, true);
            /* it doesn't try forever */
            if (type == FAULT_HIGH_R)
                u_assert_int_eq(faults_made, 2 * 256);
        }
    }
    fault = FAULT_NONE;
    faulty_stop();
}

/* what the functions return if they fail for other reasons */
void test_ecc_sign_errors(void)
{
    static const uint8_t zero[70] = {0};
    static const uint8_t invalid_key[32] = {0};
    const uint256 hash = {1, 2, 3};
    uint8_t sig[70];
    size_t len = sizeof(sig);
    int recid = 1;
    btc_key key;
    memcpy(key.privkey, invalid_key, sizeof(invalid_key));

    memset(sig, 0xaa, sizeof(sig));
    u_assert_int_eq(btc_key_sign_hash(&key, hash, sig, &len), false);
    u_assert_int_eq(len, 0);
    u_assert_mem_eq(sig, zero, sizeof(sig));

    /* never more than the 70 bytes that a signature can have, also if the size is larger */
    uint8_t large[80];
    len = sizeof(large);
    memset(large, 0xaa, sizeof(large));
    u_assert_int_eq(btc_key_sign_hash(&key, hash, large, &len), false);
    u_assert_int_eq(len, 0);
    u_assert_mem_eq(large, zero, 70);
    for (size_t i = 70; i < sizeof(large); i++)
        u_assert_int_eq(large[i], 0xaa);

    len = 64;
    memset(sig, 0xaa, sizeof(sig));
    u_assert_int_eq(btc_key_sign_hash_compact(&key, hash, sig, &len), false);
    u_assert_int_eq(len, 0);
    u_assert_mem_eq(sig, zero, 64);
    u_assert_int_eq(sig[64], 0xaa); /* only 64 bytes are used */

    len = 64;
    memset(sig, 0xaa, sizeof(sig));
    u_assert_int_eq(btc_key_sign_hash_compact_recoverable(&key, hash, sig, &len, &recid), false);
    u_assert_int_eq(len, 0);
    u_assert_int_eq(recid, -1);
    u_assert_mem_eq(sig, zero, 64);
    u_assert_int_eq(sig[64], 0xaa);

    /* a buffer that is too small. The bytes behind it don't change */
    key.privkey[31] = 1;
    len = 60;
    memset(sig, 0xaa, sizeof(sig));
    u_assert_int_eq(btc_key_sign_hash(&key, hash, sig, &len), false);
    u_assert_int_eq(len, 0);
    u_assert_mem_eq(sig, zero, 60);
    u_assert_int_eq(sig[60], 0xaa);
}
