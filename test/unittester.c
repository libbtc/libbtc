/**********************************************************************
 * Copyright (c) 2015 Jonas Schnelli                                  *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#if defined HAVE_CONFIG_H
#include "libbtc-config.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include <btc/ecc.h>

#include "utest.h"

#ifdef HAVE_BUILTIN_EXPECT
#define EXPECT(x, c) __builtin_expect((x), (c))
#else
#define EXPECT(x, c) (x)
#endif

#define TEST_FAILURE(msg)                                        \
    do {                                                         \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, msg); \
        abort();                                                 \
    } while (0)

#define CHECK(cond)                                        \
    do {                                                   \
        if (EXPECT(!(cond), 0)) {                          \
            TEST_FAILURE("test condition failed: " #cond); \
        }                                                  \
    } while (0)

extern void test_sha_256();
extern void test_sha_512();
extern void test_sha_hmac();
extern void test_ripemd160();
extern void test_hash_million_a();
extern void test_hash_streaming();
extern void test_sha256_implementations();
extern void test_hmac();
extern void test_base58_limits();
extern void test_cstr();
extern void test_buffer();
extern void test_utils();
extern void test_serialize();
extern void test_byte_order();
extern void test_serialize_byte_order();
extern void test_pushdata_byte_order();
extern void test_serialize_str();
extern void test_memory();
extern void test_random();
extern void test_bitcoin_hash();
extern void test_base58check();
extern void test_block_header();
extern void test_bip32();
extern void test_ecc();
extern void test_vector();
extern void test_aes();
extern void test_tx_serialization();
extern void test_tx_sighash();
extern void test_tx_sighash_ext();
extern void test_tx_negative_version();
extern void test_script_parse();
extern void test_script_op_codeseperator();
extern void test_invalid_tx_deser();
extern void test_tx_sign();
extern void test_scripts();
extern void test_eckey();
extern void test_sec_bip143();
extern void test_sec_addresses();
extern void test_sec_bip32();
extern void test_sec_keys();
extern void test_sec_random_failure();
extern void test_sec_serialize();
extern void test_sec_tx();
extern void test_sec_script();
extern void test_sec_btree();
extern void test_taproot_vectors();
extern void test_taproot_pay_to_address();
extern void test_taproot_tagged_hash();
extern void test_schnorr_bip340();
extern void test_schnorr_bip340_lengths();
extern void test_schnorr_keys();
extern void test_schnorr_without_context();
extern void test_taproot_tweak_vectors();
extern void test_taproot_tweak_random();
extern void test_taproot_tweak_invalid();
extern void test_taproot_tweak_without_context();
extern void test_taproot_script_type();
extern void test_taproot_no_ecdsa();
extern void test_taproot_address();
extern void test_taproot_bip86();
extern void test_taproot_tweaked_signature();
extern void test_taproot_commitment();
extern void test_taproot_psbt_keys();
extern void test_taproot_core_tree_hashes();
extern void test_taproot_descriptors();
extern void test_taproot_core_trees();
extern void test_taproot_tree_depths();
extern void test_taproot_tree_errors();
extern void test_taproot_control_block();
extern void test_taproot_sighash_cache();
extern void test_taproot_sighash();
extern void test_taproot_signatures();
extern void test_taproot_other_spends();
extern void test_taproot_tapscript_sighash();
extern void test_taproot_sign_bip341();
extern void test_taproot_sign_errors();
extern void test_taproot_sign_bip86();
extern void test_sign_input_prevouts();
extern void test_taproot_sign_script();
extern void test_taproot_sign_script_errors();
extern void test_core_key_io();
extern void test_core_addresses();
extern void test_tool();

#ifdef WITH_WALLET
extern void test_wallet();
extern void test_wallet_file_version();
#endif

#ifdef WITH_NET
extern void test_net_basics_plus_download_block();
extern void test_net_sigpipe();
extern void test_protocol();
extern void test_sec_protocol();
extern void test_netspv();
extern void test_headersdb_file_version();
#endif

int U_TESTS_RUN = 0;
int U_TESTS_FAIL = 0;

int main()
{
    if (!btc_ecc_start()) {
        fprintf(stderr, "starting the ECC context failed\n");
        return EXIT_FAILURE;
    }

    u_run_test(test_sha_256);
    u_run_test(test_sha_512);
    u_run_test(test_sha_hmac);
    u_run_test(test_ripemd160);
    u_run_test(test_hash_million_a);
    u_run_test(test_hash_streaming);
    u_run_test(test_sha256_implementations);
    u_run_test(test_hmac);
    u_run_test(test_base58_limits);
    u_run_test(test_utils);
    u_run_test(test_cstr);
    u_run_test(test_buffer);
    u_run_test(test_serialize);
    u_run_test(test_byte_order);
    u_run_test(test_serialize_byte_order);
    u_run_test(test_pushdata_byte_order);
    u_run_test(test_serialize_str);

    u_run_test(test_memory);
    u_run_test(test_random);
    u_run_test(test_bitcoin_hash);
    u_run_test(test_base58check);
    u_run_test(test_aes);

    u_run_test(test_bip32);
    u_run_test(test_ecc);
    u_run_test(test_vector);
    u_run_test(test_tx_serialization);
    u_run_test(test_invalid_tx_deser);
    u_run_test(test_tx_sign);
    u_run_test(test_tx_sighash);
    u_run_test(test_tx_sighash_ext);
    u_run_test(test_tx_negative_version);
    u_run_test(test_scripts);
    u_run_test(test_block_header);
    u_run_test(test_script_parse);
    u_run_test(test_script_op_codeseperator);

    u_run_test(test_eckey);

    u_run_test(test_sec_bip143);
    u_run_test(test_sec_addresses);
    u_run_test(test_sec_bip32);
    u_run_test(test_sec_keys);
    u_run_test(test_sec_random_failure);
    u_run_test(test_sec_serialize);
    u_run_test(test_sec_tx);
    u_run_test(test_sec_script);
    u_run_test(test_sec_btree);

    u_run_test(test_taproot_vectors);
    u_run_test(test_taproot_pay_to_address);
    u_run_test(test_taproot_tagged_hash);
    u_run_test(test_schnorr_bip340);
    u_run_test(test_schnorr_bip340_lengths);
    u_run_test(test_schnorr_keys);
    u_run_test(test_schnorr_without_context);
    u_run_test(test_taproot_tweak_vectors);
    u_run_test(test_taproot_tweak_random);
    u_run_test(test_taproot_tweak_invalid);
    u_run_test(test_taproot_tweak_without_context);
    u_run_test(test_taproot_script_type);
    u_run_test(test_taproot_no_ecdsa);
    u_run_test(test_taproot_address);
    u_run_test(test_taproot_bip86);
    u_run_test(test_taproot_tweaked_signature);
    u_run_test(test_taproot_commitment);
    u_run_test(test_taproot_psbt_keys);
    u_run_test(test_taproot_core_tree_hashes);
    u_run_test(test_taproot_descriptors);
    u_run_test(test_taproot_core_trees);
    u_run_test(test_taproot_tree_depths);
    u_run_test(test_taproot_tree_errors);
    u_run_test(test_taproot_control_block);
    u_run_test(test_taproot_sighash_cache);
    u_run_test(test_taproot_sighash);
    u_run_test(test_taproot_signatures);
    u_run_test(test_taproot_other_spends);
    u_run_test(test_taproot_tapscript_sighash);
    u_run_test(test_taproot_sign_bip341);
    u_run_test(test_taproot_sign_errors);
    u_run_test(test_taproot_sign_bip86);
    u_run_test(test_sign_input_prevouts);
    u_run_test(test_taproot_sign_script);
    u_run_test(test_taproot_sign_script_errors);
    u_run_test(test_core_key_io);
    u_run_test(test_core_addresses);

    u_run_test(test_tool);

#ifdef WITH_WALLET
    //u_run_test(test_wallet);
    u_run_test(test_wallet_file_version);
#endif

#ifdef WITH_NET
    u_run_test(test_sec_protocol);
    u_run_test(test_netspv);
    u_run_test(test_headersdb_file_version);

    u_run_test(test_protocol);
    u_run_test(test_net_basics_plus_download_block);
    u_run_test(test_net_sigpipe);
#endif

    btc_ecc_stop();
    return U_TESTS_FAIL;
}
