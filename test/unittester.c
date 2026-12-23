/**********************************************************************
 * Copyright (c) 2015 Jonas Schnelli                                  *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#if defined HAVE_CONFIG_H
#include "libbtc-config.h"
#endif

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

extern void test_sha_256(void);
extern void test_sha_512(void);
extern void test_sha_hmac(void);
extern void test_ripemd160(void);
extern void test_hash_million_a(void);
extern void test_hash_streaming(void);
extern void test_sha256_implementations(void);
extern void test_hmac(void);
extern void test_base58_limits(void);
extern void test_cstr(void);
extern void test_buffer(void);
extern void test_utils(void);
extern void test_serialize(void);
extern void test_byte_order(void);
extern void test_serialize_byte_order(void);
extern void test_pushdata_byte_order(void);
extern void test_serialize_str(void);
extern void test_memory(void);
extern void test_random(void);
extern void test_bitcoin_hash(void);
extern void test_base58check(void);
extern void test_block_header(void);
extern void test_bip32(void);
extern void test_ecc(void);
extern void test_vector(void);
extern void test_vector_empty(void);
extern void test_aes(void);
extern void test_tx_serialization(void);
extern void test_tx_sighash(void);
extern void test_tx_sighash_ext(void);
extern void test_tx_sighash_legacy(void);
extern void test_tx_negative_version(void);
extern void test_script_parse(void);
extern void test_script_op_codeseperator(void);
extern void test_invalid_tx_deser(void);
extern void test_tx_sign(void);
extern void test_scripts(void);
extern void test_tx_output_scripts(void);
extern void test_script_classify(void);
extern void test_eckey(void);
extern void test_sec_bip143(void);
extern void test_sec_addresses(void);
extern void test_sec_bip32(void);
extern void test_sec_keys(void);
extern void test_sec_random_failure(void);
extern void test_sec_serialize(void);
extern void test_sec_tx(void);
extern void test_sec_script(void);
extern void test_sec_btree(void);
extern void test_taproot_vectors(void);
extern void test_taproot_pay_to_address(void);
extern void test_taproot_tagged_hash(void);
extern void test_schnorr_bip340(void);
extern void test_schnorr_bip340_lengths(void);
extern void test_schnorr_keys(void);
extern void test_schnorr_without_context(void);
extern void test_taproot_tweak_vectors(void);
extern void test_taproot_tweak_random(void);
extern void test_taproot_tweak_invalid(void);
extern void test_taproot_tweak_without_context(void);
extern void test_taproot_script_type(void);
extern void test_taproot_no_ecdsa(void);
extern void test_taproot_address(void);
extern void test_taproot_bip86(void);
extern void test_taproot_tweaked_signature(void);
extern void test_taproot_commitment(void);
extern void test_taproot_psbt_keys(void);
extern void test_taproot_core_tree_hashes(void);
extern void test_taproot_descriptors(void);
extern void test_taproot_core_trees(void);
extern void test_taproot_tree_depths(void);
extern void test_taproot_tree_errors(void);
extern void test_taproot_control_block(void);
extern void test_taproot_sighash_cache(void);
extern void test_taproot_sighash(void);
extern void test_taproot_signatures(void);
extern void test_taproot_other_spends(void);
extern void test_taproot_tapscript_sighash(void);
extern void test_taproot_sign_bip341(void);
extern void test_taproot_sign_errors(void);
extern void test_taproot_sign_bip86(void);
extern void test_sign_input_prevouts(void);
extern void test_taproot_sign_script(void);
extern void test_taproot_sign_script_errors(void);
extern void test_core_key_io(void);
extern void test_core_addresses(void);
extern void test_tool(void);

#ifdef WITH_WALLET
extern void test_wallet(void);
extern void test_wallet_file_version(void);
#endif

#ifdef WITH_NET
extern void test_net_basics_plus_download_block(void);
extern void test_net_sigpipe(void);
extern void test_net_receive_framing(void);
extern void test_net_receive_invalid(void);
extern void test_net_handshake(void);
extern void test_net_disconnect_in_callback(void);
extern void test_net_receive_memory(void);
extern void test_net_send_errors(void);
extern void test_net_replaces_failed_nodes(void);
extern void test_net_connect_timeout(void);
extern void test_net_unread_answers(void);
extern void test_net_addresses(void);
extern void test_net_ipv6(void);
extern void test_net_address_list(void);
extern void test_net_dns(void);
extern void test_validation_target_bits(void);
extern void test_validation_next_target(void);
extern void test_validation_chainwork(void);
extern void test_validation_proof_of_work(void);
extern void test_validation_merkle_root(void);
extern void test_protocol(void);
extern void test_protocol_address(void);
extern void test_protocol_msghdr(void);
extern void test_protocol_version_relay(void);
extern void test_sec_protocol(void);
extern void test_netspv(void);
extern void test_spv_sync(void);
extern void test_spv_invalid_block(void);
extern void test_spv_inv(void);
extern void test_spv_unsolicited(void);
extern void test_spv_invalid_headers(void);
extern void test_spv_no_endless_requests(void);
extern void test_spv_old_announcement(void);
extern void test_spv_start_of_blocks(void);
extern void test_spv_timeout(void);
extern void test_spv_disconnect(void);
extern void test_spv_completed(void);
extern void test_spv_missed_block(void);
extern void test_spv_block_from_the_future(void);
extern void test_spv_reorganization(void);
extern void test_spv_checkpoint(void);
extern void test_headersdb_connect(void);
extern void test_headersdb_fork(void);
extern void test_headersdb_pruning(void);
extern void test_headersdb_rules(void);
extern void test_headersdb_difficulty(void);
extern void test_headersdb_checkpoint(void);
extern void test_headersdb_file(void);
extern void test_headersdb_file_damaged(void);
extern void test_headersdb_file_refused(void);
extern void test_headersdb_file_write_error(void);
extern void test_headersdb_locator(void);
extern void test_headersdb_memory(void);
#endif

int U_TESTS_RUN = 0;
int U_TESTS_FAIL = 0;

int main(void)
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
    u_run_test(test_vector_empty);
    u_run_test(test_tx_serialization);
    u_run_test(test_invalid_tx_deser);
    u_run_test(test_tx_sign);
    u_run_test(test_tx_sighash);
    u_run_test(test_tx_sighash_ext);
    u_run_test(test_tx_sighash_legacy);
    u_run_test(test_tx_negative_version);
    u_run_test(test_scripts);
    u_run_test(test_tx_output_scripts);
    u_run_test(test_script_classify);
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
    // u_run_test(test_wallet);
    u_run_test(test_wallet_file_version);
#endif

#ifdef WITH_NET
    u_run_test(test_sec_protocol);
    u_run_test(test_netspv);
    u_run_test(test_spv_sync);
    u_run_test(test_spv_invalid_block);
    u_run_test(test_spv_inv);
    u_run_test(test_spv_unsolicited);
    u_run_test(test_spv_invalid_headers);
    u_run_test(test_spv_no_endless_requests);
    u_run_test(test_spv_old_announcement);
    u_run_test(test_spv_start_of_blocks);
    u_run_test(test_spv_timeout);
    u_run_test(test_spv_disconnect);
    u_run_test(test_spv_completed);
    u_run_test(test_spv_missed_block);
    u_run_test(test_spv_block_from_the_future);
    u_run_test(test_spv_reorganization);
    u_run_test(test_spv_checkpoint);

    u_run_test(test_headersdb_connect);
    u_run_test(test_headersdb_fork);
    u_run_test(test_headersdb_pruning);
    u_run_test(test_headersdb_rules);
    u_run_test(test_headersdb_difficulty);
    u_run_test(test_headersdb_memory);
    u_run_test(test_headersdb_checkpoint);
    u_run_test(test_headersdb_file);
    u_run_test(test_headersdb_file_damaged);
    u_run_test(test_headersdb_file_refused);
    u_run_test(test_headersdb_file_write_error);
    u_run_test(test_headersdb_locator);

    u_run_test(test_protocol);
    u_run_test(test_protocol_address);
    u_run_test(test_protocol_msghdr);
    u_run_test(test_protocol_version_relay);
    u_run_test(test_net_basics_plus_download_block);
    u_run_test(test_net_sigpipe);
    u_run_test(test_net_receive_framing);
    u_run_test(test_net_receive_invalid);
    u_run_test(test_net_handshake);
    u_run_test(test_net_disconnect_in_callback);
    u_run_test(test_net_receive_memory);
    u_run_test(test_net_send_errors);
    u_run_test(test_net_replaces_failed_nodes);
    u_run_test(test_net_connect_timeout);
    u_run_test(test_net_unread_answers);
    u_run_test(test_net_addresses);
    u_run_test(test_net_ipv6);
    u_run_test(test_net_address_list);
    u_run_test(test_net_dns);

    u_run_test(test_validation_target_bits);
    u_run_test(test_validation_next_target);
    u_run_test(test_validation_chainwork);
    u_run_test(test_validation_proof_of_work);
    u_run_test(test_validation_merkle_root);
#endif

    btc_ecc_stop();
    return U_TESTS_FAIL;
}
