/**********************************************************************
 * Copyright (c) 2015 Jonas Schnelli                                  *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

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
extern void test_chacha20(void);
extern void test_poly1305(void);
extern void test_chacha20poly1305(void);
extern void test_chacha20poly1305_arguments(void);
extern void test_pbkdf2(void);
extern void test_scrypt(void);
extern void test_scrypt_arguments(void);
extern void test_base58_limits(void);
extern void test_cstr(void);
extern void test_buffer(void);
extern void test_utils(void);
extern void test_version(void);
extern void test_serialize(void);
extern void test_byte_order(void);
extern void test_serialize_byte_order(void);
extern void test_serialize_varlen(void);
extern void test_pushdata_byte_order(void);
extern void test_serialize_str(void);
extern void test_memory(void);
extern void test_memory_ecc(void);
extern void test_random(void);
extern void test_random_source(void);
extern void test_bitcoin_hash(void);
extern void test_base58check(void);
extern void test_address_from_pubkey(void);
extern void test_address_scripts(void);
extern void test_address_private_key(void);
extern void test_address_random_keys(void);
extern void test_block_header(void);
extern void test_bip32(void);
extern void test_hdnode_derive(void);
extern void test_hdnode_generate(void);
extern void test_mnemonic_vectors(void);
extern void test_mnemonic_word_list(void);
extern void test_mnemonic_lengths(void);
extern void test_mnemonic_replaced_words(void);
extern void test_mnemonic_input(void);
extern void test_mnemonic_arguments(void);
extern void test_mnemonic_seed(void);
extern void test_mnemonic_passphrase(void);
extern void test_mnemonic_master_key(void);
extern void test_mnemonic_generate(void);
extern void test_descriptor_checksum(void);
extern void test_descriptor_checksum_errors(void);
extern void test_descriptor_vectors(void);
extern void test_descriptor_incomplete(void);
extern void test_descriptor_position(void);
extern void test_descriptor_addresses(void);
extern void test_descriptor_index(void);
extern void test_descriptor_key_path(void);
extern void test_descriptor_secrets(void);
extern void test_descriptor_multi(void);
extern void test_descriptor_nesting(void);
extern void test_descriptor_trees(void);
extern void test_descriptor_allocations(void);
extern void test_descriptor_write(void);
extern void test_descriptor_write_secrets(void);
extern void test_descriptor_account(void);
extern void test_ecc(void);
extern void test_ecc_faults(void);
extern void test_ecc_low_r(void);
extern void test_ecc_pubkey_decompress(void);
extern void test_ecc_sign_errors(void);
extern void test_vector(void);
extern void test_vector_empty(void);
extern void test_limits(void);
extern void test_limits_bech32(void);
extern void test_limits_sizes(void);
extern void test_tx_serialization(void);
extern void test_tx_sighash(void);
extern void test_tx_sighash_ext(void);
extern void test_tx_sighash_legacy(void);
extern void test_tx_negative_version(void);
extern void test_script_parse(void);
extern void test_script_op_codeseparator(void);
extern void test_invalid_tx_deser(void);
extern void test_tx_sign(void);
extern void test_tx_sign_results(void);
extern void test_scripts(void);
extern void test_tx_output_scripts(void);
extern void test_tx_hex(void);
extern void test_tx_weight(void);
extern void test_script_dust_limit(void);
extern void test_txbuilder_sign(void);
extern void test_txbuilder_size(void);
extern void test_txbuilder_change(void);
extern void test_txbuilder_change_position(void);
extern void test_txbuilder_fee_limit(void);
extern void test_txbuilder_errors(void);
extern void test_txbuilder_dust(void);
extern void test_txbuilder_fee_sniping(void);
extern void test_txbuilder_refused(void);
extern void test_txbuilder_large(void);
extern void test_script_classify(void);
extern void test_eckey(void);
extern void test_eckey_verify_pubkey(void);
extern void test_message_core_vectors(void);
extern void test_message_hash(void);
extern void test_message_header(void);
extern void test_message_malformed(void);
extern void test_message_invalid_values(void);
extern void test_message_random(void);
extern void test_message_arguments(void);
extern void test_error(void);
extern void test_sec_bip143(void);
extern void test_sec_addresses(void);
extern void test_sec_bip32(void);
extern void test_sec_keys(void);
extern void test_sec_random_failure(void);
extern void test_sec_serialize(void);
extern void test_sec_sign_errors(void);
extern void test_sec_tx(void);
extern void test_sec_script(void);
extern void test_sec_copy(void);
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
extern void test_taproot_unspendable_key(void);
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
    u_run_test(test_chacha20);
    u_run_test(test_poly1305);
    u_run_test(test_chacha20poly1305);
    u_run_test(test_chacha20poly1305_arguments);
    u_run_test(test_pbkdf2);
    u_run_test(test_scrypt);
    u_run_test(test_scrypt_arguments);
    u_run_test(test_base58_limits);
    u_run_test(test_utils);
    u_run_test(test_version);
    u_run_test(test_cstr);
    u_run_test(test_buffer);
    u_run_test(test_serialize);
    u_run_test(test_byte_order);
    u_run_test(test_serialize_byte_order);
    u_run_test(test_serialize_varlen);
    u_run_test(test_pushdata_byte_order);
    u_run_test(test_serialize_str);

    u_run_test(test_memory);
    u_run_test(test_memory_ecc);
    u_run_test(test_random);
    u_run_test(test_random_source);
    u_run_test(test_bitcoin_hash);
    u_run_test(test_base58check);
    u_run_test(test_address_from_pubkey);
    u_run_test(test_address_scripts);
    u_run_test(test_address_private_key);
    u_run_test(test_address_random_keys);

    u_run_test(test_bip32);
    u_run_test(test_hdnode_derive);
    u_run_test(test_hdnode_generate);
    u_run_test(test_mnemonic_vectors);
    u_run_test(test_mnemonic_word_list);
    u_run_test(test_mnemonic_lengths);
    u_run_test(test_mnemonic_replaced_words);
    u_run_test(test_mnemonic_input);
    u_run_test(test_mnemonic_arguments);
    u_run_test(test_mnemonic_seed);
    u_run_test(test_mnemonic_passphrase);
    u_run_test(test_mnemonic_master_key);
    u_run_test(test_mnemonic_generate);
    u_run_test(test_descriptor_checksum);
    u_run_test(test_descriptor_checksum_errors);
    u_run_test(test_descriptor_vectors);
    u_run_test(test_descriptor_incomplete);
    u_run_test(test_descriptor_position);
    u_run_test(test_descriptor_addresses);
    u_run_test(test_descriptor_index);
    u_run_test(test_descriptor_key_path);
    u_run_test(test_descriptor_secrets);
    u_run_test(test_descriptor_multi);
    u_run_test(test_descriptor_nesting);
    u_run_test(test_descriptor_trees);
    u_run_test(test_descriptor_allocations);
    u_run_test(test_descriptor_write);
    u_run_test(test_descriptor_write_secrets);
    u_run_test(test_descriptor_account);
    u_run_test(test_ecc);
    u_run_test(test_ecc_faults);
    u_run_test(test_ecc_low_r);
    u_run_test(test_ecc_pubkey_decompress);
    u_run_test(test_ecc_sign_errors);
    u_run_test(test_vector);
    u_run_test(test_vector_empty);
    u_run_test(test_limits);
    u_run_test(test_limits_bech32);
    u_run_test(test_limits_sizes);
    u_run_test(test_tx_serialization);
    u_run_test(test_invalid_tx_deser);
    u_run_test(test_tx_sign);
    u_run_test(test_tx_sign_results);
    u_run_test(test_tx_sighash);
    u_run_test(test_tx_sighash_ext);
    u_run_test(test_tx_sighash_legacy);
    u_run_test(test_tx_negative_version);
    u_run_test(test_scripts);
    u_run_test(test_tx_output_scripts);
    u_run_test(test_tx_hex);
    u_run_test(test_tx_weight);
    u_run_test(test_script_dust_limit);
    u_run_test(test_txbuilder_sign);
    u_run_test(test_txbuilder_size);
    u_run_test(test_txbuilder_change);
    u_run_test(test_txbuilder_change_position);
    u_run_test(test_txbuilder_fee_limit);
    u_run_test(test_txbuilder_errors);
    u_run_test(test_txbuilder_dust);
    u_run_test(test_txbuilder_fee_sniping);
    u_run_test(test_txbuilder_refused);
    u_run_test(test_txbuilder_large);
    u_run_test(test_script_classify);
    u_run_test(test_block_header);
    u_run_test(test_script_parse);
    u_run_test(test_script_op_codeseparator);

    u_run_test(test_eckey);
    u_run_test(test_eckey_verify_pubkey);
    u_run_test(test_message_core_vectors);
    u_run_test(test_message_hash);
    u_run_test(test_message_header);
    u_run_test(test_message_malformed);
    u_run_test(test_message_invalid_values);
    u_run_test(test_message_random);
    u_run_test(test_message_arguments);
    u_run_test(test_error);

    u_run_test(test_sec_bip143);
    u_run_test(test_sec_addresses);
    u_run_test(test_sec_bip32);
    u_run_test(test_sec_keys);
    u_run_test(test_sec_random_failure);
    u_run_test(test_sec_serialize);
    u_run_test(test_sec_sign_errors);
    u_run_test(test_sec_tx);
    u_run_test(test_sec_script);
    u_run_test(test_sec_copy);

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
    u_run_test(test_taproot_unspendable_key);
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

    btc_ecc_stop();
    return U_TESTS_FAIL;
}
