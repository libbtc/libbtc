/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The unit tests of btc_net, unittester.c has those of the core */

#include <stdio.h>
#include <stdlib.h>

#include <btc/ecc.h>

#include "utest.h"

extern void test_net_basics_plus_download_block(void);
extern void test_net_sigpipe(void);
extern void test_net_receive_framing(void);
extern void test_net_receive_invalid(void);
extern void test_net_handshake(void);
extern void test_net_disconnect_in_callback(void);
extern void test_net_receive_memory(void);
extern void test_net_send_errors(void);
extern void test_net_replaces_failed_nodes(void);
extern void test_net_surplus_nodes(void);
extern void test_net_log_getdata(void);
extern void test_net_connect_timeout(void);
extern void test_net_unread_answers(void);
extern void test_net_addresses(void);
extern void test_net_ipv6(void);
extern void test_net_address_list(void);
extern void test_net_different_networks(void);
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
extern void test_protocol_limits(void);
extern void test_sec_protocol(void);
extern void test_scan_order(void);
extern void test_scan_requests(void);
extern void test_scan_bad_nodes(void);
extern void test_scan_not_found(void);
extern void test_scan_stop(void);
extern void test_scan_timeout(void);
extern void test_netspv(void);
extern void test_spv_sync(void);
extern void test_spv_headers_only(void);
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
extern void test_block_deserialize(void);
extern void test_block_witnesses(void);
extern void test_block_height(void);
extern void test_fetch_by_hash(void);
extern void test_fetch_by_height(void);
extern void test_fetch_wrong_headers(void);
extern void test_fetch_not_found(void);
extern void test_fetch_timeout(void);
extern void test_fetch_connection(void);
extern void test_fetch_checkpoints(void);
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
extern void test_headersdb_get_hash(void);
extern void test_headersdb_locator(void);
extern void test_headersdb_memory(void);

int U_TESTS_RUN = 0;
int U_TESTS_FAIL = 0;

int main(void)
{
    if (!btc_ecc_start()) {
        fprintf(stderr, "starting the ECC context failed\n");
        return EXIT_FAILURE;
    }

    u_run_test(test_sec_protocol);
    u_run_test(test_netspv);
    u_run_test(test_spv_sync);
    u_run_test(test_spv_headers_only);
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

    u_run_test(test_block_deserialize);
    u_run_test(test_block_witnesses);
    u_run_test(test_block_height);
    u_run_test(test_fetch_by_hash);
    u_run_test(test_fetch_by_height);
    u_run_test(test_fetch_wrong_headers);
    u_run_test(test_fetch_not_found);
    u_run_test(test_fetch_timeout);
    u_run_test(test_fetch_connection);
    u_run_test(test_fetch_checkpoints);
    u_run_test(test_scan_order);
    u_run_test(test_scan_requests);
    u_run_test(test_scan_bad_nodes);
    u_run_test(test_scan_not_found);
    u_run_test(test_scan_stop);
    u_run_test(test_scan_timeout);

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
    u_run_test(test_headersdb_get_hash);
    u_run_test(test_headersdb_locator);

    u_run_test(test_protocol);
    u_run_test(test_protocol_address);
    u_run_test(test_protocol_msghdr);
    u_run_test(test_protocol_version_relay);
    u_run_test(test_protocol_limits);
    u_run_test(test_net_basics_plus_download_block);
    u_run_test(test_net_sigpipe);
    u_run_test(test_net_receive_framing);
    u_run_test(test_net_receive_invalid);
    u_run_test(test_net_handshake);
    u_run_test(test_net_disconnect_in_callback);
    u_run_test(test_net_receive_memory);
    u_run_test(test_net_send_errors);
    u_run_test(test_net_replaces_failed_nodes);
    u_run_test(test_net_surplus_nodes);
    u_run_test(test_net_log_getdata);
    u_run_test(test_net_connect_timeout);
    u_run_test(test_net_unread_answers);
    u_run_test(test_net_addresses);
    u_run_test(test_net_ipv6);
    u_run_test(test_net_address_list);
    u_run_test(test_net_different_networks);
    u_run_test(test_net_dns);

    u_run_test(test_validation_target_bits);
    u_run_test(test_validation_next_target);
    u_run_test(test_validation_chainwork);
    u_run_test(test_validation_proof_of_work);
    u_run_test(test_validation_merkle_root);

    btc_ecc_stop();
    return U_TESTS_FAIL;
}
