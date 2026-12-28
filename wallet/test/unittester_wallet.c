/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The unit tests of btc_wallet, unittester.c has those of the core */

#include <stdio.h>
#include <stdlib.h>

#include <btc/ecc.h>
#include <btc/wallet.h>

#include "utest.h"

extern void test_logdb_example(void);
extern void test_logdb_create(void);
extern void test_logdb_records(void);
extern void test_logdb_cut(void);
extern void test_logdb_changed_bytes(void);
extern void test_logdb_missing_sectors(void);
extern void test_logdb_invalid_content(void);
extern void test_logdb_max_size(void);
extern void test_logdb_failures(void);
extern void test_logdb_failed_truncate(void);
extern void test_logdb_real_system(void);
extern void test_logdb_lock(void);
#ifndef _WIN32
extern void test_logdb_lock_of_process(void);
extern void test_logdb_replaced_file(void);
#endif
extern void test_logdb_no_leaks(void);
extern void set_wallet_test_format(btc_wallet_format format);
extern void test_wallet_create(void);
extern void test_wallet_open(void);
extern void test_wallet_file_mode(void);
extern void test_wallet_password(void);
extern void test_wallet_invalid_password(void);
extern void test_wallet_salt(void);
extern void test_wallet_test_of_new_key(void);
extern void test_wallet_locked(void);
extern void test_wallet_other_files(void);
extern void test_wallet_descriptor(void);
extern void test_wallet_descriptor_paths(void);
extern void test_wallet_watch_only(void);
extern void test_wallet_invalid_descriptor(void);
extern void test_wallet_addresses(void);
extern void test_wallet_find_address(void);
extern void test_wallet_receive_and_spend(void);
extern void test_wallet_coinbase(void);
extern void test_wallet_block_order(void);
extern void test_wallet_flush(void);
extern void test_wallet_lookup_window(void);
extern void test_wallet_change(void);
extern void test_wallet_invalid_blocks(void);
extern void test_wallet_large_sum(void);
extern void test_wallet_reorg(void);
extern void test_wallet_reorg_unknown_hash(void);
extern void test_wallet_reorg_everything(void);
extern void test_wallet_chain_ends_before_kept_blocks(void);
extern void test_wallet_forget_blocks(void);
extern void test_wallet_arguments(void);
extern void test_wallet_no_leaks(void);
extern void test_wallet_random(void);
/* BTC_WALLET_FORMAT_LOGDB */
extern void test_wallet_records(void);
extern void test_wallet_damaged_records(void);
extern void test_wallet_damaged_descriptor(void);
extern void test_wallet_damaged_secret_record(void);
extern void test_wallet_bound_records(void);
extern void test_wallet_damaged_last_commit(void);
extern void test_wallet_failed_create(void);
extern void test_wallet_damaged_while_open(void);
extern void test_wallet_crashes(void);
extern void test_wallet_failures(void);
#ifdef WITH_SQLITE
extern void test_wallet_damaged_secret(void);
extern void test_wallet_damaged_file(void);
extern void test_wallet_damaged_content(void);
extern void test_wallet_tables(void);
#else
extern void test_wallet_without_sqlite(void);
#endif

int U_TESTS_RUN = 0;
int U_TESTS_FAIL = 0;

int main(void)
{
    if (!btc_ecc_start()) {
        fprintf(stderr, "starting the ECC context failed\n");
        return EXIT_FAILURE;
    }

    u_run_test(test_logdb_example);
    u_run_test(test_logdb_create);
    u_run_test(test_logdb_records);
    u_run_test(test_logdb_cut);
    u_run_test(test_logdb_changed_bytes);
    u_run_test(test_logdb_missing_sectors);
    u_run_test(test_logdb_invalid_content);
    u_run_test(test_logdb_max_size);
    u_run_test(test_logdb_failures);
    u_run_test(test_logdb_failed_truncate);
    u_run_test(test_logdb_real_system);
    u_run_test(test_logdb_lock);
#ifndef _WIN32
    u_run_test(test_logdb_lock_of_process);
    u_run_test(test_logdb_replaced_file);
#endif
    u_run_test(test_logdb_no_leaks);

    static const btc_wallet_format FORMATS[] = {
        BTC_WALLET_FORMAT_LOGDB,
#ifdef WITH_SQLITE
        BTC_WALLET_FORMAT_SQLITE,
#endif
    };
    for (size_t i = 0; i < sizeof(FORMATS) / sizeof(FORMATS[0]); i++) {
        printf("format %d\n", (int)FORMATS[i]);
        set_wallet_test_format(FORMATS[i]);
        u_run_test(test_wallet_create);
        u_run_test(test_wallet_open);
        u_run_test(test_wallet_file_mode);
        u_run_test(test_wallet_password);
        u_run_test(test_wallet_invalid_password);
        u_run_test(test_wallet_salt);
        u_run_test(test_wallet_test_of_new_key);
        u_run_test(test_wallet_locked);
        u_run_test(test_wallet_other_files);
        u_run_test(test_wallet_descriptor);
        u_run_test(test_wallet_descriptor_paths);
        u_run_test(test_wallet_watch_only);
        u_run_test(test_wallet_invalid_descriptor);
        u_run_test(test_wallet_addresses);
        u_run_test(test_wallet_find_address);
        u_run_test(test_wallet_receive_and_spend);
        u_run_test(test_wallet_coinbase);
        u_run_test(test_wallet_block_order);
        u_run_test(test_wallet_flush);
        u_run_test(test_wallet_lookup_window);
        u_run_test(test_wallet_change);
        u_run_test(test_wallet_invalid_blocks);
        u_run_test(test_wallet_large_sum);
        u_run_test(test_wallet_reorg);
        u_run_test(test_wallet_reorg_unknown_hash);
        u_run_test(test_wallet_reorg_everything);
        u_run_test(test_wallet_chain_ends_before_kept_blocks);
        u_run_test(test_wallet_forget_blocks);
        u_run_test(test_wallet_arguments);
        u_run_test(test_wallet_no_leaks);
        u_run_test(test_wallet_random);
    }

    set_wallet_test_format(BTC_WALLET_FORMAT_LOGDB);
    u_run_test(test_wallet_records);
    u_run_test(test_wallet_damaged_records);
    u_run_test(test_wallet_damaged_descriptor);
    u_run_test(test_wallet_damaged_secret_record);
    u_run_test(test_wallet_bound_records);
    u_run_test(test_wallet_damaged_last_commit);
    u_run_test(test_wallet_failed_create);
    u_run_test(test_wallet_damaged_while_open);
    u_run_test(test_wallet_crashes);
    u_run_test(test_wallet_failures);

#ifdef WITH_SQLITE
    set_wallet_test_format(BTC_WALLET_FORMAT_SQLITE);
    u_run_test(test_wallet_damaged_secret);
    u_run_test(test_wallet_damaged_file);
    u_run_test(test_wallet_damaged_content);
    u_run_test(test_wallet_tables);
#else
    u_run_test(test_wallet_without_sqlite);
#endif

    btc_ecc_stop();
    return U_TESTS_FAIL;
}
