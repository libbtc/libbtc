/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/error.h>

#include "utest.h"

void test_error(void)
{
    u_assert_int_eq(BTC_OK, 0);
    u_assert_str_eq(btc_error_to_str(BTC_OK), "no error");

    /* every value has its own text */
    for (int i = BTC_OK; i <= BTC_ERR_MISSING_CHECKSUM; i++) {
        u_assert_int_eq(strlen(btc_error_to_str((btc_error)i)) > 0, true);
        for (int j = BTC_OK; j < i; j++)
            u_assert_int_eq(strcmp(btc_error_to_str((btc_error)i), btc_error_to_str((btc_error)j)) != 0, true);
    }
    u_assert_str_eq(btc_error_to_str((btc_error)(BTC_ERR_MISSING_CHECKSUM + 1)), "unknown error");
    u_assert_str_eq(btc_error_to_str((btc_error)-1), "unknown error");
}
