/**********************************************************************
 * Copyright (c) 2015 Jonas Schnelli                                  *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/ecc.h>
#include <btc/memory.h>
#include <btc/random.h>

#include "alloc_count.h"
#include "utest.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void* test_memory_malloc(size_t size)
{
    (void)(size);

    return NULL;
}

void* test_memory_calloc(size_t count, size_t size)
{
    (void)(count);
    (void)(size);

    return NULL;
}

void* test_memory_realloc(void* ptr, size_t size)
{
    (void)(ptr);
    (void)(size);

    return NULL;
}

void test_memory_free(void* ptr)
{
    free(ptr);
}

void test_memory(void)
{
    btc_mem_mapper mymapper = {test_memory_malloc, test_memory_calloc, test_memory_realloc, test_memory_free};
    btc_mem_set_mapper(mymapper);

    void* ptr = btc_malloc(32);
    u_assert_int_eq((ptr == NULL), 1);
    ptr = btc_calloc(32, 1);
    u_assert_int_eq((ptr == NULL), 1);

    void* buf = malloc(100);
    void* obuf = buf;
    ptr = btc_realloc(buf, 1000);
    u_assert_int_eq((ptr == NULL), 1);
    free(obuf);
    // switch back to the default memory callback mapper
    btc_mem_set_mapper_default();
}

static void nothing(void) {}

static bool no_random_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)buf;
    (void)len;
    (void)update_seed;
    return false;
}

/* the context of libsecp256k1 is in the memory of the application too, and is always freed */
void test_memory_ecc(void)
{
    const btc_rnd_mapper no_random = {nothing, no_random_bytes};
    btc_ecc_stop();
    alloc_count_start();
    const bool started = btc_ecc_start();
    const long used = alloc_count_in_use();
    btc_ecc_stop();
    const long left = alloc_count_in_use();

    btc_rnd_set_mapper(no_random);
    const bool started_without_random = btc_ecc_start();
    btc_rnd_set_mapper_default();
    const long left_after_error = alloc_count_in_use();
    const size_t requests = alloc_count_requests();
    alloc_count_stop();
    const bool restarted = btc_ecc_start(); /* for the other tests */

    u_assert_int_eq(started, true);
    u_assert_int_eq((int)used, 1);
    u_assert_int_eq((int)left, 0);
    u_assert_int_eq(started_without_random, false);
    u_assert_int_eq((int)left_after_error, 0);
    u_assert_int_eq((int)requests, 2);
    u_assert_int_eq(restarted, true);
}
