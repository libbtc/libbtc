/**********************************************************************
 * Copyright (c) 2015 Jonas Schnelli                                  *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#define _DEFAULT_SOURCE 1 /* for strdup, which strict C99 hides on Linux */

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <btc/tx.h>
#include <btc/utils.h>
#include <btc/vector.h>

#include "alloc_count.h"
#include "utest.h"

struct teststruct {
    void* dummy1;
    void* dummy2;
};

void free_dummy(void* data)
{
    btc_free(((struct teststruct*)data)->dummy1);
    btc_free(((struct teststruct*)data)->dummy2);
    btc_free((struct teststruct*)data);
}

void test_vector(void)
{
    bool res;
    char str0[] = "string";
    char str1[] = "rumba";

    vector* vec = vector_new(10, NULL);
    assert(vec != NULL);
    assert(vec->len == 0);
    assert(vec->alloc > 0);

    res = vector_add(vec, str0);
    assert(res == true);
    assert(vec->len == 1);

    res = vector_add(vec, str1);
    assert(res == true);
    assert(vec->len == 2);

    assert(vector_find(vec, str0) == 0);
    assert(vector_find(vec, "test") == -1);
    assert(vector_find(vec, str1) == 1);

    assert(strcmp(vector_idx(vec, 0), "string") == 0);
    assert(strcmp(vector_idx(vec, 1), "rumba") == 0);

    vector_remove_idx(vec, 0);
    assert(res == true);
    assert(strcmp(vector_idx(vec, 0), "rumba") == 0);

    vector_free(vec, true);

    vec = vector_new(10, free);
    res = vector_add(vec, strdup("TEST0"));
    assert(res == true);
    res = vector_add(vec, strdup("TEST1"));
    assert(res == true);

    char* a_str = strdup("TEST2");
    res = vector_add(vec, a_str);
    assert(res == true);
    assert(vec->len == 3);
    res = vector_remove(vec, a_str);
    assert(res == true);
    assert(vec->len == 2);
    vector_free(vec, true);

    /* test resize */
    vec = vector_new(1, free);
    res = vector_resize(vec, 30);
    assert(res == true);
    res = vector_resize(vec, 30);
    assert(res == true);
    char str[80];
    int i;
    for (i = 0; i < 20; i++) {
        sprintf(str, "TEST%d", i);
        res = vector_add(vec, strdup(str));
        assert(res == true);
        assert(vec->len == (size_t)i + 1);
    }

    res = vector_resize(vec, 5);
    assert(res == true);
    assert(strcmp(vector_idx(vec, 0), "TEST0") == 0);
    assert(strcmp(vector_idx(vec, 4), "TEST4") == 0);
    assert(vector_idx(vec, 5) == NULL);

    vector_remove_range(vec, 0, 4);
    assert(strcmp(vector_idx(vec, 0), "TEST4") == 0);
    vector_free(vec, true);

    /* test custom free callback handler */
    struct teststruct* some_data = btc_calloc(1, sizeof(struct teststruct));
    some_data->dummy1 = btc_calloc(1, 10);
    some_data->dummy2 = btc_calloc(1, 10);

    vec = vector_new(1, free_dummy);
    vector_add(vec, some_data);
    vector_free(vec, true);
}

/* a list without elements only needs memory for itself, and behaves like any other list */
void test_vector_empty(void)
{
    static const size_t reserve[] = {0, 1, 8, 9};
    static const size_t alloc[] = {0, 8, 8, 16};
    int elements[20];
    size_t i;

    for (size_t t = 0; t < sizeof(reserve) / sizeof(reserve[0]); t++) {
        alloc_count_start();
        vector* vec = vector_new(reserve[t], NULL);
        const size_t requests = alloc_count_requests();
        u_assert_int_eq(requests, reserve[t] ? 2 : 1);
        u_assert_int_eq(vec->len, 0);
        u_assert_int_eq(vec->alloc, alloc[t]);
        u_assert_int_eq(vec->elem_free_f == NULL, true);

        /* nothing to find, to remove or to truncate */
        u_assert_int_eq((int)vector_find(vec, NULL), -1);
        u_assert_int_eq(vector_remove(vec, elements), false);
        vector_remove_idx(vec, 0);
        vector_remove_range(vec, 0, 0);
        vector_remove_range(vec, 0, 1);
        vector_remove_range(vec, 1, 0);
        u_assert_int_eq(vector_resize(vec, 0), true);
        u_assert_int_eq(vec->len, 0);
        u_assert_int_eq(alloc_count_requests(), requests);

        for (i = 0; i < 20; i++) {
            u_assert_int_eq(vector_add(vec, &elements[i]), true);
            u_assert_int_eq(vec->len, i + 1);
            u_assert_int_eq(vec->alloc >= vec->len, true);
        }
        vector_remove_range(vec, 5, 0);
        for (i = 0; i < 20; i++)
            u_assert_int_eq(vector_idx(vec, i) == &elements[i], true);
        u_assert_int_eq(vec->alloc, 32);

        /* empty again: the memory is kept */
        vector_remove_range(vec, 0, 20);
        u_assert_int_eq(vec->len, 0);
        u_assert_int_eq(vec->alloc, 32);
        vector_free(vec, true);
        u_assert_int_eq((int)alloc_count_in_use(), 0);

        /* free it before anything was added, and with the array still in use by the caller */
        vector_free(vector_new(reserve[t], btc_free), true);
        vec = vector_new(reserve[t], NULL);
        void** data = vec->data;
        vector_free(vec, false);
        u_assert_int_eq((int)alloc_count_in_use(), data ? 1 : 0);
        btc_free(data);
        alloc_count_stop();
    }

    /* the reserved memory of an empty list can be set later */
    vector* vec = vector_new(0, btc_free);
    u_assert_int_eq(vector_resize(vec, 9), true);
    u_assert_int_eq(vec->len, 0);
    u_assert_int_eq(vec->alloc, 16);
    for (i = 0; i < 9; i++)
        u_assert_int_eq(vector_idx(vec, i) == NULL, true);
    vector_free(vec, true);

    /* an input has a list for its witness, but only allocates the array with the first item */
    alloc_count_start();
    btc_tx_in* tx_in = btc_tx_in_new();
    u_assert_int_eq(tx_in->witness_stack != NULL, true);
    u_assert_int_eq(tx_in->witness_stack->len, 0);
    u_assert_int_eq(alloc_count_requests(), 2);
    btc_tx_in* copy = btc_calloc(1, sizeof(*copy));
    btc_tx_in_copy(copy, tx_in);
    u_assert_int_eq(copy->witness_stack != NULL && copy->witness_stack->len == 0, true);
    u_assert_int_eq(vector_add(copy->witness_stack, cstr_new("item")), true);
    u_assert_int_eq(copy->witness_stack->len, 1);
    u_assert_int_eq(tx_in->witness_stack->len, 0);
    btc_tx_in_free(copy);
    btc_tx_in_free(tx_in);
    u_assert_int_eq((int)alloc_count_in_use(), 0);
    alloc_count_stop();
}
