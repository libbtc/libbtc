/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include "alloc_count.h"

#include <btc/memory.h>

#include <stdlib.h>

static size_t requests;
static long in_use;

/* malloc and free, like the default, so blocks from before and after can be mixed */
static void* checked(void* ptr)
{
    if (!ptr)
        abort();
    requests++;
    return ptr;
}

static void* count_malloc(size_t size)
{
    in_use++;
    return checked(malloc(size ? size : 1));
}

static void* count_calloc(size_t count, size_t size)
{
    in_use++;
    return checked(count && size ? calloc(count, size) : calloc(1, 1));
}

static void* count_realloc(void* ptr, size_t size)
{
    if (!ptr)
        in_use++;
    return checked(realloc(ptr, size ? size : 1));
}

static void count_free(void* ptr)
{
    if (ptr)
        in_use--;
    free(ptr);
}

void alloc_count_start(void)
{
    const btc_mem_mapper mapper = {count_malloc, count_calloc, count_realloc, count_free};
    requests = 0;
    in_use = 0;
    btc_mem_set_mapper(mapper);
}

void alloc_count_stop(void)
{
    btc_mem_set_mapper_default();
}

size_t alloc_count_requests(void)
{
    return requests;
}

long alloc_count_in_use(void)
{
    return in_use;
}
