/*

 The MIT License (MIT)

 Copyright (c) 2017 libbtc developers

 Permission is hereby granted, free of charge, to any person obtaining
 a copy of this software and associated documentation files (the "Software"),
 to deal in the Software without restriction, including without limitation
 the rights to use, copy, modify, merge, publish, distribute, sublicense,
 and/or sell copies of the Software, and to permit persons to whom the
 Software is furnished to do so, subject to the following conditions:

 The above copyright notice and this permission notice shall be included
 in all copies or substantial portions of the Software.

 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
 OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 OTHER DEALINGS IN THE SOFTWARE.

*/

#ifdef HAVE_MEMSET_S
#define __STDC_WANT_LIB_EXT1__ 1
#endif

#include <btc/memory.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void* btc_malloc_internal(size_t size);
void* btc_calloc_internal(size_t count, size_t size);
void* btc_realloc_internal(void* ptr, size_t size);
void btc_free_internal(void* ptr);

static const btc_mem_mapper default_mem_mapper = {btc_malloc_internal, btc_calloc_internal, btc_realloc_internal, btc_free_internal};
static btc_mem_mapper current_mem_mapper = {btc_malloc_internal, btc_calloc_internal, btc_realloc_internal, btc_free_internal};

void btc_mem_set_mapper_default(void)
{
    current_mem_mapper = default_mem_mapper;
}

void btc_mem_set_mapper(const btc_mem_mapper mapper)
{
    current_mem_mapper = mapper;
}

void* btc_malloc(size_t size)
{
    return current_mem_mapper.btc_malloc(size);
}

void* btc_calloc(size_t count, size_t size)
{
    return current_mem_mapper.btc_calloc(count, size);
}

void* btc_realloc(void* ptr, size_t size)
{
    return current_mem_mapper.btc_realloc(ptr, size);
}

void btc_free(void* ptr)
{
    current_mem_mapper.btc_free(ptr);
}

static void btc_mem_out_of_memory(const char* func)
{
    fprintf(stderr, "memory overflow: allocation failed in %s. Exiting Program.\n", func);
    exit(-1);
}

/* malloc(0), calloc(0) and realloc(p, 0) may return NULL, which is not an
   out-of-memory condition. Always request at least one byte. */
void* btc_malloc_internal(size_t size)
{
    void* result = malloc(size ? size : 1);
    if (!result)
        btc_mem_out_of_memory("btc_malloc");
    return result;
}

void* btc_calloc_internal(size_t count, size_t size)
{
    void* result = (count && size) ? calloc(count, size) : calloc(1, 1);
    if (!result)
        btc_mem_out_of_memory("btc_calloc");
    return result;
}

void* btc_realloc_internal(void* ptr, size_t size)
{
    void* result = realloc(ptr, size ? size : 1);
    if (!result)
        btc_mem_out_of_memory("btc_realloc");
    return result;
}

void btc_free_internal(void* ptr)
{
    free(ptr);
}

/* erase memory in a way the compiler is not allowed to optimize away */
volatile void* btc_mem_zero(volatile void* dst, size_t len)
{
    if (!dst || !len)
        return dst;
#if defined(HAVE_MEMSET_S)
    memset_s((void*)dst, len, 0, len);
#elif defined(__GNUC__) || defined(__clang__)
    memset((void*)dst, 0, len);
    /* the barrier claims to read the memory, so the memset is not a dead store */
    __asm__ __volatile__("" : : "r"(dst) : "memory");
#else
    volatile char* buf;
    for (buf = (volatile char*)dst; len; buf[--len] = 0)
        ;
#endif
    return dst;
}
