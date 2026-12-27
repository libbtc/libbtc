/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Own functions for memory and random numbers, for example on an embedded device without an operating system */

#include <btc/cstr.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/memory.h>
#include <btc/random.h>

#include <stdio.h>
#include <stdlib.h>

/* [memory] */
/* Use the functions of your system instead of malloc and the others. They must not return NULL, because libbtc doesn't check
   it everywhere. A device could restart instead */
static int blocks = 0;

static void* check(void* ptr)
{
    if (!ptr) {
        fprintf(stderr, "out of memory\n");
        exit(EXIT_FAILURE); /* abort could write a core dump that contains private keys */
    }
    return ptr;
}

static void* my_malloc(size_t size)
{
    blocks++;
    return check(malloc(size ? size : 1));
}

static void* my_calloc(size_t count, size_t size)
{
    blocks++;
    return check(count && size ? calloc(count, size) : calloc(1, 1));
}

static void* my_realloc(void* ptr, size_t size)
{
    if (!ptr)
        blocks++;
    return check(realloc(ptr, size ? size : 1));
}

static void my_free(void* ptr)
{
    if (ptr)
        blocks--;
    free(ptr);
}

static const btc_mem_mapper my_memory = {my_malloc, my_calloc, my_realloc, my_free};
/* [memory] */

/* [random] */
/* Ask the hardware here, and only return true if it has filled the complete buffer. These numbers become private keys, so
   never use something like rand() or the time. This example has no hardware, therefore it always fails */
static bool my_random_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)buf;
    (void)len;
    (void)update_seed;
    return false;
}

static void my_random_init(void) {}

static const btc_rnd_mapper my_random = {my_random_init, my_random_bytes};
/* [random] */

int main(void)
{
    btc_key key;

    /* [set] */
    /* before all other functions, and before there is a second thread */
    btc_mem_set_mapper(my_memory);
    btc_rnd_set_mapper(my_random);
    /* [set] */

    /* libbtc never continues without random numbers */
    const bool without = btc_ecc_start() || btc_privkey_gen(&key);
    printf("without random numbers: %s\n", without ? "works" : "refused");

    btc_rnd_set_mapper_default(); /* the ones of the operating system */
    const bool with = btc_ecc_start() && btc_privkey_gen(&key);
    printf("with random numbers: %s\n", with ? "works" : "refused");
    btc_privkey_cleanse(&key);
    btc_ecc_stop();

    cstring* text = cstr_new("text");
    const int used = blocks; /* the string and its content */
    cstr_free(text, true);
    printf("blocks of memory: %d, not freed: %d\n", used, blocks);
    return !without && with && used == 2 && blocks == 0 ? 0 : 1;
}
