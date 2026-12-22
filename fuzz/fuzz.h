/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Common parts of the fuzz targets. doc/fuzzing.md explains how they work.

   A fuzz target gets arbitrary bytes, passes them to the library, and checks
   properties that have to be true for every input, for example "what has been
   parsed can be serialized to the same bytes". The sanitizers find memory
   errors, FUZZ_CHECK finds wrong results. */

#ifndef LIBBTC_FUZZ_H
#define LIBBTC_FUZZ_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* the interface of libFuzzer, AFL++, honggfuzz and OSS-Fuzz */
int LLVMFuzzerInitialize(int* argc, char*** argv);
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

/* unlike assert(), this is never compiled out */
#define FUZZ_CHECK(condition)                                                                \
    do {                                                                                     \
        if (!(condition)) {                                                                  \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition);    \
            abort();                                                                         \
        }                                                                                    \
    } while (0)

#endif /* LIBBTC_FUZZ_H */
