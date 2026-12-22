/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* A small benchmark framework: measures time, heap and stack of an operation.
   It doesn't depend on libbtc, so that other libraries can be measured in
   exactly the same way (see bench_wally.c). doc/benchmarks.md explains the
   method and how to read the results. */

#ifndef LIBBTC_BENCH_H
#define LIBBTC_BENCH_H

#include <stddef.h>

/* Runs the operation once. Returns 0 if the result is wrong: a benchmark of
   code that fails early would look very fast. */
typedef int (*bench_func)(void* data);

/* parses the arguments, exits if they are invalid or after --help */
void bench_init(int argc, char* argv[], const char* library);

/* bytes: amount of data one operation processes, to print MB/s (or 0) */
void bench_run(const char* name, bench_func func, void* data, size_t bytes);

/* returns the exit code: 1 if an operation failed or if no name matched the filter */
int bench_finish(void);

/* aborts the program, for errors while preparing the data */
void bench_check(int condition, const char* message);

/* Allocator that keeps track of the used memory. The library has to use it for
   all of its memory, otherwise the heap columns stay 0. */
void* bench_malloc(size_t size);
void* bench_calloc(size_t count, size_t size);
void* bench_realloc(void* ptr, size_t size);
void bench_free(void* ptr);

#endif /* LIBBTC_BENCH_H */
