/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* clock_gettime and pthread_attr_setstack, also with -std=c99 */
#ifndef _WIN32
#define _XOPEN_SOURCE 700
#define _DARWIN_C_SOURCE
#endif

#include "bench.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* The stack can only be measured where a thread can run on memory of our own.
   The sanitizers use additional stack, so the result would be useless. */
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define BENCH_SANITIZER
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || __has_feature(memory_sanitizer)
#define BENCH_SANITIZER
#endif
#endif
#if !defined(_WIN32) && !defined(BENCH_SANITIZER)
#define BENCH_STACK
#include <pthread.h>
#endif

#define MAX_SAMPLES 101
#define STACK_SIZE ((size_t)1 << 20)
#define STACK_ALIGN ((size_t)1 << 16) /* a multiple of the page size, which is up to 64 KiB on arm64 */
#define STACK_PATTERN 0xa5
#define STACK_PADDING 16384

static const char* opt_library = "";
static const char* opt_filter = NULL;
static int opt_csv = 0;
static int opt_samples = 11;
static double opt_sample_time = 0.02; /* seconds */

static int count_run = 0;
static int count_failed = 0;

/* ---- heap ---- */

/* in front of each allocation, the size keeps the alignment of malloc */
typedef union {
    size_t size;
    unsigned char align[16];
} heap_header;

static size_t heap_used = 0;
static size_t heap_peak = 0;
static size_t heap_allocations = 0;

static void heap_add(size_t size)
{
    heap_used += size;
    heap_allocations++;
    if (heap_used > heap_peak)
        heap_peak = heap_used;
}

void* bench_malloc(size_t size)
{
    heap_header* header;
    bench_check(size < SIZE_MAX - sizeof(*header), "allocation is too large");
    header = malloc(sizeof(*header) + size);
    bench_check(header != NULL, "out of memory");
    header->size = size;
    heap_add(size);
    return header + 1;
}

void* bench_calloc(size_t count, size_t size)
{
    void* ptr;
    bench_check(size == 0 || count <= SIZE_MAX / size, "allocation is too large");
    ptr = bench_malloc(count * size);
    memset(ptr, 0, count * size);
    return ptr;
}

void* bench_realloc(void* ptr, size_t size)
{
    heap_header* header;
    if (!ptr)
        return bench_malloc(size);
    bench_check(size < SIZE_MAX - sizeof(*header), "allocation is too large");
    header = (heap_header*)ptr - 1;
    heap_used -= header->size;
    header = realloc(header, sizeof(*header) + size);
    bench_check(header != NULL, "out of memory");
    header->size = size;
    heap_add(size);
    return header + 1;
}

void bench_free(void* ptr)
{
    heap_header* header;
    if (!ptr)
        return;
    header = (heap_header*)ptr - 1;
    heap_used -= header->size;
    free(header);
}

/* ---- stack ---- */

typedef struct {
    bench_func func;
    void* data;
    int ok;
} operation;

#ifdef BENCH_STACK
/* The start and the end of a thread need stack as well. The padding makes sure
   that the operation begins below this area, otherwise small values would be
   hidden by it. */
static void* stack_thread(void* arg)
{
    operation* op = arg;
    volatile unsigned char padding[STACK_PADDING];
    /* use all of it, compilers shrink an array that is only used in part */
    for (size_t i = 0; i < sizeof(padding); i++)
        padding[i] = 0;
    op->ok = op->func(op->data);
    return padding[0] ? arg : NULL; /* no tail call, the padding has to stay in use */
}

/* Fills a stack with a pattern, runs the operation in a thread on this stack,
   and looks for the first byte that has changed. Stacks grow down on all
   supported systems. */
static size_t stack_touched(operation* op)
{
    static unsigned char* stack = NULL;
    pthread_attr_t attr;
    pthread_t thread;
    size_t unused = 0;

    if (!stack) {
        void* ptr = NULL;
        bench_check(posix_memalign(&ptr, STACK_ALIGN, STACK_SIZE) == 0, "out of memory");
        stack = ptr;
    }
    memset(stack, STACK_PATTERN, STACK_SIZE);

    bench_check(pthread_attr_init(&attr) == 0 &&
                    pthread_attr_setstack(&attr, stack, STACK_SIZE) == 0 &&
                    pthread_create(&thread, &attr, stack_thread, op) == 0 &&
                    pthread_join(thread, NULL) == 0,
                "running a thread failed");
    pthread_attr_destroy(&attr);

    while (unused < STACK_SIZE && stack[unused] == STACK_PATTERN)
        unused++;
    return STACK_SIZE - unused;
}

static int do_nothing(void* data)
{
    (void)data;
    return 1;
}
#endif

/* returns -1 if the stack can't be measured on this system */
static long measure_stack(operation* op)
{
#ifdef BENCH_STACK
    operation empty = {do_nothing, NULL, 0};
    size_t base = stack_touched(&empty);
    size_t used = stack_touched(op);
    return used > base ? (long)(used - base) : 0;
#else
    op->ok = op->func(op->data);
    return -1;
#endif
}

/* ---- time ---- */

static double now(void)
{
    struct timespec ts;
    bench_check(clock_gettime(CLOCK_MONOTONIC, &ts) == 0, "clock_gettime failed");
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* seconds for the given amount of operations */
static double measure_time(operation* op, uint64_t iterations)
{
    int ok = 1;
    double start = now();
    for (uint64_t i = 0; i < iterations; i++)
        ok &= op->func(op->data) != 0;
    start = now() - start;
    op->ok = ok;
    return start;
}

static int compare_double(const void* a, const void* b)
{
    const double da = *(const double*)a, db = *(const double*)b;
    return (da > db) - (da < db);
}

/* ---- interface ---- */

void bench_check(int condition, const char* message)
{
    if (condition)
        return;
    fprintf(stderr, "ERROR: %s\n", message);
    exit(EXIT_FAILURE);
}

static void usage(const char* program)
{
    printf("Usage: %s [options] [filter]\n", program);
    printf("Measures time, heap and stack of single operations. With a filter, only the\n"
           "benchmarks that contain this text in their name.\n\n"
           "  --csv    comma separated values, with the fastest and slowest sample\n"
           "  --quick  one very short sample, only to check that everything works\n"
           "  --long   more and longer samples, for results that get published\n"
           "  --help   this text\n");
}

void bench_init(int argc, char* argv[], const char* library)
{
    opt_library = library;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--csv") == 0) {
            opt_csv = 1;
        } else if (strcmp(argv[i], "--quick") == 0) {
            opt_samples = 1;
            opt_sample_time = 0;
        } else if (strcmp(argv[i], "--long") == 0) {
            opt_samples = 51;
            opt_sample_time = 0.05;
        } else if (strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            exit(EXIT_SUCCESS);
        } else if (argv[i][0] == '-' || opt_filter) {
            usage(argv[0]);
            exit(EXIT_FAILURE);
        } else {
            opt_filter = argv[i];
        }
    }

    if (opt_csv)
        printf("library,benchmark,ns_median,ns_min,ns_max,mb_per_s,heap_peak,allocations,stack\n");
    else
        printf("%-28s %14s %7s %9s %10s %7s %8s\n", opt_library, "ns/op", "+-%", "MB/s", "heap peak", "allocs", "stack");
}

void bench_run(const char* name, bench_func func, void* data, size_t bytes)
{
    operation op = {func, data, 0};
    double samples[MAX_SAMPLES];
    int ok;

    if (opt_filter && !strstr(name, opt_filter))
        return;
    count_run++;

    /* The first call is not measured: it may resolve symbols, fill caches or
       reserve memory that is used again. */
    ok = func(data) != 0;

    /* memory of one operation, on top of what is in use already */
    const size_t heap_before = heap_used;
    heap_peak = heap_used;
    heap_allocations = 0;
    const long stack = measure_stack(&op);
    const size_t heap = heap_peak - heap_before;
    const size_t allocations = heap_allocations;
    ok &= op.ok;

    /* how many operations fill one sample? */
    uint64_t iterations = 1;
    while (measure_time(&op, iterations) < opt_sample_time)
        iterations *= 2;
    ok &= op.ok;

    for (int i = 0; i < opt_samples; i++) {
        samples[i] = measure_time(&op, iterations) / (double)iterations * 1e9;
        ok &= op.ok;
    }
    qsort(samples, (size_t)opt_samples, sizeof(samples[0]), compare_double);
    const double median = samples[opt_samples / 2];
    const double min = samples[0];
    const double max = samples[opt_samples - 1];
    const double mb_per_s = median > 0 ? (double)bytes * 1e3 / median : 0;

    if (opt_csv) {
        printf("%s,%s,%.1f,%.1f,%.1f,%.1f,%zu,%zu,%ld\n", opt_library, name, median, min, max, mb_per_s, heap, allocations, stack);
    } else {
        char mb_str[32] = "", stack_str[32] = "-";
        if (bytes)
            snprintf(mb_str, sizeof(mb_str), "%.0f", mb_per_s);
        if (stack >= 0)
            snprintf(stack_str, sizeof(stack_str), "%ld", stack);
        printf("%-28s %14.1f %7.1f %9s %10zu %7zu %8s\n", name, median, median > 0 ? (max - min) / 2 / median * 100 : 0,
               mb_str, heap, allocations, stack_str);
    }
    if (!ok) {
        count_failed++;
        fprintf(stderr, "ERROR: %s returned a wrong result\n", name);
    }
    fflush(stdout);
}

int bench_finish(void)
{
    if (count_run == 0)
        fprintf(stderr, "ERROR: no benchmark matches the filter\n");
    return count_run == 0 || count_failed > 0;
}
