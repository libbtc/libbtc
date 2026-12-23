/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Runs a fuzz target without a fuzzing engine, with any compiler. It accepts
   the same arguments as libFuzzer for what it can do:

     fuzz_tx <files and directories>            run these inputs once
     fuzz_tx -runs=N <files and directories>    and then N random changes of them

   The changes are blind: nothing measures which parts of the code they reach.
   Use libFuzzer to look for bugs, this is for tests with other compilers. */

#include "fuzz.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#define O_BINARY 0
#endif

#define CRASH_FILE "crash-input"

typedef struct {
    uint8_t* data;
    size_t size;
} input;

static input* corpus = NULL;
static size_t corpus_size = 0;
static size_t max_len = 4096;

/* what is running at the moment */
static const uint8_t* current = NULL;
static size_t current_size = 0;

/* Without this, the sanitizers end the process without a signal. The variables
   ASAN_OPTIONS and UBSAN_OPTIONS still have priority. */
const char* __asan_default_options(void);
const char* __ubsan_default_options(void);
const char* __asan_default_options(void)
{
    return "abort_on_error=1";
}
const char* __ubsan_default_options(void)
{
    return "abort_on_error=1:print_stacktrace=1";
}

/* saves the input that caused the crash, only uses functions that are allowed in a signal handler */
static void on_crash(int sig)
{
    static const char message[] = "the input has been written to " CRASH_FILE "\n";
    int fd = current ? open(CRASH_FILE, O_WRONLY | O_CREAT | O_TRUNC | O_BINARY, 0644) : -1;
    if (fd >= 0) {
        if (write(fd, current, current_size) == (int)current_size && write(2, message, sizeof(message) - 1) > 0)
            close(fd);
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static void die(const char* what, const char* name)
{
    fprintf(stderr, "ERROR: %s: %s\n", what, name);
    exit(1);
}

static void* checked(void* ptr)
{
    if (!ptr)
        die("out of memory", "");
    return ptr;
}

/* a copy with the exact size, so that ASan finds reads behind the end */
static void run(const uint8_t* data, size_t size)
{
    uint8_t* copy = checked(malloc(size ? size : 1));
    memcpy(copy, data, size);
    current = copy;
    current_size = size;
    LLVMFuzzerTestOneInput(copy, size);
    current = NULL;
    free(copy);
}

static void add_file(const char* path)
{
    input in = {NULL, 0};
    size_t n;
    FILE* f = fopen(path, "rb");
    if (!f)
        die(strerror(errno), path);
    do {
        in.data = checked(realloc(in.data, in.size + 65536));
        n = fread(in.data + in.size, 1, 65536, f);
        in.size += n;
    } while (n > 0);
    if (ferror(f))
        die("reading failed", path);
    fclose(f);
    corpus = checked(realloc(corpus, (corpus_size + 1) * sizeof(*corpus)));
    corpus[corpus_size++] = in;
}

static void add_path(const char* path)
{
    struct stat st;
    if (stat(path, &st) != 0)
        die(strerror(errno), path);
    if (!S_ISDIR(st.st_mode)) {
        add_file(path);
        return;
    }
    DIR* dir = opendir(path);
    if (!dir)
        die(strerror(errno), path);
    for (struct dirent* entry; (entry = readdir(dir)) != NULL;) {
        if (entry->d_name[0] == '.')
            continue;
        const size_t len = strlen(path) + strlen(entry->d_name) + 2;
        char* child = checked(malloc(len));
        snprintf(child, len, "%s/%s", path, entry->d_name);
        add_path(child);
        free(child);
    }
    closedir(dir);
}

/* the order of a directory is different on every system, but the same seed has
   to give the same inputs */
static int compare_inputs(const void* a, const void* b)
{
    const input *x = a, *y = b;
    if (x->size != y->size)
        return x->size < y->size ? -1 : 1;
    return x->size ? memcmp(x->data, y->data, x->size) : 0;
}

/* xorshift64*, good enough to select bytes */
static uint64_t random_state = 1;
static size_t random_below(size_t limit)
{
    random_state ^= random_state >> 12;
    random_state ^= random_state << 25;
    random_state ^= random_state >> 27;
    return limit ? (size_t)((random_state * 0x2545f4914f6cdd1dULL) >> 32) % limit : 0;
}

/* changes the input a few times, returns the new size (at most max_len) */
static size_t mutate(uint8_t* data, size_t size)
{
    static const uint8_t interesting[] = {0x00, 0x01, 0x7f, 0x80, 0xfc, 0xfd, 0xfe, 0xff};
    for (size_t steps = 1 + random_below(4); steps > 0; steps--) {
        const size_t pos = random_below(size), len = 1 + random_below(16);
        const input* other = &corpus[random_below(corpus_size)];
        switch (size ? random_below(6) : 5) {
        case 0: /* flip a bit */
            data[pos] ^= (uint8_t)(1u << random_below(8));
            break;
        case 1: /* a random byte */
            data[pos] = (uint8_t)random_below(256);
            break;
        case 2: /* a value at a limit, for example of a length */
            data[pos] = interesting[random_below(sizeof(interesting))];
            break;
        case 3: /* remove some bytes, or everything after a position */
            if (random_below(4) == 0) {
                size = pos;
            } else if (pos + len <= size) {
                memmove(data + pos, data + pos + len, size - pos - len);
                size -= len;
            }
            break;
        case 4: /* repeat some bytes */
            if (pos + len <= size && size + len <= max_len) {
                memmove(data + pos + len, data + pos, size - pos);
                size += len;
            }
            break;
        case 5: /* continue with a part of another input */
            if (other->size) {
                const size_t from = random_below(other->size);
                size_t n = other->size - from;
                if (n > max_len - pos)
                    n = max_len - pos;
                memcpy(data + pos, other->data + from, n);
                size = pos + n;
            }
            break;
        }
    }
    return size;
}

int main(int argc, char* argv[])
{
    unsigned long long runs = 0, seed = 1;

    LLVMFuzzerInitialize(&argc, &argv);
    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "-runs=", 6) == 0)
            runs = strtoull(argv[i] + 6, NULL, 10);
        else if (strncmp(argv[i], "-seed=", 6) == 0)
            seed = strtoull(argv[i] + 6, NULL, 10);
        else if (strncmp(argv[i], "-max_len=", 9) == 0)
            max_len = (size_t)strtoull(argv[i] + 9, NULL, 10);
        else if (argv[i][0] == '-')
            die("unknown option, only -runs, -seed and -max_len work without libFuzzer", argv[i]);
        else
            add_path(argv[i]);
    }
    if (corpus_size == 0)
        die("no input", "pass a directory, for example fuzz/corpus/tx");

    signal(SIGABRT, on_crash);
    signal(SIGSEGV, on_crash);
    signal(SIGFPE, on_crash);
    signal(SIGILL, on_crash);
#ifdef SIGBUS
    signal(SIGBUS, on_crash);
    signal(SIGTRAP, on_crash);
#endif

    qsort(corpus, corpus_size, sizeof(*corpus), compare_inputs);
    for (size_t i = 0; i < corpus_size; i++)
        run(corpus[i].data, corpus[i].size);
    printf("%zu inputs\n", corpus_size);

    if (runs > 0) {
        uint8_t* data = checked(malloc(max_len ? max_len : 1));
        random_state = seed * 0x9e3779b97f4a7c15ULL + 1;
        for (unsigned long long i = 0; i < runs; i++) {
            const input* in = &corpus[random_below(corpus_size)];
            size_t size = in->size < max_len ? in->size : max_len;
            memcpy(data, in->data, size);
            size = mutate(data, size);
            run(data, size);
        }
        free(data);
        printf("%llu random changes, seed %llu\n", runs, seed);
    }

    for (size_t i = 0; i < corpus_size; i++)
        free(corpus[i].data);
    free(corpus);
    return 0;
}
