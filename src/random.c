/*

 The MIT License (MIT)

 Copyright (c) 2015 Douglas J. Bakkum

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

/* O_CLOEXEC is part of POSIX. Without this, Linux hides it in strict C99, and a
   child process would inherit the open file. Has to be the first line of code. */
#define _DEFAULT_SOURCE 1

#include <btc/random.h>
#ifdef HAVE_CONFIG_H
#  include "libbtc-config.h"
#endif

#include <btc/memory.h>

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#endif

void btc_random_init_internal(void);
bool btc_random_bytes_internal(uint8_t* buf, uint32_t len, const uint8_t update_seed);

static const btc_rnd_mapper default_rnd_mapper = {btc_random_init_internal, btc_random_bytes_internal};
static btc_rnd_mapper current_rnd_mapper = {btc_random_init_internal, btc_random_bytes_internal};

void btc_rnd_set_mapper_default(void)
{
    current_rnd_mapper = default_rnd_mapper;
}

void btc_rnd_set_mapper(const btc_rnd_mapper mapper)
{
    current_rnd_mapper = mapper;
}

void btc_random_init(void)
{
    current_rnd_mapper.btc_random_init();
}

bool btc_random_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    return current_rnd_mapper.btc_random_bytes(buf, len, update_seed);
}

void btc_random_init_internal(void) {}

/* never returns true unless all len bytes have been filled by the system RNG */
bool btc_random_bytes_internal(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)update_seed; //unused
#ifdef _WIN32
    HCRYPTPROV hProvider;
    if (!CryptAcquireContextW(&hProvider, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
        return false;
    bool ret = CryptGenRandom(hProvider, len, buf) ? true : false;
    CryptReleaseContext(hProvider, 0);
    if (!ret)
        btc_mem_zero(buf, len);
    return ret;
#else
    /* read unbuffered, stdio would keep a copy of the random data on the heap */
    int fd;
    do {
        fd = open(RANDOM_DEVICE, O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0)
        return false;

    size_t done = 0;
    while (done < len) {
        ssize_t r = read(fd, buf + done, len - done);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        done += (size_t)r;
    }
    close(fd);

    if (done != len) {
        btc_mem_zero(buf, len);
        return false;
    }
    return true;
#endif
}
