/*

 The MIT License (MIT)

 Copyright (c) 2015 Douglas J. Bakkum
 Copyright (c) 2015 Jonas Schnelli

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

#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef _MSC_VER
#include <search.h>
#endif

#include <btc/memory.h>
#include <btc/random.h>
#include <btc/utils.h>

#ifdef WIN32

#ifdef _MSC_VER
#pragma warning(disable:4786)
#pragma warning(disable:4804)
#pragma warning(disable:4805)
#pragma warning(disable:4717)
#endif

#ifdef _WIN32_WINNT
#undef _WIN32_WINNT
#endif
#define _WIN32_WINNT 0x0501

#ifdef _WIN32_IE
#undef _WIN32_IE
#endif
#define _WIN32_IE 0x0501

#define WIN32_LEAN_AND_MEAN 1
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <io.h> /* for _commit */
#include <shlobj.h>

#else /* WIN32 */

#include <unistd.h>

#endif

static uint8_t buffer_hex_to_uint8[TO_UINT8_HEX_BUF_LEN];
static char buffer_uint8_to_hex[TO_UINT8_HEX_BUF_LEN];


void utils_clear_buffers(void)
{
    btc_mem_zero(buffer_hex_to_uint8, TO_UINT8_HEX_BUF_LEN);
    btc_mem_zero(buffer_uint8_to_hex, TO_UINT8_HEX_BUF_LEN);
}

signed char utils_hex_digit(char c);

void utils_hex_to_bin(const char* str, unsigned char* out, int inLen, int* outLen)
{
    int bLen;
    int i;

    *outLen = 0;
    if (inLen <= 0)
        return;

    bLen = inLen / 2;
    memset(out, 0, bLen);
    if (inLen % 2 != 0)
        return;

    for (i = 0; i < bLen; i++) {
        signed char hi = utils_hex_digit(str[i * 2]);
        signed char lo = utils_hex_digit(str[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            /* do not let a typo turn into different data */
            btc_mem_zero(out, bLen);
            return;
        }
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    *outLen = bLen;
}

uint8_t* utils_hex_to_uint8(const char* str)
{
    uint8_t c;
    size_t i;
    if (strlens(str) > TO_UINT8_HEX_BUF_LEN) {
        return NULL;
    }
    memset(buffer_hex_to_uint8, 0, TO_UINT8_HEX_BUF_LEN);
    for (i = 0; i < strlens(str) / 2; i++) {
        c = 0;
        if (str[i * 2] >= '0' && str[i * 2] <= '9') {
            c += (str[i * 2] - '0') << 4;
        }
        if (str[i * 2] >= 'a' && str[i * 2] <= 'f') {
            c += (10 + str[i * 2] - 'a') << 4;
        }
        if (str[i * 2] >= 'A' && str[i * 2] <= 'F') {
            c += (10 + str[i * 2] - 'A') << 4;
        }
        if (str[i * 2 + 1] >= '0' && str[i * 2 + 1] <= '9') {
            c += (str[i * 2 + 1] - '0');
        }
        if (str[i * 2 + 1] >= 'a' && str[i * 2 + 1] <= 'f') {
            c += (10 + str[i * 2 + 1] - 'a');
        }
        if (str[i * 2 + 1] >= 'A' && str[i * 2 + 1] <= 'F') {
            c += (10 + str[i * 2 + 1] - 'A');
        }
        buffer_hex_to_uint8[i] = c;
    }
    return buffer_hex_to_uint8;
}


void utils_bin_to_hex(const unsigned char* bin_in, size_t inlen, char* hex_out)
{
    static char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < inlen; i++) {
        hex_out[i * 2] = digits[(bin_in[i] >> 4) & 0xF];
        hex_out[i * 2 + 1] = digits[bin_in[i] & 0xF];
    }
    hex_out[inlen * 2] = '\0';
}


char* utils_uint8_to_hex(const uint8_t* bin, size_t l)
{
    static char digits[] = "0123456789abcdef";
    size_t i;
    if (l > (TO_UINT8_HEX_BUF_LEN / 2 - 1)) {
        return NULL;
    }
    memset(buffer_uint8_to_hex, 0, TO_UINT8_HEX_BUF_LEN);
    for (i = 0; i < l; i++) {
        buffer_uint8_to_hex[i * 2] = digits[(bin[i] >> 4) & 0xF];
        buffer_uint8_to_hex[i * 2 + 1] = digits[bin[i] & 0xF];
    }
    buffer_uint8_to_hex[l * 2] = '\0';
    return buffer_uint8_to_hex;
}

void utils_reverse_hex(char* h, int len)
{
    char* copy;
    int i;

    /* hex strings consist of digit pairs */
    if (!h || len <= 0 || len % 2 != 0)
        return;

    copy = btc_malloc(len);
    if (!copy)
        return;
    memcpy(copy, h, len);
    for (i = 0; i < len; i += 2) {
        h[i] = copy[len - i - 2];
        h[i + 1] = copy[len - i - 1];
    }
    btc_mem_zero(copy, len);
    btc_free(copy);
}

const signed char p_util_hexdigit[256] =
    {
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, -1, -1, -1, -1, -1, -1,
        -1, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
};

signed char utils_hex_digit(char c)
{
    return p_util_hexdigit[(unsigned char)c];
}

void utils_uint256_sethex(char* psz, uint8_t* out)
{
    memset(out, 0, sizeof(uint256));

    // skip leading spaces
    while (isspace((unsigned char)*psz))
        psz++;

    // skip 0x
    if (psz[0] == '0' && tolower((unsigned char)psz[1]) == 'x')
        psz += 2;

    // hex string to uint
    size_t digits = 0;
    while (utils_hex_digit(psz[digits]) != -1)
        digits++;

    // the last digit is the least significant one
    size_t i;
    for (i = 0; i < digits && i < sizeof(uint256) * 2; i++) {
        uint8_t digit = (uint8_t)utils_hex_digit(psz[digits - 1 - i]);
        out[i / 2] |= (i % 2) ? digit << 4 : digit;
    }
}

void* safe_malloc(size_t size)
{
    void* result;

    if ((result = malloc(size ? size : 1))) { /* assignment intentional */
        return (result);
    } else {
        fprintf(stderr, "memory overflow: malloc failed in safe_malloc. Exiting Program.\n");
        exit(-1);
        return (0);
    }
}

void btc_cheap_random_bytes(uint8_t* buf, uint32_t len)
{
    /* nonces must not be predictable, but they are not worth failing for */
    if (!btc_random_bytes(buf, len, 0))
        memset(buf, 0, len);
}

void btc_get_default_datadir(cstring *path_out)
{
    // Windows < Vista: C:\Documents and Settings\Username\Application Data\Bitcoin
    // Windows >= Vista: C:\Users\Username\AppData\Roaming\Bitcoin
    // Mac: ~/Library/Application Support/Bitcoin
    // Unix: ~/.bitcoin
#ifdef WIN32
    // Windows
    char* homedrive = getenv("HOMEDRIVE");
    char* homepath = getenv("HOMEPATH");
    if (homedrive)
        cstr_append_buf(path_out, homedrive, strlen(homedrive));
    if (homepath)
        cstr_append_buf(path_out, homepath, strlen(homepath));
#else
    char* home = getenv("HOME");
    if (home == NULL || strlen(home) == 0)
        cstr_append_c(path_out, '/');
    else
        cstr_append_buf(path_out, home, strlen(home));
#ifdef __APPLE__
    // Mac
    char *osx_home = "/Library/Application Support/Bitcoin";
    cstr_append_buf(path_out, osx_home, strlen(osx_home));
#else
    // Unix
    char *posix_home = "/.bitcoin";
    cstr_append_buf(path_out, posix_home, strlen(posix_home));
#endif
#endif
}

void btc_file_commit(FILE *file)
{
    if (!file)
        return;
    fflush(file); // harmless if redundantly called
#ifdef WIN32
    HANDLE hFile = (HANDLE)_get_osfhandle(_fileno(file));
    FlushFileBuffers(hFile);
#else
    #if defined(__linux__) || defined(__NetBSD__)
    fdatasync(fileno(file));
    #elif defined(__APPLE__) && defined(F_FULLFSYNC)
    fcntl(fileno(file), F_FULLFSYNC, 0);
    #else
    fsync(fileno(file));
    #endif
#endif
}

#ifndef _MSC_VER
/* always matches the root node, the first one tdelete looks at */
static int btree_match_any(const void* a, const void* b)
{
    (void)a;
    (void)b;
    return 0;
}

void btc_btree_tdestroy(void *root, void (*freekey)(void *))
{
    /* POSIX only guarantees that a node starts with the key pointer, the rest
       of the node (and its allocator) is private to the C library. So let the
       library remove the nodes, always the root, until the tree is empty. */
    while (root) {
        void* key = *(void**)root;
        tdelete(key, &root, btree_match_any);
        if (freekey)
            freekey(key);
    }
}
#endif
