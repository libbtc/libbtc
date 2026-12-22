/*

 The MIT License (MIT)

 Copyright (c) 2021 libbtc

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

#include <btc/base58.h>

#include <string.h>

#include <btc/chainparams.h>
#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/segwit_addr.h>

/* All alphanumeric characters except for "0", "I", "O", and "l" */
static const char b58digits[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

static const int8_t b58digits_map[128] = {
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, -1, -1, -1, -1, -1, -1,
    -1, 9, 10, 11, 12, 13, 14, 15, 16, -1, 17, 18, 19, 20, 21, -1,
    22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, -1, -1, -1, -1, -1,
    -1, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, -1, 44, 45, 46,
    47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, -1, -1, -1, -1, -1,
};

/* 5 base58 digits fit into 32 bits */
#define B58_LIMB_DIGITS 5
#define B58_LIMB_BASE 656356768UL /* 58^5 */

#define B58_CHECKSUM_LEN 4
#define B58CHECK_MAX_DATA 128

int btc_base58_decode(void* bin, size_t* binszp, const char* b58)
{
    const size_t binsz = *binszp;
    const size_t zeros = strspn(b58, "1");
    unsigned char* dst = bin;
    uint32_t* limbs; /* the number in base 2^32, least significant limb first */
    size_t limbcount, used = 0, len, i;
    int ret = false;

    /* every leading 1 is a zero byte */
    if (binsz == 0 || zeros > binsz)
        return false;

    limbcount = (binsz - 1) / sizeof(*limbs) + 1;
    limbs = btc_calloc(limbcount, sizeof(*limbs));
    if (!limbs)
        return false;

    for (b58 += zeros; *b58; b58++) {
        const unsigned char c = (unsigned char)*b58;
        uint32_t carry;
        if (c >= sizeof(b58digits_map) || b58digits_map[c] < 0)
            goto out; /* not a base58 digit */
        carry = (uint32_t)b58digits_map[c];
        for (i = 0; i < used; i++) {
            uint64_t t = (uint64_t)limbs[i] * 58 + carry;
            limbs[i] = (uint32_t)t;
            carry = (uint32_t)(t >> 32);
        }
        if (carry) {
            if (used == limbcount)
                goto out; /* too large */
            limbs[used++] = carry;
        }
    }

    /* the number of bytes without leading zeros */
    len = used * sizeof(*limbs);
    while (len > 0 && !((limbs[(len - 1) / 4] >> (8 * ((len - 1) % 4))) & 0xff))
        len--;
    if (len > binsz - zeros)
        goto out; /* too large */

    /* write it right-aligned, the bytes before it are zero */
    memset(dst, 0, binsz - len);
    for (i = 0; i < len; i++)
        dst[binsz - 1 - i] = (unsigned char)(limbs[i / 4] >> (8 * (i % 4)));
    *binszp = zeros + len;
    ret = true;

out:
    btc_mem_zero(limbs, limbcount * sizeof(*limbs));
    btc_free(limbs);
    return ret;
}

int btc_base58_encode(char* b58, size_t* b58sz, const void* data, size_t binsz)
{
    const uint8_t* bin = data;
    uint32_t* limbs; /* the number in base 58^5, least significant limb first */
    size_t limbcount, used = 0, zeros = 0, digits = 0, i;
    int ret = false;

    while (zeros < binsz && !bin[zeros])
        zeros++;

    /* a byte needs 0.273 limbs */
    limbcount = (binsz - zeros) / 3 + 1;
    limbs = btc_calloc(limbcount, sizeof(*limbs));
    if (!limbs)
        return false;

    /* read 4 bytes per step, the first step gets the odd bytes */
    for (i = zeros; i < binsz;) {
        const size_t n = (binsz - i) % 4 ? (binsz - i) % 4 : 4;
        const size_t end = i + n;
        uint32_t carry = 0;
        size_t j;
        for (; i < end; i++)
            carry = carry << 8 | bin[i];
        for (j = 0; j < used; j++) {
            uint64_t t = ((uint64_t)limbs[j] << (8 * n)) + carry;
            limbs[j] = (uint32_t)(t % B58_LIMB_BASE);
            carry = (uint32_t)(t / B58_LIMB_BASE);
        }
        for (; carry; carry /= B58_LIMB_BASE)
            limbs[used++] = (uint32_t)(carry % B58_LIMB_BASE);
    }

    /* the most significant limb is written without leading zeros */
    if (used > 0) {
        uint32_t top;
        digits = (used - 1) * B58_LIMB_DIGITS;
        for (top = limbs[used - 1]; top; top /= 58)
            digits++;
    }

    if (*b58sz > zeros + digits) {
        memset(b58, '1', zeros);
        for (i = 0; i < digits; i++) {
            uint32_t* limb = &limbs[i / B58_LIMB_DIGITS];
            b58[zeros + digits - 1 - i] = b58digits[*limb % 58];
            *limb /= 58;
        }
        b58[zeros + digits] = '\0';
        ret = true;
    }
    *b58sz = zeros + digits + 1;

    btc_mem_zero(limbs, limbcount * sizeof(*limbs));
    btc_free(limbs);
    return ret;
}

int btc_base58_encode_check(const uint8_t* data, int datalen, char* str, int strsize)
{
    uint8_t buf[B58CHECK_MAX_DATA + sizeof(uint256)];
    size_t res = (size_t)strsize;
    int ret;

    if (datalen < 0 || datalen > B58CHECK_MAX_DATA || strsize <= 0)
        return 0;

    if (datalen > 0)
        memcpy(buf, data, datalen);
    btc_hash(buf, datalen, buf + datalen);
    ret = btc_base58_encode(str, &res, buf, datalen + B58_CHECKSUM_LEN) ? (int)res : 0;
    btc_mem_zero(buf, sizeof(buf));
    return ret;
}

int btc_base58_decode_check(const char* str, uint8_t* data, size_t datalen)
{
    uint8_t buf[B58CHECK_MAX_DATA + B58_CHECKSUM_LEN];
    uint256 hash;
    size_t bufsize, len;
    int ret = 0;

    if (datalen > B58CHECK_MAX_DATA)
        datalen = B58CHECK_MAX_DATA;
    bufsize = len = datalen + B58_CHECKSUM_LEN;

    /* a checksum without data is refused */
    if (btc_base58_decode(buf, &len, str) && len > B58_CHECKSUM_LEN) {
        const uint8_t* payload = buf + bufsize - len; /* the result is right-aligned */
        const size_t payloadlen = len - B58_CHECKSUM_LEN;
        btc_hash(payload, payloadlen, hash);
        if (memcmp(payload + payloadlen, hash, B58_CHECKSUM_LEN) == 0) {
            memcpy(data, payload, payloadlen);
            ret = (int)len;
        }
        btc_mem_zero(hash, sizeof(hash));
    }
    btc_mem_zero(buf, sizeof(buf));
    return ret;
}

btc_bool btc_p2pkh_addr_from_hash160(const uint160 hashin, const btc_chainparams* chain, char *addrout, int len) {
    uint8_t hash160[sizeof(uint160)+1];
    hash160[0] = chain->b58prefix_pubkey_address;
    memcpy(hash160 + 1, hashin, sizeof(uint160));

    return (btc_base58_encode_check(hash160, sizeof(uint160)+1, addrout, len) > 0);
}

btc_bool btc_p2sh_addr_from_hash160(const uint160 hashin, const btc_chainparams* chain, char* addrout,
                                    int len)
{
    uint8_t hash160[sizeof(uint160) + 1];
    hash160[0] = chain->b58prefix_script_address;
    memcpy(hash160 + 1, hashin, sizeof(uint160));

    return (btc_base58_encode_check(hash160, sizeof(uint160) + 1, addrout, len) > 0);
}

btc_bool btc_p2wpkh_addr_from_hash160(const uint160 hashin, const btc_chainparams* chain, char *addrout) {
    return btc_segwit_addr_encode(addrout, chain->bech32_hrp, 0, hashin, sizeof(uint160));
}

btc_bool btc_p2tr_addr_from_output_key(const uint8_t* output_key, const btc_chainparams* chain, char *addrout) {
    return btc_segwit_addr_encode(addrout, chain->bech32_hrp, 1, output_key, 32);
}
