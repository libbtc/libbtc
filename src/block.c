/*

 The MIT License (MIT)

 Copyright (c) 2016 Thomas Kerin
 Copyright (c) 2016 libbtc developers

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

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <btc/block.h>
#include <btc/hash.h>

#include <btc/serialize.h>
#include <btc/utils.h>

#include "crypto_common.h"

btc_block_header* btc_block_header_new(void)
{
    btc_block_header* header;
    header = btc_calloc(1, sizeof(*header));

    return header;
}

void btc_block_header_free(btc_block_header* header)
{
    if (!header)
        return;

    header->version = 1;
    memset(&header->prev_block, 0, BTC_HASH_LENGTH);
    memset(&header->merkle_root, 0, BTC_HASH_LENGTH);
    header->bits = 0;
    header->timestamp = 0;
    header->nonce = 0;
    btc_free(header);
}

int btc_block_header_deserialize(btc_block_header* header, struct const_buffer* buf)
{
    if (!deser_s32(&header->version, buf))
        return false;
    if (!deser_u256(header->prev_block, buf))
        return false;
    if (!deser_u256(header->merkle_root, buf))
        return false;
    if (!deser_u32(&header->timestamp, buf))
        return false;
    if (!deser_u32(&header->bits, buf))
        return false;
    if (!deser_u32(&header->nonce, buf))
        return false;

    return true;
}

#define HEADER_SIZE 80

static void write_header(const btc_block_header* header, uint8_t* out)
{
    write_le32(out, (uint32_t)header->version);
    memcpy(out + 4, header->prev_block, BTC_HASH_LENGTH);
    memcpy(out + 36, header->merkle_root, BTC_HASH_LENGTH);
    write_le32(out + 68, header->timestamp);
    write_le32(out + 72, header->bits);
    write_le32(out + 76, header->nonce);
}

void btc_block_header_serialize(cstring* s, const btc_block_header* header)
{
    uint8_t data[HEADER_SIZE];
    write_header(header, data);
    ser_bytes(s, data, sizeof(data));
}

void btc_block_header_copy(btc_block_header* dest, const btc_block_header* src)
{
    dest->version = src->version;
    memcpy(&dest->prev_block, &src->prev_block, sizeof(src->prev_block));
    memcpy(&dest->merkle_root, &src->merkle_root, sizeof(src->merkle_root));
    dest->timestamp = src->timestamp;
    dest->bits = src->bits;
    dest->nonce = src->nonce;
}

bool btc_block_header_hash(const btc_block_header* header, uint256 hash)
{
    uint8_t data[HEADER_SIZE];
    write_header(header, data);
    btc_hash(data, sizeof(data), hash);
    return true;
}
