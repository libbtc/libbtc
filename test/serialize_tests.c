/**********************************************************************
 * Copyright (c) 2015 Jonas Schnelli                                  *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include <btc/cstr.h>
#include <btc/script.h>
#include <btc/serialize.h>
#include <btc/utils.h>

#include "../src/crypto_common.h"
#include "utest.h"

void test_serialize(void)
{
    cstring* s3 = cstr_new("foo");
    cstring* s2 = cstr_new_sz(200);
    struct const_buffer buf2;
    uint16_t num0;
    uint32_t num1;
    int32_t  num1a;
    uint64_t num2;
    int64_t  num2a;
    uint32_t num3;
    char strbuf[255];
    cstring* deser_test;
    struct const_buffer buf3;
    uint16_t u16;
    uint32_t u32;
    uint64_t u64;
    int32_t i32;
    uint256 hash = {0x00,0x01,0x02,0x03,0x00,0x01,0x02,0x03,0x00,0x01,0x02,0x03,0x00,0x01,0x02,0x03,0x00,0x01,0x02,0x03,0x00,0x01,0x02,0x03,0x00,0x01,0x02,0x03,0x00,0x01,0x02,0x03};
    uint256 hashc;

    ser_u16(s2, 0xAAFF);
    ser_u32(s2, 0xFFFFFFFF);
    ser_s32(s2, 0xFFFFFFFF);
    ser_u64(s2, 0x99FF99FFDDBBAAFF);
    ser_s64(s2, 0x99FF99FFDDBBAAFF);
    ser_varlen(s2, 10);
    ser_varlen(s2, 1000);
    ser_varlen(s2, 10000000);
    ser_str(s2, "test", 4);
    ser_varstr(s2, s3);
    ser_u256(s2, hash);
    cstr_free(s3, true);

    buf2.p = s2->str; buf2.len = s2->len;
    deser_u16(&num0, &buf2);
    assert(num0 == 43775); /* 0xAAFF */
    deser_u32(&num1, &buf2);
    assert(num1 == 4294967295); /* 0xFFFFFFFF */
    deser_s32(&num1a, &buf2);
    assert(num1a == -1); /* 0xFFFFFFFF signed */

    deser_u64(&num2, &buf2);
    assert(num2 == 0x99FF99FFDDBBAAFF); /* 0x99FF99FFDDBBAAFF */
    deser_s64(&num2a, &buf2);
    assert(num2a == (int64_t)0x99FF99FFDDBBAAFF); /* 0x99FF99FFDDBBAAFF */

    deser_varlen(&num3, &buf2);
    assert(num3 == 10);
    deser_varlen(&num3, &buf2);
    assert(num3 == 1000);
    deser_varlen(&num3, &buf2);
    assert(num3 == 10000000);

    deser_str(strbuf, &buf2, 255);
    assert(strncmp(strbuf, "test", 4) == 0);
    deser_test = NULL;
    deser_varstr(&deser_test, &buf2);
    assert(strncmp(deser_test->str, "foo", 3) == 0);

    deser_u256(hashc, &buf2);
    assert(memcmp(hash, hashc, 32) == 0);
    cstr_free(deser_test, true);

    cstr_free(s2, true);

    buf3.p = NULL, buf3.len = 0;

    assert(deser_u16(&u16, &buf3) == false);
    assert(deser_u32(&u32, &buf3) == false);
    assert(deser_u64(&u64, &buf3) == false);
    assert(deser_s32(&i32, &buf3) == false);
}

/* Compares with fixed bytes. Writing and reading a value again would also succeed
   if both used the byte order of the CPU. */
void test_byte_order(void)
{
    static const unsigned char bytes[9] = {0xff, 0x81, 0x92, 0xa3, 0xb4, 0xc5, 0xd6, 0xe7, 0xf8};
    unsigned char out[10];

    /* p + 1: works for addresses that are not aligned */
    u_assert_int_eq(read_le16(bytes + 1), 0x9281);
    u_assert_int_eq(read_le32(bytes + 1) == 0xb4a39281, 1);
    u_assert_int_eq(read_be32(bytes + 1) == 0x8192a3b4, 1);
    u_assert_int_eq(read_le64(bytes + 1) == 0xf8e7d6c5b4a39281, 1);
    u_assert_int_eq(read_be64(bytes + 1) == 0x8192a3b4c5d6e7f8, 1);

    /* and never writes more bytes than the number has */
#define CHECK_WRITE(FUNCTION, VALUE, SIZE)              \
    do {                                                \
        memset(out, 0xee, sizeof(out));                 \
        FUNCTION(out + 1, VALUE);                       \
        u_assert_mem_eq(out + 1, bytes + 1, SIZE);      \
        u_assert_int_eq(out[0], 0xee);                  \
        u_assert_int_eq(out[1 + SIZE], 0xee);           \
    } while (0)
    CHECK_WRITE(write_le16, 0x9281, 2);
    CHECK_WRITE(write_le32, 0xb4a39281, 4);
    CHECK_WRITE(write_be32, 0x8192a3b4, 4);
    CHECK_WRITE(write_le64, 0xf8e7d6c5b4a39281, 8);
    CHECK_WRITE(write_be64, 0x8192a3b4c5d6e7f8, 8);
#undef CHECK_WRITE
}

void test_serialize_byte_order(void)
{
    /* everything is little endian on the wire, see the P2P documentation of Bitcoin */
    static const uint8_t expected[] = {
        0x02, 0x01,                                     /* u16 */
        0x04, 0x03, 0x02, 0x81,                         /* u32 */
        0xfe, 0xff, 0xff, 0xff,                         /* s32 */
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x81, /* u64 */
        0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, /* s64 */
        0xfc,                                           /* varlen: 252, 253, 0x1234, 0x12345 */
        0xfd, 0xfd, 0x00,
        0xfd, 0x34, 0x12,
        0xfe, 0x45, 0x23, 0x01, 0x00};
    cstring* s = cstr_new_sz(64);
    ser_u16(s, 0x0102);
    ser_u32(s, 0x81020304);
    ser_s32(s, -2);
    ser_u64(s, 0x8102030405060708);
    ser_s64(s, -2);
    ser_varlen(s, 252);
    ser_varlen(s, 253);
    ser_varlen(s, 0x1234);
    ser_varlen(s, 0x12345);
    u_assert_int_eq(s->len, sizeof(expected));
    u_assert_mem_eq(s->str, expected, sizeof(expected));
    cstr_free(s, true);

    uint16_t u16;
    uint32_t u32;
    int32_t s32;
    uint64_t u64;
    int64_t s64;
    struct const_buffer buf = {expected, sizeof(expected)};
    u_assert_int_eq(deser_u16(&u16, &buf) && u16 == 0x0102, 1);
    u_assert_int_eq(deser_u32(&u32, &buf) && u32 == 0x81020304, 1);
    u_assert_int_eq(deser_s32(&s32, &buf) && s32 == -2, 1);
    u_assert_int_eq(deser_u64(&u64, &buf) && u64 == 0x8102030405060708, 1);
    u_assert_int_eq(deser_s64(&s64, &buf) && s64 == -2, 1);
    u_assert_int_eq(deser_varlen(&u32, &buf) && u32 == 252, 1);
    u_assert_int_eq(deser_varlen(&u32, &buf) && u32 == 253, 1);
    u_assert_int_eq(deser_varlen(&u32, &buf) && u32 == 0x1234, 1);
    u_assert_int_eq(deser_varlen(&u32, &buf) && u32 == 0x12345, 1);
    u_assert_int_eq(buf.len, 0);

    /* a buffer that is too short changes neither the value nor the position */
    buf.p = expected;
    buf.len = 1;
    u_assert_int_eq(deser_u16(&u16, &buf), false);
    u_assert_int_eq(u16, 0x0102);
    u_assert_int_eq(buf.len, 1);
}

/* the length in front of the data in a script is little endian too */
void test_pushdata_byte_order(void)
{
    static const struct {
        size_t len;
        uint8_t prefix[5];
        size_t prefix_len;
    } pushes[] = {
        {75, {75}, 1},
        {76, {OP_PUSHDATA1, 76}, 2},
        {0x0102, {OP_PUSHDATA2, 0x02, 0x01}, 3},
        {0x010203, {OP_PUSHDATA4, 0x03, 0x02, 0x01, 0x00}, 5},
    };
    for (size_t i = 0; i < sizeof(pushes) / sizeof(pushes[0]); i++) {
        uint8_t* data = calloc(1, pushes[i].len);
        cstring* script = cstr_new_sz(16);
        btc_script_append_pushdata(script, data, pushes[i].len);
        const int prefix_ok = script->len == pushes[i].prefix_len + pushes[i].len &&
                              !memcmp(script->str, pushes[i].prefix, pushes[i].prefix_len);

        /* reading it again gives the same length */
        vector* ops = vector_new(1, btc_script_op_free_cb);
        const int parsed_ok = btc_script_get_ops(script, ops) && ops->len == 1 &&
                              ((btc_script_op*)vector_idx(ops, 0))->datalen == pushes[i].len;
        vector_free(ops, true);
        cstr_free(script, true);
        free(data);
        u_assert_int_eq(prefix_ok, 1);
        u_assert_int_eq(parsed_ok, 1);
    }
}

/* ser_str writes the string up to its end, but at most maxlen characters */
void test_serialize_str(void)
{
    static const struct {
        const char* str;
        size_t maxlen;
        const char* expected;
        size_t expected_len;
    } strings[] = {
        {"abc", 100, "\x03" "abc", 4},
        {"abc", 3, "\x03" "abc", 4},
        {"abc", 2, "\x02" "ab", 3},
        {"abc", 0, "\x00", 1},
        {"", 100, "\x00", 1},
    };
    for (size_t i = 0; i < sizeof(strings) / sizeof(strings[0]); i++) {
        cstring* s = cstr_new_sz(8);
        ser_str(s, strings[i].str, strings[i].maxlen);
        const int ok = s->len == strings[i].expected_len && !memcmp(s->str, strings[i].expected, s->len);
        cstr_free(s, true);
        u_assert_int_eq(ok, 1);
    }

    /* never reads behind maxlen, not even if there is no end */
    char* no_end = malloc(3);
    memset(no_end, 'x', 3);
    cstring* s = cstr_new_sz(8);
    ser_str(s, no_end, 3);
    free(no_end);
    const int ok = s->len == 4 && !memcmp(s->str, "\x03" "xxx", 4);
    cstr_free(s, true);
    u_assert_int_eq(ok, 1);
}
