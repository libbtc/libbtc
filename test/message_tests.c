/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* test/regtest_message.py compares these functions with a node of Bitcoin Core */

#include <btc/address.h>
#include <btc/ecc.h>
#include <btc/hash.h>
#include <btc/message.h>
#include <btc/random.h>
#include <btc/serialize.h>

#include "utest.h"

/* not constants, because the address of a variable in a DLL is only known when the program starts */
#define mainnet (&btc_chainparams_main)
#define testnet (&btc_chainparams_test)

/* message_sign in util_tests.cpp of Bitcoin Core */
static const char* core_key = "d97f5108f11cda6eeebaaa420fef0726b1f898060b98489fa3098463c0032866";
static const char* core_address = "15CRxFdyRpGZLW9w8HnHvVduizdL5jKNbs";
static const char* core_message = "Trust no one";
static const char* core_signature = "IPojfrX2dfPnH26UegfbGQQLrdK844DlHq5157/P6h57WyuS/Qsl+h/WSVGDF4MUi4rWSswW38oimDYfNNUBUOk=";

static bool verify(const char* address, const char* signature, const char* message)
{
    return btc_message_verify(address, mainnet, signature, message, strlen(message));
}

static btc_key key_from_hex(const char* hex)
{
    btc_key key;
    memcpy(key.privkey, u_hex_to_uint8(hex), sizeof(key.privkey));
    return key;
}

static const char base64_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* Base64 for every length, three bytes at a time. The library only has one for 65 bytes */
static void to_base64(const uint8_t* data, size_t len, char* out)
{
    for (size_t i = 0; i < len; i += 3) {
        const uint32_t v = (uint32_t)data[i] << 16 | (i + 1 < len ? (uint32_t)data[i + 1] << 8 : 0) | (i + 2 < len ? data[i + 2] : 0);
        *out++ = base64_chars[v >> 18];
        *out++ = base64_chars[(v >> 12) & 63];
        *out++ = i + 1 < len ? base64_chars[(v >> 6) & 63] : '=';
        *out++ = i + 2 < len ? base64_chars[v & 63] : '=';
    }
    *out = 0;
}

static void from_base64(const char* text, uint8_t* out65)
{
    uint8_t data[66];
    for (size_t i = 0; i < 22; i++) {
        uint32_t v = 0;
        for (size_t j = 0; j < 4; j++) {
            const char c = text[4 * i + j];
            v = v << 6 | (c == '=' ? 0 : (uint32_t)(strchr(base64_chars, c) - base64_chars));
        }
        data[3 * i] = (uint8_t)(v >> 16);
        data[3 * i + 1] = (uint8_t)(v >> 8);
        data[3 * i + 2] = (uint8_t)v;
    }
    memcpy(out65, data, 65);
}

void test_message_core_vectors(void)
{
    char signature[BTC_MESSAGE_SIGNATURE_SIZE], address[BTC_ADDRESS_MAX_SIZE];
    btc_key key = key_from_hex(core_key);
    btc_pubkey pubkey;
    u_assert_int_eq(btc_message_sign(&key, core_message, strlen(core_message), signature, sizeof(signature)), BTC_OK);
    u_assert_str_eq(signature, core_signature);
    u_assert_int_eq(btc_pubkey_from_key(&key, &pubkey), true);
    u_assert_int_eq(btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2PKH, mainnet, address, sizeof(address)), BTC_OK);
    u_assert_str_eq(address, core_address);

    /* message_verify in the same file */
    u_assert_int_eq(verify("invalid address", "signature should be irrelevant", "message too"), false);
    u_assert_int_eq(verify("3B5fQsEXEaV8v6U3ejYc8XaKXAkyQj2MjV", "signature should be irrelevant", "message too"), false);
    u_assert_int_eq(verify("1KqbBpLy5FARmTPD4VZnDDpYjkUvkr82Pm", "invalid signature, not in base64 encoding", "message should be irrelevant"), false);
    u_assert_int_eq(verify("1KqbBpLy5FARmTPD4VZnDDpYjkUvkr82Pm", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "message should be irrelevant"), false);
    u_assert_int_eq(verify(core_address, core_signature, "I never signed this"), false);
    u_assert_int_eq(verify(core_address, core_signature, core_message), true);
    u_assert_int_eq(verify("11canuhp9X2NocwCq7xNrQYTmUgZAnLK3", "IIcaIENoYW5jZWxsb3Igb24gYnJpbmsgb2Ygc2Vjb25kIGJhaWxvdXQgZm9yIGJhbmtzIAaHRtbCeDZINyavx14=", "Trust me"), true);

    /* rpc_signmessagewithprivkey.py */
    static const char* message = "This is just a test message";
    u_assert_int_eq(btc_privkey_decode_wif("cUeKHd5orzT3mz8P9pxyREHfsWtVfgsfDjiZZBcjUBAaGk1BTj7N", testnet, &key), true);
    u_assert_int_eq(btc_message_sign(&key, message, strlen(message), signature, sizeof(signature)), BTC_OK);
    u_assert_str_eq(signature, "INbVnW4e6PeRmsv2Qgu8NuopvrVjkcxob+sX8OcZG0SALhWybUjzMLPdAsXI46YZGb0KQTRii+wWIQzRpG/U+S0=");
    u_assert_int_eq(btc_message_verify("mpLQjfK79b7CCV4VMJWEWAj5Mpx8Up5zxB", testnet, signature, message, strlen(message)), true);
    u_assert_int_eq(btc_message_verify("mpLQjfK79b7CCV4VMJWEWAj5Mpx8Up5zxB", mainnet, signature, message, strlen(message)), false);
}

void test_message_hash(void)
{
    /* the lengths around those where the encoding of the length changes */
    static const size_t lengths[] = {0, 1, 3, 252, 253, 254, 65535, 65536, 100000};
    uint256 hash, expected;
    char* message = btc_malloc(100000);
    for (size_t i = 0; i < 100000; i++)
        message[i] = (char)(i * 7); /* also zeros */

    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        cstring* text = cstr_new_buf(message, lengths[i]);
        cstring* data = cstr_new_sz(0);
        ser_str(data, "Bitcoin Signed Message:\n", 100);
        ser_varstr(data, text);
        btc_hash((const uint8_t*)data->str, data->len, expected);
        cstr_free(text, true);
        cstr_free(data, true);
        btc_message_hash(message, lengths[i], hash);
        u_assert_mem_eq(hash, expected, sizeof(hash));
    }

    /* message_hash in util_tests.cpp of Bitcoin Core */
    static const char prefixed[] = "\x18"
                                   "Bitcoin Signed Message:\n"
                                   "\x03"
                                   "...";
    btc_hash((const uint8_t*)prefixed, sizeof(prefixed) - 1, expected);
    btc_message_hash("...", 3, hash);
    u_assert_mem_eq(hash, expected, sizeof(hash));
    btc_free(message);
}

/* signing doesn't depend on the format of the public key, only the header does */
void test_message_header(void)
{
    static const char* message = "header";
    static const char* compressed = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
    static const char* uncompressed = "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm";
    const btc_key key = key_from_hex("0000000000000000000000000000000000000000000000000000000000000001");
    char signature[BTC_MESSAGE_SIGNATURE_SIZE], changed[BTC_MESSAGE_SIGNATURE_SIZE];
    uint8_t data[65];

    u_assert_int_eq(btc_message_sign(&key, message, strlen(message), signature, sizeof(signature)), BTC_OK);
    u_assert_int_eq(strlen(signature), 88);
    u_assert_int_eq(verify(compressed, signature, message), true);
    u_assert_int_eq(verify(uncompressed, signature, message), false);
    from_base64(signature, data);
    to_base64(data, sizeof(data), changed);
    u_assert_str_eq(changed, signature);
    const int header = data[0];
    u_assert_int_eq(header == 31 || header == 32, true);

    data[0] = (uint8_t)(header - 4);
    to_base64(data, sizeof(data), changed);
    u_assert_int_eq(verify(uncompressed, changed, message), true);
    u_assert_int_eq(verify(compressed, changed, message), false);
    u_assert_int_eq(verify(uncompressed, changed, "Header"), false);

    /* like Bitcoin Core, which only looks at three bits */
    for (int i = 0; i < 256; i++) {
        data[0] = (uint8_t)i;
        to_base64(data, sizeof(data), changed);
        u_assert_int_eq(verify(compressed, changed, message), i % 8 == header % 8);
        u_assert_int_eq(verify(uncompressed, changed, message), i % 8 == (header - 4) % 8);
    }
}

void test_message_malformed(void)
{
    char text[128];
    uint8_t data[66];
    static const char others[] = {'A', 'B', '/', '+', '=', '-', '_', ' ', '\n', '\t', '\x7f', '\x80', '\xff', '!'};

    /* Each character counts. The first one only has bits of the header, see test_message_header */
    for (size_t i = 0; i < 88; i++) {
        for (size_t j = 0; j < sizeof(others); j++) {
            strcpy(text, core_signature);
            if (text[i] == others[j] || (i == 0 && j < 4))
                continue;
            text[i] = others[j];
            u_assert_int_eq(verify(core_address, text, core_message), false);
        }
    }

    /* the last character has two bits that belong to nothing */
    strcpy(text, core_signature);
    const char* last = strchr(base64_chars, text[86]);
    for (int i = 1; i < 4; i++) {
        text[86] = last[i];
        u_assert_int_eq(verify(core_address, text, core_message), false);
    }

    /* every shorter length */
    for (size_t i = 0; i < 88; i++) {
        strcpy(text, core_signature);
        text[i] = 0;
        u_assert_int_eq(verify(core_address, text, core_message), false);
    }
    static const char* const formats[] = {" %s", "%s ", "%s\n", "%s=", "%s====", "%sAAAA", "=%s", "AAAA%s"};
    for (size_t i = 0; i < sizeof(formats) / sizeof(formats[0]); i++) {
        const char* pos = strstr(formats[i], "%s");
        snprintf(text, sizeof(text), "%.*s%s%s", (int)(pos - formats[i]), formats[i], core_signature, pos + 2);
        u_assert_int_eq(verify(core_address, text, core_message), false);
    }

    /* valid Base64 with 64 and 66 bytes. The second one also has 88 characters */
    from_base64(core_signature, data);
    data[65] = 0;
    to_base64(data, 64, text);
    u_assert_int_eq(verify(core_address, text, core_message), false);
    to_base64(data, 66, text);
    u_assert_int_eq(strlen(text), 88);
    u_assert_int_eq(verify(core_address, text, core_message), false);
}

void test_message_invalid_values(void)
{
    static const char* order = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
    uint8_t good[65], data[65], n[32];
    char text[BTC_MESSAGE_SIGNATURE_SIZE];
    from_base64(core_signature, good);
    memcpy(n, u_hex_to_uint8(order), sizeof(n));

    /* R and S have to be larger than 0 and less than the order */
    for (int i = 0; i < 2; i++) {
        for (int j = 0; j < 3; j++) {
            memcpy(data, good, sizeof(data));
            if (j == 0)
                memset(data + 1 + 32 * i, 0, 32);
            else if (j == 1)
                memcpy(data + 1 + 32 * i, n, 32);
            else
                memset(data + 1 + 32 * i, 0xff, 32);
            to_base64(data, sizeof(data), text);
            u_assert_int_eq(verify(core_address, text, core_message), false);
        }
    }

    /* The other possible S (order - S) with the other recovery ID leads to the same key. Transactions don't
       allow it, but Bitcoin Core accepts it here */
    memcpy(data, good, sizeof(data));
    int borrow = 0;
    for (int i = 31; i >= 0; i--) {
        const int diff = n[i] - good[33 + i] - borrow;
        borrow = diff < 0;
        data[33 + i] = (uint8_t)diff;
    }
    to_base64(data, sizeof(data), text);
    u_assert_int_eq(verify(core_address, text, core_message), false);
    data[0] = (uint8_t)(((good[0] - 27) ^ 1) + 27);
    to_base64(data, sizeof(data), text);
    u_assert_int_eq(verify(core_address, text, core_message), true);
}

void test_message_random(void)
{
    btc_key key, other;
    btc_pubkey pubkey;
    char address[BTC_ADDRESS_MAX_SIZE], other_address[BTC_ADDRESS_MAX_SIZE], signature[BTC_MESSAGE_SIGNATURE_SIZE], message[300];
    for (size_t len = 0; len < sizeof(message); len += 1 + len / 8) {
        u_assert_int_eq(btc_privkey_gen(&key) && btc_privkey_gen(&other), true);
        u_assert_int_eq(btc_random_bytes((uint8_t*)message, sizeof(message), 0), true);
        u_assert_int_eq(btc_message_sign(&key, message, len, signature, sizeof(signature)), BTC_OK);

        /* only P2PKH, although the other addresses belong to the same key */
        u_assert_int_eq(btc_pubkey_from_key(&key, &pubkey), true);
        for (int type = BTC_ADDRESS_P2PKH; type <= BTC_ADDRESS_P2TR; type++) {
            u_assert_int_eq(btc_address_from_pubkey(&pubkey, (btc_address_type)type, mainnet, address, sizeof(address)), BTC_OK);
            u_assert_int_eq(btc_message_verify(address, mainnet, signature, message, len), type == BTC_ADDRESS_P2PKH);
        }
        /* the network isn't a part of the signature, but the address has to fit */
        u_assert_int_eq(btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2PKH, testnet, address, sizeof(address)), BTC_OK);
        u_assert_int_eq(btc_message_verify(address, testnet, signature, message, len), true);
        u_assert_int_eq(btc_message_verify(address, mainnet, signature, message, len), false);

        u_assert_int_eq(btc_pubkey_from_key(&other, &pubkey), true);
        u_assert_int_eq(btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2PKH, testnet, other_address, sizeof(other_address)), BTC_OK);
        u_assert_int_eq(btc_message_verify(other_address, testnet, signature, message, len), false);

        /* another length, and another bit */
        u_assert_int_eq(btc_message_verify(address, testnet, signature, message, len + 1), false);
        if (len > 0) {
            u_assert_int_eq(btc_message_verify(address, testnet, signature, message, len - 1), false);
            message[len / 2] ^= 0x10;
            u_assert_int_eq(btc_message_verify(address, testnet, signature, message, len), false);
        }
    }
}

void test_message_arguments(void)
{
    char signature[BTC_MESSAGE_SIGNATURE_SIZE + 1];
    const btc_key key = key_from_hex(core_key);
    btc_key invalid;
    const size_t len = strlen(core_message);

#define CHECK_REFUSED(CALL, ERROR)                              \
    do {                                                        \
        memset(signature, 'x', sizeof(signature));              \
        u_assert_int_eq(CALL, ERROR);                           \
        u_assert_int_eq(signature[0], 0);                       \
        u_assert_int_eq(signature[1], 'x');                     \
        u_assert_int_eq(signature[sizeof(signature) - 1], 'x'); \
    } while (0)

    CHECK_REFUSED(btc_message_sign(NULL, core_message, len, signature, 89), BTC_ERR_INVALID_ARGUMENT);
    CHECK_REFUSED(btc_message_sign(&key, NULL, 0, signature, 89), BTC_ERR_INVALID_ARGUMENT);
    CHECK_REFUSED(btc_message_sign(&key, core_message, len, signature, 88), BTC_ERR_BUFFER_TOO_SMALL);
    CHECK_REFUSED(btc_message_sign(&key, core_message, len, signature, 1), BTC_ERR_BUFFER_TOO_SMALL);
    btc_privkey_init(&invalid);
    CHECK_REFUSED(btc_message_sign(&invalid, core_message, len, signature, 89), BTC_ERR_INVALID_KEY);
    memset(invalid.privkey, 0xff, sizeof(invalid.privkey));
    CHECK_REFUSED(btc_message_sign(&invalid, core_message, len, signature, 89), BTC_ERR_INVALID_KEY);
    u_assert_int_eq(btc_message_sign(&key, core_message, len, NULL, 89), BTC_ERR_INVALID_ARGUMENT);
    signature[0] = 'x';
    u_assert_int_eq(btc_message_sign(&key, core_message, len, signature, 0), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(signature[0], 'x');

    /* the smallest buffer, nothing is written behind it */
    signature[89] = 'x';
    u_assert_int_eq(btc_message_sign(&key, core_message, len, signature, 89), BTC_OK);
    u_assert_str_eq(signature, core_signature); /* would be longer without a NUL */
    u_assert_int_eq(signature[89], 'x');

    u_assert_int_eq(btc_message_verify(NULL, mainnet, core_signature, core_message, len), false);
    u_assert_int_eq(btc_message_verify(core_address, NULL, core_signature, core_message, len), false);
    u_assert_int_eq(btc_message_verify(core_address, mainnet, NULL, core_message, len), false);
    u_assert_int_eq(btc_message_verify(core_address, mainnet, core_signature, NULL, 0), false);
    u_assert_int_eq(btc_message_verify("", mainnet, core_signature, core_message, len), false);
    u_assert_int_eq(btc_message_verify(core_address, mainnet, "", core_message, len), false);

    /* without btc_ecc_start */
    signature[0] = 'x';
    btc_ecc_stop();
    const btc_error error = btc_message_sign(&key, core_message, len, signature, 89);
    const bool valid = verify(core_address, core_signature, core_message);
    const bool started = btc_ecc_start();
    u_assert_int_eq(started, true);
    u_assert_int_eq(error, BTC_ERR_SIGNING_FAILED);
    u_assert_str_eq(signature, "");
    u_assert_int_eq(valid, false);
    u_assert_int_eq(verify(core_address, core_signature, core_message), true);
}
