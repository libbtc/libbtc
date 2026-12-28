/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/bip39.h>

#include <string.h>

#include <btc/memory.h>
#include <btc/pbkdf2.h>
#include <btc/random.h>
#include <btc/sha2.h>

#include "bip39_words.h"

/* Each word has 11 bits. For each 3 words there is one bit of the checksum, and there are 32 bits of entropy */
#define BITS_PER_WORD 11
#define MIN_WORDS 12
#define MAX_WORDS 24
#define MAX_WORD_LENGTH 8

#define SEED_ITERATIONS 2048

/* The two functions that search the list always read all of it, so the time and the cache tell less about the words.
   word is filled up with zeros. Returns -1 if it isn't in the list */
static int find_word(const char word[MAX_WORD_LENGTH + 1])
{
    uint32_t found = 0; /* the index + 1 */
    uint32_t number = 0;
    for (size_t row = 0; row < BIP39_ROWS; row++) {
        const char* entry = bip39_words[row];
        for (size_t i = 0; i < BIP39_WORDS_PER_ROW; i++) {
            unsigned int difference = 0;
            size_t len = 0;
            do {
                difference |= (unsigned int)(entry[len] ^ word[len]);
            } while (entry[len++]);
            number++;
            found |= number & (0 - (uint32_t)(difference == 0));
            entry += len;
        }
    }
    return (int)found - 1;
}

static void get_word(uint32_t index, char word_out[MAX_WORD_LENGTH + 1])
{
    uint32_t number = 0;
    memset(word_out, 0, MAX_WORD_LENGTH + 1);
    for (size_t row = 0; row < BIP39_ROWS; row++) {
        const char* entry = bip39_words[row];
        for (size_t i = 0; i < BIP39_WORDS_PER_ROW; i++) {
            const uint32_t mask = 0 - (uint32_t)(number++ == index);
            size_t len = 0;
            do {
                word_out[len] = (char)(word_out[len] | (entry[len] & mask));
            } while (entry[len++]);
            entry += len;
        }
    }
}

static bool is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/* Copies the next word in small letters, and moves the text behind it. false: it is too long for a word of the list */
static bool read_word(const char** text, char word_out[MAX_WORD_LENGTH + 1])
{
    const char* c = *text;
    memset(word_out, 0, MAX_WORD_LENGTH + 1);
    for (size_t len = 0; *c && !is_space(*c); c++) {
        if (len == MAX_WORD_LENGTH)
            return false;
        word_out[len++] = (char)(*c >= 'A' && *c <= 'Z' ? *c - 'A' + 'a' : *c);
    }
    *text = c;
    return true;
}

btc_error btc_mnemonic_from_entropy(const uint8_t* entropy, size_t entropy_len, char* mnemonic_out, size_t mnemonic_size)
{
    uint8_t bits[BTC_MNEMONIC_MAX_ENTROPY + 1], hash[BTC_SHA256_DIGEST_LENGTH];
    char mnemonic[BTC_MNEMONIC_MAX_SIZE], word[MAX_WORD_LENGTH + 1];
    size_t len = 0;
    btc_error error = BTC_OK;
    if (!mnemonic_out || mnemonic_size == 0)
        return BTC_ERR_INVALID_ARGUMENT;
    mnemonic_out[0] = 0;
    if (!entropy || entropy_len < 16 || entropy_len > BTC_MNEMONIC_MAX_ENTROPY || entropy_len % 4 != 0)
        return BTC_ERR_INVALID_ARGUMENT;

    /* the checksum is the beginning of the hash. What is too much of it isn't used below */
    btc_sha256_raw(entropy, entropy_len, hash);
    memcpy(bits, entropy, entropy_len);
    bits[entropy_len] = hash[0];

    const size_t word_count = entropy_len / 4 * 3;
    for (size_t i = 0; i < word_count; i++) {
        uint32_t index = 0;
        for (size_t bit = i * BITS_PER_WORD; bit < (i + 1) * BITS_PER_WORD; bit++)
            index = index << 1 | ((bits[bit / 8] >> (7 - bit % 8)) & 1);
        get_word(index, word);
        if (i > 0)
            mnemonic[len++] = ' ';
        const size_t word_len = strlen(word);
        memcpy(mnemonic + len, word, word_len);
        len += word_len;
    }
    mnemonic[len++] = 0;

    if (len > mnemonic_size)
        error = BTC_ERR_BUFFER_TOO_SMALL;
    else
        memcpy(mnemonic_out, mnemonic, len);
    btc_mem_zero(bits, sizeof(bits));
    btc_mem_zero(hash, sizeof(hash));
    btc_mem_zero(mnemonic, sizeof(mnemonic));
    btc_mem_zero(word, sizeof(word));
    return error;
}

/* the outputs are only valid after BTC_OK, except for word_out */
static btc_error parse_mnemonic(const char* mnemonic, uint8_t entropy_out[BTC_MNEMONIC_MAX_ENTROPY], size_t* entropy_len_out, size_t* word_out)
{
    uint8_t bits[BTC_MNEMONIC_MAX_ENTROPY + 1] = {0}, hash[BTC_SHA256_DIGEST_LENGTH];
    char word[MAX_WORD_LENGTH + 1];
    size_t word_count = 0;
    btc_error error = BTC_OK;

    for (;;) {
        while (is_space(*mnemonic))
            mnemonic++;
        if (!*mnemonic)
            break;
        if (word_count == MAX_WORDS) {
            error = BTC_ERR_INVALID_DATA;
            break;
        }
        const int index = read_word(&mnemonic, word) ? find_word(word) : -1;
        if (index < 0) {
            *word_out = word_count + 1;
            error = BTC_ERR_UNKNOWN_WORD;
            break;
        }
        for (size_t i = 0; i < BITS_PER_WORD; i++) {
            const size_t bit = word_count * BITS_PER_WORD + i;
            bits[bit / 8] |= (uint8_t)((((uint32_t)index >> (BITS_PER_WORD - 1 - i)) & 1) << (7 - bit % 8));
        }
        word_count++;
    }

    if (!error && (word_count < MIN_WORDS || word_count % 3 != 0))
        error = BTC_ERR_INVALID_DATA;
    if (!error) {
        const size_t checksum_bits = word_count / 3, entropy_len = checksum_bits * 4;
        btc_sha256_raw(bits, entropy_len, hash);
        if ((bits[entropy_len] ^ hash[0]) >> (8 - checksum_bits) != 0) {
            error = BTC_ERR_WRONG_CHECKSUM;
        } else {
            memset(entropy_out, 0, BTC_MNEMONIC_MAX_ENTROPY);
            memcpy(entropy_out, bits, entropy_len);
            *entropy_len_out = entropy_len;
        }
        btc_mem_zero(hash, sizeof(hash));
    }
    btc_mem_zero(bits, sizeof(bits));
    btc_mem_zero(word, sizeof(word));
    return error;
}

btc_error btc_mnemonic_check(const char* mnemonic, size_t* word_out)
{
    uint8_t entropy[BTC_MNEMONIC_MAX_ENTROPY];
    size_t entropy_len, unknown_word = 0;
    const btc_error error = mnemonic ? parse_mnemonic(mnemonic, entropy, &entropy_len, &unknown_word) : BTC_ERR_INVALID_ARGUMENT;
    btc_mem_zero(entropy, sizeof(entropy));
    if (word_out)
        *word_out = unknown_word;
    return error;
}

btc_error btc_mnemonic_to_entropy(const char* mnemonic, uint8_t entropy_out[BTC_MNEMONIC_MAX_ENTROPY], size_t* entropy_len_out)
{
    size_t unknown_word;
    if (entropy_out)
        memset(entropy_out, 0, BTC_MNEMONIC_MAX_ENTROPY);
    if (entropy_len_out)
        *entropy_len_out = 0;
    if (!mnemonic || !entropy_out || !entropy_len_out)
        return BTC_ERR_INVALID_ARGUMENT;
    return parse_mnemonic(mnemonic, entropy_out, entropy_len_out, &unknown_word);
}

/* BIP39 needs the normalization NFKD for all other characters. It never changes these */
static bool is_printable_ascii(const char* text)
{
    for (; *text; text++)
        if (*text < 0x20 || *text > 0x7e)
            return false;
    return true;
}

btc_error btc_mnemonic_to_seed(const char* mnemonic, const char* passphrase, uint8_t seed_out[BTC_MNEMONIC_SEED_SIZE])
{
    static const char prefix[] = "mnemonic";
    uint8_t entropy[BTC_MNEMONIC_MAX_ENTROPY];
    char normalized[BTC_MNEMONIC_MAX_SIZE];
    size_t entropy_len, unknown_word;
    if (!seed_out)
        return BTC_ERR_INVALID_ARGUMENT;
    memset(seed_out, 0, BTC_MNEMONIC_SEED_SIZE);
    if (!mnemonic)
        return BTC_ERR_INVALID_ARGUMENT;
    if (!passphrase)
        passphrase = "";
    if (!is_printable_ascii(passphrase))
        return BTC_ERR_INVALID_PASSWORD;

    /* Every byte of the words changes the seed. So it is never calculated from the input, but from words that are written again */
    btc_error error = parse_mnemonic(mnemonic, entropy, &entropy_len, &unknown_word);
    if (!error)
        error = btc_mnemonic_from_entropy(entropy, entropy_len, normalized, sizeof(normalized));
    if (!error) {
        const size_t prefix_len = sizeof(prefix) - 1, passphrase_len = strlen(passphrase);
        const size_t salt_len = prefix_len + passphrase_len;
        uint8_t* salt = btc_malloc(salt_len);
        memcpy(salt, prefix, prefix_len);
        memcpy(salt + prefix_len, passphrase, passphrase_len);
        if (!btc_pbkdf2_hmac_sha512((const uint8_t*)normalized, strlen(normalized), salt, salt_len, SEED_ITERATIONS, seed_out, BTC_MNEMONIC_SEED_SIZE))
            error = BTC_ERR_INVALID_ARGUMENT;
        btc_mem_zero(salt, salt_len);
        btc_free(salt);
    }
    btc_mem_zero(entropy, sizeof(entropy));
    btc_mem_zero(normalized, sizeof(normalized));
    return error;
}

btc_error btc_mnemonic_generate(size_t word_count, char* mnemonic_out, size_t mnemonic_size)
{
    uint8_t entropy[BTC_MNEMONIC_MAX_ENTROPY];
    const size_t entropy_len = word_count / 3 * 4;
    btc_error error;
    if (!mnemonic_out || mnemonic_size == 0)
        return BTC_ERR_INVALID_ARGUMENT;
    mnemonic_out[0] = 0;
    if (word_count != 12 && word_count != 24)
        return BTC_ERR_INVALID_ARGUMENT;

    if (!btc_random_bytes(entropy, (uint32_t)entropy_len, true))
        error = BTC_ERR_RANDOM;
    else
        error = btc_mnemonic_from_entropy(entropy, entropy_len, mnemonic_out, mnemonic_size);
    btc_mem_zero(entropy, sizeof(entropy));
    return error;
}

btc_error btc_hdnode_from_mnemonic(const char* mnemonic, const char* passphrase, btc_hdnode* node_out)
{
    uint8_t seed[BTC_MNEMONIC_SEED_SIZE];
    if (!node_out)
        return BTC_ERR_INVALID_ARGUMENT;
    memset(node_out, 0, sizeof(*node_out));

    btc_error error = btc_mnemonic_to_seed(mnemonic, passphrase, seed);
    if (!error && !btc_hdnode_from_seed(seed, sizeof(seed), node_out))
        error = BTC_ERR_INVALID_KEY;
    btc_mem_zero(seed, sizeof(seed));
    return error;
}
