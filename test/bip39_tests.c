/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/bip39.h>

#include <btc/address.h>
#include <btc/bip32.h>
#include <btc/ecc.h>
#include <btc/random.h>
#include <btc/sha2.h>

#include "alloc_count.h"
#include "bip39_vectors.h"
#include "utest.h"

#define ARRAYLEN(array) (sizeof(array) / sizeof((array)[0]))
#define OFFICIAL_VECTORS ARRAYLEN(bip39_official_vectors)
#define ALL_VECTORS (OFFICIAL_VECTORS + ARRAYLEN(bip39_own_vectors))

/* the mnemonic of 16 zeros. BIP84 and BIP86 use it, too */
#define ELEVEN "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
#define TWELVE ELEVEN " about"

static const struct bip39_vector* get_vector(size_t i)
{
    return i < OFFICIAL_VECTORS ? &bip39_official_vectors[i] : &bip39_own_vectors[i - OFFICIAL_VECTORS];
}

static bool is_filled(const void* data, uint8_t value, size_t size)
{
    for (size_t i = 0; i < size; i++)
        if (((const uint8_t*)data)[i] != value)
            return false;
    return true;
}

/* the word with this number. It is the second one, so its bits are in three different bytes */
static void word_from_list(int number, char* word_out)
{
    uint8_t entropy[16] = {0};
    char mnemonic[BTC_MNEMONIC_MAX_SIZE];
    entropy[1] = (uint8_t)(number >> 6);
    entropy[2] = (uint8_t)(number << 2);
    word_out[0] = 0;
    if (btc_mnemonic_from_entropy(entropy, sizeof(entropy), mnemonic, sizeof(mnemonic)) != BTC_OK)
        return;
    const char* word = strchr(mnemonic, ' ') + 1;
    const size_t len = strcspn(word, " ");
    memcpy(word_out, word, len);
    word_out[len] = 0;
}

void test_mnemonic_vectors(void)
{
    int word_counts[25] = {0};
    for (size_t i = 0; i < ALL_VECTORS; i++) {
        const struct bip39_vector* v = get_vector(i);
        const size_t len = strlen(v->entropy) / 2;
        const uint8_t* expected = u_hex_to_uint8(v->entropy);
        char mnemonic[BTC_MNEMONIC_MAX_SIZE];
        uint8_t entropy[BTC_MNEMONIC_MAX_ENTROPY];
        size_t entropy_len = 0, word = 99;

        u_assert_int_eq(btc_mnemonic_from_entropy(expected, len, mnemonic, sizeof(mnemonic)), BTC_OK);
        u_assert_str_eq(mnemonic, v->mnemonic);
        memset(entropy, 0xaa, sizeof(entropy));
        u_assert_int_eq(btc_mnemonic_to_entropy(v->mnemonic, entropy, &entropy_len), BTC_OK);
        u_assert_int_eq(entropy_len, len);
        u_assert_mem_eq(entropy, expected, len);
        u_assert_int_eq(is_filled(entropy + len, 0, sizeof(entropy) - len), true);
        u_assert_int_eq(btc_mnemonic_check(v->mnemonic, &word), BTC_OK);
        u_assert_int_eq(word, 0);
        word_counts[len / 4 * 3]++;

        for (char* c = mnemonic; *c; c++)
            *c = (char)(*c == ' ' ? ' ' : *c - 'a' + 'A');
        u_assert_int_eq(btc_mnemonic_to_entropy(mnemonic, entropy, &entropy_len), BTC_OK);
        u_assert_mem_eq(entropy, expected, len);
    }
    for (int i = 12; i <= 24; i += 3)
        u_assert_int_eq(word_counts[i] >= 8 || (i % 6 != 0 && word_counts[i] == 8), true);
}

/* the list of the library is the official one if its hash is the same */
void test_mnemonic_word_list(void)
{
    btc_sha256_ctx ctx;
    uint256 hash;
    btc_sha256_init(&ctx);
    for (int i = 0; i < 2048; i++) {
        char word[BTC_MNEMONIC_MAX_SIZE], mnemonic[BTC_MNEMONIC_MAX_SIZE];
        uint8_t entropy[BTC_MNEMONIC_MAX_ENTROPY];
        size_t entropy_len, unknown = 0;
        word_from_list(i, word);
        btc_sha256_update(&ctx, (const uint8_t*)word, strlen(word));
        btc_sha256_update(&ctx, (const uint8_t*)"\n", 1);

        /* and it is found again, the checksum is another question */
        snprintf(mnemonic, sizeof(mnemonic), "%.8s bitcoin", word);
        u_assert_int_eq(btc_mnemonic_check(mnemonic, &unknown), BTC_ERR_UNKNOWN_WORD);
        u_assert_int_eq(unknown, 2);
        memset(entropy, 0, sizeof(entropy));
        entropy[1] = (uint8_t)(i >> 6);
        entropy[2] = (uint8_t)(i << 2);
        u_assert_int_eq(btc_mnemonic_from_entropy(entropy, 16, mnemonic, sizeof(mnemonic)), BTC_OK);
        u_assert_int_eq(btc_mnemonic_to_entropy(mnemonic, entropy, &entropy_len), BTC_OK);
        u_assert_int_eq(entropy[1] << 6 | entropy[2] >> 2, i);
    }
    btc_sha256_final(&ctx, hash);
    /* of bip-0039/english.txt, see SOURCES in make_bip39_vectors.py */
    u_assert_str_eq(u_uint8_to_hex(hash, sizeof(hash)), "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");
}

void test_mnemonic_lengths(void)
{
    uint8_t entropy[65];
    char mnemonic[BTC_MNEMONIC_MAX_SIZE];
    memset(entropy, 0x5a, sizeof(entropy));
    for (size_t len = 0; len < sizeof(entropy); len++) {
        const bool valid = len == 16 || len == 20 || len == 24 || len == 28 || len == 32;
        strcpy(mnemonic, "x");
        u_assert_int_eq(btc_mnemonic_from_entropy(entropy, len, mnemonic, sizeof(mnemonic)), valid ? BTC_OK : BTC_ERR_INVALID_ARGUMENT);
        u_assert_int_eq(strlen(mnemonic) > 0, valid);
    }

    /* the checksum of these words can be wrong, but only a possible number of words gets that far */
    char text[30 * 8 + 1] = "";
    for (size_t count = 0; count <= 30; count++) {
        const bool valid = count == 12 || count == 15 || count == 18 || count == 21 || count == 24;
        size_t unknown = 99;
        const btc_error error = btc_mnemonic_check(text, &unknown);
        u_assert_int_eq(error == BTC_OK || error == BTC_ERR_WRONG_CHECKSUM, valid);
        u_assert_int_eq(valid || error == BTC_ERR_INVALID_DATA, true);
        u_assert_int_eq(unknown, 0);
        if (count < 30)
            strcat(text, "abandon ");
    }

    /* exactly enough, and one byte less */
    for (size_t i = 0; i < ALL_VECTORS; i++) {
        const struct bip39_vector* v = get_vector(i);
        const size_t size = strlen(v->mnemonic) + 1;
        memset(mnemonic, 'x', sizeof(mnemonic));
        u_assert_int_eq(btc_mnemonic_from_entropy(u_hex_to_uint8(v->entropy), strlen(v->entropy) / 2, mnemonic, size), BTC_OK);
        u_assert_str_eq(mnemonic, v->mnemonic);
        u_assert_int_eq(is_filled(mnemonic + size, 'x', sizeof(mnemonic) - size), true);
        memset(mnemonic, 'x', sizeof(mnemonic));
        u_assert_int_eq(btc_mnemonic_from_entropy(u_hex_to_uint8(v->entropy), strlen(v->entropy) / 2, mnemonic, size - 1), BTC_ERR_BUFFER_TOO_SMALL);
        u_assert_int_eq(mnemonic[0], 0);
        u_assert_int_eq(is_filled(mnemonic + 1, 'x', sizeof(mnemonic) - 1), true);
    }
}

/* every wrong word at every position: the checksum has to accept exactly as many as Python */
void test_mnemonic_replaced_words(void)
{
    char (*words)[9] = btc_malloc(2048 * sizeof(*words));
    for (int i = 0; i < 2048; i++) {
        char word[BTC_MNEMONIC_MAX_SIZE];
        word_from_list(i, word);
        snprintf(words[i], sizeof(words[i]), "%.8s", word);
    }
    int valid[12] = {0}, other_errors = 0;
    for (int position = 0; position < 12; position++) {
        for (int i = 0; i < 2048; i++) {
            char mnemonic[BTC_MNEMONIC_MAX_SIZE] = "";
            for (int j = 0; j < 12; j++) {
                strcat(mnemonic, j == position ? words[i] : (j == 11 ? "about" : "abandon"));
                strcat(mnemonic, " ");
            }
            const btc_error error = btc_mnemonic_check(mnemonic, NULL);
            valid[position] += error == BTC_OK;
            other_errors += error != BTC_OK && error != BTC_ERR_WRONG_CHECKSUM;
        }
    }

    /* The last word has all bits of the checksum, one for each 3 words. The other bits can have any value */
    int valid_last[25] = {0};
    for (int count = 12; count <= 24; count += 3) {
        char mnemonic[BTC_MNEMONIC_MAX_SIZE] = "";
        for (int i = 1; i < count; i++)
            strcat(mnemonic, "zoo ");
        const size_t len = strlen(mnemonic);
        for (int i = 0; i < 2048; i++) {
            strcpy(mnemonic + len, words[i]);
            valid_last[count] += btc_mnemonic_check(mnemonic, NULL) == BTC_OK;
        }
    }
    btc_free(words);
    for (int count = 12; count <= 24; count += 3)
        u_assert_int_eq(valid_last[count], 2048 >> (count / 3));
    u_assert_int_eq(other_errors, 0);
    for (int position = 0; position < 12; position++)
        u_assert_int_eq(valid[position], bip39_valid_replacements[position]);
}

/* what a person or a program may add, and what isn't accepted */
void test_mnemonic_input(void)
{
    static const char* const valid[] = {
        TWELVE,
        " " TWELVE " ",
        TWELVE "\n",
        TWELVE "\r\n",
        "\t \r\n" TWELVE,
        "ABANDON Abandon abandoN aBANDOn abandon abandon abandon abandon abandon abandon abandon ABOUT",
        "abandon\nabandon\r\nabandon\tabandon  abandon \t abandon abandon abandon abandon abandon abandon\n\n\nabout",
    };
    static const struct {
        const char* mnemonic;
        btc_error error;
        size_t word;
    } invalid[] = {
        {"", BTC_ERR_INVALID_DATA, 0},
        {" \n", BTC_ERR_INVALID_DATA, 0},
        {ELEVEN, BTC_ERR_INVALID_DATA, 0},
        {TWELVE " about", BTC_ERR_INVALID_DATA, 0},
        {TWELVE " " TWELVE " bitcoin", BTC_ERR_INVALID_DATA, 0}, /* the words after the 24th aren't read */
        {ELEVEN " abandon", BTC_ERR_WRONG_CHECKSUM, 0},
        {"about " ELEVEN, BTC_ERR_WRONG_CHECKSUM, 0},
        {TWELVE " bitcoin", BTC_ERR_UNKNOWN_WORD, 13},
        {"aban " ELEVEN, BTC_ERR_UNKNOWN_WORD, 1}, /* the first four letters are unique, but it isn't a word */
        {ELEVEN " abou", BTC_ERR_UNKNOWN_WORD, 12},
        {ELEVEN " aboutx", BTC_ERR_UNKNOWN_WORD, 12},
        {ELEVEN " about\x01", BTC_ERR_UNKNOWN_WORD, 12},
        {ELEVEN " about.", BTC_ERR_UNKNOWN_WORD, 12},
        {ELEVEN "\xc2\xa0"
                "about",
         BTC_ERR_UNKNOWN_WORD, 11}, /* a space that can't be broken */
        {ELEVEN " \xe1"
                "bout",
         BTC_ERR_UNKNOWN_WORD, 12}, /* like an a, if the highest bits were ignored */
        {ELEVEN " \x01"
                "bout",
         BTC_ERR_UNKNOWN_WORD, 12},
        {"abandon,abandon", BTC_ERR_UNKNOWN_WORD, 1},
        {"abandonx", BTC_ERR_UNKNOWN_WORD, 1},
        {"abstractx", BTC_ERR_UNKNOWN_WORD, 1}, /* 8 letters are the longest words */
        {"abandon abandonabandonabandonabandon", BTC_ERR_UNKNOWN_WORD, 2},
        {"@bandon", BTC_ERR_UNKNOWN_WORD, 1}, /* next to A */
        {"[oo", BTC_ERR_UNKNOWN_WORD, 1},     /* next to Z */
        {"0", BTC_ERR_UNKNOWN_WORD, 1},
    };
    uint8_t entropy[BTC_MNEMONIC_MAX_ENTROPY];
    size_t entropy_len, word;

    for (size_t i = 0; i < ARRAYLEN(valid); i++) {
        memset(entropy, 0xaa, sizeof(entropy));
        word = 99;
        u_assert_int_eq(btc_mnemonic_to_entropy(valid[i], entropy, &entropy_len), BTC_OK);
        u_assert_int_eq(entropy_len, 16);
        u_assert_int_eq(is_filled(entropy, 0, sizeof(entropy)), true);
        u_assert_int_eq(btc_mnemonic_check(valid[i], &word), BTC_OK);
        u_assert_int_eq(word, 0);
    }
    for (size_t i = 0; i < ARRAYLEN(invalid); i++) {
        memset(entropy, 0xaa, sizeof(entropy));
        entropy_len = word = 99;
        u_assert_int_eq(btc_mnemonic_to_entropy(invalid[i].mnemonic, entropy, &entropy_len), invalid[i].error);
        u_assert_int_eq(entropy_len, 0);
        u_assert_int_eq(is_filled(entropy, 0, sizeof(entropy)), true);
        u_assert_int_eq(btc_mnemonic_check(invalid[i].mnemonic, &word), invalid[i].error);
        u_assert_int_eq(word, invalid[i].word);
        u_assert_int_eq(btc_mnemonic_check(invalid[i].mnemonic, NULL), invalid[i].error);
    }

    /* a long text is no problem, neither as one word nor as spaces */
    char* text = btc_malloc(100001 + sizeof(TWELVE));
    memset(text, 'a', 100000);
    text[100000] = 0;
    u_assert_int_eq(btc_mnemonic_check(text, &word), BTC_ERR_UNKNOWN_WORD);
    u_assert_int_eq(word, 1);
    memset(text, ' ', 100000);
    u_assert_int_eq(btc_mnemonic_check(text, &word), BTC_ERR_INVALID_DATA);
    strcpy(text + 100000, TWELVE);
    u_assert_int_eq(btc_mnemonic_check(text, &word), BTC_OK);
    btc_free(text);
}

void test_mnemonic_arguments(void)
{
    uint8_t entropy[BTC_MNEMONIC_MAX_ENTROPY] = {0};
    char mnemonic[BTC_MNEMONIC_MAX_SIZE] = "x";
    size_t len = 99;
    u_assert_int_eq(btc_mnemonic_from_entropy(NULL, 16, mnemonic, sizeof(mnemonic)), BTC_ERR_INVALID_ARGUMENT);
    u_assert_str_eq(mnemonic, "");
    u_assert_int_eq(btc_mnemonic_from_entropy(entropy, 16, NULL, sizeof(mnemonic)), BTC_ERR_INVALID_ARGUMENT);
    strcpy(mnemonic, "x");
    u_assert_int_eq(btc_mnemonic_from_entropy(entropy, 16, mnemonic, 0), BTC_ERR_INVALID_ARGUMENT);
    u_assert_str_eq(mnemonic, "x");

    u_assert_int_eq(btc_mnemonic_check(NULL, &len), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(len, 0);
    u_assert_int_eq(btc_mnemonic_check(NULL, NULL), BTC_ERR_INVALID_ARGUMENT);

    len = 99;
    memset(entropy, 0xaa, sizeof(entropy));
    u_assert_int_eq(btc_mnemonic_to_entropy(NULL, entropy, &len), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(len, 0);
    u_assert_int_eq(is_filled(entropy, 0, sizeof(entropy)), true);
    len = 99;
    u_assert_int_eq(btc_mnemonic_to_entropy(TWELVE, NULL, &len), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(len, 0);
    memset(entropy, 0xaa, sizeof(entropy));
    u_assert_int_eq(btc_mnemonic_to_entropy(TWELVE, entropy, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(is_filled(entropy, 0, sizeof(entropy)), true);
}

void test_mnemonic_seed(void)
{
    /* without a passphrase, from the words in BIP84 */
    static const char* seed_hex = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";
    uint8_t seed[BTC_MNEMONIC_SEED_SIZE + 1];
    seed[BTC_MNEMONIC_SEED_SIZE] = 0xaa;
    alloc_count_start();
    const btc_error error = btc_mnemonic_to_seed(TWELVE, "stove", seed);
    alloc_count_stop();
    u_assert_int_eq(error, BTC_OK);
    u_assert_int_eq(alloc_count_in_use(), 0);
    for (size_t i = 0; i < ALL_VECTORS; i++) {
        const struct bip39_vector* v = get_vector(i);
        u_assert_int_eq(btc_mnemonic_to_seed(v->mnemonic, v->passphrase, seed), BTC_OK);
        u_assert_str_eq(u_uint8_to_hex(seed, BTC_MNEMONIC_SEED_SIZE), v->seed);
        u_assert_int_eq(seed[BTC_MNEMONIC_SEED_SIZE], 0xaa);
    }

    /* different ways to write the same words don't lead to another wallet */
    static const char* const same[] = {
        TWELVE,
        "  " TWELVE "\r\n",
        "Abandon ABANDON abandon\tabandon\nabandon  abandon abandon abandon abandon abandon abandoN aBout",
    };
    for (size_t i = 0; i < ARRAYLEN(same); i++) {
        u_assert_int_eq(btc_mnemonic_to_seed(same[i], NULL, seed), BTC_OK);
        u_assert_str_eq(u_uint8_to_hex(seed, BTC_MNEMONIC_SEED_SIZE), seed_hex);
        u_assert_int_eq(btc_mnemonic_to_seed(same[i], "", seed), BTC_OK);
        u_assert_str_eq(u_uint8_to_hex(seed, BTC_MNEMONIC_SEED_SIZE), seed_hex);
    }

    /* no seed without valid words */
    static const struct {
        const char* mnemonic;
        btc_error error;
    } invalid[] = {
        {NULL, BTC_ERR_INVALID_ARGUMENT},
        {"", BTC_ERR_INVALID_DATA},
        {ELEVEN, BTC_ERR_INVALID_DATA},
        {ELEVEN " abandon", BTC_ERR_WRONG_CHECKSUM},
        {ELEVEN " bitcoin", BTC_ERR_UNKNOWN_WORD},
    };
    for (size_t i = 0; i < ARRAYLEN(invalid); i++) {
        memset(seed, 0xaa, sizeof(seed));
        u_assert_int_eq(btc_mnemonic_to_seed(invalid[i].mnemonic, "", seed), invalid[i].error);
        u_assert_int_eq(is_filled(seed, 0, BTC_MNEMONIC_SEED_SIZE), true);
    }
    u_assert_int_eq(btc_mnemonic_to_seed(TWELVE, "", NULL), BTC_ERR_INVALID_ARGUMENT);
}

void test_mnemonic_passphrase(void)
{
    uint8_t seed[BTC_MNEMONIC_SEED_SIZE], other[BTC_MNEMONIC_SEED_SIZE];
    /* all bytes, only 0x20 to 0x7e are printable */
    for (int c = 1; c < 256; c++) {
        const char passphrase[] = {'a', (char)c, 0};
        const bool valid = c >= 0x20 && c <= 0x7e;
        memset(seed, 0xaa, sizeof(seed));
        u_assert_int_eq(btc_mnemonic_to_seed(TWELVE, passphrase, seed), valid ? BTC_OK : BTC_ERR_INVALID_PASSWORD);
        u_assert_int_eq(is_filled(seed, 0, sizeof(seed)), !valid);
    }

    /* every character counts, a space and a capital letter, too */
    static const char* const passphrases[] = {"", " ", "Stove", "stove", "stove ", " stove", "StOve", "stov"};
    for (size_t i = 0; i < ARRAYLEN(passphrases); i++) {
        u_assert_int_eq(btc_mnemonic_to_seed(TWELVE, passphrases[i], seed), BTC_OK);
        for (size_t j = 0; j < i; j++) {
            u_assert_int_eq(btc_mnemonic_to_seed(TWELVE, passphrases[j], other), BTC_OK);
            u_assert_int_eq(memcmp(seed, other, sizeof(seed)) != 0, true);
        }
    }
}

static btc_error derive_address(const btc_hdnode* master, const char* path, btc_address_type type, char* address, size_t address_size)
{
    btc_hdnode node;
    btc_pubkey pubkey;
    const btc_error error = btc_hdnode_derive(master, path, &node);
    if (error)
        return error;
    btc_pubkey_init(&pubkey);
    pubkey.compressed = true;
    memcpy(pubkey.pubkey, node.public_key, sizeof(node.public_key));
    return btc_address_from_pubkey(&pubkey, type, &btc_chainparams_main, address, address_size);
}

void test_mnemonic_master_key(void)
{
    static const btc_hdnode zero;
    btc_hdnode node;
    char text[112], address[BTC_ADDRESS_MAX_SIZE];
    for (size_t i = 0; i < ALL_VECTORS; i++) {
        const struct bip39_vector* v = get_vector(i);
        u_assert_int_eq(btc_hdnode_from_mnemonic(v->mnemonic, v->passphrase, &node), BTC_OK);
        u_assert_int_eq(btc_hdnode_serialize_private(&node, &btc_chainparams_main, text, sizeof(text)), true);
        u_assert_str_eq(text, v->xprv);
    }

    /* from the words to the address, from BIP84 and BIP86 */
    u_assert_int_eq(btc_hdnode_from_mnemonic(TWELVE, NULL, &node), BTC_OK);
    u_assert_int_eq(derive_address(&node, "m/84h/0h/0h/0/0", BTC_ADDRESS_P2WPKH, address, sizeof(address)), BTC_OK);
    u_assert_str_eq(address, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    u_assert_int_eq(derive_address(&node, "m/84h/0h/0h/1/0", BTC_ADDRESS_P2WPKH, address, sizeof(address)), BTC_OK);
    u_assert_str_eq(address, "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el");
    u_assert_int_eq(derive_address(&node, "m/86h/0h/0h/0/0", BTC_ADDRESS_P2TR, address, sizeof(address)), BTC_OK);
    u_assert_str_eq(address, "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr");

    static const struct {
        const char* mnemonic;
        const char* passphrase;
        btc_error error;
    } invalid[] = {
        {NULL, "", BTC_ERR_INVALID_ARGUMENT},
        {ELEVEN, "", BTC_ERR_INVALID_DATA},
        {ELEVEN " abandon", "", BTC_ERR_WRONG_CHECKSUM},
        {ELEVEN " bitcoin", "", BTC_ERR_UNKNOWN_WORD},
        {TWELVE, "\xc3\xa9", BTC_ERR_INVALID_PASSWORD},
    };
    for (size_t i = 0; i < ARRAYLEN(invalid); i++) {
        memset(&node, 0xaa, sizeof(node));
        u_assert_int_eq(btc_hdnode_from_mnemonic(invalid[i].mnemonic, invalid[i].passphrase, &node), invalid[i].error);
        u_assert_mem_eq(&node, &zero, sizeof(node));
    }
    u_assert_int_eq(btc_hdnode_from_mnemonic(TWELVE, "", NULL), BTC_ERR_INVALID_ARGUMENT);

    btc_ecc_stop();
    memset(&node, 0xaa, sizeof(node));
    const btc_error error = btc_hdnode_from_mnemonic(TWELVE, "", &node);
    u_assert_int_eq(btc_ecc_start(), true);
    u_assert_int_eq(error, BTC_ERR_INVALID_KEY);
    u_assert_mem_eq(&node, &zero, sizeof(node));
}

static size_t random_vector, random_calls;
static uint32_t random_len;

static void random_init(void)
{
}

static bool random_from_vector(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    const char* hex = get_vector(random_vector)->entropy;
    random_calls++;
    random_len = len;
    if (!update_seed || strlen(hex) != 2 * (size_t)len)
        return false;
    memcpy(buf, u_hex_to_uint8(hex), len);
    return true;
}

static bool random_fails(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)update_seed;
    memset(buf, 0, len);
    return false;
}

void test_mnemonic_generate(void)
{
    const btc_rnd_mapper from_vector = {random_init, random_from_vector}, failing = {random_init, random_fails};
    char mnemonic[BTC_MNEMONIC_MAX_SIZE], other[BTC_MNEMONIC_MAX_SIZE];
    uint8_t entropy[BTC_MNEMONIC_MAX_ENTROPY];
    size_t entropy_len;

    /* all random bytes are used, and nothing else */
    for (random_vector = 0; random_vector < ALL_VECTORS; random_vector++) {
        const struct bip39_vector* v = get_vector(random_vector);
        const size_t len = strlen(v->entropy) / 2;
        if (len != 16 && len != 32)
            continue;
        random_calls = 0;
        btc_rnd_set_mapper(from_vector);
        const btc_error error = btc_mnemonic_generate(len / 4 * 3, mnemonic, sizeof(mnemonic));
        btc_rnd_set_mapper_default();
        u_assert_int_eq(error, BTC_OK);
        u_assert_str_eq(mnemonic, v->mnemonic);
        u_assert_int_eq(random_calls, 1);
        u_assert_int_eq(random_len, len);
    }

    /* with the random numbers of the system */
    for (size_t count = 0; count <= 30; count++) {
        const bool valid = count == 12 || count == 24;
        strcpy(mnemonic, "x");
        u_assert_int_eq(btc_mnemonic_generate(count, mnemonic, sizeof(mnemonic)), valid ? BTC_OK : BTC_ERR_INVALID_ARGUMENT);
        u_assert_int_eq(btc_mnemonic_generate(count, other, sizeof(other)), valid ? BTC_OK : BTC_ERR_INVALID_ARGUMENT);
        u_assert_int_eq(strcmp(mnemonic, other) != 0, valid);
        u_assert_int_eq(strlen(mnemonic) > 0, valid);
        if (valid) {
            u_assert_int_eq(btc_mnemonic_to_entropy(mnemonic, entropy, &entropy_len), BTC_OK);
            u_assert_int_eq(entropy_len, count / 3 * 4);
        }
    }

    /* without random numbers, there are no words */
    btc_rnd_set_mapper(failing);
    const btc_error error = btc_mnemonic_generate(24, mnemonic, sizeof(mnemonic));
    btc_rnd_set_mapper_default();
    u_assert_int_eq(error, BTC_ERR_RANDOM);
    u_assert_str_eq(mnemonic, "");

    u_assert_int_eq(btc_mnemonic_generate(12, NULL, sizeof(mnemonic)), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_mnemonic_generate(12, mnemonic, 0), BTC_ERR_INVALID_ARGUMENT);
    strcpy(mnemonic, "x");
    u_assert_int_eq(btc_mnemonic_generate(12, mnemonic, 47), BTC_ERR_BUFFER_TOO_SMALL); /* 12 words with 3 letters need 48 */
    u_assert_str_eq(mnemonic, "");
}
