/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* test/regtest_builder.py sends transactions of the builder to a node of Bitcoin Core */

#include <btc/address.h>
#include <btc/random.h>
#include <btc/script.h>
#include <btc/txbuilder.h>
#include <btc/utils.h>

#include "utest.h"

/* everybody knows these keys, never use them anywhere else */
static const btc_key keys[2] = {{{0x21, 0x22, 0x23}}, {{0x31, 0x32, 0x33}}};
/* a macro, because the address of something in a DLL isn't a constant in C */
#define chain (&btc_chainparams_regtest)

#define FEE_RATE 5000 /* 5 sat/vB */

/* the size of a transaction with one input of this type and one P2WPKH output, and the weight of
   the largest input. Without a witness, a transaction has 2 bytes less */
static const struct {
    btc_address_type type;
    size_t input_weight;
    bool has_witness;
} input_types[] = {{BTC_ADDRESS_P2PKH, 588, false}, {BTC_ADDRESS_P2SH_P2WPKH, 363, true}, {BTC_ADDRESS_P2WPKH, 271, true}, {BTC_ADDRESS_P2TR, 230, true}};

static const char* address_of(int key, btc_address_type type)
{
    static char address[4][BTC_ADDRESS_MAX_SIZE]; /* the last four */
    static int next;
    btc_pubkey pubkey;
    char* out = address[next = (next + 1) % 4];
    btc_pubkey_from_key(&keys[key], &pubkey);
    return btc_address_from_pubkey(&pubkey, type, chain, out, BTC_ADDRESS_MAX_SIZE) ? "" : out;
}

static const uint8_t* txid_of(uint8_t number)
{
    static uint256 txid;
    memset(txid, number, sizeof(txid));
    return txid;
}

static void fixed_random_init(void) {}

static bool fixed_random_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)update_seed;
    memset(buf, 0x42, len);
    return true;
}

static bool no_random_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)buf;
    (void)len;
    (void)update_seed;
    return false;
}

/* a builder with one P2WPKH input and one P2WPKH output of the first key */
static btc_txbuilder* simple_builder(int64_t in, int64_t out)
{
    btc_txbuilder* builder = btc_txbuilder_new(chain);
    btc_txbuilder_add_input(builder, txid_of(1), 0, in, address_of(0, BTC_ADDRESS_P2WPKH));
    btc_txbuilder_add_output(builder, address_of(0, BTC_ADDRESS_P2WPKH), out);
    btc_txbuilder_add_key(builder, &keys[0]);
    return builder;
}

/* create, sign and get_fee return this error, and no result */
static int fails_with(const btc_txbuilder* builder, btc_error expected)
{
    int64_t fee = 1, change = 1;
    size_t vsize = 1;
    btc_tx* tx = (btc_tx*)&fee; /* something other than NULL */
    btc_tx* tx2 = tx;
    return btc_txbuilder_get_fee(builder, &fee, &change, &vsize) == expected && fee == 0 && change == 0 && vsize == 0 &&
           btc_txbuilder_create(builder, &tx) == expected && tx == NULL &&
           btc_txbuilder_sign(builder, &tx2) == expected && tx2 == NULL;
}

/* all types of inputs with two keys, compared with a transaction that is made without the builder */
void test_txbuilder_sign(void)
{
    static const btc_rnd_mapper fixed_random = {fixed_random_init, fixed_random_bytes};
    static const int64_t amounts[] = {100000, 20000, 70000, 40000, 5, 0, 123456, 1000};
    static const uint8_t data[] = {1, 2, 3};
    btc_txbuilder* builder = btc_txbuilder_new(chain);
    btc_tx* expected = btc_tx_new();
    btc_tx* spent = btc_tx_new(); /* only its outputs are used */
    int64_t total = 0, fee, change;
    size_t vsize;

    for (uint32_t i = 0; i < 8; i++) {
        const char* address = address_of(i / 4, (btc_address_type)(i % 4));
        u_assert_int_eq(btc_txbuilder_add_input(builder, txid_of(7), i, amounts[i], address), BTC_OK);
        btc_tx_in* tx_in = btc_tx_in_new();
        memcpy(tx_in->prevout.hash, txid_of(7), 32);
        tx_in->prevout.n = i;
        tx_in->sequence = 0xfffffffd;
        vector_add(expected->vin, tx_in);
        u_assert_int_eq(btc_tx_add_address_out(spent, chain, amounts[i], address), true);
        total += amounts[i];
    }
    /* the order of the calls doesn't matter, apart from the outputs */
    u_assert_int_eq(btc_txbuilder_add_key(builder, &keys[1]), BTC_OK);
    u_assert_int_eq(btc_txbuilder_add_output(builder, address_of(1, BTC_ADDRESS_P2TR), 150000), BTC_OK);
    u_assert_int_eq(btc_txbuilder_set_change(builder, address_of(0, BTC_ADDRESS_P2WPKH), FEE_RATE), BTC_OK);
    u_assert_int_eq(btc_txbuilder_set_change_position(builder, SIZE_MAX), BTC_OK);
    u_assert_int_eq(btc_txbuilder_add_data(builder, data, sizeof(data)), BTC_OK);
    u_assert_int_eq(btc_txbuilder_set_locktime(builder, 100), BTC_OK);
    u_assert_int_eq(btc_txbuilder_add_key(builder, &keys[0]), BTC_OK);
    u_assert_int_eq(btc_txbuilder_get_fee(builder, &fee, &change, &vsize), BTC_OK);
    u_assert_int_eq(150000 + change + fee == total, true);
    u_assert_int_eq(fee == (int64_t)vsize * 5, true);

    expected->version = 2;
    expected->locktime = 100;
    u_assert_int_eq(btc_tx_add_address_out(expected, chain, 150000, address_of(1, BTC_ADDRESS_P2TR)), true);
    u_assert_int_eq(btc_tx_add_data_out(expected, 0, data, sizeof(data)), true);
    u_assert_int_eq(btc_tx_add_address_out(expected, chain, change, address_of(0, BTC_ADDRESS_P2WPKH)), true);

    btc_tx* tx;
    char *hex, *expected_hex;
    u_assert_int_eq(btc_txbuilder_create(builder, &tx), BTC_OK);
    btc_tx_to_hex(tx, &hex);
    btc_tx_to_hex(expected, &expected_hex);
    u_assert_str_eq(hex, expected_hex);
    btc_free(hex);
    btc_free(expected_hex);
    btc_tx_free(tx);

    /* a Schnorr signature contains random data */
    btc_rnd_set_mapper(fixed_random);
    const btc_error error = btc_txbuilder_sign(builder, &tx);
    for (size_t i = 0; i < 8; i++)
        if (btc_tx_sign_input_prevouts(expected, spent->vout, NULL, i, &keys[i / 4], SIGHASH_DEFAULT) != BTC_SIGN_OK)
            total = 0;
    btc_rnd_set_mapper_default();
    u_assert_int_eq(error, BTC_OK);
    u_assert_int_eq(total > 0, true);
    btc_tx_to_hex(tx, &hex);
    btc_tx_to_hex(expected, &expected_hex);
    u_assert_str_eq(hex, expected_hex);
    btc_free(hex);
    btc_free(expected_hex);

    /* the largest size: an ECDSA signature has usually one or two bytes less */
    u_assert_int_eq(btc_tx_get_vsize(tx) <= vsize && btc_tx_get_vsize(tx) + 8 >= vsize, true);
    btc_tx_free(tx);

    /* signing again is possible, also after a change */
    u_assert_int_eq(btc_txbuilder_set_sequence(builder, 0xffffffff), BTC_OK);
    u_assert_int_eq(btc_txbuilder_add_input(builder, txid_of(8), 0, 10000, address_of(0, BTC_ADDRESS_P2TR)), BTC_OK);
    u_assert_int_eq(btc_txbuilder_sign(builder, &tx), BTC_OK);
    u_assert_int_eq(tx->vin->len, 9);
    for (size_t i = 0; i < 9; i++)
        u_assert_int_eq(((btc_tx_in*)vector_idx(tx->vin, i))->sequence == 0xffffffff, true);
    btc_tx_free(tx);

    btc_txbuilder_free(builder);
    btc_tx_free(expected);
    btc_tx_free(spent);
}

/* The calculated size is the one with signatures of 71 bytes, which almost all have */
void test_txbuilder_size(void)
{
    btc_tx* tx;
    size_t vsize;
    for (size_t i = 0; i < 4; i++) {
        for (uint32_t count = 1; count <= 300; count = count < 3 ? count + 1 : count * 3) {
            for (int with_p2pkh = 0; with_p2pkh < 2; with_p2pkh++) {
                /* version, lock time, the number of inputs, one output */
                size_t weight = 4 * (8 + (count + with_p2pkh < 253 ? 1 : 3) + 1 + 31) + count * input_types[i].input_weight;
                const char* address = address_of(0, input_types[i].type);
                btc_txbuilder* builder = btc_txbuilder_new(chain);
                for (uint32_t j = 0; j < count; j++)
                    btc_txbuilder_add_input(builder, txid_of(1), j, 100000, address);
                if (with_p2pkh) {
                    btc_txbuilder_add_input(builder, txid_of(2), 0, 100000, address_of(0, BTC_ADDRESS_P2PKH));
                    weight += 588 + input_types[i].has_witness; /* an empty witness */
                }
                if (input_types[i].has_witness)
                    weight += 2;
                btc_txbuilder_add_output(builder, address_of(0, BTC_ADDRESS_P2WPKH), 90000LL * (count + with_p2pkh));
                btc_txbuilder_add_key(builder, &keys[0]);
                u_assert_int_eq(btc_txbuilder_get_fee(builder, NULL, NULL, &vsize), BTC_OK);
                u_assert_int_eq(vsize, (weight + 3) / 4);
                u_assert_int_eq(btc_txbuilder_sign(builder, &tx), BTC_OK);
                const size_t real = btc_tx_get_vsize(tx);
                u_assert_int_eq(real <= vsize && vsize - real <= count + with_p2pkh, true);
                if (input_types[i].type == BTC_ADDRESS_P2TR && !with_p2pkh)
                    u_assert_int_eq(real, vsize);
                btc_tx_free(tx);
                btc_txbuilder_free(builder);
            }
        }
    }
}

/* fee and change, to the satoshi */
void test_txbuilder_change(void)
{
    static const struct {
        const char* address;
        int64_t dust;
        size_t size; /* of the output */
    } change_types[] = {
        {"mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r", 546, 34},
        {"2NAUYAHhujozruyzpsFRP63mbrdaU5wnEpN", 540, 32},
        {"bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080", 294, 31},
        {"bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6", 330, 43}};
    /* 1 sat/vB is 1000. The fee of the last one is not a whole number for most sizes */
    static const int64_t rates[] = {0, 1, 100, 1000, 5000, 12345};
    /* one P2WPKH input and one P2WPKH output: 4 * (10 + 41 + 31) + 2 + 108 */
    const int64_t weight = 438;
    const char* address = address_of(0, BTC_ADDRESS_P2WPKH);
    int64_t fee, change;
    size_t vsize;

    for (size_t i = 0; i < sizeof(change_types) / sizeof(change_types[0]); i++) {
        const int64_t vsize_without = (weight + 3) / 4;
        const int64_t vsize_with = (weight + 4 * (int64_t)change_types[i].size + 3) / 4;
        cstring* script = cstr_new_sz(0);
        u_assert_int_eq(btc_address_to_script(change_types[i].address, chain, script), BTC_OK);
        u_assert_int_eq(btc_script_get_dust_limit(script), change_types[i].dust);

        for (size_t j = 0; j < sizeof(rates) / sizeof(rates[0]); j++) {
            const int64_t fee_with = (rates[j] * vsize_with + 999) / 1000;
            const int64_t fee_without = (rates[j] * vsize_without + 999) / 1000;
            const int64_t out = 50000;
            for (int64_t extra = fee_without < 2 ? -2 : fee_without - 2; extra <= fee_with + change_types[i].dust + 2; extra++) {
                /* the numbers around the two limits, and some in between */
                const int64_t limit = fee_with + change_types[i].dust;
                if (extra > fee_without + 1 && extra < limit - 2)
                    extra = extra + 301 < limit - 2 ? extra + 300 : limit - 2;
                btc_txbuilder* builder = btc_txbuilder_new(chain);
                btc_txbuilder_add_input(builder, txid_of(1), 0, out + extra, address);
                btc_txbuilder_add_output(builder, address, out);
                btc_txbuilder_set_change(builder, change_types[i].address, rates[j]);
                btc_txbuilder_set_change_position(builder, 1);
                if (extra < fee_without) {
                    u_assert_int_eq(fails_with(builder, BTC_ERR_INSUFFICIENT_FUNDS), 1);
                } else {
                    const bool has_change = extra - fee_with >= change_types[i].dust;
                    btc_tx* tx;
                    u_assert_int_eq(btc_txbuilder_get_fee(builder, &fee, &change, &vsize), BTC_OK);
                    u_assert_int_eq(change == (has_change ? extra - fee_with : 0), true);
                    u_assert_int_eq(fee == (has_change ? fee_with : extra), true);
                    u_assert_int_eq((int64_t)vsize == (has_change ? vsize_with : vsize_without), true);
                    u_assert_int_eq(btc_txbuilder_create(builder, &tx), BTC_OK);
                    u_assert_int_eq(tx->vout->len, has_change ? 2 : 1);
                    if (has_change) {
                        const btc_tx_out* tx_out = vector_idx(tx->vout, 1);
                        u_assert_int_eq(tx_out->value == change && cstr_equal(tx_out->script_pubkey, script), true);
                    }
                    btc_tx_free(tx);
                }
                btc_txbuilder_free(builder);
            }
        }
        cstr_free(script, true);
    }

    /* everything goes to the change address */
    btc_txbuilder* builder = btc_txbuilder_new(chain);
    btc_txbuilder_add_input(builder, txid_of(1), 0, 10000, address_of(0, BTC_ADDRESS_P2WPKH));
    btc_txbuilder_set_change(builder, address_of(0, BTC_ADDRESS_P2WPKH), 1000);
    u_assert_int_eq(btc_txbuilder_get_fee(builder, &fee, &change, &vsize), BTC_OK);
    u_assert_int_eq(fee == 110 && change == 9890 && vsize == 110, true);
    btc_txbuilder_free(builder);
    /* or it isn't enough for that */
    builder = btc_txbuilder_new(chain);
    btc_txbuilder_add_input(builder, txid_of(1), 0, 110 + 293, address_of(0, BTC_ADDRESS_P2WPKH));
    btc_txbuilder_set_change(builder, address_of(0, BTC_ADDRESS_P2WPKH), 1000);
    u_assert_int_eq(fails_with(builder, BTC_ERR_INSUFFICIENT_FUNDS), 1);
    btc_txbuilder_free(builder);

    /* several inputs and outputs */
    builder = simple_builder(60000, 50000);
    btc_txbuilder_add_input(builder, txid_of(2), 0, 7000, address_of(0, BTC_ADDRESS_P2WPKH));
    btc_txbuilder_add_output(builder, address_of(1, BTC_ADDRESS_P2WPKH), 9000);
    u_assert_int_eq(btc_txbuilder_get_fee(builder, &fee, &change, &vsize), BTC_OK);
    u_assert_int_eq(fee == 8000 && change == 0, true);
    btc_txbuilder_free(builder);

    /* without a change address, everything is the fee */
    builder = simple_builder(60000, 50000);
    u_assert_int_eq(btc_txbuilder_get_fee(builder, &fee, &change, &vsize), BTC_OK);
    u_assert_int_eq(fee == 10000 && change == 0 && vsize == 110, true);
    btc_txbuilder_free(builder);
}

/* the position of the change in a transaction, the other outputs have the amounts 1000, 1001, ... */
static size_t find_change(const btc_tx* tx, int64_t change)
{
    size_t position = SIZE_MAX, others = 0;
    for (size_t i = 0; i < tx->vout->len; i++) {
        const int64_t value = ((const btc_tx_out*)vector_idx(tx->vout, i))->value;
        if (value == change)
            position = i;
        else if (value == 1000 + (int64_t)others)
            others++;
    }
    /* the others have to keep their order */
    return others == tx->vout->len - 1 ? position : SIZE_MAX;
}

/* does btc_txbuilder_get_change_position return this position? */
static int has_change_position(const btc_txbuilder* builder, size_t position)
{
    size_t found = SIZE_MAX - 1;
    return btc_txbuilder_get_change_position(builder, &found) == BTC_OK && found == position;
}

/* does it return this error, and no position? */
static int has_no_change_position(const btc_txbuilder* builder, btc_error error)
{
    size_t found = 0;
    return btc_txbuilder_get_change_position(builder, &found) == error && found == SIZE_MAX;
}

static btc_txbuilder* change_builder(int outputs)
{
    btc_txbuilder* builder = btc_txbuilder_new(chain);
    btc_txbuilder_add_input(builder, txid_of(1), 0, 60000, address_of(0, BTC_ADDRESS_P2WPKH));
    btc_txbuilder_add_key(builder, &keys[0]);
    for (int i = 0; i < outputs; i++)
        btc_txbuilder_add_output(builder, address_of(1, BTC_ADDRESS_P2WPKH), 1000 + i);
    btc_txbuilder_set_change(builder, address_of(0, BTC_ADDRESS_P2WPKH), 1000);
    return builder;
}

void test_txbuilder_change_position(void)
{
    static const btc_rnd_mapper no_random = {fixed_random_init, no_random_bytes};
    enum { ROUNDS = 800 };
    int64_t change;
    btc_tx *tx, *signed_tx;

    /* a random position, all of them with the same probability */
    for (int outputs = 0; outputs < 4; outputs++) {
        int count[4] = {0};
        for (int i = 0; i < ROUNDS; i++) {
            btc_txbuilder* builder = change_builder(outputs);
            btc_error error = btc_txbuilder_get_fee(builder, NULL, &change, NULL);
            error = error ? error : btc_txbuilder_create(builder, &tx);
            const size_t position = error ? SIZE_MAX : find_change(tx, change);
            if (position < 4)
                count[position]++;
            u_assert_int_eq(has_change_position(builder, position), 1);
            if (i < 20) {
                /* the signed transaction has the same outputs. A new fee rate doesn't move the change */
                u_assert_int_eq(btc_txbuilder_sign(builder, &signed_tx), BTC_OK);
                u_assert_int_eq(find_change(signed_tx, change) == position, true);
                btc_tx_free(signed_tx);
                u_assert_int_eq(btc_txbuilder_set_change(builder, address_of(0, BTC_ADDRESS_P2TR), 2000), BTC_OK);
                u_assert_int_eq(btc_txbuilder_get_fee(builder, NULL, &change, NULL), BTC_OK);
                u_assert_int_eq(btc_txbuilder_sign(builder, &signed_tx), BTC_OK);
                u_assert_int_eq(find_change(signed_tx, change) == position, true);
                btc_tx_free(signed_tx);
            }
            btc_tx_free(tx);
            btc_txbuilder_free(builder);
        }
        /* with four positions, 200 are expected. The standard deviation is 12, so 110 is impossible in practice */
        int sum = 0;
        for (int i = 0; i < 4; i++) {
            u_assert_int_eq(i <= outputs ? count[i] > ROUNDS / (outputs + 1) - 90 : count[i] == 0, true);
            sum += count[i];
        }
        u_assert_int_eq(sum, ROUNDS);
    }

    /* a fixed one, or the last one if it is too large */
    static const size_t positions[] = {0, 1, 2, 3, 4, SIZE_MAX};
    for (size_t i = 0; i < sizeof(positions) / sizeof(positions[0]); i++) {
        btc_txbuilder* builder = change_builder(3);
        u_assert_int_eq(btc_txbuilder_set_change_position(builder, positions[i]), BTC_OK);
        u_assert_int_eq(btc_txbuilder_get_fee(builder, NULL, &change, NULL), BTC_OK);
        u_assert_int_eq(btc_txbuilder_sign(builder, &tx), BTC_OK);
        u_assert_int_eq((int)find_change(tx, change), positions[i] < 3 ? (int)positions[i] : 3);
        u_assert_int_eq(has_change_position(builder, find_change(tx, change)), 1);
        btc_tx_free(tx);
        btc_txbuilder_free(builder);
    }
    u_assert_int_eq(btc_txbuilder_set_change_position(NULL, 0), BTC_ERR_INVALID_ARGUMENT);

    /* there is no change: without an address for it, and if it would be dust */
    const char* address = address_of(0, BTC_ADDRESS_P2WPKH);
    btc_txbuilder* builder = simple_builder(60000, 50000);
    u_assert_int_eq(btc_txbuilder_set_change_position(builder, 0), BTC_OK);
    u_assert_int_eq(has_no_change_position(builder, BTC_ERR_NOT_FOUND), 1);
    btc_txbuilder_free(builder);
    for (int64_t amount = 293; amount <= 294; amount++) {
        builder = simple_builder(50000 + 110 + 31 + amount, 50000);
        btc_txbuilder_set_change(builder, address, 1000);
        btc_txbuilder_set_change_position(builder, 0);
        u_assert_int_eq(amount < 294 ? has_no_change_position(builder, BTC_ERR_NOT_FOUND) : has_change_position(builder, 0), 1);
        btc_txbuilder_free(builder);
    }

    /* errors */
    builder = simple_builder(1000, 2000);
    u_assert_int_eq(has_no_change_position(builder, BTC_ERR_INSUFFICIENT_FUNDS), 1);
    u_assert_int_eq(btc_txbuilder_get_change_position(builder, NULL), BTC_ERR_INVALID_ARGUMENT);
    btc_txbuilder_free(builder);
    u_assert_int_eq(has_no_change_position(NULL, BTC_ERR_INVALID_ARGUMENT), 1);

    /* without random numbers, there is no guess */
    btc_rnd_set_mapper(no_random);
    builder = change_builder(3);
    btc_rnd_set_mapper_default();
    u_assert_int_eq(fails_with(builder, BTC_ERR_RANDOM), 1);
    u_assert_int_eq(has_no_change_position(builder, BTC_ERR_RANDOM), 1);
    u_assert_int_eq(btc_txbuilder_set_change_position(builder, 0), BTC_OK);
    u_assert_int_eq(btc_txbuilder_sign(builder, &tx), BTC_OK);
    btc_tx_free(tx);
    btc_txbuilder_free(builder);
}

void test_txbuilder_fee_limit(void)
{
    /* the default: 0.1 BTC, or 10,000 sat/vB. The transaction has 110 virtual bytes */
    static const struct {
        int64_t fee, max_fee, max_rate; /* a limit of -1: the default */
        bool ok;
    } tests[] = {
        {1100000, -1, 0, true},
        {1100001, -1, 0, false},
        {500, 500, BTC_MAX_MONEY, true},
        {501, 500, BTC_MAX_MONEY, false},
        {550, BTC_MAX_MONEY, 5000, true},
        {551, BTC_MAX_MONEY, 5000, false},
        {0, 0, 0, true},
        {1, 0, BTC_MAX_MONEY, false},
        {1, BTC_MAX_MONEY, 0, false},
        {BTC_MAX_MONEY - 1000, BTC_MAX_MONEY, BTC_MAX_MONEY, true},
        {BTC_MAX_MONEY - 1000, BTC_MAX_MONEY, BTC_MAX_MONEY / 1000, false}};
    btc_tx* tx;
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        btc_txbuilder* builder = simple_builder(tests[i].fee + 1000, 1000);
        if (tests[i].max_fee >= 0)
            u_assert_int_eq(btc_txbuilder_set_fee_limit(builder, tests[i].max_fee, tests[i].max_rate), BTC_OK);
        if (tests[i].ok) {
            u_assert_int_eq(btc_txbuilder_sign(builder, &tx), BTC_OK);
            btc_tx_free(tx);
        } else {
            u_assert_int_eq(fails_with(builder, BTC_ERR_FEE_TOO_HIGH), 1);
        }
        btc_txbuilder_free(builder);
    }

    /* the limit for the total fee: more than 0.1 BTC with a rate below 10,000 sat/vB */
    btc_txbuilder* builder = btc_txbuilder_new(chain);
    for (uint32_t i = 0; i < 20; i++)
        btc_txbuilder_add_input(builder, txid_of(1), i, 1000000, address_of(0, BTC_ADDRESS_P2WPKH));
    btc_txbuilder_add_output(builder, address_of(0, BTC_ADDRESS_P2WPKH), 9999999);
    u_assert_int_eq(fails_with(builder, BTC_ERR_FEE_TOO_HIGH), 1);
    btc_txbuilder_free(builder);

    /* a rate with change */
    builder = simple_builder(100000000, 1000);
    btc_txbuilder_set_change(builder, address_of(0, BTC_ADDRESS_P2WPKH), BTC_TXBUILDER_MAX_FEE_RATE);
    u_assert_int_eq(btc_txbuilder_sign(builder, &tx), BTC_OK);
    btc_tx_free(tx);
    btc_txbuilder_set_change(builder, address_of(0, BTC_ADDRESS_P2WPKH), BTC_TXBUILDER_MAX_FEE_RATE + 1000);
    u_assert_int_eq(fails_with(builder, BTC_ERR_FEE_TOO_HIGH), 1);
    btc_txbuilder_free(builder);
}

/* a failed call makes the builder useless */
#define CHECK_CALL(CALL, ERROR)                          \
    do {                                                 \
        btc_txbuilder* b = simple_builder(60000, 50000); \
        u_assert_int_eq((CALL), (ERROR));                \
        u_assert_int_eq(fails_with(b, (ERROR)), 1);      \
        /* the first error stays */                      \
        btc_txbuilder_add_data(b, NULL, 0);              \
        btc_txbuilder_add_output(b, "", 1);              \
        btc_txbuilder_set_locktime(b, 1);                \
        u_assert_int_eq(fails_with(b, (ERROR)), 1);      \
        btc_txbuilder_free(b);                           \
    } while (0)

void test_txbuilder_errors(void)
{
    static const uint8_t data[81] = {0};
    static const btc_key invalid_key = {{0}};
    const char* address = address_of(0, BTC_ADDRESS_P2WPKH);
    const char* mainnet = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    const uint8_t* txid = txid_of(1);

    /* the same transaction, but another output */
    btc_txbuilder* builder = simple_builder(60000, 50000);
    u_assert_int_eq(btc_txbuilder_add_input(builder, txid, 1, 1, address), BTC_OK);
    btc_txbuilder_free(builder);
    CHECK_CALL(btc_txbuilder_add_input(b, txid, 0, 1, address), BTC_ERR_DUPLICATE_INPUT);
    CHECK_CALL(btc_txbuilder_add_input(b, txid, 1, -1, address), BTC_ERR_INVALID_AMOUNT);
    CHECK_CALL(btc_txbuilder_add_input(b, txid, 1, BTC_MAX_MONEY + 1, address), BTC_ERR_INVALID_AMOUNT);
    CHECK_CALL(btc_txbuilder_add_input(b, txid, 1, INT64_MAX, address), BTC_ERR_INVALID_AMOUNT);
    CHECK_CALL(btc_txbuilder_add_input(b, txid, 1, BTC_MAX_MONEY - 60000 + 1, address), BTC_ERR_INVALID_AMOUNT);
    CHECK_CALL(btc_txbuilder_add_input(b, txid, 1, 1, mainnet), BTC_ERR_WRONG_NETWORK);
    CHECK_CALL(btc_txbuilder_add_input(b, txid, 1, 1, "x"), BTC_ERR_INVALID_ADDRESS);
    CHECK_CALL(btc_txbuilder_add_input(b, txid, 1, 1, NULL), BTC_ERR_INVALID_ARGUMENT);
    CHECK_CALL(btc_txbuilder_add_input(b, NULL, 1, 1, address), BTC_ERR_INVALID_ARGUMENT);
    /* P2WSH, a future version, P2A */
    CHECK_CALL(btc_txbuilder_add_input(b, txid, 1, 1, "bcrt1qdg3myrgvzw7ml9q0ejxhlkyxm7vl9r56yzkfgvzclrf4hkpx9yfqhpsuks"), BTC_ERR_UNSUPPORTED_SCRIPT);
    CHECK_CALL(btc_txbuilder_add_input(b, txid, 1, 1, "bcrt1pfeesnyr2tx"), BTC_ERR_UNSUPPORTED_SCRIPT);
    CHECK_CALL(btc_txbuilder_add_input_script(b, txid, 1, 1, NULL), BTC_ERR_INVALID_ARGUMENT);

    CHECK_CALL(btc_txbuilder_add_output(b, address, -1), BTC_ERR_INVALID_AMOUNT);
    CHECK_CALL(btc_txbuilder_add_output(b, address, BTC_MAX_MONEY - 50000 + 1), BTC_ERR_INVALID_AMOUNT);
    CHECK_CALL(btc_txbuilder_add_output(b, address, INT64_MAX), BTC_ERR_INVALID_AMOUNT);
    CHECK_CALL(btc_txbuilder_add_output(b, mainnet, 1), BTC_ERR_WRONG_NETWORK);
    CHECK_CALL(btc_txbuilder_add_output(b, NULL, 1), BTC_ERR_INVALID_ARGUMENT);
    CHECK_CALL(btc_txbuilder_add_output_script(b, NULL, 1), BTC_ERR_INVALID_ARGUMENT);
    CHECK_CALL(btc_txbuilder_add_data(b, NULL, 1), BTC_ERR_INVALID_ARGUMENT);
    CHECK_CALL(btc_txbuilder_add_data(b, data, 0), BTC_ERR_INVALID_ARGUMENT);
    CHECK_CALL(btc_txbuilder_add_data(b, data, 81), BTC_ERR_INVALID_ARGUMENT);
    CHECK_CALL(btc_txbuilder_set_change(b, address, -1), BTC_ERR_INVALID_ARGUMENT);
    CHECK_CALL(btc_txbuilder_set_change(b, address, BTC_MAX_MONEY / 1000 + 1), BTC_ERR_INVALID_ARGUMENT);
    CHECK_CALL(btc_txbuilder_set_change(b, mainnet, 1000), BTC_ERR_WRONG_NETWORK);
    CHECK_CALL(btc_txbuilder_set_change(b, NULL, 1000), BTC_ERR_INVALID_ARGUMENT);
    CHECK_CALL(btc_txbuilder_set_fee_limit(b, -1, 1000), BTC_ERR_INVALID_ARGUMENT);
    CHECK_CALL(btc_txbuilder_set_fee_limit(b, 1000, -1), BTC_ERR_INVALID_ARGUMENT);
    CHECK_CALL(btc_txbuilder_set_fee_limit(b, BTC_MAX_MONEY + 1, 1000), BTC_ERR_INVALID_ARGUMENT);
    CHECK_CALL(btc_txbuilder_set_fee_limit(b, 1000, BTC_MAX_MONEY / 1000 + 1), BTC_ERR_INVALID_ARGUMENT);
    CHECK_CALL(btc_txbuilder_add_key(b, NULL), BTC_ERR_INVALID_ARGUMENT);
    CHECK_CALL(btc_txbuilder_add_key(b, &invalid_key), BTC_ERR_INVALID_KEY);
}

/* an output to somebody else can't be below the dust limit, unless the caller wants that */
void test_txbuilder_dust(void)
{
    static const struct {
        const char* script;
        int64_t dust;
    } tests[] = {
        {"76a914000102030405060708090a0b0c0d0e0f1011121388ac", 546},
        {"a914000102030405060708090a0b0c0d0e0f1011121387", 540},
        {"0014000102030405060708090a0b0c0d0e0f10111213", 294},
        {"5120000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", 330},
        {"51024e73", 240},
        {"6a03010203", 0}}; /* nobody can spend it, so 0 is right */
    btc_tx* tx;
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        const size_t size = strlen(tests[i].script) / 2;
        cstring* script = cstr_new_buf(u_hex_to_uint8(tests[i].script), size);
        btc_txbuilder* builder = simple_builder(60000, 50000);
        u_assert_int_eq(btc_txbuilder_add_output_script(builder, script, tests[i].dust), BTC_OK);
        u_assert_int_eq(btc_txbuilder_sign(builder, &tx), BTC_OK);
        u_assert_int_eq(tx->vout->len, 2);
        btc_tx_free(tx);
        if (tests[i].dust > 0) {
            /* the refused output is not in the transaction, and there is no transaction any more */
            u_assert_int_eq(btc_txbuilder_add_output_script(builder, script, tests[i].dust - 1), BTC_ERR_DUST);
            u_assert_int_eq(fails_with(builder, BTC_ERR_DUST), 1);
            /* allowing it afterwards doesn't repair that */
            u_assert_int_eq(btc_txbuilder_allow_dust(builder, true), BTC_OK);
            u_assert_int_eq(fails_with(builder, BTC_ERR_DUST), 1);
            btc_txbuilder_free(builder);

            builder = simple_builder(60000, 50000);
            u_assert_int_eq(btc_txbuilder_allow_dust(builder, true), BTC_OK);
            u_assert_int_eq(btc_txbuilder_add_output_script(builder, script, tests[i].dust - 1), BTC_OK);
            u_assert_int_eq(btc_txbuilder_add_output_script(builder, script, 0), BTC_OK);
            u_assert_int_eq(btc_txbuilder_add_output_script(builder, script, -1), BTC_ERR_INVALID_AMOUNT);
            btc_txbuilder_free(builder);

            builder = simple_builder(60000, 50000);
            btc_txbuilder_allow_dust(builder, true);
            btc_txbuilder_add_output_script(builder, script, tests[i].dust - 1);
            u_assert_int_eq(btc_txbuilder_sign(builder, &tx), BTC_OK);
            u_assert_int_eq(((const btc_tx_out*)vector_idx(tx->vout, 1))->value == tests[i].dust - 1, true);
            btc_tx_free(tx);
            u_assert_int_eq(btc_txbuilder_allow_dust(builder, false), BTC_OK);
            u_assert_int_eq(btc_txbuilder_add_output_script(builder, script, 0), BTC_ERR_DUST);
        }
        btc_txbuilder_free(builder);
        cstr_free(script, true);
    }

    /* with an address */
    const char* address = address_of(0, BTC_ADDRESS_P2WPKH);
    CHECK_CALL(btc_txbuilder_add_output(b, address, 293), BTC_ERR_DUST);
    CHECK_CALL(btc_txbuilder_add_output(b, address, 0), BTC_ERR_DUST);

    /* the change never goes below the limit */
    int64_t fee, change;
    btc_txbuilder* builder = simple_builder(50000 + 110 + 31 + 293, 50000);
    btc_txbuilder_allow_dust(builder, true);
    btc_txbuilder_set_change(builder, address, 1000);
    u_assert_int_eq(btc_txbuilder_get_fee(builder, &fee, &change, NULL), BTC_OK);
    u_assert_int_eq(fee == 110 + 31 + 293 && change == 0, true);
    btc_txbuilder_free(builder);
}

static uint32_t next_random[2];

static bool next_random_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)update_seed;
    for (uint32_t i = 0; i < len; i++)
        buf[i] = ((const uint8_t*)next_random)[i % sizeof(next_random)];
    return true;
}

static uint32_t locktime_of(const btc_txbuilder* builder)
{
    btc_tx* tx;
    if (btc_txbuilder_create(builder, &tx) != BTC_OK)
        return 0xffffffff;
    const uint32_t locktime = tx->locktime;
    btc_tx_free(tx);
    return locktime;
}

void test_txbuilder_fee_sniping(void)
{
    static const btc_rnd_mapper next_random_mapper = {fixed_random_init, next_random_bytes};
    static const btc_rnd_mapper no_random = {fixed_random_init, no_random_bytes};
    static const struct {
        uint32_t random[2];
        uint32_t height, locktime;
    } tests[] = {
        {{1, 99}, 900000, 900000},
        {{9, 99}, 900000, 900000},
        {{255, 99}, 900000, 900000},
        {{0, 0}, 900000, 900000},
        {{0, 1}, 900000, 899999},
        {{250, 99}, 900000, 899901},
        {{10, 100}, 900000, 900000},
        {{10, 255}, 900000, 899945},
        {{4294967290, 4294967295}, 900000, 899905}, /* all 32 bits count */
        {{256, 1}, 900000, 900000},
        {{0, 99}, 100, 1},
        {{0, 99}, 99, 0},
        {{0, 99}, 98, 0}, /* no overflow below 0 */
        {{0, 99}, 0, 0},
        {{1, 0}, 0, 0},
        {{1, 0}, 499999999, 499999999}};
    btc_tx* tx;
    btc_rnd_set_mapper(next_random_mapper);
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        btc_txbuilder* builder = simple_builder(60000, 50000);
        memcpy(next_random, tests[i].random, sizeof(next_random));
        const btc_error error = btc_txbuilder_prevent_fee_sniping(builder, tests[i].height);
        u_assert_int_eq(error, BTC_OK);
        u_assert_uint32_eq(locktime_of(builder), tests[i].locktime);
        btc_txbuilder_free(builder);
    }
    btc_rnd_set_mapper_default();

    /* the lock time is only active with this sequence, and the signed transaction has the same */
    btc_txbuilder* builder = simple_builder(60000, 50000);
    u_assert_int_eq(btc_txbuilder_prevent_fee_sniping(builder, 900000), BTC_OK);
    const uint32_t locktime = locktime_of(builder);
    u_assert_int_eq(locktime <= 900000 && locktime > 900000 - 100, true);
    u_assert_int_eq(btc_txbuilder_sign(builder, &tx), BTC_OK);
    u_assert_uint32_eq(tx->locktime, locktime);
    u_assert_int_eq(((const btc_tx_in*)vector_idx(tx->vin, 0))->sequence != 0xffffffff, true);
    btc_tx_free(tx);
    /* the last call counts */
    btc_txbuilder_set_locktime(builder, 5);
    u_assert_uint32_eq(locktime_of(builder), 5);
    btc_txbuilder_free(builder);

    /* from here on, it would be a time */
    CHECK_CALL(btc_txbuilder_prevent_fee_sniping(b, 500000000), BTC_ERR_INVALID_ARGUMENT);
    CHECK_CALL(btc_txbuilder_prevent_fee_sniping(b, 0xffffffff), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_txbuilder_prevent_fee_sniping(NULL, 1), BTC_ERR_INVALID_ARGUMENT);
    builder = simple_builder(60000, 50000);
    btc_rnd_set_mapper(no_random);
    const btc_error error = btc_txbuilder_prevent_fee_sniping(builder, 1);
    btc_rnd_set_mapper_default();
    u_assert_int_eq(error, BTC_ERR_RANDOM);
    u_assert_int_eq(fails_with(builder, BTC_ERR_RANDOM), 1);
    btc_txbuilder_free(builder);
}

/* what is only noticed when the transaction is created or signed */
void test_txbuilder_refused(void)
{
    static const btc_rnd_mapper no_random = {fixed_random_init, no_random_bytes};
    btc_tx* tx;
    int64_t fee;
    btc_txbuilder* builder;

    u_assert_is_null(btc_txbuilder_new(NULL));
    btc_txbuilder_free(NULL);
    u_assert_int_eq(fails_with(NULL, BTC_ERR_INVALID_ARGUMENT), 1);
    u_assert_int_eq(btc_txbuilder_add_input(NULL, txid_of(1), 0, 1, address_of(0, BTC_ADDRESS_P2PKH)), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_txbuilder_add_input_script(NULL, txid_of(1), 0, 1, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_txbuilder_add_output(NULL, address_of(0, BTC_ADDRESS_P2PKH), 1), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_txbuilder_add_output_script(NULL, NULL, 1), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_txbuilder_allow_dust(NULL, true), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_txbuilder_add_data(NULL, txid_of(1), 1), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_txbuilder_set_change(NULL, address_of(0, BTC_ADDRESS_P2PKH), 1), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_txbuilder_set_fee_limit(NULL, 1, 1), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_txbuilder_set_sequence(NULL, 1), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_txbuilder_set_locktime(NULL, 1), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_txbuilder_add_key(NULL, &keys[0]), BTC_ERR_INVALID_ARGUMENT);

    /* no inputs, no outputs */
    builder = btc_txbuilder_new(chain);
    u_assert_int_eq(fails_with(builder, BTC_ERR_INVALID_ARGUMENT), 1);
    u_assert_int_eq(btc_txbuilder_add_output(builder, address_of(0, BTC_ADDRESS_P2PKH), 1000), BTC_OK);
    u_assert_int_eq(fails_with(builder, BTC_ERR_INVALID_ARGUMENT), 1);
    btc_txbuilder_free(builder);
    builder = btc_txbuilder_new(chain);
    u_assert_int_eq(btc_txbuilder_add_input(builder, txid_of(1), 0, 1000, address_of(0, BTC_ADDRESS_P2PKH)), BTC_OK);
    u_assert_int_eq(fails_with(builder, BTC_ERR_INVALID_ARGUMENT), 1);
    /* this isn't a mistake of a single call, so the builder can still be used */
    u_assert_int_eq(btc_txbuilder_add_output(builder, address_of(0, BTC_ADDRESS_P2PKH), 1001), BTC_OK);
    u_assert_int_eq(fails_with(builder, BTC_ERR_INSUFFICIENT_FUNDS), 1);
    u_assert_int_eq(btc_txbuilder_add_input(builder, txid_of(2), 0, 1, address_of(0, BTC_ADDRESS_P2PKH)), BTC_OK);
    u_assert_int_eq(btc_txbuilder_get_fee(builder, &fee, NULL, NULL), BTC_OK);
    u_assert_int_eq(fee == 0, true);

    /* without a key, with the wrong one, with the right one */
    u_assert_int_eq(btc_txbuilder_sign(builder, &tx), BTC_ERR_NO_KEY);
    u_assert_is_null(tx);
    u_assert_int_eq(btc_txbuilder_add_key(builder, &keys[1]), BTC_OK);
    u_assert_int_eq(btc_txbuilder_sign(builder, &tx), BTC_ERR_NO_KEY);
    u_assert_is_null(tx);
    u_assert_int_eq(btc_txbuilder_add_key(builder, &keys[0]), BTC_OK);
    u_assert_int_eq(btc_txbuilder_sign(builder, &tx), BTC_OK);
    btc_tx_free(tx);
    /* one of three inputs has another key, so none of them is signed */
    const char* other = "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6";
    u_assert_int_eq(btc_txbuilder_add_input(builder, txid_of(3), 0, 1, other), BTC_OK);
    u_assert_int_eq(btc_txbuilder_sign(builder, &tx), BTC_ERR_NO_KEY);
    u_assert_is_null(tx);
    u_assert_int_eq(btc_txbuilder_create(builder, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_txbuilder_sign(builder, NULL), BTC_ERR_INVALID_ARGUMENT);
    btc_txbuilder_free(builder);

    /* a P2SH address that isn't the P2SH-P2WPKH of a key */
    static const uint160 hash = {1, 2, 3};
    cstring* script = cstr_new_sz(23);
    btc_script_build_p2sh(script, hash);
    builder = btc_txbuilder_new(chain);
    u_assert_int_eq(btc_txbuilder_add_input_script(builder, txid_of(1), 0, 1000, script), BTC_OK);
    u_assert_int_eq(btc_txbuilder_add_output_script(builder, script, 1000), BTC_OK);
    u_assert_int_eq(btc_txbuilder_add_key(builder, &keys[0]), BTC_OK);
    u_assert_int_eq(btc_txbuilder_sign(builder, &tx), BTC_ERR_NO_KEY);
    btc_txbuilder_free(builder);
    cstr_free(script, true);

    /* only Schnorr signatures need random numbers */
    for (int i = 0; i < 2; i++) {
        builder = btc_txbuilder_new(chain);
        btc_txbuilder_add_input(builder, txid_of(1), 0, 1000, address_of(0, i ? BTC_ADDRESS_P2TR : BTC_ADDRESS_P2WPKH));
        btc_txbuilder_add_output(builder, address_of(0, BTC_ADDRESS_P2PKH), 1000);
        btc_txbuilder_add_key(builder, &keys[0]);
        btc_rnd_set_mapper(no_random);
        const btc_error error = btc_txbuilder_sign(builder, &tx);
        btc_rnd_set_mapper_default();
        u_assert_int_eq(error, i ? BTC_ERR_SIGNING_FAILED : BTC_OK);
        u_assert_int_eq(tx == NULL, i);
        btc_tx_free(tx);
        btc_txbuilder_free(builder);
    }
}

/* the limit for standard transactions is a weight of 400,000 */
void test_txbuilder_large(void)
{
    /* 10 + 2 * 34 virtual bytes, and 2 for the number of inputs, and 147 for each: 679 inputs have a weight of 399,572 */
    btc_txbuilder* builder = btc_txbuilder_new(chain);
    const char* address = address_of(0, BTC_ADDRESS_P2PKH);
    const uint8_t* txid = txid_of(1);
    size_t vsize;
    btc_txbuilder_add_output(builder, address, 1000);
    btc_txbuilder_add_output(builder, address, 1000);
    for (uint32_t i = 0; i < 679; i++)
        btc_txbuilder_add_input(builder, txid, i, 1000, address);
    u_assert_int_eq(btc_txbuilder_get_fee(builder, NULL, NULL, &vsize), BTC_OK);
    u_assert_int_eq(vsize, 10 + 2 + 2 * 34 + 679 * 147);

    /* the change output has 34 bytes, 70 bytes of data have 81 */
    static const uint8_t data[70] = {0};
    u_assert_int_eq(btc_txbuilder_add_data(builder, data, sizeof(data)), BTC_OK);
    u_assert_int_eq(btc_txbuilder_get_fee(builder, NULL, NULL, &vsize), BTC_OK);
    u_assert_int_eq(btc_txbuilder_set_change(builder, address, 1000), BTC_OK);
    u_assert_int_eq(fails_with(builder, BTC_ERR_TX_TOO_LARGE), 1);
    btc_txbuilder_free(builder);

    /* an output with 9 bytes and a script of 98: exactly 400,000. One byte more is too much */
    for (size_t size = 98; size <= 99; size++) {
        cstring* script = cstr_new_sz(size);
        cstr_resize(script, size);
        memset(script->str, 0, size);
        builder = btc_txbuilder_new(chain);
        btc_txbuilder_add_output(builder, address, 1000);
        btc_txbuilder_add_output(builder, address, 1000);
        for (uint32_t i = 0; i < 679; i++)
            btc_txbuilder_add_input(builder, txid, i, 1000, address);
        btc_txbuilder_allow_dust(builder, true); /* no satoshis are left for this output */
        btc_txbuilder_add_output_script(builder, script, 0);
        if (size == 98) {
            u_assert_int_eq(btc_txbuilder_get_fee(builder, NULL, NULL, &vsize), BTC_OK);
            u_assert_int_eq(4 * vsize, BTC_MAX_STANDARD_TX_WEIGHT);
        } else {
            u_assert_int_eq(fails_with(builder, BTC_ERR_TX_TOO_LARGE), 1);
        }
        btc_txbuilder_free(builder);
        cstr_free(script, true);
    }

    builder = btc_txbuilder_new(chain);
    btc_txbuilder_add_output(builder, address, 1000);
    for (uint32_t i = 0; i < 680; i++)
        btc_txbuilder_add_input(builder, txid, i, 1000, address);
    u_assert_int_eq(fails_with(builder, BTC_ERR_TX_TOO_LARGE), 1);
    btc_txbuilder_free(builder);
}

void test_script_dust_limit(void)
{
    /* GetDustThreshold in Bitcoin Core, with the default of 3,000 satoshis per 1,000 virtual bytes */
    static const struct {
        size_t len;
        const char* start;
        int64_t dust;
    } tests[] = {
        {0, "", 471},                                  /* 9 + 148 */
        {25, "76a914", 546},                           /* P2PKH */
        {23, "a914", 540},                             /* P2SH */
        {22, "0014", 294},                             /* P2WPKH */
        {34, "0020", 330},                             /* P2WSH */
        {34, "5120", 330},                             /* P2TR */
        {4, "51024e73", 240},                          /* P2A */
        {35, "21", 576},                               /* public key */
        {5, "6a03", 0},                                /* OP_RETURN */
        {252, "51", 3 * (9 + 252 + 148)},
        {253, "51", 3 * (11 + 253 + 148)},
        {10000, "51", 3 * (11 + 10000 + 148)},
        {10001, "51", 0}};                             /* can't be spent */
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        cstring* script = cstr_new_sz(0);
        u_assert_int_eq(cstr_resize(script, tests[i].len), true);
        memset(script->str, 0, script->len);
        if (script->len)
            memcpy(script->str, u_hex_to_uint8(tests[i].start), strlen(tests[i].start) / 2);
        u_assert_int_eq((int)btc_script_get_dust_limit(script), (int)tests[i].dust);
        cstr_free(script, true);
    }
}
