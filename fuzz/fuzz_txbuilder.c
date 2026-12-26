/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Fuzz target for the transaction builder. The input is a list of calls: one byte
   selects the function, and the bytes after it are the parameters. */

#include <btc/address.h>
#include <btc/ecc.h>
#include <btc/serialize.h>
#include <btc/txbuilder.h>

#include <string.h>

#include "fuzz.h"

static const btc_key keys[2] = {{{1, 2, 3}}, {{4, 5, 6}}};
static char addresses[8][BTC_ADDRESS_MAX_SIZE]; /* all types of both keys */
static const char* const other_addresses[] = {
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",                       /* mainnet */
    "bcrt1qdg3myrgvzw7ml9q0ejxhlkyxm7vl9r56yzkfgvzclrf4hkpx9yfqhpsuks", /* P2WSH */
    "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6", /* the key of somebody else */
    "bcrt1pfeesnyr2tx",
    "",
};

/* what the builder should have, counted a second time */
struct state {
    btc_txbuilder* builder;
    btc_error error; /* the first one */
    size_t inputs, outputs;
    int64_t in, out;
    bool allow_dust;
    bool has_position; /* of the change */
    size_t position;
    bool has_key[2];
    bool needs_key[2], needs_other_key;
};

static const char* read_address(struct const_buffer* buf, int* index)
{
    uint8_t byte = 0;
    deser_bytes(&byte, buf, 1);
    *index = byte % 16;
    if (*index < 8)
        return addresses[*index];
    return other_addresses[(*index - 8) % (sizeof(other_addresses) / sizeof(other_addresses[0]))];
}

/* 2 bytes are enough for most amounts, the others get all bits */
static int64_t read_amount(struct const_buffer* buf)
{
    uint8_t large = 0;
    uint16_t small = 0;
    int64_t amount = 0;
    deser_bytes(&large, buf, 1);
    if (large < 0xf0) {
        deser_u16(&small, buf);
        return (int64_t)small << (large % 32);
    }
    deser_s64(&amount, buf);
    return amount;
}

/* an output below the limit is refused, and only that */
static void check_dust(const struct state* s, btc_error error, const cstring* script, int64_t amount)
{
    const bool is_dust = amount < btc_script_get_dust_limit(script);
    FUZZ_CHECK(error != BTC_OK || s->allow_dust || !is_dust);
    FUZZ_CHECK(error != BTC_ERR_DUST || (!s->allow_dust && is_dust && amount >= 0));
}

static void call(struct state* s, uint8_t function, struct const_buffer* buf)
{
    btc_error error = BTC_OK;
    int index;
    int64_t amount, rate;
    const char* address;
    uint8_t byte = 0;

    if (function < 100) {
        /* the most important one */
        uint256 txid = {0};
        deser_bytes(&byte, buf, 1);
        txid[0] = byte / 16;
        address = read_address(buf, &index);
        amount = read_amount(buf);
        error = btc_txbuilder_add_input(s->builder, txid, byte % 16, amount, address);
        if (!error) {
            FUZZ_CHECK(amount >= 0 && (index < 8 || strcmp(address, other_addresses[2]) == 0));
            s->inputs++;
            s->in += amount;
            if (index < 8)
                s->needs_key[index / 4] = true;
            else
                s->needs_other_key = true;
        }
    } else if (function < 170) {
        address = read_address(buf, &index);
        amount = read_amount(buf);
        error = btc_txbuilder_add_output(s->builder, address, amount);
        cstring* script = cstr_new_sz(0);
        if (btc_address_to_script(address, &btc_chainparams_regtest, script) == BTC_OK)
            check_dust(s, error, script, amount);
        cstr_free(script, true);
        if (!error) {
            FUZZ_CHECK(amount >= 0 && strcmp(address, "") != 0 && strcmp(address, other_addresses[0]) != 0);
            s->outputs++;
            s->out += amount;
        }
    } else if (function < 200) {
        address = read_address(buf, &index);
        rate = read_amount(buf);
        error = btc_txbuilder_set_change(s->builder, address, rate);
    } else if (function < 220) {
        deser_bytes(&byte, buf, 1);
        error = btc_txbuilder_add_key(s->builder, &keys[byte % 2]);
        FUZZ_CHECK(!error);
        s->has_key[byte % 2] = true;
    } else if (function < 230) {
        uint8_t data[256] = {0};
        deser_bytes(&byte, buf, 1);
        error = btc_txbuilder_add_data(s->builder, data, byte);
        FUZZ_CHECK((error == BTC_OK) == (byte >= 1 && byte <= 80));
        s->outputs += !error;
    } else if (function < 240) {
        amount = read_amount(buf);
        rate = read_amount(buf);
        error = btc_txbuilder_set_fee_limit(s->builder, amount, rate);
    } else if (function < 250) {
        uint32_t number = 0;
        deser_u32(&number, buf);
        error = function % 2 ? btc_txbuilder_set_sequence(s->builder, number) : btc_txbuilder_set_locktime(s->builder, number);
        FUZZ_CHECK(!error);
    } else if (function < 252) {
        s->allow_dust = function % 2;
        error = btc_txbuilder_allow_dust(s->builder, s->allow_dust);
        FUZZ_CHECK(!error);
    } else if (function < 253) {
        deser_bytes(&byte, buf, 1);
        error = btc_txbuilder_set_change_position(s->builder, byte);
        FUZZ_CHECK(!error);
        s->has_position = true;
        s->position = byte;
    } else if (function < 254) {
        uint32_t height = 0;
        deser_u32(&height, buf);
        error = btc_txbuilder_prevent_fee_sniping(s->builder, height);
        FUZZ_CHECK((error == BTC_OK) == (height < 500000000));
    } else {
        cstring* script = cstr_new_sz(0);
        deser_bytes(&byte, buf, 1);
        cstr_resize(script, byte < buf->len ? byte : buf->len);
        deser_bytes(script->str, buf, script->len);
        amount = read_amount(buf);
        error = btc_txbuilder_add_output_script(s->builder, script, amount);
        check_dust(s, error, script, amount);
        if (!error) {
            s->outputs++;
            s->out += amount;
        }
        cstr_free(script, true);
    }
    if (!s->error)
        s->error = error;
}

static void check_result(const struct state* s)
{
    int64_t fee = -1, change = -1, out = 0;
    size_t vsize = 0, change_position = 0;
    btc_tx *tx = NULL, *signed_tx = NULL;
    uint256 txid, signed_txid;

    const btc_error error = btc_txbuilder_get_fee(s->builder, &fee, &change, &vsize);
    FUZZ_CHECK(btc_txbuilder_create(s->builder, &tx) == error && (tx == NULL) == (error != BTC_OK));
    FUZZ_CHECK(!s->error || error == s->error);
    const btc_error position_error = btc_txbuilder_get_change_position(s->builder, &change_position);
    FUZZ_CHECK((position_error == BTC_OK) == (change_position != SIZE_MAX));
    if (error) {
        FUZZ_CHECK(position_error == error);
        FUZZ_CHECK(fee == 0 && change == 0 && vsize == 0);
        FUZZ_CHECK(btc_txbuilder_sign(s->builder, &signed_tx) == error && !signed_tx);
        return;
    }

    /* nothing gets lost */
    FUZZ_CHECK(fee >= 0 && change >= 0 && s->in == s->out + change + fee);
    FUZZ_CHECK(tx->vin->len == s->inputs && s->inputs > 0 && tx->vout->len == s->outputs + (change > 0) && tx->vout->len > 0);
    for (size_t i = 0; i < tx->vout->len; i++)
        out += ((const btc_tx_out*)vector_idx(tx->vout, i))->value;
    FUZZ_CHECK(out == s->out + change);
    FUZZ_CHECK(position_error == (change > 0 ? BTC_OK : BTC_ERR_NOT_FOUND));
    if (change > 0) {
        FUZZ_CHECK(change_position < tx->vout->len);
        FUZZ_CHECK(((const btc_tx_out*)vector_idx(tx->vout, change_position))->value == change);
        FUZZ_CHECK(!s->has_position || change_position == (s->position < s->outputs ? s->position : s->outputs));
    }

    const btc_error sign_error = btc_txbuilder_sign(s->builder, &signed_tx);
    const bool has_keys = !s->needs_other_key && (s->has_key[0] || !s->needs_key[0]) && (s->has_key[1] || !s->needs_key[1]);
    FUZZ_CHECK(sign_error == (has_keys ? BTC_OK : BTC_ERR_NO_KEY));
    FUZZ_CHECK((signed_tx == NULL) == (sign_error != BTC_OK));
    if (signed_tx) {
        /* the fee pays for the real size, and every input has a signature. It is rarely shorter
           than 70 bytes, so 8 bytes less would be a mistake in the calculation */
        const size_t size = btc_tx_get_vsize(signed_tx);
        FUZZ_CHECK(size <= vsize && vsize - size <= 8 * s->inputs);
        bool has_script_sig = false;
        for (size_t i = 0; i < signed_tx->vin->len; i++) {
            const btc_tx_in* in = vector_idx(signed_tx->vin, i);
            const bool script_sig = in->script_sig && in->script_sig->len > 0;
            FUZZ_CHECK(script_sig || in->witness_stack->len > 0);
            has_script_sig = has_script_sig || script_sig;
        }
        FUZZ_CHECK(signed_tx->vout->len == tx->vout->len);
        for (size_t i = 0; i < tx->vout->len; i++)
            FUZZ_CHECK(((const btc_tx_out*)vector_idx(signed_tx->vout, i))->value == ((const btc_tx_out*)vector_idx(tx->vout, i))->value);
        btc_tx_hash(tx, txid);
        btc_tx_hash(signed_tx, signed_txid);
        FUZZ_CHECK((memcmp(txid, signed_txid, sizeof(txid)) == 0) == !has_script_sig);
    }
    btc_tx_free(signed_tx);
    btc_tx_free(tx);
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    FUZZ_CHECK(btc_ecc_start());
    for (int i = 0; i < 8; i++) {
        btc_pubkey pubkey;
        FUZZ_CHECK(btc_pubkey_from_key(&keys[i / 4], &pubkey));
        FUZZ_CHECK(btc_address_from_pubkey(&pubkey, (btc_address_type)(i % 4), &btc_chainparams_regtest, addresses[i], sizeof(addresses[i])) == BTC_OK);
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    struct const_buffer buf = {data, size};
    struct state s;
    uint8_t function;
    memset(&s, 0, sizeof(s));
    if (size > 1024)
        return 0; /* only slow */
    s.builder = btc_txbuilder_new(&btc_chainparams_regtest);
    while (deser_bytes(&function, &buf, 1))
        call(&s, function, &buf);
    check_result(&s);
    btc_txbuilder_free(s.builder);
    return 0;
}
