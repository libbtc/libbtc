/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The builder only uses public functions of the library. Its data is modelled after a PSBT
   (BIP174): a transaction without signatures, and the spent output of each input. */

#include <btc/txbuilder.h>

#include <string.h>

#include <btc/address.h>
#include <btc/memory.h>
#include <btc/random.h>
#include <btc/script.h>
#include <btc/vector.h>

/* A fee rate can't be larger. It is multiplied with the size, and this is far below an overflow */
#define MAX_RATE (BTC_MAX_MONEY / 1000)

/* a lock time is a height below this number, and a time from there on */
#define LOCKTIME_THRESHOLD 500000000

#define KEY_SCRIPTS (BTC_ADDRESS_P2TR + 1)

/* a private key and the outputs that belong to it */
typedef struct {
    btc_key key;
    cstring* scripts[KEY_SCRIPTS];
} builder_key;

struct btc_txbuilder_ {
    const btc_chainparams* chain;
    btc_error error; /* the first one */
    btc_tx* tx;      /* without signatures and without the change */
    vector* spent_outputs;
    vector* keys;
    int64_t total_in, total_out;
    cstring* change_script; /* or NULL */
    uint64_t change_random; /* for the position of the change */
    bool has_change_random, has_change_position;
    size_t change_position;
    int64_t fee_rate;
    int64_t max_fee, max_fee_rate;
    uint32_t sequence;
    bool allow_dust;
};

static void free_output(void* output)
{
    btc_tx_out_free(output);
}

static void free_key(void* data)
{
    builder_key* key = data;
    for (int i = 0; i < KEY_SCRIPTS; i++)
        cstr_free(key->scripts[i], true);
    btc_privkey_cleanse(&key->key);
    btc_free(key);
}

btc_txbuilder* btc_txbuilder_new(const btc_chainparams* chain)
{
    if (!chain)
        return NULL;
    btc_txbuilder* builder = btc_calloc(1, sizeof(*builder));
    builder->chain = chain;
    builder->tx = btc_tx_new();
    builder->tx->version = 2;
    builder->spent_outputs = vector_new(1, free_output);
    builder->keys = vector_new(1, free_key);
    builder->max_fee = BTC_TXBUILDER_MAX_FEE;
    builder->max_fee_rate = BTC_TXBUILDER_MAX_FEE_RATE;
    builder->sequence = 0xfffffffd;
    return builder;
}

void btc_txbuilder_free(btc_txbuilder* builder)
{
    if (!builder)
        return;
    btc_tx_free(builder->tx);
    vector_free(builder->spent_outputs, true);
    vector_free(builder->keys, true);
    cstr_free(builder->change_script, true);
    btc_free(builder);
}

/* remembers the first error, returns the one of this call */
static btc_error result(btc_txbuilder* builder, btc_error error)
{
    if (builder && !builder->error)
        builder->error = error;
    return error;
}

static bool is_amount(int64_t amount)
{
    return amount >= 0 && amount <= BTC_MAX_MONEY;
}

/* The largest weight of the signature (and the rest of what is added by signing) for an input that
   spends this script. ECDSA signatures have up to 71 bytes with the hash type, because R and S are
   low. Returns 0 if the builder can't sign it. has_witness is not changed for P2PKH */
static size_t signature_weight(const cstring* script, bool* has_witness)
{
    enum { ITEMS = 1,
           SIG = 1 + 71,
           PUBKEY = 1 + BTC_ECKEY_COMPRESSED_LENGTH,
           SCHNORR_SIG = 1 + 64,
           P2WPKH_SCRIPT = 1 + 22 };
    const enum btc_tx_out_type type = btc_script_classify(script, NULL);
    if (type == BTC_TX_PUBKEYHASH)
        return 4 * (SIG + PUBKEY);
    if (type != BTC_TX_SCRIPTHASH && type != BTC_TX_WITNESS_V0_PUBKEYHASH && type != BTC_TX_WITNESS_V1_TAPROOT)
        return 0;
    *has_witness = true;
    if (type == BTC_TX_SCRIPTHASH)
        return 4 * P2WPKH_SCRIPT + ITEMS + SIG + PUBKEY;
    return type == BTC_TX_WITNESS_V0_PUBKEYHASH ? ITEMS + SIG + PUBKEY : ITEMS + SCHNORR_SIG;
}

static btc_error add_input(btc_txbuilder* builder, const uint256 txid, uint32_t vout, int64_t amount, const cstring* script)
{
    bool has_witness = false;
    if (!is_amount(amount) || !is_amount(builder->total_in + amount))
        return BTC_ERR_INVALID_AMOUNT;
    if (signature_weight(script, &has_witness) == 0)
        return BTC_ERR_UNSUPPORTED_SCRIPT;
    for (size_t i = 0; i < builder->tx->vin->len; i++) {
        const btc_tx_in* other = vector_idx(builder->tx->vin, i);
        if (other->prevout.n == vout && memcmp(other->prevout.hash, txid, sizeof(uint256)) == 0)
            return BTC_ERR_DUPLICATE_INPUT;
    }

    btc_tx_in* tx_in = btc_tx_in_new();
    memcpy(tx_in->prevout.hash, txid, sizeof(uint256));
    tx_in->prevout.n = vout;
    tx_in->sequence = builder->sequence;
    vector_add(builder->tx->vin, tx_in);

    btc_tx_out* spent = btc_tx_out_new();
    spent->value = amount;
    spent->script_pubkey = cstr_new_cstr(script);
    vector_add(builder->spent_outputs, spent);
    builder->total_in += amount;
    return BTC_OK;
}

btc_error btc_txbuilder_add_input_script(btc_txbuilder* builder, const uint256 txid, uint32_t vout, int64_t amount, const cstring* script)
{
    if (!builder || !txid || !script)
        return result(builder, BTC_ERR_INVALID_ARGUMENT);
    return result(builder, add_input(builder, txid, vout, amount, script));
}

btc_error btc_txbuilder_add_input(btc_txbuilder* builder, const uint256 txid, uint32_t vout, int64_t amount, const char* address)
{
    if (!builder || !txid)
        return result(builder, BTC_ERR_INVALID_ARGUMENT);
    cstring* script = cstr_new_sz(34);
    btc_error error = btc_address_to_script(address, builder->chain, script);
    if (!error)
        error = add_input(builder, txid, vout, amount, script);
    cstr_free(script, true);
    return result(builder, error);
}

static btc_error add_output(btc_txbuilder* builder, const cstring* script, int64_t amount)
{
    if (!is_amount(amount) || !is_amount(builder->total_out + amount))
        return BTC_ERR_INVALID_AMOUNT;
    if (!builder->allow_dust && amount < btc_script_get_dust_limit(script))
        return BTC_ERR_DUST;
    btc_tx_out* tx_out = btc_tx_out_new();
    tx_out->value = amount;
    tx_out->script_pubkey = cstr_new_cstr(script);
    vector_add(builder->tx->vout, tx_out);
    builder->total_out += amount;
    return BTC_OK;
}

btc_error btc_txbuilder_add_output_script(btc_txbuilder* builder, const cstring* script, int64_t amount)
{
    if (!builder || !script)
        return result(builder, BTC_ERR_INVALID_ARGUMENT);
    return result(builder, add_output(builder, script, amount));
}

btc_error btc_txbuilder_add_output(btc_txbuilder* builder, const char* address, int64_t amount)
{
    if (!builder)
        return BTC_ERR_INVALID_ARGUMENT;
    cstring* script = cstr_new_sz(34);
    btc_error error = btc_address_to_script(address, builder->chain, script);
    if (!error)
        error = add_output(builder, script, amount);
    cstr_free(script, true);
    return result(builder, error);
}

btc_error btc_txbuilder_allow_dust(btc_txbuilder* builder, bool allow)
{
    if (!builder)
        return BTC_ERR_INVALID_ARGUMENT;
    builder->allow_dust = allow;
    return BTC_OK;
}

btc_error btc_txbuilder_add_data(btc_txbuilder* builder, const uint8_t* data, size_t size)
{
    if (!builder || !data || size == 0 || !btc_tx_add_data_out(builder->tx, 0, data, size))
        return result(builder, BTC_ERR_INVALID_ARGUMENT);
    return BTC_OK;
}

btc_error btc_txbuilder_set_change(btc_txbuilder* builder, const char* address, int64_t fee_rate)
{
    if (!builder || fee_rate < 0 || fee_rate > MAX_RATE)
        return result(builder, BTC_ERR_INVALID_ARGUMENT);
    if (!builder->change_script)
        builder->change_script = cstr_new_sz(34);
    builder->fee_rate = fee_rate;
    /* Now and not later, because all functions have to use the same position. If this fails, it is
       only an error without a fixed position */
    if (!builder->has_change_random)
        builder->has_change_random = btc_random_bytes((uint8_t*)&builder->change_random, sizeof(builder->change_random), 0);
    return result(builder, btc_address_to_script(address, builder->chain, builder->change_script));
}

btc_error btc_txbuilder_set_change_position(btc_txbuilder* builder, size_t position)
{
    if (!builder)
        return BTC_ERR_INVALID_ARGUMENT;
    builder->has_change_position = true;
    builder->change_position = position;
    return BTC_OK;
}

btc_error btc_txbuilder_set_fee_limit(btc_txbuilder* builder, int64_t max_fee, int64_t max_fee_rate)
{
    if (!builder || !is_amount(max_fee) || max_fee_rate < 0 || (max_fee_rate > MAX_RATE && max_fee_rate != BTC_MAX_MONEY))
        return result(builder, BTC_ERR_INVALID_ARGUMENT);
    builder->max_fee = max_fee;
    builder->max_fee_rate = max_fee_rate;
    return BTC_OK;
}

btc_error btc_txbuilder_set_sequence(btc_txbuilder* builder, uint32_t sequence)
{
    if (!builder)
        return BTC_ERR_INVALID_ARGUMENT;
    builder->sequence = sequence;
    for (size_t i = 0; i < builder->tx->vin->len; i++)
        ((btc_tx_in*)vector_idx(builder->tx->vin, i))->sequence = sequence;
    return BTC_OK;
}

btc_error btc_txbuilder_set_locktime(btc_txbuilder* builder, uint32_t locktime)
{
    if (!builder)
        return BTC_ERR_INVALID_ARGUMENT;
    builder->tx->locktime = locktime;
    return BTC_OK;
}

btc_error btc_txbuilder_prevent_fee_sniping(btc_txbuilder* builder, uint32_t height)
{
    uint32_t random[2];
    if (!builder || height >= LOCKTIME_THRESHOLD)
        return result(builder, BTC_ERR_INVALID_ARGUMENT);
    if (!btc_random_bytes((uint8_t*)random, sizeof(random), 0))
        return result(builder, BTC_ERR_RANDOM);
    /* The rule of DiscourageFeeSniping in Bitcoin Core. With 32 bits, nobody can measure that the
       numbers aren't exactly uniform */
    if (random[0] % 10 == 0) {
        const uint32_t earlier = random[1] % 100;
        height = height > earlier ? height - earlier : 0;
    }
    return btc_txbuilder_set_locktime(builder, height);
}

btc_error btc_txbuilder_add_key(btc_txbuilder* builder, const btc_key* key)
{
    btc_pubkey pubkey;
    if (!builder || !key)
        return result(builder, BTC_ERR_INVALID_ARGUMENT);
    btc_pubkey_init(&pubkey);
    if (!btc_pubkey_from_key(key, &pubkey))
        return result(builder, BTC_ERR_INVALID_KEY);

    builder_key* new_key = btc_calloc(1, sizeof(*new_key));
    btc_error error = BTC_OK;
    new_key->key = *key;
    for (int i = 0; i < KEY_SCRIPTS; i++) {
        new_key->scripts[i] = cstr_new_sz(25);
        if (!error)
            error = btc_address_script_from_pubkey(&pubkey, (btc_address_type)i, new_key->scripts[i]);
    }
    if (error)
        free_key(new_key);
    else
        vector_add(builder->keys, new_key);
    return result(builder, error);
}

/* the weight with the largest signatures */
static size_t signed_weight(const btc_txbuilder* builder, const btc_tx* tx)
{
    size_t weight = btc_tx_get_weight(tx), legacy_inputs = 0;
    for (size_t i = 0; i < builder->spent_outputs->len; i++) {
        const btc_tx_out* spent = vector_idx(builder->spent_outputs, i);
        bool has_witness = false;
        weight += signature_weight(spent->script_pubkey, &has_witness);
        legacy_inputs += !has_witness;
    }
    /* If there is a witness: marker and flag, and an empty witness for each of the other inputs */
    if (legacy_inputs < builder->spent_outputs->len)
        weight += 2 + legacy_inputs;
    return weight;
}

/* the fee rounded up, so that the rate isn't lower. vsize is the one of a transaction that isn't too large */
static int64_t fee_for_size(int64_t fee_rate, int64_t vsize)
{
    return (fee_rate * vsize + 999) / 1000;
}

/* the index of the change in a transaction with this number of outputs, which includes the change */
static size_t get_change_position(const btc_txbuilder* builder, size_t outputs)
{
    if (!builder->has_change_position)
        return (size_t)(builder->change_random % outputs);
    return builder->change_position < outputs ? builder->change_position : outputs - 1;
}

/* The last output is the change, move it to its position. The others keep their order */
static void move_change(const btc_txbuilder* builder, vector* outputs)
{
    const size_t last = outputs->len - 1, position = get_change_position(builder, outputs->len);
    void* change = outputs->data[last];
    for (size_t i = last; i > position; i--) {
        outputs->data[i] = outputs->data[i - 1];
        outputs->data[i - 1] = change;
    }
}

/* The transaction without signatures. All pointers except for the builder may be NULL */
static btc_error create_tx(const btc_txbuilder* builder, btc_tx** tx_out, int64_t* fee_out, int64_t* change_out, size_t* vsize_out)
{
    btc_error error = BTC_OK;
    if (builder->error)
        return builder->error;
    if (builder->tx->vin->len == 0 || (builder->tx->vout->len == 0 && !builder->change_script))
        return BTC_ERR_INVALID_ARGUMENT;
    if (builder->change_script && !builder->has_change_position && !builder->has_change_random)
        return BTC_ERR_RANDOM;
    /* before anything is multiplied with the size */
    size_t weight = signed_weight(builder, builder->tx);
    if (weight > BTC_MAX_STANDARD_TX_WEIGHT)
        return BTC_ERR_TX_TOO_LARGE;

    const int64_t rest = builder->total_in - builder->total_out;
    int64_t change = 0, min_fee = 0;
    btc_tx* tx = btc_tx_new();
    btc_tx_copy(tx, builder->tx);
    if (builder->change_script) {
        /* first with the change. If that is too little, without it */
        btc_tx_out* change_output = btc_tx_out_new();
        change_output->script_pubkey = cstr_new_cstr(builder->change_script);
        vector_add(tx->vout, change_output);
        const size_t weight_with_change = signed_weight(builder, tx);
        change = rest - fee_for_size(builder->fee_rate, (int64_t)(weight_with_change + 3) / 4);
        if (change >= btc_script_get_dust_limit(builder->change_script)) {
            change_output->value = change;
            weight = weight_with_change;
            move_change(builder, tx->vout);
        } else {
            change = 0;
            vector_remove_idx(tx->vout, tx->vout->len - 1);
        }
        min_fee = fee_for_size(builder->fee_rate, (int64_t)(weight + 3) / 4);
    }

    const int64_t vsize = (int64_t)(weight + 3) / 4, fee = rest - change;
    /* also if the outputs have more than the inputs, then the fee is negative */
    if (fee < min_fee || tx->vout->len == 0)
        error = BTC_ERR_INSUFFICIENT_FUNDS;
    else if (fee > builder->max_fee || (builder->max_fee_rate <= MAX_RATE && fee > fee_for_size(builder->max_fee_rate, vsize)))
        error = BTC_ERR_FEE_TOO_HIGH;
    else if (weight > BTC_MAX_STANDARD_TX_WEIGHT)
        error = BTC_ERR_TX_TOO_LARGE;

    if (!error) {
        if (fee_out)
            *fee_out = fee;
        if (change_out)
            *change_out = change;
        if (vsize_out)
            *vsize_out = (size_t)vsize;
    }
    if (!error && tx_out)
        *tx_out = tx;
    else
        btc_tx_free(tx);
    return error;
}

btc_error btc_txbuilder_get_fee(const btc_txbuilder* builder, int64_t* fee_out, int64_t* change_out, size_t* vsize_out)
{
    if (fee_out)
        *fee_out = 0;
    if (change_out)
        *change_out = 0;
    if (vsize_out)
        *vsize_out = 0;
    return builder ? create_tx(builder, NULL, fee_out, change_out, vsize_out) : BTC_ERR_INVALID_ARGUMENT;
}

btc_error btc_txbuilder_get_change_position(const btc_txbuilder* builder, size_t* position_out)
{
    int64_t change = 0;
    if (position_out)
        *position_out = SIZE_MAX;
    if (!builder || !position_out)
        return BTC_ERR_INVALID_ARGUMENT;
    const btc_error error = create_tx(builder, NULL, NULL, &change, NULL);
    if (error)
        return error;
    /* the change is never an output without an amount */
    if (change == 0)
        return BTC_ERR_NOT_FOUND;
    *position_out = get_change_position(builder, builder->tx->vout->len + 1);
    return BTC_OK;
}

btc_error btc_txbuilder_create(const btc_txbuilder* builder, btc_tx** tx_out)
{
    if (!tx_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *tx_out = NULL;
    return builder ? create_tx(builder, tx_out, NULL, NULL, NULL) : BTC_ERR_INVALID_ARGUMENT;
}

/* the key for an output, or NULL */
static const btc_key* find_key(const btc_txbuilder* builder, const cstring* script)
{
    for (size_t i = 0; i < builder->keys->len; i++) {
        const builder_key* key = vector_idx(builder->keys, i);
        for (int j = 0; j < KEY_SCRIPTS; j++)
            if (cstr_equal(key->scripts[j], script))
                return &key->key;
    }
    return NULL;
}

btc_error btc_txbuilder_sign(const btc_txbuilder* builder, btc_tx** tx_out)
{
    btc_tx_sighash_cache cache;
    btc_tx* tx = NULL;
    if (!tx_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *tx_out = NULL;
    btc_error error = btc_txbuilder_create(builder, &tx);
    if (error)
        return error;

    if (!btc_tx_sighash_cache_init(&cache, tx, builder->spent_outputs))
        error = BTC_ERR_SIGNING_FAILED;
    for (size_t i = 0; !error && i < tx->vin->len; i++) {
        const btc_tx_out* spent = vector_idx(builder->spent_outputs, i);
        const btc_key* key = find_key(builder, spent->script_pubkey);
        if (!key)
            error = BTC_ERR_NO_KEY;
        else if (btc_tx_sign_input_prevouts(tx, builder->spent_outputs, &cache, i, key, SIGHASH_DEFAULT) != BTC_SIGN_OK)
            error = BTC_ERR_SIGNING_FAILED;
    }
    if (error)
        btc_tx_free(tx);
    else
        *tx_out = tx;
    return error;
}
