/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Creates the transactions for regtest_taproot.py, which sends them to a Bitcoin node.
   The node executes the scripts, which libbtc can't do.

   regtest_helper address          the address that needs a coinbase output
   regtest_helper fund <txid>      a transaction that spends it and pays to all outputs of the tests
   regtest_helper spend <txid>     one line for each test, with the ID of the funding transaction:
                                   "valid" or the expected error, the name, the transaction (tabs in between) */

#include <btc/base58.h>
#include <btc/chainparams.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/hash.h>
#include <btc/script.h>
#include <btc/serialize.h>
#include <btc/taproot.h>
#include <btc/tx.h>
#include <btc/utils.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT(table) (sizeof(table) / sizeof((table)[0]))
#define CHECK(condition)                                                     \
    do {                                                                     \
        if (!(condition)) {                                                  \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);  \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

#define COINBASE_VALUE 5000000000LL
#define VALUE 100000    /* of the output that is tested */
#define EXTRA_VALUE 2000 /* of an additional P2WPKH output for each test */
#define FEE 10000
#define NONE BTC_TAPSCRIPT_NO_CODESEPARATOR

enum output_type {
    OUT_BIP86,       /* P2TR without scripts */
    OUT_TREE,        /* P2TR with a key and with the scripts of enum leaf */
    OUT_SCRIPT_ONLY, /* the same scripts, but nobody has the key */
    OUT_ONE_SCRIPT,  /* only LEAF_ONE_KEY */
    OUT_DEEP,        /* LEAF_ONE_KEY has the maximal depth of 128 */
    OUT_P2WPKH,
    OUT_P2SH_P2WPKH,
    OUT_P2PKH,
    OUTPUT_TYPES
};

/* the scripts of OUT_TREE with the depths 1, 2, 2 */
enum leaf {
    LEAF_ONE_KEY,   /* <key 0> OP_CHECKSIG */
    LEAF_TWO_OF_3,  /* with OP_CHECKSIGADD */
    LEAF_SEPARATOR, /* <key 0> OP_CHECKSIGVERIFY OP_CODESEPARATOR <key 1> OP_CHECKSIG */
    LEAVES,
    KEY_PATH = LEAVES
};

enum mistake {
    CORRECT,
    CHANGED_OUTPUT,
    WRONG_AMOUNT,
    WRONG_CONTROL_BLOCK,
    WRONG_POSITION,
    WRONG_ORDER,
    ONE_SIGNATURE
};

typedef struct {
    const char* expected;
    const char* name;
    enum output_type output;
    enum leaf leaf;
    int hashtype;
    int signers; /* bits, only for LEAF_TWO_OF_3 */
    enum mistake mistake;
} test_case;

#define BAD_SCHNORR "Invalid Schnorr signature"

static const test_case tests[] = {
    {"valid", "key path, SIGHASH_DEFAULT", OUT_BIP86, KEY_PATH, SIGHASH_DEFAULT, 0, CORRECT},
    {"valid", "key path, SIGHASH_ALL", OUT_BIP86, KEY_PATH, SIGHASH_ALL, 0, CORRECT},
    {"valid", "key path, SIGHASH_NONE", OUT_BIP86, KEY_PATH, SIGHASH_NONE, 0, CORRECT},
    {"valid", "key path, SIGHASH_SINGLE", OUT_BIP86, KEY_PATH, SIGHASH_SINGLE, 0, CORRECT},
    {"valid", "key path, SIGHASH_ALL|ANYONECANPAY", OUT_BIP86, KEY_PATH, SIGHASH_ALL | SIGHASH_ANYONECANPAY, 0, CORRECT},
    {"valid", "key path, SIGHASH_NONE|ANYONECANPAY", OUT_BIP86, KEY_PATH, SIGHASH_NONE | SIGHASH_ANYONECANPAY, 0, CORRECT},
    {"valid", "key path, SIGHASH_SINGLE|ANYONECANPAY", OUT_BIP86, KEY_PATH, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY, 0, CORRECT},

    {"valid", "key path with scripts, SIGHASH_DEFAULT", OUT_TREE, KEY_PATH, SIGHASH_DEFAULT, 0, CORRECT},
    {"valid", "key path with scripts, SIGHASH_ALL", OUT_TREE, KEY_PATH, SIGHASH_ALL, 0, CORRECT},
    {"valid", "key path with scripts, SIGHASH_NONE", OUT_TREE, KEY_PATH, SIGHASH_NONE, 0, CORRECT},
    {"valid", "key path with scripts, SIGHASH_SINGLE", OUT_TREE, KEY_PATH, SIGHASH_SINGLE, 0, CORRECT},
    {"valid", "key path with scripts, SIGHASH_ALL|ANYONECANPAY", OUT_TREE, KEY_PATH, SIGHASH_ALL | SIGHASH_ANYONECANPAY, 0, CORRECT},
    {"valid", "key path with scripts, SIGHASH_NONE|ANYONECANPAY", OUT_TREE, KEY_PATH, SIGHASH_NONE | SIGHASH_ANYONECANPAY, 0, CORRECT},
    {"valid", "key path with scripts, SIGHASH_SINGLE|ANYONECANPAY", OUT_TREE, KEY_PATH, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY, 0, CORRECT},

    {"valid", "one key, SIGHASH_DEFAULT", OUT_TREE, LEAF_ONE_KEY, SIGHASH_DEFAULT, 0, CORRECT},
    {"valid", "one key, SIGHASH_ALL", OUT_TREE, LEAF_ONE_KEY, SIGHASH_ALL, 0, CORRECT},
    {"valid", "one key, SIGHASH_NONE", OUT_TREE, LEAF_ONE_KEY, SIGHASH_NONE, 0, CORRECT},
    {"valid", "one key, SIGHASH_SINGLE", OUT_TREE, LEAF_ONE_KEY, SIGHASH_SINGLE, 0, CORRECT},
    {"valid", "one key, SIGHASH_ALL|ANYONECANPAY", OUT_TREE, LEAF_ONE_KEY, SIGHASH_ALL | SIGHASH_ANYONECANPAY, 0, CORRECT},
    {"valid", "one key, SIGHASH_NONE|ANYONECANPAY", OUT_TREE, LEAF_ONE_KEY, SIGHASH_NONE | SIGHASH_ANYONECANPAY, 0, CORRECT},
    {"valid", "one key, SIGHASH_SINGLE|ANYONECANPAY", OUT_TREE, LEAF_ONE_KEY, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY, 0, CORRECT},
    {"valid", "one key, the only script (depth 0)", OUT_ONE_SCRIPT, LEAF_ONE_KEY, SIGHASH_DEFAULT, 0, CORRECT},
    {"valid", "one key, depth 128", OUT_DEEP, LEAF_ONE_KEY, SIGHASH_DEFAULT, 0, CORRECT},
    {"valid", "one key, output without a key path", OUT_SCRIPT_ONLY, LEAF_ONE_KEY, SIGHASH_DEFAULT, 0, CORRECT},
    {"valid", "keys 0 and 1 of 3 (depth 2)", OUT_TREE, LEAF_TWO_OF_3, SIGHASH_DEFAULT, 3, CORRECT},
    {"valid", "keys 0 and 2 of 3 (depth 2)", OUT_TREE, LEAF_TWO_OF_3, SIGHASH_ALL, 5, CORRECT},
    {"valid", "keys 1 and 2 of 3 (depth 2)", OUT_SCRIPT_ONLY, LEAF_TWO_OF_3, SIGHASH_DEFAULT, 6, CORRECT},
    {"valid", "OP_CODESEPARATOR (depth 2)", OUT_TREE, LEAF_SEPARATOR, SIGHASH_DEFAULT, 0, CORRECT},

    {BAD_SCHNORR, "key path, changed output", OUT_BIP86, KEY_PATH, SIGHASH_DEFAULT, 0, CHANGED_OUTPUT},
    {BAD_SCHNORR, "key path, changed output, SIGHASH_SINGLE", OUT_BIP86, KEY_PATH, SIGHASH_SINGLE, 0, CHANGED_OUTPUT},
    {BAD_SCHNORR, "key path, wrong spent amount", OUT_TREE, KEY_PATH, SIGHASH_ALL, 0, WRONG_AMOUNT},
    {BAD_SCHNORR, "one key, changed output", OUT_TREE, LEAF_ONE_KEY, SIGHASH_ALL, 0, CHANGED_OUTPUT},
    {BAD_SCHNORR, "one key, wrong spent amount", OUT_TREE, LEAF_ONE_KEY, SIGHASH_DEFAULT, 0, WRONG_AMOUNT},
    {"Witness program hash mismatch", "one key, control block of another script", OUT_TREE, LEAF_ONE_KEY, SIGHASH_DEFAULT, 0, WRONG_CONTROL_BLOCK},
    {BAD_SCHNORR, "2 of 3, signatures in the wrong order", OUT_TREE, LEAF_TWO_OF_3, SIGHASH_DEFAULT, 3, WRONG_ORDER},
    {"finished with a false/empty top stack element", "2 of 3, only one signature", OUT_TREE, LEAF_TWO_OF_3, SIGHASH_DEFAULT, 1, ONE_SIGNATURE},
    {BAD_SCHNORR, "OP_CODESEPARATOR, wrong position", OUT_TREE, LEAF_SEPARATOR, SIGHASH_DEFAULT, 0, WRONG_POSITION},
};

/* one transaction that spends all of these. It has as many outputs as inputs, for SIGHASH_SINGLE */
static const struct {
    enum output_type output;
    int hashtype;
} mixed[] = {
    {OUT_BIP86, SIGHASH_DEFAULT},
    {OUT_P2WPKH, SIGHASH_SINGLE},
    {OUT_P2SH_P2WPKH, SIGHASH_ALL | SIGHASH_ANYONECANPAY},
    {OUT_P2PKH, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY},
    {OUT_BIP86, SIGHASH_SINGLE},
};

static btc_key keys[3];
static uint8_t xonly_keys[3][32];
static btc_pubkey pubkey; /* of keys[0], which is also the internal key */
static cstring* scripts[LEAVES];

/* ---- outputs ---- */

static void init_keys(void)
{
    int i;
    /* everybody knows these keys, never use them anywhere else */
    for (i = 0; i < 3; i++) {
        memset(keys[i].privkey, 0x21 + i, sizeof(keys[i].privkey));
        CHECK(btc_ecc_get_xonly_pubkey(keys[i].privkey, xonly_keys[i], NULL));
    }
    btc_pubkey_init(&pubkey);
    CHECK(btc_pubkey_from_key(&keys[0], &pubkey));

    for (i = 0; i < LEAVES; i++)
        scripts[i] = cstr_new_sz(128);
    btc_script_append_pushdata(scripts[LEAF_ONE_KEY], xonly_keys[0], 32);
    btc_script_append_op(scripts[LEAF_ONE_KEY], OP_CHECKSIG);
    for (i = 0; i < 3; i++) {
        btc_script_append_pushdata(scripts[LEAF_TWO_OF_3], xonly_keys[i], 32);
        btc_script_append_op(scripts[LEAF_TWO_OF_3], i ? OP_CHECKSIGADD : OP_CHECKSIG);
    }
    btc_script_append_op(scripts[LEAF_TWO_OF_3], OP_2);
    btc_script_append_op(scripts[LEAF_TWO_OF_3], OP_NUMEQUAL);
    btc_script_append_pushdata(scripts[LEAF_SEPARATOR], xonly_keys[0], 32);
    btc_script_append_op(scripts[LEAF_SEPARATOR], OP_CHECKSIGVERIFY);
    btc_script_append_op(scripts[LEAF_SEPARATOR], OP_CODESEPARATOR);
    btc_script_append_pushdata(scripts[LEAF_SEPARATOR], xonly_keys[1], 32);
    btc_script_append_op(scripts[LEAF_SEPARATOR], OP_CHECKSIG);
}

/* The script tree of an output, returns the number of scripts. The index of a script is
   its number in enum leaf. */
static size_t script_tree(enum output_type type, btc_tapleaf* leaves)
{
    static const uint8_t depths[LEAVES] = {1, 2, 2};
    size_t i;
    if (type == OUT_TREE || type == OUT_SCRIPT_ONLY) {
        for (i = 0; i < LEAVES; i++)
            leaves[i] = (btc_tapleaf){depths[i], BTC_TAPSCRIPT_LEAF_VERSION, scripts[i]};
        return LEAVES;
    }
    if (type == OUT_ONE_SCRIPT) {
        leaves[0] = (btc_tapleaf){0, BTC_TAPSCRIPT_LEAF_VERSION, scripts[LEAF_ONE_KEY]};
        return 1;
    }
    if (type == OUT_DEEP) {
        for (i = 0; i <= BTC_TAPROOT_MAX_DEPTH; i++)
            leaves[i] = (btc_tapleaf){(uint8_t)(i ? BTC_TAPROOT_MAX_DEPTH + 1 - i : BTC_TAPROOT_MAX_DEPTH), BTC_TAPSCRIPT_LEAF_VERSION, scripts[i ? LEAF_TWO_OF_3 : LEAF_ONE_KEY]};
        return BTC_TAPROOT_MAX_DEPTH + 1;
    }
    return 0;
}

static const uint8_t* internal_key(enum output_type type)
{
    return type == OUT_SCRIPT_ONLY ? btc_taproot_unspendable_key : xonly_keys[0];
}

static void add_output(btc_tx* tx, enum output_type type, int64_t value)
{
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_tapleaf leaves[BTC_TAPROOT_MAX_DEPTH + 1];
    uint8_t output_key[32];
    uint256 root;
    const size_t count = script_tree(type, leaves);

    if (count) {
        CHECK(btc_taproot_merkle_root(leaves, count, root));
        CHECK(btc_taproot_tweak_pubkey(internal_key(type), root, output_key, NULL));
        CHECK(btc_p2tr_addr_from_output_key(output_key, &btc_chainparams_regtest, address));
    } else if (type == OUT_BIP86) {
        CHECK(btc_pubkey_getaddr_p2tr(&pubkey, &btc_chainparams_regtest, address));
    } else if (type == OUT_P2WPKH) {
        CHECK(btc_pubkey_getaddr_p2wpkh(&pubkey, &btc_chainparams_regtest, address));
    } else if (type == OUT_P2SH_P2WPKH) {
        CHECK(btc_pubkey_getaddr_p2sh_p2wpkh(&pubkey, &btc_chainparams_regtest, address));
    } else {
        CHECK(btc_pubkey_getaddr_p2pkh(&pubkey, &btc_chainparams_regtest, address));
    }
    CHECK(btc_tx_add_address_out(tx, &btc_chainparams_regtest, value, address));
}

static void add_input(btc_tx* tx, const uint256 txid, size_t vout)
{
    btc_tx_in* in = btc_tx_in_new();
    memcpy(in->prevout.hash, txid, sizeof(uint256));
    in->prevout.n = (uint32_t)vout;
    vector_add(tx->vin, in);
}

/* the outputs of the funding transaction: two for each test, and those of the mixed transaction */
static void add_funding_outputs(btc_tx* tx)
{
    size_t i;
    for (i = 0; i < COUNT(tests); i++) {
        add_output(tx, tests[i].output, VALUE);
        add_output(tx, OUT_P2WPKH, EXTRA_VALUE);
    }
    for (i = 0; i < COUNT(mixed); i++)
        add_output(tx, mixed[i].output, VALUE);
}

static void print_tx(const btc_tx* tx)
{
    cstring* s = cstr_new_sz(1024);
    btc_tx_serialize(s, tx, true);
    for (size_t i = 0; i < s->len; i++)
        printf("%02x", (uint8_t)s->str[i]);
    printf("\n");
    cstr_free(s, true);
}

/* ---- spends ---- */

/* every signer has an own copy of the transaction */
static cstring* sign_script(const btc_tx* tx, const vector* spent, int key, enum leaf leaf, uint32_t codesep_pos, int hashtype)
{
    uint256 leaf_hash;
    btc_tx* copy = btc_tx_new();
    cstring* sig = cstr_new_sz(65);
    btc_tx_copy(copy, tx);
    CHECK(btc_tapleaf_hash(BTC_TAPSCRIPT_LEAF_VERSION, scripts[leaf], leaf_hash));
    CHECK(btc_tx_sign_tapscript(copy, spent, NULL, 0, &keys[key], leaf_hash, codesep_pos, hashtype, sig) == BTC_SIGN_OK);
    btc_tx_free(copy);
    return sig;
}

static void free_cstr(void* s)
{
    cstr_free((cstring*)s, true);
}

static void spend_with_script(btc_tx* tx, const vector* spent, const test_case* t)
{
    btc_tapleaf leaves[BTC_TAPROOT_MAX_DEPTH + 1];
    const size_t count = script_tree(t->output, leaves);
    cstring* control = cstr_new_sz(33);
    vector* stack = vector_new(3, free_cstr);
    int i;

    if (t->leaf == LEAF_ONE_KEY) {
        vector_add(stack, sign_script(tx, spent, 0, t->leaf, NONE, t->hashtype));
    } else if (t->leaf == LEAF_SEPARATOR) {
        /* the script takes the signature of the first key from the top of the stack */
        vector_add(stack, sign_script(tx, spent, 1, t->leaf, t->mistake == WRONG_POSITION ? NONE : 2, t->hashtype));
        vector_add(stack, sign_script(tx, spent, 0, t->leaf, NONE, t->hashtype));
    } else {
        for (i = 0; i < 3; i++) {
            const int key = t->mistake == WRONG_ORDER ? i : 2 - i;
            vector_add(stack, t->signers & 1 << key ? sign_script(tx, spent, key, t->leaf, NONE, t->hashtype) : cstr_new_sz(1));
        }
    }
    CHECK(btc_taproot_control_block(leaves, count, t->leaf, internal_key(t->output), control));
    CHECK(btc_tx_set_tapscript_witness(tx, spent, 0, stack, scripts[t->leaf], control));
    if (t->mistake == WRONG_CONTROL_BLOCK) {
        /* btc_tx_set_tapscript_witness refuses it */
        vector* witness = ((btc_tx_in*)vector_idx(tx->vin, 0))->witness_stack;
        cstring* last = vector_idx(witness, witness->len - 1);
        CHECK(btc_taproot_control_block(leaves, count, LEAF_TWO_OF_3, internal_key(t->output), control));
        CHECK(!btc_tx_set_tapscript_witness(tx, spent, 0, stack, scripts[t->leaf], control));
        cstr_resize(last, 0);
        cstr_append_cstr(last, control);
    }
    vector_free(stack, true);
    cstr_free(control, true);
}

static void spend_with_key(btc_tx* tx, const vector* spent, const test_case* t)
{
    btc_tapleaf leaves[BTC_TAPROOT_MAX_DEPTH + 1];
    const size_t count = script_tree(t->output, leaves);
    uint256 root;
    if (count) {
        CHECK(btc_taproot_merkle_root(leaves, count, root));
        CHECK(btc_tx_sign_taproot_key(tx, spent, NULL, 0, &keys[0], root, t->hashtype) == BTC_SIGN_OK);
    } else {
        CHECK(btc_tx_sign_input_prevouts(tx, spent, NULL, 0, &keys[0], t->hashtype) == BTC_SIGN_OK);
    }
}

static void print_spend(size_t index, const uint256 funding_txid)
{
    const test_case* t = &tests[index];
    const int base_type = t->hashtype & ~SIGHASH_ANYONECANPAY;
    btc_tx* tx = btc_tx_new();
    btc_tx* spent = btc_tx_new(); /* only its outputs are used */

    add_input(tx, funding_txid, 2 * index);
    add_output(tx, OUT_P2WPKH, VALUE - FEE);
    add_output(spent, t->output, t->mistake == WRONG_AMOUNT ? VALUE + 1 : VALUE);
    if (t->leaf == KEY_PATH)
        spend_with_key(tx, spent->vout, t);
    else
        spend_with_script(tx, spent->vout, t);

    /* changes after signing that the hash type allows, so the signature must stay valid */
    btc_tx_out* out = vector_idx(tx->vout, 0);
    if (base_type == SIGHASH_NONE) {
        vector_resize(tx->vout, 0);
        add_output(tx, OUT_P2PKH, VALUE - 2 * FEE);
    } else if (t->mistake == CHANGED_OUTPUT) {
        out->value--;
    }
    if (base_type == SIGHASH_SINGLE)
        add_output(tx, OUT_P2WPKH, 1000);
    if (t->hashtype & SIGHASH_ANYONECANPAY) {
        add_input(tx, funding_txid, 2 * index + 1);
        add_output(spent, OUT_P2WPKH, EXTRA_VALUE);
        CHECK(btc_tx_sign_input_prevouts(tx, spent->vout, NULL, 1, &keys[0], SIGHASH_ALL) == BTC_SIGN_OK);
    }

    printf("%s\t%s\t", t->expected, t->name);
    print_tx(tx);
    btc_tx_free(tx);
    btc_tx_free(spent);
}

/* wrong_amount: the P2PKH output has a wrong amount while signing. It is not in the
   signature of the P2PKH input, but in those of all Taproot inputs. */
static void print_mixed(const uint256 funding_txid, btc_bool wrong_amount)
{
    btc_tx_sighash_cache cache;
    size_t i;
    btc_tx* tx = btc_tx_new();
    btc_tx* spent = btc_tx_new();
    for (i = 0; i < COUNT(mixed); i++) {
        add_input(tx, funding_txid, 2 * COUNT(tests) + i);
        add_output(spent, mixed[i].output, mixed[i].output == OUT_P2PKH && wrong_amount ? VALUE + 1 : VALUE);
        add_output(tx, OUT_TREE, VALUE - FEE - (int64_t)i); /* all different */
    }
    CHECK(btc_tx_sighash_cache_init(&cache, tx, spent->vout));
    for (i = 0; i < COUNT(mixed); i++)
        CHECK(btc_tx_sign_input_prevouts(tx, spent->vout, &cache, i, &keys[0], mixed[i].hashtype) == BTC_SIGN_OK);
    printf("%s\t%s\t", wrong_amount ? BAD_SCHNORR : "valid",
           wrong_amount ? "P2TR with P2PKH, wrong amount of the P2PKH output" : "P2TR, P2WPKH, P2SH-P2WPKH and P2PKH together");
    print_tx(tx);
    btc_tx_free(tx);
    btc_tx_free(spent);
}

int main(int argc, char* argv[])
{
    uint256 txid;
    size_t i;
    CHECK(btc_ecc_start());
    init_keys();

    if (argc == 2 && !strcmp(argv[1], "address")) {
        char address[BTC_ADDRESS_MAX_SIZE];
        CHECK(btc_pubkey_getaddr_p2tr(&pubkey, &btc_chainparams_regtest, address));
        printf("%s\n", address);
    } else if (argc == 3 && strlen(argv[2]) == 64) {
        utils_uint256_sethex(argv[2], txid);
        if (!strcmp(argv[1], "fund")) {
            /* a transaction with one input and all outputs, the rest is the fee */
            btc_tx* tx = btc_tx_new();
            btc_tx* spent = btc_tx_new();
            add_input(tx, txid, 0);
            add_output(spent, OUT_BIP86, COINBASE_VALUE);
            add_funding_outputs(tx);
            int64_t rest = COINBASE_VALUE - 5 * FEE;
            for (i = 0; i < tx->vout->len; i++)
                rest -= ((btc_tx_out*)vector_idx(tx->vout, i))->value;
            add_output(tx, OUT_BIP86, rest);
            CHECK(btc_tx_sign_input_prevouts(tx, spent->vout, NULL, 0, &keys[0], SIGHASH_DEFAULT) == BTC_SIGN_OK);
            print_tx(tx);
            btc_tx_free(tx);
            btc_tx_free(spent);
        } else {
            CHECK(!strcmp(argv[1], "spend"));
            for (i = 0; i < COUNT(tests); i++)
                print_spend(i, txid);
            print_mixed(txid, false);
            print_mixed(txid, true);
        }
    } else {
        fprintf(stderr, "Usage: regtest_helper address | fund <txid> | spend <txid>, see regtest_taproot.py\n");
        return 1;
    }
    for (i = 0; i < LEAVES; i++)
        cstr_free(scripts[i], true);
    btc_ecc_stop();
    return 0;
}
