/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/descriptor.h>

#include <stdio.h>
#include <string.h>

#include <btc/address.h>
#include <btc/bip32.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/ripemd160.h>
#include <btc/script.h>
#include <btc/taproot.h>
#include <btc/utils.h>
#include <btc/vector.h>

#define CHECKSUM_LENGTH 8

#define HARDENED 0x80000000
#define NO_CHOICE 0xff

/* More keys need other opcodes for the numbers, see btc_script_build_multisig() */
#if BTC_DESCRIPTOR_MAX_KEYS > 16
#error "Scripts with more than 16 keys aren't implemented"
#endif

/* limits of Bitcoin: for multi without sh or wsh (only a rule for relaying), and for the script in sh */
#define MAX_BARE_MULTISIG_KEYS 3
#define MAX_P2SH_SCRIPT_SIZE 520

/* A script at this depth needs one more script for each branch above it, and each script and the internal key are at
   least one key */
#define MAX_TREE_DEPTH (BTC_DESCRIPTOR_MAX_KEYS - 2)

/* the length of the text of an extended key, private keys and addresses are shorter */
#define EXTENDED_KEY_LENGTH 111

/* the longest script that has an address (P2WSH and P2TR). A cstring grows if a script inside of it is longer */
#define OUTPUT_SCRIPT_LENGTH 34

enum key_type {
    KEY_HEX,      /* a public key */
    KEY_XONLY,    /* only for Taproot. Stored with an even Y */
    KEY_WIF,      /* a private key. The node only has the two keys */
    KEY_EXTENDED, /* xpub or xprv */
};

typedef struct {
    uint8_t type;
    bool has_origin;
    bool is_range; /* ends with a star */
    bool is_range_hardened;
    uint8_t origin_step_count;
    uint8_t step_count;    /* those of the origin included, they come first. The star isn't */
    uint8_t choice;        /* the step that has a second value, or NO_CHOICE */
    uint32_t second_value; /* of this step, for path 1 */
    uint32_t steps[BTC_DESCRIPTOR_MAX_STEPS];
    uint8_t fingerprint[4]; /* in the origin */
    union {
        btc_pubkey pubkey;
        btc_hdnode node;
    } u;
} descriptor_key;

enum script_type {
    SCRIPT_PK,
    SCRIPT_PKH,
    SCRIPT_WPKH,
    SCRIPT_MULTI, /* in Taproot, this is multi_a */
    SCRIPT_SORTEDMULTI,
};

typedef struct {
    uint8_t type;
    uint8_t first_key;
    uint8_t key_count;
    uint8_t threshold; /* the number of signatures, only for the two with several keys */
    uint8_t depth;     /* in the tree of Taproot */
} descriptor_script;

/* From the outside to the inside: sh, wsh, script. Or an output that is described in another way */
enum output_type {
    OUTPUT_SCRIPT,
    OUTPUT_TAPROOT, /* the first key is the internal key */
    OUTPUT_ADDRESS,
    OUTPUT_RAW,
};

struct btc_descriptor_ {
    const btc_chainparams* chain;
    uint8_t type;
    bool in_sh;
    bool in_wsh;
    bool is_range;
    uint8_t path_count;
    uint8_t key_count;
    uint8_t key_capacity;
    uint8_t script_count; /* 1 for OUTPUT_SCRIPT. Every script has a key, so there can't be more scripts than keys */
    descriptor_script scripts[BTC_DESCRIPTOR_MAX_KEYS];
    cstring* raw; /* the script of the output, for OUTPUT_ADDRESS and OUTPUT_RAW */
    descriptor_key keys[];
};

static size_t descriptor_size(size_t key_capacity)
{
    return sizeof(btc_descriptor) + key_capacity * sizeof(descriptor_key);
}

/* One step of the checksum in BIP380, a BCH code with 5 bits per symbol */
static uint64_t checksum_add(uint64_t checksum, unsigned int symbol)
{
    static const uint64_t generator[5] = {0xf5dee51989, 0xa9fdca3312, 0x1bab10e32d, 0x3706b1677a, 0x644d626ffd};
    const unsigned int top = (unsigned int)(checksum >> 35);
    checksum = (checksum & 0x7ffffffff) << 5 ^ symbol;
    for (size_t i = 0; i < 5; i++)
        if (top >> i & 1)
            checksum ^= generator[i];
    return checksum;
}

/* Returns the number of characters that were used: less than len if the next one isn't allowed. Then there is no result */
static size_t calculate_checksum(const char* text, size_t len, char checksum_out[CHECKSUM_LENGTH])
{
    /* three groups with 32 characters each */
    static const char input_chars[] = "0123456789()[],'/*abcdefgh@:$%{}"
                                      "IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
                                      "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
    static const char output_chars[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    uint64_t checksum = 1;
    unsigned int groups = 0;

    for (size_t i = 0; i < len; i++) {
        const char* found = text[i] ? strchr(input_chars, text[i]) : NULL;
        if (!found)
            return i;
        /* The position in the group is a symbol. The groups of three characters are another one */
        const unsigned int position = (unsigned int)(found - input_chars);
        checksum = checksum_add(checksum, position % 32);
        groups = groups * 3 + position / 32;
        if (i % 3 == 2) {
            checksum = checksum_add(checksum, groups);
            groups = 0;
        }
    }
    if (len % 3 != 0)
        checksum = checksum_add(checksum, groups);
    for (size_t i = 0; i < CHECKSUM_LENGTH; i++)
        checksum = checksum_add(checksum, 0);
    checksum ^= 1;

    for (size_t i = 0; i < CHECKSUM_LENGTH; i++)
        checksum_out[i] = output_chars[checksum >> (5 * (CHECKSUM_LENGTH - 1 - i)) & 31];
    return len;
}

btc_error btc_descriptor_add_checksum(const char* text, char** text_out)
{
    char checksum[CHECKSUM_LENGTH];
    if (!text_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *text_out = NULL;
    if (!text)
        return BTC_ERR_INVALID_ARGUMENT;

    const size_t len = strlen(text);
    if (len == 0 || strchr(text, '#') || calculate_checksum(text, len, checksum) != len)
        return BTC_ERR_INVALID_DATA;
    char* result = btc_malloc(len + 1 + CHECKSUM_LENGTH + 1);
    memcpy(result, text, len);
    result[len] = '#';
    memcpy(result + len + 1, checksum, CHECKSUM_LENGTH);
    result[len + 1 + CHECKSUM_LENGTH] = 0;
    *text_out = result;
    return BTC_OK;
}

/* The text ends with the checksum. No function below reads over the '#' before it, because nothing that they
   accept contains one */
typedef struct {
    const char* position;
    btc_descriptor* descriptor;
} parser;

static bool starts_with(const parser* p, const char* text)
{
    return strncmp(p->position, text, strlen(text)) == 0;
}

static bool accept(parser* p, const char* text)
{
    if (!starts_with(p, text))
        return false;
    p->position += strlen(text);
    return true;
}

static btc_error expect(parser* p, const char* text)
{
    return accept(p, text) ? BTC_OK : BTC_ERR_INVALID_DATA;
}

/* a number below 2^31 */
static btc_error parse_number(parser* p, uint32_t* number_out)
{
    const char* c = p->position;
    uint32_t number = 0;
    if (*c < '0' || *c > '9')
        return BTC_ERR_INVALID_DATA;
    for (; *c >= '0' && *c <= '9'; c++) {
        const uint32_t digit = (uint32_t)(*c - '0');
        if (number > (HARDENED - 1 - digit) / 10)
            return BTC_ERR_INVALID_DATA;
        number = number * 10 + digit;
    }
    p->position = c;
    *number_out = number;
    return BTC_OK;
}

static bool accept_hardened(parser* p)
{
    return accept(p, "h") || accept(p, "'");
}

static btc_error parse_step(parser* p, uint32_t* step_out)
{
    const btc_error error = parse_number(p, step_out);
    if (!error && accept_hardened(p))
        *step_out |= HARDENED;
    return error;
}

/* the fingerprint and the path in [] */
static btc_error parse_origin(parser* p, descriptor_key* key)
{
    int len;
    btc_error error;
    utils_hex_to_bin(p->position, key->fingerprint, 2 * sizeof(key->fingerprint), &len);
    if (len != sizeof(key->fingerprint))
        return BTC_ERR_INVALID_DATA;
    p->position += 2 * sizeof(key->fingerprint);
    while (accept(p, "/")) {
        if (key->step_count == BTC_DESCRIPTOR_MAX_STEPS)
            return BTC_ERR_UNSUPPORTED_SCRIPT;
        if ((error = parse_step(p, &key->steps[key->step_count])))
            return error;
        key->step_count++;
    }
    key->origin_step_count = key->step_count;
    key->has_origin = true;
    return expect(p, "]");
}

/* the two values in <> */
static btc_error parse_choice(parser* p, descriptor_key* key)
{
    btc_error error;
    if (key->choice != NO_CHOICE)
        return BTC_ERR_INVALID_DATA;
    if ((error = parse_step(p, &key->steps[key->step_count])) || (error = expect(p, ";")))
        return error;
    const char* second = p->position;
    if ((error = parse_step(p, &key->second_value)))
        return error;
    if (key->second_value == key->steps[key->step_count]) {
        p->position = second;
        return BTC_ERR_INVALID_DATA;
    }
    if (starts_with(p, ";"))
        return BTC_ERR_UNSUPPORTED_SCRIPT;
    key->choice = key->step_count;
    p->descriptor->path_count = BTC_DESCRIPTOR_MAX_PATHS;
    return expect(p, ">");
}

/* the path behind an extended key */
static btc_error parse_path(parser* p, descriptor_key* key)
{
    while (accept(p, "/")) {
        btc_error error;
        if (key->step_count == BTC_DESCRIPTOR_MAX_STEPS)
            return BTC_ERR_UNSUPPORTED_SCRIPT;
        if (accept(p, "*")) {
            key->is_range = p->descriptor->is_range = true;
            key->is_range_hardened = accept_hardened(p);
            return BTC_OK;
        }
        if ((error = accept(p, "<") ? parse_choice(p, key) : parse_step(p, &key->steps[key->step_count])))
            return error;
        key->step_count++;
    }
    return BTC_OK;
}

static bool decode_base58_key(const char* text, const btc_chainparams* chain, descriptor_key* key)
{
    btc_key private_key;
    memset(&key->u, 0, sizeof(key->u));
    if (btc_privkey_decode_wif(text, chain, &private_key)) {
        key->type = KEY_WIF;
        memcpy(key->u.node.private_key, private_key.privkey, sizeof(private_key.privkey));
        btc_privkey_cleanse(&private_key);
        return btc_hdnode_fill_public_key(&key->u.node);
    }
    key->type = KEY_EXTENDED;
    return btc_hdnode_deserialize(text, chain, &key->u.node);
}

static btc_error parse_base58_key(const char* text, size_t len, const btc_chainparams* chain, descriptor_key* key)
{
    static const btc_chainparams* const chains[] = {&btc_chainparams_main, &btc_chainparams_test, &btc_chainparams_regtest};
    char copy[EXTENDED_KEY_LENGTH + 1];
    btc_error error = BTC_OK;
    if (len > EXTENDED_KEY_LENGTH)
        return BTC_ERR_INVALID_KEY;
    memcpy(copy, text, len);
    copy[len] = 0;
    if (!decode_base58_key(copy, chain, key)) {
        error = BTC_ERR_INVALID_KEY;
        for (size_t i = 0; i < sizeof(chains) / sizeof(chains[0]); i++)
            if (decode_base58_key(copy, chains[i], key))
                error = BTC_ERR_WRONG_NETWORK;
    }
    btc_mem_zero(copy, sizeof(copy));
    return error;
}

/* returns false if it isn't a public key, or not one that is allowed here */
static bool parse_hex_key(const char* text, size_t len, bool allow_uncompressed, bool is_taproot, descriptor_key* key)
{
    btc_pubkey* pubkey = &key->u.pubkey;
    uint8_t data[BTC_ECKEY_UNCOMPRESSED_LENGTH];
    int data_len;
    if (len > 2 * sizeof(data))
        return false;
    utils_hex_to_bin(text, data, (int)len, &data_len);
    if (data_len == BTC_ECKEY_COMPRESSED_LENGTH - 1 && is_taproot) {
        key->type = KEY_XONLY;
        pubkey->compressed = true;
        pubkey->pubkey[0] = 2;
        memcpy(pubkey->pubkey + 1, data, (size_t)data_len);
    } else if ((data_len == BTC_ECKEY_COMPRESSED_LENGTH && (data[0] == 2 || data[0] == 3)) ||
               (data_len == BTC_ECKEY_UNCOMPRESSED_LENGTH && data[0] == 4 && allow_uncompressed)) {
        key->type = KEY_HEX;
        pubkey->compressed = data_len == BTC_ECKEY_COMPRESSED_LENGTH;
        memcpy(pubkey->pubkey, data, (size_t)data_len);
    } else {
        return false;
    }
    return btc_pubkey_is_valid(pubkey);
}

static btc_error parse_key(parser* p, bool allow_uncompressed)
{
    btc_descriptor* descriptor = p->descriptor;
    btc_error error;
    /* The capacity is only lower than the limit if the text can't have more keys, see max_key_count() */
    if (descriptor->key_count == descriptor->key_capacity || starts_with(p, "musig("))
        return BTC_ERR_UNSUPPORTED_SCRIPT;
    descriptor_key* key = &descriptor->keys[descriptor->key_count];
    key->choice = NO_CHOICE;
    if (accept(p, "[") && (error = parse_origin(p, key)))
        return error;

    const size_t len = strcspn(p->position, "/,(){}[]#");
    if (len == 0)
        return BTC_ERR_INVALID_DATA;
    if (!parse_hex_key(p->position, len, allow_uncompressed, descriptor->type == OUTPUT_TAPROOT, key) &&
        (error = parse_base58_key(p->position, len, descriptor->chain, key)))
        return error;
    p->position += len;
    if (key->type == KEY_EXTENDED && (error = parse_path(p, key)))
        return error;
    descriptor->key_count++;
    return BTC_OK;
}

/* the reason why there is no script at this position */
static btc_error unknown_expression(const parser* p)
{
    static const char known[][15] = {"pk(", "pkh(", "wpkh(", "sh(", "wsh(", "tr(", "addr(", "raw(", "multi(", "sortedmulti(", "multi_a(", "sortedmulti_a("};
    for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); i++)
        if (starts_with(p, known[i]))
            return BTC_ERR_INVALID_DATA; /* only at another place */
    const size_t len = strspn(p->position, "abcdefghijklmnopqrstuvwxyz0123456789_:");
    return len > 0 && p->position[len] == '(' ? BTC_ERR_UNSUPPORTED_SCRIPT : BTC_ERR_INVALID_DATA;
}

static size_t key_length(const descriptor_key* key)
{
    return key->type == KEY_HEX && !key->u.pubkey.compressed ? BTC_ECKEY_UNCOMPRESSED_LENGTH : BTC_ECKEY_COMPRESSED_LENGTH;
}

/* the number of signatures and the keys */
static btc_error parse_multi(parser* p, descriptor_script* script, bool allow_uncompressed)
{
    const btc_descriptor* descriptor = p->descriptor;
    const char* start = p->position;
    uint32_t threshold;
    size_t size = 3; /* of the script without Taproot: two numbers and OP_CHECKMULTISIG */
    btc_error error = parse_number(p, &threshold);
    if (error)
        return error;
    while (accept(p, ",")) {
        const char* key_start = p->position;
        if ((error = parse_key(p, allow_uncompressed)))
            return error;
        script->key_count++;
        size += 1 + key_length(&descriptor->keys[descriptor->key_count - 1]);
        if (descriptor->in_wsh || descriptor->type == OUTPUT_TAPROOT)
            continue;
        if (descriptor->in_sh ? size > MAX_P2SH_SCRIPT_SIZE : script->key_count > MAX_BARE_MULTISIG_KEYS) {
            p->position = key_start;
            return BTC_ERR_INVALID_DATA;
        }
    }
    if ((error = expect(p, ")")))
        return error;
    if (threshold < 1 || threshold > script->key_count) {
        p->position = start;
        return BTC_ERR_INVALID_DATA;
    }
    script->threshold = (uint8_t)threshold;
    return BTC_OK;
}

static btc_error parse_script(parser* p)
{
    btc_descriptor* descriptor = p->descriptor;
    descriptor_script* script = &descriptor->scripts[descriptor->script_count];
    const bool is_taproot = descriptor->type == OUTPUT_TAPROOT;
    bool allow_uncompressed = !is_taproot && !descriptor->in_wsh;
    bool has_one_key = true;
    script->first_key = descriptor->key_count;
    if (accept(p, "pk(")) {
        script->type = SCRIPT_PK;
    } else if (accept(p, "pkh(")) {
        script->type = SCRIPT_PKH;
    } else if (!is_taproot && !descriptor->in_wsh && accept(p, "wpkh(")) {
        script->type = SCRIPT_WPKH;
        allow_uncompressed = false;
    } else if (accept(p, is_taproot ? "multi_a(" : "multi(")) {
        script->type = SCRIPT_MULTI;
        has_one_key = false;
    } else if (accept(p, is_taproot ? "sortedmulti_a(" : "sortedmulti(")) {
        script->type = SCRIPT_SORTEDMULTI;
        has_one_key = false;
    } else {
        return unknown_expression(p);
    }
    descriptor->script_count++;
    if (!has_one_key)
        return parse_multi(p, script, allow_uncompressed);
    script->key_count = 1;
    const btc_error error = parse_key(p, allow_uncompressed);
    return error ? error : expect(p, ")");
}

/* a script, or two trees in {} */
static btc_error parse_tree(parser* p)
{
    unsigned int depth = 0;
    uint32_t is_second = 0; /* one bit for each branch above the position, the lowest one for the innermost branch */
    for (;;) {
        btc_error error;
        while (starts_with(p, "{")) {
            if (depth == MAX_TREE_DEPTH)
                return BTC_ERR_UNSUPPORTED_SCRIPT;
            p->position++;
            depth++;
            is_second <<= 1;
        }
        /* The internal key and the scripts before are at least script_count + 1 keys, so this is never behind the array */
        p->descriptor->scripts[p->descriptor->script_count].depth = (uint8_t)depth;
        if ((error = parse_script(p)))
            return error;
        for (; depth > 0 && (is_second & 1); depth--, is_second >>= 1)
            if ((error = expect(p, "}")))
                return error;
        if (depth == 0)
            return BTC_OK;
        if ((error = expect(p, ",")))
            return error;
        is_second |= 1;
    }
}

static btc_error parse_address(parser* p)
{
    char address[BTC_ADDRESS_MAX_SIZE];
    const size_t len = strcspn(p->position, ")#");
    if (len >= sizeof(address))
        return BTC_ERR_INVALID_ADDRESS;
    memcpy(address, p->position, len);
    address[len] = 0;
    const btc_error error = btc_address_to_script(address, p->descriptor->chain, p->descriptor->raw);
    if (!error)
        p->position += len;
    return error;
}

static btc_error parse_raw(parser* p)
{
    cstring* script = p->descriptor->raw;
    const size_t len = strspn(p->position, "0123456789abcdefABCDEF");
    int script_len;
    if (len > 2 * BTC_DESCRIPTOR_MAX_RAW_SIZE)
        return BTC_ERR_UNSUPPORTED_SCRIPT;
    if (len == 0 || len % 2 != 0)
        return BTC_ERR_INVALID_DATA;
    cstr_resize(script, len / 2);
    utils_hex_to_bin(p->position, (unsigned char*)script->str, (int)len, &script_len);
    p->position += len;
    return BTC_OK;
}

static btc_error parse_descriptor(parser* p)
{
    btc_descriptor* descriptor = p->descriptor;
    btc_error error;
    if (accept(p, "tr(")) {
        descriptor->type = OUTPUT_TAPROOT;
        error = parse_key(p, false);
        if (!error && accept(p, ","))
            error = parse_tree(p);
    } else if (accept(p, "addr(")) {
        descriptor->type = OUTPUT_ADDRESS;
        error = parse_address(p);
    } else if (accept(p, "raw(")) {
        descriptor->type = OUTPUT_RAW;
        error = parse_raw(p);
    } else {
        descriptor->type = OUTPUT_SCRIPT;
        descriptor->in_sh = accept(p, "sh(");
        descriptor->in_wsh = accept(p, "wsh(");
        error = parse_script(p);
        if (!error && descriptor->in_sh && descriptor->in_wsh)
            error = expect(p, ")");
        if (error || (!descriptor->in_sh && !descriptor->in_wsh))
            goto out;
    }
    if (!error)
        error = expect(p, ")");
out:
    return !error && *p->position != '#' ? BTC_ERR_INVALID_DATA : error;
}

/* An upper limit for the number of keys in a text that ends at the '#'. There is a comma before each key, except for the
   first one */
static size_t max_key_count(const char* text)
{
    size_t count = 1;
    for (; *text != '#' && count < BTC_DESCRIPTOR_MAX_KEYS; text++)
        if (*text == ',')
            count++;
    return count;
}

static btc_descriptor* descriptor_new(size_t key_capacity, const btc_chainparams* chain)
{
    btc_descriptor* descriptor = btc_calloc(1, descriptor_size(key_capacity));
    descriptor->chain = chain;
    descriptor->path_count = 1;
    descriptor->key_capacity = (uint8_t)key_capacity;
    descriptor->raw = cstr_new_sz(0);
    return descriptor;
}

void btc_descriptor_free(btc_descriptor* descriptor)
{
    if (!descriptor)
        return;
    cstr_free(descriptor->raw, true);
    btc_mem_zero(descriptor, descriptor_size(descriptor->key_capacity));
    btc_free(descriptor);
}

static btc_error verify_checksum(const char* text, size_t* position_out)
{
    char checksum[CHECKSUM_LENGTH];
    const size_t len = strcspn(text, "#");
    const size_t used = calculate_checksum(text, len, checksum);
    *position_out = used;
    if (used != len)
        return BTC_ERR_INVALID_DATA;
    if (!text[len])
        return BTC_ERR_MISSING_CHECKSUM;
    *position_out = len + 1;
    if (strlen(text + len + 1) != CHECKSUM_LENGTH || memcmp(text + len + 1, checksum, CHECKSUM_LENGTH) != 0)
        return BTC_ERR_WRONG_CHECKSUM;
    *position_out = 0;
    return BTC_OK;
}

btc_error btc_descriptor_from_text(const char* text, const btc_chainparams* chain, btc_descriptor** descriptor_out, size_t* position_out)
{
    size_t position = 0;
    if (position_out)
        *position_out = 0;
    if (!descriptor_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *descriptor_out = NULL;
    if (!text || !chain)
        return BTC_ERR_INVALID_ARGUMENT;

    btc_error error = verify_checksum(text, &position);
    if (!error) {
        parser p = {text, descriptor_new(max_key_count(text), chain)};
        error = parse_descriptor(&p);
        if (error) {
            position = (size_t)(p.position - text);
            btc_descriptor_free(p.descriptor);
        } else {
            *descriptor_out = p.descriptor;
        }
    }
    if (position_out)
        *position_out = position;
    return error;
}

static btc_error derive_step(btc_hdnode* node, uint32_t step)
{
    if (btc_hdnode_has_privkey(node))
        return btc_hdnode_private_ckd(node, step) ? BTC_OK : BTC_ERR_INVALID_KEY;
    if (step & HARDENED)
        return BTC_ERR_NO_KEY;
    return btc_hdnode_public_ckd(node, step) ? BTC_OK : BTC_ERR_INVALID_KEY;
}

btc_error btc_descriptor_from_master_key(const btc_hdnode* master, btc_address_type type, uint32_t account, const btc_chainparams* chain, btc_descriptor** descriptor_out)
{
    uint32_t purpose;
    uint160 hash;
    if (!descriptor_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *descriptor_out = NULL;
    if (!master || !chain || account >= HARDENED)
        return BTC_ERR_INVALID_ARGUMENT;
    switch (type) {
    case BTC_ADDRESS_P2PKH:
        purpose = 44;
        break;
    case BTC_ADDRESS_P2SH_P2WPKH:
        purpose = 49;
        break;
    case BTC_ADDRESS_P2WPKH:
        purpose = 84;
        break;
    case BTC_ADDRESS_P2TR:
        purpose = 86;
        break;
    default:
        return BTC_ERR_INVALID_ARGUMENT;
    }
    if (!btc_hdnode_has_privkey(master))
        return BTC_ERR_NO_KEY;
    /* With the key of an account, the path would be a wrong one, and no other wallet would find the coins */
    if (master->depth != 0)
        return BTC_ERR_INVALID_KEY;

    btc_descriptor* descriptor = descriptor_new(1, chain);
    descriptor->type = type == BTC_ADDRESS_P2TR ? OUTPUT_TAPROOT : OUTPUT_SCRIPT;
    descriptor->in_sh = type == BTC_ADDRESS_P2SH_P2WPKH;
    descriptor->is_range = true;
    descriptor->path_count = 2;
    descriptor->key_count = 1;
    if (type != BTC_ADDRESS_P2TR) {
        descriptor->script_count = 1;
        descriptor->scripts[0].type = type == BTC_ADDRESS_P2PKH ? SCRIPT_PKH : SCRIPT_WPKH;
        descriptor->scripts[0].key_count = 1;
    }

    /* [fingerprint/purpose/coin/account]key/<0;1>/ and the star. The key is the one of the account, and not the master
       key: whoever gets its private text can't spend the coins of other accounts */
    descriptor_key* key = &descriptor->keys[0];
    key->type = KEY_EXTENDED;
    key->has_origin = true;
    key->is_range = true;
    key->origin_step_count = 3;
    key->step_count = 4;
    key->steps[0] = purpose | HARDENED;
    key->steps[1] = (strcmp(chain->bech32_hrp, "bc") == 0 ? 0 : 1) | HARDENED;
    key->steps[2] = account | HARDENED;
    key->steps[3] = 0;
    key->choice = 3;
    key->second_value = 1;
    key->u.node = *master;
    /* the fingerprint has to be the right one, also if somebody has only set the private key */
    btc_error error = btc_hdnode_fill_public_key(&key->u.node) ? BTC_OK : BTC_ERR_INVALID_KEY;
    btc_hdnode_get_hash160(&key->u.node, hash);
    memcpy(key->fingerprint, hash, sizeof(key->fingerprint));
    for (size_t i = 0; !error && i < key->origin_step_count; i++)
        error = derive_step(&key->u.node, key->steps[i]);
    if (error)
        btc_descriptor_free(descriptor);
    else
        *descriptor_out = descriptor;
    return error;
}

bool btc_descriptor_is_range(const btc_descriptor* descriptor)
{
    return descriptor && descriptor->is_range;
}

size_t btc_descriptor_get_path_count(const btc_descriptor* descriptor)
{
    return descriptor ? descriptor->path_count : 0;
}

static bool key_is_private(const descriptor_key* key)
{
    return key->type == KEY_WIF || (key->type == KEY_EXTENDED && btc_hdnode_has_privkey(&key->u.node));
}

bool btc_descriptor_has_private_key(const btc_descriptor* descriptor)
{
    for (size_t i = 0; descriptor && i < descriptor->key_count; i++)
        if (key_is_private(&descriptor->keys[i]))
            return true;
    return false;
}

static uint32_t get_step(const descriptor_key* key, size_t path, size_t position)
{
    return position == key->choice && path == 1 ? key->second_value : key->steps[position];
}

static btc_error derive_key(const descriptor_key* key, size_t path, uint32_t index, btc_pubkey* pubkey_out)
{
    btc_error error = BTC_OK;
    if (key->type == KEY_HEX || key->type == KEY_XONLY) {
        *pubkey_out = key->u.pubkey;
        return BTC_OK;
    }
    btc_hdnode node = key->u.node;
    for (size_t i = key->origin_step_count; !error && i < key->step_count; i++)
        error = derive_step(&node, get_step(key, path, i));
    if (!error && key->is_range)
        error = derive_step(&node, key->is_range_hardened ? index | HARDENED : index);
    btc_pubkey_init(pubkey_out);
    if (!error) {
        pubkey_out->compressed = true;
        memcpy(pubkey_out->pubkey, node.public_key, sizeof(node.public_key));
    }
    btc_mem_zero(&node, sizeof(node));
    return error;
}

/* the bytes of a key in a script. In Taproot, that is without the first one, the parity of Y */
static const uint8_t* key_bytes(const btc_descriptor* descriptor, const btc_pubkey* pubkey, size_t* len_out)
{
    const size_t skip = descriptor->type == OUTPUT_TAPROOT ? 1 : 0;
    *len_out = btc_pubkey_get_length(pubkey->pubkey[0]) - skip;
    return pubkey->pubkey + skip;
}

/* The order of the keys in sortedmulti (BIP67) and sortedmulti_a. Uncompressed keys start with another byte, so the
   lengths are equal if it matters */
static void sort_keys(const btc_descriptor* descriptor, void** pubkeys, size_t count)
{
    for (size_t i = 1; i < count; i++) {
        for (size_t j = i; j > 0; j--) {
            void *a = pubkeys[j - 1], *b = pubkeys[j];
            size_t len;
            const uint8_t* a_bytes = key_bytes(descriptor, a, &len);
            const uint8_t* b_bytes = key_bytes(descriptor, b, &len);
            if (memcmp(a_bytes, b_bytes, len) <= 0)
                break;
            pubkeys[j - 1] = b;
            pubkeys[j] = a;
        }
    }
}

/* pubkeys are the derived keys (btc_pubkey) of the script, and get sorted if necessary */
static btc_error build_script_from_keys(const btc_descriptor* descriptor, const descriptor_script* script, void** pubkeys, cstring* script_out)
{
    size_t len;
    const uint8_t* first_key = key_bytes(descriptor, pubkeys[0], &len);
    if (script->type == SCRIPT_PK) {
        cstr_resize(script_out, 0);
        btc_script_append_pushdata(script_out, first_key, len);
        btc_script_append_op(script_out, OP_CHECKSIG);
        return BTC_OK;
    }
    if (script->type == SCRIPT_PKH || script->type == SCRIPT_WPKH) {
        uint256 sha256;
        uint160 hash;
        btc_hash_sngl_sha256(first_key, len, sha256);
        btc_ripemd160(sha256, sizeof(sha256), hash);
        if (script->type == SCRIPT_PKH)
            btc_script_build_p2pkh(script_out, hash);
        else
            btc_script_build_p2wpkh(script_out, hash);
        return BTC_OK;
    }

    /* A script with many keys would grow several times. Each key has a byte for its length, and in Taproot an opcode */
    cstr_alloc_minsize(script_out, 3 + script->key_count * (len + 2));

    /* the derived keys have another order for each index */
    if (script->type == SCRIPT_SORTEDMULTI)
        sort_keys(descriptor, pubkeys, script->key_count);
    if (descriptor->type != OUTPUT_TAPROOT) {
        const vector list = {pubkeys, script->key_count, script->key_count, NULL};
        return btc_script_build_multisig(script_out, script->threshold, &list) ? BTC_OK : BTC_ERR_INVALID_DATA;
    }
    /* BIP387: count the valid signatures */
    cstr_resize(script_out, 0);
    for (size_t i = 0; i < script->key_count; i++) {
        const uint8_t* key = key_bytes(descriptor, pubkeys[i], &len);
        btc_script_append_pushdata(script_out, key, len);
        btc_script_append_op(script_out, i == 0 ? OP_CHECKSIG : OP_CHECKSIGADD);
    }
    btc_script_append_op(script_out, btc_encode_op_n(script->threshold));
    btc_script_append_op(script_out, OP_NUMEQUAL);
    return BTC_OK;
}

/* the innermost script, what is in sh() and wsh(), or one of those in tr() */
static btc_error build_script(const btc_descriptor* descriptor, const descriptor_script* script, size_t path, uint32_t index, cstring* script_out)
{
    /* One block: the pointers, then the keys. It isn't on the stack, because derive_key needs a lot of it */
    void** pointers = btc_malloc(script->key_count * (sizeof(void*) + sizeof(btc_pubkey)));
    btc_pubkey* pubkeys = (btc_pubkey*)(pointers + script->key_count);
    btc_error error = BTC_OK;
    for (size_t i = 0; !error && i < script->key_count; i++) {
        pointers[i] = &pubkeys[i];
        error = derive_key(&descriptor->keys[script->first_key + i], path, index, &pubkeys[i]);
    }
    if (!error)
        error = build_script_from_keys(descriptor, script, pointers, script_out);
    btc_free(pointers);
    return error;
}

static btc_error build_merkle_root(const btc_descriptor* descriptor, size_t path, uint32_t index, uint256 root_out)
{
    btc_tapleaf* leaves = btc_malloc(descriptor->script_count * sizeof(btc_tapleaf));
    btc_error error = BTC_OK;
    for (size_t i = 0; i < descriptor->script_count; i++) {
        cstring* script = cstr_new_sz(OUTPUT_SCRIPT_LENGTH);
        leaves[i].depth = descriptor->scripts[i].depth;
        leaves[i].leaf_version = BTC_TAPSCRIPT_LEAF_VERSION;
        leaves[i].script = script;
        if (!error)
            error = build_script(descriptor, &descriptor->scripts[i], path, index, script);
    }
    if (!error && !btc_taproot_merkle_root(leaves, descriptor->script_count, root_out))
        error = BTC_ERR_INVALID_DATA;
    for (size_t i = 0; i < descriptor->script_count; i++)
        cstr_free((cstring*)leaves[i].script, true);
    btc_free(leaves);
    return error;
}

static btc_error build_taproot_output(const btc_descriptor* descriptor, size_t path, uint32_t index, cstring* script_out)
{
    const bool has_scripts = descriptor->script_count > 0;
    btc_pubkey internal_key;
    uint256 merkle_root;
    uint8_t output_key[32];
    size_t len;
    btc_error error = derive_key(&descriptor->keys[0], path, index, &internal_key);
    if (!error && has_scripts)
        error = build_merkle_root(descriptor, path, index, merkle_root);
    if (error)
        return error;
    if (!btc_taproot_tweak_pubkey(key_bytes(descriptor, &internal_key, &len), has_scripts ? merkle_root : NULL, output_key, NULL))
        return BTC_ERR_INVALID_KEY;
    btc_script_build_witnessprogram(script_out, 1, output_key, sizeof(output_key));
    return BTC_OK;
}

/* also false if there is no descriptor */
static bool is_valid_position(const btc_descriptor* descriptor, size_t path, uint32_t index)
{
    return descriptor && path < descriptor->path_count && index < HARDENED && (index == 0 || descriptor->is_range);
}

/* All three scripts have to be empty, and can have a part of the result after an error. The last two can be NULL */
static btc_error build_all(const btc_descriptor* descriptor, size_t path, uint32_t index, cstring* script_out, cstring* redeem_script_out, cstring* witness_script_out)
{
    if (!is_valid_position(descriptor, path, index))
        return BTC_ERR_INVALID_ARGUMENT;
    if (descriptor->type == OUTPUT_TAPROOT)
        return build_taproot_output(descriptor, path, index, script_out);
    if (descriptor->type != OUTPUT_SCRIPT) {
        cstr_append_cstr(script_out, descriptor->raw);
        return BTC_OK;
    }

    const btc_error error = build_script(descriptor, &descriptor->scripts[0], path, index, script_out);
    if (error)
        return error;
    if (descriptor->in_wsh) {
        uint256 hash;
        if (witness_script_out)
            cstr_append_cstr(witness_script_out, script_out);
        btc_hash_sngl_sha256((const unsigned char*)script_out->str, script_out->len, hash);
        btc_script_build_witnessprogram(script_out, 0, hash, sizeof(hash));
    }
    if (descriptor->in_sh) {
        uint160 hash;
        if (redeem_script_out)
            cstr_append_cstr(redeem_script_out, script_out);
        btc_script_get_scripthash(script_out, hash);
        btc_script_build_p2sh(script_out, hash);
    }
    return BTC_OK;
}

/* Replaces the scripts. They are empty after an error, and the last two can be NULL */
static btc_error get_scripts(const btc_descriptor* descriptor, size_t path, uint32_t index, cstring* script_out, cstring* redeem_script_out, cstring* witness_script_out)
{
    cstring* const scripts[3] = {script_out, redeem_script_out, witness_script_out};
    for (size_t i = 0; i < 3; i++) {
        if (scripts[i])
            cstr_resize(scripts[i], 0);
    }
    const btc_error error = build_all(descriptor, path, index, script_out, redeem_script_out, witness_script_out);
    for (size_t i = 0; error && i < 3; i++) {
        if (scripts[i])
            cstr_resize(scripts[i], 0);
    }
    return error;
}

btc_error btc_descriptor_get_script(const btc_descriptor* descriptor, size_t path, uint32_t index, cstring* script_out)
{
    return script_out ? get_scripts(descriptor, path, index, script_out, NULL, NULL) : BTC_ERR_INVALID_ARGUMENT;
}

btc_error btc_descriptor_get_inner_scripts(const btc_descriptor* descriptor, size_t path, uint32_t index, cstring* redeem_script_out, cstring* witness_script_out)
{
    cstring* script = cstr_new_sz(OUTPUT_SCRIPT_LENGTH);
    const btc_error error = get_scripts(descriptor, path, index, script, redeem_script_out, witness_script_out);
    cstr_free(script, true);
    return error;
}

btc_error btc_descriptor_get_address(const btc_descriptor* descriptor, size_t path, uint32_t index, char* address_out, size_t address_size)
{
    if (!address_out || address_size == 0)
        return BTC_ERR_INVALID_ARGUMENT;
    address_out[0] = 0;
    cstring* script = cstr_new_sz(OUTPUT_SCRIPT_LENGTH);
    btc_error error = btc_descriptor_get_script(descriptor, path, index, script);
    if (!error)
        error = btc_address_from_script(script, descriptor->chain, address_out, address_size);
    cstr_free(script, true);
    return error;
}

static void write_text(cstring* text, const char* part)
{
    cstr_append_buf(text, part, strlen(part));
}

static void write_hex(cstring* text, const void* data, size_t len)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        const uint8_t byte = ((const uint8_t*)data)[i];
        cstr_append_c(text, digits[byte >> 4]);
        cstr_append_c(text, digits[byte & 15]);
    }
}

/* a number without the bit for hardened steps, which gives an h behind it */
static void write_number(cstring* text, uint32_t number)
{
    char part[16];
    snprintf(part, sizeof(part), "%u%s", (unsigned int)(number & ~HARDENED), number & HARDENED ? "h" : "");
    write_text(text, part);
}

btc_error btc_descriptor_get_key_path(const btc_descriptor* descriptor, size_t path, uint32_t index, char* text_out, size_t text_size)
{
    if (!text_out || text_size == 0)
        return BTC_ERR_INVALID_ARGUMENT;
    text_out[0] = 0;
    if (!is_valid_position(descriptor, path, index))
        return BTC_ERR_INVALID_ARGUMENT;
    if (descriptor->key_count != 1)
        return BTC_ERR_UNSUPPORTED_SCRIPT;

    const descriptor_key* key = &descriptor->keys[0];
    cstring* text = cstr_new_sz(BTC_DESCRIPTOR_PATH_MAX_SIZE);
    if (key->has_origin || (key->type == KEY_EXTENDED && key->u.node.depth == 0))
        cstr_append_c(text, 'm');
    for (size_t i = 0; i < (size_t)key->step_count + key->is_range; i++) {
        if (text->len > 0)
            cstr_append_c(text, '/');
        write_number(text, i < key->step_count ? get_step(key, path, i) : (key->is_range_hardened ? index | HARDENED : index));
    }
    btc_error error = BTC_OK;
    if (text->len == 0)
        error = BTC_ERR_NOT_FOUND;
    else if (text->len >= text_size)
        error = BTC_ERR_BUFFER_TOO_SMALL;
    else
        memcpy(text_out, text->str, text->len + 1);
    cstr_free(text, true);
    return error;
}

/* An upper limit for the length of the text. With enough memory from the beginning, the text never has to move, and
   leaves no copies of private keys behind */
static size_t max_text_length(const btc_descriptor* descriptor)
{
    /* tr(), a tree has at most 2 brackets and a comma for each script. Or an address or a script. And the checksum */
    size_t len = 32 + (descriptor->type == OUTPUT_ADDRESS ? BTC_ADDRESS_MAX_SIZE : 2 * descriptor->raw->len);
    len += descriptor->script_count * sizeof("sortedmulti_a(16){},");
    /* [fingerprint], the key, the second value and the star, a comma. Then /2147483647h for each step */
    for (size_t i = 0; i < descriptor->key_count; i++)
        len += 10 + 2 * BTC_ECKEY_UNCOMPRESSED_LENGTH + 14 + 3 + 1 + 12 * (size_t)descriptor->keys[i].step_count;
    return len;
}

/* the number of steps from the master key to the last hardened one */
static size_t count_to_hardened(const descriptor_key* key)
{
    size_t count = key->step_count;
    while (count > key->origin_step_count && !(key->steps[count - 1] & HARDENED) && !(count - 1 == key->choice && key->second_value & HARDENED))
        count--;
    return count;
}

/* the text of the key without its origin and path */
static btc_error write_key_only(cstring* text, const btc_descriptor* descriptor, const descriptor_key* key, const btc_hdnode* node, bool with_private_key)
{
    char part[EXTENDED_KEY_LENGTH + 1];
    size_t size = sizeof(part), len;
    bool ok = true;
    if (key->type == KEY_HEX) {
        /* a compressed key in tr stays one, although the first byte isn't used */
        write_hex(text, key->u.pubkey.pubkey, btc_pubkey_get_length(key->u.pubkey.pubkey[0]));
        return BTC_OK;
    } else if (key->type == KEY_XONLY) {
        write_hex(text, key->u.pubkey.pubkey + 1, BTC_ECKEY_COMPRESSED_LENGTH - 1);
        return BTC_OK;
    } else if (key->type == KEY_WIF && !with_private_key) {
        btc_pubkey pubkey = {.compressed = true};
        memcpy(pubkey.pubkey, node->public_key, sizeof(node->public_key));
        const uint8_t* bytes = key_bytes(descriptor, &pubkey, &len);
        write_hex(text, bytes, len);
        return BTC_OK;
    } else if (key->type == KEY_WIF) {
        btc_key private_key;
        memcpy(private_key.privkey, node->private_key, sizeof(private_key.privkey));
        ok = btc_privkey_encode_wif(&private_key, descriptor->chain, part, &size);
        btc_privkey_cleanse(&private_key);
    } else if (with_private_key && btc_hdnode_has_privkey(node)) {
        ok = btc_hdnode_serialize_private(node, descriptor->chain, part, sizeof(part));
    } else {
        ok = btc_hdnode_serialize_public(node, descriptor->chain, part, sizeof(part));
    }
    if (ok)
        write_text(text, part);
    btc_mem_zero(part, sizeof(part));
    return ok ? BTC_OK : BTC_ERR_INVALID_KEY;
}

static btc_error write_key(cstring* text, const btc_descriptor* descriptor, const descriptor_key* key, bool with_private_key)
{
    btc_hdnode node;
    uint8_t fingerprint[sizeof(key->fingerprint)];
    bool has_origin = key->has_origin;
    size_t origin_step_count = key->origin_step_count;
    btc_error error = BTC_OK;
    memset(&node, 0, sizeof(node));
    memcpy(fingerprint, key->fingerprint, sizeof(fingerprint));
    if (key->type == KEY_WIF || key->type == KEY_EXTENDED)
        node = key->u.node;

    /* BIP380: without the private key, nobody can calculate hardened steps. So the public text begins behind the last one,
       and the steps before belong to the origin. If the star is hardened, no public text can be used for addresses. Then
       the complete path is written, like in Bitcoin Core */
    const size_t hardened_count = count_to_hardened(key);
    if (!with_private_key && key_is_private(key) && !key->is_range_hardened && hardened_count > origin_step_count) {
        if (key->choice < hardened_count) {
            error = BTC_ERR_UNSUPPORTED_SCRIPT; /* there would have to be an xpub for each path */
            goto out;
        }
        if (!has_origin) {
            uint160 hash;
            btc_hdnode_get_hash160(&node, hash);
            memcpy(fingerprint, hash, sizeof(fingerprint));
            has_origin = true;
        }
        for (; !error && origin_step_count < hardened_count; origin_step_count++)
            error = derive_step(&node, key->steps[origin_step_count]);
        if (error)
            goto out;
    }

    if (has_origin) {
        cstr_append_c(text, '[');
        write_hex(text, fingerprint, sizeof(fingerprint));
    }
    for (size_t i = 0; i < origin_step_count; i++) {
        cstr_append_c(text, '/');
        write_number(text, key->steps[i]);
    }
    if (has_origin)
        cstr_append_c(text, ']');
    if ((error = write_key_only(text, descriptor, key, &node, with_private_key)))
        goto out;
    for (size_t i = origin_step_count; i < key->step_count; i++) {
        write_text(text, i == key->choice ? "/<" : "/");
        write_number(text, key->steps[i]);
        if (i == key->choice) {
            cstr_append_c(text, ';');
            write_number(text, key->second_value);
            cstr_append_c(text, '>');
        }
    }
    if (key->is_range)
        write_text(text, key->is_range_hardened ? "/*h" : "/*");
out:
    btc_mem_zero(&node, sizeof(node));
    return error;
}

static btc_error write_script(cstring* text, const btc_descriptor* descriptor, const descriptor_script* script, bool with_private_keys)
{
    static const char* const names[] = {"pk", "pkh", "wpkh", "multi", "sortedmulti"};
    const bool has_threshold = script->type == SCRIPT_MULTI || script->type == SCRIPT_SORTEDMULTI;
    write_text(text, names[script->type]);
    if (has_threshold && descriptor->type == OUTPUT_TAPROOT)
        write_text(text, "_a");
    cstr_append_c(text, '(');
    if (has_threshold)
        write_number(text, script->threshold);
    for (size_t i = 0; i < script->key_count; i++) {
        if (has_threshold)
            cstr_append_c(text, ',');
        const btc_error error = write_key(text, descriptor, &descriptor->keys[script->first_key + i], with_private_keys);
        if (error)
            return error;
    }
    cstr_append_c(text, ')');
    return BTC_OK;
}

/* the opposite of parse_tree() */
static btc_error write_tree(cstring* text, const btc_descriptor* descriptor, bool with_private_keys)
{
    unsigned int depth = 0;
    uint32_t is_second = 0;
    for (size_t i = 0; i < descriptor->script_count; i++) {
        for (; depth < descriptor->scripts[i].depth; depth++, is_second <<= 1)
            cstr_append_c(text, '{');
        const btc_error error = write_script(text, descriptor, &descriptor->scripts[i], with_private_keys);
        if (error)
            return error;
        for (; depth > 0 && (is_second & 1); depth--, is_second >>= 1)
            cstr_append_c(text, '}');
        if (depth > 0)
            cstr_append_c(text, ',');
        is_second |= 1;
    }
    return BTC_OK;
}

static btc_error write_descriptor(cstring* text, const btc_descriptor* descriptor, bool with_private_keys)
{
    btc_error error = BTC_OK;
    if (descriptor->type == OUTPUT_TAPROOT) {
        write_text(text, "tr(");
        error = write_key(text, descriptor, &descriptor->keys[0], with_private_keys);
        if (!error && descriptor->script_count > 0) {
            cstr_append_c(text, ',');
            error = write_tree(text, descriptor, with_private_keys);
        }
        cstr_append_c(text, ')');
    } else if (descriptor->type == OUTPUT_ADDRESS) {
        char address[BTC_ADDRESS_MAX_SIZE];
        error = btc_address_from_script(descriptor->raw, descriptor->chain, address, sizeof(address));
        write_text(text, "addr(");
        write_text(text, address);
        cstr_append_c(text, ')');
    } else if (descriptor->type == OUTPUT_RAW) {
        write_text(text, "raw(");
        write_hex(text, descriptor->raw->str, descriptor->raw->len);
        cstr_append_c(text, ')');
    } else {
        write_text(text, descriptor->in_sh ? "sh(" : "");
        write_text(text, descriptor->in_wsh ? "wsh(" : "");
        error = write_script(text, descriptor, &descriptor->scripts[0], with_private_keys);
        write_text(text, descriptor->in_sh ? ")" : "");
        write_text(text, descriptor->in_wsh ? ")" : "");
    }
    return error;
}

static btc_error to_text(const btc_descriptor* descriptor, bool with_private_keys, char** text_out)
{
    char checksum[CHECKSUM_LENGTH];
    if (!text_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *text_out = NULL;
    if (!descriptor)
        return BTC_ERR_INVALID_ARGUMENT;
    if (with_private_keys && !btc_descriptor_has_private_key(descriptor))
        return BTC_ERR_NO_KEY;

    cstring* text = cstr_new_sz(max_text_length(descriptor));
    const btc_error error = write_descriptor(text, descriptor, with_private_keys);
    if (error) {
        btc_mem_zero(text->str, text->len);
        cstr_free(text, true);
        return error;
    }
    calculate_checksum(text->str, text->len, checksum);
    cstr_append_c(text, '#');
    cstr_append_buf(text, checksum, sizeof(checksum));
    *text_out = text->str;
    cstr_free(text, false);
    return BTC_OK;
}

btc_error btc_descriptor_to_text(const btc_descriptor* descriptor, char** text_out)
{
    return to_text(descriptor, false, text_out);
}

btc_error btc_descriptor_to_private_text(const btc_descriptor* descriptor, char** text_out)
{
    return to_text(descriptor, true, text_out);
}
