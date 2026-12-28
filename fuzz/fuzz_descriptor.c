/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Fuzz target for output descriptors. The first byte selects the network, and
   the index for the scripts. The rest is a descriptor without a checksum.

   A fuzzer can't guess a valid key, because it has a checksum too, or is a
   point on the curve. So some characters that no valid descriptor has stand for
   a key, see placeholders. This also keeps the inputs short. */

#include <btc/address.h>
#include <btc/bip32.h>
#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/descriptor.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/ripemd160.h>
#include <btc/script.h>
#include <btc/taproot.h>
#include <btc/utils.h>

#include <string.h>

#include "fuzz.h"

static const char placeholders[] = "$%&!\"~^=";
enum {
    XPUB,
    XPRV,
    PUBKEY,
    WIF,
    XONLY,
    UNCOMPRESSED,
    ADDRESS,
    OTHER_XPRV,
    PLACEHOLDERS
};

static const btc_chainparams* const chains[] = {&btc_chainparams_main, &btc_chainparams_regtest};
static char values[2][PLACEHOLDERS][140];
static btc_hdnode nodes[PLACEHOLDERS]; /* of the extended keys, the others are empty */
static uint8_t uncompressed_key[65];   /* of all other keys */

static bool is_private(size_t placeholder)
{
    return placeholder == XPRV || placeholder == WIF || placeholder == OTHER_XPRV;
}

/* one of the placeholders, or another xprv or tprv. These letters alone can also be in an xpub or a checksum */
static bool contains_private_key(const char* text, size_t c)
{
    static const char separators[] = "(),{}[]/#";
    for (size_t i = 0; i < PLACEHOLDERS; i++)
        if (is_private(i) && strstr(text, values[c][i]))
            return true;
    while (*text) {
        const size_t len = strcspn(text, separators);
        if (len > 100 && strncmp(text + 1, "prv", 3) == 0)
            return true;
        text += len;
        text += strspn(text, separators);
    }
    return false;
}

static void init_values(void)
{
    static const uint8_t seed[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    btc_hdnode master, other;
    btc_key key;
    btc_pubkey pubkey;
    size_t len = sizeof(uncompressed_key);
    FUZZ_CHECK(btc_hdnode_from_seed(seed, sizeof(seed), &master));
    FUZZ_CHECK(btc_hdnode_derive(&master, "m/1h/2", &other) == BTC_OK);
    memset(&key, 7, sizeof(key));
    btc_pubkey_init(&pubkey);
    btc_pubkey_from_key(&key, &pubkey);
    btc_ecc_get_pubkey(key.privkey, uncompressed_key, &len, false);
    nodes[XPRV] = nodes[XPUB] = master;
    memset(nodes[XPUB].private_key, 0, sizeof(nodes[XPUB].private_key));
    nodes[OTHER_XPRV] = other;
    for (size_t i = 0; i < 2; i++) {
        size_t wif_size = sizeof(values[i][WIF]);
        FUZZ_CHECK(btc_hdnode_serialize_public(&master, chains[i], values[i][XPUB], sizeof(values[i][XPUB])));
        FUZZ_CHECK(btc_hdnode_serialize_private(&master, chains[i], values[i][XPRV], sizeof(values[i][XPRV])));
        FUZZ_CHECK(btc_hdnode_serialize_private(&other, chains[i], values[i][OTHER_XPRV], sizeof(values[i][OTHER_XPRV])));
        FUZZ_CHECK(btc_privkey_encode_wif(&key, chains[i], values[i][WIF], &wif_size));
        utils_bin_to_hex(pubkey.pubkey, 33, values[i][PUBKEY]);
        utils_bin_to_hex(pubkey.pubkey + 1, 32, values[i][XONLY]);
        utils_bin_to_hex(uncompressed_key, 65, values[i][UNCOMPRESSED]);
        FUZZ_CHECK(btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2SH_P2WPKH, chains[i], values[i][ADDRESS], sizeof(values[i][ADDRESS])) == BTC_OK);
    }
}

/* ---- The rules of the BIPs again, as simple as possible, with recursion, and directly from the input: every key is one
   character. It only has the result, and not the reason for an error ---- */

typedef struct {
    const char* p;
    size_t c, path;
    uint32_t index;
    size_t keys;
    bool is_invalid;
    bool is_unknown; /* there is a key or an address without a placeholder, nothing can be said about the result */
    bool misses_key; /* a hardened step after an xpub */
    bool is_range, has_choice;
} reference;

enum context {
    TOP,
    SH,
    WSH,
    TR
};

static bool next_is(reference* r, const char* text)
{
    const size_t len = strlen(text);
    if (r->is_invalid || strncmp(r->p, text, len) != 0)
        return false;
    r->p += len;
    return true;
}

static void need(reference* r, const char* text)
{
    if (!next_is(r, text))
        r->is_invalid = true;
}

static uint32_t reference_number(reference* r)
{
    uint64_t number = 0;
    const char* start = r->p;
    for (; *r->p >= '0' && *r->p <= '9' && number < 0x80000000; r->p++)
        number = 10 * number + (uint64_t)(*r->p - '0');
    if (r->p == start || number >= 0x80000000)
        r->is_invalid = true;
    return (uint32_t)number;
}

static uint32_t reference_step(reference* r)
{
    const uint32_t number = reference_number(r);
    return next_is(r, "h") || next_is(r, "'") ? number + 0x80000000 : number;
}

static void reference_derive(reference* r, btc_hdnode* node, uint32_t step)
{
    if (r->is_invalid || r->misses_key)
        return;
    if (btc_hdnode_has_privkey(node))
        FUZZ_CHECK(btc_hdnode_private_ckd(node, step));
    else if (step >= 0x80000000)
        r->misses_key = true;
    else
        FUZZ_CHECK(btc_hdnode_public_ckd(node, step));
}

/* the bytes of the key in a script. Returns their number */
static size_t reference_key(reference* r, bool allow_uncompressed, enum context context, uint8_t* key)
{
    size_t steps = 0, choices = 0;
    if (++r->keys > BTC_DESCRIPTOR_MAX_KEYS)
        r->is_invalid = true;
    if (next_is(r, "[")) {
        if (strspn(r->p, "0123456789abcdefABCDEF") < 8)
            r->is_invalid = true;
        else
            r->p += 8;
        for (; next_is(r, "/"); steps++)
            reference_step(r);
        need(r, "]");
    }
    if (r->is_invalid)
        return 0;

    const size_t len = strcspn(r->p, "/,(){}[]");
    const char* found = *r->p ? strchr(placeholders, *r->p) : NULL;
    if (len != 1 || !found) {
        /* there is no key with less than 51 characters, but some placeholders are parts of one, like in 02" */
        r->is_unknown |= len > 50 || strcspn(r->p, placeholders) < len;
        r->is_invalid = true;
        return 0;
    }
    const size_t type = (size_t)(found - placeholders);
    r->p++;
    if (type == ADDRESS || (type == XONLY && context != TR) || (type == UNCOMPRESSED && !allow_uncompressed))
        r->is_invalid = true;
    if (type == UNCOMPRESSED) {
        memcpy(key, uncompressed_key, 65);
        return 65;
    }
    key[0] = 2 + (uncompressed_key[64] & 1);
    memcpy(key + 1, uncompressed_key + 1, 32);

    if (type == XPUB || type == XPRV || type == OTHER_XPRV) {
        btc_hdnode node = nodes[type];
        for (; next_is(r, "/"); steps++) {
            uint32_t step;
            if (next_is(r, "*")) {
                r->is_range = true;
                step = r->index + (next_is(r, "h") || next_is(r, "'") ? 0x80000000 : 0);
                reference_derive(r, &node, step);
                steps++;
                break;
            }
            if (next_is(r, "<")) {
                step = reference_step(r);
                need(r, ";");
                const uint32_t second = r->is_invalid ? step : reference_step(r);
                need(r, ">");
                if (step == second || choices++ > 0)
                    r->is_invalid = true;
                if (r->path == 1)
                    step = second;
                r->has_choice = true;
            } else {
                step = reference_step(r);
            }
            reference_derive(r, &node, step);
        }
        memcpy(key, node.public_key, 33);
    }
    if (steps > BTC_DESCRIPTOR_MAX_STEPS)
        r->is_invalid = true;
    if (context == TR)
        memmove(key, key + 1, 32);
    return context == TR ? 32 : 33;
}

static void add_byte(cstring* script, unsigned int byte)
{
    cstr_append_c(script, (char)byte);
}

static void add_push(cstring* script, const uint8_t* data, size_t len)
{
    add_byte(script, (unsigned int)len);
    cstr_append_buf(script, data, len);
}

static void add_hash160(cstring* script, const void* data, size_t len)
{
    uint256 sha256;
    uint160 hash;
    btc_hash_sngl_sha256(data, len, sha256);
    btc_ripemd160(sha256, 32, hash);
    add_push(script, hash, 20);
}

static int compare_keys(const void* a, const void* b)
{
    return memcmp(a, b, 65);
}

static void reference_multi(reference* r, enum context context, bool is_sorted, cstring* script)
{
    uint8_t keys[BTC_DESCRIPTOR_MAX_KEYS + 1][65];
    size_t count = 0;
    memset(keys, 0, sizeof(keys));
    const uint32_t threshold = reference_number(r);
    while (next_is(r, ",")) {
        reference_key(r, context == TOP || context == SH, context, keys[count]);
        if (r->is_invalid)
            return;
        count++;
    }
    need(r, ")");
    if (threshold < 1 || threshold > count || (context == TOP && count > 3))
        r->is_invalid = true;
    if (r->is_invalid)
        return;
    if (is_sorted)
        qsort(keys, count, sizeof(keys[0]), compare_keys);
    if (context != TR)
        add_byte(script, 0x50 + threshold);
    for (size_t i = 0; i < count; i++) {
        add_push(script, keys[i], context == TR ? 32 : keys[i][0] == 4 ? 65 :
                                                                         33);
        if (context == TR)
            add_byte(script, i > 0 ? 0xba : 0xac);
    }
    add_byte(script, 0x50 + (context == TR ? threshold : (uint32_t)count));
    add_byte(script, context == TR ? 0x9c : 0xae);
    if (context == SH && script->len > 520)
        r->is_invalid = true;
}

static void reference_script(reference* r, enum context context, cstring* script);

static void reference_tree(reference* r, unsigned int depth, uint256 hash)
{
    memset(hash, 0, 32);
    if (depth > BTC_DESCRIPTOR_MAX_KEYS)
        r->is_invalid = true;
    if (next_is(r, "{")) {
        uint256 other;
        reference_tree(r, depth + 1, hash);
        need(r, ",");
        if (r->is_invalid)
            return;
        reference_tree(r, depth + 1, other);
        need(r, "}");
        btc_tapbranch_hash(hash, other, hash);
    } else {
        cstring* script = cstr_new_sz(64);
        reference_script(r, TR, script);
        btc_tapleaf_hash(BTC_TAPSCRIPT_LEAF_VERSION, script, hash);
        cstr_free(script, true);
    }
}

static void reference_script(reference* r, enum context context, cstring* script)
{
    uint8_t key[65] = {0};
    uint256 hash;
    size_t len;
    const bool allow_uncompressed = context == TOP || context == SH;
    if (next_is(r, "pk(")) {
        len = reference_key(r, allow_uncompressed, context, key);
        add_push(script, key, len);
        add_byte(script, 0xac);
    } else if (next_is(r, "pkh(")) {
        len = reference_key(r, allow_uncompressed, context, key);
        cstr_append_buf(script, "\x76\xa9", 2);
        add_hash160(script, key, len);
        cstr_append_buf(script, "\x88\xac", 2);
    } else if ((context == TOP || context == SH) && next_is(r, "wpkh(")) {
        len = reference_key(r, false, context, key);
        add_byte(script, 0);
        add_hash160(script, key, len);
    } else if (context != TR && next_is(r, "multi(")) {
        reference_multi(r, context, false, script);
        return;
    } else if (context != TR && next_is(r, "sortedmulti(")) {
        reference_multi(r, context, true, script);
        return;
    } else if (context == TR && next_is(r, "multi_a(")) {
        reference_multi(r, context, false, script);
        return;
    } else if (context == TR && next_is(r, "sortedmulti_a(")) {
        reference_multi(r, context, true, script);
        return;
    } else if (context == TOP && next_is(r, "sh(")) {
        cstring* inner = cstr_new_sz(64);
        reference_script(r, SH, inner);
        add_byte(script, 0xa9);
        add_hash160(script, inner->str, inner->len);
        add_byte(script, 0x87);
        cstr_free(inner, true);
    } else if ((context == TOP || context == SH) && next_is(r, "wsh(")) {
        cstring* inner = cstr_new_sz(64);
        reference_script(r, WSH, inner);
        btc_hash_sngl_sha256((const uint8_t*)inner->str, inner->len, hash);
        add_byte(script, 0);
        add_push(script, hash, 32);
        cstr_free(inner, true);
    } else if (context == TOP && next_is(r, "tr(")) {
        uint8_t output_key[32] = {0};
        reference_key(r, false, TR, key);
        const bool has_tree = next_is(r, ",");
        if (has_tree)
            reference_tree(r, 0, hash);
        if (!r->is_invalid && !r->misses_key)
            FUZZ_CHECK(btc_taproot_tweak_pubkey(key, has_tree ? hash : NULL, output_key, NULL));
        add_byte(script, 0x51);
        add_push(script, output_key, 32);
    } else if (context == TOP && next_is(r, "addr(")) {
        if (next_is(r, "^)"))
            FUZZ_CHECK(btc_address_to_script(values[r->c][ADDRESS], chains[r->c], script) == BTC_OK);
        else
            r->is_unknown = true;
        return;
    } else if (context == TOP && next_is(r, "raw(")) {
        len = strspn(r->p, "0123456789abcdefABCDEF");
        r->is_unknown = r->p[len] != 0 && strchr(placeholders, r->p[len]);
        r->is_invalid |= len == 0 || len % 2 != 0 || len > 2 * BTC_DESCRIPTOR_MAX_RAW_SIZE;
        for (size_t i = 0; !r->is_invalid && i < len; i += 2) {
            const char digits[3] = {r->p[i], r->p[i + 1], 0};
            add_byte(script, (unsigned int)strtoul(digits, NULL, 16));
        }
        r->p += len;
    } else {
        r->is_invalid = true;
    }
    need(r, ")");
}

/* descriptor is NULL if the library has refused the input */
static void compare_with_reference(const btc_descriptor* descriptor, const char* input, uint32_t index, size_t c)
{
    cstring *script = cstr_new_sz(0), *redeem = cstr_new_sz(0), *witness = cstr_new_sz(0);
    for (size_t path = 0; path < 2; path++) {
        reference r = {.p = input, .c = c, .path = path, .index = index};
        cstring* expected = cstr_new_sz(64);
        reference_script(&r, TOP, expected);
        if (!r.is_unknown) {
            FUZZ_CHECK((descriptor != NULL) == (!r.is_invalid && !*r.p));
            if (descriptor) {
                FUZZ_CHECK(btc_descriptor_is_range(descriptor) == r.is_range);
                FUZZ_CHECK(btc_descriptor_get_path_count(descriptor) == (r.has_choice ? 2 : 1));
            }
            if (descriptor && (path == 0 || r.has_choice)) {
                const btc_error error = btc_descriptor_get_script(descriptor, path, r.is_range ? index : 0, script);
                FUZZ_CHECK(error == (r.misses_key ? BTC_ERR_NO_KEY : BTC_OK));
                FUZZ_CHECK(error || cstr_equal(script, expected));
                /* check_inner_scripts() compares them with the output, but only if they are there */
                FUZZ_CHECK(btc_descriptor_get_inner_scripts(descriptor, path, r.is_range ? index : 0, redeem, witness) == error);
                FUZZ_CHECK((redeem->len > 0) == (!error && strncmp(input, "sh(", 3) == 0));
                FUZZ_CHECK((witness->len > 0) == (!error && strstr(input, "wsh(")));
            }
        }
        cstr_free(expected, true);
    }
    cstr_free(script, true);
    cstr_free(redeem, true);
    cstr_free(witness, true);
}

/* ---- the checks that don't need another implementation ---- */

static btc_descriptor* read_text(const char* text, const btc_chainparams* chain)
{
    btc_descriptor* descriptor;
    size_t position = 1;
    FUZZ_CHECK(btc_descriptor_from_text(text, chain, &descriptor, &position) == BTC_OK && position == 0);
    return descriptor;
}

/* the output contains the hash of the inner scripts */
static void check_inner_scripts(const cstring* script, const cstring* redeem, const cstring* witness)
{
    const cstring* outside = script;
    if (redeem->len > 0) {
        uint256 sha256;
        uint160 hash;
        btc_hash_sngl_sha256((const uint8_t*)redeem->str, redeem->len, sha256);
        btc_ripemd160(sha256, sizeof(sha256), hash);
        FUZZ_CHECK(redeem->len <= 520);
        FUZZ_CHECK(script->len == 23 && memcmp(script->str, "\xa9\x14", 2) == 0 && memcmp(script->str + 2, hash, 20) == 0 && script->str[22] == (char)0x87);
        outside = redeem;
    }
    if (witness->len > 0) {
        uint256 hash;
        btc_hash_sngl_sha256((const uint8_t*)witness->str, witness->len, hash);
        FUZZ_CHECK(outside->len == 34 && memcmp(outside->str, "\0\x20", 2) == 0 && memcmp(outside->str + 2, hash, 32) == 0);
    }
}

/* Both have the same scripts. can_differ: b is the public form, and can miss a private key */
static void check_scripts(const btc_descriptor* a, const btc_descriptor* b, uint32_t index, const btc_chainparams* chain, bool can_differ)
{
    cstring *a_script = cstr_new("old"), *b_script = cstr_new("old"), *redeem = cstr_new("old"), *witness = cstr_new("old");
    const size_t paths = btc_descriptor_get_path_count(a);
    FUZZ_CHECK(paths == 1 || paths == 2);
    FUZZ_CHECK(btc_descriptor_get_path_count(b) == paths && btc_descriptor_is_range(a) == btc_descriptor_is_range(b));
    if (!btc_descriptor_is_range(a))
        index = 0;
    for (size_t path = 0; path < paths; path++) {
        char address[BTC_ADDRESS_MAX_SIZE];
        const btc_error error = btc_descriptor_get_script(a, path, index, a_script);
        const btc_error b_error = btc_descriptor_get_script(b, path, index, b_script);
        FUZZ_CHECK(!error || error == BTC_ERR_NO_KEY);
        FUZZ_CHECK(b_error == error || (can_differ && b_error == BTC_ERR_NO_KEY));
        FUZZ_CHECK(!b_error || b_script->len == 0);
        FUZZ_CHECK(b_error || cstr_equal(a_script, b_script));
        FUZZ_CHECK(btc_descriptor_get_inner_scripts(a, path, index, redeem, witness) == error);
        FUZZ_CHECK(error ? a_script->len + redeem->len + witness->len == 0 : a_script->len > 0);
        if (!error)
            check_inner_scripts(a_script, redeem, witness);

        /* the address leads back to the script */
        const btc_error address_error = btc_descriptor_get_address(a, path, index, address, sizeof(address));
        FUZZ_CHECK(error ? address_error == error : !address_error || address_error == BTC_ERR_UNSUPPORTED_SCRIPT);
        FUZZ_CHECK((address[0] == 0) == (address_error != BTC_OK));
        if (!address_error)
            FUZZ_CHECK(btc_address_to_script(address, chain, b_script) == BTC_OK && cstr_equal(a_script, b_script));
    }
    FUZZ_CHECK(btc_descriptor_get_script(a, paths, 0, a_script) == BTC_ERR_INVALID_ARGUMENT);
    if (!btc_descriptor_is_range(a))
        FUZZ_CHECK(btc_descriptor_get_script(a, 0, 1, a_script) == BTC_ERR_INVALID_ARGUMENT);
    cstr_free(a_script, true);
    cstr_free(b_script, true);
    cstr_free(redeem, true);
    cstr_free(witness, true);
}

/* The address again, with the path from the master key. Only for a P2WPKH address of XPUB or XPRV */
static void check_key_path(const btc_descriptor* descriptor, const char* text, uint32_t index, size_t c)
{
    if (!btc_descriptor_is_range(descriptor))
        index = 0;
    for (size_t path = 0; path < btc_descriptor_get_path_count(descriptor); path++) {
        char key_path[BTC_DESCRIPTOR_PATH_MAX_SIZE], address[BTC_ADDRESS_MAX_SIZE], expected[BTC_ADDRESS_MAX_SIZE];
        btc_hdnode node;
        btc_pubkey pubkey = {.compressed = true};
        const btc_error error = btc_descriptor_get_key_path(descriptor, path, index, key_path, sizeof(key_path));
        FUZZ_CHECK(!error || error == BTC_ERR_UNSUPPORTED_SCRIPT || error == BTC_ERR_NOT_FOUND);
        FUZZ_CHECK((key_path[0] == 0) == (error != BTC_OK));
        const bool is_master = strncmp(text, "wpkh(", 5) == 0 && (strncmp(text + 5, values[c][XPUB], 111) == 0 || strncmp(text + 5, values[c][XPRV], 111) == 0);
        if (!is_master || btc_descriptor_get_address(descriptor, path, index, address, sizeof(address)))
            continue;
        FUZZ_CHECK(!error);
        FUZZ_CHECK(btc_hdnode_derive(&nodes[XPRV], strcmp(key_path, "m") == 0 ? "m/" : key_path, &node) == BTC_OK);
        memcpy(pubkey.pubkey, node.public_key, sizeof(node.public_key));
        FUZZ_CHECK(btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2WPKH, chains[c], expected, sizeof(expected)) == BTC_OK);
        FUZZ_CHECK(strcmp(address, expected) == 0);
    }
}

static void check_descriptor(const btc_descriptor* descriptor, const char* text, uint32_t index, size_t c)
{
    const bool has_private_key = btc_descriptor_has_private_key(descriptor);
    char *public_text, *private_text, *again;

    /* no private key in the public text, wherever it was in the input */
    const btc_error error = btc_descriptor_to_text(descriptor, &public_text);
    if (error) {
        FUZZ_CHECK(error == BTC_ERR_UNSUPPORTED_SCRIPT && !public_text);
        FUZZ_CHECK(has_private_key && strchr(text, '<') && strpbrk(text, "h'"));
    } else {
        FUZZ_CHECK(!contains_private_key(public_text, c));
        btc_descriptor* public = read_text(public_text, chains[c]);
        FUZZ_CHECK(!btc_descriptor_has_private_key(public));
        check_scripts(descriptor, public, index, chains[c], strstr(public_text, "/*h") != NULL);
        FUZZ_CHECK(btc_descriptor_to_text(public, &again) == BTC_OK && strcmp(again, public_text) == 0);
        btc_free(again);
        btc_descriptor_free(public);
    }

    /* the private one says exactly the same as the input */
    FUZZ_CHECK(btc_descriptor_to_private_text(descriptor, &private_text) == (has_private_key ? BTC_OK : BTC_ERR_NO_KEY));
    FUZZ_CHECK((private_text != NULL) == has_private_key);
    if (private_text) {
        btc_descriptor* private = read_text(private_text, chains[c]);
        check_scripts(descriptor, private, index, chains[c], false);
        FUZZ_CHECK(btc_descriptor_to_private_text(private, &again) == BTC_OK && strcmp(again, private_text) == 0);
        btc_free(again);
        FUZZ_CHECK(btc_descriptor_to_text(private, &again) == error);
        FUZZ_CHECK(error || strcmp(again, public_text) == 0);
        btc_free(again);
        btc_descriptor_free(private);
    }
    btc_free(public_text);
    btc_free(private_text);
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    btc_ecc_start();
    init_values();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static const uint32_t indexes[] = {0, 1, 1000, 0x7fffffff};
    if (size < 1 || size > 2000)
        return 0;
    const size_t c = data[0] & 1;
    const uint32_t index = indexes[data[0] >> 1 & 3];

    cstring* text = cstr_new_sz(size);
    cstring* input = cstr_new_sz(size);
    for (size_t i = 1; i < size && data[i]; i++) {
        const char* found = strchr(placeholders, data[i]);
        cstr_append_c(input, (char)data[i]);
        if (found)
            cstr_append_buf(text, values[c][found - placeholders], strlen(values[c][found - placeholders]));
        else
            cstr_append_c(text, (char)data[i]);
    }

    btc_descriptor* descriptor;
    size_t position = 0;
    char* complete;
    const btc_error checksum_error = btc_descriptor_add_checksum(text->str, &complete);
    FUZZ_CHECK((complete != NULL) == !checksum_error);
    /* an input with a # has its own checksum, usually a wrong one */
    const btc_error error = btc_descriptor_from_text(complete ? complete : text->str, chains[c], &descriptor, &position);
    FUZZ_CHECK((descriptor != NULL) == !error);
    FUZZ_CHECK(error ? position <= text->len + 1 : position == 0);
    FUZZ_CHECK(error != BTC_ERR_MISSING_CHECKSUM || text->len == 0);
    FUZZ_CHECK(error != BTC_ERR_WRONG_CHECKSUM || !complete);
    if (!checksum_error)
        compare_with_reference(descriptor, input->str, index, c);
    if (descriptor) {
        check_descriptor(descriptor, text->str, index, c);
        check_key_path(descriptor, text->str, index, c);
    }
    btc_descriptor_free(descriptor);

    /* the longest valid one is well below this */
    FUZZ_CHECK(error || text->len < 6000);
    btc_free(complete);
    cstr_free(text, true);
    cstr_free(input, true);
    return 0;
}
