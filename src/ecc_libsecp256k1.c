#include "secp256k1/include/secp256k1.h"
#include "secp256k1/include/secp256k1_extrakeys.h"
#include "secp256k1/include/secp256k1_preallocated.h"
#include "secp256k1/include/secp256k1_recovery.h"
#include "secp256k1/include/secp256k1_schnorrsig.h"

#include <stdint.h>
#include <string.h>

#include <btc/btc.h>
#include <btc/ecc.h>
#include <btc/memory.h>
#include <btc/random.h>

static secp256k1_context* secp256k1_ctx = NULL;

/* Parsing, serializing, range checks and tweaking a private key work with the
   static context, also if btc_ecc_start has not been called. */
static const secp256k1_context* ctx_or_static(void)
{
    return secp256k1_ctx ? secp256k1_ctx : secp256k1_context_static;
}

/* secp256k1_context_create would use malloc, and not the functions of btc_mem_set_mapper */
static secp256k1_context* new_context(void)
{
    void* memory = btc_malloc(secp256k1_context_preallocated_size(SECP256K1_CONTEXT_NONE));
    return memory ? secp256k1_context_preallocated_create(memory, SECP256K1_CONTEXT_NONE) : NULL;
}

static void free_context(secp256k1_context* ctx)
{
    secp256k1_context_preallocated_destroy(ctx);
    btc_free(ctx); /* the context is at the beginning of its memory */
}

bool btc_ecc_start(void)
{
    if (secp256k1_ctx)
        return true;

    btc_random_init();

    secp256k1_context* ctx = new_context();
    if (ctx == NULL)
        return false;

    uint8_t seed[32];
    bool ret = btc_random_bytes(seed, sizeof(seed), 0) && secp256k1_context_randomize(ctx, seed);
    btc_mem_zero(seed, sizeof(seed));
    if (!ret) {
        free_context(ctx);
        return false;
    }

    secp256k1_ctx = ctx;
    return true;
}

void btc_ecc_stop(void)
{
    secp256k1_context* ctx = secp256k1_ctx;
    secp256k1_ctx = NULL;

    if (ctx)
        free_context(ctx);
}

bool btc_ecc_get_pubkey(const uint8_t* private_key, uint8_t* public_key, size_t* in_outlen, bool compressed)
{
    secp256k1_pubkey pubkey;
    const size_t expected_len = compressed ? BTC_ECKEY_COMPRESSED_LENGTH : BTC_ECKEY_UNCOMPRESSED_LENGTH;

    if (*in_outlen < expected_len)
        return false;
    memset(public_key, 0, *in_outlen);

    if (!secp256k1_ctx)
        return false;

    if (!secp256k1_ec_pubkey_create(secp256k1_ctx, &pubkey, (const unsigned char*)private_key))
        return false;

    return secp256k1_ec_pubkey_serialize(secp256k1_ctx, public_key, in_outlen, &pubkey, compressed ? SECP256K1_EC_COMPRESSED : SECP256K1_EC_UNCOMPRESSED);
}

bool btc_ecc_private_key_tweak_add(uint8_t* private_key, const uint8_t* tweak)
{
    return secp256k1_ec_seckey_tweak_add(ctx_or_static(), (unsigned char*)private_key, (const unsigned char*)tweak);
}

bool btc_ecc_public_key_tweak_add(uint8_t* public_key_inout, const uint8_t* tweak)
{
    size_t out = BTC_ECKEY_COMPRESSED_LENGTH;
    secp256k1_pubkey pubkey;

    if (!secp256k1_ctx)
        return false;
    if (!secp256k1_ec_pubkey_parse(secp256k1_ctx, &pubkey, public_key_inout, 33))
        return false;

    if (!secp256k1_ec_pubkey_tweak_add(secp256k1_ctx, &pubkey, (const unsigned char*)tweak))
        return false;

    if (!secp256k1_ec_pubkey_serialize(secp256k1_ctx, public_key_inout, &out, &pubkey, SECP256K1_EC_COMPRESSED))
        return false;

    return true;
}

bool btc_ecc_verify_privatekey(const uint8_t* private_key)
{
    return secp256k1_ec_seckey_verify(ctx_or_static(), (const unsigned char*)private_key);
}

bool btc_ecc_verify_pubkey(const uint8_t* public_key, bool compressed)
{
    secp256k1_pubkey pubkey;

    if (!secp256k1_ec_pubkey_parse(ctx_or_static(), &pubkey, public_key, compressed ? 33 : 65)) {
        memset(&pubkey, 0, sizeof(pubkey));
        return false;
    }

    memset(&pubkey, 0, sizeof(pubkey));
    return true;
}

bool btc_ecc_pubkey_decompress(const uint8_t* public_key, uint8_t* public_key_out)
{
    size_t out = BTC_ECKEY_UNCOMPRESSED_LENGTH;
    secp256k1_pubkey pubkey;
    if (secp256k1_ec_pubkey_parse(ctx_or_static(), &pubkey, public_key, BTC_ECKEY_COMPRESSED_LENGTH) &&
        secp256k1_ec_pubkey_serialize(ctx_or_static(), public_key_out, &out, &pubkey, SECP256K1_EC_UNCOMPRESSED))
        return true;

    memset(public_key_out, 0, BTC_ECKEY_UNCOMPRESSED_LENGTH);
    return false;
}

/* the first byte of R in DER is 0 if its highest bit is set, so R needs 33 bytes then */
static bool has_low_r(const secp256k1_ecdsa_signature* sig)
{
    uint8_t compact[64];
    return secp256k1_ecdsa_signature_serialize_compact(secp256k1_ctx, compact, sig) && compact[0] < 0x80;
}

/* Signs again with another nonce until R is low, like Bitcoin Core, so that both give the same
   signatures. Each attempt works with a probability of 50%. The limit is only reached if
   libsecp256k1 or the hardware doesn't work. */
static bool ecdsa_sign_low_r(const uint8_t* private_key, const uint256 hash, secp256k1_ecdsa_signature* sig)
{
    uint8_t extra_entropy[32] = {0}; /* the number of the attempt, little endian */
    if (!secp256k1_ecdsa_sign(secp256k1_ctx, sig, hash, private_key, secp256k1_nonce_function_rfc6979, NULL))
        return false;
    while (!has_low_r(sig)) {
        if (++extra_entropy[0] == 0 ||
            !secp256k1_ecdsa_sign(secp256k1_ctx, sig, hash, private_key, secp256k1_nonce_function_rfc6979, extra_entropy))
            return false;
    }
    return true;
}

/* A signature with a calculation error can reveal the private key, if there is also a
   correct one for the same hash. So each new signature is verified, with a public key
   that is calculated again from the private key. libsecp256k1 leaves that to the caller. */
static bool ecdsa_sign(const uint8_t* private_key, const uint256 hash, secp256k1_ecdsa_signature* sig)
{
    secp256k1_pubkey pubkey;
    return secp256k1_ctx &&
           ecdsa_sign_low_r(private_key, hash, sig) &&
           secp256k1_ec_pubkey_create(secp256k1_ctx, &pubkey, private_key) &&
           secp256k1_ecdsa_verify(secp256k1_ctx, sig, hash, &pubkey);
}

bool btc_ecc_sign(const uint8_t* private_key, const uint256 hash, unsigned char* sigder, size_t* outlen)
{
    const size_t size = *outlen;
    secp256k1_ecdsa_signature sig;
    if (ecdsa_sign(private_key, hash, &sig) &&
        secp256k1_ecdsa_signature_serialize_der(secp256k1_ctx, sigder, outlen, &sig))
        return true;

    /* no signature is longer, so don't rely on a size that is larger than the buffer */
    memset(sigder, 0, size < 70 ? size : 70);
    *outlen = 0;
    return false;
}

bool btc_ecc_sign_compact(const uint8_t* private_key, const uint256 hash, unsigned char* sigcomp, size_t* outlen)
{
    secp256k1_ecdsa_signature sig;
    if (ecdsa_sign(private_key, hash, &sig) &&
        secp256k1_ecdsa_signature_serialize_compact(secp256k1_ctx, sigcomp, &sig)) {
        *outlen = 64;
        return true;
    }

    memset(sigcomp, 0, 64);
    *outlen = 0;
    return false;
}

bool btc_ecc_sign_compact_recoverable(const uint8_t* private_key, const uint256 hash, unsigned char* sigrec, size_t* outlen, int* recid)
{
    /* the recovered key is only the right one if the signature and the recovery id are correct */
    secp256k1_ecdsa_recoverable_signature sig;
    secp256k1_pubkey pubkey, recovered;
    if (secp256k1_ctx &&
        secp256k1_ecdsa_sign_recoverable(secp256k1_ctx, &sig, hash, private_key, secp256k1_nonce_function_rfc6979, NULL) &&
        secp256k1_ec_pubkey_create(secp256k1_ctx, &pubkey, private_key) &&
        secp256k1_ecdsa_recover(secp256k1_ctx, &recovered, &sig, hash) &&
        secp256k1_ec_pubkey_cmp(secp256k1_ctx, &pubkey, &recovered) == 0 &&
        secp256k1_ecdsa_recoverable_signature_serialize_compact(secp256k1_ctx, sigrec, recid, &sig)) {
        *outlen = 64; /* the recovery id is not part of sigrec */
        return true;
    }

    memset(sigrec, 0, 64);
    *outlen = 0;
    *recid = -1;
    return false;
}

bool btc_ecc_recover_pubkey(const unsigned char* sigrec, const uint256 hash, const int recid, uint8_t* public_key, size_t* outlen)
{
    if (!secp256k1_ctx)
        return false;

    /* libsecp256k1 aborts the process if one of these is out of range */
    if (recid < 0 || recid > 3 || *outlen < BTC_ECKEY_COMPRESSED_LENGTH)
        return false;

    secp256k1_pubkey pubkey;
    secp256k1_ecdsa_recoverable_signature sig;

    if (!secp256k1_ecdsa_recoverable_signature_parse_compact(secp256k1_ctx, &sig, sigrec, recid))
        return false;

    if (!secp256k1_ecdsa_recover(secp256k1_ctx, &pubkey, &sig, hash))
        return false;

    if (!secp256k1_ec_pubkey_serialize(secp256k1_ctx, public_key, outlen, &pubkey, SECP256K1_EC_COMPRESSED))
        return false;

    return true;
}

bool btc_ecc_verify_sig(const uint8_t* public_key, bool compressed, const uint256 hash, const unsigned char* sigder, size_t siglen)
{
    if (!secp256k1_ctx)
        return false;

    secp256k1_ecdsa_signature sig;
    secp256k1_pubkey pubkey;

    if (!secp256k1_ec_pubkey_parse(secp256k1_ctx, &pubkey, public_key, compressed ? 33 : 65))
        return false;

    if (!secp256k1_ecdsa_signature_parse_der(secp256k1_ctx, &sig, sigder, siglen))
        return false;

    return secp256k1_ecdsa_verify(secp256k1_ctx, &sig, hash, &pubkey);
}

bool btc_ecc_compact_to_der_normalized(const unsigned char* sigcomp_in, unsigned char* sigder_out, size_t* sigder_len_out)
{
    secp256k1_ecdsa_signature sig;
    if (!secp256k1_ecdsa_signature_parse_compact(ctx_or_static(), &sig, sigcomp_in))
        return false;

    secp256k1_ecdsa_signature sigNorm;
    secp256k1_ecdsa_signature_normalize(ctx_or_static(), &sigNorm, &sig);

    return secp256k1_ecdsa_signature_serialize_der(ctx_or_static(), sigder_out, sigder_len_out, &sigNorm);
}

bool btc_ecc_der_to_compact(const unsigned char* sigder_in, size_t sigder_len, unsigned char* sigcomp_out)
{
    secp256k1_ecdsa_signature sig;
    if (!secp256k1_ecdsa_signature_parse_der(ctx_or_static(), &sig, sigder_in, sigder_len))
        return false;

    return secp256k1_ecdsa_signature_serialize_compact(ctx_or_static(), sigcomp_out, &sig);
}

bool btc_ecc_verify_xonly_pubkey(const uint8_t* xonly)
{
    secp256k1_xonly_pubkey pubkey;
    return secp256k1_xonly_pubkey_parse(ctx_or_static(), &pubkey, xonly);
}

/* writes the x-only form of pubkey if valid is true, otherwise zeros */
static bool serialize_xonly(bool valid, const secp256k1_pubkey* pubkey, uint8_t* xonly, int* parity)
{
    secp256k1_xonly_pubkey xonly_pubkey;
    if (valid &&
        secp256k1_xonly_pubkey_from_pubkey(ctx_or_static(), &xonly_pubkey, parity, pubkey) &&
        secp256k1_xonly_pubkey_serialize(ctx_or_static(), xonly, &xonly_pubkey))
        return true;
    memset(xonly, 0, 32);
    if (parity)
        *parity = 0;
    return false;
}

bool btc_ecc_get_xonly_pubkey(const uint8_t* private_key, uint8_t* xonly, int* parity)
{
    secp256k1_pubkey pubkey;
    /* libsecp256k1 aborts the process if it has to create a key with the static context */
    bool valid = secp256k1_ctx && secp256k1_ec_pubkey_create(secp256k1_ctx, &pubkey, private_key);
    return serialize_xonly(valid, &pubkey, xonly, parity);
}

bool btc_ecc_schnorr_sign(const uint8_t* private_key, const uint256 hash, const uint8_t* aux_rand32, uint8_t* sig64)
{
    secp256k1_keypair keypair;
    secp256k1_xonly_pubkey pubkey;
    bool ret;

    /* verified for the same reason as in ecdsa_sign, BIP340 recommends it too */
    ret = secp256k1_ctx &&
          secp256k1_keypair_create(secp256k1_ctx, &keypair, private_key) &&
          secp256k1_schnorrsig_sign32(secp256k1_ctx, sig64, hash, &keypair, aux_rand32) &&
          secp256k1_keypair_xonly_pub(secp256k1_ctx, &pubkey, NULL, &keypair) &&
          secp256k1_schnorrsig_verify(secp256k1_ctx, sig64, hash, BTC_HASH_LENGTH, &pubkey);
    btc_mem_zero(&keypair, sizeof(keypair));
    if (!ret)
        memset(sig64, 0, 64);
    return ret;
}

bool btc_ecc_schnorr_verify(const uint8_t* xonly, const uint256 hash, const uint8_t* sig64)
{
    secp256k1_xonly_pubkey pubkey;
    return secp256k1_xonly_pubkey_parse(ctx_or_static(), &pubkey, xonly) &&
           secp256k1_schnorrsig_verify(ctx_or_static(), sig64, hash, BTC_HASH_LENGTH, &pubkey);
}

bool btc_ecc_xonly_tweak_add(const uint8_t* xonly, const uint8_t* tweak, uint8_t* xonly_out, int* parity)
{
    secp256k1_xonly_pubkey pubkey;
    secp256k1_pubkey tweaked;
    bool valid = secp256k1_xonly_pubkey_parse(ctx_or_static(), &pubkey, xonly) &&
                 secp256k1_xonly_pubkey_tweak_add(ctx_or_static(), &tweaked, &pubkey, tweak);
    return serialize_xonly(valid, &tweaked, xonly_out, parity);
}

bool btc_ecc_private_key_xonly_tweak_add(const uint8_t* private_key, const uint8_t* tweak, uint8_t* private_key_out)
{
    secp256k1_keypair keypair;
    bool ret = secp256k1_ctx &&
               secp256k1_keypair_create(secp256k1_ctx, &keypair, private_key) &&
               secp256k1_keypair_xonly_tweak_add(secp256k1_ctx, &keypair, tweak) &&
               secp256k1_keypair_sec(secp256k1_ctx, private_key_out, &keypair);
    btc_mem_zero(&keypair, sizeof(keypair));
    if (!ret)
        memset(private_key_out, 0, 32);
    return ret;
}
