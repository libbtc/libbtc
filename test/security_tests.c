/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Regression tests for the findings in SECURITY_REVIEW.md, most of them only
   show the full effect in a build with -fsanitize=address,undefined */

#include <btc/aes256_cbc.h>
#include <btc/base58.h>
#include <btc/bip32.h>
#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/memory.h>
#include <btc/random.h>
#include <btc/script.h>
#include <btc/serialize.h>
#include <btc/tool.h>
#include <btc/tx.h>
#include <btc/utils.h>
#include <btc/vector.h>
#ifdef WITH_NET
#include <btc/protocol.h>
#endif
#ifdef WITH_LOGDB
#include <logdb/logdb.h>
#include <logdb/logdb_core.h>
#endif

#include <limits.h>
#ifndef _MSC_VER
#include <search.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "utest.h"

static cstring* cstr_from_hex(const char* hex)
{
    int outlen = 0;
    uint8_t* bin = btc_malloc(strlen(hex) / 2 + 1);
    utils_hex_to_bin(hex, bin, strlen(hex), &outlen);
    cstring* s = cstr_new_buf(bin, outlen);
    btc_free(bin);
    return s;
}

static int cstr_is_hex(const cstring* s, const char* hex)
{
    cstring* expected = cstr_from_hex(hex);
    int ret = cstr_equal(s, expected);
    cstr_free(expected, true);
    return ret;
}

static btc_bool tx_from_hex(btc_tx* tx, const char* hex, size_t* consumed)
{
    cstring* s = cstr_from_hex(hex);
    btc_bool ret = btc_tx_deserialize((const unsigned char*)s->str, s->len, tx, consumed, true);
    cstr_free(s, true);
    return ret;
}

/* ------------------------------------------------------------------ */

/* official vectors of BIP143 (all signature hash types) */
static const struct {
    const char* tx;
    unsigned int input;
    const char* script_code;
    uint64_t amount;
    int hashtype;
    const char* sighash;
} bip143_tests[] = {
    {"0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000",
     1, "76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac", 600000000ULL, 0x01,
     "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"},
    {"0100000001db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a54770100000000feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac92040000",
     0, "76a91479091972186c449eb1ded22b78e40d009bdf008988ac", 1000000000ULL, 0x01,
     "64f3b0f4dd2bb3aa1ce8566d220cc74dda9df97d8490cc81d89d735c92e59fb6"},
    {"0100000002fe3dc9208094f3ffd12645477b3dc56f60ec4fa8e6f5d67c565d1c6b9216b36e0000000000ffffffff0815cf020f013ed6cf91d29f4202e8a58726b1ac6c79da47c23d1bee0a6925f80000000000ffffffff0100f2052a010000001976a914a30741f8145e5acadf23f751864167f32e0963f788ac00000000",
     1, "21026dccc749adc2a9d0d89497ac511f760f45c47dc5ed9cf352a58ac706453880aeadab210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac", 4900000000ULL, 0x03,
     "82dde6e4f1e94d02c2b7ad03d2115d691f48d064e9d52f58194a6637e4194391"},
    {"0100000002fe3dc9208094f3ffd12645477b3dc56f60ec4fa8e6f5d67c565d1c6b9216b36e0000000000ffffffff0815cf020f013ed6cf91d29f4202e8a58726b1ac6c79da47c23d1bee0a6925f80000000000ffffffff0100f2052a010000001976a914a30741f8145e5acadf23f751864167f32e0963f788ac00000000",
     1, "210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac", 4900000000ULL, 0x03,
     "fef7bd749cce710c5c052bd796df1af0d935e59cea63736268bcbe2d2134fc47"},
    {"0100000002e9b542c5176808107ff1df906f46bb1f2583b16112b95ee5380665ba7fcfc0010000000000ffffffff80e68831516392fcd100d186b3c2c7b95c80b53c77e77c35ba03a66b429a2a1b0000000000ffffffff0280969800000000001976a914de4b231626ef508c9a74a8517e6783c0546d6b2888ac80969800000000001976a9146648a8cd4531e1ec47f35916de8e259237294d1e88ac00000000",
     0, "0063ab68210392972e2eb617b2388771abe27235fd5ac44af8e61693261550447a4c3e39da98ac", 16777215ULL, 0x83,
     "e9071e75e25b8a1e298a72f0d2e9f4f95a0f5cdf86a533cda597eb402ed13b3a"},
    {"0100000002e9b542c5176808107ff1df906f46bb1f2583b16112b95ee5380665ba7fcfc0010000000000ffffffff80e68831516392fcd100d186b3c2c7b95c80b53c77e77c35ba03a66b429a2a1b0000000000ffffffff0280969800000000001976a914de4b231626ef508c9a74a8517e6783c0546d6b2888ac80969800000000001976a9146648a8cd4531e1ec47f35916de8e259237294d1e88ac00000000",
     1, "68210392972e2eb617b2388771abe27235fd5ac44af8e61693261550447a4c3e39da98ac", 16777215ULL, 0x83,
     "cd72f1f1a433ee9df816857fad88d8ebd97e09a75cd481583eb841c330275e54"},
    {"010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000",
     0, "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae", 987654321ULL, 0x01,
     "185c0be5263dce5b4bb50a047973c1b6272bfbd0103a89444597dc40b248ee7c"},
    {"010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000",
     0, "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae", 987654321ULL, 0x02,
     "e9733bc60ea13c95c6527066bb975a2ff29a925e80aa14c213f686cbae5d2f36"},
    {"010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000",
     0, "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae", 987654321ULL, 0x03,
     "1e1f1c303dc025bd664acb72e583e933fae4cff9148bf78c157d1e8f78530aea"},
    {"010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000",
     0, "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae", 987654321ULL, 0x81,
     "2a67f03e63a6a422125878b40b82da593be8d4efaafe88ee528af6e5a9955c6e"},
    {"010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000",
     0, "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae", 987654321ULL, 0x82,
     "781ba15f3779d5542ce8ecb5c18716733a5ee42a6f51488ec96154934e2c890a"},
    {"010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000",
     0, "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae", 987654321ULL, 0x83,
     "511e8e52ed574121fc1b654970395502128263f62662e076dc6baf05c2e6a99b"},
    {"010000000169c12106097dc2e0526493ef67f21269fe888ef05c7a3a5dacab38e1ac8387f14c1d000000ffffffff0101000000000000000000000000",
     0, "ad4830450220487fb382c4974de3f7d834c1b617fe15860828c7f96454490edd6d891556dcc9022100baf95feb48f845d5bfc9882eb6aeefa1bc3790e39f59eaa46ff7f15ae626c53e01", 200000ULL, 0x01,
     "71c9cd9b2869b9c70b01b1f0360c148f42dee72297db312638df136f43311f23"},
};

/* official vectors of BIP350 */
static const struct {
    const char* address;
    const char* script;
} bip350_valid[] = {
    {"BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"},
    {"tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"},
    {"bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y", "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6"},
    {"BC1SW50QGDZ25J", "6002751e"},
    {"bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", "5210751e76e8199196d454941c45d1b3a323"},
    {"tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy", "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"},
    {"tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c", "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"},
    {"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"},
};

static const char* bip350_invalid[] = {
    "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut", /* Invalid human-readable part */
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd", /* Invalid checksum (Bech32 instead of Bech32m) */
    "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf", /* Invalid checksum (Bech32 instead of Bech32m) */
    "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL", /* Invalid checksum (Bech32 instead of Bech32m) */
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh", /* Invalid checksum (Bech32m instead of Bech32) */
    "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47", /* Invalid checksum (Bech32m instead of Bech32) */
    "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4", /* Invalid character in checksum */
    "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R", /* Invalid witness version */
    "bc1pw5dgrnzv", /* Invalid program length (1 byte) */
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav", /* Invalid program length (41 bytes) */
    "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P", /* Invalid program length for witness version 0 (per BIP141) */
    "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq", /* Mixed case */
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf", /* zero padding of more than 4 bits */
    "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j", /* Non-zero padding in 8-to-5 conversion */
    "bc1gmk9yu", /* Empty data section */
};

/* official vector 5 of BIP32, all of them are invalid */
static const char* bip32_invalid[] = {
    "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm", /* pubkey version / prvkey mismatch */
    "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH", /* prvkey version / pubkey mismatch */
    "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn", /* invalid pubkey prefix 04 */
    "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ", /* invalid prvkey prefix 04 */
    "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4", /* invalid pubkey prefix 01 */
    "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J", /* invalid prvkey prefix 01 */
    "xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv", /* zero depth with non-zero parent fingerprint */
    "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ", /* zero depth with non-zero parent fingerprint */
    "xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN", /* zero depth with non-zero index */
    "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8", /* zero depth with non-zero index */
    "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4", /* unknown extended key version */
    "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9", /* unknown extended key version */
    "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx", /* private key 0 not in 1..n-1 */
    "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G", /* private key n not in 1..n-1 */
    "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY", /* invalid pubkey 020000000000000000000000000000000000000000000000000000000000000007 */
    "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL", /* invalid checksum */
};

void test_sec_bip143()
{
    for (size_t i = 0; i < sizeof(bip143_tests) / sizeof(bip143_tests[0]); i++) {
        btc_tx* tx = btc_tx_new();
        u_assert_int_eq(tx_from_hex(tx, bip143_tests[i].tx, NULL), true);
        cstring* script = cstr_from_hex(bip143_tests[i].script_code);
        uint256 hash;
        u_assert_int_eq(btc_tx_sighash(tx, script, bip143_tests[i].input, bip143_tests[i].hashtype, bip143_tests[i].amount, SIGVERSION_WITNESS_V0, hash), true);
        char hex[65];
        utils_bin_to_hex(hash, sizeof(hash), hex);
        u_assert_str_eq(hex, bip143_tests[i].sighash);
        cstr_free(script, true);
        btc_tx_free(tx);
    }
}

void test_sec_addresses()
{
    btc_tx* tx = btc_tx_new();
    for (size_t i = 0; i < sizeof(bip350_valid) / sizeof(bip350_valid[0]); i++) {
        const char c = bip350_valid[i].address[0];
        const btc_chainparams* chain = (c == 't') ? &btc_chainparams_test : &btc_chainparams_main;
        const btc_chainparams* other = (c == 't') ? &btc_chainparams_main : &btc_chainparams_test;
        size_t outputs = tx->vout->len;
        u_assert_int_eq(btc_tx_add_address_out(tx, chain, 1000, bip350_valid[i].address), true);
        u_assert_int_eq(tx->vout->len, outputs + 1);
        btc_tx_out* out = vector_idx(tx->vout, outputs);
        u_assert_int_eq(out->value, 1000);
        u_assert_int_eq(cstr_is_hex(out->script_pubkey, bip350_valid[i].script), true);
        /* wrong network */
        u_assert_int_eq(btc_tx_add_address_out(tx, other, 1000, bip350_valid[i].address), false);
        u_assert_int_eq(tx->vout->len, outputs + 1);
    }
    vector_resize(tx->vout, 0);

    for (size_t i = 0; i < sizeof(bip350_invalid) / sizeof(bip350_invalid[0]); i++) {
        u_assert_int_eq(btc_tx_add_address_out(tx, &btc_chainparams_main, 1000, bip350_invalid[i]), false);
        u_assert_int_eq(btc_tx_add_address_out(tx, &btc_chainparams_test, 1000, bip350_invalid[i]), false);
    }

    /* base58: valid checksum, but only a 2 byte payload */
    u_assert_int_eq(btc_tx_add_address_out(tx, &btc_chainparams_main, 1000, "18Vkf4bM"), false);
    u_assert_int_eq(btc_tx_add_address_out(tx, &btc_chainparams_main, 1000, ""), false);

    /* one byte too short and one byte too long */
    uint8_t payload[22] = {0};
    char addr[64];
    u_assert_int_eq(btc_base58_encode_check(payload, 20, addr, sizeof(addr)) > 0, true);
    u_assert_int_eq(btc_tx_add_address_out(tx, &btc_chainparams_main, 1000, addr), false);
    u_assert_int_eq(btc_base58_encode_check(payload, 22, addr, sizeof(addr)) > 0, true);
    u_assert_int_eq(btc_tx_add_address_out(tx, &btc_chainparams_main, 1000, addr), false);
    u_assert_int_eq(btc_base58_encode_check(payload, 21, addr, sizeof(addr)) > 0, true);
    u_assert_int_eq(btc_tx_add_address_out(tx, &btc_chainparams_main, -1, addr), false);
    u_assert_int_eq(tx->vout->len, 0);
    u_assert_int_eq(btc_tx_add_address_out(tx, &btc_chainparams_main, 1000, addr), true);
    u_assert_int_eq(tx->vout->len, 1);

    uint256 puzzle = {1};
    u_assert_int_eq(btc_tx_add_puzzle_out(tx, 1000, puzzle, 1), false);
    u_assert_int_eq(btc_tx_add_puzzle_out(tx, 1000, puzzle, sizeof(puzzle)), true);
    btc_tx_free(tx);

    /* a buffer larger than 128 bytes must work */
    uint8_t big[256];
    u_assert_int_eq(btc_base58_decode_check("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", big, sizeof(big)), 25);
}

void test_sec_bip32()
{
    btc_hdnode node, node2;
    for (size_t i = 0; i < sizeof(bip32_invalid) / sizeof(bip32_invalid[0]); i++)
        u_assert_int_eq(btc_hdnode_deserialize(bip32_invalid[i], &btc_chainparams_main, &node), false);

    /* valid checksum and version, but only 5 bytes */
    u_assert_int_eq(btc_hdnode_deserialize("4M9CmcmWsFs4", &btc_chainparams_main, &node), false);
    u_assert_int_eq(btc_hdnode_deserialize("", &btc_chainparams_main, &node), false);

    uint8_t seed[16] = {1, 2, 3};
    btc_hdnode master;
    u_assert_int_eq(btc_hdnode_from_seed(seed, sizeof(seed), &master), true);

    static const char* valid[] = {"m/", "m/0", "m/0/", "m/2147483647", "m/2147483647'", "m/0'/1h/2H/3p"};
    static const char* invalid[] = {"", "m", "/", "n/0", "m//", "m/0//1", "m/'", "m/0''", "m/-1", "m/ 1", "m/+1", "m/1a", "m/0x1", "m/2147483648", "m/2147483649'", "m/4294967296", "m/18446744073709551616", "m/99999999999999999999999999999999"};
    for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++)
        u_assert_int_eq(btc_hd_generate_key(&node, valid[i], master.private_key, master.chain_code, false), true);
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        memset(&node, 0xff, sizeof(node));
        u_assert_int_eq(btc_hd_generate_key(&node, invalid[i], master.private_key, master.chain_code, false), false);
        u_assert_int_eq(btc_hdnode_has_privkey(&node), false);
    }

    /* public only node: no private derivation, no hardened derivation, no leftovers */
    memset(&node, 0xff, sizeof(node));
    u_assert_int_eq(btc_hd_generate_key(&node, "m/", master.public_key, master.chain_code, true), true);
    u_assert_int_eq(btc_hdnode_has_privkey(&node), false);
    node2 = node;
    u_assert_int_eq(btc_hdnode_private_ckd(&node, 0), false);
    u_assert_int_eq(btc_hdnode_public_ckd(&node, 0x80000000), false);
    u_assert_mem_eq(&node, &node2, sizeof(node));

    /* both derivations must have the same result */
    u_assert_int_eq(btc_hdnode_public_ckd(&node, 7), true);
    node2 = master;
    u_assert_int_eq(btc_hdnode_private_ckd(&node2, 7), true);
    u_assert_mem_eq(node.public_key, node2.public_key, sizeof(node.public_key));
    u_assert_mem_eq(node.chain_code, node2.chain_code, sizeof(node.chain_code));
    u_assert_int_eq(node.fingerprint == node2.fingerprint, true);

    /* the depth has only one byte */
    node = master;
    for (int i = 0; i < 255; i++)
        u_assert_int_eq(btc_hdnode_private_ckd(&node, 0), true);
    u_assert_int_eq(node.depth, 255);
    u_assert_int_eq(btc_hdnode_private_ckd(&node, 0), false);

    /* the range is one level deeper than what is possible */
    char ext[200], ext2[200], step[200];
    u_assert_int_eq(btc_hdnode_serialize_private(&node, &btc_chainparams_main, ext, sizeof(ext)), true);
    u_assert_int_eq(hd_derive(&btc_chainparams_main, ext, "m/0", ext2, sizeof(ext2)), false);
    u_assert_int_eq(hd_derive(&btc_chainparams_main, ext, "m/", ext2, sizeof(ext2)), true);
    u_assert_str_eq(ext, ext2);

    /* deriving in two steps keeps depth, fingerprint and child number */
    u_assert_int_eq(btc_hdnode_serialize_private(&master, &btc_chainparams_main, ext, sizeof(ext)), true);
    u_assert_int_eq(hd_derive(&btc_chainparams_main, ext, "m/1/2'", ext2, sizeof(ext2)), true);
    u_assert_int_eq(hd_derive(&btc_chainparams_main, ext, "m/1", step, sizeof(step)), true);
    u_assert_int_eq(hd_derive(&btc_chainparams_main, step, "m/2'", ext, sizeof(ext)), true);
    u_assert_str_eq(ext, ext2);

    /* too small buffers */
    u_assert_int_eq(btc_hdnode_serialize_private(&master, &btc_chainparams_main, ext, 20), false);
}

void test_sec_keys()
{
    btc_key key;
    btc_pubkey pubkey;
    char wif[100], addr[BTC_ADDRESS_MAX_SIZE];
    size_t wiflen = sizeof(wif);

    /* key zero and WIFs with a wrong length or compression flag */
    memset(&key, 0, sizeof(key));
    u_assert_int_eq(btc_privkey_encode_wif(&key, &btc_chainparams_main, wif, &wiflen), false);
    u_assert_int_eq(btc_pubkey_from_key(&key, &pubkey), false);
    uint8_t payload[35] = {0};
    payload[0] = btc_chainparams_main.b58prefix_secret_address;
    payload[33] = 1;
    u_assert_int_eq(btc_base58_encode_check(payload, 34, wif, sizeof(wif)) > 0, true);
    u_assert_int_eq(btc_privkey_decode_wif(wif, &btc_chainparams_main, &key), false);
    payload[32] = 5;
    u_assert_int_eq(btc_base58_encode_check(payload, 34, wif, sizeof(wif)) > 0, true);
    u_assert_int_eq(btc_privkey_decode_wif(wif, &btc_chainparams_main, &key), true);
    u_assert_int_eq(btc_base58_encode_check(payload, 33, wif, sizeof(wif)) > 0, true);
    u_assert_int_eq(btc_privkey_decode_wif(wif, &btc_chainparams_main, &key), false);
    u_assert_int_eq(btc_base58_encode_check(payload, 35, wif, sizeof(wif)) > 0, true);
    u_assert_int_eq(btc_privkey_decode_wif(wif, &btc_chainparams_main, &key), false);
    payload[33] = 2;
    u_assert_int_eq(btc_base58_encode_check(payload, 34, wif, sizeof(wif)) > 0, true);
    u_assert_int_eq(btc_privkey_decode_wif(wif, &btc_chainparams_main, &key), false);

    u_assert_int_eq(btc_privkey_gen(&key), true);
    btc_pubkey_init(&pubkey);
    u_assert_int_eq(btc_pubkey_from_key(&key, &pubkey), true);

    /* the NUL needs a byte as well */
    size_t hexsize = 66;
    char* hex = btc_malloc(67);
    u_assert_int_eq(btc_pubkey_get_hex(&pubkey, hex, &hexsize), false);
    hexsize = 67;
    u_assert_int_eq(btc_pubkey_get_hex(&pubkey, hex, &hexsize), true);
    u_assert_int_eq(hexsize, 66);
    btc_free(hex);

    /* uncompressed keys are not standard for segwit */
    btc_pubkey uncompressed;
    btc_pubkey_init(&uncompressed);
    size_t len = BTC_ECKEY_UNCOMPRESSED_LENGTH;
    u_assert_int_eq(btc_ecc_get_pubkey(key.privkey, uncompressed.pubkey, &len, false), true);
    uncompressed.compressed = false;
    u_assert_int_eq(btc_pubkey_getaddr_p2pkh(&uncompressed, &btc_chainparams_main, addr), true);
    u_assert_int_eq(btc_pubkey_getaddr_p2wpkh(&uncompressed, &btc_chainparams_main, addr), false);
    u_assert_str_eq(addr, "");
    u_assert_int_eq(btc_pubkey_getaddr_p2sh_p2wpkh(&uncompressed, &btc_chainparams_main, addr), false);

    /* recoverable signature: 64 bytes, invalid recovery ids must not abort */
    uint256 hash = {1, 2, 3};
    uint8_t sig[64];
    size_t siglen = 0;
    int recid = -1;
    btc_pubkey recovered;
    u_assert_int_eq(btc_key_sign_hash_compact_recoverable(&key, hash, sig, &siglen, &recid), true);
    u_assert_int_eq(siglen, 64);
    u_assert_int_eq(btc_key_sign_recover_pubkey(sig, hash, -1, &recovered), false);
    u_assert_int_eq(btc_key_sign_recover_pubkey(sig, hash, 4, &recovered), false);
    u_assert_int_eq(btc_key_sign_recover_pubkey(sig, hash, recid, &recovered), true);
    u_assert_mem_eq(recovered.pubkey, pubkey.pubkey, BTC_ECKEY_COMPRESSED_LENGTH);
}

/* a failing random source must never result in a key */
static void rnd_fail_init(void) {}
static btc_bool rnd_fail_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)buf;
    (void)len;
    (void)update_seed;
    return false;
}

void test_sec_random_failure()
{
    const btc_rnd_mapper failing = {rnd_fail_init, rnd_fail_bytes};
    btc_key key;
    char wif[100] = {0}, hex[65] = {0}, ext[200] = {0};

    btc_rnd_set_mapper(failing);
    btc_privkey_init(&key);
    u_assert_int_eq(btc_privkey_gen(&key), false);
    u_assert_int_eq(btc_privkey_is_valid(&key), false);
    u_assert_int_eq(gen_privatekey(&btc_chainparams_main, wif, sizeof(wif), hex), false);
    u_assert_str_eq(hex, "");
    u_assert_int_eq(hd_gen_master(&btc_chainparams_main, ext, sizeof(ext)), false);
    btc_rnd_set_mapper_default();
    u_assert_int_eq(btc_privkey_gen(&key), true);
}

void test_sec_serialize()
{
    static const struct {
        const char* hex;
        int ok;
        uint32_t value;
    } tests[] = {
        {"00", true, 0}, {"fc", true, 252}, {"fdfd00", true, 253}, {"fdffff", true, 0xffff}, {"fe00000100", true, 0x10000}, {"fe00000002", true, 0x02000000},
        /* non canonical */
        {"fd0500", false, 0}, {"fdfc00", false, 0}, {"feffff0000", false, 0}, {"ff0500000000000000", false, 0}, {"ffffffffff00000000", false, 0},
        /* too large (was truncated to 5) */
        {"fe01000002", false, 0}, {"ff0500000001000000", false, 0},
        /* too short */
        {"", false, 0}, {"fd", false, 0}, {"fdfd", false, 0}, {"fe000001", false, 0}, {"ff00000000010000", false, 0}};
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        cstring* s = cstr_from_hex(tests[i].hex);
        struct const_buffer buf = {s->str, s->len};
        uint32_t v = 0xffffffff;
        u_assert_int_eq(deser_varlen(&v, &buf), tests[i].ok);
        /* 0 on failure */
        u_assert_int_eq(v == tests[i].value, true);
        if (tests[i].ok)
            u_assert_int_eq(buf.len, 0);
        cstr_free(s, true);
    }

    /* the buffer has to be large enough for the raw data */
    FILE* f = tmpfile();
    u_assert_int_eq(f != NULL, true);
    fwrite("\xfe\x00\x00\x01\x00", 5, 1, f);
    rewind(f);
    uint8_t raw[BTC_VARLEN_MAX_SIZE];
    size_t rawlen = 4;
    uint32_t v = 0;
    u_assert_int_eq(deser_varlen_file(&v, f, raw, &rawlen), false);
    rewind(f);
    rawlen = sizeof(raw);
    u_assert_int_eq(deser_varlen_file(&v, f, raw, &rawlen), true);
    u_assert_int_eq(v == 0x10000 && rawlen == 5, true);
    fclose(f);

    char str[4];
    struct const_buffer buf = {"\x05hello", 6};
    u_assert_int_eq(deser_str(str, &buf, 0), false);
    buf.p = "\x05hello";
    buf.len = 6;
    u_assert_int_eq(deser_str(str, &buf, sizeof(str)), true);
    u_assert_str_eq(str, "hel");

    cstring* s = cstr_new("0123456");
    u_assert_int_eq(cstr_erase(s, 2, -4), false);
    u_assert_int_eq(cstr_append_cstr(s, s), true);
    u_assert_str_eq(s->str, "01234560123456");
    cstr_free(s, true);

    /* invalid hex must not result in data */
    uint8_t bin[4];
    int outlen = 1;
    utils_hex_to_bin("O2zz", bin, 4, &outlen);
    u_assert_int_eq(outlen, 0);
    utils_hex_to_bin("023", bin, 3, &outlen);
    u_assert_int_eq(outlen, 0);
    utils_hex_to_bin("02ff", bin, -1, &outlen);
    u_assert_int_eq(outlen, 0);
    char odd[] = "abc";
    utils_reverse_hex(odd, 3);
    u_assert_str_eq(odd, "abc");

    /* aes sizes */
    uint8_t aeskey[32] = {0}, iv[16] = {0}, in[32] = {0}, out[48];
    u_assert_int_eq(aes256_cbc_encrypt(aeskey, iv, in, -1, 1, out), 0);
    u_assert_int_eq(aes256_cbc_encrypt(aeskey, iv, in, INT_MAX, 1, out), 0);
    u_assert_int_eq(aes256_cbc_decrypt(aeskey, iv, in, -16, 1, out), 0);
}

void test_sec_tx()
{
    static const char* invalid[] = {
        "",
        "01000000",
        /* 0xffffffff, 0x02000000 and 1 inputs without data */
        "01000000feffffffff",
        "01000000fe00000002",
        "0100000001",
        /* 1 output without data */
        "01000000000101",
        /* truncated prevout */
        "0100000001aabbcc",
        /* witness flag, but the witness is empty */
        "010000000001010000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000",
        /* unknown flag */
        "0100000000020100000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000",
        /* witness item count larger than the remaining data */
        "01000000000101000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000fe0000010000000000"
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        btc_tx* tx = btc_tx_new();
        u_assert_int_eq(tx_from_hex(tx, invalid[i], NULL), false);
        btc_tx_free(tx);
    }
    btc_tx_free(NULL);

    /* same transaction, but with one (empty) witness item */
    size_t consumed = 0;
    btc_tx* tx = btc_tx_new();
    u_assert_int_eq(tx_from_hex(tx, "01000000000101000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000010000000000", NULL), true);
    u_assert_int_eq(btc_tx_has_witness(tx), true);
    btc_tx_free(tx);

    /* no inputs and no outputs */
    tx = btc_tx_new();
    u_assert_int_eq(tx_from_hex(tx, "0200000000000a000000", &consumed), true);
    u_assert_int_eq(consumed, 10);
    u_assert_int_eq(tx->locktime, 10);

    /* two inputs created by the API, only the second one has a witness */
    btc_key key;
    btc_pubkey pubkey;
    btc_pubkey_init(&pubkey);
    btc_privkey_init(&key);
    u_assert_int_eq(btc_privkey_gen(&key) && btc_pubkey_from_key(&key, &pubkey), true);
    vector_add(tx->vin, btc_tx_in_new());
    vector_add(tx->vin, btc_tx_in_new());
    u_assert_int_eq(btc_tx_add_p2pkh_out(tx, 1000, &pubkey), true);

    uint160 keyhash;
    btc_pubkey_get_hash160(&pubkey, keyhash);
    cstring* p2wpkh = cstr_new_sz(32);
    cstring* p2pkh = cstr_new_sz(32);
    cstring* p2sh = cstr_new_sz(32);
    uint160 scripthash;
    btc_script_build_p2wpkh(p2wpkh, keyhash);
    btc_script_build_p2pkh(p2pkh, keyhash);
    btc_script_get_scripthash(p2wpkh, scripthash);
    btc_script_build_p2sh(p2sh, scripthash);

    u_assert_int_eq(btc_tx_sign_input(tx, p2wpkh, 1000, &key, 1, SIGHASH_ALL, NULL, NULL, NULL), BTC_SIGN_OK);
    cstring* ser = cstr_new_sz(512);
    btc_tx_serialize(ser, tx, true);
    btc_tx* tx2 = btc_tx_new();
    u_assert_int_eq(btc_tx_deserialize((const unsigned char*)ser->str, ser->len, tx2, &consumed, true), true);
    u_assert_int_eq(consumed, ser->len);
    /* every truncation has to fail */
    for (size_t i = 0; i < ser->len; i++) {
        uint8_t* part = btc_malloc(i);
        memcpy(part, ser->str, i);
        btc_tx* tx3 = btc_tx_new();
        u_assert_int_eq(btc_tx_deserialize(part, i, tx3, NULL, true), false);
        btc_tx_free(tx3);
        btc_free(part);
    }
    btc_tx_free(tx2);
    cstr_free(ser, true);

    /* sign again: replace, not append */
    btc_tx_in* in = vector_idx(tx->vin, 1);
    u_assert_int_eq(btc_tx_sign_input(tx, p2wpkh, 1000, &key, 1, SIGHASH_ALL, NULL, NULL, NULL), BTC_SIGN_OK);
    u_assert_int_eq(in->witness_stack->len, 2);
    u_assert_int_eq(btc_tx_sign_input(tx, p2sh, 1000, &key, 1, SIGHASH_ALL, NULL, NULL, NULL), BTC_SIGN_OK);
    u_assert_int_eq(btc_tx_sign_input(tx, p2sh, 1000, &key, 1, SIGHASH_ALL, NULL, NULL, NULL), BTC_SIGN_OK);
    u_assert_int_eq(in->witness_stack->len, 2);
    u_assert_int_eq(in->script_sig->len, 23);
    u_assert_int_eq(btc_tx_sign_input(tx, p2pkh, 1000, &key, 1, SIGHASH_ALL, NULL, NULL, NULL), BTC_SIGN_OK);
    u_assert_int_eq(in->witness_stack->len, 0);

    /* other keys, script hashes and arguments */
    btc_key other;
    btc_privkey_init(&other);
    u_assert_int_eq(btc_privkey_gen(&other), true);
    u_assert_int_eq(btc_tx_sign_input(tx, p2sh, 1000, &other, 1, SIGHASH_ALL, NULL, NULL, NULL), BTC_SIGN_NO_KEY_MATCH);
    u_assert_int_eq(btc_tx_sign_input(tx, p2wpkh, 1000, &other, 1, SIGHASH_ALL, NULL, NULL, NULL), BTC_SIGN_NO_KEY_MATCH);
    u_assert_int_eq(btc_tx_sign_input(tx, p2wpkh, 1000, &key, -1, SIGHASH_ALL, NULL, NULL, NULL), BTC_SIGN_INPUTINDEX_OUT_OF_RANGE);
    u_assert_int_eq(btc_tx_sign_input(tx, p2wpkh, 1000, &key, 2, SIGHASH_ALL, NULL, NULL, NULL), BTC_SIGN_INPUTINDEX_OUT_OF_RANGE);
    u_assert_int_eq(btc_tx_sign_input(tx, p2wpkh, 1000, &key, 1, 0x101, NULL, NULL, NULL), BTC_SIGN_SIGHASH_FAILED);
    u_assert_int_eq(btc_tx_sign_input(tx, p2wpkh, 1000, &key, 1, 0, NULL, NULL, NULL), BTC_SIGN_SIGHASH_FAILED);

    /* DER signatures have different lengths, around 1 of 256 has less than 70 bytes */
    size_t shortest = 100;
    for (int i = 0; i < 2000; i++) {
        uint8_t sigder[73];
        int sigderlen = 0;
        tx->locktime = i;
        u_assert_int_eq(btc_tx_sign_input(tx, p2pkh, 1000, &key, 0, SIGHASH_ALL, NULL, sigder, &sigderlen), BTC_SIGN_OK);
        uint256 hash;
        u_assert_int_eq(btc_tx_sighash(tx, p2pkh, 0, SIGHASH_ALL, 0, SIGVERSION_BASE, hash), true);
        u_assert_int_eq(btc_pubkey_verify_sig(&pubkey, hash, sigder, sigderlen - 1), true);
        if ((size_t)sigderlen < shortest)
            shortest = sigderlen;
    }
    u_assert_int_eq(shortest <= 70, true);

    cstr_free(p2wpkh, true);
    cstr_free(p2pkh, true);
    cstr_free(p2sh, true);
    btc_tx_free(tx);

    btc_tx_outpoint outpoint;
    memset(&outpoint, 0, sizeof(outpoint));
    u_assert_int_eq(btc_tx_outpoint_is_null(&outpoint), false);
    outpoint.n = UINT32_MAX;
    u_assert_int_eq(btc_tx_outpoint_is_null(&outpoint), true);
    outpoint.hash[31] = 1;
    u_assert_int_eq(btc_tx_outpoint_is_null(&outpoint), false);
}

void test_sec_script()
{
    static const struct {
        const char* hex;
        enum btc_tx_out_type type;
    } tests[] = {
        {"76a914111111111111111111111111111111111111111188ac", BTC_TX_PUBKEYHASH},
        /* followed by a truncated push: can't be spent */
        {"76a914111111111111111111111111111111111111111188ac4cff", BTC_TX_NONSTANDARD},
        /* same data, but pushed with OP_PUSHDATA1 */
        {"76a94c14111111111111111111111111111111111111111188ac", BTC_TX_NONSTANDARD},
        {"a914111111111111111111111111111111111111111187", BTC_TX_SCRIPTHASH},
        {"a94c14111111111111111111111111111111111111111187", BTC_TX_NONSTANDARD},
        {"00141111111111111111111111111111111111111111", BTC_TX_WITNESS_V0_PUBKEYHASH},
        {"51141111111111111111111111111111111111111111", BTC_TX_NONSTANDARD},
        {"", BTC_TX_NONSTANDARD},
        /* multisig 1 of 1, 0 of 1, 2 of 1 and 1 of 2 with only one key */
        {"512102e485fdaa062387c0bbb5ab711a093b6635299ec155b7b852fce6b992d5adbfec51ae", BTC_TX_MULTISIG},
        {"002102e485fdaa062387c0bbb5ab711a093b6635299ec155b7b852fce6b992d5adbfec51ae", BTC_TX_NONSTANDARD},
        {"522102e485fdaa062387c0bbb5ab711a093b6635299ec155b7b852fce6b992d5adbfec51ae", BTC_TX_NONSTANDARD},
        {"512102e485fdaa062387c0bbb5ab711a093b6635299ec155b7b852fce6b992d5adbfec52ae", BTC_TX_NONSTANDARD}};
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        cstring* script = cstr_from_hex(tests[i].hex);
        u_assert_int_eq(btc_script_classify(script, NULL), tests[i].type);
        cstr_free(script, true);
    }

    static const struct {
        const char* in;
        const char* out; /* NULL = malformed script */
    } codesep[] = {
        {"4e01000000aa", "4e01000000aa"}, {"4d0100aaab51", "4d0100aa51"}, {"4c00ab", "4c00"}, {"4d0000", "4d0000"}, {"01abab", "01ab"}, {"4d0001aa", NULL}, {"4effffffffaa", NULL}, {"4c", NULL}, {"02aa", NULL}};
    for (size_t i = 0; i < sizeof(codesep) / sizeof(codesep[0]); i++) {
        cstring* script = cstr_from_hex(codesep[i].in);
        cstring* out = cstr_new_sz(0);
        u_assert_int_eq(btc_script_copy_without_op_codeseperator(script, out), codesep[i].out != NULL);
        if (codesep[i].out)
            u_assert_int_eq(cstr_is_hex(out, codesep[i].out), true);
        cstr_free(script, true);
        cstr_free(out, true);
    }

    /* m of n */
    vector* pubkeys = vector_new(2, btc_free);
    for (int i = 0; i < 2; i++) {
        btc_key key;
        btc_pubkey* pubkey = btc_calloc(1, sizeof(btc_pubkey));
        btc_privkey_init(&key);
        u_assert_int_eq(btc_privkey_gen(&key) && btc_pubkey_from_key(&key, pubkey), true);
        vector_add(pubkeys, pubkey);
    }
    cstring* multisig = cstr_new_sz(0);
    u_assert_int_eq(btc_script_build_multisig(multisig, 0, pubkeys), false);
    u_assert_int_eq(btc_script_build_multisig(multisig, 3, pubkeys), false);
    u_assert_int_eq(btc_script_build_multisig(multisig, 2, pubkeys), true);
    u_assert_int_eq(btc_script_classify(multisig, NULL), BTC_TX_MULTISIG);
    cstr_free(multisig, true);
    vector_free(pubkeys, true);
}

#ifndef _MSC_VER
static int tree_freed;
static int tree_compare(const void* a, const void* b)
{
    return *(const int*)a - *(const int*)b;
}
static void tree_free(void* key)
{
    tree_freed++;
    btc_free(key);
}
#endif

void test_sec_btree()
{
#ifndef _MSC_VER
    /* every key has to be freed exactly once, regardless of the C library */
    static const int sizes[] = {0, 1, 2, 3, 100, 5000};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        void* root = NULL;
        for (int k = 0; k < sizes[i]; k++) {
            int* key = btc_malloc(sizeof(int));
            *key = (k * 7919) % 5003;
            u_assert_int_eq(*(int**)tsearch(key, &root, tree_compare) == key, true);
        }
        tree_freed = 0;
        btc_btree_tdestroy(root, tree_free);
        u_assert_int_eq(tree_freed, sizes[i]);
    }
#endif
}

#ifdef WITH_NET
void test_sec_protocol()
{
    /* user agent: always terminated, nothing but the user agent gets serialized */
    char ua[201];
    memset(ua, 'a', sizeof(ua));
    ua[200] = 0;
    btc_p2p_version_msg msg, msg2;
    memset(&msg, 0xff, sizeof(msg));
    ua[127] = 0;
    btc_p2p_msg_version_init(&msg, NULL, NULL, ua, false);
    u_assert_int_eq(strnlen(msg.useragent, sizeof(msg.useragent)), 127);
    ua[127] = 'a';
    memset(&msg, 0xff, sizeof(msg));
    btc_p2p_msg_version_init(&msg, NULL, NULL, ua, false);
    u_assert_int_eq(strnlen(msg.useragent, sizeof(msg.useragent)), 0);

    cstring* s = cstr_new_sz(512);
    btc_p2p_msg_version_ser(&msg, s);
    /* replace the (empty) user agent at offset 80 with 200 chars */
    cstring* s2 = cstr_new_buf(s->str, 80);
    ser_str(s2, ua, 200);
    cstr_append_buf(s2, s->str + 81, s->len - 81);
    struct const_buffer buf = {s2->str, s2->len};
    u_assert_int_eq(btc_p2p_msg_version_deser(&msg2, &buf), true);
    u_assert_int_eq(strnlen(msg2.useragent, sizeof(msg2.useragent)), 127);
    u_assert_int_eq(buf.len, 0);
    cstr_free(s, true);
    cstr_free(s2, true);

    u_assert_is_null(btc_p2p_message_new(btc_chainparams_main.netmagic, "a command with 28 characters", NULL, 0));
    s = btc_p2p_message_new(btc_chainparams_main.netmagic, "twelve_chars", NULL, 0);
    u_assert_int_eq(s->len, 24);
    btc_p2p_msg_hdr hdr;
    memset(&hdr, 0xff, sizeof(hdr));
    buf.p = s->str;
    buf.len = 23;
    btc_p2p_deser_msghdr(&hdr, &buf);
    u_assert_int_eq(hdr.data_len, 0);
    cstr_free(s, true);

    /* getheaders with a lot of announced, but missing locators */
    static const char* getheaders[] = {"7e110100feffffffff", "7e110100fe00000002", "7e11010065", "7e11010001"};
    for (size_t i = 0; i < sizeof(getheaders) / sizeof(getheaders[0]); i++) {
        s = cstr_from_hex(getheaders[i]);
        buf.p = s->str;
        buf.len = s->len;
        vector* locators = vector_new(1, btc_free);
        uint256 stop;
        u_assert_int_eq(btc_p2p_deser_msg_getheaders(locators, stop, &buf), false);
        u_assert_int_eq(locators->len, 0);
        vector_free(locators, true);
        cstr_free(s, true);
    }

    struct sockaddr_storage sa;
    btc_p2p_address addr;
    btc_p2p_address_init(&addr);
    memset(&sa, 0, sizeof(sa));
    btc_p2paddr_to_addr(&addr, (struct sockaddr*)&sa);
    u_assert_int_eq(sa.ss_family, AF_INET6);
    addr.ip[10] = addr.ip[11] = 0xff;
    btc_p2paddr_to_addr(&addr, (struct sockaddr*)&sa);
    u_assert_int_eq(sa.ss_family, AF_INET);
}
#endif

#ifdef WITH_LOGDB
static const char* sec_dbfile = "libbtc_security_test.logdb";

static void write_file(const void* data, size_t len)
{
    FILE* f = fopen(sec_dbfile, "wb");
    u_assert_int_eq(f != NULL, true);
    fwrite(data, 1, len, f);
    fclose(f);
}

static int load_db(logdb_log_db* (*new_func)(), size_t* keys)
{
    enum logdb_error error = LOGDB_ERROR_UNKNOWN;
    logdb_log_db* db = new_func();
    logdb_bool ret = logdb_load(db, sec_dbfile, false, &error);
    /* no writes to a database that could not be loaded */
    if (ret != (error == LOGDB_SUCCESS) || (!ret && logdb_flush(db)))
        error = LOGDB_ERROR_UNKNOWN;
    *keys = logdb_count_keys(db);
    logdb_free(db);
    return error;
}

static void test_sec_logdb_type(logdb_log_db* (*new_func)())
{
    enum logdb_error error;
    size_t keys;
    cstring* key = cstr_new("key");
    cstring* unknown = cstr_new("unknown");
    cstring* values[4];
    for (int i = 0; i < 4; i++) {
        char v[3] = {'v', (char)('1' + i), 0};
        values[i] = cstr_new(v);
    }

    unlink(sec_dbfile);
    logdb_log_db* db = new_func();
    u_assert_int_eq(logdb_load(db, sec_dbfile, true, &error), true);
    u_assert_int_eq(logdb_load(db, sec_dbfile, true, &error), false);
    u_assert_int_eq(error, LOGDB_ERROR_FILE_ALREADY_OPEN);

    /* delete in an empty db, overwrite and delete */
    logdb_delete(db, NULL, unknown);
    u_assert_int_eq(logdb_count_keys(db), 0);
    for (int i = 0; i < 4; i++) {
        logdb_append(db, NULL, key, values[i]);
        u_assert_int_eq(cstr_equal(logdb_find(db, key), values[i]), true);
        u_assert_int_eq(logdb_count_keys(db), 1);
    }
    u_assert_int_eq(logdb_flush(db), true);
    logdb_delete(db, NULL, key);
    u_assert_is_null(logdb_find(db, key));
    logdb_append(db, NULL, unknown, values[0]);
    u_assert_int_eq(logdb_flush(db), true);
    logdb_free(db);
    u_assert_int_eq(load_db(new_func, &keys), LOGDB_SUCCESS);
    u_assert_int_eq(keys, 1);

    /* flip every byte and try every truncation: must be detected (except complete records at the end) */
    FILE* f = fopen(sec_dbfile, "rb");
    uint8_t data[1024], work[1024];
    size_t len = fread(data, 1, sizeof(data), f);
    fclose(f);
    u_assert_int_eq(len > 100 && len < sizeof(data), true);
    /* the header after the magic (version, flags) is not part of the checksum */
    for (size_t i = 12; i < len; i++) {
        memcpy(work, data, len);
        work[i] ^= 0xff;
        write_file(work, len);
        u_assert_int_eq(load_db(new_func, &keys) != LOGDB_SUCCESS, true);
    }
    int complete = 0;
    for (size_t i = 0; i < len; i++) {
        write_file(data, i);
        complete += load_db(new_func, &keys) == LOGDB_SUCCESS;
    }
    u_assert_int_eq(complete, 7); /* only the header + 0-6 of 7 records */

    /* huge key length (4 byte and 8 byte varlen) */
    memcpy(work, data, 12 + 8 + 16 + 1);
    memcpy(work + 37, "\xfe\xff\xff\xff\xff", 5);
    write_file(work, 42);
    u_assert_int_eq(load_db(new_func, &keys), LOGDB_ERROR_DATASTREAM_ERROR);
    memcpy(work + 37, "\xff\xff\xff\xff\xff\xff\xff\xff\xff", 9);
    write_file(work, 46);
    u_assert_int_eq(load_db(new_func, &keys), LOGDB_ERROR_DATASTREAM_ERROR);

    /* create overwrites an existing database */
    db = new_func();
    u_assert_int_eq(logdb_load(db, sec_dbfile, true, NULL), true);
    logdb_free(db);
    u_assert_int_eq(load_db(new_func, &keys), LOGDB_SUCCESS);
    u_assert_int_eq(keys, 0);

    /* write errors get reported and the records are not lost */
    db = new_func();
    u_assert_int_eq(logdb_flush(db), false);
    u_assert_int_eq(logdb_load(db, sec_dbfile, false, NULL), true);
    logdb_append(db, NULL, key, values[0]);
    FILE* writable = db->file;
    db->file = fopen(sec_dbfile, "rb");
    u_assert_int_eq(logdb_flush(db), false);
    u_assert_int_eq(logdb_cache_size(db), 1);
    if (db->file)
        fclose(db->file);
    db->file = writable;
    u_assert_int_eq(logdb_flush(db), true);
    u_assert_int_eq(logdb_cache_size(db), 0);
    logdb_free(db);
    u_assert_int_eq(load_db(new_func, &keys), LOGDB_SUCCESS);
    u_assert_int_eq(keys, 1);

    unlink(sec_dbfile);
    cstr_free(key, true);
    cstr_free(unknown, true);
    for (int i = 0; i < 4; i++)
        cstr_free(values[i], true);
}

void test_sec_logdb()
{
    test_sec_logdb_type(logdb_new);
    test_sec_logdb_type(logdb_rbtree_new);
}
#endif
