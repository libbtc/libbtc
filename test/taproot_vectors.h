/* Written by test/make_taproot_vectors.py, don't edit.

   Official test vectors for Taproot. Everything is hexadecimal in the byte order
   of the source, apart from addresses, extended keys and comments. "" stands for
   "none". Spent outputs are serialized like in a transaction (amount, length of
   the script, script), one after the other. Sources:

   https://raw.githubusercontent.com/bitcoin/bips/200f9b26fe0a2f235a2af8b30c4be9f12f6bc9cb/bip-0340/test-vectors.csv
   https://raw.githubusercontent.com/bitcoin/bips/e35a46ecf3031c21dc7f7fdb694986789a3a8144/bip-0341/wallet-test-vectors.json
   https://raw.githubusercontent.com/bitcoin/bips/e35a46ecf3031c21dc7f7fdb694986789a3a8144/bip-0086.mediawiki
   https://raw.githubusercontent.com/bitcoin-core/qa-assets/b33d85102d169b54d966ea315ad81a636680aefa/unit_test_data/script_assets_test.json */

#ifndef __LIBBTC_TEST_TAPROOT_VECTORS_H__
#define __LIBBTC_TEST_TAPROOT_VECTORS_H__

#include <stdint.h>

#define TAPROOT_MAX_LEAVES 3

struct bip340_vector {
    const char* private_key; /* "" if the vector is only for verifying */
    const char* xonly;
    const char* aux_rand;
    const char* msg;
    const char* sig;
    int valid;
    const char* comment;
};

/* the leaves of a script tree in depth-first order */
struct bip341_leaf {
    int depth;
    int version;
    const char* script;
    const char* leaf_hash;
    const char* control_block;
};

struct bip341_output {
    const char* internal_key;
    const char* merkle_root;
    const char* tweak;
    const char* output_key;
    const char* script;
    const char* address;
    int leaf_count;
    struct bip341_leaf leaves[TAPROOT_MAX_LEAVES];
};

/* the transaction whose inputs are in bip341_inputs */
struct bip341_transaction {
    const char* unsigned_tx;
    const char* spent_outputs;
    const char* hash_prevouts;
    const char* hash_amounts;
    const char* hash_script_pubkeys;
    const char* hash_sequences;
    const char* hash_outputs;
    const char* signed_tx;
};

struct bip341_input {
    int index;
    const char* private_key;
    const char* merkle_root;
    int hashtype;
    const char* internal_key;
    const char* tweak;
    const char* tweaked_private_key;
    const char* sigmsg; /* starts with the epoch, 00 */
    const char* sighash;
    const char* witness;
};

struct bip86_address {
    const char* path;
    const char* internal_key;
    const char* output_key;
    const char* script;
    const char* address;
};

enum core_spend_result {
    CORE_SPEND_VALID,
    CORE_SPEND_BAD_SIGNATURE,
    CORE_SPEND_BAD_CONTROL_BLOCK, /* the signature can be valid */
};

struct core_spend {
    const char* comment;
    enum core_spend_result result;
    const char* tx;
    const char* spent_outputs;
    int index;
    const char* sig;
    const char* script; /* "" for the key path */
    const char* control_block;
};

static const struct bip340_vector bip340_vectors[] = {
    {
        .private_key = "0000000000000000000000000000000000000000000000000000000000000003",
        .xonly = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
        .aux_rand = "0000000000000000000000000000000000000000000000000000000000000000",
        .msg = "0000000000000000000000000000000000000000000000000000000000000000",
        .sig = "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0",
        .valid = 1,
        .comment = "",
    },
    {
        .private_key = "b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef",
        .xonly = "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        .aux_rand = "0000000000000000000000000000000000000000000000000000000000000001",
        .msg = "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        .sig = "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a",
        .valid = 1,
        .comment = "",
    },
    {
        .private_key = "c90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b14e5c9",
        .xonly = "dd308afec5777e13121fa72b9cc1b7cc0139715309b086c960e18fd969774eb8",
        .aux_rand = "c87aa53824b4d7ae2eb035a2b5bbbccc080e76cdc6d1692c4b0b62d798e6d906",
        .msg = "7e2d58d8b3bcdf1abadec7829054f90dda9805aab56c77333024b9d0a508b75c",
        .sig = "5831aaeed7b44bb74e5eab94ba9d4294c49bcf2a60728d8b4c200f50dd313c1bab745879a5ad954a72c45a91c3a51d3c7adea98d82f8481e0e1e03674a6f3fb7",
        .valid = 1,
        .comment = "",
    },
    {
        .private_key = "0b432b2677937381aef05bb02a66ecd012773062cf3fa2549e44f58ed2401710",
        .xonly = "25d1dff95105f5253c4022f628a996ad3a0d95fbf21d468a1b33f8c160d8f517",
        .aux_rand = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        .msg = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        .sig = "7eb0509757e246f19449885651611cb965ecc1a187dd51b64fda1edc9637d5ec97582b9cb13db3933705b32ba982af5af25fd78881ebb32771fc5922efc66ea3",
        .valid = 1,
        .comment = "test fails if msg is reduced modulo p or n",
    },
    {
        .private_key = "",
        .xonly = "d69c3509bb99e412e68b0fe8544e72837dfa30746d8be2aa65975f29d22dc7b9",
        .aux_rand = "",
        .msg = "4df3c3f68fcc83b27e9d42c90431a72499f17875c81a599b566c9889b9696703",
        .sig = "00000000000000000000003b78ce563f89a0ed9414f5aa28ad0d96d6795f9c6376afb1548af603b3eb45c9f8207dee1060cb71c04e80f593060b07d28308d7f4",
        .valid = 1,
        .comment = "",
    },
    {
        .private_key = "",
        .xonly = "eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34",
        .aux_rand = "",
        .msg = "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        .sig = "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e17776969e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
        .valid = 0,
        .comment = "public key not on the curve",
    },
    {
        .private_key = "",
        .xonly = "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        .aux_rand = "",
        .msg = "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        .sig = "fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a14602975563cc27944640ac607cd107ae10923d9ef7a73c643e166be5ebeafa34b1ac553e2",
        .valid = 0,
        .comment = "has_even_y(R) is false",
    },
    {
        .private_key = "",
        .xonly = "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        .aux_rand = "",
        .msg = "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        .sig = "1fa62e331edbc21c394792d2ab1100a7b432b013df3f6ff4f99fcb33e0e1515f28890b3edb6e7189b630448b515ce4f8622a954cfe545735aaea5134fccdb2bd",
        .valid = 0,
        .comment = "negated message",
    },
    {
        .private_key = "",
        .xonly = "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        .aux_rand = "",
        .msg = "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        .sig = "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e177769961764b3aa9b2ffcb6ef947b6887a226e8d7c93e00c5ed0c1834ff0d0c2e6da6",
        .valid = 0,
        .comment = "negated s value",
    },
    {
        .private_key = "",
        .xonly = "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        .aux_rand = "",
        .msg = "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        .sig = "0000000000000000000000000000000000000000000000000000000000000000123dda8328af9c23a94c1feecfd123ba4fb73476f0d594dcb65c6425bd186051",
        .valid = 0,
        .comment = "sG - eP is infinite. Test fails in single verification if has_even_y(inf) is defined as true and x(inf) as 0",
    },
    {
        .private_key = "",
        .xonly = "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        .aux_rand = "",
        .msg = "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        .sig = "00000000000000000000000000000000000000000000000000000000000000017615fbaf5ae28864013c099742deadb4dba87f11ac6754f93780d5a1837cf197",
        .valid = 0,
        .comment = "sG - eP is infinite. Test fails in single verification if has_even_y(inf) is defined as true and x(inf) as 1",
    },
    {
        .private_key = "",
        .xonly = "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        .aux_rand = "",
        .msg = "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        .sig = "4a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d69e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
        .valid = 0,
        .comment = "sig[0:32] is not an X coordinate on the curve",
    },
    {
        .private_key = "",
        .xonly = "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        .aux_rand = "",
        .msg = "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        .sig = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f69e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
        .valid = 0,
        .comment = "sig[0:32] is equal to field size",
    },
    {
        .private_key = "",
        .xonly = "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        .aux_rand = "",
        .msg = "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        .sig = "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e177769fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        .valid = 0,
        .comment = "sig[32:64] is equal to curve order",
    },
    {
        .private_key = "",
        .xonly = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30",
        .aux_rand = "",
        .msg = "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        .sig = "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e17776969e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
        .valid = 0,
        .comment = "public key is not a valid X coordinate because it exceeds the field size",
    },
    {
        .private_key = "0340034003400340034003400340034003400340034003400340034003400340",
        .xonly = "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
        .aux_rand = "0000000000000000000000000000000000000000000000000000000000000000",
        .msg = "",
        .sig = "71535db165ecd9fbbc046e5ffaea61186bb6ad436732fccc25291a55895464cf6069ce26bf03466228f19a3a62db8a649f2d560fac652827d1af0574e427ab63",
        .valid = 1,
        .comment = "message of size 0 (added 2022-12)",
    },
    {
        .private_key = "0340034003400340034003400340034003400340034003400340034003400340",
        .xonly = "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
        .aux_rand = "0000000000000000000000000000000000000000000000000000000000000000",
        .msg = "11",
        .sig = "08a20a0afef64124649232e0693c583ab1b9934ae63b4c3511f3ae1134c6a303ea3173bfea6683bd101fa5aa5dbc1996fe7cacfc5a577d33ec14564cec2bacbf",
        .valid = 1,
        .comment = "message of size 1 (added 2022-12)",
    },
    {
        .private_key = "0340034003400340034003400340034003400340034003400340034003400340",
        .xonly = "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
        .aux_rand = "0000000000000000000000000000000000000000000000000000000000000000",
        .msg = "0102030405060708090a0b0c0d0e0f1011",
        .sig = "5130f39a4059b43bc7cac09a19ece52b5d8699d1a71e3c52da9afdb6b50ac370c4a482b77bf960f8681540e25b6771ece1e5a37fd80e5a51897c5566a97ea5a5",
        .valid = 1,
        .comment = "message of size 17 (added 2022-12)",
    },
    {
        .private_key = "0340034003400340034003400340034003400340034003400340034003400340",
        .xonly = "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
        .aux_rand = "0000000000000000000000000000000000000000000000000000000000000000",
        .msg = "99999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999",
        .sig = "403b12b0d8555a344175ea7ec746566303321e5dbfa8be6f091635163eca79a8585ed3e3170807e7c03b720fc54c7b23897fcba0e9d0b4a06894cfd249f22367",
        .valid = 1,
        .comment = "message of size 100 (added 2022-12)",
    },
};

static const struct bip341_output bip341_outputs[] = {
    {
        .internal_key = "d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d",
        .merkle_root = "",
        .tweak = "b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70",
        .output_key = "53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343",
        .script = "512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343",
        .address = "bc1p2wsldez5mud2yam29q22wgfh9439spgduvct83k3pm50fcxa5dps59h4z5",
        .leaf_count = 0,
    },
    {
        .internal_key = "187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27",
        .merkle_root = "5b75adecf53548f3ec6ad7d78383bf84cc57b55a3127c72b9a2481752dd88b21",
        .tweak = "cbd8679ba636c1110ea247542cfbd964131a6be84f873f7f3b62a777528ed001",
        .output_key = "147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3",
        .script = "5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3",
        .address = "bc1pz37fc4cn9ah8anwm4xqqhvxygjf9rjf2resrw8h8w4tmvcs0863sa2e586",
        .leaf_count = 1,
        .leaves = {{.depth = 0, .version = 192, .script = "20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac", .leaf_hash = "5b75adecf53548f3ec6ad7d78383bf84cc57b55a3127c72b9a2481752dd88b21", .control_block = "c1187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27"}},
    },
    {
        .internal_key = "93478e9488f956df2396be2ce6c5cced75f900dfa18e7dabd2428aae78451820",
        .merkle_root = "c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b",
        .tweak = "6af9e28dbf9d6aaf027696e2598a5b3d056f5fd2355a7fd5a37a0e5008132d30",
        .output_key = "e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e",
        .script = "5120e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e",
        .address = "bc1punvppl2stp38f7kwv2u2spltjuvuaayuqsthe34hd2dyy5w4g58qqfuag5",
        .leaf_count = 1,
        .leaves = {{.depth = 0, .version = 192, .script = "20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac", .leaf_hash = "c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b", .control_block = "c093478e9488f956df2396be2ce6c5cced75f900dfa18e7dabd2428aae78451820"}},
    },
    {
        .internal_key = "ee4fe085983462a184015d1f782d6a5f8b9c2b60130aff050ce221ecf3786592",
        .merkle_root = "6c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef",
        .tweak = "9e0517edc8259bb3359255400b23ca9507f2a91cd1e4250ba068b4eafceba4a9",
        .output_key = "712447206d7a5238acc7ff53fbe94a3b64539ad291c7cdbc490b7577e4b17df5",
        .script = "5120712447206d7a5238acc7ff53fbe94a3b64539ad291c7cdbc490b7577e4b17df5",
        .address = "bc1pwyjywgrd0ffr3tx8laflh6228dj98xkjj8rum0zfpd6h0e930h6saqxrrm",
        .leaf_count = 2,
        .leaves = {{.depth = 1, .version = 192, .script = "20387671353e273264c495656e27e39ba899ea8fee3bb69fb2a680e22093447d48ac", .leaf_hash = "8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7", .control_block = "c0ee4fe085983462a184015d1f782d6a5f8b9c2b60130aff050ce221ecf3786592f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a"}, {.depth = 1, .version = 250, .script = "06424950333431", .leaf_hash = "f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a", .control_block = "faee4fe085983462a184015d1f782d6a5f8b9c2b60130aff050ce221ecf37865928ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7"}},
    },
    {
        .internal_key = "f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd8",
        .merkle_root = "ab179431c28d3b68fb798957faf5497d69c883c6fb1e1cd9f81483d87bac90cc",
        .tweak = "639f0281b7ac49e742cd25b7f188657626da1ad169209078e2761cefd91fd65e",
        .output_key = "77e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220",
        .script = "512077e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220",
        .address = "bc1pwl3s54fzmk0cjnpl3w9af39je7pv5ldg504x5guk2hpecpg2kgsqaqstjq",
        .leaf_count = 2,
        .leaves = {{.depth = 1, .version = 192, .script = "2044b178d64c32c4a05cc4f4d1407268f764c940d20ce97abfd44db5c3592b72fdac", .leaf_hash = "64512fecdb5afa04f98839b50e6f0cb7b1e539bf6f205f67934083cdcc3c8d89", .control_block = "c1f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd82cb2b90daa543b544161530c925f285b06196940d6085ca9474d41dc3822c5cb"}, {.depth = 1, .version = 192, .script = "07546170726f6f74", .leaf_hash = "2cb2b90daa543b544161530c925f285b06196940d6085ca9474d41dc3822c5cb", .control_block = "c1f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd864512fecdb5afa04f98839b50e6f0cb7b1e539bf6f205f67934083cdcc3c8d89"}},
    },
    {
        .internal_key = "e0dfe2300b0dd746a3f8674dfd4525623639042569d829c7f0eed9602d263e6f",
        .merkle_root = "ccbd66c6f7e8fdab47b3a486f59d28262be857f30d4773f2d5ea47f7761ce0e2",
        .tweak = "b57bfa183d28eeb6ad688ddaabb265b4a41fbf68e5fed2c72c74de70d5a786f4",
        .output_key = "91b64d5324723a985170e4dc5a0f84c041804f2cd12660fa5dec09fc21783605",
        .script = "512091b64d5324723a985170e4dc5a0f84c041804f2cd12660fa5dec09fc21783605",
        .address = "bc1pjxmy65eywgafs5tsunw95ruycpqcqnev6ynxp7jaasylcgtcxczs6n332e",
        .leaf_count = 3,
        .leaves = {{.depth = 1, .version = 192, .script = "2072ea6adcf1d371dea8fba1035a09f3d24ed5a059799bae114084130ee5898e69ac", .leaf_hash = "2645a02e0aac1fe69d69755733a9b7621b694bb5b5cde2bbfc94066ed62b9817", .control_block = "c0e0dfe2300b0dd746a3f8674dfd4525623639042569d829c7f0eed9602d263e6fffe578e9ea769027e4f5a3de40732f75a88a6353a09d767ddeb66accef85e553"}, {.depth = 2, .version = 192, .script = "202352d137f2f3ab38d1eaa976758873377fa5ebb817372c71e2c542313d4abda8ac", .leaf_hash = "ba982a91d4fc552163cb1c0da03676102d5b7a014304c01f0c77b2b8e888de1c", .control_block = "c0e0dfe2300b0dd746a3f8674dfd4525623639042569d829c7f0eed9602d263e6f9e31407bffa15fefbf5090b149d53959ecdf3f62b1246780238c24501d5ceaf62645a02e0aac1fe69d69755733a9b7621b694bb5b5cde2bbfc94066ed62b9817"}, {.depth = 2, .version = 192, .script = "207337c0dd4253cb86f2c43a2351aadd82cccb12a172cd120452b9bb8324f2186aac", .leaf_hash = "9e31407bffa15fefbf5090b149d53959ecdf3f62b1246780238c24501d5ceaf6", .control_block = "c0e0dfe2300b0dd746a3f8674dfd4525623639042569d829c7f0eed9602d263e6fba982a91d4fc552163cb1c0da03676102d5b7a014304c01f0c77b2b8e888de1c2645a02e0aac1fe69d69755733a9b7621b694bb5b5cde2bbfc94066ed62b9817"}},
    },
    {
        .internal_key = "55adf4e8967fbd2e29f20ac896e60c3b0f1d5b0efa9d34941b5958c7b0a0312d",
        .merkle_root = "2f6b2c5397b6d68ca18e09a3f05161668ffe93a988582d55c6f07bd5b3329def",
        .tweak = "6579138e7976dc13b6a92f7bfd5a2fc7684f5ea42419d43368301470f3b74ed9",
        .output_key = "75169f4001aa68f15bbed28b218df1d0a62cbbcf1188c6665110c293c907b831",
        .script = "512075169f4001aa68f15bbed28b218df1d0a62cbbcf1188c6665110c293c907b831",
        .address = "bc1pw5tf7sqp4f50zka7629jrr036znzew70zxyvvej3zrpf8jg8hqcssyuewe",
        .leaf_count = 3,
        .leaves = {{.depth = 1, .version = 192, .script = "2071981521ad9fc9036687364118fb6ccd2035b96a423c59c5430e98310a11abe2ac", .leaf_hash = "f154e8e8e17c31d3462d7132589ed29353c6fafdb884c5a6e04ea938834f0d9d", .control_block = "c155adf4e8967fbd2e29f20ac896e60c3b0f1d5b0efa9d34941b5958c7b0a0312d3cd369a528b326bc9d2133cbd2ac21451acb31681a410434672c8e34fe757e91"}, {.depth = 2, .version = 192, .script = "20d5094d2dbe9b76e2c245a2b89b6006888952e2faa6a149ae318d69e520617748ac", .leaf_hash = "737ed1fe30bc42b8022d717b44f0d93516617af64a64753b7a06bf16b26cd711", .control_block = "c155adf4e8967fbd2e29f20ac896e60c3b0f1d5b0efa9d34941b5958c7b0a0312dd7485025fceb78b9ed667db36ed8b8dc7b1f0b307ac167fa516fe4352b9f4ef7f154e8e8e17c31d3462d7132589ed29353c6fafdb884c5a6e04ea938834f0d9d"}, {.depth = 2, .version = 192, .script = "20c440b462ad48c7a77f94cd4532d8f2119dcebbd7c9764557e62726419b08ad4cac", .leaf_hash = "d7485025fceb78b9ed667db36ed8b8dc7b1f0b307ac167fa516fe4352b9f4ef7", .control_block = "c155adf4e8967fbd2e29f20ac896e60c3b0f1d5b0efa9d34941b5958c7b0a0312d737ed1fe30bc42b8022d717b44f0d93516617af64a64753b7a06bf16b26cd711f154e8e8e17c31d3462d7132589ed29353c6fafdb884c5a6e04ea938834f0d9d"}},
    },
};

static const struct bip341_transaction bip341_transaction = {
    .unsigned_tx = "02000000097de20cbff686da83a54981d2b9bab3586f4ca7e48f57f5b55963115f3b334e9c010000000000000000d7b7cab57b1393ace2d064f4d4a2cb8af6def61273e127517d44759b6dafdd990000000000fffffffff8e1f583384333689228c5d28eac13366be082dc57441760d957275419a418420000000000fffffffff0689180aa63b30cb162a73c6d2a38b7eeda2a83ece74310fda0843ad604853b0100000000feffffffaa5202bdf6d8ccd2ee0f0202afbbb7461d9264a25e5bfd3c5a52ee1239e0ba6c0000000000feffffff956149bdc66faa968eb2be2d2faa29718acbfe3941215893a2a3446d32acd050000000000000000000e664b9773b88c09c32cb70a2a3e4da0ced63b7ba3b22f848531bbb1d5d5f4c94010000000000000000e9aa6b8e6c9de67619e6a3924ae25696bb7b694bb677a632a74ef7eadfd4eabf0000000000ffffffffa778eb6a263dc090464cd125c466b5a99667720b1c110468831d058aa1b82af10100000000ffffffff0200ca9a3b000000001976a91406afd46bcdfd22ef94ac122aa11f241244a37ecc88ac807840cb0000000020ac9a87f5594be208f8532db38cff670c450ed2fea8fcdefcc9a663f78bab962b0065cd1d",
    .spent_outputs = "00b108190000000022512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343808f891b00000000225120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea380158611000000001976a914751e76e8199196d454941c45d1b3a323f1433bd688ac006e0a1e00000000225120e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e80098d250000000022512091b64d5324723a985170e4dc5a0f84c041804f2cd12660fa5dec09fc2178360580d28716000000001600147dd65592d0ab2fe0d0257d571abf032cd9db93dc00e80d280000000022512075169f4001aa68f15bbed28b218df1d0a62cbbcf1188c6665110c293c907b831804c8b2000000000225120712447206d7a5238acc7ff53fbe94a3b64539ad291c7cdbc490b7577e4b17df5002b0c230000000022512077e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220",
    .hash_prevouts = "e3b33bb4ef3a52ad1fffb555c0d82828eb22737036eaeb02a235d82b909c4c3f",
    .hash_amounts = "58a6964a4f5f8f0b642ded0a8a553be7622a719da71d1f5befcefcdee8e0fde6",
    .hash_script_pubkeys = "23ad0f61ad2bca5ba6a7693f50fce988e17c3780bf2b1e720cfbb38fbdd52e21",
    .hash_sequences = "18959c7221ab5ce9e26c3cd67b22c24f8baa54bac281d8e6b05e400e6c3a957e",
    .hash_outputs = "a2e6dab7c1f0dcd297c8d61647fd17d821541ea69c3cc37dcbad7f90d4eb4bc5",
    .signed_tx = "020000000001097de20cbff686da83a54981d2b9bab3586f4ca7e48f57f5b55963115f3b334e9c010000000000000000d7b7cab57b1393ace2d064f4d4a2cb8af6def61273e127517d44759b6dafdd990000000000fffffffff8e1f583384333689228c5d28eac13366be082dc57441760d957275419a41842000000006b4830450221008f3b8f8f0537c420654d2283673a761b7ee2ea3c130753103e08ce79201cf32a022079e7ab904a1980ef1c5890b648c8783f4d10103dd62f740d13daa79e298d50c201210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798fffffffff0689180aa63b30cb162a73c6d2a38b7eeda2a83ece74310fda0843ad604853b0100000000feffffffaa5202bdf6d8ccd2ee0f0202afbbb7461d9264a25e5bfd3c5a52ee1239e0ba6c0000000000feffffff956149bdc66faa968eb2be2d2faa29718acbfe3941215893a2a3446d32acd050000000000000000000e664b9773b88c09c32cb70a2a3e4da0ced63b7ba3b22f848531bbb1d5d5f4c94010000000000000000e9aa6b8e6c9de67619e6a3924ae25696bb7b694bb677a632a74ef7eadfd4eabf0000000000ffffffffa778eb6a263dc090464cd125c466b5a99667720b1c110468831d058aa1b82af10100000000ffffffff0200ca9a3b000000001976a91406afd46bcdfd22ef94ac122aa11f241244a37ecc88ac807840cb0000000020ac9a87f5594be208f8532db38cff670c450ed2fea8fcdefcc9a663f78bab962b0141ed7c1647cb97379e76892be0cacff57ec4a7102aa24296ca39af7541246d8ff14d38958d4cc1e2e478e4d4a764bbfd835b16d4e314b72937b29833060b87276c030141052aedffc554b41f52b521071793a6b88d6dbca9dba94cf34c83696de0c1ec35ca9c5ed4ab28059bd606a4f3a657eec0bb96661d42921b5f50a95ad33675b54f83000141ff45f742a876139946a149ab4d9185574b98dc919d2eb6754f8abaa59d18b025637a3aa043b91817739554f4ed2026cf8022dbd83e351ce1fabc272841d2510a010140b4010dd48a617db09926f729e79c33ae0b4e94b79f04a1ae93ede6315eb3669de185a17d2b0ac9ee09fd4c64b678a0b61a0a86fa888a273c8511be83bfd6810f0247304402202b795e4de72646d76eab3f0ab27dfa30b810e856ff3a46c9a702df53bb0d8cc302203ccc4d822edab5f35caddb10af1be93583526ccfbade4b4ead350781e2f8adcd012102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f90141a3785919a2ce3c4ce26f298c3d51619bc474ae24014bcdd31328cd8cfbab2eff3395fa0a16fe5f486d12f22a9cedded5ae74feb4bbe5351346508c5405bcfee0020141ea0c6ba90763c2d3a296ad82ba45881abb4f426b3f87af162dd24d5109edc1cdd11915095ba47c3a9963dc1e6c432939872bc49212fe34c632cd3ab9fed429c4820141bbc9584a11074e83bc8c6759ec55401f0ae7b03ef290c3139814f545b58a9f8127258000874f44bc46db7646322107d4d86aec8e73b8719a61fff761d75b5dd9810065cd1d",
};

static const struct bip341_input bip341_inputs[] = {
    {
        .index = 0,
        .private_key = "6b973d88838f27366ed61c9ad6367663045cb456e28335c109e30717ae0c6baa",
        .merkle_root = "",
        .hashtype = 3,
        .internal_key = "d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d",
        .tweak = "b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70",
        .tweaked_private_key = "2405b971772ad26915c8dcdf10f238753a9b837e5f8e6a86fd7c0cce5b7296d9",
        .sigmsg = "0003020000000065cd1de3b33bb4ef3a52ad1fffb555c0d82828eb22737036eaeb02a235d82b909c4c3f58a6964a4f5f8f0b642ded0a8a553be7622a719da71d1f5befcefcdee8e0fde623ad0f61ad2bca5ba6a7693f50fce988e17c3780bf2b1e720cfbb38fbdd52e2118959c7221ab5ce9e26c3cd67b22c24f8baa54bac281d8e6b05e400e6c3a957e0000000000d0418f0e9a36245b9a50ec87f8bf5be5bcae434337b87139c3a5b1f56e33cba0",
        .sighash = "2514a6272f85cfa0f45eb907fcb0d121b808ed37c6ea160a5a9046ed5526d555",
        .witness = "ed7c1647cb97379e76892be0cacff57ec4a7102aa24296ca39af7541246d8ff14d38958d4cc1e2e478e4d4a764bbfd835b16d4e314b72937b29833060b87276c03",
    },
    {
        .index = 1,
        .private_key = "1e4da49f6aaf4e5cd175fe08a32bb5cb4863d963921255f33d3bc31e1343907f",
        .merkle_root = "5b75adecf53548f3ec6ad7d78383bf84cc57b55a3127c72b9a2481752dd88b21",
        .hashtype = 131,
        .internal_key = "187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27",
        .tweak = "cbd8679ba636c1110ea247542cfbd964131a6be84f873f7f3b62a777528ed001",
        .tweaked_private_key = "ea260c3b10e60f6de018455cd0278f2f5b7e454be1999572789e6a9565d26080",
        .sigmsg = "0083020000000065cd1d00d7b7cab57b1393ace2d064f4d4a2cb8af6def61273e127517d44759b6dafdd9900000000808f891b00000000225120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3ffffffffffcef8fb4ca7efc5433f591ecfc57391811ce1e186a3793024def5c884cba51d",
        .sighash = "325a644af47e8a5a2591cda0ab0723978537318f10e6a63d4eed783b96a71a4d",
        .witness = "052aedffc554b41f52b521071793a6b88d6dbca9dba94cf34c83696de0c1ec35ca9c5ed4ab28059bd606a4f3a657eec0bb96661d42921b5f50a95ad33675b54f83",
    },
    {
        .index = 3,
        .private_key = "d3c7af07da2d54f7a7735d3d0fc4f0a73164db638b2f2f7c43f711f6d4aa7e64",
        .merkle_root = "c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b",
        .hashtype = 1,
        .internal_key = "93478e9488f956df2396be2ce6c5cced75f900dfa18e7dabd2428aae78451820",
        .tweak = "6af9e28dbf9d6aaf027696e2598a5b3d056f5fd2355a7fd5a37a0e5008132d30",
        .tweaked_private_key = "97323385e57015b75b0339a549c56a948eb961555973f0951f555ae6039ef00d",
        .sigmsg = "0001020000000065cd1de3b33bb4ef3a52ad1fffb555c0d82828eb22737036eaeb02a235d82b909c4c3f58a6964a4f5f8f0b642ded0a8a553be7622a719da71d1f5befcefcdee8e0fde623ad0f61ad2bca5ba6a7693f50fce988e17c3780bf2b1e720cfbb38fbdd52e2118959c7221ab5ce9e26c3cd67b22c24f8baa54bac281d8e6b05e400e6c3a957ea2e6dab7c1f0dcd297c8d61647fd17d821541ea69c3cc37dcbad7f90d4eb4bc50003000000",
        .sighash = "bf013ea93474aa67815b1b6cc441d23b64fa310911d991e713cd34c7f5d46669",
        .witness = "ff45f742a876139946a149ab4d9185574b98dc919d2eb6754f8abaa59d18b025637a3aa043b91817739554f4ed2026cf8022dbd83e351ce1fabc272841d2510a01",
    },
    {
        .index = 4,
        .private_key = "f36bb07a11e469ce941d16b63b11b9b9120a84d9d87cff2c84a8d4affb438f4e",
        .merkle_root = "ccbd66c6f7e8fdab47b3a486f59d28262be857f30d4773f2d5ea47f7761ce0e2",
        .hashtype = 0,
        .internal_key = "e0dfe2300b0dd746a3f8674dfd4525623639042569d829c7f0eed9602d263e6f",
        .tweak = "b57bfa183d28eeb6ad688ddaabb265b4a41fbf68e5fed2c72c74de70d5a786f4",
        .tweaked_private_key = "a8e7aa924f0d58854185a490e6c41f6efb7b675c0f3331b7f14b549400b4d501",
        .sigmsg = "0000020000000065cd1de3b33bb4ef3a52ad1fffb555c0d82828eb22737036eaeb02a235d82b909c4c3f58a6964a4f5f8f0b642ded0a8a553be7622a719da71d1f5befcefcdee8e0fde623ad0f61ad2bca5ba6a7693f50fce988e17c3780bf2b1e720cfbb38fbdd52e2118959c7221ab5ce9e26c3cd67b22c24f8baa54bac281d8e6b05e400e6c3a957ea2e6dab7c1f0dcd297c8d61647fd17d821541ea69c3cc37dcbad7f90d4eb4bc50004000000",
        .sighash = "4f900a0bae3f1446fd48490c2958b5a023228f01661cda3496a11da502a7f7ef",
        .witness = "b4010dd48a617db09926f729e79c33ae0b4e94b79f04a1ae93ede6315eb3669de185a17d2b0ac9ee09fd4c64b678a0b61a0a86fa888a273c8511be83bfd6810f",
    },
    {
        .index = 6,
        .private_key = "415cfe9c15d9cea27d8104d5517c06e9de48e2f986b695e4f5ffebf230e725d8",
        .merkle_root = "2f6b2c5397b6d68ca18e09a3f05161668ffe93a988582d55c6f07bd5b3329def",
        .hashtype = 2,
        .internal_key = "55adf4e8967fbd2e29f20ac896e60c3b0f1d5b0efa9d34941b5958c7b0a0312d",
        .tweak = "6579138e7976dc13b6a92f7bfd5a2fc7684f5ea42419d43368301470f3b74ed9",
        .tweaked_private_key = "241c14f2639d0d7139282aa6abde28dd8a067baa9d633e4e7230287ec2d02901",
        .sigmsg = "0002020000000065cd1de3b33bb4ef3a52ad1fffb555c0d82828eb22737036eaeb02a235d82b909c4c3f58a6964a4f5f8f0b642ded0a8a553be7622a719da71d1f5befcefcdee8e0fde623ad0f61ad2bca5ba6a7693f50fce988e17c3780bf2b1e720cfbb38fbdd52e2118959c7221ab5ce9e26c3cd67b22c24f8baa54bac281d8e6b05e400e6c3a957e0006000000",
        .sighash = "15f25c298eb5cdc7eb1d638dd2d45c97c4c59dcaec6679cfc16ad84f30876b85",
        .witness = "a3785919a2ce3c4ce26f298c3d51619bc474ae24014bcdd31328cd8cfbab2eff3395fa0a16fe5f486d12f22a9cedded5ae74feb4bbe5351346508c5405bcfee002",
    },
    {
        .index = 7,
        .private_key = "c7b0e81f0a9a0b0499e112279d718cca98e79a12e2f137c72ae5b213aad0d103",
        .merkle_root = "6c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef",
        .hashtype = 130,
        .internal_key = "ee4fe085983462a184015d1f782d6a5f8b9c2b60130aff050ce221ecf3786592",
        .tweak = "9e0517edc8259bb3359255400b23ca9507f2a91cd1e4250ba068b4eafceba4a9",
        .tweaked_private_key = "65b6000cd2bfa6b7cf736767a8955760e62b6649058cbc970b7c0871d786346b",
        .sigmsg = "0082020000000065cd1d00e9aa6b8e6c9de67619e6a3924ae25696bb7b694bb677a632a74ef7eadfd4eabf00000000804c8b2000000000225120712447206d7a5238acc7ff53fbe94a3b64539ad291c7cdbc490b7577e4b17df5ffffffff",
        .sighash = "cd292de50313804dabe4685e83f923d2969577191a3e1d2882220dca88cbeb10",
        .witness = "ea0c6ba90763c2d3a296ad82ba45881abb4f426b3f87af162dd24d5109edc1cdd11915095ba47c3a9963dc1e6c432939872bc49212fe34c632cd3ab9fed429c482",
    },
    {
        .index = 8,
        .private_key = "77863416be0d0665e517e1c375fd6f75839544eca553675ef7fdf4949518ebaa",
        .merkle_root = "ab179431c28d3b68fb798957faf5497d69c883c6fb1e1cd9f81483d87bac90cc",
        .hashtype = 129,
        .internal_key = "f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd8",
        .tweak = "639f0281b7ac49e742cd25b7f188657626da1ad169209078e2761cefd91fd65e",
        .tweaked_private_key = "ec18ce6af99f43815db543f47b8af5ff5df3b2cb7315c955aa4a86e8143d2bf5",
        .sigmsg = "0081020000000065cd1da2e6dab7c1f0dcd297c8d61647fd17d821541ea69c3cc37dcbad7f90d4eb4bc500a778eb6a263dc090464cd125c466b5a99667720b1c110468831d058aa1b82af101000000002b0c230000000022512077e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220ffffffff",
        .sighash = "cccb739eca6c13a8a89e6e5cd317ffe55669bbda23f2fd37b0f18755e008edd2",
        .witness = "bbc9584a11074e83bc8c6759ec55401f0ae7b03ef290c3139814f545b58a9f8127258000874f44bc46db7646322107d4d86aec8e73b8719a61fff761d75b5dd981",
    },
};

static const char bip86_root_key[] = "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu";
static const char bip86_account_xprv[] = "xprv9xgqHN7yz9MwCkxsBPN5qetuNdQSUttZNKw1dcYTV4mkaAFiBVGQziHs3NRSWMkCzvgjEe3n9xV8oYywvM8at9yRqyaZVz6TYYhX98VjsUk";
static const char bip86_account_xpub[] = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";

static const struct bip86_address bip86_addresses[] = {
    {
        .path = "m/86'/0'/0'/0/0",
        .internal_key = "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115",
        .output_key = "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c",
        .script = "5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c",
        .address = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
    },
    {
        .path = "m/86'/0'/0'/0/1",
        .internal_key = "83dfe85a3151d2517290da461fe2815591ef69f2b18a2ce63f01697a8b313145",
        .output_key = "a82f29944d65b86ae6b5e5cc75e294ead6c59391a1edc5e016e3498c67fc7bbb",
        .script = "5120a82f29944d65b86ae6b5e5cc75e294ead6c59391a1edc5e016e3498c67fc7bbb",
        .address = "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh",
    },
    {
        .path = "m/86'/0'/0'/1/0",
        .internal_key = "399f1b2f4393f29a18c937859c5dd8a77350103157eb880f02e8c08214277cef",
        .output_key = "882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc",
        .script = "5120882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc",
        .address = "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7",
    },
};

static const struct core_spend core_spends[] = {
    {
        .comment = "sighash/keypath_hashtype_mis_3",
        .result = CORE_SPEND_VALID,
        .tx = "02000000026496757d163e3ae3eadd2f70aa4bb94032def42d1bf685614ff7fde3aca2a55ab601000000d4d25f8e8465b49723ad4214dae8f396fae118ab098ebcb9b2ce401c5cd8fd1805f0d731610100000074ddb084010a097a010000000016001462b889c5f1a2e2b8dabf401c47e490f83427a020acab0638",
        .spent_outputs = "f78b400100000000160014c5d46b57d8eabbeaead352cdd0adb8ecf2f1b35e2e00fc01000000002251205ebc2d362fb357829eddda185414e56551e2c598c0957905a669b1ba36059159",
        .index = 1,
        .sig = "9e86109eab564bdccf575974a677af7964a582f0e93953a7788554304e1cc47b8e9be174bd4d5c1ec8566cc7083c25e016887b054469dc5e0b7b9904470aeeff",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "sighash/keypath_unk_hashtype_7d",
        .result = CORE_SPEND_VALID,
        .tx = "02000000020e92053cc581c1be2ebd5d3bd5f040c81d0c8654e55fb4dacd97f3312791ee9d7100000000ef206dfe0e92053cc581c1be2ebd5d3bd5f040c81d0c8654e55fb4dacd97f3312791ee9d23000000006fc4a7f1018d09b3000000000017a9148aa0f4806ce9283a5f1c2f2633112e70195f0ae7874d000000",
        .spent_outputs = "f1386b00000000002251201f1c120c9101a1fd323b8f8f0aa14a9ae59ca64d91e69d08c5ca7fc806be924157d86b0000000000225120ba12ca4bfcc177314af4da9ac2b772b9c5d3ce63e69c032002e05c89d55d5f03",
        .index = 1,
        .sig = "f930eec2b33c9e8796c9e04bd5cfa21174ad47a057eb27bbabda34798d410c01ec79904f332ccc97e383169025ddaacc3c5a54ddb4ef40515397a8476e31d7c801",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "sighash/keypath_hashtype_mis_3",
        .result = CORE_SPEND_VALID,
        .tx = "02000000025c72b37cede82e87bace16a421950b30212d5ff1184b6c1da68abd2a09c48f537d01000000bc3eb4acaa41796fffe62428d130bc37a66c22d223401cab26c63bd12bb64ef76cc512d9e200000000ef9f15d901e1cf690000000000160014868dc3a7110e3d3ab3e731089bbaea7800549b933f000000",
        .spent_outputs = "ac9f7d000000000017a914f0bb4f6f706d6af62228e24020c2f20e67ec67e987fb97470000000000225120f9b609216c5bfd5973c788234d40e69f62f64dfaeaa34fc72181f28ec00422ea",
        .index = 1,
        .sig = "a348f7989e8577988b98b7291107e68f87ab20196d78ea0fa73398f1a80c86063d238784611ebe2db9b78a67790bd64b47632b0788f074efe9c32095df90387c81",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "sighash/keypath_hashtype_82",
        .result = CORE_SPEND_VALID,
        .tx = "02000000024f7934adcb0534e6228761a7c93463ffc82acc81e3b5e4dad99cf5777b5f7d5202000000005b3c6b98edafc567c2b66435bd6d897117de207eeeac5d5aa68313bc343bfaebfa1cab88c20000000030ac279901e7f882000000000017a9146e28cf2f3f0b56697d2a87262a614868cdc1817c871d010000",
        .spent_outputs = "ea43540000000000225120ebf9ed515fd6c8ee7dc2ffbe974785381c26fddaeba1572bea2a97c1eaec99b0854a3e0000000000225120337fc636bd8b3ae89a79d9b6fba01e334660beec1a3e3010ce1eada3d7905939",
        .index = 1,
        .sig = "2b0bf8ba7fa52cc68a644f5040467a0a891d33d8cd28e8abb0b780a7c5ff0a9044ac802c10d34f4c6d153620c996ef0a31a95a28050def9a6a2e247a6e1ca78082",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "siglen/padzero_keypath",
        .result = CORE_SPEND_VALID,
        .tx = "0200000002918e3f6f09cb6146e512c79eead3db2a9b4359828ab85a4275a6aabf9922e303f4000000004385e3ddf7f8380bd99b310ae31c533278076b9d6fa658844d3f0f64321b79783494739be300000000cedf609701b5193000000000001976a914daa9d52f5bce5da8904562e04fb31280c7c7fc2488ac0059565f",
        .spent_outputs = "20751f000000000022512010b10f12a67754879434bd5dfdf4c835e2df6562acbdd7863e967f3a7b4b9073e37c5200000000002251207818a511625e029e5ff6d49b85140d6bd33a1d2d3321a87f54afa9fae2f2ef53",
        .index = 0,
        .sig = "e6adb6100efbd2d6dfd4aedf1918824b3b2cf9b1d0c2766b7bac9925722fbc2f5523ab8215c6f39d5847e000d20ca91e499d251c6bffd1f80670d1184f3ff11683",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "sighash/keypath_unk_hashtype_84",
        .result = CORE_SPEND_VALID,
        .tx = "01000000024f7934adcb0534e6228761a7c93463ffc82acc81e3b5e4dad99cf5777b5f7d52ff0100000085bc8f594f7934adcb0534e6228761a7c93463ffc82acc81e3b5e4dad99cf5777b5f7d520301000000d2d1ea4d01c09130000000000017a9142019e5bfaead74f167cc0c48c1df1a8592a511758711000000",
        .spent_outputs = "90825900000000002251206ea719654c1bfee09219cbee8e1895f04c37f5b83a45014aa3000531a6f380563c7b4c00000000002251206ea719654c1bfee09219cbee8e1895f04c37f5b83a45014aa3000531a6f38056",
        .index = 1,
        .sig = "6080a88bac90df9375fccae32c8fa9080de730c30d01d8820041bfb5f3d040d2a31b6714fea6a0a44632f204f516a6e5460da02bb5fbcd697e8be0996a944fe302",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "sighash/keypath_unk_hashtype_76",
        .result = CORE_SPEND_VALID,
        .tx = "f2c9f5150289433f77f04c11ab6e69d9dc463e8c7650698482ccbae50a6b94084733bf57efd40000000051b2dad3b683a298b504f1c3e5848105e60af2737797cb062c352b06cafb865b4b7c2eb8ef00000000795b6e8402d525a2020000000017a914c46f03d335d72659cff4dc2782b06bf1581496d787580200000000000017a9149f9d6473dd54d01d4e3c7fa34bde4fe83d808d0587dc020000",
        .spent_outputs = "68002d01000000001976a9141d03185179941e287a525852993d8d5aed712a7588ac8d30780100000000225120db51afd5ed217d7a33c04dd0f8b5bb41f78a138d3aec6a6bfc2a03e266334c89",
        .index = 1,
        .sig = "85b5c1a31fda48328459aec83811bfd5754a24110c3fb7026500561e4880f313fbdb44125ca7e06f3a37490e1fcd0d9383ff970ff7b7f724a9df7dca8cf17d4d03",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "spendpath/emptywit",
        .result = CORE_SPEND_VALID,
        .tx = "0100000002ee75ae1e5c3969b8fd2d7b8e7f5b7129d84ea530532badee82ac8d7cfdac876c0500000000faddefc828658469c7fca3bdca59f189e5995e0301d298e3ff7e241db60cd30144356c441500000000ab5a1d6601c5c71a030000000016001479834f10a5de129e848bd7a881c6a1a04b6212843940e423",
        .spent_outputs = "ecbecc0100000000165614bf6af9ab77927060cba7168245f76dd4219ea58b23a485010000000022512003b8ce16508f10bd11daac45f064acc865fb99c63ad6e96e3a5548199e2e7d54",
        .index = 1,
        .sig = "db30d4e062e8b12eda6b4a2928b4332119e701ab6184f0972d14cc2c576ca5bd1cec8b4c6a4b65e3d18f7462831800e71b2deef3ae96ac3d0fbcf54987182901",
        .script = "2079c544856fa20c56a03f30204121494de40d659c58b947790ef03ea7776e3b5fac",
        .control_block = "c079c544856fa20c56a03f30204121494de40d659c58b947790ef03ea7776e3b5f3ab923d9aa1d866770cf12627f874c1f2b8e620ce63a6f475f46d634ac7670bd0bbdba47c5477b796291add6085c0ef21714e983f95d6167b388cdb1c074826db93242b71b05c381744e525d3473e1e165b17708c62cd580a967a17fd6ebf11ddc48ae206894d415814b7b3faa466064d73f89520f22d7b5ddcf40850724fdbb196ff116dded5e93b4ec1baa73e7eddff948315206f4913d4d939be6343787c590568fdd11f97848a3d909e84d79567bd25bf79cfb48e064b0a3e5a6907072e9c9c1d4405c9ec8ed445b8a817c01a1eca0ef9a1ffbae6e5cd5d7d3f398b9917d1c49a3c1f91bbbb705711aa85d652e2e67fe8b87f05e37c7291e6f0bcd7351d9000000000000000000000000000000000000000000000000000000000000000044c3a02487d6a27e0d7178c51c3da216db79defb4ee72d18ca309392d6f8f4fdf3188273fea2ed5a9daae2fb11c1191333ead5f21005c8514dc64f5ce8b40a40ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe43922c6c8f4f06501b975a2bcf0e8c9e85964bfe8f18d13d971a654d4f1831d1717ff578b14d146a85b1f2ed63b3bfc1c72b00c7810754620e183ebd1949bfcffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff1b5e0016869e74baf1e209544fa3c21abb372f15017aefadbc8b26ca0052b9c6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0874c0418c0c8a89ff8d66832a0ac8af99e31aa7d8eb30b977eb24b8284379e07001b6121fe706d00b5bb86b18b66b4fde85450217c7953f09e6faa10cc507ef3995609c6c50c80ca0e2b68517ee1adfaed7904f9768ba9aaf96b4b81871178aad0f01b2623ef150c5006e1f6c317a1f2f08b2bebd92c5ac26a75a9ef1b1a040b21f44e04e969f6bab3e52dfb4cb6618d14a324803584dc1b2f81e23af6f080be8de3563c181a38f75dc71afbb78d4c7c7c88d62bab4e659a5a8ca578236291b7b215105cc96a7c392564d3a73119493803dca02943dadd936fb97fd220805a7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff4a04a7c26cee424479c2b0e7eea95b0472501db74f0f9167fa840c7bfc57687671b068d47fedf6869a1ff238d8248b85b3e24210ace023bffa233ecd2d4e629054741a22f99a30e6c81c45192588e3644190eb7a15ca53e02696f44aec3783be0c96307b6751235c9328aa47b01a4e16f2df26752784cd12066d6ff558bd1b1a639f02174f258952d161b989a15e4346863f51067d3387e95f8afdb23e7fa967000000000000000000000000000000000000000000000000000000000000000095471cfe1107517f0feff763ddd7c4bb73ad9dfd742aa6ca78d7e072596314e1d962545124b02cc03c06635866d4e8b0bb3dd4e645444ab60670d1c4a60666dd0ec3d6833e3dbab2a0d6092f8d7041cca15e9323f9425920d8516025c31f1426000000000000000000000000000000000000000000000000000000000000000037e7754a17c2fdeace6ff855ee2383e000660befaa126a8b56496bb78bb417f5e7f1811e3909b4a5cffb8d1dcbdf8051ece1b7d37d2b4c1dcdf66b3b87a006aa1af0dab1f8b0c2c86b1dc1c33ffa86fb7223385eb34df82a7384703d03d4d1123f7f98016b2eb81d7b7e296ddab003d4dea9a86f04938f87bff8a19c636053cdcb4b03694880ab5980f44a690e9153b2e39aba70df1848e294b7c4ee62e4b0494dc6072071fc914d19a4a021e167d22b37221ea2c2039fb194a2d37d598ec4b0be8101f49de25c29fa784c99a04bca50b464a0e068154ce1d464b244659bf36a003ff478101859dd4f68970fb83eda7cc787455dc6af58f8f78a1009c0eda3f4b65016fa0d486442621b7811183b96697321e372d19977a499b1b3a8a8c890547396f9f2d3012408fd10da01124d6890b052a40d91cc2fa56a3918d9a703e48100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000afa4a3922a22c1e92b5ebf1518a1e3bed98472e6dca8b710041163af68979e25934ebe7f75ae3e1705936510875b519cbad0f7f51751b5500135a19b5b578338aabd7b3fe16d4cdc7ebb4bea55d3794d116985198b21807bc18c02e4c91a3e860f05631f02d104003d91b2c4923a01591a2d03162ba0f3d4635233ffa7772691123de3275a7ee2e6eacdd909e19f54391a3c9e4039c54619c20ebfca9cc5cc15f782be70bddfbab9dc2398161311ca670c2ec4f0762d85b7ffb5e46385212ae7de5c41e309da10686b6d6641c7010e0201e0544dfb65f5c81f629c228fa5ebd75517ff4893b32ee2eb09a45d12c6c469d61cf6bbc8a6e9b40a7577046a33db6fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff97a4d55f1180f14e5c8e20e5feb9e65f10c4f7095cc4eed48555e55ca0e24f4d8c43b5f539594f9b46e6411fef5a133cce6b1cb2cc8b7340b7e7baa7358e47a10000000000000000000000000000000000000000000000000000000000000000383ff71d3376e38a8bc26dce86510a695a204443fcd8cd2b5847fd64fa5b252a564208c1d4ff6ac5198d88c4ffcdd7c918ff77b059364f4288b15923f4b636ad00000000000000000000000000000000000000000000000000000000000000006885734e297cb2ba256250c6601fdff29b2af897b73da394ebd02acec209a7bcf386e84669cc11be2b5eb78fa6b211fd6cfd9b1e35123c2a31004ff3d7d4185e02447ae227da98cba2f2a0aa1818a07c9462900486625344346df91dccddc0284e627abfd6e77762f651e3178daa5b318605ed1e4856b76e28344b553ff624ded3efbfcfd7ccb26d719765522beb2659b436d240f437738a15ef51ce1c0bcde70000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0c284166a9b8b89a1df304d25cca747849e06ee7a878deae6d90a6ae9ddffd026f8f5f39b5a8f71acd3c8b07c24d1b506496e59656d79e731b01e2c7c716a9bbc66eab9ac7be5f38c898ce4f37d96790a1608ed9cf55eadb3519c20638851fe533235b212432b07d8d441be9c88b3f37c3d8802fe7601cc715ea91ee224006ea64bda7ec52f465706e38ca52142610e9d0b2cd42b41f70ef4ef0ffd00e90d939553255fe4f4cd70f854afee4badc1aadf37344814f43d1b09b0931b23518feddffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff70379de3e8542450924d92a7939a3fdebb9bb1f5c502bf534e40fe257fc9ac20ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffebfed92561bfe24b50344c0d2aa529e1cf79a075adab3b958c6c841ef922cb99ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffcb1cd16741e1cfe9ea65b21387c93ee36d49b3c6a59855765a9413ad244d1fd8a1870d2c5f029d4e2d9ec2c61cb3e117722e74d0c99e9e66d0bcebdef161f049ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd6b322c64d29261c4149259209a252c5486c7531b63034f38f0ebaa2d019d22faa35f6a1255285f286c3944a4892232b2cf7b479b2e5a7f608455ff67af4e289d480f19d825ee05ed470ba2e5604f87e5d7462189af1a443ab193d7ad57384dc12d337d0bacd2530b69f154b97b6299be6ac6a28455c2c3d67f935fe684c7db8726d80ec3272584b7573670496f7e6412b9314314b71b7fe5c5c3ca4970a81d5148e39b38679e27c75afd86700f5af4ccb7f93a187e6255924ad408e1a9fb9ba00000000000000000000000000000000000000000000000000000000000000003b3c39742f7ba7a22608368b97104be0121be07a1075955c194043e0dacc75e4b08804bbeaa6bb5c72e8623c28fcf5dcac2af7745a34263ebf9a28e8b9b5c9f5935df5e5793f01963529810502e66be1c2e8a642357646906eae646cf172166affffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff58863034cb5e5191532bbdefc961352db922d3865d66decddf1ec190177a7fc34907cfe952d41a86c82b950868dca20eeb580d9374d5b4c77cd27e88380a3a20ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7830d4d802f88006baf6e78d88953f20af692ae86e37595a043d5009bb22ea9c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000fbd8e639d0d50a6e12c381470e8b37793da637dbc7debdbe7b1d311898e6704de072c7605dcaafcad996b2ab4c8ee31f530398144644d1454ea5e40fa49bbbd4048760a610300a5df6741f9da82c94f48b342b698f401ffca2a4ccac87800dda000000000000000000000000000000000000000000000000000000000000000034ee304959eba825402e83d414af86d00a38173de58ab9bc522eaa8af70d31627ace46bfad96da7e56472db732edd74c056bec18473131d6e10b9e1d4878ea0bffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffaa5d97419555b7b4b6c5f87a061b865402be78985e717793685833d801e75e3cf98f6ef32d500fccee86ebe1438a0dc11c13451a991d5e42d0c65893524c745ae3893a6f02755b2b835ade847d0bcb5776cc301c441b30e079104115f4ce97910916b8589ddfb58f1b1bd639adbb9b77454d704a5a7563d417a6ea0a1abaeaebb72ff917ae4a73d3cf37eadb90ca1f061fd5f5dfba202b623164a30249a58e851f622e5851017a91d98abaa6a0c0ccf4323414c74b34f184aff35e84552b74ed0000000000000000000000000000000000000000000000000000000000000000aaa20831a2771eb54120a6201c40df5f0706cc1c3d52cccd7a87beef8b30231cffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff832910aa7266a01c2f6cfd0b21636791b76b825d027af0696782ccbefd5bb0160000000000000000000000000000000000000000000000000000000000000000c7f97e74f32e7a14456ae72580f0bc046bcc8334093edf65980fb73a107f8aaa0000000000000000000000000000000000000000000000000000000000000000dd23bd371104004a5be4ba91c22fde9c75db8a68452c1ea89b5437e5585f01de7726425e9d7cea0cadb2eedadfa8ec1bbd50043fac1c53a58dc3dd57598ef8cd002c48561d0c13d157c312b60523c578287629aa90deeeb6ea55f26d17823c0c1c926ce2d4c50ceb94df033e7c006df57621813d9af076c58a1f6c197ba0b1936383ddcff61cc3b2bb1b6c62b3e560bc03aa3a83d7d6bd0f6d9fdc4871ca701cffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff8e30e43e41419cb7bebe33d08fc44329ca30de753d6b9c46845e7bbd21b727d7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    },
    {
        .comment = "sighash/scriptpath_hashtype_1",
        .result = CORE_SPEND_VALID,
        .tx = "d998923e01bbf0669b77628b7b1b09916390e2652a19d81974fd743ea91e828b3a0dfd767e3a000000008cacf8c50176fd6200000000001976a914372319cd886a7ebbba82b245433db332d4d8da7a88ac3bef0848",
        .spent_outputs = "e2ff5101000000002251208eafa4b30086c92a46d11e6f07fc1ccaf97c6a08c24a10a6f94168d624b9eda7",
        .index = 0,
        .sig = "ea891536a99136d8b7e49123badc80574e14466a13bf5ffda04af1f051e4b1a9f2e9b59936bfa60bf74c25072c0e61d7056102bfed6097beef81cd0ddfd8c53201",
        .script = "20b9e0b1e94451375dc6d27fa12c5a5e5c96bae7bb8cba7a81b02413942c837492ac",
        .control_block = "c09c2eee4ac9add039ba005390c138d2e528610c7ea05796ae1791bff3db568c38",
    },
    {
        .comment = "tapscript/disabled_checkmultisig",
        .result = CORE_SPEND_VALID,
        .tx = "2f6971dd02fe15addc98cbf80164f0c67bb443e569b1fe6485fb4d0958ec866d20c7860f04a7010000005312ebf22c28883515ece9916d96bca0577d54305b5b44605bf4ec63209e1447da0a5df2f200000000ea99c3ab01b4f02500000000001976a9148fb6f64a498d3d353d927a5120ba6c8b1789b0ba88acbb89282d",
        .spent_outputs = "ebff6e000000000017a914c53823792f69d4300495e3be4e106d24aab28eb587f661280000000000225120ca6982205855e90ed4cb68f4acdb51962f78d1c24c04a41c4c9fd7935d494d2d",
        .index = 1,
        .sig = "785fe6b61e06caa257d29103873ac470694a4483a95b0cfb9ff54e964d430e1302e5951cb6b305af0565e06dfaf7ade88c131edf87f3dc2d63d6e90af40f578581",
        .script = "20ba1e7731b71dccd1a882bfbad53e0ca23e9d86dae7b2bc46a11d3d136d479910ac",
        .control_block = "c02e5675311ea3e57a81eda1393462359a24e35f6b7df210baa6ea0c389eac336548f67c16ec80f0b8f4a606c4ffb26437536e588fe923d6d8b8ca4e5549a5f8b01e679d9e8f85ae7cce19ba45db66b58ebc1f58dab0081d2a00baf3f090d16663ca7b49d3925ceb2185279dcb3377ec2588ee45d0731866155d2ca9bfbe627911c923509752788556a6fc92a81b7b7b2546cc6b613dd18be2ae903c3834dbb2b78493225e3ede7aa5652ae3e00a4e62bfcc3dcb4139a34bed97a983dd8422d615612b0ea3e8cfa45d2ad6064dc672659b6fab7c281f75611f3481230c33bc0ded304176b3a8e372342737332c08bfd3873364bda8311ff307ff56b6cd341444486f4a5d031994833c64656e238db8c61c600906a03e24ab1eea4143c31456db80a64e68e5ee5a993473d71c679ccd99ae1da97dbf6901cc13e5f181733a97c29ac84fc211de5fc98b90184f5e7ece573ddf9f4d9ea1c964124c4546ea749d30cb4e28e758e8f5d23d4266e28853558f9adf30b5628d581e92b1aa4d8aec0c9c4d700f999b950ebe61d7dc7efdebe11eec121b6e8d6e63b2e518b2971081dd7baece9ab97df38c0bbcfbb24b3b05fef8443b26c609be26a56592282c2f18571d2097f9451d1cc020c30eee89e4424992127b8858097b82cef4be16d31c109999317b30c5e444c5d3b6c907ba3a4574d6c2a228945953b3b4c63577ddf15c3484bbe5c226a31ccbd1a0dfcd7ffd0cb03b46574cbce7945c6a39dd32252b1074aa39297686fad448ed902eabc1ea1e54a620c80f1025ed6cd792c9fcfcdf41ea1d74",
    },
    {
        .comment = "sighash/scriptpath_hashtype_82",
        .result = CORE_SPEND_VALID,
        .tx = "0200000001745c5bf9b9cc590b021c19df533c4851efd1906f6dfa4a0f057510f1c36e1340000100000054cdc68c0360013c000000000016001449447fb3f07af22184ecb441024edcb652f2eb805802000000000000160014868dc3a7110e3d3ab3e731089bbaea7800549b93580200000000000017a9149e5d9e5fe330d1c8cad60ea80b1f64d1bc410f27878e000000",
        .spent_outputs = "280c3f0000000000225120fe066d422ab6708f10263a69dc6d6b2b96b7450d649e850af3b9e6a910678c38",
        .index = 0,
        .sig = "31316b61fa632d96b2e65ff059f5b5c2e1f74766c96e1ee4f2de222114fd85fbe770eaaa8b9bdfe12e5b09cf74aaab099c3e8bcabe32e5c49e2dbce71d592f3382",
        .script = "20bade137beb79d7f0065baeecca9951a7cf97398ba6681aa235fc6f2c42f1cc80ac",
        .control_block = "c1a5dd7f9b47d8d42aefc452e04a803c66a781c23ec809bc6dcf63c751008393ae",
    },
    {
        .comment = "tapscript/emptypk/checksig",
        .result = CORE_SPEND_VALID,
        .tx = "0200000002a92dfe4b65a7bee4183a9853bcd600e582fb0ef4d568fcd55776497a9acbc28c0f000000002a65c9f61a6297948b694e87f5b5ccd5aebba8119555c9ef7c7a62aa5aac26c3099312c58d00000000c172f88e021cc84500000000001976a9148db7adb8fc34f2f5eee349bf3f3217734020b24088ac58020000000000001976a914ec8c3916db1e02fb1de09e815a2546c934c2dee588acb7cab34d",
        .spent_outputs = "5ee7370000000000225120f40c5394393ae3524546d8a858e2856de82209b3ea6313f73bbd398966d76773e9491000000000001976a914e7320bb5bc6526c2c6b0afd7b9ec774bfaf13d3c88ac",
        .index = 0,
        .sig = "1e9885f33fb1b28e1f326c26d812fe8879259caa225bb00f0863d6b8d271cf38bfaa246848fc0f8ec53bfbe0a53b16474d2913d510dfaf94ca23933924ba541883",
        .script = "20391dcc7e2924162e93a41859b03033bbe72280c7853adbd9255f530af886baedac",
        .control_block = "c144bcda7003071b87a57cedb7ee51fffb03e9ded4ea604314a45076a903f1e6510d178bb51f985228bba7f2e2c2023fa461f6794090dbd7748f9efb3b31ebc6c11eaee0b7c704e6e9c79255170667e42a92780a9966a9b261869b0baafcadaece9f69c079b3f683fbfa27ddb1469dee072a4b9e2a3b31441ea45c0e0c177d6a249a623c9c3c17f073cf3a293e053b0ea75cfe799d56eb7b937c2059eb4f526bf8e7c95ae9042506669c83be024b7f1dca7348d1efe11a0ea5fa2e17f4946a50217ec4870274e54b072bafb454cf33c7d08be5f575e525186116f10447d55ac17b6e939bdf5ce9b298e2f09c26e2b31af1bf9f184064144ff3860be8defe9303694cce831298a81009e292591a2870ff8153c25fe7a46ca803edc63e3ce402aa4925c4db8b272756e5a749a1147b0de4f193c804d932d94663dd7f8dacb7191fc0ba8385cfd2820e5d6124aa912b1031cc475f97834dbf4c108e97b2fc485a10cb88ab8633bbaa7e0e59fbb707664bb00f6c37ffc52aa450b38e055953e61d3778e2af4765169608b5a9b4beb40ce450a8748ca48231075d6339dd04b2722360211b49b512c669099c4f2d84f365eead0e2d97581463aa3d92b6ff06cd9050b62159beb846d17436601e59291f3928207fbcfe615ec17ada036c947014193f8d1e49d25387847738c16ff5593e652939e691a9dd139ac0102f916ad54c91bbcd3dbda363860c132bc4cf328bf92ac15bda95df6f8fd3ef3dac06d8a71a7c361675",
    },
    {
        .comment = "sighash/scriptpath_hashtype_2",
        .result = CORE_SPEND_VALID,
        .tx = "a9325e89012f2f3956ee8f92af56fe14143724a2e11497a2a1e799e21067dbaed072b6718c0301000000eff73dbb0197c67100000000001600145b36ef2f9073484572ad8151963058bedccde43cc5040000",
        .spent_outputs = "3c8b4f01000000002251201db5ca092bb4c6b7d6fb5c0e510b55c108227510d87b03096f8faeb2b4b37e49",
        .index = 0,
        .sig = "5924020feceb93b6383c4d0e2848a1ab55bac33799fa778cf545fca043a68e208c85f881c262cd0d401cfb6dfcd9129ae46fcaab64a6f42f44cf430a92ae266602",
        .script = "20a5881c7d8e1e63d35964b5de86ac16f5174592f78c24ea1cdeadfa26c3d03c70ac",
        .control_block = "c18ef6658da1cc5333a430b4e107a7983e64a0b1ef8115ed4db8c41b831d87e2cf",
    },
    {
        .comment = "tapscript/disabled_checkmultisig",
        .result = CORE_SPEND_VALID,
        .tx = "01000000024dbba258caed24c92d41a76eb42e5bfecd975c3cf4a45fd1a2c5832fdf5554561f020000008811dca21fb89b432cb28f1b7de1a0956eb78ecb9d81fffc82e6ca11bbb894811ed012bf64000000007261859f01b0990200000000001976a91458e6dc071a2acb3bf8ecae540e9f5f39b031dbdc88ac53000000",
        .spent_outputs = "0afd5f00000000002251207e0cb7ef3a68bcbfdcaede25a8b2dc94e3a887e1a1d620bbd1350355c857156270b90f00000000002251209253d30e2f8efb08f73acf2be85f76de4ee13e0eb17271661cc97e7c9399559f",
        .index = 0,
        .sig = "e12ae38f941e4a47d5dae4634fe1f6c4a0dce586554a229bace3663935beecb1c1da10197cb80c301b08cbb0faebfaeee8605203e577a50845d922e80d87654103",
        .script = "20a2400895b09d1476a41421105bed54d84b969ebdc70d2d45a192045f9dd6dd94ac",
        .control_block = "c1b25b883ac8f4173e9c327238b49420a12eb162c56fd7840c6ffd220886fc354e07288a45aad54e08e0b5074fe47af8d871bbeb837b3078eb67a3a817aebdc97ea12e6c4ed24be183bf6c6b1d2df68c540dd601c3268001a6a00f680d840bda2262ac7e77ceddda142ca44ad788bbf936e06bae5460a9c570a02312d9882f373737b0eb162c5279bebba0eed56ff9ee86bcfff4af4b510b8a8611a091ad0f8751cc997a2ed1e39e7d07c36aa46bae61b45bf7ffd2bda97654f0228a8b540be98ebde1237e6bda42acd05d3be571d54c3ebc8aa7f3eb612e5222b378b7eda2f61de79d5ced6f3030572b391c0f8e0efc0d149bea80e53138b687f0acac0a61c5708ae36e777b984754450eb13557c93e524b394f4b57ee3e86c357c339a9bcb0e7fb2ec9f571741e43231427dc0e267cb2abd89b35fa34865d060452c917ae11f147104e009744804f3b2fdc0bd90757a6a45b53d879504517bd7778c995ad0f136368a4b977f1048f40de725ba1bde40d4082ad7af6cc03665acd7efa999bd90b70c5825df385f2a84f4323c603624aaa04ed91ffe01155335be0637b5fc02cc90ec9731bb2fbf62f74067b98c21a7b9ab2342e08a277d8a65e142b07306c6a136e18e4b74eecea04ec44f3e75f91fdeb73fd83a4fda836eef2d172180f174121f312a9f98a094b08d38e967c03942553615b0377095fa8233a7eb6e72fd082d29c3ab05cc950997f167d849a285cec18ccd9208ca13b0de4d515cc58ef3420b5212cbc794eb602c614c37cf264650b3c1c6b62f9c891d85a645751dc1b646a8a",
    },
    {
        .comment = "sig/bitflip",
        .result = CORE_SPEND_BAD_SIGNATURE,
        .tx = "0200000003162f91220bfa2934ddb8da8a7a4e897f902c62f17027fc6c9ec98d6d2e2513226001000000a6490886785215e61a3afae7349505777a756590c0ff5ea0bac4079ed6515abc7434d3fcbe00000000fb5899bb785215e61a3afae7349505777a756590c0ff5ea0bac4079ed6515abc7434d3fcff00000000aecd30a501ed5a1500000000001976a9143caaaea2aa6aa14beefb5ca8410c3438ec398c1288ac57f1fb23",
        .spent_outputs = "204f12000000000017a914c7b416f0722b9a32e72d82568177dc89145646ed87e2f83300000000002251203e03c1c1faafa3b9ee2d4d07125ee3b96d7a0dea95b8e9af61e3c1ef75f4b7859d583e00000000002251207c8269556f1c1abbd8a57058f95c9ff6e17d6758fdb938c48ee2255c03aa8a35",
        .index = 2,
        .sig = "dc855066a3f30136414b452c7073ec85d01c195d7e1f945d1c6bc0f65cac2de1f55f1828792752a2df4b9d05ca81e660050f706a94c8baa886b22fd36d7ed2e5",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "sig/key",
        .result = CORE_SPEND_BAD_SIGNATURE,
        .tx = "010000000164fe7897ba0b79d310ab7bca164ed5fe013040afb20793d9d219ec0bb1b11c09fd00000000551e8bb80177c03d000000000016001444609c85f868dcadcf91a7df4d002e27b58dabaa5e000000",
        .spent_outputs = "da81500100000000225120fdc5c071941ad4830d09cb031ea0199ebf395cc033bfb43e3837475c78785be3",
        .index = 0,
        .sig = "d4696c7dd87ad7ece61f13b77f753fa2041a95d06ebc2f9779eb9858c745a5e28e84c1ae30e2e74f5a299a0d6195ec523e722488c3a2c1647eeab74cf0fd8e97",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "sighash/hashtype0to1_keypath",
        .result = CORE_SPEND_BAD_SIGNATURE,
        .tx = "02000000011171f1d4fba56f72fe5f25840ad21436502c1cdf22f194c57913602c619954fb8500000000b69d94db014f0e90000000000016001403e9c23f296a05098561bfc42b541fc4d6312e5452050000",
        .spent_outputs = "62170302000000002251209fc9ec018273651aa5230aa343ef42cbef07d100ed9f6cef708ebb8077a6c7d2",
        .index = 0,
        .sig = "ae92014b9412cde23ca1f446671cfe87550e7de23e0321945f4f312a8e421e36b19ad727f342b8dc1491220d285f7a06b9aebf11e43adf6ff33437cfd86d628701",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "sighash/keypath_hashtype_82",
        .result = CORE_SPEND_BAD_SIGNATURE,
        .tx = "02000000024f7934adcb0534e6228761a7c93463ffc82acc81e3b5e4dad99cf5777b5f7d5202000000005b3c6b98edafc567c2b66435bd6d897117de207eeeac5d5aa68313bc343bfaebfa1cab88c20000000030ac279901e7f882000000000017a9146e28cf2f3f0b56697d2a87262a614868cdc1817c871d010000",
        .spent_outputs = "ea43540000000000225120ebf9ed515fd6c8ee7dc2ffbe974785381c26fddaeba1572bea2a97c1eaec99b0854a3e0000000000225120337fc636bd8b3ae89a79d9b6fba01e334660beec1a3e3010ce1eada3d7905939",
        .index = 1,
        .sig = "14b529b0558e3f3b79740c39111304ba5099c4be794d43a17d3fd540eed0ddb1732e6878d32ba34ecf808dbdba9e82fb9009552bbc906d32c11bc4fbb04ca93082",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "sighash/keypath_hashtype_mis_3",
        .result = CORE_SPEND_BAD_SIGNATURE,
        .tx = "02000000026496757d163e3ae3eadd2f70aa4bb94032def42d1bf685614ff7fde3aca2a55ab601000000d4d25f8e8465b49723ad4214dae8f396fae118ab098ebcb9b2ce401c5cd8fd1805f0d731610100000074ddb084010a097a010000000016001462b889c5f1a2e2b8dabf401c47e490f83427a020acab0638",
        .spent_outputs = "f78b400100000000160014c5d46b57d8eabbeaead352cdd0adb8ecf2f1b35e2e00fc01000000002251205ebc2d362fb357829eddda185414e56551e2c598c0957905a669b1ba36059159",
        .index = 1,
        .sig = "2048c368d0cf7aad832c716109604ddb7cc4049c235fc2a0a2020c4c41ee03b0ffb73bb6166e5124d275ec2c955bce2416a0df2c4de1023eb72ed343a6a1f32f03",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "sighash/keypath_unk_hashtype_e9",
        .result = CORE_SPEND_BAD_SIGNATURE,
        .tx = "01000000021fb89b432cb28f1b7de1a0956eb78ecb9d81fffc82e6ca11bbb894811ed012bff900000000402483c94dbba258caed24c92d41a76eb42e5bfecd975c3cf4a45fd1a2c5832fdf5554564101000000cec0af5701c5fc0d000000000016001496a982b436d7fb23586fa1e00d203e8820b895c172000000",
        .spent_outputs = "33410f00000000002251209269a8f1e11d5633c2a4c09a96024fb72e0f47057708f4c4c2b6cf2ebdf9758bce2c500000000000225120b79c39566280ba2aee10c6f5f96b93ad38e53704b3ec305466a876754c6e106b",
        .index = 1,
        .sig = "c851df32a74f2d1278ba8e6c1232356fe5b018c79016dfa8c432497c40b7e6bbc2403d46fa502969d07e73efbe1cd36d83235e3ac2ebb2f0097cd165159fa272e9",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "sighash/purepk",
        .result = CORE_SPEND_BAD_SIGNATURE,
        .tx = "0100000003d76e7e9435c1ab30eaa4c453eb4325e1e19d437ac737b1240ff9a07fba3a12bb84000000000581ec6979cad9b879eaa06268be6268392c95fd53434a7b9f6f393b4fef0f8ec47d62a017020000008075792579cad9b879eaa06268be6268392c95fd53434a7b9f6f393b4fef0f8ec47d62a0d70100000079b5c33c017eb094000000000016001430d3645c5c27300a696b4d449fdd307070ea16dd31688145",
        .spent_outputs = "03c91f000000000022512007f3aa56ecca146414b0416d51e55f9510d95e43104ef8840f31a9c650a4fd41d8b757000000000017a91402f61aeca5a01be31731e33fac02b61bb64ab2ca87cb3c6000000000002251208c22c5378c7025c506dcfc316fe9073cd824d7987ec86d9529002a0fd7044cf6",
        .index = 0,
        .sig = "e78e4984db037b57c1f2df83a74621b8d6dba592cf91370f117f881caa381cec2715f767a507a56363e284d61805495168f0fac52541ced1bd31ed6fe5a47a3503",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "siglen/empty_keypath",
        .result = CORE_SPEND_BAD_SIGNATURE,
        .tx = "0200000002fccb3349cdf379791fc8ebcbdc48504e5e5e6201816f381b19bd14c2118b76538a010000000926b2856946584d8160f347a86c1b1f49cb9ccbdb658ff3bc8c34554596ae323c55a807160100000066298ef3013563280200000000160014d64b4e66778317aab128eec7f4cc43b8dbf76c8f7a62f42d",
        .spent_outputs = "0207bd01000000002251207722fca8521337c67e805536003d9009470d3ee976c023dc6bba06225fabe4338be2a10100000000160014b388fa5c613b895c3040cf16e2b3fec55b843bf2",
        .index = 0,
        .sig = "",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "siglen/padzero_keypath",
        .result = CORE_SPEND_BAD_SIGNATURE,
        .tx = "0200000002918e3f6f09cb6146e512c79eead3db2a9b4359828ab85a4275a6aabf9922e303f4000000004385e3ddf7f8380bd99b310ae31c533278076b9d6fa658844d3f0f64321b79783494739be300000000cedf609701b5193000000000001976a914daa9d52f5bce5da8904562e04fb31280c7c7fc2488ac0059565f",
        .spent_outputs = "20751f000000000022512010b10f12a67754879434bd5dfdf4c835e2df6562acbdd7863e967f3a7b4b9073e37c5200000000002251207818a511625e029e5ff6d49b85140d6bd33a1d2d3321a87f54afa9fae2f2ef53",
        .index = 0,
        .sig = "e6adb6100efbd2d6dfd4aedf1918824b3b2cf9b1d0c2766b7bac9925722fbc2f5523ab8215c6f39d5847e000d20ca91e499d251c6bffd1f80670d1184f3ff1168300",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "siglen/popbyte_keypath",
        .result = CORE_SPEND_BAD_SIGNATURE,
        .tx = "0100000002edafc567c2b66435bd6d897117de207eeeac5d5aa68313bc343bfaebfa1cab889701000000b9ec40a334661f3e57f35597df94ee61c0e7d29ae053bf3cc04b3161f087c7fca0ee30b7ba000000008c1b2bab022de74600000000001976a914b93ec821eeeb08ec506f26db0b5c5b8656a2700c88ac580200000000000017a9146e28cf2f3f0b56697d2a87262a614868cdc1817c87caee3623",
        .spent_outputs = "afd738000000000022512038d9a8ee7ea49e3fc02e8b2295c359613099097e86bd68c68ff87b614f4fb350f1b90f00000000002251208fe35f53a44236ba17bc38fbee007f97fdaca9b0d88cfbc0e7238025273ee7b9",
        .index = 0,
        .sig = "4a19ff116aab03ac8e473f52a04b8bd4d2212345e395a13f6ab33c61efaa97ae38a141543f870c4e7d31d77cb270338ecd837f0bd012499ae09755df926089",
        .script = "",
        .control_block = "",
    },
    {
        .comment = "sighash/scriptpath_hashtype_3",
        .result = CORE_SPEND_BAD_SIGNATURE,
        .tx = "e6ad19e601862ddf9c50a1b6e0bb6e9b63f4136ce485c49bb8e774a04515face9b95a8d835a80100000055442deb01a6e3ed0000000000160014513ff64d48f7e90d1ea52df91bf13eb014953b5e20040000",
        .spent_outputs = "b42449010000000022512078d71d1854f33c5079d8d5acd649110c77d62344c435b836de9a38fdc4542256",
        .index = 0,
        .sig = "554985c68b77446b9a030dadc6c5fa056ebb43737ab5582937b85aa6c73af7d30a2b12b1f4148038216612d060e500b70caad5b3079429b4fb0bf8cab1b0023903",
        .script = "20adb12fefa2af49c1ac679fc38ae6f99fa46bcf83c030bc0c362703a43d2cb385ac",
        .control_block = "c15121835a98108207c53c73fa6cfbbc5b58c381d7762e0827f7d5351856c79f61",
    },
    {
        .comment = "siglen/empty_cs",
        .result = CORE_SPEND_BAD_SIGNATURE,
        .tx = "02000000019996ae6c6fb63af6ad6baf94c3f7dd6e23c802a03bae1cdcf749778bf5a480def801000000321e23c801a2dc2500000000001600148c016253dd25763999b076926c4086cc5651e0016e030000",
        .spent_outputs = "6dfd7e010000000022512033ed778a849f18b967fa4c86b2e27a414b11fc31fe82df26afe3b946d5d0146a",
        .index = 0,
        .sig = "",
        .script = "20ace0528622d0040ba3adcd35dd53ea8a7f0548cd57b9bb35a59194c657968b2eac",
        .control_block = "c0f40ef69732e1dbd3d9c13c8005cbaa749cef745afb83cd39f0606ce3e5cafb5733cbb3f6d6cceae43bd8d069d2aa1cb181018253c4f1df42054992bb3291fd0f7add0617c02f7b6536222e945aaa70462eb03f2348b7d1c4a22b22895bc345954af99b0013abba71e2f06ad5470e6323613eca9f0254c15059384e314ca10cea",
    },
    {
        .comment = "spendpath/bitflipmerkle",
        .result = CORE_SPEND_BAD_CONTROL_BLOCK,
        .tx = "020000000298aa080f8044fe1b4430379bb1da5177e3931ced8795e34aa7a3ec67061c922f0b020000003e87bbf598aa080f8044fe1b4430379bb1da5177e3931ced8795e34aa7a3ec67061c922f00000000007466a8d901ed553b0100000000160014bd09eebf5ec0ef08999e9dfe8d2eb890d8ba491546030000",
        .spent_outputs = "877f8c01000000002251207b7d62d10f0459b9173407598fc5caf5af703e01bef68ee916be0cafc1d0a83b7f1e97010000000022512019c9c910482c8368ccd7c6c28e395ffecec9efc69573fe3d8f036a3865cc9351",
        .index = 0,
        .sig = "1f6758ebdd80c353d53725833c339fd2b07d0cd6246f98ba8f576bad03687baf281043ac9f23d2e6795d59d0198c47b886017f24ae11521887cc72a91bfa46b6",
        .script = "20787c0358a02e92cce405fb79573f47b4d7fd1bd983ac6f1abdde187fc544b6cfac",
        .control_block = "c0787c0358a02e92cce405fb79573f47b4d7fd1bd983ac6f1abdde187fc544b6cf4669a13c25f79e4938015228d6dee0b4670d0c18112ff1df4ba3b47e3acca640ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff087c5dbf8b2fb1ca7fdc282e5cc4e2e13f09a128a8972dc3e54ce297967d5c03e08bf477c1c565499b879d40a2566809f36f35e4648cbfd3ca5dd30c0e41dad3ae903caaf4895906fb938808d1ead7a088ea78579e7ab66f577a69cfce09f4f0085c4e334553594b8254a4779778211da9a2236e324e5967e3ae7cdf917f657bffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff59492da42241b0d086c8390284296fb2d9c9aaa7dbb6b2d80f481074929b759a464a0f37ab647ab337d304b5a10a73ab81b1d46501e8e4b80e0374e8fa3634aece411257f71197cce89db6d9ca98acfa27796ffa25aebb6cf111c5a5be29419ea8edc0bcf7a84ec4a1801c88bed996eee95ebbfcc4a605ff4a366a5de4bf355200000000000000000000000000000000000000000000000000000000000000009692abce098893bbf349f9d993d74b35a4c313419c674c1fd5403be3477d9cedf488eb7b23ce822ac03a370b60c3b392a4c1f3d6c421371ff0102c2b2e2cffeda9df55009ee90001843b9905dadab718bef74ea765727b4e474b88997dbd59f6d08b81af58fd7ae1d78abc3f63f81116cf5f06b1e519a069b19de2bcacae2412629ff5c745b9d6e107538d0b2e1e606c7b25f59c9d21520eeea28c3a4a5630c7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff370e93af0c81eb1e51afed8ab95ef717c76ae355a7611bb3670445fc482a924500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff503e348b719583e220874862072130dcb7f902abfc24d596dc5fd09955e5cac200000000000000000000000000000000000000000000000000000000000000005aac17735dfa054fa585193c042b9b46f48c9381c5bee138605137dbadbc3bd0eb65d9ab18c2d8c8c7c3f053ca36a74bd9d11bf0dc75cced1f68a6c78fdbe90e19375b1bff991ddad1c05992ff2a53a494e8d1b4713c402314e3c16c9a1fe9047e8bb61ff32258c4492ade2a62ed5ab349445be89e0d33e8df6456cefb491a83e02e960d4dc7c8c2773447c2e0315a5736f948917f490573ca89c888f90c5c44000000000000000000000000000000000000000000000000000000000000000073e96e376a586b5f7a74360af8a4930dbb333ba3755b4c3d6fbc2f46a173ece7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffee17b0d2c61ec8f34f56c3100754cf75ca0118bb86c19868aade321e2d34c9ebffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000000000000000000000000000000000000000000000000000000000000069c6e1a3a69b3b359cc36bf451f4e49dd37b66525531e50df9a3138463f75fabd45d8aa319e59469a5df94079d33426ec7b4b789f8451a0194705ada0e5f73507120c9ed7014ed707d7321cdf7a3d5eb25d84cd0c63d99245890dc764d2b4c20000000000000000000000000000000000000000000000000000000000000000fe0c004a542204005ab57f3b58a6325383a34608fbeaf35045c27a5afbfa8cbf1e29005b1a6991bae971912228545ab3a4c8978ba76d9e616ccebaa7dd3dac23934a0434d688a95446f7d1d8e126ac6b679851202845a3a3a375f0a1cd886581cfebeb5b08e7a211f56d7661682c8147bfeecdc32be22fb82d52b45573ffb808b0e38c4bbe500c84c27c29e3c053b56f4660f7cf6a221b196c0fca34f55c83442b93a73d69bba8f659ad3c11ca6821ab35f97a83eaa9d8e7075928fd2364fec00000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdf648494c2cda96ce5854f3a54d732e8fd678988dc74c46966118cb4cc639af00000000000000000000000000000000000000000000000000000000000000000197ee6e2b098945afbcc8d8150eb76b93c902553a759931c9b37fb46f7b4d0e94f11d28a8b61f9523159bd33c385938ae82c75affc5242effeeef484550088f7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6d0c12fdf43c3105583f50bef98ee0a9d509cab44fed7ed034b316e8072f7eac55f5e3bc9a5b55cb9e59f83e502569fe0c39d60ad4d5298a8960c277e374ccef14426e21fed40a7d5bfc6f09d98b13d0e7b4fa845efa47153d13e697717a3578815ac8e3903bdb0ee9386b7be8438ae8623527355efbb141f6391da1e07be30a655aae1a8b4c0db9868b4a1842f30de588f210b28f0cf5271df461740dca250dffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff57f50f8047e28588b5b6f9790b9ca2edf761621aeede9647ad81a0af874bcaa8ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff747f92e6681b97344f45e3d5824aa2a375784e3c2c4848b7a76448377d63f2afde5dc79fff6e04c3737fbf6448dcc92a5c48f4a4c15c6abb606716468cd1b1610916edd82b098f011ac132b17d95cebee3866600ad12a6d5de9710536eac1af1d5aed1218ce4cc6d385a9f87e5de6e79bbb257419a50c836702cc2d5f2bbbc7d252dc22b6ebead654fbae76f7b3f9580d568a3fbc374fdb7e4037db7be6094c82840d348da478109f1f1eb6daaa046c3edfbcbd620f2c355fe8c0461eca8ca0400fcf88a1211b5a8259708a79ad82fb9ecb3dd09a3d63f070e9406ec5db312eb077f346064a105d377250804ccbabfd24145f2545d96d62b1aeadb2a90fc4500ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff4a455789e28c2ec21aa5116525a4d05e076e983044aca6115c295e2449c3e5ea391845620252a24ceafd554bc71fefb7abdc8f3729460b317b692c6a1aad28543928b5279c039f790150b4113dc9a6cce1cb25ec26807dd5b892ee117a890cdacf773b71d72b6ce68a23cb8005ee6aa3971eb7dd0ad41161a74e30237a17ad3b2d0c781adf3d89650e10889dae2e4f9038e90af827ddb462a342ef952aa1b7ba0000000000000000000000000000000000000000000000000000000000000000ef7101f60a6584a1f298e4e65a120aa3056f85e6c47075f4e3b6420011fe622d53d0d2876b4f9c870e811f240a5f50ce33d03f3d19fce808af38dbd743515da3cb2670370393acb6e4924fa79bf5fd0fdcf7ff000b93445c1624107ac99a52a27982191a7c47fc0906b83bd3769dcef22c14ce5dab0d8752eeaf59e94779e2a50000000000000000000000000000000000000000000000000000000000000000e04274729863f8e96592436df6aa4133f4aaa94d8b7dc4514964c63a5338500f000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000318c9407e9c319f987ab7dd132397e947037e10c117b515e5cc7864ecb8697f1a99cd6e7e9b10885c3f2b1dbfbd3a7fece2290a02b163ced1fdcd1c7939c566809b0ac3aa1dab48ba63d1f5eaf557a99b9ce7b45a67d208ad401ec7b6afbd8bb4d0c028993dc60f40d5c60170028f7979d8136f830eeef8521ef7645abdb10b5539b3ce672429746518fd73ae02f09cd924924041d82819c4f9ccbab6b689eaffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000000000000000000000000000000000000000000000000000000000000c7e84bfeaf42382dd1146240e8610f8b828c9de88e6ce3cd7b72e66c0b5a7af663e7a97f26b7103769d8e6283296ebf6387fd58e689ebf3b65b3f4d0352d2b69f942aa9f3dec668a1d6245e7a96b8975d3887ee3d37d79ee836d71ae8f079e652623f0f4f97034a5e54ea0e9ced0221905e5f9fab6995dd3611fc586b24c80a3aa54b99f858b8430d28f9e4e7b6927f08cf58e3746261e4366da4a56facbee56aefd77a332b941f9b1955986df1d9fe9476ac7a3d12b3b9f22ea19b27d31a38ef261732513204bde7d41ce0b26be80c9f1d11e2d3165af94418da5f08469b76131e843ce2a5ac47d8b9606dcb7c5cb9eaccd841cb7c639bee968ed5e2edfb784000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003c530420e35a2e7958890e8c078e77b731275630a6b5e5b9e58191e0ad38359e6ab386a69fa1be0bebce75e9501343edd292ce4e1d39b038e29daaba26d6252ac58d0f9c038303633d000b364d30af073998658d7679ef56d8044b075c1d0226a4b778050f33bb8213fa4d3938b98c55b21a1ff3e97d9979aaaa3785332c2f3616b0e5dfa1f173be1b307efe7123bf43d89961ca0902001e9b228cae54f8150230520ebf4a2d2ef7b069f5488ef9c982421f3bd0d890932266f9e4bef6b38425396ee25c8e0c8f9fb75cf4c7a116b11c7c2bdad254d4a544ce80bc88977eb4259c82fa97229ad60fc1cd791d269769d98ebc0efa918b72b8500b460f42fafed0368754ca2c7dbedbc3574d9019f6b0cf554abea3d0119e244067e53ce95db9d300000000000000000000000000000000000000000000000000000000000000000f159e708fadf05fd7aabdba614ca9120ca398eea65ec16ce935229960cadd9de9ee609172be25f83f9fbf4c7e1754ad27ba2d2296b23d71d5576e562848c7330000000000000000000000000000000000000000000000000000000000000000e434b9ca53aa809721579db14b4dd6f5ff70ea3ccae013dbe5c337a122fb707ca1852ca2bb89433ae9bec4c83ee77cfacad19255ba972919e92a9c3fc929af34f1c306e168878fd7c9017832e8043ca4d3c17554c6f3534f5df8e2cf8cb2958051c892ba85fce99bbb8848c88051a60a800dc63f80e1588c57927ff24b806264c762231e899191d4cb5da14457f9a59d2da9b6f2022304bc5ab8cbb065c94904770c05cf6ba3f1d190ae4814531a402af66f35c12771a31f2af6009ff27c8a4789e8272aafd4fe1b2ce1024680a7ba061940d307b6e742aef439c1d4dd2e8564a708682ab3dc15b39bab6fe50f848c5ce82854147620a80940b636efeffefe88545610b477646091c73f913afe163ceb23c4012e8fdc946c3d2602e8bb910b5648a77c1ca3be8aa7c2192a07ec161530f2ba3fc019aae83907d782e3d214f1e78fa6f35aeca2bb952c0f67d5325f57342ab41ca1af7c5887b202da3370ada2f9d49f47837a4afa75b40b73735550f81a02a6f3ef9af25e1e454a8814089d1f8d",
    },
    {
        .comment = "spendpath/bitflippubkey",
        .result = CORE_SPEND_BAD_CONTROL_BLOCK,
        .tx = "020000000242dbdd00df8ddb7968f88bd7c899d66c3007e19d1c71ddba2274f9e900c0cefac601000000a2f7f48817d225ba403ab4bf5e94da80e88a0797f97212595c243c479a56bd774d9f597e280000000004392d8e02736c8200000000001600147e7c7265f446a43b0c753e33b504b2bfd34afe8958020000000000001976a9147894294f30c432b9b9fc9d51f2d7ad61d2d02ab888ac65030000",
        .spent_outputs = "abd1340000000000225120ba253c1e3145bd0a3389082e91cf02c6d93d91dd94684cc6ed4d69f7a9cc35bd08b54f00000000002251200b7640d1cd08714b337f5d0af12263f89699de6ebd999c717a9d61e562cf1623",
        .index = 1,
        .sig = "d308567db5f6e82d8d8dc53dd59df536f2dd66159b434557a5c3174de10f99c311cfc2aed38cd681d8f8d1a79bacb41a8f9dbdd3a37e90bee888b85d046797ff",
        .script = "208e1df32a218511de5af086a6819db368c29f43658f01265f3d4cdc0308331a4aac",
        .control_block = "c18e1df32a218511de5af086a6819db348c29f43658f01265f3d4cdc0308331a4a93e65aaffe3c0cfbf85a6ed817693a0447a95362c2583e90efa153b9e6fc059096458c9ac27d527776650ee50758b9f1c89ffe421f17a7a093c7685c4763d8bf83a7f458e21c0f2b44733bb24d38c9f4833258a7ccceb0b5fcb23a7213047f98000000000000000000000000000000000000000000000000000000000000000000ac899258f372609feaf69c829262e9daa13756f1ec0d243090e2bfb1eb0b539bcb3d002dd8996a8e52af169c9301f1540d4524af133b02c1a8d1ac83d88eb5ca8a79dab75adf266e5e4d0e1a2f4b7031c2464730784daf7b02bc7283d1f261b3c31fef8ea600fbcd323a2386798ae6159ae1526eca79542c3eb7ebe2796fbbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff578901432b9ae0110d6c2b33d1267e79f6b679d25fede7265902ae206cfc6fa2fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff09dc47eaa607e543a1fe3312252a158b36aa50582539b50624d0d3134bb0bdb540643f7f44b6339f28ef10222d3982a784ace825104b85a21b48efc49a7ed2b06fde3106b6f6e609fbb181d753eb3767b398446f58700ded40d84661b3d29f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3663503b6e5ca5f368165abd11cd813f50c6283c76ff350423f7e90dcc5153cf925cd1ea6196bc688eaab41228bca216ebd3660d9878c8912ab472c82870eee8af865fca756e05e0359715965af26b23f0eb39cbd012f3522189bef010a31608ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff96c8a79ecec76385a5745ae9fd89baadaa6fe6236347c2611a78eb93af0e76ef11eb543bafb8d63bbb2163e71870fdf5018fdfc0e6c6fbcfda30b483825852e8b409d63a8fba34158b83a94b78a712a2302d5424b0e0fd9167dde92096480601b7167561dba17b07b6f4d39cb88e36726a292be11446b6ec6971e986b0583795b3683891a09b857ed6a776a0faeeea0ba4f0cffce101ffc93e7dbe2ed14b22200000000000000000000000000000000000000000000000000000000000000000b70d324d784d90819682c18ed55b6bc99891f6853db22626194827eb9b14616f14817c108dcd568c6f910ffa8b61f332c224423c7f2f3c09dc60b1c10ac237a139ea40606b622af44dc9e9fbacc815cb99a9db5b99d8d53e907ff2bae317aa8cfd240dbc6290845faa13e82bcf9703d205ac2132afbbf03546894190547ce45379a45a70a8ddf267d64118fc39967f0357ba21590d0d827177f12e99c11dc0cc755b908313e29621736638b5eff2f11e9abe59fccd0895a2f742eac8c08c2dc80000000000000000000000000000000000000000000000000000000000000000305e70a57f854aba63e727638950d3702bdfd8ea9c7d44dcfc54fb12013d2c0ce6047b8e070a9df54e9616916254d516205019227210947f69ab37147bafcc6a92d7e93172a8ec0880b5db985c6bd74a60d113c05193d48bfd285a76a2917ded000000000000000000000000000000000000000000000000000000000000000064e1d28b8ce000d3c892a15a5c2c9160d7efd414d1f9d87fd07b1cd29f7d735200000000000000000000000000000000000000000000000000000000000000009c1aef0d6039d78d646c0a7df3b77868dd860ee50eb930f7ccebe50257d6c4e7711fd64c821280b260b71663dc1e536634013a20a4111235d2831943b9cd225da87b06ff6527ff6db98bd83d3294a9da3f4622112993d985ed0da60eee8ac7fcefa7c83539b803edc26dd7260f13ae5ce533bee29bb505ef4d7dd5c21a57f5a5765b337a8da19494558e0e1354515262347fb77a9ae12c296256f691c7a3f4ba15ec86b224dc0b1bf0e3d4912f9c268ad6d63126a4beb4b6ff2dfc4f35283eee7adadffa6bd545e4644568719136b20e51d2ed0b992cca888731fedaf57db3260000000000000000000000000000000000000000000000000000000000000000f55126a7dc25970beffe4cfbf3c01e5cca983ccf49845e7fea59f5904a6efff1fbfb372745bdd54ed2999c2b87b052a3953072896eba104a9535a25db0d13087ba3a9659f8b6c42a010756c10917fa4710246b6dddeb30dcd018c076196adcb23d6603ef72a153265fac9def326db803fa225456a398f7137beb914fbed99efba65109031c4d820eb6c22ce68a497a2869ea7c41584db5d87c3313abe5a6899000000000000000000000000000000000000000000000000000000000000000000d80bf57e7fde1dee3bba9fb026367496e8f00ec9ba4373a7e22371fa2c66e7b0000000000000000000000000000000000000000000000000000000000000000f74ae3af5fe3999551dd1f7977b417e3ce623910c566b43b48ae92350136aa8dffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedc0d9f41ffbf30ca61cdee4666edfc8d2b6dbbcc13f7cf00dff5f3a017f9f98c89861919848f8ffe498843e5154a80063531718ffde4e53e31a6659d1aba6fa26866d3f70458b666289093d5b0852dc5e524bd9b4af832f731698591d5081a808ae87c327a41615017557b27f0274db5a69716f05c111f1e352f1e309c827726057ccf9e5dd88772a763c46605afad39273bf9e7f1ee93d79981b42c421631b3dac2337eaeb4ab6090bd6bd3571d74d2e4a2b5f8d29e43b4d05c4d4eb407c1e5cb07f8788ffae5a5a5616334b94848a4eb81ac9869582e722b0b3ac71b9ce2367cb28b5210bad3a3bfc2876bf83f07146a392e1aa61e90877010e6f6298c0000000000000000000000000000000000000000000000000000000000000000093688bb8e86b280868450485f237252c1ab93da8acc30bb7a8ade176b77d92a0507d994a90b70490809c081603949b38ff8511537bfe65bddd1ee2b20d93df4c000000000000000000000000000000000000000000000000000000000000000085b5efd49ceb32b98ee150de66b852666e0ae537bc1c457c8d87384edc4d55ed5fcc05cbc8830dc065b6ad9089f9762075985b69de6b8d6688645cb4deb5023868c40f6b5598214012bb4fb4277bdc8304149b505cba575e86c02d6ab84bae04c6788b0dd9954acc74003ec91ebc8084183b5fe5736e5053e86f9151b89f1071ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffea7ccc19c9dccf7f1a10957caf06853e43f2a1c742edfdfd61703a106f28e77e2c5b437df4eb569302843a8e43fa6c532b7e61bc5a90ab39bead5654c93a714cffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff909d6a147001f9dc7ff5cf9e58cdaff19303cda798892b113a9b01de472ace5945072ef476fdf80e638635641e3808c4aadac62e23992846281600192df688646663db004970ef5c262ef8fedb3fc70367a3fd17e17e5974cc42da521739a5520000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004c291b4347b848f7c2bca267ff5e82feec6197ec55534852af4948edc30c95b0000000000000000000000000000000000000000000000000000000000000000c96c8899ec34e4de72983e679a8c5fc7a6c309ce8ec610b8529074c46fd160bc55bc12b37c0823fa27c5a81388c58f00caeaa0c531869c2be55b219abb9d2851a67414fe2e380826e829791c2cdab6c63147aba875470157a8d7af9eb84f7c5bd69d803aef97fa2b3b3de193049881478166083ca6cb3d78c175b932bca5a1760f9337085b04769f0f60c7506ae4a16223bf2b3e4d92650ec70d7d691cc135343cd8aa19f067cd789d4f2db4e315867235d9af44287763401684938ebba3198adfd2b7df1f2ea12d8b14f17cdadb937d9bdc2def6974752951c2ad86e403cc050000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff8a22c08f8f07ea2a3b0cce54cba08450dac3eb9cc59943e30b79b1c125cdb24752938266f9bb376ec182a109a69fb07f4b66bb931e8405f3ea9ed8a0ba6ab102ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe3b77221c16cdf0bf366ae42174ee20dc76b0e79863ddf1353d404bd120a20856e7b187715dd662f854a565fff99899d5aff2803918411b791998dd2dac35d6affffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff20e9b885d211eea9ab4afe6605b9e3e855e488eb3bc078cc104a1b1c4061455e0000000000000000000000000000000000000000000000000000000000000000ccaef1798e7750161c472859ed7c4a8b2d4fc6043aceb236bfebeb0f5fb2a4710308134dbd25b6754ec8031c7a3e31a73196de33be884e80c45d40c2a1f5c99f266fbfb3d63058c6992accb77a7499a17534a9e0ed8dc73cc7533cacd5240cee99603e61dacd2e71e7ccd4ae551e6c8b1a459e504e60b125b0456a8dfeabcde67dfdb306a6d8bfc4f72221cc078d63259d3394a866f3f437d7d2c25362a2aa610000000000000000000000000000000000000000000000000000000000000000c026bd5f2303694ab7f72e47cba80b9b6e638bd4df4f241c5db3c383e1493fe9efdd7db43d795d0db64bd2d55201135c4d539880f2dac90bac6ab17740eb3f59ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff9dd802c82ead072ddee8d3c4a4e5b86398e0101597c80db3196cc7f786e7c704fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6888880e3d25d432f38b48473a72a846132ed43f1e3b4dc02fac9975ff389a2de769df7370a903f5a18a9f126c11e63b570cc57f835e312996a877a32b7bd249fd3861299744c6bb62703f67ac1eba422bfb360d659411ef5cdb7a5cdb0b339ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff4e40f3ecedf06d84e29154d23ee2d0b96b7197c10ce567462fd25064e957318b3c6f0e18dbcc0cf1aede1d659a46a1ed038f7f1a8e5590a83be5215cb19314023ee1a48864a621d7e8283d964e95d459560ac0b70224e9e0b69f57e26ee5625b70093b132f48930d2e98ed17a322aa949f1a47f16d1e6c8f5aa57ff88b12948200000000000000000000000000000000000000000000000000000000000000000aeb27ef38fbea99c132094358a717159a581d5594c560ab8fc006d9514d172a0000000000000000000000000000000000000000000000000000000000000000f8014cd7ba205b65d681e98f31b2a6bd27e042e92f9b5fcf14587718034ddb4c000000000000000000000000000000000000000000000000000000000000000089fac261868ffb7121552842eaab92a5eb164419d5840f9303e508a0753da05052db7ec745ac8b4c13c6ca349c2789dc0af9e228dad1e0be7eeb835f0cbb2426ee8093832392d23fe417467fab6f059c8fccd88a62596dc6add37ae6d6d0ec92",
    },
    {
        .comment = "spendpath/negflag",
        .result = CORE_SPEND_BAD_CONTROL_BLOCK,
        .tx = "201b021701e6fc20d0b01667cf814c9367808bc4967f3556f5e8d21fafc23e3ce89084844dda00000000109949ce01749f390100000000160014078548bcfe101119871efd52b5faf63ff01f749626020000",
        .spent_outputs = "f005a40100000000225120e4eba4d9928f37856f5d26f2a0e58ddfc1cd5d40ca7c5e00294a7d2b9f734063",
        .index = 0,
        .sig = "cee403c232bb87f36bab38bcaf1830b07f58d2bef33ff214a1ca97b16c046927f8dcd3a3515cd4bd0a9405697021919da247b2af17c085cee8a4ff9d0af4af07",
        .script = "20b5984cc4b50937a4e1d37b8899ae65b8da9884f7ed915c174bbfd1ed170ed425ac",
        .control_block = "c1b5984cc4b50937a4e1d37b8899ae65b8da9884f7ed915c174bbfd1ed170ed42530d340b8e776046286e54dc1c4e1088bf927b805724dcd1f90a6bf5231d9bb1dffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeac50b18fecc7d66412cf43e4be64ba11f11afb564cbe0c54c11d356501a46a96399a3e136a09ed40d08e95597072c1b36b3026aa3cc038ff57adf1b51ca83b5a53feed0bcc4218e9ed136fe1d043a17a01b887f3dedae45079f930b1c3e688bb805fd6535d5d6855b621579ca7c50e25ba19a32749ae0af646761168030ad86991ede4f9ba524a2738723018a2b403cc4a09888c5746e2fbf8426072a2dc10193e6736f0b001068615d37db70ce94ad1ab2d8f1f38fe815492ee8b0ef44f6a685dc02792b208fd930e70762e2f4f350aa344eb81cf298db8fc1a8bf3bb757d3572df878c30e440a662e9fa8594cc4a48cf8be18d1bd8a1c14cb5a2506242af09139f477402cd76ad57b25aa04e2fd4801aa8bd96cc750ff354e1167bca910f91baafa0d614e9cb934a1c6e28cae999fafbbf630d8194bf04b5ca5bb1044eb9b4dc4d58451b908ac1616e03221d664aeb1f006ba41d203c40e66b7e72957917771d0053e518a59b944b0c6946d91a2f35d307669b25ed598849115466646ad8effffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff56b0a354a5ddad87edcc8ba1d9ae8233212def336b3489e22816192cf5dcf1e3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff267b4fae385eb8fc43772cbec1b2d1daaddce729dd5b140aa316f9daa1fc79a7fd7be56daf40fd0e8decf8922a9d49b9ae8c52c1b56f4e77ec59925bec7bf4d350da678f625427a5f75b297b3c623a15849d32c6d3eb6365b2564f2e5d56e1a2cda0b5500d9402b2949e99bceced9c7ba63ea5c4139c522ce2dc1ee70ab5219b35c7411ac9c67f1cfa9c07c2b6369c7a9b6c6860639a47ac035eb6754db6b4efe8722f6ca810c7027a6afd4def1466478df53d4e668f33f2904489519036e998ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000f2e8b37a4a0d1f29ca654622c97e348e053a179f60e06a76c16e125c1f74abc0c26d78ff726e20eaa4da8b956a1c212d05a32bba4ac7c1112a968794d973c934e52290a0889db81a63d441860facf98fc07b7e9b2ca22bdedaa323b5498283590000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff34950d83bd012cfb22cd724ec767927b9386419a457d7d0424fcb5e0daa375fcd73a585208d0669e0d16b11b1b7cffac57da0a3a191c0346d5a94a585774e55840851db0f98da935378fcc228ce051010ada4eb1433f232362d457ba320bc3e20000000000000000000000000000000000000000000000000000000000000000cc91db81e1920535c850aae359338830fd42302b4f191f29aca5d930ead5033168c6c684dba60a6a06d7220f6783b95bb9fe0f26aa66be3b5f208ebd84c45e626d32ef35b9f642b884add0aec94bdbf96fd7968206c6129d36eac5f7d374be1dcac37717c0c27108e905de623e34f52de4a7175dc5181b925def4071607bd23183090c84b4e4da988fae0baf4ba203e46b71ca2b24af4f59e95b6ec8570f32f52ef4c6c07b90fff10b0a4ea693eab839df468bb87f72b7bd65a0e7a50615dc8ef2c3fb4d3b9c910a446b6516b0e906f9f616b57d69736ce4ae47e6c6915ba1efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff46cc29fb6f7d834c0267c8899a8c1b4a6cbbbcd33d9c38c1687263bf07f316d4bf70df7087fde46432104e7913bab155c90610d66dcc1197c112975c1e5927e1e15f5208d54d256b40e5cfbf012fd497558ac0469847a007fa65b838dd33808e1b9b1d741a5357252b62ba80670566c1eccec889ea5d9fd32c74172acce071ef0000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff15ef2c3372406c499be7d0e65644e09b6e029728a592977f315239920821b0f0f1e430206113c543bad7153c5a56d7ca0f012e8e876ec0da5bd6bee29ad5b1347eb11772a7f746b9e35e8d07cea68101aee10f96ab5f4c2d5ad422b71761909b1aba1302237bcb9dcd30735b6fd82a744eba4d991b012fd3485a5de9c8cc0ebe3d8f8c731a1883815784f18c5ba4e5cfea792c808f9f501b6711802892ab6853000000000000000000000000000000000000000000000000000000000000000036d58d29a0158f8153ec879a0fe0cb81f425a48d0b0744aeafe3a040cda3f8033b8293a2164850949e5fe2c3deeb24bc31c862f656e7c6531c274e4569289c740c5279cde096ff3cf49ff5d6339e464b1e24e81edabca2a3266e2023c7ef6c5e53c844540d848b2d80f09b0d04aa09c68304eb06d77047ff5f50a2a6edfc2eaaffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7b204ba7599a69f75c8ab260a1edf459fcd9008d5ff6e4d1c49840a9f7a07b260c250a4ded99fd33bfdc2358129f20c470d6c7fad91ea44992b9d0428841159affffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6e85daf4195190cee1ebfb5142aea6dd1b809f592064efedda1632d34e33f97b1932eb367bbd3c9372b19bb6b01a0a1c6930150e96caff5260da0ec6454578fcffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff16d1b4e7f13037c101ac9b7df6b444617f7e1adc0094388706db112679f1a89d38106a50f0ac3fe765160e746d17635c27602d775f6ade301a98ce6a7057607a633ccb59db4050801fc5dc587f5eba67d4b6f0f3cb976e3b415448ab9bdc1c6694775add6151155dcb30f0525d903bdb36487b761d99c33204be64bdabfe3c139876066c8b5e15804ce1af7f18edf2aed001a51486fcbb14fb4700f2c49b5f77f1c0653cd6f5117d447cf4f5687cca54ffa608c086f099ef02183e3caa1a8e9d227b5f0782c4c49deb57b6a044bea14c998676c65a639977ad87205a41377b10a3586ea0015f6b94bccef95d835553584f90386d690f7bf93f0259a53fce5b40ebdf342b2d2fb9ca434101c3aeec66c26d1e66b1adaaaba525b3c442ec1f8463ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff2451e9acd6401162a339546fb1d5258b6f151912b6cf6a04b5cbaaea9004cecfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff29433fc701e2c212f372d288194c684790fdc8d4375fb3725c8d0af98597c3130e9ddf090a8b9eb3b44c03b6a6b792f1a8f3a58c7bcba6769351689f6d1e0a668a8096a9685c0dbd68db7fd1bd4292fd98e50e3ec6d68974e6cb41522c2a18f4e639b59d7e461b52964e1bda45faff26eddbc0784c7174ddab80bfca1d64b16af239a6619329ae08e8317f2ae2260c303c4a879f737dc045ad81149e7f52a1f0a2579a9579b3fe8d7f09922b00241e18b206fa8b5329ea2fbbc4393ab94fa6f20000000000000000000000000000000000000000000000000000000000000000cec9f4766b31b2fb342a11e1bfbf3a78c47adaed313c8a6b584247b4721b137b00000000000000000000000000000000000000000000000000000000000000004031707a31685c7531f28b315625442d1724c8be3bba4127226c20dd7db54144000000000000000000000000000000000000000000000000000000000000000017e3552e11a9fc90c927a3eb030d95bedee07569d7ff1416c79e7c18055f9044cd2da1df4a6ba60e649bff92446feef58aabc816686b4e029d249a24a01ef0bc00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000afb16f15f05ff61e6a3e6b7f7e860c6d5b009fa0147abb23c5dea73fb41fd36600000000000000000000000000000000000000000000000000000000000000006b283ee6b5861d766bed16ab14733c57e7b15a89d012df6f2181b8d8ea8b9937a1d128ab4fe4eb1d955c68ba97f4aa4651fd48c507baa889049d2a9616e8cf2f41836cfeeb8809adb7930e81be9d05bc84f9d6fd2782a3d4098c06ffbbdf9522e774318b808c918f758b02337851781bf34800a155c141d3aa345319b4c99931a6dc15b612a8557aeb5f7d03331c4acc673efb958b6ab86de2d975231ddd86191b1a56f4be7aec4da6866af634686eb5e52bd6ef6ff206c79ae0473857afcfa57e2dd64414dfa40cf4005ddad3c6539e1d0ffff7262c17b0f99a73e7ad01af74b379183f8e41a01690ea8373e6295ccbda6a4f538e31a3c7f723b5f0819ed817ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff4f7897f753c7fc5bb34244cc3cf1e377e3f29146dbca420b6d716e51f543d16c3c298ecfce740acfd9d7646beef674b46f6924e6a45e4d12b7f9f1b268cde6f8dd63007e2d74b780794f99265b18da71f28f6fccaf2451a7389348ee191e6a1395e2dae3aae5f6034dcf35c25320d608dc7cd82a5cb53ece684fe5045bd0f08fb0f6a947780298b62856d55574be899f1f43cf91f39ca1576c8b8e331120f260130bec921b029a938070e67cfadc2f7a92ffd1305c515d132d450c76af604bcf487a63d6bd98f3f87fd648a3998d430c49f45cd2dffbcc1af60e72388d1cfffc6b3f5fa517dd621607cd8baa1ac2a5aa3903dd9d4ffe10c7251637ce1c0457a58c5c4450cc10373503a44c8c7bc4547a050f70a74f3f4c08a8dfebbd8ab435d60000000000000000000000000000000000000000000000000000000000000000302f53b689ec1e6f8e9f1f1503f05ce6b93815a22c3d7e54f1536968a37b2cef321e54e561476911840771e023bdc61c880486317ba0d6dadef5e8c74a2797e7546b36141e1bc126593b919873fd910497b99da4f4087983e9e4656b2f7d97d64761cf185b0d5d12bbb6bf382cc06a5677e3d70f7cf8f3ae228c38a1176c26e7e06a0163c0d59f5cce62b3010aaeb56cc041fa57090ec1c779930f951ac17f7c64bd195dac883fb71dd0522a66f2c81b013490ce52941bbf97ac9f65ad71c4a2fb8c7dd763d8e8ad88fb712a12bd265f3decadfca8b1cf4c0f2a82b8b28458c543178f5e0129a4f08b43d1b6deea2bae719d996c4cb66ea3d2eb8a9e364283b1b81cf05647cc6b358cef7a6ea8881461b7204ab0c028e14b69461f039de0b206ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff45b88a0b8bda836b6007eb6b5a1160c5dd9e77ffe0133b139a3e0be4fc0b7f470000000000000000000000000000000000000000000000000000000000000000784ef05526c83df306d21598dc3cbc3ef5425c62da78b8f9d5866fdc74146d76",
    },
    {
        .comment = "spendpath/padlongcontrol",
        .result = CORE_SPEND_BAD_CONTROL_BLOCK,
        .tx = "02000000012acdcad39566e67c30791064a279004b5b64f554ae77c291c1b8f72399af89698d010000005c185be2010461cd000000000016001430b65114f9a3ee46f7a05b4a6b0c68bc15c2b1de10030000",
        .spent_outputs = "8d207801000000002251201f0c81245d0e724a3704d722b4b71552f3b3c57a1c7995a963596874400a9be6",
        .index = 0,
        .sig = "8e0915cc89f4a661783540875c58b39be9093d2ac22b1308e122d317972bd7c4cb282ca70cb33fc3eb010152175905f28e571c708955ed899e1e6fe02d78fe74",
        .script = "20bdaec9372483af222a7715c38cbfc7104f3a0e15302b4f368c1d83cf2a93ff29ac",
        .control_block = "c1bdaec9372483af222a7715c38cbfc7104f3a0e15302b4f368c1d83cf2a93ff296d3358bcce6fc16332bff95f1bf7c60b5321a5e3a801427212d92023d3c1db2a012284335ceaa7c4de3fb2d773e1e615fc7dcbbb9b7b25d8a9cdb782e333617700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e01cca6d14abebc7ddd15b93d8fb12f90d867e210ddbea445d4f97fe16943dc30000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff548d0701b17832285a9a03b9dafebe7c7f80d8699388d7e554bc572be74302bb4ad0286cac10f57b693d23a1514fb7214897ba93278226f0ff4113d3ef9f75674088ff22098f5fa6e12d0884da7af966e3365850adcefc9c795863b161328f0a11928c7377c26bbbc37150bd8844ba489a4225dfa5cfd097366a4e3e17602138000000000000000000000000000000000000000000000000000000000000000039e04886d26345568544417f6b6163e9a4f507c1755c5317af9c4d18921fcb01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffef2bcd90031d3b5f3e8ef434ee16d4325c1aee916fc3e02fee8326a7d5fc5d58448a18bafe5b9a3fe5e4046c96911d74366ef6c432e1ffb229f630a372bab279d18fad4ce6cca0f5f6d5062e008330292723b67c5f429f77768c8d6c6b51d421f2ef390b1cfc59db9b1710e3c2b29721faf6dd772bcce12c990b06fcbfd5e19aaf09194722656892cb6506fd0a4eb0705813840f653b617cfce88805df09fe33c6e6d481d624f404df44fea9f8f08f5a357f2bec2efeed7c1fa0d157cc0c4345456cb21aa2f2b1a42fc4ba2c1a3124388bb9d2e0eb0f9f357b921f6d090f4bf40000000000000000000000000000000000000000000000000000000000000000c34b6ba5b68b19f4d57aac8547afcfa42a45bf70264a7503e7caeca437b4f8b3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff8a0b5e3de29be8c765c9758eb0b83d4e81b8013fbdcfd251248443c118e9bb04b9974a86f7b7559c4c02a1b8ffaae15e8e0fc8bce5ffad3f9a2c7e75a37448fe3bd3edf94ec394ba3fb1aff1f29b033f9adaa26245dea6d290e59ee950175234bd6cebf6374f9292ad9623effb83109c2e48dcb4b2c15eb00b130397b055d93c8a6b604fdf2ef01a016be97938395a0222d00cf7bd08a616ff0f44f9ad961abe084023be419e9724cb5b679146186b399145d836c167690cfb57acad2b2a48469660552128d134feec97239b53185c0b13c1749d82f6f00aaaed71bc38770fca2e73b5d5eb793f306747901acf16afe35f0ef936df455c6fd62e86ed7a7e8158ed9c0ad76a07e66fb8f82c676b127713d42b4f3a06c26672bdafc42f3c3b2e4f4d838f0dcc5ba48b2dd78960e48ad5cef2a9047d9fdc725ba63e55c32a175540af1df0725d12895e979e7f7a989255736fd2ba2fa647cd864b359c167cd3d2fef7f70879180bcb3855bb8ac62e8cf05f4b14c9217fdb8459493c37c0e8d20b2eed8f9e1543fbb1e17e5c5726314922a0b955168b727601b324d2af76994b5a24ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01f469897f06c0beba0798b627c66897848b52e4f71961dc348b8c3fdca6d06814b4579250d95f918f371304e68228841763e378c35a0b5fface94a6cd91c1f09bc8e400957ca3e5e465bba6054892c401986c9fe350b75b60446f7e823b5e135fbec4d7d042c8d0764df1d9c419c63b6e15dc2e6c8070e797000a840110946b655620aed89286f3e4cab16ce825947243c8ed420d3d644469c71490e4d6ed47dccdc03c9b9d2ad37a01f91a3218be9830352491fe84af31e2c7543d77201cceffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffee47fa9af0619d5296023c173cb59b64f47cfe4f49e719468a0fdcf273cd85bcc4690338bf4c14b12d743997f7c35a2eaaf95a553b4d0516f158f31d7adb0cdff4a10b13c2c2f6ecab083a0edec8f276eaff3cebf6480b1a8e7acb32fb70dcf88acc4e09493ce9827973578d10ac5ff0637d770e4e0bee70a06b84da735b472df4db42dd368fc122b6dec9a207347d2bd9720b40aeb1abbf76cbc32625a4e153ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7e4d371467ede3a806e83d1ed9ac3ef4bf957de030db436da74e85fd47da660da07eb2535523f431144c6f3d63c5c6cacfb1a34d066129527d6ad38ca752941a7a880bff272475b76dc98f4bbcb37af2058dd8d8b5391a00245db6f8e20202a3a67e736eede5ab825539820b5ab6253a86a9ccd0c0ac864cea18d57aebd0594067c5c782301d95101129bbb29aa2165c4759998c5bb84007aebd9df53b73e5534483ac1638d3850b0b69be551fb3c077e243334582b81094c7e49e12b034cda2c3653b97eb9a4483cec6cdcb0a6667c9187b90bd7a17c46818926f49e912cfb1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000af22cc5d8f9d54bde7969ab1363ebe8d8f39cf8c662b875a0690c37df90a6f60c999f83fcd37e32eb685a78d943a48492a04b18d0b78ba1e14aa4d68692fc3df0000000000000000000000000000000000000000000000000000000000000000f41d592f3421710cf2d469c375656da29db1e31c0d66e2a071608d261a9a46400951669f0719c2284cb27a06b3f7a3d2531af977f12a1256002294f6bdd1ba0ebf1da016e9f013b941eede6a59579671ed3616cc3cbccc929c9a8767773bda27ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7d761b59b1a2c562cf393d6ef65d5caf5c20b949257568cec103f29ef78d943e86338f203e187e8bf288c47c622579c69f63e0a77117549f6db75e7d8e0c41617260f56a1eb518c3662de2a6fa775ccdd0c2b553193d0bb86a5fcde7a9e5c2f66b4582d215d00dcdab63d727fc97ec654c0586d595507f77e448337572ee60c4b23b283135f62ff5188a48c9a29ae85fd5ba3065bbc5f876b20e3e0881c6ca484fae7cdfcbd335900c9fd6ec82822f424f1c144637555fe4e125f22b2f9e326ef19ebaa8e8e28b08c4bcc9bf1d1fe0614ce404c2359f9a8f3ed7d22e5753c97dffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff000000000000000000000000000000000000000000000000000000000000000065e08bcf6f5046a7847064b1d4ae565449d248e8f9a7ea33805a62400b906a21e0cf75bc37207db68f5f8fb45a644481c1bc3cfcffe48ba24c73c77688064d06efdab426f07fe77f553f38cae1d89d7884cae4918bf9e37bab42bdf13adffb81ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff78b769f888f740d8a5d6f0eb5cffa032cb52010d6a22a218df753a15cd6b13c94d4e1e69084dffbb4e65653b4c4ac587e37db72a231c350f73537e0ee3d4ac9fc6e680dcffc35021f3b2c592966032ed911c0381835b6b9d455e088d3eabac01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd566feb2178025416fc4645b29ae47da390acefce4eac86bac7271361f6eb4cea0d7d1c9301bff335b9c859a2c57072d18f6ecfe73d54364fde98a531088c083000000000000000000000000000000000000000000000000000000000000000038064c073044f7cbd49d5156e801de51d1532b4449710a45259f267eab22627eecd168921a12b22ca9d2fcb930fd8d0ddcc418ea358f37102c9614669b9400960000000000000000000000000000000000000000000000000000000000000000a955635a64e646b716990113ea98eec4b8bad27a9ec9ccf5ea8a9f7c35c7aef40000000000000000000000000000000000000000000000000000000000000000514171db77daa134c36d26adf88f57f3db3d7fb29a32dc57e98d1e4ef077d7c72d4601ee9a684bf61581d923e2c28972dfd6cce7e9a624d892208ac0ac3b3e39e8183ef0d681e958738d3bcc0dd507dc05e3f2eb9830c6d5c2c10814d870cf56ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff43f3d40b46d15ab09c54a1395604f9cb5ef8069b4fd817e84b5a9f1374cd1ff10000000000000000000000000000000000000000000000000000000000000000f57c7d7e5c48e83799b8e2248bd9c630f541b11c8313500811dbc8e58917b527e9d545404b9bd49040fec34644cc1b023d91e866504445e9404639379996a8711836b7d9fefad610ab283b516948d1d1af6b84e7e1ba768c7f7a11c9cfd4211dfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa9c71517b098b78d516f543cad6a6aad35a2b7895963c64e41b522e9b836714b7611b1a59d4f3caa24551fc7a6de681442f0de0c495fbd5f6aaf21b3baba1f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff4948a10af95e01b20c245e2158dca6cc9a325422f63323dc1ad3c5c02433b6ee1c9561faa9f44cffb24db4723aeeef1d9a0485e59e5d59d62aa44b8da63371e0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff09ef2ba9383a65976810990e73a1e865cfd5c89067c3fd73fa08165f0ae66ea0f5a0dc7940dbb3aa3fd84d5d05c7bb144a68e550882950e451acb2bf665d320faf9dba594fa6c171c9122301ff0c6f0fa4217090234a131608f9880025ca127465ce9e419a52c91f43429c7867538e1a1810866a4819879929334ddb4e3a79d4666b0fd508e4b484b61108e579754beda7cda2207a596bc5d301da59a237aba79552a25ad6d539ab1bb7e85510608b69418f969dd8b37045c110e3b21e465c3da5dd557c8bb3822bae8b8ec621b8e38d8cfe75b5a74efe3258ae4ed11655561ceb3110b997c82d12da2cab25515ccf165a1e498fa2cb3084f2f5f05640343d49ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff006b36509d59c767c9b2611db5f82e64d7cdc0011bb440ff8957f1ffa34fe655749685e7b4be5c74a4d60655da84cec011e80447970eff4b530869b280aac5c466008a802d3e29f1592bd9e0c1ed6e42ed1e54bf648b82757e2998167da9626128",
    },
    {
        .comment = "spendpath/padshortcontrol",
        .result = CORE_SPEND_BAD_CONTROL_BLOCK,
        .tx = "0100000001421be753be706646e9576f46811d76ae273474ffdcafdb1759930380873bd222c100000000e2aee4f70141e9130000000000160014a321411a585947a215b13535bd4e50605722cbd9c07d8945",
        .spent_outputs = "257f86010000000022512044ebf2cbf4a1cd8c74bb7b5ee6adb118c0a6add945388fded74bc4647d6424d2",
        .index = 0,
        .sig = "34ded7289fc00182235249dc5dd344d1d70bc440c5c285f785e3ef26784e20762a55be4efa62c3118678aee172f6126217d0ef55d3247fb2b29338d9c123edf6",
        .script = "208dac1ce5361e11b1d9a891002ff5d4fbcaabf3e0d7fe8da31d725df16db3d4e9ac",
        .control_block = "c0f77934fe98f1bb668a3b14e18e363e8fea085c74b7d8ae0e15dfc112b144f010aa6e4926e9017943d5b893a072",
    },
    {
        .comment = "tapscript/oldpk/checksig",
        .result = CORE_SPEND_BAD_SIGNATURE,
        .tx = "c5e0968a01292da931932e2d64f930b38b967e86510dc9983ca1d1e49e958148a7742953e5a901000000ed75ece40162778200000000001600142d8ffb27b9971db49378ad1b76ebd4f4e08fde9d5269045d",
        .spent_outputs = "a65c4f01000000002251209d4a9d8bdc7304bf1327b684ecbd6e501d570c9026e32d42abe4b9773dec28e9",
        .index = 0,
        .sig = "6aeba09743d1b75043f84738943348397504b051f5a035315cc18927d86029d35cbf6b48bfd57a42b341dfb18a3fef6a566b54281040bf4869bc3c748f3df89f",
        .script = "209e85e6239d4eb34fb451fdbd2b8e069721e5a41773f9c21f6d2f3f0b6932cc01ac",
        .control_block = "c02946a358837d26e38bf9a3caab348301bee02f99b28bfa3961e74861516b9aa2833f43f7e9d30f020d5c1ee957f6e51d24fd0d2a90805956c9aaece2efdf4b10f01324f48cd2cf6545390f0832a73e2f37529f0883abc39052d2f54de9a51a89886cf51d4fa2e376b514dbe78eae7e3235db64bc98f9a8d550a79bc6958002fed9351cfa40c84504e8a2ad7cbe282d28c7b9e78762c9af551979651d488236b229e599c26dfb04e787038ba7178eb3374c83ae439ee4b4e272f200ad87094ea8a1ad693d7aa5142e78be2bb4c0f421dd7b2ca981c53a4124434fd203af515c1e08bdfe37623c4d672e42459a845398ceba564cea9cdc167e5a78874da2f76f5393fd3093813609e9521ac1daa635d9f00740cbb5c3773a20ee64adc7dbf147c3c40ebbe34572891832ffcf7099ca271e9693beac5b80c259d0536d78725ebe8d998c5c6778991c49f6b6a7411db8a44d276a7af28ec98af6ce6b2865e440681cfb0f5c2c4958cf30a57b1a35198126aed81000f741faf12eb0a268418f146568f0f344fc290252d40df8bd6a19a3f4205ba91657aeb2e08f5262905ec28b81b0773898ebde1c4d91d3d81ee5d30454e3fea8d789ab7ea782cafb3bd4f70dbc6dc6eafc972d0aefddb5531f73f462cd61d10c86ae2aa310820f6048251a43f2d4cb279e743ee2e46c77194afed518d16702d8e3a9d5d5075fa833abf9728dde15fce81603b64f8df3811aca4de2054774147fa321a88171a3b2e83c74fb17f9b6",
    },
};

#endif // __LIBBTC_TEST_TAPROOT_VECTORS_H__
