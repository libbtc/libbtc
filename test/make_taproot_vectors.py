#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Writes the official test vectors for Taproot as C tables.

Usage: test/make_taproot_vectors.py [--all] [output file]

The default output file is test/taproot_vectors.h. The vectors are downloaded
from fixed commits and compared with the SHA256 hashes below:

  BIP340  Schnorr signatures
  BIP341  output keys, script trees, signature hashes and a signed transaction
  BIP86   addresses of an HD wallet
  BIP386, BIP387 and Core's descriptor_tests.cpp
          output keys for keys and script trees, written as descriptors
  Core    valid and invalid addresses and private keys (key_io_*.json)
  Core    spends from script_assets_test.json, with the key and with scripts
  Core    transactions of the main network from test_kernel.cpp
  BIP371, BIP373
          signatures, script trees and keys in PSBTs

libbtc can't read PSBTs, so they are split into keys, leaves and signatures here. So
are the descriptors, because these vectors test the functions for script trees
(descriptor.h has its own vectors, see make_descriptor_vectors.py). Descriptors with
MuSig2 keys or with other scripts than in descriptor_leaf() are left out.

Spends with a script would need a script interpreter. Instead, this program looks for
the key and the position of OP_CODESEPARATOR that make a signature valid. That can't
happen by accident, so each result is right, and libbtc has to get the same one.

script_assets_test.json has more than 2,000 cases, many of them similar and some of
them large. The table has the smallest one of each kind and hash type. --all writes all
of them, for a build with -DTAPROOT_VECTORS=<output file>, as in CI.
"""

import csv, functools, hashlib, io, json, os, re, struct, sys, urllib.request

BIPS = "https://raw.githubusercontent.com/bitcoin/bips/"
CORE = "https://raw.githubusercontent.com/bitcoin/bitcoin/f0de87f040621468b956f01f526a43a010310501/src/test/"  # 32.1
QA_ASSETS = "https://raw.githubusercontent.com/bitcoin-core/qa-assets/"
SOURCES = {
    "bip340": (BIPS + "200f9b26fe0a2f235a2af8b30c4be9f12f6bc9cb/bip-0340/test-vectors.csv",
               "34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d"),
    "bip341": (BIPS + "e35a46ecf3031c21dc7f7fdb694986789a3a8144/bip-0341/wallet-test-vectors.json",
               "403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f"),
    "bip86": (BIPS + "e35a46ecf3031c21dc7f7fdb694986789a3a8144/bip-0086.mediawiki",
              "6c320915809261f2af90508b2268e25a5a663b582de458735e701eaf99caef0a"),
    "bip386": (BIPS + "0920e60638546bbb982dd5f2b7ad21a9f4617ea6/bip-0386.mediawiki",
               "770121b4b33a50bfadfebcd94931dd0ad04159b9fbc1d3b3c3ae17fc0cc16de8"),
    "bip387": (BIPS + "0920e60638546bbb982dd5f2b7ad21a9f4617ea6/bip-0387.mediawiki",
               "92a1a95be774be27f3f373e15dcd8bf291f542cd62535dd1ccbd95bd1022464e"),
    "descriptors": (CORE + "descriptor_tests.cpp",
                    "e3647b0208657c0345112d160570b1d4f1e93c67dc431db615fe824a2cd7b5c9"),
    "key_io_valid": (CORE + "data/key_io_valid.json",
                     "90bd1d35d12763e0d00c5400b2c9fe551e532a821e1e466c20cad3aced70a7fe"),
    "key_io_invalid": (CORE + "data/key_io_invalid.json",
                       "c3ca74ddad7c01faaca7c26063537feb73ff2be03eb7fc83a42a655d2979261d"),
    "kernel": (CORE + "kernel/test_kernel.cpp",
               "ab1666057930228b8555bd28a15300dd833cf6e680d4ba5654b9d71bd6209b45"),
    "bip371": (BIPS + "0920e60638546bbb982dd5f2b7ad21a9f4617ea6/bip-0371.mediawiki",
               "c2e8143a3c9aee0ee38d863cf40947ddf8ee67b4f40a748fb6925ccc5ad4b791"),
    "bip373": (BIPS + "0920e60638546bbb982dd5f2b7ad21a9f4617ea6/bip-0373.mediawiki",
               "7977ad95063d2115ed89037c48fb2572576932210017af483e6e4d49a381fd52"),
    "core": (QA_ASSETS + "b33d85102d169b54d966ea315ad81a636680aefa/unit_test_data/script_assets_test.json",
             "cd789a58ec45916e1721cdd14e82ca4c93100959f1cef4e229b22e3bf539f095"),
}

HEADER = """\
/* Written by test/make_taproot_vectors.py, don't edit.

   Official test vectors for Taproot. Everything is hexadecimal in the byte order
   of the source, apart from addresses, extended keys and comments. "" stands for
   "none". Spent outputs are serialized like in a transaction (amount, length of
   the script, script), one after the other. Sources:

%s */

#ifndef __LIBBTC_TEST_TAPROOT_VECTORS_H__
#define __LIBBTC_TEST_TAPROOT_VECTORS_H__

#include <stdint.h>

#define TAPROOT_MAX_LEAVES 4
#define TAPROOT_MAX_KEYS 3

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
    const char* xprv;
    const char* xpub;
    const char* internal_key;
    const char* output_key;
    const char* script;
    const char* address;
};

/* A key is hexadecimal (x-only or compressed), in WIF, or an extended key. That can
   be followed by a path, and a "*" in it stands for the index of the output script. */
struct descriptor_leaf {
    int depth;
    const char* type; /* pk, l:pk, pkh, multi_a or sortedmulti_a */
    int threshold;    /* only for multi_a and sortedmulti_a */
    const char* keys[TAPROOT_MAX_KEYS + 1]; /* NULL after the last one */
};

struct descriptor {
    const char* source;
    int raw; /* 1: rawtr(), the key is the output key */
    const char* key;
    int leaf_count;
    struct descriptor_leaf leaves[TAPROOT_MAX_LEAVES];
    const char* scripts[3]; /* one, or the first three */
};

struct key_io {
    const char* str;
    const char* payload; /* the output script or the private key */
    const char* chain;   /* main, test, testnet4, signet or regtest */
    int is_privkey;
    int is_compressed;   /* only for private keys */
    int any_case;        /* also valid with upper and lower case swapped */
};

struct taproot_signature {
    const char* key;      /* x-only, the output key for the key path */
    uint32_t codesep_pos; /* 0xffffffff without OP_CODESEPARATOR */
    const char* sig;      /* with the hash type, can have a wrong length */
    int valid;
};

/* an input that spends a P2TR output */
struct taproot_spend {
    const char* comment; /* the source and the name of the case */
    int valid;           /* 0: an invalid spend. The reason can also be in the script */
    const char* tx;
    const char* spent_outputs;
    int index;
    const char* script;  /* "" for the key path */
    const char* control_block;
    int commitment;      /* 1 if the control block and the script belong to the output */
    int signature_count; /* 0 with an annex, which libbtc doesn't support, and if no signature is checked */
    const struct taproot_signature* signatures;
};

/* an input that spends another output, which only looks similar to P2TR in many cases */
struct other_spend {
    const char* comment;
    const char* tx;
    const char* spent_outputs;
    int index;
};

/* the internal key and the scripts of a P2TR output in a PSBT */
struct psbt_key {
    const char* comment;
    const char* internal_key;
    const char* merkle_root; /* "" if there are no scripts, or if only the leaves are known */
    const char* script;
    int leaf_count;
    struct bip341_leaf leaves[TAPROOT_MAX_LEAVES]; /* without hash and control block */
};
"""


def sha256(data):
    return hashlib.sha256(data).digest()


def tagged_hash(tag, data):
    return sha256(sha256(tag.encode()) * 2 + data)


# secp256k1 and BIP340. A point has Jacobian coordinates (X, Y, Z), it stands for
# (X / Z^2, Y / Z^3), and Z is 0 for infinity. That avoids a slow division in each step.
P = 2**256 - 2**32 - 977
N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
INFINITY = (1, 1, 0)


def point_double(a):
    x, y, z = a
    s, m = 4 * x * y * y % P, 3 * x * x % P
    x2 = (m * m - 2 * s) % P
    return x2, (m * (s - x2) - 8 * y**4) % P, 2 * y * z % P


def point_add(a, b):
    if not a[2] or not b[2]:
        return b if not a[2] else a
    u1, u2 = a[0] * b[2]**2 % P, b[0] * a[2]**2 % P
    s1, s2 = a[1] * b[2]**3 % P, b[1] * a[2]**3 % P
    if u1 == u2:
        return point_double(a) if s1 == s2 else INFINITY
    h, r = u2 - u1, s2 - s1
    v, h3 = u1 * h * h % P, h**3 % P
    x = (r * r - h3 - 2 * v) % P
    return x, (r * (v - x) - s1 * h3) % P, h * a[2] * b[2] % P


def multiply(s, e, point):
    """returns x and y of s * G + e * point, or None for infinity"""
    table, result = (None, GENERATOR, point, point_add(GENERATOR, point)), INFINITY
    for bit in range(255, -1, -1):
        result = point_double(result)
        choice = (s >> bit & 1) + 2 * (e >> bit & 1)
        if choice:
            result = point_add(result, table[choice])
    if not result[2]:
        return None
    inverse = pow(result[2], -1, P)
    return result[0] * inverse**2 % P, result[1] * inverse**3 % P


def lift_x(key):
    """the point with even y, None if the key is invalid"""
    x = int.from_bytes(key, "big")
    y = pow(x**3 + 7, (P + 1) // 4, P)
    if x >= P or (y * y - x**3 - 7) % P:
        return None
    return x, P - y if y & 1 else y, 1


GENERATOR = lift_x(bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))


@functools.lru_cache(maxsize=None)
def schnorr_verify(key, msg, sig):
    point, r, s = lift_x(key), int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not point or r >= P or s >= N:
        return False
    challenge = int.from_bytes(tagged_hash("BIP0340/challenge", sig[:32] + key + msg), "big") % N
    result = multiply(s, N - challenge, point)
    return result is not None and result[0] == r and result[1] % 2 == 0


def tweak_key(internal_key, merkle_root):
    """returns the output key and its parity, None if the key is invalid"""
    point = lift_x(internal_key)
    if not point:
        return None
    tweak = int.from_bytes(tagged_hash("TapTweak", internal_key + merkle_root), "big")
    x, y = multiply(tweak, 1, point)
    return x.to_bytes(32, "big"), y & 1


def download(name):
    url, expected = SOURCES[name]
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read()
    if sha256(data).hex() != expected:
        sys.exit("wrong SHA256 of " + url)
    return data.decode()


class Signatures(list):
    """a list that isn't part of the struct, which only has a pointer to it"""


def c_value(value):
    """a C literal: numbers and names of constants as they are, strings in quotes, structs in braces"""
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, Signatures):
        return "(const struct taproot_signature[]){%s}" % ", ".join(map(c_value, value)) if value else "NULL"
    if isinstance(value, dict):
        return "{" + ", ".join(".%s = %s" % (k, c_value(v)) for k, v in value.items()) + "}"
    return "{" + ", ".join(c_value(v) for v in value) + "}"


def c_struct(fields, indent):
    return "".join("%s.%s = %s,\n" % (indent, k, c_value(v)) for k, v in fields.items())


def c_table(struct, name, rows):
    return "\nstatic const struct %s %s[] = {\n%s};\n" % (
        struct, name, "".join("    {\n" + c_struct(row, " " * 8) + "    },\n" for row in rows))


def bip340(text):
    return [{
        "private_key": row["secret key"].lower(),
        "xonly": row["public key"].lower(),
        "aux_rand": row["aux_rand"].lower(),
        "msg": row["message"].lower(),
        "sig": row["signature"].lower(),
        "valid": ["FALSE", "TRUE"].index(row["verification result"]),
        "comment": row["comment"],
    } for row in csv.DictReader(io.StringIO(text))]


def compact_size(n):
    if n < 253:
        return bytes([n])
    return struct.pack("<BH", 253, n) if n < 0x10000 else struct.pack("<BI", 254, n)


def tapleaf_hash(version, script):
    return tagged_hash("TapLeaf", bytes([version]) + compact_size(len(script)) + script)


def flatten(tree, depth=0):
    """the leaves of a script tree with their depths, and the hash of the tree"""
    if tree is None:
        return [], b""
    if isinstance(tree, dict):
        script = bytes.fromhex(tree["script"])
        leaf = tapleaf_hash(tree["leafVersion"], script)
        return [(tree["id"], depth, tree["leafVersion"], tree["script"], leaf)], leaf
    (left, left_hash), (right, right_hash) = (flatten(branch, depth + 1) for branch in tree)
    return left + right, tagged_hash("TapBranch", b"".join(sorted([left_hash, right_hash])))


def bip341_outputs(vectors):
    rows = []
    for v in vectors["scriptPubKey"]:
        steps, expected = v["intermediary"], v["expected"]
        leaves, root = flatten(v["given"]["scriptTree"])
        # makes sure that the leaves have the same order as the lists in the file
        assert [leaf[0] for leaf in leaves] == list(range(len(leaves)))
        assert [leaf[4].hex() for leaf in leaves] == steps.get("leafHashes", [])
        assert root.hex() == (steps["merkleRoot"] or "")
        rows.append({
            "internal_key": v["given"]["internalPubkey"],
            "merkle_root": root.hex(),
            "tweak": steps["tweak"],
            "output_key": steps["tweakedPubkey"],
            "script": expected["scriptPubKey"],
            "address": expected["bip350Address"],
            "leaf_count": len(leaves),
        })
        if leaves:
            blocks = expected["scriptPathControlBlocks"]
            assert len(blocks) == len(leaves)
            rows[-1]["leaves"] = [{
                "depth": depth, "version": version, "script": script, "leaf_hash": leaf.hex(), "control_block": block,
            } for (_, depth, version, script, leaf), block in zip(leaves, blocks)]
    return rows


def bip341_transaction(v):
    steps = v["intermediary"]
    outputs = b""
    for spent in v["given"]["utxosSpent"]:
        script = bytes.fromhex(spent["scriptPubKey"])
        outputs += spent["amountSats"].to_bytes(8, "little") + compact_size(len(script)) + script
    return {
        "unsigned_tx": v["given"]["rawUnsignedTx"],
        "spent_outputs": outputs.hex(),
        "hash_prevouts": steps["hashPrevouts"],
        "hash_amounts": steps["hashAmounts"],
        "hash_script_pubkeys": steps["hashScriptPubkeys"],
        "hash_sequences": steps["hashSequences"],
        "hash_outputs": steps["hashOutputs"],
        "signed_tx": v["auxiliary"]["fullySignedTx"],
    }


def bip341_inputs(v):
    rows = []
    for spend in v["inputSpending"]:
        given, steps = spend["given"], spend["intermediary"]
        assert len(spend["expected"]["witness"]) == 1
        rows.append({
            "index": given["txinIndex"],
            "private_key": given["internalPrivkey"],
            "merkle_root": given["merkleRoot"] or "",
            "hashtype": given["hashType"],
            "internal_key": steps["internalPubkey"],
            "tweak": steps["tweak"],
            "tweaked_private_key": steps["tweakedPrivkey"],
            "sigmsg": steps["sigMsg"],
            "sighash": steps["sigHash"],
            "witness": spend["expected"]["witness"][0],
        })
    return rows


def bip86(text):
    """returns the private and public keys of the root and the account, and the addresses"""
    text = text[text.index("==Test vectors=="):]
    keys = re.search(r"^rootpriv = (\w+)$\s*^rootpub  = (\w+)$.*?^xprv = (\w+)$\s*^xpub = (\w+)$", text, re.M | re.S).groups()
    rows = []
    for section in re.split(r"^// ", text, flags=re.M)[2:]:
        values = dict(re.findall(r"^(\w+) += (\w+)$", section, re.M))
        rows.append({
            "path": re.search(r" = (m/[0-9'/]+)$", section, re.M).group(1),
            "xprv": values["xprv"],
            "xpub": values["xpub"],
            "internal_key": values["internal_key"],
            "output_key": values["output_key"],
            "script": values["scriptPubKey"],
            "address": values["address"],
        })
    assert len(rows) == 3
    return keys, rows


def split_args(text):
    """splits at the commas that are not inside of brackets"""
    args, depth = [""], 0
    for char in text:
        depth += (char in "({") - (char in ")}")
        if char == "," and depth == 0:
            args.append("")
        else:
            args[-1] += char
    return args


def descriptor_leaf(depth, text):
    """returns None for a script that isn't supported"""
    match = re.fullmatch(r"(pk|l:pk|pkh|multi_a|sortedmulti_a)\(([^()]*)\)", text)
    if not match:
        return None
    kind, keys = match.group(1), match.group(2).split(",")
    threshold = int(keys.pop(0)) if kind.endswith("multi_a") else 0
    # [fingerprint/path] only says where a key comes from
    return {"depth": depth, "type": kind, "threshold": threshold, "keys": [re.sub(r"^\[.*\]", "", key) for key in keys]}


def descriptor_leaves(text, depth=0):
    if not text.startswith("{"):
        return [descriptor_leaf(depth, text)]
    left, right = split_args(text[1:-1])
    return descriptor_leaves(left, depth + 1) + descriptor_leaves(right, depth + 1)


def descriptor(source, text, scripts):
    """returns None for a descriptor that isn't supported"""
    raw, key, tree = re.fullmatch(r"(raw)?tr\((musig\(.*?\)[^,]*|[^,]*?)(?:,(.*))?\)(?:#\w{8})?", text).groups()
    leaves = descriptor_leaves(tree) if tree else []
    if "musig(" in text or None in leaves:
        return None
    if key.startswith("xpub") and "'" in key:
        return None  # a hardened path needs the private key
    assert len(scripts) == (3 if "*" in text else 1)
    row = {"source": source, "raw": int(bool(raw)), "key": key, "leaf_count": len(leaves)}
    if leaves:
        row["leaves"] = leaves
    row["scripts"] = scripts
    return row


SCRIPT = r"5120[0-9a-f]{64}"


def bip_descriptors(source, text):
    """the valid descriptors: a list item for each one, followed by its scripts"""
    text = text[text.index("==Test Vectors=="):]
    text = text[:re.search("^Invalid descriptors", text, re.M | re.I).start()]
    rows = []
    for item in re.split(r"^\* ", text, flags=re.M)[1:]:
        first, *scripts = re.findall("<tt>(.*?)</tt>", item)
        if scripts:  # BIP386 has a pkh() leaf without a script, Core has the script
            rows.append(descriptor(source, first, scripts))
    return rows


def core_descriptors(text):
    """the private and the public form of the descriptors in Check() and CheckMultipath()"""
    rows = []
    for call in re.split(r"^    (?=\w+\()", text, flags=re.M):
        name = call[:call.index("(")] if "(" in call else ""
        strings = re.findall(r'"([^"\n]*)"', call)
        found = [s for s in strings if re.match(r"(raw)?tr\(", s)]
        scripts = [s for s in strings if re.fullmatch(SCRIPT, s)]
        if name not in ("Check", "CheckMultipath") or not found or not scripts:
            continue
        if name == "Check":
            pairs = [(text, scripts) for text in found[:2]]
        else:
            # the lists of private, public and normalized descriptors, then the scripts of each
            found = [s for s in found if "<" not in s]
            count = len(found) // 3
            each = len(scripts) // count
            assert len(found) == 3 * count and len(scripts) == each * count
            pairs = [(found[i], scripts[i % count * each:][:each]) for i in range(2 * count)]
        rows += [descriptor("Core", text, expected) for text, expected in pairs]
    return rows


def descriptors(bip386, bip387, core):
    rows = bip_descriptors("BIP386", bip386) + bip_descriptors("BIP387", bip387)
    assert len(rows) == 11 and None not in rows
    seen = [{**row, "source": ""} for row in rows]
    for row in core_descriptors(core):
        if row and {**row, "source": ""} not in seen:
            rows.append(row)
            seen.append({**row, "source": ""})
    return rows


def key_io_valid(cases):
    return [{
        "str": string,
        "payload": payload,
        "chain": info["chain"],
        "is_privkey": int(info["isPrivkey"]),
        "is_compressed": int(info.get("isCompressed", False)),
        "any_case": int(info.get("tryCaseFlip", False)),
    } for string, payload, info in cases]


class Reader:
    """reads the binary formats of transactions and PSBTs"""
    def __init__(self, data):
        self.data, self.pos = data, 0

    def bytes(self, size):
        self.pos += size
        assert self.pos <= len(self.data)
        return self.data[self.pos - size:self.pos]

    def size(self):
        first = self.bytes(1)[0]
        return first if first < 253 else int.from_bytes(self.bytes({253: 2, 254: 4, 255: 8}[first]), "little")

    def string(self):
        return self.bytes(self.size())


class Transaction:
    """the parts of a transaction as they are in the signature hash"""
    def __init__(self, data):
        reader = Reader(data)
        self.version = reader.bytes(4)
        if data[4:6] == b"\0\x01":
            reader.bytes(2)  # has a witness
        self.outpoints, self.sequences, self.outputs = [], [], []
        for _ in range(reader.size()):
            self.outpoints.append(reader.bytes(36))
            reader.string()
            self.sequences.append(reader.bytes(4))
        for _ in range(reader.size()):
            start = reader.pos
            reader.bytes(8)
            reader.string()
            self.outputs.append(data[start:reader.pos])
        self.witnesses = []
        if data[4:6] == b"\0\x01":
            self.witnesses = [[reader.string() for _ in range(reader.size())] for _ in self.outpoints]
        self.locktime = reader.bytes(4)
        assert reader.pos == len(data)


def signature_hash(tx, spent, index, hashtype, leaf_hash, codesep_pos):
    """BIP341, and BIP342 if there is a leaf hash. Returns None if there is no valid hash."""
    kind, anyone = hashtype & 3, hashtype & 0x80
    if hashtype & ~0x83 or hashtype == 0x80 or (kind == 3 and index >= len(tx.outputs)):
        return None
    msg = bytes([0, hashtype]) + tx.version + tx.locktime
    if not anyone:
        msg += sha256(b"".join(tx.outpoints)) + sha256(b"".join(out[:8] for out in spent))
        msg += sha256(b"".join(out[8:] for out in spent)) + sha256(b"".join(tx.sequences))
    if kind < 2:
        msg += sha256(b"".join(tx.outputs))
    msg += bytes([2 if leaf_hash else 0])
    if anyone:
        msg += tx.outpoints[index] + spent[index] + tx.sequences[index]
    else:
        msg += struct.pack("<I", index)
    if kind == 3:
        msg += sha256(tx.outputs[index])
    if leaf_hash:
        msg += leaf_hash + b"\0" + struct.pack("<I", codesep_pos)
    return tagged_hash("TapSighash", msg)


def script_keys(script):
    """all pushes with the size of a key, and the possible positions of the last OP_CODESEPARATOR"""
    keys, positions, reader, count = [], [NO_CODESEPARATOR], Reader(script), 0
    try:
        while reader.pos < len(script):
            opcode = reader.bytes(1)[0]
            if opcode <= 78:
                size = opcode if opcode < 76 else int.from_bytes(reader.bytes(1 << (opcode - 76)), "little")
                data = reader.bytes(size)
                if size == 32 and data not in keys:
                    keys.append(data)
            if opcode == 0xab:
                positions.append(count)
            count += 1
    except AssertionError:
        pass  # an incomplete push at the end
    return keys, positions


NO_CODESEPARATOR = 0xffffffff


def is_p2tr(output):
    return len(output) == 8 + 1 + 34 and output[8:11] == b"\x22\x51\x20"


def commits_to(output_key, control, script):
    if len(control) < 33 or len(control) > 33 + 32 * 128 or (len(control) - 33) % 32:
        return False
    node = tapleaf_hash(control[0] & 0xfe, script)
    for pos in range(33, len(control), 32):
        node = tagged_hash("TapBranch", b"".join(sorted([node, control[pos:pos + 32]])))
    return tweak_key(control[1:33], node) == (output_key, control[0] & 1)


def taproot_spend(comment, valid, tx, spent, index, witness, keys_hint=None):
    """Returns the row and a list with the key and the position of OP_CODESEPARATOR for each
    signature. For an invalid spend, that is the hint, the result of the valid spend."""
    tx_data = Transaction(bytes.fromhex(tx))
    output_key = spent[index][11:]
    has_annex = len(witness) > 1 and witness[-1][:1] == b"\x50"
    stack = witness[:-1] if has_annex else witness
    script = control = b""
    leaf_hash, keys, positions = None, [output_key], [NO_CODESEPARATOR]
    is_executed = not has_annex
    if len(stack) > 1:
        *stack, script, control = stack
        leaf_hash = tapleaf_hash(0xc0, script)
        keys, positions = script_keys(script)
        # scripts of other leaf versions aren't executed
        is_executed = is_executed and control[:1] in (b"\xc0", b"\xc1")
    row = {
        "comment": comment,
        "valid": int(valid),
        "tx": tx,
        "spent_outputs": b"".join(spent).hex(),
        "index": index,
        "script": script.hex(),
        "control_block": control.hex(),
        "commitment": int(not script or commits_to(output_key, control, script)),
    }

    def is_valid(sig, key, position):
        if len(sig) not in (64, 65) or sig[64:] == b"\0":
            return False
        msg = signature_hash(tx_data, spent, index, sig[64] if len(sig) == 65 else 0, leaf_hash, position)
        return bool(msg) and schnorr_verify(key, msg, sig[:64])

    def find(sig):
        # the last signature on the stack often belongs to the first key, and so on
        while len(sig) in (64, 65) and keys:
            for i in range(len(keys)):
                for position in positions:
                    if is_valid(sig, keys[i], position):
                        keys[:] = keys[i:] + keys[:i]
                        return keys[0], position
            break
        return None

    signatures, found = Signatures(), None
    if is_executed:
        hint = keys_hint if keys_hint and keys_hint[0] == script else None
        checks = hint[1] if hint else [find(sig) for sig in reversed(stack)][::-1]
        found = (script, checks)
        for sig, check in dict.fromkeys(zip(stack, checks)):  # some spends repeat a signature 1,000 times
            if check:
                ok = is_valid(sig, *check)
                assert ok or not valid
                signatures.append({"key": check[0].hex(), "codesep_pos": check[1], "sig": sig.hex(), "valid": int(ok)})
    row["signature_count"] = len(signatures)
    row["signatures"] = signatures
    assert row["commitment"] or not valid
    return row, found


def size_of(row):
    return len(repr(row))


def core_spends(cases, write_all):
    """returns the spends of P2TR outputs and the others"""
    taproot, other = {}, {}
    for number, case in enumerate(cases):
        spent = [bytes.fromhex(out) for out in case["prevouts"]]
        # hash types are part of some comments: keypath_unk_hashtype_6e
        kind = "Core " + re.sub(r"_[0-9a-f]{1,2}$", "", case["comment"])
        script = spent[case["index"]][9:]
        if not is_p2tr(spent[case["index"]]):
            # one for each witness version, and for each length of a version 1 program
            is_witness = 4 <= len(script) <= 42 and script[1] == len(script) - 2 and (script[0] == 0 or 0x51 <= script[0] <= 0x60)
            group = number if write_all else (kind, script[0], len(script) if script[0] == 0x51 else 0) if is_witness else kind
            row = {"comment": "Core " + case["comment"], "tx": case["tx"], "spent_outputs": b"".join(spent).hex(), "index": case["index"]}
            if group not in other or size_of(row) < size_of(other[group]):
                other[group] = row
            continue
        if "TAPROOT" not in case["flags"].split(","):
            continue  # always valid, because the rules of Taproot are off
        found = None
        for result in ("success", "failure"):
            if result not in case:
                continue
            assert not case[result]["scriptSig"]
            witness = [bytes.fromhex(item) for item in case[result]["witness"]]
            if not witness:
                continue
            row, new_found = taproot_spend("Core " + case["comment"], result == "success", case["tx"], spent, case["index"], witness, found)
            found = found or new_found
            if result == "failure" and not row["commitment"]:
                assert re.match("Core (spendpath/|output/invalid_x)", kind)
            sigs = row["signatures"]
            groups = [(kind, result, row["commitment"], tuple(sorted({(sig["codesep_pos"], sig["valid"]) for sig in sigs})))]
            if len(sigs) == 1 and sigs[0]["valid"]:
                # and one for each hash type, with the key, with scripts and with long scripts
                groups.append((min(len(row["script"]) // 2, 253) // 253 + bool(row["script"]), sigs[0]["codesep_pos"], sigs[0]["sig"][128:]))
            if write_all:
                groups = [(number, result)]
            for group in groups:
                if group not in taproot or size_of(row) < size_of(taproot[group]):
                    taproot[group] = row
    rows = [row for row in {id(row): row for row in taproot.values()}.values() if write_all or size_of(row) < MAX_ROW_SIZE]
    return rows, list(other.values())


MAX_ROW_SIZE = 12000


def mainnet_spends(text):
    """all spends in the two transactions of test_kernel.cpp"""
    rows = []
    for name in ("taproot", "taproot2"):
        tx = re.search(name + r'_spending_tx\{Transaction\{hex_string_to_byte_vec\("(\w+)"\)', text).group(1)
        spent = []
        for script, amount in re.findall(r"\b%s_spent_outputs\.emplace_back\((\w+), (\d+)\)" % name, text):
            script = bytes.fromhex(re.search(r'\b%s\{ScriptPubkey\{hex_string_to_byte_vec\("(\w+)"\)' % script, text).group(1))
            spent.append(struct.pack("<Q", int(amount)) + compact_size(len(script)) + script)
        witnesses = Transaction(bytes.fromhex(tx)).witnesses
        assert len(witnesses) == len(spent)
        for index, witness in enumerate(witnesses):
            row = taproot_spend("Core test_kernel.cpp, main network", True, tx, spent, index, witness)[0]
            assert row["signatures"]
            rows.append(row)
    assert len(rows) == 3
    return rows


def psbt_maps(data):
    """[{key type and key data: value}], first the global map, then the inputs and the outputs"""
    reader, maps = Reader(data), [{}]
    assert reader.bytes(5) == b"psbt\xff"
    while reader.pos < len(data):
        key = reader.string()
        if key:
            maps[-1][key] = reader.string()
        else:
            maps.append({})
    return maps[:-1]


def psbts(source, text):
    """the signatures, script trees and keys in the PSBTs of a BIP. Some PSBTs have
    additional errors on purpose, their other fields are correct."""
    spends, keys = [], []
    for psbt in dict.fromkeys(re.findall(r"<pre><?(70736274ff[0-9a-f]+)", text)):
        maps = psbt_maps(bytes.fromhex(psbt))
        if b"\0" not in maps[0]:
            continue  # version 2
        tx = maps[0][b"\0"]
        tx_data = Transaction(tx)
        inputs, outputs = maps[1:][:len(tx_data.outpoints)], maps[1:][len(tx_data.outpoints):]
        spent = [fields.get(b"\x01", b"") for fields in inputs]
        for index, fields in enumerate(inputs):
            if not is_p2tr(spent[index]) or not all(spent):
                continue
            args = tx.hex(), spent, index
            if len(fields.get(b"\x13", b"")) in (64, 65):
                spends.append(taproot_spend(source + " key signature", True, *args, [fields[b"\x13"]])[0])
            leaves = {key[1:]: value for key, value in fields.items() if key[0] == 0x15 and (len(key) - 34) % 32 == 0}
            for control, value in leaves.items():
                script, leaf_hash = value[:-1], tapleaf_hash(value[-1], value[:-1])
                sigs = [sig for key, sig in fields.items() if key[0] == 0x14 and key[33:] == leaf_hash and len(sig) in (64, 65)]
                row = taproot_spend(source + " leaf", True, *args, sigs + [script, control])[0]
                assert len(row["signatures"]) == len(sigs)
                spends.append(row)
            if len(fields.get(b"\x17", b"")) == 32 and (b"\x18" in fields or not leaves):
                keys.append((fields[b"\x17"], fields.get(b"\x18", b""), spent[index][9:], b""))
        for output, fields in zip(tx_data.outputs, outputs):
            if len(fields.get(b"\x05", b"")) == 32 and is_p2tr(output):
                keys.append((fields[b"\x05"], b"", output[9:], fields.get(b"\x06", b"")))

    key_rows = []
    for internal_key, root, script, tree in dict.fromkeys(keys):
        reader, leaves = Reader(tree), []
        while reader.pos < len(tree):
            depth, version = reader.bytes(2)
            leaves.append({"depth": depth, "version": version, "script": reader.string().hex(), "leaf_hash": "", "control_block": ""})
        assert leaves or tweak_key(internal_key, root)[0] == script[2:]
        row = {"comment": source, "internal_key": internal_key.hex(), "merkle_root": root.hex(), "script": script.hex(), "leaf_count": len(leaves)}
        if leaves:
            row["leaves"] = leaves
        key_rows.append(row)
    return [row for i, row in enumerate(spends) if row not in spends[:i]], key_rows


def main():
    args = sys.argv[1:]
    write_all = "--all" in args
    args = [arg for arg in args if arg != "--all"]
    if len(args) > 1 or any(arg.startswith("-") for arg in args):
        sys.exit(__doc__)
    path = args[0] if args else os.path.join(os.path.dirname(os.path.abspath(__file__)), "taproot_vectors.h")

    wallet = json.loads(download("bip341"))
    assert len(wallet["keyPathSpending"]) == 1
    signing = wallet["keyPathSpending"][0]
    keys, addresses = bip86(download("bip86"))

    out = HEADER % "\n".join("   " + url for url, _ in SOURCES.values())
    out += c_table("bip340_vector", "bip340_vectors", bip340(download("bip340")))
    out += c_table("bip341_output", "bip341_outputs", bip341_outputs(wallet))
    out += "\nstatic const struct bip341_transaction bip341_transaction = {\n%s};\n" \
        % c_struct(bip341_transaction(signing), " " * 4)
    out += c_table("bip341_input", "bip341_inputs", bip341_inputs(signing))
    out += "\n" + "".join("static const char bip86_%s[] = %s;\n" % (name, c_value(key))
                          for name, key in zip(("root_xprv", "root_xpub", "account_xprv", "account_xpub"), keys))
    out += c_table("bip86_address", "bip86_addresses", addresses)
    out += c_table("descriptor", "descriptors",
                   descriptors(download("bip386"), download("bip387"), download("descriptors")))
    out += c_table("key_io", "key_io_valid", key_io_valid(json.loads(download("key_io_valid"))))
    out += "\nstatic const char* key_io_invalid[] = {\n%s};\n" % "".join(
        "    %s,\n" % c_value(string) for string, in json.loads(download("key_io_invalid")))
    spends, others = core_spends(json.loads(download("core")), write_all)
    keys = []
    for name, source in (("bip371", "BIP371"), ("bip373", "BIP373")):
        psbt_spends, psbt_keys = psbts(source, download(name))
        spends += psbt_spends
        keys += psbt_keys
    out += c_table("taproot_spend", "taproot_spends", mainnet_spends(download("kernel")) + spends)
    out += c_table("other_spend", "other_spends", others)
    out += c_table("psbt_key", "psbt_keys", keys)
    out += "\n#endif // __LIBBTC_TEST_TAPROOT_VECTORS_H__\n"
    with open(path, "w", newline="\n") as f:
        f.write(out)


if __name__ == "__main__":
    main()
