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
  Core    spends from script_assets_test.json, the only ones with a script path

libbtc can't read descriptors, so they are split into keys and leaves here.
Those with MuSig2 keys or with other scripts than in descriptor_leaf() are left out.

script_assets_test.json has more than 2,000 cases, and most of them need a script
interpreter. Usable without one are spends without annex, with the key path or with
a script that checks one signature, see checksig_script(). From these, the table has
one valid spend for each path and hash type, and one invalid spend for each path and
kind of error. For scripts with OP_CODESEPARATOR, it has one of each for every
position. --all writes all of them, for a local run.
"""

import csv, hashlib, io, json, os, re, sys, urllib.request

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
    const char* key;       /* the x-only key in the script that checks the signature */
    uint32_t codesep_pos;  /* 0xffffffff without OP_CODESEPARATOR */
};
"""


def sha256(data):
    return hashlib.sha256(data).digest()


def tagged_hash(tag, data):
    return sha256(sha256(tag.encode()) * 2 + data)


def download(name):
    url, expected = SOURCES[name]
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read()
    if sha256(data).hex() != expected:
        sys.exit("wrong SHA256 of " + url)
    return data.decode()


def c_value(value):
    """a C literal: numbers and names of constants as they are, strings in quotes, structs in braces"""
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return value if value.startswith("CORE_SPEND_") else json.dumps(value)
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
    assert n < 253
    return bytes([n])


def flatten(tree, depth=0):
    """the leaves of a script tree with their depths, and the hash of the tree"""
    if tree is None:
        return [], b""
    if isinstance(tree, dict):
        script = bytes.fromhex(tree["script"])
        leaf = tagged_hash("TapLeaf", bytes([tree["leafVersion"]]) + compact_size(len(script)) + script)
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


def checksig_script(script, choice):
    """The key that checks the signature, and the position of the last OP_CODESEPARATOR
    that is executed before, counted in opcodes. choice are the witness items between the
    signature and the script. Returns None for a script that isn't supported."""
    match = re.fullmatch(rb"(?:\x20(.{32})(?:\xac|\xad\x51)|\x00\x20(.{32})\xba\x51\x87)\xab?", script, re.S)
    if match and not choice:
        return match.group(1) or match.group(2), 0xffffffff
    # <data> DROP IF CODESEPARATOR <key> ELSE CODESEPARATOR <key> ENDIF CHECKSIG
    match = re.fullmatch(rb"(.+)\x75\x63\xab\x20(.{32})\x67\xab\x20(.{32})\x68\xac", script, re.S)
    if match and choice in ([b""], [b"\x01"]):
        push = match.group(1)
        prefix = {0x4c: 2, 0x4d: 3}.get(push[0], 1)
        size = int.from_bytes(push[1:prefix], "little") if prefix > 1 else push[0]
        if len(push) == prefix + size:
            return (match.group(2), 3) if choice[0] else (match.group(3), 6)
    return None


def core_spends(cases, write_all):
    found = []
    for case in cases:
        spent = bytes.fromhex(case["prevouts"][case["index"]])
        if "TAPROOT" not in case["flags"].split(",") or spent[8:11] != b"\x22\x51\x20":
            continue
        for result in ("success", "failure"):
            if result not in case or case[result]["scriptSig"]:
                continue
            witness = [bytes.fromhex(item) for item in case[result]["witness"]]
            script = control = key = b""
            codesep_pos = 0xffffffff
            if len(witness) >= 3 and witness[-1][:1] and witness[-1][0] & 0xfe == 0xc0:
                script, control = witness[-2:]
                found_key = checksig_script(script, witness[1:-2])
                if not found_key:
                    continue
                key, codesep_pos = found_key
            elif len(witness) != 1:
                continue
            # hash types are part of some comments: keypath_unk_hashtype_6e
            kind = re.sub(r"_[0-9a-f]{1,2}$", "", case["comment"])
            if result == "success":
                value = "CORE_SPEND_VALID"
                kind = witness[0][64] if len(witness[0]) == 65 else 0
            elif kind.startswith("spendpath/"):
                value = "CORE_SPEND_BAD_CONTROL_BLOCK"
            else:
                value = "CORE_SPEND_BAD_SIGNATURE"
            path = 0 if not script else 1
            if codesep_pos != 0xffffffff:
                # the length of a script with 253 bytes or more is serialized with 3 bytes
                path, kind = 2 + codesep_pos, len(script) >= 253
            found.append(((value, path, kind), len(case["prevouts"]) == 1, {
                "comment": case["comment"],
                "result": value,
                "tx": case["tx"],
                "spent_outputs": "".join(case["prevouts"]),
                "index": case["index"],
                "sig": witness[0].hex(),
                "script": script.hex(),
                "control_block": control.hex(),
                "key": key.hex(),
                "codesep_pos": codesep_pos,
            }))
    if write_all:
        return [row for _, _, row in found]
    # a transaction with several inputs tests more, a small one keeps the file small
    chosen = {}
    for group, single_input, row in sorted(found, key=lambda f: (f[1], len(f[2]["tx"]) + len(f[2]["spent_outputs"]))):
        chosen.setdefault(group, row)
    return [chosen[group] for group in sorted(chosen, key=lambda g: (g[0] != "CORE_SPEND_VALID", g[1], str(g[2])))]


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
    out += c_table("core_spend", "core_spends", core_spends(json.loads(download("core")), write_all))
    out += "\n#endif // __LIBBTC_TEST_TAPROOT_VECTORS_H__\n"
    with open(path, "w", newline="\n") as f:
        f.write(out)


if __name__ == "__main__":
    main()
