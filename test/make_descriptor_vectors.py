#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Writes the official test vectors for output descriptors as C tables.

Usage: test/make_descriptor_vectors.py [output file]

The default output file is test/descriptor_vectors.h. The vectors are downloaded from
fixed commits and compared with the SHA256 hashes below:

  BIP380 to BIP383, BIP385 to BIP387, BIP389
  Core    descriptor_tests.cpp

Descriptors with expressions that libbtc doesn't know are left out: Miniscript,
combo(), musig(), rawtr() and unused(). The program prints how many there are.

libbtc has limits (see include/btc/descriptor.h), and refuses uncompressed private keys.
Valid descriptors that it refuses because of that are in a table of their own.
"""

import collections, hashlib, os, re, sys, urllib.request

BIPS = "https://raw.githubusercontent.com/bitcoin/bips/0920e60638546bbb982dd5f2b7ad21a9f4617ea6/bip-0%d.mediawiki"
SOURCES = {
    "BIP380": (BIPS % 380, "d26c2e98d2abf2a67d9aad97b9cd96cbbfaa3181941a2f748a76e07532c86bf5"),
    "BIP381": (BIPS % 381, "f0f6060332f82454f61015815c824eea4b7b6684ce4892ef42d23e4e782fa817"),
    "BIP382": (BIPS % 382, "6cd2574998ca0d2141d1c487e70da2dfab47abd6a2dfcc3680af2c241f01fe9d"),
    "BIP383": (BIPS % 383, "c46f75e5869386c1852dd187725293822b9e3b761342a966fbcf99adaa112aa2"),
    "BIP385": (BIPS % 385, "8c4963492f1d5b492808e5ece8be75f7f66def37f35d091074fdbfa98a6ddd08"),
    "BIP386": (BIPS % 386, "770121b4b33a50bfadfebcd94931dd0ad04159b9fbc1d3b3c3ae17fc0cc16de8"),
    "BIP387": (BIPS % 387, "92a1a95be774be27f3f373e15dcd8bf291f542cd62535dd1ccbd95bd1022464e"),
    "BIP389": (BIPS % 389, "227998ce404da0a9228eff3d2cbfb7630fafe25ddb0fb42e858978bbcff5ba05"),
    "Core": ("https://raw.githubusercontent.com/bitcoin/bitcoin/f0de87f040621468b956f01f526a43a010310501/src/test/descriptor_tests.cpp",  # 32.1
             "e3647b0208657c0345112d160570b1d4f1e93c67dc431db615fe824a2cd7b5c9"),
}

FUNCTIONS = {"pk", "pkh", "wpkh", "sh", "wsh", "multi", "sortedmulti", "addr", "raw", "tr", "multi_a", "sortedmulti_a"}

# the limits of libbtc
MAX_KEYS = 16
MAX_STEPS = 8
MAX_PATHS = 2

KEY = re.compile(r"(?:\[([^\]]*)\])?"
                 r"((?:xpub|xprv)\w{107}|[5KL]\w{50,51}\b|0[234][0-9a-f]{64}(?:[0-9a-f]{64})?\b|[0-9a-f]{64}\b)"
                 r"((?:/[^/,(){}#]+)*)")

HEADER = """\
/* Written by test/make_descriptor_vectors.py, don't edit.

   The official test vectors for output descriptors. Those without a checksum have none in the source either.
   Sources:

%s */

#ifndef __LIBBTC_TEST_DESCRIPTOR_VECTORS_H__
#define __LIBBTC_TEST_DESCRIPTOR_VECTORS_H__

/* the scripts for the first indexes, or only one if it isn't a range */
struct descriptor_vector {
    const char* source;
    const char* text;
    bool needs_private_key; /* there is a hardened step after a public key, so libbtc can't get the scripts */
    int script_count;       /* 0 if the source has no scripts */
    const char* scripts[3];
};

/* a descriptor for receiving and change addresses, and the two that it stands for */
struct descriptor_paths_vector {
    const char* source;
    const char* text;
    const char* paths[2];
};

/* the public text, after the hardened steps are calculated */
struct descriptor_public_vector {
    const char* text;
    const char* public_text;
};

struct descriptor_refused_vector {
    const char* source;
    const char* text;
};
"""


def download(name):
    url, sha256 = SOURCES[name]
    data = urllib.request.urlopen(url, timeout=60).read()
    if hashlib.sha256(data).hexdigest() != sha256:
        sys.exit("ERROR: wrong SHA256 of %s" % url)
    return data.decode()


def is_known(text):
    return set(re.findall(r"([\w:]+)\(", text)) <= FUNCTIONS


def refused_reason(text):
    """why libbtc refuses a valid descriptor, or None"""
    keys = KEY.findall(text)
    if any(len(key) == 51 for _, key, _ in keys):
        return "BTC_ERR_INVALID_KEY"
    if len(keys) > MAX_KEYS or any(origin.count("/") + path.count("/") > MAX_STEPS or path.count(";") >= MAX_PATHS for origin, _, path in keys):
        return "BTC_ERR_UNSUPPORTED_SCRIPT"
    return None


def needs_private_key(text):
    return any(key.startswith("xpub") and re.search("['h]", path) for _, key, path in KEY.findall(text))


class Vectors:
    def __init__(self):
        self.valid, self.paths, self.public = {}, {}, {}
        self.unsupported, self.invalid = {}, {}
        self.left_out = collections.Counter()

    def add_valid(self, source, text, scripts=()):
        """returns False if libbtc doesn't accept this descriptor"""
        if not is_known(text):
            self.left_out[source] += 1
            return False
        reason = refused_reason(text)
        if reason:
            self.unsupported.setdefault(text, (source, text, reason))
            return False
        assert len(scripts) in (0, 1, 3) and (len(scripts) != 3 or "*" in text)
        old = self.valid.get(text)
        assert not old or not old[4] or not scripts or old[4] == scripts, text  # two sources, the same scripts
        if not old or not old[4]:
            self.valid[text] = (source, text, needs_private_key(text), len(scripts), scripts)
        return True

    def add_paths(self, source, text, paths):
        """a descriptor with <a;b>, and the descriptors that it stands for"""
        if self.add_valid(source, text):
            assert len(paths) == 2
            self.paths.setdefault(text, (source, text, tuple(paths)))

    def add_public(self, text, public_text):
        # with an xpub instead of the private key, nobody can calculate a hardened step
        if is_known(text) and not refused_reason(text) and not needs_private_key(text):
            self.public.setdefault(text, (text, public_text))

    def add_invalid(self, source, text):
        if not text:
            return
        if is_known(text):
            self.invalid.setdefault(text, (source, text))
        else:
            self.left_out[source] += 1


def bip_sections(text):
    """the lists of valid and invalid vectors"""
    text = text[text.index("==Test Vectors=="):text.index("==Backwards Compatibility==")]
    return re.split(r"^Invalid \w+.*$", text, maxsplit=1, flags=re.M | re.I)


def items(section):
    for item in re.split(r"^\* ", section, flags=re.M)[1:]:
        yield re.findall("<tt>(.*?)</tt>", item)


def add_bip(vectors, name, text):
    valid, invalid = bip_sections(text)
    if name == "BIP380":  # only keys, after the examples for the checksum. pkh() allows all of them
        for texts in items(valid[valid.index("Valid expressions"):]):
            vectors.add_valid(name, "pkh(%s)" % texts[-1])
        for texts in items(invalid):
            vectors.add_invalid(name, "pkh(%s)" % texts[-1])
        return
    for first, *others in items(valid):
        if name == "BIP389":
            vectors.add_paths(name, first, others)
        else:
            vectors.add_valid(name, first, tuple(others))
    for texts in items(invalid):
        vectors.add_invalid(name, texts[-1])  # the ones before are names of functions


def add_core(vectors, text):
    for call in re.split(r"^    (?=\w+\()", text, flags=re.M):
        name = call[:call.index("(")] if "(" in call else ""
        strings = [s.replace('\\"', '"') for s in re.findall(r'"((?:[^"\\\n]|\\.)*)"', re.sub(r'uint256\{"\w+"\}', "", call))]
        scripts = tuple(s for s in strings if re.fullmatch("([0-9a-f]{2})+", s))
        if name == "CheckUnparsable":
            for descriptor in strings[:2]:
                vectors.add_invalid("Core", descriptor)
        elif name == "Check" and strings:
            if not is_known(strings[0]):
                vectors.left_out["Core"] += 1
                continue
            private, public, normalized = strings[:3]
            for descriptor in (private, public):
                vectors.add_valid("Core", descriptor, scripts)
                vectors.add_public(descriptor, normalized)
        elif name == "CheckMultipath" and strings:
            if not is_known(strings[0]):
                vectors.left_out["Core"] += 1
                continue
            texts = [s for s in strings if s not in scripts]
            count = (len(texts) - 2) // 3
            assert len(texts) == 2 + 3 * count and len(scripts) % count == 0
            each = len(scripts) // count
            normalized = texts[2 + 2 * count:]
            for i in (0, 1):
                singles = texts[2 + i * count:][:count]
                vectors.add_paths("Core", texts[i], singles)
                for j, single in enumerate(singles):
                    vectors.add_valid("Core", single, scripts[j * each:][:each])
                    vectors.add_public(single, normalized[j])


def c_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int) or value.startswith("BTC_"):
        return str(value)
    if isinstance(value, str):
        # no trigraphs, and bytes for everything that isn't ASCII
        value = value.replace("\\", "\\\\").replace('"', '\\"').replace("?", "\\?")
        return '"%s"' % "".join(c if c.isascii() else "".join("\\%03o" % byte for byte in c.encode()) for c in value)
    raise TypeError(value)


def c_table(struct, name, comment, rows):
    out = "\n/* %s */\nstatic const struct %s %s[] = {\n" % (comment, struct, name)
    for row in rows:
        values = ["{%s}" % (", ".join(map(c_value, value)) or "NULL") if isinstance(value, tuple) else c_value(value) for value in row]
        out += "    {%s},\n" % ", ".join(values)
    return out + "};\n"


def main():
    if len(sys.argv) > 2 or any(arg.startswith("-") for arg in sys.argv[1:]):
        sys.exit(__doc__)
    path = sys.argv[1] if len(sys.argv) == 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "descriptor_vectors.h")

    vectors = Vectors()
    for name in SOURCES:
        text = download(name)
        if name == "Core":
            add_core(vectors, text)
        else:
            add_bip(vectors, name, text)
    assert not set(vectors.invalid) & (set(vectors.valid) | set(vectors.unsupported))

    by_reason = {reason: [row[:2] for row in vectors.unsupported.values() if row[2] == reason] for _, _, reason in vectors.unsupported.values()}
    assert set(by_reason) == {"BTC_ERR_INVALID_KEY", "BTC_ERR_UNSUPPORTED_SCRIPT"}

    out = HEADER % "\n".join("   " + url for url, _ in SOURCES.values())
    out += c_table("descriptor_vector", "descriptor_vectors", "valid", vectors.valid.values())
    out += c_table("descriptor_paths_vector", "descriptor_paths_vectors", "valid, with <a;b>", vectors.paths.values())
    out += c_table("descriptor_public_vector", "descriptor_public_vectors", "from Bitcoin Core", vectors.public.values())
    out += c_table("descriptor_refused_vector", "descriptor_over_limit_vectors", "valid, but above a limit of libbtc", by_reason["BTC_ERR_UNSUPPORTED_SCRIPT"])
    out += c_table("descriptor_refused_vector", "descriptor_uncompressed_vectors", "valid, but with an uncompressed private key", by_reason["BTC_ERR_INVALID_KEY"])
    out += c_table("descriptor_refused_vector", "descriptor_invalid_vectors", "invalid", vectors.invalid.values())
    with open(path, "w", newline="\n") as f:
        f.write(out + "\n#endif // __LIBBTC_TEST_DESCRIPTOR_VECTORS_H__\n")

    print("%d valid (%d with scripts), %d with two paths, %d public texts, %d not supported, %d invalid" % (
        len(vectors.valid), sum(1 for row in vectors.valid.values() if row[3]), len(vectors.paths), len(vectors.public),
        len(vectors.unsupported), len(vectors.invalid)))
    print("left out: " + ", ".join("%s: %d" % item for item in vectors.left_out.items()))


if __name__ == "__main__":
    main()
