#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Writes the word list of BIP39 and its test vectors as C tables.

Usage: test/make_bip39_vectors.py [output directory]

Without a directory, it writes src/bip39_words.h and test/bip39_vectors.h. The word
list and the official vectors are downloaded from fixed commits and compared with the
SHA256 hashes below.

The official vectors only have 12, 18 and 24 words, and all of them have the same
passphrase. This script calculates the other lengths and passphrases itself, only with
hashlib and hmac of Python. It has to get the same results as the official vectors.
"""

import hashlib, hmac, json, os, sys, urllib.request

SOURCES = {
    "words": ("https://raw.githubusercontent.com/bitcoin/bips/ce1862ac6bcffa1dd20aad858380e51e66e949ea/bip-0039/english.txt",
              "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"),
    "vectors": ("https://raw.githubusercontent.com/trezor/python-mnemonic/b57a5ad77a981e743f4167ab2f7927a55c1e82a8/vectors.json",
                "fa3b937b7cff9c9b8ecd3aa011faeb8d6dd67993174b72326e83f4de8fdb30f8"),
}

ROWS = 4  # of the word list. C99 only guarantees strings with up to 4095 characters
WORDS_PER_LINE = 8

WORDS_HEADER = """\
/* Written by test/make_bip39_vectors.py, don't edit.

   The English word list of BIP39, sorted, from
   %s
   Authors of BIP39: Marek Palatinus, Pavol Rusnak, Aaron Voisine, Sean Bowe (MIT license)

   Each row has the next BIP39_WORDS_PER_ROW words, with a zero after each of them. A table with pointers
   would need several times as much memory. */

#ifndef __LIBBTC_BIP39_WORDS_H__
#define __LIBBTC_BIP39_WORDS_H__

#define BIP39_ROWS %d
#define BIP39_WORDS_PER_ROW %d
#define BIP39_ROW_SIZE %d /* of the longest row */

static const char bip39_words[BIP39_ROWS][BIP39_ROW_SIZE] = {
"""

VECTORS_HEADER = """\
/* Written by test/make_bip39_vectors.py, don't edit.

   The official test vectors of BIP39 for English words, and more of them. Sources:

%s */

#ifndef __LIBBTC_TEST_BIP39_VECTORS_H__
#define __LIBBTC_TEST_BIP39_VECTORS_H__

struct bip39_vector {
    const char* entropy;
    const char* mnemonic;
    const char* passphrase;
    const char* seed;
    const char* xprv;
};
"""


def download(name):
    url, sha256 = SOURCES[name]
    data = urllib.request.urlopen(url, timeout=60).read()
    if hashlib.sha256(data).hexdigest() != sha256:
        sys.exit("ERROR: wrong SHA256 of %s" % url)
    return data.decode()


def to_mnemonic(words, entropy):
    """the bits as text, with those of the checksum behind them"""
    checksum = "{:08b}".format(hashlib.sha256(entropy).digest()[0])[:len(entropy) // 4]
    bits = "".join("{:08b}".format(byte) for byte in entropy) + checksum
    assert len(bits) % 11 == 0
    return " ".join(words[int(bits[i:i + 11], 2)] for i in range(0, len(bits), 11))


def is_valid(words, mnemonic):
    bits = "".join("{:011b}".format(words.index(word)) for word in mnemonic)
    size = len(bits) * 32 // 33
    entropy = int(bits[:size], 2).to_bytes(size // 8, "big")
    return to_mnemonic(words, entropy).split() == mnemonic


def base58check(data):
    data += hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
    assert data[0] != 0
    number, text = int.from_bytes(data, "big"), ""
    while number:
        number, digit = divmod(number, 58)
        text = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[digit] + text
    return text


def vector(words, entropy, passphrase):
    assert passphrase.isascii()  # otherwise it needs NFKD
    mnemonic = to_mnemonic(words, entropy)
    seed = hashlib.pbkdf2_hmac("sha512", mnemonic.encode(), b"mnemonic" + passphrase.encode(), 2048)
    master = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    # version, depth, fingerprint, index, chain code, private key
    xprv = base58check(bytes.fromhex("0488ade4") + bytes(9) + master[32:] + b"\0" + master[:32])
    return entropy.hex(), mnemonic, passphrase, seed.hex(), xprv


def own_vectors(words):
    printable = "".join(map(chr, range(0x20, 0x7f)))
    rows = []
    for size in (20, 28):  # the same patterns as in the official vectors
        for byte in (0x00, 0x7f, 0x80, 0xff):
            rows.append(vector(words, bytes([byte]) * size, "TREZOR"))
    for size in (16, 20, 24, 28, 32):
        for passphrase in ("", " ", printable, printable * 3):
            entropy = hashlib.sha256(("libbtc %d %s" % (size, passphrase)).encode()).digest()[:size]
            rows.append(vector(words, entropy, passphrase))
    return rows


def valid_replacements(words):
    """for each position of a mnemonic: how many of the 2048 words result in a valid one"""
    mnemonic = to_mnemonic(words, bytes(16)).split()
    return [sum(is_valid(words, mnemonic[:i] + [word] + mnemonic[i + 1:]) for word in words) for i in range(len(mnemonic))]


def c_string(text):
    return '"%s"' % text.replace("\\", "\\\\").replace('"', '\\"').replace("?", "\\?")  # no trigraphs


def c_table(name, rows):
    return "\nstatic const struct bip39_vector %s[] = {\n%s};\n" % (
        name, "".join("    {%s},\n" % ",\n     ".join(map(c_string, row)) for row in rows))


def write(path, text):
    with open(path, "w", newline="\n") as f:
        f.write(text)


def main():
    if len(sys.argv) > 2 or any(arg.startswith("-") for arg in sys.argv[1:]):
        sys.exit(__doc__)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    words_dir, vectors_dir = sys.argv[1:] * 2 or (os.path.join(root, "src"), os.path.join(root, "test"))

    words = download("words").split("\n")
    assert words.pop() == ""
    assert len(words) == 2048 and words == sorted(words) and len({word[:4] for word in words}) == 2048
    assert all(word.isascii() and word.isalpha() and word.islower() and 3 <= len(word) <= 8 for word in words)

    per_row = len(words) // ROWS
    rows = [words[i:i + per_row] for i in range(0, len(words), per_row)]
    row_size = max(sum(len(word) + 1 for word in row) for row in rows) + 1  # C adds another zero
    assert row_size <= 4096
    out = WORDS_HEADER % (SOURCES["words"][0], ROWS, per_row, row_size)
    for row in rows:
        lines = ["".join(word + "\\0" for word in row[i:i + WORDS_PER_LINE]) for i in range(0, per_row, WORDS_PER_LINE)]
        out += "    " + "\n    ".join('"%s"' % line for line in lines) + ",\n"
    write(os.path.join(words_dir, "bip39_words.h"), out + "};\n\n#endif // __LIBBTC_BIP39_WORDS_H__\n")

    official = []
    for entropy, mnemonic, seed, xprv in json.loads(download("vectors"))["english"]:
        official.append((entropy, mnemonic, "TREZOR", seed, xprv))
        assert vector(words, bytes.fromhex(entropy), "TREZOR") == official[-1]
    assert len(official) == 24

    out = VECTORS_HEADER % "\n".join("   " + url for url, _ in SOURCES.values())
    out += c_table("bip39_official_vectors", official)
    out += "\n/* not official, calculated by the script: the other lengths and passphrases */"
    out += c_table("bip39_own_vectors", own_vectors(words))
    out += "\n/* Eleven times \"abandon\", and \"about\": for each position, the number of words in the list that make it valid */\n"
    out += "static const int bip39_valid_replacements[12] = {%s};\n" % ", ".join(map(str, valid_replacements(words)))
    write(os.path.join(vectors_dir, "bip39_vectors.h"), out + "\n#endif // __LIBBTC_TEST_BIP39_VECTORS_H__\n")


if __name__ == "__main__":
    main()
