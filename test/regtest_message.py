#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Compares the signed messages of libbtc (btc/message.h) with those of Bitcoin Core.

Usage: BITCOIND=<path of bitcoind> regtest_message.py [build directory]

Both have to create the same signatures. And both have to give the same answer for every
signature, also for damaged ones. It needs a build with WITH_TOOLS, which is the default.
"""

import base64, hashlib, os, random, subprocess, sys, tempfile

from regtest_node import Node, RPCError, find_bitcoind

ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
CHARACTERS = "abc XYZ 019 .,:;!?'\"\\$%&/()=\n\t\u00e4\u00f1\u20ac\u65e5\u672c\U0001f600"


def wif(key, compressed):
    data = b"\xef" + key.to_bytes(32, "big") + (b"\1" if compressed else b"")
    data += hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
    number, text = int.from_bytes(data, "big"), ""
    while number:
        number, digit = divmod(number, 58)
        text = BASE58[digit] + text
    return text


class Comparison:
    def __init__(self, node, tool):
        self.node, self.tool = node, tool
        self.valid = self.invalid = 0

    def libbtc(self, *args):
        """The exit code and the output"""
        result = subprocess.run([self.tool, "--regtest", "-c"] + [arg.encode() for arg in args], stdout=subprocess.PIPE, timeout=60)
        if result.returncode not in (0, 1):
            sys.exit("ERROR: bitcointool %s: exit code %d" % (args, result.returncode))
        return result.returncode, result.stdout.decode()

    def sign(self, key, message):
        code, output = self.libbtc("signmessage", "-p", key, "--message", message)
        lines = dict(line.split(": ", 1) for line in output.splitlines())
        if code != 0:
            sys.exit("ERROR: signing %r failed: %s" % (message, output))
        return lines["address"], lines["signature"]

    def verify(self, address, signature, message, expected=None):
        """Asks both. expected: True, False, or None if only the same answer matters"""
        try:
            core = self.node.rpc("verifymessage", address, signature, message)
        except RPCError:
            core = False  # malformed, or not the right type of address
        code, output = self.libbtc("verifymessage", "--address", address, "--signature", signature, "--message", message)
        if (code == 0) != core or (code == 0) != (output == "The signature is valid\n") or expected not in (None, core):
            sys.exit("ERROR: address %s, signature %r, message %r\n  Bitcoin Core: %s, expected: %s\n  libbtc: %s" % (address, signature, message, core, expected, output))
        self.valid += core
        self.invalid += not core
        return core

    def address(self, key):
        descriptor = "pkh(%s)" % key
        return self.node.rpc("deriveaddresses", descriptor + "#" + self.node.rpc("getdescriptorinfo", descriptor)["checksum"])[0]


def random_messages(rng):
    lengths = [0, 1, 2, 10, 50, 252, 253, 254, 1000, 65535, 65536] + [rng.randrange(300) for _ in range(30)]
    yield "\u65e5" * 84  # 84 characters, but 252 bytes
    yield "\u65e5" * 85
    for i, length in enumerate(lengths):
        yield "".join(rng.choice(CHARACTERS if i % 2 else "abc ") for _ in range(length))


def compare_signing(compare, rng):
    """New keys and messages, in both directions"""
    count = 0
    for message in random_messages(rng):
        number = rng.randrange(1, ORDER)
        key, old_key = wif(number, True), wif(number, False)
        address, signature = compare.sign(key, message)
        if address != compare.address(key) or signature != compare.node.rpc("signmessagewithprivkey", key, message):
            sys.exit("ERROR: another signature than Bitcoin Core for the key %s and the message %r" % (key, message))
        compare.verify(address, signature, message, True)
        compare.verify(address, signature, message + " ", False)

        # libbtc can't sign with the key of an uncompressed public key, but has to verify it
        old_address, old_signature = compare.address(old_key), compare.node.rpc("signmessagewithprivkey", old_key, message)
        compare.verify(old_address, old_signature, message, True)
        compare.verify(old_address, signature, message, False)
        compare.verify(address, old_signature, message, False)
        count += 1
    return count


def compare_wallet(compare):
    """The command of the wallet, and the types of addresses that it refuses"""
    compare.node.rpc("createwallet", "core")
    address = compare.node.rpc("getnewaddress", "", "legacy", wallet="core")
    signature = compare.node.rpc("signmessage", address, "from the wallet", wallet="core")
    compare.verify(address, signature, "from the wallet", True)
    for kind in ("p2sh-segwit", "bech32", "bech32m"):
        compare.verify(compare.node.rpc("getnewaddress", "", kind, wallet="core"), signature, "from the wallet", False)
    compare.verify("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", signature, "from the wallet", False)  # main network


def compare_damaged(compare, rng):
    """All values of the header, and signatures that are wrong in many ways"""
    message, number = "damaged", rng.randrange(1, ORDER)
    addresses = [compare.address(wif(number, compressed)) for compressed in (True, False)]
    signature = compare.sign(wif(number, True), message)[1]
    data = base64.b64decode(signature)
    r, s = data[1:33], data[33:]

    # both signatures with this R lead to the key, the second one has a high S
    high_s = (ORDER - int.from_bytes(s, "big")).to_bytes(32, "big")
    for rest in (r + s, r + high_s):
        for i, address in enumerate(addresses):
            found = [header for header in range(256) if compare.verify(address, base64.b64encode(bytes([header]) + rest).decode(), message)]
            # only three bits count, so one of the 8 normal values is valid: 31 to 34 for compressed keys, 27 to 30 for the others
            normal = [header for header in found if 27 <= header <= 34]
            if len(found) != 32 or len(normal) != 1 or (normal[0] >= 31) != (i == 0):
                sys.exit("ERROR: unexpected valid headers: %s" % found)

    for value in (0, 1, ORDER - 1, ORDER, 2**256 - 1):
        number_bytes = value.to_bytes(32, "big")
        for rest in (number_bytes + s, r + number_bytes, number_bytes * 2):
            for header in range(27, 35):
                compare.verify(addresses[0], base64.b64encode(bytes([header]) + rest).decode(), message, False)

    texts = [signature[:i] for i in range(len(signature))]
    texts += [signature + end for end in ("=", "==", "====", "A", "AAAA", " ", "\n")] + [" " + signature, signature.replace("=", "A"), signature[:-2] + "=="]
    texts += [signature[:-2] + char + "=" for char in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"]
    for _ in range(300):
        position = rng.randrange(len(signature))
        texts.append(signature[:position] + rng.choice("ABCXYZabcxyz0189+/=-_ \n") + signature[position + 1:])
    for text in texts:
        compare.verify(addresses[0], text, message)


def main():
    build_dir = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "build")
    bitcoind = find_bitcoind()
    tool = os.path.join(build_dir, "bitcointool")
    if not os.path.isfile(tool):
        sys.exit("ERROR: %s doesn't exist, build it first" % tool)
    seed = random.randrange(2**32)
    print("random seed: %d" % seed, flush=True)
    rng = random.Random(seed)

    with tempfile.TemporaryDirectory(prefix="libbtc-regtest-", ignore_cleanup_errors=True) as datadir:
        node = Node(bitcoind, datadir, ["-listen=0"])
        try:
            node.wait_until_ready()
            compare = Comparison(node, tool)
            count = compare_signing(compare, rng)
            compare_wallet(compare)
            compare_damaged(compare, rng)
            print("The same as %s: %d signatures, and the answer for %d valid and %d invalid ones" % (
                node.rpc("getnetworkinfo")["subversion"], count, compare.valid, compare.invalid))
        finally:
            node.stop()


if __name__ == "__main__":
    main()
