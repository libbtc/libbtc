#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Compares the descriptors of libbtc (btc/descriptor.h) with those of Bitcoin Core.

Usage: BITCOIND=<path of bitcoind> regtest_descriptor.py [build directory] [number of descriptors] [random seed]

It creates random descriptors with everything that libbtc supports. Both have to calculate the
same checksum and the same addresses, and Bitcoin Core has to read what libbtc writes. Then it
damages the descriptors, and both have to give the same answer. At last, a wallet of Bitcoin
Core imports the descriptors, writes its own public texts, and finds coins on addresses of libbtc.
"""

import os, random, re, subprocess, sys, tempfile

from regtest_node import Node, RPCError, find_bitcoind

# values of btc_error
NO_KEY, UNSUPPORTED = 11, 12
LARGEST = 2**31 - 1
MAX_KEYS, MAX_STEPS = 16, 8


class Libbtc:
    def __init__(self, helper):
        self.process = subprocess.Popen([helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def call(self, *arguments):
        self.process.stdin.write("\t".join(str(argument) for argument in arguments) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        if not line.endswith("\n"):
            sys.exit("ERROR: the helper has stopped at %s" % (arguments,))
        return line[:-1].split("\t")

    def read(self, text, index=0):
        """The parts of the answer, or the number of the error"""
        parts = self.call("read", index, text)
        return error_number(parts[0]) if is_error(parts[0]) else parts


def is_error(text):
    return text.startswith("error ")


def error_number(text):
    return int(text.split()[1])


class Generator:
    """Random descriptors. All of them are valid, and within the limits of libbtc"""

    def __init__(self, rng, libbtc):
        self.rng = rng
        self.keys = [libbtc.call("keys", rng.getrandbits(256).to_bytes(32, "big").hex()) for _ in range(60)]
        # Bitcoin Core can derive hardened steps of an xpub if the descriptor has its private key somewhere else. libbtc only
        # uses the key itself, and gives an error. So no key is both, private and public
        self.private_keys, self.public_keys = self.keys[:30], self.keys[30:]
        self.left = 0  # the number of keys that the descriptor can still have

    def number(self):
        return self.rng.choice([0, 1, 2, 44, 84, 1000, LARGEST, self.rng.randrange(2**31), self.rng.randrange(100)])

    def step(self, allow_hardened):
        return str(self.number()) + (self.rng.choice(["h", "'"]) if allow_hardened and self.rng.random() < 0.3 else "")

    def key(self, uncompressed=False, taproot=False):
        """uncompressed: this kind of key is allowed"""
        rng, steps, text = self.rng, 0, ""
        self.left -= 1
        if rng.random() < 0.4:
            steps = rng.randrange(5)
            text = "[%08x%s]" % (rng.getrandbits(32), "".join("/" + self.step(True) for _ in range(steps)))
        kind = rng.random()
        if kind < 0.15:
            return text + rng.choice(self.private_keys)[2]
        _, xpub, _, pubkey, long_pubkey = rng.choice(self.public_keys)
        if kind < 0.35:
            if taproot and rng.random() < 0.7:
                return text + pubkey[2:]
            return text + (long_pubkey if uncompressed and rng.random() < 0.3 else pubkey)
        private = kind < 0.7
        text += rng.choice(self.private_keys)[0] if private else xpub
        path = [self.step(private) for _ in range(rng.randrange(MAX_STEPS + 1 - steps))]
        if path and self.has_paths and rng.random() < 0.8:
            position = rng.randrange(len(path))
            values = [self.step(private and rng.random() < 0.3) for _ in range(2)]
            if values[0].replace("'", "h") != values[1].replace("'", "h"):
                path[position] = "<%s;%s>" % tuple(values)
        text += "".join("/" + step for step in path)
        if steps + len(path) < MAX_STEPS and rng.random() < 0.6:
            text += "/*" + (rng.choice(["h", "'"]) if private and rng.random() < 0.2 else "")
        return text

    def multi(self, name, limit, **options):
        count = self.rng.randint(1, min(limit, self.left))
        if self.rng.random() < 0.7:
            count = min(count, 3)
        return "%s(%d,%s)" % (name, self.rng.randint(1, count), ",".join(self.key(**options) for _ in range(count)))

    def script(self, limit, wpkh=True, **options):
        """The scripts that can be at the top level, in sh and in wsh. limit: the number of keys in multi"""
        kind = self.rng.choice(["pk", "pkh", "multi", "sortedmulti"] + ["wpkh"] * wpkh)
        if kind == "wpkh":
            return "wpkh(%s)" % self.key()
        if kind in ("pk", "pkh"):
            return "%s(%s)" % (kind, self.key(**options))
        return self.multi(kind, limit, **options)

    def tree(self, scripts):
        if scripts > 1:
            left = self.rng.choice([1, scripts - 1, self.rng.randint(1, scripts - 1)])
            return "{%s,%s}" % (self.tree(left), self.tree(scripts - left))
        self.left += 1  # each script has reserved one
        kind = self.rng.choice(["pk", "pkh", "multi_a", "sortedmulti_a"])
        if kind in ("pk", "pkh"):
            return "%s(%s)" % (kind, self.key(taproot=True))
        return self.multi(kind, MAX_KEYS, taproot=True)

    def descriptor(self):
        rng = self.rng
        self.left, self.has_paths = MAX_KEYS, rng.random() < 0.4
        kind = rng.choice(["top", "sh", "wsh", "sh-wsh", "tr", "tr-tree", "tr-tree"])
        if kind == "top":
            return self.script(3, uncompressed=True)
        if kind == "sh":
            # up to 520 bytes: 7 uncompressed keys, or 15 others
            return "sh(%s)" % (self.script(7, uncompressed=True) if rng.random() < 0.5 else self.script(15))
        if kind == "wsh":
            return "wsh(%s)" % self.script(MAX_KEYS, wpkh=False)
        if kind == "sh-wsh":
            return "sh(wsh(%s))" % self.script(MAX_KEYS, wpkh=False)
        key = self.key(taproot=True)
        if kind == "tr":
            return "tr(%s)" % key
        scripts = rng.choice([1, 2, 3, rng.randint(1, self.left)])
        self.left -= scripts
        return "tr(%s,%s)" % (key, self.tree(scripts))

    def damage(self, text):
        """A small change that somebody could make by mistake"""
        rng, position = self.rng, self.rng.randrange(len(text))
        kind = rng.randrange(9)
        if kind == 0:
            return text[:position] + text[position + 1:]
        if kind == 1:
            return text[:position] + text[position] + text[position:]
        if kind == 2:
            return text[:position] + rng.choice("()[]{}<>,;/*'hHp0129 ax") + text[position:]
        if kind == 3:
            return text[:position] + rng.choice("()[]{}<>,;/*'hHp0129 ax") + text[position + 1:]
        if kind == 4:
            return rng.choice(["sh(%s)", "wsh(%s)", "sh(wsh(%s))", "tr(%s)", "pk(%s)", "%s)", "(%s", "{%s}"]) % text
        if kind == 5:
            names = ["pk(", "pkh(", "wpkh(", "sh(", "wsh(", "tr(", "multi(", "sortedmulti(", "multi_a(", "sortedmulti_a(", "addr(", "raw("]
            return re.sub(r"\w+\(", lambda match: rng.choice(names) if rng.random() < 0.5 else match[0], text)
        # another number, or a part between two signs moved to another place
        parts = re.split(r"([(){},/<>;\[\]])", text)
        numbers = [i for i, part in enumerate(parts) if re.fullmatch(r"\d{1,10}[h']?", part)]
        if kind == 6 and numbers:
            parts[rng.choice(numbers)] = rng.choice(["0", "1", "3", "17", "00", "2147483647", "2147483648", "4294967296", "-1", "1hh", "*", "", "<0;1>", "<1;1>", "<0;1;2>"])
        else:
            i, j = rng.randrange(len(parts)), rng.randrange(len(parts))
            parts[i], parts[j] = parts[j], parts[i]
        return "".join(parts)


def without_checksum(text):
    return text.split("#")[0]


def with_h(text):
    return text.replace("'", "h")


class Comparison:
    def __init__(self, node, libbtc):
        self.node, self.libbtc = node, libbtc
        self.addresses = self.no_address = self.no_key = self.rewritten = 0
        self.both_accept = self.both_refuse = self.unsupported = 0

    def fail(self, reason, text, *more):
        sys.exit("ERROR: %s\n  %s\n%s" % (reason, text, "\n".join("  %s" % (value,) for value in more)))

    def core_info(self, text):
        """None if Bitcoin Core refuses it"""
        try:
            return self.node.rpc("getdescriptorinfo", text)
        except RPCError:
            return None

    def core_addresses(self, text, is_range, paths, index):
        """A list with the address for each path, or the message of the error"""
        try:
            result = self.node.rpc("deriveaddresses", text, *([[index, index]] if is_range else []))
        except RPCError as e:
            return str(e)
        return [addresses[0] for addresses in result] if paths == 2 else result

    def compare_addresses(self, text, checked, index):
        """checked: the answer of libbtc for the text. Both have to give the same addresses, or no address for the same reason"""
        complete, is_range, paths, ours = checked[0], checked[1] == "1", int(checked[2]), checked[6:]
        core = self.core_addresses(complete, is_range, paths, index)
        if isinstance(core, str):
            expected = {"Cannot derive script without private keys": NO_KEY, "Descriptor does not have a corresponding address": UNSUPPORTED}.get(core)
            # Bitcoin Core stops at the first path, so the others can be better
            if expected is None or not any(is_error(address) and error_number(address) == expected for address in ours):
                self.fail("no address from Bitcoin Core: " + core, text, *ours)
            self.no_key += expected == NO_KEY
            self.no_address += expected == UNSUPPORTED
        elif core != ours:
            self.fail("other addresses at index %d" % index, text, *(core + ours))
        else:
            self.addresses += len(core)

    def compare_valid(self, text, index):
        """Everything about a descriptor that both have to accept. Returns the answer of libbtc"""
        info = self.core_info(text)
        checked = self.libbtc.read(text, index)
        if info is None or isinstance(checked, int):
            self.fail("refused by %s" % ("Bitcoin Core" if info is None else "libbtc, error %d" % checked), text)
        complete, is_range, paths, is_private, public, private = checked[:6]
        if "#" + info["checksum"] != complete[-9:]:
            self.fail("another checksum", text, info["checksum"], complete[-8:])
        if info["isrange"] != (is_range == "1") or info["hasprivatekeys"] != (is_private == "1") or len(info.get("multipath_expansion", [0])) != int(paths):
            self.fail("not the same properties", text, info, *checked[:4])
        self.compare_addresses(text, checked, index if is_range == "1" else 0)

        # what libbtc writes
        if is_error(public) != (is_private == "1" and has_hardened_choice(text)):
            self.fail("wrong public text", text, public)
        if is_error(private) != (is_private == "0"):
            self.fail("wrong private text", text, private)
        for written, has_private in ((public, False), (private, True)):
            if is_error(written):
                continue
            info = self.core_info(written)
            if info is None or info["hasprivatekeys"] != has_private or "#" + info["checksum"] != written[-9:]:
                self.fail("Bitcoin Core reads something else", text, written, info)
            again = self.libbtc.read(written, index)
            if not has_private and not re.search(r"/\*h", written) or has_private:
                if again[6:] != checked[6:]:
                    self.fail("the written text has other addresses", text, written)
                self.compare_addresses(written, again, index if is_range == "1" else 0)
            # Bitcoin Core writes the same text
            if not has_private and paths == "1" and info["descriptor"] != written:
                self.fail("Bitcoin Core writes another public text", text, written, info["descriptor"])
            self.rewritten += 1
        return checked

    def compare_answer(self, text, index):
        """A text that can be damaged"""
        info, ours = self.core_info(text), self.libbtc.read(text, index)
        if ours == UNSUPPORTED:
            self.unsupported += 1  # the limits of libbtc, or something like musig. The answer of Bitcoin Core doesn't matter
        elif (info is None) != isinstance(ours, int):
            self.fail("only %s accepts it" % ("libbtc" if info is None else "Bitcoin Core"), text, ours)
        elif info is None:
            self.both_refuse += 1
        else:
            self.both_accept += 1
            self.compare_valid(text, index)


def has_hardened_choice(text):
    """There is a private key with a hardened step in <> or behind it, but without a hardened star. This has no public text"""
    for key in re.findall(r"tprv\w+((?:/[^,(){}]*)?)", with_h(text)):
        if "<" in key and "h" in key[key.index("<"):] and not key.endswith("*h"):
            return True
    return False


def split_paths(text):
    """The descriptors for both values of <a;b>"""
    return [re.sub(r"<(\w+);(\w+)>", r"\%d" % path, text) for path in (1, 2)] if "<" in text else [text]


def compare_wallet(compare, texts):
    """The wallet of Bitcoin Core calculates hardened steps like btc_descriptor_to_text(), which getdescriptorinfo doesn't do"""
    requests, public_texts, expected = [], [], []
    for text in texts:
        checked = compare.libbtc.read(text)
        complete, is_range, _, is_private, public = checked[:5]
        if is_private == "1" and not is_error(public):
            requests.append({"desc": complete, "timestamp": "now", **({"range": [0, 0]} if is_range == "1" else {})})
            public_texts.append(without_checksum(public))
    compare.node.rpc("createwallet", "normalized", False, True)
    results = compare.node.rpc("importdescriptors", requests, wallet="normalized")
    for request, public, result in zip(requests, public_texts, results):
        if result["success"]:
            expected += split_paths(public)
        elif "Probably because of hardened derivations" not in result["error"]["message"]:
            compare.fail("the wallet of Bitcoin Core doesn't import it", request["desc"], result)
    core = {without_checksum(row["desc"]) for row in compare.node.rpc("listdescriptors", wallet="normalized")["descriptors"]}
    if core != set(expected):
        compare.fail("the wallet of Bitcoin Core writes other public texts", "only libbtc:", *(set(expected) - core), "only Bitcoin Core:", *(core - set(expected)))
    return len(core)


def compare_accounts(node, libbtc, rng):
    """Bitcoin Core can only watch with the public texts. It has to find the coins on the addresses of libbtc"""
    node.rpc("createwallet", "miner")
    miner = node.rpc("getnewaddress", wallet="miner")
    node.rpc("generatetoaddress", 101, miner)
    xprv = libbtc.call("keys", rng.getrandbits(256).to_bytes(32, "big").hex())[0]
    kinds = ["legacy", "p2sh-segwit", "bech32", "bech32m"]  # in the order of btc_address_type
    payments = {}
    for account in (0, 7):
        wallet = "account-%d" % account
        node.rpc("createwallet", wallet, True, True)
        texts = [libbtc.call("account", xprv, address_type, account) for address_type in range(4)]
        results = node.rpc("importdescriptors", [{"desc": public, "timestamp": "now", "range": [0, 5], "active": True} for public, _ in texts], wallet=wallet)
        if not all(result["success"] for result in results):
            sys.exit("ERROR: the account isn't imported: %s, %s" % (texts, results))
        payments[wallet] = {}
        for (public, private), kind in zip(texts, kinds):
            for index in (0, 3):
                for address in libbtc.read(public, index)[6:]:
                    payments[wallet][address] = (len(payments[wallet]) + 1) / 1000
                if libbtc.read(private, index)[6:] != libbtc.read(public, index)[6:]:
                    sys.exit("ERROR: other addresses for the private text of an account")
            # path 0 is for receiving, and 1 for change
            for path, address in enumerate((node.rpc("getnewaddress", "", kind, wallet=wallet), node.rpc("getrawchangeaddress", kind, wallet=wallet))):
                index = int(node.rpc("getaddressinfo", address, wallet=wallet)["hdkeypath"].split("/")[-1])
                if libbtc.read(public, index)[6 + path] != address:
                    sys.exit("ERROR: account %s has another address for path %d" % (public, path))
    node.rpc("sendmany", "", {address: amount for expected in payments.values() for address, amount in expected.items()}, wallet="miner")
    node.rpc("generatetoaddress", 1, miner)
    for wallet, expected in payments.items():
        found = {coin["address"]: coin["amount"] for coin in node.rpc("listunspent", wallet=wallet)}
        if len(expected) != 16 or found != expected:
            sys.exit("ERROR: %s, expected %s, found %s" % (wallet, expected, found))
    return sum(len(expected) for expected in payments.values())


def compare_default_accounts(node, libbtc):
    """A new wallet of Bitcoin Core has the same four accounts, with a random master key"""
    private = node.rpc("listdescriptors", True, wallet="miner")["descriptors"]
    xprv = {re.search(r"tprv\w+", row["desc"])[0] for row in private}
    if len(xprv) != 1:
        sys.exit("ERROR: more than one master key: %s" % private)
    core = sorted(without_checksum(row["desc"]) for row in node.rpc("listdescriptors", wallet="miner")["descriptors"])
    ours = [libbtc.call("account", *xprv, address_type, 0)[0] for address_type in range(4)]
    if core != sorted(text for public in ours for text in split_paths(without_checksum(public))):
        sys.exit("ERROR: the accounts of Bitcoin Core are different: %s, %s" % (core, ours))


def limits(keys):
    """One key less and one more than allowed"""
    compressed, uncompressed = [key[3] for key in keys], [key[4] for key in keys]
    for name in ("multi", "sortedmulti"):
        for before, after, kind, count in (("", "", compressed, 3), ("", "", uncompressed, 3), ("sh(", ")", compressed, 15), ("sh(", ")", uncompressed, 7),
                                           ("wsh(", ")", compressed, 15), ("sh(wsh(", "))", compressed, 15)):
            for keys_used in (count, count + 1):
                yield "%s%s(%d,%s)%s" % (before, name, count, ",".join(kind[:keys_used]), after)


FIXED = [
    # exceptions and limits, some of them are different in Bitcoin Core and don't belong into the comparison of random texts
    "raw()", "raw(6a)", "raw(6A)", "raw(6a6)", "raw(" + "6a" * 520 + ")", "addr()",
    "addr(bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080)", "addr(BCRT1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KYGT080)",
    "addr(bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4)", "addr(2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2)", "sh(addr(2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2))",
]


def main():
    build_dir = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "build")
    total = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else random.randrange(2**32)
    bitcoind = find_bitcoind()
    helper = os.path.join(build_dir, "regtest_descriptor_helper")
    if not os.path.isfile(helper):
        sys.exit("ERROR: %s doesn't exist, build it first" % helper)
    print("random seed: %d" % seed, flush=True)
    rng = random.Random(seed)

    with tempfile.TemporaryDirectory(prefix="libbtc-regtest-", ignore_cleanup_errors=True) as datadir:
        node = Node(bitcoind, datadir, ["-listen=0", "-keypool=1", "-fallbackfee=0.0001", "-unsafesqlitesync"])
        libbtc = Libbtc(helper)
        try:
            node.wait_until_ready()
            compare = Comparison(node, libbtc)
            generator = Generator(rng, libbtc)
            texts = []
            for i in range(total):
                texts.append(generator.descriptor())
                index = rng.choice([0, 1, 1000, LARGEST, rng.randrange(2**31)])
                compare.compare_valid(texts[-1], index)
                compare.compare_answer(generator.damage(texts[-1]), index)
                if (i + 1) % 10000 == 0:
                    print("%d descriptors" % (i + 1), flush=True)
            for text in FIXED + list(limits(generator.keys)):
                compare.compare_answer(text, 0)
            normalized = compare_wallet(compare, texts[:300])
            coins = compare_accounts(node, libbtc, rng)
            compare_default_accounts(node, libbtc)
            print("The same as %s, for %d descriptors:" % (node.rpc("getnetworkinfo")["subversion"], total))
            print("  %d addresses. %d times, there is no address for this script, and %d times, a private key is missing" % (compare.addresses, compare.no_address, compare.no_key))
            print("  %d written texts, and %d public ones from the wallet" % (compare.rewritten, normalized))
            print("  damaged ones: both accept %d and refuse %d. libbtc doesn't support %d" % (compare.both_accept, compare.both_refuse, compare.unsupported))
            print("  %d payments to accounts found. The four accounts of a new wallet are the same" % coins)
        finally:
            node.stop()
            libbtc.process.stdin.close()
            libbtc.process.wait()


if __name__ == "__main__":
    main()
