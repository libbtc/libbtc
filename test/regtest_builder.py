#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Sends transactions of the transaction builder (btc/txbuilder.h) to Bitcoin Core.

Usage: BITCOIND=<path of bitcoind> regtest_builder.py [build directory]

The node has to accept and mine them. It also has its own opinion about the size, the
fee and the dust limit, and the builder has to agree with it.

The node runs in a temporary directory, without connections to other nodes and
without a wallet. An existing node on the same computer isn't touched.
"""

import os, random, shutil, subprocess, sys, tempfile

from regtest_node import Node, find_bitcoind

TYPES = ["P2PKH", "P2SH-P2WPKH", "P2WPKH", "P2TR"]
KEYS = ["21" * 32, "22" * 32, "23" * 32]  # everybody knows these keys, never use them anywhere else
COIN = 100000000
VALUE = 100000  # of each output that is spent
RANDOM_TESTS = 60
# The builder expects ECDSA signatures of 71 bytes. Almost all have that, a shorter one is rare
MAX_SHORTER = {"P2PKH": 6, "P2SH-P2WPKH": 2, "P2WPKH": 2, "P2TR": 0}


def main():
    bitcoind = find_bitcoind()
    helper = os.path.join(sys.argv[1] if len(sys.argv) > 1 else ".", "regtest_builder_helper")
    if not os.path.isfile(helper):
        sys.exit("ERROR: %s not found, use the build directory as the argument" % helper)

    datadir = tempfile.mkdtemp(prefix="libbtc-regtest-")
    node = Node(bitcoind, datadir, ["-listen=0", "-disablewallet", "-acceptnonstdtxn=0"])
    try:
        node.wait_until_ready()
        print("node:", node.rpc("getnetworkinfo")["subversion"])
        failed = Tests(node, helper).run()
    finally:
        node.stop()
        shutil.rmtree(datadir)
    sys.exit(1 if failed else 0)


class Tests:
    def __init__(self, node, helper):
        self.node, self.helper = node, helper
        self.failed = self.accepted = self.refused = 0
        self.addresses = [dict(zip(TYPES, self.run_helper(["addresses", key]).split())) for key in KEYS]
        self.type_of = {address: t for key in self.addresses for t, address in key.items()}
        self.coins = {t: [] for t in TYPES}

    def run_helper(self, args, text=""):
        return subprocess.run([self.helper] + args, input=text, check=True, stdout=subprocess.PIPE, universal_newlines=True).stdout

    def build(self, inputs, calls, keys=KEYS):
        """returns (fee, change, vsize, tx) or the error"""
        lines = ["input %s %d %d %s" % i for i in inputs] + calls + ["key " + key for key in keys]
        result = self.run_helper(["sign"], "\n".join(lines) + "\n").strip()
        if result.startswith("error: "):
            return result
        fee, change, vsize, tx = result.split()
        return int(fee), int(change), int(vsize), tx

    def check(self, name, ok, details=""):
        if not ok:
            print("FAILED  %s: %s" % (name, details))
            self.failed += 1
        return ok

    def accept(self, name, inputs, calls, rate=None, verbose=True):
        """The node has to accept the transaction, and to agree with the numbers of the builder"""
        result = self.build(inputs, calls)
        if not self.check(name, isinstance(result, tuple), result):
            return None
        fee, change, vsize, tx = result
        answer = self.node.rpc("testmempoolaccept", [tx], 0)[0]
        if not self.check(name, answer["allowed"], answer):
            return None
        node_vsize, node_fee = answer["vsize"], round(answer["fees"]["base"] * COIN)
        shorter = sum(MAX_SHORTER[self.type_of[i[3]]] for i in inputs) + 1
        ok = self.check(name, node_fee == fee, "fee %d, node: %d" % (fee, node_fee))
        ok &= self.check(name, 0 <= vsize - node_vsize <= shorter, "size %d, node: %d" % (vsize, node_vsize))
        if rate is not None:
            ok &= self.check(name, node_fee * 1000 >= rate * node_vsize, "fee %d for %d vB is too low" % (fee, node_vsize))
            # with a change output, the fee isn't higher than necessary either
            if change:
                ok &= self.check(name, fee == -(-rate * vsize // 1000), "fee %d for %d vB is too high" % (fee, vsize))
        outputs = [round(o["value"] * COIN) for o in self.node.rpc("decoderawtransaction", tx)["vout"]]
        ok &= self.check(name, sum(outputs) + fee == sum(i[2] for i in inputs), "wrong sum")
        ok &= self.check(name, not change or change in outputs, "change %d, node: %s" % (change, outputs))
        if ok:
            txid = self.node.rpc("sendrawtransaction", tx, 0)
            self.accepted += 1
            if verbose:
                print("ok      %s: %d vB, fee %d" % (name, node_vsize, fee))
            return txid
        return None

    def refuse(self, name, reason, inputs, calls):
        """The builder creates the transaction, but the node has to refuse it"""
        result = self.build(inputs, calls)
        if self.check(name, isinstance(result, tuple), result):
            answer = self.node.rpc("testmempoolaccept", [result[3]], 0)[0]
            if self.check(name, reason in answer.get("reject-reason", ""), answer):
                print("ok      %s: refused, %s" % (name, reason))
                self.refused += 1

    def mine(self, count=1):
        self.node.rpc("generatetoaddress", count, self.addresses[0]["P2TR"])
        self.check("mining", not self.node.rpc("getrawmempool"), "transactions left")

    def get_coins(self):
        """300 outputs of each type, with different keys"""
        address = self.addresses[0]["P2TR"]
        blocks = self.node.rpc("generatetoaddress", 101, address)
        coinbase = self.node.rpc("getblock", blocks[0])["tx"][0]
        outputs = [self.addresses[i % 3][t] for i in range(300) for t in TYPES]
        txid = self.accept("1201 outputs", [(coinbase, 0, 50 * COIN, address)],
                           ["output %s %d" % (a, VALUE) for a in outputs] + ["change %s 2000" % address], 2000)
        if not txid:
            sys.exit("ERROR: no coins")
        # the change is at a random position, all others are in the same order
        paid = [(o["n"], o["scriptPubKey"]["address"]) for o in self.node.rpc("getrawtransaction", txid, True)["vout"] if round(o["value"] * COIN) == VALUE]
        self.check("order of the outputs", [a for _, a in paid] == outputs, "different")
        for vout, a in paid:
            self.coins[self.type_of[a]].append((txid, vout, VALUE, a))
        self.mine()

    def take(self, t, count=1):
        coins, self.coins[t] = self.coins[t][:count], self.coins[t][count:]
        assert len(coins) == count
        return coins

    def run(self):
        self.get_coins()
        target = self.addresses[2]
        change = "change %s 3000" % self.addresses[1]["P2TR"]
        for t in TYPES:
            self.accept("one %s input" % t, self.take(t), ["output %s 50000" % target[t], change], 3000)
        self.accept("all types together", sum((self.take(t) for t in TYPES), []), ["output %s 250000" % target["P2WPKH"], change], 3000)
        # the number of inputs has 3 bytes from 253 on, and there are empty witnesses for P2PKH
        self.accept("260 inputs", sum((self.take(t, 65) for t in TYPES), []), [change], 3000)
        self.accept("without change", self.take("P2WPKH"), ["output %s 99000" % target["P2TR"]])
        self.accept("only a change output", self.take("P2TR"), [change], 3000)
        self.accept("change below the dust limit", self.take("P2TR"), ["output %s 99500" % target["P2WPKH"], change], 3000)
        self.accept("with data", self.take("P2TR"), ["output %s 50000" % target["P2WPKH"], "data " + "61" * 80, change], 3000)

        # the fee rate 1000 is 1 sat/vB, and fractions are possible
        for rate in (1000, 1001, 1234, 99999):
            self.accept("fee rate %d" % rate, self.take("P2TR"), ["output %s 20000" % target["P2WPKH"], "change %s %d" % (target["P2TR"], rate)], rate)

        height = self.node.rpc("getblockcount")
        output = "output %s 90000" % target["P2WPKH"]
        self.accept("lock time of the next block", self.take("P2TR"), [output, "locktime %d" % height])
        self.accept("against fee sniping", self.take("P2TR"), [output, "height %d" % height])
        self.refuse("lock time one block later", "non-final", self.take("P2TR"), [output, "locktime %d" % (height + 1)])
        self.accept("lock time that is not active", self.take("P2TR"), [output, "locktime %d" % (height + 1), "sequence 4294967295"])
        self.mine()

        # a transaction can be replaced, and the replacement has a higher fee
        coin = self.take("P2WPKH")
        first = self.accept("first transaction", coin, [output])
        second = self.accept("replacement with a higher fee", coin, ["output %s 80000" % target["P2WPKH"]])
        self.check("replacement", self.node.rpc("getrawmempool") == [second] and first != second, "still there")
        self.mine()

        # The builder leaves out a change output below the dust limit. The node has to have the same limit
        for t in TYPES:
            self.dust(t)
        self.random_tests()
        self.mine()

        print("%d transactions accepted, %d refused as expected" % (self.accepted, self.refused) if not self.failed else "%d FAILED" % self.failed)
        return self.failed

    def dust(self, t):
        """finds the smallest change output of the builder"""
        limit, change = None, "change %s 1000" % self.addresses[1][t]
        coin = self.take("P2TR")
        for amount in range(98900, 99900):
            result = self.build(coin, ["output %s %d" % (self.addresses[2]["P2WPKH"], amount), change])
            if not isinstance(result, tuple) or not result[1]:
                break
            limit, last = result[1], amount
        if self.check("dust limit of " + t, limit, "no change output"):
            self.accept("change of %d, the dust limit of %s" % (limit, t), coin, ["output %s %d" % (self.addresses[2]["P2WPKH"], last), change], 1000)
            # the same limit for the other outputs. The node agrees if the builder is told to do it anyway
            coin, output = self.take("P2TR"), "output %s %d" % (self.addresses[2][t], limit - 1)
            result = self.build(coin, [output])
            self.check("output of %d for %s" % (limit - 1, t), result == "error: the amount is below the dust limit", result)
            self.refuse("output of %d for %s" % (limit - 1, t), "dust", coin, ["dust", output])

    def random_tests(self):
        rng = random.Random(1)
        before = self.accepted
        for i in range(RANDOM_TESTS):
            inputs = sum((self.take(rng.choice(TYPES)) for _ in range(rng.randint(1, 8))), [])
            total = sum(i[2] for i in inputs)
            rate, calls = rng.randint(1000, 20000), []
            count = rng.randint(0, 5)
            for _ in range(count):
                calls.append("output %s %d" % (rng.choice(self.addresses)[rng.choice(TYPES)], rng.randint(1000, total // 2 // count)))
            if rng.random() < 0.3:
                calls.append("data " + "%02x" % rng.randrange(256) * rng.randint(1, 80))
            calls.append("change %s %d" % (rng.choice(self.addresses)[rng.choice(TYPES)], rate))
            rng.shuffle(calls)
            self.accept("random transaction %d" % i, inputs, calls, rate, verbose=False)
        print("ok      %d of %d random transactions" % (self.accepted - before, RANDOM_TESTS))


if __name__ == "__main__":
    main()
