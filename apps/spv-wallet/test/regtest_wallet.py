#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Compares bitcoin-wallet with two wallets of Bitcoin Core. One gets the private descriptor of bitcoin-wallet. For the other
one, bitcoin-wallet gets the public descriptors of Core, and only watches its addresses.

Usage: BITCOIND=<path of bitcoind> regtest_wallet.py [build directory]

Core mines blocks, pays to the addresses of bitcoin-wallet, spends these coins again and
throws blocks away. After each step, bitcoin-wallet needs the same unspent outputs as the
UTXO set of the node, and the same transactions as Core's wallet. At the end, the type, the path
and the received amount of each address have to be the same too.

The node runs in a temporary directory, without connections to other nodes. An existing
node on the same computer isn't touched.
"""

import os, random, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path[:0] = [os.path.join(ROOT, "test")]
from regtest_node import Node, RPCError, find_bitcoind, free_port

ROUNDS = 12
WATCH_ONLY = ["--wallet", "watch-only.db"]


def satoshis(text):
    return round(float(text) * 100000000)


class Tests:
    def __init__(self, node, program, directory, port):
        self.node, self.program, self.directory, self.port = node, program, directory, port
        self.failed = self.payments = self.spends = self.changes = self.reorgs = 0

    def wallet(self, *command, stdin=""):
        result = subprocess.run([self.program, "--regtest", "--ips", "127.0.0.1:%d" % self.port, *command], cwd=self.directory, input=stdin,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
        if result.returncode != 0:
            sys.exit("ERROR: %s: %s%s" % (" ".join(command), result.stdout, result.stderr))
        return result.stdout

    def check(self, name, expected, received):
        if expected != received:
            self.failed += 1
            if isinstance(expected, list): # only what is different
                expected, received = [x for x in expected if x not in received], [x for x in received if x not in expected]
            print("FAILED  %s\n  Core:           %s\n  bitcoin-wallet: %s" % (name, expected, received))

    def compare(self, step):
        # Core tells other nodes its new height a moment after it has mined a block
        self.node.rpc("syncwithvalidationinterfacequeue")
        self.compare_wallet(step, [], "same", self.descriptors)
        self.compare_wallet(step + ", watch-only", WATCH_ONLY, "core", self.core_descriptors)

    def compare_wallet(self, step, args, core_wallet, descriptors):
        self.wallet(*args, "sync")
        # Only the chain counts. Core's wallet also knows its own transactions that aren't in a block any more
        utxos = self.node.rpc("scantxoutset", "start", [{"desc": descriptor, "range": 1000} for descriptor in descriptors])
        immature = [o for o in utxos["unspents"] if o["coinbase"] and utxos["height"] - o["height"] < 100]
        # the descriptor of an output ends its path with 1/index for change
        outputs = [(o["txid"], o["vout"], satoshis(o["amount"]), utxos["height"] - o["height"] + 1, o in immature, o["desc"].split("]")[0].split("/")[-2] == "1")
                   for o in utxos["unspents"]]
        lines = [line.split("  ") for line in self.wallet(*args, "listunspent").splitlines()]
        ours = [(line[3][:64], int(line[3][65:]), satoshis(line[1].split()[0]), int(line[0]), line[-1].startswith("(new coins"), "(change)" in line) for line in lines]
        self.check(step + ", outputs", sorted(outputs), sorted(ours))
        balance = ["%.8f BTC" % utxos["total_amount"]]
        if immature:
            balance.append("%.8f BTC of it are new coins from mining, which can't be spent yet" % sum(o["amount"] for o in immature))
        self.check(step + ", balance", balance, self.wallet(*args, "getbalance").splitlines())
        # one entry for each output in Core
        txids = {tx["txid"] for tx in self.node.rpc("listtransactions", "*", 100000, wallet=core_wallet) if tx["confirmations"] > 0}
        self.check(step + ", transactions", sorted(txids), sorted(line.split("  ")[3] for line in self.wallet(*args, "listtransactions").splitlines()))

    def import_from_core(self):
        """watch the first wallet of Core, only with its public descriptors. Core has one for the addresses and one for change"""
        public = [entry["desc"] for entry in sorted(self.node.rpc("listdescriptors", wallet="core")["descriptors"], key=lambda entry: entry["internal"])
                  if entry["desc"].startswith("wpkh(") and entry["active"]]
        self.core_descriptors = public
        both = [descriptor.split("#")[0] for descriptor in public]
        self.check("descriptors of Core", (2, both[0]), (len(both), both[1].replace("/1/*", "/0/*")))
        combined = both[0].replace("/0/*", "/<0;1>/*")
        combined += "#" + self.node.rpc("getdescriptorinfo", combined)["checksum"]
        self.wallet(*WATCH_ONLY, "--birthday", "2009-01-03", "import", stdin=combined + "\n")
        self.check("public descriptor", combined + "\n", self.wallet(*WATCH_ONLY, "getdescriptor"))
        self.check("address of Core", self.node.rpc("deriveaddresses", public[0], [0, 2]), [self.wallet(*WATCH_ONLY, "getnewaddress").strip() for _ in range(3)])

    def compare_addresses(self):
        # Core doesn't know the names of the types, but P2WPKH is version 0 with 20 bytes
        lines = [line.split() for line in self.wallet("listaddresses", "--details").splitlines()]
        for address, received, _, address_type, path in lines:
            core = self.node.rpc("getaddressinfo", address, wallet="same")
            program = (core["witness_version"], len(core["witness_program"]) // 2)
            # with the coins from mining that can't be spent yet
            amount = "%.8f" % self.node.rpc("getreceivedbyaddress", address, 1, True, wallet="same")
            self.check("details of " + address, (True, core["hdkeypath"], (0, 20), "P2WPKH", amount), (core["ismine"], path, program, address_type, received))
            info = dict(line.split(":", 1) for line in self.wallet("addressinfo", address).splitlines())
            self.check("info of " + address, [address, address_type, path, received + " BTC", "no"], [value.strip() for value in info.values()])
        return len(lines)

    def compare_change(self):
        """the addresses for change that Core has used"""
        used = {entry["address"] for entry in self.node.rpc("listunspent", 1, 9999999, wallet="same")} - {line.split()[0] for line in self.wallet("listaddresses").splitlines()}
        for address in used:
            core = self.node.rpc("getaddressinfo", address, wallet="same")
            info = dict(line.split(":", 1) for line in self.wallet("addressinfo", address).splitlines())
            self.check("path of " + address, (True, core["hdkeypath"]), (core["ischange"], info["path"].strip()))
            self.check("branch of " + address, True, "/1h/0h/1/" in core["hdkeypath"])
        return len(used)

    def run(self):
        random.seed(1)
        rpc = self.node.rpc
        rpc("createwallet", "core")
        core_address = rpc("getnewaddress", wallet="core")
        rpc("generatetoaddress", 101, core_address)

        self.import_from_core()

        # the same key in both
        self.wallet("create", stdin="password\n")
        private = self.wallet("getdescriptor", "--private", stdin="password\n").strip()
        self.check("checksum", rpc("getdescriptorinfo", private.split("#")[0])["checksum"], private.split("#")[1])
        private = private.split("#")[0]
        rpc("createwallet", "same", False, True)
        # the addresses, and those for change
        self.descriptors = [private.replace("<0;1>", str(branch)) for branch in range(2)]
        self.descriptors = [descriptor + "#" + rpc("getdescriptorinfo", descriptor)["checksum"] for descriptor in self.descriptors]
        imported = rpc("importdescriptors", [{"desc": descriptor, "timestamp": "now", "active": True, "internal": branch == 1, "range": 1000}
                                             for branch, descriptor in enumerate(self.descriptors)], wallet="same")
        self.check("import", [True, True], [result["success"] for result in imported])
        descriptor = self.descriptors[0]

        addresses = [self.wallet("getnewaddress").strip() for _ in range(5)]
        self.check("addresses", rpc("deriveaddresses", descriptor, [0, 4]), addresses)
        self.compare("start")

        # new coins, which can be spent after 100 blocks
        rpc("generatetoaddress", 1, addresses[0])
        self.compare("mined")
        rpc("generatetoaddress", 99, core_address)
        self.compare("99 blocks later")
        rpc("generatetoaddress", 1, core_address)
        self.compare("100 blocks later")

        # the addresses that this file hasn't given out yet, up to the end of the window
        rpc("sendtoaddress", rpc("deriveaddresses", descriptor, [104, 104])[0], 0.5, wallet="core")
        rpc("generatetoaddress", 1, core_address)
        self.compare("end of the window")
        addresses.append(self.wallet("getnewaddress").strip())
        self.check("address after the window", rpc("deriveaddresses", descriptor, [105, 105]), addresses[-1:])

        for i in range(ROUNDS):
            for _ in range(random.randrange(1, 5)):
                rpc("sendtoaddress", random.choice(addresses), random.randrange(10000, 100000000) / 100000000, wallet="core")
                self.payments += 1
            for _ in range(random.randrange(0, 3)):
                # Core selects one of its addresses for change, or it is one that was given out. Both can be spent before
                # they are in a block
                options = {"include_unsafe": True}
                if random.randrange(3) == 0:
                    options["change_address"] = random.choice(addresses)
                else:
                    self.changes += 1
                rpc("send", [{core_address: random.randrange(10000, 1000000) / 100000000}], None, "unset", 2, options, wallet="same")
                self.spends += 1
            rpc("generatetoaddress", random.randrange(1, 4), random.choice([core_address, addresses[0]]))
            self.compare("round %d" % i)
            if i % 3 == 2:
                # throw away some blocks, and mine others. Some transactions get into them, others don't
                depth = random.randrange(1, 5)
                height = rpc("getblockcount")
                rpc("invalidateblock", rpc("getblockhash", height - depth + 1))
                # to a new address, otherwise it could be the same block again
                rpc("generateblock", rpc("getnewaddress", wallet="core"), [])
                rpc("generatetoaddress", depth, core_address)
                self.compare("round %d, %d other blocks" % (i, depth))
                self.reorgs += 1
                # send the ones that aren't in a block any more again
                for entry in rpc("listtransactions", "*", 100000, wallet="same"):
                    if entry["confirmations"] == 0 and entry["txid"] not in rpc("getrawmempool"):
                        try:
                            rpc("sendrawtransaction", rpc("gettransaction", entry["txid"], wallet="same")["hex"])
                        except RPCError:
                            pass  # it needs one of the others, or coins that don't exist any more
        self.check("number of addresses", 106, self.compare_addresses())
        self.check("there is change", True, self.compare_change() > 0)
        print("%d payments, %d spends (%d with an address for change) and %d reorganizations, %d failed checks" %
              (self.payments, self.spends, self.changes, self.reorgs, self.failed))
        return self.failed


def main():
    bitcoind = find_bitcoind()
    program = os.path.abspath(os.path.join(sys.argv[1] if len(sys.argv) > 1 else ".", "bitcoin-wallet"))
    if not os.path.isfile(program):
        sys.exit("ERROR: %s not found, use the build directory as the argument" % program)
    directory = tempfile.mkdtemp(prefix="libbtc-regtest-")
    os.mkdir(os.path.join(directory, "node"))
    os.mkdir(os.path.join(directory, "wallet"))
    port = free_port()
    node = Node(bitcoind, os.path.join(directory, "node"),
                ["-listen=1", "-bind=127.0.0.1:%d" % port, "-listenonion=0", "-discover=0", "-fallbackfee=0.0001"])
    try:
        node.wait_until_ready()
        print("node:", node.rpc("getnetworkinfo")["subversion"])
        failed = Tests(node, program, os.path.join(directory, "wallet"), port).run()
    finally:
        node.stop()
        shutil.rmtree(directory)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
