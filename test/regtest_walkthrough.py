#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A tour through libbtc, checked by Bitcoin Core on a private test network.

Usage: BITCOIND=<path of bitcoind> regtest_walkthrough.py [build directory] [--markdown FILE]

It is a test and a document: every step is explained, runs one of libbtc's tools and
compares the result with Bitcoin Core. --markdown writes the same text to a file, but
only if all checks pass. This is how doc/regtest-walkthrough.md is made.

It needs a build with -DWITH_NET=ON. The node runs in a temporary directory and only
accepts connections from this computer. An existing node isn't touched. The keys are
new in each run.
"""

import argparse, json, os, re, shlex, shutil, subprocess, sys, tempfile

from regtest_node import Node, RPCError, find_bitcoind, free_port

COIN = 100000  # satoshis in each output that Core pays to libbtc
FEE = 1000
TOOLS = ("bitcointool", "bitcoin-send-tx", "bitcoin-spv")

# name, the number in the path (BIP44, 49, 84 and 86), descriptor of Bitcoin Core
TYPES = (
    ("p2pkh", 44, "pkh(%s)"),
    ("p2sh-p2wpkh", 49, "sh(wpkh(%s))"),
    ("p2wpkh", 84, "wpkh(%s)"),
    ("p2tr", 86, "tr(%s)"),
)

# the names of the types in bitcointool -c hddescriptor
DESCRIPTOR_TYPES = {"p2pkh": "pkh", "p2sh-p2wpkh": "sh-wpkh", "p2wpkh": "wpkh", "p2tr": "tr"}

# the names of script types: Bitcoin Core, libbtc
SCRIPT_TYPES = {
    "pubkeyhash": "TX_PUBKEYHASH",
    "scripthash": "TX_SCRIPTHASH",
    "witness_v0_keyhash": "TX_WITNESS_V0_PUBKEYHASH",
    "witness_v1_taproot": "TX_WITNESS_V1_TAPROOT",
    "nulldata": "TX_NULL_DATA",
}


class CheckFailed(Exception):
    pass


def shorten(text):
    """Transactions are too long to read. Keys, addresses and hashes stay complete."""
    return re.sub(r"\b([0-9a-f]{32})[0-9a-f]{68,}([0-9a-f]{16})\b", r"\1...\2", text)


def field(output, name):
    """The value of a line like "name: value" in the output of a tool"""
    match = re.search("^%s: (.*)$" % re.escape(name), output, re.M)
    if not match:
        raise CheckFailed('"%s" is missing in the output:\n%s' % (name, output))
    return match.group(1)


def satoshis(bitcoins):
    return round(bitcoins * 100000000)


class Walkthrough:
    def __init__(self, node, p2p_port, build_dir, work_dir):
        self.node, self.build_dir, self.work_dir = node, build_dir, work_dir
        self.peer = "127.0.0.1:%d" % p2p_port
        self.lines = []
        self.checks = 0

    # ---- the document ----

    def write(self, text=""):
        print(text, flush=True)
        self.lines.append(text)

    def chapter(self, title):
        self.write("## " + title + "\n")

    def explain(self, text):
        # one line for each paragraph or item, as in the other documents
        for paragraph in text.strip().split("\n\n"):
            lines = [line.strip() for line in paragraph.split("\n")]
            if lines[0].startswith("* "):
                self.write("\n".join(lines) + "\n")
            else:
                self.write(" ".join(lines) + "\n")

    def example(self, command, output):
        self.write("```\n$ %s\n%s\n```\n" % (shorten(command), shorten(output.strip())))

    def table(self, header, rows):
        self.write("\n".join("| " + " | ".join(str(cell) for cell in row) + " |" for row in [header, ["---"] * len(header)] + rows) + "\n")

    def check(self, what, result, expected):
        """Stops at the first difference"""
        if result != expected:
            raise CheckFailed("%s\n  result:   %s\n  expected: %s" % (what, result, expected))
        self.checks += 1
        self.write("✓ %s\n" % what)

    # ---- the two sides ----

    def tool(self, *args, show=True, expected_code=0):
        """Runs a tool of libbtc. show: True, False, or a function that selects the lines for the document"""
        args = [str(arg) for arg in args]
        command = " ".join(shlex.quote(arg) for arg in args)
        try:
            result = subprocess.run([os.path.join(self.build_dir, args[0])] + args[1:], cwd=self.work_dir, timeout=60,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        except subprocess.TimeoutExpired as e:
            raise CheckFailed("%s\n  no result after 60 seconds\n%s" % (command, (e.stdout or b"").decode(errors="replace"))) from e
        if result.returncode != expected_code:
            raise CheckFailed("%s\n  exit code %d\n%s%s" % (command, result.returncode, result.stdout, result.stderr))
        if show:
            self.example(command, show(result.stdout) if callable(show) else result.stdout)
        return result.stdout

    def core(self, method, *params, wallet=None, show=None):
        """Calls Bitcoin Core. show: None, or a function that selects a part of the result for the document"""
        try:
            result = self.node.rpc(method, *params, wallet=wallet)
        except RPCError as e:
            raise CheckFailed("%s %s\n  error of Bitcoin Core: %s" % (method, json.dumps(params), e)) from e
        if show:
            command = ["bitcoin-cli", "-regtest"] + (["-rpcwallet=" + wallet] if wallet else []) + [method]
            command += [param if isinstance(param, str) else json.dumps(param) for param in params]
            shown = show(result)
            self.example(" ".join(shlex.quote(part) for part in command), shown if isinstance(shown, str) else json.dumps(shown, indent=2))
        return result

    # ---- steps that are used more than once ----

    def mine(self):
        block = self.core("generatetoaddress", 1, self.mining_address)[0]
        # Core tells its peers the new height a moment later. Without waiting, bitcoin-spv sometimes sees no new block
        self.core("syncwithvalidationinterfacequeue")
        return block

    def core_address(self, kind="bech32"):
        return self.core("getnewaddress", "", kind, wallet="core")

    def derive(self, key, path, show=False):
        return self.tool("bitcointool", "-c", "hdderive", "--regtest", "-m", path, "-p", key, show=show)

    def create(self, coins, outputs, show=False):
        inputs = ",".join("%s:%d" % (coin["txid"], coin["vout"]) for coin in coins)
        return field(self.tool("bitcointool", "-c", "createtx", "--regtest", "--inputs", inputs, "--outputs", outputs, show=show), "unsigned TX")

    def sign(self, tx, coins, index=0, amounts=None, show=False):
        amounts = amounts or [coin["amount"] for coin in coins]
        prevouts = ",".join("%d:%s" % (amount, coin["address"]) for amount, coin in zip(amounts, coins))
        return field(self.tool("bitcointool", "-c", "sign", "--regtest", "-x", tx, "--prevouts", prevouts, "-i", index, "-p", coins[index]["wif"], show=show), "signed TX")

    def compare_decoded(self, name, tx, show=False):
        """Both programs have to read the same from a transaction. Returns the txid"""
        output = self.tool("bitcointool", "-c", "decodetx", "-x", tx, show=show)
        decoded = self.core("decoderawtransaction", tx)
        expected = ["txid: " + decoded["txid"], "version: %d" % decoded["version"], "locktime: %d" % decoded["locktime"]]
        for i, txin in enumerate(decoded["vin"]):
            expected.append("input %d txid: %s" % (i, txin["txid"]))
            expected.append("input %d: index %d, sequence %d, scriptSig %d bytes, witness %d items" % (
                i, txin["vout"], txin["sequence"], len(txin["scriptSig"]["hex"]) // 2, len(txin.get("txinwitness", []))))
        for i, out in enumerate(decoded["vout"]):
            expected.append("output %d: %d satoshis, %s" % (i, satoshis(out["value"]), SCRIPT_TYPES[out["scriptPubKey"]["type"]]))
            expected.append("output %d script: %s" % (i, out["scriptPubKey"]["hex"]))
        self.check("%s: `decodetx` and Core's `decoderawtransaction` read the same" % name, output.splitlines(), expected)
        return decoded["txid"]

    def broadcast(self, name, tx, txid, show=False):
        self.tool("bitcoin-send-tx", "--regtest", "-i", self.peer, tx, show=show)
        self.check("%s: Core has it in its mempool" % name, txid in self.core("getrawmempool"), True)

    def verdict(self, tx):
        """What Core says about a transaction, without sending it: "accepted" or the reason why not"""
        result = self.core("testmempoolaccept", [tx])[0]
        reason = result.get("reject-details") or result.get("reject-reason", "")
        return "accepted" if result["allowed"] else reason.split(", input ")[0]

    # ---- the chapters ----

    def run(self):
        version = "Bitcoin Core " + self.core("getnetworkinfo")["subversion"].strip("/").split(":")[-1]
        self.write("# libbtc and Bitcoin Core: a walkthrough\n")
        self.explain("""
            This document follows some coins from the first key to the last spend. libbtc creates the keys, the addresses and the
            transactions. Bitcoin Core is the other side: it pays, checks and mines. If both agree, libbtc does it right.

            It is the output of [test/regtest_walkthrough.py](../test/regtest_walkthrough.py), made with %s. **Don't edit it.** Every
            command was really executed, and every line with a ✓ is a check that has passed. To run it yourself, see
            [Testing](testing.md#walkthrough-with-bitcoin-core).

            Transactions are shortened with `...`. All amounts are in satoshis, 100,000,000 of them are one bitcoin.

            **The private keys in this document are public. Never use them for real coins.**
            """ % version)
        self.network()
        self.keys()
        self.other_direction()
        self.funding()
        self.single_spends()
        self.p2p_broadcast()
        self.mixed_spend()
        self.spend_change()
        self.mistakes()
        self.spv()
        self.not_covered()
        self.write("All %d checks have passed." % self.checks)

    def network(self):
        self.chapter("1. A private network")
        self.explain("""
            `regtest` is a mode of Bitcoin Core for tests. The network consists only of this one node, there are no real coins, and a
            new block takes no time to mine. Apart from that, the rules are those of the main network.

            The node needs a wallet, and coins to spend. Every block pays 50 bitcoins to its miner, but they can only be spent
            after 100 more blocks. So 101 blocks are needed to get the first 50 bitcoins.
            """)
        self.core("createwallet", "core", show=lambda r: r)
        self.mining_address = self.core_address()
        self.core("generatetoaddress", 101, self.mining_address, show=lambda r: "[ %d block hashes ]" % len(r))
        balance = self.core("getbalance", wallet="core", show=str)
        self.check("Core has 50 bitcoins", satoshis(balance), 50 * 100000000)

    def keys(self):
        self.chapter("2. Keys and addresses")
        self.explain("""
            A wallet doesn't store thousands of keys. It stores one master key and derives all others from it (BIP32). libbtc
            creates a random one:
            """)
        self.master = field(self.tool("bitcointool", "-c", "hdgenmaster", "--regtest"), "masterkey")
        self.explain("""
            The path says which key is derived. Wallets agree on `m / type / network / account / change / index`, so that another
            wallet finds the same coins with the same master key. The network is 1 for all test networks. The `h` marks a hardened
            step, which is only possible with the private key.

            This is the first key for P2WPKH (BIP84):
            """)
        self.derive(self.master, "m/84h/1h/0h/0/0", show=True)
        self.explain("""
            The tool prints all four types of addresses for each key. An address is a short form of the script that locks the
            coins. By convention, each type uses keys from its own path:
            """)
        self.table(["Type", "Path", "The output contains", "First address"],
                   [[name, "`m/%dh/1h/0h/0/0`" % purpose, content, "`%s`" % self.address(name, purpose, 0)] for (name, purpose, _), content in zip(TYPES, (
                       "the hash of the public key", "the hash of a script, which contains the hash of the public key",
                       "the hash of the public key", "a tweaked public key"))])
        self.explain("""
            Now the important part. The extended **public** key of the account (`m/84h/1h/0h`) can derive the same addresses, but no private
            key. A [descriptor](descriptors.md) is a line of text with this key, where it comes from, and the type of the addresses:
            """)
        self.account("p2wpkh", show=True)
        self.explain("""
            `<0;1>` stands for the addresses for receiving and those for change, and the end is a checksum. We give this text to
            Bitcoin Core, once for each type. It is a wallet that can watch the coins, but not spend them.
            """)
        self.core("createwallet", "watch", True, True, show=lambda r: r)
        imports = []
        for name, purpose, _ in TYPES:
            descriptor = self.account(name)
            show = name == "p2wpkh"
            derived = self.core("deriveaddresses", descriptor, [0, 2], show=(lambda r: r) if show else None)
            private = [[self.address(name, purpose, i, change) for i in range(3)] for change in (0, 1)]
            self.check("%s: Core derives the same addresses as libbtc, three for receiving and three for change" % name, derived, private)
            output = self.tool("bitcointool", "-c", "descriptoraddresses", "--regtest", "--range", "0-2", "--descriptor", descriptor, show=show)
            self.check("%s: libbtc gets the same from the descriptor" % name, [line.split(": ")[1] for line in output.splitlines()], private[0] + private[1])
            imports.append({"desc": descriptor, "timestamp": "now", "active": True, "range": [0, 9]})
        self.core("importdescriptors", imports[2:3], wallet="watch", show=lambda r: r)
        result = self.core("importdescriptors", imports[:2] + imports[3:], wallet="watch")
        if not all(r["success"] for r in result):
            raise CheckFailed("importdescriptors: %s" % result)

    def account(self, name, show=False):
        """The descriptor of the first account"""
        return field(self.tool("bitcointool", "-c", "hddescriptor", "--regtest", "--type", DESCRIPTOR_TYPES[name], "-p", self.master, show=show), "descriptor")

    def address(self, name, purpose, index, change=0):
        return field(self.derive(self.master, "m/%dh/1h/0h/%d/%d" % (purpose, change, index)), name + " address")

    def other_direction(self):
        self.chapter("3. The other direction")
        self.explain("""
            libbtc can also read the keys of Bitcoin Core. Core tells the path of a new address:
            """)
        address = self.core_address()
        path = self.core("getaddressinfo", address, wallet="core", show=lambda r: {"address": r["address"], "hdkeypath": r["hdkeypath"]})["hdkeypath"]
        self.explain("With the master key of Core's wallet, libbtc gets to the same address:")
        descriptors = self.core("listdescriptors", True, wallet="core")["descriptors"]
        core_master = re.match(r"wpkh\((\w+)/", next(d["desc"] for d in descriptors if d["desc"].startswith("wpkh("))).group(1)
        output = self.derive(core_master, path, show=True)
        self.check("The address of Core's wallet", field(output, "p2wpkh address"), address)

        self.explain("""
            Single keys without a master key are exchanged in the wallet import format (WIF). It has a checksum and says for which
            network the key is.
            """)
        wif = field(self.tool("bitcointool", "-c", "genkey", "--regtest"), "privatekey WIF")
        output = self.tool("bitcointool", "-c", "pubfrompriv", "--regtest", "-p", wif)
        for name, _, descriptor in TYPES:
            descriptor = descriptor % wif
            info = self.tool("bitcointool", "-c", "descriptorinfo", "--regtest", "--descriptor", descriptor, show=False)
            descriptor += field(info, "missing checksum").split(" ")[0]
            self.check("%s: Core reads the key and gets the same address" % name, self.core("deriveaddresses", descriptor), [field(output, name + " address")])

    def funding(self):
        self.chapter("4. Bitcoin Core pays libbtc")
        self.explain("""
            Core sends %s satoshis to three addresses of each type, all with one transaction. Then it mines a block.
            """ % format(COIN, ","))
        self.coins = {}
        for name, purpose, _ in TYPES:
            for i in range(3):
                derived = self.derive(self.master, "m/%dh/1h/0h/0/%d" % (purpose, i))
                self.coins[name, i] = {"address": field(derived, name + " address"), "wif": field(derived, "privatekey WIF"), "amount": COIN}
        self.core("sendmany", "", {coin["address"]: "%.8f" % (COIN / 100000000) for coin in self.coins.values()}, wallet="core", show=str)
        self.mine()
        self.explain("""
            To spend an output, a wallet has to know four things about it: the ID of the transaction, its index in there, the amount, and the script
            or address. Core can search the outputs that aren't spent yet:
            """)
        first = self.coins["p2wpkh", 0]
        self.core("scantxoutset", "start", ["addr(%s)" % first["address"]],
                  show=lambda r: [{key: u[key] for key in ("txid", "vout", "scriptPubKey", "amount")} for u in r["unspents"]])
        found = self.core("scantxoutset", "start", ["addr(%s)" % coin["address"] for coin in self.coins.values()])["unspents"]
        by_script = {unspent["scriptPubKey"]: unspent for unspent in found}
        for coin in self.coins.values():
            unspent = by_script.get(self.core("validateaddress", coin["address"])["scriptPubKey"])
            if not unspent or satoshis(unspent["amount"]) != COIN:
                raise CheckFailed("the coin of %s is missing" % coin["address"])
            coin["txid"], coin["vout"] = unspent["txid"], unspent["vout"]
        self.check("All 12 coins are there", len(found), 12)
        self.check_watched(12 * COIN)

    def check_watched(self, expected):
        balance = self.core("getbalance", wallet="watch")
        self.check("The wallet that only watches has %s satoshis" % format(expected, ","), satoshis(balance), expected)

    def single_spends(self):
        self.chapter("5. Spend one coin of each type")
        self.explain("""
            A spend has three steps: create the transaction, sign each input, and send it. Here is a complete one for P2WPKH.

            **Create.** The input is the ID and the index of the coin. There is no field for the fee: it is what the outputs don't use.
            Here the miner gets %s satoshis. If you forget the change output, the miner gets that as well.
            """ % format(FEE, ","))
        self.spends = {}
        address = self.core_address()
        coin = self.coins["p2wpkh", 0]
        unsigned = self.create([coin], "%s:%d" % (address, COIN - FEE), show=True)
        self.explain("""
            **Sign.** The tool needs the amount and the address of the coin, because they are not in the transaction. `--prevouts` has them
            for all inputs, in the same order.
            """)
        signed = self.sign(unsigned, [coin], show=True)
        self.explain("**Look at it.** The signature is in the witness now, and the ID is still the same as before:")
        txid = self.compare_decoded("p2wpkh", signed, show=True)
        self.check("The signature in the witness doesn't change the txid", txid, self.core("decoderawtransaction", unsigned)["txid"])
        self.spends["p2wpkh"] = (signed, txid, address)

        self.explain("The commands for the other types are the same:")
        for name, _, _ in TYPES:
            if name == "p2wpkh":
                continue
            address, coin = self.core_address(), self.coins[name, 0]
            signed = self.sign(self.create([coin], "%s:%d" % (address, COIN - FEE)), [coin])
            self.spends[name] = (signed, self.compare_decoded(name, signed), address)

        self.explain("""
            They differ in where the signature is and in what it covers. Core verifies them without sending them (`testmempoolaccept`):
            """)
        rows = []
        for (name, _, _), signature, covers in zip(TYPES, (
                "ECDSA, in the scriptSig", "ECDSA, in the witness", "ECDSA, in the witness", "Schnorr, in the witness"), (
                "not the amount of the coin", "the amount of this coin", "the amount of this coin", "the amounts and scripts of all coins")):
            tx = self.spends[name][0]
            result = self.core("testmempoolaccept", [tx])[0]
            if not result["allowed"]:
                raise CheckFailed("%s: %s\n%s" % (name, result, tx))
            rows.append([name, signature, covers, len(tx) // 2, result["vsize"], satoshis(result["fees"]["base"])])
        self.table(["Type", "Signature", "It also covers", "Bytes", "Virtual size", "Fee"], rows)
        self.check("Core accepts all four, and the fees are as planned", [row[5] for row in rows], [FEE] * 4)
        self.explain("""
            Miners are paid by virtual size, where a byte in the witness only counts as a quarter. This is why the newer types are cheaper,
            even though the transactions aren't much smaller.
            """)

    def p2p_broadcast(self):
        self.chapter("6. Send them over the P2P network")
        self.explain("""
            Bitcoin nodes don't push transactions to each other. A node announces the ID (`inv`), the other one asks for it if it
            doesn't have it yet (`getdata`), and only then the transaction is sent (`tx`). `bitcoin-send-tx` does this with libbtc's own
            network code. On the main network, it finds nodes by itself, here it gets the address of ours:
            """)
        for i, (name, _, _) in enumerate(TYPES):
            tx, txid, _ = self.spends[name]
            self.broadcast(name, tx, txid, show=i == 0)
        self.explain("Then a miner puts them into a block:")
        block = self.core("getblock", self.mine())
        self.check("The block has all four", set(spend[1] for spend in self.spends.values()) <= set(block["tx"]), True)
        received = [satoshis(self.core("getreceivedbyaddress", spend[2], wallet="core")) for spend in self.spends.values()]
        self.check("Core's wallet got the coins", received, [COIN - FEE] * 4)

    def mixed_spend(self):
        self.chapter("7. All types in one transaction")
        self.explain("""
            A transaction can spend coins of different types together. Each input is signed on its own, so the tool runs four times, each time with
            the result of the run before. All of them need the complete list of coins, because the Taproot signature covers the amounts and scripts of all inputs.

            This transaction has three outputs: a payment to Core, the change back to a new Taproot address of libbtc, and an `OP_RETURN` output. The last one
            holds a few bytes of data and can never be spent. The change goes to the path `/1/0`, where wallets keep their change addresses.
            """)
        coins = [self.coins[name, 1] for name, _, _ in TYPES]
        derived = self.derive(self.master, "m/86h/1h/0h/1/0")
        self.change = {"address": field(derived, "p2tr address"), "wif": field(derived, "privatekey WIF"), "vout": 1}
        address = self.core_address("bech32m")
        payment = 250000
        self.change["amount"] = len(coins) * COIN - payment - 2 * FEE
        tx = self.create(coins, "%s:%d,%s:%d,data:%s" % (address, payment, self.change["address"], self.change["amount"], b"libbtc".hex()), show=True)
        unsigned_txid = self.core("decoderawtransaction", tx)["txid"]
        for i in range(len(coins)):
            tx = self.sign(tx, coins, i, show=i == 0)
        self.change["txid"] = self.compare_decoded("All types", tx, show=True)
        self.explain("""
            This time, the ID is a different one than that of the unsigned transaction. The first input is P2PKH, and its signature is part of the ID. The second one,
            P2SH-P2WPKH, also adds a script there. So wait for the last signature before you use the ID.
            """)
        self.check("The txid has changed", self.change["txid"] != unsigned_txid, True)
        self.broadcast("All types", tx, self.change["txid"])
        self.check("It is in the next block", self.change["txid"] in self.core("getblock", self.mine())["tx"], True)
        self.check("Core's wallet got the payment", satoshis(self.core("getreceivedbyaddress", address, wallet="core")), payment)
        self.check_watched(4 * COIN + self.change["amount"])

    def spend_change(self):
        self.chapter("8. Spend the change")
        self.explain("""
            The change is a coin like any other. libbtc has made it itself, so it knows the ID, the index and the amount without asking a node.
            """)
        address = self.core_address()
        tx = self.sign(self.create([self.change], "%s:%d" % (address, self.change["amount"] - FEE)), [self.change])
        txid = self.compare_decoded("Change", tx)
        self.broadcast("Change", tx, txid)
        self.mine()
        self.check("Core's wallet got the change", satoshis(self.core("getreceivedbyaddress", address, wallet="core")), self.change["amount"] - FEE)
        self.explain("Only the four coins that weren't used are left:")
        self.check_watched(4 * COIN)

    def mistakes(self):
        self.chapter("9. What a node refuses")
        self.explain("""
            A test that only sees valid transactions would also pass if the node accepted everything. So here are some wrong ones.

            **Somebody changes the amount of an output after signing.** The signature covers the outputs, so it isn't valid any more:
            """)
        address = self.core_address()
        rows = []
        for name, _, _ in TYPES:
            coin = self.coins[name, 2]
            tx = self.sign(self.create([coin], "%s:%d" % (address, COIN - FEE)), [coin])
            old, new = ((COIN - FEE - less).to_bytes(8, "little").hex() for less in (0, 1))
            if tx.count(old) != 1 or self.verdict(tx) != "accepted":
                raise CheckFailed("%s: the transaction must be valid before the change" % name)
            rows.append([name, self.verdict(tx.replace(old, new))])
        self.table(["Type", "Answer of Core"], rows)
        self.check("Core refuses all four because of the signature", ["ignature" in row[1] for row in rows], [True] * 4)
        self.explain("""
            "Signature must be zero" sounds strange. It is a rule for scripts that go on after a failed check: only an empty signature may fail. So it means that this one is wrong.
            """)

        self.explain("""
            **The wallet signs with a wrong amount of the coin.** Here it believes that the coin has one satoshi more:
            """)
        rows = []
        for name, _, _ in TYPES:
            coin = self.coins[name, 2]
            tx = self.sign(self.create([coin], "%s:%d" % (address, COIN - FEE)), [coin], amounts=[COIN + 1])
            rows.append([name, self.verdict(tx)])
        self.table(["Type", "Answer of Core"], rows)
        self.check("Core accepts only P2PKH", [row[1] == "accepted" for row in rows], [True, False, False, False])
        self.explain("""
            The old signatures don't cover the amount of the coin, so a wallet doesn't notice if somebody lies about it, and pays the difference as a fee. SegWit
            has fixed this for the signed input, and Taproot for all inputs.

            **A coin is spent a second time.** The transaction is correct, but the coin from chapter 5 is gone:
            """)
        coin = self.coins["p2wpkh", 0]
        tx = self.sign(self.create([coin], "%s:%d" % (address, COIN - 2 * FEE)), [coin])
        self.check("Core doesn't find the coin", self.verdict(tx), "missing-inputs")

        self.explain("**The key belongs to another address.** This never gets to a node, because libbtc already refuses to sign:")
        coin = dict(self.coins["p2tr", 2], wif=self.coins["p2tr", 1]["wif"])
        tx = self.create([coin], "%s:%d" % (address, COIN - FEE))
        output = self.tool("bitcointool", "-c", "sign", "--regtest", "-x", tx, "--prevouts", "%d:%s" % (COIN, coin["address"]), "-p", coin["wif"], expected_code=1)
        self.check("There is no signature", "signed TX" in output, False)

    def spv(self):
        self.chapter("10. Read the block chain")
        self.explain("""
            `bitcoin-spv` gets the chain over the P2P network. It first downloads the headers of the blocks, which are only 80 bytes each. When it gets to the blocks
            of the last two hours, it continues with complete blocks. All of ours are that new.
            """)

        def summary(output):
            lines = [line for line in output.splitlines() if line]
            return "\n".join(lines[:6] + ["..."] + lines[-3:])

        height, tip = self.core("getblockcount"), self.core("getbestblockhash")
        tx_count = len(self.core("getblock", tip)["tx"])
        old_headers = "with the headers.db of the last run"
        for name, args in (("in memory", ["-f", "0"]), ("with a new headers.db", []), (old_headers, []), (old_headers + ", and nothing new", [])):
            if name == old_headers:
                self.explain("The headers are in `headers.db` now, so the next run only gets what is new. We mine another block first.")
                self.mine()
                height += 1
            output = self.tool("bitcoin-spv", "--regtest", *args, "-i", self.peer, "scan", show=summary if name == "in memory" else False)
            heights = [int(h) for h in re.findall(r"^Downloaded new block .* at height (\d+) ", output, re.M)]
            name = name[0].upper() + name[1:]
            if name.endswith("nothing new"):
                self.check("%s: no block is downloaded" % name, heights, [])
            else:
                first = height if name.startswith("With the") else 1
                self.check("%s: blocks %d to %d, in the right order" % (name, first, height), heights, list(range(first, height + 1)))
            self.check("%s: the sync ends at Core's height" % name, "Sync completed, at height %d\n" % height in output, True)
        self.single_block()
        self.explain("""
            The client checks the proof of work of every header, and compares the transactions of a block with it. It can't check if a transaction is valid, and it can't know
            if a node hides something. This client is still experimental. [SECURITY_REVIEW.md](../SECURITY_REVIEW.md) lists what is missing.
            """)

    def single_block(self):
        """compares all blocks of the chain with Core, and shows one transaction"""
        self.explain("""
            `getblock` downloads a single block, by its height or by its hash, and prints it with all its transactions. The hash of the block proves that the node has sent
            the right one. With a txid, it only prints this transaction:
            """)

        def core_lines(tx):
            """what the tool has to print for a transaction"""
            lines = ["  txid: " + tx["txid"], "  version: %d" % tx["version"], "  locktime: %d" % tx["locktime"], "  size: %d bytes, %d vbytes" % (tx["size"], tx["vsize"])]
            if tx["hash"] != tx["txid"]:
                lines.insert(1, "  hash with witness: " + tx["hash"])
            for i, tx_in in enumerate(tx["vin"]):
                source = "new coins" if "coinbase" in tx_in else "%s:%d" % (tx_in["txid"], tx_in["vout"])
                lines.append("  input %d: %s, sequence %d" % (i, source, tx_in["sequence"]))
                script = tx_in["coinbase"] if "coinbase" in tx_in else tx_in["scriptSig"]["hex"]
                lines += ["    script: " + script] if script else []
                lines += ["    witness: " + item for item in tx_in.get("txinwitness", [])]
            for tx_out in tx["vout"]:
                lines.append("  output %d: %d.%08d BTC" % ((tx_out["n"],) + divmod(satoshis(tx_out["value"]), 100000000)))
                script = tx_out["scriptPubKey"]
                lines += ["    address: " + script["address"]] if "address" in script else []
                lines.append("    script: " + script["hex"])
            return lines

        blocks = [self.core("getblock", self.core("getblockhash", height), 2) for height in range(self.core("getblockcount") + 1)]
        txid = self.change["txid"]
        height, raw = next((block["height"], tx["hex"]) for block in blocks for tx in block["tx"] if tx["txid"] == txid)
        output = self.tool("bitcoin-spv", "--regtest", "-i", self.peer, "getblock", str(height), txid)
        self.check("The transaction is the same as in Core", field(output, "  raw"), raw)

        same = []
        for block in blocks:
            height, block_hash = block["height"], block["hash"]
            expected = ["block: " + block_hash, "previous block: " + block.get("previousblockhash", "00" * 32), "merkle root: " + block["merkleroot"],
                        "version: 0x" + block["versionHex"], "bits: 0x" + block["bits"], "nonce: %d" % block["nonce"], "size: %d bytes" % block["size"],
                        "transactions: %d" % block["nTx"]]
            for i, tx in enumerate(block["tx"]):
                expected += ["", "transaction %d" % i] + core_lines(tx)
            # some by hash, the others by height
            by_hash = height % 2 == 1
            output = self.tool("bitcoin-spv", "--regtest", "-i", self.peer, "getblock", block_hash if by_hash else str(height), show=False)
            lines = [re.sub(r"^(  output .* BTC), \w+$", r"\1", line) for line in output.splitlines()]
            heights = [line for line in lines if line.startswith("height: ")]
            lines = [line for line in lines if not line.startswith(("height: ", "time: "))]
            same.append(lines == expected and len(heights) == 1 and heights[0].split()[1] == str(height))
            if not same[-1]:
                print("\n".join(["libbtc:"] + lines + ["Core:"] + expected + heights))
        self.check("All blocks have the same content as in Core, by height and by hash", same, [True] * len(blocks))

    def not_covered(self):
        self.chapter("11. What is not in here")
        self.explain("""
            * **Taproot with scripts, and all hash types:** [test/regtest_taproot.py](../test/regtest_taproot.py) tests them with the C functions of libbtc, `bitcointool` doesn't have them.
            * **P2WSH and multisig:** libbtc can't sign them completely yet.
            * **The wallet of libbtc:** it can only receive. [wallet.md](wallet.md) explains it.
            * **Applications in C:** [Transactions](transactions.md) shows how to use the library.
            """)


def main():
    parser = argparse.ArgumentParser(description="A tour through libbtc, checked by Bitcoin Core. Set BITCOIND to the path of bitcoind.")
    parser.add_argument("build", nargs="?", default=".", help="build directory of libbtc")
    parser.add_argument("--markdown", metavar="FILE", help="write the document to this file if all checks pass")
    args = parser.parse_args()

    bitcoind, build_dir = find_bitcoind(), os.path.abspath(args.build)
    missing = [tool for tool in TOOLS if not os.path.isfile(os.path.join(build_dir, tool))]
    if missing:
        sys.exit("ERROR: %s not found in %s, build libbtc with -DWITH_NET=ON" % (", ".join(missing), build_dir))

    temp_dir = tempfile.mkdtemp(prefix="libbtc-regtest-")
    data_dir, work_dir = os.path.join(temp_dir, "node"), os.path.join(temp_dir, "work")
    os.mkdir(data_dir)
    os.mkdir(work_dir)
    p2p_port = free_port()
    # regtest has no fee estimates, so the wallet needs a fallback. noban: announce blocks and transactions without a delay
    node = Node(bitcoind, data_dir, ["-listen=1", "-bind=127.0.0.1:%d" % p2p_port, "-listenonion=0", "-discover=0",
                                     "-fallbackfee=0.0001", "-whitelist=noban@127.0.0.1"])
    walkthrough = Walkthrough(node, p2p_port, build_dir, work_dir)
    try:
        node.wait_until_ready()
        walkthrough.run()
    except CheckFailed as e:
        sys.exit("\nFAILED: %s" % e)
    finally:
        node.stop()
        shutil.rmtree(temp_dir)
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as f:
            f.write("\n".join(walkthrough.lines) + "\n")


if __name__ == "__main__":
    main()
