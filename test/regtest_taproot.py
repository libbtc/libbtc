#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Spends Taproot outputs on a private test network of Bitcoin Core.

Usage: BITCOIND=<path of bitcoind> regtest_taproot.py [build directory]

libbtc doesn't execute scripts, so only a node can tell whether a transaction is
really valid. regtest_helper creates the transactions with libbtc. The node has to
accept and mine the valid ones, and has to refuse the others with the right error.

The node runs in a temporary directory, without connections to other nodes and
without a wallet. An existing node on the same computer isn't touched.
"""

import os, shutil, subprocess, sys, tempfile

from regtest_node import Node, RPCError, find_bitcoind


def main():
    bitcoind = find_bitcoind()
    helper = os.path.join(sys.argv[1] if len(sys.argv) > 1 else ".", "regtest_helper")
    if not os.path.isfile(helper):
        sys.exit("ERROR: %s not found, use the build directory as the argument" % helper)

    def run_helper(*args):
        return subprocess.run([helper] + list(args), check=True, stdout=subprocess.PIPE, universal_newlines=True).stdout.rstrip("\n")

    datadir = tempfile.mkdtemp(prefix="libbtc-regtest-")
    node = Node(bitcoind, datadir, ["-listen=0", "-disablewallet"])
    try:
        node.wait_until_ready()
        print("node:", node.rpc("getnetworkinfo")["subversion"])
        failed = run_tests(node, run_helper)
    finally:
        node.stop()
        shutil.rmtree(datadir)
    sys.exit(1 if failed else 0)


def run_tests(node, run_helper):
    address = run_helper("address")
    # a coinbase output can be spent after 100 blocks
    first_block = node.rpc("generatetoaddress", 101, address)[0]
    coinbase = node.rpc("getblock", first_block)["tx"][0]
    funding = node.rpc("sendrawtransaction", run_helper("fund", coinbase))
    node.rpc("generatetoaddress", 1, address)

    failed, valid, refused = 0, {}, 0
    tests = [line.split("\t") for line in run_helper("spend", funding).split("\n")]
    for expected, name, tx in tests:
        result = node.rpc("testmempoolaccept", [tx])[0]
        error = "" if result["allowed"] else result.get("reject-details") or result["reject-reason"]
        if expected == "valid":
            ok = result["allowed"]
            valid[result["txid"]] = tx
        else:
            ok = expected in error
            # the rules for blocks are not the same as for the mempool
            try:
                node.rpc("generateblock", address, [tx])
                ok, error = False, "accepted in a block"
            except RPCError as e:
                if expected not in str(e):
                    ok, error = False, "in a block: " + str(e)
            refused += 1
        if ok:
            print("ok      %s%s" % (name, "" if expected == "valid" else ": refused, " + expected))
        else:
            print("FAILED  %s: expected: %s, result: %s" % (name, expected, error or "accepted"))
        failed += not ok

    if not failed:
        for txid, tx in valid.items():
            assert node.rpc("sendrawtransaction", tx) == txid
        block = node.rpc("getblock", node.rpc("generatetoaddress", 1, address)[0])
        missing = set(valid) - set(block["tx"])
        if missing or node.rpc("getrawmempool"):
            print("FAILED  not in the block: %s" % missing)
            failed = 1
    if not valid or not refused:
        sys.exit("ERROR: no transactions")
    print("%d transactions accepted and mined, %d refused as expected" % (len(valid), refused) if not failed else "%d FAILED" % failed)
    return failed


if __name__ == "__main__":
    main()
