# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Runs a Bitcoin Core node with a private test network, for the regtest_*.py scripts."""

import base64, http.client, json, os, socket, subprocess, sys, time


def find_bitcoind():
    bitcoind = os.environ.get("BITCOIND")
    if not bitcoind or not os.path.isfile(bitcoind):
        sys.exit("ERROR: set BITCOIND to the path of bitcoind (Bitcoin Core)")
    return os.path.abspath(bitcoind)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class RPCError(Exception):
    pass


class Node:
    """A private node. arguments: more options of bitcoind, for example to accept connections"""

    def __init__(self, bitcoind, datadir, arguments):
        self.datadir = datadir
        self.port = free_port()
        self.log = open(os.path.join(datadir, "output.txt"), "w+")
        self.process = subprocess.Popen(
            [bitcoind, "-regtest", "-datadir=" + datadir, "-rpcport=%d" % self.port, "-server", "-connect=0",
             "-dnsseed=0", "-fixedseeds=0", "-printtoconsole=0"] + arguments, stdout=self.log, stderr=self.log)

    def wait_until_ready(self):
        for _ in range(600):
            if self.process.poll() is not None:
                self.log.seek(0)
                sys.exit("ERROR: bitcoind has stopped: " + self.log.read())
            try:
                self.rpc("getblockcount")
                return
            except (OSError, RPCError, http.client.HTTPException):
                time.sleep(0.1)
        sys.exit("ERROR: bitcoind doesn't answer")

    def rpc(self, method, *params, wallet=None):
        with open(os.path.join(self.datadir, "regtest", ".cookie"), "rb") as f:
            auth = base64.b64encode(f.read()).decode()
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        try:
            conn.request("POST", "/wallet/" + wallet if wallet else "/", json.dumps({"id": 0, "method": method, "params": params}), {"Authorization": "Basic " + auth})
            reply = json.loads(conn.getresponse().read())
        except json.JSONDecodeError as e:
            raise RPCError("no JSON") from e
        finally:
            conn.close()
        if reply["error"]:
            raise RPCError(reply["error"]["message"])
        return reply["result"]

    def stop(self):
        try:
            self.rpc("stop")
            self.process.wait(60)
        except (OSError, RPCError, http.client.HTTPException, subprocess.TimeoutExpired):
            self.process.kill()
            self.process.wait()
        self.log.close()
