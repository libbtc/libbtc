#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Writes the seeds, the hand-made inputs a fuzzer starts with, to fuzz/corpus/.

Usage: fuzz/make_seeds.py [output directory]

A seed shows the fuzzer a format it would need a long time to guess. This script
is the readable source of the files with a name in fuzz/corpus/. The files with
40 hexadecimal digits as a name were found by libFuzzer, see doc/fuzzing.md.
"""

import hashlib, os, struct, sys

G = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"  # public key of the private key 1
G_LONG = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" \
         "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
HASH160 = "751e76e8199196d454941c45d1b3a323f1433bd6"  # of G
MAINNET = bytes.fromhex("f9beb4d9")
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def h(data):
    return bytes.fromhex(data)


def dsha(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def varint(n):
    return bytes([n]) if n < 253 else b"\xfd" + struct.pack("<H", n)


def push(data):
    return bytes([len(data)]) + data


def base58check(data):
    data += dsha(data)[:4]
    n, out = int.from_bytes(data, "big"), ""
    while n:
        n, digit = divmod(n, 58)
        out = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[digit] + out
    return ("1" * (len(data) - len(data.lstrip(b"\0"))) + out).encode()


# ---- scripts ----

P2PKH = h("76a914" + HASH160 + "88ac")
P2SH = h("a914" + HASH160 + "87")
P2WPKH = h("0014" + HASH160)
P2WSH = h("0020") + bytes(range(32))
P2TR = h("5120" + G[2:])
MULTISIG = h("51" + "21" + G + "41" + G_LONG + "52ae")
scripts = {
    "p2pkh": P2PKH,
    "p2sh": P2SH,
    "p2wpkh": P2WPKH,
    "p2wsh": P2WSH,
    "p2tr": P2TR,
    "p2pk": h("21" + G + "ac"),
    "p2pk-uncompressed": h("41" + G_LONG + "ac"),
    "multisig-1of2": MULTISIG,
    "op-return": h("6a") + push(b"hello"),
    "pushdata1": h("4c03010203"),
    "pushdata2": h("4d0300010203"),
    "pushdata4": h("4e03000000010203"),
    "pushdata-too-long": h("4e03000080010203"),
    "p2sh-with-pushdata1": h("a94c14" + HASH160 + "87"),  # looks like P2SH, but isn't
    "codeseparator": h("ab21" + G + "abac02abab"),  # the last two are data, not operations
    "witness-version-16": h("60020102"),
    "empty": b"",
}

# ---- transactions ----


def txin(script=b"", index=0, sequence=0xffffffff):
    return bytes(range(32)) + struct.pack("<I", index) + varint(len(script)) + script + struct.pack("<I", sequence)


def txout(script, value=1000):
    return struct.pack("<q", value) + varint(len(script)) + script


def tx(inputs, outputs, witness=None, locktime=0, version=2):
    out = struct.pack("<i", version) + (b"\0\1" if witness else b"")
    out += varint(len(inputs)) + b"".join(inputs) + varint(len(outputs)) + b"".join(outputs)
    for stack in witness or []:
        out += varint(len(stack)) + b"".join(varint(len(item)) + item for item in stack)
    return out + struct.pack("<I", locktime)


GENESIS_TX = h("01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054"
               "696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f75"
               "7420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962"
               "e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000")
# "Native P2WPKH" of BIP143, before signing
BIP143_TX = h("0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d1"
              "82d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db"
              "99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000")
SIGNATURE = h("30440220" + "11" * 32 + "0220" + "22" * 32 + "01")
WITNESS_TX = tx([txin(), txin(push(P2WPKH), 1, 0xfffffffd)], [txout(P2WPKH), txout(P2TR, 0)],
                [[SIGNATURE, h(G)], []], locktime=801)
transactions = {
    "genesis": GENESIS_TX,
    "bip143": BIP143_TX,
    "witness": WITNESS_TX,
    "no-inputs": tx([], [txout(P2PKH)]),  # only possible without witness
    "no-inputs-no-outputs": tx([], []),
    "codeseparator": tx([txin(), txin(index=1)], [txout(scripts["codeseparator"])], locktime=1),
    "malformed-script": tx([txin()], [txout(h("4c"))]),
    "undefined-hashtype": tx([txin(), txin()], [txout(P2SH), txout(P2WSH)], locktime=0x7fffff83),
    "max-values": tx([txin(index=0xffffffff, sequence=0)], [txout(MULTISIG, -1)], locktime=0xffffffff, version=-1),
    "witness-flag-only": tx([txin()], [txout(P2PKH)], [[]]),  # not allowed
    "unknown-flag": h("020000000002") + tx([txin()], [txout(P2PKH)])[4:],
    "long-compactsize": h("02000000fd0100") + tx([txin()], [txout(P2PKH)])[5:],  # 1 input, written with 3 bytes
    "p2wsh-spend": tx([txin()], [txout(P2WSH)], [[b"", SIGNATURE, MULTISIG]]),
}

# ---- addresses ----

addresses = {
    "p2pkh": base58check(b"\x00" + h(HASH160)),
    "p2sh": base58check(b"\x05" + h(HASH160)),
    "p2pkh-testnet": base58check(b"\x6f" + h(HASH160)),
    "p2sh-testnet": base58check(b"\xc4" + h(HASH160)),
    # official vectors of BIP173 and BIP350
    "p2wpkh": b"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    "p2wpkh-upper-case": b"BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
    "p2wsh-testnet": b"tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
    "p2tr": b"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
    "witness-version-16": b"BC1SW50QGDZ25J",
    "wrong-checksum": b"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",  # bech32 instead of bech32m
    "regtest": b"bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
    # data that gets encoded
    "data-hash160": b"\x00" + h(HASH160),
    "data-32-bytes": b"\x01" + bytes(range(32)),
    "data-zeros": bytes(21),
}

# ---- keys, the first byte selects the test ----

CHAINCODE = bytes(range(32))
ONE = b"\0" * 31 + b"\1"
XPUB = h("0488b21e") + b"\1" + h("01020304") + h("80000001") + CHAINCODE + h(G)
XPRV = h("0488ade4") + b"\0" * 9 + CHAINCODE + b"\0" + ONE
MESSAGE = hashlib.sha256(b"message").digest()
ORDER = h("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
keys = {
    "xpub": b"\x00" + base58check(XPUB),
    "xprv": b"\x00" + base58check(XPRV),
    "tpub": b"\x00" + base58check(h("043587cf") + XPUB[4:]),
    "wif": b"\x00" + base58check(b"\x80" + ONE + b"\1"),
    "wif-testnet": b"\x00" + base58check(b"\xef" + ONE + b"\1"),
    "wif-uncompressed": b"\x00" + base58check(b"\x80" + ONE),
    "payload-xpub": b"\x01" + XPUB,
    "payload-xprv": b"\x01" + XPRV,
    "payload-tprv": b"\x01" + h("04358394") + XPRV[4:],
    "payload-xpub-too-long": b"\x01" + XPUB + b"\0",
    "payload-wif": b"\x01\x80" + ONE + b"\1",
    "path-hardened": b"\x02m/84'/0h/0H/0/1",
    "path-public": b"\x02m/0/2147483647",
    "path-invalid": b"\x02m/2147483648",
    "path-root": b"\x02m/",
    "derive": b"\x03" + ONE + CHAINCODE + h("00000001"),
    "derive-hardened": b"\x03" + ONE + CHAINCODE + h("80000001"),
    "derive-invalid-key": b"\x03" + ORDER + CHAINCODE + h("00000001"),
    "pubkey": b"\x04" + h(G),
    "pubkey-uncompressed": b"\x04" + h(G_LONG),
    "sign": b"\x05" + ONE + MESSAGE,
    "sign-invalid-key": b"\x05" + ORDER + MESSAGE,
    "der": b"\x06" + SIGNATURE[:-1],
    "der-high-s": b"\x06" + h("3045022011" + "11" * 31 + "022100ff" + "22" * 31),
    "recover": b"\x07" + MESSAGE + b"\x11" * 64 + b"\x04",
    "taproot": b"\x08" + ONE + MESSAGE + CHAINCODE,
    "taproot-invalid-key": b"\x08" + ORDER + MESSAGE + CHAINCODE,
    "taproot-invalid-tweak": b"\x08" + ONE + MESSAGE + ORDER,
    "taproot-result-zero": b"\x08" + ONE + MESSAGE + ORDER[:-1] + b"\x40",
}

# ---- script trees ----


def leaf(depth, script=b"\x51", version=0xc0):
    return bytes([depth, version, len(script)]) + script


H = h("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")  # nobody knows the private key
CHECKSIG = h("20" + G[2:] + "ac")
trees = {
    "one-script": leaf(0, CHECKSIG),
    "two-scripts": leaf(1, CHECKSIG) + leaf(1),
    "right-side": leaf(1) + leaf(2, CHECKSIG) + leaf(2, b""),
    "left-side": leaf(3) + leaf(3, CHECKSIG) + leaf(2) + leaf(1),
    "eight-scripts": b"".join(leaf(3, bytes([0x51 + i])) for i in range(8)),
    "same-scripts": leaf(1) + leaf(1),
    "other-version": leaf(1, version=0xc2) + leaf(1, version=0),
    "odd-version": leaf(1, version=0xc1) + leaf(1),
    "annex-version": leaf(0, version=0x50),
    "deepest": b"".join(leaf(depth) for depth in range(1, 129)) + leaf(128),
    "deepest-first": leaf(128) + b"".join(leaf(depth) for depth in range(128, 0, -1)),
    "too-deep": b"".join(leaf(depth) for depth in range(1, 130)) + leaf(129),
    "missing-right-side": leaf(1),
    "missing-left-side": leaf(2) + leaf(1) + leaf(1),
    "after-the-root": leaf(0) + leaf(0),
    "unfinished-nodes": (leaf(2) + leaf(1)) * 150,
    "control-block": b"\xc0" + H,
    "control-block-odd": b"\xc1" + H + bytes(range(32)),
    "control-block-invalid-key": b"\xc0" + b"\xff" * 32,
    "control-block-too-short": b"\xc0" + H[:-1],
    "control-block-not-32": b"\xc0" + H + bytes(31),
    "control-block-longest": b"\xc0" + H + bytes(32 * 128),
    "control-block-too-long": b"\xc0" + H + bytes(32 * 129),
    "control-block-annex": b"\x50" + H,
    "empty": b"",
}

# ---- P2P messages ----


def message(command, payload):
    return MAINNET + command.ljust(12, b"\0") + struct.pack("<I", len(payload)) + dsha(payload)[:4] + payload


def netaddr(ip, port=8333):
    return struct.pack("<Q", 9) + ip + struct.pack(">H", port)


IPV4 = h("00000000000000000000ffff7f000001")
IPV6 = h("20010db8000000000000000000000001")
HEADER = h("0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3"
           "888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c")  # genesis block


def version(number, agent, relay=b"\1"):
    return message(b"version", struct.pack("<iQq", number, 9, 1700000000) + netaddr(IPV4) + netaddr(IPV6) +
                   struct.pack("<Q", 1234) + varint(len(agent)) + agent + struct.pack("<i", 800000) + relay)


messages = {
    "version": version(70016, b"/Satoshi:32.1.0/"),
    "version-old": version(60002, b"", b""),
    "version-long-agent": version(70016, b"/" + b"a" * 298 + b"/"),
    "version-agent-too-long": version(70016, b"a" * 1100),
    "verack": message(b"verack", b""),
    "ping": message(b"ping", struct.pack("<Q", 1234)),
    "inv": message(b"inv", varint(2) + struct.pack("<I", 1) + bytes(32) + struct.pack("<I", 2) + bytes(range(32))),
    "getdata": message(b"getdata", varint(1) + struct.pack("<I", 0x40000002) + bytes(range(32))),
    "inv-large-count": message(b"inv", h("feffffff01") + struct.pack("<I", 1) + bytes(32)),
    "addr": message(b"addr", varint(2) + struct.pack("<I", 1700000000) + netaddr(IPV4) + struct.pack("<I", 1) + netaddr(IPV6)),
    "addr-almost-ipv4": message(b"addr", varint(1) + struct.pack("<I", 1) + netaddr(h("00000000000000000001ffff7f000001"))),
    "getheaders": message(b"getheaders", struct.pack("<i", 70014) + varint(2) + bytes(range(64)) + bytes(32)),
    "getblocks": message(b"getblocks", struct.pack("<i", 70014) + varint(1) + bytes(range(32)) + bytes(32)),
    "headers": message(b"headers", varint(2) + (HEADER + b"\0") * 2),
    "block": message(b"block", HEADER + varint(1) + GENESIS_TX),
    "block-two-tx": message(b"block", HEADER + varint(2) + GENESIS_TX + WITNESS_TX),
    "tx": message(b"tx", WITNESS_TX),
    "unknown": message(b"twelve_chars", b"payload"),
    "short-header": message(b"verack", b"")[:-1],
}

# ---- what two peers send to an SPV client on regtest, see fuzz_net.c ----

SECOND, UNCHANGED, TIMEOUT, JOIN = 1, 2, 4, 8  # enum options
OLD, NEW = 1300000000, 1400000001  # blocks with the second time are downloaded


def number(n):
    return bytes([n]) + bytes(31)  # fuzz_net.c replaces it by the hash


def send(command, payload, options=0, pieces=0):
    return bytes(4) + command.ljust(12, b"\0") + struct.pack("<I", len(payload)) + bytes([options, pieces, 0, 0]) + payload


def hello(height, options=0, services=9):
    return send(b"version", struct.pack("<iQq", 70016, services, OLD) + netaddr(IPV4) + netaddr(IPV6) +
                struct.pack("<Q", 1234) + varint(6) + b"/peer/" + struct.pack("<i", height) + b"\1", options) + \
        send(b"verack", b"", options)


def header(prev=0, timestamp=OLD, bits=0, nonce=0, root=bytes(32)):
    return struct.pack("<i", 4) + number(prev) + root + struct.pack("<III", timestamp, bits, nonce)


def send_headers(headers, options=0, pieces=0):
    return send(b"headers", varint(len(headers)) + b"".join(x + b"\0" for x in headers), options, pieces)


def send_inv(blocks, options=0, kind=2):
    return send(b"inv", varint(len(blocks)) + b"".join(struct.pack("<I", kind) + number(n) for n in blocks), options)


def send_block(prev=0, timestamp=NEW, options=0, pieces=0, txs=(GENESIS_TX,), **args):
    return send(b"block", header(prev, timestamp, **args) + varint(len(txs)) + b"".join(txs), options, pieces)


OLD_HEADERS = send_headers([header(timestamp=OLD + i) for i in range(3)])
# The new header only shows the client that it needs blocks from now on. So the first block replaces this header
ALL_HEADERS = send_headers([header(timestamp=OLD + i) for i in range(3)] + [header(timestamp=NEW)])
SYNC = hello(5) + ALL_HEADERS + send_inv([0, 1]) + send_block(1) + send_block(timestamp=NEW + 1)  # 5 blocks
ONE_BLOCK = hello(1) + send_headers([header(timestamp=NEW)]) + send_inv([0])
streams = {
    "sync": SYNC,
    "sync-pieces": hello(2) + send_headers([header(), header(timestamp=NEW)], pieces=50) + send_inv([0]) + send_block(1, pieces=7),
    "sync-joined": hello(2) + send_headers([header(), header(timestamp=NEW)], JOIN) + send_inv([0], JOIN) +
        send_block(1, options=JOIN) + send_inv([0], JOIN) + send_block(0, NEW + 1),
    "invalid-joined": hello(3) + send(b"ping", b"", JOIN) + send(b"ping", bytes(8), JOIN) + OLD_HEADERS,
    "only-headers": hello(3) + OLD_HEADERS + send_headers([]) + send(b"ping", bytes(8)),
    "no-new-headers": hello(9) + send_headers([]) + hello(9, SECOND) + send_headers([], SECOND),
    "new-block": SYNC + send_inv([0]) + send_block(timestamp=NEW + 2),
    "new-block-without-parent": SYNC + send_inv([0]) + send_block(9, NEW + 3) + send_inv([0]) + send_block(1, NEW + 2),
    "new-block-of-two-nodes": SYNC + hello(5, SECOND) + send_inv([0]) + send_inv([0], SECOND) +
        send_block(timestamp=NEW + 2, options=SECOND) + send_block(timestamp=NEW + 2),
    "fork": SYNC + send_inv([0]) + send_block(1, NEW + 5) + send_inv([0]) + send_block(0, NEW + 6),
    "wrong-order": hello(5) + ALL_HEADERS + send_inv([1, 0, 0]) + send_block(1) + send_block(timestamp=NEW + 1),
    "different-block": hello(1) + send_headers([header(timestamp=NEW)]) + send_inv([1]) + send_block(1, NEW + 9) + send_block(1),
    "second-block-missing": hello(5) + ALL_HEADERS + send_inv([1, 0]) + send_block(9) + send_block(1),
    "no-new-blocks": hello(1) + send_headers([header(timestamp=NEW)]) +
        send(b"inv", varint(1) + struct.pack("<I", 2) + dsha(HEADER[:68] + struct.pack("<III", 1296688602, 0x207fffff, 2))),
    "two-transactions": ONE_BLOCK + send_block(1, txs=(GENESIS_TX, WITNESS_TX)),
    "repeated-transaction": ONE_BLOCK + send_block(1, txs=(GENESIS_TX, WITNESS_TX, WITNESS_TX)),
    "two-coinbases": ONE_BLOCK + send_block(1, txs=(GENESIS_TX, GENESIS_TX)),
    "no-transactions": ONE_BLOCK + send_block(1, txs=()),
    "wrong-merkle-root": ONE_BLOCK + send(b"block", header(1, NEW, root=b"\1" * 32) + varint(1) + GENESIS_TX),
    "block-wrong-target": ONE_BLOCK + send_block(1, bits=0x1d00ffff),
    "block-too-short": ONE_BLOCK + send(b"block", header(1, NEW)[:-1]),
    "wrong-target": hello(3) + send_headers([header(bits=0x1d00ffff)]) + hello(3, SECOND) + send_headers([header()], SECOND),
    "wrong-proof-of-work": hello(3) + b"".join(send_headers([header(nonce=n)]) for n in range(1, 6)),
    "unknown-parent": hello(3) + send_headers([header(200)]) + hello(3, SECOND) + OLD_HEADERS,
    "future": hello(3) + send_headers([header(timestamp=0xffffffff)]) + send_headers([header()]),
    "not-requested": hello(0) + send_block() + OLD_HEADERS + send_inv([0], kind=1) + send_inv([0], SECOND),
    "invalid-headers": hello(3) + send(b"headers", varint(2) + header() + b"\0") + hello(3, SECOND) +
        send(b"headers", varint(1) + header() + b"\1", SECOND),
    "invalid-inv": hello(0) + send(b"inv", varint(2) + bytes(36)),
    "invalid-ping": hello(0) + send(b"ping", bytes(7)),
    "timeout-headers": hello(3) + hello(3, SECOND) + send_headers([header()], SECOND | TIMEOUT),
    "timeout-block": hello(5) + hello(5, SECOND) + ALL_HEADERS + send_inv([0, 1]) + send_inv([0, 1], SECOND | TIMEOUT) +
        send_block(1, options=SECOND) + send_block(timestamp=NEW + 1, options=SECOND),
    "wrong-network": hello(3) + send_headers([header()], UNCHANGED) + hello(3, SECOND) + send_headers([header()], SECOND),
    "wrong-checksum": hello(3) + h("fabfb5da") + send_headers([header()], UNCHANGED)[4:] + hello(3, SECOND),
    "pruned-node": hello(3, services=1024) + hello(3, SECOND) + send_headers([header()], SECOND),
    "no-handshake": send(b"verack", b"") + send_headers([header()], SECOND),
    "header-only": hello(0) + send(b"ping", bytes(8))[:-3],
}


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus")
    for target, seeds in [("tx", transactions), ("script", scripts), ("address", addresses), ("key", keys), ("taproot", trees),
                          ("p2p", messages), ("net", streams)]:
        os.makedirs(os.path.join(out, target), exist_ok=True)
        for name, data in seeds.items():
            with open(os.path.join(out, target, name), "wb") as f:
                f.write(data)


if __name__ == "__main__":
    main()
