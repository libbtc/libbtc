#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Writes the seeds, the hand-made inputs a fuzzer starts with, to fuzz/corpus/,
net/fuzz/corpus/ and wallet/fuzz/corpus/, or all of them to the output directory.

Usage: fuzz/make_seeds.py [output directory]

A seed shows the fuzzer a format it would need a long time to guess. This script
is the readable source of the files with a name in these three. The files with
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
    # scripts that have an address
    "script-p2pkh": P2PKH,
    "script-p2sh": P2SH,
    "script-p2wpkh": P2WPKH,
    "script-p2tr": P2TR,
    "script-p2a": h("51024e73"),
}

# ---- keys, the first byte selects the test ----

CHAINCODE = bytes(range(32))
ONE = b"\0" * 31 + b"\1"
XPUB = h("0488b21e") + b"\1" + h("01020304") + h("80000001") + CHAINCODE + h(G)
XPRV = h("0488ade4") + b"\0" * 9 + CHAINCODE + b"\0" + ONE
MESSAGE = hashlib.sha256(b"message").digest()
ORDER = h("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
# "I agree", signed with the private key 1: header, R, S and the message
SIGNED_MESSAGE = h("1f3b6a7895e53e24076d42a1d52849bb3127337c2d422d9594426ceaf420bfb182"
                   "38d417f218e9fa1d1fc7f1e098aedda8f200908d9734e6ca14806fd9dd447ecc") + b"I agree"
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
    "message": b"\x09" + ONE + b"I agree",
    "message-invalid-key": b"\x09" + ORDER + b"I agree",
    "message-signature": b"\x0a" + SIGNED_MESSAGE,
    "message-signature-uncompressed": b"\x0a" + bytes([SIGNED_MESSAGE[0] - 4]) + SIGNED_MESSAGE[1:],
    "mnemonic": b"\x0b" + b"abandon " * 11 + b"about",
    "mnemonic-spaces": b"\x0b\t" + b"ABANDON  Abandon\r\n" + b"abandon\t" * 9 + b"aBOUT\n",
    "mnemonic-15-words": b"\x0b" + b"abandon " * 14 + b"address",
    "mnemonic-18-words": b"\x0b" + b"abandon " * 17 + b"agent",
    "mnemonic-21-words": b"\x0b" + b"abandon " * 20 + b"admit",
    "mnemonic-24-words": b"\x0b" + b"ZOO " * 23 + b"VOTE",
    "mnemonic-25-words": b"\x0b" + b"zoo " * 23 + b"vote zoo",
    "mnemonic-11-words": b"\x0b" + b"abandon " * 11,
    "mnemonic-13-words": b"\x0b" + b"abandon " * 11 + b"about abandon",
    "mnemonic-9-words": b"\x0b" + b"abandon " * 8 + b"abandon",
    "mnemonic-wrong-checksum": b"\x0b" + b"abandon " * 12,
    "mnemonic-wrong-checksum-24": b"\x0b" + b"zoo " * 24,
    "mnemonic-wrong-last-bit": b"\x0b" + b"zoo " * 23 + b"volume",
    "mnemonic-unknown-word": b"\x0b" + b"abandon " * 11 + b"aban",
    "mnemonic-highest-bit": b"\x0b\xe1bandon",  # an a, if the bit was ignored
    "mnemonic-8-letters": b"\x0b" + b"abstract bitcoin",
    "mnemonic-long-word": b"\x0b" + b"abandon " * 11 + b"abstractx",
    "entropy-16-bytes": b"\x0c\x00" + bytes(range(16)),
    "entropy-20-bytes": b"\x0c\xff" + bytes(range(20)),
    "entropy-24-bytes": b"\x0c\xff" + bytes(range(24)),
    "entropy-28-bytes": b"\x0c\xff" + bytes(range(28)),
    "entropy-32-bytes": b"\x0c\x06" + bytes(range(32)) + b"TREZOR",
    "entropy-12-bytes": b"\x0c\xff" + bytes(range(12)),
    "entropy-17-bytes": b"\x0c\xff" + bytes(range(17)),
    "entropy-passphrase-limits": b"\x0c\x02" + bytes(range(16)) + b" ~",
    "entropy-passphrase-0x1f": b"\x0c\x01" + bytes(range(16)) + b"\x1f",
    "entropy-passphrase-0x7f": b"\x0c\x01" + bytes(range(16)) + b"\x7f",
    "entropy-passphrase-not-ascii": b"\x0c\x02" + bytes(range(16)) + "é".encode(),
    "message-signature-no-key": b"\x0a" + bytes([31]) + b"\xff" * 64 + b"I agree",
}

# ---- descriptors, the first byte selects the network and the index. Some characters stand for a key, see
#      fuzz_descriptor.c: $ xpub, % xprv, & public key, ! WIF, " x-only key, ~ uncompressed key, ^ address, = other xprv ----


def descriptor(text, options=2):
    return bytes([options]) + text.encode()


DEEP_LEFT = '{' * 14 + 'pk(")' + ',pk(")}' * 14
descriptors = {
    "pk": descriptor("pk(&)"),
    "pk-uncompressed": descriptor("pk(~)"),
    "pkh-wif": descriptor("pkh(!)"),
    "wpkh-account": descriptor("wpkh([d34db33f/84h/0h/0h]$/<0;1>/*)"),
    "wpkh-regtest": descriptor("wpkh(%/84h/1h/0h/<0;1>/*)", 7),
    "wpkh-uncompressed": descriptor("wpkh(~)"),
    "sh-wpkh": descriptor("sh(wpkh(%/49'/0'/0'/0/*))"),
    "sh-pk-uncompressed": descriptor("sh(pk(~))"),
    "wsh-pkh": descriptor("wsh(pkh(=/*h))"),
    "wsh-pk-uncompressed": descriptor("wsh(pk(~))"),
    "wsh-wpkh": descriptor("wsh(wpkh(&))"),
    "sh-wsh-sortedmulti": descriptor("sh(wsh(sortedmulti(2,%/0/*,&,=/<3;4>/*)))", 4),
    "multi-3-keys": descriptor("multi(3,&,~,!)"),
    "multi-4-keys": descriptor("multi(1,&,&,&,&)"),
    "multi-threshold-0": descriptor("multi(0,&)"),
    "multi-threshold-too-high": descriptor("multi(2,&)"),
    "sh-multi-15-keys": descriptor("sh(multi(15" + ",&" * 15 + "))"),
    "sh-multi-16-keys": descriptor("sh(multi(15" + ",&" * 16 + "))"),
    "sh-multi-7-uncompressed": descriptor("sh(multi(1" + ",~" * 7 + "))"),
    "sh-multi-8-uncompressed": descriptor("sh(multi(1" + ",~" * 8 + "))"),
    "wsh-multi-16-keys": descriptor("wsh(multi(16" + ",%/1h/2/*" * 16 + "))"),
    "wsh-multi-17-keys": descriptor("wsh(multi(16" + ",&" * 17 + "))"),
    "tr-key": descriptor('tr([d34db33f/86h/0h/0h]=/0/*)'),
    "tr-tree": descriptor('tr(",{pk(!),{pkh(%/1h/<2;3>/*),{multi_a(1,&,"),sortedmulti_a(2,$/*,=/*,!)}}})', 5),
    "tr-multi-a-15-keys": descriptor('tr(",multi_a(15' + ',"' * 15 + "))"),
    "tr-multi-a-16-keys": descriptor('tr(",multi_a(15' + ',"' * 16 + "))"),
    "tr-deepest": descriptor('tr(",' + DEEP_LEFT + ")"),
    "tr-too-deep": descriptor('tr(",{' + DEEP_LEFT + ',pk(")})'),
    "tr-bracket-missing": descriptor('tr(",{pk("),{pk("),pk(")})'),
    "tr-uncompressed": descriptor("tr(~)"),
    "addr": descriptor("addr(^)"),
    "addr-wrong": descriptor("addr(1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3)"),
    "raw": descriptor("raw(0014" + HASH160 + ")"),
    "raw-longest": descriptor("raw(" + "6A" * 520 + ")"),
    "raw-too-long": descriptor("raw(" + "6a" * 521 + ")"),
    "raw-odd": descriptor("raw(6a6)"),
    "raw-empty": descriptor("raw()"),
    "origin-8-steps": descriptor("pk([d34db33f/1/2/3/4/5/6/7/8h]$)"),
    "origin-9-steps": descriptor("pk([d34db33f/1/2/3/4/5/6/7/8/9]$)"),
    "path-8-steps": descriptor("pk([d34db33f/1/2h]%/3h/4/<5;6>/7/8/*)", 6),
    "path-9-steps": descriptor("pk([d34db33f/1/2h]%/3h/4/<5;6>/7/8/9/*)"),
    "number-largest": descriptor("pk(%/2147483647h/2147483647)"),
    "number-too-large": descriptor("pk(%/2147483648)"),
    "number-with-zeros": descriptor("pk(%/0000000000001/*')"),
    "choice-hardened": descriptor("pk(%/<0;1h>/*)"),
    "choice-before-hardened": descriptor("pk(%/<0;1>/2h)"),
    "choice-hardened-star": descriptor("pk(%/<0h;1>/*h)"),
    "choice-same": descriptor("pk($/<1;01>)"),
    "choice-3-values": descriptor("pk($/<0;1;2>)"),
    "choice-twice": descriptor("pk($/<0;1>/<0;1>)"),
    "choice-behind-hardened": descriptor("pk(%/1h/<0;1>/*)"),
    "origin-and-hardened": descriptor("pk([d34db33f/5]%/1h/2)"),
    "path-behind-star": descriptor("pk($/*/1)"),
    "path-capital-h": descriptor("pk(%/1H)"),
    "bracket-too-many": descriptor("pk(&))"),
    "xpub-hardened": descriptor("pk($/1h)"),
    "xpub-hardened-first-script": descriptor('tr(",{pk($/1h),pk(")})'),
    "sortedmulti-other-order": descriptor("sortedmulti(1,~,!,$)"),
    "sortedmulti-same-order": descriptor("sortedmulti(1,$,!,~)"),
    "multi-other-order": descriptor("multi(1,~,!,$)"),
    "wif-with-path": descriptor("pk(!/1)"),
    "wrong-network": descriptor("wpkh(" + base58check(b"\xef" + bytes(31) + b"\1\1").decode() + ")"),
    "miniscript": descriptor("wsh(and_v(v:pk(&),older(10)))"),
    "musig": descriptor('tr(musig(&,&))'),
    "checksum": descriptor("raw(deadbeef)#89f8spxm"),
    "checksum-wrong": descriptor("raw(deadbeef)#89f8spxq"),
    "not-ascii": descriptor("pk(é)"),
    "empty": descriptor(""),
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


# ---- blocks as a peer sends them, see fuzz_block.c ----

SEGWIT = 1503626400  # from this time on, a block needs its witnesses
COMMITMENT = h("6a24aa21a9ed") + bytes(32)  # fuzz_block.c replaces the zeros by the hash of the witnesses
RESERVED = [[bytes(32)]]  # the witness of a coinbase with a commitment
OTHER_TX = tx([txin(index=7)], [txout(P2WPKH, 2000)], locktime=3)
TX_PAIR = [tx([txin(index=2)], [txout(P2SH)]), tx([txin(index=3)], [txout(P2WSH)])]


def coinbase(script=h("03a0bb0d"), outputs=(txout(P2PKH, 5000000000),), witness=None):
    return tx([bytes(32) + struct.pack("<I", 0xffffffff) + varint(len(script)) + script + struct.pack("<I", 0xffffffff)],
              outputs, witness)


def block(txs, timestamp=SEGWIT, version=4, root=bytes(32)):
    return struct.pack("<i", version) + bytes(32) + root + struct.pack("<III", timestamp, 0x207fffff, 0) + \
        varint(len(txs)) + b"".join(txs)


COMMITTED = coinbase(outputs=[txout(P2PKH), txout(COMMITMENT, 0)], witness=RESERVED)
blocks = {
    "genesis": HEADER + varint(1) + GENESIS_TX,
    "one-transaction": block([coinbase()]),
    "four-transactions": block([coinbase(), BIP143_TX, OTHER_TX, tx([txin()], [txout(P2TR)])]),
    "witnesses": block([COMMITTED, WITNESS_TX, BIP143_TX]),
    "commitment-only": block([COMMITTED, BIP143_TX]),
    "two-commitments": block([coinbase(outputs=[txout(h("6a24aa21a9ed") + b"\1" * 32, 0), txout(COMMITMENT + b"\0", 0)],
                                       witness=RESERVED), WITNESS_TX]),
    "wrong-commitment": block([coinbase(outputs=[txout(h("6a24aa21a9ed") + b"\1" * 32, 0)], witness=RESERVED), WITNESS_TX]),
    "commitment-too-short": block([coinbase(outputs=[txout(COMMITMENT[:-1], 0)], witness=RESERVED), WITNESS_TX]),
    "witness-without-commitment": block([coinbase(), WITNESS_TX]),
    "without-witnesses": block([coinbase(outputs=[txout(COMMITMENT, 0)]), BIP143_TX]),  # they were removed
    "without-witnesses-old": block([coinbase(outputs=[txout(COMMITMENT, 0)]), BIP143_TX], SEGWIT - 1),
    "reserved-value-missing": block([coinbase(outputs=[txout(COMMITMENT, 0)]), WITNESS_TX]),
    "reserved-value-too-short": block([coinbase(outputs=[txout(COMMITMENT, 0)], witness=[[bytes(31)]]), WITNESS_TX]),
    "reserved-value-too-long": block([coinbase(outputs=[txout(COMMITMENT, 0)], witness=[[bytes(33)]]), WITNESS_TX]),
    "two-reserved-values": block([coinbase(outputs=[txout(COMMITMENT, 0)], witness=[[bytes(32), bytes(32)]]), WITNESS_TX]),
    "two-coinbases": block([coinbase(), coinbase(h("03a1bb0d"))]),
    "no-coinbase": block([BIP143_TX, OTHER_TX]),
    "coinbase-with-two-inputs": block([tx([bytes(32) + h("ffffffff0151ffffffff"), txin()], [txout(P2PKH)])]),
    "no-transactions": block([]),
    "wrong-merkle-root": block([coinbase(), BIP143_TX], root=b"\1" * 32),
    "six-transactions": block([coinbase(), BIP143_TX, OTHER_TX, tx([txin()], [txout(P2TR)])] + TX_PAIR),
    "equal-neighbours": block([coinbase(), BIP143_TX, OTHER_TX, OTHER_TX]),  # the same root as without the last one
    "equal-neighbours-above": block([coinbase(), BIP143_TX, OTHER_TX, tx([txin()], [txout(P2TR)])] + TX_PAIR + TX_PAIR),
    "additional-byte": block([coinbase(), BIP143_TX]) + b"\0",
    "cut": block([coinbase(), BIP143_TX])[:-1],
    "only-header": block([coinbase()])[:80],
    "long-count": block([coinbase()])[:80] + h("fd0100") + coinbase(),  # 1, written with 3 bytes
    "transaction-without-outputs": block([coinbase(), tx([txin()], [])]),  # the library may accept or refuse it
    "smallest-transaction": block([tx([bytes(32) + h("ffffffff00ffffffff")], [txout(b"", 0)])]),  # 60 bytes
    "height-1": block([coinbase(h("51"))], version=2),
    "height-16": block([coinbase(h("60ff"))], version=2),
    "height-opcode-before-1": block([coinbase(h("50ff"))], version=2),
    "height-opcode-after-16": block([coinbase(h("61ff"))], version=2),
    "height-17": block([coinbase(h("0111"))], version=2),
    "height-4-bytes": block([coinbase(h("04ffffff7f00"))], version=2),
    "height-negative": block([coinbase(h("03a0bb8d"))], version=2),
    "height-5-bytes": block([coinbase(h("050102030405"))], version=2),
    "height-cut": block([coinbase(h("03a0bb"))], version=2),
    "height-zero": block([coinbase(h("00a0bb0d"))], version=2),
    "height-old-version": block([coinbase()], version=1),
    "height-empty-script": block([coinbase(b"")], version=2),
}

# ---- what the peers of a block scanner or of a block fetcher do: steps of 4 bytes, see fuzz_peers.h ----

ADD, HELLO, ANSWER, BLOCK, HEADERS, WAIT, CLOSE, OTHER = range(8)  # enum step_kind
RIGHT, STRIPPED, CHANGED, CUT, FORGED = range(5)  # enum form
PONG, PING, BLOCK_MESSAGE, HEADERS_MESSAGE, INV, VERSION, VERACK = range(7)  # some of the messages of STEP_OTHER


def step(kind, peer=0, a=0, b=0, form=RIGHT, position=None):
    if position is not None:
        b = position & 0xff
    return bytes([kind | form << 3 | (position or 0) >> 8 << 6, peer, a, b])


def peers(count):
    return b"".join(step(ADD) for _ in range(count)) + b"".join(step(HELLO, peer) for peer in range(count))


# 90 equal bytes are a valid version message if the byte is small. An odd one says that the peer has all blocks
HANDSHAKE = step(OTHER, 0, VERSION + 7 * 8, 1) + step(OTHER, 0, VERACK)


def answers(count, rounds, first=0, **args):
    """each peer answers its oldest request, again and again"""
    return b"".join(step(ANSWER, peer, **args) for _ in range(rounds) for peer in range(first, count))


def scan(count, steps, stop_at=255):
    return bytes([count - 1, stop_at]) + steps


# The scanner asks up to four peers for four blocks each: the first peer gets the blocks 0 to 3, the next one 4 to 7.
# A request is two messages, for the block and a ping, so the ping of the first block is request 1.
# The blocks 1, 4 and 7 are old ones with witnesses, 10 and 13 are new ones, see build_chain in fuzz_peers.h
scans = {
    "honest": scan(40, peers(4) + answers(4, 24)),
    "one-peer": scan(10, peers(1) + answers(1, 20)),
    "one-block": scan(1, peers(2) + answers(2, 2)),
    "ten-peers": scan(40, peers(10) + answers(10, 9)),
    "stopped": scan(40, peers(4) + answers(4, 6), stop_at=5),
    "stopped-at-the-end": scan(4, peers(1) + answers(1, 8), stop_at=3),
    "not-found": scan(1, peers(3) + b"".join(step(ANSWER, peer, 1) for peer in range(3))),
    "not-found-by-two": scan(1, peers(3) + step(ANSWER, 0, 1) + step(ANSWER, 1, 1) + answers(3, 2, first=2)),
    "not-found-later": scan(20, peers(4) + answers(4, 8, first=1) + step(ANSWER, 0, 7) + step(ANSWER, 1, 1) + step(ADD) +
                            step(HELLO, 4) + step(ANSWER, 4, 1) + step(ADD) + step(HELLO, 5) + step(ANSWER, 5, 1)),
    # Two peers don't have block 0. Then all blocks up to 15 arrive, and one peer doesn't have block 16, which is kept
    # at the same place as block 0 was. The pings of the blocks 0 and 16 are the requests 1, 8 and 9 at that time
    "not-found-for-another-block": scan(40, peers(4) + step(ANSWER, 0, 1) + step(ANSWER, 1, 0) + step(ANSWER, 1, 8) +
                                        b"".join(step(BLOCK, 2, b) for b in range(16)) + step(ANSWER, 2, 9)),
    "pong-after-the-block": scan(2, peers(1) + step(ANSWER, 0, 0) + step(ANSWER, 0, 0) + answers(1, 2)),
    "pong-of-another-peer": scan(1, peers(2) + step(OTHER, 1, PONG + 8) + step(OTHER, 0, PONG + 8, 7) + answers(1, 2)),
    "not-requested": scan(16, peers(2) + b"".join(step(BLOCK, 1, b) for b in range(16))),
    "last-block-first": scan(16, peers(1) + b"".join(step(BLOCK, 0, b) for b in reversed(range(16)))),
    "too-early": scan(40, peers(1) + step(BLOCK, 0, 16) + step(BLOCK, 0, 39) + answers(1, 8) + step(BLOCK, 0, 16)),
    "not-in-the-list": scan(5, peers(1) + step(BLOCK, 0, 5) + step(BLOCK, 0, 30) + answers(1, 10)),
    "block-again": scan(8, peers(2) + step(BLOCK, 1, 0) + step(BLOCK, 1, 0) + step(BLOCK, 0, 1) + step(BLOCK, 1, 1) + answers(2, 9)),
    "block-again-before-its-turn": scan(8, peers(2) + step(BLOCK, 1, 2) + step(BLOCK, 0, 2) + step(BLOCK, 1, 2) + answers(2, 9)),
    "without-witnesses": scan(16, peers(2) + step(BLOCK, 0, 1, form=STRIPPED) + step(BLOCK, 0, 0) + step(BLOCK, 1, 10, form=STRIPPED)),
    "wrong-witness": scan(16, peers(2) + step(BLOCK, 0, 13, form=CHANGED, position=535) + step(BLOCK, 1, 1, form=CHANGED, position=257)),
    "wrong-reserved-value": scan(16, peers(1) + step(BLOCK, 0, 10, form=CHANGED, position=150)),
    "wrong-transaction": scan(16, peers(2) + step(ANSWER, 0, form=CHANGED, position=10) + step(ANSWER, 1, form=CHANGED, position=0)),
    "cut-block": scan(16, peers(3) + step(ANSWER, 0, form=CUT, position=0) + step(ANSWER, 1, form=CUT, position=1) +
                      step(ANSWER, 2, 2, form=CUT, position=200)),
    "short-block": scan(4, peers(1) + step(OTHER, 0, BLOCK_MESSAGE + 4 * 8)),
    "timeout": scan(8, peers(2) + step(WAIT, a=120) + step(ANSWER, 1) + step(WAIT, a=121) + step(ADD) + step(HELLO, 2) + answers(3, 9, first=2)),
    "others-wait": scan(40, peers(4) + answers(4, 8, first=1) + step(WAIT, a=15) + step(WAIT, a=16) + answers(4, 8, first=1)),
    "others-wait-again": scan(40, peers(4) + answers(4, 8, first=1) + step(WAIT, a=16) + step(WAIT, a=30) + step(WAIT, a=31) +
                              answers(4, 8, first=2) + step(WAIT, a=60) + step(WAIT, a=61)),
    "nobody-else": scan(4, peers(1) + step(WAIT, a=119)),
    "peer-leaves": scan(16, peers(3) + step(CLOSE, 0) + answers(3, 8, first=1) + step(CLOSE, 1) + step(CLOSE, 2)),
    "no-handshake": scan(4, step(ADD) + step(ADD) + step(BLOCK, 0, 0) + step(OTHER, 1, VERACK) + step(HELLO, 0) + step(BLOCK, 1, 0)),
    "handshake-of-equal-bytes": scan(4, step(ADD) + HANDSHAKE + answers(1, 8)),
    "not-all-blocks": scan(4, step(ADD) + step(OTHER, 0, VERSION + 7 * 8, 2) + step(OTHER, 0, VERACK)),
    "short-wait": scan(4, peers(2) + step(WAIT, a=14) + answers(2, 4)),  # each peer could take the blocks of the other
    "handshake-again": scan(4, peers(1) + step(HELLO, 0) + answers(1, 8)),
    "other-messages": scan(4, peers(1) + b"".join(step(OTHER, 0, which + 8 * size, 3) for which in range(8) for size in (1, 5, 6)) + answers(1, 8)),
    "headers": scan(4, peers(1) + step(HEADERS, 0, 0, 11) + step(HEADERS, 0, 3, form=STRIPPED) + answers(1, 8)),
    "block-of-another-chain": scan(4, peers(1) + step(BLOCK, 0, 0, form=FORGED) + step(ANSWER, 0, form=FORGED) + answers(1, 8)),
    "no-peers": scan(40, step(HELLO) + step(ANSWER) + step(WAIT, a=200)),
}


def fetch(want, steps, first=None, last=None):
    """by height between the blocks first and last, or by hash without them"""
    return bytes([first is not None, want, first or 0, last or 0]) + steps


# The fetcher asks one peer at a time. A request is two messages, for the block or the headers and a ping. With byte 3,
# a peer sends up to 12 headers. From block 5 to block 35, that is three messages: 6 to 17, 18 to 29, and 30 to 39
ALL_HEADERS_OF_5_TO_35 = b"".join(step(ANSWER, 0, which, 11) for which in range(3))
fetches = {
    "by-hash": fetch(20, peers(1) + answers(1, 2)),
    "by-height": fetch(20, peers(1) + ALL_HEADERS_OF_5_TO_35 + step(ANSWER, 0, 3), 5, 35),
    "at-the-first-checkpoint": fetch(5, peers(1) + answers(1, 2), 5, 35),
    "at-the-second-checkpoint": fetch(35, peers(1) + answers(1, 2), 5, 35),
    "between-neighbours": fetch(6, peers(1) + answers(1, 2), 5, 6),
    "after-the-second-checkpoint": fetch(36, b"", 5, 35),
    "before-the-first-checkpoint": fetch(4, b"", 5, 35),
    "last-block": fetch(38, peers(1) + answers(1, 4, b=11), 30, 39),
    "one-header-per-message": fetch(20, peers(1) + answers(1, 64), 5, 35),
    "more-headers-than-necessary": fetch(7, peers(1) + answers(1, 4, b=11), 5, 8),
    "block-before-the-headers": fetch(20, peers(1) + step(BLOCK, 0, 20) + ALL_HEADERS_OF_5_TO_35 + step(ANSWER, 0, 3), 5, 35),
    "block-without-request": fetch(20, peers(2) + step(BLOCK, 1, 20) + step(BLOCK, 0, 21) + step(BLOCK, 0, 20, form=FORGED) +
                                   step(BLOCK, 0, 20)),
    # the headers have passed the block, but not the second checkpoint: nobody knows yet if they are right
    "block-between-the-headers": fetch(20, peers(1) + ALL_HEADERS_OF_5_TO_35[:8] + step(BLOCK, 0, 20) + ALL_HEADERS_OF_5_TO_35[8:] +
                                       step(ANSWER, 0, 3), 5, 35),
    "block-of-another-chain-between-the-headers": fetch(20, peers(2) + step(ANSWER, 0, 0, 11) + step(ANSWER, 0, 1, 1) +
                                                        step(ANSWER, 0, 2, 11, form=FORGED) + step(BLOCK, 0, 20, form=FORGED) +
                                                        step(ANSWER, 0, 3, 11, form=FORGED) + answers(2, 8, first=1, b=11), 5, 35),
    # a position changes one bit: 47 is in the first header of twelve, 447 in the sixth, and 445 in the sixth of ten
    "wrong-first-header": fetch(20, peers(2) + step(ANSWER, 0, form=CHANGED, position=47) + answers(2, 8, first=1, b=11), 5, 35),
    "wrong-header-in-the-middle": fetch(20, peers(1) + step(ANSWER, 0, form=CHANGED, position=447), 5, 35),
    # 231 is in the third header of the second message, which is the one of block 20. The peer goes on after it
    "wrong-header-of-the-block": fetch(20, peers(2) + step(ANSWER, 0, 0, 11) + step(ANSWER, 0, 1, form=CHANGED, position=231) +
                                       step(ANSWER, 0, 2, 11) + step(ANSWER, 0, 3, 11) + answers(2, 8, first=1, b=11), 5, 35),
    "wrong-last-header": fetch(20, peers(2) + ALL_HEADERS_OF_5_TO_35[:8] + step(ANSWER, 0, 2, form=CHANGED, position=445) +
                               answers(2, 8, first=1, b=11), 5, 35),
    "other-chain": fetch(20, peers(2) + b"".join(step(ANSWER, 0, which, 11, form=FORGED) for which in range(3)) +
                         answers(2, 8, first=1, b=11), 5, 35),
    "other-chain-after-some": fetch(20, peers(2) + step(ANSWER, 0, 0, 11) + step(ANSWER, 0, 1, 11, form=FORGED) +
                                    step(ANSWER, 0, 2, 11, form=FORGED) + answers(2, 8, first=1, b=11), 5, 35),
    "other-chain-without-request": fetch(20, peers(1) + step(HEADERS, 0, 6, 11, form=FORGED) + step(HEADERS, 0, 18, 11, form=FORGED), 5, 35),
    "headers-with-a-gap": fetch(20, peers(1) + step(ANSWER, 0, b=2) + step(HEADERS, 0, 12, 3), 5, 35),
    "headers-again": fetch(20, peers(1) + step(ANSWER, 0, b=2) + step(HEADERS, 0, 6, 2), 5, 35),
    "headers-of-another-peer": fetch(20, peers(2) + step(HEADERS, 1, 6, 11) + ALL_HEADERS_OF_5_TO_35 + step(ANSWER, 0, 3), 5, 35),
    "headers-without-request": fetch(20, peers(1) + step(HEADERS, 0, 21, 3) + answers(1, 2)),
    "headers-after-the-second-checkpoint": fetch(20, peers(1) + ALL_HEADERS_OF_5_TO_35 + step(HEADERS, 0, 36, 3) +
                                                 step(ANSWER, 0, 3), 5, 35),
    "cut-headers": fetch(20, peers(3) + step(ANSWER, 0, form=CUT, position=0) + step(ANSWER, 1, form=CUT, position=81) +
                         step(ANSWER, 2, form=CUT, position=82), 5, 35),
    "no-headers": fetch(20, peers(3) + b"".join(step(ANSWER, peer, form=STRIPPED) for peer in range(3)), 5, 35),
    "no-headers-after-some": fetch(20, peers(2) + step(ANSWER, 0, b=3) + step(HEADERS, 0, form=STRIPPED) +
                                   answers(2, 8, first=1, b=11), 5, 35),
    "not-found": fetch(20, peers(3) + b"".join(step(ANSWER, peer, 1) for peer in range(3))),
    "not-found-by-two": fetch(20, peers(3) + step(ANSWER, 0, 1) + step(ANSWER, 1, 1) + answers(3, 2, first=2)),
    "pong-after-the-headers": fetch(20, peers(1) + step(ANSWER, 0, b=3) + step(ANSWER, 0) + answers(1, 8, b=11), 5, 35),
    "pong-of-another-peer": fetch(20, peers(2) + step(OTHER, 1, PONG + 8) + step(OTHER, 0, PONG + 8, 7) + answers(1, 2)),
    "without-witnesses": fetch(10, peers(2) + step(ANSWER, 0, form=STRIPPED) + answers(2, 2, first=1)),
    "without-witnesses-old": fetch(4, peers(1) + step(ANSWER, 0, form=STRIPPED)),
    "wrong-witness": fetch(13, peers(2) + step(ANSWER, 0, form=CHANGED, position=535) + answers(2, 2, first=1)),
    "wrong-transaction": fetch(13, peers(2) + step(ANSWER, 0, form=CHANGED, position=10) + answers(2, 2, first=1)),
    "cut-block": fetch(13, peers(2) + step(ANSWER, 0, form=CUT, position=300) + answers(2, 2, first=1)),
    "short-block": fetch(13, peers(1) + step(OTHER, 0, BLOCK_MESSAGE + 4 * 8)),
    "timeout": fetch(20, peers(2) + step(WAIT, a=120) + step(WAIT, a=121) + answers(2, 2, first=1)),
    "timeout-of-headers": fetch(20, peers(2) + step(ANSWER, 0, b=3) + step(WAIT, a=200) + answers(2, 8, first=1, b=11), 5, 35),
    "peer-leaves": fetch(20, peers(2) + step(ANSWER, 0, b=7) + step(CLOSE, 0) + answers(2, 8, first=1, b=11), 5, 35),
    "all-peers-leave": fetch(20, peers(2) + step(CLOSE, 0) + step(CLOSE, 1) + step(ADD) + step(HELLO, 2)),
    "no-handshake": fetch(20, step(ADD) + step(ADD) + step(BLOCK, 0, 20) + step(HEADERS, 0, 0, 3) + step(OTHER, 1, VERACK) + step(HELLO, 0)),
    "handshake-of-equal-bytes": fetch(20, step(ADD) + HANDSHAKE + answers(1, 2)),
    "not-all-blocks": fetch(20, step(ADD) + step(OTHER, 0, VERSION + 7 * 8, 2) + step(OTHER, 0, VERACK)),
    "more-peers-than-necessary": fetch(20, peers(6) + step(BLOCK, 4, 20) + step(CLOSE, 0) + answers(6, 2, first=1)),
    "other-messages": fetch(20, peers(1) + b"".join(step(OTHER, 0, which + 8 * size, 3) for which in range(8) for size in (1, 5, 6)), 5, 35),
    "no-peers": fetch(20, step(ANSWER) + step(WAIT, a=200), 5, 35),
}

# ---- transaction builder: a list of calls, see fuzz_txbuilder.c ----


def amount(value):
    return b"\0" + struct.pack("<H", value)


def add_input(txid, vout, address, value):
    return bytes([0, txid * 16 + vout, address]) + amount(value)


def add_output(address, value):
    return bytes([100, address]) + amount(value)


def set_change(address, rate):
    return bytes([170, address]) + amount(rate)


KEY_0, KEY_1 = b"\xc8\0", b"\xc8\1"
ALL_TYPES = b"".join(add_input(1, i, i, 10000) for i in range(8))
builder_calls = {
    "all-types": ALL_TYPES + add_output(7, 60000) + set_change(2, 1000) + KEY_0 + KEY_1,
    "missing-key": ALL_TYPES + add_output(7, 60000) + set_change(2, 1000) + KEY_0,
    "no-change": add_input(1, 0, 3, 50000) + add_output(0, 45000) + KEY_0,
    "dust-change": add_input(1, 0, 2, 50000) + add_output(3, 49500) + set_change(3, 1000) + KEY_0,
    "allowed-dust": add_input(1, 0, 3, 50000) + b"\xfb" + add_output(2, 293) + add_output(3, 49707) + KEY_0,
    "only-change": add_input(1, 0, 1, 50000) + set_change(3, 5000) + KEY_0,
    "too-little": add_input(1, 0, 0, 1000) + add_output(1, 999) + set_change(3, 1000) + KEY_0,
    "duplicate": add_input(1, 0, 0, 1000) + add_input(1, 0, 0, 1000) + add_output(1, 100) + KEY_0,
    "fee-too-high": add_input(1, 0, 3, 50000) + add_output(0, 1000) + b"\xe6" + amount(1000) + amount(10000) + KEY_0,
    "data-and-locktime": add_input(1, 0, 3, 50000) + b"\xdc\x50" + b"\xf0" + struct.pack("<I", 800000) + b"\xf1" + struct.pack("<I", 1) + KEY_0,
    "change-position": add_input(1, 0, 3, 50000) + add_output(0, 1000) + add_output(1, 2000) + set_change(2, 1000) + b"\xfc\1" + KEY_0,
    "other-script": add_input(1, 0, 3, 50000) + b"\xff\x04" + h("51024e73") + amount(240) + set_change(0, 1) + KEY_0,
    "wrong-network": add_input(1, 0, 3, 50000) + add_output(8, 1000) + KEY_0,
    "unsupported-input": add_input(1, 0, 9, 50000) + add_output(0, 1000) + KEY_0,
    "large-amount": add_input(1, 0, 3, 1000) + bytes([0, 1, 3, 0xff]) + struct.pack("<q", 2100000000000000) + add_output(0, 100) + KEY_0,
}


# ---- records in the file of a wallet, see fuzz_wallet.c ----

# the first two addresses of its keys, bc1qcr8te4... and bc1qnjg0jd...
KEY_0 = h("0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2")
KEY_1 = h("00149c90f934ea51fa0f6504177043e0908da6929983")
# the first two for change, bc1q8c6fsh... and the next one
CHANGE_0 = h("00143e34985dca6fddc9fb369940e4c7d8e2873f529c")
CHANGE_1 = h("00144227d834f1aae95273f0c87495f4ff0cb3665452")
OPTION_KEYS, OPTION_RAW, OPTION_LENGTH = 1, 2, 4
GENESIS_MAINNET = h("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")[::-1]
DESCRIPTOR = b"wpkh([73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)#qf45pmyh"
END, DAMAGED = b"\xff", b"\xfe"


def record(kind, data):
    return struct.pack("<BH", kind, len(data)) + data


def next_index(n, branch=0):
    """branch: 0 for addresses, 1 for change"""
    return record(3, struct.pack("<BI", branch, n))


def wallet_block(height):
    return record(5, struct.pack("<I32sI", height, bytes([height % 256]) * 32, (1700000000 + height) % 2**32))


def wallet_tx(height, position, spends, outputs, ours, rest=b""):
    """spends: which transaction before this one, or None. outputs: (amount, script), ours: (position, key) or (position, key, branch)"""
    previous = b"\x22" * 32 if spends is None else bytes([spends]) + bytes(31) # fuzz_wallet.c replaces it by the hash
    raw = struct.pack("<iB32sIBIB", 2, 1, previous, 0, 0, 0xffffffff, len(outputs))
    raw += b"".join(struct.pack("<qB", amount, len(script)) + script for amount, script in outputs) + bytes(4)
    data = struct.pack("<IIII", height, position, 1700000000 + height, len(ours))
    return record(4, data + b"".join(struct.pack("<IBI", output[0], output[2] if len(output) > 2 else 0, output[1]) for output in ours) + raw + rest)


def wallet_input(records, options=0, cut=0):
    return bytes([options, cut]) + records


PAYMENT = wallet_tx(1, 1, None, [(5000, KEY_0), (7, P2PKH), (6000, KEY_1)], [(0, 0), (2, 1)]) + wallet_block(1)
CHANGE = wallet_tx(2, 3, 0, [(3000, CHANGE_1), (100, P2PKH), (900, CHANGE_0), (50, KEY_0)], [(0, 1, 1), (2, 0, 1), (3, 0)]) + wallet_block(2)
SPEND = wallet_tx(2, 3, 0, [(100, P2PKH), (4000, KEY_1)], [(1, 1)]) + wallet_block(2)
MAX_MONEY = 21000000 * 100000000
wallets = {
    "empty": wallet_input(b""),
    "address": wallet_input(next_index(1) + END + next_index(2) + END),
    "index-highest": wallet_input(next_index(0x80000000)),
    "index-smaller": wallet_input(next_index(2) + next_index(1)),
    "payment": wallet_input(next_index(2) + wallet_block(0) + PAYMENT + END),
    "not-given-out": wallet_input(next_index(1) + PAYMENT),
    "spend": wallet_input(next_index(2) + END + PAYMENT + END + SPEND + wallet_block(3) + END),
    "only-spend": wallet_input(next_index(2) + PAYMENT + wallet_tx(2, 1, 0, [(100, P2PKH)], []) + wallet_block(2)),
    "same-block": wallet_input(next_index(2) + wallet_tx(1, 1, None, [(5000, KEY_0)], [(0, 0)]) + wallet_tx(1, 2, 0, [(4000, KEY_1)], [(0, 1)]) + wallet_block(1)),
    "coinbase": wallet_input(next_index(2) + record(4, struct.pack("<IIII", 1, 0, 1700000001, 1) + struct.pack("<IBI", 0, 0, 0) +
                                    struct.pack("<iB32sIBBIB", 1, 1, b"", 0xffffffff, 1, 0x51, 0xffffffff, 1) +
                                    struct.pack("<qB", 5000000000, 22) + KEY_0 + bytes(4)) + wallet_block(1)),
    "undo": wallet_input(next_index(2) + PAYMENT + SPEND + END + record(6, struct.pack("<I", 2)) + wallet_block(2) + END),
    "undo-everything": wallet_input(next_index(2) + PAYMENT + SPEND + record(6, bytes(4)) + wallet_block(9)),
    "spent-twice": wallet_input(next_index(2) + PAYMENT + SPEND + wallet_tx(3, 1, 1, [(1, KEY_0)], [(0, 0)]) + wallet_block(3)),
    "no-block": wallet_input(next_index(2) + PAYMENT + wallet_tx(2, 1, 0, [(1, KEY_0)], [(0, 0)])),
    "gap": wallet_input(wallet_block(1) + wallet_block(3)),
    "last-height": wallet_input(wallet_block(0xffffffff)),
    "wrong-key": wallet_input(next_index(2) + wallet_tx(1, 1, None, [(1, KEY_0)], [(0, 1)]) + wallet_block(1)),
    "output-twice": wallet_input(next_index(2) + wallet_tx(1, 1, None, [(1, KEY_0)], [(0, 0), (0, 0)]) + wallet_block(1)),
    "most-money": wallet_input(next_index(2) + wallet_tx(1, 1, None, [(MAX_MONEY, KEY_0)], [(0, 0)]) + wallet_block(1)),
    "too-much-money": wallet_input(next_index(2) + wallet_tx(1, 1, None, [(MAX_MONEY + 1, KEY_0)], [(0, 0)]) + wallet_block(1)),
    "unknown-type": wallet_input(record(7, b"new")),
    "keys-again": wallet_input(record(2, b"\1\0wpkh(xprv")),
    "empty-commit": wallet_input(END),
    "cut": wallet_input(next_index(2) + END + PAYMENT, cut=1),
    "damaged": wallet_input(next_index(1) + END + DAMAGED + next_index(2) + END + next_index(2) + END),
    "damaged-last": wallet_input(next_index(1) + END + DAMAGED + next_index(2) + END),
    "length": wallet_input((next_index(2) + wallet_tx(1, 1, None, [(5000, KEY_0)], [(0, 0)]))[:-4], OPTION_LENGTH), # no lock time
    "index-longer": wallet_input(record(3, bytes(6))),
    "index-branch": wallet_input(next_index(1, 2)),
    "index-change": wallet_input(next_index(3, 1) + next_index(2) + END + next_index(4, 1) + next_index(3) + END),
    "index-change-smaller": wallet_input(next_index(3, 1) + next_index(2, 1)),
    "change": wallet_input(next_index(2) + PAYMENT + END + next_index(2, 1) + CHANGE + END),
    "change-not-used": wallet_input(next_index(2) + PAYMENT + END + next_index(1, 1) + CHANGE + END),
    "change-wrong-branch": wallet_input(next_index(2) + next_index(2, 1) + wallet_tx(1, 1, None, [(1, CHANGE_1)], [(0, 1, 0)]) + wallet_block(1)),
    "change-branch-2": wallet_input(next_index(2) + next_index(2, 1) + wallet_tx(1, 1, None, [(1, CHANGE_1)], [(0, 1, 2)]) + wallet_block(1)),
    "block-longer": wallet_input(record(5, bytes(41))),
    "undo-longer": wallet_input(record(6, bytes(5))),
    "tx-longer": wallet_input(next_index(2) + wallet_tx(1, 1, None, [(5000, KEY_0)], [(0, 0)], b"\0") + wallet_block(1)),
    "tx-again": wallet_input(next_index(2) + PAYMENT + wallet_tx(2, 1, None, [(5000, KEY_0), (7, P2PKH), (6000, KEY_1)], [(0, 0), (2, 1)]) + wallet_block(2)),
    "cut-first-commit": wallet_input(b"", cut=1),
    "encrypted": wallet_input(record(1, GENESIS_MAINNET + struct.pack("<Q", 1700000000) + DESCRIPTOR) +
                              record(2, b"\1\1" + bytes(16) + struct.pack("<III", 1 << 17, 8, 1) + bytes(160)) + END + next_index(2) + PAYMENT, OPTION_KEYS),
    "watch-only": wallet_input(record(1, GENESIS_MAINNET + struct.pack("<Q", 1700000000) + DESCRIPTOR) + record(2, bytes(2)) + END + next_index(2) + PAYMENT + END, OPTION_KEYS),
    "raw": wallet_input(struct.pack("<II", 1, 5) + bytes(16) + b"\3\0\0\0\0", OPTION_RAW),
}


def write(directory, seeds):
    os.makedirs(directory, exist_ok=True)
    for name, data in seeds.items():
        with open(os.path.join(directory, name), "wb") as f:
            f.write(data)


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    core = [("tx", transactions), ("script", scripts), ("address", addresses), ("key", keys), ("descriptor", descriptors),
            ("taproot", trees), ("txbuilder", builder_calls)]
    net = [("p2p", messages), ("net", streams), ("block", blocks), ("scan", scans), ("fetch", fetches)]
    wallet = [("wallet", wallets)]
    for part, targets in [("", core), ("net", net), ("wallet", wallet)]:
        out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(root, part, "fuzz", "corpus")
        for target, seeds in targets:
            write(os.path.join(out, target), seeds)


if __name__ == "__main__":
    main()
