#!/usr/bin/env python3
# Copyright (c) 2016 Jonas Schnelli
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Tests bitcointool, in the current directory. net/test/tooltests_net.py tests the tools of btc_net"""

import hashlib, hmac, os, re, shlex, struct, sys
from subprocess import PIPE, call, run

valgrind = "VALGRIND_TOOLTESTS" in os.environ
commands = []
commands.append(["-v", 0])
commands.append(["-foobar", 1])
commands.append(["-c genkey", 0])
commands.append(["-c genkey --testnet", 0])
commands.append(["-c genkey --regtest", 0])
commands.append(["", 1])
commands.append(["-c hdprintkey", 1])
commands.append(["-c hdprintkey -p xpub6MR9tbm8V5pGFTQ9hTATxd4kPgdKKqU75ED8s3rddrSknLHgZy1H4Wh596jgoYNH7WNcKEVM1wfKD2pTSdj5Hm7CMJwwyRjHYPQCT2LJXwm", 0])
commands.append(["-c hdprintkey -p tprv8ZgxMBicQKsPegfnEE6sgR64tuPn72fX965MeazaJC72Sfi5JfqLrCnQmA9vTJTCxfDpiq2jWBSLc8L2Uy497ij5iT4KDvXYZRWxCNWPugm", 1])
commands.append(["-c hdprintkey -p tprv8ZgxMBicQKsPegfnEE6sgR64tuPn72fX965MeazaJC72Sfi5JfqLrCnQmA9vTJTCxfDpiq2jWBSLc8L2Uy497ij5iT4KDvXYZRWxCNWPugm --testnet", 0])
commands.append(["-c pubfrompriv -p L15mEfW7s13utgsTrziK52z6HC1jEZbp3R9ma7qPfwCphhtJFmjp", 0]) #successfull WIF to pub
commands.append(["-c pubfrompriv", 1]) #missing required argument
commands.append(["-c pubfrompriv -p L15mEfW7s13utgsTrziK52z6HC1jEZbp3R9", 1]) #invalid WIF key
commands.append(["-c addrfrompub -p 02b905509e4c9bd9b2fc87c95a6e6897f70ee9fd8bd2f1d9dc9a270b62ec11f47e", 1])
commands.append(["-c addrfrompub -k 02b905509e4c9bd9b2fc87c95a6e6897f70ee9fd8bd2f1d9dc9a270b62ec11f47e", 0])
commands.append(["-c hdgenmaster", 0])
commands.append(["-c hdderive -p xpub6MR9tbm8V5pGFTQ9hTATxd4kPgdKKqU75ED8s3rddrSknLHgZy1H4Wh596jgoYNH7WNcKEVM1wfKD2pTSdj5Hm7CMJwwyRjHYPQCT2LJXwm -m m/100h/10h/100/10", 1]) #hardened keypath with pubkey
commands.append(["-c hdderive -p xprv9s21ZrQH143K3jC7xiaZ4EWrJdwJgtrEBmbVBpnoLNo91RCkdzkviG2GjgmN7xaDSDgPihJWu7JRGVcLUSoJdW8fHhGSpjQGUMoU2e8KjBY -m m/100h/10h/100/10", 0])
commands.append(["-c hdderive -p xprv9s21ZrQH143K3jC7xiaZ4EWrJdwJgtrEBmbVBpnoLNo91RCkdzkviG2GjgmN7xaDSDgPihJWu7JRGVcLUSoJdW8fHhGSpjQGUMoU2e8KjBY -m n/100h/10h/100/10", 1]) #wrong keypath prefix
commands.append(["-c hdderive -p xpub6MR9tbm8V5pGFTQ9hTATxd4kPgdKKqU75ED8s3rddrSknLHgZy1H4Wh596jgoYNH7WNcKEVM1wfKD2pTSdj5Hm7CMJwwyRjHYPQCT2LJXwm -m m/100/10/100/10", 0])
commands.append(["-c hdderive", 1]) #missing key
commands.append(["-c hdderive -p xpub6MR9tbm8V5pGFTQ9hTATxd4kPgdKKqU75ED8s3rddrSknLHgZy1H4Wh596jgoYNH7WNcKEVM1wfKD2pTSdj5Hm7CMJwwyRjHYPQCT2LJXwm", 1]) #missing keypath

tx = "0200000001554fb2f97f8fe299bf01004c70ec1930bc3c51fe162d1f81b18089e4f7cae470000000006a47304402207f5af3a9724be2946741e15b89bd2c989c9c20a0dfb519cb14b4efdaad945dc502206507ec7a3ba91be7794312961294c7a09a7bc693d918ab5a93712ff8576995fc012103caef57fae78ec425f5ff99d805fddd2417f3bfa7c7b0ec3b6b860cf6cc0e1d99ffffffff0100c63e05000000001976a91415e7469e21938db38e943abd7a2c1073c00e0edd88ac00000000"

def tool_command(tool):
    # absolute path instead of a shell, this also works on Windows
    base = [os.path.abspath(tool)]
    if valgrind:
        # 99, because some commands are expected to return 1
        base = ["valgrind", "--track-origins=yes", "--error-exitcode=99", "--leak-check=full"] + base
    return base

def run_commands(tool, commands):
    base = tool_command(tool)
    for args, expected in commands:
        retcode = call(base + args.split())
        if retcode != expected:
            print("ERROR during %s %s: exit code %d, expected %d" % (tool, args, retcode, expected))
            sys.exit(1)

# arguments with spaces have to be a list
def split_args(args):
    return args.split() if isinstance(args, str) else args

# checks single lines of the output
def check_output(tool, args, lines):
    result = run(tool_command(tool) + split_args(args), stdout=PIPE, universal_newlines=True)
    missing = [line for line in lines if line not in result.stdout.splitlines()]
    if result.returncode != 0 or missing:
        print("ERROR during %s %s: exit code %d, missing in the output: %s" % (tool, args, result.returncode, missing))
        sys.exit(1)

# exit code 1, with this error message
def check_error(tool, args, message):
    result = run(tool_command(tool) + split_args(args), stdout=PIPE, universal_newlines=True)
    if result.returncode != 1 or "Error: " + message not in result.stdout:
        print("ERROR during %s %s: exit code %d, wrong error message: %s" % (tool, args, result.returncode, result.stdout))
        sys.exit(1)

# only for data that doesn't start with a zero
def base58check(data):
    data += checksum(data)
    number, text = int.from_bytes(data, "big"), ""
    while number:
        number, digit = divmod(number, 58)
        text = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[digit] + text
    return text

def private_key_wif(key):
    return base58check(b"\x80" + bytes.fromhex(key) + b"\1")

# the tool prints hashes like Bitcoin Core, in the reverse order of the BIPs
def reverse_hex(hash_hex):
    return bytes.fromhex(hash_hex)[::-1].hex()

# P2WPKH and P2SH-P2WPKH, examples of BIP143. The signatures are always the same
def test_sign_segwit():
    unsigned = "0100000001db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a54770100000000feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac92040000"
    signed = "01000000000101db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a5477010000001716001479091972186c449eb1ded22b78e40d009bdf0089feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac02473044022047ac8e878352d3ebbde1c94ce3a10d057c24175747116f8288e5d794d12d482f0220217f36a485cae903c713331d877c1f64677e3622ad4010726870540656fe9dcb012103ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a2687392040000"
    script = "a9144733f37cf4db86fbc2efed2500b4f4e49f31202387"
    key = " -p " + private_key_wif("eb696a065ef48a2192da5b28b694f87544b30fae8327c4510137a922f32c6dcf")
    sighash = "hash: " + reverse_hex("64f3b0f4dd2bb3aa1ce8566d220cc74dda9df97d8490cc81d89d735c92e59fb6")
    der = "signature DER (+hashtype): 3044022047ac8e878352d3ebbde1c94ce3a10d057c24175747116f8288e5d794d12d482f0220217f36a485cae903c713331d877c1f64677e3622ad4010726870540656fe9dcb01"
    prevouts = "-c sign -x %s --prevouts 1000000000:%s" % (unsigned, script)
    check_output("bitcointool", prevouts + key, [sighash, "sighashtype: 1", "script-type: TX_SCRIPTHASH", "signed TX: " + signed])
    check_output("bitcointool", prevouts + " -h 1" + key, [sighash, "signed TX: " + signed])
    check_output("bitcointool", "-c sign -x %s -s %s -a 1000000000%s" % (unsigned, script, key), [sighash, der, "signed TX: " + signed])
    check_output("bitcointool", prevouts, ["hash: unknown, P2SH needs the private key"])
    check_error("bitcointool", prevouts + " -p L15mEfW7s13utgsTrziK52z6HC1jEZbp3R9ma7qPfwCphhtJFmjp", "No signature created") # another key
    check_error("bitcointool", "-c sign -x %s -s %s -a 1000000000 -p L15mEfW7s13utgsTrziK52z6HC1jEZbp3R9ma7qPfwCphhtJFmjp" % (unsigned, script), "No signature created")

    unsigned = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000"
    prevouts = "625000000:2103c9f4836b9a4f77fc0d81f7bcb01b7f1b35916864b9476c241ce9fc198bd25432ac,600000000:00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1"
    sighash = "hash: " + reverse_hex("c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670")
    check_output("bitcointool", "-c sign -i 1 -x %s --prevouts %s" % (unsigned, prevouts), [sighash])
    script = "-c sign -i 1 -x %s -s " % unsigned
    check_output("bitcointool", script + "00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1 -a 600000000", [sighash])
    check_output("bitcointool", script + "00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1", ["!!!Warning: the amount is part of the hash and is missing, 0 is used (use -a or --prevouts)"])
    check_error("bitcointool", script + "001", "Invalid script hex")
    check_error("bitcointool", script + "4c", "Creating the signature hash failed") # malformed
    check_error("bitcointool", script + "51 -h 4" + key, "No signature created") # undefined hash type
    if sys.platform != "win32": # there, a command line can only have 32,767 characters
        check_error("bitcointool", "-c sign -s 51 -x " + "00" * (50 * 1024 + 1), "tx too large")

# the vectors are from Bitcoin Core: util_tests.cpp and rpc_signmessagewithprivkey.py
def test_messages():
    wif = private_key_wif("d97f5108f11cda6eeebaaa420fef0726b1f898060b98489fa3098463c0032866")
    address, message = "15CRxFdyRpGZLW9w8HnHvVduizdL5jKNbs", "Trust no one"
    signature = "IPojfrX2dfPnH26UegfbGQQLrdK844DlHq5157/P6h57WyuS/Qsl+h/WSVGDF4MUi4rWSswW38oimDYfNNUBUOk="
    test_wif, test_address, test_message = "cUeKHd5orzT3mz8P9pxyREHfsWtVfgsfDjiZZBcjUBAaGk1BTj7N", "mpLQjfK79b7CCV4VMJWEWAj5Mpx8Up5zxB", "This is just a test message"
    test_signature = "INbVnW4e6PeRmsv2Qgu8NuopvrVjkcxob+sX8OcZG0SALhWybUjzMLPdAsXI46YZGb0KQTRii+wWIQzRpG/U+S0="

    def sign(wif, message, *options):
        return ["-c", "signmessage", "-p", wif, "--message", message] + list(options)

    def verify(address, signature, message, *options):
        return ["-c", "verifymessage", "--address", address, "--signature", signature, "--message", message] + list(options)

    valid = ["The signature is valid"]
    check_output("bitcointool", sign(wif, message), ["address: " + address, "signature: " + signature])
    check_output("bitcointool", verify(address, signature, message), valid)
    check_output("bitcointool", verify("11canuhp9X2NocwCq7xNrQYTmUgZAnLK3", "IIcaIENoYW5jZWxsb3Igb24gYnJpbmsgb2Ygc2Vjb25kIGJhaWxvdXQgZm9yIGJhbmtzIAaHRtbCeDZINyavx14=", "Trust me"), valid)
    for network in ("--testnet", "--regtest"):
        check_output("bitcointool", sign(test_wif, test_message, network), ["address: " + test_address, "signature: " + test_signature])
        check_output("bitcointool", verify(test_address, test_signature, test_message, network), valid)

    wrong_signature = "The signature is not valid for this address and message"
    for wrong in ("", message + " ", " " + message, message + "\n", message.lower(), test_message):
        check_error("bitcointool", verify(address, signature, wrong), wrong_signature)
    for wrong in ("", "x", signature[:-1], signature + "=", signature + "\n", signature.lower(), test_signature):
        check_error("bitcointool", verify(address, wrong, message), wrong_signature)
    check_error("bitcointool", verify("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", signature, message), wrong_signature)
    for wrong in ("", "x", address[:-1], test_address):
        check_error("bitcointool", verify(wrong, signature, message), "Invalid address")
    for wrong in ("3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "bc1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5sspknck9"):
        check_error("bitcointool", verify(wrong, signature, message), "Only P2PKH addresses")
    check_error("bitcointool", sign(test_wif, message), "Invalid wif privkey")
    check_error("bitcointool", sign("L" * 52, message), "Invalid wif privkey")

    # an empty message is valid, a missing one isn't
    result = run(tool_command("bitcointool") + sign(wif, ""), stdout=PIPE, universal_newlines=True).stdout
    check_output("bitcointool", verify(address, re.search("^signature: (.*)$", result, re.M).group(1), ""), valid)
    check_error("bitcointool", sign(wif, message)[:4], "Missing private key or message")
    check_error("bitcointool", ["-c", "signmessage", "--message", message], "Missing private key or message")
    complete = verify(address, signature, message)
    for i in (2, 4, 6):
        check_error("bitcointool", complete[:i] + complete[i + 2:], "Missing address, signature or message")

# BIP39 again, only with Python: the words of random data, and the master key of words
def test_mnemonic():
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "src", "bip39_words.h")) as f:
        words = re.findall(r"(\w+)\\0", f.read())
    if hashlib.sha256(("\n".join(words) + "\n").encode()).hexdigest() != "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda":
        print("ERROR: src/bip39_words.h isn't the official list")
        sys.exit(1)

    def to_mnemonic(entropy):
        number = int.from_bytes(entropy + hashlib.sha256(entropy).digest()[:1], "big") >> 8 - len(entropy) // 4
        return " ".join(words[number >> 11 * i & 2047] for i in reversed(range(len(entropy) // 4 * 3)))

    def master_key(mnemonic, passphrase, version):
        seed = hashlib.pbkdf2_hmac("sha512", mnemonic.encode(), ("mnemonic" + passphrase).encode(), 2048)
        key = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
        return "masterkey: " + base58check(bytes.fromhex(version) + bytes(9) + key[32:] + b"\0" + key[:32])

    def derive(mnemonic, *options):
        return ["-c", "hdfrommnemonic", "--mnemonic", mnemonic] + list(options)

    for size in (16, 20, 24, 28, 32):
        for passphrase in ("", "TREZOR", " a \"quoted\" \\ passphrase~ "):
            mnemonic = to_mnemonic(os.urandom(size))
            check_output("bitcointool", derive(mnemonic, "--passphrase", passphrase), [master_key(mnemonic, passphrase, "0488ade4")])
        check_output("bitcointool", derive(mnemonic), [master_key(mnemonic, "", "0488ade4")])
        check_output("bitcointool", derive(mnemonic.upper().replace(" ", "  ")), [master_key(mnemonic, "", "0488ade4")])
        for network in ("--testnet", "--regtest"):
            check_output("bitcointool", derive(mnemonic, network), [master_key(mnemonic, "", "04358394")])

    # the first vector of BIP39, and the words of BIP84 and BIP86
    eleven = "abandon " * 11
    check_output("bitcointool", derive(eleven + "about", "--passphrase", "TREZOR"),
                 ["masterkey: xprv9s21ZrQH143K3h3fDYiay8mocZ3afhfULfb5GX8kCBdno77K4HiA15Tg23wpbeF1pLfs1c5SPmYHrEpTuuRhxMwvKDwqdKiGJS9XFKzUsAF"])
    check_output("bitcointool", derive(eleven + "about"),
                 ["masterkey: xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu"])

    # new words, 24 if nothing else is wanted
    seen = set()
    for options, size in (([], 32), (["--words", "24"], 32), (["--words", "12"], 16), (["--words", "12", "--testnet"], 16)) * 3:
        result = run(tool_command("bitcointool") + ["-c", "genmnemonic"] + options, stdout=PIPE, universal_newlines=True)
        mnemonic = result.stdout[len("mnemonic: "):-1]
        number = 0
        for word in mnemonic.split():
            number = number << 11 | words.index(word)
        entropy = (number >> size // 4).to_bytes(size, "big")
        if result.returncode != 0 or result.stdout != "mnemonic: " + to_mnemonic(entropy) + "\n" or mnemonic in seen:
            print("ERROR: wrong new seed words: " + result.stdout)
            sys.exit(1)
        seen.add(mnemonic)
        check_output("bitcointool", derive(mnemonic), [master_key(mnemonic, "", "0488ade4")])

    for count in ("0", "11", "15", "18", "21", "48", "-12", "x", "", "12x"):
        check_error("bitcointool", ["-c", "genmnemonic", "--words", count], "Invalid number of words")
    check_error("bitcointool", ["-c", "genmnemonic", "--passphrase", "x"], "The words don't depend on the passphrase")
    check_error("bitcointool", "-c hdfrommnemonic", "Missing seed words")
    for wrong in ("", eleven, eleven + "about about"):
        check_error("bitcointool", derive(wrong), "Wrong number of words")
    check_error("bitcointool", derive("about " + eleven), "The checksum is wrong")
    check_error("bitcointool", derive(eleven + "bitcoin"), "Word 12 is not in the English word list")
    check_error("bitcointool", derive("aban " + eleven), "Word 1 is not in the English word list")
    for wrong in ("\t", "\n", "a\n", "\x7f", "\u00e9"):
        check_error("bitcointool", derive(eleven + "about", "--passphrase", wrong), "The passphrase can only have printable ASCII characters")

# BIP380 again, only with Python
def descriptor_checksum(text):
    chars = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
    positions = [chars.index(c) for c in text]
    symbols = []
    for i in range(0, len(positions), 3):
        group = positions[i:i + 3]
        symbols += [p & 31 for p in group] + [sum((p >> 5) * 3 ** (len(group) - 1 - j) for j, p in enumerate(group))]
    value = 1
    for symbol in symbols + [0] * 8:
        top = value >> 35
        value = (value & 0x7ffffffff) << 5 ^ symbol
        for i, generator in enumerate((0xf5dee51989, 0xa9fdca3312, 0x1bab10e32d, 0x3706b1677a, 0x644d626ffd)):
            value ^= generator if top >> i & 1 else 0
    return "#" + "".join("qpzry9x8gf2tvdw0s3jn54khce6mua7l"[(value ^ 1) >> 5 * (7 - i) & 31] for i in range(8))

def test_descriptors():
    def info(text, *options):
        return ["-c", "descriptorinfo", "--descriptor", text] + list(options)

    def addresses(text, *options):
        return ["-c", "descriptoraddresses", "--descriptor", text] + list(options)

    def output(args, code=0):
        result = run(tool_command("bitcointool") + args, stdout=PIPE, universal_newlines=True)
        if result.returncode != code:
            print("ERROR during bitcointool %s: exit code %d, expected %d: %s" % (args, result.returncode, code, result.stdout))
            sys.exit(1)
        return result.stdout

    def check(ok, what):
        if not ok:
            print("ERROR in the descriptor commands: " + what)
            sys.exit(1)

    # the vectors of the unit tests. Not all of them if every start of the tool takes a second
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test", "descriptor_vectors.h")) as f:
        tables = dict(re.findall(r"^static const struct \w+ (\w+)\[\] = \{\n(.*?)^\};", f.read(), re.M | re.S))
    def vectors(name, row):
        found = [tuple(re.sub(r"\\(.)", r"\1", s) for s in groups) for groups in re.findall(r"^    \{" + row, tables[name], re.M)]
        check(len(found) >= 8 and len(found) == tables[name].count("\n"), "the vectors were not found")
        return found[::len(found) // 8] if valgrind else found
    string = r'"((?:[^"\\]|\\.)*)"'
    def network(text):
        return ["--testnet"] if re.search("tpub|tprv", text) else []

    for text, public_text in vectors("descriptor_public_vectors", string + ", " + string):
        body = text.split("#")[0]
        expected = public_text.split("#")[0].replace("'", "h")
        has_private_key = re.search(r"[xt]prv|\b[KLc]\w{51}\b", text) is not None
        lines = output(info(body, *network(text))).splitlines()
        check(lines[0] == "descriptor: " + expected + descriptor_checksum(expected), "%s: %s" % (text, lines))
        check(lines[1] == "private keys: " + ("yes, the line above only has the public keys" if has_private_key else "no"), "%s: %s" % (text, lines))
        check(lines[2].startswith("addresses: ") and lines[3:] == ["missing checksum: %s (at the end of your text)" % descriptor_checksum(body)], "%s: %s" % (text, lines))
        check(output(info(body + descriptor_checksum(body), *network(text))).splitlines() == lines[:3], "different with a checksum: " + text)
    for _, text in vectors("descriptor_invalid_vectors", string + ", " + string):
        if text.isascii():
            result = output(info(text, *network(text)), code=1)
            check(result.startswith("Error: ") and "descriptor: " not in result, "%s: %s" % (text, result))

    # the accounts of BIP44, 49, 84 and 86 for the words "abandon ... about", with the addresses of the BIPs
    master = "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu"
    account = "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V"
    wpkh = "wpkh([73c5da0a/84h/0h/0h]%s/<0;1>/*)" % account
    wpkh += descriptor_checksum(wpkh)
    receiving, change = ["bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"], "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"
    check_output("bitcointool", ["-c", "hddescriptor", "-p", master], ["descriptor: " + wpkh])
    check(output(addresses(wpkh, "--range", "0-1")).splitlines()[:3] == ["receiving 0: " + receiving[0], "receiving 1: " + receiving[1], "change 0: " + change], "BIP84")
    test_master = output(["-c", "bip32maintotest", "-p", master]).split()[1]
    for name, purpose, first in (("pkh", 44, "p2pkh"), ("sh-wpkh", 49, "p2sh-p2wpkh"), ("wpkh", 84, "p2wpkh"), ("tr", 86, "p2tr")):
        for key, options, coin in ((master, [], 0), (test_master, ["--testnet"], 1), (test_master, ["--regtest"], 1)):
            for number in (0, 1, 2147483647):
                text = output(["-c", "hddescriptor", "-p", key, "--type", name, "--account", str(number)] + options).split()[1]
                path = "%dh/%dh/%dh" % (purpose, coin, number)
                check("[73c5da0a/%s]" % path in text and "prv" not in text, text)
                lines = output(addresses(text, "--range", "3", *options)).splitlines()
                for branch, line in enumerate(lines):
                    derived = output(["-c", "hdderive", "-p", key, "-m", "m/%s/%d/3" % (path, branch)] + options)
                    address = re.search("^%s address: (.*)$" % first, derived, re.M).group(1)
                    check(line == ("receiving", "change")[branch] + " 3: " + address, "%s: %s" % (text, line))
                check(len(lines) == 2, text)
    new_account = ["-c", "hddescriptor", "-p"]
    check_error("bitcointool", new_account[:2], "Missing master key")
    check_error("bitcointool", new_account + [master, "--testnet"], "Invalid extended key, or a key of another network")
    check_error("bitcointool", new_account + [master[:-1] + "v"], "Invalid extended key")
    check_error("bitcointool", new_account + [account], "This is a public key")
    check_error("bitcointool", new_account + ["xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L"], "This key was derived from a master key")
    for wrong in ("", "WPKH", "p2wpkh", "wpkh ", "multi"):
        check_error("bitcointool", new_account + [master, "--type", wrong], "Invalid type")
    for wrong in ("", "-1", "x", "0h", "2147483648"):
        check_error("bitcointool", new_account + [master, "--account", wrong], "Invalid account")

    # the range
    check(output(addresses(wpkh)) == output(addresses(wpkh, "--range", "0-4")), "the default range")
    check(len(output(addresses(wpkh)).splitlines()) == 10, "the default range")
    lines = output(addresses(wpkh, "--range", "2147483646-2147483647")).splitlines()
    check([line.split(":")[0] for line in lines] == ["receiving 2147483646", "receiving 2147483647", "change 2147483646", "change 2147483647"], "the last indexes: %s" % lines)
    check(output(addresses(wpkh, "--range", "2147483647")).splitlines() == lines[1::2], "only the last index")
    for wrong in ("", "-", "-1", "1-", "2-1", "0-2147483648", "2147483648", "x", "0-1x", "0-1-2", "0,1", "4294967296"):
        check_error("bitcointool", addresses(wpkh, "--range", wrong), "Invalid range")

    def with_checksum(text):
        return text + descriptor_checksum(text)
    one_path = output(addresses(with_checksum("wpkh(%s/1/*)" % account), "--range", "0")).splitlines()
    check(one_path == ["address 0: " + change], "one path: %s" % one_path)
    for text, expected in (("wpkh(%s/0/1)" % account, ["address: " + receiving[1]]), ("wpkh(%s/<0;1>/0)" % account, ["receiving: " + receiving[0], "change: " + change])):
        check(output(addresses(with_checksum(text))).splitlines() == expected, text)
        check_error("bitcointool", addresses(with_checksum(text), "--range", "0"), "This descriptor has no index")

    # what descriptorinfo says about the addresses
    pubkey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    for text, expected in (("wpkh(%s/0/*)" % account, "one for each index"), ("wpkh(%s/0)" % account, "one"),
                           ("wpkh(%s/<0;1>/*)" % account, "for receiving and for change, one for each index"),
                           ("wpkh(%s/<0;1>)" % account, "one for receiving and one for change"),
                           ("pk(%s)" % pubkey, "none, this type of script has no address"),
                           ("wpkh(%s/0/*h)" % account, "unknown, a hardened step (h) after a public key needs the private key")):
        check_output("bitcointool", info(text), ["addresses: " + expected, "descriptor: " + with_checksum(text)])
    check_error("bitcointool", addresses(with_checksum("pk(%s)" % pubkey)), "This type of script has no address")
    check_error("bitcointool", addresses(with_checksum("wpkh(%s/0/*h)" % account)), "A hardened step (h) after a public key needs the private key")
    check_error("bitcointool", info("wpkh(%s/<0h;1h>/*)" % master), "There is no public form")

    # a private key gives the addresses, but is never shown
    private_text = "wpkh(%s/84h/0h/0h/<0;1>/*)" % master
    check(output(info(private_text)).splitlines()[:2] == ["descriptor: " + wpkh, "private keys: yes, the line above only has the public keys"], "xprv")
    check(output(addresses(with_checksum(private_text))) == output(addresses(wpkh)), "xprv")

    # no addresses without the right checksum
    for command in (info, addresses):
        check_error("bitcointool", command(wpkh)[:2], "Missing descriptor")
        check_error("bitcointool", command(""), "Missing descriptor")
        for wrong in (wpkh[:-1], wpkh + "q", wpkh[:-8], wpkh.replace("84h", "85h"), wpkh.replace("84h", "84'"), wpkh.upper()):
            result = output(command(wrong), code=1)
            check(result == "Error: The checksum is wrong, so there is a mistake somewhere in the descriptor\n", "%s: %s" % (wrong, result))
    check_error("bitcointool", addresses(wpkh[:-9]), "The descriptor has no checksum")

    # the place of the mistake, but not next to a private key
    wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
    def place(text, error, position, *options):
        result = output(info(text, *options), code=1).splitlines()
        check(len(result) == 4 and result[0].startswith("Error: " + error) and result[1] == "At character %d:" % position, "%s: %s" % (text, result))
        column = result[3].index("^")
        start = position - 1 - (column - 2)
        shown = "".join(c if " " <= c <= "~" else "?" for c in text)
        check(result[3].strip() == "^" and result[2] == "  " + shown[start:start + 60] and max(map(len, result)) <= 80, "%s: %s" % (text, result))
    place("wpkh(%s/0/*" % account, "Invalid descriptor", 121)
    place("wpkh(%s/0/*))" % account, "Invalid descriptor", 122)
    place("wpkh(%s/0//*)" % account, "Invalid descriptor", 120)
    place(" wpkh(%s)" % pubkey, "Invalid descriptor", 1)
    place("combo(%s)" % pubkey, "Unknown expression", 1)
    place("wpkh(\t%s)" % pubkey, "Invalid descriptor", 6)
    place("wpkh(%s)" % pubkey[:-1], "Invalid", 6)
    place("wpkh(%s)" % pubkey[:-1].upper(), "Invalid", 6)
    place("addr(%s)" % receiving[0][:-1], "Invalid address", 6)
    place("addr(%s)" % receiving[0], "A key or an address of another network", 6, "--testnet")
    place("wpkh(%s)" % account, "A key or an address of another network", 6, "--regtest")
    for secret in (wif, wif[:-1], wif[1:], wif[:20] + "0" + wif[21:], wif.swapcase(), master, master[:-1], master[1:], "x" + master, test_master, "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"):
        for text in ("wpkh(%s" % secret, "combo(%s)" % secret, "wsh(multi(1,%s,%s)" % (account, secret)):
            for body in (text, with_checksum(text)):
                result = output(info(body), code=1)
                check("(the text isn't shown, because it may have a private key)" in result and secret[:8] not in result and len(result.splitlines()) == 2, "%s: %s" % (body, result))

# the transaction of BIP341, with Taproot and other inputs
def test_sign_taproot():
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test", "taproot_vectors.h")) as f:
        vectors = f.read()

    def value(name, text):
        return re.search(r'\.%s = "?(\w*)' % name, text).group(1)

    unsigned, outputs = value("unsigned_tx", vectors), bytes.fromhex(value("spent_outputs", vectors))
    prevouts, pos = [], 0
    while pos < len(outputs):
        end = pos + 9 + outputs[pos + 8]
        prevouts.append("%d:%s" % (struct.unpack_from("<q", outputs, pos)[0], outputs[pos + 9:end].hex()))
        pos = end
    sign = "-c sign -x %s --prevouts " % unsigned
    complete = sign + ",".join(prevouts)

    count = 0
    inputs = re.search(r"bip341_inputs\[\] = \{\n(.*?)\n\};", vectors, re.S).group(1).split("    },\n")
    for text in inputs:
        hashtype = value("hashtype", text)
        args = "%s -i %s -h %s" % (complete, value("index", text), hashtype)
        lines = ["hash: " + reverse_hex(value("sighash", text)), "sighashtype: " + hashtype, "script-type: TX_WITNESS_V1_TAPROOT"]
        check_output("bitcointool", args, lines)
        args += " -p " + private_key_wif(value("private_key", text))
        if value("merkle_root", text): # the tool can't know that there are scripts
            check_error("bitcointool", args, "No signature created")
            continue
        check_output("bitcointool", args, lines)
        result = run(tool_command("bitcointool") + args.split(), stdout=PIPE, universal_newlines=True).stdout
        signature = re.search("^signature Schnorr: (.*)$", result, re.M).group(1)
        signed = re.search("^signed TX: (.*)$", result, re.M).group(1)
        length = 64 if hashtype == "0" else 65
        # the only witness with one item, the other inputs have none
        if len(signature) != 2 * length or "01%02x%s" % (length, signature) not in signed or not signed.startswith(unsigned[:8] + "0001" + unsigned[8:10]):
            print("ERROR: wrong Taproot signature: " + result)
            sys.exit(1)
        count += 1
    if len(inputs) != 7 or count == 0:
        print("ERROR: %d of %d Taproot inputs were signed" % (count, len(inputs)))
        sys.exit(1)

    # SIGHASH_DEFAULT is the default, and becomes SIGHASH_ALL for the other types
    check_output("bitcointool", complete, ["sighashtype: 0"])
    key = " -p " + private_key_wif("%064x" % 1)
    check_output("bitcointool", complete + " -i 2" + key, ["sighashtype: 1", "script-type: TX_PUBKEYHASH"])
    check_output("bitcointool", complete + " -i 2 -h 0" + key, ["sighashtype: 1"])
    # with its script only, the input can't be signed
    taproot_script = prevouts[0].split(":")[1]
    check_error("bitcointool", "-c sign -x %s -s %s -a 1000" % (unsigned, taproot_script), "Taproot signs the amounts")

    hash_error = "Creating the signature hash failed"
    for hashtype in ("4", "128", "132", "255"):
        check_error("bitcointool", complete + " -h " + hashtype, hash_error)
    check_error("bitcointool", complete + " -i 3 -h 3", hash_error) # SIGHASH_SINGLE without an output
    check_error("bitcointool", complete + " -i 9", "Inputindex out of range")
    check_error("bitcointool", complete + " -h 256", "Invalid sighashtype")

    count_error, format_error = "Wrong number of prevouts", "Invalid prevouts"
    check_error("bitcointool", sign + ",".join(prevouts[:-1]), count_error)
    check_error("bitcointool", complete + "," + prevouts[0], count_error)
    script = prevouts[0].split(":")[1]
    for wrong in ("", script, ":" + script, "1000", "1000:", "1000:" + script[:-1], "1000:" + script[:-1] + "x", "0.5:" + script, "-1:" + script,
                  "1000x:" + script, "2100000000000001:" + script, "9" * 30 + ":" + script, "1000:%s:%s" % (script, script), script + ":1000"):
        check_error("bitcointool", sign + ",".join([wrong] + prevouts[1:]), format_error)
        check_error("bitcointool", sign + ",".join(prevouts[:-1] + [wrong]), format_error)
    check_error("bitcointool", complete + " -s " + script, "The script and the amount are already in the prevouts")
    check_error("bitcointool", complete + " -a 1000", "The script and the amount are already in the prevouts")
    check_error("bitcointool", complete[:-2] + "zz", format_error)
    check_error("bitcointool", "-c sign -x " + unsigned, "Missing tx-hex, or script-hex or prevouts")
    check_error("bitcointool", "-c sign --prevouts " + prevouts[0], "Missing tx-hex, or script-hex or prevouts")
    check_error("bitcointool", "-c sign -x %s00 --prevouts %s" % (unsigned, prevouts[0]), "Invalid tx hex")
    check_error("bitcointool", complete + " -p " + "L" * 52, "Invalid wif privkey")

def test_help():
    def tool(*args, code=0):
        result = run(tool_command("bitcointool") + list(args), stdout=PIPE, universal_newlines=True)
        if result.returncode != code:
            print("ERROR during bitcointool %s: exit code %d, expected %d: %s" % (args, result.returncode, code, result.stdout))
            sys.exit(1)
        return result.stdout

    def check(ok, what):
        if not ok:
            print("ERROR in the help of bitcointool: " + what)
            sys.exit(1)

    overview = tool("--help")
    check(tool("-h") == overview and tool("--regtest", "-h") == overview, "-h and --help are different")
    hint = "Use bitcointool --help"
    for args in ([], ["-h", "1"], ["-c", "unknown"], ["-foobar"], ["-c", "unknown", "-h"], ["--help", "unknown"]):
        output = tool(*args, code=1)
        check(hint in output and len(output.splitlines()) <= 2, "only a hint expected for %s: %s" % (args, output))
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "include", "btc", "btc.h")) as header:
        version = ".".join(re.findall(r"^#define BTC_VERSION_(?:MAJOR|MINOR|PATCH) (\d+)$", header.read(), re.M))
    check(tool(code=1).startswith("Version: libbtc " + version + "\n"), "no version without a command")

    # all commands of the source code, except for an old name
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools", "bitcointool.c")) as f:
        commands = set(re.findall(r'strcmp\(cmd, "(\w+)"\)', f.read())) - {"p2pkhaddrfrompub"}
    listed = re.findall(r"^  (\w+)  +[A-Z]", overview, re.M)
    check(sorted(commands) == sorted(listed), "commands: %s, in the help: %s" % (sorted(commands), sorted(listed)))
    for command in listed:
        text = tool("-h", command)
        for args in (["-c", command, "-h"], ["-c", command, "--help"], ["--help", command], ["--help", "-c", command]):
            check(tool(*args) == text, "%s is different" % args)
        example = shlex.split(text.split("\nExample\n")[1].replace("\\\n", ""))
        check(example[:3] == ["bitcointool", "-c", command], "wrong example for " + command)
        tool(*example[1:])
    for text in [overview] + [tool("-h", command) for command in listed]:
        lines = [line for line in text.split("\nExample\n")[0].splitlines() if len(line) > 80]
        check(not lines and "\033" not in text, "too long for a terminal, or colors in a pipe: %s" % lines)

# every command in the manual, with the output below it
def test_manual():
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "doc", "tools.md"), encoding="utf-8") as f:
        examples = re.findall(r"^    \./(bitcointool .*)\n((?:    >.*\n)*)", f.read(), re.M)
    for command, output in examples:
        expected = [line[5:].strip() for line in output.splitlines()]
        runs = [run(tool_command("bitcointool") + shlex.split(command)[1:], stdout=PIPE, universal_newlines=True) for _ in range(2)]
        lines, again = [[line.strip() for line in result.stdout.splitlines()] for result in runs]
        # a new key and a Taproot signature are different each time, so only the names of these lines can be compared
        random = [i for i, pair in enumerate(zip(lines, again)) if pair[0] != pair[1]]
        for i in random:
            lines[i] = lines[i].split(":")[0]
            if i < len(expected):
                expected[i] = expected[i].split(":")[0]
        if runs[0].returncode != 0 or (expected and lines != expected):
            print("ERROR: doc/tools.md is not up to date. The output of %s is:\n%s" % (command, runs[0].stdout))
            sys.exit(1)
    if len([output for _, output in examples if output]) < 10:
        print("ERROR: the examples in doc/tools.md were not found")
        sys.exit(1)

# the unsigned transactions of BIP143 have the version 1, createtx uses 2
def test_create_and_decode():
    txids = ["9f96ade4b41d5433f4eda31e1738ec2b36f6e7d1420d94a6af99801a88f7f7ff", "8ac60eb9575db5b2d987e29f301b5b819ea83a5c6579d282d189cc04b8e151ef"]
    # the key 1 as P2PKH, P2SH-P2WPKH, P2WPKH and P2TR (BIP86)
    outputs = [("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", 112340000, "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac", "TX_PUBKEYHASH"),
               ("3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN", 2100000000000000 - 112340000 - 546, "a914bcfeb728b584253d5f3f70bcb780e9ef218a68f487", "TX_SCRIPTHASH"),
               ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", 0, "0014751e76e8199196d454941c45d1b3a323f1433bd6", "TX_WITNESS_V0_PUBKEYHASH"),
               ("bc1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5sspknck9", 546, "5120da4710964f7852695de2da025290e24af6d8c281de5a0b902b7135fd9fd74d21", "TX_WITNESS_V1_TAPROOT")]
    check_output("bitcointool", "-c pubfrompriv -p " + private_key_wif("%064x" % 1), ["%s address: %s" % (name, output[0]) for name, output in zip(("p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr"), outputs)])
    data = "6c6962627463"
    create = "-c createtx --inputs %s:0,%s:4294967295 --outputs " % tuple(txids)
    unsigned = "0200000002" + reverse_hex(txids[0]) + "0000000000ffffffff" + reverse_hex(txids[1]) + "ffffffff00ffffffff" + "05"
    for _, amount, script, _ in outputs:
        unsigned += struct.pack("<qB", amount, len(script) // 2).hex() + script
    unsigned += "0" * 16 + "086a06" + data + "00000000"
    txid = "txid: " + txid_of(unsigned)
    valid_outputs = ",".join("%s:%d" % output[:2] for output in outputs)
    check_output("bitcointool", create + valid_outputs + ",data:" + data, [txid, "unsigned TX: " + unsigned])
    lines = [txid, "version: 2", "locktime: 0", "input 0 txid: " + txids[0], "input 0: index 0, sequence 4294967295, scriptSig 0 bytes, witness 0 items",
             "input 1 txid: " + txids[1], "input 1: index 4294967295, sequence 4294967295, scriptSig 0 bytes, witness 0 items"]
    for i, (_, amount, script, name) in enumerate(outputs):
        lines += ["output %d: %d satoshis, %s" % (i, amount, name), "output %d script: %s" % (i, script)]
    lines += ["output 4: 0 satoshis, TX_NULL_DATA", "output 4 script: 6a06" + data]
    check_output("bitcointool", "-c decodetx -x " + unsigned, lines)

    # a script or its address, the result is the same
    prevouts = " --prevouts 1000:%s,2000:%s -i 1 -p " + private_key_wif("%064x" % 1)
    results = [run(tool_command("bitcointool") + ("-c sign -x " + unsigned + prevouts % (outputs[0][i], outputs[1][i])).split(), stdout=PIPE, universal_newlines=True) for i in (0, 2)]
    if results[0].returncode != 0 or "signed TX: " not in results[0].stdout or results[0].stdout != results[1].stdout:
        print("ERROR: prevouts with addresses and with scripts are not the same: %s %s" % (results[0].stdout, results[1].stdout))
        sys.exit(1)
    # signed: the script of the P2SH-P2WPKH input is part of the txid, the witness isn't
    signed = re.search("^signed TX: (.*)$", results[0].stdout, re.M).group(1)
    without_witness = unsigned.replace("ffffffff00ffffffff", "ffffffff17160014751e76e8199196d454941c45d1b3a323f1433bd6ffffffff")
    check_output("bitcointool", "-c decodetx -x " + signed, ["txid: " + txid_of(without_witness), "input 0: index 0, sequence 4294967295, scriptSig 0 bytes, witness 0 items",
                                                          "input 1: index 4294967295, sequence 4294967295, scriptSig 23 bytes, witness 2 items"])

    output = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH:1000"
    for args in ("", " --inputs %s:0" % txids[0], " --outputs " + output):
        check_error("bitcointool", "-c createtx" + args, "Missing inputs or outputs")
    for wrong in (txids[0], txids[0] + ":", ":0", txids[0][:-1] + ":0", txids[0] + "0:0", txids[0][:-1] + "x:0", "0x" + txids[0][2:] + ":0", txids[0] + ":-1",
                  txids[0] + ":4294967296", txids[0] + ":0x", txids[0] + ":0:0", txids[0] + ":0,", "," + txids[0] + ":0"):
        check_error("bitcointool", "-c createtx --inputs %s --outputs %s" % (wrong, output), "Invalid inputs")
    check_error("bitcointool", "-c createtx --inputs %s:1,%s:1 --outputs %s" % (txids[0], txids[0].upper(), output), "The same input is used twice")
    for wrong, message in ((output[:-5], "Invalid outputs"), (output + ",", "Invalid outputs"), ("," + output, "Invalid outputs"), ("1" * 100 + ":1000", "Invalid outputs"),
                           (output[:-4], "Invalid amount"), (output + "x", "Invalid amount"), (output[:-4] + "-1", "Invalid amount"), (output[:-4] + "0.5", "Invalid amount"),
                           (output[:-4] + "2100000000000001", "Invalid amount"), (output + "," + output[:-4] + "2100000000000000", "The outputs have more than 21 million"),
                           (":1000", "Invalid address"), ("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMh:1000", "Invalid address"), ("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080:1000", "Invalid address"),
                           ("data:", "Invalid data"), ("data:0", "Invalid data"), ("data:xx", "Invalid data"), ("data:" + "00" * 81, "Invalid data")):
        check_error("bitcointool", "-c createtx --inputs %s:0 --outputs %s" % (txids[0], wrong), message)
    check_error("bitcointool", "-c createtx --regtest --inputs %s:0 --outputs %s" % (txids[0], output), "Invalid address")
    check_output("bitcointool", "-c createtx --inputs %s:0 --outputs data:%s" % (txids[0], "00" * 80), [])
    check_error("bitcointool", "-c decodetx", "Missing tx-hex")
    for wrong in ("00", unsigned + "00", unsigned[:-2], unsigned[:-1]):
        check_error("bitcointool", "-c decodetx -x " + wrong, "Invalid tx hex")

def checksum(payload):
    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]

# of a transaction without a witness
def txid_of(tx_hex):
    return hashlib.sha256(hashlib.sha256(bytes.fromhex(tx_hex)).digest()).digest()[::-1].hex()

def main():
    run_commands("bitcointool", commands)
    # the first address of BIP86: from the root key, from the account's xpub, and from its public key
    bip86_address = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    check_output("bitcointool", "-c hdderive -m m/86h/0h/0h/0/0 -p xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu", ["p2tr address: " + bip86_address])
    check_output("bitcointool", "-c hdderive -m m/0/0 -p xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ", ["p2tr address: " + bip86_address])
    check_output("bitcointool", "-c addrfrompub -k 03cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115", ["p2tr (bc1p / bech32m) address: " + bip86_address])
    test_help()
    test_manual()
    test_create_and_decode()
    test_sign_segwit()
    test_sign_taproot()
    test_messages()
    test_mnemonic()
    test_descriptors()

if __name__ == "__main__":
    main()
