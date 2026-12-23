#!/usr/bin/env python3
# Copyright (c) 2016 Jonas Schnelli
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import hashlib, os, re, shlex, socket, struct, sys, tempfile, threading, time
from subprocess import PIPE, STDOUT, call, run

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

commands2 = []
commands2.append(["-v", 1])
commands2.append(["?", 1])
commands2.append(["-t -s 10 -d 0200000001554fb2f9", 1])
commands2.append(["-t -s 5 -i 127.0.0.1:1 " + tx, 1]) #peer not reachable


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

# checks single lines of the output
def check_output(tool, args, lines):
    result = run(tool_command(tool) + args.split(), stdout=PIPE, universal_newlines=True)
    missing = [line for line in lines if line not in result.stdout.splitlines()]
    if result.returncode != 0 or missing:
        print("ERROR during %s %s: exit code %d, missing in the output: %s" % (tool, args, result.returncode, missing))
        sys.exit(1)

# exit code 1, with this error message
def check_error(tool, args, message):
    result = run(tool_command(tool) + args.split(), stdout=PIPE, universal_newlines=True)
    if result.returncode != 1 or "Error: " + message not in result.stdout:
        print("ERROR during %s %s: exit code %d, wrong error message: %s" % (tool, args, result.returncode, result.stdout))
        sys.exit(1)

def private_key_wif(key):
    data = b"\x80" + bytes.fromhex(key) + b"\1"
    data += checksum(data)
    number, wif = int.from_bytes(data, "big"), ""
    while number:
        number, digit = divmod(number, 58)
        wif = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[digit] + wif
    return wif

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
    check(tool(code=1).startswith("Version: "), "no version without a command")

    # all commands of the source code, except for an old name
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "src", "tools", "bitcointool.c")) as f:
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
    lines += ["output 4: 0 satoshis, TX_NONSTANDARD", "output 4 script: 6a06" + data]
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

def recv_exact(conn, length):
    data = b""
    while len(data) < length:
        chunk = conn.recv(length - len(data))
        if not chunk:
            raise EOFError("connection closed")
        data += chunk
    return data

def checksum(payload):
    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]

# of a transaction without a witness
def txid_of(tx_hex):
    return hashlib.sha256(hashlib.sha256(bytes.fromhex(tx_hex)).digest()).digest()[::-1].hex()

# Minimal mainnet peer, so that the test doesn't need the internet (and doesn't
# send transactions to real nodes): does the handshake, requests the announced
# transaction and stores it in received.
def run_peer(listener, received):
    magic = bytes.fromhex("f9beb4d9")
    conn, _ = listener.accept()

    def send(command, payload=b""):
        conn.sendall(magic + struct.pack("<12sI", command, len(payload)) + checksum(payload) + payload)

    try:
        while True:
            hdr_magic, command, length, hdr_checksum = struct.unpack("<4s12sI4s", recv_exact(conn, 24))
            payload = recv_exact(conn, length)
            if hdr_magic != magic or hdr_checksum != checksum(payload):
                raise ValueError("invalid message")
            command = command.rstrip(b"\0")
            if command == b"version":
                # version, services (NODE_NETWORK), time, 2 addresses, nonce, user agent, height, relay
                send(b"version", struct.pack("<iQq26s26sQBiB", 70015, 1, 0, b"", b"", 0, 0, 0, 1))
                send(b"verack")
            elif command == b"inv":
                send(b"getdata", payload)
            elif command == b"tx":
                received.append(payload.hex())
    except (EOFError, OSError):
        pass # the tool has disconnected
    finally:
        conn.close()

def test_send_tx():
    received = []
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(60)
        peer = threading.Thread(target=run_peer, args=(listener, received), daemon=True)
        peer.start()
        run_commands("bitcoin-send-tx", [["-i 127.0.0.1:%d %s" % (listener.getsockname()[1], tx), 0]])
        peer.join(60)
    if received != [tx]:
        print("ERROR: the peer didn't receive the transaction (got %s)" % received)
        sys.exit(1)

def double_sha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

def regtest_chain(old_headers, new_blocks):
    """returns a list of (hash, header, transactions). Only the last new_blocks are from the last two hours"""
    blocks = [(bytes.fromhex("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206")[::-1], b"", [])]
    now = int(time.time())
    for height in range(1, old_headers + new_blocks + 1):
        # version, one input without a previous output, one output with the height as the amount, lock time
        coinbase = struct.pack("<iB32sIB4sIBqB1sI", 1, 1, b"", 0xffffffff, 4, struct.pack("<I", height), 0xffffffff, 1, height, 1, b"\x51", 0)
        timestamp = now - 600 + height if height > old_headers else 1500000000 + height
        for nonce in range(1000):
            header = struct.pack("<i32s32sIII", 4, blocks[-1][0], double_sha256(coinbase), timestamp, 0x207fffff, nonce)
            if double_sha256(header)[31] < 0x7f:
                break
        blocks.append((double_sha256(header), header, [coinbase]))
    return blocks

def run_spv_peer(listener, blocks, errors):
    """a node that has these blocks"""
    try:
        conn, _ = listener.accept()
    except OSError:
        return
    def send(command, payload=b""):
        conn.sendall(b"\xfa\xbf\xb5\xda" + struct.pack("<12sI4s", command, len(payload), checksum(payload)) + payload)
    def next_height(payload):
        # version, count and hashes. The first known hash is the last common block
        for i in range(payload[4]):
            for height, block in enumerate(blocks):
                if block[0] == payload[5 + 32 * i:5 + 32 * (i + 1)]:
                    return height + 1
        errors.append("unknown locator")
        return 1
    try:
        while True:
            header = recv_exact(conn, 24)
            command = header[4:16].rstrip(b"\0")
            payload = recv_exact(conn, struct.unpack("<I", header[16:20])[0])
            if command == b"version":
                send(b"version", struct.pack("<iQq26s26sQBiB", 70015, 1, 0, b"", b"", 0, 0, len(blocks) - 1, 1))
                send(b"verack")
            elif command == b"getheaders":
                new = blocks[next_height(payload):]
                send(b"headers", bytes([len(new)]) + b"".join(block[1] + b"\0" for block in new))
            elif command == b"getblocks":
                new = blocks[next_height(payload):]
                send(b"inv", bytes([len(new)]) + b"".join(struct.pack("<I32s", 2, block[0]) for block in new))
            elif command == b"getdata":
                for i in range(payload[0]):
                    inv_type, block_hash = struct.unpack("<I32s", payload[1 + 36 * i:1 + 36 * (i + 1)])
                    block = next(block for block in blocks if block[0] == block_hash)
                    if inv_type != 2:
                        errors.append("wrong type")
                    send(b"block", block[1] + bytes([len(block[2])]) + b"".join(block[2]))
    except (EOFError, OSError):
        pass # the tool has disconnected
    finally:
        conn.close()

def test_spv():
    """gets a small chain from a peer that shares no code with libbtc"""
    def spv(args, blocks=None, code=0):
        errors = []
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(60)
            if blocks:
                threading.Thread(target=run_spv_peer, args=(listener, blocks, errors), daemon=True).start()
                args = args + ["--regtest", "--ips", "127.0.0.1:%d" % listener.getsockname()[1]]
            result = run(tool_command("bitcoin-spv") + args + ["scan"], stdout=PIPE, stderr=STDOUT, timeout=120)
        output = result.stdout.decode()
        if result.returncode != code or errors:
            print("ERROR: bitcoin-spv %s returned %d %s\n%s" % (args, result.returncode, errors, output))
            sys.exit(1)
        return output

    def check(ok, what, output):
        if not ok:
            print("ERROR: bitcoin-spv: %s\n%s" % (what, output))
            sys.exit(1)

    def downloaded(output):
        return [int(height) for height in re.findall(r"^Downloaded new block with size \d+ at height (\d+) \(.*transactions: 1\)$", output, re.M)]

    blocks = regtest_chain(20, 5)
    with tempfile.TemporaryDirectory() as directory:
        dbfile = os.path.join(directory, "test.db")
        for args in ["--dbfile", "0"], ["-f", "no", "--maxnodes", "1"], ["--dbfile", dbfile]:
            output = spv(args, blocks[:25])
            check(downloaded(output) == [21, 22, 23, 24], "wrong blocks with %s" % args, output)
            check("Sync completed, at height 24\n" in output, "not synced with %s" % args, output)
        check(os.listdir(directory) == ["test.db"], "other files in the directory", os.listdir(directory))
        # the next run only gets what is new
        output = spv(["--dbfile", dbfile], blocks)
        check(downloaded(output) == [25], "wrong blocks in the second run", output)

        # a block with a transaction that isn't part of it
        wrong = list(blocks)
        wrong[23] = (wrong[23][0], wrong[23][1], [wrong[24][2][0]])
        output = spv(["--dbfile", "0"], wrong, code=1)
        check(downloaded(output) == [21, 22], "the invalid block was accepted", output)

        with open(dbfile, "wb") as f:
            f.write(b"something else")
        output = spv(["--dbfile", dbfile], blocks, code=1)
        check("this isn't a headers file" in output, "no reason", output)
        output = spv(["--ips", "example", "--dbfile", "0"], code=1)
        check("no peers found" in output, "no reason", output)
    for args in ["--maxnodes", "0"], ["--maxnodes", "x"], ["unknown"], ["--unknown"]:
        spv(args, code=1)

run_commands("bitcointool", commands)
# the first address of BIP86: from the root key, from the account's xpub, and from its public key
bip86_address = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
check_output("bitcointool", "-c hdderive -m m/86h/0h/0h/0/0 -p xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu", ["p2tr address: " + bip86_address])
check_output("bitcointool", "-c hdderive -m m/0/0 -p xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ", ["p2tr address: " + bip86_address])
check_output("bitcointool", "-c addrfrompub -k 03cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115", ["p2tr (bc1p / bech32m) address: " + bip86_address])
test_help()
test_create_and_decode()
test_sign_segwit()
test_sign_taproot()
# bitcoin-send-tx only exists in builds with networking
if "--no-net" not in sys.argv[1:]:
    run_commands("bitcoin-send-tx", commands2)
    test_send_tx()
    test_spv()
