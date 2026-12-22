#!/usr/bin/env python3
# Copyright (c) 2016 Jonas Schnelli
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import hashlib, os, socket, struct, sys, threading
from subprocess import call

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
commands2.append(["-t -s 5 -i 127.0.0.1:1 " + tx, 0]) #peer not reachable


def run_commands(tool, commands):
    # absolute path instead of a shell, this also works on Windows
    base = [os.path.abspath(tool)]
    if valgrind:
        # 99, because some commands are expected to return 1
        base = ["valgrind", "--track-origins=yes", "--error-exitcode=99", "--leak-check=full"] + base
    for args, expected in commands:
        retcode = call(base + args.split())
        if retcode != expected:
            print("ERROR during %s %s: exit code %d, expected %d" % (tool, args, retcode, expected))
            sys.exit(1)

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

run_commands("bitcointool", commands)
# bitcoin-send-tx only exists in builds with networking
if "--no-net" not in sys.argv[1:]:
    run_commands("bitcoin-send-tx", commands2)
    test_send_tx()
