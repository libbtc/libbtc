#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Tests bitcoin-send-tx and bitcoin-spv, in the current directory. They don't need the internet, because
the peers are written in Python"""

import hashlib, os, re, socket, struct, sys, tempfile, threading, time
from subprocess import PIPE, STDOUT, run

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from tooltests import checksum, run_commands, tool_command, tx

commands = []
commands.append(["-v", 1])
commands.append(["?", 1])
commands.append(["-t -s 10 -d 0200000001554fb2f9", 1])
commands.append(["-t -s 5 -i 127.0.0.1:1 " + tx, 1]) #peer not reachable

def recv_exact(conn, length):
    data = b""
    while len(data) < length:
        chunk = conn.recv(length - len(data))
        if not chunk:
            raise EOFError("connection closed")
        data += chunk
    return data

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

    # bytes after the transaction would be left out, so it isn't sent at all
    result = run(tool_command("bitcoin-send-tx") + ["-i", "127.0.0.1:1", "-s", "5", tx + "00"], stdout=PIPE, stderr=STDOUT, timeout=120)
    if result.returncode != 1 or "Transaction is invalid" not in result.stdout.decode():
        print("ERROR: bitcoin-send-tx accepts bytes after the transaction\n%s" % result.stdout.decode())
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

def run_spv_peer(listener, blocks, errors, block_type=2):
    """a node that has these blocks, for one connection after the other"""
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        run_spv_connection(conn, blocks, errors, block_type)

def run_spv_connection(conn, blocks, errors, block_type):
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
                    if inv_type != block_type:
                        errors.append("wrong type")
                    # like Bitcoin Core, no answer if the block is unknown
                    for block in blocks:
                        if block[0] == block_hash:
                            send(b"block", block[1] + bytes([len(block[2])]) + b"".join(block[2]))
            elif command == b"ping":
                send(b"pong", payload)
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

def test_getblock():
    """downloads single blocks from the same peer"""
    def getblock(options, args, blocks, code=0):
        errors = []
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(60)
            threading.Thread(target=run_spv_peer, args=(listener, blocks, errors, 0x40000002), daemon=True).start()
            command = tool_command("bitcoin-spv") + ["--regtest", "--ips", "127.0.0.1:%d" % listener.getsockname()[1]] + options + ["getblock"] + args
            result = run(command, stdout=PIPE, stderr=PIPE, timeout=120)
        output, messages = result.stdout.decode(), result.stderr.decode()
        # nothing else is printed to stdout, so that a script can read it
        if result.returncode != code or errors or (code and output):
            print("ERROR: getblock %s returned %d %s\n%s\n%s" % (args, result.returncode, errors, output, messages))
            sys.exit(1)
        return messages if code else output

    def check(ok, what, output):
        if not ok:
            print("ERROR: getblock: %s\n%s" % (what, output))
            sys.exit(1)

    # all of them are old, new ones would be downloaded with the headers
    blocks = regtest_chain(250, 0)
    # the last block also has a payment, with a witness that the coinbase commits to
    payment_start = struct.pack("<i", 2)
    payment_inputs = b"\x01" + b"\x22" * 32 + struct.pack("<IBI", 7, 0, 5) + b"\x02"
    payment_outputs = struct.pack("<qB", 123456789, 22) + b"\x00\x14" + bytes(range(20)) + struct.pack("<qB", 1, 34) + b"\x51\x20" + b"\x33" * 32
    payment = payment_start + b"\x00\x01" + payment_inputs + payment_outputs + b"\x01\x03abc" + struct.pack("<I", 9)
    payment_txid = double_sha256(payment_start + payment_inputs + payment_outputs + struct.pack("<I", 9))
    commitment = double_sha256(double_sha256(bytes(32) + double_sha256(payment)) + bytes(32))
    coinbase_inputs = b"\x01" + bytes(32) + struct.pack("<IB", 0xffffffff, 3) + b"\x02\xfb\x00" + struct.pack("<I", 0xffffffff)
    coinbase_outputs = b"\x01" + struct.pack("<qB", 0, 38) + b"\x6a\x24\xaa\x21\xa9\xed" + commitment
    coinbase = payment_start + b"\x00\x01" + coinbase_inputs + coinbase_outputs + b"\x01\x20" + bytes(32) + struct.pack("<I", 0)
    coinbase_txid = double_sha256(payment_start + coinbase_inputs + coinbase_outputs + struct.pack("<I", 0))
    for nonce in range(1000):
        header = struct.pack("<i32s32sIII", 4, blocks[-1][0], double_sha256(coinbase_txid + payment_txid), 1600000000, 0x207fffff, nonce)
        if double_sha256(header)[31] < 0x7f:
            break
    blocks.append((double_sha256(header), header, [coinbase, payment]))
    block_hash = blocks[251][0][::-1].hex()
    txid = payment_txid[::-1].hex()
    payment_text = """transaction 1
  txid: %s
  hash with witness: %s
  version: 2
  locktime: 9
  size: %d bytes, %d vbytes
  input 0: %s:7, sequence 5
    witness: 616263
  output 0: 1.23456789 BTC, TX_WITNESS_V0_PUBKEYHASH
    address: bcrt1qqqqsyqcyq5rqwzqfpg9scrgwpugpzysnard0ew
    script: 0014%s
  output 1: 0.00000001 BTC, TX_WITNESS_V1_TAPROOT
    address: bcrt1pxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvesg9z99z
    script: 5120%s
""" % (txid, double_sha256(payment)[::-1].hex(), len(payment), (4 * len(payment) - 3 * 7 + 3) // 4, "22" * 32, bytes(range(20)).hex(), "33" * 32)

    # by hash, without any file
    with tempfile.TemporaryDirectory() as directory:
        dbfile = os.path.join(directory, "test.db")
        output = getblock(["--dbfile", dbfile], [block_hash], blocks)
        check(os.listdir(directory) == [], "it needs no headers", os.listdir(directory))
        expected = ["block: " + block_hash, "height: 251 (from the coinbase transaction)", "previous block: " + blocks[250][0][::-1].hex(),
                    "time: 2020-09-13 12:26:40 UTC (1600000000)", "version: 0x00000004", "bits: 0x207fffff", "transactions: 2",
                    "  input 0: new coins, sequence 4294967295", "    script: 02fb00"]
        lines = output.splitlines()
        check(all(line in lines for line in expected), "not complete", output)
        check(output.endswith("\n\n" + payment_text), "wrong transaction", output)
        output = getblock([], [block_hash.upper(), txid], blocks)
        check(output == payment_text + "  raw: %s\n" % payment.hex(), "wrong single transaction", output)

        # by height. The first one needs the headers, all others are in the file
        output = getblock(["--dbfile", dbfile], ["251"], blocks)
        check("height: 251\n" in output and block_hash in output, "wrong block", output)
        for height in 1, 20, 107, 245:
            block = blocks[height]
            output = getblock(["--dbfile", dbfile], [str(height)], blocks)
            check("block: %s\nheight: %d\n" % (block[0][::-1].hex(), height) in output, "wrong block at height %d" % height, output)
        size = os.path.getsize(dbfile)
        check(size == 8 + 116 * 251, "wrong size of the file", size)

        # errors
        for args, reason in (
                (["252"], "the last block has the height 251"),
                (["11" * 32], "the nodes don't have this block"),
                ([block_hash, "22" * 32], "the block doesn't contain this transaction"),
                ([block_hash, "22"], "isn't a transaction id"),
                (["1x"], "neither a height nor the hash"),
                (["1234567890"], "neither a height nor the hash"),
                ([block_hash[1:]], "neither a height nor the hash"),
                ([block_hash[1:] + "g"], "neither a height nor the hash")):
            output = getblock(["--dbfile", dbfile], args, blocks, code=1)
            check(reason in output, "no reason", output)
        output = getblock(["--dbfile", "0"], ["5"], blocks, code=1)
        check("only available with a file" in output, "no reason", output)

        # the node changes the witness
        changed = blocks[:251] + [(blocks[251][0], blocks[251][1], [coinbase, payment.replace(b"abc", b"abd")])]
        output = getblock([], [block_hash], changed, code=1)
        check("no node has sent the block" in output, "the changed witness was accepted", output)
    for args in ["getblock"], ["getblock", "1", "2", "3"], ["scan", "1"]:
        if run(tool_command("bitcoin-spv") + args, stdout=PIPE, stderr=PIPE).returncode != 1:
            print("ERROR: bitcoin-spv accepts %s" % args)
            sys.exit(1)

def main():
    run_commands("bitcoin-send-tx", commands)
    test_send_tx()
    test_spv()
    test_getblock()

if __name__ == "__main__":
    main()
