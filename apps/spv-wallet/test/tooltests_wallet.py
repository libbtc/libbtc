#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Tests bitcoin-wallet, in the current directory. It doesn't need the internet, the node is written in Python

Without arguments, it tests all formats of the wallet. With logdb or sqlite, only this one"""

import calendar, os, random, re, select, shutil, signal, socket, sqlite3, stat, struct, sys, tempfile, threading, time
from subprocess import PIPE, Popen, run

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path[:0] = [ROOT, os.path.join(ROOT, "net", "test"), os.path.join(ROOT, "contrib")]
import logdb
from tooltests import tool_command
from tooltests_net import double_sha256, regtest_chain, run_spv_peer

COIN = 100000000
PASSWORD = "correct horse ~!"
WITNESS_BLOCK = 0x40000002
# the test vectors in BIP84: the descriptor with the master key, the public one, its first address, and the first two for change
KNOWN_PRIVATE = "wpkh(tprv8ZgxMBicQKsPe5YMU9gHen4Ez3ApihUfykaqUorj9t6FDqy3nP6eoXiAo2ssvpAjoLroQxHqr3R5nE3a5dU3DHTjTgJDd7zrbniJr6nrCzd/84h/1h/0h/<0;1>/*)#h78h3fpg"
KNOWN_PUBLIC = "wpkh([73c5da0a/84h/1h/0h]tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M/<0;1>/*)#lxek0ef2"
KNOWN_ADDRESS = "bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk"
# only with the private key of the account, and what the wallet can't use. Their checksums were calculated without libbtc
ACCOUNT_DESCRIPTOR = "wpkh([73c5da0a/84h/1h/0h]tprv8fSjiqEQ8YG7Ro7gw2ScwcvweYuuWi1ZzGUtrPz918HvDtBzL5s2voFTrN4y3yUwj5cYD54pLhxk6NKCzHUjcka3zbKjbTEcsuAnkzbjhkL/<0;1>/*)#0hmtcasf"
OTHER_DESCRIPTORS = ["pkh([73c5da0a/84h/1h/0h]tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M/<0;1>/*)#0c8r8366",
    "sh(wpkh([73c5da0a/84h/1h/0h]tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M/<0;1>/*))#myjw6zd4",
    "tr([73c5da0a/84h/1h/0h]tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M/<0;1>/*)#m0th6rgu",
    "wpkh([73c5da0a/84h/1h/0h]tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M/0/*)#evh9fu0w",
    "wpkh([73c5da0a/84h/1h/0h]tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M/<0;1>)#kqad4r5v",
    "wpkh(tprv8ZgxMBicQKsPe5YMU9gHen4Ez3ApihUfykaqUorj9t6FDqy3nP6eoXiAo2ssvpAjoLroQxHqr3R5nE3a5dU3DHTjTgJDd7zrbniJr6nrCzd/84h/1h/0h/0/*)#tttzurp0"]
HARDENED_DESCRIPTOR = "wpkh(tprv8ZgxMBicQKsPe5YMU9gHen4Ez3ApihUfykaqUorj9t6FDqy3nP6eoXiAo2ssvpAjoLroQxHqr3R5nE3a5dU3DHTjTgJDd7zrbniJr6nrCzd/<0;1>/*h)#fmkc4zuz"
SECRET_WARNING = "Whoever has this text can spend everything, so keep it secret\n"
KNOWN_CHANGE = ["bcrt1q9u62588spffmq4dzjxsr5l297znf3z6jkgnhsw", "bcrt1qkwgskuzmmwwvqajnyr7yp9hgvh5y45kg984qvy"]
FORMAT = "logdb" # of new wallets, main changes it


def fail(message, output=""):
    print("ERROR: bitcoin-wallet: %s\n%s" % (message, output))
    sys.exit(1)


def wallet(directory, args, code=0, network=True, stdin=""):
    """returns the output and the messages"""
    if "create" in args and FORMAT != "logdb":
        args = ["--format", FORMAT] + args
    result = run(tool_command("bitcoin-wallet") + (["--regtest"] if network else []) + args, cwd=directory, input=stdin.encode(), stdout=PIPE, stderr=PIPE, timeout=120)
    output, messages = result.stdout.decode(), result.stderr.decode()
    if result.returncode != code:
        fail("%s returned %d instead of %d" % (args, result.returncode, code), output + messages)
    if code and output:
        fail("%s: an error belongs to stderr" % args, output)
    return output, messages


def check(expected, received, what):
    if expected != received:
        fail(what, "expected: %s\nreceived: %s" % (expected, received))


def sync(directory, blocks, code=0):
    """sync with a node that has these blocks, returns the messages"""
    errors = []
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(60)
        threading.Thread(target=run_spv_peer, args=(listener, blocks, errors, WITNESS_BLOCK), daemon=True).start()
        messages = wallet(directory, ["--ips", "127.0.0.1:%d" % listener.getsockname()[1], "sync"], code)[1]
    if errors:
        fail("wrong requests: %s" % errors, messages)
    return messages


def scanned(messages):
    """the numbers of the first message about the blocks, or None"""
    match = re.search(r"^Get (\d+) blocks", messages, re.M)
    return int(match.group(1)) if match else None


def script_of(address):
    """the script of a P2WPKH address, without a check of its checksum"""
    if not re.fullmatch("bcrt1q[a-z0-9]{38}", address):
        fail("not a P2WPKH address", address)
    number = 0
    for char in address[6:-6]:
        number = number * 32 + "qpzry9x8gf2tvdw0s3jn54khce6mua7l".index(char)
    return b"\x00\x14" + number.to_bytes(20, "big")


def transaction(inputs, outputs):
    """inputs: (txid, n), outputs: (amount, script)"""
    data = struct.pack("<iB", 2, len(inputs))
    for txid, n in inputs:
        data += txid + struct.pack("<IBI", n, 0, 0xffffffff)
    data += bytes([len(outputs)])
    for amount, script in outputs:
        data += struct.pack("<qB", amount, len(script)) + script
    return data + struct.pack("<I", 0)


def add_block(blocks, txs, coinbase_script=b"\x51", timestamp=None):
    """add a block with a coinbase transaction and up to one other one"""
    height = len(blocks)
    coinbase = struct.pack("<iB32sIB4sIBqB", 1, 1, b"", 0xffffffff, 4, struct.pack("<I", height), 0xffffffff, 1, 50 * COIN, len(coinbase_script)) + coinbase_script + struct.pack("<I", 0)
    txs = [coinbase] + txs
    root = double_sha256(b"".join(double_sha256(tx) for tx in txs)) if len(txs) == 2 else double_sha256(coinbase)
    timestamp = timestamp or int(time.time()) - 300 + height
    for nonce in range(1000):
        header = struct.pack("<i32s32sIII", 4, blocks[-1][0], root, timestamp, 0x207fffff, nonce)
        if double_sha256(header)[31] < 0x7f:
            break
    blocks.append((double_sha256(header), header, txs))


def is_logdb(file):
    with open(file, "rb") as f:
        return f.read(5) == b"logdb"


def lock_file(file):
    """like another program that has opened the wallet. Returns a function that unlocks it"""
    if is_logdb(file):
        import fcntl
        f = open(file, "rb")
        fcntl.flock(f, fcntl.LOCK_EX)
        return f.close
    db = sqlite3.connect(file, isolation_level=None)
    db.execute("BEGIN EXCLUSIVE")
    return db.close


def change_sqlite(file, statements, other=None):
    db = sqlite3.connect(file)
    if other:
        db.execute("ATTACH ? AS other", (other,))
    for statement in statements:
        db.execute(statement)
    db.commit()
    db.close()


def get_next_index(file, change=0):
    """of the addresses, or of those for change"""
    if is_logdb(file):
        indexes = [struct.unpack("<BI", data) for commit in logdb.read(file)[0] for kind, data in commit if kind == logdb.NEXT_INDEX]
        return ([0] + [index for branch, index in indexes if branch == change])[-1]
    db = sqlite3.connect(file)
    index = db.execute("SELECT value FROM meta WHERE key = ?", ("next_change_index" if change else "next_index",)).fetchone()[0]
    db.close()
    return index


def set_next_index(file, index):
    if is_logdb(file):
        # a wallet never makes the index smaller, so the old records have to disappear
        commits = [[record for record in commit if record[0] != logdb.NEXT_INDEX] for commit in logdb.read(file)[0]]
        logdb.write(file, [commit for commit in commits if commit] + [[(logdb.NEXT_INDEX, struct.pack("<BI", 0, index))]])
    else:
        change_sqlite(file, ["UPDATE meta SET value = %d WHERE key = 'next_index'" % index])


def replace_keys(file, other, everything):
    """what an attacker does, who can write to the file: take the public key of another wallet, or also its master key"""
    if is_logdb(file):
        commits, (new_wallet, new_secret) = logdb.read(file)[0], logdb.read(other)[0][0]
        old_wallet, old_secret = commits[0]
        commits[0] = [(logdb.WALLET, old_wallet[1][:40] + new_wallet[1][40:]), new_secret if everything else old_secret]
        logdb.write(file, commits)
        return
    change_sqlite(file, ["UPDATE main.meta SET value = (SELECT value FROM other.meta WHERE key = 'descriptor') WHERE key = 'descriptor'"], other)
    if everything:
        # the trigger has to be there again, a file without it is refused
        trigger = "CREATE TRIGGER secrets_delete BEFORE DELETE ON secrets BEGIN SELECT RAISE(ABORT, 'a key is never deleted'); END"
        change_sqlite(file, ["DROP TRIGGER main.secrets_delete", "DELETE FROM main.secrets", "INSERT INTO main.secrets SELECT * FROM other.secrets"], other)
        change_sqlite(file, [trigger])


def use_known_keys(file):
    """replace the random keys of a new wallet without a password"""
    if is_logdb(file):
        commits = logdb.read(file)[0]
        commits[0] = [(logdb.WALLET, commits[0][0][1][:40] + KNOWN_PUBLIC.encode()), (logdb.SECRET, commits[0][1][1][:2] + KNOWN_PRIVATE.encode())]
        logdb.write(file, commits)
    else:
        # the trigger has to be there again, a file without it is refused
        trigger = "CREATE TRIGGER secrets_update BEFORE UPDATE ON secrets BEGIN SELECT RAISE(ABORT, 'a key never changes'); END"
        change_sqlite(file, ["DROP TRIGGER secrets_update", "UPDATE secrets SET value = '%s'" % KNOWN_PRIVATE,
                             "UPDATE meta SET value = '%s' WHERE key = 'descriptor'" % KNOWN_PUBLIC, trigger])


def parse_transaction(data):
    """the inputs (txid, n) and the amounts of the outputs. Only for small transactions without witnesses, like the ones here"""
    inputs, amounts, position = [], [], 5
    for _ in range(data[4]):
        txid, n, script_size = struct.unpack("<32sIB", data[position:position + 37])
        inputs.append((txid, n))
        position += 37 + script_size + 4
    count = data[position]
    position += 1
    for _ in range(count):
        amount, script_size = struct.unpack("<qB", data[position:position + 9])
        amounts.append(amount)
        position += 9 + script_size
    return inputs, amounts


def check_records(directory, file, chain):
    """calculate the state of the wallet from its file, only with the documentation, and compare it with the program"""
    commits, incomplete = logdb.read(file)
    check(False, incomplete, "an interrupted write")
    check([logdb.WALLET, logdb.SECRET], [kind for kind, _ in commits[0]], "wrong first commit")
    genesis, created = struct.unpack("<32sQ", commits[0][0][1][:40])
    check(chain[0][0], genesis, "wrong genesis block")
    check(True, 0 <= time.time() - created < 3600, "wrong time of the creation")
    public, secret = commits[0][0][1][40:].decode(), commits[0][1][1]
    check((logdb.SECRET_DESCRIPTOR, logdb.ENCRYPTION_NONE), (secret[0], secret[1]), "wrong type of the secret")
    if not re.fullmatch(r"wpkh\(\[[0-9a-f]{8}/84h/1h/0h\]tpub\w{107}/<0;1>/\*\)#\w{8}", public):
        fail("wrong public descriptor: " + public)
    if not re.fullmatch(r"wpkh\(tprv\w{107}/84h/1h/0h/<0;1>/\*\)#\w{8}", secret[2:].decode()):
        fail("wrong private descriptor")

    blocks, txs = [], []
    for kind, data in [record for commit in commits[1:] for record in commit]:
        if kind == logdb.BLOCK:
            blocks.append(struct.unpack("<I32sI", data))
        elif kind == logdb.UNDO:
            height = struct.unpack("<I", data)[0]
            blocks = [block for block in blocks if block[0] < height]
            txs = [tx for tx in txs if tx[0] < height]
        elif kind == logdb.TX:
            height, position, timestamp, count = struct.unpack("<IIII", data[:16])
            outputs = [struct.unpack("<IBI", data[16 + 9 * i:25 + 9 * i]) for i in range(count)]
            txs.append((height, position, timestamp, outputs, data[16 + 9 * count:]))
        else:
            check(logdb.NEXT_INDEX, kind, "wrong type of a record")
    # the last blocks, and the transactions that are really in them
    check([(height, chain[height][0], struct.unpack("<I", chain[height][1][68:72])[0]) for height, _, _ in blocks], blocks, "wrong blocks")
    check(len(chain) - 1, blocks[-1][0], "wrong last block")
    unspent = {}
    for height, position, timestamp, outputs, raw in txs:
        check((chain[height][2][position], struct.unpack("<I", chain[height][1][68:72])[0]), (raw, timestamp), "wrong transaction")
        inputs, amounts = parse_transaction(raw)
        for spent in inputs:
            unspent.pop(spent, None)
        for n, branch, key in outputs:
            check(0, branch, "there is no change here")
            unspent[(double_sha256(raw), n)] = (amounts[n], key)
    addresses = [line.split()[0] for line in wallet(directory, ["listaddresses"])[0].splitlines()]
    check(len(addresses), get_next_index(file), "wrong next index")
    expected = sorted("%d.%08d BTC  %s  %s:%d" % (amount // COIN, amount % COIN, addresses[key], txid[::-1].hex(), n) for (txid, n), (amount, key) in unspent.items())
    check(expected, sorted("  ".join(line.split("  ")[1:4]) for line in wallet(directory, ["listunspent"])[0].splitlines()), "wrong outputs in the file")
    check(True, len(expected) > 3, "not enough outputs for the test")

    # the program that prints a file
    output = run([sys.executable, os.path.join(ROOT, "contrib", "logdb.py"), file], stdout=PIPE, check=True).stdout.decode()
    check(sum(len(commit) + 1 for commit in commits), len(output.splitlines()), "logdb.py doesn't print everything")
    if "tprv" in output or commits[0][1][1][2:].decode() in output:
        fail("logdb.py prints the private key")


def test_arguments(directory):
    # an option for another command isn't ignored
    for args in [], ["unknown"], ["getbalance", "1"], ["--unknown", "getbalance"], ["--wallet"], ["addressinfo"], ["addressinfo", "1", "2"], ["getnewaddress", "1"], \
            ["--details"], ["--details", "getbalance"], ["--details", "create"], ["--details", "sync"], ["--details", "addressinfo", "1"], \
            ["--verify"], ["--verify", "getbalance"], ["--verify", "create"], ["--verify", "sync"], ["--verify", "checkpassword"], ["--verify", "addressinfo"], \
            ["--format"], ["--format", "logdb"], ["--format", "logdb", "sync"], ["--format", "sqlite", "getbalance"], ["--format", "text", "create"], ["--format", "", "create"], \
            ["--birthday"], ["--birthday", "2024-01-31"], ["--birthday", "2024-01-31", "create"], ["--birthday", "2024-01-31", "sync"], ["--birthday", "2024-01-31", "import", "1"], \
            ["--verify", "import"], ["--details", "import"], ["--format", "text", "--birthday", "2024-01-31", "import"], \
            ["--private"], ["--private", "create"], ["--private", "import"], ["--private", "getbalance"], ["getdescriptor", "1"], ["--details", "getdescriptor"]:
        messages = wallet(directory, args, code=1)[1]
        if "Usage: bitcoin-wallet" not in messages:
            fail("no help for %s" % args, messages)
    check([], os.listdir(directory), "a file in spite of wrong arguments")
    if "Usage: bitcoin-wallet" not in wallet(directory, ["--help"])[0] or "libbtc 0." not in wallet(directory, ["-v"])[0]:
        fail("no help or version")
    for command in ["checkpassword"], ["sync"], ["getbalance"], ["getnewaddress"], ["listaddresses"], ["listunspent"], ["listtransactions"], ["addressinfo", "1"], ["getdescriptor"], ["getdescriptor", "--private"]:
        messages = wallet(directory, command, code=1)[1]
        if "Error: wallet-regtest.db: the file can't be read or written\nUse the command create or import" not in messages:
            fail("%s without a file" % command, messages)
    check([], os.listdir(directory), "no command except create and import makes a file")


def test_files(directory):
    wallet(directory, ["create"], stdin="\n")
    check(["wallet-regtest.db"], os.listdir(directory), "wrong files")
    if os.name == "posix":
        check(0o600, stat.S_IMODE(os.stat(os.path.join(directory, "wallet-regtest.db")).st_mode), "wrong permissions")
    # without a question for the password, so the missing one isn't the error
    if "already exists" not in wallet(directory, ["create"], code=1)[1]:
        fail("a wallet was overwritten")
    for args, start in (["--wallet", "main.db"], "bc1q"), (["--testnet", "-w", "test.db"], "tb1q"):
        wallet(directory, args + ["create"], network=False, stdin="\n")
        address = wallet(directory, args + ["getnewaddress"], network=False)[0]
        if not address.startswith(start):
            fail("wrong network", address)
        messages = wallet(directory, ["--wallet", args[-1], "getnewaddress"], code=1)[1]
        if "network" not in messages:
            fail("the wallet of another network was accepted", messages)
    # nothing listens on this port
    if "Error: no connection is left" not in wallet(directory, ["--ips", "127.0.0.1:1", "sync"], code=1)[1]:
        fail("no error without a node")
    with open(os.path.join(directory, "other.db"), "wb") as f:
        f.write(b"something else")
    for option in "--headers", "-f":
        if "this isn't a headers file" not in wallet(directory, [option, "other.db", "sync"], code=1)[1]:
            fail("no error with a wrong headers file")
    check("Error: other.db: invalid data\n", wallet(directory, ["-w", "other.db", "getbalance"], code=1)[1], "wrong error for another file")


def test_sync(directory):
    output, messages = wallet(directory, ["create"], stdin="\n")
    check("", output, "create has a result")
    if "isn't encrypted" not in messages:
        fail("no warning about the key", messages)
    check(("0.00000000 BTC\n", "No block is known yet, use the command sync\n"), wallet(directory, ["getbalance"]), "wrong balance of a new wallet")
    first, second = [wallet(directory, ["getnewaddress"])[0].strip() for _ in range(2)]
    if first == second:
        fail("the same address twice", first)

    # the old blocks aren't downloaded
    old = regtest_chain(150, 0)
    messages = sync(directory, old)
    check(None, scanned(messages), "old blocks")
    blocks = list(old)
    payment = transaction([(b"\x11" * 32, 0)], [(7, b"\x51"), (123456789, script_of(first)), (1, script_of(second))])
    payment_id = double_sha256(payment)
    add_block(blocks, [payment])
    add_block(blocks, [], script_of(second))
    messages = sync(directory, blocks)
    check(2, scanned(messages), "the number of blocks")
    if "\nUp to block 152 (" not in messages:
        fail("wrong last block", messages)

    # the output can be read by a script, the rest goes to stderr
    output, messages = wallet(directory, ["getbalance"])
    check("51.23456790 BTC\n50.00000000 BTC of it are new coins from mining, which can't be spent yet\n", output, "wrong balance")
    if not re.fullmatch(r"Up to block 152 \(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC\)\n", messages):
        fail("wrong last block", messages)
    check("%s  1.23456789 BTC\n%s  50.00000001 BTC\n" % (first, second), wallet(directory, ["listaddresses"])[0], "wrong addresses")
    check((info(second, 1, "50.00000001"), messages), wallet(directory, ["addressinfo", second]), "wrong info about a payment")
    mined_id = double_sha256(blocks[152][2][0])[::-1].hex()
    check(["2  1.23456789 BTC  %s  %s:1" % (first, payment_id[::-1].hex()), "2  0.00000001 BTC  %s  %s:2" % (second, payment_id[::-1].hex()),
           "1  50.00000000 BTC  %s  %s:0  (new coins, can't be spent yet)" % (second, mined_id)],
          wallet(directory, ["listunspent"])[0].splitlines(), "wrong outputs")

    # a spent output disappears from the balance, but not from the history. Only new blocks are downloaded
    spend = transaction([(payment_id, 1)], [(23456789, script_of(second)), (99990000, b"\x51")])
    add_block(blocks, [spend])
    check(1, scanned(sync(directory, blocks)), "the number of new blocks")
    check(None, scanned(sync(directory, blocks)), "downloaded again")
    check("50.23456790 BTC", wallet(directory, ["getbalance"])[0].splitlines()[0], "wrong balance after spending")
    lines = [line.split("  ") for line in wallet(directory, ["listtransactions"])[0].splitlines()]
    check([["3", "+1.23456790 BTC", payment_id[::-1].hex()], ["2", "+50.00000000 BTC", mined_id, "(new coins)"],
           ["1", "-1.00000000 BTC", double_sha256(spend)[::-1].hex()]], [line[1:] for line in lines], "wrong transactions")

    # a longer chain without the last two blocks. The payment is unspent again
    other = blocks[:152]
    for _ in range(4):
        add_block(other, [])
    messages = sync(directory, other)
    if "Reorganization: 2 blocks" not in messages:
        fail("no reorganization", messages)
    check(4, scanned(messages), "blocks after the reorganization")
    check("1.23456790 BTC\n", wallet(directory, ["getbalance"])[0], "wrong balance after the reorganization")

    # a transaction that isn't part of its block. The blocks before it stay
    wrong = list(other)
    for i in range(3):
        add_block(wrong, [transaction([(b"\x22" * 32, i)], [(5, script_of(first))])])
    block_hash, header, txs = wrong[157]
    wrong[157] = (block_hash, header, [txs[0], transaction([(b"\x22" * 32, 1)], [(6, script_of(first))])])
    messages = sync(directory, wrong, code=1)
    if "Error: no connection is left, and not all blocks are here" not in messages:
        fail("the wrong transaction was accepted", messages)
    check("1.23456795 BTC\n", wallet(directory, ["getbalance"])[0], "wrong balance after an error")
    wrong[157] = (block_hash, header, txs)
    check(2, scanned(sync(directory, wrong)), "it doesn't continue after the error")
    check("1.23456805 BTC\n", wallet(directory, ["getbalance"])[0], "wrong balance at the end")

    # a node that doesn't know the last blocks yet changes nothing
    headers_file = os.path.join(directory, "headers-regtest.db")
    os.remove(headers_file)
    messages = sync(directory, wrong[:-2])
    if scanned(messages) or "Reorganization" in messages or "\nUp to block 158 (" not in messages:
        fail("wrong result with a shorter chain", messages)

    # the headers can be downloaded again
    os.remove(headers_file)
    check(None, scanned(sync(directory, wrong)), "blocks again with new headers")
    third = wallet(directory, ["getnewaddress"])[0].strip()
    if third in (first, second):
        fail("an address was used again", third)

    file = os.path.join(directory, "wallet-regtest.db")
    if FORMAT == "logdb":
        check_records(directory, file, wrong)

    # another program uses the wallet
    unlock = lock_file(file)
    if "used by another program" not in wallet(directory, ["getbalance"], code=1)[1]:
        fail("no error for a locked file")
    unlock()
    wallet(directory, ["getbalance"])


def info(address, index, received="0.00000000", account="m/84h/1h/0h", verified="no"):
    """what addressinfo prints"""
    return "address:   %s\ntype:      P2WPKH\npath:      %s/0/%d\nreceived:  %s BTC\nverified:  %s\n" % (address, account, index, received, verified)


def test_addresses(directory):
    """the type and the path of new and old addresses"""
    no_block = "No block is known yet, use the command sync\n"
    file = os.path.join(directory, "wallet-regtest.db")
    wallet(directory, ["create"], stdin="\n")
    first = wallet(directory, ["getnewaddress"])[0].strip()
    line, messages = wallet(directory, ["--details", "getnewaddress"])
    second = line.split()[0]
    check(("%s  P2WPKH  m/84h/1h/0h/0/1\n" % second, ""), (line, messages), "wrong details of a new address")
    check(("%s  0.00000000 BTC\n%s  0.00000000 BTC\n" % (first, second), no_block), wallet(directory, ["listaddresses"]), "the output has changed")
    check("%s  0.00000000 BTC  P2WPKH  m/84h/1h/0h/0/0\n%s  0.00000000 BTC  P2WPKH  m/84h/1h/0h/0/1\n" % (first, second),
          wallet(directory, ["listaddresses", "--details"])[0], "wrong details of the list")
    script_of(second) # it is an address

    # an old address. The option can be anywhere, and a QR code has capital letters
    check((info(first, 0), no_block), wallet(directory, ["addressinfo", first]), "wrong info")
    check(info(second, 1), wallet(directory, ["addressinfo", second.upper()])[0], "wrong info with capital letters")

    # Another copy of the file has given out more addresses. 2 + 100 are known
    shutil.copy(file, os.path.join(directory, "newer.db"))
    set_next_index(os.path.join(directory, "newer.db"), 101)
    last, unknown = [wallet(directory, ["-w", "newer.db", "getnewaddress"])[0].strip() for _ in range(2)]
    warning = "Warning: wallet-regtest.db hasn't given out this address yet. It could be an old backup, then getnewaddress returns used addresses again\n"
    check((info(last, 101), no_block + warning), wallet(directory, ["addressinfo", last]), "wrong info about the last address")
    check("Error: %s isn't one of the first 102 addresses of wallet-regtest.db\n" % unknown, wallet(directory, ["addressinfo", unknown], code=1)[1], "wrong error for an unknown address")
    check((info(unknown, 102), no_block), wallet(directory, ["-w", "newer.db", "addressinfo", unknown]), "wrong info about the unknown address")

    wrong = first[:-1] + ("q" if first[-1] != "q" else "p")
    for address, error in (wrong, "invalid address"), ("", "invalid address"), ("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "this belongs to another network"):
        check("Error: %s: %s\n" % (address, error), wallet(directory, ["addressinfo", address], code=1)[1], "wrong error for %r" % address)

    # the path of the main network is different, and the short options still work
    wallet(directory, ["-w", "main.db", "create"], network=False, stdin="\n")
    address, _, path = wallet(directory, ["-d", "-w", "main.db", "getnewaddress", "--details"], network=False)[0].split()
    check("m/84h/0h/0h/0/0", path, "wrong path on the main network")
    check(info(address, 0, account="m/84h/0h/0h"), wallet(directory, ["-w", "main.db", "addressinfo", address], network=False)[0], "wrong info on the main network")


def test_change(directory):
    """another program with the same master key spends an output, and the wallet has to find the change"""
    file = os.path.join(directory, "wallet-regtest.db")
    not_yours = "This address is only for the change of your own transactions, don't give it to anybody\n"
    change_info = "address:   %s\ntype:      P2WPKH\npath:      m/84h/1h/0h/1/%d\nreceived:  %s BTC\nverified:  no\n"
    wallet(directory, ["create"], stdin="\n")
    use_known_keys(file)
    check(KNOWN_ADDRESS + "\n", wallet(directory, ["getnewaddress"])[0], "wrong address")
    check((change_info % (KNOWN_CHANGE[0], 0, "0.00000000"), "No block is known yet, use the command sync\n" + not_yours),
          wallet(directory, ["addressinfo", KNOWN_CHANGE[0]]), "wrong info about change")
    blocks = regtest_chain(150, 0)
    payment = transaction([(b"\x11" * 32, 0)], [(5 * COIN, script_of(KNOWN_ADDRESS))])
    spend = transaction([(double_sha256(payment), 0)], [(COIN, b"\x51"), (399990000, script_of(KNOWN_CHANGE[1]))])
    add_block(blocks, [payment])
    add_block(blocks, [spend])
    sync(directory, blocks)
    output, messages = wallet(directory, ["getbalance"])
    check("3.99990000 BTC\n", output, "the change is missing")
    check((change_info % (KNOWN_CHANGE[1], 1, "3.99990000"), messages + not_yours), wallet(directory, ["addressinfo", KNOWN_CHANGE[1]]), "wrong info about used change")
    check("1  3.99990000 BTC  %s  %s:1  (change)\n" % (KNOWN_CHANGE[1], double_sha256(spend)[::-1].hex()), wallet(directory, ["listunspent"])[0], "wrong outputs")
    check(["+5.00000000 BTC", "-1.00010000 BTC"], [line.split("  ")[2] for line in wallet(directory, ["listtransactions"])[0].splitlines()], "wrong transactions")
    # it isn't an address for others
    check("%s  5.00000000 BTC\n" % KNOWN_ADDRESS, wallet(directory, ["listaddresses"])[0], "wrong list")
    check((1, 2), (get_next_index(file), get_next_index(file, 1)), "wrong indexes")
    if is_logdb(file):
        output = run([sys.executable, os.path.join(ROOT, "contrib", "logdb.py"), file], stdout=PIPE, check=True).stdout.decode()
        for text in "NEXT_INDEX  address 1\n", "NEXT_INDEX  change 2\n", "our outputs: 0 (address 0), ", "our outputs: 1 (change 1), ":
            check(1, output.count(text), "logdb.py doesn't print %r" % text)


def get_birthday(file):
    if is_logdb(file):
        return struct.unpack("<Q", logdb.read(file)[0][0][0][1][32:40])[0]
    db = sqlite3.connect(file)
    birthday = db.execute("SELECT value FROM meta WHERE key = 'birthday'").fetchone()[0]
    db.close()
    return birthday


def set_birthday(file, birthday):
    if is_logdb(file):
        commits = logdb.read(file)[0]
        data = commits[0][0][1]
        commits[0][0] = (logdb.WALLET, data[:32] + struct.pack("<Q", birthday) + data[40:])
        logdb.write(file, commits)
    else:
        change_sqlite(file, ["UPDATE meta SET value = %d WHERE key = 'birthday'" % birthday])


def test_import(directory):
    """the keys of another wallet, with and without the private key"""
    file = os.path.join(directory, "wallet-regtest.db")
    day = ["import", "--birthday", "2024-01-31"]
    # nothing is created after an error
    missing = "Error: import needs the day when the key was used for the first time, like --birthday 2024-01-31. Older payments aren't found, so take an earlier day if you don't know it\n"
    check(("", missing), wallet(directory, ["import"], code=1, stdin=KNOWN_PUBLIC), "wrong error without a birthday")
    today = time.time()
    for text in "2024-02-30", "2023-02-29", "2100-02-29", "2024-04-31", "2024-13-01", "2024-00-10", "2024-01-00", "2008-12-31", "2024-1-31", "24-01-31", "31.01.2024", \
            "2024-01-31 ", "2024-01-311", "2024/01/31", "today", "", time.strftime("%Y-%m-%d", time.gmtime(today + 2 * 86400)), "9999-12-31":
        check(("", "Error: %s isn't a day like 2024-01-31 between 2009 and today\n" % text), wallet(directory, ["--birthday", text, "import"], code=1, stdin=KNOWN_PUBLIC), "wrong error for the day")
    unsupported = "Error: the wallet only knows descriptors like wpkh(KEY/<0;1>/*), with a path for receiving and one for change\n"
    for stdin, error in ("", "there is no descriptor in the input"), ("x" * 513, "the descriptor is too long"), ("wpkh(\u00e4)", "a descriptor can only have printable ASCII characters"), \
            ("\n", "the descriptor: the checksum is missing"), (KNOWN_PUBLIC.split("#")[0], "the descriptor: the checksum is missing"), \
            (KNOWN_PUBLIC[:-1] + "q", "the descriptor: the checksum is wrong, check for typing errors and the order"), \
            (" " + KNOWN_PUBLIC, "the descriptor: the checksum is wrong, check for typing errors and the order"), \
            (KNOWN_PRIVATE, "there is no password in the input"), (KNOWN_PRIVATE + "\np\u00e4ssword", "a password can only have printable ASCII characters"):
        check(("", "Error: %s\n" % error), wallet(directory, day, code=1, stdin=stdin), "wrong error of import")
    for text in OTHER_DESCRIPTORS:
        check(("", unsupported), wallet(directory, day, code=1, stdin=text + "\n\n"), "wrong error of import for another type")
    check(("", "Error: the wallet can't use a descriptor with a hardened star (*h)\n"), wallet(directory, day, code=1, stdin=HARDENED_DESCRIPTOR + "\n\n"), "wrong error for a hardened star")
    check(("", "Error: character 6 of the descriptor: this belongs to another network\n"), wallet(directory, day, code=1, network=False, stdin=KNOWN_PRIVATE + "\n\n"), "wrong error for another network")
    check([], os.listdir(directory), "a file after an error of import")

    # the first moment of this day on earth
    for text in "2009-01-03", "2023-12-31", "2024-01-01", "2024-02-29", "2024-03-01", "2025-03-01", "2024-12-31", time.strftime("%Y-%m-%d", time.gmtime(today)):
        wallet(directory, ["--birthday", text, "import"], stdin=KNOWN_PUBLIC + "\n")
        check(calendar.timegm(time.strptime(text, "%Y-%m-%d")) - 14 * 3600, get_birthday(file), "wrong birthday for " + text)
        os.remove(file)

    # watch-only
    output, messages = wallet(directory, day, stdin=KNOWN_PUBLIC + "\n")
    check(("", "Created wallet-regtest.db. It is watch-only: it has no private key, so nobody can spend with this file.\n"), (output, messages), "wrong message of import")
    check((KNOWN_PUBLIC + "\n", ""), wallet(directory, ["getdescriptor"]), "wrong public descriptor")
    check(("", "Error: wallet-regtest.db is watch-only, there is no private key in it\n"), wallet(directory, ["getdescriptor", "--private"], code=1), "wrong error without a private key")
    watch_only = "Error: wallet-regtest.db is watch-only and has no password. Compare the output of getdescriptor with the original one. " \
                 "If the wallet had a private key, somebody has changed the file, so don't use its addresses\n"
    for command in ["checkpassword"], ["getnewaddress", "--verify"], ["listaddresses", "--verify"], ["addressinfo", "--verify", KNOWN_ADDRESS]:
        check(("", watch_only), wallet(directory, command, code=1, stdin=PASSWORD + "\n"), "wrong error of a watch-only wallet for %s" % command)
    check(0, get_next_index(file), "an address was used up")
    check(("", "Error: wallet-regtest.db: the file already exists\n"), wallet(directory, day, code=1, stdin=KNOWN_PRIVATE + "\n\n"), "import has replaced a file")
    check(KNOWN_ADDRESS + "\n", wallet(directory, ["getnewaddress"])[0], "wrong address")
    with open(file, "rb") as f:
        if b"tprv" in f.read():
            fail("a private key in a watch-only wallet")
    if is_logdb(file):
        output = run([sys.executable, os.path.join(ROOT, "contrib", "logdb.py"), file], stdout=PIPE, check=True).stdout.decode()
        check((1, 1), (output.count("  SECRET      none, watch-only\n"), output.count(", " + KNOWN_PUBLIC + "\n")), "logdb.py prints something else")

    # the same with the private key, and with the one of the account: without a password, with one, and from the backup
    for name, stdin, password in ("none.db", KNOWN_PRIVATE + "\n\n", ""), ("password.db", KNOWN_PRIVATE + "\r\n" + PASSWORD + "\n", PASSWORD), ("account.db", ACCOUNT_DESCRIPTOR + "\n\n", ""):
        messages = wallet(directory, ["-w", name] + day, stdin=stdin)[1]
        check(True, ("The key in it isn't encrypted" if not password else "Nobody can restore a lost password") in messages, "wrong message of import")
        check((KNOWN_PUBLIC + "\n", ""), wallet(directory, ["-w", name, "getdescriptor"]), "wrong public descriptor")
        private = ACCOUNT_DESCRIPTOR if name == "account.db" else KNOWN_PRIVATE
        check((private + "\n", SECRET_WARNING), wallet(directory, ["-w", name, "getdescriptor", "--private"], stdin=password + "\n" if password else ""), "wrong private descriptor")
        check(KNOWN_ADDRESS + "\n", wallet(directory, ["-w", name, "getnewaddress"])[0], "wrong address")
    for stdin, error in ("wrong\n", "password.db: wrong password"), ("\n", "password.db: wrong password"), ("", "there is no password in the input"):
        check(("", "Error: %s\n" % error), wallet(directory, ["-w", "password.db", "getdescriptor", "--private"], code=1, stdin=stdin), "wrong error of getdescriptor")
    set_birthday(os.path.join(directory, "password.db"), 1800000000)
    check(("", "Error: somebody has changed password.db. Don't use its addresses, they could belong to somebody else\n"),
          wallet(directory, ["-w", "password.db", "getdescriptor", "--private"], code=1, stdin=PASSWORD + "\n"), "the changed file was accepted")

    # Only blocks since this day are searched. The old ones of this chain are from the 14th of July 2017
    blocks = regtest_chain(150, 0)
    add_block(blocks, [transaction([(b"\x11" * 32, 0)], [(5 * COIN, script_of(KNOWN_ADDRESS))])], timestamp=1500000200)
    for text, balance in ("2017-07-14", "5.00000000 BTC\n"), ("2017-07-16", "0.00000000 BTC\n"):
        os.remove(file)
        wallet(directory, ["--birthday", text, "import"], stdin=KNOWN_PUBLIC + "\n")
        sync(directory, blocks)
        check(balance, wallet(directory, ["getbalance"])[0], "wrong balance since " + text)


def test_verify(directory):
    """compare the addresses with the master key"""
    no_block = "No block is known yet, use the command sync\n"
    unknown = "Error: %s isn't one of the first %d addresses of wallet-regtest.db\n"
    dont_use = "Don't use it. It only belongs to you if a newer copy of the file has given it out\n"
    changed = "Error: somebody has changed wallet-regtest.db. Don't use its addresses, they could belong to somebody else\n"
    replaced = "Error: wallet-regtest.db has no password, the key in it isn't encrypted. If you have set one, somebody has changed the file, so don't use its addresses\n"
    file, original, attacker = [os.path.join(directory, name) for name in ("wallet-regtest.db", "original.db", "attacker.db")]
    correct = PASSWORD + "\n"

    wallet(directory, ["create"], stdin=correct)
    first, messages = wallet(directory, ["getnewaddress", "--verify"], stdin=correct)
    check("The address is verified\n", messages, "wrong message")
    first = first.strip()
    script_of(first)
    # no hint without the option
    second, messages = wallet(directory, ["getnewaddress"])
    check("", messages, "getnewaddress has a message")
    second = second.strip()
    check(("%s  0.00000000 BTC\n%s  0.00000000 BTC\n" % (first, second), "The addresses are verified\n" + no_block),
          wallet(directory, ["--verify", "listaddresses"], stdin=correct), "wrong list")
    third, _, path = wallet(directory, ["--verify", "--details", "getnewaddress"], stdin=correct)[0].split()
    check("m/84h/1h/0h/0/2", path, "wrong details")
    check((info(second, 1, verified="yes"), no_block), wallet(directory, ["addressinfo", "--verify", second], stdin=correct), "wrong info")
    check((info(second, 1), no_block), wallet(directory, ["addressinfo", second]), "wrong info without the password")

    # With a wrong password, there is no result and no new address
    commands = ["getnewaddress"], ["listaddresses"], ["addressinfo", first]
    for command in commands:
        for stdin, error in ("wrong\n", "wallet-regtest.db: wrong password"), ("\n", "wallet-regtest.db: wrong password"), ("", "there is no password in the input"):
            check("Error: %s\n" % error, wallet(directory, command + ["--verify"], code=1, stdin=stdin)[1], "wrong error of %s for %r" % (command, stdin))
    check(3, get_next_index(file), "an address was used up")
    # nobody has to type the password for something that isn't an address
    check("Error: 1: invalid address\n", wallet(directory, ["addressinfo", "--verify", "1"], code=1)[1], "wrong error for an invalid address")

    # Somebody replaces the public key, or the whole wallet. Everything looks normal without the password
    shutil.copy(file, original)
    os.remove(file)
    wallet(directory, ["create"], stdin="\n")
    foreign = wallet(directory, ["getnewaddress"])[0].strip()
    os.rename(file, attacker)
    for everything, error in (False, changed), (True, replaced):
        shutil.copy(original, file)
        replace_keys(file, attacker, everything)
        set_next_index(file, 0)
        check((foreign + "\n", ""), wallet(directory, ["getnewaddress"]), "the attack doesn't work without the password")
        for command in commands + (["addressinfo", foreign],):
            check(error, wallet(directory, command + ["--verify"], code=1, stdin=correct)[1], "%s didn't notice the attack" % command)
        check(1, get_next_index(file), "an address was used up")

        # The attacker restores the file. The wallet is right again, but not the address that it has printed before
        shutil.copy(original, file)
        check("The password is correct\n", wallet(directory, ["checkpassword"], stdin=correct)[0], "the restored file is wrong")
        check(unknown % (foreign, 103) + dont_use, wallet(directory, ["addressinfo", "--verify", foreign], code=1, stdin=correct)[1], "the address of the attacker was accepted")
        check(unknown % (foreign, 103), wallet(directory, ["addressinfo", foreign], code=1)[1], "wrong error without the password")
        check(info(first, 0, verified="yes"), wallet(directory, ["addressinfo", "--verify", first], stdin=correct)[0], "the old address is wrong")

    # nothing can be verified without a password in the wallet
    os.remove(file)
    os.rename(attacker, file)
    for command in commands:
        check(replaced, wallet(directory, command[:1] + [foreign] * (len(command) - 1) + ["--verify"], code=1, stdin="\n")[1], "%s verified a wallet without a password" % command)


def test_password(directory):
    """the password is the first line of stdin"""
    file = os.path.join(directory, "wallet-regtest.db")
    invalid = "a password can only have printable ASCII characters"
    # without a line, there is no wallet. Otherwise, a script with a mistake would create one without a password
    for stdin, error in ("", "there is no password in the input"), ("x" * 513 + "\n", "the password is too long"), \
            ("p\u00e4ssword\n", invalid), ("pass\0word\n", invalid), ("pass\tword\n", invalid), ("\x7f\n", invalid):
        check(("", "Error: %s\n" % error), wallet(directory, ["create"], code=1, stdin=stdin), "wrong error for %r" % stdin)
    check([], os.listdir(directory), "a file without a password")

    wallet(directory, ["create"], stdin="\n" + PASSWORD)
    messages = wallet(directory, ["checkpassword"], code=1, stdin="\n")[1]
    check("Error: wallet-regtest.db has no password, the key in it isn't encrypted. If you have set one, somebody has changed the file, so don't use its addresses\n", messages, "checkpassword without a password")
    os.remove(file)

    output, messages = wallet(directory, ["create"], stdin=PASSWORD + "\nsecond line\n")
    check("", output, "create has a result")
    check("Created wallet-regtest.db. Nobody can restore a lost password, so test it sometimes with the command checkpassword.\n", messages, "wrong message")
    with open(file, "rb") as f:
        if b"tprv" in f.read():
            fail("the key isn't encrypted")
    # the end of the line can be missing, or come from Windows
    for end in "\n", "", "\r\n":
        check(("The password is correct\n", ""), wallet(directory, ["checkpassword"], stdin=PASSWORD + end), "the password is wrong with the end %r" % end)
    for stdin, error in (PASSWORD + " \n", "wallet-regtest.db: wrong password"), ("\n", "wallet-regtest.db: wrong password"), ("", "there is no password in the input"):
        check("Error: %s\n" % error, wallet(directory, ["checkpassword"], code=1, stdin=stdin)[1], "wrong error for %r" % stdin)
    # everything else works without it
    wallet(directory, ["getnewaddress"])
    check(None, scanned(sync(directory, regtest_chain(5, 0))), "old blocks")
    check("0.00000000 BTC\n", wallet(directory, ["getbalance"])[0], "wrong balance")

    # somebody replaces the public key, to get the payments. It is the one of m/84h/1h/0h of another wallet
    os.rename(file, os.path.join(directory, "changed.db"))
    wallet(directory, ["create"], stdin="\n")
    replace_keys(os.path.join(directory, "changed.db"), file, False)
    messages = wallet(directory, ["--wallet", "changed.db", "checkpassword"], code=1, stdin=PASSWORD + "\n")[1]
    check("Error: somebody has changed changed.db. Don't use its addresses, they could belong to somebody else\n", messages, "the changed file was accepted")

    # as long as possible
    os.remove(file)
    wallet(directory, ["create"], stdin="x" * 512 + "\n")
    wallet(directory, ["checkpassword"], code=1, stdin="x" * 511 + "\n")
    wallet(directory, ["checkpassword"], stdin="x" * 512 + "\n")


def terminal(directory, command, dialog, code=0, kill=None):
    """Run a command in a terminal. dialog: (text to wait for, answer). Returns what somebody sees there"""
    import fcntl, pty, termios
    main, side = pty.openpty()

    def has_echo(): # macOS closes the other side when the program ends
        return bool(termios.tcgetattr(main)[3] & termios.ECHO)

    def set_terminal(): # Ctrl-C only works in the terminal of the session
        os.setsid()
        fcntl.ioctl(side, termios.TIOCSCTTY, 0)

    if not has_echo():
        fail("the test needs a terminal with echo")
    process = Popen(tool_command("bitcoin-wallet") + ["--regtest"] + command.split(), cwd=directory, stdin=side, stdout=side, stderr=side, preexec_fn=set_terminal)
    seen, position = "", 0
    end = time.time() + 120 # valgrind is slow
    while True:
        finished = process.poll() is not None
        while select.select([main], [], [], 0 if finished else 0.02)[0]:
            data = os.read(main, 1000)
            seen += data.decode()
            if not data:
                break
        if finished:
            break
        if time.time() > end:
            process.kill()
            fail("%s doesn't end in a terminal" % command, seen)
        if dialog and dialog[0][0] in seen[position:]:
            if has_echo():
                fail("the password would be visible", seen)
            position = len(seen)
            os.write(main, dialog.pop(0)[1].encode())
            if kill and not dialog:
                process.send_signal(kill)
    echo = has_echo()
    os.close(main)
    os.close(side)
    if process.returncode != code or dialog:
        fail("%s in a terminal returned %d instead of %d" % (command, process.returncode, code), seen)
    if not echo:
        fail("the terminal stays without echo", seen)
    if PASSWORD in seen:
        fail("the password is visible", seen)
    if "tprv" in seen or "tpub" in seen:
        fail("the descriptor is visible", seen)
    return seen.replace("\r\n", "\n")


def test_terminal(directory):
    """somebody types the password"""
    first, second = "Password (press return for a wallet without encryption): ", "Repeat the password: "
    file = os.path.join(directory, "wallet-regtest.db")
    # nothing is created after an error. \3 is Ctrl-C, \4 is Ctrl-D
    seen = terminal(directory, "create", [(first, PASSWORD + "\n"), (second, PASSWORD + "x\n")], 1)
    check(first + "\n" + second + "\nError: the two passwords are different\n", seen, "wrong dialog")
    check(first + "\nError: there is no password in the input\n", terminal(directory, "create", [(first, "\4")], 1), "wrong dialog after Ctrl-D")
    terminal(directory, "create", [(first, "p\u00e4ssword\n")], 1)
    terminal(directory, "create", [(first, "abc\3")], -signal.SIGINT)
    terminal(directory, "create", [(first, PASSWORD + "\n"), (second, "\3")], -signal.SIGINT)
    for number in signal.SIGTERM, signal.SIGHUP:
        terminal(directory, "create", [(first, "abc")], -number, kill=number)
    check([], os.listdir(directory), "a file after an error")

    # an empty password isn't repeated
    seen = terminal(directory, "create", [(first, "\n")])
    check(first + "\nCreated wallet-regtest.db. The key in it isn't encrypted, so don't let anybody read this file.\n", seen, "wrong dialog without a password")
    if "Password" in terminal(directory, "create", [], 1):
        fail("a question for the password, but the file exists")
    os.remove(file)

    # Ctrl-Z (\32) does nothing
    seen = terminal(directory, "create", [(first, PASSWORD[:3] + "\32" + PASSWORD[3:] + "\n"), (second, PASSWORD + "\n")])
    check(first + "\n" + second + "\nCreated wallet-regtest.db. Nobody can restore a lost password, so test it sometimes with the command checkpassword.\n", seen, "wrong dialog")
    check("Password: \nThe password is correct\n", terminal(directory, "checkpassword", [("Password: ", PASSWORD + "\n")]), "wrong dialog of checkpassword")
    check("Password: \nError: wallet-regtest.db: wrong password\n", terminal(directory, "checkpassword", [("Password: ", PASSWORD + "x\n")], 1), "wrong dialog of checkpassword")
    check(("The password is correct\n", ""), wallet(directory, ["checkpassword"], stdin=PASSWORD + "\n"), "another password in a script")
    seen = terminal(directory, "getnewaddress --verify", [("Password: ", PASSWORD + "\n")])
    address = wallet(directory, ["listaddresses"])[0].split()[0]
    check("Password: \nThe address is verified\n%s\n" % address, seen, "wrong dialog of getnewaddress")
    # import: only a private key needs a password
    descriptor = "Descriptor (it stays hidden): "
    command = "-w import.db --birthday 2024-01-31 import"
    seen = terminal(directory, command, [(descriptor, KNOWN_PUBLIC + "\n")])
    check(descriptor + "\nCreated import.db. It is watch-only: it has no private key, so nobody can spend with this file.\n", seen, "wrong dialog of import")
    if "Descriptor" in terminal(directory, command, [], 1):
        fail("a question for the descriptor, but the file exists")
    os.remove(os.path.join(directory, "import.db"))
    terminal(directory, command, [(descriptor, KNOWN_PRIVATE + "\3")], -signal.SIGINT)
    terminal(directory, command, [(descriptor, KNOWN_PRIVATE + "\n"), (first, "\3")], -signal.SIGINT)
    # no question for a password after a mistake
    check(descriptor + "\nError: the descriptor: the checksum is wrong, check for typing errors and the order\n",
          terminal(directory, command, [(descriptor, KNOWN_PRIVATE[:-1] + "q\n")], 1), "wrong dialog of import after a mistake")
    check(descriptor + "\nError: there is no descriptor in the input\n", terminal(directory, command, [(descriptor, "\4")], 1), "wrong dialog of import after Ctrl-D")
    check(False, os.path.exists(os.path.join(directory, "import.db")), "a file after an error of import")
    seen = terminal(directory, command, [(descriptor, KNOWN_PRIVATE + "\n"), (first, PASSWORD + "\n"), (second, PASSWORD + "\n")])
    check(descriptor + "\n" + first + "\n" + second + "\nCreated import.db. Nobody can restore a lost password, so test it sometimes with the command checkpassword.\n", seen, "wrong dialog of import")
    check((KNOWN_PRIVATE + "\n", SECRET_WARNING), wallet(directory, ["-w", "import.db", "getdescriptor", "--private"], stdin=PASSWORD + "\n"), "another descriptor")
    # Ctrl-C doesn't use up an address
    terminal(directory, "getnewaddress --verify", [("Password: ", "abc\3")], -signal.SIGINT)
    check(1, len(wallet(directory, ["listaddresses"])[0].splitlines()), "an address was used up")


def has_sqlite():
    """was libbtc built with it? If not, there is an error that explains it"""
    with tempfile.TemporaryDirectory() as directory:
        result = run(tool_command("bitcoin-wallet") + ["--format", "sqlite", "create"], cwd=directory, input=b"\n", stdout=PIPE, stderr=PIPE)
        if result.returncode == 0:
            return True
        error = "Error: wallet.db: this format needs SQLite, but libbtc was built without it\nBuild it with the CMake option -DWITH_SQLITE=ON\n"
        check((error, []), (result.stderr.decode(), os.listdir(directory)), "wrong error without SQLite")
        with open(os.path.join(directory, "wallet.db"), "wb") as f:
            f.write(b"SQLite format 3\0" + bytes(1000))
        check(error, wallet(directory, ["getbalance"], code=1, network=False)[1], "wrong error for a SQLite file")
        return False


def test_formats(directory):
    """the format only matters for create"""
    formats = [("default.db", [], b"logdb\r\n\x1a"), ("logdb.db", ["--format", "logdb"], b"logdb\r\n\x1a"), ("sqlite.db", ["--format", "sqlite"], b"SQLite format 3\0")]
    for name, args, start in formats[:3 if has_sqlite() else 2]:
        wallet(directory, ["-w", name] + args + ["create"], stdin=PASSWORD + "\n")
        with open(os.path.join(directory, name), "rb") as f:
            check(start, f.read(len(start)), "wrong format of %s" % name)
        wallet(directory, ["-w", name, "getnewaddress", "--verify"], stdin=PASSWORD + "\n")


def test_kill(directory):
    """the program is killed at any time. No address is printed twice, and the wallet can always be opened"""
    wallet(directory, ["create"], stdin="\n")
    start = time.time()
    addresses = [wallet(directory, ["getnewaddress"])[0]]
    duration = time.time() - start
    generator = random.Random(1)
    killed = 0
    for _ in range(60):
        process = Popen(tool_command("bitcoin-wallet") + ["--regtest", "getnewaddress"], cwd=directory, stdout=PIPE, stderr=PIPE)
        time.sleep(generator.random() * duration * 1.2)
        process.kill()
        output, messages = process.communicate()
        killed += process.returncode < 0
        check((True, b""), (process.returncode in (0, -signal.SIGKILL), messages), "wrong end")
        if output:
            addresses.append(output.decode())
    addresses.append(wallet(directory, ["getnewaddress"])[0])
    check(len(addresses), len(set(addresses)), "an address was printed twice")
    check((True, True), (killed > 0, len(addresses) > 2), "the test needs both, killed and complete programs")


def main():
    global FORMAT
    for FORMAT in sys.argv[1:] or ["logdb"] + (["sqlite"] if has_sqlite() else []):
        print("Format of the wallet: " + FORMAT)
        # the others have nothing to do with the file
        extra = [test_arguments, test_terminal, test_formats] if FORMAT == "logdb" else []
        for test in extra + [test_files, test_addresses, test_change, test_import, test_verify, test_password, test_kill, test_sync]:
            with tempfile.TemporaryDirectory() as directory:
                test(directory)


if __name__ == "__main__":
    main()
