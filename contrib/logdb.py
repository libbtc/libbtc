#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Prints the content of a wallet file, without libbtc. It never prints the private key, and never changes the file.

Usage: logdb.py <file>

It is a second implementation of doc/logdb.md, so the tests use it to check the files of bitcoin-wallet. It ignores
the lock. If the wallet is just being written, the last commit can be incomplete.
"""

import hashlib, os, struct, sys, time

MAGIC = b"logdb\r\n\x1a"
VERSION = 1
MAX_FILE_SIZE = 1 << 30
HEADER_SIZE = 24 # of a commit

WALLET, SECRET, NEXT_INDEX, TX, BLOCK, UNDO = range(1, 7)
SECRET_NONE, SECRET_DESCRIPTOR = 0, 1
ENCRYPTION_NONE, ENCRYPTION_SCRYPT = 0, 1
BRANCHES = ["address", "change"]
OUTPUT_SIZE = 9 # of our outputs in TX


class DamagedFile(Exception):
    pass


def checksum(*parts):
    return hashlib.sha256(b"".join(parts)).digest()[:8]


def read_header(data, position, salt):
    """the number and the size of a commit, or None if the header isn't valid"""
    header = data[position:position + HEADER_SIZE]
    if len(header) < HEADER_SIZE or header[16:] != checksum(salt, header[:16]):
        return None
    return struct.unpack("<II", header[:8])


def split_records(content):
    """a list of (type, data)"""
    records = []
    while content:
        if len(content) < 5:
            raise DamagedFile("incomplete record")
        kind, size = struct.unpack("<BI", content[:5])
        if size > len(content) - 5:
            raise DamagedFile("incomplete record")
        records.append((kind, content[5:5 + size]))
        content = content[5 + size:]
    if not records:
        raise DamagedFile("a commit without a record")
    return records


def parse(data):
    """returns the commits, each one is a list of (type, data), and if there is an interrupted write behind them"""
    if data[:8] != MAGIC or len(data) < 32 or data[24:32] != checksum(data[:24]):
        raise DamagedFile("not a logdb file")
    if len(data) > MAX_FILE_SIZE:
        raise DamagedFile("too large")
    if struct.unpack("<I", data[8:12])[0] != VERSION:
        raise DamagedFile("another version")
    salt = data[12:24]
    commits, position = [], 32
    while position < len(data):
        header = read_header(data, position, salt)
        if not header or header[0] != len(commits) + 1:
            break
        content = data[position + HEADER_SIZE:position + HEADER_SIZE + header[1]]
        if len(content) < header[1] or data[position + 8:position + 16] != checksum(salt, data[position:position + 8], content):
            break
        commits.append(split_records(content))
        position += HEADER_SIZE + header[1]
    if not commits:
        raise DamagedFile("the first commit isn't valid")
    for later in range(position, len(data) - HEADER_SIZE + 1):
        header = read_header(data, later, salt)
        if header and header[0] > len(commits) + 1:
            raise DamagedFile("commit %d is damaged, but commit %d is there" % (len(commits) + 1, header[0]))
    return commits, position < len(data)


def read(path):
    with open(path, "rb") as f:
        return parse(f.read())


def write(path, commits):
    """a new file, only for tests. It doesn't wait for the disk"""
    salt = os.urandom(12)
    data = MAGIC + struct.pack("<I", VERSION) + salt
    data += checksum(data)
    for number, records in enumerate(commits, 1):
        content = b"".join(struct.pack("<BI", kind, len(value)) + value for kind, value in records)
        header = struct.pack("<II", number, len(content))
        header += checksum(salt, header, content)
        data += header + checksum(salt, header) + content
    with open(path, "wb") as f:
        f.write(data)


def parse_key(data):
    """the name of the branch, and the index"""
    branch, index = struct.unpack("<BI", data)
    return BRANCHES[branch], index


def describe(kind, data):
    """one line for people"""
    if kind == WALLET:
        created = struct.unpack("<Q", data[32:40])[0]
        return "WALLET      genesis block %s, created %s, %s" % (data[31::-1].hex(), format_time(created), data[40:].decode())
    if kind == SECRET and data[0] == SECRET_NONE:
        return "SECRET      none, watch-only"
    if kind == SECRET:
        encryption = "not encrypted"
        if data[1] == ENCRYPTION_SCRYPT:
            encryption = "encrypted, salt %s, N %d, r %d, p %d" % ((data[2:18].hex(),) + struct.unpack("<III", data[18:30]))
        return "SECRET      type %d, %s" % (data[0], encryption)
    if kind == NEXT_INDEX:
        return "NEXT_INDEX  %s %d" % parse_key(data)
    if kind == TX:
        height, position, timestamp, count = struct.unpack("<IIII", data[:16])
        outputs = ["%d (%s %d)" % ((n,) + parse_key(key)) for n, key in struct.iter_unpack("<I5s", data[16:16 + OUTPUT_SIZE * count])]
        return "TX          block %d, position %d, %s, our outputs: %s, %s" % (height, position, format_time(timestamp), ", ".join(outputs) or "none", data[16 + OUTPUT_SIZE * count:].hex())
    if kind == BLOCK:
        height, block_hash, timestamp = struct.unpack("<I32sI", data)
        return "BLOCK       %d, %s, %s" % (height, block_hash[::-1].hex(), format_time(timestamp))
    if kind == UNDO:
        return "UNDO        from block %d" % struct.unpack("<I", data)
    return "unknown type %d, %d bytes" % (kind, len(data))


def format_time(seconds):
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(seconds))


def main():
    if len(sys.argv) != 2 or sys.argv[1].startswith("-"):
        sys.exit(__doc__.strip())
    try:
        commits, incomplete = read(sys.argv[1])
        for number, records in enumerate(commits, 1):
            print("Commit %d" % number)
            for kind, data in records:
                print("  " + describe(kind, data))
    except (OSError, DamagedFile, struct.error, UnicodeDecodeError, IndexError) as e:
        sys.exit("Error: %s: %s" % (sys.argv[1], e))
    if incomplete:
        print("Then there is an interrupted write, which is ignored")


if __name__ == "__main__":
    main()
