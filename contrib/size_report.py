#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Shows how much memory libbtc needs, and fails if it is more than a limit.

Usage: size_report.py <build directory> [--max-library N] [--max-ram N] [--max-program N]

"constant" is code and constant data. A microcontroller executes it from flash,
other systems load it from the file. "RAM" is static data that can change; heap
and stack are measured by bench_btc. Debug information is not counted.

Needs the "size" command of the GNU binutils or LLVM, so it works on Linux and
other systems with ELF files, but not on macOS. For a cross compiler:
SIZE=arm-none-eabi-size size_report.py ...
"""

import argparse, os, re, subprocess, sys

# object files (without extension) of the core, everything else is listed as "other"
GROUPS = [
    ("libsecp256k1, tables", r"precomputed_ecmult(_gen)?"),
    ("libsecp256k1, code", r"secp256k1"),
    ("hashes, encryption", r"sha256.*|sha512|ripemd160|hmac|pbkdf2|scrypt|chacha20poly1305"),
    ("keys and addresses", r"ecc_.*|bip32|bip39|descriptor|address|base58|segwit_addr|chainparams|message"),
    ("Taproot", r"taproot"),
    ("transactions, scripts, blocks", r"tx.*|script|serialize|block"),
    ("containers, memory, random, utils", r"cstr|vector|buffer|memory|random|utils|error|version"),
]


def sizes(path):
    """returns (name, constant, ram) for each object file in a library, or for a program"""
    out = subprocess.run([os.environ.get("SIZE", "size"), path], check=True, stdout=subprocess.PIPE,
                         universal_newlines=True).stdout.splitlines()
    if not out or out[0].split()[:3] != ["text", "data", "bss"]:
        sys.exit("ERROR: unknown output of the size command, GNU binutils or LLVM needed")
    result = []
    for line in out[1:]:
        text, data, bss, _, _, name = line.split(None, 5)
        name = os.path.basename(name.split(" (ex ")[0]).split(".")[0]
        # initialized data is needed twice: its initial values are constant
        result.append((name, int(text) + int(data), int(data) + int(bss)))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("build_dir")
    parser.add_argument("--max-library", type=int, metavar="N", help="limit for the constant part of libbtc.a in bytes")
    parser.add_argument("--max-ram", type=int, metavar="N", help="limit for the static RAM of libbtc.a in bytes")
    parser.add_argument("--max-program", type=int, metavar="N", help="limit for the constant part of size_sign in bytes")
    args = parser.parse_args()

    library = os.path.join(args.build_dir, "libbtc.a")
    program = os.path.join(args.build_dir, "size_sign")
    if not os.path.exists(library):
        sys.exit("ERROR: %s not found, a static library is needed" % library)

    objects = sizes(library)
    rows = [[title, 0, 0] for title, _ in GROUPS] + [["other", 0, 0]]
    for name, constant, ram in objects:
        index = next((i for i, (_, regex) in enumerate(GROUPS) if re.fullmatch(regex, name)), len(GROUPS))
        rows[index][1] += constant
        rows[index][2] += ram
    total = ["libbtc.a", sum(o[1] for o in objects), sum(o[2] for o in objects)]

    print("%-36s %10s %8s" % ("bytes", "constant", "RAM"))
    for title, constant, ram in rows:
        if constant or ram:
            print("%-36s %10d %8d" % (title, constant, ram))
    print("%-36s %10d %8d" % tuple(total))

    checks = [("library", total[1], args.max_library), ("RAM", total[2], args.max_ram)]
    if os.path.exists(program):
        _, constant, ram = sizes(program)[0]
        print("%-36s %10d %8d" % ("size_sign (program)", constant, ram))
        checks.append(("program", constant, args.max_program))
    elif args.max_program:
        sys.exit("ERROR: %s not found, build with -DWITH_BENCH=ON" % program)

    ok = True
    for title, value, limit in checks:
        if limit is not None and value > limit:
            print("ERROR: %s: %d bytes, the limit is %d" % (title, value, limit))
            ok = False
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
