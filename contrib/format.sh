#!/usr/bin/env bash
# Formats the C code with the rules in .clang-format, see doc/code-style.md.
#
#   contrib/format.sh                    format all files
#   contrib/format.sh --check            change nothing, fail if a file isn't formatted
#   contrib/format.sh [--check] FILE...  only these files
#   contrib/format.sh --version          print the version of clang-format that CI uses
#
# .clang-format-ignore has the files that are left out. Set CLANG_FORMAT to use a
# program that isn't in the PATH.
set -euo pipefail

# Another major version formats some details differently. To change it, change this
# line, run the script and commit the result together
version=23.1.8

if [ "${1:-}" = --version ]; then
    echo "$version"
    exit
fi

args=(-i)
if [ "${1:-}" = --check ]; then
    args=(--dry-run -Werror)
    shift
fi

major=${version%%.*}
tool=${CLANG_FORMAT:-}
if [ -z "$tool" ]; then
    tool=clang-format
    if command -v "clang-format-$major" >/dev/null; then
        tool=clang-format-$major
    fi
fi
found=$("$tool" --version 2>/dev/null | sed -n 's/.*version \([0-9][0-9.]*\).*/\1/p' || true)
if [ "${found%%.*}" != "$major" ]; then
    echo "clang-format $major is needed, found: ${found:-none}" >&2
    echo "Install it with: pipx install clang-format==$version" >&2
    exit 2
fi

if [ $# -eq 0 ]; then
    cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
    # also new files that aren't added yet, but not what .gitignore excludes
    while IFS= read -r file; do
        if [ -f "$file" ]; then
            set -- "$@" "$file"
        fi
    done < <(git ls-files --cached --others --exclude-standard -- '*.c' '*.h' ':!src/secp256k1')
fi

if ! "$tool" "${args[@]}" -- "$@"; then
    echo "Run contrib/format.sh to format the code" >&2
    exit 1
fi
