# Code style

[clang-format](https://clang.llvm.org/docs/ClangFormat.html) formats all C code of libbtc. You don't have to think about spaces and line breaks, and a review doesn't have to discuss them. The rules are in [.clang-format](../.clang-format), with the reason for each one. CI refuses code that isn't formatted.

A tool can't check everything. The [second part](#what-clang-format-cant-check) has the rules for names, return values and comments.

## Format the code

Install version 23 of clang-format once. Other major versions format some details differently, so the script refuses them.

```
pipx install clang-format==23.1.8
```

`brew install clang-format` also works, as long as Homebrew has version 23.

Then, before a commit:

```
contrib/format.sh            # format everything, takes less than a second
contrib/format.sh --check    # only check, this is what CI does
```

### Let git check it

This refuses a commit if a C file in it isn't formatted. It has to be enabled once per clone:

```
git config core.hooksPath contrib/hooks
```

`git commit --no-verify` skips the check. Most editors can also format a file when you save it, and find `.clang-format` on their own.

### Where it is checked

| When | What | |
|---|---|---|
| On every commit | [contrib/hooks/pre-commit](../contrib/hooks/pre-commit) | Only if you enable it |
| On every push and pull request | Job "Code style" in [ci.yml](../.github/workflows/ci.yml) | Always |

### Code that is left out

[.clang-format-ignore](../.clang-format-ignore) lists files from other projects (libsecp256k1, ctaes, segwit_addr) and generated files. They keep their own style, so that they are easy to compare with the original.

If clang-format makes a table hard to read, put `// clang-format off: <reason>` and `// clang-format on` around it. Use it only for data.

### git blame

One commit has formatted everything. GitHub skips it in its blame view, because it is listed in [.git-blame-ignore-revs](../.git-blame-ignore-revs). For your own computer:

```
git config blame.ignoreRevsFile .git-blame-ignore-revs
```

### A new version of clang-format

Change `version` in [contrib/format.sh](../contrib/format.sh), run it, and commit both together. CI takes the version from there. If many lines change, add the commit to `.git-blame-ignore-revs`.

## The style in short

```c
#include <btc/example.h>

#include <string.h>

#include <btc/memory.h>
#include <btc/utils.h>

/* the first bytes of a file */
static const uint8_t file_magic[4] = {0xA8, 0xF0, 0x11, 0xC5};

bool btc_example_find(const btc_example* example, const char* name, size_t* index_out)
{
    if (!example || !name)
        return false;

    for (size_t i = 0; i < example->len; i++) {
        if (strcmp(example->names[i], name) == 0) {
            *index_out = i;
            return true;
        }
    }
    return false;
}
```

* 4 spaces, no tabs.
* `{` is on its own line for functions, and at the end of the line for everything else. `} else {` is one line.
* The `*` belongs to the type: `char* name`.
* One statement per line, and at most one empty line.
* The includes of each block are sorted.

## What clang-format can't check

These rules are for new code. Old code doesn't follow all of them yet. Public names can only change together with other changes to the API.

### Lines

There is no hard limit, because test data and addresses need long lines. Divide code that is longer than about 120 characters at a place that makes sense. clang-format keeps your line breaks and only corrects the indentation.

A list with a comma after the last value gets one line per value. Leave this comma out if a table has several values per line.

### Includes

1. The own header, `<btc/tx.h>` in `tx.c`. This proves that it works without other headers.
2. The headers of the system.
3. The headers of libbtc.
4. Headers that aren't public, with quotes: `"crypto_common.h"`.

Put an empty line between these blocks. If the order inside a block matters, add an empty line and a comment there.

### Names

* Everything public starts with `btc_`, or with `BTC_` for constants and macros.
* `lower_case_with_underscores` for functions, variables and types, `UPPER_CASE` for constants and macros.
* A parameter that receives a result ends with `_out`, or with `_inout` if it is also read.

### Functions

* Functions that aren't in a header are `static`. Functions of the library in a public header have `LIBBTC_API`.
* A function that can fail returns `bool`: `true` for success. Use `true` and `false`, not `1` and `0`. If the caller has to know the reason, return an enum.
* If a function fails, its outputs have a safe value, for example zeros.
* Parameters that are only read through a pointer are `const`.
* Lengths and indexes are `size_t`, amounts are `int64_t`.
* If several places have to free something, use one `goto out`.
* Erase private keys and other secrets with `btc_mem_zero`, also if something fails.

### Comments

* Explain why, not what. The code already says what it does.
* `//!` in front of a function in a public header: what it does, when it fails and who frees the result.
* `/* */` or `//` for everything else, the same as in the rest of the file.

### Portable code

See [Rules for portable code](architecture.md#rules-for-portable-code).

### New files

New files start with the short license header, as in [taproot.h](../include/btc/taproot.h). Headers have an include guard, and `LIBBTC_BEGIN_DECL` and `LIBBTC_END_DECL` for C++.
