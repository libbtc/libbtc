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

[.clang-format-ignore](../.clang-format-ignore) lists files from other projects (libsecp256k1, segwit_addr) and generated files. They keep their own style, so that they are easy to compare with the original.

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
* A function that can fail returns `bool`: `true` for success. Use `true` and `false`, not `1` and `0`. If the caller has to know the reason, return a `btc_error` ([error.h](../include/btc/error.h)). There, 0 means success, so don't mix the two up: `if (f())` is true for an error. Every other enum with results needs 0 for success too, like `btc_tx_sign_result`.
* If a function fails, its outputs have a safe value, for example zeros.
* Parameters that are only read through a pointer are `const`.
* Lengths and indexes are `size_t`, amounts are `int64_t`.
* Inputs come before outputs, and the size of a buffer comes directly after it.
* If the size of something is known, allocate it once in this size. Never use a size from outside for an array on the stack.
* If several places have to free something, use one `goto out`.
* Erase private keys and other secrets with `btc_mem_zero`, also if something fails.

### Comments

* Explain why, not what. The code already says what it does.
* `//!` for everything in a public header. It becomes the reference on the website, see [Documentation](#documentation).
* `/* */` or `//` for everything else, the same as in the rest of the file.

### Compiler warnings

The code has none with GCC and clang, and some CI jobs turn them into errors. Do the same before a commit:

```
cmake -S . -B build -DWITH_NET=ON -DWITH_WALLET=ON -DWITH_APPS=ON -DCMAKE_COMPILE_WARNING_AS_ERROR=ON
```

[CMakeLists.txt](../CMakeLists.txt) enables `-Wall -Wextra -Wstrict-prototypes` for everything, and `-Wmissing-prototypes -Wvla -Wformat=2` for the libraries. `CMAKE_COMPILE_WARNING_AS_ERROR` needs CMake 3.24.

### Portable code

See [Rules for portable code](architecture.md#rules-for-portable-code).

### New files

New files start with the short license header, as in [taproot.h](../include/btc/taproot.h). Headers have an include guard, and `LIBBTC_BEGIN_DECL` and `LIBBTC_END_DECL` for C++.

## Documentation

Each fact has one source in this repository, and the [website](https://libbtc.github.io/libbtc/) is made from it:

| Content | Source |
|---|---|
| What a function does | Its comment in the public header |
| How to do something | A guide in `doc/`, which GitHub also shows |
| Code in a guide | A program in [examples/](../examples), which is compiled and tested |

`contrib/docs.py` copies the code into the guides, checks everything, and builds the website in `build/docs/html`. It needs Python and [Doxygen](https://www.doxygen.nl) (`brew install doxygen`). CI uses the version that `contrib/docs.py --version` prints. A new version means a new checksum in [docs.yml](../.github/workflows/docs.yml), too.

### What to do after a change

| Change | What to do | If you forget it |
|---|---|---|
| New public function | Write a comment | CI fails |
| New public header | A comment with `@file` and `@ingroup`, the topics are in [reference.dox](reference.dox) | CI fails |
| Changed API | Adapt the examples, run `contrib/docs.py` | CI fails |
| New example | Add it to `CMakeLists.txt` and to [reference.dox](reference.dox), and create its output with `test_examples.py --update` | CI fails |
| New guide | Add it to the navigation, [layout.xml](theme/layout.xml) | CI fails |
| Changed output of `bitcointool` | Adapt [tools.md](tools.md) | `ctest` fails |
| Existing applications don't compile any more, or work differently | Add a line to [migration.md](migration.md) | Only a review finds it |
| A function works differently, but looks the same | Change its comment | Only a review finds it |

### Comments in public headers

```c
//! Parse a transaction, with or without witnesses.
//!
//! @param tx_out free it with btc_tx_free(), `NULL` after an error
//! @return BTC_ERR_INVALID_DATA: not hexadecimal, not a transaction, or there is something behind it
LIBBTC_API btc_error btc_tx_from_hex(const char* hex, btc_tx** tx_out);
```

* The first sentence is the summary for lists. Say what the function does, not how.
* `@param` only if the name and the type don't say enough: the size of a buffer, the byte order, whether `NULL` is allowed, who frees it.
* `@return` if the function can fail in a way that isn't obvious, and what is in the outputs then.
* A field or a value of an enum has its comment behind it: `//!<`.
* Rules that all functions of a header have in common belong to the text at its beginning, the one with `@file`.
* Check every statement in the code. A wrong comment is worse than none.

### Code in guides

Put a mark before and after the code in the example, here `/* [pay] */`:

```c
/* [pay] */
static btc_error pay(const btc_key* key)
/* [pay] */
```

In the guide, a comment says where the next code block comes from. `contrib/docs.py` fills it, so never change the code in the guide:

    <!-- snippet: examples/create_tx.c pay -->
    ```c
    ```

Without the name at the end, it is the complete file, for example the output of a program in `examples/create_tx.txt`.

## Merge a pull request

For maintainers, [contrib/merge_pr.py](../contrib/merge_pr.py) does the same as "Create a merge commit" on GitHub, but on your computer:

```
contrib/merge_pr.py 209
```

It shows the commits, the changed files and the result of CI, and asks before it merges and before it pushes. In between, you can build and test the result.
