# Getting started

This page goes from the source code to a first program, and has the rules that all functions of libbtc have in common.

## Build and install

You need [CMake](https://cmake.org) and a C compiler, but no other library:

```
git clone https://github.com/libbtc/libbtc
cd libbtc
cmake -S . -B build
cmake --build build -j
(cd build && ctest)
sudo cmake --install build
```

The last command copies the library and its headers to `/usr/local`. [Building](building.md) has the options, for example for a small library, and explains how to compile for another system.

## The first program

This program prints the first address of an account. It only has the public key of the account, so it can't spend anything:

<!-- snippet: examples/first_program.c program -->
```c
#include <btc/address.h>
#include <btc/bip32.h>
#include <btc/chainparams.h>
#include <btc/ecc.h>
#include <btc/error.h>

#include <stdio.h>
#include <string.h>

int main(void)
{
    static const char* xpub = "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";
    btc_hdnode account, child;
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_pubkey pubkey = {.compressed = true};

    if (!btc_ecc_start()) {
        fprintf(stderr, "no random numbers\n");
        return 1;
    }
    btc_error error = BTC_ERR_INVALID_DATA;
    if (btc_hdnode_deserialize(xpub, &btc_chainparams_main, &account))
        error = btc_hdnode_derive(&account, "m/0/0", &child);
    if (!error) {
        memcpy(pubkey.pubkey, child.public_key, sizeof(child.public_key));
        error = btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2WPKH, &btc_chainparams_main, address, sizeof(address));
    }
    btc_ecc_stop();

    if (error) {
        fprintf(stderr, "%s\n", btc_error_to_str(error));
        return 1;
    }
    puts(address);
    return 0;
}
```

Compile and start it:

```
cc first_program.c $(pkg-config --cflags --libs libbtc) -o first_program
./first_program
```

<!-- snippet: examples/first_program.txt -->
```
bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
```

With CMake, libbtc can also be a part of your project. Then you don't have to install it:

```cmake
add_subdirectory(libbtc)
target_link_libraries(app PRIVATE btc)
```

## Rules for all functions

### Start and stop

Call `btc_ecc_start` once at the beginning, and **check the result**. It is false if the system has no random numbers. Without it, everything that needs a private key fails, and so does the derivation of keys. `btc_ecc_stop` frees the memory at the end.

### Errors

There are two kinds of results. The type of the function tells which one it is:

| Result | Success | Used by |
|---|---|---|
| An error code: `btc_error`, `btc_tx_sign_result` | **0** (`BTC_OK`, `BTC_SIGN_OK`), so `if (error)` is true for an error | Functions that can fail for several reasons: all functions for complete tasks, and those of `tx.h` that sign. `btc_error_to_str` and `btc_tx_sign_result_to_str` return a text |
| `bool` | **`true`**, so `if (!ok)` is true for an error | The other functions. Some return an `int` instead: 1 or 0, or a length. Their description says which |

If a function fails, its outputs have a safe value, for example zeros, `NULL` or an empty text, unless its description says something else.

### Memory

* What a function returns or writes to a parameter like `tx_out` belongs to you. Its description says how to free it, for example with `btc_tx_free`.
* Text and data without a type of their own need `btc_free`. Don't use `free`, because the memory can come from [another allocator](#memory-and-random-numbers-of-your-own).
* What you add to a transaction belongs to it: `btc_tx_free` also frees all inputs and outputs.
* A buffer has its size next to it. `BTC_ADDRESS_MAX_SIZE` is enough for every address.

### Secrets

The memory of private keys has to be erased after use, because it can end up in a crash report or in another part of the program. Use `btc_privkey_cleanse` for a `btc_key`, and `btc_mem_zero` for everything else, such as a `btc_hdnode` or a seed. A `memset` isn't enough: the compiler can leave it out if nobody reads the memory afterwards.

On Linux, link a program that uses the static library with `-Wl,-z,now`. Otherwise the dynamic linker looks up a function when it is called for the first time, and saves the registers of the CPU on the stack. They can contain a part of a secret, and nobody erases this copy. The shared library and the programs of libbtc are already linked this way.

### Amounts and hashes

* Amounts are in satoshis, 100,000,000 of them are one bitcoin.
* Hashes have the byte order of the Bitcoin protocol. The usual text of a transaction ID shows the bytes in reverse order, so convert it with `btc_txid_from_hex` and `btc_txid_to_hex`.

### Threads

Call `btc_ecc_start` in the main thread before you start other threads, and `btc_ecc_stop` after all of them have ended. In between, several threads can use the library, as long as each one has its own objects.

`btc_ecc_start`, `btc_ecc_stop`, `btc_mem_set_mapper` and `btc_rnd_set_mapper` concern the whole process. **Only the application calls them.** A library that uses libbtc leaves that to the application, and says so in its documentation.

## Memory and random numbers of your own

libbtc uses `malloc` and the random numbers of the operating system. Both can be replaced, for example on a device that has neither. This is an allocator that counts the blocks in use:

<!-- snippet: examples/custom_system.c memory -->
```c
/* Use the functions of your system instead of malloc and the others. They must not return NULL, because libbtc doesn't check
   it everywhere. A device could restart instead */
static int blocks = 0;

static void* check(void* ptr)
{
    if (!ptr) {
        fprintf(stderr, "out of memory\n");
        exit(EXIT_FAILURE); /* abort could write a core dump that contains private keys */
    }
    return ptr;
}

static void* my_malloc(size_t size)
{
    blocks++;
    return check(malloc(size ? size : 1));
}

static void* my_calloc(size_t count, size_t size)
{
    blocks++;
    return check(count && size ? calloc(count, size) : calloc(1, 1));
}

static void* my_realloc(void* ptr, size_t size)
{
    if (!ptr)
        blocks++;
    return check(realloc(ptr, size ? size : 1));
}

static void my_free(void* ptr)
{
    if (ptr)
        blocks--;
    free(ptr);
}

static const btc_mem_mapper my_memory = {my_malloc, my_calloc, my_realloc, my_free};
```

**It must not return `NULL`**, because many functions of libbtc use the memory without a check. The default one ends the program in this case.

The random numbers become private keys. If they can be guessed, all bitcoins are lost:

<!-- snippet: examples/custom_system.c random -->
```c
/* Ask the hardware here, and only return true if it has filled the complete buffer. These numbers become private keys, so
   never use something like rand() or the time. This example has no hardware, therefore it always fails */
static bool my_random_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)buf;
    (void)len;
    (void)update_seed;
    return false;
}

static void my_random_init(void) {}

static const btc_rnd_mapper my_random = {my_random_init, my_random_bytes};
```

Set both before you call anything else:

<!-- snippet: examples/custom_system.c set -->
```c
/* before all other functions, and before there is a second thread */
btc_mem_set_mapper(my_memory);
btc_rnd_set_mapper(my_random);
```

## Examples

All of them are complete programs. `cmake -S . -B build -DWITH_EXAMPLES=ON` builds them as `example_<name>`, and `ctest` compares their output with the `.txt` file next to them.

| Example | Shows |
|---|---|
| [first_program.c](../examples/first_program.c) | The program on this page |
| [keys_addresses.c](../examples/keys_addresses.c) | From a private key to all types of addresses, and from an address to a script |
| [hd_wallet.c](../examples/hd_wallet.c) | One master key for all keys, and addresses from a public key |
| [seed_words.c](../examples/seed_words.c) | Seed words as the backup of a wallet, and what is wrong with typed ones |
| [descriptor.c](../examples/descriptor.c) | The descriptor of an account, its addresses, and an address that needs 2 of 3 keys |
| [create_tx.c](../examples/create_tx.c) | Create and sign a transaction |
| [decode_tx.c](../examples/decode_tx.c) | Read a transaction |
| [sign_inputs.c](../examples/sign_inputs.c) | Sign inputs of several types without the builder |
| [taproot_scripts.c](../examples/taproot_scripts.c) | A Taproot output with two scripts, and how to spend it |
| [sign_message.c](../examples/sign_message.c) | Prove that you have the key of an address, with a signed message |
| [sign_verify.c](../examples/sign_verify.c) | ECDSA and Schnorr signatures for a hash |
| [encrypt.c](../examples/encrypt.c) | Encrypt data with a password |
| [custom_system.c](../examples/custom_system.c) | Memory and random numbers of your own |

## Where to go from here

* [Keys and addresses](keys-and-addresses.md), [Descriptors](descriptors.md), [Transactions](transactions.md) and [Taproot](taproot.md) explain the most important tasks.
* [Which functions to use](architecture.md#which-functions-to-use) explains the three levels of the API. Start with the functions for complete tasks.
* The comments in the [headers](../include/btc) describe each function. The [website](https://libbtc.github.io/libbtc/) shows the same text with a search.
