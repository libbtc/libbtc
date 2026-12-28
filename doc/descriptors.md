# Descriptors

An output descriptor is a line of text that says exactly which addresses belong to a wallet (BIP380). Bitcoin Core and many other wallets use them. `descriptor.h` reads them, writes them, and gets the scripts and addresses. The command line tool can do that [too](tools.md#get-the-descriptor-of-an-account).

This is the descriptor of an account with P2WPKH addresses:

```
wpkh([73c5da0a/84h/0h/0h]xpub6CatWdiZi...PW6V/<0;1>/*)#qf45pmyh
```

| Part | Meaning |
|---|---|
| `wpkh(...)` | The type of the script, here P2WPKH |
| `[73c5da0a/84h/0h/0h]` | Where the key comes from: the fingerprint of the master key, and the path. A hardware wallet needs it to find its key |
| `xpub6CatWdiZi...PW6V` | The public key of the account |
| `<0;1>` | Two paths: 0 for receiving, 1 for change (BIP389) |
| `/*` | One address for each index |
| `#qf45pmyh` | The checksum |

What they are for:

* **Watch a wallet** without its private keys, for example in Bitcoin Core, or with [the wallet of libbtc](wallet.md#use-the-keys-of-another-wallet).
* **Complete a backup.** Seed words don't contain the paths and the types of the addresses, a descriptor does.
* **Wallets with several signers.** To find the coins, everybody needs all public keys, not only their own. The descriptor has them, with the number of signatures.

**Who has a descriptor sees all payments of the account.** With public keys only, nobody can spend them. But treat it like an xpub, see [HD wallets](keys-and-addresses.md#hd-wallets).

## Write the descriptor of an account

`btc_descriptor_from_master_key` creates the usual accounts, which other wallets find too: BIP44, BIP49, BIP84 and BIP86.

<!-- snippet: examples/descriptor.c account -->
```c
/* The descriptor of the first account (BIP84), without private keys. Free text_out with btc_free() */
static btc_error account_descriptor(const char* words, char** text_out)
{
    btc_hdnode master;
    btc_descriptor* descriptor = NULL;
    btc_error error = btc_hdnode_from_mnemonic(words, NULL, &master);
    if (!error)
        error = btc_descriptor_from_master_key(&master, BTC_ADDRESS_P2WPKH, 0, &btc_chainparams_main, &descriptor);
    if (!error)
        error = btc_descriptor_to_text(descriptor, text_out);
    btc_mem_zero(&master, sizeof(master));
    btc_descriptor_free(descriptor);
    return error;
}
```

`btc_descriptor_to_text` never writes a private key. If the descriptor has one, the hardened steps are calculated and the result has the xpub behind them. Only `btc_descriptor_to_private_text` writes private keys, and **whoever has that text can spend everything**.

## Get the addresses

<!-- snippet: examples/descriptor.c addresses -->
```c
/* The first addresses of each path: 0 is for receiving, 1 for change */
static btc_error print_addresses(const char* text)
{
    btc_descriptor* descriptor;
    size_t position;
    btc_error error = btc_descriptor_from_text(text, &btc_chainparams_main, &descriptor, &position);
    if (error) {
        printf("refused at character %u: %s\n", (unsigned int)position + 1, btc_error_to_str(error));
        return error;
    }
    const uint32_t count = btc_descriptor_is_range(descriptor) ? 2 : 1;
    for (size_t path = 0; path < btc_descriptor_get_path_count(descriptor); path++) {
        for (uint32_t i = 0; !error && i < count; i++) {
            char address[BTC_ADDRESS_MAX_SIZE];
            error = btc_descriptor_get_address(descriptor, path, i, address, sizeof(address));
            if (!error)
                printf("%s %u: %s\n", path == 0 ? "receiving" : "change", (unsigned int)i, address);
        }
    }
    btc_descriptor_free(descriptor);
    return error;
}
```

* **An index is only possible with `/*`, and a path only with `<0;1>`.** Everything else is an error. Otherwise, an application that counts up would get the same address again and again.
* `btc_descriptor_get_script` returns the script of the output, also for types without an address. `btc_descriptor_get_inner_scripts` returns the scripts that an output only has the hash of. They are necessary to spend from `sh` and `wsh`.
* `btc_descriptor_get_key_path` returns the path of a key, like `m/84h/0h/0h/0/5`. Without an origin, the path can only begin at the xpub, like `0/5`.
* A hardened step after an xpub is valid, but only the owner of the private key can get the addresses (`BTC_ERR_NO_KEY`).

## Several signers

<!-- snippet: examples/descriptor.c multisig -->
```c
/* Three people have a key each (BIP48), and two of them have to sign. This is the text that all three use. Before they pay
   to an address, everybody checks on their own device that their key is in it. The keys belong to public example words */
static const char* const MULTISIG = "wsh(sortedmulti(2,"
                                    "[73c5da0a/48h/0h/0h/2h]xpub6DkFAXWQ2dHxq2vatrt9qyA3bXYU4ToWQwCHbf5XB2mSTexcHZCeKS1VZYcPoBd5X8yVcbXFHJR9R8UCVpt82VX1VhR28mCyxUFL4r6KFrf/<0;1>/*,"
                                    "[b8688df1/48h/0h/0h/2h]xpub6FQya7zGhR92kacYsNnjreouvnHJMpXYsUXnW6NJJAJRCKsa26TzDy4LdnGhEurr3d6y1J8PJ7EEMKQp74XTqYvmGJNogYXSKDszYHtF8mX/<0;1>/*,"
                                    "[3f635a63/48h/0h/0h/2h]xpub6FHZCoNb3tg3o1GAJQxSwgFNF8mLRtTk2GgkF7n5rwzoxBhUEdFWa8cyZRHqytAzKZWsKz8627cQEMCCfR5GDSv6yXegqirpgDUX41Pxybr/<0;1>/*))";

static btc_error print_multisig_addresses(void)
{
    char* text;
    btc_error error = btc_descriptor_add_checksum(MULTISIG, &text);
    if (!error) {
        printf("%s\n", strrchr(text, '#')); /* only against typing errors: everybody has to compare the complete text */
        error = print_addresses(text);
    }
    btc_free(text);
    return error;
}
```

This is the output of the complete example, with an account, a wrong character, and the three signers:

<!-- snippet: examples/descriptor.txt -->
```
wpkh([73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)#qf45pmyh
receiving 0: bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
receiving 1: bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g
change 0: bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el
change 1: bc1qggnasd834t54yulsep6fta8lpjekv4zj6gv5rf
refused at character 147: the checksum is wrong, check for typing errors and the order
#phsftwhr
receiving 0: bc1qea2gkgeszr7wm66x2ejkgdxm9nhg9462sszn75zmkhazev0t02vs70kkll
receiving 1: bc1qa0sj5tjwunnxyhmkgd85548gwqv2r0tc6vjs9c3yy2j7gjea72hs9dvptd
change 0: bc1qc6p3lpt2e2wv0vukgyykx3ca8fhy6pvlfg7sgv8e3qej473jjmxs29860y
change 1: bc1qzvuv76wjgsspr2ywcddjz0rgxyxwy8sjtfx0a8jdtp5r9jjp7jzskczr28
```

Before a wallet like this receives bitcoins, **everybody has to check the descriptor on their own device**:

* **Is my key in it?** The part in `[]` is only a claim. Nobody can see if it is right without the private key, and libbtc doesn't check it. So derive your own xpub again and compare it.
* **Is every key there only once?** `multi(2,A,A,B)` is valid, and then one person has two signatures. libbtc accepts it, like Bitcoin Core.
* **Is the number of signatures right?**
* **Do all of them have the same text?** Compare the complete text, and not only the checksum. Somebody can create two descriptors with the same checksum on purpose.

libbtc can't sign for several signers completely yet, see [What is missing](../README.md#what-is-missing).

## The checksum

A descriptor without a checksum is refused (`BTC_ERR_MISSING_CHECKSUM`), because a typing error in a path leads to addresses that look right. The checksum finds every single wrong character, and up to four wrong digits in paths and hex keys (up to 507 characters). All other mistakes stay unnoticed with a probability of 1 in 2^40. **It is no protection against somebody who changes the text on purpose**, because everybody can calculate it.

If somebody has typed a descriptor, `btc_descriptor_add_checksum` adds one. **Do that only after the text was compared with its source.** For a text from a file, a server or another wallet, a missing checksum is a reason to ask, and not to add one.

Nothing in a descriptor is corrected, also no spaces and capital letters. `btc_descriptor_from_text` returns the position of the mistake. `'` and `h` mean the same, but the checksum is a different one. libbtc always writes `h`.

## What is supported

| Expression | BIP | Where |
|---|---|---|
| `pk(KEY)`, `pkh(KEY)` | 381 | alone, in `sh`, `wsh` and `tr` |
| `wpkh(KEY)` | 382 | alone, in `sh` |
| `sh(...)`, `wsh(...)` | 381, 382 | alone, `wsh` also in `sh` |
| `multi(N,KEY,...)`, `sortedmulti(N,KEY,...)` | 383 | alone (up to 3 keys), in `sh` (up to 15) and `wsh` |
| `tr(KEY)`, `tr(KEY,TREE)` | 386 | alone. The tree has scripts in `{}` |
| `multi_a(N,KEY,...)`, `sortedmulti_a(N,KEY,...)` | 387 | in `tr` |
| `addr(ADDRESS)`, `raw(HEX)` | 385 | alone |

A key is a public key as hex, a private key (WIF), an xpub or an xprv.

libbtc is made for small devices, so a descriptor from somebody else must not need much memory. Everything above these limits is `BTC_ERR_UNSUPPORTED_SCRIPT`, and never a wrong address:

| Limit | libbtc | Usual |
|---|---|---|
| Keys in the descriptor | 16 | 1 to 5 |
| Steps from the master key to a key, with the part in `[]` and `/*` | 8 | 5, and 6 for several signers |
| Values in `<0;1>` | 2 | 2 |
| Size of the script in `raw` | 520 bytes | |

Not supported are Miniscript (BIP379), `combo` (BIP384), `musig` (BIP390), `sp` (BIP392), `rawtr` and `unused`. The error is the same.

## The wallet of libbtc

Each file of [the experimental wallet](wallet.md) has one descriptor, and `bitcoin-wallet import` makes a file from one. It accepts less than `descriptor.h`: only P2WPKH, with two paths and `/*`, like the example at the top. With an xpub, the wallet is watch-only.

## Bitcoin Core

Bitcoin Core imports a descriptor as it is. It needs a wallet that has no private keys:

```
bitcoin-cli createwallet watch true
bitcoin-cli -rpcwallet=watch importdescriptors '[{"desc": "wpkh([73c5da0a/84h/0h/0h]xpub.../<0;1>/*)#qf45pmyh", "timestamp": "now", "active": true}]'
```

`timestamp` is the time of the first payment, or `0` to search all blocks. With `now`, older payments are missing. [The walkthrough](regtest-walkthrough.md#2-keys-and-addresses) shows all steps with real output.

libbtc and Bitcoin Core get the same addresses for the same text, and `test/regtest_descriptor.py` [compares both](testing.md#transactions-with-bitcoin-core). But libbtc refuses some things that Bitcoin Core accepts:

| | Bitcoin Core | libbtc |
|---|---|---|
| Private key (WIF) with an uncompressed public key | accepted where P2PKH and older scripts allow it | `BTC_ERR_INVALID_KEY`, as everywhere in libbtc |
| Larger than the limits above | accepted | `BTC_ERR_UNSUPPORTED_SCRIPT` |
| An index without `/*` | ignored | `BTC_ERR_INVALID_ARGUMENT` |
| A hardened step after an xpub, with its private key somewhere else in the text | uses that private key | `BTC_ERR_NO_KEY` |
| A hardened step in `<0h;1h>` or behind it, after a private key | writes one public text for each path | `BTC_ERR_UNSUPPORTED_SCRIPT` for the public text. The addresses work |
