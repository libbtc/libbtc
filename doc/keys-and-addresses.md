# Keys and addresses

A private key is a number. The public key is calculated from it, and the address from the public key. There is no way back. Who knows the private key can spend the bitcoins, so an application that only shows addresses shouldn't have it.

## A single key

A new key, as the text that wallets import (WIF):

<!-- snippet: examples/keys_addresses.c new_key -->
```c
/* A new key. Whoever knows its text can spend everything, so an application shouldn't print it without a reason */
static bool new_key(char* wif, size_t wif_size)
{
    btc_key key;
    bool ok = btc_privkey_gen(&key) &&
              btc_privkey_encode_wif(&key, &btc_chainparams_main, wif, &wif_size);
    btc_privkey_cleanse(&key);
    return ok;
}
```

A key can have several addresses, one of each type:

<!-- snippet: examples/keys_addresses.c addresses -->
```c
/* All addresses of one key */
static bool print_addresses(const char* wif)
{
    static const btc_address_type types[] = {BTC_ADDRESS_P2PKH, BTC_ADDRESS_P2SH_P2WPKH, BTC_ADDRESS_P2WPKH, BTC_ADDRESS_P2TR};
    btc_key key;
    btc_pubkey pubkey;
    char address[BTC_ADDRESS_MAX_SIZE];

    bool ok = btc_privkey_decode_wif(wif, &btc_chainparams_main, &key) && btc_pubkey_from_key(&key, &pubkey);
    btc_privkey_cleanse(&key); /* the public key is enough from here on */

    for (size_t i = 0; ok && i < sizeof(types) / sizeof(types[0]); i++) {
        ok = btc_address_from_pubkey(&pubkey, types[i], &btc_chainparams_main, address, sizeof(address)) == BTC_OK;
        if (ok)
            printf("%s\n", address);
    }
    return ok;
}
```

| Type | Starts with | Use it |
|---|---|---|
| `BTC_ADDRESS_P2WPKH` | `bc1q` | Usually. Almost all wallets can pay to it |
| `BTC_ADDRESS_P2TR` | `bc1p` | For Taproot, see [Taproot](taproot.md). It is the cheapest one to spend |
| `BTC_ADDRESS_P2SH_P2WPKH` | `3` | For senders that don't know SegWit |
| `BTC_ADDRESS_P2PKH` | `1` | Only for existing keys, because it is the most expensive one to spend |

* Private keys always belong to a compressed public key. WIFs of uncompressed keys are refused, and libbtc doesn't sign inputs that spend their P2PKH outputs. Such keys are mostly from the first years of Bitcoin and have other addresses. To move the coins, import the key into Bitcoin Core. Uncompressed public keys still work for verifying signatures and for P2PKH addresses.
* The address doesn't show which key it belongs to. A wallet has to remember the type and the path of each key.

## HD wallets

A wallet needs a new address for each payment. With BIP32, all keys come from a single master key, so one backup is enough. `btc_hdnode_generate` creates a new master key, and `btc_hdnode_serialize_private` returns it as a text (xprv) for the backup:

<!-- snippet: examples/hd_wallet.c master -->
```c
/* A new master key, as a text (xprv). It is the backup of the whole wallet: whoever knows it can spend everything */
static btc_error new_master(char* xprv, int xprv_size)
{
    btc_hdnode master;
    btc_error error = btc_hdnode_generate(&master);
    if (!error && !btc_hdnode_serialize_private(&master, &btc_chainparams_main, xprv, xprv_size))
        error = BTC_ERR_BUFFER_TOO_SMALL;
    btc_mem_zero(&master, sizeof(master));
    return error;
}
```

`btc_hdnode_deserialize` reads the text again. It has a checksum, which finds typing errors. For a person, [seed words](#seed-words) are the better backup.

A path leads from the master key to an address: `m/84h/0h/0h/0/5`. Wallets agree on its meaning, so that they find the same addresses:

| Part | Meaning |
|---|---|
| `84h` | The type of the address: `84h` for P2WPKH (BIP84), `86h` for P2TR (BIP86), `49h` for P2SH-P2WPKH (BIP49), `44h` for P2PKH (BIP44) |
| `0h` | The network: `0h` for bitcoins, `1h` for test networks |
| `0h` | The account |
| `0` | `0` for receiving, `1` for change |
| `5` | The number of the address |

### Addresses without the private key

An `h` means that the key is hardened: only the private key can derive it. The last two parts aren't hardened, so the public key of the account (xpub) is enough for all of its addresses. A server can create them, and nobody can steal bitcoins from it.

The wallet with the private key does this once:

<!-- snippet: examples/hd_wallet.c account -->
```c
/* The public key of an account. The path has hardened keys (h), so this needs the private master key */
static btc_error get_account(const btc_hdnode* master, const char* path, char* xpub, int xpub_size)
{
    btc_hdnode account;
    btc_error error = btc_hdnode_derive(master, path, &account);
    if (!error && !btc_hdnode_serialize_public(&account, &btc_chainparams_main, xpub, xpub_size))
        error = BTC_ERR_BUFFER_TOO_SMALL;
    btc_mem_zero(&account, sizeof(account));
    return error;
}
```

And the server does this for each address:

<!-- snippet: examples/hd_wallet.c watch_only -->
```c
/* An address of the account, without any private key: change is 0 for receiving and 1 for change */
static btc_error get_address(const char* xpub, int change, int index, btc_address_type type, char* address, size_t address_size)
{
    btc_hdnode node;
    btc_pubkey pubkey = {.compressed = true};
    char path[32];
    if (!btc_hdnode_deserialize(xpub, &btc_chainparams_main, &node))
        return BTC_ERR_INVALID_DATA;
    snprintf(path, sizeof(path), "m/%d/%d", change, index);
    btc_error error = btc_hdnode_derive(&node, path, &node);
    if (error)
        return error;
    memcpy(pubkey.pubkey, node.public_key, sizeof(node.public_key));
    return btc_address_from_pubkey(&pubkey, type, &btc_chainparams_main, address, address_size);
}
```

The result for the first addresses of both types:

<!-- snippet: examples/hd_wallet.txt -->
```
m/84h/0h/0h: xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V
  /0/0 bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
  /0/1 bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g
  /1/0 bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el
m/86h/0h/0h: xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ
  /0/0 bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr
  /0/1 bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh
  /1/0 bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7
```

* Who knows the xpub can see all payments of the account. So it isn't a secret like a private key, but it isn't for everybody either.
* **Never give away the private key of a single address if somebody has the xpub.** Both together are enough to calculate the private key of the account, and with it all others.
* An xpub doesn't contain the type of the addresses. The BIPs for P2WPKH and P2SH-P2WPKH define other first letters for that, such as `zpub`, which libbtc doesn't support. A [descriptor](descriptors.md) has the xpub, the type and the path in one line.

## Seed words

Nobody likes to write down an xprv. BIP39 turns random data into 12 or 24 English words, and the words into the master key. Most wallets use it, so the words of one wallet also work in another. `bip39.h` has the functions.

<!-- snippet: examples/seed_words.c new_words -->
```c
/* New words for a new wallet. It can receive bitcoins as soon as the user has written them down and typed them in again */
static btc_error new_words(void)
{
    char words[BTC_MNEMONIC_MAX_SIZE];
    btc_error error = btc_mnemonic_generate(12, words, sizeof(words));
    if (!error) {
        /* show the words to the user here, and let them type the words in again */
        error = check_words(words);
    }
    btc_mem_zero(words, sizeof(words));
    return error;
}
```

Words that somebody has typed may have capital letters, line breaks and additional spaces. libbtc accepts all lengths of BIP39 (12, 15, 18, 21 and 24 words), and says what is wrong:

<!-- snippet: examples/seed_words.c check -->
```c
/* Tell the user what is wrong with the words. BTC_OK doesn't mean that they are the right ones */
static btc_error check_words(const char* words)
{
    size_t unknown_word;
    btc_error error = btc_mnemonic_check(words, &unknown_word);
    if (error == BTC_ERR_UNKNOWN_WORD)
        printf("word %u is not in the list\n", (unsigned int)unknown_word);
    else if (error == BTC_ERR_WRONG_CHECKSUM)
        printf("a word is wrong, or the order\n");
    else if (error)
        printf("12, 15, 18, 21 or 24 words are necessary\n");
    else
        printf("the words are valid\n");
    return error;
}
```

`btc_hdnode_from_mnemonic` gets the master key. Everything after it works as described above:

<!-- snippet: examples/seed_words.c first_address -->
```c
/* From the words to the first address (BIP84). passphrase is NULL if the wallet has none */
static btc_error first_address(const char* words, const char* passphrase, char* address, size_t address_size)
{
    btc_hdnode node;
    btc_pubkey pubkey = {.compressed = true};
    btc_error error = btc_hdnode_from_mnemonic(words, passphrase, &node);
    if (!error)
        error = btc_hdnode_derive(&node, "m/84h/0h/0h/0/0", &node);
    if (!error) {
        memcpy(pubkey.pubkey, node.public_key, sizeof(node.public_key));
        error = btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2WPKH, &btc_chainparams_main, address, address_size);
    }
    btc_mem_zero(&node, sizeof(node));
    return error;
}
```

<!-- snippet: examples/seed_words.txt -->
```
the words are valid
the words are valid
word 12 is not in the list
a word is wrong, or the order
passphrase (none): bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
passphrase stove: bc1qzyflqw3zwpa09sxdk3mrun2zrexrh97x5tw4c8
passphrase Stove: bc1qw4hy9s73xahmglnlyc3dxpw2x0dmj6p4h7nxp6
```

* **The words are the whole wallet.** Who has them can spend everything, and nobody can replace them. Let the user write them down and type them in again. Only then, the wallet should receive bitcoins.
* **A wrong passphrase isn't an error.** The passphrase is an additional secret that isn't a part of the words. Each one leads to another valid wallet, as the example shows, and a capital letter or a space is enough for that. With a forgotten passphrase, the coins are lost, even with the right words. After the input, show an address that the user can compare.
* **The checksum doesn't find every mistake.** With 12 words, 1 of 16 wrong words isn't noticed, with 24 words 1 of 256.
* **Never use words that a person has chosen.** They have to come from `btc_mnemonic_generate`. The way from the words to the key is fast, so it doesn't protect words that can be guessed. The same is true for a short passphrase if somebody has the words.
* **The words don't contain the path**, nor the type of the addresses. Another wallet has to look at the same paths, so note them next to the words, for example `m/84h/0h/0h`. Better is the [descriptor](descriptors.md) of the account: it has the path, the type and a checksum, but no secret. For a wallet with several signers, it is a necessary part of the backup.
* **The entropy isn't the seed.** Never pass the result of `btc_mnemonic_to_entropy` to `btc_hdnode_from_seed`. It works, but no other wallet finds the coins.
* The passphrase can only have printable ASCII characters. BIP39 requires a Unicode normalization for all others, because the same letter can consist of different bytes. libbtc doesn't have it, and refuses them instead of creating a wallet that nobody else can open.
* Only the English list is supported. BIP39 strongly advises against the others.

## Check an address

`btc_address_to_script` returns the script that an output needs to pay to an address. It is also the way to check what a user has typed:

<!-- snippet: examples/keys_addresses.c check_address -->
```c
/* Check an address, for example one that a user has typed. The script is what an output needs to pay to it */
static btc_error check_address(const char* address)
{
    cstring* script = cstr_new_sz(64);
    btc_error error = btc_address_to_script(address, &btc_chainparams_main, script);
    if (!error) {
        char hex[2 * 64 + 1];
        utils_bin_to_hex((const unsigned char*)script->str, script->len, hex); /* 42 bytes at most */
        printf("%s: valid, the script is %s\n", address, hex);
    } else {
        printf("%s: %s\n", address, btc_error_to_str(error));
    }
    cstr_free(script, true);
    return error;
}
```

The result says what is wrong with an address:

* `BTC_ERR_INVALID_ADDRESS`: every address has a checksum, which finds typing errors.
* `BTC_ERR_WRONG_NETWORK`: the address is valid, but belongs to another network.

`btc_address_from_script` is the other direction. Some scripts have no address, for example `OP_RETURN` with data.

## Sign a message

With a signed message, you can prove that you have the private key of an address, without a transaction. `message.h` has the format of `signmessage` and `verifymessage` in Bitcoin Core, which many wallets also know:

<!-- snippet: examples/sign_message.c sign -->
```c
/* The owner of the key signs. The signature belongs to the P2PKH address of the key */
static btc_error sign(const char* wif, const char* message, char* address, size_t address_size, char* signature, size_t signature_size)
{
    btc_key key;
    btc_pubkey pubkey;
    btc_error error = BTC_ERR_INVALID_KEY;
    if (btc_privkey_decode_wif(wif, &btc_chainparams_main, &key) && btc_pubkey_from_key(&key, &pubkey))
        error = btc_message_sign(&key, message, strlen(message), signature, signature_size);
    btc_privkey_cleanse(&key);
    if (!error)
        error = btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2PKH, &btc_chainparams_main, address, address_size);
    return error;
}
```

The other side only needs the address, the message and the signature:

<!-- snippet: examples/sign_message.c verify -->
```c
/* Somebody else verifies it, and only needs the address. The result is a bool, true is a valid signature */
static bool verify(const char* address, const char* signature, const char* message)
{
    return btc_message_verify(address, &btc_chainparams_main, signature, message, strlen(message));
}
```

<!-- snippet: examples/sign_message.txt -->
```
address: 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH
message: Login to example.com, number 7f3a91c04be2
signature: H9UZAlB+dA3Jb3sTgIX9VnahAlHeHv9F/HrcrP17w2SxUMMqLLXAKqTtIczU84ntPVka72ZLn07xU5TnNb1YUPA=
this message: valid
another message: not valid
```

* **Only P2PKH addresses (`1...`) work**, the same as in Bitcoin Core. Every key has one, but it isn't the address where a SegWit wallet has its coins. Some wallets use the same format for SegWit addresses too, in their own way (BIP137). BIP322 is the standard for all types of addresses, but libbtc doesn't support it.
* **A signature only proves that somebody with the key has signed this text at some time.** It doesn't say who they are, or that they still have the coins. Everybody who has seen it can show it again, so the message needs a purpose, and a random number or a date from the one who verifies it.
* **Never sign a text that you don't understand**, or that somebody else has chosen without a reason. The format makes sure that it can't be a transaction, but it can be a promise.
* The network isn't a part of the signature. The same one is valid for the address of the key on the main network and on testnet.
* Only the bytes of the message count. An additional space, another line break or another encoding is another message.
* Signatures of uncompressed public keys can be verified, but not created.

## Networks

Many functions need the network, because addresses and keys look different in each of them: `btc_chainparams_main`, `btc_chainparams_test` (testnet3), or `btc_chainparams_regtest`, a private network on your own computer. testnet3 and regtest only differ in their SegWit addresses. Signet and testnet4 have no parameters of their own yet.
