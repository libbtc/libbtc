/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The help texts of bitcointool. tooltests.py checks that they have all commands, and runs the examples. */

#define _DEFAULT_SOURCE 1 /* isatty */

#include "bitcointool_help.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    const char* name; /* NULL: the summary is the title of a group */
    const char* summary;
    const char* arguments;
    const char* details;
    const char* example;
} help_entry;

/* of the examples: everybody knows these keys. The WIF key is the number 1, the xprv is from BIP32 */
#define KEY "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
#define PUBKEY "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
#define ADDRESS "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
#define P2PKH_ADDRESS "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
#define SIGNATURE "HztqeJXlPiQHbUKh1ShJuzEnM3wtQi2VlEJs6vQgv7GCONQX8hjp+h0fx/HgmK7dqPIAkI2XNObKFIBv2d1Efsw="
#define XPRV "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
#define MNEMONIC "abandon abandon abandon abandon abandon abandon \\\n    abandon abandon abandon abandon abandon about"
#define XPUB "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ"
#define DESCRIPTOR "tr([73c5da0a/86h/0h/0h]" XPUB "/<0;1>/*)"
#define TXID "201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201"
#define TX "02000000010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f200000000000ffffffff01b882010000000000160014751e76e8199196d454941c45d1b3a323f1433bd600000000"

static const help_entry entries[] = {
    {NULL, "Keys and addresses", NULL, NULL, NULL},
    {"genkey", "Create a random private key", "",
     "Prints the key as WIF, which the other commands use, and as hex.\n",
     "bitcointool -c genkey --testnet"},
    {"pubfrompriv", "Show the public key and the addresses of a private key", "-p WIF",
     "  -p, --privkey WIF      the private key\n",
     "bitcointool -c pubfrompriv -p " KEY},
    {"addrfrompub", "Show the addresses of a public key", "-k HEX",
     "  -k, --pubkey HEX       the compressed public key (33 bytes)\n",
     "bitcointool -c addrfrompub -k " PUBKEY},

    {NULL, "HD keys (BIP32)", NULL, NULL, NULL},
    {"hdgenmaster", "Create a random master key", "",
     "Prints the extended private key. All other keys can be derived from it.\n",
     "bitcointool -c hdgenmaster --testnet"},
    {"genmnemonic", "Create random seed words (BIP39)", "[--words N]",
     "  --words N              12 or 24, default: 24\n"
     "\n"
     "Write the words down. Who has them can spend everything. hdfrommnemonic gets the\n"
     "master key from them.\n",
     "bitcointool -c genmnemonic --words 12"},
    {"hdfrommnemonic", "Get the master key of seed words (BIP39)", "--mnemonic TEXT",
     "  --mnemonic TEXT        12, 15, 18, 21 or 24 English words, in quotes\n"
     "  --passphrase TEXT      an additional secret, if the wallet has one\n"
     "\n"
     "Prints the extended private key. A wrong passphrase isn't an error: it leads to\n"
     "another, empty wallet.\n",
     "bitcointool -c hdfrommnemonic --mnemonic \"" MNEMONIC "\""},
    {"hdprintkey", "Show the keys and addresses of an extended key", "-p EXTKEY",
     "  -p, --privkey EXTKEY   the extended private or public key (xprv, xpub, ...)\n",
     "bitcointool -c hdprintkey -p " XPRV},
    {"hdderive", "Derive a child key, or a range of them", "-p EXTKEY -m PATH",
     "  -p, --privkey EXTKEY   the extended private or public key (xprv, xpub, ...)\n"
     "  -m, --keypath PATH     h marks a hardened step, which needs a private key.\n"
     "                         [FROM-TO] derives a range\n"
     "\n"
     "Usual paths, for the first address of the first account:\n"
     "  m/44h/0h/0h/0/0        P2PKH\n"
     "  m/49h/0h/0h/0/0        P2SH-P2WPKH\n"
     "  m/84h/0h/0h/0/0        P2WPKH\n"
     "  m/86h/0h/0h/0/0        P2TR (Taproot)\n"
     "The second number is 1 for test networks.\n",
     "bitcointool -c hdderive -m \"m/84h/0h/0h/0/[0-2]\" \\\n    -p " XPRV},
    {"bip32maintotest", "Convert an extended key of the main network to testnet", "-p EXTKEY",
     "  -p, --privkey EXTKEY   the extended private or public key (xprv or xpub)\n",
     "bitcointool -c bip32maintotest -p " XPRV},

    {NULL, "Output descriptors", NULL, NULL, NULL},
    {"hddescriptor", "Get the descriptor of an account", "-p MASTERKEY",
     "  -p, --privkey EXTKEY   the private master key (xprv or tprv)\n"
     "  --type TYPE            pkh (BIP44), sh-wpkh (BIP49), wpkh (BIP84, default) or\n"
     "                         tr (BIP86, Taproot)\n"
     "  --account N            default: 0, the first account\n"
     "\n"
     "Who has the descriptor sees all addresses of the account, but can't spend\n"
     "anything. Bitcoin Core can import it (importdescriptors) and watch the coins.\n",
     "bitcointool -c hddescriptor --type tr \\\n    -p " XPRV},
    {"descriptorinfo", "Check a descriptor, and show it without private keys", "--descriptor TEXT",
     "  --descriptor TEXT      in quotes. If the checksum (#...) is missing, it is\n"
     "                         shown\n"
     "\n"
     "Without a checksum, nobody can know if there is a mistake, for example in a\n"
     "path. Compare the text with its source before you add one.\n",
     "bitcointool -c descriptorinfo \\\n    --descriptor \"" DESCRIPTOR "\""},
    {"descriptoraddresses", "Show the addresses of a descriptor", "--descriptor TEXT",
     "  --descriptor TEXT      in quotes, with its checksum\n"
     "  --range FROM-TO        the indexes, default: 0-4\n"
     "\n"
     "<0;1> in the descriptor stands for two paths: 0 for receiving, 1 for change.\n",
     "bitcointool -c descriptoraddresses --range 0-2 \\\n    --descriptor \"" DESCRIPTOR "#xf07c0qd\""},

    {NULL, "Transactions", NULL, NULL, NULL},
    {"createtx", "Create an unsigned transaction", "--inputs LIST --outputs LIST",
     "  --inputs LIST          the outputs to spend: TXID:INDEX,TXID:INDEX,...\n"
     "  --outputs LIST         ADDRESS:AMOUNT,ADDRESS:AMOUNT,... in satoshis.\n"
     "                         data:HEX adds an OP_RETURN output\n"
     "\n"
     "What the outputs don't use is the fee. The tool doesn't know the amounts of the\n"
     "inputs, so it can't warn you if you forget the change.\n",
     "bitcointool -c createtx --inputs " TXID ":0 \\\n    --outputs " ADDRESS ":99000"},
    {"decodetx", "Show the ID, the inputs and the outputs of a transaction", "-x TXHEX",
     "  -x, --txhex TXHEX      the transaction, signed or unsigned\n",
     "bitcointool -c decodetx \\\n    -x " TX},
    {"sign", "Sign one input of a transaction", "-x TXHEX --prevouts LIST -p WIF",
     "  -x, --txhex TXHEX      the transaction\n"
     "  -o, --prevouts LIST    AMOUNT:ADDRESS,... or AMOUNT:SCRIPTHEX,... in satoshis,\n"
     "                         for all outputs that the transaction spends, in the\n"
     "                         order of the inputs\n"
     "  -p, --privkey WIF      the private key. Without it, only the hash is printed\n"
     "  -i, --inputindex N     the input to sign, default: 0\n"
     "  -h, --sighashtype N    default: 0 for Taproot (all inputs and outputs),\n"
     "                         otherwise 1 (SIGHASH_ALL)\n"
     "\n"
     "Instead of --prevouts, if the input isn't Taproot:\n"
     "  -s, --scripthex HEX    the script of the output that is spent\n"
     "  -a, --amount N         its amount in satoshis\n"
     "\n"
     "Signs P2PKH, P2SH-P2WPKH, P2WPKH, and P2TR without scripts. To sign more inputs,\n"
     "run it again with the signed transaction as the new --txhex.\n",
     "bitcointool -c sign --prevouts 100000:" ADDRESS " \\\n    -p " KEY " \\\n    -x " TX},
    {"comp2der", "Convert an ECDSA signature from compact to DER", "-s HEX",
     "  -s, --scripthex HEX    the signature (64 bytes)\n",
     "bitcointool -c comp2der -s \\\n    47ac8e878352d3ebbde1c94ce3a10d057c24175747116f8288e5d794d12d482f217f36a485cae903c713331d877c1f64677e3622ad4010726870540656fe9dcb"},

    {NULL, "Messages", NULL, NULL, NULL},
    {"signmessage", "Sign a text with a private key", "-p WIF --message TEXT",
     "  -p, --privkey WIF      the private key\n"
     "  --message TEXT         the text. Every character counts, also spaces\n"
     "\n"
     "Prints the signature and the address that it belongs to. Bitcoin Core can verify\n"
     "it (verifymessage). This format only exists for P2PKH addresses (1...).\n"
     "Never sign a text that you don't understand.\n",
     "bitcointool -c signmessage --message \"I agree\" \\\n    -p " KEY},
    {"verifymessage", "Check the signature of a text", "OPTIONS",
     "  --address ADDRESS      the P2PKH address (1...) of the signer\n"
     "  --signature TEXT       the signature, as signmessage prints it (Base64)\n"
     "  --message TEXT         the text, exactly as it was signed\n"
     "\n"
     "The exit code is 0 if the signature is valid, otherwise 1.\n",
     "bitcointool -c verifymessage --message \"I agree\" \\\n    --address " P2PKH_ADDRESS " \\\n    --signature " SIGNATURE},
};

#define ENTRIES (sizeof(entries) / sizeof(entries[0]))

/* bold in a terminal, but not in a file or a pipe */
static void print_title(const char* title)
{
#ifndef _WIN32
    const char* no_color = getenv("NO_COLOR"); /* see no-color.org */
    if (isatty(STDOUT_FILENO) && !(no_color && no_color[0])) {
        printf("\n\033[1m%s\033[0m\n", title);
        return;
    }
#endif
    printf("\n%s\n", title);
}

static const help_entry* find_command(const char* command)
{
    for (size_t i = 0; i < ENTRIES; i++) {
        if (entries[i].name && strcmp(entries[i].name, command) == 0)
            return &entries[i];
    }
    return NULL;
}

bool help_has_command(const char* command)
{
    return find_command(command) != NULL;
}

void help_print_overview(void)
{
    printf("Bitcoin keys, addresses and transactions on the command line. Works offline.\n");
    print_title("Usage");
    printf("  bitcointool -c COMMAND [OPTIONS]\n"
           "  bitcointool -h COMMAND           options and an example of one command\n");
    for (size_t i = 0; i < ENTRIES; i++) {
        if (entries[i].name)
            printf("  %-20s %s\n", entries[i].name, entries[i].summary);
        else
            print_title(entries[i].summary);
    }
    print_title("Options for all commands");
    printf("  -t, --testnet    use testnet instead of the main network\n"
           "  -r, --regtest    use regtest, a private test network\n"
           "  -v, --version    show the version\n"
           "  -h, --help       show this help\n");
    print_title("Examples");
    printf("  bitcointool -c genkey\n"
           "  bitcointool -c pubfrompriv -p WIF\n"
           "  bitcointool -h sign\n");
    printf("\nOther users of this computer may see private keys and seed words on the command\n"
           "line, and the shell stores them in its history. Don't do this with keys that\n"
           "matter.\n");
}

bool help_print_command(const char* command)
{
    const help_entry* entry = find_command(command);
    if (!entry)
        return false;
    printf("%s\n", entry->summary);
    print_title("Usage");
    printf("  bitcointool -c %s%s%s [--testnet | --regtest]\n", entry->name, entry->arguments[0] ? " " : "", entry->arguments);
    print_title("Details");
    printf("%s", entry->details);
    print_title("Example");
    printf("%s\n", entry->example);
    return true;
}
