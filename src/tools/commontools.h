/*

 The MIT License (MIT)

 Copyright (c) 2016 Jonas Schnelli

 Permission is hereby granted, free of charge, to any person obtaining
 a copy of this software and associated documentation files (the "Software"),
 to deal in the Software without restriction, including without limitation
 the rights to use, copy, modify, merge, publish, distribute, sublicense,
 and/or sell copies of the Software, and to permit persons to whom the
 Software is furnished to do so, subject to the following conditions:

 The above copyright notice and this permission notice shall be included
 in all copies or substantial portions of the Software.

 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
 OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 OTHER DEALINGS IN THE SOFTWARE.

*/

#ifndef LIBBTC_COMMONTOOLS_H
#define LIBBTC_COMMONTOOLS_H

#include <btc/btc.h>
#include <btc/chainparams.h>

/* Helpers of bitcointool, also used by the unit tests. They work with strings
   and print to stdout, so they are not part of the library. */

/* generate the addresses of a given (compressed) hex pubkey, the buffers need BTC_ADDRESS_MAX_SIZE (100) bytes
   p2tr_address is Taproot without scripts (BIP86) */
btc_bool addresses_from_pubkey(const btc_chainparams* chain, const char* pubkey_hex, char* p2pkh_address, char* p2sh_p2wpkh_address, char* p2wpkh_address, char* p2tr_address);

/* generate the hex publickey from a given WIF private key */
btc_bool pubkey_from_privatekey(const btc_chainparams* chain, const char* privkey_wif, char* pubkey_hex, size_t* sizeout);

/* generate a new private key (WIF and hex, privkey_hex needs 65 bytes or can be NULL) */
btc_bool gen_privatekey(const btc_chainparams* chain, char* privkey_wif, size_t strsize_wif, char* privkey_hex);

btc_bool hd_gen_master(const btc_chainparams* chain, char* masterkeyhex, size_t strsize);
btc_bool hd_print_node(const btc_chainparams* chain, const char* nodeser);
btc_bool hd_derive(const btc_chainparams* chain, const char* masterkey, const char* keypath, char* extkeyout, size_t extkeyout_size);

#endif // LIBBTC_COMMONTOOLS_H
