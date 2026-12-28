/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Reads a password or a descriptor from stdin. There is no option for them, because the shell would store it in its history, and other
   users could see it in the list of processes. In a terminal, the program asks for it and hides the characters.
   Otherwise it is the next line of the input */

#ifndef LIBBTC_APP_PASSWORD_H
#define LIBBTC_APP_PASSWORD_H

#include <stdbool.h>

/* With the 0 at the end. A terminal can't take much more in one line, and a descriptor for the wallet is shorter */
#define PASSWORD_SIZE 513
#define DESCRIPTOR_SIZE PASSWORD_SIZE

/* new_password: somebody has to type it twice, except for an empty one. Not in a script.
   Errors (false) are printed to stderr, then password_out is empty. No line at all is an error too, so that a script
   with a mistake doesn't create a wallet without a password. Erase the password with btc_mem_zero after use */
bool read_password(bool new_password, char password_out[PASSWORD_SIZE]);

/* The same for a descriptor. It is hidden too, because it can have a private key. The next line stays in the input */
bool read_descriptor(char descriptor_out[DESCRIPTOR_SIZE]);

#endif /* LIBBTC_APP_PASSWORD_H */
