/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#ifndef LIBBTC_BITCOINTOOL_HELP_H
#define LIBBTC_BITCOINTOOL_HELP_H

#include <stdbool.h>

bool help_has_command(const char* command);

/* all commands and common options */
void help_print_overview(void);

/* one command with its options and an example, returns false if it doesn't exist */
bool help_print_command(const char* command);

#endif // LIBBTC_BITCOINTOOL_HELP_H
