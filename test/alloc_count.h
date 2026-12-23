/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Counts how often libbtc requests and frees memory, to find leaks without a
   sanitizer, and allocations where none are expected. */

#ifndef LIBBTC_ALLOC_COUNT_H
#define LIBBTC_ALLOC_COUNT_H

#include <stddef.h>

//! start counting at zero, until alloc_count_stop
void alloc_count_start(void);
void alloc_count_stop(void);

//! how often memory was requested, also by growing a buffer
size_t alloc_count_requests(void);
//! the difference between the allocated and the freed blocks. Negative if older blocks were freed
long alloc_count_in_use(void);

#endif /* LIBBTC_ALLOC_COUNT_H */
