/*

 The MIT License (MIT)

 Copyright (c) 2015 Douglas J. Bakkum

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

//! @file
//! @ingroup primitives
//! Random numbers from the operating system, or from a function of your own.

#ifndef __LIBBTC_RANDOM_H__
#define __LIBBTC_RANDOM_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

//! The functions that replace those of the operating system, for example on an embedded device. Both are necessary.
typedef struct btc_rnd_mapper_ {
    void (*btc_random_init)(void); //!< called by btc_ecc_start(). It can do nothing
    //! Fills buf with len random bytes. **Only return true if all of them are random and secret**, they become private keys
    bool (*btc_random_bytes)(uint8_t* buf, uint32_t len, const uint8_t update_seed);
} btc_rnd_mapper;

//! Use other functions for random numbers.
//!
//! It is not thread-safe. Call it before anything else.
//!
//! It concerns all users of libbtc in the process. So only the application should call it, and never another library.
LIBBTC_API void btc_rnd_set_mapper(const btc_rnd_mapper mapper);
//! Use the operating system again.
LIBBTC_API void btc_rnd_set_mapper_default(void);

//! Call btc_random_init of the mapper. btc_ecc_start() already does this, and the default one does nothing.
LIBBTC_API void btc_random_init(void);
//! Fill a buffer with random bytes.
//!
//! @param update_seed a hint for the function of a mapper: not 0 for a new master key. The default one ignores it
//! @return **always check it**: after false, buf doesn't contain random data
LIBBTC_API bool btc_random_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed);

LIBBTC_END_DECL

#endif // __LIBBTC_RANDOM_H__
