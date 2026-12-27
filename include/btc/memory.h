/*

 The MIT License (MIT)

 Copyright (c) 2017 Jonas Schnelli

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
//! The memory that libbtc uses: from the system, or from functions of your own.
//!
//! **Everything that libbtc allocates has to be freed with btc_free()** or with the function for its type, not with `free`.
//!
//! The default functions never return `NULL`: they print an error and exit the process if there isn't enough memory. Those
//! of a mapper **must not return `NULL`** either, because many functions of libbtc use the memory without a check. They can
//! end the program in their own way, for example with a reset of the device.

#ifndef __LIBBTC_MEMORY_H__
#define __LIBBTC_MEMORY_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

//! The functions that replace those of the system. All four are necessary, and work like the ones of C.
typedef struct btc_mem_mapper_ {
    void* (*btc_malloc)(size_t size);               //!< like `malloc`
    void* (*btc_calloc)(size_t count, size_t size); //!< like `calloc`, the memory has to be zeroed
    void* (*btc_realloc)(void* ptr, size_t size);   //!< like `realloc`, ptr can be `NULL`
    void (*btc_free)(void* ptr);                    //!< like `free`, ptr can be `NULL`
} btc_mem_mapper;

//! Use other functions for memory.
//!
//! It is not thread-safe. Call it before anything else, because memory has to be freed by the mapper that allocated it.
//!
//! It concerns all users of libbtc in the process. So only the application should call it, and never another library.
LIBBTC_API void btc_mem_set_mapper(const btc_mem_mapper mapper);
//! Use the functions of the system again.
LIBBTC_API void btc_mem_set_mapper_default(void);

//! Allocate memory, like `malloc`.
LIBBTC_API void* btc_malloc(size_t size);
//! Allocate memory that contains only zeros, like `calloc`.
LIBBTC_API void* btc_calloc(size_t count, size_t size);
//! Change the size of allocated memory, like `realloc`. The old memory isn't erased, if the content moves.
LIBBTC_API void* btc_realloc(void* ptr, size_t size);
//! Free memory. `NULL` is allowed.
LIBBTC_API void btc_free(void* ptr);

//! Erase memory. Use it for secrets instead of `memset`, because the compiler can't leave it out.
//!
//! @return dst
LIBBTC_API volatile void* btc_mem_zero(volatile void* dst, size_t len);

LIBBTC_END_DECL

#endif // __LIBBTC_MEMORY_H__
