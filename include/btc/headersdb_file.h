/*

 The MIT License (MIT)

 Copyright (c) 2015 Jonas Schnelli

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

#ifndef __LIBBTC_HEADERSDB_FILE_H__
#define __LIBBTC_HEADERSDB_FILE_H__

#include "btc.h"
#include "headersdb.h"

LIBBTC_BEGIN_DECL

/* Keeps the headers in a file, and the last ones of them in memory.

   The file starts with a magic number and a version. After that, there is a record for each header
   (hash, height, header) in the order they were received, forks included. Only one process may use a file
   at the same time. A record that isn't complete, for example after a crash, is overwritten. */
LIBBTC_API extern const btc_headers_db_interface btc_headers_db_interface_file;

LIBBTC_END_DECL

#endif // __LIBBTC_HEADERSDB_FILE_H__
