/**********************************************************************
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Runs a WebAssembly program (WASI) with Node.js, used as CMAKE_CROSSCOMPILING_EMULATOR:

     node --no-warnings test/run_wasi.mjs program.wasm [arguments]

   The program can use the files in the current directory, and /dev for random
   numbers. A browser doesn't have /dev, see "Platforms" in doc/architecture.md. */

import { readFileSync } from "node:fs";
import { WASI } from "node:wasi";

const wasi = new WASI({
    version: "preview1",
    args: process.argv.slice(2),
    env: process.env,
    preopens: { ".": ".", "/dev": "/dev" },
});
const module = await WebAssembly.compile(readFileSync(process.argv[2]));
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
process.exitCode = wasi.start(instance);
