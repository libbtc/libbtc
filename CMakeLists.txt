CMAKE_MINIMUM_REQUIRED(VERSION 3.13) # 3.13: concise relative source paths
IF(POLICY CMP0156)
    CMAKE_POLICY(SET CMP0156 NEW) # don't list a library twice if the linker doesn't need it
ENDIF()

SET(CMAKE_C_STANDARD 99)
SET(CMAKE_C_STANDARD_REQUIRED TRUE)
SET(CMAKE_C_EXTENSIONS OFF) # -std=c99 instead of -std=gnu99
SET(CMAKE_C_VISIBILITY_PRESET hidden) # a shared library only exports what is marked with LIBBTC_API

# the version is only defined once, in btc.h
FILE(STRINGS include/btc/btc.h VERSION_LINES REGEX "^#define BTC_VERSION_(MAJOR|MINOR|PATCH) [0-9]+$")
STRING(REGEX REPLACE "[^0-9;]" "" VERSION_LINES "${VERSION_LINES}")
STRING(REPLACE ";" "." LIBBTC_VERSION "${VERSION_LINES}")
PROJECT(libbtc VERSION ${LIBBTC_VERSION})
SET_PROPERTY(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS include/btc/btc.h)

# All libraries and programs are placed directly in the build directory, also those of
# the subdirectories. The scripts for the tests expect this.
FOREACH(OUTPUT ARCHIVE LIBRARY RUNTIME)
    IF(NOT DEFINED CMAKE_${OUTPUT}_OUTPUT_DIRECTORY)
        SET(CMAKE_${OUTPUT}_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR})
    ENDIF()
ENDFOREACH()

INCLUDE(CTest)
SET(USE_TESTS ${CMAKE_TESTING_ENABLED})
OPTION(WITH_TOOLS "build the command line tools" ON)
# experimental, see doc/architecture.md
OPTION(WITH_NET "build libbtc_net, the P2P and SPV client (experimental, needs libevent)" OFF)
OPTION(WITH_WALLET "build libbtc_wallet (experimental, not for real funds)" OFF)
OPTION(WITH_SQLITE "libbtc_wallet can also use SQLite files (needs SQLite)" OFF)
OPTION(WITH_APPS "build bitcoin-wallet (experimental, needs WITH_NET and WITH_WALLET)" OFF)
OPTION(WITH_EXAMPLES "build the programs in examples/" OFF)
OPTION(WITH_BENCH "build bench_btc, which measures speed and memory" OFF)
OPTION(WITH_FUZZ "build the fuzz targets, see doc/fuzzing.md" OFF)
SET(LIB_FUZZING_ENGINE "" CACHE STRING "library or flag of a fuzzing engine, empty: libFuzzer of clang if available")
OPTION(WITH_SHA256_HW "use the SHA256 instructions of the CPU if available" ON)
SET(RANDOM_DEVICE "" CACHE STRING "device to read random data from, empty: ask the operating system")

# A profile selects the defaults of three settings. Each of them can still be set
# on its own. doc/benchmarks.md has the measurements behind these values.
SET(LIBBTC_PROFILE fast CACHE STRING "fast: large tables, optimized for speed; small: optimized for size")
SET_PROPERTY(CACHE LIBBTC_PROFILE PROPERTY STRINGS fast small)
IF(LIBBTC_PROFILE STREQUAL "fast")
    SET(PROFILE_BUILD_TYPE RelWithDebInfo)
    SET(PROFILE_ECMULT_WINDOW_SIZE 15)
    SET(PROFILE_ECMULT_GEN_KB 86)
ELSEIF(LIBBTC_PROFILE STREQUAL "small")
    SET(PROFILE_BUILD_TYPE MinSizeRel)
    SET(PROFILE_ECMULT_WINDOW_SIZE 4)
    SET(PROFILE_ECMULT_GEN_KB 2)
ELSE()
    MESSAGE(FATAL_ERROR "LIBBTC_PROFILE must be fast or small, not \"${LIBBTC_PROFILE}\"")
ENDIF()

IF(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    # not stored in the cache, otherwise it would not follow a change of the profile
    SET(CMAKE_BUILD_TYPE ${PROFILE_BUILD_TYPE})
ENDIF()

# The two precomputed tables of libsecp256k1. Empty: use the value of the profile.
SET(ECMULT_WINDOW_SIZE "" CACHE STRING "table for verification: 2 (128 bytes) to 15 (1 MiB), doubles with each step")
SET(ECMULT_GEN_KB "" CACHE STRING "table for signing in KiB: 2, 22 or 86")
FOREACH(TABLE ECMULT_WINDOW_SIZE ECMULT_GEN_KB)
    IF("${${TABLE}}" STREQUAL "")
        SET(${TABLE} ${PROFILE_${TABLE}}) # hides the cache entry
    ENDIF()
ENDFOREACH()
IF(NOT ECMULT_WINDOW_SIZE MATCHES "^([2-9]|1[0-5])$")
    MESSAGE(FATAL_ERROR "ECMULT_WINDOW_SIZE must be between 2 and 15")
ENDIF()
IF(ECMULT_GEN_KB EQUAL 86)
    SET(ECMULT_GEN_DEFINITIONS COMB_BLOCKS=43 COMB_TEETH=6)
ELSEIF(ECMULT_GEN_KB EQUAL 22)
    SET(ECMULT_GEN_DEFINITIONS COMB_BLOCKS=11 COMB_TEETH=6)
ELSEIF(ECMULT_GEN_KB EQUAL 2)
    SET(ECMULT_GEN_DEFINITIONS COMB_BLOCKS=2 COMB_TEETH=5)
ELSE()
    MESSAGE(FATAL_ERROR "ECMULT_GEN_KB must be 2, 22 or 86")
ENDIF()

MESSAGE(STATUS "")
MESSAGE(STATUS "Options used to compile and link:")
MESSAGE(STATUS "  LIBBTC_PROFILE     = ${LIBBTC_PROFILE}")
MESSAGE(STATUS "  CMAKE_BUILD_TYPE   = ${CMAKE_BUILD_TYPE}")
MESSAGE(STATUS "  ECMULT_WINDOW_SIZE = ${ECMULT_WINDOW_SIZE}")
MESSAGE(STATUS "  ECMULT_GEN_KB      = ${ECMULT_GEN_KB}")
MESSAGE(STATUS "  WITH_SHA256_HW     = ${WITH_SHA256_HW}")
MESSAGE(STATUS "  RANDOM_DEVICE      = ${RANDOM_DEVICE}")
MESSAGE(STATUS "  WITH_NET           = ${WITH_NET}")
MESSAGE(STATUS "  WITH_WALLET        = ${WITH_WALLET}")
MESSAGE(STATUS "  WITH_SQLITE        = ${WITH_SQLITE}")
MESSAGE(STATUS "  WITH_APPS          = ${WITH_APPS}")
MESSAGE(STATUS "  WITH_TOOLS         = ${WITH_TOOLS}")
MESSAGE(STATUS "  WITH_EXAMPLES      = ${WITH_EXAMPLES}")
MESSAGE(STATUS "  WITH_BENCH         = ${WITH_BENCH}")
MESSAGE(STATUS "  WITH_FUZZ          = ${WITH_FUZZ}")
MESSAGE(STATUS "  BUILD_TESTING      = ${BUILD_TESTING}")
MESSAGE(STATUS "")

INCLUDE(CheckCSourceCompiles)
INCLUDE(CheckCCompilerFlag)
INCLUDE(CheckIncludeFile)

# warnings, some CI jobs turn them into errors with CMAKE_COMPILE_WARNING_AS_ERROR
FOREACH(WARNING_FLAG -Wall -Wextra -Wstrict-prototypes)
    STRING(MAKE_C_IDENTIFIER "HAVE_CFLAG${WARNING_FLAG}" WARNING_FLAG_VAR)
    CHECK_C_COMPILER_FLAG(${WARNING_FLAG} ${WARNING_FLAG_VAR})
    IF(${WARNING_FLAG_VAR})
        ADD_COMPILE_OPTIONS(${WARNING_FLAG})
    ENDIF()
ENDFOREACH()
# only for the libraries, the tests can do these things
SET(LIBRARY_WARNINGS "")
FOREACH(WARNING_FLAG -Wmissing-prototypes -Wvla -Wformat=2)
    STRING(MAKE_C_IDENTIFIER "HAVE_CFLAG${WARNING_FLAG}" WARNING_FLAG_VAR)
    CHECK_C_COMPILER_FLAG(${WARNING_FLAG} ${WARNING_FLAG_VAR})
    IF(${WARNING_FLAG_VAR})
        LIST(APPEND LIBRARY_WARNINGS ${WARNING_FLAG})
    ENDIF()
ENDFOREACH()

# hardening
IF(UNIX AND NOT APPLE)
    # a large variable can't jump over the end of the stack
    SET(STACK_CLASH_FLAG -fstack-clash-protection)
ENDIF()
SET(CMAKE_REQUIRED_FLAGS "-Wformat") # required by format-security (GCC)
FOREACH(HARDENING_FLAG
    -fstack-protector-strong
    ${STACK_CLASH_FLAG}
    -Werror=implicit-function-declaration
    -Wformat
    -Werror=format-security)
    STRING(MAKE_C_IDENTIFIER "HAVE_CFLAG${HARDENING_FLAG}" HARDENING_FLAG_VAR)
    CHECK_C_COMPILER_FLAG(${HARDENING_FLAG} ${HARDENING_FLAG_VAR})
    IF(${HARDENING_FLAG_VAR})
        ADD_COMPILE_OPTIONS(${HARDENING_FLAG})
    ENDIF()
ENDFOREACH()
UNSET(CMAKE_REQUIRED_FLAGS)
OPTION(WITH_FORTIFY "use _FORTIFY_SOURCE in optimized builds" ON)
IF(WITH_FORTIFY AND NOT WIN32 AND NOT CMAKE_C_FLAGS MATCHES "fsanitize|_FORTIFY_SOURCE")
    # needs an optimized build, undefine the default of the compiler/distribution first
    ADD_COMPILE_OPTIONS(
        "$<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>,$<CONFIG:MinSizeRel>>:-U_FORTIFY_SOURCE>"
        "$<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>,$<CONFIG:MinSizeRel>>:-D_FORTIFY_SOURCE=2>")
ENDIF()
SET(CMAKE_POSITION_INDEPENDENT_CODE ON)
IF(UNIX AND NOT APPLE)
    ADD_LINK_OPTIONS(-Wl,-z,relro -Wl,-z,now)
ENDIF()

# One section for each function and constant, so that the linker can leave out
# what a program doesn't use (Mach-O does this without a compiler flag)
IF(APPLE)
    ADD_LINK_OPTIONS(-Wl,-dead_strip)
ELSEIF(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    ADD_COMPILE_OPTIONS(-ffunction-sections -fdata-sections)
    ADD_LINK_OPTIONS(-Wl,--gc-sections)
ENDIF()

# An engine for coverage-guided fuzzing. All of the code has to be compiled with
# instrumentation. Without an engine, the targets only run given inputs.
IF(WITH_FUZZ)
    CHECK_C_COMPILER_FLAG(-fsanitize=fuzzer-no-link HAVE_FUZZER_INSTRUMENTATION)
    IF(NOT LIB_FUZZING_ENGINE AND HAVE_FUZZER_INSTRUMENTATION)
        SET(CMAKE_REQUIRED_FLAGS "-fsanitize=fuzzer") # compiler and linker
        CHECK_C_SOURCE_COMPILES("
            #include <stddef.h>
            #include <stdint.h>
            int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) { (void)data; (void)size; return 0; }
            " HAVE_LIBFUZZER)
        UNSET(CMAKE_REQUIRED_FLAGS)
        IF(HAVE_LIBFUZZER)
            SET(LIB_FUZZING_ENGINE -fsanitize=fuzzer) # hides the cache entry
        ENDIF()
    ENDIF()
    IF(LIB_FUZZING_ENGINE AND HAVE_FUZZER_INSTRUMENTATION)
        ADD_COMPILE_OPTIONS(-fsanitize=fuzzer-no-link)
    ENDIF()
    IF(LIB_FUZZING_ENGINE)
        MESSAGE(STATUS "Fuzzing engine: ${LIB_FUZZING_ENGINE}")
    ELSE()
        MESSAGE(STATUS "Fuzzing engine: none, only for replaying inputs")
    ENDIF()
ENDIF()

CHECK_C_SOURCE_COMPILES("int main(void) { return __builtin_expect(0, 0); }" HAVE_BUILTIN_EXPECT)

IF(HAVE_BUILTIN_EXPECT)
    ADD_DEFINITIONS(-DHAVE_BUILTIN_EXPECT=1)
ENDIF()
IF(USE_TESTS)
    ADD_DEFINITIONS(-DUSE_TESTS=1)
ENDIF()

INCLUDE(GNUInstallDirs)
INSTALL(FILES COPYING THIRD_PARTY_NOTICES DESTINATION ${CMAKE_INSTALL_DOCDIR})

# Defines one of the libraries: btc (core), btc_net and btc_wallet. The last two
# build on the core, never the other way round, and don't know each other.
#   DESCRIPTION, REQUIRES, LIBS_PRIVATE: for the pkg-config file
#   HEADERS: public headers (installed), SOURCES: source files
# The paths are relative to the directory of the caller, also in the functions below.
FUNCTION(LIBBTC_ADD_LIBRARY NAME)
    CMAKE_PARSE_ARGUMENTS(ARG "" "DESCRIPTION;REQUIRES;LIBS_PRIVATE" "HEADERS;SOURCES" ${ARGN})
    ADD_LIBRARY(${NAME} ${ARG_SOURCES})
    TARGET_COMPILE_DEFINITIONS(${NAME} PRIVATE LIBBTC_BUILD)
    # before 1.0, each minor version can break the ABI, so it is part of the name
    SET_TARGET_PROPERTIES(${NAME} PROPERTIES
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR})
    SET(PC_CFLAGS "")
    IF(BUILD_SHARED_LIBS)
        TARGET_COMPILE_DEFINITIONS(${NAME} PUBLIC LIBBTC_SHARED) # for Windows, see LIBBTC_API
        SET(PC_CFLAGS " -DLIBBTC_SHARED")
    ENDIF()
    TARGET_COMPILE_OPTIONS(${NAME} PRIVATE ${LIBRARY_WARNINGS})
    TARGET_INCLUDE_DIRECTORIES(${NAME} PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
    INSTALL(TARGETS ${NAME}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    INSTALL(FILES ${ARG_HEADERS} DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/btc)

    SET(prefix ${CMAKE_INSTALL_PREFIX})
    SET(exec_prefix "\${prefix}")
    SET(libdir "\${exec_prefix}/${CMAKE_INSTALL_LIBDIR}")
    SET(includedir "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}")
    CONFIGURE_FILE(${PROJECT_SOURCE_DIR}/libbtc.pc.in ${PROJECT_BINARY_DIR}/lib${NAME}.pc @ONLY)
    INSTALL(FILES ${PROJECT_BINARY_DIR}/lib${NAME}.pc
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
ENDFUNCTION()

# LIBBTC_ADD_TOOL(<name> <library> <source files>): a command line program
FUNCTION(LIBBTC_ADD_TOOL NAME LIBRARY)
    ADD_EXECUTABLE(${NAME} ${ARGN})
    TARGET_LINK_LIBRARIES(${NAME} PRIVATE ${LIBRARY})
    INSTALL(TARGETS ${NAME} RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
ENDFUNCTION()

# LIBBTC_ADD_TOOL_TESTS(<name> <script>): starts the tools, only if Python is available
FUNCTION(LIBBTC_ADD_TOOL_TESTS NAME SCRIPT)
    FIND_PACKAGE(Python3 COMPONENTS Interpreter)
    IF(Python3_Interpreter_FOUND)
        ADD_TEST(NAME ${NAME}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/${SCRIPT}
            WORKING_DIRECTORY ${PROJECT_BINARY_DIR})
    ENDIF()
ENDFUNCTION()

# LIBBTC_ADD_UNIT_TESTS(<program> <library> <source files>): registered as <library>_tests
FUNCTION(LIBBTC_ADD_UNIT_TESTS NAME LIBRARY)
    ADD_EXECUTABLE(${NAME} ${ARGN})
    # utest.h, for the tests of the other libraries
    TARGET_INCLUDE_DIRECTORIES(${NAME} PRIVATE ${PROJECT_SOURCE_DIR}/test)
    # the tests check results with assert(), so never let NDEBUG compile them out
    TARGET_COMPILE_OPTIONS(${NAME} PRIVATE $<IF:$<C_COMPILER_ID:MSVC>,/UNDEBUG,-UNDEBUG>)
    TARGET_LINK_LIBRARIES(${NAME} PRIVATE ${LIBRARY})
    ADD_TEST(NAME ${LIBRARY}_tests COMMAND ${NAME})
ENDFUNCTION()

# LIBBTC_ADD_FUZZ_TARGET(<name> <library>): fuzz/fuzz_<name>.c, with the inputs in fuzz/corpus/<name>
FUNCTION(LIBBTC_ADD_FUZZ_TARGET NAME LIBRARY)
    ADD_EXECUTABLE(fuzz_${NAME} fuzz/fuzz_${NAME}.c)
    TARGET_INCLUDE_DIRECTORIES(fuzz_${NAME} PRIVATE ${PROJECT_SOURCE_DIR}/fuzz) # fuzz.h
    # libFuzzer looks for LLVMFuzzerInitialize by its name on macOS
    SET_TARGET_PROPERTIES(fuzz_${NAME} PROPERTIES C_VISIBILITY_PRESET default)
    IF(LIB_FUZZING_ENGINE)
        TARGET_LINK_LIBRARIES(fuzz_${NAME} PRIVATE ${LIB_FUZZING_ENGINE})
    ELSE()
        TARGET_SOURCES(fuzz_${NAME} PRIVATE ${PROJECT_SOURCE_DIR}/fuzz/standalone.c)
    ENDIF()
    TARGET_LINK_LIBRARIES(fuzz_${NAME} PRIVATE ${LIBRARY})
    IF(USE_TESTS)
        # regression test: only the inputs that are part of the repository
        ADD_TEST(NAME fuzz_${NAME}
            COMMAND fuzz_${NAME} -runs=0 ${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus/${NAME})
    ENDIF()
ENDFUNCTION()

# ---- btc: the core, no dependencies ----

# secp256k1 is one compilation unit plus the precomputed tables; the other .c
# files in its src/ directory are tests, benchmarks and generators with their
# own main().
SET(SECP256K1
    src/secp256k1/src/secp256k1.c
    src/secp256k1/src/precomputed_ecmult.c
    src/secp256k1/src/precomputed_ecmult_gen.c)
# like its own build does
SET_SOURCE_FILES_PROPERTIES(${SECP256K1} PROPERTIES COMPILE_OPTIONS -Wno-unused-function)

IF(WIN32)
    SET(BTC_PC_LIBS "-lbcrypt") # random numbers
ENDIF()

LIBBTC_ADD_LIBRARY(btc
    DESCRIPTION "Bitcoin keys, addresses, scripts, transactions and signing"
    LIBS_PRIVATE "${BTC_PC_LIBS}"
    HEADERS
        include/btc/address.h
        include/btc/base58.h
        include/btc/bip32.h
        include/btc/bip39.h
        include/btc/block.h
        include/btc/blockchain.h
        include/btc/btc.h
        include/btc/buffer.h
        include/btc/chacha20poly1305.h
        include/btc/chainparams.h
        include/btc/cstr.h
        include/btc/descriptor.h
        include/btc/ecc_key.h
        include/btc/ecc.h
        include/btc/error.h
        include/btc/hash.h
        include/btc/hmac.h
        include/btc/memory.h
        include/btc/message.h
        include/btc/pbkdf2.h
        include/btc/random.h
        include/btc/ripemd160.h
        include/btc/script.h
        include/btc/scrypt.h
        include/btc/segwit_addr.h
        include/btc/serialize.h
        include/btc/sha2.h
        include/btc/taproot.h
        include/btc/tx.h
        include/btc/txbuilder.h
        include/btc/utils.h
        include/btc/vector.h
    SOURCES
        src/address.c
        src/base58.c
        src/bip32.c
        src/bip39.c
        src/block.c
        src/buffer.c
        src/chacha20poly1305.c
        src/chainparams.c
        src/cstr.c
        src/descriptor.c
        src/ecc_key.c
        src/ecc_libsecp256k1.c
        src/error.c
        src/hmac.c
        src/memory.c
        src/message.c
        src/pbkdf2.c
        src/random.c
        src/ripemd160.c
        src/script.c
        src/scrypt.c
        src/segwit_addr.c
        src/serialize.c
        src/sha256.c
        src/sha512.c
        src/taproot.c
        src/tx.c
        src/tx_sighash.c
        src/tx_sign.c
        src/txbuilder.c
        src/utils.c
        src/vector.c
        src/version.c
        ${SECP256K1}
)
TARGET_INCLUDE_DIRECTORIES(btc PRIVATE src/secp256k1)
# EXTRAKEYS and SCHNORRSIG are for Taproot (BIP340, BIP341).
# SECP256K1_STATIC avoids dllimport on Windows, SECP256K1_NO_API_VISIBILITY_ATTRIBUTES
# that a shared libbtc exports the functions of libsecp256k1.
SET(SECP256K1_DEFINITIONS
    ENABLE_MODULE_RECOVERY=1
    ENABLE_MODULE_EXTRAKEYS=1
    ENABLE_MODULE_SCHNORRSIG=1
    ECMULT_WINDOW_SIZE=${ECMULT_WINDOW_SIZE}
    ${ECMULT_GEN_DEFINITIONS}
    SECP256K1_NO_API_VISIBILITY_ATTRIBUTES
    SECP256K1_STATIC)
TARGET_COMPILE_DEFINITIONS(btc PRIVATE ${SECP256K1_DEFINITIONS})

# Where random.c gets random numbers from. Without any of the functions, it reads /dev/urandom.
IF(WIN32)
    TARGET_LINK_LIBRARIES(btc PRIVATE bcrypt)
ELSEIF(RANDOM_DEVICE)
    TARGET_COMPILE_DEFINITIONS(btc PRIVATE RANDOM_DEVICE="${RANDOM_DEVICE}")
ELSE()
    CHECK_C_SOURCE_COMPILES("
        #define _DEFAULT_SOURCE 1
        #include <sys/random.h>
        int main(void) { char c; return getrandom(&c, 1, 0) != 1; }
        " HAVE_GETRANDOM)
    # it is in one of the two headers, or in both
    CHECK_INCLUDE_FILE(sys/random.h HAVE_SYS_RANDOM_H)
    IF(HAVE_SYS_RANDOM_H)
        SET(CMAKE_REQUIRED_DEFINITIONS -DHAVE_SYS_RANDOM_H)
    ENDIF()
    CHECK_C_SOURCE_COMPILES("
        #define _DEFAULT_SOURCE 1
        #include <unistd.h>
        #ifdef HAVE_SYS_RANDOM_H
        #include <sys/random.h>
        #endif
        int main(void) { char c; return getentropy(&c, 1); }
        " HAVE_GETENTROPY)
    UNSET(CMAKE_REQUIRED_DEFINITIONS)
    FOREACH(DEFINITION HAVE_GETRANDOM HAVE_GETENTROPY HAVE_SYS_RANDOM_H)
        IF(${DEFINITION})
            TARGET_COMPILE_DEFINITIONS(btc PRIVATE ${DEFINITION}=1)
        ENDIF()
    ENDFOREACH()
ENDIF()

# SHA256 with CPU instructions, the implementation is selected at runtime.
# Only these files are compiled with the additional flags.
IF(WITH_SHA256_HW)
    SET(CMAKE_REQUIRED_FLAGS "-msse4.1 -msha")
    CHECK_C_SOURCE_COMPILES("
        #if !defined(__x86_64__)
        #error only used on x86_64
        #endif
        #include <cpuid.h>
        #include <immintrin.h>
        int main(void)
        {
            __m128i i = _mm_set1_epi32(0);
            __m128i j = _mm_set1_epi32(1);
            __m128i k = _mm_set1_epi32(2);
            return _mm_extract_epi32(_mm_sha256rnds2_epu32(i, j, k), 0);
        }
        " HAVE_X86_SHANI)
    SET(CMAKE_REQUIRED_FLAGS "-march=armv8-a+crypto")
    CHECK_C_SOURCE_COMPILES("
        #if !defined(__aarch64__) || defined(__AARCH64EB__) || !(defined(__linux__) || defined(__APPLE__))
        #error only used on little endian arm64 with Linux or macOS
        #endif
        #include <arm_neon.h>
        int main(void)
        {
            uint32x4_t a = vdupq_n_u32(0), b = a, c = a;
            a = vsha256h2q_u32(a, b, c);
            a = vsha256hq_u32(a, b, c);
            a = vsha256su0q_u32(a, b);
            a = vsha256su1q_u32(a, b, c);
            return (int)vgetq_lane_u32(a, 0);
        }
        " HAVE_ARM_SHANI)
    UNSET(CMAKE_REQUIRED_FLAGS)
    IF(HAVE_X86_SHANI)
        ADD_DEFINITIONS(-DENABLE_X86_SHANI=1)
        TARGET_SOURCES(btc PRIVATE src/sha256_x86_shani.c)
        SET_SOURCE_FILES_PROPERTIES(src/sha256_x86_shani.c PROPERTIES COMPILE_OPTIONS "-msse4.1;-msha")
    ELSEIF(HAVE_ARM_SHANI)
        ADD_DEFINITIONS(-DENABLE_ARM_SHANI=1)
        TARGET_SOURCES(btc PRIVATE src/sha256_arm_shani.c)
        SET_SOURCE_FILES_PROPERTIES(src/sha256_arm_shani.c PROPERTIES COMPILE_OPTIONS "-march=armv8-a+crypto")
    ENDIF()
ENDIF()

# ---- btc_net, btc_wallet and the apps (experimental) ----

# a subdirectory only gets the compiler options and definitions that are set before
IF(WITH_NET)
    ADD_SUBDIRECTORY(net)
ENDIF()
IF(WITH_WALLET)
    ADD_SUBDIRECTORY(wallet)
ENDIF()
IF(WITH_APPS)
    IF(NOT WITH_NET OR NOT WITH_WALLET)
        MESSAGE(FATAL_ERROR "WITH_APPS needs -DWITH_NET=ON -DWITH_WALLET=ON")
    ENDIF()
    ADD_SUBDIRECTORY(apps/spv-wallet)
ENDIF()

# ---- tools ----

IF(WITH_TOOLS)
    LIBBTC_ADD_TOOL(bitcointool btc
        tools/bitcointool.c
        tools/bitcointool_help.c
    )
ENDIF()

# ---- examples ----

IF(WITH_EXAMPLES)
    FOREACH(EXAMPLE create_tx custom_system decode_tx descriptor encrypt first_program hd_wallet keys_addresses seed_words sign_inputs sign_message sign_verify
            taproot_scripts)
        ADD_EXECUTABLE(example_${EXAMPLE} examples/${EXAMPLE}.c)
        TARGET_LINK_LIBRARIES(example_${EXAMPLE} PRIVATE btc)
    ENDFOREACH()
    IF(USE_TESTS)
        # fails if an example is missing in the list above
        LIBBTC_ADD_TOOL_TESTS(examples examples/test_examples.py)
    ENDIF()
ENDIF()

# ---- benchmarks ----

IF(WITH_BENCH)
    SET(THREADS_PREFER_PTHREAD_FLAG ON)
    FIND_PACKAGE(Threads REQUIRED) # to measure the used stack
    ADD_EXECUTABLE(bench_btc bench/bench.c bench/bench_btc.c)
    TARGET_LINK_LIBRARIES(bench_btc PRIVATE btc Threads::Threads)
    # only made to be measured by contrib/size_report.py
    ADD_EXECUTABLE(size_sign bench/size_sign.c)
    TARGET_LINK_LIBRARIES(size_sign PRIVATE btc)
    IF(USE_TESTS)
        # only checks that the benchmarks work
        ADD_TEST(NAME bench_quick COMMAND bench_btc --quick)
        ADD_TEST(NAME size_sign COMMAND size_sign)
    ENDIF()
ENDIF()

# ---- fuzzing ----

IF(WITH_FUZZ)
    FOREACH(FUZZ_TARGET tx script address key descriptor taproot txbuilder)
        LIBBTC_ADD_FUZZ_TARGET(${FUZZ_TARGET} btc)
    ENDFOREACH()
ENDIF()

# ---- tests ----

IF(USE_TESTS)
    LIBBTC_ADD_UNIT_TESTS(tests btc
        test/alloc_count.c
        test/address_tests.c
        test/base58check_tests.c
        test/bip32_tests.c
        test/bip39_tests.c
        test/block_tests.c
        test/buffer_tests.c
        test/chacha20poly1305_tests.c
        test/crypto_tests.c
        test/cstr_tests.c
        test/descriptor_tests.c
        test/ecc_fault_tests.c
        test/ecc_tests.c
        test/eckey_tests.c
        test/error_tests.c
        test/hash_tests.c
        test/kdf_tests.c
        test/limit_tests.c
        test/memory_tests.c
        test/message_tests.c
        test/random_tests.c
        test/security_tests.c
        test/serialize_tests.c
        test/sha2_tests.c
        test/taproot_tests.c
        test/tx_tests.c
        test/txbuilder_tests.c
        test/unittester.c
        test/utils_tests.c
        test/vector_tests.c
    )
    # ecc_fault_tests.c and taproot_tests.c call libsecp256k1 directly. A shared libbtc doesn't export it,
    # so the tests get their own copy then.
    TARGET_COMPILE_DEFINITIONS(tests PRIVATE ${SECP256K1_DEFINITIONS})
    IF(BUILD_SHARED_LIBS)
        TARGET_SOURCES(tests PRIVATE ${SECP256K1})
        TARGET_INCLUDE_DIRECTORIES(tests PRIVATE src/secp256k1)
    ENDIF()
    # written by "test/make_taproot_vectors.py --all", has more cases than test/taproot_vectors.h
    SET(TAPROOT_VECTORS "" CACHE FILEPATH "Use another file instead of test/taproot_vectors.h for the unit tests")
    IF(TAPROOT_VECTORS)
        GET_FILENAME_COMPONENT(TAPROOT_VECTORS_PATH "${TAPROOT_VECTORS}" ABSOLUTE)
        TARGET_COMPILE_DEFINITIONS(tests PRIVATE TAPROOT_VECTORS_FILE="${TAPROOT_VECTORS_PATH}")
    ENDIF()
    # for regtest_taproot.py, regtest_builder.py and regtest_descriptor.py, which need Bitcoin Core
    ADD_EXECUTABLE(regtest_helper test/regtest_helper.c)
    TARGET_LINK_LIBRARIES(regtest_helper PRIVATE btc)
    ADD_EXECUTABLE(regtest_builder_helper test/regtest_builder_helper.c)
    TARGET_LINK_LIBRARIES(regtest_builder_helper PRIVATE btc)
    ADD_EXECUTABLE(regtest_descriptor_helper test/regtest_descriptor_helper.c)
    TARGET_LINK_LIBRARIES(regtest_descriptor_helper PRIVATE btc)

    IF(WITH_TOOLS)
        LIBBTC_ADD_TOOL_TESTS(tooltests tooltests.py)
    ENDIF()
ENDIF()
