CMAKE_MINIMUM_REQUIRED(VERSION 3.13) # 3.13: concise relative source paths
IF(POLICY CMP0156)
    CMAKE_POLICY(SET CMP0156 NEW) # don't list a library twice if the linker doesn't need it
ENDIF()

SET(CMAKE_C_STANDARD 99)
SET(CMAKE_C_STANDARD_REQUIRED TRUE)

PROJECT(libbtc VERSION 0.1)

INCLUDE(CTest)
SET(USE_TESTS ${CMAKE_TESTING_ENABLED})
OPTION(WITH_TOOLS "build the command line tools" ON)
# experimental, see doc/architecture.md
OPTION(WITH_NET "build libbtc_net, the P2P and SPV client (experimental, needs libevent)" OFF)
OPTION(WITH_WALLET "build libbtc_wallet (experimental, not for real funds)" OFF)
OPTION(WITH_SHA256_HW "use the SHA256 instructions of the CPU if available" ON)
SET(RANDOM_DEVICE "/dev/urandom" CACHE STRING "set the device to read random data from")

IF(WITH_NET)
    FIND_LIBRARY(LIBEVENT event_core REQUIRED)
    FIND_PATH(LIBEVENT_INCLUDE_DIR event2/event.h REQUIRED)
    IF(WIN32)
        FIND_LIBRARY(LIBEVENT_PTHREADS event_pthreads REQUIRED)
    ENDIF()
ENDIF()

IF(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    SET(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "build type" FORCE)
ENDIF()

MESSAGE(STATUS "")
MESSAGE(STATUS "Options used to compile and link:")
MESSAGE(STATUS "  CMAKE_BUILD_TYPE = ${CMAKE_BUILD_TYPE}")
MESSAGE(STATUS "  BUILD_TESTING    = ${BUILD_TESTING}")
MESSAGE(STATUS "  WITH_WALLET      = ${WITH_WALLET}")
MESSAGE(STATUS "  WITH_TOOLS       = ${WITH_TOOLS}")
MESSAGE(STATUS "  WITH_NET         = ${WITH_NET}")
MESSAGE(STATUS "  RANDOM_DEVICE    = ${RANDOM_DEVICE}")
MESSAGE(STATUS "  WITH_SHA256_HW   = ${WITH_SHA256_HW}")
MESSAGE(STATUS "")

INCLUDE(CheckCSourceCompiles)
INCLUDE(CheckCCompilerFlag)

# hardening
SET(CMAKE_REQUIRED_FLAGS "-Wformat") # required by format-security (GCC)
FOREACH(HARDENING_FLAG
    -fstack-protector-strong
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

CHECK_C_SOURCE_COMPILES("int main(void) { return __builtin_expect(0, 0); }" HAVE_BUILTIN_EXPECT)

IF(HAVE_BUILTIN_EXPECT)
    ADD_DEFINITIONS(-DHAVE_BUILTIN_EXPECT=1)
ENDIF()
IF(USE_TESTS)
    ADD_DEFINITIONS(-DUSE_TESTS=1)
ENDIF()
IF(WITH_WALLET)
    ADD_DEFINITIONS(-DWITH_WALLET=1)
ENDIF()
IF(WITH_NET)
    ADD_DEFINITIONS(-DWITH_NET=1)
ENDIF()
# Settings are passed as compiler definitions; the tools still include this header.
FILE(TOUCH ${CMAKE_CURRENT_BINARY_DIR}/libbtc-config.h)

INCLUDE(GNUInstallDirs)

# Defines one of the libraries: btc (core), btc_net and btc_wallet. The last two
# build on the core, never the other way round, and don't know each other.
#   DESCRIPTION, REQUIRES, LIBS_PRIVATE: for the pkg-config file
#   HEADERS: public headers (installed), SOURCES: source files
FUNCTION(LIBBTC_ADD_LIBRARY NAME)
    CMAKE_PARSE_ARGUMENTS(ARG "" "DESCRIPTION;REQUIRES;LIBS_PRIVATE" "HEADERS;SOURCES" ${ARGN})
    ADD_LIBRARY(${NAME} ${ARG_SOURCES})
    TARGET_COMPILE_DEFINITIONS(${NAME} PRIVATE LIBBTC_BUILD)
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
    CONFIGURE_FILE(libbtc.pc.in ${CMAKE_CURRENT_BINARY_DIR}/lib${NAME}.pc @ONLY)
    INSTALL(FILES ${CMAKE_CURRENT_BINARY_DIR}/lib${NAME}.pc
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
ENDFUNCTION()

# ---- btc: the core, no dependencies ----

# secp256k1 is one compilation unit plus the precomputed tables; the other .c
# files in its src/ directory are tests, benchmarks and generators with their
# own main().
SET(SECP256K1
    src/secp256k1/src/secp256k1.c
    src/secp256k1/src/precomputed_ecmult.c
    src/secp256k1/src/precomputed_ecmult_gen.c)

LIBBTC_ADD_LIBRARY(btc
    DESCRIPTION "Bitcoin keys, addresses, scripts, transactions and signing"
    HEADERS
        include/btc/aes256_cbc.h
        include/btc/base58.h
        include/btc/bip32.h
        include/btc/block.h
        include/btc/blockchain.h
        include/btc/btc.h
        include/btc/buffer.h
        include/btc/chainparams.h
        include/btc/cstr.h
        include/btc/ctaes.h
        include/btc/ecc_key.h
        include/btc/ecc.h
        include/btc/hash.h
        include/btc/hmac.h
        include/btc/memory.h
        include/btc/portable_endian.h
        include/btc/random.h
        include/btc/ripemd160.h
        include/btc/script.h
        include/btc/segwit_addr.h
        include/btc/serialize.h
        include/btc/sha2.h
        include/btc/tx.h
        include/btc/utils.h
        include/btc/vector.h
    SOURCES
        src/aes256_cbc.c
        src/base58.c
        src/bip32.c
        src/block.c
        src/buffer.c
        src/chainparams.c
        src/cstr.c
        src/ctaes.c
        src/ecc_key.c
        src/ecc_libsecp256k1.c
        src/hmac.c
        src/memory.c
        src/random.c
        src/ripemd160.c
        src/script.c
        src/segwit_addr.c
        src/serialize.c
        src/sha256.c
        src/sha512.c
        src/tx.c
        src/utils.c
        src/vector.c
        ${SECP256K1}
)
TARGET_INCLUDE_DIRECTORIES(btc PRIVATE src/secp256k1)
# The table sizes are the upstream defaults (COMB_*: 86 KiB for signing).
# SECP256K1_STATIC avoids dllimport on Windows.
TARGET_COMPILE_DEFINITIONS(btc PRIVATE
    ENABLE_MODULE_RECOVERY=1
    ECMULT_WINDOW_SIZE=15
    COMB_BLOCKS=43
    COMB_TEETH=6
    SECP256K1_STATIC
    RANDOM_DEVICE="${RANDOM_DEVICE}")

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

# ---- btc_net: P2P and SPV client (experimental) ----

IF(WITH_NET)
    # libevent_core.pc only exists since libevent 2.1.9, so name the library
    SET(LIBEVENT_PC_LIBS "-levent_core")
    IF(WIN32)
        SET(LIBEVENT_PC_LIBS "-levent_pthreads -levent_core")
    ENDIF()
    LIBBTC_ADD_LIBRARY(btc_net
        DESCRIPTION "Bitcoin P2P and SPV client on top of libbtc (experimental)"
        REQUIRES "libbtc"
        LIBS_PRIVATE "${LIBEVENT_PC_LIBS}"
        HEADERS
            include/btc/headersdb.h
            include/btc/headersdb_file.h
            include/btc/net.h
            include/btc/netspv.h
            include/btc/protocol.h
        SOURCES
            src/headersdb_file.c
            src/net.c
            src/netspv.c
            src/protocol.c
    )
    TARGET_INCLUDE_DIRECTORIES(btc_net PUBLIC $<BUILD_INTERFACE:${LIBEVENT_INCLUDE_DIR}>)
    TARGET_LINK_LIBRARIES(btc_net PUBLIC btc ${LIBEVENT_PTHREADS} ${LIBEVENT})
ENDIF()

# ---- btc_wallet (experimental) ----

IF(WITH_WALLET)
    LIBBTC_ADD_LIBRARY(btc_wallet
        DESCRIPTION "Wallet on top of libbtc (experimental, not for real funds)"
        REQUIRES "libbtc"
        HEADERS include/btc/wallet.h
        SOURCES src/wallet.c
    )
    TARGET_LINK_LIBRARIES(btc_wallet PUBLIC btc)
ENDIF()

# ---- tools ----

IF(WITH_TOOLS)
    ADD_EXECUTABLE(bitcointool src/tools/bitcointool.c src/tools/commontools.c)
    TARGET_LINK_LIBRARIES(bitcointool PRIVATE btc)
    SET(TOOLS bitcointool)
    IF(WITH_NET)
        ADD_EXECUTABLE(bitcoin-send-tx src/tools/bitcoin-send-tx.c)
        ADD_EXECUTABLE(bitcoin-spv src/tools/bitcoin-spv.c)
        TARGET_LINK_LIBRARIES(bitcoin-send-tx PRIVATE btc_net)
        TARGET_LINK_LIBRARIES(bitcoin-spv PRIVATE btc_net)
        LIST(APPEND TOOLS bitcoin-send-tx bitcoin-spv)
    ENDIF()
    FOREACH(TOOL ${TOOLS})
        # libbtc-config.h
        TARGET_INCLUDE_DIRECTORIES(${TOOL} PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
        TARGET_COMPILE_DEFINITIONS(${TOOL} PRIVATE
            PACKAGE_NAME="${PROJECT_NAME}"
            PACKAGE_VERSION="${PROJECT_VERSION}")
        INSTALL(TARGETS ${TOOL} RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    ENDFOREACH()
ENDIF()

# ---- tests ----

IF(USE_TESTS)
    ADD_EXECUTABLE(tests
        src/tools/commontools.c
        test/aes_tests.c
        test/base58check_tests.c
        test/bip32_tests.c
        test/block_tests.c
        test/buffer_tests.c
        test/crypto_tests.c
        test/cstr_tests.c
        test/ecc_tests.c
        test/eckey_tests.c
        test/hash_tests.c
        test/memory_tests.c
        test/random_tests.c
        test/security_tests.c
        test/serialize_tests.c
        test/sha2_tests.c
        test/tool_tests.c
        test/tx_tests.c
        test/unittester.c
        test/utils_tests.c
        test/vector_tests.c
    )
    # the tests check results with assert(), so never let NDEBUG compile them out
    TARGET_COMPILE_OPTIONS(tests PRIVATE $<IF:$<C_COMPILER_ID:MSVC>,/UNDEBUG,-UNDEBUG>)
    TARGET_LINK_LIBRARIES(tests PRIVATE btc)
    IF(WITH_NET)
        TARGET_SOURCES(tests PRIVATE
            test/net_tests.c
            test/netspv_tests.c
            test/p2p_test_peer.c
            test/protocol_tests.c
        )
        TARGET_LINK_LIBRARIES(tests PRIVATE btc_net)
        IF(UNIX)
            # connects to random peers on the internet, not registered with ADD_TEST on purpose
            ADD_EXECUTABLE(livetest test/live_peers.c)
            TARGET_LINK_LIBRARIES(livetest PRIVATE btc_net)
        ENDIF()
    ENDIF()
    IF(WITH_WALLET)
        TARGET_SOURCES(tests PRIVATE test/wallet_tests.c)
        TARGET_LINK_LIBRARIES(tests PRIVATE btc_wallet)
    ENDIF()
    ADD_TEST(NAME btc_tests COMMAND tests)

    FIND_PACKAGE(Python3 COMPONENTS Interpreter)
    IF(WITH_TOOLS AND Python3_Interpreter_FOUND)
        IF(NOT WITH_NET)
            SET(TOOLTESTS_ARGS --no-net)
        ENDIF()
        ADD_TEST(NAME tooltests
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tooltests.py ${TOOLTESTS_ARGS}
            WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
    ENDIF()
ENDIF()
