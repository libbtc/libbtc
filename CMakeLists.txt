CMAKE_MINIMUM_REQUIRED(VERSION 3.13) # 3.13: concise relative source paths

SET(CMAKE_C_STANDARD 99)
SET(CMAKE_C_STANDARD_REQUIRED TRUE)

SET(LIBBTC_NAME btc)
PROJECT(lib${LIBBTC_NAME} VERSION 0.1)

INCLUDE(CTest)
SET(USE_TESTS ${CMAKE_TESTING_ENABLED})
SET(WITH_TOOLS TRUE CACHE BOOL "enable bitcoin tool cli application")
SET(WITH_WALLET TRUE CACHE BOOL "enable wallet/database functions")
SET(WITH_NET TRUE CACHE BOOL "enable net functions")
OPTION(WITH_SHA256_HW "use the SHA256 instructions of the CPU if available" ON)
SET(RANDOM_DEVICE "/dev/urandom" CACHE STRING "set the device to read random data from")
IF(WITH_TOOLS OR WITH_WALLET)
    SET(WITH_LOGDB TRUE)
ELSE()
    SET(WITH_LOGDB FALSE)
ENDIF()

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

ADD_DEFINITIONS(
    -DPACKAGE_NAME="${PROJECT_NAME}"
    -DPACKAGE_VERSION="${PROJECT_VERSION}"
    -DRANDOM_DEVICE="${RANDOM_DEVICE}"
)
IF(HAVE_BUILTIN_EXPECT)
    ADD_DEFINITIONS(-DHAVE_BUILTIN_EXPECT=1)
ENDIF()
IF(USE_TESTS)
    ADD_DEFINITIONS(-DUSE_TESTS=1)
ENDIF()
IF(WITH_TOOLS)
    ADD_DEFINITIONS(-DWITH_TOOLS=1)
ENDIF()
IF(WITH_WALLET)
    ADD_DEFINITIONS(-DWITH_WALLET=1)
ENDIF()
IF(WITH_NET)
    ADD_DEFINITIONS(-DWITH_NET=1)
ENDIF()
IF(WITH_LOGDB)
    ADD_DEFINITIONS(-DWITH_LOGDB=1)
ENDIF()
# Settings are passed as compiler definitions; the tools still include this header.
FILE(TOUCH ${CMAKE_CURRENT_BINARY_DIR}/libbtc-config.h)

INCLUDE(GNUInstallDirs)

ADD_LIBRARY(${LIBBTC_NAME})
TARGET_COMPILE_DEFINITIONS(${LIBBTC_NAME} PRIVATE LIBBTC_BUILD)
INSTALL(TARGETS ${LIBBTC_NAME}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

# pkg-config file
SET(prefix ${CMAKE_INSTALL_PREFIX})
SET(exec_prefix "\${prefix}")
SET(libdir "\${exec_prefix}/${CMAKE_INSTALL_LIBDIR}")
SET(includedir "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}")
SET(PACKAGE_VERSION ${PROJECT_VERSION})
CONFIGURE_FILE(libbtc.pc.in ${CMAKE_CURRENT_BINARY_DIR}/libbtc.pc @ONLY)
INSTALL(FILES ${CMAKE_CURRENT_BINARY_DIR}/libbtc.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

INSTALL(FILES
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
    include/btc/tool.h
    include/btc/tx.h
    include/btc/utils.h
    include/btc/vector.h
    DESTINATION include/btc
)

INSTALL(FILES
    src/trezor-crypto/base58.h
    src/trezor-crypto/blake2_common.h
    src/trezor-crypto/blake2b.h
    src/trezor-crypto/blake256.h
    src/trezor-crypto/groestl.h
    src/trezor-crypto/groestl_internal.h
    src/trezor-crypto/hasher.h
    src/trezor-crypto/hmac.h
    src/trezor-crypto/memzero.h
    src/trezor-crypto/options.h
    src/trezor-crypto/ripemd160.h
    src/trezor-crypto/segwit_addr.h
    src/trezor-crypto/sha2.h
    src/trezor-crypto/sha3.h
    DESTINATION include/trezor-crypto
)

TARGET_SOURCES(${LIBBTC_NAME} PRIVATE
    src/aes256_cbc.c
    src/base58.c
    src/bip32.c
    src/block.c
    src/buffer.c
    src/chainparams.c
    src/commontools.c
    src/cstr.c
    src/ctaes.c
    src/ecc_key.c
    src/ecc_libsecp256k1.c
    src/hmac.c
    src/memory.c
    src/random.c
    src/ripemd160.c
    src/script.c
    src/serialize.c
    src/sha256.c
    src/sha512.c
    src/tx.c
    src/utils.c
    src/vector.c
)

TARGET_SOURCES(${LIBBTC_NAME} PRIVATE
    src/trezor-crypto/base58.c
    src/trezor-crypto/blake2b.c
    src/trezor-crypto/blake256.c
    src/trezor-crypto/groestl.c
    src/trezor-crypto/hasher.c
    src/trezor-crypto/hmac.c
    src/trezor-crypto/memzero.c
    src/trezor-crypto/ripemd160.c
    src/trezor-crypto/segwit_addr.c
    src/trezor-crypto/sha2.c
    src/trezor-crypto/sha3.c
)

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
        TARGET_SOURCES(${LIBBTC_NAME} PRIVATE src/sha256_x86_shani.c)
        SET_SOURCE_FILES_PROPERTIES(src/sha256_x86_shani.c PROPERTIES COMPILE_OPTIONS "-msse4.1;-msha")
    ELSEIF(HAVE_ARM_SHANI)
        ADD_DEFINITIONS(-DENABLE_ARM_SHANI=1)
        TARGET_SOURCES(${LIBBTC_NAME} PRIVATE src/sha256_arm_shani.c)
        SET_SOURCE_FILES_PROPERTIES(src/sha256_arm_shani.c PROPERTIES COMPILE_OPTIONS "-march=armv8-a+crypto")
    ENDIF()
ENDIF()

# secp256k1 is a single compilation unit; the other .c files in its src/
# directory are tests, benchmarks and generators with their own main().
SET(SECP256K1 src/secp256k1/src/secp256k1.c)
ADD_DEFINITIONS(
    -DENABLE_MODULE_RECOVERY
    -DECMULT_WINDOW_SIZE=15
    -DECMULT_GEN_PREC_BITS=4)
TARGET_SOURCES(${LIBBTC_NAME} PRIVATE ${SECP256K1})

INCLUDE_DIRECTORIES(
    include
    src/logdb/include
    src/secp256k1
    ${CMAKE_CURRENT_BINARY_DIR})

IF(USE_TESTS)
    ADD_EXECUTABLE(tests)
    # the tests check results with assert(), so never let NDEBUG compile them out
    TARGET_COMPILE_OPTIONS(tests PRIVATE $<IF:$<C_COMPILER_ID:MSVC>,/UNDEBUG,-UNDEBUG>)
    TARGET_SOURCES(tests PRIVATE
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
        test/unittester.c
        test/tx_tests.c
        test/utils_tests.c
        test/vector_tests.c
    )
    TARGET_LINK_LIBRARIES(tests ${LIBBTC_NAME})
    ADD_TEST(NAME ${LIBBTC_NAME}_tests COMMAND tests)
ENDIF()

IF(WITH_LOGDB)
    TARGET_SOURCES(${LIBBTC_NAME} PRIVATE
        src/logdb/logdb_core.c
        src/logdb/logdb_memdb_llist.c
        src/logdb/logdb_memdb_rbtree.c
        src/logdb/logdb_rec.c
        src/logdb/red_black_tree.c
    )
    INSTALL(FILES
        src/logdb/include/logdb/logdb_base.h
        src/logdb/include/logdb/logdb_core.h
        src/logdb/include/logdb/logdb_memdb_llist.h
        src/logdb/include/logdb/logdb_memdb_rbtree.h
        src/logdb/include/logdb/logdb_rec.h
        src/logdb/include/logdb/logdb.h
        src/logdb/include/logdb/red_black_tree.h
        DESTINATION include/logdb
    )
    IF(USE_TESTS)
        TARGET_SOURCES(tests PRIVATE
            src/logdb/test/logdb_tests.c
            src/logdb/test/tests_red_black_tree.c
        )
    ENDIF()
ENDIF()

IF(WITH_WALLET)
    INSTALL(FILES
        include/btc/wallet.h
        DESTINATION include/btc
    )
    TARGET_SOURCES(${LIBBTC_NAME} PRIVATE
        src/wallet.c
    )
    IF(USE_TESTS)
        TARGET_SOURCES(tests PRIVATE
            test/wallet_tests.c
        )
    ENDIF()
ENDIF()

IF(WITH_NET)
    INSTALL(FILES
        include/btc/headersdb.h
        include/btc/headersdb_file.h
        include/btc/protocol.h
        include/btc/net.h
        include/btc/netspv.h
        DESTINATION include/btc
    )
    TARGET_SOURCES(${LIBBTC_NAME} PRIVATE
        src/headersdb_file.c
        src/net.c
        src/netspv.c
        src/protocol.c
    )

    TARGET_INCLUDE_DIRECTORIES(${LIBBTC_NAME} PUBLIC ${LIBEVENT_INCLUDE_DIR})
    TARGET_LINK_LIBRARIES(${LIBBTC_NAME} ${LIBEVENT} ${LIBEVENT_PTHREADS})

    IF(USE_TESTS)
        TARGET_SOURCES(tests PRIVATE
            test/net_tests.c
            test/netspv_tests.c
            test/protocol_tests.c
        )
    ENDIF()
ENDIF()

IF(WITH_TOOLS)
    IF(USE_TESTS)
        TARGET_SOURCES(tests PRIVATE
            test/tool_tests.c
        )
    ENDIF()

    ADD_EXECUTABLE(bitcointool src/tools/bitcointool.c)
    INSTALL(TARGETS bitcointool RUNTIME)
    TARGET_LINK_LIBRARIES(bitcointool ${LIBBTC_NAME})
    TARGET_INCLUDE_DIRECTORIES(bitcointool PRIVATE src)

    IF(WITH_NET)
        ADD_EXECUTABLE(bitcoin-send-tx src/tools/bitcoin-send-tx.c)
        INSTALL(TARGETS bitcoin-send-tx RUNTIME)
        TARGET_LINK_LIBRARIES(bitcoin-send-tx ${LIBBTC_NAME})
        TARGET_INCLUDE_DIRECTORIES(bitcoin-send-tx PRIVATE src)
        ADD_EXECUTABLE(bitcoin-spv src/tools/bitcoin-spv.c)
        INSTALL(TARGETS bitcoin-spv RUNTIME)
        TARGET_LINK_LIBRARIES(bitcoin-spv ${LIBBTC_NAME})
        TARGET_INCLUDE_DIRECTORIES(bitcoin-spv PRIVATE src)
    ENDIF()

    FIND_PACKAGE(Python3 COMPONENTS Interpreter)
    IF(USE_TESTS AND WITH_NET AND Python3_Interpreter_FOUND)
        ADD_TEST(NAME tooltests
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tooltests.py
            WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
    ENDIF()
ENDIF()

