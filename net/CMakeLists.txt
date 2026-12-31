# btc_net: P2P and SPV client on top of btc (experimental). Part of libbtc, so the
# functions and options come from the CMakeLists.txt in the directory above.

FIND_LIBRARY(LIBEVENT event_core REQUIRED)
FIND_PATH(LIBEVENT_INCLUDE_DIR event2/event.h REQUIRED)
# libevent_core.pc only exists since libevent 2.1.9, so name the library
SET(LIBEVENT_PC_LIBS "-levent_core")
IF(WIN32)
    FIND_LIBRARY(LIBEVENT_PTHREADS event_pthreads REQUIRED)
    SET(LIBEVENT_PC_LIBS "-levent_pthreads -levent_core")
ENDIF()

LIBBTC_ADD_LIBRARY(btc_net
    DESCRIPTION "Bitcoin P2P and SPV client on top of libbtc (experimental)"
    REQUIRES "libbtc"
    LIBS_PRIVATE "${LIBEVENT_PC_LIBS}"
    HEADERS
        include/btc/blockscan.h
        include/btc/checkpoints.h
        include/btc/headersdb.h
        include/btc/headersdb_file.h
        include/btc/net.h
        include/btc/netblock.h
        include/btc/netspv.h
        include/btc/protocol.h
        include/btc/validation.h
    SOURCES
        src/blockscan.c
        src/checkpoints.c
        src/headersdb_file.c
        src/net.c
        src/netblock.c
        src/netspv.c
        src/protocol.c
        src/validation.c
)
TARGET_INCLUDE_DIRECTORIES(btc_net
    PUBLIC $<BUILD_INTERFACE:${LIBEVENT_INCLUDE_DIR}>
    PRIVATE ${PROJECT_SOURCE_DIR}/src) # crypto_common.h
TARGET_LINK_LIBRARIES(btc_net PUBLIC btc ${LIBEVENT_PTHREADS} ${LIBEVENT})

IF(WITH_TOOLS)
    LIBBTC_ADD_TOOL(bitcoin-send-tx btc_net tools/bitcoin-send-tx.c)
    LIBBTC_ADD_TOOL(bitcoin-spv btc_net tools/bitcoin-spv.c)
ENDIF()

IF(WITH_FUZZ)
    FOREACH(FUZZ_TARGET p2p net block scan fetch)
        LIBBTC_ADD_FUZZ_TARGET(${FUZZ_TARGET} btc_net)
    ENDFOREACH()
ENDIF()

IF(USE_TESTS)
    LIBBTC_ADD_UNIT_TESTS(tests_net btc_net
        ${PROJECT_SOURCE_DIR}/test/alloc_count.c
        test/blockscan_tests.c
        test/headersdb_tests.c
        test/net_tests.c
        test/netblock_tests.c
        test/netspv_tests.c
        test/p2p_test_peer.c
        test/protocol_tests.c
        test/test_chain.c
        test/unittester_net.c
        test/validation_tests.c
    )
    IF(WITH_TOOLS)
        LIBBTC_ADD_TOOL_TESTS(tooltests_net test/tooltests_net.py)
    ENDIF()
    IF(UNIX)
        # connects to random peers on the internet, not registered with ADD_TEST on purpose
        ADD_EXECUTABLE(livetest test/live_peers.c)
        TARGET_LINK_LIBRARIES(livetest PRIVATE btc_net)
    ENDIF()
ENDIF()
