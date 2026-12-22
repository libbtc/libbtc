/**********************************************************************
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#ifndef __LIBBTC_TEST_P2P_TEST_PEER_H__
#define __LIBBTC_TEST_P2P_TEST_PEER_H__

#include <btc/chainparams.h>
#include <btc/cstr.h>

/* amount of headers the peer sends after a getheaders message */
#define TEST_PEER_HEADERS 20

struct event_base;
struct evconnlistener;
struct bufferevent;

/* A minimal Bitcoin peer listening on 127.0.0.1, so that the network tests
   don't depend on the internet. It accepts one connection and shares the event
   loop with the code under test:

     version    -> version, verack, ping
     pong       -> nothing, only counted if it has the right nonce
     getheaders -> headers (connecting to the first block locator, no valid PoW)
     getblocks  -> inv (the genesis block)
     getdata    -> block (the genesis block) */
typedef struct test_peer_ {
    const btc_chainparams* chain;
    struct evconnlistener* listener;
    struct bufferevent* bev;
    char ipport[32]; /* where the peer listens */
    cstring* genesis_block;
    int pongs; /* correct answers to our ping */
} test_peer;

/* returns NULL if listening is not possible */
test_peer* test_peer_new(struct event_base* base, const btc_chainparams* chain);

/* needs to be called before the event base gets freed */
void test_peer_free(test_peer* peer);

#endif // __LIBBTC_TEST_P2P_TEST_PEER_H__
