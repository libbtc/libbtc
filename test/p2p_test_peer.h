/**********************************************************************
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#ifndef __LIBBTC_TEST_P2P_TEST_PEER_H__
#define __LIBBTC_TEST_P2P_TEST_PEER_H__

#include <btc/buffer.h>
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
     getheaders -> headers (after the first hash of the locator, valid on regtest)
     getblocks  -> inv (the genesis block)
     getdata    -> block (the genesis block)

   A test can replace each of these answers with on_message. */
typedef struct test_peer_ {
    const btc_chainparams* chain;
    struct evconnlistener* listener;
    struct bufferevent* bev;
    char ipport[64]; /* where the peer listens */
    cstring* genesis_block;
    int pongs; /* correct answers to our ping */
    int connections; /* how often somebody has connected */

    /* called for each message, return true to not send the usual answer */
    bool (*on_message)(struct test_peer_* peer, const char* command, const struct const_buffer* payload);
    void* ctx; /* for on_message */
} test_peer;

/* returns NULL if listening is not possible */
test_peer* test_peer_new(struct event_base* base, const btc_chainparams* chain);

/* the same with the IPv6 address ::1, which not every system has */
test_peer* test_peer_new_ipv6(struct event_base* base, const btc_chainparams* chain);

/* send a message with the right header */
void test_peer_send(test_peer* peer, const char* command, const void* payload, size_t len);

/* needs to be called before the event base gets freed */
void test_peer_free(test_peer* peer);

#endif // __LIBBTC_TEST_P2P_TEST_PEER_H__
