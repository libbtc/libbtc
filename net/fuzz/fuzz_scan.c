/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Fuzz target for the download of many blocks, blockscan.c. Peers answer, lie, stay silent or disappear while
   the scanner gets the first blocks of a chain from them.

   The input starts with two bytes: the number of blocks minus one, and the position where the application
   stops the scan (never, if there is no such block). Then the steps of the peers follow, fuzz_peers.h explains
   them. At the end honest peers come, and the peers of the input stay silent.

   What has to be true for every input:

   - The application gets every block once, in the order of the list, with exactly the transactions and
     witnesses of the chain.
   - Every message to a peer is valid, and asks for one of the next 16 blocks.
   - The result is only "not found" if three peers have said so about the same block: they have answered the
     "ping" that follows a request, but not the request. A peer that answers both is never replaced for it.
   - A peer that doesn't send the block that the application waits for is replaced after two minutes. Nobody
     is replaced in the first 15 seconds after a request, and a peer with other blocks has the two minutes.
   - With honest peers, the scan comes to an end, whatever has happened before.

   The scanner reads the clock for its timeouts. STEP_WAIT tells it a time that is later than the real one, so
   an input does the same on every day. The only exception is a second that begins between a request and a wait
   of exactly the length of a timeout. The checks know how many seconds have really passed. */

#include <btc/blockscan.h>

#include "fuzz_peers.h"

#define WINDOW_SIZE 16
#define MAX_NOT_FOUND 3
/* a peer isn't replaced earlier, whatever the others wait for */
#define MIN_STALL_TIME_S 15

typedef struct {
    world w;
    btc_block_scanner* scanner;
    size_t count;
    size_t next;    /* the position that the application expects */
    size_t stop_at; /* the application returns false there */
    bool stopped;
    uint64_t start_time;
    int claims[BLOCKS]; /* how often a peer has said that it doesn't have the block */
} scan;

static bool on_block(void* ctx, size_t position, const btc_block* block)
{
    scan* s = ctx;
    uint32_t height;
    FUZZ_CHECK(!s->stopped && btc_block_scanner_get_result(s->scanner) == BTC_SCAN_NO_NODES);
    FUZZ_CHECK(position == s->next && position < s->count);
    check_block(block, (int)position);
    FUZZ_CHECK(btc_block_get_height(block, &height) && height == position + 1);
    s->next++;
    s->stopped = position == s->stop_at;
    return !s->stopped;
}

/* the result, and what it means for the application and the peers */
static bool is_over(const scan* s)
{
    const enum btc_scan_result result = btc_block_scanner_get_result(s->scanner);
    if (s->stopped) {
        FUZZ_CHECK(result == BTC_SCAN_STOPPED);
    } else if (s->next == s->count) {
        FUZZ_CHECK(result == BTC_SCAN_OK);
    } else if (result == BTC_SCAN_NOT_FOUND) {
        bool claimed = false;
        for (size_t b = s->next; b < s->count && b < s->next + WINDOW_SIZE; b++)
            claimed = claimed || s->claims[b] >= MAX_NOT_FOUND;
        FUZZ_CHECK(claimed);
    } else {
        FUZZ_CHECK(result == BTC_SCAN_NO_NODES);
        return false;
    }
    check_all_closed(&s->w);
    return true;
}

static void check_requests(scan* s)
{
    collect_requests(&s->w);
    for (size_t i = 0; i < s->w.peer_count; i++) {
        peer* p = &s->w.peers[i];
        for (size_t j = 0; j < p->request_count; j++) {
            request* r = &p->requests[j];
            if (!r->is_new)
                continue;
            r->is_new = false;
            FUZZ_CHECK(r->kind != REQUEST_HEADERS);
            /* a block that the application still needs, and not too far ahead */
            const int b = find_block(r->kind == REQUEST_BLOCK ? r->data : r->about);
            FUZZ_CHECK(b >= 0 && (size_t)b >= s->next && (size_t)b < s->count && (size_t)b < s->next + WINDOW_SIZE);
        }
    }
    FUZZ_CHECK(s->next <= s->count);
}

static void answer(scan* s, peer* p, size_t which, enum form form, size_t position)
{
    request r;
    if (!take_request(p, which, &r))
        return;
    if (r.kind == REQUEST_BLOCK) {
        send_block(p, find_block(r.data), form, position);
    } else if (is_connected(p)) {
        s->claims[find_block(r.about)] += !r.answered;
        receive(p, BTC_MSG_PONG, r.data, NONCE_SIZE);
        FUZZ_CHECK(!r.answered || is_connected(p) || is_over(s));
    }
}

/* The periodic check of the scanner, this number of seconds after the last request. Only a peer that hasn't
   answered everything can be too late. The others get their next requests now, and without this rule they
   would be late too, because the clock of the scanner hasn't moved.

   A peer has two minutes for a block. If the application waits for it, the scanner can replace the peer earlier,
   but not in the first 15 seconds. The target doesn't know more about that rule */
static void wait_for_answers(scan* s, uint64_t seconds)
{
    const uint64_t real_time = (uint64_t)time(NULL);
    const uint64_t now = real_time + seconds;
    /* the scanner sees at most this time since a request. Usually no second has begun since the start */
    const uint64_t longest = seconds + (real_time - s->start_time);
    struct {
        bool busy, connected, ready;
        bool needed; /* the application waits for a block of this peer */
        size_t all_requests;
    } before[MAX_PEERS + HONEST_PEERS];
    if (is_over(s))
        return;
    for (size_t i = 0; i < s->w.peer_count; i++) {
        const peer* p = &s->w.peers[i];
        before[i].busy = p->request_count > 0;
        before[i].connected = is_connected(p);
        before[i].ready = is_ready(p);
        before[i].needed = is_ready(p) && p->asked[s->next];
        before[i].all_requests = p->all_requests;
    }
    for (size_t i = 0; i < s->w.peer_count; i++) {
        uint64_t time_of_call = now;
        if (before[i].busy || before[i].needed)
            s->w.group->periodic_timer_cb(s->w.peers[i].node, &time_of_call);
    }
    collect_requests(&s->w);
    for (size_t i = 0; i < s->w.peer_count; i++) {
        const peer* p = &s->w.peers[i];
        /* a new request means that the time of the peer has just started */
        const bool same_requests = p->all_requests == before[i].all_requests;
        if (longest < MIN_STALL_TIME_S)
            FUZZ_CHECK(is_connected(p) == before[i].connected);
        if (longest < MAX_RESPONSE_TIME_S && before[i].ready && !before[i].needed && same_requests)
            FUZZ_CHECK(is_connected(p));
        if (seconds > MAX_RESPONSE_TIME_S && before[i].needed)
            FUZZ_CHECK(!is_connected(p));
    }
}

static void do_step(scan* s, const uint8_t* data)
{
    const step st = read_step(data);
    world* w = &s->w;
    if (st.kind == STEP_ADD) {
        /* the scanner doesn't connect to anybody after the end */
        if (!is_over(s))
            add_peer(w, MAX_PEERS);
        return;
    }
    if (w->peer_count == 0)
        return;
    peer* p = &w->peers[st.peer % w->peer_count];
    switch (st.kind) {
    case STEP_HELLO:
        send_hello(p);
        break;
    case STEP_ANSWER:
        answer(s, p, st.a, st.form, st.position);
        break;
    case STEP_BLOCK:
        send_block(p, st.a % BLOCKS, st.form, st.position);
        break;
    case STEP_HEADERS: { /* the scanner has no use for them, and doesn't read them */
        const bool was_connected = is_connected(p);
        send_headers(p, NULL, st.a % BLOCKS, 1 + st.b % MAX_HEADERS, st.form, st.position);
        FUZZ_CHECK(is_connected(p) == was_connected);
        break;
    }
    case STEP_WAIT:
        wait_for_answers(s, st.a);
        break;
    case STEP_CLOSE:
        close_connection(p);
        break;
    default:
        send_other(p, st.a, st.b);
        break;
    }
}

/* the honest peers answer everything, in the right order, until nothing is left */
static void serve(scan* s, size_t first_honest)
{
    for (bool busy = true; busy;) {
        busy = false;
        check_requests(s);
        for (size_t i = first_honest; i < s->w.peer_count; i++) {
            peer* p = &s->w.peers[i];
            while (p->request_count > 0) {
                answer(s, p, 0, FORM_RIGHT, 0);
                busy = true;
            }
        }
    }
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    build_chain();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;
    scan s;
    memset(&s, 0, sizeof(s));
    s.count = 1 + data[0] % BLOCKS;
    s.stop_at = data[1];
    s.start_time = (uint64_t)time(NULL);
    s.scanner = btc_block_scanner_new(CHAIN, false);
    FUZZ_CHECK(s.scanner != NULL);
    s.w.group = btc_block_scanner_get_nodegroup(s.scanner);
    btc_block_scanner_set_blocks(s.scanner, chain_entry, s.count, on_block, &s);

    for (size_t pos = 2; size - pos >= STEP_SIZE; pos += STEP_SIZE) {
        do_step(&s, data + pos);
        check_requests(&s);
        is_over(&s);
    }

    /* Now honest peers come, one after the other. The peers of the input stay silent, and each round is longer
       than every timeout */
    const size_t first_honest = s.w.peer_count;
    const bool was_over = is_over(&s);
    for (int round = 0; round < BLOCKS + HONEST_PEERS && !is_over(&s); round++) {
        if (add_peer(&s.w, first_honest + HONEST_PEERS))
            send_hello(&s.w.peers[s.w.peer_count - 1]);
        serve(&s, first_honest);
        wait_for_answers(&s, LONG_TIME_S);
        serve(&s, first_honest);
    }
    FUZZ_CHECK(is_over(&s));
    /* an honest peer sends the block before the "pong", so the scan can't end with "not found" because of it */
    FUZZ_CHECK(was_over || btc_block_scanner_get_result(s.scanner) != BTC_SCAN_NOT_FOUND);

    free_peers(&s.w);
    btc_block_scanner_free(s.scanner);
    return 0;
}
