/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Fuzz target for the download of a single block, the second half of netblock.c. The block is known by its
   hash, or by its height between two checkpoints: then the peer has to send all headers from the first
   checkpoint to the second one before anybody knows which block is the right one.

   The input starts with four bytes: an odd number for a download by height (otherwise by hash), the number of
   the block, and the numbers of the two blocks that are the checkpoints. Then the steps of the peers follow,
   fuzz_peers.h explains them. At the end honest peers come, and the peers of the input stay silent.

   What has to be true for every input:

   - The block that the application gets is the one it has asked for, with exactly the transactions and
     witnesses of the chain.
   - The hash of the block at a height is only used when the headers have reached the second checkpoint, and
     then it is the right one. No header of a peer can change that.
   - Every message to a peer is valid. An honest peer is only asked for what an honest peer has.
   - Until the end, the fetcher asks one peer that has completed the handshake, if there is one.
   - While one peer is asked, no other one can change something with a message. Headers change nothing when
     the hash of the block is known.
   - A peer has said "I don't have it" for every time that the fetcher has counted: it has sent no headers, or
     it has answered the "ping" that follows a request, but not the request.
   - A peer is replaced when it hasn't answered for more than two minutes, and not earlier.
   - With honest peers, the download ends with the block, whatever has happened before.

   The time of STEP_WAIT starts at the last request, so the clock has no influence. */

#include <btc/utils.h>

#include "fuzz_peers.h"

#define MAX_NOT_FOUND 3

typedef struct {
    world w;
    btc_block_fetcher* fetcher;
    int want; /* the number of the block */
    bool by_height;
    int claims;        /* how often a peer has said that it has nothing */
    bool sent_headers; /* in the step that is executed at the moment */
} fetch;

static void check_state(fetch* f)
{
    const btc_block_fetcher* fetcher = f->fetcher;
    collect_requests(&f->w);
    for (size_t i = 0; i < f->w.peer_count; i++) {
        peer* p = &f->w.peers[i];
        for (size_t j = 0; j < p->request_count; j++) {
            request* r = &p->requests[j];
            if (!r->is_new)
                continue;
            r->is_new = false;
            if (r->kind == REQUEST_HEADERS)
                FUZZ_CHECK(f->by_height && fetcher->start != NULL);
            else if (r->kind == REQUEST_BLOCK)
                FUZZ_CHECK(!fetcher->start && memcmp(r->data, chain_entry[f->want].hash, BTC_HASH_LENGTH) == 0);
        }
    }

    /* one peer is asked at a time, and the fetcher doesn't wait while there is one that it could ask */
    if (!fetcher->block && fetcher->not_found < MAX_NOT_FOUND) {
        bool can_ask = false, asks_one = false;
        for (size_t i = 0; i < f->w.peer_count; i++) {
            can_ask = can_ask || is_ready(&f->w.peers[i]);
            asks_one = asks_one || (is_ready(&f->w.peers[i]) && fetcher->node == f->w.peers[i].node);
        }
        FUZZ_CHECK(fetcher->node ? asks_one : !can_ask);
    }

    if (!fetcher->start)
        FUZZ_CHECK(memcmp(fetcher->hash, chain_entry[f->want].hash, BTC_HASH_LENGTH) == 0);
    FUZZ_CHECK(fetcher->not_found >= 0 && fetcher->not_found <= MAX_NOT_FOUND && fetcher->not_found <= f->claims);
    if (fetcher->block) {
        uint32_t height;
        FUZZ_CHECK(!fetcher->start && fetcher->not_found < MAX_NOT_FOUND);
        check_block(fetcher->block, f->want);
        FUZZ_CHECK(btc_block_get_height(fetcher->block, &height) && height == (uint32_t)f->want + 1);
    }
}

static bool is_over(const fetch* f)
{
    if (!f->fetcher->block && f->fetcher->not_found < MAX_NOT_FOUND)
        return false;
    check_all_closed(&f->w);
    return true;
}

/* What a real node does. A peer that has sent wrong headers before is asked to continue after them: then it
   answers with the first headers of its chain, like Bitcoin Core. This never happens to an honest peer */
static void answer(fetch* f, peer* p, size_t which, int max_headers, enum form form, size_t position, bool honest)
{
    request r;
    if (!take_request(p, which, &r))
        return;
    const int b = find_block(r.data);
    switch (r.kind) {
    case REQUEST_BLOCK:
        send_block(p, b, form, position);
        break;
    case REQUEST_HEADERS:
        /* an honest peer knows the block, and it isn't the last one */
        FUZZ_CHECK(!honest || (b >= 0 && b + 1 < BLOCKS));
        if (form == FORM_RIGHT && b >= 0 && b + 1 < BLOCKS && is_connected(p))
            mark_answered(p, REQUEST_HEADERS, r.data);
        f->claims += send_headers(p, r.data, b + 1, max_headers, form, position);
        f->sent_headers = true;
        break;
    default: {
        const int not_found = f->fetcher->not_found;
        f->claims += !r.answered && is_connected(p);
        receive(p, BTC_MSG_PONG, r.data, NONCE_SIZE);
        FUZZ_CHECK(!r.answered || f->fetcher->not_found == not_found);
        break;
    }
    }
}

/* The periodic check of the fetcher, this number of seconds after its last request. Only the peer that was asked
   then can be too late: the next one gets its request now */
static void wait_for_answer(fetch* f, uint64_t seconds)
{
    btc_node* asked = f->fetcher->node;
    uint64_t now = f->fetcher->request_time + seconds;
    if (!asked || is_over(f))
        return;
    f->w.group->periodic_timer_cb(asked, &now);
    FUZZ_CHECK((f->fetcher->node == asked) == (seconds <= MAX_RESPONSE_TIME_S));
}

static void do_step(fetch* f, const uint8_t* data)
{
    const step st = read_step(data);
    world* w = &f->w;
    if (st.kind == STEP_ADD) {
        /* the fetcher doesn't connect to anybody after the end */
        if (!is_over(f))
            add_peer(w, MAX_PEERS);
        return;
    }
    if (w->peer_count == 0)
        return;
    peer* p = &w->peers[st.peer % w->peer_count];

    /* while one peer is asked, no other one can change something with a message */
    btc_block_fetcher before;
    const bool is_message = st.kind == STEP_ANSWER || st.kind == STEP_BLOCK || st.kind == STEP_HEADERS ||
                            st.kind == STEP_OTHER;
    const bool was_asked = f->fetcher->node == p->node;
    memcpy(&before, f->fetcher, sizeof(before));
    f->sent_headers = false;

    switch (st.kind) {
    case STEP_HELLO:
        send_hello(p);
        break;
    case STEP_ANSWER:
        answer(f, p, st.a, 1 + st.b % MAX_HEADERS, st.form, st.position, false);
        break;
    case STEP_BLOCK:
        send_block(p, st.a % BLOCKS, st.form, st.position);
        break;
    case STEP_HEADERS:
        f->claims += send_headers(p, NULL, st.a % BLOCKS, 1 + st.b % MAX_HEADERS, st.form, st.position);
        f->sent_headers = true;
        break;
    case STEP_WAIT:
        wait_for_answer(f, st.a);
        break;
    case STEP_CLOSE:
        close_connection(p);
        break;
    default:
        send_other(p, st.a, st.b);
        break;
    }
    const bool same = memcmp(&before, f->fetcher, sizeof(before)) == 0;
    FUZZ_CHECK(!is_message || was_asked || !before.node || same);
    /* headers are only read as long as the hash of the block is unknown */
    FUZZ_CHECK(!f->sent_headers || before.start || same);
}

/* the honest peers answer everything, in the right order, until nothing is left */
static void serve(fetch* f, size_t first_honest)
{
    for (bool busy = true; busy;) {
        busy = false;
        check_state(f);
        for (size_t i = first_honest; i < f->w.peer_count; i++) {
            peer* p = &f->w.peers[i];
            while (p->request_count > 0) {
                answer(f, p, 0, MAX_HEADERS, FORM_RIGHT, 0, true);
                busy = true;
            }
        }
    }
}

static void hash_to_text(const uint8_t* hash, char text_out[2 * BTC_HASH_LENGTH + 1])
{
    utils_bin_to_hex(hash, BTC_HASH_LENGTH, text_out);
    utils_reverse_hex(text_out, 2 * BTC_HASH_LENGTH);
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
    if (size < 4)
        return 0;
    fetch f;
    char start_text[2 * BTC_HASH_LENGTH + 1], end_text[2 * BTC_HASH_LENGTH + 1];
    btc_checkpoint start, end;
    memset(&f, 0, sizeof(f));
    f.fetcher = btc_block_fetcher_new(CHAIN, false);
    FUZZ_CHECK(f.fetcher != NULL);
    f.w.group = f.fetcher->nodegroup;
    f.want = data[1] % BLOCKS;
    f.by_height = (data[0] & 1) != 0;
    if (f.by_height) {
        /* the block with the number b has the height b + 1 */
        const int a = data[2] % BLOCKS, b = data[3] % BLOCKS;
        const int first = a < b ? a : b, last = a < b ? b : a;
        memset(&start, 0, sizeof(start));
        memset(&end, 0, sizeof(end));
        hash_to_text(chain_entry[first].hash, start_text);
        hash_to_text(chain_entry[last].hash, end_text);
        start.height = (uint32_t)first + 1;
        start.hash = start_text;
        end.height = (uint32_t)last + 1;
        end.hash = end_text;
        const bool between = btc_block_fetcher_set_height(f.fetcher, &start, &end, (uint32_t)f.want + 1);
        FUZZ_CHECK(between == (f.want >= first && f.want <= last));
        /* at a checkpoint, the hash is known without headers */
        FUZZ_CHECK(!between || (f.fetcher->start == NULL) == (f.want == first || f.want == last));
        if (!between) {
            btc_block_fetcher_free(f.fetcher);
            return 0;
        }
    } else {
        btc_block_fetcher_set_hash(f.fetcher, chain_entry[f.want].hash);
    }

    for (size_t pos = 4; size - pos >= STEP_SIZE; pos += STEP_SIZE) {
        do_step(&f, data + pos);
        check_state(&f);
        is_over(&f);
    }

    /* Now honest peers come, one after the other. The peers of the input stay silent, and each round is longer
       than the timeout. The fetcher asks one peer at a time, the oldest connection first */
    const bool was_over = is_over(&f);
    const size_t first_honest = f.w.peer_count;
    const int not_found = f.fetcher->not_found;
    for (int round = 0; round < MAX_PEERS + HONEST_PEERS + 2 && !is_over(&f); round++) {
        if (add_peer(&f.w, first_honest + HONEST_PEERS))
            send_hello(&f.w.peers[f.w.peer_count - 1]);
        serve(&f, first_honest);
        wait_for_answer(&f, LONG_TIME_S);
        serve(&f, first_honest);
    }
    FUZZ_CHECK(is_over(&f));
    FUZZ_CHECK(was_over || (f.fetcher->block && f.fetcher->not_found == not_found));

    free_peers(&f.w);
    btc_block_fetcher_free(f.fetcher);
    return 0;
}
