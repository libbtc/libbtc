# Network (experimental)

`libbtc_net` is experimental, and its API is going to change. It checks the headers and the transactions of each block, but it is not a full node: it can't tell if a transaction is valid, only that miners have put work into its block. So a payment needs confirmations.

By default, all peers come from DNS seeds. Whoever controls them can hide new blocks. If you have a node of your own, pass its address instead of `NULL` in the examples below, then no DNS seed is asked. The [security review](../SECURITY_REVIEW.md#08-the-network-client) describes the checks, and what is missing.

## Downloading a single block

`netblock.h` of `btc_net` gets one block, without a scan and independent of the SPV client:

```c
btc_block_fetcher* fetcher = btc_block_fetcher_new(&btc_chainparams_main, false);
btc_node_group_add_peers_by_ip_or_seed(fetcher->nodegroup, NULL); /* random nodes */
btc_block_fetcher_set_hash(fetcher, hash);
if (btc_block_fetcher_run(fetcher) == BTC_FETCH_OK)
    printf("%u transactions\n", (unsigned int)fetcher->block->txs->len);
btc_block_fetcher_free(fetcher);
```

* The hash proves that the block is the right one. The transactions are compared with the merkle root, and the witnesses with the commitment in the coinbase transaction.
* The hash has to come from a source you trust, for example from the headers of the SPV client: `headers_db->get_hash` returns the hash at a height.
* On mainnet, a height up to the last checkpoint is enough (`btc_find_checkpoints` and `btc_block_fetcher_set_height`). At most 20,160 headers, from one checkpoint to the next, prove which block it is.
* `btc_block_fetcher_run` returns after the download. An application that has its own event loop can't use it yet.

## Downloading many blocks

`blockscan.h` of `btc_net` downloads a list of blocks from four nodes at the same time, for example to search them for the transactions of a wallet. The list comes from the headers:

```c
btc_spv_client* client = btc_spv_client_new(&btc_chainparams_main, false, false);
client->headers_only = true;            /* and stop it in the callback sync_completed */
client->oldest_item_of_interest = time; /* start at the last checkpoint before */
btc_spv_client_load(client, "headers.db");
btc_spv_client_discover_peers(client, NULL);
btc_spv_client_runloop(client);
size_t count;
btc_chain_entry* blocks = client->headers_db->get_chain(client->headers_db_ctx, height, &count);

btc_block_scanner* scanner = btc_block_scanner_new(&btc_chainparams_main, false);
btc_node_group_add_peers_by_ip_or_seed(btc_block_scanner_get_nodegroup(scanner), NULL);
btc_block_scanner_set_blocks(scanner, blocks, count, on_block, NULL); /* on_block(ctx, position, block) */
enum btc_scan_result result = btc_block_scanner_run(scanner);
```

* `on_block` is called once per block, in the order of the list. The block was compared with its hash before, including the witnesses.
* A node that is too slow, sends something wrong or doesn't have a block is replaced. If all of them fail, `btc_block_scanner_run` returns an error, and the application can continue later with the next height.
* At most 16 blocks are in memory at the same time.
* The SPV client can download blocks itself, too. It uses one node at a time and doesn't remember which blocks the application already knows, so it is made for programs that wait for new blocks.
