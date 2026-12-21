# Loader

`astraea-ingest` pulls validated ledgers from one xrpld node over gRPC (`GetLedger` with transactions and state changes, the same call Clio uses). The node is a convenient source, not an authority. Before anything is written:

- the transaction tree is rebuilt from the transactions and metadata, and its root must equal `transaction_hash` in the header;
- the header hash is recomputed, and the header's `parent_hash` must equal the hash of the ledger before it;
- the account-state tree is updated with the ledger's changes, and its root must equal `account_hash` in the header.

A ledger that fails any of these is rejected and the loader retries it. A node that lies can stall Astraea, but it can't put wrong data into it.

The loader walks each metadata object once to collect the accounts for the history index. It takes only the direct fields of `NewFields` on a created node or `FinalFields` on other affected nodes. A separate scan for unknown fields formats locations and computes transaction hashes only when it has something to report.

For hot history the writer checks the encoded ledger, compresses its transaction frame and buffers that frame with the changes record. Flushing a group still writes and syncs transaction data and its index before the changes and their index. A transaction tail without its changes stays invisible after a crash.

## Publishing history without a restart

The server re-reads the history directory in the background. A new cold group becomes visible in a fixed order: data files, segment manifests, index files, and the index manifest last. The API extends its range downward only through index manifests, and it reads index manifests before segments, so the advertised range never runs ahead of the data. `scripts/astraea-full-publish.py` follows this order when it publishes groups loaded from the archive.

The cold writer borrows the ledger headers, transactions and metadata through staged verification. It derives state changes from the last affected node of each object. It compares the two directory threading rules using the same parsed fields, then checks the selected encoding by decoding it back to the source changes. If neither rule restores the exact sequence, the writer stores the original patches. JC06 blocks of up to 4 MiB can use one spare helper from the shared worker budget. The writer assembles the blocks in ledger order and releases the output buffers after syncing the staged files. It verifies them against the source while sealing. The caller checks blocks itself and can share the work with up to seven idle helpers. A larger raw block limit keeps encoding and staged verification serial. See [Cold store](storage.md#cold-store) for details.

The cold index builder reads one block at a time through a private reader. It checks the ledger sequence and parent chain and retains the transaction counts, prefixes, storage ordinals and account postings needed to check the output. Accounts with one posting keep it inline. The builder sorts the prefix table in place, reads back all staged XTXH buckets and ledger starts, and verifies every encoded XACC list and paging offset against the postings. A failed check leaves the previous manifest and files in place.

## Full history from the XRPLA archive

A node can't serve ledgers it never had, so the deep past comes from the [XRPLA](https://xrpla-data.firstledger.net) publication. `astraea-xrpla fetch` downloads a range and checks it: the catalog signature (Ed25519, the key is pinned in the binary), digests of every directory and segment, transaction-tree roots against headers, and an unbroken parent-hash chain over the whole requested range. Then `astraea-state history-cold` writes cold segments, decoding every ledger back and comparing it with the input before keeping it, and `astraea-state history-cold-index` builds the indexes, checking the header chain again.

The archive doesn't carry state trees, so state changes in these segments aren't verified against `account_hash`. Nothing in the API serves them; only transactions and headers are used.

Where the loaded data is kept is described in [Storage](storage.md).
