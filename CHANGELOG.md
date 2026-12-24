# Changelog

## Unreleased

- `astraea-ingest` uses jemalloc on Linux. glibc's allocator kept the memory that answers freed, and the public server grew by about 3 GB a day, to 14 GB in three and a half days. In a 50-second test with 8 clients reading history the process held 0.6 GB instead of 1.9 GB, at the same speed. Building needs `make` next to the C compiler.

## 0.7.5

- Web pages can call the public listeners straight from a browser: every answer there, refusals included, carries `Access-Control-Allow-Origin: *`, and `OPTIONS` gets a preflight answer that costs the client nothing. The listeners of `--api-addr` don't send these headers.
- `--public-old-state`: public listeners can answer state queries for ledgers before the snapshot from the version index (`--old-state`). It needs `--max-requests` and `--work-ms`, so that a client pays for the cold blocks its request decompresses. Off by default. On mainnet, over 500 requests at random ledgers since 2013, `account_info` took 8 to 10 ms at the median and 60 ms at p95, `account_lines` and `account_objects` with a limit of 200 about 30 and 145 ms, and the first 400 trust lines of the largest accounts up to 0.4 s. The 360 of those answers compared with Clio were all the same.
- Evidence packages name the cryptographic algorithms they rest on (`algorithms`). `witness-verify` refuses a package that names one it does not know, and its report lists the algorithms it checked. Earlier verifiers read the new packages as before.
- [docs/cryptography.md](docs/cryptography.md) and a CycloneDX bill of materials (`docs/cbom.json`) list every algorithm in use and what a quantum computer would change.
- Packaging: releases carry Linux binaries with checksums and a container image; `contrib/systemd` has example units.
- `scripts/astraea-history-bench.py` times history reads the way the 0.7.2 numbers were taken, and [docs/proof.md](docs/proof.md) shows how to check a proof from the public endpoint yourself.

## 0.7.2

History reads take less time, CPU and memory. Measured on mainnet on the host of the public endpoint on 2026-12-20, 0.7.1 against 0.7.2, each with a mix of 660 requests it had not seen before: transactions by hash and by CTID, expanded ledgers, and three pages of `account_tx` from random points of history for four accounts.

| | 0.7.1 | 0.7.2 |
|---|---|---|
| `tx` by hash, median / p99 | 20.5 / 29.3 ms | 4.3 / 16.5 ms |
| `tx` by CTID, median / p99 | 2.0 / 5.6 ms | 0.17 / 3.0 ms |
| `account_tx` first page, median / p99 | 14.1 / 98 ms | 8.8 / 64 ms |
| `account_tx` next pages, median / p99 | 13.4 / 133 ms | 7.1 / 47 ms |
| expanded `ledger`, median / p99 | 5.0 / 8.4 ms | 3.1 / 4.8 ms |
| 8 clients for 30 s, requests per second | 906 | 1,509 to 1,831 |
| CPU per request under that load | 15.3 ms | 4.0 to 6.0 ms |
| server memory after that load | 10.2 GB | 4.4 to 5.7 GB |

All 721 answers to the same requests were byte for byte the same as before. The full Clio check against Clio 2.9 gave 823 answers the same and 3 known differences; the other 2 do not come from the code (s2.ripple.com holds ledger 32570, which this server does not, and one answer from s2 that matched on a second try).

- `ledger_data`: a page that has used half of the request's time ends early with a marker, which may sit on a deleted key, and such a marker is accepted on the next page. On mainnet a run of deleted order book directories took longer than the 10 s request limit, so pages above 192 entries ended with `tooBusy` and a full walk of the state never finished.
- Metrics: the history coverage gauges (`astraea_history_first_ledger` and the rest) appear only once the server knows its history range. Just after a start they read 0, and an alert took the change from 0 to the real first ledger for lost history.
- serde 1.0.230 and ecdsa 0.17.1 replace versions that were yanked from crates.io.
- The JC06 read path:
  - Pages that span more segments than the open-file limit read available segments first. Under block cache pressure, single transaction reads can decode a prefix of a checked JC06 part. Small checked samples can survive eviction within the existing reserve.
  - Ordinary local RPC requests reuse reader threads. Each listener group releases idle readers after ten seconds. Rendered rows now use a smaller cache and limit replacements during scans.
  - Sealed JC06 reads fetch the shared section and the requested parts. Header lookups can read the header column directly and reuse checked headers under memory pressure. Complete transaction ID lists can also survive eviction within the same reserve. The in-memory decoder packs common instructions into four bytes and keeps four explicit change kinds per byte. Repeated point reads can reuse decoded transaction bytes within the block budget.
  - Cold index builds use one private block at a time. They check transaction fingerprints, ordinals, ledger boundaries, account postings and paging offsets before publication. The formats are unchanged.
  - Cold history can reuse helper threads, small windows of immutable transaction indexes and a bounded set of verified positions. Long account lists use sparse checkpoints and bounded reads for paging. Every transaction lookup by hash still checks the full ID against the selected bytes.
  - Cold segment creation borrows the source ledger bodies and reuses parsed metadata and compression buffers. It compares the staged archive with the input while sealing it. Existing archives and indexes need no conversion.
  - Repeated network requests for transaction details, account history and expanded ledgers can reuse checked rows and complete sets of decoded inputs within a bounded memory budget. Confirmation, pagination, filters and per-request limits still apply.
  - Faster transaction lookups by hash and CTID. Hot reads share checked transaction frames and can reuse sorted IDs and metadata positions. Cold reads decode the candidate transaction when the index gives its position. CTID searches check the request deadline.
  - Large account queries read directory keys and trust lines directly from the stored bytes. State and cold history share a limit on helper threads. `ledger_data` scans adjacent keys and skips long version chains.
  - `account_tx`, expanded `ledger` and `book_changes` spend less time building intermediate JSON. WebSocket sessions share the bytes of each notification. `account_info` and `feature` reuse protocol definitions while reading activation flags at the requested ledger.
  - Fully prepared archive blocks release compressed input and compiler tables. Part compilation uses compact document offsets and stores short key arguments inline.
  - Hot history buffers compressed transaction frames while a group fills. Account indexing and checks for unknown fields walk nested metadata in one pass each. Existing history files and indexes remain readable without a conversion.

## 0.7.1

- `gateway_balances`, `account_currencies` and `noripple_check` of a large issuer are about three times faster. The RLUSD issuer's owner directory holds about 105,000 entries on 3,300 pages; its `gateway_balances` took 1.15 s on the server itself and takes 0.28 to 0.41 s now. Compared on the same ledger with Clio 2.9 at s2.ripple.com, with one network round trip (TCP connect, 131 ms) taken off Clio's times, Clio answered the three methods in 0.50 to 0.72 s, and every answer was the same.
  - A long directory walk reads its pages ahead in parallel. xrpld numbers a new page after the last one, so the root's `IndexPrevious` bounds the page numbers. Short walks, such as one page of `account_lines`, read as before.
  - `get_many` checks the snapshot once per call, not once per key, and reads on half the cores, from 6 to 16 threads (it was 6).
  - Trust lines are read straight from their binary form instead of through JSON. A test checks that both reads agree.
- Answers follow Clio 2.9, which s2.ripple.com runs now:
  - `ledger` with `expand` adds the synthetic `nftoken_ids`, `nftoken_id` and `offer_id` to NFT transactions, as `tx` and `account_tx` already did.
  - `urlgravatar` in `account_info` and `ledger_entry` is an https link.
  - `account_objects` walks the NFT pages only when its `type` filter can keep them. Before, the pages took up part of `limit` for any type, so a page of tickets could hold one ticket fewer than Clio's.
- The 0.6.7 notes compared the 0.8 s of that release with 1.0 s for Clio, but the Clio figure included the network round trip to s2.ripple.com. That comparison is removed.

## 0.7.0

0.7.0 closes the 0.6 line. The code is that of 0.6.7; what is new is that the version index over the whole mainnet history has been built and checked, so a server can answer state at any ledger back to 32571.

- The index over mainnet covers ledgers 32571 to 107874182 and takes 106 GB in 256 buckets. `astraea-state history-state-index` built it in 14 hours on the host that runs the public endpoint, with its memory held under 16 GB, beside the running server, and its own check of every file it wrote passed in 79 s. `astraea-ingest --old-state` serves it on your own listeners; public listeners still answer `lgrNotFound` before the state snapshot.
- Run a long build like this one as a systemd scope (`systemd-run --scope`), not as a transient service: an unattended upgrade restarts services whose libraries changed, and a restarted build starts over.
- The README and the roadmap describe 0.6 and 0.7: every public method of Clio 2.8, xrpld 3.5.0, and state at any ledger.

Compared with Clio 2.8 on mainnet, the full Clio check after 0.6.7: 807 answers the same, 4 known differences, none else.

## 0.6.7

Fixes from running 0.6.6 on mainnet: requests that ran past their limit, a state cache that was too small, and a version index build that ran out of memory.

- `book_offers` for the RLUSD/XRP book kept a worker at 100% CPU for 94 s and then answered `tooBusy`. A busy book leaves a long trail of quality directories that were created and deleted again, and the walk went through all of them, checking the request's limit only between directories. At the state tree's ledger it now reads only the live keys; at other ledgers it checks the limit on every key, and from the state snapshot on it reads the versions in one forward pass instead of a seek per key. A `ledger_data` page checks the limit while skipping deleted keys too.
- The state database had fjall's default block cache of 32 MiB, so nearly every read copied a block from the page cache and checked it again. It now has 2 GiB. `gateway_balances` and `account_currencies` of the RLUSD issuer took 4.2 s, close to the 5 s limit of the public door; they take 0.8 s now. The server's own memory grows by about as much as the cache holds.
- Reads of a large owner directory, the walk over owned objects, `mpt_holders` and the object scan behind proofs now check the request's limit; an exceeded limit in a proof is `tooBusy`, not `noEvidence`.
- `serde_json` 1.0.157 for RUSTSEC-2026-0649, -0650 and -0659; `cargo deny check` is clean with an empty ignore list.
- `astraea-state history-state-index` sorted each bucket whole in memory. Two mainnet buckets hold 30 GB of pairs each, and the build was killed past its 40 GB limit. A bucket larger than `--spill-after` pairs is now split by the next key byte and sorted in parts; the index is the same byte for byte. The build also gives back the memory of pairs it has written to disk and keeps 256 MiB of cold blocks instead of 4 GiB, since it reads each block once.
- The Clio check stopped with `KeyError` on a ledger with an AMM pool that has XRP on one side.

The full Clio check against public Clio on mainnet after these changes: 807 answers the same, 4 known differences, none else.

## 0.6.6

0.6.5 was not released on its own: everything below, including the changes deployed and pushed under that number, is part of 0.6.6.

xrpld 3.5.0. Astraea reads the binary format of xrpld 3.5.0 and knows its amendments:

- `definitions.json` is the `server_definitions` of an xrpld 3.5.0 node: 19 new fields (among them `YieldUnrealized` and `AssetsDeployed` of vaults, the key epochs and mirror keys of confidential MPTs, `ProposedTransaction`, `ProposalID` and the WASM gas fields), the `TransactionProposal` object, the transactions `ConfidentialMPTMirrorUpdate`, `ConfidentialMPTHolderKeyUpdate`, `TransactionProposalCreate` and `TransactionProposalCancel`, and eight result codes. Before, a ledger with any of them was stored and proved as usual but could not be shown as JSON. Nothing was removed or renumbered, so every ledger reads as before.
- `feature` lists the five new amendments, `Cosign`, `SmartEscrow`, `LendingProtocolV1_2` and `ConfidentialMPTKeyRotation` (not supported by 3.5.0) and `fixCleanup3_5_0` (supported), in the order of 3.5.0's `features.macro`. Clio 2.8 does not know them; the feature test and the Clio check count them as the known difference they are.
- Transaction streams name the new result codes with xrpld 3.5.0's messages.
- The gRPC definitions the loader uses did not change in 3.5.0.
- xrpld 3.5.0 also reworked some of its own RPC handlers, `account_currencies` and `noripple_check` among them. Astraea answers these as Clio 2.8 does, and Clio does not use xrpld's handlers.

A review of the whole code base after 0.6.1: answers that differed from Clio, what an anonymous client could cost the server, what a crash in the middle of a write could leave behind, and what the verifier accepted. Most items have a test; the ones that need a client hanging up mid-request or a stalled socket do not.

New methods. Astraea now serves every public method Clio 2.8 serves; these thirteen used to answer `unknownCmd`:

- `account_currencies`, `account_channels`, `deposit_authorized` (with `credentials`), `gateway_balances`, `noripple_check` and `transaction_entry`, at any ledger with state (`transaction_entry` over the full range);
- `book_offers`, `amm_info` and `get_aggregate_price`, which compute amounts: funded offers, pool balances, price means, deviations and medians. They use a port of xrpld's `Number` and `STAmount` arithmetic as Clio 2.8 runs it (libxrpl 3.3.0: 19-digit mantissas, rounding to nearest). A test compared the port with xrpld 3.3.0's own `Number.cpp` on 1.2 million random additions, subtractions, products, quotients, square roots, roundings to an integer and to 16 digits, with no difference;
- `ledger_index` (the last ledger closed before a date) and `random`, answered locally;
- `ledger_closed` and `channel_verify`, forwarded to a node, as Clio does.

The Clio check covers them. Against public Clio on devnet, 548 `book_offers` requests over all 274 books in a ledger, 36 of them with partly funded offers, gave the same answers, as did `amm_info` and `get_aggregate_price` on every AMM and oracle tried (9 and 41 requests in the full check run), and the other methods on 173 requests. Two `book_offers` error messages differ from public devnet Clio, which runs 2.9 and reworded them; they are the messages of Clio 2.8.0 on mainnet.

Answers, compared with public Clio:

- `delivered_amount` is `unavailable` for a payment without `DeliveredAmount` in a mainnet ledger before 4594095, as in rippled and Clio; Astraea gave the `Amount`. This touches `ledger`, `tx` and `account_tx` on ledgers of 2013 and early 2014. The Clio check found it on ledger 970010.
- `tx` checks `min_ledger` and `max_ledger` as Clio does: both must be unsigned integers, `invalidLgrRange` when they are out of order, `excessiveLgrRange` when more than 1000 apart, and `searched_all` beside `txnNotFound`, true when the whole window is on this server. They were ignored.
- A `ledger_hash` wins over a `ledger_index` given beside it, as in Clio; Astraea answered `lgrNotFound` when the two named different ledgers. A negative `ledger_index` is a missing ledger (`lgrNotFound`), not a malformed one.
- `ledger` refuses `full: true` and `accounts: true` with `notSupported` and anything but a boolean there with `invalidParams`, as Clio does; they were ignored.
- `nft_history` answers `ledgerIndexMalformed` for a malformed `ledger_index` instead of ignoring it.
- A Number field keeps every digit of its mantissa, as xrpld 3.4 and Clio 2.9 write it. Astraea printed a Number in the small mantissa range, 16 digits, where xrpld uses the large one, 19 digits: a devnet loan's `PeriodicPayment` came out as `333333.6250635711` instead of `333333.6250635711767`, and a vault's `AssetsTotal` of `50000000000000007` as `5e16`. Values of up to 16 digits were and stay the same. The stored bytes were always right, so binary answers and proofs did not change; the JSON of every method that shows an object, a transaction or metadata did: `ledger_entry`, `ledger_data`, `account_objects`, `vault_info`, `tx`, `account_tx`, `ledger` with expanded transactions, and the transactions sent to `subscribe` clients. The Clio check against public Clio on devnet found it on 38 of 40 loans; on devnet, 3817 of 110370 Number values of all vaults, loan brokers and loans differed from xrpld before the change and none after. A test compares the text with what xrpld's own `Number.cpp` prints for 3638 mantissa and exponent pairs (1 to 19 digits, both signs, zero, scientific notation, the ends of both ranges), and the Number fields of 134 devnet objects and 17 transactions with xrpld's JSON.
- `account_info` shows `disallowIncoming*`, `allowTrustLineClawback` and `allowTrustLineLocking` in `account_flags` only when the amendment that brought the flag is in the ledger's Amendments object, as Clio does. On mainnet nothing changes; on a network started by an xrpld that had already retired DisallowIncoming and Clawback, Clio leaves those flags out, and Astraea now does too.
- `ledger` with `owner_funds` adds to each OfferCreate what its account holds of what it offers, as Clio does (inside the transaction with `api_version` 1, beside `tx_json` with 2); `ledger` with `diff` lists every object the ledger changed, by key, with the object after the change (JSON, or hex with `binary`) and an empty string for one it deleted. Both were ignored.
- `ledger` takes `transactions`, `expand`, `binary`, `owner_funds`, `diff` and `queue` only as booleans, as do `deletion_blockers_only` of `account_objects`, `ignore_default` of `account_lines`, `out_of_order` of `ledger_data` and `binary` and `include_deleted` of `ledger_entry`; anything else, numbers and `null` included, is `invalidParams`, as in Clio. They were read loosely.
- `api_version` must be a number: `"1"` as a string is `invalid_API_version`, as in Clio and xrpld.
- `ledger_entry` without a selector answers `unknownOption`, as Clio does, instead of `invalidParams`.

The public door:

- Metrics are labelled only with methods the server knows. A made-up method name that got any error but `unknownCmd` (a wrong `api_version`, `slowDown`) used to become a label of its own, so the series, the memory behind them and `/metrics` could be grown without bound.
- A request's slot is held until its work ends. When an HTTP client hung up, the slot was freed while the work went on, so the limits on concurrent work did not hold against clients that connect, ask and leave.
- A public WebSocket session with no subscription and no request for 5 minutes, or with no frame at all for 15, is closed, and a write to a client that does not read gives up after 30 seconds. Idle sessions could hold all the public session slots.
- Text that is not JSON is charged to the client's budget and only its first 128 characters are echoed back; a body that is not an object is charged too.
- An IPv6 client is limited by its /64, not by each address in it.
- `account_tx` with a range bound no longer gets `Cache-Control: immutable`: with `api_version: 1` the range wins over the ledger given beside it and runs to the moving tip.
- Forwarding to the node stops for all clients only when no node can be reached, not when one request got no usable answer; `full` and `accounts` are not passed on with a forwarded `ledger`; the forward cache drops expired entries and skips very long keys.
- A forwarded request carries a `limit` the node would allow a client that is not its admin (`account_lines`, `account_objects` and the like up to 400, `book_offers` 100, NFT offers 500, `ledger_data` 256 in JSON and 2048 in binary). A node that takes Astraea for its admin accepts any limit, so a client asking about the current ledger could have it page through as much as it liked.
- Catching up after a confirmation lag waits for subscriber queues to drain between ledgers instead of dropping subscribers that were keeping up.
- The accounts one session subscribes to are capped on every listener.

The loader:

- The confirmation window follows the ledger a fifth of the validators on the lists now in effect have reached. Before, one validation from any key ever listed, with a far-future sequence, moved the window, and confirmation stopped until a restart.
- Validations from unknown keys have their own room per ledger and cannot use up the room of listed validators.
- An evidence anchor is written only when the raw validations kept for it reach quorum, and raw validations are kept as long as the checked ones (4096 ledgers, about 50 MB). A loader more than 512 ledgers behind the stream used to write empty anchors, and proofs in that window answered `noEvidence`.
- The validations stream reconnects quickly again after a session that stayed healthy for 5 minutes; after six disconnects every reconnect used to wait a minute.
- A ledger the node is still validating is asked for again after a second and is not counted in `astraea_ingest_missing_retries_total`. The loader can ask for the newest ledger a moment before the node has validated it; that waited 30 seconds and looked like a ledger gone from the node's history. After 30 such answers in a row it counts as missing again.
- The tree-history backfill tries again after a failure, as the NFT one does.
- The NFT index of a store whose history starts late is seeded from its state. A backfill try that ran while the history was still empty left a mark below the first ledger of the history and waited for those ledgers forever (a devnet instance logged it every ten minutes); now such a try writes nothing, and a mark below the history is dropped.

History and its tools:

- `history-convert` names its change files `.new` only after they verify, so `history-swap` cannot install a failed or unfinished conversion.
- A hot segment left empty by a crash at its creation is skipped at start instead of failing the directory; the new files are synced.
- Cold segments, cold index partitions and the version index are staged and renamed so that a crash at any point of a rewrite, a recode or a rebuild leaves a directory that opens; an interrupted recode is finished on the next run. A segment or partition whose files match no manifest is skipped with a warning instead of failing the directory.
- A cold segment or index partition replaced under the same first ledger is re-read by a running server.
- A failed directory scan keeps the previous set of segments instead of installing an empty one.
- The legacy block reader checks offsets and lengths from disk before using them.

Proofs, the validation archive and the block decoder:

- A transaction proof whose path is longer than a key is rejected; it used to panic the verifier.
- Validations and manifests must be in canonical form: minimal field headers, fields in order, no field twice. A package of real validations from the public endpoint verifies as before.
- `witness-verify quorum` uses, for each publisher, the newest list in effect at the ledger time (a pending or expired list was used), does not assess a ledger when a publisher has no list (the UNL silently shrank), and takes the Negative UNL only from the flag ledger just before the ledger.
- The archive journal rolls a partial write back before trying again (a retry after a full disk repeated the whole buffer behind a torn record), treats a zero-filled tail as torn, and a crash between the last two steps of sealing no longer stops the archiver at start. One oversize record during warm-up no longer discards the records buffered with it.
- The block decoder bounds the transaction and patch counts of a block in total before it allocates.

Speed:

- A `ledger` answer with expanded transactions costs about a quarter less processor time: 235 to 175 microseconds per request in JSON and 137 to 110 in binary, on a devnet instance, 60000 requests over 460 ledgers, three runs each. The answer is moved into the response instead of being copied, the response is written straight into one buffer, each thread remembers the account addresses it encoded last, hashes and blobs are written as hex through a table, and a field is named through an index instead of a hash. The same code serves `tx`, `account_tx` and the transaction streams. The answers are unchanged: the Clio check passes as before.
- A `ledger` answer with expanded transactions in JSON writes each transaction and its metadata from their binary form straight into the answer, without building a `serde_json` tree for them and dropping it afterwards. On the same devnet instance, 40000 requests over 400 ledgers, three runs each: 182 to 101 microseconds of processor time per request with `api_version` 2, 182 to 95 with version 1; binary answers stay at 111. The answers are the same byte for byte after parsing: 800 answers with 2980 transactions compared before and after, and the text of 120106 mainnet transactions and metadata from 700 ledgers between 2013 and today compared with the tree's (an ignored test, `text_objects_match_object_on_a_sample`, repeats this on any sample). `account_tx` (both API versions) and `tx` (version 2) take the same path: 960 to 565 microseconds per `account_tx` page of up to 50 transactions and 74 to 57 per `tx`, on the same instance; 1712 answers with 10180 transactions were the same before and after. A transaction that needs synthetic NFT fields or a created issuance's ID, `tx` in version 1, binary answers and the streams still build the tree.

The release binary keeps its symbol table (debug info is still stripped), so a running server can be profiled.

## 0.6.1

- `account_lines`, `account_mptokens` and `account_mptoken_issuances` answer a malformed `account` with the message `Account malformed.`, as Clio does for these three methods, instead of `accountMalformed`, which Clio keeps for `account_info` and `account_objects`. The error code (`actMalformed`, 35) was already the same. The full Clio check after the 0.6.0 deployment found it; a test pins the message, and the check now sends a malformed account to all three.
- The Clio check counts the `type` field of Clio's `badFeature` answer, for an amendment newer than Clio's libxrpl, as the known difference it is.

## 0.6.0

- An `Asset` (or any Issue field) holding an MPT now gives the right `mpt_issuance_id`. xrpld stores the issuance sequence of such an Issue little-endian, and Astraea put those bytes into the MPTID as they were, so a Vault with an MPT asset showed `D6100200...` where xrpld and Clio show `000210D6...`. This touched `ledger_entry`, `account_objects`, `ledger_data`, transactions and metadata with an MPT `Asset`, `book_changes`, and the `mpt_issuance_id` filter of `account_tx` for such fields. Found by comparing object histories with xrpld's metadata on devnet; a test pins it on that Vault's bytes.
- Batch transactions (XLS-56), enabled on mainnet with BatchV1_1 and fixBatchV1_2, were already stored, indexed and answered like Clio: `tx`, `account_tx`, `ledger` and `proof_tx`, for the Batch and for each inner transaction. A test now pins this down on two real mainnet Batches and three of their inner transactions, against the answers of public Clio. Before the test, 268 answers on 29 random ledgers since mid-October, hot and cold, matched public Clio, and `witness-verify evidence` accepted a `proof_tx` package for an inner transaction.
- Vaults, loan brokers and loans (XLS-65, XLS-66), with the fields of closed vaults from LendingProtocolV1_1, are answered like Clio 2.8 in `account_objects` (each `type` and `deletion_blockers_only`) and `ledger_entry` (by `vault`, `loan_broker` and `loan` selectors, by index, in binary, and the errors). A test checks 26 answers against public Clio on a real devnet loan broker, its vault and a loan, and decodes the LoanSet, LoanBrokerSet, VaultCreate and VaultDeposit that made them, including the LoanSet's `CounterpartySignature`. On mainnet, `Delegate` and `Credential` objects matched public Clio in `ledger_entry` and `account_objects`. As in Clio, a `Loan` blocks deleting the borrower's account and a `Vault` doesn't; xrpld's own list has it the other way round.
- `account_mptoken_issuances` and `account_mptokens` list an account's MPT issuances and balances, as in Clio 2.7, with each flag spelled out and UInt64 amounts as base-10 strings. A test checks them against public Clio on an issuer and a holder from devnet and from mainnet. `mpt_issuance_id` is the 24-byte MPTID, as Clio 2.9 gives it; Clio 2.8 gave the issuance object's key, and the test checks that this key is the one of our MPTID.
- `account_tx` takes `tx_type` and `mpt_issuance_id` filters, as in Clio 2.8: a transaction stays if it touched an MPToken or MPTokenIssuance of that issuance, or names it in its own fields. A test on the mainnet history of an MPT holder and an issuer keeps the same transactions as public Clio.
- `scripts/astraea-clio-check.py` checks a running Astraea against a local or public Clio with one command: requests built from random ledgers for every Clio method Astraea serves, in both API versions, JSON and binary, with filters, second pages and malformed requests, compared in full, with a report and an exit code. [Running](docs/running.md#comparing-with-clio) describes it.
- The check has a `lending` group with the requests of a lending dashboard in its own shapes (type-filtered `ledger_data` pages for vaults, loan brokers and loans, each object by ID, the ledgers that changed them, `feature`). On mainnet, the pages and lookups matched public Clio. [API](docs/api.md#lending-dashboards) describes what such a service asks, why a type-filtered `ledger_data` walk is a sample and not a list on mainnet, and how to follow ledgers instead.
- `tx` with a `transaction` that is not a hash now answers `invalidParams` (`transactionMalformed`, or `transactionNotString`) instead of `notImpl`, and `ledger_entry` with a malformed `account_root` answers `malformedAddress` (or `account_rootNotString`) instead of `malformedRequest`, as Clio does. The check above found both.
- `feature` answers as in Clio, which serves it itself: the amendments of xrpld 3.4.1 and nine dropped ones, with `enabled` read from the Amendments object of the ledger asked. Before, it was an unknown method. A test checks it against public Clio on the mainnet Amendments object.
- The loader no longer stops on a ledger with parts this build does not know (a field type from a newer xrpld broke the account index and the change encoding): it stores the ledger as it came, logs each part, and reports them as `astraea_ingest_unknown_findings_total`. Amendments enabled or with a validator majority that are not in the table are reported every minute (`astraea_ingest_unknown_amendments_enabled`, `_majority`). `scripts/astraea-definitions-check.py` compares the tables with a node's `server_definitions` and a release's `features.macro`. [Running](docs/running.md#updating-for-an-xrpld-release) has the order of an update. A test runs the loader's write path on a made-up ledger with such parts.
- `ledger_entry` checks its params as Clio 2.8 does, field by field with Clio's validators, so a malformed selector gets Clio's error and message (`Required field 'seq' missing`, `malformedOwner`, `malformedAccounts`, `dir_rootMalformed`…) instead of a general `malformedRequest`. A test checks 205 malformed requests, every selector, against public Clio.

## 0.5.5

- `vault_info` is answered from Astraea's own data on any validated ledger with state, as in Clio: the Vault by `vault_id` or by `owner` and `seq`, with its share issuance under `shares`, and Clio's errors. It used to go to the node only for the current or closed ledger, and returned `unknownCmd` otherwise. A test compares the answers and errors with those public Clio gave for two devnet vaults. Unlike Clio, `ledger_hash` is honoured.
- An MPTokenIssuance object carries `mpt_issuance_id`, as xrpld and Clio add it: in `ledger_entry`, `account_objects`, `ledger_data` and `vault_info`.
- `AGENTS.md` tells coding agents how to build, check and change the project, and defers to `CONTRIBUTING.md` and `SECURITY.md`. No code or answer changes.
- A cold block part that was evicted from the cache and read again no longer repeats work the first read already did. The cache remembers which parts matched their seal and the transaction hashes of checked blocks, up to 8 MiB, so rebuilding a part doesn't hash its stored bytes against the seal again or recompute the transaction hashes. This relies on a segment file not changing in place while the server has it open; segments are always rewritten through a new file. On one mainnet ledger, rebuilding its evicted parts went from a median of 454 to 322 ms (seven runs each, alternating, on a development machine; not yet measured on a production server). A part that doesn't match its seal is still refused on every read.
- `astraea-state history-state-replay` rebuilds the state from the cold history's patches and compares the state root with each ledger header's `AccountHash`, from a base snapshot up. It writes only checkpoints and can resume from them. On mainnet, every ledger from 32571 to 107874182 matched.
- `astraea-state history-state-index` builds a version index over the cold history: for every object, the ledgers that changed it. With such an index, `account_info`, `ledger_entry`, `account_lines` and `account_objects` can answer on ledgers before the hot state's snapshot, where they now return `lgrNotFound`; a test compares those answers with a server that holds the state directly. A damaged index is refused, never answered from: every block, the block directories, the base state and the ledger range are checked against sha256 sums, and the build ends with a full check of every file.
- `astraea-ingest --old-state <dir>` attaches such an index. `account_info`, `ledger_entry`, `account_lines`, `account_objects` and `vault_info` then answer on ledgers in the index's range, and `server_info` shows the range as `astraea.old_state_ledgers`. A damaged index stops the server at start rather than being answered from. Public listeners (`--public-api-addr`) don't read it and keep answering `lgrNotFound` there: a read before the snapshot decompresses cold blocks, which is too heavy to offer anonymous clients for now.
- `--work-ms` charges a client for what its requests actually cost: every so many milliseconds of handling count as one more request against `--max-requests`. A request that reads much cold history now costs more than one answered from the cache, whatever its method; method weights alone guessed the cost before the request ran. Off unless given.
- `astraea_api_rejected_total{door,reason}` counts requests refused to protect the server: over a client's connections or budget, at the cap of public sessions, or without a free slot in time. `docs/running.md` describes running the public door behind a Cloudflare Tunnel.
- A documentation site laid out like Clio's is built from `docs/` and the code on every push to `main`: [xrpl-lending-network.github.io/astraea](https://xrpl-lending-network.github.io/astraea/).
- The README lists the public mainnet endpoint the maintainers run, `https://astraea.xrpl-lending.network/` and `wss://astraea.xrpl-lending.network/`, with its limits.
- `rustix` is updated to 1.1.6 for RUSTSEC-2026-0486. Astraea doesn't call the affected xattr functions; `rustix` comes in through `tempfile`.
- `astraea-state history-cold-contention` measures cold reads of one client while other threads read random ledgers, for tuning cache limits.

## 0.5.0

The first stable release. A public endpoint run by the maintainers will follow; until then the server is meant to be run by those who use it.

- `--public-api-addr` adds public listeners with request slots of their own, so that public load can't fill the slots of `--api-addr`. They step aside with `tooBusy` when `--api-addr` runs low, require limits per client, and cap WebSocket sessions, subscribed accounts and request size. With a public listener the limits apply to it alone. See `docs/running.md`.
- `submit` and `simulate` can be forwarded on `--api-addr` with `--forward-submissions`; they stay off by default and are never available on a public listener. Requests that would have the node sign are refused, `submit` is never cached, and it is sent to a second node only if the first can't have received it.
- `GET /health` answers 200 while the last ledger is at most 60 seconds old and 503 otherwise.
- A forwarded request has 8 seconds over all nodes, down from 5 seconds per node, and a node that just failed is tried last. Forwarded requests have their own 16 slots, so that nodes that stopped answering can't hold the slots that reads need. A request waits at most 5 seconds for a slot and then gets `tooBusy`; it used to wait without limit.
- Forwarded requests count 3 against a client's request budget, up from 1.
- `account_tx` and `nft_history` refuse a marker past the server's last ledger with `invalidParams` (`markerOutOfRange`). Going forward, such a marker gave a successful empty page with no marker, which reads as "no more transactions" although the server just hadn't reached that ledger. A client that failed over from a server further ahead could take it for a finished read. Going backward the marker was ignored and the page started again from the top.
- `server_info` no longer waits for the nodes it forwards to. When they stopped answering, a request could wait out the 5-second timeout of each node, 10 seconds with two nodes, although Astraea can answer from its own data. In an outage of both nodes a client with a 10-second timeout reported `server_info` as timed out instead of seeing how old the ledger was. The node's fields now come only from its last answer, refreshed in the background.
- Reading an `account_tx` page again no longer costs as much as the first time. One page that touches many blocks of a segment can hold about 400 MB of decoded blocks, and a segment was allowed 256 MiB, so the page evicted its own blocks while it was being read. A segment may now hold 1 GiB and the whole cache 4 GiB, up from 1 GiB, so a server can use up to 3 GiB more memory. On seven mainnet segments, for pages of 200 transactions spread across a segment, the mean read of a repeated page went from about 40 to 1.1 ms and of a first page from about 54 to 45 ms; for pages of neighbouring transactions, from about 10 to 1.0 ms and from about 30 to 26 ms. This is the storage read alone, in one process on a development machine, and does not include the index lookup or JSON. It has not yet been measured on a production server.
- Decoding a part of a block no longer allocates for every stored value, and turns compact signatures into DER directly instead of through curve scalars. The output is byte for byte the same on those seven segments, and a test compares the signature code with `k256`.

## 0.4.0

- Research code that was never part of the server is gone: experiments and measuring tools in the codec package, and finished benchmarks in the engine. That is 46,716 lines of Rust down to 37,092 and 25 binaries down to 7. No format or answer changes. Builds from before and after the cleanup read seven mainnet segments (2.42 million transactions) with identical digests, and rewrote each one byte for byte the same as the file on disk.
- The codec follows the workspace lints. Its 21 `unwrap` calls are gone, and a damaged block whose template points outside the pool now returns an error instead of panicking.
- `write_atomic`, `now_ms` and the varint code each live in one place. The archiver's manifest write used a copy that did not sync the directory, so a crash could lose a manifest it had just replaced; it now syncs.
- Updated axum to 0.8, tonic to 0.14, prost to 0.14 and tokio-tungstenite to 0.29. Together with the cleanup, `Cargo.lock` went from 282 packages to 277 and from 26 duplicated packages to 20. Unit tests pass; this was not yet run against a live node.
- [docs/compared-with-clio.md](docs/compared-with-clio.md) compares Astraea with Clio on one host, including where Clio is ahead.
- Cold segments store a state patch only where the metadata doesn't give it. The object after the last transaction that touched it follows from that transaction's node, so most patches can be rebuilt on reading: a new page of a directory usually holds just the object its transaction created, and xrpld's unlisted default fields are filled in. On seven mainnet segments from different years (3.27 million transactions) the segments went from 238.0 to 216.2 bytes per transaction, keeping 4 to 28% of the patches as entries. Every ledger came back byte for byte. With the whole mainnet history rewritten this way and the ASIX2 indexes gone, its 5.18 billion transactions take 199 bytes each in segments and 208 with indexes, down from 251 when the full load finished. `astraea-state history-cold-recode DIR` rewrites older segments while the server runs. They are format `astraea-cold/2`, which earlier versions refuse, so upgrade the server first. A block now holds more transactions: reading one uncached transaction took about 7% longer (0.13 ms), and rebuilding a ledger's patches about 1 ms.

## 0.3.0

- Cold segments are written without the ASIX2 indexes. Nothing read them: lookups go through the partition indexes. On mainnet they were 18.7 bytes per transaction, about 97 GB. `astraea-state history-cold-drop-index DIR` removes them from older segments; run it only once the server is 0.3 or later, since earlier versions expect the file.
- The `validations` and `manifests` streams, as in Clio: the nodes' messages passed on as received, each once even when several nodes send it. They come from the validation stream the Proof Engine already listens to.
- A stop is taken while waiting on the node or between retries. Before, a server retrying a ledger the node no longer had ignored the stop until systemd killed it.
- Limits per client, like Clio's `dos_guard`: weighted requests and response bytes per interval, and connections open at once (`--max-requests`, `--max-response-bytes`, `--max-connections`, `--sweep-secs`). A client over its limit gets `slowDown`, over HTTP with status 503. A whitelist is never limited, and behind a trusted proxy (`--trusted-proxies`) the client is taken from `CF-Connecting-IP`, `Forwarded` or `X-Forwarded-For`. Off unless configured.
- HTTP answers say whether they can be cached: `Cache-Control: public, max-age=86400, immutable` for a transaction or anything about a ledger named by sequence or hash, `no-store` for the rest, so a cache in front of a public server can keep what never changes.
- `nft_info`, `nft_history` and `nfts_by_issuer`, from a new NFT index in the state store: each token's owner and URI at every ledger they changed, the tokens of each issuer by taxon, and each token's transactions. NFT transactions are read by the rules of Clio's `NFTHelpers`; one that can't be read is logged and skipped instead of stopping the load. A store that adds the index fills the earlier ledgers in the background, from the history, keeping its progress across restarts. On mainnet that is everything from ledger 75,443,457, where NonFungibleTokensV1_1 was enabled: 32.6 million ledgers took 16 minutes, and not one NFT transaction failed to read. A store whose history doesn't reach that far starts from the tokens in its state snapshot, as Clio starts from its first ledger. Differences from Clio are listed in [docs/api.md](docs/api.md#nft-index).
- `account_nfts`, `nft_buy_offers` and `nft_sell_offers` on validated ledgers, from the state, as in Clio. Before, they worked only for the open ledger, through the node. On one mainnet ledger they returned the same tokens and offers as xrpld 3.4.1 for 39 accounts and 372 tokens from recent NFT transactions, and for the largest holders among 965 accounts, up to 18,607 tokens; offer pages matched xrpld's page for page.
- Licensed under ISC, like xrpld. `SECURITY.md` says how to report a vulnerability, `CONTRIBUTING.md` how to contribute.
- `cargo deny check` in CI: permissive licenses only, crates.io only, no known RustSec advisories. It found four: three in zstd (RUSTSEC-2026-0391, -0398, -0403), fixed by moving to zstd 0.14.3, and one in crypto-bigint (RUSTSEC-2026-0387), fixed by moving to k256 0.14. The new k256 returns the normalized signature instead of an option; a high-S signature is still refused where canonical signatures are required.
- `ledger_entry` and `proof_entry` take every selector of Clio 2.8. New: `amm`, `bridge`, `credential`, `delegate`, `did`, `loan`, `loan_broker`, `mpt_issuance`, `mptoken`, `oracle`, `permissioned_domain`, `vault`, the two cross-chain claim IDs, `deposit_preauth` by `authorized_credentials`, and a hex key under `amendments`, `fee`, `hashes`, `nft_offer`, `nunl` or `signer_list`. Keys are derived as in xrpld and match the keys xrpld 3.4.1 returns for the same params. Errors use Clio's codes (`malformedOwner`, `malformedAddress`, `malformedDocumentID`, `malformedAuthorizedCredentials`).
- `ledger_entry` takes `include_deleted`, as in Clio.
- Each request has 10 seconds. Handlers run on blocking threads that cannot be stopped from outside, so the loops whose length the client controls check a per-thread deadline, and a request past it ends with `tooBusy` and frees its slot.
- `book_changes` and the `book_changes` stream. Rates and volumes follow xrpld's amount arithmetic (16-digit division, sums through `Number`, rounding to nearest with ties to even) and matched xrpld 3.4.1 on all 5889 order books in 4464 random mainnet ledgers, 1101 of them with several crossings.

## 0.2.0

- The tree history rebuild replays each of the 4096 subtrees on its own, in memory, from its key range of object versions, on 8 threads; a second pass puts the top of the tree together for every ledger and checks it against `AccountHash`. On mainnet 56 thousand ledgers took 99 seconds instead of about two and a half hours, with records byte for byte the same. After a stop, subtrees already replayed are not read again.
- Metrics on how far the data can be trusted and what is served ([docs/metrics.md](docs/metrics.md)): signers and quorum of the last confirmed ledger, each publisher's latest UNL list and its expiry, evidence bundles by how the target was confirmed, the served range with the first ledgers with state and with tree history, cold history size and transactions, bytes on disk by part. The API adds response bytes, answers from the node, requests in progress, subscribers per stream and dropped sessions; the process adds the standard `process_*` metrics.
- `proof_entry` at earlier ledgers (`ledger_index` or `ledger_hash`). Each ledger now records the state subtrees at depth 3 it changed (a full set of 4096 every 256 ledgers) in a `levels` keyspace; a path at an earlier ledger is rebuilt from those and the object versions, and must reproduce both the recorded subtree and the header's `AccountHash`. A store that started keeping the history later rebuilds it in the background, down to the state snapshot: every ledger's root is checked against the header, and `proof_entry` reaches the snapshot once the rebuild is complete.
- Proofs for all of history. `proof_ledger` and `proof_tx` no longer need an anchor within 512 ledgers: an older target is reached through the long skip list in the latest state, which holds the hash of every 256th ledger since the start of history. The package (`xrpl-witness/evidence/4`) proves that list in the state of the latest tree ledger, anchors that ledger by quorum as before, and adds the headers from the target up to the next multiple of 256. `proof_tx` finds transactions in cold history too. `witness-verify evidence` checks the new `skips` field.
- `account_tx` over cold history reads only headers and transactions, not state changes, and prepares the blocks a page needs in parallel. In the Clio comparison benchmark p99 for a 200-transaction page went from 4.2 s to 660 ms.
- Cold segments carry a seal (`cold-F.seal`): each block gets its full check once, when the segment is written, instead of on every load. `astraea-state history-cold-seal` seals older segments. With it, account_tx p99 is 383 ms and 16 clients get 234 requests per second, up from 39.
- `server_info` no longer waits for the node: the node's `load_factor` and version are refreshed in the background.
- One byte budget for the whole cold block cache instead of a fixed share per segment, and `TransactionIndex` read straight from the metadata header. On mixed history and state requests `account_tx` p99 went from 16.7 ms to 5.3 ms (Clio: 7.2 to 8.8 ms).
- Cold segments are written as ASTJ6: ASTJ5 blocks cut into parts of up to 1 MiB that decode on their own, each with its own dictionary and zstd frame. `account_tx` decodes one part per transaction instead of the whole block: a single cold transaction takes 2.0 ms instead of 7.0 on recent history. Archives grow by 8% on recent history and 17% around ledger 98 million. Seals cover a block's head and each part, so a read hashes only what it decodes. `astraea-state history-cold-recode` rewrites ASTJ5 segments in place while the server runs; with parts off, blocks are written byte for byte as before. On the Clio comparison range recoded to ASTJ6, account_tx p99 for a 200-transaction page went from 465 ms to 128 ms (Clio: 106 ms), and 16 clients get 433 requests per second instead of 298 (Clio: 453).
- The XRPLA client retries dropped connections and 5xx answers with a growing pause.
- The full-history loader locks each chunk, gives each process its own temporary archive, and refuses a chunk with fewer ledgers than asked.
- WebSocket sessions answer a client's close frame before disconnecting. Without the reply xrpl.js saw an abnormal close and reconnected clients it had just disconnected, which then pinged forever: a few hundred idle sessions within a quarter of an hour.
- `--api-addr` takes several addresses. One that is busy is retried every 10 seconds, so Astraea takes over a port as soon as the server holding it stops.
- API metrics on the metrics port: `astraea_api_requests_total` by transport, method and status (`success` or the error name), `astraea_api_request_duration_seconds` by method, and open WebSocket sessions.

## 0.1.0

First version in this repository.

- Clio-compatible API: `server_info`, `ping`, `ledger`, `tx` (hash and CTID), `account_tx`, `account_info`, `account_lines`, `account_objects`, `account_offers`, `ledger_entry`, `ledger_data`, `mpt_holders`.
- WebSocket subscriptions to the `ledger` and `transactions` streams and to accounts.
- Forwarding of node-only methods (`fee`, `server_state`, `ledger_current`, `server_definitions`) and of public read methods asked about the open ledger. Nothing else reaches the node.
- Proof API: `proof_ledger`, `proof_tx`, `proof_entry`, with offline checking in `witness-verify evidence`.
- Hot store with state at every ledger since the snapshot; cold store in ASTJ5 with on-disk indexes; new cold history becomes visible without a restart.
- Loader for the XRPLA archive with signature, digest, tree-root and chain checks, and scripts for loading and publishing full history.
- UNL list collector, validation archiver with sealed segments, and an independent archive verifier.
