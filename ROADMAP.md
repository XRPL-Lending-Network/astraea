# Roadmap

Astraea is general infrastructure for the XRP Ledger. It is not tied to any one application, and the plan below only covers what any client of a history server could use.

## 0.1: a Clio replacement with proofs

Released.

- Clio-compatible JSON-RPC and WebSocket API for history and state, compared with Clio request by request.
- Ledgers loaded from xrpld and checked before writing: transaction root, parent chain, state root.
- Confirmation by validator quorum from archived signatures and UNL lists, independent of the source node.
- Evidence packages for ledgers, transactions and state objects, checkable offline with `witness-verify`.
- Cold history in ASTJ6 at about 251 bytes per transaction with indexes, measured on the whole mainnet history.
- Full mainnet history from ledger 32571, loaded from the XRPLA archive.

## 0.2: proofs for all of history

Released.

- Prove an old ledger through the ledger's own skip lists (the `LedgerHashes` objects) from a confirmed anchor, so a proof no longer needs an anchor within 512 ledgers.
- `proof_tx` for transactions in the cold store.
- `proof_entry` for state at earlier ledgers, back to the state snapshot.
- Metrics on how far the data can be trusted: quorum margin, UNL lists and their expiry, how each proof was confirmed, and what part of history is served with state and with proofs.

## 0.3: ready for public traffic

Released.

- Limits per client, like Clio's DOS guard, with the client's address taken from a trusted proxy or tunnel.
- Answers that never change marked for an edge cache.
- A time limit for every request.
- The rest of Clio's surface: `book_changes`, the NFT methods, and the `validations` and `manifests` streams.

## 0.4: smaller and simpler

Released.

- Smaller cold history: about 208 bytes per transaction with indexes across all of history, below the target of 217.
- A fifth less code: research code and finished benchmarks that were never part of the server are gone, and the codec follows the same lint rules as everything else.
- A comparison with Clio, including where Clio is ahead: [docs/compared-with-clio.md](docs/compared-with-clio.md).

## 0.5: stable

Released. The first stable release, and the point where the repository opens to everyone.

- Public listeners with request slots and limits of their own, so that public load can't take the slots your own services need.
- `submit` and `simulate` forwarded for your own services, off by default and never on a public listener.
- Forwarding with one deadline over all nodes, and a `server_info` that no longer waits for nodes that stopped answering.
- `GET /health` for load balancers and monitors.
- Repeated `account_tx` pages that no longer evict their own blocks, and markers past the last ledger refused instead of read as the end of history.

## 0.6: vaults, lending and all of Clio 2.8

Released.

- Vaults, loan brokers and loans (XLS-65, XLS-66), MPT issuances and holdings, Batch transactions and `feature`, answered as Clio 2.8 answers them.
- The last thirteen methods of Clio 2.8, among them `book_offers`, `amm_info`, `gateway_balances` and `get_aggregate_price`, with a port of xrpld's `Number` and `STAmount` arithmetic.
- The binary format and amendments of xrpld 3.5.0, and a loader that keeps going when a newer xrpld adds fields it does not know.
- A Clio check run with one command, which compares every method with Clio request by request.

## 0.7: state at any ledger

Released.

- A version index over the cold history answers state methods at any ledger back to 32571, on your own listeners. On mainnet it covers ledgers 32571 to 107874182 and takes 106 GB; it was built in 14 hours with 16 GB of memory.
- A public endpoint behind a tunnel that terminates TLS, with the full history.
- Since 0.7.5: old state on public listeners as an option, public listeners that browsers can call, evidence packages that name their algorithms, release binaries with checksums, a container image and example systemd units.

## Next

- Reading deep pages of old history at least as fast as Clio, measured on one host.
- Public benchmarks against Clio and the XRPLA archive: disk, memory, latency.
- 1.0: a promise that the API, the storage formats and the evidence format stay compatible within a major version.
