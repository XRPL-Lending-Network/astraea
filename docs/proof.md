# Proof Engine

The Proof Engine answers one question: did the network validate this ledger?

- `witness-unl` polls the UNL publishers (by default vl.ripple.com and unl.xrplf.org) and keeps every signed list it receives, byte for byte, along with a log of when each list was seen. Publishers only serve the current list, so this archive is the only way to know later which validators counted at a given time.
- The ingest process subscribes to the validations stream of one or more nodes and checks each signature on arrival. Signing keys are mapped to master keys through manifests from the lists, or through a manifest fetched from a node when a validator rotated keys after the list was published.
- `witness-archiver` stores the raw signed validations in sealed segments. Each closed segment gets a seal that includes the previous seal's hash, so dropping or swapping a segment in the middle is detectable.

The quorum rule is the same everywhere in the codebase, from the loader to the offline verifier: at least 80% of the *full* UNL must have sent full validations for the ledger, the Negative UNL is not subtracted, and if more than one list could have been in force at the ledger's time, quorum has to hold for every combination. A source can delay or hide validations, and then a ledger stays unconfirmed. It can't forge them.

Confirming ledger `N` confirms every loaded ledger before it, because the loader already checked the parent-hash chain.

## Evidence packages

`proof_ledger`, `proof_tx` and `proof_entry` assemble a package from the pieces above:

![What an evidence package proves](../assets/proof.svg)

1. Validations that put an *anchor* ledger over quorum, with the UNL lists and manifests needed to check who was allowed to vote.
2. The chain of headers from the target ledger to the anchor (at most 512). An older target is reached through a skip list instead: the latest state holds the hash of every 256th ledger since the start of history, so the package proves that list in the state of a recent anchored ledger and adds at most 256 headers from the target up to the ledger in the list.
3. For a transaction, the path of sibling hashes from its leaf to the transaction root. For a state object, the path in the state tree, which can also prove that an object does *not* exist.

A cold hash lookup checks the candidate transaction ID and preserves its original storage position. `proof_tx` reads the whole ledger to compute all leaves and build the path, even when a regular `tx` request would need only one row.

## Check one yourself

This takes a transaction from the public endpoint and checks its proof on your own machine. You need `witness-verify` (from a release, or `cargo build --release -p witness-verify`), `curl` and `jq`.

```bash
curl -s https://astraea.xrpl-lending.network/ \
  -d '{"method":"proof_tx","params":[{"transaction":"<hash>"}]}' \
  | jq .result.proof > package.json
```

```bash
witness-verify evidence package.json
```

The second command makes no network requests: disconnect first if you like. It prints a report and exits with 0 only if everything in the package checks out. In the report, `confirmed_hash` is the ledger that reached quorum, `signers` and `quorum` say by how much, and each entry of `transactions` has `included` and `in_confirmed_ledger`. Compare `tx_hash` there with the hash you asked for. To see it fail, change one character in `package.json` and run it again.

`witness-verify evidence` checks a package with no network access and no trust in Astraea. The format is specified in [evidence-format.md](evidence-format.md).
