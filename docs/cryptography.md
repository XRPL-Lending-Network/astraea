# Cryptography

What Astraea uses cryptography for, which algorithm does it, and what a large quantum computer would change. The same list in machine-readable form, a CycloneDX cryptography bill of materials, is in [cbom.json](cbom.json).

| Use | Algorithm | Where | Whose choice |
|---|---|---|---|
| Ledger, transaction and state tree hashes; proof paths | SHA-512Half (first 256 bits of SHA-512) | `witness-core` | XRP Ledger protocol |
| Validator, manifest and UNL signatures: checking | Ed25519, ECDSA over secp256k1 | `witness-core::keys` | XRP Ledger protocol |
| Key checksums (Base58Check) | SHA-256, twice | `witness-core::keys` | XRP Ledger protocol |
| Seals of the validation archive: a chain of hashes | SHA-512Half | `witness-store` | Astraea |
| Integrity of cold segments, indexes and downloads | SHA-256, SHA-512Half | `ledger-engine`, `astj5` | Astraea |
| Outgoing HTTPS (UNL publishers, the XRPLA archive, a node behind TLS) | TLS 1.2 and 1.3 | `rustls` with `ring` | the other server |

Astraea signs nothing and holds no private key: it only checks signatures that others made. Its own listeners speak plain HTTP and WebSocket, and TLS for clients ends at the proxy in front of them.

## Against a quantum computer

**Hashes hold.** A quantum computer speeds up a search for preimages, but 256-bit hashes keep a wide margin. The parent-hash chain, the proof paths and the archive's seals rest on hashes alone.

**Signatures do not.** Ed25519 and ECDSA would both fall to a large enough quantum computer. A quorum proven by validators' signatures is convincing as long as those signatures can't be forged, or as long as something fixed in time shows they were made before they could be. Astraea can't replace the validators' algorithms; that is up to the XRP Ledger.

**What is ready.** An evidence package names the algorithms it rests on ([evidence format](evidence-format.md)). When the network or a package starts using a new signature algorithm, an older verifier refuses the package and names the algorithm. Astraea has no post-quantum signatures today.
