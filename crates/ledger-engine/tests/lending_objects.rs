//! Lending objects (XLS-65 vaults, XLS-66 loan brokers and loans) against
//! answers of Clio.
//!
//! The fixture (tests/fixtures/lending-devnet.json, public ledger data) holds a
//! real devnet loan broker, its vault and one of its loans, the complete owner
//! directories of the broker's owner and of the borrower, and what public Clio
//! answered for account_objects and ledger_entry on them. The server holds
//! these objects from its snapshot at ledger 1000 and serves ledger 1001.
//! It also holds the transactions that created them (LoanSet with its
//! CounterpartySignature, LoanBrokerSet, VaultCreate, VaultDeposit), as
//! binary and as Clio's JSON.

// An integration test is a crate of its own, outside `cfg(test)`: the workspace
// ban on unwrap (for code that parses untrusted data) does not apply to it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use ledger_engine::api::Engine;
use ledger_engine::history::HistoryReader;
use ledger_engine::state::StateStore;
use ledger_engine::xrpl_json;
use serde_json::{Map, Value, json};
use witness_core::hash::{HashPrefix, sha512_half_prefixed};
use witness_core::ledger::LedgerHeader;

const AT: u32 = 1001;

fn fixture() -> Value {
    let raw = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lending-devnet.json"),
    )
    .unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn server(dir: &Path, f: &Value) -> Engine {
    std::fs::create_dir_all(dir.join("history")).unwrap();
    let e = Engine {
        state: Arc::new(StateStore::open(&dir.join("state")).unwrap()),
        blocks: HistoryReader::open(&dir.join("history")).unwrap(),
        network_id: 2,
        started: Instant::now(),
        confirmer: None,
        quorum: Default::default(),
    };
    let header = |seq: u32, parent: &[u8; 32]| {
        let mut h = vec![0u8; 118];
        h[..4].copy_from_slice(&seq.to_be_bytes());
        h[12..44].copy_from_slice(parent);
        h
    };
    let h0 = header(AT - 1, &[0; 32]);
    let h1 = header(AT, &LedgerHeader::parse(&h0).unwrap().hash());
    let objects: Vec<([u8; 32], Vec<u8>)> = f["objects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| {
            let k: [u8; 32] = hex::decode(o["index"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            (k, hex::decode(o["binary"].as_str().unwrap()).unwrap())
        })
        .collect();
    // Snapshot at 1000 with the objects; 1001 changes nothing and is served.
    e.state
        .load_snapshot(AT - 1, &h0, objects.into_iter().map(Ok))
        .unwrap();
    e.state.apply(AT, &h1, &[]).unwrap();
    e.state.set_confirmed(AT).unwrap();
    e
}

/// Fields that describe the ledger the answer came from, not the objects.
const LEDGER_FIELDS: [&str; 5] = [
    "ledger_hash",
    "ledger_index",
    "ledger_current_index",
    "validated",
    "status",
];

fn strip(mut m: Map<String, Value>) -> Map<String, Value> {
    for k in LEDGER_FIELDS {
        m.remove(k);
    }
    m.remove("warnings");
    m
}

#[test]
fn account_objects_and_ledger_entry_match_clio() {
    let dir = tempfile::tempdir().unwrap();
    let f = fixture();
    let e = server(dir.path(), &f);
    let mut checked = 0;
    for a in f["asks"].as_array().unwrap() {
        let method = a["method"].as_str().unwrap();
        let mut p = a["params"].as_object().unwrap().clone();
        p.insert("ledger_index".into(), json!(AT));
        let clio = a["clio"].as_object().unwrap().clone();
        match e.handle(method, &p) {
            Ok(ours) => {
                assert!(
                    !clio.contains_key("error"),
                    "{method} {p:?}: Clio gave {clio:?}"
                );
                assert_eq!(strip(ours), strip(clio), "{method} {p:?}");
            }
            Err(r) => {
                assert!(
                    clio.contains_key("error"),
                    "{method} {p:?}: we answered {} ({}), Clio gave {clio:?}",
                    r.error,
                    r.message
                );
                assert_eq!(clio["error"], r.error, "{method} {p:?}");
                assert_eq!(clio["error_code"], r.code, "{method} {p:?}");
                assert_eq!(clio["error_message"], r.message.as_str(), "{method} {p:?}");
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 26);
}

#[test]
fn lending_transactions_decode_like_clio() {
    let f = fixture();
    let txs = f["transactions"].as_array().unwrap();
    assert!(txs.len() >= 4);
    let mut counterparty = false;
    for t in txs {
        let hash = t["hash"].as_str().unwrap();
        let blob = hex::decode(t["tx_blob"].as_str().unwrap()).unwrap();
        let meta = hex::decode(t["meta_blob"].as_str().unwrap()).unwrap();
        let id = sha512_half_prefixed(HashPrefix::TransactionId, &blob);
        assert_eq!(hex::encode_upper(id), hash);
        let mut tx = xrpl_json::transaction(&blob).unwrap();
        tx.remove("hash");
        let mut clio_tx = t["tx_json"].as_object().unwrap().clone();
        for k in ["ctid", "date", "ledger_index"] {
            clio_tx.remove(k);
        }
        assert_eq!(tx, clio_tx, "tx_json of {hash}");
        // LoanSet keeps the borrower's signature, which is outside the signed data.
        counterparty |= tx.contains_key("CounterpartySignature");
        let m = xrpl_json::metadata(&meta).unwrap();
        assert_eq!(&Value::Object(m), &t["meta"], "meta of {hash}");
    }
    assert!(counterparty);
}

/// Malformed requests the Clio check found answered differently; the errors
/// are what public Clio (s2.ripple.com) gave on 2026-11-29.
#[test]
fn malformed_requests_get_clio_errors() {
    let dir = tempfile::tempdir().unwrap();
    let e = server(dir.path(), &fixture());
    let asks = [
        (
            "tx",
            json!({"transaction": "nothex"}),
            "invalidParams",
            31,
            "transactionMalformed",
        ),
        (
            "tx",
            json!({"transaction": "00".repeat(31)}),
            "invalidParams",
            31,
            "transactionMalformed",
        ),
        (
            "tx",
            json!({"transaction": ""}),
            "invalidParams",
            31,
            "transactionMalformed",
        ),
        (
            "tx",
            json!({"transaction": 5}),
            "invalidParams",
            31,
            "transactionNotString",
        ),
        (
            "ledger_entry",
            json!({"account_root": "rBadAddress"}),
            "malformedAddress",
            5003,
            "Malformed address.",
        ),
        (
            "ledger_entry",
            json!({"account_root": ""}),
            "malformedAddress",
            5003,
            "Malformed address.",
        ),
        (
            "ledger_entry",
            json!({"account_root": "00".repeat(32)}),
            "malformedAddress",
            5003,
            "Malformed address.",
        ),
        (
            "ledger_entry",
            json!({"account_root": 5}),
            "invalidParams",
            31,
            "account_rootNotString",
        ),
    ];
    for (method, params, error, code, message) in asks {
        let mut p = params.as_object().unwrap().clone();
        if method == "ledger_entry" {
            p.insert("ledger_index".into(), json!(AT));
        }
        let r = e.handle(method, &p).unwrap_err();
        assert_eq!(
            (r.error, r.code, r.message.as_str()),
            (error, code, message),
            "{method} {p:?}"
        );
    }
}

/// Malformed `ledger_entry` requests, selector by selector: Astraea gives the
/// error public Clio gave (tests/fixtures/ledger-entry-errors.json), which
/// follows from Clio's spec for the handler (src/entry_spec.rs).
#[test]
fn malformed_ledger_entry_requests_get_clio_errors() {
    let dir = tempfile::tempdir().unwrap();
    let e = server(dir.path(), &fixture());
    let raw = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ledger-entry-errors.json"),
    )
    .unwrap();
    let f: Value = serde_json::from_str(&raw).unwrap();
    let mut wrong = Vec::new();
    let asks = f["asks"].as_array().unwrap();
    for a in asks {
        let mut p = a["params"].as_object().unwrap().clone();
        p.insert("ledger_index".into(), json!(AT));
        let clio = &a["clio"];
        let ours = match e.handle("ledger_entry", &p) {
            Ok(_) => json!("ok"),
            Err(r) => json!({"error": r.error, "error_code": r.code, "error_message": r.message}),
        };
        if &ours != clio {
            wrong.push(format!("{}: ours {ours}, Clio {clio}", a["params"]));
        }
    }
    assert!(asks.len() > 200);
    assert!(
        wrong.is_empty(),
        "{} of {}:\n{}",
        wrong.len(),
        asks.len(),
        wrong.join("\n")
    );
}
