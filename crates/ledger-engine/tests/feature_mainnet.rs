//! `feature` against answers of Clio.
//!
//! The fixture (tests/fixtures/feature-mainnet.json, public ledger data) holds
//! the mainnet Amendments object at one ledger and what public Clio 2.8
//! answered for `feature` there: the whole list, single amendments by name and
//! by ID, and errors. The server holds the object from its snapshot at ledger
//! 1000 and serves ledger 1001.
//!
//! Astraea's list is xrpld 3.5.0's; Clio 2.8 was built with an older libxrpl.
//! So Astraea also knows fixBatchV1_2, fixCleanup3_4_0 and the five amendments
//! new in 3.5.0, and supports
//! LendingProtocolV1_1, and the test allows exactly these differences.

// An integration test is a crate of its own, outside `cfg(test)`: the workspace
// ban on unwrap (for code that parses untrusted data) does not apply to it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use ledger_engine::api::Engine;
use ledger_engine::history::HistoryReader;
use ledger_engine::state::StateStore;
use serde_json::{Map, Value, json};
use witness_core::ledger::LedgerHeader;

const AT: u32 = 1001;

/// Amendments newer than the libxrpl of Clio 2.8.
const NEWER: [&str; 7] = [
    "fixBatchV1_2",
    "fixCleanup3_4_0",
    "Cosign",
    "SmartEscrow",
    "LendingProtocolV1_2",
    "fixCleanup3_5_0",
    "ConfidentialMPTKeyRotation",
];
/// Supported in xrpld 3.5.0, not in the libxrpl of Clio 2.8.
const NOW_SUPPORTED: [&str; 1] = ["LendingProtocolV1_1"];

fn fixture() -> Value {
    let raw = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/feature-mainnet.json"),
    )
    .unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn server(dir: &Path, f: &Value) -> Engine {
    std::fs::create_dir_all(dir.join("history")).unwrap();
    let e = Engine {
        state: Arc::new(StateStore::open(&dir.join("state")).unwrap()),
        blocks: HistoryReader::open(&dir.join("history")).unwrap(),
        network_id: 0,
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
    let a = &f["amendments"];
    let k: [u8; 32] = hex::decode(a["index"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let object = (k, hex::decode(a["binary"].as_str().unwrap()).unwrap());
    e.state
        .load_snapshot(AT - 1, &h0, std::iter::once(Ok(object)))
        .unwrap();
    e.state.apply(AT, &h1, &[]).unwrap();
    e.state.set_confirmed(AT).unwrap();
    e
}

fn strip(mut m: Map<String, Value>) -> Map<String, Value> {
    for k in [
        "ledger_hash",
        "ledger_index",
        "validated",
        "status",
        "warnings",
    ] {
        m.remove(k);
    }
    m
}

/// Our list without the differences the module comment names.
fn as_clio_28(mut features: Map<String, Value>) -> Map<String, Value> {
    features.retain(|_, v| !NEWER.contains(&v["name"].as_str().unwrap()));
    for v in features.values_mut() {
        if NOW_SUPPORTED.contains(&v["name"].as_str().unwrap()) {
            v["supported"] = json!(false);
        }
    }
    features
}

#[test]
fn feature_matches_clio() {
    let dir = tempfile::tempdir().unwrap();
    let f = fixture();
    let e = server(dir.path(), &f);
    let mut checked = 0;
    for a in f["asks"].as_array().unwrap() {
        let mut p = a["params"].as_object().unwrap().clone();
        p.insert("ledger_index".into(), json!(AT));
        let clio = a["clio"].as_object().unwrap().clone();
        let wanted = p.get("feature").and_then(Value::as_str).unwrap_or("");
        match e.handle("feature", &p) {
            Ok(ours) => {
                let mut ours = strip(ours);
                if NEWER.contains(&wanted) {
                    // Clio 2.8 does not know it yet.
                    assert_eq!(clio["error"], "badFeature", "{p:?}");
                    let (_, v) = ours.iter().next().unwrap();
                    assert_eq!(v["name"], wanted);
                    assert_eq!(v["enabled"], true, "enabled on mainnet");
                    continue;
                }
                assert!(!clio.contains_key("error"), "{p:?}: Clio gave {clio:?}");
                if let Some(Value::Object(all)) = ours.remove("features") {
                    assert_eq!(all.len(), ledger_engine::amendments::AMENDMENTS.len());
                    ours.insert("features".into(), Value::Object(as_clio_28(all)));
                } else {
                    ours = as_clio_28(ours);
                }
                assert_eq!(ours, strip(clio), "{p:?}");
            }
            Err(r) => {
                assert!(
                    clio.contains_key("error"),
                    "{p:?}: we answered {} ({}), Clio gave {clio:?}",
                    r.error,
                    r.message
                );
                assert_eq!(clio["error"], r.error, "{p:?}");
                assert_eq!(clio["error_code"], r.code, "{p:?}");
                if r.error == "noPermission" {
                    // Clio names itself in the message, Astraea too.
                    assert!(r.message.ends_with("not available through Astraea."));
                } else {
                    assert_eq!(clio["error_message"], r.message.as_str(), "{p:?}");
                }
            }
        }
        checked += 1;
    }
    assert!(checked >= 9, "only {checked} answers checked");
}

#[test]
fn feature_reads_the_enabled_set_of_each_ledger() {
    use ledger_engine::ledger::{Change, StateChange};

    let dir = tempfile::tempdir().unwrap();
    let e = server(dir.path(), &fixture());
    let previous = e.state.header(AT).unwrap().unwrap();
    let mut header = vec![0u8; 118];
    header[..4].copy_from_slice(&(AT + 1).to_be_bytes());
    header[12..44].copy_from_slice(&LedgerHeader::parse(&previous).unwrap().hash());
    let change = StateChange {
        key: ledger_engine::unknown::amendments_key(),
        change: Change::Modified,
        data: hex::decode("1100662200000000").unwrap(),
    };
    e.state.apply(AT + 1, &header, &[change]).unwrap();
    e.state.set_confirmed(AT + 1).unwrap();

    let id = hex::encode_upper(witness_core::sha512_half(b"Clawback"));
    for (seq, enabled) in [(AT, true), (AT + 1, false), (AT, true)] {
        for name in ["Clawback".to_owned(), id.to_ascii_lowercase()] {
            let p = json!({"feature": name, "ledger_index": seq});
            let result = e.handle("feature", p.as_object().unwrap()).unwrap();
            assert_eq!(result[&id]["enabled"], enabled);
        }
    }
}
