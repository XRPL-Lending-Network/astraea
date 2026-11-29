//! account_mptoken_issuances and account_mptokens against answers of Clio.
//!
//! The fixture (tests/fixtures/mpt-accounts.json, public ledger data) holds,
//! for devnet and for mainnet, an MPT issuer and an MPT holder with their
//! complete owner directories, and what public Clio answered for both
//! methods on them, with and without a small limit. Each server
//! holds one network's objects from its snapshot at ledger 1000 and serves
//! ledger 1001.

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
use witness_core::hash::sha512_half;
use witness_core::ledger::LedgerHeader;

const AT: u32 = 1001;

fn fixture() -> Value {
    let raw = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mpt-accounts.json"),
    )
    .unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn server(dir: &Path, net: &Value) -> Engine {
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
    let objects: Vec<([u8; 32], Vec<u8>)> = net["objects"]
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
    e.state
        .load_snapshot(AT - 1, &h0, objects.into_iter().map(Ok))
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

/// Clio 2.8 (public mainnet Clio) prints the issuance object's key as
/// `mpt_issuance_id`; Clio 2.9 prints the 24-byte MPTID, as Astraea does. Where
/// Clio gave the key, check that it is the key of our MPTID (the
/// MPTokenIssuance keylet, space `~`) and then compare the rest.
fn clio_28_issuance_ids(
    ours: &Map<String, Value>,
    mut clio: Map<String, Value>,
) -> Map<String, Value> {
    let (Some(Value::Array(o)), Some(Value::Array(c))) =
        (ours.get("mpt_issuances"), clio.get_mut("mpt_issuances"))
    else {
        return clio;
    };
    for (o, c) in o.iter().zip(c.iter_mut()) {
        let id = c["mpt_issuance_id"].as_str().unwrap().to_owned();
        if id.len() != 64 {
            continue;
        }
        let mptid = hex::decode(o["mpt_issuance_id"].as_str().unwrap()).unwrap();
        let mut data = vec![0x00, b'~'];
        data.extend_from_slice(&mptid);
        assert_eq!(hex::encode_upper(sha512_half(&data)), id, "issuance key");
        c["mpt_issuance_id"] = o["mpt_issuance_id"].clone();
    }
    clio
}

#[test]
fn answers_match_clio() {
    let f = fixture();
    let mut checked = 0;
    for (name, net) in f["networks"].as_object().unwrap() {
        let dir = tempfile::tempdir().unwrap();
        let e = server(dir.path(), net);
        for a in net["asks"].as_array().unwrap() {
            let method = a["method"].as_str().unwrap();
            let mut p = a["params"].as_object().unwrap().clone();
            p.insert("ledger_index".into(), json!(AT));
            let clio = a["clio"].as_object().unwrap().clone();
            match e.handle(method, &p) {
                Ok(ours) => {
                    assert!(
                        !clio.contains_key("error"),
                        "{name} {method} {p:?}: Clio gave {clio:?}"
                    );
                    let clio = clio_28_issuance_ids(&ours, clio);
                    assert_eq!(strip(ours), strip(clio), "{name} {method} {p:?}");
                }
                Err(r) => {
                    assert!(
                        clio.contains_key("error"),
                        "{name} {method} {p:?}: we answered {} ({}), Clio gave {clio:?}",
                        r.error,
                        r.message
                    );
                    assert_eq!(clio["error"], r.error, "{name} {method} {p:?}");
                    assert_eq!(clio["error_code"], r.code, "{name} {method} {p:?}");
                }
            }
            checked += 1;
        }
    }
    assert!(checked >= 10, "only {checked} answers checked");
}
