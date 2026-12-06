//! A ledger with parts a newer xrpld could bring: the loader stores it, finds
//! the parts, and reports them; and amendments missing from the table are
//! found in the Amendments object.
//!
//! The ledger is made up, not real: one transaction whose metadata has a
//! field this build does not know (of a known type, so the rest can be read)
//! and one whose metadata has a field of an unknown type (after which nothing
//! can be read), and a changed object with an unknown type too.

// An integration test is a crate of its own, outside `cfg(test)`: the workspace
// ban on unwrap (for code that parses untrusted data) does not apply to it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use ledger_engine::ledger::{Change, Ledger, StateChange};
use ledger_engine::state::StateStore;
use ledger_engine::{delta, unknown};
use serde_json::Value;
use witness_core::ledger::LedgerHeader;
use witness_core::sha512_half;
use witness_core::shamap::tx_id;

const AT: u32 = 1001;

fn payment(sender: u8) -> Vec<u8> {
    // TransactionType Payment (UInt16 2), Account (AccountID 1).
    let mut tx = vec![0x12, 0x00, 0x00, 0x81, 0x14];
    tx.extend([sender; 20]);
    tx
}

/// TransactionIndex (UInt32 28), then `rest`.
fn meta(index: u32, rest: &[u8]) -> Vec<u8> {
    let mut m = vec![0x20, 0x1C];
    m.extend(index.to_be_bytes());
    m.extend(rest);
    m
}

/// UInt32 with field code 200: a known type, a field no definitions have.
const NEW_FIELD: [u8; 6] = [0x20, 200, 0, 0, 0, 7];
/// Type code 40, field code 1: a type no build knows the length of.
const NEW_TYPE: [u8; 5] = [0x01, 40, 0xAA, 0xBB, 0xCC];

fn header(seq: u32, parent: &[u8; 32]) -> Vec<u8> {
    let mut h = vec![0u8; 118];
    h[..4].copy_from_slice(&seq.to_be_bytes());
    h[12..44].copy_from_slice(parent);
    h
}

fn made_up_ledger(parent: &[u8; 32]) -> Ledger {
    // An object with LedgerEntryType AccountRoot and the unknown type.
    let mut object = vec![0x11, 0x00, 0x61];
    object.extend(NEW_TYPE);
    Ledger {
        header: header(AT, parent),
        transactions: vec![
            (payment(1), meta(0, &NEW_FIELD)),
            (payment(2), meta(1, &NEW_TYPE)),
        ],
        changes: vec![StateChange {
            key: [9; 32],
            change: Change::Created,
            data: object,
        }],
    }
}

#[test]
fn the_definitions_do_not_have_the_made_up_parts() {
    let d = ledger_engine::xrpl_json::definitions();
    assert!(!d.knows_field(2, 200));
    assert!(d.knows_field(2, 28));
}

#[test]
fn a_ledger_with_unknown_parts_is_stored_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let state = StateStore::open(&dir.path().join("state")).unwrap();
    let h0 = header(AT - 1, &[0; 32]);
    state
        .load_snapshot(AT - 1, &h0, std::iter::empty())
        .unwrap();
    let ledger = made_up_ledger(&LedgerHeader::parse(&h0).unwrap().hash());

    // Loading does not stop: the ledger, its indexes and the object are written.
    state.apply_ledger(AT, &ledger, &ledger.encode()).unwrap();
    for (tx, _) in &ledger.transactions {
        assert!(state.tx_location(&tx_id(tx)).unwrap().is_some());
    }
    assert_eq!(
        state.get(&[9; 32], AT).unwrap(),
        Some(ledger.changes[0].data.clone())
    );

    // The history store keeps the changes: what it cannot diff, it stores in full.
    let none = |_: &[u8; 32]| Ok(None);
    let (record, full) = delta::encode(&ledger, AT, &none).unwrap();
    assert_eq!(full, 1);
    let back = delta::decode(&ledger, AT, &record, &none).unwrap();
    assert_eq!(back, ledger.changes);

    // And each part is reported.
    let found = unknown::scan(&ledger);
    let first = hex::encode_upper(tx_id(&ledger.transactions[0].0));
    let second = hex::encode_upper(tx_id(&ledger.transactions[1].0));
    assert!(
        found.contains(&format!("field 2:200 in metadata of {first}")),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|f| f.starts_with(&format!("cannot read metadata of {second}"))),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|f| f.starts_with("cannot read object 0909")),
        "{found:?}"
    );
    assert_eq!(found.len(), 3, "{found:?}");
}

#[test]
fn real_ledger_data_has_nothing_unknown() {
    // Mainnet Batch transactions and devnet lending ones, with metadata.
    for name in ["batch-mainnet.json", "lending-devnet.json"] {
        let raw = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(name),
        )
        .unwrap();
        let f: Value = serde_json::from_str(&raw).unwrap();
        let txs = f["transactions"].as_array().unwrap();
        let ledger = Ledger {
            header: header(AT, &[0; 32]),
            transactions: txs
                .iter()
                .map(|t| {
                    (
                        hex::decode(t["tx_blob"].as_str().unwrap()).unwrap(),
                        hex::decode(t["meta_blob"].as_str().unwrap()).unwrap(),
                    )
                })
                .collect(),
            changes: f["objects"]
                .as_array()
                .map(|o| {
                    o.iter()
                        .map(|o| StateChange {
                            key: hex::decode(o["index"].as_str().unwrap())
                                .unwrap()
                                .try_into()
                                .unwrap(),
                            change: Change::Created,
                            data: hex::decode(o["binary"].as_str().unwrap()).unwrap(),
                        })
                        .collect()
                })
                .unwrap_or_default(),
        };
        assert_eq!(unknown::scan(&ledger), Vec::<String>::new(), "{name}");
    }
}

/// An Amendments object: `enabled` in Amendments, `majority` in Majorities.
fn amendments_object(enabled: &[[u8; 32]], majority: &[[u8; 32]]) -> Vec<u8> {
    let mut o = vec![0x11, 0x00, 0x66, 0x22, 0, 0, 0, 0];
    if !majority.is_empty() {
        o.extend([0xF0, 16]);
        for id in majority {
            o.extend([0xE0, 18, 0x27, 0, 0, 0, 1, 0x50, 19]);
            o.extend(id);
            o.push(0xE1);
        }
        o.push(0xF1);
    }
    o.extend([0x03, 19, (enabled.len() * 32) as u8]);
    for id in enabled {
        o.extend(id);
    }
    o
}

#[test]
fn amendments_missing_from_the_table_are_found() {
    let id = |name: &str| sha512_half(name.as_bytes());
    // Made-up names, so no later amendment table can contain them.
    let new = id("ExampleAmendmentNotInXrpld");
    let newer = id("fixExampleNotInXrpld");
    let object = amendments_object(
        &[id("AMM"), id("fixBatchV1_2"), new],
        &[id("SingleAssetVault"), newer],
    );
    let (enabled, majority) = unknown::amendments(&object).unwrap();
    assert_eq!(enabled, vec![hex::encode_upper(new)]);
    assert_eq!(majority, vec![hex::encode_upper(newer)]);

    // The real mainnet object of 2026-11-29 holds nothing this build lacks.
    let raw = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/feature-mainnet.json"),
    )
    .unwrap();
    let f: Value = serde_json::from_str(&raw).unwrap();
    let a = &f["amendments"];
    assert_eq!(
        a["index"].as_str().unwrap(),
        hex::encode_upper(unknown::amendments_key())
    );
    let object = hex::decode(a["binary"].as_str().unwrap()).unwrap();
    assert_eq!(unknown::amendments(&object).unwrap(), (vec![], vec![]));
}
