//! Batch transactions (XLS-56) against answers of Clio.
//!
//! BatchV1_1 and fixBatchV1_2 are enabled on mainnet. A Batch carries its inner
//! transactions in `RawTransactions`, and each inner transaction is also applied
//! and stored in the same ledger as a transaction of its own: no signature,
//! `tfInnerBatchTxn` set, and `ParentBatchID` in its metadata pointing to the
//! Batch. The fixture (tests/fixtures/batch-mainnet.json, public ledger data)
//! holds two real mainnet Batches and three of their inner transactions, as
//! binary and as the JSON that public Clio returned for them.

// An integration test is a crate of its own, outside `cfg(test)`: the workspace
// ban on unwrap (for code that parses untrusted data) does not apply to it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use ledger_engine::xrpl_json;
use serde_json::{Map, Value};
use witness_core::hash::{HashPrefix, sha512_half_prefixed};

/// Fields xrpld and Clio add to metadata from other data; they are not in the
/// stored bytes.
const DERIVED: [&str; 5] = [
    "delivered_amount",
    "nftoken_id",
    "nftoken_ids",
    "offer_id",
    "mpt_issuance_id",
];

fn fixture() -> Vec<Value> {
    let raw = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/batch-mainnet.json"),
    )
    .unwrap();
    let v: Value = serde_json::from_str(&raw).unwrap();
    v["transactions"].as_array().unwrap().clone()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn without(mut m: Map<String, Value>, keys: &[&str]) -> Value {
    for k in keys {
        m.remove(*k);
    }
    Value::Object(m)
}

#[test]
fn batch_and_inner_transactions_decode_like_clio() {
    let txs = fixture();
    assert_eq!(txs.len(), 5);
    let mut inner = 0;
    for t in &txs {
        let blob = bytes(&t["tx_blob"]);
        let meta = bytes(&t["meta_blob"]);
        let hash = t["hash"].as_str().unwrap();

        // The hash of an inner transaction is computed like any other.
        let id = sha512_half_prefixed(HashPrefix::TransactionId, &blob);
        assert_eq!(hex::encode_upper(id), hash);

        // The server adds where and when the transaction landed; the decoder
        // adds the hash. Neither is in the transaction's bytes.
        // API version 2 also renames a Payment's Amount to DeliverMax, but not
        // inside RawTransactions.
        let tx = xrpl_json::transaction(&blob).unwrap();
        assert_eq!(tx["hash"], hash);
        let mut ours = tx.clone();
        if ours["TransactionType"] == "Payment"
            && let Some(a) = ours.remove("Amount")
        {
            ours.insert("DeliverMax".into(), a);
        }
        let clio_tx = t["tx_json"].as_object().unwrap().clone();
        assert_eq!(
            without(ours, &["hash"]),
            without(clio_tx, &["ctid", "date", "ledger_index"]),
            "tx_json of {hash}"
        );

        let m = xrpl_json::metadata(&meta).unwrap();
        let clio = t["meta"].as_object().unwrap().clone();
        assert_eq!(
            without(m.clone(), &DERIVED),
            without(clio, &DERIVED),
            "meta of {hash}"
        );

        if tx["TransactionType"] == "Batch" {
            assert!(!tx["RawTransactions"].as_array().unwrap().is_empty());
            assert!(!m.contains_key("ParentBatchID"));
        } else {
            inner += 1;
            // tfInnerBatchTxn, no signature, and the Batch it came from.
            assert_ne!(tx["Flags"].as_u64().unwrap() & 0x4000_0000, 0);
            assert_eq!(tx["SigningPubKey"], "");
            let parent = m["ParentBatchID"].as_str().unwrap();
            assert!(txs.iter().any(|o| o["hash"] == parent), "parent of {hash}");
        }
    }
    assert_eq!(inner, 3);
}
