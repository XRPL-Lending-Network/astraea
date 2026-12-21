//! Replay requests against a real ledger without a network or a running node.
//! Run the timing loop with cargo test --release -p ledger-engine --test
//! rpc_history -- --ignored --nocapture.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ledger_engine::api::Engine;
use ledger_engine::cold::{self, Cold, Kinds};
use ledger_engine::history::{HistoryReader, HistoryWriter};
use ledger_engine::ledger::Ledger;
use ledger_engine::state::StateStore;
use ledger_engine::{index, rawjson, xrpl_json};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy)]
enum Store {
    Hot,
    Pending,
    Cold,
}

struct Sample {
    seq: u32,
    engine: Engine,
    account: String,
    hash: String,
    ctid: String,
}

fn sample(dir: &Path, store: Store) -> Sample {
    let (header, transactions) = common::sample();
    let ledger = Ledger {
        header,
        transactions,
        changes: vec![],
    };
    let seq = ledger.verify().unwrap().sequence;
    let entries = index::entries(&ledger).unwrap();
    let last = entries.last().unwrap();
    let mut counts = BTreeMap::new();
    for entry in &entries {
        for account in &entry.accounts {
            *counts.entry(*account).or_insert(0usize) += 1;
        }
    }
    let (account, _) = counts.into_iter().max_by_key(|(_, n)| *n).unwrap();
    let state = StateStore::open(&dir.join("state")).unwrap();
    let history = dir.join("history");
    std::fs::create_dir_all(&history).unwrap();
    match store {
        Store::Hot | Store::Pending => {
            state
                .load_snapshot(seq - 1, &[], std::iter::empty())
                .unwrap();
            let body = ledger.encode();
            state.apply_ledger(seq, &ledger, &body).unwrap();
            state.set_confirmed(seq).unwrap();
            if matches!(store, Store::Hot) {
                let mut writer =
                    HistoryWriter::create(&history, seq, 1, 1, 1, None, false).unwrap();
                writer.append(seq, body, None).unwrap();
                writer.finish().unwrap();
                state.drop_pending(seq).unwrap();
            }
        }
        Store::Cold => {
            state
                .load_snapshot(seq, &ledger.header, std::iter::empty())
                .unwrap();
            let mut next = ledger.header.clone();
            next[..4].copy_from_slice(&(seq + 1).to_be_bytes());
            next[12..44].copy_from_slice(&ledger.header().unwrap().hash());
            state.apply(seq + 1, &next, &[]).unwrap();
            state.set_confirmed(seq + 1).unwrap();
            cold::write(&history, &[ledger], Kinds::Explicit).unwrap();
            let cold = Cold::open(&history).unwrap();
            ledger_engine::coldindex::build(&history, &cold, seq, seq).unwrap();
        }
    }
    Sample {
        seq,
        engine: Engine {
            state: Arc::new(state),
            blocks: HistoryReader::open(&history).unwrap(),
            network_id: 0,
            started: Instant::now(),
            confirmer: None,
            quorum: Mutex::new((seq, 0)),
        },
        account: xrpl_json::account(&account),
        hash: hex::encode_upper(last.id),
        ctid: format!("{:08X}{:04X}0000", 0xC000_0000 | seq, last.index),
    }
}

fn answer(engine: &Engine, method: &str, params: &Value) -> String {
    let result = rawjson::with(|| engine.handle(method, params.as_object().unwrap())).unwrap();
    rawjson::to_string(&Value::Object(result))
}

#[test]
fn transaction_lookups_agree_with_the_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let s = sample(dir.path(), Store::Hot);
    let (_, txs) = common::sample();
    let mut ids: Vec<_> = txs
        .iter()
        .map(|(tx, _)| hex::encode_upper(witness_core::shamap::tx_id(tx)))
        .collect();
    ids.sort_unstable();
    for api in [1, 2] {
        let params = json!({"api_version":api, "transactions":true});
        let hashes: Value = serde_json::from_str(&answer(&s.engine, "ledger", &params)).unwrap();
        assert_eq!(hashes["ledger"]["transactions"], json!(ids));
        for binary in [false, true] {
            let hash = json!({"transaction":s.hash, "api_version":api, "binary":binary});
            let ctid = json!({"ctid":s.ctid, "api_version":api, "binary":binary});
            let by_hash = answer(&s.engine, "tx", &hash);
            assert_eq!(by_hash, answer(&s.engine, "tx", &ctid));
            let tx: Value = serde_json::from_str(&by_hash).unwrap();
            assert_eq!(tx["hash"], s.hash);
            assert_eq!(tx["ctid"], s.ctid);
            let params =
                json!({"api_version":api, "transactions":true, "expand":true, "binary":binary});
            let wire = answer(&s.engine, "ledger", &params);
            let plain = s
                .engine
                .handle("ledger", params.as_object().unwrap())
                .unwrap();
            assert_eq!(wire, serde_json::to_string(&plain).unwrap());
            let txs = plain["ledger"]["transactions"].as_array().unwrap();
            assert_eq!(txs.len(), 511);
            if binary {
                let meta = if api == 1 { "meta" } else { "meta_blob" };
                let blob = if api == 1 { "tx" } else { "tx_blob" };
                assert!(
                    txs.iter()
                        .any(|t| t["tx_blob"] == tx[blob] && t[meta] == tx[meta])
                );
            }
        }
    }
}

#[test]
fn cold_and_pending_answers_match_hot_history() {
    let hot_dir = tempfile::tempdir().unwrap();
    let hot = sample(hot_dir.path(), Store::Hot);
    for store in [Store::Pending, Store::Cold] {
        let dir = tempfile::tempdir().unwrap();
        let s = sample(dir.path(), store);
        for api in [1, 2] {
            for binary in [false, true] {
                for (method, mut params) in [
                    ("tx", json!({"transaction":s.hash})),
                    ("tx", json!({"ctid":s.ctid})),
                    ("ledger", json!({"ledger_index":s.seq, "transactions":true})),
                    (
                        "transaction_entry",
                        json!({"tx_hash":s.hash, "ledger_index":s.seq}),
                    ),
                    (
                        "account_tx",
                        json!({"account":s.account, "ledger_index":s.seq, "limit":5}),
                    ),
                    (
                        "account_tx",
                        json!({"account":s.account, "ledger_index":s.seq, "limit":5, "tx_type":"pAyMeNt"}),
                    ),
                ] {
                    params["api_version"] = json!(api);
                    params["binary"] = json!(binary);
                    let got = answer(&s.engine, method, &params);
                    let plain = s
                        .engine
                        .handle(method, params.as_object().unwrap())
                        .unwrap();
                    assert_eq!(
                        got,
                        serde_json::to_string(&plain).unwrap(),
                        "{method} {params}"
                    );
                    assert_eq!(
                        got,
                        answer(&hot.engine, method, &params),
                        "{method} {params}"
                    );
                    if method == "account_tx" {
                        let page: Value = serde_json::from_str(&got).unwrap();
                        assert!(page["marker"].is_object());
                    }
                }
            }
        }
    }
}

#[test]
fn account_pages_and_book_changes_keep_their_order() {
    for store in [Store::Hot, Store::Cold] {
        let dir = tempfile::tempdir().unwrap();
        let s = sample(dir.path(), store);
        let books = answer(&s.engine, "book_changes", &json!({"ledger_index":s.seq}));
        let books: Value = serde_json::from_str(&books).unwrap();
        assert_eq!(books["changes"].as_array().unwrap().len(), 1);
        let change = &books["changes"][0];
        assert_eq!(change["volume_a"], "10000000");
        assert_eq!(change["volume_b"], "4004.805766920304");
        assert_eq!(change["open"], "2497.000000000001");

        let mut all = Vec::new();
        for forward in [false, true] {
            let mut p =
                json!({"account":s.account, "ledger_index":s.seq, "limit":3, "forward":forward});
            let mut hashes = Vec::new();
            loop {
                let page = s
                    .engine
                    .handle("account_tx", p.as_object().unwrap())
                    .unwrap();
                let rows = page["transactions"].as_array().unwrap();
                hashes.extend(
                    rows.iter()
                        .map(|row| row["hash"].as_str().unwrap().to_owned()),
                );
                assert!(hashes.len() <= 511);
                let Some(marker) = page.get("marker") else {
                    break;
                };
                assert_eq!(rows.len(), 3);
                assert_ne!(p["marker"], *marker);
                p["marker"] = marker.clone();
            }
            assert!(hashes.len() > 5);
            if !forward {
                all = hashes;
                all.reverse();
            } else {
                assert_eq!(hashes, all);
            }
        }
    }
}

#[test]
fn cached_cold_rows_follow_the_published_index_range() {
    let dir = tempfile::tempdir().unwrap();
    let s = sample(dir.path(), Store::Cold);
    let seq = s.seq;
    let tx = json!({"transaction":s.hash.to_ascii_lowercase(),"api_version":2});
    let ledger = json!({"ledger_index":seq,"api_version":2});
    let expanded = json!({"ledger_index":seq,"api_version":2,"transactions":true,"expand":true});
    let page = json!({"account":s.account,"ledger_index":seq,"api_version":2,"limit":8});
    let query = |m, p: &Value| s.engine.handle(m, p.as_object().unwrap());
    for (method, params) in [
        ("tx", &tx),
        ("ledger", &ledger),
        ("ledger", &expanded),
        ("account_tx", &page),
    ] {
        let expected = serde_json::to_string(&query(method, params).unwrap()).unwrap();
        for _ in 0..3 {
            assert_eq!(answer(&s.engine, method, params), expected);
        }
    }
    let expected = answer(&s.engine, "tx", &tx);
    let by_ctid = json!({"ctid":s.ctid,"api_version":2});
    assert_eq!(expected, answer(&s.engine, "tx", &by_ctid));
    for bad in ["1".repeat(62), "f".repeat(65), "x".repeat(64)] {
        assert_eq!(
            query("tx", &json!({"transaction":bad})).unwrap_err().error,
            "invalidParams"
        );
    }
    {
        let _expired = ledger_engine::limits::start(std::time::Duration::ZERO);
        for (m, p) in [("tx", &tx), ("ledger", &expanded), ("account_tx", &page)] {
            assert_eq!(query(m, p).unwrap_err().error, "tooBusy");
        }
    }

    // Publication can remove a partition temporarily while replacing it.
    // Neither the rendered rows nor the verified position extend the range.
    let visible = dir
        .path()
        .join("history")
        .join(format!("coldidx-{seq:010}.json"));
    let hidden = visible.with_extension("hidden");
    std::fs::rename(&visible, &hidden).unwrap();
    s.engine.blocks.refresh().unwrap();
    assert_eq!(s.engine.range().unwrap(), (seq + 1, seq + 1));
    for params in [&tx, &by_ctid] {
        assert_eq!(query("tx", params).unwrap_err().error, "txnNotFound");
    }
    for params in [&ledger, &expanded] {
        assert_eq!(query("ledger", params).unwrap_err().error, "lgrNotFound");
    }
    std::fs::rename(&hidden, &visible).unwrap();
    s.engine.blocks.refresh().unwrap();
    assert_eq!(s.engine.range().unwrap(), (seq, seq + 1));
    assert_eq!(answer(&s.engine, "tx", &tx), expected);
}

#[test]
fn missing_transactions_and_deadlines_keep_their_rpc_errors() {
    for store in [Store::Hot, Store::Cold] {
        let dir = tempfile::tempdir().unwrap();
        let s = sample(dir.path(), store);
        let error = |method, params: Value| {
            s.engine
                .handle(method, params.as_object().unwrap())
                .unwrap_err()
        };
        let bad_network = format!("{}0001", &s.ctid[..12]);
        assert_eq!(
            error("tx", json!({"ctid":bad_network})).error,
            "wrongNetwork"
        );
        let missing = format!("{}FFFF0000", &s.ctid[..8]);
        for (lo, covered) in [(s.seq, true), (s.seq - 1, false)] {
            for mut p in [
                json!({"transaction":"00".repeat(32)}),
                json!({"ctid":missing}),
            ] {
                p["min_ledger"] = json!(lo);
                p["max_ledger"] = json!(s.seq);
                let e = error("tx", p);
                assert_eq!(e.error, "txnNotFound");
                assert_eq!(e.searched_all, Some(covered));
            }
        }
        let _deadline = ledger_engine::limits::start(std::time::Duration::ZERO);
        for (method, p) in [
            ("tx", json!({"ctid":s.ctid})),
            (
                "account_tx",
                json!({"account":s.account, "ledger_index":s.seq}),
            ),
            ("book_changes", json!({"ledger_index":s.seq})),
            ("ledger", json!({"transactions":true, "ledger_index":s.seq})),
            ("proof_tx", json!({"transaction":s.hash})),
        ] {
            assert_eq!(error(method, p).error, "tooBusy", "{method}");
        }
    }
}

#[test]
#[ignore = "release timing loop"]
fn bench_rpc_history() {
    measure(Store::Hot);
}

#[test]
#[ignore = "release timing loop"]
fn bench_rpc_cold() {
    measure(Store::Cold);
}

fn measure(store: Store) {
    let dir = tempfile::tempdir().unwrap();
    let s = sample(dir.path(), store);
    let cases = [
        ("tx_hash", "tx", json!({"transaction":s.hash}), 501),
        ("tx_ctid", "tx", json!({"ctid":s.ctid}), 101),
        (
            "tx_binary",
            "tx",
            json!({"transaction":s.hash, "binary":true}),
            501,
        ),
        ("ledger_hashes", "ledger", json!({"transactions":true}), 101),
        (
            "ledger_binary",
            "ledger",
            json!({"transactions":true,"expand":true,"binary":true}),
            31,
        ),
        (
            "ledger_json",
            "ledger",
            json!({"transactions":true,"expand":true}),
            31,
        ),
        (
            "account_tx",
            "account_tx",
            json!({"account":s.account, "limit":200}),
            101,
        ),
        (
            "account_filter",
            "account_tx",
            json!({"account":s.account, "limit":200, "tx_type":"Payment"}),
            101,
        ),
    ];
    for (name, method, mut params, count) in cases {
        if matches!(store, Store::Cold) && method != "tx" {
            params["ledger_index"] = json!(s.seq);
        }
        for api in [1, 2] {
            params["api_version"] = json!(api);
            let expected = answer(&s.engine, method, &params);
            let mut ns = Vec::with_capacity(count);
            for _ in 0..count {
                let now = Instant::now();
                let response = answer(&s.engine, method, &params);
                ns.push(now.elapsed().as_nanos());
                assert_eq!(response, expected);
            }
            ns.sort_unstable();
            println!(
                "{name}_{api} {} {} {} {:x}",
                ns[count / 2],
                ns[count * 95 / 100],
                expected.len(),
                Sha256::digest(&expected)
            );
        }
    }
}
