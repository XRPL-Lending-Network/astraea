//! Number fields (the amounts of XLS-65 vaults and XLS-66 loan brokers and
//! loans) as text, against xrpld.
//!
//! A Number is an i64 mantissa and an i32 exponent. xrpld prints all 19
//! digits the mantissa can hold; Astraea printed 16, so a loan's
//! `PeriodicPayment` of 333333.6250635711767 came out as 333333.6250635711
//! and a vault's `AssetsTotal` of 50000000000000007 as 5e16.
//!
//! `tests/fixtures/number-text-xrpld.txt` holds lines of `mantissa exponent
//! text`: the text is what xrpld's own code prints for these bytes
//! (`Number{mantissa, exponent}` as the deserializer of STNumber builds it,
//! then `to_string`, compiled from `Number.cpp` of the xrpld commit devnet
//! ran on 2026-12-02). It covers 1 to 19 digits, both signs, zero, plain and
//! scientific notation, and the ends of the mantissa and exponent ranges.
//!
//! `tests/fixtures/number-fields-devnet.json` (public ledger data) holds real
//! devnet vaults, loan brokers and loans, and transactions that changed such
//! objects, in binary, with the text xrpld's JSON gives for each Number field.

// An integration test is a crate of its own, outside `cfg(test)`: the workspace
// ban on unwrap (for code that parses untrusted data) does not apply to it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::Path;

use ledger_engine::xrpl_json;
use serde_json::{Value, json};

fn fixture_text(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}

fn devnet() -> Value {
    serde_json::from_str(&fixture_text("number-fields-devnet.json")).unwrap()
}

/// Every Number field anywhere inside a JSON value, by its path.
fn numbers(v: &Value, names: &[&str], path: &str, acc: &mut BTreeMap<String, String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let p = format!("{path}/{k}");
                match x {
                    Value::String(s) if names.contains(&k.as_str()) => {
                        acc.insert(p, s.clone());
                    }
                    _ => numbers(x, names, &p, acc),
                }
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                numbers(x, names, &format!("{path}/{i}"), acc);
            }
        }
        _ => {}
    }
}

fn expected(v: &Value) -> BTreeMap<String, String> {
    v["numbers"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, x)| (k.clone(), x.as_str().unwrap().to_owned()))
        .collect()
}

fn digits(text: &str) -> usize {
    text.split('e')
        .next()
        .unwrap()
        .chars()
        .filter(char::is_ascii_digit)
        .skip_while(|c| *c == '0')
        .count()
}

#[test]
fn a_number_is_printed_as_xrpld_prints_it() {
    let (mut lines, mut scientific, mut negative, mut zero, mut full) = (0, 0, 0, 0, 0);
    for line in fixture_text("number-text-xrpld.txt").lines() {
        let mut parts = line.split(' ');
        let mantissa: i64 = parts.next().unwrap().parse().unwrap();
        let exponent: i32 = parts.next().unwrap().parse().unwrap();
        let text = parts.next().unwrap();
        let mut field = mantissa.to_be_bytes().to_vec();
        field.extend(exponent.to_be_bytes());
        assert_eq!(xrpl_json::number(&field), text, "{mantissa} {exponent}");
        lines += 1;
        scientific += usize::from(text.contains('e'));
        negative += usize::from(text.starts_with('-'));
        zero += usize::from(text == "0");
        full += usize::from(digits(text) == 19);
    }
    // The file was not cut short and still covers each kind.
    assert!(lines >= 3000, "{lines}");
    assert!(scientific >= 1000, "{scientific}");
    assert!(negative >= 1000, "{negative}");
    assert!(zero >= 100, "{zero}");
    assert!(full >= 500, "{full}");
}

#[test]
fn number_fields_of_devnet_objects() {
    let f = devnet();
    let names: Vec<&str> = f["number_fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_str().unwrap())
        .collect();
    let mut by_digits = [0usize; 20];
    let mut values = 0;
    for o in f["objects"].as_array().unwrap() {
        let index = o["index"].as_str().unwrap();
        let key: [u8; 32] = hex::decode(index).unwrap().try_into().unwrap();
        let data = hex::decode(o["binary"].as_str().unwrap()).unwrap();
        let entry = Value::Object(xrpl_json::ledger_entry(&key, &data).unwrap());
        assert_eq!(entry["LedgerEntryType"], o["type"], "{index}");
        let mut got = BTreeMap::new();
        numbers(&entry, &names, "", &mut got);
        let want = expected(o);
        assert_eq!(got, want, "{index}");
        for text in want.values() {
            by_digits[digits(text)] += 1;
            values += 1;
        }
    }
    assert!(values >= 300, "{values}");
    // Each length of mantissa from 1 to 19 digits is there; the ones above
    // 16 are those Astraea cut.
    for (n, count) in by_digits.iter().enumerate().skip(1) {
        assert!(*count > 0, "no Number of {n} digits in the fixture");
    }

    // The two loans the difference was found on.
    let payment = |index: &str| {
        let o = f["objects"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["index"] == index)
            .unwrap();
        let key: [u8; 32] = hex::decode(index).unwrap().try_into().unwrap();
        let data = hex::decode(o["binary"].as_str().unwrap()).unwrap();
        xrpl_json::ledger_entry(&key, &data).unwrap()["PeriodicPayment"].clone()
    };
    assert_eq!(
        payment("B7FCED6FEFDC359495762E35F85497AAF015A2796079D2E106D57FCB380A429D"),
        json!("333333.6250635711767")
    );
    assert_eq!(
        payment("C901A74472AC92160697E862F207EFD1018EDECD9632220989320F2A347DD07F"),
        json!("1250.019818682824872")
    );
}

#[test]
fn number_fields_of_devnet_transactions() {
    let f = devnet();
    let names: Vec<&str> = f["number_fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_str().unwrap())
        .collect();
    let (mut values, mut in_metadata, mut full) = (0, 0, 0);
    for t in f["transactions"].as_array().unwrap() {
        let hash = t["hash"].as_str().unwrap();
        let tx = hex::decode(t["tx_blob"].as_str().unwrap()).unwrap();
        let meta = hex::decode(t["meta_blob"].as_str().unwrap()).unwrap();
        let answer = json!({
            "tx_json": xrpl_json::transaction(&tx).unwrap(),
            "meta": xrpl_json::metadata(&meta).unwrap(),
        });
        assert_eq!(answer["tx_json"]["TransactionType"], t["type"], "{hash}");
        let mut got = BTreeMap::new();
        numbers(&answer, &names, "", &mut got);
        let want = expected(t);
        assert_eq!(got, want, "{hash}");
        for (path, text) in &want {
            values += 1;
            in_metadata += usize::from(path.starts_with("/meta/"));
            full += usize::from(digits(text) >= 17);
        }
    }
    assert!(values >= 100, "{values}");
    assert!(in_metadata >= 80, "{in_metadata}");
    assert!(full >= 5, "{full}");
}
