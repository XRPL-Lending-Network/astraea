//! What the network uses that this build does not know yet.
//!
//! Astraea decodes XRPL binary with the field and type tables of one xrpld
//! release (`definitions.json`) and lists the amendments of that release
//! (crate::amendments). A newer xrpld can bring a field, a transaction or
//! object type, a result code or an amendment that is not in them. The
//! loader still stores such a ledger as it came, byte for byte, and hashes
//! and proofs stay valid; what it cannot do is turn the new parts into JSON.
//! This module finds them, so the loader can report them (log and metrics)
//! and a release with new tables can follow.
//!
//! Two checks:
//! - `scan`: every transaction, its metadata and every changed object of a
//!   ledger, walked field by field, nested objects and arrays included;
//! - `amendments`: the Amendments object, for amendments enabled or with a
//!   validator majority that the table does not have. A majority holds for
//!   two weeks before the amendment is enabled, so this is the early warning.

use std::collections::BTreeSet;

use witness_core::stobject::{self, Field, FieldId, types};
use witness_core::{sha512_half, shamap::tx_id};

use crate::ledger::Ledger;
use crate::xrpl_json::{Definitions, definitions};

const LEDGER_ENTRY_TYPE: FieldId = FieldId::new(types::UINT16, 1);
const TRANSACTION_TYPE: FieldId = FieldId::new(types::UINT16, 2);
const TRANSACTION_RESULT: FieldId = FieldId::new(types::UINT8, 3);
const AMENDMENTS: FieldId = FieldId::new(types::VECTOR256, 3);
const MAJORITIES: FieldId = FieldId::new(types::ARRAY, 16);
const AMENDMENT: FieldId = FieldId::new(types::HASH256, 19);

/// Key of the Amendments object (a singleton).
pub fn amendments_key() -> [u8; 32] {
    sha512_half(&[0x00, b'f'])
}

/// At most this many findings per ledger: one new field can appear in every
/// transaction of a ledger, and one line about it is enough.
const MAX_FINDINGS: usize = 20;

fn check(d: &Definitions, f: &Field<'_>, at: &str, out: &mut BTreeSet<String>) {
    let id = f.id;
    if !d.knows_field(id.type_code, id.field_code) {
        out.insert(format!("field {}:{} in {at}", id.type_code, id.field_code));
    }
    let code16 = || <[u8; 2]>::try_from(f.value).ok().map(u16::from_be_bytes);
    if id == TRANSACTION_TYPE
        && let Some(c) = code16()
        && d.transaction_type(c).is_none()
    {
        out.insert(format!("transaction type {c} in {at}"));
    }
    if id == LEDGER_ENTRY_TYPE
        && let Some(c) = code16()
        && d.ledger_entry_type(c).is_none()
    {
        out.insert(format!("ledger entry type {c} in {at}"));
    }
    if id == TRANSACTION_RESULT
        && let [c] = f.value
        && d.result(i32::from(*c)).is_none()
    {
        out.insert(format!("transaction result {c} in {at}"));
    }
}

fn walk(d: &Definitions, buf: &[u8], array: bool, at: &str, out: &mut BTreeSet<String>) {
    let parsed = if array {
        stobject::items(buf)
    } else {
        stobject::fields(buf)
    };
    let fs = match parsed {
        Ok(fs) => fs,
        // An unknown type code: its length is unknown, nothing after it can be read.
        Err(e) => {
            out.insert(format!("cannot read {at}: {e}"));
            return;
        }
    };
    for f in &fs {
        check(d, f, at, out);
        match f.id.type_code {
            types::OBJECT => walk(d, f.value, false, at, out),
            types::ARRAY => walk(d, f.value, true, at, out),
            _ => {}
        }
    }
}

/// What a ledger holds that the definitions do not know, one line per kind
/// and place, at most `MAX_FINDINGS`. Empty for a ledger fully understood.
pub fn scan(ledger: &Ledger) -> Vec<String> {
    let d = definitions();
    let mut out = BTreeSet::new();
    for (tx, meta) in &ledger.transactions {
        let h = hex::encode_upper(tx_id(tx));
        walk(d, tx, false, &format!("transaction {h}"), &mut out);
        walk(d, meta, false, &format!("metadata of {h}"), &mut out);
        if out.len() >= MAX_FINDINGS {
            break;
        }
    }
    for c in &ledger.changes {
        if out.len() >= MAX_FINDINGS {
            break;
        }
        if !c.data.is_empty() {
            let at = format!("object {}", hex::encode_upper(c.key));
            walk(d, &c.data, false, &at, &mut out);
        }
    }
    out.into_iter().take(MAX_FINDINGS).collect()
}

/// Amendments in the Amendments object (its binary) that the table does not
/// have: enabled ones, and ones with a validator majority, as hex IDs.
pub fn amendments(object: &[u8]) -> Result<(Vec<String>, Vec<String>), String> {
    let known: BTreeSet<[u8; 32]> = crate::amendments::AMENDMENTS
        .iter()
        .map(|(name, _)| sha512_half(name.as_bytes()))
        .collect();
    let unknown = |id: &[u8]| -> Option<String> {
        let id: [u8; 32] = id.try_into().ok()?;
        (!known.contains(&id)).then(|| hex::encode_upper(id))
    };
    let fs = stobject::fields(object).map_err(|e| format!("Amendments object: {e}"))?;
    let enabled = stobject::find(&fs, AMENDMENTS)
        .map(|v| v.chunks(32).filter_map(unknown).collect())
        .unwrap_or_default();
    let mut majority = Vec::new();
    if let Some(m) = fs.iter().find(|f| f.id == MAJORITIES) {
        for item in stobject::children(m).map_err(|e| e.to_string())? {
            let inner = stobject::fields(item.value).map_err(|e| e.to_string())?;
            if let Some(id) = stobject::find(&inner, AMENDMENT).and_then(unknown) {
                majority.push(id);
            }
        }
    }
    Ok((enabled, majority))
}
