//! Ledger Engine v0 API, compatible with Clio: ledger, tx, account_tx,
//! ledger_entry, account_info, server_info, ping; account objects and
//! ledger_data live in the `owned` module.
//!
//! Responses match Clio 2.8 field for field, in API v1 and v2 (v2 by default,
//! as in a stock Clio): the same object JSON (the `xrpl_json` module), the same
//! transaction additions (delivered_amount, DeliverMax, ctid, synthetic
//! NFT fields, mpt_issuance_id), the same account_tx marker, the same error codes.
//!
//! Data covers only validated ledgers, starting with the first one after the state snapshot:
//! there is no "current" or "closed" here. Requests are served from the same
//! process that writes ledgers, because only one process can open the fjall store.

use std::sync::Arc;
use std::time::Instant;

use serde_json::{Map, Value, json};
use witness_core::keys::decode_base58;
use witness_core::ledger::LedgerHeader;
use witness_core::sha512_half;

use crate::history::HistoryReader;
use crate::ledger::Ledger;
use crate::state::{AccountTx, StateStore, TxPosition};
use crate::xrpl_json::{self, definitions};

/// Seconds from the Unix epoch to the XRPL epoch (2000-01-01).
const RIPPLE_EPOCH: i64 = 946_684_800;
/// First mainnet ledger whose metadata records DeliveredAmount (rippled's
/// DeliveredAmount.h, Clio's getDeliveredAmount).
const FIRST_LEDGER_WITH_DELIVERED_AMOUNT: u32 = 4_594_095;
const ACCOUNT_TX_LIMIT_DEFAULT: usize = 200;
const ACCOUNT_TX_LIMIT_MAX: usize = 1000;
/// How often the history directory is checked for new cold files.
const COLD_RESCAN: std::time::Duration = std::time::Duration::from_secs(30);

/// `account_flags` of `account_info`: name, AccountRoot flag, and the
/// amendment that introduced the flag, if one did.
const ACCOUNT_FLAGS: [(&str, u64, Option<&str>); 15] = [
    ("defaultRipple", 0x0080_0000, None),
    ("depositAuth", 0x0100_0000, None),
    ("disableMasterKey", 0x0010_0000, None),
    ("disallowIncomingXRP", 0x0008_0000, None),
    ("globalFreeze", 0x0040_0000, None),
    ("noFreeze", 0x0020_0000, None),
    ("passwordSpent", 0x0001_0000, None),
    ("requireAuthorization", 0x0004_0000, None),
    ("requireDestinationTag", 0x0002_0000, None),
    (
        "disallowIncomingNFTokenOffer",
        0x0400_0000,
        Some("DisallowIncoming"),
    ),
    (
        "disallowIncomingCheck",
        0x0800_0000,
        Some("DisallowIncoming"),
    ),
    (
        "disallowIncomingPayChan",
        0x1000_0000,
        Some("DisallowIncoming"),
    ),
    (
        "disallowIncomingTrustline",
        0x2000_0000,
        Some("DisallowIncoming"),
    ),
    ("allowTrustLineClawback", 0x8000_0000, Some("Clawback")),
    ("allowTrustLineLocking", 0x4000_0000, Some("TokenEscrow")),
];

/// What a successful payment delivered, as rippled and Clio report it: the
/// DeliveredAmount of the metadata; without it the Amount, but only from the
/// ledger where partial payments began to record what they delivered. In
/// older mainnet ledgers it is unknown. Other networks started after that.
fn delivered_amount(
    tx: &serde_json::Map<String, Value>,
    meta: &serde_json::Map<String, Value>,
    network_id: u32,
    seq: u32,
) -> Value {
    delivered_amount_of(
        meta.get("DeliveredAmount").cloned(),
        tx.get("Amount").cloned(),
        network_id,
        seq,
    )
}

fn delivered_amount_of(
    delivered: Option<Value>,
    amount: Option<Value>,
    network_id: u32,
    seq: u32,
) -> Value {
    let amount_is_delivered = network_id != 0 || seq >= FIRST_LEDGER_WITH_DELIVERED_AMOUNT;
    delivered
        .or_else(|| amount.filter(|_| amount_is_delivered))
        .unwrap_or_else(|| json!("unavailable"))
}

/// `min_ledger` and `max_ledger` of `tx`, as Clio checks them: unsigned
/// integers; when both are given, in order and at most 1000 ledgers apart.
fn tx_window(p: &Map<String, Value>) -> Res<Option<(u32, u32)>> {
    let bound = |name: &str| -> Res<Option<u32>> {
        match p.get(name) {
            None => Ok(None),
            Some(v) => v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .map(Some)
                .ok_or_else(|| invalid_params("Invalid parameters.")),
        }
    };
    let (Some(lo), Some(hi)) = (bound("min_ledger")?, bound("max_ledger")?) else {
        return Ok(None);
    };
    if lo > hi {
        return Err(rpc_err("invalidLgrRange", 79, "Ledger range is invalid."));
    }
    if hi - lo > 1000 {
        return Err(rpc_err(
            "excessiveLgrRange",
            78,
            "Ledger range exceeds 1000.",
        ));
    }
    Ok(Some((lo, hi)))
}

/// Response error: code, number and message, as in Clio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    pub error: &'static str,
    pub code: i32,
    pub message: String,
    /// `tx` only: whether the whole `min_ledger..=max_ledger` window the
    /// client named is on this server, as Clio reports with txnNotFound.
    pub searched_all: Option<bool>,
}

pub(crate) fn rpc_err(error: &'static str, code: i32, message: impl Into<String>) -> RpcError {
    RpcError {
        error,
        code,
        message: message.into(),
        searched_all: None,
    }
}

pub(crate) fn invalid_params(message: &str) -> RpcError {
    rpc_err("invalidParams", 31, message)
}

pub(crate) fn lgr_not_found() -> RpcError {
    rpc_err("lgrNotFound", 21, "ledgerNotFound")
}

pub(crate) fn internal(e: String) -> RpcError {
    if e == crate::limits::EXCEEDED {
        return crate::limits::exceeded();
    }
    rpc_err("internal", 73, e)
}

pub(crate) type Res<T> = Result<T, RpcError>;

/// Date from a number of days since 1970-01-01 (Hinnant's algorithm).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn split_time(ripple_secs: u32) -> (i64, u32, u32, i64, i64, i64) {
    let t = i64::from(ripple_secs) + RIPPLE_EPOCH;
    let (y, m, d) = civil(t.div_euclid(86_400));
    let s = t.rem_euclid(86_400);
    (y, m, d, s / 3600, s / 60 % 60, s % 60)
}

/// Like `toStringIso` in xrpld: 2026-10-24T17:39:52Z.
pub fn time_iso(ripple_secs: u32) -> String {
    let (y, m, d, hh, mm, ss) = split_time(ripple_secs);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Like `to_string(NetClock::time_point)`: 2026-Oct-24 17:39:52.000000000 UTC.
pub fn time_human(ripple_secs: u32) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, m, d, hh, mm, ss) = split_time(ripple_secs);
    format!(
        "{y:04}-{}-{d:02} {hh:02}:{mm:02}:{ss:02}.000000000 UTC",
        MONTHS[(m - 1) as usize]
    )
}

/// Object key: SHA-512Half of the namespace and fields.
pub(crate) fn keylet(space: u8, parts: &[&[u8]]) -> [u8; 32] {
    let mut b = vec![0, space];
    for p in parts {
        b.extend_from_slice(p);
    }
    sha512_half(&b)
}

/// Request api_version: 1 or 2, default 2, as in Clio.
pub(crate) fn api_version(p: &Map<String, Value>) -> Res<u32> {
    match p.get("api_version") {
        None | Some(Value::Null) => Ok(2),
        // An integer only: Clio and xrpld refuse "1" as a string.
        Some(v) => match v.as_u64() {
            Some(a @ 1..=2) => Ok(a as u32),
            _ => Err(rpc_err(
                "invalid_API_version",
                6000,
                "API version must be an integer between 1 and 2",
            )),
        },
    }
}

/// Whether a transaction involves the MPT issuance `id` (uppercase hex MPTID),
/// as Clio's `referencesMptIssuance`: when it succeeded, an MPToken or
/// MPTokenIssuance it touched belongs to the issuance; in any case, a field of
/// the transaction itself names it (MPTokenIssuanceID, an MPT amount or asset).
fn references_mpt(tx: &Map<String, Value>, meta: &Map<String, Value>, id: &str) -> bool {
    let is = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case(id))
    };
    if meta.get("TransactionResult").and_then(Value::as_str) == Some("tesSUCCESS") {
        let nodes = meta.get("AffectedNodes").and_then(Value::as_array);
        for n in nodes.into_iter().flatten() {
            let Some((kind, node)) = n.as_object().and_then(|o| o.iter().next()) else {
                continue;
            };
            let fields = if kind == "CreatedNode" {
                "NewFields"
            } else {
                "FinalFields"
            };
            let Some(f) = node.get(fields).and_then(Value::as_object) else {
                continue;
            };
            match node.get("LedgerEntryType").and_then(Value::as_str) {
                Some("MPToken") if is(f.get("MPTokenIssuanceID")) => return true,
                Some("MPTokenIssuance") => {
                    let seq = f.get("Sequence").and_then(Value::as_u64);
                    let issuer = f.get("Issuer").map(account_id);
                    if let (Some(seq), Some(Ok(issuer))) = (seq, issuer)
                        && let Ok(seq) = u32::try_from(seq)
                    {
                        let mut mptid = seq.to_be_bytes().to_vec();
                        mptid.extend_from_slice(&issuer);
                        if hex::encode_upper(mptid) == id {
                            return true;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    tx.iter().any(|(k, v)| {
        (k == "MPTokenIssuanceID" && is(Some(v)))
            || v.as_object().is_some_and(|o| is(o.get("mpt_issuance_id")))
    })
}

pub(crate) fn account_id(v: &Value) -> Res<[u8; 20]> {
    v.as_str()
        .and_then(decode_account)
        .ok_or_else(|| rpc_err("actMalformed", 35, "accountMalformed"))
}

/// An account ID from its base58 address.
pub(crate) fn decode_account(s: &str) -> Option<[u8; 20]> {
    match decode_base58(s) {
        Some((0, a)) => a.try_into().ok(),
        _ => None,
    }
}

pub(crate) fn hash256(v: &Value, what: &str) -> Res<[u8; 32]> {
    v.as_str()
        .and_then(|s| hex::decode(s).ok())
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| invalid_params(&format!("{what}Malformed")))
}

pub(crate) fn as_bool(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().is_some_and(|n| n != 0),
        _ => false,
    }
}

/// A flag Clio takes only as a JSON boolean: anything else, `null` and
/// numbers included, is `invalidParams`. Absent means false.
pub(crate) fn strict_bool(p: &Map<String, Value>, field: &str) -> Res<bool> {
    match p.get(field) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(invalid_params("Invalid parameters.")),
    }
}

/// An account field as Clio's `accountValidator` checks it: a missing
/// required field, a value that is not a string, and an address that does not
/// decode are three different errors.
pub(crate) fn account_field(
    p: &Map<String, Value>,
    key: &str,
    required: bool,
) -> Res<Option<[u8; 20]>> {
    match p.get(key) {
        None if required => Err(invalid_params(&format!("Required field '{key}' missing"))),
        None => Ok(None),
        Some(Value::String(s)) => decode_account(s)
            .map(Some)
            .ok_or_else(|| rpc_err("actMalformed", 35, format!("{key}Malformed"))),
        Some(_) => Err(invalid_params(&format!("{key}NotString"))),
    }
}

/// Days since 1970-01-01 of a date (Hinnant's algorithm, the inverse of `civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Unix seconds of a ledger_index `date`, read as Clio reads it with
/// `strptime("%Y-%m-%dT%TZ")` and `timegm`: fields of up to their width in
/// digits, anything after the `Z` ignored.
fn utc_seconds(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let mut at = 0;
    // A field of up to `width` digits in [lo, hi], after separator `sep`.
    let mut field = |sep: Option<u8>, width: usize, lo: i64, hi: i64| -> Option<i64> {
        if let Some(c) = sep {
            if b.get(at) != Some(&c) {
                return None;
            }
            at += 1;
        }
        let start = at;
        while at < b.len() && at - start < width && b[at].is_ascii_digit() {
            at += 1;
        }
        let n: i64 = s.get(start..at)?.parse().ok()?;
        (lo..=hi).contains(&n).then_some(n)
    };
    let y = field(None, 4, 0, 9999)?;
    let mo = field(Some(b'-'), 2, 1, 12)?;
    let d = field(Some(b'-'), 2, 1, 31)?;
    let hh = field(Some(b'T'), 2, 0, 23)?;
    let mm = field(Some(b':'), 2, 0, 59)?;
    let ss = field(Some(b':'), 2, 0, 61)?;
    if b.get(at) != Some(&b'Z') {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + hh * 3600 + mm * 60 + ss)
}

pub(crate) fn as_u32(v: &Value) -> Option<u32> {
    match v {
        Value::Number(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

/// Reads validated ledgers, state and indexes.
#[derive(Debug)]
pub struct Engine {
    pub state: Arc<StateStore>,
    pub blocks: HistoryReader,
    pub network_id: u32,
    pub started: Instant,
    /// Quorum confirmation, for evidence bundles (Proof API).
    pub confirmer: Option<crate::confirm::Confirmer>,
    /// Latest quorum for server_info: ledger and count.
    pub quorum: std::sync::Mutex<(u32, usize)>,
}

/// What to do with each transaction `txs_at` reads: its position, the
/// transaction, its metadata and the ledger's header.
pub(crate) type TxVisit<'a> = dyn FnMut(&AccountTx, &[u8], &[u8], &LedgerHeader) -> Res<()> + 'a;

/// Transaction with metadata as JSON, plus what responses need to know about it.
pub(crate) struct Expanded {
    pub(crate) tx: Map<String, Value>,
    pub(crate) meta: Map<String, Value>,
    pub(crate) index: u32,
}

impl Engine {
    /// Range of ledgers that have history, state and quorum
    /// confirmation: anything loaded but not yet confirmed
    /// is not served.
    pub fn range(&self) -> Res<(u32, u32)> {
        // Cold history published to the directory without a restart.
        if let Err(e) = self.blocks.refresh_cold_every(COLD_RESCAN) {
            tracing::warn!("cold history not reread: {e}");
        }
        let base = self.state.base().map_err(internal)?;
        let confirmed = self.state.confirmed().map_err(internal)?;
        match (base, confirmed) {
            // Cold history with indexes that reaches the snapshot extends
            // the range downward without a gap.
            (Some(b), Some(c)) if c > b => {
                let cold = self.blocks.cold_index().first_contiguous_to(b);
                Ok((cold.unwrap_or(b + 1).min(b + 1), c))
            }
            _ => Err(rpc_err("notReady", 13, "Not ready to handle this request.")),
        }
    }

    /// First ledger of hot history; everything before it is cold.
    fn hot_first(&self) -> Res<u32> {
        Ok(self.state.base().map_err(internal)?.map_or(0, |b| b + 1))
    }

    pub(crate) fn header(&self, seq: u32) -> Res<(Vec<u8>, LedgerHeader)> {
        let raw = match self.state.header(seq).map_err(internal)? {
            Some(r) => r,
            // Before the snapshot: header from cold history, read alone; a
            // ledger kept in hot history files falls back to its frame.
            None if seq < self.hot_first()? => {
                match self.blocks.cold_header(seq).map_err(internal)? {
                    Some(h) => h,
                    None => {
                        self.blocks
                            .get_txs(seq)
                            .map_err(internal)?
                            .ok_or_else(lgr_not_found)?
                            .header
                    }
                }
            }
            None => return Err(lgr_not_found()),
        };
        let h = LedgerHeader::parse(&raw).map_err(|e| internal(e.to_string()))?;
        Ok((raw, h))
    }

    pub(crate) fn ledger(&self, seq: u32) -> Res<Ledger> {
        // Responses need only the header and transactions: the transaction frame
        // is read without the state changes. If it isn't in history, it is still
        // pending; between the two checks the ledger can move from pending to
        // history, hence the second look at history.
        if let Some(l) = self.blocks.get_txs_known(seq).map_err(internal)? {
            return Ok(l);
        }
        match self.state.pending_ledger(seq).map_err(internal)? {
            Some(b) => Ledger::decode(&b).map_err(internal),
            None => {
                // Outside the range, rereading the directory is pointless: such a request
                // (a ctid for some other ledger) would otherwise cost two full scans.
                let (lo, hi) = self.range()?;
                if seq < lo || seq > hi {
                    return Err(lgr_not_found());
                }
                self.blocks.refresh().map_err(internal)?;
                self.blocks
                    .get_txs(seq)
                    .map_err(internal)?
                    .ok_or_else(lgr_not_found)
            }
        }
    }

    pub(crate) fn resolve_ledger(&self, p: &Map<String, Value>) -> Res<u32> {
        self.resolve(p)
    }

    pub(crate) fn ledger_txs(&self, seq: u32) -> Res<Ledger> {
        self.ledger(seq)
    }

    pub(crate) fn entry_key_of(&self, p: &Map<String, Value>) -> Res<[u8; 32]> {
        Ok(crate::selector::entry_key(p)?.0)
    }

    /// The requested ledger: ledger_hash, ledger_index, or the latest validated one.
    pub(crate) fn resolve(&self, p: &Map<String, Value>) -> Res<u32> {
        let (min, max) = self.range()?;
        let by_hash = match p.get("ledger_hash") {
            Some(v) if !v.is_null() => {
                let h = hash256(v, "ledgerHash")?;
                let hot = self.state.ledger_by_hash(&h).map_err(internal)?;
                let seq = match hot {
                    Some(s) => Some(s),
                    None => self
                        .blocks
                        .cold_index()
                        .ledger_by_hash(&h)
                        .map_err(internal)?,
                };
                Some(seq.ok_or_else(lgr_not_found)?)
            }
            _ => None,
        };
        let by_index = match p.get("ledger_index") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s == "validated" => None,
            // Clio: a negative number is a ledger that does not exist.
            Some(v) if v.as_i64().is_some_and(|i| i < 0) => return Err(lgr_not_found()),
            Some(v) => Some(as_u32(v).ok_or_else(|| invalid_params("ledgerIndexMalformed"))?),
        };
        let seq = match (by_hash, by_index) {
            // Clio answers by the hash and does not compare the index with it.
            (Some(h), _) => h,
            (None, Some(i)) => i,
            (None, None) => max,
        };
        if seq < min || seq > max {
            return Err(lgr_not_found());
        }
        Ok(seq)
    }

    /// Like `resolve`, for state methods: state exists only from the snapshot on,
    /// and below it there is only transaction history. There the ledger is reported
    /// as missing, as on a server without that ledger, not as an internal error.
    pub(crate) fn resolve_state(&self, p: &Map<String, Value>) -> Res<u32> {
        let seq = self.resolve(p)?;
        match self.state.base().map_err(internal)? {
            Some(b) if seq >= b => Ok(seq),
            _ => Err(lgr_not_found()),
        }
    }

    /// Like `resolve_state`, but below the snapshot it also accepts ledgers the
    /// attached old state (the version index over cold history) answers for.
    /// Only methods that read objects by key use it: account_info, ledger_entry,
    /// account_lines and account_objects. The rest keep `resolve_state`.
    pub(crate) fn resolve_old_state(&self, p: &Map<String, Value>) -> Res<u32> {
        let seq = self.resolve(p)?;
        if self
            .state
            .base()
            .map_err(internal)?
            .is_some_and(|b| seq >= b)
        {
            return Ok(seq);
        }
        match self.state.old_range() {
            Some((lo, hi)) if seq >= lo && seq <= hi => Ok(seq),
            _ => Err(lgr_not_found()),
        }
    }

    pub(crate) fn header_json(
        &self,
        raw: &[u8],
        h: &LedgerHeader,
        binary: bool,
        api: u32,
    ) -> Map<String, Value> {
        let mut m = Map::new();
        if binary {
            m.insert("ledger_data".into(), json!(hex::encode_upper(raw)));
        } else {
            m.insert(
                "account_hash".into(),
                json!(hex::encode_upper(h.account_hash)),
            );
            m.insert("close_flags".into(), json!(h.close_flags));
            m.insert("close_time".into(), json!(h.close_time));
            m.insert("close_time_human".into(), json!(time_human(h.close_time)));
            m.insert(
                "close_time_resolution".into(),
                json!(h.close_time_resolution),
            );
            m.insert("close_time_iso".into(), json!(time_iso(h.close_time)));
            m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
            m.insert("parent_close_time".into(), json!(h.parent_close_time));
            m.insert(
                "parent_hash".into(),
                json!(hex::encode_upper(h.parent_hash)),
            );
            m.insert("total_coins".into(), json!(h.total_drops.to_string()));
            m.insert(
                "transaction_hash".into(),
                json!(hex::encode_upper(h.transaction_hash)),
            );
            m.insert(
                "ledger_index".into(),
                if api < 2 {
                    json!(h.sequence.to_string())
                } else {
                    json!(h.sequence)
                },
            );
        }
        m.insert("closed".into(), json!(true));
        m
    }

    /// Like `toExpandedJson` in Clio.
    /// `nft` adds synthetic NFT fields: Clio adds them in tx and account_tx,
    /// but not in ledger.
    /// What `expand` does, without ctid, on objects written straight as
    /// text; the transaction has no `hash` yet. Also the TransactionIndex.
    /// `None` when the answer needs what only `expand` adds: a created
    /// issuance's ID, or (with `nft`) the synthetic NFT fields.
    #[allow(clippy::type_complexity)]
    fn expand_text<'a>(
        &self,
        tx: &'a [u8],
        meta: &'a [u8],
        seq: u32,
        api: u32,
        nft: bool,
    ) -> Res<Option<(xrpl_json::TextObject<'a>, xrpl_json::TextObject<'a>, u32)>> {
        let mut t = xrpl_json::TextObject::decode(tx).map_err(internal)?;
        let mut m = xrpl_json::TextObject::decode(meta).map_err(internal)?;
        let tt = t.value("TransactionType").map_err(internal)?;
        let tt = tt.as_ref().and_then(Value::as_str).unwrap_or("");
        let success =
            m.value("TransactionResult").map_err(internal)?.as_ref() == Some(&json!("tesSUCCESS"));
        if success && (tt == "MPTokenIssuanceCreate" || (nft && tt.starts_with("NFToken"))) {
            return Ok(None);
        }
        let index = m
            .value("TransactionIndex")
            .map_err(internal)?
            .as_ref()
            .and_then(Value::as_u64)
            .and_then(|i| u32::try_from(i).ok())
            .unwrap_or(0);
        let amount = t.value("Amount").map_err(internal)?;
        if success && matches!(tt, "Payment" | "CheckCash" | "AccountDelete") {
            let delivered = delivered_amount_of(
                m.value("DeliveredAmount").map_err(internal)?,
                amount.clone(),
                self.network_id,
                seq,
            );
            m.set("delivered_amount", delivered);
        }
        if tt == "Payment"
            && let Some(a) = amount
        {
            t.set("DeliverMax", a);
            if api > 1 {
                t.remove("Amount");
            }
        }
        Ok(Some((t, m, index)))
    }

    pub(crate) fn expand(
        &self,
        tx: &[u8],
        meta: &[u8],
        seq: u32,
        api: u32,
        ctid: bool,
        nft: bool,
    ) -> Res<Expanded> {
        let mut t = xrpl_json::transaction(tx).map_err(internal)?;
        let mut m = xrpl_json::metadata(meta).map_err(internal)?;
        let index = m
            .get("TransactionIndex")
            .and_then(Value::as_u64)
            .and_then(|i| u32::try_from(i).ok())
            .unwrap_or(0);
        let tt = t
            .get("TransactionType")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let success = m.get("TransactionResult").and_then(Value::as_str) == Some("tesSUCCESS");

        if success && matches!(tt.as_str(), "Payment" | "CheckCash" | "AccountDelete") {
            let delivered = delivered_amount(&t, &m, self.network_id, seq);
            m.insert("delivered_amount".into(), delivered);
        }
        if tt == "Payment"
            && let Some(a) = t.get("Amount").cloned()
        {
            t.insert("DeliverMax".into(), a);
            if api > 1 {
                t.remove("Amount");
            }
        }
        if success
            && tt == "MPTokenIssuanceCreate"
            && let Some(id) = created_mpt_issuance(&m)
        {
            m.insert("mpt_issuance_id".into(), json!(id));
        }
        if success && nft {
            nft_synthetic(&tt, &t, &mut m);
        }
        if ctid && let Some(c) = self.ctid(seq, index) {
            t.insert("ctid".into(), json!(c));
        }
        Ok(Expanded {
            tx: t,
            meta: m,
            index,
        })
    }

    pub(crate) fn ctid(&self, seq: u32, index: u32) -> Option<String> {
        if seq > 0x0FFF_FFFF || index > 0xFFFF || self.network_id > 0xFFFF {
            return None;
        }
        let v = ((0xC000_0000u64 + u64::from(seq)) << 32)
            + (u64::from(index) << 16)
            + u64::from(self.network_id);
        Some(format!("{v:016X}"))
    }

    pub fn handle(&self, method: &str, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let api = api_version(p)?;
        match method {
            "ping" => Ok(Map::new()),
            "server_info" => self.server_info(),
            "ledger" => self.ledger_rpc(p, api),
            "tx" => self.tx(p, api),
            "account_tx" => self.account_tx(p, api),
            "ledger_entry" => self.ledger_entry(p),
            "account_info" => self.account_info(p, api),
            "account_objects" => self.account_objects(p),
            "account_lines" => self.account_lines(p),
            "account_offers" => self.account_offers(p),
            "mpt_holders" => self.mpt_holders(p),
            "account_mptoken_issuances" => self.account_mptoken_issuances(p),
            "account_mptokens" => self.account_mptokens(p),
            "vault_info" => self.vault_info(p),
            "feature" => self.feature(p),
            "account_nfts" => self.account_nfts(p),
            "nft_buy_offers" => self.nft_buy_offers(p),
            "nft_sell_offers" => self.nft_sell_offers(p),
            "nft_info" => self.nft_info(p),
            "nft_history" => self.nft_history(p, api),
            "nfts_by_issuer" => self.nfts_by_issuer(p),
            "ledger_data" => self.ledger_data(p, api),
            "book_changes" => self.book_changes(p),
            "proof_ledger" => self.proof_ledger(p),
            "proof_tx" => self.proof_tx(p),
            "proof_entry" => self.proof_entry(p),
            "random" => self.random(),
            "ledger_index" => self.ledger_index(p),
            "transaction_entry" => self.transaction_entry(p, api),
            "account_currencies" => self.account_currencies(p),
            "gateway_balances" => self.gateway_balances(p, api),
            "noripple_check" => self.noripple_check(p, api),
            "account_channels" => self.account_channels(p),
            "deposit_authorized" => self.deposit_authorized(p),
            "book_offers" => self.book_offers(p),
            "amm_info" => self.amm_info(p),
            "get_aggregate_price" => self.get_aggregate_price(p),
            _ => Err(rpc_err("unknownCmd", 32, "Unknown method.")),
        }
    }

    /// The last ledger served and how many seconds ago it closed.
    pub fn last_ledger_age(&self) -> Res<(u32, i64)> {
        let (_, max) = self.range()?;
        let (_, h) = self.header(max)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Ok((max, (now - RIPPLE_EPOCH - i64::from(h.close_time)).max(0)))
    }

    fn server_info(&self) -> Res<Map<String, Value>> {
        let (min, max) = self.range()?;
        let (_, h) = self.header(max)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let age = (now - RIPPLE_EPOCH - i64::from(h.close_time)).max(0);
        let micros = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_micros())
            .unwrap_or(0);
        let mut validated = json!({
            "age": age,
            "hash": hex::encode_upper(h.hash()),
            "seq": max,
        });
        // Fees and reserves come from the FeeSettings object.
        if let Some((base, reserve, inc)) = self.fee_drops(max)? {
            validated["base_fee_xrp"] = json!(base as f64 / 1e6);
            validated["reserve_base_xrp"] = json!(reserve as f64 / 1e6);
            validated["reserve_inc_xrp"] = json!(inc as f64 / 1e6);
        }
        let mut info = json!({
            "complete_ledgers": format!("{min}-{max}"),
            "load_factor": 1,
            "astraea_version": env!("CARGO_PKG_VERSION"),
            "network_id": self.network_id,
            "uptime": self.started.elapsed().as_secs(),
            "time": time_human((now - RIPPLE_EPOCH).max(0) as u32)
                .replace(".000000000", &format!(".{micros:06}")),
            "validated_ledger": validated,
            // Our own: what is loaded and how much of it is confirmed by quorum.
            "astraea": {
                "loaded_ledger": self.state.last().map_err(internal)?,
                "confirmed_ledger": max,
                "confirmation_rule": "full-unl",
                "state_root_checked": true,
            },
        });
        if let Some(q) = self.quorum_at(max, &h.hash()) {
            info["validation_quorum"] = json!(q);
        }
        // State before the snapshot, when a version index over cold history is attached.
        if let Some((lo, hi)) = self.state.old_range() {
            info["astraea"]["old_state_ledgers"] = json!(format!("{lo}-{hi}"));
        }
        let mut m = Map::new();
        m.insert("info".into(), info);
        m.insert("validated".into(), json!(true));
        Ok(m)
    }

    /// Fee and reserves for the ledger from FeeSettings, in drops: base
    /// fee, account reserve, owner reserve. Fields after XRPFees are
    /// BaseFeeDrops and the rest; before it, BaseFee (hex) and ReserveBase/Increment.
    pub(crate) fn fee_drops(&self, seq: u32) -> Res<Option<(u64, u64, u64)>> {
        let Some(fees) = self.state.get(&keylet(b'e', &[]), seq).map_err(internal)? else {
            return Ok(None);
        };
        let Ok(Value::Object(f)) = xrpl_json::object(definitions(), &fees) else {
            return Ok(None);
        };
        let drops = |k: &str, old: &str| {
            f.get(k)
                .and_then(|v| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                .or_else(|| f.get(old).and_then(Value::as_u64))
                .or_else(|| {
                    f.get(old)
                        .and_then(|v| v.as_str())
                        .and_then(|s| u64::from_str_radix(s, 16).ok())
                })
        };
        Ok(
            match (
                drops("BaseFeeDrops", "BaseFee"),
                drops("ReserveBaseDrops", "ReserveBase"),
                drops("ReserveIncrementDrops", "ReserveIncrement"),
            ) {
                (Some(b), Some(r), Some(i)) => Some((b, r, i)),
                _ => None,
            },
        )
    }

    /// UNL quorum per ledger: server_info is requested often, and deciding from
    /// validations isn't cheap, so it's done once per ledger.
    fn quorum_at(&self, seq: u32, hash: &[u8; 32]) -> Option<usize> {
        let c = self.confirmer.as_ref()?;
        let mut g = self.quorum.lock().unwrap_or_else(|p| p.into_inner());
        if g.0 != seq {
            *g = (seq, c.check(seq, hash).quorum);
        }
        (g.1 > 0).then_some(g.1)
    }

    fn ledger_rpc(&self, p: &Map<String, Value>, api: u32) -> Res<Map<String, Value>> {
        // Clio does not dump the state: both flags must be booleans, and
        // `true` is refused before the ledger is looked up.
        for field in ["full", "accounts"] {
            match p.get(field) {
                None | Some(Value::Bool(false)) => {}
                Some(Value::Bool(true)) => {
                    return Err(rpc_err(
                        "notSupported",
                        75,
                        format!("Not supported field '{field}'s value 'true'"),
                    ));
                }
                Some(_) => return Err(invalid_params("Invalid parameters.")),
            }
        }
        // Clio takes these flags only as booleans.
        let transactions = strict_bool(p, "transactions")?;
        let expand = strict_bool(p, "expand")?;
        let binary = strict_bool(p, "binary")?;
        let owner_funds = strict_bool(p, "owner_funds")?;
        let diff = strict_bool(p, "diff")?;
        strict_bool(p, "queue")?;
        // Owner funds are read from the state of the ledger, so the ledger
        // must have state here, as for the state methods.
        let seq = if owner_funds && transactions && expand {
            self.resolve_old_state(p)?
        } else {
            self.resolve(p)?
        };
        let (raw, h) = self.header(seq)?;
        let mut header = self.header_json(&raw, &h, binary, api);
        if diff {
            header.insert("diff".into(), self.ledger_diff(seq, binary)?);
        }
        if transactions {
            let l = self.ledger(seq)?;
            // Clio returns a ledger's transactions in hash order.
            let mut txs: Vec<(String, &[u8], &[u8])> = l
                .transactions
                .iter()
                .map(|(t, m)| {
                    (
                        xrpl_json::hex_upper(&witness_core::shamap::tx_id(t)),
                        &t[..],
                        &m[..],
                    )
                })
                .collect();
            txs.sort_by(|a, b| a.0.cmp(&b.0));
            let mut out = Vec::with_capacity(txs.len());
            for (hash, tx, meta) in txs {
                crate::limits::check_rpc()?;
                if !expand {
                    out.push(json!(hash));
                    continue;
                }
                if !binary
                    && crate::rawjson::enabled()
                    && let Some((mut t, m, _)) = self.expand_text(tx, meta, seq, api, true)?
                {
                    // Written straight as text: the same JSON as below.
                    let funds = if owner_funds {
                        self.offer_funds(tx, seq)?
                    } else {
                        None
                    };
                    let meta_text = m.into_text().map_err(internal)?;
                    if api < 2 {
                        if let Some(f) = funds {
                            t.set("owner_funds", json!(f));
                        }
                        t.set("hash", json!(hash));
                        t.set("metaData", crate::rawjson::raw(meta_text));
                        out.push(crate::rawjson::raw(t.into_text().map_err(internal)?));
                    } else {
                        let mut entry = Map::new();
                        entry.insert("validated".into(), json!(true));
                        entry.insert("ledger_index".into(), json!(seq));
                        entry.insert("close_time_iso".into(), json!(time_iso(h.close_time)));
                        entry.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
                        entry.insert("hash".into(), json!(hash));
                        entry.insert(
                            "tx_json".into(),
                            crate::rawjson::raw(t.into_text().map_err(internal)?),
                        );
                        entry.insert("meta".into(), crate::rawjson::raw(meta_text));
                        if let Some(f) = funds {
                            entry.insert("owner_funds".into(), json!(f));
                        }
                        out.push(Value::Object(entry));
                    }
                    continue;
                }
                // Clio 2.9 adds the synthetic NFT fields here (2.8 did not).
                let e = self.expand(tx, meta, seq, api, false, true)?;
                let funds = if owner_funds && !binary {
                    self.offer_funds(tx, seq)?
                } else {
                    None
                };
                let mut entry = Map::new();
                if api < 2 {
                    if binary {
                        entry.insert("meta".into(), json!(xrpl_json::hex_upper(meta)));
                        entry.insert("tx_blob".into(), json!(xrpl_json::hex_upper(tx)));
                    } else {
                        entry = e.tx;
                        entry.insert("metaData".into(), Value::Object(e.meta));
                        if let Some(f) = funds {
                            entry.insert("owner_funds".into(), json!(f));
                        }
                    }
                } else if binary {
                    entry.insert("meta_blob".into(), json!(xrpl_json::hex_upper(meta)));
                    entry.insert("tx_blob".into(), json!(xrpl_json::hex_upper(tx)));
                    entry.insert("hash".into(), json!(hash));
                } else {
                    let mut t = e.tx;
                    t.remove("hash");
                    entry.insert("validated".into(), json!(true));
                    entry.insert("ledger_index".into(), json!(seq));
                    entry.insert("close_time_iso".into(), json!(time_iso(h.close_time)));
                    entry.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
                    entry.insert("hash".into(), json!(hash));
                    entry.insert("tx_json".into(), Value::Object(t));
                    entry.insert("meta".into(), Value::Object(e.meta));
                    if let Some(f) = funds {
                        entry.insert("owner_funds".into(), json!(f));
                    }
                }
                out.push(Value::Object(entry));
            }
            header.insert("transactions".into(), Value::Array(out));
        }
        let mut m = Map::new();
        m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
        m.insert("ledger_index".into(), json!(seq));
        m.insert("validated".into(), json!(true));
        m.insert("ledger".into(), Value::Object(header));
        Ok(m)
    }

    /// `diff` of `ledger`, as in Clio: every object the ledger changed, by
    /// key, with the object after the change (JSON, or hex with `binary`)
    /// and an empty string for one it deleted.
    fn ledger_diff(&self, seq: u32, binary: bool) -> Res<Value> {
        let no_state = |e: String| {
            if e.contains("before the snapshot") {
                lgr_not_found()
            } else {
                internal(e)
            }
        };
        let pairs = |l: Ledger| -> Vec<([u8; 32], Vec<u8>)> {
            l.changes.into_iter().map(|c| (c.key, c.data)).collect()
        };
        let mut changes = match self.state.pending_ledger(seq).map_err(internal)? {
            Some(b) => pairs(Ledger::decode(&b).map_err(internal)?),
            None => match self.blocks.get(seq) {
                Ok(Some(b)) => pairs(Ledger::decode(&b).map_err(internal)?),
                Ok(None) => return Err(lgr_not_found()),
                // A cold segment whose source did not tell created from
                // modified has the patches all the same, and `diff` needs
                // no more than these.
                Err(e) if e.contains("does not distinguish created from modified") => {
                    self.blocks
                        .cold_patches(seq)
                        .map_err(internal)?
                        .ok_or_else(lgr_not_found)?
                        .1
                }
                Err(e) => return Err(no_state(e)),
            },
        };
        changes.sort_by_key(|c| c.0);
        let mut out = Vec::with_capacity(changes.len());
        for (key, data) in changes {
            crate::limits::check_rpc()?;
            let object = if data.is_empty() {
                json!("")
            } else if binary {
                json!(xrpl_json::hex_upper(&data))
            } else {
                let mut node = xrpl_json::ledger_entry(&key, &data).map_err(internal)?;
                gravatar(&mut node);
                Value::Object(node)
            };
            out.push(json!({"object_id": hex::encode_upper(key), "object": object}));
        }
        Ok(Value::Array(out))
    }

    /// `owner_funds` of an OfferCreate in `ledger` with `owner_funds`, as Clio
    /// adds it there and to the transaction streams (`subs`); None for any
    /// other transaction.
    fn offer_funds(&self, tx: &[u8], seq: u32) -> Res<Option<String>> {
        let Ok(Value::Object(t)) = xrpl_json::object(definitions(), tx) else {
            return Ok(None);
        };
        if t.get("TransactionType").and_then(Value::as_str) != Some("OfferCreate") {
            return Ok(None);
        }
        self.owner_funds(seq, &t)
    }

    fn book_changes(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let seq = self.resolve(p)?;
        let (_, h) = self.header(seq)?;
        let l = self.ledger(seq)?;
        let mut m = Map::new();
        m.insert("type".into(), json!("bookChanges"));
        m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
        m.insert("ledger_index".into(), json!(seq));
        m.insert("ledger_time".into(), json!(h.close_time));
        m.insert("validated".into(), json!(true));
        m.insert(
            "changes".into(),
            Value::Array(crate::bookchanges::compute(&l.transactions)),
        );
        Ok(m)
    }

    fn tx(&self, p: &Map<String, Value>, api: u32) -> Res<Map<String, Value>> {
        let window = tx_window(p)?;
        // Clio adds `searched_all` to txnNotFound when the client named a
        // window: whether all of it is on this server.
        let not_found = || {
            let mut e = rpc_err("txnNotFound", 29, "Transaction not found.");
            if let Some((lo, hi)) = window {
                e.searched_all = Some(self.range().is_ok_and(|(min, max)| min <= lo && hi <= max));
            }
            e
        };
        let (seq, pos) = match (p.get("transaction"), p.get("ctid")) {
            (Some(_), Some(_)) | (None, None) => return Err(invalid_params("Invalid parameters.")),
            (Some(t), None) => {
                // Clio's errors for a hash that is not one.
                let id = t
                    .as_str()
                    .ok_or_else(|| invalid_params("transactionNotString"))?;
                let id = hex::decode(id)
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .ok_or_else(|| invalid_params("transactionMalformed"))?;
                match self.state.tx_location(&id).map_err(internal)? {
                    Some(at) => at,
                    None => self.cold_tx(&id)?.ok_or_else(not_found)?,
                }
            }
            (None, Some(c)) => {
                let v = c
                    .as_str()
                    .and_then(|s| u64::from_str_radix(s, 16).ok())
                    .filter(|v| v >> 60 == 0xC)
                    .ok_or_else(|| invalid_params("Invalid parameters."))?;
                let seq = ((v >> 32) & 0x0FFF_FFFF) as u32;
                let index = ((v >> 16) & 0xFFFF) as u32;
                let net = (v & 0xFFFF) as u32;
                if net != self.network_id {
                    return Err(rpc_err(
                        "wrongNetwork",
                        4,
                        format!(
                            "Wrong network. You should submit this request to a node running on NetworkID: {net}"
                        ),
                    ));
                }
                // A request out of time is not a missing transaction.
                let l = self
                    .ledger(seq)
                    .map_err(|e| if e.error == "tooBusy" { e } else { not_found() })?;
                let pos = l
                    .transactions
                    .iter()
                    .position(|(_, m)| {
                        xrpl_json::metadata(m)
                            .ok()
                            .and_then(|m| m.get("TransactionIndex").and_then(Value::as_u64))
                            == Some(u64::from(index))
                    })
                    .ok_or_else(not_found)?;
                (seq, pos as u32)
            }
        };
        let (min, max) = self.range()?;
        if seq < min || seq > max {
            return Err(not_found());
        }
        let l = self.ledger(seq)?;
        let (tx, meta) = l
            .transactions
            .get(pos as usize)
            .ok_or_else(|| internal("no transaction at this position".into()))?;
        let (_, h) = self.header(seq)?;
        // With api_version 1 the transaction's fields are the result itself,
        // which has to stay a map; only version 2 is written as text.
        if api > 1
            && !as_bool(p.get("binary"))
            && crate::rawjson::enabled()
            && let Some((mut t, meta_obj, index)) = self.expand_text(tx, meta, seq, api, true)?
        {
            // Written straight as text: the same JSON as below.
            let hash = xrpl_json::hex_upper(&witness_core::shamap::tx_id(tx));
            let ctid = self.ctid(seq, index);
            let meta_text = crate::rawjson::raw(meta_obj.into_text().map_err(internal)?);
            if let Some(c) = &ctid {
                t.set("ctid", json!(c));
            }
            t.set("date", json!(h.close_time));
            t.set("ledger_index", json!(seq));
            let mut m = Map::new();
            m.insert("hash".into(), json!(hash));
            m.insert(
                "tx_json".into(),
                crate::rawjson::raw(t.into_text().map_err(internal)?),
            );
            m.insert("meta".into(), meta_text);
            m.insert("validated".into(), json!(true));
            m.insert("ledger_index".into(), json!(seq));
            m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
            m.insert("close_time_iso".into(), json!(time_iso(h.close_time)));
            if let Some(c) = ctid {
                m.insert("ctid".into(), json!(c));
            }
            return Ok(m);
        }
        let e = self.expand(tx, meta, seq, api, true, true)?;
        let ctid = self.ctid(seq, e.index);
        let hash = e.tx.get("hash").cloned().unwrap_or(Value::Null);
        let binary = as_bool(p.get("binary"));
        let mut m = Map::new();
        if api < 2 {
            if binary {
                m.insert("meta".into(), json!(xrpl_json::hex_upper(meta)));
                m.insert("tx".into(), json!(xrpl_json::hex_upper(tx)));
                m.insert("hash".into(), hash);
            } else {
                m = e.tx;
                m.insert("meta".into(), Value::Object(e.meta));
            }
            m.insert("validated".into(), json!(true));
            m.insert("date".into(), json!(h.close_time));
            m.insert("ledger_index".into(), json!(seq));
            m.insert("inLedger".into(), json!(seq));
        } else {
            if binary {
                m.insert("meta_blob".into(), json!(xrpl_json::hex_upper(meta)));
                m.insert("tx_blob".into(), json!(xrpl_json::hex_upper(tx)));
                m.insert("hash".into(), hash);
            } else {
                let mut t = e.tx;
                t.insert("date".into(), json!(h.close_time));
                if let Some(c) = &ctid {
                    t.insert("ctid".into(), json!(c));
                }
                t.insert("ledger_index".into(), json!(seq));
                if let Some(hv) = t.remove("hash") {
                    m.insert("hash".into(), hv);
                }
                m.insert("tx_json".into(), Value::Object(t));
                m.insert("meta".into(), Value::Object(e.meta));
            }
            m.insert("validated".into(), json!(true));
            m.insert("ledger_index".into(), json!(seq));
            m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
            m.insert("close_time_iso".into(), json!(time_iso(h.close_time)));
        }
        if let Some(c) = ctid {
            m.insert("ctid".into(), json!(c));
        }
        Ok(m)
    }

    /// Transaction by hash in cold history: XTXH candidates are checked by
    /// recomputing the hash.
    pub(crate) fn cold_tx(&self, id: &[u8; 32]) -> Res<Option<(u32, u32)>> {
        for (seq, pos) in self
            .blocks
            .cold_index()
            .tx_candidates(id)
            .map_err(internal)?
        {
            if let Some(l) = self.blocks.get_txs(seq).map_err(internal)?
                && l.transactions
                    .get(pos as usize)
                    .is_some_and(|(t, _)| witness_core::shamap::tx_id(t) == *id)
            {
                return Ok(Some((seq, pos)));
            }
        }
        Ok(None)
    }

    /// Account history positions in [min, max] starting from `start` (inclusive):
    /// the hot part uses fjall indexes, deeper ones use cold indexes, and a page
    /// continues across the boundary. Cold entries have u32::MAX as the position in the ledger.
    fn account_positions(
        &self,
        account: &[u8; 20],
        min: u32,
        max: u32,
        forward: bool,
        take: usize,
        start: Option<TxPosition>,
    ) -> Res<Vec<AccountTx>> {
        let hot_first = self.hot_first()?;
        let cold_max = hot_first.checked_sub(1);
        let mut out = Vec::new();
        let cold = |lo: TxPosition, hi: TxPosition, n: usize| -> Res<Vec<AccountTx>> {
            Ok(self
                .blocks
                .cold_index()
                .account_tx(account, lo, hi, forward, n)
                .map_err(internal)?
                .into_iter()
                .map(|at| AccountTx { at, pos: u32::MAX })
                .collect())
        };
        let hot = |n: usize, s: Option<TxPosition>| -> Res<Vec<AccountTx>> {
            Ok(self
                .state
                .account_tx(account, min.max(hot_first), max, forward, n, s)
                .map_err(internal)?
                .transactions)
        };
        let lowest = TxPosition {
            ledger: min,
            index: 0,
        };
        let cold_top = cold_max.map(|c| TxPosition {
            ledger: max.min(c),
            index: u32::MAX,
        });
        if forward {
            if let Some(top) = cold_top
                && min <= top.ledger
                && start.is_none_or(|s| s <= top)
            {
                out.extend(cold(start.unwrap_or(lowest).max(lowest), top, take)?);
            }
            if out.len() < take && max >= hot_first {
                out.extend(hot(
                    take - out.len(),
                    start.filter(|s| s.ledger >= hot_first),
                )?);
            }
        } else {
            if max >= hot_first && start.is_none_or(|s| s.ledger >= hot_first) {
                out.extend(hot(take, start)?);
            }
            if out.len() < take
                && let Some(top) = cold_top
                && min <= top.ledger
            {
                let hi = start.filter(|s| *s <= top).unwrap_or(top);
                out.extend(cold(lowest, hi, take - out.len())?);
            }
        }
        Ok(out)
    }

    fn account_tx(&self, p: &Map<String, Value>, api: u32) -> Res<Map<String, Value>> {
        let account = account_id(
            p.get("account")
                .ok_or_else(|| invalid_params("Required field 'account' missing"))?,
        )?;
        let (range_min, range_max) = self.range()?;
        let (mut min, mut max) = (range_min, range_max);
        let bound = |k: &str| -> Res<Option<u32>> {
            match p.get(k) {
                None | Some(Value::Null) => Ok(None),
                Some(v) => match v.as_i64() {
                    Some(-1) => Ok(None),
                    Some(n) => u32::try_from(n)
                        .map(Some)
                        .map_err(|_| invalid_params("Invalid parameters.")),
                    None => Err(invalid_params("Invalid parameters.")),
                },
            }
        };
        let (lo, hi) = (bound("ledger_index_min")?, bound("ledger_index_max")?);
        if let Some(lo) = lo {
            if api > 1 && (lo > range_max || lo < range_min) {
                return Err(rpc_err("lgrIdxMalformed", 58, "ledgerSeqMinOutOfRange"));
            }
            min = min.max(lo);
        }
        if let Some(hi) = hi {
            if api > 1 && (hi > range_max || hi < range_min) {
                return Err(rpc_err("lgrIdxMalformed", 58, "ledgerSeqMaxOutOfRange"));
            }
            max = max.min(hi);
        }
        if min > max {
            return Err(if api == 1 {
                rpc_err("lgrIdxsInvalid", 57, "Ledger indexes invalid.")
            } else {
                rpc_err("invalidLgrRange", 79, "Ledger range is invalid.")
            });
        }
        if p.contains_key("ledger_hash") || p.contains_key("ledger_index") {
            if api > 1 && (lo.is_some() || hi.is_some()) {
                return Err(invalid_params("containsLedgerSpecifierAndRange"));
            }
            if lo.is_none() && hi.is_none() {
                let seq = self.resolve(p)?;
                (min, max) = (seq, seq);
            }
        }
        let forward = as_bool(p.get("forward"));
        let limit = match p.get("limit") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_u64()
                    .filter(|n| *n >= 1)
                    .ok_or_else(|| invalid_params("Invalid parameters."))? as usize,
            ),
        };
        let take = limit
            .unwrap_or(ACCOUNT_TX_LIMIT_DEFAULT)
            .clamp(1, ACCOUNT_TX_LIMIT_MAX);
        // Clio's marker is the position of the last returned transaction: the next
        // page starts strictly after it.
        let after = match p.get("marker") {
            None | Some(Value::Null) => None,
            Some(Value::Object(mk)) => {
                let ledger = mk
                    .get("ledger")
                    .and_then(as_u32)
                    .ok_or_else(|| invalid_params("Invalid parameters."))?;
                let seq = mk
                    .get("seq")
                    .and_then(as_u32)
                    .ok_or_else(|| invalid_params("Invalid parameters."))?;
                Some(TxPosition { ledger, index: seq })
            }
            Some(_) => return Err(invalid_params("Invalid parameters.")),
        };
        if let Some(a) = after {
            marker_in_range(a, range_max)?;
        }
        // The next position after marker. There may be none if marker is right at
        // the edge: then the page is empty rather than starting over.
        let start = after.map(|a| after_marker(a, forward));
        let page = match start {
            Some(None) => crate::state::AccountTxPage {
                transactions: Vec::new(),
                marker: None,
            },
            start => crate::state::AccountTxPage {
                transactions: self.account_positions(
                    &account,
                    min,
                    max,
                    forward,
                    take,
                    start.flatten(),
                )?,
                marker: None,
            },
        };
        let binary = as_bool(p.get("binary"));
        // As in Clio, tx_type and mpt_issuance_id filter the page after it is
        // read: a page can come back shorter than limit, with a marker.
        let tx_type = match p.get("tx_type") {
            None => None,
            Some(Value::String(s)) if definitions().is_transaction_type(s) => {
                Some(s.to_ascii_lowercase())
            }
            Some(Value::String(_)) => return Err(invalid_params("Invalid field 'tx_type'.")),
            Some(_) => return Err(invalid_params("Invalid field 'tx_type', not string.")),
        };
        let mpt = match p.get("mpt_issuance_id") {
            None => None,
            Some(Value::String(s)) => Some(
                hex::decode(s)
                    .ok()
                    .filter(|b| b.len() == 24)
                    .map(hex::encode_upper)
                    .ok_or_else(|| invalid_params("mpt_issuance_idMalformed"))?,
            ),
            Some(_) => return Err(invalid_params("mpt_issuance_idNotString")),
        };
        let mut out = Vec::with_capacity(page.transactions.len());
        self.txs_at(&page.transactions, &mut |t, tx, meta, h| {
            if tx_type.is_some() || mpt.is_some() {
                let tj = xrpl_json::transaction(tx).map_err(internal)?;
                if let Some(want) = &tx_type {
                    let tt = tj.get("TransactionType").and_then(Value::as_str);
                    if tt.is_some_and(|tt| !tt.eq_ignore_ascii_case(want)) {
                        return Ok(());
                    }
                }
                if let Some(id) = &mpt {
                    let mj = xrpl_json::metadata(meta).map_err(internal)?;
                    if !references_mpt(&tj, &mj, id) {
                        return Ok(());
                    }
                }
            }
            let mut obj = Map::new();
            if binary {
                obj.insert(
                    if api > 1 { "meta_blob" } else { "meta" }.into(),
                    json!(xrpl_json::hex_upper(meta)),
                );
                obj.insert("tx_blob".into(), json!(xrpl_json::hex_upper(tx)));
                obj.insert("validated".into(), json!(true));
                obj.insert("ledger_index".into(), json!(t.at.ledger));
                out.push(Value::Object(obj));
                return Ok(());
            }
            if crate::rawjson::enabled()
                && let Some((mut tj, m, index)) =
                    self.expand_text(tx, meta, t.at.ledger, api, true)?
            {
                // Written straight as text: the same JSON as below.
                let hash = xrpl_json::hex_upper(&witness_core::shamap::tx_id(tx));
                if let Some(c) = self.ctid(t.at.ledger, index) {
                    tj.set("ctid", json!(c));
                }
                tj.set("date", json!(h.close_time));
                tj.set("ledger_index", json!(t.at.ledger));
                if api < 2 {
                    tj.set("hash", json!(hash));
                    tj.set("inLedger", json!(t.at.ledger));
                } else {
                    obj.insert("ledger_index".into(), json!(t.at.ledger));
                    obj.insert("hash".into(), json!(hash));
                    obj.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
                    obj.insert("close_time_iso".into(), json!(time_iso(h.close_time)));
                }
                obj.insert(
                    "meta".into(),
                    crate::rawjson::raw(m.into_text().map_err(internal)?),
                );
                obj.insert(
                    if api < 2 { "tx" } else { "tx_json" }.into(),
                    crate::rawjson::raw(tj.into_text().map_err(internal)?),
                );
                obj.insert("validated".into(), json!(true));
                out.push(Value::Object(obj));
                return Ok(());
            }
            let e = self.expand(tx, meta, t.at.ledger, api, false, true)?;
            let mut tj = e.tx;
            if let Some(c) = self.ctid(t.at.ledger, e.index) {
                tj.insert("ctid".into(), json!(c));
            }
            tj.insert("date".into(), json!(h.close_time));
            tj.insert("ledger_index".into(), json!(t.at.ledger));
            if api < 2 {
                tj.insert("inLedger".into(), json!(t.at.ledger));
            } else {
                obj.insert("ledger_index".into(), json!(t.at.ledger));
                if let Some(hv) = tj.remove("hash") {
                    obj.insert("hash".into(), hv);
                }
                obj.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
                obj.insert("close_time_iso".into(), json!(time_iso(h.close_time)));
            }
            obj.insert("meta".into(), Value::Object(e.meta));
            obj.insert(
                if api < 2 { "tx" } else { "tx_json" }.into(),
                Value::Object(tj),
            );
            obj.insert("validated".into(), json!(true));
            out.push(Value::Object(obj));
            Ok(())
        })?;
        let mut m = Map::new();
        m.insert("account".into(), json!(xrpl_json::account(&account)));
        m.insert("ledger_index_min".into(), json!(min));
        m.insert("ledger_index_max".into(), json!(max));
        // Full page: marker points to the last returned one, as in Clio.
        if page.transactions.len() == take
            && let Some(last) = page.transactions.last()
        {
            m.insert(
                "marker".into(),
                json!({ "ledger": last.at.ledger, "seq": last.at.index }),
            );
        }
        m.insert("transactions".into(), Value::Array(out));
        m.insert("validated".into(), json!(true));
        if let Some(l) = limit {
            m.insert("limit".into(), json!(l.clamp(1, ACCOUNT_TX_LIMIT_MAX)));
        }
        Ok(m)
    }

    /// The transactions at these positions, in order, each with its
    /// ledger's header. Cold ones are read up front, block by block in
    /// parallel, and only those: a ledger's other transactions are not decoded.
    /// A transaction is found by TransactionIndex; the stored position is a
    /// hint, and cold history doesn't know it.
    pub(crate) fn txs_at(&self, list: &[AccountTx], each: &mut TxVisit<'_>) -> Res<()> {
        let hot_first = self.hot_first()?;
        let wants: Vec<(u32, u32)> = list
            .iter()
            .filter(|t| t.at.ledger < hot_first)
            .map(|t| (t.at.ledger, t.at.index))
            .collect();
        let mut cold = self.blocks.cold_transactions(&wants).map_err(internal)?;
        let mut cache: Option<(u32, Ledger, LedgerHeader)> = None;
        for t in list {
            crate::limits::check_rpc()?;
            if cache.as_ref().is_none_or(|(s, _, _)| *s != t.at.ledger) {
                let l = match cold.remove(&t.at.ledger) {
                    Some(l) => l,
                    None => self.ledger(t.at.ledger)?,
                };
                let h = LedgerHeader::parse(&l.header).map_err(|e| internal(e.to_string()))?;
                cache = Some((t.at.ledger, l, h));
            }
            let Some((_, l, h)) = &cache else { continue };
            let is = |(_, m): &&(Vec<u8>, Vec<u8>)| tx_index_of(m) == Some(t.at.index);
            let (tx, meta) =
                match l.transactions.get(t.pos as usize).filter(is) {
                    Some(x) => x,
                    None => l.transactions.iter().find(is).ok_or_else(|| {
                        internal("no transaction with this TransactionIndex".into())
                    })?,
                };
            each(t, tx, meta, h)?;
        }
        Ok(())
    }

    fn ledger_entry(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let binary = strict_bool(p, "binary")?;
        let include_deleted = strict_bool(p, "include_deleted")?;
        let (key, expected) = crate::selector::entry_key(p)?;
        let seq = self.resolve_old_state(p)?;
        let (_, h) = self.header(seq)?;
        let not_found = || rpc_err("entryNotFound", 98, "Entry not found.");
        // include_deleted, as in Clio: a deleted object as it was in the
        // ledger before the one that deleted it.
        let version = self.state.version(&key, seq).map_err(internal)?;
        // The ledger before the deleting one must have state, hot or old.
        let before_readable = match &version {
            Some((at, _)) if *at > 0 => self.state.serves(at - 1).map_err(internal)?,
            _ => false,
        };
        let (data, deleted) = match version {
            Some((_, v)) if !v.is_empty() => (v, None),
            Some((at, _)) if include_deleted && before_readable => {
                let v = self
                    .state
                    .get(&key, at - 1)
                    .map_err(internal)?
                    .ok_or_else(not_found)?;
                (v, Some(at))
            }
            _ => return Err(not_found()),
        };
        let mut node = xrpl_json::ledger_entry(&key, &data).map_err(internal)?;
        if let Some(t) = expected
            && node.get("LedgerEntryType").and_then(Value::as_str) != Some(t)
        {
            return Err(rpc_err(
                "unexpectedLedgerType",
                37,
                "Unexpected ledger type.",
            ));
        }
        gravatar(&mut node);
        let mut m = Map::new();
        m.insert("index".into(), json!(hex::encode_upper(key)));
        m.insert("ledger_index".into(), json!(seq));
        m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
        if let Some(at) = deleted {
            m.insert("deleted_ledger_index".into(), json!(at));
        }
        if binary {
            m.insert("node_binary".into(), json!(hex::encode_upper(&data)));
        } else {
            m.insert("node".into(), Value::Object(node));
        }
        m.insert("validated".into(), json!(true));
        Ok(m)
    }

    /// vault_info as in Clio 2.8/2.9 (`VaultInfo.cpp`): the Vault object, found
    /// by `vault_id` or by `owner` and `seq`, with its share issuance under
    /// `shares`. Field checks come first, in Clio's order, then the choice of
    /// selector, then the ledger.
    fn vault_info(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let malformed = || rpc_err("malformedRequest", 5001, "Malformed request.");
        let present = |k: &str| p.get(k).filter(|v| !v.is_null());
        let vault_id = present("vault_id")
            .map(|v| {
                v.as_str()
                    .filter(|s| s.len() == 64)
                    .and_then(|s| hex::decode(s).ok())
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .ok_or_else(malformed)
            })
            .transpose()?;
        let owner = present("owner")
            .map(|v| {
                v.as_str()
                    .and_then(decode_account)
                    .ok_or_else(|| rpc_err("malformedRequest", 5001, "OwnerNotHexString"))
            })
            .transpose()?;
        let seq = present("seq")
            .map(|v| {
                v.as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(malformed)
            })
            .transpose()?;
        if let Some(v) = present("ledger_index")
            && v.as_str() != Some("validated")
            && as_u32(v).is_none()
        {
            return Err(invalid_params("ledgerIndexMalformed"));
        }
        let by_owner = match (vault_id, owner, seq) {
            (Some(_), None, None) => None,
            (None, Some(o), Some(s)) => Some((o, s)),
            _ => return Err(malformed()),
        };
        let seq_l = self.resolve_old_state(p)?;
        let entry_not_found = |m: &str| rpc_err("entryNotFound", 98, m);
        let key = match (vault_id, by_owner) {
            (Some(k), _) => k,
            (None, Some((o, s))) => {
                if self
                    .state
                    .get(&keylet(b'a', &[&o]), seq_l)
                    .map_err(internal)?
                    .is_none()
                {
                    return Err(entry_not_found("Entry not found."));
                }
                keylet(b'V', &[&o, &s.to_be_bytes()])
            }
            (None, None) => unreachable!("checked above"),
        };
        let data = self
            .state
            .get(&key, seq_l)
            .map_err(internal)?
            .ok_or_else(|| entry_not_found("vault object not found."))?;
        let mut vault = xrpl_json::ledger_entry(&key, &data).map_err(internal)?;
        if vault.get("LedgerEntryType").and_then(Value::as_str) != Some("Vault") {
            return Err(entry_not_found("vault object not found."));
        }
        let mpt: [u8; 24] = vault
            .get("ShareMPTID")
            .and_then(Value::as_str)
            .and_then(|s| hex::decode(s).ok())
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| entry_not_found("issuance object not found."))?;
        let ikey = keylet(b'~', &[&mpt]);
        let idata = self
            .state
            .get(&ikey, seq_l)
            .map_err(internal)?
            .ok_or_else(|| entry_not_found("issuance object not found."))?;
        let shares = xrpl_json::ledger_entry(&ikey, &idata).map_err(internal)?;
        vault.insert("shares".into(), Value::Object(shares));
        let mut m = Map::new();
        m.insert("ledger_index".into(), json!(seq_l));
        m.insert("validated".into(), json!(true));
        m.insert("vault".into(), Value::Object(vault));
        Ok(m)
    }

    /// `feature` as Clio serves it: the amendments this version knows, each
    /// with `enabled` read from the Amendments object of the ledger and
    /// `supported` from the table (crate::amendments). One amendment by
    /// `feature`, its name or ID; the admin part (`vetoed`) is refused.
    /// IDs (upper-case hex) in the Amendments object of ledger `seq`.
    pub(crate) fn enabled_amendments(&self, seq: u32) -> Res<Vec<String>> {
        let key = keylet(b'f', &[]);
        Ok(match self.state.get(&key, seq).map_err(internal)? {
            Some(data) => xrpl_json::ledger_entry(&key, &data)
                .map_err(internal)?
                .get("Amendments")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_uppercase)
                        .collect()
                })
                .unwrap_or_default(),
            None => Vec::new(),
        })
    }

    fn feature(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        if p.contains_key("vetoed") {
            return Err(rpc_err(
                "noPermission",
                6,
                "The admin portion of feature API is not available through Astraea.",
            ));
        }
        let wanted = match p.get("feature") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => return Err(invalid_params("Invalid parameters.")),
        };
        let all = crate::amendments::AMENDMENTS
            .iter()
            .map(|(name, supported)| {
                (
                    hex::encode_upper(sha512_half(name.as_bytes())),
                    *name,
                    *supported,
                )
            });
        let chosen: Vec<(String, &str, bool)> = match wanted {
            None => all.collect(),
            Some(w) => {
                let one = all
                    .filter(|(id, name, _)| *name == w || id.eq_ignore_ascii_case(w))
                    .collect::<Vec<_>>();
                if one.is_empty() {
                    return Err(rpc_err("badFeature", 40, "Feature unknown or invalid."));
                }
                one
            }
        };
        let seq = self.resolve_old_state(p)?;
        let (_, h) = self.header(seq)?;
        let enabled = self.enabled_amendments(seq)?;
        let mut features = Map::new();
        for (id, name, supported) in chosen {
            let on = enabled.contains(&id);
            features.insert(
                id,
                json!({"name": name, "enabled": on, "supported": supported}),
            );
        }
        let mut m = if wanted.is_some() {
            features
        } else {
            let mut m = Map::new();
            m.insert("features".into(), Value::Object(features));
            m
        };
        m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
        m.insert("ledger_index".into(), json!(seq));
        m.insert("validated".into(), json!(true));
        Ok(m)
    }

    fn account_info(&self, p: &Map<String, Value>, api: u32) -> Res<Map<String, Value>> {
        let v = p
            .get("account")
            .or_else(|| p.get("ident"))
            .ok_or_else(|| invalid_params("Missing field 'account'."))?;
        let seq = self.resolve_old_state(p)?;
        let a = account_id(v)?;
        let (_, h) = self.header(seq)?;
        let key = keylet(b'a', &[&a]);
        let data = self
            .state
            .get(&key, seq)
            .map_err(internal)?
            .ok_or_else(|| rpc_err("actNotFound", 19, "Account not found."))?;
        let mut node = xrpl_json::ledger_entry(&key, &data).map_err(internal)?;
        gravatar(&mut node);
        let flags = node.get("Flags").and_then(Value::as_u64).unwrap_or(0);
        // Clio shows a flag that came with an amendment only when that
        // amendment is in the ledger's Amendments object. On a network
        // started by an xrpld that had already retired the amendment it never
        // gets there, and Clio leaves the flag out.
        let enabled = self.enabled_amendments(seq)?;
        let account_flags: Map<String, Value> = ACCOUNT_FLAGS
            .iter()
            .filter(|(_, _, amendment)| {
                amendment
                    .is_none_or(|a| enabled.contains(&hex::encode_upper(sha512_half(a.as_bytes()))))
            })
            .map(|(n, f, _)| ((*n).to_owned(), json!(flags & f != 0)))
            .collect();
        let pseudo = ["AMMID", "VaultID", "LoanBrokerID"]
            .iter()
            .find(|f| node.contains_key(**f))
            .map(|f| f.trim_end_matches("ID").to_owned());
        let mut m = Map::new();
        let signers = if as_bool(p.get("signer_lists")) {
            let k = keylet(b'S', &[&a, &0u32.to_be_bytes()]);
            let mut list = Vec::new();
            if let Some(d) = self.state.get(&k, seq).map_err(internal)? {
                list.push(Value::Object(
                    xrpl_json::ledger_entry(&k, &d).map_err(internal)?,
                ));
            }
            Some(Value::Array(list))
        } else {
            None
        };
        if api == 1
            && let Some(s) = &signers
        {
            node.insert("signer_lists".into(), s.clone());
        }
        m.insert("account_data".into(), Value::Object(node));
        m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
        m.insert("ledger_index".into(), json!(seq));
        m.insert("validated".into(), json!(true));
        m.insert("account_flags".into(), Value::Object(account_flags));
        if let Some(t) = pseudo {
            m.insert("pseudo_account".into(), json!({ "type": t }));
        }
        if api > 1
            && let Some(s) = signers
        {
            m.insert("signer_lists".into(), s);
        }
        Ok(m)
    }
}

/// The position right after an account_tx marker in the walk direction; `None` means
/// there is nothing further.
/// TransactionIndex from metadata.
/// Methods Clio serves that need little more than a ledger: random,
/// ledger_index and transaction_entry.
impl Engine {
    /// random: 256 random bits from the operating system, as hex.
    fn random(&self) -> Res<Map<String, Value>> {
        use std::io::Read as _;
        let mut b = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut b))
            .map_err(|e| internal(format!("no random bytes: {e}")))?;
        let mut m = Map::new();
        m.insert("random".into(), json!(hex::encode_upper(b)));
        Ok(m)
    }

    /// ledger_index: the last ledger closed at or before `date`, or the
    /// latest one without it. As in Clio, a date before the first ledger
    /// served is lgrNotFound.
    fn ledger_index(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let date = match p.get("date") {
            None => None,
            Some(Value::String(s)) => {
                Some(utc_seconds(s).ok_or_else(|| invalid_params("Invalid parameters."))?)
            }
            Some(_) => return Err(invalid_params("Invalid parameters.")),
        };
        let (min, max) = self.range()?;
        let seq = match date {
            None => max,
            Some(t) => {
                let after = |seq: u32| -> Res<bool> {
                    let (_, h) = self.header(seq)?;
                    Ok(t < i64::from(h.close_time) + RIPPLE_EPOCH)
                };
                if after(min)? {
                    return Err(rpc_err("lgrNotFound", 21, "ledgerNotInRange"));
                }
                // The first ledger closed after the date; the one before it.
                let (mut lo, mut hi) = (min, max + 1);
                while lo < hi {
                    crate::limits::check_rpc()?;
                    let mid = lo + (hi - lo) / 2;
                    if after(mid)? {
                        hi = mid;
                    } else {
                        lo = mid + 1;
                    }
                }
                if lo > max { max } else { (lo - 1).max(min) }
            }
        };
        let (_, h) = self.header(seq)?;
        let mut m = Map::new();
        m.insert("ledger_index".into(), json!(seq));
        m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
        m.insert("closed".into(), json!(time_iso(h.close_time)));
        m.insert("validated".into(), json!(true));
        Ok(m)
    }

    /// transaction_entry: a transaction, only if it is in the ledger asked for.
    fn transaction_entry(&self, p: &Map<String, Value>, api: u32) -> Res<Map<String, Value>> {
        let id = match p.get("tx_hash") {
            None => return Err(rpc_err("fieldNotFoundTransaction", 5006, "Missing field.")),
            Some(Value::String(_)) => hash256(&p["tx_hash"], "tx_hash")?,
            Some(_) => return Err(invalid_params("tx_hashNotString")),
        };
        let seq = self.resolve(p)?;
        let not_found = || rpc_err("transactionNotFound", 29, "Transaction not found.");
        let at = match self.state.tx_location(&id).map_err(internal)? {
            Some(at) => Some(at),
            None => self.cold_tx(&id)?,
        };
        let pos = match at {
            Some((s, pos)) if s == seq => pos,
            _ => return Err(not_found()),
        };
        let l = self.ledger(seq)?;
        let (tx, meta) = l.transactions.get(pos as usize).ok_or_else(not_found)?;
        let (_, h) = self.header(seq)?;
        let e = self.expand(tx, meta, seq, api, false, false)?;
        let mut t = e.tx;
        let mut m = Map::new();
        m.insert("validated".into(), json!(true));
        m.insert(
            if api > 1 { "meta" } else { "metadata" }.into(),
            Value::Object(e.meta),
        );
        m.insert("ledger_index".into(), json!(seq));
        m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
        if api > 1 {
            m.insert("close_time_iso".into(), json!(time_iso(h.close_time)));
            if let Some(hash) = t.remove("hash") {
                m.insert("hash".into(), hash);
            }
        }
        m.insert("tx_json".into(), Value::Object(t));
        Ok(m)
    }
}

fn tx_index_of(meta: &[u8]) -> Option<u32> {
    use witness_core::stobject::{self, FieldId, types};
    // Canonical metadata starts with TransactionIndex (UInt32 is the lowest
    // type in it): header 0x20 0x1C, then the value. Parsing all fields walks
    // AffectedNodes, and a cold account_tx page does that for every
    // transaction of every ledger it reads. Anything else is parsed in full.
    if let [0x20, 0x1C, a, b, c, d, ..] = *meta {
        return Some(u32::from_be_bytes([a, b, c, d]));
    }
    let fs = stobject::fields(meta).ok()?;
    stobject::find(&fs, FieldId::new(types::UINT32, 28)).and_then(stobject::u32_of)
}

/// A marker past our last ledger came from a server further ahead. Going
/// forward there is nothing after it here, so the page would be empty with no
/// marker, which reads as "no more transactions" although we just haven't got
/// that far; going backward it would be ignored. Refused so that a client can't
/// take either for a finished read.
pub(crate) fn marker_in_range(marker: TxPosition, last: u32) -> Res<()> {
    if marker.ledger > last {
        return Err(invalid_params("markerOutOfRange"));
    }
    Ok(())
}

fn after_marker(a: TxPosition, forward: bool) -> Option<TxPosition> {
    if forward {
        match a.index.checked_add(1) {
            Some(i) => Some(TxPosition {
                ledger: a.ledger,
                index: i,
            }),
            None => a.ledger.checked_add(1).map(|l| TxPosition {
                ledger: l,
                index: 0,
            }),
        }
    } else if a.index > 0 {
        Some(TxPosition {
            ledger: a.ledger,
            index: a.index - 1,
        })
    } else {
        a.ledger.checked_sub(1).map(|l| TxPosition {
            ledger: l,
            index: u32::MAX,
        })
    }
}

/// Clio adds a Gravatar link to an AccountRoot with EmailHash.
pub(crate) fn gravatar(node: &mut Map<String, Value>) {
    if node.get("LedgerEntryType").and_then(Value::as_str) == Some("AccountRoot")
        && let Some(h) = node.get("EmailHash").and_then(Value::as_str)
    {
        // https since Clio 2.9 (2.8 wrote http).
        let url = format!("https://www.gravatar.com/avatar/{}", h.to_lowercase());
        node.insert("urlgravatar".into(), json!(url));
    }
}

/// Currency code from a request: a three-letter ISO code or 40 hex chars.
pub(crate) fn currency_code(s: &str) -> Option<[u8; 20]> {
    let mut c = [0u8; 20];
    if s.len() == 3 {
        if s == "XRP" {
            return Some(c);
        }
        c[12..15].copy_from_slice(s.as_bytes());
        return Some(c);
    }
    hex::decode(s)
        .ok()
        .and_then(|b| <[u8; 20]>::try_from(b).ok())
}

fn affected(meta: &Map<String, Value>) -> impl Iterator<Item = (&str, &Map<String, Value>)> {
    meta.get("AffectedNodes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|n| n.as_object()?.iter().next())
        .filter_map(|(k, v)| Some((k.as_str(), v.as_object()?)))
}

fn nft_ids(fields: Option<&Value>) -> Vec<String> {
    fields
        .and_then(|f| f.get("NFTokens"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|t| {
            t.get("NFToken")?
                .get("NFTokenID")?
                .as_str()
                .map(str::to_owned)
        })
        .collect()
}

/// MPTID of the issuance created by a transaction: sequence and issuer.
fn created_mpt_issuance(meta: &Map<String, Value>) -> Option<String> {
    for (kind, node) in affected(meta) {
        if kind != "CreatedNode"
            || node.get("LedgerEntryType").and_then(Value::as_str) != Some("MPTokenIssuance")
        {
            continue;
        }
        let f = node.get("NewFields")?;
        let seq = u32::try_from(f.get("Sequence")?.as_u64()?).ok()?;
        let issuer = decode_base58(f.get("Issuer")?.as_str()?)?.1;
        let mut id = seq.to_be_bytes().to_vec();
        id.extend(issuer);
        return Some(hex::encode_upper(id));
    }
    None
}

/// Synthetic NFT fields in metadata, like insertNFTSyntheticInJson
/// in xrpld: nftoken_id, nftoken_ids, offer_id.
fn nft_synthetic(tt: &str, tx: &Map<String, Value>, meta: &mut Map<String, Value>) {
    let deleted_offers = |meta: &Map<String, Value>| {
        let mut ids: Vec<String> = affected(meta)
            .filter(|(k, n)| {
                *k == "DeletedNode"
                    && n.get("LedgerEntryType").and_then(Value::as_str) == Some("NFTokenOffer")
            })
            .filter_map(|(_, n)| {
                n.get("FinalFields")?
                    .get("NFTokenID")?
                    .as_str()
                    .map(str::to_owned)
            })
            .collect();
        ids.sort();
        ids.dedup();
        ids
    };
    match tt {
        "NFTokenMint" => {
            let (mut prev, mut fin) = (Vec::new(), Vec::new());
            for (kind, n) in affected(meta) {
                if n.get("LedgerEntryType").and_then(Value::as_str) != Some("NFTokenPage") {
                    continue;
                }
                if kind == "CreatedNode" {
                    fin.extend(nft_ids(n.get("NewFields")));
                } else if kind == "ModifiedNode" {
                    let pf = n.get("PreviousFields");
                    if pf.and_then(|p| p.get("NFTokens")).is_none() {
                        continue;
                    }
                    prev.extend(nft_ids(pf));
                    fin.extend(nft_ids(n.get("FinalFields")));
                }
            }
            if fin.len() == prev.len() + 1 {
                let id = fin
                    .iter()
                    .zip(prev.iter().map(Some).chain(std::iter::once(None)))
                    .find(|(f, p)| p.is_none_or(|p| p != *f))
                    .map(|(f, _)| f.clone());
                if let Some(id) = id {
                    meta.insert("nftoken_id".into(), json!(id));
                }
            }
        }
        "NFTokenAcceptOffer" => {
            if let Some(id) = deleted_offers(meta).into_iter().next() {
                meta.insert("nftoken_id".into(), json!(id));
            }
        }
        "NFTokenCancelOffer" => {
            let ids = deleted_offers(meta);
            meta.insert("nftoken_ids".into(), json!(ids));
        }
        _ => {}
    }
    if tt == "NFTokenCreateOffer" || (tt == "NFTokenMint" && tx.contains_key("Amount")) {
        let id = affected(meta)
            .find(|(k, n)| {
                *k == "CreatedNode"
                    && n.get("LedgerEntryType").and_then(Value::as_str) == Some("NFTokenOffer")
            })
            .and_then(|(_, n)| n.get("LedgerIndex")?.as_str().map(str::to_owned));
        if let Some(id) = id {
            meta.insert("offer_id".into(), json!(id));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tx_window_follows_clio() {
        let w = |v: Value| tx_window(v.as_object().unwrap());
        assert_eq!(w(json!({})), Ok(None));
        assert_eq!(w(json!({"min_ledger": 5})), Ok(None));
        assert_eq!(
            w(json!({"min_ledger": 5, "max_ledger": 1005})),
            Ok(Some((5, 1005)))
        );
        assert_eq!(
            w(json!({"min_ledger": 5, "max_ledger": 5})),
            Ok(Some((5, 5)))
        );
        assert_eq!(
            w(json!({"min_ledger": 5, "max_ledger": 1006}))
                .unwrap_err()
                .error,
            "excessiveLgrRange"
        );
        assert_eq!(
            w(json!({"min_ledger": 6, "max_ledger": 5}))
                .unwrap_err()
                .error,
            "invalidLgrRange"
        );
        for bad in [json!("5"), json!(-1), json!(1.5), json!(5_000_000_000u64)] {
            assert_eq!(
                w(json!({"min_ledger": bad, "max_ledger": 10}))
                    .unwrap_err()
                    .error,
                "invalidParams"
            );
        }
    }

    #[test]
    fn delivered_amount_is_unknown_in_old_mainnet_ledgers() {
        let tx = json!({"Amount": "6000000"});
        let tx = tx.as_object().unwrap();
        let none = serde_json::Map::new();
        let with = json!({"DeliveredAmount": "5"});
        let with = with.as_object().unwrap();
        // Ledger 970010 on mainnet: Clio answers "unavailable".
        assert_eq!(
            delivered_amount(tx, &none, 0, 970_010),
            json!("unavailable")
        );
        assert_eq!(delivered_amount(tx, &none, 0, 4_594_095), json!("6000000"));
        assert_eq!(delivered_amount(tx, &none, 2, 100), json!("6000000"));
        assert_eq!(delivered_amount(tx, with, 0, 970_010), json!("5"));
        // CheckCash and AccountDelete carry no Amount.
        assert_eq!(
            delivered_amount(&none, &none, 0, 90_000_000),
            json!("unavailable")
        );
    }

    /// Which transactions of an account Clio keeps for `mpt_issuance_id` and
    /// `tx_type` (tests/fixtures/account-tx-filters.json, real mainnet history
    /// of an MPT holder and an MPT issuer, answers of public Clio 2.8).
    #[test]
    fn account_tx_filters_keep_what_clio_keeps() {
        let raw = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/account-tx-filters.json"),
        )
        .unwrap();
        let f: Value = serde_json::from_str(&raw).unwrap();
        let hash_of = |blob: &str| {
            let b = hex::decode(blob).unwrap();
            hex::encode_upper(witness_core::hash::sha512_half_prefixed(
                witness_core::hash::HashPrefix::TransactionId,
                &b,
            ))
        };
        let mut filters = 0;
        for case in f["cases"].as_array().unwrap() {
            type Decoded = (String, Map<String, Value>, Map<String, Value>);
            let txs: Vec<Decoded> = case["transactions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| {
                    let tx = hex::decode(t["tx_blob"].as_str().unwrap()).unwrap();
                    let meta = hex::decode(t["meta_blob"].as_str().unwrap()).unwrap();
                    (
                        hash_of(t["tx_blob"].as_str().unwrap()),
                        xrpl_json::transaction(&tx).unwrap(),
                        xrpl_json::metadata(&meta).unwrap(),
                    )
                })
                .collect();
            for flt in case["filters"].as_array().unwrap() {
                let kept: Vec<String> = flt["kept"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|k| {
                        let k = k.as_str().unwrap();
                        if k.len() == 64 {
                            k.to_owned()
                        } else {
                            hash_of(k)
                        }
                    })
                    .collect();
                let ours: Vec<String> = txs
                    .iter()
                    .filter(|(_, tx, meta)| {
                        if let Some(id) = flt.get("mpt_issuance_id").and_then(Value::as_str) {
                            references_mpt(tx, meta, &id.to_ascii_uppercase())
                        } else {
                            let want = flt["tx_type"].as_str().unwrap();
                            tx["TransactionType"]
                                .as_str()
                                .is_some_and(|t| t.eq_ignore_ascii_case(want))
                        }
                    })
                    .map(|(h, _, _)| h.clone())
                    .collect();
                assert_eq!(ours, kept, "{} {flt}", case["account"]);
                filters += 1;
            }
        }
        assert!(filters >= 8);
    }

    #[test]
    fn transaction_index_read_from_the_header_matches_a_full_parse() {
        use witness_core::stobject::{self, FieldId, types};
        let full = |m: &[u8]| {
            stobject::find(
                &stobject::fields(m).unwrap(),
                FieldId::new(types::UINT32, 28),
            )
            .and_then(stobject::u32_of)
        };
        // TransactionIndex 7, TransactionResult tesSUCCESS, empty AffectedNodes.
        let meta = [0x20, 0x1C, 0, 0, 0, 7, 0x03, 0x10, 0x00, 0xF8, 0xF1];
        assert_eq!(tx_index_of(&meta), Some(7));
        assert_eq!(tx_index_of(&meta), full(&meta));
        // Without TransactionIndex up front the full parse decides.
        let other = [0x03, 0x10, 0x00, 0xF8, 0xF1];
        assert_eq!(tx_index_of(&other), full(&other));
        assert_eq!(tx_index_of(&other), None);
        assert_eq!(tx_index_of(&[0x20, 0x1C, 0]), None);
    }

    #[test]
    fn marker_past_the_last_ledger_is_refused() {
        let at = |ledger| TxPosition { ledger, index: 7 };
        assert!(marker_in_range(at(99), 100).is_ok());
        assert!(marker_in_range(at(100), 100).is_ok());
        let e = marker_in_range(at(101), 100).unwrap_err();
        assert_eq!((e.error, e.code), ("invalidParams", 31));
        assert_eq!(e.message, "markerOutOfRange");
    }

    #[test]
    fn marker_at_the_edges() {
        let p = |ledger, index| TxPosition { ledger, index };
        assert_eq!(after_marker(p(5, 7), true), Some(p(5, 8)));
        assert_eq!(after_marker(p(5, u32::MAX), true), Some(p(6, 0)));
        assert_eq!(after_marker(p(u32::MAX, u32::MAX), true), None);
        assert_eq!(after_marker(p(5, 0), false), Some(p(4, u32::MAX)));
        assert_eq!(after_marker(p(0, 0), false), None);
    }

    #[test]
    fn times_render_like_xrpld() {
        // 846178792 is the close time of ledger 107876000.
        assert_eq!(time_iso(846_178_792), "2026-10-24T17:39:52Z");
        assert_eq!(
            time_human(846_178_792),
            "2026-Oct-24 17:39:52.000000000 UTC"
        );
        assert_eq!(time_iso(0), "2000-01-01T00:00:00Z");
    }

    #[test]
    fn ledger_index_dates_read_like_strptime() {
        // The ripple epoch and the close time above, back from their text.
        assert_eq!(utc_seconds("2000-01-01T00:00:00Z"), Some(RIPPLE_EPOCH));
        assert_eq!(
            utc_seconds("2026-10-24T17:39:52Z"),
            Some(846_178_792 + RIPPLE_EPOCH)
        );
        // Short fields and anything after the Z pass, as with strptime.
        assert_eq!(
            utc_seconds("2026-1-2T3:4:5Zjunk"),
            utc_seconds("2026-01-02T03:04:05Z")
        );
        for bad in [
            "2026-13-01T00:00:00Z",
            "2026-01-01 00:00:00Z",
            "2026-01-01T00:00:00",
            "x",
        ] {
            assert_eq!(utc_seconds(bad), None, "{bad}");
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    }

    #[test]
    fn account_keylet() {
        // AccountRoot rhub8VRN55s94qWKDv6jmDy1pUykJzF3wq: index from a Clio response.
        let a = account_id(&json!("rhub8VRN55s94qWKDv6jmDy1pUykJzF3wq")).unwrap();
        assert_eq!(
            hex::encode_upper(keylet(b'a', &[&a])),
            "BF1F2A23D614916E3C6ED2DCC389468CFA09045BEDB54C71A05C5E94EA6C6CFE"
        );
    }
}
