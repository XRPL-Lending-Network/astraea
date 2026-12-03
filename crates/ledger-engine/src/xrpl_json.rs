//! XRPL binary objects as JSON, the same way `getJson` does it in xrpld.
//!
//! Clio builds the JSON in its responses by calling `getJson` from libxrpl, so
//! compatibility with Clio means character-for-character compatibility with xrpld: field names,
//! amounts as text, UInt64 as lowercase hex (five MPT fields
//! as decimal), currency codes, and the names of transaction types, objects and
//! results. Field and type names come from `server_definitions` of xrpld 3.4.1
//! (`definitions.json` next to the crate), not from memory.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde_json::{Map, Value, json};
use witness_core::keys::encode_base58;
use witness_core::shamap::tx_id;
use witness_core::stobject::{self, Field, types};

/// UInt64 fields that xrpld writes as decimal (`kSmdBaseTen`): MaximumAmount,
/// OutstandingAmount, MPTAmount, LockedAmount, ConfidentialOutstandingAmount.
const BASE_TEN_UINT64: [u16; 5] = [24, 25, 26, 29, 32];

/// Granular delegation permissions (xrpld permissions.macro): values start at
/// 65537. Other values are the transaction type plus one.
const GRANULAR_PERMISSIONS: [&str; 12] = [
    "TrustlineAuthorize",
    "TrustlineFreeze",
    "TrustlineUnfreeze",
    "AccountDomainSet",
    "AccountEmailHashSet",
    "AccountMessageKeySet",
    "AccountTransferRateSet",
    "AccountTickSizeSet",
    "PaymentMint",
    "PaymentBurn",
    "MPTokenIssuanceLock",
    "MPTokenIssuanceUnlock",
];

/// Name tables from `server_definitions`.
#[derive(Debug)]
pub struct Definitions {
    fields: HashMap<(u16, u16), String>,
    /// The same names by `type << 8 | field` for the small codes nearly
    /// every field has: naming a field is the most frequent lookup of all,
    /// and an index costs less than a hash.
    quick: Vec<Option<String>>,
    transaction_types: HashMap<u16, String>,
    ledger_entry_types: HashMap<u16, String>,
    results: HashMap<i32, String>,
    permission_value: Option<(u16, u16)>,
}

const QUICK_TYPES: u16 = 64;

fn quick_names(fields: &HashMap<(u16, u16), String>) -> Vec<Option<String>> {
    let mut quick = vec![None; usize::from(QUICK_TYPES) << 8];
    for (&(t, f), name) in fields {
        if t < QUICK_TYPES && f < 256 {
            quick[usize::from(t) << 8 | usize::from(f)] = Some(name.clone());
        }
    }
    quick
}

fn load() -> Result<Definitions, String> {
    let d: Value =
        serde_json::from_str(include_str!("../definitions.json")).map_err(|e| e.to_string())?;
    let types = d["TYPES"].as_object().ok_or("TYPES")?;
    let mut fields = HashMap::new();
    let mut permission_value = None;
    for f in d["FIELDS"].as_array().ok_or("FIELDS")? {
        let (Some(name), Some(info)) = (f[0].as_str(), f[1].as_object()) else {
            continue;
        };
        let (Some(t), Some(nth)) = (
            info.get("type")
                .and_then(Value::as_str)
                .and_then(|t| types.get(t))
                .and_then(Value::as_i64),
            info.get("nth").and_then(Value::as_i64),
        ) else {
            continue;
        };
        if !(1..=255).contains(&t) || !(1..=255).contains(&nth) {
            continue;
        }
        let key = (t as u16, nth as u16);
        if name == "PermissionValue" {
            permission_value = Some(key);
        }
        fields.insert(key, name.to_owned());
    }
    let invert = |k: &str| -> Result<HashMap<i64, String>, String> {
        Ok(d[k]
            .as_object()
            .ok_or(k.to_owned())?
            .iter()
            .filter_map(|(n, v)| v.as_i64().map(|v| (v, n.clone())))
            .collect())
    };
    let u16s = |m: HashMap<i64, String>| {
        m.into_iter()
            .filter_map(|(k, v)| u16::try_from(k).ok().map(|k| (k, v)))
            .collect()
    };
    Ok(Definitions {
        quick: quick_names(&fields),
        fields,
        transaction_types: u16s(invert("TRANSACTION_TYPES")?),
        ledger_entry_types: u16s(invert("LEDGER_ENTRY_TYPES")?),
        results: invert("TRANSACTION_RESULTS")?
            .into_iter()
            .filter_map(|(k, v)| i32::try_from(k).ok().map(|k| (k, v)))
            .collect(),
        permission_value,
    })
}

pub fn definitions() -> &'static Definitions {
    static DEFS: OnceLock<Definitions> = OnceLock::new();
    DEFS.get_or_init(|| match load() {
        Ok(d) => d,
        // The file is embedded in the binary and checked by a test: unreachable.
        Err(e) => panic!("definitions.json: {e}"),
    })
}

impl Definitions {
    pub fn transaction_type(&self, code: u16) -> Option<&str> {
        self.transaction_types.get(&code).map(String::as_str)
    }

    /// Whether `name`, compared without case, is a transaction type.
    pub fn is_transaction_type(&self, name: &str) -> bool {
        self.transaction_types
            .values()
            .any(|t| t.eq_ignore_ascii_case(name))
    }

    /// Whether the field (type code, field code) is in the definitions.
    pub fn knows_field(&self, type_code: u16, field_code: u16) -> bool {
        self.fields.contains_key(&(type_code, field_code))
    }

    pub fn ledger_entry_type(&self, code: u16) -> Option<&str> {
        self.ledger_entry_types.get(&code).map(String::as_str)
    }

    pub fn result(&self, code: i32) -> Option<&str> {
        self.results.get(&code).map(String::as_str)
    }
}

/// An account address. The same few accounts fill a ledger's transactions
/// and metadata, and Base58Check costs two SHA-256 and a long division, so
/// each thread remembers the addresses it wrote last.
pub fn account(a: &[u8]) -> String {
    const REMEMBERED: usize = 4096;
    thread_local! {
        static RECENT: std::cell::RefCell<std::collections::HashMap<[u8; 20], Box<str>>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    let Ok(key) = <[u8; 20]>::try_from(a) else {
        return encode_base58(0, a);
    };
    RECENT.with(|r| {
        let mut r = r.borrow_mut();
        if let Some(s) = r.get(&key) {
            return String::from(&**s);
        }
        let s = encode_base58(0, a);
        if r.len() >= REMEMBERED {
            r.clear();
        }
        r.insert(key, s.as_str().into());
        s
    })
}

/// Upper-case hex through a table: `hex::encode_upper` collects the string
/// one char at a time, and hashes and blobs are most of an answer.
pub(crate) fn hex_upper(b: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(b.len() * 2);
    for &x in b {
        out.push(DIGITS[usize::from(x >> 4)]);
        out.push(DIGITS[usize::from(x & 0x0F)]);
    }
    // Only ASCII digits were pushed.
    String::from_utf8(out).unwrap_or_default()
}

fn be_u64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    u64::from_be_bytes(a)
}

/// Currency code as text: XRP, a three-letter ISO code, or 40 hex chars.
pub fn currency(c: &[u8]) -> String {
    const ISO: &str =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789<>(){}[]|?!@#$%^&*";
    if c.iter().all(|b| *b == 0) {
        return "XRP".into();
    }
    let mut no_currency = [0u8; 20];
    no_currency[19] = 1;
    if c == no_currency {
        return "1".into();
    }
    let iso_bits_zero = c[..12].iter().all(|b| *b == 0) && c[15..].iter().all(|b| *b == 0);
    if iso_bits_zero {
        let code = &c[12..15];
        if code != b"XRP" && code.iter().all(|b| ISO.as_bytes().contains(b)) {
            return String::from_utf8_lossy(code).into_owned();
        }
    }
    hex_upper(c)
}

/// Text form of an issued currency amount, following `STAmount::getText`.
pub fn iou_text(negative: bool, mantissa: u64, offset: i32) -> String {
    if mantissa == 0 {
        return "0".into();
    }
    let raw = mantissa.to_string();
    let mut ret = String::new();
    if negative {
        ret.push('-');
    }
    let scientific = offset != 0 && !(-25..=-5).contains(&offset);
    if scientific {
        ret.push_str(&raw);
        ret.push('e');
        ret.push_str(&offset.to_string());
        return ret;
    }
    decimal(&mut ret, &raw, offset as isize + 43, 27, 23);
    ret
}

/// Integer and fractional parts without extra zeros: the part shared by `STAmount::getText`
/// and `to_string(Number)`: mantissa digits padded with zeros, decimal point at
/// `offset` from the start.
fn decimal(ret: &mut String, raw: &str, offset: isize, pad_prefix: usize, pad_suffix: usize) {
    let val = format!("{}{raw}{}", "0".repeat(pad_prefix), "0".repeat(pad_suffix));
    let v = val.as_bytes();
    let offset = offset.clamp(0, v.len() as isize) as usize;
    let mut pre_from = 0;
    if offset > pad_prefix {
        pre_from = pad_prefix;
    }
    while pre_from < offset && v[pre_from] == b'0' {
        pre_from += 1;
    }
    let mut post_to = v.len();
    if post_to - offset > pad_suffix {
        post_to -= pad_suffix;
    }
    while post_to > offset && v[post_to - 1] == b'0' {
        post_to -= 1;
    }
    if pre_from == offset {
        ret.push('0');
    } else {
        ret.push_str(&val[pre_from..offset]);
    }
    if post_to != offset {
        ret.push('.');
        ret.push_str(&val[offset..post_to]);
    }
}

/// Amount: XRP is a string in drops; issued currencies and MPT are objects.
pub fn amount(v: &[u8]) -> Value {
    match v.len() {
        48 => {
            let x = be_u64(v);
            let negative = x & 0x4000_0000_0000_0000 == 0;
            let mantissa = x & ((1 << 54) - 1);
            let offset = ((x >> 54) & 0xFF) as i32 - 97;
            json!({
                "currency": currency(&v[8..28]),
                "issuer": account(&v[28..48]),
                "value": iou_text(negative && mantissa != 0, mantissa, offset),
            })
        }
        33 => {
            let negative = v[0] & 0x40 == 0;
            let value = be_u64(&v[1..9]);
            let text = if negative && value != 0 {
                format!("-{value}")
            } else {
                value.to_string()
            };
            json!({ "mpt_issuance_id": hex_upper(&v[9..33]), "value": text })
        }
        _ => {
            let x = be_u64(v);
            let drops = x & 0x3FFF_FFFF_FFFF_FFFF;
            let negative = x & 0x4000_0000_0000_0000 == 0 && drops != 0;
            Value::String(if negative {
                format!("-{drops}")
            } else {
                drops.to_string()
            })
        }
    }
}

/// Number: an i64 mantissa and i32 exponent, written as xrpld writes it
/// (`STNumber::getText`): the bytes become a `Number` in the large mantissa
/// range [10^18, 10^19), which keeps every digit an i64 holds, and
/// `to_string(Number)` prints it. The small range [10^15, 10^16) kept 16
/// digits: a loan's `PeriodicPayment` of 333333.6250635711767 came out as
/// 333333.6250635711, and a vault's `AssetsTotal` of 50000000000000007 as
/// 5e16.
pub fn number(v: &[u8]) -> String {
    let m = i64::from_be_bytes(v[..8].try_into().unwrap_or_default());
    let e = i32::from_be_bytes(v[8..12].try_into().unwrap_or_default());
    // A Number holds no mantissa strictly between i64::MAX and i64::MAX + 3.
    // The bytes can hold one such value, -2^63, and xrpld reads it as
    // -(2^63 - 1) (`Number::Guard::pushOverflow` and `doRoundUp`, rounding to
    // nearest). xrpld never writes it.
    let abs = m.unsigned_abs().min(i64::MAX.unsigned_abs());
    number_text(m < 0, u128::from(abs), e, 18)
}

/// The exponents a normalized `Number` can have (`Number::kMinExponent`,
/// `Number::kMaxExponent`).
const NUMBER_MIN_EXPONENT: i32 = -32768;
const NUMBER_MAX_EXPONENT: i32 = 32768;

/// `Number{mantissa, exponent}` and then `to_string(Number)` in xrpld, for a
/// mantissa range of [10^log, 10^(log+1)): 15 is the small range, 18 the
/// large one. xrpld's default, outside a transaction, is the large one.
pub(crate) fn number_text(negative: bool, mantissa: u128, exponent: i32, range_log: i32) -> String {
    if mantissa == 0 {
        return "0".into();
    }
    let min = 10u128.pow(range_log as u32);
    let max = min * 10 - 1;
    let (mut mantissa, mut exponent) = (mantissa, exponent);
    // `doNormalize`: the mantissa is brought into the range; a value too
    // small for the least exponent is zero.
    while mantissa < min && exponent > NUMBER_MIN_EXPONENT {
        mantissa *= 10;
        exponent -= 1;
    }
    while mantissa > max {
        mantissa /= 10;
        exponent = exponent.saturating_add(1);
    }
    if mantissa < min || exponent < NUMBER_MIN_EXPONENT {
        return "0".into();
    }
    let mut ret = String::new();
    if negative {
        ret.push('-');
    }
    // Scientific notation for exponents that are too small or too large.
    if exponent != 0 && (exponent < -(range_log + 10) || exponent > -(range_log - 10)) {
        while mantissa % 10 == 0 && exponent < NUMBER_MAX_EXPONENT {
            mantissa /= 10;
            exponent += 1;
        }
        ret.push_str(&mantissa.to_string());
        if exponent != 0 {
            ret.push('e');
            ret.push_str(&exponent.to_string());
        }
        return ret;
    }
    let pad_prefix = (range_log + 12) as usize;
    let pad_suffix = (range_log + 8) as usize;
    let offset = exponent as isize + pad_prefix as isize + range_log as isize + 1;
    decimal(
        &mut ret,
        &mantissa.to_string(),
        offset,
        pad_prefix,
        pad_suffix,
    );
    ret
}

fn issue(v: &[u8]) -> Value {
    match v.len() {
        20 => json!({ "currency": "XRP" }),
        44 => {
            // MPT: issuer, "no account", issuance sequence. xrpld writes the
            // sequence little-endian here (STIssue), while the MPTID holds it
            // big-endian before the issuer.
            let mut id = Vec::with_capacity(24);
            id.extend(v[40..44].iter().rev());
            id.extend_from_slice(&v[..20]);
            json!({ "mpt_issuance_id": hex_upper(&id) })
        }
        _ => json!({ "currency": currency(&v[..20]), "issuer": account(&v[20..40]) }),
    }
}

fn pathset(v: &[u8]) -> Value {
    let mut paths = Vec::new();
    let mut path = Vec::new();
    let mut at = 0;
    while at < v.len() {
        let t = v[at];
        at += 1;
        match t {
            0x00 => break,
            0xFF => {
                paths.push(Value::Array(std::mem::take(&mut path)));
                continue;
            }
            _ => {}
        }
        let mut step = Map::new();
        step.insert("type".into(), json!(t));
        let take20 = |at: &mut usize| {
            let s = &v[*at..(*at + 20).min(v.len())];
            *at += 20;
            s
        };
        if t & 0x01 != 0 {
            step.insert("account".into(), json!(account(take20(&mut at))));
        }
        if t & 0x10 != 0 {
            step.insert("currency".into(), json!(currency(take20(&mut at))));
        }
        if t & 0x20 != 0 {
            step.insert("issuer".into(), json!(account(take20(&mut at))));
        }
        path.push(Value::Object(step));
    }
    paths.push(Value::Array(path));
    Value::Array(paths)
}

fn xchain_bridge(v: &[u8]) -> Value {
    // Door (length 20 and account), Issue, door, Issue: stobject parses the Issue
    // lengths; here they have to be found again.
    let issue_len = |at: usize| -> usize {
        if v[at..at + 20].iter().all(|b| *b == 0) {
            20
        } else {
            40
        }
    };
    let mut at = 1;
    let locking_door = account(&v[at..at + 20]);
    at += 20;
    let l1 = issue_len(at);
    let locking_issue = issue(&v[at..at + l1]);
    at += l1 + 1;
    let issuing_door = account(&v[at..at + 20]);
    at += 20;
    let l2 = issue_len(at);
    let issuing_issue = issue(&v[at..at + l2]);
    json!({
        "LockingChainDoor": locking_door,
        "LockingChainIssue": locking_issue,
        "IssuingChainDoor": issuing_door,
        "IssuingChainIssue": issuing_issue,
    })
}

fn field_value(d: &Definitions, f: &Field<'_>) -> Result<Value, String> {
    let v = f.value;
    let id = f.id;
    Ok(match id.type_code {
        types::UINT8 => {
            if (id.type_code, id.field_code) == (types::UINT8, 3) {
                match d.result(i32::from(v[0])) {
                    Some(n) => json!(n),
                    None => json!(v[0]),
                }
            } else {
                json!(v[0])
            }
        }
        types::UINT16 => {
            let n = u16::from_be_bytes([v[0], v[1]]);
            let name = match id.field_code {
                1 => d.ledger_entry_type(n),
                2 => d.transaction_type(n),
                _ => None,
            };
            name.map_or(json!(n), |s| json!(s))
        }
        types::UINT32 => {
            let n = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
            if Some((id.type_code, id.field_code)) == d.permission_value {
                let name = if n > 65536 {
                    GRANULAR_PERMISSIONS.get((n - 65537) as usize).copied()
                } else if n > 0 {
                    u16::try_from(n - 1)
                        .ok()
                        .and_then(|t| d.transaction_type(t))
                } else {
                    None
                };
                if let Some(name) = name {
                    return Ok(json!(name));
                }
            }
            json!(n)
        }
        types::UINT64 => {
            let n = be_u64(v);
            if BASE_TEN_UINT64.contains(&id.field_code) {
                json!(n.to_string())
            } else {
                json!(format!("{n:x}"))
            }
        }
        types::INT32 => json!(i32::from_be_bytes([v[0], v[1], v[2], v[3]])),
        types::INT64 => json!(be_u64(v) as i64),
        types::HASH128
        | types::HASH160
        | types::HASH192
        | types::HASH256
        | types::UINT384
        | types::UINT512
        | types::UINT96
        | types::BLOB => json!(hex_upper(v)),
        types::AMOUNT => amount(v),
        types::ACCOUNT => json!(account(v)),
        types::NUMBER => json!(number(v)),
        types::OBJECT => object(d, v)?,
        types::ARRAY => {
            let mut out = Vec::new();
            for item in stobject::items(v).map_err(|e| e.to_string())? {
                let mut m = Map::new();
                m.insert(name(d, &item)?, object(d, item.value)?);
                out.push(Value::Object(m));
            }
            Value::Array(out)
        }
        types::PATHSET => pathset(v),
        types::VECTOR256 => Value::Array(v.chunks(32).map(|c| json!(hex_upper(c))).collect()),
        types::ISSUE => issue(v),
        types::XCHAIN_BRIDGE => xchain_bridge(v),
        types::CURRENCY => json!(currency(v)),
        t => return Err(format!("field type {t} is not supported")),
    })
}

fn name(d: &Definitions, f: &Field<'_>) -> Result<String, String> {
    let (t, c) = (f.id.type_code, f.id.field_code);
    let found = if t < QUICK_TYPES && c < 256 {
        d.quick[usize::from(t) << 8 | usize::from(c)].as_ref()
    } else {
        d.fields.get(&(t, c))
    };
    found
        .cloned()
        .ok_or_else(|| format!("unknown field {t}:{c}"))
}

/// The name of a field in the embedded definitions, borrowed from them.
fn static_name(f: &Field<'_>) -> Result<&'static str, String> {
    let d = definitions();
    let (t, c) = (f.id.type_code, f.id.field_code);
    let found = if t < QUICK_TYPES && c < 256 {
        d.quick[usize::from(t) << 8 | usize::from(c)].as_deref()
    } else {
        d.fields.get(&(t, c)).map(String::as_str)
    };
    found.ok_or_else(|| format!("unknown field {t}:{c}"))
}

/// One member of an object written as text: a field of the binary object,
/// or a value made by the caller (which may hold raw text, see `rawjson`).
#[derive(Debug)]
pub enum Put<'a> {
    Field(Field<'a>),
    Value(Value),
}

/// An STObject on its way to JSON text, without the `Value` tree `object`
/// builds. The caller can read, add and remove top-level members first; the
/// text is the one `object` plus those changes would serialize to, members
/// in the same (sorted) order.
#[derive(Debug)]
pub struct TextObject<'a> {
    members: Vec<(&'a str, Put<'a>)>,
}

impl<'a> TextObject<'a> {
    pub fn decode(buf: &'a [u8]) -> Result<TextObject<'a>, String> {
        let fields = stobject::fields(buf).map_err(|e| e.to_string())?;
        let mut members = Vec::with_capacity(fields.len() + 4);
        for f in fields {
            members.push((static_name(&f)?, Put::Field(f)));
        }
        Ok(TextObject { members })
    }

    /// A member as a value, as `object` would give it.
    pub fn value(&self, name: &str) -> Result<Option<Value>, String> {
        // The last one wins, as with repeated inserts into a map.
        match self.members.iter().rev().find(|(n, _)| *n == name) {
            Some((_, Put::Field(f))) => field_value(definitions(), f).map(Some),
            Some((_, Put::Value(v))) => Ok(Some(v.clone())),
            None => Ok(None),
        }
    }

    pub fn set(&mut self, name: &'a str, v: Value) {
        self.remove(name);
        self.members.push((name, Put::Value(v)));
    }

    pub fn remove(&mut self, name: &str) {
        self.members.retain(|(n, _)| *n != name);
    }

    pub fn write(mut self, out: &mut Vec<u8>) -> Result<(), String> {
        // Stable, so that of two members with one name the later one is
        // last in its run and is the one kept.
        self.members.sort_by(|a, b| a.0.cmp(b.0));
        out.push(b'{');
        let mut first = true;
        let n = self.members.len();
        for i in 0..n {
            if i + 1 < n && self.members[i].0 == self.members[i + 1].0 {
                continue;
            }
            if !first {
                out.push(b',');
            }
            first = false;
            let (name, put) = &self.members[i];
            write_str(name, out);
            out.push(b':');
            match put {
                Put::Field(f) => write_field(f, out)?,
                Put::Value(v) => crate::rawjson::write(v, out),
            }
        }
        out.push(b'}');
        Ok(())
    }

    pub fn into_text(self) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(1024);
        self.write(&mut out)?;
        Ok(out)
    }
}

fn write_str(s: &str, out: &mut Vec<u8>) {
    let _ = serde_json::to_writer(&mut *out, s);
}

fn write_hex(v: &[u8], out: &mut Vec<u8>) {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    out.push(b'"');
    for &x in v {
        out.push(DIGITS[usize::from(x >> 4)]);
        out.push(DIGITS[usize::from(x & 0x0F)]);
    }
    out.push(b'"');
}

fn write_u64(n: u64, out: &mut Vec<u8>) {
    use std::io::Write as _;
    let _ = write!(out, "{n}");
}

/// A field's value as text, the same text `field_value` would serialize to.
/// The common kinds are written directly; the rest go through a value.
fn write_field(f: &Field<'_>, out: &mut Vec<u8>) -> Result<(), String> {
    let d = definitions();
    let v = f.value;
    let id = f.id;
    match id.type_code {
        types::OBJECT => TextObject::decode(v)?.write(out)?,
        types::ARRAY => {
            out.push(b'[');
            for (i, item) in stobject::items(v)
                .map_err(|e| e.to_string())?
                .iter()
                .enumerate()
            {
                if i > 0 {
                    out.push(b',');
                }
                out.push(b'{');
                write_str(static_name(item)?, out);
                out.push(b':');
                TextObject::decode(item.value)?.write(out)?;
                out.push(b'}');
            }
            out.push(b']');
        }
        types::HASH128
        | types::HASH160
        | types::HASH192
        | types::HASH256
        | types::UINT384
        | types::UINT512
        | types::UINT96
        | types::BLOB => write_hex(v, out),
        types::ACCOUNT => {
            out.push(b'"');
            out.extend_from_slice(account(v).as_bytes());
            out.push(b'"');
        }
        types::UINT32 if Some((id.type_code, id.field_code)) != d.permission_value => {
            let n = u32::from_be_bytes(v[..4].try_into().map_err(|_| "short UInt32")?);
            write_u64(u64::from(n), out);
        }
        _ => {
            let _ = serde_json::to_writer(&mut *out, &field_value(d, f)?);
        }
    }
    Ok(())
}

/// A whole STObject as JSON.
pub fn object(d: &Definitions, buf: &[u8]) -> Result<Value, String> {
    let mut m = Map::new();
    for f in stobject::fields(buf).map_err(|e| e.to_string())? {
        m.insert(name(d, &f)?, field_value(d, &f)?);
    }
    Ok(Value::Object(m))
}

/// Transaction: fields and `hash`, as in `STTx::getJson`.
pub fn transaction(tx: &[u8]) -> Result<Map<String, Value>, String> {
    let Value::Object(mut m) = object(definitions(), tx)? else {
        return Err("transaction is not an object".into());
    };
    m.insert("hash".into(), json!(hex_upper(&tx_id(tx))));
    Ok(m)
}

/// State object: fields and `index`, as in `STLedgerEntry::getJson`, which
/// also adds `mpt_issuance_id` (sequence and issuer) to an MPTokenIssuance.
pub fn ledger_entry(key: &[u8; 32], data: &[u8]) -> Result<Map<String, Value>, String> {
    let Value::Object(mut m) = object(definitions(), data)? else {
        return Err("state object is not an object".into());
    };
    m.insert("index".into(), json!(hex_upper(key)));
    if m.get("LedgerEntryType").and_then(Value::as_str) == Some("MPTokenIssuance")
        && let Some(id) = mpt_issuance_id(&m)
    {
        m.insert("mpt_issuance_id".into(), json!(id));
    }
    Ok(m)
}

fn mpt_issuance_id(m: &Map<String, Value>) -> Option<String> {
    let seq = u32::try_from(m.get("Sequence")?.as_u64()?).ok()?;
    let (0, issuer) = witness_core::keys::decode_base58(m.get("Issuer")?.as_str()?)? else {
        return None;
    };
    let mut id = seq.to_be_bytes().to_vec();
    id.extend(issuer);
    Some(hex_upper(&id))
}

pub fn metadata(meta: &[u8]) -> Result<Map<String, Value>, String> {
    match object(definitions(), meta)? {
        Value::Object(m) => Ok(m),
        _ => Err("metadata is not an object".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definitions_load() {
        let d = load().unwrap();
        assert_eq!(d.transaction_type(0), Some("Payment"));
        assert_eq!(d.ledger_entry_type(0x61), Some("AccountRoot"));
        assert_eq!(d.result(0), Some("tesSUCCESS"));
        assert_eq!(d.fields.get(&(8, 1)).map(String::as_str), Some("Account"));
        // The quick table and the map name every field the same way.
        for (&(t, f), n) in &d.fields {
            if t < QUICK_TYPES && f < 256 {
                assert_eq!(
                    d.quick[usize::from(t) << 8 | usize::from(f)].as_ref(),
                    Some(n)
                );
            }
        }
        assert!(d.quick.iter().flatten().count() > 100);
    }

    #[test]
    fn amounts_render_like_xrpld() {
        // XRP: 1000 drops, positive.
        let mut xrp = (0x4000_0000_0000_0000u64 | 1000).to_be_bytes().to_vec();
        assert_eq!(amount(&xrp), json!("1000"));
        xrp = 1000u64.to_be_bytes().to_vec();
        assert_eq!(amount(&xrp), json!("-1000"));
        // IOU: 1.5 = 1500000000000000e-15.
        let enc = |neg: bool, m: u64, e: i32| {
            let mut x = 0x8000_0000_0000_0000u64 | m | (((e + 97) as u64) << 54);
            if !neg {
                x |= 0x4000_0000_0000_0000;
            }
            let mut v = x.to_be_bytes().to_vec();
            let mut cur = [0u8; 20];
            cur[12..15].copy_from_slice(b"USD");
            v.extend(cur);
            v.extend([1u8; 20]);
            v
        };
        let text = |v: &Vec<u8>| amount(v)["value"].as_str().unwrap().to_owned();
        assert_eq!(text(&enc(false, 1_500_000_000_000_000, -15)), "1.5");
        assert_eq!(text(&enc(true, 1_000_000_000_000_000, -15)), "-1");
        assert_eq!(
            text(&enc(false, 1_234_567_890_123_456, -3)),
            "1234567890123456e-3"
        );
        assert_eq!(
            text(&enc(false, 1_000_000_000_000_000, -30)),
            "1000000000000000e-30"
        );
        assert_eq!(text(&enc(false, 1_200_000_000_000_000, -20)), "0.000012");
        assert_eq!(amount(&enc(false, 1, -15))["currency"], json!("USD"));
    }

    #[test]
    fn currency_codes() {
        let mut c = [0u8; 20];
        assert_eq!(currency(&c), "XRP");
        c[12..15].copy_from_slice(b"EUR");
        assert_eq!(currency(&c), "EUR");
        c[0] = 0x53;
        assert_eq!(currency(&c).len(), 40);
    }

    #[test]
    fn mpt_issue_like_xrpld() {
        // The Asset of a devnet Vault (ledger 135384) and xrpld's JSON for it.
        let v = hex::decode(concat!(
            "934C43A14646B54DF3F161456697284B593CBBA4",
            "0000000000000000000000000000000000000001",
            "D6100200",
        ))
        .unwrap();
        assert_eq!(
            issue(&v),
            json!({"mpt_issuance_id": "000210D6934C43A14646B54DF3F161456697284B593CBBA4"})
        );
    }

    #[test]
    fn text_objects_write_what_object_serializes_to() {
        let raw = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/batch-mainnet.json"),
        )
        .unwrap();
        let v: Value = serde_json::from_str(&raw).unwrap();
        let mut seen = 0;
        for t in v["transactions"].as_array().unwrap() {
            for k in ["tx_blob", "meta_blob"] {
                let b = hex::decode(t[k].as_str().unwrap()).unwrap();
                let text = TextObject::decode(&b).unwrap().into_text().unwrap();
                let expected = serde_json::to_vec(&object(definitions(), &b).unwrap()).unwrap();
                assert_eq!(
                    String::from_utf8(text).unwrap(),
                    String::from_utf8(expected).unwrap()
                );
                seen += 1;
            }
            // Changes land where a map would put them.
            let b = hex::decode(t["tx_blob"].as_str().unwrap()).unwrap();
            let mut o = TextObject::decode(&b).unwrap();
            o.set("hash", json!("AB"));
            o.set("Account", json!("changed"));
            o.remove("Fee");
            let Value::Object(mut m) = object(definitions(), &b).unwrap() else {
                panic!()
            };
            m.insert("hash".into(), json!("AB"));
            m.insert("Account".into(), json!("changed"));
            m.remove("Fee");
            assert_eq!(o.into_text().unwrap(), serde_json::to_vec(&m).unwrap());
        }
        assert!(seen >= 10);
    }

    /// The same comparison over a file of `tx_blob meta_blob` lines in hex,
    /// one transaction per line, named by ASTRAEA_TEXT_SAMPLE.
    #[test]
    #[ignore = "needs a sample file"]
    fn text_objects_match_object_on_a_sample() {
        let path = std::env::var("ASTRAEA_TEXT_SAMPLE").unwrap();
        let text = std::fs::read_to_string(path).unwrap();
        let mut n = 0;
        for line in text.lines() {
            for blob in line.split_whitespace() {
                let b = hex::decode(blob).unwrap();
                let fast = TextObject::decode(&b).unwrap().into_text().unwrap();
                let slow = serde_json::to_vec(&object(definitions(), &b).unwrap()).unwrap();
                assert_eq!(fast, slow, "{blob}");
                n += 1;
            }
        }
        assert!(n > 0);
        eprintln!("{n} objects match");
    }

    #[test]
    fn remembered_accounts_and_table_hex_match_the_plain_ones() {
        for i in 0..5000u32 {
            let mut a = [0u8; 20];
            a[..4].copy_from_slice(&i.to_be_bytes());
            assert_eq!(account(&a), encode_base58(0, &a));
            assert_eq!(account(&a), encode_base58(0, &a));
        }
        assert_eq!(account(&[1, 2, 3]), encode_base58(0, &[1, 2, 3]));
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(hex_upper(&bytes), hex::encode_upper(&bytes));
        assert_eq!(hex_upper(&[]), "");
    }

    #[test]
    fn numbers() {
        let enc = |m: i64, e: i32| {
            let mut v = m.to_be_bytes().to_vec();
            v.extend(e.to_be_bytes());
            v
        };
        assert_eq!(number(&enc(15, -1)), "1.5");
        // All 19 digits of a devnet loan's PeriodicPayment, as xrpld gives it.
        assert_eq!(
            number(&enc(7_500_118_912_096_949_235, -19)),
            "0.7500118912096949235"
        );
        assert_eq!(
            number(&enc(3_333_333_333_333_333_333, -15)),
            "3333.333333333333333"
        );
        assert_eq!(number(&enc(-2, 0)), "-2");
        assert_eq!(number(&enc(0, 5)), "0");

        // The PeriodicPayment of two devnet loans, as their bytes hold it
        // and as xrpld prints it: all 19 digits. The small mantissa range
        // gave 333333.6250635711 and 1250.019818682824.
        let field = hex::decode("2E4263A8C012F517FFFFFFF3").unwrap();
        assert_eq!(number(&field), "333333.6250635711767");
        assert_eq!(
            number(&enc(1_250_019_818_682_824_872, -15)),
            "1250.019818682824872"
        );
        // Whole numbers of 17 digits, the AssetsTotal and AssetsAvailable
        // of a devnet vault: they came out as 5e16 and 49999999999999e3.
        assert_eq!(number(&enc(50_000_000_000_000_007, 0)), "50000000000000007");
        assert_eq!(number(&enc(49_999_999_999_999_007, 0)), "49999999999999007");

        // One to nineteen digits, positive and negative.
        let digits = "1234567891234567891";
        for n in 1..=19 {
            let m: i64 = digits[..n].parse().unwrap();
            assert_eq!(number(&enc(m, 0)), &digits[..n]);
            assert_eq!(number(&enc(-m, 0)), format!("-{}", &digits[..n]));
            // The same digits after the decimal point.
            assert_eq!(number(&enc(m, -(n as i32))), format!("0.{}", &digits[..n]));
        }
        assert_eq!(number(&enc(i64::MAX, -19)), "0.9223372036854775807");
        assert_eq!(number(&enc(-i64::MAX, 0)), "-9223372036854775807");
        // The one mantissa xrpld changes when it reads it.
        assert_eq!(number(&enc(i64::MIN, 0)), "-9223372036854775807");

        // Scientific notation: the exponent of the 19-digit mantissa is
        // below -28 or above -8, and not 0. Trailing zeros go to the exponent.
        assert_eq!(number(&enc(1, 17)), "1e17");
        assert_eq!(number(&enc(1, 11)), "1e11");
        assert_eq!(number(&enc(1, 10)), "10000000000");
        assert_eq!(number(&enc(15, 10)), "15e10");
        assert_eq!(number(&enc(15, 9)), "15000000000");
        assert_eq!(number(&enc(-25, 20)), "-25e20");
        assert_eq!(number(&enc(1, -10)), "0.0000000001");
        assert_eq!(number(&enc(1, -11)), "1e-11");
        assert_eq!(number(&enc(-1, -11)), "-1e-11");
        assert_eq!(
            number(&enc(1_234_567_891_234_567_891, -28)),
            "0.0000000001234567891234567891"
        );
        assert_eq!(
            number(&enc(1_234_567_891_234_567_891, -29)),
            "1234567891234567891e-29"
        );
        assert_eq!(
            number(&enc(1_234_567_891_234_567_891, -8)),
            "12345678912.34567891"
        );
        assert_eq!(
            number(&enc(1_234_567_891_234_567_891, -7)),
            "1234567891234567891e-7"
        );
        assert_eq!(
            number(&enc(1_234_567_891_234_567_891, 0)),
            "1234567891234567891"
        );
        assert_eq!(
            number(&enc(1_234_567_891_234_567_891, 1)),
            "1234567891234567891e1"
        );
        assert_eq!(
            number(&enc(1_000_000_000_000_000_000, 0)),
            "1000000000000000000"
        );
        assert_eq!(number(&enc(1_000_000_000_000_000_000, 1)), "1e19");

        // The ends of the exponent range: a value below the least exponent is
        // zero, and the bytes may hold any i32.
        assert_eq!(number(&enc(1_000_000_000_000_000_000, -32768)), "1e-32750");
        assert_eq!(number(&enc(1, -32750)), "1e-32750");
        assert_eq!(number(&enc(1, -32751)), "0");
        assert_eq!(number(&enc(-7, i32::MIN)), "0");
        assert_eq!(
            number(&enc(1_000_000_000_000_000_000, 32768)),
            "1000000000000000000e32768"
        );
    }
}
