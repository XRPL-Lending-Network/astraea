//! What an account's trust lines add up to: account_currencies,
//! gateway_balances and noripple_check, as in Clio 2.8. All three walk the
//! whole owner directory, whatever its size, as Clio does.
//!
//! Sums follow xrpld's `STAmount` arithmetic (`bookchanges`); a sum that
//! overflows becomes the largest issued amount, as in Clio.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::api::{Engine, Res, account_field, as_bool, internal, invalid_params, keylet, rpc_err};
use crate::bookchanges::{Amount, IOU_ZERO, Iou, iou, iou_add, less, parse_iou};
use crate::owned::{corrupt, u32_field};
use crate::xrpl_json::{self, iou_text};
use witness_core::stobject;

const LSF_LOW_NO_RIPPLE: u64 = 0x0010_0000;
const LSF_HIGH_NO_RIPPLE: u64 = 0x0020_0000;
const LSF_LOW_FREEZE: u64 = 0x0040_0000;
const LSF_HIGH_FREEZE: u64 = 0x0080_0000;
const LSF_DEFAULT_RIPPLE: u64 = 0x0080_0000;
const ASF_DEFAULT_RIPPLE: u32 = 8;
const TF_SET_NO_RIPPLE: u32 = 0x0002_0000;
const TF_CLEAR_NO_RIPPLE: u32 = 0x0004_0000;

/// What to do with each object of the owner directory: its key and the
/// object as stored.
type ObjectVisit<'a> = dyn FnMut(&[u8; 32], &[u8]) -> Res<()> + 'a;

/// LedgerEntryType of a trust line and of an escrow.
const LT_RIPPLE_STATE: u16 = 0x0072;
const LT_ESCROW: u16 = 0x0075;

/// noripple_check's limit: default and range.
const NORIPPLE_LIMIT_DEFAULT: u32 = 300;
const NORIPPLE_LIMIT: (u32, u32) = (1, 500);

/// The largest issued amount: what an overflowing sum becomes.
const IOU_MAX: Iou = Iou {
    neg: false,
    m: 9_999_999_999_999_999,
    e: 80,
};

/// One side of a trust line: `LowLimit` or `HighLimit`.
struct Side {
    issuer: [u8; 20],
    limit: Iou,
    quality_in: u32,
    quality_out: u32,
}

/// A trust line as Clio reads it from a `RippleState`.
struct Line {
    currency: [u8; 20],
    balance: Iou,
    low: Side,
    high: Side,
    flags: u64,
}

/// An issued amount as stored (48 bytes): the amount, currency and issuer.
fn raw_iou(v: &[u8]) -> Option<(Iou, [u8; 20], [u8; 20])> {
    if v.len() != 48 || v[0] & 0x80 == 0 {
        return None;
    }
    let x = u64::from_be_bytes(v[..8].try_into().ok()?);
    let neg = x & 0x4000_0000_0000_0000 == 0;
    let m = x & ((1 << 54) - 1);
    let e = ((x >> 54) & 0xFF) as i32 - 97;
    // As the text form read back: zero has no sign.
    let amount = if m == 0 {
        IOU_ZERO
    } else {
        iou(neg, u128::from(m), e)?
    };
    Some((
        amount,
        v[8..28].try_into().ok()?,
        v[28..48].try_into().ok()?,
    ))
}

/// The object's LedgerEntryType, read from its first fields.
fn entry_type(data: &[u8]) -> Option<u16> {
    // A state object starts with LedgerEntryType (UInt16, field 1).
    match data {
        [0x11, a, b, ..] => Some(u16::from_be_bytes([*a, *b])),
        _ => None,
    }
}

impl Line {
    /// A `RippleState` as stored, without going through JSON: a large
    /// issuer has a hundred thousand of them.
    fn from_raw(key: &[u8; 32], data: &[u8]) -> Res<Line> {
        use witness_core::stobject::types;
        let broken = |f: &str| corrupt(key, &format!("trust line without a valid {f}"));
        let (mut balance, mut low, mut high, mut flags) = (None, None, None, 0u64);
        // Quality fields 16..19 are HighQualityIn, HighQualityOut,
        // LowQualityIn and LowQualityOut, in that order.
        let mut quality = [0; 4];
        stobject::visit(data, |path, f| {
            if !path.is_empty() {
                return;
            }
            match (f.id.type_code, f.id.field_code) {
                (types::UINT32, 2) => flags = u64::from(stobject::u32_of(f.value).unwrap_or(0)),
                (types::UINT32, n @ 16..=19) => {
                    quality[usize::from(n - 16)] = stobject::u32_of(f.value).unwrap_or(0)
                }
                (types::AMOUNT, 2) => balance = raw_iou(f.value),
                (types::AMOUNT, 6) => low = raw_iou(f.value),
                (types::AMOUNT, 7) => high = raw_iou(f.value),
                _ => {}
            }
        })
        .map_err(|e| corrupt(key, &e.to_string()))?;
        let (balance, currency, _) = balance.ok_or_else(|| broken("Balance"))?;
        let side = |s: Option<(Iou, [u8; 20], [u8; 20])>, f: &str, offset: usize| -> Res<Side> {
            let (limit, _, issuer) = s.ok_or_else(|| broken(f))?;
            Ok(Side {
                issuer,
                limit,
                quality_in: quality[offset],
                quality_out: quality[offset + 1],
            })
        };
        Ok(Line {
            currency,
            balance,
            low: side(low, "LowLimit", 2)?,
            high: side(high, "HighLimit", 0)?,
            flags,
        })
    }

    #[cfg(test)]
    fn read(key: &[u8; 32], node: &Map<String, Value>) -> Res<Line> {
        let broken = |f: &str| corrupt(key, &format!("trust line without a valid {f}"));
        let amount = |f: &str| -> Res<(Iou, &Map<String, Value>)> {
            let o = node
                .get(f)
                .and_then(Value::as_object)
                .ok_or_else(|| broken(f))?;
            let v = o
                .get("value")
                .and_then(Value::as_str)
                .and_then(parse_iou)
                .ok_or_else(|| broken(f))?;
            Ok((v, o))
        };
        let side = |f: &str| -> Res<Side> {
            let (limit, o) = amount(f)?;
            let issuer = o
                .get("issuer")
                .and_then(Value::as_str)
                .and_then(crate::api::decode_account)
                .ok_or_else(|| broken(f))?;
            Ok(Side {
                issuer,
                limit,
                quality_in: u32_field(
                    node,
                    if f == "LowLimit" {
                        "LowQualityIn"
                    } else {
                        "HighQualityIn"
                    },
                ) as u32,
                quality_out: u32_field(
                    node,
                    if f == "LowLimit" {
                        "LowQualityOut"
                    } else {
                        "HighQualityOut"
                    },
                ) as u32,
            })
        };
        let (balance, b) = amount("Balance")?;
        Ok(Line {
            currency: b
                .get("currency")
                .and_then(Value::as_str)
                .and_then(crate::api::currency_code)
                .ok_or_else(|| broken("Balance"))?,
            balance,
            low: side("LowLimit")?,
            high: side("HighLimit")?,
            flags: u32_field(node, "Flags"),
        })
    }
}

/// One trust line as seen by the account that requested account_lines.
pub(crate) fn account_line(
    key: &[u8; 32],
    data: &[u8],
    account: &[u8; 20],
    peer: Option<&[u8; 20]>,
    ignore_default: bool,
) -> Res<Option<Value>> {
    const LOW_RESERVE: u64 = 0x0001_0000;
    const HIGH_RESERVE: u64 = 0x0002_0000;
    const LOW_AUTH: u64 = 0x0004_0000;
    const HIGH_AUTH: u64 = 0x0008_0000;
    const LOW_DEEP_FREEZE: u64 = 0x0200_0000;
    const HIGH_DEEP_FREEZE: u64 = 0x0400_0000;

    let line = Line::from_raw(key, data)?;
    let flags = line.flags;
    let view_lowest = line.low.issuer == *account;
    let (mine, other, balance, reserve) = if view_lowest {
        (&line.low, &line.high, line.balance, LOW_RESERVE)
    } else {
        (&line.high, &line.low, negate(line.balance), HIGH_RESERVE)
    };
    if (ignore_default && flags & reserve == 0) || peer.is_some_and(|p| *p != other.issuer) {
        return Ok(None);
    }
    let mut l = Map::new();
    l.insert(
        "account".into(),
        Value::String(xrpl_json::account(&other.issuer)),
    );
    l.insert("balance".into(), Value::String(text(balance)));
    l.insert(
        "currency".into(),
        Value::String(xrpl_json::currency(&line.currency)),
    );
    l.insert("limit".into(), Value::String(text(mine.limit)));
    l.insert("limit_peer".into(), Value::String(text(other.limit)));
    l.insert("quality_in".into(), json!(mine.quality_in));
    l.insert("quality_out".into(), json!(mine.quality_out));
    let side = |lo: u64, hi: u64| if view_lowest { (lo, hi) } else { (hi, lo) };
    for (name, peer_name, lo, hi) in [
        (
            "no_ripple",
            "no_ripple_peer",
            LSF_LOW_NO_RIPPLE,
            LSF_HIGH_NO_RIPPLE,
        ),
        ("authorized", "peer_authorized", LOW_AUTH, HIGH_AUTH),
        ("freeze", "freeze_peer", LSF_LOW_FREEZE, LSF_HIGH_FREEZE),
        (
            "deep_freeze",
            "deep_freeze_peer",
            LOW_DEEP_FREEZE,
            HIGH_DEEP_FREEZE,
        ),
    ] {
        let (mine, theirs) = side(lo, hi);
        if flags & mine != 0 {
            l.insert(name.into(), json!(true));
        }
        if flags & theirs != 0 {
            l.insert(peer_name.into(), json!(true));
        }
    }
    Ok(Some(Value::Object(l)))
}

fn negate(x: Iou) -> Iou {
    Iou {
        neg: x.m != 0 && !x.neg,
        ..x
    }
}

fn text(x: Iou) -> String {
    iou_text(x.neg && x.m != 0, x.m, x.e)
}

/// `a + b`, or the largest amount when the sum overflows.
fn sum(a: Iou, b: Iou) -> Iou {
    iou_add(a, b).unwrap_or(IOU_MAX)
}

/// A hot wallet given to gateway_balances: an address. Clio also takes an
/// account public key here; Astraea, like its other methods, only addresses.
fn hot_wallets(p: &Map<String, Value>, api: u32) -> Res<BTreeSet<[u8; 20]>> {
    let err = |m: &str| {
        if api == 1 {
            rpc_err("invalidHotWallet", 30, m)
        } else {
            invalid_params(m)
        }
    };
    let list: Vec<&Value> = match p.get("hotwallet") {
        None => return Ok(BTreeSet::new()),
        Some(v @ Value::String(_)) => vec![v],
        Some(Value::Array(a)) => a.iter().collect(),
        Some(_) => return Err(err("hotwalletNotStringOrArray")),
    };
    list.into_iter()
        .map(|v| {
            v.as_str()
                .and_then(crate::api::decode_account)
                .ok_or_else(|| err("hotwalletMalformed"))
        })
        .collect()
}

impl Engine {
    /// Resolve the requested ledger and return the account root once.
    fn line_owner(
        &self,
        p: &Map<String, Value>,
        account: &[u8; 20],
    ) -> Res<(u32, [u8; 32], Vec<u8>)> {
        let seq = self.resolve_old_state(p)?;
        let (_, h) = self.header(seq)?;
        let root = self
            .fetch(&keylet(b'a', &[account]), seq)?
            .ok_or_else(|| rpc_err("actNotFound", 19, "Account not found."))?;
        Ok((seq, h.hash(), root))
    }

    /// Every object of the account's owner directory, in directory order.
    fn each_line(&self, account: &[u8; 20], seq: u32, visit: &mut ObjectVisit<'_>) -> Res<()> {
        self.owned(account, seq, u32::MAX, None, false, visit)?;
        Ok(())
    }

    /// account_currencies: the currencies the account can still receive (its
    /// balance is below its limit) and send (the peer's balance is below the
    /// peer's limit).
    pub(crate) fn account_currencies(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let account = account_field(p, "account", true)?.unwrap_or_default();
        let (seq, hash, _) = self.line_owner(p, &account)?;
        let (mut receive, mut send) = (BTreeSet::new(), BTreeSet::new());
        self.each_line(&account, seq, &mut |k, data| {
            if entry_type(data) != Some(LT_RIPPLE_STATE) {
                return Ok(());
            }
            let l = Line::from_raw(k, data)?;
            let lowest = l.low.issuer == account;
            let balance = if lowest { l.balance } else { negate(l.balance) };
            let (mine, peer) = if lowest {
                (&l.low, &l.high)
            } else {
                (&l.high, &l.low)
            };
            if less(balance, mine.limit) {
                receive.insert(l.currency);
            }
            if less(negate(balance), peer.limit) {
                send.insert(l.currency);
            }
            Ok(())
        })?;
        let mut m = Map::new();
        m.insert("ledger_hash".into(), json!(hex::encode_upper(hash)));
        m.insert("ledger_index".into(), json!(seq));
        m.insert("validated".into(), json!(true));
        // Compare binary codes while walking and order the final names as text.
        let currencies = |codes: BTreeSet<[u8; 20]>| {
            let names: BTreeSet<_> = codes.iter().map(|c| xrpl_json::currency(c)).collect();
            json!(names)
        };
        m.insert("receive_currencies".into(), currencies(receive));
        m.insert("send_currencies".into(), currencies(send));
        Ok(m)
    }

    /// gateway_balances: what an issuer owes (obligations), what it holds of
    /// others (assets), what its hot wallets and frozen lines hold, and what
    /// its escrows lock up.
    pub(crate) fn gateway_balances(
        &self,
        p: &Map<String, Value>,
        api: u32,
    ) -> Res<Map<String, Value>> {
        let account = account_field(p, "account", true)?.unwrap_or_default();
        let hot = hot_wallets(p, api)?;
        let (seq, hash, _) = self.line_owner(p, &account)?;
        let mut sums: BTreeMap<[u8; 20], Iou> = BTreeMap::new();
        let mut locked: BTreeMap<String, Amount> = BTreeMap::new();
        type Lists = BTreeMap<[u8; 20], Vec<([u8; 20], Iou)>>;
        let (mut hot_balances, mut assets, mut frozen) = (Lists::new(), Lists::new(), Lists::new());
        self.each_line(&account, seq, &mut |k, data| {
            match entry_type(data) {
                Some(LT_ESCROW) => {
                    let node = xrpl_json::ledger_entry(k, data).map_err(internal)?;
                    let (cur, amount) = match node.get("Amount") {
                        Some(Value::String(s)) => (
                            "XRP".to_owned(),
                            Amount::Drops(s.parse().map_err(|_| corrupt(k, "escrow amount"))?),
                        ),
                        Some(Value::Object(o)) if o.contains_key("currency") => (
                            o["currency"].as_str().unwrap_or_default().to_owned(),
                            Amount::Iou(
                                o.get("value")
                                    .and_then(Value::as_str)
                                    .and_then(parse_iou)
                                    .ok_or_else(|| corrupt(k, "escrow amount"))?,
                            ),
                        ),
                        // An MPT escrow has no currency to count it under.
                        _ => return Ok(()),
                    };
                    let next = match locked.get(&cur) {
                        None => amount,
                        Some(have) => have.add(amount).unwrap_or(match amount {
                            Amount::Iou(_) => Amount::Iou(IOU_MAX),
                            other => other,
                        }),
                    };
                    locked.insert(cur, next);
                }
                Some(LT_RIPPLE_STATE) => {
                    let l = Line::from_raw(k, data)?;
                    let lowest = l.low.issuer == account;
                    let freeze = l.flags
                        & if lowest {
                            LSF_LOW_FREEZE
                        } else {
                            LSF_HIGH_FREEZE
                        };
                    let balance = if lowest { l.balance } else { negate(l.balance) };
                    if balance.m == 0 {
                        return Ok(());
                    }
                    let peer = if lowest { l.high.issuer } else { l.low.issuer };
                    if hot.contains(&peer) {
                        hot_balances
                            .entry(peer)
                            .or_default()
                            .push((l.currency, negate(balance)));
                    } else if !balance.neg {
                        assets.entry(peer).or_default().push((l.currency, balance));
                    } else if freeze != 0 {
                        frozen
                            .entry(peer)
                            .or_default()
                            .push((l.currency, negate(balance)));
                    } else {
                        let have = sums.entry(l.currency).or_insert(IOU_ZERO);
                        *have = sum(*have, negate(balance));
                    }
                }
                _ => {}
            }
            Ok(())
        })?;
        let lists = |l: Lists| -> Value {
            Value::Object(
                l.into_iter()
                    .map(|(a, v)| {
                        let rows = v
                            .into_iter()
                            .map(|(c, x)| json!({"currency": xrpl_json::currency(&c), "value": text(x)}))
                            .collect();
                        (xrpl_json::account(&a), Value::Array(rows))
                    })
                    .collect(),
            )
        };
        let mut m = Map::new();
        if !sums.is_empty() {
            let o: Map<String, Value> = sums
                .into_iter()
                .map(|(c, x)| (xrpl_json::currency(&c), Value::String(text(x))))
                .collect();
            m.insert("obligations".into(), Value::Object(o));
        }
        if !hot_balances.is_empty() {
            m.insert("balances".into(), lists(hot_balances));
        }
        if !frozen.is_empty() {
            m.insert("frozen_balances".into(), lists(frozen));
        }
        if !assets.is_empty() {
            m.insert("assets".into(), lists(assets));
        }
        if !locked.is_empty() {
            let o: Map<String, Value> = locked
                .into_iter()
                .map(|(c, a)| {
                    let t = match a {
                        Amount::Iou(x) => text(x),
                        Amount::Drops(d) | Amount::Mpt(d) => d.to_string(),
                    };
                    (c, json!(t))
                })
                .collect();
            m.insert("locked".into(), Value::Object(o));
        }
        m.insert("account".into(), p["account"].clone());
        m.insert("ledger_index".into(), json!(seq));
        m.insert("ledger_hash".into(), json!(hex::encode_upper(hash)));
        Ok(m)
    }

    /// noripple_check: where the account's no-ripple settings disagree with
    /// its role, and (with `transactions`) the transactions that would fix
    /// them.
    pub(crate) fn noripple_check(
        &self,
        p: &Map<String, Value>,
        api: u32,
    ) -> Res<Map<String, Value>> {
        let account = account_field(p, "account", true)?.unwrap_or_default();
        let gateway = match p.get("role") {
            None => return Err(invalid_params("Required field 'role' missing")),
            Some(Value::String(s)) if s == "gateway" => true,
            Some(Value::String(s)) if s == "user" => false,
            Some(_) => return Err(invalid_params("role field is invalid")),
        };
        let mut limit = match p.get("limit") {
            None => NORIPPLE_LIMIT_DEFAULT,
            Some(v) => v
                .as_u64()
                .filter(|n| *n >= 1)
                .and_then(|n| u32::try_from(n).ok())
                .map(|n| n.clamp(NORIPPLE_LIMIT.0, NORIPPLE_LIMIT.1))
                .ok_or_else(|| invalid_params("Invalid parameters."))?,
        };
        // In api_version 1 the field is not checked, only read as Clio's JsonBool reads it.
        let transactions = match p.get("transactions") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(v) if api == 1 => as_bool(Some(v)),
            Some(_) => return Err(invalid_params("Invalid parameters.")),
        };
        let (seq, hash, root) = self.line_owner(p, &account)?;
        let root = xrpl_json::ledger_entry(&keylet(b'a', &[&account]), &root).map_err(internal)?;
        let mut sequence = u32_field(&root, "Sequence");
        let default_ripple = u32_field(&root, "Flags") & LSF_DEFAULT_RIPPLE != 0;
        let fee = if transactions {
            self.fee_drops(seq)?.map_or(0, |f| f.0)
        } else {
            0
        };
        let me = xrpl_json::account(&account);
        let mut txs = Vec::new();
        let base = |sequence: &mut u64| {
            let mut t = Map::new();
            t.insert("Sequence".into(), json!(*sequence));
            t.insert("Account".into(), json!(me));
            t.insert("Fee".into(), json!(fee));
            *sequence += 1;
            t
        };
        let mut problems = Vec::new();
        if default_ripple && !gateway {
            problems.push(json!(
                "You appear to have set your default ripple flag even though you are not a gateway. This is not recommended unless you are experimenting"
            ));
        } else if gateway && !default_ripple {
            problems.push(json!("You should immediately set your default ripple flag"));
            if transactions {
                let mut t = base(&mut sequence);
                t.insert("TransactionType".into(), json!("AccountSet"));
                t.insert("SetFlag".into(), json!(ASF_DEFAULT_RIPPLE));
                txs.push(Value::Object(t));
            }
        }
        self.each_line(&account, seq, &mut |k, data| {
            if limit == 0 || entry_type(data) != Some(LT_RIPPLE_STATE) {
                return Ok(());
            }
            let l = Line::from_raw(k, data)?;
            let low = l.low.issuer == account;
            let no_ripple = l.flags
                & if low {
                    LSF_LOW_NO_RIPPLE
                } else {
                    LSF_HIGH_NO_RIPPLE
                }
                != 0;
            let problem = if no_ripple && gateway {
                "You should clear the no ripple flag on your "
            } else if !no_ripple && !gateway {
                "You should probably set the no ripple flag on your "
            } else {
                return Ok(());
            };
            limit -= 1;
            let (mine, peer) = if low {
                (&l.low, &l.high)
            } else {
                (&l.high, &l.low)
            };
            let peer_id = xrpl_json::account(&peer.issuer);
            let currency = xrpl_json::currency(&l.currency);
            problems.push(Value::String(format!(
                "{problem}{currency} line to {peer_id}"
            )));
            if transactions {
                let mut t = base(&mut sequence);
                t.insert("TransactionType".into(), json!("TrustSet"));
                t.insert(
                    "LimitAmount".into(),
                    json!({"currency": currency, "issuer": peer_id, "value": text(mine.limit)}),
                );
                t.insert(
                    "Flags".into(),
                    json!(if no_ripple {
                        TF_CLEAR_NO_RIPPLE
                    } else {
                        TF_SET_NO_RIPPLE
                    }),
                );
                txs.push(Value::Object(t));
            }
            Ok(())
        })?;
        let mut m = Map::new();
        m.insert("ledger_hash".into(), json!(hex::encode_upper(hash)));
        m.insert("ledger_index".into(), json!(seq));
        m.insert("problems".into(), Value::Array(problems));
        m.insert("validated".into(), json!(true));
        if transactions {
            m.insert("transactions".into(), Value::Array(txs));
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn x(s: &str) -> Iou {
        parse_iou(s).unwrap()
    }

    #[test]
    fn sums_stop_at_the_largest_amount() {
        assert_eq!(text(sum(x("1.5"), x("2.25"))), "3.75");
        assert_eq!(text(sum(IOU_MAX, IOU_MAX)), "9999999999999999e80");
        assert_eq!(text(negate(x("12.5"))), "-12.5");
        assert_eq!(negate(IOU_ZERO), IOU_ZERO);
    }

    #[test]
    fn hot_wallets_are_checked_like_clio() {
        let p = |v: Value| v.as_object().unwrap().clone();
        let one = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        assert_eq!(
            hot_wallets(&p(json!({"hotwallet": one})), 2).unwrap().len(),
            1
        );
        assert_eq!(
            hot_wallets(&p(json!({"hotwallet": [one, one]})), 2)
                .unwrap()
                .len(),
            1
        );
        let e = hot_wallets(&p(json!({"hotwallet": 5})), 2).unwrap_err();
        assert_eq!(
            (e.error, e.message.as_str()),
            ("invalidParams", "hotwalletNotStringOrArray")
        );
        let e = hot_wallets(&p(json!({"hotwallet": ["nope"]})), 1).unwrap_err();
        assert_eq!((e.error, e.code), ("invalidHotWallet", 30));
        assert_eq!(e.message, "hotwalletMalformed");
    }

    /// An issued amount as xrpld stores it.
    fn stored(neg: bool, m: u64, e: i32, currency: [u8; 20], issuer: [u8; 20]) -> Vec<u8> {
        let mut x = 1u64 << 63;
        if m != 0 {
            if !neg {
                x |= 1 << 62;
            }
            x |= ((e + 97) as u64) << 54 | m;
        }
        let mut v = x.to_be_bytes().to_vec();
        v.extend(currency);
        v.extend(issuer);
        v
    }

    #[test]
    fn account_lines_preserve_both_sides_and_reject_missing_amounts() {
        let (key, lo, hi) = ([7; 32], [1; 20], [2; 20]);
        let mut usd = [0; 20];
        usd[12..15].copy_from_slice(b"USD");
        let mut data = vec![0x11, 0, 0x72, 0x22];
        data.extend(0x0459_0000u32.to_be_bytes());
        for n in 16..=19u8 {
            data.extend([0x20, n]);
            data.extend(u32::from(n).to_be_bytes());
        }
        let mut add = |field, amount, issuer| {
            data.push(field);
            data.extend(stored(false, amount, -15, usd, issuer));
        };
        add(0x66, 2_000_000_000_000_000, lo);
        add(0x67, 1_000_000_000_000_000, hi);
        let err = account_line(&key, &data, &lo, None, false).unwrap_err();
        assert!(err.message.starts_with("corrupt_state"));
        let at = data.len() - 98;
        let mut balance = vec![0x62];
        balance.extend(stored(false, 5_000_000_000_000_000, -15, usd, [0; 20]));
        data.splice(at..at, balance);
        let low = account_line(&key, &data, &lo, Some(&hi), true)
            .unwrap()
            .unwrap();
        let high = account_line(&key, &data, &hi, None, false)
            .unwrap()
            .unwrap();
        assert_eq!(low["balance"], "5");
        assert_eq!(high["balance"], "-5");
        assert_eq!(low["limit"], "2");
        assert_eq!(high["limit"], "1");
        assert_eq!(low["limit_peer"], high["limit"]);
        assert_eq!(low["quality_in"], 18);
        assert_eq!(low["quality_out"], 19);
        assert_eq!(high["quality_in"], 16);
        assert_eq!(high["quality_out"], 17);
        for (a, b) in [
            ("no_ripple", "no_ripple_peer"),
            ("freeze", "freeze_peer"),
            ("deep_freeze_peer", "deep_freeze"),
            ("peer_authorized", "authorized"),
        ] {
            assert_eq!(low[a], true);
            assert_eq!(low[a], high[b]);
        }
        assert!(
            account_line(&key, &data, &hi, None, true)
                .unwrap()
                .is_none()
        );
        assert!(
            account_line(&key, &data, &lo, Some(&lo), false)
                .unwrap()
                .is_none()
        );
        data.truncate(data.len() - 49);
        assert!(account_line(&key, &data, &lo, None, false).is_err());
    }

    #[test]
    fn stored_lines_read_as_their_json() {
        let mut usd = [0u8; 20];
        usd[12..15].copy_from_slice(b"USD");
        let mut long = [0u8; 20];
        long[..5].copy_from_slice(b"RLUSD");
        let (lo, hi) = ([7u8; 20], [9u8; 20]);
        let amounts = [
            (false, 0, 0),
            (false, 1_000_000_000_000_000, -15),
            (true, 1_234_567_890_123_456, -20),
            (true, 9_999_999_999_999_999, 80),
            (false, 1_000_000_000_000_000, -96),
            (false, 5_000_000_000_000_000, -5),
        ];
        let key = [1u8; 32];
        for currency in [usd, long] {
            for (i, b) in amounts.iter().enumerate() {
                let (l, h) = (
                    amounts[(i + 1) % amounts.len()],
                    amounts[(i + 2) % amounts.len()],
                );
                let mut data = vec![0x11, 0x00, 0x72];
                data.push(0x22);
                data.extend(0x0002_0000u32.to_be_bytes());
                data.push(0x62);
                data.extend(stored(b.0, b.1, b.2, currency, [0; 20]));
                data.push(0x66);
                data.extend(stored(l.0, l.1, l.2, currency, lo));
                data.push(0x67);
                data.extend(stored(h.0, h.1, h.2, currency, hi));
                assert_eq!(entry_type(&data), Some(LT_RIPPLE_STATE));
                let node = xrpl_json::ledger_entry(&key, &data).unwrap();
                let (a, j) = (
                    Line::from_raw(&key, &data).unwrap(),
                    Line::read(&key, &node).unwrap(),
                );
                assert_eq!(a.currency, j.currency);
                assert_eq!(a.balance, j.balance);
                assert_eq!(a.flags, j.flags);
                for (x, y) in [(&a.low, &j.low), (&a.high, &j.high)] {
                    assert_eq!(
                        (x.issuer, x.limit, x.quality_in, x.quality_out),
                        (y.issuer, y.limit, y.quality_in, y.quality_out)
                    );
                }
            }
        }
    }
}
