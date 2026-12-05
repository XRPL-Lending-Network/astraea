//! What an account's trust lines add up to: account_currencies,
//! gateway_balances and noripple_check, as in Clio 2.8. All three walk the
//! whole owner directory, whatever its size, as Clio does.
//!
//! Sums follow xrpld's `STAmount` arithmetic (`bookchanges`); a sum that
//! overflows becomes the largest issued amount, as in Clio.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::api::{Engine, Res, account_field, as_bool, internal, invalid_params, keylet, rpc_err};
use crate::bookchanges::{Amount, IOU_ZERO, Iou, iou_add, less, parse_iou};
use crate::owned::{corrupt, u32_field};
use crate::xrpl_json::{self, iou_text};

const LSF_LOW_NO_RIPPLE: u64 = 0x0010_0000;
const LSF_HIGH_NO_RIPPLE: u64 = 0x0020_0000;
const LSF_LOW_FREEZE: u64 = 0x0040_0000;
const LSF_HIGH_FREEZE: u64 = 0x0080_0000;
const LSF_DEFAULT_RIPPLE: u64 = 0x0080_0000;
const ASF_DEFAULT_RIPPLE: u32 = 8;
const TF_SET_NO_RIPPLE: u32 = 0x0002_0000;
const TF_CLEAR_NO_RIPPLE: u32 = 0x0004_0000;

/// What to do with each object of the owner directory: its key and JSON.
type ObjectVisit<'a> = dyn FnMut(&[u8; 32], &Map<String, Value>) -> Res<()> + 'a;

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
    /// The limit as it is in the object, for transactions that repeat it.
    value: String,
}

/// A trust line as Clio reads it from a `RippleState`.
struct Line {
    currency: String,
    balance: Iou,
    low: Side,
    high: Side,
    flags: u64,
}

impl Line {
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
                value: o.get("value").and_then(Value::as_str).unwrap_or("0").into(),
            })
        };
        let (balance, b) = amount("Balance")?;
        Ok(Line {
            currency: b
                .get("currency")
                .and_then(Value::as_str)
                .ok_or_else(|| broken("Balance"))?
                .to_owned(),
            balance,
            low: side("LowLimit")?,
            high: side("HighLimit")?,
            flags: u32_field(node, "Flags"),
        })
    }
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
    /// The account, its ledger and that ledger's hash, for the methods here:
    /// actNotFound when the account does not exist in that ledger.
    fn line_owner(&self, p: &Map<String, Value>, key: &str) -> Res<([u8; 20], u32, [u8; 32])> {
        let account = account_field(p, key, true)?.unwrap_or_default();
        let seq = self.resolve_old_state(p)?;
        let (_, h) = self.header(seq)?;
        if self.fetch(&keylet(b'a', &[&account]), seq)?.is_none() {
            return Err(rpc_err("actNotFound", 19, "Account not found."));
        }
        Ok((account, seq, h.hash()))
    }

    /// Every trust line the account has, in directory order.
    fn each_line(&self, account: &[u8; 20], seq: u32, visit: &mut ObjectVisit<'_>) -> Res<()> {
        self.owned(account, seq, u32::MAX, None, false, &mut |k, d| {
            let node = xrpl_json::ledger_entry(k, d).map_err(internal)?;
            visit(k, &node)
        })?;
        Ok(())
    }

    /// account_currencies: the currencies the account can still receive (its
    /// balance is below its limit) and send (the peer's balance is below the
    /// peer's limit).
    pub(crate) fn account_currencies(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let (account, seq, hash) = self.line_owner(p, "account")?;
        let (mut receive, mut send) = (BTreeSet::new(), BTreeSet::new());
        self.each_line(&account, seq, &mut |k, node| {
            if node.get("LedgerEntryType").and_then(Value::as_str) != Some("RippleState") {
                return Ok(());
            }
            let l = Line::read(k, node)?;
            let lowest = l.low.issuer == account;
            let balance = if lowest { l.balance } else { negate(l.balance) };
            let (mine, peer) = if lowest {
                (&l.low, &l.high)
            } else {
                (&l.high, &l.low)
            };
            if less(balance, mine.limit) {
                receive.insert(l.currency.clone());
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
        m.insert("receive_currencies".into(), json!(receive));
        m.insert("send_currencies".into(), json!(send));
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
        account_field(p, "account", true)?;
        let hot = hot_wallets(p, api)?;
        let (account, seq, hash) = self.line_owner(p, "account")?;
        let mut sums: BTreeMap<String, Iou> = BTreeMap::new();
        let mut locked: BTreeMap<String, Amount> = BTreeMap::new();
        type Lists = BTreeMap<[u8; 20], Vec<(String, Iou)>>;
        let (mut hot_balances, mut assets, mut frozen) = (Lists::new(), Lists::new(), Lists::new());
        self.each_line(&account, seq, &mut |k, node| {
            match node.get("LedgerEntryType").and_then(Value::as_str) {
                Some("Escrow") => {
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
                Some("RippleState") => {
                    let l = Line::read(k, node)?;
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
                        let have = sums.get(&l.currency).copied().unwrap_or(IOU_ZERO);
                        sums.insert(l.currency, sum(have, negate(balance)));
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
                            .map(|(c, x)| json!({"currency": c, "value": text(x)}))
                            .collect();
                        (xrpl_json::account(&a), Value::Array(rows))
                    })
                    .collect(),
            )
        };
        let mut m = Map::new();
        if !sums.is_empty() {
            let o: Map<String, Value> =
                sums.into_iter().map(|(c, x)| (c, json!(text(x)))).collect();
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
        account_field(p, "account", true)?;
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
        let (account, seq, hash) = self.line_owner(p, "account")?;
        let root = self
            .fetch(&keylet(b'a', &[&account]), seq)?
            .ok_or_else(|| rpc_err("actNotFound", 19, "Account not found."))?;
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
        self.each_line(&account, seq, &mut |k, node| {
            if limit == 0
                || node.get("LedgerEntryType").and_then(Value::as_str) != Some("RippleState")
            {
                return Ok(());
            }
            let l = Line::read(k, node)?;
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
            problems.push(json!(format!("{problem}{} line to {peer_id}", l.currency)));
            if transactions {
                let mut t = base(&mut sequence);
                t.insert("TransactionType".into(), json!("TrustSet"));
                t.insert(
                    "LimitAmount".into(),
                    json!({"currency": l.currency, "issuer": peer_id, "value": mine.value}),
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
}
