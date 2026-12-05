//! get_aggregate_price, as in Clio 2.8: the prices that price oracles give
//! for a pair, their mean, deviation and median, computed with xrpld's
//! `STAmount` and `Number` arithmetic (`crate::number`).

use serde_json::{Map, Value, json};

use crate::api::{Engine, Res, decode_account, internal, invalid_params, keylet, rpc_err};
use crate::number::{Amt, Kind, Num, Number};
use crate::owned::u32_field;
use crate::xrpl_json;

/// At most this many oracles in one request.
const ORACLES_MAX: usize = 200;
/// How many earlier versions of an oracle Clio looks through.
const HISTORY_MAX: u32 = 3;

fn oracle_malformed() -> crate::api::RpcError {
    rpc_err("oracleMalformed", 94, "Oracle request is malformed.")
}

fn number_err(e: &'static str) -> crate::api::RpcError {
    internal(e.into())
}

/// A currency as `currencyValidator` takes it: a non-empty string that
/// `toCurrency` reads.
fn currency_ok(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        !s.is_empty()
            && (s == "XRP" || (s.len() == 3 && s.chars().all(|c| {
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789<>(){}[]|?!@#$%^&*"
                    .contains(c)
            })) || (s.len() == 40 && hex::decode(s).is_ok()))
    })
}

/// A u64 field of a ledger object: xrpld writes UInt64 as hex text.
fn u64_field(o: &Map<String, Value>, name: &str) -> Option<u64> {
    match o.get(name)? {
        Value::String(s) => u64::from_str_radix(s, 16).ok(),
        Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

/// The oracles of the request: (account, document ID), checked as Clio's
/// `kOraclesValidator` checks them.
fn oracles(p: &Map<String, Value>) -> Res<Vec<([u8; 20], u32)>> {
    let list = match p.get("oracles") {
        None => return Err(invalid_params("Required field 'oracles' missing")),
        Some(Value::Array(a)) if !a.is_empty() && a.len() <= ORACLES_MAX => a,
        Some(_) => return Err(oracle_malformed()),
    };
    let mut out = Vec::new();
    for o in list {
        let o = o.as_object().ok_or_else(oracle_malformed)?;
        let (Some(id), Some(account)) = (o.get("oracle_document_id"), o.get("account")) else {
            return Err(oracle_malformed());
        };
        let id: u32 = match id {
            Value::Number(n) => n
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| invalid_params("Invalid parameters."))?,
            // `ToNumber`: `std::stoi` of the text, which reads a leading
            // integer and may not overflow an int.
            Value::String(s) => {
                if s.contains('.') {
                    return Err(invalid_params("Invalid parameters."));
                }
                let t = s.trim_start();
                let digits = t
                    .char_indices()
                    .take_while(|(i, c)| {
                        c.is_ascii_digit() || (*i == 0 && (*c == '-' || *c == '+'))
                    })
                    .count();
                let n: i32 = t[..digits]
                    .parse()
                    .map_err(|_| invalid_params("Invalid parameters."))?;
                n as u32
            }
            _ => return Err(invalid_params("Invalid parameters.")),
        };
        let account = account
            .as_str()
            .and_then(decode_account)
            .filter(|a| *a != [0; 20])
            .ok_or_else(|| invalid_params("Invalid parameters."))?;
        out.push((account, id));
    }
    Ok(out)
}

/// Mean, standard deviation and size of prices sorted by value: Clio's
/// `getStats`.
fn stats(prices: &[Amt]) -> Num<(Amt, Number, usize)> {
    let size = prices.len();
    let mut sum = Amt::zero(Kind::Iou);
    for p in prices {
        sum = sum.add(*p)?;
    }
    let avg = sum.divide(Amt::new(Kind::Iou, false, size as u128, 0)?, Kind::Iou)?;
    let mut sd = crate::number::ZERO;
    if size > 1 {
        for p in prices {
            let d = p.sub(avg)?.number()?;
            sd = sd.add(d.mul(d)?)?;
        }
        sd = sd.div(Number::int(size as i64 - 1))?.sqrt()?;
    }
    Ok((avg, sd, size))
}

fn stats_json(s: &(Amt, Number, usize)) -> Value {
    json!({
        "mean": s.0.text(),
        "standard_deviation": s.1.text(),
        "size": s.2,
    })
}

impl Engine {
    /// The meta of a transaction, wherever it is, as JSON.
    fn meta_of(&self, id: &[u8; 32]) -> Res<Option<Map<String, Value>>> {
        let at = match self.state.tx_location(id).map_err(internal)? {
            Some(at) => Some(at),
            None => self.cold_tx(id)?,
        };
        let Some((seq, pos)) = at else {
            return Ok(None);
        };
        let l = self.ledger(seq)?;
        let Some((_, meta)) = l.transactions.get(pos as usize) else {
            return Ok(None);
        };
        match xrpl_json::object(xrpl_json::definitions(), meta).map_err(internal)? {
            Value::Object(m) => Ok(Some(m)),
            _ => Ok(None),
        }
    }

    /// `tracebackOracleObject`: the oracle as it is, then as earlier
    /// transactions left it, until `found` takes one.
    fn traceback_oracle(
        &self,
        oracle: &Map<String, Value>,
        found: &mut dyn FnMut(&Map<String, Value>) -> Res<bool>,
    ) -> Res<()> {
        let mut object = oracle.clone();
        // The node that carries PreviousTxnID: the object, then a meta node.
        let mut current = oracle.clone();
        let mut is_new = false;
        let mut history = 0;
        loop {
            if found(&object)? || is_new {
                return Ok(());
            }
            history += 1;
            if history > HISTORY_MAX {
                return Ok(());
            }
            let Some(prev) = current
                .get("PreviousTxnID")
                .map(|v| crate::api::hash256(v, "PreviousTxnID"))
                .transpose()?
            else {
                return Ok(());
            };
            let Some(meta) = self.meta_of(&prev)? else {
                return Ok(());
            };
            let node = meta
                .get("AffectedNodes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|n| n.as_object()?.values().next()?.as_object())
                .find(|n| n.get("LedgerEntryType").and_then(Value::as_str) == Some("Oracle"));
            let Some(node) = node else {
                return Ok(());
            };
            current = node.clone();
            is_new = node.contains_key("NewFields");
            if is_new && history == 1 {
                return Ok(());
            }
            let fields = if is_new { "NewFields" } else { "FinalFields" };
            object = node
                .get(fields)
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
        }
    }

    /// get_aggregate_price: statistics of the prices the oracles give.
    pub(crate) fn get_aggregate_price(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let mut assets = Vec::new();
        for name in ["base_asset", "quote_asset"] {
            let v = p
                .get(name)
                .ok_or_else(|| invalid_params(&format!("Required field '{name}' missing")))?;
            if !currency_ok(v) {
                return Err(invalid_params("Invalid parameters."));
            }
            assets.push(v.as_str().unwrap_or_default().to_owned());
        }
        let oracles = oracles(p)?;
        let time_threshold = match p.get("time_threshold") {
            None => None,
            Some(v) => Some(
                v.as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| invalid_params("Invalid parameters."))?,
            ),
        };
        let trim = match p.get("trim") {
            None => None,
            Some(v) => Some(
                v.as_u64()
                    .filter(|n| (1..=25).contains(n))
                    .ok_or_else(|| invalid_params("Invalid parameters."))?,
            ),
        };
        let seq = self.resolve_old_state(p)?;
        let (_, h) = self.header(seq)?;

        // (time, price) of every oracle that gives one.
        let mut prices: Vec<(u32, Amt)> = Vec::new();
        for (account, id) in oracles {
            let key = keylet(b'R', &[&account, &id.to_be_bytes()]);
            let Some(data) = self.fetch(&key, seq)? else {
                continue;
            };
            let oracle = xrpl_json::ledger_entry(&key, &data).map_err(internal)?;
            self.traceback_oracle(&oracle, &mut |node| {
                let series = node
                    .get("PriceDataSeries")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|e| e.get("PriceData")?.as_object());
                for d in series {
                    let text = |f: &str| d.get(f).and_then(Value::as_str);
                    if text("BaseAsset") == Some(assets[0].as_str())
                        && text("QuoteAsset") == Some(assets[1].as_str())
                        && let Some(price) = u64_field(d, "AssetPrice")
                    {
                        let scale = d.get("Scale").and_then(Value::as_u64).unwrap_or(0) as i32;
                        let amount = Amt::new(Kind::Iou, false, u128::from(price), -scale)
                            .map_err(number_err)?;
                        prices.push((u32_field(node, "LastUpdateTime") as u32, amount));
                        return Ok(true);
                    }
                }
                Ok(false)
            })?;
        }
        if prices.is_empty() {
            return Err(rpc_err(
                "objectNotFound",
                92,
                "The requested object was not found.",
            ));
        }
        let latest = prices.iter().map(|x| x.0).max().unwrap_or(0);
        if let Some(threshold) = time_threshold {
            let oldest = prices.iter().map(|x| x.0).min().unwrap_or(0);
            let bound = if latest > threshold {
                latest - threshold
            } else {
                oldest
            };
            if bound > oldest {
                prices.retain(|x| x.0 >= bound);
            }
        }
        // By value, as the bimap's right view orders them.
        let mut values: Vec<Amt> = prices.iter().map(|x| x.1).collect();
        values.sort_by(|a, b| {
            if a.less(b) {
                std::cmp::Ordering::Less
            } else if b.less(a) {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        });
        let entire = stats(&values).map_err(number_err)?;
        let trimmed = match trim {
            Some(t) => {
                let cut = values.len() * t as usize / 100;
                Some(stats(&values[cut..values.len() - cut]).map_err(number_err)?)
            }
            None => None,
        };
        let size = values.len();
        let median = if size.is_multiple_of(2) {
            let two = Amt::new(Kind::Iou, false, 2, 0).map_err(number_err)?;
            values[size / 2 - 1]
                .add(values[size / 2])
                .and_then(|s| s.divide(two, Kind::Iou))
                .map_err(number_err)?
        } else {
            values[size / 2]
        };
        let mut m = Map::new();
        m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
        m.insert("ledger_index".into(), json!(seq));
        m.insert("validated".into(), json!(true));
        m.insert("time".into(), json!(latest));
        m.insert("entire_set".into(), stats_json(&entire));
        m.insert("median".into(), json!(median.text()));
        if let Some(t) = &trimmed {
            m.insert("trimmed_set".into(), stats_json(t));
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amt(s: &str) -> Amt {
        Amt::parse_iou(s).unwrap()
    }

    #[test]
    fn statistics_follow_stamount_arithmetic() {
        let s = stats(&[amt("74.4"), amt("74.45"), amt("74.6")]).unwrap();
        assert_eq!(s.0.text(), "74.48333333333334");
        assert_eq!(s.2, 3);
        let one = stats(&[amt("1")]).unwrap();
        assert_eq!((one.0.text(), one.1.text()), ("1".into(), "0".into()));
    }

    #[test]
    fn document_ids_read_like_stoi() {
        let p = |id: Value| {
            let req = json!({"oracles": [{"account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "oracle_document_id": id}]});
            oracles(req.as_object().unwrap()).map(|o| o[0].1)
        };
        assert_eq!(p(json!(7)).unwrap(), 7);
        assert_eq!(p(json!("12abc")).unwrap(), 12);
        assert!(p(json!("1.5")).is_err());
        assert!(p(json!("x")).is_err());
        assert!(p(json!(-1)).is_err());
    }
}
