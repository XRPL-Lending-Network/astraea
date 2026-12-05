//! account_channels and deposit_authorized, as in Clio 2.8.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};
use witness_core::keys::{encode_base58, key_type};
use witness_core::sha512_half;

use crate::api::{Engine, Res, account_field, internal, invalid_params, keylet, rpc_err};
use crate::owned::{corrupt, owned_limit, parse_cursor, u32_field};
use crate::xrpl_json;

/// Base58 version byte of an account public key (`TokenType::AccountPublic`).
const ACCOUNT_PUBLIC: u8 = 35;
const LSF_DEPOSIT_AUTH: u64 = 0x0100_0000;
const LSF_ACCEPTED: u64 = 0x0001_0000;
/// `maxCredentialsArraySize`.
const MAX_CREDENTIALS: usize = 8;

fn bad_credentials(message: &str) -> crate::api::RpcError {
    rpc_err("badCredentials", 95, message)
}

/// A payment channel in account_channels: Clio's `addChannel`.
fn channel(key: &[u8; 32], node: &Map<String, Value>) -> Res<Value> {
    let mut c = Map::new();
    c.insert("channel_id".into(), json!(hex::encode_upper(key)));
    for (field, name) in [
        ("Account", "account"),
        ("Destination", "destination_account"),
        ("Amount", "amount"),
        ("Balance", "balance"),
    ] {
        let v = node
            .get(field)
            .ok_or_else(|| corrupt(key, &format!("payment channel without {field}")))?;
        c.insert(name.into(), v.clone());
    }
    c.insert("settle_delay".into(), json!(u32_field(node, "SettleDelay")));
    let pk = node
        .get("PublicKey")
        .and_then(Value::as_str)
        .and_then(|s| hex::decode(s).ok())
        .unwrap_or_default();
    if key_type(&pk).is_some() {
        c.insert(
            "public_key".into(),
            json!(encode_base58(ACCOUNT_PUBLIC, &pk)),
        );
        c.insert("public_key_hex".into(), json!(hex::encode_upper(&pk)));
    }
    for (field, name) in [
        ("Expiration", "expiration"),
        ("CancelAfter", "cancel_after"),
        ("SourceTag", "source_tag"),
        ("DestinationTag", "destination_tag"),
    ] {
        if let Some(v) = node.get(field) {
            c.insert(name.into(), v.clone());
        }
    }
    Ok(Value::Object(c))
}

/// The key of the DepositPreauth object that lets the holder of these
/// credentials (issuer, type) pay `owner`: `keylet::depositPreauth` over the
/// sorted set.
fn preauth_by_credentials(owner: &[u8; 20], creds: &BTreeSet<([u8; 20], Vec<u8>)>) -> [u8; 32] {
    let hashes: Vec<[u8; 32]> = creds
        .iter()
        .map(|(issuer, kind)| {
            let mut b = issuer.to_vec();
            b.extend_from_slice(kind);
            sha512_half(&b)
        })
        .collect();
    let mut parts: Vec<&[u8]> = vec![owner];
    parts.extend(hashes.iter().map(|h| &h[..]));
    keylet(b'P', &parts)
}

impl Engine {
    /// account_channels: payment channels the account opened, optionally
    /// only those to `destination_account`.
    pub(crate) fn account_channels(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let account = account_field(p, "account", true)?.unwrap_or_default();
        let destination = match p.get("destination_account") {
            Some(v) if !v.is_string() => return Err(invalid_params("Invalid parameters.")),
            _ => account_field(p, "destination_account", false)?,
        };
        let limit = owned_limit(p)?;
        let cursor = parse_cursor(p)?;
        let seq = self.resolve_old_state(p)?;
        let (_, h) = self.header(seq)?;
        if self.fetch(&keylet(b'a', &[&account]), seq)?.is_none() {
            return Err(rpc_err("actNotFound", 19, "Account not found."));
        }
        let me = xrpl_json::account(&account);
        let to = destination.map(|d| xrpl_json::account(&d));
        let mut channels = Vec::new();
        let marker = self.owned(&account, seq, limit, cursor, false, &mut |k, d| {
            let node = xrpl_json::ledger_entry(k, d).map_err(internal)?;
            let field = |f: &str| node.get(f).and_then(Value::as_str);
            if field("LedgerEntryType") == Some("PayChannel")
                && field("Account") == Some(me.as_str())
                && to
                    .as_deref()
                    .is_none_or(|t| field("Destination") == Some(t))
            {
                channels.push(channel(k, &node)?);
            }
            Ok(())
        })?;
        let mut m = Map::new();
        m.insert("account".into(), json!(me));
        m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
        m.insert("ledger_index".into(), json!(seq));
        m.insert("validated".into(), json!(true));
        m.insert("limit".into(), json!(limit));
        m.insert("channels".into(), Value::Array(channels));
        if let Some(mk) = marker {
            m.insert("marker".into(), json!(mk));
        }
        Ok(m)
    }

    /// deposit_authorized: whether `source_account` may pay
    /// `destination_account`, on its own or with the credentials given.
    pub(crate) fn deposit_authorized(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let src = account_field(p, "source_account", true)?.unwrap_or_default();
        let dst = account_field(p, "destination_account", true)?.unwrap_or_default();
        let credentials: Option<Vec<[u8; 32]>> = match p.get("credentials") {
            None => None,
            Some(Value::Array(a)) => Some(
                a.iter()
                    .map(|v| {
                        v.as_str()
                            .and_then(|s| hex::decode(s).ok())
                            .and_then(|b| <[u8; 32]>::try_from(b).ok())
                            .ok_or_else(|| invalid_params("Item is not a valid uint256 type."))
                    })
                    .collect::<Res<_>>()?,
            ),
            Some(_) => return Err(invalid_params("Invalid parameters.")),
        };
        let seq = self.resolve_old_state(p)?;
        let (_, h) = self.header(seq)?;
        if self.fetch(&keylet(b'a', &[&src]), seq)?.is_none() {
            return Err(rpc_err("srcActNotFound", 67, "source_accountNotFound"));
        }
        let dst_key = keylet(b'a', &[&dst]);
        let dst_root = self
            .fetch(&dst_key, seq)?
            .ok_or_else(|| rpc_err("dstActNotFound", 50, "destination_accountNotFound"))?;
        let dst_root = xrpl_json::ledger_entry(&dst_key, &dst_root).map_err(internal)?;
        let needs_auth = u32_field(&dst_root, "Flags") & LSF_DEPOSIT_AUTH != 0 && src != dst;

        let mut held = BTreeSet::new();
        if let Some(ids) = &credentials {
            if ids.is_empty() {
                return Err(invalid_params("credential array has no elements."));
            }
            if ids.len() > MAX_CREDENTIALS {
                return Err(invalid_params("credential array too long."));
            }
            // The parent ledger's close time decides expiry, as in Clio.
            let now = h.parent_close_time;
            let mut seen = BTreeSet::new();
            for id in ids {
                if !seen.insert(*id) {
                    return Err(bad_credentials("duplicates in credentials."));
                }
                let data = self
                    .fetch(id, seq)?
                    .ok_or_else(|| bad_credentials("credentials don't exist."))?;
                let c = xrpl_json::ledger_entry(id, &data).map_err(internal)?;
                if c.get("LedgerEntryType").and_then(Value::as_str) != Some("Credential")
                    || u32_field(&c, "Flags") & LSF_ACCEPTED == 0
                {
                    return Err(bad_credentials("credentials aren't accepted"));
                }
                if c.get("Expiration")
                    .and_then(Value::as_u64)
                    .is_some_and(|exp| u64::from(now) > exp)
                {
                    return Err(bad_credentials("credentials are expired"));
                }
                let who = |f: &str| {
                    c.get(f)
                        .and_then(Value::as_str)
                        .and_then(crate::api::decode_account)
                };
                if who("Subject") != Some(src) {
                    return Err(bad_credentials(
                        "credentials don't belong to the root account",
                    ));
                }
                let kind = c
                    .get("CredentialType")
                    .and_then(Value::as_str)
                    .and_then(|s| hex::decode(s).ok())
                    .unwrap_or_default();
                held.insert((who("Issuer").unwrap_or_default(), kind));
            }
        }
        let authorized = if needs_auth {
            let key = if credentials.is_some() {
                preauth_by_credentials(&dst, &held)
            } else {
                keylet(b'p', &[&dst, &src])
            };
            self.fetch(&key, seq)?.is_some()
        } else {
            true
        };
        let mut m = Map::new();
        m.insert("deposit_authorized".into(), json!(authorized));
        m.insert("source_account".into(), json!(xrpl_json::account(&src)));
        m.insert(
            "destination_account".into(),
            json!(xrpl_json::account(&dst)),
        );
        m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
        m.insert("ledger_index".into(), json!(seq));
        m.insert("validated".into(), json!(true));
        if let Some(ids) = credentials {
            let ids: Vec<String> = ids.iter().map(hex::encode_upper).collect();
            m.insert("credentials".into(), json!(ids));
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channels_carry_the_key_in_both_forms() {
        let node = json!({
            "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "Destination": "rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn",
            "Amount": "1000",
            "Balance": "0",
            "SettleDelay": 60,
            "PublicKey": "023693F15967AE357D0327974AD46FE3C127113B1110D6044FD41E723689F81CC6",
            "SourceTag": 7,
        });
        let c = channel(&[0xAB; 32], node.as_object().unwrap()).unwrap();
        assert_eq!(
            c["public_key"],
            "aB44YfzW24VDEJQ2UuLPV2PvqcPCSoLnL7y5M1EzhdW4LnK5xMS3"
        );
        assert_eq!(c["settle_delay"], 60);
        assert_eq!(c["source_tag"], 7);
        assert!(c.get("expiration").is_none());
        let mut bad = node.as_object().unwrap().clone();
        bad.insert("PublicKey".into(), json!("00"));
        let c = channel(&[0xAB; 32], &bad).unwrap();
        assert!(c.get("public_key").is_none() && c.get("public_key_hex").is_none());
    }
}
