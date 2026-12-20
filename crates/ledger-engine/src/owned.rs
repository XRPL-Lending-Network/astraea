//! Account objects and whole state: account_objects, account_lines,
//! account_offers, ledger_data, as in Clio 2.8.
//!
//! Account objects come from walking the owner directory (Clio's `traverseOwnedNodes`):
//! directory pages via `IndexNext`; for account_objects they are preceded by the NFT
//! pages from last to first via `PreviousPageMin`. `limit` counts directory
//! entries, not response rows: account_lines can return fewer rows
//! than limit, plus a marker. The marker is "key of the last returned entry, directory
//! page number"; for NFT pages the page number is 4294967295.
//!
//! ledger_data returns objects in ascending key order after marker. Clio's
//! `out_of_order` branch (walking the cache with a ledger sequence as marker) is not replicated.
//! A page that has used half of the request's time ends early with a marker on
//! the last key it looked at, which may be a deleted one (a run of deleted order
//! book directories can take longer to walk than a request may run); such a
//! marker is accepted on the next page.

use serde_json::{Map, Value, json};

use crate::api::{
    Engine, Res, RpcError, account_id, gravatar, hash256, internal, invalid_params, keylet,
    rpc_err, strict_bool,
};
use crate::xrpl_json::{self, iou_text};

const OWNED_LIMIT_MIN: u32 = 10;
const OWNED_LIMIT_MAX: u32 = 400;
const OWNED_LIMIT_DEFAULT: u32 = 200;
const DATA_LIMIT_JSON: u32 = 256;
const DATA_LIMIT_BINARY: u32 = 2048;
/// What to do with an account object during the walk: key and object.
type Visit<'a> = dyn FnMut(&[u8; 32], &[u8]) -> Res<()> + 'a;
/// Entry keys of a directory walk, and the key and page number to continue from.
pub(crate) type DirWalk = (Vec<[u8; 32]>, Option<([u8; 32], u32)>);

/// Clio's mpt_holders limit: default and maximum.
const MPT_LIMIT_DEFAULT: u64 = 50;
const MPT_LIMIT_MAX: u64 = 100;

/// Page number in marker when marker points to an NFT page.
const NFT_HINT: u32 = u32::MAX;

/// Object kind for the `type` filter: name, RPC name, what it belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Network-wide object (Amendments, FeeSettings…); not filtered
    /// in account_objects.
    Chain,
    Owned,
    /// Account object that prevents deleting the account.
    Blocker,
}

/// Clio's `LedgerTypes` table.
const TYPES: &[(&str, &str, Kind)] = &[
    ("AccountRoot", "account", Kind::Owned),
    ("Amendments", "amendments", Kind::Chain),
    ("Check", "check", Kind::Blocker),
    ("DepositPreauth", "deposit_preauth", Kind::Owned),
    ("DirectoryNode", "directory", Kind::Chain),
    ("Escrow", "escrow", Kind::Blocker),
    ("FeeSettings", "fee", Kind::Chain),
    ("LedgerHashes", "hashes", Kind::Chain),
    ("Offer", "offer", Kind::Owned),
    ("PayChannel", "payment_channel", Kind::Blocker),
    ("SignerList", "signer_list", Kind::Owned),
    ("RippleState", "state", Kind::Blocker),
    ("Ticket", "ticket", Kind::Owned),
    ("NFTokenOffer", "nft_offer", Kind::Owned),
    ("NFTokenPage", "nft_page", Kind::Blocker),
    ("AMM", "amm", Kind::Owned),
    ("Bridge", "bridge", Kind::Blocker),
    ("XChainOwnedClaimID", "xchain_owned_claim_id", Kind::Blocker),
    (
        "XChainOwnedCreateAccountClaimID",
        "xchain_owned_create_account_claim_id",
        Kind::Blocker,
    ),
    ("DID", "did", Kind::Owned),
    ("Oracle", "oracle", Kind::Owned),
    ("Credential", "credential", Kind::Owned),
    ("Vault", "vault", Kind::Owned),
    ("LoanBroker", "loan_broker", Kind::Owned),
    ("Loan", "loan", Kind::Blocker),
    ("NegativeUNL", "nunl", Kind::Chain),
    ("MPTokenIssuance", "mpt_issuance", Kind::Blocker),
    ("MPToken", "mptoken", Kind::Blocker),
    ("PermissionedDomain", "permissioned_domain", Kind::Blocker),
    ("Delegate", "delegate", Kind::Owned),
];

/// Kind from the request string: RPC name or type name, case-insensitive.
fn kind_of(s: &str) -> Option<(&'static str, Kind)> {
    TYPES
        .iter()
        .find(|(_, rpc, _)| *rpc == s)
        .or_else(|| TYPES.iter().find(|(n, _, _)| n.eq_ignore_ascii_case(s)))
        .map(|(n, _, k)| (*n, *k))
}

/// Object type from `type`; `owned` restricts to account objects.
fn type_filter(p: &Map<String, Value>, owned: bool) -> Res<Option<&'static str>> {
    match p.get("type") {
        None => Ok(None),
        Some(Value::String(s)) => match kind_of(s) {
            Some((_, Kind::Chain)) if owned => Err(invalid_params("Invalid field 'type'.")),
            Some((n, _)) => Ok(Some(n)),
            None => Err(invalid_params("Invalid field 'type'.")),
        },
        Some(_) => Err(invalid_params("Invalid field 'type', not string.")),
    }
}

/// limit for account objects: integer ≥ 1, clamped to [10, 400].
pub(crate) fn owned_limit(p: &Map<String, Value>) -> Res<u32> {
    match p.get("limit") {
        None => Ok(OWNED_LIMIT_DEFAULT),
        Some(v) => v
            .as_u64()
            .filter(|n| *n >= 1)
            .and_then(|n| u32::try_from(n).ok())
            .map(|n| n.clamp(OWNED_LIMIT_MIN, OWNED_LIMIT_MAX))
            .ok_or_else(|| invalid_params("Invalid parameters.")),
    }
}

fn malformed_cursor() -> RpcError {
    invalid_params("Malformed cursor.")
}

fn invalid_marker() -> RpcError {
    invalid_params("Invalid marker.")
}

/// Clio words a malformed account two ways: "accountMalformed" in the older
/// handlers (account_info, account_objects) and "Account malformed." in
/// account_lines, account_mptokens and account_mptoken_issuances. The code is
/// the same; only the message changes.
fn spelled_out(e: RpcError) -> RpcError {
    if e.error == "actMalformed" {
        rpc_err("actMalformed", 35, "Account malformed.")
    } else {
        e
    }
}

/// marker for account objects: "key hex,page number".
pub(crate) fn parse_cursor(p: &Map<String, Value>) -> Res<Option<([u8; 32], u32)>> {
    let s = match p.get("marker") {
        None => return Ok(None),
        Some(Value::String(s)) => s,
        Some(_) => return Err(invalid_params("markerNotString")),
    };
    let (k, h) = s.split_once(',').ok_or_else(malformed_cursor)?;
    let h = h.split(',').next().unwrap_or_default();
    let key = hex::decode(k)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(malformed_cursor)?;
    // Clio parses the number as u64 and stores it in u32.
    let hint = h.parse::<u64>().map_err(|_| malformed_cursor())? as u32;
    Ok(Some((key, hint)))
}

fn cursor_text(key: &[u8; 32], hint: u32) -> String {
    format!("{},{hint}", hex::encode_upper(key))
}

pub(crate) fn h256(node: &Map<String, Value>, field: &str) -> [u8; 32] {
    node.get(field)
        .and_then(Value::as_str)
        .and_then(|s| hex::decode(s).ok())
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .unwrap_or([0; 32])
}

pub(crate) fn u32_field(node: &Map<String, Value>, field: &str) -> u64 {
    node.get(field).and_then(Value::as_u64).unwrap_or(0)
}

/// Borrow a directory page's keys and read its links as stored. The
/// root's IndexPrevious is the number of the last page.
fn dir_page_links<'a>(key: &[u8; 32], data: &'a [u8]) -> Res<(&'a [[u8; 32]], u64, u64)> {
    use witness_core::stobject::{types, u64_of};
    let (mut keys, mut next, mut previous) = (None, 0, 0);
    xrpl_json::checked_fields(data, |f| match (f.id.type_code, f.id.field_code) {
        (types::VECTOR256, 1) => keys = Some(f.value),
        (types::UINT64, 1) => next = u64_of(f.value).unwrap_or(0),
        (types::UINT64, 2) => previous = u64_of(f.value).unwrap_or(0),
        _ => {}
    })
    .map_err(internal)?;
    // An empty vector is valid, a missing one or partial key is not.
    let broken = || corrupt(key, "directory page without Indexes");
    let (keys, tail) = keys.ok_or_else(broken)?.as_chunks::<32>();
    if !tail.is_empty() {
        return Err(broken());
    }
    Ok((keys, next, previous))
}

/// Most directory pages read ahead at once by a long walk.
const PREFETCH_PAGES: u64 = 1 << 16;
/// Fewest directory pages worth reading ahead.
const PREFETCH_FROM: u64 = 64;

/// A broken required link or field in the state: an error with the key,
/// not a truncated "successful" response.
pub(crate) fn corrupt(key: &[u8; 32], what: &str) -> RpcError {
    internal(format!("corrupt_state: {what}: {}", hex::encode_upper(key)))
}

/// Directory page key: the root, or page number `n`.
fn dir_page_key(root: &[u8; 32], n: u64) -> [u8; 32] {
    if n == 0 {
        *root
    } else {
        keylet(b'd', &[root, &n.to_be_bytes()])
    }
}

pub(crate) fn negate(v: &str) -> String {
    match v.strip_prefix('-') {
        Some(rest) => rest.to_owned(),
        None if v == "0" => v.to_owned(),
        None => format!("-{v}"),
    }
}

/// Offer rate from BookDirectory: `amountFromQuality(getQuality)`.
fn quality_text(book: &[u8; 32]) -> String {
    let q = u64::from_be_bytes(book[24..].try_into().unwrap_or_default());
    let mut m = q & ((1 << 56) - 1);
    let mut e = (q >> 56) as i32 - 100;
    if m == 0 {
        return "0".into();
    }
    while m < 1_000_000_000_000_000 {
        m *= 10;
        e -= 1;
    }
    while m > 9_999_999_999_999_999 {
        m /= 10;
        e += 1;
    }
    iou_text(false, m, e)
}

impl Engine {
    pub(crate) fn fetch(&self, key: &[u8; 32], seq: u32) -> Res<Option<Vec<u8>>> {
        self.state.get(key, seq).map_err(internal)
    }

    /// Account, ledger and request header; if the account doesn't exist, actNotFound.
    pub(crate) fn owner_of(&self, p: &Map<String, Value>) -> Res<([u8; 20], u32, [u8; 32])> {
        self.owner_at(p, false)
    }

    /// Like `owner_of`; with `old`, ledgers before the snapshot that the
    /// attached old state answers for are accepted too (account_lines and
    /// account_objects only).
    pub(crate) fn owner_at(
        &self,
        p: &Map<String, Value>,
        old: bool,
    ) -> Res<([u8; 20], u32, [u8; 32])> {
        let a = account_id(
            p.get("account")
                .ok_or_else(|| invalid_params("Required field 'account' missing"))?,
        )?;
        let seq = if old {
            self.resolve_old_state(p)?
        } else {
            self.resolve_state(p)?
        };
        let (_, h) = self.header(seq)?;
        if self.fetch(&keylet(b'a', &[&a]), seq)?.is_none() {
            return Err(rpc_err("actNotFound", 19, "Account not found."));
        }
        Ok((a, seq, h.hash()))
    }

    /// Walks account objects: `visit` gets the key and object. Returns a
    /// continuation marker if the entries ran out before the directory did.
    pub(crate) fn owned(
        &self,
        account: &[u8; 20],
        seq: u32,
        mut limit: u32,
        cursor: Option<([u8; 32], u32)>,
        nft: bool,
        visit: &mut Visit<'_>,
    ) -> Res<Option<String>> {
        let (mut marker, mut hint) = cursor.unwrap_or(([0; 32], 0));
        let nft_marker = hint == NFT_HINT && marker != [0; 32];
        let nft_marker_zero = hint == NFT_HINT && marker == [0; 32];
        if nft && (cursor.is_none() || nft_marker) {
            let (next, count) = self.nft_pages(account, seq, marker, limit, visit)?;
            if count >= limit {
                return Ok(Some(cursor_text(&next, NFT_HINT)));
            }
            limit -= count;
            (marker, hint) = ([0; 32], 0);
        } else if nft && nft_marker_zero {
            (marker, hint) = ([0; 32], 0);
        }

        let root = keylet(b'O', &[account]);
        let (keys, next_cursor) = self.dir_walk(&root, seq, limit, marker, hint)?;
        // A gateway can own hundreds of thousands of objects. Release
        // one batch before reading the next, in directory order.
        for batch in keys.chunks(8192) {
            let objects = self.state.get_many(batch, seq).map_err(internal)?;
            for (key, data) in batch.iter().zip(objects) {
                crate::limits::check_rpc()?;
                let data =
                    data.ok_or_else(|| corrupt(key, "object from the directory is missing"))?;
                visit(key, &data)?;
            }
        }
        Ok(next_cursor.map(|(k, n)| cursor_text(&k, n)))
    }

    /// Clio's `traverseOwnedNodes` over the directory at `root`: up to `limit`
    /// entry keys after `marker` (from the root when it is zero; otherwise
    /// from page `hint`, which must hold it), and the cursor to continue
    /// from if the entries ran out before the directory did.
    pub(crate) fn dir_walk(
        &self,
        root: &[u8; 32],
        seq: u32,
        mut limit: u32,
        marker: [u8; 32],
        hint: u32,
    ) -> Res<DirWalk> {
        let root = *root;
        let mut keys = Vec::new();
        // As in Clio: without a key in marker the walk starts at the directory root, and the
        // page number from marker only carries over into the next marker.
        let mut found = marker == [0; 32];
        let mut page = if found { 0 } else { u64::from(hint) };
        let mut number = hint;
        let mut next_cursor = None;
        let mut visited = std::collections::HashSet::new();
        // Pages read ahead: a long walk from the root reads the pages the
        // root says exist in parallel instead of one after another. xrpld
        // numbers new pages after the last one, so every page has a number
        // up to the root's IndexPrevious; a page missing here is read as usual.
        let mut ahead: Vec<Option<Vec<u8>>> = Vec::new();
        loop {
            crate::limits::check_rpc()?;
            let k = dir_page_key(&root, page);
            if !visited.insert(page) {
                return Err(corrupt(&k, "owner directory pages form a cycle"));
            }
            let cached = page
                .checked_sub(1)
                .and_then(|n| usize::try_from(n).ok())
                .and_then(|i| ahead.get_mut(i))
                .and_then(Option::take);
            let data = match cached {
                Some(d) => Some(d),
                None => self.fetch(&k, seq)?,
            };
            let Some(data) = data else {
                // No root: the account has no objects. A missing page that
                // IndexNext points to means corrupt state.
                if !found {
                    return Err(invalid_marker());
                }
                if page == 0 && marker == [0; 32] {
                    break;
                }
                if marker == [0; 32] {
                    return Err(corrupt(&k, "IndexNext points to a nonexistent page"));
                }
                return Err(invalid_params("Owner directory not found."));
            };
            let (indexes, next, previous) = dir_page_links(&k, &data)?;
            if page == 0 && found && previous > 1 {
                // Pages a walk of `limit` entries needs if they are half
                // full. A short walk (a page of account_lines) reads its few
                // pages as before: reading ahead only pays off in parallel.
                let want = previous
                    .min(u64::from(limit / 16).saturating_add(2))
                    .min(PREFETCH_PAGES);
                if want >= PREFETCH_FROM {
                    let keys: Vec<_> = (1..=want).map(|n| dir_page_key(&root, n)).collect();
                    ahead = self.state.get_many(&keys, seq).map_err(internal)?;
                }
            }
            let indexes = if found {
                indexes
            } else {
                let offset = indexes
                    .iter()
                    .position(|k| k == &marker)
                    .ok_or_else(invalid_marker)?;
                found = true;
                &indexes[offset + 1..]
            };
            let take = indexes.len().min(limit as usize);
            keys.extend_from_slice(&indexes[..take]);
            limit -= take as u32;
            if limit == 0 {
                next_cursor = keys.last().map(|k| (*k, number));
                break;
            }
            if next == 0 {
                break;
            }
            page = next;
            // Clio stores the page number in u32.
            number = next as u32;
        }
        Ok((keys, next_cursor))
    }

    /// NFT pages from last to first; returns the key of the next
    /// page and how many were returned, like Clio's `traverseNFTObjects`.
    fn nft_pages(
        &self,
        account: &[u8; 20],
        seq: u32,
        next: [u8; 32],
        limit: u32,
        visit: &mut Visit<'_>,
    ) -> Res<([u8; 32], u32)> {
        let mut first = [0u8; 32];
        first[..20].copy_from_slice(account);
        let mut last = first;
        last[20..].fill(0xFF);
        if next != [0; 32] && next[..20] != first[..20] {
            return Err(invalid_marker());
        }
        let mut current = if next == [0; 32] { last } else { next };
        let Some(mut data) = self.fetch(&current, seq)? else {
            if next == [0; 32] {
                return Ok(([0; 32], 0));
            }
            return Err(invalid_marker());
        };
        let mut count = 0;
        loop {
            crate::limits::check_rpc()?;
            let node = xrpl_json::ledger_entry(&current, &data).map_err(internal)?;
            let previous = h256(&node, "PreviousPageMin");
            visit(&current, &data)?;
            count += 1;
            if count == limit || previous == [0; 32] {
                return Ok((previous, count));
            }
            match self.fetch(&previous, seq)? {
                Some(d) => {
                    current = previous;
                    data = d;
                }
                // Clio responds here as if there were no NFTs; in a complete
                // state this can't happen, so it is corruption.
                None => {
                    return Err(corrupt(
                        &previous,
                        "PreviousPageMin points to a nonexistent NFT page",
                    ));
                }
            }
        }
    }

    pub(crate) fn account_objects(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let limit = owned_limit(p)?;
        let only = type_filter(p, true)?;
        let cursor = parse_cursor(p)?;
        let blockers = strict_bool(p, "deletion_blockers_only")?;
        let (account, seq, hash) = self.owner_at(p, true)?;
        let keep = |t: &str| -> bool {
            if blockers {
                kind_of(t).is_some_and(|(_, k)| k == Kind::Blocker) && only.is_none_or(|o| o == t)
            } else {
                only.is_none_or(|o| o == t)
            }
        };
        // Since Clio 2.9 the NFT pages are walked only when the filter can
        // keep them; before, they took up part of `limit` for any type.
        let nft = only.is_none_or(|o| o == "NFTokenPage");
        let mut objects = crate::rawjson::Array::new(limit as usize);
        let marker = self.owned(&account, seq, limit, cursor, nft, &mut |k, d| {
            state_row(&mut objects, k, d, false, keep)
        })?;
        let mut m = Map::new();
        m.insert("ledger_hash".into(), json!(hex::encode_upper(hash)));
        m.insert("ledger_index".into(), json!(seq));
        m.insert("validated".into(), json!(true));
        m.insert("limit".into(), json!(limit));
        m.insert("account".into(), p["account"].clone());
        m.insert("account_objects".into(), objects.finish());
        if let Some(mk) = marker {
            m.insert("marker".into(), json!(mk));
        }
        Ok(m)
    }

    pub(crate) fn account_lines(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let limit = owned_limit(p)?;
        let cursor = parse_cursor(p)?;
        // For peer, Clio responds with a generic error message, not "accountMalformed".
        let peer = p
            .get("peer")
            .map(|v| account_id(v).map_err(spelled_out))
            .transpose()?;
        let ignore_default = strict_bool(p, "ignore_default").map_err(spelled_out)?;
        let (account, seq, hash) = self.owner_at(p, true).map_err(spelled_out)?;
        let mut lines = crate::rawjson::Array::new(limit as usize);
        let marker = self.owned(&account, seq, limit, cursor, false, &mut |k, d| {
            if xrpl_json::ledger_kind(d).map_err(internal)? == Some("RippleState")
                && let Some(row) =
                    crate::trustlines::account_line(k, d, &account, peer.as_ref(), ignore_default)?
            {
                lines.push(row);
            }
            Ok(())
        })?;
        let mut m = Map::new();
        m.insert("account".into(), p["account"].clone());
        m.insert("ledger_hash".into(), json!(hex::encode_upper(hash)));
        m.insert("ledger_index".into(), json!(seq));
        m.insert("validated".into(), json!(true));
        m.insert("limit".into(), json!(limit));
        m.insert("lines".into(), lines.finish());
        if let Some(mk) = marker {
            m.insert("marker".into(), json!(mk));
        }
        Ok(m)
    }

    pub(crate) fn account_offers(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let limit = owned_limit(p)?;
        let cursor = parse_cursor(p)?;
        let (account, seq, hash) = self.owner_of(p)?;
        let mut offers = Vec::new();
        let marker = self.owned(&account, seq, limit, cursor, false, &mut |k, d| {
            if xrpl_json::ledger_kind(d).map_err(internal)? == Some("Offer") {
                let node = xrpl_json::ledger_entry(k, d).map_err(internal)?;
                offers.push(offer(k, &node)?);
            }
            Ok(())
        })?;
        let mut m = Map::new();
        m.insert("ledger_hash".into(), json!(hex::encode_upper(hash)));
        m.insert("ledger_index".into(), json!(seq));
        m.insert("validated".into(), json!(true));
        m.insert("account".into(), json!(xrpl_json::account(&account)));
        m.insert("offers".into(), Value::Array(offers));
        if let Some(mk) = marker {
            m.insert("marker".into(), json!(mk));
        }
        Ok(m)
    }

    /// account_mptoken_issuances: the MPT issuances an account created, as in
    /// Clio 2.7: walks the owner directory like account_objects (the limit
    /// counts every entry walked), and renders each issuance with its flags
    /// spelled out.
    pub(crate) fn account_mptoken_issuances(
        &self,
        p: &Map<String, Value>,
    ) -> Res<Map<String, Value>> {
        let limit = owned_limit(p)?;
        let cursor = parse_cursor(p)?;
        let (account, seq, hash) = self.owner_at(p, true).map_err(spelled_out)?;
        let issuer = json!(xrpl_json::account(&account));
        let mut issuances = Vec::new();
        let marker = self.owned(&account, seq, limit, cursor, false, &mut |k, d| {
            if xrpl_json::ledger_kind(d).map_err(internal)? == Some("MPTokenIssuance") {
                let node = xrpl_json::ledger_entry(k, d).map_err(internal)?;
                issuances.push(mpt_issuance(&account, &node, &issuer));
            }
            Ok(())
        })?;
        Ok(owned_answer(
            p,
            hash,
            seq,
            limit,
            "mpt_issuances",
            issuances,
            marker,
        ))
    }

    /// account_mptokens: the MPT balances an account holds, as in Clio 2.7.
    pub(crate) fn account_mptokens(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let limit = owned_limit(p)?;
        let cursor = parse_cursor(p)?;
        let (account, seq, hash) = self.owner_at(p, true).map_err(spelled_out)?;
        let mut tokens = Vec::new();
        let marker = self.owned(&account, seq, limit, cursor, false, &mut |k, d| {
            if xrpl_json::ledger_kind(d).map_err(internal)? == Some("MPToken") {
                let node = xrpl_json::ledger_entry(k, d).map_err(internal)?;
                tokens.push(mptoken(k, &node));
            }
            Ok(())
        })?;
        Ok(owned_answer(
            p, hash, seq, limit, "mptokens", tokens, marker,
        ))
    }

    /// mpt_holders: holders of an MPT issuance, as in Clio 2.8: in ascending
    /// account order, limit 1…100 (default 50), marker is the last returned
    /// account (hex); a marker is present when the page is full.
    pub(crate) fn mpt_holders(&self, p: &Map<String, Value>) -> Res<Map<String, Value>> {
        let id = p
            .get("mpt_issuance_id")
            .ok_or_else(|| invalid_params("Required field 'mpt_issuance_id' missing"))?;
        let id: [u8; 24] = id
            .as_str()
            .and_then(|s| hex::decode(s).ok())
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| invalid_params("mpt_issuance_idMalformed"))?;
        let limit = match p.get("limit") {
            None => MPT_LIMIT_DEFAULT,
            Some(v) => v
                .as_u64()
                .filter(|n| *n >= 1)
                .map(|n| n.min(MPT_LIMIT_MAX))
                .ok_or_else(|| invalid_params("Invalid parameters."))?,
        };
        let after: Option<[u8; 20]> = match p.get("marker") {
            None => None,
            Some(v) => Some(
                v.as_str()
                    .and_then(|s| hex::decode(s).ok())
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| invalid_params("markerMalformed"))?,
            ),
        };
        let seq = self.resolve_state(p)?;
        if self.fetch(&keylet(b'~', &[&id]), seq)?.is_none() {
            return Err(rpc_err("objectNotFound", 92, "objectNotFound"));
        }
        let holders = self
            .state
            .mpt_holders(&id, seq, after.as_ref(), limit as usize)
            .map_err(internal)?;
        let keys: Vec<[u8; 32]> = holders.iter().map(|h| h.1).collect();
        let objects = self.state.get_many(&keys, seq).map_err(internal)?;
        let mut tokens = Vec::with_capacity(holders.len());
        for ((acc, key), data) in holders.iter().zip(objects) {
            let data =
                data.ok_or_else(|| corrupt(key, "MPToken from the holder index is missing"))?;
            let node = xrpl_json::ledger_entry(key, &data).map_err(internal)?;
            tokens.push(json!({
                "account": xrpl_json::account(acc),
                "flags": u32_field(&node, "Flags"),
                "mpt_amount": node.get("MPTAmount").cloned().unwrap_or_else(|| json!("0")),
                "mptoken_index": hex::encode_upper(key),
            }));
        }
        let mut m = Map::new();
        m.insert("mpt_issuance_id".into(), json!(hex::encode_upper(id)));
        m.insert("limit".into(), json!(limit));
        m.insert("ledger_index".into(), json!(seq));
        if tokens.len() as u64 == limit
            && let Some((last, _)) = holders.last()
        {
            m.insert("marker".into(), json!(hex::encode_upper(last)));
        }
        m.insert("mptokens".into(), Value::Array(tokens));
        m.insert("validated".into(), json!(true));
        Ok(m)
    }

    pub(crate) fn ledger_data(&self, p: &Map<String, Value>, api: u32) -> Res<Map<String, Value>> {
        let binary = match p.get("binary") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(invalid_params("Invalid parameters.")),
        };
        let limit = match p.get("limit") {
            None => None,
            Some(v) => Some(
                v.as_u64()
                    .filter(|n| *n >= 1)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| invalid_params("Invalid parameters."))?,
            ),
        };
        if strict_bool(p, "out_of_order")? {
            return Err(rpc_err(
                "notSupported",
                75,
                "Operation not supported: out_of_order.",
            ));
        }
        let marker = match p.get("marker") {
            None => None,
            Some(Value::String(_)) => Some(hash256(&p["marker"], "marker")?),
            Some(_) => return Err(invalid_params("markerNotString")),
        };
        let only = type_filter(p, false)?;
        let seq = self.resolve_state(p)?;
        let (raw, h) = self.header(seq)?;
        let mut m = Map::new();
        match &marker {
            None => {
                m.insert(
                    "ledger".into(),
                    Value::Object(self.header_json(&raw, &h, binary, api)),
                );
            }
            Some(k) => {
                // A short page may end on a deleted key: any key with versions
                // is a place to go on from.
                if self.fetch(k, seq)?.is_none() && !self.state.has_versions(k).map_err(internal)? {
                    return Err(invalid_params("markerDoesNotExist"));
                }
            }
        }
        let cap = if binary {
            DATA_LIMIT_BINARY
        } else {
            DATA_LIMIT_JSON
        };
        let take = limit.unwrap_or(cap).min(cap) as usize;
        let mut state = crate::rawjson::Array::new(take);
        let mut last = None;
        let mut count = 0;
        // The last key looked at, deleted ones included, and whether the page
        // stopped early on time.
        let mut seen = None;
        let mut short = false;
        for item in self.state.objects_scan(seq, marker.as_ref()) {
            if seen.is_some() && crate::limits::half_spent() {
                short = true;
                break;
            }
            let (k, d) = item.map_err(internal)?;
            seen = Some(k);
            let Some(d) = d else { continue };
            count += 1;
            last = Some(k);
            state_row(&mut state, &k, &d, binary, |kind| {
                only.is_none_or(|o| o == kind)
            })?;
            if count == take {
                break;
            }
        }
        m.insert("ledger_hash".into(), json!(hex::encode_upper(h.hash())));
        m.insert("ledger_index".into(), json!(seq));
        m.insert("validated".into(), json!(true));
        m.insert("state".into(), state.finish());
        // As in Clio: once limit is reached, marker points to the last one, even if nothing
        // follows.
        if count == take
            && let Some(k) = last
        {
            m.insert("marker".into(), json!(hex::encode_upper(k)));
        } else if short && let Some(k) = seen {
            m.insert("marker".into(), json!(hex::encode_upper(k)));
        }
        Ok(m)
    }
}

/// The same state objects appear in ledger_data and account_objects.
/// Check the fields before filtering, then serialize only the matches.
fn state_row(
    rows: &mut crate::rawjson::Array,
    key: &[u8; 32],
    data: &[u8],
    binary: bool,
    keep: impl FnOnce(&str) -> bool,
) -> Res<()> {
    let kind = xrpl_json::ledger_kind(data)
        .map_err(internal)?
        .unwrap_or_default();
    if !keep(kind) {
        return Ok(());
    }
    if binary {
        if let Some(buf) = rows.next_text() {
            buf.extend_from_slice(br#"{"data":"#);
            xrpl_json::write_hex(data, buf);
            buf.extend_from_slice(br#","index":"#);
            xrpl_json::write_hex(key, buf);
            buf.push(b'}');
        } else {
            rows.push(json!({"data":xrpl_json::hex_upper(data),"index":xrpl_json::hex_upper(key)}));
        }
    } else if !matches!(kind, "AccountRoot" | "MPTokenIssuance")
        && let Some(buf) = rows.next_text()
    {
        let mut obj = xrpl_json::TextObject::decode(data).map_err(internal)?;
        obj.set("index", Value::String(xrpl_json::hex_upper(key)));
        obj.write(buf).map_err(internal)?;
    } else {
        // The two special types can add urlgravatar or mpt_issuance_id.
        let mut node = xrpl_json::ledger_entry(key, data).map_err(internal)?;
        gravatar(&mut node);
        rows.push(Value::Object(node));
    }
    Ok(())
}

/// The answer of account_mptoken_issuances and account_mptokens.
fn owned_answer(
    p: &Map<String, Value>,
    hash: [u8; 32],
    seq: u32,
    limit: u32,
    field: &str,
    items: Vec<Value>,
    marker: Option<String>,
) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("account".into(), p["account"].clone());
    m.insert("ledger_hash".into(), json!(hex::encode_upper(hash)));
    m.insert("ledger_index".into(), json!(seq));
    m.insert("validated".into(), json!(true));
    m.insert("limit".into(), json!(limit));
    m.insert(field.into(), Value::Array(items));
    if let Some(mk) = marker {
        m.insert("marker".into(), json!(mk));
    }
    m
}

/// `field` of `node` under `name`, if present. UInt64 amounts already come as
/// base-10 strings from the decoder, as `STUInt64::getJson` renders them.
fn copy(out: &mut Map<String, Value>, node: &Map<String, Value>, field: &str, name: &str) {
    if let Some(v) = node.get(field) {
        out.insert(name.into(), v.clone());
    }
}

/// `name: true` for every bit of `mask` set in `bits`, as Clio does.
fn flags(out: &mut Map<String, Value>, bits: u64, table: &[(u64, &str)]) {
    for (mask, name) in table {
        if bits & mask != 0 {
            out.insert((*name).into(), json!(true));
        }
    }
}

const MPT_ISSUANCE_FLAGS: [(u64, &str); 8] = [
    (0x01, "mpt_locked"),
    (0x02, "mpt_can_lock"),
    (0x04, "mpt_require_auth"),
    (0x08, "mpt_can_escrow"),
    (0x10, "mpt_can_trade"),
    (0x20, "mpt_can_transfer"),
    (0x40, "mpt_can_clawback"),
    (0x80, "mpt_can_hold_confidential_balance"),
];

/// `ImmutableFlags` (DynamicMPT): settings the issuer may no longer change.
const MPT_IMMUTABLE_FLAGS: [(u64, &str); 9] = [
    (0x02, "mpt_immutable_can_lock"),
    (0x04, "mpt_immutable_require_auth"),
    (0x08, "mpt_immutable_can_escrow"),
    (0x10, "mpt_immutable_can_trade"),
    (0x20, "mpt_immutable_can_transfer"),
    (0x40, "mpt_immutable_can_clawback"),
    (0x80, "mpt_immutable_can_hold_confidential_balance"),
    (0x0001_0000, "mpt_immutable_metadata"),
    (0x0002_0000, "mpt_immutable_transfer_fee"),
];

fn mpt_issuance(account: &[u8; 20], node: &Map<String, Value>, issuer: &Value) -> Value {
    let mut out = Map::new();
    // The MPTID: the issuance's Sequence, then the issuer's account ID.
    let seq = node
        .get("Sequence")
        .and_then(Value::as_u64)
        .and_then(|s| u32::try_from(s).ok())
        .unwrap_or(0);
    let mut id = seq.to_be_bytes().to_vec();
    id.extend_from_slice(account);
    out.insert("mpt_issuance_id".into(), json!(hex::encode_upper(id)));
    out.insert("issuer".into(), issuer.clone());
    copy(&mut out, node, "Sequence", "sequence");
    copy(&mut out, node, "TransferFee", "transfer_fee");
    copy(&mut out, node, "AssetScale", "asset_scale");
    copy(&mut out, node, "MaximumAmount", "maximum_amount");
    copy(&mut out, node, "OutstandingAmount", "outstanding_amount");
    copy(&mut out, node, "LockedAmount", "locked_amount");
    copy(&mut out, node, "MPTokenMetadata", "mptoken_metadata");
    copy(&mut out, node, "DomainID", "domain_id");
    flags(
        &mut out,
        node.get("Flags").and_then(Value::as_u64).unwrap_or(0),
        &MPT_ISSUANCE_FLAGS,
    );
    if let Some(bits) = node.get("ImmutableFlags").and_then(Value::as_u64) {
        flags(&mut out, bits, &MPT_IMMUTABLE_FLAGS);
    }
    copy(
        &mut out,
        node,
        "ConfidentialOutstandingAmount",
        "confidential_outstanding_amount",
    );
    copy(
        &mut out,
        node,
        "IssuerEncryptionKey",
        "issuer_encryption_key",
    );
    copy(
        &mut out,
        node,
        "AuditorEncryptionKey",
        "auditor_encryption_key",
    );
    Value::Object(out)
}

fn mptoken(key: &[u8; 32], node: &Map<String, Value>) -> Value {
    let mut out = Map::new();
    out.insert("mpt_id".into(), json!(hex::encode_upper(key)));
    copy(&mut out, node, "Account", "account");
    copy(&mut out, node, "MPTokenIssuanceID", "mpt_issuance_id");
    // MPTAmount is a default field: absent in the object means zero.
    out.insert(
        "mpt_amount".into(),
        node.get("MPTAmount").cloned().unwrap_or_else(|| json!("0")),
    );
    copy(&mut out, node, "LockedAmount", "locked_amount");
    flags(
        &mut out,
        node.get("Flags").and_then(Value::as_u64).unwrap_or(0),
        &[(0x01, "mpt_locked"), (0x02, "mpt_authorized")],
    );
    for (field, name) in [
        ("ConfidentialBalanceInbox", "confidential_balance_inbox"),
        (
            "ConfidentialBalanceSpending",
            "confidential_balance_spending",
        ),
        ("ConfidentialBalanceVersion", "confidential_balance_version"),
        ("IssuerEncryptedBalance", "issuer_encrypted_balance"),
        ("AuditorEncryptedBalance", "auditor_encrypted_balance"),
        ("HolderEncryptionKey", "holder_encryption_key"),
    ] {
        copy(&mut out, node, field, name);
    }
    Value::Object(out)
}

/// An offer in account_offers, as in Clio.
fn offer(key: &[u8; 32], node: &Map<String, Value>) -> Res<Value> {
    for f in ["TakerPays", "TakerGets", "BookDirectory"] {
        if !node.contains_key(f) {
            return Err(corrupt(key, &format!("offer without {f}")));
        }
    }
    let mut o = Map::new();
    o.insert("seq".into(), json!(u32_field(node, "Sequence")));
    o.insert("flags".into(), json!(u32_field(node, "Flags")));
    o.insert(
        "quality".into(),
        json!(quality_text(&h256(node, "BookDirectory"))),
    );
    if let Some(e) = node.get("Expiration") {
        o.insert("expiration".into(), e.clone());
    }
    for (out, field) in [("taker_pays", "TakerPays"), ("taker_gets", "TakerGets")] {
        o.insert(out.into(), node[field].clone());
    }
    Ok(Value::Object(o))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The message public Clio 2.8 gave for `"account": "rBadAddress"`.
    #[test]
    fn malformed_account_is_spelled_out_like_clio() {
        let e = spelled_out(account_id(&json!("rBadAddress")).unwrap_err());
        assert_eq!(
            (e.error, e.code, e.message.as_str()),
            ("actMalformed", 35, "Account malformed.")
        );
        let other = spelled_out(invalid_params("Invalid marker."));
        assert_eq!(other.message, "Invalid marker.");
    }

    #[test]
    fn directory_links_are_binary_and_require_complete_keys() {
        let k = [7; 32];
        let mut page = vec![0x31];
        page.extend(0x101u64.to_be_bytes());
        page.push(0x32);
        page.extend(0x2345u64.to_be_bytes());
        assert!(
            dir_page_links(&k, &page)
                .unwrap_err()
                .message
                .starts_with("corrupt_state")
        );
        page.extend([0x01, 0x13, 0]);
        assert_eq!(dir_page_links(&k, &page).unwrap(), (&[][..], 0x101, 0x2345));
        let len = page.len() - 1;
        page[len] = 32;
        page.extend(k);
        let (keys, next, previous) = dir_page_links(&k, &page).unwrap();
        assert_eq!(keys, &[k]);
        assert_eq!((next, previous), (0x101, 0x2345));
        assert_eq!(keys.as_ptr().cast::<u8>(), page[len + 1..].as_ptr());
        page[len] = 31;
        page.pop();
        assert!(dir_page_links(&k, &page).is_err());
    }

    #[test]
    fn an_offer_requires_taker_pays() {
        let k = [7u8; 32];
        assert!(
            offer(&k, &Map::new())
                .unwrap_err()
                .message
                .contains("TakerPays")
        );
    }

    #[test]
    fn cursor_round_trip_and_errors() {
        let mut p = Map::new();
        let k = [0xAB; 32];
        p.insert("marker".into(), json!(cursor_text(&k, 7)));
        assert_eq!(parse_cursor(&p).unwrap(), Some((k, 7)));
        p.insert("marker".into(), json!("AB,1"));
        assert_eq!(parse_cursor(&p).unwrap_err().message, "Malformed cursor.");
        p.insert("marker".into(), json!(1));
        assert_eq!(parse_cursor(&p).unwrap_err().message, "markerNotString");
    }

    #[test]
    fn negation_and_quality() {
        assert_eq!(negate("0"), "0");
        assert_eq!(negate("-1.5"), "1.5");
        assert_eq!(negate("2e-30"), "-2e-30");
        // Rate 1: mantissa 10^15, exponent −15 → exponent byte 85.
        let mut book = [0u8; 32];
        book[24..].copy_from_slice(&((85u64 << 56) | 1_000_000_000_000_000).to_be_bytes());
        assert_eq!(quality_text(&book), "1");
    }

    #[test]
    fn type_names_like_clio() {
        assert_eq!(kind_of("state").map(|t| t.0), Some("RippleState"));
        assert_eq!(kind_of("ripplestate").map(|t| t.0), Some("RippleState"));
        assert!(kind_of("nope").is_none());
        let mut p = Map::new();
        p.insert("type".into(), json!("fee"));
        assert!(type_filter(&p, true).is_err());
        assert_eq!(type_filter(&p, false).unwrap(), Some("FeeSettings"));
    }
}
