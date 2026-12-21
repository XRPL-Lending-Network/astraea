//! Cold history indexes for the API: transaction by hash (XTXH),
//! account history (XACC v2) and ledger hash → sequence, over a contiguous
//! range of cold segments (a partition). There can be several partitions;
//! queries walk them in order.
//!
//! Files of the partition whose first ledger is F: `coldidx-F.xtxh`, `coldidx-F.xacc`,
//! `coldidx-F.lgr` (`XWLH\0\1`, u32 count, then the header hash and sequence
//! in ascending hash order) and the manifest `coldidx-F.json`, written last via
//! a temporary file and rename. The files are written and checked under `.new`
//! names; a partition being replaced loses its manifest first, so a build that
//! stops half way leaves no partition, not a broken one. They are read from disk (`txindex::TxHashFile`,
//! `AccountFile`). Memory holds only the per-ledger start offsets, a sparse
//! account directory and a sparse table of ledger hashes (every `LGR_SPARSE`-th);
//! for the full history that is tens of megabytes rather than gigabytes.
//!
//! Building is a single pass over the cold ledgers: the header chain is
//! checked, account lists are verified against the in-memory index before
//! writing, and every stored fingerprint, ordinal and ledger boundary is
//! checked through the file after writing.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{Value, json};
use witness_core::sha512_half;

use crate::cold::{Cold, Stamp, sync_write};
use crate::index::{AccountId, entry};
use crate::state::TxPosition;
use crate::txindex::{
    AccountFile, AccountIndex, AccountWindows, Posting, ReadWindow, TxHashFile, pack_accounts,
    pack_tops, top64,
};

type Res<T> = Result<T, String>;

const LGR_MAGIC: &[u8; 6] = b"XWLH\x00\x01";
/// Every how-many-th ledger hash is kept in memory; one pread covers the gap.
const LGR_SPARSE: usize = 256;

fn io(e: std::io::Error) -> String {
    e.to_string()
}

fn corrupt(what: impl std::fmt::Display) -> String {
    format!("corrupt_history: cold history index: {what}")
}

fn names(dir: &Path, first: u32) -> [PathBuf; 4] {
    ["xtxh", "xacc", "lgr", "json"].map(|e| dir.join(format!("coldidx-{first:010}.{e}")))
}

/// Most accounts of a short partition have a single posting. Keep
/// the first one inline until there is enough history to need a list.
enum Positions {
    One(Posting),
    Many(Vec<Posting>),
}

impl Positions {
    fn push(&mut self, p: Posting) {
        match self {
            Self::One(first) => *self = Self::Many(vec![*first, p]),
            Self::Many(v) => v.push(p),
        }
    }
    fn as_slice(&self) -> &[Posting] {
        match self {
            Self::One(p) => std::slice::from_ref(p),
            Self::Many(ps) => ps,
        }
    }
}

/// Builds an index partition for cold ledgers `first..=last` and publishes
/// it with a manifest. Returns the manifest.
pub fn build(dir: &Path, cold: &Cold, first: u32, last: u32) -> Res<Value> {
    if first > last {
        return Err("empty range".into());
    }
    let mut counts = Vec::with_capacity((last - first + 1) as usize);
    let mut tops: Vec<(u64, u32)> = Vec::new();
    let mut postings: BTreeMap<AccountId, Positions> = BTreeMap::new();
    let mut hashes: Vec<([u8; 32], u32)> = Vec::with_capacity(counts.capacity());
    let mut parent: Option<[u8; 32]> = None;
    let mut ord = 0u32;
    cold.scan_transactions(first, last, |seq, row, ids| {
        let h = witness_core::ledger::LedgerHeader::parse(&row.header).map_err(corrupt)?;
        if h.sequence != seq || parent.is_some_and(|p| p != h.parent_hash) {
            return Err(format!("ledger {seq}: header chain is broken"));
        }
        let hash = h.hash();
        parent = Some(hash);
        hashes.push((hash, seq));
        counts.push(ids.len() as u32);
        for (pos, (id, (tx, meta))) in ids.into_iter().zip(row.txs).enumerate() {
            let e = entry(pos as u32, id, &tx, &meta);
            tops.push((top64(&e.id), ord));
            ord = ord
                .checked_add(1)
                .ok_or("more than 2^32 transactions in the partition")?;
            for a in e.accounts {
                let p = (seq, e.index);
                postings
                    .entry(a)
                    .and_modify(|list| list.push(p))
                    .or_insert(Positions::One(p));
            }
        }
        Ok(())
    })?;
    for list in postings.values_mut() {
        if let Positions::Many(v) = list {
            v.sort_unstable();
            v.dedup();
        }
    }
    let txs = tops.len();
    let xtxh = pack_tops(first, &counts, &mut tops);
    let accounts = postings.len();
    hashes.sort_unstable();
    let mut lgr = LGR_MAGIC.to_vec();
    lgr.extend((hashes.len() as u32).to_le_bytes());
    for (h, s) in &hashes {
        lgr.extend(h);
        lgr.extend(s.to_le_bytes());
    }
    let [pt, pa, pl, pm] = names(dir, first);
    // Written and checked under `.new` names: a partition already published
    // under this first ledger stays intact until the new one has passed.
    let staged = ["xtxh", "xacc", "lgr"].map(|e| dir.join(format!("coldidx-{first:010}.{e}.new")));
    let stage = || -> Res<Vec<u8>> {
        sync_write(&staged[0], &xtxh)?;
        // Check every candidate against the original (prefix, ordinal)
        // pairs and counts, using the same file reader as a lookup.
        TxHashFile::open(&staged[0])?.verify(first, &counts, &tops)?;
        drop(tops);
        let source = || postings.iter().map(|(a, v)| (a, v.as_slice()));
        let xacc = pack_accounts(first, &counts, source())?;
        AccountIndex::verify(&xacc, first, &counts, source())?;
        drop(postings);
        sync_write(&staged[1], &xacc)?;
        sync_write(&staged[2], &lgr)?;
        Ok(xacc)
    };
    let xacc = stage().inspect_err(|_| {
        for p in &staged {
            let _ = fs::remove_file(p);
        }
    })?;
    // The old manifest goes before the files it describes are replaced, so a
    // crash between the renames leaves no partition rather than a manifest
    // that names other files.
    match fs::remove_file(&pm) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(e)),
        _ => {}
    }
    fs::File::open(dir).and_then(|d| d.sync_all()).map_err(io)?;
    for (new, to) in staged.iter().zip([&pt, &pa, &pl]) {
        fs::rename(new, to).map_err(io)?;
    }
    let file =
        |b: &[u8]| json!({"bytes": b.len(), "sha512half": hex::encode_upper(sha512_half(b))});
    let manifest = json!({
        "format": "astraea-coldidx/1",
        "first": first,
        "last": last,
        "ledgers": last - first + 1,
        "transactions": txs,
        "accounts": accounts,
        "files": {"xtxh": file(&xtxh), "xacc": file(&xacc), "lgr": file(&lgr)},
    });
    let m = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    sync_write(&pm, &m)?;
    fs::File::open(dir).and_then(|d| d.sync_all()).map_err(io)?;
    Ok(manifest)
}

/// An index partition.
#[derive(Debug)]
pub struct ColdIndex {
    pub first: u32,
    pub last: u32,
    tx: TxHashFile,
    acc: AccountFile,
    lgr: fs::File,
    /// Hash of every `LGR_SPARSE`-th `.lgr` record.
    lgr_sparse: Vec<[u8; 32]>,
    /// Bytes of its files, from the manifest.
    bytes: u64,
    /// The manifest file this partition was read from.
    stamp: Stamp,
}

impl ColdIndex {
    /// The partition of manifest `m`; `None` when the sizes of its files are
    /// not the manifest's (replaced or damaged files).
    fn open(dir: &Path, m: &Value, stamp: Stamp) -> Res<Option<ColdIndex>> {
        let num = |k: &str| m[k].as_u64().and_then(|v| u32::try_from(v).ok());
        let (Some(first), Some(last)) = (num("first"), num("last")) else {
            return Err(corrupt("range in the manifest"));
        };
        let [pt, pa, pl, _] = names(dir, first);
        for (p, k) in [(&pt, "xtxh"), (&pa, "xacc"), (&pl, "lgr")] {
            let len = fs::metadata(p).map_err(io)?.len();
            if Some(len) != m["files"][k]["bytes"].as_u64() {
                tracing::warn!(
                    "cold history index {first}: wrong size of {k}, the partition is skipped"
                );
                return Ok(None);
            }
        }
        let tx = TxHashFile::open(&pt).map_err(corrupt)?;
        if (tx.first(), tx.last()) != (first, last) {
            return Err(corrupt("XTXH range does not match the manifest"));
        }
        let acc = AccountFile::open(&pa).map_err(corrupt)?;
        let lgr = fs::File::open(&pl).map_err(io)?;
        let b = pread(&lgr, 0, 10).map_err(|_| corrupt("ledger hashes: not XWLH"))?;
        if b.get(..6) != Some(LGR_MAGIC.as_slice()) {
            return Err(corrupt("ledger hashes: not XWLH"));
        }
        let n = u32::from_le_bytes([b[6], b[7], b[8], b[9]]) as usize;
        let len = lgr.metadata().map_err(io)?.len();
        if len != 10 + n as u64 * 36 || n != (last - first + 1) as usize {
            return Err(corrupt("ledger hashes: length"));
        }
        let mut lgr_sparse = Vec::with_capacity(n / LGR_SPARSE + 1);
        for k in (0..n).step_by(LGR_SPARSE) {
            let h = pread(&lgr, 10 + k as u64 * 36, 32)?;
            lgr_sparse.push(h.try_into().map_err(|_| corrupt("ledger hashes"))?);
        }
        let bytes = m["files"]
            .as_object()
            .map_or(0, |f| f.values().filter_map(|v| v["bytes"].as_u64()).sum());
        Ok(Some(ColdIndex {
            first,
            last,
            tx,
            acc,
            lgr,
            lgr_sparse,
            bytes,
            stamp,
        }))
    }

    fn ledger_by_hash(&self, h: &[u8; 32]) -> Res<Option<u32>> {
        let Some(k) = self.lgr_sparse.partition_point(|x| x <= h).checked_sub(1) else {
            return Ok(None);
        };
        let n = (self.last - self.first + 1) as usize;
        let from = k * LGR_SPARSE;
        let cnt = LGR_SPARSE.min(n - from);
        let b = pread(&self.lgr, 10 + from as u64 * 36, cnt * 36)?;
        let recs = b.as_chunks::<36>().0;
        Ok(recs
            .binary_search_by(|r| r[..32].cmp(h))
            .ok()
            .map(|i| u32::from_le_bytes(recs[i][32..].try_into().unwrap_or_default())))
    }
}

fn pread(f: &fs::File, at: u64, len: usize) -> Res<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let mut b = vec![0u8; len];
    f.read_exact_at(&mut b, at).map_err(io)?;
    Ok(b)
}

/// Hints belong to exactly one generation of immutable index files.
/// No misses or transaction bodies are retained here.
#[derive(Debug, Clone, Copy)]
struct TxHint {
    id: [u8; 32],
    at: Posting,
}

const HINT_BUCKETS: usize = 2048;

/// Four verified positions share one lock. A one-off scan fills empty
/// slots but mostly replaces the last one. A second use promotes a hint.
/// Periodic front insertion ages out entries from older working sets.
#[derive(Debug, Default)]
struct Hints {
    slots: [Option<TxHint>; 4],
    misses: u8,
}

impl Hints {
    fn get(&mut self, id: &[u8; 32]) -> Option<Posting> {
        let i = self
            .slots
            .iter()
            .position(|slot| slot.is_some_and(|h| h.id == *id))?;
        self.slots[..=i].rotate_right(1);
        self.slots[0].map(|h| h.at)
    }
    fn insert(&mut self, hint: TxHint) {
        if self.slots.iter().flatten().any(|h| h.id == hint.id) {
            return;
        }
        self.misses = self.misses.wrapping_add(1);
        if self.slots[3].is_none() || self.misses.is_multiple_of(8) {
            self.slots.rotate_right(1);
            self.slots[0] = Some(hint);
        } else {
            self.slots[3] = Some(hint);
        }
    }
}

#[derive(Debug)]
struct Windows {
    tx: ReadWindow,
    acc: AccountWindows,
}

/// Exact cold bounds include any marker and the remaining limit after
/// the hot part. One generation owns all results. No filters are applied.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct PageKey {
    account: AccountId,
    lo: TxPosition,
    hi: TxPosition,
    forward: bool,
    limit: usize,
}

const MAX_PAGE: usize = 1000;
type PositionPage = (PageKey, Box<[TxPosition]>);

/// Index partitions in a directory, in ascending order.
#[derive(Debug, Default)]
pub struct ColdIndexes {
    parts: Vec<Arc<ColdIndex>>,
    windows: Vec<Windows>,
    position_slots: usize,
    positions: Mutex<Vec<PositionPage>>,
    // Inclusive contiguous ranges for the confirmation window.
    ranges: Vec<(u32, u32)>,
    hints: OnceLock<Box<[Mutex<Hints>]>>,
}

impl ColdIndexes {
    pub fn open(dir: &Path) -> Res<ColdIndexes> {
        ColdIndexes::open_with(dir, &ColdIndexes::default())
    }

    /// Like `open`, but partitions already open in `prev` whose manifest file
    /// has not changed are taken from there without reading, so publishing a
    /// new partition does not reread the others. A partition rebuilt under the
    /// same first ledger is read again.
    pub fn open_with(dir: &Path, prev: &ColdIndexes) -> Res<ColdIndexes> {
        let mut parts = Vec::new();
        let entries = match fs::read_dir(dir) {
            Ok(d) => d,
            // No directory yet means no indexes; any other failure must not
            // pass for an empty set.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ColdIndexes::default());
            }
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        };
        for e in entries {
            let p = e.map_err(io)?.path();
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !(name.starts_with("coldidx-") && name.ends_with(".json")) {
                continue;
            }
            let stamp = match Stamp::of(&p, &p.with_extension("xtxh")) {
                Ok(s) => s,
                // Removed since the directory was listed: no manifest, no partition.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(io(e)),
            };
            let known = name["coldidx-".len()..name.len() - ".json".len()]
                .parse::<u32>()
                .ok()
                .and_then(|f| prev.parts.binary_search_by_key(&f, |p| p.first).ok())
                .map(|i| &prev.parts[i])
                .filter(|x| x.stamp == stamp);
            if let Some(x) = known {
                parts.push(x.clone());
                continue;
            }
            let m: Value = serde_json::from_slice(&fs::read(&p).map_err(io)?).map_err(corrupt)?;
            if m["format"] != "astraea-coldidx/1" {
                return Err(corrupt(format!("{name}: unknown format")));
            }
            if let Some(x) = ColdIndex::open(dir, &m, stamp)? {
                parts.push(Arc::new(x));
            }
        }
        parts.sort_by_key(|p| p.first);
        if parts.windows(2).any(|w| w[1].first <= w[0].last) {
            return Err(corrupt("partitions overlap"));
        }
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        for part in &parts {
            if let Some((_, last)) = ranges.last_mut()
                && last.checked_add(1) == Some(part.first)
            {
                *last = part.last;
            } else {
                ranges.push((part.first, part.last));
            }
        }
        // Split 2 MiB across partitions. XACC counts and short lists can
        // use any space left after the XTXH window. Each read is lazy.
        let budget = 2 << 20;
        let cap = budget / parts.len().max(1);
        let windows: Vec<_> = parts
            .iter()
            .map(|p| {
                let tx = p.tx.window(cap);
                let acc = p.acc.windows(cap - tx.len);
                Windows { tx, acc }
            })
            .collect();
        // Spare bytes can avoid walking many partitions for a repeated
        // page. Charge the worst-case size even for shorter pages.
        let used: usize = windows.iter().map(|w| w.tx.len + w.acc.bytes()).sum();
        let per_page =
            std::mem::size_of::<PositionPage>() + MAX_PAGE * std::mem::size_of::<TxPosition>();
        Ok(ColdIndexes {
            position_slots: ((budget - used) / per_page).min(32),
            positions: Mutex::default(),
            windows,
            parts,
            ranges,
            hints: OnceLock::new(),
        })
    }

    pub fn parts(&self) -> usize {
        self.parts.len()
    }

    /// Whether `other` holds exactly the same open partitions, as after an
    /// `open_with` that found nothing new or replaced.
    pub fn same_parts(&self, other: &ColdIndexes) -> bool {
        self.parts.len() == other.parts.len()
            && self
                .parts
                .iter()
                .zip(&other.parts)
                .all(|(a, b)| Arc::ptr_eq(a, b))
    }

    /// Bytes of all partitions on disk.
    pub fn bytes(&self) -> u64 {
        self.parts.iter().map(|p| p.bytes).sum()
    }

    /// First ledger of the contiguous indexed history that reaches
    /// `end` (usually the last ledger before the hot history).
    pub fn first_contiguous_to(&self, end: u32) -> Option<u32> {
        let i = self.ranges.partition_point(|&(_, last)| last < end);
        let &(first, _) = self.ranges.get(i)?;
        (first <= end).then_some(first)
    }

    pub fn ledger_by_hash(&self, h: &[u8; 32]) -> Res<Option<u32>> {
        for p in &self.parts {
            if let Some(seq) = p.ledger_by_hash(h)? {
                return Ok(Some(seq));
            }
        }
        Ok(None)
    }

    /// Read partitions on demand. The server can stop after a candidate
    /// matches the full hash, while the index checker visits them all.
    fn tx_partitions<'a>(
        &'a self,
        h: &'a [u8; 32],
        cached: bool,
    ) -> impl Iterator<Item = Res<Vec<Posting>>> + 'a {
        self.parts.iter().enumerate().map(move |(i, part)| {
            crate::limits::check()?;
            part.tx
                .candidates_with(h, Some(&part.acc), cached.then(|| &self.windows[i].tx))
        })
    }

    /// Recheck the archived bytes even on a hit. Remember only a match
    /// at the very first candidate, so a hint can never skip an earlier
    /// collision. A changed body falls back to normal partition order.
    pub(crate) fn locate<T>(
        &self,
        id: &[u8; 32],
        mut verify: impl FnMut(Posting) -> Res<Option<T>>,
    ) -> Res<Option<T>> {
        if self.parts.is_empty() {
            return Ok(None);
        }
        crate::limits::check()?;
        let bucket = top64(id) as usize % HINT_BUCKETS;
        let hint = self.hints.get().and_then(|all| {
            all[bucket]
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(id)
        });
        if let Some(at) = hint
            && let Some(found) = verify(at)?
        {
            return Ok(Some(found));
        }

        let mut first = true;
        for positions in self.tx_partitions(id, true) {
            for at in positions? {
                crate::limits::check()?;
                if Some(at) != hint
                    && let Some(found) = verify(at)?
                {
                    if first {
                        let all = self
                            .hints
                            .get_or_init(|| (0..HINT_BUCKETS).map(|_| Mutex::default()).collect());
                        all[bucket]
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .insert(TxHint { id: *id, at });
                    }
                    return Ok(Some(found));
                }
                first = false;
            }
        }
        Ok(None)
    }

    /// Candidates (ledger, position) for a transaction hash.
    pub fn tx_candidates(&self, h: &[u8; 32]) -> Res<Vec<(u32, u32)>> {
        let mut out = Vec::new();
        for candidates in self.tx_partitions(h, false) {
            out.extend(candidates?);
        }
        Ok(out)
    }

    /// Account history in [lo, hi] inclusive: at most `limit` positions,
    /// ascending (`forward`) or descending, across all partitions.
    pub fn account_tx(
        &self,
        account: &AccountId,
        lo: TxPosition,
        hi: TxPosition,
        forward: bool,
        limit: usize,
    ) -> Res<Vec<TxPosition>> {
        self.account_range(account, lo, hi, forward, limit, false)
    }

    pub(crate) fn account_page(
        &self,
        account: &AccountId,
        lo: TxPosition,
        hi: TxPosition,
        forward: bool,
        limit: usize,
    ) -> Res<Vec<TxPosition>> {
        crate::limits::check()?;
        let read = || self.account_range(account, lo, hi, forward, limit, true);
        if self.position_slots == 0 || lo.ledger >= hi.ledger || !(8..=MAX_PAGE).contains(&limit) {
            return read();
        }
        let key = PageKey {
            account: *account,
            lo,
            hi,
            forward,
            limit,
        };
        let lock = || self.positions.lock().unwrap_or_else(|p| p.into_inner());
        {
            let mut pages = lock();
            if let Some(i) = pages.iter().position(|p| p.0 == key) {
                pages[..=i].rotate_right(1);
                return Ok(pages[0].1.to_vec());
            }
        }
        let result = read()?;
        if result.len() >= 8 {
            let mut pages = lock();
            if !pages.iter().any(|p| p.0 == key) {
                if pages.is_empty() {
                    pages.reserve_exact(self.position_slots);
                } else if pages.len() == self.position_slots {
                    pages.pop();
                }
                pages.insert(0, (key, result.as_slice().into()));
            }
        }
        Ok(result)
    }

    fn account_range(
        &self,
        account: &AccountId,
        lo: TxPosition,
        hi: TxPosition,
        forward: bool,
        limit: usize,
        cached: bool,
    ) -> Res<Vec<TxPosition>> {
        let mut out = Vec::new();
        let from = self.parts.partition_point(|p| p.last < lo.ledger);
        let to = self.parts.partition_point(|p| p.first <= hi.ledger);
        let Some(parts) = self.parts.get(from..to) else {
            return Ok(out);
        };
        for i in 0..parts.len() {
            let k = if forward { i } else { parts.len() - 1 - i };
            let p = &parts[k];
            if out.len() >= limit {
                break;
            }
            crate::limits::check()?;
            let a = lo.max(TxPosition {
                ledger: p.first,
                index: 0,
            });
            let b = hi.min(TxPosition {
                ledger: p.last,
                index: u32::MAX,
            });
            if a > b {
                continue;
            }
            let got = p.acc.range_with(
                account,
                (a.ledger, a.index),
                (b.ledger, b.index),
                limit - out.len(),
                !forward,
                cached.then(|| &self.windows[from + k].acc),
            )?;
            out.extend(
                got.into_iter()
                    .map(|(ledger, index)| TxPosition { ledger, index }),
            );
        }
        Ok(out)
    }
}

/// Indexes next to the cold segments of a directory, shared between readers.
pub type Shared = Arc<ColdIndexes>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cold::{Kinds, write};
    use crate::ledger::Ledger;
    use witness_core::ledger::LedgerHeader;

    /// A chain of ledgers without transactions: the indexes are empty, but the
    /// hashes and the chain are checked.
    fn chain(first: u32, n: u32) -> Vec<Ledger> {
        let mut out = Vec::new();
        let mut parent = [0u8; 32];
        for k in 0..n {
            let mut header = vec![0u8; 118];
            header[..4].copy_from_slice(&(first + k).to_be_bytes());
            header[12..44].copy_from_slice(&parent);
            parent = LedgerHeader::parse(&header).unwrap().hash();
            out.push(Ledger {
                header,
                transactions: vec![],
                changes: vec![],
            });
        }
        out
    }

    #[test]
    fn partitions_route_ledger_hashes_and_contiguity() {
        let dir = tempfile::tempdir().unwrap();
        // More than LGR_SPARSE ledgers in a partition, so hashes go through the sparse table.
        let ls = chain(100, 600);
        write(dir.path(), &ls[..520], Kinds::Explicit).unwrap();
        write(dir.path(), &ls[520..], Kinds::Explicit).unwrap();
        let cold = Cold::open(dir.path()).unwrap();
        build(dir.path(), &cold, 620, 699).unwrap();
        let first = ColdIndexes::open(dir.path()).unwrap();
        assert_eq!(first.first_contiguous_to(699), Some(620));
        build(dir.path(), &cold, 100, 619).unwrap();
        let ix = ColdIndexes::open_with(dir.path(), &first).unwrap();
        assert_eq!(ix.parts(), 2);
        // A partition opened earlier carries over without being reread.
        assert!(Arc::ptr_eq(&ix.parts[1], &first.parts[0]));
        assert_eq!(ix.first_contiguous_to(699), Some(100));
        assert_eq!(ix.first_contiguous_to(698), Some(100));
        assert_eq!(ix.first_contiguous_to(700), None);
        for l in &ls {
            let h = l.header().unwrap();
            assert_eq!(ix.ledger_by_hash(&h.hash()).unwrap(), Some(h.sequence));
        }
        assert_eq!(ix.ledger_by_hash(&[7; 32]).unwrap(), None);
        assert!(build(dir.path(), &cold, 99, 105).is_err());
    }

    #[test]
    fn scans_preserve_reused_hints_and_retire_unused_ones() {
        let mut hints = Hints::default();
        for i in 0..32u8 {
            hints.insert(TxHint {
                id: [i; 32],
                at: (i as u32, 1),
            });
            assert_eq!(hints.get(&[0; 32]), Some((0, 1)));
        }
        assert!(hints.get(&[1; 32]).is_none());
        assert_eq!(hints.get(&[31; 32]), Some((31, 1)));
        for i in 32..80u8 {
            hints.insert(TxHint {
                id: [i; 32],
                at: (i as u32, 1),
            });
        }
        assert!(hints.get(&[0; 32]).is_none());
    }

    #[test]
    fn repeated_account_pages_match_exact_ranges_and_expire_on_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let ledgers = crate::cold::tests::chain_with_txs(900, 16);
        write(dir.path(), &ledgers, Kinds::Explicit).unwrap();
        let cold = Cold::open(dir.path()).unwrap();
        build(dir.path(), &cold, 900, 915).unwrap();
        let mut ix = ColdIndexes::open(dir.path()).unwrap();
        // Supply a nonempty account directory for the synthetic ledgers.
        let account = [4; 20];
        let counts: Vec<_> = ledgers
            .iter()
            .map(|l| l.transactions.len() as u32)
            .collect();
        let map = BTreeMap::from([(account, (900..916).map(|l| (l, 0)).collect())]);
        let path = dir.path().join("sample.xacc");
        fs::write(
            &path,
            crate::txindex::build_account_index_v2(900, &counts, &map).unwrap(),
        )
        .unwrap();
        let part = Arc::get_mut(&mut ix.parts[0]).unwrap();
        part.acc = AccountFile::open(&path).unwrap();
        ix.windows[0].acc = part.acc.windows(4096);
        assert_eq!(ix.position_slots, 32);
        ix.position_slots = 2;
        let lo = TxPosition {
            ledger: 900,
            index: 0,
        };
        let hi = TxPosition {
            ledger: 915,
            index: 0,
        };
        for forward in [true, false] {
            for limit in [8, 9, 5, 1001] {
                for start in [lo, TxPosition { index: 1, ..lo }] {
                    let expected = ix.account_tx(&account, start, hi, forward, limit).unwrap();
                    for _ in 0..2 {
                        assert_eq!(
                            ix.account_page(&account, start, hi, forward, limit)
                                .unwrap(),
                            expected
                        );
                        assert!(
                            ix.account_page(&[5; 20], start, hi, forward, limit)
                                .unwrap()
                                .is_empty()
                        );
                    }
                }
            }
        }
        assert_eq!(ix.positions.lock().unwrap().len(), 2);
        let fresh = ColdIndexes::open_with(dir.path(), &ix).unwrap();
        assert!(fresh.positions.lock().unwrap().is_empty());
        let _d = crate::limits::start(std::time::Duration::ZERO);
        assert_eq!(
            ix.account_page(&account, lo, hi, false, 9).unwrap_err(),
            crate::limits::EXCEEDED
        );
    }

    #[test]
    fn location_hints_recheck_candidates_and_expire_with_the_index() {
        let dir = tempfile::tempdir().unwrap();
        let ledgers = crate::cold::tests::chain_with_txs(900, 6);
        write(dir.path(), &ledgers, Kinds::Explicit).unwrap();
        let cold = Cold::open(dir.path()).unwrap();
        build(dir.path(), &cold, 900, 901).unwrap();
        build(dir.path(), &cold, 904, 905).unwrap();
        let ix = ColdIndexes::open(dir.path()).unwrap();
        assert_eq!(ix.first_contiguous_to(901), Some(900));
        assert_eq!(ix.first_contiguous_to(902), None);
        assert_eq!(ix.first_contiguous_to(905), Some(904));
        let id = witness_core::shamap::tx_id(&ledgers[4].transactions[0].0);
        let at = (904, 0);
        assert_eq!(ix.locate(&id, |p| Ok(Some(p))).unwrap(), Some(at));
        let mut visits = 0;
        let got = ix
            .locate(&id, |p| {
                visits += 1;
                assert_eq!(p, at);
                Ok(None::<Posting>)
            })
            .unwrap();
        assert_eq!(got, None);
        assert_eq!(visits, 1);
        {
            let _d = crate::limits::start(std::time::Duration::ZERO);
            assert_eq!(
                ix.locate(&id, |p| Ok(Some(p))).unwrap_err(),
                crate::limits::EXCEEDED
            );
        }
        let mut same_slot = id;
        same_slot[31] ^= 1;
        assert_eq!(
            ix.locate(&same_slot, |_| Ok(None::<Posting>)).unwrap(),
            None
        );
        build(dir.path(), &cold, 902, 903).unwrap();
        let fresh = ColdIndexes::open_with(dir.path(), &ix).unwrap();
        assert!(fresh.hints.get().is_none());
        assert_eq!(fresh.first_contiguous_to(905), Some(900));
        assert_eq!(fresh.tx_candidates(&id).unwrap(), vec![at]);
        assert_eq!(fresh.locate(&id, |p| Ok(Some(p))).unwrap(), Some(at));
    }

    #[test]
    fn partition_rebuilt_under_the_same_first_ledger_is_reread() {
        let dir = tempfile::tempdir().unwrap();
        let ls = chain(100, 60);
        write(dir.path(), &ls, Kinds::Explicit).unwrap();
        let cold = Cold::open(dir.path()).unwrap();
        build(dir.path(), &cold, 100, 129).unwrap();
        let first = ColdIndexes::open(dir.path()).unwrap();
        assert!(
            ColdIndexes::open_with(dir.path(), &first)
                .unwrap()
                .same_parts(&first)
        );
        // Same first ledger, longer range: the count of manifests is unchanged.
        build(dir.path(), &cold, 100, 159).unwrap();
        let ix = ColdIndexes::open_with(dir.path(), &first).unwrap();
        assert!(!ix.same_parts(&first));
        assert_eq!((ix.parts[0].first, ix.parts[0].last), (100, 159));
        let h = ls[59].header().unwrap();
        assert_eq!(ix.ledger_by_hash(&h.hash()).unwrap(), Some(159));
        // A failed build leaves the published partition as it was and no
        // `.new` files.
        assert!(build(dir.path(), &cold, 100, 200).is_err());
        let kept = ColdIndexes::open(dir.path()).unwrap();
        assert_eq!((kept.parts[0].first, kept.parts[0].last), (100, 159));
        assert!(fs::read_dir(dir.path()).unwrap().all(|e| {
            let n = e.unwrap().file_name().to_string_lossy().into_owned();
            !n.ends_with(".new") && !n.ends_with(".tmp")
        }));
        // A build that stopped between the renames: the manifest is gone, the
        // directory opens without the partition.
        fs::remove_file(names(dir.path(), 100)[3].clone()).unwrap();
        assert_eq!(ColdIndexes::open(dir.path()).unwrap().parts(), 0);
        // Files of another size under an old manifest cost that partition only.
        build(dir.path(), &cold, 100, 159).unwrap();
        let lgr = names(dir.path(), 100)[2].clone();
        let mut b = fs::read(&lgr).unwrap();
        b.push(0);
        fs::write(&lgr, b).unwrap();
        assert_eq!(ColdIndexes::open(dir.path()).unwrap().parts(), 0);
        // A path that is not a directory is an error, not an empty set.
        assert!(ColdIndexes::open(&lgr).is_err());
    }
}
