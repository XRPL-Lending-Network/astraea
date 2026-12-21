//! Serving pool of prepared blocks for the Ledger Engine.
//!
//! A reader with one prepared block behind `&mut self` would serialize concurrent
//! readers of different blocks and re-prepare on every switch. The
//! pool keeps several prepared blocks under a byte budget, prepares different
//! blocks in parallel (at most `max_prepares` at a time), and concurrent
//! requests for the same block wait for one preparation. Verification before
//! a block is cached: exact framing hashed
//! one ledger at a time against the directory SHA512Half, ledger sequence,
//! transaction roots and the internal parent chain.
//!
//! JC06 blocks open with their shared section only, and a part compiles when
//! one of its ledgers is first read. After the last part, the compiler tables
//! and compressed bytes are released. `tx_with_index` reads one transaction.
//!
//! That check costs about as much as preparing the block. A seal
//! (`Pool::seal`) records, for every block that passed it, a digest of the
//! stored block bytes. With a seal set (`set_seal`), a block whose bytes still
//! match its digest is prepared without repeating the check; any other block is
//! checked in full as before. A JC06 block has a digest of its head (sizes and
//! shared section) and one per part: a read checks the head and the parts it
//! compiles, not the whole block.
//!
//! A block evicted from the cache and read again is prepared again, and its
//! parts compile again. What the first preparation established is not
//! repeated: the pool remembers, for every seal digest, that the stored bytes
//! matched it once in this process, and for sealed JC06 blocks the hashes of
//! their transactions, selected point reads and projected headers. These
//! share a reserve of at most `MEMO_BYTES`. A header hit does not need
//! the block. A head or part is hashed against its digest the
//! first time it is used and trusted after that for as long as the pool is
//! open; a part that does not match is refused every time, since only a match
//! is remembered. The archive file is expected not to change under an open
//! pool: a segment is rewritten through a new file, not in place.
use super::*;
use sha2::{Digest, Sha512};
use std::collections::HashMap;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use witness_core::ledger::HEADER_LEN;
/// Maximum shared reserve for headers, samples and transaction IDs. A 4 MiB block holds
/// some thousands of transactions, a few hundred KB of hashes, against tens
/// of MB for the prepared block.
const MEMO_BYTES: usize = 8 << 20;
// A scan of one small transaction per ledger can cycle through many
// times the block budget. Once the pool has evicted a block, keep small
// checked answers for requests that had to compile a sealed part.
// A slot includes the header, both slices and the table entry.
const POINT_BYTES: usize = 4096;
const POINT_SLOTS: usize = MEMO_BYTES / 4 / POINT_BYTES;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Position {
    Storage(usize),
    Index(u32),
}
type Samples = [Option<Sample>; 4];
struct Sample {
    position: Position,
    tx_len: usize,
    data: Box<[u8]>,
}
/// Shared reserve for headers, transaction samples and evicted ID lists.
#[derive(Default)]
struct Memos {
    blocks: HashMap<usize, (Arc<fast::TxMemo>, u64)>,
    headers: Box<[Option<[u8; HEADER_LEN]>]>,
    points: Box<[Samples]>,
    prefer_whole: bool,
    tick: u64,
    bytes: usize,
}
impl Memos {
    fn recall(&self, seq: u32, position: Position) -> Option<TxAt> {
        let i = (seq as usize).checked_rem(self.points.len())?;
        let p = self.points[i]
            .iter()
            .flatten()
            .find(|p| p.position == position && p.data[..4] == seq.to_be_bytes())?;
        let (header, bytes) = p.data.split_at(HEADER_LEN);
        let (tx, meta) = bytes.split_at(p.tx_len);
        Some(TxAt {
            header: header.to_vec(),
            tx: tx.to_vec(),
            meta: meta.to_vec(),
        })
    }

    fn record(&mut self, cap: usize, seq: u32, position: Position, t: &TxAt) {
        let mut left = POINT_BYTES - std::mem::size_of::<Samples>();
        if cap == 0
            || t.header.len() != HEADER_LEN
            || t.header[..4] != seq.to_be_bytes()
            || HEADER_LEN + t.tx.len() + t.meta.len() > left
        {
            return;
        }
        if self.points.is_empty() {
            self.points = std::iter::repeat_with(Samples::default).take(cap).collect();
            self.bytes += std::mem::size_of_val(&*self.points);
        }
        let key = seq as usize % self.points.len();
        let bucket = &mut self.points[key];
        if bucket
            .iter()
            .flatten()
            .any(|p| p.position == position && p.data[..4] == seq.to_be_bytes())
        {
            return;
        }
        self.bytes -= bucket.iter().flatten().map(|p| p.data.len()).sum::<usize>();
        bucket.rotate_right(1);
        bucket[0] = Some(Sample {
            position,
            tx_len: t.tx.len(),
            data: [t.header.as_slice(), &t.tx, &t.meta]
                .concat()
                .into_boxed_slice(),
        });
        // Several accounts can be active in the same ledger. Keep recent
        // entries only while the whole bucket fits in the fixed allowance.
        for slot in bucket {
            if let Some(p) = slot {
                if p.data.len() > left {
                    *slot = None;
                } else {
                    left -= p.data.len();
                    self.bytes += p.data.len();
                }
            }
        }
        self.trim();
    }

    fn trim(&mut self) {
        while self.bytes > MEMO_BYTES || self.blocks.len() > 4096 {
            let Some(k) = self
                .blocks
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(&k, _)| k)
            else {
                break;
            };
            if let Some((old, _)) = self.blocks.remove(&k) {
                self.bytes -= old.bytes;
            }
        }
    }
}
enum Data {
    Prepared(Box<fast::Prepared>),
    Rows(Vec<Row>),
}
impl Data {
    fn header(&mut self, local: usize) -> Res<Vec<u8>> {
        match self {
            Self::Prepared(f) => f.header(local),
            Self::Rows(rows) => rows
                .get(local)
                .map(|r| r.header.clone())
                .ok_or_else(|| "ledger extent".into()),
        }
    }

    fn at(&mut self, local: usize, within: usize) -> Res<(Vec<u8>, Vec<u8>)> {
        match self {
            Self::Prepared(f) => f.tx_at(local, within),
            Self::Rows(rows) => rows
                .get(local)
                .and_then(|r| r.txs.get(within))
                .cloned()
                .ok_or_else(|| "TX extent".into()),
        }
    }

    fn ids(&mut self, seq: u32, local: usize, storage: bool) -> Res<Vec<[u8; 32]>> {
        match self {
            Self::Prepared(f) if f.seq(local) == Some(seq) => f.tx_ids(local, storage),
            Self::Prepared(_) => Err("ledger extent".into()),
            Self::Rows(rows) => {
                let r = rows
                    .get(local)
                    .filter(|r| r.seq == seq)
                    .ok_or("ledger extent")?;
                Ok(r.txs.iter().map(|(tx, _)| shamap::tx_id(tx)).collect())
            }
        }
    }

    fn indexed(&mut self, local: usize, index: u32) -> Res<Option<(Vec<u8>, Vec<u8>)>> {
        match self {
            Self::Prepared(f) => f.tx_with_index(local, index),
            Self::Rows(rows) => {
                let r = rows.get(local).ok_or("ledger extent")?;
                Ok(r.txs.iter().find(|(_, m)| matches!(**m, [0x20, 0x1C, a, b, c, d, ..] if u32::from_be_bytes([a,b,c,d]) == index)).cloned())
            }
        }
    }
}
type Cell = Arc<OnceLock<Result<Mutex<Data>, String>>>;
/// One transaction with the header of its ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxAt {
    pub header: Vec<u8>,
    pub tx: Vec<u8>,
    pub meta: Vec<u8>,
}
#[derive(Default)]
struct Blocks {
    slots: HashMap<usize, Slot>,
    bytes: usize,
    tick: u64,
}
struct Slot {
    cell: Cell,
    bytes: usize,
    used: u64,
}
pub struct Pool {
    file: Arc<std::fs::File>,
    entries: Vec<Entry>,
    budget: usize,
    blocks: Mutex<Blocks>,
    preparing: (Mutex<usize>, Condvar),
    max_prepares: usize,
    seal: Vec<Vec<[u8; 32]>>,
    /// Per block and seal digest: the stored bytes matched it once.
    checked: Vec<Arc<[AtomicBool]>>,
    memos: Mutex<Memos>,
    pressure: AtomicBool,
    changed: Option<Arc<AtomicBool>>,
}
/// Seal digests of a block's stored bytes: the whole payload, or for JC06 the
/// head and then every part.
fn block_digests(hash: &[u8; 32], payload: &[u8]) -> Res<Vec<[u8; 32]>> {
    if payload.first() != Some(&2) {
        return Ok(vec![seal_digest(hash, payload)]);
    }
    let l = fast::frame_parts(&payload[1..])?;
    let mut out = vec![seal_digest(hash, &payload[..1 + l.head])];
    for (r, _) in l.parts {
        out.push(seal_digest(hash, &payload[1 + r.start..1 + r.end]));
    }
    Ok(out)
}
impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool")
            .field("blocks", &self.entries.len())
            .field("budget", &self.budget)
            .finish_non_exhaustive()
    }
}
fn revision(d: &Data) -> (usize, usize) {
    match d {
        Data::Prepared(f) => f.revision(),
        Data::Rows(_) => (0, 0),
    }
}
fn data_bytes(d: &Data) -> usize {
    match d {
        Data::Prepared(f) => f.memory_bytes(),
        Data::Rows(rows) => rows
            .iter()
            .map(|r| {
                r.header.len()
                    + r.txs.iter().map(|(t, m)| t.len() + m.len()).sum::<usize>()
                    + r.patches.iter().map(|(_, v)| v.len() + 32).sum::<usize>()
            })
            .sum(),
    }
}
impl Pool {
    /// `budget` bounds the estimated bytes of cached prepared blocks; one
    /// block is always kept even if it alone exceeds the budget.
    pub fn open(
        path: impl AsRef<std::path::Path>,
        budget: usize,
        max_prepares: usize,
    ) -> Res<Self> {
        let a = ArchiveFile::open(path)?;
        Ok(Self {
            file: Arc::new(a.file),
            entries: a.entries,
            budget,
            blocks: Mutex::new(Blocks::default()),
            preparing: (Mutex::new(0), Condvar::new()),
            max_prepares: max_prepares.max(1),
            seal: Vec::new(),
            checked: Vec::new(),
            memos: Mutex::new(Memos::default()),
            pressure: AtomicBool::new(false),
            changed: None,
        })
    }
    /// Checks every block in full, on up to `threads` threads, and returns
    /// the seal: the digests of every block, in directory order.
    pub fn seal(&self, threads: usize) -> Res<Vec<Vec<[u8; 32]>>> {
        self.seal_blocks(threads, None)
    }
    /// Seal a newly written file and check its exact round trip in the same
    /// pass. Workers verify each block independently. Check the links between
    /// blocks here as well, including the length of the entire input.
    pub fn seal_against(&self, threads: usize, rows: &[RowView<'_>]) -> Res<Vec<Vec<[u8; 32]>>> {
        let mut start = 0usize;
        for e in &self.entries {
            let end = start
                .checked_add(e.count)
                .filter(|&end| end <= rows.len())
                .ok_or("row extent")?;
            if rows[start].seq != e.first {
                return Err("block sequence".into());
            }
            if start > 0 {
                let previous = LedgerHeader::parse(rows[start - 1].header).map_err(er)?;
                let current = LedgerHeader::parse(rows[start].header).map_err(er)?;
                if previous.hash() != current.parent_hash {
                    return Err("chain gap".into());
                }
            }
            start = end;
        }
        if start != rows.len() {
            return Err("row extent".into());
        }
        self.seal_blocks(threads, Some(rows))
    }
    fn seal_blocks(&self, threads: usize, rows: Option<&[RowView<'_>]>) -> Res<Vec<Vec<[u8; 32]>>> {
        let next = std::sync::atomic::AtomicUsize::new(0);
        let n = self.entries.len();
        let worker = || -> Res<Vec<_>> {
            let mut got = vec![];
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= n {
                    return Ok(got);
                }
                let payload = self.payload(i)?;
                let expected = rows.map(|rows| {
                    // The directory is contiguous. seal_against checked
                    // every extent against the input.
                    let e = &self.entries[i];
                    let start = (e.first - self.entries[0].first) as usize;
                    &rows[start..start + e.count]
                });
                self.decode(i, &payload, false, expected)?;
                got.push((i, block_digests(&self.entries[i].hash, &payload)?));
            }
        };
        let parts = std::thread::scope(|sc| {
            // Helpers are optional. If thread creation fails, the caller
            // still checks every remaining block from the same queue.
            let mut workers = Vec::new();
            for _ in 1..threads.min(n) {
                let Ok(job) = std::thread::Builder::new().spawn_scoped(sc, worker) else {
                    break;
                };
                workers.push(job);
            }
            let mut parts = vec![worker()];
            for job in workers {
                parts.push(
                    job.join()
                        .unwrap_or_else(|_| Err("seal worker panicked".into())),
                );
            }
            parts
        });
        let mut out = vec![vec![]; n];
        for p in parts {
            for (i, d) in p? {
                out[i] = d;
            }
        }
        Ok(out)
    }
    /// Sets the seal from `seal` (as returned by `seal` for this archive). A
    /// seal with the wrong number of digests is refused.
    pub fn set_seal(&mut self, seal: Vec<Vec<[u8; 32]>>) -> Res<()> {
        if seal.len() != self.entries.len() {
            return Err("seal does not match the archive's blocks".into());
        }
        self.checked = seal
            .iter()
            .map(|d| d.iter().map(|_| AtomicBool::new(false)).collect())
            .collect();
        self.seal = seal;
        // No resident block may repopulate a reserve from a previous seal.
        self.pressure.store(false, Ordering::Relaxed);
        *self.blocks.get_mut().unwrap_or_else(|p| p.into_inner()) = Blocks::default();
        *self.memos.lock().unwrap_or_else(|p| p.into_inner()) = Memos::default();
        self.resized();
        Ok(())
    }
    pub fn first(&self) -> Option<u32> {
        self.entries.first().map(|e| e.first)
    }
    /// Last sequence in the contiguous directory.
    pub fn last(&self) -> Option<u32> {
        let e = self.entries.last()?;
        e.first
            .checked_add(u32::try_from(e.count.checked_sub(1)?).ok()?)
    }
    /// Notify an enclosing cache when it needs to refresh this pool's
    /// weight. The observer clears the flag before calling cached_bytes.
    pub fn watch_size(&mut self, changed: Arc<AtomicBool>) {
        self.changed = Some(changed);
        self.resized();
    }
    fn resized(&self) {
        if let Some(flag) = &self.changed {
            flag.store(true, Ordering::Release);
        }
    }

    /// Bytes of cached blocks, projected headers and remembered transaction hashes.
    pub fn cached_bytes(&self) -> usize {
        let blocks = self.blocks.lock().unwrap_or_else(|p| p.into_inner()).bytes;
        blocks + self.memos.lock().unwrap_or_else(|p| p.into_inner()).bytes
    }
    /// Index of the block holding ledger `seq`: callers group reads by it.
    pub fn block_id(&self, seq: u32) -> Res<usize> {
        self.block_of(seq)
    }
    fn block_of(&self, seq: u32) -> Res<usize> {
        let i = self
            .entries
            .partition_point(|e| e.first <= seq)
            .checked_sub(1)
            .ok_or("ledger extent")?;
        let e = &self.entries[i];
        if u64::from(seq) >= u64::from(e.first) + e.count as u64 {
            return Err("ledger extent".into());
        }
        Ok(i)
    }
    fn load(&self, i: usize) -> Res<Data> {
        // At most `max_prepares` decodes at once: each allocates its payload
        // and decoded block.
        {
            let (m, cv) = &self.preparing;
            let mut n = m.lock().unwrap_or_else(|p| p.into_inner());
            while *n >= self.max_prepares {
                n = cv.wait(n).unwrap_or_else(|p| p.into_inner());
            }
            *n += 1;
        }
        let out = self.load_inner(i);
        let (m, cv) = &self.preparing;
        *m.lock().unwrap_or_else(|p| p.into_inner()) -= 1;
        cv.notify_one();
        out
    }
    /// A seal supplies the expected number of parts, never a trusted size.
    /// Reconcile the on-disk table with the directory before reading the head.
    fn stored_head(&self, i: usize, parts: usize) -> Res<(Vec<u8>, fast::FrameParts)> {
        let e = &self.entries[i];
        let prefix = parts
            .checked_mul(16)
            .and_then(|n| n.checked_add(21))
            .filter(|&n| n <= e.length)
            .ok_or("frame table")?;
        let mut bytes = vec![0; if parts == 1 { e.length } else { prefix }];
        self.file.read_exact_at(&mut bytes, e.offset).map_err(er)?;
        if bytes[0] != 2 {
            return Err("block mode".into());
        }
        let l = fast::frame_layout(&bytes[1..], e.length - 1)?;
        if l.parts.len() != parts {
            return Err("part count".into());
        }
        if parts > 1 {
            bytes.resize(1 + l.head, 0);
            self.file
                .read_exact_at(&mut bytes[prefix..], e.offset + prefix as u64)
                .map_err(er)?;
        }
        Ok((bytes, l))
    }
    fn load_inner(&self, i: usize) -> Res<Data> {
        let hash = &self.entries[i].hash;
        let seal = self.seal.get(i).map_or(&[][..], Vec::as_slice);
        let checked = self.checked.get(i);
        // The first digest (whole payload, or a JC06 head): matched once in
        // this process, or now.
        let first_matches = |bytes: &[u8]| {
            let flag = checked.and_then(|c| c.first());
            if flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                return true;
            }
            let ok = seal[0] == seal_digest(hash, bytes);
            if let (true, Some(f)) = (ok, flag) {
                f.store(true, Ordering::Release);
            }
            ok
        };
        // An absent or stale seal still takes the full verification path.
        if seal.len() > 1
            && let Ok((bytes, l)) = self.stored_head(i, seal.len() - 1)
            && first_matches(&bytes[..1 + l.head])
        {
            let e = &self.entries[i];
            let mut f = fast::Prepared::open_stored(bytes, l, &self.file, e.offset)?;
            Self::check_sequence(&f, e)?;
            f.check_parts(*hash, seal[1..].to_vec())?;
            if let Some(c) = checked {
                f.remember(c.clone(), self.take_memo(i));
            }
            return Ok(Data::Prepared(Box::new(f)));
        }
        let payload = self.payload(i)?;
        let sealed = seal.len() == 1 && first_matches(&payload);
        self.decode(i, &payload, sealed, None)
    }
    fn check_sequence(f: &fast::Prepared, e: &Entry) -> Res<()> {
        if f.ledger_count() != e.count {
            return Err("block count".into());
        }
        for k in 0..e.count {
            if f.seq(k) != Some(e.first.checked_add(k as u32).ok_or("sequence overflow")?) {
                return Err("block sequence".into());
            }
        }
        Ok(())
    }
    fn take_memo(&self, i: usize) -> Option<fast::TxMemo> {
        let mut g = self.memos.lock().unwrap_or_else(|p| p.into_inner());
        let (hashes, _) = g.blocks.remove(&i)?;
        g.bytes -= hashes.bytes;
        self.resized();
        // A concurrent ID reader owns the vector until its copy finishes.
        Arc::into_inner(hashes)
    }

    // A scan of headers should not repeatedly unpack blocks that no
    // longer fit. Allocate only on eviction of a checked header.
    // Limit this table to 4096 entries or 1/32 of the budget.
    fn save_headers(&self, f: &fast::Prepared) {
        let Some((first, last)) = self.first().zip(self.last()) else {
            return;
        };
        let cap = (self.budget / 32 / std::mem::size_of::<Option<[u8; HEADER_LEN]>>())
            .min(4096)
            .min(((last - first) as usize).saturating_add(1));
        if cap == 0 {
            return;
        }
        let mut headers = f.verified_headers().peekable();
        if headers.peek().is_none() {
            return;
        }
        let mut g = self.memos.lock().unwrap_or_else(|p| p.into_inner());
        if g.headers.is_empty() {
            g.headers = vec![None; cap].into_boxed_slice();
            g.bytes += std::mem::size_of_val(&*g.headers);
            g.trim();
            self.resized();
        }
        for h in headers {
            let seq = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
            g.headers[seq as usize % cap] = Some(*h);
        }
    }

    /// Resident hashes already count towards the block budget. Only keep
    /// evicted vectors here, never a second copy of a resident allocation.
    fn save_memo(&self, i: usize, memo: fast::TxMemo) {
        let bytes = memo.bytes;
        if self.budget == 0 || bytes > MEMO_BYTES {
            return;
        }
        let mut g = self.memos.lock().unwrap_or_else(|p| p.into_inner());
        g.tick += 1;
        let tick = g.tick;
        if let Some((old, _)) = g.blocks.insert(i, (Arc::new(memo), tick)) {
            g.bytes -= old.bytes;
        }
        g.bytes += bytes;
        self.resized();
        g.trim();
    }
    fn payload(&self, i: usize) -> Res<Vec<u8>> {
        let e = &self.entries[i];
        let mut payload = vec![0; e.length];
        self.file
            .read_exact_at(&mut payload, e.offset)
            .map_err(er)?;
        Ok(payload)
    }
    /// Block `i` from its stored bytes. `sealed`: the bytes match a seal digest,
    /// so only the framing is checked, not the hashes, roots and chain.
    fn decode(
        &self,
        i: usize,
        payload: &[u8],
        sealed: bool,
        expected: Option<&[RowView<'_>]>,
    ) -> Res<Data> {
        let e = &self.entries[i];
        let mut p = Read::new(payload);
        let data = match p.byte()? {
            mode @ (1 | 2) => {
                let mut f = if mode == 1 {
                    fast::Prepared::open(&payload[1..])?
                } else {
                    fast::Prepared::open_parts(&payload[1..])?
                };
                Self::check_sequence(&f, e)?;
                if sealed {
                    return Ok(Data::Prepared(Box::new(f)));
                }
                let mut hash = Sha512::new();
                hash.update((e.count as u32).to_le_bytes());
                let mut previous: Option<LedgerHeader> = None;
                for k in 0..e.count {
                    let row = f.row(k)?;
                    if expected.is_some_and(|rows| rows[k] != row.view()) {
                        return Err("archive did not restore the ledgers exactly".into());
                    }
                    let h = verified_header(row.view())?;
                    if previous.as_ref().is_some_and(|p| h.parent_hash != p.hash()) {
                        return Err("chain gap".into());
                    }
                    previous = Some(h);
                    write_row(row.view(), |bytes| hash.update(bytes));
                }
                if hash.finalize()[..32] != e.hash {
                    return Err("block identity".into());
                }
                Data::Prepared(Box::new(f))
            }
            0 => {
                let n = u64::from_le_bytes(p.take(8)?.try_into().map_err(er)?);
                if n > MAX as u64 {
                    return Err("raw limit".into());
                }
                let raw = zstd::bulk::decompress(&payload[p.p..], n as usize).map_err(er)?;
                if raw.len() != n as usize {
                    return Err("raw size".into());
                }
                let rows = load_rows(&raw)?;
                if rows.len() != e.count || rows.first().is_none_or(|r| r.seq != e.first) {
                    return Err("block identity".into());
                }
                if expected
                    .is_some_and(|input| input.iter().copied().ne(rows.iter().map(Row::view)))
                {
                    return Err("archive did not restore the ledgers exactly".into());
                }
                if !sealed {
                    if sha512_half(&raw) != e.hash {
                        return Err("block identity".into());
                    }
                    verify(&rows)?;
                }
                Data::Rows(rows)
            }
            _ => return Err("block mode".into()),
        };
        Ok(data)
    }
    /// Reserve one cell for all callers of this block. Do not hold the
    /// directory lock while preparing, waiting for, or using a block.
    fn cell(&self, i: usize) -> Cell {
        let mut g = self.blocks.lock().unwrap_or_else(|p| p.into_inner());
        g.tick += 1;
        let tick = g.tick;
        let s = g.slots.entry(i).or_insert_with(|| Slot {
            cell: Arc::new(OnceLock::new()),
            bytes: 0,
            used: tick,
        });
        s.used = tick;
        s.cell.clone()
    }
    /// Track part compilation, header projections and point reads.
    /// In-flight readers can outlive eviction, so compare cell identity too.
    fn resize(&self, i: usize, cell: &Cell, bytes: usize) {
        let mut evicted = Vec::new();
        let mut g = self.blocks.lock().unwrap_or_else(|p| p.into_inner());
        let Some(s) = g.slots.get_mut(&i).filter(|s| Arc::ptr_eq(&s.cell, cell)) else {
            return;
        };
        let old = std::mem::replace(&mut s.bytes, bytes);
        g.bytes = g.bytes - old + bytes;
        self.resized();
        while g.bytes > self.budget && g.slots.len() > 1 {
            let Some(k) = g
                .slots
                .iter()
                .filter(|(k, s)| **k != i && s.bytes > 0)
                .min_by_key(|(_, s)| s.used)
                .map(|(&k, _)| k)
            else {
                break;
            };
            if let Some(slot) = g.slots.remove(&k) {
                g.bytes -= slot.bytes;
                evicted.push((k, slot));
            }
        }
        // Destroy large programs only after releasing the directory lock.
        drop(g);
        if !evicted.is_empty() && self.budget >= 4 * POINT_BYTES {
            self.pressure.store(true, Ordering::Relaxed);
        }
        for (k, slot) in evicted {
            // Never wait for an in-flight reader or race it for its data.
            // In that case a later preparation just recomputes the hashes.
            if let Some(once) = Arc::into_inner(slot.cell)
                && let Some(Ok(data)) = once.into_inner()
                && let Data::Prepared(f) = data.into_inner().unwrap_or_else(|p| p.into_inner())
            {
                self.save_headers(&f);
                if let Some(memo) = f.into_memo() {
                    self.save_memo(k, memo);
                }
            }
        }
    }
    fn with<T>(&self, seq: u32, f: impl FnOnce(&mut Data, usize) -> Res<T>) -> Res<T> {
        let i = self.block_of(seq)?;
        let local = (seq - self.entries[i].first) as usize;
        let cell = self.cell(i);
        let loaded = cell.get_or_init(|| {
            let data = self.load(i)?;
            self.resize(i, &cell, data_bytes(&data));
            Ok(Mutex::new(data))
        });
        let d = loaded.as_ref().map_err(|err| {
            let mut g = self.blocks.lock().unwrap_or_else(|p| p.into_inner());
            if g.slots.get(&i).is_some_and(|s| Arc::ptr_eq(&s.cell, &cell)) {
                g.slots.remove(&i);
            }
            err.clone()
        })?;
        let mut d = d.lock().unwrap_or_else(|p| p.into_inner());
        let before = revision(&d);
        let out = f(&mut d, local);
        if out.is_err() || revision(&d) != before {
            self.resize(i, &cell, data_bytes(&d));
        }
        out
    }
    // Alternating point and whole-ledger requests would pay for a
    // projection and then a complete compilation every time. Prefer a
    // full compilation on the first miss after a whole-ledger request.
    fn prefer_whole(&self) {
        if self.pressure.load(Ordering::Relaxed) {
            self.memos
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .prefer_whole = true;
        }
    }

    pub fn ledger(&self, seq: u32) -> Res<Row> {
        self.prefer_whole();
        self.with(seq, |d, local| match d {
            Data::Prepared(f) => f.row(local),
            Data::Rows(rows) => rows
                .get(local)
                .cloned()
                .ok_or_else(|| "ledger extent".into()),
        })
    }
    /// Header of ledger `seq` only.
    pub fn header(&self, seq: u32) -> Res<Vec<u8>> {
        {
            let g = self.memos.lock().unwrap_or_else(|p| p.into_inner());
            if !g.headers.is_empty()
                && let Some(h) = &g.headers[seq as usize % g.headers.len()]
                && h[..4] == seq.to_be_bytes()
            {
                return Ok(h.to_vec());
            }
        }
        self.with(seq, Data::header)
    }
    /// Ledger `seq` with transactions but no patches (`patches` is empty).
    pub fn ledger_txs(&self, seq: u32) -> Res<Row> {
        self.prefer_whole();
        self.with(seq, |d, local| match d {
            Data::Prepared(f) => f.row_txs(local),
            Data::Rows(rows) => rows
                .get(local)
                .map(|r| Row {
                    seq: r.seq,
                    header: r.header.clone(),
                    txs: r.txs.clone(),
                    patches: Vec::new(),
                })
                .ok_or_else(|| "ledger extent".into()),
        })
    }
    /// A ledger without patches and one transaction ID per pair in the
    /// same order. Get both from a single verified block under one lock.
    pub fn ledger_with_ids(&self, seq: u32) -> Res<(Row, Vec<[u8; 32]>)> {
        self.prefer_whole();
        self.with(seq, |d, local| match d {
            Data::Prepared(f) => f.row_with_ids(local),
            Data::Rows(rows) => {
                let r = rows.get(local).ok_or("ledger extent")?;
                let ids = r.txs.iter().map(|(tx, _)| shamap::tx_id(tx)).collect();
                Ok((
                    Row {
                        seq: r.seq,
                        header: r.header.clone(),
                        txs: r.txs.clone(),
                        patches: Vec::new(),
                    },
                    ids,
                ))
            }
        })
    }
    /// Transaction IDs of a ledger in unspecified order, without
    /// decoding metadata or state patches.
    pub fn tx_ids(&self, seq: u32) -> Res<Vec<[u8; 32]>> {
        self.ids(seq, false)
    }

    /// IDs in storage order after checking the ledger header under the
    /// same block lock. This is hash order for a canonical ledger.
    pub fn checked_ids(&self, seq: u32) -> Res<Vec<[u8; 32]>> {
        self.ids(seq, true)
    }
    fn ids(&self, seq: u32, storage: bool) -> Res<Vec<[u8; 32]>> {
        // Never promote an unchecked result to a checked one. On a hit
        // the same open pool previously served this exact sealed ledger.
        {
            let g = self.memos.lock().unwrap_or_else(|p| p.into_inner());
            if !g.blocks.is_empty() {
                let i = self.block_of(seq)?;
                let local = (seq - self.entries[i].first) as usize;
                if let Some((memo, _)) = g.blocks.get(&i) {
                    let memo = Arc::clone(memo);
                    drop(g);
                    if let Some(ids) = memo.ids(local, seq, storage) {
                        return Ok(ids);
                    }
                }
            }
        }
        self.with(seq, |d, local| {
            if let Data::Prepared(f) = d
                && let Some(ids) = f.recalled_ids(local, seq, storage)
            {
                return Ok(ids);
            }
            let ids = d.ids(seq, local, storage)?;
            if storage {
                let got = LedgerHeader::parse(&d.header(local)?).map_err(er)?.sequence;
                if got != seq {
                    return Err(format!("at position {seq} found ledger {got}"));
                }
            }
            if let Data::Prepared(f) = d {
                f.served_ids(local, storage);
            }
            Ok(ids)
        })
    }

    /// Transaction at original storage position `within` of ledger `seq`.
    pub fn tx(&self, seq: u32, within: usize) -> Res<(Vec<u8>, Vec<u8>)> {
        self.with(seq, |d, local| d.at(local, within))
    }

    fn point(
        &self,
        seq: u32,
        position: Position,
        check: impl FnOnce() -> Res<()>,
    ) -> Res<Option<TxAt>> {
        let pressure = self.pressure.load(Ordering::Relaxed);
        let mut project = false;
        if pressure {
            let mut saved = self.memos.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(t) = saved.recall(seq, position) {
                drop(saved);
                check()?;
                return Ok(Some(t));
            }
            project = !std::mem::take(&mut saved.prefer_whole);
        }
        self.with(seq, |d, local| {
            check()?;
            let save = pressure && matches!(d, Data::Prepared(f) if f.cold_sealed_part(local));
            let (tx, meta) = match position {
                Position::Storage(k) => d.at(local, k)?,
                Position::Index(index) => {
                    let read = match d {
                        Data::Prepared(f) if save && project => f.sample_at(local, index),
                        _ => d.indexed(local, index),
                    };
                    let Some(pair) = read? else {
                        return Ok(None);
                    };
                    pair
                }
            };
            let t = TxAt {
                header: d.header(local)?,
                tx,
                meta,
            };
            if save {
                let cap = (self.budget / 4 / POINT_BYTES).min(POINT_SLOTS);
                self.memos
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .record(cap, seq, position, &t);
                self.resized();
            }
            Ok(Some(t))
        })
    }

    /// A candidate at a storage position with the header of the same ledger.
    /// The caller must still check the complete transaction ID.
    pub fn tx_with_header(&self, seq: u32, within: usize) -> Res<TxAt> {
        self.point(seq, Position::Storage(within), || Ok(()))?
            .ok_or_else(|| "TX extent".into())
    }

    /// Transaction of ledger `seq` whose metadata has TransactionIndex
    /// `index`, with the ledger's header. A JC06 miss compiles only its part.
    pub fn tx_with_index(&self, seq: u32, index: u32) -> Res<Option<TxAt>> {
        self.point(seq, Position::Index(index), || Ok(()))
    }
    /// Fetch TransactionIndex values in request order. Multiple indexes share
    /// one block lock. Missing values are omitted and repeats are preserved.
    /// The deadline check may run under that lock and must not reenter the pool.
    pub fn txs_with_indices(
        &self,
        seq: u32,
        mut indexes: impl ExactSizeIterator<Item = u32>,
        mut check: impl FnMut() -> Res<()>,
    ) -> Res<Row> {
        if indexes.len() == 1 && self.pressure.load(Ordering::Relaxed) {
            let index = indexes.next().ok_or("missing index")?;
            let (header, txs) = match self.point(seq, Position::Index(index), check)? {
                Some(t) => (t.header, vec![(t.tx, t.meta)]),
                None => (self.header(seq)?, Vec::new()),
            };
            return Ok(Row {
                seq,
                header,
                txs,
                patches: Vec::new(),
            });
        }
        self.with(seq, |d, local| {
            let mut txs = Vec::with_capacity(indexes.len());
            for index in indexes {
                check()?;
                if let Some(pair) = d.indexed(local, index)? {
                    txs.push(pair);
                }
            }
            // Read the header last so this never projects and then compiles
            // the same part for a nonempty batch.
            Ok(Row {
                seq,
                header: d.header(local)?,
                txs,
                patches: Vec::new(),
            })
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn rows(first: u32, n: u32) -> Vec<Row> {
        let mut out: Vec<Row> = vec![];
        let mut parent = [0u8; 32];
        for k in 0..n {
            let mut header = vec![0u8; 118];
            header[..4].copy_from_slice(&(first + k).to_be_bytes());
            header[12..44].copy_from_slice(&parent);
            parent = LedgerHeader::parse(&header).unwrap().hash();
            out.push(Row {
                seq: first + k,
                header,
                txs: vec![],
                patches: vec![([k as u8; 32], vec![0x11, 0, 0x61, k as u8])],
            });
        }
        out
    }
    #[test]
    fn block_workers_keep_offsets_and_bytes_for_uneven_batches() {
        let mut rs = rows(20, 13);
        let opt = Options {
            joint: true,
            adaptive: true,
            chronological: true,
            part_raw: 200,
            ..Options::default()
        };
        for o in [Options::default(), opt] {
            let serial = pack_bounded(&rs, 3, MAX, o).unwrap();
            for workers in [0, 2, 3, 8] {
                let parallel = pack_with_workers(&views(&rs), 3, MAX, o, workers).unwrap();
                assert_eq!(serial.0, parallel.0);
                assert_eq!(serial.1.len(), parallel.1.len());
            }
        }
        rs[3].header[12] ^= 1;
        assert!(pack_with_workers(&views(&rs), 3, MAX, opt, 2).is_err());
    }
    #[test]
    fn pool_reads_exact_rows_concurrently_under_budget() {
        let rs = rows(10, 50);
        let (archive, _) = pack_bounded(&rs, 8, MAX, Options::default()).unwrap();
        let dir = std::env::temp_dir().join(format!("astj5-pool-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.astj");
        std::fs::write(&path, &archive).unwrap();
        let pool = Arc::new(Pool::open(&path, 1, 2).unwrap());
        let hs: Vec<_> = (0..4)
            .map(|t| {
                let (pool, rs) = (pool.clone(), rs.clone());
                std::thread::spawn(move || {
                    for k in 0..50 {
                        let r = &rs[(k * 7 + t) % 50];
                        assert_eq!(pool.ledger(r.seq).unwrap(), *r);
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert!(pool.ledger(9).is_err() && pool.ledger(60).is_err());
        let blocks = pool.blocks.lock().unwrap();
        assert_eq!(blocks.slots.len(), 1);
        assert_eq!(
            blocks.bytes,
            blocks.slots.values().map(|s| s.bytes).sum::<usize>()
        );
        drop(blocks);
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn header_and_transactions_read_without_patches() {
        let rs = rows(10, 20);
        let (archive, _) = pack_bounded(&rs, 8, MAX, Options::default()).unwrap();
        let dir = std::env::temp_dir().join(format!("astj5-pool-tx-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.astj");
        std::fs::write(&path, &archive).unwrap();
        let pool = Pool::open(&path, 1 << 20, 2).unwrap();
        for r in &rs {
            assert_eq!(pool.header(r.seq).unwrap(), r.header);
            let t = pool.ledger_txs(r.seq).unwrap();
            assert_eq!((t.seq, &t.header, &t.txs), (r.seq, &r.header, &r.txs));
            assert!(t.patches.is_empty() && !r.patches.is_empty());
        }
        assert!(pool.header(30).is_err() && pool.ledger_txs(9).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn sealing_compares_every_row_and_the_chain_between_blocks() {
        let rows = rows(100, 9);
        let dir = std::env::temp_dir().join(format!("astj5-pool-compare-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("written.astj");
        for opt in [
            Options::default(),
            Options {
                joint: true,
                chronological: true,
                adaptive: true,
                part_raw: 250,
                ..Default::default()
            },
        ] {
            let (archive, _) = pack_bounded(&rows, 3, MAX, opt).unwrap();
            std::fs::write(&path, archive).unwrap();
            let pool = Pool::open(&path, 1, 2).unwrap();
            assert_eq!(
                pool.seal_against(3, &views(&rows)).unwrap(),
                pool.seal(2).unwrap()
            );
            assert!(pool.seal_against(2, &views(&rows[..8])).is_err());
            let mut changed = rows.clone();
            changed[4].patches[0].1.push(0);
            assert!(
                pool.seal_against(2, &views(&changed))
                    .unwrap_err()
                    .contains("exactly")
            );
            changed = rows.clone();
            changed[3].header[12] ^= 1;
            assert!(
                pool.seal_against(2, &views(&changed))
                    .unwrap_err()
                    .contains("chain")
            );
            changed = rows.clone();
            changed.push(rows[0].clone());
            assert!(pool.seal_against(2, &views(&changed)).is_err());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn parts_are_compiled_as_their_ledgers_are_read() {
        let rs = rows(10, 40);
        let opt = Options {
            joint: true,
            adaptive: true,
            context_delta: true,
            split_shapes: true,
            chronological: true,
            cached_slots: true,
            hash_order: true,
            part_raw: 600,
            ..Options::default()
        };
        let (archive, stats) = pack_bounded(&rs, 20, MAX, opt).unwrap();
        assert!(stats.iter().all(|s| s.parts > 2));
        assert_eq!(unpack(&archive).unwrap(), rs);
        let dir = std::env::temp_dir().join(format!("astj5-pool-parts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.astj");
        std::fs::write(&path, &archive).unwrap();
        let seal = Pool::open(&path, 1 << 20, 2).unwrap().seal(2).unwrap();
        assert!(seal.iter().all(|d| d.len() > 3));
        let mut pool = Pool::open(&path, 1 << 20, 2).unwrap();
        pool.set_seal(seal.clone()).unwrap();
        assert_eq!(pool.header(31).unwrap(), rs[21].header);
        let one = pool.cached_bytes();
        assert!(one > 0);
        for _ in 0..8 {
            assert_eq!(pool.header(31).unwrap(), rs[21].header);
            assert_eq!(pool.cached_bytes(), one);
        }
        assert_eq!(pool.ledger(12).unwrap(), rs[2]);
        assert!(pool.cached_bytes() > one);
        assert_eq!(pool.tx_with_index(15, 0).unwrap(), None);
        for r in &rs {
            assert_eq!(pool.ledger_txs(r.seq).unwrap().header, r.header);
        }
        let mut calls = 0;
        let error = pool
            .txs_with_indices(22, 0..3, || {
                calls += 1;
                if calls == 2 {
                    Err("cancelled".into())
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert_eq!(error, "cancelled");
        assert_eq!(calls, 2);
        assert_eq!(pool.ledger(22).unwrap(), rs[12]);
        // Unsealed, every block is checked in full.
        let full = Pool::open(&path, 1 << 20, 2).unwrap();
        assert_eq!(full.ledger(49).unwrap(), rs[39]);
        // A changed byte in the last part of the first block: under the seal only
        // reads that compile that part fail; unsealed, the whole block does.
        let e = &full.entries[0];
        let mut bad = archive.clone();
        bad[e.offset as usize + e.length - 1] ^= 1;
        std::fs::write(&path, &bad).unwrap();
        let mut pool = Pool::open(&path, 1 << 20, 2).unwrap();
        pool.set_seal(seal.clone()).unwrap();
        assert_eq!(pool.ledger(10).unwrap(), rs[0]);
        assert!(pool.header(29).unwrap_err().contains("seal"));
        assert!(pool.tx_ids(29).unwrap_err().contains("seal"));
        let err = pool.ledger(29).unwrap_err();
        assert!(err.contains("seal"), "{err}");
        assert_eq!(pool.ledger(30).unwrap(), rs[20]);
        assert!(Pool::open(&path, 1 << 20, 2).unwrap().ledger(10).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn header_projection_checks_each_part_and_can_upgrade_to_full_rows() {
        let rs = rows(10, 30);
        let dir = std::env::temp_dir().join(format!("astj5-pool-headers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("headers.astj");
        for adaptive in [true, false] {
            let opt = Options {
                joint: true,
                adaptive,
                split_shapes: true,
                chronological: true,
                part_raw: 800,
                ..Default::default()
            };
            let (archive, stats) = pack_bounded(&rs, 30, MAX, opt).unwrap();
            assert!(stats[0].parts > 1);
            std::fs::write(&path, &archive).unwrap();
            let mut pool = Pool::open(&path, 1 << 20, 1).unwrap();
            let seal = pool.seal_against(1, &views(&rs)).unwrap();
            pool.set_seal(seal.clone()).unwrap();
            for r in rs.iter().rev() {
                assert_eq!(pool.header(r.seq).unwrap(), r.header);
            }
            assert!(pool.checked[0].iter().all(|f| f.load(Ordering::Acquire)));
            let n = pool
                .with(11, |d, _| match d {
                    Data::Prepared(f) => Ok(f.compiled_parts()),
                    _ => Err("expected JC06".into()),
                })
                .unwrap();
            assert_eq!(n, 0);
            for r in &rs {
                assert_eq!(pool.ledger(r.seq).unwrap(), *r);
            }
            let mut stale = seal;
            stale[0][0][1] ^= 1;
            let mut full = Pool::open(&path, 1 << 20, 1).unwrap();
            full.set_seal(stale).unwrap();
            assert_eq!(full.header(17).unwrap(), rs[7].header);
            assert!(!full.checked[0][0].load(Ordering::Acquire));
            let n = full
                .with(17, |d, _| match d {
                    Data::Prepared(f) => Ok(f.compiled_parts()),
                    _ => Err("expected JC06".into()),
                })
                .unwrap();
            assert_eq!(n, stats[0].parts);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn projected_headers_survive_eviction_within_the_reserve_and_reset_with_a_seal() {
        let rs = rows(80, 14);
        let dir = std::env::temp_dir().join(format!("astj5-pool-scan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("headers.astj");
        let opt = Options {
            joint: true,
            adaptive: true,
            chronological: true,
            split_shapes: true,
            part_raw: 800,
            ..Default::default()
        };
        let (archive, _) = pack_bounded(&rs, 1, MAX, opt).unwrap();
        std::fs::write(&path, &archive).unwrap();
        let mut pool = Pool::open(&path, 8192, 1).unwrap();
        let seal = pool.seal_against(1, &views(&rs)).unwrap();
        pool.set_seal(seal.clone()).unwrap();
        for r in &rs {
            assert_eq!(pool.header(r.seq).unwrap(), r.header);
        }
        {
            let g = pool.memos.lock().unwrap();
            assert_eq!(g.headers.len(), 2);
            assert_eq!(g.bytes, std::mem::size_of_val(&*g.headers));
        }
        for r in rs.iter().rev() {
            assert_eq!(pool.header(r.seq).unwrap(), r.header);
        }
        pool.set_seal(seal).unwrap();
        assert!(pool.memos.lock().unwrap().headers.is_empty());
        for r in &rs {
            assert_eq!(pool.ledger(r.seq).unwrap(), *r);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn remembered_ids_move_between_eviction_and_resident_budgets() {
        let mut rs = rows(10, 2);
        let mut parent = [0; 32];
        let mut ids = Vec::new();
        for row in &mut rs {
            let tx = vec![0x12, 0, row.seq as u8];
            let meta = vec![0x20, 0x1c, 0, 0, 0, 0];
            let id = shamap::tx_id(&tx);
            ids.push(id);
            row.header[12..44].copy_from_slice(&parent);
            row.header[44..76].copy_from_slice(&shamap::root(&[(
                id,
                shamap::tx_leaf_hash(&tx, &meta, &id),
            )]));
            parent = LedgerHeader::parse(&row.header).unwrap().hash();
            row.txs.push((tx, meta));
        }
        let opt = Options {
            joint: true,
            adaptive: true,
            chronological: true,
            part_raw: 600,
            ..Options::default()
        };
        let (archive, _) = pack_bounded(&rs, 1, MAX, opt).unwrap();
        let path = std::env::temp_dir().join(format!("astj5-pool-ids-{}.astj", std::process::id()));
        std::fs::write(&path, archive).unwrap();
        let mut pool = Pool::open(&path, 1, 1).unwrap();
        pool.set_seal(pool.seal(1).unwrap()).unwrap();
        assert_eq!(pool.tx_ids(10).unwrap(), vec![ids[0]]);
        assert!(pool.memos.lock().unwrap().blocks.is_empty());
        assert_eq!(pool.tx_ids(11).unwrap(), vec![ids[1]]);
        {
            let g = pool.memos.lock().unwrap();
            let memo = &g.blocks[&0].0;
            assert_eq!(memo.hashes, vec![Some(ids[0])]);
            assert_eq!(g.bytes, memo.bytes);
            assert!(memo.ids(0, 10, true).is_none());
            assert!(memo.ids(0, 11, false).is_none());
        }
        assert_eq!(pool.tx_ids(10).unwrap(), vec![ids[0]]);
        // A repeated request leaves block 11 resident. A request for
        // checked IDs must first check the header, so it loads block 10.
        assert!(pool.memos.lock().unwrap().blocks.contains_key(&0));
        assert_eq!(pool.checked_ids(10).unwrap(), vec![ids[0]]);
        assert_eq!(
            pool.memos.lock().unwrap().blocks[&1].0.hashes,
            vec![Some(ids[1])]
        );
        assert_eq!(pool.checked_ids(11).unwrap(), vec![ids[1]]);
        assert_eq!(pool.checked_ids(10).unwrap(), vec![ids[0]]);
        assert!(pool.memos.lock().unwrap().blocks.contains_key(&0));
        let seal = pool.seal(1).unwrap();
        pool.set_seal(seal).unwrap();
        assert!(pool.memos.lock().unwrap().blocks.is_empty());
        std::fs::remove_file(path).unwrap();
    }
    fn transaction_rows(first: u32, n: u32, tx_count: u8) -> (Vec<Row>, Vec<Vec<[u8; 32]>>) {
        let mut rs = rows(first, n);
        let mut parent = [0; 32];
        let mut ordered = Vec::new();
        for r in &mut rs {
            r.txs = (0..tx_count)
                .map(|k| {
                    (
                        vec![0x12, 0, k, 0x24, 0, 0, 0, r.seq as u8],
                        vec![0x20, 0x1c, 0, 0, 0, k, 0xf8, 0xf1],
                    )
                })
                .collect();
            r.txs.sort_by_key(|(t, _)| shamap::tx_id(t));
            let leaves: Vec<_> = r
                .txs
                .iter()
                .map(|(tx, meta)| {
                    let id = shamap::tx_id(tx);
                    (id, shamap::tx_leaf_hash(tx, meta, &id))
                })
                .collect();
            ordered.push(leaves.iter().map(|e| e.0).collect::<Vec<_>>());
            r.header[12..44].copy_from_slice(&parent);
            r.header[44..76].copy_from_slice(&shamap::root(&leaves));
            parent = LedgerHeader::parse(&r.header).unwrap().hash();
        }
        (rs, ordered)
    }

    #[test]
    fn sample_prefix_leaves_other_parts_and_storage_order_intact() {
        let (rs, ids) = transaction_rows(110, 8, 64);
        let path =
            std::env::temp_dir().join(format!("astj5-pool-slice-{}.astj", std::process::id()));
        for chronological in [true, false] {
            let opt = Options {
                joint: true,
                adaptive: true,
                chronological,
                cached_slots: true,
                context_delta: true,
                split_shapes: true,
                hash_order: true,
                part_raw: 2 * row_size(&rs[0]),
                ..Options::default()
            };
            let (archive, stats) = pack_bounded(&rs, 8, MAX, opt).unwrap();
            assert_eq!(stats[0].parts, 4);
            std::fs::write(&path, &archive).unwrap();
            let mut pool = Pool::open(&path, 4 << 20, 1).unwrap();
            let seal = pool.seal_against(1, &views(&rs)).unwrap();
            pool.set_seal(seal.clone()).unwrap();
            let compiled = |p: &Pool| {
                p.with(110, |d, _| match d {
                    Data::Prepared(f) => Ok(f.compiled_parts()),
                    Data::Rows(_) => Err("JC06 expected".into()),
                })
                .unwrap()
            };
            assert_eq!(pool.ledger(112).unwrap(), rs[2]);
            assert_eq!(compiled(&pool), 1);
            pool.pressure.store(true, Ordering::Relaxed);
            for (local, k) in [(5usize, 18u32), (0, 5), (6, 45), (5, 19), (0, 4)] {
                let l = &rs[local];
                let t = pool.tx_with_index(l.seq, k).unwrap().unwrap();
                let pair = l.txs.iter().find(|(_, m)| m[5] == k as u8).unwrap();
                assert_eq!(t.header, l.header);
                assert_eq!(&(t.tx, t.meta), pair);
                assert_eq!(pool.header(l.seq).unwrap(), l.header);
                assert_eq!(pool.header(112).unwrap(), rs[2].header);
                if chronological {
                    assert_eq!(compiled(&pool), 1);
                }
            }
            for i in [5usize, 7, 4, 3, 0, 2, 1, 6] {
                let l = &rs[i];
                assert_eq!(pool.checked_ids(l.seq).unwrap(), ids[i]);
                assert_eq!(pool.ledger(l.seq).unwrap(), *l);
                for pos in [0, 32, 63] {
                    let a = pool.tx_with_header(l.seq, pos).unwrap();
                    assert_eq!((a.tx, a.meta), l.txs[pos]);
                }
            }
            assert_eq!(compiled(&pool), 4);

            // Setting a new seal must discard samples, projected bytes and
            // compiled programs. A mismatched part must fail on every read.
            let mut mismatch = seal;
            mismatch[0][1][0] ^= 1;
            pool.set_seal(mismatch).unwrap();
            pool.pressure.store(true, Ordering::Relaxed);
            for _ in 0..2 {
                assert!(pool.tx_with_index(110, 5).unwrap_err().contains("seal"));
            }
            assert_eq!(pool.ledger(112).unwrap(), rs[2]);
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn point_slots_match_the_sequence_and_both_kinds_of_position() {
        let mut g = Memos::default();
        let mut t = TxAt {
            header: vec![0; HEADER_LEN],
            tx: vec![1, 2, 3],
            meta: vec![4, 5],
        };
        for seq in 1u32..10 {
            t.header[..4].copy_from_slice(&seq.to_be_bytes());
            t.tx[0] = seq as u8;
            g.record(2, seq, Position::Index(3), &t);
            assert_eq!(g.recall(seq, Position::Index(3)), Some(t.clone()));
            assert_eq!(g.recall(seq + 2, Position::Index(3)), None);
            assert_eq!(g.recall(seq, Position::Storage(3)), None);
            assert_eq!(g.recall(seq, Position::Index(4)), None);
            assert_eq!(
                g.bytes,
                std::mem::size_of_val(&*g.points) + (seq as usize).min(8) * (HEADER_LEN + 5)
            );
        }
        t.meta.resize(POINT_BYTES, 0);
        g.record(2, 9, Position::Storage(1), &t);
        assert_eq!(g.recall(9, Position::Storage(1)), None);
        assert!(g.bytes <= POINT_BYTES * 2);
    }

    #[test]
    fn checked_points_survive_pressure_and_expire_with_the_seal() {
        let (rs, _) = transaction_rows(40, 24, 9);
        let opt = Options {
            joint: true,
            adaptive: true,
            chronological: true,
            split_shapes: true,
            hash_order: true,
            part_raw: 800,
            ..Options::default()
        };
        let (archive, _) = pack_bounded(&rs, 1, MAX, opt).unwrap();
        let path =
            std::env::temp_dir().join(format!("astj5-pool-point-{}.astj", std::process::id()));
        std::fs::write(&path, archive).unwrap();
        let mut pool = Pool::open(&path, 8 * POINT_BYTES, 1).unwrap();
        let seal = pool.seal_against(1, &views(&rs)).unwrap();
        pool.set_seal(seal.clone()).unwrap();
        let seq = rs[0].seq;
        for r in &rs[1..] {
            assert_eq!(pool.ledger(r.seq).unwrap(), *r);
        }
        assert!(pool.pressure.load(Ordering::Relaxed));
        assert!(pool.memos.lock().unwrap().points.is_empty());
        let t = pool.tx_with_index(seq, 3).unwrap().unwrap();
        assert_eq!(t.header, rs[0].header);
        assert_eq!(t.tx[2], 3);
        assert_eq!(t.meta[5], 3);
        for r in &rs[1..] {
            pool.ledger(r.seq).unwrap();
        }
        assert!(!pool.blocks.lock().unwrap().slots.contains_key(&0));
        assert_eq!(pool.tx_with_index(seq, 3).unwrap(), Some(t.clone()));
        let got = pool.txs_with_indices(seq, 3..4, || Ok(())).unwrap();
        assert_eq!(got.txs, vec![(t.tx, t.meta)]);
        assert_eq!(
            pool.txs_with_indices(seq, 3..4, || Err("expired".into()))
                .unwrap_err(),
            "expired"
        );
        assert!(!pool.blocks.lock().unwrap().slots.contains_key(&0));
        let by_position = pool.tx_with_header(seq, 3).unwrap();
        assert_eq!((by_position.tx, by_position.meta), rs[0].txs[3]);
        assert!(
            pool.txs_with_indices(seq, 99..100, || Ok(()))
                .unwrap()
                .txs
                .is_empty()
        );
        assert!(pool.tx_with_header(seq, 99).is_err());
        assert!(pool.memos.lock().unwrap().bytes <= MEMO_BYTES);
        pool.set_seal(seal).unwrap();
        assert!(pool.memos.lock().unwrap().points.is_empty());
        assert!(pool.blocks.lock().unwrap().slots.is_empty());
        assert!(!pool.pressure.load(Ordering::Relaxed));
        let no_seal = Pool::open(&path, 4 * POINT_BYTES, 1).unwrap();
        for row in &rs {
            assert!(no_seal.tx_with_index(row.seq, 3).unwrap().is_some());
        }
        assert!(no_seal.memos.lock().unwrap().points.is_empty());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn complete_id_lists_keep_storage_order_across_reads_of_other_parts() {
        let (rs, ordered) = transaction_rows(70, 6, 9);
        let path =
            std::env::temp_dir().join(format!("astj5-pool-order-{}.astj", std::process::id()));
        for hash_order in [false, true] {
            let opt = Options {
                joint: true,
                adaptive: true,
                chronological: true,
                split_shapes: true,
                hash_order,
                part_raw: 256,
                ..Default::default()
            };
            let (archive, stats) = pack_bounded(&rs, 3, MAX, opt).unwrap();
            assert!(stats.iter().all(|s| s.parts > 1));
            std::fs::write(&path, archive).unwrap();
            let mut pool = Pool::open(&path, 8192, 1).unwrap();
            pool.set_seal(pool.seal_against(1, &views(&rs)).unwrap())
                .unwrap();
            let raw = pool.tx_ids(70).unwrap();
            for k in [0, 3, 1, 4, 2, 5, 0, 1, 2] {
                assert_eq!(pool.checked_ids(70 + k as u32).unwrap(), ordered[k]);
            }
            assert_eq!(pool.tx_ids(70).unwrap(), raw);
            assert_eq!(pool.header(72).unwrap(), rs[2].header);
            assert!(pool.memos.lock().unwrap().blocks.contains_key(&0));
            for r in &rs {
                assert_eq!(pool.ledger(r.seq).unwrap(), *r);
            }
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn parts_matched_once_are_remembered_across_evictions() {
        let rs = rows(10, 40);
        let opt = Options {
            joint: true,
            adaptive: true,
            context_delta: true,
            split_shapes: true,
            chronological: true,
            cached_slots: true,
            hash_order: true,
            part_raw: 600,
            ..Options::default()
        };
        let (archive, _) = pack_bounded(&rs, 20, MAX, opt).unwrap();
        let dir = std::env::temp_dir().join(format!("astj5-pool-memo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.astj");
        std::fs::write(&path, &archive).unwrap();
        let seal = Pool::open(&path, 1 << 20, 2).unwrap().seal(2).unwrap();
        // One byte of budget: reading the other block evicts this one.
        let mut pool = Pool::open(&path, 1, 1).unwrap();
        pool.set_seal(seal.clone()).unwrap();
        let flags = |pool: &Pool, b: usize| -> Vec<bool> {
            pool.checked[b]
                .iter()
                .map(|f| f.load(Ordering::Acquire))
                .collect()
        };
        assert!(flags(&pool, 0).iter().all(|f| !f));
        for round in 0..3 {
            for r in &rs {
                assert_eq!(pool.ledger(r.seq).unwrap(), *r, "round {round}");
            }
            assert!((0..2).all(|b| flags(&pool, b).iter().all(|f| *f)));
        }
        // Empty ledgers have no hashes worth retaining.
        assert!(pool.memos.lock().unwrap().blocks.is_empty());
        // A part that does not match is never remembered: refused every time.
        let e = &pool.entries[0];
        let mut bad = archive.clone();
        bad[e.offset as usize + e.length - 1] ^= 1;
        std::fs::write(&path, &bad).unwrap();
        let mut pool = Pool::open(&path, 1, 1).unwrap();
        pool.set_seal(seal).unwrap();
        for _ in 0..3 {
            let err = pool.ledger(29).unwrap_err();
            assert!(err.contains("seal"), "{err}");
            assert_eq!(pool.ledger(30).unwrap(), rs[20]);
        }
        let f = flags(&pool, 0);
        assert!(f[0] && !f[f.len() - 1]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn seal_skips_the_check_only_for_unchanged_blocks() {
        for opts in [
            Options::default(),
            Options {
                joint: true,
                ..Options::default()
            },
        ] {
            let rs = rows(10, 24);
            let (archive, _) = pack_bounded(&rs, 8, MAX, opts).unwrap();
            let dir = std::env::temp_dir().join(format!(
                "astj5-pool-seal-{}-{}",
                std::process::id(),
                opts.joint
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("a.astj");
            std::fs::write(&path, &archive).unwrap();
            let seal = Pool::open(&path, 1 << 20, 2).unwrap().seal(3).unwrap();
            assert_eq!(seal.len(), 3);
            assert!(seal.iter().all(|d| d.len() == 1));
            let mut pool = Pool::open(&path, 1 << 20, 2).unwrap();
            assert!(pool.set_seal(seal[..2].to_vec()).is_err());
            pool.set_seal(seal.clone()).unwrap();
            for r in &rs {
                assert_eq!(pool.ledger(r.seq).unwrap(), *r);
            }
            // A changed byte in the middle block: its digest no longer matches,
            // so the block is checked in full and fails.
            let e = &pool.entries[1];
            let mut bad = archive.clone();
            bad[e.offset as usize + e.length - 1] ^= 1;
            std::fs::write(&path, &bad).unwrap();
            let mut pool = Pool::open(&path, 1 << 20, 2).unwrap();
            pool.set_seal(seal.clone()).unwrap();
            assert!(pool.ledger(10).is_ok() && pool.ledger(26).is_ok());
            assert!(pool.ledger(18).is_err());
            assert!(Pool::open(&path, 1 << 20, 2).unwrap().seal(2).is_err());
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }
    #[test]
    fn a_seal_is_trusted_for_the_bytes_it_names() {
        // A wrong directory hash fails the full check; a digest over that hash
        // and the stored bytes skips it, which is why only `seal` should
        // produce one.
        let rs = rows(10, 8);
        let (archive, _) = pack_bounded(&rs, 8, MAX, Options::default()).unwrap();
        let dir = std::env::temp_dir().join(format!("astj5-pool-trust-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.astj");
        std::fs::write(&path, &archive).unwrap();
        let mut pool = Pool::open(&path, 1 << 20, 2).unwrap();
        pool.entries[0].hash = [0; 32];
        assert!(pool.seal(1).is_err() && pool.ledger(12).is_err());
        let e = &pool.entries[0];
        let payload = archive[e.offset as usize..e.offset as usize + e.length].to_vec();
        let mut pool = Pool::open(&path, 1 << 20, 2).unwrap();
        pool.entries[0].hash = [0; 32];
        pool.set_seal(vec![vec![seal_digest(&[0; 32], &payload)]])
            .unwrap();
        assert_eq!(pool.ledger(12).unwrap(), rs[2]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
