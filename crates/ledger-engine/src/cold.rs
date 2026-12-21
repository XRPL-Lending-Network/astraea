//! Cold history: ASTJ5 / JC05 segments, canonical profile (codec in the
//! `astj5` crate). For deep, closed history; the hot format (module
//! `history`) and the API stay the same.
//!
//! A segment whose first ledger is F is four files in one directory:
//! - `cold-F.astj`: an ASTJ5 archive of independent blocks of at most 1024 ledgers
//!   or 4 MiB of exact bytes (`BLOCK_RAW`); each block has a SHA-512Half of its exact bytes;
//! - `cold-F.asix`: only in segments written before 0.3, the codec's four
//!   ASIX2 indexes (transaction and ledger by hash, account history, object
//!   history). Nothing reads them: lookups go through the partition indexes
//!   (`coldindex`). `ColdSegment::drop_index` removes them;
//! - `cold-F.kinds`: the kind of every state change (`XWCK\0\1`);
//! - `cold-F.seal`: optional, digests of every block's stored bytes taken
//!   after the block passed the full check (`XWCS\0\1`, one per block, or
//!   `XWCS\0\2`, a list per block: a JC06 block has its head and each part),
//!   see below;
//! - `cold-F.json`: the manifest with range, profile, change kind mode,
//!   and size and SHA-512Half of every file. Written last, via a temporary
//!   file and rename: without a manifest there is no segment.
//!
//! State patches are stored only where the metadata doesn't give them
//! (`coldpatch`). A segment written that way has format `astraea-cold/2`, so a
//! server that doesn't know the format refuses it; `astraea-cold/1` segments
//! hold every patch and stay readable. Each ledger says which it is, so a segment
//! rewritten while it is being read is read correctly from either archive.
//!
//! Change kinds. The codec row (`Row`) does not carry them, and they cannot be
//! guessed from the metadata. A source with explicit kinds (the node's gRPC) uses
//! mode `explicit`: kinds are stored as a separate stream and count toward the size.
//! The XRPLA publication does not distinguish them, so it uses mode `not_recorded`:
//! such a segment serves transactions, and a request for a ledger with changes
//! gets an error rather than a guess.
//!
//! Reading goes through the codec's pool of prepared blocks (`astj5::pool`): before
//! a block enters the cache, its SHA-512Half, the transaction roots and the
//! header chain are checked. The check costs as much as preparing the block,
//! so it runs once, when the segment is written (or by `write_seal` for older
//! segments), and the seal keeps the result: a block whose stored bytes match
//! its digest is prepared without repeating it. A block that doesn't match, or
//! a segment without a seal, is checked in full on every load. The seal is not
//! in the manifest; a damaged one only costs speed. A segment's cache holds up to
//! `BLOCK_BUDGET` bytes of blocks, different blocks are prepared in parallel (at
//! most `PREPARES` at once), and a block wanted by concurrent requests is
//! prepared only once. The cache as a whole holds `COLD_BUDGET` bytes: past
//! that, and past `COLD_OPEN` open segments, the least recently read segments
//! are closed. A request for
//! many ledgers at once (`Cold::ledgers`) reads them block by block on up to
//! `COLD_READERS` threads.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::hash::BuildHasher;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use astraea_journal_codec::{Options, Row, RowView, pack_with_workers, pool::Pool};
use serde_json::{Value, json};
use witness_core::ledger::LedgerHeader;
use witness_core::sha512_half;

use crate::coldpatch;
use crate::ledger::{Change, Ledger, StateChange};

type Res<T> = Result<T, String>;

const KINDS_MAGIC: &[u8; 6] = b"XWCK\x00\x01";
const SEAL_MAGIC: &[u8; 6] = b"XWCS\x00\x01";
const SEAL_LISTS: &[u8; 6] = b"XWCS\x00\x02";
/// The manifest format segments are written in, and the older one with every patch.
const FORMAT: &str = "astraea-cold/2";
const FORMAT_ALL_PATCHES: &str = "astraea-cold/1";
/// Default archive block: at most this many ledgers and exact bytes.
/// The research's canonical profile uses 16 MiB. 4 MiB costs +18.7% in size
/// at the 104 million epoch and +26% on recent history, but a cold read takes
/// 24 ms instead of 118.
/// A ledger larger than the limit gets a block sized to fit it (`write_with`).
pub const BLOCK_LEDGERS: usize = 1024;
pub const BLOCK_RAW: usize = 4 << 20;
/// Blocks are written as JC06: cut into parts of whole ledgers and at most
/// this many exact bytes, each decoded on its own. Reading one transaction
/// then costs one part instead of the whole block.
pub const PART_RAW: usize = 1 << 20;

/// Archive block limit: ledgers and exact bytes, and the part size (0 writes
/// JC05 blocks, decoded whole).
#[derive(Debug, Clone, Copy)]
pub struct BlockLimit {
    pub ledgers: usize,
    pub raw: usize,
    pub part: usize,
}

impl Default for BlockLimit {
    fn default() -> Self {
        BlockLimit {
            ledgers: BLOCK_LEDGERS,
            raw: BLOCK_RAW,
            part: PART_RAW,
        }
    }
}
/// Maximum number of cold segments open at once. One account_tx page over
/// full history touches many segments; with too few open they are closed
/// and reopened on every request. An open segment without cached blocks
/// costs little.
pub const COLD_OPEN: usize = 64;
/// Byte budget for the prepared blocks of all open segments (codec estimate).
/// Shared rather than split per segment: a busy account's page can hold about
/// 400 MB of one segment's blocks, while most open segments hold one or two.
pub const COLD_BUDGET: usize = 4 << 30;
/// Most of the cold cache one segment may hold, and the number of concurrent
/// prepares per segment. A block takes about 10 ms to prepare, and one
/// account_tx page can need dozens of blocks from a single segment, so a
/// segment prepares as many at once as one request reads in parallel. Below
/// what one page needs, a page evicts its own blocks and reading it again costs
/// as much as the first time.
pub const BLOCK_BUDGET: usize = 1 << 30;
pub const PREPARES: usize = COLD_READERS;
/// Threads one `Cold::ledgers` call reads with.
pub const COLD_READERS: usize = 8;
/// Maximum change kinds in a segment: checked before allocating memory.
const MAX_CHANGES: u64 = 1 << 32;

fn io(e: std::io::Error) -> String {
    e.to_string()
}

fn corrupt(what: impl std::fmt::Display) -> String {
    format!("corrupt_history: cold segment: {what}")
}

/// The canonical profile, as in the research's `jointbench encode … canonical`,
/// not `Options::default()`.
pub fn canonical() -> Options {
    Options {
        joint: true,
        adaptive: true,
        chronological: true,
        hash_order: true,
        cached_slots: true,
        recent: false,
        split_shapes: true,
        context_delta: true,
        ..Options::default()
    }
}

/// Where change kinds come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kinds {
    Explicit,
    NotRecorded,
}

impl Kinds {
    fn name(self) -> &'static str {
        match self {
            Kinds::Explicit => "explicit",
            Kinds::NotRecorded => "not_recorded",
        }
    }
}

/// Codec row from a ledger: changes as key and data (empty for a deleted object).
pub fn row_of(l: &Ledger) -> Res<Row> {
    Ok(Row {
        seq: l.header()?.sequence,
        header: l.header.clone(),
        txs: l.transactions.clone(),
        patches: l.changes.iter().map(|c| (c.key, c.data.clone())).collect(),
    })
}

/// Kinds stream: `XWCK\0\1`, mode (1 is explicit, 0 means the source does not
/// distinguish), u32 ledger count, then zstd of (each ledger's change count as a
/// varint, then one kind byte per change, explicit mode only).
fn kinds_bytes(ledgers: &[Ledger], mode: Kinds) -> Res<Vec<u8>> {
    let values = if mode == Kinds::Explicit {
        ledgers.iter().map(|l| l.changes.len()).sum()
    } else {
        0
    };
    let mut body = Vec::with_capacity(values + 2 * ledgers.len());
    for l in ledgers {
        crate::varint::put(&mut body, l.changes.len() as u64);
    }
    for l in ledgers {
        for c in &l.changes {
            if (c.change == Change::Deleted) != c.data.is_empty() {
                return Err(format!(
                    "ledger {}: change kind {:?} does not match the data of object {}",
                    l.header()?.sequence,
                    c.change,
                    hex::encode_upper(c.key)
                ));
            }
            if mode == Kinds::Explicit {
                body.push(c.change as u8);
            }
        }
    }
    let mut out = KINDS_MAGIC.to_vec();
    out.push(u8::from(mode == Kinds::Explicit));
    out.extend((ledgers.len() as u32).to_le_bytes());
    out.extend(zstd::bulk::compress(&body, 19).map_err(io)?);
    Ok(out)
}

/// Parsed kinds stream: where each ledger starts in the stream, and the kinds.
#[derive(Debug)]
struct KindsIndex {
    mode: Kinds,
    starts: Vec<u32>,
    // The three explicit values fit in two bits. The file still holds
    // one byte per change and all of them are checked when opening it.
    packed: Vec<u8>,
}

impl KindsIndex {
    fn values(&self, range: std::ops::Range<usize>) -> impl Iterator<Item = u8> + '_ {
        range.map(|i| (self.packed[i / 4] >> (2 * (i % 4))) & 3)
    }

    fn bytes(&self) -> usize {
        self.starts.capacity() * std::mem::size_of::<u32>() + self.packed.capacity()
    }
}

fn parse_kinds(mut src: impl std::io::BufRead, ledgers: usize) -> Res<KindsIndex> {
    let mut b = [0; 11];
    src.read_exact(&mut b).map_err(corrupt)?;
    if &b[..6] != KINDS_MAGIC {
        return Err(corrupt("change kinds stream: not XWCK"));
    }
    let mode = match b[6] {
        1 => Kinds::Explicit,
        0 => Kinds::NotRecorded,
        _ => return Err(corrupt("kinds stream: mode")),
    };
    let n = u32::from_le_bytes([b[7], b[8], b[9], b[10]]) as usize;
    if n != ledgers {
        return Err(corrupt("kinds stream: ledger count"));
    }
    // Keep the 2 GiB output limit. Stream counts and values directly
    // from the file, without a second copy of either representation.
    const LIMIT: u64 = 1 << 31;
    if ledgers as u64 > LIMIT {
        return Err(corrupt("kinds stream: size"));
    }
    let decoder = zstd::stream::read::Decoder::with_buffer(src).map_err(corrupt)?;
    let mut input = std::io::BufReader::new(decoder.take(LIMIT + 1));
    let mut starts = Vec::new();
    if mode == Kinds::Explicit {
        starts.reserve(ledgers.min(64 << 10) + 1);
        starts.push(0);
    }
    let mut at = 0u64;
    let mut total = 0u64;
    for _ in 0..ledgers {
        let mut raw = [0; 10];
        for byte in &mut raw {
            input
                .read_exact(std::slice::from_mut(byte))
                .map_err(corrupt)?;
            if *byte < 128 {
                break;
            }
        }
        let mut used = 0;
        total = total
            .checked_add(crate::varint::get(&raw, &mut used).map_err(corrupt)?)
            .filter(|t| *t <= MAX_CHANGES)
            .ok_or_else(|| corrupt("kinds stream: too many changes"))?;
        at += used as u64;
        // Without explicit values callers can never request changes.
        if mode == Kinds::Explicit {
            if at + total > LIMIT {
                return Err(corrupt("kinds stream: size"));
            }
            starts.push(total as u32);
        }
    }
    if at > LIMIT {
        return Err(corrupt("kinds stream: size"));
    }
    starts.shrink_to_fit();
    let n = if mode == Kinds::Explicit { total } else { 0 };
    let mut left = n as usize;
    let mut buf = vec![0; left.min(64 << 10)];
    let mut packed = Vec::with_capacity(left.div_ceil(4).min(64 << 10));
    while left > 0 {
        let count = buf.len().min(left);
        let bytes = &mut buf[..count];
        input.read_exact(bytes).map_err(corrupt)?;
        if bytes.iter().any(|k| Change::from_u8(*k).is_none()) {
            return Err(corrupt("kinds stream: length or value"));
        }
        let (groups, tail) = bytes.as_chunks::<4>();
        packed.extend(
            groups
                .iter()
                .map(|[a, b, c, d]| a | b << 2 | c << 4 | d << 6),
        );
        if !tail.is_empty() {
            packed.push(tail.iter().rev().fold(0, |v, k| (v << 2) | k));
        }
        left -= count;
    }
    if input.read(&mut [0]).map_err(corrupt)? != 0 {
        return Err(corrupt("kinds stream: length or value"));
    }
    packed.shrink_to_fit();
    Ok(KindsIndex {
        mode,
        starts,
        packed,
    })
}

pub(crate) fn sync_write(path: &Path, bytes: &[u8]) -> Res<()> {
    let tmp = path.with_extension(format!(
        "{}.tmp",
        path.extension().and_then(|e| e.to_str()).unwrap_or("")
    ));
    let mut f = File::create(&tmp).map_err(io)?;
    f.write_all(bytes).map_err(io)?;
    f.sync_all().map_err(io)?;
    fs::rename(&tmp, path).map_err(io)
}

/// Seal file: `XWCS\0\1` and one digest per block when every block has one,
/// otherwise `XWCS\0\2` and, per block, a u32 count and its digests.
fn seal_bytes(seal: &[Vec<[u8; 32]>]) -> Vec<u8> {
    let lists = seal.iter().any(|d| d.len() != 1);
    let mut out = if lists { SEAL_LISTS } else { SEAL_MAGIC }.to_vec();
    out.extend((seal.len() as u32).to_le_bytes());
    for d in seal {
        if lists {
            out.extend((d.len() as u32).to_le_bytes());
        }
        for x in d {
            out.extend(x);
        }
    }
    out
}

fn parse_seal(b: &[u8]) -> Option<Vec<Vec<[u8; 32]>>> {
    let u32_at = |b: &[u8]| Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?) as usize);
    if let Some(rest) = b.strip_prefix(SEAL_MAGIC) {
        let n = u32_at(rest)?;
        let body = &rest[4..];
        if body.len() != n.checked_mul(32)? {
            return None;
        }
        return Some(body.as_chunks::<32>().0.iter().map(|d| vec![*d]).collect());
    }
    let rest = b.strip_prefix(SEAL_LISTS)?;
    let n = u32_at(rest)?;
    let mut at = 4;
    let mut out = Vec::with_capacity(n.min(rest.len() / 36));
    for _ in 0..n {
        let k = u32_at(rest.get(at..)?)?;
        at += 4;
        let body = rest.get(at..at.checked_add(k.checked_mul(32)?)?)?;
        out.push(body.as_chunks::<32>().0.to_vec());
        at += body.len();
    }
    (at == rest.len()).then_some(out)
}

/// The data files a manifest lists, by their position in `names`: the
/// archive and the kinds, and the ASIX2 indexes of an older segment.
fn listed(m: &Value) -> Vec<(usize, &'static str)> {
    let mut v = vec![(0, "astj"), (2, "kinds")];
    if m["files"].get("asix").is_some() {
        v.push((1, "asix"));
    }
    v
}

fn names(dir: &Path, first: u32) -> [PathBuf; 4] {
    ["astj", "asix", "kinds", "json"].map(|e| dir.join(format!("cold-{first:010}.{e}")))
}

/// Identity of a segment or index partition on disk, from its manifest file
/// and its first data file. One replaced under the same first ledger gets
/// new files, so a reload tells it from the one already open without reading
/// it. The data file is part of it because the new one exists next to the old
/// one before the rename and so cannot reuse its inode, while a manifest
/// removed and written again can.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stamp {
    ino: u64,
    len: u64,
    modified: Option<std::time::SystemTime>,
    data: Option<u64>,
}

impl Stamp {
    pub(crate) fn of(manifest: &Path, data: &Path) -> std::io::Result<Stamp> {
        use std::os::unix::fs::MetadataExt;
        let m = fs::metadata(manifest)?;
        Ok(Stamp {
            ino: m.ino(),
            len: m.len(),
            modified: m.modified().ok(),
            data: fs::metadata(data).ok().map(|d| d.ino()),
        })
    }
}

/// Range and kinds mode of a manifest in a format this build reads.
fn manifest_range(m: &Value, name: &str) -> Res<(u32, u32, Kinds)> {
    if ![FORMAT, FORMAT_ALL_PATCHES]
        .map(Value::from)
        .contains(&m["format"])
        || !["ASTJ5", "ASTJ6"].map(Value::from).contains(&m["payload"])
    {
        return Err(corrupt(format!("{name}: unknown format")));
    }
    let num = |k: &str| m[k].as_u64().and_then(|v| u32::try_from(v).ok());
    let (Some(first), Some(last)) = (num("first"), num("last")) else {
        return Err(corrupt(format!("{name}: range")));
    };
    if last
        .checked_sub(first)
        .and_then(|n| n.checked_add(1))
        .is_none()
    {
        return Err(corrupt(format!("{name}: range")));
    }
    let kinds = match m["change_kinds"].as_str() {
        Some("explicit") => Kinds::Explicit,
        Some("not_recorded") => Kinds::NotRecorded,
        _ => return Err(corrupt(format!("{name}: kinds mode"))),
    };
    Ok((first, last, kinds))
}

/// The first file a manifest lists whose size on disk is not the manifest's.
fn mismatch(m: &Value, paths: &[PathBuf; 4]) -> Res<Option<&'static str>> {
    for (i, k) in listed(m) {
        let len = fs::metadata(&paths[i]).map_err(io)?.len();
        if Some(len) != m["files"][k]["bytes"].as_u64() {
            return Ok(Some(k));
        }
    }
    Ok(None)
}

/// The manifest an interrupted `recode` left in its staging directory next to
/// the archive, if the files in place are the ones it describes. Returns the
/// staging directory and the manifest.
fn staged_manifest(paths: &[PathBuf; 4], first: u32, name: &str) -> Option<(PathBuf, Value)> {
    let real = fs::canonicalize(&paths[0]).ok()?;
    let staging = real.parent()?.join(format!(".recode-{first:010}"));
    let bytes = fs::read(&names(&staging, first)[3]).ok()?;
    let m: Value = serde_json::from_slice(&bytes).ok()?;
    let fits = manifest_range(&m, name).is_ok_and(|r| r.0 == first)
        && matches!(mismatch(&m, paths), Ok(None));
    fits.then_some((staging, m))
}

/// Removes a file, and its target if it is a link (published segments are
/// links into the loader's directory). A missing file is not an error.
fn remove_with_link(p: &Path) -> Res<()> {
    if let Ok(real) = fs::canonicalize(p)
        && real != p
    {
        fs::remove_file(&real).map_err(io)?;
    }
    match fs::remove_file(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io(e)),
        _ => Ok(()),
    }
}

/// Writes a segment from consecutive ledgers and publishes it with a manifest.
/// Parse the kinds and compare every staged block to its source while
/// computing the seal. Return the manifest only after publication.
pub fn write(dir: &Path, ledgers: &[Ledger], mode: Kinds) -> Res<Value> {
    write_with(dir, ledgers, mode, BlockLimit::default())
}

/// `write` with a different block limit.
pub fn write_with(dir: &Path, ledgers: &[Ledger], mode: Kinds, limit: BlockLimit) -> Res<Value> {
    let first = ledgers.first().ok_or("empty range")?.header()?.sequence;
    // Keep the existing bodies alive through staged verification. Only the
    // compacted patch lists depend on the archive representation.
    let mut compact = Vec::with_capacity(ledgers.len());
    for (k, ledger) in ledgers.iter().enumerate() {
        let seq = ledger.header()?.sequence;
        if u32::try_from(k).ok().and_then(|n| first.checked_add(n)) != Some(seq) {
            return Err(format!(
                "ledgers out of sequence: at position {k} found {seq}"
            ));
        }
        compact.push((seq, coldpatch::compact_ledger(seq, ledger)));
    }
    let last = compact.last().ok_or("empty range")?.0;
    let changes: usize = ledgers.iter().map(|l| l.changes.len()).sum();
    let rows: Vec<_> = ledgers
        .iter()
        .zip(&compact)
        .map(|(l, (seq, patches))| RowView {
            seq: *seq,
            header: &l.header,
            txs: &l.transactions,
            patches,
        })
        .collect();
    // A ledger larger than the limit (some exceed 4 MiB) is not split: for such a
    // segment the limit is raised to its size; other segments are unaffected.
    let raw = rows.iter().map(RowView::size).max().unwrap_or(0) + 4;
    let limit = BlockLimit {
        raw: limit.raw.max(raw),
        ..limit
    };
    let opt = Options {
        part_raw: limit.part,
        ..canonical()
    };
    // Use at most one spare worker. Oversized ledgers retain the serial
    // memory bound, and concurrent requests never wait for an encoder.
    let helpers = if limit.part > 0 && limit.raw <= BLOCK_RAW {
        crate::limits::read_helpers(1)
    } else {
        None
    };
    let workers = 1 + usize::from(helpers.is_some());
    let (archive, _) = pack_with_workers(&rows, limit.ledgers, limit.raw, opt, workers)?;
    drop(helpers);
    let kinds = kinds_bytes(ledgers, mode)?;
    let k = parse_kinds(&kinds[..], rows.len())?;
    if mode == Kinds::Explicit
        && k.values(0..k.starts[rows.len()] as usize).ne(ledgers
            .iter()
            .flat_map(|l| l.changes.iter().map(|c| c.change as u8)))
    {
        return Err("kinds stream did not round-trip".into());
    }
    drop(k);
    let [pa, _, pk, pm] = names(dir, first);
    let file =
        |b: &[u8]| json!({"bytes": b.len(), "sha512half": hex::encode_upper(sha512_half(b))});
    let manifest = json!({
        "format": FORMAT,
        "payload": if limit.part > 0 { "ASTJ6" } else { "ASTJ5" },
        "profile": "canonical",
        "codec": "astraea-journal-codec 0.1.0 (astraea-journal-sequential-2026-10-27)",
        "first": first,
        "last": last,
        "ledgers": rows.len(),
        "transactions": rows.iter().map(|r| r.txs.len()).sum::<usize>(),
        "changes": changes,
        "blocks": u32::from_le_bytes(archive[8..12].try_into().map_err(|_| "archive header")?),
        "max_block_ledgers": limit.ledgers,
        "max_block_raw_bytes": limit.raw,
        "max_part_raw_bytes": limit.part,
        "change_kinds": mode.name(),
        "files": {
            "astj": file(&archive),
            "kinds": file(&kinds),
        },
    });
    fs::create_dir_all(dir).map_err(io)?;
    // Files are written and checked under `.new` names and renamed into place
    // afterwards, so a failed check never touches a segment already there.
    let (na, nk, ns) = (
        pa.with_extension("astj.new"),
        pk.with_extension("kinds.new"),
        pa.with_extension("seal.new"),
    );
    let stage = || -> Res<()> {
        sync_write(&na, &archive)?;
        sync_write(&nk, &kinds)?;
        drop((archive, kinds));
        // Seal directly from the staged files. Share the spare threads
        // with readers and verify oversized blocks one at a time.
        let max = if limit.raw <= BLOCK_RAW {
            COLD_READERS - 1
        } else {
            0
        };
        let helpers = crate::limits::read_helpers(max);
        let threads = 1 + helpers.as_ref().map_or(0, |p| p.num_permits());
        let seal = Pool::open(&na, 0, 1)
            .and_then(|p| p.seal_against(threads, &rows))
            .map_err(corrupt)?;
        drop(helpers);
        sync_write(&ns, &seal_bytes(&seal))
    };
    if let Err(e) = stage() {
        for p in [&na, &nk, &ns] {
            let _ = fs::remove_file(p);
        }
        return Err(e);
    }
    // Replacing a segment: its manifest goes first, so a crash between the
    // renames leaves no segment rather than a manifest that names other files.
    if fs::symlink_metadata(&pm).is_ok() {
        fs::remove_file(&pm).map_err(io)?;
        File::open(dir).and_then(|d| d.sync_all()).map_err(io)?;
    }
    fs::rename(&na, &pa).map_err(io)?;
    fs::rename(&nk, &pk).map_err(io)?;
    fs::rename(&ns, pa.with_extension("seal")).map_err(io)?;
    let m = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    sync_write(&pm, &m)?;
    File::open(dir).and_then(|d| d.sync_all()).map_err(io)?;
    Ok(manifest)
}

/// Keep at most one repeatedly expanded ledger per open segment. Closing
/// or replacing the segment drops the slot along with the verified pool.
#[derive(Default)]
struct Expanded {
    last: Option<u32>,
    saved: Option<(u32, Arc<crate::history::Transactions>)>,
    bytes: usize,
}

/// An open segment: the block pool and change kinds.
struct Open {
    budget: usize,
    pool: Pool,
    kinds: KindsIndex,
    expanded: Mutex<Expanded>,
}

impl std::fmt::Debug for Open {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Open").finish_non_exhaustive()
    }
}

/// A published cold segment. Files are opened on the first read.
#[derive(Debug)]
pub struct ColdSegment {
    pub first: u32,
    pub last: u32,
    pub kinds: Kinds,
    pub manifest: Value,
    paths: [PathBuf; 4],
    /// The manifest file this segment was read from.
    stamp: Stamp,
    /// Staging directory of an interrupted `recode` whose manifest this
    /// segment was read through; `finish_recode` completes it.
    pending: Option<PathBuf>,
    open: Mutex<Option<Arc<Open>>>,
    changed: Arc<AtomicBool>,
}

impl ColdSegment {
    /// Segments in a directory from their manifests, by ascending first ledger;
    /// overlapping segments are an error.
    pub fn scan(dir: &Path) -> Res<Vec<Arc<ColdSegment>>> {
        ColdSegment::scan_with(dir, &[])
    }

    /// Like `scan`, but segments from `prev` whose manifest file has not
    /// changed are taken as is, without reading the manifest. A segment
    /// replaced under the same first ledger is read again.
    fn scan_with(dir: &Path, prev: &[Arc<ColdSegment>]) -> Res<Vec<Arc<ColdSegment>>> {
        let mut out = Vec::new();
        let entries = match fs::read_dir(dir) {
            Ok(d) => d,
            // No directory yet means no cold history; any other failure must
            // not pass for an empty one.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        };
        for e in entries {
            let p = e.map_err(io)?.path();
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !(name.starts_with("cold-") && name.ends_with(".json")) {
                continue;
            }
            let stamp = match Stamp::of(&p, &p.with_extension("astj")) {
                Ok(s) => s,
                // Removed since the directory was listed: no manifest, no segment.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(io(e)),
            };
            let known = name["cold-".len()..name.len() - ".json".len()]
                .parse::<u32>()
                .ok()
                .and_then(|f| prev.binary_search_by_key(&f, |p| p.first).ok())
                .map(|i| &prev[i])
                .filter(|x| x.stamp == stamp);
            if let Some(x) = known {
                out.push(x.clone());
                continue;
            }
            if let Some(seg) = ColdSegment::load(dir, &p, &name, stamp)? {
                out.push(Arc::new(seg));
            }
        }
        out.sort_by_key(|s| s.first);
        if out.windows(2).any(|w| w[1].first <= w[0].last) {
            return Err(corrupt("segments overlap"));
        }
        Ok(out)
    }

    /// The segment of manifest `p`. `None`, with a warning, when the sizes of
    /// its files match no manifest: one half-replaced or damaged segment does
    /// not keep the rest of the directory from opening.
    fn load(dir: &Path, p: &Path, name: &str, stamp: Stamp) -> Res<Option<ColdSegment>> {
        let read =
            || -> Res<Value> { serde_json::from_slice(&fs::read(p).map_err(io)?).map_err(corrupt) };
        let mut m = read()?;
        let (first, ..) = manifest_range(&m, name)?;
        let paths = names(dir, first);
        let mut pending = None;
        if let Some(k) = mismatch(&m, &paths)? {
            if let Some((staging, staged)) = staged_manifest(&paths, first, name) {
                // `recode` stopped after replacing the archive and before the
                // manifest: the staged manifest describes the files in place.
                tracing::warn!(
                    "{name}: the archive is ahead of its manifest, read through the manifest staged by a recode; if that recode was interrupted, run it again to finish"
                );
                m = staged;
                pending = Some(staging);
            } else {
                // The manifest may have been replaced between reading it and
                // checking the files.
                let again = read()?;
                if manifest_range(&again, name)?.0 != first || mismatch(&again, &paths)?.is_some() {
                    tracing::warn!("{name}: wrong size of file {k}, the segment is skipped");
                    return Ok(None);
                }
                m = again;
            }
        }
        let (_, last, kinds) = manifest_range(&m, name)?;
        Ok(Some(ColdSegment {
            first,
            last,
            kinds,
            manifest: m,
            paths,
            stamp,
            pending,
            open: Mutex::new(None),
            changed: Arc::default(),
        }))
    }

    /// SHA-512Half of all files, checked against the manifest. Expensive on large
    /// segments, so it runs during verification, not on every open.
    pub fn verify_files(&self) -> Res<()> {
        for (i, k) in listed(&self.manifest) {
            let b = fs::read(&self.paths[i]).map_err(io)?;
            if Some(hex::encode_upper(sha512_half(&b)).as_str())
                != self.manifest["files"][k]["sha512half"].as_str()
            {
                return Err(corrupt(format!(
                    "cold-{}.{k}: hash does not match the manifest",
                    self.first
                )));
            }
        }
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Arc<Open>>> {
        self.open.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn is_open(&self) -> bool {
        self.lock().is_some()
    }

    fn seal_path(&self) -> PathBuf {
        self.paths[0].with_extension("seal")
    }

    /// Whether the segment has a seal file.
    pub fn sealed(&self) -> bool {
        self.seal_path().exists()
    }

    /// Checks every block in full and writes the seal next to the archive
    /// file. If the archive is a link, the seal goes next to its target and
    /// gets a link here. Takes effect from the next time the segment is opened.
    pub fn write_seal(&self, threads: usize) -> Res<PathBuf> {
        let seal = Pool::open(&self.paths[0], 0, 1)
            .and_then(|p| p.seal(threads))
            .map_err(corrupt)?;
        let real = fs::canonicalize(&self.paths[0])
            .map_err(io)?
            .with_extension("seal");
        sync_write(&real, &seal_bytes(&seal))?;
        let here = self.seal_path();
        if real != here && fs::symlink_metadata(&here).is_err() {
            std::os::unix::fs::symlink(&real, &here).map_err(io)?;
        }
        Ok(real)
    }

    /// Whether the segment's blocks are JC06 (cut into parts).
    pub fn in_parts(&self) -> bool {
        self.manifest["payload"] == "ASTJ6"
    }

    /// Whether the segment stores only the patches the metadata doesn't give.
    pub fn patches_derived(&self) -> bool {
        self.manifest["format"] == FORMAT
    }

    /// Ledger `seq` as written: transactions and every patch.
    fn whole_row(&self, o: &Open, seq: u32) -> Res<Row> {
        let mut row = o.pool.ledger(seq).map_err(corrupt)?;
        row.patches = coldpatch::restore(&row.txs, row.seq, &row.patches).map_err(corrupt)?;
        Ok(row)
    }

    /// Writes the segment again in the current format, with JC06 blocks of at most
    /// `part` exact bytes per part, next to the archive (the target of a link). The ledgers,
    /// indexes and change kinds come out the same, which is checked; the
    /// archive, seal and manifest are then replaced, each by rename. A reader
    /// that has the segment open keeps the old archive; one that opens it
    /// between the renames finds a seal that doesn't match and checks blocks
    /// in full. A run that stops between the renames leaves the new manifest in
    /// the staging directory; the segment is then read through it (`load`) and
    /// the next run finishes the swap. Returns the new manifest.
    pub fn recode(&self, part: usize) -> Res<Value> {
        if self.finish_recode()? {
            return Ok(self.manifest.clone());
        }
        let o = self.opened(BLOCK_BUDGET)?;
        let mut ledgers = Vec::with_capacity((self.last - self.first + 1) as usize);
        for seq in self.first..=self.last {
            ledgers.push(if self.kinds == Kinds::Explicit {
                self.read(&o, seq, true)?
            } else {
                // Kinds are not recorded: written the same way as the loader does.
                let row = self.whole_row(&o, seq)?;
                Ledger {
                    header: row.header,
                    transactions: row.txs,
                    changes: row
                        .patches
                        .into_iter()
                        .map(|(key, data)| StateChange {
                            key,
                            change: if data.is_empty() {
                                Change::Deleted
                            } else {
                                Change::Modified
                            },
                            data,
                        })
                        .collect(),
                }
            });
        }
        drop(o);
        let real = fs::canonicalize(&self.paths[0]).map_err(io)?;
        let dir = real.parent().ok_or("archive without a directory")?;
        let staging = dir.join(format!(".recode-{:010}", self.first));
        let _ = fs::remove_dir_all(&staging);
        let limit = BlockLimit {
            ledgers: self.manifest["max_block_ledgers"]
                .as_u64()
                .map_or(BLOCK_LEDGERS, |n| n as usize),
            raw: self.manifest["max_block_raw_bytes"]
                .as_u64()
                .map_or(BLOCK_RAW, |n| n as usize),
            part,
        };
        let m = write_with(&staging, &ledgers, self.kinds, limit)?;
        drop(ledgers);
        let [na, _, nk, _] = names(&staging, self.first);
        if fs::read(&nk).map_err(io)? != fs::read(&self.paths[2]).map_err(io)? {
            let _ = fs::remove_dir_all(&staging);
            return Err(corrupt(format!(
                "{}: recoding changed it",
                self.paths[2].display()
            )));
        }
        fs::rename(&na, &real).map_err(io)?;
        // On disk before the manifest is replaced: a crash must not keep the
        // new manifest and lose the new archive.
        File::open(dir).and_then(|d| d.sync_all()).map_err(io)?;
        self.install_staged(&staging, &real)?;
        Ok(m)
    }

    /// Second half of a recode, after the archive `real` was replaced: moves the
    /// seal and the manifest out of `staging` and removes it.
    fn install_staged(&self, staging: &Path, real: &Path) -> Res<()> {
        let [na, _, _, nm] = names(staging, self.first);
        let dir = real.parent().ok_or("archive without a directory")?;
        let seal = real.with_extension("seal");
        let staged_seal = na.with_extension("seal");
        // Already moved if an earlier run stopped right after it.
        if staged_seal.exists() {
            fs::rename(&staged_seal, &seal).map_err(io)?;
        }
        if seal != self.seal_path() && fs::symlink_metadata(self.seal_path()).is_err() {
            std::os::unix::fs::symlink(&seal, self.seal_path()).map_err(io)?;
        }
        let manifest = fs::canonicalize(&self.paths[3]).map_err(io)?;
        fs::rename(&nm, &manifest).map_err(io)?;
        File::open(dir).and_then(|d| d.sync_all()).map_err(io)?;
        fs::remove_dir_all(staging).map_err(io)?;
        // The new manifest no longer lists the ASIX2 indexes.
        remove_with_link(&self.paths[1])?;
        self.close();
        Ok(())
    }

    /// Finishes a recode that stopped after the archive was replaced and
    /// before the manifest was. Only a segment read through the staged
    /// manifest has one to finish; returns whether it did.
    pub fn finish_recode(&self) -> Res<bool> {
        let Some(staging) = &self.pending else {
            return Ok(false);
        };
        if !names(staging, self.first)[3].exists() {
            return Ok(false);
        }
        let real = fs::canonicalize(&self.paths[0]).map_err(io)?;
        self.install_staged(staging, &real)?;
        Ok(true)
    }

    /// Removes the ASIX2 indexes of a segment written before 0.3: the
    /// manifest is replaced first (via a temporary file and rename), then the
    /// file, so a crash in between leaves only an unlisted file behind.
    /// Returns the bytes freed; 0 if the segment has none.
    pub fn drop_index(&self) -> Res<u64> {
        if self.manifest["files"].get("asix").is_none() {
            return Ok(0);
        }
        let bytes = self.manifest["files"]["asix"]["bytes"]
            .as_u64()
            .unwrap_or(0);
        let mut m = self.manifest.clone();
        if let Some(files) = m["files"].as_object_mut() {
            files.remove("asix");
        }
        let real = fs::canonicalize(&self.paths[3]).map_err(io)?;
        let tmp = real.with_extension("json.tmp");
        sync_write(
            &tmp,
            &serde_json::to_vec_pretty(&m).map_err(|e| e.to_string())?,
        )?;
        fs::rename(&tmp, &real).map_err(io)?;
        if let Some(dir) = real.parent() {
            File::open(dir).and_then(|d| d.sync_all()).map_err(io)?;
        }
        remove_with_link(&self.paths[1])?;
        Ok(bytes)
    }

    /// Closes the files and frees the block cache; reads in progress finish.
    pub fn close(&self) {
        *self.lock() = None;
        self.changed.store(true, Ordering::Release);
    }

    /// Bytes of prepared blocks in the cache (codec estimate).
    pub fn cached_bytes(&self) -> usize {
        self.lock().as_ref().map_or(0, |o| {
            o.pool.cached_bytes()
                + o.kinds.bytes()
                + o.expanded.lock().unwrap_or_else(|p| p.into_inner()).bytes
        })
    }

    fn opened(&self, budget: usize) -> Res<Arc<Open>> {
        let mut g = self.lock();
        if let Some(o) = g.as_ref()
            && o.budget <= budget
        {
            return Ok(o.clone());
        }
        let mut fresh = self.open_files(budget)?;
        fresh.pool.watch_size(self.changed.clone());
        let o = Arc::new(fresh);
        *g = Some(o.clone());
        Ok(o)
    }

    fn open_files(&self, budget: usize) -> Res<Open> {
        let mut pool = Pool::open(&self.paths[0], budget, PREPARES).map_err(corrupt)?;
        // Without a usable seal every block is checked in full, as before.
        if let Some(seal) = fs::read(self.seal_path()).ok().and_then(|b| parse_seal(&b)) {
            let _ = pool.set_seal(seal);
        }
        if pool.first() != Some(self.first) || pool.last() != Some(self.last) {
            return Err(corrupt("archive range does not match the manifest"));
        }
        let ledgers = (self.last - self.first + 1) as usize;
        let source = File::open(&self.paths[2]).map_err(io)?;
        let kinds = parse_kinds(std::io::BufReader::new(source), ledgers)?;
        if kinds.mode != self.kinds {
            return Err(corrupt("kinds mode does not match the manifest"));
        }
        Ok(Open {
            budget,
            pool,
            kinds,
            expanded: Mutex::default(),
        })
    }

    /// Ledger `seq`: header and transactions, plus changes if
    /// `with_changes` (requires explicit kinds).
    pub fn ledger(&self, seq: u32, with_changes: bool) -> Res<Ledger> {
        self.check(seq, with_changes)?;
        let o = self.opened(BLOCK_BUDGET)?;
        self.read(&o, seq, with_changes)
    }

    fn check(&self, seq: u32, with_changes: bool) -> Res<()> {
        if seq < self.first || seq > self.last {
            return Err(format!(
                "ledger {seq} is outside cold segment {}",
                self.first
            ));
        }
        if with_changes && self.kinds == Kinds::NotRecorded {
            return Err(format!(
                "ledger {seq}: the cold segment's source does not distinguish created from modified objects, so changes are not served"
            ));
        }
        Ok(())
    }

    fn header(&self, o: &Open, seq: u32) -> Res<Vec<u8>> {
        let raw = o.pool.header(seq).map_err(corrupt)?;
        Self::check_header(&raw, seq)?;
        Ok(raw)
    }

    fn check_header(raw: &[u8], seq: u32) -> Res<()> {
        let got = LedgerHeader::parse(raw).map_err(corrupt)?.sequence;
        if got != seq {
            return Err(corrupt(format!("at position {seq} found ledger {got}")));
        }
        Ok(())
    }

    /// Header of ledger `seq` and its transactions with the given
    /// TransactionIndex values, without changes.
    fn read_txs(
        &self,
        o: &Open,
        seq: u32,
        indexes: impl ExactSizeIterator<Item = u32>,
    ) -> Res<Ledger> {
        crate::limits::check()?;
        let row = o
            .pool
            .txs_with_indices(seq, indexes, crate::limits::check)
            .map_err(|e| {
                if e == crate::limits::EXCEEDED {
                    e
                } else {
                    corrupt(e)
                }
            })?;
        let (header, transactions) = (row.header, row.txs);
        Self::check_header(&header, seq)?;
        Ok(Ledger {
            header,
            transactions,
            changes: Vec::new(),
        })
    }

    fn read(&self, o: &Open, seq: u32, with_changes: bool) -> Res<Ledger> {
        // Patches are decoded only when changes are asked for: they outweigh
        // the transactions and API reads don't need them.
        let row = if with_changes {
            self.whole_row(o, seq)?
        } else {
            o.pool.ledger_txs(seq).map_err(corrupt)?
        };
        if row.seq != seq {
            return Err(corrupt(format!(
                "at position {seq} found ledger {}",
                row.seq
            )));
        }
        let changes = if with_changes {
            let i = (seq - self.first) as usize;
            let (a, b) = (o.kinds.starts[i] as usize, o.kinds.starts[i + 1] as usize);
            if b - a != row.patches.len() {
                return Err(corrupt(format!(
                    "ledger {seq}: kind count does not match the changes"
                )));
            }
            row.patches
                .into_iter()
                .zip(o.kinds.values(a..b))
                .map(|((key, data), k)| {
                    let change = Change::from_u8(k).ok_or_else(|| corrupt("change kind"))?;
                    if (change == Change::Deleted) != data.is_empty() {
                        return Err(corrupt(format!(
                            "ledger {seq}: kind does not match the data"
                        )));
                    }
                    Ok(StateChange { key, change, data })
                })
                .collect::<Res<Vec<_>>>()?
        } else {
            Vec::new()
        };
        Ok(Ledger {
            header: row.header,
            transactions: row.txs,
            changes,
        })
    }
}

/// A ledger's header and its state patches: key and object, empty if deleted.
pub type LedgerPatches = (Vec<u8>, Vec<([u8; 32], Vec<u8>)>);

type LedgerBatch = Res<Vec<(u32, Ledger)>>;
type ReadWork = Arc<dyn Fn() -> LedgerBatch + Send + Sync>;
struct PageRead {
    deadline: Option<std::time::Instant>,
    work: ReadWork,
    reply: std::sync::mpsc::Sender<LedgerBatch>,
}

/// Each channel belongs to one reader. A caller holds its lane until
/// the reply arrives. Busy lanes are skipped, never queued behind.
/// The last generation drops the senders, allowing all helpers to exit.
#[derive(Debug, Default)]
struct Readers {
    lanes: [Mutex<Option<std::sync::mpsc::Sender<PageRead>>>; COLD_READERS - 1],
}
impl Readers {
    fn spawn() -> Option<std::sync::mpsc::Sender<PageRead>> {
        let (tx, rx) = std::sync::mpsc::channel::<PageRead>();
        std::thread::Builder::new()
            .name("cold-reader".into())
            .spawn(move || {
                for task in rx {
                    let _guard = crate::limits::start_at(task.deadline);
                    let _ = task.reply.send((task.work)());
                }
            })
            .ok()?;
        Some(tx)
    }
    fn read<V>(
        &self,
        n: usize,
        capacity: usize,
        work: ReadWork,
        mut item: impl FnMut((u32, Ledger)) -> (u32, V),
    ) -> Res<HashMap<u32, V>> {
        let deadline = crate::limits::current();
        let (reply, receive) = std::sync::mpsc::channel();
        let mut active = Vec::with_capacity(n);
        for lane in &self.lanes {
            if active.len() == n {
                break;
            }
            let Ok(mut slot) = lane.try_lock() else {
                continue;
            };
            if slot.is_none() {
                *slot = Self::spawn();
            }
            let Some(tx) = slot.as_ref() else {
                continue;
            };
            let request = PageRead {
                deadline,
                work: work.clone(),
                reply: reply.clone(),
            };
            if tx.send(request).is_ok() {
                active.push(slot);
            } else {
                *slot = None;
            }
        }
        drop(reply);
        let own = work();
        let mut out = HashMap::with_capacity(capacity);
        let mut error = None;
        let mut finished = 0;
        for part in receive {
            finished += 1;
            match part {
                Ok(rows) => out.extend(rows.into_iter().map(&mut item)),
                Err(e) => error = Some(e),
            }
        }
        if finished != active.len() {
            return Err("cold reader panicked".into());
        }
        out.extend(own?.into_iter().map(item));
        error.map_or(Ok(out), Err)
    }
}

/// All generations use this entry under the same open-list lock. A hit
/// on a different segment needs no pool or expansion locks here.
#[derive(Debug)]
struct Recent {
    segment: Arc<ColdSegment>,
    bytes: usize,
}
impl Recent {
    fn weight(&mut self) -> usize {
        if self.segment.changed.load(Ordering::Acquire) {
            // Clear first. A concurrent resize will set it again.
            self.segment.changed.store(false, Ordering::Relaxed);
            self.bytes = self.segment.cached_bytes();
        }
        self.bytes
    }
}

pub(crate) type TransactionPage = HashMap<u32, crate::history::Transactions>;

/// Pages hold only checked input bytes. RPC filtering, marker calculation,
/// TransactionIndex checks and serialization still run on every request.
#[derive(Debug)]
struct CachedPage {
    sources: Box<[Weak<Open>]>,
    key: Box<[(u32, u32)]>,
    rows: Arc<TransactionPage>,
    bytes: usize,
}

impl CachedPage {
    fn matches(&self, wants: &[(u32, u32)], sources: &[Weak<Open>]) -> bool {
        &*self.key == wants
            && self.sources.len() == sources.len()
            && self.sources.iter().zip(sources).all(|(a, b)| a.ptr_eq(b))
    }
}

#[derive(Debug, Default)]
struct Pages {
    recent: VecDeque<CachedPage>,
    bytes: usize,
    hash: std::collections::hash_map::RandomState,
    seen: [u64; 32],
    next: usize,
}

impl Pages {
    fn admit(&mut self, wants: &[(u32, u32)]) -> bool {
        let tag = self.hash.hash_one(wants) | 1;
        if self.seen.contains(&tag) {
            return true;
        }
        self.seen[self.next] = tag;
        self.next = (self.next + 1) % self.seen.len();
        false
    }
}

/// Cold segments of a directory, with a budget for open ones.
#[derive(Debug)]
pub struct Cold {
    segments: Vec<Arc<ColdSegment>>,
    /// Open segments, most recent last. Shared by all generations from
    /// `open_with`: readers still holding an older generation spend
    /// the same budget and close the same segments.
    recent: Arc<Mutex<VecDeque<Recent>>>,
    readers: Arc<Readers>,
    pages: Arc<Mutex<Pages>>,
    /// How many segments may be open at once (`COLD_OPEN`).
    open_limit: usize,
    /// Bytes of prepared blocks all open segments may hold (`COLD_BUDGET`).
    cache_budget: usize,
}

impl Default for Cold {
    fn default() -> Self {
        Cold {
            segments: Vec::new(),
            recent: Arc::default(),
            readers: Arc::default(),
            pages: Arc::default(),
            open_limit: COLD_OPEN,
            cache_budget: COLD_BUDGET,
        }
    }
}

impl Cold {
    pub fn open(dir: &Path) -> Res<Cold> {
        Cold::open_with(dir, &Cold::default())
    }

    /// Like `open`, but segments from `prev` carry over as is, with their open
    /// files, block cache and place in the open budget.
    pub fn open_with(dir: &Path, prev: &Cold) -> Res<Cold> {
        Ok(Cold {
            segments: ColdSegment::scan_with(dir, &prev.segments)?,
            recent: prev.recent.clone(),
            readers: prev.readers.clone(),
            pages: prev.pages.clone(),
            open_limit: prev.open_limit,
            cache_budget: prev.cache_budget,
        })
    }

    pub fn segments(&self) -> &[Arc<ColdSegment>] {
        &self.segments
    }

    /// Whether `other` holds exactly the same open segments, as after an
    /// `open_with` that found nothing new or replaced.
    pub fn same_segments(&self, other: &Cold) -> bool {
        self.segments.len() == other.segments.len()
            && self
                .segments
                .iter()
                .zip(&other.segments)
                .all(|(a, b)| Arc::ptr_eq(a, b))
    }

    pub fn first(&self) -> Option<u32> {
        self.segments.first().map(|s| s.first)
    }

    pub fn last(&self) -> Option<u32> {
        self.segments.last().map(|s| s.last)
    }

    pub fn contains(&self, seq: u32) -> bool {
        self.find(seq).is_some()
    }

    fn find(&self, seq: u32) -> Option<usize> {
        let i = self
            .segments
            .partition_point(|s| s.first <= seq)
            .checked_sub(1)?;
        (seq <= self.segments[i].last).then_some(i)
    }

    /// Same segments with a different open limit (tests use a small one).
    pub fn with_open_limit(mut self, n: usize) -> Cold {
        self.open_limit = n.max(1);
        self
    }

    /// Same segments with a different budget for the whole block cache.
    pub fn with_cache_budget(mut self, bytes: usize) -> Cold {
        self.cache_budget = bytes;
        self.pages = Arc::default();
        self
    }

    fn read_one<T>(
        &self,
        seq: u32,
        with_changes: bool,
        read: impl FnOnce(&ColdSegment, &Open) -> Res<T>,
    ) -> Res<Option<T>> {
        let Some(i) = self.find(seq) else {
            return Ok(None);
        };
        self.segments[i].check(seq, with_changes)?;
        let (seg, o) = self.open_segment(i)?;
        read(seg, &o).map(Some)
    }

    /// A ledger from the cold history; `None` if it is not here. Without
    /// changes only the header and transactions are decoded.
    pub fn ledger(&self, seq: u32, with_changes: bool) -> Res<Option<Ledger>> {
        self.read_one(seq, with_changes, |seg, o| seg.read(o, seq, with_changes))
    }

    /// A one-pass index build gets its own single-block reader. Do not
    /// fill or evict the server's cache as the builder traverses a range.
    pub(crate) fn scan_transactions(
        &self,
        first: u32,
        last: u32,
        mut visit: impl FnMut(u32, Row, Vec<[u8; 32]>) -> Res<()>,
    ) -> Res<()> {
        let mut next = first;
        while next <= last {
            let seg = self
                .find(next)
                .map(|i| &self.segments[i])
                .ok_or_else(|| format!("ledger {next} is not in the cold history"))?;
            let reader = seg.open_files(0)?;
            let end = seg.last.min(last);
            for seq in next..=end {
                let (row, ids) = reader.pool.ledger_with_ids(seq).map_err(corrupt)?;
                if row.seq != seq || row.txs.len() != ids.len() {
                    return Err(corrupt("indexed ledger extent"));
                }
                visit(seq, row, ids)?;
            }
            if end == last {
                break;
            }
            next = end + 1;
        }
        Ok(())
    }

    pub(crate) fn expanded(&self, seq: u32) -> Res<Option<Arc<crate::history::Transactions>>> {
        self.read_one(seq, false, |seg, o| {
            crate::limits::check()?;
            let save = {
                let mut slot = o.expanded.lock().unwrap_or_else(|p| p.into_inner());
                if let Some((id, data)) = &slot.saved
                    && *id == seq
                {
                    return Ok(data.clone());
                }
                slot.last.replace(seq) == Some(seq)
            };
            let (row, ids) = o.pool.ledger_with_ids(seq).map_err(corrupt)?;
            if row.seq != seq
                || LedgerHeader::parse(&row.header).map_err(corrupt)?.sequence != seq
                || row.txs.len() != ids.len()
            {
                return Err(corrupt("indexed ledger extent"));
            }
            let mut order = Vec::with_capacity(ids.len());
            // Account for owned buffers and the sort order as we walk
            // the IDs. One-off historical scans never retain these rows.
            let mut weight = row.header.capacity()
                + row.txs.capacity() * std::mem::size_of::<(Vec<u8>, Vec<u8>)>()
                + order.capacity() * std::mem::size_of::<([u8; 32], u32)>();
            for (pos, (id, (tx, meta))) in ids.into_iter().zip(&row.txs).enumerate() {
                crate::limits::check()?;
                weight += tx.capacity() + meta.capacity();
                order.push((id, pos as u32));
            }
            order.sort_unstable();
            let data = Arc::new(crate::history::Transactions::Indexed(
                Ledger {
                    header: row.header,
                    transactions: row.txs,
                    changes: Vec::new(),
                },
                order,
            ));
            if save && weight <= (1 << 20).min(o.budget / 16) {
                let old = {
                    let mut slot = o.expanded.lock().unwrap_or_else(|p| p.into_inner());
                    slot.bytes = weight;
                    seg.changed.store(true, Ordering::Release);
                    slot.saved.replace((seq, data.clone()))
                };
                drop(old);
            }
            Ok(data)
        })
    }

    pub(crate) fn tx_ids(&self, seq: u32) -> Res<Option<Vec<[u8; 32]>>> {
        self.read_one(seq, false, |_, o| o.pool.checked_ids(seq).map_err(corrupt))
    }

    pub(crate) fn at_index(&self, seq: u32, index: u32) -> Res<Option<Ledger>> {
        self.read_one(seq, false, |seg, o| {
            seg.read_txs(o, seq, std::iter::once(index))
        })
    }

    /// XTXH addresses transactions by storage position, not TransactionIndex.
    /// Check the header just as for an index lookup. The caller must still
    /// compare the full transaction hash before using a candidate.
    pub(crate) fn candidate(
        &self,
        seq: u32,
        pos: u32,
    ) -> Res<Option<astraea_journal_codec::pool::TxAt>> {
        self.read_one(seq, false, |_, o| {
            let t = o.pool.tx_with_header(seq, pos as usize).map_err(corrupt)?;
            ColdSegment::check_header(&t.header, seq)?;
            Ok(t)
        })
    }

    /// Header and state patches of a cold ledger, without transactions or
    /// change kinds; `None` if it is not here. A patch with empty data deletes
    /// the object. A source without kinds has these too, but nothing has checked
    /// them against `AccountHash`: that is for the caller (`coldreplay`).
    pub fn patches(&self, seq: u32) -> Res<Option<LedgerPatches>> {
        let Some(i) = self.find(seq) else {
            return Ok(None);
        };
        let (seg, o) = self.open_segment(i)?;
        let row = seg.whole_row(&o, seq)?;
        if row.seq != seq {
            return Err(corrupt(format!(
                "at position {seq} found ledger {}",
                row.seq
            )));
        }
        Ok(Some((row.header, row.patches)))
    }

    /// Header of a cold ledger alone; `None` if it is not here.
    pub fn header(&self, seq: u32) -> Res<Option<Vec<u8>>> {
        self.read_one(seq, false, |seg, o| seg.header(o, seq))
    }

    /// Several ledgers without changes; those not in cold history are left
    /// out. Ledgers of one block go to one reader, so the block is prepared
    /// once, and different blocks are read on up to `COLD_READERS` threads.
    pub fn ledgers(&self, seqs: &[u32]) -> Res<HashMap<u32, Ledger>> {
        self.grouped(
            seqs,
            |&s| s,
            |seg, o, seq, _| seg.read(o, seq, false),
            std::convert::identity,
        )
    }

    /// Ledgers holding only the transactions asked for, by ledger and
    /// TransactionIndex, and their headers. Missing indices are left out.
    pub fn transactions(&self, wants: &[(u32, u32)]) -> Res<HashMap<u32, Ledger>> {
        self.transaction_rows(wants, std::convert::identity)
    }

    // Convert rows on the receiving thread, directly into the caller's
    // output map. A one-off scan never needs a second page of hash slots.
    fn transaction_rows<V>(
        &self,
        wants: &[(u32, u32)],
        wrap: impl FnMut(Ledger) -> V,
    ) -> Res<HashMap<u32, V>> {
        self.grouped(
            wants,
            |&(s, _)| s,
            |seg, o, seq, group| seg.read_txs(o, seq, group.iter().map(|&(_, index)| index)),
            wrap,
        )
    }

    /// Capture open file identities before decoding. The cache holds no
    /// files open. Closing, replacing or losing even one segment is a miss.
    fn page_sources(&self, wants: &[(u32, u32)]) -> Option<Vec<Weak<Open>>> {
        let mut last: Option<&ColdSegment> = None;
        let mut sources = Vec::new();
        for &(seq, _) in wants {
            if last.is_some_and(|s| (s.first..=s.last).contains(&seq)) {
                continue;
            }
            let segment = &self.segments[self.find(seq)?];
            sources.push(Arc::downgrade(segment.lock().as_ref()?));
            last = Some(segment);
        }
        Some(sources)
    }

    /// Only repeated requests with the same ordered list of positions
    /// and the same set of open files can share a decoded page.
    pub(crate) fn transaction_page(&self, wants: &[(u32, u32)]) -> Res<Arc<TransactionPage>> {
        crate::limits::check()?;
        let budget = (self.cache_budget / 512).min(8 << 20);
        let mut save = None;
        if budget > 0 && (8..=1000).contains(&wants.len()) {
            let sources = self.page_sources(wants);
            let mut pages = self.pages.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(ref group) = sources
                && let Some(at) = pages.recent.iter().position(|p| p.matches(wants, group))
            {
                pages.recent.swap(0, at);
                return Ok(pages.recent[0].rows.clone());
            }
            if pages.admit(wants) {
                save = sources;
            }
        }
        let mut bytes =
            std::mem::size_of_val(wants) + save.as_deref().map_or(0, std::mem::size_of_val);
        let mut count = 0;
        let rows = Arc::new(self.transaction_rows(wants, |l| {
            if save.is_some() {
                count += l.transactions.len();
                bytes += l.header.capacity()
                    + l.transactions.capacity() * std::mem::size_of::<(Vec<u8>, Vec<u8>)>();
                for (tx, meta) in &l.transactions {
                    bytes += tx.capacity() + meta.capacity();
                }
            }
            crate::history::Transactions::Owned(l)
        })?);
        bytes += rows.capacity() * std::mem::size_of::<(u32, crate::history::Transactions)>();
        if let Some(sources) = save
            && count == wants.len()
            && bytes <= budget.min(1 << 20)
        {
            let entry = CachedPage {
                sources: sources.into_boxed_slice(),
                key: wants.into(),
                rows: rows.clone(),
                bytes,
            };
            let mut retired = Vec::new();
            let mut pages = self.pages.lock().unwrap_or_else(|p| p.into_inner());
            if !pages
                .recent
                .iter()
                .any(|p| p.matches(wants, &entry.sources))
            {
                while pages.bytes + bytes > budget || pages.recent.len() >= 32 {
                    let Some(old) = pages.recent.pop_back() else {
                        break;
                    };
                    pages.bytes -= old.bytes;
                    retired.push(old);
                }
                pages.bytes += bytes;
                pages.recent.push_front(entry);
            }
        }
        Ok(rows)
    }

    /// Split one ordered slice into blocks and then into ledgers. Keep the
    /// original order of requests for the same ledger, even on reverse pages.
    fn grouped<T: Copy + Send + Sync + 'static, V>(
        &self,
        requests: &[T],
        key: impl Fn(&T) -> u32 + Copy + Send + Sync + 'static,
        read: impl Fn(&ColdSegment, &Open, u32, &[T]) -> Res<Ledger> + Copy + Send + Sync + 'static,
        mut wrap: impl FnMut(Ledger) -> V,
    ) -> Res<HashMap<u32, V>> {
        let Some(first) = requests.first() else {
            return Ok(HashMap::new());
        };
        crate::limits::check()?;
        let seq = key(first);
        if requests.iter().all(|r| key(r) == seq) {
            let ledger = self.read_one(seq, false, |seg, o| read(seg, o, seq, requests))?;
            return Ok(ledger.into_iter().map(|l| (seq, wrap(l))).collect());
        }
        let mut requests = requests.to_vec();
        requests.sort_by_key(&key);
        let mut run = |rows| self.read_sorted(rows, key, read, &mut wrap);
        if self.segments.len() <= self.open_limit || requests.len() <= self.open_limit {
            return run(requests);
        }

        // Reading a page wider than the open set in ascending order would
        // close the next segment just before using it on each pass. Group
        // resident segments first. This is only a hint, and read_sorted
        // still acquires the files and checks every selected ledger.
        let mut parts = Vec::new();
        let mut tail = &requests[..];
        while let Some(first) = tail.first() {
            crate::limits::check()?;
            let Some(i) = self.find(key(first)) else {
                tail = &tail[1..];
                continue;
            };
            let end = self.segments[i].last;
            let (here, rest) = tail.split_at(tail.partition_point(|r| key(r) <= end));
            parts.push((i, here));
            tail = rest;
        }
        if parts.len() <= self.open_limit {
            return run(requests);
        }
        let (ready, pending): (Vec<_>, Vec<_>) = parts
            .into_iter()
            .partition(|(i, _)| self.segments[*i].is_open());
        // Each batch is still sorted, and a ledger never crosses a batch
        // boundary. Drop its temporary file handles before opening more.
        let n = self.open_limit.max(COLD_READERS);
        let mut output = HashMap::new();
        for batch in ready.chunks(n).chain(pending.chunks(n)) {
            crate::limits::check()?;
            let rows = batch
                .iter()
                .flat_map(|(_, slice)| slice.iter().copied())
                .collect();
            output.extend(run(rows)?);
        }
        Ok(output)
    }

    fn read_sorted<T: Copy + Send + Sync + 'static, V>(
        &self,
        requests: Vec<T>,
        key: impl Fn(&T) -> u32 + Send + Sync + 'static,
        read: impl Fn(&ColdSegment, &Open, u32, &[T]) -> Res<Ledger> + Send + Sync + 'static,
        mut wrap: impl FnMut(Ledger) -> V,
    ) -> Res<HashMap<u32, V>> {
        let count = requests.len();
        let mut tail = &requests[..];
        let mut groups = Vec::new();
        let mut ledgers = 0;
        while let Some(first) = tail.first() {
            crate::limits::check()?;
            let Some(i) = self.find(key(first)) else {
                tail = &tail[1..];
                continue;
            };
            let (seg, o) = self.open_segment(i)?;
            let base = count - tail.len();
            let (here, rest) = tail.split_at(tail.partition_point(|r| key(r) <= seg.last));
            tail = rest;
            let mut from = 0;
            let mut block = None;
            let mut k = 0;
            for group in here.chunk_by(|a, b| key(a) == key(b)) {
                crate::limits::check()?;
                let id = o.pool.block_id(key(&group[0])).map_err(corrupt)?;
                if block.replace(id).is_some_and(|prev| prev != id) {
                    groups.push((seg.clone(), o.clone(), base + from..base + k));
                    from = k;
                }
                ledgers += 1;
                k += group.len();
            }
            groups.push((seg.clone(), o, base + from..base + here.len()));
        }
        let max = groups.len().min(COLD_READERS).saturating_sub(1);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let worker = move || -> LedgerBatch {
            let mut got = Vec::new();
            loop {
                let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some((seg, o, range)) = groups.get(k) else {
                    return Ok(got);
                };
                for group in requests[range.clone()].chunk_by(|a, b| key(a) == key(b)) {
                    crate::limits::check()?;
                    let seq = key(&group[0]);
                    got.push((seq, read(seg, o, seq, group)?));
                }
            }
        };
        let item = |(seq, ledger)| (seq, wrap(ledger));
        let Some(helpers) = crate::limits::read_helpers(max) else {
            return Ok(worker()?.into_iter().map(item).collect());
        };
        self.readers
            .read(helpers.num_permits(), ledgers, Arc::new(worker), item)
    }

    fn open_segment(&self, i: usize) -> Res<(&Arc<ColdSegment>, Arc<Open>)> {
        let seg = &self.segments[i];
        // Open budget: a slot is freed and the segment is opened under the
        // shared lock, before reading, so there are never more than `COLD_OPEN` open.
        // The read itself happens outside the lock; reads already running on a closed
        // segment finish with their own instance. Then the byte budget: while the
        // cache as a whole is over it, the least recently read segments other than
        // this one are closed.
        let o = {
            let mut r = self.recent.lock().unwrap_or_else(|p| p.into_inner());
            let existing = r
                .iter()
                .rposition(|s| Arc::ptr_eq(&s.segment, seg))
                .and_then(|i| r.remove(i));
            while r.len() >= self.open_limit {
                match r.pop_front() {
                    Some(s) => s.segment.close(),
                    None => break,
                }
            }
            let o = match seg.opened(self.cache_budget.min(BLOCK_BUDGET)) {
                Ok(o) => o,
                Err(err) => {
                    // Reopening under a smaller budget can fail. Keep the
                    // previous pool accounted for until it is closed.
                    if let Some(entry) = existing {
                        r.push_back(entry);
                    }
                    return Err(err);
                }
            };
            // Attaching the observer marks a new pool dirty.
            r.push_back(existing.unwrap_or_else(|| Recent {
                segment: seg.clone(),
                bytes: 0,
            }));
            if r.len() > 1 {
                let mut total = r.iter_mut().map(Recent::weight).sum::<usize>();
                while total > self.cache_budget && r.len() > 1 {
                    let Some(s) = r.pop_front() else { break };
                    total -= s.bytes;
                    s.segment.close();
                }
            }
            o
        };
        Ok((seg, o))
    }

    /// How many segments are open right now. Counted under the same lock that
    /// guards closing and opening segments; otherwise the count could see
    /// a closing segment and a freshly opened one at the same time.
    pub fn open_count(&self) -> usize {
        let _r = self.recent.lock().unwrap_or_else(|p| p.into_inner());
        self.segments.iter().filter(|s| s.is_open()).count()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A chain of ledgers without transactions, with changes of all three kinds.
    pub(crate) fn chain(first: u32, n: u32) -> Vec<Ledger> {
        let mut out: Vec<Ledger> = Vec::new();
        let mut parent = [0u8; 32];
        for k in 0..n {
            // Header: sequence (BE), coins, parent; the transaction root is the
            // empty tree.
            let mut header = vec![0u8; 118];
            header[..4].copy_from_slice(&(first + k).to_be_bytes());
            header[12..44].copy_from_slice(&parent);
            parent = LedgerHeader::parse(&header).unwrap().hash();
            let changes = vec![
                StateChange {
                    key: [k as u8; 32],
                    change: Change::Created,
                    data: vec![0x11, 0x00, 0x61, k as u8],
                },
                StateChange {
                    key: [0xAA; 32],
                    change: Change::Modified,
                    data: vec![0x11, 0x00, 0x61, 7],
                },
                StateChange {
                    key: [0xBB; 32],
                    change: Change::Deleted,
                    data: vec![],
                },
            ];
            out.push(Ledger {
                header,
                transactions: vec![],
                changes,
            });
        }
        out
    }

    #[test]
    fn segment_round_trips_with_explicit_kinds() {
        let dir = tempfile::tempdir().unwrap();
        let ls = chain(100, 40);
        let m = write(dir.path(), &ls, Kinds::Explicit).unwrap();
        assert_eq!(m["last"], 139);
        let cold = Cold::open(dir.path()).unwrap();
        cold.segments()[0].verify_files().unwrap();
        for l in &ls {
            let seq = l.header().unwrap().sequence;
            assert_eq!(cold.ledger(seq, true).unwrap().unwrap(), *l);
            let t = cold.ledger(seq, false).unwrap().unwrap();
            assert!(t.changes.is_empty() && t.header == l.header);
        }
        assert!(cold.ledger(99, false).unwrap().is_none());
        assert!(cold.ledger(140, false).unwrap().is_none());
    }

    #[test]
    fn segments_without_asix_and_older_ones_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let ls = chain(100, 20);
        let m = write(dir.path(), &ls, Kinds::Explicit).unwrap();
        assert!(m["files"].get("asix").is_none());
        let [_, asix, _, man] = names(dir.path(), 100);
        assert!(!asix.exists());
        // A segment from before 0.3: its manifest lists ASIX2 indexes.
        let index = b"ASIX2 indexes from before 0.3".to_vec();
        fs::write(&asix, &index).unwrap();
        let mut old = m.clone();
        old["files"]["asix"] =
            json!({"bytes": index.len(), "sha512half": hex::encode_upper(sha512_half(&index))});
        fs::write(&man, serde_json::to_vec(&old).unwrap()).unwrap();
        let cold = Cold::open(dir.path()).unwrap();
        cold.segments()[0].verify_files().unwrap();
        // Published through a link, as the loader does.
        let live = tempfile::tempdir().unwrap();
        for e in ["astj", "asix", "kinds", "json"] {
            let n = format!("cold-0000000100.{e}");
            std::os::unix::fs::symlink(dir.path().join(&n), live.path().join(&n)).unwrap();
        }
        let cold = Cold::open(live.path()).unwrap();
        assert_eq!(cold.segments()[0].drop_index().unwrap(), index.len() as u64);
        assert!(!asix.exists() && !live.path().join("cold-0000000100.asix").exists());
        let cold = Cold::open(live.path()).unwrap();
        assert_eq!(cold.segments()[0].drop_index().unwrap(), 0);
        cold.segments()[0].verify_files().unwrap();
        assert_eq!(cold.ledger(110, true).unwrap().unwrap(), ls[10]);
    }

    #[test]
    fn ledger_larger_than_block_limit_gets_its_own_limit() {
        let dir = tempfile::tempdir().unwrap();
        let mut ls = chain(200, 6);
        ls[3].changes[0].data = vec![0x11; 3000];
        let small = BlockLimit {
            ledgers: 1024,
            raw: 1024,
            ..BlockLimit::default()
        };
        let m = write_with(dir.path(), &ls, Kinds::Explicit, small).unwrap();
        assert!(m["max_block_raw_bytes"].as_u64().unwrap() > 3000);
        let cold = Cold::open(dir.path()).unwrap();
        for l in &ls {
            let seq = l.header().unwrap().sequence;
            assert_eq!(cold.ledger(seq, true).unwrap().unwrap(), *l);
        }
    }

    /// A chain of ledgers with transactions (in hash order, as ledgers store
    /// them) and a matching transaction root, and the changes of `chain`.
    pub(crate) fn chain_with_txs(first: u32, n: u32) -> Vec<Ledger> {
        let mut out = chain(first, n);
        let mut parent = [0u8; 32];
        for (k, l) in out.iter_mut().enumerate() {
            let mut txs: Vec<(Vec<u8>, Vec<u8>)> = (0..(k as u32 % 4 + 1))
                .map(|i| {
                    let mut tx = vec![0x12, 0x00, 0x00, 0x24];
                    tx.extend((k as u32 * 10 + i).to_be_bytes());
                    // TransactionIndex, empty AffectedNodes, TransactionResult.
                    let mut meta = vec![0x20, 0x1C];
                    meta.extend(i.to_be_bytes());
                    meta.extend([0xF8, 0xF1, 0x03, 0x10, 0x00]);
                    (tx, meta)
                })
                .collect();
            txs.sort_by_key(|(t, _)| witness_core::shamap::tx_id(t));
            let leaves: Vec<_> = txs
                .iter()
                .map(|(t, m)| {
                    let id = witness_core::shamap::tx_id(t);
                    (id, witness_core::shamap::tx_leaf_hash(t, m, &id))
                })
                .collect();
            l.header[12..44].copy_from_slice(&parent);
            l.header[44..76].copy_from_slice(&witness_core::shamap::root(&leaves));
            parent = LedgerHeader::parse(&l.header).unwrap().hash();
            l.transactions = txs;
        }
        out
    }

    #[test]
    fn repeated_pages_require_exact_positions_and_the_same_open_files() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &chain_with_txs(100, 12), Kinds::Explicit).unwrap();
        write(dir.path(), &chain_with_txs(112, 8), Kinds::Explicit).unwrap();
        let cold = Cold::open(dir.path()).unwrap().with_open_limit(1);
        let positions: Vec<_> = (100..112).rev().map(|s| (s, 0)).collect();
        let first = cold.transaction_page(&positions).unwrap();
        let saved = cold.transaction_page(&positions).unwrap();
        assert!(!Arc::ptr_eq(&first, &saved));
        assert!(Arc::ptr_eq(
            &saved,
            &cold.transaction_page(&positions).unwrap()
        ));
        let mut changed = positions.clone();
        changed[0].1 = 1;
        let other = cold.transaction_page(&changed).unwrap();
        assert_ne!(saved[&111].get(0), other[&111].get(0));
        changed[0].1 = u32::MAX;
        for _ in 0..3 {
            let page = cold.transaction_page(&changed).unwrap();
            assert!(page[&111].get(0).is_none());
        }
        {
            let _d = crate::limits::start(std::time::Duration::ZERO);
            assert_eq!(
                cold.transaction_page(&positions).unwrap_err(),
                crate::limits::EXCEEDED
            );
        }
        let mut reversed = positions.clone();
        reversed.reverse();
        assert!(!Arc::ptr_eq(
            &saved,
            &cold.transaction_page(&reversed).unwrap()
        ));
        let mut repeated = vec![(111, 2), (111, 1), (111, 2)];
        repeated.extend(&positions);
        for _ in 0..3 {
            let page = cold.transaction_page(&repeated).unwrap();
            let tx = &page[&111];
            assert_eq!(tx.get(0), tx.get(2));
            assert_ne!(tx.get(0), tx.get(1));
        }
        assert_eq!(cold.pages.lock().unwrap().recent.len(), 2);
        let spanning: Vec<_> = (104..120).map(|s| (s, 0)).collect();
        for _ in 0..3 {
            assert_eq!(cold.transaction_page(&spanning).unwrap().len(), 16);
        }
        assert!(!cold.segments()[0].is_open());
        let reopened = cold.transaction_page(&positions).unwrap();
        assert!(!Arc::ptr_eq(&saved, &reopened));
        assert_eq!(saved[&111].get(0), reopened[&111].get(0));
        let cold = cold.with_open_limit(2);
        cold.transaction_page(&spanning).unwrap();
        let both = cold.transaction_page(&spanning).unwrap();
        assert!(Arc::ptr_eq(
            &both,
            &cold.transaction_page(&spanning).unwrap()
        ));
        let next = Cold::open_with(dir.path(), &cold).unwrap();
        assert!(Arc::ptr_eq(
            &both,
            &next.transaction_page(&spanning).unwrap()
        ));
        cold.segments()[1].close();
        assert!(!Arc::ptr_eq(
            &both,
            &next.transaction_page(&spanning).unwrap()
        ));
        let limited = cold.with_cache_budget(1);
        for _ in 0..3 {
            assert_eq!(limited.transaction_page(&positions).unwrap().len(), 12);
        }
        assert!(limited.pages.lock().unwrap().recent.is_empty());
    }

    #[test]
    fn transactions_are_read_alone_by_transaction_index() {
        for part in [0, 200] {
            let dir = tempfile::tempdir().unwrap();
            let ls = chain_with_txs(700, 20);
            let limit = BlockLimit {
                ledgers: 8,
                raw: 1 << 20,
                part,
            };
            let m = write_with(dir.path(), &ls, Kinds::Explicit, limit).unwrap();
            assert_eq!(m["payload"], if part > 0 { "ASTJ6" } else { "ASTJ5" });
            let cold = Cold::open(dir.path()).unwrap();
            for l in &ls {
                let seq = l.header().unwrap().sequence;
                let mut ids = cold.tx_ids(seq).unwrap().unwrap();
                ids.sort_unstable();
                let expected: Vec<_> = l
                    .transactions
                    .iter()
                    .map(|(t, _)| witness_core::shamap::tx_id(t))
                    .collect();
                assert_eq!(ids, expected);
                let expanded = cold.expanded(seq).unwrap().unwrap();
                let order = expanded.ordered().unwrap();
                for (i, (hash, pos)) in order.iter().enumerate() {
                    assert_eq!(*hash, expected[i]);
                    assert_eq!(expanded.get(*pos as usize).unwrap().0, l.transactions[i].0);
                }
                assert_eq!(cold.ledger(seq, true).unwrap().unwrap(), *l);
                for (pos, (tx, meta)) in l.transactions.iter().enumerate() {
                    let at = cold.candidate(seq, pos as u32).unwrap().unwrap();
                    assert_eq!(at.header, l.header);
                    assert_eq!(&at.tx, tx);
                    assert_eq!(&at.meta, meta);
                }
            }
            let wants = [(703, 1), (703, 0), (715, 2), (719, 0), (705, 9), (690, 0)];
            let warm = cold.expanded(719).unwrap().unwrap();
            let same = cold.expanded(719).unwrap().unwrap();
            assert!(Arc::ptr_eq(&warm, &same));
            {
                let _deadline = crate::limits::start(std::time::Duration::ZERO);
                assert_eq!(cold.expanded(719).unwrap_err(), crate::limits::EXCEEDED);
            }
            cold.segments()[0].close();
            let reopened = cold.expanded(719).unwrap().unwrap();
            assert!(!Arc::ptr_eq(&warm, &reopened));
            assert_eq!(warm.ordered().unwrap(), reopened.ordered().unwrap());
            let batch = cold
                .transactions(&[(703, 1), (703, 99), (703, 0), (703, 1)])
                .unwrap();
            let matches = &batch[&703].transactions;
            assert_eq!(matches.len(), 3);
            assert_eq!(&matches[0].1[2..6], 1u32.to_be_bytes());
            assert_eq!(&matches[1].1[2..6], 0u32.to_be_bytes());
            assert_eq!(matches[0], matches[2]);
            // Unsorted requests and reverse pages may interleave ledgers,
            // missing values and repeated indices, including across blocks.
            for wants in [
                [(703, 2), (719, 1), (715, 0), (703, 0), (703, 2), (719, 3)],
                [(719, 1), (719, 3), (715, 0), (703, 2), (703, 0), (703, 2)],
                [(703, 2), (703, 0), (703, 2), (715, 0), (719, 1), (719, 3)],
            ] {
                let got = cold.transactions(&wants).unwrap();
                assert_eq!(got.len(), 3);
                for (s, l) in &got {
                    let wanted: Vec<_> = wants
                        .iter()
                        .filter(|(seq, _)| seq == s)
                        .map(|&(_, i)| i)
                        .collect();
                    let found: Vec<_> = l
                        .transactions
                        .iter()
                        .map(|(_, m)| u32::from_be_bytes(m[2..6].try_into().unwrap()))
                        .collect();
                    assert_eq!(found, wanted);
                }
            }
            assert!(cold.transactions(&[(690, 0)]).unwrap().is_empty());
            assert!(cold.transactions(&[]).unwrap().is_empty());
            {
                let _deadline = crate::limits::start(std::time::Duration::ZERO);
                assert_eq!(
                    cold.transactions(&wants).unwrap_err(),
                    crate::limits::EXCEEDED
                );
            }
            let got = cold.transactions(&wants).unwrap();
            assert!(!got.contains_key(&690));
            assert_eq!(got.len(), 4);
            assert_eq!(got[&703].transactions.len(), 2);
            assert!(got[&705].transactions.is_empty());
            for (seq, l) in &got {
                let full = &ls[(seq - 700) as usize];
                assert_eq!(l.header, full.header);
                assert!(l.changes.is_empty());
                for t in &l.transactions {
                    assert!(full.transactions.contains(t));
                }
            }
            assert_eq!(got[&715].transactions[0].1[2..6], 2u32.to_be_bytes());
        }
    }

    /// A chain whose transactions modify one account each, with exactly the
    /// patch their metadata gives, plus the changes of `chain`, sorted by key.
    fn chain_with_derived_patches(first: u32, n: u32) -> Vec<Ledger> {
        let mut out = chain(first, n);
        let mut parent = [0u8; 32];
        for (k, l) in out.iter_mut().enumerate() {
            let seq = l.header().unwrap().sequence;
            let mut tx = vec![0x12, 0x00, 0x00, 0x24];
            tx.extend((k as u32).to_be_bytes());
            let id = witness_core::shamap::tx_id(&tx);
            let key = [0xC0 + k as u8; 32];
            let sequence = [0x24, 0, 0, 0, k as u8];
            let mut meta = vec![0x20, 0x1C, 0, 0, 0, 0, 0xF8, 0xE5, 0x11, 0x00, 0x61, 0x56];
            meta.extend(key);
            meta.push(0xE7);
            meta.extend(sequence);
            meta.extend([0xE1, 0xE1, 0xF1, 0x03, 0x10, 0x00]);
            let mut data = vec![0x11, 0x00, 0x61];
            data.extend(sequence);
            l.changes.push(StateChange {
                key,
                change: Change::Modified,
                data,
            });
            l.changes.sort_by_key(|c| c.key);
            let leaf = witness_core::shamap::tx_leaf_hash(&tx, &meta, &id);
            l.header[12..44].copy_from_slice(&parent);
            l.header[44..76].copy_from_slice(&witness_core::shamap::root(&[(id, leaf)]));
            parent = LedgerHeader::parse(&l.header).unwrap().hash();
            l.transactions = vec![(tx, meta)];
            assert_eq!(seq, first + k as u32);
        }
        out
    }

    #[test]
    fn patches_the_metadata_gives_are_not_stored() {
        let dir = tempfile::tempdir().unwrap();
        let ls = chain_with_derived_patches(900, 12);
        let m = write(dir.path(), &ls, Kinds::Explicit).unwrap();
        assert_eq!(m["format"], FORMAT);
        assert_eq!(m["changes"], 12 * 4);
        let cold = Cold::open(dir.path()).unwrap();
        for l in &ls {
            let seq = l.header().unwrap().sequence;
            assert_eq!(cold.ledger(seq, true).unwrap().unwrap(), *l);
        }
        let seg = &cold.segments()[0];
        assert!(seg.patches_derived());
        let pool = Pool::open(&seg.paths[0], 0, 1).unwrap();
        // The marker and the three changes of `chain`.
        assert_eq!(pool.ledger(905).unwrap().patches.len(), 4);
    }

    #[test]
    fn older_segments_with_every_patch_are_read_and_recoded() {
        for kinds in [Kinds::Explicit, Kinds::NotRecorded] {
            let dir = tempfile::tempdir().unwrap();
            let ls = chain_with_txs(950, 12);
            let mut m = write(dir.path(), &ls, kinds).unwrap();
            // A manifest in the older format; each row says how it is stored.
            m["format"] = FORMAT_ALL_PATCHES.into();
            let json = names(dir.path(), 950)[3].clone();
            fs::write(&json, serde_json::to_vec(&m).unwrap()).unwrap();
            let cold = Cold::open(dir.path()).unwrap();
            let seg = &cold.segments()[0];
            assert!(seg.in_parts() && !seg.patches_derived());
            if kinds == Kinds::Explicit {
                assert_eq!(cold.ledger(955, true).unwrap().unwrap(), ls[5]);
            }
            seg.recode(PART_RAW).unwrap();
            let cold = Cold::open(dir.path()).unwrap();
            assert!(cold.segments()[0].patches_derived());
            if kinds == Kinds::Explicit {
                assert_eq!(cold.ledger(955, true).unwrap().unwrap(), ls[5]);
            }
        }
    }

    #[test]
    fn unknown_formats_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = write(dir.path(), &chain(970, 4), Kinds::Explicit).unwrap();
        m["format"] = "astraea-cold/3".into();
        let json = names(dir.path(), 970)[3].clone();
        fs::write(&json, serde_json::to_vec(&m).unwrap()).unwrap();
        assert!(
            ColdSegment::scan(dir.path())
                .unwrap_err()
                .contains("unknown format")
        );
    }

    #[test]
    fn segments_are_recoded_in_parts() {
        for kinds in [Kinds::Explicit, Kinds::NotRecorded] {
            let dir = tempfile::tempdir().unwrap();
            let ls = chain_with_txs(800, 30);
            let limit = BlockLimit {
                ledgers: 8,
                raw: 1 << 20,
                part: 0,
            };
            write_with(dir.path(), &ls, kinds, limit).unwrap();
            let cold = Cold::open(dir.path()).unwrap();
            let seg = &cold.segments()[0];
            assert!(!seg.in_parts());
            let before = cold.ledger(810, false).unwrap().unwrap();
            let m = seg.recode(300).unwrap();
            assert_eq!(m["payload"], "ASTJ6");
            assert!(
                fs::read_dir(dir.path()).unwrap().all(|e| !e
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with('.'))
            );
            // The segment already open reads the new archive once reopened.
            assert_eq!(cold.ledger(810, false).unwrap().unwrap(), before);
            let again = Cold::open(dir.path()).unwrap();
            assert!(again.segments()[0].in_parts());
            again.segments()[0].verify_files().unwrap();
            for l in &ls {
                let seq = l.header().unwrap().sequence;
                let got = again
                    .ledger(seq, kinds == Kinds::Explicit)
                    .unwrap()
                    .unwrap();
                if kinds == Kinds::Explicit {
                    assert_eq!(got, *l);
                } else {
                    assert_eq!(
                        (&got.header, &got.transactions),
                        (&l.header, &l.transactions)
                    );
                }
            }
            assert_eq!(
                again.transactions(&[(805, 1)]).unwrap()[&805]
                    .transactions
                    .len(),
                1
            );
        }
    }

    #[test]
    fn pages_wider_than_the_open_limit_reuse_resident_segments() {
        let dir = tempfile::tempdir().unwrap();
        let rows = chain_with_txs(60, 12);
        for slice in rows.chunks(1) {
            write(dir.path(), slice, Kinds::Explicit).unwrap();
        }
        let cold = Cold::open(dir.path()).unwrap().with_open_limit(4);
        let mut seqs: Vec<_> = (60..72).rev().collect();
        seqs.extend([59, 61, 72, 68]);
        let mut previous = Vec::new();
        for _ in 0..3 {
            let got = cold.ledgers(&seqs).unwrap();
            assert_eq!(got.len(), 12);
            for (&seq, ledger) in &got {
                let row = &rows[(seq - 60) as usize];
                assert_eq!(ledger.header, row.header);
                assert_eq!(ledger.transactions, row.transactions);
            }
            assert_eq!(cold.open_count(), 4);
            let resident: Vec<_> = cold
                .segments()
                .iter()
                .filter(|s| s.is_open())
                .map(|s| s.first)
                .collect();
            assert_ne!(resident, previous);
            previous = resident;
        }
    }

    #[test]
    fn ledgers_read_in_parallel_match_single_reads() {
        let dir = tempfile::tempdir().unwrap();
        let small = BlockLimit {
            ledgers: 3,
            raw: 1 << 20,
            ..BlockLimit::default()
        };
        for f in [100u32, 120, 140] {
            write_with(dir.path(), &chain(f, 12), Kinds::Explicit, small).unwrap();
        }
        let cold = Cold::open(dir.path()).unwrap().with_open_limit(2);
        let seqs: Vec<u32> = vec![150, 149, 141, 130, 125, 111, 104, 103, 99, 115];
        let got = cold.ledgers(&seqs).unwrap();
        assert_eq!(got.len(), 8);
        assert!(!got.contains_key(&99) && !got.contains_key(&115));
        for (seq, l) in &got {
            assert_eq!(*l, cold.ledger(*seq, false).unwrap().unwrap());
            assert!(l.changes.is_empty());
        }
        assert!(cold.open_count() <= 2);
        assert!(cold.ledgers(&[]).unwrap().is_empty());
    }

    #[test]
    fn reused_readers_clear_deadlines_and_recover_after_errors() {
        let readers = Readers::default();
        let caller = std::thread::current().id();
        let (tx, rx) = std::sync::mpsc::channel();
        let now = std::time::Instant::now();
        for deadline in [
            Some(now),
            None,
            Some(now + std::time::Duration::from_secs(60)),
        ] {
            let _scope = crate::limits::start_at(deadline);
            let seen = tx.clone();
            let result = readers.read(
                1,
                0,
                Arc::new(move || {
                    let id = std::thread::current().id();
                    if id != caller {
                        seen.send((id, crate::limits::current())).unwrap();
                        crate::limits::check()?;
                    }
                    Ok(vec![])
                }),
                std::convert::identity,
            );
            if deadline == Some(now) {
                assert_eq!(result.unwrap_err(), crate::limits::EXCEEDED);
            } else {
                assert!(result.unwrap().is_empty());
            }
        }
        let ids = rx.try_iter().collect::<Vec<_>>();
        assert_eq!(ids.len(), 3);
        assert!(ids.iter().all(|(id, _)| *id == ids[0].0));
        assert_eq!(ids[0].1, Some(now));
        assert_eq!(ids[1].1, None);
        assert_eq!(ids[2].1, Some(now + std::time::Duration::from_secs(60)));
    }

    #[test]
    fn readers_keep_the_request_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let small = BlockLimit {
            ledgers: 3,
            raw: 1 << 20,
            ..BlockLimit::default()
        };
        for f in [100u32, 120, 140] {
            write_with(dir.path(), &chain(f, 12), Kinds::Explicit, small).unwrap();
        }
        let seqs: Vec<u32> = (100..112).chain(120..132).chain(140..152).collect();
        let cold = Cold::open(dir.path()).unwrap();
        assert_eq!(cold.ledgers(&seqs).unwrap().len(), seqs.len());
        let _d = crate::limits::start(std::time::Duration::ZERO);
        assert_eq!(cold.ledgers(&seqs).unwrap_err(), crate::limits::EXCEEDED);
    }

    #[test]
    fn segments_are_sealed_and_read_without_a_usable_seal() {
        let dir = tempfile::tempdir().unwrap();
        let ls = chain(300, 9);
        let small = BlockLimit {
            ledgers: 4,
            raw: 1 << 20,
            ..BlockLimit::default()
        };
        write_with(dir.path(), &ls, Kinds::Explicit, small).unwrap();
        let seal = dir.path().join("cold-0000000300.seal");
        assert_eq!(parse_seal(&fs::read(&seal).unwrap()).unwrap().len(), 3);
        let lists = vec![vec![[1; 32]], vec![[2; 32], [3; 32]], vec![]];
        assert_eq!(parse_seal(&seal_bytes(&lists)), Some(lists.clone()));
        let one = vec![vec![[4; 32]]; 2];
        assert_eq!(seal_bytes(&one)[..6], *SEAL_MAGIC);
        assert_eq!(parse_seal(&seal_bytes(&one)), Some(one));
        let mut cut = seal_bytes(&lists);
        cut.pop();
        assert!(parse_seal(&cut).is_none());
        let read_all = |dir: &Path| {
            let cold = Cold::open(dir).unwrap();
            for l in &ls {
                let seq = l.header().unwrap().sequence;
                assert_eq!(cold.ledger(seq, true).unwrap().unwrap(), *l);
            }
        };
        read_all(dir.path());
        fs::write(&seal, b"XWCS\x00\x01junk").unwrap();
        read_all(dir.path());
        fs::remove_file(&seal).unwrap();
        read_all(dir.path());
        // An older segment published through links gets its seal next to the
        // archive and a link beside the published one.
        let live = tempfile::tempdir().unwrap();
        for e in ["astj", "kinds", "json"] {
            let n = format!("cold-0000000300.{e}");
            std::os::unix::fs::symlink(dir.path().join(&n), live.path().join(&n)).unwrap();
        }
        let cold = Cold::open(live.path()).unwrap();
        assert!(!cold.segments()[0].sealed());
        cold.segments()[0].write_seal(2).unwrap();
        assert!(seal.exists() && cold.segments()[0].sealed());
        assert!(
            fs::symlink_metadata(live.path().join("cold-0000000300.seal"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        read_all(live.path());
    }

    #[test]
    fn reopen_keeps_open_segments_and_their_budget() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &chain(20, 5), Kinds::Explicit).unwrap();
        let cold = Cold::open(dir.path()).unwrap();
        cold.ledger(21, true).unwrap().unwrap();
        write(dir.path(), &chain(10, 5), Kinds::Explicit).unwrap();
        let next = Cold::open_with(dir.path(), &cold).unwrap();
        assert_eq!((next.first(), next.last()), (Some(10), Some(24)));
        assert!(Arc::ptr_eq(&next.segments()[1], &cold.segments()[0]));
        assert_eq!(next.open_count(), 1);
        next.ledger(11, true).unwrap().unwrap();
        assert_eq!(next.open_count(), 2);
    }

    #[test]
    fn segment_replaced_under_the_same_first_ledger_is_reread() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &chain(20, 5), Kinds::Explicit).unwrap();
        write(dir.path(), &chain(40, 5), Kinds::Explicit).unwrap();
        let cold = Cold::open(dir.path()).unwrap();
        let same = Cold::open_with(dir.path(), &cold).unwrap();
        assert!(same.same_segments(&cold));
        // Same first ledger, more ledgers: the count of manifests is unchanged.
        let ls = chain(20, 8);
        write(dir.path(), &ls, Kinds::Explicit).unwrap();
        let next = Cold::open_with(dir.path(), &cold).unwrap();
        assert!(!next.same_segments(&cold));
        assert!(!Arc::ptr_eq(&next.segments()[0], &cold.segments()[0]));
        assert!(Arc::ptr_eq(&next.segments()[1], &cold.segments()[1]));
        assert_eq!(next.segments()[0].last, 27);
        assert_eq!(next.ledger(27, true).unwrap().unwrap(), ls[7]);
        // No `.new` or temporary files are left behind.
        assert!(fs::read_dir(dir.path()).unwrap().all(|e| {
            let n = e.unwrap().file_name().to_string_lossy().into_owned();
            !n.ends_with(".new") && !n.ends_with(".tmp")
        }));
    }

    /// A recode that stopped after replacing the archive: the directory
    /// opens through the staged manifest and the next run finishes the swap.
    #[test]
    fn interrupted_recode_opens_and_is_finished() {
        let dir = tempfile::tempdir().unwrap();
        let ls = chain_with_txs(800, 30);
        let limit = BlockLimit {
            ledgers: 8,
            raw: 1 << 20,
            part: 0,
        };
        write_with(dir.path(), &ls, Kinds::Explicit, limit).unwrap();
        write(dir.path(), &chain(900, 4), Kinds::Explicit).unwrap();
        let staging = dir.path().join(".recode-0000000800");
        let staged = BlockLimit { part: 300, ..limit };
        write_with(&staging, &ls, Kinds::Explicit, staged).unwrap();
        let [archive, _, _, manifest] = names(dir.path(), 800);
        fs::rename(&names(&staging, 800)[0], &archive).unwrap();
        let old = fs::read(&manifest).unwrap();

        let cold = Cold::open(dir.path()).unwrap();
        assert_eq!(cold.segments().len(), 2);
        let seg = &cold.segments()[0];
        assert!(seg.in_parts());
        for l in &ls {
            let seq = l.header().unwrap().sequence;
            assert_eq!(cold.ledger(seq, true).unwrap().unwrap(), *l);
        }
        assert_eq!(fs::read(&manifest).unwrap(), old, "opening changes nothing");
        assert!(seg.finish_recode().unwrap());
        assert!(!staging.exists());
        assert!(!seg.finish_recode().unwrap());
        let again = Cold::open(dir.path()).unwrap();
        assert!(again.segments()[0].in_parts());
        again.segments()[0].verify_files().unwrap();
        assert!(!again.segments()[0].finish_recode().unwrap());
        assert_eq!(again.ledger(815, true).unwrap().unwrap(), ls[15]);
    }

    /// Files that match no manifest cost that one segment, not the directory.
    #[test]
    fn segment_with_wrong_file_size_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &chain(20, 5), Kinds::Explicit).unwrap();
        write(dir.path(), &chain(40, 5), Kinds::Explicit).unwrap();
        let archive = names(dir.path(), 20)[0].clone();
        let mut b = fs::read(&archive).unwrap();
        b.push(0);
        fs::write(&archive, b).unwrap();
        let cold = Cold::open(dir.path()).unwrap();
        assert_eq!((cold.first(), cold.last()), (Some(40), Some(44)));
        assert!(cold.ledger(22, false).unwrap().is_none());
        // A path that is not a directory is an error, not an empty history.
        assert!(Cold::open(&archive).is_err());
        assert!(
            Cold::open(&dir.path().join("absent"))
                .unwrap()
                .first()
                .is_none()
        );
    }

    #[test]
    fn manifest_ranges_are_checked_before_allocating_the_kind_directory() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = write(dir.path(), &chain(80, 2), Kinds::Explicit).unwrap();
        let path = names(dir.path(), 80)[3].clone();
        for last in [80, 82, u32::MAX] {
            m["last"] = json!(last);
            std::fs::write(&path, serde_json::to_vec(&m).unwrap()).unwrap();
            let cold = Cold::open(dir.path()).unwrap();
            assert!(cold.ledger(80, false).is_err());
        }
        m["last"] = json!(79);
        assert!(manifest_range(&m, "test").is_err());
        m["first"] = json!(0);
        m["last"] = json!(u32::MAX);
        assert!(manifest_range(&m, "test").is_err());
    }

    #[test]
    fn kinds_pack_across_ledger_and_decoder_boundaries_and_check_the_last_byte() {
        let stream = |body: &[u8], n: u32| {
            let mut b = KINDS_MAGIC.to_vec();
            b.push(1);
            b.extend(n.to_le_bytes());
            b.extend(zstd::bulk::compress(body, 1).unwrap());
            b
        };
        for tail in 0usize..4 {
            let len = 2 * 65536 + tail;
            let mut raw = vec![];
            let mut at = vec![0];
            for n in [3, 0, 65534, len - 65537] {
                crate::varint::put(&mut raw, n as u64);
                at.push(at.last().unwrap() + n as u32);
            }
            let start = raw.len();
            raw.extend((0..len).map(|k| (1 + k % 3) as u8));
            let parsed = parse_kinds(&stream(&raw, 4)[..], 4).unwrap();
            assert_eq!(parsed.packed.len(), len.div_ceil(4));
            assert_eq!(at, parsed.starts);
            assert!(parsed.values(0..len).eq(raw[start..].iter().copied()));
            for window in at.windows(2) {
                let (a, b) = (window[0] as usize, window[1] as usize);
                assert!(
                    parsed
                        .values(a..b)
                        .eq(raw[start + a..start + b].iter().copied())
                );
            }
            for k in [0, 4, 255] {
                *raw.last_mut().unwrap() = k;
                assert!(parse_kinds(&stream(&raw, 4)[..], 4).is_err());
            }
            raw.pop();
            assert!(parse_kinds(&stream(&raw, 4)[..], 4).is_err());
            raw.extend([1, 2]);
            assert!(parse_kinds(&stream(&raw, 4)[..], 4).is_err());
        }
        assert!(parse_kinds(&stream(&[0x80], 1)[..], 1).is_err());
        assert!(parse_kinds(&stream(&[0x80, 0x80, 0x80, 0x80, 8], 1)[..], 1).is_err());
        assert!(parse_kinds(&stream(&[0], 1)[..], 2).is_err());
        let mut raw = Vec::new();
        crate::varint::put(&mut raw, MAX_CHANGES);
        let mut bytes = stream(&raw, 1);
        assert!(parse_kinds(&bytes[..], 1).is_err());
        bytes[6] = 0;
        let k = parse_kinds(&bytes[..], 1).unwrap();
        assert_eq!(k.bytes(), 0);
        raw.push(1);
        let mut bytes = stream(&raw, 2);
        bytes[6] = 0;
        assert!(parse_kinds(&bytes[..], 2).is_err());
        assert!(parse_kinds(&stream(&[], u32::MAX)[..], u32::MAX as usize).is_err());
    }

    #[test]
    fn not_recorded_kinds_refuse_changes_and_bad_kinds_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let ls = chain(5, 3);
        write(dir.path(), &ls, Kinds::NotRecorded).unwrap();
        let cold = Cold::open(dir.path()).unwrap();
        assert!(cold.ledger(6, false).unwrap().is_some());
        assert!(cold.ledger(6, true).is_err());
        let mut bad = chain(50, 1);
        bad[0].changes[0].change = Change::Deleted;
        assert!(write(dir.path(), &bad, Kinds::Explicit).is_err());
    }

    #[test]
    fn a_small_budget_reaches_the_last_open_pool_and_index_scans_are_private() {
        let dir = tempfile::tempdir().unwrap();
        let rows = chain_with_txs(10, 12);
        let limit = BlockLimit {
            ledgers: 2,
            ..BlockLimit::default()
        };
        write_with(dir.path(), &rows[..6], Kinds::Explicit, limit).unwrap();
        write_with(dir.path(), &rows[6..], Kinds::Explicit, limit).unwrap();
        let cold = Cold::open(dir.path()).unwrap();
        for s in 10..16 {
            cold.ledger(s, false).unwrap();
        }
        let before = cold.segments()[0].cached_bytes();
        let cold = cold.with_cache_budget(1);
        cold.ledger(10, false).unwrap();
        let now = cold.segments()[0].cached_bytes();
        assert!(now > 0 && now < before);
        let mut count = 0;
        cold.scan_transactions(11, 19, |seq, row, ids| {
            count += 1;
            let expected = &rows[(seq - 10) as usize];
            assert_eq!(expected.header, row.header);
            assert_eq!(expected.transactions, row.txs);
            for (id, (tx, _)) in ids.iter().zip(&row.txs) {
                assert_eq!(*id, witness_core::shamap::tx_id(tx));
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(count, 9);
        assert_eq!(cold.open_count(), 1);
        assert_eq!(cold.segments()[0].cached_bytes(), now);
        let reopened = Cold::open_with(dir.path(), &cold).unwrap();
        reopened.ledger(20, false).unwrap();
        assert_eq!(reopened.segments()[1].lock().as_ref().unwrap().budget, 1);
    }

    #[test]
    fn a_failed_budget_change_keeps_the_previous_pool_in_the_open_list() {
        let dir = tempfile::tempdir().unwrap();
        for first in [10, 20] {
            write(dir.path(), &chain(first, 2), Kinds::Explicit).unwrap();
        }
        let cold = Cold::open(dir.path()).unwrap().with_open_limit(1);
        cold.header(10).unwrap();
        let seg = &cold.segments()[0];
        let small = Cold::open_with(dir.path(), &cold)
            .unwrap()
            .with_cache_budget(1);
        fs::remove_file(&seg.paths[0]).unwrap();
        assert!(small.header(10).is_err());
        assert!(seg.is_open());
        cold.header(20).unwrap();
        assert!(!seg.is_open());
        assert_eq!(cold.open_count(), 1);
    }

    #[test]
    fn resident_weights_follow_projections_expansion_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        for first in [10, 20] {
            write(dir.path(), &chain_with_txs(first, 3), Kinds::Explicit).unwrap();
        }
        let cold = Cold::open(dir.path()).unwrap();
        let seg = &cold.segments()[0];
        let check = || {
            cold.header(20).unwrap();
            let list = cold.recent.lock().unwrap();
            let actual = list.iter().find(|e| Arc::ptr_eq(&e.segment, seg)).unwrap();
            assert_eq!(actual.bytes, seg.cached_bytes());
            assert!(!seg.changed.load(Ordering::Acquire));
        };
        cold.header(10).unwrap();
        check();
        cold.header(10).unwrap();
        assert!(!seg.changed.load(Ordering::Acquire));
        cold.at_index(10, 0).unwrap();
        assert!(seg.changed.load(Ordering::Acquire));
        check();
        cold.tx_ids(10).unwrap();
        check();
        cold.expanded(10).unwrap();
        check();
        cold.expanded(10).unwrap();
        assert!(seg.changed.load(Ordering::Acquire));
        check();
        seg.close();
        check();
        assert_eq!(seg.cached_bytes(), 0);
        let new = Cold::open_with(dir.path(), &cold).unwrap();
        new.header(10).unwrap();
        check();
        assert!(seg.cached_bytes() > 0);
    }

    #[test]
    fn cache_budget_is_shared_by_open_segments() {
        let dir = tempfile::tempdir().unwrap();
        for f in [10u32, 20, 30] {
            write(dir.path(), &chain(f, 5), Kinds::Explicit).unwrap();
        }
        // A roomy budget keeps every segment and its blocks.
        let cold = Cold::open(dir.path()).unwrap();
        for s in [10u32, 20, 30] {
            cold.ledger(s, false).unwrap().unwrap();
        }
        assert_eq!(cold.open_count(), 3);
        assert!(cold.segments().iter().all(|s| s.cached_bytes() > 0));
        // A tiny one: opening the next segment closes the older ones, whatever
        // the open limit, and reads still work.
        let cold = Cold::open(dir.path()).unwrap().with_cache_budget(1);
        for s in [10u32, 20, 30, 11] {
            assert!(cold.ledger(s, false).unwrap().is_some());
            assert_eq!(cold.open_count(), 1);
        }
    }

    #[test]
    fn budget_closes_old_segments_and_tampering_is_caught() {
        let dir = tempfile::tempdir().unwrap();
        for f in [10u32, 20, 30] {
            write(dir.path(), &chain(f, 5), Kinds::Explicit).unwrap();
        }
        let cold = Cold::open(dir.path()).unwrap().with_open_limit(2);
        for s in [10u32, 20, 30, 12] {
            cold.ledger(s, true).unwrap().unwrap();
        }
        assert_eq!(cold.open_count(), 2);
        // Concurrently: the number of open segments never exceeds the budget.
        let cold = Arc::new(cold);
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hs: Vec<_> = (0..6u32)
            .map(|t| {
                let (cold, seen) = (cold.clone(), seen.clone());
                std::thread::spawn(move || {
                    for k in 0..60u32 {
                        let seq = [10u32, 20, 30][((k + t) % 3) as usize] + k % 5;
                        cold.ledger(seq, true).unwrap().unwrap();
                        seen.fetch_max(cold.open_count(), std::sync::atomic::Ordering::Relaxed);
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert!(seen.load(std::sync::atomic::Ordering::Relaxed) <= 2);
        let p = dir.path().join("cold-0000000020.kinds");
        let mut b = fs::read(&p).unwrap();
        let n = b.len();
        b[n - 1] ^= 1;
        fs::write(&p, b).unwrap();
        let cold = Cold::open(dir.path()).unwrap();
        assert!(cold.segments()[1].verify_files().is_err());
        assert!(cold.ledger(21, true).is_err());
    }
}
