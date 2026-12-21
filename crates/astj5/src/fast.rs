//! Compiled, byte-exact document programs. No per-field Rc/Vec allocation at read time.
use super::*;
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use witness_core::ledger::HEADER_LEN;

mod projection;

const PAIR_BYTES: usize = 4096;

/// Evicted IDs and, for ledgers that served a complete list, the
/// permutation already validated by that read. No block payload is kept.
pub(crate) struct TxMemo {
    pub(crate) hashes: Vec<Option<[u8; 32]>>,
    layout: Vec<Planned>,
    pub(crate) bytes: usize,
}

impl TxMemo {
    pub(crate) fn ids(&self, local: usize, seq: u32, storage: bool) -> Option<Vec<[u8; 32]>> {
        self.layout
            .get(local)?
            .recalled_ids(&self.hashes, seq, storage)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IdList {
    Unread,
    Encoded,
    HeaderChecked,
}

#[derive(Clone, Copy, Debug)]
struct Atom {
    at: u32,
    len: u32,
}
// Literal lengths end at MAX, and folded fields start at bit 30.
// Keep bit 31 available for a two-word instruction.
const TX: u32 = MAX as u32 + 1;
const KEY: u32 = MAX as u32 + 2;
const REPEAT: u32 = MAX as u32 + 3;
// Most variable fields are preceded by a one-to-three-byte fixed header.
// Store its literal offset next to the value length in one instruction.
// The arena limit leaves bits 29 and 30 free on ordinary lengths, even
// on fixed literals. Hash references use the separate TX and KEY tags.
const FIELD: u32 = 1 << 30;
const HEADER_MASK: u32 = (1 << 20) - 1;
const FIELD_TX: u32 = 255;
const FIELD_KEY: u32 = 254;
#[derive(Clone, Copy)]
struct Prefix(u32);
impl Prefix {
    fn take(program: &mut Vec<Op>) -> Self {
        if let Some(&Op::Value(h)) = program.last()
            && (1..=3).contains(&h.len)
            && h.at <= HEADER_MASK
        {
            program.pop();
            return Self(FIELD | (h.len << 28) | (h.at << 8));
        }
        Self(0)
    }
    #[inline]
    fn emit(self, out: &mut Program, mut a: Atom) {
        if self.0 != 0 {
            let len = match a.len {
                KEY => FIELD_KEY,
                TX => FIELD_TX,
                n if n < FIELD_KEY => n,
                _ => {
                    out.push(self.header());
                    out.push(a);
                    return;
                }
            };
            a.len = self.0 | len;
        }
        out.push(a);
    }
    #[inline]
    fn header(self) -> Atom {
        Atom {
            at: (self.0 >> 8) & HEADER_MASK,
            len: (self.0 >> 28) & 3,
        }
    }
}
impl Atom {
    #[inline]
    fn field(self) -> bool {
        self.len & FIELD != 0
    }
    #[inline]
    fn value(self) -> Self {
        if self.field() {
            let len = match self.len & 255 {
                FIELD_TX => TX,
                FIELD_KEY => KEY,
                n => n,
            };
            Self { at: self.at, len }
        } else {
            self
        }
    }
    #[cfg(test)]
    fn width(self) -> usize {
        let head = if self.field() {
            Prefix(self.len).header().len
        } else {
            0
        };
        let n = self.value().len;
        (head + if [TX, KEY].contains(&n) { 32 } else { n }) as usize
    }
}
/// Most instructions differ only in their offset. Share the remaining
/// bits in a direct-mapped table. A collision or a large operand keeps
/// both original words. This is internal to a prepared block.
#[derive(Default)]
struct Program {
    words: Vec<u32>,
    tags: Vec<u32>,
    count: usize,
}
const WIDE: u32 = 1 << 31;
const OFFSET_BITS: u32 = 22;
const N_TAGS: usize = 1 << (31 - OFFSET_BITS);
const OFFSET_LIMIT: u32 = 1 << OFFSET_BITS;
impl Program {
    fn reserve(&mut self, n: usize) -> Res<()> {
        if self.tags.is_empty() {
            self.tags.resize(N_TAGS, REPEAT);
        }
        self.words.try_reserve_exact(n).map_err(er)
    }
    #[inline]
    fn push(&mut self, a: Atom) {
        let k = (a.len.wrapping_mul(0x9e37_79b9) >> (OFFSET_BITS + 1)) as usize;
        let tag = &mut self.tags[k];
        if *tag == REPEAT {
            *tag = a.len;
        }
        if *tag == a.len && a.at < OFFSET_LIMIT {
            self.words.push((k as u32) << OFFSET_BITS | a.at);
        } else {
            self.words.extend([WIDE | a.len, a.at]);
        }
        self.count += 1;
    }
    #[inline]
    fn take(&self, pos: &mut usize) -> Atom {
        let word = self.words[*pos];
        *pos += 1;
        if word & WIDE == 0 {
            Atom {
                at: word & (OFFSET_LIMIT - 1),
                len: self.tags[(word >> OFFSET_BITS) as usize],
            }
        } else {
            let at = self.words[*pos];
            *pos += 1;
            Atom {
                at,
                len: word & !WIDE,
            }
        }
    }
    fn bytes(&self) -> usize {
        (self.tags.capacity() + self.words.capacity()) * std::mem::size_of::<u32>()
    }
}
/// Identical short template literals can name the same prefix. The
/// leading 1 distinguishes different lengths, including leading zeroes.
fn template_value(pool: &mut Vec<u8>, short: &mut IdMap<Atom>, value: &[u8]) -> Res<Atom> {
    if !(1..=3).contains(&value.len()) {
        return append(pool, value);
    }
    let code = value.iter().fold(1usize, |n, &b| (n << 8) | usize::from(b));
    Ok(match short.entry(code) {
        std::collections::hash_map::Entry::Occupied(v) => *v.get(),
        std::collections::hash_map::Entry::Vacant(v) => *v.insert(append(pool, value)?),
    })
}
#[derive(Clone, Copy)]
enum Item {
    Value(Atom),
    Delta(u8, u64),
}
#[derive(Clone, Copy)]
enum Op {
    Value(Atom),
    Column(usize, Prefix),
    Cached(usize, Prefix),
    Child,
}
struct Column {
    last: FieldCache,
    items: Vec<Item>,
    pos: usize,
}
// Documents are contiguous. The previous end is the next start.
struct Doc {
    end: u32,
    size: u32,
}
#[inline]
fn append(pool: &mut Vec<u8>, value: &[u8]) -> Res<Atom> {
    let at = u32::try_from(pool.len()).map_err(er)?;
    if pool.len().checked_add(value.len()).is_none_or(|n| n > MAX) {
        return Err("arena limit".into());
    }
    pool.extend_from_slice(value);
    Ok(Atom {
        at,
        len: value.len() as u32,
    })
}
#[inline]
fn bytes(pool: &[u8], atom: Atom) -> Res<&[u8]> {
    pool.get(atom.at as usize..atom.at as usize + atom.len as usize)
        .ok_or_else(|| "atom extent".into())
}
/// The compiler indexes columns and sparse contexts by integer IDs.
#[derive(Default, Clone, Copy)]
struct IdHasher(u64);
impl std::hash::Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(u64::from(b));
        }
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = (self.0.rotate_left(5) ^ n).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    fn write_usize(&mut self, n: usize) {
        self.write_u64(n as u64);
    }
}
type IdMap<V = usize> = HashMap<usize, V, std::hash::BuildHasherDefault<IdHasher>>;

/// Context identifiers on disk can be sparse. A small dense range
/// needs just one lookup per field. Keep all other ranges sparse.
enum FieldCache {
    Unused,
    Dense(Vec<Atom>),
    Sparse(IdMap<Atom>),
}
impl FieldCache {
    fn new(needed: bool, slots: usize, budget: &mut usize) -> Self {
        if !needed || slots <= 1 {
            Self::Unused
        } else if slots <= *budget {
            *budget -= slots;
            // REPEAT is a wire token and is resolved before any call to
            // set. It is never a stored value, even for zero-length fields.
            Self::Dense(vec![Atom { at: 0, len: REPEAT }; slots])
        } else {
            Self::Sparse(IdMap::default())
        }
    }
    fn get(&self, ctx: usize) -> Option<Atom> {
        match self {
            Self::Unused => None,
            Self::Dense(v) => (v[ctx].len != REPEAT).then_some(v[ctx]),
            Self::Sparse(m) => m.get(&ctx).copied(),
        }
    }
    fn set(&mut self, ctx: usize, a: Atom) {
        match self {
            Self::Unused => {}
            Self::Dense(v) => v[ctx] = a,
            Self::Sparse(m) => {
                m.insert(ctx, a);
            }
        }
    }
}
/// A stored value appended to the arena without an intermediate copy.
fn value_append(r: &mut Read<'_>, pool: &mut Vec<u8>) -> Res<Atom> {
    let tag = r.var()?;
    if tag == 1 {
        let mut der = [0; DER_MAX];
        let n = der_signature(r.take(64)?, &mut der)?;
        return append(pool, &der[..n]);
    }
    if tag & 1 != 0 {
        return Err("value tag".into());
    }
    let n = usize::try_from(tag >> 1).map_err(er)?;
    if n > MAX {
        return Err("value size".into());
    }
    append(pool, r.take(n)?)
}
/// A ledger as the layout stream describes it, known before any part of the
/// block is compiled.
struct Planned {
    seq: u32,
    txs: usize,
    patches: usize,
    /// Original position to encoded position. Empty for identity or
    /// before the first canonical hash sort.
    order: Vec<u32>,
    /// Position of the ledger's first transaction among all of the block's.
    first_tx: usize,
    part: usize,
    /// Header document, once the ledger's part is compiled.
    header_doc: usize,
    /// The original transaction order is known.
    sorted: bool,
    /// Complete list previously served, with or without header validation.
    served: IdList,
}
impl Planned {
    fn recalled_ids(
        &self,
        hashes: &[Option<[u8; 32]>],
        seq: u32,
        storage: bool,
    ) -> Option<Vec<[u8; 32]>> {
        if self.seq != seq
            || !self.sorted
            || self.served == IdList::Unread
            || (storage && self.served != IdList::HeaderChecked)
        {
            return None;
        }
        let mut ids = Vec::with_capacity(self.txs);
        for k in 0..self.txs {
            let at = if storage { self.encoded(k) } else { k };
            ids.push((*hashes.get(self.first_tx + at)?)?);
        }
        Some(ids)
    }

    // Documents are always consecutive: header, transaction/metadata
    // pairs, then patch key/value pairs. Keep only the permutation.
    fn encoded(&self, pos: usize) -> usize {
        if self.order.is_empty() {
            pos
        } else {
            self.order[pos] as usize
        }
    }
    fn tx_doc(&self, pos: usize) -> usize {
        self.header_doc + 1 + 2 * self.encoded(pos)
    }
    fn patch_doc(&self, pos: usize) -> usize {
        self.header_doc + 1 + 2 * (self.txs + pos)
    }
}
/// Compressed parts and (offset, length, raw length) of each.
type Frames = (Vec<u8>, Vec<(usize, usize, usize)>);

/// Header and point reads can reuse a verified part without another
/// read or decompression.
struct Projection {
    near: Box<[projection::Nearby]>,
    headers: Vec<[u8; HEADER_LEN]>,
    raw: Vec<u8>,
}
/// What compiling a part needs from the shared section.
struct Shared {
    templates: Vec<Vec<Op>>,
    /// Column key -> dense id used by `Op::Column` / `Op::Cached`.
    dense: IdMap,
    cached: Vec<bool>,
    dict: Vec<Atom>,
    v3: bool,
    v4: bool,
    v6: bool,
    /// JC06: compressed parts, (offset, length, raw length) of each in
    /// `frames`, and the shared section as their dictionary.
    frames: Vec<u8>,
    /// Sealed multi-part blocks read compressed parts at this file offset.
    source: Option<(Arc<std::fs::File>, u64)>,
    spans: Vec<(usize, usize, usize)>,
    parts: Vec<std::ops::Range<usize>>,
    done: Vec<bool>,
    compiled: usize,
    projected: IdMap<Projection>,
    dictionary: Option<zstd::dict::DecoderDictionary<'static>>,
    dictionary_bytes: usize,
    /// Block hash and part digests from a seal (`check_parts`).
    sealed: Option<([u8; 32], Vec<[u8; 32]>)>,
    /// Which of the block's seal digests (the head first, then every part)
    /// its stored bytes were already found to match in this process, kept by
    /// the pool across preparations (`remember`).
    checked: Option<Arc<[AtomicBool]>>,
}
impl Shared {
    fn release_frames(&mut self) {
        if self.compiled + self.projected.len() == self.parts.len() {
            self.frames = Vec::new();
            self.source = None;
            self.dictionary = None;
            self.dictionary_bytes = 0;
        }
    }
}
/// JC06 frame: the shared section, and every part with its raw size, as
/// ranges of the frame. `head` ends where the parts begin.
pub(crate) struct FrameParts {
    pub(crate) head: usize,
    pub(crate) shared: std::ops::Range<usize>,
    pub(crate) shared_raw: usize,
    pub(crate) parts: Vec<(std::ops::Range<usize>, usize)>,
}
/// Layout of a JC06 frame: u64 raw and compressed size of the shared section,
/// u32 part count, u64 raw and compressed size of every part, then the
/// shared section and the parts.
pub(crate) fn frame_parts(frame: &[u8]) -> Res<FrameParts> {
    frame_layout(frame, frame.len())
}
/// Parse only the size table, checking all ranges against the directory
/// extent before a file-backed reader uses them.
pub(crate) fn frame_layout(frame: &[u8], extent: usize) -> Res<FrameParts> {
    fn size(fr: &mut Read<'_>) -> Res<usize> {
        let n = fr.u64()?;
        if n > MAX as u64 {
            return Err("part limit".into());
        }
        Ok(n as usize)
    }
    let mut fr = Read::new(frame);
    let (shared_raw, shared_z) = (size(&mut fr)?, size(&mut fr)?);
    let n = fr.u32()? as usize;
    if n == 0 || n > (frame.len() - fr.p) / 16 {
        return Err("part count".into());
    }
    let start = fr.p + 16 * n;
    let head = start
        .checked_add(shared_z)
        .filter(|&v| v <= extent)
        .ok_or("shared extent")?;
    let shared = start..head;
    let mut parts = Vec::with_capacity(n);
    let mut at = head;
    for _ in 0..n {
        let (raw, z) = (size(&mut fr)?, size(&mut fr)?);
        let end = at
            .checked_add(z)
            .filter(|&v| v <= extent)
            .ok_or("part extent")?;
        parts.push((at..end, raw));
        at = end;
    }
    if at != extent {
        return Err("frame extent".into());
    }
    Ok(FrameParts {
        head,
        shared,
        shared_raw,
        parts,
    })
}
/// Point reads only. Document numbers are stable for the lifetime of a
/// prepared block. Never carry these bytes across eviction or a file change.
/// A first visit records just a hint. A scan cannot displace reused pairs.
#[derive(Default)]
struct Points {
    slots: [Point; 8],
    bytes: usize,
}
#[derive(Default)]
struct Point {
    seen: usize,
    doc: usize,
    split: usize,
    pair: Box<[u8]>,
}
impl Points {
    fn slot(doc: usize) -> usize {
        // Most adjacent transaction documents are two programs apart.
        ((doc >> 1) ^ (doc >> 5)) % 8
    }

    fn get(&self, doc: usize) -> Option<(&[u8], &[u8])> {
        let p = &self.slots[Self::slot(doc)];
        // Document zero is always a ledger header.
        (doc != 0 && p.doc == doc).then(|| p.pair.split_at(p.split))
    }

    fn record(&mut self, doc: usize, tx: &[u8], meta: &[u8]) {
        let p = &mut self.slots[Self::slot(doc)];
        if std::mem::replace(&mut p.seen, doc) != doc || tx.len() + meta.len() > PAIR_BYTES {
            return;
        }
        self.bytes -= p.pair.len();
        p.doc = doc;
        p.split = tx.len();
        p.pair = [tx, meta].concat().into_boxed_slice();
        self.bytes += p.pair.len();
    }
}

/// Prepared block: shared literal arena plus flat document instructions.
/// Preparing does not itself authenticate the archive or recompute ledger roots.
///
/// JC06 blocks (added during integration) are cut into parts that compile on
/// their own; `open` compiles a part the first time one of its ledgers is
/// read. Ledgers stored in hash order are put back into it only when a whole
/// ledger is read.
pub struct Prepared {
    pool: Vec<u8>,
    atoms: Program,
    docs: Vec<Doc>,
    keys: Vec<Key>,
    tx_count: usize,
    tx_hashes: Vec<Option<[u8; 32]>>,
    points: Points,
    ledgers: Vec<Planned>,
    shared: Box<Shared>,
}
struct Compiler<'a> {
    pool: &'a mut Vec<u8>,
    templates: &'a [Vec<Op>],
    local: &'a [usize],
    calls: &'a [(usize, usize)],
    columns: &'a mut [Column],
    at: usize,
    atoms: &'a mut Program,
    docs: &'a mut Vec<Doc>,
    size: u64,
    uses_tx: bool,
}
impl Compiler<'_> {
    fn column(&self, dense: usize) -> Res<usize> {
        match self.local.get(dense) {
            Some(&k) if k != usize::MAX => Ok(k),
            _ => Err("missing column".into()),
        }
    }
    fn visit(&mut self, depth: usize) -> Res<()> {
        if depth > 64 {
            return Err("template depth".into());
        }
        let &(id, ctx) = self.calls.get(self.at).ok_or("shape exhausted")?;
        self.at += 1;
        let t = self.templates.get(id).ok_or("template id")?;
        for &op in t {
            let (prefix, a) = match op {
                Op::Value(a) => (Prefix(0), a),
                Op::Child => {
                    self.visit(depth + 1)?;
                    continue;
                }
                Op::Cached(k, prefix) => {
                    if ctx == 0 {
                        return Err("cached field without context".into());
                    }
                    let a = self.columns[self.column(k)?]
                        .last
                        .get(ctx)
                        .ok_or("missing cached field")?;
                    (prefix, a)
                }
                Op::Column(k, prefix) => {
                    let c = &mut self.columns[self.column(k)?];
                    let item = *c.items.get(c.pos).ok_or("column exhausted")?;
                    c.pos += 1;
                    let a = match item {
                        Item::Value(Atom { len: REPEAT, .. }) => {
                            c.last.get(ctx).ok_or("missing repeat")?
                        }
                        Item::Value(a) => a,
                        Item::Delta(width, z) => {
                            let a = c.last.get(ctx).ok_or("missing delta base")?;
                            if a.len != u32::from(width) {
                                return Err("context delta width".into());
                            }
                            let mut b = [0u8; 8];
                            b[8 - width as usize..].copy_from_slice(bytes(self.pool, a)?);
                            let d = ((z >> 1) as i64) ^ -((z & 1) as i64);
                            let n = u64::from_be_bytes(b).wrapping_add(d as u64);
                            if width == 4 && n > u32::MAX as u64 {
                                return Err("context delta overflow".into());
                            }
                            append(self.pool, &n.to_be_bytes()[8 - width as usize..])?
                        }
                    };
                    if ctx != 0 {
                        c.last.set(ctx, a);
                    }
                    (prefix, a)
                }
            };
            self.uses_tx |= a.len == TX;
            let width = if matches!(a.len, TX | KEY) { 32 } else { a.len };
            // The atom limit bounds this total even on 32-bit targets.
            self.size += u64::from(prefix.header().len + width);
            prefix.emit(self.atoms, a);
            if self.atoms.count > MAX / 8 {
                return Err("instruction limit".into());
            }
        }
        Ok(())
    }
    fn doc(&mut self) -> Res<usize> {
        self.size = 0;
        self.uses_tx = false;
        self.visit(0)?;
        let end = self.atoms.words.len();
        let size = self.size;
        if size > MAX as u64 {
            return Err("document size".into());
        }
        let id = self.docs.len();
        // At most two words per instruction, and MAX / 8 instructions.
        self.docs.push(Doc {
            end: end as u32,
            size: size as u32,
        });
        Ok(id)
    }
}
/// A recipe is evaluated at most once. Its four inline arguments occupy the
/// same space as the computed key, which then replaces it in place.
enum Key {
    Recipe {
        domain: u8,
        count: u8,
        args: [Atom; 4],
    },
    Resolved([u8; 32]),
}
impl Key {
    fn resolve(&mut self, pool: &[u8]) -> Res<[u8; 32]> {
        match self {
            Self::Resolved(hash) => Ok(*hash),
            Self::Recipe {
                domain,
                count,
                args,
            } => {
                let mut pre = [0u8; 2 + 4 * 20];
                pre[1] = *domain;
                let mut at = 2;
                for &v in &args[..*count as usize] {
                    let arg = bytes(pool, v)?;
                    pre[at..at + arg.len()].copy_from_slice(arg);
                    at += arg.len();
                }
                let hash = sha512_half(&pre[..at]);
                *self = Self::Resolved(hash);
                Ok(hash)
            }
        }
    }
}

/// Locate the stream following a sealed part's dictionary. A literal
/// header cannot refer to a dictionary value, so skip each payload without
/// constructing key recipes or materializing signatures.
fn skip_dictionary(r: &mut Read<'_>) -> Res<()> {
    for _ in 0..r.items()? {
        match r.byte()? {
            0 => {
                let tag = r.var()?;
                let size = match tag {
                    1 => 64,
                    t if t & 1 == 0 && t >> 1 <= MAX as u64 => (t >> 1) as usize,
                    _ => return Err("value tag".into()),
                };
                r.take(size)?;
            }
            1 => {
                r.var()?;
            }
            2 => {
                r.byte()?;
                let n = r.count()?;
                if n > 4 {
                    return Err("key args".into());
                }
                for _ in 0..n {
                    if r.count()? == 0 {
                        r.blob()?;
                    }
                }
            }
            _ => return Err("dictionary tag".into()),
        }
    }
    Ok(())
}
/// Dictionary entries: values, hashes of the block's transactions, and keys
/// derived from arguments. An id names `base` first, then these entries.
fn read_dictionary(
    r: &mut Read<'_>,
    pool: &mut Vec<u8>,
    base: &[Atom],
    keys: &mut Vec<Key>,
) -> Res<Vec<Atom>> {
    let nd = r.items()?;
    let mut dict = Vec::with_capacity(nd);
    let first = keys.len();
    for _ in 0..nd {
        let atom = match r.byte()? {
            0 => value_append(r, pool)?,
            1 => Atom {
                at: u32::try_from(r.var()?).map_err(er)?,
                len: TX,
            },
            2 => {
                let domain = r.byte()?;
                let n = r.count()?;
                if n > 4 {
                    return Err("key args".into());
                }
                let mut args = [Atom { at: 0, len: 0 }; 4];
                for arg in &mut args[..n] {
                    let x = r.count()?;
                    *arg = if x == 0 {
                        append(pool, r.blob()?)?
                    } else {
                        // Resolve references once the complete dictionary is available.
                        Atom {
                            at: (x - 1) as u32,
                            len: REPEAT,
                        }
                    };
                }
                let at = u32::try_from(keys.len()).map_err(er)?;
                keys.push(Key::Recipe {
                    domain,
                    count: n as u8,
                    args,
                });
                Atom { at, len: KEY }
            }
            _ => return Err("dictionary tag".into()),
        };
        dict.push(atom)
    }
    for key in &mut keys[first..] {
        let Key::Recipe { count, args, .. } = key else {
            return Err("key recipe".into());
        };
        for arg in &mut args[..*count as usize] {
            if arg.len == REPEAT {
                let id = arg.at as usize;
                *arg = if id < base.len() {
                    base[id]
                } else {
                    *dict.get(id - base.len()).ok_or("key reference")?
                };
            }
            if ![4, 20].contains(&arg.len) {
                return Err("key argument is not literal".into());
            }
        }
    }
    Ok(dict)
}
fn decompress_frame(frame: &[u8]) -> Res<Vec<u8>> {
    let mut fr = Read::new(frame);
    let size = fr.u64()?;
    if size > MAX as u64 {
        return Err("block limit".into());
    }
    let raw = zstd::bulk::decompress(&frame[8..], size as usize).map_err(er)?;
    if raw.len() != size as usize {
        return Err("journal size".into());
    }
    Ok(raw)
}
impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared")
            .field("ledgers", &self.ledgers.len())
            .finish_non_exhaustive()
    }
}
impl Prepared {
    pub fn parse(frame: &[u8]) -> Res<Self> {
        let mut p = Self::open(frame)?;
        p.finish()?;
        Ok(p)
    }
    /// Eager JC02-JC05 reader. Kept for callers using the original name.
    pub fn for_read(frame: &[u8]) -> Res<Self> {
        Self::parse(frame)
    }
    /// For reading: JC02-JC05 frame, compiled except for the hash order of
    /// ledgers, which is restored when a whole ledger is read.
    pub fn open(frame: &[u8]) -> Res<Self> {
        Self::shared(&decompress_frame(frame)?, None)
    }
    /// Open a JC06 frame without compiling its parts.
    pub fn open_parts(frame: &[u8]) -> Res<Self> {
        let l = frame_parts(frame)?;
        let raw = Self::unpack_shared(frame, &l)?;
        let frames = frame[l.head..].to_vec();
        Self::open_layout(&raw, l, frames, 0)
    }
    /// Eagerly compile all parts and restore original transaction order.
    pub fn parse_parts(frame: &[u8]) -> Res<Self> {
        let mut p = Self::open_parts(frame)?;
        p.finish()?;
        Ok(p)
    }
    fn unpack_shared(frame: &[u8], l: &FrameParts) -> Res<Vec<u8>> {
        let raw = zstd::bulk::decompress(&frame[l.shared.clone()], l.shared_raw).map_err(er)?;
        if raw.len() != l.shared_raw {
            return Err("shared section size".into());
        }
        Ok(raw)
    }
    fn open_layout(raw: &[u8], l: FrameParts, frames: Vec<u8>, skip: usize) -> Res<Self> {
        let spans = l
            .parts
            .iter()
            .map(|(r, raw)| (r.start - l.head + skip, r.len(), *raw))
            .collect();
        Self::shared(raw, Some((frames, spans)))
    }
    /// The pool already checked the header and size table against the seal.
    /// Keep an owned single-part payload, or read each part from the same
    /// open file as the directory, including across an atomic file replacement.
    pub(crate) fn open_stored(
        payload: Vec<u8>,
        l: FrameParts,
        file: &Arc<std::fs::File>,
        offset: u64,
    ) -> Res<Self> {
        let raw = Self::unpack_shared(&payload[1..], &l)?;
        let head = 1 + l.head;
        if l.parts.len() == 1 {
            return Self::open_layout(&raw, l, payload, head);
        }
        let mut f = Self::open_layout(&raw, l, Vec::new(), 0)?;
        f.shared.source = Some((file.clone(), offset + head as u64));
        Ok(f)
    }
    /// Checks every part against its digest before compiling it: the block
    /// passed the full check when the digests were taken (`pool` seals).
    pub fn check_parts(&mut self, hash: [u8; 32], digests: Vec<[u8; 32]>) -> Res<()> {
        if digests.len() != self.shared.spans.len() || !self.shared.v6 {
            return Err("part digests".into());
        }
        self.shared.sealed = Some((hash, digests));
        Ok(())
    }
    /// For a block checked by its seal (`check_parts`): what earlier
    /// preparations of the same block in this process found. `checked` has a
    /// flag per seal digest (the head, then every part): a part whose flag is
    /// set already matched its digest and is not hashed again, and a part that
    /// matches sets it. `tx` holds the hashes of the block's transactions by
    /// position; they are taken from it and added to it. Both come from bytes
    /// that matched the seal, so neither is used for a block without one.
    pub(crate) fn remember(&mut self, checked: Arc<[AtomicBool]>, tx: Option<TxMemo>) {
        if self.shared.sealed.is_none() {
            return;
        }
        if checked.len() == self.shared.spans.len() + 1 {
            self.shared.checked = Some(checked);
        }
        if let Some(tx) = tx
            && self.shared.checked.is_some()
            && tx.hashes.len() == self.tx_count
        {
            // A read of a different ledger in this block should not
            // invalidate previously served lists. Only move the permutation
            // and the exact kind of successful read, never document offsets.
            for (l, old) in self.ledgers.iter_mut().zip(tx.layout) {
                if old.served != IdList::Unread
                    && old.sorted
                    && l.seq == old.seq
                    && l.first_tx == old.first_tx
                    && l.txs == old.txs
                    && l.part == old.part
                {
                    l.order = old.order;
                    l.sorted = true;
                    l.served = old.served;
                }
            }
            self.tx_hashes = tx.hashes;
        }
    }
    /// A projection exists only after checking the seal, column and
    /// sequence. An ID-only RPC also requested a header, but its part
    /// has already compiled. Borrow a single literal without executing
    /// arbitrary document programs during eviction.
    pub(crate) fn verified_headers(&self) -> impl Iterator<Item = &[u8; HEADER_LEN]> {
        let compiled = self.ledgers.iter().filter_map(|l| {
            if l.served != IdList::HeaderChecked || !self.shared.done[l.part] {
                return None;
            }
            let (mut pos, end, _) = self.document_range(l.header_doc).ok()?;
            if pos == end {
                return None;
            }
            let a = self.atoms.take(&mut pos);
            if pos != end || a.len != HEADER_LEN as u32 {
                return None;
            }
            let h: &[u8; HEADER_LEN] = bytes(&self.pool, a).ok()?.try_into().ok()?;
            (h[..4] == l.seq.to_be_bytes()).then_some(h)
        });
        self.shared
            .projected
            .values()
            .flat_map(|part| &part.headers)
            .chain(compiled)
    }

    pub(crate) fn recalled_ids(&self, i: usize, seq: u32, storage: bool) -> Option<Vec<[u8; 32]>> {
        self.ledgers
            .get(i)?
            .recalled_ids(&self.tx_hashes, seq, storage)
    }

    /// Only a point read that has to compile a checked part can enter
    /// the pool's small reserve. Warm reads already have a document cache.
    pub(crate) fn cold_sealed_part(&self, i: usize) -> bool {
        self.shared.checked.is_some()
            && self
                .ledgers
                .get(i)
                .is_some_and(|l| !self.shared.done[l.part])
    }

    pub(crate) fn served_ids(&mut self, i: usize, checked: bool) {
        if self.shared.checked.is_some() {
            let seen = &mut self.ledgers[i].served;
            if checked {
                *seen = IdList::HeaderChecked;
            } else if *seen == IdList::Unread {
                *seen = IdList::Encoded;
            }
        }
    }

    pub(crate) fn into_memo(self) -> Option<TxMemo> {
        self.shared.checked.as_ref()?;
        if !self.tx_hashes.iter().any(Option::is_some) {
            return None;
        }
        let mut bytes = self.tx_hashes.capacity() * std::mem::size_of::<Option<[u8; 32]>>();
        let layout = if self.ledgers.iter().any(|l| l.served != IdList::Unread) {
            bytes += self.layout_bytes();
            self.ledgers
        } else {
            Vec::new()
        };
        Some(TxMemo {
            hashes: self.tx_hashes,
            layout,
            bytes,
        })
    }

    fn layout_bytes(&self) -> usize {
        self.ledgers.capacity() * std::mem::size_of::<Planned>()
            + self
                .ledgers
                .iter()
                .map(|l| l.order.capacity() * std::mem::size_of::<u32>())
                .sum::<usize>()
    }

    /// Header projections and many individual index reads need no hashes.
    /// Reserve the checked layout count only when a program needs them.
    fn ensure_ids(&mut self) -> Res<()> {
        if self.tx_hashes.is_empty() {
            self.tx_hashes
                .try_reserve_exact(self.tx_count)
                .map_err(er)?;
            self.tx_hashes.resize(self.tx_count, None);
        }
        Ok(())
    }
    fn known_tx(&self, index: usize) -> Res<Option<[u8; 32]>> {
        self.tx_hashes
            .get(index)
            .copied()
            .ok_or_else(|| "TX hash index".into())
    }
    /// Shared section of `raw`; for JC02-JC05 the single part that follows it is
    /// compiled too, for JC06 `parts` holds the compressed parts.
    fn shared(raw: &[u8], parts: Option<Frames>) -> Res<Self> {
        let mut r = Read::new(raw);
        let magic = r.take(4)?;
        let v6 = magic == b"JC06";
        let v5 = magic == b"JC05" || v6;
        let v4 = magic == b"JC04" || v5;
        let v3 = magic == b"JC03" || v4;
        if !v3 && magic != b"JC02" {
            return Err("journal magic".into());
        }
        if v6 != parts.is_some() {
            return Err("journal parts".into());
        }
        let layout_bytes = r.blob()?;
        let mut part_ledgers = vec![];
        if v6 {
            let mut pr = Read::new(r.blob()?);
            for _ in 0..pr.items()? {
                part_ledgers.push(pr.count()?);
            }
            pr.end()?;
        }
        let mut pool = Vec::with_capacity(raw.len());
        let mut keys = vec![];
        let dict = read_dictionary(&mut r, &mut pool, &[], &mut keys)?;
        let mut templates = vec![];
        let mut short = IdMap::default();
        let mut dense = IdMap::default();
        let mut cached = Vec::new();
        for _ in 0..r.items()? {
            let mut t = vec![];
            for _ in 0..r.items()? {
                let op = match r.byte()? {
                    0 => Op::Value(template_value(&mut pool, &mut short, r.blob()?)?),
                    tag @ (1 | 3) => {
                        if tag == 3 && !v5 {
                            return Err("template tag".into());
                        }
                        let key = usize::try_from(r.var()?).map_err(er)?;
                        let next = dense.len();
                        let k = *dense.entry(key).or_insert_with(|| {
                            cached.push(false);
                            next
                        });
                        let prefix = Prefix::take(&mut t);
                        if tag == 1 {
                            Op::Column(k, prefix)
                        } else {
                            cached[k] = true;
                            Op::Cached(k, prefix)
                        }
                    }
                    2 => Op::Child,
                    _ => return Err("template tag".into()),
                };
                t.push(op);
            }
            templates.push(t)
        }
        // The layout of every ledger, before any document is compiled.
        let total_raw = parts
            .as_ref()
            .map_or(raw.len(), |(_, s)| s.iter().map(|x| x.2).sum::<usize>());
        // The raw size of a part comes from the frame header. Tie it to the
        // compressed bytes that are really there, so that the counts bounded
        // by `total_raw` below are bounded by the input, not by the header.
        if let Some((_, spans)) = &parts
            && spans.iter().any(|&(_, len, raw)| raw > zstd_bound(len))
        {
            return Err("part size".into());
        }
        let mut lr = Read::new(layout_bytes);
        let mut ledgers = vec![];
        let mut first_tx = 0;
        // Transactions and patches of all ledgers so far: the limit is on the
        // sum, since the allocations below are sized by the sum.
        let mut planned = 0;
        for _ in 0..lr.count()? {
            let seq = u32::try_from(lr.var()?).map_err(er)?;
            let nt = lr.count()?;
            // Every transaction takes at least two shapes of a byte each.
            if !plan(&mut planned, nt, total_raw) {
                return Err("TX layout count".into());
            }
            let canonical = v5 && lr.b.get(lr.p) == Some(&2);
            let order = if canonical {
                lr.byte()?;
                Vec::new()
            } else if v5 {
                read_order(&mut lr, nt)?
            } else {
                Vec::new()
            };
            let patches = lr.count()?;
            if !plan(&mut planned, patches, total_raw) {
                return Err("patch layout count".into());
            }
            ledgers.push(Planned {
                seq,
                txs: nt,
                patches,
                order,
                first_tx,
                part: 0,
                header_doc: usize::MAX,
                sorted: !canonical,
                served: IdList::Unread,
            });
            first_tx += nt;
        }
        lr.end()?;
        let (frames, spans) = parts.unwrap_or_default();
        let mut ranges = vec![];
        if v6 {
            if part_ledgers.len() != spans.len()
                || part_ledgers.contains(&0)
                || part_ledgers.iter().sum::<usize>() != ledgers.len()
            {
                return Err("part ledgers".into());
            }
            let mut at = 0;
            for (p, &n) in part_ledgers.iter().enumerate() {
                for l in &mut ledgers[at..at + n] {
                    l.part = p;
                }
                ranges.push(at..at + n);
                at += n;
            }
        } else {
            ranges.push(0..ledgers.len());
        }
        let dictionary = v6.then(|| zstd::dict::DecoderDictionary::copy(raw));
        let n_parts = ranges.len();
        let mut prepared = Self {
            pool,
            atoms: Program::default(),
            docs: vec![],
            keys,
            tx_count: first_tx,
            tx_hashes: Vec::new(),
            points: Points::default(),
            ledgers,
            shared: Box::new(Shared {
                templates,
                dense,
                cached,
                dict,
                v3,
                v4,
                v6,
                frames,
                source: None,
                spans,
                parts: ranges,
                done: vec![false; n_parts],
                compiled: 0,
                projected: IdMap::default(),
                dictionary_bytes: if v6 { raw.len() } else { 0 },
                dictionary,
                sealed: None,
                checked: None,
            }),
        };
        if !v6 {
            prepared.compile(0, &raw[r.p..])?;
        }
        Ok(prepared)
    }
    /// Compiles every part and restores the original order of every ledger.
    fn finish(&mut self) -> Res<()> {
        for i in 0..self.ledgers.len() {
            self.sorted(i)?;
        }
        Ok(())
    }
    /// Parts compiled so far.
    pub fn compiled_parts(&self) -> usize {
        self.shared.compiled
    }
    fn ledger_part(&mut self, i: usize) -> Res<()> {
        let p = self.ledgers.get(i).ok_or("ledger index")?.part;
        if self.shared.done[p] {
            return Ok(());
        }
        let bytes = match self.shared.projected.remove(&p) {
            Some(projection) => projection.raw,
            None => self.part_bytes(p)?,
        };
        self.compile(p, &bytes)
    }
    fn part_bytes(&self, p: usize) -> Res<Vec<u8>> {
        let (at, len, raw) = self.shared.spans[p];
        let mut stored;
        let compressed = if let Some((file, offset)) = &self.shared.source {
            stored = vec![0; len];
            file.read_exact_at(&mut stored, offset + at as u64)
                .map_err(er)?;
            &stored[..]
        } else {
            self.shared.frames.get(at..at + len).ok_or("part extent")?
        };
        if let Some((hash, digests)) = &self.shared.sealed {
            let flag = self.shared.checked.as_ref().map(|c| &c[p + 1]);
            if !flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                if seal_digest(hash, compressed) != digests[p] {
                    return Err("part does not match its seal".into());
                }
                if let Some(f) = flag {
                    f.store(true, Ordering::Release);
                }
            }
        }
        let bytes = {
            let d = self.shared.dictionary.as_ref().ok_or("journal parts")?;
            let mut z = zstd::bulk::Decompressor::with_prepared_dictionary(d).map_err(er)?;
            z.decompress(compressed, raw).map_err(er)?
        };
        if bytes.len() != raw {
            return Err("part size".into());
        }
        Ok(bytes)
    }
    /// Populate the permutation for a ledger stored in hash order.
    fn sorted(&mut self, i: usize) -> Res<()> {
        self.ledger_part(i)?;
        if self.ledgers[i].sorted {
            return Ok(());
        }
        let l = &self.ledgers[i];
        let (first, header, n) = (l.first_tx, l.header_doc, l.txs);
        self.ensure_ids()?;
        let v6 = self.shared.v6;
        let mut tx = Vec::with_capacity(n);
        let mut bytes = Vec::new();
        for k in 0..n {
            let id = header + 1 + 2 * k;
            // Derived hashes name encoded positions in JC06, original ones before.
            let index = v6.then_some(first + k);
            let known = match index {
                Some(k) => self.known_tx(k)?,
                None => None,
            };
            let hash = match known {
                Some(hash) => hash,
                None => {
                    // TX programs cannot refer to TX-derived hashes (checked when compiled).
                    self.write_document(id, &mut bytes)?;
                    let hash = shamap::tx_id(&bytes);
                    if let Some(k) = index {
                        self.tx_hashes[k] = Some(hash);
                    }
                    hash
                }
            };
            tx.push((hash, k as u32));
        }
        tx.sort_unstable();
        if tx.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err("canonical TX hash duplicate".into());
        }
        if !v6 {
            for (k, (hash, _)) in tx.iter().enumerate() {
                self.tx_hashes[first + k] = Some(*hash);
            }
        }
        self.ledgers[i]
            .order
            .extend(tx.into_iter().map(|(_, pos)| pos));
        self.ledgers[i].sorted = true;
        Ok(())
    }
    /// Compiles part `p` from its bytes: shapes, contexts and columns.
    fn compile(&mut self, p: usize, raw: &[u8]) -> Res<()> {
        // A failed part must not shift the boundaries of a later one.
        let (words, count) = (self.atoms.words.len(), self.atoms.count);
        let (pool, keys, docs) = (self.pool.len(), self.keys.len(), self.docs.len());
        let result = self.compile_part(p, raw, None);
        if result.is_err() {
            self.atoms.words.truncate(words);
            self.atoms.count = count;
            self.pool.truncate(pool);
            self.keys.truncate(keys);
            self.docs.truncate(docs);
        }
        result
    }
    fn compile_part(&mut self, p: usize, raw: &[u8], through: Option<(usize, usize)>) -> Res<()> {
        let sh = &*self.shared;
        let (v3, v4) = (sh.v3, sh.v4);
        let mut r = Read::new(raw);
        let pool = &mut self.pool;
        // Reserve once for literal bytes. Underestimating them can
        // otherwise double the permanent arena mid-part.
        pool.reserve(raw.len().saturating_mul(4) / 5);
        // A JC06 part starts with its own dictionary; its ids follow the shared ones.
        let local = if sh.v6 {
            read_dictionary(&mut r, pool, &sh.dict, &mut self.keys)?
        } else {
            vec![]
        };
        let base = &sh.dict;
        let lookup = |id: usize| -> Option<Atom> {
            if id < base.len() {
                Some(base[id])
            } else {
                local.get(id - base.len()).copied()
            }
        };
        let dict_len = base.len() + local.len();
        let ns = r.count()?;
        // At least one byte each for the shape and context, even in v3.
        if ns > (r.b.len() - r.p) / 2 {
            return Err("count exceeds input".into());
        }
        // Each visit needs the template id and context together. Compute
        // both reservation bounds while decoding the schedule.
        let part = &sh.parts[p];
        let range = part.start..through.map_or(part.end, |(i, _)| i + 1);
        let sizes = |i: usize, l: &Planned| match through {
            Some((last, take)) if i == last => (take, 0),
            _ => (l.txs, l.patches),
        };
        // One shape per document at a minimum. Validate the count
        // before reserving storage, including for a short read.
        let planned_docs = range
            .clone()
            .try_fold(0usize, |n, i| {
                let (txs, patches) = sizes(i, &self.ledgers[i]);
                txs.checked_add(patches)?
                    .checked_mul(2)?
                    .checked_add(1)?
                    .checked_add(n)
            })
            .filter(|&n| n <= ns)
            .ok_or("document layout count")?;
        let mut calls = Vec::with_capacity(ns.min(1_000_000));
        let mut needed = Vec::new();
        let mut operations = 0usize;
        let mut slots = 0;
        let mut record = |id: usize, ctx: usize| -> Res<()> {
            operations = operations
                .checked_add(sh.templates.get(id).ok_or("template id")?.len())
                .ok_or("instruction limit")?;
            slots = slots.max(ctx.saturating_add(1));
            calls.push((id, ctx));
            Ok(())
        };
        if v3 {
            let mut s = Read::new(r.blob()?);
            let mut c = Read::new(r.blob()?);
            if ns > s.b.len() || ns > c.b.len() {
                return Err("count exceeds input".into());
            }
            let mut prev = 0u64;
            let mut selected = ns;
            if through.is_some() {
                (selected, needed) = projection::prefix_counts(sh, s.b, planned_docs)?;
                if selected > ns {
                    return Err("shape count".into());
                }
            }
            for _ in 0..selected {
                let id = s.count()?;
                let z = c.var()?;
                let d = ((z >> 1) as i64) ^ -((z & 1) as i64);
                prev = prev.wrapping_add(d as u64);
                record(id, usize::try_from(prev).map_err(er)?)?;
            }
            if through.is_none() {
                s.end()?;
                c.end()?;
            }
        } else {
            for _ in 0..ns {
                record(r.count()?, r.count()?)?;
            }
        }
        let n_columns = r.items()?;
        let mut columns = Vec::with_capacity(n_columns.min(sh.dense.len()));
        let mut map = vec![usize::MAX; sh.dense.len()];
        // Bound dense storage across the part, regardless of sparse IDs.
        const MAX_DENSE_SLOTS: usize = 1 << 18;
        let mut budget = ns.saturating_mul(6).min(MAX_DENSE_SLOTS);
        for _ in 0..n_columns {
            let key = usize::try_from(r.var()?).map_err(er)?;
            let count = r.count()?;
            let mode = r.byte()?;
            let mut c = Read::new(r.blob()?);
            // Modes 0 and 1 spend at least a byte per item.
            if mode != 2 && count > c.b.len() {
                return Err("count exceeds input".into());
            }
            let all = count;
            let count = if through.is_some() {
                let v = sh.dense.get(&key).map_or(0, |&k| needed[k]);
                if v == 0 {
                    continue;
                }
                if v > all {
                    return Err("column count".into());
                }
                v
            } else {
                count
            };
            let mut items = Vec::with_capacity(count.min(c.b.len()));
            match mode {
                0 => {
                    for _ in 0..count {
                        let tag = c.count()?;
                        items.push(if tag == 0 {
                            Item::Value(value_append(&mut c, pool)?)
                        } else if tag == 1 {
                            Item::Value(Atom { at: 0, len: REPEAT })
                        } else if v3 && [2, 3].contains(&tag) {
                            Item::Delta(if tag == 2 { 4 } else { 8 }, c.var()?)
                        } else {
                            let id = tag
                                .checked_sub(if v3 { 4 } else { 2 })
                                .ok_or("dictionary id")?;
                            Item::Value(lookup(id).ok_or("dictionary id")?)
                        });
                    }
                }
                1 => {
                    let width = c.byte()? as usize;
                    if ![4, 8].contains(&width) {
                        return Err("delta width".into());
                    }
                    let mut prev = 0u64;
                    for _ in 0..count {
                        let z = c.var()?;
                        let d = ((z >> 1) as i64) ^ -((z & 1) as i64);
                        prev = prev.wrapping_add(d as u64);
                        if width == 4 && prev > u32::MAX as u64 {
                            return Err("delta overflow".into());
                        }
                        items.push(Item::Value(append(pool, &prev.to_be_bytes()[8 - width..])?));
                    }
                }
                2 if v4 => {
                    let data = c.take(c.b.len() - c.p)?;
                    joint::decode_first(data, all, count, dict_len, |token| {
                        items.push(match token {
                            joint::Scalar::Literal(v) => Item::Value(append(pool, v)?),
                            joint::Scalar::Dictionary(id) => {
                                Item::Value(lookup(id).ok_or("dictionary id")?)
                            }
                            joint::Scalar::Repeat => Item::Value(Atom { at: 0, len: REPEAT }),
                            joint::Scalar::ContextDelta(w, z) => Item::Delta(w, z),
                        });
                        Ok(())
                    })?;
                }
                _ => return Err("column mode".into()),
            }
            if count == all {
                c.end()?;
            }
            // A column no template names would stay unread.
            let Some(&d) = sh.dense.get(&key) else {
                if items.is_empty() {
                    continue;
                }
                return Err("unused programs".into());
            };
            if map[d] != usize::MAX {
                return Err("duplicate column".into());
            }
            map[d] = columns.len();
            let remember = sh.cached[d]
                || items.iter().any(|item| {
                    matches!(
                        item,
                        Item::Delta(..) | Item::Value(Atom { len: REPEAT, .. })
                    )
                });
            let last = FieldCache::new(remember, slots, &mut budget);
            columns.push(Column {
                items,
                pos: 0,
                last,
            });
        }
        r.end()?;
        // A shape contributes one instruction per operation except
        // child calls. Every non-root shape has exactly one such parent.
        let added = operations.saturating_sub(
            calls
                .len()
                .checked_sub(planned_docs)
                .ok_or("document layout count")?,
        );
        if added > (MAX / 8).saturating_sub(self.atoms.count) {
            return Err("instruction limit".into());
        }
        // Reserve a little slack for wide operands and uncommon tags.
        let reserve = (added + added / 16).min(raw.len().saturating_mul(4));
        self.atoms.reserve(reserve)?;
        self.docs.try_reserve_exact(planned_docs).map_err(er)?;
        let mut c = Compiler {
            pool,
            templates: &sh.templates,
            local: &map,
            calls: &calls,
            columns: &mut columns,
            at: 0,
            atoms: &mut self.atoms,
            docs: &mut self.docs,
            size: 0,
            uses_tx: false,
        };
        for i in range {
            let l = &mut self.ledgers[i];
            let (txs, patches) = sizes(i, l);
            if through.is_none() && !l.sorted {
                // Charge the lazy permutation to the block when it is compiled.
                l.order.try_reserve_exact(l.txs).map_err(er)?;
            }
            l.header_doc = c.doc()?;
            for _ in 0..txs {
                c.doc()?;
                if c.uses_tx {
                    return Err("TX depends on TX hash".into());
                }
                c.doc()?;
            }
            for _ in 0..patches {
                c.doc()?;
                c.doc()?;
            }
        }
        if c.at != calls.len() || c.columns.iter().any(|c| c.pos != c.items.len()) {
            return Err("unused programs".into());
        }
        if through.is_some() {
            return Ok(());
        }
        self.shared.done[p] = true;
        self.shared.compiled += 1;
        self.shared.release_frames();
        if self.shared.compiled == self.shared.parts.len() {
            // All programs own their atoms now. A fully compiled block
            // no longer needs the compressed input or compiler tables.
            let sh = &mut self.shared;
            sh.templates = Vec::new();
            sh.dense = IdMap::default();
            sh.cached = Vec::new();
            sh.dict = Vec::new();
            self.keys.shrink_to_fit();
            self.docs.shrink_to_fit();
            self.pool.shrink_to_fit();
            self.atoms.words.shrink_to_fit();
        }
        Ok(())
    }
    /// Document of the transaction a derived hash names.
    fn tx_document(&mut self, index: usize) -> Res<usize> {
        let i = self
            .ledgers
            .partition_point(|l| l.first_tx <= index)
            .checked_sub(1)
            .ok_or("TX document")?;
        let k = index - self.ledgers[i].first_tx;
        if k >= self.ledgers[i].txs {
            return Err("TX document".into());
        }
        if self.shared.v6 {
            self.ledger_part(i)?;
            Ok(self.ledgers[i].header_doc + 1 + 2 * k)
        } else {
            self.sorted(i)?;
            Ok(self.ledgers[i].tx_doc(k))
        }
    }
    #[inline]
    fn transaction_id(&mut self, index: usize) -> Res<[u8; 32]> {
        if let Some(Some(id)) = self.tx_hashes.get(index) {
            return Ok(*id);
        }
        self.compute_id(index)
    }

    fn compute_id(&mut self, index: usize) -> Res<[u8; 32]> {
        if index >= self.tx_count {
            return Err("TX hash index".into());
        }
        self.ensure_ids()?;
        let doc = self.tx_document(index)?;
        let hash = shamap::tx_id(&self.document(doc)?);
        self.tx_hashes[index] = Some(hash);
        Ok(hash)
    }

    /// Read IDs without materializing metadata. A caller that needs
    /// hash order can start in storage order, often already sorted.
    pub(crate) fn tx_ids(&mut self, ledger: usize, storage: bool) -> Res<Vec<[u8; 32]>> {
        // Compile and check the part even on a memo hit. Restoring the
        // layout also checks for duplicate IDs in canonical hash order.
        self.sorted(ledger)?;
        let l = &self.ledgers[ledger];
        let (first, n) = (l.first_tx, l.txs);
        let remap = storage && self.shared.v6 && !l.order.is_empty();
        let mut ids = Vec::with_capacity(n);
        for k in 0..n {
            let i = if remap {
                self.ledgers[ledger].encoded(k)
            } else {
                k
            };
            ids.push(self.transaction_id(first + i)?);
        }
        Ok(ids)
    }

    fn document(&mut self, id: usize) -> Res<Vec<u8>> {
        let mut bytes = Vec::new();
        self.write_document(id, &mut bytes)?;
        Ok(bytes)
    }
    fn document_range(&self, id: usize) -> Res<(usize, usize, usize)> {
        let d = self.docs.get(id).ok_or("document index")?;
        let start = if id == 0 { 0 } else { self.docs[id - 1].end };
        Ok((start as usize, d.end as usize, d.size as usize))
    }
    fn write_document(&mut self, id: usize, out: &mut Vec<u8>) -> Res<()> {
        self.emit_document(id, out, Self::transaction_id)
    }
    #[inline]
    fn emit_document(
        &mut self,
        id: usize,
        out: &mut Vec<u8>,
        mut hash: impl FnMut(&mut Self, usize) -> Res<[u8; 32]>,
    ) -> Res<()> {
        let (start, end, size) = self.document_range(id)?;
        out.clear();
        out.reserve_exact(size);
        let mut at = start;
        while at < end {
            let a = self.atoms.take(&mut at);
            if a.field() {
                out.extend(bytes(&self.pool, Prefix(a.len).header())?);
            }
            let a = a.value();
            if a.len == TX {
                out.extend(hash(self, a.at as usize)?)
            } else if a.len == KEY {
                let key = self.keys.get_mut(a.at as usize).ok_or("key id")?;
                let h = key.resolve(&self.pool)?;
                out.extend(h);
            } else {
                out.extend(bytes(&self.pool, a)?)
            }
        }
        Ok(())
    }
    /// Transaction at position `index` of the block, in original order.
    pub fn tx(&mut self, index: usize) -> Res<(Vec<u8>, Vec<u8>)> {
        let i = self
            .ledgers
            .partition_point(|l| l.first_tx <= index)
            .checked_sub(1)
            .ok_or("TX index")?;
        self.tx_at(i, index - self.ledgers[i].first_tx)
    }
    /// Original position within a known ledger. No block-wide search.
    pub(crate) fn tx_at(&mut self, i: usize, k: usize) -> Res<(Vec<u8>, Vec<u8>)> {
        if self.txs_in(i).is_none_or(|n| k >= n) {
            return Err("TX index".into());
        }
        self.sorted(i)?;
        let t = self.ledgers[i].tx_doc(k);
        if let Some((tx, meta)) = self.points.get(t) {
            return Ok((tx.to_vec(), meta.to_vec()));
        }
        let tx = self.document(t)?;
        let meta = self.document(t + 1)?;
        self.points.record(t, &tx, &meta);
        Ok((tx, meta))
    }
    /// Skip a metadata document only if its first field proves a different
    /// transaction index. Other encodings still use the full reconstruction.
    fn index_prefix(&self, id: usize) -> Res<Option<u32>> {
        let (mut pos, end, _) = self.document_range(id)?;
        if pos == end {
            return Ok(None);
        }
        let a = self.atoms.take(&mut pos);
        if a.field()
            && a.value().len == 4
            && bytes(&self.pool, Prefix(a.len).header())? == [0x20, 0x1c]
        {
            return Ok(Some(u32::from_be_bytes(
                bytes(&self.pool, a.value())?.try_into().map_err(er)?,
            )));
        }
        Ok(None)
    }
    /// Transaction of ledger `ledger` whose metadata has TransactionIndex
    /// `index`, without the rest of the ledger. Ledgers are encoded in
    /// TransactionIndex order, so the position is tried first.
    pub fn tx_with_index(&mut self, ledger: usize, index: u32) -> Res<Option<(Vec<u8>, Vec<u8>)>> {
        self.ledger_part(ledger)?;
        let (header, n) = (self.ledgers[ledger].header_doc, self.ledgers[ledger].txs);
        let at = index as usize;
        let tries = (at < n)
            .then_some(at)
            .into_iter()
            .chain((0..n).filter(|&k| k != at));
        for k in tries {
            let id = header + 2 + 2 * k;
            if k != at && self.index_prefix(id)?.is_some_and(|n| n != index) {
                continue;
            }
            if let Some((tx, meta)) = self.points.get(id - 1) {
                if tx_index(meta) == Some(index) {
                    return Ok(Some((tx.to_vec(), meta.to_vec())));
                }
                continue;
            }
            let meta = self.document(id)?;
            if tx_index(&meta) == Some(index) {
                let tx = self.document(id - 1)?;
                self.points.record(id - 1, &tx, &meta);
                return Ok(Some((tx, meta)));
            }
        }
        Ok(None)
    }
    pub fn patch(&mut self, ledger: usize, index: usize) -> Res<([u8; 32], Vec<u8>)> {
        self.ledger_part(ledger)?;
        let l = &self.ledgers[ledger];
        if index >= l.patches {
            return Err("patch index".into());
        }
        let k = l.patch_doc(index);
        Ok((
            self.document(k)?
                .try_into()
                .map_err(|_| "patch key width")?,
            self.document(k + 1)?,
        ))
    }
    /// Number of ledgers in the block.
    pub fn ledger_count(&self) -> usize {
        self.ledgers.len()
    }
    /// Sequence of ledger `index`.
    pub fn seq(&self, index: usize) -> Option<u32> {
        self.ledgers.get(index).map(|l| l.seq)
    }
    /// Transactions in ledger `index`.
    pub fn txs_in(&self, index: usize) -> Option<usize> {
        self.ledgers.get(index).map(|l| l.txs)
    }
    pub fn row(&mut self, index: usize) -> Res<Row> {
        let mut row = self.row_txs(index)?;
        let count = self.ledgers[index].patches;
        row.patches.reserve_exact(count);
        for k in 0..count {
            let key = self.ledgers[index].patch_doc(k);
            row.patches.push((
                self.document(key)?
                    .try_into()
                    .map_err(|_| "patch key width")?,
                self.document(key + 1)?,
            ));
        }
        Ok(row)
    }
    /// Project the dedicated header column from a part whose digest has just
    /// been checked. Only accept the simple literal form emitted by the writer.
    /// Any other shape or representation falls back to the normal compiler.
    fn header_column(&self, p: usize, raw: &[u8]) -> Res<Vec<[u8; HEADER_LEN]>> {
        let sh = &self.shared;
        let header = *sh
            .dense
            .get(&(HEADER_COLUMN as usize))
            .ok_or("header column")?;
        let mut r = Read::new(raw);
        skip_dictionary(&mut r)?;
        let ns = r.count()?;
        let mut shapes = Read::new(r.blob()?);
        let contexts = r.blob()?;
        if ns > shapes.b.len() || ns > contexts.len() {
            return Err("shape count".into());
        }
        // Each shape consumes one node and opens one node per child.
        // Check the root of each header and the exact column cardinality.
        // A sealed part has already passed complete document validation.
        let range = sh.parts[p].clone();
        let children: Vec<_> = if range.len() > 1 {
            sh.templates
                .iter()
                .map(|t| t.iter().filter(|op| matches!(op, Op::Child)).count())
                .collect()
        } else {
            Vec::new()
        };
        let mut skip = 0usize;
        for l in &self.ledgers[range.clone()] {
            while skip != 0 {
                skip -= 1;
                skip += *children.get(shapes.count()?).ok_or("template id")?;
            }
            let t = sh.templates.get(shapes.count()?).ok_or("template id")?;
            if !matches!(t.as_slice(), [Op::Column(k, Prefix(0))] if *k == header) {
                return Err("header shape".into());
            }
            skip = 2 * (l.txs + l.patches);
        }
        for _ in 0..r.items()? {
            let key = r.var()?;
            let count = r.count()?;
            let mode = r.byte()?;
            let data = r.blob()?;
            if key != u64::from(HEADER_COLUMN) {
                continue;
            }
            if count != range.len() || count > data.len() / HEADER_LEN {
                return Err("header encoding".into());
            }
            let mut out = Vec::with_capacity(count);
            match mode {
                0 => {
                    let mut values = Read::new(data);
                    for _ in 0..count {
                        if values.var()? != 0 || values.var()? != 2 * HEADER_LEN as u64 {
                            return Err("header literal".into());
                        }
                        out.push(values.array::<HEADER_LEN>()?);
                    }
                    values.end()?;
                }
                2 => joint::decode_into(data, count, 0, |v| {
                    let joint::Scalar::Literal(bytes) = v else {
                        return Err("header literal".into());
                    };
                    out.push(bytes.try_into().map_err(er)?);
                    Ok(())
                })?,
                _ => return Err("header encoding".into()),
            }
            if out
                .iter()
                .zip(&self.ledgers[range])
                .any(|(h, l)| h[..4] != l.seq.to_be_bytes())
            {
                return Err("header sequence".into());
            }
            return Ok(out);
        }
        Err("header column".into())
    }
    /// Each projection changes the cache estimate once. Compiling a
    /// previously projected part replaces its header vector with its program.
    pub(crate) fn revision(&self) -> (usize, usize) {
        (
            2 * self.shared.compiled + self.shared.projected.len(),
            self.points.bytes + self.tx_hashes.capacity() * std::mem::size_of::<Option<[u8; 32]>>(),
        )
    }
    /// Header of ledger `index`, without touching its transactions or patches.
    pub fn header(&mut self, index: usize) -> Res<Vec<u8>> {
        let p = self.ledgers.get(index).ok_or("ledger index")?.part;
        if !self.shared.done[p] && self.shared.checked.is_some() {
            let i = index - self.shared.parts[p].start;
            if let Some(projection) = self.shared.projected.get(&p) {
                return Ok(projection.headers[i].to_vec());
            }
            let raw = self.part_bytes(p)?;
            if let Ok(headers) = self.header_column(p, &raw) {
                let result = headers[i].to_vec();
                self.shared.projected.insert(
                    p,
                    Projection {
                        headers,
                        raw,
                        near: Box::default(),
                    },
                );
                self.shared.release_frames();
                return Ok(result);
            }
            self.compile(p, &raw)?;
        } else {
            self.ledger_part(index)?;
        }
        self.document(self.ledgers[index].header_doc)
    }
    /// Ledger `index` with its transactions but without patches (left empty):
    /// readers that serve transactions don't pay for state changes.
    pub fn row_txs(&mut self, index: usize) -> Res<Row> {
        self.sorted(index)?;
        let l = &self.ledgers[index];
        let (seq, h, n) = (l.seq, l.header_doc, l.txs);
        let header = self.document(h)?;
        let mut txs = Vec::with_capacity(n);
        for k in 0..n {
            let t = self.ledgers[index].tx_doc(k);
            txs.push((self.document(t)?, self.document(t + 1)?));
        }
        Ok(Row {
            seq,
            header,
            txs,
            patches: Vec::new(),
        })
    }
    /// IDs paired with the returned rows, even when encoded positions,
    /// original positions and TransactionIndex are three different orders.
    pub(crate) fn row_with_ids(&mut self, i: usize) -> Res<(Row, Vec<[u8; 32]>)> {
        let row = self.row_txs(i)?;
        self.ensure_ids()?;
        let first = self.ledgers[i].first_tx;
        let mut ids = Vec::with_capacity(row.txs.len());
        for (k, (tx, _)) in row.txs.iter().enumerate() {
            let slot = first
                + if self.shared.v6 {
                    self.ledgers[i].encoded(k)
                } else {
                    k
                };
            let hash = if let Some(id) = self.known_tx(slot)? {
                id
            } else {
                let id = shamap::tx_id(tx);
                self.tx_hashes[slot] = Some(id);
                id
            };
            ids.push(hash);
        }
        Ok((row, ids))
    }
    pub fn all_rows(&mut self) -> Res<Vec<Row>> {
        (0..self.ledgers.len()).map(|i| self.row(i)).collect()
    }
    pub fn memory_bytes(&self) -> usize {
        // Include retained tables while later parts can still need them.
        // Map capacities and the decoder dictionary are estimates.
        let sh = &self.shared;
        std::mem::size_of::<Self>()
            + std::mem::size_of::<Shared>()
            + sh.spans.capacity() * std::mem::size_of::<(usize, usize, usize)>()
            + sh.parts.capacity() * std::mem::size_of::<std::ops::Range<usize>>()
            + sh.done.capacity() * std::mem::size_of::<bool>()
            + sh.dict.capacity() * std::mem::size_of::<Atom>()
            + sh.cached.capacity()
            + sh.dense.capacity() * (std::mem::size_of::<(usize, usize)>() + 1)
            + sh.projected.capacity() * (std::mem::size_of::<(usize, Projection)>() + 1)
            + sh.sealed.as_ref().map_or(0, |(_, ds)| ds.capacity() * 32)
            + self.points.bytes
            + self.keys.capacity() * std::mem::size_of::<Key>()
            + self.pool.capacity()
            + self.atoms.bytes()
            + self.docs.capacity() * std::mem::size_of::<Doc>()
            + self.tx_hashes.capacity() * std::mem::size_of::<Option<[u8; 32]>>()
            + self.layout_bytes()
            + sh.frames.capacity()
            + sh.projected
                .values()
                .map(|v| v.headers.capacity() * HEADER_LEN + v.raw.capacity() + v.extra_bytes())
                .sum::<usize>()
            + sh.dictionary_bytes
            + sh.templates.capacity() * std::mem::size_of::<Vec<Op>>()
            + sh.templates
                .iter()
                .map(|t| t.capacity() * std::mem::size_of::<Op>())
                .sum::<usize>()
    }
}

/// TransactionIndex of canonical metadata: its first field.
fn tx_index(meta: &[u8]) -> Option<u32> {
    match *meta {
        [0x20, 0x1C, a, b, c, d, ..] => Some(u32::from_be_bytes([a, b, c, d])),
        _ => None,
    }
}
/// Upper bound on what `n` bytes of zstd can decode to: a block yields at most
/// 128 KiB and takes at least three bytes, so 128 KiB per byte is generous.
fn zstd_bound(n: usize) -> usize {
    n.saturating_mul(128 << 10)
}
/// Adds `n` transactions or patches to the running total `planned` of a block.
/// Each takes two documents, and a document at least a shape byte and a
/// context byte: false if the total no longer fits in `total_raw` bytes.
fn plan(planned: &mut usize, n: usize, total_raw: usize) -> bool {
    match planned.checked_add(n) {
        Some(sum) if sum <= total_raw / 4 => {
            *planned = sum;
            true
        }
        _ => false,
    }
}
/// Check the on-disk permutation and invert it while reading, using
/// the output itself to reject repeated positions. Counts are bounded by MAX.
fn read_order(r: &mut Read<'_>, n: usize) -> Res<Vec<u32>> {
    match r.byte()? {
        0 => Ok(Vec::new()),
        1 => {
            if n > r.b.len() - r.p {
                return Err("permutation count".into());
            }
            let mut order = vec![u32::MAX; n];
            let mut identity = true;
            for encoded in 0..n {
                let pos = r.count()?;
                if pos >= n || order[pos] != u32::MAX {
                    return Err("invalid permutation".into());
                }
                order[pos] = encoded as u32;
                identity &= pos == encoded;
            }
            Ok(if identity { Vec::new() } else { order })
        }
        _ => Err("permutation mode".into()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_point_read_defers_the_hash_table_until_a_hash_is_needed() {
        let tx = vec![0x12, 0, 0, 0x24, 0, 0, 0, 1];
        let meta = vec![0x20, 0x1c, 0, 0, 0, 0, 0xf8, 0xf1, 3, 0x10, 0];
        let row = Row {
            seq: 22,
            header: vec![0x24, 0, 0, 0, 22],
            txs: vec![(tx.clone(), meta)],
            patches: vec![],
        };
        let (frame, _) = encode_block(
            std::slice::from_ref(&row),
            Options {
                joint: true,
                adaptive: true,
                chronological: true,
                part_raw: 600,
                ..Default::default()
            },
        )
        .unwrap();
        let mut block = Prepared::open_parts(&frame).unwrap();
        assert_eq!(block.tx_count, 1);
        assert_eq!(block.tx_hashes.capacity(), 0);
        assert_eq!(block.tx_with_index(0, 0).unwrap().as_ref(), row.txs.first());
        assert_eq!(block.header(0).unwrap(), row.header);
        assert_eq!(block.tx_hashes.capacity(), 0);
        let before = block.memory_bytes();
        let ids = vec![shamap::tx_id(&tx)];
        assert_eq!(block.tx_ids(0, true).unwrap(), ids);
        assert!(block.memory_bytes() >= before + std::mem::size_of::<Option<[u8; 32]>>());
        assert_eq!(block.tx_ids(0, false).unwrap(), ids);
        assert!(block.transaction_id(1).is_err());
    }

    #[test]
    fn point_reads_admit_on_reuse_and_account_for_collisions() {
        let mut points = Points::default();
        let (doc, other) = (1, 17);
        assert_eq!(Points::slot(doc), Points::slot(other));
        points.record(doc, b"tx", b"meta");
        assert_eq!(points.bytes, 0);
        assert_eq!(points.get(doc), None);
        points.record(doc, b"tx", b"meta");
        assert_eq!(points.bytes, 6);
        let first = Some((&b"tx"[..], &b"meta"[..]));
        assert_eq!(points.get(doc), first);
        points.record(other, b"x", b"");
        assert_eq!(points.get(doc), first);
        assert_eq!(points.get(other), None);
        points.record(other, b"x", b"");
        assert_eq!(points.bytes, 1);
        assert_eq!(points.get(doc), None);
        assert_eq!(points.get(other), Some((&b"x"[..], &b""[..])));
        for _ in 0..3 {
            points.record(doc, &[1; 4096], &[0]);
        }
        assert_eq!(points.get(doc), None);
        assert_eq!(points.bytes, 1);
    }

    #[test]
    fn field_cache_falls_back_when_the_range_is_sparse_or_over_budget() {
        let mut budget = 6;
        let mut dense = FieldCache::new(true, 5, &mut budget);
        assert!(matches!(dense, FieldCache::Dense(_)));
        assert_eq!(budget, 1);
        let mut sparse = FieldCache::new(true, usize::MAX, &mut budget);
        assert!(matches!(sparse, FieldCache::Sparse(_)));
        let none = FieldCache::new(false, 5, &mut budget);
        assert!(matches!(none, FieldCache::Unused));
        assert_eq!(budget, 1);
        assert!(dense.get(4).is_none());
        dense.set(3, Atom { at: 0, len: 0 });
        assert_eq!(dense.get(3).unwrap().len, 0);
        dense.set(4, Atom { at: 11, len: 4 });
        sparse.set(usize::MAX, Atom { at: 22, len: 8 });
        sparse.set(4, Atom { at: 33, len: 8 });
        assert_eq!(dense.get(4).unwrap().at, 11);
        assert_eq!(sparse.get(4).unwrap().at, 33);
        assert_eq!(sparse.get(usize::MAX).unwrap().at, 22);
        assert!(sparse.get(5).is_none());
    }

    #[test]
    fn key_arguments_resolve_forward_references_and_reject_non_literals() {
        // Two entries. The key takes entry 1 and an inline four-byte argument.
        let mut data = vec![2, 2, 0x72, 2, 2, 0, 4, 1, 2, 3, 4, 0, 40];
        data.extend([7; 20]);
        let mut pool = Vec::new();
        let mut keys = Vec::new();
        let mut reader = Read::new(&data);
        skip_dictionary(&mut reader).unwrap();
        reader.end().unwrap();
        for n in 0..data.len() {
            assert!(skip_dictionary(&mut Read::new(&data[..n])).is_err());
        }
        let entries = read_dictionary(&mut Read::new(&data), &mut pool, &[], &mut keys).unwrap();
        assert_eq!(entries[0].len, KEY);
        let Key::Recipe { count, args, .. } = &keys[0] else {
            panic!("key already resolved")
        };
        assert_eq!(*count, 2);
        assert_eq!(bytes(&pool, args[0]).unwrap(), &[7; 20]);
        assert_eq!(bytes(&pool, args[1]).unwrap(), &[1, 2, 3, 4]);
        let expected = sha512_half(&[&[0, 0x72][..], &[7; 20], &[1, 2, 3, 4]].concat());
        assert_eq!(keys[0].resolve(&pool).unwrap(), expected);
        assert_eq!(keys[0].resolve(&[]).unwrap(), expected);
        for wrong in [1, 3] {
            data[4] = wrong;
            assert!(read_dictionary(&mut Read::new(&data), &mut vec![], &[], &mut vec![]).is_err());
        }
        data[3] = 5;
        assert!(read_dictionary(&mut Read::new(&data), &mut vec![], &[], &mut vec![]).is_err());
    }

    #[test]
    fn folded_headers_preserve_the_value_and_fall_back_on_large_literals() {
        for width in 1..=3 {
            for offset in [0, HEADER_MASK / 2, HEADER_MASK, HEADER_MASK + 1] {
                for len in [0, 4, 32, 253, 254, 255, 256, MAX as u32, TX, KEY] {
                    let h = Atom {
                        at: offset,
                        len: width,
                    };
                    let a = Atom { at: 7, len };
                    let mut template = vec![Op::Value(h)];
                    let prefix = Prefix::take(&mut template);
                    let mut program = Program::default();
                    program.reserve(2).unwrap();
                    if !template.is_empty() {
                        program.push(h);
                    }
                    prefix.emit(&mut program, a);
                    let mut pos = 0;
                    let ops: Vec<_> = (0..program.count).map(|_| program.take(&mut pos)).collect();
                    assert_eq!(pos, program.words.len());
                    let encoded = *ops.last().unwrap();
                    assert_eq!((encoded.value().at, encoded.value().len), (7, len));
                    let got = if encoded.field() {
                        Prefix(encoded.len).header()
                    } else {
                        ops[0]
                    };
                    assert_eq!((got.at, got.len), (offset, width));
                    assert_eq!(
                        ops.iter().map(|x| x.width()).sum::<usize>(),
                        width as usize + a.width()
                    );
                }
            }
        }
    }
    #[test]
    fn mixed_width_program_keeps_colliding_tags_and_full_offsets() {
        let mut program = Program::default();
        program.reserve(8192).unwrap();
        let mut expected = Vec::new();
        for len in (0..4096).chain([MAX as u32, TX, KEY, WIDE - 1]) {
            for at in [1, OFFSET_LIMIT - 1, OFFSET_LIMIT, u32::MAX] {
                program.push(Atom { at, len });
                expected.push((at, len));
            }
        }
        assert_eq!(program.count, expected.len());
        assert!(program.words.len() > program.count && program.words.len() < 2 * program.count);
        let mut pos = 0;
        for pair in expected {
            let a = program.take(&mut pos);
            assert_eq!((a.at, a.len), pair);
        }
        assert_eq!(pos, program.words.len());
    }
    #[test]
    fn file_table_checks_the_complete_frame_extent() {
        let mut frame = Vec::new();
        frame.extend(3u64.to_le_bytes());
        frame.extend(2u64.to_le_bytes());
        frame.extend(1u32.to_le_bytes());
        frame.extend(5u64.to_le_bytes());
        frame.extend(4u64.to_le_bytes());
        let size = frame.len() + 6;
        for n in 0..frame.len() {
            assert!(frame_layout(&frame[..n], size).is_err());
        }
        assert!(frame_layout(&frame, size - 1).is_err());
        assert!(frame_layout(&frame, size + 1).is_err());
        let l = frame_layout(&frame, size).unwrap();
        assert_eq!(l.shared, 36..38);
        assert_eq!(l.parts, vec![(38..42, 5)]);
    }
    #[test]
    fn a_complete_block_can_drop_the_compiler_and_still_serve_each_part() {
        let rows: Vec<_> = (1..=4u32)
            .map(|seq| {
                let mut header = vec![0x24];
                header.extend(seq.to_be_bytes());
                Row {
                    seq,
                    header,
                    txs: vec![],
                    patches: vec![],
                }
            })
            .collect();
        let (frame, stats) = encode_block(
            &rows,
            Options {
                joint: true,
                chronological: true,
                split_shapes: true,
                part_raw: 1,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(stats.parts, rows.len());
        let mut f = Prepared::open_parts(&frame).unwrap();
        assert_eq!(f.header(2).unwrap(), rows[2].header);
        assert_eq!(f.compiled_parts(), 1);
        assert!(!f.shared.frames.is_empty() && f.shared.dictionary.is_some());
        // Stop after emitting the first field. A partial attempt must
        // not shift the start of the next successfully decoded document.
        let raw = f.part_bytes(0).unwrap();
        let state = (
            f.atoms.words.len(),
            f.atoms.count,
            f.docs.len(),
            f.pool.len(),
        );
        let column = f.shared.dense[&(HEADER_COLUMN as usize)];
        let template = f
            .shared
            .templates
            .iter()
            .position(|t| matches!(t.as_slice(), [Op::Column(k, _)] if *k == column))
            .unwrap();
        f.shared.templates[template].push(Op::Child);
        assert_eq!(f.compile(0, &raw).unwrap_err(), "shape exhausted");
        assert_eq!(
            state,
            (
                f.atoms.words.len(),
                f.atoms.count,
                f.docs.len(),
                f.pool.len()
            )
        );
        f.shared.templates[template].pop();
        assert_eq!(f.all_rows().unwrap(), rows);
        assert_eq!(f.compiled_parts(), stats.parts);
        assert_eq!(f.shared.frames.capacity(), 0);
        assert!(f.shared.dictionary.is_none());
        assert!(
            f.shared.templates.is_empty() && f.shared.dict.is_empty() && f.shared.dense.is_empty()
        );
        let bytes = f.memory_bytes();
        for (i, row) in rows.iter().enumerate().rev() {
            assert_eq!(f.row(i).unwrap(), *row);
        }
        assert_eq!(f.memory_bytes(), bytes);
    }

    #[test]
    fn varints_keep_the_same_size_and_truncation_checks() {
        for value in [0, 1, 127, 128, 255, 16383, 16384, u32::MAX as u64, u64::MAX] {
            let mut b = vec![];
            put(&mut b, value);
            for i in 0..b.len() {
                assert!(Read::new(&b[..i]).var().is_err());
            }
            let mut r = Read::new(&b);
            assert_eq!(r.var().unwrap(), value);
            r.end().unwrap();
        }
        let mut bad = [0xff; 10];
        bad[9] = 2;
        assert!(Read::new(&bad).var().is_err());
    }

    #[test]
    fn permutation_validation() {
        assert_eq!(
            read_order(&mut Read::new(&[1, 2, 0, 1]), 3).unwrap(),
            vec![1, 2, 0]
        );
        for seq in [&[0][..], &[1, 0, 1, 2]] {
            assert!(read_order(&mut Read::new(seq), 3).unwrap().is_empty());
        }
        for b in [&[1, 0, 0, 2][..], &[1, 0, 1, 3], &[1, 0, 1], &[2]] {
            assert!(read_order(&mut Read::new(b), 3).is_err());
        }
    }
    #[test]
    fn layout_counts_are_bounded_in_total() {
        // 40 raw bytes hold at most 10 transactions or patches in the whole
        // block, however they are spread over ledgers.
        let mut planned = 0;
        assert!(plan(&mut planned, 6, 40));
        assert!(plan(&mut planned, 4, 40));
        assert!(!plan(&mut planned, 1, 40));
        assert_eq!(planned, 10);
        assert!(!plan(&mut planned, usize::MAX, 40));
        // A claimed raw size must fit what the compressed bytes can decode to.
        assert_eq!(zstd_bound(3), 3 * 128 * 1024);
        assert_eq!(zstd_bound(usize::MAX), usize::MAX);
    }
}
