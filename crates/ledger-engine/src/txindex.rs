//! Static indexes for closed history: transaction by hash and
//! account history. They are built once over an immutable range of ledgers;
//! fresh ledgers still go into the fjall indexes.
//!
//! **Transaction by hash (`XTXH`).** The range's transactions are numbered in
//! order: ledger, then position in the ledger. Buckets are keyed by the top `b`
//! bits of the hash; a bucket holds fixed-width entries: a 16-bit fingerprint (the
//! next bits of the hash) and the transaction number. The full hash is not stored:
//! a candidate is read and checked by recomputing its hash, so a matching
//! fingerprint never returns the wrong transaction. A false candidate for a missing
//! hash happens with probability about bucket size / 65 536.
//!
//! **Account history (`XACC`).** Directory: account (20 bytes, ascending),
//! offset and entry count; the lists hold positions (ledger, TransactionIndex) in
//! ascending order, delta-encoded as varints. List order is account_tx order.
//! Version 2 stores the same lists with Rice codes: a position becomes a transaction
//! number within the partition (by ledger, then by TransactionIndex; the transaction
//! count of every ledger is stored in the index), and the differences between
//! numbers are written with one Rice parameter per list; rare large differences are
//! written as length and bits. Lists longer than `SKIP_EVERY` get entry points every
//! `SKIP_EVERY` positions (bit offset and the number before the block), so an
//! account_tx page in either direction decodes one or two blocks, not the whole list.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::index::AccountId;

type Res<T> = Result<T, String>;

const TXH_MAGIC: &[u8; 6] = b"XTXH\x00\x01";
const ACC_MAGIC: &[u8; 6] = b"XACC\x00\x01";
const ACC2_MAGIC: &[u8; 6] = b"XACC\x00\x02";
/// Rice quotient from which a difference is written as length and bits.
const RICE_ESCAPE: u64 = 16;
/// Positions per block between entry points of a version 2 list.
const SKIP_EVERY: u64 = 128;
/// Target average bucket size used to pick the number of bucket bits.
const BUCKET_TARGET: u64 = 64;

fn u32_at(b: &[u8], at: usize) -> Res<u32> {
    let x = b.get(at..at + 4).ok_or("index truncated")?;
    Ok(u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}

/// Top 64 bits of a hash.
pub(crate) fn top64(h: &[u8; 32]) -> u64 {
    u64::from_be_bytes(h[..8].try_into().unwrap_or_default())
}

/// "Transaction by hash" index over a range of ledgers.
#[derive(Debug)]
pub struct TxHashIndex<'a> {
    first: u32,
    /// Where each ledger's transaction numbering starts (plus the end of the last one).
    starts: Vec<u32>,
    bucket_bits: u32,
    ord_bits: u32,
    offsets: &'a [u8],
    entries: &'a [u8],
}

/// Builds the index: `ledgers` holds, for each ledger of the range in order,
/// the hashes of its transactions in storage order.
pub fn build_tx_index(first: u32, ledgers: &[Vec<[u8; 32]>]) -> Vec<u8> {
    let counts: Vec<u32> = ledgers.iter().map(|l| l.len() as u32).collect();
    let mut tops = Vec::with_capacity(counts.iter().map(|c| *c as usize).sum());
    let mut ordinal = 0u32;
    for txs in ledgers {
        for h in txs {
            tops.push((top64(h), ordinal));
            ordinal += 1;
        }
    }
    build_tx_index_tops(first, &counts, tops)
}

/// Same, from the top 64 bits of the hashes: (bits, transaction number in the range)
/// and each ledger's transaction count, without full hashes in memory.
pub fn build_tx_index_tops(first: u32, counts: &[u32], mut tops: Vec<(u64, u32)>) -> Vec<u8> {
    pack_tops(first, counts, &mut tops)
}

fn widths(n: u64) -> (u32, u32) {
    let bucket_bits = (64 - (n / BUCKET_TARGET).max(1).leading_zeros())
        .saturating_sub(1)
        .min(32);
    let ord_bits = (64 - n.max(1).leading_zeros()).max(1);
    (bucket_bits, ord_bits)
}

/// Sort the original prefixes and ordinals in place. Keep the unmodified
/// pairs for checking the file without decoding the archive a second time.
pub(crate) fn pack_tops(first: u32, counts: &[u32], tops: &mut [(u64, u32)]) -> Vec<u8> {
    let n = tops.len() as u64;
    let (bucket_bits, ord_bits) = widths(n);
    // Key order must be bucket, then fingerprint, then ordinal. In
    // particular the unused low prefix bits cannot break a tie.
    tops.sort_unstable_by_key(|&(t, ord)| (t >> (48 - bucket_bits), ord));
    let buckets = 1usize << bucket_bits;
    let width = 16 + ord_bits as usize;
    let size = 24 + 4 * (counts.len() + buckets + 2) + (tops.len() * width).div_ceil(8) + 8;
    let mut out = Vec::with_capacity(size);
    out.extend(TXH_MAGIC);
    out.extend(first.to_le_bytes());
    out.extend((counts.len() as u32).to_le_bytes());
    out.extend(n.to_le_bytes());
    out.push(bucket_bits as u8);
    out.push(ord_bits as u8);
    let mut acc = 0u32;
    for c in counts {
        out.extend(acc.to_le_bytes());
        acc += c;
    }
    out.extend(acc.to_le_bytes());
    let mut i = 0usize;
    for bkt in 0..=buckets {
        while i < tops.len() && (tops[i].0 >> (48 - bucket_bits)) >> 16 < bkt as u64 {
            i += 1;
        }
        out.extend((i as u32).to_le_bytes());
    }
    let at = out.len();
    out.resize(size, 0);
    for (k, &(t, ord)) in tops.iter().enumerate() {
        let fp = (t << bucket_bits) >> 48;
        put_bits(
            &mut out[at..],
            k * width,
            width,
            (fp << ord_bits) | u64::from(ord),
        );
    }
    out
}

fn put_bits(b: &mut [u8], at: usize, width: usize, v: u64) {
    // Each entry fits in one word at any bit alignment. The trailing
    // padding belongs to the existing format. Preserve neighbouring bits.
    let word = (v << (64 - width - at % 8)).to_be_bytes();
    for (byte, bits) in b[at / 8..].iter_mut().zip(word) {
        *byte |= bits;
    }
}

fn get_bits(b: &[u8], at: usize, width: usize) -> u64 {
    // A fingerprint and ordinal span at most 56 bits, even at the
    // largest supported width. The final entry can end in a short word.
    let mut word = [0u8; 8];
    let bytes = b.get(at / 8..).unwrap_or_default();
    let n = bytes.len().min(word.len());
    word[..n].copy_from_slice(&bytes[..n]);
    (u64::from_be_bytes(word) << (at % 8)) >> (64 - width)
}

impl<'a> TxHashIndex<'a> {
    pub fn open(b: &'a [u8]) -> Res<TxHashIndex<'a>> {
        if !b.starts_with(TXH_MAGIC) {
            return Err("not an XTXH index".into());
        }
        let first = u32_at(b, 6)?;
        let ledgers = u32_at(b, 10)? as usize;
        let n = u64::from_le_bytes(
            b.get(14..22)
                .ok_or("truncated")?
                .try_into()
                .map_err(|_| "n")?,
        );
        let bucket_bits = u32::from(*b.get(22).ok_or("truncated")?);
        let ord_bits = u32::from(*b.get(23).ok_or("truncated")?);
        if bucket_bits > 32 || ord_bits > 40 || ord_bits == 0 {
            return Err("index parameters out of range".into());
        }
        let mut at = 24;
        let mut starts = Vec::with_capacity(ledgers + 1);
        for _ in 0..=ledgers {
            starts.push(u32_at(b, at)?);
            at += 4;
        }
        if u64::from(*starts.last().unwrap_or(&0)) != n {
            return Err("transaction count does not match".into());
        }
        let off_len = ((1usize << bucket_bits) + 1) * 4;
        let offsets = b.get(at..at + off_len).ok_or("buckets truncated")?;
        let entries = &b[at + off_len..];
        let need = (n as usize * (16 + ord_bits as usize)).div_ceil(8);
        if entries.len() < need {
            return Err("entries truncated".into());
        }
        Ok(TxHashIndex {
            first,
            starts,
            bucket_bits,
            ord_bits,
            offsets,
            entries,
        })
    }

    /// Candidates (ledger, position) for a hash; they must be read and checked.
    pub fn candidates(&self, h: &[u8; 32]) -> Res<Vec<(u32, u32)>> {
        let t = top64(h);
        let bucket = if self.bucket_bits == 0 {
            0
        } else {
            (t >> (64 - self.bucket_bits)) as usize
        };
        let fp = (t << self.bucket_bits) >> 48;
        let lo = u32_at(self.offsets, bucket * 4)? as usize;
        let hi = u32_at(self.offsets, bucket * 4 + 4)? as usize;
        let width = 16 + self.ord_bits as usize;
        let mut out = Vec::new();
        for k in lo..hi {
            let v = get_bits(self.entries, k * width, width);
            if v >> self.ord_bits == fp {
                let ord = (v & ((1u64 << self.ord_bits) - 1)) as u32;
                let li = self.starts.partition_point(|s| *s <= ord) - 1;
                out.push((self.first + li as u32, ord - self.starts[li]));
            }
        }
        Ok(out)
    }
}

/// A position in account history: ledger and TransactionIndex.
pub type Posting = (u32, u32);

/// Builds the account history index from entries (account → positions).
pub fn build_account_index(first: u32, postings: &BTreeMap<AccountId, Vec<Posting>>) -> Vec<u8> {
    let mut lists = Vec::new();
    let mut dir = Vec::new();
    for (acc, ps) in postings {
        let off = lists.len() as u64;
        let (mut pl, mut pi) = (first, 0u32);
        for (k, &(l, i)) in ps.iter().enumerate() {
            let dl = l - if k == 0 { first } else { pl };
            crate::varint::put(&mut lists, u64::from(dl));
            // Within the same ledger store the TransactionIndex difference, otherwise the value itself.
            crate::varint::put(
                &mut lists,
                u64::from(if dl == 0 && k > 0 { i - pi } else { i }),
            );
            (pl, pi) = (l, i);
        }
        dir.extend_from_slice(acc);
        crate::varint::put(&mut dir, off);
        crate::varint::put(&mut dir, ps.len() as u64);
    }
    let mut out = ACC_MAGIC.to_vec();
    out.extend(first.to_le_bytes());
    out.extend((postings.len() as u32).to_le_bytes());
    out.extend((dir.len() as u32).to_le_bytes());
    out.extend(dir);
    out.extend(lists);
    out
}

/// Builds a version 2 account history index with Rice-coded lists. `counts` is
/// the transaction count of each ledger in the partition, in order.
pub fn build_account_index_v2(
    first: u32,
    counts: &[u32],
    postings: &BTreeMap<AccountId, Vec<Posting>>,
) -> Res<Vec<u8>> {
    pack_accounts(
        first,
        counts,
        postings.iter().map(|(a, v)| (a, v.as_slice())),
    )
}

/// Write counts and directory straight into the final buffer. Patch
/// their lengths once all list offsets and entry points are known.
pub(crate) fn pack_accounts<'a>(
    first: u32,
    counts: &[u32],
    postings: impl ExactSizeIterator<Item = (&'a AccountId, &'a [Posting])>,
) -> Res<Vec<u8>> {
    let mut out = Vec::with_capacity(30 + 2 * counts.len() + 26 * postings.len());
    out.extend(ACC2_MAGIC);
    out.extend(first.to_le_bytes());
    out.extend((postings.len() as u32).to_le_bytes());
    out.extend(0u32.to_le_bytes());
    out.extend((counts.len() as u32).to_le_bytes());
    out.extend([0; 8]);
    let mut starts = Vec::with_capacity(counts.len());
    let mut acc = 0u64;
    for &c in counts {
        starts.push(acc);
        acc += u64::from(c);
        crate::varint::put(&mut out, u64::from(c));
    }
    let dir = out.len();
    out[22..26].copy_from_slice(&((dir - 30) as u32).to_le_bytes());
    let key = |&(l, i): &Posting| -> Res<u64> {
        let d = l.checked_sub(first).ok_or("ledger before the partition")? as usize;
        match (starts.get(d), counts.get(d)) {
            (Some(&s0), Some(&c)) if i < c => Ok(s0 + u64::from(i)),
            _ => Err(format!("position {l}/{i} outside the partition")),
        }
    };
    let mut lists = BitWriter::default();
    let mut skips = Vec::new();
    for (a, ps) in postings {
        let last = ps.last().map_or(Ok(0), key)?;
        let mean = (last + 1) / ps.len().max(1) as u64;
        let k = if mean <= 1 {
            0
        } else {
            63 - mean.leading_zeros()
        };
        let off = lists.len;
        let skip_off = skips.len() as u64;
        let (mut prev, mut block_at, mut block_base) = (0u64, off, 0u64);
        for (j, p) in ps.iter().enumerate() {
            if j > 0 && (j as u64).is_multiple_of(SKIP_EVERY) {
                crate::varint::put(&mut skips, lists.len - block_at);
                crate::varint::put(&mut skips, prev - block_base);
                (block_at, block_base) = (lists.len, prev);
            }
            let v = key(p)?;
            lists.rice(v.checked_sub(prev).ok_or("positions not ascending")?, k);
            prev = v;
        }
        out.extend_from_slice(a);
        crate::varint::put(&mut out, off);
        crate::varint::put(&mut out, ps.len() as u64);
        out.push(k as u8);
        if ps.len() as u64 > SKIP_EVERY {
            crate::varint::put(&mut out, skip_off);
        }
    }
    let size = out.len() - dir;
    out[14..18].copy_from_slice(&(size as u32).to_le_bytes());
    out[26..30].copy_from_slice(&(skips.len() as u32).to_le_bytes());
    out.reserve_exact(skips.len() + lists.bytes.len());
    out.extend(skips);
    out.extend(lists.bytes);
    Ok(out)
}

#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    len: u64,
}

impl BitWriter {
    fn bits(&mut self, v: u64, width: u32) {
        if width == 0 {
            return;
        }
        if width > 56 {
            self.bits(v >> 32, width - 32);
            self.bits(v, 32);
            return;
        }
        let at = self.len as usize;
        self.len += u64::from(width);
        self.bytes.resize(self.len.div_ceil(8) as usize, 0);
        put_bits(
            &mut self.bytes,
            at,
            width as usize,
            v & ((1u64 << width) - 1),
        );
    }

    fn rice(&mut self, g: u64, k: u32) {
        let q = g >> k;
        if q < RICE_ESCAPE {
            // q ones followed by a zero and k low bits.
            self.bits(((1u64 << q) - 1) << 1, q as u32 + 1);
            self.bits(g, k);
        } else {
            let w = 64 - g.leading_zeros();
            self.bits(
                (((1 << RICE_ESCAPE) - 1) << 7) | u64::from(w),
                RICE_ESCAPE as u32 + 7,
            );
            self.bits(g, w);
        }
    }
}

struct BitReader<'a> {
    b: &'a [u8],
    at: u64,
}

impl BitReader<'_> {
    fn bits(&mut self, width: u32) -> Res<u64> {
        let start = usize::try_from(self.at).map_err(|e| e.to_string())?;
        self.at = self
            .at
            .checked_add(u64::from(width))
            .filter(|&end| end.div_ceil(8) <= self.b.len() as u64)
            .ok_or("list truncated")?;
        Ok(match width {
            0 => 0,
            1..=56 => get_bits(self.b, start, width as usize),
            _ => {
                (get_bits(self.b, start, width as usize - 32) << 32)
                    | get_bits(self.b, start + width as usize - 32, 32)
            }
        })
    }

    /// Decode one bounded posting block. The common case consumes
    /// several gaps from each input word before reloading it.
    fn postings(&mut self, k: u32, mut base: u64, out: &mut [u64]) -> Res<()> {
        // At most seven leading bits precede the first gap.
        const AVAILABLE: u32 = u64::BITS - 7;
        const MAX_K: u32 = AVAILABLE - RICE_ESCAPE as u32;
        let mut got = 0;
        while got < out.len() {
            let start = usize::try_from(self.at).map_err(|e| e.to_string())?;
            if k <= MAX_K
                && let Some(bytes) = self.b.get(start / 8..).and_then(|s| s.first_chunk::<8>())
            {
                let mut word = u64::from_be_bytes(*bytes) << (start % 8);
                let mut used = 0u32;
                while got < out.len() && used + RICE_ESCAPE as u32 + k <= AVAILABLE {
                    let q = word.leading_ones();
                    if q >= RICE_ESCAPE as u32 {
                        break;
                    }
                    let len = q + 1 + k;
                    let gap = (u64::from(q) << k) | ((word >> (64 - len)) & ((1u64 << k) - 1));
                    base = base
                        .checked_add(gap)
                        .ok_or("position outside the partition")?;
                    out[got] = base;
                    got += 1;
                    word <<= len;
                    used += len;
                }
                if used != 0 {
                    self.at = self
                        .at
                        .checked_add(u64::from(used))
                        .ok_or("list truncated")?;
                    continue;
                }
            }
            base = base
                .checked_add(self.rice(k)?)
                .ok_or("position outside the partition")?;
            out[got] = base;
            got += 1;
        }
        Ok(())
    }

    fn rice(&mut self, k: u32) -> Res<u64> {
        // At most 16 unary bits. Look ahead without consuming past
        // the end: bits() checks the total extent, also for k == 0.
        let start = usize::try_from(self.at).map_err(|e| e.to_string())?;
        let q = (get_bits(self.b, start, RICE_ESCAPE as usize) as u16).leading_ones();
        self.at = self.at.checked_add(u64::from(q)).ok_or("list truncated")?;
        if u64::from(q) < RICE_ESCAPE {
            self.at = self.at.checked_add(1).ok_or("list truncated")?;
            return Ok((u64::from(q) << k) | self.bits(k)?);
        }
        let w = self.bits(7)? as u32;
        if w > 64 {
            return Err("list difference wider than 64 bits".into());
        }
        self.bits(w)
    }
}

type AccountRow = (AccountId, u64, u64, u32, u64);

#[inline]
fn directory_row(d: &[u8], at: &mut usize, v2: bool) -> Res<AccountRow> {
    let acc: AccountId = d
        .get(*at..*at + 20)
        .ok_or("directory truncated")?
        .try_into()
        .map_err(|_| "account")?;
    *at += 20;
    let off = crate::varint::get(d, at).map_err(String::from)?;
    let cnt = crate::varint::get(d, at).map_err(String::from)?;
    let (mut k, mut skip) = (0, 0);
    if v2 {
        k = u32::from((*d.get(*at).ok_or("directory truncated")?).min(63));
        *at += 1;
        if cnt > SKIP_EVERY {
            skip = crate::varint::get(d, at).map_err(String::from)?;
        }
    }
    Ok((acc, off, cnt, k, skip))
}

// A seek point is a pair of unsigned deltas. A block contains 128
// postings, so both deltas commonly need exactly two bytes.
#[inline]
fn next_seek(b: &[u8], at: &mut usize, bit: u64, base: u64) -> Res<(u64, u64)> {
    let (db, dn) = if let Some(&[a, b, c, d, ..]) = b.get(*at..)
        && (a & c) >= 128
        && (b | d) < 128
    {
        *at += 4;
        let short = |lo: u8, hi: u8| u64::from(lo & 127) | (u64::from(hi) << 7);
        (short(a, b), short(c, d))
    } else {
        (
            crate::varint::get(b, at).map_err(String::from)?,
            crate::varint::get(b, at).map_err(String::from)?,
        )
    };
    Ok((
        bit.checked_add(db).ok_or("entry point outside the list")?,
        base.checked_add(dn)
            .ok_or("entry point outside the partition")?,
    ))
}

// The writer stores a u32 transaction count per ledger. Use the
// same bound when building in-memory starts and reading sparse runs.
fn next_start(start: u64, bytes: &[u8], at: &mut usize) -> Res<u64> {
    let count = crate::varint::get(bytes, at).map_err(String::from)?;
    if count > u64::from(u32::MAX) {
        return Err("transaction count out of range".into());
    }
    start
        .checked_add(count)
        .ok_or_else(|| "transaction count overflow".into())
}

/// Account history index.
#[derive(Debug)]
pub struct AccountIndex<'a> {
    first: u32,
    /// Version 2: where each ledger's transaction numbering starts, plus the end of
    /// the last one; empty means version 1 (varint lists).
    starts: Vec<u64>,
    /// Account → (offset, entry count, Rice parameter, entry point offset).
    dir: Vec<AccountRow>,
    skips: &'a [u8],
    lists: &'a [u8],
}

impl<'a> AccountIndex<'a> {
    pub fn open(b: &'a [u8]) -> Res<AccountIndex<'a>> {
        let (mut index, dir, n) = Self::layout(b)?;
        let mut at = 0;
        let v2 = !index.starts.is_empty();
        for _ in 0..n {
            index.dir.push(directory_row(dir, &mut at, v2)?);
        }
        Ok(index)
    }

    /// Read the directory once, in source order. Verify each position,
    /// including the seek points used for paging, without a duplicate map.
    pub(crate) fn verify<'p>(
        b: &'a [u8],
        first: u32,
        counts: &[u32],
        postings: impl ExactSizeIterator<Item = (&'p AccountId, &'p [Posting])>,
    ) -> Res<()> {
        let (index, dir, n) = Self::layout(b)?;
        if index.first != first
            || n != postings.len()
            || index.starts.len() != counts.len() + 1
            || !index
                .starts
                .windows(2)
                .map(|v| v[1] - v[0])
                .eq(counts.iter().copied().map(u64::from))
        {
            return Err("XACC parameters do not match the source".into());
        }
        let (mut at, mut point) = (0, 0);
        let mut reader = BitReader {
            b: index.lists,
            at: 0,
        };
        for (a, ps) in postings {
            let (id, off, len, k, skip) = directory_row(dir, &mut at, true)?;
            if id != *a
                || off != reader.at
                || len != ps.len() as u64
                || (len > SKIP_EVERY && skip != point as u64)
            {
                return Err("XACC directory does not match the source".into());
            }
            let (mut pos, mut bit, mut base) = (0u64, off, 0u64);
            for (i, &expected) in ps.iter().enumerate() {
                if i != 0 && (i as u64).is_multiple_of(SKIP_EVERY) {
                    if crate::varint::get(index.skips, &mut point)? != reader.at - bit
                        || crate::varint::get(index.skips, &mut point)? != pos - base
                    {
                        return Err("XACC entry point does not match the list".into());
                    }
                    (bit, base) = (reader.at, pos);
                }
                pos = pos
                    .checked_add(reader.rice(k)?)
                    .ok_or("position outside the partition")?;
                if index.posting_of(pos)? != expected {
                    return Err(format!(
                        "account history {} does not match",
                        hex::encode_upper(a)
                    ));
                }
            }
        }
        if at != dir.len()
            || point != index.skips.len()
            || reader.at.div_ceil(8) != index.lists.len() as u64
        {
            return Err("XACC trailing data".into());
        }
        Ok(())
    }

    fn layout(b: &'a [u8]) -> Res<(Self, &'a [u8], usize)> {
        let v2 = b.starts_with(ACC2_MAGIC);
        if !v2 && !b.starts_with(ACC_MAGIC) {
            return Err("not an XACC index".into());
        }
        let first = u32_at(b, 6)?;
        let n = u32_at(b, 10)? as usize;
        let dl = u32_at(b, 14)? as usize;
        let (starts, head, sl) = if v2 {
            let ledgers = u32_at(b, 18)? as usize;
            let cl = u32_at(b, 22)? as usize;
            let sl = u32_at(b, 26)? as usize;
            if ledgers > cl {
                return Err("transaction counts truncated".into());
            }
            let cs = b.get(30..30 + cl).ok_or("transaction counts truncated")?;
            let mut starts = Vec::with_capacity(ledgers.min(1 << 24) + 1);
            let (mut at, mut acc) = (0, 0u64);
            starts.push(0);
            for _ in 0..ledgers {
                acc = next_start(acc, cs, &mut at)?;
                starts.push(acc);
            }
            if at != cl {
                return Err("extra transaction counts".into());
            }
            (starts, 30 + cl, sl)
        } else {
            (Vec::new(), 18, 0)
        };
        let d = b.get(head..head + dl).ok_or("directory truncated")?;
        let skips = b
            .get(head + dl..head + dl + sl)
            .ok_or("entry points truncated")?;
        Ok((
            AccountIndex {
                first,
                starts,
                dir: Vec::new(),
                skips,
                lists: &b[head + dl + sl..],
            },
            d,
            n,
        ))
    }

    /// All of an account's positions in ascending order.
    pub fn postings(&self, acc: &AccountId) -> Res<Vec<Posting>> {
        let Ok(k) = self.dir.binary_search_by(|x| x.0.cmp(acc)) else {
            return Ok(Vec::new());
        };
        let (_, off, cnt, rk, _) = self.dir[k];
        let mut out = Vec::with_capacity(cnt.min(1 << 20) as usize);
        if !self.starts.is_empty() {
            for v in self.decode(off, 0, cnt, rk)? {
                out.push(self.posting_of(v)?);
            }
            return Ok(out);
        }
        let mut at = usize::try_from(off).map_err(|e| e.to_string())?;
        let (mut pl, mut pi) = (self.first, 0u32);
        for j in 0..cnt {
            let dl = crate::varint::get(self.lists, &mut at).map_err(String::from)? as u32;
            let v = crate::varint::get(self.lists, &mut at).map_err(String::from)? as u32;
            let l = if j == 0 { self.first + dl } else { pl + dl };
            let i = if dl == 0 && j > 0 { pi + v } else { v };
            out.push((l, i));
            (pl, pi) = (l, i);
        }
        Ok(out)
    }

    /// A page of account history: up to `limit` positions strictly after `cursor` in
    /// ascending order or, with `desc`, strictly before it in descending order; without
    /// a cursor, from the start or the end. Version 2 decodes only the blocks it needs.
    pub fn page(
        &self,
        acc: &AccountId,
        cursor: Option<Posting>,
        limit: usize,
        desc: bool,
    ) -> Res<Vec<Posting>> {
        let Ok(k) = self.dir.binary_search_by(|x| x.0.cmp(acc)) else {
            return Ok(Vec::new());
        };
        if self.starts.is_empty() {
            let all = self.postings(acc)?;
            let it: Box<dyn Iterator<Item = &Posting>> = if desc {
                Box::new(all.iter().rev().filter(|p| cursor.is_none_or(|c| **p < c)))
            } else {
                Box::new(all.iter().filter(|p| cursor.is_none_or(|c| **p > c)))
            };
            return Ok(it.take(limit).copied().collect());
        }
        let (_, off, cnt, rk, skip) = self.dir[k];
        let blocks = self.blocks(off, cnt, skip)?;
        // Boundary in numbers: forward takes numbers from it, backward takes numbers below it.
        let x = cursor.map(|c| self.bound(c, desc));
        // Starting block: the last one whose base (the last number of the previous
        // block) is below the boundary; earlier blocks lie entirely beyond it.
        let start = match x {
            Some(x) => blocks.partition_point(|b| b.1 < x).saturating_sub(1),
            None if desc => blocks.len() - 1,
            None => 0,
        };
        let mut out = Vec::new();
        let mut j = start;
        loop {
            let n = (cnt - j as u64 * SKIP_EVERY).min(SKIP_EVERY);
            let vs = self.decode(blocks[j].0, blocks[j].1, n, rk)?;
            if desc {
                for &v in vs.iter().rev().filter(|&&v| x.is_none_or(|x| v < x)) {
                    out.push(self.posting_of(v)?);
                    if out.len() == limit {
                        return Ok(out);
                    }
                }
                if j == 0 {
                    return Ok(out);
                }
                j -= 1;
            } else {
                for &v in vs.iter().filter(|&&v| x.is_none_or(|x| v >= x)) {
                    out.push(self.posting_of(v)?);
                    if out.len() == limit {
                        return Ok(out);
                    }
                }
                j += 1;
                if j == blocks.len() {
                    return Ok(out);
                }
            }
        }
    }

    pub fn accounts(&self) -> usize {
        self.dir.len()
    }

    /// List blocks: (bit offset, number before the block).
    fn blocks(&self, off: u64, cnt: u64, skip: u64) -> Res<Vec<(u64, u64)>> {
        let n = cnt.div_ceil(SKIP_EVERY).max(1);
        let mut at = usize::try_from(skip).map_err(|e| e.to_string())?;
        if n - 1 > (self.skips.len().saturating_sub(at) / 2) as u64 {
            return Err("account index corrupt: entry points truncated".into());
        }
        let mut out = Vec::with_capacity(n.min(1 << 20) as usize);
        out.push((off, 0));
        let (mut bit, mut base) = (off, 0u64);
        for _ in 1..n {
            (bit, base) = next_seek(self.skips, &mut at, bit, base)?;
            out.push((bit, base));
        }
        Ok(out)
    }

    /// `n` list numbers starting at bit `at`, after number `base`.
    fn decode(&self, at: u64, base: u64, n: u64, k: u32) -> Res<Vec<u64>> {
        let mut r = BitReader { b: self.lists, at };
        let mut v = base;
        let mut out = Vec::with_capacity(n.min(1 << 20) as usize);
        for _ in 0..n {
            v = v
                .checked_add(r.rice(k)?)
                .ok_or("position outside the partition")?;
            out.push(v);
        }
        Ok(out)
    }

    fn posting_of(&self, v: u64) -> Res<Posting> {
        let d = self.starts.partition_point(|&x| x <= v);
        if d == 0 || d >= self.starts.len() {
            return Err("position outside the partition".into());
        }
        let l = u32::try_from(d - 1)
            .ok()
            .and_then(|d| self.first.checked_add(d))
            .ok_or("position outside the partition")?;
        Ok((l, (v - self.starts[d - 1]) as u32))
    }

    /// Boundary for a cursor: the first position number after it (forward) or
    /// the number of partition positions before it (backward, `desc`).
    fn bound(&self, (l, i): Posting, desc: bool) -> u64 {
        let last = self.starts.len() - 1;
        match l.checked_sub(self.first).map(|d| d as usize) {
            None => 0,
            Some(d) if d >= last => self.starts[last],
            Some(d) => {
                let n = self.starts[d + 1] - self.starts[d];
                let i = u64::from(i).min(n);
                self.starts[d] + if desc || i == n { i } else { i + 1 }
            }
        }
    }
}

/// One 8-byte anchor per 32 accounts. The directory length in the
/// file header is u32. A short prefix only narrows the search.
const SPARSE: usize = 32;
fn prefix(a: &AccountId) -> [u8; 4] {
    [a[0], a[1], a[2], a[3]]
}
/// Every how-many-th XACC ledger start is kept in memory.
const MARK: usize = 64;
/// Maximum bit length of a single difference: 16 ones, 7 length bits, 64 bits.
const MAX_GAP_BITS: u64 = RICE_ESCAPE + 7 + 64;

fn pread(f: &std::fs::File, at: u64, len: usize) -> Res<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let mut b = vec![0u8; len];
    f.read_exact_at(&mut b, at).map_err(|e| e.to_string())?;
    Ok(b)
}

/// A request-local run of ledger starts, including the start of the
/// ledger just past the run. Empty ledgers have equal adjacent offsets.
#[derive(Default)]
struct LedgerStarts {
    first: u32,
    hint: usize,
    offsets: Vec<u64>,
}

impl LedgerStarts {
    fn position(&mut self, ordinal: u64) -> Option<Posting> {
        // Several consecutive postings often refer to the same ledger.
        // Accept the hint only between two distinct, current boundaries.
        if let Some(&[lo, hi, ..]) = self.offsets.get(self.hint..)
            && lo <= ordinal
            && ordinal < hi
        {
            return Some((
                self.first.checked_add(self.hint as u32)?,
                u32::try_from(ordinal - lo).ok()?,
            ));
        }
        let i = self.offsets.partition_point(|&start| start <= ordinal);
        if i == 0 || i == self.offsets.len() {
            return None;
        }
        self.hint = i - 1;
        Some((
            self.first.checked_add((i - 1) as u32)?,
            u32::try_from(ordinal - self.offsets[i - 1]).ok()?,
        ))
    }
}

/// XTXH from disk: only the parameters live in memory; ledger starts, the bucket
/// table and bucket entries are read with pread on demand (the full history is
/// hundreds of millions of ledgers, too many to keep in memory).
#[derive(Debug)]
pub struct TxHashFile {
    file: std::fs::File,
    first: u32,
    ledgers: u32,
    bucket_bits: u32,
    ord_bits: u32,
    offsets_at: u64,
    entries_at: u64,
    entries_len: u64,
}

/// Read ahead only for RPC lookups. These bytes belong to one immutable
/// index generation. The file checker always goes through the file.
#[derive(Debug)]
pub(crate) struct ReadWindow {
    at: u64,
    pub(crate) len: usize,
    bytes: std::sync::OnceLock<Vec<u8>>,
}

/// Borrow a previously read range, use caller storage for ordinary
/// disk reads, and allocate only for unusually long buckets.
fn read_into<'a>(
    file: &std::fs::File,
    window: Option<&'a ReadWindow>,
    at: u64,
    n: usize,
    scratch: &'a mut [u8],
) -> Res<Cow<'a, [u8]>> {
    use std::os::unix::fs::FileExt;
    if let Some(w) = window
        && let Some(pos) = at.checked_sub(w.at)
        && pos <= w.len as u64
        && n <= w.len - pos as usize
    {
        // Read-ahead errors fall back to the exact range requested.
        let bytes = w
            .bytes
            .get_or_init(|| pread(file, w.at, w.len).unwrap_or_default());
        if let Some(b) = bytes.get(pos as usize..pos as usize + n) {
            return Ok(Cow::Borrowed(b));
        }
    }
    if let Some(dst) = scratch.get_mut(..n) {
        file.read_exact_at(dst, at).map_err(|e| e.to_string())?;
        return Ok(Cow::Borrowed(dst));
    }
    pread(file, at, n).map(Cow::Owned)
}

/// XTXH ledger starts come right after the header.
const TXH_STARTS_AT: u64 = 24;

impl TxHashFile {
    pub fn open(path: &std::path::Path) -> Res<TxHashFile> {
        let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let len = file.metadata().map_err(|e| e.to_string())?.len();
        let h = pread(&file, 0, 24)?;
        if !h.starts_with(TXH_MAGIC) {
            return Err("not an XTXH index".into());
        }
        let first = u32_at(&h, 6)?;
        let ledgers = u32_at(&h, 10)?;
        if ledgers == 0 || first.checked_add(ledgers - 1).is_none() {
            return Err("invalid XTXH ledger range".into());
        }
        let n = u64::from_le_bytes(h[14..22].try_into().map_err(|_| "n")?);
        let (bucket_bits, ord_bits) = (u32::from(h[22]), u32::from(h[23]));
        if bucket_bits > 32 || ord_bits > 40 || ord_bits == 0 {
            return Err("index parameters out of range".into());
        }
        let sl = (u64::from(ledgers) + 1) * 4;
        let ol = ((1u64 << bucket_bits) + 1) * 4;
        if TXH_STARTS_AT + sl + ol > len {
            return Err("XTXH index truncated".into());
        }
        let offsets_at = TXH_STARTS_AT + sl;
        let entries_at = offsets_at + ol;
        let f = TxHashFile {
            file,
            first,
            ledgers,
            bucket_bits,
            ord_bits,
            offsets_at,
            entries_at,
            entries_len: len - entries_at,
        };
        if u64::from(f.start(ledgers)?) != n || u64::from(f.word(entries_at - 4)?) != n {
            return Err("XTXH index is inconsistent".into());
        }
        let need = (n * u64::from(16 + ord_bits)).div_ceil(8);
        if f.entries_len < need {
            return Err("XTXH entries truncated".into());
        }
        Ok(f)
    }

    fn word(&self, at: u64) -> Res<u32> {
        use std::os::unix::fs::FileExt;
        let mut word = [0u8; 4];
        self.file
            .read_exact_at(&mut word, at)
            .map_err(|e| e.to_string())?;
        Ok(u32::from_le_bytes(word))
    }

    /// Number of the first transaction of ledger `d`, counted from the partition start.
    fn start(&self, d: u32) -> Res<u32> {
        self.word(TXH_STARTS_AT + u64::from(d) * 4)
    }

    pub fn first(&self) -> u32 {
        self.first
    }

    /// Last ledger of the range.
    pub fn last(&self) -> u32 {
        self.first + (self.ledgers - 1)
    }

    /// Narrow the search on disk, then fetch the last KiB in one read
    /// instead of allocating and reading one word for each remaining step.
    fn starts_for(
        &self,
        ord: u32,
        accounts: Option<&AccountFile>,
        window: Option<&ReadWindow>,
    ) -> Res<LedgerStarts> {
        // The two indexes count the same transactions. The account index
        // already has a sparse directory of cumulative counts in memory.
        // Use it only to suggest a window, always checking the XTXH starts.
        if self.ledgers > MARK as u32
            && let Some(acc) = accounts
            && acc.first == self.first
            && acc.ledgers == self.ledgers as usize
            && let Some(k) = acc
                .marks
                .partition_point(|m| m.0 <= u64::from(ord))
                .checked_sub(1)
        {
            let a = (k * MARK) as u32;
            let b = a.saturating_add(MARK as u32).min(self.ledgers);
            let mut starts = self.start_window(a, b, window)?;
            if starts.position(u64::from(ord)).is_some() {
                return Ok(starts);
            }
        }
        let (mut a, mut b) = (0, self.ledgers);
        while b - a > 256 {
            let m = a + (b - a) / 2;
            if self.start(m)? <= ord {
                a = m;
            } else {
                b = m;
            }
        }
        self.start_window(a, b, window)
    }

    fn start_window(&self, a: u32, b: u32, window: Option<&ReadWindow>) -> Res<LedgerStarts> {
        let at = TXH_STARTS_AT + u64::from(a) * 4;
        let offsets = read_into(
            &self.file,
            window,
            at,
            (b - a + 1) as usize * 4,
            &mut [0; 257 * 4],
        )?
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&word| u64::from(u32::from_le_bytes(word)))
        .collect();
        Ok(LedgerStarts {
            hint: 0,
            first: self.first.checked_add(a).ok_or("ledger out of range")?,
            offsets,
        })
    }

    /// Read small indexes in full. For larger files, take the ledger
    /// starts and bucket directory together, just the directory, or
    /// nothing. Share the cache across partitions in ColdIndexes.
    pub(crate) fn window(&self, budget: usize) -> ReadWindow {
        let full = self.entries_at + self.entries_len - TXH_STARTS_AT;
        let prefix = self.entries_at - TXH_STARTS_AT;
        let header = self.entries_at - self.offsets_at;
        let cap = budget.min(384 << 10) as u64;
        let (at, len) = if full <= cap.min(64 << 10) {
            (TXH_STARTS_AT, full as usize)
        } else if prefix <= cap {
            (TXH_STARTS_AT, prefix as usize)
        } else if header <= cap {
            (self.offsets_at, header as usize)
        } else {
            (0, 0)
        };
        ReadWindow {
            at,
            len,
            bytes: std::sync::OnceLock::new(),
        }
    }

    fn bucket<'a>(
        &self,
        bucket: u64,
        window: Option<&'a ReadWindow>,
        scratch: &'a mut [u8],
    ) -> Res<TxBucket<'a>> {
        let mut offsets = [0; 8];
        let pair = read_into(
            &self.file,
            window,
            self.offsets_at + bucket * 4,
            8,
            &mut offsets,
        )?;
        let lo = u64::from(u32_at(&pair, 0)?);
        let hi = u64::from(u32_at(&pair, 4)?);
        let width = u64::from(16 + self.ord_bits);
        if hi < lo || (hi * width).div_ceil(8) > self.entries_len {
            return Err("hash index corrupt: bucket outside the file".into());
        }
        let first = lo * width;
        let at = first / 8;
        let n = if lo == hi {
            0
        } else {
            (hi * width).div_ceil(8) - at
        };
        let n = usize::try_from(n).map_err(|_| "hash index bucket too large")?;
        let bytes = read_into(&self.file, window, self.entries_at + at, n, scratch)?;
        Ok(TxBucket {
            start: lo as usize,
            count: (hi - lo) as usize,
            shift: (first % 8) as usize,
            bytes,
        })
    }

    /// Candidates (ledger, position) for a hash. Callers verify the full hash.
    pub fn candidates(&self, h: &[u8; 32]) -> Res<Vec<Posting>> {
        self.candidates_with(h, None, None)
    }

    pub(crate) fn candidates_with(
        &self,
        h: &[u8; 32],
        accounts: Option<&AccountFile>,
        window: Option<&ReadWindow>,
    ) -> Res<Vec<Posting>> {
        let t = top64(h);
        let bucket = if self.bucket_bits == 0 {
            0
        } else {
            t >> (64 - self.bucket_bits)
        };
        let fp = (t << self.bucket_bits) >> 48;
        let mut starts = LedgerStarts::default();
        let mut out = Vec::new();
        let mut scratch = [0; 768];
        for ord in self
            .bucket(bucket, window, &mut scratch)?
            .matches(self.ord_bits, fp as u16)
        {
            let pos = match starts.position(u64::from(ord)) {
                Some(pos) => pos,
                None => {
                    starts = self.starts_for(ord, accounts, window)?;
                    starts
                        .position(u64::from(ord))
                        .ok_or("position outside the partition")?
                }
            };
            out.push(pos);
        }
        Ok(out)
    }

    /// Validate the complete on-disk mapping, including empty ledgers and
    /// collisions. A wrong ledger start or ordinal changes a candidate.
    pub(crate) fn verify(&self, first: u32, counts: &[u32], tops: &[(u64, u32)]) -> Res<()> {
        if self.first != first
            || self.ledgers as usize != counts.len()
            || (self.bucket_bits, self.ord_bits) != widths(tops.len() as u64)
        {
            return Err("XTXH parameters do not match the source".into());
        }
        let mut start = 0u32;
        // Sequential verification reads whole windows instead of seeking
        // for every individual ledger boundary.
        let mut at = TXH_STARTS_AT;
        for group in counts.chunks(16 << 10) {
            let bytes = pread(&self.file, at, group.len() * 4)?;
            at += bytes.len() as u64;
            for (&count, &given) in group.iter().zip(bytes.as_chunks::<4>().0) {
                if u32::from_le_bytes(given) != start {
                    return Err("XTXH ledger start does not match the source".into());
                }
                start = start
                    .checked_add(count)
                    .ok_or("transaction count overflow")?;
            }
        }
        if self.start(self.ledgers)? != start || start as usize != tops.len() {
            return Err("XTXH transaction count does not match the source".into());
        }
        let mut i = 0;
        let mut scratch = [0; 768];
        for bucket in 0..1u64 << self.bucket_bits {
            let data = self.bucket(bucket, None, &mut scratch)?;
            if data.start != i {
                return Err("XTXH bucket boundary does not match the source".into());
            }
            for (fp, ord) in data.entries(self.ord_bits) {
                let &(top, expected) = tops.get(i).ok_or("XTXH extra entry")?;
                if (bucket << 16) | fp != top >> (48 - self.bucket_bits) || ord != expected {
                    return Err(format!("XTXH entry {i} does not match the source"));
                }
                i += 1;
            }
        }
        if i != tops.len() {
            return Err("XTXH missing entry".into());
        }
        Ok(())
    }
}

struct TxBucket<'a> {
    start: usize,
    count: usize,
    shift: usize,
    bytes: Cow<'a, [u8]>,
}
impl TxBucket<'_> {
    // A record is at least 17 bits. Its first 16 fit in the first
    // three bytes at every alignment. Most buckets contain no match.
    fn matches(&self, ord_bits: u32, want: u16) -> impl Iterator<Item = u32> {
        let width = 16 + ord_bits as usize;
        (0..self.count).filter_map(move |k| {
            let bit = k * width + self.shift;
            let b = &self.bytes[bit / 8..];
            let fp = u32::from_be_bytes([0, b[0], b[1], b[2]]) >> (8 - bit % 8);
            (fp as u16 == want).then(|| get_bits(&self.bytes, bit + 16, ord_bits as usize) as u32)
        })
    }

    fn entries(&self, ord_bits: u32) -> impl Iterator<Item = (u64, u32)> {
        let width = 16 + ord_bits as usize;
        (0..self.count).map(move |k| {
            let word = get_bits(&self.bytes, k * width + self.shift, width);
            (word >> ord_bits, (word & ((1u64 << ord_bits) - 1)) as u32)
        })
    }
}

/// XACC v2 from disk: memory holds anchor points for ledger starts (every
/// `MARK`-th) and a sparse directory (every `SPARSE`-th entry); ledger starts
/// between anchors, directory entries, entry points and list blocks are read
/// with pread on demand.
#[derive(Debug)]
pub struct AccountFile {
    file: std::fs::File,
    first: u32,
    ledgers: usize,
    /// Start of ledger `k * MARK` and the offset of its difference at the start of the file.
    marks: Vec<(u64, u32)>,
    /// Positions in the partition: the start of the ledger after the last one.
    total: u64,
    cs_len: u64,
    dir_at: u64,
    dir_len: u64,
    skips_at: u64,
    skips_len: u64,
    lists_at: u64,
    lists_len: u64,
    sparse: Vec<([u8; 4], u32)>,
    accounts: usize,
}

/// Directory entry: list offset in bits, position count, Rice parameter,
/// entry point offset.
type DirEntry = (u64, u64, u32, u64);

// One checkpoint per 8192 postings. Each stores the absolute skip
// offset for the next delta, the list bit and the preceding ordinal.
const STRIDE: usize = 64;
#[derive(Debug, Clone, Copy)]
struct Seek {
    at: u32,
    bit: u64,
    base: u64,
}

#[derive(Debug)]
struct SeekPage {
    first: usize,
    blocks: Vec<(u64, u64)>,
}

#[derive(Debug)]
struct LongList {
    key: AccountId,
    entry: DirEntry,
    seeks: Box<[Seek]>,
}

impl LongList {
    // The first partial block can be followed by at most ceil(limit / 128)
    // full blocks. Keep one more boundary for the last decoded block.
    fn select(
        &self,
        x: u64,
        desc: bool,
        limit: usize,
        range: &mut std::ops::Range<usize>,
        seek: &mut Seek,
    ) {
        let i = self.seeks.partition_point(|p| p.base < x);
        let pages = limit.div_ceil(SKIP_EVERY as usize);
        let from = if desc {
            i.saturating_sub(pages.div_ceil(STRIDE))
        } else {
            i
        };
        if from > 0 {
            range.start = from * STRIDE;
            *seek = self.seeks[from - 1];
        }
        range.end = range.end.min(((i + 1) * STRIDE + 1).saturating_add(pages));
    }

    fn bytes(n: usize) -> usize {
        std::mem::size_of::<Self>()
            + 3 * std::mem::size_of::<usize>()
            + n * std::mem::size_of::<Seek>()
    }
}

/// RPC reads may reuse compressed counts and a short tail of the index.
/// Blocks, bounds and account keys are decoded and checked as usual.
#[derive(Debug)]
pub(crate) struct AccountWindows {
    counts: ReadWindow,
    lists: ReadWindow,
    seek_bytes: usize,
    long: Mutex<Vec<Arc<LongList>>>,
}

impl AccountWindows {
    pub(crate) fn bytes(&self) -> usize {
        self.counts.len + self.lists.len + self.seek_bytes
    }

    fn find(&self, key: &AccountId, entry: DirEntry) -> Option<Arc<LongList>> {
        let lists = self.long.lock().unwrap_or_else(|p| p.into_inner());
        lists
            .iter()
            .find(|l| l.key == *key && l.entry == entry)
            .cloned()
    }

    fn insert(&self, list: LongList) {
        let mut lists = self.long.lock().unwrap_or_else(|p| p.into_inner());
        if lists.iter().any(|l| l.key == list.key) {
            return;
        }
        let mut used = LongList::bytes(list.seeks.len())
            + lists
                .iter()
                .map(|l| LongList::bytes(l.seeks.len()))
                .sum::<usize>();
        while used > self.seek_bytes || lists.len() >= 32 {
            let Some(old) = lists.pop() else { return };
            used -= LongList::bytes(old.seeks.len());
        }
        lists.insert(0, Arc::new(list));
    }
}

// Consume a variable-width XACC table in bounded reads. A refill
// starts at a row boundary. Offsets in this format are u32.
fn scan_table(
    file: &std::fs::File,
    start: u64,
    len: u64,
    rows: usize,
    width: usize,
    mut visit: impl FnMut(usize, u32, &[u8], &mut usize) -> Res<()>,
) -> Res<()> {
    let mut buf = Vec::new();
    let (mut base, mut at) = (0u64, 0usize);
    for i in 0..rows {
        if buf.len() - at < width && base + (buf.len() as u64) < len {
            base += at as u64;
            at = 0;
            buf = pread(file, start + base, (len - base).min(256 << 10) as usize)?;
        }
        visit(i, (base + at as u64) as u32, &buf, &mut at)?;
    }
    if base + at as u64 != len {
        return Err("XACC table is inconsistent".into());
    }
    Ok(())
}

impl AccountFile {
    pub(crate) fn windows(&self, budget: usize) -> AccountWindows {
        let cap = budget.min(64 << 10);
        let counts = if self.cs_len <= cap as u64 {
            self.cs_len as usize
        } else {
            0
        };
        let left = (cap - counts) as u64;
        let lists = [self.skips_len + self.lists_len, self.skips_len]
            .into_iter()
            .find(|&n| n <= left)
            .unwrap_or_default() as usize;
        // Never compete with the short counts and lists for space.
        let seek_bytes = (cap - counts - lists)
            .min(16 << 10)
            .min(self.skips_len as usize / 2);
        AccountWindows {
            seek_bytes,
            long: Mutex::default(),
            counts: ReadWindow {
                at: 30,
                len: counts,
                bytes: std::sync::OnceLock::new(),
            },
            lists: ReadWindow {
                at: self.skips_at,
                len: lists,
                bytes: std::sync::OnceLock::new(),
            },
        }
    }

    pub fn open(path: &std::path::Path) -> Res<AccountFile> {
        let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let len = file.metadata().map_err(|e| e.to_string())?.len();
        let h = pread(&file, 0, 30)?;
        if !h.starts_with(ACC2_MAGIC) {
            return Err("not a version 2 XACC index".into());
        }
        let first = u32_at(&h, 6)?;
        let n = u32_at(&h, 10)? as usize;
        let dl = u64::from(u32_at(&h, 14)?);
        let ledgers = u32_at(&h, 18)? as usize;
        let cl = u64::from(u32_at(&h, 22)?);
        let sl = u64::from(u32_at(&h, 26)?);
        if 30 + cl + dl + sl > len {
            return Err("XACC index truncated".into());
        }
        // Each directory row has a 20-byte key, two or three varints
        // and a Rice parameter. Each ledger contributes at least a byte.
        if n > dl as usize / 23 || ledgers > cl as usize {
            return Err("XACC row count exceeds input".into());
        }
        let mut marks = Vec::with_capacity((ledgers / MARK + 1).min(4096));
        let mut acc = 0u64;
        scan_table(&file, 30, cl, ledgers, 10, |d, off, buf, at| {
            if d.is_multiple_of(MARK) {
                marks.push((acc, off));
            }
            acc = next_start(acc, buf, at)?;
            Ok(())
        })?;
        if ledgers.is_multiple_of(MARK) {
            marks.push((acc, cl as u32));
        }
        let mut sparse = Vec::with_capacity((n / SPARSE + 1).min(4096));
        scan_table(&file, 30 + cl, dl, n, 51, |k, off, buf, at| {
            let (a, ..) = directory_row(buf, at, true)?;
            if k.is_multiple_of(SPARSE) {
                sparse.push((prefix(&a), off));
            }
            Ok(())
        })?;
        let lists_at = 30 + cl + dl + sl;
        Ok(AccountFile {
            file,
            first,
            ledgers,
            marks,
            total: acc,
            cs_len: cl,
            dir_at: 30 + cl,
            dir_len: dl,
            skips_at: 30 + cl + dl,
            skips_len: sl,
            lists_at,
            lists_len: len - lists_at,
            sparse,
            accounts: n,
        })
    }

    pub fn accounts(&self) -> usize {
        self.accounts
    }

    fn entry(&self, acc: &AccountId) -> Res<Option<DirEntry>> {
        use std::os::unix::fs::FileExt;
        let key = prefix(acc);
        let mut next = self.sparse.partition_point(|x| x.0 < key);
        if self.sparse.get(next).is_some_and(|x| x.0 == key) {
            // The full keys decide a tie. Binary search even when an
            // entire directory shares its first four bytes.
            let mut end = next + self.sparse[next..].partition_point(|x| x.0 == key);
            while next < end {
                let mid = next + (end - next) / 2;
                let mut full = [0; 20];
                self.file
                    .read_exact_at(&mut full, self.dir_at + u64::from(self.sparse[mid].1))
                    .map_err(|e| e.to_string())?;
                if full <= *acc {
                    next = mid + 1;
                } else {
                    end = mid;
                }
            }
        }
        let Some(i) = next.checked_sub(1) else {
            return Ok(None);
        };
        let from = u64::from(self.sparse[i].1);
        let to = self
            .sparse
            .get(next)
            .map_or(self.dir_len, |x| u64::from(x.1));
        let mut buf = [0; SPARSE * 51];
        let d = read_into(
            &self.file,
            None,
            self.dir_at + from,
            (to - from) as usize,
            &mut buf,
        )?;
        let mut at = 0;
        while at < d.len() {
            let (a, off, cnt, k, skip) = directory_row(&d, &mut at, true)?;
            if a == *acc {
                return Ok(Some((off, cnt, k, skip)));
            }
            if a > *acc {
                break;
            }
        }
        Ok(None)
    }

    /// Ledger starts `k * MARK ..= min((k + 1) * MARK, ledgers)`.
    fn load_starts(
        &self,
        k: usize,
        run: &mut LedgerStarts,
        counts: Option<&ReadWindow>,
    ) -> Res<()> {
        let first = self
            .first
            .checked_add((k * MARK) as u32)
            .ok_or("ledger out of range")?;
        if run.first == first && !run.offsets.is_empty() {
            return Ok(());
        }
        let (mut v, off) = self.marks[k];
        let n = MARK.min(self.ledgers - k * MARK);
        let end = self
            .marks
            .get(k + 1)
            .map_or(self.cs_len, |m| u64::from(m.1));
        let len = (end - u64::from(off)).min((n * 10) as u64);
        let mut buf = [0; MARK * 10];
        let b = read_into(
            &self.file,
            counts,
            30 + u64::from(off),
            len as usize,
            &mut buf,
        )?;
        run.first = first;
        run.hint = 0;
        run.offsets.clear();
        run.offsets.reserve(n + 1);
        run.offsets.push(v);
        let mut at = 0;
        for _ in 0..n {
            v = next_start(v, &b, &mut at)?;
            run.offsets.push(v);
        }
        Ok(())
    }

    /// Number of the first position no earlier than (ledger, TransactionIndex).
    fn ordinal_at(
        &self,
        (l, i): Posting,
        run: &mut LedgerStarts,
        counts: Option<&ReadWindow>,
    ) -> Res<u64> {
        Ok(match l.checked_sub(self.first).map(|d| d as usize) {
            None => 0,
            Some(d) if d >= self.ledgers => self.total,
            Some(0) if i == 0 => 0,
            Some(d) if d + 1 == self.ledgers && i == u32::MAX => self.total,
            Some(d) => {
                self.load_starts(d / MARK, run, counts)?;
                let (a, b) = (run.offsets[d % MARK], run.offsets[d % MARK + 1]);
                a + u64::from(i).min(b - a)
            }
        })
    }

    fn posting_of(
        &self,
        v: u64,
        starts: &mut LedgerStarts,
        counts: Option<&ReadWindow>,
    ) -> Res<Posting> {
        if let Some(pos) = starts.position(v) {
            return Ok(pos);
        }
        let k = self
            .marks
            .partition_point(|m| m.0 <= v)
            .checked_sub(1)
            .ok_or("position outside the partition")?;
        let k = k.min(self.ledgers.saturating_sub(1) / MARK);
        self.load_starts(k, starts, counts)?;
        starts
            .position(v)
            .ok_or_else(|| "position outside the partition".into())
    }

    /// Account positions in [lo, hi] inclusive, at most `limit`; in
    /// ascending order or, with `desc`, descending.
    pub fn range(
        &self,
        acc: &AccountId,
        lo: Posting,
        hi: Posting,
        limit: usize,
        desc: bool,
    ) -> Res<Vec<Posting>> {
        self.range_with(acc, lo, hi, limit, desc, None)
    }

    // Read bounded chunks of consecutive delta pairs, starting at a
    // known bit/ordinal checkpoint. The visitor can stop at any pair.
    fn visit_seeks(
        &self,
        lists: Option<&ReadWindow>,
        mut p: Seek,
        count: usize,
        mut visit: impl FnMut(usize, Seek) -> bool,
    ) -> Res<()> {
        let mut i = 0;
        while i < count {
            crate::limits::check()?;
            let off = u64::from(p.at);
            let rest = (self.skips_len - off) as usize;
            let len = (count - i).saturating_mul(20).min(16 << 10).min(rest);
            let mut buf = [0; 256];
            let sk = read_into(&self.file, lists, self.skips_at + off, len, &mut buf)?;
            let mut at = 0;
            loop {
                (p.bit, p.base) = next_seek(&sk, &mut at, p.bit, p.base)?;
                i += 1;
                if !visit(
                    i,
                    Seek {
                        at: p.at + at as u32,
                        ..p
                    },
                ) {
                    return Ok(());
                }
                if i == count || (len < rest && len - at < 20) {
                    break;
                }
            }
            p.at += at as u32;
        }
        Ok(())
    }

    // Select the blocks around this ordinal. Each block starts with a
    // list bit offset and the ordinal immediately before it.
    fn page_seeks(
        &self,
        acc: &AccountId,
        entry: DirEntry,
        x: u64,
        desc: bool,
        limit: usize,
        windows: Option<&AccountWindows>,
    ) -> Res<SeekPage> {
        let (off, cnt, _, skip) = entry;
        let nblocks = usize::try_from(cnt.div_ceil(SKIP_EVERY)).map_err(|e| e.to_string())?;
        let lists = windows.map(|w| &w.lists);
        let mut span = 0..nblocks;
        let rest = self
            .skips_len
            .checked_sub(skip)
            .ok_or("account index corrupt: entry points outside the file")?;
        if nblocks - 1 > rest as usize / 2 {
            return Err("account index corrupt: entry points truncated".into());
        }
        let mut seek = Seek {
            at: skip as u32,
            bit: off,
            base: 0,
        };
        let samples = (nblocks - 1) / STRIDE;
        if samples >= 2 {
            if let Some(w) = windows.filter(|w| LongList::bytes(samples) <= w.seek_bytes) {
                if let Some(table) = w.find(acc, entry) {
                    table.select(x, desc, limit, &mut span, &mut seek);
                } else {
                    let mut marks = Vec::with_capacity(samples);
                    self.visit_seeks(lists, seek, nblocks - 1, |i, current| {
                        if i.is_multiple_of(STRIDE) {
                            marks.push(current);
                        }
                        true
                    })?;
                    let table = LongList {
                        key: *acc,
                        entry,
                        seeks: marks.into_boxed_slice(),
                    };
                    table.select(x, desc, limit, &mut span, &mut seek);
                    w.insert(table);
                }
            } else {
                // Without a cache keep only the current and previous
                // checkpoints. Make one interval cover a reverse page.
                let pages = limit.div_ceil(SKIP_EVERY as usize);
                let step = if desc {
                    STRIDE.max(pages).next_power_of_two()
                } else {
                    STRIDE
                };
                let mut last = (0, seek);
                self.visit_seeks(lists, seek, nblocks - 1, |i, current| {
                    if i & (step - 1) == 0 {
                        if current.base >= x {
                            return false;
                        }
                        let next = (i, current);
                        (span.start, seek) = if desc { last } else { next };
                        last = next;
                    }
                    true
                })?;
                span.end = span.end.min((last.0 + step + 1).saturating_add(pages));
            }
        }
        let mut large = Vec::with_capacity(span.len().min(16384));
        large.push((seek.bit, seek.base));
        self.visit_seeks(lists, seek, span.len() - 1, |_, current| {
            large.push((current.bit, current.base));
            true
        })?;
        Ok(SeekPage {
            first: span.start,
            blocks: large,
        })
    }

    pub(crate) fn range_with(
        &self,
        acc: &AccountId,
        lo: Posting,
        hi: Posting,
        limit: usize,
        desc: bool,
        windows: Option<&AccountWindows>,
    ) -> Res<Vec<Posting>> {
        let counts = windows.map(|w| &w.counts);
        let lists = windows.map(|w| &w.lists);
        let Some(entry @ (off, cnt, k, _)) = self.entry(acc)? else {
            return Ok(Vec::new());
        };
        let mut starts = LedgerStarts::default();
        let a = self.ordinal_at(lo, &mut starts, counts)?;
        // First position strictly after hi.
        let b = self.ordinal_at((hi.0, hi.1.saturating_add(1)), &mut starts, counts)?;
        if a >= b || limit == 0 {
            return Ok(Vec::new());
        }
        let x = if desc { b } else { a };
        let first = [(off, 0u64)];
        let page;
        let (base, blocks) = if cnt <= SKIP_EVERY {
            (0, &first[..])
        } else {
            page = self.page_seeks(acc, entry, x, desc, limit, windows)?;
            (page.first, page.blocks.as_slice())
        };
        let decode = |j: usize, out: &mut [u64; SKIP_EVERY as usize]| -> Res<usize> {
            let n = (cnt - (base + j) as u64 * SKIP_EVERY).min(SKIP_EVERY);
            let start = blocks[j].0;
            let max_end = start.saturating_add(n * MAX_GAP_BITS);
            let end = blocks
                .get(j + 1)
                .map_or(max_end, |x| x.0.min(max_end))
                .min(self.lists_len.saturating_mul(8));
            let (b0, b1) = (start / 8, end.div_ceil(8).min(self.lists_len));
            let len = b1
                .checked_sub(b0)
                .ok_or("account index corrupt: block outside the file")?;
            let mut buf = [0; (SKIP_EVERY * MAX_GAP_BITS).div_ceil(8) as usize + 1];
            let w = read_into(
                &self.file,
                lists,
                self.lists_at + b0,
                len as usize,
                &mut buf,
            )?;
            let mut r = BitReader {
                b: &w,
                at: start - b0 * 8,
            };
            r.postings(k, blocks[j].1, &mut out[..n as usize])?;
            Ok(n as usize)
        };
        let mut j = blocks.partition_point(|bl| bl.1 < x).saturating_sub(1);
        // Positions arrive in order, so a single run suffices in both
        // directions. Reuse it across list blocks as well.
        let mut out = Vec::with_capacity(limit.min(cnt.min(1024) as usize));
        let mut decoded = [0; SKIP_EVERY as usize];
        loop {
            crate::limits::check()?;
            let size = decode(j, &mut decoded)?;
            let vs = &decoded[..size];
            if desc {
                for &v in vs.iter().rev() {
                    if v >= b {
                        continue;
                    }
                    if v < a {
                        return Ok(out);
                    }
                    out.push(self.posting_of(v, &mut starts, counts)?);
                    if out.len() == limit {
                        return Ok(out);
                    }
                }
                if j == 0 {
                    return Ok(out);
                }
                j -= 1;
            } else {
                for &v in vs {
                    if v < a {
                        continue;
                    }
                    if v >= b {
                        return Ok(out);
                    }
                    out.push(self.posting_of(v, &mut starts, counts)?);
                    if out.len() == limit {
                        return Ok(out);
                    }
                }
                j += 1;
                if j == blocks.len() {
                    return Ok(out);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_entries_round_trip_at_every_alignment() {
        for width in 17..=56 {
            for shift in 0..8 {
                let v = 0xd95a_1b7c_f8a9_e601u64 & ((1u64 << width) - 1);
                let mut buf = [0u8; 10];
                put_bits(&mut buf, shift, width, v);
                let end = (shift + width).div_ceil(8);
                assert_eq!(get_bits(&buf[..end], shift, width), v);
                buf[end..].fill(0xff);
                assert_eq!(get_bits(&buf, shift, width), v);
            }
        }
    }

    #[test]
    fn staged_buckets_check_collisions_boundaries_and_every_ordinal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("checked.xtxh");
        let counts = [0, 150, 0, 2, 153, 0];
        let mut tops: Vec<(u64, u32)> = (0..305u32)
            .map(|ord| {
                // Vary low bits in reverse order under identical prefixes.
                let prefix = if ord % 3 == 0 {
                    0xa0a0_0000_0000_0000
                } else {
                    0x4040_0000_0000_0000
                };
                (prefix + u64::from(305 - ord), ord)
            })
            .collect();
        let original = tops.clone();
        let bytes = pack_tops(500, &counts, &mut tops);
        std::fs::write(&path, &bytes).unwrap();
        let file = TxHashFile::open(&path).unwrap();
        file.verify(500, &counts, &tops).unwrap();
        assert!(file.verify(500, &[1, 149, 0, 2, 153, 0], &tops).is_err());
        assert!(file.verify(501, &counts, &tops).is_err());
        let mut hash = [0; 32];
        hash[..8].copy_from_slice(&original[0].0.to_be_bytes());
        let expected: Vec<_> = (0..305u32)
            .step_by(3)
            .map(|ord| match ord {
                0..150 => (501, ord),
                150..152 => (503, ord - 150),
                _ => (504, ord - 152),
            })
            .collect();
        assert_eq!(file.candidates(&hash).unwrap(), expected);
        let window = file.window(64 << 10);
        assert_eq!(
            file.candidates_with(&hash, None, Some(&window)).unwrap(),
            expected
        );
        assert!(window.bytes.get().is_some());
        let last =
            (file.entries_at as usize) + (tops.len() * (file.ord_bits as usize + 16) - 1) / 8;
        for at in [
            24,
            file.offsets_at as usize + 4,
            file.entries_at as usize,
            file.entries_at as usize + 2,
            last,
        ] {
            let mut broken = bytes.clone();
            broken[at] ^= 0x80;
            std::fs::write(&path, broken).unwrap();
            // Staged verification must see damage even with a warm RPC view.
            assert!(file.verify(500, &counts, &tops).is_err());
            assert!(
                TxHashFile::open(&path)
                    .and_then(|f| f.verify(500, &counts, &tops))
                    .is_err(),
                "changed byte {at}"
            );
        }
    }

    #[test]
    fn fingerprint_filter_matches_full_records_at_every_alignment() {
        for ord_bits in 1..=40u32 {
            let width = ord_bits as usize + 16;
            for shift in 0..8 {
                let mut bytes = vec![0; (width * 37 + shift).div_ceil(8)];
                for k in 0..37 {
                    let value = (((k % 7) as u64 * 9173) << ord_bits)
                        | (k as u64 & ((1u64 << ord_bits) - 1));
                    put_bits(&mut bytes, k * width + shift, width, value);
                }
                let bucket = TxBucket {
                    start: 0,
                    count: 37,
                    shift,
                    bytes: bytes.into(),
                };
                for fp in [0, 9173, 27519, 55038, 65535] {
                    let expected = bucket
                        .entries(ord_bits)
                        .filter_map(|(x, ord)| (x == u64::from(fp)).then_some(ord));
                    assert!(bucket.matches(ord_bits, fp).eq(expected));
                }
            }
        }
    }

    #[test]
    fn file_candidates_span_empty_ledgers_and_multiple_windows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("windows.xtxh");
        let id = [42u8; 32];
        let mut rows = vec![Vec::new(); 801];
        for k in [1, 64, 255, 256, 603, 800] {
            rows[k] = vec![id];
        }
        let bytes = build_tx_index(500, &rows);
        std::fs::write(&path, &bytes).unwrap();
        let expected = TxHashIndex::open(&bytes).unwrap().candidates(&id).unwrap();
        assert_eq!(expected.len(), 6);
        let tx = TxHashFile::open(&path).unwrap();
        assert_eq!(tx.candidates(&id).unwrap(), expected);
        let acc_path = path.with_extension("xacc");
        let counts: Vec<_> = rows.iter().map(|v| v.len() as u32).collect();
        let acc_bytes = build_account_index_v2(500, &counts, &BTreeMap::new()).unwrap();
        std::fs::write(&acc_path, acc_bytes).unwrap();
        let mut acc = AccountFile::open(&acc_path).unwrap();
        let header = (tx.entries_at - tx.offsets_at) as usize;
        let prefix = (tx.entries_at - TXH_STARTS_AT) as usize;
        let all = (tx.entries_at + tx.entries_len - TXH_STARTS_AT) as usize;
        for (budget, len) in [
            (0, 0),
            (header - 1, 0),
            (header, header),
            (prefix - 1, header),
            (prefix, prefix),
            (all - 1, prefix),
            (all, all),
        ] {
            let window = tx.window(budget);
            assert_eq!(window.len, len);
            assert!(window.bytes.get().is_none());
            for _ in 0..2 {
                assert_eq!(
                    tx.candidates_with(&id, Some(&acc), Some(&window)).unwrap(),
                    expected
                );
                assert!(
                    tx.candidates_with(&[0; 32], Some(&acc), Some(&window))
                        .unwrap()
                        .is_empty()
                );
            }
            assert_eq!(window.bytes.get().map_or(0, Vec::len), len);
        }
        // Failed read-ahead must leave the ordinary disk path usable.
        let failed = tx.window(all);
        failed.bytes.set(Vec::new()).unwrap();
        assert_eq!(
            tx.candidates_with(&id, Some(&acc), Some(&failed)).unwrap(),
            expected
        );
        // Even an unrelated directory with the same dimensions can
        // only suggest a starting point for the XTXH lookup.
        acc.marks.fill((0, 0));
        assert_eq!(tx.candidates_with(&id, Some(&acc), None).unwrap(), expected);
    }

    #[test]
    fn file_range_cannot_wrap_around_the_last_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("last.xtxh");
        for n in [0, 1, 2] {
            let bytes = build_tx_index(u32::MAX, &vec![vec![]; n]);
            std::fs::write(&path, &bytes).unwrap();
            let tx = TxHashFile::open(&path);
            if n == 1 {
                assert_eq!(tx.unwrap().last(), u32::MAX);
            } else {
                assert!(tx.is_err());
            }
        }
    }

    #[test]
    fn large_collision_groups_do_not_depend_on_the_scratch_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("large.xtxh");
        let id = [7; 32];
        let bytes = build_tx_index(77, &[vec![id; 2048]]);
        std::fs::write(&path, &bytes).unwrap();
        let tx = TxHashFile::open(&path).unwrap();
        let expected: Vec<_> = (0..2048).map(|i| (77, i)).collect();
        assert_eq!(tx.candidates(&id).unwrap(), expected);
        let view = tx.window(512);
        assert_eq!(
            tx.candidates_with(&id, None, Some(&view)).unwrap(),
            expected
        );
    }

    #[test]
    fn tx_index_finds_every_hash_and_rejects_strangers() {
        let mut ledgers = Vec::new();
        let mut all = Vec::new();
        for l in 0..50u32 {
            let txs: Vec<[u8; 32]> = (0..(l % 7) * 13)
                .map(|i| witness_core::sha512_half(&[l.to_le_bytes(), i.to_le_bytes()].concat()))
                .collect();
            all.extend(txs.iter().enumerate().map(|(p, h)| (*h, 100 + l, p as u32)));
            ledgers.push(txs);
        }
        let b = build_tx_index(100, &ledgers);
        let idx = TxHashIndex::open(&b).unwrap();
        for (h, l, p) in &all {
            assert!(idx.candidates(h).unwrap().contains(&(*l, *p)));
        }
        let stranger = witness_core::sha512_half(b"absent hash");
        assert!(idx.candidates(&stranger).unwrap().len() <= 1);
    }

    #[test]
    fn account_postings_round_trip() {
        let mut m: BTreeMap<AccountId, Vec<Posting>> = BTreeMap::new();
        m.insert([1; 20], vec![(10, 0), (10, 5), (12, 1), (40, 3)]);
        m.insert([2; 20], vec![(11, 2)]);
        let b = build_account_index(10, &m);
        let idx = AccountIndex::open(&b).unwrap();
        assert_eq!(idx.postings(&[1; 20]).unwrap(), m[&[1; 20]]);
        assert_eq!(idx.postings(&[2; 20]).unwrap(), m[&[2; 20]]);
        assert!(idx.postings(&[3; 20]).unwrap().is_empty());
        let b2 = build_account_index_v2(10, &[6; 31], &m).unwrap();
        let idx2 = AccountIndex::open(&b2).unwrap();
        for (acc, ps) in &m {
            assert_eq!(&idx2.postings(acc).unwrap(), ps);
        }
        assert!(idx2.postings(&[3; 20]).unwrap().is_empty());
    }

    #[test]
    fn pages_match_the_full_list_both_ways() {
        let mut m: BTreeMap<AccountId, Vec<Posting>> = BTreeMap::new();
        let long: Vec<Posting> = (0..1000u32)
            .flat_map(|l| (0..(l % 3)).map(move |i| (100 + l, i * 2)))
            .collect();
        m.insert([1; 20], long.clone());
        m.insert([2; 20], vec![(150, 1)]);
        let counts = vec![6u32; 1000];
        let b = build_account_index_v2(100, &counts, &m).unwrap();
        let idx = AccountIndex::open(&b).unwrap();
        assert_eq!(idx.postings(&[1; 20]).unwrap(), long);
        let cursors = [
            None,
            Some((99, 0)),
            Some((100, 0)),
            Some((612, 2)),
            Some((613, 1)),
            Some((1099, 4)),
            Some((5000, 0)),
        ];
        for c in cursors {
            for limit in [1, 7, 128, 300, 5000] {
                let fwd: Vec<Posting> = long
                    .iter()
                    .copied()
                    .filter(|p| c.is_none_or(|c| *p > c))
                    .take(limit)
                    .collect();
                let back: Vec<Posting> = long
                    .iter()
                    .rev()
                    .copied()
                    .filter(|p| c.is_none_or(|c| *p < c))
                    .take(limit)
                    .collect();
                assert_eq!(
                    idx.page(&[1; 20], c, limit, false).unwrap(),
                    fwd,
                    "{c:?} {limit}"
                );
                assert_eq!(
                    idx.page(&[1; 20], c, limit, true).unwrap(),
                    back,
                    "{c:?} {limit} desc"
                );
            }
        }
        assert_eq!(idx.page(&[2; 20], None, 10, true).unwrap(), vec![(150, 1)]);
        assert!(idx.page(&[3; 20], None, 10, true).unwrap().is_empty());
    }

    #[test]
    fn file_readers_match_memory_indexes() {
        // Ledger counts that are and are not multiples of MARK, below one anchor step and exactly one.
        for total in [300u32, 320, 64, 1] {
            file_readers_match(total);
        }
    }

    fn file_readers_match(total: u32) {
        let dir = tempfile::tempdir().unwrap();
        let mut ledgers = Vec::new();
        let mut m: BTreeMap<AccountId, Vec<Posting>> = BTreeMap::new();
        for l in 0..total {
            let n = (l % 9) * 3;
            let txs: Vec<[u8; 32]> = (0..n)
                .map(|i| witness_core::sha512_half(&[l.to_le_bytes(), i.to_le_bytes()].concat()))
                .collect();
            for i in 0..n {
                m.entry([(i % 4) as u8; 20])
                    .or_default()
                    .push((1000 + l, i));
                if i % 2 == 0 {
                    m.entry([9; 20]).or_default().push((1000 + l, i));
                }
            }
            ledgers.push(txs);
        }
        for v in m.values_mut() {
            v.sort_unstable();
            v.dedup();
        }
        let counts: Vec<u32> = ledgers.iter().map(|l| l.len() as u32).collect();
        let xt = dir.path().join("t.xtxh");
        let xa = dir.path().join("t.xacc");
        std::fs::write(&xt, build_tx_index(1000, &ledgers)).unwrap();
        std::fs::write(&xa, build_account_index_v2(1000, &counts, &m).unwrap()).unwrap();
        let tf = TxHashFile::open(&xt).unwrap();
        assert_eq!((tf.first(), tf.last()), (1000, 999 + total));
        for (l, txs) in ledgers.iter().enumerate() {
            for (p, h) in txs.iter().enumerate() {
                assert!(
                    tf.candidates(h)
                        .unwrap()
                        .contains(&(1000 + l as u32, p as u32))
                );
            }
        }
        let af = AccountFile::open(&xa).unwrap();
        let windows = [
            0,
            af.cs_len as usize,
            (af.cs_len + af.skips_len) as usize,
            64 << 10,
        ]
        .map(|cap| {
            let w = af.windows(cap);
            assert!(w.counts.len + w.lists.len <= cap);
            assert!(w.counts.bytes.get().is_none() && w.lists.bytes.get().is_none());
            w
        });
        for (acc, ps) in &m {
            let all = af
                .range(acc, (0, 0), (u32::MAX, u32::MAX), usize::MAX, false)
                .unwrap();
            assert_eq!(&all, ps);
            let descending = af
                .range(acc, (0, 0), (u32::MAX, u32::MAX), usize::MAX, true)
                .unwrap();
            assert!(descending.iter().eq(ps.iter().rev()));
            let back = af.range(acc, (1100, 3), (1250, 2), 37, true).unwrap();
            let want: Vec<Posting> = ps
                .iter()
                .rev()
                .copied()
                .filter(|p| *p >= (1100, 3) && *p <= (1250, 2))
                .take(37)
                .collect();
            assert_eq!(back, want);
            for w in &windows {
                assert_eq!(
                    af.range_with(
                        acc,
                        (0, 0),
                        (u32::MAX, u32::MAX),
                        usize::MAX,
                        false,
                        Some(w)
                    )
                    .unwrap(),
                    all
                );
                assert_eq!(
                    af.range_with(acc, (1100, 3), (1250, 2), 37, true, Some(w))
                        .unwrap(),
                    back
                );
            }
        }
        assert!(
            af.range(&[7; 20], (0, 0), (u32::MAX, u32::MAX), 10, true)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn equal_short_prefixes_still_select_the_full_account() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ties.xacc");
        let mut map = BTreeMap::new();
        let key = |i: u32| {
            let mut a = [42; 20];
            a[16..].copy_from_slice(&i.to_be_bytes());
            a
        };
        for i in 0..1025 {
            map.insert(key(2 * i + 1), vec![(22, i)]);
        }
        std::fs::write(&path, build_account_index_v2(22, &[1025], &map).unwrap()).unwrap();
        let f = AccountFile::open(&path).unwrap();
        for i in 0..=2051 {
            let a = key(i);
            let got = f.range(&a, (22, 0), (22, u32::MAX), 1, false).unwrap();
            assert_eq!(got.as_slice(), map.get(&a).map_or(&[][..], Vec::as_slice));
        }
    }

    #[test]
    fn seek_deltas_match_varints_at_width_changes_and_detect_damage() {
        let values = [0, 127, 128, 255, 16383, 16384, u32::MAX as u64, u64::MAX];
        for a in values {
            for b in values {
                let mut raw = vec![99];
                crate::varint::put(&mut raw, a);
                crate::varint::put(&mut raw, b);
                let mut at = 1;
                assert_eq!(next_seek(&raw, &mut at, 0, 0).unwrap(), (a, b));
                assert_eq!(at, raw.len());
                assert!(next_seek(&raw[..at - 1], &mut 1, 0, 0).is_err());
                assert_eq!(
                    next_seek(&raw, &mut 1, 1, 1).is_err(),
                    a == u64::MAX || b == u64::MAX
                );
            }
        }
    }

    #[test]
    fn long_lists_keep_inclusive_markers_across_empty_ledgers_and_seek_boundaries() {
        // Alternating empty ledgers, a partial final block, and two
        // accounts sharing all but the last byte of their directory key.
        let a = [7; 20];
        let mut b = a;
        b[19] += 1;
        let n = 33_017u32;
        let counts: Vec<u32> = (0..2 * n.div_ceil(128))
            .map(|i| if i % 2 == 0 { 256 } else { 0 })
            .collect();
        let positions = |parity| {
            (0..n)
                .map(|i| (100 + 2 * (i / 128), (i % 128) * 2 + parity))
                .collect::<Vec<_>>()
        };
        let map = BTreeMap::from([(a, positions(0)), (b, positions(1))]);
        let raw = build_account_index_v2(100, &counts, &map).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("long.xacc");
        std::fs::write(&path, &raw).unwrap();
        let index = AccountFile::open(&path).unwrap();
        for budget in [0, 64 << 10] {
            let w = index.windows(budget);
            assert!(w.bytes() <= budget);
            for (key, all) in &map {
                for i in [0, 127, 128, 8191, 8192, 16384, 24575, 32768, all.len() - 1] {
                    for limit in [1, 200, 1000] {
                        let up = index
                            .range_with(key, all[i], (u32::MAX, u32::MAX), limit, false, Some(&w))
                            .unwrap();
                        assert_eq!(up, all[i..all.len().min(i + limit)]);
                        let down = index
                            .range_with(key, (1, 0), all[i], limit, true, Some(&w))
                            .unwrap();
                        assert!(down.iter().eq(all[..=i].iter().rev().take(limit)));
                    }
                }
                for limit in [8193, usize::MAX] {
                    let got = index
                        .range_with(key, (101, 0), all[32775], limit, true, Some(&w))
                        .unwrap();
                    assert!(got.iter().eq(all[128..=32775].iter().rev().take(limit)));
                }
                assert!(
                    index
                        .range_with(key, (101, 0), (101, 1), 200, false, Some(&w))
                        .unwrap()
                        .is_empty()
                );
            }
            assert_eq!(
                w.long.lock().unwrap().len(),
                if budget == 0 { 0 } else { 2 }
            );
            let _d = crate::limits::start(std::time::Duration::ZERO);
            assert_eq!(
                index
                    .range_with(&a, (100, 0), (200, 1), 200, true, Some(&w))
                    .unwrap_err(),
                crate::limits::EXCEEDED
            );
        }
        let mut damaged = raw;
        damaged[index.skips_at as usize..][..10].fill(0xff);
        std::fs::write(&path, damaged).unwrap();
        let bad = AccountFile::open(&path).unwrap();
        let w = bad.windows(64 << 10);
        assert!(
            bad.range_with(&a, (100, 0), (200, 1), 200, true, Some(&w))
                .is_err()
        );
        assert!(w.long.lock().unwrap().is_empty());
    }

    #[test]
    fn xacc_sizes_and_sparse_counts_are_bounded_by_the_input() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("counts.xacc");
        let mut counts = vec![1; 270_000];
        counts[262_139] = 65_536;
        let map = BTreeMap::from([([7; 20], vec![(262_140, 1), (270_000, 0)])]);
        let data = build_account_index_v2(1, &counts, &map).unwrap();
        std::fs::write(&path, &data).unwrap();
        let f = AccountFile::open(&path).unwrap();
        assert_eq!(
            f.range(&[7; 20], (262_100, 0), (270_000, 1), 2, false)
                .unwrap(),
            map[&[7; 20]]
        );
        for offset in [10, 18] {
            let mut bad = data.clone();
            bad[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            std::fs::write(&path, &bad).unwrap();
            assert!(AccountFile::open(&path).is_err());
        }
        let mut bad = data;
        bad[30..40].fill(0xff);
        bad[39] = 1;
        std::fs::write(&path, &bad).unwrap();
        assert!(AccountFile::open(&path).is_err());
        assert!(AccountIndex::open(&bad).is_err());
    }

    #[test]
    fn on_disk_directory_windows_and_seek_points_match_every_list() {
        let counts = [25000, 0, 2049];
        let mut map: BTreeMap<AccountId, Vec<Posting>> = BTreeMap::new();
        for i in 0..25_000u32 {
            let mut a = [0; 20];
            a[..4].copy_from_slice(&i.to_be_bytes());
            map.insert(a, vec![(17, i)]);
        }
        let many: Vec<_> = (0..2049).map(|i| (19, i)).collect();
        map.insert([255; 20], many.clone());
        let bytes = build_account_index_v2(17, &counts, &map).unwrap();
        let verify = |b: &[u8]| {
            AccountIndex::verify(b, 17, &counts, map.iter().map(|(a, v)| (a, v.as_slice())))
        };
        verify(&bytes).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pages.xacc");
        std::fs::write(&path, &bytes).unwrap();
        let f = AccountFile::open(&path).unwrap();
        assert_eq!(f.accounts(), map.len());
        for (k, (a, want)) in map.iter().enumerate() {
            if k % 101 == 0 || k >= 24999 {
                assert_eq!(
                    f.range(a, (17, 0), (19, u32::MAX), 4096, false).unwrap(),
                    *want
                );
            }
        }
        assert_eq!(
            f.range(&[255; 20], (19, 512), (19, 1023), 1000, true)
                .unwrap(),
            many[512..1024].iter().rev().copied().collect::<Vec<_>>()
        );
        let dir_at = f.dir_at as usize;
        let skip = f.skips_at as usize;
        assert!(skip - dir_at > 2 * (256 << 10));
        for at in [30, dir_at, dir_at + 20, skip, f.lists_at as usize] {
            let mut broken = bytes.clone();
            broken[at] ^= 1;
            assert!(verify(&broken).is_err(), "changed {at}");
        }
        assert!(verify(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn posting_words_match_checked_gaps_at_all_offsets_and_widths() {
        for offset in 0..8 {
            for k in 0u32..=63 {
                let mut w = BitWriter::default();
                w.bits(u64::MAX, offset);
                let start = w.len;
                let mut expected = [0u64; SKIP_EVERY as usize];
                let mut v = 37u64;
                for (i, value) in expected.iter_mut().enumerate() {
                    // Interleave common small gaps, unary boundaries and
                    // escapes. Keep the total within the ordinal width.
                    let width = k.min(42);
                    let gap = match i % 11 {
                        0..=3 => (i % 4) as u64,
                        4 => 1 << 48,
                        _ => ((i % 19) as u64) << width | ((i * 7) as u64 & ((1 << width) - 1)),
                    };
                    w.rice(gap, k);
                    v += gap;
                    *value = v;
                }
                let end = w.len;
                let bytes = w.bytes.len();
                w.bits(u64::MAX, 64);
                let mut got = [0; SKIP_EVERY as usize];
                for b in [&w.bytes[..bytes], &w.bytes[..]] {
                    let mut r = BitReader { b, at: start };
                    r.postings(k, 37, &mut got).unwrap();
                    assert_eq!(got, expected);
                    assert_eq!(r.at, end);
                }
                let mut short = BitReader {
                    b: &w.bytes[..bytes - 1],
                    at: start,
                };
                assert!(short.postings(k, 37, &mut got).is_err());
            }
        }
        let mut r = BitReader {
            b: &[0x80; 8],
            at: 0,
        };
        assert!(r.postings(0, u64::MAX, &mut [0]).is_err());
    }

    #[test]
    fn rice_matches_a_bit_at_a_time_on_every_alignment_and_width() {
        let mut w = BitWriter::default();
        let mut reference = Vec::new();
        let mut cases = Vec::new();
        for k in 0..=63 {
            for g in [
                0u64,
                1,
                14,
                15,
                16,
                31,
                63,
                0x1234,
                0xffff_ffff_0012_3456,
                u64::MAX,
            ] {
                let q = g >> k;
                let at = w.len;
                w.rice(g, k);
                reference.extend(std::iter::repeat_n(true, q.min(16) as usize));
                let width = if q < 16 {
                    reference.push(false);
                    k
                } else {
                    let width = 64 - g.leading_zeros();
                    reference.extend((0..7).rev().map(|j| width >> j & 1 == 1));
                    width
                };
                reference.extend((0..width).rev().map(|j| g >> j & 1 == 1));
                assert_eq!(w.len as usize, reference.len());
                cases.push((at, w.len, g, k));
            }
        }
        for (i, &bit) in reference.iter().enumerate() {
            assert_eq!(w.bytes[i / 8] & (0x80 >> (i % 8)) != 0, bit);
        }
        for (at, end, g, k) in cases {
            let mut r = BitReader { b: &w.bytes, at };
            assert_eq!(r.rice(k).unwrap(), g);
            assert_eq!(r.at, end);
            let mut short = BitReader {
                b: &w.bytes[..(end as usize - 1) / 8],
                at,
            };
            assert!(short.rice(k).is_err());
        }
        assert!(BitReader { b: &[], at: 0 }.rice(0).is_err());
        assert!(
            BitReader {
                b: &[255; 5],
                at: 0
            }
            .rice(1)
            .is_err()
        );
    }

    #[test]
    fn rice_escape_round_trips_wide_gaps() {
        let mut m: BTreeMap<AccountId, Vec<Posting>> = BTreeMap::new();
        m.insert(
            [7; 20],
            vec![(5, 0), (6, 900), (4_000_000, 1), (4_000_000, 2)],
        );
        m.insert([8; 20], (5..400).map(|l| (l, l % 3)).collect());
        let mut counts = vec![3u32; 4_000_000 - 5];
        counts.push(5);
        counts[1] = 901;
        let b = build_account_index_v2(5, &counts, &m).unwrap();
        let idx = AccountIndex::open(&b).unwrap();
        for (acc, ps) in &m {
            assert_eq!(&idx.postings(acc).unwrap(), ps);
        }
    }
}
