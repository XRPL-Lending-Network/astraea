//! Reuse the serialized part of a validated ledger or account row. Selection,
//! confirmation, archive reads, metadata checks and filters always run first.
//! The position is just a lookup hint: even on a hit compare the entire
//! header, transaction and metadata, network and API version.
use std::collections::{VecDeque, hash_map::RandomState};
use std::hash::BuildHasher;
use std::sync::{Mutex, OnceLock};

use witness_core::ledger::LedgerHeader;

use crate::rawjson::Array;

const SHARDS: usize = 256;
const BYTES: usize = 48 * 1024;
const MAX_ROWS: usize = 32;

#[derive(Default)]
pub(crate) struct Rows {
    hash: RandomState,
    shards: OnceLock<Box<[Mutex<Bucket>]>>,
}
#[derive(Default)]
struct Bucket {
    recent: VecDeque<Entry>,
    bytes: usize,
    // A scan of new positions records hints only. A hint may collide,
    // but admission never decides which bytes a caller receives.
    seen: [u64; MAX_ROWS],
    next: usize,
    attempt: u8,
}
impl Bucket {
    fn admit(&mut self, hint: u64) -> bool {
        if !self.seen.contains(&hint) {
            self.seen[self.next] = hint;
            self.next = (self.next + 1) % MAX_ROWS;
            return false;
        }
        // In a cyclic scan just larger than the cache, inserting every
        // repeated miss evicts the next useful row. Thin out insertions
        // under pressure. Keep serving exact matches on every visit.
        if self.bytes > BYTES * 7 / 8 || self.recent.len() == MAX_ROWS {
            self.attempt = self.attempt.wrapping_add(1);
            return self.attempt.is_multiple_of(4);
        }
        true
    }
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub(crate) enum View {
    Header,
    BinaryHeader,
    Account,
    Ledger,
    BinaryLedger,
    Transaction,
}
#[derive(Clone, Copy)]
pub(crate) struct Row<'a> {
    pub(crate) view: View,
    pub(crate) header: &'a LedgerHeader,
    pub(crate) index: u32,
    pub(crate) tx: &'a [u8],
    pub(crate) meta: &'a [u8],
    pub(crate) network: u32,
    pub(crate) api: u32,
}

struct Entry {
    view: View,
    header: LedgerHeader,
    index: u32,
    network: u32,
    api: u32,
    tx: usize,
    end: usize,
    split: usize,
    // Transaction, metadata and JSON, with one allocation for all three.
    bytes: Box<[u8]>,
}
impl Entry {
    fn matches(&self, input: &Row<'_>) -> bool {
        self.view == input.view
            && self.index == input.index
            && self.header.sequence == input.header.sequence
            && self.api == input.api
            && self.network == input.network
            && self.header == *input.header
            && &self.bytes[..self.tx] == input.tx
            && &self.bytes[self.tx..self.end] == input.meta
    }
    fn weight(&self) -> usize {
        self.bytes.len() + std::mem::size_of::<Self>()
    }
}
/// A miss becomes eligible for insertion on a second visit. It holds no lock.
pub(crate) struct Admission<'a> {
    row: Row<'a>,
    bucket: &'a Mutex<Bucket>,
}
impl Rows {
    pub(crate) fn write<E>(
        &self,
        input: Row<'_>,
        rows: &mut Array,
        write: impl FnOnce(&mut Array) -> Result<(), E>,
    ) -> Result<(), E> {
        let Array::Text(text) = rows else {
            return write(rows);
        };
        let offset = text.len() + usize::from(text.len() > 1);
        let (hit, admission) = self.lookup(input, |json, _| {
            if let Some(buf) = rows.next_text() {
                buf.extend_from_slice(json);
            }
        });
        if hit.is_some() {
            return Ok(());
        }
        write(rows)?;
        if let Some(admission) = admission
            && let Array::Text(text) = rows
            && let Some(json) = text.get(offset..).filter(|s| !s.is_empty())
        {
            admission.save(json, &[]);
        }
        Ok(())
    }
    /// For a page the first slice is the entire element. A single transaction
    /// keeps tx_json and meta separate. A header stores the JSON and hash.
    pub(crate) fn lookup<'a, T>(
        &'a self,
        input: Row<'a>,
        hit: impl FnOnce(&[u8], &[u8]) -> T,
    ) -> (Option<T>, Option<Admission<'a>>) {
        let key = self.hash.hash_one((
            input.view,
            input.network,
            input.header.sequence,
            input.index,
            input.api,
        ));
        let bucket = &self
            .shards
            .get_or_init(|| (0..SHARDS).map(|_| Mutex::default()).collect())[key as usize % SHARDS];
        let mut b = bucket.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = b.recent.iter().position(|r| r.matches(&input)) {
            b.recent.swap(0, i);
            let row = &b.recent[0];
            let (first, second) = row.bytes[row.end..].split_at(row.split);
            return (Some(hit(first, second)), None);
        }
        if b.admit(key | 1) {
            (None, Some(Admission { row: input, bucket }))
        } else {
            (None, None)
        }
    }
}
impl Admission<'_> {
    pub(crate) fn save(self, first: &[u8], second: &[u8]) {
        let Self { row: input, bucket } = self;
        let end = input.tx.len() + input.meta.len();
        if end + first.len() + second.len() + std::mem::size_of::<Entry>() > BYTES {
            return;
        }
        let entry = Entry {
            view: input.view,
            index: input.index,
            header: *input.header,
            network: input.network,
            api: input.api,
            tx: input.tx.len(),
            end,
            split: first.len(),
            bytes: [input.tx, input.meta, first, second]
                .concat()
                .into_boxed_slice(),
        };
        let mut b = bucket.lock().unwrap_or_else(|e| e.into_inner());
        if b.recent.iter().any(|r| r.matches(&input)) {
            return;
        }
        while b.bytes + entry.weight() > BYTES || b.recent.len() >= MAX_ROWS {
            let Some(last) = b.recent.pop_back() else {
                break;
            };
            b.bytes -= last.weight();
        }
        b.bytes += entry.weight();
        b.recent.push_front(entry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::Cell;
    #[test]
    fn only_identical_verified_rows_reuse_text_after_a_second_visit() {
        let cache = Rows::default();
        let header = LedgerHeader::parse(&[0; 118]).unwrap();
        let row = Row {
            view: View::Account,
            header: &header,
            tx: b"tx",
            meta: b"meta",
            api: 2,
            index: 42,
            network: 0,
        };
        let calls = Cell::new(0);
        let mut rows = Array::Text(vec![b'[']);
        let mut emit = |input| {
            cache
                .write(input, &mut rows, |rows| -> Result<(), ()> {
                    calls.set(calls.get() + 1);
                    rows.push(json!({"n":calls.get()}));
                    Ok(())
                })
                .unwrap();
        };
        for _ in 0..3 {
            emit(row);
        }
        assert_eq!(calls.get(), 2);
        let mut other = header;
        other.close_time += 1;
        for different in [
            Row {
                header: &other,
                ..row
            },
            Row {
                view: View::Ledger,
                ..row
            },
            Row { api: 1, ..row },
            Row { network: 1, ..row },
            Row {
                tx: b"t",
                meta: b"xmeta",
                ..row
            },
            Row {
                meta: b"Meta",
                ..row
            },
            Row { tx: b"Ty", ..row },
            Row { index: 43, ..row },
        ] {
            emit(different);
        }
        assert_eq!(calls.get(), 10);
        emit(row);
        let Array::Text(mut text) = rows else {
            panic!("text")
        };
        text.push(b']');
        let got: Vec<serde_json::Value> = serde_json::from_slice(&text).unwrap();
        assert_eq!(got.len(), 12);
        assert_eq!(got[0], json!({"n":1}));
        assert_eq!(got[1], got[2]);
        assert_eq!(got[1], got[11]);
    }
    #[test]
    fn scans_leave_room_for_reuse_and_new_rows_still_get_admitted() {
        let mut b = Bucket::default();
        for i in 1..=MAX_ROWS as u64 {
            assert!(!b.admit(i));
            assert!(b.admit(i));
        }
        b.bytes = BYTES;
        let mut admitted = 0;
        for _ in 0..512 {
            if b.admit(1) {
                admitted += 1;
            }
        }
        assert_eq!(admitted, 128);
        b.bytes = 0;
        assert!(b.admit(2));
        assert!(!b.admit(1001));
        assert!(b.admit(1001));
    }

    #[test]
    fn transaction_fields_have_separate_boundaries_and_share_the_budget() {
        let cache = Rows::default();
        let header = LedgerHeader::parse(&[0; 118]).unwrap();
        let row = Row {
            view: View::Transaction,
            header: &header,
            index: 1,
            tx: b"some tx",
            meta: b"some meta",
            network: 0,
            api: 2,
        };
        assert!(cache.lookup(row, |_, _| ()).1.is_none());
        let (_, slot) = cache.lookup(row, |_, _| ());
        slot.unwrap()
            .save(b"{nameoftransaction}", b"{nameofmetadata}");
        let (got, slot) = cache.lookup(row, |t, m| (t.to_vec(), m.to_vec()));
        assert_eq!(
            got,
            Some((
                b"{nameoftransaction}".to_vec(),
                b"{nameofmetadata}".to_vec()
            ))
        );
        assert!(slot.is_none());
        for view in [
            View::Header,
            View::BinaryHeader,
            View::Account,
            View::Ledger,
            View::BinaryLedger,
        ] {
            assert!(cache.lookup(Row { view, ..row }, |_, _| ()).0.is_none());
        }
        assert!(
            cache
                .lookup(
                    Row {
                        meta: b"changed",
                        ..row
                    },
                    |_, _| ()
                )
                .0
                .is_none()
        );
    }
    #[test]
    fn oversized_rows_failures_and_value_calls_do_not_populate_text() {
        let cache = Rows::default();
        let header = LedgerHeader::parse(&[0; 118]).unwrap();
        let row = Row {
            view: View::Account,
            header: &header,
            tx: b"abc",
            meta: b"de",
            api: 1,
            index: 4,
            network: 0,
        };
        let mut plain = Array::Values(Vec::new());
        cache
            .write(row, &mut plain, |r| {
                r.push(json!(1));
                Ok::<_, ()>(())
            })
            .unwrap();
        assert!(cache.shards.get().is_none());
        for _ in 0..3 {
            let mut text = Array::Text(vec![b'[']);
            assert!(cache.write(row, &mut text, |_| Err(())).is_err());
            cache
                .write(row, &mut text, |r| {
                    r.next_text()
                        .unwrap()
                        .extend(std::iter::repeat_n(b' ', BYTES));
                    Ok::<_, ()>(())
                })
                .unwrap();
        }
        assert!(
            cache
                .shards
                .get()
                .unwrap()
                .iter()
                .all(|s| s.lock().unwrap().bytes == 0)
        );
    }
}
