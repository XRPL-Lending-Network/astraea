//! Read a short prefix of a checked JC06 part on a cold point lookup.
//! Only a pool that has already evicted blocks requests this path.
//! A complete compiler is still available for every part.
use super::*;

pub(super) struct Nearby {
    ledger: usize,
    index: u32,
    tx: Vec<u8>,
    meta: Vec<u8>,
}

impl Projection {
    pub(super) fn extra_bytes(&self) -> usize {
        std::mem::size_of_val(&*self.near)
            + self
                .near
                .iter()
                .map(|s| s.tx.capacity() + s.meta.capacity())
                .sum::<usize>()
    }
}

// Count complete document trees. Each shape consumes one node and
// schedules one more for each child. Template frequencies give the
// exact number of values needed from each column.
pub(super) fn prefix_counts(
    sh: &Shared,
    data: &[u8],
    mut roots: usize,
) -> Res<(usize, Vec<usize>)> {
    let mut uses = vec![(0usize, 0usize); sh.templates.len()];
    let mut s = Read::new(data);
    let mut count = 0;
    while roots != 0 {
        let id = s.count()?;
        let (n, children) = uses.get_mut(id).ok_or("template id")?;
        if *n == 0 {
            *children = sh.templates[id]
                .iter()
                .filter(|op| matches!(op, Op::Child))
                .count();
        }
        *n += 1;
        count += 1;
        roots = (roots - 1).checked_add(*children).ok_or("shape count")?;
    }
    let mut columns = vec![0usize; sh.dense.len()];
    for ((n, _), t) in uses.into_iter().zip(&sh.templates) {
        if n != 0 {
            for op in t {
                if let Op::Column(k, _) = *op {
                    columns[k] = columns[k].checked_add(n).ok_or("column count")?;
                }
            }
        }
    }
    Ok((count, columns))
}

impl Prepared {
    /// Only earlier and current transactions in the compiled prefix
    /// are available. Other dependencies require the complete reader.
    fn prefix_document(&mut self, doc: usize, first: usize, end: usize) -> Res<Vec<u8>> {
        let mut bytes = Vec::new();
        self.emit_document(doc, &mut bytes, |this, index| {
            if !(first..end).contains(&index) {
                return Err("transaction outside prefix".into());
            }
            let i = this
                .ledgers
                .partition_point(|l| l.first_tx <= index)
                .checked_sub(1)
                .ok_or("TX document")?;
            let l = &this.ledgers[i];
            let pos = index - l.first_tx;
            if pos >= l.txs {
                return Err("TX document".into());
            }
            // A transaction document cannot itself depend on a TX hash.
            let tx = this.document(l.header_doc + 1 + 2 * pos)?;
            Ok(shamap::tx_id(&tx))
        })?;
        Ok(bytes)
    }

    fn sample_prefix(
        &mut self,
        raw: &[u8],
        i: usize,
        at: usize,
    ) -> Res<(Vec<[u8; HEADER_LEN]>, Vec<Nearby>)> {
        let l = &self.ledgers[i];
        let p = l.part;
        let take = l.txs.min(at + 2);
        let first = self.ledgers[self.shared.parts[p].start].first_tx;
        let end = l.first_tx + take;
        self.compile_part(p, raw, Some((i, take)))?;
        let base = self.ledgers[i].header_doc;
        let headers = if self.shared.parts[p].len() == 1 {
            let h: [u8; HEADER_LEN] = self
                .prefix_document(base, first, end)?
                .try_into()
                .map_err(|_| "header size")?;
            if h[..4] != self.ledgers[i].seq.to_be_bytes() {
                return Err("header sequence".into());
            }
            vec![h]
        } else {
            self.header_column(p, raw)?
        };
        let mut near = Vec::with_capacity(3);
        for k in at.saturating_sub(1)..take {
            let meta = self.prefix_document(base + 2 + 2 * k, first, end)?;
            if tx_index(&meta) != Some(k as u32) {
                return Err("point position".into());
            }
            let tx = self.document(base + 1 + 2 * k)?;
            if k == at || tx.len() + meta.len() <= PAIR_BYTES {
                near.push(Nearby {
                    ledger: i,
                    index: k as u32,
                    tx,
                    meta,
                });
            }
        }
        Ok((headers, near))
    }

    pub(crate) fn sample_at(&mut self, i: usize, index: u32) -> Res<Option<(Vec<u8>, Vec<u8>)>> {
        let at = index as usize;
        let l = self.ledgers.get(i).ok_or("ledger index")?;
        let p = l.part;
        if let Some(v) = self.shared.projected.get(&p) {
            if let Some(s) = v.near.iter().find(|s| s.ledger == i && s.index == index) {
                return Ok(Some((s.tx.clone(), s.meta.clone())));
            }
            return self.tx_with_index(i, index);
        }
        // A short ledger or a late index saves little work. Bound the
        // frequency table as well, even when most templates are unused.
        if !self.cold_sealed_part(i)
            || l.txs < 32
            || at >= l.txs - l.txs / 8
            || self.shared.templates.len() > 8192
        {
            return self.tx_with_index(i, index);
        }

        let raw = self.part_bytes(p)?;
        // The prefix is temporary. Preserve all programs, key offsets
        // and document boundaries of parts compiled before this one.
        let (pool, keys) = (self.pool.len(), self.keys.len());
        let atoms = std::mem::take(&mut self.atoms);
        let docs = std::mem::take(&mut self.docs);
        let result = self.sample_prefix(&raw, i, at);
        self.keys.truncate(keys);
        self.keys.shrink_to_fit();
        self.pool.truncate(pool);
        self.pool.shrink_to_fit();
        self.docs = docs;
        self.atoms = atoms;

        if let Ok((headers, mut near)) = result
            && let Some(k) = near.iter().position(|s| s.ledger == i && s.index == index)
        {
            let (tx, meta) = if near[k].tx.len() + near[k].meta.len() <= PAIR_BYTES {
                (near[k].tx.clone(), near[k].meta.clone())
            } else {
                let entry = near.swap_remove(k);
                (entry.tx, entry.meta)
            };
            self.shared.projected.insert(
                p,
                Projection {
                    headers,
                    raw,
                    near: near.into_boxed_slice(),
                },
            );
            self.shared.release_frames();
            return Ok(Some((tx, meta)));
        }
        // Unsupported shape, transaction order or dependency. Compile
        // the same verified bytes with the complete set of checks.
        self.compile(p, &raw)?;
        self.tx_with_index(i, index)
    }
}
