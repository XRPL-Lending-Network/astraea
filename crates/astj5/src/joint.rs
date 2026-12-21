//! JC04: joint scalar selection and separated instruction/argument streams.
use super::*;
use std::borrow::Borrow;

pub(crate) enum Scalar<'a> {
    Literal(&'a [u8]),
    Dictionary(usize),
    Repeat,
    ContextDelta(u8, u64),
}
fn zig(d: i64) -> u64 {
    ((d as u64) << 1) ^ ((d >> 63) as u64)
}
fn unzig(z: u64) -> i64 {
    ((z >> 1) as i64) ^ -((z & 1) as i64)
}
/// The last sixteen distinct dictionary IDs, in most recent order.
#[derive(Default)]
struct Recent {
    ids: [usize; 16],
    len: usize,
}
impl Recent {
    fn touch(&mut self, id: usize) -> Option<usize> {
        let pos = self.ids[..self.len].iter().position(|&v| v == id);
        let at = pos.unwrap_or_else(|| self.len.min(self.ids.len() - 1));
        self.ids.copy_within(..at, 1);
        self.ids[0] = id;
        if pos.is_none() && self.len < self.ids.len() {
            self.len += 1;
        }
        pos
    }
    fn reuse(&mut self, pos: usize) -> Res<usize> {
        if pos >= self.len {
            return Err("joint recent index".into());
        }
        self.ids[..=pos].rotate_right(1);
        Ok(self.ids[0])
    }
}

pub(crate) fn encode<T: Borrow<[u8]> + Eq + std::hash::Hash>(
    values: &[Option<T>],
    deltas: &[Delta],
    ids: &HashMap<T, usize>,
    compact_signatures: bool,
) -> Res<Vec<u8>> {
    encode_recent(values, deltas, ids, compact_signatures, false)
}
pub(crate) fn encode_recent<T: Borrow<[u8]> + Eq + std::hash::Hash>(
    values: &[Option<T>],
    deltas: &[Delta],
    ids: &HashMap<T, usize>,
    compact_signatures: bool,
    mtf: bool,
) -> Res<Vec<u8>> {
    if values.len() < deltas.len() {
        return Err("joint delta count".into());
    }
    let (mut tags, mut args) = (
        Vec::with_capacity(values.len()),
        Vec::with_capacity(values.len()),
    );
    let (mut last_id, mut previous) = (0u64, [0u64; 2]);
    let mut recent = Recent::default();
    for (position, value) in values.iter().enumerate() {
        let Some(v) = value else {
            tags.push(1);
            continue;
        };
        let v: &[u8] = v.borrow();
        if [4, 8].contains(&v.len()) {
            let width = v.len();
            let slot = usize::from(width == 8);
            let mut bytes = [0u8; 8];
            bytes[8 - width..].copy_from_slice(v);
            let n = u64::from_be_bytes(bytes);
            let global = zig(n.wrapping_sub(previous[slot]) as i64);
            let len = var_len(global);
            if let Some(z) = context_value(deltas, position).filter(|z| {
                let size = var_len(*z);
                size <= len && size < width
            }) {
                tags.push(if width == 4 { 2 } else { 3 });
                put(&mut args, z);
            } else if len < width {
                tags.push(if width == 4 { 5 } else { 6 });
                put(&mut args, global);
                previous[slot] = n;
            } else {
                tags.push(if width == 4 { 7 } else { 8 });
                args.extend(v);
                previous[slot] = n;
            }
        } else if let Some(&id) = ids.get(v) {
            let found = if mtf { recent.touch(id) } else { None };
            if let Some(pos) = found {
                tags.push(9);
                args.push(pos as u8);
            } else {
                tags.push(4);
                put(&mut args, zig((id as u64).wrapping_sub(last_id) as i64));
            }
            last_id = id as u64;
        } else {
            tags.push(0);
            value_put(&mut args, v, compact_signatures);
        }
    }
    let mut out = vec![];
    blob(&mut out, &tags);
    blob(&mut out, &args);
    Ok(out)
}
#[cfg(test)]
enum Owned {
    Literal(Vec<u8>),
    Dictionary(usize),
    Repeat,
    ContextDelta(u8, u64),
}
#[cfg(test)]
fn decode(data: &[u8], count: usize, dictionary_len: usize) -> Res<Vec<Owned>> {
    let mut out = vec![];
    decode_into(data, count, dictionary_len, |s| {
        out.push(match s {
            Scalar::Literal(v) => Owned::Literal(v.to_vec()),
            Scalar::Dictionary(id) => Owned::Dictionary(id),
            Scalar::Repeat => Owned::Repeat,
            Scalar::ContextDelta(w, z) => Owned::ContextDelta(w, z),
        });
        Ok(())
    })?;
    Ok(out)
}
pub(crate) fn decode_into(
    data: &[u8],
    count: usize,
    dictionary_len: usize,
    emit: impl FnMut(Scalar<'_>) -> Res<()>,
) -> Res<()> {
    decode_first(data, count, count, dictionary_len, emit)
}

/// Read only the selected prefix of a previously verified column.
/// The full decoder consumes every tag and rejects trailing arguments.
pub(crate) fn decode_first(
    data: &[u8],
    count: usize,
    first: usize,
    dictionary_len: usize,
    mut emit: impl FnMut(Scalar<'_>) -> Res<()>,
) -> Res<()> {
    let mut r = Read::new(data);
    let tags = r.blob()?;
    let mut args = Read::new(r.blob()?);
    r.end()?;
    if tags.len() != count {
        return Err("joint tag count".into());
    }
    let (mut last_id, mut previous) = (0u64, [0u64; 2]);
    let mut recent = Recent::default();
    // Only streams containing a recent-reference tag need a move-to-front list.
    let tags = tags.get(..first).ok_or("joint tag count")?;
    let remembers = tags.contains(&9);
    let mut der = [0; DER_MAX];
    for &tag in tags {
        let number;
        emit(match tag {
            0 => Scalar::Literal(value_ref(&mut args, &mut der)?),
            1 => Scalar::Repeat,
            2 | 3 => Scalar::ContextDelta(if tag == 2 { 4 } else { 8 }, args.var()?),
            4 => {
                last_id = last_id.wrapping_add(unzig(args.var()?) as u64);
                let id = usize::try_from(last_id).map_err(er)?;
                if id >= dictionary_len {
                    return Err("joint dictionary id".into());
                }
                if remembers {
                    recent.touch(id);
                }
                Scalar::Dictionary(id)
            }
            9 => {
                let id = recent.reuse(args.byte()? as usize)?;
                last_id = id as u64;
                Scalar::Dictionary(id)
            }
            5..=8 => {
                let width = if tag == 5 || tag == 7 { 4 } else { 8 };
                let slot = usize::from(width == 8);
                if tag <= 6 {
                    previous[slot] = previous[slot].wrapping_add(unzig(args.var()?) as u64);
                    if width == 4 && previous[slot] > u32::MAX as u64 {
                        return Err("joint numeric overflow".into());
                    }
                } else {
                    let mut b = [0; 8];
                    b[8 - width..].copy_from_slice(args.take(width)?);
                    previous[slot] = u64::from_be_bytes(b);
                }
                number = previous[slot].to_be_bytes();
                Scalar::Literal(&number[8 - width..])
            }
            _ => return Err("joint tag".into()),
        })?;
    }
    if first == count {
        args.end()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numeric_stream_crosses_width_boundaries_and_preserves_opaque_values() {
        let vals = vec![
            Some(u32::MAX.to_be_bytes().to_vec()),
            Some(0u32.to_be_bytes().to_vec()),
            Some(u64::MAX.to_be_bytes().to_vec()),
            Some(0u64.to_be_bytes().to_vec()),
            Some(vec![42; 20]),
            Some(vec![9; 7]),
            None,
        ];
        let ids = HashMap::from([(vec![42; 20], 0)]);
        let bytes = encode(&vals, &vec![None; vals.len()], &ids, true).unwrap();
        let out = decode(&bytes, vals.len(), 1).unwrap();
        for (i, x) in out.into_iter().enumerate() {
            match x {
                Owned::Literal(v) => assert_eq!(Some(v), vals[i]),
                Owned::Dictionary(id) => assert_eq!(id, 0),
                Owned::Repeat => assert!(vals[i].is_none()),
                _ => panic!("unexpected delta"),
            }
        }
        assert!(decode(&bytes, vals.len() - 1, 1).is_err());
        assert!(decode(&bytes, vals.len(), 0).is_err());
        for n in 0..bytes.len() {
            assert!(decode(&bytes[..n], vals.len(), 1).is_err());
        }
    }
    #[test]
    fn delta_storage_starts_late_and_omits_empty_suffixes() {
        let mut column = ColumnValues::default();
        for _ in 0..512 {
            column.push(Some(&[0; 8]), None);
        }
        assert_eq!(column.deltas.capacity(), 0);
        column.push(Some(&[1; 8]), std::num::NonZeroU64::new(u64::MAX));
        column.push(None, None);
        assert_eq!(column.deltas.len(), 513);
        assert_eq!(context_value(&column.deltas, 511), None);
        assert_eq!(context_value(&column.deltas, 512), Some(u64::MAX));
        assert_eq!(context_value(&column.deltas, 513), None);
    }
    #[test]
    fn context_delta_does_not_change_column_predictor() {
        let values = vec![
            Some(100u64.to_be_bytes().to_vec()),
            Some(9000u64.to_be_bytes().to_vec()),
            Some(101u64.to_be_bytes().to_vec()),
        ];
        let bytes = encode(
            &values,
            &[None, std::num::NonZeroU64::new(2)],
            &HashMap::new(),
            true,
        )
        .unwrap();
        let out = decode(&bytes, 3, 0).unwrap();
        assert!(matches!(out[1], Owned::ContextDelta(8, 2)));
        assert!(matches!(&out[2],Owned::Literal(v) if v==&101u64.to_be_bytes()));
    }
    #[test]
    fn recent_dictionary_handles_hits_eviction_and_invalid_position() {
        let ids: HashMap<_, _> = (0..20).map(|i| (vec![i as u8; 20], i)).collect();
        let order: Vec<_> = (0..20).chain([19, 18, 19, 0, 0, 19]).collect();
        let values: Vec<_> = order.iter().map(|&i| Some(vec![i as u8; 20])).collect();
        let data = encode_recent(&values, &vec![None; values.len()], &ids, false, true).unwrap();
        for (item, &expected) in decode(&data, values.len(), 20).unwrap().iter().zip(&order) {
            assert!(matches!(item,Owned::Dictionary(id) if *id==expected));
        }
        let mut bad = vec![];
        blob(&mut bad, &[9]);
        blob(&mut bad, &[0]);
        assert!(decode(&bad, 1, 20).is_err());
    }
    #[test]
    fn complete_joint_frame_preserves_contexts_fallbacks_and_wraps() {
        let mut patches = vec![];
        for (i, n) in [0u64, u64::MAX, 0, 1, 1, 7, u64::MAX - 1]
            .into_iter()
            .enumerate()
        {
            let mut value = vec![0x24];
            value.extend((i as u32).to_be_bytes());
            value.push(0x32);
            value.extend(n.to_be_bytes());
            patches.push(([3; 32], value));
        }
        patches.push(([4; 32], vec![0xff, 0x00, 0x99]));
        patches.push(([3; 32], vec![]));
        let rows = vec![Row {
            seq: 1,
            header: vec![8; 118],
            txs: vec![],
            patches,
        }];
        for adaptive in [false, true] {
            let (frame, _) = encode_block(
                &rows,
                Options {
                    joint: true,
                    adaptive,
                    split_shapes: true,
                    context_delta: true,
                    ..Options::default()
                },
            )
            .unwrap();
            assert_eq!(decode_block(&frame).unwrap(), rows);
            let mut bad = frame.clone();
            let n = bad.len() - 1;
            bad[n] ^= 1;
            assert!(decode_block(&bad).is_err());
        }
    }
}
