//! A complete mainnet ledger shared by the history and RPC tests.

use witness_core::ledger::HEADER_LEN;

const SAMPLE: &[u8] =
    include_bytes!("../../../witness-core/tests/fixtures/ledger-107855813.xwtl.zst");

/// Transactions with their metadata.
type Txs = Vec<(Vec<u8>, Vec<u8>)>;

fn take<'a>(b: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (head, rest) = b.split_at(n);
    *b = rest;
    head
}

fn u32le(b: &mut &[u8]) -> usize {
    u32::from_le_bytes(take(b, 4).try_into().unwrap()) as usize
}

/// Header and transactions of the sample (format in `witness-core`'s
/// `tx_inclusion` test): magic, header, ledger hash and transaction root from
/// Clio, the count, then for each transaction its Clio hash, tx and metadata.
pub fn sample() -> (Vec<u8>, Txs) {
    let raw = zstd::decode_all(SAMPLE).unwrap();
    let mut b = &raw[..];
    assert_eq!(take(&mut b, 6), b"XWTL\x00\x01");
    let header = take(&mut b, HEADER_LEN).to_vec();
    take(&mut b, 64);
    let n = u32le(&mut b);
    let txs = (0..n)
        .map(|_| {
            let clio_id = take(&mut b, 32);
            let len = u32le(&mut b);
            let tx = take(&mut b, len).to_vec();
            assert_eq!(clio_id, witness_core::shamap::tx_id(&tx));
            let len = u32le(&mut b);
            (tx, take(&mut b, len).to_vec())
        })
        .collect();
    assert!(b.is_empty());
    (header, txs)
}
