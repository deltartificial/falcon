//! Batch verification equals one-by-one verification, for any worker count.

mod common;

use common::{array, shake};
use zig_fn_dsa::{
    verify_batch, BatchItem, Degree, Error, Falcon1024, Falcon512, HashId, KeyPair, Signature,
    SigningKey, VerifyingKey, RANDOMNESS_SIZE, SEED_SIZE,
};

const SIGNATURES_PER_KEY: usize = 4;

struct Signed<D: Degree> {
    key: VerifyingKey<D>,
    other: VerifyingKey<D>,
    signatures: Vec<(Signature<D>, Vec<u8>, Vec<u8>)>,
}

fn signed<D: Degree>() -> Signed<D> {
    let seed: [u8; SEED_SIZE] = array(&shake(&[b"batch", &[D::LOGN as u8]], SEED_SIZE));
    let other_seed: [u8; SEED_SIZE] = array(&shake(&[b"other", &[D::LOGN as u8]], SEED_SIZE));
    let pair = KeyPair::<D>::generate(&seed);
    let other = KeyPair::<D>::generate(&other_seed);
    let mut signing_key = SigningKey::<D>::decode(pair.signing_key.as_bytes()).unwrap();
    let signatures = (0..SIGNATURES_PER_KEY)
        .map(|index| {
            let randomness: [u8; RANDOMNESS_SIZE] =
                array(&shake(&[b"randomness", &[index as u8]], RANDOMNESS_SIZE));
            let context = vec![b'c'; index];
            let message = vec![index as u8; 10 + index];
            let signature = signing_key
                .sign(&randomness, &context, HashId::Raw, &message)
                .unwrap();
            (signature, context, message)
        })
        .collect();
    Signed {
        key: VerifyingKey::decode(pair.verifying_key.as_bytes()).unwrap(),
        other: VerifyingKey::decode(other.verifying_key.as_bytes()).unwrap(),
        signatures,
    }
}

/// Items of every kind, each with the result of verifying it alone.
fn items<'a, D: Degree>(
    signed: &'a Signed<D>,
    altered: &'a [Vec<u8>],
    long_context: &'a [u8],
) -> Vec<(BatchItem<'a>, bool)> {
    let mut items = Vec::new();
    for ((signature, context, message), altered) in signed.signatures.iter().zip(altered) {
        let bytes = signature.as_bytes();
        let key = &signed.key;
        let encoded = key.as_bytes();
        let alone = |key: &VerifyingKey<D>, signature: &[u8], context: &[u8], message: &[u8]| {
            key.is_valid(signature, context, HashId::Raw, message)
        };
        items.extend([
            (
                BatchItem::new(encoded, bytes, context, HashId::Raw, message),
                alone(key, bytes, context, message),
            ),
            (
                BatchItem::with_key(key, bytes, context, HashId::Raw, message),
                alone(key, bytes, context, message),
            ),
            (
                BatchItem::with_key(key, altered, context, HashId::Raw, message),
                alone(key, altered, context, message),
            ),
            (
                BatchItem::with_key(&signed.other, bytes, context, HashId::Raw, message),
                alone(&signed.other, bytes, context, message),
            ),
            (
                BatchItem::new(encoded, bytes, b"wrong", HashId::Raw, message),
                alone(key, bytes, b"wrong", message),
            ),
            (
                BatchItem::new(encoded, bytes, long_context, HashId::Raw, message),
                alone(key, bytes, long_context, message),
            ),
            (
                BatchItem::new(&encoded[1..], bytes, context, HashId::Raw, message),
                VerifyingKey::<D>::decode(&encoded[1..])
                    .map_or(false, |key| alone(&key, bytes, context, message)),
            ),
            (
                BatchItem::new(encoded, &bytes[1..], context, HashId::Raw, message),
                alone(key, &bytes[1..], context, message),
            ),
            (
                BatchItem::new(encoded, bytes, context, HashId::ExternalMu, message),
                key.is_valid(bytes, context, HashId::ExternalMu, message),
            ),
        ]);
    }
    items
}

fn altered<D: Degree>(signed: &Signed<D>) -> Vec<Vec<u8>> {
    signed
        .signatures
        .iter()
        .map(|(signature, _, _)| {
            let mut bytes = signature.as_bytes().to_vec();
            let middle = bytes.len() / 2;
            bytes[middle] ^= 0x10;
            bytes
        })
        .collect()
}

#[test]
fn batch_results_equal_one_by_one_verification() {
    let signed_512 = signed::<Falcon512>();
    let signed_1024 = signed::<Falcon1024>();
    let altered_512 = altered(&signed_512);
    let altered_1024 = altered(&signed_1024);
    let long_context = [b'l'; zig_fn_dsa::CONTEXT_SIZE_MAX + 1];
    let mut cases = items(&signed_512, &altered_512, &long_context);
    cases.extend(items(&signed_1024, &altered_1024, &long_context));
    let cases: Vec<_> = cases.iter().cycle().take(500).copied().collect();
    let (items, expected): (Vec<BatchItem>, Vec<bool>) = cases.into_iter().unzip();
    assert!(expected.contains(&true) && expected.contains(&false));
    for workers in [0, 1, 2, 3, 7, 12, 64] {
        for count in [0, 1, 9, 100, items.len()] {
            let mut results = vec![!expected[0]; count];
            verify_batch(&items[..count], &mut results, workers).unwrap();
            assert_eq!(
                results,
                expected[..count],
                "{workers} workers, {count} items"
            );
        }
    }
    let mut short = vec![false; items.len() - 1];
    assert_eq!(
        verify_batch(&items, &mut short, 0),
        Err(Error::BufferLength)
    );
    verify_batch(&[], &mut [], 0).unwrap();
}
