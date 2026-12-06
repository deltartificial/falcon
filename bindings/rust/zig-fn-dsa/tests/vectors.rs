//! Byte equality with the reference vectors of `vectors/` (see vectors/README.md), Falcon-512 and
//! Falcon-1024.

mod common;

use common::{array, sha3, shake, vector_path};
use zig_fn_dsa::{Degree, Falcon1024, Falcon512, HashId, KeyPair, SigningKey, VerifyingKey};
use fn_dsa::{sign_key_size, signature_size};

const LOGN_MIN: u32 = 2;
const VECTORS_PER_DEGREE: u32 = 10;
const BULK_SIGNATURES: u32 = 64;

fn read(name: &str) -> Vec<u8> {
    std::fs::read(vector_path(name)).unwrap()
}

fn lines(name: &str, logn: u32) -> Vec<Vec<String>> {
    String::from_utf8(read(name))
        .unwrap()
        .lines()
        .map(|line| line.split(' ').map(str::to_string).collect::<Vec<_>>())
        .filter(|fields| fields[0] == logn.to_string())
        .collect()
}

/// Offset of known answer `(logn, index)` in a file of concatenated items of `size(logn)` bytes.
fn offset(logn: u32, index: u32, size: fn(u32) -> usize) -> usize {
    let before: usize = (LOGN_MIN..logn)
        .map(|l| size(l) * VECTORS_PER_DEGREE as usize)
        .sum();
    before + size(logn) * index as usize
}

fn known_answer_seed(logn: u32, index: u32) -> Vec<u8> {
    shake(&[&[logn as u8], &index.to_le_bytes()], 32 + 40)
}

/// "message" with context "domain", raw for an even index and SHA3-256 pre-hashed for an odd one.
fn known_answer_message(index: u32) -> (HashId, Vec<u8>) {
    if index % 2 == 0 {
        (HashId::Raw, b"message".to_vec())
    } else {
        (HashId::Sha3_256, sha3(&[b"message"]).to_vec())
    }
}

fn keygen<D: Degree>() {
    let rows = lines("keygen.txt", D::LOGN);
    assert_eq!(rows.len(), 2);
    for row in rows {
        let index: u32 = row[1].parse().unwrap();
        let pair = KeyPair::<D>::generate(&array(&known_answer_seed(D::LOGN, index)[..32]));
        assert_eq!(hex::encode(pair.signing_key.as_bytes()), row[2]);
        assert_eq!(hex::encode(pair.verifying_key.as_bytes()), row[3]);
    }
}

fn verify<D: Degree>() {
    let rows = lines("verify.txt", D::LOGN);
    assert_eq!(rows.len(), 2);
    for row in rows {
        let index: u32 = row[1].parse().unwrap();
        let key = VerifyingKey::<D>::decode(&hex::decode(&row[2]).unwrap()).unwrap();
        let signature = hex::decode(&row[3]).unwrap();
        let (hash_id, message) = known_answer_message(index);
        key.verify(&signature, b"domain", hash_id, &message)
            .unwrap();
        assert!(!key.is_valid(&signature, b"domain", hash_id, b"other"));
    }
}

fn known_answers<D: Degree>() {
    let rows = lines("kat.txt", D::LOGN);
    assert_eq!(rows.len(), VECTORS_PER_DEGREE as usize);
    let signing_keys = read("signing_keys.bin");
    let signatures = read("kat_signatures.bin");
    let extra_signatures = read("extra_signatures.bin");
    for row in rows {
        let index: u32 = row[1].parse().unwrap();
        let stream = known_answer_seed(D::LOGN, index);
        let pair = KeyPair::<D>::generate(&array(&stream[..32]));
        let start = offset(D::LOGN, index, sign_key_size);
        assert_eq!(
            pair.signing_key.as_bytes(),
            &signing_keys[start..start + sign_key_size(D::LOGN)]
        );

        let mut key = SigningKey::<D>::decode(pair.signing_key.as_bytes()).unwrap();
        let (hash_id, message) = known_answer_message(index);
        let signature = key
            .sign(&array(&stream[32..]), b"domain", hash_id, &message)
            .unwrap();
        let start = offset(D::LOGN, index, signature_size);
        let end = start + signature_size(D::LOGN);
        assert_eq!(signature.as_bytes(), &signatures[start..end]);
        let digest = sha3(&[
            pair.signing_key.as_bytes(),
            pair.verifying_key.as_bytes(),
            signature.as_bytes(),
        ]);
        assert_eq!(hex::encode(digest), row[2], "kat {} {}", D::LOGN, index);

        let extra = extra_signature(&mut key, index);
        assert_eq!(
            extra.as_bytes(),
            &extra_signatures[start..end],
            "extra {} {}",
            D::LOGN,
            index
        );
    }
}

/// Context of `index * 28` bytes, message of `1 + index * 100 + logn` bytes, pre-hashed when
/// `index % 3 == 1`.
fn extra_signature<D: Degree>(key: &mut SigningKey<D>, index: u32) -> zig_fn_dsa::Signature<D> {
    let context_length = index as usize * 28;
    let message_length = 1 + index as usize * 100 + D::LOGN as usize;
    let stream = shake(
        &[b"extra", &[D::LOGN as u8, index as u8]],
        40 + context_length + message_length,
    );
    let (randomness, rest) = stream.split_at(40);
    let (context, message) = rest.split_at(context_length);
    if index % 3 == 1 {
        key.sign(
            &array(randomness),
            context,
            HashId::Sha3_256,
            &sha3(&[message]),
        )
        .unwrap()
    } else {
        key.sign(&array(randomness), context, HashId::Raw, message)
            .unwrap()
    }
}

fn bulk<D: Degree>() {
    let rows = lines("bulk.txt", D::LOGN);
    assert_eq!(rows.len(), 1);
    let pair = KeyPair::<D>::generate(&array(&known_answer_seed(D::LOGN, 0)[..32]));
    let mut key = SigningKey::<D>::decode(pair.signing_key.as_bytes()).unwrap();
    let mut all = fn_dsa::SHA3_256::new();
    for counter in 0..BULK_SIGNATURES {
        let randomness = shake(&[b"bulk", &[D::LOGN as u8], &counter.to_le_bytes()], 40);
        let message = [b"bulk message ".as_slice(), &counter.to_le_bytes()].concat();
        let signature = key
            .sign(&array(&randomness), b"", HashId::Raw, &message)
            .unwrap();
        all.update(signature.as_bytes());
    }
    assert_eq!(hex::encode(all.digest()), rows[0][1]);
}

#[test]
fn keygen_512() {
    keygen::<Falcon512>();
}

#[test]
fn keygen_1024() {
    keygen::<Falcon1024>();
}

#[test]
fn verify_512() {
    verify::<Falcon512>();
}

#[test]
fn verify_1024() {
    verify::<Falcon1024>();
}

#[test]
fn known_answers_512() {
    known_answers::<Falcon512>();
}

#[test]
fn known_answers_1024() {
    known_answers::<Falcon1024>();
}

#[test]
fn bulk_512() {
    bulk::<Falcon512>();
}

#[test]
fn bulk_1024() {
    bulk::<Falcon1024>();
}
