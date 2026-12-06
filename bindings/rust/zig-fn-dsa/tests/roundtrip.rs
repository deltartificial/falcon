//! Round trips and rejections, both degrees.

mod common;

use common::{array, shake};
use zig_fn_dsa::{
    Degree, Error, Falcon1024, Falcon512, HashId, KeyPair, Signature, SigningKey, SigningKeyBytes,
    SigningKeyStorage, VerifyingKey, VerifyingKeyBytes, RANDOMNESS_SIZE, SEED_SIZE,
};

fn seed(label: &str, logn: u32) -> [u8; SEED_SIZE] {
    array(&shake(&[label.as_bytes(), &[logn as u8]], SEED_SIZE))
}

fn randomness(counter: u32) -> [u8; RANDOMNESS_SIZE] {
    array(&shake(
        &[b"randomness", &counter.to_le_bytes()],
        RANDOMNESS_SIZE,
    ))
}

fn round_trip<D: Degree>() {
    let pair = KeyPair::<D>::generate(&seed("round trip", D::LOGN));
    assert_eq!(
        pair.signing_key.as_bytes().len(),
        SigningKeyBytes::<D>::LENGTH
    );
    assert_eq!(
        pair.verifying_key.as_bytes().len(),
        VerifyingKeyBytes::<D>::LENGTH
    );
    let mut signing_key = SigningKey::<D>::decode(pair.signing_key.as_bytes()).unwrap();
    assert_eq!(signing_key.verifying_key(), pair.verifying_key);
    let verifying_key = VerifyingKey::<D>::decode(pair.verifying_key.as_bytes()).unwrap();
    assert_eq!(verifying_key.to_bytes(), pair.verifying_key);

    let mu = [5u8; zig_fn_dsa::EXTERNAL_MU_SIZE];
    let digest = [6u8; 32];
    let cases: [(&[u8], HashId, &[u8]); 5] = [
        (b"", HashId::Raw, b""),
        (b"", HashId::Raw, b"message"),
        (&[1u8; zig_fn_dsa::CONTEXT_SIZE_MAX], HashId::Raw, &[2u8; 3000]),
        (b"context", HashId::Sha3_256, &digest),
        (b"context", HashId::ExternalMu, &mu),
    ];
    for (counter, (context, hash_id, message)) in cases.into_iter().enumerate() {
        let signature = signing_key
            .sign(&randomness(counter as u32), context, hash_id, message)
            .unwrap();
        assert_eq!(signature.as_bytes().len(), Signature::<D>::LENGTH);
        verifying_key
            .verify(signature.as_bytes(), context, hash_id, message)
            .unwrap();
        assert!(verifying_key.is_valid(signature.as_bytes(), context, hash_id, message));
        let again = signing_key
            .sign(&randomness(counter as u32), context, hash_id, message)
            .unwrap();
        assert_eq!(again, signature, "same randomness, same signature");
    }
}

#[test]
fn round_trip_512() {
    round_trip::<Falcon512>();
}

#[test]
fn round_trip_1024() {
    round_trip::<Falcon1024>();
}

fn rejections<D: Degree>() {
    let pair = KeyPair::<D>::generate(&seed("rejections", D::LOGN));
    let other = KeyPair::<D>::generate(&seed("other", D::LOGN));
    let mut signing_key = SigningKey::<D>::decode(pair.signing_key.as_bytes()).unwrap();
    let verifying_key = VerifyingKey::<D>::decode(pair.verifying_key.as_bytes()).unwrap();
    let other_key = VerifyingKey::<D>::decode(other.verifying_key.as_bytes()).unwrap();
    let signature = signing_key
        .sign(&randomness(0), b"ctx", HashId::Raw, b"message")
        .unwrap();
    let bytes = signature.as_bytes();
    let invalid = Err(Error::InvalidSignature);

    assert_eq!(
        verifying_key.verify(bytes, b"ctx", HashId::Raw, b"messagE"),
        invalid
    );
    assert_eq!(
        verifying_key.verify(bytes, b"ctX", HashId::Raw, b"message"),
        invalid
    );
    assert_eq!(
        verifying_key.verify(bytes, b"", HashId::Raw, b"message"),
        invalid
    );
    assert_eq!(
        verifying_key.verify(bytes, b"ctx", HashId::Sha256, b"message"),
        invalid
    );
    assert_eq!(
        other_key.verify(bytes, b"ctx", HashId::Raw, b"message"),
        invalid
    );
    assert!(!other_key.is_valid(bytes, b"ctx", HashId::Raw, b"message"));
    assert_eq!(
        verifying_key.verify(&bytes[..bytes.len() - 1], b"ctx", HashId::Raw, b"message"),
        invalid
    );
    assert_eq!(
        verifying_key.verify(&[], b"ctx", HashId::Raw, b"message"),
        invalid
    );
    for position in [0, 1, 40, 41, bytes.len() / 2, bytes.len() - 1] {
        let mut corrupted = bytes.to_vec();
        corrupted[position] ^= 0x10;
        assert_eq!(
            verifying_key.verify(&corrupted, b"ctx", HashId::Raw, b"message"),
            invalid,
            "byte {position}"
        );
    }

    let long = [0u8; zig_fn_dsa::CONTEXT_SIZE_MAX + 1];
    assert_eq!(
        signing_key.sign(&randomness(1), &long, HashId::Raw, b"m"),
        Err(Error::ContextTooLong)
    );
    assert_eq!(
        verifying_key.verify(bytes, &long, HashId::Raw, b"m"),
        Err(Error::ContextTooLong)
    );
    let short_mu = [0u8; zig_fn_dsa::EXTERNAL_MU_SIZE - 1];
    assert_eq!(
        signing_key.sign(&randomness(1), b"", HashId::ExternalMu, &short_mu),
        Err(Error::InvalidMessage)
    );
    assert_eq!(
        verifying_key.verify(bytes, b"", HashId::ExternalMu, &short_mu),
        Err(Error::InvalidMessage)
    );

    let signing = pair.signing_key.as_bytes();
    let verifying = pair.verifying_key.as_bytes();
    assert_eq!(
        SigningKey::<D>::decode(&signing[1..]).err(),
        Some(Error::InvalidSigningKey)
    );
    assert_eq!(
        SigningKey::<D>::decode(&[]).err(),
        Some(Error::InvalidSigningKey)
    );
    assert_eq!(
        VerifyingKey::<D>::decode(&verifying[1..]).err(),
        Some(Error::InvalidVerifyingKey)
    );
    assert_eq!(
        SigningKeyBytes::<D>::from_slice(&signing[1..]).err(),
        Some(Error::InvalidSigningKey)
    );
    assert_eq!(
        VerifyingKeyBytes::<D>::from_slice(&[]).err(),
        Some(Error::InvalidVerifyingKey)
    );
    assert_eq!(
        Signature::<D>::from_slice(&bytes[1..]).err(),
        Some(Error::InvalidSignature)
    );
    let mut bad_header = signing.to_vec();
    bad_header[0] ^= 0x01;
    assert_eq!(
        SigningKey::<D>::decode(&bad_header).err(),
        Some(Error::InvalidSigningKey)
    );
    let mut bad_header = verifying.to_vec();
    bad_header[0] ^= 0x01;
    assert_eq!(
        VerifyingKey::<D>::decode(&bad_header).err(),
        Some(Error::InvalidVerifyingKey)
    );
    let mut bad_coefficient = verifying.to_vec();
    bad_coefficient[1..3].fill(0xFF);
    assert_eq!(
        VerifyingKey::<D>::decode(&bad_coefficient).err(),
        Some(Error::InvalidVerifyingKey)
    );
}

#[test]
fn rejections_512() {
    rejections::<Falcon512>();
}

#[test]
fn rejections_1024() {
    rejections::<Falcon1024>();
}

#[test]
fn degrees_do_not_mix() {
    let small = KeyPair::<Falcon512>::generate(&seed("mix", 9));
    let large = KeyPair::<Falcon1024>::generate(&seed("mix", 10));
    assert_eq!(
        SigningKey::<Falcon1024>::decode(small.signing_key.as_bytes()).err(),
        Some(Error::InvalidSigningKey)
    );
    assert_eq!(
        SigningKey::<Falcon512>::decode(large.signing_key.as_bytes()).err(),
        Some(Error::InvalidSigningKey)
    );
    assert_eq!(
        VerifyingKey::<Falcon1024>::decode(small.verifying_key.as_bytes()).err(),
        Some(Error::InvalidVerifyingKey)
    );
    assert_eq!(
        VerifyingKey::<Falcon512>::decode(large.verifying_key.as_bytes()).err(),
        Some(Error::InvalidVerifyingKey)
    );
}

#[test]
fn caller_storage() {
    let mut storage = SigningKeyStorage::boxed();
    for logn_seed in ["first", "second"] {
        let pair = KeyPair::<Falcon512>::generate(&seed(logn_seed, 9));
        let mut signing_key =
            SigningKey::<Falcon512, _>::decode_into(&mut *storage, pair.signing_key.as_bytes())
                .unwrap();
        let signature = signing_key
            .sign(&randomness(7), b"", HashId::Raw, b"m")
            .unwrap();
        let verifying_key =
            VerifyingKey::<Falcon512>::decode(pair.verifying_key.as_bytes()).unwrap();
        assert!(verifying_key.is_valid(signature.as_bytes(), b"", HashId::Raw, b"m"));
    }
    let pair = KeyPair::<Falcon1024>::generate(&seed("third", 10));
    let signing_key =
        SigningKey::<Falcon1024, _>::decode_into(storage, pair.signing_key.as_bytes()).unwrap();
    let storage = signing_key.into_storage();
    let raw: &[u8; zig_fn_dsa_sys::FALCON_DECODED_SIGNING_KEY_SIZE] =
        unsafe { &*(&*storage as *const SigningKeyStorage).cast() };
    assert!(raw.iter().all(|&byte| byte == 0), "storage wiped");
}

#[test]
fn deterministic_key_generation() {
    let first = KeyPair::<Falcon512>::generate(&seed("same", 9));
    let second = KeyPair::<Falcon512>::generate(&seed("same", 9));
    assert_eq!(first.signing_key.as_bytes(), second.signing_key.as_bytes());
    assert_eq!(first.verifying_key, second.verifying_key);
    let third = KeyPair::<Falcon512>::generate(&seed("different", 9));
    assert_ne!(first.verifying_key, third.verifying_key);
}

#[test]
fn every_status_maps_to_an_error() {
    for status in -11..=-1 {
        let error = Error::from_status(status);
        assert!(!matches!(error, Error::Unknown(_)), "status {status}");
        assert_eq!(error.status(), status);
    }
    assert_eq!(Error::from_status(-12), Error::Unknown(-12));
    assert_eq!(
        Error::from_status(zig_fn_dsa_sys::FALCON_ERROR_FAULT_DETECTED),
        Error::FaultDetected
    );
}

#[test]
fn hash_ids() {
    for hash_id in HashId::ALL {
        assert_eq!(HashId::from_id(hash_id.id()), Some(hash_id));
    }
    assert_eq!(HashId::from_id(0x04), None);
    assert_eq!(HashId::Sha3_256.id(), zig_fn_dsa_sys::FALCON_HASH_SHA3_256);
}
