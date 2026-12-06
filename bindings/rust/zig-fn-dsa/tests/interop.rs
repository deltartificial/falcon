//! Interoperability with the `fn-dsa` 0.4.0 crate: same keys and signatures from the same seed
//! and randomness, and each side accepts what the other produces.

mod common;

use common::{array, fixed, shake};
use zig_fn_dsa::{Degree, Falcon1024, Falcon512, HashId, KeyPair, SigningKey, VerifyingKey};
use fn_dsa::{
    sign_key_size, signature_size, vrfy_key_size, DomainContext, HashIdentifier, KeyPairGenerator,
    KeyPairGeneratorStandard, SigningKey as _, SigningKeyStandard, VerifyingKey as _,
    VerifyingKeyStandard,
};

const KEYS_PER_DEGREE: u32 = 8;

fn reference_id(hash_id: HashId) -> HashIdentifier<'static> {
    match hash_id {
        HashId::Raw => fn_dsa::HASH_ID_RAW,
        HashId::Sha256 => fn_dsa::HASH_ID_SHA256,
        HashId::Sha384 => fn_dsa::HASH_ID_SHA384,
        HashId::Sha512 => fn_dsa::HASH_ID_SHA512,
        HashId::Sha512_256 => fn_dsa::HASH_ID_SHA512_256,
        HashId::Sha3_256 => fn_dsa::HASH_ID_SHA3_256,
        HashId::Sha3_384 => fn_dsa::HASH_ID_SHA3_384,
        HashId::Sha3_512 => fn_dsa::HASH_ID_SHA3_512,
        HashId::Shake128 => fn_dsa::HASH_ID_SHAKE128,
        HashId::Shake256 => fn_dsa::HASH_ID_SHAKE256,
        HashId::ExternalMu => fn_dsa::HASH_ID_EXTMU,
    }
}

/// Message length for a hash identifier: the digest size, 64 for external μ, any for raw.
fn message_length(hash_id: HashId, key: u32) -> usize {
    match hash_id {
        HashId::Raw => 1 + key as usize * 37,
        HashId::Sha256 | HashId::Sha512_256 | HashId::Sha3_256 | HashId::Shake128 => 32,
        HashId::Sha384 | HashId::Sha3_384 => 48,
        HashId::Sha512 | HashId::Sha3_512 | HashId::Shake256 | HashId::ExternalMu => 64,
    }
}

struct Reference {
    signing_key: Vec<u8>,
    verifying_key: Vec<u8>,
}

fn reference_keygen(logn: u32, seed: &[u8]) -> Reference {
    let mut signing_key = vec![0u8; sign_key_size(logn)];
    let mut verifying_key = vec![0u8; vrfy_key_size(logn)];
    let mut rng = fixed(seed);
    KeyPairGeneratorStandard::default().keygen(
        logn,
        &mut rng,
        &mut signing_key,
        &mut verifying_key,
    );
    assert!(rng.finished(), "the reference consumes exactly 32 bytes");
    Reference {
        signing_key,
        verifying_key,
    }
}

fn reference_sign(
    logn: u32,
    signing_key: &[u8],
    randomness: &[u8],
    context: &[u8],
    hash_id: HashId,
    message: &[u8],
) -> Vec<u8> {
    let mut key = SigningKeyStandard::decode(signing_key).expect("reference decodes our key");
    let mut signature = vec![0u8; signature_size(logn)];
    let mut rng = fixed(randomness);
    key.sign(
        &mut rng,
        &DomainContext(context),
        &reference_id(hash_id),
        message,
        &mut signature,
    )
    .unwrap();
    assert!(rng.finished(), "the reference consumes exactly 40 bytes");
    signature
}

fn reference_verify(
    verifying_key: &[u8],
    signature: &[u8],
    context: &[u8],
    hash_id: HashId,
    message: &[u8],
) -> bool {
    let key = VerifyingKeyStandard::decode(verifying_key).expect("reference decodes our key");
    key.verify(
        signature,
        &DomainContext(context),
        &reference_id(hash_id),
        message,
    )
}

fn interop<D: Degree>() {
    let logn = D::LOGN;
    for index in 0..KEYS_PER_DEGREE {
        let seed = shake(&[b"interop seed", &[logn as u8], &index.to_le_bytes()], 32);
        let ours = KeyPair::<D>::generate(&array(&seed));
        let reference = reference_keygen(logn, &seed);
        assert_eq!(
            ours.signing_key.as_bytes(),
            reference.signing_key,
            "signing key {logn} {index}"
        );
        assert_eq!(
            ours.verifying_key.as_bytes(),
            reference.verifying_key,
            "verifying key {logn} {index}"
        );

        let reference_key = SigningKeyStandard::decode(ours.signing_key.as_bytes()).unwrap();
        let mut derived = vec![0u8; vrfy_key_size(logn)];
        reference_key.to_verifying_key(&mut derived);
        assert_eq!(derived, ours.verifying_key.as_bytes());

        let mut signing_key = SigningKey::<D>::decode(&reference.signing_key).unwrap();
        let verifying_key = VerifyingKey::<D>::decode(&reference.verifying_key).unwrap();
        for (counter, hash_id) in HashId::ALL.into_iter().enumerate() {
            let stream = shake(
                &[b"interop sign", &[logn as u8, index as u8, counter as u8]],
                40 + 255 + 64 + 37 * KEYS_PER_DEGREE as usize,
            );
            let randomness = &stream[..40];
            let context = &stream[40..40 + (index as usize * 36 + counter) % 256];
            let message = &stream[295..295 + message_length(hash_id, index)];

            let ours_signature = signing_key
                .sign(&array(randomness), context, hash_id, message)
                .unwrap();
            let reference_signature = reference_sign(
                logn,
                &reference.signing_key,
                randomness,
                context,
                hash_id,
                message,
            );
            assert_eq!(
                ours_signature.as_bytes(),
                reference_signature,
                "signature {logn} {index} {hash_id:?}"
            );

            assert!(reference_verify(
                ours.verifying_key.as_bytes(),
                ours_signature.as_bytes(),
                context,
                hash_id,
                message
            ));
            verifying_key
                .verify(&reference_signature, context, hash_id, message)
                .unwrap();

            let mut tampered = message.to_vec();
            tampered[0] ^= 1;
            assert!(!reference_verify(
                ours.verifying_key.as_bytes(),
                ours_signature.as_bytes(),
                context,
                hash_id,
                &tampered
            ));
            assert!(!verifying_key.is_valid(&reference_signature, context, hash_id, &tampered));
        }
    }
}

#[test]
fn interop_512() {
    interop::<Falcon512>();
}

#[test]
fn interop_1024() {
    interop::<Falcon1024>();
}

#[cfg(feature = "rand_core")]
fn interop_with_rng<D: Degree>() {
    let logn = D::LOGN;
    let stream = shake(&[b"interop rng", &[logn as u8]], 32 + 40);
    let mut rng = fixed(&stream);
    let pair = KeyPair::<D>::generate_with_rng(&mut rng);
    let mut signing_key = SigningKey::<D>::decode(pair.signing_key.as_bytes()).unwrap();
    let signature = signing_key
        .sign_with_rng(&mut rng, b"ctx", HashId::Raw, b"message")
        .unwrap();
    assert!(rng.finished());

    let reference = reference_keygen(logn, &stream[..32]);
    assert_eq!(pair.signing_key.as_bytes(), reference.signing_key);
    let reference_signature = reference_sign(
        logn,
        &reference.signing_key,
        &stream[32..],
        b"ctx",
        HashId::Raw,
        b"message",
    );
    assert_eq!(signature.as_bytes(), reference_signature);
}

#[cfg(feature = "rand_core")]
#[test]
fn interop_with_rng_512() {
    interop_with_rng::<Falcon512>();
}

#[cfg(feature = "rand_core")]
#[test]
fn interop_with_rng_1024() {
    interop_with_rng::<Falcon1024>();
}
