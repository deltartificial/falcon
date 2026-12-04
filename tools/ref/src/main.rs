//! Writes the FN-DSA test vectors from the `fn-dsa` reference crate.

use fn_dsa::{
    sign_key_size, signature_size, vrfy_key_size, DomainContext, HashIdentifier, KeyPairGenerator,
    KeyPairGeneratorStandard, KeyPairGeneratorWeak, SigningKey, SigningKeyStandard, SigningKeyWeak,
    HASH_ID_RAW, HASH_ID_SHA3_256, SHA3_256, SHAKE256,
};
use rand_core::{CryptoRng, Error, RngCore};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;

const LOGN_MIN: u32 = 2;
const LOGN_MAX: u32 = 10;
const VECTORS_PER_DEGREE: u32 = 10;
const FULL_VECTORS_PER_DEGREE: u32 = 2;
const BULK_SIGNATURES: u32 = 64;
const SEED_SIZE: usize = 32;
const RANDOMNESS_SIZE: usize = 40;
const RANDOM_MESSAGE_SIZE: usize = 32;

/// Hands out fixed bytes, so that the reference consumes exactly the given seed.
struct FixedBytes<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl CryptoRng for FixedBytes<'_> {}

impl RngCore for FixedBytes<'_> {
    fn next_u32(&mut self) -> u32 {
        unimplemented!()
    }
    fn next_u64(&mut self) -> u64 {
        unimplemented!()
    }
    fn fill_bytes(&mut self, destination: &mut [u8]) {
        let end = self.position + destination.len();
        destination.copy_from_slice(&self.bytes[self.position..end]);
        self.position = end;
    }
    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Error> {
        self.fill_bytes(destination);
        Ok(())
    }
}

fn fixed(bytes: &[u8]) -> FixedBytes<'_> {
    FixedBytes { bytes, position: 0 }
}

fn shake(parts: &[&[u8]], length: usize) -> Vec<u8> {
    let mut shake = SHAKE256::new();
    for part in parts {
        shake.inject(part);
    }
    shake.flip();
    let mut output = vec![0u8; length];
    shake.extract(&mut output);
    output
}

fn sha3(parts: &[&[u8]]) -> [u8; 32] {
    let mut sha3 = SHA3_256::new();
    for part in parts {
        sha3.update(part);
    }
    sha3.digest()
}

struct KeyPair {
    signing_key: Vec<u8>,
    verifying_key: Vec<u8>,
}

fn generate(logn: u32, seed: &[u8]) -> KeyPair {
    assert_eq!(seed.len(), SEED_SIZE);
    let mut signing_key = vec![0u8; sign_key_size(logn)];
    let mut verifying_key = vec![0u8; vrfy_key_size(logn)];
    if logn <= 8 {
        KeyPairGeneratorWeak::default().keygen(
            logn,
            &mut fixed(seed),
            &mut signing_key,
            &mut verifying_key,
        );
    } else {
        KeyPairGeneratorStandard::default().keygen(
            logn,
            &mut fixed(seed),
            &mut signing_key,
            &mut verifying_key,
        );
    }
    KeyPair {
        signing_key,
        verifying_key,
    }
}

fn sign(
    logn: u32,
    signing_key: &[u8],
    randomness: &[u8],
    context: &[u8],
    id: &HashIdentifier,
    message: &[u8],
) -> Vec<u8> {
    assert_eq!(randomness.len(), RANDOMNESS_SIZE);
    let mut signature = vec![0u8; signature_size(logn)];
    let context = DomainContext(context);
    if logn <= 8 {
        let mut key = SigningKeyWeak::decode(signing_key).unwrap();
        key.sign(
            &mut fixed(randomness),
            &context,
            id,
            message,
            &mut signature,
        )
        .unwrap();
    } else {
        let mut key = SigningKeyStandard::decode(signing_key).unwrap();
        key.sign(
            &mut fixed(randomness),
            &context,
            id,
            message,
            &mut signature,
        )
        .unwrap();
    }
    signature
}

/// Signs `message` raw for an even index and SHA3-256 pre-hashed for an odd one.
fn sign_alternating(
    logn: u32,
    index: u32,
    signing_key: &[u8],
    randomness: &[u8],
    context: &[u8],
    message: &[u8],
) -> Vec<u8> {
    if index & 1 == 0 {
        sign(
            logn,
            signing_key,
            randomness,
            context,
            &HASH_ID_RAW,
            message,
        )
    } else {
        sign(
            logn,
            signing_key,
            randomness,
            context,
            &HASH_ID_SHA3_256,
            &sha3(&[message]),
        )
    }
}

#[derive(Default)]
struct Vectors {
    kat: String,
    keygen: String,
    verify: String,
    bulk: String,
    signing_keys: Vec<u8>,
    kat_signatures: Vec<u8>,
    extra_signatures: Vec<u8>,
}

impl Vectors {
    fn add(&mut self, logn: u32, index: u32) {
        let stream = shake(
            &[&[logn as u8], &index.to_le_bytes()],
            SEED_SIZE + RANDOMNESS_SIZE,
        );
        let pair = generate(logn, &stream[..SEED_SIZE]);
        let signature = sign_alternating(
            logn,
            index,
            &pair.signing_key,
            &stream[SEED_SIZE..],
            b"domain",
            b"message",
        );
        let digest = sha3(&[&pair.signing_key, &pair.verifying_key, &signature]);
        writeln!(self.kat, "{} {} {}", logn, index, hex::encode(digest)).unwrap();
        if index < FULL_VECTORS_PER_DEGREE {
            let (signing_key, verifying_key) = (
                hex::encode(&pair.signing_key),
                hex::encode(&pair.verifying_key),
            );
            writeln!(
                self.keygen,
                "{} {} {} {}",
                logn, index, signing_key, verifying_key
            )
            .unwrap();
            writeln!(
                self.verify,
                "{} {} {} {}",
                logn,
                index,
                verifying_key,
                hex::encode(&signature)
            )
            .unwrap();
        }
        self.signing_keys.extend_from_slice(&pair.signing_key);
        self.kat_signatures.extend_from_slice(&signature);
        self.extra_signatures
            .extend_from_slice(&extra_signature(logn, index, &pair.signing_key));
        if index == 0 {
            writeln!(
                self.bulk,
                "{} {}",
                logn,
                hex::encode(bulk_digest(logn, &pair.signing_key))
            )
            .unwrap();
        }
    }

    fn write(&self, directory: &Path) {
        let files: [(&str, &[u8]); 7] = [
            ("kat.txt", self.kat.as_bytes()),
            ("keygen.txt", self.keygen.as_bytes()),
            ("verify.txt", self.verify.as_bytes()),
            ("bulk.txt", self.bulk.as_bytes()),
            ("signing_keys.bin", &self.signing_keys),
            ("kat_signatures.bin", &self.kat_signatures),
            ("extra_signatures.bin", &self.extra_signatures),
        ];
        for (name, bytes) in files {
            std::fs::write(directory.join(name), bytes).unwrap();
        }
    }
}

/// Context of `index * 28` bytes, message of `1 + index * 100 + logn` bytes, pre-hashed when `index % 3 == 1`.
fn extra_signature(logn: u32, index: u32, signing_key: &[u8]) -> Vec<u8> {
    let context_length = index as usize * 28;
    let message_length = 1 + index as usize * 100 + logn as usize;
    let stream = shake(
        &[b"extra", &[logn as u8, index as u8]],
        RANDOMNESS_SIZE + context_length + message_length,
    );
    let randomness = &stream[..RANDOMNESS_SIZE];
    let context = &stream[RANDOMNESS_SIZE..RANDOMNESS_SIZE + context_length];
    let message = &stream[RANDOMNESS_SIZE + context_length..];
    if index % 3 == 1 {
        sign(
            logn,
            signing_key,
            randomness,
            context,
            &HASH_ID_SHA3_256,
            &sha3(&[message]),
        )
    } else {
        sign(
            logn,
            signing_key,
            randomness,
            context,
            &HASH_ID_RAW,
            message,
        )
    }
}

/// SHA3-256 of `BULK_SIGNATURES` concatenated signatures of "bulk message " || counter.
fn bulk_digest(logn: u32, signing_key: &[u8]) -> [u8; 32] {
    let mut all = SHA3_256::new();
    for counter in 0..BULK_SIGNATURES {
        let randomness = shake(
            &[b"bulk", &[logn as u8], &counter.to_le_bytes()],
            RANDOMNESS_SIZE,
        );
        let message = [b"bulk message ".as_slice(), &counter.to_le_bytes()].concat();
        all.update(&sign(
            logn,
            signing_key,
            &randomness,
            b"",
            &HASH_ID_RAW,
            &message,
        ));
    }
    all.digest()
}

/// One line per vector: logn index seed randomness message SHA3-256(signing key || verifying key || signature).
fn write_random(logn: u32, count: u32, label: &str) {
    assert!((LOGN_MIN..=LOGN_MAX).contains(&logn));
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for index in 0..count {
        let stream = shake(
            &[label.as_bytes(), &[logn as u8], &index.to_le_bytes()],
            SEED_SIZE + RANDOMNESS_SIZE + RANDOM_MESSAGE_SIZE,
        );
        let (seed, rest) = stream.split_at(SEED_SIZE);
        let (randomness, message) = rest.split_at(RANDOMNESS_SIZE);
        let pair = generate(logn, seed);
        let signature = sign_alternating(logn, index, &pair.signing_key, randomness, b"", message);
        let digest = sha3(&[&pair.signing_key, &pair.verifying_key, &signature]);
        let fields = [
            hex::encode(seed),
            hex::encode(randomness),
            hex::encode(message),
            hex::encode(digest),
        ];
        writeln!(out, "{} {} {}", logn, index, fields.join(" ")).unwrap();
    }
    out.flush().unwrap();
}

fn hex_field(field: &str) -> Vec<u8> {
    if field == "-" {
        Vec::new()
    } else {
        hex::decode(field).unwrap()
    }
}

/// Per input line `logn seed randomness context identifier message` (hex, "-" when empty), prints
/// `signing_key verifying_key signature`.
fn answer_stdin() {
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let fields: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 6, "expected 6 fields");
        let logn: u32 = fields[0].parse().unwrap();
        assert!((LOGN_MIN..=LOGN_MAX).contains(&logn));
        let (seed, randomness) = (hex_field(fields[1]), hex_field(fields[2]));
        let (context, identifier, message) = (
            hex_field(fields[3]),
            hex_field(fields[4]),
            hex_field(fields[5]),
        );
        let pair = generate(logn, &seed);
        let signature = sign(
            logn,
            &pair.signing_key,
            &randomness,
            &context,
            &HashIdentifier(&identifier),
            &message,
        );
        let fields = [
            hex::encode(&pair.signing_key),
            hex::encode(&pair.verifying_key),
            hex::encode(&signature),
        ];
        writeln!(out, "{}", fields.join(" ")).unwrap();
        out.flush().unwrap();
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.as_slice() {
        [flag] if flag == "--stdin" => answer_stdin(),
        [directory] => {
            let mut vectors = Vectors::default();
            for logn in LOGN_MIN..=LOGN_MAX {
                for index in 0..VECTORS_PER_DEGREE {
                    vectors.add(logn, index);
                }
            }
            vectors.write(Path::new(directory));
        }
        [flag, logn, count, rest @ ..] if flag == "--random" && rest.len() <= 1 => {
            let label = rest.first().map_or("random", String::as_str);
            write_random(logn.parse().unwrap(), count.parse().unwrap(), label);
        }
        _ => {
            eprintln!("usage: ref DIRECTORY | ref --random LOGN COUNT [LABEL] | ref --stdin");
            std::process::exit(2);
        }
    }
}
