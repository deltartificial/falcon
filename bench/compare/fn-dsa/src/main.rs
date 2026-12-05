//! Driver of docs/COMPARE.md for the `fn-dsa` crate, the reference this library's output is
//! identical to. Keys are decoded once (`SigningKeyStandard::decode`,
//! `VerifyingKeyStandard::decode`), as an application keeps them. Seeds and randomness are the
//! bytes of docs/BENCH.md, handed to the crate through a fixed-bytes RNG, so its `check` equals ours.

use fn_dsa::{
    signature_size, sign_key_size, vrfy_key_size, DomainContext, KeyPairGenerator, KeyPairGeneratorStandard,
    SigningKey, SigningKeyStandard, VerifyingKey, VerifyingKeyStandard, HASH_ID_RAW,
};
use rand_core::{CryptoRng, Error, RngCore};
use std::hint::black_box;
use std::process::exit;
use std::time::Instant;

const KEYGEN_BATCH: usize = 1;
const SIGN_BATCH: usize = 16;
const VERIFY_BATCH: usize = 128;
const MESSAGE: &[u8] = b"message";
const NAME: &str = "fn-dsa";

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

struct Config {
    logns: Vec<u32>,
    iterations: usize,
    warmup: usize,
}

fn fail(what: &str) -> ! {
    eprintln!("compare-fn-dsa: {what}");
    exit(1)
}

fn parse() -> Config {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let mut config = Config { logns: vec![9, 10], iterations: 30, warmup: 3 };
    for pair in arguments.chunks(2) {
        let [name, value] = pair else { fail("missing argument value") };
        let number = || value.parse::<usize>().unwrap_or_else(|_| fail("bad number"));
        match name.as_str() {
            "--params" => {
                config.logns = match value.as_str() {
                    "512" => vec![9],
                    "1024" => vec![10],
                    "all" => vec![9, 10],
                    _ => fail("--params is 512, 1024 or all"),
                }
            }
            "--iterations" => config.iterations = number(),
            "--warmup" => config.warmup = number(),
            "--threads" => {}
            _ => fail("unknown argument"),
        }
    }
    if config.iterations == 0 {
        fail("--iterations is at least 1");
    }
    config
}

fn counter_bytes<const N: usize>(counter: u64) -> [u8; N] {
    let mut bytes = [0u8; N];
    bytes[..8].copy_from_slice(&counter.to_le_bytes());
    bytes
}

fn fnv1a(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c9dc5u32, |state, &byte| (state ^ byte as u32).wrapping_mul(0x01000193))
}

fn emit(config: &Config, op: &str, logn: u32, batch: usize, mut samples: Vec<u64>, check: Option<u32>) {
    samples.sort_unstable();
    let count = samples.len();
    let middle = if count % 2 == 1 {
        samples[count / 2] as f64
    } else {
        (samples[count / 2 - 1] as f64 + samples[count / 2] as f64) / 2.0
    };
    let median = middle / batch as f64;
    let min = samples[0] as f64 / batch as f64;
    let check = check.map(|value| format!(",\"check\":\"{value:08x}\"")).unwrap_or_default();
    println!(
        "{{\"lang\":\"{NAME}\",\"op\":\"{op}\",\"logn\":{logn},\"iterations\":{},\"batch\":{batch},\"threads\":1,\"median_ns\":{median:.1},\"min_ns\":{min:.1},\"ops_per_s\":{:.1}{check}}}",
        config.iterations,
        1e9 / median
    );
}

fn time(config: &Config, mut sample: impl FnMut() -> u64) -> Vec<u64> {
    let mut samples = Vec::with_capacity(config.iterations);
    for index in 0..config.warmup + config.iterations {
        let elapsed = sample();
        if index >= config.warmup {
            samples.push(elapsed);
        }
    }
    samples
}

fn keygen(logn: u32, seed: &[u8], signing_key: &mut [u8], verifying_key: &mut [u8]) {
    KeyPairGeneratorStandard::default().keygen(logn, &mut fixed(seed), signing_key, verifying_key);
}

fn sign(key: &mut SigningKeyStandard, counter: u64, signature: &mut [u8]) {
    let randomness = counter_bytes::<40>(counter);
    key.sign(&mut fixed(&randomness), &DomainContext(b""), &HASH_ID_RAW, MESSAGE, signature)
        .unwrap_or_else(|| fail("sign"));
}

fn verify(key: &VerifyingKeyStandard, signature: &[u8]) -> bool {
    key.verify(signature, &DomainContext(b""), &HASH_ID_RAW, MESSAGE)
}

fn run(config: &Config, logn: u32) {
    let mut signing_key = vec![0u8; sign_key_size(logn)];
    let mut verifying_key = vec![0u8; vrfy_key_size(logn)];
    let mut signature = vec![0u8; signature_size(logn)];
    let mut reference = vec![0u8; signature_size(logn)];
    let seed: Vec<u8> = (0u8..32).collect();
    keygen(logn, &seed, &mut signing_key, &mut verifying_key);
    let mut signer = SigningKeyStandard::decode(&signing_key).unwrap_or_else(|| fail("decode signing key"));
    let verifier = VerifyingKeyStandard::decode(&verifying_key).unwrap_or_else(|| fail("decode verifying key"));
    sign(&mut signer, 0, &mut reference);
    if !verify(&verifier, &reference) {
        fail("the reference signature does not verify");
    }
    let check = fnv1a(&reference);

    let (mut keygen_signing, mut keygen_verifying) = (signing_key.clone(), verifying_key.clone());
    let mut counter = 0u64;
    let samples = time(config, || {
        let start = Instant::now();
        for _ in 0..KEYGEN_BATCH {
            keygen(logn, &counter_bytes::<32>(counter), &mut keygen_signing, &mut keygen_verifying);
            counter += 1;
        }
        let elapsed = start.elapsed().as_nanos() as u64;
        black_box(&keygen_signing);
        elapsed
    });
    emit(config, "keygen", logn, KEYGEN_BATCH, samples, None);

    counter = 0;
    let samples = time(config, || {
        let start = Instant::now();
        for _ in 0..SIGN_BATCH {
            sign(&mut signer, counter, &mut signature);
            counter += 1;
        }
        let elapsed = start.elapsed().as_nanos() as u64;
        if !verify(&verifier, &signature) {
            fail("a signature does not verify");
        }
        elapsed
    });
    emit(config, "sign", logn, SIGN_BATCH, samples, Some(check));

    let samples = time(config, || {
        let mut valid = true;
        let start = Instant::now();
        for _ in 0..VERIFY_BATCH {
            valid &= verify(&verifier, black_box(&reference));
        }
        let elapsed = start.elapsed().as_nanos() as u64;
        if !valid {
            fail("a verification failed");
        }
        elapsed
    });
    emit(config, "verify", logn, VERIFY_BATCH, samples, None);
}

fn main() {
    let config = parse();
    for &logn in &config.logns {
        run(&config, logn);
    }
}
