//! The Rust harness of docs/BENCH.md: the `zig-fn-dsa` crate of bindings/rust.

use zig_fn_dsa::{verify_batch, BatchItem, Degree, Falcon1024, Falcon512, HashId, KeyPair, SigningKey, VerifyingKey};
use std::hint::black_box;
use std::process::exit;
use std::time::Instant;

const KEYGEN_BATCH: usize = 1;
const SIGN_BATCH: usize = 16;
const VERIFY_BATCH: usize = 128;
const BATCH_ITEMS: usize = 512;
const MESSAGE: &[u8] = b"message";

struct Config {
    logns: Vec<u32>,
    iterations: usize,
    warmup: usize,
    threads: u32,
}

fn fail(what: &str) -> ! {
    eprintln!("bench-rust: {what}");
    exit(1)
}

fn parse() -> Config {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let mut config = Config { logns: vec![9, 10], iterations: 30, warmup: 3, threads: 0 };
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
            "--threads" => config.threads = number() as u32,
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

fn emit(config: &Config, op: &str, logn: u32, batch: usize, threads: u32, mut samples: Vec<u64>, check: Option<u32>) {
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
        "{{\"lang\":\"rust\",\"op\":\"{op}\",\"logn\":{logn},\"iterations\":{},\"batch\":{batch},\"threads\":{threads},\"median_ns\":{median:.1},\"min_ns\":{min:.1},\"ops_per_s\":{:.1}{check}}}",
        config.iterations,
        1e9 / median
    );
}

/// Runs `body` warmup + iterations times and returns the timed samples, in nanoseconds.
fn sample(config: &Config, mut body: impl FnMut() -> u64) -> Vec<u64> {
    let mut samples = Vec::with_capacity(config.iterations);
    for index in 0..config.warmup + config.iterations {
        let elapsed = body();
        if index >= config.warmup {
            samples.push(elapsed);
        }
    }
    samples
}

fn run<D: Degree>(config: &Config) {
    let logn = D::LOGN;
    let seed: [u8; 32] = core::array::from_fn(|index| index as u8);
    let pair = KeyPair::<D>::generate(&seed);
    let mut signing_key = SigningKey::<D>::decode(pair.signing_key.as_bytes()).unwrap();
    let verifying_key = VerifyingKey::<D>::decode(pair.verifying_key.as_bytes()).unwrap();
    let reference = signing_key.sign(&counter_bytes(0), b"", HashId::Raw, MESSAGE).unwrap();
    verifying_key.verify(reference.as_bytes(), b"", HashId::Raw, MESSAGE).unwrap_or_else(|_| fail("reference"));

    let mut counter = 0u64;
    let samples = sample(config, || {
        let start = Instant::now();
        for _ in 0..KEYGEN_BATCH {
            black_box(KeyPair::<D>::generate(&counter_bytes(counter)));
            counter += 1;
        }
        start.elapsed().as_nanos() as u64
    });
    emit(config, "keygen", logn, KEYGEN_BATCH, 1, samples, None);

    let mut counter = 0u64;
    let samples = sample(config, || {
        let start = Instant::now();
        let mut last = None;
        for _ in 0..SIGN_BATCH {
            last = Some(signing_key.sign(&counter_bytes(counter), b"", HashId::Raw, MESSAGE).unwrap());
            counter += 1;
        }
        let elapsed = start.elapsed().as_nanos() as u64;
        let signature = last.unwrap();
        verifying_key.verify(signature.as_bytes(), b"", HashId::Raw, MESSAGE).unwrap_or_else(|_| fail("sign"));
        elapsed
    });
    emit(config, "sign", logn, SIGN_BATCH, 1, samples, Some(fnv1a(reference.as_bytes())));

    let samples = sample(config, || {
        let start = Instant::now();
        for _ in 0..VERIFY_BATCH {
            if !verifying_key.is_valid(black_box(reference.as_bytes()), b"", HashId::Raw, MESSAGE) {
                fail("verify");
            }
        }
        start.elapsed().as_nanos() as u64
    });
    emit(config, "verify", logn, VERIFY_BATCH, 1, samples, None);

    let messages: Vec<[u8; 8]> = (0..BATCH_ITEMS as u64).map(counter_bytes).collect();
    let signatures: Vec<_> = messages
        .iter()
        .enumerate()
        .map(|(index, message)| signing_key.sign(&counter_bytes(index as u64), b"", HashId::Raw, message).unwrap())
        .collect();
    let items: Vec<BatchItem> = signatures
        .iter()
        .zip(&messages)
        .map(|(signature, message)| BatchItem::with_key(&verifying_key, signature.as_bytes(), b"", HashId::Raw, message))
        .collect();
    let mut results = vec![false; BATCH_ITEMS];
    let samples = sample(config, || {
        results.fill(false);
        let start = Instant::now();
        verify_batch(&items, &mut results, config.threads).unwrap();
        let elapsed = start.elapsed().as_nanos() as u64;
        if !results.iter().all(|&valid| valid) {
            fail("batch-verify");
        }
        elapsed
    });
    emit(config, "batch-verify", logn, BATCH_ITEMS, config.threads, samples, None);
}

fn main() {
    let config = parse();
    for &logn in &config.logns {
        match logn {
            9 => run::<Falcon512>(&config),
            _ => run::<Falcon1024>(&config),
        }
    }
}
