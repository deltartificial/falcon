//! Times key generation, signing and verification, this crate against `fn-dsa` 0.4.0.
//!
//! cargo run --release --example bench

use zig_fn_dsa::{Degree, Falcon1024, Falcon512, HashId, KeyPair, SigningKey, VerifyingKey};
use fn_dsa::{
    sign_key_size, signature_size, vrfy_key_size, DomainContext, KeyPairGenerator,
    KeyPairGeneratorStandard, SigningKey as _, SigningKeyStandard, VerifyingKey as _,
    VerifyingKeyStandard, HASH_ID_RAW,
};
use std::hint::black_box;
use std::time::{Duration, Instant};

/// Benchmark-only generator (xorshift64*): not cryptographic.
struct BenchRng(u64);

impl fn_dsa::RngCore for BenchRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn fill_bytes(&mut self, destination: &mut [u8]) {
        for chunk in destination.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), fn_dsa::RngError> {
        self.fill_bytes(destination);
        Ok(())
    }
}

impl fn_dsa::CryptoRng for BenchRng {}

fn time(iterations: u32, mut operation: impl FnMut()) -> Duration {
    operation();
    let start = Instant::now();
    for _ in 0..iterations {
        operation();
    }
    start.elapsed() / iterations
}

fn show(name: &str, ours: Duration, reference: Duration) {
    println!(
        "{name:<8} {:>12.1?} {:>12.1?} {:>7.2}x",
        ours,
        reference,
        reference.as_secs_f64() / ours.as_secs_f64()
    );
}

fn bench<D: Degree>(
    name: &str,
    keygen_iterations: u32,
    sign_iterations: u32,
    verify_iterations: u32,
) {
    use fn_dsa::RngCore;
    let logn = D::LOGN;
    let mut rng = BenchRng(0x9E37_79B9_7F4A_7C15 ^ logn as u64);
    println!(
        "{name:<8} {:>12} {:>12} {:>8}",
        "falcon", "fn-dsa", "speedup"
    );

    let ours = time(keygen_iterations, || {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        black_box(KeyPair::<D>::generate(&seed));
    });
    let mut generator = KeyPairGeneratorStandard::default();
    let mut signing_key = vec![0u8; sign_key_size(logn)];
    let mut verifying_key = vec![0u8; vrfy_key_size(logn)];
    let reference = time(keygen_iterations, || {
        generator.keygen(logn, &mut rng, &mut signing_key, &mut verifying_key);
        black_box(&signing_key);
    });
    show("keygen", ours, reference);

    let mut our_key = SigningKey::<D>::decode(&signing_key).unwrap();
    let mut reference_key = SigningKeyStandard::decode(&signing_key).unwrap();
    let message = b"benchmark message";
    let ours = time(sign_iterations, || {
        let mut randomness = [0u8; 40];
        rng.fill_bytes(&mut randomness);
        black_box(
            our_key
                .sign(&randomness, b"", HashId::Raw, message)
                .unwrap(),
        );
    });
    let mut signature = vec![0u8; signature_size(logn)];
    let reference = time(sign_iterations, || {
        reference_key
            .sign(
                &mut rng,
                &DomainContext(b""),
                &HASH_ID_RAW,
                message,
                &mut signature,
            )
            .unwrap();
        black_box(&signature);
    });
    show("sign", ours, reference);

    let our_verifying_key = VerifyingKey::<D>::decode(&verifying_key).unwrap();
    let reference_verifying_key = VerifyingKeyStandard::decode(&verifying_key).unwrap();
    let ours = time(verify_iterations, || {
        assert!(our_verifying_key.is_valid(black_box(&signature), b"", HashId::Raw, message));
    });
    let reference = time(verify_iterations, || {
        assert!(reference_verifying_key.verify(
            black_box(&signature),
            &DomainContext(b""),
            &HASH_ID_RAW,
            message
        ));
    });
    show("verify", ours, reference);
    println!();
}

fn main() {
    bench::<Falcon512>("512", 200, 5000, 50000);
    bench::<Falcon1024>("1024", 60, 2500, 25000);
}
