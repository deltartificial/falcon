//! Helpers shared by the integration tests.

#![allow(dead_code)]

use fn_dsa::{RngCore, RngError, SHA3_256, SHAKE256};

/// Hands out fixed bytes, so that a key pair or a signature consumes exactly the given ones.
pub struct FixedBytes<'a> {
    bytes: &'a [u8],
    position: usize,
}

pub fn fixed(bytes: &[u8]) -> FixedBytes<'_> {
    FixedBytes { bytes, position: 0 }
}

impl FixedBytes<'_> {
    pub fn finished(&self) -> bool {
        self.position == self.bytes.len()
    }
}

impl fn_dsa::CryptoRng for FixedBytes<'_> {}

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
    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(destination);
        Ok(())
    }
}

pub fn shake(parts: &[&[u8]], length: usize) -> Vec<u8> {
    let mut shake = SHAKE256::new();
    for part in parts {
        shake.inject(part);
    }
    shake.flip();
    let mut output = vec![0u8; length];
    shake.extract(&mut output);
    output
}

pub fn sha3(parts: &[&[u8]]) -> [u8; 32] {
    let mut sha3 = SHA3_256::new();
    for part in parts {
        sha3.update(part);
    }
    sha3.digest()
}

pub fn vector_path(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../vectors")
        .join(name)
}

pub fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.try_into().unwrap()
}
