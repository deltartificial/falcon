//! Raw bindings to `include/fn_dsa.h`, the C ABI of the Zig FN-DSA (Falcon) library.
//!
//! Hand-written and kept in step with the header; `tests/header.rs` checks every constant
//! against it. See `docs/ABI.md` for the contract of each function. The safe API is the
//! `zig-fn-dsa` crate.

#![no_std]

use core::ffi::{c_int, c_uint, c_void};

pub const FALCON_LOGN_512: u32 = 9;
pub const FALCON_LOGN_1024: u32 = 10;

pub const FALCON_SEED_SIZE: usize = 32;
pub const FALCON_RANDOMNESS_SIZE: usize = 40;
pub const FALCON_CONTEXT_SIZE_MAX: usize = 255;
pub const FALCON_EXTERNAL_MU_SIZE: usize = 64;
pub const FALCON512_SIGNING_KEY_SIZE: usize = 1345;
pub const FALCON512_VERIFYING_KEY_SIZE: usize = 897;
pub const FALCON512_SIGNATURE_SIZE: usize = 666;
pub const FALCON1024_SIGNING_KEY_SIZE: usize = 2369;
pub const FALCON1024_VERIFYING_KEY_SIZE: usize = 1793;
pub const FALCON1024_SIGNATURE_SIZE: usize = 1280;

pub const FALCON_STORAGE_ALIGNMENT: usize = 8;
pub const FALCON_DECODED_SIGNING_KEY_SIZE: usize = 122880;
pub const FALCON_DECODED_VERIFYING_KEY_SIZE: usize = 4096;
pub const FALCON_KEYGEN_SCRATCH_SIZE: usize = 49152;

pub const FALCON_HASH_RAW: u32 = 0x00;
pub const FALCON_HASH_SHA256: u32 = 0x01;
pub const FALCON_HASH_SHA384: u32 = 0x02;
pub const FALCON_HASH_SHA512: u32 = 0x03;
pub const FALCON_HASH_SHA512_256: u32 = 0x06;
pub const FALCON_HASH_SHA3_256: u32 = 0x08;
pub const FALCON_HASH_SHA3_384: u32 = 0x09;
pub const FALCON_HASH_SHA3_512: u32 = 0x0A;
pub const FALCON_HASH_SHAKE128: u32 = 0x0B;
pub const FALCON_HASH_SHAKE256: u32 = 0x0C;
pub const FALCON_HASH_EXTERNAL_MU: u32 = 0xFE;

pub const FALCON_OK: c_int = 0;
pub const FALCON_ERROR_INVALID_ARGUMENT: c_int = -1;
pub const FALCON_ERROR_BUFFER_LENGTH: c_int = -2;
pub const FALCON_ERROR_ALIGNMENT: c_int = -3;
pub const FALCON_ERROR_NOT_DECODED: c_int = -4;
pub const FALCON_ERROR_INVALID_SIGNING_KEY: c_int = -5;
pub const FALCON_ERROR_INVALID_VERIFYING_KEY: c_int = -6;
pub const FALCON_ERROR_INVALID_SIGNATURE: c_int = -7;
pub const FALCON_ERROR_CONTEXT_TOO_LONG: c_int = -8;
pub const FALCON_ERROR_INVALID_MESSAGE: c_int = -9;
pub const FALCON_ERROR_SIGNING_FAILED: c_int = -10;
pub const FALCON_ERROR_FAULT_DETECTED: c_int = -11;

/// One signature of a batch for [`falcon_verify_batch`]. The key is `decoded_verifying_key` when
/// not null, else the encoded `verifying_key`.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct falcon_batch_item {
    pub verifying_key: *const u8,
    pub verifying_key_len: usize,
    pub decoded_verifying_key: *const c_void,
    pub signature: *const u8,
    pub signature_len: usize,
    pub context: *const u8,
    pub context_len: usize,
    pub message: *const u8,
    pub message_len: usize,
    pub hash_id: u32,
}

extern "C" {
    pub fn falcon_signing_key_size(logn: u32) -> usize;
    pub fn falcon_verifying_key_size(logn: u32) -> usize;
    pub fn falcon_signature_size(logn: u32) -> usize;

    pub fn falcon_keygen(
        logn: u32,
        seed: *const u8,
        signing_key: *mut u8,
        signing_key_len: usize,
        verifying_key: *mut u8,
        verifying_key_len: usize,
        scratch: *mut c_void,
        scratch_len: usize,
    ) -> c_int;

    pub fn falcon_signing_key_decode(
        storage: *mut c_void,
        storage_len: usize,
        signing_key: *const u8,
        signing_key_len: usize,
    ) -> c_int;
    pub fn falcon_signing_key_clear(storage: *mut c_void, storage_len: usize) -> c_int;
    pub fn falcon_signing_key_to_verifying_key(
        storage: *const c_void,
        verifying_key: *mut u8,
        verifying_key_len: usize,
    ) -> c_int;

    pub fn falcon_sign(
        storage: *mut c_void,
        randomness: *const u8,
        context: *const u8,
        context_len: usize,
        hash_id: u32,
        message: *const u8,
        message_len: usize,
        signature: *mut u8,
        signature_len: usize,
    ) -> c_int;

    pub fn falcon_verify(
        verifying_key: *const u8,
        verifying_key_len: usize,
        signature: *const u8,
        signature_len: usize,
        context: *const u8,
        context_len: usize,
        hash_id: u32,
        message: *const u8,
        message_len: usize,
    ) -> c_int;

    pub fn falcon_verifying_key_decode(
        storage: *mut c_void,
        storage_len: usize,
        verifying_key: *const u8,
        verifying_key_len: usize,
    ) -> c_int;
    pub fn falcon_verify_decoded(
        storage: *const c_void,
        signature: *const u8,
        signature_len: usize,
        context: *const u8,
        context_len: usize,
        hash_id: u32,
        message: *const u8,
        message_len: usize,
    ) -> c_int;

    pub fn falcon_verify_batch(
        items: *const falcon_batch_item,
        count: usize,
        results: *mut u8,
        workers: c_uint,
    ) -> c_int;
}
