//! Every constant and function of `include/fn_dsa.h` has its Rust twin, with the same value.

use zig_fn_dsa_sys::*;
use std::collections::BTreeMap;

macro_rules! table {
    ($($name:ident),* $(,)?) => {
        [$((stringify!($name), $name as i64)),*]
    };
}

const CONSTANTS: &[(&str, i64)] = &table![
    FALCON_LOGN_512,
    FALCON_LOGN_1024,
    FALCON_SEED_SIZE,
    FALCON_RANDOMNESS_SIZE,
    FALCON_CONTEXT_SIZE_MAX,
    FALCON_EXTERNAL_MU_SIZE,
    FALCON512_SIGNING_KEY_SIZE,
    FALCON512_VERIFYING_KEY_SIZE,
    FALCON512_SIGNATURE_SIZE,
    FALCON1024_SIGNING_KEY_SIZE,
    FALCON1024_VERIFYING_KEY_SIZE,
    FALCON1024_SIGNATURE_SIZE,
    FALCON_STORAGE_ALIGNMENT,
    FALCON_DECODED_SIGNING_KEY_SIZE,
    FALCON_DECODED_VERIFYING_KEY_SIZE,
    FALCON_KEYGEN_SCRATCH_SIZE,
    FALCON_HASH_RAW,
    FALCON_HASH_SHA256,
    FALCON_HASH_SHA384,
    FALCON_HASH_SHA512,
    FALCON_HASH_SHA512_256,
    FALCON_HASH_SHA3_256,
    FALCON_HASH_SHA3_384,
    FALCON_HASH_SHA3_512,
    FALCON_HASH_SHAKE128,
    FALCON_HASH_SHAKE256,
    FALCON_HASH_EXTERNAL_MU,
    FALCON_OK,
    FALCON_ERROR_INVALID_ARGUMENT,
    FALCON_ERROR_BUFFER_LENGTH,
    FALCON_ERROR_ALIGNMENT,
    FALCON_ERROR_NOT_DECODED,
    FALCON_ERROR_INVALID_SIGNING_KEY,
    FALCON_ERROR_INVALID_VERIFYING_KEY,
    FALCON_ERROR_INVALID_SIGNATURE,
    FALCON_ERROR_CONTEXT_TOO_LONG,
    FALCON_ERROR_INVALID_MESSAGE,
    FALCON_ERROR_SIGNING_FAILED,
    FALCON_ERROR_FAULT_DETECTED,
];

/// Name and address of each function: taking the address makes the linker resolve it.
macro_rules! functions {
    ($($name:ident),* $(,)?) => {
        [$((stringify!($name), $name as *const () as usize)),*]
    };
}

fn header() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../include/fn_dsa.h");
    std::fs::read_to_string(path).unwrap()
}

fn parse_value(text: &str) -> i64 {
    let text = text.trim_start_matches('(').trim_end_matches(')');
    let text = text.trim_end_matches('u');
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let value = match digits.strip_prefix("0x") {
        Some(hex) => i64::from_str_radix(hex, 16).unwrap(),
        None => digits.parse().unwrap(),
    };
    if negative {
        -value
    } else {
        value
    }
}

fn header_constants() -> BTreeMap<String, i64> {
    header()
        .lines()
        .filter_map(|line| line.strip_prefix("#define "))
        .filter_map(|rest| {
            let mut fields = rest.split_whitespace();
            let name = fields.next()?;
            let value = fields.next()?;
            Some((name.to_string(), parse_value(value)))
        })
        .collect()
}

#[test]
fn constants_match_the_header() {
    let ours: BTreeMap<String, i64> = CONSTANTS
        .iter()
        .map(|&(name, value)| (name.to_string(), value))
        .collect();
    assert_eq!(ours, header_constants());
}

#[test]
fn functions_match_the_header() {
    let header = header();
    let mut declared: Vec<&str> = header
        .match_indices("falcon_")
        .filter_map(|(start, _)| {
            let rest = &header[start..];
            let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))?;
            rest[end..].starts_with('(').then(|| &rest[..end])
        })
        .collect();
    declared.sort_unstable();
    let functions = functions![
        falcon_signing_key_size,
        falcon_verifying_key_size,
        falcon_signature_size,
        falcon_keygen,
        falcon_signing_key_decode,
        falcon_signing_key_clear,
        falcon_signing_key_to_verifying_key,
        falcon_sign,
        falcon_verify,
        falcon_verifying_key_decode,
        falcon_verify_decoded,
        falcon_verify_batch,
    ];
    let mut ours: Vec<&str> = functions.iter().map(|&(name, _)| name).collect();
    ours.sort_unstable();
    assert!(functions.iter().all(|&(_, address)| address != 0));
    assert_eq!(ours, declared);
}

#[test]
fn size_getters_match_the_constants() {
    let degrees = [
        (
            FALCON_LOGN_512,
            FALCON512_SIGNING_KEY_SIZE,
            FALCON512_VERIFYING_KEY_SIZE,
            FALCON512_SIGNATURE_SIZE,
        ),
        (
            FALCON_LOGN_1024,
            FALCON1024_SIGNING_KEY_SIZE,
            FALCON1024_VERIFYING_KEY_SIZE,
            FALCON1024_SIGNATURE_SIZE,
        ),
    ];
    for (logn, signing_key, verifying_key, signature) in degrees {
        unsafe {
            assert_eq!(falcon_signing_key_size(logn), signing_key);
            assert_eq!(falcon_verifying_key_size(logn), verifying_key);
            assert_eq!(falcon_signature_size(logn), signature);
        }
    }
    for logn in [0, 1, 2, 8, 11, u32::MAX] {
        unsafe {
            assert_eq!(falcon_signing_key_size(logn), 0);
            assert_eq!(falcon_verifying_key_size(logn), 0);
            assert_eq!(falcon_signature_size(logn), 0);
        }
    }
}

#[test]
fn batch_item_layout_matches_the_header() {
    let word = std::mem::size_of::<usize>();
    assert_eq!(std::mem::offset_of!(falcon_batch_item, hash_id), 9 * word);
    assert_eq!(std::mem::size_of::<falcon_batch_item>(), 10 * word);
    let header = header();
    let start = header.find("typedef struct falcon_batch_item {").unwrap();
    let end = start + header[start..].find('}').unwrap();
    let fields: Vec<&str> = header[start..end]
        .lines()
        .skip(1)
        .filter_map(|line| line.trim().strip_suffix(';')?.rsplit([' ', '*']).next())
        .collect();
    let expected = [
        "verifying_key",
        "verifying_key_len",
        "decoded_verifying_key",
        "signature",
        "signature_len",
        "context",
        "context_len",
        "message",
        "message_len",
        "hash_id",
    ];
    assert_eq!(fields, expected);
}
