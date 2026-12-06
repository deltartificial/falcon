//! The conformance vectors of the Lean model (`vectors/formal`, see vectors/README.md): every
//! verdict of the Falcon-512 and Falcon-1024 files, through `VerifyingKey::decode` and `verify`
//! (an error is a rejection) and through `verify_batch`; and the `fn-dsa` reference crate on the
//! cases where the model returns no error (it asserts on those).

mod common;

use common::vector_path;
use zig_fn_dsa::{verify_batch, BatchItem, Degree, Falcon1024, Falcon512, HashId, VerifyingKey};
use fn_dsa::{DomainContext, HashIdentifier, VerifyingKey as _, VerifyingKeyStandard};

struct Case {
    name: String,
    accept: bool,
    reason: String,
    hash_id: HashId,
    key: Vec<u8>,
    signature: Vec<u8>,
    context: Vec<u8>,
    message: Vec<u8>,
}

fn field(text: &str) -> Vec<u8> {
    if text == "-" {
        Vec::new()
    } else {
        hex::decode(text).unwrap()
    }
}

fn cases(logn: u32) -> Vec<Case> {
    let text = std::fs::read_to_string(vector_path(&format!("formal/logn{logn}.txt"))).unwrap();
    text.lines()
        .map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            assert_eq!(fields.len(), 10, "{line}");
            Case {
                name: fields[0].to_string(),
                accept: fields[1] == "accept",
                reason: fields[4].to_string(),
                hash_id: HashId::from_id(u32::from_str_radix(fields[5], 16).unwrap()).unwrap(),
                key: field(fields[6]),
                signature: field(fields[7]),
                context: field(fields[8]),
                message: field(fields[9]),
            }
        })
        .collect()
}

const NIST_OID: [u8; 10] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];

/// The reference crate's verdict, `None` where the model returns an error (the crate asserts).
fn reference(case: &Case) -> Option<bool> {
    if case.reason == "context-length" || case.reason == "mu-length" {
        return None;
    }
    let oid = match case.hash_id {
        HashId::Raw | HashId::ExternalMu => vec![case.hash_id.id() as u8],
        other => [&NIST_OID[..], &[other.id() as u8]].concat(),
    };
    Some(VerifyingKeyStandard::decode(&case.key).is_some_and(|key| {
        key.verify(
            &case.signature,
            &DomainContext(&case.context),
            &HashIdentifier(&oid),
            &case.message,
        )
    }))
}

fn check<D: Degree>() {
    let cases = cases(D::LOGN);
    assert!(cases.iter().any(|c| c.accept) && cases.iter().any(|c| !c.accept));
    for case in &cases {
        let verdict = VerifyingKey::<D>::decode(&case.key)
            .map(|key| key.is_valid(&case.signature, &case.context, case.hash_id, &case.message))
            .unwrap_or(false);
        assert_eq!(verdict, case.accept, "logn {}: {}", D::LOGN, case.name);
        if let Some(verdict) = reference(case) {
            assert_eq!(
                verdict,
                case.accept,
                "fn-dsa, logn {}: {}",
                D::LOGN,
                case.name
            );
        }
    }
    let items: Vec<BatchItem> = cases
        .iter()
        .map(|c| BatchItem::new(&c.key, &c.signature, &c.context, c.hash_id, &c.message))
        .collect();
    let mut verdicts = vec![false; items.len()];
    verify_batch(&items, &mut verdicts, 4).unwrap();
    for (case, &verdict) in cases.iter().zip(&verdicts) {
        assert_eq!(
            verdict,
            case.accept,
            "batch, logn {}: {}",
            D::LOGN,
            case.name
        );
    }
}

#[test]
fn formal_vectors_512() {
    check::<Falcon512>();
}

#[test]
fn formal_vectors_1024() {
    check::<Falcon1024>();
}
