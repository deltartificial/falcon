use zig_fn_dsa::{Falcon512, HashId, KeyPair, SigningKey, VerifyingKey};

fn main() {
    let pair = KeyPair::<Falcon512>::generate(&[42; 32]);
    let mut signing_key = SigningKey::<Falcon512>::decode(pair.signing_key.as_bytes()).unwrap();
    let signature = signing_key.sign(&[7; 40], b"context", HashId::Raw, b"message").unwrap();
    let verifying_key = VerifyingKey::<Falcon512>::decode(pair.verifying_key.as_bytes()).unwrap();
    verifying_key.verify(signature.as_bytes(), b"context", HashId::Raw, b"message").unwrap();
    assert!(verifying_key.verify(signature.as_bytes(), b"context", HashId::Raw, b"other").is_err());
    println!("rust: keygen, sign and verify ok ({} byte signature)", signature.as_bytes().len());
}
