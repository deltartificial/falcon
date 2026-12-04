# Test vectors

Every file here is written by `tools/ref`, a small Rust program built on the `fn-dsa` 0.4.0
reference crate, and is embedded by `zig build test`. Do not edit them by hand: regenerate.

```sh
tools/ref/generate            # rewrite vectors/ (needs cargo; builds offline once the crates are cached)
tools/ref/generate DIRECTORY  # write them elsewhere
scripts/check                 # regenerates into a temporary directory and diffs against vectors/
```

## Seeds

Known answer `(logn, index)`, for logn 2 to 10 and index 0 to 9: SHAKE256(logn as one byte ||
index as u32 little-endian) gives 32 bytes of key generation seed, then 40 bytes of signing
randomness. The key signs "message" with context "domain", raw for an even index and SHA3-256
pre-hashed for an odd one. Logn 2 to 8 use the reference's weak (test-only) degrees.

## Files

- `kat.txt`: `logn index digest` per line, SHA3-256(signing key || verifying key || signature) of
  the 90 known answers.
- `keygen.txt`: `logn index signing_key verifying_key` in hex, indices 0 and 1 of every degree.
- `verify.txt`: `logn index verifying_key signature` in hex, indices 0 and 1 of every degree.
- `signing_keys.bin`: the 90 signing keys, concatenated in known answer order.
- `kat_signatures.bin`: the 90 known answer signatures, concatenated in the same order.
- `extra_signatures.bin`: one more signature per known answer key, concatenated in the same order.
  SHAKE256("extra" || logn || index, one byte each) gives 40 bytes of randomness, an `index * 28`
  byte context and a `1 + index * 100 + logn` byte message, SHA3-256 pre-hashed when
  `index % 3 == 1`, raw otherwise.
- `bulk.txt`: `logn digest` per line, SHA3-256 of 64 concatenated signatures by key index 0. For
  counter 0 to 63: randomness SHAKE256("bulk" || logn || counter as u32 little-endian), message
  "bulk message " || counter as u32 little-endian, empty context, raw.

## Random-seed vectors

For a deeper comparison, the generator prints any number of extra vectors per degree, and a Zig
program checks them:

```sh
tools/ref/generate --random 10 1000 > random.txt     # logn, count, optional label (default "random")
zig build vectors -Doptimize=ReleaseFast -- random.txt
```

Each line is `logn index seed randomness message digest`: SHAKE256(label || logn || index u32 LE)
gives the 32-byte seed, 40 bytes of randomness and a 32-byte message; the key signs the message
with an empty context, raw for an even index and SHA3-256 pre-hashed for an odd one; the digest is
SHA3-256(signing key || verifying key || signature). Another label gives fresh seeds.
