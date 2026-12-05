# Test vectors

Every file here is written by `tools/ref`, a small Rust program built on the `fn-dsa` 0.4.0
reference crate, and is embedded by `zig build test`, except `formal/`, written by the Lean model
(see below). Do not edit them by hand: regenerate.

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

## Conformance vectors of the Lean model (`formal/`)

`formal/lognL.txt` for logn 2 to 10 (1284 cases, 433 accepted), written by `formal/` from the
files above (`cd formal && lake exe gen`; `scripts/check` regenerates and diffs). Each line:

    name verdict plain evm reason hash_id verifying_key signature context message

- `verdict`: `accept` or `reject`, the model's verdict with the library's rule; an error (a key
  that does not decode, a context over 255 bytes, an external mu not of 64 bytes) is `reject`.
- `plain`: the verdict of the plain rule (norm bound only, `formal/Falcon/Departures.lean`); it
  differs only on `s1-plus-841` and `s1-minus-841`.
- `evm`: the verdict of the EVM verifiers of `solidity/` as the model states their departures
  (`evmVerifyBytes`): logn 9 and 10 only, a digest only of its hash's length, external mu
  without a context. It differs from `verdict` on the `hash-*-length-*` cases (reject) and on
  `external-mu-context-256` (accept), and is `reject` for the other degrees.
- `reason`: the first check that fails (`key-header`, `key-length`, `key-encoding`,
  `context-length`, `mu-length`, `signature-length`, `signature-header`, `s2-encoding`,
  `s2-zero`, `s1-bound`, `norm`), or `accept`.
- `hash_id`: the C ABI's identifier in two hex digits: `00` raw, `fe` external mu (the message is
  mu), otherwise the last byte of the NIST hash OID `06 09 60 86 48 01 65 03 04 02 xx`.
- byte strings in hex, `-` when empty.

The cases: the known answer and extra signatures above; signatures built by the model from the
known answer signing key 0 of each degree for every hash identifier (right and wrong digest
lengths), contexts of 0, 1 and 255 bytes, a norm exactly at the bound and one above, `s1` and `s2`
coefficients at ±840 and ±841; and variations of known answer 0: other contexts, messages and
identifiers, external mu of every length, `-0`, nonzero padding, `s2 = 0`, every other header byte
with the same high or low nibble, truncated, extended and empty buffers, `q - 1`, `q` and
`2^14 - 1` in the key. `formal/README.md` lists them and how the signatures are built.

Consumers: `zig build test` (every degree), `zig build test-ffi` (`tests/ffi/test_formal.c`: logn
9 and 10 as the model, other degrees all rejected), the Rust (with the `fn-dsa` reference crate as
well), Go, Python, Node, Java, Swift, Ruby and .NET bindings (logn 9 and 10), all against
`verdict`, and
`solidity/test/FormalVectors.t.sol` (logn 9 and 10) against `evm`.

## Random-seed vectors

For a deeper comparison, the generator prints any number of extra vectors per degree, and a Zig
program checks them:

```sh
tools/ref/generate --random 10 1000 > random.txt     # logn, count, optional label (default "random")
zig build vectors -Doptimize=ReleaseFast -- random.txt
```

The `portability` workflow does this on every push to main: 2 000 new vectors per degree for
Falcon-512 and Falcon-1024 (the label is the run, so the seeds change every run), generated once
by fn-dsa on x86_64 Linux and checked on x86_64 and arm64 Linux, x86_64 and arm64 macOS and x86_64
Windows, each with the native CPU and with the baseline CPU (x86_64 without AVX or FMA, arm64
v8.0). Keys and signatures must be the same bytes everywhere, floating point included.

Each line is `logn index seed randomness message digest`: SHAKE256(label || logn || index u32 LE)
gives the 32-byte seed, 40 bytes of randomness and a 32-byte message; the key signs the message
with an empty context, raw for an even index and SHA3-256 pre-hashed for an odd one; the digest is
SHA3-256(signing key || verifying key || signature). Another label gives fresh seeds.
