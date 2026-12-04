# falcon

FN-DSA, the Falcon signature scheme of FIPS 206, written in Zig for speed and nothing else in the
way: Falcon-512 and Falcon-1024, key generation, signing and verification.

The library pulls in no dependency beyond Zig's standard library, never allocates, and holds no
source of randomness. Every buffer comes from the caller, and so does every seed: 32 bytes to
generate a key pair, 40 random bytes to sign. Key generation runs on integers alone; signing uses
native `f64` in strict IEEE mode, so a given key, message and seed give the same signature on
aarch64 and on x86_64.

Keys and signatures match the FN-DSA reference vectors byte for byte (`vectors/`): 90 known
answers from n = 4 to n = 1024, raw and pre-hashed messages, checked end to end. The vectors are
written by `tools/ref` from the `fn-dsa` reference crate, so anyone can regenerate or extend them.

Every signature is verified against the public key before it is returned; a signature that does
not verify, the mark of a fault during signing, is zeroed and reported as `error.FaultDetected`
([docs/HARDENING.md](docs/HARDENING.md)).

## C

`zig build` also gives a static and a shared library with a C header (`zig-out/lib`,
`zig-out/include/falcon.h`): the same calls for both degrees, caller-owned buffers and storage,
status codes instead of errors, every pointer and length checked. Signing still verifies before
release; a signing key in decoded form must not be shared between threads, a verifying key can be.
[docs/ABI.md](docs/ABI.md) has the details.

## Speed

Apple M4 Pro, `ReleaseFast`, one core:

| Scheme      | Key pair | Sign   | Verify |
| ----------- | -------- | ------ | ------ |
| Falcon-512  | 2.2 ms   | 107 µs | 6.4 µs |
| Falcon-1024 | 11.1 ms  | 216 µs | 13 µs  |

## Use

```sh
zig build test                           # unit tests and known answers
zig build bench -Doptimize=ReleaseFast   # the table above
zig build test-ffi                       # C tests, static and shared library
scripts/check                            # every mode, x86_64 under Rosetta, cross-builds, fmt, vectors
tools/ref/generate                       # rewrite vectors/ from the reference (needs cargo)
zig build vectors -- FILE...             # check random-seed vectors (see vectors/README.md)
```

## Status

FIPS 206 is still a draft. The encodings follow the reference's reading of it and will move with
the final text.
