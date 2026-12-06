# Rust bindings

- `zig-fn-dsa-sys`: raw declarations of `include/fn_dsa.h` (hand-written; a test checks every constant
  and function against the header). Its build script builds `libfn_dsa.a` with Zig and links it
  statically.
- `zig-fn-dsa`: safe API. `no_std`; the default `std` feature adds `std::error::Error` and, through
  `alloc`, `SigningKey::decode`, which boxes the 120 KiB decoded signing key. Without `alloc`, use
  `SigningKey::decode_into` with storage of your own. Nothing else allocates. The `rand_core`
  feature adds `KeyPair::generate_with_rng` and `SigningKey::sign_with_rng` (`rand_core` 0.6).
  `verify_batch` checks a slice of `BatchItem`s (encoded or decoded keys, both degrees) on every
  core, with the results of one-by-one verification.

```rust
use zig_fn_dsa::{Falcon512, HashId, KeyPair, SigningKey, VerifyingKey};

let pair = KeyPair::<Falcon512>::generate(&seed); // seed: [u8; 32] from a CSPRNG
let mut signing_key = SigningKey::<Falcon512>::decode(pair.signing_key.as_bytes())?;
let signature = signing_key.sign(&randomness, b"context", HashId::Raw, b"message")?; // [u8; 40], fresh each time
let verifying_key = VerifyingKey::<Falcon512>::decode(pair.verifying_key.as_bytes())?;
verifying_key.verify(signature.as_bytes(), b"context", HashId::Raw, b"message")?;
```

Keys and signatures are byte-identical to the `fn-dsa` crate given the same seed and randomness;
`tests/interop.rs` checks it both ways, and `tests/vectors.rs` checks the files of `vectors/`.

## Build

`zig-fn-dsa-sys/build.rs` runs `zig build -Doptimize=ReleaseFast -Dtarget=<target>` at the repository
root, installing into `OUT_DIR`. Targets: `{aarch64,x86_64}-apple-darwin` and
`{aarch64,x86_64}-unknown-linux-{gnu,musl}`; the target's baseline CPU, or the host CPU under
`RUSTFLAGS="-C target-cpu=native"`.

| Variable | Effect |
| --- | --- |
| `FALCON_ZIG` | zig binary (default `zig`, version in `build.zig.zon`) |
| `FALCON_ZIG_JOBS` | passed to zig as `-j<N>`, the most concurrent jobs |
| `FALCON_ZIG_TARGET` | Zig `-Dtarget`, for a cargo target without a mapping |
| `FALCON_LIB_DIR` | link the prebuilt `libfn_dsa.a` of this directory, without Zig |

```sh
cd bindings/rust
cargo test --all-features
cargo run --release --example bench   # this crate against fn-dsa
```

From git: `zig-fn-dsa = { git = "https://github.com/deltartificial/zig-fn-dsa" }` (Zig on the PATH).
`scripts/package rust` copies the Zig sources into `zig-fn-dsa-sys/zig/` and runs `cargo package`: the
packaged `zig-fn-dsa-sys` builds them from there. Overhead per call:
[docs/BINDINGS.md](../../docs/BINDINGS.md).
