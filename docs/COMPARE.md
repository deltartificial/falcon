# Comparison with other Falcon implementations

The same three operations as the cross-language benchmark ([BENCH.md](BENCH.md)), timed the same way,
through this library and through other Falcon / FN-DSA implementations. `bench/compare/run` fetches
each one at a pinned version into `bench/build/compare` (ignored by git: nothing of theirs is
committed), builds it with a small driver under `bench/compare/<lib>`, and runs everything;
`bench/charts --compare` draws [charts/compare](charts/compare/README.md) and rewrites the table
below.

```sh
bench/compare/run                       # fetch, build, run once, write bench/compare/results
bench/compare/run --copies 10           # loaded machine: fastest of 10 copies of each line
bench/compare/run --only zig,fn-dsa --no-build
bench/charts --compare                  # docs/charts/compare and the table of this file
```

Needs a C compiler, git, cargo (fn-dsa) and cmake (liboqs); a library whose tools are missing is
skipped (`--strict`, in CI, fails when one does not build). Not on Windows.

## Implementations

| Row | Version | What a call does |
| --- | --- | --- |
| `zig` | this commit, `zig build -Doptimize=ReleaseFast` (native CPU) | the `bench/zig` harness of BENCH.md: `falcon.generate`, `SigningKey.sign` (verifies every signature before releasing it), `VerifyingKey.verify`; keys decoded once |
| `zig-unhardened` | same | signing without the verification of the signature ([BENCH.md](BENCH.md#the-unhardened-row)) |
| `fn-dsa` | crate [fn-dsa](https://crates.io/crates/fn-dsa) 0.4.0, `-C target-cpu=native` | `KeyPairGeneratorStandard::keygen`, `SigningKeyStandard::sign`, `VerifyingKeyStandard::verify`; keys decoded once |
| `falcon-ref-tree` | the Falcon reference implementation, `Falcon-impl-20211101.zip` (round 3) | `falcon_keygen_make`, `falcon_sign_tree` with a key expanded once by `falcon_expand_privkey`, `falcon_verify`; padded signatures |
| `falcon-ref` | same | `falcon_sign_dyn`: decodes the private key and builds its basis at every signature |
| `pqclean-aarch64`, `pqclean-avx2` | [PQClean](https://github.com/PQClean/PQClean) `0586a824fc0d` | `crypto_sign_keypair`, `crypto_sign_signature`, `crypto_sign_verify` of `falcon-512` and `falcon-1024`, the optimized implementation of the CPU |
| `pqclean-padded-*` | same | the same for `falcon-padded-512` and `falcon-padded-1024` |
| `pqclean-clean`, `pqclean-padded-clean` | same | the portable `clean` implementation |
| `liboqs`, `liboqs-padded` | [liboqs](https://github.com/open-quantum-safe/liboqs) 0.16.0, `OQS_DIST_BUILD=OFF`, `OQS_OPT_TARGET=auto` (native CPU), no OpenSSL | `OQS_SIG_keypair`, `OQS_SIG_sign`, `OQS_SIG_verify` of `Falcon-512` / `Falcon-1024` and their padded variants (PQClean code) |

The C libraries are compiled by the system C compiler with `-O3 -march=native` (`-mcpu=native` on
arm64). PQClean and liboqs are fetched by git at their commit, the reference implementation is
checked against its SHA-256, fn-dsa is locked by `bench/compare/fn-dsa/Cargo.lock`. Versions and
flags are recorded in each `.machine.json`.

## Contract

The drivers follow the contract of [BENCH.md](BENCH.md#contract) for `keygen`, `sign` and `verify`
(no `batch-verify`: no other library has one), FN-DSA-512 / Falcon-512 then FN-DSA-1024 /
Falcon-1024, one thread. The `lang` field of a line holds the row name. Every driver checks its
work outside the timed region: the reference signature and the last signature of each sign sample
verify with the library's own verification, and every timed verification succeeds.

Seeds are fixed wherever the library lets the caller give them:

- this library and fn-dsa take the 32-byte seed and the 40-byte randomness of BENCH.md as they are,
  so they produce the same keys and the same signatures: `bench/compare/run` fails unless their
  `check` (FNV-1a of the reference signature) is equal.
- the reference implementation seeds its SHAKE256 generator with the same bytes
  (`shake256_init_prng_from_seed`), inside the timed call.
- PQClean and liboqs draw from `randombytes`; the drivers replace it with a cheap fixed stream
  (splitmix64) seeded by the same bytes, inside the timed call. An application would read the
  system generator there, which costs more. PQClean and liboqs run the same code on the same
  stream, so their `check` must agree too.

`bench/compare/run` keeps, as `bench/run` does, the copy of each line with the lowest median and
records the load average before and after.

## Not like for like

- **Scheme.** This library and fn-dsa implement FN-DSA as fn-dsa 0.4.0 does; the others implement
  Falcon round 3. Keys and the lattice arithmetic are the same, but FN-DSA hashes the message with
  the hash of the verifying key and a context, so signatures do not verify across the two.
- **Encoding.** `pqclean-*` without `padded`, and `liboqs`, produce compressed signatures of
  variable length (at most 752 / 1462 bytes); every other row produces padded signatures of fixed
  length (666 / 1280 bytes), as FN-DSA does. The encoding costs little either way.
- **Keys kept between calls.** This library and fn-dsa decode both keys once; `falcon-ref-tree`
  expands the private key once. `falcon-ref`, PQClean and liboqs only take encoded keys: each
  signature decodes the private key and rebuilds its basis, each verification decodes the public
  key. That is their API, so it is in their time.
- **Verification before release.** Only the `zig` row verifies each signature before releasing it
  ([HARDENING.md](HARDENING.md)). Compare signing with `zig-unhardened`.
- **Floating point.** PQClean `clean` emulates floating point with integers (portable and constant
  time, much slower signing); the charts leave it out of the axis and cut its bars. On x86_64 the
  reference implementation is built with AVX2 and FMA (`FALCON_AVX2`, `FALCON_FMA`); this library
  never fuses multiply and add, to stay bit-identical to the reference vectors.
- **Key generation** samples until a key passes its checks, so its time depends on the seed. This
  library and fn-dsa generate the very same keys; the others generate different keys from the same
  seeds, and their medians carry that spread.
- **Compilers.** Zig (LLVM) for this library, rustc for fn-dsa, the system C compiler (Apple clang
  on macOS, GCC on Linux) for the others.

## Results

Median µs per operation on one thread, and in parentheses the time over that of the `zig` row:
above 1 is slower than this library. Written by `bench/charts --compare` from
`bench/compare/results`.

<!-- compare-table:begin -->
<!-- compare-table:end -->

## CI

The `compare` job of the `bench` workflow runs `bench/compare/run --copies 3` on GitHub-hosted
Linux x86_64, Linux arm64 and macOS arm64 and uploads the results and charts as the artifact
`compare-<machine>`. It does not block anything: shared runners are noisy, and a third-party
download that fails is not a failure of this library.
