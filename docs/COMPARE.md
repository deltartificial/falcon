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

The Apple M4 Pro result was measured on a busy machine (load average about 8 on 12 cores), keeping
the fastest of 40 copies. Run to run, a row moved by up to about 15% there (this library signed
FN-DSA-512 in a median of 94 to 128 µs over separate runs), so smaller differences, such as
between this library's signing and the reference implementation's `sign_tree`, are within noise;
the unhardened row in particular is not a precise measure of the cost of the check.

The Apple M1 Max result (64 GB) was measured with other work on the machine (load average about
10 on 10 cores), keeping the fastest of 5 copies; this library's signing and verification medians
match a quiet `zig build bench` within 2% (key generation times other seeds).

<!-- compare-table:begin -->

### apple-m1-max-macos-arm64

Apple M1 Max, 10 logical (8 performance, 2 efficiency) cores, macOS 15.7.4, commit `6101e65d41c0`, 2026-12-06T11:53:37Z. 30 samples after 10 warm-up, fastest of 3 copies; load average 1.88 before, 3.26 after.

Toolchains: zig 0.15.2, cc Apple clang version 17.0.0 (clang-1700.4.4.1), rustc rustc 1.101.0-nightly (3e92e1a2d 2026-11-01), cmake 4.4.4.

| Implementation | keygen 512 | keygen 1024 | sign 512 | sign 1024 | verify 512 | verify 1024 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| This library (`zig`) | 584 | 2,499 | 116 | 231 | 4.61 | 9.07 |
| This library, unhardened (`zig-unhardened`) |  |  | 108 (0.93×) | 215 (0.93×) |  |  |
| fn-dsa (Rust) (`fn-dsa`) | 3,135 (5.37×) | 16,471 (6.59×) | 154 (1.33×) | 305 (1.32×) | 17.1 (3.71×) | 33.5 (3.70×) |
| Reference, tree (`falcon-ref-tree`) | 4,934 (8.45×) | 15,081 (6.04×) | 136 (1.18×) | 269 (1.16×) | 13.0 (2.82×) | 26.6 (2.93×) |
| Reference, dyn (`falcon-ref`) | 4,961 (8.50×) | 15,061 (6.03×) | 201 (1.74×) | 403 (1.74×) | 13.0 (2.82×) | 26.7 (2.94×) |
| PQClean aarch64 (`pqclean-aarch64`) | 4,645 (7.96×) | 15,966 (6.39×) | 148 (1.28×) | 297 (1.28×) | 21.7 (4.71×) | 42.9 (4.73×) |
| PQClean padded aarch64 (`pqclean-padded-aarch64`) | 4,635 (7.94×) | 15,977 (6.39×) | 148 (1.28×) | 296 (1.28×) | 21.7 (4.72×) | 43.0 (4.74×) |
| liboqs (`liboqs`) | 4,609 (7.89×) | 15,807 (6.33×) | 150 (1.30×) | 299 (1.29×) | 23.4 (5.08×) | 46.3 (5.11×) |
| liboqs padded (`liboqs-padded`) | 4,604 (7.89×) | 15,827 (6.33×) | 150 (1.30×) | 300 (1.30×) | 23.4 (5.08×) | 46.3 (5.11×) |
| PQClean clean (`pqclean-clean`) | 9,378 (16.07×) | 32,199 (12.89×) | 3,006 (26.00×) | 6,541 (28.29×) | 27.8 (6.04×) | 55.8 (6.15×) |
| PQClean padded clean (`pqclean-padded-clean`) | 9,384 (16.08×) | 32,304 (12.93×) | 3,006 (26.00×) | 6,542 (28.29×) | 27.8 (6.04×) | 55.6 (6.14×) |

### apple-m4-pro-macos-arm64

Apple M4 Pro, 12 logical (8 performance, 4 efficiency) cores, macOS 15.3, commit `db7c1e5625fc`, 2026-12-05T11:46:13Z. 30 samples after 10 warm-up, fastest of 40 copies; load average 9.31 before, 8.37 after.

Toolchains: zig 0.15.2, cc Apple clang version 16.0.0 (clang-1600.0.26.6), rustc rustc 1.96.0-nightly (e0e95a718 2026-04-04), cmake 4.5.1.

| Implementation | keygen 512 | keygen 1024 | sign 512 | sign 1024 | verify 512 | verify 1024 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| This library (`zig`) | 1,646 | 7,869 | 111 | 200 | 6.82 | 11.7 |
| This library, unhardened (`zig-unhardened`) |  |  | 87.0 (0.78×) | 202 (1.01×) |  |  |
| fn-dsa (Rust) (`fn-dsa`) | 2,755 (1.67×) | 13,347 (1.70×) | 127 (1.15×) | 253 (1.26×) | 12.5 (1.84×) | 24.6 (2.11×) |
| Reference, tree (`falcon-ref-tree`) | 3,990 (2.42×) | 12,164 (1.55×) | 109 (0.98×) | 197 (0.98×) | 11.2 (1.65×) | 23.3 (1.99×) |
| Reference, dyn (`falcon-ref`) | 3,990 (2.42×) | 12,159 (1.55×) | 167 (1.50×) | 332 (1.66×) | 11.2 (1.65×) | 23.5 (2.01×) |
| PQClean aarch64 (`pqclean-aarch64`) | 3,523 (2.14×) | 12,235 (1.55×) | 120 (1.08×) | 239 (1.19×) | 17.3 (2.54×) | 34.5 (2.95×) |
| PQClean padded aarch64 (`pqclean-padded-aarch64`) | 3,542 (2.15×) | 12,086 (1.54×) | 119 (1.07×) | 239 (1.19×) | 17.3 (2.54×) | 35.0 (3.00×) |
| liboqs (`liboqs`) | 3,472 (2.11×) | 11,975 (1.52×) | 107 (0.96×) | 233 (1.17×) | 18.9 (2.77×) | 37.3 (3.19×) |
| liboqs padded (`liboqs-padded`) | 3,500 (2.13×) | 12,051 (1.53×) | 121 (1.09×) | 254 (1.27×) | 18.9 (2.78×) | 39.2 (3.36×) |
| PQClean clean (`pqclean-clean`) | 7,711 (4.68×) | 25,112 (3.19×) | 2,401 (21.61×) | 5,226 (26.11×) | 19.7 (2.89×) | 44.9 (3.85×) |
| PQClean padded clean (`pqclean-padded-clean`) | 7,323 (4.45×) | 24,235 (3.08×) | 2,400 (21.60×) | 5,227 (26.11×) | 22.3 (3.28×) | 44.7 (3.83×) |

<!-- compare-table:end -->

## CI

The `compare` job of the `bench` workflow runs `bench/compare/run --copies 3` on GitHub-hosted
Linux x86_64, Linux arm64 and macOS arm64 and uploads the results and charts as the artifact
`compare-<machine>`. It does not block anything: shared runners are noisy, and a third-party
download that fails is not a failure of this library.
