# Comparison charts

Written by `bench/charts --compare` from the latest result of each machine in
`bench/compare/results`, measured by `bench/compare/run` as [COMPARE.md](../../COMPARE.md) describes.
Median time per operation on one thread, lower is better, linear axes from zero. PQClean clean
(emulated floating point) is left out of the axis and its bars are cut.

## apple-m1-max-macos-arm64

Apple M1 Max, 10 logical (8 performance, 2 efficiency) cores, macOS 15.7.4, commit `6101e65d41c0`, 2026-12-06T11:53:37Z. 30 samples after 10 warm-up, fastest of 3 copies; load average 1.88 before, 3.26 after.

Toolchains: zig 0.15.2, cc Apple clang version 17.0.0 (clang-1700.4.4.1), rustc rustc 1.101.0-nightly (3e92e1a2d 2026-11-01), cmake 4.4.4.

Implementations:

- fn-dsa: crates.io fn-dsa 0.4.0, RUSTFLAGS -C target-cpu=native
- pqclean: https://github.com/PQClean/PQClean 0586a824fc0d49df0b6b6e9179d8d15d06d0974f
- liboqs: https://github.com/open-quantum-safe/liboqs 0.16.0 (5a1a854b0dc9f2141bdc771c555ee60c37950183), OQS_DIST_BUILD=OFF, OQS_OPT_TARGET=auto
- falcon-ref: https://falcon-sign.info/Falcon-impl-20211101.zip sha256 d9f982bd825b9903b57b686d6d26018dac173a1dff09f224cc39302f9d85a595
- c_flags: -O3 -mcpu=native

![Key generation](apple-m1-max-macos-arm64/keygen.svg)

![Signing](apple-m1-max-macos-arm64/sign.svg)

![Verification](apple-m1-max-macos-arm64/verify.svg)

Median µs per operation (ratio to this library):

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

## apple-m4-pro-macos-arm64

Apple M4 Pro, 12 logical (8 performance, 4 efficiency) cores, macOS 15.3, commit `db7c1e5625fc`, 2026-12-05T11:46:13Z. 30 samples after 10 warm-up, fastest of 40 copies; load average 9.31 before, 8.37 after.

Toolchains: zig 0.15.2, cc Apple clang version 16.0.0 (clang-1600.0.26.6), rustc rustc 1.96.0-nightly (e0e95a718 2026-04-04), cmake 4.5.1.

Implementations:

- fn-dsa: crates.io fn-dsa 0.4.0, RUSTFLAGS -C target-cpu=native
- pqclean: https://github.com/PQClean/PQClean 0586a824fc0d49df0b6b6e9179d8d15d06d0974f
- liboqs: https://github.com/open-quantum-safe/liboqs 0.16.0 (5a1a854b0dc9f2141bdc771c555ee60c37950183), OQS_DIST_BUILD=OFF, OQS_OPT_TARGET=auto
- falcon-ref: https://falcon-sign.info/Falcon-impl-20211101.zip sha256 d9f982bd825b9903b57b686d6d26018dac173a1dff09f224cc39302f9d85a595
- c_flags: -O3 -mcpu=native

![Key generation](apple-m4-pro-macos-arm64/keygen.svg)

![Signing](apple-m4-pro-macos-arm64/sign.svg)

![Verification](apple-m4-pro-macos-arm64/verify.svg)

Median µs per operation (ratio to this library):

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
