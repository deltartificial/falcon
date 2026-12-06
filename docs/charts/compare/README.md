# Comparison charts

Written by `bench/charts --compare` from the latest result of each machine in
`bench/compare/results`, measured by `bench/compare/run` as [COMPARE.md](../../COMPARE.md) describes.
Median time per operation on one thread, lower is better, linear axes from zero. PQClean clean
(emulated floating point) is left out of the axis and its bars are cut.

## apple-m1-max-macos-arm64

Apple M1 Max, 10 logical (8 performance, 2 efficiency) cores, macOS 15.7.4, commit `2edf9ba9ce82`, 2026-12-06T04:16:28Z. 30 samples after 10 warm-up, fastest of 3 copies; load average 6.84 before, 5.09 after.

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
| This library (`zig`) | 1,106 | 5,584 | 118 | 235 | 4.76 | 9.27 |
| This library, unhardened (`zig-unhardened`) |  |  | 110 (0.94×) | 220 (0.94×) |  |  |
| fn-dsa (Rust) (`fn-dsa`) | 3,150 (2.85×) | 16,520 (2.96×) | 154 (1.31×) | 305 (1.30×) | 17.1 (3.59×) | 33.5 (3.61×) |
| Reference, tree (`falcon-ref-tree`) | 4,961 (4.49×) | 15,074 (2.70×) | 136 (1.16×) | 269 (1.14×) | 13.0 (2.73×) | 26.6 (2.87×) |
| Reference, dyn (`falcon-ref`) | 4,944 (4.47×) | 15,056 (2.70×) | 201 (1.71×) | 403 (1.71×) | 13.0 (2.73×) | 26.7 (2.88×) |
| PQClean aarch64 (`pqclean-aarch64`) | 4,640 (4.19×) | 15,950 (2.86×) | 148 (1.26×) | 296 (1.26×) | 21.7 (4.57×) | 42.9 (4.62×) |
| PQClean padded aarch64 (`pqclean-padded-aarch64`) | 4,632 (4.19×) | 15,954 (2.86×) | 148 (1.26×) | 296 (1.26×) | 21.7 (4.56×) | 42.9 (4.63×) |
| liboqs (`liboqs`) | 4,603 (4.16×) | 15,821 (2.83×) | 149 (1.27×) | 299 (1.27×) | 23.4 (4.92×) | 46.3 (5.00×) |
| liboqs padded (`liboqs-padded`) | 4,619 (4.18×) | 15,842 (2.84×) | 150 (1.27×) | 300 (1.27×) | 23.4 (4.92×) | 46.4 (5.00×) |
| PQClean clean (`pqclean-clean`) | 9,403 (8.50×) | 32,399 (5.80×) | 3,009 (25.54×) | 6,548 (27.82×) | 27.8 (5.85×) | 55.8 (6.01×) |
| PQClean padded clean (`pqclean-padded-clean`) | 9,409 (8.51×) | 32,142 (5.76×) | 3,008 (25.53×) | 6,544 (27.80×) | 27.8 (5.84×) | 55.7 (6.01×) |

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
