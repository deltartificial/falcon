# Comparison charts

Written by `bench/charts --compare` from the latest result of each machine in
`bench/compare/results`, measured by `bench/compare/run` as [COMPARE.md](../../COMPARE.md) describes.
Median time per operation on one thread, lower is better, linear axes from zero. PQClean clean
(emulated floating point) is left out of the axis and its bars are cut.

## apple-m1-max-macos-arm64

Apple M1 Max, 10 logical (8 performance, 2 efficiency) cores, macOS 15.7.4, commit `406565bc3b21`, 2026-12-05T18:01:20Z. 30 samples after 10 warm-up, fastest of 5 copies; load average 11.53 before, 10.02 after.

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
| This library (`zig`) | 2,019 | 10,572 | 130 | 260 | 7.60 | 15.2 |
| This library, unhardened (`zig-unhardened`) |  |  | 119 (0.92×) | 238 (0.92×) |  |  |
| fn-dsa (Rust) (`fn-dsa`) | 3,143 (1.56×) | 16,488 (1.56×) | 154 (1.18×) | 306 (1.18×) | 17.1 (2.25×) | 33.6 (2.21×) |
| Reference, tree (`falcon-ref-tree`) | 4,961 (2.46×) | 15,065 (1.43×) | 136 (1.04×) | 270 (1.04×) | 13.0 (1.71×) | 26.6 (1.75×) |
| Reference, dyn (`falcon-ref`) | 4,945 (2.45×) | 15,091 (1.43×) | 201 (1.54×) | 403 (1.55×) | 13.0 (1.71×) | 26.7 (1.75×) |
| PQClean aarch64 (`pqclean-aarch64`) | 4,660 (2.31×) | 15,988 (1.51×) | 148 (1.13×) | 296 (1.14×) | 21.8 (2.86×) | 43.0 (2.82×) |
| PQClean padded aarch64 (`pqclean-padded-aarch64`) | 4,650 (2.30×) | 15,989 (1.51×) | 148 (1.14×) | 297 (1.14×) | 21.7 (2.86×) | 43.0 (2.83×) |
| liboqs (`liboqs`) | 4,623 (2.29×) | 15,830 (1.50×) | 150 (1.15×) | 299 (1.15×) | 23.4 (3.08×) | 46.4 (3.05×) |
| liboqs padded (`liboqs-padded`) | 4,610 (2.28×) | 15,824 (1.50×) | 150 (1.15×) | 299 (1.15×) | 23.5 (3.09×) | 46.4 (3.05×) |
| PQClean clean (`pqclean-clean`) | 9,415 (4.66×) | 32,136 (3.04×) | 3,006 (23.05×) | 6,540 (25.17×) | 27.8 (3.66×) | 55.7 (3.66×) |
| PQClean padded clean (`pqclean-padded-clean`) | 9,396 (4.65×) | 32,119 (3.04×) | 3,002 (23.02×) | 6,548 (25.20×) | 27.8 (3.66×) | 55.8 (3.67×) |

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
