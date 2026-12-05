# falcon

Fast, zero-allocation FN-DSA (Falcon, FIPS 206) in Zig, std only, with a C ABI.
Keys and signatures are byte-identical to the reference vectors; every signature is checked before release.

> [!WARNING]
> Experimental and not audited. No third party has reviewed this code; FIPS 206 is still a draft.
> Do not rely on it to protect anything of value yet.

| Apple M1 Max (64 GB), ReleaseFast | Key pair | Sign   | Verify |
| --------------------------------- | -------- | ------ | ------ |
| Falcon-512                        | 2.2 ms   | 131 µs | 7.6 µs |
| Falcon-1024                       | 11.0 ms  | 263 µs | 14.9 µs |

`zig build bench -Doptimize=ReleaseFast`, one thread.

The same keys and signatures, byte for byte, on x86_64 and arm64, Linux, macOS and Windows, with
and without AVX and FMA: the fixed vectors of `vectors/` and fresh ones from the `fn-dsa`
reference crate at every push ([vectors/README.md](vectors/README.md#random-seed-vectors)).

Signing time does not depend on the key as far as dudect sees: |t| = 1.3 (Falcon-512) and 1.4
(Falcon-1024) over a million signatures, against 20.9 for a planted leak of 0.3 %
([docs/TIMING.md](docs/TIMING.md)). A statistical test, not a proof.

Against other implementations on the same M1 Max, same seeds, one thread ([docs/COMPARE.md](docs/COMPARE.md)):

| Median, µs | Key pair 512 | Sign 512 | Verify 512 | Key pair 1024 | Sign 1024 | Verify 1024 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| This library | 2,019 | 130 | 7.6 | 10,572 | 260 | 15.2 |
| fn-dsa 0.4.0 (Rust) | 3,143 | 154 | 17.1 | 16,488 | 306 | 33.6 |
| Falcon reference C, `sign_tree` | 4,961 | 136 | 13.0 | 15,065 | 270 | 26.6 |
| PQClean aarch64 | 4,660 | 148 | 21.8 | 15,988 | 296 | 43.0 |
| liboqs 0.16.0 | 4,623 | 150 | 23.4 | 15,830 | 299 | 46.4 |

This library verifies every signature before releasing it; the others do not.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
