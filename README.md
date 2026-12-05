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

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
