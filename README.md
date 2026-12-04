# falcon

Fast, zero-allocation FN-DSA (Falcon, FIPS 206) in Zig, std only, with a C ABI.
Keys and signatures are byte-identical to the reference vectors; every signature is checked before release.

| Apple M4 Pro, ReleaseFast | Key pair | Sign   | Verify |
| ------------------------- | -------- | ------ | ------ |
| Falcon-512                | 2.2 ms   | 107 µs | 6.4 µs |
| Falcon-1024               | 11.1 ms  | 216 µs | 13 µs  |
