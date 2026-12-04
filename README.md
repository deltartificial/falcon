# falcon

Fast, zero-allocation FN-DSA (Falcon, FIPS 206) in Zig, std only, with a C ABI.
Keys and signatures are byte-identical to the reference vectors; every signature is checked before release.

| Apple M4 Pro, ReleaseFast | Key pair | Sign   | Verify |
| ------------------------- | -------- | ------ | ------ |
| Falcon-512                | 1.6 ms   | 102 µs | 6.2 µs |
| Falcon-1024               | 8.1 ms   | 203 µs | 12 µs  |
