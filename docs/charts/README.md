# Benchmark charts

Written by `bench/charts` from the latest result of each machine in `bench/results`, measured by
`bench/run` as [BENCH.md](../BENCH.md) describes. Time per operation, lower is better; every
native axis is linear from zero. The C ABI bar is the baseline the bindings are compared with.

## apple-m4-pro-macos-arm64

Apple M4 Pro, 12 logical (8 performance, 4 efficiency) cores, macOS 15.3, commit `f7ecf5ffd614`, 2026-12-05T11:19:09Z. 50 samples after 10 warm-up, fastest of 10 copies; load average 11.26 before, 9.86 after.

Toolchains: zig 0.15.2, cc Apple clang version 16.0.0 (clang-1600.0.26.6), rustc rustc 1.96.0-nightly (e0e95a718 2026-04-04), go go version go1.24.0 darwin/arm64, python 3.15.2, node v26.12.1, gradle Gradle 9.8.2, gradle_jvm 27.0.1.0.3 (Homebrew 27.0.1.0.3), kotlin 2.5.0, swift Apple Swift version 6.0.3 (swiftlang-6.0.3.1.10 clang-1600.0.30.1), ruby ruby 2.6.10p210 (2022-04-12 revision 67958) [universal.arm64e-darwin24], dotnet 10.0.404, java openjdk version "17.0.17" 2025-10-21.

![Key generation](apple-m4-pro-macos-arm64/keygen.svg)

![Signing](apple-m4-pro-macos-arm64/sign.svg)

![Verification](apple-m4-pro-macos-arm64/verify.svg)

![Batch verification, per signature](apple-m4-pro-macos-arm64/batch-verify.svg)

![WebAssembly over native](apple-m4-pro-macos-arm64/wasm.svg)

Median µs per operation:

| Harness | keygen 512 | keygen 1024 | sign 512 | sign 1024 | verify 512 | verify 1024 | batch-verify 512 | batch-verify 1024 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Zig | 2,257 | 10,494 | 142 | 311 | 8.69 | 19.2 | 2.19 | 4.44 |
| Zig, unhardened |  |  | 144 | 284 |  |  |  |  |
| C ABI | 2,362 | 11,256 | 155 | 311 | 5.75 | 19.1 | 2.40 | 4.59 |
| Rust | 2,438 | 11,155 | 156 | 312 | 9.57 | 19.1 | 2.19 | 4.48 |
| Go (cgo) | 2,356 | 11,257 | 156 | 314 | 9.70 | 19.3 | 2.54 | 5.03 |
| .NET | 2,337 | 10,114 | 141 | 280 | 8.64 | 17.2 | 2.19 | 3.90 |
| Java (JNI) | 2,125 | 11,242 | 143 | 312 | 10.1 | 19.6 | 2.36 | 4.64 |
| Kotlin (JNI) | 2,352 | 10,716 | 158 | 313 | 10.1 | 17.7 | 2.74 | 5.23 |
| Node (N-API) | 2,339 | 11,204 | 157 | 313 | 9.62 | 19.2 | 2.52 | 4.66 |
| Python (ctypes) | 2,345 | 11,222 | 160 | 316 | 11.0 | 20.6 | 2.30 | 4.62 |
| Ruby (fiddle) | 1,416 | 10,990 | 105 | 285 | 11.2 | 18.7 | 2.25 | 4.13 |
| Node (WebAssembly) | 3,870 | 16,354 | 358 | 694 | 12.3 | 22.3 |  |  |
