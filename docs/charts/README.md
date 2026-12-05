# Benchmark charts

Written by `bench/charts` from the latest result of each machine in `bench/results`, measured by
`bench/run` as [BENCH.md](../BENCH.md) describes. Time per operation, lower is better; every
native axis is linear from zero. The C ABI bar is the baseline the bindings are compared with.

## apple-m4-pro-macos-arm64

Apple M4 Pro, 12 logical (8 performance, 4 efficiency) cores, macOS 15.3, commit `e4ce406fc93e`, 2026-12-05T10:49:14Z. 50 samples after 10 warm-up, fastest of 20 copies; load average 8.8 before, 7.1 after.

Toolchains: zig 0.15.2, cc Apple clang version 16.0.0 (clang-1600.0.26.6), rustc rustc 1.96.0-nightly (e0e95a718 2026-04-04), go go version go1.24.0 darwin/arm64, python 3.15.2, node v26.12.1, gradle Gradle 9.8.2, gradle_jvm 27.0.1.0.3 (Homebrew 27.0.1.0.3), kotlin 2.5.0, swift Apple Swift version 6.0.3 (swiftlang-6.0.3.1.10 clang-1600.0.30.1), ruby ruby 2.6.10p210 (2022-04-12 revision 67958) [universal.arm64e-darwin24], dotnet 10.0.404, java openjdk version "17.0.17" 2025-10-21.

![Key generation](apple-m4-pro-macos-arm64/keygen.svg)

![Signing](apple-m4-pro-macos-arm64/sign.svg)

![Verification](apple-m4-pro-macos-arm64/verify.svg)

![Batch verification, per signature](apple-m4-pro-macos-arm64/batch-verify.svg)

![WebAssembly over native](apple-m4-pro-macos-arm64/wasm.svg)

Median µs per operation:

| Harness | keygen 512 | keygen 1024 | sign 512 | sign 1024 | verify 512 | verify 1024 | batch-verify 512 | batch-verify 1024 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Zig | 1,399 | 6,723 | 94.0 | 187 | 5.78 | 11.5 | 0.92 | 2.04 |
| Zig, unhardened |  |  | 86.1 | 170 |  |  |  |  |
| C ABI | 1,443 | 7,312 | 98.2 | 210 | 6.00 | 13.0 | 1.11 | 2.28 |
| Rust | 1,590 | 7,623 | 106 | 211 | 6.49 | 13.0 | 1.14 | 1.99 |
| Go (cgo) | 1,631 | 7,538 | 106 | 204 | 6.57 | 12.5 | 1.29 | 2.19 |
| .NET | 1,622 | 7,764 | 96.7 | 222 | 6.56 | 13.7 | 1.33 | 2.43 |
| Java (JNI) | 1,523 | 7,389 | 98.8 | 203 | 6.56 | 12.8 | 1.36 | 2.37 |
| Kotlin (JNI) | 1,574 | 7,422 | 102 | 204 | 6.06 | 12.8 | 1.46 | 2.55 |
| Node (N-API) | 1,587 | 7,436 | 107 | 203 | 6.53 | 12.5 | 1.17 | 2.05 |
| Python (ctypes) | 1,626 | 7,532 | 108 | 205 | 6.79 | 13.3 | 2.27 | 3.12 |
| Ruby (fiddle) | 1,648 | 7,496 | 109 | 207 | 7.57 | 13.6 | 2.59 | 3.66 |
| Node (WebAssembly) | 2,578 | 11,631 | 273 | 522 | 8.79 | 18.8 |  |  |
