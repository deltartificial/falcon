# Bindings

Every binding calls the C ABI of [ABI.md](ABI.md), except the WebAssembly package, which runs the
same library compiled to `wasm32-freestanding`. Each one installs from git or from the packages of
a release ([RELEASE.md](RELEASE.md)); `tests/install/run BINDING` (from git) and
`tests/install/run BINDING --release DIR` (from the packages in `DIR`) install it as below and run a
consumer that generates a key, signs and verifies, as the `install` and `release` workflows do on
Linux, macOS and Windows.

| Binding | From git | From a release |
| --- | --- | --- |
| [Rust](../bindings/rust) | `falcon = { git = "https://github.com/deltartificial/falcon" }`: `falcon-sys` builds the library with Zig | `falcon-sys-<v>.crate` carries the Zig sources (Zig still builds them); `falcon-<v>.crate` |
| [Go](../bindings/go) | a clone, `go generate` in `bindings/go`, then `replace` the module with it | `go get .../bindings/go@vX.Y.Z` (tag `bindings/go/vX.Y.Z`) with `-tags falcon_external` and the C archive `falcon-<v>-<target>.tar.gz` |
| [Python](../bindings/python) | `pip install "git+https://github.com/deltartificial/falcon#subdirectory=bindings/python"` (Zig on the PATH) | `fndsa-<v>-py3-none-<platform>.whl`: manylinux 2.17 x86_64 and aarch64, macOS 11.0 x86_64 and arm64, Windows x86_64 |
| [Node and browsers](../bindings/node) | a clone, `npm run build && npm pack` in `bindings/node`, `npm install` of the tarball | `falcon-wasm-<v>.tgz`, any platform |
| [Java and Kotlin](../bindings/java) | `includeBuild("path/to/falcon/bindings/java")` in `settings.gradle.kts`, or `gradle publishToMavenLocal` | `falcon-java-<v>.jar` (`falcon_jni` for linux-x86_64, linux-aarch64, macos-x86_64, macos-aarch64, windows-x86_64) and `falcon-kotlin-<v>.jar` |
| [Swift](../bindings/swift) | a clone, `bindings/swift/build-native`, then `.package(path: "path/to/falcon/bindings/swift")` | `falcon-swift-<v>.xcframework.zip`: `.binaryTarget(name: "CFalcon", url:, checksum:)` (macOS, arm64 and x86_64) under a copy of `Sources/Falcon` |
| [Ruby](../bindings/ruby) | a clone, `rake native && gem build fndsa.gemspec` in `bindings/ruby`, `gem install` of the gem | `fndsa-<v>-<platform>.gem`: x86_64-linux-gnu, aarch64-linux-gnu, x86_64-darwin, arm64-darwin, x64-mingw-ucrt |
| [.NET](../bindings/dotnet) | a clone, `zig build -Doptimize=ReleaseFast`, `dotnet pack bindings/dotnet/Falcon -o feed`, `dotnet add package FnDsa --source feed` | `FnDsa.<v>.nupkg` with `runtimes/{linux-x64,linux-arm64,osx-x64,osx-arm64,win-x64}/native/` |
| [Solidity](../solidity) | the sources of `solidity/src` | `falcon-solidity-<v>.tar.gz`: `src/` and the README |

Native builds of the bindings honour two variables: `FALCON_ZIG`, the zig binary (default `zig`,
version in `build.zig.zon`), and `FALCON_ZIG_JOBS`, passed to zig as `-j<N>` to bound its
concurrent jobs. They apply to `falcon-sys/build.rs`, `go generate` (`bindings/go/zigbuild.go`),
`setup.py`, `npm run build`, the Gradle build, `bindings/swift/build-native` and `rake native`;
the .NET project takes the library of a `zig build`.

Windows: the Rust (`falcon-sys/build.rs` maps no Windows target), Go and Swift bindings are not
built there; the others are, from git and from a release.

## Overhead

The cross-language benchmark of [BENCH.md](BENCH.md) (`bench/run`) times key generation, signing,
verification and batch verification through each binding with one contract; its charts are in
[charts/README.md](charts/README.md). The table below is an earlier, separate measurement.

Microseconds per call of [`bindings/bench.c`](../bindings/bench.c), the C ABI baseline, and of the
same calls through each binding: decoded keys, message "message", empty context, raw, signing
randomness changed at every call, best of 5 rounds of 2000 signatures and 10000 verifications. All
link the same `zig build -Doptimize=ReleaseFast` library (this CPU). Each binding ran alternated
with `bench.c` in the same session; the C column is the median of those runs.

| Binding | sign 512 | verify 512 | sign 1024 | verify 1024 |
| --- | --- | --- | --- | --- |
| C ABI (`bench.c`) | 91.3 | 5.60 | 182.9 | 11.47 |
| Rust | 93.5 (+2.2, +2.4%) | 5.60 (+0.00) | 187.1 (+4.2, +2.3%) | 11.47 (+0.00) |
| Go (cgo) | 93.9 (+2.6, +2.8%) | 5.67 (+0.07, +1.3%) | 187.7 (+4.8, +2.6%) | 11.56 (+0.09, +0.8%) |
| .NET (`LibraryImport`) | 93.3 (+2.0, +2.2%) | 5.60 (+0.00) | 186.8 (+3.9, +2.1%) | 11.47 (+0.00) |
| Java (JNI) | 93.7 (+2.4, +2.6%) | 5.71 (+0.11, +2.0%) | 187.6 (+4.7, +2.6%) | 11.59 (+0.12, +1.0%) |
| Python (ctypes) | 95.2 (+3.9, +4.3%) | 6.48 (+0.88, +15.7%) | 189.8 (+6.9, +3.8%) | 12.36 (+0.89, +7.8%) |
| Ruby (fiddle) | 96.4 (+5.1, +5.6%) | 6.79 (+1.19, +21.2%) | 191.2 (+8.3, +4.5%) | 12.67 (+1.20, +10.5%) |
| Swift | see below | | | |
| WebAssembly (Node 26) | 242 (2.7x) | 8.66 (1.5x) | 484 (2.6x) | 17.41 (1.5x) |

Apple M4 Pro, macOS 15.3, Zig 0.15.2; Rust 1.96 nightly, Go 1.24.0, .NET 10.0.404, OpenJDK 27
(Gradle's JVM), Python 3.15.2, Ruby 2.6.10, Node 26.12.1. Not an idle machine: load average 4.5 to
5 on 12 cores during the runs; repeated runs agreed within 0.3 µs on sign and 0.02 µs on verify.

- The cost of a call shows in verify: none for Rust and .NET, about 0.1 µs for cgo and JNI, about
  0.9 µs for ctypes and 1.2 µs for fiddle (argument conversion).
- Every binding signs about 2% slower than `bench.c`, Rust included, whose call is the C call with
  no copy; the gap is the same in each, so it is the C program's (code placement, inlining of the
  loop) more than the bindings'.
- Swift is not measured here (SwiftPM does not build on this machine); its README measured +2.9 µs
  on sign 512 and +0.02 µs on verify 512 (Apple M4 Pro, Swift 6.0.3, best of 6 alternated runs).
- The WebAssembly package is the library compiled to wasm32 (simd128) and run by V8, not a binding
  of the native library: the ratio is the cost of WebAssembly plus, for signing, decoding the key
  at each signature (a `SigningKey` keeps only the encoded key).

.NET, Java and Ruby ran their benchmarks (`dotnet run -c Release --project Falcon.Bench`,
`gradle :falcon:bench`, `ruby -Ilib bench.rb`), which time the loop of `bench.c`. Rust, Go, Python
and Node have no such benchmark in the repository (`cargo run --release --example bench` compares
with `fn-dsa`, `go test -bench .` and `npm run bench` sign with fixed randomness): the loop of
`bench.c` was written in each for this table. The binding READMEs keep their own earlier
measurements, from other sessions and loads.
