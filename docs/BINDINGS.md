# Bindings

Every binding calls the C ABI of [ABI.md](ABI.md), except the WebAssembly package, which runs the
same library compiled to `wasm32-freestanding`. Each one installs from git or from the packages of
a release ([RELEASE.md](RELEASE.md)); `tests/install/run BINDING` (from git) and
`tests/install/run BINDING --release DIR` (from the packages in `DIR`) install it as below and run a
consumer that generates a key, signs and verifies, as the `install` and `release` workflows do on
Linux, macOS and Windows.

| Binding | From git | From a release |
| --- | --- | --- |
| [Rust](../bindings/rust) | `zig-fn-dsa = { git = "https://github.com/deltartificial/zig-fn-dsa" }`: `zig-fn-dsa-sys` builds the library with Zig | `zig-fn-dsa-sys-<v>.crate` carries the Zig sources (Zig still builds them); `zig-fn-dsa-<v>.crate` |
| [Go](../bindings/go) | a clone, `go generate` in `bindings/go`, then `replace` the module with it | `go get .../bindings/go@vX.Y.Z` (tag `bindings/go/vX.Y.Z`) with `-tags falcon_external` and the C archive `falcon-<v>-<target>.tar.gz` |
| [Python](../bindings/python) | `pip install "git+https://github.com/deltartificial/zig-fn-dsa#subdirectory=bindings/python"` (Zig on the PATH) | `fndsa-<v>-py3-none-<platform>.whl`: manylinux 2.17 x86_64 and aarch64, macOS 11.0 x86_64 and arm64, Windows x86_64 |
| [Node and browsers](../bindings/node) | a clone, `npm run build && npm pack` in `bindings/node`, `npm install` of the tarball | `fn-dsa-wasm-<v>.tgz`, any platform |
| [Java and Kotlin](../bindings/java) | `includeBuild("path/to/falcon/bindings/java")` in `settings.gradle.kts`, or `gradle publishToMavenLocal` | `fn-dsa-java-<v>.jar` (`falcon_jni` for linux-x86_64, linux-aarch64, macos-x86_64, macos-aarch64, windows-x86_64) and `falcon-kotlin-<v>.jar` |
| [Swift](../bindings/swift) | a clone, `bindings/swift/build-native`, then `.package(path: "path/to/falcon/bindings/swift")` | `falcon-swift-<v>.xcframework.zip`: `.binaryTarget(name: "CFalcon", url:, checksum:)` (macOS, arm64 and x86_64) under a copy of `Sources/FnDsa` |
| [Ruby](../bindings/ruby) | a clone, `rake native && gem build fndsa.gemspec` in `bindings/ruby`, `gem install` of the gem | `fndsa-<v>-<platform>.gem`: x86_64-linux-gnu, aarch64-linux-gnu, x86_64-darwin, arm64-darwin, x64-mingw-ucrt |
| [.NET](../bindings/dotnet) | a clone, `zig build -Doptimize=ReleaseFast`, `dotnet pack bindings/dotnet/Falcon -o feed`, `dotnet add package FnDsa --source feed` | `FnDsa.<v>.nupkg` with `runtimes/{linux-x64,linux-arm64,osx-x64,osx-arm64,win-x64}/native/` |
| [Solidity](../solidity) | the sources of `solidity/src` | `falcon-solidity-<v>.tar.gz`: `src/` and the README |

Native builds of the bindings honour two variables: `FALCON_ZIG`, the zig binary (default `zig`,
version in `build.zig.zon`), and `FALCON_ZIG_JOBS`, passed to zig as `-j<N>` to bound its
concurrent jobs. They apply to `zig-fn-dsa-sys/build.rs`, `go generate` (`bindings/go/zigbuild.go`),
`setup.py`, `npm run build`, the Gradle build, `bindings/swift/build-native` and `rake native`;
the .NET project takes the library of a `zig build`.

Windows: the Rust (`zig-fn-dsa-sys/build.rs` maps no Windows target), Go and Swift bindings are not
built there; the others are, from git and from a release.

## Overhead

The cross-language benchmark of [BENCH.md](BENCH.md) (`bench/run`) times key generation, signing,
verification and batch verification through each binding with one contract; its charts are in
[charts/README.md](charts/README.md).

### Fast paths, before and after

The first results (`bench/results/apple-m4-pro-macos-arm64/e4ce406fc93e`) showed per-call costs in
the bindings themselves: Python and Ruby rebuilt the C array of a batch item by item at every call
(2.3 and 2.6 µs per signature against 1.1 µs for the C ABI), Ruby copied every argument of a
verification, the WebAssembly package decoded and wiped the 120 KiB signing key at each signature
and the verifying key at each verification, and key generation in most bindings decoded both keys.
The bindings now offer, and the harnesses time ([BENCH.md](BENCH.md#harnesses)):

| Binding | Added |
| --- | --- |
| Python | `Batch(items)`, `batch.verify(workers)`; `keygen_encoded(seed, degree)`; `verify_batch` writes the item array by column |
| Ruby | `Falcon::Batch.new(items)`, `#verify(workers:)`; `Falcon.keygen_encoded`; no copy of empty arguments, functions bound without a splat wrapper |
| WebAssembly | `Signer` (`signingKey.signer()`) and `Verifier` (`verifyingKey.verifier()`): a key decoded once into linear memory until `free()`; `keygenEncoded(degree, seed)` |
| Java, Kotlin | `Batch(items)`, `batch.verify(workers)` (Kotlin `toBatch()`, `verifyAll`), the item table built once by the JNI shim; `KeyPair.generateEncoded`, `encodedKeyPair` |
| Swift | `Batch(items)`, `batch.verify(workers:)`; `SigningKey.generateEncoded` |
| .NET | `Batch(items)` (`IDisposable`), `batch.Verify(workers)`; `SigningKey.GenerateEncoded` |
| Go | `GenerateKeyEncoded`; `VerifyBatch` still pins the items at each call |

Every one-shot API is unchanged and returns the same bytes. Median µs per operation, before
(`0da2153d6082`) and after (`f7ecf5ffd614`), `bench/run` with 50 samples after 10 warm-up and the
fastest of 10 copies, the copies of the two trees alternated in one session; Apple M4 Pro, macOS
15.3, the toolchains of the result files (Ruby 2.6.10 for the Ruby row):

| Harness | keygen 512 | keygen 1024 | sign 512 | sign 1024 | verify 512 | verify 1024 | batch-verify 512 | batch-verify 1024 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| C ABI | 2,309 → 2,362 | 11,188 → 11,256 | 155 → 155 | 311 → 311 | 9.57 → 5.75 | 19.1 → 19.1 | 2.38 → 2.40 | 4.46 → 4.59 |
| Rust | 2,340 → 2,438 | 10,657 → 11,155 | 156 → 156 | 272 → 312 | 9.55 → 9.57 | 17.2 → 19.1 | 2.20 → 2.19 | 4.47 → 4.48 |
| Go | 2,402 → 2,356 | 10,865 → 11,257 | 156 → 156 | 284 → 314 | 9.70 → 9.70 | 19.2 → 19.3 | 2.54 → 2.54 | 4.79 → 5.03 |
| Python | 2,400 → 2,345 | 10,722 → 11,222 | 144 → 160 | 316 → 316 | 9.89 → 11.0 | 20.6 → 20.6 | 4.05 → 2.30 | 6.37 → 4.62 |
| N-API addon | 2,362 → 2,339 | 10,810 → 11,204 | 143 → 157 | 283 → 313 | 8.66 → 9.62 | 17.3 → 19.2 | 2.46 → 2.52 | 4.69 → 4.66 |
| WebAssembly | 3,830 → 3,870 | 16,604 → 16,354 | 404 → 358 | 751 → 694 | 14.6 → 12.3 | 26.2 → 22.3 |  |  |
| Java | 2,261 → 2,125 | 10,784 → 11,242 | 95.3 → 143 | 312 → 312 | 6.06 → 10.1 | 17.8 → 19.6 | 3.12 → 2.36 | 4.58 → 4.64 |
| Kotlin | 2,202 → 2,352 | 9,798 → 10,716 | 142 → 158 | 257 → 313 | 9.12 → 10.1 | 16.2 → 17.7 | 3.09 → 2.74 | 4.00 → 5.23 |
| Ruby | 2,168 → 1,416 | 9,238 → 10,990 | 133 → 105 | 262 → 285 | 9.48 → 11.2 | 17.3 → 18.7 | 3.46 → 2.25 | 4.91 → 4.13 |
| .NET | 1,967 → 2,337 | 9,281 → 10,114 | 129 → 141 | 256 → 280 | 7.89 → 8.64 | 15.7 → 17.2 | 1.65 → 2.19 | 3.01 → 3.90 |

The machine was loaded throughout (load average 9 to 13 on 12 cores, other jobs running), so a
harness ran on performance or efficiency cores by chance: the C ABI itself moved from 9.6 to
5.8 µs on verify 512, and differences under about 10% in one cell, or a binding faster than C,
are placement, not the binding. What stands out of that noise:

- Batch verification: Python 4.05 → 2.30 µs and Ruby 3.46 → 2.25 µs per signature at degree
  512, now at the C ABI's 2.4 µs measured beside them (Java 3.12 → 2.36); at degree 1024 Python
  6.37 → 4.62 and Ruby 4.91 → 4.13 against 4.5 µs for C.
- WebAssembly: a `Signer` signs 11% faster at degree 512 (404 → 358 µs) and 8% at 1024; a
  `Verifier` verifies 16% faster (14.6 → 12.3 µs). Decoding the key was about a tenth of a
  signature: WebAssembly still signs about 2.3 times slower than the C ABI, which is the code
  V8 runs for the floating-point arithmetic of signing, not the wrapper. The module is built with
  simd128; without it signing is about 6% slower, with the same signatures (the vectors pass both
  ways).
- Key generation: decoding both keys is a small part of a key generation (in WebAssembly, about
  40 µs against 3.8 ms at degree 512), inside the noise here; the encoded-only paths make the rows
  the same work as the C row.
- Ruby verification: a separate alternated loop of `verify` (Ruby 2.6 and 3.4, 5000 calls, best
  of 20) measured about 1 µs less per call; most of what remains is fiddle's own cost per call
  (about 0.6 µs for a function of one integer argument, GVL released) and the conversion of each
  String argument to a pointer (about 0.15 µs each).

All sign rows print the same checksums before and after (`e1ddccb7` at degree 512, `d997b0f5` at
1024). The table below is an earlier, separate measurement.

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
  at each signature (a `SigningKey` keeps only the encoded key; a `Signer` does not, see above).

.NET, Java and Ruby ran their benchmarks (`dotnet run -c Release --project Falcon.Bench`,
`gradle :falcon:bench`, `ruby -Ilib bench.rb`), which time the loop of `bench.c`. Rust, Go, Python
and Node have no such benchmark in the repository (`cargo run --release --example bench` compares
with `fn-dsa`, `go test -bench .` and `npm run bench` sign with fixed randomness): the loop of
`bench.c` was written in each for this table. The binding READMEs keep their own earlier
measurements, from other sessions and loads.
