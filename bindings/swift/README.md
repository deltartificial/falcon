# Swift bindings

SwiftPM package `Falcon` over the C ABI, linking `libfalcon.a` statically through the `CFalcon`
system library target. Swift 6, macOS 13 or later, iOS 14 or later (through the XCFramework) and
Linux; no Foundation in the library.

```swift
import Falcon

let (signingKey, verifyingKey) = try SigningKey.generate(degree: .falcon512) // seed: 32 bytes, SystemRandomNumberGenerator when omitted
let signature = try signingKey.sign(Array("message".utf8), context: Array("context".utf8)) // 40 random bytes
try verifyingKey.verify(signature, message: Array("message".utf8), context: Array("context".utf8)) // true or false
try signingKey.sign(digest, hashID: .sha256, randomness: randomness) // pre-hashed, explicit randomness

let valid = verifyBatch([BatchItem(key: verifyingKey, signature: signature, message: message)], workers: 0) // [true], on every core
let batch = Batch(items) // prepared once: batch.verify(workers: 0) is one native call, no copy
let (signingBytes, verifyingBytes) = try SigningKey.generateEncoded(degree: .falcon512, seed: seed) // not decoded
```

`SigningKey(bytes)` and `VerifyingKey(bytes)` decode an encoded key (`.bytes` gives it back);
`verify` returns `false` for a signature that does not verify and throws `FalconError` (one case
per status) for a bad argument. A `SigningKey` holds 120 KiB, signs one signature at a time and is
wiped by `clear()` or on deinit. A `Batch` copies the inputs into one buffer and builds the C array
of items once; `verifyBatch` builds one for a single call. `generateEncoded` returns the encoded
keys of `generate` without decoding them.

## Linking

`build-native` runs `zig build -Doptimize=ReleaseFast` at the repository root into `.native/`
(on macOS for macOS 13 and this CPU) and keeps only `libfalcon.a`; the package links it with
`-L .native/lib` (plus `-lpthread -lm` on Linux) and reads `include/falcon.h` in place. SwiftPM
takes packages from the root of a repository only, so use a clone as a local dependency; versions
come from the repository's tags.

```sh
bindings/swift/build-native   # FALCON_ZIG: the zig binary, FALCON_ZIG_JOBS: zig's -j
cd bindings/swift
swift test                    # Swift Testing: vectors, round trips, negatives, batch
swift run -c release falcon-bench
```

```swift
.package(path: "../falcon/bindings/swift") // after build-native in the clone
```

Releases ship `falcon-swift-<version>.xcframework.zip`: `CFalcon.xcframework`, the static library
with `falcon.h` and its module map for macOS 11.0 (`macos-arm64_x86_64`), iOS 14.0 devices
(`ios-arm64`) and the iOS 14.0 simulator (`ios-arm64_x86_64-simulator`), all cross-compiled by Zig
without the Apple SDKs. A package can take it as `.binaryTarget(name: "CFalcon", url: "<release
URL>", checksum: "<its SHA-256, in the release notes>")` and build `Sources/Falcon/Falcon.swift` in a
target depending on it. There is no `Package.swift` at the repository root:
[docs/RELEASE.md](../../docs/RELEASE.md) says why.

## iOS

`FALCON_XCFRAMEWORK=1` makes `CFalcon` the `CFalcon.xcframework` in this directory instead of the
library of `build-native`, so that Xcode builds the package, its tests included, for iOS
(`falcon-bench`, a command-line tool, stays with `build-native`):

```sh
scripts/package build dist swift      # at the repository root; Zig and lipo
unzip dist/falcon-swift-*.xcframework.zip -d bindings/swift
cd bindings/swift
FALCON_XCFRAMEWORK=1 xcodebuild test -scheme Falcon-Package -destination 'platform=iOS Simulator,name=iPhone 16'
```

CI (`.github/workflows/ios.yml`) checks the platform and minimum iOS of each library with `otool`,
links the package for an iOS device and runs every test on the iOS simulator, arm64 and x86_64: the
known answers, the vectors and the conformance vectors of `vectors/formal`, byte for byte as on
macOS and Linux. iOS 14.0 runs on every device iOS 13 did and is the first with an arm64 simulator.

## Overhead

With every binding in [docs/BINDINGS.md](../../docs/BINDINGS.md).

`falcon-bench` times the calls of [`bindings/bench.c`](../bench.c) (decoded keys, "message", empty
context, raw; best of 5 rounds), both linked against the same `libfalcon.a`, best of 6 alternating
runs, µs per call:

| Call | C ABI | Swift | Overhead |
| --- | --- | --- | --- |
| sign 512 | 115.83 | 118.73 | +2.9 µs (+2.5%) |
| verify 512 | 7.09 | 7.11 | +0.02 µs (+0.3%) |
| sign 1024 | 233.74 | 229.62 | -4.1 µs (-1.8%) |
| verify 1024 | 14.54 | 14.56 | +0.02 µs (+0.1%) |

Apple M4 Pro, Swift 6.0.3, Zig 0.15.2. Differences of a few percent are within run-to-run noise:
the binding adds the array of the signature and nothing else per call.
