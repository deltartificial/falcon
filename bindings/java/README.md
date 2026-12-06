# Java and Kotlin bindings

Package `falcon` over the C ABI through JNI (Java 17 or later): a small C shim,
`falcon/src/main/c/falcon_jni.c`, linked by `zig cc` with `libfn_dsa.a` into one library,
`falcon_jni`, bundled in the jar. Module `falcon-kotlin` adds Kotlin defaults, destructuring and
`verifyAll`.

```java
import falcon.*;

KeyPair pair = KeyPair.generate(Degree.FALCON_512); // seed from SecureRandom, or generate(degree, seed)
Signature signature = pair.signingKey().sign(message, context, HashId.RAW); // 40 random bytes from SecureRandom
pair.verifyingKey().verify(signature, message, context, HashId.RAW); // true or false
pair.signingKey().sign(digest, context, HashId.SHA256, randomness); // pre-hashed, explicit randomness
List<BatchItem> items = List.of(new BatchItem(pair.verifyingKey(), signature, message, context, HashId.RAW));
boolean[] valid = Falcon.verifyBatch(items, 0); // {true}, on every core
Batch batch = new Batch(items); // prepared once: batch.verify(0) is one native call, no copy
KeyPair.Encoded encoded = KeyPair.generateEncoded(Degree.FALCON_512, seed); // encoded keys, not decoded
```

```kotlin
import falcon.Degree
import falcon.kotlin.*

val (signingKey, verifyingKey) = keyPair(Degree.FALCON_1024)
val signature = signingKey.sign(message, context = context)
verifyingKey.verify(signature, message, context = context)
listOf(batchItem(verifyingKey, signature, message, context)).verifyAll()
val batch = items.toBatch() // batch.verifyAll(workers = 0), again and again
val (signingBytes, verifyingBytes) = encodedKeyPair(Degree.FALCON_512, seed)
```

`new SigningKey(bytes)` and `new VerifyingKey(bytes)` decode an encoded key once (`toBytes()` gives
it back); `verify` returns false for a signature that does not verify and throws
`FalconException` (with its `status()`) for a bad argument. A `SigningKey` holds 120 KiB of
native memory, signs one signature at a time and is wiped by `close()` or when collected. A `Batch`
copies the signatures, contexts and messages of its items into one direct buffer and has the shim
build the C array of items once, so that `verify` is one JNI call that copies nothing in
(`Falcon.verifyBatch` builds a `Batch` for one call); `KeyPair.generateEncoded` returns the encoded
keys of `KeyPair.generate` without decoding them.

## Build and link

Gradle (Kotlin DSL) runs `zig build -Doptimize=ReleaseFast --prefix falcon/build/zig` at the
repository root, then `zig cc -shared` on the shim and `libfn_dsa.a` with the JDK's headers, into
the jar's `falcon/native/<os>-<arch>/` (`macos`, `linux` or `windows`; `x86_64` or `aarch64`).
At run time the library is the file of the `falcon.library` system property, else the jar's for
the platform (extracted to a temporary file), else `falcon_jni` from `-Djava.library.path`.

```sh
cd bindings/java
gradle test                     # JUnit against vectors/, from Java and Kotlin
gradle :falcon:bench            # sign and verify, as bindings/bench.c
gradle publishToMavenLocal      # io.github.deltartificial.falcon:falcon and :falcon-kotlin
gradle build -PzigCpu=baseline  # a jar for any CPU of the architecture (default: native)
gradle jar -PfalconPlatforms=linux-x86_64,linux-aarch64,macos-x86_64,macos-aarch64,windows-x86_64
```

`FALCON_ZIG` names the zig binary and `FALCON_ZIG_JOBS` bounds its jobs (`-j`). With
`-PfalconPlatforms`, Zig cross-compiles the shim and the library for each platform listed (baseline
CPU, glibc 2.17, macOS 11.0) with the JDK's `jni.h` and the definitions of
`falcon/src/main/c/cross/jni_md.h`, into one jar: the release's `fn-dsa-java-<version>.jar`.

From git, clone the repository and either publish to Maven Local as above or include the build in
`settings.gradle.kts`: `includeBuild("path/to/falcon/bindings/java")`, then depend on
`io.github.deltartificial.falcon:falcon:0.0.1` (or `falcon-kotlin`). A jar built without
`-PfalconPlatforms` carries the library of the platform it was built on; the release's jar carries
all five ([docs/BINDINGS.md](../../docs/BINDINGS.md)). Java 22 and later warn on `System.load` unless the application
runs with `--enable-native-access=ALL-UNNAMED`.

## Overhead

Measured again with every binding in [docs/BINDINGS.md](../../docs/BINDINGS.md).

`gradle :falcon:bench` times the calls of [`bindings/bench.c`](../bench.c) (decoded keys,
"message", empty context, raw; best of 5 rounds after a JIT warm-up), in µs per call:

| Call | C ABI | Java | Overhead |
| --- | --- | --- | --- |
| sign 512 | 91.33 | 100.51 | +9.2 µs (+10.1%) |
| verify 512 | 5.60 | 6.26 | +0.7 µs (+11.8%) |
| sign 1024 | 189.19 | 200.90 | +11.7 µs (+6.2%) |
| verify 1024 | 12.16 | 12.40 | +0.2 µs (+2.0%) |

Apple M4 Pro, OpenJDK 17.0.17, Zig 0.15.2, ReleaseFast; best of 3 runs alternated with `bench.c` and
the other bindings on a loaded machine. Sign gaps are mostly noise (the C baseline alone
ranged from 91 to 97 µs on sign 512); the cost per call is a JNI transition and pinned arrays: under 1 µs, as verify shows.
