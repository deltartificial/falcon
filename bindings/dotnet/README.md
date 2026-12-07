# .NET bindings

Namespace `Falcon`, assembly and package `FnDsa` (`Falcon` is taken on NuGet, and an `fn_dsa.dll`
assembly would shadow the native `fn_dsa.dll`), C# over the shared library through
source-generated P/Invoke (`[LibraryImport]`), `Span<byte>` in and out. .NET 10.

```csharp
using Falcon;

var (signingKey, verifyingKey) = SigningKey.Generate(Degree.Falcon512); // seed from RandomNumberGenerator, or Generate(degree, seed)
using (signingKey)
{
    Signature signature = signingKey.Sign("message"u8, "context"u8); // 40 random bytes from RandomNumberGenerator
    verifyingKey.Verify(signature, "message"u8, "context"u8);         // true or false
    signingKey.Sign(destination, digest, default, HashId.Sha256, randomness); // pre-hashed, into a Span<byte>
}
bool[] valid = VerifyingKey.VerifyBatch([new BatchItem(verifyingKey, signature, message)], workers: 0); // every core
using var batch = new Batch(items); // prepared once in native memory: batch.Verify(workers: 0) is one native call
var (signingBytes, verifyingBytes) = SigningKey.GenerateEncoded(Degree.Falcon512, seed); // encoded keys, not decoded
```

`new SigningKey(bytes)` and `new VerifyingKey(bytes)` decode an encoded key (`ToArray()` gives it
back); keys are decoded once into aligned native memory. `Verify` returns `false` for a signature
that does not verify and throws `FalconException` (with its `Status`) for a bad argument. A
`SigningKey` signs one signature at a time and is wiped by `Dispose` (or when collected). A `Batch`
copies the signatures, messages and contexts of its items into native memory and builds the C array
of items once (`VerifyBatch` builds one for a single call), until `Dispose`; `GenerateEncoded`
returns the encoded keys of `Generate` without decoding them.

## Library

The runtime loads `FALCON_LIBRARY` when set, else `libfn_dsa.so`, `libfn_dsa.dylib` or
`fn_dsa.dll` from the application directory or the package's `runtimes/<rid>/native/`. The
project copies the library of `FalconNativeDir` (default: the repository's `zig-out/lib`,
`zig-out/bin` on Windows) next to the assemblies that reference it, and `dotnet pack` puts it in
`runtimes/$(FalconRid)/native/` (default: the SDK's RID; one RID per pack).

```sh
zig build -Doptimize=ReleaseFast            # at the repository root
cd bindings/dotnet
dotnet test --project Falcon.Tests          # vectors, round trips, negatives, batch
dotnet run -c Release --project Falcon.Bench
dotnet pack Falcon -c Release -o ~/feed     # FnDsa.0.0.1.nupkg with runtimes/<rid>/native/
```

From git: clone the repository, build the library, and add
`<ProjectReference Include="path/to/bindings/dotnet/Falcon/Falcon.csproj" />`, or pack into a
local feed (`dotnet nuget add source ~/feed`) and reference `FnDsa`.

`dotnet pack -p:FalconRuntimesDir=DIR` packs every `DIR/<rid>/native/<library>` instead of the one
library of `FalconNativeDir`: the release's `FnDsa.<version>.nupkg` carries linux-x64, linux-arm64,
osx-x64, osx-arm64 and win-x64, cross-compiled by Zig (`scripts/package dotnet`).

## Overhead

Measured again with every binding in [docs/BINDINGS.md](../../docs/BINDINGS.md).

`Falcon.Bench` times the calls of [`bindings/bench.c`](../bench.c) (decoded keys, best of 5
rounds), alternated with it; microseconds per call.

| Call | C ABI | .NET | Overhead |
| --- | --- | --- | --- |
| sign 512 | 100.64 | 105.68 | +5.0 µs (+5.0%) |
| verify 512 | 6.33 | 6.33 | +0.0 µs (+0.0%) |
| sign 1024 | 207.15 | 211.49 | +4.3 µs (+2.1%) |
| verify 1024 | 12.99 | 12.98 | -0.0 µs (-0.1%) |

Apple M4 Pro, .NET 10.0.404, Zig 0.15.2; best of 26 alternated runs on a loaded machine (load
average 7.5): the sign gap is within its run-to-run spread (100 to 125 µs for either side).
