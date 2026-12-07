# Cross-language benchmark

One harness per language under `bench/<language>/`, all following the contract below, so that the
same work is timed the same way through the Zig API, the C ABI and every binding. `bench/run`
builds and runs them and writes the results; `bench/charts` draws them
([charts/README.md](charts/README.md)). The comparison with other Falcon implementations, timed the
same way, is in [COMPARE.md](COMPARE.md).

```sh
bench/run                                  # build, run each harness once, write bench/results
bench/run --copies 5                       # noisy machine: fastest of 5 copies of each line
bench/run --only c,rust,python --no-build  # what is already built
bench/run --pin 2                          # Linux: taskset -c 2 for every harness
bench/charts                               # docs/charts from the latest result of each machine
```

## Harnesses

| Name | Directory | What it calls |
| --- | --- | --- |
| `zig` | `bench/zig` | the Zig API (`falcon.generate`, `SigningKey.sign`, `VerifyingKey.verify`, `batch.verifyBatch`) |
| `zig-unhardened` | `bench/zig` | the same, signing only, against a build that skips the check of every signature (below) |
| `c` | `bench/c` | the C ABI of `zig-out/lib/libfn_dsa.a` |
| `rust` | `bench/rust` | the `zig-fn-dsa` crate, linked with the same `libfn_dsa.a` (`FALCON_LIB_DIR`) |
| `go` | `bench/go` | the cgo package of `bindings/go` |
| `python` | `bench/python` | the ctypes package of `bindings/python` |
| `node` | `bench/node/native.mjs` | `bench/node/addon.c`, an N-API addon over the C ABI (the repository has no native Node binding; this is the thinnest one) |
| `node-wasm` | `bench/node/wasm.mjs` | the WebAssembly package of `bindings/node`, `zig-out/wasm/fn_dsa.wasm` |
| `java` | `bench/java` | the JNI binding of `bindings/java` (Gradle composite build) |
| `kotlin` | `bench/kotlin` | the Kotlin extensions of `bindings/java/falcon-kotlin` |
| `swift` | `bench/swift/FalconBench` | the package of `bindings/swift` |
| `ruby` | `bench/ruby` | the fiddle binding of `bindings/ruby` |
| `dotnet` | `bench/dotnet` | the `FnDsa` project of `bindings/dotnet` (`LibraryImport`) |

Every harness uses the binding's public API as an application would, through the fastest path
that API offers for the work timed, so that each row does the work of the C row:

| Operation | Path timed |
| --- | --- |
| `keygen` | the encoded keys, as `falcon_keygen` returns them: Rust, C, Zig and the N-API addon; `keygen_encoded` (Python, Ruby), `GenerateKeyEncoded` (Go), `KeyPair.generateEncoded` (Java), `encodedKeyPair` (Kotlin), `SigningKey.generateEncoded` (Swift), `SigningKey.GenerateEncoded` (.NET), `keygenEncoded` (WebAssembly) |
| `sign`, `verify` | keys decoded once: the `SigningKey` and `VerifyingKey` of every native binding; the `Signer` and `Verifier` of the WebAssembly package |
| `batch-verify` | the array of items built once, then one call per sample: C, Zig, Rust (`BatchItem` is the C item), and `Batch` (Python, Ruby, Java, Kotlin, Swift, .NET); Go's `VerifyBatch` and the N-API addon build it at every call |

The one-shot paths do more than the C call, and are not what the rows time: key generation that
returns decoded keys (`keygen` in Python and Ruby, `GenerateKey`, `KeyPair.generate`, the others)
also decodes the signing key (about 120 KiB of storage) and the verifying key; the WebAssembly
`SigningKey` keeps only the encoded key, so each signature decodes it and wipes it, and its
`VerifyingKey` decodes the key at each verification; `verify_batch` and the other one-call batch
functions copy or pin the items at every call. The first results,
`bench/results/apple-m4-pro-macos-arm64/e4ce406fc93e.jsonl`, timed those paths for key generation,
WebAssembly signing and verification, and batch verification (before and after:
[BINDINGS.md](BINDINGS.md#overhead)).

## Contract

Arguments, all optional, in pairs:

| Argument | Default | Meaning |
| --- | --- | --- |
| `--params 512\|1024\|all` | `all` | parameter sets, FN-DSA-512 (logn 9) then FN-DSA-1024 (logn 10) |
| `--iterations N` | 30 | timed samples per operation |
| `--warmup N` | 3 | untimed samples before them (`bench/run` passes 10) |
| `--threads N` | 0 | workers of batch verification, 0 for one per CPU (`bench/run` passes the CPU count) |

Operations, in this order for each parameter set. A sample times a fixed batch of calls; the
time per operation is the sample's time over the batch size.

| Operation | Batch | Each call |
| --- | ---: | --- |
| `keygen` | 1 | a key pair from the seed `LE64(k)` padded with zeros to 32 bytes, `k` = 0, 1, 2, ... over warm-up and timed samples |
| `sign` | 16 | the message `message` (7 ASCII bytes), empty context, raw, randomness `LE64(k)` padded to 40 bytes, `k` = 0, 1, 2, ... |
| `verify` | 128 | the reference signature (below) of `message` |
| `batch-verify` | 512 | one batch call over 512 items: message `LE64(i)` (8 bytes) signed with randomness `LE64(i)`, the decoded verifying key, empty context, raw, `--threads` workers |

The key of every operation but `keygen` is generated from the seed `00 01 02 ... 1f`. The
reference signature is that of `message` with randomness `LE64(0)`.

Every harness checks the work it times, outside the timed region: the last signature of each sign
sample verifies, every verification and every batch result is valid, and the reference
signature verifies. Any failure exits non-zero. Signing is deterministic in the seed and the
randomness, so every harness prints the same `check`, the FNV-1a 32 of the reference signature;
`bench/run` fails when two harnesses disagree.

Output: one JSON object per line on stdout, nothing else; diagnostics go to stderr.

```json
{"lang":"c","op":"sign","logn":9,"iterations":30,"batch":16,"threads":1,"median_ns":91234.5,"min_ns":90012.3,"ops_per_s":10960.8,"check":"e1ddccb7"}
```

| Field | Meaning |
| --- | --- |
| `lang` | harness name |
| `op` | `keygen`, `sign`, `verify` or `batch-verify` |
| `logn` | 9 or 10 |
| `iterations`, `batch` | timed samples and calls per sample |
| `threads` | 1, or the `--threads` of `batch-verify` |
| `median_ns`, `min_ns` | median and minimum over the samples, nanoseconds per operation (per signature for `batch-verify`) |
| `ops_per_s` | 10^9 / `median_ns` |
| `check` | `sign` only: FNV-1a 32 of the reference signature, 8 hex digits |

## The unhardened row

`SigningKey.sign` verifies every signature before it releases it ([HARDENING.md](HARDENING.md)).
`zig-unhardened` times signing without that check, to show what it costs. It is the `bench/zig`
harness built by `zig build bench-harness` against a private instance of the library whose
comptime option `fault_options.unhardened` is set; every other build (the module, the C ABI, the
WebAssembly library, the tests) sets it to false, so the check cannot be skipped through any API.
The option and fault injection are exclusive (a comptime assertion in `src/fault.zig`).

## bench/run

1. Builds the library (`zig build -Doptimize=ReleaseFast`, the native CPU), the Zig harnesses
   (`zig build bench-harness`) and every harness whose toolchain is on the PATH, into
   `bench/build` (ignored by git). A harness whose tools are missing is skipped; with `--strict`
   (CI) one that fails to build is an error. `--no-build` runs what is already built.
2. Takes a lock file (`$TMPDIR/falcon-bench.lock`, `--lock`), so that two runs on one machine do
   not time each other.
3. Runs the harnesses one after the other, `--copies N` times (each copy runs every harness, so
   drift spreads over all of them), with `taskset -c CPUS` when `--pin CPUS` is given (Linux).
   For each line it keeps the copy with the lowest median (`min_ns` is the minimum over all
   copies): on a shared or loaded machine, the fastest copy is the one least disturbed.
4. Writes `bench/results/<machine>/<commit>.jsonl` and `<commit>.machine.json`: CPU, cores, OS,
   load average before and after, the arguments and the toolchain versions. `<machine>` comes
   from the CPU and the OS unless `--machine` names it; `<commit>` ends in `-dirty` for a
   modified tree.

On macOS nothing pins a thread to a performance core: a harness may run on an efficiency core
when the machine is busy, which `--copies` mitigates. The `bench` workflow runs `bench/run
--copies 3` on GitHub-hosted Linux x86_64 and arm64, macOS arm64 and Windows x86_64 and uploads
the results and charts as artifacts; shared runners compare languages on one runner, not
runners with each other.

## bench/charts

Python standard library only. For the latest result of each machine in `bench/results` it writes
`docs/charts/<machine>/{keygen,sign,verify,batch-verify}.svg` (native harnesses, linear axes from
zero, 512 and 1024 side by side on one axis), `wasm.svg` (WebAssembly time over C ABI time) and
`docs/charts/README.md` with the machine description and the table of medians.
