# zig-fn-dsa

Fast, zero-allocation FN-DSA (Falcon, FIPS 206) in Zig, std only.

## Code

- Zig pinned in build.zig.zon (`minimum_zig_version`). Std only: no dependencies, no C.
- No allocator and no randomness source in the library. Callers pass every buffer and every seed:
  32 bytes for key generation, 40 bytes for signing.
- Output is byte-identical to the reference vectors in `vectors/`, written by `tools/ref` from the
  `fn-dsa` crate. Every fast path is checked against them; a change that moves a key or a
  signature is a bug. Never edit a vector by hand: change the generator and regenerate.
- Floating point stays strict IEEE-754: no `@setFloatMode(.optimized)`, no `@mulAdd`. Signing is
  only correct where `f64` is native (aarch64, x86_64).
- Assert arguments, results and invariants. Bounded loops, named constants, whole-word names,
  small functions. Typed errors for bad external input, assertions for broken internal invariants.
- Minimal comments: code names the spec quantity.

## Checks

- `scripts/check` is the gate for every commit: tests in Debug, ReleaseSafe and ReleaseFast,
  cross-builds for x86_64 and aarch64, `zig fmt --check`, and (with cargo) vectors regenerated
  and diffed against `vectors/`.
- `scripts/cbmc` (bounded model checking of the library emitted as C, `formal/cbmc/README.md`)
  and `scripts/cpu-models` (the tests under QEMU with older and smaller CPU models, Linux only)
  run as their own CI jobs.
- `zig build bench -Doptimize=ReleaseFast` for timings. Performance commits carry before and after
  numbers with the CPU.
- Commit messages: `type(scope): summary`, then why.
