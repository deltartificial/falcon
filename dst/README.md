# Deterministic simulation

`dst/` hammers the library with generated cases. Every input is drawn from one `--seed`, so a
failure reproduces exactly from the line it prints.

```sh
zig build dst -Doptimize=ReleaseSafe -- --seed N [--cases K] [--faults F] [--case I]
                                        [--require-ref] [--ref-every R] [--ref-tool PATH]
scripts/dst-sweep --seeds S [--first F] [--jobs J] -- <dst arguments>   # seeds in parallel
zig build test                    # includes the fuzz tests of dst/fuzz.zig over their corpus
scripts/dst-mutations [NAME...]   # mutation testing, slow: scripts/check only runs --check
```

`scripts/check` runs `scripts/dst-sweep --seeds 4 -- --cases 18 --faults 8` (a few seconds) and
the fuzz tests over their corpus.

The harness is built against its own instance of the library with the `fault_options.enabled`
build option on, which compiles the fault sites of `src/fault.zig` into signing. The exported
`fn_dsa` module, the C libraries, the benchmark and the vector checker are built with it off.

## Cases

Case `I` of seed `N` reads SHAKE256("falcon-dst" || N as u64 LE || I as u32 LE). Consecutive
cases go through every degree, logn 2 to 10, starting at `N mod 9`; each draws a key generation
seed, two 40-byte signing randomness values, a context of 0 to 255 bytes, a hash identifier
(raw, external μ, or one of the nine pre-hash identifiers) and a message (0 to 1024 bytes when
raw, the digest size otherwise).

## Properties

- Keys: the generated signing key decodes (`init` and `decode`), re-encodes to the same bytes,
  `toVerifyingKey` equals the generated verifying key, and the lengths agree.
- Signing: the signature verifies; signing again with the same randomness, or with the decoded
  copy of the key, gives the same bytes; other randomness gives another signature that verifies;
  a wrong buffer length and a context over 255 bytes are refused.
- Rejection: verify refuses 16 sampled single-bit flips of the signature, 8 of the verifying key
  (a flipped header must not even decode), another message, context (bit flip, other length) or
  hash identifier, truncated and zero-extended signatures, wrong signature, verifying key and
  signing key headers (including a flipped kind nibble). At logn 2 and 3 a forgery by chance is
  possible (n = 4 or 8 coefficients): acceptances there are counted, not failed; from logn 4 up
  any acceptance is a failure, with one exception the sweep found (seed 425, case 51): with
  external μ the key's hash does not enter verification, and the verifying key carries h in NTT
  form, so a flipped slot j where NTT(s2) is zero mod q leaves s2·h unchanged and the signature
  stays valid. Such keys are checked to be exactly that and counted as `equivalent keys`.
- Norm walk: from the honest (s1, s2), with s1 recomputed by schoolbook multiplication, the walk
  steps by ±x^i·(g, -f), which keeps s1 + s2·h = c, until the norm is 1/16 above the bound. At
  every step verify must agree with the rule computed in plain integers against its own copy of
  the bound table: |s1| <= 840 and ||(s1, s2)||^2 <= floor(β²).
- Codecs: random vectors with the extreme values drawn often round trip through the compressed,
  trim and mod q codecs; 841 does not encode, -2^(bits-1) does not trim-decode.
- Decoders: random and mutated (bit flips, byte changes, truncation, extension) inputs to
  `VerifyingKey.decode`, `SigningKey.init`, `codec.compressedDecode`, `codec.modqDecode` and
  `codec.trimDecode` must be rejected or decode to values in range that re-encode to the same
  bytes; an accepted signing key must carry the hash of its own verifying key.
- Faults (`--faults F`, F trials per case): one bit flipped at a seeded byte of s2, the sampled
  vector, the encoded signature or the FFT basis, while signing. The outcome must be
  `error.FaultDetected` or `error.SigningFailed` with a zeroed buffer, or a signature that
  verifies under the expected key; anything else fails. After the trials the key must sign as
  before.
- Batch: 24 items from the case (8 single-bit flips of the signature, each with the encoded and
  the decoded key, the honest signature both ways, a truncated key and signature, a context over
  255 bytes, external μ, another context and message) give under `batch.verifyBatch`, with 1, 2
  and 5 workers, exactly the result of verifying each alone.
- Reference (`--require-ref`, every R-th case, default 4): keys and signature are compared with
  the `fn-dsa` crate through `tools/ref/generate --stdin` (a sweep builds it once and passes the
  binary with `--ref-tool`). Without cargo, or with a tool that cannot start, `dst` fails (exit 2)
  rather than skip the cross-check it was asked for.

## Fuzzing

`dst/fuzz.zig` holds `std.testing.fuzz` tests for `VerifyingKey.decode`, `SigningKey.init`, the
codec decoders and `verify` on arbitrary signature bytes (logn 4 to 10; an accepted signature
must be the known honest one). `zig build test` runs them over their corpus. On macOS (aarch64)
Zig 0.15.2's `zig build test --fuzz` does not run: the build runner fails to read the test
binary's debug information (`InvalidElfMagic`, then a crash in `Build/Fuzz.zig`); it is meant for
ELF targets such as Linux.

## Reproducing a failure

A failure prints the seed, the case and the command to rerun that case alone (here with the
norm bound of logn 9 raised by the mutation `verify-norm-bound-raised`):

```
FAIL seed 2 case 5 logn 9: verify accepted at squared norm 34077709, bound 34034726, step 299
reproduce: zig build dst -Doptimize=ReleaseSafe -- --seed 2 --case 5 --faults 8
```

## Results

Apple M4 Pro, ReleaseSafe. Seeds 0 to 255 with the reference, `scripts/dst-sweep --seeds 256 --
--cases 90 --faults 32 --require-ref --ref-every 5`, about a minute:

```
logn 2 to 10: 2560 cases each
signatures 92160, altered inputs rejected 871263, weak-degree acceptances 0, equivalent keys 0
decoder inputs 921600 (accepted and canonical 148742), codec round trips 276480
norm walk steps 5685167, bound crossings 1684101
faults      detected  refused unchanged valid_other not_fired
s2            115020         0        19     69046         0
sampled        20139         0    130832     34102         0
signature     183883         0         0         0         0
basis          16470     27208    128031     12530         0
reference cross-checks 4608
```

Seeds 256 to 1023, `scripts/dst-sweep --first 256 --seeds 768 -- --cases 90 --faults 32`:

```
logn 2 to 10: 7680 cases each
signatures 276480, altered inputs rejected 2613838, weak-degree acceptances 0, equivalent keys 4
decoder inputs 2764800 (accepted and canonical 446296), codec round trips 829440
norm walk steps 17087944, bound crossings 5020855
faults      detected  refused unchanged valid_other not_fired
s2            343472         0       195    208398         0
sampled        60168         0    392521    100344         0
signature     554462         0         0         0         0
basis          49140     81381    383915     37844         0
```

`valid_other` counts signatures that differ from the unfaulted one and verify under the expected
key: a flipped s2 or sampled vector that fails the norm or the encoding makes signing retry with
the next attempt, and a flipped g or G in the basis only feeds s1 (see `docs/HARDENING.md`).
`refused` comes from basis flips that leave every attempt failing.

Mutation testing, `scripts/dst-mutations` (`dst/mutations.txt`, each mutation in a fresh copy,
then `zig build test -Doptimize=ReleaseSafe` and a 4-seed sweep): 18 of 18 killed.

| Mutation                              | Killed by |
| ------------------------------------- | --------- |
| verify-norm-comparison                | tests     |
| verify-norm-bound-raised              | tests     |
| verify-signature-header-ignored       | tests     |
| verify-signature-longer-accepted      | tests     |
| verifying-key-kind-ignored            | tests     |
| signing-key-kind-ignored              | tests     |
| signing-key-hash-check-dropped        | tests     |
| fault-self-check-dropped              | tests     |
| fault-buffer-not-zeroed               | tests     |
| signing-failed-buffer-not-zeroed      | dst (signing failure) |
| hedging-ignores-randomness            | tests     |
| mu-ignores-hash-identifier            | tests     |
| compressed-decode-bound-off-by-one    | tests     |
| compressed-decode-read-past-end       | tests     |
| compressed-decode-minus-zero-accepted | tests     |
| compressed-decode-padding-ignored     | tests     |
| trim-decode-minimum-accepted          | tests     |
| modq-decode-overflow-ignored          | tests     |

Found and fixed in the library: a corrupted basis could make the sampler loop forever, and
`error.SigningFailed` left part of a rejected s2 in the signature buffer (`docs/HARDENING.md`).
