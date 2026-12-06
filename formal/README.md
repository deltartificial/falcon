# Lean 4 model of FN-DSA verification

An executable specification of verification, written from the mathematics in Lean 4 (core only:
no Mathlib, no Batteries), run on the library's vectors and with a few proved properties of its
encodings. It is a second, independent reading of what `src/verify.zig` accepts, and the source
of conformance vectors (`vectors/formal`) that every implementation is checked against.

```sh
cd formal
lake build        # the model, the proofs, the checker and the generator
lake exe check    # run the model on ../vectors (or: lake exe check DIRECTORY)
lake exe gen      # write ../vectors/formal (or: lake exe gen VECTORS OUTPUT), about 20 s
```

The toolchain is pinned in `lean-toolchain`; install it with
[elan](https://github.com/leanprover/elan). `scripts/check` runs both commands when `lake` is
on the path, then regenerates `vectors/formal` into a temporary directory and diffs it (skipped
without `lake`, required in CI on Linux; `FALCON_FORMAL=0` skips it).

## The model

| File | Content |
| --- | --- |
| `Falcon/Params.lean` | `q = 12289`, degrees `n = 2^logn` (2 to 10), sizes, `β²` |
| `Falcon/Bits.lean` | little-endian bit strings, byte packing |
| `Falcon/Keccak.lean` | Keccak-f[1600] (round constants and rotations computed from FIPS 202), SHAKE256, SHA3-256 |
| `Falcon/Ring.lean` | `Z_q[x]/(x^n + 1)`: schoolbook negacyclic product, centred representatives, the evaluation map at the roots of `x^n + 1` and its inverse |
| `Falcon/Codec.lean` | modq (14 bits, canonical), compressed (sign, 7 low bits, unary high part, bound 840, `-0` rejected, zero padding), trim |
| `Falcon/Hash.lean` | `SHAKE256(vk)`, `mu` (context, raw or pre-hashed with the hash OID), hash-to-point (`w < 61445`, `w mod q`) |
| `Falcon/Verify.lean` | key and signature headers, `s1 = c - s2·h`, the acceptance rule, `verify` and `verifyMu` (both for any rule: `verifyWith`, `verifyMuWith`) |
| `Falcon/Keys.lean` | signing key decoding, to recompute `ĥ = ntt g / ntt f` |
| `Falcon/Proofs.lean` | the theorems below |
| `Falcon/Departures.lean` | the plain rule, where the implementations depart from it, and what is proved about it |
| `Falcon/Lattice.lean` | not specification: builds signatures from a signing key for `lake exe gen` |
| `Falcon/Hex.lean` | hex and ASCII for the vector files |
| `Check.lean` | `lake exe check` |
| `Gen.lean` | `lake exe gen` |

Two points of the library's formats the model makes explicit:

* The verifying key does not hold the coefficients of `h` but its NTT representation: the values
  `h(ψ^(2·rev(j)+1))` for `j < n`, where `ψ = 7^(1024/n)` is a primitive `2n`-th root of unity
  modulo `q` and `rev` reverses `logn` bits (`Ring.ntt`). The model decodes them and
  interpolates `h` (`Ring.intt`) before the schoolbook product.
* Bit strings are little-endian: bytes are read least significant bit first, and a field's least
  significant bit comes first.

The acceptance rule is the library's: `‖(s1, s2)‖² ≤ β²`, and in addition every `|s1_i| ≤ 840`
(the library's norm saturates otherwise) and `s2 ≠ 0` (its overflow check fires when
`‖s2‖² = 0`). The proof `norms_fit` shows no other 32-bit overflow can occur.

## Proved (`Falcon/Proofs.lean`, for every length)

* modq: `decode ∘ encode = id` on coefficients in `[0, q)`, length a multiple of 4
  (`modqDecode_modqEncode`); every decoded coefficient is below `q` (`modqDecode_lt`); any 14-bit
  field `≥ q` makes decoding fail (`modqDecode_rejects`); the decoder accepts only canonical
  encodings, `encode ∘ decode = id` on what it accepts (`modqEncode_modqDecode`).
* compressed: `decode ∘ encode = id` for coefficients in `[-840, 840]` that fit the length
  (`compressedDecode_compressedEncode`); the decoder accepts only canonical encodings
  (`compressedEncode_compressedDecode`: `-0`, a magnitude above 840, a nonzero padding bit or any
  other non-canonical string is rejected); it returns `n` coefficients in `[-840, 840]`
  (`compressedDecode_bound`).
* hash-to-point: `61445 = 5q` is the largest multiple of `q` not above `2^16`; `w ↦ (w mod q,
  w / q)` is a bijection from `[0, 61445)` onto `[0, q) × [0, 5)` (`accepted_word_split`,
  `accepted_word_of_split`), so each coefficient value has exactly 5 accepted words; samples are
  below `q`.
* arithmetic: `7^1024 ≡ -1 (mod q)` (`root_order`, by kernel evaluation), so `7` has order 2048;
  the centred representative lies in `[-(q-1)/2, (q-1)/2]` and is congruent to its input;
  `1024 · 840² < 2^30` (`norms_fit`); the sizes of the standard degrees.
* Supporting lemmas on bit strings (`Falcon/Bits.lean`): packing and unpacking bytes, reading
  fixed-width fields.

The build checks, with `#guard_msgs`, that the main theorems use only Lean's standard axioms
(`propext`, `Classical.choice`, `Quot.sound`): no `sorry`, no `native_decide`.

## Tested (`lake exe check`, about 15 s)

On every degree present (logn 2 to 10):

* the 18 signatures of `verify.txt`, the 90 known answer signatures of `kat_signatures.bin` and
  the 90 of `extra_signatures.bin` (contexts up to 252 bytes, raw and SHA3-256 pre-hashed
  messages, as `vectors/README.md` describes) verify, also through `verifyMu` with the computed
  `mu`;
* for each of these 198, these are rejected: another context, an empty context, another message,
  the other hash identifier, a 256-byte context, a flipped bit in the header, the nonce, the
  first, middle and last body byte, a truncated and an extended signature, another `s2` with a
  valid encoding, a flipped bit in the key and a key with another header;
* round trips against the library's bytes: modq re-encoding of every verifying key, compressed
  re-encoding of every signature body, trim re-encoding of the 108 signing keys (the 90 of `signing_keys.bin`, the 18 of
  `keygen.txt`), `ntt (intt ĥ) =
  ĥ`;
* from each of these signing keys: `ĥ = ntt g / ntt f`
  encodes to a verifying key whose SHAKE256 equals the one in the signing key, equals
  `keygen.txt`'s, and satisfies `f · h = g` with the schoolbook product; SHA3-256(signing key ∥
  verifying key ∥ signature) equals the digest in `kat.txt` for all 90 known answers;
* Keccak: FIPS 202 known answers for SHA3-256 and SHAKE256.

About 4400 checks in all.

## Conformance vectors (`lake exe gen`, `vectors/formal`)

`vectors/formal/lognL.txt`, one file per degree (logn 2 to 10), one case per line (format in
`vectors/README.md`). Every verdict is computed by the model alone: `verdict` is `verifyBytes` of
`Falcon/Departures.lean` (decode the key, then `verify`; an error is a rejection), `plain` the
plain rule (norm bound only), `evm` the EVM verifiers' entry points (`evmVerifyBytes`: the
library with their departures), `reason` the first check that fails. The generator checks that
`reason` and `verdict` agree. Deterministic: `scripts/check` regenerates and diffs.

The inputs, per degree (144 cases; 138 for logn 2 and 3, 1284 in all, 433 accepted):

| Kind | Cases | Verdict |
| --- | --: | --- |
| the 10 known answer and 10 extra signatures of `vectors/` | 20 | accept |
| every hash identifier of the C ABI (raw, SHA-2, SHA-3, SHAKE), right digest length | 10 | accept |
| the same with a digest one byte short or long (the length is not checked: the digest is the message) | 9 | accept |
| a signature verified under another identifier (raw, same-length OIDs) | 4 | reject |
| contexts of 0, 1 and 255 bytes | 3 | accept |
| 255-byte context truncated to 254, 256 bytes, altered or empty context, altered or truncated message | 6 | reject |
| external mu (also with a context, which is not used) | 2 | accept |
| external mu of 63, 65 and 0 bytes, altered, with a 256-byte context | 5 | reject |
| `‖(s1, s2)‖² = β²` exactly / `β² + 1` | 2 | accept / reject |
| `s1_0 = ±840` / `s1_0 = ±841` with `‖(s1, s2)‖² ≤ β²` (logn ≥ 4) | 4 | accept / reject, plain accept |
| `s2_0 = ±840` (logn ≥ 4) | 2 | accept |
| `s2` with ±841, `-0`, a nonzero first or last padding bit, an all-zero body; `s2 = 0` | 7 | reject |
| altered nonce | 1 | reject |
| every other signature header with the same high or low nibble | 30 | reject |
| every other key header with the same high or low nibble | 30 | reject |
| signature and key truncated, extended, empty | 6 | reject |
| a value of `ĥ` set to `q - 1` (valid key), `q`, `2^14 - 1` (invalid key) | 3 | reject |

The signatures the reference generator never produces are built from the known answer signing key
0 of each degree (`Falcon/Lattice.lean`), with the secret basis `(g, -f), (G, -F)` (`G` from
`fG - gF = q`): Babai rounding of `(c, 0)`, then moves `s ± x^a·b` that keep `s1 + s2·h ≡ c`, to
shorten the vector, to land exactly on a target norm (single moves and pairs of moves, random steps
otherwise) or to drive one coefficient to a value. The nonce is
`SHAKE256("formal" ∥ logn ∥ attempt ∥ name)`, the next attempt when a search fails. This is not
FN-DSA signing (no Gaussian sampling; such signatures leak the key) and is only used on the
published test keys. Not built: the ±840 and ±841 cases for logn 2 and 3, where `840² > β²`
(`small_bounds`); nothing else is left out.

Consumers (every verdict must match; an error or exception is a rejection):

* Zig: `zig build test` (`src/verify.zig`), every degree;
* C ABI: `zig build test-ffi` (`tests/ffi/test_formal.c`, static and shared library): logn 9 and
  10 as the model; every case of the other degrees rejected (the ABI decodes no such key);
* Rust (`bindings/rust/zig-fn-dsa/tests/formal.rs`, also through `verify_batch`, and the `fn-dsa`
  reference crate on the cases where the model returns no error, the crate asserting on those), Go
  (`bindings/go/formal_test.go`), Python (`bindings/python/tests/test_formal.py`, also
  `verify_batch`), Node/WebAssembly (`bindings/node/test/formal.test.js`), Java
  (`bindings/java/falcon/src/test/java/falcon/FormalTest.java`; the Kotlin API wraps it), Swift
  (`bindings/swift/Tests/FnDsaTests/FormalTests.swift`), Ruby (`bindings/ruby/test/test_formal.rb`),
  .NET (`bindings/dotnet/Falcon.Tests/FormalTests.cs`): logn 9 and 10;
* Solidity: `solidity/test/FormalVectors.t.sol`, logn 9 (`FNDSA512`) and 10 (`FNDSA1024`)
  through `verify`, `verifyPrehashed` and `verifyMu`, against the `evm` column.

No implementation disagreed with the model on any case.

## Departures (`Falcon/Departures.lean`)

The plain rule (`plainAcceptable`): accept iff `‖(s1, s2)‖² ≤ β²`. Where the implementations
differ, and what is proved:

* **The library's rule** (`acceptable`: `src/verify.zig`, the C ABI, the bindings, the EVM
  verifiers and the `fn-dsa` reference crate) also rejects `|s1_i| > 840` and `s2 = 0`.
  * It only rejects more: `acceptable_eq` (the rule is the plain rule and the two extra
    conditions), `verify_plain` (library accepts ⇒ plain accepts), `verifyWith_error` (the same
    errors under any rule).
  * `|s1_i| > 840` changes a verdict only if `‖s1‖² ≥ 841²` (`s1_departure_norm`): never for
    logn 2 and 3, where `β² < 841²` (`small_bounds`, `s1_departure_none_small`); for logn 9 and
    10 one coefficient then holds more than 2 % and 1 % of `β²` (`s1_departure_share`). The cases
    `s1-plus-841` and `s1-minus-841` are such signatures (library: reject, plain: accept).
    *Argued only*: a signer that samples `s1_i` from the FN-DSA Gaussian (σ = 165.74 and 168.39)
    without resampling on this bound produces one with probability about `2·10^-4` (512) and
    `6·10^-4` (1024) per signature; the library's signer and the reference crate resample, so
    their signatures are never affected.
  * `s2 = 0` changes a verdict only for signatures that bind no key: with `s2 = 0`,
    `s1 = c - 0·h` whatever `h` is (`computeS1_zero`), so the plain rule gives every key of the
    degree the same verdict (`plainVerifyMu_zero`). *Argued only*: for a uniform `c`, at least
    half of its coefficients would need `|c_i| ≤ 370` for `‖c‖² ≤ β²` (logn 9 and 10),
    probability below `2^-500` (union bound).
* **Supported degrees**: the C ABI and the bindings decode keys of logn 9 and 10 only
  (`abiDegrees`). `restricted degrees` (reject a key whose header is not in `degrees`, otherwise
  `verifyBytes`) never accepts what the library rejects (`restricted_sound`) and is the library
  on the supported degrees (`restricted_agrees`).
* **The EVM verifiers** (`solidity/`, `evmVerifyBytes`): logn 9 and 10, `false` instead of an
  error, a pre-hashed digest only of its hash's length (`digestLength`; the library takes any
  length: the `hash-*-length-*` cases are accepted by the library, rejected here), and external
  mu through `verifyMu`, which has no context argument (the case `external-mu-context-256`,
  refused by the library for its context, is accepted here). Outside external mu they only
  reject more (`evm_sound`); external mu is the library with an empty context
  (`evm_externalMu`).
* **Interfaces**: with identifier `0xFE` the message is `mu` and the context is not used, only
  its length checked (`verify_externalMu`); a pre-hashed message is the digest itself, whose
  length the library, the C ABI and the bindings do not check against the hash function
  (definition of `computeMu`).

## Not covered

* Proofs about verification itself (that the model and `src/verify.zig` agree on every input):
  the agreement is tested on the vectors, altered inputs and `vectors/formal` only.
* Keccak, hash-to-point, the NTT-domain format of `h` and the ring arithmetic are tested, not
  proved (no proof that `intt` inverts `ntt`, or that the evaluation map is a ring isomorphism).
* Trim encoding: tested only.
* Key generation (NTRU solving, the Gaussian sampling of `f` and `g`), signing (fast Fourier
  sampling, floating point, the Gaussian sampler) and `bulk.txt` are not modelled.
* Constant-time behaviour (tested statistically only: `docs/TIMING.md`), memory safety, and the C ABI.
