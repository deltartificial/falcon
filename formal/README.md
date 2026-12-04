# Lean 4 model of FN-DSA verification

An executable specification of verification, written from the mathematics in Lean 4 (core only:
no Mathlib, no Batteries), run on the library's vectors and with a few proved properties of its
encodings. It is a second, independent reading of what `src/verify.zig` accepts.

```sh
cd formal
lake build        # the model, the proofs and the checker
lake exe check    # run the model on ../vectors (or: lake exe check DIRECTORY)
```

The toolchain is pinned in `lean-toolchain`; install it with
[elan](https://github.com/leanprover/elan). `scripts/check` runs both commands when `lake` is
on the path (skipped otherwise, required in CI on Linux; `FALCON_FORMAL=0` skips it).

## The model

| File | Content |
| --- | --- |
| `Falcon/Params.lean` | `q = 12289`, degrees `n = 2^logn` (2 to 10), sizes, `β²` |
| `Falcon/Bits.lean` | little-endian bit strings, byte packing |
| `Falcon/Keccak.lean` | Keccak-f[1600] (round constants and rotations computed from FIPS 202), SHAKE256, SHA3-256 |
| `Falcon/Ring.lean` | `Z_q[x]/(x^n + 1)`: schoolbook negacyclic product, centred representatives, the evaluation map at the roots of `x^n + 1` and its inverse |
| `Falcon/Codec.lean` | modq (14 bits, canonical), compressed (sign, 7 low bits, unary high part, bound 840, `-0` rejected, zero padding), trim |
| `Falcon/Hash.lean` | `SHAKE256(vk)`, `mu` (context, raw or pre-hashed with the hash OID), hash-to-point (`w < 61445`, `w mod q`) |
| `Falcon/Verify.lean` | key and signature headers, `s1 = c - s2·h`, the acceptance rule, `verify` and `verifyMu` |
| `Falcon/Keys.lean` | signing key decoding, to recompute `ĥ = ntt g / ntt f` |
| `Falcon/Proofs.lean` | the theorems below |
| `Check.lean` | `lake exe check` |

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

## Not covered

* Proofs about verification itself (that the model and `src/verify.zig` agree on every input):
  the agreement is tested on the vectors and altered inputs only.
* Keccak, hash-to-point, the NTT-domain format of `h` and the ring arithmetic are tested, not
  proved (no proof that `intt` inverts `ntt`, or that the evaluation map is a ring isomorphism).
* Trim encoding: tested only.
* Key generation (NTRU solving, the Gaussian sampling of `f` and `g`), signing (fast Fourier
  sampling, floating point, the Gaussian sampler) and `bulk.txt` are not modelled.
* Constant-time behaviour, memory safety, and the C ABI.
