# Bounded model checking with CBMC

The library as compiled, checked with [CBMC](https://github.com/diffblue/cbmc) on bounded inputs:
the computation of μ against a reference written from the FIPS 206 draft, the signature and
public key decoders against simple reference decoders, and the argument checks of the C ABI.
It complements the Lean model of `formal/` (a specification checked on vectors, with proofs about
the encodings) by looking at the code that ships, with every input of a given size at once.

```sh
scripts/cbmc                         # every harness at the bounds below, a few minutes
scripts/cbmc mu abi                  # some groups: compressed, modq, mu, abi
CBMC_ONLY='keygen' scripts/cbmc abi  # only the runs whose name matches
CBMC_FULL=1 scripts/cbmc abi         # add the C ABI runs on keys of the standard sizes
```

CBMC 6 (`brew install cbmc`, or the `.deb` of a CBMC release; CI pins 6.11.0) and Python 3.
`CBMC_KEEP=1` keeps the work directory: the emitted C, the goto programs, one log per run.

## How

Zig emits the library as C (`zig build-obj -ofmt=c`, ReleaseSafe, x86_64-linux, single-threaded)
from `entry.zig`, the root: it pulls in the C ABI of `src/ffi.zig` and exports a few internal
functions (the decoders and encoders of `src/codec.zig`, `hash.computeMu`). CBMC reads C, not
machine code, so this is the closest it gets to what ships: the same compiler front end and the
same Zig code, lowered by the C backend instead of LLVM. Going through `include/fn_dsa.h` against
the built library is not possible (CBMC needs source), and emitting C keeps every Zig safety check:

- In ReleaseSafe, every bounds check, integer overflow check, `unreachable`, failed
  `std.debug.assert`, `@intCast` out of range and the other safety checks of Zig call the panic
  handler of `entry.zig`, which calls `cbmc_zig_panic`: a failed property in every harness. So
  each run proves that no safety check of the code it reaches can fire, on top of its own
  properties.
- CBMC adds its own checks of the C: every array access and pointer dereference in bounds
  (`--bounds-check --pointer-check --pointer-overflow-check`), no division by zero, no undefined
  shift, no signed overflow; and `--unwinding-assertions`, so a bound too small for a loop is a
  failure, not a silent cut.

Each harness (`harness/*.c`) is linked with the emitted C into a goto program; `scripts/cbmc`
then replaces a few functions (below) with `goto-instrument` and runs `cbmc` with the CaDiCaL
solver.

A proof is vacuous on a branch no input reaches: an assumption or a replaced function that rules
it out makes every property there hold. The harnesses mark the branches that carry the
properties with `REACHABLE` (`harness/common.h`), an assertion that fails by design; a run is
green only when every `REACHABLE` point fails (some input reaches it) and every other property
holds.

## What is proved

### μ (`harness/mu.c`)

`hash.computeMu`, reached through the hash identifier codes of the C ABI (`ffi.hashIdentifier`),
equals a reference written from the FIPS 206 draft:

    μ = SHAKE256(H(vk) || M', 64)
    M' = 0x00 || len(ctx) || ctx || M                (raw message, code 0x00)
    M' = 0x01 || len(ctx) || ctx || OID(PH) || PH(M) (pre-hashed, the DER OID of PH)

with the nine OIDs (2.16.840.1.101.3.4.2.x of SHA-256, SHA-384, SHA-512, SHA-512/256,
SHA3-256, SHA3-384, SHA3-512, SHAKE128, SHAKE256) typed in by hand, and SHAKE256 as a plain
sponge (rate 136, suffix 0x1F, final bit 0x80, little-endian lanes).

The Keccak-f[1600] permutation is replaced, in the library and in the reference, by one recorder
that logs each state it receives and leaves it unchanged. The harness checks that both sponges
log the same states, in the same order, and output the same 64 bytes: they absorbed the same
padded blocks, so with the real permutation they give the same μ. The permutation itself is
outside this proof; the known-answer tests and the Lean model check it.

Bounds: every byte of H(vk), context and message is free. Lengths are fixed per run (symbolic
lengths make the sponge's buffering too slow to unwind): every identifier with a 5-byte context
and a 32-byte message; raw and SHA3-256 with (context, message) lengths (0, 0), (1, 1), (69, 0),
(70, 0), (70, 1), (59, 0), (59, 11), (0, 206), (255, 0) and (255, 200), which put the end of the
input on, just before and just after the 136- and 272-byte block boundaries, and use the longest
context. Lengths not in the list are not covered.

### Compressed signature decoder (`harness/compressed.c`, `harness/compressed_safety.c`)

`codec.compressedDecode` of n coefficients, against a reference that reads the encoding bit by
bit (least significant first: a sign bit, 7 low bits, the high part in unary as zeros ended by a
one):

- it accepts exactly what the reference accepts, with the same coefficients: so a magnitude above
  840, `-0`, an input too short, a nonzero bit after the last coefficient (in the last byte or in
  the padding bytes) are all rejected;
- every accepted coefficient is in [-840, 840];
- canonical: `codec.compressedEncode` of what it accepts, into the same length, gives back the
  input bytes exactly.

Bounds: n = 1, 2, 3, 4 coefficients and every input of at most 2n + 1 bytes (the longest
encoding of a coefficient is 16 bits, so this covers every encoding plus padding). Without the
reference, for n = 16 and 32 and every input of at most 2n + 8 bytes: no out-of-bounds access, no
safety check, coefficients in [-840, 840]. The decoder keeps less than a byte of state between
coefficients, the same code for each; the standard sizes (512 and 1024 coefficients, 625 and
1239 bytes) do not fit in reasonable time (more than 15 minutes for n = 512 safety alone).

### Public key decoder (`harness/modq.c`)

`codec.modqDecode` of n coefficients, against a reference that reads 14-bit fields least
significant bit first: it accepts exactly the inputs of 7n/4 bytes whose fields are all below
q = 12289, returns those fields, and re-encodes (`codec.modqEncode`) to the same bytes.

Bounds: n = 4, 8 and 64, every input of at most 7n/4 + 1 bytes. Each group of 4 coefficients is
decoded from its own 7 bytes by the same code. n = 512 does not finish in reasonable time; the C
ABI runs below check the full-size keys with one free group.

### C ABI (`harness/abi_*.c`)

For every combination of arguments: each buffer NULL (with any length) or a real buffer (with any
length that fits it), storage and scratch NULL, misaligned or aligned, any `logn`, any hash
identifier code, any context length up to 257. The status is the one `include/fn_dsa.h`
documents, in the order the code checks:

- `falcon_signing_key_size`, `falcon_verifying_key_size`, `falcon_signature_size`: the FN-DSA-512
  and FN-DSA-1024 sizes for logn 9 and 10, 0 for each of the 2^32 - 2 other values.
- `falcon_verify`: `INVALID_ARGUMENT` for a NULL buffer with a nonzero length or an unknown hash
  identifier; `INVALID_VERIFYING_KEY` for a key that is not a valid encoding (wrong length, wrong
  header, a coefficient of q or more: the reference `valid_verifying_key`);
  `CONTEXT_TOO_LONG` above 255 bytes; `INVALID_MESSAGE` for external μ not 64 bytes; otherwise
  `OK` or `INVALID_SIGNATURE`, never anything else.
- `falcon_verifying_key_decode` then `falcon_verify_decoded`: the same, plus `ALIGNMENT`,
  `BUFFER_LENGTH` for short storage, and `NOT_DECODED` for storage that holds no key (never
  decoded, or a rejected key).
- `falcon_keygen`: `INVALID_ARGUMENT` for logn other than 9 and 10 or a NULL buffer,
  `ALIGNMENT`, `BUFFER_LENGTH` for a short scratch or keys of the wrong length, otherwise `OK`,
  and then the whole scratch has been wiped (`std.crypto.secureZero` called on all of it).
- `falcon_signing_key_decode`, `falcon_signing_key_to_verifying_key`, `falcon_sign`,
  `falcon_signing_key_clear`, `falcon_sign`, on storage holding any magic word but that of a
  decoded key, with a key of any length and content: `INVALID_SIGNING_KEY` for a key without
  the header of its length (0x59 at 1345 bytes, 0x5A at 2369), otherwise `OK` or
  `INVALID_SIGNING_KEY`; a rejected key and a clear wipe the whole storage; `BUFFER_LENGTH` for
  a verifying key or signature buffer that is not the size of the decoded key's degree; after a
  clear, signing gives `NOT_DECODED`; `CONTEXT_TOO_LONG` and `INVALID_MESSAGE` as for
  verification; otherwise `OK`, `SIGNING_FAILED` or `FAULT_DETECTED`; and on any error once the
  key is found, the signature buffer is entirely zero.

Verifying keys: every key, of any length and content, with the decoder of the body
(`codec.modqDecode`) left to the solver, so a key with the right header at the right length is
accepted or rejected and verification then runs on it (`KEY=0`, in CI). With `CBMC_FULL=1`,
also keys of each degree with the right header, zeros, and any 7 bytes in one group of four
coefficients at any position, through the real decoder, so valid keys and keys with a
coefficient of q or more (`KEY=512`, `KEY=1024`). Not in CI: both `KEY=512` runs pass, in about
ten minutes and up to 15 GB each; the `KEY=1024` runs have not been run to the end. Keys with
every byte free at the standard sizes are not covered (the modq harness covers the decoder on
every body at smaller sizes).

Storage, scratch and wipes: the storage and scratch are Zig globals of the types the C ABI casts
to (`entry.zig`), so CBMC tracks their fields; storage of any content would be a byte array, and
CBMC needs tens of gigabytes to convert a whole decoded key written into one. The decoded-key
storage starts with any magic word but the decoded one, the rest zero; the keygen scratch starts
zero (nothing depends on it). A misaligned pointer points into a small object of its own.

## What is replaced (the trusted base)

Beyond CBMC, CaDiCaL and the Zig C backend, the proofs take these on trust:

| Replaced | By | Where | Covered instead by |
| --- | --- | --- | --- |
| Keccak-f[1600] | the recorder (`mu.c`), any state (`keccak.h`) | mu, abi | known-answer tests, Lean model |
| `hash.computeMu`, `hash.hashVerifyingKey` | any output | abi | the mu harness, known answers |
| `VerifyingKey.verifyMu` | any verdict | abi | known answers, Lean conformance vectors, fuzz tests |
| `codec.modqDecode`, `mq.externalToInternal` | any result, no write | abi, `KEY=0` | the modq harness, the `KEY=512` runs, known answers |
| `SigningKey.init` after its header and length checks (decoding f, g, F, the recomputation of G and h, the basis) | any result, no write | abi | known answers, fuzz tests |
| `SigningKey.signWithSeed` | any result, no write | abi | known answers, the fault tests |
| `keygen.generate` | no write | abi | known answers |
| `std.crypto.secureZero` | `memset`, recording the range | abi | it is a byte loop |

The ABI harnesses therefore prove the argument handling and the plumbing of statuses and buffers
around the cryptography, not the cryptography.

Two rewrites of the emitted C (`scripts/cbmc`):

- `alias.py`: Zig checks that the two ranges of a `@memcpy` do not overlap by comparing pointers;
  between distinct objects C leaves that comparison undefined and CBMC makes it arbitrary, which
  would fire the check on any copy between two buffers. Each comparison becomes true for
  pointers into distinct objects, which never overlap, and stays as it was within one object.
- Names in the emitted C carry numeric suffixes; `scripts/cbmc` finds them with patterns and fails
  if a pattern does not match exactly one function.

## Not proved

- Verification itself (the NTT, hash-to-point, the norm check) for any degree: a run of
  decoding and verification at logn 2 with every key and signature did not finish in 15 minutes,
  the solver stuck on the chains of modular multiplications. Signing and key generation are not
  looked at.
- The decoders at the standard sizes (see the bounds above), and lengths of context and message
  outside the list for μ.
- `falcon_verify_batch`: the library is emitted single-threaded (`-fsingle-threaded`), where
  `src/ffi.zig` does not export it.
- The machine code: the C backend is not the LLVM backend that builds the library, and CBMC's
  C semantics are not the CPU's.
