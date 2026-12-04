# Fault hardening

## Threat

A fault injected while signing (voltage or clock glitch, laser, rowhammer, a stray bit flip) can
make Falcon release a signature that was not computed as specified. Signing finds a lattice point
v = z·B close to the target with the secret basis B = [[g, -f], [G, -F]] and releases s2, the
second half of c - v. A fault that lands in B, in the target, in the sampled z or in the rounding
of v gives an s2 that mixes in the secret basis in a way an honest signature never does; a few
such outputs, alone or next to the correct signature for the same input, are enough to recover f
and g. A signer that keeps a corrupted basis in memory leaks on every signature.

## What is checked

At key decoding (`SigningKey.init`, `SigningKey.decode`):

- G = g·F/f and h = g/f mod q are recomputed from f, g, F; f must be invertible and G must be
  small, as before.
- The encoded verifying key built from h is decoded once into the expected public key (h in NTT
  form and its 64-byte hash) with `VerifyingKey.decode`, and that hash must equal the hashed
  verifying key carried at the end of the signing key encoding. A mismatch is
  `error.InvalidSigningKey`.

At every signature (`SigningKey.sign`):

- The encoded signature is verified with `VerifyingKey.verifyMu`, the same code as public
  verification, against the expected public key and the same μ. If it does not verify, the
  signature buffer is zeroed and `error.FaultDetected` is returned. No signature leaves the
  library unverified, and there is no option to skip the check.

Corrupting the key in memory after decoding is caught or harmless to the released signature:

- f or F in the FFT basis (b01, b11) feed s2 directly: the signature fails verification and is
  withheld.
- h in the expected public key: every signature fails, so the signer fails closed.
- g or G in the FFT basis (b00, b10) only feed s1, which is not released; the verifier recomputes
  s1 from s2 and h, so the signature is genuinely valid for the expected key.
- The integer f, g, F, G are not read after decoding.

The tests inject each of these (`src/sign.zig`), plus a flipped coefficient of s2 through the
hooks of `src/fault.zig` (compiled in for tests and `dst/` only), and check the error and the
zeroed buffer. The known-answer outputs are unchanged.

The simulation in `dst/` flips seeded bits in s2, the sampled vector, the encoded signature and
the FFT basis (see `dst/README.md`). Two outcomes it found are now handled:

- A corrupted basis (an exponent bit, NaN) could leave the Gaussian sampler rejecting forever.
  Its rejection loop is bounded at 256 rounds (an honest basis needs more with probability below
  2^-256); a sampler that runs out marks the attempt failed, and signing moves to the next attempt
  or returns `error.SigningFailed`.
- `error.SigningFailed` left in the buffer whatever the last failed attempt had encoded of a
  rejected s2. The buffer is now zeroed on that error too.

## Cost

Apple M4 Pro, `zig build bench -Doptimize=ReleaseFast`, median of five interleaved runs:

| Scheme      | Sign before | Sign after | Delta          |
| ----------- | ----------- | ---------- | -------------- |
| Falcon-512  | 101 µs      | 107 µs     | +6 µs (+6 %)   |
| Falcon-1024 | 202 µs      | 216 µs     | +14 µs (+7 %)  |

Key decoding gains one decode of h and one SHAKE256 of the verifying key, a few microseconds.
The signing key grows by the decoded h (2 kB).

## Not covered

- Faults that leave a valid signature. Verification proves s1 + s2·h = c with a short (s1, s2);
  it does not prove s2 came from the right distribution. A fault that moves v to another lattice
  point (for instance a corrupted coefficient of z, which shifts v by a rotation of a basis row)
  can stay under the norm bound and verify, yet differs from the honest output by a short
  multiple of the secret basis. Likewise a persistent corruption of g or G skews the Gram matrix,
  and so the sampler's distribution, while every signature still verifies.
- Faults in the check itself: skipping the comparison, or faulting both the signature and the
  stored h consistently.
- Faults in the randomness or in hashing μ, which give valid signatures of the wrong input.
- Side channels (timing, power, electromagnetic): the check adds no protection against them.
