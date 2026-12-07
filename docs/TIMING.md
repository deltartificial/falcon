# Timing

Does the time signing takes depend on the signing key? `tools/dudect.zig` asks it the way dudect
does (Reparaz, Balasch, Verbauwhede, "Dude, is my code constant time?", DATE 2017): time many
signatures in two classes of inputs, interleaved at random, and test whether the two timing
distributions differ.

```sh
zig build dudect                                  # Falcon-512, 100 000 measurements
zig build dudect -- --logn 10 --measurements 1000000
zig build dudect -- --control                     # positive control: must report a leak
```

The library is built ReleaseFast whatever `-Doptimize` is. The `timing` workflow runs the
control, Falcon-512 (300 000 measurements) and Falcon-1024 (200 000) on x86_64 Linux, arm64 Linux
and arm64 macOS for every change to `src/`; it is not a required check.

## Method

- Class 0 signs with one fixed key (key generation seed 0), class 1 with a key drawn at random
  from 32 others (seeds 1 to 32). Each measurement draws the class at random.
- Both classes sign the same message with fresh signing randomness, so the number of sampler
  iterations and of restarts has the same distribution in both; only the key differs.
- Before each measurement the encoded key of the class is decoded into the same working
  `SigningKey`, outside the timed region. The timed region is one `SigningKey.sign`, the check
  of the signature included.
- Welch's t-test on the timings, uncropped and cropped below 32 percentiles of the first 2 000
  measurements (the percentiles 1 - 0.5^(10 (i + 1) / 32), as dudect), plus the largest |t|.
  Below 4.5: no leak detected. Above 10: a leak.

Copying decoded keys (about 120 KiB each) into the working key instead of decoding them is not
a valid harness: the copy leaves a cache state that depends on where in memory the key came
from, and that shows as a leak, |t| near 20 at Falcon-1024 after 150 000 measurements, with the
same key in both classes. Decoding writes the working key the same way for every key.

`--control` adds, after each signature and inside the timed region, a loop of 1 024 × |f[0]|
iterations: a deliberate key-dependent delay of a few hundred nanoseconds, about 0.3 % of a
Falcon-512 signature. The harness must flag it (the run exits non-zero otherwise). On the shared
CI runners the timings are noisier: 50 000 measurements gave |t| near 8, short of the threshold
of 10, so CI runs the control with 200 000.

## Results

Apple M1 Max, macOS, 1 000 000 measurements per degree:

| Run | Measurements | Largest \|t\| | Verdict |
| --- | ---: | ---: | --- |
| Falcon-512 | 1 000 000 | 1.34 | no leak detected |
| Falcon-1024 | 1 000 000 | 1.43 | no leak detected |
| Falcon-512, `--control` | 50 000 | 20.9 | leak (expected) |
| Falcon-1024, same key in both classes, copied instead of decoded | 150 000 | 19.5 | leak (the harness, not the code) |

## What it shows and what it does not

- dudect is a statistical test with two classes of keys: it finds a leak large enough to move
  the mean or a quantile of the signing time between those keys at that number of measurements,
  on that CPU. It is not a proof: a leak that needs other keys, other messages, finer timing or
  another CPU (another divider, another cache) can pass.
- Falcon signing is not constant time by design, and does not need to be: the Gaussian sampler
  rejects, and a signature restarts when s2 is too long or does not compress, with probabilities
  that do not depend on the key (the sampler scales its rejection by σmin/σ to that end). The
  number of iterations varies with the signing randomness, the same way in both classes.
- Some branches depend on secret values, and dudect, which times whole signatures, does not
  isolate them. They choose between a fast path and an exact one that gives the same result:
  - In the sampler, `gaussian0` takes `gaussian0Exact` when the top 31 bits of the sample tie a
    table entry (about 1 in 2^27 samples).
    `attempt` takes `exactAttempt` when the first Bernoulli byte equals the top byte of the
    threshold, or when the f64 estimate of the threshold falls within 2^-14 of a byte boundary
    (about 1 in 128 attempts). The threshold depends on the secret centre and deviation of the
    sample.
  - In key generation, the fixed-point division falls back to the bitwise algorithm out of its
    range (`fxp.divide`). The reduction of F and G picks a convolution or a row-by-row
    subtraction from the size of k (`poly.subScaledConvolution`). The binary GCD stops dropping
    limbs at the first nonzero one (`bezout.shrunkLimbs`).

  The reference evaluates its exact paths on every sample. An attacker who can observe a single
  branch on a shared core (cache or branch-predictor probes, power or EM traces) learns which path
  ran, and with it a coarse bound on these secret values. This library is not meant for signing
  next to an untrusted tenant on the same core.
- Floating-point operations run on the hardware FPU. Division and square root take a fixed time
  on recent arm64 and x86_64 cores, but not on every CPU; the reference implementation has an
  integer emulation for those, this library does not.
- The public parts of a key (h, its hash) also differ between classes; a difference they caused
  would not be a leak of the secret. The test does not separate them.
- Formal tools that track secret data through the binary (ctgrind with Valgrind, Binsec/Rel) are
  not run.
