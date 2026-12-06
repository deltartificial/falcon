# Performance work: where it stands, what is left

Handoff notes for whoever continues the optimization series (#42 onward). Read AGENTS.md first:
its rules hold here, and the ones below come on top.

## The request

The owner's instructions, as given (French, dictated):

> Fais les 4 points tout seul comme un grand et tu fais 4 PR pour ça du coup. Voilà. Et à la fin,
> tu pourras merge. Tu t'en fais une, tu la merges sur main, t'en fais une, tu la merges sur main,
> etc. Le but toujours. Et pour finir, attends, la cinquième PR, ça serait Apple M4 Pro,
> ReleaseFast — Key pair / Sign / Verify — Falcon-512 1.6 ms / 102 µs / 6.2 µs — Falcon-1024
> 8.1 ms / 203 µs / 12 µs. De faire baisser ces chiffres. Voilà, tu les fais baisser. Sachant que
> là, on est sur une autre machine, on est sur un M1 Max 64 Go. Donc il faudrait refaire les
> benchmarks. […] Tu les notes dans le README sur M1 Max, 64 Go de RAM. […] Le but de la
> cinquième PR, ça sera, en étant toujours parfaitement bit identique à la référence vecteur, de
> descendre, c'est-à-dire de faire des keypairs plus rapides, des signes plus rapides et des
> verifies plus rapides. Et d'aller optimiser comme ça, bit par bit, tout en étant toujours bit
> identique, pour descendre, descendre, descendre […]. Le but, c'est d'être deux, trois, cinq, dix
> fois plus rapide.

In short: make keygen, sign and verify faster on the Apple M1 Max (64 GB), one PR at a time,
each merged into main once its CI is green, with output always byte-identical to `vectors/`.

## Rules followed so far

- Byte-identical output, always. Every change is exact: same keys, same signatures, same
  rejections. A change that is only "almost always" the same is refused (see the rejected
  orthonormality prefilter below).
- No AI attribution anywhere: no `Co-Authored-By` trailer, no "Generated with" line in PR
  bodies. Check before every push: `git log --format=%B origin/main..HEAD | grep -ci claude`
  must print 0.
- `FALCON_CARGO_OFFLINE=0 scripts/check` before every PR. For changes to keygen or verify, also
  `scripts/cbmc abi` (needs Zig 0.15.2 first in PATH and Homebrew bash: `/opt/homebrew/bin/bash
  scripts/cbmc abi`).
- Commit messages: `type(scope): summary`, then why, then before/after numbers with the CPU
  (min of 6 interleaved runs, see Measuring).
- Merge with `gh pr merge N --squash --delete-branch` once every check passes.
- Signing must stay constant-time as dudect sees it. Keygen is not constant-time (it retries and
  branches on secret data), but Bezout was kept free of data-dependent branches and lengths.
- Inline asm (SQDMULH, SHSUB, empty barriers) is aarch64-only, with the portable form kept for
  every other target; CBMC checks the C emitted for a non-aarch64 target.

## Where it stands (Apple M1 Max, ReleaseFast, one thread)

| µs, median | Keygen 512 | Sign 512 | Verify 512 | Keygen 1024 | Sign 1024 | Verify 1024 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Before #42 (README of #41) | 1,106 | 118 | 4.8 | 5,584 | 235 | 9.3 |
| Main after #61 | ~660 | ~112 | ~4.6 | ~2,610 | ~224 | ~9.1 |
| Main after #62 | | ~107.5 | | ~2,590 | ~216 | ~8.7 |
| Main after #66 (bench, mean) | ~641 | ~105 | ~4.5 | ~2,656 | ~210 | ~8.7 |
| Main after #71 (bench, median of 3) | ~631 | ~95 | ~4.4 | ~2,571 | ~194 | ~8.6 |
| Main after #72 (bench, median of 3) | ~628 | | | ~2,527 | | |
| Same, ExpandedSigningKey | | ~89 | | | ~179 | |
| Main after #75, `bench/compare/run` medians (README) | 570 | 97 | 4.44 | 2,364 | 193 | 8.76 |
| Owner's M4 Pro figures | 1,600 | 102 | 6.2 | 8,100 | 203 | 12 |
| fn-dsa 0.4.0 (reference) | 3,135 | 154 | 17.1 | 16,471 | 305 | 33.5 |

The README table is updated in every performance PR (last: #72); it was updated after #66 (machine under load from other apps, so keygen is a
little high); docs/COMPARE.md was last updated in #58 (main at 6101e65).

## What was merged (#42 to #76)

| PR | Op | Change |
| --- | --- | --- |
| #42 | sign | split, merge and LDL of the sampling tree on pairs of lanes |
| #43 | verify | s2 decoded between the blocks of hashToPoint |
| #44 | keygen | convolution subtraction on all coefficients at once (products, then carries) |
| #45 | keygen | Bezout's v from u by an exact (Hensel) division |
| #46 | keygen | CRT rebuild on lanes at the deepest level, shorter chains |
| #47 | both | fixed-point product in general registers (mul/smulh/extr), three sampler attempts per round |
| #48 | keygen | unreduced F from integer products at degrees up to 8 |
| #49 | keygen | f and g kept as integers at the deep levels |
| #50 | keygen | Bezout: a and b in one loop, signed 64x64 products; last FFT stages unrolled |
| #51 | keygen | integer products as NEON dot products (b reversed, column sums) |
| #52 | keygen | Bezout passes over the limbs still needed (public schedule, zero check) |
| #53 | keygen | bigToFixed reads its three words directly instead of masking every word |
| #54 | keygen | f and g sampled a block of 8 lanes at a time |
| #55 | verify | mod-q NTT Montgomery products with SQDMULH (16-bit lanes) |
| #56 | keygen | 31-bit Montgomery lanes with SQDMULH + SHSUB (bounds asserted) |
| #57 | keygen | h = g / f with the inversion chain on 16 lanes |
| #58 | docs | README and COMPARE re-measured |
| #59 | keygen | Bezout: carry added after the sum of products (empty asm barrier) |
| #60 | sign | threshold estimate: exp(-r) * (ccs * scale), one product off the chain |
| #61 | sign | integer parts in the FP domain (frintz/frintm) instead of a trip through GPRs |
| #62 | all | Keccak-f[1600] as one asm loop on SHA3 (no spills, rho and pi in place along the pi cycle) |
| #63 | keygen | NTT twiddles with -s * p0i precomputed: one product less per Montgomery multiplication |
| #64 | sign | t0 += l10 * (t1 - z1), t1 = z1 in one pass instead of three passes and two copies |
| #65 | sign | Gram matrix split in place, l10 written by LDL where it is used: three copies less per node |
| #66 | sign | LDL writes d11 into the free half of the parent's g01; the children share one f0 |
| #67 | docs | README table after #66; Bezout pass measurements |
| #68 | sign | `ExpandedSigningKey`: the LDL tree built once at init (new type; SigningKey and the C ABI unchanged), sign -7 % |
| #69 | sign | gaussian0 on the top limb only (12 lanes, 3-limb compare on a tie), two attempts per round: sign -7 % |
| #76 | verify | s1's subtraction, conversions and norm in one pass: verify -0.5 % |
| #75 | verify | the product by h and the inverse NTT share one scaling: 2^32 / 2^logn at the end instead of a product by 2^32 mod q per coefficient: verify -1 % |
| #74 | verify | mq inverse NTT (vector path): no halving per level, one product by 2^(16-logn) at the end: verify -1.3 % |
| #73 | keygen | inverse NTT: twiddles without the 1/2 and one division by 2^logn at the end instead of a halving per stage: keygen -0.8 % |
| #72 | keygen | degree-2 convolution, pass 1: two words per 4-lane vector, the previous word loaded instead of carried; no per-word branch on the length of f: keygen -2.3 % (Falcon-1024) |
| #71 | keygen | carries of the small convolutions (n <= 4) kept in general registers: keygen -2.7 % |
| #70 | sign | degree-5 Remez polynomial for exp in the threshold's top byte (bound proven by tools/exp_fit.py), margin 2^-14: sign -2 % |

## Tried and rejected (do not redo without a new idea)

- Keccak: rounds computed ahead between sampler calls (+3 to +10 %, no idle slots); fully
  unrolled scalar Keccak (206 ns vs 180 ns for NEON SHA3 per permutation); more decode steps per
  hashToPoint block (no effect, the decoder is a serial chain).
- hashToPoint residues and rejections on lanes: slower; the scalar loop already runs beside the
  next permutation.
- Sampler: branch-free choice of the first accepted attempt (+4 %); 4 attempts per round
  (worse); gaussian0 fast path on the high limb alone (neutral); z computed as a double from
  z0 (neutral).
- Sampling tree: FFT operations force-inlined at degrees up to 16 (neutral).
- Keygen: -s * p0i precomputed in the Horner loops and root tables as in #63 (-0.1 %); the two
  FFTs of the orthonormality check run side by side (-0.2 %: the FFT is throughput-bound).
- Sampler: top byte decided by comparing the drawn byte with the estimate interval in f64,
  without the conversions to integers (branch-free: neutral; with two branches on the outcome:
  +24 %, the outcome is not predictable).
- Keccak fully unrolled with registers renamed instead of moved: 150.5 vs 151.6 ns, the moves
  were already free. The asm loop runs at about 20 cycles per round, near the throughput of its
  ~67 SHA3/NEON instructions; little is left in the permutation itself.
- Degree-2 convolution of reduceF in one pass (products and carries together): +1 %.
- Bezout: the modular correction of each pass applied while the next pass reads its limbs,
  instead of its own pass (finishModular, 2 % of keygen): -0.2 %, the work moves into the
  main loop.
- Mod-q Montgomery in plain Zig signed arithmetic (without SQDMULH): slower.
- Integer dot products on 8 lanes: slower than 4.
- Bezout: two-pass linearModular (products, then carries): slower than one pass; select-based
  reductionFactors (+ pinned differences): within noise; cheaper constant-time `approximate`:
  faster in isolation, nothing in keygen.
- Convolution at degree 64, NTT subtraction from degree 32, two-pass carries at widths 8/16,
  direct-path threshold 16 or 32, one-bit-carry mulSmall: no gain or worse.
- Orthonormality check prefiltered in f64: refused, because there is no proven error bound
  against the fixed-point computation of the reference, so a decision could differ.
- Reordering candidate checks in keygen: already cheapest first; g is drawn only when f is
  invertible, so the order of draws cannot change.
- Sampler, after #69: `next` is bound by instruction throughput, not by its latency chain.
  Pairing the two `next` calls of a leaf (8 attempts at once, the second's at every offset the
  first can leave it; exact) +9 %; one attempt per round +5.7 %, three a tie with two;
  branch-free `reduce` (fcsel on the saturated conversion) +4 %; constants loaded from memory
  instead of mov/movk, and `exactAttempt` taking scalars: neutral. The two attempts of a round
  in 2-lane vectors for the whole floating-point chain +6 % (lane inserts and extracts, vector
  constants rebuilt with dup, results through memory). A degree-4 polynomial (margin 2^-10,
  slack only 2x over its bound) measured like degree 5 within noise.
- Keccak: SHA3 instructions issue 4 per cycle on M1 Max (all four SIMD pipes), so a round's
  ~66 operations bound it at ~16.5 cycles against ~20 measured; little left.
- Keygen, after #72: the two-words-a-vector first pass for degree 4 too (+0.4 %); the fixed-point
  product's `extr` replaced by `lsl` + `orr` (+2.3 %: one more instruction, and extr is not the
  limit there).
- Keygen convolution at depth 9 (Falcon-1024): pass 1 ~4.7 % of keygen, the serial carry pass
  ~4 %. A two-halves carry lookahead would be exact but needs a data-dependent fix-up loop.
- Bezout linear passes: factors hoisted out of the loop and the previous m limb kept in a
  register (neutral); products split at bit 62 with `extr` so that carries are i64 sums with
  no flags (exact, but +2.9 % keygen: 61 instructions per limb instead of 51).

## What is left, by expected value

Profiles are of Falcon-1024 (`sample` on a harness with `noinline` copies of the functions of
interest).

Keygen (~2.6 ms; Bezout ~22 %, the depth-9 degree-2 convolution ~11 %, fixed-point FFT ~15 %,
NTTs ~13 %, Keccak ~7 %, CRT ~4 %):

1. Bezout (deepest level, ~2.6 calls per key, ~220 µs each for 207-word operands; with every
   part noinline: linearModular 4.7 % of keygen, linearDivide 3.5 %, reductionFactors 3.1 %,
   approximate 2.3 %, finishModular 2.0 %, quotientOfProduct 0.9 %). Per pass:
   linearModular ~470 ns (~14 cycles per limb), linearDivide ~340 ns (~11 cycles per limb).
   Not bound by the multiplier (2 mul or smulh per cycle) nor by flags: on M1 Max, a loop
   mixing multiplies with other integer ops sustains only ~3.4 integer ops per cycle (plain
   adds alone ~5), and `extr` issues once per cycle: only fewer instructions per limb help.
   reductionFactors ~200 ns (62 dependent steps on 128-bit approximations, ~11 cycles each),
   approximate ~160 ns. Ideas: asm for linearModular with fewer instructions than LLVM's 51 per limb; reductionFactors with flag-driven
   `csel` on both differences in asm; a subquadratic product of pass matrices
   (larger change).
2. Degree-2 convolution in reduceF at depth 9 (~12 % of keygen as convolutionOfDegree(2)): pass 1 on 2-lane vectors, pass 2 two serial carry
   chains. Ideas: carry-lookahead for pass 2; fusing with the following shrinkLength scan.
3. Fixed-point FFT (Q32.32, ~6.2 cycles per butterfly, close to the multiply throughput); checkOrthoNorm
   runs ~15 times per key (4 FFTs of 1024 each). The first layers of fromSmall have integer
   inputs, where the product needs no rounding, so cheaper multiplies may apply there.
4. NTT of the 31-bit primes: now SQDMULH; small stages and the twiddle loads remain.
5. Keccak in keygen (sampleF): bound by the permutation (see sign).

Sign (~216 µs after #62; sampler `next` ~41 %, Keccak ~20 %, FFT split/merge ~25 %):

1. The sampler is latency-bound on its floating-point chain (z -> d -> x -> reduce ->
   exp polynomial -> estimate -> compare). Look for more exact rewrites that shorten it, like
   #60 and #61: anything that keeps every double used by the exact path identical.
2. Keccak: done in #62 (asm loop, all 25 lanes in registers). What is left: interleaving two
   rounds' instructions, or running two independent permutations side by side where two
   streams exist (none in one signature today).
3. The sampling tree outside the sampler (~20 % of sign with every FFT operation noinline:
   split 3.7 %, merge 3.2 %, splitSelfAdjoint 2.7 %, memmove 4.4 %, ldl 1.2 %). The copies of
   the Gram matrix are gone after #65 and #66. The orthonormality
   check is ~15 % of keygen, the sampling of f and g ~8 %.
4. The precomputed LDL tree is `ExpandedSigningKey` (#68), a separate type, because
   `FALCON_DECODED_SIGNING_KEY_SIZE` (122,880 bytes, in include/fn_dsa.h and every binding)
   leaves no room for 90 kB more in `SigningKey`. Moving the C ABI and bindings to it is the
   owner's decision. Profile along the tree (Falcon-1024): `next` 52 %, Keccak squeeze 23 %,
   split 4.3 %, merge 3 %, addProductOfDifference 2.8 %, inverse FFT 2.1 %, verifyMu 1.9 %.
5. `next` after #69 (~49 % of signing along the tree): fewer instructions per attempt is what
   pays (the gaussian0 rewrite gained 7 %). Keccak squeeze ~26 %, split 4.7 %, merge 3.7 %,
   addProductOfDifference 2.7 %, compressedEncode 2.6 % (a branch-free 8-byte store version
   measured -0.3 %), inverse FFT 2.5 %, verifyMu 1.9 %.

Verify (~9 µs; Keccak ~33 %, NTT ~25 %, decoder ~21 %): mostly bound by the serial Keccak
chain; the NTT could use lazy reduction in signed 16-bit lanes (same final values).

## Measuring

- `zig build bench -Doptimize=ReleaseFast` for the README table.
- A/B comparisons: build the same small harness against two source trees (main in a worktree,
  `git worktree add ../wt-main origin/main`), then alternate runs and keep the minimum per side,
  6 rounds or more:

  ```sh
  # ab.sh DIR_A DIR_B MODE LOGN ROUNDS: interleaved runs, min per side
  for i in $(seq ${5:-5}); do
    ./bin-a $3 $4 1 | sed 's/^/A /'
    ./bin-b $3 $4 1 | sed 's/^/B /'
  done | sort | awk '{k=$1; v=$4; if(!(k in m)||v<m[k])m[k]=v} END{for(k in m)print k, m[k]}'
  ```

  The harness is a `main` taking (keygen|sign|verify, logn, seconds) that prints
  `"<mode> <logn>: <µs> us"`, built with `zig build-exe -OReleaseFast -fno-strip --dep falcon
  -Mroot=harness.zig -Mfalcon=<tree>/src/root.zig` (plus the `fault_options` module that
  build.zig passes, with `enabled = false`).
- Profiling: run the harness for a few seconds under `sample <pid> 5 -file out.txt`, on a copy
  of the tree where the functions of interest are marked `noinline`.
- Differences below about 0.5 % are noise on this machine.
