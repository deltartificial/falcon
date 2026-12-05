import Falcon.Keys

/-!
# Building signatures from a signing key (for `lake exe gen`)

Not part of the specification: a helper that produces signatures for chosen inputs, so that the
generator can build accepted cases the reference generator never produces (every hash identifier,
a 255-byte context, a norm exactly at the bound, `s1` coefficients at ±840 and ±841). The verdict
recorded for every case is computed afterwards by `verify` alone, whatever this file does.

The lattice is `L = {(u, v) : u + v·h ≡ 0 mod q}`, with the secret basis `b1 = (g, -f)` and
`b2 = (G, -F)` (`fG - gF = q`). For `c = HashToPoint(nonce ∥ mu)`, any `(s1, s2) = (c, 0) - w`
with `w ∈ L` satisfies `s1 + s2·h ≡ c`, which is all that verification checks besides the norm.

* `babai`: Babai rounding of `(c, 0)` on the secret basis: `x1 = -c·F / q`, `x2 = c·f / q`
  rounded coefficientwise, `w = x1·b1 + x2·b2`. This is not FN-DSA signing (no Gaussian
  sampling: such signatures leak the key) and is only meant for test vectors of published keys.
* moves: `s ← s ± x^a·b` for `b ∈ {b1, b2}`, `a < n`, which keep `s1 + s2·h ≡ c`; `descend`
  applies norm-decreasing moves, `hitNorm` searches single moves and pairs of moves until
  `‖s‖²` is exactly a target, `walkCoefficient` drives one coefficient to a chosen value.
-/

namespace Falcon.Lattice

abbrev ZPoly := Array Int

/-- Coefficient `i` of `x^a · p` in `Z[x]/(x^n + 1)`. -/
@[inline] def rot (p : ZPoly) (a i : Nat) : Int :=
  if i ≥ a then p[i - a]! else -p[p.size + i - a]!

/-- The negacyclic product over `Z`. -/
def mulZ (a b : ZPoly) : ZPoly := Id.run do
  let n := a.size
  let mut out : Array Int := Array.replicate n 0
  for i in [0:n] do
    let ai := a[i]!
    if ai != 0 then
      for j in [0:n] do
        let k := i + j
        if k < n then out := out.set! k (out[k]! + ai * b[j]!)
        else out := out.set! (k - n) (out[k - n]! - ai * b[j]!)
  return out

def addZ (a b : ZPoly) : ZPoly := Array.zipWith (· + ·) a b
def subZ (a b : ZPoly) : ZPoly := Array.zipWith (· - ·) a b
def negZ (a : ZPoly) : ZPoly := a.map (- ·)

/-- `round(x / d)`, halves rounded up. -/
def roundDiv (x : Int) (d : Nat) : Int := Int.ediv (2 * x + d) (2 * d)

def sqNorm (a : ZPoly) : Int := a.foldl (fun s x => s + x * x) 0

/-- A lattice vector `(u, v)`. -/
structure Vec where
  u : ZPoly
  v : ZPoly
  deriving Inhabited

def Vec.sqNorm (b : Vec) : Int := Lattice.sqNorm b.u + Lattice.sqNorm b.v

structure Basis where
  logn : Nat
  f : ZPoly
  g : ZPoly
  bigF : ZPoly
  bigG : ZPoly
  h : Poly
  verifyingKey : Bytes

def Basis.n (B : Basis) : Nat := degree B.logn
def Basis.rows (B : Basis) : Array Vec := #[⟨B.g, negZ B.f⟩, ⟨B.bigG, negZ B.bigF⟩]

/-- The basis of a signing key: `G ≡ g·F / f mod q` (centred), checked against `fG - gF = q`. -/
def basisOf (key : SigningKey) : Option Basis := do
  let f := key.f.toArray
  let g := key.g.toArray
  let bigF := key.bigF.toArray
  let gF ← divideNtt (Array.zipWith (fun a b => a * b % q)
    (ntt key.logn (Poly.ofInts key.g)) (ntt key.logn (Poly.ofInts key.bigF)))
    (ntt key.logn (Poly.ofInts key.f))
  let bigG := (intt key.logn gF).map centre
  let check := subZ (mulZ f bigG) (mulZ g bigF)
  if check[0]! != (q : Int) ∨ (check.toList.drop 1).any (· != 0) then failure
  let hNtt ← key.publicPolynomial
  pure ⟨key.logn, f, g, bigF, bigG, intt key.logn hNtt.toArray,
    encodeVerifyingKey key.logn hNtt⟩

/-- A candidate `(s1, s2)` for the target `c`. -/
structure Short where
  s1 : ZPoly
  s2 : ZPoly

def Short.sqNorm (s : Short) : Int := Lattice.sqNorm s.s1 + Lattice.sqNorm s.s2

def babai (B : Basis) (c : List Nat) : Short :=
  let cz : ZPoly := (c.map Int.ofNat).toArray
  let x1 := (mulZ cz B.bigF).map fun x => roundDiv (-x) q
  let x2 := (mulZ cz B.f).map fun x => roundDiv x q
  ⟨subZ (subZ cz (mulZ x1 B.g)) (mulZ x2 B.bigG), addZ (mulZ x1 B.f) (mulZ x2 B.bigF)⟩

/-- `s + sign · x^a · b`. -/
structure Move where
  row : Nat
  shift : Nat
  sign : Int
  deriving Inhabited

def apply (B : Basis) (s : Short) (m : Move) : Short := Id.run do
  let b := B.rows[m.row]!
  let mut s1 := s.s1
  let mut s2 := s.s2
  for i in [0:B.n] do
    s1 := s1.set! i (s1[i]! + m.sign * rot b.u m.shift i)
    s2 := s2.set! i (s2[i]! + m.sign * rot b.v m.shift i)
  return ⟨s1, s2⟩

/-- `⟨s1, x^a·u⟩` and `⟨s2, x^a·v⟩` for every `a < n`. -/
def correlations (B : Basis) (s : Short) (b : Vec) : Array (Int × Int) := Id.run do
  let n := B.n
  let mut out : Array (Int × Int) := Array.replicate n (0, 0)
  for a in [0:n] do
    let mut sum1 : Int := 0
    let mut sum2 : Int := 0
    for i in [0:n] do
      sum1 := sum1 + s.s1[i]! * rot b.u a i
      sum2 := sum2 + s.s2[i]! * rot b.v a i
    out := out.set! a (sum1, sum2)
  return out

/-- A move with its change of `‖s‖²` (`2·sign·⟨s, x^a·b⟩ + ‖b‖²`) and the part of it on `s2`. -/
structure Delta where
  total : Int
  onS2 : Int
  move : Move
  deriving Inhabited

def deltas (B : Basis) (s : Short) : Array Delta := Id.run do
  let mut out := #[]
  for row in [0:2] do
    let b := B.rows[row]!
    let norm1 := Lattice.sqNorm b.u
    let norm2 := Lattice.sqNorm b.v
    let corr := correlations B s b
    for a in [0:B.n] do
      let (c1, c2) := corr[a]!
      for sign in [(1 : Int), -1] do
        let d2 := 2 * sign * c2 + norm2
        out := out.push ⟨2 * sign * c1 + norm1 + d2, d2, ⟨row, a, sign⟩⟩
  return out

/-- The effect of a move on coefficient `i` of `s1` (`side = 1`) or `s2` (`side = 2`). -/
def effect (B : Basis) (m : Move) (side i : Nat) : Int :=
  let b := B.rows[m.row]!
  m.sign * rot (if side == 1 then b.u else b.v) m.shift i

/-- The change of `‖s1‖² + weight·‖s2‖²` by a move, in `O(n)`. -/
def moveCost (B : Basis) (s : Short) (m : Move) (weight : Int) : Int := Id.run do
  let b := B.rows[m.row]!
  let mut c1 : Int := 0
  let mut c2 : Int := 0
  for i in [0:B.n] do
    c1 := c1 + s.s1[i]! * rot b.u m.shift i
    c2 := c2 + s.s2[i]! * rot b.v m.shift i
  return 2 * m.sign * c1 + Lattice.sqNorm b.u + weight * (2 * m.sign * c2 + Lattice.sqNorm b.v)

/-- Apply moves (those `allowed`) that decrease `‖s1‖² + weight·‖s2‖²` until none is left, or
until `‖s‖²` is at most `stop`. -/
def descend (B : Basis) (allowed : Move → Bool) (s : Short) (stop : Int := 0)
    (weight : Int := 1) (fuel : Nat := 200) : Short := Id.run do
  let mut s := s
  let mut norm := s.sqNorm
  for _ in [0:fuel] do
    if norm ≤ stop then break
    let candidates := ((deltas B s).filter fun d =>
      d.total + (weight - 1) * d.onS2 < 0 ∧ allowed d.move).qsort
      (fun x y => x.total + (weight - 1) * x.onS2 < y.total + (weight - 1) * y.onS2)
    let mut applied := false
    for d in candidates do
      if norm ≤ stop then break
      if moveCost B s d.move weight < 0 then
        s := apply B s d.move
        norm := s.sqNorm
        applied := true
    if !applied then break
  return s

/-- `⟨b, x^k · b'⟩` for every `k < n`. -/
def crossTable (B : Basis) (b b' : Vec) : Array Int :=
  (correlations B ⟨b.u, b.v⟩ b').map fun (x, y) => x + y

/-- `⟨x^a · b, x^c · b'⟩ = ⟨b, x^(c-a) · b'⟩`, with `x^(-k) = -x^(n-k)`. -/
def pairProduct (B : Basis) (tables : Array (Array Int)) (m1 m2 : Move) : Int :=
  let table := tables[2 * m1.row + m2.row]!
  let base := if m2.shift ≥ m1.shift then table[m2.shift - m1.shift]!
    else -table[B.n + m2.shift - m1.shift]!
  m1.sign * m2.sign * base

/-- A small deterministic generator for the random steps. -/
def nextRandom (state : Nat) : Nat := (state * 6364136223846793005 + 1442695040888963407) % 2 ^ 64

/-- Search for `s'` in the same coset with `‖s'‖² = target` and `ok s'`, starting below the
target. Approach it with single moves (preferring those that grow `s1` rather than `s2`, whose
encoding has a fixed size), then look for one move or a pair of moves of the short row `b1`
landing on it, and take a random step within `window` below the target when none does. -/
def hitNorm (B : Basis) (ok : Short → Bool) (target : Int) (s : Short) (fuel : Nat := 400) :
    Option Short := Id.run do
  let rows := B.rows
  let tables := #[crossTable B rows[0]! rows[0]!, crossTable B rows[0]! rows[1]!,
    crossTable B rows[1]! rows[0]!, crossTable B rows[1]! rows[1]!]
  -- Small degrees: few moves, each large next to the norm; widen the window.
  let window : Int := if B.n ≤ 32 then max (2 * rows[0]!.sqNorm) (2 * target / B.n)
    else 2 * rows[0]!.sqNorm
  let pairRows := if B.n ≤ 64 then 2 else 1
  let mut s := s
  let mut random := target.toNat
  for _ in [0:fuel] do
    let gap := target - s.sqNorm
    let moves := deltas B s
    if gap > window then
      -- Approach: the largest increase not past the target, mostly on s1 if possible.
      let largest := fun (keep : Delta → Bool) => moves.foldl (init := (none : Option Delta))
        fun best d =>
          let better := match best with
            | some b => decide (b.total < d.total)
            | none => true
          if d.total ≤ gap - window / 2 && keep d && better then some d else best
      match largest (fun d => 4 * d.onS2 ≤ d.total) <|> largest (fun _ => true) with
      | some d => s := apply B s d.move; continue
      | none => pure ()
    if let some d := moves.find? (·.total == gap) then
      let next := apply B s d.move
      if ok next then return some next
    let paired := moves.filter (·.move.row < pairRows)
    for d1 in paired do
      for d2 in paired do
        if d1.total + d2.total + 2 * pairProduct B tables d1.move d2.move == gap ∧
            (d1.move.row, d1.move.shift) != (d2.move.row, d2.move.shift) then
          let next := apply B (apply B s d1.move) d2.move
          if next.sqNorm == target ∧ ok next then return some next
    -- A random step that stays within the window below the target, every other time one that
    -- does not grow s2.
    let near := moves.filter fun d => d.total < gap ∧ gap - d.total ≤ window
    let calm := near.filter (·.onS2 ≤ 0)
    random := nextRandom random
    let steps := if !calm.isEmpty ∧ random / 2 ^ 40 % 2 == 0 then calm
      else if !near.isEmpty then near else moves.filter (·.total < gap)
    if steps.isEmpty then
      return none
    s := apply B s (steps[random / 65536 % steps.size]!).move
  return none

/-- Drive coefficient `i` of `s1` (`side = 1`) or `s2` (`side = 2`) to `value` by moves that
step towards it without passing it: with `large`, among the moves going at least half the
largest possible step the one with the smallest norm increase, otherwise the smallest norm
increase per unit. Then reduce the norm down to `stop` by moves that leave that coefficient
alone. -/
def walkCoefficient (B : Basis) (side i : Nat) (value : Int) (s : Short) (stop : Int)
    (large : Bool) (fuel : Nat := 4000) : Short := Id.run do
  let coefficient := fun (s : Short) => if side == 1 then s.s1[i]! else s.s2[i]!
  let mut s := s
  for _ in [0:fuel] do
    let gap := value - coefficient s
    if gap == 0 then break
    let moves := (deltas B s).filterMap fun d =>
      let e := effect B d.move side i
      if e * gap > 0 ∧ e.natAbs ≤ gap.natAbs then some (d.total, e.natAbs, d.move) else none
    let largest := moves.foldl (fun e (_, e', _) => max e e') 0
    let best := moves.foldl (init := (none : Option (Int × Nat × Move))) fun best (d, e, m) =>
      if large ∧ 2 * e < largest then best
      else match best with
        | some (d', e', _) =>
          if (if large then d < d' else d * (e' : Int) < d' * (e : Int)) then some (d, e, m)
          else best
        | none => some (d, e, m)
    match best with
    | some (_, _, m) => s := apply B s m
    | none => break
  descend B (fun m => effect B m side i == 0) s stop

end Falcon.Lattice
