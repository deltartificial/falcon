import Falcon.Params

/-!
# The ring `Z_q[x]/(x^n + 1)`

A polynomial is the array of its `n` coefficients in `[0, q)`, constant term first. The product
is the schoolbook one, reduced by `x^n = -1`: this is the definition, not a fast algorithm.

The library stores `h` in its NTT representation: the values of `h` at the `n` roots of
`x^n + 1` (Chinese remainder theorem). `ntt` and `intt` below are that evaluation map and its
inverse, written as plain sums over the roots (`O(n²)`), not as a butterfly network.
-/

namespace Falcon

abbrev Poly := Array Nat

/-- The representative of `x` in `[0, q)`. -/
def modq (x : Int) : Nat := (x % (q : Int)).toNat

/-- The representative of `x mod q` in `[-(q-1)/2, (q-1)/2]`. -/
def centre (x : Nat) : Int := if x % q > (q - 1) / 2 then (x % q : Int) - q else (x % q : Int)

namespace Poly

def ofInts (xs : List Int) : Poly := xs.toArray.map modq

def sub (a b : Poly) : Poly := Array.ofFn fun (k : Fin a.size) => modq ((a[k]! : Int) - b[k]!)

/-- `c_k = Σ_{i ≤ k} a_i b_{k-i} - Σ_{i > k} a_i b_{n+k-i}`, since `x^i x^j = -x^{i+j-n}` when
`i + j ≥ n` (with `-y ≡ q - y` for `y` in `[0, q)`). -/
def mul (a b : Poly) : Poly :=
  let n := a.size
  Array.ofFn fun (k : Fin n) =>
    (List.range n).foldl (init := 0) (fun sum i =>
      if i ≤ k.val then sum + a[i]! * b[k.val - i]!
      else sum + a[i]! * (q - b[n + k.val - i]!)) % q

end Poly

def powMod (base exponent : Nat) : Nat := Id.run do
  let mut result := 1
  let mut b := base % q
  let mut e := exponent
  while e > 0 do
    if e % 2 == 1 then result := result * b % q
    b := b * b % q
    e := e / 2
  return result

/-- `x^(q-2) = x^(-1)` for `x ≠ 0` (Fermat, `q` prime). -/
def inverseMod (x : Nat) : Nat := powMod x (q - 2)

/-- `7` has order 2048 modulo `q` (`7^1024 ≡ -1`, see `Proofs`), so `ψ_n = 7^(1024/n)` is a
primitive `2n`-th root of unity and the roots of `x^n + 1` are its odd powers. -/
def rootOfUnity : Nat := 7

/-- The `bits`-bit reversal of `x`. -/
def bitReverse : Nat → Nat → Nat
  | 0, _ => 0
  | bits + 1, x => x % 2 * 2 ^ bits + bitReverse bits (x / 2)

/-- `ψ_n^(2 · bitReverse(j) + 1)` is the root of `x^n + 1` at position `j`, as `7^(exponent)`.
This is the order the library's NTT produces. -/
def rootExponent (logn j : Nat) : Nat := 1024 / 2 ^ logn * (2 * bitReverse logn j + 1)

/-- `7^k` for `k < 2048`. -/
def powersOfRoot : Array Nat := (List.range 2048).toArray.map (powMod rootOfUnity)

def rootPower (k : Nat) : Nat := powersOfRoot[k % 2048]!

/-- The evaluation map `a ↦ (a(r_0), …, a(r_{n-1}))` at the roots of `x^n + 1`, in the library's
order (the "NTT representation"). -/
def ntt (logn : Nat) (a : Poly) : Array Nat :=
  Array.ofFn fun (j : Fin (2 ^ logn)) =>
    let e := rootExponent logn j.val
    (List.range (2 ^ logn)).foldl (init := 0) fun sum i =>
      (sum + a[i]! * rootPower (e * i)) % q

/-- The inverse of `ntt` (Lagrange interpolation over the roots): `a_i = n⁻¹ Σ_j A_j r_j^(-i)`. -/
def intt (logn : Nat) (values : Array Nat) : Poly :=
  let n := 2 ^ logn
  let exponents := (List.range n).toArray.map (rootExponent logn)
  let nInverse := inverseMod n
  Array.ofFn fun (i : Fin n) =>
    let sum := (List.range n).foldl (init := 0) fun sum j =>
      (sum + values[j]! * rootPower (2048 - exponents[j]! * i.val % 2048)) % q
    sum * nInverse % q

/-- Pointwise quotient of two NTT representations, or `none` if a divisor value is zero (the
polynomial is not invertible). -/
def divideNtt (a b : Array Nat) : Option (Array Nat) :=
  if b.any (· % q == 0) then none
  else some (Array.ofFn fun (j : Fin a.size) => a[j]! * inverseMod b[j]! % q)

end Falcon
