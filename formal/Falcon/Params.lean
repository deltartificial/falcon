/-!
# Parameters of FN-DSA

The modulus, the degrees `n = 2^logn` (logn 2 to 8 are the reference's test-only degrees, 9 and
10 are FN-DSA-512 and FN-DSA-1024), the encoded sizes and the squared norm bounds `β²`.
-/

namespace Falcon

/-- The prime modulus `q = 12289 = 3 · 2^12 + 1`. -/
def q : Nat := 12289

def lognMin : Nat := 2
def lognMax : Nat := 10

def nonceSize : Nat := 40
def hashedKeySize : Nat := 64
def muSize : Nat := 64
def contextSizeMax : Nat := 255

/-- Largest magnitude of a signature coefficient that the compressed encoding carries. -/
def coefficientBound : Nat := 840

/-- Degree of the ring `Z_q[x]/(x^n + 1)`. -/
def degree (logn : Nat) : Nat := 2 ^ logn

/-- Verifying key: one header byte, then `h` as `n` coefficients of 14 bits. -/
def verifyingKeySize (logn : Nat) : Nat := 1 + 14 * degree logn / 8

/-- Signature: header byte, 40-byte nonce, compressed `s2` padded to a fixed length. -/
def signatureSize (logn : Nat) : Nat :=
  let shift := lognMax - logn
  44 + 3 * (256 >>> shift) + 2 * (128 >>> shift) + 3 * (64 >>> shift) + 2 * (16 >>> shift)
    - 2 * (2 >>> shift) - 8 * (1 >>> shift)

/-- Bits per coefficient of `f` and `g` in the signing key. -/
def fgBits (logn : Nat) : Nat :=
  if logn ≤ 5 then 8 else if logn ≤ 7 then 7 else if logn ≤ 9 then 6 else 5

/-- Bits per coefficient of `F` in the signing key. -/
def bigFBits : Nat := 8

def signingKeySize (logn : Nat) : Nat :=
  1 + 2 * (fgBits logn * degree logn / 8) + bigFBits * degree logn / 8 + hashedKeySize

/-- `β²`, the acceptance bound on `‖(s1, s2)‖²`, indexed by `logn`. -/
def squaredNormBound (logn : Nat) : Nat :=
  match logn with
  | 1 => 101498 | 2 => 208714 | 3 => 428865 | 4 => 892039 | 5 => 1852696
  | 6 => 3842630 | 7 => 7959734 | 8 => 16468416 | 9 => 34034726 | 10 => 70265242
  | _ => 0

theorem sizes_of_standard_degrees :
    verifyingKeySize 9 = 897 ∧ verifyingKeySize 10 = 1793 ∧
    signatureSize 9 = 666 ∧ signatureSize 10 = 1280 ∧
    signingKeySize 9 = 1345 ∧ signingKeySize 10 = 2369 ∧
    signingKeySize 2 = 77 ∧ signatureSize 2 = 47 := by decide

end Falcon
