import Falcon.Codec
import Falcon.Hash
import Falcon.Ring

/-!
# Verification

A verifying key is a header byte `logn` (high nibble 0) and, in the modq encoding, the NTT
representation `ĥ = ntt h` of `h` (its values at the roots of `x^n + 1`, in the library's order:
see `Ring.ntt`), not the coefficients of `h`. A signature is a header byte `0x30 + logn`, a
40-byte nonce `r` and the compressed `s2`, padded to `signatureSize logn` bytes.

Verification: `c = HashToPoint(r ∥ mu)`, `s1 = c - s2 · h mod q` with centred coefficients, and
accept iff `‖(s1, s2)‖² ≤ β²`. The library also rejects (see `src/verify.zig`, `src/mq.zig`):
* a coefficient of `s1` of magnitude above 840 (its norm saturates);
* `s2 = 0` (its overflow check `‖s1‖² ≥ 2^32 - ‖s2‖²` holds when `‖s2‖² = 0`).
No other overflow can occur: with every `|s1_i|, |s2_i| ≤ 840` and `n ≤ 1024` both norms stay
below `2^30`.
-/

namespace Falcon

structure VerifyingKey where
  logn : Nat
  /-- The stored values `ĥ`. -/
  hNtt : List Nat
  /-- The coefficients of `h = intt ĥ`. -/
  h : Poly
  hashedKey : Bytes

def decodeVerifyingKey (bytes : Bytes) : Option VerifyingKey :=
  match bytes with
  | [] => none
  | header :: rest =>
    let logn := header.toNat % 16
    if header.toNat / 16 ≠ 0 then none
    else if logn < lognMin ∨ logn > lognMax then none
    else if bytes.length ≠ verifyingKeySize logn then none
    else (modqDecode (degree logn) rest).map fun hNtt =>
      ⟨logn, hNtt, intt logn hNtt.toArray, hashVerifyingKey bytes⟩

def encodeVerifyingKey (logn : Nat) (hNtt : List Nat) : Bytes :=
  UInt8.ofNat logn :: modqEncode hNtt

def squaredNorm (v : List Int) : Nat := (v.map fun x => x.natAbs * x.natAbs).sum

/-- The acceptance rule on the short vector `(s1, s2)`. -/
def acceptable (logn : Nat) (s1 s2 : List Int) : Bool :=
  squaredNorm s2 > 0 ∧ s1.all (·.natAbs ≤ coefficientBound) ∧
    squaredNorm s1 + squaredNorm s2 ≤ squaredNormBound logn

def signatureHeader (logn : Nat) : UInt8 := UInt8.ofNat (0x30 + logn)

/-- `s1 = c - s2 · h` in `Z_q[x]/(x^n + 1)`, centred. -/
def computeS1 (h : Poly) (c : List Nat) (s2 : List Int) : List Int :=
  let product := Poly.mul (Poly.ofInts s2) h
  ((Poly.ofInts (c.map Int.ofNat)).sub product).toList.map centre

/-- An acceptance rule on `(logn, s1, s2)`. -/
abbrev Rule := Nat → List Int → List Int → Bool

/-- Verification against `mu` under an acceptance rule (`Departures` compares rules). -/
def verifyMuWith (rule : Rule) (key : VerifyingKey) (signature mu : Bytes) : Bool :=
  let n := degree key.logn
  if signature.length ≠ signatureSize key.logn then false
  else if signature.head? ≠ some (signatureHeader key.logn) then false
  else
    match compressedDecode n (signature.drop (1 + nonceSize)) with
    | none => false
    | some s2 =>
      let c := hashToPoint n ((signature.drop 1).take nonceSize) mu
      rule key.logn (computeS1 key.h c s2) s2

def verifyMu (key : VerifyingKey) (signature mu : Bytes) : Bool :=
  verifyMuWith acceptable key signature mu

inductive VerifyError where
  | contextTooLong
  | invalidExternalMu
  deriving Repr, BEq

/-- Identifier `0xFE`: the message is `mu` itself. -/
def HashIdentifier.externalMu : HashIdentifier := ⟨[0xFE]⟩

def verifyWith (rule : Rule) (key : VerifyingKey) (signature context : Bytes)
    (id : HashIdentifier) (message : Bytes) : Except VerifyError Bool :=
  if context.length > contextSizeMax then .error .contextTooLong
  else if id == HashIdentifier.externalMu then
    if message.length ≠ muSize then .error .invalidExternalMu
    else .ok (verifyMuWith rule key signature message)
  else .ok (verifyMuWith rule key signature (computeMu key.hashedKey context id message))

def verify (key : VerifyingKey) (signature context : Bytes) (id : HashIdentifier)
    (message : Bytes) : Except VerifyError Bool :=
  verifyWith acceptable key signature context id message

end Falcon
