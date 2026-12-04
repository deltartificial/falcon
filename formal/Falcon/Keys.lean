import Falcon.Verify

/-!
# Signing keys (only to recompute verifying keys)

A signing key is a header byte `0x50 + logn`, then `f` and `g` (trim, `fgBits logn` bits), `F`
(trim, 8 bits) and `SHAKE256(verifying key)`. Its verifying key holds `h = g / f mod q`. Key
generation itself (the NTRU solver and the Gaussian sampler) is not modelled. The verifying key
stores `ntt h = ntt g / ntt f` (pointwise).
-/

namespace Falcon

structure SigningKey where
  logn : Nat
  f : List Int
  g : List Int
  bigF : List Int
  hashedKey : Bytes

def decodeSigningKey (bytes : Bytes) : Option SigningKey :=
  match bytes with
  | [] => none
  | header :: rest =>
    let logn := header.toNat % 16
    if header.toNat / 16 ≠ 5 then none
    else if logn < lognMin ∨ logn > lognMax then none
    else if bytes.length ≠ signingKeySize logn then none
    else do
      let n := degree logn
      let (f, rest) ← trimDecode (fgBits logn) n rest
      let (g, rest) ← trimDecode (fgBits logn) n rest
      let (bigF, rest) ← trimDecode bigFBits n rest
      pure ⟨logn, f, g, bigF, rest⟩

def encodeSigningKey (key : SigningKey) : Bytes :=
  UInt8.ofNat (0x50 + key.logn) :: (trimEncode (fgBits key.logn) key.f ++
    trimEncode (fgBits key.logn) key.g ++ trimEncode bigFBits key.bigF ++ key.hashedKey)

/-- `ntt h = ntt g / ntt f`, `h = g / f` in `Z_q[x]/(x^n + 1)`. -/
def SigningKey.publicPolynomial (key : SigningKey) : Option (List Nat) :=
  (divideNtt (ntt key.logn (Poly.ofInts key.g)) (ntt key.logn (Poly.ofInts key.f))).map
    Array.toList

def SigningKey.verifyingKey (key : SigningKey) : Option Bytes :=
  key.publicPolynomial.map (encodeVerifyingKey key.logn)

end Falcon
