import Falcon.Bits
import Falcon.Params

/-!
# Encodings

* modq: coefficients of `h` in `[0, q)`, 14 bits each (4 coefficients per 7 bytes). Decoding is
  canonical: a 14-bit field `≥ q` is rejected.
* compressed: each signature coefficient `x` with `|x| ≤ 840` is a sign bit, the 7 low bits of
  `|x|`, then `|x| / 128` in unary (that many zeros and a one). The bit string is padded with
  zeros to a fixed length. Decoding rejects `-0`, magnitudes above 840, nonzero padding and a
  bit string that does not fit.
* trim: `f`, `g`, `F` of a signing key, two's complement on `bits` bits, the value
  `-2^(bits-1)` rejected.
-/

namespace Falcon

/-! ## modq -/

def modqEncode (h : List Nat) : Bytes :=
  packBytes (14 * h.length / 8) (h.flatMap (bitsOf 14))

/-- The `n` 14-bit fields of a modq encoding. -/
def modqFields (n : Nat) (bytes : Bytes) : List Nat := readWords 14 n (bytesToBits bytes)

def modqDecode (n : Nat) (bytes : Bytes) : Option (List Nat) :=
  if bytes.length = 14 * n / 8 ∧ (modqFields n bytes).all (· < q) then some (modqFields n bytes)
  else none

/-! ## compressed -/

/-- The bits of one coefficient: sign, 7 low bits of the magnitude, the high part in unary. -/
def compressCoefficient (x : Int) : List Bool :=
  let m := x.natAbs
  decide (x < 0) :: (bitsOf 7 (m % 128) ++ List.replicate (m / 128) false ++ [true])

def compressBits (s : List Int) : List Bool := s.flatMap compressCoefficient

/-- Encode into exactly `length` bytes, or `none` if a coefficient is out of bound or the bits
do not fit. -/
def compressedEncode (length : Nat) (s : List Int) : Option Bytes :=
  if s.all (fun x => x.natAbs ≤ coefficientBound) ∧ (compressBits s).length ≤ 8 * length then
    some (packBytes length (compressBits s))
  else none

/-- Zeros up to the first one: `bs = replicate k false ++ true :: rest` gives `(k, rest)`. -/
def readUnary : List Bool → Option (Nat × List Bool)
  | [] => none
  | true :: rest => some (0, rest)
  | false :: rest => (readUnary rest).map fun (k, r) => (k + 1, r)

def readCoefficient : List Bool → Option (Int × List Bool)
  | [] => none
  | sign :: bs =>
    if bs.length < 7 then none
    else
      match readUnary (bs.drop 7) with
      | none => none
      | some (high, rest) =>
        let m := ofBits (bs.take 7) + 128 * high
        if m > coefficientBound then none
        else if sign ∧ m = 0 then none
        else some (if sign then -(m : Int) else m, rest)

def readCoefficients : Nat → List Bool → Option (List Int × List Bool)
  | 0, bs => some ([], bs)
  | count + 1, bs =>
    match readCoefficient bs with
    | none => none
    | some (x, rest) =>
      match readCoefficients count rest with
      | none => none
      | some (xs, rest') => some (x :: xs, rest')

/-- Decode `n` coefficients; every bit after them must be zero. -/
def compressedDecode (n : Nat) (bytes : Bytes) : Option (List Int) :=
  match readCoefficients n (bytesToBits bytes) with
  | none => none
  | some (s, rest) => if rest.all (· = false) then some s else none

/-! ## trim -/

def trimEncode (bits : Nat) (f : List Int) : Bytes :=
  packBytes (bits * f.length / 8)
    (f.flatMap fun x => bitsOf bits (x % ((2 ^ bits : Nat) : Int)).toNat)

def trimValue (bits v : Nat) : Option Int :=
  if v = 2 ^ (bits - 1) then none
  else if v > 2 ^ (bits - 1) then some ((v : Int) - 2 ^ bits)
  else some v

/-- Decode `n` coefficients of `bits` bits from the front of `bytes`; return them and the bytes
that follow. -/
def trimDecode (bits n : Nat) (bytes : Bytes) : Option (List Int × Bytes) :=
  let size := bits * n / 8
  if bytes.length < size then none
  else
    let values := (readWords bits n (bytesToBits (bytes.take size))).map (trimValue bits)
    if values.all Option.isSome then some (values.filterMap id, bytes.drop size) else none

end Falcon
