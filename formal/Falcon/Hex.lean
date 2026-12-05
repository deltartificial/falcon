import Falcon.Bits

/-! # Hexadecimal and ASCII, for the vector files -/

namespace Falcon

def hexDigit (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else none

def fromHex (s : String) : Option Bytes :=
  let rec go : List Char → Option Bytes
    | [] => some []
    | a :: b :: rest => do
      let x ← hexDigit a
      let y ← hexDigit b
      let tail ← go rest
      pure (UInt8.ofNat (16 * x + y) :: tail)
    | _ => none
  go s.toList

def toHex (bytes : Bytes) : String :=
  String.join (bytes.map fun b =>
    let digits := Nat.toDigits 16 b.toNat
    String.ofList (if digits.length == 1 then '0' :: digits else digits))

def ascii (s : String) : Bytes := s.toUTF8.toList

end Falcon
