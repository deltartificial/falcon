import Falcon.Keccak
import Falcon.Params

/-!
# Message representative and hash-to-point

* `hashedKey = SHAKE256(verifying key)`, 64 bytes.
* `mu = SHAKE256(hashedKey ∥ pre ∥ |ctx| ∥ ctx ∥ [oid] ∥ message)`, 64 bytes, where `pre` is 0
  for a raw message and 1 for a pre-hashed one, whose hash function's DER object identifier
  `oid` is then included. The context is at most 255 bytes.
* `c = HashToPoint(nonce ∥ mu)`: the SHAKE256 output read as 16-bit little-endian words; a word
  `w < 61445 = 5q` gives the coefficient `w mod q`, other words are skipped.
-/

namespace Falcon

open Keccak

/-- A raw message (identifier `0x00`) or the DER object identifier of a hash function. -/
structure HashIdentifier where
  oid : Bytes
  deriving BEq, Repr

namespace HashIdentifier

def raw : HashIdentifier := ⟨[0x00]⟩
def nist (last : UInt8) : HashIdentifier :=
  ⟨[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last]⟩
def sha256 := nist 0x01
def sha384 := nist 0x02
def sha512 := nist 0x03
def sha3_256 := nist 0x08
def sha3_512 := nist 0x0A
def shake256 := nist 0x0C

def isRaw (id : HashIdentifier) : Bool := id.oid == [0x00]

end HashIdentifier

def hashVerifyingKey (verifyingKey : Bytes) : Bytes := Keccak.shake256 verifyingKey hashedKeySize

def computeMu (hashedKey context : Bytes) (id : HashIdentifier) (message : Bytes) : Bytes :=
  let pre : UInt8 := if id.isRaw then 0 else 1
  let oid := if id.isRaw then [] else id.oid
  Keccak.shake256
    (hashedKey ++ [pre, UInt8.ofNat context.length] ++ context ++ oid ++ message) muSize

/-- Largest multiple of `q` that is at most `2^16`. -/
def hashRejectionLimit : Nat := 5 * q

def words16 : Bytes → List Nat
  | low :: high :: rest => (low.toNat + 256 * high.toNat) :: words16 rest
  | _ => []

/-- The coefficients given by a SHAKE256 output prefix. -/
def samples (stream : Bytes) : List Nat :=
  ((words16 stream).filter (· < hashRejectionLimit)).map (· % q)

/-- The first `n` samples. SHAKE256 outputs are prefixes of one another, so squeezing more and
more bytes until `n` samples are available gives the same `c` as reading an infinite stream. -/
def hashToPoint (n : Nat) (nonce mu : Bytes) : List Nat :=
  go 32 (4 * n)
where
  go : Nat → Nat → List Nat
    | 0, _ => []
    | fuel + 1, length =>
      let c := samples (Keccak.shake256 (nonce ++ mu) length)
      if c.length ≥ n then c.take n else go fuel (2 * length)

end Falcon
