import Falcon.Bits

/-!
# Keccak-f[1600], SHAKE256 and SHA3-256 (FIPS 202)

The state is 25 lanes of 64 bits, lane `(x, y)` at index `x + 5 * y`. The round constants and
the rotation offsets are computed from their definitions in FIPS 202 (the LFSR `rc` and the walk
`(x, y) ↦ (y, 2x + 3y)`), not copied from a table.
-/

namespace Falcon.Keccak

abbrev State := Array UInt64

def lane (x y : Nat) : Nat := x % 5 + 5 * (y % 5)

/-- FIPS 202 algorithm 5: `R[k]` is bit `k` of `r`; each step is `R ← 0 ∥ R`, XOR of `R[8]`
into `R[0], R[4], R[5], R[6]`, truncation to 8 bits. -/
def rc (t : Nat) : Bool := Id.run do
  let mut r : Nat := 1
  for _ in [0:t % 255] do
    r := 2 * r
    if r / 256 == 1 then r := (r ^^^ 0x71) % 256
  return r % 2 == 1

/-- Round constant of round `i`: bit `2^j - 1` is `rc (j + 7 i)`. -/
def roundConstant (i : Nat) : UInt64 :=
  (List.range 7).foldl (init := 0) fun acc j =>
    if rc (j + 7 * i) then acc ||| ((1 : UInt64) <<< (2 ^ j - 1).toUInt64) else acc

/-- Rotation offset of lane `(x, y)`: `(t + 1)(t + 2)/2 mod 64` along the walk from `(1, 0)`. -/
def rotation (x y : Nat) : Nat := Id.run do
  if x == 0 && y == 0 then return 0
  let mut position := (1, 0)
  for t in [0:24] do
    if position == (x, y) then return (t + 1) * (t + 2) / 2 % 64
    position := (position.2, (2 * position.1 + 3 * position.2) % 5)
  return 0

def rotateLeft (v : UInt64) (r : Nat) : UInt64 :=
  if r % 64 == 0 then v else (v <<< r.toUInt64) ||| (v >>> (64 - r).toUInt64)

def theta (a : State) : State :=
  let c := Array.ofFn fun (x : Fin 5) =>
    a[lane x 0]! ^^^ a[lane x 1]! ^^^ a[lane x 2]! ^^^ a[lane x 3]! ^^^ a[lane x 4]!
  Array.ofFn fun (i : Fin 25) =>
    let x := i.val % 5
    a[i]! ^^^ c[(x + 4) % 5]! ^^^ rotateLeft c[(x + 1) % 5]! 1

def rho (a : State) : State :=
  Array.ofFn fun (i : Fin 25) => rotateLeft a[i]! (rotation (i.val % 5) (i.val / 5))

/-- `A'[x, y] = A[x + 3y, x]`. -/
def pi (a : State) : State :=
  Array.ofFn fun (i : Fin 25) =>
    let x := i.val % 5
    let y := i.val / 5
    a[lane (x + 3 * y) x]!

def chi (a : State) : State :=
  Array.ofFn fun (i : Fin 25) =>
    let x := i.val % 5
    let y := i.val / 5
    a[i]! ^^^ ((~~~ a[lane (x + 1) y]!) &&& a[lane (x + 2) y]!)

def iota (round : Nat) (a : State) : State :=
  a.set! 0 (a[0]! ^^^ roundConstant round)

def permute (a : State) : State :=
  (List.range 24).foldl (fun s round => iota round (chi (pi (rho (theta s))))) a

def zeroState : State := Array.replicate 25 0

/-- XOR a block of at most 200 bytes into the state, little-endian within each lane. -/
def absorbBlock (s : State) (block : Bytes) : State :=
  block.zipIdx.foldl (init := s) fun s (byte, k) =>
    s.modify (k / 8) (· ^^^ (byte.toUInt64 <<< (8 * (k % 8)).toUInt64))

def stateBytes (s : State) (count : Nat) : Bytes :=
  (List.range count).map fun k => (s[k / 8]! >>> (8 * (k % 8)).toUInt64).toUInt8

def chunk (size : Nat) (bytes : Bytes) : List Bytes :=
  if _h : bytes.length ≤ size ∨ size = 0 then [bytes]
  else bytes.take size :: chunk size (bytes.drop size)
termination_by bytes.length
decreasing_by simp; omega

/-- The sponge with rate `rate` bytes: pad the message with the domain byte, the final bit, and
absorb; then squeeze `length` bytes. -/
def sponge (rate : Nat) (domain : UInt8) (message : Bytes) (length : Nat) : Bytes := Id.run do
  let fill := rate - message.length % rate
  let padding := if fill == 1 then [domain ||| 0x80]
    else domain :: List.replicate (fill - 2) 0 ++ [0x80]
  let mut s := zeroState
  for block in chunk rate (message ++ padding) do
    s := permute (absorbBlock s block)
  let mut out : Array UInt8 := #[]
  for _ in [0:length / rate + 1] do
    out := out ++ (stateBytes s rate).toArray
    s := permute s
  return out.toList.take length

def shake256 (message : Bytes) (length : Nat) : Bytes := sponge 136 0x1F message length

def sha3_256 (message : Bytes) : Bytes := sponge 136 0x06 message 32

end Falcon.Keccak
