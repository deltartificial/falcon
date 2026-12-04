import Falcon

/-!
# `lake exe check [VECTORS]`

Runs the model on the library's vectors (default directory `../vectors`): every verification
vector, every known answer signature and every extra signature must verify, altered inputs must
not, and the model's encoders must give back the library's bytes.
-/

open Falcon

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

structure Tally where
  passed : Nat := 0
  failed : Nat := 0
  failures : Array String := #[]

abbrev CheckM := StateT Tally IO

def expect (ok : Bool) (what : String) : CheckM Unit :=
  if ok then modify fun t => { t with passed := t.passed + 1 }
  else modify fun t => { t with failed := t.failed + 1, failures := t.failures.push what }

def flipBit (bytes : Bytes) (index : Nat) (bit : Nat) : Bytes :=
  bytes.modify index (· ^^^ UInt8.ofNat (1 <<< bit))

def accepts (key : VerifyingKey) (signature context : Bytes) (id : HashIdentifier)
    (message : Bytes) : Bool :=
  match verify key signature context id message with
  | .ok result => result
  | .error _ => false

def keyAccepts (keyBytes signature context : Bytes) (id : HashIdentifier) (message : Bytes) :
    Bool :=
  match decodeVerifyingKey keyBytes with
  | some key => accepts key signature context id message
  | none => false

/-- Check one signature: it verifies, its encodings round-trip, and altered versions of the
signature, the context, the message, the hash identifier and the key are rejected. -/
def checkSignature (label : String) (keyBytes signature context : Bytes) (id : HashIdentifier)
    (message : Bytes) : CheckM Unit := do
  let some key := decodeVerifyingKey keyBytes
    | expect false s!"{label}: verifying key does not decode"
  expect (encodeVerifyingKey key.logn key.hNtt == keyBytes) s!"{label}: modq re-encoding"
  expect (ntt key.logn key.h == key.hNtt.toArray) s!"{label}: ntt (intt ĥ) = ĥ"
  let n := degree key.logn
  let bodyLength := signatureSize key.logn - 1 - nonceSize
  let body := signature.drop (1 + nonceSize)
  match compressedDecode n body with
  | none => expect false s!"{label}: signature body does not decode"
  | some s2 =>
    expect (compressedEncode bodyLength s2 == some body) s!"{label}: compressed re-encoding"
    -- A well-formed body for another s2: decoding succeeds, the norm or the equation fails.
    let other := s2.set 0 (if s2[0]! ≥ 0 then s2[0]! - 1 else s2[0]! + 1)
    match compressedEncode bodyLength other with
    | none => pure ()
    | some otherBody =>
      expect (!accepts key ((signature.take (1 + nonceSize)) ++ otherBody) context id message)
        s!"{label}: rejects another s2"
  expect (accepts key signature context id message) s!"{label}: accepts"
  let mu := computeMu key.hashedKey context id message
  expect (accepts key signature [] HashIdentifier.externalMu mu) s!"{label}: accepts external mu"
  let reject := fun (what : String) (ok : Bool) => expect (!ok) s!"{label}: rejects {what}"
  reject "another context" (accepts key signature (context ++ [0x73]) id message)
  reject "an empty context" (!context.isEmpty && accepts key signature [] id message)
  reject "another message" (accepts key signature context id (message ++ [0x00]))
  let otherId := if id.isRaw then HashIdentifier.sha3_256 else HashIdentifier.raw
  reject "another hash identifier" (accepts key signature context otherId message)
  reject "a context over 255 bytes"
    (accepts key signature (List.replicate 256 0) id message)
  reject "a flipped header bit" (accepts key (flipBit signature 0 0) context id message)
  reject "a flipped nonce bit" (accepts key (flipBit signature 7 3) context id message)
  reject "a flipped first body bit" (accepts key (flipBit signature 41 1) context id message)
  reject "a flipped middle bit"
    (accepts key (flipBit signature (signature.length / 2) 6) context id message)
  reject "a flipped last bit"
    (accepts key (flipBit signature (signature.length - 1) 7) context id message)
  reject "a truncated signature" (accepts key signature.dropLast context id message)
  reject "an extended signature" (accepts key (signature ++ [0]) context id message)
  reject "a flipped key bit"
    (keyAccepts (flipBit keyBytes (keyBytes.length / 2) 2) signature context id message)
  reject "a key with another header"
    (keyAccepts (flipBit keyBytes 0 4) signature context id message)

def logns : List Nat := (List.range (lognMax + 1)).filter (· ≥ lognMin)

def prehash (index : Nat) : HashIdentifier × Bytes :=
  if index % 2 == 0 then (HashIdentifier.raw, ascii "message")
  else (HashIdentifier.sha3_256, Keccak.sha3_256 (ascii "message"))

def splitAt (bytes : Bytes) (size : Nat) : Bytes × Bytes := (bytes.take size, bytes.drop size)

def checkVerifyFile (text : String) : CheckM Nat := do
  let mut count := 0
  for line in text.splitOn "\n" do
    match line.splitOn " " with
    | [_, indexText, keyHex, signatureHex] =>
      let index := indexText.toNat!
      let (some keyBytes, some signature) := (fromHex keyHex, fromHex signatureHex)
        | expect false s!"verify.txt: bad hex"
      let (id, message) := prehash index
      checkSignature s!"verify.txt line {count}" keyBytes signature (ascii "domain") id message
      count := count + 1
    | _ => pure ()
  return count

/-- The signing key's recomputed verifying key `(1, h = g / f)`, its hash carried in the key. -/
def checkSigningKey (label : String) (signingKey : Bytes) : CheckM (Option Bytes) := do
  let some key := decodeSigningKey signingKey
    | do expect false s!"{label}: signing key does not decode"; return none
  expect (encodeSigningKey key == signingKey) s!"{label}: trim re-encoding"
  let some verifyingKey := key.verifyingKey
    | do expect false s!"{label}: f is not invertible"; return none
  expect (hashVerifyingKey verifyingKey == key.hashedKey) s!"{label}: SHAKE256(h) matches"
  if let some hNtt := key.publicPolynomial then
    let h := intt key.logn hNtt.toArray
    expect (Poly.mul (Poly.ofInts key.f) h == Poly.ofInts key.g) s!"{label}: f · h = g"
  return some verifyingKey

def checkKeygenFile (text : String) : CheckM Nat := do
  let mut count := 0
  for line in text.splitOn "\n" do
    match line.splitOn " " with
    | [_, _, signingHex, verifyingHex] =>
      let (some signingKey, some verifyingKey) := (fromHex signingHex, fromHex verifyingHex)
        | expect false s!"keygen.txt: bad hex"
      let recomputed ← checkSigningKey s!"keygen.txt line {count}" signingKey
      expect (recomputed == some verifyingKey) s!"keygen.txt line {count}: h = g / f"
      count := count + 1
    | _ => pure ()
  return count

def readBytes (path : System.FilePath) : IO Bytes := return (← IO.FS.readBinFile path).toList

/-- The known answers: recompute each verifying key, check SHA3-256(sk ∥ vk ∥ sig) against
`kat.txt`, verify the signature and the extra signature. -/
def checkKnownAnswers (directory : System.FilePath) : CheckM (Nat × Nat) := do
  let mut signingKeys ← readBytes (directory / "signing_keys.bin")
  let mut signatures ← readBytes (directory / "kat_signatures.bin")
  let mut extras ← readBytes (directory / "extra_signatures.bin")
  let digests := (← IO.FS.readFile (directory / "kat.txt")).splitOn "\n" |>.filter (· ≠ "")
  let mut known := 0
  let mut extra := 0
  for logn in logns do
    for index in List.range 10 do
      let label := s!"known answer ({logn}, {index})"
      let (signingKey, restKeys) := splitAt signingKeys (signingKeySize logn)
      let (signature, restSignatures) := splitAt signatures (signatureSize logn)
      let (extraSignature, restExtras) := splitAt extras (signatureSize logn)
      signingKeys := restKeys
      signatures := restSignatures
      extras := restExtras
      let some verifyingKey ← checkSigningKey label signingKey | continue
      let expected := digests.find? (·.startsWith s!"{logn} {index} ")
      let digest := toHex (Keccak.sha3_256 (signingKey ++ verifyingKey ++ signature))
      expect (expected == some s!"{logn} {index} {digest}") s!"{label}: kat.txt digest"
      let (id, message) := prehash index
      checkSignature label verifyingKey signature (ascii "domain") id message
      known := known + 1
      let seed := Keccak.shake256 (ascii "extra" ++ [UInt8.ofNat logn, UInt8.ofNat index])
        (nonceSize + 28 * index + 1 + 100 * index + logn)
      let context := (seed.drop nonceSize).take (28 * index)
      let rawMessage := seed.drop (nonceSize + 28 * index)
      let (extraId, extraMessage) := if index % 3 == 1
        then (HashIdentifier.sha3_256, Keccak.sha3_256 rawMessage)
        else (HashIdentifier.raw, rawMessage)
      checkSignature s!"extra signature ({logn}, {index})" verifyingKey extraSignature context
        extraId extraMessage
      extra := extra + 1
  expect (signingKeys.isEmpty ∧ signatures.isEmpty ∧ extras.isEmpty) "binary files fully read"
  return (known, extra)

/-- FIPS 202 known answers. -/
def checkKeccak : CheckM Unit := do
  expect (toHex (Keccak.sha3_256 []) ==
    "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a") "SHA3-256('')"
  expect (toHex (Keccak.sha3_256 (ascii "abc")) ==
    "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532") "SHA3-256('abc')"
  expect (toHex (Keccak.sha3_256 (List.replicate 200 0xA3)) ==
    "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787") "SHA3-256(0xA3^200)"
  expect (toHex (Keccak.shake256 [] 32) ==
    "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f") "SHAKE256('', 32)"

def main (args : List String) : IO UInt32 := do
  let directory : System.FilePath := args.headD "../vectors"
  let run : CheckM (Nat × Nat × Nat × Nat) := do
    checkKeccak
    let verified ← checkVerifyFile (← IO.FS.readFile (directory / "verify.txt"))
    let keys ← checkKeygenFile (← IO.FS.readFile (directory / "keygen.txt"))
    let (known, extra) ← checkKnownAnswers directory
    return (verified, keys, known, extra)
  let ((verified, keys, known, extra), tally) ← run.run {}
  IO.println (s!"verify.txt signatures: {verified}, keygen.txt keys: {keys}, " ++
    s!"known answer signatures: {known}, extra signatures: {extra}")
  IO.println s!"checks passed: {tally.passed}, failed: {tally.failed}"
  for failure in tally.failures.toList.take 20 do IO.eprintln s!"FAILED {failure}"
  let complete := verified == 18 ∧ keys == 18 ∧ known == 90 ∧ extra == 90
  if !complete then IO.eprintln "missing vectors"
  return if tally.failed == 0 ∧ complete then 0 else 1
