import Falcon

/-!
# `lake exe gen [VECTORS [OUTPUT]]`

Writes the conformance vectors of `vectors/formal/` (default output directory
`VECTORS/formal`, `VECTORS` defaulting to `../vectors`): one file `lognL.txt` per degree, one
case per line,

    name verdict plain evm reason hash_id verifying_key signature context message

`verdict` is the model's `verifyBytes` (the library's rule, an error counted as a rejection),
`plain` the plain rule of `Falcon/Departures.lean` (norm bound only), `evm` the EVM verifiers'
entry points as modelled there (`evmVerifyBytes`), `reason` the first check
that fails (`accept` when none does), `hash_id` the C ABI's identifier in two hex digits (`00`
raw, `fe` external mu, otherwise the last byte of the NIST hash OID), and the byte strings are
hex, `-` when empty.

The inputs come from `vectors/` (the known answer and extra signatures) or are built here from
the known answer signing key 0 of each degree (`Falcon/Lattice.lean`); the verdicts come from
the model alone.
-/

open Falcon Falcon.Lattice

def logns : List Nat := (List.range (lognMax + 1)).filter (· ≥ lognMin)

/-- The pre-hash identifiers of the C ABI: code, name, digest length. -/
def prehashes : List (Nat × String × Nat) :=
  [(0x01, "sha256", 32), (0x02, "sha384", 48), (0x03, "sha512", 64), (0x06, "sha512-256", 32),
   (0x08, "sha3-256", 32), (0x09, "sha3-384", 48), (0x0A, "sha3-512", 64),
   (0x0B, "shake128", 32), (0x0C, "shake256", 64)]

def externalMuCode : Nat := 0xFE

def identifier : Nat → HashIdentifier := abiIdentifier

structure Case where
  name : String
  key : Bytes
  signature : Bytes
  context : Bytes
  code : Nat
  message : Bytes

/-- `verifyBytesWith rule` on the case, given `decodeVerifyingKey c.key` (decoded once per key:
this is the definition of `verifyBytesWith` with the decoding shared). -/
def Case.evaluate (c : Case) (decoded : Option VerifyingKey) (rule : Rule) : Bool :=
  match decoded with
  | none => false
  | some key =>
    match verifyWith rule key c.signature c.context (identifier c.code) c.message with
    | .ok result => result
    | .error _ => false

/-- The first check that fails, in the library's order; `accept` if none. -/
def Case.reason (c : Case) (decoded : Option VerifyingKey) : String :=
  match c.key with
  | [] => "key-length"
  | header :: _ =>
    let logn := header.toNat % 16
    if header.toNat / 16 ≠ 0 ∨ logn < lognMin ∨ logn > lognMax then "key-header"
    else if c.key.length ≠ verifyingKeySize logn then "key-length"
    else match decoded with
    | none => "key-encoding"
    | some key =>
      if c.context.length > contextSizeMax then "context-length"
      else if c.code == externalMuCode ∧ c.message.length ≠ muSize then "mu-length"
      else
        let mu := if c.code == externalMuCode then c.message
          else computeMu key.hashedKey c.context (identifier c.code) c.message
        let n := degree logn
        if c.signature.length ≠ signatureSize logn then "signature-length"
        else if c.signature.head? ≠ some (signatureHeader logn) then "signature-header"
        else match compressedDecode n (c.signature.drop (1 + nonceSize)) with
        | none => "s2-encoding"
        | some s2 =>
          let c := hashToPoint n ((c.signature.drop 1).take nonceSize) mu
          let s1 := computeS1 key.h c s2
          if squaredNorm s2 = 0 then "s2-zero"
          else if !(s1.all (·.natAbs ≤ coefficientBound)) then "s1-bound"
          else if squaredNorm s1 + squaredNorm s2 > squaredNormBound logn then "norm"
          else "accept"

def field (bytes : Bytes) : String := if bytes.isEmpty then "-" else toHex bytes

def word (b : Bool) : String := if b then "accept" else "reject"

def Case.evm (c : Case) : Bool := evmVerifyBytes abiDegrees c.key c.signature c.context c.code c.message

def Case.line (c : Case) (verdict plain : Bool) (reason : String) : String :=
  s!"{c.name} {word verdict} {word plain} {word c.evm} {reason} {toHex [UInt8.ofNat c.code]} " ++
    s!"{field c.key} {field c.signature} {field c.context} {field c.message}"

/-! ## Signatures built from a signing key -/

def bodySize (logn : Nat) : Nat := signatureSize logn - 1 - nonceSize

def encodeSignature (logn : Nat) (nonce : Bytes) (s2 : List Int) : Option Bytes :=
  (compressedEncode (bodySize logn) s2).map (signatureHeader logn :: nonce ++ ·)

/-- `s2` encodes, `s2 ≠ 0`, `‖s‖² ≤ β²` and every `|s1_j| ≤ 840` except at `free`. -/
def fits (logn : Nat) (free : Option Nat) (s : Short) : Bool :=
  (compressedEncode (bodySize logn) s.s2.toList).isSome && s.s2.any (· != 0) &&
    s.sqNorm ≤ squaredNormBound logn &&
    (List.range (degree logn)).all fun j => some j == free || s.s1[j]!.natAbs ≤ coefficientBound

structure Signer where
  logn : Nat
  basis : Basis
  hashedKey : Bytes

def Signer.bound (signer : Signer) : Int := squaredNormBound signer.logn

def Signer.mu (signer : Signer) (context : Bytes) (code : Nat) (message : Bytes) : Bytes :=
  computeMu signer.hashedKey context (identifier code) message

/-- Try nonces `SHAKE256("formal" ∥ logn ∥ attempt ∥ label)` until `build` gives a short vector
for `c = HashToPoint(nonce ∥ mu)`, starting from Babai's. -/
def Signer.construct (signer : Signer) (label : String) (mu : Bytes)
    (build : Short → Option Short) (attempts : Nat := 24) : Option Bytes := Id.run do
  for attempt in [0:attempts] do
    let nonce := Keccak.shake256
      (ascii "formal" ++ [UInt8.ofNat signer.logn, UInt8.ofNat attempt] ++ ascii label) nonceSize
    let c := hashToPoint (degree signer.logn) nonce mu
    if let some s := build (babai signer.basis c) then
      if let some signature := encodeSignature signer.logn nonce s.s2.toList then
        return some signature
  return none

def everyMove : Move → Bool := fun _ => true

/-- An ordinary signature: Babai's vector, shortened below 85 % of the bound. -/
def Signer.ordinary (signer : Signer) (s : Short) : Option Short :=
  let s := descend signer.basis everyMove s (signer.bound * 85 / 100) (weight := 2)
  if fits signer.logn none s then some s else none

/-- `‖(s1, s2)‖² = target` exactly. -/
def Signer.atNorm (signer : Signer) (target : Int) (s : Short) : Option Short :=
  let start := descend signer.basis everyMove s (signer.bound * 9 / 10) (weight := 3)
  let encodes := fun (s : Short) =>
    (compressedEncode (bodySize signer.logn) s.s2.toList).isSome &&
      s.s1.all (·.natAbs ≤ coefficientBound)
  hitNorm signer.basis encodes target start (if signer.logn ≥ 9 then 6 else 400)

/-- Coefficient 0 of `s1` (`side = 1`) or `s2` (`side = 2`) equal to `value`, the rest of the
vector within the plain bound: large steps from half the bound, or (small degrees, where that
fails) the cheapest steps from the shortest vector the descent finds. -/
def Signer.coefficient (signer : Signer) (side : Nat) (value : Int) (s : Short) :
    Option Short :=
  let check := fun (s : Short) =>
    let reached := (if side == 1 then s.s1[0]! else s.s2[0]!) == value
    if reached && fits signer.logn (if side == 1 then some 0 else none) s then some s else none
  let stop := signer.bound * 9 / 10
  (check (walkCoefficient signer.basis side 0 value
      (descend signer.basis everyMove s (signer.bound / 2)) stop true)) <|>
    if signer.logn ≥ 9 then none
    else check (walkCoefficient signer.basis side 0 value (descend signer.basis everyMove s)
      stop false)

/-! ## The cases of one degree -/

def flipBit (bytes : Bytes) (index bit : Nat) : Bytes :=
  bytes.modify index (· ^^^ UInt8.ofNat (1 <<< bit))

/-- The compressed encoding of `(negative, magnitude)` pairs, `-0` and magnitudes above 840
included, or `none` if it does not fit. -/
def encodeRaw (size : Nat) (coefficients : List (Bool × Nat)) : Option Bytes :=
  let bits := coefficients.flatMap fun (negative, m) =>
    negative :: (bitsOf 7 (m % 128) ++ List.replicate (m / 128) false ++ [true])
  if bits.length ≤ 8 * size then some (packBytes size bits) else none

def signs (s2 : List Int) : List (Bool × Nat) := s2.map fun x => (decide (x < 0), x.natAbs)

def hex2 (b : Nat) : String := toHex [UInt8.ofNat b]

structure Sources where
  signingKeys : Bytes
  katSignatures : Bytes
  extraSignatures : Bytes

def offset (size : Nat → Nat) (logn : Nat) : Nat :=
  ((List.range logn).filter (· ≥ lognMin)).foldl (fun sum l => sum + 10 * size l) 0

def item (bytes : Bytes) (size : Nat → Nat) (logn index : Nat) : Bytes :=
  (bytes.drop (offset size logn + index * size logn)).take (size logn)

/-- The known answer message (`vectors/README.md`): "message", raw for an even index and
SHA3-256 pre-hashed for an odd one, context "domain". -/
def knownAnswerInput (index : Nat) : Nat × Bytes :=
  if index % 2 == 0 then (0, ascii "message") else (0x08, Keccak.sha3_256 (ascii "message"))

/-- The extra signature's context and message (`vectors/README.md`). -/
def extraInput (logn index : Nat) : Bytes × Nat × Bytes :=
  let seed := Keccak.shake256 (ascii "extra" ++ [UInt8.ofNat logn, UInt8.ofNat index])
    (nonceSize + 28 * index + 1 + 100 * index + logn)
  let context := (seed.drop nonceSize).take (28 * index)
  let raw := seed.drop (nonceSize + 28 * index)
  if index % 3 == 1 then (context, 0x08, Keccak.sha3_256 raw) else (context, 0, raw)

/-- The cases of one degree, and the names of those that could not be built. -/
def casesFor (sources : Sources) (logn : Nat) : Except String (Array Case × Array String) := do
  let some signingKey := decodeSigningKey (item sources.signingKeys signingKeySize logn 0)
    | throw s!"logn {logn}: signing key 0 does not decode"
  let some basis := basisOf signingKey | throw s!"logn {logn}: no NTRU basis"
  let key := basis.verifyingKey
  let signer : Signer := ⟨logn, basis, hashVerifyingKey key⟩
  let mut cases : Array Case := #[]
  -- Accepted signatures of vectors/: the known answers and the extra signatures.
  for index in List.range 10 do
    let some sk := decodeSigningKey (item sources.signingKeys signingKeySize logn index)
      | throw s!"logn {logn}: signing key {index} does not decode"
    let some vk := sk.verifyingKey | throw s!"logn {logn}: key {index} not invertible"
    let (code, message) := knownAnswerInput index
    cases := cases.push ⟨s!"known-answer-{index}", vk,
      item sources.katSignatures signatureSize logn index, ascii "domain", code, message⟩
  for index in List.range 10 do
    let some sk := decodeSigningKey (item sources.signingKeys signingKeySize logn index)
      | throw s!"logn {logn}: signing key {index} does not decode"
    let some vk := sk.verifyingKey | throw s!"logn {logn}: key {index} not invertible"
    let (context, code, message) := extraInput logn index
    cases := cases.push ⟨s!"extra-{index}", vk,
      item sources.extraSignatures signatureSize logn index, context, code, message⟩
  -- The base case: known answer 0 (raw, "domain", "message"), and its variations.
  let base := item sources.katSignatures signatureSize logn 0
  let baseContext := ascii "domain"
  let baseMessage := ascii "message"
  let baseMu := signer.mu baseContext 0 baseMessage
  let variation := fun (name : String) (k signature context : Bytes) (code : Nat)
      (message : Bytes) => (⟨name, k, signature, context, code, message⟩ : Case)
  let fresh := fun (name : String) (context : Bytes) (code : Nat) (message : Bytes)
      (build : Short → Option Short) =>
    (signer.construct name (signer.mu context code message) build).map fun signature =>
      (⟨name, key, signature, context, code, message⟩ : Case)
  let mut missing : Array String := #[]
  let push := fun (cases : Array Case) (missing : Array String) (name : String)
      (c : Option Case) =>
    match c with
    | some c => (cases.push c, missing)
    | none => (cases, missing.push name)
  -- Every hash identifier, with the right digest length and a wrong one (not checked: the
  -- digest is the message).
  let formalContext := ascii "formal"
  (cases, missing) := push cases missing "hash-raw"
    (fresh "hash-raw" formalContext 0 (ascii "formal vectors") signer.ordinary)
  for (code, name, size) in prehashes do
    let digest := Keccak.shake256 (ascii name) size
    (cases, missing) := push cases missing s!"hash-{name}"
      (fresh s!"hash-{name}" formalContext code digest signer.ordinary)
    let wrong := if code % 2 == 0 then size - 1 else size + 1
    (cases, missing) := push cases missing s!"hash-{name}-length-{wrong}"
      (fresh s!"hash-{name}-length-{wrong}" formalContext code
        (Keccak.shake256 (ascii name) wrong) signer.ordinary)
  -- Another identifier than the one signed.
  for c in cases do
    if c.name == "hash-sha256" then
      cases := cases.push { c with name := "hash-sha256-as-sha3-256", code := 0x08 }
      cases := cases.push { c with name := "hash-sha256-as-sha512-256", code := 0x06 }
      cases := cases.push { c with name := "hash-sha256-as-raw", code := 0 }
    if c.name == "hash-raw" then
      cases := cases.push { c with name := "hash-raw-as-sha256", code := 0x01 }
  -- Contexts of 0, 1 and 255 bytes; 254 and 256 bytes rejected.
  let longContext := (Keccak.shake256 (ascii "context") 256).take 255
  for size in [0, 1, 255] do
    (cases, missing) := push cases missing s!"context-{size}"
      (fresh s!"context-{size}" (longContext.take size) 0 (ascii "formal vectors")
        signer.ordinary)
  for c in cases do
    if c.name == "context-255" then
      cases := cases.push { c with name := "context-255-as-254", context := c.context.take 254 }
  cases := cases.push (variation "context-256" key base (longContext ++ [0]) 0 baseMessage)
  cases := cases.push (variation "context-altered" key base (baseContext ++ [0x73]) 0 baseMessage)
  cases := cases.push (variation "context-empty" key base [] 0 baseMessage)
  cases := cases.push (variation "message-altered" key base baseContext 0 (baseMessage ++ [0]))
  cases := cases.push (variation "message-truncated" key base baseContext 0 baseMessage.dropLast)
  -- External mu.
  cases := cases.push (variation "external-mu" key base [] externalMuCode baseMu)
  cases := cases.push
    (variation "external-mu-context-unused" key base baseContext externalMuCode baseMu)
  cases := cases.push
    (variation "external-mu-context-256" key base (longContext ++ [0]) externalMuCode baseMu)
  cases := cases.push (variation "external-mu-63" key base [] externalMuCode baseMu.dropLast)
  cases := cases.push (variation "external-mu-65" key base [] externalMuCode (baseMu ++ [0]))
  cases := cases.push (variation "external-mu-empty" key base [] externalMuCode [])
  cases := cases.push
    (variation "external-mu-altered" key base [] externalMuCode (flipBit baseMu 0 0))
  -- The norm bound: exactly at it, and one above.
  (cases, missing) := push cases missing "norm-at-bound"
    (fresh "norm-at-bound" [] 0 (ascii "formal norm-at-bound") (signer.atNorm signer.bound))
  (cases, missing) := push cases missing "norm-above-bound"
    (fresh "norm-above-bound" [] 0 (ascii "formal norm-above-bound")
      (signer.atNorm (signer.bound + 1)))
  -- Coefficients of s1 at ±840 and ±841, of s2 at ±840 (with the rest within the bound).
  for (side, value) in [(1, (840 : Int)), (1, -840), (1, 841), (1, -841), (2, 840), (2, -840)] do
    let name := s!"s{side}-{if value < 0 then "minus" else "plus"}-{value.natAbs}"
    (cases, missing) := push cases missing name
      (fresh name [] 0 (ascii s!"formal {name}") (signer.coefficient side value))
  -- Encodings of s2: ±841, -0, nonzero padding, zero, an empty body.
  let baseBody := base.drop (1 + nonceSize)
  let prefix_ := base.take (1 + nonceSize)
  let some baseS2 := compressedDecode (degree logn) baseBody
    | throw s!"logn {logn}: known answer 0 does not decode"
  for (negative, label) in [(false, "plus"), (true, "minus")] do
    if let some body := encodeRaw (bodySize logn) ((signs baseS2).set 0 (negative, 841)) then
      cases := cases.push (variation s!"s2-{label}-841" key (prefix_ ++ body) baseContext 0
        baseMessage)
  -- -0 in place of a zero coefficient of the first known answer signature that has one.
  let withZero := (List.range 10).findSome? fun index =>
    let signature := item sources.katSignatures signatureSize logn index
    (compressedDecode (degree logn) (signature.drop (1 + nonceSize))).bind fun s2 =>
      (s2.findIdx? (· == 0)).bind fun position =>
        (encodeRaw (bodySize logn) ((signs s2).set position (true, 0))).map fun body =>
          (index, signature.take (1 + nonceSize) ++ body)
  match withZero with
  | some (index, signature) =>
    let some sk := decodeSigningKey (item sources.signingKeys signingKeySize logn index)
      | throw s!"logn {logn}: signing key {index} does not decode"
    let some vk := sk.verifyingKey | throw s!"logn {logn}: key {index} not invertible"
    let (code, message) := knownAnswerInput index
    cases := cases.push (variation "s2-minus-zero" vk signature baseContext code message)
  | none =>
    -- None has a zero coefficient: build one with s2_0 = 0.
    let message := ascii "formal s2-minus-zero"
    let built := (signer.construct "s2-minus-zero" (signer.mu [] 0 message)
      (signer.coefficient 2 0)).bind fun signature =>
        (compressedDecode (degree logn) (signature.drop (1 + nonceSize))).bind fun s2 =>
          (encodeRaw (bodySize logn) ((signs s2).set 0 (true, 0))).map fun body =>
            (⟨"s2-minus-zero", key, signature.take (1 + nonceSize) ++ body, [], 0, message⟩ : Case)
    (cases, missing) := push cases missing "s2-minus-zero" built
  let used := (compressBits baseS2).length
  if used < 8 * bodySize logn then
    cases := cases.push (variation "padding-first-bit" key
      (flipBit base (1 + nonceSize + used / 8) (used % 8)) baseContext 0 baseMessage)
    cases := cases.push (variation "padding-last-bit" key
      (flipBit base (base.length - 1) 7) baseContext 0 baseMessage)
  else
    missing := missing.push "padding"
  if let some zero := encodeSignature logn (prefix_.drop 1) (List.replicate (degree logn) 0) then
    cases := cases.push (variation "s2-zero" key zero baseContext 0 baseMessage)
  cases := cases.push (variation "body-zero" key
    (prefix_ ++ List.replicate (bodySize logn) 0) baseContext 0 baseMessage)
  cases := cases.push (variation "nonce-altered" key (flipBit base 1 0) baseContext 0 baseMessage)
  -- Every other header byte with the same high or low nibble.
  for value in List.range 16 do
    for header in [16 * value + logn, 0x30 + value] do
      if header != 0x30 + logn then
        cases := cases.push (variation s!"signature-header-{hex2 header}" key
          (UInt8.ofNat header :: base.drop 1) baseContext 0 baseMessage)
  for value in List.range 16 do
    for header in [16 * value + logn, value] do
      if header != logn then
        cases := cases.push (variation s!"key-header-{hex2 header}"
          (UInt8.ofNat header :: key.drop 1) base baseContext 0 baseMessage)
  -- Lengths.
  cases := cases.push (variation "signature-truncated" key base.dropLast baseContext 0 baseMessage)
  cases := cases.push (variation "signature-extended" key (base ++ [0]) baseContext 0 baseMessage)
  cases := cases.push (variation "signature-empty" key [] baseContext 0 baseMessage)
  cases := cases.push (variation "key-truncated" key.dropLast base baseContext 0 baseMessage)
  cases := cases.push (variation "key-extended" (key ++ [0]) base baseContext 0 baseMessage)
  cases := cases.push (variation "key-empty" [] base baseContext 0 baseMessage)
  -- modq: the first value of ĥ set to q - 1 (a valid key), q and 2^14 - 1 (invalid).
  let some decoded := decodeVerifyingKey key | throw s!"logn {logn}: key does not decode"
  for (value, label) in [(q - 1, "q-minus-1"), (q, "q"), (2 ^ 14 - 1, "16383")] do
    cases := cases.push (variation s!"key-modq-{label}"
      (encodeVerifyingKey logn (decoded.hNtt.set 0 value)) base baseContext 0 baseMessage)
  return (cases, missing)

def readBytes (path : System.FilePath) : IO Bytes := return (← IO.FS.readBinFile path).toList

def main (args : List String) : IO UInt32 := do
  let directory : System.FilePath := args.headD "../vectors"
  let output : System.FilePath := (args.drop 1).headD (directory / "formal").toString
  let sources : Sources := ⟨← readBytes (directory / "signing_keys.bin"),
    ← readBytes (directory / "kat_signatures.bin"), ← readBytes (directory / "extra_signatures.bin")⟩
  IO.FS.createDirAll output
  let mut failed := false
  for logn in logns do
    let start ← IO.monoMsNow
    match casesFor sources logn with
    | .error message => IO.eprintln message; failed := true
    | .ok (cases, missing) =>
      -- A coefficient of 840 alone exceeds β² for logn 2 and 3 (`small_bounds`): the ±840 and
      -- ±841 cases cannot be built there. Anything else missing is a failure.
      let expected := missing.all fun name => logn < 4 ∧ (name.startsWith "s1-" ∨ name.startsWith "s2-")
      if !missing.isEmpty then
        IO.eprintln s!"logn {logn}: not built: {", ".intercalate missing.toList}"
      if !expected then failed := true
      let mut lines := #[]
      let mut accepted := 0
      let mut cache : Bytes × Option VerifyingKey := ([], none)
      for c in cases do
        if cache.1 != c.key then cache := (c.key, decodeVerifyingKey c.key)
        let verdict := c.evaluate cache.2 acceptable
        let reason := c.reason cache.2
        if (reason == "accept") != verdict then
          IO.eprintln s!"logn {logn} {c.name}: reason {reason} but verdict {verdict}"
          failed := true
        if verdict then accepted := accepted + 1
        lines := lines.push (c.line verdict (c.evaluate cache.2 plainAcceptable) reason)
      IO.FS.writeFile (output / s!"logn{logn}.txt") ("\n".intercalate lines.toList ++ "\n")
      IO.println s!"logn {logn}: {lines.size} cases, {accepted} accepted ({(← IO.monoMsNow) - start} ms)"
  return if failed then 1 else 0
