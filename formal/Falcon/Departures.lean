import Falcon.Verify

/-!
# Departures from the plain rule

The plain acceptance rule of FN-DSA (as in the Falcon specification) is the norm bound alone:
accept iff `‖(s1, s2)‖² ≤ β²`. The implementations depart from it, deliberately, in a few places;
this file states each departure as a definition and proves the facts that bound it.

1. **The library's rule** (`acceptable`, used by `src/verify.zig`, the C ABI, every binding and
   the EVM verifier, and by the `fn-dsa` reference crate): also reject a coefficient `|s1_i| > 840`
   (the 32-bit norm saturates) and `s2 = 0` (the overflow check `‖s1‖² ≥ 2^32 - ‖s2‖²` fires).
   * It only rejects more: `acceptable_plain`, `verifyMu_plain`, `verify_plain`; the errors are
     the same (`verifyWith_error`).
   * The `|s1_i| > 840` rejection changes a verdict only when `‖s1‖² ≥ 841² = 707281`
     (`s1_departure_norm`), which is above `β²` for logn 2 and 3 (`s1_departure_none_small`)
     and more than 2 % of `β²` for FN-DSA-512 and 1 % for FN-DSA-1024
     (`s1_departure_share`). How often a signer that does not enforce it (the library and the
     reference resample) would produce such a signature is only argued, in `formal/README.md`.
   * `s2 = 0` changes a verdict only for signatures whose plain verdict does not depend on the
     key: with `s2 = 0`, `s1 = c` whatever `h` is (`computeS1_zero`), so the plain rule gives
     every key of the degree the same verdict (`plainVerifyMu_zero`). Such a signature binds no
     key; anyone who finds a nonce with `‖c‖² ≤ β²` could produce it. That this happens with
     negligible probability for a uniform `c` is argued, not proved.
2. **Supported degrees**: the C ABI and the bindings over it decode only keys of logn 9 and 10.
   `restricted degrees` models a front end that rejects every key whose header is outside
   `degrees` and is otherwise the library: it never accepts what the library rejects
   (`restricted_sound`) and agrees with it on the degrees it supports (`restricted_agrees`).
3. **The EVM verifiers** (`solidity/`, `evmVerifyBytes`): logn 9 and 10, never a revert (an
   error is `false`), a pre-hashed digest only of its hash's length (`digestLength`), and
   external mu through `verifyMu`, which takes no context. Outside external mu they only reject
   more (`evm_sound`); external mu is the library with an empty context (`evm_externalMu`), so it
   differs only by accepting where the library refuses a context over 255 bytes it would not use.
4. **Interfaces**: with the identifier `0xFE` the message is `mu` itself and the context is not
   used (`verify_externalMu`), only its length checked; a pre-hashed message is the digest, whose
   length is not checked against the hash function (stated by the definition of `computeMu`).
-/

namespace Falcon

/-! ## The plain rule -/

def plainAcceptable (logn : Nat) (s1 s2 : List Int) : Bool :=
  squaredNorm s1 + squaredNorm s2 ≤ squaredNormBound logn

def plainVerifyMu (key : VerifyingKey) (signature mu : Bytes) : Bool :=
  verifyMuWith plainAcceptable key signature mu

def plainVerify (key : VerifyingKey) (signature context : Bytes) (id : HashIdentifier)
    (message : Bytes) : Except VerifyError Bool :=
  verifyWith plainAcceptable key signature context id message

/-! ## The library's rule only rejects more -/

theorem acceptable_eq (logn : Nat) (s1 s2 : List Int) :
    acceptable logn s1 s2 = (plainAcceptable logn s1 s2 && decide (squaredNorm s2 > 0) &&
      s1.all (·.natAbs ≤ coefficientBound)) := by
  unfold acceptable plainAcceptable
  rw [Bool.eq_iff_iff]
  simp only [decide_eq_true_eq, Bool.and_eq_true]
  exact ⟨fun ⟨a, b, c⟩ => ⟨⟨c, a⟩, b⟩, fun ⟨⟨c, a⟩, b⟩ => ⟨a, b, c⟩⟩

theorem acceptable_plain {logn : Nat} {s1 s2 : List Int} (h : acceptable logn s1 s2 = true) :
    plainAcceptable logn s1 s2 = true := by
  rw [acceptable_eq] at h
  simp only [Bool.and_eq_true] at h
  exact h.1.1

theorem verifyMuWith_mono {r1 r2 : Rule} (hr : ∀ l a b, r1 l a b = true → r2 l a b = true)
    {key : VerifyingKey} {signature mu : Bytes} (h : verifyMuWith r1 key signature mu = true) :
    verifyMuWith r2 key signature mu = true := by
  unfold verifyMuWith at *
  by_cases h1 : signature.length ≠ signatureSize key.logn
  · simp [h1] at h
  by_cases h2 : signature.head? ≠ some (signatureHeader key.logn)
  · simp [h2] at h
  simp only [h1, h2, ↓reduceIte] at h ⊢
  cases hd : compressedDecode (degree key.logn) (signature.drop (1 + nonceSize)) with
  | none => simp [hd] at h
  | some s2 =>
    simp only [hd] at h ⊢
    exact hr _ _ _ h

theorem verifyMu_plain {key : VerifyingKey} {signature mu : Bytes}
    (h : verifyMu key signature mu = true) : plainVerifyMu key signature mu = true :=
  verifyMuWith_mono (fun _ _ _ => acceptable_plain) h

theorem verifyWith_mono {r1 r2 : Rule} (hr : ∀ l a b, r1 l a b = true → r2 l a b = true)
    {key : VerifyingKey} {signature context : Bytes} {id : HashIdentifier} {message : Bytes}
    (h : verifyWith r1 key signature context id message = .ok true) :
    verifyWith r2 key signature context id message = .ok true := by
  unfold verifyWith at *
  by_cases h1 : context.length > contextSizeMax
  · simp [h1] at h
  by_cases h2 : (id == HashIdentifier.externalMu) = true
  · by_cases h3 : message.length ≠ muSize
    · simp [h1, h2, h3] at h
    · simp only [h1, h2, h3, ↓reduceIte, Except.ok.injEq] at h ⊢
      exact verifyMuWith_mono hr h
  · simp only [h1, h2, ↓reduceIte, Except.ok.injEq, Bool.false_eq_true] at h ⊢
    exact verifyMuWith_mono hr h

theorem verify_plain {key : VerifyingKey} {signature context : Bytes} {id : HashIdentifier}
    {message : Bytes} (h : verify key signature context id message = .ok true) :
    plainVerify key signature context id message = .ok true :=
  verifyWith_mono (fun _ _ _ => acceptable_plain) h

/-- The errors do not depend on the rule. -/
theorem verifyWith_error (r1 r2 : Rule) (key : VerifyingKey) (signature context : Bytes)
    (id : HashIdentifier) (message : Bytes) (e : VerifyError) :
    verifyWith r1 key signature context id message = .error e ↔
      verifyWith r2 key signature context id message = .error e := by
  unfold verifyWith
  by_cases h1 : context.length > contextSizeMax
  · simp [h1]
  by_cases h2 : (id == HashIdentifier.externalMu) = true
  · by_cases h3 : message.length ≠ muSize
    · simp [h1, h2, h3]
    · simp [h1, h2, h3]
  · simp [h1, h2]

/-! ## The bound 840 on `s1` -/

theorem sq_le_squaredNorm {x : Int} {l : List Int} (hx : x ∈ l) :
    x.natAbs * x.natAbs ≤ squaredNorm l := by
  induction l with
  | nil => cases hx
  | cons y l ih =>
    simp only [squaredNorm, List.map_cons, List.sum_cons] at *
    rcases List.mem_cons.mp hx with rfl | hx
    · omega
    · have := ih hx; omega

/-- A verdict the bound 840 changes (plain accept, library reject, `s2 ≠ 0`) has
`‖s1‖² ≥ 841²`. -/
theorem s1_departure_norm {logn : Nat} {s1 s2 : List Int}
    (hplain : plainAcceptable logn s1 s2 = true) (hreject : acceptable logn s1 s2 = false)
    (hs2 : squaredNorm s2 > 0) : 841 * 841 ≤ squaredNorm s1 := by
  have hs2' : decide (squaredNorm s2 > 0) = true := decide_eq_true hs2
  rw [acceptable_eq, hplain, hs2', Bool.true_and, Bool.true_and, List.all_eq_false] at hreject
  obtain ⟨x, hx, hbig⟩ := hreject
  have hbig : 841 ≤ x.natAbs := by
    have : ¬ x.natAbs ≤ 840 := fun h => by simp [coefficientBound, h] at hbig
    omega
  exact Nat.le_trans (Nat.mul_le_mul hbig hbig) (sq_le_squaredNorm hx)

/-- `β² < 841²` for logn 2 and 3 (and the unused 0 and 1). -/
theorem small_bounds : ∀ logn < 4, squaredNormBound logn < 841 * 841 := by decide

/-- For logn 2 and 3 the bound 840 never changes a verdict: plain acceptance with `s2 ≠ 0` is the
library's acceptance. -/
theorem s1_departure_none_small {logn : Nat} (hlogn : logn < 4) {s1 s2 : List Int}
    (hplain : plainAcceptable logn s1 s2 = true) (hs2 : squaredNorm s2 > 0) :
    acceptable logn s1 s2 = true := by
  cases h : acceptable logn s1 s2
  · have := s1_departure_norm hplain h hs2
    have := small_bounds logn hlogn
    simp only [plainAcceptable, decide_eq_true_eq] at hplain
    omega
  · rfl

/-- `841²` is more than 2 % of `β²` for FN-DSA-512 and more than 1 % for FN-DSA-1024: a
signature the bound changes spends that share of its whole budget on one coefficient of `s1`. -/
theorem s1_departure_share :
    50 * (841 * 841) > squaredNormBound 9 ∧ 100 * (841 * 841) > squaredNormBound 10 := by
  decide

/-! ## `s2 = 0` -/

theorem foldl_zero_terms (n : Nat) (a b : Poly) (k : Nat) (ha : ∀ i : Nat, a[i]! = 0) :
    ∀ (l : List Nat) (init : Nat), l.foldl (fun sum i =>
      if i ≤ k then sum + a[i]! * b[k - i]! else sum + a[i]! * (q - b[n + k - i]!)) init = init
  | [], _ => rfl
  | i :: l, init => by
    simp only [List.foldl_cons, ha i, Nat.zero_mul, Nat.add_zero, ite_self]
    exact foldl_zero_terms n a b k ha l init

/-- A product by a polynomial whose coefficients are all zero does not depend on the other
factor. -/
theorem mul_zero_left (a b b' : Poly) (ha : ∀ i : Nat, a[i]! = 0) : Poly.mul a b = Poly.mul a b' := by
  unfold Poly.mul
  simp only
  congr 1
  funext k
  rw [foldl_zero_terms a.size a b k.val ha, foldl_zero_terms a.size a b' k.val ha]

theorem ofInts_replicate_zero (n i : Nat) : (Poly.ofInts (List.replicate n 0))[i]! = 0 := by
  unfold Poly.ofInts
  by_cases hi : i < n
  · simp [hi, modq]
  · simp [hi]

/-- With `s2 = 0`, `s1 = c - 0·h` is the same for every `h`. -/
theorem computeS1_zero (h h' : Poly) (c : List Nat) (n : Nat) :
    computeS1 h c (List.replicate n 0) = computeS1 h' c (List.replicate n 0) := by
  unfold computeS1
  rw [mul_zero_left _ h h' (ofInts_replicate_zero n)]

/-- Under the plain rule, a signature whose `s2` is zero gets the same verdict from every key of
its degree. -/
theorem plainVerifyMu_zero (key key' : VerifyingKey) (hlogn : key.logn = key'.logn)
    (signature mu : Bytes)
    (hzero : compressedDecode (degree key.logn) (signature.drop (1 + nonceSize)) =
      some (List.replicate (degree key.logn) 0)) :
    plainVerifyMu key signature mu = plainVerifyMu key' signature mu := by
  unfold plainVerifyMu verifyMuWith
  simp only
  rw [← hlogn, hzero]
  simp only
  rw [computeS1_zero key.h key'.h]

/-! ## Supported degrees -/

/-- Verification on encoded inputs under a rule; an error (context over 255 bytes, external mu
not 64 bytes, a key that does not decode) is a rejection. -/
def verifyBytesWith (rule : Rule) (keyBytes signature context : Bytes) (id : HashIdentifier)
    (message : Bytes) : Bool :=
  match decodeVerifyingKey keyBytes with
  | none => false
  | some key =>
    match verifyWith rule key signature context id message with
    | .ok result => result
    | .error _ => false

/-- The library on encoded inputs. -/
def verifyBytes : Bytes → Bytes → Bytes → HashIdentifier → Bytes → Bool :=
  verifyBytesWith acceptable

/-- A front end that rejects every key whose header byte is not in `degrees`. -/
def restricted (degrees : List Nat) (keyBytes signature context : Bytes) (id : HashIdentifier)
    (message : Bytes) : Bool :=
  (keyBytes.head?.map (·.toNat) |>.any (· ∈ degrees)) &&
    verifyBytes keyBytes signature context id message

theorem restricted_sound {degrees : List Nat} {keyBytes signature context : Bytes}
    {id : HashIdentifier} {message : Bytes}
    (h : restricted degrees keyBytes signature context id message = true) :
    verifyBytes keyBytes signature context id message = true := by
  unfold restricted at h
  simp only [Bool.and_eq_true] at h
  exact h.2

theorem restricted_agrees {degrees : List Nat} {header : UInt8} {rest signature context : Bytes}
    {id : HashIdentifier} {message : Bytes} (hd : header.toNat ∈ degrees) :
    restricted degrees (header :: rest) signature context id message =
      verifyBytes (header :: rest) signature context id message := by
  unfold restricted
  simp [hd]

/-- The C ABI and the bindings: logn 9 and 10. -/
def abiDegrees : List Nat := [9, 10]

/-! ## The EVM entry points (`solidity/`) -/

/-- The C ABI's hash identifier codes: `0x00` raw, `0xFE` external mu, otherwise the last byte
of the NIST hash OID. -/
def abiIdentifier (code : Nat) : HashIdentifier :=
  if code == 0 then .raw else if code == 0xFE then .externalMu else .nist (UInt8.ofNat code)

/-- The digest length of a pre-hash code (SHA-2, SHA-3, SHAKE128/256 at 256/512 bits); `none`
for an unknown code. -/
def digestLength : Nat → Option Nat
  | 0x01 => some 32 | 0x02 => some 48 | 0x03 => some 64 | 0x06 => some 32
  | 0x08 => some 32 | 0x09 => some 48 | 0x0A => some 64 | 0x0B => some 32 | 0x0C => some 64
  | _ => none

/-- The EVM verifiers' entry points (`verify` raw, `verifyPrehashed`, `verifyMu`): keys of
`degrees` only (logn 9 and 10), a digest of its hash's length only, and external mu without a
context argument; never a revert. -/
def evmVerifyBytes (degrees : List Nat) (keyBytes signature context : Bytes) (code : Nat)
    (message : Bytes) : Bool :=
  if code == 0xFE then restricted degrees keyBytes signature [] .externalMu message
  else if code == 0 then restricted degrees keyBytes signature context .raw message
  else match digestLength code with
    | some length =>
      message.length == length && restricted degrees keyBytes signature context
        (abiIdentifier code) message
    | none => false

/-- Outside external mu the EVM verifiers only reject more than the library. -/
theorem evm_sound {degrees : List Nat} {keyBytes signature context : Bytes} {code : Nat}
    {message : Bytes} (hcode : code ≠ 0xFE)
    (h : evmVerifyBytes degrees keyBytes signature context code message = true) :
    verifyBytes keyBytes signature context (abiIdentifier code) message = true := by
  unfold evmVerifyBytes at h
  have h1 : (code == 0xFE) = false := by simp [hcode]
  rw [h1] at h
  by_cases h0 : code = 0
  · subst h0
    exact restricted_sound h
  · have h2 : (code == 0) = false := by simp [h0]
    rw [h2] at h
    simp only [Bool.false_eq_true, ↓reduceIte] at h
    split at h
    · simp only [Bool.and_eq_true] at h
      exact restricted_sound h.2
    · cases h

/-- External mu on the EVM is the library with an empty context: the library ignores the
context there anyway (`verify_externalMu`) except that it rejects one over 255 bytes. -/
theorem evm_externalMu (degrees : List Nat) (keyBytes signature context mu : Bytes) :
    evmVerifyBytes degrees keyBytes signature context 0xFE mu =
      restricted degrees keyBytes signature [] .externalMu mu := by
  simp [evmVerifyBytes]

/-! ## External mu -/

theorem verify_externalMu (key : VerifyingKey) (signature context mu : Bytes)
    (hc : context.length ≤ contextSizeMax) (hm : mu.length = muSize) :
    verify key signature context HashIdentifier.externalMu mu = .ok (verifyMu key signature mu) := by
  unfold verify verifyWith verifyMu
  have h1 : ¬ context.length > contextSizeMax := by omega
  have h3 : ¬ mu.length ≠ muSize := by omega
  have h2 : (HashIdentifier.externalMu == HashIdentifier.externalMu) = true := rfl
  simp [h1, h2, h3]

/-! ## No `sorry`: these theorems rest on the standard axioms only. -/

/-- info: 'Falcon.verify_plain' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms verify_plain

/-- info: 'Falcon.verifyWith_error' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms verifyWith_error

/-- info: 'Falcon.s1_departure_norm' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms s1_departure_norm

/-- info: 'Falcon.s1_departure_none_small' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms s1_departure_none_small

/-- info: 'Falcon.s1_departure_share' does not depend on any axioms -/
#guard_msgs in #print axioms s1_departure_share

/-- info: 'Falcon.plainVerifyMu_zero' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms plainVerifyMu_zero

/-- info: 'Falcon.restricted_sound' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms restricted_sound

/-- info: 'Falcon.restricted_agrees' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms restricted_agrees

/-- info: 'Falcon.verify_externalMu' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms verify_externalMu

/-- info: 'Falcon.evm_sound' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms evm_sound

/-- info: 'Falcon.evm_externalMu' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms evm_externalMu

end Falcon
