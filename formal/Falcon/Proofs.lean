import Falcon.Codec
import Falcon.Hash
import Falcon.Ring

/-!
# Proofs

Statements about the specification itself, for every length (not only the vectors' lengths):

* modq: `decode ∘ encode = id` on coefficients in `[0, q)`; the decoder rejects any field `≥ q`;
  it accepts only canonical encodings (`encode ∘ decode = id` on what it accepts).
* compressed: `decode ∘ encode = id` within the bound 840; the decoder accepts only canonical
  encodings, which also bounds every coefficient it returns by 840.
* hash-to-point: `61445 = 5q` is the largest multiple of `q` below `2^16` and
  `w ↦ (w mod q, w / q)` is a bijection from `[0, 61445)` onto `[0, q) × [0, 5)`: each
  coefficient value has exactly 5 accepted preimages, so `c` is uniform given uniform words.
* arithmetic facts used by the model: `7` has order 2048 modulo `q`, the centred representative
  is in `[-(q-1)/2, (q-1)/2]` and congruent to its input, the norms cannot overflow.
-/

namespace Falcon

/-! ## modq -/

theorem length_flatMap_bitsOf (w : Nat) (xs : List Nat) :
    (xs.flatMap (bitsOf w)).length = w * xs.length := by
  induction xs with
  | nil => simp
  | cons x xs ih => simp [ih, Nat.mul_succ]; omega

theorem modqDecode_eq_some (n : Nat) (bytes : Bytes) (h : List Nat) :
    modqDecode n bytes = some h ↔
      bytes.length = 14 * n / 8 ∧ (∀ x ∈ modqFields n bytes, x < q) ∧
        h = modqFields n bytes := by
  unfold modqDecode
  split
  · rename_i hc
    simp only [List.all_eq_true, decide_eq_true_eq] at hc
    simp only [Option.some.injEq]
    constructor
    · intro he; exact ⟨hc.1, hc.2, he.symm⟩
    · intro ⟨_, _, he⟩; exact he.symm
  · rename_i hc
    simp only [List.all_eq_true, decide_eq_true_eq] at hc
    simp only [reduceCtorEq, false_iff]
    intro ⟨h1, h2, _⟩
    exact hc ⟨h1, h2⟩

theorem modqEncode_length (h : List Nat) : (modqEncode h).length = 14 * h.length / 8 := by
  simp [modqEncode]

theorem modqDecode_modqEncode (h : List Nat) (hn : h.length % 4 = 0) (hq : ∀ x ∈ h, x < q) :
    modqDecode h.length (modqEncode h) = some h := by
  have hbits : (h.flatMap (bitsOf 14)).length = 8 * (14 * h.length / 8) := by
    rw [length_flatMap_bitsOf]; omega
  have hround := bytesToBits_packBytes (14 * h.length / 8) (h.flatMap (bitsOf 14)) (by omega)
  rw [hbits, Nat.sub_self, List.replicate_zero, List.append_nil] at hround
  have hwords : modqFields h.length (modqEncode h) = h := by
    have := readWords_flatMap 14 h [] (fun x hx => Nat.lt_trans (hq x hx) (by decide))
    rw [List.append_nil] at this
    unfold modqFields modqEncode
    rw [hround, this]
  rw [modqDecode_eq_some, hwords]
  exact ⟨modqEncode_length h, hq, rfl⟩

/-- Every coefficient the decoder returns is below `q`. -/
theorem modqDecode_lt (n : Nat) (bytes : Bytes) (h : List Nat)
    (hd : modqDecode n bytes = some h) : ∀ x ∈ h, x < q := by
  obtain ⟨-, hq, rfl⟩ := (modqDecode_eq_some n bytes h).mp hd
  exact hq

/-- A 14-bit field `≥ q` anywhere makes the decoder fail. -/
theorem modqDecode_rejects (n : Nat) (bytes : Bytes) (x : Nat) (hx : x ∈ modqFields n bytes)
    (hbig : x ≥ q) : modqDecode n bytes = none := by
  cases hd : modqDecode n bytes with
  | none => rfl
  | some h =>
    obtain ⟨-, hq, -⟩ := (modqDecode_eq_some n bytes h).mp hd
    exact absurd (hq x hx) (by omega)

/-- The decoder accepts only the encoding of what it returns (for `n` a multiple of 4, as all
degrees are). -/
theorem modqEncode_modqDecode (n : Nat) (bytes : Bytes) (h : List Nat) (hn : n % 4 = 0)
    (hd : modqDecode n bytes = some h) : modqEncode h = bytes := by
  obtain ⟨hbytes, -, rfl⟩ := (modqDecode_eq_some n bytes h).mp hd
  have hbits : (bytesToBits bytes).length = 14 * n := by
    rw [length_bytesToBits, hbytes]; omega
  unfold modqEncode modqFields
  rw [flatMap_readWords 14 n _ hbits, length_readWords, ← hbytes, packBytes_bytesToBits]

/-! ## compressed -/

theorem readUnary_replicate (k : Nat) (rest : List Bool) :
    readUnary (List.replicate k false ++ true :: rest) = some (k, rest) := by
  induction k with
  | zero => rfl
  | succ k ih => simp [List.replicate_succ, readUnary, ih]

theorem readUnary_eq (bs rest : List Bool) (k : Nat) (h : readUnary bs = some (k, rest)) :
    bs = List.replicate k false ++ true :: rest := by
  induction bs generalizing k with
  | nil => simp [readUnary] at h
  | cons b bs ih =>
    cases b with
    | true =>
      simp only [readUnary, Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      rfl
    | false =>
      simp only [readUnary] at h
      cases hr : readUnary bs with
      | none => simp [hr] at h
      | some p =>
        obtain ⟨k', rest'⟩ := p
        simp only [hr, Option.map_some, Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        rw [ih k' hr]
        simp [List.replicate_succ]

theorem natAbs_split (x : Int) : x.natAbs % 128 + 128 * (x.natAbs / 128) = x.natAbs := by
  omega

theorem readCoefficient_compress (x : Int) (rest : List Bool) (hx : x.natAbs ≤ coefficientBound) :
    readCoefficient (compressCoefficient x ++ rest) = some (x, rest) := by
  have h7 : (bitsOf 7 (x.natAbs % 128)).length = 7 := length_bitsOf _ _
  have hlow : ofBits (bitsOf 7 (x.natAbs % 128)) = x.natAbs % 128 :=
    ofBits_bitsOf 7 _ (by omega)
  simp only [compressCoefficient, List.cons_append, readCoefficient, List.append_assoc]
  rw [ite_eq_right (by simp), List.take_append_of_le_length (by omega),
    List.take_of_length_le (by omega), List.drop_append_of_le_length (by omega),
    List.drop_of_length_le (by omega)]
  simp only [List.nil_append]
  rw [readUnary_replicate]
  simp only [hlow, natAbs_split]
  unfold coefficientBound at hx ⊢
  rw [ite_eq_right (by omega)]
  by_cases hneg : x < 0
  · rw [ite_eq_right (by simp [hneg]; omega)]
    simp [hneg]; omega
  · rw [ite_eq_right (by simp [hneg])]
    simp [hneg]; omega

theorem readCoefficients_compress (xs : List Int) (rest : List Bool)
    (hx : ∀ x ∈ xs, x.natAbs ≤ coefficientBound) :
    readCoefficients xs.length (compressBits xs ++ rest) = some (xs, rest) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.length_cons, readCoefficients, compressBits, List.flatMap_cons,
      List.append_assoc]
    rw [readCoefficient_compress x _ (hx x (by simp))]
    simp only
    have := ih (fun y hy => hx y (by simp [hy]))
    simp only [compressBits] at this
    rw [this]

/-- Decoding inverts encoding: every `s` with coefficients in `[-840, 840]` that fits in
`length` bytes comes back. -/
theorem compressedDecode_compressedEncode (length : Nat) (s : List Int) (bytes : Bytes)
    (he : compressedEncode length s = some bytes) :
    compressedDecode s.length bytes = some s := by
  unfold compressedEncode at he
  split at he
  · rename_i hcond
    obtain ⟨hall, hfit⟩ := hcond
    simp only [Option.some.injEq] at he
    subst he
    have hbound : ∀ x ∈ s, x.natAbs ≤ coefficientBound := by
      simpa using hall
    unfold compressedDecode
    rw [bytesToBits_packBytes _ _ hfit, readCoefficients_compress s _ hbound]
    simp
  · contradiction

theorem readCoefficient_eq (bs rest : List Bool) (x : Int)
    (h : readCoefficient bs = some (x, rest)) :
    bs = compressCoefficient x ++ rest ∧ x.natAbs ≤ coefficientBound := by
  match bs with
  | [] => simp [readCoefficient] at h
  | sign :: bs =>
    simp only [readCoefficient] at h
    split at h
    · contradiction
    · rename_i hlen
      split at h
      · contradiction
      · rename_i high rest' hu
        have hbs := readUnary_eq _ _ _ hu
        have hl : (bs.take 7).length = 7 := by simp; omega
        have hlow := ofBits_lt (bs.take 7)
        rw [hl] at hlow
        split at h
        · contradiction
        · rename_i hm
          split at h
          · contradiction
          · rename_i hz
            simp only [Option.some.injEq, Prod.mk.injEq] at h
            obtain ⟨hx, rfl⟩ := h
            subst hx
            unfold coefficientBound at hm ⊢
            have habs : (if sign = true then -((ofBits (bs.take 7) + 128 * high : Nat) : Int)
                else ((ofBits (bs.take 7) + 128 * high : Nat) : Int)).natAbs =
                ofBits (bs.take 7) + 128 * high := by
              split <;> omega
            refine ⟨?_, by omega⟩
            simp only [compressCoefficient, habs, List.cons_append, List.append_assoc]
            have hmod : (ofBits (bs.take 7) + 128 * high) % 128 = ofBits (bs.take 7) := by
              omega
            have hdiv : (ofBits (bs.take 7) + 128 * high) / 128 = high := by omega
            have hbits := bitsOf_ofBits_exact (bs.take 7)
            rw [hl] at hbits
            rw [hmod, hdiv, hbits, List.nil_append, ← hbs, List.take_append_drop]
            congr 1
            cases sign <;> simp_all <;> omega

theorem readCoefficients_eq (count : Nat) (bs rest : List Bool) (xs : List Int)
    (h : readCoefficients count bs = some (xs, rest)) :
    bs = compressBits xs ++ rest ∧ (∀ x ∈ xs, x.natAbs ≤ coefficientBound) ∧
      xs.length = count := by
  induction count generalizing bs xs with
  | zero =>
    simp only [readCoefficients, Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    simp [compressBits]
  | succ count ih =>
    simp only [readCoefficients] at h
    split at h
    · contradiction
    · rename_i x rest' hc
      split at h
      · contradiction
      · rename_i xs' rest'' hcs
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        obtain ⟨h1, h2⟩ := readCoefficient_eq _ _ _ hc
        obtain ⟨h3, h4, h5⟩ := ih _ _ hcs
        refine ⟨?_, ?_, by simp [h5]⟩
        · rw [h1, h3]; simp [compressBits]
        · intro y hy
          simp only [List.mem_cons] at hy
          rcases hy with rfl | hy
          · exact h2
          · exact h4 y hy

/-- The decoder accepts only canonical encodings: what it accepts is exactly the encoding, at
the same length, of what it returns. In particular `-0`, a magnitude above 840, a nonzero
padding bit or a non-minimal unary part is rejected. -/
theorem compressedEncode_compressedDecode (n : Nat) (bytes : Bytes) (s : List Int)
    (hd : compressedDecode n bytes = some s) :
    compressedEncode bytes.length s = some bytes := by
  unfold compressedDecode at hd
  split at hd
  · contradiction
  · rename_i s' rest hr
    split at hd
    · rename_i hzero
      simp only [Option.some.injEq] at hd
      subst hd
      obtain ⟨hbits, hbound, -⟩ := readCoefficients_eq _ _ _ _ hr
      have hlen := congrArg List.length hbits
      rw [length_bytesToBits, List.length_append] at hlen
      have hrest : rest = List.replicate rest.length false := by
        apply List.eq_replicate_iff.mpr
        simpa using hzero
      have hfit : (compressBits s').length ≤ 8 * bytes.length := by omega
      unfold compressedEncode
      rw [ite_eq_left ⟨by simpa using hbound, hfit⟩]
      congr 1
      have hround := bytesToBits_packBytes bytes.length (compressBits s') hfit
      have hsame : bytesToBits (packBytes bytes.length (compressBits s')) =
          bytesToBits bytes := by
        rw [hround, hbits, hrest]
        congr 2; omega
      have h1 := packBytes_bytesToBits bytes
      have h2 := packBytes_bytesToBits (packBytes bytes.length (compressBits s'))
      rw [length_packBytes, hsame, h1] at h2
      exact h2.symm
    · contradiction

/-- Every coefficient the decoder returns is in `[-840, 840]`, and there are `n` of them. -/
theorem compressedDecode_bound (n : Nat) (bytes : Bytes) (s : List Int)
    (hd : compressedDecode n bytes = some s) :
    s.length = n ∧ ∀ x ∈ s, x.natAbs ≤ coefficientBound := by
  unfold compressedDecode at hd
  split at hd
  · contradiction
  · rename_i s' rest hr
    split at hd
    · simp only [Option.some.injEq] at hd
      subst hd
      obtain ⟨-, hbound, hlen⟩ := readCoefficients_eq _ _ _ _ hr
      exact ⟨hlen, hbound⟩
    · contradiction

/-! ## hash-to-point -/

/-- `61445 = 5q` is the largest multiple of `q` that is at most `2^16`. -/
theorem hashRejectionLimit_spec :
    hashRejectionLimit = 61445 ∧ hashRejectionLimit = 5 * q ∧ hashRejectionLimit ≤ 2 ^ 16 ∧
      2 ^ 16 < hashRejectionLimit + q := by
  decide

/-- An accepted word `w < 5q` is `w mod q + q · k` with `k < 5`. -/
theorem accepted_word_split (w : Nat) (hw : w < hashRejectionLimit) :
    w % q < q ∧ w / q < 5 ∧ w = w % q + q * (w / q) := by
  unfold hashRejectionLimit q at *
  omega

/-- Every value `r < q` and every `k < 5` give an accepted word `r + q · k` that maps back to
`(r, k)`: with the previous theorem, `w ↦ (w mod q, w / q)` is a bijection from
`[0, 5q)` onto `[0, q) × [0, 5)`, so every coefficient value has exactly 5 preimages. -/
theorem accepted_word_of_split (r k : Nat) (hr : r < q) (hk : k < 5) :
    r + q * k < hashRejectionLimit ∧ (r + q * k) % q = r ∧ (r + q * k) / q = k := by
  unfold hashRejectionLimit q at *
  omega

theorem samples_lt (stream : Bytes) : ∀ x ∈ samples stream, x < q := by
  intro x hx
  simp only [samples, List.mem_map] at hx
  obtain ⟨w, -, rfl⟩ := hx
  exact Nat.mod_lt _ (by decide)

/-! ## arithmetic -/

/-- `7^1024 ≡ -1 (mod q)`: `7` has order exactly 2048, so `7^(1024/n)` is a primitive
`2n`-th root of unity for every `n` dividing 1024. -/
theorem root_order : 7 ^ 1024 % q = q - 1 := by decide +kernel

theorem q_structure : q = 3 * 2 ^ 12 + 1 := by decide

theorem centre_bounds (x : Nat) : -((q - 1) / 2 : Int) ≤ centre x ∧ centre x ≤ (q - 1) / 2 := by
  unfold centre q
  split <;> omega

theorem centre_congruent (x : Nat) : (centre x - x) % q = 0 := by
  unfold centre q
  split <;> omega

/-- With every coefficient of `s1` and `s2` at most 840 in magnitude and `n ≤ 1024`, each squared
norm is below `2^30`: the library's 32-bit sums cannot wrap. -/
theorem norms_fit : 1024 * (coefficientBound * coefficientBound) < 2 ^ 30 := by decide

/-! ## No `sorry`: the main theorems rest on the standard axioms only. -/

/-- info: 'Falcon.modqDecode_modqEncode' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms modqDecode_modqEncode

/-- info: 'Falcon.modqEncode_modqDecode' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms modqEncode_modqDecode

/-- info: 'Falcon.modqDecode_rejects' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms modqDecode_rejects

/-- info: 'Falcon.compressedDecode_compressedEncode' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms compressedDecode_compressedEncode

/-- info: 'Falcon.compressedEncode_compressedDecode' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms compressedEncode_compressedDecode

/-- info: 'Falcon.compressedDecode_bound' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms compressedDecode_bound

/-- info: 'Falcon.accepted_word_split' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms accepted_word_split

/-- info: 'Falcon.accepted_word_of_split' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms accepted_word_of_split

/-- info: 'Falcon.centre_congruent' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms centre_congruent

/-- info: 'Falcon.root_order' does not depend on any axioms -/
#guard_msgs in #print axioms root_order

end Falcon
