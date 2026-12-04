/-!
# Bit strings

Every encoding of FN-DSA in this library is a little-endian bit string: bytes are read least
significant bit first and a `w`-bit field holds its least significant bit first. The encodings
are specified as lists of bits and packed into bytes at the end.
-/

namespace Falcon

abbrev Bytes := List UInt8

/-- The `w` low bits of `x`, least significant first. -/
def bitsOf : Nat → Nat → List Bool
  | 0, _ => []
  | w + 1, x => (x % 2 == 1) :: bitsOf w (x / 2)

/-- The number whose little-endian bits are `bs`. -/
def ofBits : List Bool → Nat
  | [] => 0
  | b :: bs => (if b then 1 else 0) + 2 * ofBits bs

/-- The bits of a byte string, least significant bit of the first byte first. -/
def bytesToBits (bytes : Bytes) : List Bool :=
  bytes.flatMap fun byte => bitsOf 8 byte.toNat

/-- `count` bytes from a bit string; missing bits at the end read as zero. -/
def packBytes : Nat → List Bool → Bytes
  | 0, _ => []
  | count + 1, bs => UInt8.ofNat (ofBits (bs.take 8)) :: packBytes count (bs.drop 8)

/-- `count` words of `w` bits from a bit string. -/
def readWords (w : Nat) : Nat → List Bool → List Nat
  | 0, _ => []
  | count + 1, bs => ofBits (bs.take w) :: readWords w count (bs.drop w)

@[simp] theorem length_bitsOf (w x : Nat) : (bitsOf w x).length = w := by
  induction w generalizing x with
  | zero => rfl
  | succ w ih => simp [bitsOf, ih]

@[simp] theorem length_packBytes (count : Nat) (bs : List Bool) :
    (packBytes count bs).length = count := by
  induction count generalizing bs with
  | zero => rfl
  | succ count ih => simp [packBytes, ih]

@[simp] theorem length_readWords (w count : Nat) (bs : List Bool) :
    (readWords w count bs).length = count := by
  induction count generalizing bs with
  | zero => rfl
  | succ count ih => simp [readWords, ih]

@[simp] theorem length_bytesToBits (bytes : Bytes) :
    (bytesToBits bytes).length = 8 * bytes.length := by
  induction bytes with
  | nil => rfl
  | cons byte bytes ih =>
    simp only [bytesToBits, List.flatMap_cons, List.length_append, length_bitsOf,
      List.length_cons] at *
    rw [ih]; omega

theorem bitsOf_zero (w : Nat) : bitsOf w 0 = List.replicate w false := by
  induction w with
  | zero => rfl
  | succ w ih => simp [bitsOf, ih, List.replicate_succ]

theorem ofBits_lt (bs : List Bool) : ofBits bs < 2 ^ bs.length := by
  induction bs with
  | nil => simp [ofBits]
  | cons b bs ih =>
    simp only [ofBits, List.length_cons, Nat.pow_succ]
    split <;> omega

theorem ofBits_bitsOf (w x : Nat) (h : x < 2 ^ w) : ofBits (bitsOf w x) = x := by
  induction w generalizing x with
  | zero => simp [bitsOf, ofBits] at *; omega
  | succ w ih =>
    simp only [bitsOf, ofBits]
    rw [ih (x / 2) (by rw [Nat.pow_succ] at h; omega)]
    cases hx : x % 2 == 1 <;> simp at hx <;> simp <;> omega

/-- Reading back the bits of a short list pads it with zeros. -/
theorem bitsOf_ofBits (bs : List Bool) (w : Nat) (h : bs.length ≤ w) :
    bitsOf w (ofBits bs) = bs ++ List.replicate (w - bs.length) false := by
  induction bs generalizing w with
  | nil =>
    simp only [ofBits, List.length_nil, Nat.sub_zero, List.nil_append]
    exact bitsOf_zero w
  | cons b bs ih =>
    cases w with
    | zero => simp at h
    | succ w =>
      simp only [List.length_cons] at h
      have hw : w + 1 - (bs.length + 1) = w - bs.length := by omega
      simp only [bitsOf, ofBits, List.length_cons, hw, List.cons_append]
      have h1 : ((if b = true then 1 else 0) + 2 * ofBits bs) / 2 = ofBits bs := by
        split <;> omega
      rw [h1, ih w (by omega)]
      cases b <;> simp <;> omega

theorem bitsOf_ofBits_exact (bs : List Bool) : bitsOf bs.length (ofBits bs) = bs := by
  rw [bitsOf_ofBits bs bs.length (Nat.le_refl _)]; simp

theorem ofBits_append_false (bs : List Bool) (m : Nat) :
    ofBits (bs ++ List.replicate m false) = ofBits bs := by
  induction bs with
  | nil =>
    simp only [List.nil_append, ofBits]
    induction m with
    | zero => rfl
    | succ m ih => simp [List.replicate_succ, ofBits, ih]
  | cons b bs ih => simp [ofBits, ih]

theorem uint8_ofNat_toNat (byte : UInt8) : UInt8.ofNat byte.toNat = byte := by
  simp

theorem toNat_uint8_ofNat (x : Nat) (h : x < 256) : (UInt8.ofNat x).toNat = x := by
  simp; omega

theorem packBytes_bytesToBits (bytes : Bytes) :
    packBytes bytes.length (bytesToBits bytes) = bytes := by
  induction bytes with
  | nil => rfl
  | cons byte bytes ih =>
    have hb : (bitsOf 8 byte.toNat).length = 8 := length_bitsOf _ _
    simp only [List.length_cons, packBytes, bytesToBits, List.flatMap_cons] at *
    rw [List.take_append_of_le_length (by omega), List.take_of_length_le (by omega),
      List.drop_append_of_le_length (by omega), List.drop_of_length_le (by omega),
      List.nil_append, ih, ofBits_bitsOf 8 _ (UInt8.toNat_lt byte), uint8_ofNat_toNat]

/-- Packing pads with zero bits up to a whole number of bytes. -/
theorem bytesToBits_packBytes (count : Nat) (bs : List Bool) (h : bs.length ≤ 8 * count) :
    bytesToBits (packBytes count bs) = bs ++ List.replicate (8 * count - bs.length) false := by
  induction count generalizing bs with
  | zero => simp at h; subst h; rfl
  | succ count ih =>
    simp only [packBytes, bytesToBits, List.flatMap_cons]
    have ht : (bs.take 8).length ≤ 8 := List.length_take_le 8 bs
    have hv : ofBits (bs.take 8) < 256 :=
      Nat.lt_of_lt_of_le (ofBits_lt _) (Nat.pow_le_pow_right (by decide) ht)
    rw [toNat_uint8_ofNat _ hv, bitsOf_ofBits _ _ ht]
    have hrest := ih (bs.drop 8) (by simp; omega)
    simp only [bytesToBits] at hrest
    rw [hrest]
    by_cases hl : bs.length ≤ 8
    · have h1 : bs.take 8 = bs := List.take_of_length_le hl
      have h2 : bs.drop 8 = [] := List.drop_of_length_le hl
      rw [h1, h2]
      simp only [List.nil_append, List.length_nil, Nat.sub_zero, List.append_assoc,
        List.replicate_append_replicate]
      congr 2; omega
    · have h1 : (bs.take 8).length = 8 := by simp; omega
      rw [h1, Nat.sub_self, List.replicate_zero, List.append_nil, ← List.append_assoc,
        List.take_append_drop, List.length_drop]
      congr 2; omega

theorem readWords_flatMap (w : Nat) (xs : List Nat) (rest : List Bool)
    (h : ∀ x ∈ xs, x < 2 ^ w) :
    readWords w xs.length (xs.flatMap (bitsOf w) ++ rest) = xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.length_cons, readWords, List.flatMap_cons, List.append_assoc]
    rw [List.take_append_of_le_length (by simp), List.take_of_length_le (by simp),
      List.drop_append_of_le_length (by simp), List.drop_of_length_le (by simp),
      List.nil_append, ofBits_bitsOf w x (h x (by simp)),
      ih (fun y hy => h y (by simp [hy]))]

theorem flatMap_readWords (w count : Nat) (bs : List Bool) (h : bs.length = w * count) :
    (readWords w count bs).flatMap (bitsOf w) = bs := by
  induction count generalizing bs with
  | zero => simp_all [readWords]
  | succ count ih =>
    simp only [readWords, List.flatMap_cons]
    have ht : (bs.take w).length = w := by simp [Nat.mul_succ] at *; omega
    rw [ih (bs.drop w) (by simp [Nat.mul_succ] at *; omega)]
    have hb := bitsOf_ofBits_exact (bs.take w)
    rw [ht] at hb
    rw [hb, List.take_append_drop]

theorem readWords_lt (w count : Nat) (bs : List Bool) :
    ∀ x ∈ readWords w count bs, x < 2 ^ w := by
  induction count generalizing bs with
  | zero => simp [readWords]
  | succ count ih =>
    intro x hx
    simp only [readWords, List.mem_cons] at hx
    rcases hx with hx | hx
    · subst hx
      exact Nat.lt_of_lt_of_le (ofBits_lt _)
        (Nat.pow_le_pow_right (by decide) (List.length_take_le w bs))
    · exact ih _ x hx

end Falcon
