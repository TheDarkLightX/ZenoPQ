import Std

/- Arithmetic model of the public FIPS 205 layout used by the portable
   signer. Both hash suites use the same six shapes. Neither the Rust code
   nor any cryptographic property is assumed to follow from these lemmas. -/
namespace ZenoPQ.SlhBounds

inductive Shape
  | s128 | f128 | s192 | f192 | s256 | f256

structure Layout where
  n : Nat
  d : Nat
  h : Nat
  k : Nat
  a : Nat
  digest : Nat
  sig : Nat

def layout : Shape → Layout
  | .s128 => ⟨16, 7, 9, 14, 12, 30, 7856⟩
  | .f128 => ⟨16, 22, 3, 33, 6, 34, 17088⟩
  | .s192 => ⟨24, 7, 9, 17, 14, 39, 16224⟩
  | .f192 => ⟨24, 22, 3, 33, 8, 42, 35664⟩
  | .s256 => ⟨32, 8, 8, 22, 14, 47, 29792⟩
  | .f256 => ⟨32, 17, 4, 35, 9, 49, 49856⟩

def byteCount (bits : Nat) := (bits + 7) / 8

def treeBits (p : Layout) := (p.d - 1) * p.h

def forsBytes (p : Layout) := p.k * (1 + p.a) * p.n

def layerBytes (p : Layout) := (2 * p.n + 3 + p.h) * p.n

theorem layout_bounds (s : Shape) :
    let p := layout s
    1 ≤ treeBits p ∧ treeBits p ≤ 64 ∧ byteCount (treeBits p) ≤ 8 ∧
    0 < p.h ∧ p.h ≤ 9 ∧ 0 < p.a ∧ p.a ≤ 14 ∧ p.k ≤ 35 ∧
    p.k * 2 ^ p.a < 2 ^ 32 ∧ 2 * p.n + 3 ≤ 67 ∧
    p.digest = byteCount (p.k*p.a) + byteCount (treeBits p) + byteCount p.h ∧
    p.digest ≤ 49 ∧ p.sig = p.n + forsBytes p + p.d * layerBytes p := by
  cases s <;> decide

/-- The final bit of a base-2^a digit still lies inside the FORS part
    of the digest, including a final partial byte. -/
theorem fors_bit (i k a j : Nat) (hi : i < k) (hj : j < a) :
    (i*a+j) / 8 < byteCount (k*a) := by
  have b := Nat.mul_le_mul_right a hi
  rw [Nat.succ_mul] at b
  unfold byteCount
  omega

/-- Absolute FORS addresses include the offset of the tree. -/
theorem fors_leaf (s : Shape) (i j : Nat) (hi : i < (layout s).k)
    (hj : j < 2 ^ (layout s).a) :
    i * 2 ^ (layout s).a + j < 2 ^ 32 := by
  have bound : (layout s).k * 2 ^ (layout s).a < 2 ^ 32 := by
    cases s <;> decide
  have b := Nat.mul_le_mul_right (2 ^ (layout s).a) hi
  rw [Nat.succ_mul] at b
  omega

/-- Each WOTS+ and authentication record fits the signature, irrespective
    of the messages, roots and node contents. -/
theorem layer_fits (s : Shape) (i : Nat) (hi : i < (layout s).d) :
    let p := layout s
    p.n + forsBytes p + i * layerBytes p + layerBytes p ≤ p.sig := by
  have size : (layout s).sig =
      (layout s).n + forsBytes (layout s) + (layout s).d * layerBytes (layout s) := by
    cases s <;> decide
  have b := Nat.mul_le_mul_right (layerBytes (layout s)) hi
  rw [Nat.succ_mul] at b
  dsimp only
  omega

/-- The low h bits are a leaf index and the right shift loses no other bits. -/
theorem split_tree (t h : Nat) :
    (t &&& (2 ^ h - 1)) < 2 ^ h ∧
    (t &&& (2 ^ h - 1)) + 2 ^ h * (t >>> h) = t := by
  rw [Nat.and_two_pow_sub_one_eq_mod, Nat.shiftRight_eq_div_pow]
  exact ⟨Nat.mod_lt _ (Nat.pow_pos (by decide)), Nat.mod_add_div _ _⟩

def advance : Nat → Nat → Nat → Nat
  | 0, _, t => t
  | j+1, h, t => advance j h (t >>> h)

/-- Exactly d-1 advances reach tree zero even for 64-bit inputs. -/
theorem top_tree (j h t : Nat) (ht : t < 2 ^ (j*h)) :
    advance j h t = 0 := by
  induction j generalizing t with
  | zero =>
      rw [advance]
      simp at ht
      omega
  | succ j ih =>
      rw [advance, Nat.shiftRight_eq_div_pow]
      apply ih
      rw [Nat.div_lt_iff_lt_mul (Nat.pow_pos (by decide : 0 < 2))]
      rwa [Nat.succ_mul, Nat.pow_add] at ht

def checksum : List UInt8 → Nat
  | [] => 0
  | b::bs => (30 - b.toNat / 16 - b.toNat % 16) + checksum bs

theorem checksum_bound (bs : List UInt8) :
    checksum bs ≤ 30 * bs.length := by
  induction bs with
  | nil => decide
  | cons x xs ih =>
      simp only [checksum, List.length_cons]
      omega

/-- WOTS+ needs only three additional base-16 digits. The bound applies
    to all possible messages of the three admitted lengths. -/
theorem checksum_digits (bs : List UInt8) (h : bs.length ≤ 32) :
    let c := checksum bs
    c ≤ 960 ∧ c / 256 < 16 ∧ (c / 16) % 16 < 16 ∧ c % 16 < 16 ∧
    256 * (c / 256) + 16 * ((c / 16) % 16) + c % 16 = c := by
  have a := checksum_bound bs
  dsimp only
  omega

end ZenoPQ.SlhBounds
