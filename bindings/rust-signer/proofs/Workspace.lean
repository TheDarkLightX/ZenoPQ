import Std

/- The live candidate always occupies its own buffer. Every root remains
   live through the join. The immutable snapshot is only needed afterwards.
   This theorem concerns the size of one region under those constraints. -/
namespace ZenoPQ

def Fits (f x sig cap : Nat) : Prop := f + x ≤ cap ∧ sig ≤ cap

def required (f x sig : Nat) : Nat := max (f + x) sig

theorem capacity_iff (f x sig cap : Nat) :
    Fits f x sig cap ↔ required f x sig ≤ cap := by
  unfold Fits required
  omega

theorem capacity_minimal (f x sig : Nat) :
    Fits f x sig (required f x sig) ∧
    ∀ k, Fits f x sig k → required f x sig ≤ k := by
  constructor
  · exact (capacity_iff _ _ _ _).mpr (Nat.le_refl _)
  · exact fun k h => (capacity_iff _ _ _ k).mp h

theorem exact_savings (f x sig : Nat) :
    f + x + sig - required f x sig = min (f + x) sig := by
  unfold required
  omega

theorem paired_split (f x i : Nat) (hi : i < 2 * (f + x)) :
    (i < 2 * f ∧ i / 2 < f) ∨
    (2 * f ≤ i ∧ (i - 2 * f) / 2 < x ∧
      (i - 2 * f) % 2 = i % 2 ∧ i = 2 * f + (i - 2 * f)) := by
  omega

/-- A successful logical freeze replaces the prefix and clears the tail. -/
def frozen (candidate : Nat → UInt8) (size i : Nat) : UInt8 :=
  if i < size then candidate i else 0

theorem snapshot_exact (a : Nat → UInt8) (size cap : Nat) (ok : size ≤ cap) :
    (∀ i, i < size → i < cap ∧ frozen a size i = a i) ∧
    (∀ i, size ≤ i → i < cap → frozen a size i = 0) := by
  constructor
  · intro i h
    exact ⟨by omega, if_pos h⟩
  · intro i h _
    exact if_neg (by omega)

/-- The view of a successful snapshot cannot change with the previous roots. -/
theorem same_snapshot (a b : Nat → UInt8) (size : Nat)
    (eq : ∀ i, i < size → a i = b i) :
    frozen a size = frozen b size := by
  funext i
  unfold frozen
  split
  · exact eq i (by assumption)
  · rfl

end ZenoPQ
