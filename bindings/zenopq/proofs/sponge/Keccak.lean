import Std

namespace ZenoPQ.Keccak

/-- Coordinates in a Keccak-f[1600] state. -/
abbrev Lane := Fin 5 × Fin 5

/-- The forward pi coordinate permutation. -/
def dest (p : Lane) : Lane := (p.2, 2 * p.1 + 3 * p.2)

/-- Inverse permutation used to populate chi rows in the Rust round. -/
def src (p : Lane) : Lane := (p.1 + 3 * p.2, p.1)

theorem src_dest : ∀ p : Lane, src (dest p) = p := by
  rintro ⟨x,y⟩
  revert x y
  decide

theorem dest_src : ∀ p : Lane, dest (src p) = p := by
  rintro ⟨x,y⟩
  revert x y
  decide

def idx (p : Lane) : Nat := p.1.val + 5 * p.2.val

theorem in_bounds : ∀ p : Lane, idx (src p) < 25 := by
  rintro ⟨x,y⟩
  revert x y
  decide

theorem each_lane_once (p q : Lane) (h : idx (src p) = idx (src q)) : p = q := by
  have h' : ∀ x y : Lane, idx x = idx y → x = y := by
    rintro ⟨x,y⟩ ⟨u,v⟩ h
    simp [idx] at h
    exact Prod.ext (Fin.ext <| by simp; omega) (Fin.ext <| by simp; omega)
  have e := congrArg dest (h' _ _ h)
  simpa [dest_src] using e

/-- Rotation of the lane before pi. Entries are ordered by increasing x + 5y. -/
def offsets : List Nat := [
  0,1,62,28,27, 36,44,6,55,20, 3,10,43,25,39, 41,45,15,21,8, 18,2,61,56,14
]

noncomputable def walk (t : Nat) : Lane :=
  Nat.rec (motive := fun _ => Lane) (1, 0) (fun _ p => dest p) t

theorem rho_origin : offsets[idx (0, 0)]? = some 0 := by decide

theorem rho_matches_walk : ∀ t : Fin 24,
    offsets[idx (walk t.val)]? = some (((t.val + 1) * (t.val + 2) / 2) % 64) := by
  decide +kernel

theorem rho_covers : ∀ p : Lane, p = (0,0) ∨ ∃ t : Fin 24, walk t.val = p := by
  rintro ⟨x,y⟩
  revert x y
  decide +kernel

end ZenoPQ.Keccak
