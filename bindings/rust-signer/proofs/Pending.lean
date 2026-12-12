import Std

/- The kernel value for a checked input is abstract. An arrival has a
   unique canonical row, and each success is recorded after publication.
   The runtime's locks, completion reporting and kernels are assumptions. -/
namespace ZenoPQ.Pending

def row (cut i : Nat) : Nat :=
  if i < cut then i else if i < cut + 66 then 88 + i - cut else i - 66

def ticket (cut r : Nat) : Nat :=
  if r < cut then r else if r < 88 then r + 66 else cut + r - 88

theorem order_bijection (cut : Nat) (h : cut ≤ 88) :
    (∀ i, i < 154 → row cut i < 154 ∧ ticket cut (row cut i) = i) ∧
    (∀ r, r < 154 → ticket cut r < 154 ∧ row cut (ticket cut r) = r) := by
  constructor <;> intro i hi <;> unfold row ticket <;> (repeat' split) <;> omega

def owner (r : Nat) := if r < 88 then 1 + r / 4 else 0
def ready (seen : Nat → Prop) (s : Nat) :=
  ∀ r, r < 154 → owner r = s → seen r

/-- Completing a previously absent row can enable only its own slot.
    A ready slot can never need a new row if completions are monotone. -/
theorem dependency (seen : Nat → Prop) (r s : Nat) (hr : r < 154)
    (fresh : ¬seen r) :
    ¬ready seen (owner r) ∧
    (s ≠ owner r → (ready (fun x => seen x ∨ x = r) s ↔ ready seen s)) := by
  refine ⟨fun before => fresh (before r hr rfl), ?_⟩
  intro other
  constructor
  · intro after x hx belongs
    rcases after x hx belongs with h | rfl
    · exact h
    · exact False.elim (other belongs.symm)
  · exact fun before x hx belongs => Or.inl (before x hx belongs)

theorem ready_stays (seen later : Nat → Prop) (s : Nat)
    (h : ∀ x, seen x → later x) (ok : ready seen s) : ready later s :=
  fun x hx e => h x (ok x hx e)

abbrev Bytes := Nat → UInt8

def src (i : Nat) := 2464 + 560 * i
def dst (i : Nat) := 3712 + 608 * i

def write (offset : Nat) (record base : Bytes) : Bytes :=
  fun x => if offset ≤ x ∧ x < offset + 560 then record (x-offset) else base x

noncomputable def assemble (offset : Nat → Nat) (records : Nat → Bytes) (base : Bytes) : Nat → Bytes
  | 0 => base
  | n+1 => write (offset n) (records n) (assemble offset records base n)

theorem bounds (i : Nat) (h : i < 22) :
    2464 ≤ src i ∧ src i + 560 ≤ 14784 ∧
    3712 ≤ dst i ∧ dst i + 560 + 48 ≤ 17088 := by
  unfold src dst
  omega

theorem commute (i j : Nat) (different : i ≠ j) (a b base : Bytes) :
    write (src i) a (write (src j) b base) =
    write (src j) b (write (src i) a base) := by
  funext x
  unfold write src
  by_cases hi : src i ≤ x ∧ x < src i + 560
  · have hj : ¬(src j ≤ x ∧ x < src j + 560) := by unfold src at *; omega
    simp only [src] at hi hj
    simp only [if_pos hi, if_neg hj]
  · simp only [src] at hi
    simp only [if_neg hi]

theorem roots_intact (records : Nat → Bytes) (base : Bytes) (n x : Nat)
    (hx : x < 2464) : assemble src records base n x = base x := by
  induction n with
  | zero => rfl
  | succ n ih =>
    have h : ¬ (src n ≤ x ∧ x < src n + 560) := by unfold src; omega
    simp only [assemble, write, if_neg h, ih]

theorem pending_read (records : Nat → Bytes) (base : Bytes) (n i j : Nat)
    (hi : i < n) (hj : j < 560) :
    assemble src records base n (src i + j) = records i j := by
  induction n with
  | zero => omega
  | succ n ih =>
    by_cases e : n = i
    · subst n
      have h : src i ≤ src i + j ∧ src i + j < src i + 560 := by omega
      simp only [assemble, write, if_pos h, Nat.add_sub_cancel_left]
    · have h : ¬ (src n ≤ src i + j ∧ src i + j < src n + 560) := by
        unfold src
        omega
      simp only [assemble, write, if_neg h]
      exact ih (by omega)

theorem exact_width (a b : Nat → Bytes) (stage : Bytes) (n : Nat)
    (eq : ∀ i j, i < n → j < 560 → a i j = b i j) :
    assemble dst a stage n = assemble dst b stage n := by
  induction n with
  | zero => rfl
  | succ n ih =>
    have prev := ih (fun i j hi hj => eq i j (by omega) hj)
    funext x
    simp only [assemble, write, prev]
    split
    · exact eq n (x - dst n) (by omega) (by omega)
    · rfl

/-- Committing the pending rows gives exactly the same byte function as
    writing the original kernel results directly, including all gaps. -/
theorem same_image (records : Nat → Bytes) (scratch stage : Bytes) :
    assemble dst (fun i j => assemble src records scratch 22 (src i + j)) stage 22 =
    assemble dst records stage 22 := by
  apply exact_width
  intro i j hi hj
  exact pending_read records scratch 22 i j hi hj

end ZenoPQ.Pending
