import Std

/- Abstract one phase by its successful cursor updates and completed
   writes. The implementation must linearize claims, transfer one exclusive
   ticket to the worker, and count a write only when that worker succeeds.
   No fairness, timing, cryptographic or memory-model claim is made here. -/
namespace ZenoPQ.Team

inductive Run (jobs : Nat) : Nat → List Nat → List Nat → Prop where
  | start : Run jobs 0 [] []
  | claim {i active done} : Run jobs i active done → i < jobs →
      Run jobs (i+1) (i :: active) done
  | write {i active done t rest} : Run jobs i active done →
      active.Perm (t :: rest) → Run jobs i rest (t :: done)

variable {jobs i : Nat} {active done : List Nat}

/-- A write may finish out of order. Neither claims nor writes lose,
    duplicate, or manufacture tickets in this transition system. -/
theorem accounting (trace : Run jobs i active done) :
    i ≤ jobs ∧ (active ++ done).Perm (List.range i) := by
  induction trace with
  | start => exact ⟨Nat.zero_le _, by simp⟩
  | @claim j a d _ bound ih =>
      refine ⟨bound, ?_⟩
      rw [List.range_succ]
      exact (List.Perm.cons j ih.2).trans
        (List.perm_append_comm (l₁ := [j]) (l₂ := List.range j))
  | @write j a d t r _ own ih =>
      refine ⟨ih.1, ?_⟩
      exact List.perm_middle.trans ((own.symm.append_right d).trans ih.2)

def complete (limit issued count : Nat) (failed : Bool) : Prop :=
  failed = false ∧ issued = limit ∧ count = limit

theorem closed_exactly (trace : Run jobs i active done) (failed : Bool) :
    complete jobs i done.length failed ↔
      failed = false ∧ active = [] ∧ done.Perm (List.range jobs) := by
  have inv := (accounting trace).2
  have lengths := inv.length_eq
  simp only [List.length_append, List.length_range] at lengths
  constructor
  · rintro ⟨ok, rfl, writes⟩
    have empty : active = [] := List.length_eq_zero_iff.mp (by omega)
    exact ⟨ok, empty, by simpa [empty] using inv⟩
  · rintro ⟨ok, rfl, all⟩
    have writes := all.length_eq
    simp only [List.length_range] at writes
    simp only [List.length_nil] at lengths
    exact ⟨ok, by omega, writes⟩

theorem successful_coverage (trace : Run jobs i active done) {failed : Bool}
    (ok : complete jobs i done.length failed) :
    done.Nodup ∧ ∀ t, t ∈ done ↔ t < jobs := by
  have perm := ((closed_exactly trace failed).mp ok).2.2
  exact ⟨perm.nodup_iff.mpr List.nodup_range, fun _ => perm.mem_iff.trans List.mem_range⟩

/-- A one-job example distinguishes successful claims from completed work. -/
theorem exhaustion_insufficient :
    Run 1 1 [0] [] ∧ ¬ complete 1 1 0 false := by
  exact ⟨Run.claim Run.start (by decide), by simp [complete]⟩

end ZenoPQ.Team
