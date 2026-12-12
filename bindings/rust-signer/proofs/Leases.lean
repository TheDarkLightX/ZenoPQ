import Std

/- The phase rules and trusted boundaries are specified in LEASES.md.
   Lists describe ghost ownership and outcome histories. They need not
   exist at runtime. Permuting the lease list models arbitrary workers. -/
namespace ZenoPQ.Leases

abbrev Lease := Nat × Option Nat
def workers (ls : List Lease) := ls.map Prod.fst
def active (ls : List Lease) := ls.filterMap Prod.snd

structure Round where
  posted : Bool := false
  live : Bool := false
  readers : Nat := 0
  leases : List Lease := []
  issued : Nat := 0
  writes : Nat := 0
  failed : Bool := false
  done : List Nat := []
  errors : List Nat := []

def fresh : Round := {}

inductive Step (n : Nat) : Round → Round → Prop where
  | poll (s) : Step n s s
  | post {s} : s.posted = false → Step n s {s with posted := true, live := true}
  | enter {s w} : s.live = true → w ∉ workers s.leases →
      Step n s {s with readers := s.readers + 1, leases := (w, none) :: s.leases}
  -- A stale load of 'failed' need not prevent this claim.
  | claim {s w rest} : s.live = true →
      s.leases.Perm ((w, none) :: rest) → s.issued < n →
      Step n s {s with issued := s.issued + 1, leases := (w, some s.issued) :: rest}
  | write {s w job rest} : s.live = true → s.leases.Perm ((w, some job) :: rest) →
      Step n s {s with leases := (w, none) :: rest, writes := s.writes + 1, done := job :: s.done}
  | fail {s w job rest} : s.live = true → s.leases.Perm ((w, some job) :: rest) →
      Step n s {s with leases := (w, none) :: rest, failed := true, errors := job :: s.errors}
  | leave {s w rest} : s.live = true → s.leases.Perm ((w, none) :: rest) →
      Step n s {s with readers := s.readers - 1, leases := rest}
  | withdraw {s} : s.live = true → s.readers = 0 → Step n s {s with live := false}

inductive Trace (n : Nat) (start : Round) : Round → Prop where
  | refl : Trace n start start
  | next {s t} : Trace n start s → Step n s t → Trace n start t

abbrev Reach (n : Nat) := Trace n fresh

def Closed (s : Round) : Prop := s.posted = true ∧ s.live = false

/-- The actual final counter test, abstracting machine integers by naturals. -/
def counts (n : Nat) (s : Round) : Prop :=
  s.failed = false ∧ s.issued = n ∧ s.writes = n

def Accept (n : Nat) (s : Round) : Prop := Closed s ∧ counts n s

structure Invariant (n : Nat) (s : Round) : Prop where
  posted : s.live = true → s.posted = true
  exclusive : s.live = false → s.readers = 0
  guards : s.readers = s.leases.length
  unique : (workers s.leases).Nodup
  limit : s.issued ≤ n
  partition : (active s.leases ++ (s.done ++ s.errors)).Perm (List.range s.issued)
  counted : s.writes = s.done.length
  flag : s.failed = false ↔ s.errors = []

variable {n : Nat} {a b c : Round} {w t : Nat} {rest : List Lease}

theorem fresh_valid (n : Nat) : Invariant n fresh := by
  constructor <;> simp [fresh, workers, active]

private theorem rearrange {token : Lease} (inv : Invariant n a)
    (reorder : a.leases.Perm (token :: rest)) :
    a.readers = rest.length + 1 ∧ (workers (token :: rest)).Nodup ∧
    (active (token :: rest) ++ (a.done ++ a.errors)).Perm (List.range a.issued) := by
  refine ⟨inv.guards.trans reorder.length_eq, (reorder.map Prod.fst).nodup_iff.mp inv.unique, ?_⟩
  exact ((reorder.filterMap Prod.snd).symm.append_right _).trans inv.partition

theorem preserves (inv : Invariant n a) (event : Step n a b) : Invariant n b := by
  cases event with
  | poll => exact inv
  | post _ =>
      exact ⟨fun _ => rfl, by simp, inv.guards, inv.unique, inv.limit,
        inv.partition, inv.counted, inv.flag⟩
  | enter live free =>
      refine ⟨inv.posted, by simp [live], ?_, ?_, inv.limit, ?_, inv.counted, inv.flag⟩
      · exact congrArg Nat.succ inv.guards
      · exact List.nodup_cons.mpr ⟨free, inv.unique⟩
      · exact inv.partition
  | @claim worker ls live has bound =>
      obtain ⟨len, distinct, perm⟩ := rearrange inv has
      refine ⟨inv.posted, by simp [live], len, distinct, bound, ?_, inv.counted, inv.flag⟩
      change (a.issued :: (active ls ++ (a.done ++ a.errors))).Perm (List.range (a.issued+1))
      rw [List.range_succ]
      exact (List.Perm.cons a.issued perm).trans
        (List.perm_append_comm (l₁ := [a.issued]) (l₂ := List.range a.issued))
  | @write worker job ls live has =>
      obtain ⟨len, distinct, perm⟩ := rearrange inv has
      refine ⟨inv.posted, by simp [live], len, distinct, inv.limit, ?_,
        congrArg Nat.succ inv.counted, inv.flag⟩
      exact (List.perm_middle (a := job) (l₁ := active ls)
        (l₂ := a.done ++ a.errors)).trans perm
  | @fail worker job ls live has =>
      obtain ⟨len, distinct, perm⟩ := rearrange inv has
      refine ⟨inv.posted, by simp [live], len, distinct, inv.limit, ?_, inv.counted, by simp⟩
      have move := List.perm_middle (a := job) (l₁ := a.done) (l₂ := a.errors)
      exact (move.append_left (active ls)).trans (List.perm_middle.trans perm)
  | leave live has =>
      obtain ⟨len, distinct, perm⟩ := rearrange inv has
      refine ⟨inv.posted, by simp [live], by simp [len], ?_, inv.limit, perm, inv.counted, inv.flag⟩
      exact (List.nodup_cons.mp distinct).2
  | withdraw _ zero =>
      exact ⟨by simp, fun _ => zero, inv.guards, inv.unique, inv.limit,
        inv.partition, inv.counted, inv.flag⟩

theorem invariant (run : Reach n a) : Invariant n a := by
  induction run with
  | refl => exact fresh_valid n
  | next _ event ih => exact preserves ih event


theorem Trace.join (early : Trace n a b) (late : Trace n b c) : Trace n a c := by
  induction late with
  | refl => exact early
  | next _ event ih => exact ih.next event

/-- A helper may still see posted=true after the caller has taken the
    payload. Polls and entry attempts can no longer change this round. -/
theorem closed_final (closed : Closed a) (future : Trace n a b) : b = a := by
  induction future with
  | refl => rfl
  | next _ event ih =>
      subst_vars
      cases event <;> simp_all [Closed]

theorem guards_gone (run : Reach n a) (closed : Closed a) :
    a.readers = 0 ∧ a.leases = [] := by
  have inv := invariant run
  have zero := inv.exclusive closed.2
  exact ⟨zero, List.length_eq_zero_iff.mp (inv.guards.symm.trans zero)⟩

/-- The write counter cannot rise to the number of jobs while a claimed
    ticket is pending or has been reported as failed. Idle leases can remain. -/
theorem writes_force_finished (run : Reach n a) (full : a.writes = n) :
    a.issued = n ∧ active a.leases = [] ∧ a.errors = [] := by
  have inv := invariant run
  have len := inv.partition.length_eq
  simp only [List.length_append, List.length_range] at len
  have bound := inv.limit
  have size := inv.counted
  refine ⟨by omega, List.length_eq_zero_iff.mp ?_, List.length_eq_zero_iff.mp ?_⟩ <;> omega

/-- A claim marks one in-flight job for exactly one worker, and the
    ticket has not already been counted or failed. -/
theorem active_disjoint (run : Reach n a) (own : (w, some t) ∈ a.leases) :
    t < n ∧ t ∉ a.done ∧ t ∉ a.errors ∧ (active a.leases).Nodup := by
  have inv := invariant run
  have ticket : t ∈ active a.leases := List.mem_filterMap.mpr ⟨(w,some t), own, rfl⟩
  have once := inv.partition.nodup_iff.mpr List.nodup_range
  obtain ⟨unique, _, sep⟩ := List.nodup_append.mp once
  have issued := inv.partition.mem_iff.mp (List.mem_append_left _ ticket)
  refine ⟨Nat.lt_of_lt_of_le (List.mem_range.mp issued) inv.limit, ?_, ?_, unique⟩
  · exact fun h => sep _ ticket t (List.mem_append_left _ h) rfl
  · exact fun h => sep _ ticket t (List.mem_append_right _ h) rfl

theorem failed_stays (failure : a.failed = true) (future : Trace n a b) :
    b.failed = true := by
  induction future with
  | refl => exact failure
  | next _ event ih => cases event <;> first | exact ih | rfl

theorem failure_blocks_finish (failure : a.failed = true) (future : Trace n a b) :
    ¬ Accept n b := by
  intro ok
  have bad := failed_stays failure future
  have good := ok.2.1
  simp_all

/-- The lock and counters are the only test for accepting this phase.
    No permutation or success-history premise is needed by the caller. -/
theorem accept_iff (run : Reach n a) : Accept n a ↔
    Closed a ∧ a.leases = [] ∧ a.errors = [] ∧ a.done.Perm (List.range n) := by
  have inv := invariant run
  constructor
  · rintro ⟨closed, clear, all, _⟩
    have noGuards := (guards_gone run closed).2
    have noErrors := inv.flag.mp clear
    refine ⟨closed, noGuards, noErrors, ?_⟩
    simpa [noGuards, noErrors, all, active] using inv.partition
  · rintro ⟨closed, noGuards, noErrors, exactJobs⟩
    have len := inv.partition.length_eq
    have writes := exactJobs.length_eq
    simp [noGuards, noErrors, active] at len
    simp at writes
    exact ⟨closed, inv.flag.mpr noErrors, len.symm.trans writes, inv.counted.trans writes⟩

/-- An accepted round remains immutable and has one successful result
    per required ticket. All current and future writer leases are gone. -/
def Complete (n : Nat) (a : Round) : Prop :=
  a.readers = 0 ∧ a.leases = [] ∧ a.errors = [] ∧ a.done.Nodup ∧
  (∀ t, t ∈ a.done ↔ t < n) ∧ ∀ b, Trace n a b → b = a

theorem complete (run : Reach n a) (ok : Accept n a) : Complete n a := by
  obtain ⟨closed, guards, noErrors, perm⟩ := (accept_iff run).mp ok
  exact ⟨(guards_gone run closed).1, guards, noErrors, perm.nodup_iff.mpr List.nodup_range,
    fun _ => perm.mem_iff.trans List.mem_range, fun _ => closed_final closed⟩


abbrev Phase := Nat × Round

/-- An epoch has a fixed list of round sizes, an unfinished suffix, a
    history of consumed results and one current round. A fresh phase
    becomes available only after the caller takes the preceding result. -/
inductive Epoch (plan : List Nat) : List Nat → List Phase → Round → Prop where
  | start : Epoch plan plan [] fresh
  | event {n todo past a b} : Epoch plan (n :: todo) past a →
      Step n a b → Epoch plan (n :: todo) past b
  | advance {n todo past a} : Epoch plan (n :: todo) past a →
      Accept n a → Epoch plan todo (past ++ [(n,a)]) fresh

def Current (todo : List Nat) (a : Round) : Prop :=
  match todo with
  | [] => a = fresh
  | n :: _ => Reach n a

variable {plan todo : List Nat} {past : List Phase}

theorem ordered (run : Epoch plan todo past a) :
    past.map Prod.fst ++ todo = plan ∧
    (∀ p, p ∈ past → Complete p.1 p.2) ∧ Current todo a := by
  induction run with
  | start =>
      refine ⟨rfl, by simp, ?_⟩
      cases plan with
      | nil => rfl
      | cons => exact Trace.refl
  | event _ step ih => exact ⟨ih.1, ih.2.1, Trace.next ih.2.2 step⟩
  | @advance n left hist r _ ok ih =>
      refine ⟨by simpa using ih.1, ?_, ?_⟩
      · intro p member
        rcases List.mem_append.mp member with prev | last
        · exact ih.2.1 p prev
        · have eq := List.mem_singleton.mp last
          subst p
          exact complete ih.2.2 ok
      · cases left with
        | nil => rfl
        | cons => exact Trace.refl

/-- The Boolean abstracts the conjunction of all separate, non-scheduling
    checks. No phase result alone can authorize signature publication. -/
def MayRelease (plan : List Nat) (past : List Phase) (checks : Bool) : Prop :=
  Epoch plan [] past fresh ∧ checks = true

theorem release_requires_all {checks : Bool} (permit : MayRelease plan past checks) :
    checks = true ∧ past.map Prod.fst = plan ∧ ∀ p, p ∈ past → Complete p.1 p.2 := by
  have h := ordered permit.1
  exact ⟨permit.2, by simpa using h.1, h.2.1⟩

/-- Waiting for one particular helper is unnecessary in the model.
    The caller can acquire a single guard and process a prefix alone. -/
def solo (i : Nat) : Round :=
  { posted := true, live := true, readers := 1, leases := [(0,none)]
    issued := i, writes := i, done := (List.range i).reverse }

theorem solo_prefix (i : Nat) (bound : i ≤ n) : Reach n (solo i) := by
  induction i with
  | zero =>
      have posted : Reach n {fresh with posted := true, live := true} :=
        Trace.next Trace.refl (.post rfl)
      exact posted.next (.enter (w := 0) rfl (by simp [workers, fresh]))
  | succ i ih =>
      have run := ih (by omega)
      have claimed := run.next (.claim (w := 0) (rest := []) rfl (.refl _) bound)
      have written := claimed.next (.write (w := 0) (job := i) (rest := []) rfl (.refl _))
      simpa [solo, List.range_succ] using written

/-- The last write may finish before the worker drops the read guard.
    Replacing the exclusive acquisition with a counter test is insufficient. -/
theorem counts_do_not_imply_withdrawal (n : Nat) :
    ∃ r, Reach n r ∧ counts n r ∧ r.readers ≠ 0 ∧ ¬Accept n r := by
  exact ⟨solo n, solo_prefix n (Nat.le_refl n), ⟨rfl,rfl,rfl⟩,
    by simp [solo], by simp [Accept, Closed, solo]⟩

theorem solo_finish (n : Nat) : ∃ r, Reach n r ∧ Accept n r := by
  have idle := solo_prefix n (Nat.le_refl n)
  have left := idle.next (.leave (w := 0) (rest := []) rfl (.refl _))
  have taken := left.next (.withdraw rfl rfl)
  exact ⟨_, taken, ⟨rfl,rfl⟩, rfl,rfl,rfl⟩

theorem Epoch.steps (prefixRun : Epoch plan (n :: todo) past a)
    (steps : Trace n a b) : Epoch plan (n :: todo) past b := by
  induction steps with
  | refl => exact prefixRun
  | next _ step ih => exact Epoch.event ih step

theorem finish_suffix (prefixRun : Epoch plan todo past fresh) :
    ∃ history, MayRelease plan history true := by
  induction todo generalizing past with
  | nil => exact ⟨past, prefixRun, rfl⟩
  | cons n todo ih =>
      obtain ⟨r, run, ok⟩ := solo_finish n
      exact ih ((prefixRun.steps run).advance ok)

theorem caller_only_release (plan : List Nat) :
    ∃ history, MayRelease plan history true :=
  finish_suffix (Epoch.start (plan := plan))


/-- No later event can clear the publication bit and permit another post. -/
theorem posted_stays (flag : a.posted = true) (future : Trace n a b) :
    b.posted = true := by
  induction future with
  | refl => exact flag
  | next _ event ih => cases event <;> first | exact ih | rfl

/-- A failure does not depend on every helper seeing the flag promptly.
    One helper can observe readiness and issue the second claim even after
    the other worker fails. The successful late write cannot authorize use. -/
theorem stale_claim_refused :
    ∃ r, Reach 2 r ∧ Closed r ∧ r.issued = 2 ∧ r.done = [1] ∧
      r.errors = [0] ∧ ∀ b, Trace 2 r b → ¬Accept 2 b := by
  have worker0 := solo_prefix 0 (n := 2) (by decide)
  have worker1 := worker0.next (.enter (w := 1) rfl (by simp [workers, solo]))
  have claimed := worker1.next (.claim (w := 1) (rest := [(0,none)]) rfl (.refl _) (by decide))
  have failed := claimed.next (.fail (w := 1) (job := 0) (rest := [(0,none)]) rfl (.refl _))
  have left1 := failed.next (.leave (w := 1) (rest := [(0,none)]) rfl (.refl _))
  have late := left1.next (.claim (w := 0) (rest := []) rfl (.refl _) (by decide))
  have success := late.next (.write (w := 0) (job := 1) (rest := []) rfl (.refl _))
  have left0 := success.next (.leave (w := 0) (rest := []) rfl (.refl _))
  have taken := left0.next (.withdraw rfl rfl)
  exact ⟨_, taken, ⟨rfl,rfl⟩, rfl, rfl, rfl, fun _ trace => failure_blocks_finish rfl trace⟩

end ZenoPQ.Leases
