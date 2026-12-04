import Hub.Epoch.Protocol

/-!
# The epoch-fenced collector: invariant, safety, and exits

What holds in every reachable state of `Hub.Epoch.Step`, the safety theorems
that follow, the races, and the theorem that a collector can always retry.

Nothing here mentions a clock. The epoch is a counter on a row; exclusion is
a comparison of that counter in the transaction that changes it.

The invariant `Inv` says a capture is useful only while nothing has
committed: a capture never names a future epoch, and a plan whose capture
names the *current* epoch is valid for the resource as it now is. Every
bumping step makes all outstanding captures stale at once; a quiet step keeps
them valid because the instantiation proved its mutation class harmless
(`Sound`). That hypothesis appears on every theorem that depends on it.

## Theorems

* `set_get`, `erase_get`: what a lookup finds after a write or a delete.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds initially, is
  kept by every step, and so holds in every reachable state.
* `apply_plan_valid`: a plan that may be applied is valid for the resource it
  is about to be applied to.
* `applied_plans_valid`: every plan ever applied was valid when applied.
* `one_apply_per_epoch`: at most one plan was ever applied from each epoch.
* `epoch_monotone`: the epoch never decreases.
* `apply_apply_one_winner`: of two collectors ready at one epoch, whichever
  applies first makes the other's apply refused.
* `mutate_defeats_apply`: a mutation that commits first makes a ready
  collector's apply refused.
* `apply_defeats_compared_mutation`: an apply that commits first makes a
  mutation that compared the same epoch refused.
* `compared_mutations_one_winner`: of two mutations comparing one epoch, the
  first to commit makes the other refused.
* `collector_can_apply`: from any state a collector can capture, plan, and
  apply; a busy past never leaves it unable to try again.
-/

namespace Hub.Epoch

variable {σ μ π κ : Type} {sys : System σ μ π} {quiet : μ → Bool}

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (sys : System σ μ π) (s : State σ π κ) : Prop where
  /-- No capture names an epoch past the current one. -/
  captures_bounded : ∀ c cap, s.captures c = some cap → cap.epoch ≤ s.epoch
  /-- A plan whose capture names the current epoch is valid for the resource
  as it now is. -/
  plan_valid :
    ∀ c cap p, s.captures c = some cap → cap.plan = some p → cap.epoch = s.epoch →
      sys.valid p s.resource = true
  /-- Every applied plan was valid when it was applied. -/
  applied_valid : ∀ a ∈ s.applied, a.valid = true
  /-- Every applied plan was captured at an epoch before the current one. -/
  applied_bounded : ∀ a ∈ s.applied, a.epoch < s.epoch
  /-- Applied plans were captured at strictly increasing epochs. -/
  applied_ordered : s.applied.Pairwise fun newer older => older.epoch < newer.epoch

/-- A lookup after a write is the written value at that key and the old value
elsewhere. -/
theorem set_get [DecidableEq κ] {ν : Type} {m : Map κ ν} {a b : κ} {x y : ν}
    (h : m.set a x b = some y) : (b = a ∧ y = x) ∨ (b ≠ a ∧ m b = some y) := by
  by_cases hb : b = a
  · subst hb
    rw [Map.set_same] at h
    exact .inl ⟨rfl, (Option.some.inj h).symm⟩
  · rw [Map.set_other m x hb] at h
    exact .inr ⟨hb, h⟩

/-- A lookup that finds something after a delete is at another key. -/
theorem erase_get [DecidableEq κ] {ν : Type} {m : Map κ ν} {a b : κ} {y : ν}
    (h : m.erase a b = some y) : b ≠ a ∧ m b = some y := by
  by_cases hb : b = a
  · subst hb
    rw [Map.erase_same] at h
    cases h
  · rw [Map.erase_other m hb] at h
    exact ⟨hb, h⟩

/-- A resource before any mutation or collection satisfies the invariant. -/
theorem Inv.initial (sys : System σ μ π) (resource : σ) :
    Inv sys (State.initial resource : State σ π κ) :=
  { captures_bounded := fun _ _ h => nomatch h
    plan_valid := fun _ _ _ h => nomatch h
    applied_valid := fun _ h => nomatch h
    applied_bounded := fun _ h => nomatch h
    applied_ordered := .nil }

/-- Every step keeps the invariant, provided every quiet mutation class is
harmless. -/
theorem Inv.step [DecidableEq κ] (sound : Sound sys quiet) {s t : State σ π κ} (inv : Inv sys s)
    (step : Step sys quiet s t) : Inv sys t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | mutate m expect =>
    refine ⟨fun c cap hc => Nat.le_succ_of_le (inv.captures_bounded c cap hc), ?_,
      inv.applied_valid, fun a ha => Nat.lt_succ_of_lt (inv.applied_bounded a ha),
      inv.applied_ordered⟩
    intro c cap p hc _ current
    have := inv.captures_bounded c cap hc
    simp only [apply] at current
    omega
  | quiet m =>
    refine ⟨inv.captures_bounded, ?_, inv.applied_valid, inv.applied_bounded,
      inv.applied_ordered⟩
    intro c cap p hc hp current
    exact sound m allowed p s.resource (inv.plan_valid c cap p hc hp current)
  | capture c =>
    refine ⟨?_, ?_, inv.applied_valid, inv.applied_bounded, inv.applied_ordered⟩
    · intro b cap hb
      rcases set_get hb with ⟨_, rfl⟩ | ⟨_, old⟩
      · exact Nat.le_refl _
      · exact inv.captures_bounded b cap old
    · intro b cap p hb hp current
      rcases set_get hb with ⟨_, rfl⟩ | ⟨_, old⟩
      · cases hp
      · exact inv.plan_valid b cap p old hp current
  | plan c p =>
    obtain ⟨has, valid⟩ := allowed
    obtain ⟨cap, hc⟩ := Option.isSome_iff_exists.mp has
    have shape : apply sys s (.plan c p) =
        { s with captures := s.captures.set c ⟨cap.epoch, some p⟩ } := by
      simp only [apply, hc]
    rw [shape]
    refine ⟨?_, ?_, inv.applied_valid, inv.applied_bounded, inv.applied_ordered⟩
    · intro b cap' hb
      rcases set_get hb with ⟨_, rfl⟩ | ⟨_, old⟩
      · exact inv.captures_bounded c cap hc
      · exact inv.captures_bounded b cap' old
    · intro b cap' p' hb hp current
      rcases set_get hb with ⟨_, rfl⟩ | ⟨_, old⟩
      · cases hp
        exact valid
      · exact inv.plan_valid b cap' p' old hp current
  | apply c =>
    obtain ⟨cap, p, hc, hp, current⟩ := ready_iff.mp allowed
    have shape : apply sys s (.apply c) =
        { resource := sys.run p s.resource
          epoch := s.epoch + 1
          captures := s.captures.erase c
          applied := ⟨c, cap.epoch, p, sys.valid p s.resource⟩ :: s.applied } := by
      simp only [apply, hc, hp]
    rw [shape]
    refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · intro b cap' hb
      exact Nat.le_succ_of_le (inv.captures_bounded b cap' (erase_get hb).2)
    · intro b cap' p' hb _ now
      have := inv.captures_bounded b cap' (erase_get hb).2
      simp only at now
      omega
    · intro a ha
      simp only [List.mem_cons] at ha
      rcases ha with rfl | ha
      · exact inv.plan_valid c cap p hc hp current
      · exact inv.applied_valid a ha
    · intro a ha
      simp only [List.mem_cons] at ha
      rcases ha with rfl | ha
      · exact current ▸ Nat.lt_succ_self _
      · exact Nat.lt_succ_of_lt (inv.applied_bounded a ha)
    · exact List.pairwise_cons.mpr
        ⟨fun older ho => current ▸ inv.applied_bounded older ho, inv.applied_ordered⟩
  | crash c =>
    refine ⟨?_, ?_, inv.applied_valid, inv.applied_bounded, inv.applied_ordered⟩
    · intro b cap hb
      exact inv.captures_bounded b cap (erase_get hb).2
    · intro b cap p hb hp current
      exact inv.plan_valid b cap p (erase_get hb).2 hp current

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach [DecidableEq κ] (sound : Sound sys quiet) {s t : State σ π κ}
    (run : Star (Step sys quiet) s t) (inv : Inv sys s) : Inv sys t :=
  Star.invariant (inv := Inv sys) (fun _ _ i st => Inv.step sound i st) run inv

/-! ## Safety -/

/-- A plan that may be applied is valid for the resource it is about to be
applied to. An apply that commits saw no mutation that could invalidate its
plan between its capture and its commit, so the plan was computed from the
state it is applied to. -/
theorem apply_plan_valid {s : State σ π κ} (inv : Inv sys s) {c : κ} {cap : Capture π} {p : π}
    (captured : s.captures c = some cap) (planned : cap.plan = some p)
    (allowed : Allowed sys quiet s (.apply c)) : sys.valid p s.resource = true := by
  obtain ⟨cap', _, hc, _, current⟩ := ready_iff.mp allowed
  rw [captured] at hc
  cases hc
  exact inv.plan_valid c cap p captured planned current

/-- Every plan ever applied, in any run from a fresh resource, was valid for
the resource at the moment it was applied. -/
theorem applied_plans_valid [DecidableEq κ] (sound : Sound sys quiet) {resource : σ}
    {s : State σ π κ} (run : Star (Step sys quiet) (State.initial resource) s) :
    ∀ a ∈ s.applied, a.valid = true :=
  (Inv.reach sound run (Inv.initial sys resource)).applied_valid

/-- At most one plan was ever applied from each epoch: two applied records
with the same captured epoch are the same record. -/
theorem one_apply_per_epoch {s : State σ π κ} (inv : Inv sys s) {a a' : Applied κ π}
    (ha : a ∈ s.applied) (ha' : a' ∈ s.applied) (same : a.epoch = a'.epoch) : a = a' := by
  have unique : ∀ (l : List (Applied κ π)),
      (l.Pairwise fun newer older => older.epoch < newer.epoch) →
        ∀ x ∈ l, ∀ y ∈ l, x.epoch = y.epoch → x = y := by
    intro l
    induction l with
    | nil => exact fun _ _ hx => nomatch hx
    | cons head rest ih =>
      intro ordered x hx y hy eq
      obtain ⟨below, restOrdered⟩ := List.pairwise_cons.mp ordered
      simp only [List.mem_cons] at hx hy
      rcases hx with rfl | hx <;> rcases hy with rfl | hy
      · rfl
      · have := below y hy
        omega
      · have := below x hx
        omega
      · exact ih restOrdered x hx y hy eq
  exact unique s.applied inv.applied_ordered a ha a' ha' same

/-- The epoch never decreases. -/
theorem epoch_monotone [DecidableEq κ] {s t : State σ π κ} (run : Star (Step sys quiet) s t) :
    s.epoch ≤ t.epoch := by
  induction run with
  | refl => exact Nat.le_refl _
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    refine Nat.le_trans ih ?_
    cases e with
    | mutate m expect => exact Nat.le_succ _
    | quiet m => exact Nat.le_refl _
    | capture c => exact Nat.le_refl _
    | plan c p =>
      simp only [apply]
      split <;> exact Nat.le_refl _
    | apply c =>
      simp only [apply]
      split
      · split
        · exact Nat.le_succ _
        · exact Nat.le_refl _
      · exact Nat.le_refl _
    | crash c => exact Nat.le_refl _

/-! ## Races -/

/-- Two collectors ready at one epoch have exactly one winner: either may
apply, and whichever does makes the other's apply refused. (The same holds
for one collector applying twice: its capture is consumed.) -/
theorem apply_apply_one_winner [DecidableEq κ] {s : State σ π κ} {c c' : κ}
    (first : Allowed sys quiet s (.apply c)) (second : Allowed sys quiet s (.apply c')) :
    ¬ Allowed sys quiet (apply sys s (.apply c)) (.apply c') := by
  obtain ⟨cap, p, hc, hp, _⟩ := ready_iff.mp first
  obtain ⟨cap', _, hc', _, current'⟩ := ready_iff.mp second
  have shape : apply sys s (.apply c) =
      { resource := sys.run p s.resource
        epoch := s.epoch + 1
        captures := s.captures.erase c
        applied := ⟨c, cap.epoch, p, sys.valid p s.resource⟩ :: s.applied } := by
    simp only [apply, hc, hp]
  rw [shape]
  intro after
  obtain ⟨cap₂, _, hc₂, _, current₂⟩ := ready_iff.mp after
  have old := (erase_get hc₂).2
  rw [hc'] at old
  cases old
  simp only at current₂
  omega

/-- A mutation and a ready collector racing from one epoch: if the mutation
commits first, the apply is refused. The collector must capture again. -/
theorem mutate_defeats_apply [DecidableEq κ] {s : State σ π κ} {c : κ} (m : μ)
    (expect : Option Nat) (was : Allowed sys quiet s (.apply c)) :
    ¬ Allowed sys quiet (apply sys s (.mutate m expect)) (.apply c) := by
  obtain ⟨cap, _, hc, _, current⟩ := ready_iff.mp was
  intro after
  obtain ⟨cap₂, _, hc₂, _, current₂⟩ := ready_iff.mp after
  simp only [apply] at hc₂ current₂
  rw [hc] at hc₂
  cases hc₂
  omega

/-- A mutation that compared the epoch and a ready collector racing from one
epoch: if the apply commits first, the mutation is refused. The writer must
read again, and so sees what the collection did. -/
theorem apply_defeats_compared_mutation [DecidableEq κ] {s : State σ π κ} {c : κ} {m : μ}
    {e : Nat} (writer : Allowed sys quiet s (.mutate m (some e)))
    (collector : Allowed sys quiet s (.apply c)) :
    ¬ Allowed sys quiet (apply sys s (.apply c)) (.mutate m (some e)) := by
  obtain ⟨cap, p, hc, hp, _⟩ := ready_iff.mp collector
  have current : e = s.epoch := by simpa [Allowed, expected] using writer
  intro after
  have moved : e = s.epoch + 1 := by
    simp only [Allowed, expected, apply, hc, hp] at after
    exact of_decide_eq_true after
  omega

/-- Two mutations that compared one epoch have one winner: the first to
commit makes the other refused. -/
theorem compared_mutations_one_winner [DecidableEq κ] {s : State σ π κ} {m m' : μ} {e : Nat}
    (expect : Option Nat) (loser : Allowed sys quiet s (.mutate m (some e))) :
    ¬ Allowed sys quiet (apply sys s (.mutate m' expect)) (.mutate m (some e)) := by
  have current : e = s.epoch := by simpa [Allowed, expected] using loser
  intro after
  have moved : e = s.epoch + 1 := by
    simp only [Allowed, expected, apply] at after
    exact of_decide_eq_true after
  omega

/-! ## A collector can always retry -/

/-- From any state, a collector that can compute a plan valid for the
resource as it stands can capture, plan, and apply. Losing a race costs a
collector its capture and nothing else: no number of past mutations leaves it
unable to try again, and the run in which no writer interleaves is a legal
run. (Whether such a run is ever scheduled under a busy writer stream is a
fairness question; `Hub.Epoch` states the rule that answers it.) -/
theorem collector_can_apply [DecidableEq κ] (s : State σ π κ) (c : κ) {p : π}
    (valid : sys.valid p s.resource = true) :
    CanReach (Step sys quiet)
      (fun t => ∃ a, t.applied.head? = some a ∧ a.collector = c ∧ a.plan = p ∧
        a.epoch = s.epoch ∧ a.valid = true) s := by
  let s₁ := apply sys s (.capture c)
  let s₂ := apply sys s₁ (.plan c p)
  have got₁ : s₁.captures c = some ⟨s.epoch, none⟩ := Map.set_same _ _ _
  have shape₂ : s₂ = { s₁ with captures := s₁.captures.set c ⟨s.epoch, some p⟩ } := by
    simp only [s₂, apply, got₁]
  have got₂ : s₂.captures c = some ⟨s.epoch, some p⟩ := by
    rw [shape₂]
    exact Map.set_same _ _ _
  have step₁ : Step sys quiet s s₁ := ⟨.capture c, trivial, rfl⟩
  have step₂ : Step sys quiet s₁ s₂ :=
    ⟨.plan c p, ⟨by simp [capturing, got₁], valid⟩, rfl⟩
  have epoch₂ : s₂.epoch = s.epoch := by rw [shape₂]; rfl
  have resource₂ : s₂.resource = s.resource := by rw [shape₂]; rfl
  have step₃ : Step sys quiet s₂ (apply sys s₂ (.apply c)) :=
    ⟨.apply c, ready_iff.mpr ⟨_, p, got₂, rfl, epoch₂.symm⟩, rfl⟩
  refine CanReach.after step₁ (CanReach.after step₂ (CanReach.after step₃ (CanReach.now ?_)))
  refine ⟨⟨c, s.epoch, p, sys.valid p s₂.resource⟩, ?_, rfl, rfl, rfl, ?_⟩
  · simp only [apply, got₂, List.head?_cons]
  · simp only [resource₂, valid]

end Hub.Epoch
