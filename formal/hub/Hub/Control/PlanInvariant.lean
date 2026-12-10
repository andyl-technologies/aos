import Hub.Control.Plan

/-!
# Plan and apply: what is proved

`Hub.Control.Plan` defines the plan table and its steps. This module states
the invariant every step keeps and derives the guarantee a reviewer relies
on: **a reviewed plan takes effect at most once, exactly as reviewed, or not
at all**. Never a recomputation, never twice, never half.

The theorems quantify over every interleaving of every client, reaper, and
permission change, with arbitrary clock readings and a crash between any two
steps. None has a clock hypothesis.

## Reading the guarantee

* **Exactly as reviewed.** `store_changes_only_as_planned` says the resource
  table changes in exactly one way: the apply transaction of a reserved plan
  executes the plan's stored change set, against the versions the plan expects,
  and records it. `effect_is_issued_plan` says the recorded change is the
  body the plan was created with, and `issued_forever` that a stored body
  never changes. `commit_is_what_was_reviewed` connects this to the hash a
  reviewer saw, under the stated assumption that the digest has no
  collisions.
* **At most once.** `applied_at_most_once`: no two effect records name one
  plan. `one_key_per_plan`: so no two idempotency keys applied one plan.
  `other_key_refused`: once a plan is reserved or applied by a key, every
  other key is refused.
* **Not half.** `applied_has_effect` and `effect_means_applied`: a plan row
  says `applied` exactly when its effect record exists, with the same key and
  result. `open_plan_has_no_effect`: a plan that is planned, reserved, or
  expired has changed nothing.
* **Over several resources.** A plan's change set is applied to every
  resource it names or to none: `commit_applies_every_change` and
  `moved_member_refuses_commit`. Two plans from the same versions that share
  a resource have one winner: `racing_plans_one_winner`,
  `racing_loser_refused_forever`.
* **Or not at all.** `expired_never_applies`: an expired plan is never
  applied afterwards. `stale_commit_refused`: a plan whose resource moved is
  refused and, being refused, changes nothing.
* **Retries.** `plan_retry_returns_original`: a repeated plan request is
  answered with the original plan id whatever happened to the resource.
  `commit_retry_reads_result`: a repeated commit is accepted, changes
  nothing, and reads the recorded result.

## Theorems

* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `store_changes_only_as_planned`: the only change to resources is a reserved
  plan's stored change, committed together with its record.
* `applied_at_most_once`, `one_key_per_plan`, `other_key_refused`.
* `effect_is_issued_plan`, `issued_forever`, `commit_is_what_was_reviewed`.
* `applied_has_effect`, `effect_means_applied`, `open_plan_has_no_effect`.
* `stale_commit_refused`, `expired_never_applies`.
* `commit_applies_every_change`: after a commit every resource the plan
  names is at its write's outcome and no other key changed.
* `moved_member_refuses_commit`: one moved resource refuses the whole commit.
* `racing_plans_one_winner`, `racing_loser_refused_forever`: of two plans
  from the same versions that share a resource, only the first to commit
  applies, and the other stays refused.
* `store_steps`, `store_run`: the resource table changes only by single
  allowed writes.
* `plan_retry_returns_original`, `commit_retry_reads_result`.
* `plan_can_apply`, `open_plan_can_expire`, `terminal_plan_can_be_pruned`,
  `plan_can_be_removed`: every plan has an exit.
-/

namespace Hub.Control.Plan

open Hub.Control

variable {κ ν α ι : Type} [DecidableEq κ] [DecidableEq ν] [DecidableEq α] [DecidableEq ι]
variable {tm : Timing} {digest : Body κ ν α → Nat}

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State κ ν α ι) : Prop where
  /-- The resource table satisfies its own invariant. -/
  store : Version.Inv s.store
  /-- Every plan id in use is below the next id. -/
  plans_lt : ∀ pid p, s.plans pid = some p → pid < s.next
  /-- Every plan id ever issued is below the next id. -/
  issued_lt : ∀ pid b, s.issued pid = some b → pid < s.next
  /-- A plan row holds the body it was issued with. -/
  plan_issued : ∀ pid p, s.plans pid = some p → s.issued pid = some p.body
  /-- An effect record holds the body its plan was issued with. -/
  effect_issued : ∀ e ∈ s.effects, s.issued e.plan = some e.body
  /-- No two effect records name one plan. -/
  effects_once : s.effects.Pairwise fun a b => a.plan ≠ b.plan
  /-- An applied plan has its effect record, with the same key and result. -/
  applied_effect : ∀ pid p key r, s.plans pid = some p → p.status = .applied key r →
    ∃ e ∈ s.effects, e.plan = pid ∧ e.key = key ∧ e.result = r
  /-- A plan with an effect record is applied, with the same key and
  result. -/
  effect_applied : ∀ e ∈ s.effects, ∀ p, s.plans e.plan = some p →
    p.status = .applied e.key e.result
  /-- A plan's request key names the plan. -/
  request_of : ∀ pid p, s.plans pid = some p → s.requests p.requestKey = some pid
  /-- A terminal plan records when it became terminal. -/
  finished : ∀ pid p, s.plans pid = some p → p.status.terminal = true →
    p.finished.isSome = true

omit [DecidableEq κ] [DecidableEq ν] [DecidableEq α] [DecidableEq ι] in
/-- The initial state satisfies the invariant. -/
theorem Inv.initial (permitted : α → Bool) : Inv (State.initial permitted : State κ ν α ι) :=
  { store := Version.Inv.initial
    plans_lt := by simp [State.initial]
    issued_lt := by simp [State.initial]
    plan_issued := by simp [State.initial]
    effect_issued := by simp [State.initial]
    effects_once := by simp [State.initial]
    applied_effect := by simp [State.initial]
    effect_applied := by simp [State.initial]
    request_of := by simp [State.initial]
    finished := by simp [State.initial] }

omit [DecidableEq κ] [DecidableEq ν] [DecidableEq α] in
/-- Storing a new plan keeps the invariant. -/
theorem Inv.stored {s : State κ ν α ι} (inv : Inv s) {key : ι} (unused : s.requests key = none)
    (actor : α) (changes : List (Version.Event κ ν)) (now : Nat) :
    Inv (Plan.store tm s key actor changes now) := by
  obtain ⟨st, pl, il, pi, ei, eo, ae, ea, ro, fi⟩ := inv
  have noPlan : s.plans s.next = none := by
    cases h : s.plans s.next with
    | none => rfl
    | some p => exact absurd (pl _ _ h) (Nat.lt_irrefl _)
  have noIssue : s.issued s.next = none := by
    cases h : s.issued s.next with
    | none => rfl
    | some b => exact absurd (il _ _ h) (Nat.lt_irrefl _)
  refine ⟨st, ?_, ?_, ?_, ?_, eo, ?_, ?_, ?_, ?_⟩ <;> simp only [Plan.store]
  · intro pid p h
    by_cases same : pid = s.next
    · omega
    · rw [Map.set_other _ _ same] at h
      have := pl pid p h
      omega
  · intro pid b h
    by_cases same : pid = s.next
    · omega
    · rw [Map.set_other _ _ same] at h
      have := il pid b h
      omega
  · intro pid p h
    by_cases same : pid = s.next
    · subst same
      simp only [Map.set_same, Option.some.injEq] at h
      subst h
      simp
    · rw [Map.set_other _ _ same] at h ⊢
      exact pi pid p h
  · intro e he
    have := ei e he
    by_cases same : e.plan = s.next
    · rw [same, noIssue] at this
      cases this
    · rw [Map.set_other _ _ same]
      exact this
  · intro pid p k r h hs
    by_cases same : pid = s.next
    · subst same
      simp only [Map.set_same, Option.some.injEq] at h
      subst h
      cases hs
    · rw [Map.set_other _ _ same] at h
      exact ae pid p k r h hs
  · intro e he p h
    by_cases same : e.plan = s.next
    · have := ei e he
      rw [same, noIssue] at this
      cases this
    · rw [Map.set_other _ _ same] at h
      exact ea e he p h
  · intro pid p h
    by_cases same : pid = s.next
    · subst same
      simp only [Map.set_same, Option.some.injEq] at h
      subst h
      simp
    · rw [Map.set_other _ _ same] at h
      have named := ro pid p h
      have : p.requestKey ≠ key := fun eq => by rw [eq, unused] at named; cases named
      rw [Map.set_other _ _ this]
      exact named
  · intro pid p h ht
    by_cases same : pid = s.next
    · subst same
      simp only [Map.set_same, Option.some.injEq] at h
      subst h
      cases ht
    · rw [Map.set_other _ _ same] at h
      exact fi pid p h ht

omit [DecidableEq κ] [DecidableEq ν] [DecidableEq α] [DecidableEq ι] in
/-- Changing only a plan's status, to one that is not `applied`, keeps the
invariant, provided the plan had no effect record and a terminal status
comes with a finish time. -/
theorem Inv.restatus {s : State κ ν α ι} (inv : Inv s) {pid : Nat} {p : Plan κ ν α ι}
    (found : s.plans pid = some p) (wasOpen : p.status.terminal = false) (status : Status ι)
    (finished : Option Nat) (notApplied : status.result = none)
    (stamped : status.terminal = true → finished.isSome = true) :
    Inv { s with plans := s.plans.set pid { p with status := status, finished := finished } } := by
  obtain ⟨st, pl, il, pi, ei, eo, ae, ea, ro, fi⟩ := inv
  refine ⟨st, ?_, il, ?_, ei, eo, ?_, ?_, ?_, ?_⟩
  · intro q pq h
    by_cases same : q = pid
    · exact same ▸ pl pid p found
    · exact pl q pq (by simpa [Map.set_other _ _ same] using h)
  · intro q pq h
    by_cases same : q = pid
    · subst same
      simp only [Map.set_same, Option.some.injEq] at h
      subst h
      exact pi q p found
    · exact pi q pq (by simpa [Map.set_other _ _ same] using h)
  · intro q pq k r h hs
    by_cases same : q = pid
    · subst same
      simp only [Map.set_same, Option.some.injEq] at h
      subst h
      simp only at hs
      rw [hs] at notApplied
      cases notApplied
    · exact ae q pq k r (by simpa [Map.set_other _ _ same] using h) hs
  · intro e he pq h
    by_cases same : e.plan = pid
    · have := ea e he p (same ▸ found)
      rw [this] at wasOpen
      cases wasOpen
    · exact ea e he pq (by simpa [Map.set_other _ _ same] using h)
  · intro q pq h
    by_cases same : q = pid
    · subst same
      simp only [Map.set_same, Option.some.injEq] at h
      subst h
      exact ro q p found
    · exact ro q pq (by simpa [Map.set_other _ _ same] using h)
  · intro q pq h ht
    by_cases same : q = pid
    · subst same
      simp only [Map.set_same, Option.some.injEq] at h
      subst h
      exact stamped ht
    · exact fi q pq (by simpa [Map.set_other _ _ same] using h) ht

omit [DecidableEq ν] [DecidableEq α] [DecidableEq ι] in
/-- The apply transaction keeps the invariant. -/
theorem Inv.settled {s : State κ ν α ι} (inv : Inv s) {pid : Nat} {p : Plan κ ν α ι}
    (found : s.plans pid = some p) {key : ι} (reserved : p.status = .reserved key)
    (valid : Version.AllowedAll s.store p.body.changes) (now : Nat) :
    Inv (settle s pid p key now) := by
  obtain ⟨st, pl, il, pi, ei, eo, ae, ea, ro, fi⟩ := inv
  have noEffect : ∀ e ∈ s.effects, e.plan ≠ pid := by
    intro e he same
    have := ea e he p (same ▸ found)
    rw [reserved] at this
    cases this
  refine ⟨Version.applyAll_inv st valid, ?_, il, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> simp only [settle]
  · intro q pq h
    by_cases same : q = pid
    · exact same ▸ pl pid p found
    · exact pl q pq (by simpa [Map.set_other _ _ same] using h)
  · intro q pq h
    by_cases same : q = pid
    · subst same
      simp only [Map.set_same, Option.some.injEq] at h
      subst h
      exact pi q p found
    · exact pi q pq (by simpa [Map.set_other _ _ same] using h)
  · intro e he
    rcases List.mem_cons.mp he with rfl | he
    · exact pi pid p found
    · exact ei e he
  · exact List.pairwise_cons.mpr ⟨fun e he same => noEffect e he same.symm, eo⟩
  · intro q pq k r h hs
    by_cases same : q = pid
    · subst same
      simp only [Map.set_same, Option.some.injEq] at h
      subst h
      simp only [Status.applied.injEq] at hs
      exact ⟨_, List.mem_cons_self, rfl, hs.1, hs.2⟩
    · obtain ⟨e, he, rest⟩ := ae q pq k r (by simpa [Map.set_other _ _ same] using h) hs
      exact ⟨e, List.mem_cons_of_mem _ he, rest⟩
  · intro e he pq h
    rcases List.mem_cons.mp he with rfl | he
    · simp only [Map.set_same, Option.some.injEq] at h
      subst h
      rfl
    · have other := noEffect e he
      exact ea e he pq (by simpa [Map.set_other _ _ other] using h)
  · intro q pq h
    by_cases same : q = pid
    · subst same
      simp only [Map.set_same, Option.some.injEq] at h
      subst h
      exact ro q p found
    · exact ro q pq (by simpa [Map.set_other _ _ same] using h)
  · intro q pq h ht
    by_cases same : q = pid
    · subst same
      simp only [Map.set_same, Option.some.injEq] at h
      subst h
      rfl
    · exact fi q pq (by simpa [Map.set_other _ _ same] using h) ht

omit [DecidableEq κ] [DecidableEq ν] [DecidableEq α] in
/-- Deleting a plan row and its request key keeps the invariant. -/
theorem Inv.pruned {s : State κ ν α ι} (inv : Inv s) {pid : Nat} {p : Plan κ ν α ι}
    (found : s.plans pid = some p) :
    Inv { s with plans := s.plans.erase pid, requests := s.requests.erase p.requestKey } := by
  obtain ⟨st, pl, il, pi, ei, eo, ae, ea, ro, fi⟩ := inv
  have kept : ∀ q pq, s.plans.erase pid q = some pq → q ≠ pid ∧ s.plans q = some pq := by
    intro q pq h
    by_cases same : q = pid
    · subst same; simp at h
    · exact ⟨same, by simpa [Map.erase_other _ same] using h⟩
  refine ⟨st, ?_, il, ?_, ei, eo, ?_, ?_, ?_, ?_⟩
  · exact fun q pq h => pl q pq (kept q pq h).2
  · exact fun q pq h => pi q pq (kept q pq h).2
  · exact fun q pq k r h hs => ae q pq k r (kept q pq h).2 hs
  · exact fun e he pq h => ea e he pq (kept _ pq h).2
  · intro q pq h
    obtain ⟨other, hq⟩ := kept q pq h
    have named := ro q pq hq
    have : pq.requestKey ≠ p.requestKey := by
      intro eq
      rw [eq, ro pid p found] at named
      exact other (Option.some.inj named).symm
    simpa [Map.erase_other _ this] using named
  · exact fun q pq h ht => fi q pq (kept q pq h).2 ht

omit [DecidableEq κ] [DecidableEq ν] [DecidableEq α] [DecidableEq ι] in
/-- Changing the principals keeps the invariant: no field mentions them. -/
theorem Inv.actors {s : State κ ν α ι} (inv : Inv s) (actors : α → Actor) :
    Inv { s with actors := actors } :=
  ⟨inv.store, inv.plans_lt, inv.issued_lt, inv.plan_issued, inv.effect_issued, inv.effects_once,
    inv.applied_effect, inv.effect_applied, inv.request_of, inv.finished⟩

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State κ ν α ι} (inv : Inv s) (step : Step tm digest s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | plan key actor changes now =>
    simp only [apply]
    cases unused : s.requests key with
    | none => exact inv.stored unused actor changes now
    | some _ => exact inv
  | reserve pid key confirm actor now =>
    simp only [Allowed, apply] at allowed ⊢
    cases found : s.plans pid with
    | none => exact inv
    | some p =>
      simp only [found] at allowed
      have wasOpen : p.status.terminal = false := by
        rcases allowed.2.2 with h | h <;> simp [h, Status.terminal]
      have := inv.restatus found wasOpen (.reserved key) p.finished rfl (by simp [Status.terminal])
      exact this
  | commit pid key confirm actor now =>
    simp only [Allowed, apply] at allowed ⊢
    cases found : s.plans pid with
    | none => exact inv
    | some p =>
      simp only [found] at allowed
      by_cases reserved : p.status = .reserved key
      · simp only [reserved, ↓reduceIte]
        rcases allowed.2 with ⟨_, _, valid⟩ | done
        · exact inv.settled found reserved valid now
        · simp [reserved, Status.appliedBy] at done
      · simp only [reserved, ↓reduceIte]
        exact inv
  | expire pid now =>
    simp only [Allowed, apply] at allowed ⊢
    cases found : s.plans pid with
    | none => exact inv
    | some p =>
      simp only [found] at allowed
      exact inv.restatus found allowed.1 .expired (some now) rfl (fun _ => rfl)
  | prune pid now =>
    simp only [apply]
    cases found : s.plans pid with
    | none => exact inv
    | some p => exact inv.pruned found
  | retire actor => exact inv.actors _
  | permit actor allowed => exact inv.actors _
  | crash => exact inv

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach {s t : State κ ν α ι} (run : Star (Step tm digest) s t) (inv : Inv s) :
    Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => i.step st) run inv

/-! ## Exactly as reviewed -/

/-- The resource table and the effect log change in exactly one way: the
apply transaction of a plan that is reserved, fresh, and valid against the
version it expects executes the plan's stored change and records it, in one
step. Every other step leaves both untouched. Apply never recomputes, and
the change never happens without its record or its `applied` status. -/
theorem store_changes_only_as_planned {s t : State κ ν α ι} (step : Step tm digest s t) :
    (t.store = s.store ∧ t.effects = s.effects) ∨
      ∃ pid p key now, s.plans pid = some p ∧ p.status = .reserved key ∧ Fresh s p now ∧
        Version.AllowedAll s.store p.body.changes ∧ t = settle s pid p key now := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | plan key actor changes now =>
    simp only [apply]
    cases s.requests key <;> exact .inl ⟨rfl, rfl⟩
  | reserve pid key confirm actor now =>
    simp only [apply]
    cases s.plans pid <;> exact .inl ⟨rfl, rfl⟩
  | commit pid key confirm actor now =>
    simp only [Allowed, apply] at allowed ⊢
    cases found : s.plans pid with
    | none => exact .inl ⟨rfl, rfl⟩
    | some p =>
      simp only [found] at allowed
      by_cases reserved : p.status = .reserved key
      · rcases allowed.2 with ⟨_, fresh, valid⟩ | done
        · exact .inr ⟨pid, p, key, now, found, reserved, fresh, valid, by simp [reserved]⟩
        · simp [reserved, Status.appliedBy] at done
      · exact .inl (by simp [reserved])
  | expire pid now =>
    simp only [apply]
    cases s.plans pid <;> exact .inl ⟨rfl, rfl⟩
  | prune pid now =>
    simp only [apply]
    cases s.plans pid <;> exact .inl ⟨rfl, rfl⟩
  | retire actor => exact .inl ⟨rfl, rfl⟩
  | permit actor allowed => exact .inl ⟨rfl, rfl⟩
  | crash => exact .inl ⟨rfl, rfl⟩

omit [DecidableEq κ] [DecidableEq ν] [DecidableEq α] [DecidableEq ι] in
/-- What an effect record says was applied is the body its plan was created
with. -/
theorem effect_is_issued_plan {s : State κ ν α ι} (inv : Inv s) {e : Effect κ ν α ι}
    (he : e ∈ s.effects) : s.issued e.plan = some e.body :=
  inv.effect_issued e he

/-- One step never changes or forgets an issued plan body. -/
theorem issued_step {s t : State κ ν α ι} (inv : Inv s) (step : Step tm digest s t) {pid : Nat}
    {body : Body κ ν α} (issued : s.issued pid = some body) : t.issued pid = some body := by
  obtain ⟨e, _, rfl⟩ := step
  cases e with
  | plan key actor changes now =>
    simp only [apply]
    cases s.requests key with
    | some _ => exact issued
    | none =>
      have : pid ≠ s.next := Nat.ne_of_lt (inv.issued_lt pid body issued)
      simpa [Plan.store, Map.set_other _ _ this] using issued
  | reserve pid' key confirm actor now => simp only [apply]; cases s.plans pid' <;> exact issued
  | commit pid' key confirm actor now =>
    simp only [apply]
    cases s.plans pid' with
    | none => exact issued
    | some p => by_cases h : p.status = .reserved key <;> simp [h, settle, issued]
  | expire pid' now => simp only [apply]; cases s.plans pid' <;> exact issued
  | prune pid' now => simp only [apply]; cases s.plans pid' <;> exact issued
  | retire actor => exact issued
  | permit actor allowed => exact issued
  | crash => exact issued

/-- A plan body, once stored, is the body of that plan id forever: through
reserve, apply, expiry, and pruning. No later step rewrites what was
reviewed, and a pruned plan's id is never given to a different plan. -/
theorem issued_forever {s t : State κ ν α ι} (run : Star (Step tm digest) s t) (inv : Inv s)
    {pid : Nat} {body : Body κ ν α} (issued : s.issued pid = some body) :
    t.issued pid = some body := by
  induction run with
  | refl => exact issued
  | tail before step ih => exact issued_step (inv.reach before) step ih

/-- If the digest has no collisions, an accepted commit applies the body the
reviewer saw: the body whose digest is the confirmation hash the commit
presented. `collisionFree` is the assumption on the hash function. -/
theorem commit_is_what_was_reviewed {s : State κ ν α ι}
    (collisionFree : ∀ a b : Body κ ν α, digest a = digest b → a = b) {pid : Nat} {key : ι}
    {confirm : Nat} {actor : α} {now : Nat}
    (allowed : Allowed tm digest s (.commit pid key confirm actor now)) {reviewed : Body κ ν α}
    (seen : digest reviewed = confirm) : ∃ p, s.plans pid = some p ∧ p.body = reviewed := by
  simp only [Allowed] at allowed
  cases found : s.plans pid with
  | none => simp only [found] at allowed
  | some p =>
    simp only [found] at allowed
    exact ⟨p, rfl, (collisionFree _ _ (seen.trans allowed.1.1)).symm⟩

/-! ## At most once -/

omit [DecidableEq κ] [DecidableEq ν] [DecidableEq α] [DecidableEq ι] in
/-- Two effect records in a list with pairwise distinct plans, naming one
plan, are one record. -/
theorem effect_unique {l : List (Effect κ ν α ι)} (distinct : l.Pairwise fun a b => a.plan ≠ b.plan)
    {a b : Effect κ ν α ι} (ha : a ∈ l) (hb : b ∈ l) (same : a.plan = b.plan) : a = b := by
  induction l with
  | nil => cases ha
  | cons head rest ih =>
    obtain ⟨first, others⟩ := List.pairwise_cons.mp distinct
    rcases List.mem_cons.mp ha with ha | ha <;> rcases List.mem_cons.mp hb with hb | hb
    · rw [ha, hb]
    · exact absurd (ha ▸ same) (first b hb)
    · exact absurd (hb ▸ same.symm) (first a ha)
    · exact ih others ha hb

omit [DecidableEq κ] [DecidableEq ν] [DecidableEq α] [DecidableEq ι] in
/-- **At most once.** No plan has two effect records: whatever the clients,
keys, retries, and crashes, a plan's change is committed at most one time. -/
theorem applied_at_most_once {s : State κ ν α ι} (inv : Inv s) {a b : Effect κ ν α ι}
    (ha : a ∈ s.effects) (hb : b ∈ s.effects) (same : a.plan = b.plan) : a = b :=
  effect_unique inv.effects_once ha hb same

omit [DecidableEq κ] [DecidableEq ν] [DecidableEq α] [DecidableEq ι] in
/-- No two idempotency keys applied one plan. -/
theorem one_key_per_plan {s : State κ ν α ι} (inv : Inv s) {a b : Effect κ ν α ι}
    (ha : a ∈ s.effects) (hb : b ∈ s.effects) (same : a.plan = b.plan) : a.key = b.key :=
  congrArg Effect.key (applied_at_most_once inv ha hb same)

/-- Once a plan is reserved or applied by one key, a reserve or commit under
any other key is refused. -/
theorem other_key_refused {s : State κ ν α ι} {pid : Nat} {p : Plan κ ν α ι}
    (found : s.plans pid = some p) {key other : ι} (differs : other ≠ key)
    (held : p.status = .reserved key ∨ ∃ r, p.status = .applied key r) (confirm : Nat)
    (actor : α) (now : Nat) :
    ¬ Allowed tm digest s (.reserve pid other confirm actor now) ∧
      ¬ Allowed tm digest s (.commit pid other confirm actor now) := by
  simp only [Allowed, found]
  rcases held with h | ⟨r, h⟩ <;> simp [h, Status.appliedBy, Ne.symm differs]

/-! ## Not half -/

omit [DecidableEq κ] [DecidableEq ν] [DecidableEq α] [DecidableEq ι] in
/-- A plan whose row says `applied` has its effect record, with the same key,
body, and result. -/
theorem applied_has_effect {s : State κ ν α ι} (inv : Inv s) {pid : Nat} {p : Plan κ ν α ι}
    (found : s.plans pid = some p) {key : ι} {r : List (Option Version.Token)}
    (applied : p.status = .applied key r) :
    ∃ e ∈ s.effects, e.plan = pid ∧ e.key = key ∧ e.result = r ∧ e.body = p.body := by
  obtain ⟨e, he, rfl, rfl, rfl⟩ := inv.applied_effect pid p key r found applied
  have := inv.effect_issued e he
  rw [inv.plan_issued _ p found] at this
  exact ⟨e, he, rfl, rfl, rfl, (Option.some.inj this).symm⟩

omit [DecidableEq κ] [DecidableEq ν] [DecidableEq α] [DecidableEq ι] in
/-- A plan with an effect record says `applied`, with the record's key and
result. The change is never committed with the plan left reserved. -/
theorem effect_means_applied {s : State κ ν α ι} (inv : Inv s) {e : Effect κ ν α ι}
    (he : e ∈ s.effects) {p : Plan κ ν α ι} (found : s.plans e.plan = some p) :
    p.status = .applied e.key e.result :=
  inv.effect_applied e he p found

omit [DecidableEq κ] [DecidableEq ν] [DecidableEq α] [DecidableEq ι] in
/-- A plan that is planned, reserved, or expired has no effect record: it has
changed nothing. -/
theorem open_plan_has_no_effect {s : State κ ν α ι} (inv : Inv s) {pid : Nat}
    {p : Plan κ ν α ι} (found : s.plans pid = some p) (unapplied : p.status.result = none)
    {e : Effect κ ν α ι} (he : e ∈ s.effects) : e.plan ≠ pid := by
  intro same
  have := inv.effect_applied e he p (same ▸ found)
  rw [this] at unapplied
  cases unapplied

/-! ## Or not at all -/

/-- A reserved plan whose change is no longer valid against the resource's
current version cannot be committed. The refused step changes nothing, so a
stale plan has zero effect. -/
theorem stale_commit_refused {s : State κ ν α ι} {pid : Nat} {p : Plan κ ν α ι}
    (found : s.plans pid = some p) {key : ι} (reserved : p.status = .reserved key)
    (moved : ¬ Version.AllowedAll s.store p.body.changes) (confirm : Nat) (actor : α)
    (now : Nat) :
    ¬ Allowed tm digest s (.commit pid key confirm actor now) := by
  simp only [Allowed, found]
  rintro ⟨_, ⟨_, _, valid⟩ | done⟩
  · exact moved valid
  · simp [reserved, Status.appliedBy] at done

/-- What stays true of a plan id once its plan is expired: the id is in use
or retired, the plan is expired or pruned, and nothing was applied. -/
def Lapsed (s : State κ ν α ι) (pid : Nat) : Prop :=
  pid < s.next ∧ (∀ p, s.plans pid = some p → p.status = .expired) ∧
    ∀ e ∈ s.effects, e.plan ≠ pid

/-- A step keeps a lapsed plan lapsed. -/
theorem Lapsed.step {s t : State κ ν α ι} {pid : Nat} (lapsed : Lapsed s pid)
    (step : Step tm digest s t) : Lapsed t pid := by
  obtain ⟨below, gone, none⟩ := lapsed
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | plan key actor changes now =>
    simp only [apply]
    cases s.requests key with
    | some _ => exact ⟨below, gone, none⟩
    | none =>
      have other : pid ≠ s.next := Nat.ne_of_lt below
      refine ⟨Nat.lt_succ_of_lt below, ?_, none⟩
      intro p h
      exact gone p (by simpa [Plan.store, Map.set_other _ _ other] using h)
  | reserve pid' key confirm actor now =>
    simp only [Allowed, apply] at allowed ⊢
    cases found : s.plans pid' with
    | none => exact ⟨below, gone, none⟩
    | some p' =>
      simp only [found] at allowed
      have other : pid ≠ pid' := by
        rintro rfl
        have := gone p' found
        rcases allowed.2.2 with h | h <;> rw [h] at this <;> cases this
      exact ⟨below, fun p h => gone p (by simpa [Map.set_other _ _ other] using h), none⟩
  | commit pid' key confirm actor now =>
    simp only [apply]
    cases found : s.plans pid' with
    | none => exact ⟨below, gone, none⟩
    | some p' =>
      by_cases reserved : p'.status = .reserved key
      · simp only [reserved, ↓reduceIte]
        have other : pid ≠ pid' := by
          rintro rfl
          have := gone p' found
          rw [reserved] at this
          cases this
        refine ⟨below, fun p h => gone p (by simpa [settle, Map.set_other _ _ other] using h), ?_⟩
        intro e he
        rcases List.mem_cons.mp he with rfl | he
        · exact Ne.symm other
        · exact none e he
      · simp only [reserved, ↓reduceIte]
        exact ⟨below, gone, none⟩
  | expire pid' now =>
    simp only [apply]
    cases found : s.plans pid' with
    | none => exact ⟨below, gone, none⟩
    | some p' =>
      refine ⟨below, ?_, none⟩
      intro p h
      by_cases same : pid = pid'
      · subst same
        simp only [Map.set_same, Option.some.injEq] at h
        subst h
        rfl
      · exact gone p (by simpa [Map.set_other _ _ same] using h)
  | prune pid' now =>
    simp only [apply]
    cases found : s.plans pid' with
    | none => exact ⟨below, gone, none⟩
    | some p' =>
      refine ⟨below, ?_, none⟩
      intro p h
      by_cases same : pid = pid'
      · subst same; simp at h
      · exact gone p (by simpa [Map.erase_other _ same] using h)
  | retire actor => exact ⟨below, gone, none⟩
  | permit actor allowed => exact ⟨below, gone, none⟩
  | crash => exact ⟨below, gone, none⟩

/-- **Or not at all.** A plan recorded as expired is never applied
afterwards: in every later state it has no effect record, whether its row is
still there or has been pruned. -/
theorem expired_never_applies {s t : State κ ν α ι} (inv : Inv s) {pid : Nat}
    {p : Plan κ ν α ι} (found : s.plans pid = some p) (expired : p.status = .expired)
    (run : Star (Step tm digest) s t) : ∀ e ∈ t.effects, e.plan ≠ pid := by
  have start : Lapsed s pid := by
    refine ⟨inv.plans_lt pid p found, ?_, ?_⟩
    · intro q h
      rw [found] at h
      exact (Option.some.inj h) ▸ expired
    · exact fun e he => open_plan_has_no_effect inv found (by simp [expired, Status.result]) he
  exact (Star.invariant (inv := fun u => Lapsed u pid) (fun _ _ l st => l.step st) run start).2.2

/-! ## Plans over several resources -/

omit [DecidableEq ν] [DecidableEq α] [DecidableEq ι] in
/-- **Every member, as reviewed.** After the apply transaction of a plan
whose change set fits, each resource the plan names is at the version the
plan's own write produces, which is the result the plan row records, and a
key the plan does not name is as it was. -/
theorem commit_applies_every_change {s : State κ ν α ι} {p : Plan κ ν α ι}
    (valid : Version.AllowedAll s.store p.body.changes) (pid : Nat) (key : ι) (now : Nat) :
    (∀ e ∈ p.body.changes,
        (settle s pid p key now).store.current e.key = Version.outcome e) ∧
      ∀ k, (∀ e ∈ p.body.changes, k ≠ e.key) →
        (settle s pid p key now).store.current k = s.store.current k :=
  ⟨Version.current_applyAll _ _ valid.1, fun _ other => Version.current_applyAll_other _ _ other⟩

/-- **All or none.** A reserved plan over several resources cannot be
committed once any one of them has moved off the version the plan expects:
the whole commit is refused and, being refused, changes none of them. -/
theorem moved_member_refuses_commit {s : State κ ν α ι} (inv : Inv s) {pid : Nat}
    {p : Plan κ ν α ι} (found : s.plans pid = some p) {key : ι}
    (reserved : p.status = .reserved key) {e : Version.Event κ ν} (member : e ∈ p.body.changes)
    {t : Version.Token} (expects : e.expects = some t) (spent : s.store.spent t = true)
    (confirm : Nat) (actor : α) (now : Nat) :
    ¬ Allowed tm digest s (.commit pid key confirm actor now) :=
  stale_commit_refused found reserved
    (Version.stale_member_refuses_all inv.store member expects spent) confirm actor now

/-- **One winner.** Two plans computed from the same versions whose change
sets share a resource: once one has committed, the commit of the other is
refused, whichever keys, actors, and clocks are involved. -/
theorem racing_plans_one_winner {s : State κ ν α ι} {pid qid : Nat} {p q : Plan κ ν α ι}
    (distinct : qid ≠ pid) (foundQ : s.plans qid = some q) {kq : ι}
    (reservedQ : q.status = .reserved kq)
    (validP : Version.AllowedAll s.store p.body.changes)
    (validQ : Version.AllowedAll s.store q.body.changes) {a b : Version.Event κ ν}
    (ha : a ∈ p.body.changes) (hb : b ∈ q.body.changes) (shared : a.key = b.key) (kp : ι)
    (won : Nat) (confirm : Nat) (actor : α) (now : Nat) :
    ¬ Allowed tm digest (settle s pid p kp won) (.commit qid kq confirm actor now) :=
  stale_commit_refused (s := settle s pid p kp won)
    (by simpa [settle, Map.set_other _ _ distinct] using foundQ) reservedQ
    (Version.overlap_one_winner validP validQ ha hb shared) confirm actor now

/-- One step of the plan protocol changes the resource table only by single
allowed writes. -/
theorem store_steps {s t : State κ ν α ι} (step : Step tm digest s t) :
    Star Version.Step s.store t.store := by
  rcases store_changes_only_as_planned step with ⟨same, _⟩ | ⟨pid, p, key, now, _, _, _, valid, rfl⟩
  · rw [same]
    exact .refl _
  · exact Version.applyAll_star _ _ valid

/-- A run of the plan protocol changes the resource table only by single
allowed writes. -/
theorem store_run {s t : State κ ν α ι} (run : Star (Step tm digest) s t) :
    Star Version.Step s.store t.store := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact ih.trans (store_steps step)

/-- The loser of a race stays refused. If the losing plan's write on the
shared resource is an update or a delete, its commit is refused in every
state reachable after the winner committed: the plan can only expire. -/
theorem racing_loser_refused_forever {s u : State κ ν α ι} (inv : Inv s) {pid qid : Nat}
    {p q : Plan κ ν α ι} (validP : Version.AllowedAll s.store p.body.changes)
    (validQ : Version.AllowedAll s.store q.body.changes) {a b : Version.Event κ ν}
    (ha : a ∈ p.body.changes) (hb : b ∈ q.body.changes) (shared : a.key = b.key)
    {t : Version.Token} (bound : b.expects = some t) {kp : ι} {won : Nat}
    (later : Star (Step tm digest) (settle s pid p kp won) u) {q' : Plan κ ν α ι}
    (foundQ : u.plans qid = some q') (sameBody : q'.body = q.body) {kq : ι}
    (reservedQ : q'.status = .reserved kq) (confirm : Nat) (actor : α) (now : Nat) :
    ¬ Allowed tm digest u (.commit qid kq confirm actor now) := by
  refine stale_commit_refused foundQ reservedQ ?_ confirm actor now
  rw [sameBody]
  exact Version.overlap_loser_refused_forever inv.store validP validQ ha hb shared bound
    (store_run later)

/-! ## Retries -/

/-- One step keeps a request key naming its plan, unless that plan is the one
pruned. -/
theorem request_step {s t : State κ ν α ι} (inv : Inv s) (step : Step tm digest s t) {key : ι}
    {pid : Nat} (named : s.requests key = some pid) :
    t.requests key = some pid ∨ t.plans pid = none := by
  obtain ⟨e, _, rfl⟩ := step
  cases e with
  | plan key' actor changes now =>
    simp only [apply]
    cases unused : s.requests key' with
    | some _ => exact .inl named
    | none =>
      have : key ≠ key' := fun eq => by rw [eq, unused] at named; cases named
      exact .inl (by simpa [Plan.store, Map.set_other _ _ this] using named)
  | reserve pid' key' confirm actor now =>
    simp only [apply]; cases s.plans pid' <;> exact .inl named
  | commit pid' key' confirm actor now =>
    simp only [apply]
    cases s.plans pid' with
    | none => exact .inl named
    | some p => by_cases h : p.status = .reserved key' <;> simp [h, settle, named]
  | expire pid' now => simp only [apply]; cases s.plans pid' <;> exact .inl named
  | prune pid' now =>
    simp only [apply]
    cases found : s.plans pid' with
    | none => exact .inl named
    | some p' =>
      by_cases same : pid = pid'
      · exact .inr (by simp [same])
      · refine .inl ?_
        have : key ≠ p'.requestKey := by
          intro eq
          rw [eq, inv.request_of pid' p' found] at named
          exact same (Option.some.inj named).symm
        simpa [Map.erase_other _ this] using named
  | retire actor => exact .inl named
  | permit actor allowed => exact .inl named
  | crash => exact .inl named

/-- **A repeated plan request returns the original plan.** While the plan a
request created has not been pruned, the same request with the same key is
accepted, changes nothing, and is answered with that plan's id: after the
plan was reserved, applied, or expired, and whatever has happened to the
resource it names. Nothing but the key and the stored plan is consulted. -/
theorem plan_retry_returns_original {s : State κ ν α ι} {key : ι} {pid : Nat}
    {p : Plan κ ν α ι} (named : s.requests key = some pid) (found : s.plans pid = some p)
    (now : Nat) :
    Allowed tm digest s (.plan key p.body.actor p.body.changes now) ∧
      planAnswer s key p.body.actor p.body.changes = pid ∧
      apply tm s (.plan key p.body.actor p.body.changes now) = s := by
  have same : original s key p.body.actor p.body.changes = some pid := by
    simp [original, named, found]
  exact ⟨.inr (by simp [same]), by simp [planAnswer, same], plan_retry_no_effect tm s named _ _ _⟩

/-- **A repeated commit reads the recorded result.** After a plan was applied
by a key, a commit with that key, the plan's hash, and the planning actor is
accepted at any time, changes nothing, and is answered with the result
recorded by the first commit. -/
theorem commit_retry_reads_result {s : State κ ν α ι} {pid : Nat} {p : Plan κ ν α ι}
    (found : s.plans pid = some p) {key : ι} {r : List (Option Version.Token)}
    (applied : p.status = .applied key r) (now : Nat) :
    Allowed tm digest s (.commit pid key (digest p.body) p.body.actor now) ∧
      apply tm s (.commit pid key (digest p.body) p.body.actor now) = s ∧
      commitAnswer tm s (.commit pid key (digest p.body) p.body.actor now) = some r := by
  have unchanged : apply tm s (.commit pid key (digest p.body) p.body.actor now) = s :=
    commit_retry_no_effect tm s found (by simp [applied]) _ _ _
  refine ⟨?_, unchanged, ?_⟩
  · simp [Allowed, found, Presented, applied, Status.appliedBy]
  · simp [commitAnswer, unchanged, found, applied, Status.result]

/-! ## Every plan has an exit -/

/-- A planned plan whose actor is fresh and whose change is still valid can
be applied: a reserve and a commit. -/
theorem plan_can_apply {s : State κ ν α ι} {pid : Nat} {p : Plan κ ν α ι}
    (found : s.plans pid = some p) (planned : p.status = .planned) {now : Nat}
    (fresh : Fresh s p now) (valid : Version.AllowedAll s.store p.body.changes) (key : ι) :
    CanReach (Step tm digest)
      (fun t => ∃ q, t.plans pid = some q ∧
        q.status = .applied key (Version.outcomes p.body.changes)) s := by
  let reserved : Plan κ ν α ι := { p with status := .reserved key }
  let s₁ : State κ ν α ι := { s with plans := s.plans.set pid reserved }
  have step₁ : Step tm digest s s₁ :=
    ⟨.reserve pid key (digest p.body) p.body.actor now,
      by simp [Allowed, found, Presented, fresh, planned], by simp [apply, found, s₁, reserved]⟩
  have found₁ : s₁.plans pid = some reserved := by simp [s₁]
  have step₂ : Step tm digest s₁ (settle s₁ pid reserved key now) :=
    ⟨.commit pid key (digest p.body) p.body.actor now,
      by
        simp only [Allowed, found₁]
        exact ⟨⟨rfl, rfl⟩, .inl ⟨rfl, fresh, valid⟩⟩,
      by simp [apply, found₁, show reserved.status = .reserved key from rfl]⟩
  exact CanReach.after step₁ (CanReach.after step₂ (CanReach.now (by simp [settle, reserved])))

/-- A plan that is not terminal can always be recorded as expired once a
reaper's clock passes its expiry: a plan abandoned after planning or after
reserve does not stay open. -/
theorem open_plan_can_expire {s : State κ ν α ι} {pid : Nat} {p : Plan κ ν α ι}
    (found : s.plans pid = some p) (isOpen : p.status.terminal = false) :
    CanReach (Step tm digest) (fun t => ∃ q, t.plans pid = some q ∧ q.status = .expired) s :=
  CanReach.after
    ⟨.expire pid p.body.expires, by simp [Allowed, found, isOpen], rfl⟩
    (CanReach.now (by simp [apply, found]))

/-- A terminal plan can be pruned once a reaper's clock passes its retention:
terminal plans do not accumulate. -/
theorem terminal_plan_can_be_pruned {s : State κ ν α ι} (inv : Inv s) {pid : Nat}
    {p : Plan κ ν α ι} (found : s.plans pid = some p) (done : p.status.terminal = true) :
    CanReach (Step tm digest) (fun t => t.plans pid = none) s := by
  obtain ⟨at_, stamped⟩ := Option.isSome_iff_exists.mp (inv.finished pid p found done)
  exact CanReach.after
    ⟨.prune pid (at_ + tm.retention), by simp [Allowed, found, prunable, done, stamped], rfl⟩
    (CanReach.now (by simp [apply, found]))

/-- Every plan row can eventually be removed, from every reachable state and
without any client's cooperation: it expires if it is open, and is pruned
once terminal. -/
theorem plan_can_be_removed {s : State κ ν α ι} (inv : Inv s) {pid : Nat} {p : Plan κ ν α ι}
    (found : s.plans pid = some p) : CanReach (Step tm digest) (fun t => t.plans pid = none) s := by
  cases isOpen : p.status.terminal with
  | true => exact terminal_plan_can_be_pruned inv found isOpen
  | false =>
    let expired : Plan κ ν α ι := { p with status := .expired, finished := some p.body.expires }
    let s₁ : State κ ν α ι := { s with plans := s.plans.set pid expired }
    have step : Step tm digest s s₁ :=
      ⟨.expire pid p.body.expires, by simp [Allowed, found, isOpen],
        by simp [apply, found, s₁, expired]⟩
    exact CanReach.after step
      (terminal_plan_can_be_pruned (inv.step step) (p := expired) (by simp [s₁]) rfl)

end Hub.Control.Plan
