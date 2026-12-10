import Hub.Job.Protocol

/-!
# The durable job: invariant and safety

What holds in every reachable state of `Hub.Job.Step`, and the safety
theorems that follow. No theorem here assumes anything about clocks: readings
are arbitrary inputs to events, so a worker with a fast clock can reclaim a
live claim early, and the theorems still hold, because every owner step is
fenced by the claim number.

The proofs go through one observation. Every transition but `submit` and
`prune` rewrites single rows, and each row transition is `Lawful`: it keeps
the row's identity and prerequisites, never changes a terminal row, never
lowers the claim counter, keeps the row well formed (`Wf`), and makes a row
count as started only if it already did or its prerequisites all succeeded.
`step_cases` sorts every step into "a lawful row transition", "a submit", "a
prune", or "nothing", and each theorem about steps handles those four.

## Theorems

* `claimRow_lawful`, `beatRow_lawful`, `completeRow_lawful`, `failRow_lawful`,
  `lapseRow_lawful`, `abandonRow_lawful`, `releaseRow_lawful`,
  `cascadeRow_lawful`, `touch_lawful`: each row transition is lawful.
* `unique_row`: two rows with one identity are the same row.
* `step_cases`: every step is a lawful row transition, a submit, a prune, or
  nothing.
* `Inv.initial`, `Inv.update`, `Inv.submit`, `Inv.prune`, `Inv.step`,
  `Inv.reach`: the invariant holds initially, is kept by each step, and so
  holds in every reachable state.
* `result_recorded_once`: a job's result is recorded at most once.
* `result_by_current_claim`: a succeeded job's result was recorded by its
  last claim.
* `attempts_bounded`: a job's failed attempts and its claims never exceed
  their caps.
* `ran_after_prerequisites`: a job that was ever claimed had every
  prerequisite succeeded, and they are still in the table.
* `claims_grow`: a row's claim number never decreases in a step.
* `reclaim_fences_old_owner`: after a reclaim, the previous owner's
  heartbeat, completion, and failure are all refused.
* `settled_refuses_owner`: no owner step is accepted on a job that is not
  claimed, so a completion after an abandon is refused.
* `succeeded_final`: a succeeded row is never changed, only pruned.
* `stalled_not_released`: a blocked job with a dead prerequisite cannot be
  released.
* `stalled_step`: such a job stays blocked behind that prerequisite until it
  is itself dead.
* `prune_keeps_live`: pruning never removes a job that is not terminal.
* `prune_respects_retention`: a pruned job was terminal and past its
  retention.
* `claim_keeps_request`, `heartbeat_keeps_request`: a claim, a reclaim, and a
  heartbeat present the same request identity.
* `fail_new_request`: a recorded failure gives the next attempt a new
  request identity.
-/

namespace Hub.Job

variable {ι ω ρ β : Type} {tm : Timing}

/-! ## Well-formed rows -/

/-- What every row satisfies: its counters are within their caps, and its
other fields agree with its phase. -/
def Wf (tm : Timing) (j : Job ι ω ρ β) : Prop :=
  j.attempt ≤ tm.maxAttempts ∧ j.claims ≤ tm.maxClaims ∧
    match j.phase with
    | .blocked => j.claims = 0 ∧ j.attempt = 0 ∧ j.recorded = [] ∧ j.finished = none
    | .pending => j.claims = 0 ∧ j.attempt = 0 ∧ j.recorded = [] ∧ j.finished = none
    | .claimed _ _ =>
      0 < j.claims ∧ j.attempt < tm.maxAttempts ∧ j.recorded = [] ∧ j.finished = none
    | .retry _ =>
      0 < j.claims ∧ j.claims < tm.maxClaims ∧ j.attempt < tm.maxAttempts ∧
        j.recorded = [] ∧ j.finished = none
    | .succeeded _ => 0 < j.claims ∧ j.recorded = [j.claims] ∧ j.finished.isSome = true
    | .dead _ => j.recorded = [] ∧ j.finished.isSome = true

/-- Whether a row counts as started: it is ready or further along, or it is
dead after having been claimed. A blocked row, and a row that died without
ever being claimed, has not started. -/
def released (j : Job ι ω ρ β) : Bool :=
  match j.phase with
  | .blocked => false
  | .dead _ => decide (0 < j.claims)
  | _ => true

/-- A succeeded phase is terminal. -/
theorem terminal_of_succeeded {p : Phase ω ρ} (h : p.isSucceeded = true) : p.terminal = true := by
  cases p <;> simp_all [Phase.isSucceeded, Phase.terminal]

/-- A dead phase is terminal. -/
theorem terminal_of_dead {p : Phase ω ρ} (h : p.isDead = true) : p.terminal = true := by
  cases p <;> simp_all [Phase.isDead, Phase.terminal]

/-! ## Lawful row transitions -/

/-- What every row transition of the protocol satisfies, relative to the
table it reads prerequisites from. -/
structure Lawful [DecidableEq ι] (tm : Timing) (jobs : List (Job ι ω ρ β))
    (f : Job ι ω ρ β → Job ι ω ρ β) : Prop where
  /-- It keeps the row's identity. -/
  id : ∀ j, (f j).id = j.id
  /-- It keeps the row's prerequisites. -/
  needs : ∀ j, (f j).needs = j.needs
  /-- It never changes a terminal row. -/
  settled : ∀ j, j.phase.terminal = true → f j = j
  /-- It never lowers the claim number. -/
  claims : ∀ j, j.claims ≤ (f j).claims
  /-- It keeps a row well formed. -/
  wf : ∀ j, Wf tm j → Wf tm (f j)
  /-- A row counts as started afterwards only if it did before, or its
  prerequisites have all succeeded. -/
  released : ∀ j, Wf tm j → released (f j) = true → released j = true ∨ Supplied jobs j
  /-- A blocked row is left alone, or becomes dead, or had its prerequisites
  all succeeded. -/
  blocked : ∀ j, j.phase = .blocked →
    f j = j ∨ (f j).phase.isDead = true ∨ Supplied jobs j

variable [DecidableEq ι]

/-- Claiming is lawful. -/
theorem claimRow_lawful (valid : tm.Valid) (jobs : List (Job ι ω ρ β)) (worker : ω) (now : Nat) :
    Lawful tm jobs (claimRow tm worker now) := by
  have := valid.attempts_pos
  have := valid.claims_cover
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro j; unfold claimRow; split <;> rfl
  · intro j; unfold claimRow; split <;> rfl
  · intro j term
    unfold claimRow
    split
    · next guard => cases hp : j.phase <;> simp_all [claimable, Phase.terminal]
    · rfl
  · intro j; unfold claimRow; split
    · exact Nat.le_succ _
    · exact Nat.le_refl _
  · intro j wf
    unfold claimRow
    split
    · next guard =>
      cases hp : j.phase <;> simp_all [claimable, Wf] <;> omega
    · exact wf
  · intro j _ started
    unfold claimRow at started
    split at started
    · next guard => cases hp : j.phase <;> simp_all [claimable, released]
    · exact .inl started
  · intro j isBlocked
    refine .inl ?_
    unfold claimRow
    simp [claimable, isBlocked]

/-- A heartbeat is lawful. -/
theorem beatRow_lawful (jobs : List (Job ι ω ρ β)) (claim now : Nat) :
    Lawful tm jobs (beatRow tm claim now) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro j; unfold beatRow; split
    · split <;> rfl
    · rfl
  · intro j; unfold beatRow; split
    · split <;> rfl
    · rfl
  · intro j term
    unfold beatRow
    split
    · next hp => simp [hp, Phase.terminal] at term
    · rfl
  · intro j; unfold beatRow; split
    · split <;> exact Nat.le_refl _
    · exact Nat.le_refl _
  · intro j wf
    unfold beatRow
    split
    · next hp =>
      split
      · simp_all [Wf]
      · exact wf
    · exact wf
  · intro j _ started
    unfold beatRow at started
    split at started
    · next hp => exact .inl (by simp [released, hp])
    · exact .inl started
  · intro j isBlocked
    refine .inl ?_
    unfold beatRow
    simp [isBlocked]

/-- Recording a result is lawful. -/
theorem completeRow_lawful (jobs : List (Job ι ω ρ β)) (claim : Nat) (result : ρ) (now : Nat) :
    Lawful tm jobs (completeRow claim result now) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro j; unfold completeRow; split <;> rfl
  · intro j; unfold completeRow; split <;> rfl
  · intro j term
    unfold completeRow
    split
    · next guard => cases hp : j.phase <;> simp_all [owned, Phase.terminal]
    · rfl
  · intro j; unfold completeRow; split <;> exact Nat.le_refl _
  · intro j wf
    unfold completeRow
    split
    · next guard => cases hp : j.phase <;> simp_all [owned, Wf]
    · exact wf
  · intro j _ started
    unfold completeRow at started
    split at started
    · next guard => cases hp : j.phase <;> simp_all [owned, released]
    · exact .inl started
  · intro j isBlocked
    refine .inl ?_
    unfold completeRow
    simp [owned, isBlocked]

/-- Recording a failure is lawful. -/
theorem failRow_lawful (jobs : List (Job ι ω ρ β)) (claim now : Nat) :
    Lawful tm jobs (failRow tm claim now) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro j; unfold failRow; split
    · split <;> rfl
    · rfl
  · intro j; unfold failRow; split
    · split <;> rfl
    · rfl
  · intro j term
    unfold failRow
    split
    · next guard => cases hp : j.phase <;> simp_all [owned, Phase.terminal]
    · rfl
  · intro j; unfold failRow; split
    · split <;> exact Nat.le_refl _
    · exact Nat.le_refl _
  · intro j wf
    unfold failRow
    split
    · next guard =>
      split
      · cases hp : j.phase <;> simp_all [owned, Wf] <;> omega
      · obtain ⟨_, within, shape⟩ := wf
        cases hp : j.phase
        case claimed owner expires =>
          simp only [hp] at shape
          exact ⟨shape.2.1, within, shape.2.2.1, rfl⟩
        all_goals simp [owned, hp] at guard
    · exact wf
  · intro j _ started
    refine .inl ?_
    unfold failRow at started
    split at started
    · next guard => cases hp : j.phase <;> simp_all [owned, released]
    · exact started
  · intro j isBlocked
    refine .inl ?_
    unfold failRow
    simp [owned, isBlocked]

/-- A lapse is lawful. -/
theorem lapseRow_lawful (jobs : List (Job ι ω ρ β)) (now : Nat) :
    Lawful tm jobs (lapseRow tm now) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro j; unfold lapseRow; split <;> rfl
  · intro j; unfold lapseRow; split <;> rfl
  · intro j term
    unfold lapseRow
    split
    · next guard => cases hp : j.phase <;> simp_all [lapsedOut, Phase.terminal]
    · rfl
  · intro j; unfold lapseRow; split <;> exact Nat.le_refl _
  · intro j wf
    unfold lapseRow
    split
    · next guard => cases hp : j.phase <;> simp_all [lapsedOut, Wf]
    · exact wf
  · intro j _ started
    refine .inl ?_
    unfold lapseRow at started
    split at started
    · next guard => cases hp : j.phase <;> simp_all [lapsedOut, released]
    · exact started
  · intro j isBlocked
    refine .inl ?_
    unfold lapseRow
    simp [lapsedOut, isBlocked]

/-- Abandoning is lawful. -/
theorem abandonRow_lawful (jobs : List (Job ι ω ρ β)) (now : Nat) :
    Lawful tm jobs (abandonRow now) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro j; unfold abandonRow; split <;> rfl
  · intro j; unfold abandonRow; split <;> rfl
  · intro j term
    unfold abandonRow
    simp [term]
  · intro j; unfold abandonRow; split <;> exact Nat.le_refl _
  · intro j wf
    unfold abandonRow
    split
    · exact wf
    · next live => cases hp : j.phase <;> simp_all [Wf, Phase.terminal]
  · intro j wf started
    refine .inl ?_
    unfold abandonRow at started
    split at started
    · exact started
    · next live => cases hp : j.phase <;> simp_all [Wf, released, Phase.terminal]
  · intro j isBlocked
    refine .inr (.inl ?_)
    unfold abandonRow
    simp [isBlocked, Phase.terminal, Phase.isDead]

/-- Releasing is lawful: a row starts only when its prerequisites have all
succeeded. -/
theorem releaseRow_lawful (jobs : List (Job ι ω ρ β)) : Lawful tm jobs (releaseRow jobs) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro j; unfold releaseRow; split <;> rfl
  · intro j; unfold releaseRow; split <;> rfl
  · intro j term
    unfold releaseRow
    split
    · next guard => cases hp : j.phase <;> simp_all [releasable, Phase.isBlocked, Phase.terminal]
    · rfl
  · intro j; unfold releaseRow; split <;> exact Nat.le_refl _
  · intro j wf
    unfold releaseRow
    split
    · next guard => cases hp : j.phase <;> simp_all [releasable, Phase.isBlocked, Wf]
    · exact wf
  · intro j _ started
    unfold releaseRow at started
    split at started
    · next guard =>
      simp only [releasable, Bool.and_eq_true] at guard
      exact .inr (supplied_iff.mp guard.2)
    · exact .inl started
  · intro j _
    unfold releaseRow
    split
    · next guard =>
      simp only [releasable, Bool.and_eq_true] at guard
      exact .inr (.inr (supplied_iff.mp guard.2))
    · exact .inl rfl

/-- Cascading is lawful. -/
theorem cascadeRow_lawful (jobs : List (Job ι ω ρ β)) (now : Nat) :
    Lawful tm jobs (cascadeRow jobs now) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro j; unfold cascadeRow; split <;> rfl
  · intro j; unfold cascadeRow; split <;> rfl
  · intro j term
    unfold cascadeRow
    split
    · next guard => cases hp : j.phase <;> simp_all [cascadable, Phase.isBlocked, Phase.terminal]
    · rfl
  · intro j; unfold cascadeRow; split <;> exact Nat.le_refl _
  · intro j wf
    unfold cascadeRow
    split
    · next guard => cases hp : j.phase <;> simp_all [cascadable, Phase.isBlocked, Wf]
    · exact wf
  · intro j wf started
    refine .inl ?_
    unfold cascadeRow at started
    split at started
    · next guard =>
      cases hp : j.phase <;> simp_all [cascadable, Phase.isBlocked, Wf, released]
    · exact started
  · intro j _
    unfold cascadeRow
    split
    · exact .inr (.inl rfl)
    · exact .inl rfl

/-- A lawful transition restricted to the rows with one identity is lawful. -/
theorem touch_lawful {jobs : List (Job ι ω ρ β)} {f : Job ι ω ρ β → Job ι ω ρ β}
    (lawful : Lawful tm jobs f) (id : ι) : Lawful tm jobs (touch id f) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro j; unfold touch; split
    · exact lawful.id j
    · rfl
  · intro j; unfold touch; split
    · exact lawful.needs j
    · rfl
  · intro j term; unfold touch; split
    · exact lawful.settled j term
    · rfl
  · intro j; unfold touch; split
    · exact lawful.claims j
    · exact Nat.le_refl _
  · intro j wf; unfold touch; split
    · exact lawful.wf j wf
    · exact wf
  · intro j wf started
    unfold touch at started
    split at started
    · exact lawful.released j wf started
    · exact .inl started
  · intro j isBlocked; unfold touch; split
    · exact lawful.blocked j isBlocked
    · exact .inl rfl

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (tm : Timing) (s : State ι ω ρ β) : Prop where
  /-- No two rows share an identity. -/
  ids_unique : s.jobs.Pairwise fun a b => a.id ≠ b.id
  /-- Every prerequisite of every row is a row. -/
  needs_exist : ∀ j ∈ s.jobs, ∀ n ∈ j.needs, ∃ k ∈ s.jobs, k.id = n
  /-- Every row is well formed. -/
  wf : ∀ j ∈ s.jobs, Wf tm j
  /-- Every row that counts as started has all its prerequisites in the
  table, succeeded. -/
  released_supplied : ∀ j ∈ s.jobs, released j = true → Supplied s.jobs j

omit [DecidableEq ι] in
/-- Two rows with one identity are the same row. -/
theorem unique_row {l : List (Job ι ω ρ β)} (distinct : l.Pairwise fun a b => a.id ≠ b.id)
    {a b : Job ι ω ρ β} (ha : a ∈ l) (hb : b ∈ l) (same : a.id = b.id) : a = b := by
  induction l with
  | nil => cases ha
  | cons x xs ih =>
    obtain ⟨apart, rest⟩ := List.pairwise_cons.mp distinct
    simp only [List.mem_cons] at ha hb
    rcases ha with rfl | ha <;> rcases hb with rfl | hb
    · rfl
    · exact absurd same (apart b hb)
    · exact absurd same.symm (apart a ha)
    · exact ih rest ha hb

omit [DecidableEq ι] in
/-- Prerequisites satisfied in a table are satisfied in any table that keeps
its rows. -/
theorem Supplied.mono {jobs jobs' : List (Job ι ω ρ β)} {j : Job ι ω ρ β}
    (sup : Supplied jobs j) (keeps : ∀ k ∈ jobs, k.phase.isSucceeded = true → k ∈ jobs') :
    Supplied jobs' j := by
  intro n hn
  obtain ⟨k, hk, kid, done⟩ := sup n hn
  exact ⟨k, keeps k hk done, kid, done⟩

omit [DecidableEq ι] in
/-- The empty table satisfies the invariant. -/
theorem Inv.initial (tm : Timing) : Inv tm (State.initial : State ι ω ρ β) :=
  { ids_unique := .nil
    needs_exist := fun _ h => nomatch h
    wf := fun _ h => nomatch h
    released_supplied := fun _ h => nomatch h }

/-- A lawful row transition keeps the invariant. -/
theorem Inv.update {s : State ι ω ρ β} (inv : Inv tm s) (id : ι)
    {f : Job ι ω ρ β → Job ι ω ρ β} (lawful : Lawful tm s.jobs f) :
    Inv tm (s.update id f) := by
  have law := touch_lawful lawful id
  have moved : ∀ k ∈ s.jobs, k.phase.isSucceeded = true → k ∈ (s.update id f).jobs := by
    intro k hk done
    have same := law.settled k (terminal_of_succeeded done)
    exact same ▸ List.mem_map_of_mem hk
  refine ⟨?_, ?_, ?_, ?_⟩
  · refine List.pairwise_map.mpr (inv.ids_unique.imp ?_)
    intro a b apart
    rw [law.id, law.id]
    exact apart
  · intro j' hj' n hn
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
    rw [law.needs] at hn
    obtain ⟨k, hk, kid⟩ := inv.needs_exist j hj n hn
    exact ⟨touch id f k, List.mem_map_of_mem hk, (law.id k).trans kid⟩
  · intro j' hj'
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
    exact law.wf j (inv.wf j hj)
  · intro j' hj' started
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hj'
    have before : Supplied s.jobs j := by
      rcases law.released j (inv.wf j hj) started with was | sup
      · exact inv.released_supplied j hj was
      · exact sup
    intro n hn
    rw [law.needs] at hn
    obtain ⟨k, hk, kid, done⟩ := before n hn
    exact ⟨k, moved k hk done, kid, done⟩

/-- A submit keeps the invariant. -/
theorem Inv.submit {s : State ι ω ρ β} (inv : Inv tm s) {id : ι} {payload : β} {needs : List ι}
    (allowed : Allowed tm s (.submit id payload needs)) :
    Inv tm (apply tm s (.submit id payload needs)) := by
  obtain ⟨fresh, known⟩ := allowed
  refine ⟨?_, ?_, ?_, ?_⟩
  · refine List.pairwise_append.mpr ⟨inv.ids_unique, List.pairwise_singleton _ _, ?_⟩
    intro a ha b hb
    simp only [List.mem_singleton] at hb
    subst hb
    exact fresh a ha
  · intro j hj n hn
    simp only [apply, List.mem_append, List.mem_singleton] at hj ⊢
    rcases hj with hj | rfl
    · obtain ⟨k, hk, kid⟩ := inv.needs_exist j hj n hn
      exact ⟨k, .inl hk, kid⟩
    · obtain ⟨k, hk, kid⟩ := known n hn
      exact ⟨k, .inl hk, kid⟩
  · intro j hj
    simp only [apply, List.mem_append, List.mem_singleton] at hj
    rcases hj with hj | rfl
    · exact inv.wf j hj
    · by_cases empty : needs.isEmpty <;> simp [Wf, empty]
  · intro j hj started
    simp only [apply, List.mem_append, List.mem_singleton] at hj
    rcases hj with hj | rfl
    · exact (inv.released_supplied j hj started).mono fun k hk _ =>
        List.mem_append_left _ hk
    · by_cases empty : needs.isEmpty
      · intro n hn
        simp only [List.isEmpty_iff] at empty
        subst empty
        cases hn
      · simp [released, empty] at started

/-- Whether any row lists an identity as a prerequisite, as a statement about
rows. -/
theorem referenced_false {jobs : List (Job ι ω ρ β)} {id : ι} (h : referenced jobs id = false) :
    ∀ k ∈ jobs, id ∉ k.needs := by
  intro k hk listed
  have : referenced jobs id = true := by
    simp only [referenced, List.any_eq_true, decide_eq_true_eq]
    exact ⟨k, hk, listed⟩
  rw [h] at this
  cases this

/-- A prune keeps the invariant: in particular it removes no row that another
row still needs. -/
theorem Inv.prune {s : State ι ω ρ β} (inv : Inv tm s) {id : ι} {now : Nat}
    (allowed : Allowed tm s (.prune id now)) : Inv tm (apply tm s (.prune id now)) := by
  have unlisted := referenced_false allowed.2
  have kept : ∀ k ∈ s.jobs, k.id ≠ id → k ∈ (apply tm s (.prune id now)).jobs := by
    intro k hk other
    simp only [apply, List.mem_filter]
    exact ⟨hk, by simp [other]⟩
  have was : ∀ j ∈ (apply tm s (.prune id now)).jobs, j ∈ s.jobs := by
    intro j hj
    simp only [apply, List.mem_filter] at hj
    exact hj.1
  refine ⟨inv.ids_unique.filter _, ?_, fun j hj => inv.wf j (was j hj), ?_⟩
  · intro j hj n hn
    obtain ⟨k, hk, kid⟩ := inv.needs_exist j (was j hj) n hn
    exact ⟨k, kept k hk (fun same => unlisted j (was j hj) (same ▸ kid ▸ hn)), kid⟩
  · intro j hj started n hn
    obtain ⟨k, hk, kid, done⟩ := inv.released_supplied j (was j hj) started n hn
    exact ⟨k, kept k hk (fun same => unlisted j (was j hj) (same ▸ kid ▸ hn)), kid, done⟩

/-- Every step is one of four things: a lawful row transition on the rows
with one identity, a submit, a prune, or nothing at all. -/
theorem step_cases (valid : tm.Valid) {s t : State ι ω ρ β} (step : Step tm s t) :
    (∃ id f, Lawful tm s.jobs f ∧ t = s.update id f) ∨
      (∃ id payload needs, Allowed tm s (.submit id payload needs) ∧
        t = apply tm s (.submit id payload needs)) ∨
      (∃ id now, Allowed tm s (.prune id now) ∧ t = apply tm s (.prune id now)) ∨
      t = s := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | submit id payload needs => exact .inr (.inl ⟨id, payload, needs, allowed, rfl⟩)
  | release id => exact .inl ⟨id, _, releaseRow_lawful s.jobs, rfl⟩
  | claim id worker now => exact .inl ⟨id, _, claimRow_lawful valid s.jobs worker now, rfl⟩
  | heartbeat id claim now => exact .inl ⟨id, _, beatRow_lawful s.jobs claim now, rfl⟩
  | complete id claim result now =>
    exact .inl ⟨id, _, completeRow_lawful s.jobs claim result now, rfl⟩
  | fail id claim now => exact .inl ⟨id, _, failRow_lawful s.jobs claim now, rfl⟩
  | lapse id now => exact .inl ⟨id, _, lapseRow_lawful s.jobs now, rfl⟩
  | cascade id now => exact .inl ⟨id, _, cascadeRow_lawful s.jobs now, rfl⟩
  | abandon id now => exact .inl ⟨id, _, abandonRow_lawful s.jobs now, rfl⟩
  | prune id now => exact .inr (.inr (.inl ⟨id, now, allowed, rfl⟩))
  | crash worker => exact .inr (.inr (.inr rfl))

/-- Every step keeps the invariant. -/
theorem Inv.step (valid : tm.Valid) {s t : State ι ω ρ β} (inv : Inv tm s)
    (step : Step tm s t) : Inv tm t := by
  rcases step_cases valid step with ⟨id, f, lawful, rfl⟩ | ⟨id, payload, needs, allowed, rfl⟩ |
    ⟨id, now, allowed, rfl⟩ | rfl
  · exact inv.update id lawful
  · exact inv.submit allowed
  · exact inv.prune allowed
  · exact inv

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach (valid : tm.Valid) {s t : State ι ω ρ β} (run : Star (Step tm) s t)
    (inv : Inv tm s) : Inv tm t :=
  Star.invariant (inv := Inv tm) (fun _ _ i st => Inv.step valid i st) run inv

/-! ## Safety -/

omit [DecidableEq ι] in
/-- A job's result is recorded at most once. -/
theorem result_recorded_once {s : State ι ω ρ β} (inv : Inv tm s) {j : Job ι ω ρ β}
    (hj : j ∈ s.jobs) : j.recorded.length ≤ 1 := by
  have wf := inv.wf j hj
  cases hp : j.phase <;> simp_all [Wf]

omit [DecidableEq ι] in
/-- A succeeded job's result was recorded exactly once, by its last claim. No
earlier owner's completion is the one that counted. -/
theorem result_by_current_claim {s : State ι ω ρ β} (inv : Inv tm s) {j : Job ι ω ρ β}
    (hj : j ∈ s.jobs) {result : ρ} (done : j.phase = .succeeded result) :
    j.recorded = [j.claims] := by
  have wf := inv.wf j hj
  simp_all [Wf]

omit [DecidableEq ι] in
/-- A job's failed attempts and its claims never exceed their caps. -/
theorem attempts_bounded {s : State ι ω ρ β} (inv : Inv tm s) {j : Job ι ω ρ β}
    (hj : j ∈ s.jobs) : j.attempt ≤ tm.maxAttempts ∧ j.claims ≤ tm.maxClaims :=
  ⟨(inv.wf j hj).1, (inv.wf j hj).2.1⟩

omit [DecidableEq ι] in
/-- A job that was ever claimed had every prerequisite succeeded, and those
prerequisites are still in the table. A blocked job never runs early. -/
theorem ran_after_prerequisites {s : State ι ω ρ β} (inv : Inv tm s) {j : Job ι ω ρ β}
    (hj : j ∈ s.jobs) (claimed : 0 < j.claims) : Supplied s.jobs j := by
  refine inv.released_supplied j hj ?_
  have wf := inv.wf j hj
  cases hp : j.phase <;> simp_all [Wf, released]

/-- A row's claim number never decreases in a step. A claim number that has
been superseded is therefore never current again while the row exists. -/
theorem claims_grow (valid : tm.Valid) {s t : State ι ω ρ β} (inv : Inv tm s)
    (step : Step tm s t) {j j' : Job ι ω ρ β} (hj : j ∈ s.jobs) (hj' : j' ∈ t.jobs)
    (same : j'.id = j.id) : j.claims ≤ j'.claims := by
  rcases step_cases valid step with ⟨id, f, lawful, rfl⟩ | ⟨id, payload, needs, allowed, rfl⟩ |
    ⟨id, now, _, rfl⟩ | rfl
  · have law := touch_lawful lawful id
    obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hj'
    have : k = j := unique_row inv.ids_unique hk hj ((law.id k).symm.trans same)
    subst this
    exact law.claims k
  · simp only [apply, List.mem_append, List.mem_singleton] at hj'
    rcases hj' with hj' | rfl
    · exact (unique_row inv.ids_unique hj' hj same) ▸ Nat.le_refl _
    · exact absurd same.symm (allowed.1 j hj)
  · simp only [apply, List.mem_filter] at hj'
    exact (unique_row inv.ids_unique hj'.1 hj same) ▸ Nat.le_refl _
  · exact (unique_row inv.ids_unique hj' hj same) ▸ Nat.le_refl _

/-- After a reclaim, the previous owner is fenced out: no row with the job's
identity is owned under the old claim number, so the previous owner's
heartbeat, completion, and failure are all refused. The clocks are
arbitrary: this holds even if the reclaimer's clock was wrong and the
previous owner is alive and working. -/
theorem reclaim_fences_old_owner (valid : tm.Valid) {s : State ι ω ρ β} (inv : Inv tm s)
    {j : Job ι ω ρ β} (hj : j ∈ s.jobs) {worker : ω} {now : Nat}
    (allowed : Allowed tm s (.claim j.id worker now)) (result : ρ) (later : Nat) :
    ¬ Allowed tm (apply tm s (.claim j.id worker now)) (.heartbeat j.id j.claims later) ∧
      ¬ Allowed tm (apply tm s (.claim j.id worker now)) (.complete j.id j.claims result later) ∧
      ¬ Allowed tm (apply tm s (.claim j.id worker now)) (.fail j.id j.claims later) := by
  have fenced : ¬ Has (apply tm s (.claim j.id worker now)) j.id (owned j.claims) := by
    rintro ⟨j', hj', same, mine⟩
    obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hj'
    obtain ⟨first, hfirst, firstId, can⟩ := allowed
    have isJ : first = j := unique_row inv.ids_unique hfirst hj firstId
    subst isJ
    have law := touch_lawful (claimRow_lawful valid s.jobs worker now) first.id
    have isK : k = first := unique_row inv.ids_unique hk hj ((law.id k).symm.trans same)
    subst isK
    simp [touch, claimRow, can, owned] at mine
  exact ⟨fenced, fenced, fenced⟩

/-- No owner step is accepted on a job that is not claimed. In particular a
completion that arrives after the job was abandoned, or after it already
succeeded, is refused. -/
theorem settled_refuses_owner {s : State ι ω ρ β} (inv : Inv tm s) {j : Job ι ω ρ β}
    (hj : j ∈ s.jobs) (idle : ∀ worker expires, j.phase ≠ .claimed worker expires)
    (claim : Nat) (result : ρ) (now : Nat) :
    ¬ Allowed tm s (.heartbeat j.id claim now) ∧
      ¬ Allowed tm s (.complete j.id claim result now) ∧
      ¬ Allowed tm s (.fail j.id claim now) := by
  have unowned : ¬ Has s j.id (owned claim) := by
    rintro ⟨k, hk, same, mine⟩
    have isJ : k = j := unique_row inv.ids_unique hk hj same
    subst isJ
    cases hp : k.phase with
    | claimed worker expires => exact idle worker expires hp
    | _ => simp [owned, hp] at mine
  exact ⟨unowned, unowned, unowned⟩

/-- A terminal row is never changed by a step: it stays exactly as it is, or
the step is the prune that deletes it. A recorded result is final. -/
theorem terminal_final (valid : tm.Valid) {s t : State ι ω ρ β} (step : Step tm s t)
    {j : Job ι ω ρ β} (hj : j ∈ s.jobs) (done : j.phase.terminal = true) :
    j ∈ t.jobs ∨ ∃ now, t = apply tm s (.prune j.id now) := by
  rcases step_cases valid step with ⟨id, f, lawful, rfl⟩ | ⟨id, payload, needs, _, rfl⟩ |
    ⟨id, now, _, rfl⟩ | rfl
  · exact .inl ((touch_lawful lawful id).settled j done ▸ List.mem_map_of_mem hj)
  · exact .inl (List.mem_append_left _ hj)
  · by_cases same : j.id = id
    · subst same
      exact .inr ⟨now, rfl⟩
    · refine .inl ?_
      simp only [apply, List.mem_filter]
      exact ⟨hj, by simp [same]⟩
  · exact .inl hj

/-! ## Dependencies -/

/-- A job blocked behind a dead prerequisite: `id` is blocked, lists `n`, and
`n` is dead. -/
def Stalled (s : State ι ω ρ β) (id n : ι) : Prop :=
  ∃ j ∈ s.jobs, j.id = id ∧ j.phase = .blocked ∧ n ∈ j.needs ∧
    ∃ k ∈ s.jobs, k.id = n ∧ k.phase.isDead = true

omit [DecidableEq ι] in
/-- A job with a dead prerequisite does not have its prerequisites satisfied:
dead, for any reason, never counts as succeeded. -/
theorem dead_not_supplied {s : State ι ω ρ β} (inv : Inv tm s) {j k : Job ι ω ρ β}
    (hk : k ∈ s.jobs) (listed : k.id ∈ j.needs) (dead : k.phase.isDead = true) :
    ¬ Supplied s.jobs j := by
  intro sup
  obtain ⟨k', hk', same, done⟩ := sup k.id listed
  have isK : k' = k := unique_row inv.ids_unique hk' hk same
  subst isK
  cases hp : k'.phase <;> simp_all [Phase.isDead, Phase.isSucceeded]

/-- A blocked job with a dead prerequisite cannot be released, whether the
prerequisite was abandoned, exhausted, or itself cascaded. -/
theorem stalled_not_released {s : State ι ω ρ β} (inv : Inv tm s) {id n : ι}
    (stalled : Stalled s id n) : ¬ Allowed tm s (.release id) := by
  rintro ⟨j', hj', same, can⟩
  obtain ⟨j, hj, jid, _, listed, k, hk, kid, dead⟩ := stalled
  have isJ : j' = j := unique_row inv.ids_unique hj' hj (same.trans jid.symm)
  subst isJ
  simp only [releasable, Bool.and_eq_true] at can
  exact dead_not_supplied inv hk (kid ▸ listed) dead (supplied_iff.mp can.2)

/-- A job blocked behind a dead prerequisite stays blocked behind it after
any step, unless the step made the job itself dead. It never becomes pending,
claimed, or succeeded, and its dead prerequisite is never pruned from under
it. -/
theorem stalled_step (valid : tm.Valid) {s t : State ι ω ρ β} (inv : Inv tm s) {id n : ι}
    (stalled : Stalled s id n) (step : Step tm s t) :
    Stalled t id n ∨ ∃ j ∈ t.jobs, j.id = id ∧ j.phase.isDead = true := by
  obtain ⟨j, hj, jid, isBlocked, listed, k, hk, kid, dead⟩ := stalled
  rcases step_cases valid step with ⟨id', f, lawful, rfl⟩ | ⟨id', payload, needs, _, rfl⟩ |
    ⟨id', now, allowed, rfl⟩ | rfl
  · have law := touch_lawful lawful id'
    have kKept : k ∈ (s.update id' f).jobs :=
      law.settled k (terminal_of_dead dead) ▸ List.mem_map_of_mem hk
    have jMoved : touch id' f j ∈ (s.update id' f).jobs := List.mem_map_of_mem hj
    rcases law.blocked j isBlocked with same | died | sup
    · exact .inl ⟨j, same ▸ jMoved, jid, isBlocked, listed, k, kKept, kid, dead⟩
    · exact .inr ⟨_, jMoved, (law.id j).trans jid, died⟩
    · exact absurd sup (dead_not_supplied inv hk (kid ▸ listed) dead)
  · exact .inl ⟨j, List.mem_append_left _ hj, jid, isBlocked, listed, k,
      List.mem_append_left _ hk, kid, dead⟩
  · have unlisted := referenced_false allowed.2
    have other : k.id ≠ id' := fun same => unlisted j hj (same ▸ kid ▸ listed)
    refine .inl ⟨j, ?_, jid, isBlocked, listed, k, ?_, kid, dead⟩
    · simp only [apply, List.mem_filter]
      exact ⟨hj, by simp [prunable, isBlocked, Phase.terminal]⟩
    · simp only [apply, List.mem_filter]
      exact ⟨hk, by simp [other]⟩
  · exact .inl ⟨j, hj, jid, isBlocked, listed, k, hk, kid, dead⟩

/-! ## Pruning -/

/-- Pruning never removes a job that is not terminal. -/
theorem prune_keeps_live {s : State ι ω ρ β} {j : Job ι ω ρ β} (hj : j ∈ s.jobs)
    (live : j.phase.terminal = false) (id : ι) (now : Nat) :
    j ∈ (apply tm s (.prune id now)).jobs := by
  simp only [apply, List.mem_filter]
  exact ⟨hj, by simp [prunable, live]⟩

/-- A job that a prune removed was the one named, was terminal, and had
finished at least `retention` seconds before the pruner's reading. -/
theorem prune_respects_retention {s : State ι ω ρ β} {j : Job ι ω ρ β} (hj : j ∈ s.jobs)
    {id : ι} {now : Nat} (gone : j ∉ (apply tm s (.prune id now)).jobs) :
    j.id = id ∧ j.phase.terminal = true ∧
      ∃ done, j.finished = some done ∧ done + tm.retention ≤ now := by
  have matched : (decide (j.id = id) && prunable tm now j) = true := by
    cases test : (decide (j.id = id) && prunable tm now j)
    · exact absurd (by simp only [apply, List.mem_filter]; exact ⟨hj, by simp [test]⟩) gone
    · rfl
  simp only [Bool.and_eq_true, decide_eq_true_eq, prunable] at matched
  obtain ⟨named, terminal, aged⟩ := matched
  cases hf : j.finished with
  | none => simp [hf] at aged
  | some done =>
    simp only [hf, decide_eq_true_eq] at aged
    exact ⟨named, terminal, done, rfl, aged⟩

/-! ## Request identity -/

omit [DecidableEq ι] in
/-- A claim, including a reclaim after the owner vanished, presents the same
request identity as before: the receiver sees a repeat, not a new request. -/
theorem claim_keeps_request (tm : Timing) (worker : ω) (now : Nat) (j : Job ι ω ρ β) :
    (claimRow tm worker now j).request = j.request := by
  unfold claimRow
  split <;> rfl

omit [DecidableEq ι] in
/-- A heartbeat does not change the request identity. -/
theorem heartbeat_keeps_request (tm : Timing) (claim now : Nat) (j : Job ι ω ρ β) :
    (beatRow tm claim now j).request = j.request := by
  unfold beatRow
  split
  · split <;> rfl
  · rfl

omit [DecidableEq ι] in
/-- A recorded failure moves the job to the next attempt number, so the next
attempt presents a request identity no earlier attempt used. -/
theorem fail_new_request (tm : Timing) {claim : Nat} (now : Nat) {j : Job ι ω ρ β}
    (mine : owned claim j = true) :
    (failRow tm claim now j).request = (j.id, j.attempt + 1) ∧
      (failRow tm claim now j).request ≠ j.request := by
  unfold failRow
  simp only [mine, ↓reduceIte]
  split <;> simp [Job.request]

end Hub.Job
