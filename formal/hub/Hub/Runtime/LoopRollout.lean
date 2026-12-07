import Hub.Runtime.Loops

/-!
# Background loops across restarts and rollouts

`Hub.Runtime.Loops` proves that any number of workers running one loop
produce what one worker would. Two things happen to those workers during
the life of a deployment that the proof there does not name: a process is
stopped in the middle of an iteration, and for the length of a rolling
deploy the workers are of two binary versions whose loop bodies differ.
This module covers both.

## The model

The loop is the one of `Hub.Runtime.Loops`: items are rows of `Hub.Job`,
and an item's effect on the database is committed in the transaction that
completes its row under its claim number. The difference is the body. Each
worker runs a binary of some version (`binary`), and the effect of an item
is `body version payload`: what that version's code does with the item. The
effect that commits with a completion is the one of **the version of the
row's current owner** (`ruleOf`): the claim records its owner, and the
completing transaction is the owner's.

`applied` records, for every committed effect, the item, the version whose
rules produced it, and the payload.

## Shutdown in the middle of an iteration

A loop iteration is a sequence of claims and completions. A shutdown gives
loops ten seconds and then drops them at an arbitrary point, which is a
crash: the process loses what it held in memory and nothing durable changes
(`shutdown_changes_nothing`). What it leaves behind is exactly its claims:

* an item it completed is terminal, with its effect committed once;
* an item it had claimed and not completed has committed **no effect**
  (`unfinished_item_has_no_effect`): the effect commits with the
  completion or not at all;
* every such claim carries an expiry, and once it has expired by any other
  worker's clock that worker reclaims the row and completes it
  (`interrupted_item_recoverable`), or, when the row has no claims left, a
  reaper records it dead with no effect (`exhausted_item_ends_unapplied`).
  No step of the recovery is taken by the stopped process;
* if the stopped process comes back and tries to finish what it started,
  its completion is refused (`returning_owner_refused`).

## Two versions at once

During a rolling deploy, workers of the old and the new version are offered
the same items. The specification does not ask the two versions to agree on
what an item's effect is. It asks that an item is never processed half
under one version and half under the other, and never under both:

* **The claim decides.** The effect that commits for an item is the body of
  the version of the worker that owns the row when it completes
  (`claim_decides_version`).
* **One version per item.** No item has two committed effects, of the same
  or of different versions (`one_version_per_item`).
* **Mixed equals sequential.** The domain is the result of applying the
  completed items one at a time, each wholly under the one version recorded
  for it (`mixed_versions_serial`).
* **A takeover across versions is clean.** When a worker of the other
  version reclaims an item, the previous owner's completion, and with it
  the previous version's effect, is refused (`superseded_version_refused`).

An effect outside the database is fenced the same way one level down: the
per-key guard deduplicates by the job's request identity, which a reclaim
keeps (`Hub.Job.claim_keeps_request`), so a new-version owner that repeats
an old-version owner's request is answered from the receipt.

A loop whose body takes effect before the fenced completion has neither
property: `eager_body_applies_both_versions` is the run in which an item
receives the effect of both versions.

## What an implementer must do

Put the whole of a loop body's database effect in the completing
transaction. Do not write "progress" outside it. If two versions' bodies
cannot both be right for the same item (a schema or format change), gate
the new behaviour on the lifecycle model's schema admission, not on which
binary happens to hold the claim.

## What backs each guard

The guards are those of `Hub.Job`: every owner step compares the claim
number on the row it writes.

## Theorems

* `proj_apply`, `project_step`, `project_run`: the loop with versions
  projects onto the loop of `Hub.Runtime.Loops`, step for step.
* `table_apply`: a step changes the table as the job protocol says.
* `serial_step`, `inv_reach`: the table invariant and the serial reading
  hold in every reachable state.
* `mixed_versions_serial`: the domain is the completed items applied one at
  a time, each under one version.
* `one_version_per_item`: an item has at most one committed effect.
* `eq_of_nodup_fst`: entries with distinct first components are equal when
  those agree.
* `find_of_mem`: a row is found by its identity.
* `claim_decides_version`: the committed effect is the body of the current
  owner's version.
* `superseded_version_refused`: after a reclaim, the previous owner's
  completion is refused.
* `shutdown_changes_nothing`: a crash changes nothing durable.
* `unfinished_item_has_no_effect`: a row that is not terminal has committed
  no effect.
* `interrupted_item_recoverable`: a claimed item with claims left can be
  reclaimed and completed by any other worker, under that worker's version.
* `exhausted_item_ends_unapplied`: a claimed item with no claims left can be
  recorded dead, and no effect is committed for it.
* `returning_owner_refused`: after the reclaim, the stopped owner's
  completion is refused.
* `check_iff`, `run_reaches`: the executable check accepts exactly the
  allowed steps; a replay under the specified rules takes only steps of the
  protocol.
* `eager_body_applies_both_versions`: with the effect applied at claim
  time, one item receives both versions' effects; the specified loop
  commits one and refuses the other.
-/

namespace Hub.Runtime.LoopRollout

open Hub.Job (Timing Job)

variable {ι ω ρ β σ ν : Type}

/-! ## State and steps -/

/-- The version whose rules govern a row: the version of the binary its
current owner runs. A row nobody owns has no completion, so the fallback is
never the version of a committed effect. -/
def ruleOf (binary : ω → ν) (fallback : ν) (j : Job ι ω ρ β) : ν :=
  match j.phase with
  | .claimed owner _ => binary owner
  | _ => fallback

/-- The job table, what the items' effects change, and the bookkeeping. -/
structure State (ι ω ρ β σ ν : Type) where
  /-- The job rows. Durable. -/
  table : Hub.Job.State ι ω ρ β
  /-- Everything the items' effects change. Durable. -/
  domain : σ
  /-- The effects committed, newest first: the item, the version whose
  rules produced the effect, and the payload. Bookkeeping. -/
  applied : List (ι × ν × β)
  /-- Every identity ever submitted. Bookkeeping, as in
  `Hub.Runtime.Loops`. -/
  issued : List ι

/-- An empty table over an initial domain. -/
def State.initial (domain : σ) : State ι ω ρ β σ ν :=
  ⟨Hub.Job.State.initial, domain, [], []⟩

/-- The same loop with the versions and the domain forgotten: a state of
`Hub.Runtime.Loops` whose items have no effect. -/
def proj (s : State ι ω ρ β σ ν) : Loops.State ι ω ρ β Unit :=
  ⟨s.table, (), s.applied.map fun x => (x.1, x.2.2), s.issued⟩

/-- The loop's deployment: which version each worker runs, a version to
name where no worker owns a row, and what each version's code does with an
item. -/
structure Deploy (ω β σ ν : Type) where
  /-- The version of the binary each worker runs. -/
  binary : ω → ν
  /-- The version named for a row nobody owns. Never the version of a
  committed effect. -/
  fallback : ν
  /-- What a version's code does with an item. -/
  body : ν → β → σ → σ

section Steps

variable [DecidableEq ι]

/-- When a step may happen: exactly when `Hub.Runtime.Loops` allows it. -/
def Allowed (tm : Timing) (s : State ι ω ρ β σ ν) (e : Hub.Job.Event ι ω ρ β) : Prop :=
  Loops.AllowedJob tm (proj s) e

/-- Whether a step is allowed is decidable. -/
instance (tm : Timing) (s : State ι ω ρ β σ ν) (e : Hub.Job.Event ι ω ρ β) :
    Decidable (Allowed tm s e) := by
  unfold Allowed; infer_instance

/-- What a step does. A completion commits, with the row, the effect of the
version of the row's owner. -/
def apply (tm : Timing) (dp : Deploy ω β σ ν) (s : State ι ω ρ β σ ν)
    (e : Hub.Job.Event ι ω ρ β) : State ι ω ρ β σ ν :=
  match e with
  | .submit id _ _ => { s with table := Hub.Job.apply tm s.table e, issued := id :: s.issued }
  | .complete id _ _ _ =>
    match s.table.find id with
    | some j =>
      { s with
        table := Hub.Job.apply tm s.table e
        domain := dp.body (ruleOf dp.binary dp.fallback j) j.payload s.domain
        applied := (id, ruleOf dp.binary dp.fallback j, j.payload) :: s.applied }
    | none => { s with table := Hub.Job.apply tm s.table e }
  | _ => { s with table := Hub.Job.apply tm s.table e }

/-- One step of the system. -/
def Step (tm : Timing) (dp : Deploy ω β σ ν) (s t : State ι ω ρ β σ ν) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm dp s e

variable {tm : Timing} {dp : Deploy ω β σ ν} {start : σ}

/-! ## The loop of `Hub.Runtime.Loops` inside -/

/-- A step projects onto the same step of `Hub.Runtime.Loops`. -/
theorem proj_apply (s : State ι ω ρ β σ ν) (e : Hub.Job.Event ι ω ρ β) :
    proj (apply tm dp s e) = Loops.applyJob tm (fun _ u => u) (proj s) e := by
  cases e with
  | complete id claim result now =>
    cases found : s.table.find id <;> simp [apply, Loops.applyJob, proj, found]
  | _ => rfl

/-- A step changes the table exactly as the job protocol says. -/
theorem table_apply (s : State ι ω ρ β σ ν) (e : Hub.Job.Event ι ω ρ β) :
    (apply tm dp s e).table = Hub.Job.apply tm s.table e := by
  cases e with
  | complete id claim result now =>
    simp only [apply]
    split <;> rfl
  | _ => rfl

/-- Every step is a step of `Hub.Runtime.Loops`. -/
theorem project_step {s t : State ι ω ρ β σ ν} (step : Step tm dp s t) :
    Loops.Step tm (fun _ u => u) (proj s) (proj t) := by
  obtain ⟨e, allowed, rfl⟩ := step
  exact ⟨.job e, allowed, proj_apply s e⟩

/-- Every run is a run of `Hub.Runtime.Loops`, so every theorem of that
module about the table and about which items were applied holds here. -/
theorem project_run {s t : State ι ω ρ β σ ν} (run : Star (Step tm dp) s t) :
    Star (Loops.Step tm (fun _ u => u)) (proj s) (proj t) := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact .tail ih (project_step step)

/-- The invariant of `Hub.Runtime.Loops` holds of the projection of every
reachable state. -/
theorem inv_reach (valid : tm.Valid) {s : State ι ω ρ β σ ν}
    (run : Star (Step tm dp) (State.initial start) s) :
    Loops.Inv tm (fun _ u => u) () (proj s) :=
  Loops.Inv.reach valid (project_run run)

/-- The serial reading of the domain is kept by every step. -/
theorem serial_step {s t : State ι ω ρ β σ ν}
    (serial : s.domain = s.applied.foldr (fun x d => dp.body x.2.1 x.2.2 d) start)
    (step : Step tm dp s t) :
    t.domain = t.applied.foldr (fun x d => dp.body x.2.1 x.2.2 d) start := by
  obtain ⟨e, _, rfl⟩ := step
  cases e with
  | complete id claim result now =>
    simp only [apply]
    split
    · simp only [List.foldr_cons]
      rw [serial]
    · exact serial
  | _ => exact serial

/-! ## Two versions at once -/

/-- **Mixed equals sequential.** With workers of any versions claiming,
crashing, being taken over, and completing in any interleaving, the domain
is exactly what applying the completed items one at a time produces, each
item wholly under the one version recorded for it; and no item appears
twice. -/
theorem mixed_versions_serial (valid : tm.Valid) {s : State ι ω ρ β σ ν}
    (run : Star (Step tm dp) (State.initial start) s) :
    s.domain = s.applied.foldr (fun x d => dp.body x.2.1 x.2.2 d) start ∧
      (s.applied.map Prod.fst).Nodup := by
  constructor
  · exact Star.invariant
      (inv := fun v : State ι ω ρ β σ ν =>
        v.domain = v.applied.foldr (fun x d => dp.body x.2.1 x.2.2 d) start)
      (fun _ _ held step => serial_step held step) run rfl
  · have once := (inv_reach valid run).once
    simp only [proj, List.map_map] at once
    exact once

omit [DecidableEq ι] in
/-- Entries of a list whose first components are distinct are equal when
their first components are. -/
theorem eq_of_nodup_fst {α γ : Type} :
    ∀ {l : List (α × γ)}, (l.map Prod.fst).Nodup → ∀ {x y : α × γ}, x ∈ l → y ∈ l →
      x.1 = y.1 → x = y
  | [], _, _, _, hx, _, _ => nomatch hx
  | head :: rest, distinct, x, y, hx, hy, same => by
    have parts := List.nodup_cons.mp distinct
    rcases List.mem_cons.mp hx with rfl | oldx <;> rcases List.mem_cons.mp hy with rfl | oldy
    · rfl
    · exact absurd (same ▸ List.mem_map_of_mem oldy) parts.1
    · exact absurd (same ▸ List.mem_map_of_mem oldx) parts.1
    · exact eq_of_nodup_fst parts.2 oldx oldy same

/-- **One version per item.** An item has at most one committed effect: it
is never processed under two versions, nor twice under one. -/
theorem one_version_per_item (valid : tm.Valid) {s : State ι ω ρ β σ ν}
    (run : Star (Step tm dp) (State.initial start) s) {x y : ι × ν × β} (hx : x ∈ s.applied)
    (hy : y ∈ s.applied) (same : x.1 = y.1) : x = y :=
  eq_of_nodup_fst (mixed_versions_serial valid run).2 hx hy same

/-- A row is found by its identity when identities are unique. -/
theorem find_of_mem {table : Hub.Job.State ι ω ρ β}
    (distinct : table.jobs.Pairwise fun a b => a.id ≠ b.id) {j : Job ι ω ρ β}
    (row : j ∈ table.jobs) : table.find j.id = some j := by
  cases found : table.find j.id with
  | none =>
    have none_ := List.find?_eq_none.mp found j row
    simp at none_
  | some k =>
    have listed := List.mem_of_find?_eq_some found
    have named := List.find?_some found
    simp only [decide_eq_true_eq] at named
    rw [Hub.Job.unique_row distinct listed row named]

/-- **The claim decides the version.** When the completion of a claimed row
commits, the effect committed with it is the body of the version its
current owner runs, applied to the row's payload, and it is recorded under
that version. -/
theorem claim_decides_version (valid : tm.Valid) {s : State ι ω ρ β σ ν}
    (run : Star (Step tm dp) (State.initial start) s) {j : Job ι ω ρ β}
    (row : j ∈ s.table.jobs) {owner : ω} {expires : Nat}
    (claimed : j.phase = .claimed owner expires) (claim : Nat) (result : ρ) (now : Nat) :
    (apply tm dp s (.complete j.id claim result now)).domain =
        dp.body (dp.binary owner) j.payload s.domain ∧
      (apply tm dp s (.complete j.id claim result now)).applied =
        (j.id, dp.binary owner, j.payload) :: s.applied := by
  have found : s.table.find j.id = some j :=
    find_of_mem (table := s.table) (inv_reach valid run).table.ids_unique row
  simp only [apply]
  rw [found]
  simp [ruleOf, claimed]

/-- **A takeover across versions is clean.** After another worker, of any
version, reclaims a row, the previous owner's completion is refused, so the
previous owner's version commits no effect for the item. -/
theorem superseded_version_refused (valid : tm.Valid) {s : State ι ω ρ β σ ν}
    (run : Star (Step tm dp) (State.initial start) s) {j : Job ι ω ρ β}
    (row : j ∈ s.table.jobs) {worker : ω} {now : Nat}
    (allowed : Allowed tm s (.claim j.id worker now)) (result : ρ) (later : Nat) :
    ¬ Allowed tm (apply tm dp s (.claim j.id worker now))
        (.complete j.id j.claims result later) := by
  have inv : Loops.Inv tm (fun _ (u : Unit) => u) () (proj s) := inv_reach valid run
  have inside : j ∈ (proj s).table.jobs := row
  have permitted : Loops.Allowed tm (proj s) (.job (.claim j.id worker now)) := allowed
  have fenced := (Loops.takeover_fences_completion (ι := ι) (ω := ω) (ρ := ρ) (β := β)
    (σ := Unit) (tm := tm) (body := fun _ u => u) (start := ()) valid inv inside permitted
    result later []).1
  intro again
  have same := proj_apply (tm := tm) (dp := dp) s (.claim j.id worker now)
  have projected : Loops.AllowedJob tm (proj (apply tm dp s (.claim j.id worker now)))
      (.complete j.id j.claims result later) := again
  rw [same] at projected
  exact fenced projected

/-! ## Shutdown in the middle of an iteration -/

/-- A shutdown is a crash, and a crash changes nothing durable. -/
theorem shutdown_changes_nothing (s : State ι ω ρ β σ ν) (worker : ω) :
    apply tm dp s (.crash worker) = s :=
  rfl

/-- **An interrupted item has committed nothing.** A row that is not
terminal, whether pending, waiting to retry, or claimed by a process that
was stopped, has no committed effect: the effect commits with the
completion or not at all. -/
theorem unfinished_item_has_no_effect (valid : tm.Valid) {s : State ι ω ρ β σ ν}
    (run : Star (Step tm dp) (State.initial start) s) {j : Job ι ω ρ β}
    (row : j ∈ s.table.jobs) (unfinished : j.phase.terminal = false) :
    j.id ∉ s.applied.map Prod.fst := by
  intro listed
  obtain ⟨x, hx, same⟩ := List.mem_map.mp listed
  have inv := inv_reach valid run
  have done := inv.final (x.1, x.2.2) (List.mem_map.mpr ⟨x, hx, rfl⟩) j row same.symm
  rw [unfinished] at done
  cases done

/-- **An interrupted claim is reclaimed.** A row left claimed by a stopped
process, with claims left, can be reclaimed by any worker once the claim has
expired by that worker's clock, and completed; the item's effect is then
committed, under the reclaiming worker's version. Neither step is taken by
the stopped process. -/
theorem interrupted_item_recoverable (valid : tm.Valid) {s : State ι ω ρ β σ ν}
    (run : Star (Step tm dp) (State.initial start) s) {j : Job ι ω ρ β}
    (row : j ∈ s.table.jobs) {owner : ω} {expires : Nat}
    (claimed : j.phase = .claimed owner expires) (left : j.claims < tm.maxClaims) (worker : ω)
    (result : ρ) :
    CanReach (Step tm dp)
      (fun t => (∃ j' ∈ t.table.jobs, j'.id = j.id ∧ j'.phase = .succeeded result) ∧
        (j.id, dp.binary worker, j.payload) ∈ t.applied) s := by
  have can : Hub.Job.claimable tm expires j = true := by
    simp [Hub.Job.claimable, claimed, left]
  let j₁ := Hub.Job.claimRow tm worker expires j
  have id₁ : j₁.id = j.id := by simp [j₁, Hub.Job.claimRow, can]
  have phase₁ : j₁.phase = .claimed worker (expires + tm.lease) := by
    simp [j₁, Hub.Job.claimRow, can]
  have payload₁ : j₁.payload = j.payload := by simp [j₁, Hub.Job.claimRow, can]
  have own₁ : Hub.Job.owned (j.claims + 1) j₁ = true := by
    simp [j₁, Hub.Job.claimRow, can, Hub.Job.owned]
  let s₁ := apply tm dp s (.claim j.id worker expires)
  have step₁ : Step tm dp s s₁ := ⟨.claim j.id worker expires, ⟨j, row, rfl, can⟩, rfl⟩
  have row₁ : j₁ ∈ s₁.table.jobs := Hub.Job.mem_update_of row _
  have run₁ := run.tail step₁
  let s₂ := apply tm dp s₁ (.complete j₁.id (j.claims + 1) result expires)
  have step₂ : Step tm dp s₁ s₂ :=
    ⟨.complete j₁.id (j.claims + 1) result expires, ⟨j₁, row₁, rfl, own₁⟩, rfl⟩
  have effect := (claim_decides_version valid run₁ row₁ phase₁ (j.claims + 1) result expires).2
  refine .after step₁ (.after step₂ (.now ⟨⟨Hub.Job.completeRow (j.claims + 1) result expires j₁,
    ?_, ?_, ?_⟩, ?_⟩))
  · have moved : s₂.table = Hub.Job.apply tm s₁.table
        (.complete j₁.id (j.claims + 1) result expires) := table_apply s₁ _
    rw [moved]
    exact Hub.Job.mem_update_of row₁ _
  · simp [Hub.Job.completeRow, own₁, id₁]
  · simp [Hub.Job.completeRow, own₁]
  · have listed : (j₁.id, dp.binary worker, j₁.payload) ∈ s₂.applied := by
      rw [show s₂.applied = _ from effect]
      exact List.mem_cons_self
    rw [id₁, payload₁] at listed
    exact listed

/-- A row left claimed with no claims left can be recorded dead by a
reaper, and no effect is committed for it: an item that stops every process
that touches it does not run forever and does not run halfway. -/
theorem exhausted_item_ends_unapplied (valid : tm.Valid) {s : State ι ω ρ β σ ν}
    (run : Star (Step tm dp) (State.initial start) s) {j : Job ι ω ρ β}
    (row : j ∈ s.table.jobs) {owner : ω} {expires : Nat}
    (claimed : j.phase = .claimed owner expires) (spent : tm.maxClaims ≤ j.claims) :
    CanReach (Step tm dp)
      (fun t => (∃ j' ∈ t.table.jobs, j'.id = j.id ∧ j'.phase = .dead .exhausted) ∧
        t.applied = s.applied ∧ j.id ∉ t.applied.map Prod.fst) s := by
  have out : Hub.Job.lapsedOut tm expires j = true := by
    simp only [Hub.Job.lapsedOut, claimed, Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨Nat.le_refl _, spent⟩
  have live : j.phase.terminal = false := by simp [claimed, Hub.Job.Phase.terminal]
  refine .after ⟨.lapse j.id expires, ⟨j, row, rfl, out⟩, rfl⟩
    (.now ⟨⟨Hub.Job.lapseRow tm expires j, Hub.Job.mem_update_of row _, ?_, ?_⟩, rfl,
      unfinished_item_has_no_effect valid run row live⟩)
  · simp [Hub.Job.lapseRow, out]
  · simp [Hub.Job.lapseRow, out]

/-- A stopped process that comes back after its row was reclaimed cannot
finish what it started: its completion is refused. -/
theorem returning_owner_refused (valid : tm.Valid) {s : State ι ω ρ β σ ν}
    (run : Star (Step tm dp) (State.initial start) s) {j : Job ι ω ρ β}
    (row : j ∈ s.table.jobs) {worker : ω} {now : Nat}
    (allowed : Allowed tm s (.claim j.id worker now)) (result : ρ) (later : Nat) :
    ¬ Allowed tm (apply tm dp s (.claim j.id worker now))
        (.complete j.id j.claims result later) :=
  superseded_version_refused valid run row allowed result later

/-! ## Deciding steps, and the loop with the rule dropped -/

/-- Decides a step, naming a reason when it refuses: the decision of
`Hub.Runtime.Loops` on the same table. -/
def check (tm : Timing) (s : State ι ω ρ β σ ν) (e : Hub.Job.Event ι ω ρ β) :
    Except Loops.Refusal Unit :=
  Loops.check tm (proj s) (.job e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {s : State ι ω ρ β σ ν} {e : Hub.Job.Event ι ω ρ β} :
    check tm s e = .ok () ↔ Allowed tm s e :=
  Loops.check_iff

/-- The rules of the loop that can be dropped to obtain a weaker design. -/
structure Rules where
  /-- An item's effect is committed in the transaction that completes its
  row under its claim number. -/
  effectInCompletion : Bool
  deriving DecidableEq, Repr

/-- Every rule kept: the specification. -/
def Rules.specified : Rules := ⟨true⟩

/-- The loop whose body takes effect when the item is claimed, not in the
completing transaction: the claim is taken, the claiming worker's version's
effect is applied, and the row is completed later. -/
def eagerApply (tm : Timing) (dp : Deploy ω β σ ν) (s : State ι ω ρ β σ ν)
    (e : Hub.Job.Event ι ω ρ β) : State ι ω ρ β σ ν :=
  match e with
  | .claim id worker _ =>
    match s.table.find id with
    | some j =>
      { s with
        table := Hub.Job.apply tm s.table e
        domain := dp.body (dp.binary worker) j.payload s.domain
        applied := (id, dp.binary worker, j.payload) :: s.applied }
    | none => { s with table := Hub.Job.apply tm s.table e }
  | .complete _ _ _ _ => { s with table := Hub.Job.apply tm s.table e }
  | e => apply tm dp s e

/-- What a step does under a choice of rules. -/
def applyUnder (rules : Rules) (tm : Timing) (dp : Deploy ω β σ ν) (s : State ι ω ρ β σ ν)
    (e : Hub.Job.Event ι ω ρ β) : State ι ω ρ β σ ν :=
  if rules.effectInCompletion then apply tm dp s e else eagerApply tm dp s e

/-- Replays steps under a choice of rules; a refused step changes
nothing. -/
def run (rules : Rules) (tm : Timing) (dp : Deploy ω β σ ν) (s : State ι ω ρ β σ ν)
    (events : List (Hub.Job.Event ι ω ρ β)) : List (Option Loops.Refusal) × State ι ω ρ β σ ν :=
  Hub.Iam.replay (check tm) (applyUnder rules tm dp) s events

/-- A replay under the specified rules takes only steps of the protocol. -/
theorem run_reaches (s : State ι ω ρ β σ ν) (events : List (Hub.Job.Event ι ω ρ β)) :
    Star (Step tm dp) s (run .specified tm dp s events).2 :=
  Hub.Iam.replay_reaches (fun _ _ => check_iff.mp) s events

end Steps

/-! ## A body that takes effect before the completion -/

namespace Eager

/-- Two workers: worker 1 runs version 1 and worker 2 runs version 2. The
effect of an item under a version is to append the version to a log. -/
def deploy : Deploy Nat Unit (List Nat) Nat :=
  { binary := fun worker => worker, fallback := 0, body := fun version _ log => version :: log }

/-- Item 7 is submitted; the version 1 worker claims it at 100 and stalls;
the version 2 worker reclaims it at 1000; the version 1 worker then tries
to complete under its old claim; the version 2 worker completes. -/
def takeover : List (Hub.Job.Event Nat Nat Unit Unit) :=
  [.submit 7 () [], .claim 7 1 100, .claim 7 2 1000, .complete 7 1 () 1001,
   .complete 7 2 () 1002]

/-- **An effect outside the fenced completion runs under both versions.**
With the body applied at claim time, the item is processed by version 1 and
again by version 2: the log holds both. The specified loop, on the same
steps, commits version 2's effect alone and refuses the version 1 worker's
late completion. -/
theorem eager_body_applies_both_versions :
    (run ⟨false⟩ Timing.standard deploy (State.initial []) takeover).2.domain = [2, 1] ∧
      (run .specified Timing.standard deploy (State.initial []) takeover).2.domain = [2] ∧
      (run .specified Timing.standard deploy (State.initial []) takeover).1 =
        [none, none, none, some (.job .superseded), none] := by
  decide

end Eager

end Hub.Runtime.LoopRollout
