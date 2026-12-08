import Hub.Fair
import Hub.Clock
import Hub.Job.Invariant

/-!
# Jobs on a time axis: every job that is worked on finishes

`Hub.Job.Liveness` proves that each phase of a job has an exit some run
takes. This module proves the exit is taken: on every run in which time
passes, a worker keeps claiming, and claimed work keeps being resolved, a job
that has started reaches a terminal phase. It also states when a retry
happens, in seconds.

## The system

`Sys` is the job table together with one clock per worker. A `Step` is a step
of the job protocol whose clock reading is a reading of some worker's clock
at that moment (`Timely`; a claim reads the claiming worker's own clock), or
some seconds passing for every worker at once. As in `Hub.Lease.Timed`, no
step moves one clock alone: the skew bound is assumed of the first state and
kept from then on (`step_within`).

## The fairness assumptions

Three things must keep happening for a job to finish (`Actor`):

* `time`: time passes (`Passes`).
* `claimer`: one worker `w` keeps trying to claim the job by its own clock
  (`Claims`). Other workers may claim it first; that also makes progress.
* `resolver`: a claim is not left alone forever (`Resolves`). Whoever is
  concerned with the claimed job does one of four things: the owner records
  success, the owner records a failure, a worker reclaims the expired claim,
  or the reaper records an expired claim with no claims left as dead. This is
  one fairness assumption about the four steps together, so it holds of a
  deployment in which the owner has crashed (the reclaim and the lapse still
  happen) and of one in which it has not (it completes or fails). What it
  excludes is a worker that renews its claim forever and never records an
  outcome: a heartbeat is not progress. A worker must therefore bound the
  work it does under one claim.

## The measure

A job is claimed at most `maxClaims` times, and every claim uses one up. The
measure of a row is a pair compared first component first
(`Hub.Fair.pairLt`): twice the claims remaining, plus one while the row is
claimed; then, for a row waiting out a backoff, the seconds until the retry
is due on the claimer's clock. A claim lowers the first component. A recorded
failure moves the row from claimed to waiting and lowers it too. Time lowers
the second. A heartbeat changes neither, and every other step on the row is
terminal. So the wait is finite however the steps interleave.

## When the next attempt starts

A worker that fails an attempt at its reading `failed` sets the retry time to
`failed + backoff`. A worker whose claim was granted at its reading `claimed`
holds it until `claimed + lease`. On another worker's clock both times are
uncertain by the skew bound. `retry_claimable_by`, `retry_not_before`,
`reclaim_by`, and `reclaim_not_before` give the window for each, and
`next_attempt_by` joins them: however the attempt ends (a recorded failure
while the claim was live, or silence), the job is claimable by every worker
within the bound once the first worker's clock reads
`claimed + lease + backoff + skew`.

## What an implementer must do

Run the claim query on a timer in every worker. Bound the work done under one
claim, and record an outcome or stop renewing when the bound is reached. Run
the reaper that lapses expired claims with no claims left. Size alerting on
`lease + backoff + skew` after a claim, not on the backoff alone.

## Theorems

* `step_within`, `run_within`: every step keeps the skew bound.
* `find_mem`, `found_guard`, `guard_found`, `find_update`, `find_submit`,
  `find_prune`: how the row with one identity is found and how each kind of
  step changes what is found.
* `claim_lowers`, `fail_lowers`, `complete_settles`, `lapse_settles`,
  `abandon_settles`, `beat_keeps`: what each row transition does to the
  measure.
* `turn_rank`: whose turn it is, read from the job's phase.
* `pursuit`: the obligations of the leads-to rule for one started job.
* `finishes_eventually`: a started job reaches a terminal phase (or is
  pruned after one) on every fair run.
* `finish_can_reach`: the same exit as reachability in the timed system.
* `retry_claimable_by`, `retry_not_before`: a failed attempt's retry is
  claimable by every agreeing clock `backoff + skew` after the failure and by
  none earlier than `backoff - skew`.
* `reclaim_by`, `reclaim_not_before`: the same window for an expired claim,
  around `lease`.
* `next_attempt_by`: the next attempt can start no later than
  `lease + backoff + skew` after the claim.
* `retry_open_to_all`: in the timed system a retry past due by the skew bound
  on one clock may be claimed by every worker.
* `stamp_timely`, `trace_reaches`: the timed replay stamps each step with a
  current reading and takes only steps of the timed system.
* `webhook_next_attempt`: for webhook deliveries the first retry can start no
  later than 55 seconds after the claim, and any retry within 3635 seconds.
-/

namespace Hub.Job.Timed

open Hub.Clock Hub.Fair

variable {ι ω ρ β : Type} [DecidableEq ι] {tm : Timing}

/-! ## The timed system -/

/-- The job table and the clock of every worker. -/
structure Sys (ι ω ρ β : Type) where
  /-- The job table. -/
  table : State ι ω ρ β
  /-- Each worker's current clock reading. -/
  clocks : Clocks ω

/-- A step's reading is a current reading: a claim carries the claiming
worker's own clock, and every other step that carries a reading carries the
clock of whichever worker, scheduler, or reaper process made it. -/
def Timely (c : Clocks ω) : Event ι ω ρ β → Prop
  | .claim _ worker now => now = c worker
  | .heartbeat _ _ now => ∃ a, now = c a
  | .complete _ _ _ now => ∃ a, now = c a
  | .fail _ _ now => ∃ a, now = c a
  | .lapse _ now => ∃ a, now = c a
  | .cascade _ now => ∃ a, now = c a
  | .abandon _ now => ∃ a, now = c a
  | .prune _ now => ∃ a, now = c a
  | .submit _ _ _ => True
  | .release _ => True
  | .crash _ => True

/-- One step of the timed system: a job step made on a current reading, or
some seconds passing for every worker. -/
def Step [DecidableEq ω] (tm : Timing) (s t : Sys ι ω ρ β) : Prop :=
  (∃ e, Allowed tm s.table e ∧ Timely s.clocks e ∧ t = ⟨apply tm s.table e, s.clocks⟩) ∨
    ∃ seconds, t = ⟨s.table, Clock.apply s.clocks (.elapse seconds)⟩

/-- Every step keeps the skew bound. -/
theorem step_within [DecidableEq ω] {k : Skew} {s t : Sys ι ω ρ β} (step : Step tm s t)
    (within : Within k s.clocks) : Within k t.clocks := by
  cases step with
  | inl acted =>
    obtain ⟨_, _, _, rfl⟩ := acted
    exact within
  | inr passed =>
    obtain ⟨seconds, rfl⟩ := passed
    exact elapse_keeps_within within seconds

/-- A skew bound that holds at the start of a run holds throughout it. -/
theorem run_within [DecidableEq ω] {k : Skew} {s t : Sys ι ω ρ β}
    (run : Star (Step tm) s t) (within : Within k s.clocks) : Within k t.clocks :=
  Star.invariant (inv := fun u => Within k u.clocks) (fun _ _ kept step => step_within step kept)
    run within

/-! ## Finding one job's row -/

/-- The row found for an identity is in the table and has that identity. -/
theorem find_mem {s : State ι ω ρ β} {id : ι} {j : Job ι ω ρ β} (found : s.find id = some j) :
    j ∈ s.jobs ∧ j.id = id := by
  unfold State.find at found
  exact ⟨List.mem_of_find?_eq_some found, by simpa using List.find?_some found⟩

/-- In a table with unique identities, a guard that some row with the
identity satisfies is satisfied by the row found. -/
theorem found_guard {s : State ι ω ρ β} (inv : Inv tm s) {id : ι} {j : Job ι ω ρ β}
    (found : s.find id = some j) {guard : Job ι ω ρ β → Bool} (has : Has s id guard) :
    guard j = true := by
  obtain ⟨k, member, same, holds⟩ := has
  have ⟨mine, id_⟩ := find_mem found
  have : k = j := unique_row inv.ids_unique member mine (same.trans id_.symm)
  exact this ▸ holds

/-- The row found satisfies a guard, so some row with the identity does. -/
theorem guard_found {s : State ι ω ρ β} {id : ι} {j : Job ι ω ρ β} (found : s.find id = some j)
    {guard : Job ι ω ρ β → Bool} (holds : guard j = true) : Has s id guard :=
  ⟨j, (find_mem found).1, (find_mem found).2, holds⟩

/-- After a row transition that keeps identities, the row found is the old
row with the transition applied where it applies. -/
theorem find_update {s : State ι ω ρ β} {id other : ι} {f : Job ι ω ρ β → Job ι ω ρ β}
    (keepsId : ∀ x, (f x).id = x.id) {j : Job ι ω ρ β} (found : s.find id = some j) :
    (s.update other f).find id = some (touch other f j) := by
  have touched : ∀ x : Job ι ω ρ β, (touch other f x).id = x.id := by
    intro x; unfold touch; split
    · exact keepsId x
    · rfl
  have onList : ∀ l : List (Job ι ω ρ β), l.find? (fun x => decide (x.id = id)) = some j →
      (l.map (touch other f)).find? (fun x => decide (x.id = id)) = some (touch other f j) := by
    intro l
    induction l with
    | nil => intro h; cases h
    | cons x rest ih =>
      intro h
      by_cases mine : x.id = id
      · rw [List.find?_cons_of_pos (by simp [mine])] at h
        cases h
        rw [List.map_cons, List.find?_cons_of_pos (by simp [touched, mine])]
      · rw [List.find?_cons_of_neg (by simp [mine])] at h
        rw [List.map_cons, List.find?_cons_of_neg (by simp [touched, mine])]
        exact ih h
  exact onList s.jobs found

/-- A submitted job does not change the row found for an existing identity. -/
theorem find_submit {s : State ι ω ρ β} {id : ι} {j : Job ι ω ρ β} (found : s.find id = some j)
    (other : ι) (payload : β) (needs : List ι) :
    (apply tm s (.submit other payload needs)).find id = some j := by
  unfold State.find at *
  simp only [apply, List.find?_append, found, Option.some_or]

/-- Pruning does not change the row found for a job that is not terminal. -/
theorem find_prune {s : State ι ω ρ β} {id : ι} {j : Job ι ω ρ β} (found : s.find id = some j)
    (live : j.phase.terminal = false) (other : ι) (now : Nat) :
    (apply tm s (.prune other now)).find id = some j := by
  have onList : ∀ l : List (Job ι ω ρ β), l.find? (fun x => decide (x.id = id)) = some j →
      (l.filter fun x => !(decide (x.id = other) && prunable tm now x)).find?
        (fun x => decide (x.id = id)) = some j := by
    intro l
    induction l with
    | nil => intro h; cases h
    | cons x rest ih =>
      intro h
      by_cases mine : x.id = id
      · rw [List.find?_cons_of_pos (by simp [mine])] at h
        cases h
        rw [List.filter_cons_of_pos (by simp [prunable, live]),
          List.find?_cons_of_pos (by simp [mine])]
      · rw [List.find?_cons_of_neg (by simp [mine])] at h
        simp only [List.filter_cons]
        split
        · rw [List.find?_cons_of_neg (by simp [mine])]
          exact ih h
        · exact ih h
  exact onList s.jobs found

/-! ## The measure -/

/-- How far a row is from finishing, read on a clock: twice the claims it has
left, plus one while it is claimed; and the seconds until a waiting retry is
due. -/
def rowRank (tm : Timing) (clock : Nat) (j : Job ι ω ρ β) : Nat × Nat :=
  match j.phase with
  | .claimed _ _ => (2 * (tm.maxClaims - j.claims) + 1, 0)
  | .retry after => (2 * (tm.maxClaims - j.claims), after - clock)
  | _ => (2 * (tm.maxClaims - j.claims), 0)

/-- The row transition finished the job, or left it started with a strictly
lower measure. -/
def Lowers (tm : Timing) (clock : Nat) (j j' : Job ι ω ρ β) : Prop :=
  j'.phase.terminal = true ∨
    (j'.phase.isBlocked = false ∧ pairLt (rowRank tm clock j') (rowRank tm clock j))

omit [DecidableEq ι] in
/-- A claim lowers the measure: it uses up one of the row's claims. -/
theorem claim_lowers {j : Job ι ω ρ β} {now : Nat} (can : claimable tm now j = true)
    (worker : ω) (clock : Nat) : Lowers tm clock j (claimRow tm worker now j) := by
  have room : j.claims < tm.maxClaims := by
    simp only [claimable, Bool.and_eq_true, decide_eq_true_eq] at can
    exact can.1
  refine .inr ⟨by simp [claimRow, can, Phase.isBlocked], ?_⟩
  have after : rowRank tm clock (claimRow tm worker now j) =
      (2 * (tm.maxClaims - (j.claims + 1)) + 1, 0) := by
    simp [claimRow, can, rowRank]
  rw [after]
  refine .inl ?_
  unfold rowRank
  split <;> simp only <;> omega

omit [DecidableEq ι] in
/-- A recorded failure finishes the job or lowers the measure: the row stops
being claimed. -/
theorem fail_lowers {j : Job ι ω ρ β} {claim : Nat} (own : owned claim j = true) (now clock : Nat) :
    Lowers tm clock j (failRow tm claim now j) := by
  unfold Lowers failRow
  simp only [own, ite_true]
  cases phase : j.phase with
  | claimed owner expires =>
    split
    · refine .inr ⟨rfl, .inl ?_⟩
      simp only [rowRank, phase]
      omega
    · exact .inl rfl
  | blocked => simp [owned, phase] at own
  | pending => simp [owned, phase] at own
  | retry after => simp [owned, phase] at own
  | succeeded result => simp [owned, phase] at own
  | dead reason => simp [owned, phase] at own

omit [DecidableEq ι] in
/-- A recorded result finishes the job. -/
theorem complete_settles {j : Job ι ω ρ β} {claim : Nat} (own : owned claim j = true)
    (result : ρ) (now : Nat) : (completeRow claim result now j).phase.terminal = true := by
  simp [completeRow, own, Phase.terminal]

omit [DecidableEq ι] in
/-- A lapse finishes the job. -/
theorem lapse_settles {j : Job ι ω ρ β} {now : Nat} (out : lapsedOut tm now j = true) :
    (lapseRow tm now j).phase.terminal = true := by
  simp [lapseRow, out, Phase.terminal]

omit [DecidableEq ι] in
/-- Abandoning finishes a job that was not finished. -/
theorem abandon_settles {j : Job ι ω ρ β} (now : Nat) :
    (abandonRow now j).phase.terminal = true := by
  unfold abandonRow
  split
  · assumption
  · rfl

omit [DecidableEq ι] in
/-- A heartbeat keeps the measure: it moves the expiry, which the measure
does not read, and nothing else. -/
theorem beat_keeps (claim now clock : Nat) (j : Job ι ω ρ β) :
    rowRank tm clock (beatRow tm claim now j) = rowRank tm clock j ∧
      (beatRow tm claim now j).phase.isBlocked = j.phase.isBlocked := by
  unfold beatRow
  split
  · next owner expires phase =>
    split
    · exact ⟨by simp [rowRank, phase], by simp [phase, Phase.isBlocked]⟩
    · exact ⟨rfl, rfl⟩
  · exact ⟨rfl, rfl⟩

/-! ## Fair actors -/

/-- The actors whose continued operation a job's completion needs. -/
inductive Actor where
  /-- The passage of time. -/
  | time
  /-- The claim loop of the worker that keeps trying. -/
  | claimer
  /-- Whoever resolves a claim: its owner, a reclaiming worker, or the
  reaper. -/
  | resolver
  deriving DecidableEq, Repr

/-- Time passes: a positive number of seconds elapses for every worker. -/
def Passes [DecidableEq ω] (s t : Sys ι ω ρ β) : Prop :=
  ∃ seconds, 0 < seconds ∧ t = ⟨s.table, Clock.apply s.clocks (.elapse seconds)⟩

/-- The worker claims the job by its own clock. -/
def Claims (tm : Timing) (id : ι) (worker : ω) (s t : Sys ι ω ρ β) : Prop :=
  Allowed tm s.table (.claim id worker (s.clocks worker)) ∧
    t = ⟨apply tm s.table (.claim id worker (s.clocks worker)), s.clocks⟩

/-- A step that resolves a claim on the job: a recorded result, a recorded
failure, a lapse, or a claim (which, on a claimed job, is a reclaim). -/
def resolves (id : ι) : Event ι ω ρ β → Prop
  | .complete job _ _ _ => job = id
  | .fail job _ _ => job = id
  | .lapse job _ => job = id
  | .claim job _ _ => job = id
  | _ => False

/-- A claim on the job is resolved. -/
def Resolves (tm : Timing) (id : ι) (s t : Sys ι ω ρ β) : Prop :=
  ∃ e, resolves id e ∧ Allowed tm s.table e ∧ Timely s.clocks e ∧
    t = ⟨apply tm s.table e, s.clocks⟩

/-- The relation of each fair actor, for the job `id` and the worker that
keeps claiming. -/
def fair [DecidableEq ω] (tm : Timing) (id : ι) (worker : ω) :
    Actor → Sys ι ω ρ β → Sys ι ω ρ β → Prop
  | .time => Passes
  | .claimer => Claims tm id worker
  | .resolver => Resolves tm id

/-- The measure of the job `id`, read on the claiming worker's clock. -/
def rank (tm : Timing) (id : ι) (worker : ω) (s : Sys ι ω ρ β) : Nat × Nat :=
  match s.table.find id with
  | some j => rowRank tm (s.clocks worker) j
  | none => (0, 0)

/-- Whose turn it is at a measure: the resolver's while the job is claimed
(odd first component), the claimer's when nothing remains to wait for, and
time's otherwise. -/
def turn (x : Nat × Nat) : Actor :=
  if x.1 % 2 = 1 then .resolver else if x.2 = 0 then .claimer else .time

/-- Whose turn it is for the job, for a monitor or a test to print: nothing
when the job has no row, is blocked, or has finished. -/
def next (tm : Timing) (id : ι) (worker : ω) (s : Sys ι ω ρ β) : Option Actor :=
  match s.table.find id with
  | some j =>
    if j.phase.terminal || j.phase.isBlocked then none else some (turn (rank tm id worker s))
  | none => none

/-- The job has finished: the row found for it, if any, is terminal. A job
pruned after finishing has no row. -/
def Settled (id : ι) (s : Sys ι ω ρ β) : Prop :=
  ∀ j, s.table.find id = some j → j.phase.terminal = true

/-- The job has started: the table is well formed and the job's row exists
and is not waiting for prerequisites. -/
def Working (tm : Timing) (id : ι) (s : Sys ι ω ρ β) : Prop :=
  Inv tm s.table ∧ ∃ j, s.table.find id = some j ∧ j.phase.isBlocked = false

/-- From the old and new rows to the old and new states: a row that became
terminal settles the job, and a row related to the old one by `related`
relates the measures. -/
private theorem conclude {related : Nat × Nat → Nat × Nat → Prop} {id : ι} (worker : ω)
    {s t : Sys ι ω ρ β} {j j' : Job ι ω ρ β} (found : s.table.find id = some j)
    (found' : t.table.find id = some j') (clocks : t.clocks = s.clocks) (inv' : Inv tm t.table)
    (row : j'.phase.terminal = true ∨
      (j'.phase.isBlocked = false ∧
        related (rowRank tm (s.clocks worker) j') (rowRank tm (s.clocks worker) j))) :
    Settled id t ∨ (Working tm id t ∧ related (rank tm id worker t) (rank tm id worker s)) := by
  cases row with
  | inl terminal =>
    refine .inl fun k isRow => ?_
    rw [found'] at isRow
    cases isRow
    exact terminal
  | inr rest =>
    refine .inr ⟨⟨inv', j', found', rest.1⟩, ?_⟩
    simp only [rank, found, found', clocks]
    exact rest.2

/-- A row transition applied to the rows of one identity, seen from the job
`id`: nothing changes for another identity, and for `id` itself the caller
says what the transition does to the row. -/
private theorem update_case {related : Nat × Nat → Nat × Nat → Prop}
    (reflexive : ∀ x, related x x) {id : ι} (worker : ω) {s : Sys ι ω ρ β}
    {j : Job ι ω ρ β} (found : s.table.find id = some j) (started : j.phase.isBlocked = false)
    (other : ι) {f : Job ι ω ρ β → Job ι ω ρ β} (keepsId : ∀ x, (f x).id = x.id)
    (inv' : Inv tm (s.table.update other f))
    (row : other = id → (f j).phase.terminal = true ∨
      ((f j).phase.isBlocked = false ∧
        related (rowRank tm (s.clocks worker) (f j)) (rowRank tm (s.clocks worker) j))) :
    Settled id (⟨s.table.update other f, s.clocks⟩ : Sys ι ω ρ β) ∨
      (Working tm id (⟨s.table.update other f, s.clocks⟩ : Sys ι ω ρ β) ∧
        related (rank tm id worker ⟨s.table.update other f, s.clocks⟩) (rank tm id worker s)) := by
  have found' := find_update (other := other) keepsId found
  have mine := (find_mem found).2
  refine conclude worker found found' rfl inv' ?_
  unfold touch
  split
  · next hit => exact row (hit.symm.trans mine)
  · exact .inr ⟨started, reflexive _⟩

/-- The measure did not rise. -/
private def NotAbove (x y : Nat × Nat) : Prop :=
  pairLt x y ∨ x = y

/-- What any step does to a started, unfinished job: it finishes it, or keeps
it started without raising the measure. -/
private theorem advance [DecidableEq ω] (valid : tm.Valid) (id : ι) (worker : ω)
    (s t : Sys ι ω ρ β) (working : Working tm id s) (short : ¬ Settled id s)
    (step : Step tm s t) :
    Settled id t ∨
      (Working tm id t ∧
        (pairLt (rank tm id worker t) (rank tm id worker s) ∨
          rank tm id worker t = rank tm id worker s)) := by
  obtain ⟨inv, j, found, started⟩ := working
  have live : j.phase.terminal = false := by
    cases terminal : j.phase.terminal with
    | false => rfl
    | true =>
      refine absurd (fun k isRow => ?_) short
      rw [found] at isRow
      cases isRow
      exact terminal
  have same : ∀ x : Nat × Nat, NotAbove x x := fun _ => .inr rfl
  cases step with
  | inr passed =>
    obtain ⟨seconds, rfl⟩ := passed
    refine .inr ⟨⟨inv, j, found, started⟩, ?_⟩
    cases phase : j.phase with
    | retry after =>
      simp only [rank, found, Clock.apply, rowRank, phase]
      cases Nat.lt_or_eq_of_le
          (show after - (s.clocks worker + seconds) ≤ after - s.clocks worker by omega) with
      | inl lower => exact .inl (.inr ⟨rfl, lower⟩)
      | inr equal => exact .inr (by rw [equal])
    | blocked => simp only [rank, found, rowRank, phase]; exact .inr trivial
    | pending => simp only [rank, found, rowRank, phase]; exact .inr trivial
    | claimed owner expires => simp only [rank, found, rowRank, phase]; exact .inr trivial
    | succeeded result => simp only [rank, found, rowRank, phase]; exact .inr trivial
    | dead reason => simp only [rank, found, rowRank, phase]; exact .inr trivial
  | inl acted =>
    obtain ⟨e, allowed, _, rfl⟩ := acted
    have inv' : Inv tm (apply tm s.table e) := inv.step valid ⟨e, allowed, rfl⟩
    cases e with
    | submit other payload needs =>
      exact conclude (related := NotAbove) worker found (find_submit (tm := tm) found other payload needs)
        rfl inv' (.inr ⟨started, .inr rfl⟩)
    | prune other now =>
      exact conclude (related := NotAbove) worker found (find_prune (tm := tm) found live other now) rfl
        inv' (.inr ⟨started, .inr rfl⟩)
    | crash other =>
      exact conclude (related := NotAbove) worker found found rfl inv'
        (.inr ⟨started, .inr rfl⟩)
    | release other =>
      refine update_case same worker found started other (releaseRow_lawful (tm := tm) _).id
        inv' fun hit => ?_
      subst hit
      have blocked := found_guard inv found allowed
      simp only [releasable, Bool.and_eq_true] at blocked
      rw [started] at blocked
      exact absurd blocked.1 (by decide)
    | cascade other now =>
      refine update_case same worker found started other (cascadeRow_lawful (tm := tm) _ now).id
        inv' fun hit => ?_
      subst hit
      have blocked := found_guard inv found allowed
      simp only [cascadable, Bool.and_eq_true] at blocked
      rw [started] at blocked
      exact absurd blocked.1 (by decide)
    | claim other claimant now =>
      refine update_case same worker found started other
        (claimRow_lawful valid s.table.jobs claimant now).id inv' fun hit => ?_
      subst hit
      exact (claim_lowers (found_guard inv found allowed) claimant _).imp id
        (fun lower => ⟨lower.1, .inl lower.2⟩)
    | heartbeat other claim now =>
      refine update_case same worker found started other
        (beatRow_lawful (tm := tm) s.table.jobs claim now).id inv' fun _ => ?_
      have ⟨sameRank, sameBlocked⟩ := beat_keeps (tm := tm) claim now (s.clocks worker) j
      exact .inr ⟨sameBlocked.trans started, .inr sameRank⟩
    | complete other claim result now =>
      refine update_case same worker found started other
        (completeRow_lawful (tm := tm) s.table.jobs claim result now).id inv' fun hit => ?_
      subst hit
      exact .inl (complete_settles (found_guard inv found allowed) result now)
    | fail other claim now =>
      refine update_case same worker found started other
        (failRow_lawful (tm := tm) s.table.jobs claim now).id inv' fun hit => ?_
      subst hit
      exact (fail_lowers (found_guard inv found allowed) now _).imp id
        (fun lower => ⟨lower.1, .inl lower.2⟩)
    | lapse other now =>
      refine update_case same worker found started other
        (lapseRow_lawful (tm := tm) s.table.jobs now).id inv' fun hit => ?_
      subst hit
      exact .inl (lapse_settles (found_guard inv found allowed))
    | abandon other now =>
      refine update_case same worker found started other
        (abandonRow_lawful (tm := tm) s.table.jobs now).id inv' fun _ => ?_
      exact .inl (abandon_settles now)

/-- A started job that has not finished has a row that is not terminal. -/
private theorem live_of_short {id : ι} {s : Sys ι ω ρ β} {j : Job ι ω ρ β}
    (found : s.table.find id = some j) (short : ¬ Settled id s) : j.phase.terminal = false := by
  cases terminal : j.phase.terminal with
  | false => rfl
  | true =>
    refine absurd (fun k isRow => ?_) short
    rw [found] at isRow
    cases isRow
    exact terminal

/-- A fair action on the job `id` itself: the transition is applied to the
row found, and the caller says what it does to that row. -/
private theorem hit_case {related : Nat × Nat → Nat × Nat → Prop} {id : ι} (worker : ω)
    {s : Sys ι ω ρ β} {j : Job ι ω ρ β} (found : s.table.find id = some j)
    {f : Job ι ω ρ β → Job ι ω ρ β} (keepsId : ∀ x, (f x).id = x.id)
    (inv' : Inv tm (s.table.update id f))
    (row : (f j).phase.terminal = true ∨
      ((f j).phase.isBlocked = false ∧
        related (rowRank tm (s.clocks worker) (f j)) (rowRank tm (s.clocks worker) j))) :
    Settled id (⟨s.table.update id f, s.clocks⟩ : Sys ι ω ρ β) ∨
      related (rank tm id worker ⟨s.table.update id f, s.clocks⟩) (rank tm id worker s) := by
  have found' : (s.table.update id f).find id = some (f j) := by
    rw [find_update keepsId found]
    simp [touch, (find_mem found).2]
  exact (conclude (t := ⟨s.table.update id f, s.clocks⟩) worker found found' rfl inv' row).imp
    (fun settled => settled) And.right

/-- Whose turn it is, read from the job's phase: the resolver's while it is
claimed, time's while a retry is not yet due on the claimer's clock, and the
claimer's otherwise. -/
theorem turn_rank {id : ι} (worker : ω) {s : Sys ι ω ρ β} {j : Job ι ω ρ β}
    (found : s.table.find id = some j) :
    turn (rank tm id worker s) =
      match j.phase with
      | .claimed _ _ => .resolver
      | .retry after => if after ≤ s.clocks worker then .claimer else .time
      | _ => .claimer := by
  have odd : ∀ x : Nat, (2 * x + 1) % 2 = 1 := fun x => by omega
  simp only [rank, found, rowRank]
  cases j.phase with
  | claimed owner expires => simp [turn, odd]
  | retry after =>
    by_cases due : after ≤ s.clocks worker
    · have : after - s.clocks worker = 0 := by omega
      simp [turn, this, due]
    · have : ¬ after - s.clocks worker = 0 := by omega
      simp [turn, this, due]
  | blocked => simp [turn]
  | pending => simp [turn]
  | succeeded result => simp [turn]
  | dead reason => simp [turn]

/-- The obligations of the leads-to rule for one started job: every step
finishes it or does not raise the measure, the actor whose turn it is can
act, and its action finishes the job or lowers the measure. -/
def pursuit [DecidableEq ω] (valid : tm.Valid) (id : ι) (worker : ω) :
    Pursuit (Step (ι := ι) (ω := ω) (ρ := ρ) (β := β) tm) (fair tm id worker) (Settled id)
      (Working tm id) pairLt :=
  { wellFounded := pairLt_wellFounded
    rank := rank tm id worker
    turn := turn
    advance := advance valid id worker
    enabled := by
      intro s ⟨inv, j, found, started⟩ short
      have live := live_of_short found short
      have wf := inv.wf j (find_mem found).1
      have := valid.attempts_pos
      have := valid.claims_cover
      rw [turn_rank worker found]
      cases phase : j.phase with
      | blocked => simp [phase, Phase.isBlocked] at started
      | succeeded result => simp [phase, Phase.terminal] at live
      | dead reason => simp [phase, Phase.terminal] at live
      | claimed owner expires =>
        exact ⟨_, .fail id j.claims (s.clocks worker), rfl,
          guard_found found (by simp [owned, phase]), ⟨worker, rfl⟩, rfl⟩
      | pending =>
        simp only [Wf, phase] at wf
        refine ⟨_, guard_found found ?_, rfl⟩
        simp only [claimable, phase, Bool.and_true, decide_eq_true_eq]
        omega
      | retry after =>
        simp only [Wf, phase] at wf
        simp only
        split
        · next due =>
          refine ⟨_, guard_found found ?_, rfl⟩
          simp only [claimable, phase, Bool.and_eq_true, decide_eq_true_eq]
          exact ⟨wf.2.2.2.1, due⟩
        · exact ⟨_, 1, Nat.one_pos, rfl⟩
    progress := by
      intro s t ⟨inv, j, found, started⟩ short taken
      have live := live_of_short found short
      rw [turn_rank worker found] at taken
      cases phase : j.phase with
      | blocked => simp [phase, Phase.isBlocked] at started
      | succeeded result => simp [phase, Phase.terminal] at live
      | dead reason => simp [phase, Phase.terminal] at live
      | claimed owner expires =>
        simp only [phase] at taken
        obtain ⟨e, isResolving, allowed, _, rfl⟩ := taken
        have inv' : Inv tm (apply tm s.table e) := inv.step valid ⟨e, allowed, rfl⟩
        cases e with
        | complete other claim result now =>
          cases (isResolving : other = id)
          exact hit_case worker found (completeRow_lawful (tm := tm) s.table.jobs claim result now).id
            inv' (.inl (complete_settles (found_guard inv found allowed) result now))
        | fail other claim now =>
          cases (isResolving : other = id)
          exact hit_case worker found (failRow_lawful (tm := tm) s.table.jobs claim now).id inv'
            (fail_lowers (found_guard inv found allowed) now _)
        | lapse other now =>
          cases (isResolving : other = id)
          exact hit_case worker found (lapseRow_lawful (tm := tm) s.table.jobs now).id inv'
            (.inl (lapse_settles (found_guard inv found allowed)))
        | claim other claimant now =>
          cases (isResolving : other = id)
          exact hit_case worker found (claimRow_lawful valid s.table.jobs claimant now).id inv'
            (claim_lowers (found_guard inv found allowed) claimant _)
        | submit other payload needs => exact False.elim isResolving
        | release other => exact False.elim isResolving
        | heartbeat other claim now => exact False.elim isResolving
        | cascade other now => exact False.elim isResolving
        | abandon other now => exact False.elim isResolving
        | prune other now => exact False.elim isResolving
        | crash other => exact False.elim isResolving
      | pending =>
        simp only [phase] at taken
        obtain ⟨allowed, rfl⟩ := taken
        exact hit_case worker found (claimRow_lawful valid s.table.jobs worker _).id
          (inv.step valid ⟨_, allowed, rfl⟩) (claim_lowers (found_guard inv found allowed) worker _)
      | retry after =>
        simp only [phase] at taken
        split at taken
        · obtain ⟨allowed, rfl⟩ := taken
          exact hit_case worker found (claimRow_lawful valid s.table.jobs worker _).id
            (inv.step valid ⟨_, allowed, rfl⟩)
            (claim_lowers (found_guard inv found allowed) worker _)
        · next notDue =>
          obtain ⟨seconds, positive, rfl⟩ := taken
          refine .inr (.inr ?_)
          simp only [rank, found, rowRank, phase, Clock.apply]
          exact ⟨trivial, by omega⟩ }

/-- **A started job finishes.** On every run in which time keeps passing, the
worker `worker` keeps trying to claim the job, and claims on the job keep
being resolved, a job that has left the blocked phase reaches a terminal
phase: succeeded, or dead for a recorded reason. Other workers, the
scheduler, operators, and crashes may interleave in any way. -/
theorem finishes_eventually [DecidableEq ω] (valid : tm.Valid) (id : ι) (worker : ω)
    (r : Run (Step (ι := ι) (ω := ω) (ρ := ρ) (β := β) tm)) (time : WeaklyFair r Passes)
    (claims : WeaklyFair r (Claims tm id worker)) (resolved : WeaklyFair r (Resolves tm id))
    (n : Nat) (working : Working tm id (r.state n)) : Eventually r (Settled id) n :=
  (pursuit valid id worker).eventually r (fun actor => by cases actor <;> assumption) n working

/-- The same exit as reachability in the timed system. -/
theorem finish_can_reach [DecidableEq ω] (valid : tm.Valid) (id : ι) (worker : ω)
    (s : Sys ι ω ρ β) (working : Working tm id s) : CanReach (Step tm) (Settled id) s :=
  (pursuit valid id worker).canReach
    (by
      intro actor u v taken
      cases actor with
      | time =>
        obtain ⟨seconds, _, rfl⟩ := taken
        exact .inr ⟨seconds, rfl⟩
      | claimer =>
        obtain ⟨allowed, rfl⟩ := taken
        exact .inl ⟨_, allowed, rfl, rfl⟩
      | resolver =>
        obtain ⟨e, _, allowed, timely, rfl⟩ := taken
        exact .inl ⟨e, allowed, timely, rfl⟩)
    s working

/-! ## When the next attempt starts -/

omit [DecidableEq ι] in
/-- A retry is claimable by every agreeing clock once the failing worker's
clock is past the retry time by the skew bound: no later than `delay + skew`
seconds after the failure was recorded. -/
theorem retry_claimable_by {k : Skew} {failed delay mine other : Nat} {j : Job ι ω ρ β}
    (phase : j.phase = .retry (failed + delay)) (room : j.claims < tm.maxClaims)
    (agree : Agree k mine other) (waited : failed + delay + k.bound ≤ mine) :
    claimable tm other j = true := by
  have ⟨near, _⟩ := agree
  simp only [claimable, phase, Bool.and_eq_true, decide_eq_true_eq]
  omega

omit [DecidableEq ι] in
/-- A retry is claimable by no agreeing clock before the failing worker's
clock is within the skew bound of the retry time: no earlier than
`delay - skew` seconds after the failure. -/
theorem retry_not_before {k : Skew} {failed delay mine other : Nat} {j : Job ι ω ρ β}
    (phase : j.phase = .retry (failed + delay)) (agree : Agree k mine other)
    (can : claimable tm other j = true) : failed + delay ≤ mine + k.bound := by
  have ⟨_, near⟩ := agree
  simp only [claimable, phase, Bool.and_eq_true, decide_eq_true_eq] at can
  omega

omit [DecidableEq ι] in
/-- An expired claim is reclaimable by every agreeing clock once the owner's
clock is `lease + skew` past the claim or its last heartbeat. -/
theorem reclaim_by {k : Skew} {claimed mine other : Nat} {owner : ω} {j : Job ι ω ρ β}
    (phase : j.phase = .claimed owner (claimed + tm.lease)) (room : j.claims < tm.maxClaims)
    (agree : Agree k mine other) (waited : claimed + tm.lease + k.bound ≤ mine) :
    claimable tm other j = true := by
  have ⟨near, _⟩ := agree
  simp only [claimable, phase, Bool.and_eq_true, decide_eq_true_eq]
  omega

omit [DecidableEq ι] in
/-- A claim is reclaimable by no agreeing clock earlier than `lease - skew`
after it was granted or renewed. -/
theorem reclaim_not_before {k : Skew} {claimed mine other : Nat} {owner : ω} {j : Job ι ω ρ β}
    (phase : j.phase = .claimed owner (claimed + tm.lease)) (agree : Agree k mine other)
    (can : claimable tm other j = true) : claimed + tm.lease ≤ mine + k.bound := by
  have ⟨_, near⟩ := agree
  simp only [claimable, phase, Bool.and_eq_true, decide_eq_true_eq] at can
  omega

omit [DecidableEq ι] in
/-- **The next attempt can start no later than the claim lease plus the
backoff plus the skew bound after the claim.** A worker claimed the job when
its clock read `claimed`. Either the claim still stands (the worker crashed,
or is silent), or the worker recorded a failure at a reading `failed` no
later than its claim's expiry and the row waits out a delay. Once the
worker's clock reads `claimed + lease + delay + skew`, every agreeing clock
may claim the job. -/
theorem next_attempt_by {k : Skew} {claimed failed delay mine other : Nat} {owner : ω}
    {j : Job ι ω ρ β}
    (phase : j.phase = .claimed owner (claimed + tm.lease) ∨
      (j.phase = .retry (failed + delay) ∧ failed ≤ claimed + tm.lease))
    (room : j.claims < tm.maxClaims) (agree : Agree k mine other)
    (waited : claimed + tm.lease + delay + k.bound ≤ mine) : claimable tm other j = true := by
  cases phase with
  | inl standing => exact reclaim_by standing room agree (by omega)
  | inr waiting => exact retry_claimable_by waiting.1 room agree (by omega)

/-- In the timed system, a retry that is past due by the skew bound on one
worker's clock may be claimed by every worker, each by its own clock. -/
theorem retry_open_to_all {k : Skew} {s : Sys ι ω ρ β} (within : Within k s.clocks) {id : ι}
    {j : Job ι ω ρ β} (found : s.table.find id = some j) {after : Nat}
    (phase : j.phase = .retry after) (room : j.claims < tm.maxClaims) {witness : ω}
    (waited : after + k.bound ≤ s.clocks witness) (worker : ω) :
    Allowed tm s.table (.claim id worker (s.clocks worker)) :=
  guard_found found
    (retry_claimable_by (failed := after) (delay := 0) phase room (within witness worker) waited)

/-- Webhook deliveries under the deployed skew bound: after a first failure
the next attempt can start no later than 55 seconds after the claim (a 30
second claim, a 20 second delay, 5 seconds of skew), and after any failure no
later than 3635 seconds. -/
theorem webhook_next_attempt :
    Timing.webhook.lease + backoff Timing.webhook 1 + Skew.standard.bound = 55 ∧
      Timing.webhook.lease + Timing.webhook.backoffCap + Skew.standard.bound = 3635 := by
  decide

/-! ## Replaying the timed system -/

omit [DecidableEq ι] in
/-- A job step with its reading replaced by a clock: the claiming worker's
for a claim, and the acting process's (`actor`) for every other step. -/
def stamp (c : Clocks ω) (actor : ω) : Event ι ω ρ β → Event ι ω ρ β
  | .claim id worker _ => .claim id worker (c worker)
  | .heartbeat id claim _ => .heartbeat id claim (c actor)
  | .complete id claim result _ => .complete id claim result (c actor)
  | .fail id claim _ => .fail id claim (c actor)
  | .lapse id _ => .lapse id (c actor)
  | .cascade id _ => .cascade id (c actor)
  | .abandon id _ => .abandon id (c actor)
  | .prune id _ => .prune id (c actor)
  | .submit id payload needs => .submit id payload needs
  | .release id => .release id
  | .crash worker => .crash worker

omit [DecidableEq ι] in
/-- A stamped step carries a current reading. -/
theorem stamp_timely (c : Clocks ω) (actor : ω) (e : Event ι ω ρ β) :
    Timely c (stamp c actor e) := by
  cases e <;> first | rfl | trivial | exact ⟨actor, rfl⟩

/-- One move of a timed replay. -/
inductive Move (ι ω ρ β : Type) where
  /-- A job step made by the process `actor` on its clock. Any reading in
  the event is ignored. -/
  | act (actor : ω) (e : Event ι ω ρ β)
  /-- Seconds pass for every worker. -/
  | elapse (seconds : Nat)

/-- Replays moves in the timed system, recording for each job step whether it
was accepted. A refused step changes nothing, the passage of time is always
accepted, and the replay continues. -/
def trace [DecidableEq ω] (tm : Timing) (s : Sys ι ω ρ β) :
    List (Move ι ω ρ β) → List (Except Refusal Unit) × Sys ι ω ρ β
  | [] => ([], s)
  | .elapse seconds :: rest =>
    let next : Sys ι ω ρ β := ⟨s.table, Clock.apply s.clocks (.elapse seconds)⟩
    (.ok () :: (trace tm next rest).1, (trace tm next rest).2)
  | .act actor e :: rest =>
    match check tm s.table (stamp s.clocks actor e) with
    | .ok () =>
      let next : Sys ι ω ρ β := ⟨apply tm s.table (stamp s.clocks actor e), s.clocks⟩
      (.ok () :: (trace tm next rest).1, (trace tm next rest).2)
    | .error why => (.error why :: (trace tm s rest).1, (trace tm s rest).2)

/-- A timed replay takes only steps of the timed system. -/
theorem trace_reaches [DecidableEq ω] :
    ∀ (moves : List (Move ι ω ρ β)) (s : Sys ι ω ρ β), Star (Step tm) s (trace tm s moves).2
  | [], s => .refl s
  | .elapse seconds :: rest, s => by
    simp only [trace]
    exact Star.head (.inr ⟨seconds, rfl⟩) (trace_reaches rest _)
  | .act actor e :: rest, s => by
    simp only [trace]
    split
    · next accepted =>
      exact Star.head (.inl ⟨_, check_sound accepted, stamp_timely _ _ _, rfl⟩)
        (trace_reaches rest _)
    · exact trace_reaches rest s

end Hub.Job.Timed
