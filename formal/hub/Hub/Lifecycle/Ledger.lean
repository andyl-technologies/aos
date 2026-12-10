import Hub.Lifecycle.Trace

/-!
# The per-statement migration ledger

`Hub.Lifecycle.Schema` resumes an interrupted migration script by replaying
it from its first statement, which is correct when every statement is safe
to apply twice. On an engine whose schema statements commit one at a time and
cannot be rolled back (MySQL), that is a demand on every script ever written,
and one statement that is not replay-safe leaves a database that can be
neither finished nor retried. This module specifies migration for such an
engine so that it resumes from every crash point without that demand and
without resetting the database, including a crash while an empty database is
being initialized.

## The ledger

The first statement a migrator ever runs creates the **ledger table**, with
`CREATE TABLE IF NOT EXISTS`; it is the one statement that must be
replay-safe. Its single row is created next, in an ordinary transaction, at
the binary's baseline generation. From then on the database always says
where it is:

* `generation`: the last script recorded as complete;
* `started`: the script for `generation + 1` has been started;
* `done`: how many statements of that script are recorded as applied.

A script is applied one statement at a time. For statement number `done`:

1. **Probe.** The migrator asks the database whether the statement's effect
   is already present (the column exists, the index exists). Every statement
   of a script states this test alongside its text.
2. **Execute** the statement if its effect is absent. This commits on its
   own.
3. **Record**: advance `done` by one, in an ordinary transaction, once the
   effect is present.

A crash between execute and record leaves an effect that is present and not
recorded. That is the only ambiguity a crash can leave, it concerns exactly
one statement, and the probe resolves it: the next migrator finds the effect
present and records it without executing. A crash anywhere else leaves the
ledger exact. `finish` moves `generation` forward and clears `started` and
`done` in one row update.

An empty database is not a special case. A crash after the ledger table is
created and before its row exists leaves a table with no row; the next
migrator creates the row. A crash later is a crash inside a script.
Admission (`Hub.Lifecycle.Schema.admit`) must therefore treat "a ledger table
and no row" as a database being initialized, not as a malformed one.

History rows that record when each finished script was applied are kept for
operators and may be pruned at any time: no step reads them.

## What backs each guard

Every migration step is a statement of the session holding the
session-scoped migration lock (`Hub.Lifecycle.Schema`), so the probe and the
execute that follows it are not interleaved with another migrator. `record`
and `finish` are updates of the ledger row that compare `generation`,
`started`, and `done`.

## Theorems

* `check_sound`, `check_complete`: `check` accepts exactly the allowed steps.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `statements_apply_once`: no statement of any script is executed twice,
  across any number of crashes and migrators, with no assumption that a
  statement is replay-safe.
* `finished_scripts_applied`: every statement of every script recorded as
  complete was executed.
* `drain`: a started script can be finished from any point in it.
* `climb`: from any generation the remaining scripts can be run.
* `resumes_from_any_crash`: from every reachable state, whatever crashed and
  wherever, a migrator can bring the database to the target generation.
* `pruning_keeps_ledger`: pruning history changes nothing a migrator reads.
* `unprobed_resume_applies_twice`: without the probe, a crash between
  execute and record makes the next migrator execute the statement again.
* `Legacy.interrupted_initialization_strands`: stamping the version only
  after every script, with no ledger row before, leaves an interrupted
  initialization that admission refuses and nothing can finish.
-/

namespace Hub.Lifecycle.Ledger

/-! ## State -/

/-- What a migrator has to do: where a new database starts, where it must
end, and how many statements each script has. -/
structure Plan where
  /-- The generation a new database starts at. -/
  baseline : Nat
  /-- The generation the binary serves. -/
  target : Nat
  /-- The number of statements in script `g`. -/
  length : Nat → Nat

/-- The ledger row. -/
structure Row where
  /-- The last script recorded as complete. -/
  generation : Nat
  /-- The script for `generation + 1` has been started. -/
  started : Bool
  /-- How many statements of the started script are recorded as applied. -/
  done : Nat
  deriving DecidableEq, Repr

/-- The database as migration sees it. -/
structure State where
  /-- Whether the ledger table exists. -/
  ledger : Bool
  /-- The ledger row, if it exists. -/
  row : Option Row
  /-- The statement effects present in the schema: script and statement
  number. -/
  effects : List (Nat × Nat)
  /-- The history rows of finished scripts. -/
  records : List Nat
  /-- The session holding the migration lock. -/
  lock : Option Nat
  /-- Every statement execution, newest first. Kept to state the theorems. -/
  applications : List (Nat × Nat)
  deriving DecidableEq, Repr

/-- An empty database. -/
def State.initial : State :=
  { ledger := false, row := none, effects := [], records := [], lock := none, applications := [] }

/-- One step of a migrating session, or its death. -/
inductive Event where
  /-- A session takes the migration lock. -/
  | acquire (session : Nat)
  /-- The lock holder gives the lock up. -/
  | release (session : Nat)
  /-- The lock holder dies; the database releases its lock. -/
  | crash (session : Nat)
  /-- Create the ledger table if it does not exist. -/
  | createLedger (session : Nat)
  /-- Create the ledger row at the baseline generation. -/
  | insertRow (session : Nat)
  /-- Mark the next script started. -/
  | start (session : Nat)
  /-- Execute the next statement, having found its effect absent. -/
  | execute (session : Nat)
  /-- Record the next statement as applied, having found its effect
  present. -/
  | record (session : Nat)
  /-- Record the started script as complete. -/
  | finish (session : Nat)
  /-- Delete the history row of a finished script. -/
  | pruneRecord (generation : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. -/
def Allowed (plan : Plan) (s : State) : Event → Prop
  | .acquire _ => s.lock = none
  | .release r => s.lock = some r
  | .crash r => s.lock = some r
  | .createLedger r => s.lock = some r ∧ s.ledger = false
  | .insertRow r => s.lock = some r ∧ s.ledger = true ∧ s.row = none
  | .start r =>
    ∃ w, s.row = some w ∧ s.lock = some r ∧ w.started = false ∧ w.generation < plan.target
  | .execute r =>
    ∃ w, s.row = some w ∧ s.lock = some r ∧ w.started = true ∧
      w.done < plan.length (w.generation + 1) ∧ (w.generation + 1, w.done) ∉ s.effects
  | .record r =>
    ∃ w, s.row = some w ∧ s.lock = some r ∧ w.started = true ∧
      w.done < plan.length (w.generation + 1) ∧ (w.generation + 1, w.done) ∈ s.effects
  | .finish r =>
    ∃ w, s.row = some w ∧ s.lock = some r ∧ w.started = true ∧
      w.done = plan.length (w.generation + 1)
  | .pruneRecord g => g ∈ s.records

/-- What a step does. -/
def apply (plan : Plan) (s : State) : Event → State
  | .acquire r => { s with lock := some r }
  | .release _ => { s with lock := none }
  | .crash _ => { s with lock := none }
  | .createLedger _ => { s with ledger := true }
  | .insertRow _ => { s with row := some ⟨plan.baseline, false, 0⟩ }
  | .start _ =>
    match s.row with
    | some w => { s with row := some { w with started := true, done := 0 } }
    | none => s
  | .execute _ =>
    match s.row with
    | some w =>
      { s with
        effects := (w.generation + 1, w.done) :: s.effects
        applications := (w.generation + 1, w.done) :: s.applications }
    | none => s
  | .record _ =>
    match s.row with
    | some w => { s with row := some { w with done := w.done + 1 } }
    | none => s
  | .finish _ =>
    match s.row with
    | some w =>
      { s with
        row := some ⟨w.generation + 1, false, 0⟩
        records := (w.generation + 1) :: s.records }
    | none => s
  | .pruneRecord g => { s with records := s.records.filter (· ≠ g) }

/-- Any allowed step. -/
abbrev Step (plan : Plan) : State → State → Prop := StepOf (Allowed plan) (apply plan)

/-! ## Deciding a step -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- Acquire: another session holds the lock. -/
  | lockHeld
  /-- The session does not hold the lock. -/
  | notLockHolder
  /-- Create: the ledger table exists. -/
  | ledgerExists
  /-- Insert: the ledger table does not exist. -/
  | noLedger
  /-- Insert: the ledger row exists. -/
  | rowExists
  /-- The ledger row does not exist. -/
  | noRow
  /-- Start: a script is already started. -/
  | scriptStarted
  /-- Start: the database is at the target generation. -/
  | atTarget
  /-- Execute, record, or finish: no script is started. -/
  | notStarted
  /-- Execute or record: every statement is recorded; finish instead. -/
  | scriptDone
  /-- Execute: the statement's effect is already present; record it. -/
  | effectPresent
  /-- Record: the statement's effect is absent; execute it. -/
  | effectAbsent
  /-- Finish: statements remain. -/
  | statementsRemain
  /-- Prune: no such history row. -/
  | noSuchRecord
  deriving DecidableEq, Repr

/-- Decides whether a step is allowed and says why not. -/
def check (plan : Plan) (s : State) : Event → Option Refusal
  | .acquire _ => firstFailure [(decide (s.lock = none), .lockHeld)]
  | .release r => firstFailure [(decide (s.lock = some r), .notLockHolder)]
  | .crash r => firstFailure [(decide (s.lock = some r), .notLockHolder)]
  | .createLedger r =>
    firstFailure
      [(decide (s.lock = some r), .notLockHolder), (decide (s.ledger = false), .ledgerExists)]
  | .insertRow r =>
    firstFailure
      [(decide (s.lock = some r), .notLockHolder), (decide (s.ledger = true), .noLedger),
       (decide (s.row = none), .rowExists)]
  | .start r =>
    match s.row with
    | none => some .noRow
    | some w =>
      firstFailure
        [(decide (s.lock = some r), .notLockHolder), (decide (w.started = false), .scriptStarted),
         (decide (w.generation < plan.target), .atTarget)]
  | .execute r =>
    match s.row with
    | none => some .noRow
    | some w =>
      firstFailure
        [(decide (s.lock = some r), .notLockHolder), (decide (w.started = true), .notStarted),
         (decide (w.done < plan.length (w.generation + 1)), .scriptDone),
         (decide ((w.generation + 1, w.done) ∉ s.effects), .effectPresent)]
  | .record r =>
    match s.row with
    | none => some .noRow
    | some w =>
      firstFailure
        [(decide (s.lock = some r), .notLockHolder), (decide (w.started = true), .notStarted),
         (decide (w.done < plan.length (w.generation + 1)), .scriptDone),
         (decide ((w.generation + 1, w.done) ∈ s.effects), .effectAbsent)]
  | .finish r =>
    match s.row with
    | none => some .noRow
    | some w =>
      firstFailure
        [(decide (s.lock = some r), .notLockHolder), (decide (w.started = true), .notStarted),
         (decide (w.done = plan.length (w.generation + 1)), .statementsRemain)]
  | .pruneRecord g => firstFailure [(decide (g ∈ s.records), .noSuchRecord)]

/-- A step the check accepts is allowed. -/
theorem check_sound {plan : Plan} {s : State} {e : Event} (accepted : check plan s e = none) :
    Allowed plan s e := by
  cases e <;>
    first
    | (simp only [check, firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true]
         at accepted
       exact accepted)
    | (simp only [check] at accepted
       split at accepted
       · cases accepted
       · rename_i x hx
         simp only [firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true] at accepted
         exact ⟨x, hx, accepted⟩)

/-- An allowed step is accepted. -/
theorem check_complete {plan : Plan} {s : State} {e : Event} (allowed : Allowed plan s e) :
    check plan s e = none := by
  cases e <;>
    first
    | (simp only [check, firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true]
       exact allowed)
    | (obtain ⟨x, hx, rest⟩ := allowed
       simp only [check, hx, firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true]
       exact rest)

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (plan : Plan) (s : State) : Prop where
  /-- The ledger row is within the plan and its fields agree. -/
  bounded : ∀ w, s.row = some w →
    w.generation ≤ plan.target ∧
      (w.started = true → w.generation < plan.target ∧ w.done ≤ plan.length (w.generation + 1)) ∧
      (w.started = false → w.done = 0)
  /-- Every statement recorded as applied has its effect. -/
  recorded : ∀ w, s.row = some w → w.started = true →
    ∀ i, i < w.done → (w.generation + 1, i) ∈ s.effects
  /-- Every statement of every script recorded as complete has its effect. -/
  complete : ∀ w, s.row = some w → ∀ g, plan.baseline < g → g ≤ w.generation →
    ∀ i, i < plan.length g → (g, i) ∈ s.effects
  /-- Every execution left an effect. -/
  applied : ∀ p ∈ s.applications, p ∈ s.effects
  /-- Every effect came from an execution. -/
  traced : ∀ p ∈ s.effects, p ∈ s.applications
  /-- No statement was executed twice. -/
  once : s.applications.Nodup

/-- The invariant holds of an empty database. -/
theorem Inv.initial (plan : Plan) : Inv plan State.initial :=
  ⟨(fun _ h => nomatch h), (fun _ h => nomatch h), (fun _ h => nomatch h), (fun _ h => nomatch h),
    (fun _ h => nomatch h), .nil⟩

/-- Every step preserves the invariant, for a plan whose baseline is not past
its target. -/
theorem Inv.step {plan : Plan} (ordered : plan.baseline ≤ plan.target) {s t : State}
    (inv : Inv plan s) (step : Step plan s t) : Inv plan t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | acquire r => exact ⟨inv.bounded, inv.recorded, inv.complete, inv.applied, inv.traced, inv.once⟩
  | release r => exact ⟨inv.bounded, inv.recorded, inv.complete, inv.applied, inv.traced, inv.once⟩
  | crash r => exact ⟨inv.bounded, inv.recorded, inv.complete, inv.applied, inv.traced, inv.once⟩
  | createLedger r =>
    exact ⟨inv.bounded, inv.recorded, inv.complete, inv.applied, inv.traced, inv.once⟩
  | pruneRecord g =>
    exact ⟨inv.bounded, inv.recorded, inv.complete, inv.applied, inv.traced, inv.once⟩
  | insertRow r =>
    refine ⟨fun w hw => ?_, fun w hw hs => ?_, fun w hw g lo hi => ?_, inv.applied, inv.traced,
      inv.once⟩
    · cases hw
      exact ⟨ordered, (fun h => nomatch h), fun _ => rfl⟩
    · cases hw
      cases hs
    · cases hw
      exact absurd hi (Nat.not_le_of_gt lo)
  | start r =>
    obtain ⟨w, hrow, _, _, hlt⟩ := allowed
    simp only [apply, hrow]
    refine ⟨fun w' hw' => ?_, fun w' hw' _ i hi => ?_, fun w' hw' => ?_, inv.applied, inv.traced,
      inv.once⟩
    · cases hw'
      exact ⟨Nat.le_of_lt hlt, (fun _ => ⟨hlt, Nat.zero_le _⟩), fun h => nomatch h⟩
    · cases hw'
      exact absurd hi (Nat.not_lt_zero i)
    · cases hw'
      exact inv.complete w hrow
  | execute r =>
    obtain ⟨w, hrow, _, _, _, absent⟩ := allowed
    simp only [apply, hrow]
    exact
      ⟨fun w' hw' => inv.bounded w' (hrow.trans hw'),
        fun w' hw' hs i hi =>
          List.mem_cons_of_mem _ (inv.recorded w' (hrow.trans hw') hs i hi),
        fun w' hw' g lo hi i hlen =>
          List.mem_cons_of_mem _ (inv.complete w' (hrow.trans hw') g lo hi i hlen),
        fun p hp => by
          rcases List.mem_cons.mp hp with e | hp
          · exact List.mem_cons.mpr (.inl e)
          · exact List.mem_cons_of_mem _ (inv.applied p hp),
        fun p hp => by
          rcases List.mem_cons.mp hp with e | hp
          · exact List.mem_cons.mpr (.inl e)
          · exact List.mem_cons_of_mem _ (inv.traced p hp),
        List.nodup_cons.mpr ⟨fun h => absent (inv.applied _ h), inv.once⟩⟩
  | record r =>
    obtain ⟨w, hrow, _, hs, hlt, present⟩ := allowed
    have old := inv.bounded w hrow
    simp only [apply, hrow]
    refine ⟨fun w' hw' => ?_, fun w' hw' _ i hi => ?_, fun w' hw' => ?_, inv.applied, inv.traced,
      inv.once⟩
    · cases hw'
      exact ⟨old.1, (fun _ => ⟨(old.2.1 hs).1, hlt⟩), fun h => absurd (hs.symm.trans h) (by decide)⟩
    · cases hw'
      by_cases last : i = w.done
      · exact last ▸ present
      · exact inv.recorded w hrow hs i (by
          have : i < w.done + 1 := hi
          omega)
    · cases hw'
      exact inv.complete w hrow
  | finish r =>
    obtain ⟨w, hrow, _, hs, hdone⟩ := allowed
    have old := inv.bounded w hrow
    simp only [apply, hrow]
    refine ⟨fun w' hw' => ?_, fun w' hw' hs' => ?_, fun w' hw' g lo hi i hlen => ?_, inv.applied,
      inv.traced, inv.once⟩
    · cases hw'
      exact ⟨(old.2.1 hs).1, (fun h => nomatch h), fun _ => rfl⟩
    · cases hw'
      cases hs'
    · cases hw'
      by_cases last : g = w.generation + 1
      · subst last
        exact inv.recorded w hrow hs i (hdone ▸ hlen)
      · exact inv.complete w hrow g lo (by
          have : g ≤ w.generation + 1 := hi
          omega) i hlen

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {plan : Plan} (ordered : plan.baseline ≤ plan.target) {s : State}
    (reach : Star (Step plan) State.initial s) : Inv plan s :=
  Star.invariant (inv := Inv plan) (fun _ _ inv step => inv.step ordered step) reach
    (Inv.initial plan)

/-! ## Safety -/

variable {plan : Plan}

/-- No statement of any script is executed twice, whatever crashed and
however many migrators resumed. Nothing is assumed about whether a statement
could be applied twice. -/
theorem statements_apply_once (ordered : plan.baseline ≤ plan.target) {s : State}
    (reach : Star (Step plan) State.initial s) : s.applications.Nodup :=
  (Inv.reach ordered reach).once

/-- Every statement of every script the ledger records as complete was
executed. Together with `statements_apply_once`: exactly once. -/
theorem finished_scripts_applied (ordered : plan.baseline ≤ plan.target) {s : State}
    (reach : Star (Step plan) State.initial s) {w : Row} (row : s.row = some w) {g i : Nat}
    (above : plan.baseline < g) (finished : g ≤ w.generation) (statement : i < plan.length g) :
    (g, i) ∈ s.applications :=
  let inv := Inv.reach ordered reach
  inv.traced _ (inv.complete w row g above finished i statement)

/-- Pruning a history row changes nothing a migrator reads: the ledger row,
the effects, and the lock are as they were. -/
theorem pruning_keeps_ledger (s : State) (g : Nat) :
    (apply plan s (.pruneRecord g)).row = s.row ∧
      (apply plan s (.pruneRecord g)).effects = s.effects ∧
      (apply plan s (.pruneRecord g)).lock = s.lock ∧
      (apply plan s (.pruneRecord g)).ledger = s.ledger :=
  ⟨rfl, rfl, rfl, rfl⟩

/-! ## Resumption -/

/-- A started script can be finished by the lock holder from any point in
it: each remaining statement is executed if its effect is absent, recorded,
and the script is then recorded as complete. -/
theorem drain (r : Nat) (n : Nat) :
    ∀ (s : State) (w : Row), s.row = some w → s.lock = some r → w.started = true →
      w.done + n = plan.length (w.generation + 1) →
      CanReach (Step plan)
        (fun t => t.lock = some r ∧ t.row = some ⟨w.generation + 1, false, 0⟩) s := by
  induction n with
  | zero =>
    intro s w hrow hlock hs hdone
    refine .after ⟨.finish r, ⟨w, hrow, hlock, hs, hdone⟩, rfl⟩ (.now ?_)
    simp only [apply, hrow]
    exact ⟨hlock, trivial⟩
  | succ n ih =>
    intro s w hrow hlock hs hdone
    have room : w.done < plan.length (w.generation + 1) := by omega
    have recordThen : ∀ u : State, u.row = some w → u.lock = some r →
        (w.generation + 1, w.done) ∈ u.effects →
        CanReach (Step plan)
          (fun t => t.lock = some r ∧ t.row = some ⟨w.generation + 1, false, 0⟩) u := by
      intro u urow ulock present
      refine .after ⟨.record r, ⟨w, urow, ulock, hs, room, present⟩, rfl⟩ ?_
      have next := ih (apply plan u (.record r)) { w with done := w.done + 1 }
        (by simp only [apply, urow]) (by simp only [apply, urow]; exact ulock) hs (by
          show w.done + 1 + n = plan.length (w.generation + 1)
          omega)
      exact next
    by_cases present : (w.generation + 1, w.done) ∈ s.effects
    · exact recordThen s hrow hlock present
    · refine .after ⟨.execute r, ⟨w, hrow, hlock, hs, room, present⟩, rfl⟩ ?_
      exact recordThen _ (by simp only [apply, hrow]) (by simp only [apply, hrow]; exact hlock)
        (by simp only [apply, hrow]; exact List.mem_cons.mpr (.inl rfl))

/-- From any generation with no script started, the lock holder can run every
remaining script. -/
theorem climb (r : Nat) (n : Nat) :
    ∀ (s : State) (w : Row), s.row = some w → s.lock = some r → w.started = false → w.done = 0 →
      w.generation + n = plan.target →
      CanReach (Step plan) (fun t => t.row = some ⟨plan.target, false, 0⟩) s := by
  induction n with
  | zero =>
    intro s w hrow _ hs hd hg
    refine .now ?_
    rw [hrow]
    cases w
    simp_all
  | succ n ih =>
    intro s w hrow hlock hs _ hg
    refine .after ⟨.start r, ⟨w, hrow, hlock, hs, by omega⟩, rfl⟩ ?_
    obtain ⟨t, run, tlock, trow⟩ :=
      drain (plan := plan) r (plan.length (w.generation + 1)) (apply plan s (.start r))
        { w with started := true, done := 0 } (by simp only [apply, hrow])
        (by simp only [apply, hrow]; exact hlock) rfl (Nat.zero_add _)
    exact CanReach.extend run (ih t ⟨w.generation + 1, false, 0⟩ trow tlock rfl rfl (by
      show w.generation + 1 + n = plan.target
      omega))

/-- From every state the invariant allows, whatever crashed and wherever, a
migrator can bring the database to the target generation: an empty database,
a ledger table with no row, a script interrupted between any two statements,
a statement executed and not recorded. Nothing needs to be reset. -/
theorem resumes_from_any_crash (ordered : plan.baseline ≤ plan.target) {s : State}
    (inv : Inv plan s) (r : Nat) :
    CanReach (Step plan) (fun t => t.row = some ⟨plan.target, false, 0⟩) s := by
  have locked : ∀ u : State, Inv plan u → u.lock = some r →
      CanReach (Step plan) (fun t => t.row = some ⟨plan.target, false, 0⟩) u := by
    intro u uinv ulock
    cases urow : u.row with
    | some w =>
      have facts := uinv.bounded w urow
      cases hs : w.started with
      | false =>
        exact climb r (plan.target - w.generation) u w urow ulock hs (facts.2.2 hs) (by omega)
      | true =>
        have within := facts.2.1 hs
        obtain ⟨t, run, tlock, trow⟩ :=
          drain (plan := plan) r (plan.length (w.generation + 1) - w.done) u w urow ulock hs
            (by omega)
        exact CanReach.extend run
          (climb r (plan.target - (w.generation + 1)) t ⟨w.generation + 1, false, 0⟩ trow tlock rfl
            rfl (by
              show w.generation + 1 + (plan.target - (w.generation + 1)) = plan.target
              omega))
    | none =>
      have insertThen : ∀ v : State, v.row = none → v.lock = some r → v.ledger = true →
          CanReach (Step plan) (fun t => t.row = some ⟨plan.target, false, 0⟩) v := by
        intro v vrow vlock vledger
        refine .after ⟨.insertRow r, ⟨vlock, vledger, vrow⟩, rfl⟩ ?_
        exact climb r (plan.target - plan.baseline) (apply plan v (.insertRow r))
          ⟨plan.baseline, false, 0⟩ rfl vlock rfl rfl (by
            show plan.baseline + (plan.target - plan.baseline) = plan.target
            omega)
      cases hl : u.ledger with
      | true => exact insertThen u urow ulock hl
      | false =>
        refine .after ⟨.createLedger r, ⟨ulock, hl⟩, rfl⟩ ?_
        exact insertThen _ urow ulock rfl
  cases hlock : s.lock with
  | none =>
    have acquired : Step plan s (apply plan s (.acquire r)) := ⟨.acquire r, hlock, rfl⟩
    exact .after acquired (locked _ (inv.step ordered acquired) rfl)
  | some holder =>
    have crashed : Step plan s (apply plan s (.crash holder)) := ⟨.crash holder, hlock, rfl⟩
    have acquired : Step plan (apply plan s (.crash holder))
        (apply plan (apply plan s (.crash holder)) (.acquire r)) := ⟨.acquire r, rfl, rfl⟩
    exact .after crashed
      (.after acquired (locked _ ((inv.step ordered crashed).step ordered acquired) rfl))

/-! ## What the rules prevent -/

/-- The check of a migrator that does not probe: it executes the next
statement whenever the ledger says it is not recorded. -/
def unprobedCheck (plan : Plan) (s : State) : Event → Option Refusal
  | .execute r =>
    match s.row with
    | none => some .noRow
    | some w =>
      firstFailure
        [(decide (s.lock = some r), .notLockHolder), (decide (w.started = true), .notStarted),
         (decide (w.done < plan.length (w.generation + 1)), .scriptDone)]
  | e => check plan s e

/-- The step relation of the migrator that does not probe. -/
abbrev UnprobedStep (plan : Plan) : State → State → Prop :=
  StepOf (fun s e => unprobedCheck plan s e = none) (apply plan)

/-- Without the probe, a crash between execute and record makes the next
migrator execute the statement again. Session 1 executes statement 0 of
script 1 and dies before recording it. Session 2 reads the ledger, which says
statement 0 is not recorded, and executes it a second time. -/
theorem unprobed_resume_applies_twice :
    ∃ t, Star (UnprobedStep ⟨0, 1, fun _ => 1⟩) State.initial t ∧ ¬ t.applications.Nodup :=
  ⟨run (apply ⟨0, 1, fun _ => 1⟩) State.initial
      [.acquire 1, .createLedger 1, .insertRow 1, .start 1, .execute 1, .crash 1, .acquire 2,
       .execute 2],
    run_star (permit := fun s e => (unprobedCheck ⟨0, 1, fun _ => 1⟩ s e).isNone)
      (fun _ _ h => Option.isNone_iff_eq_none.mp h) (by decide), by decide⟩

/-! ## Initialization that stamps the version last -/

namespace Legacy

/-- A database initialized as reported of the current MySQL path: the scripts
run first and the version row is written once at the end. -/
structure State where
  /-- How many statements have been applied. -/
  tables : Nat
  /-- The version row, written after every script. -/
  version : Option Nat
  /-- Whether an admitted migrator session is running. -/
  session : Bool
  deriving DecidableEq, Repr

/-- An empty database with no session. -/
def State.initial : State := { tables := 0, version := none, session := false }

/-- One step of a migrator, or its death. -/
inductive Event where
  /-- A migrator is admitted: the schema is empty, or has a version row. -/
  | connect
  /-- The session applies the next statement. -/
  | statement
  /-- The session writes the version row after the last statement. -/
  | stamp
  /-- The session dies. -/
  | crash
  deriving DecidableEq, Repr

/-- When a step may happen; `total` is the number of statements. -/
def Allowed (total : Nat) (s : State) : Event → Prop
  | .connect => s.session = false ∧ (s.tables = 0 ∨ s.version.isSome = true)
  | .statement => s.session = true ∧ s.version = none ∧ s.tables < total
  | .stamp => s.session = true ∧ s.version = none ∧ s.tables = total
  | .crash => s.session = true

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (total : Nat) (s : State) (e : Event) : Decidable (Allowed total s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (total : Nat) (s : State) : Event → State
  | .connect => { s with session := true }
  | .statement => { s with tables := s.tables + 1 }
  | .stamp => { s with version := some total }
  | .crash => { s with session := false }

/-- Any allowed step. -/
abbrev Step (total : Nat) : State → State → Prop := StepOf (Allowed total) (apply total)

/-- An initialization interrupted after its first statement leaves a schema
that is not empty and has no version row. Admission refuses it, so no
migrator can ever finish it: the database must be reset. The ledger row of
this module exists before the first script statement, which is what makes the
same crash resumable (`resumes_from_any_crash`). -/
theorem interrupted_initialization_strands :
    ∃ s, Star (Step 2) State.initial s ∧
      ¬ CanReach (Step 2) (fun t => t.version.isSome = true) s := by
  refine ⟨⟨1, none, false⟩, ?_, ?_⟩
  · exact .tail (.tail (.single ⟨.connect, by decide, rfl⟩) ⟨.statement, by decide, rfl⟩)
      ⟨.crash, by decide, rfl⟩
  · rintro ⟨t, run, done⟩
    have stuck : t = ⟨1, none, false⟩ := by
      refine Star.invariant (inv := fun u : State => u = ⟨1, none, false⟩) ?_ run rfl
      rintro u _ rfl ⟨e, allowed, rfl⟩
      cases e <;> simp [Allowed] at allowed
    subst stuck
    cases done

end Legacy

end Hub.Lifecycle.Ledger
