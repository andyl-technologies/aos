import Hub.Effect
import Hub.Sql.Guard

/-!
# A mutation across the native/Worker boundary

A read plan can be sent as often as needed. A mutating plan (`copy_object`,
`put_metadata`, `delete_if_matches`) changes a key, and its reply can be
lost: the Worker may have performed it, may yet perform it, or may never
have received it. This module composes the two halves of the answer and
proves the headline: **a mutation requested across the boundary takes effect
at most once however many times it is sent, and a lost reply never causes a
second logical commit.**

## The protocol

* Native gives the mutation a durable **operation identifier** before it
  sends anything. Every plan for that mutation, including a plan reissued
  after an expiry, carries the same identifier (`Hub.Runtime.WorkPlan.Plan`,
  field `operationId`). For a job the identifier is the job's request
  identity (`Hub.Job.Job.request`), which a reclaim keeps.
* The Worker hands the mutation to the **per-key guard** of the target key
  under that identifier (`Hub.Effect`). The guard persists the intent before
  any provider request, sends one request, and writes a receipt. A second
  arrival of the same identifier finds the pending intent (and is refused
  until it settles) or the receipt (and is answered from it). Deduplication
  is by operation identifier, never by plan identifier: a reissued plan has
  a new plan identifier and must not look like new work.
* Native sends a mutating plan once (`Hub.Runtime.WorkPlan.mayRetry`). When
  the reply is lost it does not guess. It asks again under the same
  identifier until the guard answers from a receipt; the guard's fence
  always ends (`can_settle`).
* Native **commits** the outcome once, in the transaction that records the
  operation terminal: the commit is allowed only while the operation's own
  record is not terminal, and it makes it terminal. The receipt is the
  evidence it commits.

`State` pairs one key's guard with the count of native commits per
operation. `Event.guard` is any step of the guard's world other than the
caller's own `finish` (which here is `commit`) and a database restore;
`Event.commit` is native's transaction.

## What backs each guard

* The guard's steps are single atomic writes to the guard's own storage
  (`Hub.Effect.Guard`).
* `commit` compares and swaps the operation's row: `terminal = false` in the
  `WHERE` clause of the statement that sets it (`guards`). The receipt is
  evidence returned by the Worker, bound to the operation identifier; it is
  not read from SQL.

## Restore

A database restored to an earlier snapshot can forget that an operation was
committed. That case is excluded here, as in `Hub.Effect.dispatched_once`.
It is the subject of `Hub.Lifecycle.Restore`, whose reconciling mode refuses
to run mutations until restored records have been compared with the guards'
receipts.

## Theorems

* `guard_kept`: every step is a step of the guard other than a restore.
* `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `effect_once`: each operation is dispatched to the provider at most once,
  however often it is sent, replayed, interrupted, or reissued.
* `commit_once`: each operation is committed by native at most once.
* `commit_has_receipt`: a commit happens only on a receipt.
* `committed_refuses_commit`: a committed operation cannot be committed
  again, whatever arrives afterwards.
* `resend_is_replay`: while a receipt is held, a resend cannot begin the
  operation again and is answered from the receipt.
* `replay_changes_nothing`: answering a resend changes no state.
* `can_settle`: from any state the key's fence ends, so a call that timed
  out can always be asked again and answered.
-/

namespace Hub.Runtime.Mutation

open Hub.Effect (OpId Timing)

/-- One key's guard and native's commits. -/
structure State where
  /-- The key: provider, requests in flight, guard, and callers' records. -/
  guard : Hub.Effect.State
  /-- How many times native committed each operation. Bookkeeping. -/
  commits : OpId → Nat

/-- A key nobody has written and nothing committed. -/
def State.initial : State := ⟨Hub.Effect.State.init, fun _ => 0⟩

/-- Whether a guard event is the caller recording its operation terminal. -/
def isFinish : Hub.Effect.Event → Bool
  | .finish _ => true
  | _ => false

/-- One step. -/
inductive Event where
  /-- A step of the guard's world: the Worker receiving a plan (`begin` or
  `replay`), the provider, a crash, a settlement, time passing, a receipt
  being released or retired. -/
  | guard (event : Hub.Effect.Event)
  /-- Native commits the operation's outcome. -/
  | commit (id : OpId)

/-- When a step may happen. A commit needs a receipt and an operation that
is not yet terminal. -/
def Allowed (cfg : Timing) (s : State) : Event → Prop
  | .guard e => e.restores = false ∧ isFinish e = false ∧ Hub.Effect.Allowed cfg s.guard e
  | .commit id => (∃ r, s.guard.receipts id = some r) ∧ s.guard.done id = false

/-- What a step does. A commit records the operation terminal and counts. -/
def apply (s : State) : Event → State
  | .guard e => { s with guard := Hub.Effect.apply s.guard e }
  | .commit id =>
    { guard := Hub.Effect.apply s.guard (.finish id)
      commits := fun j => if j = id then s.commits j + 1 else s.commits j }

/-- One step of the system. -/
def Step (cfg : Timing) (s t : State) : Prop :=
  ∃ e, Allowed cfg s e ∧ t = apply s e

/-- The guards of native's commit. -/
def guards : List Hub.Sql.GuardDecl :=
  [{ transition := "commit", guard := "the operation is not yet terminal",
     backing := .compareAndSwap, row := "operation.terminal" }]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

variable {cfg : Timing}

/-- Every step is a step of the guard's world other than a database
restore. -/
theorem guard_kept {s t : State} (step : Step cfg s t) :
    Hub.Effect.StepKept cfg s.guard t.guard := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | guard e => exact ⟨e, allowed.1, allowed.2.2, rfl⟩
  | commit id => exact ⟨.finish id, rfl, allowed.1, rfl⟩

/-- The guard's part of a run is a run of the guard without a restore. -/
theorem guard_run {s t : State} (run : Star (Step cfg) s t) :
    Star (Hub.Effect.StepKept cfg) s.guard t.guard := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact .tail ih (guard_kept step)

/-- Recording an outcome leaves the callers' records alone. -/
theorem record_done (g : Hub.Effect.State) (i : Hub.Effect.Intent)
    (out : Option Hub.Effect.Outcome) : (g.record i out).done = g.done := by
  cases out <;> rfl

/-- A guard step other than `finish` and a restore leaves the callers'
records alone. -/
theorem apply_done (g : Hub.Effect.State) {e : Hub.Effect.Event} (kept : e.restores = false)
    (other : isFinish e = false) : (Hub.Effect.apply g e).done = g.done := by
  cases e with
  | finish id => cases other
  | restoreSql done => cases kept
  | dispatch => simp only [Hub.Effect.apply]; split <;> rfl
  | land attempt =>
    simp only [Hub.Effect.apply]
    split
    · next f => simp only [Hub.Effect.State.land]; split <;> rfl
    · rfl
  | acknowledge =>
    simp only [Hub.Effect.apply]
    split
    · exact record_done _ _ _
    · rfl
  | settle =>
    simp only [Hub.Effect.apply]
    split
    · exact record_done _ _ _
    · rfl
  | release id => simp only [Hub.Effect.apply]; split <;> rfl
  | _ => rfl

/-- What holds in every reachable state: an operation was committed once if
its record is terminal, and never otherwise. -/
def Inv (s : State) : Prop :=
  ∀ id, s.commits id = if s.guard.done id then 1 else 0

/-- The initial state satisfies the invariant. -/
theorem Inv.initial : Inv State.initial :=
  fun _ => rfl

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step cfg s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  intro id
  cases e with
  | guard e =>
    simp only [apply, apply_done s.guard allowed.1 allowed.2.1]
    exact inv id
  | commit op =>
    simp only [apply, Hub.Effect.apply]
    by_cases same : id = op
    · subst same
      have open_ := allowed.2
      have was := inv id
      simp only [open_] at was
      simp [was]
    · simp only [same, ite_false]
      exact inv id

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {s : State} (run : Star (Step cfg) State.initial s) : Inv s :=
  Star.invariant (inv := Inv) (fun _ _ inv step => Inv.step inv step) run Inv.initial

/-- **At most one effect.** Each operation is dispatched to the provider at
most once, however often its plan is sent, resent, reissued under a new plan
identifier, replayed, or interrupted by a crash or a lost reply. -/
theorem effect_once {s : State} (run : Star (Step cfg) State.initial s) (id : OpId) :
    s.guard.runs id ≤ 1 :=
  Hub.Effect.dispatched_once (guard_run run) id

/-- **At most one logical commit.** Native commits each operation at most
once. -/
theorem commit_once {s : State} (run : Star (Step cfg) State.initial s) (id : OpId) :
    s.commits id ≤ 1 := by
  rw [Inv.reach run id]
  split <;> decide

/-- A commit happens only on a receipt: native never commits an outcome it
has not been shown. -/
theorem commit_has_receipt {s : State} {id : OpId} (allowed : Allowed cfg s (.commit id)) :
    ∃ r, s.guard.receipts id = some r :=
  allowed.1

/-- A committed operation cannot be committed again. A late reply, a
duplicate reply, or a resend that is answered from the receipt after the
commit finds the operation terminal. -/
theorem committed_refuses_commit {s : State} (run : Star (Step cfg) State.initial s)
    {id : OpId} (committed : s.commits id = 1) : ¬ Allowed cfg s (.commit id) := by
  intro allowed
  have was := Inv.reach run id
  simp only [allowed.2] at was
  rw [committed] at was
  cases was

/-- While the guard holds a receipt for an operation, a resend cannot begin
it again and is answered from the receipt. -/
theorem resend_is_replay {s : State} {id : OpId} {r : Hub.Effect.Receipt}
    (held : s.guard.receipts id = some r) :
    (∀ kind, ¬ Allowed cfg s (.guard (.begin id kind))) ∧
      Allowed cfg s (.guard (.replay id r.kind)) := by
  have answer := Hub.Effect.receipt_answers_retry (cfg := cfg) held
  exact ⟨fun kind allowed => answer.1 kind allowed.2.2, rfl, rfl, answer.2⟩

/-- Answering a resend from its receipt changes nothing: no provider
request, no new incarnation, no commit. -/
theorem replay_changes_nothing (s : State) (id : OpId) (kind : Hub.Effect.Kind) :
    apply s (.guard (.replay id kind)) = s :=
  rfl

/-- **A timed-out call can always be resolved.** From every state the guard
can clear its pending intent by itself: wait out the settlement bound and
observe the provider. After that a resend of the operation is answered from
a receipt, and a different operation on the key can begin. -/
theorem can_settle (cfg : Timing) (s : State) :
    CanReach (Step cfg) (fun t => t.guard.pending = none) s := by
  cases pending : s.guard.pending with
  | none => exact .now pending
  | some i =>
    cases sent : i.dispatched with
    | none =>
      refine .after ⟨.guard .settle, ⟨rfl, rfl, i, pending, ?_⟩, rfl⟩ (.now ?_)
      · simp [Hub.Effect.Intent.Settleable, sent]
      · simp only [apply, Hub.Effect.apply, pending]
        exact Hub.Effect.State.record_pending s.guard i _
    | some at_ =>
      have later :
          (Hub.Effect.apply s.guard (.advance (at_ + cfg.dispatchLag + 1))).pending = some i :=
        pending
      refine .after ⟨.guard (.advance (at_ + cfg.dispatchLag + 1)), ⟨rfl, rfl, trivial⟩, rfl⟩
        (.after ⟨.guard .settle, ⟨rfl, rfl, i, later, ?_⟩, rfl⟩ (.now ?_))
      · simp only [Hub.Effect.Intent.Settleable, sent]
        exact Nat.lt_of_lt_of_le (Nat.lt_succ_self _) (Nat.le_add_left _ _)
      · simp only [apply, Hub.Effect.apply, pending]
        exact Hub.Effect.State.record_pending _ i _

end Hub.Runtime.Mutation
