import Hub.Publish.Channel
import Hub.Publish.Refine

/-!
# Channel history: forgetting superseded attestations

`Hub.Publish.Channel` records every release the verified index ever attested
for a channel, and an advance may name any of them that is at or above the
rollback floor. The list only grows. This module adds the step that shrinks
it and proves the channel behaves exactly as if nothing had been forgotten.

## The rule

`forget release` removes an attested release when it is strictly below the
channel's floor and is not the frontier. Such a release can never be a
target again: an advance to it is refused for being below the floor whether
or not it is still attested, and the floor never goes down. Releases at or
above the floor, and the frontier's own attestation, are kept.

Forgetting by age alone is not safe. A release above the floor that was
attested long ago is still a legitimate target, and the frontier's
attestation is what justifies the frontier (`forget_by_age_changes_verdict`,
`forget_by_age_orphans_frontier`).

## Why this is the same channel

`Refines` relates a channel that forgot attestations to one that never did:
the same frontier, floor, and row version, a subset of its attestations, and
every one of its attestations at or above the floor retained. Every step of
the forgetting channel is matched by the same step of the other, and a
`forget` by no step (`simulates`), so every advance gets the verdict it would
have got with nothing forgotten (`advance_verdict_unchanged`).

## What backs each guard

`guards` lists the two conditions of `forget`. Both are read from the channel
row, which the statement locks: the floor and the frontier are columns of
that row, and only a transaction that updates the row moves them.

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard of `forget` is backed.
* `inv_step`, `inv_reach`: the channel invariant survives forgetting.
* `floor_never_lowered`, `frontier_never_regresses`: over any run with
  forgetting the floor never decreases and a later frontier is not older
  than an earlier one.
* `forget_keeps_row`: forgetting changes no column of the channel row.
* `forget_keeps_verdicts`: forgetting changes the verdict of no channel step.
* `forget_keeps_targets`: forgetting never removes a release at or above the
  floor.
* `Refines.initial`, `simulates`: a forgetting channel is simulated by one
  that forgets nothing.
* `advance_verdict_unchanged`: an advance is allowed after any amount of
  forgetting exactly when it is allowed with nothing forgotten.
* `stale_attestation_can_be_forgotten`: every attestation below the floor
  can be removed.
* `can_forget_listed`: forgetting each listed release in turn leaves, among
  them, only attestations at or above the floor.
* `can_forget_all_stale`: the attestations can always be reduced to those at
  or above the floor.
* `forget_by_age_changes_verdict`: counterexample; forgetting an attestation
  above the floor refuses an advance that was allowed.
* `forget_by_age_orphans_frontier`: counterexample; forgetting the frontier's
  attestation leaves a frontier the index no longer attests.
-/

namespace Hub.Publish.ChannelHistory

open Hub.Sql
open Hub.Publish.Channel (State Source)

/-- One step of one actor. -/
inductive Event where
  /-- A step of the channel. -/
  | channel (e : Channel.Event)
  /-- Retention removes a superseded attestation. -/
  | forget (release : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. An attestation may be forgotten when the release
is below the floor and is not the frontier. -/
def Allowed (s : State) : Event → Prop
  | .channel e => Channel.Allowed s e
  | .forget r => r ∈ s.attested ∧ r < s.floor ∧ s.frontier ≠ some r

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. Forgetting removes every record of the release's
attestation and touches nothing else. -/
def apply (s : State) : Event → State
  | .channel e => Channel.apply s e
  | .forget r => { s with attested := s.attested.filter fun x => decide (x ≠ r) }

/-- One step of the system. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The row version named is not the row's. -/
  | staleVersion
  /-- The verified index does not attest the release for this channel. -/
  | notAttested
  /-- The advance's target is older than the rollback floor. -/
  | belowFloor
  /-- The release is at or above the floor and may still be a target. -/
  | stillEligible
  /-- The release is the channel's frontier. -/
  | isFrontier
  deriving DecidableEq, Repr

/-- The channel's own refusal, as this module names it. -/
def ofChannel : Channel.Refusal → Refusal
  | .staleVersion => .staleVersion
  | .notAttested => .notAttested
  | .belowFloor => .belowFloor

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .channel e => ofChannel (Channel.reason s e)
  | .forget r =>
    if r ∉ s.attested then .notAttested
    else if s.frontier = some r then .isFrontier else .stillEligible

/-- Decides whether a step is allowed, and says why not. -/
def check : State → Event → Except Refusal Unit :=
  checkWith Allowed reason

/-- The executable decision accepts exactly the allowed steps. -/
theorem check_iff {s : State} {e : Event} : check s e = .ok () ↔ Allowed s e :=
  checkWith_iff

/-- Replays steps, recording a verdict for each. A refused step changes
nothing. -/
def trace : State → List Event → List (Except Refusal Unit) × State :=
  traceWith check apply

/-- The guards of `forget`; those of the channel's own steps are
`Hub.Publish.Channel.guards`. -/
def guards : List GuardDecl :=
  [ ⟨"forget", "the release is below the floor", .lockedRow,
      "channels.floor, in the row the transaction locks before the delete"⟩,
    ⟨"forget", "the release is not the frontier", .lockedRow,
      "channels.frontier, in the same locked row"⟩ ]

/-- Every guard is backed. -/
theorem guards_backed : allBacked guards = true := by decide

/-! ## The channel's guarantees survive forgetting -/

/-- Every step, forgetting included, preserves the channel invariant. -/
theorem inv_step {s t : State} (inv : Channel.Inv s) (step : Step s t) : Channel.Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | channel e => exact inv.step ⟨e, allowed, rfl⟩
  | forget r =>
    simp only [Allowed] at allowed
    refine ⟨inv.frontier_floor, fun f listed => ?_⟩
    simp only [apply, List.mem_filter, decide_eq_true_eq]
    refine ⟨inv.frontier_signed f listed, fun same => ?_⟩
    subst same
    exact allowed.2.2 listed

/-- The channel invariant holds in every state reachable with forgetting. -/
theorem inv_reach {s t : State} (run : Star Step s t) (inv : Channel.Inv s) : Channel.Inv t :=
  Star.invariant (inv := Channel.Inv) (fun _ _ i st => inv_step i st) run inv

/-- Forgetting changes no column of the channel row. -/
theorem forget_keeps_row (s : State) (r : Nat) :
    (apply s (.forget r)).frontier = s.frontier ∧ (apply s (.forget r)).floor = s.floor ∧
      (apply s (.forget r)).version = s.version :=
  ⟨rfl, rfl, rfl⟩

/-- The floor never decreases over a run with forgetting. -/
theorem floor_never_lowered {s t : State} (run : Star Step s t) : s.floor ≤ t.floor := by
  induction run with
  | refl => exact Nat.le_refl _
  | tail _ step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    cases e with
    | channel e => exact Nat.le_trans ih (Channel.floor_monotone ⟨e, allowed, rfl⟩)
    | forget r => exact ih

/-- Over any run with forgetting, a later frontier is not older than an
earlier one. -/
theorem frontier_never_regresses {s t : State} (run : Star Step s t) (inv : Channel.Inv s)
    {a b : Nat} (before : s.frontier = some a) (after : t.frontier = some b) : a ≤ b := by
  have := inv.frontier_floor a before
  have := (inv_reach run inv).frontier_floor b after
  have := floor_never_lowered run
  omega

/-- Forgetting changes the verdict of no channel step: an advance to the
forgotten release was already refused for being below the floor. -/
theorem forget_keeps_verdicts {s : State} {r : Nat} (allowed : Allowed s (.forget r))
    (e : Channel.Event) :
    Channel.Allowed (apply s (.forget r)) e ↔ Channel.Allowed s e := by
  simp only [Allowed] at allowed
  cases e with
  | attest x => exact Iff.rfl
  | deactivate expected => exact Iff.rfl
  | advance source expected target =>
    simp only [Channel.Allowed, apply, List.mem_filter, decide_eq_true_eq]
    constructor
    · exact fun h => ⟨h.1, h.2.1.1, h.2.2⟩
    · exact fun h => ⟨h.1, ⟨h.2.1, by omega⟩, h.2.2⟩

/-- Forgetting never removes a release at or above the floor: everything
that may still be a target is kept. -/
theorem forget_keeps_targets {s : State} {r : Nat} (allowed : Allowed s (.forget r)) {x : Nat}
    (attested : x ∈ s.attested) (eligible : s.floor ≤ x) :
    x ∈ (apply s (.forget r)).attested := by
  simp only [Allowed] at allowed
  simp only [apply, List.mem_filter, decide_eq_true_eq]
  exact ⟨attested, by omega⟩

/-! ## The forgetting channel is the channel -/

/-- A channel that forgot attestations is a pruned form of one that did
not. -/
structure Refines (s full : State) : Prop where
  /-- The frontier is the same. -/
  frontier : s.frontier = full.frontier
  /-- The floor is the same. -/
  floor : s.floor = full.floor
  /-- The row version is the same. -/
  version : s.version = full.version
  /-- Every retained attestation is one the index made. -/
  subset : ∀ x ∈ s.attested, x ∈ full.attested
  /-- Every attestation at or above the floor is retained. -/
  targets : ∀ x ∈ full.attested, s.floor ≤ x → x ∈ s.attested

/-- A channel refines itself. -/
theorem Refines.initial (s : State) : Refines s s :=
  ⟨rfl, rfl, rfl, fun _ h => h, fun _ h _ => h⟩

/-- An advance is allowed after any amount of forgetting exactly when it is
allowed with nothing forgotten. -/
theorem advance_verdict_unchanged {s full : State} (rel : Refines s full) (source : Source)
    (expected target : Nat) :
    Channel.Allowed s (.advance source expected target) ↔
      Channel.Allowed full (.advance source expected target) := by
  simp only [Channel.Allowed, rel.version, rel.floor]
  constructor
  · exact fun h => ⟨h.1, rel.subset target h.2.1, h.2.2⟩
  · exact fun h => ⟨h.1, rel.targets target h.2.1 (by rw [rel.floor]; exact h.2.2), h.2.2⟩

/-- The forgetting channel is simulated by the channel that forgets nothing:
a channel step is matched by the same step, and a `forget` by no step. -/
theorem simulates : Simulates Step Channel.Step Refines := by
  intro s t full rel step
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | forget r =>
    simp only [Allowed] at allowed
    refine ⟨full, .refl full, rel.frontier, rel.floor, rel.version, ?_, ?_⟩
    · intro x member
      simp only [apply, List.mem_filter] at member
      exact rel.subset x member.1
    · intro x member eligible
      simp only [apply, List.mem_filter, decide_eq_true_eq]
      simp only [apply] at eligible
      exact ⟨rel.targets x member eligible, by omega⟩
  | channel e =>
    obtain ⟨r1, r2, r3, r4, r5⟩ := rel
    cases e with
    | attest x =>
      refine ⟨Channel.apply full (.attest x), .single ⟨.attest x, trivial, rfl⟩, r1, r2, r3, ?_, ?_⟩
      · intro y member
        simp only [apply, Channel.apply, List.mem_cons] at member ⊢
        exact member.imp id (r4 y)
      · intro y member eligible
        simp only [apply, Channel.apply, List.mem_cons] at member eligible ⊢
        exact member.imp id (fun h => r5 y h eligible)
    | deactivate expected =>
      simp only [Allowed, Channel.Allowed] at allowed
      refine ⟨Channel.apply full (.deactivate expected),
        .single ⟨.deactivate expected, by simp only [Channel.Allowed]; omega, rfl⟩, rfl, r2,
        by simp only [apply, Channel.apply, r3], r4, r5⟩
    | advance source expected target =>
      have allowedFull : Channel.Allowed full (.advance source expected target) :=
        (advance_verdict_unchanged ⟨r1, r2, r3, r4, r5⟩ source expected target).mp allowed
      simp only [Allowed, Channel.Allowed] at allowed
      refine ⟨Channel.apply full (.advance source expected target),
        .single ⟨_, allowedFull, rfl⟩, rfl, rfl, by simp only [apply, Channel.apply, r3], r4, ?_⟩
      intro x member eligible
      simp only [apply, Channel.apply] at member eligible ⊢
      exact r5 x member (by omega)

/-! ## Stale attestations can be removed -/

/-- Every attestation below the floor can be removed. -/
theorem stale_attestation_can_be_forgotten {s : State} (inv : Channel.Inv s) {r : Nat}
    (attested : r ∈ s.attested) (stale : r < s.floor) :
    CanReach Step (fun t => r ∉ t.attested) s := by
  have notFrontier : s.frontier ≠ some r := by
    intro listed
    have := inv.frontier_floor r listed
    omega
  refine .after ⟨.forget r, ⟨attested, stale, notFrontier⟩, rfl⟩ (.now ?_)
  simp [apply]

/-- Forgetting each listed release in turn leaves, among the listed ones,
only attestations at or above the floor. -/
theorem can_forget_listed (releases : List Nat) :
    ∀ s : State, Channel.Inv s →
      ∃ t, Star Step s t ∧ t.floor = s.floor ∧ t.frontier = s.frontier ∧
        (∀ x ∈ t.attested, x ∈ s.attested) ∧
        ∀ x ∈ t.attested, x ∈ releases → s.floor ≤ x := by
  induction releases with
  | nil => exact fun s _ => ⟨s, .refl s, rfl, rfl, fun _ h => h, by simp⟩
  | cons r rest ih =>
    intro s inv
    by_cases allowed : Allowed s (.forget r)
    · have step : Step s (apply s (.forget r)) := ⟨_, allowed, rfl⟩
      obtain ⟨t, run, floor, frontier, subset, done⟩ := ih _ (inv_step inv step)
      have inS : ∀ x ∈ t.attested, x ∈ s.attested ∧ x ≠ r := by
        intro x member
        have := subset x member
        simp only [apply, List.mem_filter, decide_eq_true_eq] at this
        exact this
      refine ⟨t, .head step run, floor, frontier, fun x m => (inS x m).1, ?_⟩
      intro x member listed
      rcases List.mem_cons.mp listed with same | inRest
      · exact absurd same (inS x member).2
      · exact done x member inRest
    · obtain ⟨t, run, floor, frontier, subset, done⟩ := ih s inv
      refine ⟨t, run, floor, frontier, subset, ?_⟩
      intro x member listed
      rcases List.mem_cons.mp listed with same | inRest
      · subst same
        simp only [Allowed] at allowed
        have attested := subset x member
        by_cases eligible : s.floor ≤ x
        · exact eligible
        · by_cases listedFrontier : s.frontier = some x
          · exact Nat.le_of_eq (inv.frontier_floor x listedFrontier).symm
          · exact absurd ⟨attested, by omega, listedFrontier⟩ allowed
      · exact done x member inRest

/-- The attestations can always be reduced to those at or above the floor:
the retained history is bounded by the releases that may still be targets. -/
theorem can_forget_all_stale {s : State} (inv : Channel.Inv s) :
    CanReach Step (fun t => ∀ x ∈ t.attested, t.floor ≤ x) s := by
  obtain ⟨t, run, floor, _, subset, done⟩ := can_forget_listed s.attested s inv
  refine ⟨t, run, fun x member => ?_⟩
  rw [floor]
  exact done x member (subset x member)

/-! ## Forgetting by age -/

/-- The guard when any attestation may be forgotten, whatever the floor and
the frontier. -/
def AllowedByAge (s : State) : Event → Prop
  | .channel e => Channel.Allowed s e
  | .forget r => r ∈ s.attested

/-- The weakened guard is decided by evaluating it. -/
instance (s : State) (e : Event) : Decidable (AllowedByAge s e) := by
  cases e <;> unfold AllowedByAge <;> infer_instance

/-- One step when any attestation may be forgotten. -/
def StepByAge (s t : State) : Prop :=
  ∃ e, AllowedByAge s e ∧ t = apply s e

/-- If an attestation above the floor may be forgotten, an advance that was
allowed is refused afterwards: release 5 was attested and never superseded,
and after the forget the channel can no longer be moved to it. -/
theorem forget_by_age_changes_verdict :
    ∃ s t, Star StepByAge State.initial s ∧ StepByAge s t ∧
      Channel.Allowed s (.advance .projection 0 5) ∧
      ¬ Channel.Allowed t (.advance .projection 0 5) :=
  ⟨run apply State.initial [.channel (.attest 5)],
    run apply State.initial [.channel (.attest 5), .forget 5],
    star_run (allowed := AllowedByAge) (by decide), ⟨.forget 5, by decide, rfl⟩, by decide,
    by decide⟩

/-- If the frontier's attestation may be forgotten, the channel is left with
a frontier that the verified index no longer attests. -/
theorem forget_by_age_orphans_frontier :
    ∃ s, Star StepByAge State.initial s ∧ s.frontier = some 5 ∧ 5 ∉ s.attested :=
  ⟨run apply State.initial
      [.channel (.attest 5), .channel (.advance .projection 0 5), .forget 5],
    star_run (allowed := AllowedByAge) (by decide), by decide, by decide⟩

end Hub.Publish.ChannelHistory
