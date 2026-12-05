import Hub.Sql.Guard
import Hub.Publish.Run

/-!
# Release artifact snapshots

A release is immutable: once the registry has signed a tag for a version, the
artifacts of that version never change. The Hub records them in a **release
artifact snapshot** so that retention, garbage collection, and delivery work
from a fixed list instead of from whatever the index says today. Because
collection trusts it, the snapshot is source data and must itself be fixed.

## Rows

* `release_artifact_snapshots`: one row per snapshot, for one release, with a
  state of `building`, `complete`, or `failed`.
* `release_artifact_snapshot_heads`: one row per release, pointing at its
  complete snapshot, or null.

## Design decisions

**At most one complete snapshot per release, forever.** `complete` moves a
building snapshot to `complete` and sets the release's pointer in the same
transaction, and is accepted only while the pointer is null. The pointer
therefore advances once, from null, and a second snapshot of the same release
can only fail.

**A complete snapshot is immutable.** No transition leaves `complete`.

**A build that does not finish is not left behind.** A `building` snapshot can
always be failed, and a `failed` snapshot can be pruned. Neither touches the
pointer, so a failed or interrupted build leaves the release's complete
snapshot, if it has one, exactly as it was.

## What backs each guard

`guards` lists every guard: the snapshot's state is compared and swapped on
its own row; "the release has no complete snapshot" is the unique key
`(release_id, complete_slot)` together with a compare-and-swap of the head row
from null.

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard is backed.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the pointer and the complete
  snapshots agree in every reachable state.
* `one_complete_per_release`: two complete snapshots of one release are one
  snapshot.
* `complete_immutable`: a complete snapshot stays complete, for the same
  release, through every step.
* `pointer_set_once`: a release's pointer, once set, never changes.
* `failure_keeps_pointer`: failing or pruning a snapshot changes no pointer.
* `second_snapshot_refused`: a release that has a complete snapshot accepts
  no other.
* `building_can_end`: a building snapshot can always leave `building`.
* `failed_can_be_pruned`: a failed snapshot can be removed.
-/

namespace Hub.Publish.Snapshot

open Hub.Sql

/-- The state of a snapshot row. -/
inductive Phase where
  /-- Artifacts are being recorded. -/
  | building
  /-- The snapshot is the release's fixed artifact list. -/
  | complete
  /-- The build was given up. -/
  | failed
  deriving DecidableEq, Repr

/-- The snapshot rows and the per-release pointers of one registry. -/
structure State where
  /-- `release_artifact_snapshots.state` by snapshot id; none when there is
  no such row. -/
  phase : Nat → Option Phase
  /-- The release each snapshot belongs to. -/
  releaseOf : Nat → Nat
  /-- `release_artifact_snapshot_heads`: each release's complete snapshot. -/
  pointer : Nat → Option Nat

/-- One step of the indexer. -/
inductive Event where
  /-- Start a snapshot of a release. -/
  | begin (id release : Nat)
  /-- Finish a snapshot and make it the release's. -/
  | complete (id : Nat)
  /-- Give a snapshot up. -/
  | fail (id : Nat)
  /-- Remove a failed snapshot. -/
  | prune (id : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .begin id _ => s.phase id = none
  | .complete id => s.phase id = some .building ∧ s.pointer (s.releaseOf id) = none
  | .fail id => s.phase id = some .building
  | .prune id => s.phase id = some .failed

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (s : State) : Event → State
  | .begin id release =>
    { s with
      phase := fun j => if j = id then some .building else s.phase j
      releaseOf := fun j => if j = id then release else s.releaseOf j }
  | .complete id =>
    { s with
      phase := fun j => if j = id then some .complete else s.phase j
      pointer := fun r => if r = s.releaseOf id then some id else s.pointer r }
  | .fail id => { s with phase := fun j => if j = id then some .failed else s.phase j }
  | .prune id => { s with phase := fun j => if j = id then none else s.phase j }

/-- One step of the system. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- A registry with no snapshot. -/
def State.initial : State :=
  { phase := fun _ => none, releaseOf := fun _ => 0, pointer := fun _ => none }

/-- Why a step is refused. -/
inductive Refusal where
  /-- The snapshot id is already used. -/
  | idInUse
  /-- There is no such snapshot. -/
  | unknownSnapshot
  /-- The snapshot is not in the state the step needs. -/
  | wrongState
  /-- The release already has a complete snapshot. -/
  | releaseHasSnapshot
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .begin _ _ => .idInUse
  | .complete id =>
    match s.phase id with
    | none => .unknownSnapshot
    | some phase => if phase = .building then .releaseHasSnapshot else .wrongState
  | .fail id => if (s.phase id).isSome then .wrongState else .unknownSnapshot
  | .prune id => if (s.phase id).isSome then .wrongState else .unknownSnapshot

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

/-- Every guard of every transaction on the snapshot rows. -/
def guards : List GuardDecl :=
  [ ⟨"begin", "the snapshot id is unused", .uniqueKey, "release_artifact_snapshots(snapshot_id)"⟩,
    ⟨"complete", "the snapshot is building", .compareAndSwap, "release_artifact_snapshots.state"⟩,
    ⟨"complete", "the release has no complete snapshot", .uniqueKey,
      "release_artifact_snapshots(release_id, complete_slot)"⟩,
    ⟨"fail", "the snapshot is building", .compareAndSwap, "release_artifact_snapshots.state"⟩,
    ⟨"prune", "the snapshot is failed", .compareAndSwap, "release_artifact_snapshots.state"⟩ ]

/-- Every guard is backed. -/
theorem guards_backed : allBacked guards = true := by decide

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- A release's pointer names a complete snapshot of that release. -/
  pointer_complete : ∀ r id, s.pointer r = some id →
    s.phase id = some .complete ∧ s.releaseOf id = r
  /-- A complete snapshot is its release's pointer. -/
  complete_pointer : ∀ id, s.phase id = some .complete → s.pointer (s.releaseOf id) = some id

/-- A registry with no snapshot satisfies the invariant. -/
theorem Inv.initial : Inv State.initial := by
  constructor <;> simp [State.initial]

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  obtain ⟨i1, i2⟩ := inv
  cases e <;> simp only [Allowed] at allowed <;> constructor <;> simp only [apply] <;> grind

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (run : Star Step s t) (inv : Inv s) : Inv t := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step

/-! ## Safety -/

/-- Two complete snapshots of one release are one snapshot. -/
theorem one_complete_per_release {s : State} (inv : Inv s) {a b : Nat}
    (ha : s.phase a = some .complete) (hb : s.phase b = some .complete)
    (same : s.releaseOf a = s.releaseOf b) : a = b := by
  have := inv.complete_pointer a ha
  have := inv.complete_pointer b hb
  grind

/-- A complete snapshot stays complete, and stays its release's, through
every step. -/
theorem complete_immutable {s : State} {e : Event} (allowed : Allowed s e) {id : Nat}
    (complete : s.phase id = some .complete) :
    (apply s e).phase id = some .complete ∧ (apply s e).releaseOf id = s.releaseOf id := by
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply] <;> grind

/-- A release's pointer, once set, never changes. -/
theorem pointer_set_once {s : State} {e : Event} (allowed : Allowed s e) {r id : Nat}
    (set : s.pointer r = some id) : (apply s e).pointer r = some id := by
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply] <;> grind

/-- Failing or pruning a snapshot changes no release's pointer: a failed
build leaves the previous snapshot in place. -/
theorem failure_keeps_pointer (s : State) (id : Nat) :
    (apply s (.fail id)).pointer = s.pointer ∧ (apply s (.prune id)).pointer = s.pointer :=
  ⟨rfl, rfl⟩

/-- A release that has a complete snapshot accepts no other. -/
theorem second_snapshot_refused {s : State} {id other : Nat}
    (has : s.pointer (s.releaseOf id) = some other) : ¬ Allowed s (.complete id) := by
  simp only [Allowed]
  grind

/-! ## Exits -/

/-- A building snapshot can always leave `building`. -/
theorem building_can_end {s : State} {id : Nat} (building : s.phase id = some .building) :
    CanReach Step (fun t => t.phase id = some .failed) s :=
  .after ⟨.fail id, building, rfl⟩ (.now (by simp [apply]))

/-- A failed snapshot can be removed. -/
theorem failed_can_be_pruned {s : State} {id : Nat} (failed : s.phase id = some .failed) :
    CanReach Step (fun t => t.phase id = none) s :=
  .after ⟨.prune id, failed, rfl⟩ (.now (by simp [apply]))

end Hub.Publish.Snapshot
