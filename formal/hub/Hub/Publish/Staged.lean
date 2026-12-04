import Hub.Sql.Guard
import Hub.Publish.Run

/-!
# Staged releases

A staged release is a release prepared in private: its objects are uploaded
and reviewed as a draft, and then it is **finalized**, which writes the
registry's pointers and makes it public. Finalizing is several steps across
the object store, the publication, and the index, and a process can stop
between any two. This module specifies the stage row so that a finalization
that started always finishes.

## The row

`staged_releases` has one row per stage: a state of `draft`, `releasing`,
`released`, or `discarded`, the publication of its current revision, and
`updated_at`. The model also carries the two facts finalization waits for:
how far the publication is, and whether the index has the release.

## Design decisions

**Freeze is the point of no return.** `freeze` moves a draft to `releasing`.
From then on the stage cannot be edited or discarded, its publication cannot
be aborted or failed by recovery, and the only way forward is to finish:
write the pointers, commit the publication, wait for the index, and
`complete`. Every one of those steps is a retry of finalize, has durable
inputs, and can be taken by any replica.

**Pruning never removes a releasing stage.** A draft nobody touched, a
discarded stage, and a released stage are pruned after the retention window.
A `releasing` stage is exempt however old it is: its publication may already
be public, and deleting the row would lose the record that finalization is
owed and would lift the rule that its publication must not be failed.
`releasing` has its own exit, which is always available.

**The publication deadline does not apply after freeze.** The recovery that
fails an abandoned publication (`Hub.Publish.Publication`) skips the
publication of a `releasing` stage and drives its finalization instead.

## What backs each guard

`guards` lists every guard. Stage state checks are compare-and-swap on the
stage row. The publication's state is read from its row, which the
transaction locks; "the index has the release" reads a `releases` row, which
is immutable.

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard is backed.
* `Timing.standard_valid`: the standard retention satisfies its inequality.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `releasing_only_forward`: a releasing stage stays releasing or becomes
  released, whatever step is taken.
* `releasing_never_pruned`: no clock reading lets a releasing stage be
  pruned.
* `releasing_publication_never_fails`: a releasing stage's publication is
  never failed.
* `released_is_public_and_indexed`: a released stage's publication is
  committed and indexed.
* `releasing_can_release`: a releasing stage can always be released.
* `can_be_removed`: every stage row can eventually be removed.
* `pruned_releasing_loses_release`: if pruning may delete a releasing stage,
  a public release is left with no stage record.
-/

namespace Hub.Publish.Staged

open Hub.Sql

/-- The retention of stage rows, in seconds. -/
structure Timing where
  /-- How long an untouched draft, a discarded stage, or a released stage is
  kept. -/
  retention : Nat
  deriving DecidableEq, Repr

/-- The inequality the retention must satisfy. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- A draft is not pruned the moment it is written. -/
  retention_pos : 0 < tm.retention

/-- Seven days, the Hub's default grace for abandoned stages. -/
def Timing.standard : Timing := { retention := 604800 }

/-- The standard retention satisfies its inequality. -/
theorem Timing.standard_valid : Timing.standard.Valid := ⟨by decide⟩

/-- The state of a stage row. -/
inductive Phase where
  /-- The stage can be edited. -/
  | draft
  /-- Finalization started and must finish. -/
  | releasing
  /-- The release is public and recorded. -/
  | released
  /-- The draft was given up. -/
  | discarded
  deriving DecidableEq, Repr

/-- How far the publication of the stage's current revision is. -/
inductive Progress where
  /-- Objects are being uploaded. -/
  | preparing
  /-- Pointers are being written. -/
  | writingPointers
  /-- The publication is committed: the release is public. -/
  | ready
  /-- The publication was aborted or failed. -/
  | failed
  deriving DecidableEq, Repr

/-- One stage. -/
structure State where
  /-- `state`; none when the row was pruned. -/
  phase : Option Phase
  /-- The publication of the current revision. -/
  publication : Progress
  /-- Whether the index has the release of the publication's commit. -/
  indexed : Bool
  /-- `updated_at`. -/
  updated : Nat
  deriving DecidableEq, Repr

/-- One step of one actor. Clock readings are the actor's own. -/
inductive Event where
  /-- Write a new revision of the draft, with a new publication. -/
  | edit (now : Nat)
  /-- The draft's publication is aborted or failed by recovery. -/
  | failPublication
  /-- Give the draft up. -/
  | discard (now : Nat)
  /-- Start finalization. -/
  | freeze (now : Nat)
  /-- Finalize: open the publication's pointer phase. -/
  | writePointers
  /-- Finalize: commit the publication. -/
  | commit
  /-- The index picks the release up. -/
  | index
  /-- Finalize: record the stage released. -/
  | complete (now : Nat)
  /-- Remove an old stage row. -/
  | prune (now : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. -/
def Allowed (tm : Timing) (s : State) : Event → Prop
  | .edit _ => s.phase = some .draft
  | .failPublication => s.phase = some .draft ∧ s.publication = .preparing
  | .discard _ => s.phase = some .draft
  | .freeze _ => s.phase = some .draft ∧ s.publication = .preparing
  | .writePointers => s.phase = some .releasing ∧ s.publication = .preparing
  | .commit => s.phase = some .releasing ∧ s.publication = .writingPointers
  | .index => s.publication = .ready
  | .complete _ => s.phase = some .releasing ∧ s.publication = .ready ∧ s.indexed = true
  | .prune now =>
    (s.phase = some .draft ∨ s.phase = some .discarded ∨ s.phase = some .released) ∧
      s.updated + tm.retention ≤ now

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (Allowed tm s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (s : State) : Event → State
  | .edit now => { s with publication := .preparing, updated := now }
  | .failPublication => { s with publication := .failed }
  | .discard now => { s with phase := some .discarded, updated := now }
  | .freeze now => { s with phase := some .releasing, updated := now }
  | .writePointers => { s with publication := .writingPointers }
  | .commit => { s with publication := .ready }
  | .index => { s with indexed := true }
  | .complete now => { s with phase := some .released, updated := now }
  | .prune _ => { s with phase := none }

/-- One step of the system. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply s e

/-- A new draft with its publication. -/
def State.initial : State :=
  { phase := some .draft, publication := .preparing, indexed := false, updated := 0 }

/-- Why a step is refused. -/
inductive Refusal where
  /-- The stage row was pruned. -/
  | noStage
  /-- The stage is frozen: it can only be finalized. -/
  | frozen
  /-- The stage is not in the state the step needs. -/
  | wrongState
  /-- The publication is not in the state the step needs. -/
  | publicationState
  /-- The index does not have the release yet. -/
  | notIndexed
  /-- The stage is not old enough to prune. -/
  | tooRecent
  deriving DecidableEq, Repr

/-- Why a step that needs a draft is refused. -/
def draftReason (s : State) : Refusal :=
  match s.phase with
  | none => .noStage
  | some .releasing => .frozen
  | some .draft => .publicationState
  | some _ => .wrongState

/-- Why a finalize step is refused. -/
def finalizeReason (s : State) : Refusal :=
  match s.phase with
  | none => .noStage
  | some .releasing => .publicationState
  | some _ => .wrongState

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .edit _ => draftReason s
  | .failPublication => draftReason s
  | .discard _ => draftReason s
  | .freeze _ => draftReason s
  | .writePointers => finalizeReason s
  | .commit => finalizeReason s
  | .index => .publicationState
  | .complete _ =>
    if s.phase = some .releasing ∧ s.publication = .ready then .notIndexed else finalizeReason s
  | .prune _ =>
    match s.phase with
    | none => .noStage
    | some .releasing => .frozen
    | some _ => .tooRecent

/-- Decides whether a step is allowed, and says why not. -/
def check (tm : Timing) : State → Event → Except Refusal Unit :=
  checkWith (Allowed tm) reason

/-- The executable decision accepts exactly the allowed steps. -/
theorem check_iff {tm : Timing} {s : State} {e : Event} :
    check tm s e = .ok () ↔ Allowed tm s e :=
  checkWith_iff

/-- Replays steps, recording a verdict for each. A refused step changes
nothing. -/
def trace (tm : Timing) : State → List Event → List (Except Refusal Unit) × State :=
  traceWith (check tm) apply

/-- Every guard of every transaction on the stage row. -/
def guards : List GuardDecl :=
  [ ⟨"edit", "the stage is a draft", .compareAndSwap, "staged_releases.state, current_revision"⟩,
    ⟨"failPublication", "the publication's stage is a draft", .lockedRow,
      "staged_releases, locked by the publication's failing transaction"⟩,
    ⟨"discard", "the stage is a draft", .compareAndSwap, "staged_releases.state"⟩,
    ⟨"freeze", "the stage is a draft and its publication is preparing", .compareAndSwap,
      "staged_releases.state; registry_publications locked"⟩,
    ⟨"writePointers", "the stage is releasing", .lockedRow, "staged_releases"⟩,
    ⟨"commit", "the stage is releasing", .lockedRow, "staged_releases"⟩,
    ⟨"complete", "the stage is releasing and its publication is ready", .compareAndSwap,
      "staged_releases.state; a ready publication never leaves ready or retired"⟩,
    ⟨"complete", "the index has the release", .stableFact,
      "releases(registry_id, semver) is immutable once indexed"⟩,
    ⟨"prune", "the stage is not releasing and is old", .compareAndSwap,
      "staged_releases.state, updated_at"⟩ ]

/-- Every guard is backed. -/
theorem guards_backed : allBacked guards = true := by decide

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- A releasing stage's publication has not failed. -/
  releasing_alive : s.phase = some .releasing → s.publication ≠ .failed
  /-- A released stage's publication is committed and indexed. -/
  released_done : s.phase = some .released → s.publication = .ready ∧ s.indexed = true
  /-- A committed publication belongs to a stage that was frozen. -/
  ready_frozen : s.publication = .ready → s.phase ≠ some .draft ∧ s.phase ≠ some .discarded

/-- A new draft satisfies the invariant. -/
theorem Inv.initial : Inv State.initial := by
  constructor <;> simp [State.initial]

variable {tm : Timing}

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  obtain ⟨i1, i2, i3⟩ := inv
  cases e <;> simp only [Allowed] at allowed <;> constructor <;> simp only [apply] <;> grind

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (run : Star (Step tm) s t) (inv : Inv s) : Inv t := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step

/-! ## Safety -/

/-- A releasing stage stays releasing or becomes released, whatever step is
taken: after freeze the only way is forward. -/
theorem releasing_only_forward {s : State} {e : Event} (allowed : Allowed tm s e)
    (releasing : s.phase = some .releasing) :
    (apply s e).phase = some .releasing ∨ (apply s e).phase = some .released := by
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply] <;> grind

/-- No clock reading lets a releasing stage be pruned. -/
theorem releasing_never_pruned {s : State} (releasing : s.phase = some .releasing) (now : Nat) :
    ¬ Allowed tm s (.prune now) := by
  simp only [Allowed]
  grind

/-- A releasing stage's publication is never failed: the step is refused. -/
theorem releasing_publication_never_fails {s : State} (releasing : s.phase = some .releasing) :
    ¬ Allowed tm s .failPublication := by
  simp only [Allowed]
  grind

/-- A released stage's publication is committed and the index has the
release. -/
theorem released_is_public_and_indexed {s : State} (inv : Inv s)
    (released : s.phase = some .released) : s.publication = .ready ∧ s.indexed = true :=
  inv.released_done released

/-! ## Exits -/

/-- A releasing stage can always be released: finalize can be retried from
wherever it stopped. -/
theorem releasing_can_release {s : State} (inv : Inv s) (releasing : s.phase = some .releasing) :
    CanReach (Step tm) (fun t => t.phase = some .released) s := by
  have finish : ∀ u : State, u.phase = some .releasing → u.publication = .ready →
      CanReach (Step tm) (fun t => t.phase = some .released) u :=
    fun u r p => .after ⟨.index, p, rfl⟩ (.after ⟨.complete 0, ⟨r, p, rfl⟩, rfl⟩ (.now rfl))
  have commit : ∀ u : State, u.phase = some .releasing → u.publication = .writingPointers →
      CanReach (Step tm) (fun t => t.phase = some .released) u :=
    fun u r p => .after ⟨.commit, ⟨r, p⟩, rfl⟩ (finish _ r rfl)
  cases progress : s.publication with
  | preparing => exact .after ⟨.writePointers, ⟨releasing, progress⟩, rfl⟩ (commit _ releasing rfl)
  | writingPointers => exact commit s releasing progress
  | ready => exact finish s releasing progress
  | failed => exact absurd progress (inv.releasing_alive releasing)

/-- Every stage row can eventually be removed: a draft, a discarded stage, and
a released stage are pruned after the retention window, and a releasing stage
is released first. -/
theorem can_be_removed {s : State} (inv : Inv s) :
    CanReach (Step tm) (fun t => t.phase = none) s := by
  have prune : ∀ u : State,
      (u.phase = some .draft ∨ u.phase = some .discarded ∨ u.phase = some .released) →
      CanReach (Step tm) (fun t => t.phase = none) u :=
    fun u h => .after ⟨.prune (u.updated + tm.retention), ⟨h, Nat.le_refl _⟩, rfl⟩ (.now rfl)
  cases phase : s.phase with
  | none => exact .now phase
  | some p =>
    cases p with
    | draft => exact prune s (.inl phase)
    | discarded => exact prune s (.inr (.inl phase))
    | released => exact prune s (.inr (.inr phase))
    | releasing =>
      obtain ⟨t, run, released⟩ := releasing_can_release (tm := tm) inv phase
      exact .extend run (prune t (.inr (.inr released)))

/-! ## Why a releasing stage is exempt from pruning -/

/-- The guard that prunes an old stage whether it is a draft or releasing. -/
def AllowedPruning (tm : Timing) (s : State) : Event → Prop
  | .prune now =>
    (s.phase = some .draft ∨ s.phase = some .releasing) ∧ s.updated + tm.retention ≤ now
  | e => Allowed tm s e

/-- The weakened guard is decided by evaluating it. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (AllowedPruning tm s e) := by
  cases e <;> unfold AllowedPruning <;> infer_instance

/-- One step under the weakened guard. -/
def StepPruning (tm : Timing) (s t : State) : Prop :=
  ∃ e, AllowedPruning tm s e ∧ t = apply s e

/-- If pruning may delete a releasing stage, a stage whose publication was
committed, and which was only waiting for the index, is deleted after seven
days: the release is public, the stage record is gone, and it can never be
recorded as released. -/
theorem pruned_releasing_loses_release :
    ∃ s, Star (StepPruning .standard) State.initial s ∧ s.phase = none ∧
      s.publication = .ready ∧ ∀ now, ¬ AllowedPruning .standard s (.complete now) :=
  ⟨run apply State.initial [.freeze 0, .writePointers, .commit, .prune 604800],
    star_run (allowed := AllowedPruning .standard) (by decide), by decide, by decide,
    fun _ => by simp only [AllowedPruning, Allowed]; decide⟩

end Hub.Publish.Staged
