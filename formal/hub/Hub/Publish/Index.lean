import Hub.Sql.Guard
import Hub.Publish.Run

/-!
# The registry index

The Hub answers discovery queries (packages, releases, channels, key rosters)
from an **index** that it derives from the registry's signed content. The
index is a cache of what the registry says, never a source of truth: the Hub
is a transport and an index, not a trust root. This module specifies when the
derived index may be replaced.

## The row

`registry_index` has one row per registry: a `generation`, the digest of the
derived content, the publication the content was derived from, a `state`
(`empty`, `fresh`, `pending`, `stale`, `failed`), and the **roster floor**:
the newest trust roster version the Hub has accepted for the registry.

## The rule

A builder reads the row's generation, reads the registry's surface, verifies
it, and derives a candidate. `install` replaces the index with the candidate
in one transaction that also bumps the generation. It is accepted only when
all of the following hold in that transaction.

* **The generation is the one the builder read.** This is the exclusion
  between builders: of any number of builders that started from one
  generation, on any number of replicas, one installs and the rest are
  refused. A lease that only stops two builds from starting does not give
  this, because a build that outlives its lease still commits.
* **The candidate was derived from the current head** and no publication is
  preparing or writing pointers. The builder read a surface that is not being
  changed and is not out of date.
* **Verification succeeded.** Every release tag verifies under the roster,
  and the roster is signed by the roster the Hub trusted before.
* **The roster is not older than the floor.** A validly signed but
  superseded roster is refused, so a replayed old surface cannot bring back a
  revoked key.

Nothing else changes the derived content. A build that fails marks the row
`failed`, guarded by the generation it read, and leaves the content, the
generation, and the floor alone; a build that crashes writes nothing. So the
index a reader sees is always the last one that passed verification.

## What backs each guard

`guards` lists every guard. The generation and floor checks are
compare-and-swap on the index row. The head and "no publication in progress"
checks read `registry_publication_state`, which the install transaction locks
first and which every publication transition updates.

## What is assumed

* Signature verification is a function of the bytes read; the candidate
  carries its result (`tagsVerified`, `rosterChained`).

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard is backed.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the indexed publication is never
  ahead of the head.
* `install_bumps_once`: an install raises the generation by exactly one.
* `only_install_changes_index`: every other step leaves the generation, the
  content, the indexed publication, and the roster floor as they were.
* `generation_monotone`, `floor_monotone`, `source_monotone`: the generation,
  the roster floor, and the indexed publication never go backward.
* `unverified_refused`: a candidate that fails verification or carries a
  roster below the floor is refused.
* `busy_refused`: no install while a publication is in progress.
* `two_builders_one_winner`: of two installs from one generation, the second
  is refused.
* `can_refresh`: from every state the index can be made fresh.
* `unfenced_install_goes_backward`: without the generation and head checks,
  a slow builder overwrites a newer index with an older one.
-/

namespace Hub.Publish.Index

open Hub.Sql

/-! ## State -/

/-- `registry_index.state`. -/
inductive Status where
  /-- Nothing was ever indexed. -/
  | empty
  /-- The index reflects the current head. -/
  | fresh
  /-- A publication is in progress; indexing waits. -/
  | pending
  /-- The head moved, or the surface could not be read. -/
  | stale
  /-- The last build failed verification. -/
  | failed
  deriving DecidableEq, Repr

/-- What a builder derived from one read of the registry's surface. -/
structure Candidate where
  /-- The ordinal of the publication the surface was read at. -/
  source : Nat
  /-- The digest of the derived index content. -/
  content : Nat
  /-- The trust roster version found on the surface. -/
  roster : Nat
  /-- Whether the roster is signed by the roster trusted before it. -/
  rosterChained : Bool
  /-- Whether every release tag verifies under the roster. -/
  tagsVerified : Bool
  deriving DecidableEq, Repr

/-- The index row and the two facts of the registry it depends on. -/
structure State where
  /-- `generation`. -/
  generation : Nat
  /-- `content_digest`; none before the first install. -/
  content : Option Nat
  /-- The ordinal of the publication the content was derived from. -/
  source : Nat
  /-- The newest trust roster version accepted. -/
  rosterFloor : Nat
  /-- `state`. -/
  status : Status
  /-- The ordinal of the registry's current head. -/
  head : Nat
  /-- Whether a publication is preparing or writing pointers. -/
  busy : Bool
  deriving DecidableEq, Repr

/-- One step of one actor. -/
inductive Event where
  /-- A builder installs a candidate, naming the generation it read. -/
  | install (base : Nat) (candidate : Candidate)
  /-- A builder records that its build failed, naming the generation it
  read. -/
  | markFailed (base : Nat)
  /-- A builder records that the surface could not be read. -/
  | markStale
  /-- A publication starts. -/
  | publicationBegins
  /-- The publication in progress ends, committed or not. -/
  | publicationEnds (committed : Bool)
  deriving DecidableEq, Repr

/-! ## Guards -/

/-- Whether a candidate passed verification against the Hub's roster floor. -/
def verified (s : State) (c : Candidate) : Prop :=
  c.tagsVerified = true ∧ c.rosterChained = true ∧ s.rosterFloor ≤ c.roster

/-- Verification is decided by evaluating it. -/
instance (s : State) (c : Candidate) : Decidable (verified s c) := by
  unfold verified; infer_instance

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .install base c =>
    s.generation = base ∧ s.busy = false ∧ c.source = s.head ∧ verified s c
  | .markFailed base => s.generation = base
  | .markStale => True
  | .publicationBegins => s.busy = false
  | .publicationEnds _ => s.busy = true

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (s : State) : Event → State
  | .install _ c =>
    { s with generation := s.generation + 1, content := some c.content, source := c.source,
             rosterFloor := c.roster, status := .fresh }
  | .markFailed _ => { s with status := .failed }
  | .markStale => { s with status := .stale }
  | .publicationBegins => { s with busy := true, status := .pending }
  | .publicationEnds committed =>
    { s with busy := false, head := if committed then s.head + 1 else s.head, status := .stale }

/-- One step of the system. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- A registry that was never indexed. -/
def State.initial : State :=
  { generation := 0, content := none, source := 0, rosterFloor := 0, status := .empty,
    head := 0, busy := false }

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The generation named is not the row's: another build installed first. -/
  | staleGeneration
  /-- A publication is preparing or writing pointers. -/
  | publicationInProgress
  /-- The candidate was not derived from the current head. -/
  | staleSource
  /-- A release tag does not verify under the roster. -/
  | tagUnverified
  /-- The roster is not signed by the roster trusted before it. -/
  | rosterUnchained
  /-- The roster is older than the newest roster accepted. -/
  | rosterRollback
  /-- No publication is in progress. -/
  | noPublication
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .install base c =>
    if s.generation ≠ base then .staleGeneration
    else if s.busy then .publicationInProgress
    else if c.source ≠ s.head then .staleSource
    else if ¬ c.tagsVerified then .tagUnverified
    else if ¬ c.rosterChained then .rosterUnchained else .rosterRollback
  | .markFailed _ => .staleGeneration
  | .markStale => .staleGeneration
  | .publicationBegins => .publicationInProgress
  | .publicationEnds _ => .noPublication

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

/-- Every guard of every transaction on the index row. -/
def guards : List GuardDecl :=
  [ ⟨"install", "the generation is the one the builder read", .compareAndSwap,
      "registry_index.generation"⟩,
    ⟨"install", "the roster is not below the floor", .compareAndSwap,
      "registry_index.roster_floor"⟩,
    ⟨"install", "no publication is in progress and the source is the head", .sharedGuardRow,
      "registry_publication_state, locked first and updated by every publication transition"⟩,
    ⟨"markFailed", "the generation is the one the builder read", .compareAndSwap,
      "registry_index.generation"⟩ ]

/-- Every guard is backed. -/
theorem guards_backed : allBacked guards = true := by decide

/-! ## Safety -/

/-- What holds in every reachable state: the indexed publication is not ahead
of the head. -/
def Inv (s : State) : Prop := s.source ≤ s.head

/-- A registry that was never indexed satisfies the invariant. -/
theorem Inv.initial : Inv State.initial := Nat.le_refl _

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  unfold Inv at *
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply] <;> grind

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (run : Star Step s t) (inv : Inv s) : Inv t := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step

/-- An install raises the generation by exactly one and installs exactly the
candidate. -/
theorem install_bumps_once (s : State) (base : Nat) (c : Candidate) :
    (apply s (.install base c)).generation = s.generation + 1 ∧
      (apply s (.install base c)).content = some c.content ∧
      (apply s (.install base c)).rosterFloor = c.roster := by
  simp [apply]

/-- A step that is not an install leaves the generation, the content, the
indexed publication, and the roster floor as they were: a failed, stale, or
interrupted build keeps the previous index serving. -/
theorem only_install_changes_index (s : State) {e : Event}
    (other : ∀ base c, e ≠ .install base c) :
    (apply s e).generation = s.generation ∧ (apply s e).content = s.content ∧
      (apply s e).source = s.source ∧ (apply s e).rosterFloor = s.rosterFloor := by
  cases e <;> simp_all [apply]

/-- The generation never goes backward. -/
theorem generation_monotone {s t : State} (step : Step s t) : s.generation ≤ t.generation := by
  obtain ⟨e, _, rfl⟩ := step
  cases e <;> simp [apply]

/-- The roster floor never goes backward. -/
theorem floor_monotone {s t : State} (step : Step s t) : s.rosterFloor ≤ t.rosterFloor := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e <;> simp only [Allowed, verified] at allowed <;> simp only [apply] <;> grind

/-- The publication the index was derived from never goes backward. -/
theorem source_monotone {s t : State} (inv : Inv s) (step : Step s t) : s.source ≤ t.source := by
  obtain ⟨e, allowed, rfl⟩ := step
  unfold Inv at inv
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply] <;> grind

/-- A candidate with an unverified tag, an unchained roster, or a roster
below the floor is refused. -/
theorem unverified_refused {s : State} {c : Candidate}
    (bad : c.tagsVerified = false ∨ c.rosterChained = false ∨ c.roster < s.rosterFloor)
    (base : Nat) : ¬ Allowed s (.install base c) := by
  simp only [Allowed, verified]
  grind

/-- No install while a publication is preparing or writing pointers. -/
theorem busy_refused {s : State} (busy : s.busy = true) (base : Nat) (c : Candidate) :
    ¬ Allowed s (.install base c) := by
  simp only [Allowed]
  grind

/-- Of two installs that name the same generation, the second is refused,
on whichever replica each builder ran. -/
theorem two_builders_one_winner {s : State} {base : Nat} {c : Candidate}
    (first : Allowed s (.install base c)) (c' : Candidate) :
    ¬ Allowed (apply s (.install base c)) (.install base c') := by
  simp only [Allowed, apply] at *
  omega

/-! ## Exits -/

/-- From every state the index can be made fresh: no `failed`, `stale`, or
`pending` state is a dead end. The run ends the publication in progress, if
any, and installs a verified candidate derived from the head. -/
theorem can_refresh (s : State) : CanReach Step (fun t => t.status = .fresh) s := by
  have install : ∀ u : State, u.busy = false → CanReach Step (fun t => t.status = .fresh) u :=
    fun u idle =>
      .after ⟨.install u.generation ⟨u.head, 0, u.rosterFloor, true, true⟩,
        ⟨rfl, idle, rfl, rfl, rfl, Nat.le_refl _⟩, rfl⟩ (.now rfl)
  cases busy : s.busy with
  | false => exact install s busy
  | true => exact .after ⟨.publicationEnds false, busy, rfl⟩ (install _ rfl)

/-! ## Why the generation and head checks are required -/

/-- The guard of a builder excluded only by a lease on starting a build: the
install checks verification and nothing about what the builder read. -/
def AllowedUnfenced (s : State) : Event → Prop
  | .install _ c => s.busy = false ∧ verified s c
  | e => Allowed s e

/-- The weakened guard is decided by evaluating it. -/
instance (s : State) (e : Event) : Decidable (AllowedUnfenced s e) := by
  cases e <;> unfold AllowedUnfenced <;> infer_instance

/-- One step under the weakened guard. -/
def StepUnfenced (s t : State) : Prop :=
  ∃ e, AllowedUnfenced s e ∧ t = apply s e

/-- A slow builder read the surface at head 0. A publication commits, and a
second builder installs the index of head 1. -/
def unfencedSchedule : List Event :=
  [ .publicationBegins, .publicationEnds true, .install 0 ⟨1, 20, 0, true, true⟩ ]

/-- Without the generation and head checks, the slow builder then installs
what it derived from the older head: the index goes from the content of head
1 back to the content of head 0, and the generation is bumped for it. -/
theorem unfenced_install_goes_backward :
    ∃ s t, Star StepUnfenced State.initial s ∧ StepUnfenced s t ∧
      s.source = 1 ∧ t.source = 0 ∧ t.content = some 10 :=
  ⟨run apply State.initial unfencedSchedule, _, star_run (allowed := AllowedUnfenced) (by decide),
    ⟨.install 0 ⟨0, 10, 0, true, true⟩, by decide, rfl⟩, by decide, by decide, by decide⟩

end Hub.Publish.Index
