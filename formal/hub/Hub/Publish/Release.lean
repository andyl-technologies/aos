import Hub.Sql.Guard
import Hub.Publish.Run

/-!
# The release chain

A release reaches production through a chain of append-only records, each of
which proves the one before it: a **bundle** is admitted for a committed
publication, a **staging receipt** records its publication to staging, a
**qualification** records that staging passed, a **promotion** records its
publication to production, and a **channel advance** moves a channel to it.
Beside the chain, **timestamp publications** number the registry's freshness
metadata. This module specifies the records and proves the chain cannot fork,
skip, or name work that did not commit.

## Records

* `release_bundles`, `release_bundle_publications`, `release_qualifications`,
  `release_promotions`: the model keeps a bundle's progress as one stage that
  only moves forward: `admitted`, `staged`, `qualified`, `promoted`. Each
  transition inserts the row of its stage, joined to the row before.
* `release_channel_advances`: one row per advance of a channel, keyed by
  `(registry, channel, new_generation)`, with `new_generation = prior + 1`.
  The model keeps one channel's ledger, newest first.
* `release_timestamp_publications`: one row per timestamp version, keyed by
  `(registry, timestamp_version)`.

Nothing in the chain is updated or deleted. It is the history that later
checks and audits read.

## Design decisions

**An advance names the generation it extends.** The advance is accepted only
when the generation it names is the ledger's current generation, and the
primary key on the new generation makes a concurrent duplicate fail. Two
advances from one generation therefore have one winner, and the ledger is a
line with no gap.

**An advance needs a promotion.** The bundle must be promoted, which by the
stage order means it was admitted, staged, and qualified.

**A timestamp version is consumed only by a committed publication.** The
timestamp row is inserted by the transaction that commits the publication
carrying the timestamp pointer, or after it, never before. A publication that
fails therefore consumes no version, and the next timestamp is not forced to
skip a number that was never served. Recording the row first, while the
publication can still fail, burns the version: `early_timestamp_burns_version`.

## What backs each guard

`guards` lists every guard. Ledger and timestamp positions are unique keys.
Predecessor checks read rows that are never updated or deleted.

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard is backed.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `ledger_linear`: two ledger rows that extend the same generation are one
  row; the chain has no fork.
* `ledger_gap_free`: every generation up to the current one has its row.
* `ledger_promoted`: every channel advance names a promoted bundle.
* `advance_one_winner`: of two advances from one generation, the second is
  refused.
* `stage_never_regresses`: a bundle's stage only moves forward.
* `timestamps_gap_free`: timestamp versions are 1, 2, ... with no gap.
* `timestamp_committed`: every timestamp version belongs to a committed
  publication.
* `timestamp_one_winner`: of two timestamps for one version, the second is
  refused.
* `can_promote`: an admitted bundle can always be carried to promotion.
* `early_timestamp_burns_version`: a timestamp recorded before its
  publication commits leaves a version consumed by a failed publication.
-/

namespace Hub.Publish.Release

open Hub.Sql

/-! ## State -/

/-- How far a bundle is along the chain. -/
inductive Stage where
  /-- The bundle is admitted for a committed publication. -/
  | admitted
  /-- Its staging receipt is recorded. -/
  | staged
  /-- Its qualification is recorded. -/
  | qualified
  /-- Its production receipt and promotion are recorded. -/
  | promoted
  deriving DecidableEq, Repr

/-- The position of a stage in the chain. -/
def Stage.rank : Stage → Nat
  | .admitted => 1
  | .staged => 2
  | .qualified => 3
  | .promoted => 4

/-- The state of a publication, as the chain needs it. -/
inductive PubState where
  /-- Not yet committed; it can still fail. -/
  | preparing
  /-- Committed: it is or was the registry's head. -/
  | committed
  /-- Failed. -/
  | failed
  deriving DecidableEq, Repr

/-- One row of the channel advance ledger. -/
structure Advance where
  /-- `prior_generation`. -/
  prior : Nat
  /-- `new_generation`. -/
  next : Nat
  /-- The bundle the channel moved to. -/
  bundle : Nat
  deriving DecidableEq, Repr

/-- One row of the timestamp publications. -/
structure Timestamp where
  /-- `timestamp_version`. -/
  version : Nat
  /-- The publication that carries the timestamp pointer. -/
  publication : Nat
  deriving DecidableEq, Repr

/-- The release chain of one registry and one channel. -/
structure State where
  /-- Each bundle's stage; none before it is admitted. -/
  stage : Nat → Option Stage
  /-- The channel advance ledger, newest first. -/
  ledger : List Advance
  /-- The timestamp publications, newest first. -/
  timestamps : List Timestamp
  /-- The state of each publication. -/
  publication : Nat → PubState

/-- One step of one actor. -/
inductive Event where
  /-- Admit a bundle for a publication. -/
  | admit (bundle publication : Nat)
  /-- Record a bundle's staging receipt. -/
  | stage (bundle : Nat)
  /-- Record a bundle's qualification. -/
  | qualify (bundle : Nat)
  /-- Record a bundle's production receipt and promotion. -/
  | promote (bundle : Nat)
  /-- Advance the channel to a bundle, naming the generation extended. -/
  | advance (prior bundle : Nat)
  /-- Record a timestamp version for a publication. -/
  | timestamp (version publication : Nat)
  /-- A publication commits. -/
  | commitPublication (publication : Nat)
  /-- A publication fails. -/
  | failPublication (publication : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .admit b p => s.stage b = none ∧ s.publication p = .committed
  | .stage b => s.stage b = some .admitted
  | .qualify b => s.stage b = some .staged
  | .promote b => s.stage b = some .qualified
  | .advance prior b => prior = s.ledger.length ∧ s.stage b = some .promoted
  | .timestamp v p => v = s.timestamps.length + 1 ∧ s.publication p = .committed
  | .commitPublication p => s.publication p = .preparing
  | .failPublication p => s.publication p = .preparing

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- A bundle's stage replaced. -/
def setStage (s : State) (b : Nat) (stage : Stage) : Nat → Option Stage :=
  fun j => if j = b then some stage else s.stage j

/-- A publication's state replaced. -/
def setPublication (s : State) (p : Nat) (state : PubState) : Nat → PubState :=
  fun j => if j = p then state else s.publication j

/-- What a step does. Every record is an insert. -/
def apply (s : State) : Event → State
  | .admit b _ => { s with stage := setStage s b .admitted }
  | .stage b => { s with stage := setStage s b .staged }
  | .qualify b => { s with stage := setStage s b .qualified }
  | .promote b => { s with stage := setStage s b .promoted }
  | .advance prior b => { s with ledger := ⟨prior, prior + 1, b⟩ :: s.ledger }
  | .timestamp v p => { s with timestamps := ⟨v, p⟩ :: s.timestamps }
  | .commitPublication p => { s with publication := setPublication s p .committed }
  | .failPublication p => { s with publication := setPublication s p .failed }

/-- One step of the system. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- A registry with no release yet. -/
def State.initial : State :=
  { stage := fun _ => none, ledger := [], timestamps := [], publication := fun _ => .preparing }

/-- Why a step is refused. -/
inductive Refusal where
  /-- The bundle is already admitted. -/
  | bundleExists
  /-- The publication is not committed. -/
  | publicationNotCommitted
  /-- The bundle is not at the stage the record extends. -/
  | missingPredecessor
  /-- The generation named is not the ledger's current generation. -/
  | staleGeneration
  /-- The bundle is not promoted. -/
  | notPromoted
  /-- The version is not the next timestamp version. -/
  | versionNotNext
  /-- The publication is not preparing. -/
  | publicationSettled
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .admit b _ => if (s.stage b).isSome then .bundleExists else .publicationNotCommitted
  | .stage _ => .missingPredecessor
  | .qualify _ => .missingPredecessor
  | .promote _ => .missingPredecessor
  | .advance prior _ => if prior ≠ s.ledger.length then .staleGeneration else .notPromoted
  | .timestamp v _ =>
    if v ≠ s.timestamps.length + 1 then .versionNotNext else .publicationNotCommitted
  | .commitPublication _ => .publicationSettled
  | .failPublication _ => .publicationSettled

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

/-- Every guard of every transaction of the chain. -/
def guards : List GuardDecl :=
  [ ⟨"admit", "the bundle is new", .uniqueKey, "release_bundles(bundle_digest)"⟩,
    ⟨"admit", "the publication is committed", .stableFact,
      "a committed publication is never preparing or failed again"⟩,
    ⟨"stage", "the bundle is admitted and has no staging receipt", .uniqueKey,
      "release_bundle_publications(bundle_digest, environment)"⟩,
    ⟨"qualify", "the staging receipt exists and no qualification does", .uniqueKey,
      "release_qualifications(bundle_digest)"⟩,
    ⟨"promote", "the qualification exists and no promotion does", .uniqueKey,
      "release_promotions(bundle_digest)"⟩,
    ⟨"advance", "the generation named is the current one", .uniqueKey,
      "release_channel_advances(registry_id, channel, new_generation)"⟩,
    ⟨"advance", "the bundle is promoted", .stableFact, "release_promotions rows are never deleted"⟩,
    ⟨"timestamp", "the version is the next one", .uniqueKey,
      "release_timestamp_publications(registry_id, timestamp_version)"⟩,
    ⟨"timestamp", "the publication is committed", .stableFact,
      "a committed publication is never preparing or failed again"⟩ ]

/-- Every guard is backed. -/
theorem guards_backed : allBacked guards = true := by decide

/-! ## The invariant -/

/-- Whether a ledger, newest first, is a line: each row extends the
generation that the rows before it reached, by one. -/
def chained : List Advance → Prop
  | [] => True
  | a :: rest => a.prior = rest.length ∧ a.next = rest.length + 1 ∧ chained rest

/-- Whether timestamps, newest first, are numbered 1, 2, ... in order. -/
def numbered : List Timestamp → Prop
  | [] => True
  | t :: rest => t.version = rest.length + 1 ∧ numbered rest

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- The ledger is a line. -/
  ledger_chained : chained s.ledger
  /-- Every ledger row names a promoted bundle. -/
  ledger_promoted : ∀ a ∈ s.ledger, s.stage a.bundle = some .promoted
  /-- Timestamp versions are numbered in order. -/
  timestamps_numbered : numbered s.timestamps
  /-- Every timestamp row names a committed publication. -/
  timestamps_committed : ∀ t ∈ s.timestamps, s.publication t.publication = .committed

/-- A registry with no release satisfies the invariant. -/
theorem Inv.initial : Inv State.initial := by
  constructor <;> simp [State.initial, chained, numbered]

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  obtain ⟨i1, i2, i3, i4⟩ := inv
  cases e <;> simp only [Allowed] at allowed <;> constructor <;>
    simp only [apply, chained, numbered] <;> grind [setStage, setPublication]

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (run : Star Step s t) (inv : Inv s) : Inv t := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step

/-! ## The ledger is a line -/

/-- Every row of a chained ledger extends a generation below the ledger's
length. -/
theorem chained_prior_lt {l : List Advance} (line : chained l) {a : Advance} (member : a ∈ l) :
    a.prior < l.length := by
  induction l with
  | nil => cases member
  | cons head rest ih =>
    obtain ⟨hp, _, tail⟩ := line
    cases List.mem_cons.mp member with
    | inl same => simp [same, hp]
    | inr inRest => have := ih tail inRest; simp only [List.length_cons]; omega

/-- Two rows of a chained ledger that extend the same generation are the same
row. -/
theorem chained_linear {l : List Advance} (line : chained l) {a b : Advance} (ha : a ∈ l)
    (hb : b ∈ l) (same : a.prior = b.prior) : a = b := by
  induction l with
  | nil => cases ha
  | cons head rest ih =>
    obtain ⟨hp, _, tail⟩ := line
    cases List.mem_cons.mp ha with
    | inl ea =>
      cases List.mem_cons.mp hb with
      | inl eb => rw [ea, eb]
      | inr inRest => have := chained_prior_lt tail inRest; subst ea; omega
    | inr inRestA =>
      cases List.mem_cons.mp hb with
      | inl eb => have := chained_prior_lt tail inRestA; subst eb; omega
      | inr inRestB => exact ih tail inRestA inRestB

/-- Every generation below a chained ledger's length has its row. -/
theorem chained_gap_free {l : List Advance} (line : chained l) {g : Nat} (below : g < l.length) :
    ∃ a ∈ l, a.prior = g ∧ a.next = g + 1 := by
  induction l with
  | nil => simp at below
  | cons head rest ih =>
    obtain ⟨hp, hn, tail⟩ := line
    by_cases last : g = rest.length
    · exact ⟨head, List.mem_cons_self, by omega, by omega⟩
    · obtain ⟨a, member, ok⟩ := ih tail (by simp only [List.length_cons] at below; omega)
      exact ⟨a, List.mem_cons_of_mem _ member, ok⟩

/-- Two channel advances that extend the same generation are one advance: the
chain has no fork. -/
theorem ledger_linear {s : State} (inv : Inv s) {a b : Advance} (ha : a ∈ s.ledger)
    (hb : b ∈ s.ledger) (same : a.prior = b.prior) : a = b :=
  chained_linear inv.ledger_chained ha hb same

/-- Every generation up to the current one has its ledger row, extending it
by exactly one: the chain has no gap. -/
theorem ledger_gap_free {s : State} (inv : Inv s) {g : Nat} (below : g < s.ledger.length) :
    ∃ a ∈ s.ledger, a.prior = g ∧ a.next = g + 1 :=
  chained_gap_free inv.ledger_chained below

/-- Every channel advance names a promoted bundle. -/
theorem ledger_promoted {s : State} (inv : Inv s) {a : Advance} (member : a ∈ s.ledger) :
    s.stage a.bundle = some .promoted :=
  inv.ledger_promoted a member

/-- Of two advances that extend the same generation, the second is refused. -/
theorem advance_one_winner {s : State} {prior b : Nat} (first : Allowed s (.advance prior b))
    (other : Nat) : ¬ Allowed (apply s (.advance prior b)) (.advance prior other) := by
  simp only [Allowed, apply, List.length_cons] at *
  omega

/-- A bundle's stage only moves forward: no record of the chain is undone. -/
theorem stage_never_regresses {s : State} {e : Event} (allowed : Allowed s e) {b : Nat}
    {stage : Stage} (at_ : s.stage b = some stage) :
    ∃ later, (apply s e).stage b = some later ∧ stage.rank ≤ later.rank := by
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply] <;>
    grind [setStage, Stage.rank]

/-! ## Timestamps -/

/-- Timestamp versions are 1, 2, ... with no gap: the newest version is the
number of versions recorded. -/
theorem timestamps_gap_free {s : State} (inv : Inv s) {t : Timestamp} {rest : List Timestamp}
    (newest : s.timestamps = t :: rest) : t.version = s.timestamps.length := by
  have line := inv.timestamps_numbered
  rw [newest] at line ⊢
  exact line.1

/-- Every timestamp version belongs to a committed publication. -/
theorem timestamp_committed {s : State} (inv : Inv s) {t : Timestamp} (member : t ∈ s.timestamps) :
    s.publication t.publication = .committed :=
  inv.timestamps_committed t member

/-- Of two timestamps for one version, the second is refused. -/
theorem timestamp_one_winner {s : State} {v p : Nat} (first : Allowed s (.timestamp v p))
    (other : Nat) : ¬ Allowed (apply s (.timestamp v p)) (.timestamp v other) := by
  simp only [Allowed, apply, List.length_cons] at *
  omega

/-! ## Exits -/

/-- An admitted bundle can always be carried to promotion: no stage of the
chain is a dead end. -/
theorem can_promote {s : State} {b : Nat} {stage : Stage} (at_ : s.stage b = some stage) :
    CanReach Step (fun t => t.stage b = some .promoted) s := by
  have promote : ∀ u : State, u.stage b = some .qualified →
      CanReach Step (fun t => t.stage b = some .promoted) u :=
    fun u h => .after ⟨.promote b, h, rfl⟩ (.now (by simp [apply, setStage]))
  have qualify : ∀ u : State, u.stage b = some .staged →
      CanReach Step (fun t => t.stage b = some .promoted) u :=
    fun u h => .after ⟨.qualify b, h, rfl⟩ (promote _ (by simp [apply, setStage]))
  cases stage with
  | admitted => exact .after ⟨.stage b, at_, rfl⟩ (qualify _ (by simp [apply, setStage]))
  | staged => exact qualify s at_
  | qualified => exact promote s at_
  | promoted => exact .now at_

/-! ## Why the timestamp waits for the commit -/

/-- The guard that records a timestamp for a publication that has not failed,
committed or not. -/
def AllowedEarly (s : State) : Event → Prop
  | .timestamp v p => v = s.timestamps.length + 1 ∧ s.publication p ≠ .failed
  | e => Allowed s e

/-- The weakened guard is decided by evaluating it. -/
instance (s : State) (e : Event) : Decidable (AllowedEarly s e) := by
  cases e <;> unfold AllowedEarly <;> infer_instance

/-- One step under the weakened guard. -/
def StepEarly (s t : State) : Prop :=
  ∃ e, AllowedEarly s e ∧ t = apply s e

/-- With the timestamp recorded before the commit, a publication that then
fails leaves version 1 consumed: the row names a failed publication, and the
next timestamp must be version 2 although version 1 was never served. -/
theorem early_timestamp_burns_version :
    ∃ s, Star StepEarly State.initial s ∧ s.timestamps = [⟨1, 7⟩] ∧
      s.publication 7 = .failed ∧ ¬ AllowedEarly s (.timestamp 1 8) :=
  ⟨run apply State.initial [.timestamp 1 7, .failPublication 7],
    star_run (allowed := AllowedEarly) (by decide), by decide, by decide, by decide⟩

end Hub.Publish.Release
