import Hub.Publish.Release
import Hub.Publish.Refine

/-!
# Release chain history: what is stored and what may be pruned

`Hub.Publish.Release` keeps the channel advance ledger and the timestamp
publications as lists that only grow, and reads the ledger's generation and
the timestamp version off the length of those lists. A registry that
publishes for years cannot keep every row, and a counter that is "the number
of rows" stops being a counter the moment one row is deleted. This module
specifies the form the chain is stored in, with pruning, and proves that it
is the same chain.

## The stored form

* `ledger_generation` is a column on the channel row and `timestamp_version`
  a column on the registry row. An advance names the generation it extends
  and compares it with the column, in the statement that increments it; a
  timestamp names the next version and compares it the same way. Neither
  guard reads a ledger or timestamp row.
* The ledger and timestamp rows are an audit trail. The newest row of each is
  the record of the channel's current target and of the current timestamp.
* **Pins.** Some older rows are still referred to from elsewhere: a channel
  floor names the generation that set it, a retained release snapshot names
  the generation that published it, a recovery in progress names the
  timestamp version it is restoring. `Pins` lists those generations and
  versions; the module is parametrized by it.

## The prune rule

A ledger row may be deleted when its `new_generation` is not the channel
row's `ledger_generation` (it is not the newest row) and is not pinned. A
timestamp row may be deleted when its version is not the registry's
`timestamp_version` and is not pinned. Nothing else is required, because no
guard of the chain reads a row.

## Why this is the same chain

`Refines` relates a stored state to a state of `Hub.Publish.Release` that
never pruned anything: the same stages and publication states, the counters
equal to the full lists' lengths, and the retained rows a sublist of the full
lists with the same newest row. Every stored step is matched by a step of the
unpruned chain or, for a prune, by no step at all (`simulates`). So every
stored step gets the verdict the unpruned chain gives (`chain_allowed_iff`),
and every invariant of the unpruned chain holds of the full state a reachable
stored state refines (`reachable_refines`): retained ledger rows name
promoted bundles, retained timestamps name committed publications, and two
retained rows never extend one generation.

## What backs each guard

`guards` lists them. The counter comparisons are compare-and-swap on the row
that holds the counter. A prune deletes under that same row's lock, so "not
the newest" cannot be invalidated by a concurrent advance, and reads the pin
set under one guard row that every transaction adding a pin locks first.

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard of every transaction is backed.
* `Wf.initial`, `Wf.step`, `Wf.reach`: the newest retained row carries the
  counter's value, in every reachable state.
* `head_filter`: filtering keeps the first row when the first row passes.
* `chain_allowed_iff`: a chain step is allowed in a stored state exactly when
  it is allowed in the unpruned state it refines.
* `Refines.initial`, `Refines.chain`: the relation holds initially and is
  kept by every chain step.
* `simulates`: every stored step is matched by a run of the unpruned chain; a
  prune is matched by no step.
* `reachable_refines`: every reachable stored state refines a reachable
  unpruned state, which satisfies the chain's invariant.
* `retained_rows_promoted`, `retained_timestamps_committed`,
  `retained_ledger_linear`: the unpruned chain's guarantees, read off the
  retained rows.
* `prune_keeps_verdicts`: a prune changes the verdict of no chain step.
* `prune_ledger_keeps_newest`, `prune_timestamp_keeps_newest`: a prune never
  removes the newest row.
* `prune_ledger_keeps_pinned`, `prune_timestamp_keeps_pinned`: a prune never
  removes a pinned row.
* `prune_ledger_removes_only_named`, `prune_timestamp_removes_only_named`: a
  prune removes only rows of the generation or version it names.
* `prune_keeps_counters`: a prune changes neither counter.
* `unpinned_ledger_row_can_be_pruned`, `unpinned_timestamp_can_be_pruned`:
  every row that is neither the newest nor pinned can be removed.
* `can_prune_ledger_rows`, `can_prune_timestamp_rows`: pruning each listed
  generation or version in turn leaves only the newest and the pinned among
  them.
* `ledger_can_be_pruned_to_pins`, `timestamps_can_be_pruned_to_pins`: the
  retained rows can always be reduced to the newest and the pinned ones.
* `length_counter_reuses_generation`: counterexample; with the generation
  read off the number of retained rows, a prune makes the next advance write
  a second row for a generation already used, naming another bundle.
* `length_counter_with_key_wedges`: counterexample; with the ledger's unique
  key added to that design, the same prune leaves a channel that no advance
  can ever move.
-/

namespace Hub.Publish.History

open Hub.Sql
open Hub.Publish.Release (Advance Timestamp Stage PubState)

/-! ## State -/

/-- The generations and versions something outside the chain still refers
to. -/
structure Pins where
  /-- Pinned ledger rows, by `new_generation`: those a channel floor, a
  retained release snapshot, or a recovery in progress names. -/
  ledger : List Nat
  /-- Pinned timestamp rows, by `timestamp_version`. -/
  timestamps : List Nat
  deriving DecidableEq, Repr

/-- The release chain of one registry and one channel as it is stored. -/
structure Stored where
  /-- Each bundle's stage; none before it is admitted. -/
  stage : Nat → Option Stage
  /-- The state of each publication. -/
  publication : Nat → PubState
  /-- `ledger_generation` on the channel row: the number of advances ever
  made. -/
  generation : Nat
  /-- The retained ledger rows, newest first. -/
  ledger : List Advance
  /-- `timestamp_version` on the registry row: the number of timestamps ever
  recorded. -/
  version : Nat
  /-- The retained timestamp rows, newest first. -/
  timestamps : List Timestamp

/-- One step of one actor. -/
inductive Event where
  /-- A step of the release chain. -/
  | chain (e : Release.Event)
  /-- Retention deletes the ledger row with this `new_generation`. -/
  | pruneLedger (generation : Nat)
  /-- Retention deletes the timestamp row with this version. -/
  | pruneTimestamp (version : Nat)
  deriving DecidableEq, Repr

/-! ## Guards -/

/-- When a step of the chain may happen. The same conditions as
`Hub.Publish.Release.Allowed`, with the two positions read from the counters
instead of from the rows. -/
def chainAllowed (s : Stored) : Release.Event → Prop
  | .admit b p => s.stage b = none ∧ s.publication p = .committed
  | .stage b => s.stage b = some .admitted
  | .qualify b => s.stage b = some .staged
  | .promote b => s.stage b = some .qualified
  | .advance prior b => prior = s.generation ∧ s.stage b = some .promoted
  | .timestamp v p => v = s.version + 1 ∧ s.publication p = .committed
  | .commitPublication p => s.publication p = .preparing
  | .failPublication p => s.publication p = .preparing

/-- Whether a chain step is allowed is decided by evaluating its guard. -/
instance (s : Stored) (e : Release.Event) : Decidable (chainAllowed s e) := by
  cases e <;> unfold chainAllowed <;> infer_instance

/-- When a step may happen. A row may be pruned when it exists, is not the
newest (its number is not the counter's value), and is not pinned. -/
def Allowed (pins : Pins) (s : Stored) : Event → Prop
  | .chain e => chainAllowed s e
  | .pruneLedger g => (∃ a ∈ s.ledger, a.next = g) ∧ g ≠ s.generation ∧ g ∉ pins.ledger
  | .pruneTimestamp v =>
    (∃ t ∈ s.timestamps, t.version = v) ∧ v ≠ s.version ∧ v ∉ pins.timestamps

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (pins : Pins) (s : Stored) (e : Event) : Decidable (Allowed pins s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-! ## Effects -/

/-- What a step of the chain does. An advance and a timestamp insert their
row and increment their counter in one statement. -/
def chainApply (s : Stored) : Release.Event → Stored
  | .admit b _ => { s with stage := fun j => if j = b then some .admitted else s.stage j }
  | .stage b => { s with stage := fun j => if j = b then some .staged else s.stage j }
  | .qualify b => { s with stage := fun j => if j = b then some .qualified else s.stage j }
  | .promote b => { s with stage := fun j => if j = b then some .promoted else s.stage j }
  | .advance prior b =>
    { s with generation := s.generation + 1, ledger := ⟨prior, prior + 1, b⟩ :: s.ledger }
  | .timestamp v p => { s with version := s.version + 1, timestamps := ⟨v, p⟩ :: s.timestamps }
  | .commitPublication p =>
    { s with publication := fun j => if j = p then .committed else s.publication j }
  | .failPublication p =>
    { s with publication := fun j => if j = p then .failed else s.publication j }

/-- What a step does. A prune deletes the rows of one generation or version
and touches nothing else. -/
def apply (s : Stored) : Event → Stored
  | .chain e => chainApply s e
  | .pruneLedger g => { s with ledger := s.ledger.filter fun a => decide (a.next ≠ g) }
  | .pruneTimestamp v =>
    { s with timestamps := s.timestamps.filter fun t => decide (t.version ≠ v) }

/-- One step of the system. -/
def Step (pins : Pins) (s t : Stored) : Prop :=
  ∃ e, Allowed pins s e ∧ t = apply s e

/-- A registry with no release yet. -/
def Stored.initial : Stored :=
  { stage := fun _ => none, publication := fun _ => .preparing, generation := 0, ledger := [],
    version := 0, timestamps := [] }

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The bundle is already admitted. -/
  | bundleExists
  /-- The publication is not committed. -/
  | publicationNotCommitted
  /-- The bundle is not at the stage the record extends. -/
  | missingPredecessor
  /-- The generation named is not the channel row's `ledger_generation`. -/
  | staleGeneration
  /-- The bundle is not promoted. -/
  | notPromoted
  /-- The version is not the registry's `timestamp_version` plus one. -/
  | versionNotNext
  /-- The publication is not preparing. -/
  | publicationSettled
  /-- No retained row has the generation or version named. -/
  | noSuchRow
  /-- The row is the newest: the record of the current target or timestamp. -/
  | newestRow
  /-- The row is pinned. -/
  | pinned
  deriving DecidableEq, Repr

/-- The reason a refused chain step is refused: the first condition that
fails. -/
def chainReason (s : Stored) : Release.Event → Refusal
  | .admit b _ => if (s.stage b).isSome then .bundleExists else .publicationNotCommitted
  | .stage _ => .missingPredecessor
  | .qualify _ => .missingPredecessor
  | .promote _ => .missingPredecessor
  | .advance prior _ => if prior ≠ s.generation then .staleGeneration else .notPromoted
  | .timestamp v _ => if v ≠ s.version + 1 then .versionNotNext else .publicationNotCommitted
  | .commitPublication _ => .publicationSettled
  | .failPublication _ => .publicationSettled

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : Stored) : Event → Refusal
  | .chain e => chainReason s e
  | .pruneLedger g =>
    if ¬ ∃ a ∈ s.ledger, a.next = g then .noSuchRow
    else if g = s.generation then .newestRow else .pinned
  | .pruneTimestamp v =>
    if ¬ ∃ t ∈ s.timestamps, t.version = v then .noSuchRow
    else if v = s.version then .newestRow else .pinned

/-- Decides whether a step is allowed, and says why not. -/
def check (pins : Pins) : Stored → Event → Except Refusal Unit :=
  checkWith (Allowed pins) reason

/-- The executable decision accepts exactly the allowed steps. -/
theorem check_iff {pins : Pins} {s : Stored} {e : Event} :
    check pins s e = .ok () ↔ Allowed pins s e :=
  checkWith_iff

/-- Replays steps, recording a verdict for each. A refused step changes
nothing. -/
def trace (pins : Pins) : Stored → List Event → List (Except Refusal Unit) × Stored :=
  traceWith (check pins) apply

/-- Every guard of every transaction of the stored chain. -/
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
    ⟨"advance", "the generation named is the current one", .compareAndSwap,
      "channels.ledger_generation, incremented by the same statement"⟩,
    ⟨"advance", "the bundle is promoted", .stableFact, "release_promotions rows are never deleted"⟩,
    ⟨"timestamp", "the version is the next one", .compareAndSwap,
      "registry_publication_state.timestamp_version, incremented by the same statement"⟩,
    ⟨"timestamp", "the publication is committed", .stableFact,
      "a committed publication is never preparing or failed again"⟩,
    ⟨"pruneLedger", "the row is not the newest", .lockedRow,
      "channels.ledger_generation, locked before the delete"⟩,
    ⟨"pruneLedger", "the row is not pinned", .sharedGuardRow,
      "channels: every transaction that pins a generation locks the channel row first"⟩,
    ⟨"pruneTimestamp", "the row is not the newest", .lockedRow,
      "registry_publication_state.timestamp_version, locked before the delete"⟩,
    ⟨"pruneTimestamp", "the row is not pinned", .sharedGuardRow,
      "registry_publication_state: every transaction that pins a version locks it first"⟩ ]

/-- Every guard is backed. -/
theorem guards_backed : allBacked guards = true := by decide

/-! ## The newest row carries the counter -/

/-- What holds of every reachable stored state by itself: the newest retained
row of each kind carries the counter's value. This is what makes "its number
is not the counter's value" mean "it is not the newest row". -/
structure Wf (s : Stored) : Prop where
  /-- The newest retained ledger row reached the current generation. -/
  newest_generation : ∀ a, s.ledger.head? = some a → a.next = s.generation
  /-- The newest retained timestamp row has the current version. -/
  newest_version : ∀ t, s.timestamps.head? = some t → t.version = s.version

/-- Filtering keeps the first row when the first row passes. -/
theorem head_filter {τ : Type} {l : List τ} {keep : τ → Bool} {a : τ} (first : l.head? = some a)
    (passes : keep a = true) : (l.filter keep).head? = some a := by
  cases l with
  | nil => cases first
  | cons b rest =>
    simp only [List.head?_cons, Option.some.injEq] at first
    subst first
    simp [List.filter, passes]

/-- A registry with no release is well formed. -/
theorem Wf.initial : Wf Stored.initial :=
  ⟨fun _ h => by simp [Stored.initial] at h, fun _ h => by simp [Stored.initial] at h⟩

/-- Every step keeps the newest rows carrying the counters. -/
theorem Wf.step {pins : Pins} {s t : Stored} (wf : Wf s) (step : Step pins s t) : Wf t := by
  obtain ⟨e, allowed, rfl⟩ := step
  obtain ⟨w1, w2⟩ := wf
  cases e with
  | chain e =>
    cases e <;> simp only [Allowed, chainAllowed] at allowed <;> constructor <;>
      simp only [apply, chainApply] <;> grind
  | pruneLedger g =>
    simp only [Allowed] at allowed
    refine ⟨fun a first => ?_, w2⟩
    cases ledger : s.ledger with
    | nil => simp [apply, ledger] at first
    | cons b rest =>
      have newest := w1 b (by rw [ledger]; rfl)
      have kept : decide (b.next ≠ g) = true := by
        simp only [decide_eq_true_eq]
        omega
      have := head_filter (l := s.ledger) (keep := fun a => decide (a.next ≠ g))
        (by rw [ledger]; rfl) kept
      simp only [apply] at first
      rw [this] at first
      cases first
      exact newest
  | pruneTimestamp v =>
    simp only [Allowed] at allowed
    refine ⟨w1, fun a first => ?_⟩
    cases rows : s.timestamps with
    | nil => simp [apply, rows] at first
    | cons b rest =>
      have newest := w2 b (by rw [rows]; rfl)
      have kept : decide (b.version ≠ v) = true := by
        simp only [decide_eq_true_eq]
        omega
      have := head_filter (l := s.timestamps) (keep := fun t => decide (t.version ≠ v))
        (by rw [rows]; rfl) kept
      simp only [apply] at first
      rw [this] at first
      cases first
      exact newest

/-- The newest rows carry the counters in every reachable state. -/
theorem Wf.reach {pins : Pins} {s t : Stored} (run : Star (Step pins) s t) (wf : Wf s) : Wf t :=
  Star.invariant (inv := Wf) (fun _ _ w st => w.step st) run wf

/-! ## The stored chain is the unpruned chain -/

/-- A stored state is a pruned form of a state of `Hub.Publish.Release`. -/
structure Refines (s : Stored) (full : Release.State) : Prop where
  /-- The stages are the same. -/
  stage : s.stage = full.stage
  /-- The publication states are the same. -/
  publication : s.publication = full.publication
  /-- The generation counter is the number of advances ever made. -/
  generation : s.generation = full.ledger.length
  /-- The version counter is the number of timestamps ever recorded. -/
  version : s.version = full.timestamps.length
  /-- The retained ledger rows are rows of the full ledger, in order. -/
  ledger_kept : s.ledger.Sublist full.ledger
  /-- The retained timestamp rows are rows of the full list, in order. -/
  timestamps_kept : s.timestamps.Sublist full.timestamps
  /-- The newest ledger row is retained. -/
  ledger_newest : s.ledger.head? = full.ledger.head?
  /-- The newest timestamp row is retained. -/
  timestamps_newest : s.timestamps.head? = full.timestamps.head?

/-- A chain step is allowed in a stored state exactly when it is allowed in
the unpruned state it refines: pruning changes no verdict. -/
theorem chain_allowed_iff {s : Stored} {full : Release.State} (rel : Refines s full)
    (e : Release.Event) : chainAllowed s e ↔ Release.Allowed full e := by
  cases e <;>
    simp only [chainAllowed, Release.Allowed, rel.stage, rel.publication, rel.generation,
      rel.version]

/-- An empty stored chain refines the empty chain. -/
theorem Refines.initial : Refines Stored.initial Release.State.initial :=
  ⟨rfl, rfl, rfl, rfl, .slnil, .slnil, rfl, rfl⟩

/-- A chain step taken in both states keeps them related. -/
theorem Refines.chain {s : Stored} {full : Release.State} (rel : Refines s full)
    {e : Release.Event} (allowed : chainAllowed s e) :
    Refines (chainApply s e) (Release.apply full e) := by
  obtain ⟨r1, r2, r3, r4, r5, r6, r7, r8⟩ := rel
  cases e with
  | admit b p =>
    exact ⟨by simp only [chainApply, Release.apply, r1]; rfl, r2, r3, r4, r5, r6, r7, r8⟩
  | stage b =>
    exact ⟨by simp only [chainApply, Release.apply, r1]; rfl, r2, r3, r4, r5, r6, r7, r8⟩
  | qualify b =>
    exact ⟨by simp only [chainApply, Release.apply, r1]; rfl, r2, r3, r4, r5, r6, r7, r8⟩
  | promote b =>
    exact ⟨by simp only [chainApply, Release.apply, r1]; rfl, r2, r3, r4, r5, r6, r7, r8⟩
  | advance prior b =>
    refine ⟨r1, r2, ?_, r4, ?_, r6, rfl, r8⟩
    · simp only [chainApply, Release.apply, List.length_cons, r3]
    · exact .cons_cons _ r5
  | timestamp v p =>
    refine ⟨r1, r2, r3, ?_, r5, ?_, r7, rfl⟩
    · simp only [chainApply, Release.apply, List.length_cons, r4]
    · exact .cons_cons _ r6
  | commitPublication p =>
    exact ⟨r1, by simp only [chainApply, Release.apply, r2]; rfl, r3, r4, r5, r6, r7, r8⟩
  | failPublication p =>
    exact ⟨r1, by simp only [chainApply, Release.apply, r2]; rfl, r3, r4, r5, r6, r7, r8⟩

/-- The stored chain is simulated by the unpruned chain: a chain step is
matched by the same step, and a prune by no step at all. -/
theorem simulates (pins : Pins) :
    Simulates (Step pins) Release.Step (fun s full => Wf s ∧ Refines s full) := by
  intro s t full related step
  obtain ⟨wf, rel⟩ := related
  have wfT : Wf t := wf.step step
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | chain e =>
    simp only [Allowed] at allowed
    exact ⟨Release.apply full e, .single ⟨e, (chain_allowed_iff rel e).mp allowed, rfl⟩, wfT,
      rel.chain allowed⟩
  | pruneLedger g =>
    simp only [Allowed] at allowed
    refine ⟨full, .refl full, wfT, ?_⟩
    obtain ⟨r1, r2, r3, r4, r5, r6, r7, r8⟩ := rel
    refine ⟨r1, r2, r3, r4, List.Sublist.trans List.filter_sublist r5, r6, ?_, r8⟩
    cases ledger : s.ledger with
    | nil => simp only [apply, ledger, List.filter_nil]; rw [← r7, ledger]
    | cons b rest =>
      have newest := wf.newest_generation b (by rw [ledger]; rfl)
      have kept : decide (b.next ≠ g) = true := by
        simp only [decide_eq_true_eq]
        omega
      have := head_filter (l := s.ledger) (keep := fun a => decide (a.next ≠ g))
        (by rw [ledger]; rfl) kept
      rw [ledger] at this
      simp only [apply, ledger]
      rw [this, ← r7, ledger]
      rfl
  | pruneTimestamp v =>
    simp only [Allowed] at allowed
    refine ⟨full, .refl full, wfT, ?_⟩
    obtain ⟨r1, r2, r3, r4, r5, r6, r7, r8⟩ := rel
    refine ⟨r1, r2, r3, r4, r5, List.Sublist.trans List.filter_sublist r6, r7, ?_⟩
    cases rows : s.timestamps with
    | nil => simp only [apply, rows, List.filter_nil]; rw [← r8, rows]
    | cons b rest =>
      have newest := wf.newest_version b (by rw [rows]; rfl)
      have kept : decide (b.version ≠ v) = true := by
        simp only [decide_eq_true_eq]
        omega
      have := head_filter (l := s.timestamps) (keep := fun t => decide (t.version ≠ v))
        (by rw [rows]; rfl) kept
      rw [rows] at this
      simp only [apply, rows]
      rw [this, ← r8, rows]
      rfl

/-- Every reachable stored state refines a reachable state of the unpruned
chain, which satisfies that chain's invariant. Every theorem of
`Hub.Publish.Release` about reachable states therefore speaks about the
stored chain. -/
theorem reachable_refines {pins : Pins} {s : Stored} (run : Star (Step pins) Stored.initial s) :
    ∃ full, Star Release.Step Release.State.initial full ∧ Refines s full ∧ Release.Inv full := by
  obtain ⟨full, runFull, ⟨_, rel⟩, inv⟩ :=
    (simulates pins).transport (inv := Release.Inv) (fun _ _ i st => i.step st) run
      ⟨Wf.initial, Refines.initial⟩ Release.Inv.initial
  exact ⟨full, runFull, rel, inv⟩

/-- Every retained ledger row names a promoted bundle. -/
theorem retained_rows_promoted {pins : Pins} {s : Stored}
    (run : Star (Step pins) Stored.initial s) {a : Advance} (retained : a ∈ s.ledger) :
    s.stage a.bundle = some .promoted := by
  obtain ⟨full, _, rel, inv⟩ := reachable_refines run
  rw [rel.stage]
  exact Release.ledger_promoted inv (rel.ledger_kept.subset retained)

/-- Every retained timestamp row names a committed publication. -/
theorem retained_timestamps_committed {pins : Pins} {s : Stored}
    (run : Star (Step pins) Stored.initial s) {t : Timestamp} (retained : t ∈ s.timestamps) :
    s.publication t.publication = .committed := by
  obtain ⟨full, _, rel, inv⟩ := reachable_refines run
  rw [rel.publication]
  exact Release.timestamp_committed inv (rel.timestamps_kept.subset retained)

/-- Two retained ledger rows that extend one generation are one row: pruning
never makes the retained ledger fork. -/
theorem retained_ledger_linear {pins : Pins} {s : Stored}
    (run : Star (Step pins) Stored.initial s) {a b : Advance} (ha : a ∈ s.ledger)
    (hb : b ∈ s.ledger) (same : a.prior = b.prior) : a = b := by
  obtain ⟨full, _, rel, inv⟩ := reachable_refines run
  exact Release.ledger_linear inv (rel.ledger_kept.subset ha) (rel.ledger_kept.subset hb) same

/-! ## What a prune keeps -/

/-- A prune changes neither counter, no stage, and no publication state. -/
theorem prune_keeps_counters (s : Stored) (n : Nat) :
    (apply s (.pruneLedger n)).generation = s.generation ∧
      (apply s (.pruneLedger n)).version = s.version ∧
      (apply s (.pruneTimestamp n)).generation = s.generation ∧
      (apply s (.pruneTimestamp n)).version = s.version :=
  ⟨rfl, rfl, rfl, rfl⟩

/-- A prune changes the verdict of no chain step: what was allowed stays
allowed and what was refused stays refused. -/
theorem prune_keeps_verdicts (s : Stored) (n : Nat) (e : Release.Event) :
    (chainAllowed (apply s (.pruneLedger n)) e ↔ chainAllowed s e) ∧
      (chainAllowed (apply s (.pruneTimestamp n)) e ↔ chainAllowed s e) := by
  cases e <;> exact ⟨Iff.rfl, Iff.rfl⟩

/-- An allowed ledger prune never removes the newest ledger row. -/
theorem prune_ledger_keeps_newest {pins : Pins} {s : Stored} (wf : Wf s) {g : Nat}
    (allowed : Allowed pins s (.pruneLedger g)) :
    (apply s (.pruneLedger g)).ledger.head? = s.ledger.head? := by
  simp only [Allowed] at allowed
  cases ledger : s.ledger with
  | nil => simp [apply, ledger]
  | cons b rest =>
    have newest := wf.newest_generation b (by rw [ledger]; rfl)
    have kept : decide (b.next ≠ g) = true := by
      simp only [decide_eq_true_eq]
      omega
    have := head_filter (l := s.ledger) (keep := fun a => decide (a.next ≠ g))
      (by rw [ledger]; rfl) kept
    rw [ledger] at this
    simp only [apply, ledger]
    rw [this]
    rfl

/-- An allowed timestamp prune never removes the newest timestamp row. -/
theorem prune_timestamp_keeps_newest {pins : Pins} {s : Stored} (wf : Wf s) {v : Nat}
    (allowed : Allowed pins s (.pruneTimestamp v)) :
    (apply s (.pruneTimestamp v)).timestamps.head? = s.timestamps.head? := by
  simp only [Allowed] at allowed
  cases rows : s.timestamps with
  | nil => simp [apply, rows]
  | cons b rest =>
    have newest := wf.newest_version b (by rw [rows]; rfl)
    have kept : decide (b.version ≠ v) = true := by
      simp only [decide_eq_true_eq]
      omega
    have := head_filter (l := s.timestamps) (keep := fun t => decide (t.version ≠ v))
      (by rw [rows]; rfl) kept
    rw [rows] at this
    simp only [apply, rows]
    rw [this]
    rfl

/-- A ledger prune removes only rows of the generation it names. -/
theorem prune_ledger_removes_only_named {s : Stored} {a : Advance} (retained : a ∈ s.ledger)
    {g : Nat} (other : a.next ≠ g) : a ∈ (apply s (.pruneLedger g)).ledger := by
  simp only [apply, List.mem_filter, decide_eq_true_eq]
  exact ⟨retained, other⟩

/-- A timestamp prune removes only rows of the version it names. -/
theorem prune_timestamp_removes_only_named {s : Stored} {t : Timestamp}
    (retained : t ∈ s.timestamps) {v : Nat} (other : t.version ≠ v) :
    t ∈ (apply s (.pruneTimestamp v)).timestamps := by
  simp only [apply, List.mem_filter, decide_eq_true_eq]
  exact ⟨retained, other⟩

/-- An allowed ledger prune never removes a pinned row: a generation that a
channel floor, a retained release snapshot, or a recovery names stays. -/
theorem prune_ledger_keeps_pinned {pins : Pins} {s : Stored} {a : Advance}
    (retained : a ∈ s.ledger) (pinned : a.next ∈ pins.ledger) {g : Nat}
    (allowed : Allowed pins s (.pruneLedger g)) : a ∈ (apply s (.pruneLedger g)).ledger := by
  simp only [Allowed] at allowed
  exact prune_ledger_removes_only_named retained (fun same => allowed.2.2 (same ▸ pinned))

/-- An allowed timestamp prune never removes a pinned row. -/
theorem prune_timestamp_keeps_pinned {pins : Pins} {s : Stored} {t : Timestamp}
    (retained : t ∈ s.timestamps) (pinned : t.version ∈ pins.timestamps) {v : Nat}
    (allowed : Allowed pins s (.pruneTimestamp v)) :
    t ∈ (apply s (.pruneTimestamp v)).timestamps := by
  simp only [Allowed] at allowed
  exact prune_timestamp_removes_only_named retained (fun same => allowed.2.2 (same ▸ pinned))

/-! ## Retained history is bounded -/

/-- Every ledger row that is neither the newest nor pinned can be removed. -/
theorem unpinned_ledger_row_can_be_pruned {pins : Pins} {s : Stored} {a : Advance}
    (retained : a ∈ s.ledger) (older : a.next ≠ s.generation) (free : a.next ∉ pins.ledger) :
    CanReach (Step pins) (fun t => ∀ b ∈ t.ledger, b.next ≠ a.next) s := by
  refine .after ⟨.pruneLedger a.next, ⟨⟨a, retained, rfl⟩, older, free⟩, rfl⟩ (.now ?_)
  intro b member
  simp only [apply, List.mem_filter, decide_eq_true_eq] at member
  exact member.2

/-- Every timestamp row that is neither the newest nor pinned can be
removed. -/
theorem unpinned_timestamp_can_be_pruned {pins : Pins} {s : Stored} {t : Timestamp}
    (retained : t ∈ s.timestamps) (older : t.version ≠ s.version)
    (free : t.version ∉ pins.timestamps) :
    CanReach (Step pins) (fun u => ∀ b ∈ u.timestamps, b.version ≠ t.version) s := by
  refine .after ⟨.pruneTimestamp t.version, ⟨⟨t, retained, rfl⟩, older, free⟩, rfl⟩ (.now ?_)
  intro b member
  simp only [apply, List.mem_filter, decide_eq_true_eq] at member
  exact member.2

/-- Pruning each listed generation in turn leaves, among the rows of those
generations, only the newest and the pinned. -/
theorem can_prune_ledger_rows (pins : Pins) (generations : List Nat) :
    ∀ s : Stored, ∃ t, Star (Step pins) s t ∧ t.generation = s.generation ∧
      (∀ a ∈ t.ledger, a ∈ s.ledger) ∧
      ∀ a ∈ t.ledger, a.next ∈ generations → a.next = s.generation ∨ a.next ∈ pins.ledger := by
  induction generations with
  | nil => exact fun s => ⟨s, .refl s, rfl, fun _ h => h, by simp⟩
  | cons g rest ih =>
    intro s
    by_cases allowed : Allowed pins s (.pruneLedger g)
    · obtain ⟨t, run, generation, subset, done⟩ := ih (apply s (.pruneLedger g))
      have inS : ∀ a ∈ t.ledger, a ∈ s.ledger ∧ a.next ≠ g := by
        intro a member
        have := subset a member
        simp only [apply, List.mem_filter, decide_eq_true_eq] at this
        exact this
      refine ⟨t, .head ⟨_, allowed, rfl⟩ run, generation, fun a m => (inS a m).1, ?_⟩
      intro a member listed
      rcases List.mem_cons.mp listed with same | inRest
      · exact absurd same (inS a member).2
      · exact done a member inRest
    · obtain ⟨t, run, generation, subset, done⟩ := ih s
      refine ⟨t, run, generation, subset, ?_⟩
      intro a member listed
      rcases List.mem_cons.mp listed with same | inRest
      · simp only [Allowed] at allowed
        have exists_ : ∃ b ∈ s.ledger, b.next = g := ⟨a, subset a member, same⟩
        rw [same]
        by_cases newest : g = s.generation
        · exact .inl newest
        · by_cases pinned : g ∈ pins.ledger
          · exact .inr pinned
          · exact absurd ⟨exists_, newest, pinned⟩ allowed
      · exact done a member inRest

/-- The retained ledger can always be reduced to the newest row and the
pinned rows: retained history is bounded by the pins plus one. -/
theorem ledger_can_be_pruned_to_pins (pins : Pins) (s : Stored) :
    CanReach (Step pins)
      (fun t => ∀ a ∈ t.ledger, a.next = t.generation ∨ a.next ∈ pins.ledger) s := by
  obtain ⟨t, run, generation, subset, done⟩ :=
    can_prune_ledger_rows pins (s.ledger.map (·.next)) s
  refine ⟨t, run, fun a member => ?_⟩
  rw [generation]
  exact done a member (List.mem_map.mpr ⟨a, subset a member, rfl⟩)

/-- Pruning each listed version in turn leaves, among the rows of those
versions, only the newest and the pinned. -/
theorem can_prune_timestamp_rows (pins : Pins) (versions : List Nat) :
    ∀ s : Stored, ∃ t, Star (Step pins) s t ∧ t.version = s.version ∧
      (∀ a ∈ t.timestamps, a ∈ s.timestamps) ∧
      ∀ a ∈ t.timestamps, a.version ∈ versions →
        a.version = s.version ∨ a.version ∈ pins.timestamps := by
  induction versions with
  | nil => exact fun s => ⟨s, .refl s, rfl, fun _ h => h, by simp⟩
  | cons v rest ih =>
    intro s
    by_cases allowed : Allowed pins s (.pruneTimestamp v)
    · obtain ⟨t, run, version, subset, done⟩ := ih (apply s (.pruneTimestamp v))
      have inS : ∀ a ∈ t.timestamps, a ∈ s.timestamps ∧ a.version ≠ v := by
        intro a member
        have := subset a member
        simp only [apply, List.mem_filter, decide_eq_true_eq] at this
        exact this
      refine ⟨t, .head ⟨_, allowed, rfl⟩ run, version, fun a m => (inS a m).1, ?_⟩
      intro a member listed
      rcases List.mem_cons.mp listed with same | inRest
      · exact absurd same (inS a member).2
      · exact done a member inRest
    · obtain ⟨t, run, version, subset, done⟩ := ih s
      refine ⟨t, run, version, subset, ?_⟩
      intro a member listed
      rcases List.mem_cons.mp listed with same | inRest
      · simp only [Allowed] at allowed
        have exists_ : ∃ b ∈ s.timestamps, b.version = v := ⟨a, subset a member, same⟩
        rw [same]
        by_cases newest : v = s.version
        · exact .inl newest
        · by_cases pinned : v ∈ pins.timestamps
          · exact .inr pinned
          · exact absurd ⟨exists_, newest, pinned⟩ allowed
      · exact done a member inRest

/-- The retained timestamps can always be reduced to the newest row and the
pinned rows. -/
theorem timestamps_can_be_pruned_to_pins (pins : Pins) (s : Stored) :
    CanReach (Step pins)
      (fun t => ∀ a ∈ t.timestamps, a.version = t.version ∨ a.version ∈ pins.timestamps) s := by
  obtain ⟨t, run, version, subset, done⟩ :=
    can_prune_timestamp_rows pins (s.timestamps.map (·.version)) s
  refine ⟨t, run, fun a member => ?_⟩
  rw [version]
  exact done a member (List.mem_map.mpr ⟨a, subset a member, rfl⟩)

/-! ## A counter that is the number of rows -/

/-- The guard when the generation is read off the retained rows: an advance
names the number of ledger rows, and a row may be pruned when it is not the
newest. With `keyed`, the insert also fails when a retained row already has
the new generation, as the ledger's unique key would make it. -/
def AllowedByLength (keyed : Bool) (s : Stored) : Event → Prop
  | .chain (.advance prior b) =>
    prior = s.ledger.length ∧ s.stage b = some .promoted ∧
      (keyed = true → ∀ a ∈ s.ledger, a.next ≠ prior + 1)
  | .chain e => chainAllowed s e
  | .pruneLedger g => (∃ a ∈ s.ledger, a.next = g) ∧ g ≠ s.ledger.length
  | .pruneTimestamp v => (∃ t ∈ s.timestamps, t.version = v) ∧ v ≠ s.timestamps.length

/-- The weakened guard is decided by evaluating it. -/
instance (keyed : Bool) (s : Stored) (e : Event) : Decidable (AllowedByLength keyed s e) := by
  cases e with
  | chain e => cases e <;> unfold AllowedByLength <;> infer_instance
  | pruneLedger g => unfold AllowedByLength; infer_instance
  | pruneTimestamp v => unfold AllowedByLength; infer_instance

/-- One step when the generation is the number of retained rows. -/
def StepByLength (keyed : Bool) (s t : Stored) : Prop :=
  ∃ e, AllowedByLength keyed s e ∧ t = apply s e

/-- Bundles 7 and 8 are promoted, the channel advances twice to bundle 7, and
retention deletes the older of the two ledger rows. -/
def lengthSchedule : List Event :=
  [ .chain (.commitPublication 1), .chain (.admit 7 1), .chain (.stage 7), .chain (.qualify 7),
    .chain (.promote 7), .chain (.admit 8 1), .chain (.stage 8), .chain (.qualify 8),
    .chain (.promote 8), .chain (.advance 0 7), .chain (.advance 1 7), .pruneLedger 1 ]

/-- With the generation read off the number of retained rows, deleting one
old row makes the next advance extend generation 1 a second time: the ledger
then holds two rows that both reach generation 2, for different bundles. -/
theorem length_counter_reuses_generation :
    ∃ s, Star (StepByLength false) Stored.initial s ∧
      (⟨1, 2, 7⟩ : Advance) ∈ s.ledger ∧ (⟨1, 2, 8⟩ : Advance) ∈ s.ledger :=
  ⟨run apply Stored.initial (lengthSchedule ++ [.chain (.advance 1 8)]),
    star_run (allowed := AllowedByLength false) (by decide), by decide, by decide⟩

/-- With the ledger's unique key added to that design the second row is
rejected instead, and so is every other advance: the only generation an
advance may name is the row count, and the row it would insert already
exists. The channel can never move again. -/
theorem length_counter_with_key_wedges :
    ∃ s, Star (StepByLength true) Stored.initial s ∧
      ∀ prior b, ¬ AllowedByLength true s (.chain (.advance prior b)) := by
  refine ⟨run apply Stored.initial lengthSchedule,
    star_run (allowed := AllowedByLength true) (by decide), ?_⟩
  intro prior b allowed
  have rows : (run apply Stored.initial lengthSchedule).ledger = [⟨1, 2, 7⟩] := by decide
  simp only [AllowedByLength, rows] at allowed
  obtain ⟨rfl, _, key⟩ := allowed
  exact key trivial ⟨1, 2, 7⟩ (by simp) rfl

end Hub.Publish.History
