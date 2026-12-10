import Hub.Publish.RegistryInvariant
import Hub.Publish.UpkeepInvariant
import Hub.Publish.History
import Hub.Publish.ChannelHistory

/-!
# One registry, with retention

`Hub.Publish.Upkeep` prunes retired publications, `Hub.Publish.History`
prunes ledger and timestamp rows, and `Hub.Publish.ChannelHistory` forgets
superseded attestations. Each does so for one row and takes "what is still
referred to from elsewhere" as given: a multiset of pins, a parameter, or
nothing at all. This module puts the three retention rules into the registry
of `Hub.Publish.Registry` and replaces what was given by what is there: a
publication is pinned exactly when a row of the registry names it.

## State

The registry of `Hub.Publish.Registry` (`reg`) and what retention adds:

* `minted`: the publication generation counter; a new publication takes an
  id at or above it. Without it, the id of a pruned publication could be
  taken again.
* `pruned`: the publications whose rows were deleted. An implementation
  stores nothing for them; the list is how the model says "no row".
* `bundlePub`: for each release bundle, the publication it was admitted for
  (a column of the bundle row).
* `sources`: for each retained channel attestation, the publication whose
  index attested the release (a column of the attestation row).
* `floorGen`: the ledger generation that set the channel floor, when a
  ledger advance set it (a column of the floor row).
* `ledgerGone`, `stampGone`: the ledger generations and timestamp versions
  whose rows were deleted. The retained rows are the others (`keptLedger`,
  `keptStamps`); the two counters are the lengths of the full lists, stored
  as columns as `Hub.Publish.History` specifies.
* `snaps`: the retained release snapshots. Each names the publication it was
  taken of and the ledger generation and timestamp version current then.

### How a pruned publication is represented

Pruning a publication clears its row's columns, its manifest session, and
every watermark field that names it, and adds it to `pruned`. The model
keeps `phase id = retired` for it, because the release chain of
`Hub.Publish.Registry` keeps its verdict on every publication for ever and
the composite invariant ties that verdict to the phase. `rows` is the table
as stored, with no row for a pruned id, and `stored_allowed_iff`
(`Hub.Publish.RegistryUpkeepStored`) shows that the kept phase is never
observed: every transaction gets the same verdict from the stored table.

## References

`refs` lists every reference to a publication from outside its own row:

| Reference | Row that holds it | Dropped by |
| --- | --- | --- |
| the head | `registry_publication_state.current_publication_id` | the commit of a successor |
| the stage's publication | `staged_releases.publication_id` | a new revision, discard, or prune of the stage |
| a retained attestation's source | `channel_attestations.publication_id` | `forget` below the floor; a newer attestation of the same release |
| a retained timestamp row | `timestamp_publications.publication_id` | `pruneTimestamp`, unless newest or pinned by a snapshot |
| a retained ledger row's bundle | `release_bundles.publication_id` | `pruneLedger`, unless newest, the floor's, or pinned by a snapshot |
| a retained snapshot | `release_artifact_snapshots.publication_id` | `dropSnapshot` |

A watermark's `pending` field and a `restore` field that recovery may still
read are references too; they are part of the prune guard exactly as in
`Hub.Publish.Upkeep`.

A ledger row is referred to by the floor (`floorGen`) and by a snapshot's
generation; a timestamp row by a snapshot's version (`pins`). In this
registry every ledger advance sets the floor, so the floor's row is the
newest row whenever there is one; the pin is stated so that the rule does not
depend on that.

## Transactions

* `registry e`: a transaction of `Hub.Publish.Registry`, with what retention
  adds to it (`Extra`): a `create` takes an id at or above `minted`; a bundle
  is admitted, and a timestamp recorded, only for a publication whose row
  exists. It records the new bundle's publication, the new attestation's
  source, and the generation of a ledger advance that sets the floor.
* `prune id`: delete a retired publication that nothing references.
* `pruneLedger g`, `pruneTimestamp v`: delete a ledger or timestamp row that
  is not the newest and that neither the floor nor a snapshot names.
* `forget r`: delete an attestation below the floor that is not the
  frontier's, with its source.
* `retain`: keep a snapshot of the current head.
* `dropSnapshot id`: delete the snapshots of a publication.

## What backs each guard

`guards` lists the guards this module adds. Each reference is a column of a
row; the prune reads them in one transaction after locking the publication
row, and every transaction that writes a reference to a publication locks
that publication's row first (it has to read its state anyway), so a
reference cannot appear between the check and the delete.

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard this module adds is backed.
-/

namespace Hub.Publish.RegistryUpkeep

open Hub.Sql
open Hub.Publish.Release (Advance Timestamp)

/-! ## State -/

/-- A retained release snapshot. -/
structure Snap where
  /-- The publication the snapshot was taken of. -/
  publication : Nat
  /-- The ledger generation current when it was taken. -/
  generation : Nat
  /-- The timestamp version current when it was taken. -/
  version : Nat
  deriving DecidableEq, Repr

/-- One registry and its retention state. -/
structure State where
  /-- The registry. -/
  reg : Registry.State
  /-- `next_generation`: the lowest publication id never used. -/
  minted : Nat
  /-- The publications whose rows were deleted. -/
  pruned : List Nat
  /-- The publication each bundle was admitted for. -/
  bundlePub : Nat → Option Nat
  /-- The retained attestations that have a source: the release and the
  publication whose index attested it. -/
  sources : List (Nat × Nat)
  /-- The ledger generation that set the channel floor, if a ledger advance
  set it. -/
  floorGen : Option Nat
  /-- The generations of the deleted ledger rows. -/
  ledgerGone : List Nat
  /-- The versions of the deleted timestamp rows. -/
  stampGone : List Nat
  /-- The retained release snapshots. -/
  snaps : List Snap

/-- A new registry with nothing retained and nothing pruned. -/
def State.initial (placements : List Nat) (writer : Authority.Writer) : State :=
  { reg := .initial placements writer, minted := 0, pruned := [], bundlePub := fun _ => none,
    sources := [], floorGen := none, ledgerGone := [], stampGone := [], snaps := [] }

/-- One transaction. -/
inductive Event where
  /-- A transaction of the registry. -/
  | registry (e : Registry.Event)
  /-- Retention deletes a retired publication. -/
  | prune (id : Nat)
  /-- Retention deletes the ledger row with this `new_generation`. -/
  | pruneLedger (generation : Nat)
  /-- Retention deletes the timestamp row with this version. -/
  | pruneTimestamp (version : Nat)
  /-- Retention deletes a superseded attestation. -/
  | forget (release : Nat)
  /-- A snapshot of the current head is retained. -/
  | retain
  /-- The snapshots of a publication are deleted. -/
  | dropSnapshot (publication : Nat)
  deriving DecidableEq, Repr

/-! ## What is stored -/

/-- The retained ledger rows, newest first. -/
def keptLedger (s : State) : List Advance :=
  s.reg.release.ledger.filter fun a => decide (a.next ∉ s.ledgerGone)

/-- The retained timestamp rows, newest first. -/
def keptStamps (s : State) : List Timestamp :=
  s.reg.release.timestamps.filter fun t => decide (t.version ∉ s.stampGone)

/-- The publication rows as stored: a pruned publication has no row. -/
def rows (s : State) : Publication.State :=
  { s.reg.pub with phase := fun j => if j ∈ s.pruned then none else s.reg.pub.phase j }

/-- The registry as stored. -/
def stored (s : State) : Registry.State :=
  { s.reg with pub := rows s }

/-- Whether a publication's row exists. -/
def present (s : State) (id : Nat) : Prop :=
  s.reg.pub.phase id ≠ none ∧ id ∉ s.pruned

/-- Whether a row exists is decided by looking. -/
instance (s : State) (id : Nat) : Decidable (present s id) := by
  unfold present; infer_instance

/-! ## References -/

/-- The head. -/
def headRefs (s : State) : List Nat := s.reg.pub.head.toList

/-- The publication of the stage's current revision. -/
def stageRefs (s : State) : List Nat := s.reg.stagePub.toList

/-- The sources of the retained attestations. -/
def channelRefs (s : State) : List Nat := s.sources.map fun row => row.2

/-- The publications the retained timestamp rows name. -/
def stampRefs (s : State) : List Nat := (keptStamps s).map fun t => t.publication

/-- The publications of the bundles the retained ledger rows name. -/
def ledgerRefs (s : State) : List Nat := (keptLedger s).filterMap fun a => s.bundlePub a.bundle

/-- The publications the retained snapshots were taken of. -/
def snapRefs (s : State) : List Nat := s.snaps.map fun x => x.publication

/-- Every reference to a publication from a row other than its own and the
watermarks. -/
def refs (s : State) : List Nat :=
  headRefs s ++ stageRefs s ++ channelRefs s ++ stampRefs s ++ ledgerRefs s ++ snapRefs s

/-- The ledger generations and timestamp versions a row outside the release
chain names: the floor's generation and each snapshot's generation and
version. -/
def pins (s : State) : History.Pins :=
  ⟨s.floorGen.toList ++ s.snaps.map (fun x => x.generation), s.snaps.map fun x => x.version⟩

/-! ## Guards -/

/-- What retention adds to the guard of a registry transaction. -/
def Extra (s : State) : Registry.Event → Prop
  | .publication (.create id _ _ _) => s.minted ≤ id
  | .stageEdit id _ _ => s.minted ≤ id
  | .release (.admit _ p) => present s p
  | .release (.timestamp _ p) => present s p
  | _ => True

/-- The added guard is decided by evaluating it. -/
instance (s : State) (e : Registry.Event) : Decidable (Extra s e) := by
  unfold Extra; split <;> infer_instance

/-- Whether no watermark is pending for a publication and every restore slot
that names it is one recovery does not read. -/
def restoreDead (s : State) (id : Nat) : Prop :=
  ∀ p ∈ s.reg.pub.placements, (s.reg.pub.wm p).pending ≠ some id ∧
    ((s.reg.pub.wm p).restore = some id → Upkeep.atRest s.reg.pub p)

/-- The watermark condition is decided by checking each placement. -/
instance (s : State) (id : Nat) : Decidable (restoreDead s id) := by
  unfold restoreDead; infer_instance

/-- When a transaction may commit. -/
def Allowed (tm : Registry.Timing) (s : State) : Event → Prop
  | .registry e => Registry.Allowed tm s.reg e ∧ Extra s e
  | .prune id =>
    s.reg.pub.phase id = some .retired ∧ id ∉ s.pruned ∧ id ∉ refs s ∧ restoreDead s id
  | .pruneLedger g =>
    (∃ a ∈ keptLedger s, a.next = g) ∧ g ≠ s.reg.release.ledger.length ∧
      g ∉ (pins s).ledger
  | .pruneTimestamp v =>
    (∃ t ∈ keptStamps s, t.version = v) ∧ v ≠ s.reg.release.timestamps.length ∧
      v ∉ (pins s).timestamps
  | .forget r => ChannelHistory.Allowed s.reg.channel (.forget r)
  | .retain => s.reg.pub.head ≠ none
  | .dropSnapshot id => id ∈ snapRefs s

/-- Whether a transaction may commit is decided by evaluating its guard. -/
instance (tm : Registry.Timing) (s : State) (e : Event) : Decidable (Allowed tm s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-! ## Effects -/

/-- The counter after a registry transaction: past the id a `create` used. -/
def mintAfter (s : State) : Registry.Event → Nat
  | .publication (.create id _ _ _) => id + 1
  | .stageEdit id _ _ => id + 1
  | _ => s.minted

/-- The bundles' publications after a registry transaction: an admitted
bundle records the publication it was admitted for. -/
def bundlesAfter (s : State) : Registry.Event → Nat → Option Nat
  | .release (.admit b p) => fun j => if j = b then some p else s.bundlePub j
  | _ => s.bundlePub

/-- The attestation sources after a registry transaction: an attestation
replaces the release's source by the head whose index attests it. -/
def sourcesAfter (s : State) : Registry.Event → List (Nat × Nat)
  | .attest r =>
    (s.reg.pub.head.toList.map fun h => (r, h)) ++ s.sources.filter fun row => decide (row.1 ≠ r)
  | _ => s.sources

/-- The floor's ledger generation after a registry transaction: a ledger
advance sets it, an advance by the indexer clears it. -/
def floorAfter (s : State) : Registry.Event → Option Nat
  | .ledgerAdvance prior _ _ _ => some (prior + 1)
  | .advance _ _ => none
  | _ => s.floorGen

/-- The publication rows after a retired publication is deleted: its columns
and every watermark field naming it are cleared. The phase is kept; see the
module documentation. -/
def tombstone (s : Publication.State) (id : Nat) : Publication.State :=
  { Upkeep.pruneRow s id with phase := s.phase }

/-- What a transaction does. -/
def apply (tm : Registry.Timing) (s : State) : Event → State
  | .registry e =>
    { s with
      reg := Registry.apply tm s.reg e
      minted := mintAfter s e
      bundlePub := bundlesAfter s e
      sources := sourcesAfter s e
      floorGen := floorAfter s e }
  | .prune id =>
    { s with
      reg :=
        { s.reg with
          pub := tombstone s.reg.pub id
          manifest := fun j => if j = id then .initial else s.reg.manifest j }
      pruned := id :: s.pruned
      bundlePub := fun b => if s.bundlePub b = some id then none else s.bundlePub b }
  | .pruneLedger g => { s with ledgerGone := g :: s.ledgerGone }
  | .pruneTimestamp v => { s with stampGone := v :: s.stampGone }
  | .forget r =>
    { s with
      reg := { s.reg with channel := ChannelHistory.apply s.reg.channel (.forget r) }
      sources := s.sources.filter fun row => decide (row.1 ≠ r) }
  | .retain =>
    match s.reg.pub.head with
    | some h =>
      { s with
        snaps := ⟨h, s.reg.release.ledger.length, s.reg.release.timestamps.length⟩ :: s.snaps }
    | none => s
  | .dropSnapshot id => { s with snaps := s.snaps.filter fun x => decide (x.publication ≠ id) }

/-- One step of the registry. -/
def Step (tm : Registry.Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-! ## Deciding steps -/

/-- A kind of reference to a publication. -/
inductive Reference where
  /-- It is the head. -/
  | head
  /-- The stage's current revision is bound to it. -/
  | stage
  /-- A retained attestation has it as its source. -/
  | attestation
  /-- A retained timestamp row names it. -/
  | timestamp
  /-- A retained ledger row names a bundle admitted for it. -/
  | ledger
  /-- A retained snapshot was taken of it. -/
  | snapshot
  deriving DecidableEq, Repr

/-- Why a transaction is refused. -/
inductive Refusal where
  /-- The registry refuses the transaction. -/
  | registry (why : Registry.Refusal)
  /-- The id is below the registry's next generation. -/
  | generationUsed
  /-- The publication named has no row. -/
  | noSuchPublication
  /-- The publication is not retired. -/
  | wrongState
  /-- A row still refers to the publication. -/
  | referenced (by_ : Reference)
  /-- A watermark is pending for the publication. -/
  | stillInstalling
  /-- A recovery may still restore the publication's pointers. -/
  | restoreNeeded
  /-- No retained row has the generation or version named. -/
  | noSuchRow
  /-- The row is the newest: the record of the current target or timestamp. -/
  | newestRow
  /-- The floor or a snapshot names the row. -/
  | rowPinned
  /-- The channel refuses to forget the attestation. -/
  | attestation (why : ChannelHistory.Refusal)
  /-- The registry has no head to take a snapshot of. -/
  | noHead
  /-- No snapshot of the publication is retained. -/
  | noSnapshot
  deriving DecidableEq, Repr

/-- The first kind of reference to a publication, in the order of `refs`. -/
def firstReference (s : State) (id : Nat) : Reference :=
  if id ∈ headRefs s then .head
  else if id ∈ stageRefs s then .stage
  else if id ∈ channelRefs s then .attestation
  else if id ∈ stampRefs s then .timestamp
  else if id ∈ ledgerRefs s then .ledger
  else .snapshot

/-- The reason a refused transaction is refused: the first condition that
fails. A registry transaction is checked against the counter and the stored
rows first, then by the registry reading the stored rows, so that the reason
is the one an implementation finds. -/
def reason (tm : Registry.Timing) (s : State) : Event → Refusal
  | .registry e =>
    if Extra s e then .registry (Registry.reason tm (stored s) e)
    else
      match e with
      | .release _ => .noSuchPublication
      | _ => .generationUsed
  | .prune id =>
    if ¬ present s id then .noSuchPublication
    else if s.reg.pub.phase id ≠ some .retired then .wrongState
    else if id ∈ refs s then .referenced (firstReference s id)
    else if ∃ p ∈ s.reg.pub.placements, (s.reg.pub.wm p).pending = some id then .stillInstalling
    else .restoreNeeded
  | .pruneLedger g =>
    if ¬ ∃ a ∈ keptLedger s, a.next = g then .noSuchRow
    else if g = s.reg.release.ledger.length then .newestRow else .rowPinned
  | .pruneTimestamp v =>
    if ¬ ∃ t ∈ keptStamps s, t.version = v then .noSuchRow
    else if v = s.reg.release.timestamps.length then .newestRow else .rowPinned
  | .forget r => .attestation (ChannelHistory.reason s.reg.channel (.forget r))
  | .retain => .noHead
  | .dropSnapshot _ => .noSnapshot

/-- Decides whether a transaction may commit, and says why not. -/
def check (tm : Registry.Timing) : State → Event → Except Refusal Unit :=
  checkWith (Allowed tm) (reason tm)

/-- The executable decision accepts exactly the allowed transactions. -/
theorem check_iff {tm : Registry.Timing} {s : State} {e : Event} :
    check tm s e = .ok () ↔ Allowed tm s e :=
  checkWith_iff

/-- Replays transactions, recording a verdict for each. A refused transaction
changes nothing. -/
def trace (tm : Registry.Timing) : State → List Event → List (Except Refusal Unit) × State :=
  traceWith (check tm) (apply tm)

/-! ## What backs each guard -/

/-- Every guard this module adds. The guards of the registry's own
transactions are listed in `Hub.Publish.Registry` and the modules of its
rows. -/
def guards : List GuardDecl :=
  [ ⟨"create, stageEdit", "the id is at or above the next generation", .compareAndSwap,
      "registry_publication_state.next_generation"⟩,
    ⟨"admit", "the publication's row exists", .lockedRow,
      "registry_publications row, locked before the bundle is inserted"⟩,
    ⟨"timestamp", "the publication's row exists", .lockedRow,
      "registry_publications row, locked before the timestamp row is inserted"⟩,
    ⟨"attest", "the source is the head", .lockedRow,
      "registry_publication_state.current_publication_id"⟩,
    ⟨"prune", "the publication is retired", .compareAndSwap, "registry_publications.state"⟩,
    ⟨"prune", "it is not the head", .lockedRow,
      "registry_publication_state.current_publication_id, locked first"⟩,
    ⟨"prune", "no stage, attestation, timestamp, ledger row's bundle, or snapshot names it",
      .lockedRow,
      "registry_publications row: every transaction writing such a reference locks it first"⟩,
    ⟨"prune", "no watermark is pending for it and every restore slot naming it is at rest",
      .lockedRow, "registry_placement_publication_watermarks, locked after the state row"⟩,
    ⟨"pruneLedger", "the row is not the newest", .lockedRow,
      "channels.ledger_generation, locked before the delete"⟩,
    ⟨"pruneLedger", "neither the floor nor a snapshot names the generation", .lockedRow,
      "channels row: a ledger advance and a snapshot both lock it first"⟩,
    ⟨"pruneTimestamp", "the row is not the newest", .lockedRow,
      "registry_publication_state.timestamp_version, locked before the delete"⟩,
    ⟨"pruneTimestamp", "no snapshot names the version", .lockedRow,
      "registry_publication_state: a snapshot locks it first"⟩,
    ⟨"forget", "the release is below the floor and is not the frontier", .lockedRow,
      "channels.floor and channels.frontier, in the row locked before the delete"⟩,
    ⟨"retain", "the registry has a head", .lockedRow,
      "registry_publication_state.current_publication_id"⟩,
    ⟨"dropSnapshot", "a snapshot of the publication is retained", .compareAndSwap,
      "release_artifact_snapshots rows, deleted by the same statement"⟩ ]

/-- Every guard this module adds is backed. -/
theorem guards_backed : allBacked guards = true := by decide

end Hub.Publish.RegistryUpkeep
