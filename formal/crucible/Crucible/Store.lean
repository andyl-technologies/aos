import Crucible.Core.Machine

/-!
# Content-addressed store invariants (`Crucible.Store`)

Formal model of the durable storage invariants implemented in
`crates/crucible/crucible-store/src/`:

1. **CoW `BTreeIndex` compaction (`maybe_compact`)**
   (`content_store/packed/btree_index.rs`): writes compacted pages into a new
   `btree_file_generation` before publishing the new root pointer atomically.
   A crash before root swap preserves the committed root intact.
2. **`WriteBackJournal` children-before-journal invariant**
   (`content_store/write_back.rs`): every object ID recorded in the write-back
   journal must already have all of its content children durably persisted in
   the backing store.
3. **Non-aliasing fenced physical repair (`StoreGraph::repair_physical_copy`)**
   (`content_store/graph.rs`): physical copy repair refuses aliased source and
   destination nodes (same node ID or same physical storage identity) before
   acquiring the target deletion/publication fence.
4. **`PageGranularRamStore` flush-before-manifest invariant**
   (`ram/store.rs`): publishing a `RamSnapshotManifest` requires every page
   referenced by the manifest to be flushed to the immutable blob backend first.

## Theorems

* `Inv.reach`: every reachable state under production `Rules` keeps the
  committed B-tree root backed by durable pages, zero dangling write-back
  journal references, zero aliased physical repairs, and every published RAM
  manifest backed by flushed pages.
* `crash_before_root_swap_preserves_committed_root`: crashing while staging a
  compacted B-tree generation leaves the committed root generation and its
  backing pages unchanged.
* `journal_children_present`: every entry in the write-back journal has its
  children present in `persistedObjects` in every reachable state.
* `repair_rejects_aliased_source_dest`: physical repair fails closed whenever
  source and destination share a node ID or physical storage identity.
* `manifest_requires_flushed_pages`: every page referenced by a published RAM
  snapshot manifest is present in `flushedRamPages` in every reachable state.
* `can_reach_compacted`, `can_reach_journaled_and_repaired`,
  `can_reach_manifest_published`: reachability witnesses for each storage flow.
* `swapRootBeforeWrite_corrupts_index`: weakened-rules counterexample showing
  that swapping the B-tree root before writing the new generation's pages
  corrupts the index and violates `Inv`.
* `journalBeforeChildren_dangles`: weakened-rules counterexample showing that
  recording a write-back journal entry before persisting its children creates a
  dangling reference and violates `Inv`.
-/

namespace Crucible.Store

open Crucible

/-! ## Part 1: Phases, physical nodes, state, events, and rules -/

/-- Phase of a copy-on-write B-tree compaction cycle (`maybe_compact`). -/
inductive CompactionPhase where
  /-- No compaction in progress; `committedRootGen` is authoritative. -/
  | idle
  /-- Compacting live entries into `stagedGen`; `committedRootGen` still active. -/
  | staging
  /-- All compacted pages for `stagedGen` are durably written and synced. -/
  | pagesSynced
  deriving DecidableEq, Repr

/-- Policy knobs for the storage safety model. -/
structure Rules where
  /-- Require compacted pages to be durably written before swapping the root. -/
  requireWriteBeforeRootSwap : Bool := true
  /-- Require all content children to be persisted before journaling an object. -/
  requireChildrenBeforeJournal : Bool := true
  /-- Reject physical repair when source and target alias. -/
  rejectAliasedRepair : Bool := true
  /-- Require every page in a RAM snapshot to be flushed before manifest publication. -/
  requireFlushBeforeManifest : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set permitting root swap before compacted pages are written. -/
def swapRootBeforeWrite : Rules := { requireWriteBeforeRootSwap := false }

/-- Weakened rule set permitting write-back journaling before children are persisted. -/
def journalBeforeChildren : Rules := { requireChildrenBeforeJournal := false }

/-- Physical storage node descriptor for non-aliasing repair checks. -/
structure PhysicalNode where
  /-- Logical graph node identifier. -/
  nodeId : Nat
  /-- Underlying physical storage identity (e.g., device/inode or bucket/prefix). -/
  storageIdentity : Nat
  deriving DecidableEq, Repr

/-- One entry recorded in the durable write-back journal. -/
structure JournalEntry where
  /-- Content object ID recorded for write-back. -/
  objectId : Nat
  /-- Content IDs of children required for closure completeness. -/
  children : List Nat
  deriving DecidableEq, Repr

/-- One published `RamSnapshotManifest` referencing 4 KiB page blob IDs. -/
structure RamManifest where
  /-- Monotonic manifest identifier. -/
  manifestId : Nat
  /-- Page blob IDs referenced by this manifest. -/
  pageIds : List Nat
  deriving DecidableEq, Repr

/-- Combined durable storage state across B-tree index, write-back journal,
physical repair graph, and page-granular RAM store. -/
structure State where
  /-- Current compaction phase. -/
  compactionPhase : CompactionPhase
  /-- Active committed `btree_file_generation`. -/
  committedRootGen : Nat
  /-- Target generation currently being compacted (if any). -/
  stagedGen : Option Nat
  /-- Set of `btree_file_generation`s whose page files are durably synced on disk. -/
  syncedBtreeGens : List Nat
  /-- Content object IDs durably persisted in the store. -/
  persistedObjects : List Nat
  /-- Entries recorded in the durable `WriteBackJournal`. -/
  journalEntries : List JournalEntry
  /-- Count of successful non-aliased physical repairs completed. -/
  repairsCompleted : Nat
  /-- Count of corrupted aliased repairs performed (must remain 0). -/
  aliasedRepairs : Nat
  /-- Page blob IDs durably flushed by `PageGranularRamStore`. -/
  flushedRamPages : List Nat
  /-- Published `RamSnapshotManifest` records. -/
  publishedManifests : List RamManifest
  deriving DecidableEq, Repr

/-- Initial clean store state with committed B-tree generation `0` synced on disk. -/
def State.init : State where
  compactionPhase := .idle
  committedRootGen := 0
  stagedGen := none
  syncedBtreeGens := [0]
  persistedObjects := []
  journalEntries := []
  repairsCompleted := 0
  aliasedRepairs := 0
  flushedRamPages := []
  publishedManifests := []

/-- Storage lifecycle events. -/
inductive Event where
  /-- Begin CoW compaction into `committedRootGen + 1`. -/
  | beginCompact
  /-- Finish writing and fsyncing all compacted pages for `stagedGen`. -/
  | syncCompactedPages
  /-- Atomically publish `stagedGen` as the new `committedRootGen`. -/
  | swapBtreeRoot
  /-- Simulate a process crash before root swap, discarding uncommitted staging state. -/
  | crashBeforeRootSwap
  /-- Durably persist an immutable content object `objId`. -/
  | persistObject (objId : Nat)
  /-- Append an entry for `objId` with dependencies `children` to `WriteBackJournal`. -/
  | appendWriteBack (objId : Nat) (children : List Nat)
  /-- Execute a fenced physical repair from `src` to `dst` for `objId`. -/
  | repairPhysical (src dst : PhysicalNode) (objId : Nat)
  /-- Durably flush a 4 KiB RAM page blob `pageId`. -/
  | flushRamPage (pageId : Nat)
  /-- Publish a `RamSnapshotManifest` referencing `pageIds`. -/
  | publishRamManifest (manifestId : Nat) (pageIds : List Nat)
  deriving DecidableEq, Repr

/-- Structured fail-closed refusals for storage transitions. -/
inductive Refusal where
  /-- A compaction cycle is already active. -/
  | compactionAlreadyActive
  /-- No compaction is currently staging pages. -/
  | noStagedCompaction
  /-- Compacted pages have not yet been durably written and synced. -/
  | pagesNotSynced
  /-- One or more content children are missing from durable storage. -/
  | missingJournalChild
  /-- Physical repair source and target alias by node ID or physical storage identity. -/
  | aliasedRepairEndpoints
  /-- Source object is not present in durable storage for repair. -/
  | repairSourceMissing
  /-- One or more RAM pages referenced by the manifest have not been flushed. -/
  | unflushedRamPage
  deriving DecidableEq, Repr, BEq

/-- True when two physical nodes alias (same node ID or same storage identity). -/
def nodesAlias (src dst : PhysicalNode) : Bool :=
  src.nodeId == dst.nodeId || src.storageIdentity == dst.storageIdentity

/-- True when every child ID in `children` is present in `persisted`. -/
def allPresent (persisted : List Nat) (ids : List Nat) : Bool :=
  ids.all (fun id => persisted.contains id)

/-! ## Part 2: Guards, transitions, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .beginCompact =>
    s.compactionPhase = .idle ∧ s.stagedGen = none
  | .syncCompactedPages =>
    s.compactionPhase = .staging ∧ s.stagedGen.isSome = true
  | .swapBtreeRoot =>
    match s.stagedGen with
    | none => False
    | some _ =>
      (rules.requireWriteBeforeRootSwap = false ∧ s.compactionPhase = .staging) ∨
        s.compactionPhase = .pagesSynced
  | .crashBeforeRootSwap =>
    s.compactionPhase = .staging ∨ s.compactionPhase = .pagesSynced
  | .persistObject _ => True
  | .appendWriteBack _ children =>
    rules.requireChildrenBeforeJournal = false ∨ allPresent s.persistedObjects children = true
  | .repairPhysical src dst objId =>
    s.persistedObjects.contains objId = true ∧
      (rules.rejectAliasedRepair = false ∨ nodesAlias src dst = false)
  | .flushRamPage _ => True
  | .publishRamManifest _ pageIds =>
    rules.requireFlushBeforeManifest = false ∨ allPresent s.flushedRamPages pageIds = true

/-- Executable guard check matching `AllowedWith`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .beginCompact =>
    if s.compactionPhase == .idle && s.stagedGen.isNone then .ok ()
    else .error .compactionAlreadyActive
  | .syncCompactedPages =>
    if s.compactionPhase == .staging && s.stagedGen.isSome then .ok ()
    else .error .noStagedCompaction
  | .swapBtreeRoot =>
    match s.stagedGen with
    | none => .error .noStagedCompaction
    | some _ =>
      if s.compactionPhase == .pagesSynced then .ok ()
      else if !rules.requireWriteBeforeRootSwap && s.compactionPhase == .staging then .ok ()
      else .error .pagesNotSynced
  | .crashBeforeRootSwap =>
    if s.compactionPhase == .staging || s.compactionPhase == .pagesSynced then .ok ()
    else .error .noStagedCompaction
  | .persistObject _ => .ok ()
  | .appendWriteBack _ children =>
    if !rules.requireChildrenBeforeJournal || allPresent s.persistedObjects children then .ok ()
    else .error .missingJournalChild
  | .repairPhysical src dst objId =>
    if !s.persistedObjects.contains objId then .error .repairSourceMissing
    else if rules.rejectAliasedRepair && nodesAlias src dst then .error .aliasedRepairEndpoints
    else .ok ()
  | .flushRamPage _ => .ok ()
  | .publishRamManifest _ pageIds =>
    if !rules.requireFlushBeforeManifest || allPresent s.flushedRamPages pageIds then .ok ()
    else .error .unflushedRamPage

/-- Pure state transition for an accepted storage event. -/
def apply (s : State) : Event → State
  | .beginCompact =>
    { s with
      compactionPhase := .staging
      stagedGen := some (s.committedRootGen + 1) }
  | .syncCompactedPages =>
    match s.stagedGen with
    | none => s
    | some g =>
      { s with
        compactionPhase := .pagesSynced
        syncedBtreeGens := if s.syncedBtreeGens.contains g then s.syncedBtreeGens else g :: s.syncedBtreeGens }
  | .swapBtreeRoot =>
    match s.stagedGen with
    | none => s
    | some g =>
      { s with
        compactionPhase := .idle
        committedRootGen := g
        stagedGen := none }
  | .crashBeforeRootSwap =>
    { s with
      compactionPhase := .idle
      stagedGen := none }
  | .persistObject objId =>
    { s with
      persistedObjects := if s.persistedObjects.contains objId then s.persistedObjects else objId :: s.persistedObjects }
  | .appendWriteBack objId children =>
    { s with
      journalEntries := { objectId := objId, children } :: s.journalEntries }
  | .repairPhysical src dst _ =>
    if nodesAlias src dst then
      { s with aliasedRepairs := s.aliasedRepairs + 1 }
    else
      { s with repairsCompleted := s.repairsCompleted + 1 }
  | .flushRamPage pageId =>
    { s with
      flushedRamPages := if s.flushedRamPages.contains pageId then s.flushedRamPages else pageId :: s.flushedRamPages }
  | .publishRamManifest manifestId pageIds =>
    { s with
      publishedManifests := { manifestId, pageIds } :: s.publishedManifests }

/-- Soundness of `checkWith` with respect to `AllowedWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event) :
    (checkWith rules s e = .ok ()) ↔ AllowedWith rules s e := by
  cases e with
  | beginCompact =>
    simp only [checkWith, AllowedWith]
    cases hph : s.compactionPhase <;> cases hst : s.stagedGen <;> simp
  | syncCompactedPages =>
    simp only [checkWith, AllowedWith]
    cases hph : s.compactionPhase <;> cases hst : s.stagedGen <;> simp
  | swapBtreeRoot =>
    simp only [checkWith, AllowedWith]
    cases hst : s.stagedGen with
    | none => simp
    | some g =>
      cases hph : s.compactionPhase <;> cases hr : rules.requireWriteBeforeRootSwap <;> simp
  | crashBeforeRootSwap =>
    simp only [checkWith, AllowedWith]
    cases hph : s.compactionPhase <;> simp
  | persistObject objId =>
    simp [checkWith, AllowedWith]
  | appendWriteBack objId children =>
    simp only [checkWith, AllowedWith]
    cases hr : rules.requireChildrenBeforeJournal <;>
      cases ha : allPresent s.persistedObjects children <;> simp
  | repairPhysical src dst objId =>
    simp only [checkWith, AllowedWith]
    cases hp : s.persistedObjects.contains objId <;>
      cases hr : rules.rejectAliasedRepair <;>
      cases hal : nodesAlias src dst <;> simp
  | flushRamPage pageId =>
    simp [checkWith, AllowedWith]
  | publishRamManifest manifestId pageIds =>
    simp only [checkWith, AllowedWith]
    cases hr : rules.requireFlushBeforeManifest <;>
      cases ha : allPresent s.flushedRamPages pageIds <;> simp

/-- Parameterized storage `StepMachine`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := apply
  check := checkWith rules
  check_sound := fun s e h => (checkWith_sound rules s e).mp h

/-- Production storage `StepMachine` with all safety checks enabled. -/
def machine : StepMachine State Event Refusal := machineWith {}

/-! ## Part 3: Safety invariants and core theorems -/

/-- Monotonicity helper: adding an element preserves `allPresent`. -/
private theorem allPresent_cons {xs ids : List Nat} {x : Nat}
    (h : allPresent xs ids = true) :
    allPresent (x :: xs) ids = true := by
  unfold allPresent at *
  simp only [List.all_eq_true] at *
  intro id hid
  have hmem := h id hid
  simp only [List.contains_eq_mem, decide_eq_true_eq] at *
  exact List.mem_cons_of_mem x hmem

/-- Global storage safety invariant:
1. `committedRootGen` is always durably present in `syncedBtreeGens`.
2. Whenever `compactionPhase = .pagesSynced`, `stagedGen` is `some g` with `g` in `syncedBtreeGens`.
3. Every `WriteBackJournal` entry has all of its children present in `persistedObjects`.
4. Zero aliased physical repairs have occurred.
5. Every published `RamSnapshotManifest` has all of its pages present in `flushedRamPages`. -/
structure Inv (s : State) : Prop where
  committedRootSynced : s.syncedBtreeGens.contains s.committedRootGen = true
  stagedPagesSynced :
    s.compactionPhase = .pagesSynced →
      ∃ g, s.stagedGen = some g ∧ s.syncedBtreeGens.contains g = true
  journalChildrenPresent :
    ∀ entry ∈ s.journalEntries, allPresent s.persistedObjects entry.children = true
  noAliasedRepairs : s.aliasedRepairs = 0
  manifestPagesFlushed :
    ∀ m ∈ s.publishedManifests, allPresent s.flushedRamPages m.pageIds = true

/-- `State.init` satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  committedRootSynced := by rfl
  stagedPagesSynced := by intro h; cases h
  journalChildrenPresent := by intro _ h; cases h
  noAliasedRepairs := rfl
  manifestPagesFlushed := by intro _ h; cases h

/-- Every production storage step preserves `Inv`. -/
theorem Inv.step {s s' : State} {e : Event}
    (hinv : Inv s) (hallow : machine.Allowed s e) (heq : s' = machine.apply s e) : Inv s' := by
  dsimp only [machine, machineWith] at heq
  subst heq
  cases e with
  | beginCompact =>
    exact
      { committedRootSynced := hinv.committedRootSynced
        stagedPagesSynced := by intro h; cases h
        journalChildrenPresent := hinv.journalChildrenPresent
        noAliasedRepairs := hinv.noAliasedRepairs
        manifestPagesFlushed := hinv.manifestPagesFlushed }
  | syncCompactedPages =>
    rcases hallow with ⟨_, hsome⟩
    cases hst : s.stagedGen with
    | none => simp [hst] at hsome
    | some g =>
      simp only [apply, hst]
      by_cases hmem : s.syncedBtreeGens.contains g = true
      · simp only [hmem, ↓reduceIte]
        exact
          { committedRootSynced := hinv.committedRootSynced
            stagedPagesSynced := fun _ => ⟨g, rfl, hmem⟩
            journalChildrenPresent := hinv.journalChildrenPresent
            noAliasedRepairs := hinv.noAliasedRepairs
            manifestPagesFlushed := hinv.manifestPagesFlushed }
      · have hf : s.syncedBtreeGens.contains g = false := by
          cases h : s.syncedBtreeGens.contains g <;> simp_all
        simp only [hf, Bool.false_eq_true, ↓reduceIte]
        have hroot : (g :: s.syncedBtreeGens).contains s.committedRootGen = true := by
          have h0 := hinv.committedRootSynced
          simp only [List.contains_eq_mem, decide_eq_true_eq] at *
          exact List.mem_cons_of_mem g h0
        have hg : (g :: s.syncedBtreeGens).contains g = true := by
          simp [List.contains_eq_mem]
        exact
          { committedRootSynced := hroot
            stagedPagesSynced := fun _ => ⟨g, rfl, hg⟩
            journalChildrenPresent := hinv.journalChildrenPresent
            noAliasedRepairs := hinv.noAliasedRepairs
            manifestPagesFlushed := hinv.manifestPagesFlushed }
  | swapBtreeRoot =>
    simp only [machine, machineWith, AllowedWith] at hallow
    cases hst : s.stagedGen with
    | none => simp [hst] at hallow
    | some g =>
      simp only [hst, Bool.true_eq_false, false_and, false_or] at hallow
      rcases hinv.stagedPagesSynced hallow with ⟨g', hg', hsync⟩
      rw [hst] at hg'
      injection hg' with hgg
      subst hgg
      simp only [apply, hst]
      exact
        { committedRootSynced := hsync
          stagedPagesSynced := by intro h; cases h
          journalChildrenPresent := hinv.journalChildrenPresent
          noAliasedRepairs := hinv.noAliasedRepairs
          manifestPagesFlushed := hinv.manifestPagesFlushed }
  | crashBeforeRootSwap =>
    exact
      { committedRootSynced := hinv.committedRootSynced
        stagedPagesSynced := by intro h; cases h
        journalChildrenPresent := hinv.journalChildrenPresent
        noAliasedRepairs := hinv.noAliasedRepairs
        manifestPagesFlushed := hinv.manifestPagesFlushed }
  | persistObject objId =>
    simp only [apply]
    by_cases hmem : s.persistedObjects.contains objId = true
    · simp only [hmem, ↓reduceIte]
      exact hinv
    · have hf : s.persistedObjects.contains objId = false := by
        cases h : s.persistedObjects.contains objId <;> simp_all
      simp only [hf, Bool.false_eq_true, ↓reduceIte]
      exact
        { committedRootSynced := hinv.committedRootSynced
          stagedPagesSynced := hinv.stagedPagesSynced
          journalChildrenPresent := fun entry he =>
            allPresent_cons (hinv.journalChildrenPresent entry he)
          noAliasedRepairs := hinv.noAliasedRepairs
          manifestPagesFlushed := hinv.manifestPagesFlushed }
  | appendWriteBack objId children =>
    simp only [machine, machineWith, AllowedWith, Bool.true_eq_false, false_or] at hallow
    exact
      { committedRootSynced := hinv.committedRootSynced
        stagedPagesSynced := hinv.stagedPagesSynced
        journalChildrenPresent := fun entry he => by
          rcases List.mem_cons.mp he with rfl | hrest
          · exact hallow
          · exact hinv.journalChildrenPresent entry hrest
        noAliasedRepairs := hinv.noAliasedRepairs
        manifestPagesFlushed := hinv.manifestPagesFlushed }
  | repairPhysical src dst objId =>
    simp only [machine, machineWith, AllowedWith, Bool.true_eq_false, false_or] at hallow
    rcases hallow with ⟨_, hnoalias⟩
    simp only [apply, hnoalias, Bool.false_eq_true, ↓reduceIte]
    exact
      { committedRootSynced := hinv.committedRootSynced
        stagedPagesSynced := hinv.stagedPagesSynced
        journalChildrenPresent := hinv.journalChildrenPresent
        noAliasedRepairs := hinv.noAliasedRepairs
        manifestPagesFlushed := hinv.manifestPagesFlushed }
  | flushRamPage pageId =>
    simp only [apply]
    by_cases hmem : s.flushedRamPages.contains pageId = true
    · simp only [hmem, ↓reduceIte]
      exact hinv
    · have hf : s.flushedRamPages.contains pageId = false := by
        cases h : s.flushedRamPages.contains pageId <;> simp_all
      simp only [hf, Bool.false_eq_true, ↓reduceIte]
      exact
        { committedRootSynced := hinv.committedRootSynced
          stagedPagesSynced := hinv.stagedPagesSynced
          journalChildrenPresent := hinv.journalChildrenPresent
          noAliasedRepairs := hinv.noAliasedRepairs
          manifestPagesFlushed := fun m hm =>
            allPresent_cons (hinv.manifestPagesFlushed m hm) }
  | publishRamManifest manifestId pageIds =>
    simp only [machine, machineWith, AllowedWith, Bool.true_eq_false, false_or] at hallow
    exact
      { committedRootSynced := hinv.committedRootSynced
        stagedPagesSynced := hinv.stagedPagesSynced
        journalChildrenPresent := hinv.journalChildrenPresent
        noAliasedRepairs := hinv.noAliasedRepairs
        manifestPagesFlushed := fun m hm => by
          rcases List.mem_cons.mp hm with rfl | hrest
          · exact hallow
          · exact hinv.manifestPagesFlushed m hrest }

/-- Every state reachable from `State.init` under production rules satisfies `Inv`. -/
theorem Inv.reach {s : State} (h : Star machine.step State.init s) : Inv s :=
  Star.invariant (fun _ _ hinv ⟨_, hallow, heq⟩ => Inv.step hinv hallow heq) h Inv.init

/-- Crashing before root swap preserves the committed B-tree root generation and
its durable backing pages, cleanly discarding only uncommitted staging state. -/
theorem crash_before_root_swap_preserves_committed_root {s s' : State}
    (hinv : Inv s) (_hallow : machine.Allowed s .crashBeforeRootSwap)
    (heq : s' = machine.apply s .crashBeforeRootSwap) :
    s'.committedRootGen = s.committedRootGen ∧
      s'.syncedBtreeGens.contains s'.committedRootGen = true ∧
      s'.compactionPhase = .idle ∧
      s'.stagedGen = none := by
  subst heq
  exact ⟨rfl, hinv.committedRootSynced, rfl, rfl⟩

/-- Every write-back journal entry in a reachable state has all of its content
children durably present in `persistedObjects`. -/
theorem journal_children_present {s : State}
    (h : Star machine.step State.init s) (entry : JournalEntry)
    (hmem : entry ∈ s.journalEntries) :
    allPresent s.persistedObjects entry.children = true :=
  (Inv.reach h).journalChildrenPresent entry hmem

/-- Production physical repair fails closed whenever source and destination
share a node ID or physical storage identity. -/
theorem repair_rejects_aliased_source_dest (s : State) (src dst : PhysicalNode) (objId : Nat)
    (halias : nodesAlias src dst = true) :
    ∃ r, machine.check s (.repairPhysical src dst objId) = .error r := by
  unfold machine machineWith checkWith
  simp only [halias, Bool.and_true]
  cases s.persistedObjects.contains objId
  · exact ⟨.repairSourceMissing, rfl⟩
  · exact ⟨.aliasedRepairEndpoints, rfl⟩

/-- Every published RAM snapshot manifest in a reachable state references only
pages that have already been durably flushed. -/
theorem manifest_requires_flushed_pages {s : State}
    (h : Star machine.step State.init s) (m : RamManifest)
    (hmem : m ∈ s.publishedManifests) :
    allPresent s.flushedRamPages m.pageIds = true :=
  (Inv.reach h).manifestPagesFlushed m hmem

/-! ## Part 4: Reachability (`CanReach`) -/

/-- From `State.init`, a full CoW B-tree compaction reaches generation `1` synced
and committed. -/
theorem can_reach_compacted :
    CanReach machine.step
      (fun s => s.committedRootGen = 1 ∧ s.compactionPhase = .idle) State.init := by
  have h1 : machine.step State.init (apply State.init .beginCompact) :=
    ⟨.beginCompact, ⟨rfl, rfl⟩, rfl⟩
  let s1 := apply State.init .beginCompact
  have h2 : machine.step s1 (apply s1 .syncCompactedPages) :=
    ⟨.syncCompactedPages, ⟨rfl, rfl⟩, rfl⟩
  let s2 := apply s1 .syncCompactedPages
  have h3 : machine.step s2 (apply s2 .swapBtreeRoot) :=
    ⟨.swapBtreeRoot, Or.inr rfl, rfl⟩
  exact CanReach.after h1 (CanReach.after h2 (CanReach.after h3 (CanReach.now ⟨rfl, rfl⟩)))

/-- From `State.init`, persisting children, journaling, non-aliased repair,
flushing RAM pages, and publishing a manifest are all reachable. -/
theorem can_reach_journaled_repaired_and_manifest :
    CanReach machine.step
      (fun s => s.journalEntries.length = 1 ∧ s.repairsCompleted = 1 ∧ s.publishedManifests.length = 1)
      State.init := by
  have h1 : machine.step State.init (apply State.init (.persistObject 10)) :=
    ⟨.persistObject 10, trivial, rfl⟩
  let s1 := apply State.init (.persistObject 10)
  have h2 : machine.step s1 (apply s1 (.appendWriteBack 20 [10])) :=
    ⟨.appendWriteBack 20 [10], Or.inr rfl, rfl⟩
  let s2 := apply s1 (.appendWriteBack 20 [10])
  let src : PhysicalNode := { nodeId := 1, storageIdentity := 101 }
  let dst : PhysicalNode := { nodeId := 2, storageIdentity := 202 }
  have h3 : machine.step s2 (apply s2 (.repairPhysical src dst 10)) :=
    ⟨.repairPhysical src dst 10, ⟨rfl, Or.inr rfl⟩, rfl⟩
  let s3 := apply s2 (.repairPhysical src dst 10)
  have h4 : machine.step s3 (apply s3 (.flushRamPage 4096)) :=
    ⟨.flushRamPage 4096, trivial, rfl⟩
  let s4 := apply s3 (.flushRamPage 4096)
  have h5 : machine.step s4 (apply s4 (.publishRamManifest 1 [4096])) :=
    ⟨.publishRamManifest 1 [4096], Or.inr rfl, rfl⟩
  exact CanReach.after h1
    (CanReach.after h2
      (CanReach.after h3
        (CanReach.after h4
          (CanReach.after h5 (CanReach.now ⟨rfl, rfl, rfl⟩)))))

/-! ## Part 5: Weakened-rule counterexamples -/

/-- Under `swapRootBeforeWrite`, swapping the B-tree root immediately after
`beginCompact` (before syncing pages) commits generation `1` with no durable
page file, violating `Inv`. -/
theorem swapRootBeforeWrite_corrupts_index :
    ∃ s, Star (machineWith swapRootBeforeWrite).step State.init s ∧
      s.syncedBtreeGens.contains s.committedRootGen = false ∧ ¬ Inv s := by
  let m := machineWith swapRootBeforeWrite
  have h1 : m.step State.init (apply State.init .beginCompact) :=
    ⟨.beginCompact, ⟨rfl, rfl⟩, rfl⟩
  let s1 := apply State.init .beginCompact
  have h2 : m.step s1 (apply s1 .swapBtreeRoot) :=
    ⟨.swapBtreeRoot, Or.inl ⟨rfl, rfl⟩, rfl⟩
  let s2 := apply s1 .swapBtreeRoot
  refine ⟨s2, Star.head h1 (Star.single h2), rfl, ?_⟩
  intro hinv
  have hsync := hinv.committedRootSynced
  exact Bool.false_ne_true hsync

/-- Under `journalBeforeChildren`, appending a write-back entry before
persisting its children creates a dangling reference, violating `Inv`. -/
theorem journalBeforeChildren_dangles :
    ∃ s, Star (machineWith journalBeforeChildren).step State.init s ∧
      (∃ entry ∈ s.journalEntries, allPresent s.persistedObjects entry.children = false) ∧
      ¬ Inv s := by
  let m := machineWith journalBeforeChildren
  have h1 : m.step State.init (apply State.init (.appendWriteBack 99 [42])) :=
    ⟨.appendWriteBack 99 [42], Or.inl rfl, rfl⟩
  let s1 := apply State.init (.appendWriteBack 99 [42])
  refine ⟨s1, Star.single h1, ⟨{ objectId := 99, children := [42] }, List.mem_cons_self, rfl⟩, ?_⟩
  intro hinv
  have hchild := hinv.journalChildrenPresent { objectId := 99, children := [42] } List.mem_cons_self
  exact Bool.false_ne_true hchild

end Crucible.Store
