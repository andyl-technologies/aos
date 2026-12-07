import Hub.Publish.RegistryUpkeepStored

/-!
# Registry retention: nothing referenced is lost, everything else can go

The properties of `Hub.Publish.RegistryUpkeep` an operator relies on.

## Safety

Pruning never removes anything the registry still refers to. In every
reachable state the head, the stage's publication, the source of every
retained attestation (so of the channel floor's and the frontier's release),
and the publication of every retained timestamp row, ledger row's bundle, and
snapshot have their rows in the stored table; the ledger row that set the
floor and the rows a snapshot names are retained (`references_resolve`). A
row leaves the stored table only by its own prune, which is allowed only when
nothing refers to it (`row_removed_only_by_prune`, `prune_spares`). A pruned
id is never used again (`pruned_never_reused`).

## Liveness

A retired publication that nothing refers to can be pruned as soon as the
pointer slot is free (`unreferenced_can_be_pruned`). Every reference retention
is responsible for is dropped by a step that is allowed under a stated
condition: a snapshot's always, a timestamp or ledger row's unless it is the
newest or pinned, an attestation's once the floor has passed it. No retention
step other than taking a snapshot adds a reference
(`retention_adds_no_reference`). The remaining references are the registry's
own: the head goes with the next commit, the stage's publication with the
next revision or discard, the newest rows with the next advance or
timestamp, the floor's attestation with a newer attestation of the same
release.

## Theorems

* `present_iff_row`: a row exists exactly when the stored table has it.
* `refs_present`, `references_resolve`, `reachable_references_resolve`:
  nothing the registry refers to is missing.
* `prune_spares`: an allowed prune deletes nothing referred to.
* `prune_removes_one_row`: a prune touches one publication and no reference.
* `row_removed_only_by_prune`, `referenced_row_survives`: a row leaves only by
  its own prune; a referenced row survives every step.
* `pruneLedger_spares`, `pruneTimestamp_spares`, `forget_spares`: the other
  retention steps keep the newest rows, the pinned rows, and the sources of
  the floor and the frontier.
* `pruned_stays`, `pruned_never_reused`: a pruned id is never the head, never
  the stage's, and never created again.
* `slot_free_dead`: with the slot free no recovery needs any publication.
* `unreferenced_can_be_pruned`: a retired, unreferenced publication can be
  pruned.
* `retention_adds_no_reference`: retention adds no reference.
* `snapshot_droppable`, `timestamp_droppable`, `ledger_droppable`,
  `attestation_droppable`: each reference retention owns can be dropped.
* `snapshot_only_can_be_pruned`: a retired publication only snapshots refer
  to is pruned by retention alone.
-/

namespace Hub.Publish.RegistryUpkeep

open Hub.Publish.Release (Advance Timestamp)

variable {tm : Registry.Timing}

/-! ## Every reference resolves -/

/-- A publication's row exists exactly when the stored table has it. -/
theorem present_iff_row (s : State) (id : Nat) : present s id ↔ (rows s).phase id ≠ none := by
  simp only [present, rows]
  by_cases gone : id ∈ s.pruned <;> simp [gone]

/-- Every publication a row of the registry refers to has its row. -/
theorem refs_present {s : State} (inv : Inv s) : ∀ id ∈ refs s, present s id := by
  intro id member
  rcases mem_refs.mp member with head | stage | ⟨row, source, rfl⟩ | ⟨t, kept, rfl⟩ |
    ⟨a, _, named⟩ | ⟨x, snap, rfl⟩
  · exact inv.head_present head
  · exact inv.stage_present stage
  · exact inv.sources_present row source
  · exact inv.stamps_present t kept
  · exact inv.bundles_present a.bundle id named
  · exact inv.snaps_present x snap

/-- **Nothing the registry refers to is missing.** The head, the stage's
publication, the source of every retained attestation (the floor's and the
frontier's among them), the publication of every retained timestamp row, of
every retained ledger row's bundle, and of every retained snapshot all have
their rows in the stored table. The ledger row that set the floor and the
ledger and timestamp rows a snapshot names are retained. No watermark names a
pruned publication. -/
theorem references_resolve {s : State} (inv : Inv s) :
    (∀ id, s.reg.pub.head = some id → (rows s).phase id = some .ready) ∧
      (∀ id, s.reg.stagePub = some id → (rows s).phase id ≠ none) ∧
      (∀ row ∈ s.sources, (rows s).phase row.2 ≠ none) ∧
      (∀ t ∈ keptStamps s, (rows s).phase t.publication ≠ none) ∧
      (∀ a ∈ keptLedger s, ∀ id, s.bundlePub a.bundle = some id → (rows s).phase id ≠ none) ∧
      (∀ x ∈ s.snaps, (rows s).phase x.publication ≠ none ∧
        (x.generation = 0 ∨ ∃ a ∈ keptLedger s, a.next = x.generation) ∧
        (x.version = 0 ∨ ∃ t ∈ keptStamps s, t.version = x.version)) ∧
      (∀ g, s.floorGen = some g → ∃ a ∈ keptLedger s, a.next = g) ∧
      ∀ p id, (s.reg.pub.wm p).mutable = some id ∨ (s.reg.pub.wm p).pending = some id ∨
        (s.reg.pub.wm p).restore = some id → id ∉ s.pruned := by
  refine ⟨fun id head => ?_, fun id bound => (present_iff_row s id).mp (inv.stage_present bound),
    fun row member => (present_iff_row s _).mp (inv.sources_present row member),
    fun t kept => (present_iff_row s _).mp (inv.stamps_present t kept),
    fun a _ id named => (present_iff_row s id).mp (inv.bundles_present a.bundle id named),
    fun x member => ⟨(present_iff_row s _).mp (inv.snaps_present x member), inv.snap_rows x member⟩,
    inv.floor_row, fun p id named gone => ?_⟩
  · have row := inv.head_present head
    simp [rows, row.2, inv.reg.pub.head_ready id head]
  · have clear := inv.pruned_unnamed id gone p
    rcases named with h | h | h
    · exact clear.1 h
    · exact clear.2.1 h
    · exact clear.2.2 h

/-- Nothing a reachable registry refers to is missing. -/
theorem reachable_references_resolve {placements : List Nat} {writer : Authority.Writer}
    (placed : writer.placement ∈ placements) {s : State}
    (run : Star (Step tm) (State.initial placements writer) s) :
    ∀ id ∈ refs s, (rows s).phase id ≠ none :=
  fun id member =>
    (present_iff_row s id).mp (refs_present (Inv.reach run (Inv.initial placed)) id member)

/-! ## What a prune spares -/

/-- **An allowed prune deletes nothing that is referred to.** The publication
is retired, so it is not the head; the stage is not bound to it; it is the
source of no retained attestation, so not of the floor's or the frontier's;
no retained timestamp row, no retained ledger row's bundle, and no retained
snapshot names it; no watermark is pending for it, and recovery reads no
restore slot that names it. -/
theorem prune_spares {s : State} {id : Nat} (allowed : Allowed tm s (.prune id)) :
    s.reg.pub.phase id = some .retired ∧ s.reg.pub.head ≠ some id ∧ s.reg.stagePub ≠ some id ∧
      (∀ row ∈ s.sources, row.2 ≠ id) ∧ (∀ t ∈ keptStamps s, t.publication ≠ id) ∧
      (∀ a ∈ keptLedger s, s.bundlePub a.bundle ≠ some id) ∧
      (∀ x ∈ s.snaps, x.publication ≠ id) ∧ restoreDead s id := by
  obtain ⟨retired, _, unreferenced, dead⟩ := allowed
  have refs := mem_refs (s := s) (id := id)
  exact ⟨retired, fun h => unreferenced (refs.mpr (.inl h)),
    fun h => unreferenced (refs.mpr (.inr (.inl h))),
    fun row member h => unreferenced (refs.mpr (.inr (.inr (.inl ⟨row, member, h⟩)))),
    fun t kept h => unreferenced (refs.mpr (.inr (.inr (.inr (.inl ⟨t, kept, h⟩))))),
    fun a kept h => unreferenced (refs.mpr (.inr (.inr (.inr (.inr (.inl ⟨a, kept, h⟩)))))),
    fun x member h => unreferenced (refs.mpr (.inr (.inr (.inr (.inr (.inr ⟨x, member, h⟩)))))),
    dead⟩

/-- A prune deletes one row: every other publication keeps its row, its
columns, and its manifest session, and no reference list changes. -/
theorem prune_removes_one_row (s : State) (id : Nat) :
    (∀ j, j ≠ id → (present (apply tm s (.prune id)) j ↔ present s j) ∧
        (apply tm s (.prune id)).reg.pub.pubs j = s.reg.pub.pubs j ∧
        (apply tm s (.prune id)).reg.manifest j = s.reg.manifest j) ∧
      (apply tm s (.prune id)).reg.pub.head = s.reg.pub.head ∧
      (apply tm s (.prune id)).sources = s.sources ∧
      keptStamps (apply tm s (.prune id)) = keptStamps s ∧
      keptLedger (apply tm s (.prune id)) = keptLedger s ∧
      (apply tm s (.prune id)).snaps = s.snaps := by
  refine ⟨fun j differs => ⟨?_, ?_, ?_⟩, rfl, rfl, rfl, rfl, rfl⟩
  · simp [present, apply, tombstone, Upkeep.pruneRow, differs]
  · simp [apply, tombstone, Upkeep.pruneRow, Publication.setPub, differs]
  · simp [apply, differs]

/-- **A row leaves the stored table only by its own prune**, and that prune
is allowed only when nothing refers to it. -/
theorem row_removed_only_by_prune {s t : State} (step : Step tm s t) {id : Nat}
    (row : present s id) : present t id ∨ (t = apply tm s (.prune id) ∧ id ∉ refs s) := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | registry e => exact .inl (present_registry allowed.1 row)
  | prune j =>
    by_cases same : j = id
    · subst same
      exact .inr ⟨rfl, allowed.2.2.1⟩
    · exact .inl (((prune_removes_one_row s j).1 id (Ne.symm same)).1.mpr row)
  | retain =>
    left
    cases head : s.reg.pub.head <;> simpa [apply, head, present] using row
  | _ => exact .inl row

/-- A row that something refers to is still there after any step. -/
theorem referenced_row_survives {s t : State} (step : Step tm s t) {id : Nat}
    (row : present s id) (referenced : id ∈ refs s) : present t id := by
  rcases row_removed_only_by_prune step row with kept | ⟨_, unreferenced⟩
  · exact kept
  · exact absurd referenced unreferenced

/-- A ledger prune never deletes the newest row, the row that set the floor,
or a row a snapshot names, and deletes only rows of the generation named. -/
theorem pruneLedger_spares {s : State} {g : Nat} (allowed : Allowed tm s (.pruneLedger g)) :
    g ≠ s.reg.release.ledger.length ∧ s.floorGen ≠ some g ∧ (∀ x ∈ s.snaps, x.generation ≠ g) ∧
      ∀ a ∈ keptLedger s, a.next ≠ g → a ∈ keptLedger (apply tm s (.pruneLedger g)) := by
  obtain ⟨_, older, unpinned⟩ := allowed
  simp only [pins, List.mem_append, Option.mem_toList, List.mem_map, not_or, not_exists,
    not_and] at unpinned
  refine ⟨older, fun h => unpinned.1 h, fun x member h => unpinned.2 x member h, ?_⟩
  intro a member differs
  simp only [keptLedger, List.mem_filter, decide_eq_true_eq] at member ⊢
  exact ⟨member.1, by simp [apply, member.2, differs]⟩

/-- A timestamp prune never deletes the newest row or a row a snapshot names,
and deletes only rows of the version named. -/
theorem pruneTimestamp_spares {s : State} {v : Nat} (allowed : Allowed tm s (.pruneTimestamp v)) :
    v ≠ s.reg.release.timestamps.length ∧ (∀ x ∈ s.snaps, x.version ≠ v) ∧
      ∀ t ∈ keptStamps s, t.version ≠ v → t ∈ keptStamps (apply tm s (.pruneTimestamp v)) := by
  obtain ⟨_, older, unpinned⟩ := allowed
  simp only [pins, List.mem_map, not_exists, not_and] at unpinned
  refine ⟨older, fun x member h => unpinned x member h, ?_⟩
  intro t member differs
  simp only [keptStamps, List.mem_filter, decide_eq_true_eq] at member ⊢
  exact ⟨member.1, by simp [apply, member.2, differs]⟩

/-- Forgetting an attestation keeps the source of every release at or above
the floor and of the frontier. -/
theorem forget_spares {s : State} {r : Nat} (allowed : Allowed tm s (.forget r)) :
    ∀ row ∈ s.sources, s.reg.channel.floor ≤ row.1 ∨ s.reg.channel.frontier = some row.1 →
      row ∈ (apply tm s (.forget r)).sources := by
  obtain ⟨_, below, other⟩ := allowed
  intro row member needed
  simp only [apply, List.mem_filter, decide_eq_true_eq]
  refine ⟨member, fun same => ?_⟩
  rcases needed with above | frontier
  · omega
  · exact other (same ▸ frontier)

/-! ## A pruned id is never used again -/

/-- A pruned publication stays pruned. -/
theorem pruned_stays {s t : State} (step : Step tm s t) {id : Nat} (gone : id ∈ s.pruned) :
    id ∈ t.pruned := by
  obtain ⟨e, _, rfl⟩ := step
  cases e with
  | prune j => exact List.mem_cons_of_mem j gone
  | retain => cases head : s.reg.pub.head <;> simpa [apply, head] using gone
  | _ => exact gone

/-- **A pruned id is never used again.** In every later state the
publication is still pruned, it is not the head, the stage is not bound to
it, and no transaction can create a publication with its id. -/
theorem pruned_never_reused {s t : State} (inv : Inv s) (run : Star (Step tm) s t) {id : Nat}
    (gone : id ∈ s.pruned) :
    id ∈ t.pruned ∧ t.reg.pub.head ≠ some id ∧ t.reg.stagePub ≠ some id ∧
      ∀ parent required now,
        ¬ Allowed tm t (.registry (.publication (.create id parent required now))) ∧
          ¬ Allowed tm t (.registry (.stageEdit id required now)) := by
  have still : id ∈ t.pruned := by
    induction run with
    | refl => exact gone
    | tail _ step ih => exact pruned_stays step ih
  have after := inv.reach run
  have low := after.pruned_minted still
  refine ⟨still, fun head => (after.head_present head).2 still,
    fun bound => after.stage_fresh id bound still, fun parent required now => ⟨?_, ?_⟩⟩ <;>
    · rintro ⟨_, extra⟩
      have high : t.minted ≤ id := extra
      omega

/-! ## Everything unreferenced can go -/

/-- While the pointer slot is free, recovery reads no restore slot and no
watermark is pending. -/
theorem slot_free_dead {s : State} (inv : Inv s) (free : s.reg.pub.slot = none) (id : Nat) :
    restoreDead s id := by
  intro p _
  have pending := inv.reg.pub.pending_slot p
  refine ⟨fun named => ?_, fun _ => ⟨?_, ?_⟩⟩
  · have := (pending id named).1
    simp [free] at this
  · cases waiting : (s.reg.pub.wm p).pending with
    | none => rfl
    | some j =>
      have := (pending j waiting).1
      simp [free] at this
  · rw [free]
    cases (s.reg.pub.wm p).mutable <;> simp

/-- **A retired publication that nothing refers to can be pruned** as soon as
no pointer phase or recovery holds the slot, and is then gone from the stored
table. -/
theorem unreferenced_can_be_pruned {s : State} (inv : Inv s) {id : Nat}
    (retired : s.reg.pub.phase id = some .retired) (kept : id ∉ s.pruned)
    (unreferenced : id ∉ refs s) (free : s.reg.pub.slot = none) :
    Allowed tm s (.prune id) ∧ (rows (apply tm s (.prune id))).phase id = none :=
  ⟨⟨retired, kept, unreferenced, slot_free_dead inv free id⟩, by simp [rows, apply]⟩

/-- A retention step other than `retain` adds no reference to any
publication. -/
theorem retention_adds_no_reference (s : State) {e : Event} (retention : e ≠ .retain)
    (other : ∀ x, e ≠ .registry x) : ∀ id ∈ refs (apply tm s e), id ∈ refs s := by
  intro id member
  rw [mem_refs] at member ⊢
  cases e with
  | registry x => exact absurd rfl (other x)
  | retain => exact absurd rfl retention
  | prune j =>
    rcases member with h | h | h | h | ⟨a, kept, named⟩ | h
    · exact .inl h
    · exact .inr (.inl h)
    · exact .inr (.inr (.inl h))
    · exact .inr (.inr (.inr (.inl h)))
    · refine .inr (.inr (.inr (.inr (.inl ⟨a, kept, ?_⟩))))
      change (if s.bundlePub a.bundle = some j then none else s.bundlePub a.bundle) = some id
        at named
      split at named
      · cases named
      · exact named
    · exact .inr (.inr (.inr (.inr (.inr h))))
  | pruneLedger g =>
    rcases member with h | h | h | h | ⟨a, kept, named⟩ | h
    · exact .inl h
    · exact .inr (.inl h)
    · exact .inr (.inr (.inl h))
    · exact .inr (.inr (.inr (.inl h)))
    · refine .inr (.inr (.inr (.inr (.inl ⟨a, ?_, named⟩))))
      simp only [keptLedger, List.mem_filter, decide_eq_true_eq] at kept ⊢
      exact ⟨kept.1, fun gone => kept.2 (by simp [apply, gone])⟩
    · exact .inr (.inr (.inr (.inr (.inr h))))
  | pruneTimestamp v =>
    rcases member with h | h | h | ⟨t, kept, named⟩ | h | h
    · exact .inl h
    · exact .inr (.inl h)
    · exact .inr (.inr (.inl h))
    · refine .inr (.inr (.inr (.inl ⟨t, ?_, named⟩)))
      simp only [keptStamps, List.mem_filter, decide_eq_true_eq] at kept ⊢
      exact ⟨kept.1, fun gone => kept.2 (by simp [apply, gone])⟩
    · exact .inr (.inr (.inr (.inr (.inl h))))
    · exact .inr (.inr (.inr (.inr (.inr h))))
  | forget r =>
    rcases member with h | h | ⟨row, source, named⟩ | h | h | h
    · exact .inl h
    · exact .inr (.inl h)
    · exact .inr (.inr (.inl ⟨row, (List.mem_filter.mp source).1, named⟩))
    · exact .inr (.inr (.inr (.inl h)))
    · exact .inr (.inr (.inr (.inr (.inl h))))
    · exact .inr (.inr (.inr (.inr (.inr h))))
  | dropSnapshot j =>
    rcases member with h | h | h | h | h | ⟨x, snap, named⟩
    · exact .inl h
    · exact .inr (.inl h)
    · exact .inr (.inr (.inl h))
    · exact .inr (.inr (.inr (.inl h)))
    · exact .inr (.inr (.inr (.inr (.inl h))))
    · exact .inr (.inr (.inr (.inr (.inr ⟨x, (List.mem_filter.mp snap).1, named⟩))))

/-- A snapshot's reference is dropped by `dropSnapshot`, which is always
allowed. -/
theorem snapshot_droppable {s : State} {id : Nat} (named : id ∈ snapRefs s) :
    Allowed tm s (.dropSnapshot id) ∧ id ∉ snapRefs (apply tm s (.dropSnapshot id)) := by
  refine ⟨named, ?_⟩
  simp [snapRefs, apply]

/-- A timestamp row's reference is dropped by `pruneTimestamp`, unless the
row is the newest or a snapshot names it. -/
theorem timestamp_droppable {s : State} {t : Timestamp} (kept : t ∈ keptStamps s)
    (older : t.version ≠ s.reg.release.timestamps.length)
    (unpinned : ∀ x ∈ s.snaps, x.version ≠ t.version) :
    Allowed tm s (.pruneTimestamp t.version) ∧
      ∀ u ∈ keptStamps (apply tm s (.pruneTimestamp t.version)), u.version ≠ t.version := by
  refine ⟨⟨⟨t, kept, rfl⟩, older, ?_⟩, ?_⟩
  · simp only [pins, List.mem_map, not_exists, not_and]
    exact unpinned
  · intro u member
    simp only [keptStamps, apply, List.mem_filter, List.mem_cons, not_or,
      decide_eq_true_eq] at member
    exact member.2.1

/-- A ledger row's reference is dropped by `pruneLedger`, unless the row is
the newest, set the floor, or is named by a snapshot. -/
theorem ledger_droppable {s : State} {a : Advance} (kept : a ∈ keptLedger s)
    (older : a.next ≠ s.reg.release.ledger.length) (floor : s.floorGen ≠ some a.next)
    (unpinned : ∀ x ∈ s.snaps, x.generation ≠ a.next) :
    Allowed tm s (.pruneLedger a.next) ∧
      ∀ b ∈ keptLedger (apply tm s (.pruneLedger a.next)), b.next ≠ a.next := by
  refine ⟨⟨⟨a, kept, rfl⟩, older, ?_⟩, ?_⟩
  · simp only [pins, List.mem_append, Option.mem_toList, List.mem_map, not_or, not_exists,
      not_and]
    exact ⟨floor, unpinned⟩
  · intro b member
    simp only [keptLedger, apply, List.mem_filter, List.mem_cons, not_or,
      decide_eq_true_eq] at member
    exact member.2.1

/-- An attestation's reference is dropped by `forget` once the floor has
passed its release and the release is not the frontier. -/
theorem attestation_droppable {s : State} {r : Nat} (attested : r ∈ s.reg.channel.attested)
    (below : r < s.reg.channel.floor) (other : s.reg.channel.frontier ≠ some r) :
    Allowed tm s (.forget r) ∧ ∀ row ∈ (apply tm s (.forget r)).sources, row.1 ≠ r := by
  refine ⟨⟨attested, below, other⟩, ?_⟩
  intro row member
  simp only [apply, List.mem_filter, decide_eq_true_eq] at member
  exact member.2

/-- **A retired publication that only snapshots refer to can be pruned** by
retention alone: the snapshots are dropped and the row is deleted. -/
theorem snapshot_only_can_be_pruned {s : State} (inv : Inv s) {id : Nat}
    (retired : s.reg.pub.phase id = some .retired) (kept : id ∉ s.pruned)
    (free : s.reg.pub.slot = none)
    (only : id ∉ headRefs s ++ stageRefs s ++ channelRefs s ++ stampRefs s ++ ledgerRefs s) :
    CanReach (Step tm) (fun t => id ∈ t.pruned ∧ (rows t).phase id = none) s := by
  let mid := apply tm s (.dropSnapshot id)
  have reached : Star (Step tm) s mid ∧ Inv mid := by
    by_cases named : id ∈ snapRefs s
    · exact ⟨.single ⟨.dropSnapshot id, named, rfl⟩, inv.dropSnapshot id⟩
    · have same : mid = s := by
        have all : s.snaps.filter (fun x => decide (x.publication ≠ id)) = s.snaps := by
          apply List.filter_eq_self.mpr
          intro x member
          simp only [decide_eq_true_eq]
          rintro rfl
          exact named (List.mem_map.mpr ⟨x, member, rfl⟩)
        show ({ s with snaps := s.snaps.filter fun x => decide (x.publication ≠ id) } : State) = s
        rw [all]
      rw [same]
      exact ⟨.refl s, inv⟩
  have unreferenced : id ∉ refs mid := by
    intro member
    have parts : id ∈ headRefs s ++ stageRefs s ++ channelRefs s ++ stampRefs s ++ ledgerRefs s ∨
        id ∈ snapRefs mid := List.mem_append.mp member
    rcases parts with rest | snap
    · exact only rest
    · simp only [snapRefs, mid, apply, List.mem_map, List.mem_filter, decide_eq_true_eq] at snap
      obtain ⟨x, ⟨_, differs⟩, same⟩ := snap
      exact differs same
  have last := unreferenced_can_be_pruned (tm := tm) reached.2 (id := id) retired kept
    unreferenced free
  exact ⟨apply tm mid (.prune id), reached.1.trans (.single ⟨.prune id, last.1, rfl⟩),
    List.mem_cons_self, last.2⟩

end Hub.Publish.RegistryUpkeep
