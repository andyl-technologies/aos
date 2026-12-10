import Hub.Publish.Upkeep

/-!
# Publication upkeep: what always holds

The invariant of `Hub.Publish.Upkeep` and the safety properties that follow
from it. The first field of the invariant is the invariant of the publication
protocol, so every theorem of `Hub.Publish.Invariant` holds of the rows in
every state the layer can reach, with pruning and catch-up running at any
time between a publisher's steps.

## Pruning

A prune is accepted only for a publication nothing needs (`prune_spares`): it
is retired, so it is not the head; it is not pinned; no servable placement
names it; no watermark is pending for it; no catch-up installs it; and every
`restore` slot that names it is one recovery will not read. It deletes one
row with its declarations and presence records and touches no other row, the
head, the slot, or any store (`prune_removes_one_row`), and it leaves every
watermark that a recovery may still read exactly as it was
(`prune_keeps_live_watermarks`).

## Ids

A pruned id has no row, so the unique key no longer protects it. The counter
does (`used_id_refused`, `pruned_stays`). A publication that failed or was
retired is therefore never the head again, whether or not its row was pruned
in between (`finished_never_head`, `pruned_never_reused`).

## Catch-up

A placement that serves mutable paths holds the head's pointers, has nothing
in transit, and holds every object the head declares
(`served_has_everything`). That is true of a placement brought up by a
catch-up exactly as of one the publisher required, because the invariant
tracks, for every publication a watermark names as installed, as the one to
restore, or as the one being installed, that the placement holds its objects.
A catch-up changes no publication row, never moves the head, and never
touches a placement a pointer phase is working on
(`catch_up_keeps_pointer_phase`); the two exclude each other on a placement
in both directions (`catching_blocks_advance`,
`pointer_phase_blocks_catch_up`).

## Theorems

* `Publication.apply_placements`: no publication step changes the placements.
* `Publication.none_stays`: an id with no row gets one only by `create`.
* `Publication.committed_stays`: a publication that is or was the head stays
  so.
* `Publication.retired_stays`: a retired publication stays retired.
* `Publication.row_frozen`: a publication past `preparing` keeps its
  declarations and presence records.
* `Publication.mutable_origin`, `Publication.restore_origin`: where the
  publication a watermark names after a step came from.
* `Publication.auto_keeps`: a background step keeps the head and keeps or
  frees the slot.
* `Publication.Inv.clearWatermark`, `Publication.Inv.setPointer`,
  `Publication.Inv.install`, `Publication.Inv.pruneRow`: the four writes the
  layer makes to the publication rows keep the publication invariant.
* `Inv.initial`, `Inv.baseStep`, `Inv.pin`, `Inv.unpin`, `Inv.prune`,
  `Inv.copyObject`, `Inv.catchBegin`, `Inv.setCop`, `Inv.catchLand`,
  `Inv.catchFinish`, `Inv.catchAbort`, `Inv.step`, `Inv.reach`: the invariant
  holds initially, is preserved by each event, and so holds in every
  reachable state.
* `holdsObjects_of`: holding a publication's objects survives any step that
  keeps its row and the copy records.
* `prune_spares`: a prune is accepted only for a publication nothing needs.
* `prune_removes_one_row`: a prune deletes one row and touches no other row,
  the head, the slot, or a store.
* `prune_keeps_other_watermarks`: a prune changes a watermark only where it
  named the pruned publication.
* `prune_keeps_live_watermarks`: a prune changes no watermark a recovery may
  read.
* `live_restore_exists`: a `restore` slot names a publication whose row
  exists.
* `head_complete`: the head has every declared object on every required
  placement.
* `served_has_everything`: a servable placement holds the head's pointers,
  has nothing in transit, and holds every object the head declares.
* `catch_finish_installs`: finishing a catch-up records the publication whose
  pointers and objects are on the placement.
* `catching_blocks_advance`: a publisher's advance waits for a catch-up.
* `pointer_phase_blocks_catch_up`: a catch-up waits for a pointer phase.
* `catch_up_keeps_pointer_phase`: a catch-up step changes no head, slot,
  epoch, publication row, or placement a pointer phase is working on.
* `head_moves_only_by_commit`: only a commit changes the head.
* `minted_monotone`: the id counter never goes backward.
* `used_id_refused`: a `create` below the counter is refused.
* `over_stays`: a failed or retired publication stays so until it is pruned.
* `pruned_stays`: a used id with no row never gets one.
* `finished_stays`, `finished_never_head`: over any run a failed, retired, or
  pruned publication is never preparing, writing pointers, ready, or the head
  again.
* `pruned_never_reused`: after a prune the id never names a publication.
-/

namespace Hub.Publish.Publication

variable {tm : Timing}

/-! ## Facts about publication steps the layer relies on -/

/-- No step of the publication protocol changes the placement list. -/
theorem apply_placements (s : State) (e : Event) : (apply tm s e).placements = s.placements := by
  cases e <;> simp only [apply, failed] <;> (try split) <;> rfl

/-- An id with no row stays without one under every step but its own
`create`. -/
theorem none_stays {s : State} (inv : Inv s) {e : Event} (allowed : Allowed s e) {id : Nat}
    (absent : s.phase id = none)
    (other : ∀ parent required now, e ≠ .create id parent required now) :
    (apply tm s e).phase id = none := by
  have isHead := inv.head_ready id
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply, failed] <;>
    (try split) <;> grind [holds, overdue, setPhase]

/-- A publication that is or was the head stays so under every step. -/
theorem committed_stays {s : State} (inv : Inv s) {e : Event} (allowed : Allowed s e) {id : Nat}
    (was : s.phase id = some .ready ∨ s.phase id = some .retired) :
    (apply tm s e).phase id = some .ready ∨ (apply tm s e).phase id = some .retired := by
  have isHead := inv.ready_head id
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply, failed] <;>
    (try split) <;> grind [holds, overdue, setPhase]

/-- A retired publication stays retired under every step. -/
theorem retired_stays {s : State} (inv : Inv s) {e : Event} (allowed : Allowed s e) {id : Nat}
    (was : s.phase id = some .retired) : (apply tm s e).phase id = some .retired := by
  have isHead := inv.head_ready id
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply, failed] <;>
    (try split) <;> grind [holds, overdue, setPhase]

/-- The declarations and presence records of a publication that left
`preparing` are changed by no step. -/
theorem row_frozen {s : State} {e : Event} (allowed : Allowed s e) {id : Nat} {phase : Phase}
    (row : s.phase id = some phase) (past : phase ≠ .preparing) :
    (apply tm s e).pubs id = s.pubs id := by
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply, failed] <;>
    (try split) <;> grind [setPub]

/-- A watermark's `mutable` after a step names a publication it named before,
the one its `restore` named, or the slot holder it was pending for. -/
theorem mutable_origin {s : State} {e : Event} (allowed : Allowed s e) {p id : Nat}
    (named : ((apply tm s e).wm p).mutable = some id) :
    (s.wm p).mutable = some id ∨ (s.wm p).restore = some id ∨
      ((s.wm p).pending = some id ∧ s.phase id = some .writingPointers) := by
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply, failed] at named <;>
    (try split at named) <;> grind [holds, setWm]

/-- A watermark's `restore` after a step names a publication it named before,
or the one its `mutable` named. -/
theorem restore_origin {s : State} {e : Event} (allowed : Allowed s e) {p id : Nat}
    (named : ((apply tm s e).wm p).restore = some id) :
    (s.wm p).restore = some id ∨ (s.wm p).mutable = some id := by
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply, failed] at named <;>
    (try split at named) <;> grind [holds, setWm]

/-- A background step leaves the head alone, and leaves the pointer slot
alone or frees it. -/
theorem auto_keeps {s : State} {e : Event} (auto : Auto e) (allowed : Allowed s e) :
    (apply tm s e).head = s.head ∧
      ((apply tm s e).slot = s.slot ∨ (apply tm s e).slot = none) := by
  cases e <;> simp only [Auto] at auto <;> simp only [apply, failed] <;> (try split) <;> simp

/-- Clearing a watermark that is not pending keeps the invariant. -/
theorem Inv.clearWatermark {s : State} (inv : Inv s) {p : Nat} (idle : (s.wm p).pending = none) :
    Inv { s with wm := setWm s p ⟨none, none, none⟩ } := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  constructor <;> grind [setWm]

/-- Writing a placement's pointers while its watermark names no installed
publication keeps the invariant. -/
theorem Inv.setPointer {s : State} (inv : Inv s) {p : Nat} (v : Option Nat)
    (unnamed : (s.wm p).mutable = none) :
    Inv { s with pointer := fun q => if q = p then v else s.pointer q } := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  constructor <;> grind

/-- Recording as installed, on a placement of the registry whose watermark is
not pending, a publication that is or was the head and whose pointers are
physically there keeps the invariant. -/
theorem Inv.install {s : State} (inv : Inv s) {p h : Nat} (placed : p ∈ s.placements)
    (idle : (s.wm p).pending = none) (there : s.pointer p = some h)
    (was : s.phase h = some .ready ∨ s.phase h = some .retired) :
    Inv { s with wm := setWm s p ⟨some h, none, none⟩ } := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  constructor <;> grind [setWm]

/-- Deleting a retired publication row, and clearing the watermark fields
that name it as installed or as the publication to restore, keeps the
invariant. -/
theorem Inv.pruneRow {s : State} (inv : Inv s) {id : Nat} (retired : s.phase id = some .retired) :
    Inv (Upkeep.pruneRow s id) := by
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv
  constructor <;> simp only [Upkeep.pruneRow] <;> grind [setPub, complete]

end Hub.Publish.Publication

namespace Hub.Publish.Upkeep

open Hub.Publish.Publication (Phase Pub Watermark OpStatus Timing setWm setPub servable)

variable {tm : Timing}

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- The publication rows satisfy the invariant of the publication
  protocol. -/
  base : Publication.Inv s.pub
  /-- Every publication row has an id below the counter. -/
  minted_bound : ∀ id, s.pub.phase id ≠ none → id < s.minted
  /-- A pinned publication is or was the head. -/
  pins_committed : ∀ id ∈ s.pins,
    s.pub.phase id = some .ready ∨ s.pub.phase id = some .retired
  /-- While a catch-up is in progress on a placement of the registry, its
  watermark names nothing and no pointer write of a pointer phase is in
  transit to it. -/
  catching_idle : ∀ p h, s.catching p = some h →
    p ∈ s.pub.placements ∧ (s.pub.wm p).mutable = none ∧ (s.pub.wm p).pending = none ∧
      s.pub.op p = none
  /-- A catch-up installs a publication that is or was the head. -/
  catching_committed : ∀ p h, s.catching p = some h →
    s.pub.phase h = some .ready ∨ s.pub.phase h = some .retired
  /-- A catch-up pointer write is outstanding only while a catch-up is in
  progress. -/
  cop_catching : ∀ p, s.cop p ≠ none → s.catching p ≠ none
  /-- A placement holds every object of the publication its watermark names
  as installed. -/
  installed_objects : ∀ p id, (s.pub.wm p).mutable = some id → holdsObjects s p id
  /-- A placement holds every object of the publication its watermark would
  restore. -/
  restore_objects : ∀ p id, (s.pub.wm p).restore = some id → holdsObjects s p id
  /-- A placement holds every object of the publication a catch-up is
  installing on it. -/
  catching_objects : ∀ p h, s.catching p = some h → holdsObjects s p h

/-- A registry with no publication satisfies the invariant. -/
theorem Inv.initial (placements : List Nat) : Inv (State.initial placements) := by
  refine ⟨Publication.Inv.initial placements, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [State.initial, Publication.State.initial]

/-- A placement that holds a publication's objects still does when the
publication's row is unchanged and no copy record is removed. -/
theorem holdsObjects_of {s t : State} {p id : Nat} (held : holdsObjects s p id)
    (row : t.pub.pubs id = s.pub.pubs id) (copies : ∀ x ∈ s.received, x ∈ t.received) :
    holdsObjects t p id := by
  intro o declared
  rw [row] at declared ⊢
  exact (held o declared).imp (fun h => h) (copies _)

/-- A publication step keeps the invariant. -/
theorem Inv.baseStep {s : State} (inv : Inv s) {e : Publication.Event}
    (allowed : Allowed s (.base e)) : Inv (apply tm s (.base e)) := by
  obtain ⟨permitted, extra⟩ := allowed
  have b := inv.base
  have frozen : ∀ p id, (s.pub.wm p).mutable = some id ∨ (s.pub.wm p).restore = some id ∨
      s.catching p = some id → (Publication.apply tm s.pub e).pubs id = s.pub.pubs id := by
    intro p id named
    have past : ∃ phase, s.pub.phase id = some phase ∧ phase ≠ .preparing := by
      rcases named with m | r | c
      · rcases b.mutable_phase p id m with h | h | h <;> exact ⟨_, h, by simp⟩
      · rcases b.restore_phase p id r with h | h <;> exact ⟨_, h, by simp⟩
      · rcases inv.catching_committed p id c with h | h <;> exact ⟨_, h, by simp⟩
    obtain ⟨phase, row, ne⟩ := past
    exact Publication.row_frozen permitted row ne
  refine ⟨b.step ⟨e, permitted, rfl⟩, ?_, ?_, ?_, ?_, inv.cop_catching, ?_, ?_, ?_⟩
  · intro id present
    by_cases created : ∃ parent required now, e = .create id parent required now
    · obtain ⟨parent, required, now, rfl⟩ := created
      simp [apply, mintAfter]
    · have old : s.pub.phase id ≠ none := fun absent =>
        present (Publication.none_stays b permitted absent
          (fun parent required now eq => created ⟨parent, required, now, eq⟩))
      have bound := inv.minted_bound id old
      have grows : s.minted ≤ mintAfter s e := by
        cases e <;> simp only [mintAfter, baseExtra] at extra ⊢ <;> omega
      exact Nat.lt_of_lt_of_le bound grows
  · intro id pinned
    exact Publication.committed_stays b permitted (inv.pins_committed id pinned)
  · intro p h catching
    change s.catching p = some h at catching
    obtain ⟨placed, m, pend, op⟩ := inv.catching_idle p h catching
    clear frozen
    simp only [apply]
    rw [Publication.apply_placements]
    refine ⟨placed, ?_⟩
    cases e <;> simp only [Publication.Allowed] at permitted <;>
      simp only [baseExtra] at extra <;>
      simp only [Publication.apply, Publication.failed] <;> (try split) <;>
      grind [Publication.holds, setWm, Publication.setOp]
  · intro p h catching
    exact Publication.committed_stays b permitted (inv.catching_committed p h catching)
  · intro p id named
    have row : (Publication.apply tm s.pub e).pubs id = s.pub.pubs id ∧ holdsObjects s p id := by
      rcases Publication.mutable_origin permitted named with m | r | ⟨pend, writing⟩
      · exact ⟨frozen p id (.inl m), inv.installed_objects p id m⟩
      · exact ⟨frozen p id (.inr (.inl r)), inv.restore_objects p id r⟩
      · refine ⟨Publication.row_frozen permitted writing (by simp), fun o declared => .inl ?_⟩
        exact b.immutables id (.inl writing) p (b.pending_slot p id pend).2 o declared
    exact holdsObjects_of row.2 row.1 (fun _ h => h)
  · intro p id named
    rcases Publication.restore_origin permitted named with r | m
    · exact holdsObjects_of (inv.restore_objects p id r) (frozen p id (.inr (.inl r)))
        (fun _ h => h)
    · exact holdsObjects_of (inv.installed_objects p id m) (frozen p id (.inl m)) (fun _ h => h)
  · intro p h catching
    exact holdsObjects_of (inv.catching_objects p h catching) (frozen p h (.inr (.inr catching)))
      (fun _ h => h)

/-- Taking a pin keeps the invariant. -/
theorem Inv.pin {s : State} (inv : Inv s) {id : Nat} (allowed : Allowed s (.pin id)) :
    Inv (apply tm s (.pin id)) := by
  refine ⟨inv.base, inv.minted_bound, ?_, inv.catching_idle, inv.catching_committed,
    inv.cop_catching, inv.installed_objects, inv.restore_objects, inv.catching_objects⟩
  intro j pinned
  rcases List.mem_cons.mp pinned with rfl | old
  · exact allowed
  · exact inv.pins_committed j old

/-- Dropping a pin keeps the invariant. -/
theorem Inv.unpin {s : State} (inv : Inv s) (id : Nat) : Inv (apply tm s (.unpin id)) :=
  ⟨inv.base, inv.minted_bound, fun j pinned => inv.pins_committed j (List.mem_of_mem_erase pinned),
    inv.catching_idle, inv.catching_committed, inv.cop_catching, inv.installed_objects,
    inv.restore_objects, inv.catching_objects⟩

/-- Pruning a publication keeps the invariant. -/
theorem Inv.prune {s : State} (inv : Inv s) {id : Nat} (allowed : Allowed s (.prune id)) :
    Inv (apply tm s (.prune id)) := by
  obtain ⟨retired, unpinned, clear⟩ := allowed
  have notCatching : ∀ p, s.catching p ≠ some id := fun p c =>
    (clear p (inv.catching_idle p id c).1).2.1 c
  have other : ∀ j, j ≠ id → (pruneRow s.pub id).pubs j = s.pub.pubs j := by
    intro j ne; simp [pruneRow, setPub, ne]
  refine ⟨inv.base.pruneRow retired, ?_, ?_, ?_, ?_, inv.cop_catching, ?_, ?_, ?_⟩
  · intro j present
    exact inv.minted_bound j (by simp only [apply, pruneRow] at present; grind)
  · intro j pinned
    have := inv.pins_committed j pinned
    have ne : j ≠ id := fun eq => unpinned (eq ▸ pinned)
    simp only [apply, pruneRow]
    grind
  · intro p h catching
    have := inv.catching_idle p h catching
    simp only [apply, pruneRow]
    grind
  · intro p h catching
    have := inv.catching_committed p h catching
    have ne : h ≠ id := fun eq => notCatching p (eq ▸ catching)
    simp only [apply, pruneRow]
    grind
  · intro p j named
    have old : (s.pub.wm p).mutable = some j ∧ j ≠ id := by
      simp only [apply, pruneRow] at named; grind
    exact holdsObjects_of (inv.installed_objects p j old.1) (other j old.2) (fun _ h => h)
  · intro p j named
    have old : (s.pub.wm p).restore = some j ∧ j ≠ id := by
      simp only [apply, pruneRow] at named; grind
    exact holdsObjects_of (inv.restore_objects p j old.1) (other j old.2) (fun _ h => h)
  · intro p h catching
    have ne : h ≠ id := fun eq => notCatching p (eq ▸ catching)
    exact holdsObjects_of (inv.catching_objects p h catching) (other h ne) (fun _ h => h)

/-- Recording a copied object keeps the invariant. -/
theorem Inv.copyObject {s : State} (inv : Inv s) (p o : Nat) :
    Inv (apply tm s (.copyObject p o)) :=
  ⟨inv.base, inv.minted_bound, inv.pins_committed, inv.catching_idle, inv.catching_committed,
    inv.cop_catching,
    fun q id named => holdsObjects_of (inv.installed_objects q id named) rfl
      (fun _ h => List.mem_cons_of_mem _ h),
    fun q id named => holdsObjects_of (inv.restore_objects q id named) rfl
      (fun _ h => List.mem_cons_of_mem _ h),
    fun q h catching => holdsObjects_of (inv.catching_objects q h catching) rfl
      (fun _ h => List.mem_cons_of_mem _ h)⟩

/-- Beginning a catch-up keeps the invariant. -/
theorem Inv.catchBegin {s : State} (inv : Inv s) {p : Nat} (allowed : Allowed s (.catchBegin p)) :
    Inv (apply tm s (.catchBegin p)) := by
  obtain ⟨placed, idle, behind, ⟨quiet, _⟩, noOp, h, head, held⟩ := allowed
  have ready := inv.base.head_ready h head
  refine ⟨inv.base.clearWatermark quiet, inv.minted_bound, inv.pins_committed, ?_, ?_, ?_, ?_, ?_,
    ?_⟩
  · intro q x catching
    have := inv.catching_idle q x
    simp only [apply, setCatching] at catching ⊢
    grind [setWm]
  · intro q x catching
    have := inv.catching_committed q x
    simp only [apply, setCatching] at catching ⊢
    grind
  · intro q outstanding
    have := inv.cop_catching q outstanding
    simp only [apply, setCatching]
    grind
  · intro q id named
    have old : (s.pub.wm q).mutable = some id := by
      simp only [apply] at named; grind [setWm]
    exact holdsObjects_of (inv.installed_objects q id old) rfl (fun _ h => h)
  · intro q id named
    have old : (s.pub.wm q).restore = some id := by
      simp only [apply] at named; grind [setWm]
    exact holdsObjects_of (inv.restore_objects q id old) rfl (fun _ h => h)
  · intro q x catching
    have source : (q = p ∧ x = h) ∨ s.catching q = some x := by
      simp only [apply, setCatching] at catching; grind
    rcases source with ⟨rfl, rfl⟩ | old
    · exact holdsObjects_of held rfl (fun _ h => h)
    · exact holdsObjects_of (inv.catching_objects q x old) rfl (fun _ h => h)

/-- A change to the catch-up pointer write that leaves it outstanding only
where a catch-up is in progress keeps the invariant. -/
theorem Inv.setCop {s : State} (inv : Inv s) {p : Nat} (v : Option OpStatus)
    (during : v ≠ none → s.catching p ≠ none) : Inv { s with cop := setCop s p v } := by
  refine ⟨inv.base, inv.minted_bound, inv.pins_committed, inv.catching_idle,
    inv.catching_committed, ?_, inv.installed_objects, inv.restore_objects, inv.catching_objects⟩
  intro q outstanding
  have := inv.cop_catching q
  simp only [Upkeep.setCop] at outstanding
  grind

/-- The catch-up's pointer write landing keeps the invariant. -/
theorem Inv.catchLand {s : State} (inv : Inv s) {p : Nat} (allowed : Allowed s (.catchLand p)) :
    Inv (apply tm s (.catchLand p)) := by
  have during : s.catching p ≠ none := inv.cop_catching p (by simp [show s.cop p = _ from allowed])
  obtain ⟨h, catching⟩ := Option.ne_none_iff_exists'.mp during
  obtain ⟨_, unnamed, _, _⟩ := inv.catching_idle p h catching
  have moved : Inv { s with
      pub := { s.pub with pointer := fun q => if q = p then s.catching p else s.pub.pointer q } } :=
    ⟨inv.base.setPointer _ unnamed, inv.minted_bound, inv.pins_committed, inv.catching_idle,
      inv.catching_committed, inv.cop_catching, inv.installed_objects, inv.restore_objects,
      inv.catching_objects⟩
  exact moved.setCop (some .landed) (fun _ => during)

/-- Finishing a catch-up keeps the invariant. -/
theorem Inv.catchFinish {s : State} (inv : Inv s) {p : Nat}
    (allowed : Allowed s (.catchFinish p)) : Inv (apply tm s (.catchFinish p)) := by
  obtain ⟨during, settled, there⟩ := allowed
  obtain ⟨h, catching⟩ := Option.ne_none_iff_exists'.mp during
  obtain ⟨placed, _, quiet, _⟩ := inv.catching_idle p h catching
  have installed := inv.base.install placed quiet (there.trans catching)
    (inv.catching_committed p h catching)
  simp only [apply, catching]
  refine ⟨installed, inv.minted_bound, inv.pins_committed, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro q x c
    have := inv.catching_idle q x
    simp only [setCatching] at c
    grind [setWm]
  · intro q x c
    have := inv.catching_committed q x
    simp only [setCatching] at c
    grind
  · intro q outstanding
    have := inv.cop_catching q outstanding
    simp only [setCatching]
    grind
  · intro q id named
    have source : (q = p ∧ id = h) ∨ (s.pub.wm q).mutable = some id := by
      simp only [setWm] at named; grind
    rcases source with ⟨rfl, rfl⟩ | old
    · exact holdsObjects_of (inv.catching_objects q id catching) rfl (fun _ h => h)
    · exact holdsObjects_of (inv.installed_objects q id old) rfl (fun _ h => h)
  · intro q id named
    have old : (s.pub.wm q).restore = some id := by
      simp only [setWm] at named; grind
    exact holdsObjects_of (inv.restore_objects q id old) rfl (fun _ h => h)
  · intro q x c
    have old : s.catching q = some x := by
      simp only [setCatching] at c; grind
    exact holdsObjects_of (inv.catching_objects q x old) rfl (fun _ h => h)

/-- Giving a settled catch-up up keeps the invariant. -/
theorem Inv.catchAbort {s : State} (inv : Inv s) {p : Nat} (allowed : Allowed s (.catchAbort p)) :
    Inv (apply tm s (.catchAbort p)) := by
  obtain ⟨_, settled⟩ := allowed
  refine ⟨inv.base, inv.minted_bound, inv.pins_committed, ?_, ?_, ?_, inv.installed_objects,
    inv.restore_objects, ?_⟩
  · intro q x c
    have := inv.catching_idle q x
    simp only [apply, setCatching] at c ⊢
    grind
  · intro q x c
    have := inv.catching_committed q x
    simp only [apply, setCatching] at c ⊢
    grind
  · intro q outstanding
    have := inv.cop_catching q outstanding
    simp only [apply, setCatching] at outstanding ⊢
    grind
  · intro q x c
    have old : s.catching q = some x := by
      simp only [apply, setCatching] at c; grind
    exact holdsObjects_of (inv.catching_objects q x old) rfl (fun _ h => h)

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | base e => exact inv.baseStep allowed
  | pin id => exact inv.pin allowed
  | unpin id => exact inv.unpin id
  | prune id => exact inv.prune allowed
  | copyObject p o => exact inv.copyObject p o
  | catchBegin p => exact inv.catchBegin allowed
  | catchDispatch p => exact inv.setCop (some .flying) (fun _ => allowed.1)
  | catchLand p => exact inv.catchLand allowed
  | catchLose p =>
    exact inv.setCop (some .lost)
      (fun _ => inv.cop_catching p (by simp [show s.cop p = _ from allowed]))
  | catchSettle p => exact inv.setCop none (fun h => absurd rfl h)
  | catchFinish p => exact inv.catchFinish allowed
  | catchAbort p => exact inv.catchAbort allowed

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (run : Star (Step tm) s t) (inv : Inv s) : Inv t := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step

/-! ## Pruning removes nothing that is needed -/

/-- A prune is accepted only for a publication nothing needs: it is retired,
so it is not the head; it is not pinned; no placement that serves mutable
paths names it; no watermark is pending for it and no catch-up installs it;
and every `restore` slot that names it is at rest, so no recovery will read
it. -/
theorem prune_spares {s : State} (inv : Inv s) {id : Nat} (allowed : Allowed s (.prune id)) :
    s.pub.phase id = some .retired ∧ s.pub.head ≠ some id ∧ id ∉ s.pins ∧
      (∀ p, servable s.pub p → (s.pub.wm p).mutable ≠ some id) ∧
      (∀ p, (s.pub.wm p).pending ≠ some id) ∧ (∀ p, s.catching p ≠ some id) ∧
      ∀ p, (s.pub.wm p).restore = some id → atRest s.pub p := by
  obtain ⟨retired, unpinned, clear⟩ := allowed
  have notHead : s.pub.head ≠ some id := fun head => by
    have := inv.base.head_ready id head
    simp [retired] at this
  have placed : ∀ p, p ∉ s.pub.placements → s.pub.wm p = ⟨none, none, none⟩ := inv.base.wm_placed
  refine ⟨retired, notHead, unpinned, ?_, ?_, ?_, ?_⟩
  · rintro p ⟨_, named⟩ same
    exact notHead (named.symm.trans same)
  · intro p pending
    by_cases member : p ∈ s.pub.placements
    · exact (clear p member).1 pending
    · simp [placed p member] at pending
  · intro p catching
    exact (clear p (inv.catching_idle p id catching).1).2.1 catching
  · intro p named
    by_cases member : p ∈ s.pub.placements
    · exact (clear p member).2.2 named
    · simp [placed p member] at named

/-- A prune deletes one row. Every other publication keeps its state, its
declarations, and its presence records, and the head, the pointer slot, its
epoch, and every store's pointers are untouched. -/
theorem prune_removes_one_row (s : State) (id : Nat) :
    (apply tm s (.prune id)).pub.phase id = none ∧
      (∀ j, j ≠ id → (apply tm s (.prune id)).pub.phase j = s.pub.phase j ∧
        (apply tm s (.prune id)).pub.pubs j = s.pub.pubs j) ∧
      (apply tm s (.prune id)).pub.head = s.pub.head ∧
      (apply tm s (.prune id)).pub.slot = s.pub.slot ∧
      (apply tm s (.prune id)).pub.epoch = s.pub.epoch ∧
      (apply tm s (.prune id)).pub.pointer = s.pub.pointer ∧
      (apply tm s (.prune id)).received = s.received := by
  simp only [apply, pruneRow, setPub]
  grind

/-- A prune changes a watermark only by clearing a field that named the
pruned publication. -/
theorem prune_keeps_other_watermarks (s : State) (id p : Nat)
    (installed : (s.pub.wm p).mutable ≠ some id) (restore : (s.pub.wm p).restore ≠ some id) :
    (apply tm s (.prune id)).pub.wm p = s.pub.wm p := by
  simp [apply, pruneRow, installed, restore]

/-- A prune leaves alone every watermark a recovery may still read: one that
is pending, or whose `mutable` names the pointer slot's holder. Recovery
therefore restores exactly what was recorded, from a row that still
exists. -/
theorem prune_keeps_live_watermarks {s : State} (inv : Inv s) {id : Nat}
    (allowed : Allowed s (.prune id)) {p : Nat} (live : ¬ atRest s.pub p) :
    (apply tm s (.prune id)).pub.wm p = s.pub.wm p := by
  obtain ⟨retired, _, _, _, _, _, dead⟩ := prune_spares inv allowed
  have b := inv.base
  refine prune_keeps_other_watermarks s id p (fun named => live ⟨?_, .inr ?_⟩)
    (fun named => live (dead p named))
  · cases pending : (s.pub.wm p).pending with
    | none => rfl
    | some x =>
      have := b.exclusive p x pending
      rw [named] at this
      cases this
  · intro same
    have := b.slot_phase id (same.symm.trans named)
    simp [retired] at this

/-- A restore slot a recovery may still read names a publication whose row
exists: pruning never removed it. -/
theorem live_restore_exists {s : State} (inv : Inv s) {p id : Nat}
    (named : (s.pub.wm p).restore = some id) :
    s.pub.phase id = some .ready ∨ s.pub.phase id = some .retired :=
  inv.base.restore_phase p id named

/-! ## A servable placement has everything -/

/-- The head has every declared object recorded present on every required
placement, in the layer as in the publication protocol. -/
theorem head_complete {s : State} (inv : Inv s) {id : Nat} (head : s.pub.head = some id) :
    Publication.complete (s.pub.pubs id) :=
  Publication.head_complete inv.base head

/-- A placement that serves mutable paths physically holds the head's
pointers, has no pointer write in transit from a pointer phase or from a
catch-up, has no catch-up in progress, and holds every object the head
declares. It never serves a pointer to an object it has not received. -/
theorem served_has_everything {s : State} (inv : Inv s) {p : Nat} (served : servable s.pub p) :
    s.pub.pointer p = s.pub.head ∧ s.pub.op p = none ∧ s.cop p = none ∧ s.catching p = none ∧
      headOn s p := by
  obtain ⟨pointer, op⟩ := Publication.served_pointers_are_head inv.base served
  obtain ⟨isSome, named⟩ := served
  obtain ⟨h, head⟩ := Option.isSome_iff_exists.mp isSome
  have idle : s.catching p = none := by
    cases c : s.catching p with
    | none => rfl
    | some x =>
      have := (inv.catching_idle p x c).2.1
      rw [named, head] at this
      cases this
  have settled : s.cop p = none := by
    cases c : s.cop p with
    | none => rfl
    | some x => exact absurd idle (inv.cop_catching p (by simp [c]))
  exact ⟨pointer, op, settled, idle, h, head, inv.installed_objects p h (named.trans head)⟩

/-- Finishing a catch-up records the publication that was installed, whose
pointers are physically on the placement and whose objects it holds. -/
theorem catch_finish_installs {s : State} (inv : Inv s) {p : Nat}
    (allowed : Allowed s (.catchFinish p)) :
    ((apply tm s (.catchFinish p)).pub.wm p).mutable = s.catching p ∧
      (apply tm s (.catchFinish p)).pub.pointer p = s.catching p ∧
      ∀ h, s.catching p = some h → holdsObjects (apply tm s (.catchFinish p)) p h := by
  refine ⟨by simp [apply, setWm], allowed.2.2, fun h catching => ?_⟩
  exact holdsObjects_of (inv.catching_objects p h catching) rfl (fun _ x => x)

/-! ## Catch-up and the pointer phase -/

/-- Whether an event is a step of a catch-up. -/
def CatchUp : Event → Prop
  | .copyObject _ _ | .catchBegin _ | .catchDispatch _ | .catchLand _ | .catchLose _
  | .catchSettle _ | .catchFinish _ | .catchAbort _ => True
  | _ => False

/-- While a catch-up is in progress on a placement, no publication can open
its advance there: the publisher waits. -/
theorem catching_blocks_advance {s : State} {p : Nat} (during : s.catching p ≠ none)
    (id token : Nat) : ¬ Allowed s (.base (.beginAdvance id token p)) :=
  fun allowed => during allowed.2

/-- A catch-up cannot begin on a placement whose watermark is pending or
names the pointer slot's holder. -/
theorem pointer_phase_blocks_catch_up {s : State} {p : Nat} (busy : ¬ atRest s.pub p) :
    ¬ Allowed s (.catchBegin p) :=
  fun allowed => busy allowed.2.2.2.1

/-- A catch-up step changes neither the head, nor the pointer slot and its
epoch, nor any publication row; and it leaves alone the watermark, the store
pointers, and the write in transit of every placement a pointer phase is
working on. -/
theorem catch_up_keeps_pointer_phase {s : State} (inv : Inv s) {e : Event} (catchUp : CatchUp e)
    (allowed : Allowed s e) :
    (apply tm s e).pub.head = s.pub.head ∧ (apply tm s e).pub.slot = s.pub.slot ∧
      (apply tm s e).pub.epoch = s.pub.epoch ∧ (apply tm s e).pub.phase = s.pub.phase ∧
      (apply tm s e).pub.pubs = s.pub.pubs ∧ (apply tm s e).pub.op = s.pub.op ∧
      ∀ q, ¬ atRest s.pub q →
        (apply tm s e).pub.wm q = s.pub.wm q ∧ (apply tm s e).pub.pointer q = s.pub.pointer q := by
  have idle : ∀ p, s.catching p ≠ none →
      (s.pub.wm p).mutable = none ∧ (s.pub.wm p).pending = none := by
    intro p c
    obtain ⟨h, catching⟩ := Option.ne_none_iff_exists'.mp c
    exact ⟨(inv.catching_idle p h catching).2.1, (inv.catching_idle p h catching).2.2.1⟩
  have during := inv.cop_catching
  cases e <;> simp only [CatchUp] at catchUp <;> simp only [Allowed] at allowed <;>
    refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, fun q busy => ?_⟩ <;> simp only [atRest] at busy <;>
    (try simp only [apply]) <;> (try grind [setWm, atRest])

/-- Only the commit of a publication changes the head. -/
theorem head_moves_only_by_commit {s : State} {e : Event}
    (moved : (apply tm s e).pub.head ≠ s.pub.head) : ∃ id token, e = .base (.commit id token) := by
  cases e with
  | base e =>
    obtain ⟨id, token, rfl⟩ := Publication.head_moves_only_by_commit (tm := tm) moved
    exact ⟨id, token, rfl⟩
  | _ => exact absurd rfl moved

/-! ## An id is used once -/

/-- The counter never goes backward. -/
theorem minted_monotone {s : State} {e : Event} (allowed : Allowed s e) :
    s.minted ≤ (apply tm s e).minted := by
  cases e with
  | base e =>
    obtain ⟨_, extra⟩ := allowed
    cases e <;> simp only [apply, mintAfter, baseExtra] at extra ⊢ <;> omega
  | _ => exact Nat.le_refl _

/-- A `create` for an id below the counter is refused, whether or not a row
with that id still exists. -/
theorem used_id_refused {s : State} {id : Nat} (used : id < s.minted) (parent : Option Nat)
    (required : List Nat) (now : Nat) : ¬ Allowed s (.base (.create id parent required now)) :=
  fun allowed => Nat.lt_irrefl _ (Nat.lt_of_lt_of_le used allowed.2)

/-- A publication that failed or was retired stays failed or retired until
its row is pruned. -/
theorem over_stays {s : State} (inv : Inv s) {e : Event} (allowed : Allowed s e) {id : Nat}
    (over : s.pub.phase id = some .failed ∨ s.pub.phase id = some .retired) :
    (apply tm s e).pub.phase id = some .failed ∨ (apply tm s e).pub.phase id = some .retired ∨
      (apply tm s e).pub.phase id = none := by
  cases e with
  | base e =>
    rcases Publication.over_stays (tm := tm) inv.base allowed.1 over with h | h
    · exact .inl h
    · exact .inr (.inl h)
  | prune j =>
    simp only [apply, pruneRow]
    grind
  | _ => rcases over with h | h <;> simp [apply, h]

/-- An id below the counter that has no row never gets one: a pruned
publication's id is not used again. -/
theorem pruned_stays {s : State} (inv : Inv s) {e : Event} (allowed : Allowed s e) {id : Nat}
    (used : id < s.minted) (absent : s.pub.phase id = none) :
    (apply tm s e).pub.phase id = none := by
  cases e with
  | base e =>
    refine Publication.none_stays inv.base allowed.1 absent (fun parent required now eq => ?_)
    subst eq
    exact used_id_refused used parent required now allowed
  | prune j =>
    simp only [apply, pruneRow]
    grind
  | _ => simpa [apply] using absent

/-- Over any run, an id that was used and whose publication failed, was
retired, or was pruned never names a publication that is preparing, writing
pointers, or ready. -/
theorem finished_stays {s t : State} (run : Star (Step tm) s t) (inv : Inv s) {id : Nat}
    (used : id < s.minted)
    (over : s.pub.phase id = some .failed ∨ s.pub.phase id = some .retired ∨
      s.pub.phase id = none) :
    t.pub.phase id = some .failed ∨ t.pub.phase id = some .retired ∨ t.pub.phase id = none := by
  have all : Inv t ∧ id < t.minted ∧
      (t.pub.phase id = some .failed ∨ t.pub.phase id = some .retired ∨
        t.pub.phase id = none) := by
    induction run with
    | refl => exact ⟨inv, used, over⟩
    | tail _ step ih =>
      obtain ⟨e, allowed, rfl⟩ := step
      obtain ⟨i, u, o⟩ := ih
      refine ⟨i.step ⟨e, allowed, rfl⟩, Nat.lt_of_lt_of_le u (minted_monotone allowed), ?_⟩
      rcases o with h | h | h
      · exact over_stays i allowed (.inl h)
      · exact over_stays i allowed (.inr h)
      · exact .inr (.inr (pruned_stays i allowed u h))
  exact all.2.2

/-- A publication that failed or was retired is never the head again, however
the run continues and whether or not its row is pruned on the way. -/
theorem finished_never_head {s t : State} (run : Star (Step tm) s t) (inv : Inv s) {id : Nat}
    (over : s.pub.phase id = some .failed ∨ s.pub.phase id = some .retired) :
    t.pub.head ≠ some id := by
  have used : id < s.minted := inv.minted_bound id (by rcases over with h | h <;> simp [h])
  have after := finished_stays run inv used (over.elim .inl (fun h => .inr (.inl h)))
  intro head
  have := (inv.reach run).base.head_ready id head
  grind

/-- A pruned publication's id never names a publication again. -/
theorem pruned_never_reused {s t : State} {id : Nat} (inv : Inv s)
    (allowed : Allowed s (.prune id)) (run : Star (Step tm) (apply tm s (.prune id)) t) :
    t.pub.phase id = none ∧ t.pub.head ≠ some id := by
  have used : id < s.minted := inv.minted_bound id (by simp [allowed.1])
  have gone : (apply tm s (.prune id)).pub.phase id = none := by simp [apply, pruneRow]
  have invA : Inv (apply tm s (.prune id)) := inv.step ⟨_, allowed, rfl⟩
  have never : ∀ u, Star (Step tm) (apply tm s (.prune id)) u →
      Inv u ∧ id < u.minted ∧ u.pub.phase id = none := by
    intro u r
    induction r with
    | refl => exact ⟨invA, used, gone⟩
    | tail _ step ih =>
      obtain ⟨e, ok, rfl⟩ := step
      obtain ⟨i, u', absent⟩ := ih
      exact ⟨i.step ⟨e, ok, rfl⟩, Nat.lt_of_lt_of_le u' (minted_monotone ok),
        pruned_stays i ok u' absent⟩
  obtain ⟨i, _, absent⟩ := never t run
  refine ⟨absent, fun head => ?_⟩
  have := i.base.head_ready id head
  simp [absent] at this

end Hub.Publish.Upkeep
