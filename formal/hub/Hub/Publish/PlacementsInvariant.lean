import Hub.Publish.Placements
import Hub.Publish.UpkeepInvariant

/-!
# Adding and removing a placement: the invariant

The invariant of `Hub.Publish.Placements` and its preservation. Its first
field is the invariant of `Hub.Publish.Upkeep`, whose first field is that of
the publication protocol, so every theorem of both layers below holds of the
rows in every state this layer can reach, with placements attached, drained,
and removed at any time between a publisher's steps.

## What the invariant adds

* **Membership is consistent.** A draining placement is one of the
  registry's, a removed one is not, and the effective writer is attached.
* **A placement that was never attached is named nowhere**: by no copy
  record, no presence record, and no publication's required set. That is why
  a new placement starts with nothing.
* **Records are true of the stores.** If a presence or copy record says a
  placement of the registry holds an object, the object is in its store. The
  records of a removed placement are stale, and it is never a placement of
  the registry again.
* **Required means caught up.** Every placement a preparing publication
  requires holds every object the publication's parent declares, and the
  parent's declarations can no longer change. This is what makes `carry`
  truthful.
* **An unfinished publication requires only placements of the registry**, and
  at least one.
* **The head and every pinned publication are covered**: some placement of
  the registry holds each object they declare.

## How it is proved

The steps of the layers below are handled once, through lemmas that say
where a record, a required placement, an unfinished publication, the head,
or a pin after a step came from (`present_origin`, `required_origin`,
`unfinished_origin`, `head_origin`, `pins_origin`, and the others). Each new
field then needs only the few events those lemmas name. `carry` writes the
same row as the publication protocol's `present`, so it goes through the
same proof with one extra fact: the object is already in the store
(`carry_is_stored`).

## Theorems

* `Publication.present_origin`, `Publication.required_origin`,
  `Publication.unfinished_origin`, `Publication.preparing_origin`,
  `Publication.absent_row`: where the rows of the publication protocol after
  a step came from.
* `Upkeep.apply_placements`, `Upkeep.received_mono`, `Upkeep.received_origin`,
  `Upkeep.present_origin`, `Upkeep.required_origin`, `Upkeep.creates_eq`,
  `Upkeep.unfinished_origin`, `Upkeep.preparing_origin`, `Upkeep.committed_row`,
  `Upkeep.absent_row`, `Upkeep.head_origin`, `Upkeep.pins_origin`: the same
  for the upkeep layer.
* `mem_protected`: the protected publications are the head and the pinned
  ones.
* `Inv.initial`: a registry with no publication satisfies the invariant.
* `parentOk_stays`, `holds_stays`, `covered_of`: what a step of the layers
  below keeps.
* `Inv.upStep`: a step of the layers below keeps the invariant.
* `Inv.attach`, `Inv.drain`, `Inv.reattach`, `Inv.remove`, `Inv.relocate`,
  `Inv.carry`, `Inv.setWriter`: each new step keeps it.
* `held_detach`, `holds_detach`, `detach_inv`: removing one placement leaves
  the others' records and the invariant of the layers below.
* `carry_is_stored`: an object carried over from the parent is in the store
  of the placement it is recorded on.
* `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
-/

namespace Hub.Publish.Publication

variable {tm : Timing}

/-- Whether an event creates the publication row with a given id. -/
def creates : Event → Nat → Prop
  | .create id _ _ _, j => id = j
  | _, _ => False

/-- A presence record after a step was there before, or the step is the
`present` that wrote it. -/
theorem present_origin {s : State} {e : Event} {j p o : Nat}
    (after : (p, o) ∈ ((apply tm s e).pubs j).present) :
    (p, o) ∈ (s.pubs j).present ∨ e = .present j p o := by
  cases e <;> simp only [apply, failed] at after <;> (try split at after) <;> grind [setPub]

/-- A publication that is unfinished after a step was unfinished before with
the same parent and required placements, or the step created it. -/
theorem unfinished_origin {s : State} (inv : Inv s) {e : Event} (allowed : Allowed s e) {j : Nat}
    (after : (apply tm s e).phase j = some .preparing ∨
      (apply tm s e).phase j = some .writingPointers ∨ (apply tm s e).phase j = some .failed) :
    creates e j ∨
      ((s.phase j = some .preparing ∨ s.phase j = some .writingPointers ∨
          s.phase j = some .failed) ∧
        ((apply tm s e).pubs j).required = (s.pubs j).required ∧
        ((apply tm s e).pubs j).parent = (s.pubs j).parent) := by
  have isHead := inv.head_ready j
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply, failed, creates] at after ⊢ <;>
    (try split at after) <;> grind [holds, overdue, setPhase, setPub]

/-- A publication that is preparing after a step was preparing before, or the
step created it. -/
theorem preparing_origin {s : State} {e : Event} (allowed : Allowed s e) {j : Nat}
    (after : (apply tm s e).phase j = some .preparing) :
    creates e j ∨ s.phase j = some .preparing := by
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply, failed, creates] at after ⊢ <;>
    (try split at after) <;> grind [holds, overdue, setPhase]

/-- A required placement of a row after a step was one before, or the step
created the row. -/
theorem required_origin {s : State} {e : Event} {j q : Nat}
    (after : q ∈ ((apply tm s e).pubs j).required) :
    q ∈ (s.pubs j).required ∨ creates e j := by
  cases e <;> simp only [apply, failed, creates] at after ⊢ <;> (try split at after) <;>
    grind [setPub]

/-- The row of an id that has no publication is changed only by its
`create`. -/
theorem absent_row {s : State} {e : Event} (allowed : Allowed s e) {j : Nat}
    (absent : s.phase j = none) (other : ¬ creates e j) : (apply tm s e).pubs j = s.pubs j := by
  cases e <;> simp only [Allowed] at allowed <;> simp only [apply, failed, creates] at other ⊢ <;>
    (try split) <;> grind [setPub]

end Hub.Publish.Publication

namespace Hub.Publish.Upkeep

open Hub.Publish.Publication (Phase Pub Watermark OpStatus Timing setWm setPub servable)

variable {tm : Timing}

/-- Whether a step creates the publication row with a given id. -/
def creates : Event → Nat → Prop
  | .base e, j => Publication.creates e j
  | _, _ => False

/-- No step of the layer changes the placements. -/
theorem apply_placements (u : State) (e : Event) :
    (apply tm u e).pub.placements = u.pub.placements := by
  cases e with
  | base e => exact Publication.apply_placements _ e
  | _ => rfl

/-- No step deletes a copy record. -/
theorem received_mono (u : State) (e : Event) {x : Nat × Nat} (before : x ∈ u.received) :
    x ∈ (apply tm u e).received := by
  cases e <;> simp only [apply] <;> first | exact before | exact List.mem_cons_of_mem _ before

/-- A copy record after a step was there before, or the step is the
`copyObject` that wrote it. -/
theorem received_origin {u : State} {e : Event} {p o : Nat}
    (after : (p, o) ∈ (apply tm u e).received) :
    (p, o) ∈ u.received ∨ e = .copyObject p o := by
  cases e <;> simp only [apply] at after <;> first | exact .inl after | grind

/-- A presence record after a step was there before, or the step is the
`present` that wrote it. -/
theorem present_origin {u : State} {e : Event} {j p o : Nat}
    (after : (p, o) ∈ ((apply tm u e).pub.pubs j).present) :
    (p, o) ∈ (u.pub.pubs j).present ∨ e = .base (.present j p o) := by
  cases e with
  | base e =>
    rcases Publication.present_origin (tm := tm) after with h | h
    · exact .inl h
    · exact .inr (by rw [h])
  | prune id =>
    simp only [apply, pruneRow, setPub] at after
    split at after
    · simp at after
    · exact .inl after
  | _ => exact .inl after

/-- A required placement of a row after a step was one before, or the step
created the row. -/
theorem required_origin {u : State} {e : Event} {j q : Nat}
    (after : q ∈ ((apply tm u e).pub.pubs j).required) :
    q ∈ (u.pub.pubs j).required ∨ creates e j := by
  cases e with
  | base e => exact Publication.required_origin (tm := tm) after
  | prune id =>
    simp only [apply, pruneRow, setPub] at after
    split at after
    · simp at after
    · exact .inl after
  | _ => exact .inl after

/-- A step that creates a row is its `create`. -/
theorem creates_eq {e : Event} {j : Nat} (made : creates e j) :
    ∃ parent required now, e = .base (.create j parent required now) := by
  cases e with
  | base e =>
    cases e <;> simp only [creates, Publication.creates] at made
    subst made
    exact ⟨_, _, _, rfl⟩
  | _ => exact absurd made (by simp [creates])

/-- A publication that is unfinished after a step was unfinished before with
the same parent and required placements, or the step created it. -/
theorem unfinished_origin {u : State} (inv : Inv u) {e : Event} (allowed : Allowed u e) {j : Nat}
    (after : (apply tm u e).pub.phase j = some .preparing ∨
      (apply tm u e).pub.phase j = some .writingPointers ∨
      (apply tm u e).pub.phase j = some .failed) :
    creates e j ∨
      ((u.pub.phase j = some .preparing ∨ u.pub.phase j = some .writingPointers ∨
          u.pub.phase j = some .failed) ∧
        ((apply tm u e).pub.pubs j).required = (u.pub.pubs j).required ∧
        ((apply tm u e).pub.pubs j).parent = (u.pub.pubs j).parent) := by
  cases e with
  | base e => exact Publication.unfinished_origin inv.base allowed.1 after
  | prune id =>
    simp only [apply, pruneRow, setPub] at after ⊢
    grind
  | _ => exact .inr ⟨after, rfl, rfl⟩

/-- A publication that is preparing after a step was preparing before, or the
step created it. -/
theorem preparing_origin {u : State} {e : Event} (allowed : Allowed u e) {j : Nat}
    (after : (apply tm u e).pub.phase j = some .preparing) :
    creates e j ∨ u.pub.phase j = some .preparing := by
  cases e with
  | base e => exact Publication.preparing_origin allowed.1 after
  | prune id =>
    simp only [apply, pruneRow] at after
    grind
  | _ => exact .inr after

/-- A publication that is or was the head keeps its row and stays so, unless
the step prunes it. -/
theorem committed_row {u : State} (inv : Inv u) {e : Event} (allowed : Allowed u e) {j : Nat}
    (was : u.pub.phase j = some .ready ∨ u.pub.phase j = some .retired) :
    e = .prune j ∨
      ((apply tm u e).pub.pubs j = u.pub.pubs j ∧
        ((apply tm u e).pub.phase j = some .ready ∨
          (apply tm u e).pub.phase j = some .retired)) := by
  cases e with
  | base e =>
    refine .inr ⟨?_, Publication.committed_stays inv.base allowed.1 was⟩
    rcases was with h | h <;> exact Publication.row_frozen allowed.1 h (by simp)
  | prune id =>
    by_cases same : j = id
    · exact .inl (by rw [same])
    · exact .inr (by simp [apply, pruneRow, setPub, same, was])
  | _ => exact .inr ⟨rfl, was⟩

/-- An id that was used and has no row keeps no row, and the empty row it
has is not written. -/
theorem absent_row {u : State} (inv : Inv u) {e : Event} (allowed : Allowed u e) {j : Nat}
    (used : j < u.minted) (absent : u.pub.phase j = none) :
    (apply tm u e).pub.pubs j = u.pub.pubs j ∧ (apply tm u e).pub.phase j = none := by
  refine ⟨?_, pruned_stays inv allowed used absent⟩
  cases e with
  | base e =>
    refine Publication.absent_row allowed.1 absent (fun made => ?_)
    cases e <;> simp only [Publication.creates] at made
    subst made
    exact used_id_refused used _ _ _ allowed
  | prune id =>
    have := allowed.1
    have ne : j ≠ id := fun eq => by simp [eq] at absent; simp [absent] at this
    simp [apply, pruneRow, setPub, ne]
  | _ => rfl

/-- The head after a step was the head before, or the step is its commit. -/
theorem head_origin {u : State} {e : Event} {id : Nat}
    (after : (apply tm u e).pub.head = some id) :
    u.pub.head = some id ∨ ∃ token, e = .base (.commit id token) := by
  by_cases same : (apply tm u e).pub.head = u.pub.head
  · exact .inl (same ▸ after)
  · obtain ⟨j, token, rfl⟩ := head_moves_only_by_commit same
    simp only [apply, Publication.apply] at after
    split at after
    · exact .inl after
    · exact .inr ⟨token, by simp at after; rw [after]⟩

/-- A pin after a step was there before, or the step took it. -/
theorem pins_origin {u : State} {e : Event} {id : Nat} (after : id ∈ (apply tm u e).pins) :
    id ∈ u.pins ∨ e = .pin id := by
  cases e <;> simp only [apply] at after <;>
    first | exact .inl after | exact .inl (List.mem_of_mem_erase after) | grind

end Hub.Publish.Upkeep

namespace Hub.Publish.Placements

open Hub.Publish.Publication (Phase Pub Watermark OpStatus Timing setWm setPub servable)
open Hub.Publish.Upkeep (holdsObjects atRest)

variable {tm : Timing}

/-! ## The invariant -/

/-- Whether an id is that of a publication that is or was the head, or of
one that was used and whose row was pruned. Such a publication's
declarations never grow. -/
def parentOk (u : Upkeep.State) (h : Nat) : Prop :=
  u.pub.phase h = some .ready ∨ u.pub.phase h = some .retired ∨
    (u.pub.phase h = none ∧ h < u.minted)

/-- What holds in every reachable state of the layer. -/
structure Inv (s : State) : Prop where
  /-- The rows satisfy the invariant of the layers below. -/
  up : Upkeep.Inv s.up
  /-- A draining placement is one of the registry's. -/
  draining_placed : ∀ p ∈ s.draining, p ∈ s.up.pub.placements
  /-- A removed placement is not one of the registry's. -/
  removed_out : ∀ p ∈ s.removed, p ∉ s.up.pub.placements
  /-- A placement that was never attached is named by no copy record, no
  presence record, and no publication's required set. -/
  fresh_clean : ∀ p, p ∉ s.up.pub.placements → p ∉ s.removed →
    ∀ x, (p, x) ∉ s.up.received ∧ (∀ id, (p, x) ∉ (s.up.pub.pubs id).present) ∧
      ∀ id, p ∉ (s.up.pub.pubs id).required
  /-- An unfinished publication requires at least one placement, and only
  placements of the registry. -/
  required_live : ∀ id, unfinished s id →
    (s.up.pub.pubs id).required ≠ [] ∧ ∀ p ∈ (s.up.pub.pubs id).required, p ∈ s.up.pub.placements
  /-- Every record that a placement of the registry holds an object is true
  of its store. -/
  records_true : ∀ p ∈ s.up.pub.placements, ∀ o,
    ((p, o) ∈ s.up.received ∨ ∃ id, (p, o) ∈ (s.up.pub.pubs id).present) → (p, o) ∈ s.stored
  /-- Every placement a preparing publication requires holds every object
  its parent declares, and the parent's declarations are final. -/
  caught : ∀ id h, s.up.pub.phase id = some .preparing → (s.up.pub.pubs id).parent = some h →
    parentOk s.up h ∧ ∀ p ∈ (s.up.pub.pubs id).required, holdsObjects s.up p h
  /-- Some placement of the registry holds every object of the head and of
  every pinned publication. -/
  protected_covered : ∀ id ∈ protectedIds s, covered s id
  /-- The effective writer is attached. -/
  writer_attached : ∀ w, s.writer = some w → attached s w

/-- The protected publications are the head and the pinned ones. -/
theorem mem_protected {s : State} {id : Nat} :
    id ∈ protectedIds s ↔ s.up.pub.head = some id ∨ id ∈ s.up.pins := by
  unfold protectedIds
  cases s.up.pub.head <;> simp [eq_comm]

/-- A registry with no publication satisfies the invariant. -/
theorem Inv.initial (placements : List Nat) : Inv (State.initial placements) := by
  refine ⟨Upkeep.Inv.initial placements, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [State.initial, Upkeep.State.initial, Publication.State.initial, unfinished,
      protectedIds]

/-! ## Steps of the layers below -/

/-- A final publication stays final under a step of the layers below. -/
theorem parentOk_stays {u : Upkeep.State} (inv : Upkeep.Inv u) {e : Upkeep.Event}
    (allowed : Upkeep.Allowed u e) {h : Nat} (ok : parentOk u h) :
    parentOk (Upkeep.apply tm u e) h := by
  have grows := Upkeep.minted_monotone (tm := tm) allowed
  rcases ok with ready | retired | ⟨absent, used⟩
  · rcases Upkeep.committed_row (tm := tm) inv allowed (.inl ready) with rfl | ⟨_, r | r⟩
    · simp [allowed.1] at ready
    · exact .inl r
    · exact .inr (.inl r)
  · rcases Upkeep.committed_row (tm := tm) inv allowed (.inr retired) with rfl | ⟨_, r | r⟩
    · exact .inr (.inr ⟨by simp [Upkeep.apply, Upkeep.pruneRow],
        inv.minted_bound h (by simp [retired])⟩)
    · exact .inl r
    · exact .inr (.inl r)
  · exact .inr (.inr ⟨(Upkeep.absent_row inv allowed used absent).2,
      Nat.lt_of_lt_of_le used grows⟩)

/-- A placement that holds every object of a final publication still does
after a step of the layers below. -/
theorem holds_stays {u : Upkeep.State} (inv : Upkeep.Inv u) {e : Upkeep.Event}
    (allowed : Upkeep.Allowed u e) {p h : Nat} (ok : parentOk u h) (holds : holdsObjects u p h) :
    holdsObjects (Upkeep.apply tm u e) p h := by
  have keep : (Upkeep.apply tm u e).pub.pubs h = u.pub.pubs h →
      holdsObjects (Upkeep.apply tm u e) p h := fun row =>
    Upkeep.holdsObjects_of holds row (fun _ x => Upkeep.received_mono u e x)
  have committed : u.pub.phase h = some .ready ∨ u.pub.phase h = some .retired →
      holdsObjects (Upkeep.apply tm u e) p h := by
    intro was
    rcases Upkeep.committed_row (tm := tm) inv allowed was with rfl | ⟨row, _⟩
    · intro o declared
      simp [Upkeep.apply, Upkeep.pruneRow, setPub] at declared
    · exact keep row
  rcases ok with ready | retired | ⟨absent, used⟩
  · exact committed (.inl ready)
  · exact committed (.inr retired)
  · exact keep (Upkeep.absent_row inv allowed used absent).1

/-- A publication that is covered stays covered when its row is kept, no
placement leaves, and no copy record is deleted. -/
theorem covered_of {s t : State} {id : Nat} (was : covered s id)
    (row : t.up.pub.pubs id = s.up.pub.pubs id)
    (placed : ∀ q ∈ s.up.pub.placements, q ∈ t.up.pub.placements)
    (copies : ∀ x ∈ s.up.received, x ∈ t.up.received) : covered t id := by
  intro o declared
  rw [row] at declared
  obtain ⟨q, member, holds⟩ := was o declared
  refine ⟨q, placed q member, ?_⟩
  unfold held at holds ⊢
  rw [row]
  exact holds.imp (fun h => h) (copies _)

/-- A step of the layers below keeps the invariant, given that the stores
keep what they had and receive what the step uploads or copies. -/
theorem Inv.upStep {s t : State} (inv : Inv s) {e : Upkeep.Event}
    (allowed : Upkeep.Allowed s.up e) (extra : upExtra s e)
    (rows : t.up = Upkeep.apply tm s.up e) (draining : t.draining = s.draining)
    (removed : t.removed = s.removed) (writer : t.writer = s.writer)
    (kept : ∀ x ∈ s.stored, x ∈ t.stored)
    (copied : ∀ p o, e = .copyObject p o → (p, o) ∈ t.stored)
    (uploaded : ∀ j p o, e = .base (.present j p o) → (p, o) ∈ t.stored) : Inv t := by
  have placed : t.up.pub.placements = s.up.pub.placements := by
    rw [rows]; exact Upkeep.apply_placements _ _
  have upInv : Upkeep.Inv t.up := rows ▸ inv.up.step ⟨e, allowed, rfl⟩
  refine ⟨upInv, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro p member
    rw [placed]
    exact inv.draining_placed p (draining ▸ member)
  · intro p member
    rw [placed]
    exact inv.removed_out p (removed ▸ member)
  · intro p out fresh x
    rw [placed] at out
    rw [removed] at fresh
    obtain ⟨noCopy, noRecord, noRequire⟩ := inv.fresh_clean p out fresh x
    rw [rows]
    refine ⟨fun h => ?_, fun id h => ?_, fun id h => ?_⟩
    · rcases Upkeep.received_origin h with old | rfl
      · exact noCopy old
      · exact out allowed.1
    · rcases Upkeep.present_origin h with old | rfl
      · exact noRecord id old
      · exact out ((inv.required_live id (.inl allowed.1.1)).2 p allowed.1.2.1)
    · rcases Upkeep.required_origin h with old | made
      · exact (inv.fresh_clean p out fresh x).2.2 id old
      · obtain ⟨parent, required, now, rfl⟩ := Upkeep.creates_eq made
        simp only [Upkeep.apply, Publication.apply, setPub, ↓reduceIte] at h
        exact out (allowed.1.2.2.2 p h)
  · intro id open_
    unfold unfinished at open_
    rw [rows] at open_ ⊢
    rcases Upkeep.unfinished_origin inv.up allowed open_ with made | ⟨was, required, _⟩
    · obtain ⟨parent, required, now, rfl⟩ := Upkeep.creates_eq made
      simp only [Upkeep.apply, Publication.apply, setPub, ↓reduceIte]
      exact ⟨allowed.1.2.2.1, allowed.1.2.2.2⟩
    · rw [required, Upkeep.apply_placements]
      exact inv.required_live id was
  · intro p member o recorded
    rw [placed] at member
    rw [rows] at recorded
    rcases recorded with copy | ⟨id, record⟩
    · rcases Upkeep.received_origin copy with old | rfl
      · exact kept _ (inv.records_true p member o (.inl old))
      · exact copied p o rfl
    · rcases Upkeep.present_origin record with old | rfl
      · exact kept _ (inv.records_true p member o (.inr ⟨id, old⟩))
      · exact uploaded id p o rfl
  · intro id h preparing parent
    rw [rows] at preparing parent ⊢
    by_cases made : Upkeep.creates e id
    · obtain ⟨parent', required, now, rfl⟩ := Upkeep.creates_eq made
      simp only [Upkeep.apply, Publication.apply, setPub, ↓reduceIte] at parent
      have head : s.up.pub.head = some h := by rw [← allowed.1.2.1, parent]
      have ok : parentOk s.up h := .inl (inv.up.base.head_ready h head)
      refine ⟨parentOk_stays inv.up allowed ok, fun p member => ?_⟩
      simp only [Upkeep.apply, Publication.apply, setPub, ↓reduceIte] at member
      have served := (extra p member).2
      rw [head] at served
      have installed : (s.up.pub.wm p).mutable = some h := by
        rcases served with none | ⟨_, named⟩
        · cases none
        · rw [named, head]
      exact holds_stays inv.up allowed ok (inv.up.installed_objects p h installed)
    · have was := (Upkeep.preparing_origin allowed preparing).resolve_left made
      obtain ⟨_, required, same⟩ :=
        (Upkeep.unfinished_origin inv.up allowed (.inl preparing)).resolve_left made
      rw [same] at parent
      obtain ⟨ok, holds⟩ := inv.caught id h was parent
      exact ⟨parentOk_stays inv.up allowed ok,
        fun p member => holds_stays inv.up allowed ok (holds p (required ▸ member))⟩
  · intro id guarded
    have keep : covered s id → t.up.pub.pubs id = s.up.pub.pubs id → covered t id :=
      fun was row => covered_of was row (fun q h => placed ▸ h)
        (fun x h => rows ▸ Upkeep.received_mono s.up e h)
    have old : id ∈ protectedIds s → covered t id := by
      intro before
      have was : s.up.pub.phase id = some .ready ∨ s.up.pub.phase id = some .retired := by
        rcases mem_protected.mp before with head | pinned
        · exact .inl (inv.up.base.head_ready id head)
        · exact inv.up.pins_committed id pinned
      rcases Upkeep.committed_row (tm := tm) inv.up allowed was with rfl | ⟨row, _⟩
      · obtain ⟨retired, unpinned, _⟩ := allowed
        rcases mem_protected.mp before with head | pinned
        · have := inv.up.base.head_ready id head
          simp [retired] at this
        · exact absurd pinned unpinned
      · exact keep (inv.protected_covered id before) (rows ▸ row)
    rcases mem_protected.mp guarded with head | pinned
    · rw [rows] at head
      rcases Upkeep.head_origin head with before | ⟨token, rfl⟩
      · exact old (mem_protected.mpr (.inl before))
      · by_cases already : s.up.pub.head = some id
        · exact old (mem_protected.mpr (.inl already))
        · have holder := allowed.1.resolve_left already
          have writing : s.up.pub.phase id = some .writingPointers := holder.1.2.2
          have complete := inv.up.base.immutables id (.inl writing)
          obtain ⟨some_, live⟩ := inv.required_live id (.inr (.inl writing))
          obtain ⟨q, member⟩ := List.exists_mem_of_ne_nil _ some_
          have row : t.up.pub.pubs id = s.up.pub.pubs id := by
            rw [rows]
            simp only [Upkeep.apply, Publication.apply]
            split <;> rfl
          intro o declared
          rw [row] at declared
          refine ⟨q, placed ▸ live q member, .inl ?_⟩
          rw [row]
          exact complete q member o declared
    · rw [rows] at pinned
      rcases Upkeep.pins_origin pinned with before | rfl
      · exact old (mem_protected.mpr (.inr before))
      · exact keep extra (by rw [rows]; rfl)
  · intro w named
    obtain ⟨member, active⟩ := inv.writer_attached w (writer ▸ named)
    exact ⟨placed ▸ member, draining ▸ active⟩

/-! ## Membership steps -/

/-- Attaching a placement keeps the invariant. -/
theorem Inv.attach {s : State} (inv : Inv s) {p : Nat} (allowed : Allowed s (.attach p)) :
    Inv (apply tm s (.attach p)) := by
  obtain ⟨out, fresh⟩ := allowed
  obtain ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13⟩ := inv.up.base
  have base : Publication.Inv { s.up.pub with placements := p :: s.up.pub.placements } :=
    ⟨i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12,
      fun q absent => i13 q (fun h => absent (List.mem_cons_of_mem _ h))⟩
  have upInv : Upkeep.Inv
      { s.up with pub := { s.up.pub with placements := p :: s.up.pub.placements } } :=
    ⟨base, inv.up.minted_bound, inv.up.pins_committed,
      fun q h c =>
        let ⟨member, rest⟩ := inv.up.catching_idle q h c
        ⟨List.mem_cons_of_mem _ member, rest⟩,
      inv.up.catching_committed, inv.up.cop_catching, inv.up.installed_objects,
      inv.up.restore_objects, inv.up.catching_objects⟩
  refine ⟨upInv, ?_, ?_, ?_, ?_, ?_, inv.caught, ?_, ?_⟩
  · exact fun q member => List.mem_cons_of_mem _ (inv.draining_placed q member)
  · intro q member h
    rcases List.mem_cons.mp h with rfl | old
    · exact fresh member
    · exact inv.removed_out q member old
  · exact fun q absent => inv.fresh_clean q (fun h => absent (List.mem_cons_of_mem _ h))
  · intro id open_
    obtain ⟨some_, live⟩ := inv.required_live id open_
    exact ⟨some_, fun q member => List.mem_cons_of_mem _ (live q member)⟩
  · intro q member o recorded
    rcases List.mem_cons.mp member with rfl | old
    · obtain ⟨noCopy, noRecord, _⟩ := inv.fresh_clean q out fresh o
      rcases recorded with copy | ⟨id, record⟩
      · exact absurd copy noCopy
      · exact absurd record (noRecord id)
    · exact inv.records_true q old o recorded
  · intro id guarded
    exact covered_of (inv.protected_covered id guarded) rfl
      (fun q h => List.mem_cons_of_mem _ h) (fun _ h => h)
  · intro w named
    obtain ⟨member, active⟩ := inv.writer_attached w named
    exact ⟨List.mem_cons_of_mem _ member, active⟩

/-- Draining a placement keeps the invariant. -/
theorem Inv.drain {s : State} (inv : Inv s) {p : Nat} (allowed : Allowed s (.drain p)) :
    Inv (apply tm s (.drain p)) := by
  obtain ⟨⟨member, _⟩, notWriter, _⟩ := allowed
  refine ⟨inv.up, ?_, inv.removed_out, inv.fresh_clean, inv.required_live, inv.records_true,
    inv.caught, inv.protected_covered, ?_⟩
  · intro q h
    rcases List.mem_cons.mp h with rfl | old
    · exact member
    · exact inv.draining_placed q old
  · intro w named
    obtain ⟨placed, active⟩ := inv.writer_attached w named
    refine ⟨placed, fun h => ?_⟩
    rcases List.mem_cons.mp h with rfl | old
    · exact notWriter named
    · exact active old

/-- Cancelling a drain keeps the invariant. -/
theorem Inv.reattach {s : State} (inv : Inv s) (p : Nat) : Inv (apply tm s (.reattach p)) := by
  refine ⟨inv.up, ?_, inv.removed_out, inv.fresh_clean, inv.required_live, inv.records_true,
    inv.caught, inv.protected_covered, ?_⟩
  · exact fun q h => inv.draining_placed q (List.mem_filter.mp h).1
  · intro w named
    obtain ⟨placed, active⟩ := inv.writer_attached w named
    exact ⟨placed, fun h => active (List.mem_filter.mp h).1⟩

/-- A record that a placement holds an object survives the removal of
another placement. -/
theorem held_detach {u : Upkeep.State} {p q id o : Nat} (other : q ≠ p) (holds : held u q id o) :
    held (detach u p) q id o :=
  holds.imp (fun h => h) (fun h => List.mem_filter.mpr ⟨h, by simpa using other⟩)

/-- A placement that holds every object of a publication still does after
another placement is removed. -/
theorem holds_detach {u : Upkeep.State} {p q id : Nat} (other : q ≠ p)
    (holds : holdsObjects u q id) : holdsObjects (detach u p) q id :=
  fun o declared => held_detach other (holds o declared)

/-- Removing a quiet placement keeps the invariant of the layers below. -/
theorem detach_inv {u : Upkeep.State} (inv : Upkeep.Inv u) {p : Nat}
    (rested : (u.pub.wm p).pending = none) (idle : u.catching p = none) :
    Upkeep.Inv (detach u p) := by
  have cleared := (inv.base.clearWatermark rested).setPointer (p := p) none (by simp [setWm])
  obtain ⟨j1, j2, j3, j4, j5, j6, j7, j8, j9, j10, j11, j12, j13⟩ := cleared
  have base : Publication.Inv (detach u p).pub := by
    refine ⟨j1, j2, j3, j4, j5, j6, j7, j8, j9, j10, j11, j12, fun q absent => ?_⟩
    by_cases same : q = p
    · simp [detach, setWm, same]
    · have out : q ∉ u.pub.placements :=
        fun h => absent (List.mem_filter.mpr ⟨h, by simpa using same⟩)
      simpa [detach, setWm, same] using inv.base.wm_placed q out
  have other : ∀ q, q ≠ p → (detach u p).pub.wm q = u.pub.wm q := by
    intro q ne
    simp [detach, setWm, ne]
  have named : ∀ q id, ((detach u p).pub.wm q).mutable = some id ∨
      ((detach u p).pub.wm q).restore = some id → q ≠ p := by
    intro q id h same
    subst same
    simp [detach, setWm] at h
  refine ⟨base, inv.minted_bound, inv.pins_committed, ?_, inv.catching_committed,
    inv.cop_catching, ?_, ?_, ?_⟩
  · intro q h c
    have c : u.catching q = some h := c
    have ne : q ≠ p := fun same => by rw [same, idle] at c; cases c
    obtain ⟨member, rest⟩ := inv.catching_idle q h c
    rw [other q ne]
    exact ⟨List.mem_filter.mpr ⟨member, by simpa using ne⟩, rest⟩
  · intro q id installed
    have ne := named q id (.inl installed)
    rw [other q ne] at installed
    exact holds_detach ne (inv.installed_objects q id installed)
  · intro q id restore
    have ne := named q id (.inr restore)
    rw [other q ne] at restore
    exact holds_detach ne (inv.restore_objects q id restore)
  · intro q h c
    have c : u.catching q = some h := c
    have ne : q ≠ p := fun same => by rw [same, idle] at c; cases c
    exact holds_detach ne (inv.catching_objects q h c)

/-- Removing a placement keeps the invariant. -/
theorem Inv.remove {s : State} (inv : Inv s) {p : Nat} (allowed : Allowed s (.remove p)) :
    Inv (apply tm s (.remove p)) := by
  obtain ⟨leaving, free, ⟨⟨rested, _⟩, _, idle⟩, spared⟩ := allowed
  have stays : ∀ q, q ≠ p → q ∈ s.up.pub.placements → q ∈ (detach s.up p).pub.placements :=
    fun q ne member => List.mem_filter.mpr ⟨member, by simpa using ne⟩
  have was : ∀ q, q ∈ (detach s.up p).pub.placements → q ≠ p ∧ q ∈ s.up.pub.placements := by
    intro q member
    obtain ⟨old, ne⟩ := List.mem_filter.mp member
    exact ⟨by simpa using ne, old⟩
  have spare : ∀ id, unfinished s id → p ∉ (s.up.pub.pubs id).required := by
    intro id open_
    refine free id (inv.up.minted_bound id ?_) open_
    rcases open_ with h | h | h <;> simp [h]
  refine ⟨detach_inv inv.up rested idle, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro q member
    obtain ⟨old, ne⟩ := List.mem_filter.mp member
    exact stays q (by simpa using ne) (inv.draining_placed q old)
  · intro q member h
    obtain ⟨ne, old⟩ := was q h
    rcases List.mem_cons.mp member with rfl | before
    · exact ne rfl
    · exact inv.removed_out q before old
  · intro q absent fresh x
    have ne : q ≠ p := fun same => fresh (same ▸ List.mem_cons_self)
    have out : q ∉ s.up.pub.placements := fun h => absent (stays q ne h)
    obtain ⟨noCopy, rest⟩ :=
      inv.fresh_clean q out (fun h => fresh (List.mem_cons_of_mem _ h)) x
    exact ⟨fun h => noCopy (List.mem_filter.mp h).1, rest⟩
  · intro id open_
    obtain ⟨some_, live⟩ := inv.required_live id open_
    refine ⟨some_, fun q member => stays q (fun same => ?_) (live q member)⟩
    exact spare id open_ (same ▸ member)
  · intro q member o recorded
    obtain ⟨ne, old⟩ := was q member
    refine List.mem_filter.mpr ⟨inv.records_true q old o ?_, by simpa using ne⟩
    exact recorded.imp (fun h => (List.mem_filter.mp h).1) (fun h => h)
  · intro id h preparing parent
    obtain ⟨ok, holds⟩ := inv.caught id h preparing parent
    refine ⟨ok, fun q member => holds_detach (fun same => ?_) (holds q member)⟩
    exact spare id (.inl preparing) (same ▸ member)
  · intro id guarded o declared
    obtain ⟨q, member, ne, _, holds⟩ := spared id guarded o declared
    exact ⟨q, stays q ne member, held_detach ne holds⟩
  · intro w named
    obtain ⟨member, active⟩ := inv.writer_attached w named
    have ne : w ≠ p := fun same => active (same ▸ leaving)
    exact ⟨stays w ne member, fun h => active (List.mem_filter.mp h).1⟩

/-- Copying a protected object to a placement keeps the invariant. -/
theorem Inv.relocate {s : State} (inv : Inv s) {q o : Nat} (allowed : Allowed s (.relocate q o)) :
    Inv (apply tm s (.relocate q o)) := by
  obtain ⟨⟨member, _⟩, _⟩ := allowed
  have more : ∀ x ∈ s.up.received, x ∈ (q, o) :: s.up.received :=
    fun _ h => List.mem_cons_of_mem _ h
  refine ⟨inv.up.copyObject (tm := tm) q o, inv.draining_placed, inv.removed_out, ?_,
    inv.required_live, ?_, ?_, ?_, inv.writer_attached⟩
  · intro p out fresh x
    obtain ⟨noCopy, rest⟩ := inv.fresh_clean p out fresh x
    refine ⟨fun h => ?_, rest⟩
    rcases List.mem_cons.mp h with eq | old
    · cases eq
      exact out member
    · exact noCopy old
  · intro p placed x recorded
    rcases recorded with copy | record
    · rcases List.mem_cons.mp copy with eq | old
      · exact eq ▸ List.mem_cons_self
      · exact List.mem_cons_of_mem _ (inv.records_true p placed x (.inl old))
    · exact List.mem_cons_of_mem _ (inv.records_true p placed x (.inr record))
  · intro id h preparing parent
    obtain ⟨ok, holds⟩ := inv.caught id h preparing parent
    exact ⟨ok, fun p required => Upkeep.holdsObjects_of (holds p required) rfl more⟩
  · intro id guarded
    exact covered_of (inv.protected_covered id guarded) rfl (fun _ h => h) more

/-- An object a publication carries over from its parent is in the store of
the placement it is recorded on. -/
theorem carry_is_stored {s : State} (inv : Inv s) {id p o : Nat}
    (allowed : Allowed s (.carry id p o)) : (p, o) ∈ s.stored := by
  obtain ⟨⟨⟨preparing, required, _⟩, _⟩, h, parent, declared⟩ := allowed
  obtain ⟨_, holds⟩ := inv.caught id h preparing parent
  have member := (inv.required_live id (.inl preparing)).2 p required
  refine inv.records_true p member o ?_
  rcases holds p required o declared with record | copy
  · exact .inr ⟨h, record⟩
  · exact .inl copy

/-- Recording a carried object keeps the invariant. -/
theorem Inv.carry {s : State} (inv : Inv s) {id p o : Nat} (allowed : Allowed s (.carry id p o)) :
    Inv (apply tm s (.carry id p o)) := by
  have there := carry_is_stored inv allowed
  refine inv.upStep (tm := tm) allowed.1 trivial rfl rfl rfl rfl (fun _ h => h)
    (fun _ _ eq => by cases eq) (fun j q x eq => ?_)
  cases eq
  exact there

/-- Naming an attached placement as the effective writer keeps the
invariant. -/
theorem Inv.setWriter {s : State} (inv : Inv s) {w : Option Nat}
    (allowed : Allowed s (.setWriter w)) : Inv (apply tm s (.setWriter w)) :=
  ⟨inv.up, inv.draining_placed, inv.removed_out, inv.fresh_clean, inv.required_live,
    inv.records_true, inv.caught, inv.protected_covered, fun p named => allowed p named⟩

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | up e =>
    refine inv.upStep (tm := tm) allowed.1 allowed.2 rfl rfl rfl rfl ?_ ?_ ?_
    · intro x member
      cases e with
      | base b => cases b <;> first | exact member | exact List.mem_cons_of_mem _ member
      | copyObject p o => exact List.mem_cons_of_mem _ member
      | _ => exact member
    · rintro p o rfl
      exact List.mem_cons_self
    · rintro j p o rfl
      exact List.mem_cons_self
  | attach p => exact inv.attach allowed
  | drain p => exact inv.drain allowed
  | reattach p => exact inv.reattach p
  | remove p => exact inv.remove allowed
  | relocate q o => exact inv.relocate allowed
  | carry id p o => exact inv.carry allowed
  | setWriter w => exact inv.setWriter allowed

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach {s t : State} (run : Star (Step tm) s t) (inv : Inv s) : Inv t := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step

end Hub.Publish.Placements
