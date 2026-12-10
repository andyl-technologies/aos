import Hub.Publish.PlacementsInvariant

/-!
# Adding and removing a placement: what always holds

The safety properties of `Hub.Publish.Placements` that follow from its
invariant.

## A placement serves only what it has

A reader is served mutable paths from a placement only if the placement's
store holds the head's pointers and every object the head declares
(`served_is_stored`). The statement is about the stores, not about records,
and it holds of a placement attached yesterday and caught up by the Hub
exactly as of one the head's publisher uploaded to.

## A placement is required only when caught up

A new placement starts with nothing (`attach_starts_empty`). No publication
is created requiring a placement that is not attached or does not serve the
head (`behind_not_required`, `create_requires_caught_up`), so every
placement a preparing publication requires already stores what the parent
declares (`preparing_has_parent_objects`).

## Removal loses nothing

A removal is accepted only for a placement nothing is using
(`remove_spares`). After it, every object of the head and of every pinned
publication is still in the store of an attached placement
(`remove_keeps_copies`), every other placement is exactly as it was
(`remove_keeps_others`), every watermark a recovery may still read is
untouched together with the objects it would restore
(`remove_keeps_live_restores`), and reads go where they went
(`remove_keeps_routes`). Over any run, whatever is attached, drained, and
removed on the way, nothing the head or a pinned publication declares is
lost (`never_lost`).

## Theorems

* `outside_is_blank`: a placement that is not the registry's has an empty
  watermark, no catch-up, and no pointer write in transit.
* `attach_starts_empty`: a new placement serves nothing, holds nothing, and
  is required by no publication.
* `served_is_stored`: a placement that serves mutable paths stores the
  head's pointers and every object the head declares.
* `protected_objects_stored`, `never_lost`: every object of the head and of
  every pinned publication is in the store of a placement of the registry,
  in every reachable state.
* `create_requires_caught_up`: an accepted `create` requires only attached
  placements that serve the head and store its objects.
* `behind_not_required`: a placement that is not eligible is required by no
  new publication.
* `preparing_has_parent_objects`: every placement a preparing publication
  requires stores what its parent declares.
* `draining_unused`: a draining placement is routed no read and is required
  by no new publication.
* `drain_keeps_route`: a drain leaves reads somewhere to go.
* `writer_not_drained`, `writer_stays_attached`: the effective writer is
  attached and cannot be drained.
* `remove_spares`: a removal is accepted only for a placement nothing uses.
* `remove_keeps_copies`: a removal never takes the last copy.
* `remove_keeps_others`: a removal leaves every other placement as it was.
* `remove_keeps_live_restores`: nothing a restore needs goes with the
  placement.
* `remove_keeps_routes`: a removal takes no read away.
* `removed_not_attached`, `removed_stays`: a removed id is never a placement
  of the registry again.
-/

namespace Hub.Publish.Placements

open Hub.Publish.Publication (Phase Pub Watermark OpStatus Timing setWm setPub servable)
open Hub.Publish.Upkeep (holdsObjects atRest headDeclares)

variable {tm : Timing}

/-! ## A new placement -/

/-- A placement that is not one of the registry's has a watermark that names
nothing, no catch-up, and no pointer write in transit. -/
theorem outside_is_blank {s : State} (inv : Inv s) {p : Nat} (out : p ∉ s.up.pub.placements) :
    s.up.pub.wm p = ⟨none, none, none⟩ ∧ s.up.catching p = none ∧ s.up.pub.op p = none := by
  have blank := inv.up.base.wm_placed p out
  refine ⟨blank, ?_, ?_⟩
  · cases c : s.up.catching p with
    | none => rfl
    | some h => exact absurd (inv.up.catching_idle p h c).1 out
  · cases op : s.up.pub.op p with
    | none => rfl
    | some o => exact absurd (by rw [blank]) (inv.up.base.op_pending p o op)

/-- A placement that was just attached is attached, serves nothing, is
recorded as holding no object, and is in no publication's required set. -/
theorem attach_starts_empty {s : State} (inv : Inv s) {p : Nat} (allowed : Allowed s (.attach p)) :
    attached (apply tm s (.attach p)) p ∧ ¬ servable (apply tm s (.attach p)).up.pub p ∧
      (∀ id o, ¬ held (apply tm s (.attach p)).up p id o) ∧
      ∀ id, p ∉ ((apply tm s (.attach p)).up.pub.pubs id).required := by
  obtain ⟨out, fresh⟩ := allowed
  have blank := (outside_is_blank inv out).1
  refine ⟨⟨List.mem_cons_self, fun h => out (inv.draining_placed p h)⟩, ?_, ?_, ?_⟩
  · rintro ⟨some_, named⟩
    have named : (s.up.pub.wm p).mutable = s.up.pub.head := named
    have some_ : s.up.pub.head.isSome = true := some_
    rw [blank] at named
    simp [← named] at some_
  · intro id o holds
    obtain ⟨noCopy, noRecord, _⟩ := inv.fresh_clean p out fresh o
    exact holds.elim (noRecord id) noCopy
  · exact fun id => (inv.fresh_clean p out fresh 0).2.2 id

/-! ## What a placement serves -/

/-- A placement that serves mutable paths is one of the registry's, its
store holds the head's pointers, and its store holds every object the head
declares. This is true of a placement brought up by a catch-up after it was
attached exactly as of one that was there from the start. -/
theorem served_is_stored {s : State} (inv : Inv s) {p : Nat} (served : servable s.up.pub p) :
    p ∈ s.up.pub.placements ∧ s.up.pub.pointer p = s.up.pub.head ∧
      ∀ o, headDeclares s.up.pub o → (p, o) ∈ s.stored := by
  have member : p ∈ s.up.pub.placements := by
    apply Classical.byContradiction
    intro out
    obtain ⟨some_, named⟩ := served
    rw [(outside_is_blank inv out).1] at named
    simp [← named] at some_
  obtain ⟨pointer, _, _, _, h, head, holds⟩ := Upkeep.served_has_everything inv.up served
  refine ⟨member, pointer, ?_⟩
  rintro o ⟨h', head', declared⟩
  rw [head] at head'
  cases head'
  refine inv.records_true p member o ?_
  rcases holds o declared with record | copy
  · exact .inr ⟨h, record⟩
  · exact .inl copy

/-- Every object of the head and of every pinned publication is in the store
of some placement of the registry. -/
theorem protected_objects_stored {s : State} (inv : Inv s) {id o : Nat}
    (guarded : id ∈ protectedIds s) (declared : o ∈ (s.up.pub.pubs id).objects) :
    ∃ q ∈ s.up.pub.placements, (q, o) ∈ s.stored := by
  obtain ⟨q, member, holds⟩ := inv.protected_covered id guarded o declared
  refine ⟨q, member, inv.records_true q member o ?_⟩
  rcases holds with record | copy
  · exact .inr ⟨id, record⟩
  · exact .inl copy

/-- Nothing the head or a pinned publication declares is lost in any run,
whatever placements are attached, drained, and removed on the way. -/
theorem never_lost {s t : State} (run : Star (Step tm) s t) (inv : Inv s) {id o : Nat}
    (guarded : id ∈ protectedIds t) (declared : o ∈ (t.up.pub.pubs id).objects) :
    ∃ q ∈ t.up.pub.placements, (q, o) ∈ t.stored :=
  protected_objects_stored (inv.reach run) guarded declared

/-! ## Required only when caught up -/

/-- An accepted `create` requires only attached placements, and when the
registry has a head, each of them serves it and has every object it declares
in its store. -/
theorem create_requires_caught_up {s : State} (inv : Inv s) {id : Nat} {parent : Option Nat}
    {required : List Nat} {now : Nat}
    (allowed : Allowed s (.up (.base (.create id parent required now)))) :
    ∀ p ∈ required, attached s p ∧
      ∀ h, s.up.pub.head = some h →
        servable s.up.pub p ∧ ∀ o ∈ (s.up.pub.pubs h).objects, (p, o) ∈ s.stored := by
  intro p member
  obtain ⟨there, caught⟩ := allowed.2 p member
  refine ⟨there, fun h head => ?_⟩
  have served : servable s.up.pub p := caught.resolve_left (by simp [head])
  exact ⟨served, fun o declared => (served_is_stored inv served).2.2 o ⟨h, head, declared⟩⟩

/-- A placement that is not attached, or that does not serve the head the
registry has, is required by no new publication. -/
theorem behind_not_required {s : State} {p : Nat} (behind : ¬ eligible s p) (id : Nat)
    (parent : Option Nat) {required : List Nat} (named : p ∈ required) (now : Nat) :
    ¬ Allowed s (.up (.base (.create id parent required now))) :=
  fun allowed => behind (allowed.2 p named)

/-- Every placement a preparing publication requires has every object the
publication's parent declares in its store. An object the publication keeps
from its parent needs no upload. -/
theorem preparing_has_parent_objects {s : State} (inv : Inv s) {id h : Nat}
    (preparing : s.up.pub.phase id = some .preparing)
    (parent : (s.up.pub.pubs id).parent = some h) :
    ∀ p ∈ (s.up.pub.pubs id).required, ∀ o ∈ (s.up.pub.pubs h).objects, (p, o) ∈ s.stored := by
  intro p required o declared
  obtain ⟨_, holds⟩ := inv.caught id h preparing parent
  refine inv.records_true p ((inv.required_live id (.inl preparing)).2 p required) o ?_
  rcases holds p required o declared with record | copy
  · exact .inr ⟨h, record⟩
  · exact .inl copy

/-! ## Draining -/

/-- A draining placement is routed no read and is required by no new
publication. -/
theorem draining_unused {s : State} {p : Nat} (leaving : p ∈ s.draining) :
    ¬ routable s p ∧ ¬ eligible s p :=
  ⟨fun h => h.1.2 leaving, fun h => h.1.2 leaving⟩

/-- A drain leaves reads somewhere to go: if they were routed to some
placement before, they are routed to some placement after. -/
theorem drain_keeps_route {s : State} {p : Nat} (allowed : Allowed s (.drain p))
    (before : ∃ q, routable s q) : ∃ q, routable (apply tm s (.drain p)) q := by
  obtain ⟨_, _, another⟩ := allowed
  have stays : ∀ q, q ≠ p → routable s q → routable (apply tm s (.drain p)) q := by
    intro q ne ⟨⟨member, active⟩, served⟩
    refine ⟨⟨member, fun h => ?_⟩, served⟩
    rcases List.mem_cons.mp h with same | old
    · exact ne same
    · exact active old
  obtain ⟨q, route⟩ := before
  by_cases same : q = p
  · subst same
    obtain ⟨r, _, ne, other⟩ := another route.2
    exact ⟨r, stays r ne other⟩
  · exact ⟨q, stays q same route⟩

/-- The effective writer cannot be drained. -/
theorem writer_not_drained {s : State} {p : Nat} (writer : s.writer = some p) :
    ¬ Allowed s (.drain p) :=
  fun allowed => allowed.2.1 writer

/-- The effective writer is attached and was never removed. -/
theorem writer_stays_attached {s : State} (inv : Inv s) {w : Nat} (writer : s.writer = some w) :
    attached s w ∧ w ∉ s.removed :=
  let there := inv.writer_attached w writer
  ⟨there, fun gone => inv.removed_out w gone there.1⟩

/-! ## Removal -/

/-- A removal is accepted only for a placement nothing is using: no
unfinished publication requires it, its watermark is not pending and does
not name the pointer slot's holder, no pointer write of a pointer phase or
of a catch-up is in transit to it, no catch-up is installing on it, and no
read is routed to it. -/
theorem remove_spares {s : State} (inv : Inv s) {p : Nat} (allowed : Allowed s (.remove p)) :
    (∀ id, unfinished s id → p ∉ (s.up.pub.pubs id).required) ∧ atRest s.up.pub p ∧
      s.up.pub.op p = none ∧ s.up.catching p = none ∧ s.up.cop p = none ∧ ¬ routable s p := by
  obtain ⟨leaving, free, ⟨rested, noOp, idle⟩, _⟩ := allowed
  refine ⟨fun id open_ => ?_, rested, noOp, idle, ?_, fun h => h.1.2 leaving⟩
  · refine free id (inv.up.minted_bound id ?_) open_
    rcases open_ with h | h | h <;> simp [h]
  · cases c : s.up.cop p with
    | none => rfl
    | some status => exact absurd idle (inv.up.cop_catching p (by simp [c]))

/-- After a removal, every object of the head and of every pinned
publication is recorded on, and is in the store of, a placement that is
still attached. A removal never takes the last copy. -/
theorem remove_keeps_copies {s : State} (inv : Inv s) {p : Nat} (allowed : Allowed s (.remove p))
    {id o : Nat} (guarded : id ∈ protectedIds (apply tm s (.remove p)))
    (declared : o ∈ ((apply tm s (.remove p)).up.pub.pubs id).objects) :
    ∃ q, attached (apply tm s (.remove p)) q ∧ held (apply tm s (.remove p)).up q id o ∧
      (q, o) ∈ (apply tm s (.remove p)).stored := by
  obtain ⟨_, _, _, spared⟩ := allowed
  obtain ⟨q, member, ne, active, holds⟩ := spared id guarded o declared
  have kept : (q, o) ∈ s.stored := by
    refine inv.records_true q member o ?_
    rcases holds with record | copy
    · exact .inr ⟨id, record⟩
    · exact .inl copy
  exact ⟨q,
    ⟨List.mem_filter.mpr ⟨member, by simpa using ne⟩, fun h => active (List.mem_filter.mp h).1⟩,
    held_detach ne holds, List.mem_filter.mpr ⟨kept, by simpa using ne⟩⟩

/-- A removal leaves every other placement exactly as it was: its
watermark, the pointers in its store, the objects in its store, and the
records of what it holds. -/
theorem remove_keeps_others {s : State} {p q : Nat} (other : q ≠ p) :
    (apply tm s (.remove p)).up.pub.wm q = s.up.pub.wm q ∧
      (apply tm s (.remove p)).up.pub.pointer q = s.up.pub.pointer q ∧
      (∀ o, (q, o) ∈ s.stored → (q, o) ∈ (apply tm s (.remove p)).stored) ∧
      ∀ id, holdsObjects s.up q id → holdsObjects (apply tm s (.remove p)).up q id := by
  refine ⟨by simp [apply, detach, setWm, other], by simp [apply, detach, other], ?_, ?_⟩
  · exact fun o h => List.mem_filter.mpr ⟨h, by simpa using other⟩
  · exact fun id holds => holds_detach other holds

/-- A removal changes no publication row, and leaves alone every watermark a
recovery may still read, together with the objects of the publication it
would restore. Nothing a restore needs goes with the placement. -/
theorem remove_keeps_live_restores {s : State} (inv : Inv s) {p : Nat}
    (allowed : Allowed s (.remove p)) :
    (apply tm s (.remove p)).up.pub.phase = s.up.pub.phase ∧
      (apply tm s (.remove p)).up.pub.pubs = s.up.pub.pubs ∧
      ∀ q, ¬ atRest s.up.pub q →
        (apply tm s (.remove p)).up.pub.wm q = s.up.pub.wm q ∧
        ∀ id, (s.up.pub.wm q).restore = some id →
          holdsObjects (apply tm s (.remove p)).up q id := by
  refine ⟨rfl, rfl, fun q live => ?_⟩
  have other : q ≠ p := fun same => live (same ▸ allowed.2.2.1.1)
  exact ⟨(remove_keeps_others other).1,
    fun id restore => holds_detach other (inv.up.restore_objects q id restore)⟩

/-- A removal takes no read away: every placement reads were routed to
still has them. -/
theorem remove_keeps_routes {s : State} {p q : Nat} (allowed : Allowed s (.remove p))
    (route : routable s q) : routable (apply tm s (.remove p)) q := by
  obtain ⟨⟨member, active⟩, some_, named⟩ := route
  have other : q ≠ p := fun same => active (same ▸ allowed.1)
  refine ⟨⟨List.mem_filter.mpr ⟨member, by simpa using other⟩,
    fun h => active (List.mem_filter.mp h).1⟩, some_, ?_⟩
  rw [(remove_keeps_others other).1]
  exact named

/-! ## A removed id -/

/-- A removed placement's id is refused by `attach`. -/
theorem removed_not_attached {s : State} {p : Nat} (gone : p ∈ s.removed) :
    ¬ Allowed s (.attach p) :=
  fun allowed => allowed.2 gone

/-- A removed placement stays removed, and is never again a placement of the
registry. -/
theorem removed_stays {s t : State} (run : Star (Step tm) s t) (inv : Inv s) {p : Nat}
    (gone : p ∈ s.removed) : p ∈ t.removed ∧ p ∉ t.up.pub.placements := by
  have still : p ∈ t.removed := by
    induction run with
    | refl => exact gone
    | tail _ step ih =>
      obtain ⟨e, _, rfl⟩ := step
      cases e <;> first | exact ih | exact List.mem_cons_of_mem _ ih
  exact ⟨still, (inv.reach run).removed_out p still⟩

end Hub.Publish.Placements
