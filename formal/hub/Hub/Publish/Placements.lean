import Hub.Publish.UpkeepLiveness

/-!
# Adding and removing a placement of a registry

`Hub.Publish.Publication` and `Hub.Publish.Upkeep` take the placements of a
registry as given. This module lets the set change. It is a layer over the
same rows: every step of the publication protocol, of pruning, and of
catch-up is a step of this layer, and four steps are added for membership
(`attach`, `drain`, `reattach`, `remove`), one for moving the last copy of an
object off a placement that is leaving (`relocate`), and one for recording an
object a publication inherits from its parent without uploading it again
(`carry`).

## Rows added

* `registry_placements(registry_id, placement_id, state)`: one row per
  placement the registry has or had. `state` is `attached`, `draining`, or
  `removed`. The publication protocol's placement list is the rows that are
  `attached` or `draining`; `draining` and `removed` are kept here. A removed
  row is kept as a tombstone, so the key refuses the id for good.
* `stored`: the (placement, object) pairs physically in the placements'
  stores. This is store state, not a row. It is what the presence and copy
  records claim, and the layer proves they claim nothing false about a
  placement of the registry.
* `writer`: the placement the surface write authority names as the effective
  writer, if any. `setWriter` stands for the authority's own transaction
  (`Hub.Publish.Authority`), of which this layer keeps one rule: the writer
  is an attached placement.

## A placement's life

```text
            attach                 drain                  remove
(no row) ----------> attached ------------> draining ------------> removed
                         ^                     |
                         +------ reattach -----+
```

**A new placement starts with nothing.** `attach` is accepted only for an id
that has no row, so no publication requires the placement, no watermark
names anything on it, and no record says it holds an object.

**A placement is required only once it is caught up.** `create` is accepted
only if every placement it requires is attached and, when the registry has a
head, serves that head. A new placement gets there through the catch-up job
of `Hub.Publish.Upkeep`: the head's objects first, then the pointers through
the placement's own watermark. The reason for the rule is `carry`: a
publication that keeps an object of its parent records it present on its
required placements without sending the bytes again. That record is true
only because every required placement held the parent's objects when the
publication was created.

**Draining stops new use.** A draining placement is required by no new
publication and no read is routed to it (`routable`). Publications created
before the drain still finish on it. `drain` is refused for the effective
writer, and for the last placement reads are routed to. `reattach` undoes a
drain at any time.

**Removal respects the last copy.** `remove` deletes the placement's
watermark, its copy records, and its store. It is refused while

* a publication that is preparing, writing pointers, or failed and not yet
  retired requires the placement;
* the placement's watermark is pending or names the pointer slot's holder, a
  pointer write to it is in transit, or a catch-up is in progress on it;
* the head, or a pinned publication, declares an object that no attached
  placement other than this one is recorded as holding.

`relocate` copies such an object to an attached placement. It differs from
the catch-up's `copyObject` only in which objects it may copy: those of the
head and of every pinned publication.

**A removed id is never used again.** The presence records of old
publication rows still name the removed placement. A new placement under the
same id would inherit them and be taken to hold objects it does not
(`Hub.Publish.PlacementsCounterexample`).

## What backs each guard

`guards` lists every guard this layer adds. Membership is compared and
swapped on the placement's own row. The conditions that span rows are backed
by the registry's state row: `create` already compares and swaps it for the
parent, and `drain`, `remove`, and `commit` advance it, so a `create` that
read an attached placement cannot commit after the placement was drained.
Publication rows that `remove` reads are those below `next_generation`,
which the locked state row fixes.

## What is assumed

* What `Hub.Publish.Upkeep` assumes.
* A record of presence written by `present`, `copyObject`, or `relocate` is
  written after the bytes were read back from that placement's store.
* Removing a placement destroys its store.

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard of every new transaction is backed.
-/

namespace Hub.Publish.Placements

open Hub.Sql
open Hub.Publish.Publication (Phase Pub Watermark OpStatus Timing setWm setPub servable)
open Hub.Publish.Upkeep (holdsObjects atRest)

/-! ## State -/

/-- One registry: the rows of `Hub.Publish.Upkeep`, the membership of its
placements, the stores, and the effective writer. -/
structure State where
  /-- The publication rows and what upkeep adds. Its placement list is the
  placements that are attached or draining. -/
  up : Upkeep.State
  /-- The placements whose row is `draining`. -/
  draining : List Nat
  /-- The placements whose row is `removed`. -/
  removed : List Nat
  /-- The (placement, object) pairs physically in the stores. Store state. -/
  stored : List (Nat × Nat)
  /-- The effective writer the surface write authority names, if any. -/
  writer : Option Nat

/-- One step of one actor. -/
inductive Event where
  /-- A step of the publication protocol, of pruning, or of catch-up. -/
  | up (e : Upkeep.Event)
  /-- An operator adds a placement to the registry. -/
  | attach (placement : Nat)
  /-- An operator starts taking a placement out of the registry. -/
  | drain (placement : Nat)
  /-- An operator cancels a drain. -/
  | reattach (placement : Nat)
  /-- The drain job removes a draining placement and its store. -/
  | remove (placement : Nat)
  /-- The drain job copies an object of the head or of a pinned publication
  to a placement and records it after read-back. -/
  | relocate (placement object : Nat)
  /-- A publisher records an object its publication keeps from its parent as
  present on a required placement, without uploading it. -/
  | carry (id placement object : Nat)
  /-- The surface write authority names the effective writer. -/
  | setWriter (writer : Option Nat)
  deriving DecidableEq, Repr

/-! ## Conditions -/

/-- Whether a placement is recorded as holding an object for a publication:
through the publication's presence records or through a copy record. -/
def held (u : Upkeep.State) (q id o : Nat) : Prop :=
  (q, o) ∈ (u.pub.pubs id).present ∨ (q, o) ∈ u.received

/-- Being recorded as holding an object is decided by looking. -/
instance (u : Upkeep.State) (q id o : Nat) : Decidable (held u q id o) := by
  unfold held; infer_instance

/-- Whether a publication is not over: preparing, writing pointers, or failed
and not yet retired. -/
def unfinished (s : State) (id : Nat) : Prop :=
  s.up.pub.phase id = some .preparing ∨ s.up.pub.phase id = some .writingPointers ∨
    s.up.pub.phase id = some .failed

/-- Being unfinished is decided by evaluating it. -/
instance (s : State) (id : Nat) : Decidable (unfinished s id) := by
  unfold unfinished; infer_instance

/-- Whether a placement is attached: it is one of the registry's and is not
draining. -/
def attached (s : State) (p : Nat) : Prop :=
  p ∈ s.up.pub.placements ∧ p ∉ s.draining

/-- Being attached is decided by evaluating it. -/
instance (s : State) (p : Nat) : Decidable (attached s p) := by
  unfold attached; infer_instance

/-- Whether reads of mutable paths are routed to a placement: it is attached
and serves the head. -/
def routable (s : State) (p : Nat) : Prop :=
  attached s p ∧ servable s.up.pub p

/-- Being routable is decided by evaluating it. -/
instance (s : State) (p : Nat) : Decidable (routable s p) := by
  unfold routable; infer_instance

/-- Whether a new publication may require a placement: it is attached and,
when the registry has a head, it serves the head. -/
def eligible (s : State) (p : Nat) : Prop :=
  attached s p ∧ (s.up.pub.head = none ∨ servable s.up.pub p)

/-- Being eligible is decided by evaluating it. -/
instance (s : State) (p : Nat) : Decidable (eligible s p) := by
  unfold eligible; infer_instance

/-- The publications whose objects must not be lost: the head and every
pinned publication. -/
def protectedIds (s : State) : List Nat :=
  s.up.pub.head.toList ++ s.up.pins

/-- Whether some placement of the registry is recorded as holding every
object a publication declares. -/
def covered (s : State) (id : Nat) : Prop :=
  ∀ o ∈ (s.up.pub.pubs id).objects, ∃ q ∈ s.up.pub.placements, held s.up q id o

/-- Being covered is decided by checking each object. -/
instance (s : State) (id : Nat) : Decidable (covered s id) := by
  unfold covered; infer_instance

/-- Whether every object of the head and of every pinned publication is
recorded as held by an attached placement other than `p`. -/
def sparedBy (s : State) (p : Nat) : Prop :=
  ∀ id ∈ protectedIds s, ∀ o ∈ (s.up.pub.pubs id).objects,
    ∃ q ∈ s.up.pub.placements, q ≠ p ∧ q ∉ s.draining ∧ held s.up q id o

/-- Whether the last-copy rule is met is decided by checking each object. -/
instance (s : State) (p : Nat) : Decidable (sparedBy s p) := by
  unfold sparedBy; infer_instance

/-- Whether no unfinished publication requires a placement. Every publication
row has an id below `next_generation`. -/
def unrequired (s : State) (p : Nat) : Prop :=
  ∀ id, id < s.up.minted → unfinished s id → p ∉ (s.up.pub.pubs id).required

/-- Whether a placement is unrequired is decided by checking each row. -/
instance (s : State) (p : Nat) : Decidable (unrequired s p) := by
  unfold unrequired; infer_instance

/-- Whether nothing is in progress on a placement: its watermark is at rest,
no pointer write to it is in transit, and no catch-up is installing on it. -/
def quiet (s : State) (p : Nat) : Prop :=
  atRest s.up.pub p ∧ s.up.pub.op p = none ∧ s.up.catching p = none

/-- Being quiet is decided by evaluating it. -/
instance (s : State) (p : Nat) : Decidable (quiet s p) := by
  unfold quiet; infer_instance

/-- Whether the head, or a pinned publication, declares an object. -/
def protectedObject (s : State) (o : Nat) : Prop :=
  ∃ id ∈ protectedIds s, o ∈ (s.up.pub.pubs id).objects

/-- Whether an object is protected is decided by looking. -/
instance (s : State) (o : Nat) : Decidable (protectedObject s o) := by
  unfold protectedObject; infer_instance

/-- Whether a publication's parent declares an object. -/
def inherited (s : State) (id o : Nat) : Prop :=
  ∃ h, (s.up.pub.pubs id).parent = some h ∧ o ∈ (s.up.pub.pubs h).objects

/-- Whether an object is inherited is decided by looking at the parent. -/
instance (s : State) (id o : Nat) : Decidable (inherited s id o) :=
  match h : (s.up.pub.pubs id).parent with
  | none => isFalse (by rintro ⟨x, hx, _⟩; simp [h] at hx)
  | some x =>
    if ho : o ∈ (s.up.pub.pubs x).objects then isTrue ⟨x, h, ho⟩
    else isFalse (by rintro ⟨y, hy, hm⟩; rw [h] at hy; cases hy; exact ho hm)

/-! ## Guards -/

/-- What the layer adds to the guard of a step of the layers below: a new
publication requires only eligible placements, and a pin is taken only on a
publication whose objects some placement holds. -/
def upExtra (s : State) : Upkeep.Event → Prop
  | .base (.create _ _ required _) => ∀ p ∈ required, eligible s p
  | .pin id => covered s id
  | _ => True

/-- The added guard is decided by evaluating it. -/
instance (s : State) (e : Upkeep.Event) : Decidable (upExtra s e) := by
  cases e with
  | base b => cases b <;> unfold upExtra <;> infer_instance
  | _ => unfold upExtra <;> infer_instance

/-- When a step may happen. See the module documentation for what backs each
condition. -/
def Allowed (s : State) : Event → Prop
  | .up e => Upkeep.Allowed s.up e ∧ upExtra s e
  | .attach p => p ∉ s.up.pub.placements ∧ p ∉ s.removed
  | .drain p =>
    attached s p ∧ s.writer ≠ some p ∧
      (servable s.up.pub p → ∃ q ∈ s.up.pub.placements, q ≠ p ∧ routable s q)
  | .reattach p => p ∈ s.draining
  | .remove p => p ∈ s.draining ∧ unrequired s p ∧ quiet s p ∧ sparedBy s p
  | .relocate q o => attached s q ∧ protectedObject s o
  | .carry id p o => Upkeep.Allowed s.up (.base (.present id p o)) ∧ inherited s id o
  | .setWriter w => ∀ p, w = some p → attached s p

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e with
  | setWriter w =>
    unfold Allowed
    cases w with
    | none => exact isTrue (by simp)
    | some p =>
      exact decidable_of_iff (attached s p)
        ⟨fun h q eq => by cases eq; exact h, fun h => h p rfl⟩
  | _ => unfold Allowed <;> infer_instance

/-! ## Effects -/

/-- The stores after a step of the layers below: an upload and a copy put
the object in the placement's store. -/
def storedAfter (stored : List (Nat × Nat)) : Upkeep.Event → List (Nat × Nat)
  | .base (.present _ p o) => (p, o) :: stored
  | .copyObject p o => (p, o) :: stored
  | _ => stored

/-- The rows after a placement is removed: it is no longer a placement of the
registry, its watermark names nothing, its store holds no pointers, and its
copy records are deleted. -/
def detach (u : Upkeep.State) (p : Nat) : Upkeep.State :=
  { u with
    pub :=
      { u.pub with
        placements := u.pub.placements.filter (· ≠ p)
        wm := setWm u.pub p ⟨none, none, none⟩
        pointer := fun q => if q = p then none else u.pub.pointer q }
    received := u.received.filter (·.1 ≠ p) }

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .up e => { s with up := Upkeep.apply tm s.up e, stored := storedAfter s.stored e }
  | .attach p =>
    { s with up := { s.up with pub := { s.up.pub with placements := p :: s.up.pub.placements } } }
  | .drain p => { s with draining := p :: s.draining }
  | .reattach p => { s with draining := s.draining.filter (· ≠ p) }
  | .remove p =>
    { s with
      up := detach s.up p
      draining := s.draining.filter (· ≠ p)
      removed := p :: s.removed
      stored := s.stored.filter (·.1 ≠ p) }
  | .relocate q o =>
    { s with up := Upkeep.apply tm s.up (.copyObject q o), stored := (q, o) :: s.stored }
  | .carry id p o => { s with up := Upkeep.apply tm s.up (.base (.present id p o)) }
  | .setWriter w => { s with writer := w }

/-- One step of the system: any actor takes any step it is allowed. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply tm s e

/-- A registry with the given placements attached, no publication, and no
effective writer. -/
def State.initial (placements : List Nat) : State :=
  { up := Upkeep.State.initial placements, draining := [], removed := [], stored := [],
    writer := none }

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The layers below refuse the step, for this reason. -/
  | up (why : Upkeep.Refusal)
  /-- A required placement is not attached to the registry. -/
  | notAttached
  /-- A required placement does not serve the head yet. -/
  | notCaughtUp
  /-- No placement holds some object of the publication. -/
  | noCopy
  /-- The placement is already one of the registry's. -/
  | alreadyAttached
  /-- The placement was removed; its id is not used again. -/
  | idRetired
  /-- The placement is the effective writer. -/
  | isWriter
  /-- Reads are routed to no other placement. -/
  | lastRoute
  /-- The placement is not draining. -/
  | notDraining
  /-- An unfinished publication requires the placement. -/
  | stillRequired
  /-- The placement's watermark is pending or names the pointer slot's
  holder, a pointer write to it is in transit, or a catch-up is in progress
  on it. -/
  | busy
  /-- The placement holds the only attached copy of an object of the head or
  of a pinned publication. -/
  | lastCopy
  /-- Neither the head nor a pinned publication declares the object. -/
  | notProtected
  /-- The publication's parent does not declare the object. -/
  | notInherited
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .up e =>
    if ¬ Upkeep.Allowed s.up e then .up (Upkeep.reason s.up e)
    else
      match e with
      | .base (.create _ _ required _) =>
        if ∀ p ∈ required, attached s p then .notCaughtUp else .notAttached
      | _ => .noCopy
  | .attach p => if p ∈ s.removed then .idRetired else .alreadyAttached
  | .drain p =>
    if ¬ attached s p then .notAttached else if s.writer = some p then .isWriter else .lastRoute
  | .reattach _ => .notDraining
  | .remove p =>
    if p ∉ s.draining then .notDraining
    else if ¬ unrequired s p then .stillRequired
    else if ¬ quiet s p then .busy else .lastCopy
  | .relocate q _ => if ¬ attached s q then .notAttached else .notProtected
  | .carry id p o =>
    if ¬ Upkeep.Allowed s.up (.base (.present id p o)) then
      .up (Upkeep.reason s.up (.base (.present id p o)))
    else .notInherited
  | .setWriter _ => .notAttached

/-- Decides whether a step is allowed, and says why not. -/
def check : State → Event → Except Refusal Unit :=
  checkWith Allowed reason

/-- The executable decision accepts exactly the allowed steps. -/
theorem check_iff {s : State} {e : Event} : check s e = .ok () ↔ Allowed s e :=
  checkWith_iff

/-- Replays steps, recording a verdict for each. A refused step changes
nothing. -/
def trace (tm : Timing) : State → List Event → List (Except Refusal Unit) × State :=
  traceWith check (apply tm)

/-! ## What backs each guard -/

/-- Every guard the layer adds, and every guard of its new transactions. -/
def guards : List GuardDecl :=
  [ ⟨"create", "every required placement is attached", .sharedGuardRow,
      "registry_publication_state.resource_version, advanced by drain and remove"⟩,
    ⟨"create", "every required placement serves the head", .sharedGuardRow,
      "registry_publication_state.resource_version, advanced by every watermark change"⟩,
    ⟨"pin", "some placement holds every object of the publication", .sharedGuardRow,
      "registry_publication_state.resource_version, advanced by remove"⟩,
    ⟨"attach", "the placement id has no row", .uniqueKey,
      "registry_placements(registry_id, placement_id)"⟩,
    ⟨"drain", "the placement is attached", .compareAndSwap, "registry_placements.state"⟩,
    ⟨"drain", "the placement is not the effective writer", .lockedRow,
      "surface_write_authorities, locked before the placement row"⟩,
    ⟨"drain", "reads are routed to another placement", .sharedGuardRow,
      "registry_publication_state.resource_version, advanced by every watermark change"⟩,
    ⟨"reattach", "the placement is draining", .compareAndSwap, "registry_placements.state"⟩,
    ⟨"remove", "the placement is draining", .compareAndSwap, "registry_placements.state"⟩,
    ⟨"remove", "no unfinished publication requires it", .stableFact,
      "no new publication requires a draining placement, and a finished one stays finished"⟩,
    ⟨"remove", "nothing is in progress on its watermark", .compareAndSwap,
      "registry_placement_publication_watermarks.resource_version"⟩,
    ⟨"remove", "another attached placement holds every protected object", .sharedGuardRow,
      "registry_publication_state.resource_version, advanced by commit, pin, drain, and remove"⟩,
    ⟨"relocate", "the placement is attached", .lockedRow, "registry_placements.state"⟩,
    ⟨"relocate", "the head or a pinned publication declares the object", .lockedRow,
      "registry_publication_state.current_publication_id, registry_publications.pin_count"⟩,
    ⟨"carry", "the publication is preparing, requires the placement, and declares the object",
      .compareAndSwap, "registry_publications.state, mutation_version"⟩,
    ⟨"carry", "the parent declares the object", .stableFact,
      "a publication that was the head keeps its declarations until it is pruned"⟩,
    ⟨"setWriter", "the placement is attached", .lockedRow, "registry_placements.state"⟩ ]

/-- Every guard of every new transaction is backed. -/
theorem guards_backed : allBacked guards = true := by decide

end Hub.Publish.Placements
