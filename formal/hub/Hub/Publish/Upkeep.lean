import Hub.Publish.Liveness

/-!
# Publication upkeep: pruning and catch-up

`Hub.Publish.Publication` specifies how a publication becomes the head. Two
things happen to a registry afterwards that it leaves out, and this module
adds them as a layer over the same rows: retired publications are deleted,
and a placement that was not in the head's required set receives the head
later. Every step of the publication protocol is a step of this layer, so
every theorem of `Hub.Publish.Invariant` still holds of the rows
(`Hub.Publish.UpkeepInvariant` proves the invariant is preserved by the new
steps as well).

## Rows added

* `registry_publication_state.next_generation` (`minted`): the lowest
  publication id never used. `create` is accepted only for an id at or above
  it and moves it past the id. A unique key on `registry_publications` stops
  two rows sharing an id; it cannot stop an id being used again after its row
  was deleted, and a publication that failed or was retired must never be
  the head again. The counter can.
* `registry_publications.pin_count` (`pins`): the references to a
  publication from outside the publication tables: a retained release
  snapshot, the release a channel floor or frontier names, the newest
  timestamp, a staged release. Whoever writes such a reference pins the
  publication in the same transaction and unpins it when the reference is
  deleted. A pin is taken only on a publication that is, or was, the head.
* `registry_placement_object_copies` (`received`): the (placement, object)
  pairs copied to a placement after the fact and read back.
* `registry_placement_publication_watermarks.catching_publication_id`
  (`catching`) and the catch-up's pointer write in transit (`cop`).

## Pruning

`prune id` deletes a `retired` publication row together with its object
declarations and presence records, and clears every watermark field that
still names it. It is refused while anything needs the row:

* the publication is pinned;
* a watermark is pending for it, or a catch-up is installing it;
* a watermark's `restore` names it and that slot is **live**. The `restore`
  slot is read by recovery only while the watermark is pending, or while its
  `mutable` names the publication that holds the pointer slot (which, if it
  fails, goes back to pending with the same `restore`). Otherwise the slot is
  dead: the next `beginAdvance` overwrites it. `atRest` is that condition.

A watermark's `mutable` naming a retired publication never blocks pruning:
such a placement serves no mutable path (it does not name the head), so the
prune clears the field, and the placement can catch up to the head later.
The head is never `retired`, so it is never pruned, and nothing but the
pruned row's own declarations and presence records is deleted.

## Catch-up

A placement of the registry whose watermark does not name the head (it was
left out of the head's required set, or its pointers were cleared by a
prune) is brought to the head by a background job, in this order:

1. `copyObject`: each object the head declares is copied to the placement
   and recorded after its bytes were read back.
2. `catchBegin`: requires every object the head declares to be on the
   placement, through the head's own presence records or the copies. It
   clears the watermark and records the head as the publication being
   installed. Immutable objects first, pointers last: no pointer byte is
   sent before this step.
3. `catchDispatch`, then the write lands or is lost, then `catchSettle`: one
   pointer write at a time, settled before the next, as in the pointer phase.
4. `catchFinish`: requires the pointers physically on the placement to be
   the installed publication's, and sets the watermark's `mutable` to it.
   `catchAbort` gives the catch-up up after settlement, leaving the watermark
   naming nothing.

If the head moves while a catch-up is in progress, `catchFinish` still
records the publication that was installed. The placement is then not
servable, because the watermark does not name the current head, and it can
catch up again. A reader is never served from a watermark that is behind.

A catch-up never competes with a pointer phase. It begins only on a
watermark that is at rest, and while it is in progress `beginAdvance` on that
placement is refused, so a publisher that requires the placement waits for
the catch-up to finish or be aborted. A catch-up takes no part in the pointer
slot and changes neither the head nor any publication row.

## What backs each guard

`guards` lists every guard of the new transactions. The id counter and the
head are on the registry's state row, which `create`, `prune`, and
`catchBegin` lock or compare and swap. The pin count is on the publication
row the prune deletes. Watermark conditions are compare-and-swap on the
watermark row. The presence of the head's objects is read from rows that are
deleted only by a prune of the head's row, which cannot happen while the
state row is locked with that head.

## What is assumed

The same as `Hub.Publish.Publication`: a pointer write in transit either
lands or is lost, and which one can be established before the next is sent.
A copied object is recorded only after its bytes were read back and compared.

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard of every new transaction is backed.
-/

namespace Hub.Publish.Upkeep

open Hub.Sql
open Hub.Publish.Publication (Phase Pub Watermark OpStatus Timing setWm setPub)

/-! ## State -/

/-- One registry: the publication rows of `Hub.Publish.Publication` and what
upkeep adds to them. -/
structure State where
  /-- The publication rows, the state row, the watermarks, and the stores. -/
  pub : Publication.State
  /-- `next_generation`: the lowest publication id never used. -/
  minted : Nat
  /-- The publications pinned from outside the publication tables. A
  publication pinned twice is listed twice. -/
  pins : List Nat
  /-- The (placement, object) pairs copied to a placement and read back. -/
  received : List (Nat × Nat)
  /-- `catching_publication_id`: the publication a catch-up is installing on
  each placement, if one is in progress. -/
  catching : Nat → Option Nat
  /-- What is known of the catch-up's pointer write to each placement, if one
  was sent and is not settled. It carries the pointers of `catching`. -/
  cop : Nat → Option OpStatus

/-- One step of one actor. -/
inductive Event where
  /-- A step of the publication protocol. -/
  | base (e : Publication.Event)
  /-- A row outside the publication tables takes a reference to a
  publication. -/
  | pin (id : Nat)
  /-- Such a reference is deleted. -/
  | unpin (id : Nat)
  /-- The retention job deletes a retired publication row. -/
  | prune (id : Nat)
  /-- The catch-up job copies an object the head declares to a placement and
  records it after read-back. -/
  | copyObject (placement object : Nat)
  /-- The catch-up job starts installing the head on a placement. -/
  | catchBegin (placement : Nat)
  /-- The catch-up job sends the pointers to the placement. -/
  | catchDispatch (placement : Nat)
  /-- The catch-up's pointer write arrives. -/
  | catchLand (placement : Nat)
  /-- The catch-up's pointer write is lost. -/
  | catchLose (placement : Nat)
  /-- The catch-up's pointer write is established as landed or lost and
  cleared. -/
  | catchSettle (placement : Nat)
  /-- The catch-up job records the pointers verified. -/
  | catchFinish (placement : Nat)
  /-- The catch-up job gives the catch-up up. -/
  | catchAbort (placement : Nat)
  deriving DecidableEq, Repr

/-! ## Conditions -/

/-- Whether a placement holds every object a publication declares: through
the publication's own presence records, or through a recorded copy. -/
def holdsObjects (s : State) (p id : Nat) : Prop :=
  ∀ o ∈ (s.pub.pubs id).objects, (p, o) ∈ (s.pub.pubs id).present ∨ (p, o) ∈ s.received

/-- Holding every object is decided by checking each. -/
instance (s : State) (p id : Nat) : Decidable (holdsObjects s p id) := by
  unfold holdsObjects; infer_instance

/-- Whether a watermark is at rest: it is not pending, and its `mutable` does
not name the publication that holds the pointer slot. Recovery does not read
the `restore` slot of a watermark at rest. -/
def atRest (s : Publication.State) (p : Nat) : Prop :=
  (s.wm p).pending = none ∧ ((s.wm p).mutable = none ∨ (s.wm p).mutable ≠ s.slot)

/-- Being at rest is decided by evaluating it. -/
instance (s : Publication.State) (p : Nat) : Decidable (atRest s p) := by
  unfold atRest; infer_instance

/-- Whether the current head declares an object. -/
def headDeclares (s : Publication.State) (o : Nat) : Prop :=
  ∃ h, s.head = some h ∧ o ∈ (s.pubs h).objects

/-- Whether the head declares an object is decided by looking at the head. -/
instance (s : Publication.State) (o : Nat) : Decidable (headDeclares s o) :=
  match h : s.head with
  | none => isFalse (by rintro ⟨x, hx, _⟩; simp [h] at hx)
  | some x =>
    if ho : o ∈ (s.pubs x).objects then isTrue ⟨x, h, ho⟩
    else isFalse (by rintro ⟨y, hy, hm⟩; rw [h] at hy; cases hy; exact ho hm)

/-- Whether there is a head and the placement holds every object it
declares. -/
def headOn (s : State) (p : Nat) : Prop :=
  ∃ h, s.pub.head = some h ∧ holdsObjects s p h

/-- Whether the placement holds the head's objects is decided by looking at
the head. -/
instance (s : State) (p : Nat) : Decidable (headOn s p) :=
  match h : s.pub.head with
  | none => isFalse (by rintro ⟨x, hx, _⟩; simp [h] at hx)
  | some x =>
    if ho : holdsObjects s p x then isTrue ⟨x, h, ho⟩
    else isFalse (by rintro ⟨y, hy, hm⟩; rw [h] at hy; cases hy; exact ho hm)

/-! ## Guards -/

/-- What the layer adds to the guard of a publication step: a new id is at
or above the counter, and a placement's advance waits for a catch-up in
progress on it. -/
def baseExtra (s : State) : Publication.Event → Prop
  | .create id _ _ _ => s.minted ≤ id
  | .beginAdvance _ _ p => s.catching p = none
  | _ => True

/-- The added guard is decided by evaluating it. -/
instance (s : State) (e : Publication.Event) : Decidable (baseExtra s e) := by
  cases e <;> unfold baseExtra <;> infer_instance

/-- When a step may happen. See the module documentation for what backs each
condition. -/
def Allowed (s : State) : Event → Prop
  | .base e => Publication.Allowed s.pub e ∧ baseExtra s e
  | .pin id => s.pub.phase id = some .ready ∨ s.pub.phase id = some .retired
  | .unpin id => id ∈ s.pins
  | .prune id =>
    s.pub.phase id = some .retired ∧ id ∉ s.pins ∧
      ∀ p ∈ s.pub.placements, (s.pub.wm p).pending ≠ some id ∧ s.catching p ≠ some id ∧
        ((s.pub.wm p).restore = some id → atRest s.pub p)
  | .copyObject p o => p ∈ s.pub.placements ∧ headDeclares s.pub o
  | .catchBegin p =>
    p ∈ s.pub.placements ∧ s.catching p = none ∧ (s.pub.wm p).mutable ≠ s.pub.head ∧
      atRest s.pub p ∧ s.pub.op p = none ∧ headOn s p
  | .catchDispatch p => s.catching p ≠ none ∧ s.cop p = none
  | .catchLand p => s.cop p = some .flying
  | .catchLose p => s.cop p = some .flying
  | .catchSettle p => s.cop p = some .landed ∨ s.cop p = some .lost
  | .catchFinish p => s.catching p ≠ none ∧ s.cop p = none ∧ s.pub.pointer p = s.catching p
  | .catchAbort p => s.catching p ≠ none ∧ s.cop p = none

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-! ## Effects -/

/-- The counter after a publication step: past the id a `create` used. -/
def mintAfter (s : State) : Publication.Event → Nat
  | .create id _ _ _ => id + 1
  | _ => s.minted

/-- The rows after a retired publication is deleted: its row, declarations,
and presence records are gone, and no watermark names it as installed or as
the publication to restore. -/
def pruneRow (s : Publication.State) (id : Nat) : Publication.State :=
  { s with
    phase := fun j => if j = id then none else s.phase j
    pubs := setPub s id ⟨none, [], [], [], 0⟩
    wm := fun p =>
      ⟨if (s.wm p).mutable = some id then none else (s.wm p).mutable, (s.wm p).pending,
        if (s.wm p).restore = some id then none else (s.wm p).restore⟩ }

/-- One placement's catch-up publication replaced. -/
def setCatching (s : State) (p : Nat) (v : Option Nat) : Nat → Option Nat :=
  fun q => if q = p then v else s.catching q

/-- One placement's catch-up pointer write replaced. -/
def setCop (s : State) (p : Nat) (v : Option OpStatus) : Nat → Option OpStatus :=
  fun q => if q = p then v else s.cop q

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .base e => { s with pub := Publication.apply tm s.pub e, minted := mintAfter s e }
  | .pin id => { s with pins := id :: s.pins }
  | .unpin id => { s with pins := s.pins.erase id }
  | .prune id => { s with pub := pruneRow s.pub id }
  | .copyObject p o => { s with received := (p, o) :: s.received }
  | .catchBegin p =>
    { s with
      pub := { s.pub with wm := setWm s.pub p ⟨none, none, none⟩ }
      catching := setCatching s p s.pub.head }
  | .catchDispatch p => { s with cop := setCop s p (some .flying) }
  | .catchLand p =>
    { s with
      pub := { s.pub with pointer := fun q => if q = p then s.catching p else s.pub.pointer q }
      cop := setCop s p (some .landed) }
  | .catchLose p => { s with cop := setCop s p (some .lost) }
  | .catchSettle p => { s with cop := setCop s p none }
  | .catchFinish p =>
    { s with
      pub := { s.pub with wm := setWm s.pub p ⟨s.catching p, none, none⟩ }
      catching := setCatching s p none }
  | .catchAbort p => { s with catching := setCatching s p none }

/-- One step of the system: any actor takes any step it is allowed. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply tm s e

/-- A registry with no publication yet. -/
def State.initial (placements : List Nat) : State :=
  { pub := Publication.State.initial placements, minted := 0, pins := [], received := [],
    catching := fun _ => none, cop := fun _ => none }

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The publication protocol refuses the step, for this reason. -/
  | base (why : Publication.Refusal)
  /-- The id is below the registry's next generation: it was used before,
  possibly by a publication since pruned. -/
  | generationUsed
  /-- A catch-up is in progress on the placement. -/
  | catchUpInProgress
  /-- No such publication. -/
  | unknownPublication
  /-- The publication is not in the state the step needs. -/
  | wrongState
  /-- The publication is pinned from outside the publication tables. -/
  | pinned
  /-- The publication is not pinned. -/
  | notPinned
  /-- A watermark is pending for the publication, or a catch-up is installing
  it. -/
  | stillInstalling
  /-- A recovery may still restore the publication's pointers. -/
  | restoreNeeded
  /-- The placement is not one of the registry's. -/
  | notPlacement
  /-- The registry has no head, or the head does not declare the object. -/
  | notDeclared
  /-- The placement's watermark already names the head. -/
  | alreadyCurrent
  /-- The placement's watermark is pending, names the pointer slot's holder,
  or has a pointer write in transit. -/
  | watermarkBusy
  /-- The placement does not hold every object the head declares. -/
  | missingObjects
  /-- No catch-up is in progress on the placement. -/
  | notCatching
  /-- The catch-up's pointer write is not settled. -/
  | effectOutstanding
  /-- No catch-up pointer write is in the status the step needs. -/
  | noEffect
  /-- The pointers in the store are not the ones the step verifies. -/
  | pointerMismatch
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .base e =>
    if ¬ Publication.Allowed s.pub e then .base (Publication.reason s.pub e)
    else
      match e with
      | .create _ _ _ _ => .generationUsed
      | _ => .catchUpInProgress
  | .pin id => if (s.pub.phase id).isSome then .wrongState else .unknownPublication
  | .unpin _ => .notPinned
  | .prune id =>
    match s.pub.phase id with
    | none => .unknownPublication
    | some phase =>
      if phase ≠ .retired then .wrongState
      else if id ∈ s.pins then .pinned
      else if ∃ p ∈ s.pub.placements, (s.pub.wm p).pending = some id ∨ s.catching p = some id then
        .stillInstalling
      else .restoreNeeded
  | .copyObject p _ => if p ∉ s.pub.placements then .notPlacement else .notDeclared
  | .catchBegin p =>
    if p ∉ s.pub.placements then .notPlacement
    else if (s.catching p).isSome then .catchUpInProgress
    else if s.pub.head = none then .notDeclared
    else if (s.pub.wm p).mutable = s.pub.head then .alreadyCurrent
    else if ¬ atRest s.pub p ∨ (s.pub.op p).isSome then .watermarkBusy
    else .missingObjects
  | .catchDispatch p => if s.catching p = none then .notCatching else .effectOutstanding
  | .catchLand _ => .noEffect
  | .catchLose _ => .noEffect
  | .catchSettle p => if (s.cop p).isSome then .effectOutstanding else .noEffect
  | .catchFinish p =>
    if s.catching p = none then .notCatching
    else if (s.cop p).isSome then .effectOutstanding else .pointerMismatch
  | .catchAbort p => if s.catching p = none then .notCatching else .effectOutstanding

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
  [ ⟨"create", "the id is at or above the next generation", .compareAndSwap,
      "registry_publication_state.next_generation"⟩,
    ⟨"beginAdvance", "no catch-up is in progress on the placement", .compareAndSwap,
      "registry_placement_publication_watermarks.catching_publication_id"⟩,
    ⟨"pin", "the publication is ready or retired", .compareAndSwap,
      "registry_publications.state, pin_count"⟩,
    ⟨"unpin", "the publication is pinned", .compareAndSwap, "registry_publications.pin_count"⟩,
    ⟨"prune", "the publication is retired and not pinned", .compareAndSwap,
      "registry_publications.state, pin_count"⟩,
    ⟨"prune", "no watermark is pending for it and no catch-up installs it", .lockedRow,
      "registry_placement_publication_watermarks, locked after the state row"⟩,
    ⟨"prune", "every restore slot naming it is at rest", .lockedRow,
      "registry_publication_state.pointer_publication_id and the watermark rows"⟩,
    ⟨"copyObject", "the head declares the object", .lockedRow,
      "registry_publication_state.current_publication_id"⟩,
    ⟨"catchBegin", "the head is the publication read", .lockedRow,
      "registry_publication_state.current_publication_id"⟩,
    ⟨"catchBegin", "the watermark is at rest, not current, with no write in transit",
      .compareAndSwap, "registry_placement_publication_watermarks.resource_version"⟩,
    ⟨"catchBegin", "the placement holds every object the head declares", .stableFact,
      "presence and copy records go only with the head's row, kept by the locked state row"⟩,
    ⟨"catchDispatch", "a catch-up is in progress with no write in transit", .compareAndSwap,
      "registry_placement_publication_watermarks.resource_version"⟩,
    ⟨"catchSettle", "the write is established as landed or lost", .compareAndSwap,
      "registry_placement_publication_watermarks.resource_version"⟩,
    ⟨"catchFinish", "the catch-up is settled and the pointers were read back", .compareAndSwap,
      "registry_placement_publication_watermarks.resource_version"⟩,
    ⟨"catchAbort", "the catch-up is settled", .compareAndSwap,
      "registry_placement_publication_watermarks.resource_version"⟩ ]

/-- Every guard of every new transaction is backed. -/
theorem guards_backed : allBacked guards = true := by decide

end Hub.Publish.Upkeep
