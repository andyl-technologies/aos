import Hub.Sql.Guard
import Hub.Publish.Run

/-!
# Registry publication

A publication moves a registry from one head to the next. It carries a set of
immutable objects (packs, tags, manifests) and a set of mutable pointers
(`HEAD`, `info/refs`, the timestamp). Readers discover content through the
pointers, so the order of work decides whether a reader can ever see half of a
publication. This module specifies the publication row, the per-placement
watermark, the pointer writes, the commit, and the recovery of a publication
that failed or was abandoned.

## Rows

* `registry_publications`: one row per publication, with a `state` of
  `preparing`, `writing_pointers`, `ready`, `failed`, or `retired`, its parent
  publication, its declared objects, its required placements, and a deadline.
* `registry_publication_state`: one row per registry. It holds the current
  head, the **pointer slot** (the one publication allowed to write pointers),
  the slot's **epoch**, and the slot's expiry.
* `registry_placement_publication_watermarks`: one row per placement, with
  three publication ids. `mutable` names the publication whose pointers are
  installed and verified on the placement. `pending` names the publication
  whose pointers are being written there. `restore` names the publication
  whose pointers were installed before `pending` was set. `mutable` and
  `pending` are never both set.

## Order of work

```text
create --> preparing --openPointers--> writing_pointers --commit--> ready
               |                             |                        |
           abort, expire                abort, expire      (next commit) retired
               v                             v
             failed <------------------------+
               | restore pointers on every touched placement, release the slot
               v
            retired
```

1. **Declare and upload** while `preparing`. Objects can be declared only in
   this state. Each immutable object is uploaded to every required placement
   and its presence is recorded after its bytes were read back and compared.
2. **Open the pointer phase.** `openPointers` requires every declared object
   to be recorded present on every required placement, the parent to be the
   current head, and the pointer slot to be free. It takes the slot and bumps
   the epoch; the new epoch is the publisher's token.
3. **Advance each placement.** `beginAdvance` moves the placement's watermark
   to `pending`, clears `mutable`, and records the previous `mutable` as
   `restore`, in one statement. Only then are the pointer bytes sent
   (`dispatch`), arrive (`land`), are acknowledged (`settle`), and are verified
   (`finalize`, which sets `mutable` and clears `pending`).
4. **Commit.** One transaction marks the publication `ready`, makes it the
   head, retires the previous head, and frees the slot. It requires every
   required placement's watermark to name the publication.

## Design decisions

**The slot is a fence, not a timer.** Every pointer-phase transition carries
the publisher's token and commits only if the slot names the publication and
the token is the slot's epoch, compared in the same transaction. This is the
fenced lease of `Hub.Lease`, kept on the registry's state row so that it
works the same on every database backend. A slot is never handed to another
publication because time passed: `expire` fails the holder and bumps the
epoch, and the slot stays with the failed publication until its pointers are
restored. No clock reading can produce two pointer writers. The epoch moves
only when the slot is taken or its holder is failed: failing some other
publication, one still `preparing`, leaves the holder's token valid
(`sibling_abort_revokes_holder` in `Hub.Publish.Counterexample` shows what
the unconditional bump costs).

**Ready and head are one step.** There is no state in which a publication is
`ready` and not the head. A crash before the commit leaves the publication in
`writing_pointers`, where a retry of commit completes it; a crash after leaves
it the head. A commit of the publication that already is the head is accepted
and changes nothing, so a caller that lost the reply can send it again.

**A failed publication restores what it overwrote.** The watermark's `restore`
slot is written in the same statement that sets `pending`, before any pointer
byte is sent, so recovery always knows what to put back. Failing a publication
moves every watermark that named it back to `pending` in the same transaction.
Recovery then, per placement: waits for any pointer write still in transit to
settle, sends the previous pointers again, verifies them, and sets `mutable`
back to `restore`. When no watermark is pending for the publication the slot
is released and the next publication may write pointers.

**Readers trust the watermark, not the store.** A reader served by the Hub
gets mutable paths only from a placement whose watermark's `mutable` is the
registry's current head (`servable`). While a placement is `pending` it
serves no mutable path. A reader of the raw store can see pointers early; it
is not a Hub reader, and what it sees is still signed by the registry.

**Every publication has a deadline.** `expire` is taken by a recovery job, not
by the publisher: a `preparing` publication past its deadline and a pointer
phase past the slot's expiry are failed. Recovery steps are compare-and-swap
writes on rows, so any number of replicas may run them (see `Hub.Job`).

**One pointer write per placement at a time.** A placement has at most one
pointer write in transit, and a new one is not sent until the last is settled
as landed or lost. This is the per-key mutation guard of `Hub.Effect`; it is
what lets recovery restore pointers without racing a late write.

## What backs each guard

`guards` lists every guard. Publication state checks are compare-and-swap on
the publication row. Slot, epoch, and head checks are compare-and-swap on the
registry's state row, which every pointer-phase transaction updates or locks
first. Watermark checks are compare-and-swap on the watermark row.

## What is assumed

* A pointer write in transit either lands or is lost, and which one can be
  established (`land`, `lose`, `settle`). `Hub.Effect` states the assumption
  under which settlement is sound.
* The previous publication's pointer bytes can be produced again from its
  recorded manifest, so they can be written back.

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard of every transaction is backed.
* `Timing.standard_valid`: the standard deadlines satisfy their inequalities.
-/

namespace Hub.Publish.Publication

open Hub.Sql

/-! ## Timing -/

/-- The deadlines of a publication, in seconds of the clock of whoever sets
them. They affect only how soon recovery may begin, never safety. -/
structure Timing where
  /-- How long a publication may stay `preparing`. -/
  prepareTtl : Nat
  /-- How long a pointer phase lasts without renewal. -/
  pointerTtl : Nat
  deriving DecidableEq, Repr

/-- The inequalities the deadlines must satisfy. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- A pointer phase has time to run. -/
  pointer_pos : 0 < tm.pointerTtl
  /-- Uploading takes longer than writing pointers. -/
  prepare_longer : tm.pointerTtl ≤ tm.prepareTtl

/-- One day to upload, and the Hub's 300 second publish lease for pointers. -/
def Timing.standard : Timing := { prepareTtl := 86400, pointerTtl := 300 }

/-- The standard deadlines satisfy their inequalities. -/
theorem Timing.standard_valid : Timing.standard.Valid := ⟨by decide, by decide⟩

/-! ## State -/

/-- The state of a publication row. -/
inductive Phase where
  /-- Objects are being declared and uploaded. -/
  | preparing
  /-- The publication holds the pointer slot and is writing pointers. -/
  | writingPointers
  /-- The publication is the registry's head. -/
  | ready
  /-- The publication failed or was abandoned. -/
  | failed
  /-- The publication is over: a former head, or a failure fully restored. -/
  | retired
  deriving DecidableEq, Repr

/-- One publication row, without its `state` column. -/
structure Pub where
  /-- The head the publication was created against. -/
  parent : Option Nat
  /-- The declared immutable objects. -/
  objects : List Nat
  /-- The placements that must hold the publication before it is the head. -/
  required : List Nat
  /-- The (placement, object) pairs recorded present and verified. -/
  present : List (Nat × Nat)
  /-- When a `preparing` publication may be failed by recovery. -/
  deadline : Nat
  deriving DecidableEq, Repr

/-- One placement's watermark row. -/
structure Watermark where
  /-- `mutable_publication_id`: whose pointers are installed and verified. -/
  mutable : Option Nat
  /-- `pending_publication_id`: whose pointers are being written. -/
  pending : Option Nat
  /-- `restore_publication_id`: whose pointers were installed before. -/
  restore : Option Nat
  deriving DecidableEq, Repr

/-- What is known of a pointer write that was sent. -/
inductive OpStatus where
  /-- It is in transit. -/
  | flying
  /-- It arrived. -/
  | landed
  /-- It will never arrive. -/
  | lost
  deriving DecidableEq, Repr

/-- A pointer write sent to one placement and not yet settled. -/
structure Op where
  /-- The publication whose pointers it installs; none removes the pointers. -/
  value : Option Nat
  /-- What is known of it. -/
  status : OpStatus
  deriving DecidableEq, Repr

/-- One registry: its publications, its state row, and its placements. -/
structure State where
  /-- The registry's placements. Fixed. -/
  placements : List Nat
  /-- `registry_publications.state`, by publication id; none when there is no
  such row. -/
  phase : Nat → Option Phase
  /-- The other columns of `registry_publications`, by publication id.
  Meaningful only where `phase` is set. -/
  pubs : Nat → Pub
  /-- `current_publication_id`. -/
  head : Option Nat
  /-- `pointer_publication_id`: the publication holding the pointer slot. -/
  slot : Option Nat
  /-- `pointer_epoch`: bumped whenever the slot is taken or its holder is
  failed. The publisher's token. -/
  epoch : Nat
  /-- `pointer_expires_at`: when recovery may fail the slot's holder. -/
  slotExpires : Nat
  /-- The watermark row of each placement. -/
  wm : Nat → Watermark
  /-- The publication whose pointers are physically in each placement's
  store. Store state. -/
  pointer : Nat → Option Nat
  /-- The pointer write in transit to each placement, if any. -/
  op : Nat → Option Op

/-- One step of one actor. Clock readings are the actor's own. -/
inductive Event where
  /-- A publisher creates a publication against the head it read. -/
  | create (id : Nat) (parent : Option Nat) (required : List Nat) (now : Nat)
  /-- A publisher declares an immutable object. -/
  | declare (id object : Nat)
  /-- A publisher records an object present and verified on a placement. -/
  | present (id placement object : Nat)
  /-- A publisher takes the pointer slot. -/
  | openPointers (id now : Nat)
  /-- The slot's holder extends its expiry. -/
  | renew (id token now : Nat)
  /-- The holder marks a placement's watermark pending. -/
  | beginAdvance (id token placement : Nat)
  /-- The holder sends the publication's pointers to a placement. -/
  | dispatch (id token placement : Nat)
  /-- A pointer write in transit arrives. -/
  | land (placement : Nat)
  /-- A pointer write in transit is lost. -/
  | lose (placement : Nat)
  /-- A pointer write is established as landed or lost and cleared. -/
  | settle (placement : Nat)
  /-- The holder records a placement's pointers verified. -/
  | finalize (id token placement : Nat)
  /-- The holder makes the publication the head. -/
  | commit (id token : Nat)
  /-- A publisher gives the publication up. -/
  | abort (id token : Nat)
  /-- Recovery fails a publication that is past its deadline. -/
  | expire (id now : Nat)
  /-- Recovery sends the previous pointers back to a placement. -/
  | restoreDispatch (id placement : Nat)
  /-- Recovery records the previous pointers verified on a placement. -/
  | restoreFinish (id placement : Nat)
  /-- Recovery frees the slot of a failed publication. -/
  | release (id : Nat)
  /-- Recovery retires a failed publication. -/
  | retire (id : Nat)
  deriving DecidableEq, Repr

/-- Whether every declared object is recorded present on every required
placement. -/
def complete (pub : Pub) : Prop :=
  ∀ p ∈ pub.required, ∀ o ∈ pub.objects, (p, o) ∈ pub.present

/-- Completeness is decided by checking every pair. -/
instance (pub : Pub) : Decidable (complete pub) := by
  unfold complete; infer_instance

/-- Whether a caller is the current holder of the pointer slot for a
publication: the slot names the publication and the token is its epoch. -/
def holds (s : State) (id token : Nat) : Prop :=
  s.slot = some id ∧ s.epoch = token ∧ s.phase id = some .writingPointers

/-- Holding is decided by evaluating it. -/
instance (s : State) (id token : Nat) : Decidable (holds s id token) := by
  unfold holds; infer_instance

/-- Whether a Hub reader may be served mutable paths from a placement: the
placement's watermark names the registry's current head. -/
def servable (s : State) (p : Nat) : Prop :=
  s.head.isSome = true ∧ (s.wm p).mutable = s.head

/-- Whether a placement is servable is decided by evaluating it. -/
instance (s : State) (p : Nat) : Decidable (servable s p) := by
  unfold servable; infer_instance

/-- Whether a publication may be failed by recovery at a clock reading. -/
def overdue (s : State) (id now : Nat) : Prop :=
  (s.phase id = some .preparing ∧ (s.pubs id).deadline ≤ now) ∨
    (s.phase id = some .writingPointers ∧ s.slotExpires ≤ now)

/-- Being overdue is decided by evaluating it. -/
instance (s : State) (id now : Nat) : Decidable (overdue s id now) := by
  unfold overdue; infer_instance

/-! ## Guards -/

/-- When a step may happen. See the module documentation for what backs each
condition. -/
def Allowed (s : State) : Event → Prop
  | .create id parent required _ =>
    s.phase id = none ∧ parent = s.head ∧ required ≠ [] ∧ ∀ p ∈ required, p ∈ s.placements
  | .declare id _ => s.phase id = some .preparing
  | .present id p o =>
    s.phase id = some .preparing ∧ p ∈ (s.pubs id).required ∧ o ∈ (s.pubs id).objects
  | .openPointers id _ =>
    s.phase id = some .preparing ∧ s.slot = none ∧ (s.pubs id).parent = s.head ∧
      complete (s.pubs id)
  | .renew id token _ => holds s id token
  | .beginAdvance id token p =>
    holds s id token ∧ p ∈ (s.pubs id).required ∧ p ∈ s.placements ∧
      (s.wm p).pending = none ∧ (s.wm p).mutable ≠ some id
  | .dispatch id token p => holds s id token ∧ (s.wm p).pending = some id ∧ s.op p = none
  | .land p => ∃ v, s.op p = some ⟨v, .flying⟩
  | .lose p => ∃ v, s.op p = some ⟨v, .flying⟩
  | .settle p => ∃ v, s.op p = some ⟨v, .landed⟩ ∨ s.op p = some ⟨v, .lost⟩
  | .finalize id token p =>
    holds s id token ∧ (s.wm p).pending = some id ∧ s.op p = none ∧ s.pointer p = some id
  | .commit id token =>
    s.head = some id ∨
      (holds s id token ∧ (s.pubs id).parent = s.head ∧
        ∀ p ∈ (s.pubs id).required, (s.wm p).mutable = some id)
  | .abort id token => s.phase id = some .preparing ∨ holds s id token
  | .expire id now => overdue s id now
  | .restoreDispatch id p =>
    s.phase id = some .failed ∧ (s.wm p).pending = some id ∧ s.op p = none
  | .restoreFinish id p =>
    s.phase id = some .failed ∧ (s.wm p).pending = some id ∧ s.op p = none ∧
      s.pointer p = (s.wm p).restore
  | .release id =>
    s.phase id = some .failed ∧ s.slot = some id ∧
      ∀ p ∈ s.placements, (s.wm p).pending ≠ some id
  | .retire id => s.phase id = some .failed ∧ s.slot ≠ some id

/-- An outstanding write in a given status is found by looking. -/
instance (s : State) (p : Nat) (status : OpStatus) :
    Decidable (∃ v, s.op p = some ⟨v, status⟩) :=
  match h : s.op p with
  | none => isFalse (by simp)
  | some o =>
    if hs : o.status = status then isTrue ⟨o.value, by cases o; simp_all⟩
    else isFalse (by rintro ⟨v, hv⟩; cases hv; exact hs rfl)

/-- A settled-or-lost write is found by looking. -/
instance (s : State) (p : Nat) :
    Decidable (∃ v, s.op p = some ⟨v, .landed⟩ ∨ s.op p = some ⟨v, .lost⟩) :=
  match h : s.op p with
  | none => isFalse (by simp)
  | some o =>
    if hs : o.status = .landed ∨ o.status = .lost then
      isTrue ⟨o.value, by cases o; simp_all⟩
    else isFalse (by
      rintro ⟨v, hv | hv⟩ <;> cases hv <;> simp at hs)

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- The publication table with one row changed. -/
def setPub (s : State) (id : Nat) (pub : Pub) : Nat → Pub :=
  fun j => if j = id then pub else s.pubs j

/-- The publication states with one changed. -/
def setPhase (s : State) (id : Nat) (phase : Phase) : Nat → Option Phase :=
  fun j => if j = id then some phase else s.phase j

/-- One watermark row replaced. -/
def setWm (s : State) (p : Nat) (w : Watermark) : Nat → Watermark :=
  fun q => if q = p then w else s.wm q

/-- One placement's pointer write replaced. -/
def setOp (s : State) (p : Nat) (o : Option Op) : Nat → Option Op :=
  fun q => if q = p then o else s.op q

/-- A publication failed: its row becomes `failed`, and every watermark that
named it goes back to `pending` with its `restore` kept. If the publication
holds the pointer slot the epoch is bumped, so that its publisher's token is
dead; the slot stays where it is. Failing a publication that does not hold
the slot leaves the epoch alone: the epoch is the token of the slot's holder,
and giving up an unrelated `preparing` publication must not revoke it. -/
def failed (s : State) (id : Nat) : State :=
  { s with
    phase := setPhase s id .failed
    epoch := if s.slot = some id then s.epoch + 1 else s.epoch
    wm := fun p =>
      if (s.wm p).mutable = some id then ⟨none, some id, (s.wm p).restore⟩ else s.wm p }

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .create id parent required now =>
    { s with
      phase := setPhase s id .preparing
      pubs := setPub s id ⟨parent, [], required, [], now + tm.prepareTtl⟩ }
  | .declare id o =>
    { s with pubs := setPub s id { s.pubs id with objects := o :: (s.pubs id).objects } }
  | .present id p o =>
    { s with pubs := setPub s id { s.pubs id with present := (p, o) :: (s.pubs id).present } }
  | .openPointers id now =>
    { s with
      phase := setPhase s id .writingPointers
      slot := some id
      epoch := s.epoch + 1
      slotExpires := now + tm.pointerTtl }
  | .renew _ _ now => { s with slotExpires := now + tm.pointerTtl }
  | .beginAdvance id _ p => { s with wm := setWm s p ⟨none, some id, (s.wm p).mutable⟩ }
  | .dispatch id _ p => { s with op := setOp s p (some ⟨some id, .flying⟩) }
  | .land p =>
    match s.op p with
    | some o =>
      { s with
        pointer := fun q => if q = p then o.value else s.pointer q
        op := setOp s p (some ⟨o.value, .landed⟩) }
    | none => s
  | .lose p =>
    match s.op p with
    | some o => { s with op := setOp s p (some ⟨o.value, .lost⟩) }
    | none => s
  | .settle p => { s with op := setOp s p none }
  | .finalize id _ p => { s with wm := setWm s p ⟨some id, none, (s.wm p).restore⟩ }
  | .commit id _ =>
    if s.head = some id then s
    else
      { s with
        phase := fun j =>
          if j = id then some .ready
          else if some j = s.head then some .retired
          else s.phase j
        head := some id
        slot := none }
  | .abort id _ => failed s id
  | .expire id _ => failed s id
  | .restoreDispatch _ p => { s with op := setOp s p (some ⟨(s.wm p).restore, .flying⟩) }
  | .restoreFinish _ p => { s with wm := setWm s p ⟨(s.wm p).restore, none, none⟩ }
  | .release _ => { s with slot := none }
  | .retire id => { s with phase := setPhase s id .retired }

/-- One step of the system: any actor takes any step it is allowed. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply tm s e

/-- A registry with no publication yet. -/
def State.initial (placements : List Nat) : State :=
  { placements := placements, phase := fun _ => none, pubs := fun _ => ⟨none, [], [], [], 0⟩,
    head := none, slot := none, epoch := 0,
    slotExpires := 0, wm := fun _ => ⟨none, none, none⟩, pointer := fun _ => none,
    op := fun _ => none }

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- No such publication. -/
  | unknownPublication
  /-- The publication id is already used. -/
  | idInUse
  /-- The parent named is not the registry's current head. -/
  | staleParent
  /-- The required placement set is empty or names a foreign placement. -/
  | badPlacements
  /-- The publication is not in the state the step needs. -/
  | wrongState
  /-- Another publication holds the pointer slot. -/
  | slotHeld
  /-- Some declared object is not recorded present on a required placement. -/
  | incomplete
  /-- The caller's token is not the slot's epoch, or the slot is not the
  publication's. The publication was failed or the token is from an earlier
  holder. -/
  | notHolder
  /-- The placement is not required by the publication, or the object is not
  declared. -/
  | notDeclared
  /-- The placement's watermark is pending for a publication. -/
  | watermarkBusy
  /-- The placement's watermark already names this publication. -/
  | alreadyFinalized
  /-- The placement's watermark is not pending for this publication. -/
  | notPending
  /-- A pointer write to the placement is not settled. -/
  | effectOutstanding
  /-- No pointer write to the placement is in the status the step needs. -/
  | noEffect
  /-- The pointers in the store are not the ones the step verifies. -/
  | pointerMismatch
  /-- Some required placement's watermark does not name the publication. -/
  | notInstalled
  /-- The publication is not past its deadline by the caller's clock. -/
  | notOverdue
  /-- Some placement still has pointers to restore. -/
  | notRestored
  /-- The publication still holds the pointer slot. -/
  | slotNotReleased
  deriving DecidableEq, Repr

/-- Why a pointer-phase step by a holder is refused when it is not the
holder. -/
def holderReason (s : State) (id : Nat) : Refusal :=
  match s.phase id with
  | none => .unknownPublication
  | some phase => if phase = .writingPointers then .notHolder else .wrongState

/-- Why a step that needs a publication in one state is refused on its
state. -/
def stateReason (s : State) (id : Nat) : Refusal :=
  if (s.phase id).isSome then .wrongState else .unknownPublication

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .create id parent _ _ =>
    if (s.phase id).isSome then .idInUse else if parent ≠ s.head then .staleParent
    else .badPlacements
  | .declare id _ => stateReason s id
  | .present id _ _ =>
    if s.phase id = some .preparing then .notDeclared else stateReason s id
  | .openPointers id _ =>
    match s.phase id with
    | none => .unknownPublication
    | some phase =>
      if phase ≠ .preparing then .wrongState else if s.slot.isSome then .slotHeld
      else if (s.pubs id).parent ≠ s.head then .staleParent else .incomplete
  | .renew id _ _ => holderReason s id
  | .beginAdvance id token p =>
    if ¬ holds s id token then holderReason s id
    else if p ∉ (s.pubs id).required ∨ p ∉ s.placements then .notDeclared
    else if (s.wm p).pending.isSome then .watermarkBusy else .alreadyFinalized
  | .dispatch id token p =>
    if ¬ holds s id token then holderReason s id
    else if (s.wm p).pending ≠ some id then .notPending else .effectOutstanding
  | .land _ => .noEffect
  | .lose _ => .noEffect
  | .settle p => if (s.op p).isSome then .effectOutstanding else .noEffect
  | .finalize id token p =>
    if ¬ holds s id token then holderReason s id
    else if (s.wm p).pending ≠ some id then .notPending
    else if (s.op p).isSome then .effectOutstanding else .pointerMismatch
  | .commit id token =>
    if ¬ holds s id token then holderReason s id
    else if (s.pubs id).parent ≠ s.head then .staleParent else .notInstalled
  | .abort id _ => holderReason s id
  | .expire id _ =>
    match s.phase id with
    | none => .unknownPublication
    | some phase =>
      if phase = .preparing ∨ phase = .writingPointers then .notOverdue else .wrongState
  | .restoreDispatch id p =>
    if s.phase id ≠ some .failed then stateReason s id
    else if (s.wm p).pending ≠ some id then .notPending else .effectOutstanding
  | .restoreFinish id p =>
    if s.phase id ≠ some .failed then stateReason s id
    else if (s.wm p).pending ≠ some id then .notPending
    else if (s.op p).isSome then .effectOutstanding else .pointerMismatch
  | .release id =>
    if s.phase id ≠ some .failed then stateReason s id
    else if s.slot ≠ some id then .notHolder else .notRestored
  | .retire id =>
    if s.phase id ≠ some .failed then stateReason s id else .slotNotReleased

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

/-- Every guard of every transaction of a publication. -/
def guards : List GuardDecl :=
  [ ⟨"create", "the publication id is unused", .uniqueKey,
      "registry_publications(registry_id, generation)"⟩,
    ⟨"create", "the parent is the current head", .compareAndSwap,
      "registry_publication_state.resource_version"⟩,
    ⟨"declare", "the publication is preparing", .compareAndSwap,
      "registry_publications.state, mutation_version"⟩,
    ⟨"present", "the publication is preparing and declares the object", .compareAndSwap,
      "registry_publications.state, mutation_version"⟩,
    ⟨"openPointers", "the publication is preparing and complete", .compareAndSwap,
      "registry_publications.state"⟩,
    ⟨"openPointers", "the slot is free and the parent is the head", .compareAndSwap,
      "registry_publication_state.pointer_publication_id, current_publication_id"⟩,
    ⟨"renew", "the caller holds the slot", .compareAndSwap,
      "registry_publication_state.pointer_epoch"⟩,
    ⟨"beginAdvance", "the caller holds the slot", .lockedRow,
      "registry_publication_state.pointer_epoch"⟩,
    ⟨"beginAdvance", "the watermark is not pending and does not name the publication",
      .compareAndSwap, "registry_placement_publication_watermarks.resource_version"⟩,
    ⟨"dispatch", "the caller holds the slot", .lockedRow,
      "registry_publication_state.pointer_epoch"⟩,
    ⟨"dispatch", "the watermark is pending for the publication, with no write in transit",
      .compareAndSwap, "registry_placement_publication_watermarks.resource_version"⟩,
    ⟨"finalize", "the caller holds the slot", .lockedRow,
      "registry_publication_state.pointer_epoch"⟩,
    ⟨"finalize", "the watermark is pending, settled, and the pointers were read back",
      .compareAndSwap, "registry_placement_publication_watermarks.resource_version"⟩,
    ⟨"commit", "the caller holds the slot and the parent is the head", .compareAndSwap,
      "registry_publication_state.pointer_epoch, current_publication_id"⟩,
    ⟨"commit", "every required watermark names the publication", .lockedRow,
      "registry_placement_publication_watermarks, locked after the state row"⟩,
    ⟨"abort", "the publication is preparing, or the caller holds the slot", .compareAndSwap,
      "registry_publications.state, registry_publication_state.pointer_epoch"⟩,
    ⟨"expire", "the publication is preparing or writing pointers", .compareAndSwap,
      "registry_publications.state"⟩,
    ⟨"restoreDispatch", "the publication is failed", .stableFact,
      "a failed publication stays failed until retired, which needs the slot released"⟩,
    ⟨"restoreDispatch", "the watermark is pending for it, with no write in transit",
      .compareAndSwap, "registry_placement_publication_watermarks.resource_version"⟩,
    ⟨"restoreFinish", "the watermark is pending, settled, and the pointers were read back",
      .compareAndSwap, "registry_placement_publication_watermarks.resource_version"⟩,
    ⟨"release", "the failed publication holds the slot", .compareAndSwap,
      "registry_publication_state.pointer_publication_id"⟩,
    ⟨"release", "no watermark is pending for it", .sharedGuardRow,
      "registry_publication_state: only the slot's holder sets a watermark pending"⟩,
    ⟨"retire", "the publication is failed and does not hold the slot", .compareAndSwap,
      "registry_publications.state"⟩ ]

/-- Every guard of every transaction is backed. -/
theorem guards_backed : allBacked guards = true := by decide

end Hub.Publish.Publication
