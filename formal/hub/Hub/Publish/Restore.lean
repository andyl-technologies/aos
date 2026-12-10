import Hub.Lifecycle.Restore
import Hub.Publish.Invariant

/-!
# Registry publication across a database restore

A backup captures the publication rows at one instant. The object stores are
not in it. After the capture the registry goes on publishing: the stores
receive the pointers of later heads, pointer writes are sent, publishers hold
tokens. Restoring the capture produces rows that are behind the stores, while
publishers, recovery jobs, and pointer writes from before the restore are
still on their way. This module specifies what the publication rows need so
that a restore is safe, as a layer over `Hub.Publish.Publication`, and uses
the deployment incarnation and the reconciling mode of
`Hub.Lifecycle.Restore` to do it.

## What is restored and what is not

* **Restored with the database:** every publication row, the registry's state
  row (head, slot, epoch), every watermark, the generation counter
  `next_generation` (`minted`), and each publication's
  `created_incarnation` (`born`).
* **Not restored:** the pointers physically in each placement's store, the
  pointer writes in transit and the incarnation that sent each, and the
  authority that records which deployment incarnation may write
  (`Hub.Lifecycle.Restore.Authority`).

## The rules

1. **A restore mints a new incarnation and enters reconciling mode**, exactly
   as `Hub.Lifecycle.Restore` does (`restore_fences_as_lifecycle`). In
   reconciling mode no publication step is accepted: nothing is created,
   declared, opened, advanced, committed, failed, or recovered, and a
   placement serves no mutable path, because the watermarks are from the
   capture and say nothing true about the stores.

2. **Every publication step names the caller's incarnation**, and commits
   only if it is the incarnation the authority admits, compared in the same
   transaction. A publisher or recovery job that started before the restore
   is refused from then on, whatever token it holds
   (`stale_incarnation_refused`). The slot's epoch alone cannot do this: the
   restored epoch is the captured one, so the registry will issue again the
   very numbers it issued between the capture and the restore.

3. **Every publication row records the incarnation it was created under**,
   and a publisher's step on it commits only if that is the current
   incarnation. Every row a restore brings back is therefore dead to its
   publisher: it cannot be declared into, opened, advanced, or committed
   (`restored_rows_are_stale`, `stale_lineage_refused`).

4. **A pointer write names the incarnation that sent it**, and the store
   compares it when the write arrives (the fence of
   `Hub.Lifecycle.Restore`). A write sent before the restore never lands
   after it (`stale_write_refused`, `no_landing_while_reconciling`), so the
   stores do not move while reconciliation reads them.

5. **Reconciliation is one inventory pass under the new incarnation.** It
   * fails every restored publication that is `preparing` or
     `writing_pointers` and frees the pointer slot;
   * reads each placement's pointers and sets its watermark to the truth: the
     restored head if the store holds exactly the restored head's pointers,
     nothing otherwise. A placement whose store holds a head published after
     the capture, or the pointers of a publication that never committed, is
     ahead of the database; it serves no mutable path until a new publication
     advances it. No pointer is rewritten;
   * discards the records of pointer writes in transit, all of which are
     fenced by rule 4;
   * raises the generation counter above every generation a store names, so
     that a generation whose pointers reached a store is never issued to a
     new publication (`create_never_reuses_stored_generation`). Without this
     a new publication could be given the number of a lost one, and reading
     back the lost one's pointers would pass for verifying its own
     (`unfloored_generation_verifies_old_pointers`);
   * returns the deployment to normal mode.

A restore deliberately moves the head back to the captured one. What the
rules guarantee is that nothing is served that the database cannot account
for: a placement serves the restored head only if it physically holds it, and
a placement holding anything else serves nothing mutable
(`reconciled_serves_held_head`). The head then moves again only by the commit
of a publication created after the restore (`head_moves_only_by_fenced_commit`).

## What backs each guard

`guards` lists them. The mode and the generation counter are columns of the
registry's state row, which every publication transaction updates or locks.
`created_incarnation` is a column of the publication row the transaction
compares and swaps. The incarnation comparison on a pointer write is the
store's conditional write. The inventory pass reads the stores while no write
can land, so what it reads is exact.

## What is assumed

* A store refuses a write that names an incarnation other than the one the
  authority admits. This is the assumption of `Hub.Lifecycle.Restore`.
* A capture is a consistent image of the publication rows: one transaction
  snapshot.

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard of every transaction is backed.

The invariant and the theorems named above are in
`Hub.Publish.RestoreInvariant`; the three weakened designs and their failures
are in `Hub.Publish.RestoreCounterexample`.
-/

namespace Hub.Publish.Restore

open Hub.Sql
open Hub.Publish.Publication (Timing Phase complete)

/-- The serving mode of a deployment, as `Hub.Lifecycle.Restore` defines it. -/
abbrev Mode := Hub.Lifecycle.Restore.Mode

/-- The authority outside the database, as `Hub.Lifecycle.Restore` defines
it. This module uses its admitted incarnation and its incarnation counter. -/
abbrev Authority := Hub.Lifecycle.Restore.Authority

/-! ## State -/

/-- What a backup holds of a registry's publication tables. -/
structure Capture where
  /-- The publication rows, the state row, and the watermarks. Its store
  fields are not part of a backup and are ignored. -/
  rows : Publication.State
  /-- `next_generation` at the capture. -/
  minted : Nat
  /-- `created_incarnation` of each publication at the capture. -/
  born : Nat → Nat

/-- One registry's publication tables, the stores, and the restore fence. -/
structure State where
  /-- The live rows together with the stores. The fields `pointer` and `op`
  are store state and are not restored. -/
  db : Publication.State
  /-- `next_generation`: a new publication takes a generation at or above
  it. Restored with the database, then raised by reconciliation. -/
  minted : Nat
  /-- `created_incarnation`, by publication. Restored with the database. -/
  born : Nat → Nat
  /-- Whether the deployment is serving or reconciling. -/
  mode : Mode
  /-- The authority outside the database. Never restored. -/
  authority : Authority
  /-- The incarnation that sent the pointer write in transit to each
  placement. Carried by the write itself. Never restored. -/
  opInc : Nat → Nat
  /-- The saved backup, if one was taken. -/
  capture : Option Capture

/-- One step of one actor. -/
inductive Event where
  /-- A step of the publication protocol, by a caller that names the
  incarnation it believes current. -/
  | pub (incarnation : Nat) (e : Publication.Event)
  /-- The operator takes a backup. -/
  | capture
  /-- The operator restores the backup. -/
  | restore
  /-- The restored deployment reconciles its rows with the stores. -/
  | reconcile
  deriving DecidableEq, Repr

/-- Whether a caller may write: the deployment is serving and the caller is
of the admitted incarnation. -/
def live (s : State) (incarnation : Nat) : Prop :=
  s.mode = .normal ∧ incarnation = s.authority.current

/-- Whether a caller may write is decided by evaluating it. -/
instance (s : State) (incarnation : Nat) : Decidable (live s incarnation) := by
  unfold live; infer_instance

/-- What the restore fence adds to the guard of each publication step.

* A pointer write lands only if the incarnation that sent it is the admitted
  one. Its loss is not gated: nothing decides it.
* `create` takes a generation at or above the counter.
* A publisher's step on a publication requires the publication to have been
  created under the current incarnation.
* Every other step requires only a live caller. -/
def gate (s : State) (incarnation : Nat) : Publication.Event → Prop
  | .land p => s.opInc p = s.authority.current
  | .lose _ => True
  | .create id _ _ _ => live s incarnation ∧ s.minted ≤ id
  | .declare id _ | .present id _ _ | .openPointers id _ | .renew id _ _ | .beginAdvance id _ _
  | .dispatch id _ _ | .finalize id _ _ | .commit id _ =>
    live s incarnation ∧ s.born id = s.authority.current
  | .settle _ | .abort _ _ | .expire _ _ | .restoreDispatch _ _ | .restoreFinish _ _
  | .release _ | .retire _ => live s incarnation

/-- The fence is decided by evaluating it. -/
instance (s : State) (incarnation : Nat) (e : Publication.Event) :
    Decidable (gate s incarnation e) := by
  cases e <;> unfold gate <;> infer_instance

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .pub incarnation e => gate s incarnation e ∧ Publication.Allowed s.db e
  | .capture => True
  | .restore => s.capture.isSome = true
  | .reconcile => s.mode = .reconciling

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- The generation counter after a publication step. -/
def mint (minted : Nat) : Publication.Event → Nat
  | .create id _ _ _ => id + 1
  | _ => minted

/-- The creation incarnations after a publication step. -/
def bear (s : State) : Publication.Event → Nat → Nat
  | .create id _ _ _ => fun j => if j = id then s.authority.current else s.born j
  | _ => s.born

/-- The incarnation of each write in transit after a publication step. -/
def stamp (s : State) : Publication.Event → Nat → Nat
  | .dispatch _ _ p | .restoreDispatch _ p =>
    fun q => if q = p then s.authority.current else s.opInc q
  | _ => s.opInc

/-- A restored `preparing` or `writing_pointers` publication is failed; every
other state is kept. -/
def failInflight : Option Phase → Option Phase
  | some .preparing => some .failed
  | some .writingPointers => some .failed
  | other => other

/-- A generation above every generation a placement's store names. -/
def storeBound (db : Publication.State) : Nat :=
  db.placements.foldr
    (fun p bound => max bound (match db.pointer p with | some id => id + 1 | none => 0)) 0

/-- The rows after the inventory pass: in-flight publications failed, the
slot free, each watermark set to the restored head exactly where the store
holds the head's pointers, and no record of a write in transit. -/
def reconciled (db : Publication.State) : Publication.State :=
  { db with
    phase := fun id => failInflight (db.phase id)
    slot := none
    wm := fun p =>
      if p ∈ db.placements ∧ db.head.isSome = true ∧ db.pointer p = db.head then
        ⟨db.head, none, none⟩
      else ⟨none, none, none⟩
    op := fun _ => none }

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .pub _ e =>
    { s with
      db := Publication.apply tm s.db e
      minted := mint s.minted e
      born := bear s e
      opInc := stamp s e }
  | .capture => { s with capture := some ⟨s.db, s.minted, s.born⟩ }
  | .restore =>
    match s.capture with
    | some c =>
      { s with
        db := { c.rows with pointer := s.db.pointer, op := s.db.op }
        minted := c.minted
        born := c.born
        mode := .reconciling
        authority :=
          { s.authority with
            current := s.authority.minted + 1, minted := s.authority.minted + 1 } }
    | none => s
  | .reconcile =>
    { s with
      db := reconciled s.db
      minted := max s.minted (storeBound s.db)
      mode := .normal }

/-- One step of the system. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply tm s e

/-- A new registry: no publication, incarnation zero, serving, no backup. -/
def State.initial (placements : List Nat) : State :=
  { db := Publication.State.initial placements, minted := 0, born := fun _ => 0, mode := .normal,
    authority := { current := 0, minted := 0, published := [], revocations := [], receipts := [] },
    opInc := fun _ => 0, capture := none }

/-- Whether a Hub reader may be served mutable paths from a placement: the
deployment is serving and the placement's watermark names the head. A
reconciling deployment serves no mutable path. -/
def servable (s : State) (p : Nat) : Prop :=
  s.mode = .normal ∧ Publication.servable s.db p

/-- Whether a placement is servable is decided by evaluating it. -/
instance (s : State) (p : Nat) : Decidable (servable s p) := by
  unfold servable; infer_instance

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The deployment is reconciling after a restore. -/
  | reconciling
  /-- The caller names an incarnation the authority no longer admits. -/
  | staleIncarnation
  /-- The publication was created under an earlier incarnation. -/
  | staleLineage
  /-- The generation is below the registry's generation counter. -/
  | generationUsed
  /-- The pointer write was sent under an earlier incarnation. -/
  | staleWrite
  /-- The deployment is not reconciling. -/
  | notReconciling
  /-- No backup was taken. -/
  | noCapture
  /-- The publication protocol refuses the step. -/
  | publication (why : Publication.Refusal)
  deriving DecidableEq, Repr

/-- Why the restore fence refuses a publication step. -/
def gateReason (s : State) (incarnation : Nat) : Publication.Event → Refusal
  | .land _ | .lose _ => .staleWrite
  | e =>
    if s.mode ≠ .normal then .reconciling
    else if incarnation ≠ s.authority.current then .staleIncarnation
    else
      match e with
      | .create _ _ _ _ => .generationUsed
      | _ => .staleLineage

/-- The reason a refused step is refused: the fence first, then the
publication protocol. -/
def reason (s : State) : Event → Refusal
  | .pub incarnation e =>
    if gate s incarnation e then .publication (Publication.reason s.db e)
    else gateReason s incarnation e
  | .capture => .noCapture
  | .restore => .noCapture
  | .reconcile => .notReconciling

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

/-- Every guard this layer adds to a transaction. -/
def guards : List GuardDecl :=
  [ ⟨"publication step", "the deployment is serving", .lockedRow,
      "registry_publication_state.mode"⟩,
    ⟨"publication step", "the caller's incarnation is the admitted one", .lockedRow,
      "registry_publication_state.incarnation, written by restore"⟩,
    ⟨"publisher step", "the publication was created under the current incarnation",
      .compareAndSwap, "registry_publications.created_incarnation"⟩,
    ⟨"create", "the generation is at or above the counter", .compareAndSwap,
      "registry_publication_state.next_generation"⟩,
    ⟨"land", "the write names the admitted incarnation", .compareAndSwap,
      "the store's conditional write on the placement's incarnation marker"⟩,
    ⟨"restore", "the incarnation counter is the one read", .compareAndSwap,
      "the authority's incarnation counter"⟩,
    ⟨"reconcile", "the deployment is reconciling", .compareAndSwap,
      "registry_publication_state.mode"⟩,
    ⟨"reconcile", "the stores are as read", .stableFact,
      "no write of an earlier incarnation lands, and a reconciling deployment sends none"⟩ ]

/-- Every guard of every transaction is backed. -/
theorem guards_backed : allBacked guards = true := by decide

end Hub.Publish.Restore
