import Hub.Lifecycle.Restore
import Hub.Publish.Restore
import Hub.Publish.Registry
import Hub.Publish.Mirror

/-!
# A registry across a database restore

`Hub.Publish.Restore` specifies what the publication rows need so that a
database restore is safe. A registry has more rows than those: the write
authority row, the manifest sessions, the index row, the channel row, the
release chain, the staged release, and the mirror import row. This module
specifies the restore of all of them together, as a layer over the registry
of `Hub.Publish.Registry` and the import row of `Hub.Publish.Mirror`, with the
incarnation and the reconciling mode of `Hub.Lifecycle.Restore`.

## What is restored and what is not

* **Restored with the database:** every row of the registry and the import
  row, the publication generation counter (`minted`), and the two offsets
  that turn a ledger row's and a timestamp row's position into its stored
  number (`ledgerSkip`, `tsSkip`).
* **Not restored, because it is in a store:** the pointers on each placement
  and the pointer writes in transit; each store's write floor; every write
  that was sent to a store or landed at one; the stage object and the final
  object of a mirror import; and the health and write spec of a placement,
  which the environment owns.
* **Not restored, because it is what was shown to the world** (`Seen`): the
  writer last confirmed and its generation, the newest index generation, the
  channel floor, the newest ledger generation, and the newest timestamp
  version. Each is recorded durably outside the database in the transaction
  that changes the row: the confirmation receipt of the writer, the published
  index object, the signed channel file, the ledger and timestamp objects.
  This is the assumption the layer adds; see below.

## The rules

1. **A restore mints a new incarnation and enters reconciling mode.** While
   reconciling, no transaction of the registry or of the import commits, and
   no backup is taken (`no_step_while_reconciling`).

2. **Every transaction names the caller's incarnation** and commits only if
   it is the admitted one. A publisher, an index builder, a release
   controller, a stage editor, a scheduler, or an operator that started
   before the restore is refused from then on, on every row
   (`stale_incarnation_refused`). What a store or the environment does (a
   write landing, a placement degrading, a reply lost) names no incarnation.

3. **Reconciliation is one pass under the new incarnation.** Row by row:

   * *Publications.* Every publication that is `preparing`, writing pointers,
     or `failed` is retired, the slot is freed, and each watermark is set to
     the restored head exactly where the store holds the head's pointers, to
     nothing elsewhere. Records of pointer writes in transit are discarded;
     the stores refuse them (`Hub.Publish.Restore.stale_write_refused`). The
     generation counter is raised above every generation a store names.
     `Hub.Publish.Restore` fails these publications and lets recovery retire
     them; here the pass retires them, because their tickets are counted on
     an authority row the pass is about to replace.
   * *Manifest sessions.* The session of every publication the pass retires
     is dropped.
   * *Write authority.* The restored row may be older than the stores: a
     writer confirmed after the backup has landed writes under a generation
     the restored row has not reached. The pass takes the observed writer and
     its generation from the confirmation receipt, clears the ticket count
     (every ticket belonged to a caller of an earlier incarnation), and asks
     for the same writer again under a generation above every store floor and
     above the restored desired generation. The registry has no effective
     writer until the ordinary fence and confirm steps finish, so no write is
     admitted under a generation any store has already seen.
   * *Index.* The busy flag is cleared with the slot. The generation is raised
     to the newest generation published; an index that was busy, or whose
     generation had to be raised, is `stale` and is rebuilt. An index that
     stays `fresh` was installed from the restored head with the slot free.
   * *Channel.* The floor is raised to the published floor. If it had to be
     raised, the channel is unlisted until a release at or above the floor is
     attested and advanced: the restored frontier is older than a release
     consumers were already given. The floor does not go back
     (`floor_restored_backward_offers_older_release` shows what happens if it
     does).
   * *Release chain.* The chain's verdict on every retired publication
     becomes `failed`. The two offsets are raised so that the next ledger
     generation and timestamp version are above every one published.
   * *Staged release.* The record of a bound publication that the pass
     retired becomes `failed`. If the stage was frozen, it is a draft again:
     its publication is gone and can never be committed, and a frozen stage
     has no other exit. A new revision starts a new publication.
   * *Mirror import.* The row is rebuilt from the store. A catalogued object
     keeps its row, and a leftover stage object gives it a committed row so
     that retiring it removes the object. An uncatalogued object at the final
     key is a published row, to be catalogued or aborted. A stage object
     alone is an aborting row. No outcome is unknown after the pass: it read
     the store. The scheduler's epoch is the restored one; schedulers from
     before the restore are fenced by rule 2.

4. **A publication takes a generation at or above the counter**, and
   **a controller raises the floor only of a placement of the surface**.

## What backs each guard

`guards` lists them. The mode and the incarnation are columns of a registry
guard row every transaction locks. The receipts outside the database are
written by conditional store writes; see the assumption.

## What is assumed

* A store refuses a write that names an incarnation other than the admitted
  one (`Hub.Lifecycle.Restore`).
* A backup is one consistent snapshot of all the rows, and the pass is one
  atomic read of the stores. Both are sound because nothing moves while the
  deployment reconciles.
* The receipts of `Seen` are exact: a confirmed writer, an installed index
  generation, an advanced channel floor, a ledger row, and a timestamp row
  each reach durable storage outside the database no later than the row
  that records them. An implementation writes the receipt first, with a
  conditional store write, and commits the row second; a receipt without a
  row is adopted by the next attempt. The model takes the two as one step.

## Theorems

* `check_iff`: the executable decision accepts exactly the allowed steps.
* `guards_backed`: every guard of every transaction is backed.

The invariant and the theorems named above are in
`Hub.Publish.RegistryRestoreInvariant`; the weakened designs and their
failures are in `Hub.Publish.RegistryRestoreCounterexample`.
-/

namespace Hub.Publish.RegistryRestore

open Hub.Sql
open Hub.Publish.Publication (Phase)

/-- The serving mode of a deployment, as `Hub.Lifecycle.Restore` defines it. -/
abbrev Mode := Hub.Lifecycle.Restore.Mode

/-- The time constants of the registry and the import. -/
structure Timing where
  /-- The registry's constants. -/
  registry : Registry.Timing
  /-- The scheduler lease. -/
  mirror : Mirror.Timing
  deriving DecidableEq, Repr

/-- The Hub's constants. -/
def Timing.standard : Timing := ⟨.standard, .standard⟩

/-! ## State -/

/-- What the registry has shown to the world, recorded outside the
database. -/
structure Seen where
  /-- The writer last confirmed. -/
  observed : Option Authority.Writer
  /-- The generation it was confirmed at. -/
  observedGen : Nat
  /-- The newest index generation published. -/
  indexGen : Nat
  /-- The channel floor published. -/
  floor : Nat
  /-- The newest ledger generation published. -/
  ledgerGen : Nat
  /-- The newest timestamp version published. -/
  tsVersion : Nat
  deriving DecidableEq, Repr

/-- What a backup holds. -/
structure Capture where
  /-- The registry's rows. Its store fields are not part of a backup and are
  ignored. -/
  reg : Registry.State
  /-- The import row. Its store fields are ignored. -/
  mirror : Mirror.State
  /-- `next_generation` at the capture. -/
  minted : Nat
  /-- The ledger offset at the capture. -/
  ledgerSkip : Nat
  /-- The timestamp offset at the capture. -/
  tsSkip : Nat

/-- One registry, its import, the stores, and the restore fence. -/
structure State where
  /-- The registry's rows together with the stores. -/
  reg : Registry.State
  /-- The import row together with the store. -/
  mirror : Mirror.State
  /-- `next_generation`: a new publication takes a generation at or above
  it. -/
  minted : Nat
  /-- A ledger row's stored generation is its position plus this. -/
  ledgerSkip : Nat
  /-- A timestamp row's stored version is its position plus this. -/
  tsSkip : Nat
  /-- Whether the deployment is serving or reconciling. -/
  mode : Mode
  /-- The authority outside the database. Never restored. -/
  authority : Hub.Lifecycle.Restore.Authority
  /-- The receipts outside the database. Never restored. -/
  seen : Seen
  /-- The saved backup, if one was taken. -/
  capture : Option Capture

/-- One step of one actor. -/
inductive Event where
  /-- A transaction against the registry, by a caller that names the
  incarnation it believes current. -/
  | reg (incarnation : Nat) (e : Registry.Event)
  /-- A step of the mirror import, by a caller that names its incarnation. -/
  | mirror (incarnation : Nat) (e : Mirror.Event)
  /-- The operator takes a backup. -/
  | capture
  /-- The operator restores the backup. -/
  | restore
  /-- The restored deployment reconciles its rows with the stores. -/
  | reconcile
  deriving DecidableEq, Repr

/-! ## The fence -/

/-- Whether a registry event is something a store or the environment does,
which no caller decides and which names no incarnation. -/
def environmental : Registry.Event → Bool
  | .authority (.land _ _) | .authority (.degrade _) | .authority (.repair _)
  | .authority (.respec _) => true
  | .publication (.land _) | .publication (.lose _) => true
  | _ => false

/-- Whether an import event is something the store or the environment
does. -/
def mirrorEnvironmental : Mirror.Event → Bool
  | .lose _ | .bumpAuthority => true
  | _ => false

/-- The publication a transaction creates, if it creates one. -/
def created : Registry.Event → Option Nat
  | .publication (.create id _ _ _) => some id
  | .stageEdit id _ _ => some id
  | _ => none

/-- A controller raises the floor only of a placement of the surface. -/
def fencePlaced (s : State) : Registry.Event → Prop
  | .authority (.fence p _) => p ∈ s.reg.auth.placements
  | _ => True

/-- The condition is decided by evaluating it. -/
instance (s : State) (e : Registry.Event) : Decidable (fencePlaced s e) := by
  unfold fencePlaced; split <;> infer_instance

/-- A new publication takes a generation at or above the counter. -/
def generationFree (s : State) (e : Registry.Event) : Prop :=
  match created e with
  | some id => s.minted ≤ id
  | none => True

/-- The condition is decided by evaluating it. -/
instance (s : State) (e : Registry.Event) : Decidable (generationFree s e) := by
  unfold generationFree; split <;> infer_instance

/-- What the restore fence adds to the guard of a registry transaction: the
deployment is serving, the caller is of the admitted incarnation unless the
event is a store's or the environment's, a new publication takes an unused
generation, and a fence names a placement of the surface. -/
def gate (s : State) (incarnation : Nat) (e : Registry.Event) : Prop :=
  s.mode = .normal ∧ (environmental e = true ∨ incarnation = s.authority.current) ∧
    generationFree s e ∧ fencePlaced s e

/-- The fence is decided by evaluating it. -/
instance (s : State) (incarnation : Nat) (e : Registry.Event) :
    Decidable (gate s incarnation e) := by
  unfold gate; infer_instance

/-- When a step may happen. -/
def Allowed (tm : Timing) (s : State) : Event → Prop
  | .reg incarnation e => gate s incarnation e ∧ Registry.Allowed tm.registry s.reg e
  | .mirror incarnation e =>
    s.mode = .normal ∧ (mirrorEnvironmental e = true ∨ incarnation = s.authority.current) ∧
      Mirror.Allowed s.mirror e
  | .capture => s.mode = .normal
  | .restore => s.capture.isSome = true
  | .reconcile => s.mode = .reconciling

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (Allowed tm s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-! ## Restoring -/

/-- The registry after a restore: the captured rows, with everything that is
in a store or belongs to the environment as it is now. -/
def restoreReg (c live : Registry.State) : Registry.State :=
  { c with
    pub := { c.pub with pointer := live.pub.pointer, op := live.pub.op }
    auth :=
      { c.auth with
        healthy := live.auth.healthy, spec := live.auth.spec, floor := live.auth.floor,
        dispatched := live.auth.dispatched, landed := live.auth.landed } }

/-- The import after a restore: the captured row, with the store as it is
now. -/
def restoreMirror (c live : Mirror.State) : Mirror.State :=
  { c with staged := live.staged, final := live.final }

/-! ## Reconciling -/

/-- A publication that is not over is retired; every other state is kept. -/
def finish : Option Phase → Option Phase
  | some .preparing => some .retired
  | some .writingPointers => some .retired
  | some .failed => some .retired
  | other => other

/-- Whether the pass retires a publication in this state. -/
def over : Option Phase → Bool
  | some .preparing => true
  | some .writingPointers => true
  | some .failed => true
  | _ => false

/-- The publication rows after the pass. -/
def reconcilePub (db : Publication.State) : Publication.State :=
  { db with
    phase := fun id => finish (db.phase id)
    slot := none
    wm := fun p =>
      if p ∈ db.placements ∧ db.head.isSome = true ∧ db.pointer p = db.head then
        ⟨db.head, none, none⟩
      else ⟨none, none, none⟩
    op := fun _ => none }

/-- The highest write floor of any placement of the surface. -/
def floorTop (a : Authority.State) : Nat :=
  a.placements.foldr (fun p top => max top (a.floor p)) 0

/-- The generation the pass asks for: above the restored desired generation,
the confirmed generation, and every floor. -/
def nextGeneration (seen : Seen) (a : Authority.State) : Nat :=
  max (max a.desiredGen seen.observedGen) (floorTop a) + 1

/-- The authority row after the pass. -/
def reconcileAuth (seen : Seen) (a : Authority.State) : Authority.State :=
  { a with
    observed := seen.observed
    observedGen := seen.observedGen
    desired := seen.observed.getD a.desired
    desiredGen := nextGeneration seen a
    recon := .pending
    inflight := 0 }

/-- The index row after the pass. -/
def reconcileIndex (seen : Seen) (x : Index.State) : Index.State :=
  { x with
    busy := false
    generation := max x.generation seen.indexGen
    status := if x.busy = true ∨ x.generation < seen.indexGen then .stale else x.status }

/-- The channel row after the pass. -/
def reconcileChannel (seen : Seen) (c : Channel.State) : Channel.State :=
  if c.floor < seen.floor then
    { c with floor := seen.floor, frontier := none, version := c.version + 1 }
  else c

/-- The release chain after the pass. -/
def reconcileRelease (r : Registry.State) : Release.State :=
  { r.release with
    publication := fun id =>
      if r.pub.phase id = some .preparing ∨ r.pub.phase id = some .writingPointers then .failed
      else r.release.publication id }

/-- The stage row after the pass. -/
def reconcileStage (r : Registry.State) : Staged.State :=
  if r.stagePub.isSome = true ∧
      (r.stage.publication = .preparing ∨ r.stage.publication = .writingPointers) then
    { r.stage with
      publication := .failed
      phase := if r.stage.phase = some .releasing then some .draft else r.stage.phase }
  else r.stage

/-- The registry after the pass. -/
def reconcileReg (seen : Seen) (r : Registry.State) : Registry.State :=
  { pub := reconcilePub r.pub
    auth := reconcileAuth seen r.auth
    manifest := fun id =>
      if over (r.pub.phase id) = true then { r.manifest id with session := none }
      else r.manifest id
    index := reconcileIndex seen r.index
    channel := reconcileChannel seen r.channel
    release := reconcileRelease r
    stage := reconcileStage r
    stagePub := r.stagePub
    live := [] }

/-- The import row after the pass, rebuilt from the store. -/
def reconcileMirror (m : Mirror.State) : Mirror.State :=
  { m with
    unknown := false
    row :=
      if m.catalogued = true then (if m.staged = true then some .committed else m.row)
      else if m.final = true then some .published
      else if m.staged = true then some .aborting
      else none }

/-- The offset that makes a counter of `length` rows read at least `seen`. -/
def skipFor (skip length seen : Nat) : Nat :=
  max (skip + length) seen - length

/-! ## Effects -/

/-- What the registry has shown to the world, read off its rows. -/
def witness (reg : Registry.State) (ledgerSkip tsSkip : Nat) : Seen :=
  { observed := reg.auth.observed, observedGen := reg.auth.observedGen,
    indexGen := reg.index.generation, floor := reg.channel.floor,
    ledgerGen := ledgerSkip + reg.release.ledger.length,
    tsVersion := tsSkip + reg.release.timestamps.length }

/-- The generation counter after a transaction. -/
def mint (minted : Nat) (e : Registry.Event) : Nat :=
  match created e with
  | some id => id + 1
  | none => minted

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .reg _ e =>
    { s with
      reg := Registry.apply tm.registry s.reg e
      minted := mint s.minted e
      seen := witness (Registry.apply tm.registry s.reg e) s.ledgerSkip s.tsSkip }
  | .mirror _ e => { s with mirror := Mirror.apply tm.mirror s.mirror e }
  | .capture =>
    { s with capture := some ⟨s.reg, s.mirror, s.minted, s.ledgerSkip, s.tsSkip⟩ }
  | .restore =>
    match s.capture with
    | some c =>
      { s with
        reg := restoreReg c.reg s.reg
        mirror := restoreMirror c.mirror s.mirror
        minted := c.minted
        ledgerSkip := c.ledgerSkip
        tsSkip := c.tsSkip
        mode := .reconciling
        authority :=
          { s.authority with
            current := s.authority.minted + 1, minted := s.authority.minted + 1 } }
    | none => s
  | .reconcile =>
    { s with
      reg := reconcileReg s.seen s.reg
      mirror := reconcileMirror s.mirror
      minted := max s.minted (Restore.storeBound s.reg.pub)
      ledgerSkip := skipFor s.ledgerSkip s.reg.release.ledger.length s.seen.ledgerGen
      tsSkip := skipFor s.tsSkip s.reg.release.timestamps.length s.seen.tsVersion
      mode := .normal
      seen :=
        witness (reconcileReg s.seen s.reg)
          (skipFor s.ledgerSkip s.reg.release.ledger.length s.seen.ledgerGen)
          (skipFor s.tsSkip s.reg.release.timestamps.length s.seen.tsVersion) }

/-- One step of the system. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-- A new registry: incarnation zero, serving, no backup, nothing shown. -/
def State.initial (placements : List Nat) (writer : Authority.Writer) : State :=
  { reg := Registry.State.initial placements writer, mirror := Mirror.State.initial,
    minted := 0, ledgerSkip := 0, tsSkip := 0, mode := .normal,
    authority := { current := 0, minted := 0, published := [], revocations := [], receipts := [] },
    seen := witness (Registry.State.initial placements writer) 0 0, capture := none }

/-- Whether a Hub reader may be served mutable paths from a placement: the
deployment is serving and the placement's watermark names the head. -/
def servable (s : State) (p : Nat) : Prop :=
  s.mode = .normal ∧ Publication.servable s.reg.pub p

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
  /-- The generation is below the registry's generation counter. -/
  | generationUsed
  /-- The fence names a placement that is not of the surface. -/
  | notAPlacement
  /-- The deployment is not reconciling. -/
  | notReconciling
  /-- No backup was taken. -/
  | noCapture
  /-- The registry refuses the transaction. -/
  | registry (why : Registry.Refusal)
  /-- The import row refuses the step. -/
  | mirror (why : Mirror.Refusal)
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the fence first, then the row. -/
def reason (tm : Timing) (s : State) : Event → Refusal
  | .reg incarnation e =>
    if s.mode ≠ .normal then .reconciling
    else if ¬ (environmental e = true ∨ incarnation = s.authority.current) then .staleIncarnation
    else if ¬ generationFree s e then .generationUsed
    else if ¬ fencePlaced s e then .notAPlacement
    else .registry (Registry.reason tm.registry s.reg e)
  | .mirror incarnation e =>
    if s.mode ≠ .normal then .reconciling
    else if ¬ (mirrorEnvironmental e = true ∨ incarnation = s.authority.current) then
      .staleIncarnation
    else .mirror (Mirror.reason s.mirror e)
  | .capture => .reconciling
  | .restore => .noCapture
  | .reconcile => .notReconciling

/-- Decides whether a step is allowed, and says why not. -/
def check (tm : Timing) : State → Event → Except Refusal Unit :=
  checkWith (Allowed tm) (reason tm)

/-- The executable decision accepts exactly the allowed steps. -/
theorem check_iff {tm : Timing} {s : State} {e : Event} :
    check tm s e = .ok () ↔ Allowed tm s e :=
  checkWith_iff

/-- Replays steps, recording a verdict for each. A refused step changes
nothing. -/
def trace (tm : Timing) : State → List Event → List (Except Refusal Unit) × State :=
  traceWith (check tm) (apply tm)

/-! ## What backs each guard -/

/-- Every guard this layer adds to a transaction. -/
def guards : List GuardDecl :=
  [ ⟨"registry or import transaction", "the deployment is serving", .lockedRow,
      "registry_publication_state.mode"⟩,
    ⟨"registry or import transaction", "the caller's incarnation is the admitted one",
      .lockedRow, "registry_publication_state.incarnation, written by restore"⟩,
    ⟨"create, stageEdit", "the generation is at or above the counter", .compareAndSwap,
      "registry_publication_state.next_generation"⟩,
    ⟨"fence", "the placement is of the surface", .lockedRow,
      "surface_placements, fixed for the surface"⟩,
    ⟨"confirm", "the confirmation receipt names this writer and generation", .compareAndSwap,
      "the conditional store write of the writer receipt, before the row"⟩,
    ⟨"install", "the index object of the new generation is published", .compareAndSwap,
      "the conditional store write of the index object, before the row"⟩,
    ⟨"advance, ledgerAdvance, timestamp", "the signed object of the new number is published",
      .compareAndSwap, "the conditional store write of the signed object, before the row"⟩,
    ⟨"capture", "the deployment is serving", .lockedRow, "registry_publication_state.mode"⟩,
    ⟨"restore", "the incarnation counter is the one read", .compareAndSwap,
      "the authority's incarnation counter"⟩,
    ⟨"reconcile", "the deployment is reconciling", .compareAndSwap,
      "registry_publication_state.mode"⟩,
    ⟨"reconcile", "the stores and the receipts are as read", .stableFact,
      "no transaction commits and no write of an earlier incarnation lands while reconciling"⟩ ]

/-- Every guard of every transaction is backed. -/
theorem guards_backed : allBacked guards = true := by decide

end Hub.Publish.RegistryRestore
