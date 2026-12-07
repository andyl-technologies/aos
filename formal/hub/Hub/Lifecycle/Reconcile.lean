import Hub.Lifecycle.Trace

/-!
# Restore reconciliation over every class of durable reference

`Hub.Lifecycle.Restore` specifies the incarnation fence and reconciles
objects and credentials. A Hub database refers to more than objects. This
module extends the restored deployment's reconciling mode to every class of
reference a database holds to something outside it, and
`Hub.Lifecycle.ReconcileInvariant` proves the restore theorems over the whole
state. Credentials and the revocation log are independent of everything here
and stay in `Hub.Lifecycle.Restore`; pruning that log is in
`Hub.Lifecycle.Prune`; lease, job, and epoch rows are in
`Hub.Lifecycle.RestoreLease`, `RestoreJob`, and `RestoreEpoch`.

## What is outside the database

* the **object store**: the keys that exist;
* the **publication guards**: for each key, whether a publication is recorded
  on it;
* the **pointer**: the one mutable name clients resolve first, naming the
  current publication;
* the **upload guards**: one per open upload session, holding its parts;
* the **deletion receipts**: one per deletion job whose effect was performed;
* the **deployment authority**: which incarnation may write.

None of these is in a backup and none moves back on a restore. The database
holds its own view of each: published records, garbage rows, its copy of the
pointer, upload session rows, deletion job rows, quota charges, and its
schema generation.

## What reconciling mode does, class by class

A restored deployment is installed under a new incarnation in reconciling
mode. It admits no upload, publication, pointer move, or deletion. It leaves
the mode by these steps, in order.

0. **Schema generation.** A backup newer than the binary's newest generation,
   or older than the oldest generation the binary can migrate from, is refused
   before anything is installed. An older backup within range is migrated
   forward, one generation at a time (`migrate`), and `reconcile` is refused
   until the image is at the binary's generation. A restored deployment never
   serves a schema its binary does not expect.
1. **Publications.** The guards are the record of what is published, so the
   published records after reconciliation are exactly the keys whose guard
   records a publication. A publication made after the backup is served
   again. A publication withdrawn after the backup stays withdrawn: the
   restored database does not get back the authority to publish it.
2. **Pointer.** The database's copy becomes the pointer's current value.
3. **Garbage.** A row the image holds as garbage, or as published but since
   withdrawn, is garbage if its object exists and its guard records no
   publication. Nothing else is.
4. **Untracked objects.** Every stored key that is then neither published nor
   garbage is recorded as untracked. It is neither deleted nor adopted
   without an operator.
5. **Upload sessions.** A session row survives only if its guard is still
   open; a session completed or aborted after the backup cannot be completed
   again. A guard whose session the image does not know is aborted, which
   releases its parts: no surviving database could ever complete it.
6. **Deletion jobs.** A job row survives only if it has no receipt and its
   object is still garbage. A deletion performed after the backup is not
   performed again, and a job whose object was published since is dropped.
7. **Quota.** The charges are recomputed as the inventory: one per stored
   key. A charge for an object deleted after the backup is released, and an
   object uploaded after it is charged.

All of this is one step under the new incarnation, while nothing else can
write the store or the guards, so the inventory it reads is exact.

## Ordinary serving

Objects enter through an upload session (`openUpload`, `promote`). A promoted
object is garbage until published. Deletion is a job: `plan` writes the row,
`execute` deletes the object and records the receipt in one conditional write
outside the database, and `settle` removes the row and releases the charge. A
crash between `execute` and `settle` leaves a job with a receipt; `settle` is
its retry and performs no second deletion.

## What backs each guard

Every write to the store, a guard, the pointer, or a receipt names its
incarnation, and the authority compares it in the same conditional write
(`s.authority.current = d`). `promote` consumes the upload guard in the write
that creates the object. `publish`, `unpublish`, and `adopt` write the key's
publication guard. `execute` is conditional on the receipt being absent.
Conditions on the database's own rows are comparisons on rows the transaction
writes: the session row, the key's row (charge, garbage, or published), the
job row. "No deletion job names this key" is a unique key on the job table's
object column.

## Theorems

* `State.setDb_same`, `State.setDb_other`, `mem_pin`: lookups after a write.
* `reconciled_serves_guards`: after reconciliation the published records are
  exactly the guards' publications.
* `reconciled_withdrawn_not_served`: a publication withdrawn after the backup
  is not served again.
* `reconciled_garbage_unpublished`: a garbage row that survives exists and
  has no publication on its guard.
* `reconciled_accounts_for_store`: every stored object is published, garbage,
  or untracked afterwards.
* `reconciled_sessions_guarded`: a surviving upload session has an open
  guard.
* `reconciled_jobs_unfinished`: a surviving deletion job has no receipt and
  names a garbage row.
* `reconciled_charges_inventory`: the charges afterwards are the inventory.
* `check_sound`, `check_complete`: `check` accepts exactly the allowed steps.
-/

namespace Hub.Lifecycle.Reconcile

/-! ## State -/

/-- The schema generations the binary performing a restore supports. -/
structure Release where
  /-- The oldest generation the binary can migrate from. -/
  oldest : Nat
  /-- The generation the binary serves. -/
  newest : Nat
  deriving DecidableEq, Repr

/-- Whether a deployment admits writes. -/
inductive Mode where
  /-- Ordinary serving. -/
  | normal
  /-- Just restored: reads only, until every class is reconciled. -/
  | reconciling
  deriving DecidableEq, Repr

/-- One SQL image. -/
structure Db where
  /-- Whether the deployment admits writes. -/
  mode : Mode
  /-- The schema generation of the image. -/
  generation : Nat
  /-- The objects SQL holds as published and serves. -/
  live : List Nat
  /-- The objects SQL holds as unreferenced. -/
  garbage : List Nat
  /-- Stored objects the last reconciliation found that SQL did not know. -/
  untracked : List Nat
  /-- SQL's copy of the pointer. -/
  head : Option Nat
  /-- The open upload sessions. -/
  uploads : List Nat
  /-- The deletion jobs: job identity and object. -/
  jobs : List (Nat × Nat)
  /-- The keys quota is charged for. -/
  charges : List Nat
  deriving DecidableEq, Repr

/-- The durable state outside SQL. A backup does not contain it and a restore
does not move it back. -/
structure Authority where
  /-- The one deployment incarnation whose writes are admitted. -/
  current : Nat
  /-- The highest incarnation ever minted. -/
  minted : Nat
  /-- The keys whose guard records a publication. -/
  published : List Nat
  /-- The pointer: the current publication, if one was ever named. -/
  head : Option Nat
  /-- The open upload guards. -/
  uploads : List Nat
  /-- The deletion jobs whose effect was performed. -/
  receipts : List (Nat × Nat)
  deriving DecidableEq, Repr

/-- Every deployment of one lineage, the store, and the authorities. -/
structure State where
  /-- The SQL image of each incarnation that exists. -/
  dbs : Nat → Option Db
  /-- The keys present in the object store. -/
  store : List Nat
  /-- The state outside SQL. -/
  authority : Authority
  /-- The backups taken, in capture order. -/
  snapshots : List Db
  /-- The incarnation of every admitted write outside SQL, newest first. Kept
  to state the fencing theorem. -/
  writes : List Nat
  /-- Every deletion performed, newest first. Kept to state that none
  happens twice. -/
  executions : List (Nat × Nat)

/-- An empty SQL image in ordinary serving at the binary's generation. -/
def Db.empty (rel : Release) : Db :=
  { mode := .normal, generation := rel.newest, live := [], garbage := [], untracked := [],
    head := none, uploads := [], jobs := [], charges := [] }

/-- A new deployment: incarnation zero, an empty database, an empty store. -/
def State.initial (rel : Release) : State :=
  { dbs := fun d => if d = 0 then some (.empty rel) else none, store := [],
    authority :=
      { current := 0, minted := 0, published := [], head := none, uploads := [], receipts := [] },
    snapshots := [], writes := [], executions := [] }

/-- The state with the SQL image of incarnation `d` replaced. -/
def State.setDb (s : State) (d : Nat) (db : Db) : State :=
  { s with dbs := fun j => if j = d then some db else s.dbs j }

/-- The image just written is the one read back. -/
@[simp] theorem State.setDb_same (s : State) (d : Nat) (db : Db) :
    (s.setDb d db).dbs d = some db := by
  simp [State.setDb]

/-- Writing one image leaves the others alone. -/
@[simp] theorem State.setDb_other (s : State) {j d : Nat} (db : Db) (h : j ≠ d) :
    (s.setDb d db).dbs j = s.dbs j := by
  simp [State.setDb, h]

/-- Adds a key to a set kept as a list, without repeating it. -/
def pin (o : Nat) (keys : List Nat) : List Nat :=
  if o ∈ keys then keys else o :: keys

/-- A key is in the set after `pin` exactly when it was added or was there. -/
theorem mem_pin {x o : Nat} {keys : List Nat} : x ∈ pin o keys ↔ x = o ∨ x ∈ keys := by
  unfold pin
  split
  · rename_i h
    constructor
    · exact .inr
    · rintro (rfl | h')
      · exact h
      · exact h'
  · exact List.mem_cons

/-! ## Reconciliation -/

/-- The garbage rows after reconciliation: what the image held as garbage or
as published, whose object exists and whose guard records no publication. -/
def keptGarbage (store published : List Nat) (db : Db) : List Nat :=
  (db.garbage ++ db.live).filter fun o => decide (o ∈ store ∧ o ∉ published)

/-- The image after reconciling every class against a complete inventory of
the store and the state outside SQL. -/
def reconciled (store : List Nat) (authority : Authority) (db : Db) : Db :=
  { mode := .normal
    generation := db.generation
    live := authority.published
    garbage := keptGarbage store authority.published db
    untracked := store.filter fun o =>
      decide (o ∉ authority.published ∧ o ∉ keptGarbage store authority.published db)
    head := authority.head
    uploads := db.uploads.filter (· ∈ authority.uploads)
    jobs := db.jobs.filter fun p =>
      decide (p ∉ authority.receipts ∧ p.2 ∈ keptGarbage store authority.published db)
    charges := store }

/-- After reconciliation the published records are exactly the keys whose
guard records a publication: a publication made after the backup is served,
and nothing else is. -/
theorem reconciled_serves_guards (store : List Nat) (authority : Authority) (db : Db) :
    (reconciled store authority db).live = authority.published :=
  rfl

/-- A publication withdrawn after the backup is not served again, although
the image still holds it as published. -/
theorem reconciled_withdrawn_not_served {store : List Nat} {authority : Authority} {db : Db}
    {o : Nat} (withdrawn : o ∉ authority.published) : o ∉ (reconciled store authority db).live :=
  withdrawn

/-- A garbage row that survives reconciliation has its object and has no
publication recorded on its guard. -/
theorem reconciled_garbage_unpublished {store : List Nat} {authority : Authority} {db : Db}
    {o : Nat} (row : o ∈ (reconciled store authority db).garbage) :
    o ∈ store ∧ o ∉ authority.published :=
  of_decide_eq_true (List.mem_filter.mp row).2

/-- After reconciliation every stored object is accounted for: it is
published, it is garbage, or it is recorded as untracked. -/
theorem reconciled_accounts_for_store {store : List Nat} {authority : Authority} {db : Db}
    {o : Nat} (stored : o ∈ store) :
    o ∈ (reconciled store authority db).live ∨ o ∈ (reconciled store authority db).garbage ∨
      o ∈ (reconciled store authority db).untracked := by
  by_cases h1 : o ∈ authority.published
  · exact .inl h1
  · by_cases h2 : o ∈ keptGarbage store authority.published db
    · exact .inr (.inl h2)
    · exact .inr (.inr (List.mem_filter.mpr ⟨stored, decide_eq_true ⟨h1, h2⟩⟩))

/-- An upload session that survives reconciliation was open in the image and
still has its guard. A session completed or aborted after the backup does
not survive. -/
theorem reconciled_sessions_guarded {store : List Nat} {authority : Authority} {db : Db}
    {u : Nat} (row : u ∈ (reconciled store authority db).uploads) :
    u ∈ db.uploads ∧ u ∈ authority.uploads :=
  ⟨(List.mem_filter.mp row).1, of_decide_eq_true (List.mem_filter.mp row).2⟩

/-- A deletion job that survives reconciliation has no receipt and names a
row that is garbage afterwards. A deletion performed after the backup is not
kept to be performed again. -/
theorem reconciled_jobs_unfinished {store : List Nat} {authority : Authority} {db : Db}
    {p : Nat × Nat} (row : p ∈ (reconciled store authority db).jobs) :
    p ∉ authority.receipts ∧ p.2 ∈ (reconciled store authority db).garbage :=
  of_decide_eq_true (List.mem_filter.mp row).2

/-- After reconciliation quota is charged for exactly the inventory. -/
theorem reconciled_charges_inventory (store : List Nat) (authority : Authority) (db : Db) :
    (reconciled store authority db).charges = store :=
  rfl

/-! ## Steps -/

/-- One step of a deployment or of the operator. Each step that acts through
a deployment names its incarnation. -/
inductive Event where
  /-- Open an upload session and its guard. -/
  | openUpload (deployment : Nat) (session : Nat)
  /-- Abort an upload session and release its guard. -/
  | abortUpload (deployment : Nat) (session : Nat)
  /-- Complete an upload session: its guard is consumed and the object
  exists, unreferenced and charged. -/
  | promote (deployment : Nat) (session : Nat) (object : Nat)
  /-- Publish an unreferenced object. -/
  | publish (deployment : Nat) (object : Nat)
  /-- Move the pointer to a published object. -/
  | point (deployment : Nat) (object : Nat)
  /-- Withdraw a publication; the object becomes garbage. -/
  | unpublish (deployment : Nat) (object : Nat)
  /-- Record a deletion job for a garbage object. -/
  | plan (deployment : Nat) (job : Nat) (object : Nat)
  /-- Perform a deletion job's effect: delete the object and record the
  receipt, in one conditional write outside SQL. -/
  | execute (deployment : Nat) (job : Nat) (object : Nat)
  /-- Finish a deletion job that has a receipt: remove its rows and release
  the charge. -/
  | settle (deployment : Nat) (job : Nat) (object : Nat)
  /-- Take a backup of a deployment's SQL. -/
  | capture (deployment : Nat)
  /-- Restore the backup at this position in capture order. -/
  | restore (snapshot : Nat)
  /-- Run the next migration script on a restored image. -/
  | migrate (deployment : Nat)
  /-- Reconcile a restored deployment against everything outside SQL. -/
  | reconcile (deployment : Nat)
  /-- The operator adopts an untracked object as published. -/
  | adopt (deployment : Nat) (object : Nat)
  /-- The operator condemns an untracked object to garbage. -/
  | condemn (deployment : Nat) (object : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. `s.authority.current = d` is the fence: the write
names incarnation `d` and the authority compares it. -/
def Allowed (rel : Release) (s : State) : Event → Prop
  | .openUpload d u =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ u ∉ db.uploads ∧
      u ∉ s.authority.uploads
  | .abortUpload d u =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ u ∈ db.uploads
  | .promote d u o =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ u ∈ db.uploads ∧
      u ∈ s.authority.uploads ∧ o ∉ s.store ∧ o ∉ db.charges ∧ ∀ p ∈ db.jobs, p.2 ≠ o
  | .publish d o =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ o ∈ db.garbage ∧
      o ∈ s.store ∧ ∀ p ∈ db.jobs, p.2 ≠ o
  | .point d o =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ o ∈ db.live
  | .unpublish d o =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ o ∈ db.live ∧
      db.head ≠ some o
  | .plan d j o =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ o ∈ db.garbage ∧
      (j, o) ∉ s.authority.receipts ∧ ∀ p ∈ db.jobs, p.2 ≠ o
  | .execute d j o =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ (j, o) ∈ db.jobs ∧
      (j, o) ∉ s.authority.receipts ∧ o ∈ db.garbage
  | .settle d j o =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ (j, o) ∈ db.jobs ∧
      (j, o) ∈ s.authority.receipts
  | .capture d => ∃ db, s.dbs d = some db
  | .restore i =>
    ∃ image, s.snapshots[i]? = some image ∧ rel.oldest ≤ image.generation ∧
      image.generation ≤ rel.newest
  | .migrate d =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .reconciling ∧
      db.generation < rel.newest
  | .reconcile d =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .reconciling ∧
      db.generation = rel.newest
  | .adopt d o =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ o ∈ db.untracked ∧
      o ∈ s.store ∧ o ∉ db.garbage
  | .condemn d o =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ o ∈ db.untracked ∧
      o ∉ s.authority.published

/-- What a step does. -/
def apply (s : State) : Event → State
  | .openUpload d u =>
    match s.dbs d with
    | some db =>
      { s.setDb d { db with uploads := u :: db.uploads } with
        authority := { s.authority with uploads := u :: s.authority.uploads }
        writes := d :: s.writes }
    | none => s
  | .abortUpload d u =>
    match s.dbs d with
    | some db =>
      { s.setDb d { db with uploads := db.uploads.filter (· ≠ u) } with
        authority := { s.authority with uploads := s.authority.uploads.filter (· ≠ u) }
        writes := d :: s.writes }
    | none => s
  | .promote d u o =>
    match s.dbs d with
    | some db =>
      { s.setDb d
          { db with
            uploads := db.uploads.filter (· ≠ u), garbage := o :: db.garbage,
            charges := o :: db.charges } with
        store := o :: s.store
        authority := { s.authority with uploads := s.authority.uploads.filter (· ≠ u) }
        writes := d :: s.writes }
    | none => s
  | .publish d o =>
    match s.dbs d with
    | some db =>
      { s.setDb d { db with garbage := db.garbage.filter (· ≠ o), live := o :: db.live } with
        authority := { s.authority with published := pin o s.authority.published }
        writes := d :: s.writes }
    | none => s
  | .point d o =>
    match s.dbs d with
    | some db =>
      { s.setDb d { db with head := some o } with
        authority := { s.authority with head := some o }
        writes := d :: s.writes }
    | none => s
  | .unpublish d o =>
    match s.dbs d with
    | some db =>
      { s.setDb d { db with live := db.live.filter (· ≠ o), garbage := o :: db.garbage } with
        authority := { s.authority with published := s.authority.published.filter (· ≠ o) }
        writes := d :: s.writes }
    | none => s
  | .plan d j o =>
    match s.dbs d with
    | some db => s.setDb d { db with jobs := (j, o) :: db.jobs }
    | none => s
  | .execute d j o =>
    match s.dbs d with
    | some db =>
      { s.setDb d db with
        store := s.store.filter (· ≠ o)
        authority := { s.authority with receipts := (j, o) :: s.authority.receipts }
        writes := d :: s.writes
        executions := (j, o) :: s.executions }
    | none => s
  | .settle d _ o =>
    match s.dbs d with
    | some db =>
      s.setDb d
        { db with
          jobs := db.jobs.filter (·.2 ≠ o), garbage := db.garbage.filter (· ≠ o),
          charges := db.charges.filter (· ≠ o) }
    | none => s
  | .capture d =>
    match s.dbs d with
    | some db => { s with snapshots := s.snapshots ++ [db] }
    | none => s
  | .restore i =>
    match s.snapshots[i]? with
    | some image =>
      { s.setDb (s.authority.minted + 1) { image with mode := .reconciling } with
        authority :=
          { s.authority with current := s.authority.minted + 1, minted := s.authority.minted + 1 } }
    | none => s
  | .migrate d =>
    match s.dbs d with
    | some db => s.setDb d { db with generation := db.generation + 1 }
    | none => s
  | .reconcile d =>
    match s.dbs d with
    | some db =>
      { s.setDb d (reconciled s.store s.authority db) with
        authority :=
          { s.authority with uploads := s.authority.uploads.filter (· ∈ db.uploads) }
        writes := d :: s.writes }
    | none => s
  | .adopt d o =>
    match s.dbs d with
    | some db =>
      { s.setDb d { db with untracked := db.untracked.filter (· ≠ o), live := o :: db.live } with
        authority := { s.authority with published := pin o s.authority.published }
        writes := d :: s.writes }
    | none => s
  | .condemn d o =>
    match s.dbs d with
    | some db =>
      s.setDb d { db with untracked := db.untracked.filter (· ≠ o), garbage := o :: db.garbage }
    | none => s

/-- Any allowed step. -/
abbrev Step (rel : Release) : State → State → Prop := StepOf (Allowed rel) apply

/-! ## Deciding a step -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- No deployment has this incarnation. -/
  | noSuchDeployment
  /-- The deployment's incarnation is not the one the authority admits. -/
  | fenced
  /-- The deployment is reconciling and admits no write. -/
  | reconciling
  /-- Open: a session row with this identity exists. -/
  | sessionExists
  /-- Open: a guard with this identity is open. -/
  | guardExists
  /-- Abort or promote: SQL has no such open session. -/
  | noSuchSession
  /-- Promote: the session's guard is not open. -/
  | guardClosed
  /-- Promote: the key already exists. -/
  | keyExists
  /-- Promote: the key is still charged; a deletion has not settled. -/
  | keyCharged
  /-- Promote, publish, or plan: a deletion job names the key. -/
  | deletionPending
  /-- Publish, plan, or execute: SQL does not hold the object as garbage. -/
  | notGarbage
  /-- Publish or adopt: the object is not in the store. -/
  | objectAbsent
  /-- Point or unpublish: SQL does not publish the object. -/
  | notPublished
  /-- Unpublish: the pointer names the object. -/
  | pointerNamesIt
  /-- Plan or execute: the job already has a receipt. -/
  | alreadyExecuted
  /-- Execute or settle: SQL has no such job. -/
  | noSuchJob
  /-- Settle: the job has no receipt yet. -/
  | notExecuted
  /-- Restore: no backup at this position. -/
  | noSuchSnapshot
  /-- Restore: the backup is older than the binary can migrate from. -/
  | imageTooOld
  /-- Restore: the backup is newer than the binary. -/
  | imageTooNew
  /-- Migrate or reconcile: the deployment is not reconciling. -/
  | notReconciling
  /-- Migrate: the image is already at the binary's generation. -/
  | alreadyCurrent
  /-- Reconcile: the image is behind the binary's generation. -/
  | schemaBehind
  /-- Adopt or condemn: the object is not recorded as untracked. -/
  | notUntracked
  /-- Adopt: SQL holds the object as garbage. -/
  | stillGarbage
  /-- Condemn: the object's guard records a publication. -/
  | guardPublished
  deriving DecidableEq, Repr

/-- Decides whether a step is allowed and says why not. `none` accepts. -/
def check (rel : Release) (s : State) : Event → Option Refusal
  | .openUpload d u =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced), (decide (db.mode = .normal), .reconciling),
         (decide (u ∉ db.uploads), .sessionExists),
         (decide (u ∉ s.authority.uploads), .guardExists)]
  | .abortUpload d u =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced), (decide (db.mode = .normal), .reconciling),
         (decide (u ∈ db.uploads), .noSuchSession)]
  | .promote d u o =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced), (decide (db.mode = .normal), .reconciling),
         (decide (u ∈ db.uploads), .noSuchSession),
         (decide (u ∈ s.authority.uploads), .guardClosed), (decide (o ∉ s.store), .keyExists),
         (decide (o ∉ db.charges), .keyCharged),
         (decide (∀ p ∈ db.jobs, p.2 ≠ o), .deletionPending)]
  | .publish d o =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced), (decide (db.mode = .normal), .reconciling),
         (decide (o ∈ db.garbage), .notGarbage), (decide (o ∈ s.store), .objectAbsent),
         (decide (∀ p ∈ db.jobs, p.2 ≠ o), .deletionPending)]
  | .point d o =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced), (decide (db.mode = .normal), .reconciling),
         (decide (o ∈ db.live), .notPublished)]
  | .unpublish d o =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced), (decide (db.mode = .normal), .reconciling),
         (decide (o ∈ db.live), .notPublished), (decide (db.head ≠ some o), .pointerNamesIt)]
  | .plan d j o =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced), (decide (db.mode = .normal), .reconciling),
         (decide (o ∈ db.garbage), .notGarbage),
         (decide ((j, o) ∉ s.authority.receipts), .alreadyExecuted),
         (decide (∀ p ∈ db.jobs, p.2 ≠ o), .deletionPending)]
  | .execute d j o =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced), (decide (db.mode = .normal), .reconciling),
         (decide ((j, o) ∈ db.jobs), .noSuchJob),
         (decide ((j, o) ∉ s.authority.receipts), .alreadyExecuted),
         (decide (o ∈ db.garbage), .notGarbage)]
  | .settle d j o =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced), (decide (db.mode = .normal), .reconciling),
         (decide ((j, o) ∈ db.jobs), .noSuchJob),
         (decide ((j, o) ∈ s.authority.receipts), .notExecuted)]
  | .capture d =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some _ => none
  | .restore i =>
    match s.snapshots[i]? with
    | none => some .noSuchSnapshot
    | some image =>
      firstFailure
        [(decide (rel.oldest ≤ image.generation), .imageTooOld),
         (decide (image.generation ≤ rel.newest), .imageTooNew)]
  | .migrate d =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced),
         (decide (db.mode = .reconciling), .notReconciling),
         (decide (db.generation < rel.newest), .alreadyCurrent)]
  | .reconcile d =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced),
         (decide (db.mode = .reconciling), .notReconciling),
         (decide (db.generation = rel.newest), .schemaBehind)]
  | .adopt d o =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced), (decide (db.mode = .normal), .reconciling),
         (decide (o ∈ db.untracked), .notUntracked), (decide (o ∈ s.store), .objectAbsent),
         (decide (o ∉ db.garbage), .stillGarbage)]
  | .condemn d o =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced), (decide (db.mode = .normal), .reconciling),
         (decide (o ∈ db.untracked), .notUntracked),
         (decide (o ∉ s.authority.published), .guardPublished)]

/-- A step the check accepts is allowed. -/
theorem check_sound {rel : Release} {s : State} {e : Event} (accepted : check rel s e = none) :
    Allowed rel s e := by
  cases e <;> simp only [check] at accepted <;> split at accepted <;>
    first
    | (rename_i x hx
       simp only [firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true] at accepted
       exact ⟨x, hx, accepted⟩)
    | (rename_i x hx; exact ⟨x, hx⟩)
    | cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {rel : Release} {s : State} {e : Event} (allowed : Allowed rel s e) :
    check rel s e = none := by
  cases e <;>
    first
    | (obtain ⟨x, hx, rest⟩ := allowed
       simp only [check, hx, firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true]
       exact rest)
    | (obtain ⟨x, hx⟩ := allowed
       simp only [check, hx])

end Hub.Lifecycle.Reconcile
