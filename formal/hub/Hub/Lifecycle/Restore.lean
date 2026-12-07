import Hub.Lifecycle.Trace

/-!
# Backup, restore, and lineage fencing

A snapshot captures the SQL database at one instant. The object store, the
per-key guards, and the authority ledger are not in it: they are external,
keep their own history, and move on after the capture. Restoring the snapshot
therefore produces a database that is behind the world. This module specifies
what a restore must do so that the restored deployment cannot act on what it
no longer knows, and so that the deployment it replaces cannot keep acting.

## What is modelled

* `Db` is one SQL image: the objects it references as published (`live`), the
  objects it tracks as unreferenced and eligible for collection (`garbage`),
  what the last reconciliation recorded (`untracked`, `missing`), its
  credentials, how many revocations it has applied, its sessions, and the
  jobs it believes complete.
* `Authority` is the durable state outside SQL: which deployment incarnation
  may write, the per-key guards (the keys whose guard records a publication),
  the revocation log, and the terminal receipts of jobs.
* The object store is the list of keys that exist.

Every database image carries a deployment incarnation; the model keeps one
image per incarnation.

## The rules

1. **A restore mints a new incarnation and fences the old one.** `restore`
   takes the next incarnation number from the authority, records it there as
   the only incarnation allowed to write, and installs the snapshot under it,
   in that order, before the restored deployment serves anything. Every write
   that reaches the object store or a guard names its incarnation and is
   compared with the authority's in the same step, so the deployment that was
   running before the restore is refused from then on, without having to be
   reached or stopped.

2. **A restored deployment starts in reconciling mode.** It serves reads. It
   admits no upload, no publication, and no deletion. It leaves the mode only
   by `reconcile`, which takes a complete inventory of the store under the new
   incarnation (nothing else can write, so the listing is exact) and compares
   it with SQL and with the guards:
   * a record SQL has as published whose object is absent is moved to
     `missing` and no longer served;
   * a garbage row survives only if the object exists and its guard records
     no publication; a row SQL believes is garbage but whose guard says it was
     published after the capture is not garbage;
   * every stored object that is then neither published nor garbage is
     recorded as `untracked`. It is not deleted on SQL's word and not adopted
     silently. An operator later adopts it (`adopt`) or, if its guard records
     no publication, condemns it to garbage (`condemn`);
   * the guard of every surviving published record is re-asserted under the
     new incarnation.

3. **Revocations live outside SQL.** The authority keeps the log of revoked
   credentials; its length is the revocation epoch. A database records how
   many it has applied. A credential is accepted only by a database that has
   applied them all. A restored database has applied only those before its
   capture, so every credential it holds is refused until `syncRevocations`
   removes the ones revoked since. Sessions and other transient
   authentication state are restored empty.

4. **Completed work is not redone.** A job's effect is performed under a
   terminal receipt in the authority. A restored database that has forgotten
   the job runs it again and gets the receipt back; the effect happens once.

## What backs each guard

A write names its incarnation, and the guard or the authority compares it in
the same conditional write that performs the effect. `collect` and `publish`
compare the SQL row they change. `revoke` appends to the authority's log with
a comparison on its length, then updates SQL. `restore` advances the
authority's incarnation counter by compare-and-swap. `present` compares the
database's applied count with the authority's epoch; a deployment refreshes
its view of the epoch on a bounded interval, so the comparison is exact for
the current incarnation, which is the only one that revokes, and a fenced
incarnation that still runs may honour, for reads only, a credential revoked
elsewhere until its next refresh.

## Continued elsewhere

This module reconciles objects, credentials, sessions, and jobs.
`Hub.Lifecycle.Reconcile` extends reconciliation to every class of durable
reference (the pointer, upload sessions and their guards, deletion jobs and
their receipts, quota, the schema generation) and changes one rule: it takes
the guards, not the image, as the record of what is published. Under the
rule here a publication withdrawn after the backup is served again by the
restored deployment, because the image still lists it and the object still
exists (`Hub.Lifecycle.Reconcile.sql_led_reconcile_revives_withdrawn`).
Lease, epoch, and job rows are in `Hub.Lifecycle.RestoreLease`,
`Hub.Lifecycle.RestoreEpoch`, and `Hub.Lifecycle.RestoreJob`; pruning of the
revocation log is in `Hub.Lifecycle.Prune`; verification and retention of
the archives are in `Hub.Lifecycle.Backup`.

## Theorems

* `State.setDb_same`, `State.setDb_other`: what a lookup returns after one
  incarnation's image is replaced.
* `mem_pin`, `mem_pinAll`: adding to a set kept as a list.
* `reconciled_accounts_for_store`: after reconciliation every stored object is
  published, garbage, or recorded as untracked.
* `reconciled_live_present`: a record still served after reconciliation has
  its object.
* `reconciled_missing`: a published record whose object is absent is recorded
  as missing and no longer served.
* `reconciled_garbage_unpublished`: a garbage row that survives reconciliation
  was garbage in the image and has no publication on its guard.
* `check_sound`, `check_complete`: `check` accepts exactly the allowed steps.
-/

namespace Hub.Lifecycle.Restore

/-! ## State -/

/-- Whether a deployment admits writes. -/
inductive Mode where
  /-- Ordinary serving. -/
  | normal
  /-- Just restored: reads only, until the inventory is reconciled. -/
  | reconciling
  deriving DecidableEq, Repr

/-- One SQL image. -/
structure Db where
  /-- Whether the deployment admits writes. -/
  mode : Mode
  /-- The objects SQL references as published and serves. -/
  live : List Nat
  /-- The objects SQL tracks as unreferenced, eligible for collection. -/
  garbage : List Nat
  /-- Stored objects the last reconciliation found that SQL does not know. -/
  untracked : List Nat
  /-- Published records the last reconciliation found without their object. -/
  missing : List Nat
  /-- The credentials SQL holds as valid. -/
  credentials : List Nat
  /-- How many entries of the authority's revocation log SQL has applied. -/
  applied : Nat
  /-- Sessions and other transient authentication state. -/
  sessions : List Nat
  /-- The jobs SQL records as complete. -/
  done : List Nat
  deriving DecidableEq, Repr

/-- The durable authorities outside SQL. A snapshot does not contain them and
a restore does not move them back. -/
structure Authority where
  /-- The one deployment incarnation whose writes are admitted. -/
  current : Nat
  /-- The highest incarnation ever minted. -/
  minted : Nat
  /-- The keys whose guard records a publication. -/
  published : List Nat
  /-- Every revoked credential, newest first. Its length is the epoch. -/
  revocations : List Nat
  /-- The jobs that have a terminal receipt. -/
  receipts : List Nat
  deriving DecidableEq, Repr

/-- Every deployment of one lineage, the store, and the authorities. -/
structure State where
  /-- The SQL image of each incarnation that exists. -/
  dbs : Nat → Option Db
  /-- The keys present in the object store. -/
  store : List Nat
  /-- The external authorities. -/
  authority : Authority
  /-- The snapshots taken, in capture order. -/
  snapshots : List Db
  /-- The incarnation of every admitted write, newest first. Kept to state
  the fencing theorem. -/
  writes : List Nat
  /-- Every job whose effect was performed, newest first. Kept to state that
  no effect happens twice. -/
  executions : List Nat

/-- An empty SQL image in ordinary serving. -/
def Db.empty : Db :=
  { mode := .normal, live := [], garbage := [], untracked := [], missing := [], credentials := [],
    applied := 0, sessions := [], done := [] }

/-- A new deployment: incarnation zero, an empty database, an empty store. -/
def State.initial : State :=
  { dbs := fun d => if d = 0 then some .empty else none, store := [],
    authority := { current := 0, minted := 0, published := [], revocations := [], receipts := [] },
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

/-! ## Sets kept as lists -/

/-- Adds a key to a set kept as a list, without repeating it. -/
def pin (o : Nat) (keys : List Nat) : List Nat :=
  if o ∈ keys then keys else o :: keys

/-- Adds every key of `extra` to a set kept as a list, without repeating any
already present. -/
def pinAll (extra keys : List Nat) : List Nat :=
  keys ++ extra.filter (· ∉ keys)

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

/-- A key is in the set after `pinAll` exactly when it was there or was
added. -/
theorem mem_pinAll {x : Nat} {extra keys : List Nat} :
    x ∈ pinAll extra keys ↔ x ∈ keys ∨ x ∈ extra := by
  simp only [pinAll, List.mem_append, List.mem_filter, decide_eq_true_eq]
  constructor
  · rintro (h | ⟨h, _⟩)
    · exact .inl h
    · exact .inr h
  · rintro (h | h)
    · exact .inl h
    · by_cases hk : x ∈ keys
      · exact .inl hk
      · exact .inr ⟨h, hk⟩

/-! ## Reconciliation -/

/-- The published records of an image whose object is in the store. -/
def keptLive (store : List Nat) (db : Db) : List Nat :=
  db.live.filter (· ∈ store)

/-- The garbage rows of an image that survive reconciliation: the object
exists, its guard records no publication, and SQL does not publish it. -/
def keptGarbage (store published : List Nat) (db : Db) : List Nat :=
  db.garbage.filter fun o => decide (o ∈ store ∧ o ∉ published ∧ o ∉ keptLive store db)

/-- The image after reconciling it against a complete inventory of the store
and the guards. -/
def reconciled (store published : List Nat) (db : Db) : Db :=
  { db with
    mode := .normal
    live := keptLive store db
    garbage := keptGarbage store published db
    missing := db.missing ++ db.live.filter (· ∉ store)
    untracked := store.filter fun o =>
      decide (o ∉ keptLive store db ∧ o ∉ keptGarbage store published db) }

/-- After reconciliation every stored object is accounted for: it is
published, it is garbage, or it is recorded as untracked. -/
theorem reconciled_accounts_for_store {store published : List Nat} {db : Db} {o : Nat}
    (stored : o ∈ store) :
    o ∈ (reconciled store published db).live ∨ o ∈ (reconciled store published db).garbage ∨
      o ∈ (reconciled store published db).untracked := by
  by_cases h1 : o ∈ keptLive store db
  · exact .inl h1
  · by_cases h2 : o ∈ keptGarbage store published db
    · exact .inr (.inl h2)
    · exact .inr (.inr (List.mem_filter.mpr ⟨stored, decide_eq_true ⟨h1, h2⟩⟩))

/-- A record still served after reconciliation was published in the image and
has its object: nothing absent is served as present. -/
theorem reconciled_live_present {store published : List Nat} {db : Db} {o : Nat}
    (served : o ∈ (reconciled store published db).live) : o ∈ db.live ∧ o ∈ store := by
  have := List.mem_filter.mp served
  exact ⟨this.1, of_decide_eq_true this.2⟩

/-- A published record whose object is absent is recorded as missing and is
no longer served. -/
theorem reconciled_missing {store published : List Nat} {db : Db} {o : Nat}
    (was : o ∈ db.live) (absent : o ∉ store) :
    o ∈ (reconciled store published db).missing ∧ o ∉ (reconciled store published db).live :=
  ⟨List.mem_append_right _ (List.mem_filter.mpr ⟨was, decide_eq_true absent⟩),
    fun served => absent (reconciled_live_present served).2⟩

/-- A garbage row that survives reconciliation was garbage in the image, has
its object, and has no publication recorded on its guard. -/
theorem reconciled_garbage_unpublished {store published : List Nat} {db : Db} {o : Nat}
    (row : o ∈ (reconciled store published db).garbage) :
    o ∈ db.garbage ∧ o ∈ store ∧ o ∉ published := by
  have := List.mem_filter.mp row
  have facts := of_decide_eq_true this.2
  exact ⟨this.1, facts.1, facts.2.1⟩

/-! ## Steps -/

/-- One step of a deployment, of the operator, or of a client. Each step that
acts through a deployment names its incarnation. -/
inductive Event where
  /-- Upload an object; SQL tracks it as unreferenced. -/
  | stage (deployment : Nat) (object : Nat)
  /-- Publish a staged object. -/
  | publish (deployment : Nat) (object : Nat)
  /-- Withdraw a publication; the object becomes garbage. -/
  | unpublish (deployment : Nat) (object : Nat)
  /-- Garbage collection deletes an unreferenced object. -/
  | collect (deployment : Nat) (object : Nat)
  /-- Take a snapshot of a deployment's SQL. -/
  | capture (deployment : Nat)
  /-- Restore the snapshot at this position in capture order. -/
  | restore (snapshot : Nat)
  /-- Reconcile a restored deployment against the store and the guards. -/
  | reconcile (deployment : Nat)
  /-- The operator adopts an untracked object as published. -/
  | adopt (deployment : Nat) (object : Nat)
  /-- The operator condemns an untracked object to garbage. -/
  | condemn (deployment : Nat) (object : Nat)
  /-- Issue a credential. -/
  | issue (deployment : Nat) (credential : Nat)
  /-- Revoke a credential. -/
  | revoke (deployment : Nat) (credential : Nat)
  /-- Apply every revocation in the authority's log to SQL. -/
  | syncRevocations (deployment : Nat)
  /-- A client presents a credential. -/
  | present (deployment : Nat) (credential : Nat)
  /-- A session is established. -/
  | login (deployment : Nat) (session : Nat)
  /-- Run a job to its terminal receipt. -/
  | runJob (deployment : Nat) (job : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. `s.authority.current = d` is the fence: the
write names incarnation `d` and the authority compares it. -/
def Allowed (s : State) : Event → Prop
  | .stage d o =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ o ∉ s.store
  | .publish d o =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ o ∈ db.garbage ∧
      o ∈ s.store
  | .unpublish d o =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ o ∈ db.live
  | .collect d o =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ o ∈ db.garbage
  | .capture d => ∃ db, s.dbs d = some db
  | .restore i => ∃ image, s.snapshots[i]? = some image
  | .reconcile d =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .reconciling
  | .adopt d o =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ o ∈ db.untracked ∧
      o ∈ s.store ∧ o ∉ db.garbage
  | .condemn d o =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ db.mode = .normal ∧ o ∈ db.untracked ∧
      o ∉ s.authority.published
  | .issue d c =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧ c ∉ s.authority.revocations
  | .revoke d _ =>
    ∃ db, s.dbs d = some db ∧ s.authority.current = d ∧
      db.applied = s.authority.revocations.length
  | .syncRevocations d => ∃ db, s.dbs d = some db ∧ s.authority.current = d
  | .present d c =>
    ∃ db, s.dbs d = some db ∧ db.applied = s.authority.revocations.length ∧ c ∈ db.credentials
  | .login d _ => ∃ db, s.dbs d = some db ∧ s.authority.current = d
  | .runJob d _ => ∃ db, s.dbs d = some db ∧ s.authority.current = d

/-- What a step does. -/
def apply (s : State) : Event → State
  | .stage d o =>
    match s.dbs d with
    | some db =>
      { s.setDb d { db with garbage := o :: db.garbage } with
        store := o :: s.store, writes := d :: s.writes }
    | none => s
  | .publish d o =>
    match s.dbs d with
    | some db =>
      { s.setDb d { db with garbage := db.garbage.filter (· ≠ o), live := o :: db.live } with
        authority := { s.authority with published := pin o s.authority.published }
        writes := d :: s.writes }
    | none => s
  | .unpublish d o =>
    match s.dbs d with
    | some db =>
      { s.setDb d { db with live := db.live.filter (· ≠ o), garbage := o :: db.garbage } with
        authority := { s.authority with published := s.authority.published.filter (· ≠ o) }
        writes := d :: s.writes }
    | none => s
  | .collect d o =>
    match s.dbs d with
    | some db =>
      { s.setDb d { db with garbage := db.garbage.filter (· ≠ o) } with
        store := s.store.filter (· ≠ o), writes := d :: s.writes }
    | none => s
  | .capture d =>
    match s.dbs d with
    | some db => { s with snapshots := s.snapshots ++ [db] }
    | none => s
  | .restore i =>
    match s.snapshots[i]? with
    | some image =>
      { s.setDb (s.authority.minted + 1) { image with mode := .reconciling, sessions := [] } with
        authority :=
          { s.authority with current := s.authority.minted + 1, minted := s.authority.minted + 1 } }
    | none => s
  | .reconcile d =>
    match s.dbs d with
    | some db =>
      { s.setDb d (reconciled s.store s.authority.published db) with
        authority :=
          { s.authority with published := pinAll (keptLive s.store db) s.authority.published }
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
  | .issue d c =>
    match s.dbs d with
    | some db => s.setDb d { db with credentials := pin c db.credentials }
    | none => s
  | .revoke d c =>
    match s.dbs d with
    | some db =>
      { s.setDb d
          { db with credentials := db.credentials.filter (· ≠ c), applied := db.applied + 1 } with
        authority := { s.authority with revocations := c :: s.authority.revocations } }
    | none => s
  | .syncRevocations d =>
    match s.dbs d with
    | some db =>
      s.setDb d
        { db with
          credentials := db.credentials.filter (· ∉ s.authority.revocations)
          applied := s.authority.revocations.length }
    | none => s
  | .present _ _ => s
  | .login d x =>
    match s.dbs d with
    | some db => s.setDb d { db with sessions := pin x db.sessions }
    | none => s
  | .runJob d j =>
    match s.dbs d with
    | some db =>
      if j ∈ s.authority.receipts then s.setDb d { db with done := pin j db.done }
      else
        { s.setDb d { db with done := pin j db.done } with
          authority := { s.authority with receipts := j :: s.authority.receipts }
          executions := j :: s.executions }
    | none => s

/-- Any allowed step. -/
abbrev Step : State → State → Prop := StepOf Allowed apply

/-! ## Deciding a step -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- No deployment has this incarnation. -/
  | noSuchDeployment
  /-- The deployment's incarnation is not the one the authority admits. -/
  | fenced
  /-- The deployment is reconciling and admits no write. -/
  | reconciling
  /-- Stage: the key already exists. -/
  | keyExists
  /-- Publish or collect: SQL does not track the object as unreferenced. -/
  | notGarbage
  /-- Publish or adopt: the object is not in the store. -/
  | objectAbsent
  /-- Unpublish: SQL does not publish the object. -/
  | notPublished
  /-- Restore: no snapshot at this position. -/
  | noSuchSnapshot
  /-- Reconcile: the deployment is not reconciling. -/
  | notReconciling
  /-- Adopt or condemn: the object is not recorded as untracked. -/
  | notUntracked
  /-- Adopt: SQL tracks the object as garbage. -/
  | stillGarbage
  /-- Condemn: the object's guard records a publication. -/
  | guardPublished
  /-- Issue: the credential identifier was revoked. -/
  | credentialRevoked
  /-- Revoke or present: SQL has not applied every revocation. -/
  | revocationsBehind
  /-- Present: SQL does not hold the credential as valid. -/
  | unknownCredential
  deriving DecidableEq, Repr

/-- Decides whether a step is allowed and says why not. `none` accepts. -/
def check (s : State) : Event → Option Refusal
  | .stage d o =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced), (decide (db.mode = .normal), .reconciling),
         (decide (o ∉ s.store), .keyExists)]
  | .publish d o =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced), (decide (db.mode = .normal), .reconciling),
         (decide (o ∈ db.garbage), .notGarbage), (decide (o ∈ s.store), .objectAbsent)]
  | .unpublish d o =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced), (decide (db.mode = .normal), .reconciling),
         (decide (o ∈ db.live), .notPublished)]
  | .collect d o =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced), (decide (db.mode = .normal), .reconciling),
         (decide (o ∈ db.garbage), .notGarbage)]
  | .capture d =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some _ => none
  | .restore i =>
    match s.snapshots[i]? with
    | none => some .noSuchSnapshot
    | some _ => none
  | .reconcile d =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced),
         (decide (db.mode = .reconciling), .notReconciling)]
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
  | .issue d c =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some _ =>
      firstFailure
        [(decide (s.authority.current = d), .fenced),
         (decide (c ∉ s.authority.revocations), .credentialRevoked)]
  | .revoke d _ =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (s.authority.current = d), .fenced),
         (decide (db.applied = s.authority.revocations.length), .revocationsBehind)]
  | .syncRevocations d =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some _ => firstFailure [(decide (s.authority.current = d), .fenced)]
  | .present d c =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some db =>
      firstFailure
        [(decide (db.applied = s.authority.revocations.length), .revocationsBehind),
         (decide (c ∈ db.credentials), .unknownCredential)]
  | .login d _ =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some _ => firstFailure [(decide (s.authority.current = d), .fenced)]
  | .runJob d _ =>
    match s.dbs d with
    | none => some .noSuchDeployment
    | some _ => firstFailure [(decide (s.authority.current = d), .fenced)]

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check s e = none) : Allowed s e := by
  cases e <;> simp only [check] at accepted <;> split at accepted <;>
    first
    | (rename_i db hdb
       simp only [firstFailure_cons, decide_eq_true_eq] at accepted
       first
       | exact ⟨db, hdb, accepted.1⟩
       | exact ⟨db, hdb, accepted.1, accepted.2.1⟩
       | exact ⟨db, hdb, accepted.1, accepted.2.1, accepted.2.2.1⟩
       | exact ⟨db, hdb, accepted.1, accepted.2.1, accepted.2.2.1, accepted.2.2.2.1⟩
       | exact ⟨db, hdb, accepted.1, accepted.2.1, accepted.2.2.1, accepted.2.2.2.1,
           accepted.2.2.2.2.1⟩)
    | (rename_i db hdb; exact ⟨db, hdb⟩)
    | cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (allowed : Allowed s e) : check s e = none := by
  have empty : firstFailure ([] : List (Bool × Refusal)) = none := rfl
  cases e with
  | stage d o =>
    obtain ⟨db, hdb, a, b, c⟩ := allowed
    simp only [check, hdb, firstFailure_cons, decide_eq_true_eq]
    exact ⟨a, b, c, empty⟩
  | publish d o =>
    obtain ⟨db, hdb, a, b, c, c'⟩ := allowed
    simp only [check, hdb, firstFailure_cons, decide_eq_true_eq]
    exact ⟨a, b, c, c', empty⟩
  | unpublish d o =>
    obtain ⟨db, hdb, a, b, c⟩ := allowed
    simp only [check, hdb, firstFailure_cons, decide_eq_true_eq]
    exact ⟨a, b, c, empty⟩
  | collect d o =>
    obtain ⟨db, hdb, a, b, c⟩ := allowed
    simp only [check, hdb, firstFailure_cons, decide_eq_true_eq]
    exact ⟨a, b, c, empty⟩
  | capture d =>
    obtain ⟨db, hdb⟩ := allowed
    simp only [check, hdb]
  | restore i =>
    obtain ⟨image, himage⟩ := allowed
    simp only [check, himage]
  | reconcile d =>
    obtain ⟨db, hdb, a, b⟩ := allowed
    simp only [check, hdb, firstFailure_cons, decide_eq_true_eq]
    exact ⟨a, b, empty⟩
  | adopt d o =>
    obtain ⟨db, hdb, a, b, c, c', c''⟩ := allowed
    simp only [check, hdb, firstFailure_cons, decide_eq_true_eq]
    exact ⟨a, b, c, c', c'', empty⟩
  | condemn d o =>
    obtain ⟨db, hdb, a, b, c, c'⟩ := allowed
    simp only [check, hdb, firstFailure_cons, decide_eq_true_eq]
    exact ⟨a, b, c, c', empty⟩
  | issue d c =>
    obtain ⟨db, hdb, a, b⟩ := allowed
    simp only [check, hdb, firstFailure_cons, decide_eq_true_eq]
    exact ⟨a, b, empty⟩
  | revoke d c =>
    obtain ⟨db, hdb, a, b⟩ := allowed
    simp only [check, hdb, firstFailure_cons, decide_eq_true_eq]
    exact ⟨a, b, empty⟩
  | syncRevocations d =>
    obtain ⟨db, hdb, a⟩ := allowed
    simp only [check, hdb, firstFailure_cons, decide_eq_true_eq]
    exact ⟨a, empty⟩
  | present d c =>
    obtain ⟨db, hdb, a, b⟩ := allowed
    simp only [check, hdb, firstFailure_cons, decide_eq_true_eq]
    exact ⟨a, b, empty⟩
  | login d x =>
    obtain ⟨db, hdb, a⟩ := allowed
    simp only [check, hdb, firstFailure_cons, decide_eq_true_eq]
    exact ⟨a, empty⟩
  | runJob d j =>
    obtain ⟨db, hdb, a⟩ := allowed
    simp only [check, hdb, firstFailure_cons, decide_eq_true_eq]
    exact ⟨a, empty⟩

end Hub.Lifecycle.Restore
