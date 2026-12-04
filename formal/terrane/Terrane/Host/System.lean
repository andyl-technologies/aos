import Terrane.Domains
import Terrane.Host.Recover
import Terrane.Host.Evict

/-!
# The host cache as one system

`Terrane.Host.Seal` specifies the sealer's filesystem and
`Terrane.Host.Cache` the cache's ledger. This module joins them for whole
files: one state holding both, the steps in which the two programs
cooperate, and what holds of the pair. It also fixes when a whole file is
sealed at all, and what the root helper sets up before either program runs.

## Steps

* **Seal and record.** The cache reserves space, reassembles the file from
  verified chunks, and hands the sealer a descriptor and a claim. The sealer
  runs its procedure (`Op.sealer`). When it reports success, which it does
  only after the directory fsync, the cache records the entry and settles
  the reservation to the file's measured size (`Op.record`). Between the
  link and the record the name is in `sealed/` with no entry; that is the
  only way such a name arises in normal running (`sealed_origin`).
* **Open.** A reader with a live lease on a resident entry is handed an open
  read-only descriptor (`Op.open`). Readers never open paths.
* **Delete.** The cache marks the entry pending (`Op.retire`), the sealer
  renames `sealed/<id>` to `pending/<id>` (`Op.rename`), and the sealer
  unlinks it while the cache releases the charge (`Op.unlink`). Until the
  rename the cache can change its mind (`Op.restore`); after it the delete
  runs to completion, and the file is sealed again when next wanted. There
  is no rename back, so the sealer has one verb fewer.
* **Close.** A reader closes its descriptor (`Op.close`).

## Open descriptors and quota

An open file outlives its name. A reader that holds a descriptor keeps
reading the same verified bytes after the entry is evicted, and the kernel
frees the blocks only when the last descriptor closes. The quota consequence
is real: between the unlink and the last close the bytes are still charged
to the project. So when a file with an open descriptor is unlinked, its size
moves to a *draining* class, and a reservation must fit under
`resident + reserved + pending + draining` (`State.charge`). The draining
charge is dropped when the cache learns the last descriptor closed. The
cache learns it from the reader's connection closing, since it handed the
descriptor out over that connection and a descriptor a reader passed on to
another process is the reader's to account for; the kernel's own count
(`QuotaSetup`) bounds the damage if a reader lies.

## Restart

A crash loses the cache's memory and every descriptor. `recover` runs the
sealer's recovery, finishes pending deletes, and rebuilds the entries from a
listing of `sealed/`: every surviving name is adopted as a resident entry,
so a name sealed but not yet recorded is not lost, and a name that fails its
check is removed (`recover_adopts`).

## Reassembly policy

Reads are served by chunk. A whole file is sealed only on its first open
through a mount, which needs one descriptor for the whole file
(`sealsOnOpen`). From then on the chunk bodies it was assembled from are
*covered* (`covered`): the sealed file can serve them. The cache passes
`covered` to `Terrane.Host.Evict.planPreferring`, which evicts covered chunk
bodies before anything else. Content is therefore stored once when space is
short. This is a preference of the eviction order, not an invariant: while
space is plentiful both forms stay, because dropping the chunks early would
only cost a refetch if the sealed file were evicted later.

## Quota setup

Before either program starts, a root helper gives each disclosure domain's
cache directory its own project ID with a hard block limit equal to the
configured size (`QuotaSetup`), and starts both programs under a seccomp
filter that denies the calls in `deniedCalls`: the ones that change a file's
project ID or the quota itself, and io_uring, through which calls would not
be filtered. Each domain has its own directory, project, sealer, and cache;
this module describes one of them.

## Facts relied on

* The kernel refuses a write that would take a project over its hard limit
  (`kernel`, the `write` case).
* Only the calls in `deniedCalls` move a file to another project or change
  a limit (`kernel`, the `escape` case).
* A directory listing returns each name once (`recover_inv`'s `distinct`).
* The filesystem facts of `Terrane.Host.Seal`.

## Theorems

* `reachable_inv`: the system invariant holds in every state reachable by
  the steps and by crashes followed by recovery.
* `resident_sealed_good`: every resident entry names a file in `sealed/`
  that is good and whose length is the entry's charge.
* `charge_within`: `resident + reserved + pending + draining <= limit`.
* `handle_good`: every open descriptor refers to a file whose content
  measures to the id it was opened for.
* `handle_kept`: no step but its own close takes a descriptor away; in
  particular evicting the entry does not.
* `sealed_origin`: only the sealer adds a name to `sealed/`.
* `recover_adopts`: after recovery every sealed name has a resident entry.
* `covered_served`: a covered chunk is listed by a resident, good sealed
  file.
* `usage_bounded`: under the seccomp filter the bytes on disk stay within
  the project limit whatever the ledger says.
* `QuotaSetup.cacheLimit_le`: the ledger's limit is at most the configured
  size, so the ledger refuses before the kernel does.
-/

namespace Terrane.Host.System

/-! ## Quota setup -/

/-- What the root helper establishes for the cache directories. -/
structure QuotaSetup where
  /-- The project ID of each disclosure domain's cache directory. -/
  project : Domains.Domain → Nat
  /-- The configured size of each domain's cache, in bytes. -/
  size : Domains.Domain → Nat
  /-- The filesystem's block size in bytes. -/
  blockSize : Nat

/-- The setup is valid when no domain uses project 0, which is the project
of files nobody assigned, and no two domains share a project. The helper
sets the project ID and the inherit flag on each directory before anything
is written under it, so every file created there is charged to it. -/
def QuotaSetup.Valid (q : QuotaSetup) : Prop :=
  (∀ d, q.project d ≠ 0) ∧ ∀ a b, q.project a = q.project b → a = b

/-- The hard block limit of a domain's project: the configured size in whole
blocks, rounded down. No soft limit and no grace time are set. -/
def QuotaSetup.hardBlocks (q : QuotaSetup) (d : Domains.Domain) : Nat :=
  q.size d / q.blockSize

/-- The byte limit the cache's ledger uses: exactly what the kernel allows. -/
def QuotaSetup.cacheLimit (q : QuotaSetup) (d : Domains.Domain) : Nat :=
  q.hardBlocks d * q.blockSize

/-- The ledger's limit is at most the configured size, and equals what the
kernel enforces, so a reservation the ledger accepts is never refused by the
kernel for lack of quota. -/
theorem QuotaSetup.cacheLimit_le (q : QuotaSetup) (d : Domains.Domain) :
    q.cacheLimit d ≤ q.size d :=
  Nat.div_mul_le_self _ _

/-- A system call the seccomp filter of both programs denies. -/
inductive Denied where
  /-- `quotactl`: reads and changes quotas. -/
  | quotactl
  /-- `quotactl_fd`: the same by descriptor. -/
  | quotactlFd
  /-- `ioctl` with `FS_IOC_FSSETXATTR`: sets a file's project ID and the
  inherit flag. -/
  | ioctlFsSetXattr
  /-- `ioctl` with `FS_IOC_SETFLAGS` or `FS_IOC32_SETFLAGS`: clears the
  inherit flag. -/
  | ioctlSetFlags
  /-- `io_uring_setup`. -/
  | ioUringSetup
  /-- `io_uring_enter`. -/
  | ioUringEnter
  /-- `io_uring_register`. -/
  | ioUringRegister
  deriving DecidableEq, Repr

/-- Every denied call. The filter matches the two `ioctl` entries on the
request number and leaves other requests alone: the sealer needs
`FS_IOC_ENABLE_VERITY` and `FS_IOC_MEASURE_VERITY`. A denied call fails with
`EPERM`. -/
def deniedCalls : List Denied :=
  [.quotactl, .quotactlFd, .ioctlFsSetXattr, .ioctlSetFlags, .ioUringSetup, .ioUringEnter,
    .ioUringRegister]

/-- The bytes a program's files occupy, as the kernel accounts them. -/
structure Usage where
  /-- Bytes charged to the cache's project. -/
  charged : Nat
  /-- Bytes of files that were moved out of the project. -/
  escaped : Nat

/-- What a program asks of the kernel, as far as quota is concerned. -/
inductive Call where
  /-- Allocate bytes in a file under the cache directory. -/
  | write (bytes : Nat)
  /-- Free bytes: truncate, or drop the last reference to a file. -/
  | free (bytes : Nat)
  /-- Move bytes out of the project with one of the `deniedCalls`. -/
  | escape (bytes : Nat)

/-- The kernel's answer. A write over the hard limit is refused, and an
escape is refused when the filter is installed. These two lines are the
assumptions about the kernel. -/
def kernel (filtered : Bool) (limit : Nat) (u : Usage) : Call → Option Usage
  | .write bytes => if u.charged + bytes ≤ limit then some { u with charged := u.charged + bytes }
    else none
  | .free bytes => some { u with charged := u.charged - bytes }
  | .escape bytes =>
    if filtered then none
    else some ⟨u.charged - bytes, u.escaped + bytes⟩

/-- Under the filter, whatever the programs do and whatever their ledger
believes, the bytes on disk stay within the project's limit. The ledger is
an optimization that refuses early and chooses victims; the kernel is the
bound. -/
theorem usage_bounded {limit : Nat} {u : Usage}
    (reach : Star (fun a b => ∃ call, kernel true limit a call = some b) ⟨0, 0⟩ u) :
    u.charged + u.escaped ≤ limit ∧ u.escaped = 0 := by
  refine Star.invariant (inv := fun u => u.charged + u.escaped ≤ limit ∧ u.escaped = 0)
    (fun a b inv step => ?_) reach ⟨Nat.zero_le _, rfl⟩
  obtain ⟨call, h⟩ := step
  cases call with
  | write bytes =>
    simp only [kernel] at h
    split at h
    · cases h
      exact ⟨by simp only; omega, inv.2⟩
    · simp at h
  | free bytes =>
    simp only [kernel, Option.some.injEq] at h
    subst h
    exact ⟨by simp only; omega, inv.2⟩
  | escape bytes => simp [kernel] at h

/-! ## State -/

/-- An open read-only descriptor a reader holds. -/
structure Handle (ι : Type) where
  /-- The descriptor's identifier, chosen by the cache. -/
  id : Nat
  /-- The content id it was opened for. -/
  name : ι
  /-- The file it refers to. A descriptor refers to a file, not to a name. -/
  inode : Nat

/-- The sealer's filesystem and the cache's ledger together. The cache's
entries here are the sealed files, keyed by content id. -/
structure State (ι : Type) where
  /-- `staging/` and `sealed/`. -/
  fs : Seal.Fs ι
  /-- The cache's entries, reservations, leases, and counters. -/
  cache : Cache.State ι
  /-- `pending/`: content id to inode. -/
  pending : ι → Option Nat
  /-- The descriptors readers hold. -/
  handles : List (Handle ι)
  /-- Files unlinked while a descriptor was open: inode and bytes. -/
  draining : List (Nat × Nat)

/-- Bytes in the draining class. -/
def drainingBytes : List (Nat × Nat) → Nat
  | [] => 0
  | d :: rest => d.2 + drainingBytes rest

/-- Everything charged against the limit: the ledger and the draining
class. -/
def State.charge {ι : Type} (s : State ι) : Nat :=
  s.cache.ledger.total + drainingBytes s.draining

/-- The empty system. -/
def State.empty {ι : Type} (limit grace : Nat) : State ι :=
  ⟨Seal.Fs.empty, Cache.State.empty limit grace, fun _ => none, [], []⟩

variable {ι : Type} [DecidableEq ι]

/-- The cache operations that touch neither an entry nor a sealed file and
take no space. They run in the system unchanged. -/
def quiet : Cache.Op ι → Bool
  | .cancel _ | .lease _ _ _ | .release _ | .reap | .tick _ => true
  | _ => false

/-- Whether a sealer operation is the crash. A crash is not a step of the
running system; it is followed by recovery (`Step.restart`). -/
def isCrash : Seal.Op ι → Bool
  | .crash _ _ => true
  | _ => false

/-- One step of the running system. -/
inductive Op (ι : Type) where
  /-- The sealer performs one filesystem operation of its procedure. -/
  | sealer (op : Seal.Op ι)
  /-- The cache reserves space; the draining class counts against it. -/
  | reserve (id amount : Nat)
  /-- The cache performs a `quiet` operation. -/
  | cache (op : Cache.Op ι)
  /-- The cache records a sealed, durable file and settles a reservation to
  its measured size. -/
  | record (reservation : Nat) (name : ι)
  /-- A reader is handed a descriptor for a resident entry under its lease. -/
  | open (handle lease : Nat) (name : ι)
  /-- A reader closes a descriptor. -/
  | close (handle : Nat)
  /-- The cache marks an unpinned entry for delete. -/
  | retire (name : ι)
  /-- The cache takes back a delete the sealer has not started. -/
  | restore (name : ι)
  /-- The sealer renames `sealed/<id>` to `pending/<id>`. -/
  | rename (name : ι)
  /-- The sealer unlinks `pending/<id>` and the cache releases the charge. -/
  | unlink (name : ι)

/-- The state after a step, or `none` when it is refused. -/
def apply (measure : Bytes → ι) (s : State ι) : Op ι → Option (State ι)
  | .sealer op =>
    if isCrash op then none
    else (Seal.apply measure s.fs op).map fun fs => { s with fs := fs }
  | .reserve id amount =>
    if s.charge + amount ≤ s.cache.limit then
      (Cache.apply measure s.cache (.reserve id amount)).map fun c => { s with cache := c }
    else none
  | .cache op =>
    if quiet op then (Cache.apply measure s.cache op).map fun c => { s with cache := c }
    else none
  | .record reservation name =>
    match s.fs.sealed name with
    | some i =>
      match s.fs.inode i with
      | some f =>
        if s.fs.durable name then
          (Cache.apply measure s.cache (.admit reservation name f.content)).map fun c =>
            { s with cache := c }
        else none
      | none => none
    | none => none
  | .open handle lease name =>
    match s.fs.sealed name with
    | some i =>
      if Cache.serves measure s.cache lease name then
        some { s with handles := ⟨handle, name, i⟩ :: s.handles }
      else none
    | none => none
  | .close handle =>
    let handles := s.handles.filter fun h => h.id != handle
    some { s with
      handles := handles
      draining := s.draining.filter fun d => handles.any fun h => h.inode == d.1 }
  | .retire name =>
    (Cache.apply measure s.cache (.retire name)).map fun c => { s with cache := c }
  | .restore name =>
    if s.pending name = none then
      (Cache.apply measure s.cache (.restore name)).map fun c => { s with cache := c }
    else none
  | .rename name =>
    match s.fs.sealed name, Cache.find name s.cache.entries with
    | some i, some e =>
      if e.place = .pending ∧ s.pending name = none then
        some { s with
          fs := { s.fs with sealed := fun n => if n = name then none else s.fs.sealed n }
          pending := fun n => if n = name then some i else s.pending n }
      else none
    | _, _ => none
  | .unlink name =>
    match s.pending name, Cache.find name s.cache.entries with
    | some i, some e =>
      (Cache.apply measure s.cache (.unlink name)).map fun c =>
        { s with
          cache := c
          pending := fun n => if n = name then none else s.pending n
          draining :=
            if s.handles.any fun h => h.inode == i then (i, e.size) :: s.draining
            else s.draining }
    | _, _ => none

/-- The system's recovery. `names` is the listing of `sealed/`. The sealer's
recovery runs first; `pending/` is emptied; every descriptor is gone; and
the entries are rebuilt from the names that survived, each charged at its
file's length. The lease table, the clock, and the configuration are kept. -/
def recover (measure : Bytes → ι) (names : List ι) (s : State ι) : State ι :=
  let fs := Recover.recoverFs measure s.fs
  let entries : List (Cache.Entry ι) := names.filterMap fun n =>
    (fs.sealed n).bind fun i => (fs.inode i).map fun f => ⟨n, f.content, .resident⟩
  { fs := fs
    cache := { s.cache with
      entries := entries
      reservations := []
      ledger := Cache.measured entries [] }
    pending := fun _ => none
    handles := []
    draining := [] }

/-- One step across restarts: an accepted operation, or a crash followed by
recovery. The crash is the sealer's (`Seal.Op.crash`); `names` lists
`sealed/` once each, and `quota` is the kernel's bound on what is there. -/
inductive Step (measure : Bytes → ι) : State ι → State ι → Prop where
  /-- A step of the running system. -/
  | op {s t : State ι} (op : Op ι) (accepted : apply measure s op = some t) : Step measure s t
  /-- A crash, then recovery. -/
  | restart {s : State ι} {fs : Seal.Fs ι} (garble : Nat → Bytes) (keep : ι → Bool)
      (names : List ι) (crashed : Seal.apply measure s.fs (.crash garble keep) = some fs)
      (distinct : names.Nodup)
      (quota : (recover measure names { s with fs := fs }).cache.ledger.total ≤ s.cache.limit) :
      Step measure s (recover measure names { s with fs := fs })

/-- What holds of the pair in every reachable state. -/
structure Inv (measure : Bytes → ι) (s : State ι) : Prop where
  /-- The sealer's invariant. -/
  sealer : Seal.Inv measure s.fs
  /-- The cache's invariant. -/
  cache : Cache.Inv s.cache
  /-- An entry that is resident, or marked for delete and not yet renamed,
  has its file in `sealed/`, and its bytes are that file's. -/
  backed : ∀ e ∈ s.cache.entries,
    (e.place = .resident ∨ (e.place = .pending ∧ s.pending e.key = none)) →
      ∃ i f, s.fs.sealed e.key = some i ∧ s.fs.inode i = some f ∧ e.body = f.content
  /-- Every descriptor refers to a good file for its id. -/
  handles : ∀ h ∈ s.handles, ∃ f, s.fs.inode h.inode = some f ∧ Seal.Good measure h.name f
  /-- The whole charge is within the limit. -/
  within : s.charge ≤ s.cache.limit

/-! ## What a cache step does -/

/-- Unfolds an accepted cache operation into its accepting branches. -/
local macro "cacheStep " h:ident : tactic =>
  `(tactic| (
    simp only [Cache.apply] at $h:ident
    (repeat' split at $h:ident)
    all_goals try cases $h:ident))

/-- A reservation adds its amount to the charge and nothing else. -/
theorem reserve_shape {measure : Bytes → ι} {c c' : Cache.State ι} {id amount : Nat}
    (h : Cache.apply measure c (.reserve id amount) = some c') :
    c'.entries = c.entries ∧ c'.limit = c.limit ∧ c'.ledger.total = c.ledger.total + amount := by
  cacheStep h
  exact ⟨rfl, rfl, by simp only [Cache.Ledger.total]; omega⟩

/-- A quiet operation changes no entry and takes no space. -/
theorem quiet_shape {measure : Bytes → ι} {c c' : Cache.State ι} {op : Cache.Op ι}
    (isQuiet : quiet op = true) (h : Cache.apply measure c op = some c') :
    c'.entries = c.entries ∧ c'.limit = c.limit ∧ c'.ledger.total ≤ c.ledger.total := by
  cases op <;> simp only [quiet, Bool.false_eq_true] at isQuiet <;> cacheStep h <;>
    first
    | exact ⟨rfl, rfl, Nat.le_refl _⟩
    | exact ⟨rfl, rfl, by simp only [Cache.Ledger.total]; omega⟩

/-- Recording adds one resident entry and takes no more than was reserved. -/
theorem admit_shape {measure : Bytes → ι} {c c' : Cache.State ι} {id : Nat} {name : ι}
    {body : Bytes} (inv : Cache.Inv c) (h : Cache.apply measure c (.admit id name body) = some c') :
    c'.entries = ⟨name, body, .resident⟩ :: c.entries ∧ c'.limit = c.limit ∧
      c'.ledger.total ≤ c.ledger.total := by
  cacheStep h
  rename_i amount found ok
  have back := Cache.reservedBytes_erase (Cache.reservation_mem found)
  have reserved := inv.reserved
  exact ⟨rfl, rfl, by simp only [Cache.Ledger.total]; omega⟩

/-- Retiring moves one resident entry to pending and takes no space. -/
theorem retire_shape {measure : Bytes → ι} {c c' : Cache.State ι} {name : ι} (inv : Cache.Inv c)
    (h : Cache.apply measure c (.retire name) = some c') :
    ∃ e ∈ c.entries, e.key = name ∧ e.place = .resident ∧
      c'.entries = Cache.update name (fun x => { x with place := .pending }) c.entries ∧
      c'.limit = c.limit ∧ c'.ledger.total ≤ c.ledger.total := by
  cacheStep h
  rename_i e found ok
  obtain ⟨mem, rfl⟩ := Cache.find_some found
  have sums := Cache.sums_update inv.distinct mem .pending
  simp only [ok.1, Cache.Place.charged, Cache.Place.leaving, ↓reduceIte, Bool.false_eq_true] at sums
  have resident := inv.resident
  exact ⟨e, mem, rfl, ok.1, rfl, rfl, by simp only [Cache.Ledger.total]; omega⟩

/-- Restoring moves one pending entry back and takes no space. -/
theorem restore_shape {measure : Bytes → ι} {c c' : Cache.State ι} {name : ι} (inv : Cache.Inv c)
    (h : Cache.apply measure c (.restore name) = some c') :
    ∃ e ∈ c.entries, e.key = name ∧ e.place = .pending ∧
      c'.entries = Cache.update name (fun x => { x with place := .resident }) c.entries ∧
      c'.limit = c.limit ∧ c'.ledger.total ≤ c.ledger.total := by
  cacheStep h
  rename_i e found place
  obtain ⟨mem, rfl⟩ := Cache.find_some found
  have sums := Cache.sums_update inv.distinct mem .resident
  simp only [place, Cache.Place.charged, Cache.Place.leaving, ↓reduceIte, Bool.false_eq_true]
    at sums
  have pending := inv.pending
  exact ⟨e, mem, rfl, place, rfl, rfl, by simp only [Cache.Ledger.total]; omega⟩

/-- Unlinking removes one pending entry and gives its bytes back. -/
theorem unlink_shape {measure : Bytes → ι} {c c' : Cache.State ι} {name : ι} (inv : Cache.Inv c)
    (h : Cache.apply measure c (.unlink name) = some c') :
    ∃ e, Cache.find name c.entries = some e ∧ c'.entries = Cache.remove name c.entries ∧
      c'.limit = c.limit ∧ c'.ledger.total + e.size ≤ c.ledger.total := by
  cacheStep h
  rename_i e found place
  obtain ⟨mem, rfl⟩ := Cache.find_some found
  have sums := Cache.sums_remove inv.distinct mem
  simp only [place, Cache.Place.charged, Cache.Place.leaving, ↓reduceIte, Bool.false_eq_true]
    at sums
  have pending := inv.pending
  exact ⟨e, found, rfl, rfl, by simp only [Cache.Ledger.total]; omega⟩

/-- Dropping draining records only lowers the draining charge. -/
theorem drainingBytes_filter (keep : Nat × Nat → Bool) :
    ∀ ds : List (Nat × Nat), drainingBytes (ds.filter keep) ≤ drainingBytes ds
  | [] => Nat.le_refl _
  | d :: ds => by
    have ih := drainingBytes_filter keep ds
    simp only [List.filter_cons]
    split <;> simp only [drainingBytes] <;> omega

/-! ## The invariant holds -/

/-- Every accepted step keeps the invariant. -/
theorem inv_step {measure : Bytes → ι} {s t : State ι} {op : Op ι} (inv : Inv measure s)
    (h : apply measure s op = some t) : Inv measure t := by
  obtain ⟨sealer, cache, backed, handles, within⟩ := inv
  simp only [State.charge] at within
  cases op with
  | sealer op =>
    simp only [apply] at h
    split at h
    · simp at h
    · next running =>
      obtain ⟨fs, step, rfl⟩ := Option.map_eq_some_iff.mp h
      refine ⟨Seal.inv_step sealer step, cache, fun e mem place => ?_, fun x mem => ?_, within⟩
      · obtain ⟨i, f, name, file, body⟩ := backed e mem place
        obtain ⟨f', file', good⟩ := sealer _ _ name
        rw [file] at file'
        cases file'
        obtain ⟨g, after, _, content⟩ := Seal.good_stable step file good
        cases Seal.sealed_name_stable step name with
        | inl same => exact ⟨i, g, same, after, body.trans content.symm⟩
        | inr lost =>
          obtain ⟨_, _, garble, keep, rfl⟩ := lost
          simp [isCrash] at running
      · obtain ⟨f, file, good⟩ := handles x mem
        obtain ⟨g, after, good', _⟩ := Seal.good_stable step file good
        exact ⟨g, after, good'⟩
  | reserve id amount =>
    simp only [apply] at h
    split at h
    · next fits =>
      obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
      obtain ⟨entries, limit, total⟩ := reserve_shape step
      refine ⟨sealer, Cache.inv_step cache step, fun e mem => backed e (entries ▸ mem), handles, ?_⟩
      simp only [State.charge] at fits ⊢
      omega
    · simp at h
  | cache op =>
    simp only [apply] at h
    split at h
    · next isQuiet =>
      obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
      obtain ⟨entries, limit, total⟩ := quiet_shape isQuiet step
      refine ⟨sealer, Cache.inv_step cache step, fun e mem => backed e (entries ▸ mem), handles, ?_⟩
      simp only [State.charge]
      omega
    · simp at h
  | record reservation name =>
    simp only [apply] at h
    split at h
    · next i sealed =>
      split at h
      · next f file =>
        split at h
        · obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
          obtain ⟨entries, limit, total⟩ := admit_shape cache step
          refine ⟨sealer, Cache.inv_step cache step, fun e mem place => ?_, handles, ?_⟩
          · rw [entries] at mem
            cases List.mem_cons.mp mem with
            | inl new => exact new ▸ ⟨i, f, sealed, file, rfl⟩
            | inr old => exact backed e old place
          · simp only [State.charge]
            omega
        · simp at h
      · simp at h
    · simp at h
  | «open» handle lease name =>
    simp only [apply] at h
    split at h
    · next i sealed =>
      split at h
      · cases h
        refine ⟨sealer, cache, backed, fun x mem => ?_, within⟩
        cases List.mem_cons.mp mem with
        | inl new =>
          subst new
          exact sealer name i sealed
        | inr old => exact handles x old
      · simp at h
    · simp at h
  | close handle =>
    simp only [apply, Option.some.injEq] at h
    subst h
    refine ⟨sealer, cache, backed, fun x mem => handles x (List.mem_filter.mp mem).1, ?_⟩
    have fewer := drainingBytes_filter
      (fun d => (s.handles.filter fun h => h.id != handle).any fun h => h.inode == d.1) s.draining
    simp only [State.charge]
    omega
  | retire name =>
    obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
    obtain ⟨e, mem, rfl, resident, entries, limit, total⟩ := retire_shape cache step
    refine ⟨sealer, Cache.inv_step cache step, fun x member place => ?_, handles, ?_⟩
    · rw [entries] at member
      cases Cache.mem_update member with
      | inl old => exact backed x old place
      | inr changed =>
        obtain ⟨y, old, same, rfl⟩ := changed
        have := Cache.key_unique cache.distinct old mem same
        subst this
        exact backed y old (.inl resident)
    · simp only [State.charge]
      omega
  | restore name =>
    simp only [apply] at h
    split at h
    · next unrenamed =>
      obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
      obtain ⟨e, mem, rfl, pending, entries, limit, total⟩ := restore_shape cache step
      refine ⟨sealer, Cache.inv_step cache step, fun x member place => ?_, handles, ?_⟩
      · rw [entries] at member
        cases Cache.mem_update member with
        | inl old => exact backed x old place
        | inr changed =>
          obtain ⟨y, old, same, rfl⟩ := changed
          have := Cache.key_unique cache.distinct old mem same
          subst this
          exact backed y old (.inr ⟨pending, unrenamed⟩)
      · simp only [State.charge]
        omega
    · simp at h
  | rename name =>
    simp only [apply] at h
    split at h
    · next i e sealed found =>
      split at h
      · next ok =>
        cases h
        obtain ⟨mem, rfl⟩ := Cache.find_some found
        refine ⟨fun n j named => ?_, cache, fun x member place => ?_, handles, within⟩
        · by_cases same : n = e.key
          · simp [same] at named
          · exact sealer n j (by simpa [same] using named)
        · by_cases same : x.key = e.key
          · have := Cache.key_unique cache.distinct member mem same
            subst this
            simp [ok.1] at place
          · obtain ⟨j, f, named, file, body⟩ := backed x member (by simpa [same] using place)
            exact ⟨j, f, by simp [same, named], file, body⟩
      · simp at h
    · simp at h
  | unlink name =>
    simp only [apply] at h
    split at h
    · next i e pendingName found =>
      obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
      obtain ⟨e', found', entries, limit, total⟩ := unlink_shape cache step
      rw [found] at found'
      cases found'
      refine ⟨sealer, Cache.inv_step cache step, fun x member place => ?_, handles, ?_⟩
      · rw [entries] at member
        obtain ⟨old, differ⟩ := List.mem_filter.mp member
        have differ : x.key ≠ name := by simpa using differ
        exact backed x old (by simpa [differ] using place)
      · simp only [State.charge]
        split
        · simp only [drainingBytes]
          omega
        · omega
    · simp at h

omit [DecidableEq ι] in
/-- The keys of entries rebuilt from a listing are a sublist of the listing. -/
theorem rebuilt_keys (g : ι → Option Bytes) :
    ∀ names : List ι,
      ((names.filterMap fun n => (g n).map fun body => (⟨n, body, .resident⟩ : Cache.Entry ι)).map
        (·.key)).Sublist names
  | [] => .slnil
  | n :: names => by
    have ih := rebuilt_keys g names
    cases found : g n <;> simp only [List.filterMap_cons, found, Option.map_none, Option.map_some,
      List.map_cons]
    · exact .cons _ ih
    · exact .cons_cons _ ih

/-- Recovery establishes the invariant from any state at all, given a
listing without repeats and the kernel's bound on what is on disk. -/
theorem recover_inv (measure : Bytes → ι) (names : List ι) (s : State ι) (distinct : names.Nodup)
    (quota : (recover measure names s).cache.ledger.total ≤ s.cache.limit) :
    Inv measure (recover measure names s) := by
  refine ⟨Recover.recoverFs_inv measure s.fs, ⟨rfl, rfl, rfl, quota, ?_, ?_⟩, ?_, ?_, ?_⟩
  · have keys := rebuilt_keys
      (fun n => ((Recover.recoverFs measure s.fs).sealed n).bind fun i =>
        ((Recover.recoverFs measure s.fs).inode i).map fun f => f.content) names
    refine distinct.sublist ?_
    simpa [recover, Option.map_bind, Function.comp_def] using keys
  · intro e mem place
    simp only [recover, List.mem_filterMap, Option.bind_eq_some_iff, Option.map_eq_some_iff] at mem
    obtain ⟨_, _, _, _, _, _, rfl⟩ := mem
    simp at place
  · intro e mem _
    simp only [recover, List.mem_filterMap, Option.bind_eq_some_iff, Option.map_eq_some_iff] at mem
    obtain ⟨n, _, i, named, f, file, rfl⟩ := mem
    exact ⟨i, f, named, file, rfl⟩
  · exact fun _ mem => by simp [recover] at mem
  · simpa [State.charge, recover, drainingBytes] using quota

/-- The empty system satisfies the invariant. -/
theorem empty_inv (measure : Bytes → ι) (limit grace : Nat) :
    Inv measure (State.empty limit grace : State ι) :=
  ⟨Seal.empty_inv measure, Cache.empty_inv limit grace,
    fun _ mem => by simp [State.empty, Cache.State.empty] at mem,
    fun _ mem => by simp [State.empty] at mem, Nat.zero_le _⟩

/-- The invariant holds in every state reachable by steps of the running
system and by crashes followed by recovery. -/
theorem reachable_inv {measure : Bytes → ι} {limit grace : Nat} {s : State ι}
    (reach : Star (Step measure) (State.empty limit grace) s) : Inv measure s := by
  refine Star.invariant (fun s t inv step => ?_) reach (empty_inv measure limit grace)
  cases step with
  | op op accepted => exact inv_step inv accepted
  | restart garble keep names crashed distinct quota =>
    exact recover_inv measure names _ distinct quota

/-! ## What the system promises -/

/-- Every entry the cache holds as a resident sealed file names a file in
`sealed/` that is verity-enabled, read-only, durable, and measures to the
entry's key; the entry's bytes are the file's, so its charge is the file's
measured size. -/
theorem resident_sealed_good {measure : Bytes → ι} {s : State ι} (inv : Inv measure s)
    {e : Cache.Entry ι} (mem : e ∈ s.cache.entries) (resident : e.place = .resident) :
    ∃ i f, s.fs.sealed e.key = some i ∧ s.fs.inode i = some f ∧ Seal.Good measure e.key f ∧
      e.size = f.content.length := by
  obtain ⟨i, f, named, file, body⟩ := inv.backed e mem (.inl resident)
  obtain ⟨f', file', good⟩ := inv.sealer _ _ named
  rw [file] at file'
  cases file'
  exact ⟨i, f, named, file, good, congrArg List.length body⟩

/-- The space bound of the pair: resident and quarantined bytes, open
reservations, pending deletes, and files still open after their unlink
together never exceed the limit. -/
theorem charge_within {measure : Bytes → ι} {s : State ι} (inv : Inv measure s) :
    s.cache.ledger.resident + s.cache.ledger.reserved + s.cache.ledger.pending +
      drainingBytes s.draining ≤ s.cache.limit :=
  inv.within

/-- A descriptor refers to a file whose content measures to the id it was
opened for, in every reachable state: before and after the entry is retired,
renamed, unlinked, or sealed again. -/
theorem handle_good {measure : Bytes → ι} {s : State ι} (inv : Inv measure s) {h : Handle ι}
    (mem : h ∈ s.handles) :
    ∃ f, s.fs.inode h.inode = some f ∧ measure f.content = h.name ∧ f.verity = true :=
  (inv.handles h mem).imp fun _ held => ⟨held.1, held.2.2.2.2.2, held.2.1⟩

/-- No step of the running system takes a descriptor from its reader except
the reader's own close. Evicting the entry does not: the name goes, the file
stays until the descriptor closes. -/
theorem handle_kept {measure : Bytes → ι} {s t : State ι} {op : Op ι} {h : Handle ι}
    (step : apply measure s op = some t) (mem : h ∈ s.handles) :
    h ∈ t.handles ∨ op = .close h.id := by
  cases op with
  | close handle =>
    simp only [apply, Option.some.injEq] at step
    subst step
    by_cases mine : h.id = handle
    · exact .inr (mine ▸ rfl)
    · exact .inl (List.mem_filter.mpr ⟨mem, by simpa using mine⟩)
  | «open» handle lease name =>
    simp only [apply] at step
    repeat' split at step
    all_goals first | (cases step; exact .inl (List.mem_cons_of_mem _ mem)) | simp at step
  | _ =>
    simp only [apply] at step
    repeat' split at step
    all_goals first
      | (obtain ⟨_, _, rfl⟩ := Option.map_eq_some_iff.mp step; exact .inl mem)
      | (cases step; exact .inl mem)
      | simp at step

/-- Only the sealer adds a name to `sealed/`. A name there with no entry is
therefore one the sealer linked and the cache has not recorded yet, and
`Op.record` or recovery adopts it. -/
theorem sealed_origin {measure : Bytes → ι} {s t : State ι} {op : Op ι} {n : ι} {i : Nat}
    (step : apply measure s op = some t) (named : t.fs.sealed n = some i) :
    s.fs.sealed n = some i ∨ ∃ sealerOp, op = .sealer sealerOp := by
  cases op with
  | sealer op => exact .inr ⟨op, rfl⟩
  | rename name =>
    simp only [apply] at step
    repeat' split at step
    all_goals first | cases step | simp at step
    dsimp only at named
    split at named
    · simp at named
    · exact .inl named
  | _ =>
    simp only [apply] at step
    repeat' split at step
    all_goals first
      | (obtain ⟨_, _, rfl⟩ := Option.map_eq_some_iff.mp step; exact .inl named)
      | (cases step; exact .inl named)
      | simp at step

/-- After recovery every name in `sealed/` that the listing covered has a
resident entry: a file sealed but not yet recorded when the crash came is
adopted, and a name that failed its check is gone from `sealed/`. -/
theorem recover_adopts {measure : Bytes → ι} {names : List ι} {s : State ι} {n : ι} {i : Nat}
    (listed : n ∈ names) (named : (recover measure names s).fs.sealed n = some i) :
    ∃ e ∈ (recover measure names s).cache.entries, e.key = n ∧ e.place = .resident := by
  obtain ⟨f, file, _⟩ := Recover.recoverFs_inv measure s.fs n i named
  exact ⟨⟨n, f.content, .resident⟩,
    List.mem_filterMap.mpr ⟨n, listed, by simp [recover] at named file ⊢; simp [named, file]⟩,
    rfl, rfl⟩

/-! ## Reassembly policy -/

/-- How a reader reaches a file's bytes. -/
inductive Access where
  /-- Through a mount, which needs one descriptor for the whole file. -/
  | mount
  /-- By asking the cache for ranges, which it serves from chunk bodies. -/
  | ranges
  deriving DecidableEq, Repr

/-- Whether an open seals the file if it is not sealed yet: the first open
through a mount does, and nothing else does. -/
def sealsOnOpen : Access → Bool
  | .mount => true
  | .ranges => false

/-- Whether a chunk is covered: some resident sealed file was assembled from
it. `chunksOf` gives the chunks of a file's content id, from its manifest. -/
def covered {χ : Type} [DecidableEq χ] (chunksOf : ι → List χ) (s : State ι) (chunk : χ) : Bool :=
  s.cache.entries.any fun e => e.place == .resident && (chunksOf e.key).contains chunk

/-- A covered chunk can be served without its own body: a file that lists it
is in `sealed/`, good, and resident. Evicting the chunk body loses nothing
that is not still on this machine. -/
theorem covered_served {χ : Type} [DecidableEq χ] {measure : Bytes → ι} {s : State ι}
    (inv : Inv measure s) {chunksOf : ι → List χ} {chunk : χ}
    (h : covered chunksOf s chunk = true) :
    ∃ n i f, chunk ∈ chunksOf n ∧ s.fs.sealed n = some i ∧ s.fs.inode i = some f ∧
      Seal.Good measure n f := by
  simp only [covered, List.any_eq_true, Bool.and_eq_true, beq_iff_eq, List.contains_iff_mem] at h
  obtain ⟨e, mem, resident, listed⟩ := h
  obtain ⟨i, f, named, file, good, _⟩ := resident_sealed_good inv mem resident
  exact ⟨e.key, i, f, listed, named, file, good⟩

end Terrane.Host.System
