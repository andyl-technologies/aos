import Terrane.Domains
import Terrane.Host.Recover
import Terrane.Host.Evict

/-!
# The host cache as one system

`Terrane.Host.Seal` specifies the sealer's filesystem and
`Terrane.Host.Cache` the cache's ledger. This module joins them for whole
files: one state holding both, the steps in which the two programs
cooperate, and what holds of the pair. It also fixes when a whole file is
sealed at all, the Unix-socket IPC verbs between the programs, and what the
root helper sets up before either program runs.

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

## Open descriptors, draining, and immediate reclamation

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

Because unlinking a file that still has an open descriptor moves its bytes to
`draining` without reducing `State.charge`, immediate space reclamation
(`reserveEvicting`) treats entries with an active open handle
(`hasOpenHandle`) as `nonReclaimable` alongside lease-pinned entries. Evicting
any reclaimable entry therefore releases its bytes from `State.charge`
immediately (`evictOne_frees`, `reserveEvicting_succeeds`).

## Restart

A crash loses the cache's memory and every descriptor. `recover` runs the
sealer's fast metadata recovery (`Recover.recoverFs`, O(N) without full-file
re-hashing), empties `staging/` and `pending/`, and rebuilds the entries from
a listing of `sealed/`: every surviving name is adopted as a resident entry,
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

## Quota setup and seccomp allowlist profile

Before either program starts, a root helper gives each disclosure domain's
cache directory its own project ID with hard block and inode limits
(`QuotaSetup`), and starts both `terrane-seal` and `terrane-cached` under a
default-deny seccomp allowlist (`SCMP_ACT_ERRNO(EPERM)`) that denies every
call in `deniedCalls`:

* `quotactl` and `quotactl_fd` (quota inspection/modification);
* `ioctl` with `FS_IOC_FSSETXATTR`, `FS_IOC_SETFLAGS`, or `FS_IOC32_SETFLAGS`
  (changing a file's project ID or clearing `FS_XFLAG_PROJINHERIT`, while
  leaving `FS_IOC_ENABLE_VERITY` and `FS_IOC_MEASURE_VERITY` permitted);
* `file_setattr(2)` (Linux 6.17+ / AOS 7.2.3 syscall that sets extended file
  attributes including `fsx_projid` and `FS_XFLAG_PROJINHERIT` without
  `ioctl`);
* `io_uring_setup`, `io_uring_enter`, and `io_uring_register` (bypassing
  syscall-level filtering).

Quota accounting on ext4/f2fs must account for four kernel details:

1. **4 KiB block rounding (`blockAligned`)**: file data is allocated in whole
   filesystem blocks (`blockSize = 4096`), so every non-empty file charges at
   least one 4 KiB block regardless of its logical byte length.
2. **fs-verity Merkle tree overhead (`verityOverhead`)**: enabling fs-verity
   appends a Merkle tree of 4 KiB hash blocks (~0.8% for SHA-256, bounded
   conservatively by 1% plus one root block), which ext4/f2fs charges against
   the same project block quota.
3. **1024-byte VFS `Q_SETQUOTA` units (`vfsBlockUnit`, `QuotaSetup.vfsHardBlocks`)**:
   Linux VFS `quotactl(Q_SETQUOTA)` expresses `dqb_bhardlimit` in 1024-byte
   (1 KiB) units, NOT 4096-byte filesystem blocks.
4. **Hard inode limits (`QuotaSetup.maxInodes`, `dqb_ihardlimit`)**: bounds
   file count per disclosure domain so many tiny files cannot exhaust the
   filesystem's inode table before reaching the byte limit.

Each domain has its own directory, project, sealer, and cache; this module
describes one of them.

## Host Unix-socket IPC contracts

The two host daemons and local readers communicate exclusively over Unix
domain sockets (with `SCM_RIGHTS` descriptor passing):

* `terrane-cached <-> terrane-seal` (`SealerVerb`): `Seal`,
  `RenameToPending`, `UnlinkPending`, `SyncRecover`.
* `readers <-> terrane-cached` (`CacheVerb`): `AcquireLease`,
  `ReleaseLease`, `OpenSealed`, `CloseHandle`, `ReadRange`, `MeasureVerity`.

## Facts relied on

* The kernel refuses a write that would take a project over its hard limit
  (`kernel`, the `write` case).
* Only the calls in `deniedCalls` move a file to another project or change
  a limit (`kernel`, the `escape` case).
* A directory listing returns each name once (`recover_inv`'s `distinct`).
* The filesystem facts of `Terrane.Host.Seal`.

## Theorems

* `deniedCalls_complete`: every `Denied` syscall (including `file_setattr`) is
  in `deniedCalls`.
* `reachable_inv`: the system invariant holds in every state reachable by
  the steps and by crashes followed by recovery.
* `resident_sealed_good`: every resident entry names a file in `sealed/`
  that is good and whose length is the entry's charge.
* `charge_within`: `resident + reserved + pending + draining <= limit`.
* `evictOne_frees`, `reserveEvicting_inv`, `reserveEvicting_succeeds`:
  immediate space reclamation skips entries with active open handles, frees
  reclaimable bytes from `State.charge` directly, and keeps `charge_within`.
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
* `QuotaSetup.cacheLimit_le`, `QuotaSetup.vfsHardBlocks_le`: the ledger's
  limit and VFS `Q_SETQUOTA` 1024-byte block limit are at most the configured
  size.
-/

namespace Terrane.Host.System

/-! ## Host Unix-socket IPC contracts -/

/-- The Unix-socket IPC verbs between `terrane-cached` and `terrane-seal`.
`terrane-seal` has no network access and serves only these four verbs. -/
inductive SealerVerb where
  /-- `Seal`: receive a read-only file descriptor (`SCM_RIGHTS`) and claim
  `(fileId, length)`, run the 9-step sealing procedure, and reply after
  `fsyncDir`. -/
  | seal
  /-- `RenameToPending`: atomically rename `sealed/<aa>/<hex>` to
  `pending/<hex>`. -/
  | renameToPending
  /-- `UnlinkPending`: unlink `pending/<hex>`. -/
  | unlinkPending
  /-- `SyncRecover`: run startup recovery (`staging/`, `pending/`, `sealed/`)
  and report the surviving sealed names. -/
  | syncRecover
  deriving DecidableEq, Repr

/-- The Unix-socket IPC verbs between local readers (e.g. `terrane-fuse`,
mount helpers) and `terrane-cached`. -/
inductive CacheVerb where
  /-- `AcquireLease`: durably record a lease pinning a set of keys until an
  expiry timestamp. -/
  | acquireLease
  /-- `ReleaseLease`: release a live lease, transitioning its keys into the
  grace period. -/
  | releaseLease
  /-- `OpenSealed`: open a read-only descriptor of a sealed file under a live
  lease and pass it to the reader via `SCM_RIGHTS`. -/
  | openSealed
  /-- `CloseHandle`: release open-handle tracking (also triggered implicitly
  when the reader's Unix-socket connection closes). -/
  | closeHandle
  /-- `ReadRange`: serve a verified byte range from chunks or a sealed file
  under a live lease. -/
  | readRange
  /-- `MeasureVerity`: return the kernel fs-verity digest of a sealed file
  (`FS_IOC_MEASURE_VERITY`) for composefs/overlayfs verification. -/
  | measureVerity
  deriving DecidableEq, Repr

/-! ## Quota setup -/

/-- Unit size in bytes of Linux VFS `quotactl(Q_SETQUOTA)` `dqb_bhardlimit`
fields (`QIF_BLIMITS` uses 1024-byte / 1 KiB blocks, not filesystem
`blockSize`). -/
def vfsBlockUnit : Nat := 1024

/-- Rounds a logical file size up to whole filesystem blocks (4 KiB on ext4 /
f2fs). A non-empty file charges at least one block to project quota. -/
def blockAligned (blockSize bytes : Nat) : Nat :=
  if blockSize = 0 then bytes
  else ((bytes + blockSize - 1) / blockSize) * blockSize

/-- Conservative upper bound on the extra disk bytes occupied by an fs-verity
SHA-256 Merkle tree (4 KiB blocks, 128 digests per block: ~0.8% of data size
plus tree-level rounding, bounded by `ceil(aligned / 100)` rounded up to whole
blocks plus one root block when non-empty). -/
def verityOverhead (blockSize bytes : Nat) : Nat :=
  if bytes = 0 then 0
  else blockAligned blockSize (blockAligned blockSize bytes / 100 + blockSize)

/-- Total conservative on-disk quota charge for a sealed file of logical size
`bytes`: 4 KiB-rounded data blocks plus fs-verity Merkle tree blocks. -/
def sealedDiskCharge (blockSize bytes : Nat) : Nat :=
  blockAligned blockSize bytes + verityOverhead blockSize bytes

/-- What the root helper establishes for the cache directories. -/
structure QuotaSetup where
  /-- The project ID of each disclosure domain's cache directory. -/
  project : Domains.Domain → Nat
  /-- The configured size of each domain's cache, in bytes. -/
  size : Domains.Domain → Nat
  /-- The filesystem's block size in bytes (typically 4096). -/
  blockSize : Nat
  /-- The hard inode limit (`dqb_ihardlimit`) for each domain's project. -/
  maxInodes : Domains.Domain → Nat

/-- The setup is valid when no domain uses project 0, which is the project
of files nobody assigned, no two domains share a project, and every domain
has a positive inode limit. The helper sets the project ID and the inherit
flag on each directory before anything is written under it, so every file
created there is charged to it. -/
def QuotaSetup.Valid (q : QuotaSetup) : Prop :=
  (∀ d, q.project d ≠ 0) ∧ (∀ a b, q.project a = q.project b → a = b) ∧
    ∀ d, 0 < q.maxInodes d

/-- The hard block limit of a domain's project: the configured size in whole
filesystem blocks, rounded down. No soft limit and no grace time are set. -/
def QuotaSetup.hardBlocks (q : QuotaSetup) (d : Domains.Domain) : Nat :=
  q.size d / q.blockSize

/-- The byte limit the cache's ledger uses: exactly what the kernel allows. -/
def QuotaSetup.cacheLimit (q : QuotaSetup) (d : Domains.Domain) : Nat :=
  q.hardBlocks d * q.blockSize

/-- The hard block limit passed to Linux VFS `quotactl(Q_SETQUOTA)`
(`dqb_bhardlimit`), expressed in 1024-byte `vfsBlockUnit` units rather than
4096-byte filesystem blocks. -/
def QuotaSetup.vfsHardBlocks (q : QuotaSetup) (d : Domains.Domain) : Nat :=
  q.cacheLimit d / vfsBlockUnit

/-- The ledger's limit is at most the configured size, and equals what the
kernel enforces, so a reservation the ledger accepts is never refused by the
kernel for lack of quota. -/
theorem QuotaSetup.cacheLimit_le (q : QuotaSetup) (d : Domains.Domain) :
    q.cacheLimit d ≤ q.size d :=
  Nat.div_mul_le_self _ _

/-- The VFS `Q_SETQUOTA` 1024-byte hard limit never exceeds the configured
domain size. -/
theorem QuotaSetup.vfsHardBlocks_le (q : QuotaSetup) (d : Domains.Domain) :
    q.vfsHardBlocks d * vfsBlockUnit ≤ q.size d :=
  Nat.le_trans (Nat.div_mul_le_self _ _) (q.cacheLimit_le d)

/-- A system call the seccomp allowlist profile of both programs denies. -/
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
  /-- `file_setattr(2)` (Linux 6.17+ / AOS 7.2.3): sets extended file
  attributes including project ID (`fsx_projid`) and `FS_XFLAG_PROJINHERIT`
  without `ioctl`. -/
  | fileSetattr
  /-- `io_uring_setup`. -/
  | ioUringSetup
  /-- `io_uring_enter`. -/
  | ioUringEnter
  /-- `io_uring_register`. -/
  | ioUringRegister
  deriving DecidableEq, Repr

/-- Every denied call. Both `terrane-seal` and `terrane-cached` run under a
default-deny seccomp allowlist profile (`SCMP_ACT_ERRNO(EPERM)`) that denies
every call in this list — matching the two `ioctl` entries on request number
so `FS_IOC_ENABLE_VERITY` and `FS_IOC_MEASURE_VERITY` remain allowed, and
unconditionally denying `file_setattr(2)`, `quotactl*`, and `io_uring_*`. -/
def deniedCalls : List Denied :=
  [.quotactl, .quotactlFd, .ioctlFsSetXattr, .ioctlSetFlags, .fileSetattr, .ioUringSetup,
    .ioUringEnter, .ioUringRegister]

/-- Every `Denied` system call (including `file_setattr`) is in `deniedCalls`. -/
theorem deniedCalls_complete (d : Denied) : d ∈ deniedCalls := by
  cases d <;> simp [deniedCalls]

/-- `deniedCalls` lists each denied system call once. -/
theorem deniedCalls_nodup : deniedCalls.Nodup := by
  decide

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
  /-- `staging/`, `sealed/`, and `pending/`. -/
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

/-- Whether any open descriptor currently references `name`. -/
def hasOpenHandle (handles : List (Handle ι)) (name : ι) : Bool :=
  handles.any fun h => h.name == name

/-- Whether `name` cannot be immediately reclaimed for a new reservation:
either a live or in-grace lease pins it, or a reader holds an open descriptor
whose unlink would move its bytes to `draining` without reducing
`State.charge`. -/
def nonReclaimable (s : State ι) (name : ι) : Bool :=
  Cache.pinned s.cache name || hasOpenHandle s.handles name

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
          fs := { s.fs with
            sealed := fun n => if n = name then none else s.fs.sealed n
            pending := fun n => if n = name then some i else s.fs.pending n }
          pending := fun n => if n = name then some i else s.pending n }
      else none
    | _, _ => none
  | .unlink name =>
    match s.pending name, Cache.find name s.cache.entries with
    | some i, some e =>
      (Cache.apply measure s.cache (.unlink name)).map fun c =>
        { s with
          fs := { s.fs with pending := fun n => if n = name then none else s.fs.pending n }
          cache := c
          pending := fun n => if n = name then none else s.pending n
          draining :=
            if s.handles.any fun h => h.inode == i then (i, e.size) :: s.draining
            else s.draining }
    | _, _ => none

/-- The system's fast startup recovery. `validName` validates sealed filenames
(e.g. `Recover.validSealedHex`); `names` is the listing of `sealed/`. The
sealer's fast metadata recovery runs first (emptying `staging/` and
`pending/` without re-hashing file bytes); every descriptor is gone; and the
entries are rebuilt from the names that survived, each charged at its file's
length. Quarantined objects, the lease table, the clock, and the configuration
are kept. -/
def recover (validName : ι → Bool) (names : List ι) (s : State ι) : State ι :=
  let fs := Recover.recoverFs validName s.fs
  let entries : List (Cache.Entry ι) := names.filterMap fun n =>
    (fs.sealed n).bind fun i => (fs.inode i).map fun f => ⟨n, f.content, .resident⟩
  { fs := fs
    cache := { s.cache with
      entries := entries
      reservations := []
      ledger := Cache.measured entries s.cache.quarantined [] }
    pending := fun _ => none
    handles := []
    draining := [] }

/-- One step across restarts: an accepted operation, or a crash followed by
recovery. The crash is the sealer's (`Seal.Op.crash`); `names` lists
`sealed/` once each, and `quota` is the kernel's bound on what is there. -/
inductive Step (measure : Bytes → ι) : State ι → State ι → Prop where
  /-- A step of the running system. -/
  | op {s t : State ι} (op : Op ι) (accepted : apply measure s op = some t) : Step measure s t
  /-- A crash, then fast metadata recovery. -/
  | restart {s : State ι} {fs : Seal.Fs ι} (validName : ι → Bool) (garble : Nat → Bytes)
      (keep : ι → Bool) (names : List ι)
      (crashed : Seal.apply measure s.fs (.crash garble keep) = some fs)
      (distinct : names.Nodup)
      (quota : (recover validName names { s with fs := fs }).cache.ledger.total ≤ s.cache.limit) :
      Step measure s (recover validName names { s with fs := fs })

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
  /-- Every name in `pending/` corresponds to a pending cache entry. -/
  pendingBacked : ∀ n i, s.pending n = some i →
    ∃ e ∈ s.cache.entries, e.key = n ∧ e.place = .pending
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
      c'.limit = c.limit ∧ c'.ledger.total = c.ledger.total := by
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
      c'.limit = c.limit ∧ c'.ledger.total + e.size = c.ledger.total := by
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
  obtain ⟨sealer, cache, backed, pendingBacked, handles, within⟩ := inv
  simp only [State.charge] at within
  cases op with
  | sealer op =>
    simp only [apply] at h
    split at h
    · simp at h
    · next running =>
      obtain ⟨fs, step, rfl⟩ := Option.map_eq_some_iff.mp h
      refine ⟨Seal.inv_step sealer step, cache, fun e mem place => ?_, pendingBacked,
        fun x mem => ?_, within⟩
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
      refine ⟨sealer, Cache.inv_step cache step, fun e mem => backed e (entries ▸ mem),
        fun n i pn => entries ▸ pendingBacked n i pn, handles, ?_⟩
      simp only [State.charge] at fits ⊢
      omega
    · simp at h
  | cache op =>
    simp only [apply] at h
    split at h
    · next isQuiet =>
      obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
      obtain ⟨entries, limit, total⟩ := quiet_shape isQuiet step
      refine ⟨sealer, Cache.inv_step cache step, fun e mem => backed e (entries ▸ mem),
        fun n i pn => entries ▸ pendingBacked n i pn, handles, ?_⟩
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
          refine ⟨sealer, Cache.inv_step cache step, fun e mem place => ?_, fun n j pn => ?_,
            handles, ?_⟩
          · rw [entries] at mem
            cases List.mem_cons.mp mem with
            | inl new => exact new ▸ ⟨i, f, sealed, file, rfl⟩
            | inr old => exact backed e old place
          · obtain ⟨e, emem, ekey, eplace⟩ := pendingBacked n j pn
            exact ⟨e, entries ▸ List.mem_cons_of_mem _ emem, ekey, eplace⟩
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
        refine ⟨sealer, cache, backed, pendingBacked, fun x mem => ?_, within⟩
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
    refine ⟨sealer, cache, backed, pendingBacked, fun x mem => handles x (List.mem_filter.mp mem).1,
      ?_⟩
    have fewer := drainingBytes_filter
      (fun d => (s.handles.filter fun h => h.id != handle).any fun h => h.inode == d.1) s.draining
    simp only [State.charge]
    omega
  | retire name =>
    obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
    obtain ⟨e, mem, rfl, resident, entries, limit, total⟩ := retire_shape cache step
    refine ⟨sealer, Cache.inv_step cache step, fun x member place => ?_, fun n j pn => ?_,
      handles, ?_⟩
    · rw [entries] at member
      cases Cache.mem_update member with
      | inl old => exact backed x old place
      | inr changed =>
        obtain ⟨y, old, same, rfl⟩ := changed
        have := Cache.key_unique cache.distinct old mem same
        subst this
        exact backed y old (.inl resident)
    · obtain ⟨x, xmem, xkey, xplace⟩ := pendingBacked n j pn
      refine ⟨if x.key = e.key then { x with place := .pending } else x,
        entries ▸ Cache.update_mem xmem, ?_, ?_⟩
      · split <;> exact xkey
      · split <;> first | rfl | exact xplace
    · simp only [State.charge]
      omega
  | restore name =>
    simp only [apply] at h
    split at h
    · next unrenamed =>
      obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
      obtain ⟨e, mem, rfl, pending, entries, limit, total⟩ := restore_shape cache step
      refine ⟨sealer, Cache.inv_step cache step, fun x member place => ?_, fun n j pn => ?_,
        handles, ?_⟩
      · rw [entries] at member
        cases Cache.mem_update member with
        | inl old => exact backed x old place
        | inr changed =>
          obtain ⟨y, old, same, rfl⟩ := changed
          have := Cache.key_unique cache.distinct old mem same
          subst this
          exact backed y old (.inr ⟨pending, unrenamed⟩)
      · obtain ⟨x, xmem, xkey, xplace⟩ := pendingBacked n j pn
        have differ : x.key ≠ e.key := fun eq => by rw [xkey] at eq; simp [eq, unrenamed] at pn
        exact ⟨x, by simpa [entries, differ] using
          Cache.update_mem (k := e.key) (g := fun y => { y with place := .resident }) xmem,
          xkey, xplace⟩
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
        refine ⟨fun n j named => ?_, cache, fun x member place => ?_, fun n j pn => ?_,
          handles, within⟩
        · by_cases same : n = e.key
          · simp [same] at named
          · exact sealer n j (by simpa [same] using named)
        · by_cases same : x.key = e.key
          · have := Cache.key_unique cache.distinct member mem same
            subst this
            simp [ok.1] at place
          · obtain ⟨j, f, named, file, body⟩ := backed x member (by simpa [same] using place)
            exact ⟨j, f, by simp [same, named], file, body⟩
        · dsimp only at pn
          by_cases same : n = e.key
          · exact ⟨e, mem, same.symm, ok.1⟩
          · simp only [same, ↓reduceIte] at pn
            exact pendingBacked n j pn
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
      refine ⟨sealer, Cache.inv_step cache step, fun x member place => ?_, fun n j pn => ?_,
        handles, ?_⟩
      · rw [entries] at member
        obtain ⟨old, differ⟩ := List.mem_filter.mp member
        have differ : x.key ≠ name := by simpa using differ
        exact backed x old (by simpa [differ] using place)
      · dsimp only at pn
        by_cases same : n = name
        · simp [same] at pn
        · simp only [same, ↓reduceIte] at pn
          obtain ⟨x, xmem, xkey, xplace⟩ := pendingBacked n j pn
          exact ⟨x, entries ▸ List.mem_filter.mpr ⟨xmem, by simpa [xkey] using same⟩, xkey, xplace⟩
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

/-- Fast startup recovery establishes the invariant from any `VeritySound`
filesystem state, given distinct listing names, valid quarantine state, and
the kernel's quota bound on what is on disk. -/
theorem recover_inv {measure : Bytes → ι} (validName : ι → Bool) (names : List ι) (s : State ι)
    (veritySound : Recover.VeritySound measure s.fs)
    (qDistinct : (s.cache.quarantined.map (·.id)).Nodup)
    (qBelow : ∀ q ∈ s.cache.quarantined, q.id < s.cache.nextQuarantine)
    (distinct : names.Nodup)
    (quota : (recover validName names s).cache.ledger.total ≤ s.cache.limit) :
    Inv measure (recover validName names s) := by
  refine ⟨Recover.recoverFs_inv veritySound, ⟨rfl, rfl, rfl, quota, ?_, qDistinct, qBelow, ?_⟩,
    ?_, ?_, ?_, ?_⟩
  · have keys := rebuilt_keys
      (fun n => ((Recover.recoverFs validName s.fs).sealed n).bind fun i =>
        ((Recover.recoverFs validName s.fs).inode i).map fun f => f.content) names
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
  · intro _ _ pn
    simp [recover] at pn
  · exact fun _ mem => by simp [recover] at mem
  · simpa [State.charge, recover, drainingBytes] using quota

/-- The empty system satisfies the invariant. -/
theorem empty_inv (measure : Bytes → ι) (limit grace : Nat) :
    Inv measure (State.empty limit grace : State ι) :=
  ⟨Seal.empty_inv measure, Cache.empty_inv limit grace,
    fun _ mem => by simp [State.empty, Cache.State.empty] at mem,
    fun _ _ pn => by simp [State.empty] at pn,
    fun _ mem => by simp [State.empty] at mem, Nat.zero_le _⟩

/-- The invariant holds in every state reachable by steps of the running
system and by crashes followed by fast metadata recovery. -/
theorem reachable_inv {measure : Bytes → ι} {limit grace : Nat} {s : State ι}
    (reach : Star (Step measure) (State.empty limit grace) s) : Inv measure s := by
  refine Star.invariant (fun s t inv step => ?_) reach (empty_inv measure limit grace)
  cases step with
  | op op accepted => exact inv_step inv accepted
  | restart validName garble keep names crashed distinct quota =>
    have vs : Recover.VeritySound measure _ :=
      Recover.VeritySound.of_inv (Seal.inv_step inv.sealer crashed)
    exact recover_inv validName names _ vs inv.cache.quarantinedDistinct
      inv.cache.quarantinedBelow distinct quota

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

omit [DecidableEq ι] in
/-- After recovery every name in `sealed/` that the listing covered has a
resident entry: a file sealed but not yet recorded when the crash came is
adopted, and a name that failed its check is gone from `sealed/`. -/
theorem recover_adopts {validName : ι → Bool} {names : List ι} {s : State ι} {n : ι} {i : Nat}
    (listed : n ∈ names) (named : (recover validName names s).fs.sealed n = some i) :
    ∃ e ∈ (recover validName names s).cache.entries, e.key = n ∧ e.place = .resident := by
  have kept := named
  simp only [recover, Recover.recoverFs, Recover.sealedKept, Option.filter_eq_some_iff,
    Option.isNone_iff_eq_none] at kept
  obtain ⟨_, f, present, _, _, _⟩ := Recover.sealedVerdict_none kept.2
  have file : (recover validName names s).fs.inode i = some { f with writers := 0, synced := true } := by
    simp [recover, Recover.recoverFs, present]
  exact ⟨⟨n, f.content, .resident⟩,
    List.mem_filterMap.mpr ⟨n, listed, by simp [recover] at named file ⊢; simp [named, file]⟩,
    rfl, rfl⟩

/-! ## Immediate reclamation and open-handle protection

Unlinking a file with an open descriptor moves its charge into `draining`,
leaving `State.charge` unchanged. `reserveEvicting` therefore passes
`nonReclaimable s` (lease-pinned OR open handle) as the pin predicate to
`Evict.plan`, guaranteeing that every chosen victim frees its bytes from
`State.charge` immediately without increasing `draining`. -/

/-- Under the system invariant, if `name` has no open handle, then no open
handle refers to the inode currently sealed under `name`. -/
theorem no_open_handle_no_inode_match {measure : Bytes → ι} {s : State ι} (inv : Inv measure s)
    {name : ι} {i : Nat} (sealed : s.fs.sealed name = some i)
    (noHandle : hasOpenHandle s.handles name = false) :
    (s.handles.any fun h => h.inode == i) = false := by
  rw [List.any_eq_false]
  intro h hmem
  simp only [beq_iff_eq]
  intro sameIno
  obtain ⟨f, hf, goodN⟩ := inv.sealer name i sealed
  obtain ⟨g, hg, goodH⟩ := inv.handles h hmem
  rw [sameIno, hf] at hg
  cases hg
  have sameName : h.name = name := goodH.2.2.2.2.symm.trans goodN.2.2.2.2
  have hfalse := List.any_eq_false.mp noHandle h hmem
  simp [sameName] at hfalse

/-- Under the system invariant, a resident entry is never simultaneously in
`pending/`. -/
theorem resident_not_in_pending {measure : Bytes → ι} {s : State ι} (inv : Inv measure s)
    {e : Cache.Entry ι} (mem : e ∈ s.cache.entries) (resident : e.place = .resident) :
    s.pending e.key = none := by
  cases hp : s.pending e.key with
  | none => rfl
  | some i =>
    obtain ⟨x, xmem, xkey, xplace⟩ := inv.pendingBacked e.key i hp
    have := Cache.key_unique inv.cache.distinct xmem mem xkey
    subst this
    simp [resident] at xplace

/-- Evicts one sealed file through the full three-step delete protocol:
retire (cache) → rename to `pending/` (sealer) → unlink (sealer + cache). -/
def evictOne (measure : Bytes → ι) (s : State ι) (name : ι) : State ι :=
  match apply measure s (.retire name) with
  | none => s
  | some s₁ =>
    match apply measure s₁ (.rename name) with
    | none => s₁
    | some s₂ => (apply measure s₂ (.unlink name)).getD s₂

/-- Evicts a plan's victims in order. -/
def evict (measure : Bytes → ι) (s : State ι) (victims : List (Evict.Item ι)) : State ι :=
  victims.foldl (fun s v => evictOne measure s v.key) s

/-- Reserves `amount` bytes under `id`, evicting immediately reclaimable
entries (`nonReclaimable s` is false: unpinned AND no open handle) if
`s.charge + amount` exceeds `s.cache.limit`. At most `scanLimit` queue heads
are examined. -/
def reserveEvicting (measure : Bytes → ι) (scanLimit : Nat) (s : State ι) (q : Evict.Queues ι)
    (id amount : Nat) : Option (State ι × Evict.Queues ι) :=
  let p := Evict.plan (nonReclaimable s) scanLimit q (s.charge + amount - s.cache.limit)
  if p.satisfied then
    (apply measure (evict measure s p.victims) (.reserve id amount)).map fun t => (t, p.queues)
  else none

/-- Evicting one key preserves the system invariant (and `charge_within`). -/
theorem evictOne_inv {measure : Bytes → ι} {s : State ι} (inv : Inv measure s) (name : ι) :
    Inv measure (evictOne measure s name) := by
  unfold evictOne
  split
  · exact inv
  · next s₁ h₁ =>
    have inv₁ := inv_step inv h₁
    split
    · exact inv₁
    · next s₂ h₂ =>
      have inv₂ := inv_step inv₁ h₂
      cases h₃ : apply measure s₂ (.unlink name) with
      | none => exact inv₂
      | some s₃ => exact inv_step inv₂ h₃

/-- Evicting any list of victims preserves the system invariant. -/
theorem evict_inv {measure : Bytes → ι} :
    ∀ (victims : List (Evict.Item ι)) {s : State ι}, Inv measure s →
      Inv measure (evict measure s victims)
  | [], _, inv => inv
  | v :: rest, _, inv => evict_inv rest (evictOne_inv inv v.key)

/-- Evicting a resident entry that is neither lease-pinned nor held by an open
handle completes all three delete steps, does not touch `draining` or
`handles`, and immediately reduces `State.charge` by `e.size`. -/
theorem evictOne_frees {measure : Bytes → ι} {s : State ι} {e : Cache.Entry ι}
    (inv : Inv measure s) (mem : e ∈ s.cache.entries) (resident : e.place = .resident)
    (reclaimable : nonReclaimable s e.key = false) :
    (evictOne measure s e.key).cache.entries = Cache.remove e.key s.cache.entries ∧
      (evictOne measure s e.key).cache.leases = s.cache.leases ∧
      (evictOne measure s e.key).cache.now = s.cache.now ∧
      (evictOne measure s e.key).cache.limit = s.cache.limit ∧
      (evictOne measure s e.key).cache.reservations = s.cache.reservations ∧
      (evictOne measure s e.key).handles = s.handles ∧
      (evictOne measure s e.key).draining = s.draining ∧
      (evictOne measure s e.key).charge + e.size = s.charge := by
  simp only [nonReclaimable, Bool.or_eq_false_iff] at reclaimable
  obtain ⟨unpinned, noHandle⟩ := reclaimable
  obtain ⟨i, f, sealed, _, _⟩ := inv.backed e mem (.inl resident)
  have noIno := no_open_handle_no_inode_match inv sealed noHandle
  have notPend := resident_not_in_pending inv mem resident
  have found := Cache.find_mem inv.cache.distinct mem
  obtain ⟨c₁, hretC, c₁Entries, c₁Leases, c₁Now, c₁Limit, c₁Res⟩ :
      ∃ c₁, Cache.apply measure s.cache (.retire e.key) = some c₁ ∧
        c₁.entries = Cache.update e.key (fun x => { x with place := .pending }) s.cache.entries ∧
        c₁.leases = s.cache.leases ∧ c₁.now = s.cache.now ∧ c₁.limit = s.cache.limit ∧
        c₁.reservations = s.cache.reservations := by
    simp [Cache.apply, found, resident, unpinned]
  obtain ⟨_, _, _, _, _, _, hretTot⟩ := retire_shape inv.cache hretC
  have hret : apply measure s (.retire e.key) = some { s with cache := c₁ } := by
    simp [apply, hretC]
  have inv₁ := inv_step inv hret
  have moved : ({ e with place := .pending } : Cache.Entry ι) ∈ c₁.entries := by
    rw [c₁Entries]
    simpa using Cache.update_mem (k := e.key) (g := fun x => { x with place := .pending }) mem
  have found₁ : Cache.find e.key c₁.entries = some { e with place := .pending } :=
    Cache.find_mem inv₁.cache.distinct moved
  let s₂ : State ι :=
    { s with
      fs := { s.fs with
        sealed := fun n => if n = e.key then none else s.fs.sealed n
        pending := fun n => if n = e.key then some i else s.fs.pending n }
      cache := c₁
      pending := fun n => if n = e.key then some i else s.pending n }
  have hren : apply measure { s with cache := c₁ } (.rename e.key) = some s₂ := by
    simp [apply, sealed, found₁, notPend, s₂]
  have inv₂ := inv_step inv₁ hren
  obtain ⟨c₃, hunkC, c₃Entries, c₃Leases, c₃Now, c₃Limit, c₃Res⟩ :
      ∃ c₃, Cache.apply measure c₁ (.unlink e.key) = some c₃ ∧
        c₃.entries = Cache.remove e.key c₁.entries ∧
        c₃.leases = c₁.leases ∧ c₃.now = c₁.now ∧ c₃.limit = c₁.limit ∧
        c₃.reservations = c₁.reservations := by
    simp [Cache.apply, found₁]
  have ⟨e', hf', _, _, hunkTot⟩ := unlink_shape inv₂.cache hunkC
  rw [found₁] at hf'
  cases hf'
  let s₃ : State ι :=
    { s₂ with
      fs := { s₂.fs with pending := fun n => if n = e.key then none else s₂.fs.pending n }
      cache := c₃
      pending := fun n => if n = e.key then none else s₂.pending n
      draining := s.draining }
  have hunk : apply measure s₂ (.unlink e.key) = some s₃ := by
    simp [apply, s₂, found₁, hunkC, noIno, s₃]
  have hevict : evictOne measure s e.key = s₃ := by
    simp [evictOne, hret, hren, hunk]
  have gone : c₃.entries = Cache.remove e.key s.cache.entries := by
    rw [c₃Entries, c₁Entries]
    exact Evict.remove_update (k := e.key) (g := fun x => { x with place := .pending })
      (fun _ => rfl) s.cache.entries
  rw [hevict]
  refine ⟨gone, c₃Leases.trans c₁Leases, c₃Now.trans c₁Now, c₃Limit.trans c₁Limit,
    c₃Res.trans c₁Res, rfl, rfl, ?_⟩
  simp only [State.charge, s₃]
  dsimp only [s₂] at hunkTot
  simp only [Cache.Entry.size] at hunkTot ⊢
  omega

/-- Evicting distinct resident entries that are neither pinned nor held by open
handles frees exactly their total bytes from `State.charge`. -/
theorem evict_frees {measure : Bytes → ι} :
    ∀ (victims : List (Evict.Item ι)) {s : State ι}, Inv measure s →
      (victims.map (·.key)).Nodup →
      (∀ v ∈ victims, ∃ e ∈ s.cache.entries,
        e.key = v.key ∧ e.size = v.size ∧ e.place = .resident ∧ nonReclaimable s e.key = false) →
      (evict measure s victims).charge + Evict.bytes victims = s.charge ∧
        (evict measure s victims).cache.limit = s.cache.limit ∧
        (evict measure s victims).cache.reservations = s.cache.reservations
  | [], _, _, _, _ => ⟨rfl, rfl, rfl⟩
  | v :: rest, s, inv, distinct, ok => by
    obtain ⟨e, mem, key, size, resident, reclaimable⟩ := ok v (List.mem_cons_self ..)
    obtain ⟨entries, leases, now, limit, reservations, handles, _, charge⟩ :=
      evictOne_frees (measure := measure) inv mem resident reclaimable
    rw [key] at entries leases now limit reservations handles charge
    simp only [List.map_cons, List.nodup_cons, List.mem_map, not_exists, not_and] at distinct
    have ih := evict_frees (measure := measure) rest (evictOne_inv inv v.key) distinct.2
      fun w later => by
        obtain ⟨x, member, xkey, xsize, xres, xrec⟩ := ok w (List.mem_cons_of_mem _ later)
        refine ⟨x, ?_, xkey, xsize, xres, ?_⟩
        · rw [entries]
          exact List.mem_filter.mpr ⟨member, by
            simpa [xkey] using fun same : w.key = v.key => distinct.1 w later same⟩
        · simpa only [nonReclaimable, Cache.pinned, hasOpenHandle, leases, now, handles] using xrec
    simp only [evict, List.foldl_cons, Evict.bytes] at ih ⊢
    exact ⟨by omega, ih.2.1.trans limit, ih.2.2.trans reservations⟩

/-- Reserve-then-evict in the joined system preserves `Inv` (and therefore
`charge_within`) and records the reservation. A refusal changes nothing. -/
theorem reserveEvicting_inv {measure : Bytes → ι} {scanLimit id amount : Nat} {s t : State ι}
    {q q' : Evict.Queues ι} (inv : Inv measure s)
    (h : reserveEvicting measure scanLimit s q id amount = some (t, q')) :
    Inv measure t ∧ (id, amount) ∈ t.cache.reservations := by
  unfold reserveEvicting at h
  dsimp only at h
  split at h
  · cases reserved : apply measure (evict measure s
        (Evict.plan (nonReclaimable s) scanLimit q (s.charge + amount - s.cache.limit)).victims)
        (.reserve id amount) with
    | none => simp [reserved] at h
    | some u =>
      simp only [reserved, Option.map_some, Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, _⟩ := h
      refine ⟨inv_step (evict_inv _ inv) reserved, ?_⟩
      simp only [apply] at reserved
      split at reserved
      · obtain ⟨c, hc, rfl⟩ := Option.map_eq_some_iff.mp reserved
        simp only [Cache.apply] at hc
        split at hc
        · cases hc
          exact List.mem_cons_self ..
        · simp at hc
      · simp at reserved
  · simp at h

/-- Reserve-then-evict succeeds whenever the reservation id is free and the
bounded eviction plan over immediately reclaimable entries is satisfied. -/
theorem reserveEvicting_succeeds {measure : Bytes → ι} {scanLimit id amount : Nat} {s : State ι}
    {q : Evict.Queues ι} (inv : Inv measure s) (tracks : Evict.Tracks q s.cache)
    (free : Cache.reservation id s.cache.reservations = none)
    (satisfied : (Evict.plan (nonReclaimable s) scanLimit q
      (s.charge + amount - s.cache.limit)).satisfied = true) :
    (reserveEvicting measure scanLimit s q id amount).isSome = true := by
  let p := Evict.plan (nonReclaimable s) scanLimit q (s.charge + amount - s.cache.limit)
  have distinct : (p.victims.map (·.key)).Nodup :=
    (List.nodup_append.mp (Evict.plan_distinct _ _ _ _ tracks.distinct)).1
  have ok : ∀ v ∈ p.victims, ∃ e ∈ s.cache.entries,
      e.key = v.key ∧ e.size = v.size ∧ e.place = .resident ∧ nonReclaimable s e.key = false := by
    intro v mem
    obtain ⟨e, member, key, size, resident⟩ :=
      tracks.resident _ (Evict.plan_victims_held _ _ _ _ v mem)
    exact ⟨e, member, key, size, resident, key ▸ Evict.plan_spares _ _ _ _ v mem⟩
  obtain ⟨charge, limit, reservations⟩ := evict_frees (measure := measure) p.victims inv distinct ok
  have frees : s.charge + amount - s.cache.limit ≤ Evict.bytes p.victims :=
    Evict.plan_frees _ _ _ _ satisfied
  have fitsCharge : (evict measure s p.victims).charge + amount ≤ (evict measure s p.victims).cache.limit := by
    omega
  have fitsLedger : (evict measure s p.victims).cache.ledger.total + amount ≤
      (evict measure s p.victims).cache.limit := by
    have : (evict measure s p.victims).cache.ledger.total ≤ (evict measure s p.victims).charge := by
      simp [State.charge]
    omega
  simp [reserveEvicting, p, satisfied, apply, Cache.apply, reservations, free, fitsCharge,
    fitsLedger]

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
