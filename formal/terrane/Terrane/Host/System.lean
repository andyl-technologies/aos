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
  only after the directory fsync and unlinking the staging name (matching
  `Inv.stagingCoupled`), the cache records the entry and settles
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
* `readers <-> terrane-cached` (`CacheVerb`): `AcquireLease`, `RenewLease`,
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
  `(fileId, length)`, run the 9-step sealing procedure (through `fsyncDir` and
  unlinking the staging name), and only then reply success. -/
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
  /-- `RenewLease`: extend an active lease's expiry so long-lived FUSE mounts
  stay pinned without teardown. -/
  | renewLease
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

/-! ### Unix-Domain Socket Paths -/

/-- Unix-domain socket path served by `terrane-seal` inside `ipcDir`:
`<ipcDir>/seal.sock`. -/
def sealerSocketPath (ipcDir : Bytes) : Bytes :=
  ipcDir ++ Ident.ascii "/seal.sock"

/-- Per-domain Unix-domain socket path served by `terrane-cached` inside `ipcDir`:
`<ipcDir>/cache-public.sock` for `.public` and
`<ipcDir>/cache-private-<name>.sock` for `.private name`. -/
def cacheSocketPath (ipcDir : Bytes) : Domains.Domain → Bytes
  | .public => ipcDir ++ Ident.ascii "/cache-public.sock"
  | .«private» name => ipcDir ++ Ident.ascii "/cache-private-" ++ name ++ Ident.ascii ".sock"

/-- Distinct disclosure domains always map to distinct `terrane-cached` socket
paths under the same `ipcDir`. -/
theorem cacheSocketPath_injective {ipcDir : Bytes} {d₁ d₂ : Domains.Domain}
    (h : cacheSocketPath ipcDir d₁ = cacheSocketPath ipcDir d₂) : d₁ = d₂ := by
  cases d₁ with
  | «public» =>
    cases d₂ with
    | «public» => rfl
    | «private» n₂ =>
      simp only [cacheSocketPath, List.append_assoc] at h
      have hTail := List.append_cancel_left h
      simp [Ident.ascii] at hTail
  | «private» n₁ =>
    cases d₂ with
    | «public» =>
      simp only [cacheSocketPath, List.append_assoc] at h
      have hTail := List.append_cancel_left h
      simp [Ident.ascii] at hTail
    | «private» n₂ =>
      simp only [cacheSocketPath, List.append_assoc] at h
      have hTail := List.append_cancel_left (List.append_cancel_left h)
      have hName := List.append_cancel_right hTail
      exact congrArg Domains.Domain.private hName

/-- No `terrane-cached` domain socket ever collides with `terrane-seal`'s socket. -/
theorem cacheSocketPath_ne_sealerSocketPath (ipcDir : Bytes) (d : Domains.Domain) :
    cacheSocketPath ipcDir d ≠ sealerSocketPath ipcDir := by
  intro h
  cases d with
  | «public» =>
    simp only [cacheSocketPath, sealerSocketPath] at h
    have hTail := List.append_cancel_left h
    simp [Ident.ascii] at hTail
  | «private» name =>
    simp only [cacheSocketPath, sealerSocketPath, List.append_assoc] at h
    have hTail := List.append_cancel_left h
    simp [Ident.ascii] at hTail

/-! ### Canonical CBOR Wire Layouts for Host Unix-Socket IPC -/

/-- Canonical request payload sent from `terrane-cached` to `terrane-seal` over
`sealerSocketPath`. -/
inductive SealerIpcRequest where
  /-- `Seal`: paired with an `SCM_RIGHTS` read-only file descriptor (`passesFd = true`). -/
  | seal (fileId : Digest) (length : Nat)
  /-- `RenameToPending`: atomically rename `sealed/<aa>/<hex>` to `pending/<hex>`. -/
  | renameToPending (fileId : Digest)
  /-- `UnlinkPending`: unlink `pending/<hex>`. -/
  | unlinkPending (fileId : Digest)
  /-- `SyncRecover`: run fast (`fullAudit = false`) or full (`fullAudit = true`) recovery. -/
  | syncRecover (fullAudit : Bool)
  deriving DecidableEq, Repr

/-- Maps each wire `SealerIpcRequest` to its abstract `SealerVerb`. -/
def SealerIpcRequest.verb : SealerIpcRequest → SealerVerb
  | .seal _ _ => .seal
  | .renameToPending _ => .renameToPending
  | .unlinkPending _ => .unlinkPending
  | .syncRecover _ => .syncRecover

/-- Whether a `SealerIpcRequest` carries an attached `SCM_RIGHTS` descriptor. -/
def SealerIpcRequest.passesFd : SealerIpcRequest → Bool
  | .seal _ _ => true
  | _ => false

/-- Canonical CBOR `Format.Layout` for `SealerIpcRequest`. -/
def sealerIpcRequestLayout : Format.Layout SealerIpcRequest where
  toValue
    | .seal fid len => .array [.uint 0, Format.digestValue fid, .uint len]
    | .renameToPending fid => .array [.uint 1, Format.digestValue fid]
    | .unlinkPending fid => .array [.uint 2, Format.digestValue fid]
    | .syncRecover full => .array [.uint 3, .uint (if full then 1 else 0)]
  fromValue
    | .array [.uint 0, fidV, .uint len] =>
      (Format.readDigest fidV).map fun fid => .seal fid len
    | .array [.uint 1, fidV] =>
      (Format.readDigest fidV).map .renameToPending
    | .array [.uint 2, fidV] =>
      (Format.readDigest fidV).map .unlinkPending
    | .array [.uint 3, .uint 0] => some (.syncRecover false)
    | .array [.uint 3, .uint 1] => some (.syncRecover true)
    | _ => none

/-- `sealerIpcRequestLayout` is exact. -/
theorem sealerIpcRequestLayout_exact : sealerIpcRequestLayout.Exact := by
  intro v r h
  unfold sealerIpcRequestLayout at h ⊢
  dsimp only at h ⊢
  split at h
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨fid, hF, rfl⟩ := h
    simp [Format.digestValue_of_readDigest hF]
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨fid, hF, rfl⟩ := h
    simp [Format.digestValue_of_readDigest hF]
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨fid, hF, rfl⟩ := h
    simp [Format.digestValue_of_readDigest hF]
  · cases h; rfl
  · cases h; rfl
  · cases h

/-- Canonical response payload returned by `terrane-seal` over `sealerSocketPath`. -/
inductive SealerIpcResponse where
  /-- Generic success (`RenameToPending`, `UnlinkPending`). -/
  | ok
  /-- `Seal` succeeded with measured byte length and kernel SHA-256 fs-verity digest. -/
  | sealed (size : Nat) (verityDigest : Digest)
  /-- `SyncRecover` succeeded with surviving sealed file IDs. -/
  | recovered (sealedIds : List Digest)
  /-- Refusal / error with POSIX errno code. -/
  | err (errno : Nat)
  deriving DecidableEq, Repr

/-- `terrane-seal` never passes file descriptors back to `terrane-cached`. -/
def SealerIpcResponse.passesFd : SealerIpcResponse → Bool
  | _ => false

/-- Canonical CBOR `Format.Layout` for `SealerIpcResponse`. -/
def sealerIpcResponseLayout : Format.Layout SealerIpcResponse where
  toValue
    | .ok => .array [.uint 0]
    | .sealed size vd => .array [.uint 1, .uint size, Format.digestValue vd]
    | .recovered ids => .array [.uint 2, .array (ids.map Format.digestValue)]
    | .err errno => .array [.uint 3, .uint errno]
  fromValue
    | .array [.uint 0] => some .ok
    | .array [.uint 1, .uint size, vdV] =>
      (Format.readDigest vdV).map fun vd => .sealed size vd
    | .array [.uint 2, .array ids] =>
      (Format.traverse Format.readDigest ids).map .recovered
    | .array [.uint 3, .uint errno] => some (.err errno)
    | _ => none

/-- `sealerIpcResponseLayout` is exact. -/
theorem sealerIpcResponseLayout_exact : sealerIpcResponseLayout.Exact := by
  intro v r h
  unfold sealerIpcResponseLayout at h ⊢
  dsimp only at h ⊢
  split at h
  · cases h; rfl
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨vd, hV, rfl⟩ := h
    simp [Format.digestValue_of_readDigest hV]
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨ids, hTrav, rfl⟩ := h
    simp [Format.traverse_inv (fun _ _ hr => Format.digestValue_of_readDigest hr) hTrav]
  · cases h; rfl
  · cases h

/-- Canonical request payload sent by local readers to `terrane-cached` over
`cacheSocketPath`. -/
inductive CacheIpcRequest where
  /-- `AcquireLease`: pin `keys` until `expiry`. -/
  | acquireLease (expiry : Nat) (keys : List Digest)
  /-- `RenewLease`: extend `leaseId` until `newExpiry`. -/
  | renewLease (leaseId : Nat) (newExpiry : Nat)
  /-- `ReleaseLease`: release `leaseId`. -/
  | releaseLease (leaseId : Nat)
  /-- `OpenSealed`: open sealed `fileId` under `leaseId`. -/
  | openSealed (leaseId : Nat) (fileId : Digest)
  /-- `CloseHandle`: close tracked open handle `handleId`. -/
  | closeHandle (handleId : Nat)
  /-- `ReadRange`: read `[offset, offset + length)` of `objectId` under `leaseId`. -/
  | readRange (leaseId : Nat) (objectId : Digest) (offset : Nat) (length : Nat)
  /-- `MeasureVerity`: return kernel fs-verity digest of `fileId` under `leaseId`. -/
  | measureVerity (leaseId : Nat) (fileId : Digest)
  deriving DecidableEq, Repr

/-- Maps each wire `CacheIpcRequest` to its abstract `CacheVerb`. -/
def CacheIpcRequest.verb : CacheIpcRequest → CacheVerb
  | .acquireLease _ _ => .acquireLease
  | .renewLease _ _ => .renewLease
  | .releaseLease _ => .releaseLease
  | .openSealed _ _ => .openSealed
  | .closeHandle _ => .closeHandle
  | .readRange _ _ _ _ => .readRange
  | .measureVerity _ _ => .measureVerity

/-- Readers never pass file descriptors into `terrane-cached`. -/
def CacheIpcRequest.passesFd : CacheIpcRequest → Bool
  | _ => false

/-- Canonical CBOR `Format.Layout` for `CacheIpcRequest`. -/
def cacheIpcRequestLayout : Format.Layout CacheIpcRequest where
  toValue
    | .acquireLease expiry keys =>
      .array [.uint 0, .uint expiry, .array (keys.map Format.digestValue)]
    | .renewLease leaseId newExpiry => .array [.uint 1, .uint leaseId, .uint newExpiry]
    | .releaseLease leaseId => .array [.uint 2, .uint leaseId]
    | .openSealed leaseId fid => .array [.uint 3, .uint leaseId, Format.digestValue fid]
    | .closeHandle hid => .array [.uint 4, .uint hid]
    | .readRange leaseId oid off len =>
      .array [.uint 5, .uint leaseId, Format.digestValue oid, .uint off, .uint len]
    | .measureVerity leaseId fid => .array [.uint 6, .uint leaseId, Format.digestValue fid]
  fromValue
    | .array [.uint 0, .uint expiry, .array keys] =>
      (Format.traverse Format.readDigest keys).map fun ks => .acquireLease expiry ks
    | .array [.uint 1, .uint leaseId, .uint newExpiry] => some (.renewLease leaseId newExpiry)
    | .array [.uint 2, .uint leaseId] => some (.releaseLease leaseId)
    | .array [.uint 3, .uint leaseId, fidV] =>
      (Format.readDigest fidV).map fun fid => .openSealed leaseId fid
    | .array [.uint 4, .uint hid] => some (.closeHandle hid)
    | .array [.uint 5, .uint leaseId, oidV, .uint off, .uint len] =>
      (Format.readDigest oidV).map fun oid => .readRange leaseId oid off len
    | .array [.uint 6, .uint leaseId, fidV] =>
      (Format.readDigest fidV).map fun fid => .measureVerity leaseId fid
    | _ => none

/-- `cacheIpcRequestLayout` is exact. -/
theorem cacheIpcRequestLayout_exact : cacheIpcRequestLayout.Exact := by
  intro v r h
  unfold cacheIpcRequestLayout at h ⊢
  dsimp only at h ⊢
  split at h
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨ks, hTrav, rfl⟩ := h
    simp [Format.traverse_inv (fun _ _ hr => Format.digestValue_of_readDigest hr) hTrav]
  · cases h; rfl
  · cases h; rfl
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨fid, hF, rfl⟩ := h
    simp [Format.digestValue_of_readDigest hF]
  · cases h; rfl
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨oid, hO, rfl⟩ := h
    simp [Format.digestValue_of_readDigest hO]
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨fid, hF, rfl⟩ := h
    simp [Format.digestValue_of_readDigest hF]
  · cases h

/-- Canonical response payload returned by `terrane-cached` over `cacheSocketPath`. -/
inductive CacheIpcResponse where
  /-- Generic success (`RenewLease`, `ReleaseLease`, `CloseHandle`). -/
  | ok
  /-- `AcquireLease` succeeded with assigned `leaseId`. -/
  | lease (leaseId : Nat)
  /-- `OpenSealed` succeeded with `handleId`, paired with an `SCM_RIGHTS`
  read-only sealed file descriptor (`passesFd = true`). -/
  | opened (handleId : Nat)
  /-- `ReadRange` succeeded with verified byte slice. -/
  | data (bytes : Bytes)
  /-- `MeasureVerity` succeeded with 32-byte SHA-256 fs-verity digest. -/
  | verity (digest : Digest)
  /-- Refusal / error with POSIX errno code. -/
  | err (errno : Nat)
  deriving DecidableEq, Repr

/-- Whether a `CacheIpcResponse` carries an attached `SCM_RIGHTS` descriptor. -/
def CacheIpcResponse.passesFd : CacheIpcResponse → Bool
  | .opened _ => true
  | _ => false

/-- Canonical CBOR `Format.Layout` for `CacheIpcResponse`. -/
def cacheIpcResponseLayout : Format.Layout CacheIpcResponse where
  toValue
    | .ok => .array [.uint 0]
    | .lease lid => .array [.uint 1, .uint lid]
    | .opened hid => .array [.uint 2, .uint hid]
    | .data bs => .array [.uint 3, .bytes bs]
    | .verity dig => .array [.uint 4, Format.digestValue dig]
    | .err errno => .array [.uint 5, .uint errno]
  fromValue
    | .array [.uint 0] => some .ok
    | .array [.uint 1, .uint lid] => some (.lease lid)
    | .array [.uint 2, .uint hid] => some (.opened hid)
    | .array [.uint 3, .bytes bs] => some (.data bs)
    | .array [.uint 4, digV] => (Format.readDigest digV).map .verity
    | .array [.uint 5, .uint errno] => some (.err errno)
    | _ => none

/-- `cacheIpcResponseLayout` is exact. -/
theorem cacheIpcResponseLayout_exact : cacheIpcResponseLayout.Exact := by
  intro v r h
  unfold cacheIpcResponseLayout at h ⊢
  dsimp only at h ⊢
  split at h
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨dig, hD, rfl⟩ := h
    simp [Format.digestValue_of_readDigest hD]
  · cases h; rfl
  · cases h

/-- Every `SealerVerb` has a canonical wire `SealerIpcRequest`. -/
theorem sealerIpcRequest_verb_covers (v : SealerVerb) :
    ∃ req : SealerIpcRequest, req.verb = v := by
  cases v
  · exact ⟨.seal ⟨List.replicate 32 0⟩ 0, rfl⟩
  · exact ⟨.renameToPending ⟨List.replicate 32 0⟩, rfl⟩
  · exact ⟨.unlinkPending ⟨List.replicate 32 0⟩, rfl⟩
  · exact ⟨.syncRecover false, rfl⟩

/-- Every `CacheVerb` has a canonical wire `CacheIpcRequest`. -/
theorem cacheIpcRequest_verb_covers (v : CacheVerb) :
    ∃ req : CacheIpcRequest, req.verb = v := by
  cases v
  · exact ⟨.acquireLease 0 [], rfl⟩
  · exact ⟨.renewLease 0 0, rfl⟩
  · exact ⟨.releaseLease 0, rfl⟩
  · exact ⟨.openSealed 0 ⟨List.replicate 32 0⟩, rfl⟩
  · exact ⟨.closeHandle 0, rfl⟩
  · exact ⟨.readRange 0 ⟨List.replicate 32 0⟩ 0 0, rfl⟩
  · exact ⟨.measureVerity 0 ⟨List.replicate 32 0⟩, rfl⟩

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
SHA-256 Merkle tree plus ext4's fs-verity descriptor block (4 KiB+ blocks, ≥128
digests per block: ~0.8% of data size plus tree-level rounding, bounded by
`ceil(aligned / 100)` rounded up to whole blocks plus two blocks for the root
Merkle block and the fs-verity descriptor block when non-empty). Even a 0-byte
sealed file charges one descriptor block (`blockSize`) so many 0-byte sealed
files cannot bypass `EDQUOT`. -/
def verityOverhead (blockSize bytes : Nat) : Nat :=
  if bytes = 0 then blockSize
  else blockAligned blockSize (blockAligned blockSize bytes / 100 + 2 * blockSize)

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
of files nobody assigned, no two domains share a project, every domain has a
positive inode limit, and `blockSize` is at least 4096 bytes and an exact
multiple of `vfsBlockUnit` (1024 bytes) so SHA-256 Merkle overhead fits under
1% and Linux VFS `Q_SETQUOTA` 1024-byte units divide `cacheLimit` without
truncation. The helper sets the project ID and the inherit flag on each
directory before anything is written under it, so every file created there is
charged to it. -/
def QuotaSetup.Valid (q : QuotaSetup) : Prop :=
  (∀ d, q.project d ≠ 0) ∧ (∀ a b, q.project a = q.project b → a = b) ∧
    (∀ d, 0 < q.maxInodes d) ∧ 4096 ≤ q.blockSize ∧ vfsBlockUnit ∣ q.blockSize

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

/-- Under a valid `QuotaSetup`, `vfsBlockUnit` divides `blockSize`, so the VFS
`Q_SETQUOTA` 1024-byte hard limit equals `cacheLimit d` with zero rounding
truncation. -/
theorem QuotaSetup.vfsHardBlocks_mul_eq {q : QuotaSetup} (valid : q.Valid) (d : Domains.Domain) :
    q.vfsHardBlocks d * vfsBlockUnit = q.cacheLimit d := by
  obtain ⟨_, _, _, _, ⟨k, hk⟩⟩ := valid
  have hDiv : vfsBlockUnit ∣ q.cacheLimit d := ⟨q.hardBlocks d * k, by
    unfold QuotaSetup.cacheLimit
    rw [hk, ← Nat.mul_assoc, Nat.mul_comm (q.hardBlocks d) vfsBlockUnit, Nat.mul_assoc]⟩
  unfold QuotaSetup.vfsHardBlocks
  exact Nat.div_mul_cancel hDiv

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
  /-- The descriptors readers hold. -/
  handles : List (Handle ι)
  /-- Files unlinked while a descriptor was open: inode and bytes. -/
  draining : List (Nat × Nat)
  /-- Active staging files coupled to their owning reservation `(stagingName, resId)`. -/
  stagingRes : List (Nat × Nat) := []
  /-- Sealed files not yet recorded in `cache.entries`, coupled to their owning
  reservation `(name, resId)`. Prevents cancel-after-link quota bypasses. -/
  unrecordedRes : List (ι × Nat) := []

/-- Bytes in the draining class. -/
def drainingBytes : List (Nat × Nat) → Nat
  | [] => 0
  | d :: rest => d.2 + drainingBytes rest

/-- Everything charged against the limit: the ledger and the draining
class. -/
def State.charge {ι : Type} (s : State ι) : Nat :=
  s.cache.ledger.total + drainingBytes s.draining

/-- The empty system with configurable byte limit, grace period, and on-disk
charge function (defaulting to `id`). -/
def State.empty {ι : Type} (limit grace : Nat) (diskCharge : Nat → Nat := id) : State ι :=
  ⟨Seal.Fs.empty, Cache.State.empty limit grace diskCharge, [], [], [], []⟩

/-- The empty system configured directly from a `QuotaSetup` for disclosure
domain `domain`: binds `QuotaSetup.cacheLimit` to `Cache.State.limit` and
`sealedDiskCharge quota.blockSize` to `Cache.State.diskCharge`. -/
def State.emptyFor {ι : Type} (quota : QuotaSetup) (domain : Domains.Domain) (grace : Nat) :
    State ι :=
  State.empty (quota.cacheLimit domain) grace (sealedDiskCharge quota.blockSize)

variable {ι : Type} [DecidableEq ι]

/-- Looks up the reservation owning a staging filename. -/
def stagingOwner (name : Nat) (sr : List (Nat × Nat)) : Option Nat :=
  (sr.find? fun p => p.1 == name).map (·.2)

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
  | .cancel _ | .lease _ _ _ | .renewLease _ _ | .release _ | .reap | .tick _ => true
  | _ => false

/-- Whether a sealer operation is the crash. A crash is not a step of the
running system; it is followed by recovery (`Step.restart`). -/
def isCrash : Seal.Op ι → Bool
  | .crash _ _ => true
  | _ => false

/-- One step of the running system. -/
inductive Op (ι : Type) where
  /-- The sealer performs one filesystem operation of its procedure.
  `Seal.Op.create` MUST supply `resId = some r` for a free active reservation;
  `write` and `link` check the owning reservation covers `diskCharge`. -/
  | sealer (op : Seal.Op ι) (resId : Option Nat := none)
  /-- The cache reserves space; the draining class counts against it. -/
  | reserve (id amount : Nat)
  /-- The cache performs a `quiet` operation. Cancelling a reservation that
  still backs a live staging file or an unrecorded sealed file is refused. -/
  | cache (op : Cache.Op ι)
  /-- The cache records a sealed, durable file and settles its owning
  reservation to `diskCharge f.content.length`. -/
  | record (reservation : Nat) (name : ι)
  /-- A reader is handed a fresh descriptor for a resident entry under its lease. -/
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

/-- The state after a step, or `none` when it is refused. `fanoutOf` maps each
content id to its fan-out subdirectory name and `verityMeasure` computes the
kernel fs-verity digest; both are threaded into `Seal.apply`. -/
def apply (measure : Bytes → ι) (s : State ι) (op : Op ι)
    (fanoutOf : ι → String := fun _ => "")
    (verityMeasure : Bytes → Digest := Ident.fileId) : Option (State ι) :=
  match op with
  | .sealer sealOp resId =>
    if isCrash sealOp then none
    else
      match sealOp with
      | .create name inode =>
        match resId with
        | none => none
        | some r =>
          match Cache.reservation r s.cache.reservations with
          | none => none
          | some amt =>
            if s.cache.diskCharge 0 ≤ amt ∧
                !s.stagingRes.any (fun p => p.1 == name || p.2 == r) ∧
                !s.unrecordedRes.any (fun p => p.2 == r) then
              (Seal.apply measure s.fs (.create name inode) fanoutOf verityMeasure).map fun fs =>
                { s with fs := fs, stagingRes := (name, r) :: s.stagingRes }
            else none
      | .write name bytes =>
        match stagingOwner name s.stagingRes, s.fs.file name with
        | some r, some (_, f) =>
          match Cache.reservation r s.cache.reservations with
          | some amt =>
            if s.cache.diskCharge (f.content.length + bytes.length) ≤ amt then
              (Seal.apply measure s.fs (.write name bytes) fanoutOf verityMeasure).map fun fs =>
                { s with fs := fs }
            else none
          | none => none
        | _, _ => none
      | .link name claim =>
        match stagingOwner name s.stagingRes with
        | some r =>
          match Cache.reservation r s.cache.reservations with
          | some amt =>
            if s.cache.diskCharge claim.length ≤ amt ∧
                !s.unrecordedRes.any (fun p => p.2 == r) then
              (Seal.apply measure s.fs (.link name claim) fanoutOf verityMeasure).map fun fs =>
                let unrec :=
                  match s.fs.sealed claim.id with
                  | some _ => s.unrecordedRes
                  | none => (claim.id, r) :: s.unrecordedRes
                { s with fs := fs, unrecordedRes := unrec }
            else none
          | none => none
        | none => none
      | .unlink name =>
        (Seal.apply measure s.fs (.unlink name) fanoutOf verityMeasure).map fun fs =>
          { s with
            fs := fs
            stagingRes := s.stagingRes.filter fun p => p.1 != name }
      | other =>
        (Seal.apply measure s.fs other fanoutOf verityMeasure).map fun fs => { s with fs := fs }
  | .reserve id amount =>
    if s.charge + amount ≤ s.cache.limit then
      (Cache.apply measure s.cache (.reserve id amount)).map fun c => { s with cache := c }
    else none
  | .cache op =>
    if quiet op then
      match op with
      | .cancel id =>
        if !s.stagingRes.any (fun p => p.2 == id) ∧ !s.unrecordedRes.any (fun p => p.2 == id) then
          (Cache.apply measure s.cache (.cancel id)).map fun c => { s with cache := c }
        else none
      | _ => (Cache.apply measure s.cache op).map fun c => { s with cache := c }
    else none
  | .record reservation name =>
    match s.fs.sealed name with
    | some i =>
      match s.fs.inode i with
      | some f =>
        if s.fs.durable name ∧
            s.unrecordedRes.any (fun p => p.1 == name && p.2 == reservation) ∧
            !s.stagingRes.any (fun p => p.2 == reservation) then
          (Cache.apply measure s.cache (.admit reservation name f.content)).map fun c =>
            { s with
              cache := c
              unrecordedRes := s.unrecordedRes.filter fun p => p.1 != name }
        else none
      | none => none
    | none => none
  | .open handle lease name =>
    match s.fs.sealed name with
    | some i =>
      if Cache.serves measure s.cache lease name ∧ !s.handles.any (fun h => h.id == handle) then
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
    if s.fs.pending name = none then
      (Cache.apply measure s.cache (.restore name)).map fun c => { s with cache := c }
    else none
  | .rename name =>
    match s.fs.sealed name, Cache.find name s.cache.entries with
    | some i, some e =>
      if e.place = .pending ∧ s.fs.pending name = none then
        some { s with
          fs := { s.fs with
            sealed := fun n => if n = name then none else s.fs.sealed n
            pending := fun n => if n = name then some i else s.fs.pending n } }
      else none
    | _, _ => none
  | .unlink name =>
    match s.fs.pending name, Cache.find name s.cache.entries with
    | some i, some e =>
      (Cache.apply measure s.cache (.unlink name)).map fun c =>
        { s with
          fs := { s.fs with pending := fun n => if n = name then none else s.fs.pending n }
          cache := c
          draining :=
            if s.handles.any fun h => h.inode == i then
              (i, e.charge s.cache.diskCharge) :: s.draining
            else s.draining }
    | _, _ => none

/-- The system's fast startup recovery. `validName` validates sealed filenames
(e.g. `Recover.validSealedHex`); `names` is the listing of `sealed/`. The
sealer's fast metadata recovery runs first (emptying `staging/` and
`pending/` without re-hashing file bytes); every descriptor and open
reservation coupling is cleared; and the entries are rebuilt from the names
that survived, each charged via `s.cache.diskCharge`. -/
def recover (validName : ι → Bool) (names : List ι) (s : State ι)
    (expectedVerity : Option (ι → Option Digest) := none) : State ι :=
  let fs := Recover.recoverFs validName s.fs expectedVerity
  let entries : List (Cache.Entry ι) := names.filterMap fun n =>
    (fs.sealed n).bind fun i => (fs.inode i).map fun f => ⟨n, f.content, .resident⟩
  { fs := fs
    cache := { s.cache with
      entries := entries
      reservations := []
      ledger := Cache.measured entries s.cache.quarantined [] s.cache.diskCharge }
    handles := []
    draining := []
    stagingRes := []
    unrecordedRes := [] }

/-- One step across restarts: an accepted operation, or a crash followed by
recovery (either legacy metadata-only `restart`, or fail-closed fs-verity
digest verified `restartWithVerity`). The crash is the sealer's
(`Seal.Op.crash`); `names` lists every name surviving in `sealed/` once each.
The post-crash quota bound is proved directly from `Inv` rather than assumed. -/
inductive Step (measure : Bytes → ι) (fanoutOf : ι → String := fun _ => "")
    (verityMeasure : Bytes → Digest := Ident.fileId) :
    State ι → State ι → Prop where
  /-- A step of the running system. -/
  | op {s t : State ι} (op : Op ι) (accepted : apply measure s op fanoutOf verityMeasure = some t) :
      Step measure fanoutOf verityMeasure s t
  /-- A crash, then fast metadata recovery. -/
  | restart {s : State ι} {fs : Seal.Fs ι} (validName : ι → Bool) (garble : Nat → Bytes)
      (keep : ι → Bool) (names : List ι)
      (crashed : Seal.apply measure s.fs (.crash garble keep) fanoutOf verityMeasure = some fs)
      (distinct : names.Nodup)
      (complete : ∀ n i, (Recover.recoverFs validName fs).sealed n = some i → n ∈ names) :
      Step measure fanoutOf verityMeasure s (recover validName names { s with fs := fs })
  /-- A crash, then fail-closed fs-verity digest verified fast recovery. -/
  | restartWithVerity {s : State ι} {fs : Seal.Fs ι} (validName : ι → Bool)
      (lookup : ι → Option Digest)
      (binds : Recover.VerityBindsName validName measure verityMeasure lookup fs)
      (garble : Nat → Bytes) (keep : ι → Bool) (names : List ι)
      (crashed : Seal.apply measure s.fs (.crash garble keep) fanoutOf verityMeasure = some fs)
      (distinct : names.Nodup)
      (complete : ∀ n i, (Recover.recoverFs validName fs (some lookup)).sealed n = some i → n ∈ names) :
      Step measure fanoutOf verityMeasure s (recover validName names { s with fs := fs } (some lookup))

/-- What holds of the pair in every reachable state. -/
structure Inv (measure : Bytes → ι) (s : State ι) : Prop where
  /-- The sealer's invariant. -/
  sealer : Seal.Inv measure s.fs
  /-- The cache's invariant. -/
  cache : Cache.Inv s.cache
  /-- An entry that is resident, or marked for delete and not yet renamed,
  has its file in `sealed/`, and its bytes are that file's. -/
  backed : ∀ e ∈ s.cache.entries,
    (e.place = .resident ∨ (e.place = .pending ∧ s.fs.pending e.key = none)) →
      ∃ i f, s.fs.sealed e.key = some i ∧ s.fs.inode i = some f ∧ e.body = f.content
  /-- Every name in `pending/` corresponds to a pending cache entry. -/
  pendingBacked : ∀ n i, s.fs.pending n = some i →
    ∃ e ∈ s.cache.entries, e.key = n ∧ e.place = .pending
  /-- Every descriptor refers to a good file for its id. -/
  handles : ∀ h ∈ s.handles, ∃ f, s.fs.inode h.inode = some f ∧ Seal.Good measure h.name f
  /-- Open descriptor identifiers are unique. -/
  handlesDistinct : (s.handles.map (·.id)).Nodup
  /-- Every active staging coupling refers to an open reservation. -/
  stagingCoupled : ∀ p ∈ s.stagingRes, ∃ amt, Cache.reservation p.2 s.cache.reservations = some amt
  /-- Every unrecorded sealed file coupling refers to an open reservation whose
  reserved byte amount covers the sealed file's on-disk quota charge. -/
  unrecordedCoupled :
    ∀ p ∈ s.unrecordedRes, ∃ amt, Cache.reservation p.2 s.cache.reservations = some amt ∧
      ∀ i f, s.fs.sealed p.1 = some i → s.fs.inode i = some f →
        s.cache.diskCharge f.content.length ≤ amt
  /-- No single reservation backs two distinct unrecorded sealed files. -/
  unrecordedResUnique : (s.unrecordedRes.map (·.2)).Nodup
  /-- Every unrecorded sealed coupling refers to a name currently present in `sealed/`. -/
  unrecordedSealed : ∀ p ∈ s.unrecordedRes, ∃ i, s.fs.sealed p.1 = some i
  /-- An unrecorded sealed file never collides with a resident or unrenamed-pending
  cache entry: if `cache.entries` still carries that key, it must be renamed
  into `pending/` awaiting `Op.unlink`. -/
  unrecordedNoLiveEntry : ∀ p ∈ s.unrecordedRes, ∀ e ∈ s.cache.entries,
    e.key = p.1 → s.fs.pending p.1 ≠ none
  /-- If a name is simultaneously in `pending/` (renamed away by eviction) and
  present in `sealed/` (concurrently re-sealed before `Op.unlink`), its new
  sealed copy is backed by an active reservation in `unrecordedRes`. -/
  pendingSealedUnrecorded : ∀ n i j, s.fs.pending n = some i → s.fs.sealed n = some j →
    ∃ r, (n, r) ∈ s.unrecordedRes
  /-- Every file in `sealed/` is either recorded in `cache.entries` or backed
  by an active reservation in `unrecordedRes`. -/
  sealedAccounted : ∀ n i, s.fs.sealed n = some i →
    (∃ e ∈ s.cache.entries, e.key = n) ∨ ∃ r, (n, r) ∈ s.unrecordedRes
  /-- The whole charge is within the limit. -/
  within : s.charge ≤ s.cache.limit

/-! ## What a cache step does -/

/-- Unfolds an accepted cache operation into its accepting branches. -/
local macro "cacheStep " h:ident : tactic =>
  `(tactic| (
    simp only [Cache.apply] at $h:ident
    (repeat' split at $h:ident)
    all_goals try cases $h:ident))

/-- Erasing a reservation with identifier `id` leaves lookups for any other
identifier `r ≠ id` unchanged. -/
theorem reservation_erase_ne {r id amt : Nat} (hne : r ≠ id) :
    ∀ rs : List (Nat × Nat), Cache.reservation r (rs.erase (id, amt)) = Cache.reservation r rs
  | [] => rfl
  | x :: xs => by
    have ih := reservation_erase_ne (amt := amt) hne xs
    by_cases hhead : x = (id, amt)
    · subst hhead
      simp [Cache.reservation, show (id == r) = false from beq_false_of_ne hne.symm]
    · simp only [List.erase_cons, beq_iff_eq, hhead, ↓reduceIte, Cache.reservation]
      by_cases hx : x.1 == r
      · simp [hx]
      · simp only [List.find?_cons, hx]
        exact ih

/-- Prepending a fresh reservation `(id, amt)` preserves every existing
reservation lookup. -/
theorem reservation_cons_of_none {r id amt : Nat} {rs : List (Nat × Nat)}
    (hfree : Cache.reservation id rs = none) {a : Nat}
    (hfound : Cache.reservation r rs = some a) :
    Cache.reservation r ((id, amt) :: rs) = some a := by
  have hne : id ≠ r := by
    intro eq
    rw [eq, hfound] at hfree
    cases hfree
  unfold Cache.reservation at hfound ⊢
  simp [show (id == r) = false from beq_false_of_ne hne, hfound]

/-- A reservation adds its amount to the charge and preserves existing reservations. -/
theorem reserve_shape {measure : Bytes → ι} {c c' : Cache.State ι} {id amount : Nat}
    (h : Cache.apply measure c (.reserve id amount) = some c') :
    c'.entries = c.entries ∧ c'.limit = c.limit ∧ c'.diskCharge = c.diskCharge ∧
      c'.ledger.total = c.ledger.total + amount ∧
      ∀ r a, Cache.reservation r c.reservations = some a →
        Cache.reservation r c'.reservations = some a := by
  cacheStep h
  rename_i ok
  refine ⟨rfl, rfl, rfl, by simp only [Cache.Ledger.total]; omega, fun r a hr => ?_⟩
  exact reservation_cons_of_none ok.1 hr

/-- A quiet non-cancel operation changes no entry, preserves reservations, and
takes no space. -/
theorem quiet_shape {measure : Bytes → ι} {c c' : Cache.State ι} {op : Cache.Op ι}
    (isQuiet : quiet op = true) (h : Cache.apply measure c op = some c') :
    c'.entries = c.entries ∧ c'.limit = c.limit ∧ c'.diskCharge = c.diskCharge ∧
      c'.ledger.total ≤ c.ledger.total ∧
      (∀ r a, Cache.reservation r c.reservations = some a →
        (op ≠ .cancel r) → Cache.reservation r c'.reservations = some a) := by
  cases op with
  | cancel cid =>
    simp only [Cache.apply] at h
    split at h
    · next amount found =>
      cases h
      refine ⟨rfl, rfl, rfl, by simp only [Cache.Ledger.total]; omega, fun r a hr hne => ?_⟩
      have hrne : r ≠ cid := fun eq => hne (eq ▸ rfl)
      rw [reservation_erase_ne hrne]
      exact hr
    · simp at h
  | lease _ _ _ | renewLease _ _ | release _ | reap | tick _ =>
    cacheStep h
    all_goals exact ⟨rfl, rfl, rfl, Nat.le_refl _, fun _ _ hr _ => hr⟩
  | _ => simp [quiet] at isQuiet

/-- Recording adds one resident entry, preserves every other reservation, and
takes no more than was reserved. -/
theorem admit_shape {measure : Bytes → ι} {c c' : Cache.State ι} {id : Nat} {name : ι}
    {body : Bytes} (inv : Cache.Inv c) (h : Cache.apply measure c (.admit id name body) = some c') :
    c'.entries = ⟨name, body, .resident⟩ :: c.entries ∧ c'.limit = c.limit ∧
      c'.diskCharge = c.diskCharge ∧ c'.ledger.total ≤ c.ledger.total ∧
      (∀ r a, r ≠ id → Cache.reservation r c.reservations = some a →
        Cache.reservation r c'.reservations = some a) := by
  cacheStep h
  rename_i amount found ok
  have back := Cache.reservedBytes_erase (Cache.reservation_mem found)
  have reserved := inv.reserved
  refine ⟨rfl, rfl, rfl, by simp only [Cache.Ledger.total]; omega, fun r a hne hr => ?_⟩
  rw [reservation_erase_ne hne]
  exact hr

/-- Retiring moves one resident entry to pending and takes no space. -/
theorem retire_shape {measure : Bytes → ι} {c c' : Cache.State ι} {name : ι} (inv : Cache.Inv c)
    (h : Cache.apply measure c (.retire name) = some c') :
    ∃ e ∈ c.entries, e.key = name ∧ e.place = .resident ∧
      c'.entries = Cache.update name (fun x => { x with place := .pending }) c.entries ∧
      c'.limit = c.limit ∧ c'.diskCharge = c.diskCharge ∧ c'.reservations = c.reservations ∧
      c'.ledger.total = c.ledger.total := by
  cacheStep h
  rename_i e found ok
  obtain ⟨mem, rfl⟩ := Cache.find_some found
  have sums := Cache.sums_update c.diskCharge inv.distinct mem .pending
  simp only [ok.1, Cache.Place.charged, Cache.Place.leaving, ↓reduceIte, Bool.false_eq_true] at sums
  have resident := inv.resident
  exact ⟨e, mem, rfl, ok.1, rfl, rfl, rfl, rfl, by simp only [Cache.Ledger.total]; omega⟩

/-- Restoring moves one pending entry back and takes no space. -/
theorem restore_shape {measure : Bytes → ι} {c c' : Cache.State ι} {name : ι} (inv : Cache.Inv c)
    (h : Cache.apply measure c (.restore name) = some c') :
    ∃ e ∈ c.entries, e.key = name ∧ e.place = .pending ∧
      c'.entries = Cache.update name (fun x => { x with place := .resident }) c.entries ∧
      c'.limit = c.limit ∧ c'.diskCharge = c.diskCharge ∧ c'.reservations = c.reservations ∧
      c'.ledger.total ≤ c.ledger.total := by
  cacheStep h
  rename_i e found place
  obtain ⟨mem, rfl⟩ := Cache.find_some found
  have sums := Cache.sums_update c.diskCharge inv.distinct mem .resident
  simp only [place, Cache.Place.charged, Cache.Place.leaving, ↓reduceIte, Bool.false_eq_true]
    at sums
  have pending := inv.pending
  exact ⟨e, mem, rfl, place, rfl, rfl, rfl, rfl, by simp only [Cache.Ledger.total]; omega⟩

/-- Unlinking removes one pending entry and gives its bytes back. -/
theorem unlink_shape {measure : Bytes → ι} {c c' : Cache.State ι} {name : ι} (inv : Cache.Inv c)
    (h : Cache.apply measure c (.unlink name) = some c') :
    ∃ e, Cache.find name c.entries = some e ∧ c'.entries = Cache.remove name c.entries ∧
      c'.limit = c.limit ∧ c'.diskCharge = c.diskCharge ∧ c'.reservations = c.reservations ∧
      c'.ledger.total + e.charge c.diskCharge = c.ledger.total := by
  cacheStep h
  rename_i e found place
  obtain ⟨mem, rfl⟩ := Cache.find_some found
  have sums := Cache.sums_remove c.diskCharge inv.distinct mem
  simp only [place, Cache.Place.charged, Cache.Place.leaving, ↓reduceIte, Bool.false_eq_true]
    at sums
  have pending := inv.pending
  exact ⟨e, found, rfl, rfl, rfl, rfl, by simp only [Cache.Ledger.total]; omega⟩

/-- Dropping draining records only lowers the draining charge. -/
theorem drainingBytes_filter (keep : Nat × Nat → Bool) :
    ∀ ds : List (Nat × Nat), drainingBytes (ds.filter keep) ≤ drainingBytes ds
  | [] => Nat.le_refl _
  | d :: ds => by
    have ih := drainingBytes_filter keep ds
    simp only [List.filter_cons]
    split <;> simp only [drainingBytes] <;> omega

/-! ## The invariant holds -/

/-- No `Seal.apply` operation modifies `fs.pending`. -/
private theorem seal_apply_pending {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {fs fs' : Seal.Fs ι} {sealOp : Seal.Op ι}
    (step : Seal.apply measure fs sealOp fanoutOf verityMeasure = some fs') :
    fs'.pending = fs.pending := by
  cases sealOp <;> simp only [Seal.apply] at step <;>
    (repeat' split at step) <;>
    all_goals first
      | cases step
      | (simp only [Option.some.injEq] at step; subst step; rfl)
  all_goals rfl

/-- Core sealer preservation shared across all non-crash `Seal.apply` steps. -/
theorem sealer_step_core {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s : State ι}
    {fs : Seal.Fs ι} {sealOp : Seal.Op ι} (inv : Inv measure s)
    (notCrash : isCrash sealOp = false)
    (step : Seal.apply measure s.fs sealOp fanoutOf verityMeasure = some fs) :
    Seal.Inv measure fs ∧
      (∀ e ∈ s.cache.entries,
        (e.place = .resident ∨ (e.place = .pending ∧ fs.pending e.key = none)) →
          ∃ i f, fs.sealed e.key = some i ∧ fs.inode i = some f ∧ e.body = f.content) ∧
      (∀ h ∈ s.handles, ∃ f, fs.inode h.inode = some f ∧ Seal.Good measure h.name f) ∧
      (∀ n i f, s.fs.sealed n = some i → fs.inode i = some f →
        ∃ f₀, s.fs.inode i = some f₀ ∧ f.content = f₀.content) ∧
      fs.pending = s.fs.pending := by
  have hPendEq := seal_apply_pending step
  refine ⟨Seal.inv_step inv.sealer step, fun e mem place => ?_, fun x mem => ?_,
    fun n i f hsn hfi => ?_, hPendEq⟩
  · obtain ⟨i, f, name, file, body⟩ := inv.backed e mem (hPendEq ▸ place)
    obtain ⟨f', file', good⟩ := inv.sealer _ _ name
    rw [file] at file'
    cases file'
    obtain ⟨g, after, _, content⟩ := Seal.good_stable step file good
    cases Seal.sealed_name_stable step name with
    | inl same => exact ⟨i, g, same, after, body.trans content.symm⟩
    | inr lost =>
      obtain ⟨_, _, garble, keep, rfl⟩ := lost
      simp [isCrash] at notCrash
  · obtain ⟨f, file, good⟩ := inv.handles x mem
    obtain ⟨g, after, good', _⟩ := Seal.good_stable step file good
    exact ⟨g, after, good'⟩
  · obtain ⟨f₀, hf₀, good⟩ := inv.sealer n i hsn
    obtain ⟨g, hg, _, hcontent⟩ := Seal.good_stable step hf₀ good
    rw [hfi] at hg
    cases hg
    exact ⟨f₀, hf₀, hcontent⟩

/-- Every accepted step keeps the invariant. -/
theorem inv_step {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s t : State ι} {op : Op ι}
    (inv : Inv measure s) (h : apply measure s op fanoutOf verityMeasure = some t) : Inv measure t := by
  obtain ⟨sealer, cache, backed, pendingBacked, handles, handlesDistinct, stagingCoupled,
    unrecordedCoupled, unrecordedResUnique, unrecordedSealed, unrecordedNoLiveEntry,
    pendingSealedUnrecorded, sealedAccounted, within⟩ := inv
  simp only [State.charge] at within
  have invFull : Inv measure s :=
    ⟨sealer, cache, backed, pendingBacked, handles, handlesDistinct, stagingCoupled,
      unrecordedCoupled, unrecordedResUnique, unrecordedSealed, unrecordedNoLiveEntry,
      pendingSealedUnrecorded, sealedAccounted, within⟩
  cases op with
  | sealer sealOp resId =>
    simp only [apply] at h
    split at h
    · simp at h
    · next running =>
      have notCrash : isCrash sealOp = false := by
        cases hc : isCrash sealOp
        · rfl
        · exact absurd hc running
      cases sealOp with
      | create name inode =>
        dsimp only at h
        cases resId with
        | none => simp at h
        | some r =>
          dsimp only at h
          cases hres : Cache.reservation r s.cache.reservations with
          | none => simp [hres] at h
          | some amt =>
            rw [hres] at h
            dsimp only at h
            split at h
            · obtain ⟨fs, step, rfl⟩ := Option.map_eq_some_iff.mp h
              have ⟨hS, hB, hH, hStable, hPendEq⟩ := sealer_step_core invFull notCrash step
              have hSealedEq : fs.sealed = s.fs.sealed := by
                simp only [Seal.apply] at step
                split at step
                · cases step; rfl
                · simp at step
              refine ⟨hS, cache, hB, hPendEq ▸ pendingBacked, hH, handlesDistinct, fun p hp => ?_,
                fun p hp => ?_, unrecordedResUnique,
                fun p hp => hSealedEq ▸ unrecordedSealed p hp, hPendEq ▸ unrecordedNoLiveEntry,
                fun n i j pn hsn => pendingSealedUnrecorded n i j (hPendEq ▸ pn) (hSealedEq ▸ hsn),
                fun n i hsn => sealedAccounted n i (hSealedEq ▸ hsn), within⟩
              · cases List.mem_cons.mp hp with
                | inl head => subst head; exact ⟨amt, hres⟩
                | inr tail => exact stagingCoupled p tail
              · obtain ⟨a, ha, hbound⟩ := unrecordedCoupled p hp
                refine ⟨a, ha, fun i f hsn hfi => ?_⟩
                rw [hSealedEq] at hsn
                obtain ⟨f₀, hf₀, hce⟩ := hStable p.1 i f hsn hfi
                rw [hce]
                exact hbound i f₀ hsn hf₀
            · simp at h
      | write name bytes =>
        dsimp only at h
        split at h
        · next r f _ _ =>
          split at h
          · next amt _ =>
            split at h
            · obtain ⟨fs, step, rfl⟩ := Option.map_eq_some_iff.mp h
              have ⟨hS, hB, hH, hStable, hPendEq⟩ := sealer_step_core invFull notCrash step
              have hSealedEq : fs.sealed = s.fs.sealed := by
                simp only [Seal.apply] at step
                split at step
                · split at step
                  · cases step; rfl
                  · simp at step
                · simp at step
              refine ⟨hS, cache, hB, hPendEq ▸ pendingBacked, hH, handlesDistinct, stagingCoupled,
                fun p hp => ?_, unrecordedResUnique,
                fun p hp => hSealedEq ▸ unrecordedSealed p hp, hPendEq ▸ unrecordedNoLiveEntry,
                fun n i j pn hsn => pendingSealedUnrecorded n i j (hPendEq ▸ pn) (hSealedEq ▸ hsn),
                fun n i hsn => sealedAccounted n i (hSealedEq ▸ hsn), within⟩
              obtain ⟨a, ha, hbound⟩ := unrecordedCoupled p hp
              refine ⟨a, ha, fun i f' hsn hfi => ?_⟩
              rw [hSealedEq] at hsn
              obtain ⟨f₀, hf₀, hce⟩ := hStable p.1 i f' hsn hfi
              rw [hce]
              exact hbound i f₀ hsn hf₀
            · simp at h
          · simp at h
        · simp at h
      | link name claim =>
        dsimp only at h
        split at h
        · next r _ =>
          split at h
          · next amt hres =>
            split at h
            · next ok =>
              obtain ⟨fs, step, rfl⟩ := Option.map_eq_some_iff.mp h
              have ⟨hS, hB, hH, _, hPendEq⟩ := sealer_step_core invFull notCrash step
              have hNotInUnrec : r ∉ s.unrecordedRes.map (·.2) := by
                intro mem
                obtain ⟨⟨p1, p2⟩, hp, rfl⟩ := List.mem_map.mp mem
                have hAny : s.unrecordedRes.any (fun p => p.2 == p2) = true :=
                  List.any_eq_true.mpr ⟨(p1, p2), hp, beq_self_eq_true p2⟩
                have hNot := ok.2
                rw [hAny] at hNot
                cases hNot
              cases hPrev : s.fs.sealed claim.id with
              | some prevI =>
                have hFsEq : fs = s.fs := by
                  simp only [Seal.apply] at step
                  split at step
                  · split at step
                    · rw [hPrev] at step; cases step; rfl
                    · simp at step
                  · simp at step
                subst hFsEq
                exact ⟨hS, cache, hB, pendingBacked, hH, handlesDistinct, stagingCoupled,
                  unrecordedCoupled, unrecordedResUnique, unrecordedSealed, unrecordedNoLiveEntry,
                  pendingSealedUnrecorded, sealedAccounted, within⟩
              | none =>
                have hLinkInfo : ∃ i f, s.fs.file name = some (i, f) ∧
                    f.content.length = claim.length ∧
                    fs.inode = s.fs.inode ∧
                    fs.sealed = fun n => if n = claim.id then some i else s.fs.sealed n := by
                  simp only [Seal.apply] at step
                  split at step
                  · next i f hfile =>
                    split at step
                    · next hlinkable =>
                      rw [hPrev] at step
                      cases step
                      have hlen : f.content.length = claim.length := by
                        simp only [Seal.linkable, Bool.and_eq_true, beq_iff_eq] at hlinkable
                        exact hlinkable.1.2
                      exact ⟨i, f, hfile, hlen, rfl, rfl⟩
                    · simp at step
                  · simp at step
                obtain ⟨linkI, linkF, hfile, hlen, hInodeEq, hSealedEq⟩ := hLinkInfo
                have hLinkInode : s.fs.inode linkI = some linkF := by
                  simp only [Seal.Fs.file] at hfile
                  cases hst : s.fs.staging name with
                  | none => simp [hst] at hfile
                  | some j =>
                    simp only [hst] at hfile
                    cases hin : s.fs.inode j with
                    | none => simp [hin] at hfile
                    | some f' =>
                      simp only [hin, Option.map_some, Option.some.injEq, Prod.mk.injEq] at hfile
                      obtain ⟨rfl, rfl⟩ := hfile
                      exact hin
                have hOldNeClaim : ∀ p ∈ s.unrecordedRes, p.1 ≠ claim.id := by
                  intro p hp eq
                  obtain ⟨j, hj⟩ := unrecordedSealed p hp
                  rw [eq, hPrev] at hj
                  cases hj
                refine ⟨hS, cache, hB, hPendEq ▸ pendingBacked, hH, handlesDistinct, stagingCoupled,
                  fun p hp => ?_, List.nodup_cons.mpr ⟨hNotInUnrec, unrecordedResUnique⟩,
                  fun p hp => ?_, fun p hp e he hkey => ?_, fun n i j pn hsn => ?_,
                  fun n i hsn => ?_, within⟩
                · cases List.mem_cons.mp hp with
                  | inl head =>
                    subst head
                    refine ⟨amt, hres, fun i f hsn hfi => ?_⟩
                    rw [hSealedEq] at hsn
                    simp only [↓reduceIte, Option.some.injEq] at hsn
                    subst hsn
                    rw [hInodeEq, hLinkInode] at hfi
                    cases hfi
                    rw [hlen]
                    exact ok.1
                  | inr tail =>
                    obtain ⟨a, ha, hbound⟩ := unrecordedCoupled p tail
                    have hne := hOldNeClaim p tail
                    refine ⟨a, ha, fun i f hsn hfi => ?_⟩
                    rw [hSealedEq] at hsn
                    simp only [hne, ↓reduceIte] at hsn
                    rw [hInodeEq] at hfi
                    exact hbound i f hsn hfi
                · cases List.mem_cons.mp hp with
                  | inl head =>
                    subst head
                    exact ⟨linkI, by simp [hSealedEq]⟩
                  | inr tail =>
                    obtain ⟨j, hj⟩ := unrecordedSealed p tail
                    have hne := hOldNeClaim p tail
                    exact ⟨j, by simp [hSealedEq, hne, hj]⟩
                · cases List.mem_cons.mp hp with
                  | inl head =>
                    subst head
                    intro hnone
                    have hplace : e.place = .resident ∨ (e.place = .pending ∧ s.fs.pending e.key = none) := by
                      cases hp' : e.place with
                      | resident => exact .inl rfl
                      | pending => exact .inr ⟨rfl, by rw [hkey, ← hPendEq]; exact hnone⟩
                    obtain ⟨j, _, hsn, _, _⟩ := backed e he hplace
                    rw [hkey, hPrev] at hsn
                    cases hsn
                  | inr tail =>
                    rw [hPendEq]
                    exact unrecordedNoLiveEntry p tail e he hkey
                · rw [hSealedEq] at hsn
                  by_cases hn : n = claim.id
                  · subst hn
                    exact ⟨r, List.mem_cons_self ..⟩
                  · simp only [hn, ↓reduceIte] at hsn
                    obtain ⟨r', hr'⟩ := pendingSealedUnrecorded n i j (hPendEq ▸ pn) hsn
                    exact ⟨r', List.mem_cons_of_mem _ hr'⟩
                · rw [hSealedEq] at hsn
                  by_cases hn : n = claim.id
                  · subst hn
                    exact .inr ⟨r, List.mem_cons_self ..⟩
                  · simp only [hn, ↓reduceIte] at hsn
                    cases sealedAccounted n i hsn with
                    | inl rec => exact .inl rec
                    | inr unrec =>
                      obtain ⟨r', hr'⟩ := unrec
                      exact .inr ⟨r', List.mem_cons_of_mem _ hr'⟩
            · simp at h
          · simp at h
        · simp at h
      | unlink name =>
        dsimp only at h
        obtain ⟨fs, step, rfl⟩ := Option.map_eq_some_iff.mp h
        have ⟨hS, hB, hH, hStable, hPendEq⟩ := sealer_step_core invFull notCrash step
        have hSealedEq : fs.sealed = s.fs.sealed := by
          simp only [Seal.apply] at step
          split at step
          · cases step; rfl
          · simp at step
        refine ⟨hS, cache, hB, hPendEq ▸ pendingBacked, hH, handlesDistinct,
          fun p hp => stagingCoupled p (List.mem_filter.mp hp).1,
          fun p hp => ?_, unrecordedResUnique,
          fun p hp => hSealedEq ▸ unrecordedSealed p hp, hPendEq ▸ unrecordedNoLiveEntry,
          fun n i j pn hsn => pendingSealedUnrecorded n i j (hPendEq ▸ pn) (hSealedEq ▸ hsn),
          fun n i hsn => sealedAccounted n i (hSealedEq ▸ hsn), within⟩
        obtain ⟨a, ha, hbound⟩ := unrecordedCoupled p hp
        refine ⟨a, ha, fun i f hsn hfi => ?_⟩
        rw [hSealedEq] at hsn
        obtain ⟨f₀, hf₀, hce⟩ := hStable p.1 i f hsn hfi
        rw [hce]
        exact hbound i f₀ hsn hf₀
      | close name | enableVerity name | chmod name | fsync name | fsyncDir fan =>
        dsimp only at h
        obtain ⟨fs, step, rfl⟩ := Option.map_eq_some_iff.mp h
        have ⟨hS, hB, hH, hStable, hPendEq⟩ := sealer_step_core invFull notCrash step
        have hSealedEq : fs.sealed = s.fs.sealed := by
          simp only [Seal.apply] at step
          repeat' split at step
          all_goals first | (cases step; rfl) | simp at step
        refine ⟨hS, cache, hB, hPendEq ▸ pendingBacked, hH, handlesDistinct, stagingCoupled,
          fun p hp => ?_, unrecordedResUnique,
          fun p hp => hSealedEq ▸ unrecordedSealed p hp, hPendEq ▸ unrecordedNoLiveEntry,
          fun n i j pn hsn => pendingSealedUnrecorded n i j (hPendEq ▸ pn) (hSealedEq ▸ hsn),
          fun n i hsn => sealedAccounted n i (hSealedEq ▸ hsn), within⟩
        obtain ⟨a, ha, hbound⟩ := unrecordedCoupled p hp
        refine ⟨a, ha, fun i f hsn hfi => ?_⟩
        rw [hSealedEq] at hsn
        obtain ⟨f₀, hf₀, hce⟩ := hStable p.1 i f hsn hfi
        rw [hce]
        exact hbound i f₀ hsn hf₀
      | crash _ _ => simp [isCrash] at notCrash
  | reserve id amount =>
    simp only [apply] at h
    split at h
    · next fits =>
      obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
      obtain ⟨entries, limit, dcEq, total, keepRes⟩ := reserve_shape step
      refine ⟨sealer, Cache.inv_step cache step, fun e mem => backed e (entries ▸ mem),
        fun n i pn => entries ▸ pendingBacked n i pn, handles, handlesDistinct,
        fun p hp => let ⟨a, ha⟩ := stagingCoupled p hp; ⟨a, keepRes p.2 a ha⟩,
        fun p hp => let ⟨a, ha, hb⟩ := unrecordedCoupled p hp; ⟨a, keepRes p.2 a ha, dcEq ▸ hb⟩,
        unrecordedResUnique, unrecordedSealed,
        fun p hp e he => unrecordedNoLiveEntry p hp e (entries ▸ he),
        pendingSealedUnrecorded, fun n i hsn => entries ▸ sealedAccounted n i hsn, ?_⟩
      simp only [State.charge] at fits ⊢
      omega
    · simp at h
  | cache op =>
    simp only [apply] at h
    split at h
    · next isQuiet =>
      cases op with
      | cancel id =>
        dsimp only at h
        split at h
        · next free =>
          obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
          obtain ⟨entries, limit, dcEq, total, keepRes⟩ := quiet_shape isQuiet step
          refine ⟨sealer, Cache.inv_step cache step, fun e mem => backed e (entries ▸ mem),
            fun n i pn => entries ▸ pendingBacked n i pn, handles, handlesDistinct,
            fun p hp => ?_, fun p hp => ?_, unrecordedResUnique, unrecordedSealed,
            fun p hp e he => unrecordedNoLiveEntry p hp e (entries ▸ he),
            pendingSealedUnrecorded, fun n i hsn => entries ▸ sealedAccounted n i hsn, ?_⟩
          · obtain ⟨a, ha⟩ := stagingCoupled p hp
            have hne : p.2 ≠ id := by
              intro eq
              have hAny : s.stagingRes.any (fun p => p.2 == id) = true :=
                List.any_eq_true.mpr ⟨p, hp, beq_iff_eq.mpr eq⟩
              simp [hAny] at free
            exact ⟨a, keepRes p.2 a ha (fun heq => hne (Cache.Op.cancel.inj heq).symm)⟩
          · obtain ⟨a, ha, hb⟩ := unrecordedCoupled p hp
            have hne : p.2 ≠ id := by
              intro eq
              have hAny : s.unrecordedRes.any (fun p => p.2 == id) = true :=
                List.any_eq_true.mpr ⟨p, hp, beq_iff_eq.mpr eq⟩
              simp [hAny] at free
            exact ⟨a, keepRes p.2 a ha (fun heq => hne (Cache.Op.cancel.inj heq).symm), dcEq ▸ hb⟩
          · simp only [State.charge]; omega
        · simp at h
      | _ =>
        dsimp only at h
        obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
        obtain ⟨entries, limit, dcEq, total, keepRes⟩ := quiet_shape isQuiet step
        refine ⟨sealer, Cache.inv_step cache step, fun e mem => backed e (entries ▸ mem),
          fun n i pn => entries ▸ pendingBacked n i pn, handles, handlesDistinct,
          fun p hp => let ⟨a, ha⟩ := stagingCoupled p hp; ⟨a, keepRes p.2 a ha (by simp)⟩,
          fun p hp => let ⟨a, ha, hb⟩ := unrecordedCoupled p hp;
            ⟨a, keepRes p.2 a ha (by simp), dcEq ▸ hb⟩,
          unrecordedResUnique, unrecordedSealed,
          fun p hp e he => unrecordedNoLiveEntry p hp e (entries ▸ he),
          pendingSealedUnrecorded, fun n i hsn => entries ▸ sealedAccounted n i hsn, ?_⟩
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
        · next ok =>
          obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
          obtain ⟨entries, limit, dcEq, total, keepRes⟩ := admit_shape cache step
          have hMemUnrec : (name, reservation) ∈ s.unrecordedRes := by
            obtain ⟨⟨p1, p2⟩, hp, hpCond⟩ := List.any_eq_true.mp ok.2.1
            simp only [Bool.and_eq_true, beq_iff_eq] at hpCond
            obtain ⟨rfl, rfl⟩ := hpCond
            exact hp
          have hNotPendingName : s.fs.pending name = none := by
            cases hpn : s.fs.pending name with
            | none => rfl
            | some j =>
              obtain ⟨e, emem, ekey, _⟩ := pendingBacked name j hpn
              have hnd := (Cache.inv_step cache step).distinct
              rw [entries] at hnd
              simp only [List.map_cons, List.nodup_cons, List.mem_map, not_exists, not_and] at hnd
              exact absurd ekey (hnd.1 e emem)
          refine ⟨sealer, Cache.inv_step cache step, fun e mem place => ?_, fun n j pn => ?_,
            handles, handlesDistinct, fun p hp => ?_, fun p hp => ?_,
            unrecordedResUnique.sublist (List.Sublist.map _ List.filter_sublist),
            fun p hp => unrecordedSealed p (List.mem_filter.mp hp).1,
            fun p hp e he hkey => ?_, fun n j k pn hsn => ?_, fun n j hsn => ?_, ?_⟩
          · rw [entries] at mem
            cases List.mem_cons.mp mem with
            | inl new => exact new ▸ ⟨i, f, sealed, file, rfl⟩
            | inr old => exact backed e old place
          · obtain ⟨e, emem, ekey, eplace⟩ := pendingBacked n j pn
            exact ⟨e, entries ▸ List.mem_cons_of_mem _ emem, ekey, eplace⟩
          · obtain ⟨a, ha⟩ := stagingCoupled p hp
            have hne : p.2 ≠ reservation := by
              intro eq
              have hAny : s.stagingRes.any (fun p => p.2 == reservation) = true :=
                List.any_eq_true.mpr ⟨p, hp, beq_iff_eq.mpr eq⟩
              simp [hAny] at ok
            exact ⟨a, keepRes p.2 a hne ha⟩
          · obtain ⟨hpMem, hpFilt⟩ := List.mem_filter.mp hp
            obtain ⟨a, ha, hb⟩ := unrecordedCoupled p hpMem
            have hpNeName : p.1 ≠ name := by simpa using hpFilt
            have hpNeRes : p.2 ≠ reservation := by
              intro eq
              have hSame : p = (name, reservation) := by
                have hPair : ∀ {xs : List (ι × Nat)} {x y : ι × Nat},
                    (xs.map (·.2)).Nodup → x ∈ xs → y ∈ xs → x.2 = y.2 → x = y := by
                  intro xs
                  induction xs with
                  | nil => intro _ _ _ h; cases h
                  | cons hd tl ih =>
                    intro x y hnd hx hy heq
                    simp only [List.map_cons, List.nodup_cons, List.mem_map, not_exists,
                      not_and] at hnd
                    cases List.mem_cons.mp hx with
                    | inl hxh =>
                      cases List.mem_cons.mp hy with
                      | inl hyh => exact hxh.trans hyh.symm
                      | inr hyt => exact absurd (hxh ▸ heq).symm (hnd.1 y hyt)
                    | inr hxt =>
                      cases List.mem_cons.mp hy with
                      | inl hyh => exact absurd (hyh ▸ heq) (hnd.1 x hxt)
                      | inr hyt => exact ih hnd.2 hxt hyt heq
                exact hPair unrecordedResUnique hpMem hMemUnrec eq
              exact hpNeName (congrArg Prod.fst hSame)
            exact ⟨a, keepRes p.2 a hpNeRes ha, dcEq ▸ hb⟩
          · obtain ⟨hpMem, hpFilt⟩ := List.mem_filter.mp hp
            have hpNeName : p.1 ≠ name := by simpa using hpFilt
            rw [entries] at he
            cases List.mem_cons.mp he with
            | inl hnew =>
              subst hnew
              exact absurd hkey.symm hpNeName
            | inr hold =>
              exact unrecordedNoLiveEntry p hpMem e hold hkey
          · have hne : n ≠ name := by
              intro eq
              rw [eq, hNotPendingName] at pn
              cases pn
            obtain ⟨r', hr'⟩ := pendingSealedUnrecorded n j k pn hsn
            exact ⟨r', List.mem_filter.mpr ⟨hr', bne_iff_ne.mpr hne⟩⟩
          · by_cases hn : n = name
            · subst hn
              exact .inl ⟨⟨n, f.content, .resident⟩, entries ▸ List.mem_cons_self .., rfl⟩
            · cases sealedAccounted n j hsn with
              | inl rec =>
                obtain ⟨e, emem, ekey⟩ := rec
                exact .inl ⟨e, entries ▸ List.mem_cons_of_mem _ emem, ekey⟩
              | inr unrec =>
                obtain ⟨r', hr'⟩ := unrec
                exact .inr ⟨r', List.mem_filter.mpr ⟨hr', bne_iff_ne.mpr hn⟩⟩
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
      · next ok =>
        cases h
        have hFresh : handle ∉ s.handles.map (·.id) := by
          intro mem
          obtain ⟨x, hx, rfl⟩ := List.mem_map.mp mem
          have hAny : s.handles.any (fun h => h.id == x.id) = true :=
            List.any_eq_true.mpr ⟨x, hx, beq_self_eq_true _⟩
          simp [hAny] at ok
        refine ⟨sealer, cache, backed, pendingBacked, fun x mem => ?_,
          List.nodup_cons.mpr ⟨hFresh, handlesDistinct⟩, stagingCoupled, unrecordedCoupled,
          unrecordedResUnique, unrecordedSealed, unrecordedNoLiveEntry, pendingSealedUnrecorded,
          sealedAccounted, within⟩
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
      handlesDistinct.sublist (List.Sublist.map _ List.filter_sublist), stagingCoupled,
      unrecordedCoupled, unrecordedResUnique, unrecordedSealed, unrecordedNoLiveEntry,
      pendingSealedUnrecorded, sealedAccounted, ?_⟩
    have fewer := drainingBytes_filter
      (fun d => (s.handles.filter fun h => h.id != handle).any fun h => h.inode == d.1) s.draining
    simp only [State.charge]
    omega
  | retire name =>
    obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
    obtain ⟨e, mem, rfl, resident, entries, limit, dcEq, resEq, total⟩ := retire_shape cache step
    refine ⟨sealer, Cache.inv_step cache step, fun x member place => ?_, fun n j pn => ?_,
      handles, handlesDistinct, resEq ▸ stagingCoupled,
      fun p hp => let ⟨a, ha, hb⟩ := unrecordedCoupled p hp; ⟨a, resEq ▸ ha, dcEq ▸ hb⟩,
      unrecordedResUnique, unrecordedSealed, fun p hp x hx hkey => ?_,
      pendingSealedUnrecorded, fun n j hsn => ?_, ?_⟩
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
    · rw [entries] at hx
      cases Cache.mem_update hx with
      | inl old => exact unrecordedNoLiveEntry p hp x old hkey
      | inr changed =>
        obtain ⟨y, old, _, rfl⟩ := changed
        exact unrecordedNoLiveEntry p hp y old hkey
    · cases sealedAccounted n j hsn with
      | inl rec =>
        obtain ⟨x, xmem, xkey⟩ := rec
        refine .inl ⟨if x.key = e.key then { x with place := .pending } else x,
          entries ▸ Cache.update_mem xmem, ?_⟩
        split <;> exact xkey
      | inr unrec => exact .inr unrec
    · simp only [State.charge]
      omega
  | restore name =>
    simp only [apply] at h
    split at h
    · next unrenamed =>
      obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
      obtain ⟨e, mem, rfl, pending, entries, limit, dcEq, resEq, total⟩ := restore_shape cache step
      refine ⟨sealer, Cache.inv_step cache step, fun x member place => ?_, fun n j pn => ?_,
        handles, handlesDistinct, resEq ▸ stagingCoupled,
        fun p hp => let ⟨a, ha, hb⟩ := unrecordedCoupled p hp; ⟨a, resEq ▸ ha, dcEq ▸ hb⟩,
        unrecordedResUnique, unrecordedSealed, fun p hp x hx hkey => ?_,
        pendingSealedUnrecorded, fun n j hsn => ?_, ?_⟩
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
      · rw [entries] at hx
        cases Cache.mem_update hx with
        | inl old => exact unrecordedNoLiveEntry p hp x old hkey
        | inr changed =>
          obtain ⟨y, old, _, rfl⟩ := changed
          exact unrecordedNoLiveEntry p hp y old hkey
      · cases sealedAccounted n j hsn with
        | inl rec =>
          obtain ⟨x, xmem, xkey⟩ := rec
          refine .inl ⟨if x.key = e.key then { x with place := .resident } else x,
            entries ▸ Cache.update_mem xmem, ?_⟩
          split <;> exact xkey
        | inr unrec => exact .inr unrec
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
        have hUnrecNe : ∀ p ∈ s.unrecordedRes, p.1 ≠ e.key := by
          intro p hp eq
          exact unrecordedNoLiveEntry p hp e mem eq.symm (eq ▸ ok.2)
        refine ⟨fun n j named => ?_, cache, fun x member place => ?_, fun n j pn => ?_,
          handles, handlesDistinct, stagingCoupled, fun p hp => ?_, unrecordedResUnique,
          fun p hp => ?_, fun p hp x hx hkey => ?_, fun n j k pn hsn => ?_,
          fun n j hsn => ?_, within⟩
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
        · obtain ⟨a, ha, hb⟩ := unrecordedCoupled p hp
          have hne := hUnrecNe p hp
          exact ⟨a, ha, fun j f hsn hfi => hb j f (by simpa [hne] using hsn) hfi⟩
        · obtain ⟨j, hj⟩ := unrecordedSealed p hp
          have hne := hUnrecNe p hp
          exact ⟨j, by simp [hne, hj]⟩
        · have hne := hUnrecNe p hp
          simpa [hne] using unrecordedNoLiveEntry p hp x hx hkey
        · dsimp only at pn hsn
          by_cases same : n = e.key
          · simp [same] at hsn
          · simp only [same, ↓reduceIte] at pn hsn
            exact pendingSealedUnrecorded n j k pn hsn
        · dsimp only at hsn
          by_cases same : n = e.key
          · simp [same] at hsn
          · simp only [same, ↓reduceIte] at hsn
            exact sealedAccounted n j hsn
      · simp at h
    · simp at h
  | unlink name =>
    simp only [apply] at h
    split at h
    · next i e pendingName found =>
      obtain ⟨c, step, rfl⟩ := Option.map_eq_some_iff.mp h
      obtain ⟨e', found', entries, limit, dcEq, resEq, total⟩ := unlink_shape cache step
      rw [found] at found'
      cases found'
      refine ⟨sealer, Cache.inv_step cache step, fun x member place => ?_, fun n j pn => ?_,
        handles, handlesDistinct, resEq ▸ stagingCoupled,
        fun p hp => let ⟨a, ha, hb⟩ := unrecordedCoupled p hp; ⟨a, resEq ▸ ha, dcEq ▸ hb⟩,
        unrecordedResUnique, unrecordedSealed, fun p hp x hx hkey => ?_,
        fun n j k pn hsn => ?_, fun n j hsn => ?_, ?_⟩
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
      · rw [entries] at hx
        obtain ⟨old, differ⟩ := List.mem_filter.mp hx
        have differ : p.1 ≠ name := by
          have : x.key ≠ name := by simpa using differ
          exact hkey ▸ this
        simpa [differ] using unrecordedNoLiveEntry p hp x old hkey
      · dsimp only at pn
        by_cases same : n = name
        · simp [same] at pn
        · simp only [same, ↓reduceIte] at pn
          exact pendingSealedUnrecorded n j k pn hsn
      · by_cases hne : n = name
        · subst hne
          exact .inr (pendingSealedUnrecorded n i j pendingName hsn)
        · cases sealedAccounted n j hsn with
          | inl rec =>
            obtain ⟨x, xmem, xkey⟩ := rec
            exact .inl ⟨x, entries ▸ List.mem_filter.mpr ⟨xmem, by simpa [xkey] using hne⟩, xkey⟩
          | inr unrec => exact .inr unrec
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
filesystem state, given a complete, distinct listing of `sealed/`, valid
quarantine state, and the kernel's quota bound on what is on disk. -/
theorem recover_inv {measure : Bytes → ι} (validName : ι → Bool) (names : List ι) (s : State ι)
    (veritySound : Recover.VeritySound measure s.fs)
    (qDistinct : (s.cache.quarantined.map (·.id)).Nodup)
    (qBelow : ∀ q ∈ s.cache.quarantined, q.id < s.cache.nextQuarantine)
    (distinct : names.Nodup)
    (complete : ∀ n i, (Recover.recoverFs validName s.fs).sealed n = some i → n ∈ names)
    (quota : (recover validName names s).cache.ledger.total ≤ s.cache.limit) :
    Inv measure (recover validName names s) := by
  refine ⟨Recover.recoverFs_inv veritySound, ⟨rfl, rfl, rfl, quota, ?_, qDistinct, qBelow, ?_⟩,
    ?_, ?_, ?_, List.nodup_nil,
    fun _ mem => by simp [recover] at mem,
    fun _ mem => by simp [recover] at mem,
    List.nodup_nil,
    fun _ mem => by simp [recover] at mem,
    fun _ mem => by simp [recover] at mem,
    fun _ _ _ pn => by simp [recover, Recover.recoverFs_pending] at pn,
    fun n i hsn => ?_, ?_⟩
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
    simp [recover, Recover.recoverFs_pending] at pn
  · exact fun _ mem => by simp [recover] at mem
  · have hListed : n ∈ names := complete n i hsn
    have hSealer := Recover.recoverFs_inv (validName := validName) (expectedVerity := none) veritySound
    obtain ⟨f, hf, _⟩ := hSealer n i hsn
    exact .inl ⟨⟨n, f.content, .resident⟩,
      List.mem_filterMap.mpr ⟨n, hListed, by simp [recover] at hsn hf ⊢; simp [hsn, hf]⟩, rfl⟩
  · simpa [State.charge, recover, drainingBytes] using quota

/-- Fast startup recovery with fail-closed `some lookup` establishes BOTH the
full system invariant `Inv` AND `Seal.VerityBound` from kernel fs-verity
soundness (`Recover.KernelVeritySound`) and finite-map filename-to-verity
binding (`Recover.VerityBindsName`), WITHOUT assuming `Recover.VeritySound`. -/
theorem recover_inv_of_verityDigest {measure : Bytes → ι} {verityMeasure : Bytes → Digest}
    (validName : ι → Bool) (names : List ι) (s : State ι)
    (lookup : ι → Option Digest)
    (kernelSound : Recover.KernelVeritySound verityMeasure s.fs)
    (binds : Recover.VerityBindsName validName measure verityMeasure lookup s.fs)
    (qDistinct : (s.cache.quarantined.map (·.id)).Nodup)
    (qBelow : ∀ q ∈ s.cache.quarantined, q.id < s.cache.nextQuarantine)
    (distinct : names.Nodup)
    (complete : ∀ n i, (Recover.recoverFs validName s.fs (some lookup)).sealed n = some i → n ∈ names)
    (quota : (recover validName names s (some lookup)).cache.ledger.total ≤ s.cache.limit) :
    Inv measure (recover validName names s (some lookup)) ∧
      Seal.VerityBound verityMeasure (recover validName names s (some lookup)).fs := by
  have ⟨hSealer, hBound⟩ :=
    Recover.recoverFs_inv_of_verityDigest (validName := validName) kernelSound binds
  refine ⟨⟨hSealer, ⟨rfl, rfl, rfl, quota, ?_, qDistinct, qBelow, ?_⟩,
    ?_, ?_, ?_, List.nodup_nil,
    fun _ mem => by simp [recover] at mem,
    fun _ mem => by simp [recover] at mem,
    List.nodup_nil,
    fun _ mem => by simp [recover] at mem,
    fun _ mem => by simp [recover] at mem,
    fun _ _ _ pn => by simp [recover, Recover.recoverFs_pending] at pn,
    fun n i hsn => ?_, ?_⟩, hBound⟩
  · have keys := rebuilt_keys
      (fun n => ((Recover.recoverFs validName s.fs (some lookup)).sealed n).bind fun i =>
        ((Recover.recoverFs validName s.fs (some lookup)).inode i).map fun f => f.content) names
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
    simp [recover, Recover.recoverFs_pending] at pn
  · exact fun _ mem => by simp [recover] at mem
  · have hListed : n ∈ names := complete n i hsn
    obtain ⟨f, hf, _⟩ := hSealer n i hsn
    exact .inl ⟨⟨n, f.content, .resident⟩,
      List.mem_filterMap.mpr ⟨n, hListed, by simp [recover] at hsn hf ⊢; simp [hsn, hf]⟩, rfl⟩
  · simpa [State.charge, recover, drainingBytes] using quota

/-- Erasing a member `y` from `ys` reduces `(ys.map g).sum` by `g y`. -/
private theorem sum_map_erase {β : Type} [DecidableEq β] (g : β → Nat) :
    ∀ {ys : List β} {y : β}, y ∈ ys → (ys.map g).sum = g y + ((ys.erase y).map g).sum
  | [], _, h => by simp at h
  | x :: xs, y, h => by
    by_cases hxy : x = y
    · subst hxy
      simp
    · simp only [List.erase_cons, beq_iff_eq, hxy, ↓reduceIte, List.map_cons, List.sum_cons]
      have hmem : y ∈ xs := by
        cases List.mem_cons.mp h with
        | inl eq => exact absurd eq.symm hxy
        | inr mem => exact mem
      have ih := sum_map_erase g hmem
      omega

/-- If every element of a duplicate-free list `xs` maps injectively via `k`
into `ys` with `f x ≤ g (k x)`, then `(xs.map f).sum ≤ (ys.map g).sum`. -/
private theorem sum_le_of_inj_bound {α β : Type} [DecidableEq α] [DecidableEq β]
    (f : α → Nat) (g : β → Nat) (k : α → β) :
    ∀ (xs : List α) (ys : List β),
      xs.Nodup →
      (∀ x₁ ∈ xs, ∀ x₂ ∈ xs, k x₁ = k x₂ → x₁ = x₂) →
      (∀ x ∈ xs, k x ∈ ys ∧ f x ≤ g (k x)) →
      (xs.map f).sum ≤ (ys.map g).sum
  | [], _, _, _, _ => Nat.zero_le _
  | x :: xs, ys, hnd, hinj, hbound => by
    obtain ⟨hxNotIn, hndTail⟩ := List.nodup_cons.mp hnd
    obtain ⟨hkMem, hle⟩ := hbound x (List.mem_cons_self ..)
    have herase := sum_map_erase g hkMem
    have ih := sum_le_of_inj_bound f g k xs (ys.erase (k x)) hndTail
      (fun a ha b hb eq => hinj a (List.mem_cons_of_mem _ ha) b (List.mem_cons_of_mem _ hb) eq)
      (fun a ha => by
        obtain ⟨haMem, haLe⟩ := hbound a (List.mem_cons_of_mem _ ha)
        have hne : k a ≠ k x := by
          intro eq
          have : a = x := hinj a (List.mem_cons_of_mem _ ha) x (List.mem_cons_self ..) eq
          exact hxNotIn (this ▸ ha)
        have haErase : k a ∈ ys.erase (k x) := by
          have : ∀ {zs : List β} {u v : β}, u ∈ zs → u ≠ v → u ∈ zs.erase v := by
            intro zs
            induction zs with
            | nil => intro _ _ h; cases h
            | cons z zs' ihz =>
              intro u v hu huv
              by_cases hzv : z = v
              · subst hzv
                simp only [List.erase_cons, beq_self_eq_true, ↓reduceIte]
                cases List.mem_cons.mp hu with
                | inl eq => exact absurd eq huv
                | inr mem => exact mem
              · simp only [List.erase_cons, beq_iff_eq, hzv, ↓reduceIte, List.mem_cons]
                cases List.mem_cons.mp hu with
                | inl eq => exact .inl eq
                | inr mem => exact .inr (ihz mem huv)
          exact this haMem hne
        exact ⟨haErase, haLe⟩)
    simp only [List.map_cons, List.sum_cons]
    omega

omit [DecidableEq ι] in
/-- Total disk charge across both resident and pending cache entries equals
the sum of `e.charge dc` over `entries`. -/
private theorem usage_charged_add_leaving (dc : Nat → Nat) :
    ∀ es : List (Cache.Entry ι),
      Cache.usage Cache.Place.charged es dc + Cache.usage Cache.Place.leaving es dc =
        (es.map (Cache.Entry.charge dc)).sum
  | [] => rfl
  | e :: es => by
    have ih := usage_charged_add_leaving dc es
    cases hp : e.place <;>
      simp [Cache.usage, Cache.Place.charged, Cache.Place.leaving, hp] <;> omega

/-- Reserved bytes sum equals `(rs.map (·.2)).sum`. -/
private theorem reservedBytes_eq_sum :
    ∀ rs : List (Nat × Nat), Cache.reservedBytes rs = (rs.map (·.2)).sum
  | [] => rfl
  | r :: rs => by
    simp [Cache.reservedBytes, reservedBytes_eq_sum rs]

/-- Splitting a list by a boolean predicate preserves the sum of `f`. -/
private theorem sum_map_filter_add_not {α : Type} (p : α → Bool) (f : α → Nat) :
    ∀ xs : List α,
      ((xs.filter p).map f).sum + ((xs.filter fun x => !p x).map f).sum = (xs.map f).sum
  | [] => rfl
  | x :: xs => by
    have ih := sum_map_filter_add_not p f xs
    cases hpx : p x <;> simp [hpx] <;> omega

omit [DecidableEq ι] in
/-- Every entry rebuilt by `recover` is resident, so `usage leaving = 0` and
`usage charged` equals the sum of charges. -/
private theorem usage_rebuilt_entries (dc : Nat → Nat) (g : ι → Option Bytes) :
    ∀ names : List ι,
      let es : List (Cache.Entry ι) :=
        names.filterMap fun n => (g n).map fun body => ⟨n, body, .resident⟩
      Cache.usage Cache.Place.charged es dc = (es.map (Cache.Entry.charge dc)).sum ∧
        Cache.usage Cache.Place.leaving es dc = 0
  | [] => ⟨rfl, rfl⟩
  | n :: ns => by
    have ih := usage_rebuilt_entries dc g ns
    cases hgn : g n with
    | none => simpa [hgn] using ih
    | some body =>
      simp only [List.filterMap_cons, hgn, Option.map_some, Cache.usage, Cache.Place.charged,
        Cache.Place.leaving, List.map_cons, List.sum_cons, ↓reduceIte, Bool.false_eq_true,
        Nat.zero_add]
      exact ⟨by omega, ih.2⟩

private theorem nodup_of_map {α β : Type} (f : α → β) :
    ∀ {xs : List α}, (xs.map f).Nodup → xs.Nodup
  | [], _ => .nil
  | x :: xs, h => by
    simp only [List.map_cons, List.nodup_cons, List.mem_map, not_exists, not_and] at h
    exact List.nodup_cons.mpr ⟨fun mem => h.1 x mem rfl, nodup_of_map f h.2⟩

/-- Post-crash quota bound proved directly from `Inv`: after any crash
`Seal.Op.crash garble keep` and fast metadata recovery `recover validName names`,
every surviving sealed file was either accounted for by a distinct entry in
`s.cache.entries` or backed by a unique open reservation in `s.unrecordedRes`,
so the recovered ledger total never exceeds `s.cache.limit`. -/
theorem recover_quota_bound {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s : State ι}
    {fs : Seal.Fs ι} (validName : ι → Bool) (garble : Nat → Bytes) (keep : ι → Bool)
    (names : List ι) (inv : Inv measure s)
    (crashed : Seal.apply measure s.fs (.crash garble keep) fanoutOf verityMeasure = some fs)
    (distinct : names.Nodup)
    (expectedVerity : Option (ι → Option Digest) := none) :
    (recover validName names { s with fs := fs } expectedVerity).cache.ledger.total ≤ s.cache.limit := by
  have hFsCrash : fs =
      { s.fs with
        inode := fun i => (s.fs.inode i).map fun f =>
          if f.synced then { f with writers := 0 }
          else { f with writers := 0, content := garble i, verity := false, verityDigest := none }
        sealed := fun n => if s.fs.durable n || keep n then s.fs.sealed n else none } := by
    simp only [Seal.apply, Option.some.injEq] at crashed
    exact crashed.symm
  let fs' := Recover.recoverFs validName fs expectedVerity
  let g : ι → Option Bytes := fun n =>
    (fs'.sealed n).bind fun i => (fs'.inode i).map fun f => f.content
  let es : List (Cache.Entry ι) :=
    names.filterMap fun n => (g n).map fun body => ⟨n, body, .resident⟩
  have hSurvive : ∀ n body, g n = some body →
      ∃ i f₀, s.fs.sealed n = some i ∧ s.fs.inode i = some f₀ ∧ body = f₀.content := by
    intro n body hgn
    simp only [g, Option.bind_eq_some_iff, Option.map_eq_some_iff] at hgn
    obtain ⟨i, hsealed', f', hinode', rfl⟩ := hgn
    have hsealedFs : fs.sealed n = some i := by
      simp only [fs', Recover.recoverFs, Recover.sealedKept, Option.filter_eq_some_iff] at hsealed'
      exact hsealed'.1
    have hsealedS : s.fs.sealed n = some i := by
      rw [hFsCrash] at hsealedFs
      dsimp only at hsealedFs
      split at hsealedFs
      · exact hsealedFs
      · simp at hsealedFs
    obtain ⟨f₀, hf₀, good⟩ := inv.sealer n i hsealedS
    have hsynced : f₀.synced = true := good.2.2.2.1
    simp only [fs', Recover.recoverFs, hFsCrash, Option.map_eq_some_iff] at hinode'
    obtain ⟨fMid, hfMid, rfl⟩ := hinode'
    simp only [hf₀, Option.some.injEq] at hfMid
    obtain ⟨_, rfl, rfl⟩ := hfMid
    exact ⟨i, f₀, hsealedS, hf₀, by simp [hsynced]⟩
  have hEsDistinct : (es.map (·.key)).Nodup := by
    refine distinct.sublist ?_
    simpa [es] using rebuilt_keys g names
  have hEsNodup : es.Nodup := nodup_of_map (·.key) hEsDistinct
  have hEsSurvive : ∀ e ∈ es, ∃ i f₀, s.fs.sealed e.key = some i ∧ s.fs.inode i = some f₀ ∧
      e.body = f₀.content := by
    intro e he
    simp only [es, List.mem_filterMap, Option.map_eq_some_iff] at he
    obtain ⟨n, _, body, hgn, rfl⟩ := he
    exact hSurvive n body hgn
  let isUnrec : Cache.Entry ι → Bool := fun e => s.unrecordedRes.any fun p => p.1 == e.key
  let esUnrec := es.filter isUnrec
  let esRec := es.filter fun e => !isUnrec e
  have hSplit := sum_map_filter_add_not isUnrec (Cache.Entry.charge s.cache.diskCharge) es
  have hRecBound : (esRec.map (Cache.Entry.charge s.cache.diskCharge)).sum ≤
      (s.cache.entries.map (Cache.Entry.charge s.cache.diskCharge)).sum := by
    let findEntry : Cache.Entry ι → Cache.Entry ι := fun e =>
      match Cache.find e.key s.cache.entries with
      | some e' => e'
      | none => e
    refine sum_le_of_inj_bound (Cache.Entry.charge s.cache.diskCharge)
      (Cache.Entry.charge s.cache.diskCharge) findEntry esRec s.cache.entries
      (hEsNodup.sublist List.filter_sublist) ?_ ?_
    · intro e₁ he₁ e₂ he₂ heq
      have hNotUnrec1 : ∀ r, (e₁.key, r) ∉ s.unrecordedRes := by
        intro r hr
        have hF := (List.mem_filter.mp he₁).2
        have hAny : isUnrec e₁ = true :=
          List.any_eq_true.mpr ⟨(e₁.key, r), hr, beq_self_eq_true e₁.key⟩
        simp [hAny] at hF
      have hNotUnrec2 : ∀ r, (e₂.key, r) ∉ s.unrecordedRes := by
        intro r hr
        have hF := (List.mem_filter.mp he₂).2
        have hAny : isUnrec e₂ = true :=
          List.any_eq_true.mpr ⟨(e₂.key, r), hr, beq_self_eq_true e₂.key⟩
        simp [hAny] at hF
      obtain ⟨i₁, _, hs₁, _, _⟩ := hEsSurvive e₁ (List.mem_filter.mp he₁).1
      obtain ⟨i₂, _, hs₂, _, _⟩ := hEsSurvive e₂ (List.mem_filter.mp he₂).1
      have hKey1 : (findEntry e₁).key = e₁.key := by
        cases inv.sealedAccounted e₁.key i₁ hs₁ with
        | inl rec =>
          obtain ⟨e', he', hk'⟩ := rec
          have hfind := Cache.find_mem inv.cache.distinct he'
          rw [hk'] at hfind
          simp [findEntry, hfind, hk']
        | inr unrec =>
          obtain ⟨r, hr⟩ := unrec
          exact absurd hr (hNotUnrec1 r)
      have hKey2 : (findEntry e₂).key = e₂.key := by
        cases inv.sealedAccounted e₂.key i₂ hs₂ with
        | inl rec =>
          obtain ⟨e', he', hk'⟩ := rec
          have hfind := Cache.find_mem inv.cache.distinct he'
          rw [hk'] at hfind
          simp [findEntry, hfind, hk']
        | inr unrec =>
          obtain ⟨r, hr⟩ := unrec
          exact absurd hr (hNotUnrec2 r)
      have hSameKey : e₁.key = e₂.key := by
        rw [← hKey1, ← hKey2, heq]
      exact Cache.key_unique hEsDistinct (List.mem_filter.mp he₁).1 (List.mem_filter.mp he₂).1
        hSameKey
    · intro e he
      have hNotUnrec : ∀ r, (e.key, r) ∉ s.unrecordedRes := by
        intro r hr
        have hF := (List.mem_filter.mp he).2
        have hAny : isUnrec e = true :=
          List.any_eq_true.mpr ⟨(e.key, r), hr, beq_self_eq_true e.key⟩
        simp [hAny] at hF
      obtain ⟨i, f₀, hs, hf₀, hbody⟩ := hEsSurvive e (List.mem_filter.mp he).1
      have hNotPend : s.fs.pending e.key = none := by
        cases hpn : s.fs.pending e.key with
        | none => rfl
        | some j =>
          obtain ⟨r, hr⟩ := inv.pendingSealedUnrecorded e.key j i hpn hs
          exact absurd hr (hNotUnrec r)
      cases inv.sealedAccounted e.key i hs with
      | inr unrec =>
        obtain ⟨r, hr⟩ := unrec
        exact absurd hr (hNotUnrec r)
      | inl rec =>
        obtain ⟨e', he', hk'⟩ := rec
        have hfind := Cache.find_mem inv.cache.distinct he'
        rw [hk'] at hfind
        have hplace : e'.place = .resident ∨ (e'.place = .pending ∧ s.fs.pending e'.key = none) := by
          cases hp : e'.place with
          | resident => exact .inl rfl
          | pending => exact .inr ⟨rfl, hk' ▸ hNotPend⟩
        obtain ⟨i', f', hs', hf', hbody'⟩ := inv.backed e' he' hplace
        rw [hk', hs] at hs'
        cases hs'
        rw [hf₀] at hf'
        cases hf'
        simp only [findEntry, hfind, Cache.Entry.charge, hbody, hbody']
        exact ⟨he', Nat.le_refl _⟩
  have hUnrecBound : (esUnrec.map (Cache.Entry.charge s.cache.diskCharge)).sum ≤
      (s.cache.reservations.map (·.2)).sum := by
    let findRes : Cache.Entry ι → Nat × Nat := fun e =>
      match s.unrecordedRes.find? (fun p => p.1 == e.key) with
      | some (_, r) =>
        match Cache.reservation r s.cache.reservations with
        | some amt => (r, amt)
        | none => (r, 0)
      | none => (0, 0)
    have hUnrecFound : ∀ e ∈ esUnrec,
        ∃ r amt, (e.key, r) ∈ s.unrecordedRes ∧
          Cache.reservation r s.cache.reservations = some amt ∧
          findRes e = (r, amt) ∧
          e.charge s.cache.diskCharge ≤ amt := by
      intro e he
      have hIsUnrec : isUnrec e = true := (List.mem_filter.mp he).2
      obtain ⟨i, f₀, hs, hf₀, hbody⟩ := hEsSurvive e (List.mem_filter.mp he).1
      cases hf : s.unrecordedRes.find? (fun p => p.1 == e.key) with
      | none =>
        obtain ⟨p, hp, hpeq⟩ := List.any_eq_true.mp hIsUnrec
        exact absurd (List.find?_eq_none.mp hf p hp) (by simp [hpeq])
      | some p =>
        have hpMem : p ∈ s.unrecordedRes := List.mem_of_find?_eq_some hf
        have hpKey : p.1 = e.key := by
          have := List.find?_some hf
          simpa using this
        have hpEq : p = (e.key, p.2) := by cases p; simp at hpKey; simp [hpKey]
        have hpMem' : (e.key, p.2) ∈ s.unrecordedRes := hpEq ▸ hpMem
        obtain ⟨amt, hamt, hle⟩ := inv.unrecordedCoupled (e.key, p.2) hpMem'
        refine ⟨p.2, amt, hpMem', hamt, ?_, ?_⟩
        · simp [findRes, hf, hamt]
        · simp only [Cache.Entry.charge, hbody]
          exact hle i f₀ hs hf₀
    refine sum_le_of_inj_bound (Cache.Entry.charge s.cache.diskCharge) (·.2) findRes
      esUnrec s.cache.reservations (hEsNodup.sublist List.filter_sublist) ?_ ?_
    · intro e₁ he₁ e₂ he₂ heq
      obtain ⟨r₁, amt₁, hmem₁, _, hfr₁, _⟩ := hUnrecFound e₁ he₁
      obtain ⟨r₂, amt₂, hmem₂, _, hfr₂, _⟩ := hUnrecFound e₂ he₂
      rw [hfr₁, hfr₂] at heq
      have hrEq : r₁ = r₂ := congrArg Prod.fst heq
      subst hrEq
      have hPairEq : (e₁.key, r₁) = (e₂.key, r₁) := by
        have hPair : ∀ {xs : List (ι × Nat)} {x y : ι × Nat},
            (xs.map (·.2)).Nodup → x ∈ xs → y ∈ xs → x.2 = y.2 → x = y := by
          intro xs
          induction xs with
          | nil => intro _ _ _ h; cases h
          | cons hd tl ih =>
            intro x y hnd hx hy eq
            simp only [List.map_cons, List.nodup_cons, List.mem_map, not_exists, not_and] at hnd
            cases List.mem_cons.mp hx with
            | inl hxh =>
              cases List.mem_cons.mp hy with
              | inl hyh => exact hxh.trans hyh.symm
              | inr hyt => exact absurd (hxh ▸ eq).symm (hnd.1 y hyt)
            | inr hxt =>
              cases List.mem_cons.mp hy with
              | inl hyh => exact absurd (hyh ▸ eq) (hnd.1 x hxt)
              | inr hyt => exact ih hnd.2 hxt hyt eq
        exact hPair inv.unrecordedResUnique hmem₁ hmem₂ rfl
      have hKeyEq : e₁.key = e₂.key := congrArg Prod.fst hPairEq
      exact Cache.key_unique hEsDistinct (List.mem_filter.mp he₁).1 (List.mem_filter.mp he₂).1
        hKeyEq
    · intro e he
      obtain ⟨r, amt, _, hamt, hfr, hle⟩ := hUnrecFound e he
      rw [hfr]
      exact ⟨Cache.reservation_mem hamt, hle⟩
  have hUsageRebuilt := usage_rebuilt_entries s.cache.diskCharge g names
  have hUsageOrig := usage_charged_add_leaving s.cache.diskCharge s.cache.entries
  have hResOrig := reservedBytes_eq_sum s.cache.reservations
  have hWithin := inv.within
  have hInvRes := inv.cache.resident
  have hInvPend := inv.cache.pending
  have hInvRsrv := inv.cache.reserved
  have hEsEq :
      (names.filterMap fun n =>
        ((Recover.recoverFs validName fs expectedVerity).sealed n).bind fun i =>
          ((Recover.recoverFs validName fs expectedVerity).inode i).map fun f =>
            (⟨n, f.content, .resident⟩ : Cache.Entry ι)) = es := by
    simp [es, g, fs', Option.map_bind, Function.comp_def]
  simp only [recover, Cache.measured, Cache.Ledger.total, Cache.reservedBytes, hEsEq]
  simp only [State.charge, Cache.Ledger.total] at hWithin
  change ((esUnrec.map (Cache.Entry.charge s.cache.diskCharge)).sum +
    (esRec.map (Cache.Entry.charge s.cache.diskCharge)).sum =
    (es.map (Cache.Entry.charge s.cache.diskCharge)).sum) at hSplit
  change (Cache.usage Cache.Place.charged es s.cache.diskCharge =
      (es.map (Cache.Entry.charge s.cache.diskCharge)).sum ∧
    Cache.usage Cache.Place.leaving es s.cache.diskCharge = 0) at hUsageRebuilt
  omega

/-- The empty system satisfies the invariant. -/
theorem empty_inv (measure : Bytes → ι) (limit grace : Nat) (diskCharge : Nat → Nat := id) :
    Inv measure (State.empty limit grace diskCharge : State ι) :=
  ⟨Seal.empty_inv measure, Cache.empty_inv limit grace diskCharge,
    fun _ mem => by simp [State.empty, Cache.State.empty] at mem,
    fun _ _ pn => by simp [State.empty, Seal.Fs.empty] at pn,
    fun _ mem => by simp [State.empty] at mem,
    List.nodup_nil,
    fun _ mem => by simp [State.empty] at mem,
    fun _ mem => by simp [State.empty] at mem,
    List.nodup_nil,
    fun _ mem => by simp [State.empty] at mem,
    fun _ mem => by simp [State.empty] at mem,
    fun _ _ _ pn => by simp [State.empty, Seal.Fs.empty] at pn,
    fun _ _ hsn => by simp [State.empty, Seal.Fs.empty] at hsn,
    Nat.zero_le _⟩

/-- Every accepted running step preserves `Recover.KernelVeritySound` across
all inodes on disk. -/
theorem kernelVeritySound_step {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s t : State ι} {op : Op ι}
    (ks : Recover.KernelVeritySound verityMeasure s.fs)
    (h : apply measure s op fanoutOf verityMeasure = some t) :
    Recover.KernelVeritySound verityMeasure t.fs := by
  cases op with
  | sealer sealOp resId =>
    simp only [apply] at h
    split at h
    · simp at h
    · cases sealOp <;> dsimp only at h <;> repeat' split at h
      all_goals first
        | (obtain ⟨fs, hfs, rfl⟩ := Option.map_eq_some_iff.mp h
           exact Seal.kernelVerityMatched_step ks hfs)
        | simp at h
  | _ =>
    simp only [apply] at h
    repeat' split at h
    all_goals first
      | (obtain ⟨_, _, rfl⟩ := Option.map_eq_some_iff.mp h; exact ks)
      | (cases h; exact ks)
      | simp at h

omit [DecidableEq ι] in
/-- `Recover.recoverFs` preserves `Recover.KernelVeritySound` across all inodes
(it only resets `writers := 0, synced := true`, leaving `content`, `verity`, and
`verityDigest` unchanged). -/
theorem recoverFs_kernelVeritySound {validName : ι → Bool} {verityMeasure : Bytes → Digest}
    {s : Seal.Fs ι} {expectedVerity : Option (ι → Option Digest)}
    (ks : Recover.KernelVeritySound verityMeasure s) :
    Recover.KernelVeritySound verityMeasure (Recover.recoverFs validName s expectedVerity) := by
  intro i f hf hVer
  simp only [Recover.recoverFs, Option.map_eq_some_iff] at hf
  obtain ⟨g, hg, rfl⟩ := hf
  exact ks i g hg hVer

/-- Both the system invariant `Inv` AND `Recover.KernelVeritySound` hold in
every state reachable by steps of the running system and by crashes followed
by either legacy metadata recovery (`restart`) or fail-closed fs-verity digest
verified recovery (`restartWithVerity`). -/
theorem reachable_inv_and_kernelVerity {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {limit grace : Nat}
    {diskCharge : Nat → Nat} {s : State ι}
    (reach : Star (Step measure fanoutOf verityMeasure) (State.empty limit grace diskCharge) s) :
    Inv measure s ∧ Recover.KernelVeritySound verityMeasure s.fs := by
  refine Star.invariant
    (inv := fun u => Inv measure u ∧ Recover.KernelVeritySound verityMeasure u.fs)
    (fun s t ⟨inv, ks⟩ step => ?_) reach
    ⟨empty_inv measure limit grace diskCharge, fun _ _ h => by simp [State.empty, Seal.Fs.empty] at h⟩
  cases step with
  | op op accepted => exact ⟨inv_step inv accepted, kernelVeritySound_step ks accepted⟩
  | restart validName garble keep names crashed distinct complete =>
    have vs : Recover.VeritySound measure _ :=
      Recover.VeritySound.of_inv (Seal.inv_step inv.sealer crashed)
    have quota := recover_quota_bound validName garble keep names inv crashed distinct
    have ks' := recoverFs_kernelVeritySound (validName := validName) (expectedVerity := none)
      (Seal.kernelVerityMatched_step ks crashed)
    exact ⟨recover_inv validName names _ vs inv.cache.quarantinedDistinct
      inv.cache.quarantinedBelow distinct complete quota, ks'⟩
  | restartWithVerity validName lookup binds garble keep names crashed distinct complete =>
    have ksCrash := Seal.kernelVerityMatched_step ks crashed
    have quota := recover_quota_bound validName garble keep names inv crashed distinct (some lookup)
    have ⟨hInv, _⟩ := recover_inv_of_verityDigest validName names { s with fs := _ } lookup ksCrash binds
      inv.cache.quarantinedDistinct inv.cache.quarantinedBelow distinct complete quota
    exact ⟨hInv, recoverFs_kernelVeritySound (validName := validName) (expectedVerity := some lookup) ksCrash⟩

/-- The invariant holds in every state reachable by steps of the running
system and by crashes followed by fast metadata or verity-verified recovery. -/
theorem reachable_inv {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {limit grace : Nat}
    {diskCharge : Nat → Nat} {s : State ι}
    (reach : Star (Step measure fanoutOf verityMeasure) (State.empty limit grace diskCharge) s) :
    Inv measure s :=
  (reachable_inv_and_kernelVerity reach).1

/-- Every step preserves `cache.limit` and `cache.diskCharge`. -/
theorem step_preserves_config {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s t : State ι}
    (step : Step measure fanoutOf verityMeasure s t) :
    t.cache.limit = s.cache.limit ∧ t.cache.diskCharge = s.cache.diskCharge := by
  cases step with
  | op op accepted =>
    cases op with
    | sealer sealOp resId =>
      simp only [apply] at accepted
      split at accepted
      · simp at accepted
      · cases sealOp <;> dsimp only at accepted <;> repeat' split at accepted
        all_goals first
          | (obtain ⟨_, _, rfl⟩ := Option.map_eq_some_iff.mp accepted; exact ⟨rfl, rfl⟩)
          | simp at accepted
    | reserve id amount =>
      simp only [apply] at accepted
      split at accepted
      · obtain ⟨c, hc, rfl⟩ := Option.map_eq_some_iff.mp accepted
        obtain ⟨_, lim, dc, _, _⟩ := reserve_shape hc
        exact ⟨lim, dc⟩
      · simp at accepted
    | cache cop =>
      simp only [apply] at accepted
      split at accepted
      · next isQuiet =>
        cases cop <;> dsimp only at accepted <;> try split at accepted
        all_goals first
          | (obtain ⟨c, hc, rfl⟩ := Option.map_eq_some_iff.mp accepted
             obtain ⟨_, lim, dc, _, _⟩ := quiet_shape isQuiet hc
             exact ⟨lim, dc⟩)
          | simp at accepted
      · simp at accepted
    | record res name =>
      simp only [apply] at accepted
      repeat' split at accepted
      all_goals first
        | (obtain ⟨c, hc, rfl⟩ := Option.map_eq_some_iff.mp accepted
           cacheStep hc; exact ⟨rfl, rfl⟩)
        | simp at accepted
    | «open» _ _ _ | close _ | rename _ =>
      simp only [apply] at accepted
      repeat' split at accepted
      all_goals first | (cases accepted; exact ⟨rfl, rfl⟩) | simp at accepted
    | retire _ | restore _ | unlink _ =>
      simp only [apply] at accepted
      repeat' split at accepted
      all_goals first
        | (obtain ⟨c, hc, rfl⟩ := Option.map_eq_some_iff.mp accepted
           cacheStep hc; exact ⟨rfl, rfl⟩)
        | simp at accepted
  | restart _ _ _ _ _ _ _ => exact ⟨rfl, rfl⟩
  | restartWithVerity _ _ _ _ _ _ _ _ _ => exact ⟨rfl, rfl⟩

/-- End-to-end quota theorem for `State.emptyFor`: starting from a `QuotaSetup`
for disclosure domain `domain`, every reachable state keeps
`s.cache.limit = quota.cacheLimit domain`,
`s.cache.diskCharge = sealedDiskCharge quota.blockSize`, and
`s.charge ≤ quota.cacheLimit domain ≤ quota.size domain`. -/
theorem reachableFor_quota_bound {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest}
    {quota : QuotaSetup} {domain : Domains.Domain} {grace : Nat} {s : State ι}
    (reach : Star (Step measure fanoutOf verityMeasure) (State.emptyFor quota domain grace) s) :
    Inv measure s ∧
      s.cache.limit = quota.cacheLimit domain ∧
      s.cache.diskCharge = sealedDiskCharge quota.blockSize ∧
      s.charge ≤ quota.cacheLimit domain ∧
      s.charge ≤ quota.size domain := by
  have inv := reachable_inv reach
  have cfg : s.cache.limit = quota.cacheLimit domain ∧
      s.cache.diskCharge = sealedDiskCharge quota.blockSize :=
    Star.invariant
      (inv := fun u => u.cache.limit = quota.cacheLimit domain ∧
        u.cache.diskCharge = sealedDiskCharge quota.blockSize)
      (fun _ _ h st =>
        let ⟨hl, hd⟩ := step_preserves_config st
        ⟨hl.trans h.1, hd.trans h.2⟩)
      reach ⟨rfl, rfl⟩
  have hBound : s.charge ≤ quota.cacheLimit domain := cfg.1 ▸ inv.within
  exact ⟨inv, cfg.1, cfg.2, hBound, Nat.le_trans hBound (quota.cacheLimit_le domain)⟩

/-- Cancel-after-link quota bypass is impossible: once a file has been linked
into `sealed/` under reservation `r` (so `(name, r) ∈ s.unrecordedRes`),
cancelling `r` is refused until `Op.record` settles it. -/
theorem cancel_after_link_refused {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest}
    {s : State ι} {name : ι} {r : Nat}
    (linked : (name, r) ∈ s.unrecordedRes) :
    apply measure s (.cache (.cancel r)) fanoutOf verityMeasure = none := by
  have hAny : s.unrecordedRes.any (fun p => p.2 == r) = true :=
    List.any_eq_true.mpr ⟨(name, r), linked, beq_self_eq_true r⟩
  simp [apply, quiet, hAny]

/-- Every file present in `sealed/` that has not yet been recorded in
`cache.entries` is backed by an active open reservation in `cache.reservations`. -/
theorem unrecorded_has_active_reservation {measure : Bytes → ι} {s : State ι}
    (inv : Inv measure s) {n : ι} {i : Nat}
    (sealed : s.fs.sealed n = some i)
    (notRecorded : ∀ e ∈ s.cache.entries, e.key ≠ n) :
    ∃ r amt, (n, r) ∈ s.unrecordedRes ∧ Cache.reservation r s.cache.reservations = some amt := by
  cases inv.sealedAccounted n i sealed with
  | inl rec =>
    obtain ⟨e, mem, key⟩ := rec
    exact absurd key (notRecorded e mem)
  | inr unrec =>
    obtain ⟨r, hr⟩ := unrec
    obtain ⟨amt, hamt, _⟩ := inv.unrecordedCoupled (n, r) hr
    exact ⟨r, amt, hr, hamt⟩

/-- Concurrent re-seal does not deadlock eviction or recording: when a pending
eviction (`s.fs.pending name = some oldI`) races with a concurrent re-seal of the
same `name` (`s.fs.sealed name = some newI`, `(name, res) ∈ s.unrecordedRes`,
staging cleaned up, durable), `Op.unlink name` succeeds immediately and removes
the old pending entry, and `Op.record res name` then succeeds and admits the
newly sealed file as resident while preserving `Inv`. -/
theorem concurrent_reseal_no_deadlock {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest}
    {s : State ι} {name : ι} {oldI newI res : Nat} {f : Seal.File}
    (inv : Inv measure s)
    (hPend : s.fs.pending name = some oldI)
    (hSealed : s.fs.sealed name = some newI)
    (hInode : s.fs.inode newI = some f)
    (hDurable : s.fs.durable name = true)
    (hUnrec : (name, res) ∈ s.unrecordedRes)
    (hNoStaging : s.stagingRes.any (fun p => p.2 == res) = false) :
    ∃ s₁ s₂,
      apply measure s (.unlink name) fanoutOf verityMeasure = some s₁ ∧
      apply measure s₁ (.record res name) fanoutOf verityMeasure = some s₂ ∧
      Inv measure s₂ ∧
      (∃ e ∈ s₂.cache.entries, e.key = name ∧ e.place = .resident ∧ e.body = f.content) := by
  obtain ⟨eOld, hOldMem, hOldKey, hOldPlace⟩ := inv.pendingBacked name oldI hPend
  have hFindOld : Cache.find name s.cache.entries = some eOld := by
    have := Cache.find_mem inv.cache.distinct hOldMem
    rwa [hOldKey] at this
  have hUnlinkCache : ∃ c₁, Cache.apply measure s.cache (.unlink name) = some c₁ := by
    simp [Cache.apply, hFindOld, hOldPlace]
  obtain ⟨c₁, hc₁⟩ := hUnlinkCache
  let s₁ : State ι :=
    { s with
      fs := { s.fs with pending := fun n => if n = name then none else s.fs.pending n }
      cache := c₁
      draining :=
        if s.handles.any fun h => h.inode == oldI then
          (oldI, eOld.charge s.cache.diskCharge) :: s.draining
        else s.draining }
  have hStep1 : apply measure s (.unlink name) fanoutOf verityMeasure = some s₁ := by
    simp [apply, hPend, hFindOld, hc₁, s₁]
  have inv₁ := inv_step inv hStep1
  obtain ⟨_, _, hEntries₁, _, hDc₁, hRes₁, _⟩ := unlink_shape inv.cache hc₁
  have hFindNone₁ : Cache.find name c₁.entries = none := by
    rw [hEntries₁]
    simp only [Cache.find, Cache.remove, List.find?_eq_none]
    intro e mem
    obtain ⟨_, hne⟩ := List.mem_filter.mp mem
    simpa using hne
  obtain ⟨amt, hAmt, hChargeLe⟩ := inv.unrecordedCoupled (name, res) hUnrec
  have hAmt₁ : Cache.reservation res c₁.reservations = some amt := hRes₁ ▸ hAmt
  have hGood : Seal.Good measure name f := by
    obtain ⟨f', hf', good⟩ := inv.sealer name newI hSealed
    rw [hInode] at hf'
    cases hf'
    exact good
  have hMeas : measure f.content = name := hGood.2.2.2.2.2
  have hFits : c₁.diskCharge f.content.length ≤ amt := hDc₁ ▸ hChargeLe newI f hSealed hInode
  have hAdmitCache : ∃ c₂, Cache.apply measure c₁ (.admit res name f.content) = some c₂ ∧
      c₂.entries = ⟨name, f.content, .resident⟩ :: c₁.entries := by
    simp [Cache.apply, hAmt₁, hFindNone₁, hMeas, hFits]
  obtain ⟨c₂, hc₂, hEntries₂⟩ := hAdmitCache
  have hAnyUnrec : s₁.unrecordedRes.any (fun p => p.1 == name && p.2 == res) = true :=
    List.any_eq_true.mpr ⟨(name, res), hUnrec, by simp⟩
  let s₂ : State ι :=
    { s₁ with
      cache := c₂
      unrecordedRes := s₁.unrecordedRes.filter fun p => p.1 != name }
  have hStep2 : apply measure s₁ (.record res name) fanoutOf verityMeasure = some s₂ := by
    simp [apply, s₁, hSealed, hInode, hDurable, hAnyUnrec, hNoStaging, hc₂, s₂]
  have inv₂ := inv_step inv₁ hStep2
  exact ⟨s₁, s₂, hStep1, hStep2, inv₂,
    ⟨⟨name, f.content, .resident⟩, hEntries₂ ▸ List.mem_cons_self .., rfl, rfl, rfl⟩⟩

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
  (inv.handles h mem).imp fun _ held => ⟨held.1, held.2.2.2.2.2.2, held.2.1⟩

/-- No step of the running system takes a descriptor from its reader except
the reader's own close. Evicting the entry does not: the name goes, the file
stays until the descriptor closes. -/
theorem handle_kept {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s t : State ι} {op : Op ι}
    {h : Handle ι} (step : apply measure s op fanoutOf verityMeasure = some t)
    (mem : h ∈ s.handles) :
    h ∈ t.handles ∨ op = .close h.id := by
  cases op with
  | sealer sealOp resId =>
    simp only [apply] at step
    split at step
    · simp at step
    · cases sealOp <;> dsimp only at step <;> repeat' split at step
      all_goals first
        | (obtain ⟨_, _, rfl⟩ := Option.map_eq_some_iff.mp step; exact .inl mem)
        | simp at step
  | cache cop =>
    simp only [apply] at step
    split at step
    · cases cop <;> dsimp only at step <;> try split at step
      all_goals first
        | (obtain ⟨_, _, rfl⟩ := Option.map_eq_some_iff.mp step; exact .inl mem)
        | simp at step
    · simp at step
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
theorem sealed_origin {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s t : State ι} {op : Op ι}
    {n : ι} {i : Nat} (step : apply measure s op fanoutOf verityMeasure = some t)
    (named : t.fs.sealed n = some i) :
    s.fs.sealed n = some i ∨ ∃ sealerOp resId, op = .sealer sealerOp resId := by
  cases op with
  | sealer sealOp resId => exact .inr ⟨sealOp, resId, rfl⟩
  | cache cop =>
    simp only [apply] at step
    split at step
    · cases cop <;> dsimp only at step <;> try split at step
      all_goals first
        | (obtain ⟨_, _, rfl⟩ := Option.map_eq_some_iff.mp step; exact .inl named)
        | simp at step
    · simp at step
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
  have sameName : h.name = name := goodH.2.2.2.2.2.symm.trans goodN.2.2.2.2.2
  have hfalse := List.any_eq_false.mp noHandle h hmem
  simp [sameName] at hfalse

/-- Under the system invariant, a resident entry is never simultaneously in
`pending/`. -/
theorem resident_not_in_pending {measure : Bytes → ι} {s : State ι} (inv : Inv measure s)
    {e : Cache.Entry ι} (mem : e ∈ s.cache.entries) (resident : e.place = .resident) :
    s.fs.pending e.key = none := by
  cases hp : s.fs.pending e.key with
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
`handles`, and immediately reduces `State.charge` by `e.charge s.cache.diskCharge`. -/
theorem evictOne_frees {measure : Bytes → ι} {s : State ι} {e : Cache.Entry ι}
    (inv : Inv measure s) (mem : e ∈ s.cache.entries) (resident : e.place = .resident)
    (reclaimable : nonReclaimable s e.key = false) :
    (evictOne measure s e.key).cache.entries = Cache.remove e.key s.cache.entries ∧
      (evictOne measure s e.key).cache.leases = s.cache.leases ∧
      (evictOne measure s e.key).cache.now = s.cache.now ∧
      (evictOne measure s e.key).cache.limit = s.cache.limit ∧
      (evictOne measure s e.key).cache.diskCharge = s.cache.diskCharge ∧
      (evictOne measure s e.key).cache.reservations = s.cache.reservations ∧
      (evictOne measure s e.key).handles = s.handles ∧
      (evictOne measure s e.key).draining = s.draining ∧
      (evictOne measure s e.key).charge + e.charge s.cache.diskCharge = s.charge := by
  simp only [nonReclaimable, Bool.or_eq_false_iff] at reclaimable
  obtain ⟨unpinned, noHandle⟩ := reclaimable
  obtain ⟨i, f, sealed, _, _⟩ := inv.backed e mem (.inl resident)
  have noIno := no_open_handle_no_inode_match inv sealed noHandle
  have notPend := resident_not_in_pending inv mem resident
  have found := Cache.find_mem inv.cache.distinct mem
  obtain ⟨c₁, hretC, c₁Entries, c₁Leases, c₁Now, c₁Limit, c₁Charge, c₁Res⟩ :
      ∃ c₁, Cache.apply measure s.cache (.retire e.key) = some c₁ ∧
        c₁.entries = Cache.update e.key (fun x => { x with place := .pending }) s.cache.entries ∧
        c₁.leases = s.cache.leases ∧ c₁.now = s.cache.now ∧ c₁.limit = s.cache.limit ∧
        c₁.diskCharge = s.cache.diskCharge ∧ c₁.reservations = s.cache.reservations := by
    simp [Cache.apply, found, resident, unpinned]
  obtain ⟨_, _, _, _, _, _, _, _, hretTot⟩ := retire_shape inv.cache hretC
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
      cache := c₁ }
  have hren : apply measure { s with cache := c₁ } (.rename e.key) = some s₂ := by
    simp [apply, sealed, found₁, notPend, s₂]
  have inv₂ := inv_step inv₁ hren
  obtain ⟨c₃, hunkC, c₃Entries, c₃Leases, c₃Now, c₃Limit, c₃Charge, c₃Res⟩ :
      ∃ c₃, Cache.apply measure c₁ (.unlink e.key) = some c₃ ∧
        c₃.entries = Cache.remove e.key c₁.entries ∧
        c₃.leases = c₁.leases ∧ c₃.now = c₁.now ∧ c₃.limit = c₁.limit ∧
        c₃.diskCharge = c₁.diskCharge ∧ c₃.reservations = c₁.reservations := by
    simp [Cache.apply, found₁]
  have ⟨e', hf', _, _, _, _, hunkTot⟩ := unlink_shape inv₂.cache hunkC
  rw [found₁] at hf'
  cases hf'
  let s₃ : State ι :=
    { s₂ with
      fs := { s₂.fs with pending := fun n => if n = e.key then none else s₂.fs.pending n }
      cache := c₃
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
    c₃Charge.trans c₁Charge, c₃Res.trans c₁Res, rfl, rfl, ?_⟩
  simp only [State.charge, s₃]
  dsimp only [s₂] at hunkTot
  simp only [Cache.Entry.charge, c₁Charge] at hunkTot ⊢
  omega

/-- Evicting distinct resident entries that are neither pinned nor held by open
handles frees exactly their total bytes from `State.charge`. -/
theorem evict_frees {measure : Bytes → ι} :
    ∀ (victims : List (Evict.Item ι)) {s : State ι}, Inv measure s →
      (victims.map (·.key)).Nodup →
      (∀ v ∈ victims, ∃ e ∈ s.cache.entries,
        e.key = v.key ∧ e.charge s.cache.diskCharge = v.size ∧ e.place = .resident ∧
          nonReclaimable s e.key = false) →
      (evict measure s victims).charge + Evict.bytes victims = s.charge ∧
        (evict measure s victims).cache.limit = s.cache.limit ∧
        (evict measure s victims).cache.reservations = s.cache.reservations
  | [], _, _, _, _ => ⟨rfl, rfl, rfl⟩
  | v :: rest, s, inv, distinct, ok => by
    obtain ⟨e, mem, key, size, resident, reclaimable⟩ := ok v (List.mem_cons_self ..)
    obtain ⟨entries, leases, now, limit, charge, reservations, handles, _, totalCharge⟩ :=
      evictOne_frees (measure := measure) inv mem resident reclaimable
    rw [key] at entries leases now limit charge reservations handles totalCharge
    simp only [List.map_cons, List.nodup_cons, List.mem_map, not_exists, not_and] at distinct
    have ih := evict_frees (measure := measure) rest (evictOne_inv inv v.key) distinct.2
      fun w later => by
        obtain ⟨x, member, xkey, xsize, xres, xrec⟩ := ok w (List.mem_cons_of_mem _ later)
        refine ⟨x, ?_, xkey, charge ▸ xsize, xres, ?_⟩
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
      e.key = v.key ∧ e.charge s.cache.diskCharge = v.size ∧ e.place = .resident ∧
        nonReclaimable s e.key = false := by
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
