import Terrane.Base
import Terrane.Ident
import Terrane.Relation

/-!
# The host cache directory and the sealer

The host cache is one directory tree on one filesystem that has fs-verity and
project quotas. Two programs share it. `terrane-cached` fetches and verifies
chunk bodies, keeps the ledger and the leases, and decides what is deleted.
`terrane-seal` runs as its own user with no network and does one thing: it
turns a file the cache has verified into an immutable file under `sealed/`.
It is the only writer of `sealed/`, `staging/`, and `pending/`, so a fault in
the larger, network-facing cache cannot put a wrong byte under a sealed name.
`staging/` carries mode `0o2700` (`stagingDirMode`, owned by
`terrane-seal:terrane-cache` with setgid) so newly created staging files
inherit group `terrane-cache` at `open(O_CREAT)` — on Linux, directory setgid
applies on `open(O_CREAT)` / `mkdir`, NOT on `link(2)`. `sealed/` carries mode
`0o2750` (`sealedDirMode`, owned by `terrane-seal:terrane-cache`) so fan-out
subdirectories inherit group `terrane-cache` and `terrane-cached` can traverse
and open sealed files read-only (`0o440`, `sealedMode`), while only
`terrane-seal` can create, link, rename, or unlink names.

This module fixes the directory layout (`Dir`, the path functions, the file
modes) and specifies the sealer. A sealed file's content id is `Ident.fileId`
(BLAKE3-256 over `"terrane-file-v1"`, a zero byte, and the file's bytes),
written as 64 lowercase hexadecimal digits (`sealedHex`, `sealedPathOf`), the
same identifier used by `Terrane.Format.Index` and `Terrane.Composefs`.

## Sealing

The cache hands the sealer a read-only descriptor and a claim: the content id
the bytes should have and their length. The sealer runs these steps in order
(`procedure`):

1. create a fresh file in `staging/`, mode `stagingMode`;
2. copy exactly the claimed number of bytes from the descriptor;
3. close every writable descriptor;
4. enable fs-verity (the kernel refuses while a writer exists);
5. set mode `sealedMode`;
6. fsync the file;
7. measure the file and hard-link it as `sealed/<aa>/<id>` only if the
   measured id and length equal the claim; `link` never replaces a name, and
   if the name exists the other copy won and this sealer also reports
   success;
8. fsync the directory;
9. unlink the staging name, and only then report success (`System.apply .record`
   expects the staging entry to be unlinked, matching `Inv.stagingCoupled`).

The sealer never trusts the claim: the name it links is the name it measured.
The model lets any sealer take any step on any staging file at any time, and
lets the machine crash between any two steps (`Op.crash`: writers vanish,
data not yet fsynced is replaced by arbitrary bytes, a name linked but not
yet made durable may vanish). Every theorem holds for all such interleavings.

## Filesystem facts relied on

Each is the guard of one step of `apply`:

* `File.writable`: a verity-enabled file cannot be written, through any name.
* `File.verityAllowed`: verity cannot be enabled while a writer exists, and
  no writer can be opened afterwards.
* `link` either creates the name atomically or fails because it exists; it
  never replaces (`Op.link`).
* fsynced data, and a directory entry made before a directory fsync, survive
  a crash (`Op.crash`).

One cryptographic fact is a hypothesis of `sealed_content_stable` only: the
content id function has no collisions.

## Theorems

* `reachable_inv`: in every reachable state every name in `sealed/` denotes a
  file that is verity-enabled, mode `sealedMode`, durable, without writers,
  and whose content measures to the name.
* `sealed_name_stable`: a sealed name keeps denoting the same file; the only
  exception is a crash before the directory fsync, which removes the name.
* `sealed_content_stable`: the bytes under a sealed name never change, when
  the content id has no collisions.
* `good_stable`: a file that is good stays good with the same bytes through
  every operation and crash, with or without a name: an open descriptor
  outlives the name it was opened by.
* `link_refuses_false_claim`: a claim that differs from the measured id or
  length never produces a name.
* `link_succeeds`: a sealer whose file passes the checks always succeeds, and
  if the name existed it still denotes the earlier file: concurrent sealers
  of one content all succeed and leave one file.
* `seal_succeeds`: the nine steps, run on fresh names with a true claim, are
  all accepted and leave the claimed name present and durable.
* `seal_false_claim`: run with a false claim they leave `sealed/` unchanged.
* `crash_only_removes`: a crash adds no sealed name; with `reachable_inv`,
  whatever a crash interrupts leaves residue only in `staging/`.
-/

namespace Terrane.Host

/-! ## Layout -/

/-- The two programs that write the cache directory. -/
inductive Program where
  /-- `terrane-seal`. -/
  | seal
  /-- `terrane-cached`. -/
  | cached
  deriving DecidableEq, Repr

/-- The directories under the cache root. All are on one filesystem, so a
rename between any two of them is atomic. -/
inductive Dir where
  /-- Verified chunk bodies in their at-rest encoding. -/
  | chunks
  /-- Whole files, verity-enabled, named by content id. -/
  | sealed
  /-- The sealer's files in progress. Nothing here is ever read as content. -/
  | staging
  /-- Sealed files renamed here are being deleted. -/
  | pending
  /-- Entries that failed verification on read, kept for inspection. -/
  | quarantine
  /-- The lease table and the reservation journal. -/
  | state
  deriving DecidableEq, Repr

/-- A directory's name under the cache root. -/
def Dir.name : Dir → String
  | .chunks => "chunks"
  | .sealed => "sealed"
  | .staging => "staging"
  | .pending => "pending"
  | .quarantine => "quarantine"
  | .state => "state"

/-- The only program that creates, renames, or unlinks names in a directory.
The other program has read and search permission at most. -/
def Dir.writer : Dir → Program
  | .chunks => .cached
  | .sealed => .seal
  | .staging => .seal
  | .pending => .seal
  | .quarantine => .cached
  | .state => .cached

/-- Mode of the `staging/` directory: owned by `terrane-seal`, group
`terrane-cache` with setgid (`0o2700`) so newly created staging inodes inherit
group `terrane-cache` on `open(O_CREAT)` (Linux `link(2)` does NOT change inode
GID) while denying non-owner access to in-progress files. -/
def stagingDirMode : Nat := 0o2700

/-- Mode of the `sealed/` directory: owned by `terrane-seal`, group
`terrane-cache` with setgid (`0o2750`) so fan-out subdirectories created under
`sealed/` inherit group `terrane-cache` and `terrane-cached` can traverse and
open sealed files read-only while only `terrane-seal` can modify names. -/
def sealedDirMode : Nat := 0o2750

/-- Mode of a file in `staging/` while it is written. -/
def stagingMode : Nat := 0o600

/-- Mode of a file in `sealed/`: readable by its owner (`terrane-seal`) and
the `terrane-cache` group (inherited at `open(O_CREAT)` from setgid `0o2700`
`staging/`), and writable by no one (`0o440`). `terrane-cached` opens sealed
files read-only to hand descriptors to readers and mount overlays; readers
receive an open descriptor from the cache and never open the path directly. -/
def sealedMode : Nat := 0o440

/-- Mode of a chunk body in `chunks/`. -/
def chunkMode : Nat := 0o400

/-- The fan-out directory of an id: its first two hex digits. -/
def fanout (hex : String) : String :=
  String.ofList (hex.toList.take 2)

/-- The 64 lowercase hex digits of a file's sealed content id (`Ident.fileId`,
domain `"terrane-file-v1"`, no `blake3:` prefix), matching `Format.Index.fileId`
and `Composefs`. -/
def sealedIdHex (bytes : Bytes) : Bytes :=
  Ident.hexEncode (Ident.fileId bytes).bytes

/-- The string form of `sealedIdHex`: 64 lowercase hexadecimal digits. -/
def sealedHex (bytes : Bytes) : String :=
  String.ofList ((sealedIdHex bytes).map fun b => Char.ofNat b.toNat)

/-- Path of a sealed file, relative to the cache root: `sealed/<aa>/<hex>`,
where `hex` is the 64 lowercase hex digits of `Ident.fileId` (no `blake3:`
prefix) and `aa` its first two digits. -/
def sealedPath (hex : String) : String :=
  s!"{Dir.sealed.name}/{fanout hex}/{hex}"

/-- Path of a sealed file for `bytes`, relative to the cache root:
`sealed/<aa>/<64-hex>` using `Ident.fileId` (`"terrane-file-v1"`). -/
def sealedPathOf (bytes : Bytes) : String :=
  sealedPath (sealedHex bytes)

/-- A sealed-file hex identifier is always 64 lowercase hex digits. -/
theorem sealedIdHex_length (bytes : Bytes) : (sealedIdHex bytes).length = 64 := by
  simp only [sealedIdHex, Ident.hexEncode_length, Ident.fileId_length]

/-- Under any injective hash function `h`, hex-encoded `Ident.fileIdWith h`
uniquely determines the file's bytes. -/
theorem sealedIdHexWith_injective {h : Bytes → Bytes} (inj : Blake3.HashInjective h) {a b : Bytes}
    (same : Ident.hexEncode (Ident.fileIdWith h a).bytes = Ident.hexEncode (Ident.fileIdWith h b).bytes) :
    a = b := by
  have hd := congrArg Ident.hexDecode same
  simp only [Ident.hexDecode_hexEncode, Option.some.injEq] at hd
  exact Ident.fileIdWith_injective inj
    (by cases ha : Ident.fileIdWith h a; cases hb : Ident.fileIdWith h b; simp_all)

/-- Concrete pair-collision dichotomy: two files with the same 64-hex sealed id
either have equal bytes or their exact `Ident.filePreimage`s collide under
`Blake3.hash256`. -/
theorem sealedIdHex_eq_or_collides {a b : Bytes} (same : sealedIdHex a = sealedIdHex b) :
    a = b ∨ Blake3.Collides Blake3.hash256 (Ident.filePreimage a) (Ident.filePreimage b) := by
  have h := congrArg Ident.hexDecode same
  simp only [sealedIdHex, Ident.hexDecode_hexEncode, Option.some.injEq] at h
  exact Ident.fileId_eq_or_collides (by cases ha : Ident.fileId a; cases hb : Ident.fileId b; simp_all)

/-- Path of a chunk body: `chunks/<aa>/<hex>` for the chunk id's hex digits. -/
def chunkPath (hex : String) : String :=
  s!"{Dir.chunks.name}/{fanout hex}/{hex}"

/-- Name of a chunk body while the cache writes it. The cache renames it to
`chunkPath` only after the body verified, so a name without a suffix is never
an unverified body. Recovery unlinks every name with this suffix. -/
def chunkTempPath (hex : String) : String :=
  chunkPath hex ++ ".tmp"

/-- Name of a chunk body in the first phase of delete. The cache cannot write
`pending/`, so a chunk body's pending name is a sibling of its own name. -/
def chunkPendingPath (hex : String) : String :=
  chunkPath hex ++ ".pending"

/-- Path of a sealed file in the first phase of delete: `pending/<hex>`. -/
def pendingPath (hex : String) : String :=
  s!"{Dir.pending.name}/{hex}"

/-- Path of a quarantined entry: `quarantine/<hex>-<qid>`, with a distinct
quarantine id so re-fetching the same key never collides with an unpurged
quarantined copy. -/
def quarantinePath (hex : String) (qid : Nat) : String :=
  s!"{Dir.quarantine.name}/{hex}-{qid}"

/-- Path of the lease table, the one file recovery reads and trusts. -/
def leaseTablePath : String :=
  s!"{Dir.state.name}/leases"

/-- Path of the reservation journal. Recovery discards it: the writes it
covered died with the process. -/
def reservationsPath : String :=
  s!"{Dir.state.name}/reservations"

namespace Seal

/-! ## State -/

/-- One file (an inode). Hard links share it: a change through one name is
seen through every name. -/
structure File where
  /-- The bytes. -/
  content : Bytes
  /-- Descriptors open for writing. -/
  writers : Nat
  /-- Whether fs-verity is enabled. -/
  verity : Bool
  /-- Permission bits. -/
  mode : Nat
  /-- Whether the content has been fsynced since it last changed. -/
  synced : Bool
  /-- Whether the inode's group is `terrane-cache`, inherited at `open(O_CREAT)`
  from the setgid `0o2700` `staging/` directory (or set via `fchown` prior to
  `link(2)`). -/
  cacheGroup : Bool := true
  /-- Kernel fs-verity digest (`FS_IOC_MEASURE_VERITY`), populated when
  fs-verity is enabled (`none` until `enableVerity`). -/
  verityDigest : Option Digest := none
  deriving DecidableEq, Repr

/-- Filesystem fact: a file can be written only while verity is off. -/
def File.writable (f : File) : Bool :=
  !f.verity

/-- Filesystem fact: verity can be enabled only when no descriptor is open
for writing and fs-verity is not already enabled (`FS_IOC_ENABLE_VERITY`
returns `EEXIST` on a second call). Once it is enabled the kernel opens no new
writer. -/
def File.verityAllowed (f : File) : Bool :=
  f.writers == 0 && !f.verity

/-- What the cache asks the sealer to seal: the content id the bytes should
have and how many bytes there are. -/
structure Claim (ι : Type) where
  /-- The content id the cache computed. -/
  id : ι
  /-- The file's length in bytes. -/
  length : Nat

/-- The part of the filesystem the sealer acts on (`staging/`, `sealed/`, and
`pending/`). `ι` is the type of content ids. -/
structure Fs (ι : Type) where
  /-- The files, by inode number. -/
  inode : Nat → Option File
  /-- `staging/`: name to inode. -/
  staging : Nat → Option Nat
  /-- `sealed/`: content id to inode. -/
  sealed : ι → Option Nat
  /-- Whether a sealed name was present at the last directory fsync. -/
  durable : ι → Bool
  /-- `pending/`: content id to inode, for sealed files renamed out of `sealed/`
  and awaiting unlink. -/
  pending : ι → Option Nat

/-- The empty cache directory. -/
def Fs.empty {ι : Type} : Fs ι :=
  ⟨fun _ => none, fun _ => none, fun _ => none, fun _ => false, fun _ => none⟩

variable {ι : Type} [DecidableEq ι]

/-- The file a staging name denotes, with its inode number. -/
def Fs.file (s : Fs ι) (name : Nat) : Option (Nat × File) :=
  match s.staging name with
  | none => none
  | some i => (s.inode i).map fun f => (i, f)

/-- Replaces one file. -/
def Fs.setInode (s : Fs ι) (i : Nat) (f : File) : Fs ι :=
  { s with inode := fun k => if k = i then some f else s.inode k }

/-- One filesystem operation, or a crash. `name` is a name in `staging/`. -/
inductive Op (ι : Type) where
  /-- Create an empty staging file, open for writing, as a new inode. -/
  | create (name inode : Nat)
  /-- Append bytes. -/
  | write (name : Nat) (bytes : Bytes)
  /-- Close one writable descriptor. -/
  | close (name : Nat)
  /-- Enable fs-verity. -/
  | enableVerity (name : Nat)
  /-- Set mode `sealedMode`. -/
  | chmod (name : Nat)
  /-- Fsync the file. -/
  | fsync (name : Nat)
  /-- Measure the file and hard-link it under the claimed id. -/
  | link (name : Nat) (claim : Claim ι)
  /-- Fsync the fan-out subdirectory `sealed/<fan>/`. -/
  | fsyncDir (fan : String := "")
  /-- Remove the staging name. -/
  | unlink (name : Nat)
  /-- The machine stops. Every writer is gone; a file not fsynced holds the
  bytes `garble` gives; a sealed name that is not durable stays only if
  `keep` says so. -/
  | crash (garble : Nat → Bytes) (keep : ι → Bool)

/-- Whether the sealer may link a file under a claim: the file is finished
(verity on with matching kernel fs-verity digest, final mode, group
`terrane-cache`, fsynced, no writer) and what the sealer measured is what the
cache claimed. -/
def linkable (measure : Bytes → ι) (f : File) (claim : Claim ι)
    (verityMeasure : Bytes → Digest := Ident.fileId) : Bool :=
  f.verity && f.mode == sealedMode && f.cacheGroup && f.synced && f.writers == 0 &&
    decide (measure f.content = claim.id) && f.content.length == claim.length &&
    f.verityDigest == some (verityMeasure f.content)

/-- The state after an operation, or `none` when the kernel or the sealer's
own check refuses it. `measure` computes a file's content id from its bytes,
`fanoutOf` maps each content id to its fan-out subdirectory name (`fanout`
on hex strings), and `verityMeasure` computes the kernel fs-verity digest
recorded on `enableVerity`. `create` inherits `cacheGroup := true` from setgid
`0o2700` `staging/`, and `fsyncDir fan` makes durable ONLY sealed names whose
fan-out subdirectory is `fan`. -/
def apply (measure : Bytes → ι) (s : Fs ι) (op : Op ι)
    (fanoutOf : ι → String := fun _ => "")
    (verityMeasure : Bytes → Digest := Ident.fileId) : Option (Fs ι) :=
  match op with
  | .create name i =>
    if s.staging name = none ∧ s.inode i = none then
      some { s.setInode i ⟨[], 1, false, stagingMode, false, true, none⟩ with
        staging := fun k => if k = name then some i else s.staging k }
    else none
  | .write name bytes =>
    match s.file name with
    | some (i, f) =>
      if f.writable ∧ 0 < f.writers then
        some (s.setInode i { f with content := f.content ++ bytes, synced := false })
      else none
    | none => none
  | .close name =>
    match s.file name with
    | some (i, f) =>
      if 0 < f.writers then some (s.setInode i { f with writers := f.writers - 1 }) else none
    | none => none
  | .enableVerity name =>
    match s.file name with
    | some (i, f) =>
      if f.verityAllowed then
        some (s.setInode i { f with verity := true, verityDigest := some (verityMeasure f.content) })
      else none
    | none => none
  | .chmod name =>
    match s.file name with
    | some (i, f) => some (s.setInode i { f with mode := sealedMode })
    | none => none
  | .fsync name =>
    match s.file name with
    | some (i, f) => some (s.setInode i { f with synced := true })
    | none => none
  | .link name claim =>
    match s.file name with
    | some (i, f) =>
      if linkable measure f claim verityMeasure then
        match s.sealed claim.id with
        | some _ => some s
        | none =>
          some { s with
            sealed := fun n => if n = claim.id then some i else s.sealed n
            durable := fun n => if n = claim.id then false else s.durable n }
      else none
    | none => none
  | .fsyncDir fan =>
    some { s with
      durable := fun n => if fanoutOf n == fan then (s.sealed n).isSome else s.durable n }
  | .unlink name =>
    match s.staging name with
    | some _ => some { s with staging := fun k => if k = name then none else s.staging k }
    | none => none
  | .crash garble keep =>
    some { s with
      inode := fun i => (s.inode i).map fun f =>
        if f.synced then { f with writers := 0 }
        else { f with writers := 0, content := garble i, verity := false, verityDigest := none }
      sealed := fun n => if s.durable n || keep n then s.sealed n else none }

/-- The sealer's steps for one request, in order. `name` and `inode` are a
staging name and an inode number not in use; `source` is what the cache's
descriptor reads; `fanoutOf` gives the target fan-out subdirectory (`fanout` on
hex ids) passed to `fsyncDir`. -/
def procedure (name inode : Nat) (source : Bytes) (claim : Claim ι)
    (fanoutOf : ι → String := fun _ => "") : List (Op ι) :=
  [.create name inode, .write name (source.take claim.length), .close name, .enableVerity name,
    .chmod name, .fsync name, .link name claim, .fsyncDir (fanoutOf claim.id), .unlink name]

/-- Runs operations in order. A refused operation changes nothing and the run
continues, as a sealer that fails a step still cleans up. The result lists
whether each operation was accepted. -/
def run (measure : Bytes → ι) (s : Fs ι) (ops : List (Op ι))
    (fanoutOf : ι → String := fun _ => "")
    (verityMeasure : Bytes → Digest := Ident.fileId) : Fs ι × List Bool :=
  match ops with
  | [] => (s, [])
  | op :: rest =>
    match apply measure s op fanoutOf verityMeasure with
    | some t => let r := run measure t rest fanoutOf verityMeasure; (r.1, true :: r.2)
    | none => let r := run measure s rest fanoutOf verityMeasure; (r.1, false :: r.2)

/-- One step of the system: any accepted operation. -/
def Step (measure : Bytes → ι) (fanoutOf : ι → String := fun _ => "")
    (verityMeasure : Bytes → Digest := Ident.fileId) (s t : Fs ι) : Prop :=
  ∃ op, apply measure s op fanoutOf verityMeasure = some t

/-- The states the sealers and crashes can produce from an empty directory. -/
def Reachable (measure : Bytes → ι) (s : Fs ι) (fanoutOf : ι → String := fun _ => "")
    (verityMeasure : Bytes → Digest := Ident.fileId) : Prop :=
  Star (Step measure fanoutOf verityMeasure) Fs.empty s

/-! ## The invariant -/

/-- What a sealed name promises of its file: verity on, final mode (`0o440`),
group `terrane-cache` (`cacheGroup = true`, inherited from setgid `0o2700`
`staging/`), durable, no writer, and content that measures to the name. -/
def Good (measure : Bytes → ι) (name : ι) (f : File) : Prop :=
  f.verity = true ∧ f.mode = sealedMode ∧ f.cacheGroup = true ∧ f.synced = true ∧
    f.writers = 0 ∧ measure f.content = name

/-- Every name in `sealed/` denotes a good file. -/
def Inv (measure : Bytes → ι) (s : Fs ι) : Prop :=
  ∀ n i, s.sealed n = some i → ∃ f, s.inode i = some f ∧ Good measure n f

omit [DecidableEq ι] in
/-- A staging name's file is in the inode table. -/
theorem Fs.file_some {s : Fs ι} {name i : Nat} {f : File} (h : s.file name = some (i, f)) :
    s.staging name = some i ∧ s.inode i = some f := by
  unfold Fs.file at h
  split at h
  · simp at h
  · next j eq =>
    cases hj : s.inode j with
    | none => simp [hj] at h
    | some g =>
      simp only [hj, Option.map_some, Option.some.injEq, Prod.mk.injEq] at h
      exact ⟨h.1 ▸ eq, h.1 ▸ h.2 ▸ hj⟩

omit [DecidableEq ι] in
/-- Changing one file keeps the invariant when the change keeps a sealed file
good. -/
theorem Inv.setInode {measure : Bytes → ι} {s : Fs ι} {i : Nat} {f g : File} (inv : Inv measure s)
    (present : s.inode i = some f) (keep : ∀ n, Good measure n f → Good measure n g) :
    Inv measure (s.setInode i g) := by
  intro n j sealed
  obtain ⟨h, hj, good⟩ := inv n j sealed
  by_cases same : j = i
  · subst same
    rw [present] at hj
    cases hj
    exact ⟨g, by simp [Fs.setInode], keep n good⟩
  · exact ⟨h, by simp [Fs.setInode, same, hj], good⟩

/-- A file that passes the link check is good under the claimed name. -/
theorem linkable_good {measure : Bytes → ι} {verityMeasure : Bytes → Digest} {f : File}
    {claim : Claim ι} (h : linkable measure f claim verityMeasure = true) : Good measure claim.id f := by
  simp only [linkable, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
  exact ⟨h.1.1.1.1.1.1.1, h.1.1.1.1.1.1.2, h.1.1.1.1.1.2, h.1.1.1.1.2, h.1.1.1.2, h.1.1.2⟩

/-- A file that passes the link check has its kernel fs-verity digest equal to
`some (verityMeasure f.content)`. -/
theorem linkable_verityDigest {measure : Bytes → ι} {verityMeasure : Bytes → Digest} {f : File}
    {claim : Claim ι} (h : linkable measure f claim verityMeasure = true) :
    f.verityDigest = some (verityMeasure f.content) := by
  simp only [linkable, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
  exact h.2

/-- Unfolds an accepted operation into its accepting branches. -/
local macro "accepted " h:ident : tactic =>
  `(tactic| (
    simp only [apply] at $h:ident
    (repeat' split at $h:ident)
    all_goals try cases $h:ident))

/-- Every accepted operation, crashes included, keeps the invariant. -/
theorem inv_step {measure : Bytes → ι} {fanoutOf : ι → String} {verityMeasure : Bytes → Digest}
    {s t : Fs ι} {op : Op ι} (inv : Inv measure s)
    (h : apply measure s op fanoutOf verityMeasure = some t) : Inv measure t := by
  cases op with
  | create name i =>
    accepted h
    rename_i fresh
    intro n j sealed
    obtain ⟨f, hj, good⟩ := inv n j sealed
    have differ : j ≠ i := fun eq => by simp [eq, fresh.2] at hj
    exact ⟨f, by simp [Fs.setInode, differ, hj], good⟩
  | write name bytes =>
    accepted h
    rename_i i f file ok
    -- A sealed file has verity on, so the kernel refuses the write.
    refine inv.setInode (Fs.file_some file).2 fun n good => ?_
    simp [File.writable, good.1] at ok
  | close name =>
    accepted h
    rename_i i f file ok
    refine inv.setInode (Fs.file_some file).2 fun n good => ?_
    have := good.2.2.2.2.1
    omega
  | enableVerity name =>
    accepted h
    rename_i i f file _
    exact inv.setInode (Fs.file_some file).2 fun n good =>
      ⟨rfl, good.2.1, good.2.2.1, good.2.2.2.1, good.2.2.2.2.1, good.2.2.2.2.2⟩
  | chmod name =>
    accepted h
    rename_i i f file
    exact inv.setInode (Fs.file_some file).2 fun n good =>
      ⟨good.1, rfl, good.2.2.1, good.2.2.2.1, good.2.2.2.2.1, good.2.2.2.2.2⟩
  | fsync name =>
    accepted h
    rename_i i f file
    exact inv.setInode (Fs.file_some file).2 fun n good =>
      ⟨good.1, good.2.1, good.2.2.1, rfl, good.2.2.2.2.1, good.2.2.2.2.2⟩
  | link name claim =>
    accepted h
    · exact inv
    · rename_i i f file ok _ _
      intro n j sealed
      by_cases same : n = claim.id
      · simp only [same, ↓reduceIte, Option.some.injEq] at sealed
        exact ⟨f, sealed ▸ (Fs.file_some file).2, same ▸ linkable_good ok⟩
      · simp only [same, ↓reduceIte] at sealed
        exact inv n j sealed
  | fsyncDir _ | unlink name =>
    accepted h
    exact inv
  | crash garble keep =>
    accepted h
    intro n j sealed
    have before : s.sealed n = some j := by
      dsimp only at sealed
      split at sealed
      · exact sealed
      · simp at sealed
    obtain ⟨f, hj, good⟩ := inv n j before
    refine ⟨{ f with writers := 0 }, by simp [hj, good.2.2.2.1], ?_⟩
    exact ⟨good.1, good.2.1, good.2.2.1, good.2.2.2.1, rfl, good.2.2.2.2.2⟩

omit [DecidableEq ι] in
/-- The empty directory satisfies the invariant. -/
theorem empty_inv (measure : Bytes → ι) : Inv measure (Fs.empty : Fs ι) := by
  intro n i sealed
  simp [Fs.empty] at sealed

/-- In every reachable state, whatever the interleaving of sealers and
crashes, every name in `sealed/` denotes a complete, verity-enabled,
read-only (`0o440`), `terrane-cache`-group, durable file whose content measures
to its name. -/
theorem reachable_inv {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s : Fs ι}
    (reach : Reachable measure s fanoutOf verityMeasure) : Inv measure s :=
  Star.invariant (fun _ _ inv step => step.elim fun _ h => inv_step inv h) reach
    (empty_inv measure)

/-! ## Kernel fs-verity digest binding -/

/-- A file's `verityDigest` matches its content whenever fs-verity is enabled. -/
def VerityMatched (verityMeasure : Bytes → Digest) (f : File) : Prop :=
  f.verity = true → f.verityDigest = some (verityMeasure f.content)

/-- Every inode on disk satisfies `VerityMatched`: whenever fs-verity is enabled,
its `verityDigest` equals `some (verityMeasure f.content)`. -/
def KernelVerityMatched (verityMeasure : Bytes → Digest) (s : Fs ι) : Prop :=
  ∀ i f, s.inode i = some f → VerityMatched verityMeasure f

/-- Every accepted sealer operation (including crashes) preserves
`KernelVerityMatched` across all inodes on disk. -/
theorem kernelVerityMatched_step {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s t : Fs ι} {op : Op ι}
    (km : KernelVerityMatched verityMeasure s)
    (h : apply measure s op fanoutOf verityMeasure = some t) :
    KernelVerityMatched verityMeasure t := by
  cases op with
  | create name i =>
    accepted h
    intro j g hj
    by_cases same : j = i
    · subst same
      simp only [Fs.setInode, ↓reduceIte, Option.some.injEq] at hj
      subst hj
      intro hVer; simp at hVer
    · simp only [Fs.setInode, same, ↓reduceIte] at hj
      exact km j g hj
  | write name bytes =>
    accepted h
    rename_i i f file ok
    intro j g hj
    by_cases same : j = i
    · subst same
      simp only [Fs.setInode, ↓reduceIte, Option.some.injEq] at hj
      subst hj
      intro hVer
      simp [File.writable] at ok
      simp [ok.1] at hVer
    · simp only [Fs.setInode, same, ↓reduceIte] at hj
      exact km j g hj
  | close name =>
    accepted h
    rename_i i f file _
    intro j g hj
    by_cases same : j = i
    · subst same
      simp only [Fs.setInode, ↓reduceIte, Option.some.injEq] at hj
      subst hj
      exact km j f (Fs.file_some file).2
    · simp only [Fs.setInode, same, ↓reduceIte] at hj
      exact km j g hj
  | enableVerity name =>
    accepted h
    rename_i i f file _
    intro j g hj
    by_cases same : j = i
    · subst same
      simp only [Fs.setInode, ↓reduceIte, Option.some.injEq] at hj
      subst hj
      intro _; rfl
    · simp only [Fs.setInode, same, ↓reduceIte] at hj
      exact km j g hj
  | chmod name =>
    accepted h
    rename_i i f file
    intro j g hj
    by_cases same : j = i
    · subst same
      simp only [Fs.setInode, ↓reduceIte, Option.some.injEq] at hj
      subst hj
      exact km j f (Fs.file_some file).2
    · simp only [Fs.setInode, same, ↓reduceIte] at hj
      exact km j g hj
  | fsync name =>
    accepted h
    rename_i i f file
    intro j g hj
    by_cases same : j = i
    · subst same
      simp only [Fs.setInode, ↓reduceIte, Option.some.injEq] at hj
      subst hj
      exact km j f (Fs.file_some file).2
    · simp only [Fs.setInode, same, ↓reduceIte] at hj
      exact km j g hj
  | link name claim =>
    accepted h
    · exact km
    · exact km
  | fsyncDir _ | unlink _ =>
    accepted h
    exact km
  | crash garble keep =>
    accepted h
    intro j g hj
    simp only [Option.map_eq_some_iff] at hj
    obtain ⟨f, hf, rfl⟩ := hj
    cases hSync : f.synced
    · intro hVer; simp at hVer
    · intro hVer
      simp only [↓reduceIte] at hVer ⊢
      exact km j f hf hVer

/-- Every state reachable by sealer operations and crashes satisfies
`KernelVerityMatched` across all inodes on disk (unsynced files rolled back by
`.crash` lose both `verity` and `verityDigest`). -/
theorem reachable_kernelVerityMatched {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s : Fs ι}
    (reach : Reachable measure s fanoutOf verityMeasure) :
    KernelVerityMatched verityMeasure s :=
  Star.invariant (fun _ _ km step => step.elim fun _ h => kernelVerityMatched_step km h)
    reach (fun _ _ h => by simp [Fs.empty] at h)

/-- Every sealed name denotes an inode whose fs-verity is enabled and whose
kernel fs-verity digest equals `some (verityMeasure f.content)`. -/
def VerityBound (verityMeasure : Bytes → Digest) (s : Fs ι) : Prop :=
  ∀ n i, s.sealed n = some i →
    ∃ f, s.inode i = some f ∧ f.verity = true ∧ f.verityDigest = some (verityMeasure f.content)

/-- Every accepted sealer operation (including crashes) preserves `VerityBound`
when `Inv` holds. -/
theorem verityBound_step {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s t : Fs ι} {op : Op ι}
    (inv : Inv measure s) (bound : VerityBound verityMeasure s)
    (h : apply measure s op fanoutOf verityMeasure = some t) :
    VerityBound verityMeasure t := by
  cases op with
  | create name i =>
    accepted h
    rename_i fresh
    intro n j sealed
    obtain ⟨f, hj, hVer, hDig⟩ := bound n j sealed
    have differ : j ≠ i := fun eq => by simp [eq, fresh.2] at hj
    exact ⟨f, by simp [Fs.setInode, differ, hj], hVer, hDig⟩
  | write name bytes =>
    accepted h
    rename_i i f file ok
    intro n j sealed
    obtain ⟨g, hj, hVer, hDig⟩ := bound n j sealed
    by_cases same : j = i
    · subst same
      have hEq : g = f := by
        have hFile := (Fs.file_some file).2
        rw [hj] at hFile
        exact Option.some.inj hFile
      subst hEq
      simp [File.writable, hVer] at ok
    · exact ⟨g, by simp [Fs.setInode, same, hj], hVer, hDig⟩
  | close name =>
    accepted h
    rename_i i f file ok
    intro n j sealed
    obtain ⟨g, hj, good⟩ := inv n j sealed
    obtain ⟨g', hj', hVer, hDig⟩ := bound n j sealed
    by_cases same : j = i
    · subst same
      have hFile := (Fs.file_some file).2
      rw [hj] at hFile
      cases hFile
      have := good.2.2.2.2.1
      omega
    · exact ⟨g', by simp [Fs.setInode, same, hj'], hVer, hDig⟩
  | enableVerity name =>
    accepted h
    rename_i i f file _
    intro n j sealed
    obtain ⟨g, hj, hVer, hDig⟩ := bound n j sealed
    by_cases same : j = i
    · subst same
      exact ⟨{ f with verity := true, verityDigest := some (verityMeasure f.content) },
        by simp [Fs.setInode], rfl, rfl⟩
    · exact ⟨g, by simp [Fs.setInode, same, hj], hVer, hDig⟩
  | chmod name =>
    accepted h
    rename_i i f file
    intro n j sealed
    obtain ⟨g, hj, hVer, hDig⟩ := bound n j sealed
    by_cases same : j = i
    · subst same
      have hFile := (Fs.file_some file).2
      rw [hj] at hFile
      cases hFile
      exact ⟨{ f with mode := sealedMode }, by simp [Fs.setInode], hVer, hDig⟩
    · exact ⟨g, by simp [Fs.setInode, same, hj], hVer, hDig⟩
  | fsync name =>
    accepted h
    rename_i i f file
    intro n j sealed
    obtain ⟨g, hj, hVer, hDig⟩ := bound n j sealed
    by_cases same : j = i
    · subst same
      have hFile := (Fs.file_some file).2
      rw [hj] at hFile
      cases hFile
      exact ⟨{ f with synced := true }, by simp [Fs.setInode], hVer, hDig⟩
    · exact ⟨g, by simp [Fs.setInode, same, hj], hVer, hDig⟩
  | link name claim =>
    accepted h
    · exact bound
    · rename_i i f file ok _ _
      intro n j sealed
      by_cases same : n = claim.id
      · simp only [same, ↓reduceIte, Option.some.injEq] at sealed
        exact ⟨f, sealed ▸ (Fs.file_some file).2, (linkable_good ok).1, linkable_verityDigest ok⟩
      · simp only [same, ↓reduceIte] at sealed
        exact bound n j sealed
  | fsyncDir _ | unlink name =>
    accepted h
    exact bound
  | crash garble keep =>
    accepted h
    intro n j sealed
    have before : s.sealed n = some j := by
      dsimp only at sealed
      split at sealed
      · exact sealed
      · simp at sealed
    obtain ⟨f, hj, good⟩ := inv n j before
    obtain ⟨g, hj', hVer, hDig⟩ := bound n j before
    rw [hj] at hj'
    cases hj'
    exact ⟨{ f with writers := 0 }, by simp [hj, good.2.2.2.1], hVer, hDig⟩

/-- In every reachable state, every sealed name denotes a verity-enabled file
whose kernel fs-verity digest matches `verityMeasure f.content`. -/
theorem verityBound_reachable {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s : Fs ι}
    (reach : Reachable measure s fanoutOf verityMeasure) : VerityBound verityMeasure s := by
  have both : Inv measure s ∧ VerityBound verityMeasure s :=
    Star.invariant (inv := fun t => Inv measure t ∧ VerityBound verityMeasure t)
      (fun _ _ ⟨hInv, hBound⟩ step =>
        step.elim fun _ h => ⟨inv_step hInv h, verityBound_step hInv hBound h⟩)
      reach
      ⟨empty_inv measure, fun _ _ h => by simp [Fs.empty] at h⟩
  exact both.2

/-! ## Sealed names are never replaced or modified -/

/-- A sealed name keeps denoting the same inode through every operation. The
one exception is a crash before the directory fsync, which may remove the
name; a name that was durable survives crashes too. -/
theorem sealed_name_stable {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s t : Fs ι} {op : Op ι}
    {n : ι} {i : Nat} (h : apply measure s op fanoutOf verityMeasure = some t)
    (sealed : s.sealed n = some i) :
    t.sealed n = some i ∨
      (t.sealed n = none ∧ s.durable n = false ∧ ∃ garble keep, op = .crash garble keep) := by
  cases op with
  | link name claim =>
    accepted h
    · exact .inl sealed
    · rename_i absent
      have differ : n ≠ claim.id := fun eq => by simp [eq, absent] at sealed
      exact .inl (by simp [differ, sealed])
  | crash garble keep =>
    accepted h
    cases durable : s.durable n
    · cases kept : keep n
      · exact .inr ⟨by simp [durable, kept], rfl, garble, keep, rfl⟩
      · exact .inl (by simp [kept, sealed])
    · exact .inl (by simp [durable, sealed])
  | _ =>
    accepted h
    exact .inl sealed

/-- The bytes under a sealed name never change. Before and after any
operation the file a name denotes measures to that name, so when `measure`
has no collisions the bytes are the same bytes. -/
theorem sealed_content_stable {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s t : Fs ι}
    {op : Op ι} {n : ι} {i j : Nat} {f g : File}
    (collisionFree : ∀ a b, measure a = measure b → a = b)
    (inv : Inv measure s) (h : apply measure s op fanoutOf verityMeasure = some t)
    (before : s.sealed n = some i) (file : s.inode i = some f)
    (after : t.sealed n = some j) (file' : t.inode j = some g) : g.content = f.content := by
  obtain ⟨f₀, present, good⟩ := inv n i before
  obtain ⟨g₀, present', good'⟩ := inv_step inv h n j after
  rw [file] at present
  rw [file'] at present'
  cases present
  cases present'
  exact collisionFree _ _ (good'.2.2.2.2.2.trans good.2.2.2.2.2.symm)

/-- A good file stays good, with the same bytes, through every operation and
every crash, whether or not any name still denotes it. This is what a reader
holding an open descriptor relies on: renaming or unlinking the name changes
no inode, and nothing can write a verity-enabled file. -/
theorem good_stable {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s t : Fs ι} {op : Op ι}
    {n : ι} {i : Nat} {f : File} (h : apply measure s op fanoutOf verityMeasure = some t)
    (present : s.inode i = some f) (good : Good measure n f) :
    ∃ g, t.inode i = some g ∧ Good measure n g ∧ g.content = f.content := by
  have set : ∀ {j : Nat} {g : File}, (j = i → Good measure n g ∧ g.content = f.content) →
      ∃ g', (s.setInode j g).inode i = some g' ∧ Good measure n g' ∧ g'.content = f.content := by
    intro j g keep
    by_cases same : i = j
    · exact ⟨g, by simp [Fs.setInode, same], keep same.symm⟩
    · exact ⟨f, by simp [Fs.setInode, same, present], good, rfl⟩
  have fileOf : ∀ {name j : Nat} {g : File}, s.file name = some (j, g) → j = i → g = f := by
    intro name j g file same
    have found := (Fs.file_some file).2
    rw [same, present] at found
    exact (Option.some.inj found).symm
  cases op with
  | create name j =>
    accepted h
    rename_i fresh
    exact set fun same => by simp [same, present] at fresh
  | write name bytes =>
    accepted h
    rename_i j g file ok
    refine set fun same => ?_
    obtain rfl := fileOf file same
    simp [File.writable, good.1] at ok
  | close name =>
    accepted h
    rename_i j g file ok
    refine set fun same => ?_
    obtain rfl := fileOf file same
    have := good.2.2.2.2.1
    omega
  | enableVerity name =>
    accepted h
    rename_i j g file _
    refine set fun same => ?_
    obtain rfl := fileOf file same
    exact ⟨⟨rfl, good.2.1, good.2.2.1, good.2.2.2.1, good.2.2.2.2.1, good.2.2.2.2.2⟩, rfl⟩
  | chmod name =>
    accepted h
    rename_i j g file
    refine set fun same => ?_
    obtain rfl := fileOf file same
    exact ⟨⟨good.1, rfl, good.2.2.1, good.2.2.2.1, good.2.2.2.2.1, good.2.2.2.2.2⟩, rfl⟩
  | fsync name =>
    accepted h
    rename_i j g file
    refine set fun same => ?_
    obtain rfl := fileOf file same
    exact ⟨⟨good.1, good.2.1, good.2.2.1, rfl, good.2.2.2.2.1, good.2.2.2.2.2⟩, rfl⟩
  | crash garble keep =>
    accepted h
    exact ⟨{ f with writers := 0 }, by simp [present, good.2.2.2.1],
      ⟨good.1, good.2.1, good.2.2.1, good.2.2.2.1, rfl, good.2.2.2.2.2⟩, rfl⟩
  | _ =>
    accepted h
    all_goals exact ⟨f, present, good, rfl⟩

/-- Fsyncing fan-out subdirectory `fan` makes durable ONLY sealed names in
`sealed/<fan>/`; names in any other fan-out subdirectory keep their prior
durability status. -/
theorem fsyncDir_only_fanout {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s t : Fs ι}
    {fan : String} (h : apply measure s (.fsyncDir fan) fanoutOf verityMeasure = some t) :
    (∀ n, fanoutOf n = fan → t.durable n = (s.sealed n).isSome) ∧
      (∀ n, fanoutOf n ≠ fan → t.durable n = s.durable n) := by
  simp only [apply, Option.some.injEq] at h
  subst h
  constructor
  · intro n hEq; simp [hEq]
  · intro n hNe; simp [hNe]

/-- A crash adds no sealed name. With `inv_step`, the names that remain are
good, so what a crash interrupts is visible only in `staging/`. -/
theorem crash_only_removes {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s t : Fs ι}
    {garble : Nat → Bytes} {keep : ι → Bool}
    (h : apply measure s (.crash garble keep) fanoutOf verityMeasure = some t) {n : ι} {i : Nat}
    (sealed : t.sealed n = some i) : s.sealed n = some i := by
  accepted h
  dsimp only at sealed
  split at sealed
  · exact sealed
  · simp at sealed

/-! ## Claims and concurrent sealers -/

/-- A claim whose id or length differs from what the sealer measured is
refused: it never produces a sealed name. -/
theorem link_refuses_false_claim {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s : Fs ι}
    {name i : Nat} {f : File} {claim : Claim ι} (file : s.file name = some (i, f))
    (false_claim : measure f.content ≠ claim.id ∨ f.content.length ≠ claim.length) :
    apply measure s (.link name claim) fanoutOf verityMeasure = none := by
  have refused : linkable measure f claim verityMeasure = false := by
    cases false_claim with
    | inl id => simp [linkable, id]
    | inr length => simp [linkable, length]
  simp [apply, file, refused]

/-- A sealer whose file passes the checks always succeeds at the link step.
If the name was absent it now denotes this sealer's file; if it was present
it denotes the same file as before. So any number of sealers of one content,
interleaved in any way, all succeed and leave exactly one file under the
name. -/
theorem link_succeeds {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s : Fs ι}
    {name i : Nat} {f : File} {claim : Claim ι} (file : s.file name = some (i, f))
    (ok : linkable measure f claim verityMeasure = true) :
    ∃ t, apply measure s (.link name claim) fanoutOf verityMeasure = some t ∧
      t.sealed claim.id = some ((s.sealed claim.id).getD i) := by
  cases present : s.sealed claim.id with
  | some j => exact ⟨s, by simp [apply, file, ok, present], by simp [present]⟩
  | none => exact ⟨_, by simp only [apply, file, ok, ↓reduceIte, present]; rfl, by simp⟩

/-- The nine steps, run by a sealer on a fresh staging name and inode with a
claim that matches the source, are all accepted. Afterwards the claimed name
is present and durable (via `fsyncDir (fanoutOf claim.id)`), it denotes the
file that was there before if there was one and this sealer's file otherwise,
and the staging name is gone. -/
theorem seal_succeeds {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s : Fs ι}
    {name i : Nat} {source : Bytes} {claim : Claim ι}
    (freshName : s.staging name = none) (freshInode : s.inode i = none)
    (honest : measure (source.take claim.length) = claim.id)
    (length : claim.length ≤ source.length) :
    let r := run measure s (procedure name i source claim fanoutOf) fanoutOf verityMeasure
    r.2.all id = true ∧ r.1.sealed claim.id = some ((s.sealed claim.id).getD i) ∧
      r.1.durable claim.id = true ∧ r.1.staging name = none := by
  have taken : (source.take claim.length).length = claim.length := by
    simp [List.length_take, Nat.min_eq_left length]
  cases present : s.sealed claim.id <;>
    simp [procedure, run, apply, Fs.file, Fs.setInode, File.writable, File.verityAllowed,
      linkable, freshName, freshInode, honest, taken, present]

/-- Run with a claim whose id is not that of the bytes copied, the steps
leave `sealed/` exactly as it was: the link step is refused and the staging
file is removed. -/
theorem seal_false_claim {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s : Fs ι}
    {name i : Nat} {source : Bytes} {claim : Claim ι}
    (freshName : s.staging name = none) (freshInode : s.inode i = none)
    (dishonest : measure (source.take claim.length) ≠ claim.id) :
    let r := run measure s (procedure name i source claim fanoutOf) fanoutOf verityMeasure
    r.1.sealed = s.sealed ∧ r.1.staging name = none := by
  simp [procedure, run, apply, Fs.file, Fs.setInode, File.writable, File.verityAllowed,
    linkable, freshName, freshInode, dishonest]

end Seal

end Terrane.Host
