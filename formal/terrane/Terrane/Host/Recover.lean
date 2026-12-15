import Terrane.Host.Seal
import Terrane.Host.Cache
import Terrane.Format.Layout

/-!
# Startup recovery

When `terrane-seal` and `terrane-cached` start they do not know how the last
run ended. Recovery is therefore a function of what is on disk and nothing
else: it takes any directory state at all, plus the lease table, and returns
a state in which every invariant of `Terrane.Host.Seal` and
`Terrane.Host.Cache` holds. There is no journal to replay and no clean
shutdown marker; a start after a crash and a start after an orderly stop run
the same code.

## Fast metadata startup vs full content audit

Multi-TiB host caches cannot re-hash every sealed file on startup. The sealer
therefore splits verification into two modes:

* **Fast startup recovery (`recoverFs`, `sealedVerdict`)** runs before
  `terrane-seal` accepts requests and performs only O(N) metadata checks:
  1. unlinks everything in `staging/`: residue of an interrupted seal;
  2. unlinks everything in `pending/`: finishes interrupted sealed deletes;
  3. checks every name in `sealed/` and unlinks it unless the name is a valid
     64-lowercase-hex id (`validSealedHex`), the inode is readable, fs-verity
     is enabled, the mode is `sealedMode` (`0o440`), and `writers = 0`; then
     fsyncs the directory.
  Fast startup does NOT read or re-hash file bytes: integrity at read time is
  enforced by kernel fs-verity together with the sealer invariant
  (`VeritySound`) that `terrane-seal` only links a name after enabling verity
  and measuring `Ident.fileId`.
* **Full content audit (`fullAuditFs`, `fullAuditVerdict`)** runs on
  `--verify-full` or during background scrubbing: it performs every fast
  metadata check and additionally reads and hashes each file to verify
  `measure f.content = name`, re-establishing `Seal.Inv` even from an
  untrusted disk without assuming `VeritySound`.

The cache, before it answers a request (`recover`):

1. finishes every delete: unlinks each active entry in the first phase;
2. reads every resident chunk body and unlinks each one that does not measure
   to its key;
3. leaves `quarantine/` alone, still charged to `ledger.resident` and kept
   separate from `entries` so keys are not wedged;
4. forgets every reservation: the writes they covered died with the process;
5. rebuilds the ledger by adding up what is left;
6. keeps the lease table exactly as it was read.

Recovery reads no other store. What it removed is content the home store
still has, because a write is durable there before it is acknowledged. A key
that a lease still pins but that has no resident entry after recovery
(`missing`) is fetched again from the tiers when a reader next opens it, and
not before.

## Facts relied on

* `VeritySound`: on fast startup (`recoverFs_inv`), any file already linked in
  `sealed/` with fs-verity enabled measures to its name (established by
  `Seal.reachable_inv` and enforced on read by kernel fs-verity). Full audit
  (`fullAuditFs_inv`) does not need this hypothesis.
* `QuotaBounds`: the project quota kept what is on disk within the limit.
  It is a hypothesis only of `recover_inv`, which starts from an arbitrary
  disk; a disk left by the model's own steps satisfies it (`system_inv`).
* A directory holds a name once (`recover_inv`'s `distinct`).
* After a restart no descriptor from the last run is open, and what recovery
  reads is what the disk holds (`recoverFs` clears writers and treats
  content as durable).

## Theorems

* `validSealedHex_sealedHex`: every `sealedHex bytes` passes `validSealedHex`.
* `recoverFs_inv`: after fast startup recovery from any `VeritySound` state
  (including any state reachable by sealer steps and crashes), every sealed
  name denotes a good file, and both `staging/` and `pending/` are empty.
* `fullAuditFs_inv`: after full content audit from any state whatever, every
  sealed name denotes a good file, and both `staging/` and `pending/` are
  empty.
* `recoverFs_keeps`, `fullAuditFs_keeps`: a good sealed file with a valid
  name is kept.
* `recoverFs_idempotent`, `fullAuditFs_idempotent`: recovering twice is
  recovering once.
* `recover_inv`: after the cache's recovery, from any disk with distinct
  names, distinct quarantine ids, and within its quota, the cache invariant
  holds.
* `system_inv`: the cache invariant holds in every state reachable by cache
  operations and crashes followed by recovery.
* `recover_idempotent`: recovering twice is recovering once.
* `recover_keeps_intact`: an entry that is resident and intact is kept.
* `recover_leases`: the lease table and the clock are untouched, so a lease
  survives a restart.
* `recover_accounts`: every entry is kept or listed in `removals` with the
  reason.
* `pinned_resident_or_missing`: after recovery a pinned key is resident or
  is in `missing`, the set fetched again on demand.
-/

namespace Terrane.Host.Recover

/-- Why recovery removed a name. -/
inductive Reason where
  /-- A file in `staging/`: residue of an interrupted seal. -/
  | stagingResidue
  /-- A file in `pending/`: a sealed delete interrupted before unlink. -/
  | pendingResidue
  /-- A sealed name that is not a valid 64-lowercase-hex content id. -/
  | invalidName
  /-- A sealed name whose file cannot be opened or read. -/
  | unreadable
  /-- A sealed name whose file does not have fs-verity enabled. -/
  | verityMissing
  /-- A sealed name whose file's mode is not `sealedMode`. -/
  | wrongMode
  /-- A sealed name whose file still has an open writer. -/
  | openWriter
  /-- A sealed name whose kernel fs-verity digest (`FS_IOC_MEASURE_VERITY`)
  disagrees with the expected digest bound to the name (e.g. a renamed
  verity-enabled file). -/
  | verityDigestMismatch
  /-- A sealed name whose file does not measure to the name (full audit). -/
  | measurementMismatch
  /-- An entry in the first phase of delete: the delete is finished. -/
  | pendingDelete
  /-- A resident body that does not measure to its key. -/
  | digestMismatch
  deriving DecidableEq, Repr

/-! ## Sealed filename validation -/

/-- A sealed filename is valid iff it is 64 lowercase hexadecimal digits
(a 32-byte `Ident.fileId` digest with no `blake3:` prefix). -/
def validSealedHex (name : String) : Bool :=
  match Ident.hexDecode (Ident.ascii name) with
  | some bytes => bytes.length == 32
  | none => false

/-- `Ident.ascii` recovers the original byte list when every byte is ASCII. -/
private theorem ascii_ofList_map_ofNat :
    ∀ bs : Bytes, (∀ b ∈ bs, b.toNat < 128) →
      Ident.ascii (String.ofList (bs.map fun b => Char.ofNat b.toNat)) = bs
  | [], _ => rfl
  | b :: rest, h => by
    have hb : b.toNat < 128 := h b (List.mem_cons_self ..)
    have hrest : ∀ x ∈ rest, x.toNat < 128 := fun x hx => h x (List.mem_cons_of_mem _ hx)
    have ih := ascii_ofList_map_ofNat rest hrest
    have hchar : (Char.ofNat b.toNat).toNat = b.toNat := by
      simp [Char.ofNat, Char.ofNatAux, Char.toNat, Nat.isValidChar, show b.toNat < 0xd800 by omega]
    have hbyte : UInt8.ofNat b.toNat = b := UInt8.ofNat_toNat
    simp only [Ident.ascii, String.toList_ofList, List.map_cons, hchar, hbyte] at ih ⊢
    exact congrArg (b :: ·) ih

private theorem hexDigit_lt_128 {n : Nat} (h : n < 16) : (Ident.hexDigit n).toNat < 128 := by
  unfold Ident.hexDigit
  split
  · rw [UInt8.toNat_ofNat']; omega
  · rw [UInt8.toNat_ofNat']; omega

private theorem hexEncode_lt_128 : ∀ bs : Bytes, ∀ b ∈ Ident.hexEncode bs, b.toNat < 128
  | [], _, mem => by simp [Ident.hexEncode] at mem
  | x :: xs, b, mem => by
    simp only [Ident.hexEncode, List.mem_cons] at mem
    rcases mem with rfl | rfl | tail
    · exact hexDigit_lt_128 (by have := x.toNat_lt; omega)
    · exact hexDigit_lt_128 (by have := x.toNat_lt; omega)
    · exact hexEncode_lt_128 xs b tail

/-- Every canonical sealed-file hex name (`sealedHex bytes`) passes
`validSealedHex`. -/
theorem validSealedHex_sealedHex (bytes : Bytes) : validSealedHex (sealedHex bytes) = true := by
  have hascii : Ident.ascii (sealedHex bytes) = sealedIdHex bytes :=
    ascii_ofList_map_ofNat (sealedIdHex bytes) (hexEncode_lt_128 _)
  simp [validSealedHex, hascii, sealedIdHex, Ident.hexDecode_hexEncode, Ident.fileId_length]

/-! ## The sealer's directories -/

section Sealer

variable {ι : Type} [DecidableEq ι]

/-- What fast startup relies on from the sealer's invariant and kernel
fs-verity: every file linked under `sealed/` with fs-verity enabled measures
to its sealed name. -/
def VeritySound (measure : Bytes → ι) (s : Seal.Fs ι) : Prop :=
  ∀ n i f, s.sealed n = some i → s.inode i = some f → f.verity = true → measure f.content = n

omit [DecidableEq ι] in
/-- Every state satisfying `Seal.Inv` satisfies `VeritySound`. In particular,
every state reachable by sealer operations and crashes satisfies it. -/
theorem VeritySound.of_inv {measure : Bytes → ι} {s : Seal.Fs ι} (inv : Seal.Inv measure s) :
    VeritySound measure s := by
  intro n i f sealed present _
  obtain ⟨g, found, good⟩ := inv n i sealed
  rw [present] at found
  cases found
  exact good.2.2.2.2.2

/-- Fast O(N) startup verdict for a name in `sealed/`: checks the name
validity, inode metadata (readable inode, fs-verity enabled, mode `sealedMode`,
group `terrane-cache`, `writers = 0`), and when `expectedVerity = some lookup`
enforces fail-closed verification against `lookup name` (`FS_IOC_MEASURE_VERITY`),
rejecting BOTH digest mismatches AND untracked filenames (`lookup name = none`)
with `some .verityDigestMismatch`. `expectedVerity = none` selects legacy
metadata-only mode. Never reads or re-hashes file content so multi-TiB caches
start promptly. -/
def sealedVerdict (validName : ι → Bool) (s : Seal.Fs ι) (name : ι) (inode : Nat)
    (expectedVerity : Option (ι → Option Digest) := none) : Option Reason :=
  if validName name = false then some .invalidName
  else match s.inode inode with
  | none => some .unreadable
  | some f =>
    if f.verity = false then some .verityMissing
    else if f.mode ≠ sealedMode then some .wrongMode
    else if f.cacheGroup = false then some .wrongMode
    else if f.writers ≠ 0 then some .openWriter
    else match expectedVerity with
    | none => none
    | some lookup =>
      match lookup name with
      | some expected =>
        if f.verityDigest = some expected then none else some .verityDigestMismatch
      | none => some .verityDigestMismatch

/-- Full content-measuring audit verdict (`--verify-full` / background
scrubbing): runs the fast metadata check (`sealedVerdict`) and additionally
reads and hashes the file content to confirm `measure f.content = name`. -/
def fullAuditVerdict (validName : ι → Bool) (measure : Bytes → ι) (s : Seal.Fs ι) (name : ι)
    (inode : Nat) (expectedVerity : Option (ι → Option Digest) := none) : Option Reason :=
  match sealedVerdict validName s name inode expectedVerity with
  | some reason => some reason
  | none =>
    match s.inode inode with
    | none => some .unreadable
    | some f => if measure f.content ≠ name then some .measurementMismatch else none

/-- What a sealed name denotes after fast startup recovery: its file if it
passed the fast metadata check, else nothing. -/
def sealedKept (validName : ι → Bool) (s : Seal.Fs ι) (name : ι)
    (expectedVerity : Option (ι → Option Digest) := none) : Option Nat :=
  (s.sealed name).filter fun i => (sealedVerdict validName s name i expectedVerity).isNone

/-- What a sealed name denotes after a full content audit: its file if it
passed both metadata and content-measurement checks, else nothing. -/
def fullAuditKept (validName : ι → Bool) (measure : Bytes → ι) (s : Seal.Fs ι) (name : ι)
    (expectedVerity : Option (ι → Option Digest) := none) : Option Nat :=
  (s.sealed name).filter fun i => (fullAuditVerdict validName measure s name i expectedVerity).isNone

/-- The sealer's fast startup recovery. Unlinks all residue in `staging/` and
`pending/`, checks `sealed/` metadata (and fail-closed `expectedVerity` lookup
when `some lookup` is supplied) via `sealedVerdict`, marks surviving files
durable with zero writers, and fsyncs the directory. -/
def recoverFs (validName : ι → Bool) (s : Seal.Fs ι)
    (expectedVerity : Option (ι → Option Digest) := none) : Seal.Fs ι :=
  { inode := fun i => (s.inode i).map fun f => { f with writers := 0, synced := true }
    staging := fun _ => none
    sealed := fun n => sealedKept validName s n expectedVerity
    durable := fun n => (sealedKept validName s n expectedVerity).isSome
    pending := fun _ => none }

/-- The sealer's full content audit (`--verify-full` / background scrubbing).
Unlinks `staging/` and `pending/` residue and re-measures every file in
`sealed/` against its name. -/
def fullAuditFs (validName : ι → Bool) (measure : Bytes → ι) (s : Seal.Fs ι)
    (expectedVerity : Option (ι → Option Digest) := none) : Seal.Fs ι :=
  { inode := fun i => (s.inode i).map fun f => { f with writers := 0, synced := true }
    staging := fun _ => none
    sealed := fun n => fullAuditKept validName measure s n expectedVerity
    durable := fun n => (fullAuditKept validName measure s n expectedVerity).isSome
    pending := fun _ => none }

omit [DecidableEq ι] in
/-- A name that passed the fast startup check has a valid name and a readable,
verity-enabled, read-only inode with zero writers. -/
theorem sealedVerdict_none {validName : ι → Bool}
    {expectedVerity : Option (ι → Option Digest)}
    {s : Seal.Fs ι} {n : ι} {i : Nat}
    (h : sealedVerdict validName s n i expectedVerity = none) :
    validName n = true ∧
      ∃ f, s.inode i = some f ∧ f.verity = true ∧ f.mode = sealedMode ∧
        f.cacheGroup = true ∧ f.writers = 0 := by
  unfold sealedVerdict at h
  split at h
  · simp at h
  · next valid =>
    have hvalid : validName n = true := by
      cases hv : validName n <;> simp_all
    split at h
    · simp at h
    · next f present =>
      refine ⟨hvalid, f, present, ?_⟩
      repeat' split at h
      all_goals simp_all

omit [DecidableEq ι] in
/-- When a name passes fail-closed verity-verified `sealedVerdict` under
`some lookup`, `lookup n` is `some expected` AND the inode's kernel fs-verity
digest equals `some expected`. -/
theorem sealedVerdict_none_verity {validName : ι → Bool} {lookup : ι → Option Digest}
    {s : Seal.Fs ι} {n : ι} {i : Nat}
    (h : sealedVerdict validName s n i (some lookup) = none) :
    ∃ expected f, lookup n = some expected ∧ s.inode i = some f ∧
      f.verityDigest = some expected := by
  unfold sealedVerdict at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · next f present =>
      split at h
      · simp at h
      · split at h
        · simp at h
        · split at h
          · simp at h
          · split at h
            · simp at h
            · cases hExp : lookup n with
              | none => simp [hExp] at h
              | some expected =>
                simp only [hExp] at h
                split at h
                · next hEq => exact ⟨expected, f, rfl, present, hEq⟩
                · simp at h

/-- A name that passed the full audit check additionally measures to its name. -/
theorem fullAuditVerdict_none {validName : ι → Bool} {measure : Bytes → ι}
    {expectedVerity : Option (ι → Option Digest)} {s : Seal.Fs ι}
    {n : ι} {i : Nat} (h : fullAuditVerdict validName measure s n i expectedVerity = none) :
    validName n = true ∧
      ∃ f, s.inode i = some f ∧ f.verity = true ∧ f.mode = sealedMode ∧
        f.cacheGroup = true ∧ f.writers = 0 ∧ measure f.content = n := by
  unfold fullAuditVerdict at h
  cases hv : sealedVerdict validName s n i expectedVerity with
  | some reason => simp [hv] at h
  | none =>
    obtain ⟨valid, f, present, verity, mode, grp, writers⟩ := sealedVerdict_none hv
    simp only [hv, present] at h
    split at h
    · simp at h
    · next eq =>
      exact ⟨valid, f, present, verity, mode, grp, writers, Classical.not_not.mp eq⟩

omit [DecidableEq ι] in
/-- After fast startup recovery from any `VeritySound` state (including any
state reachable by sealer steps and crashes), every name in `sealed/` denotes
a verity-enabled, read-only (`sealedMode`), `terrane-cache`-group, durable file
without writers whose content measures to the name. -/
theorem recoverFs_inv {validName : ι → Bool} {measure : Bytes → ι}
    {expectedVerity : Option (ι → Option Digest)} {s : Seal.Fs ι}
    (veritySound : VeritySound measure s) :
    Seal.Inv measure (recoverFs validName s expectedVerity) := by
  intro n i sealed
  simp only [recoverFs, sealedKept, Option.filter_eq_some_iff, Option.isNone_iff_eq_none]
    at sealed
  obtain ⟨_, f, present, verity, mode, grp, _⟩ := sealedVerdict_none sealed.2
  have content : measure f.content = n := veritySound n i f sealed.1 present verity
  exact ⟨{ f with writers := 0, synced := true }, by simp [recoverFs, present],
    verity, mode, grp, rfl, rfl, content⟩

/-- Pure kernel fs-verity soundness: every verity-enabled inode on disk reports
`f.verityDigest = some (verityMeasure f.content)` via `FS_IOC_MEASURE_VERITY`,
with NO assumption about which directory name points to that inode. -/
def KernelVeritySound (verityMeasure : Bytes → Digest) (s : Seal.Fs ι) : Prop :=
  ∀ i f, s.inode i = some f → f.verity = true → f.verityDigest = some (verityMeasure f.content)

/-- Every state reachable by sealer operations and crashes satisfies
`KernelVeritySound` across all inodes on disk (connected directly to
`Seal.reachable_kernelVerityMatched`). -/
theorem seal_reachable_kernelVeritySound {measure : Bytes → ι} {fanoutOf : ι → String}
    {verityMeasure : Bytes → Digest} {s : Seal.Fs ι}
    (reach : Seal.Reachable measure s fanoutOf verityMeasure) :
    KernelVeritySound verityMeasure s :=
  Seal.reachable_kernelVerityMatched reach

/-- Scoped finite-map filename-to-verity binding for the sealed files actually
present on disk in `s`: whenever `n` is a valid sealed filename present in
`s.sealed` with inode `i` and file `f`, and `lookup n = some expected`, matching
`verityMeasure f.content = expected` implies `measure f.content = n`.
Scoping to `s` avoids pigeonhole unsatisfiability over all `Bytes` when
`verityMeasure` and `measure` are distinct fixed-width hashes. -/
def VerityBindsName (validName : ι → Bool) (measure : Bytes → ι)
    (verityMeasure : Bytes → Digest) (lookup : ι → Option Digest) (s : Seal.Fs ι) : Prop :=
  ∀ n i f expected,
    s.sealed n = some i → s.inode i = some f →
    validName n = true → lookup n = some expected →
    verityMeasure f.content = expected → measure f.content = n

omit [DecidableEq ι] in
/-- Every state satisfying `Seal.Inv measure s` automatically satisfies
`VerityBindsName` for any `verityMeasure` and `lookup`. -/
theorem verityBindsName_of_inv {validName : ι → Bool} {measure : Bytes → ι}
    {verityMeasure : Bytes → Digest} {lookup : ι → Option Digest} {s : Seal.Fs ι}
    (inv : Seal.Inv measure s) :
    VerityBindsName validName measure verityMeasure lookup s := by
  intro n i f _ sealed present _ _ _
  obtain ⟨g, found, good⟩ := inv n i sealed
  rw [present] at found
  cases found
  exact good.2.2.2.2.2

/-- Non-vacuity witness: `VerityBindsName` is genuinely satisfiable for a
non-empty filesystem `s`, a non-empty `lookup`, and a non-injective 32-byte
`verityMeasure` distinct from `Ident.fileId`. -/
theorem verityBindsName_satisfiable_distinct_hashes :
    ∃ (verityMeasure : Bytes → Digest) (lookup : Digest → Option Digest) (s : Seal.Fs Digest),
      (∀ bs, (verityMeasure bs).bytes.length = 32) ∧
      (∃ a b, a ≠ b ∧ verityMeasure a = verityMeasure b) ∧
      verityMeasure ≠ Ident.fileId ∧
      (∃ n i, s.sealed n = some i ∧ lookup n ≠ none) ∧
      VerityBindsName (fun _ => true) Ident.fileId verityMeasure lookup s := by
  let digA : Digest := ⟨List.replicate 32 0xAA⟩
  let digB : Digest := ⟨List.replicate 32 0xBB⟩
  let verityMeasure : Bytes → Digest := fun bs =>
    if Ident.fileId bs = digA then digB else digA
  let sampleBytes : Bytes := [1, 2, 3]
  let sampleName : Digest := Ident.fileId sampleBytes
  let sampleVerity : Digest := verityMeasure sampleBytes
  let sampleFile : Seal.File :=
    { content := sampleBytes, mode := sealedMode, cacheGroup := true,
      verity := true, verityDigest := some sampleVerity, writers := 0, synced := true }
  let s : Seal.Fs Digest :=
    { inode := fun i => if i = 0 then some sampleFile else none
      staging := fun _ => none
      sealed := fun n => if n = sampleName then some 0 else none
      pending := fun _ => none
      durable := fun n => decide (n = sampleName) }
  let lookup : Digest → Option Digest := fun n => if n = sampleName then some sampleVerity else none
  have hAB : digA ≠ digB := by decide
  refine ⟨verityMeasure, lookup, s, ?_, ?_, ?_, ?_, ?_⟩
  · intro bs
    dsimp only [verityMeasure]
    split <;> simp [digA, digB]
  · by_cases h0 : Ident.fileId [] = digA
    · by_cases h1 : Ident.fileId [1] = digA
      · exact ⟨[], [1], by decide, by simp [verityMeasure, h0, h1]⟩
      · by_cases h2 : Ident.fileId [2] = digA
        · exact ⟨[], [2], by decide, by simp [verityMeasure, h0, h2]⟩
        · exact ⟨[1], [2], by decide, by simp [verityMeasure, h1, h2]⟩
    · by_cases h1 : Ident.fileId [1] = digA
      · by_cases h2 : Ident.fileId [2] = digA
        · exact ⟨[1], [2], by decide, by simp [verityMeasure, h1, h2]⟩
        · exact ⟨[], [2], by decide, by simp [verityMeasure, h0, h2]⟩
      · exact ⟨[], [1], by decide, by simp [verityMeasure, h0, h1]⟩
  · intro hEq
    have hAt := congrFun hEq []
    dsimp only [verityMeasure] at hAt
    split at hAt
    · next hIs => exact hAB (hIs.symm.trans hAt.symm)
    · next hNot => exact hNot hAt.symm
  · exact ⟨sampleName, 0, by simp [s], by simp [lookup]⟩
  · intro n i f _ hSealed hInode _ _ _
    simp only [s] at hSealed hInode
    split at hSealed
    · next hName =>
      simp only [Option.some.injEq] at hSealed
      subst hSealed
      simp only [↓reduceIte, Option.some.injEq] at hInode
      subst hInode
      exact hName.symm
    · cases hSealed

omit [DecidableEq ι] in
/-- Fast O(N) metadata startup recovery with fail-closed `some lookup`
establishes BOTH `Seal.Inv` AND `Seal.VerityBound` from kernel fs-verity
(`KernelVeritySound`) and finite-map filename-to-verity binding
(`VerityBindsName`) alone, WITHOUT assuming `VeritySound` (catching both
renamed verity files and untracked sealed files without re-hashing bytes). -/
theorem recoverFs_inv_of_verityDigest {validName : ι → Bool} {measure : Bytes → ι}
    {verityMeasure : Bytes → Digest} {lookup : ι → Option Digest} {s : Seal.Fs ι}
    (kernelSound : KernelVeritySound verityMeasure s)
    (binds : VerityBindsName validName measure verityMeasure lookup s) :
    Seal.Inv measure (recoverFs validName s (some lookup)) ∧
      Seal.VerityBound verityMeasure (recoverFs validName s (some lookup)) := by
  constructor
  · intro n i sealed
    simp only [recoverFs, sealedKept, Option.filter_eq_some_iff, Option.isNone_iff_eq_none] at sealed
    obtain ⟨valid, f, present, verity, mode, grp, _⟩ := sealedVerdict_none sealed.2
    obtain ⟨expected, f', hExp, present', hDig⟩ := sealedVerdict_none_verity sealed.2
    rw [present] at present'
    cases present'
    have hKern : f.verityDigest = some (verityMeasure f.content) := kernelSound i f present verity
    have hEq : verityMeasure f.content = expected := Option.some.inj (hKern.symm.trans hDig)
    exact ⟨{ f with writers := 0, synced := true }, by simp [recoverFs, present],
      verity, mode, grp, rfl, rfl, binds n i f expected sealed.1 present valid hExp hEq⟩
  · intro n i sealed
    simp only [recoverFs, sealedKept, Option.filter_eq_some_iff, Option.isNone_iff_eq_none] at sealed
    obtain ⟨_, f, present, verity, _, _, _⟩ := sealedVerdict_none sealed.2
    have hKern : f.verityDigest = some (verityMeasure f.content) := kernelSound i f present verity
    exact ⟨{ f with writers := 0, synced := true }, by simp [recoverFs, present], verity, hKern⟩

omit [DecidableEq ι] in
/-- A legitimately verity-enabled file renamed to another sealed name `name`
whose `lookup name` is `some expected` with `f.verityDigest ≠ some expected`
is caught by O(N) fast startup with `some .verityDigestMismatch` and removed by
`recoverFs`. -/
theorem renamed_verity_file_detected {validName : ι → Bool}
    {lookup : ι → Option Digest} {s : Seal.Fs ι} {name : ι} {i : Nat}
    {f : Seal.File} {expected : Digest}
    (valid : validName name = true) (sealed : s.sealed name = some i)
    (present : s.inode i = some f) (verity : f.verity = true) (mode : f.mode = sealedMode)
    (grp : f.cacheGroup = true) (writers : f.writers = 0)
    (hExp : lookup name = some expected) (mismatch : f.verityDigest ≠ some expected) :
    sealedVerdict validName s name i (some lookup) = some .verityDigestMismatch ∧
      (recoverFs validName s (some lookup)).sealed name = none := by
  have hVerdict : sealedVerdict validName s name i (some lookup) = some .verityDigestMismatch := by
    simp [sealedVerdict, valid, present, verity, mode, grp, writers, hExp, mismatch]
  exact ⟨hVerdict, by simp [recoverFs, sealedKept, sealed, hVerdict]⟩

omit [DecidableEq ι] in
/-- Fail-closed verity verification: under `some lookup`, any sealed file whose
filename is absent from `lookup` (`lookup name = none`) is rejected with
`some .verityDigestMismatch` and removed by `recoverFs`. -/
theorem untracked_verity_file_rejected {validName : ι → Bool}
    {lookup : ι → Option Digest} {s : Seal.Fs ι} {name : ι} {i : Nat} {f : Seal.File}
    (valid : validName name = true) (sealed : s.sealed name = some i)
    (present : s.inode i = some f) (verity : f.verity = true) (mode : f.mode = sealedMode)
    (grp : f.cacheGroup = true) (writers : f.writers = 0)
    (untracked : lookup name = none) :
    sealedVerdict validName s name i (some lookup) = some .verityDigestMismatch ∧
      (recoverFs validName s (some lookup)).sealed name = none := by
  have hVerdict : sealedVerdict validName s name i (some lookup) = some .verityDigestMismatch := by
    simp [sealedVerdict, valid, present, verity, mode, grp, writers, untracked]
  exact ⟨hVerdict, by simp [recoverFs, sealedKept, sealed, hVerdict]⟩

/-- After a full content audit (`--verify-full`), from ANY filesystem state at
all (without assuming `VeritySound`), every name in `sealed/` denotes a good
file. -/
theorem fullAuditFs_inv (validName : ι → Bool) (measure : Bytes → ι) (s : Seal.Fs ι)
    (expectedVerity : Option (ι → Option Digest) := none) :
    Seal.Inv measure (fullAuditFs validName measure s expectedVerity) := by
  intro n i sealed
  simp only [fullAuditFs, fullAuditKept, Option.filter_eq_some_iff, Option.isNone_iff_eq_none]
    at sealed
  obtain ⟨_, f, present, verity, mode, grp, _, content⟩ := fullAuditVerdict_none sealed.2
  exact ⟨{ f with writers := 0, synced := true }, by simp [fullAuditFs, present],
    verity, mode, grp, rfl, rfl, content⟩

omit [DecidableEq ι] in
/-- After fast startup recovery `staging/` is empty. -/
theorem recoverFs_staging (validName : ι → Bool) (s : Seal.Fs ι) (name : Nat)
    (expectedVerity : Option (ι → Option Digest) := none) :
    (recoverFs validName s expectedVerity).staging name = none :=
  rfl

omit [DecidableEq ι] in
/-- After fast startup recovery `pending/` is empty. -/
theorem recoverFs_pending (validName : ι → Bool) (s : Seal.Fs ι) (name : ι)
    (expectedVerity : Option (ι → Option Digest) := none) :
    (recoverFs validName s expectedVerity).pending name = none :=
  rfl

omit [DecidableEq ι] in
/-- A sealed name with a valid name whose file is verity-enabled, has mode
`sealedMode`, and has zero writers is kept by fast startup recovery. -/
theorem recoverFs_keeps {validName : ι → Bool} {s : Seal.Fs ι} {n : ι} {i : Nat} {f : Seal.File}
    (valid : validName n = true) (sealed : s.sealed n = some i) (present : s.inode i = some f)
    (verity : f.verity = true) (mode : f.mode = sealedMode) (grp : f.cacheGroup = true)
    (writers : f.writers = 0) :
    (recoverFs validName s).sealed n = some i := by
  simp [recoverFs, sealedKept, sealed, sealedVerdict, valid, present, verity, mode, grp, writers]

omit [DecidableEq ι] in
/-- A sealed name whose file passes metadata checks and matches `lookup n = some expected`
is kept by fail-closed verity-verified fast startup recovery. -/
theorem recoverFs_keeps_verity {validName : ι → Bool} {lookup : ι → Option Digest}
    {s : Seal.Fs ι} {n : ι} {i : Nat} {f : Seal.File} {expected : Digest}
    (valid : validName n = true) (sealed : s.sealed n = some i) (present : s.inode i = some f)
    (verity : f.verity = true) (mode : f.mode = sealedMode) (grp : f.cacheGroup = true)
    (writers : f.writers = 0) (hExp : lookup n = some expected)
    (hVerity : f.verityDigest = some expected) :
    (recoverFs validName s (some lookup)).sealed n = some i := by
  simp [recoverFs, sealedKept, sealed, sealedVerdict, valid, present, verity, mode, grp, writers,
    hExp, hVerity]

/-- A sealed name with a valid name whose file is good is kept by a full audit. -/
theorem fullAuditFs_keeps {validName : ι → Bool} {measure : Bytes → ι} {s : Seal.Fs ι} {n : ι}
    {i : Nat} {f : Seal.File} (valid : validName n = true) (sealed : s.sealed n = some i)
    (present : s.inode i = some f) (verity : f.verity = true) (mode : f.mode = sealedMode)
    (grp : f.cacheGroup = true) (writers : f.writers = 0) (content : measure f.content = n) :
    (fullAuditFs validName measure s).sealed n = some i := by
  simp [fullAuditFs, fullAuditKept, sealed, fullAuditVerdict, sealedVerdict, valid, present,
    verity, mode, grp, writers, content]

omit [DecidableEq ι] in
/-- Fast startup recovery is idempotent on every state. -/
theorem recoverFs_idempotent (validName : ι → Bool) (s : Seal.Fs ι)
    (expectedVerity : Option (ι → Option Digest) := none) :
    recoverFs validName (recoverFs validName s expectedVerity) expectedVerity =
      recoverFs validName s expectedVerity := by
  have sealed : ∀ n, sealedKept validName (recoverFs validName s expectedVerity) n expectedVerity =
      sealedKept validName s n expectedVerity := by
    intro n
    show ((sealedKept validName s n expectedVerity).filter fun i =>
      (sealedVerdict validName (recoverFs validName s expectedVerity) n i expectedVerity).isNone) = _
    simp only [sealedKept]
    cases hs : s.sealed n with
    | none => rfl
    | some i =>
      cases hv : sealedVerdict validName s n i expectedVerity with
      | some reason => simp [Option.filter, hv]
      | none =>
        obtain ⟨valid, f, present, verity, mode, grp, writers⟩ := sealedVerdict_none hv
        cases expectedVerity with
        | none =>
          simp [Option.filter, sealedVerdict, recoverFs, valid, present, verity, mode, grp, writers]
        | some lookup =>
          obtain ⟨expected, f', hExp, present', hDig⟩ := sealedVerdict_none_verity hv
          rw [present] at present'; cases present'
          simp [Option.filter, sealedVerdict, recoverFs, valid, present, verity, mode, grp, writers,
            hExp, hDig]
  have inode : ∀ i, (recoverFs validName (recoverFs validName s expectedVerity) expectedVerity).inode i =
      (recoverFs validName s expectedVerity).inode i := by
    intro i
    cases present : s.inode i <;> simp [recoverFs, present]
  have sealed' : (recoverFs validName (recoverFs validName s expectedVerity) expectedVerity).sealed =
      (recoverFs validName s expectedVerity).sealed :=
    funext sealed
  have durable : (recoverFs validName (recoverFs validName s expectedVerity) expectedVerity).durable =
      (recoverFs validName s expectedVerity).durable :=
    funext fun n => congrArg Option.isSome (sealed n)
  have fields : Seal.Fs.mk
        (recoverFs validName (recoverFs validName s expectedVerity) expectedVerity).inode (fun _ => none)
        (recoverFs validName (recoverFs validName s expectedVerity) expectedVerity).sealed
        (recoverFs validName (recoverFs validName s expectedVerity) expectedVerity).durable (fun _ => none) =
      Seal.Fs.mk (recoverFs validName s expectedVerity).inode (fun _ => none)
        (recoverFs validName s expectedVerity).sealed
        (recoverFs validName s expectedVerity).durable (fun _ => none) := by
    rw [funext inode, sealed', durable]
  exact fields

/-- Full content audit recovery is idempotent on every state. -/
theorem fullAuditFs_idempotent (validName : ι → Bool) (measure : Bytes → ι) (s : Seal.Fs ι)
    (expectedVerity : Option (ι → Option Digest) := none) :
    fullAuditFs validName measure (fullAuditFs validName measure s expectedVerity) expectedVerity =
      fullAuditFs validName measure s expectedVerity := by
  have sealed : ∀ n, fullAuditKept validName measure (fullAuditFs validName measure s expectedVerity) n expectedVerity =
      fullAuditKept validName measure s n expectedVerity := by
    intro n
    show ((fullAuditKept validName measure s n expectedVerity).filter fun i =>
      (fullAuditVerdict validName measure (fullAuditFs validName measure s expectedVerity) n i expectedVerity).isNone) = _
    simp only [fullAuditKept]
    cases hs : s.sealed n with
    | none => rfl
    | some i =>
      cases hv : fullAuditVerdict validName measure s n i expectedVerity with
      | some reason => simp [Option.filter, hv]
      | none =>
        obtain ⟨valid, f, present, verity, mode, grp, writers, content⟩ := fullAuditVerdict_none hv
        have hSv : sealedVerdict validName s n i expectedVerity = none := by
          unfold fullAuditVerdict at hv
          cases h : sealedVerdict validName s n i expectedVerity with
          | none => rfl
          | some _ => simp [h] at hv
        cases expectedVerity with
        | none =>
          simp [Option.filter, fullAuditVerdict, sealedVerdict, fullAuditFs, valid, present,
            verity, mode, grp, writers, content]
        | some lookup =>
          obtain ⟨expected, f', hExp, present', hDig⟩ := sealedVerdict_none_verity hSv
          rw [present] at present'; cases present'
          simp [Option.filter, fullAuditVerdict, sealedVerdict, fullAuditFs, valid, present,
            verity, mode, grp, writers, content, hExp, hDig]
  have inode : ∀ i, (fullAuditFs validName measure (fullAuditFs validName measure s expectedVerity) expectedVerity).inode i =
      (fullAuditFs validName measure s expectedVerity).inode i := by
    intro i
    cases present : s.inode i <;> simp [fullAuditFs, present]
  have sealed' : (fullAuditFs validName measure (fullAuditFs validName measure s expectedVerity) expectedVerity).sealed =
      (fullAuditFs validName measure s expectedVerity).sealed :=
    funext sealed
  have durable : (fullAuditFs validName measure (fullAuditFs validName measure s expectedVerity) expectedVerity).durable =
      (fullAuditFs validName measure s expectedVerity).durable :=
    funext fun n => congrArg Option.isSome (sealed n)
  have fields : Seal.Fs.mk
        (fullAuditFs validName measure (fullAuditFs validName measure s expectedVerity) expectedVerity).inode
        (fun _ => none)
        (fullAuditFs validName measure (fullAuditFs validName measure s expectedVerity) expectedVerity).sealed
        (fullAuditFs validName measure (fullAuditFs validName measure s expectedVerity) expectedVerity).durable
        (fun _ => none) =
      Seal.Fs.mk (fullAuditFs validName measure s expectedVerity).inode (fun _ => none)
        (fullAuditFs validName measure s expectedVerity).sealed
        (fullAuditFs validName measure s expectedVerity).durable (fun _ => none) := by
    rw [funext inode, sealed', durable]
  exact fields

end Sealer

/-! ## The cache's directories -/

section Cache

open Cache

variable {κ : Type} [DecidableEq κ]

/-- Why an active entry is removed, or `none` when it is kept. -/
def verdict (measure : Bytes → κ) (e : Entry κ) : Option Reason :=
  match e.place with
  | .resident => if measure e.body = e.key then none else some .digestMismatch
  | .pending => some .pendingDelete

/-- The entries recovery keeps. -/
def survivors (measure : Bytes → κ) (es : List (Entry κ)) : List (Entry κ) :=
  es.filter fun e => (verdict measure e).isNone

/-- The cache's recovery. Of its argument it reads the active entries, the
quarantined objects (which stay on disk and stay charged without occupying
active keys), the lease table, the clock, and the configuration; the old
counters and reservations are ignored. -/
def recover (measure : Bytes → κ) (s : State κ) : State κ :=
  { s with
    entries := survivors measure s.entries
    reservations := []
    ledger := measured (survivors measure s.entries) s.quarantined [] s.diskCharge }

/-- What recovery removed and why. -/
def removals (measure : Bytes → κ) (s : State κ) : List (κ × Reason) :=
  s.entries.filterMap fun e => (verdict measure e).map fun reason => (e.key, reason)

/-- The keys a lease still pins that have no resident entry after recovery.
Recovery does not fetch them; a reader's next open misses and the cache
fetches the content from the tiers then. -/
def missing (measure : Bytes → κ) (s : State κ) : List κ :=
  ((s.leases.filter fun l => l.pins s.now).flatMap fun l => l.keys).filter fun k =>
    !(survivors measure s.entries).any fun e => e.key == k && e.place == .resident

/-- Filesystem fact: the project quota bounds the bytes under the cache
directory (active entries plus quarantined objects), so whatever a crash left
on disk fits the limit. -/
def QuotaBounds (s : State κ) : Prop :=
  usage (fun _ => true) s.entries s.diskCharge + quarantinedBytes s.quarantined ≤ s.limit

omit [DecidableEq κ] in
/-- The two counted sums together are every active byte. -/
theorem usage_split (diskCharge : Nat → Nat := id) :
    ∀ es : List (Entry κ),
      usage Place.charged es diskCharge + usage Place.leaving es diskCharge =
        usage (fun _ => true) es diskCharge
  | [] => rfl
  | e :: es => by
    have ih := usage_split diskCharge es
    cases place : e.place <;>
      simp only [usage, place, Place.charged, Place.leaving, ↓reduceIte, Bool.false_eq_true] <;>
      omega

/-- Recovery only removes bytes. -/
theorem usage_survivors (measure : Bytes → κ) (diskCharge : Nat → Nat := id) :
    ∀ es : List (Entry κ),
      usage (fun _ => true) (survivors measure es) diskCharge ≤
        usage (fun _ => true) es diskCharge
  | [] => Nat.le_refl _
  | e :: es => by
    have ih := usage_survivors measure diskCharge es
    simp only [survivors] at ih ⊢
    simp only [List.filter_cons]
    split <;> simp only [usage, ↓reduceIte] <;> omega

/-- After the cache's recovery, from any disk whose names and quarantine ids
are distinct and whose bytes the quota bounded, the cache invariant holds: the
ledger is what is on disk, the charge is within the limit, and nothing is in
the first phase of delete. -/
theorem recover_inv (measure : Bytes → κ) {s : State κ}
    (distinct : (s.entries.map (·.key)).Nodup)
    (qDistinct : (s.quarantined.map (·.id)).Nodup)
    (qBelow : ∀ q ∈ s.quarantined, q.id < s.nextQuarantine)
    (quota : QuotaBounds s) :
    Inv (recover measure s) := by
  refine ⟨rfl, rfl, rfl, ?_, ?_, qDistinct, qBelow, ?_⟩
  · have split := usage_split s.diskCharge (survivors measure s.entries)
    have fewer := usage_survivors measure s.diskCharge s.entries
    simp only [QuotaBounds] at quota
    simp only [recover, measured, reservedBytes]
    omega
  · exact distinct.sublist (List.Sublist.map _ List.filter_sublist)
  · intro e mem place
    have kept : (verdict measure e).isNone = true := (List.mem_filter.mp mem).2
    simp [verdict, place] at kept

/-- What a crash leaves of a state: the disk (`entries`, `quarantined`,
`nextQuarantine`), the lease table, and the configuration. The counters, the
reservations, and the clock are whatever the new process starts with. -/
def Crashed (s d : State κ) : Prop :=
  d.entries = s.entries ∧ d.quarantined = s.quarantined ∧ d.nextQuarantine = s.nextQuarantine ∧
    d.leases = s.leases ∧ d.limit = s.limit ∧ d.grace = s.grace ∧ d.diskCharge = s.diskCharge

/-- One step of the cache across restarts: an accepted operation, or a crash
followed by recovery. -/
inductive Step (measure : Bytes → κ) : State κ → State κ → Prop where
  /-- The cache performs an operation. -/
  | op {s t : State κ} (op : Op κ) (accepted : apply measure s op = some t) : Step measure s t
  /-- The process dies at any point and recovery runs on what is left. -/
  | restart {s d : State κ} (crashed : Crashed s d) : Step measure s (recover measure d)

/-- The cache invariant holds in every state reachable by operations and by
crashes followed by recovery: the quota bound, the exact ledger, and the
exclusion of pinned keys from delete all survive any number of crashes. -/
theorem system_inv {measure : Bytes → κ} {limit grace : Nat} {diskCharge : Nat → Nat}
    {s : State κ} (reach : Star (Step measure) (State.empty limit grace diskCharge) s) : Inv s := by
  refine Star.invariant (fun s t inv step => ?_) reach (empty_inv limit grace diskCharge)
  cases step with
  | op op accepted => exact inv_step inv accepted
  | restart crashed =>
    obtain ⟨entries, quarantined, nextQ, _, limit, _, dc⟩ := crashed
    refine recover_inv measure (entries ▸ inv.distinct) (quarantined ▸ inv.quarantinedDistinct)
      (quarantined ▸ nextQ ▸ inv.quarantinedBelow) ?_
    have split := usage_split s.diskCharge s.entries
    have within := inv.within
    rw [inv.resident, inv.pending] at within
    simp only [QuotaBounds, entries, quarantined, limit, dc]
    omega

/-- The cache's recovery is idempotent. -/
theorem recover_idempotent (measure : Bytes → κ) (s : State κ) :
    recover measure (recover measure s) = recover measure s := by
  have again : survivors measure (survivors measure s.entries) = survivors measure s.entries := by
    simp [survivors, List.filter_filter]
  simp only [recover, again]

/-- Recovery never removes an entry that is resident and whose bytes measure
to its key, pinned or not. -/
theorem recover_keeps_intact {measure : Bytes → κ} {s : State κ} {e : Entry κ}
    (mem : e ∈ s.entries) (resident : e.place = .resident) (intact : measure e.body = e.key) :
    e ∈ (recover measure s).entries :=
  List.mem_filter.mpr ⟨mem, by simp [verdict, resident, intact]⟩

/-- Recovery does not touch the lease table or the clock: every lease that
was live before the restart is live after it, with the same keys and expiry. -/
theorem recover_leases (measure : Bytes → κ) (s : State κ) :
    (recover measure s).leases = s.leases ∧ (recover measure s).now = s.now :=
  ⟨rfl, rfl⟩

/-- Every entry is either kept or reported in `removals` with its reason. -/
theorem recover_accounts {measure : Bytes → κ} {s : State κ} {e : Entry κ} (mem : e ∈ s.entries) :
    e ∈ (recover measure s).entries ∨ ∃ reason, (e.key, reason) ∈ removals measure s := by
  cases why : verdict measure e with
  | none => exact .inl (List.mem_filter.mpr ⟨mem, by simp [why]⟩)
  | some reason => exact .inr ⟨reason, List.mem_filterMap.mpr ⟨e, mem, by simp [why]⟩⟩

/-- After recovery every pinned key either has a resident entry or is in
`missing`: the keys the cache fetches again when a reader asks, and the only
reason it contacts another store after a restart. -/
theorem pinned_resident_or_missing {measure : Bytes → κ} {s : State κ} {k : κ}
    (pin : pinned s k = true) :
    (∃ e ∈ (recover measure s).entries, e.key = k ∧ e.place = .resident) ∨
      k ∈ missing measure s := by
  simp only [pinned, List.any_eq_true, Bool.and_eq_true, List.contains_iff_mem] at pin
  obtain ⟨l, lease, named, pins⟩ := pin
  cases present : (survivors measure s.entries).any fun e => e.key == k && e.place == .resident
  · exact .inr (List.mem_filter.mpr
      ⟨List.mem_flatMap.mpr ⟨l, List.mem_filter.mpr ⟨lease, pins⟩, named⟩, by simp [present]⟩)
  · obtain ⟨e, mem, found⟩ := List.any_eq_true.mp present
    simp only [Bool.and_eq_true, beq_iff_eq] at found
    exact .inl ⟨e, mem, found.1, found.2⟩

end Cache

/-! ## On-Disk Crash-Recovery State Table CBOR Layouts (`state/leases`, `state/expected-verity`) -/

private def leaseRowToValue (row : Cache.Lease Digest) : Cbor.Value :=
  .array [.uint row.id, .uint row.expiry, .uint (if row.released then 1 else 0),
    .array (row.keys.map Format.digestValue)]

private def leaseRowFromValue : Cbor.Value → Option (Cache.Lease Digest)
  | .array [.uint leaseId, .uint expiry, .uint 0, .array ids] =>
    (Format.traverse Format.readDigest ids).map fun digests =>
      ⟨leaseId, digests, expiry, false⟩
  | .array [.uint leaseId, .uint expiry, .uint 1, .array ids] =>
    (Format.traverse Format.readDigest ids).map fun digests =>
      ⟨leaseId, digests, expiry, true⟩
  | _ => none

private theorem leaseRowFromValue_exact (v : Cbor.Value) (row : Cache.Lease Digest)
    (h : leaseRowFromValue v = some row) : leaseRowToValue row = v := by
  unfold leaseRowFromValue at h
  split at h
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨digests, hTrav, rfl⟩ := h
    simp [leaseRowToValue, Format.traverse_inv (fun _ _ hr => Format.digestValue_of_readDigest hr) hTrav]
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨digests, hTrav, rfl⟩ := h
    simp [leaseRowToValue, Format.traverse_inv (fun _ _ hr => Format.digestValue_of_readDigest hr) hTrav]
  · cases h

/-- Canonical CBOR `Format.Layout` for on-disk `state/leases`:
`[ [leaseId, expiry, released (0|1), [pinnedId32B, ...]], ... ]`.
Persists `released` so released-in-grace leases survive crash recovery without
resurrecting as active leases, and rejects duplicate `leaseId` entries. -/
def leaseTableLayout : Format.Layout (List (Cache.Lease Digest)) where
  toValue rows := .array (rows.map leaseRowToValue)
  fromValue
    | .array vs =>
      (Format.traverse leaseRowFromValue vs).filter fun rows =>
        decide (rows.map (·.id)).Nodup
    | _ => none

/-- `leaseTableLayout` is exact: every accepted CBOR value re-encodes identically. -/
theorem leaseTableLayout_exact : leaseTableLayout.Exact := by
  intro v rows h
  unfold leaseTableLayout at h ⊢
  dsimp only at h ⊢
  split at h
  · cases hTrav : Format.traverse leaseRowFromValue _ with
    | none => rw [hTrav] at h; cases h
    | some parsed =>
      rw [hTrav] at h
      simp only [Option.filter, decide_eq_true_eq] at h
      split at h
      · cases h
        simp [Format.traverse_inv leaseRowFromValue_exact hTrav]
      · cases h
  · cases h

/-- Every lease table decoded by `leaseTableLayout` has strictly unique `leaseId`s. -/
theorem leaseTableLayout_nodup {v : Cbor.Value} {rows : List (Cache.Lease Digest)}
    (h : leaseTableLayout.fromValue v = some rows) :
    (rows.map (·.id)).Nodup := by
  unfold leaseTableLayout at h
  dsimp only at h
  split at h
  · cases hTrav : Format.traverse leaseRowFromValue _ with
    | none => rw [hTrav] at h; cases h
    | some parsed =>
      rw [hTrav] at h
      simp only [Option.filter] at h
      split at h
      · rename_i hNodup
        cases h
        exact of_decide_eq_true hNodup
      · cases h
  · cases h

private def verityRowToValue (row : Digest × Digest) : Cbor.Value :=
  .array [Format.digestValue row.1, Format.digestValue row.2]

private def verityRowFromValue : Cbor.Value → Option (Digest × Digest)
  | .array [fileV, verityV] =>
    (Format.readDigest fileV).bind fun fid =>
      (Format.readDigest verityV).map fun vd => (fid, vd)
  | _ => none

private theorem verityRowFromValue_exact (v : Cbor.Value) (row : Digest × Digest)
    (h : verityRowFromValue v = some row) : verityRowToValue row = v := by
  unfold verityRowFromValue at h
  split at h
  · simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
    obtain ⟨fid, hF, vd, hV, rfl⟩ := h
    simp [verityRowToValue, Format.digestValue_of_readDigest hF,
      Format.digestValue_of_readDigest hV]
  · cases h

/-- Canonical CBOR `Format.Layout` for on-disk `state/expected-verity`:
`[ [sealedFileBlake3Id32B, sha256FsVerityDigest32B], ... ]`.
Rejects duplicate `sealedFileBlake3Id32B` keys so conflicting fs-verity digests
can never coexist for the same sealed file. -/
def verityTableLayout : Format.Layout (List (Digest × Digest)) where
  toValue rows := .array (rows.map verityRowToValue)
  fromValue
    | .array vs =>
      (Format.traverse verityRowFromValue vs).filter fun rows =>
        decide (rows.map Prod.fst).Nodup
    | _ => none

/-- `verityTableLayout` is exact: every accepted CBOR value re-encodes identically. -/
theorem verityTableLayout_exact : verityTableLayout.Exact := by
  intro v rows h
  unfold verityTableLayout at h ⊢
  dsimp only at h ⊢
  split at h
  · cases hTrav : Format.traverse verityRowFromValue _ with
    | none => rw [hTrav] at h; cases h
    | some parsed =>
      rw [hTrav] at h
      simp only [Option.filter, decide_eq_true_eq] at h
      split at h
      · cases h
        simp [Format.traverse_inv verityRowFromValue_exact hTrav]
      · cases h
  · cases h

/-- Every expected-verity table decoded by `verityTableLayout` has strictly unique
sealed file IDs. -/
theorem verityTableLayout_nodup {v : Cbor.Value} {rows : List (Digest × Digest)}
    (h : verityTableLayout.fromValue v = some rows) :
    (rows.map Prod.fst).Nodup := by
  unfold verityTableLayout at h
  dsimp only at h
  split at h
  · cases hTrav : Format.traverse verityRowFromValue _ with
    | none => rw [hTrav] at h; cases h
    | some parsed =>
      rw [hTrav] at h
      simp only [Option.filter] at h
      split at h
      · rename_i hNodup
        cases h
        exact of_decide_eq_true hNodup
      · cases h
  · cases h

end Terrane.Host.Recover
