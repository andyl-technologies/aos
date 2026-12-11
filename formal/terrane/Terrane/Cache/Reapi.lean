import Terrane.Authz
import Terrane.Blake3
import Terrane.Cache.Layout
import Terrane.Format.Manifest
import Terrane.Format.Node
import Terrane.Multimap.Retention
import Terrane.Provenance.Router

/-!
# The unified REAPI v2 cache (WAL + L1 Multimap + Provenance + Compaction Retention)

Serves the Remote Execution API v2 (CAS + ActionCache + `Capabilities`) directly
over the unified WAL + L1 labeled multimap (`ns = "reapi-cas"` and
`ns = "reapi-ac"`), provenance `Selector`, and compaction-driven retention
(`reapiRetentionPolicy`), with zero mutable legacy tree path.

## Sections

1. **Algorithms, Digests, Capabilities & Multimap Namespaces:**
   `DigestAlg` (`sha256`, `blake3`), `Compressor`, `Capabilities`, `Config`,
   `BlobDigest`, `emptyDigest`, `reapiCasNamespace`, `reapiAcNamespace`,
   domain-separated `casBlobContentDomain` / `actionResultContentDomain`.
2. **CAS Reads & `FindMissingBlobs`:**
   `Store`, `Sound`, `readBlob`, `findMissing`, `ActionOutputs`,
   `readBlob_digest`, `mem_findMissing`, `readBlob_empty`, `empty_not_missing`.
3. **Unified WAL / L1 Catalog State & Protocol Serving:**
   `CatalogState` (live `reapi-cas` / `reapi-ac` views + `Wal.MicroBatch`),
   `writeBlob` (idempotent on empty blob, stages `ns = "reapi-cas"` `WalEntry`),
   `updateActionResult` / `updateActionResultChecked` (stages `ns = "reapi-ac"`
   `WalEntry`), `serve`, `alg_isolated`, `write_empty`.
4. **Provenance-Routed & Authorized ActionCache Selection:**
   `actionKey`, `actionKey_injective`, `DirReachable`, `FileReachable`,
   `expandTreesChecked`, `expandTreesChecked_complete`,
   `expandTreesChecked_corrupt_fail_closed`, `expandTreesChecked_depth0_fail_closed`,
   `transitiveOutputsChecked`, `authorizedSelectActionResultTransitive`,
   `hotcacheAuthorizedSelectActionResultTransitive_equiv`,
   `getActionResult_transitive_complete`, `single_bad_writer_cannot_dos_reapi_catalog`.
5. **Compaction-Driven REAPI Retention (`reapiRetentionPolicy`):**
   Dependency-ranked `Multimap.Retention.RetentionPolicy` sweeping `reapi-ac`
   (rank `0`) before `reapi-cas` (rank `1`), protecting every direct and
   transitively reachable (`expandTreesChecked`) CAS blob of every surviving
   ActionResult — and failing closed on corrupt/depth-overflow ActionResults
   (`reapiRetention_preserves_action_completeness`,
   `reapiRetention_corrupt_or_overflow_fail_closed`).
-/

namespace Terrane.Cache.Reapi

open Terrane.Ident (ascii)
open Terrane.Provenance

/-! ## Algorithms, digests, capabilities, and namespaces -/

/-- Multimap namespace for REAPI CAS blobs. -/
def reapiCasNamespace : Bytes := ascii "reapi-cas"

/-- Domain separation tag for REAPI CAS blob catalog `contentId` digests. -/
def casBlobContentDomain : Bytes := ascii "terrane-reapi-cas-blob-v1"

/-- Domain-separated BLAKE3 digest for a REAPI CAS blob payload used as the
catalog `contentId`. -/
def casBlobContentId (bytes : Bytes) : Digest :=
  ⟨Blake3.hash256 (casBlobContentDomain ++ 0x00 :: bytes)⟩

/-- Supported REAPI v2 digest functions (`SHA256` and `BLAKE3`). -/
inductive DigestAlg where
  /-- SHA-256 (`DigestFunction.Value.SHA256`). -/
  | sha256
  /-- BLAKE3 (`DigestFunction.Value.BLAKE3`). -/
  | blake3
  deriving DecidableEq, Repr

/-- The subdirectory / key prefix name of a digest algorithm. -/
def DigestAlg.dir : DigestAlg → Bytes
  | .sha256 => ascii "sha256"
  | .blake3 => ascii "blake3"

/-- Every supported digest algorithm. -/
def DigestAlg.all : List DigestAlg := [.sha256, .blake3]

/-- Distinct algorithms have distinct prefix names. -/
theorem DigestAlg.dir_injective {a b : DigestAlg} (same : a.dir = b.dir) : a = b := by
  cases a <;> cases b <;> first | rfl | exact absurd same (by decide)

/-- Every algorithm name is a valid entry name. -/
theorem DigestAlg.validName_dir (alg : DigestAlg) : validName alg.dir = true := by
  cases alg <;> decide

/-- Every algorithm is in `DigestAlg.all`. -/
theorem DigestAlg.mem_all (alg : DigestAlg) : alg ∈ DigestAlg.all := by
  cases alg <;> simp [DigestAlg.all]

/-- The 64-hex digest of `bytes` under `alg`. -/
def hashHex : DigestAlg → Bytes → Bytes
  | .sha256, bytes => sha256Hex bytes
  | .blake3, bytes => Ident.hexEncode (Blake3.hash256 bytes)

/-- The digest text of any bytes under any supported algorithm is a valid
64-hex hash. -/
theorem validHash_hashHex (alg : DigestAlg) (bytes : Bytes) : validHash (hashHex alg bytes) = true := by
  cases alg with
  | sha256 => exact validHash_sha256Hex bytes
  | blake3 =>
    simp [validHash, hashHex, Ident.hexEncode_length, Blake3.hash256_length, all_isHex_hexEncode]

/-- Supported REAPI v2 compressors (`Compressor.Value`). -/
inductive Compressor where
  /-- Uncompressed (`IDENTITY`). -/
  | identity
  /-- Zstandard (`ZSTD`). -/
  | zstd
  deriving DecidableEq, Repr

/-- REAPI v2 `ServerCapabilities` returned by `GetCapabilities`. -/
structure Capabilities where
  /-- The `instance_name` this cache instance serves. -/
  instanceName : Bytes
  /-- Supported digest functions. -/
  digestFunctions : List DigestAlg
  /-- Supported CAS compressors. -/
  supportedCompressors : List Compressor
  /-- Whether `UpdateActionResult` is permitted on this instance. -/
  actionCacheUpdateEnabled : Bool
  deriving DecidableEq, Repr

/-- Gateway settings for one REAPI cache instance. -/
structure Config where
  /-- The REAPI v2 `instance_name` served on this exposure. -/
  instanceName : Bytes := []
  /-- Whether `UpdateActionResult` is enabled (`actionCacheUpdateEnabled`). -/
  actionCacheUpdateEnabled : Bool := true
  deriving DecidableEq, Repr

/-- Capabilities advertised for a configured instance. -/
def capabilities (cfg : Config) : Capabilities where
  instanceName := cfg.instanceName
  digestFunctions := DigestAlg.all
  supportedCompressors := [.identity, .zstd]
  actionCacheUpdateEnabled := cfg.actionCacheUpdateEnabled

/-- A REAPI digest: algorithm, 64 lowercase hexadecimal digits, and byte size. -/
structure BlobDigest where
  /-- The digest algorithm (`sha256` or `blake3`). Defaults to `sha256`. -/
  alg : DigestAlg := .sha256
  /-- The 64-hex hash text. -/
  hash : Bytes
  /-- The number of bytes hashed. -/
  size : Nat
  deriving DecidableEq, Repr

/-- The digest of `bytes` under `alg`. -/
def digestOf (alg : DigestAlg) (bytes : Bytes) : BlobDigest :=
  ⟨alg, hashHex alg bytes, bytes.length⟩

/-- The digest of the empty blob under `alg`. -/
def emptyDigest (alg : DigestAlg := .sha256) : BlobDigest :=
  digestOf alg []

/-- Observable CAS + ActionCache state. -/
structure Store where
  /-- Stored CAS blob bytes keyed by `(alg, hash)`. -/
  blob : DigestAlg → Bytes → Option Bytes
  /-- Stored ActionResult bytes keyed by `(alg, actionHash)`. -/
  result : DigestAlg → Bytes → Option Bytes

/-- A CAS store is sound when every stored blob hashes to its key under its algorithm. -/
def Sound (store : Store) : Prop :=
  ∀ alg hash bytes, store.blob alg hash = some bytes → hashHex alg bytes = hash

/-- Why a REAPI request is refused. -/
inductive Error where
  /-- The bytes do not match the digest and length stated in the request. -/
  | digestMismatch
  /-- The action digest hash is not 64 lowercase hexadecimal digits. -/
  | invalidDigest
  /-- A required output blob or entry was not found. -/
  | notFound
  /-- The request's `instance_name` does not match this cache instance. -/
  | invalidInstance
  /-- Operation is not permitted (e.g. `actionCacheUpdateEnabled = false` or client eviction). -/
  | permissionDenied
  deriving DecidableEq, Repr

/-- Direct outputs and output directory tree roots parsed from an `ActionResult` proto. -/
structure ActionOutputs where
  /-- Direct output file / stdout / stderr digests. -/
  directBlobs : List BlobDigest
  /-- Output directory `Tree` / root `Directory` proto digests. -/
  outputTrees : List BlobDigest
  deriving DecidableEq, Repr

/-- Reads a blob from the CAS. The empty blob for every supported algorithm is
always present (virtual, never stored); any non-empty blob is returned only when
its length matches `digest.size`. -/
def readBlob (store : Store) (digest : BlobDigest) : Option Bytes :=
  if digest = emptyDigest digest.alg then some []
  else
    match store.blob digest.alg digest.hash with
    | some bytes => if bytes.length = digest.size then some bytes else none
    | none => none

/-- `FindMissingBlobs`: the digests `readBlob` would not serve. -/
def findMissing (store : Store) (digests : List BlobDigest) : List BlobDigest :=
  digests.filter fun digest => (readBlob store digest).isNone

/-- Any bytes served by `readBlob` from a sound CAS hash to `digest` and have `digest.size`. -/
theorem readBlob_digest {store : Store} (sound : Sound store) {digest : BlobDigest} {bytes : Bytes}
    (served : readBlob store digest = some bytes) : digestOf digest.alg bytes = digest := by
  unfold readBlob at served
  split at served
  · next isEmpty =>
    cases served
    exact isEmpty.symm
  · cases found : store.blob digest.alg digest.hash with
    | none => simp [found] at served
    | some stored =>
      simp only [found] at served
      split at served
      · next sized =>
        cases served
        cases digest
        simp only [digestOf, BlobDigest.mk.injEq, true_and]
        exact ⟨sound _ _ _ found, sized⟩
      · cases served

/-- `findMissing` is exactly the complement of `readBlob`. -/
theorem mem_findMissing (store : Store) (digests : List BlobDigest) (digest : BlobDigest) :
    digest ∈ findMissing store digests ↔ digest ∈ digests ∧ readBlob store digest = none := by
  simp [findMissing]

/-- The empty blob is served by every store for every algorithm, stored or not. -/
theorem readBlob_empty (store : Store) (alg : DigestAlg) :
    readBlob store (emptyDigest alg) = some [] := by
  simp [readBlob, emptyDigest, digestOf]

/-- The empty blob is never reported missing. -/
theorem empty_not_missing (store : Store) (alg : DigestAlg) (digests : List BlobDigest) :
    emptyDigest alg ∉ findMissing store digests := by
  simp [mem_findMissing, readBlob_empty]

/-- Serves `GetActionResult` from a `Store`, returning `some result` ONLY when
`outputs result = some needed` and every required digest is readable in `store`. -/
def getActionResult (outputs : Bytes → Option (List BlobDigest)) (store : Store)
    (action : BlobDigest) : Option Bytes :=
  match store.result action.alg action.hash with
  | none => none
  | some result =>
    match outputs result with
    | none => none
    | some needed =>
      if needed.all fun digest => (readBlob store digest).isSome then some result else none

/-- A result that names a missing output is answered identically to an absent action. -/
theorem getActionResult_incomplete {outputs : Bytes → Option (List BlobDigest)} {store : Store}
    {action : BlobDigest} {result : Bytes} {needed : List BlobDigest} {digest : BlobDigest}
    (stored : store.result action.alg action.hash = some result)
    (hOut : outputs result = some needed) (named : digest ∈ needed)
    (hMiss : readBlob store digest = none) :
    getActionResult outputs store action =
      getActionResult outputs { store with result := fun _ _ => none } action := by
  have incomplete : (needed.all fun digest => (readBlob store digest).isSome) = false := by
    rw [List.all_eq_false]
    exact ⟨digest, named, by simp [hMiss]⟩
  simp [getActionResult, stored, hOut, incomplete]

/-! ## Provenance-Routed & Authorized ActionCache Selection -/

/-- Multimap namespace for REAPI ActionCache results. -/
def reapiAcNamespace : Bytes := ascii "reapi-ac"

/-- Domain separation tag for REAPI ActionResult catalog `contentId` digests. -/
def actionResultContentDomain : Bytes := ascii "terrane-reapi-action-result-v1"

/-- Domain-separated BLAKE3 digest for a REAPI `ActionResult` protobuf payload
used as the catalog `contentId` (preventing cross-object digest collisions with
`Ident.id` / `Ident.fileId` / `RecallTarget.contentDigest`, while keeping
protocol-level SHA-256 `BlobDigest`s unchanged). -/
def actionResultContentId (resultBytes : Bytes) : Digest :=
  ⟨Blake3.hash256 (actionResultContentDomain ++ 0x00 :: resultBytes)⟩

/-- Encodes a REAPI `BlobDigest` into a multimap key `<alg>/<hash>/<20-digit-size>`. -/
def actionKey (action : BlobDigest) : Bytes :=
  action.alg.dir ++ [0x2F] ++ action.hash ++ [0x2F] ++ Format.Keys.seqText action.size

/-- Canonical CBOR `Format.Layout` for `ns = "reapi-cas"` blob `metadata`:
`[contentValue contentRef]`, pointing directly to the `TRNPACK` chunk or
chunked manifest storing the blob bytes. -/
def reapiBlobMetaLayout : Format.Layout ContentRef where
  toValue ref := .array [Format.Node.contentValue ref]
  fromValue
    | .array [refV] => Format.Node.readContent refV
    | _ => none

/-- `reapiBlobMetaLayout` is exact. -/
theorem reapiBlobMetaLayout_exact : reapiBlobMetaLayout.Exact := by
  intro v ref h
  unfold reapiBlobMetaLayout at h
  dsimp only at h
  split at h
  · rename_i refV
    simp [reapiBlobMetaLayout, Format.Node.contentValue_of_readContent refV ref h]
  · cases h

/-- Canonical CBOR `Format.Layout` for `ns = "reapi-ac"` `ActionResult`
`metadata`: `[contentValue contentRef]`, pointing directly to the `TRNPACK`
chunk or chunked manifest storing the `ActionResult` protobuf bytes. -/
def reapiActionMetaLayout : Format.Layout ContentRef where
  toValue ref := .array [Format.Node.contentValue ref]
  fromValue
    | .array [refV] => Format.Node.readContent refV
    | _ => none

/-- `reapiActionMetaLayout` is exact. -/
theorem reapiActionMetaLayout_exact : reapiActionMetaLayout.Exact := by
  intro v ref h
  unfold reapiActionMetaLayout at h
  dsimp only at h
  split at h
  · rename_i refV
    simp [reapiActionMetaLayout, Format.Node.contentValue_of_readContent refV ref h]
  · cases h

private theorem slash_not_in_dir (alg : DigestAlg) : (0x2F : UInt8) ∉ alg.dir := by
  cases alg <;> decide

private theorem slash_not_in_validHash {h : Bytes} (hv : validHash h = true) :
    (0x2F : UInt8) ∉ h := by
  intro hMem
  unfold validHash at hv
  simp only [Bool.and_eq_true, List.all_eq_true] at hv
  have hHex := hv.2 (0x2F : UInt8) hMem
  revert hHex; decide

private theorem sep_split_injective {a₁ a₂ b₁ b₂ : Bytes} {sep : UInt8}
    (na₁ : sep ∉ a₁) (na₂ : sep ∉ a₂)
    (same : a₁ ++ sep :: b₁ = a₂ ++ sep :: b₂) : a₁ = a₂ ∧ b₁ = b₂ := by
  induction a₁ generalizing a₂ with
  | nil =>
    cases a₂ with
    | nil => cases same; exact ⟨rfl, rfl⟩
    | cons y ys =>
      cases same
      exact absurd List.mem_cons_self na₂
  | cons x xs ih =>
    cases a₂ with
    | nil =>
      cases same
      exact absurd List.mem_cons_self na₁
    | cons y ys =>
      simp only [List.cons_append, List.cons.injEq] at same
      obtain ⟨rfl, hRest⟩ := same
      have ⟨hTail, hB⟩ := ih
        (fun h => na₁ (List.mem_cons_of_mem _ h))
        (fun h => na₂ (List.mem_cons_of_mem _ h))
        hRest
      exact ⟨congrArg (List.cons x) hTail, hB⟩

/-- Distinct valid `BlobDigest`s (varying in algorithm, hash, or 64-bit size)
map to distinct multimap keys. -/
theorem actionKey_injective {a b : BlobDigest}
    (va : validHash a.hash = true) (vb : validHash b.hash = true)
    (sa : a.size < Format.Keys.seqLimit) (sb : b.size < Format.Keys.seqLimit)
    (same : actionKey a = actionKey b) : a = b := by
  unfold actionKey at same
  have h1 : a.alg.dir ++ 0x2F :: (a.hash ++ 0x2F :: Format.Keys.seqText a.size) =
      b.alg.dir ++ 0x2F :: (b.hash ++ 0x2F :: Format.Keys.seqText b.size) := by
    simpa [List.append_assoc] using same
  obtain ⟨hDir, hRest⟩ := sep_split_injective (slash_not_in_dir a.alg) (slash_not_in_dir b.alg) h1
  have hAlg : a.alg = b.alg := DigestAlg.dir_injective hDir
  obtain ⟨hHash, hSizeBytes⟩ := sep_split_injective (slash_not_in_validHash va) (slash_not_in_validHash vb) hRest
  have hNum := congrArg Format.Keys.number hSizeBytes
  unfold Format.Keys.seqText at hNum
  rw [Format.Keys.number_digits (Nat.lt_trans sa Format.Keys.seqLimit_lt_pow),
      Format.Keys.number_digits (Nat.lt_trans sb Format.Keys.seqLimit_lt_pow)] at hNum
  have hSize : a.size = b.size := Option.some.inj hNum
  cases a; cases b
  simp only at hAlg hHash hSize
  subst hAlg; subst hHash; subst hSize; rfl

/-- One candidate ActionCache realization in the labeled multimap. -/
structure ActionBinding where
  action : BlobDigest
  resultBytes : Bytes
  variant : Variant
  deriving DecidableEq, Repr

/-- Well-formedness check run BEFORE tier selection: validates the action
digest's hash format and 64-bit size bound, exact `b.action = action`,
namespace/key agreement, and domain-separated `b.variant.contentId =
actionResultContentId b.resultBytes`. -/
def ActionBindingValid (action : BlobDigest) (b : ActionBinding) : Bool :=
  validHash action.hash &&
    decide (action.size < Format.Keys.seqLimit) &&
    (b.action == action) &&
    (b.variant.ns == reapiAcNamespace) &&
    (b.variant.kind == .live) &&
    (b.variant.key == actionKey action) &&
    (b.variant.contentId == actionResultContentId b.resultBytes)

/-! ## Fallible Directory Parsing, Inductive Transitive Reachability & Fail-Closed Expansion -/

/-- `DirReachable cas parseDir k roots d` holds when directory `d` is reachable
from `roots` in at most `k` subdirectory hops through readable, validly parsed
`Directory` blobs in `cas`. -/
inductive DirReachable (cas : Store)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) :
    Nat → List BlobDigest → BlobDigest → Prop where
  | base {k : Nat} {roots : List BlobDigest} {d : BlobDigest} :
      d ∈ roots → DirReachable cas parseDir k roots d
  | step {k : Nat} {roots : List BlobDigest} {parent sub : BlobDigest}
      {bytes : Bytes} {files subdirs : List BlobDigest} :
      DirReachable cas parseDir k roots parent →
      readBlob cas parent = some bytes →
      parseDir bytes = some (files, subdirs) →
      sub ∈ subdirs →
      DirReachable cas parseDir (k + 1) roots sub

/-- `FileReachable cas parseDir k roots f` holds when regular file digest `f`
appears in the `files` list of some directory reachable in `k` hops from `roots`. -/
def FileReachable (cas : Store)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest))
    (k : Nat) (roots : List BlobDigest) (f : BlobDigest) : Prop :=
  ∃ dir bytes files subdirs,
    DirReachable cas parseDir k roots dir ∧
    readBlob cas dir = some bytes ∧
    parseDir bytes = some (files, subdirs) ∧
    f ∈ files

/-- Reads and parses every `Directory` blob in `roots`, returning concatenated
`(files, subdirs)`. Fails closed (`none`) if ANY directory blob is missing from
`cas` OR fails protobuf parsing (`parseDir bytes = none`). -/
def readLevelDirs (cas : Store)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) :
    List BlobDigest → Option (List BlobDigest × List BlobDigest)
  | [] => some ([], [])
  | d :: rest =>
    match readBlob cas d with
    | none => none
    | some bytes =>
      match parseDir bytes, readLevelDirs cas parseDir rest with
      | some (files, subdirs), some (moreFiles, moreSubdirs) =>
        some (files ++ moreFiles, subdirs ++ moreSubdirs)
      | _, _ => none

private theorem readLevelDirs_some {cas : Store}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)}
    {roots allFiles allSubdirs : List BlobDigest}
    (ok : readLevelDirs cas parseDir roots = some (allFiles, allSubdirs)) :
    ∀ d ∈ roots, ∃ bytes files subdirs,
      readBlob cas d = some bytes ∧
      parseDir bytes = some (files, subdirs) ∧
      (∀ f ∈ files, f ∈ allFiles) ∧
      (∀ s ∈ subdirs, s ∈ allSubdirs) := by
  induction roots generalizing allFiles allSubdirs with
  | nil => intro _ h; cases h
  | cons d rest ih =>
    unfold readLevelDirs at ok
    cases hRead : readBlob cas d with
    | none => simp [hRead] at ok
    | some bytes =>
      simp only [hRead] at ok
      cases hParse : parseDir bytes with
      | none => simp [hParse] at ok
      | some pair =>
        obtain ⟨files, subdirs⟩ := pair
        cases hRest : readLevelDirs cas parseDir rest with
        | none => simp [hParse, hRest] at ok
        | some more =>
          obtain ⟨moreFiles, moreSubdirs⟩ := more
          simp only [hParse, hRest, Option.some.injEq, Prod.mk.injEq] at ok
          obtain ⟨rfl, rfl⟩ := ok
          have hIh := ih hRest
          intro x hx
          rcases List.mem_cons.mp hx with rfl | hTl
          · exact ⟨bytes, files, subdirs, hRead, hParse,
              fun f hf => List.mem_append_left _ hf,
              fun s hs => List.mem_append_left _ hs⟩
          · obtain ⟨bs, fs, ss, hR, hP, hF, hS⟩ := hIh x hTl
            exact ⟨bs, fs, ss, hR, hP,
              fun f hf => List.mem_append_right _ (hF f hf),
              fun s hs => List.mem_append_right _ (hS s hs)⟩

/-- Fail-closed bounded tree expansion using fallible `parseDir`:
* At `depth = 0`: reads and parses every directory in `roots`; succeeds with
  `some (roots ++ files)` ONLY when `subdirs = []` (fails closed on missing
  directory, corrupt protobuf, OR unexpanded subdirectories!).
* At `depth + 1`: reads and parses every directory in `roots` into
  `(files, subdirs)`, recursively expands `subdirs` at `depth`, and returns
  `some (roots ++ files ++ sub)` (files are checked for CAS presence only —
  never parsed as `Directory` protos!). -/
def expandTreesChecked (cas : Store)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) :
    Nat → List BlobDigest → Option (List BlobDigest)
  | 0, roots =>
    match readLevelDirs cas parseDir roots with
    | some (files, []) => some (roots ++ files)
    | _ => none
  | depth + 1, roots =>
    match readLevelDirs cas parseDir roots with
    | none => none
    | some (files, subdirs) =>
      match expandTreesChecked cas parseDir depth subdirs with
      | none => none
      | some sub => some (roots ++ files ++ sub)

/-- **Complete Arbitrary-Depth Soundness of `expandTreesChecked`:**
Whenever `expandTreesChecked cas parseDir depth roots = some all`:
1. EVERY reachable directory `d` (`DirReachable cas parseDir k roots d`) for ALL
   `k : Nat` belongs to `all`, AND
2. EVERY regular file `f` inside ANY reachable directory (`FileReachable cas
   parseDir k roots f`) for ALL `k : Nat` belongs to `all`! -/
theorem expandTreesChecked_complete {cas : Store}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)} :
    ∀ (depth : Nat) (roots all : List BlobDigest),
      expandTreesChecked cas parseDir depth roots = some all →
      (∀ k d, DirReachable cas parseDir k roots d → d ∈ all) ∧
      (∀ k f, FileReachable cas parseDir k roots f → f ∈ all)
  | 0, roots, all, hOk => by
    unfold expandTreesChecked at hOk
    cases hLvl : readLevelDirs cas parseDir roots with
    | none => simp [hLvl] at hOk
    | some pair =>
      obtain ⟨files, subdirs⟩ := pair
      cases subdirs with
      | cons _ _ => simp [hLvl] at hOk
      | nil =>
        simp only [hLvl, Option.some.injEq] at hOk
        subst hOk
        have hRoots := readLevelDirs_some hLvl
        have hDirIn : ∀ k d, DirReachable cas parseDir k roots d → d ∈ roots := by
          intro k d hReach
          clear hLvl
          induction hReach with
          | base hm => exact hm
          | step _ hRead hParse hSub ih =>
            obtain ⟨bs, fs, ss, hR, hP, _, hSEmpty⟩ := hRoots _ (ih hRoots)
            rw [hR] at hRead; cases hRead
            rw [hP] at hParse; cases hParse
            exact absurd (hSEmpty _ hSub) (by simp)
        refine ⟨fun k d hR => List.mem_append_left _ (hDirIn k d hR), ?_⟩
        intro k f ⟨dir, bytes, fs, ss, hDirR, hRead, hParse, hf⟩
        obtain ⟨bs, fs', ss', hR, hP, hFSub, _⟩ := hRoots dir (hDirIn k dir hDirR)
        rw [hR] at hRead; cases hRead
        rw [hP] at hParse; cases hParse
        exact List.mem_append_right _ (hFSub f hf)
  | depth + 1, roots, all, hOk => by
    unfold expandTreesChecked at hOk
    cases hLvl : readLevelDirs cas parseDir roots with
    | none => simp [hLvl] at hOk
    | some pair =>
      obtain ⟨files, subdirs⟩ := pair
      simp only [hLvl] at hOk
      cases hSub : expandTreesChecked cas parseDir depth subdirs with
      | none => simp [hSub] at hOk
      | some sub =>
        simp only [hSub, Option.some.injEq] at hOk
        subst hOk
        have hRoots := readLevelDirs_some hLvl
        have ⟨hSubDir, hSubFile⟩ := expandTreesChecked_complete depth subdirs sub hSub
        have hDirSplit : ∀ k d, DirReachable cas parseDir k roots d →
            d ∈ roots ∨ ∃ k', DirReachable cas parseDir k' subdirs d := by
          intro k d hReach
          clear hLvl hSub hSubDir hSubFile
          induction hReach with
          | base hm => exact .inl hm
          | step _ hRead hParse hS ih =>
            rcases ih hRoots with hInR | ⟨k', hInS⟩
            · obtain ⟨bs, fs, ss, hR, hP, _, hSSub⟩ := hRoots _ hInR
              rw [hR] at hRead; cases hRead
              rw [hP] at hParse; cases hParse
              exact .inr ⟨0, .base (hSSub _ hS)⟩
            · exact .inr ⟨k' + 1, .step hInS hRead hParse hS⟩
        refine ⟨?_, ?_⟩
        · intro k d hR
          rcases hDirSplit k d hR with hInR | ⟨k', hInS⟩
          · exact List.mem_append_left _ (List.mem_append_left _ hInR)
          · exact List.mem_append_right _ (hSubDir k' d hInS)
        · intro k f ⟨dir, bytes, fs, ss, hDirR, hRead, hParse, hf⟩
          rcases hDirSplit k dir hDirR with hInR | ⟨k', hInS⟩
          · obtain ⟨bs, fs', ss', hR, hP, hFSub, _⟩ := hRoots dir hInR
            rw [hR] at hRead; cases hRead
            rw [hP] at hParse; cases hParse
            exact List.mem_append_left _ (List.mem_append_right _ (hFSub f hf))
          · exact List.mem_append_right _ (hSubFile k' f ⟨dir, bytes, fs, ss, hInS, hRead, hParse, hf⟩)

/-- **Fail-Closed on Corrupt Protobuf Directory:** If any root directory blob
fails `parseDir bytes = none`, `expandTreesChecked` returns `none` at every
depth! -/
theorem expandTreesChecked_corrupt_fail_closed {cas : Store}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)}
    {depth : Nat} {roots : List BlobDigest} {d : BlobDigest} {bytes : Bytes}
    (hd : d ∈ roots) (hRead : readBlob cas d = some bytes)
    (hCorrupt : parseDir bytes = none) :
    expandTreesChecked cas parseDir depth roots = none := by
  have hLvlNone : readLevelDirs cas parseDir roots = none := by
    cases hLvl : readLevelDirs cas parseDir roots with
    | none => rfl
    | some pair =>
      obtain ⟨files, subdirs⟩ := pair
      obtain ⟨bs, fs, ss, hR, hP, _, _⟩ := readLevelDirs_some hLvl d hd
      rw [hR] at hRead; cases hRead
      rw [hCorrupt] at hP; cases hP
  cases depth <;> simp [expandTreesChecked, hLvlNone]

/-- **Fail-Closed on Depth Exhaustion:** If any directory at `depth = 0` still
has non-empty `subdirs`, `expandTreesChecked` fails closed (`none`)! -/
theorem expandTreesChecked_depth0_fail_closed {cas : Store}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)}
    {roots : List BlobDigest} {d : BlobDigest} {bytes : Bytes}
    {files subdirs : List BlobDigest}
    (hd : d ∈ roots) (hRead : readBlob cas d = some bytes)
    (hParse : parseDir bytes = some (files, subdirs))
    (hNonEmpty : subdirs ≠ []) :
    expandTreesChecked cas parseDir 0 roots = none := by
  unfold expandTreesChecked
  cases hLvl : readLevelDirs cas parseDir roots with
  | none => rfl
  | some pair =>
    obtain ⟨allFiles, allSubs⟩ := pair
    cases allSubs with
    | cons _ _ => rfl
    | nil =>
      exfalso
      obtain ⟨bs, fs, ss, hR, hP, _, hSEmpty⟩ := readLevelDirs_some hLvl d hd
      rw [hR] at hRead; cases hRead
      rw [hP] at hParse; cases hParse
      cases hS : subdirs with
      | nil => exact hNonEmpty hS
      | cons s _ =>
        have hMem : s ∈ ([] : List BlobDigest) := hSEmpty s (by rw [hS]; exact List.mem_cons_self)
        cases hMem

/-- Fail-closed transitive output set for an `ActionResult`: parses `direct`
(failing closed `none` on corrupt/unparseable `ActionResult` protobufs!), then
combines `directBlobs` with `expandTreesChecked` over `outputTrees`. Returns
`none` if `direct` fails or any directory is missing, corrupt, or exceeds `depth`. -/
def transitiveOutputsChecked (cas : Store) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (resultBytes : Bytes) : Option (List BlobDigest) :=
  match direct resultBytes with
  | none => none
  | some out =>
    (expandTreesChecked cas parseDir depth out.outputTrees).map fun treeBlobs =>
      out.directBlobs ++ treeBlobs

/-! ## Provenance-Routed & End-to-End Authorized ActionCache Selection -/

/-- Returns `true` iff `b.resultBytes` parses cleanly via `outputs` AND every
required CAS digest is present in `cas`. -/
def bindingComplete (outputs : Bytes → Option (List BlobDigest)) (cas : Store)
    (b : ActionBinding) : Bool :=
  match outputs b.resultBytes with
  | none => false
  | some reqs => (findMissing cas reqs).isEmpty

/-- Picks the best `ActionBinding` using the exact same deterministic
tie-breaking order (`Provenance.variantBetter`) as `Provenance.pickBestVariant`. -/
def pickBestBinding : List ActionBinding → Option ActionBinding
  | [] => none
  | hd :: tl =>
    some (tl.foldl (fun best cand =>
      if Provenance.variantBetter cand.variant best.variant then cand else best) hd)

/-- Evaluates permitted tiers in descending priority order for REAPI ActionCache,
filtering for valid/CAS-complete bindings BEFORE picking the winning non-recalled
sibling in each tier, while evaluating the recall barrier over **unfiltered**
per-key variants (`allKeyVariants`) so a scrubbed/corrupted recalled higher-tier
record (failing `decodeAction` or `ActionBindingValid`) can NEVER bypass
`allowFallbackOnRecall = false`!
* If ANY tier-matching variant in `valid` OR in `allKeyVariants` was recalled
  and no surviving non-recalled complete sibling won the tier, applies
  `tier.allowFallbackOnRecall` (recall barrier — so an attacker cannot bypass
  `allowFallbackOnRecall = false` by uploading an incomplete/corrupt sibling
  alongside a recalled variant or by scrubbing a recalled record's payload).
* Otherwise (no recalled variant matched this tier, and either no variant matched
  or all matching variants were CAS-incomplete/corrupt), applies
  `tier.allowFallbackOnMiss`. -/
def selectCompleteFromTiers (requiredLocal : List ScopedLabel) (recalls : RecallSet)
    (outputs : Bytes → Option (List BlobDigest)) (cas : Store)
    (allKeyVariants : List Variant) (valid : List ActionBinding)
    (orderedTiers : List Tier) : Option ActionBinding :=
  Provenance.selectTiered (fun tier =>
    let tierRaw := allKeyVariants.filter (Variant.satisfiesTier requiredLocal tier)
    let tierTombs := Provenance.activeTierTombstones requiredLocal recalls tier allKeyVariants
    let tierAll := valid.filter fun b => Variant.satisfiesTier requiredLocal tier b.variant
    let tierNonRecalled := tierAll.filter fun b => !isRecalled recalls b.variant
    let tierComplete := tierNonRecalled.filter (bindingComplete outputs cas)
    match pickBestBinding tierComplete with
    | some win =>
      if tierTombs.any fun t => Provenance.variantBetter t win.variant then .blocked
      else .selected win
    | none =>
      let anyRecalled :=
        (tierAll.any fun b => isRecalled recalls b.variant) ||
        (tierRaw.any (isRecalled recalls))
      Provenance.classifyEmptyTier (!tierTombs.isEmpty) anyRecalled) orderedTiers

/-- Selects an `ActionResult` for `action` given BOTH the unfiltered overlaid
variants (`allVariants`, used to enforce recall barriers even over scrubbed or
unparseable records) and the decoded candidate `bindings`, honoring immediate
uncompacted `extraRecalls` alongside compacted `snap.recalls`. -/
def selectActionResultWithVariants (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (allVariants : List Variant) (bindings : List ActionBinding) (sel : Selector)
    (outputs : Bytes → Option (List BlobDigest)) (cas : Store)
    (action : BlobDigest) (extraRecalls : RecallSet := ⟨[]⟩) : Option Bytes :=
  if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    none
  else if !checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
      sel.freshness sel.localFloorSeq env.now snap ts then
    none
  else
    let keyVariants := allVariants.filter fun v => v.ns == reapiAcNamespace && v.key == actionKey action
    let valid := bindings.filter (ActionBindingValid action)
    (selectCompleteFromTiers sel.requiredLocal (effectiveRecalls snap extraRecalls) outputs cas
      keyVariants valid (sortTiersDesc sel.tiers)).map ActionBinding.resultBytes

/-- Selects an `ActionResult` for `action` by:
1. Enforcing `freshnessPolicyAllowed` and store-bound `checkFreshness`,
2. Pre-filtering `bindings` with `ActionBindingValid action`, and
3. Running `selectCompleteFromTiers` over `sortTiersDesc sel.tiers` so incomplete
   or corrupt-protobuf siblings NEVER DoS a complete sibling in the same tier,
   while preserving deny-overrides recall exclusion and recall fallback barriers. -/
def selectActionResult (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (bindings : List ActionBinding) (sel : Selector)
    (outputs : Bytes → Option (List BlobDigest)) (cas : Store)
    (action : BlobDigest) (extraRecalls : RecallSet := ⟨[]⟩) : Option Bytes :=
  selectActionResultWithVariants env snap ts (bindings.map ActionBinding.variant) bindings
    sel outputs cas action extraRecalls

/-- Provenance-routed `GetActionResult` with unfiltered recall-barrier variants,
fallible `direct`, fail-closed transitive output-tree CAS checking, and
immediate uncompacted `extraRecalls`. -/
def selectActionResultTransitiveWithVariants (env : RouterEnv) (snap : Snapshot)
    (ts : Option Timestamp) (allVariants : List Variant) (bindings : List ActionBinding)
    (sel : Selector) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (cas : Store) (action : BlobDigest) (extraRecalls : RecallSet := ⟨[]⟩) : Option Bytes :=
  selectActionResultWithVariants env snap ts allVariants bindings sel
    (transitiveOutputsChecked cas direct parseDir depth) cas action extraRecalls

/-- Provenance-routed `GetActionResult` with fallible `direct` and fail-closed
transitive output-tree CAS checking (`transitiveOutputsChecked`). -/
def selectActionResultTransitive (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (bindings : List ActionBinding) (sel : Selector)
    (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (cas : Store) (action : BlobDigest) (extraRecalls : RecallSet := ⟨[]⟩) : Option Bytes :=
  selectActionResult env snap ts bindings sel
    (transitiveOutputsChecked cas direct parseDir depth) cas action extraRecalls

private def decodeActionRecord (env : RouterEnv) (policies : List QuorumPolicy)
    (localLabels : Multimap.Record → List (Bytes × Bytes)) (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest)
    (decodeAction : Multimap.Record → Variant → Option ActionBinding)
    (r : Multimap.Record) : Option ActionBinding :=
  let v := variantOfRecord env policies localLabels endorsements closureOf r
  match decodeAction r v with
  | some b => if b.variant == v then some b else none
  | none => none

/-- **End-to-End Authorized Transitive REAPI ActionCache Selection:**
Composes full token wire well-formedness (`Format.Token.wellFormed` +
`withinLimits`), `Authz.authorize` on `some ["catalog", "reapi-ac"]` (never
`ref = none`), `selectorAdmittedByToken`, `freshnessPolicyAllowed`, full
`Manifest` ↔ `Snapshot` ↔ `Multimap.multimapRoot l1` binding (including
`catalogId` equality), `collectValidatedWalEntries`, `Multimap.overlayAttributed`,
and `variantOfRecord` (with per-record `localLabels`) with
`selectActionResultTransitiveWithVariants` (enforcing recall barriers over
unfiltered overlaid variants before `decodeAction` / `ActionBindingValid`)! -/
def authorizedSelectActionResultTransitive (hash : Hash) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest)
    (l1 : Multimap.Multimap)
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest)
    (decodeAction : Multimap.Record → Variant → Option ActionBinding)
    (sel : Selector) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (cas : Store) (action : BlobDigest)
    (reloadedAfterGap : Bool := false)
    (extraRecalls : RecallSet := ⟨[]⟩) : Option Bytes :=
  if !Format.Token.wellFormed token ||
     !Format.Token.withinLimits token (Format.Token.encode token).length then
    none
  else if !Authz.authorize env.authScheme env.issuers env.now token
        ⟨env.domain, some (catalogRefPath reapiAcNamespace), .read⟩ possession then
    none
  else if !selectorAdmittedByToken token sel then
    none
  else if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    none
  else if !manifest.wellFormed ||
          manifest.catalogId != env.catalogId ||
          manifest.domain != env.domain ||
          snap.catalogId != env.catalogId ||
          snap.domain != env.domain ||
          snap.manifestSeq != manifest.seq ||
          snap.catalogRoot != manifest.treeRoot ||
          snap.recallRoot != manifest.recallRoot ||
          snap.manifestHash != Multimap.manifestHash manifest ||
          Multimap.multimapRoot l1 != manifest.treeRoot ||
          !Multimap.isCanonical l1 ||
          !Multimap.isValid l1 then
    none
  else
    match collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
        budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
    | none => none
    | some l0Entries =>
      let overlaid := Multimap.overlayAttributed hash env.authScheme l1 l0Entries
      let allVariants := overlaid.map (variantOfRecord env policies localLabels endorsements closureOf)
      let bindings := overlaid.filterMap
        (decodeActionRecord env policies localLabels endorsements closureOf decodeAction)
      selectActionResultTransitiveWithVariants env snap ts allVariants bindings sel
        direct parseDir depth cas action extraRecalls

private theorem foldl_pickBinding_mem (init : ActionBinding) (bs : List ActionBinding) :
    bs.foldl (fun best cand =>
      if Provenance.variantBetter cand.variant best.variant then cand else best) init ∈ init :: bs := by
  induction bs generalizing init with
  | nil => exact List.mem_cons_self
  | cons hd tl ih =>
    simp only [List.foldl_cons]
    split
    · exact List.mem_cons_of_mem _ (ih hd)
    · rcases List.mem_cons.mp (ih init) with hEq | h
      · rw [hEq]; exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ h)

private theorem pickBestBinding_mem {bs : List ActionBinding} {win : ActionBinding}
    (h : pickBestBinding bs = some win) : win ∈ bs := by
  cases bs with
  | nil => cases h
  | cons hd tl =>
    simp only [pickBestBinding, Option.some.injEq] at h
    rw [← h]
    exact foldl_pickBinding_mem hd tl

private theorem selectCompleteFromTiers_spec {requiredLocal : List ScopedLabel}
    {recalls : RecallSet} {outputs : Bytes → Option (List BlobDigest)} {cas : Store}
    {allKeyVariants : List Variant} {valid : List ActionBinding} {tiers : List Tier}
    {b : ActionBinding}
    (h : selectCompleteFromTiers requiredLocal recalls outputs cas allKeyVariants valid tiers = some b) :
    b ∈ valid ∧
      isRecalled recalls b.variant = false ∧
      bindingComplete outputs cas b = true ∧
      ∃ tier ∈ tiers, Variant.satisfiesTier requiredLocal tier b.variant = true := by
  unfold selectCompleteFromTiers at h
  obtain ⟨tier, htIn, hEval⟩ := Provenance.selectTiered_some h
  dsimp only at hEval
  cases hPick : pickBestBinding
      (((valid.filter fun b => Variant.satisfiesTier requiredLocal tier b.variant).filter
        fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) with
  | some win =>
    rw [hPick] at hEval
    dsimp only at hEval
    split at hEval
    · cases hEval
    · cases hEval
      have hMem := pickBestBinding_mem hPick
      obtain ⟨hMemNR, hComp⟩ := List.mem_filter.mp hMem
      obtain ⟨hMemAll, hNotRec⟩ := List.mem_filter.mp hMemNR
      obtain ⟨hInValid, hSat⟩ := List.mem_filter.mp hMemAll
      simp only [Bool.not_eq_true'] at hNotRec
      exact ⟨hInValid, hNotRec, hComp, tier, htIn, hSat⟩
  | none =>
    rw [hPick] at hEval
    exact absurd hEval (Provenance.classifyEmptyTier_ne_selected _ _ _)

/-- **First-Class Tombstones Suppress Older REAPI ActionResults & Block Lower-Tier Fallback
(`reapi_tombstone_suppresses_live_and_blocks_fallback`):**
When the highest-priority tier `tier` contains a non-recalled `.tombstone`
`t ∈ allKeyVariants` that beats every complete non-recalled live ActionResult in
`tier` under `Provenance.variantBetter` (or when `tier` has no complete live
ActionResult), `selectCompleteFromTiers` returns `none` fail-closed — suppressing
older live ActionResults AND blocking fallback to every lower tier in `rest`! -/
theorem reapi_tombstone_suppresses_live_and_blocks_fallback
    (req : List ScopedLabel) (recalls : RecallSet)
    (outputs : Bytes → Option (List BlobDigest)) (cas : Store)
    (allKeyVariants : List Variant) (valid : List ActionBinding)
    (tier : Tier) (rest : List Tier)
    {t : Variant} (htIn : t ∈ allKeyVariants) (htKind : t.kind = .tombstone)
    (htNotRec : isRecalled recalls t = false)
    (htSat : Variant.satisfiesTier req tier t = true)
    (htBeats : ∀ b ∈ valid, Variant.satisfiesTier req tier b.variant = true →
      isRecalled recalls b.variant = false → bindingComplete outputs cas b = true →
      Provenance.variantBetter t b.variant = true) :
    selectCompleteFromTiers req recalls outputs cas allKeyVariants valid (tier :: rest) = none := by
  unfold selectCompleteFromTiers
  apply Provenance.selectTiered_blocked
  simp only [Provenance.activeTierTombstones, Provenance.classifyEmptyTier]
  have htInTombs : t ∈ (allKeyVariants.filter (Variant.satisfiesTier req tier)).filter
      (fun v => v.kind == .tombstone && !isRecalled recalls v) :=
    List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨htIn, htSat⟩, by simp [htKind, htNotRec]⟩
  cases hPick : pickBestBinding
      (((valid.filter fun b => Variant.satisfiesTier req tier b.variant).filter
          fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) with
  | some win =>
    have hMem := pickBestBinding_mem hPick
    obtain ⟨hInNR, hComp⟩ := List.mem_filter.mp hMem
    obtain ⟨hInTier, hNotRec⟩ := List.mem_filter.mp hInNR
    obtain ⟨hInValid, hSat⟩ := List.mem_filter.mp hInTier
    simp only [Bool.not_eq_true'] at hNotRec
    have hAny : ((allKeyVariants.filter (Variant.satisfiesTier req tier)).filter
        (fun v => v.kind == .tombstone && !isRecalled recalls v)).any
        (fun x => Provenance.variantBetter x win.variant) = true :=
      List.any_eq_true.mpr ⟨t, htInTombs, htBeats win hInValid hSat hNotRec hComp⟩
    simp only [hAny, ↓reduceIte]
  | none =>
    have hNonEmp : (!((allKeyVariants.filter (Variant.satisfiesTier req tier)).filter
        (fun v => v.kind == .tombstone && !isRecalled recalls v)).isEmpty) = true := by
      cases hL : ((allKeyVariants.filter (Variant.satisfiesTier req tier)).filter
          (fun v => v.kind == .tombstone && !isRecalled recalls v)) with
      | nil => rw [hL] at htInTombs; cases htInTombs
      | cons _ _ => rfl
    simp only [hNonEmp, ↓reduceIte]

/-- **CAS Completeness + Provenance Admission (`getActionResultWithVariants_complete`):** -/
private theorem effectiveRecalls_empty (snap : Snapshot) :
    effectiveRecalls snap ⟨[]⟩ = snap.recalls := by
  cases h : snap.recalls
  simp [effectiveRecalls, h]

theorem getActionResultWithVariants_complete {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {allVariants : List Variant} {bindings : List ActionBinding}
    {sel : Selector} {outputs : Bytes → Option (List BlobDigest)} {cas : Store}
    (sound : Sound cas) {action : BlobDigest} {extraRecalls : RecallSet} {resultBytes : Bytes}
    (found : selectActionResultWithVariants env snap ts allVariants bindings sel outputs cas
      action extraRecalls = some resultBytes) :
    checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      (∃ b ∈ bindings, b.resultBytes = resultBytes ∧
        ActionBindingValid action b = true ∧
        isRecalled (effectiveRecalls snap extraRecalls) b.variant = false ∧
        ∃ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier b.variant = true) ∧
      (∃ reqs, outputs resultBytes = some reqs ∧
        ∀ d ∈ reqs, ∃ bytes, readBlob cas d = some bytes ∧
          d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) := by
  unfold selectActionResultWithVariants at found
  split at found; · cases found
  split at found; · cases found
  rename_i hFresh
  simp only [Bool.not_eq_true', Bool.not_eq_false] at hFresh
  dsimp only at found
  cases hPick : selectCompleteFromTiers sel.requiredLocal (effectiveRecalls snap extraRecalls)
      outputs cas
      (allVariants.filter fun v => v.ns == reapiAcNamespace && v.key == actionKey action)
      (bindings.filter (ActionBindingValid action)) (sortTiersDesc sel.tiers) with
  | none => simp [hPick] at found
  | some b =>
    simp only [hPick, Option.map_some, Option.some.injEq] at found
    subst found
    obtain ⟨hInValid, hNotRec, hComp, tier, hTierMem, hTierSat⟩ :=
      selectCompleteFromTiers_spec hPick
    obtain ⟨hbMem, hbVal⟩ := List.mem_filter.mp hInValid
    unfold bindingComplete at hComp
    cases hOut : outputs b.resultBytes with
    | none => rw [hOut] at hComp; cases hComp
    | some reqs =>
      rw [hOut] at hComp
      refine ⟨hFresh,
        ⟨b, hbMem, rfl, hbVal, hNotRec, tier, mem_sortTiersDesc.mp hTierMem, hTierSat⟩,
        reqs, rfl, fun d hd => ?_⟩
      have hNotMissing : d ∉ findMissing cas reqs := by
        rw [List.isEmpty_iff.mp hComp]; simp
      cases hRead : readBlob cas d with
      | none =>
        exact absurd ((mem_findMissing cas reqs d).mpr ⟨hd, hRead⟩) hNotMissing
      | some bytes =>
        have hDig := readBlob_digest sound hRead
        exact ⟨bytes, rfl, by rw [← hDig]; rfl, by rw [← hDig]; rfl⟩

/-- **CAS Completeness + Provenance Admission (`getActionResult_complete`):**
Whenever `selectActionResult` returns `some resultBytes`:
1. `checkFreshness` succeeded,
2. There is a binding `b ∈ bindings` with `b.resultBytes = resultBytes`,
   `ActionBindingValid action b = true`, `isRecalled snap.recalls b.variant = false`,
   and `b.variant` satisfying a permitted tier in `sel.tiers`; AND
3. `outputs resultBytes = some reqs` and EVERY digest `d ∈ reqs` exists in `cas`
   with exact verified hash and size! -/
theorem getActionResult_complete {env : RouterEnv} {snap : Snapshot} {ts : Option Timestamp}
    {bindings : List ActionBinding} {sel : Selector}
    {outputs : Bytes → Option (List BlobDigest)} {cas : Store} (sound : Sound cas)
    {action : BlobDigest} {resultBytes : Bytes}
    (found : selectActionResult env snap ts bindings sel outputs cas action = some resultBytes) :
    checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      (∃ b ∈ bindings, b.resultBytes = resultBytes ∧
        ActionBindingValid action b = true ∧
        isRecalled snap.recalls b.variant = false ∧
        ∃ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier b.variant = true) ∧
      (∃ reqs, outputs resultBytes = some reqs ∧
        ∀ d ∈ reqs, ∃ bytes, readBlob cas d = some bytes ∧
          d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) := by
  have h := getActionResultWithVariants_complete (extraRecalls := ⟨[]⟩) sound found
  rw [effectiveRecalls_empty] at h
  exact h

/-- **Full Arbitrary-Depth Transitive Output-Tree CAS Completeness + Admission
(with unfiltered recall-barrier variants and immediate `extraRecalls`):** -/
theorem getActionResultTransitiveWithVariants_complete {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {allVariants : List Variant} {bindings : List ActionBinding}
    {sel : Selector} {cas : Store} (sound : Sound cas)
    (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    {action : BlobDigest} {extraRecalls : RecallSet} {resultBytes : Bytes}
    (found : selectActionResultTransitiveWithVariants env snap ts allVariants bindings sel
      direct parseDir depth cas action extraRecalls = some resultBytes) :
    checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      (∃ b ∈ bindings, b.resultBytes = resultBytes ∧
        ActionBindingValid action b = true ∧
        isRecalled (effectiveRecalls snap extraRecalls) b.variant = false ∧
        ∃ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier b.variant = true) ∧
      (∃ out, direct resultBytes = some out ∧
        (∀ d ∈ out.directBlobs,
          ∃ bytes, readBlob cas d = some bytes ∧
            d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) ∧
        (∀ k d, DirReachable cas parseDir k out.outputTrees d →
          ∃ bytes, readBlob cas d = some bytes ∧
            d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) ∧
        (∀ k f, FileReachable cas parseDir k out.outputTrees f →
          ∃ bytes, readBlob cas f = some bytes ∧
            f.hash = hashHex f.alg bytes ∧ bytes.length = f.size)) := by
  obtain ⟨hFresh, hAdm, reqs, hOut, hAll⟩ := getActionResultWithVariants_complete sound found
  unfold transitiveOutputsChecked at hOut
  cases hDir : direct resultBytes with
  | none => simp [hDir] at hOut
  | some out =>
    simp only [hDir] at hOut
    cases hExp : expandTreesChecked cas parseDir depth out.outputTrees with
    | none => simp [hExp] at hOut
    | some treeBlobs =>
      simp only [hExp, Option.map_some, Option.some.injEq] at hOut
      subst hOut
      have ⟨hDirAll, hFileAll⟩ :=
        expandTreesChecked_complete depth out.outputTrees treeBlobs hExp
      exact ⟨hFresh, hAdm, out, rfl,
        fun d hd => hAll d (List.mem_append_left _ hd),
        fun k d hR => hAll d (List.mem_append_right _ (hDirAll k d hR)),
        fun k f hF => hAll f (List.mem_append_right _ (hFileAll k f hF))⟩

/-- **Full Arbitrary-Depth Transitive Output-Tree CAS Completeness + Admission:**
Whenever `selectActionResultTransitive` returns `some resultBytes`:
1. `checkFreshness` succeeded,
2. `resultBytes` comes from a valid, non-recalled, tier-admitted `ActionBinding`,
3. `direct resultBytes = some out` (corrupt `ActionResult` protobufs fail closed!),
4. Every direct output blob `d ∈ out.directBlobs` is readable and digest-verified
   in `cas`,
5. Every transitively reachable directory `d` (`DirReachable`) at ANY depth `k`
   is readable and digest-verified in `cas`, AND
6. Every regular file `f` inside ANY transitively reachable directory
   (`FileReachable`) at ANY depth `k` is readable and digest-verified in `cas`! -/
theorem getActionResult_transitive_complete {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {bindings : List ActionBinding} {sel : Selector}
    {cas : Store} (sound : Sound cas)
    (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    {action : BlobDigest} {resultBytes : Bytes}
    (found : selectActionResultTransitive env snap ts bindings sel direct parseDir depth cas action =
      some resultBytes) :
    checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      (∃ b ∈ bindings, b.resultBytes = resultBytes ∧
        ActionBindingValid action b = true ∧
        isRecalled snap.recalls b.variant = false ∧
        ∃ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier b.variant = true) ∧
      (∃ out, direct resultBytes = some out ∧
        (∀ d ∈ out.directBlobs,
          ∃ bytes, readBlob cas d = some bytes ∧
            d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) ∧
        (∀ k d, DirReachable cas parseDir k out.outputTrees d →
          ∃ bytes, readBlob cas d = some bytes ∧
            d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) ∧
        (∀ k f, FileReachable cas parseDir k out.outputTrees f →
          ∃ bytes, readBlob cas f = some bytes ∧
            f.hash = hashHex f.alg bytes ∧ bytes.length = f.size)) := by
  have h := getActionResultTransitiveWithVariants_complete (extraRecalls := ⟨[]⟩) sound direct parseDir depth found
  rw [effectiveRecalls_empty] at h
  exact h

/-- **End-to-End Authorized Transitive REAPI Soundness Theorem:**
Any `resultBytes` returned by `authorizedSelectActionResultTransitive` satisfies
full token wire well-formedness, `some ["catalog", "reapi-ac"]` authorization,
`Caveat.provenance` admission, freshness policy AND store-bound `checkFreshness`,
canonical `Manifest` ↔ `Snapshot` ↔ `Multimap.multimapRoot l1` binding
(including `catalogId`), `ActionBindingValid` + non-recalled tier admission,
valid `direct` parse, AND arbitrary-depth transitive CAS completeness for direct
blobs, directories, and all nested regular files! -/
theorem authorizedSelectActionResultTransitive_sound {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest}
    {l1 : Multimap.Multimap}
    {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement}
    {closureOf : Multimap.Record → Option Digest}
    {decodeAction : Multimap.Record → Variant → Option ActionBinding}
    {sel : Selector} {direct : Bytes → Option ActionOutputs}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)} {depth : Nat}
    {cas : Store} (sound : Sound cas) {action : BlobDigest}
    {reloadedAfterGap : Bool} {extraRecalls : RecallSet} {resultBytes : Bytes}
    (found : authorizedSelectActionResultTransitive hash env token possession manifest l1
      budget pulledByWriter snap ts policies localLabels endorsements closureOf decodeAction
      sel direct parseDir depth cas action reloadedAfterGap extraRecalls = some resultBytes) :
    Format.Token.wellFormed token = true ∧
      Format.Token.withinLimits token (Format.Token.encode token).length = true ∧
      Authz.authorize env.authScheme env.issuers env.now token
        ⟨env.domain, some (catalogRefPath reapiAcNamespace), .read⟩ possession = true ∧
      selectorAdmittedByToken token sel = true ∧
      freshnessPolicyAllowed env.minFreshness sel.freshness = true ∧
      checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      manifest.wellFormed = true ∧
      manifest.catalogId = env.catalogId ∧
      snap.catalogId = env.catalogId ∧
      snap.manifestHash = Multimap.manifestHash manifest ∧
      Multimap.multimapRoot l1 = manifest.treeRoot ∧
      Multimap.isCanonical l1 = true ∧
      Multimap.isValid l1 = true ∧
      (∃ b : ActionBinding, b.resultBytes = resultBytes ∧
        ActionBindingValid action b = true ∧
        isRecalled (effectiveRecalls snap extraRecalls) b.variant = false ∧
        ∃ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier b.variant = true) ∧
      (∃ out, direct resultBytes = some out ∧
        (∀ d ∈ out.directBlobs,
          ∃ bytes, readBlob cas d = some bytes ∧
            d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) ∧
        (∀ k d, DirReachable cas parseDir k out.outputTrees d →
          ∃ bytes, readBlob cas d = some bytes ∧
            d.hash = hashHex d.alg bytes ∧ bytes.length = d.size) ∧
        (∀ k f, FileReachable cas parseDir k out.outputTrees f →
          ∃ bytes, readBlob cas f = some bytes ∧
            f.hash = hashHex f.alg bytes ∧ bytes.length = f.size)) := by
  unfold authorizedSelectActionResultTransitive at found
  split at found; · cases found
  rename_i hTokWf
  split at found; · cases found
  rename_i hAuth
  split at found; · cases found
  rename_i hAdm
  split at found; · cases found
  rename_i hPol
  split at found; · cases found
  rename_i hBind
  cases hWal : collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
      budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
  | none => rw [hWal] at found; cases found
  | some l0Entries =>
    rw [hWal] at found
    dsimp only at found
    have ⟨hFresh, ⟨b, _, hResEq, hVal, hNotRec, hTier⟩, hTrans⟩ :=
      getActionResultTransitiveWithVariants_complete sound direct parseDir depth found
    simp only [Bool.not_eq_true', Bool.or_eq_true, bne_iff_ne, not_or,
      Bool.not_eq_false, Decidable.not_not] at hTokWf hAuth hAdm hPol hBind
    exact ⟨hTokWf.1, hTokWf.2, hAuth, hAdm, hPol, hFresh,
      hBind.1.1.1.1.1.1.1.1.1.1.1, hBind.1.1.1.1.1.1.1.1.1.1.2,
      hBind.1.1.1.1.1.1.1.1.2, hBind.1.1.1.2, hBind.1.1.2,
      hBind.1.2, hBind.2, ⟨b, hResEq, hVal, hNotRec, hTier⟩, hTrans⟩

/-- **Immediate Uncompacted Recall Enforcement (REAPI ActionCache):**
When every candidate binding for `action` is recalled in `extraRecalls`,
`selectActionResultWithVariants` returns `none` — even before compaction folds
`extraRecalls` into `snap.recalls`. -/
theorem selectActionResultWithVariants_hides_extraRecalls {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {allVariants : List Variant} {bindings : List ActionBinding}
    {sel : Selector} {outputs : Bytes → Option (List BlobDigest)} {cas : Store}
    {action : BlobDigest} {extraRecalls : RecallSet}
    (allRecalled : ∀ b ∈ bindings, b.action = action → isRecalled extraRecalls b.variant = true) :
    selectActionResultWithVariants env snap ts allVariants bindings sel outputs cas
      action extraRecalls = none := by
  cases hRes : selectActionResultWithVariants env snap ts allVariants bindings sel outputs cas
      action extraRecalls with
  | none => rfl
  | some res =>
    exfalso
    unfold selectActionResultWithVariants at hRes
    split at hRes; · cases hRes
    split at hRes; · cases hRes
    dsimp only at hRes
    cases hPick : selectCompleteFromTiers sel.requiredLocal (effectiveRecalls snap extraRecalls)
        outputs cas
        (allVariants.filter fun v => v.ns == reapiAcNamespace && v.key == actionKey action)
        (bindings.filter (ActionBindingValid action)) (sortTiersDesc sel.tiers) with
    | none => simp [hPick] at hRes
    | some b =>
      obtain ⟨hInValid, hNotRec, _, _⟩ := selectCompleteFromTiers_spec hPick
      obtain ⟨hMem, hVal⟩ := List.mem_filter.mp hInValid
      unfold ActionBindingValid at hVal
      simp only [Bool.and_eq_true, beq_iff_eq] at hVal
      have hRec := allRecalled b hMem hVal.1.1.1.1.2
      have hFalse := (isRecalled_effectiveRecalls_false hNotRec).2
      rw [hRec] at hFalse
      cases hFalse

/-- **Recall Exclusion on REAPI ActionCache:** No recalled `ActionResult`
variant is ever returned by `selectActionResult`, even when all of its CAS
blobs are present. -/
theorem getActionResult_recalled_excluded {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {bindings : List ActionBinding} {sel : Selector}
    {outputs : Bytes → Option (List BlobDigest)} {cas : Store} {action : BlobDigest}
    (allRecalled : ∀ b ∈ bindings, b.action = action → isRecalled snap.recalls b.variant = true) :
    selectActionResult env snap ts bindings sel outputs cas action = none := by
  cases hRes : selectActionResult env snap ts bindings sel outputs cas action with
  | none => rfl
  | some res =>
    exfalso
    unfold selectActionResult selectActionResultWithVariants at hRes
    split at hRes; · cases hRes
    split at hRes; · cases hRes
    dsimp only at hRes
    rw [effectiveRecalls_empty] at hRes
    cases hPick : selectCompleteFromTiers sel.requiredLocal snap.recalls outputs cas
        ((bindings.map ActionBinding.variant).filter fun v => v.ns == reapiAcNamespace && v.key == actionKey action)
        (bindings.filter (ActionBindingValid action)) (sortTiersDesc sel.tiers) with
    | none => simp [hPick] at hRes
    | some b =>
      obtain ⟨hInValid, hNotRec, _, _⟩ := selectCompleteFromTiers_spec hPick
      obtain ⟨hMem, hVal⟩ := List.mem_filter.mp hInValid
      unfold ActionBindingValid at hVal
      simp only [Bool.and_eq_true, beq_iff_eq] at hVal
      have hRec := allRecalled b hMem hVal.1.1.1.1.2
      rw [hRec] at hNotRec
      cases hNotRec

/-- **Fail-Closed on Incomplete or Corrupt `ActionResult`:** If every valid
binding for `action` fails `outputs` parsing OR is missing at least one CAS
blob, `selectActionResult` returns `none`. -/
theorem getActionResult_incomplete_none {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {bindings : List ActionBinding} {sel : Selector}
    {outputs : Bytes → Option (List BlobDigest)} {cas : Store} {action : BlobDigest}
    (allIncomplete : ∀ b ∈ bindings, ActionBindingValid action b = true →
      outputs b.resultBytes = none ∨
        ∃ reqs d, outputs b.resultBytes = some reqs ∧ d ∈ reqs ∧ readBlob cas d = none) :
    selectActionResult env snap ts bindings sel outputs cas action = none := by
  cases hRes : selectActionResult env snap ts bindings sel outputs cas action with
  | none => rfl
  | some res =>
    exfalso
    unfold selectActionResult selectActionResultWithVariants at hRes
    split at hRes; · cases hRes
    split at hRes; · cases hRes
    dsimp only at hRes
    rw [effectiveRecalls_empty] at hRes
    cases hPick : selectCompleteFromTiers sel.requiredLocal snap.recalls outputs cas
        ((bindings.map ActionBinding.variant).filter fun v => v.ns == reapiAcNamespace && v.key == actionKey action)
        (bindings.filter (ActionBindingValid action)) (sortTiersDesc sel.tiers) with
    | none => simp [hPick] at hRes
    | some b =>
      obtain ⟨hInValid, _, hComp, _⟩ := selectCompleteFromTiers_spec hPick
      obtain ⟨hMem, hVal⟩ := List.mem_filter.mp hInValid
      unfold bindingComplete at hComp
      rcases allIncomplete b hMem hVal with hNone | ⟨reqs, d, hOut, hd, hMiss⟩
      · rw [hNone] at hComp; cases hComp
      · rw [hOut] at hComp
        have hInMissing : d ∈ findMissing cas reqs := (mem_findMissing cas reqs d).mpr ⟨hd, hMiss⟩
        rw [List.isEmpty_iff.mp hComp] at hInMissing
        cases hInMissing

/-- **No Single-Writer Incomplete-Variant Tier DoS:**
If `bGood ∈ bindings` is valid (`ActionBindingValid action bGood`), non-recalled,
CAS-complete (`bindingComplete outputs cas bGood = true`), and satisfies some
tier `tier ∈ sel.tiers` (with valid freshness and no blocking higher tier), then
even when an attacker uploads arbitrarily many incomplete or corrupt-protobuf
sibling `ActionResult`s in the exact same tier (with arbitrarily newer
`attestedAt` or larger `variantId`), `selectActionResult` ALWAYS succeeds and
returns a valid, non-recalled, CAS-complete `ActionResult`! -/
theorem incomplete_variant_does_not_dos_complete_sibling {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {bindings : List ActionBinding} {sel : Selector}
    {outputs : Bytes → Option (List BlobDigest)} {cas : Store} {action : BlobDigest}
    {bGood : ActionBinding} {tier : Tier}
    (hMem : bGood ∈ bindings)
    (hVal : ActionBindingValid action bGood = true)
    (hNotRec : isRecalled snap.recalls bGood.variant = false)
    (hComp : bindingComplete outputs cas bGood = true)
    (hPol : freshnessPolicyAllowed env.minFreshness sel.freshness = true)
    (hFresh : checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
      sel.freshness sel.localFloorSeq env.now snap ts = true)
    (hTier : tier ∈ sel.tiers)
    (hSat : Variant.satisfiesTier sel.requiredLocal tier bGood.variant = true)
    (hNoBarrierAbove : ∀ t ∈ sel.tiers, t ≠ tier →
      t.allowFallbackOnMiss = true ∧ t.allowFallbackOnRecall = true)
    (hNoTombstone : ∀ b ∈ bindings, b.variant.kind = .live) :
    ∃ res, selectActionResult env snap ts bindings sel outputs cas action = some res := by
  let valid := bindings.filter (ActionBindingValid action)
  let keyVariants := (bindings.map ActionBinding.variant).filter fun v =>
    v.ns == reapiAcNamespace && v.key == actionKey action
  have hNoTombs : ∀ tier', ((keyVariants.filter (Variant.satisfiesTier sel.requiredLocal tier')).filter
      fun v => v.kind == .tombstone && !isRecalled snap.recalls v) = [] := by
    intro tier'
    apply List.filter_eq_nil_iff.mpr
    intro v hv
    have hvKey := (List.mem_filter.mp hv).1
    have hvMap := (List.mem_filter.mp hvKey).1
    obtain ⟨b, hbMem, rfl⟩ := List.mem_map.mp hvMap
    simp [hNoTombstone b hbMem]
  have hGoodValid : bGood ∈ valid := List.mem_filter.mpr ⟨hMem, hVal⟩
  have hTierPick : pickBestBinding
      (((valid.filter fun b => Variant.satisfiesTier sel.requiredLocal tier b.variant).filter
        fun b => !isRecalled snap.recalls b.variant).filter (bindingComplete outputs cas)) ≠ none := by
    have hIn : bGood ∈
        (((valid.filter fun b => Variant.satisfiesTier sel.requiredLocal tier b.variant).filter
          fun b => !isRecalled snap.recalls b.variant).filter (bindingComplete outputs cas)) :=
      List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨hGoodValid, hSat⟩,
        by simp [hNotRec]⟩, hComp⟩
    cases hF : (((valid.filter fun b => Variant.satisfiesTier sel.requiredLocal tier b.variant).filter
        fun b => !isRecalled snap.recalls b.variant).filter (bindingComplete outputs cas)) with
    | nil => rw [hF] at hIn; cases hIn
    | cons _ _ => simp [pickBestBinding]
  have hNotNone : ∀ (ts : List Tier), (∀ t ∈ ts, t ∈ sel.tiers) → tier ∈ ts →
      selectCompleteFromTiers sel.requiredLocal snap.recalls outputs cas keyVariants valid ts ≠ none := by
    intro ts
    induction ts with
    | nil => intro _ hIn; cases hIn
    | cons t rest ih =>
      intro hSub hIn
      unfold selectCompleteFromTiers
      simp only [Provenance.selectTiered, Provenance.activeTierTombstones, Provenance.classifyEmptyTier,
        hNoTombs t]
      cases hBest : pickBestBinding
          (((valid.filter fun b => Variant.satisfiesTier sel.requiredLocal t b.variant).filter
            fun b => !isRecalled snap.recalls b.variant).filter (bindingComplete outputs cas)) with
      | some _ => simp
      | none =>
        rcases List.mem_cons.mp hIn with rfl | hInRest
        · exact absurd hBest hTierPick
        · by_cases hEq : t = tier
          · subst hEq; exact absurd hBest hTierPick
          · have ⟨hMiss, hRec⟩ := hNoBarrierAbove t (hSub t List.mem_cons_self) hEq
            simp only [List.isEmpty_nil, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
            cases hAny : (((valid.filter fun b => Variant.satisfiesTier sel.requiredLocal t b.variant).any
                  fun b => isRecalled snap.recalls b.variant) ||
                ((keyVariants.filter (Variant.satisfiesTier sel.requiredLocal t)).any
                  (isRecalled snap.recalls))) <;>
              simp only [↓reduceIte, hMiss, hRec] <;>
              exact ih (fun x hx => hSub x (List.mem_cons_of_mem _ hx)) hInRest
  have hPickNe := hNotNone (sortTiersDesc sel.tiers) (fun t ht => mem_sortTiersDesc.mp ht)
    (mem_sortTiersDesc.mpr hTier)
  unfold selectActionResult selectActionResultWithVariants
  simp only [hPol, hFresh, Bool.not_true, Bool.false_eq_true, ↓reduceIte, effectiveRecalls_empty]
  cases hPick : selectCompleteFromTiers sel.requiredLocal snap.recalls outputs cas keyVariants valid
      (sortTiersDesc sel.tiers) with
  | none => exact absurd hPick hPickNe
  | some win => exact ⟨win.resultBytes, rfl⟩

/-- **Recall Fallback Barrier Preserved Over Mixed `[recalled, incomplete/corrupt]` Siblings:**
If a higher-priority tier `t` has `t.allowFallbackOnRecall = false` (even with
`t.allowFallbackOnMiss = true`), at least one matching variant in `t` is recalled,
and every non-recalled matching sibling in `t` is CAS-incomplete or corrupt,
`selectCompleteFromTiers` refuses to fall back to `rest` and returns `none`! -/
theorem recall_barrier_preserved_over_incomplete {requiredLocal : List ScopedLabel}
    {recalls : RecallSet} {outputs : Bytes → Option (List BlobDigest)} {cas : Store}
    {allKeyVariants : List Variant} {valid : List ActionBinding} {t : Tier} {rest : List Tier}
    (hNoFallback : t.allowFallbackOnRecall = false)
    (hHasRecalled : ∃ b ∈ valid,
      Variant.satisfiesTier requiredLocal t b.variant = true ∧
      isRecalled recalls b.variant = true)
    (hNoComplete : ∀ b ∈ valid,
      Variant.satisfiesTier requiredLocal t b.variant = true →
      isRecalled recalls b.variant = false →
      bindingComplete outputs cas b = false) :
    selectCompleteFromTiers requiredLocal recalls outputs cas allKeyVariants valid (t :: rest) = none := by
  unfold selectCompleteFromTiers
  simp only [Provenance.selectTiered, Provenance.activeTierTombstones, Provenance.classifyEmptyTier]
  have hAnyRec : ((valid.filter fun b => Variant.satisfiesTier requiredLocal t b.variant).any
      fun b => isRecalled recalls b.variant) = true := by
    obtain ⟨b, hb, hSat, hRec⟩ := hHasRecalled
    exact List.any_eq_true.mpr ⟨b, List.mem_filter.mpr ⟨hb, hSat⟩, hRec⟩
  have hCompNil : (((valid.filter fun b => Variant.satisfiesTier requiredLocal t b.variant).filter
      fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) = [] := by
    cases hC : (((valid.filter fun b => Variant.satisfiesTier requiredLocal t b.variant).filter
        fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) with
    | nil => rfl
    | cons hd _ =>
      have hIn : hd ∈ (((valid.filter fun b => Variant.satisfiesTier requiredLocal t b.variant).filter
          fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) := by
        rw [hC]; exact List.mem_cons_self
      obtain ⟨hInNR, hComp⟩ := List.mem_filter.mp hIn
      obtain ⟨hInAll, hNotRec⟩ := List.mem_filter.mp hInNR
      obtain ⟨hb, hSat⟩ := List.mem_filter.mp hInAll
      have hNotRec' : isRecalled recalls hd.variant = false := by
        cases hr : isRecalled recalls hd.variant
        · rfl
        · rw [hr] at hNotRec; cases hNotRec
      rw [hNoComplete hd hb hSat hNotRec'] at hComp
      cases hComp
  simp only [hCompNil, pickBestBinding, hAnyRec, Bool.true_or, ↓reduceIte]
  cases hEmp : ((allKeyVariants.filter (Variant.satisfiesTier requiredLocal t)).filter
      fun v => v.kind == .tombstone && !isRecalled recalls v).isEmpty <;>
    simp [hNoFallback]

/-- **Scrubbed/Corrupted Recalled Tier-1 Record Blocks Tier-2 Fallback (REAPI ActionCache):**
Even when a recalled higher-tier record's payload was scrubbed or corrupted so
that `decodeAction = none` or `ActionBindingValid = false` (leaving NO decoded
binding in `valid` for tier `t`), its presence in unfiltered `allKeyVariants`
still triggers `anyRecalled = true` and refuses fallback to lower tiers when
`t.allowFallbackOnRecall = false`! -/
theorem scrubbed_recalled_variant_blocks_fallback {requiredLocal : List ScopedLabel}
    {recalls : RecallSet} {outputs : Bytes → Option (List BlobDigest)} {cas : Store}
    {allKeyVariants : List Variant} {valid : List ActionBinding} {t : Tier} {rest : List Tier}
    (hNoFallback : t.allowFallbackOnRecall = false)
    (hScrubbedRecalled : ∃ v ∈ allKeyVariants,
      Variant.satisfiesTier requiredLocal t v = true ∧
      isRecalled recalls v = true)
    (hNoTierComplete : ∀ b ∈ valid,
      Variant.satisfiesTier requiredLocal t b.variant = true →
      isRecalled recalls b.variant = false →
      bindingComplete outputs cas b = false) :
    selectCompleteFromTiers requiredLocal recalls outputs cas allKeyVariants valid (t :: rest) = none := by
  unfold selectCompleteFromTiers
  simp only [Provenance.selectTiered, Provenance.activeTierTombstones, Provenance.classifyEmptyTier]
  have hAnyVar : ((allKeyVariants.filter (Variant.satisfiesTier requiredLocal t)).any
      (isRecalled recalls)) = true := by
    obtain ⟨v, hv, hSat, hRec⟩ := hScrubbedRecalled
    exact List.any_eq_true.mpr ⟨v, List.mem_filter.mpr ⟨hv, hSat⟩, hRec⟩
  have hCompNil : (((valid.filter fun b => Variant.satisfiesTier requiredLocal t b.variant).filter
      fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) = [] := by
    cases hC : (((valid.filter fun b => Variant.satisfiesTier requiredLocal t b.variant).filter
        fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) with
    | nil => rfl
    | cons hd _ =>
      have hIn : hd ∈ (((valid.filter fun b => Variant.satisfiesTier requiredLocal t b.variant).filter
          fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) := by
        rw [hC]; exact List.mem_cons_self
      obtain ⟨hInNR, hComp⟩ := List.mem_filter.mp hIn
      obtain ⟨hInAll, hNotRec⟩ := List.mem_filter.mp hInNR
      obtain ⟨hb, hSat⟩ := List.mem_filter.mp hInAll
      have hNotRec' : isRecalled recalls hd.variant = false := by
        cases hr : isRecalled recalls hd.variant
        · rfl
        · rw [hr] at hNotRec; cases hNotRec
      rw [hNoTierComplete hd hb hSat hNotRec'] at hComp
      cases hComp
  simp only [hCompNil, pickBestBinding, hAnyVar, Bool.or_true, ↓reduceIte]
  cases hEmp : ((allKeyVariants.filter (Variant.satisfiesTier requiredLocal t)).filter
      fun v => v.kind == .tombstone && !isRecalled recalls v).isEmpty <;>
    simp [hNoFallback]

/-! ## Determinism of REAPI ActionCache Selection -/

private theorem foldl_pickBinding_ge (acc : ActionBinding) (ys : List ActionBinding) :
    let w := ys.foldl (fun best cand =>
      if Provenance.variantBetter cand.variant best.variant then cand else best) acc
    w = acc ∨ Provenance.variantBetter w.variant acc.variant = true := by
  induction ys generalizing acc with
  | nil => exact .inl rfl
  | cons y ys' ihy =>
    simp only [List.foldl_cons]
    split
    · rename_i hya
      rcases ihy y with hEq | hGt
      · exact .inr (by rw [hEq]; exact hya)
      · exact .inr (Provenance.variantBetter_trans hGt hya)
    · exact ihy acc

private theorem foldl_pickBinding_dominates (init : ActionBinding) (bs : List ActionBinding) :
    ∀ x ∈ init :: bs,
      Provenance.variantBetter x.variant
        (bs.foldl (fun best cand =>
          if Provenance.variantBetter cand.variant best.variant then cand else best) init).variant = false := by
  induction bs generalizing init with
  | nil =>
    intro x hx
    rcases List.mem_cons.mp hx with rfl | h
    · exact Provenance.variantBetter_irrefl x.variant
    · cases h
  | cons hd tl ih =>
    intro x hx
    simp only [List.foldl_cons]
    split
    · rename_i hBetter
      have hIh := ih hd
      rcases List.mem_cons.mp hx with rfl | hxRest
      · cases hCmp : Provenance.variantBetter x.variant
            (tl.foldl (fun best cand =>
              if Provenance.variantBetter cand.variant best.variant then cand else best) hd).variant with
        | false => rfl
        | true =>
          have hTrans := Provenance.variantBetter_trans hBetter hCmp
          have := hIh hd List.mem_cons_self
          rw [hTrans] at this; cases this
      · exact hIh x hxRest
    · rename_i hNotBetter
      have hIh := ih init
      rcases List.mem_cons.mp hx with rfl | hxRest
      · exact hIh x List.mem_cons_self
      · rcases List.mem_cons.mp hxRest with rfl | hTl
        · cases hCmp : Provenance.variantBetter x.variant
              (tl.foldl (fun best cand =>
                if Provenance.variantBetter cand.variant best.variant then cand else best) init).variant with
          | false => rfl
          | true =>
            rcases foldl_pickBinding_ge init tl with hEq | hGt
            · rw [hEq] at hCmp
              exact absurd hCmp hNotBetter
            · have hHdInit := Provenance.variantBetter_trans hCmp hGt
              exact absurd hHdInit hNotBetter
        · exact hIh x (List.mem_cons_of_mem _ hTl)

theorem pickBestBinding_order_independent {xs ys : List ActionBinding}
    (sameSet : ∀ b, b ∈ xs ↔ b ∈ ys)
    (uniqueIds : ∀ a ∈ xs, ∀ b ∈ xs, a.variant.variantId = b.variant.variantId → a = b) :
    pickBestBinding xs = pickBestBinding ys := by
  cases hxs : pickBestBinding xs with
  | none =>
    cases xs with
    | nil =>
      cases ys with
      | nil => rfl
      | cons y _ => exact absurd ((sameSet y).mpr List.mem_cons_self) (by simp)
    | cons _ _ => simp [pickBestBinding] at hxs
  | some bx =>
    have hbxInX : bx ∈ xs := pickBestBinding_mem hxs
    have hbxInY : bx ∈ ys := (sameSet bx).mp hbxInX
    cases hys : pickBestBinding ys with
    | none =>
      cases ys with
      | nil => cases hbxInY
      | cons _ _ => simp [pickBestBinding] at hys
    | some by_ =>
      have hbyInY : by_ ∈ ys := pickBestBinding_mem hys
      have hbyInX : by_ ∈ xs := (sameSet by_).mpr hbyInY
      have hDomX : Provenance.variantBetter by_.variant bx.variant = false := by
        cases xs with
        | nil => cases hbxInX
        | cons hd tl =>
          simp only [pickBestBinding, Option.some.injEq] at hxs
          rw [← hxs]
          exact foldl_pickBinding_dominates hd tl by_ hbyInX
      have hDomY : Provenance.variantBetter bx.variant by_.variant = false := by
        cases ys with
        | nil => cases hbyInY
        | cons hd tl =>
          simp only [pickBestBinding, Option.some.injEq] at hys
          rw [← hys]
          exact foldl_pickBinding_dominates hd tl bx hbxInY
      have hSameId : bx.variant.variantId = by_.variant.variantId := by
        by_cases hEq : bx.variant.variantId = by_.variant.variantId
        · exact hEq
        · rcases Provenance.variantBetter_trichotomy hEq with h1 | h2
          · rw [h1] at hDomY; cases hDomY
          · rw [h2] at hDomX; cases hDomX
      rw [uniqueIds bx hbxInX by_ hbyInX hSameId]

private theorem any_eq_of_sameSet {α : Type} {xs ys : List α} {p : α → Bool}
    (sameSet : ∀ x, x ∈ xs ↔ x ∈ ys) : xs.any p = ys.any p := by
  cases hx : xs.any p with
  | true =>
    obtain ⟨a, ha, hp⟩ := List.any_eq_true.mp hx
    exact (List.any_eq_true.mpr ⟨a, (sameSet a).mp ha, hp⟩).symm
  | false =>
    cases hy : ys.any p with
    | false => rfl
    | true =>
      obtain ⟨a, ha, hp⟩ := List.any_eq_true.mp hy
      have : xs.any p = true := List.any_eq_true.mpr ⟨a, (sameSet a).mpr ha, hp⟩
      rw [hx] at this; cases this

private theorem selectCompleteFromTiers_order_independent {req : List ScopedLabel}
    {recalls : RecallSet} {outputs : Bytes → Option (List BlobDigest)} {cas : Store}
    {vs₁ vs₂ : List Variant} {xs ys : List ActionBinding} {tiers : List Tier}
    (sameVars : ∀ v, v ∈ vs₁ ↔ v ∈ vs₂)
    (sameSet : ∀ b, b ∈ xs ↔ b ∈ ys)
    (uniqueIds : ∀ a ∈ xs, ∀ b ∈ xs, a.variant.variantId = b.variant.variantId → a = b) :
    selectCompleteFromTiers req recalls outputs cas vs₁ xs tiers =
    selectCompleteFromTiers req recalls outputs cas vs₂ ys tiers := by
  unfold selectCompleteFromTiers
  apply Provenance.selectTiered_order_independent
  intro tier _
  simp only [Provenance.activeTierTombstones]
  have hSameTier : ∀ b,
      b ∈ xs.filter (fun b => Variant.satisfiesTier req tier b.variant) ↔
      b ∈ ys.filter (fun b => Variant.satisfiesTier req tier b.variant) := by
    intro b; simp only [List.mem_filter, sameSet]
  have hSameComp : ∀ b,
      b ∈ ((xs.filter fun b => Variant.satisfiesTier req tier b.variant).filter
        fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas) ↔
      b ∈ ((ys.filter fun b => Variant.satisfiesTier req tier b.variant).filter
        fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas) := by
    intro b; simp only [List.mem_filter, hSameTier]
  have hPick :
      pickBestBinding (((xs.filter fun b => Variant.satisfiesTier req tier b.variant).filter
        fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) =
      pickBestBinding (((ys.filter fun b => Variant.satisfiesTier req tier b.variant).filter
        fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) := by
    refine pickBestBinding_order_independent hSameComp fun a ha b hb hId => ?_
    exact uniqueIds a (List.mem_filter.mp (List.mem_filter.mp (List.mem_filter.mp ha).1).1).1
      b (List.mem_filter.mp (List.mem_filter.mp (List.mem_filter.mp hb).1).1).1 hId
  have hSameRaw : ∀ v, v ∈ vs₁.filter (Variant.satisfiesTier req tier) ↔
      v ∈ vs₂.filter (Variant.satisfiesTier req tier) := by
    intro v; simp only [List.mem_filter, sameVars]
  have hSameTombs : ∀ v,
      v ∈ (vs₁.filter (Variant.satisfiesTier req tier)).filter (fun v => v.kind == .tombstone && !isRecalled recalls v) ↔
      v ∈ (vs₂.filter (Variant.satisfiesTier req tier)).filter (fun v => v.kind == .tombstone && !isRecalled recalls v) := by
    intro v; simp only [List.mem_filter, hSameRaw]
  have hTombsEmptyEq :
      ((vs₁.filter (Variant.satisfiesTier req tier)).filter (fun v => v.kind == .tombstone && !isRecalled recalls v)).isEmpty =
      ((vs₂.filter (Variant.satisfiesTier req tier)).filter (fun v => v.kind == .tombstone && !isRecalled recalls v)).isEmpty := by
    cases h1 : ((vs₁.filter (Variant.satisfiesTier req tier)).filter (fun v => v.kind == .tombstone && !isRecalled recalls v)) with
    | nil =>
      cases h2 : ((vs₂.filter (Variant.satisfiesTier req tier)).filter (fun v => v.kind == .tombstone && !isRecalled recalls v)) with
      | nil => rfl
      | cons x _ =>
        have hx := (hSameTombs x).mpr (by rw [h2]; exact List.mem_cons_self)
        rw [h1] at hx; cases hx
    | cons x _ =>
      cases h2 : ((vs₂.filter (Variant.satisfiesTier req tier)).filter (fun v => v.kind == .tombstone && !isRecalled recalls v)) with
      | nil =>
        have hx := (hSameTombs x).mp (by rw [h1]; exact List.mem_cons_self)
        rw [h2] at hx; cases hx
      | cons _ _ => rfl
  rw [hPick,
      any_eq_of_sameSet (p := fun b => isRecalled recalls b.variant) hSameTier,
      any_eq_of_sameSet (p := isRecalled recalls) hSameRaw,
      hTombsEmptyEq]
  cases hW : pickBestBinding (((ys.filter fun b => Variant.satisfiesTier req tier b.variant).filter
      fun b => !isRecalled recalls b.variant).filter (bindingComplete outputs cas)) with
  | some win =>
    dsimp only
    simp only [any_eq_of_sameSet (p := fun t => Provenance.variantBetter t win.variant) hSameTombs]
    rfl
  | none => rfl

/-- **Deterministic REAPI ActionCache Selection:** Permuting or reordering
`allVariants` and `bindings` (preserving set membership and unique `variantId`s)
yields the EXACT same selected `Option Bytes`. -/
theorem selectActionResultWithVariants_deterministic {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {vs₁ vs₂ : List Variant} {xs ys : List ActionBinding}
    {sel : Selector} {outputs : Bytes → Option (List BlobDigest)} {cas : Store}
    {action : BlobDigest}
    (sameVars : ∀ v, v ∈ vs₁ ↔ v ∈ vs₂)
    (sameSet : ∀ b, b ∈ xs ↔ b ∈ ys)
    (uniqueIds : ∀ a ∈ xs, ∀ b ∈ xs, a.variant.variantId = b.variant.variantId → a = b) :
    selectActionResultWithVariants env snap ts vs₁ xs sel outputs cas action =
    selectActionResultWithVariants env snap ts vs₂ ys sel outputs cas action := by
  unfold selectActionResultWithVariants
  split
  · rfl
  · split
    · rfl
    · dsimp only
      congr 1
      refine selectCompleteFromTiers_order_independent (fun v => ?_) (fun b => ?_)
        (fun a ha b hb hId => ?_)
      · simp only [List.mem_filter, sameVars]
      · simp only [List.mem_filter, sameSet]
      · exact uniqueIds a (List.mem_filter.mp ha).1 b (List.mem_filter.mp hb).1 hId

/-- **Deterministic REAPI ActionCache Selection (`selectActionResult`):** -/
theorem selectActionResult_deterministic {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {xs ys : List ActionBinding} {sel : Selector}
    {outputs : Bytes → Option (List BlobDigest)} {cas : Store} {action : BlobDigest}
    (sameSet : ∀ b, b ∈ xs ↔ b ∈ ys)
    (uniqueIds : ∀ a ∈ xs, ∀ b ∈ xs, a.variant.variantId = b.variant.variantId → a = b) :
    selectActionResult env snap ts xs sel outputs cas action =
    selectActionResult env snap ts ys sel outputs cas action := by
  refine selectActionResultWithVariants_deterministic (fun v => ?_) sameSet uniqueIds
  simp only [List.mem_map]
  constructor
  · rintro ⟨b, hb, rfl⟩; exact ⟨b, (sameSet b).mp hb, rfl⟩
  · rintro ⟨b, hb, rfl⟩; exact ⟨b, (sameSet b).mpr hb, rfl⟩

/-! ## Hotcache-Accelerated Authorized REAPI ActionCache Selection & Equivalence -/

/-- **Hotcache-Accelerated End-to-End Authorized Transitive REAPI ActionCache Selection:**
Verifies token, `Authz.authorize`, `Caveat.provenance`, freshness,
`Manifest` ↔ `Snapshot`, and `hotcacheDigest hc == manifest.hotcacheHash`, then
fetches ONLY `("reapi-ac", actionKey action)` from L1 via
`Multimap.hotcacheLookup`, overlays ONLY matching L0 WAL entries, and runs
`selectActionResultTransitiveWithVariants` (enforcing recall barriers over
unfiltered overlaid variants before `decodeAction` / `ActionBindingValid`). -/
def hotcacheAuthorizedSelectActionResultTransitive (hash : Hash) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest)
    (hc : Multimap.Hotcache)
    (fetchShard : Digest → Option (List Multimap.Record))
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest)
    (decodeAction : Multimap.Record → Variant → Option ActionBinding)
    (sel : Selector) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (cas : Store) (action : BlobDigest)
    (reloadedAfterGap : Bool := false)
    (extraRecalls : RecallSet := ⟨[]⟩) : Option Bytes :=
  if !Format.Token.wellFormed token ||
     !Format.Token.withinLimits token (Format.Token.encode token).length then
    none
  else if !Authz.authorize env.authScheme env.issuers env.now token
        ⟨env.domain, some (catalogRefPath reapiAcNamespace), .read⟩ possession then
    none
  else if !selectorAdmittedByToken token sel then
    none
  else if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    none
  else if !manifest.wellFormed ||
          manifest.catalogId != env.catalogId ||
          manifest.domain != env.domain ||
          snap.catalogId != env.catalogId ||
          snap.domain != env.domain ||
          snap.manifestSeq != manifest.seq ||
          snap.catalogRoot != manifest.treeRoot ||
          snap.recallRoot != manifest.recallRoot ||
          snap.manifestHash != Multimap.manifestHash manifest ||
          Multimap.hotcacheDigest hc != manifest.hotcacheHash then
    none
  else
    let aKey := actionKey action
    match Multimap.hotcacheLookup manifest hc fetchShard reapiAcNamespace aKey,
        collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
          budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
    | some l1KeyRecs, some l0Entries =>
      let l0KeyRecs := Multimap.normalize
        ((l0Entries.filter fun ae => ae.entry.ns == reapiAcNamespace && ae.entry.key == aKey).map
          (Multimap.recordOfAttributed hash env.authScheme))
      let keyRecs := Multimap.merge l1KeyRecs l0KeyRecs
      let keyVariants := keyRecs.map (variantOfRecord env policies localLabels endorsements closureOf)
      let keyBindings := keyRecs.filterMap
        (decodeActionRecord env policies localLabels endorsements closureOf decodeAction)
      selectActionResultTransitiveWithVariants env snap ts keyVariants keyBindings sel
        direct parseDir depth cas action extraRecalls
    | _, _ => none

/-- **Forged Hotcache Fail-Closed (REAPI ActionCache):** If `hotcacheDigest hc ≠
manifest.hotcacheHash`, `hotcacheAuthorizedSelectActionResultTransitive` ALWAYS
returns `none`. -/
theorem hotcacheAuthorizedSelectActionResultTransitive_forged_rejected
    (hash : Hash) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest) (hc : Multimap.Hotcache)
    (fetchShard : Digest → Option (List Multimap.Record))
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement) (closureOf : Multimap.Record → Option Digest)
    (decodeAction : Multimap.Record → Variant → Option ActionBinding)
    (sel : Selector) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (cas : Store) (action : BlobDigest) (reloadedAfterGap : Bool)
    (forged : Multimap.hotcacheDigest hc ≠ manifest.hotcacheHash) :
    hotcacheAuthorizedSelectActionResultTransitive hash env token possession manifest hc fetchShard
      budget pulledByWriter snap ts policies localLabels endorsements closureOf decodeAction
      sel direct parseDir depth cas action reloadedAfterGap = none := by
  have hBne : (Multimap.hotcacheDigest hc != manifest.hotcacheHash) = true := bne_iff_ne.mpr forged
  unfold hotcacheAuthorizedSelectActionResultTransitive
  repeat (first | rfl | (split <;> first | rfl | simp [hBne]))

private theorem filter_filterMap_lookup_ac {α : Type} (rs : List Multimap.Record)
    (ns key : Bytes) (f : Multimap.Record → Option α) (pred : α → Bool)
    (hBound : ∀ r a, f r = some a → pred a = true → r.rkey.ns = ns ∧ r.rkey.key = key) :
    (rs.filterMap f).filter pred = ((Multimap.lookup rs ns key).filterMap f).filter pred := by
  induction rs with
  | nil => rfl
  | cons r rest ih =>
    unfold Multimap.lookup at ih ⊢
    simp only [List.filterMap_cons, List.filter_cons]
    cases hf : f r with
    | none =>
      by_cases hm : (r.rkey.ns == ns && r.rkey.key == key) = true
      · simp [hm, hf, ih]
      · have hF : (r.rkey.ns == ns && r.rkey.key == key) = false := Bool.eq_false_iff.mpr hm
        simp [hF, ih]
    | some a =>
      cases hp : pred a with
      | true =>
        have ⟨hNs, hKey⟩ := hBound r a hf hp
        simp [hNs, hKey, hf, hp, ih]
      | false =>
        by_cases hm : (r.rkey.ns == ns && r.rkey.key == key) = true
        · simp [hm, hf, hp, ih]
        · have hF : (r.rkey.ns == ns && r.rkey.key == key) = false := Bool.eq_false_iff.mpr hm
          simp [hF, hp, ih]

private theorem filter_map_variantOfRecord_lookup (rs : List Multimap.Record)
    (env : RouterEnv) (policies : List QuorumPolicy)
    (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement) (closureOf : Multimap.Record → Option Digest)
    (ns key : Bytes) :
    ((rs.map (variantOfRecord env policies localLabels endorsements closureOf)).filter
      fun v => v.ns == ns && v.key == key) =
    (((Multimap.lookup rs ns key).map (variantOfRecord env policies localLabels endorsements closureOf)).filter
      fun v => v.ns == ns && v.key == key) := by
  induction rs with
  | nil => rfl
  | cons r rest ih =>
    unfold Multimap.lookup at ih ⊢
    simp only [List.map_cons, List.filter_cons]
    by_cases hm : (r.rkey.ns == ns && r.rkey.key == key) = true
    · have hv : ((variantOfRecord env policies localLabels endorsements closureOf r).ns == ns &&
          (variantOfRecord env policies localLabels endorsements closureOf r).key == key) = true := hm
      simp [hm, hv, ih]
    · have hF : (r.rkey.ns == ns && r.rkey.key == key) = false := Bool.eq_false_iff.mpr hm
      have hv : ((variantOfRecord env policies localLabels endorsements closureOf r).ns == ns &&
          (variantOfRecord env policies localLabels endorsements closureOf r).key == key) = false := hF
      simp [hF, hv, ih]

/-- **End-to-End Hotcache Fast-Path Observational Equivalence (REAPI ActionCache):**
Whenever `(hc, externalShards) = buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize`,
`manifest.treeRoot = multimapRoot l1`, `manifest.hotcacheHash = hotcacheDigest hc`,
`hotcacheLayout.Valid hc`, `isCanonical l1`, `isValid l1`, `0 < bloomBits`, and
`fetchShard` faithfully serves `externalShards`,
`hotcacheAuthorizedSelectActionResultTransitive` returns the EXACT same
`Option Bytes` as `authorizedSelectActionResultTransitive`! -/
theorem hotcacheAuthorizedSelectActionResultTransitive_equiv
    (hash : Hash) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest) (l1 : Multimap.Multimap)
    (hc : Multimap.Hotcache) (externalShards : List (Digest × List Multimap.Record))
    (bloomBits shardSize : Nat)
    (fetchShard : Digest → Option (List Multimap.Record))
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement) (closureOf : Multimap.Record → Option Digest)
    (decodeAction : Multimap.Record → Variant → Option ActionBinding)
    (sel : Selector) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (cas : Store) (action : BlobDigest) (reloadedAfterGap : Bool)
    (hBuilt : Multimap.buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize =
      (hc, externalShards))
    (hRoot : Multimap.multimapRoot l1 = manifest.treeRoot)
    (hHcHash : Multimap.hotcacheDigest hc = manifest.hotcacheHash)
    (hHcValid : Multimap.hotcacheLayout.Valid hc)
    (hCan : Multimap.isCanonical l1 = true)
    (hVal : Multimap.isValid l1 = true)
    (hPos : 0 < bloomBits)
    (hStore : ∀ p ∈ externalShards, fetchShard p.1 = some p.2) :
    hotcacheAuthorizedSelectActionResultTransitive hash env token possession manifest hc fetchShard
      budget pulledByWriter snap ts policies localLabels endorsements closureOf decodeAction
      sel direct parseDir depth cas action reloadedAfterGap =
    authorizedSelectActionResultTransitive hash env token possession manifest l1
      budget pulledByWriter snap ts policies localLabels endorsements closureOf decodeAction
      sel direct parseDir depth cas action reloadedAfterGap := by
  have hHcEq : hc = (Multimap.buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize).1 := by
    rw [hBuilt]
  have hShEq : externalShards =
      (Multimap.buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize).2 := by
    rw [hBuilt]
  have hLookup : Multimap.hotcacheLookup manifest hc fetchShard reapiAcNamespace (actionKey action) =
      some (Multimap.lookup l1 reapiAcNamespace (actionKey action)) := by
    rw [hHcEq]
    exact Multimap.hotcache_lookup_equiv manifest l1 hCan hVal hRoot hPos shardSize
      (hHcEq ▸ hHcValid) (hHcEq ▸ hHcHash) (hShEq ▸ hStore) reapiAcNamespace (actionKey action)
  have hRootBne : (Multimap.multimapRoot l1 != manifest.treeRoot) = false := by simp [hRoot]
  have hHcBne : (Multimap.hotcacheDigest hc != manifest.hotcacheHash) = false := by simp [hHcHash]
  have hCanL1 : Multimap.Canonical l1 := Multimap.isCanonical_iff.mp hCan
  unfold hotcacheAuthorizedSelectActionResultTransitive authorizedSelectActionResultTransitive
  simp only [hRootBne, hHcBne, hCan, hVal, Bool.not_true, Bool.or_false]
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · split
        · rfl
        · split
          · rfl
          · rw [hLookup]
            cases hWal : collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
                budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
            | none => rfl
            | some l0Entries =>
              dsimp only [selectActionResultTransitiveWithVariants, selectActionResultWithVariants]
              rw [← Multimap.lookup_overlayAttributed_eq hash env.authScheme hCanL1 l0Entries
                reapiAcNamespace (actionKey action)]
              split
              · rfl
              · split
                · rfl
                · have hVarEq := filter_map_variantOfRecord_lookup
                      (Multimap.overlayAttributed hash env.authScheme l1 l0Entries)
                      env policies localLabels endorsements closureOf
                      reapiAcNamespace (actionKey action)
                  have hFiltEq :
                      ((Multimap.overlayAttributed hash env.authScheme l1 l0Entries).filterMap
                        (decodeActionRecord env policies localLabels endorsements closureOf decodeAction)).filter
                        (ActionBindingValid action) =
                      ((Multimap.lookup (Multimap.overlayAttributed hash env.authScheme l1 l0Entries)
                        reapiAcNamespace (actionKey action)).filterMap
                        (decodeActionRecord env policies localLabels endorsements closureOf decodeAction)).filter
                        (ActionBindingValid action) := by
                    refine filter_filterMap_lookup_ac _ reapiAcNamespace (actionKey action) _ _
                      fun r b hDec hPred => ?_
                    unfold decodeActionRecord at hDec
                    dsimp only at hDec
                    cases hDA : decodeAction r (variantOfRecord env policies localLabels endorsements closureOf r) with
                    | none => rw [hDA] at hDec; cases hDec
                    | some b' =>
                      rw [hDA] at hDec
                      dsimp only at hDec
                      split at hDec
                      · rename_i hVEq
                        cases hDec
                        simp only [beq_iff_eq] at hVEq
                        simp only [ActionBindingValid, Bool.and_eq_true, beq_iff_eq] at hPred
                        have hNs : b.variant.ns = reapiAcNamespace := hPred.1.1.1.2
                        have hKey : b.variant.key = actionKey action := hPred.1.2
                        rw [hVEq] at hNs hKey
                        simp only [variantOfRecord] at hNs hKey
                        exact ⟨hNs, hKey⟩
                      · cases hDec
                  rw [effectiveRecalls_empty]
                  change Option.map ActionBinding.resultBytes
                      (selectCompleteFromTiers sel.requiredLocal snap.recalls _ cas
                        (((Multimap.lookup (Multimap.overlayAttributed hash env.authScheme l1 l0Entries)
                          reapiAcNamespace (actionKey action)).map
                          (variantOfRecord env policies localLabels endorsements closureOf)).filter
                          fun v => v.ns == reapiAcNamespace && v.key == actionKey action)
                        (((Multimap.lookup (Multimap.overlayAttributed hash env.authScheme l1 l0Entries)
                          reapiAcNamespace (actionKey action)).filterMap
                          (decodeActionRecord env policies localLabels endorsements closureOf decodeAction)).filter
                          (ActionBindingValid action)) (sortTiersDesc sel.tiers)) =
                    Option.map ActionBinding.resultBytes
                      (selectCompleteFromTiers sel.requiredLocal snap.recalls _ cas
                        (((Multimap.overlayAttributed hash env.authScheme l1 l0Entries).map
                          (variantOfRecord env policies localLabels endorsements closureOf)).filter
                          fun v => v.ns == reapiAcNamespace && v.key == actionKey action)
                        (((Multimap.overlayAttributed hash env.authScheme l1 l0Entries).filterMap
                          (decodeActionRecord env policies localLabels endorsements closureOf decodeAction)).filter
                          (ActionBindingValid action)) (sortTiersDesc sel.tiers))
                  rw [hVarEq, hFiltEq]

/-- **Single Bad Writer Cannot DoS REAPI ActionCache Selection (Arbitrary List Position):**
Inserting an unrelated bad writer `(badWriter, badObjs)` at ANY position
`left ++ [(badWriter, badObjs)] ++ right` leaves
`authorizedSelectActionResultTransitive` completely unchanged when `badWriter`
produces `.corruptChain` (for any `reloaded : Bool`) or `.gapDetected` (after
L1 reload `reloaded = true`). -/
theorem single_bad_writer_cannot_dos_reapi_catalog {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest} {l1 : Multimap.Multimap}
    {budget : Wal.Budget} {left right : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement} {closureOf : Multimap.Record → Option Digest}
    {decodeAction : Multimap.Record → Variant → Option ActionBinding}
    {sel : Selector} {direct : Bytes → Option ActionOutputs}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)}
    {depth : Nat} {cas : Store} {action : BlobDigest}
    {badWriter : Bytes} {badObjs : List Wal.ListedWalObject}
    (hFreshWriter : badWriter ∉ (left ++ right).map Prod.fst) :
    (∀ seq reason,
      Wal.scanWriterSlots badWriter (manifest.watermarkOf badWriter)
        (Wal.pullWriterSlots env.sigScheme env.authScheme env.issuers budget env.catalogId env.domain
          badWriter badObjs) = .corruptChain badWriter seq reason →
      ∀ reloaded : Bool,
        authorizedSelectActionResultTransitive hash env token possession manifest l1 budget
          (left ++ (badWriter, badObjs) :: right) snap ts policies localLabels endorsements
          closureOf decodeAction sel direct parseDir depth cas action reloaded =
        authorizedSelectActionResultTransitive hash env token possession manifest l1 budget
          (left ++ right) snap ts policies localLabels endorsements
          closureOf decodeAction sel direct parseDir depth cas action reloaded) ∧
    (∀ expected,
      Wal.scanWriterSlots badWriter (manifest.watermarkOf badWriter)
        (Wal.pullWriterSlots env.sigScheme env.authScheme env.issuers budget env.catalogId env.domain
          badWriter badObjs) = .gapDetected badWriter expected →
      authorizedSelectActionResultTransitive hash env token possession manifest l1 budget
        (left ++ (badWriter, badObjs) :: right) snap ts policies localLabels endorsements
        closureOf decodeAction sel direct parseDir depth cas action true =
      authorizedSelectActionResultTransitive hash env token possession manifest l1 budget
        (left ++ right) snap ts policies localLabels endorsements
        closureOf decodeAction sel direct parseDir depth cas action true) := by
  constructor
  · intro seq reason hCorrupt reloaded
    unfold authorizedSelectActionResultTransitive
    rw [collectValidatedWalEntries_insert_bad env.sigScheme env.authScheme env.issuers budget
      env.catalogId env.domain manifest reloaded left right badWriter badObjs
      hFreshWriter (.inl ⟨seq, reason, hCorrupt⟩)]
  · intro expected hGap
    unfold authorizedSelectActionResultTransitive
    rw [collectValidatedWalEntries_insert_bad env.sigScheme env.authScheme env.issuers budget
      env.catalogId env.domain manifest true left right badWriter badObjs
      hFreshWriter (.inr ⟨rfl, expected, hGap⟩)]


/-! ## Unified WAL/L1 Multimap Protocol State & Serving -/

/-- Canonical sorted upsert for `(DigestAlg × Bytes)` maps. -/
def upsertAlgMap (key : DigestAlg × Bytes) (val : Bytes) :
    List ((DigestAlg × Bytes) × Bytes) → List ((DigestAlg × Bytes) × Bytes)
  | [] => [(key, val)]
  | (k, v) :: tl =>
    if key == k then (key, val) :: tl
    else if (key.1.dir ++ key.2) < (k.1.dir ++ k.2) then (key, val) :: (k, v) :: tl
    else (k, v) :: upsertAlgMap key val tl

private theorem lookup_upsertAlgMap (key other : DigestAlg × Bytes) (val : Bytes) :
    ∀ xs : List ((DigestAlg × Bytes) × Bytes),
      (upsertAlgMap key val xs).lookup other =
        if other = key then some val else xs.lookup other
  | [] => by
    by_cases h : other = key
    · subst h; simp [upsertAlgMap]
    · have hB : (other == key) = false := beq_false_of_ne h
      simp [upsertAlgMap, List.lookup, h, hB]
  | (k, v) :: tl => by
    unfold upsertAlgMap
    by_cases hKeyK : key = k
    · subst hKeyK
      simp only [beq_self_eq_true, ↓reduceIte, List.lookup]
      by_cases hOk : other = key
      · subst hOk; simp
      · have hB : (other == key) = false := beq_false_of_ne hOk
        simp [hOk, hB]
    · have hKeyKB : (key == k) = false := beq_false_of_ne hKeyK
      simp only [hKeyKB, Bool.false_eq_true, ↓reduceIte]
      split
      · simp only [List.lookup]
        by_cases hOk : other = key
        · subst hOk; simp
        · have hB : (other == key) = false := beq_false_of_ne hOk
          simp [hOk, hB]
      · simp only [List.lookup]
        by_cases hOk : other = k
        · subst hOk
          have hNe : other ≠ key := fun h => hKeyK h.symm
          simp [hNe]
        · have hB : (other == k) = false := beq_false_of_ne hOk
          simp only [hB]
          exact lookup_upsertAlgMap key other val tl

/-- Canonical sorted upsert for `(DigestAlg × Bytes × Nat)` ActionCache maps
(matching `actionKey action = <alg>/<hash>/<size>` in `ns = "reapi-ac"`). -/
def upsertAcMap (key : DigestAlg × Bytes × Nat) (val : Bytes) :
    List ((DigestAlg × Bytes × Nat) × Bytes) → List ((DigestAlg × Bytes × Nat) × Bytes)
  | [] => [(key, val)]
  | (k, v) :: tl =>
    if key == k then (key, val) :: tl
    else if (key.1.dir ++ key.2.1 ++ Format.Keys.seqText key.2.2) <
            (k.1.dir ++ k.2.1 ++ Format.Keys.seqText k.2.2) then
      (key, val) :: (k, v) :: tl
    else (k, v) :: upsertAcMap key val tl

private theorem lookup_upsertAcMap (key other : DigestAlg × Bytes × Nat) (val : Bytes) :
    ∀ xs : List ((DigestAlg × Bytes × Nat) × Bytes),
      (upsertAcMap key val xs).lookup other =
        if other = key then some val else xs.lookup other
  | [] => by
    by_cases h : other = key
    · subst h; simp [upsertAcMap]
    · have hB : (other == key) = false := beq_false_of_ne h
      simp [upsertAcMap, List.lookup, h, hB]
  | (k, v) :: tl => by
    unfold upsertAcMap
    by_cases hKeyK : key = k
    · subst hKeyK
      simp only [beq_self_eq_true, ↓reduceIte, List.lookup]
      by_cases hOk : other = key
      · subst hOk; simp
      · have hB : (other == key) = false := beq_false_of_ne hOk
        simp [hOk, hB]
    · have hKeyKB : (key == k) = false := beq_false_of_ne hKeyK
      simp only [hKeyKB, Bool.false_eq_true, ↓reduceIte]
      split
      · simp only [List.lookup]
        by_cases hOk : other = key
        · subst hOk; simp
        · have hB : (other == key) = false := beq_false_of_ne hOk
          simp [hOk, hB]
      · simp only [List.lookup]
        by_cases hOk : other = k
        · subst hOk
          have hNe : other ≠ key := fun h => hKeyK h.symm
          simp [hNe]
        · have hB : (other == k) = false := beq_false_of_ne hOk
          simp only [hB]
          exact lookup_upsertAcMap key other val tl

/-- Unified WAL/L1 state for serving REAPI v2 CAS and ActionCache directly over
`ns = "reapi-cas"`, `ns = "reapi-ac"`, and `Wal.MicroBatch` (zero mutable legacy
tree path). -/
structure CatalogState where
  /-- Materialized live CAS blobs (`ns = "reapi-cas"`). -/
  casBlobs : List ((DigestAlg × Bytes) × Bytes)
  /-- Materialized live ActionResults (`ns = "reapi-ac"`), keyed by full
  `(alg, hash, size)` matching `actionKey`. -/
  acResults : List ((DigestAlg × Bytes × Nat) × Bytes)
  /-- Exposure WAL micro-batch accumulating `reapi-cas` and `reapi-ac` entries. -/
  batch : Wal.MicroBatch
  /-- Gateway clock in seconds. -/
  now : Nat
  deriving DecidableEq, Repr

/-- Empty initial REAPI catalog state. -/
def CatalogState.empty (maxEntries maxBytes : Nat := 256) : CatalogState where
  casBlobs := []
  acResults := []
  batch := Wal.MicroBatch.empty maxEntries maxBytes
  now := 0

/-- Projects `CatalogState` to a `Store` for CAS/ActionCache reads. -/
def CatalogState.toStore (st : CatalogState) : Store where
  blob := fun alg hash => st.casBlobs.lookup (alg, hash)
  result := fun alg hash => (st.acResults.find? fun p => p.1.1 == alg && p.1.2.1 == hash).map (·.2)

/-- Exact `(alg, hash, size)`-keyed `GetActionResult` over `CatalogState`
(matching `ns = "reapi-ac"` `actionKey`). -/
def CatalogState.getActionResultExact (outputs : Bytes → Option (List BlobDigest))
    (st : CatalogState) (action : BlobDigest) : Option Bytes :=
  match st.acResults.lookup (action.alg, action.hash, action.size) with
  | none => none
  | some result =>
    match outputs result with
    | none => none
    | some needed =>
      if needed.all fun digest => (readBlob st.toStore digest).isSome then some result else none

/-- Writes a CAS blob directly onto the unified WAL/L1 path: verifies
`digestOf digest.alg bytes = digest`, treats the empty blob as virtual/no-op,
and otherwise stages a canonical `ns = "reapi-cas"` `WalEntry` into `st.batch`. -/
def writeBlob (st : CatalogState) (digest : BlobDigest) (bytes : Bytes) :
    Except Error CatalogState :=
  if digestOf digest.alg bytes = digest then
    if bytes = [] then .ok st
    else
      let contentRef := (Format.Manifest.store bytes).1
      let entry : Wal.WalEntry := {
        ns := reapiCasNamespace
        key := actionKey digest
        contentId := casBlobContentId bytes
        metadata := reapiBlobMetaLayout.encode contentRef
        attestedAt := st.now
      }
      .ok { st with
        casBlobs := upsertAlgMap (digest.alg, digest.hash) bytes st.casBlobs
        batch := st.batch.stageEntry entry [] }
  else .error .digestMismatch

/-- Writing the empty blob succeeds and leaves `CatalogState` (and `batch`) untouched. -/
theorem write_empty (st : CatalogState) (alg : DigestAlg) :
    writeBlob st (emptyDigest alg) [] = .ok st := by
  simp [writeBlob, emptyDigest, digestOf]

/-- `writeBlob` preserves CAS soundness (`Sound st.toStore → Sound next.toStore`). -/
theorem writeBlob_sound {st next : CatalogState} {digest : BlobDigest} {bytes : Bytes}
    (hSound : Sound st.toStore) (hOk : writeBlob st digest bytes = .ok next) :
    Sound next.toStore := by
  unfold writeBlob at hOk
  split at hOk
  · rename_i hDig
    split at hOk
    · cases hOk; exact hSound
    · cases hOk
      intro alg hash bs hLookup
      simp only [CatalogState.toStore, lookup_upsertAlgMap] at hLookup
      split at hLookup
      · rename_i hEq
        obtain ⟨rfl, rfl⟩ := Prod.mk.inj hEq
        cases hLookup
        exact congrArg BlobDigest.hash hDig
      · exact hSound alg hash bs hLookup
  · cases hOk

/-- Records an ActionResult directly onto the unified WAL/L1 path, validating
BOTH `validHash action.hash` AND `action.size < Format.Keys.seqLimit` (matching
`actionKey_injective` and `ActionBindingValid`) before staging a canonical
`ns = "reapi-ac"` `WalEntry` into `st.batch`. -/
def updateActionResult (st : CatalogState) (action : BlobDigest) (result : Bytes) :
    Except Error CatalogState :=
  if validHash action.hash && decide (action.size < Format.Keys.seqLimit) then
    let contentRef := (Format.Manifest.store result).1
    let entry : Wal.WalEntry := {
      ns := reapiAcNamespace
      key := actionKey action
      contentId := actionResultContentId result
      metadata := reapiActionMetaLayout.encode contentRef
      attestedAt := st.now
    }
    .ok { st with
      acResults := upsertAcMap (action.alg, action.hash, action.size) result st.acResults
      batch := st.batch.stageEntry entry [] }
  else .error .invalidDigest

/-- Transitive-checked `UpdateActionResult`: verifies `validHash action.hash`,
`action.size < Format.Keys.seqLimit`, AND that
`transitiveOutputsChecked st.toStore direct parseDir depth result` succeeds
with every direct & transitive CAS blob readable in `ns = "reapi-cas"` before
staging the `ns = "reapi-ac"` `WalEntry` into `st.batch`! -/
def updateActionResultChecked (st : CatalogState) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (action : BlobDigest) (result : Bytes) : Except Error CatalogState :=
  if !(validHash action.hash && decide (action.size < Format.Keys.seqLimit)) then
    .error .invalidDigest
  else
    match transitiveOutputsChecked st.toStore direct parseDir depth result with
    | none => .error .notFound
    | some needed =>
      if (findMissing st.toStore needed).isEmpty then
        updateActionResult st action result
      else .error .notFound

/-- Soundness of `updateActionResultChecked`: any accepted result has a valid
64-hex hash, 64-bit bounded size, parses cleanly via `direct`, has every
direct blob, every reachable directory (`DirReachable`), and every nested file
(`FileReachable`) present in `st.toStore`, and stages the matching `reapi-ac`
`WalEntry` into `next.batch`. -/
theorem updateActionResultChecked_sound {st next : CatalogState}
    {direct : Bytes → Option ActionOutputs}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)} {depth : Nat}
    {action : BlobDigest} {result : Bytes}
    (hOk : updateActionResultChecked st direct parseDir depth action result = .ok next) :
    validHash action.hash = true ∧
      action.size < Format.Keys.seqLimit ∧
      next.acResults.lookup (action.alg, action.hash, action.size) = some result ∧
      next.batch = st.batch.stageEntry {
        ns := reapiAcNamespace
        key := actionKey action
        contentId := actionResultContentId result
        metadata := reapiActionMetaLayout.encode (Format.Manifest.store result).1
        attestedAt := st.now
      } [] ∧
      ∃ out, direct result = some out ∧
        (∀ d ∈ out.directBlobs, (readBlob st.toStore d).isSome = true) ∧
        (∀ k d, DirReachable st.toStore parseDir k out.outputTrees d →
          (readBlob st.toStore d).isSome = true) ∧
        (∀ k f, FileReachable st.toStore parseDir k out.outputTrees f →
          (readBlob st.toStore f).isSome = true) := by
  unfold updateActionResultChecked at hOk
  split at hOk
  · cases hOk
  · rename_i hNotBad
    simp only [Bool.not_eq_true', Bool.and_eq_false_iff] at hNotBad
    have hVal : (validHash action.hash && decide (action.size < Format.Keys.seqLimit)) = true := by
      cases hv : validHash action.hash <;> cases hs : decide (action.size < Format.Keys.seqLimit) <;>
        simp [hv, hs] at hNotBad ⊢
    obtain ⟨hHashOk, hSizeOk⟩ := Bool.and_eq_true _ _ |>.mp hVal
    cases hTrans : transitiveOutputsChecked st.toStore direct parseDir depth result with
    | none => rw [hTrans] at hOk; cases hOk
    | some needed =>
      rw [hTrans] at hOk
      dsimp only at hOk
      split at hOk
      · rename_i hEmpty
        unfold updateActionResult at hOk
        rw [hVal] at hOk
        simp only [↓reduceIte, Except.ok.injEq] at hOk
        subst hOk
        have hAllPresent : ∀ d ∈ needed, (readBlob st.toStore d).isSome = true := by
          intro d hd
          cases hR : readBlob st.toStore d with
          | some _ => rfl
          | none =>
            have hInMiss : d ∈ findMissing st.toStore needed :=
              (mem_findMissing st.toStore needed d).mpr ⟨hd, hR⟩
            rw [List.isEmpty_iff.mp hEmpty] at hInMiss
            cases hInMiss
        unfold transitiveOutputsChecked at hTrans
        cases hDir : direct result with
        | none => simp [hDir] at hTrans
        | some out =>
          rw [hDir] at hTrans
          obtain ⟨treeBlobs, hExp, hEq⟩ := Option.map_eq_some_iff.mp hTrans
          subst hEq
          have ⟨hDirAll, hFileAll⟩ := expandTreesChecked_complete depth out.outputTrees treeBlobs hExp
          refine ⟨hHashOk, of_decide_eq_true hSizeOk,
            by simp [lookup_upsertAcMap], rfl, out, rfl,
            fun d hd => hAllPresent d (List.mem_append_left _ hd),
            fun k d hR => hAllPresent d (List.mem_append_right _ (hDirAll k d hR)),
            fun k f hF => hAllPresent f (List.mem_append_right _ (hFileAll k f hF))⟩
      · cases hOk

/-- **Algorithm Isolation (`alg_isolated`):**
Writing a CAS blob or ActionResult under one `DigestAlg` never disturbs any
blob or ActionResult stored under a different `DigestAlg`. -/
theorem alg_isolated (st next : CatalogState) (a₁ a₂ : DigestAlg) (hNe : a₁ ≠ a₂) :
    (∀ d bytes, d.alg = a₁ → writeBlob st d bytes = .ok next →
      (∀ h, next.toStore.blob a₂ h = st.toStore.blob a₂ h) ∧
      (∀ h sz, next.acResults.lookup (a₂, h, sz) = st.acResults.lookup (a₂, h, sz))) ∧
    (∀ act res, act.alg = a₁ → updateActionResult st act res = .ok next →
      (∀ h, next.toStore.blob a₂ h = st.toStore.blob a₂ h) ∧
      (∀ h sz, next.acResults.lookup (a₂, h, sz) = st.acResults.lookup (a₂, h, sz))) := by
  constructor
  · intro d bytes hAlg hOk
    unfold writeBlob at hOk
    split at hOk
    · split at hOk
      · cases hOk; exact ⟨fun _ => rfl, fun _ _ => rfl⟩
      · cases hOk
        refine ⟨fun h => ?_, fun _ _ => rfl⟩
        have hPairNe : (a₂, h) ≠ (d.alg, d.hash) := fun eq => hNe (hAlg ▸ (Prod.mk.inj eq).1.symm)
        simp only [CatalogState.toStore, lookup_upsertAlgMap, hPairNe, ↓reduceIte]
    · cases hOk
  · intro act res hAlg hOk
    unfold updateActionResult at hOk
    split at hOk
    · cases hOk
      refine ⟨fun _ => rfl, fun h sz => ?_⟩
      have hTripNe : (a₂, h, sz) ≠ (act.alg, act.hash, act.size) :=
        fun eq => hNe (hAlg ▸ (Prod.mk.inj eq).1.symm)
      simp only [lookup_upsertAcMap, hTripNe, ↓reduceIte]
    · cases hOk

/-- One REAPI v2 RPC call. -/
inductive Call where
  /-- `Capabilities.GetCapabilities`. -/
  | getCapabilities
  /-- `FindMissingBlobs`. -/
  | findMissing (digests : List BlobDigest)
  /-- `BatchReadBlobs` / byte-stream read. -/
  | readBlob (digest : BlobDigest)
  /-- `BatchUpdateBlobs` / byte-stream write. -/
  | writeBlob (digest : BlobDigest) (bytes : Bytes)
  /-- `GetActionResult`. -/
  | getActionResult (action : BlobDigest)
  /-- `UpdateActionResult`. -/
  | updateActionResult (action : BlobDigest) (result : Bytes)
  deriving DecidableEq, Repr

/-- The authorization verb required by a REAPI call. -/
def Call.verb : Call → Authz.Verb
  | .getCapabilities => .read
  | .findMissing _ => .read
  | .readBlob _ => .read
  | .getActionResult _ => .read
  | .writeBlob _ _ => .commit
  | .updateActionResult _ _ => .commit

/-- One REAPI request tagged with `instance_name`. -/
structure Request where
  /-- The REAPI v2 `instance_name` carried by the request. -/
  instanceName : Bytes := []
  /-- The RPC call. -/
  call : Call
  deriving DecidableEq, Repr

/-- Response to a REAPI call. -/
inductive Response where
  /-- `GetCapabilities` response. -/
  | capabilities (caps : Capabilities)
  /-- `FindMissingBlobs` response. -/
  | missing (digests : List BlobDigest)
  /-- `readBlob` response. -/
  | blob (bytes : Option Bytes)
  /-- `getActionResult` response. -/
  | actionResult (result : Option Bytes)
  /-- Accepted write. -/
  | written
  /-- Refused call. -/
  | refused (error : Error)
  deriving DecidableEq, Repr

/-- Serves one REAPI request directly against the unified WAL/L1 `CatalogState`,
enforcing fail-closed transitive output completeness (`transitiveOutputsChecked` /
`updateActionResultChecked`) uniformly on both `getActionResult` and
`updateActionResult`. -/
def serve (cfg : Config) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (req : Request) (st : CatalogState) : Response × CatalogState :=
  if req.instanceName ≠ cfg.instanceName then
    (.refused .invalidInstance, st)
  else
    match req.call with
    | .getCapabilities => (.capabilities (capabilities cfg), st)
    | .findMissing digests => (.missing (findMissing st.toStore digests), st)
    | .readBlob digest => (.blob (readBlob st.toStore digest), st)
    | .getActionResult action =>
      (.actionResult (st.getActionResultExact
        (transitiveOutputsChecked st.toStore direct parseDir depth) action), st)
    | .writeBlob digest bytes =>
      match writeBlob st digest bytes with
      | .ok next => (.written, next)
      | .error err => (.refused err, st)
    | .updateActionResult action result =>
      if !cfg.actionCacheUpdateEnabled then (.refused .permissionDenied, st)
      else
        match updateActionResultChecked st direct parseDir depth action result with
        | .ok next => (.written, next)
        | .error err => (.refused err, st)

/-! ## Compaction-Driven REAPI Retention Policy (`reapiRetentionPolicy`) -/

/-- Dependency protection predicate for REAPI compaction retention:
* Only live `ns = "reapi-cas"` blobs (`v.kind == .live`) are protected by live
  trusted `ns = "reapi-ac"` results.
* An unparseable CAS variant (`blobDigestOf v = none`) or deletion tombstone
  (`v.kind == .tombstone`) NEVER protects itself.
* **ALL protection edges are gated on `isTrustedVariant ac = true` and
  `ac.kind == .live`**, so untrusted `reapi-ac` entries can NEVER pin arbitrary
  CAS blobs above quota or freeze REAPI GC (whether corrupt OR parseable!).
* A live CAS blob `v` (with `blobDigestOf v = some d`) is protected whenever ANY
  surviving live **trusted** `reapi-ac` ActionResult `ac ∈ live` EITHER:
  1. fails `resultBytesOf ac` or `transitiveOutputsChecked cas direct parseDir depth`
     (**trusted-tier fail-closed**), OR
  2. names `(d.alg, d.hash)` in its direct or transitive (`expandTreesChecked`)
     output list! -/
def reapiProtectedByLive (cas : Store) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (resultBytesOf : Variant → Option Bytes)
    (blobDigestOf : Variant → Option BlobDigest)
    (isTrustedVariant : Variant → Bool := fun _ => true)
    (live : List Variant) (v : Variant) : Bool :=
  if v.ns != reapiCasNamespace || v.kind != .live then false
  else
    match blobDigestOf v with
    | none => false
    | some d =>
      live.any fun ac =>
        ac.ns == reapiAcNamespace && ac.kind == .live && isTrustedVariant ac &&
          match resultBytesOf ac with
          | none => true
          | some resBytes =>
            match transitiveOutputsChecked cas direct parseDir depth resBytes with
            | none => true
            | some deps => deps.any fun dep => dep.alg == d.alg && dep.hash == d.hash

/-- Unified compaction-driven retention policy for REAPI v2:
* Sweeps `ns = "reapi-ac"` at rank `0` BEFORE `ns = "reapi-cas"` at rank `1`,
  so evicting an expired or over-quota ActionResult immediately unprotects its
  CAS blobs within the same compaction pass!
* Protects every direct and transitively reachable (`expandTreesChecked`) CAS
  blob referenced by any surviving ActionResult, failing closed ONLY on corrupt
  or depth-overflowing trusted/admitted ActionResults. -/
def reapiRetentionPolicy (cas : Store) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (resultBytesOf : Variant → Option Bytes)
    (blobDigestOf : Variant → Option BlobDigest)
    (acRetention casRetention : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat)
    (isTrustedVariant : Variant → Bool := fun _ => true) : Multimap.Retention.RetentionPolicy where
  byNs := fun ns =>
    if ns == reapiAcNamespace then acRetention
    else if ns == reapiCasNamespace then casRetention
    else {}
  sizeOf := fun v => if v.kind == .tombstone then 0 else sizeOf v
  protectedByLive := reapiProtectedByLive cas direct parseDir depth resultBytesOf blobDigestOf
    isTrustedVariant
  nsRank := fun ns =>
    if ns == reapiAcNamespace then 0
    else if ns == reapiCasNamespace then 1
    else 2
  evictionPriority := fun v => if isTrustedVariant v then 1 else 0

/-- `reapiRetentionPolicy`'s protection predicate is monotone in the live set. -/
theorem reapiRetentionPolicy_monotone (cas : Store) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (resultBytesOf : Variant → Option Bytes)
    (blobDigestOf : Variant → Option BlobDigest)
    (acRetention casRetention : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat)
    (isTrustedVariant : Variant → Bool := fun _ => true) :
    Multimap.Retention.ProtectedMonotone
      (reapiRetentionPolicy cas direct parseDir depth resultBytesOf blobDigestOf
        acRetention casRetention sizeOf isTrustedVariant) := by
  intro l1 l2 hSub v hProt
  unfold reapiRetentionPolicy reapiProtectedByLive at hProt ⊢
  dsimp only at hProt ⊢
  split at hProt
  · cases hProt
  · rename_i hNs
    simp only [hNs]
    cases hDig : blobDigestOf v with
    | none => rw [hDig] at hProt; cases hProt
    | some d =>
      rw [hDig] at hProt
      obtain ⟨ac, hAcIn, hAcCond⟩ := List.any_eq_true.mp hProt
      exact List.any_eq_true.mpr ⟨ac, hSub ac hAcIn, hAcCond⟩

/-- **REAPI Compaction Retention Preserves Full Transitive Action Completeness:**
For ANY non-recalled CAS blob variant `v ∈ variants` (`v.ns = "reapi-cas"`,
`blobDigestOf v = some d`), if ANY surviving ActionResult `ac` in
`plan.survivingVariants` (`ac.ns = "reapi-ac"`, `resultBytesOf ac = some resBytes`,
`direct resBytes = some out`, `transitiveOutputsChecked cas direct parseDir depth resBytes = some deps`)
requires `d` — EITHER directly (`d ∈ out.directBlobs`), OR as ANY transitively
reachable directory (`DirReachable cas parseDir k out.outputTrees d`), OR as ANY
regular file inside ANY reachable directory (`FileReachable cas parseDir k out.outputTrees d`) —
then `v` MUST survive `planCompactionRetention`! -/
theorem reapiRetention_preserves_action_completeness
    (cas : Store) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (resultBytesOf : Variant → Option Bytes)
    (blobDigestOf : Variant → Option BlobDigest)
    (acRetention casRetention : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat)
    (isTrustedVariant : Variant → Bool := fun _ => true)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant)
    {ac v : Variant} {resBytes : Bytes} {out : ActionOutputs} {deps : List BlobDigest}
    {d : BlobDigest}
    (hvMem : v ∈ variants)
    (hvNotRec : isRecalled recalls v = false)
    (hvNotSup : ∀ t ∈ variants, isRecalled recalls t = false →
      Multimap.Retention.tombstoneSupersedes t v = false)
    (hvNs : v.ns = reapiCasNamespace)
    (hvLive : v.kind = .live)
    (hvDig : blobDigestOf v = some d)
    (hAcSurv : ac ∈ (Multimap.Retention.planCompactionRetention
      (reapiRetentionPolicy cas direct parseDir depth resultBytesOf blobDigestOf
        acRetention casRetention sizeOf isTrustedVariant) recalls touches now variants).survivingVariants)
    (hAcNs : ac.ns = reapiAcNamespace)
    (hAcLive : ac.kind = .live)
    (hAcTrusted : isTrustedVariant ac = true)
    (hAcRes : resultBytesOf ac = some resBytes)
    (hDirect : direct resBytes = some out)
    (hTrans : transitiveOutputsChecked cas direct parseDir depth resBytes = some deps)
    (hNeeded : d ∈ out.directBlobs ∨
      (∃ k, DirReachable cas parseDir k out.outputTrees d) ∨
      (∃ k, FileReachable cas parseDir k out.outputTrees d)) :
    v ∈ (Multimap.Retention.planCompactionRetention
      (reapiRetentionPolicy cas direct parseDir depth resultBytesOf blobDigestOf
        acRetention casRetention sizeOf isTrustedVariant) recalls touches now variants).survivingVariants := by
  have hdInDeps : d ∈ deps := by
    unfold transitiveOutputsChecked at hTrans
    rw [hDirect] at hTrans
    obtain ⟨treeBlobs, hExp, hEq⟩ := Option.map_eq_some_iff.mp hTrans
    subst hEq
    have ⟨hDirAll, hFileAll⟩ := expandTreesChecked_complete depth out.outputTrees treeBlobs hExp
    rcases hNeeded with hDirB | ⟨k, hDirR⟩ | ⟨k, hFileR⟩
    · exact List.mem_append_left _ hDirB
    · exact List.mem_append_right _ (hDirAll k d hDirR)
    · exact List.mem_append_right _ (hFileAll k d hFileR)
  apply Multimap.Retention.retention_preserves_protected _ recalls touches now variants
    (reapiRetentionPolicy_monotone cas direct parseDir depth resultBytesOf blobDigestOf
      acRetention casRetention sizeOf isTrustedVariant) hvMem hvNotRec hvNotSup
    (fun _ _ _ => by simp [Multimap.Retention.tombstoneSubsumesTombstone, hvLive])
  unfold reapiRetentionPolicy reapiProtectedByLive
  simp only [hvNs, hvLive, bne_self_eq_false, Bool.or_self, Bool.false_eq_true, ↓reduceIte, hvDig]
  refine List.any_eq_true.mpr ⟨ac, hAcSurv, ?_⟩
  simp only [hAcNs, hAcLive, hAcTrusted, beq_self_eq_true, hAcRes, hTrans, Bool.true_and]
  exact List.any_eq_true.mpr ⟨d, hdInDeps, by simp⟩

/-- **Fail-Closed Retention on Trusted Corrupt or Depth-Overflowing ActionResults:**
If ANY surviving live trusted `reapi-ac` ActionResult (`isTrustedVariant ac = true`)
fails decoding or transitive tree expansion (`resultBytesOf ac = none ∨
transitiveOutputsChecked ... = none`), EVERY non-recalled, non-tombstoned live
CAS blob variant `v ∈ variants` with `blobDigestOf v = some _` survives
`planCompactionRetention`! -/
theorem reapiRetention_corrupt_or_overflow_fail_closed
    (cas : Store) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (resultBytesOf : Variant → Option Bytes)
    (blobDigestOf : Variant → Option BlobDigest)
    (acRetention casRetention : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat)
    (isTrustedVariant : Variant → Bool := fun _ => true)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant)
    {ac v : Variant} {d : BlobDigest}
    (hvMem : v ∈ variants)
    (hvNotRec : isRecalled recalls v = false)
    (hvNotSup : ∀ t ∈ variants, isRecalled recalls t = false →
      Multimap.Retention.tombstoneSupersedes t v = false)
    (hvNs : v.ns = reapiCasNamespace)
    (hvLive : v.kind = .live)
    (hvDig : blobDigestOf v = some d)
    (hAcSurv : ac ∈ (Multimap.Retention.planCompactionRetention
      (reapiRetentionPolicy cas direct parseDir depth resultBytesOf blobDigestOf
        acRetention casRetention sizeOf isTrustedVariant) recalls touches now variants).survivingVariants)
    (hAcNs : ac.ns = reapiAcNamespace)
    (hAcLive : ac.kind = .live)
    (hAcTrusted : isTrustedVariant ac = true)
    (hCorrupt : resultBytesOf ac = none ∨
      ∃ resBytes, resultBytesOf ac = some resBytes ∧
        transitiveOutputsChecked cas direct parseDir depth resBytes = none) :
    v ∈ (Multimap.Retention.planCompactionRetention
      (reapiRetentionPolicy cas direct parseDir depth resultBytesOf blobDigestOf
        acRetention casRetention sizeOf isTrustedVariant) recalls touches now variants).survivingVariants := by
  apply Multimap.Retention.retention_preserves_protected _ recalls touches now variants
    (reapiRetentionPolicy_monotone cas direct parseDir depth resultBytesOf blobDigestOf
      acRetention casRetention sizeOf isTrustedVariant) hvMem hvNotRec hvNotSup
    (fun _ _ _ => by simp [Multimap.Retention.tombstoneSubsumesTombstone, hvLive])
  unfold reapiRetentionPolicy reapiProtectedByLive
  simp only [hvNs, hvLive, bne_self_eq_false, Bool.or_self, Bool.false_eq_true, ↓reduceIte, hvDig]
  refine List.any_eq_true.mpr ⟨ac, hAcSurv, ?_⟩
  rcases hCorrupt with hNone | ⟨resBytes, hRes, hTNone⟩
  · simp [hAcNs, hAcLive, hNone, hAcTrusted]
  · simp [hAcNs, hAcLive, hRes, hTNone, hAcTrusted]

/-- **Untrusted `reapi-ac` Entries Cannot Pin CAS Blobs or Freeze REAPI GC
(`untrusted_corrupt_entry_cannot_freeze_reapi_gc`):**
1. An unparseable CAS variant (`blobDigestOf v = none`) NEVER protects itself.
2. ANY untrusted `reapi-ac` entry (`isTrustedVariant untrustedAc = false` —
   whether corrupt, depth-overflowing, OR carrying parseable `some deps`!) has
   ZERO effect on `reapiProtectedByLive` for ANY variant `v`!
3. Consequently, an expired unreferenced live CAS blob `v` is evicted by
   `planCompactionRetention` even when an untrusted `reapi-ac` entry is present
   in `variants`! -/
theorem untrusted_corrupt_entry_cannot_freeze_reapi_gc
    (cas : Store) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (resultBytesOf : Variant → Option Bytes)
    (blobDigestOf : Variant → Option BlobDigest)
    (acRetention casRetention : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat)
    (isTrustedVariant : Variant → Bool)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant)
    {corruptAc : Variant}
    (hUntrusted : isTrustedVariant corruptAc = false) :
    (∀ live u, blobDigestOf u = none →
      reapiProtectedByLive cas direct parseDir depth resultBytesOf blobDigestOf
        isTrustedVariant live u = false) ∧
    (∀ live v,
      reapiProtectedByLive cas direct parseDir depth resultBytesOf blobDigestOf
        isTrustedVariant (corruptAc :: live) v =
      reapiProtectedByLive cas direct parseDir depth resultBytesOf blobDigestOf
        isTrustedVariant live v) ∧
    (∀ v ttl, casRetention.ttl = some ttl →
      v.ns = reapiCasNamespace →
      v.kind = .live →
      Multimap.Retention.effectiveLastUsed (Multimap.Retention.mergeTouches touches) v + ttl ≤ now →
      reapiProtectedByLive cas direct parseDir depth resultBytesOf blobDigestOf
        isTrustedVariant variants v = false →
      v ∉ (Multimap.Retention.planCompactionRetention
        (reapiRetentionPolicy cas direct parseDir depth resultBytesOf blobDigestOf
          acRetention casRetention sizeOf isTrustedVariant)
        recalls touches now (corruptAc :: variants)).survivingVariants) := by
  have hSelfFalse : ∀ live u, blobDigestOf u = none →
      reapiProtectedByLive cas direct parseDir depth resultBytesOf blobDigestOf
        isTrustedVariant live u = false := by
    intro live u hNone
    unfold reapiProtectedByLive
    split
    · rfl
    · simp [hNone]
  have hInert : ∀ live v,
      reapiProtectedByLive cas direct parseDir depth resultBytesOf blobDigestOf
        isTrustedVariant (corruptAc :: live) v =
      reapiProtectedByLive cas direct parseDir depth resultBytesOf blobDigestOf
        isTrustedVariant live v := by
    intro live v
    unfold reapiProtectedByLive
    split
    · rfl
    · cases blobDigestOf v with
      | none => rfl
      | some d =>
        simp [List.any_cons, hUntrusted]
  refine ⟨hSelfFalse, hInert, ?_⟩
  intro v ttl hTtl hvNs hvLive hExp hUnprotAll hvSurv
  let pol := reapiRetentionPolicy cas direct parseDir depth resultBytesOf blobDigestOf
    acRetention casRetention sizeOf isTrustedVariant
  let effPol := Multimap.Retention.effectivePolicy pol
  let tMap := Multimap.Retention.mergeTouches touches
  have hMono := reapiRetentionPolicy_monotone cas direct parseDir depth resultBytesOf blobDigestOf
    acRetention casRetention sizeOf isTrustedVariant
  have hUnprotSub : ∀ sub : List Variant, (∀ x ∈ sub, x ∈ corruptAc :: variants) →
      effPol.protectedByLive sub v = false := by
    intro sub hSub
    have hPFalse : pol.protectedByLive sub v = false := by
      cases hP : pol.protectedByLive sub v with
      | false => rfl
      | true =>
        have hOnAll : pol.protectedByLive (corruptAc :: variants) v = true := hMono sub _ hSub v hP
        change reapiProtectedByLive cas direct parseDir depth resultBytesOf blobDigestOf
          isTrustedVariant (corruptAc :: variants) v = true at hOnAll
        rw [hInert variants v, hUnprotAll] at hOnAll
        cases hOnAll
    simp [effPol, Multimap.Retention.effectivePolicy, hPFalse,
      Multimap.Retention.tombstoneGuardsLive, hvLive]
  unfold Multimap.Retention.planCompactionRetention at hvSurv
  dsimp only at hvSurv
  let notRec := (corruptAc :: variants).filter fun u => !isRecalled recalls u
  let afterTomb := notRec.filter fun u =>
    !(notRec.any fun t => Multimap.Retention.tombstoneSupersedes t u ||
      Multimap.Retention.tombstoneSubsumesTombstone pol t u)
  let orderedNss := Multimap.Retention.sortNsByRank effPol (Multimap.Retention.distinctNamespaces afterTomb)
  have hvAfterTomb : v ∈ afterTomb :=
    Multimap.Retention.sweepNamespaces_subset effPol tMap now orderedNss hvSurv
  have hNsIn : reapiCasNamespace ∈ orderedNss :=
    Multimap.Retention.mem_sortNsByRank.mpr
      (Multimap.Retention.mem_distinctNamespaces.mpr ⟨v, hvAfterTomb, hvNs⟩)
  have hDrop : ∀ (nss : List Bytes) (live : List Variant),
      reapiCasNamespace ∈ nss →
      (∀ x ∈ live, x ∈ corruptAc :: variants) →
      v ∉ Multimap.Retention.sweepNamespaces effPol tMap now live nss := by
    intro nss
    induction nss with
    | nil => intro _ h; cases h
    | cons ns rest ih =>
      intro live hIn hSub hvS
      rw [Multimap.Retention.sweepNamespaces] at hvS
      rcases List.mem_cons.mp hIn with rfl | hRest
      · have hStep := Multimap.Retention.sweepNamespaces_subset effPol tMap now rest hvS
        unfold Multimap.Retention.sweepNamespace at hStep
        have hAfter := (List.mem_filter.mp hStep).1
        have hCond := (List.mem_filter.mp hAfter).2
        have hProtF : effPol.protectedByLive live v = false := hUnprotSub live hSub
        have hTtlT : Multimap.Retention.ttlExpired effPol tMap now v = true := by
          unfold Multimap.Retention.ttlExpired
          have hNeAc : reapiCasNamespace ≠ reapiAcNamespace := by decide
          simp [effPol, Multimap.Retention.effectivePolicy, pol, reapiRetentionPolicy, hvNs, hNeAc,
            hTtl, hExp, tMap]
        simp [hvNs, hProtF, hTtlT] at hCond
      · exact ih (Multimap.Retention.sweepNamespace effPol tMap now live ns) hRest
          (fun x hx => hSub x (Multimap.Retention.sweepNamespace_subset effPol tMap now live ns hx)) hvS
  exact hDrop orderedNss afterTomb hNsIn
    (fun x hx => (List.mem_filter.mp (List.mem_filter.mp hx).1).1) hvSurv

/-- **REAPI Untrusted-Tombstone Non-Pinning & Cross-Tier Anti-Resurrection
(`reapi_untrusted_tombstone_cannot_pin_trusted`):**
Because `reapiRetentionPolicy` assigns `evictionPriority = 1` to trusted
variants and `0` to untrusted variants:
1. An untrusted tombstone `t` (`isTrustedVariant t = false`) in `reapi-ac` or
   `reapi-cas` can NEVER pin a key whose live variants are trusted
   (`isTrustedVariant v = true`), and is evicted once its idle TTL expires.
2. A non-recalled, non-subsumed trusted tombstone `t` (`isTrustedVariant t = true`)
   ALWAYS outlives any surviving untrusted live variant `v` for `(t.ns, t.key)`,
   even when `v.attestedAt > t.attestedAt`! -/
theorem reapi_untrusted_tombstone_cannot_pin_trusted
    (cas : Store) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat)
    (resultBytesOf : Variant → Option Bytes)
    (blobDigestOf : Variant → Option BlobDigest)
    (acRetention casRetention : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat) (isTrustedVariant : Variant → Bool)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant) :
    (∀ t, t.kind = .tombstone → isTrustedVariant t = false →
      (∀ v ∈ variants, v.kind = .live → v.ns = t.ns → v.key = t.key → isTrustedVariant v = true) →
      ∀ ttl, ((reapiRetentionPolicy cas direct parseDir depth resultBytesOf blobDigestOf
          acRetention casRetention sizeOf isTrustedVariant).byNs t.ns).ttl = some ttl →
        Multimap.Retention.effectiveLastUsed (Multimap.Retention.mergeTouches touches) t + ttl ≤ now →
        t ∉ (Multimap.Retention.planCompactionRetention
          (reapiRetentionPolicy cas direct parseDir depth resultBytesOf blobDigestOf
            acRetention casRetention sizeOf isTrustedVariant)
          recalls touches now variants).survivingVariants) ∧
    (∀ t v, t ∈ variants → isRecalled recalls t = false → t.kind = .tombstone →
      isTrustedVariant t = true →
      (∀ u ∈ variants, isRecalled recalls u = false →
        Multimap.Retention.tombstoneSubsumesTombstone
          (reapiRetentionPolicy cas direct parseDir depth resultBytesOf blobDigestOf
            acRetention casRetention sizeOf isTrustedVariant) u t = false) →
      v ∈ (Multimap.Retention.planCompactionRetention
        (reapiRetentionPolicy cas direct parseDir depth resultBytesOf blobDigestOf
          acRetention casRetention sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants →
      v.kind = .live → v.ns = t.ns → v.key = t.key → isTrustedVariant v = false →
      t ∈ (Multimap.Retention.planCompactionRetention
        (reapiRetentionPolicy cas direct parseDir depth resultBytesOf blobDigestOf
          acRetention casRetention sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants) := by
  let pol := reapiRetentionPolicy cas direct parseDir depth resultBytesOf blobDigestOf
    acRetention casRetention sizeOf isTrustedVariant
  refine ⟨?_, ?_⟩
  · intro t htKind htUntrust hAllTrust ttl hTtl hExp
    have hUnprot : ∀ live, pol.protectedByLive live t = false := fun live => by
      simp [pol, reapiRetentionPolicy, reapiProtectedByLive, htKind]
    have hHigher : ∀ v ∈ variants, v.kind = .live → v.ns = t.ns → v.key = t.key →
        pol.evictionPriority t < pol.evictionPriority v := by
      intro v hv hL hN hK
      have hTv := hAllTrust v hv hL hN hK
      simp [pol, reapiRetentionPolicy, htUntrust, hTv]
    exact (Multimap.Retention.untrusted_tombstone_cannot_pin_trusted_key pol recalls touches now
      variants htKind hUnprot hHigher).2 ttl hTtl hExp
  · intro t v htMem htNotRec htKind htTrust hNotSub hvSurv hvKind hNs hKey hvUntrust
    have hLower : pol.evictionPriority v < pol.evictionPriority t := by
      simp [pol, reapiRetentionPolicy, htTrust, hvUntrust]
    exact Multimap.Retention.trusted_tombstone_blocks_cross_tier_resurrection pol recalls touches
      now variants (reapiRetentionPolicy_monotone cas direct parseDir depth resultBytesOf
        blobDigestOf acRetention casRetention sizeOf isTrustedVariant)
      htMem htNotRec htKind hNotSub hvSurv hvKind hNs hKey hLower

end Terrane.Cache.Reapi
