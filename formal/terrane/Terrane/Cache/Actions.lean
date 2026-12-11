import Terrane.Authz
import Terrane.Blake3
import Terrane.Cache.Actions.Key
import Terrane.Cache.Actions.Order
import Terrane.Format.Manifest
import Terrane.Format.Node
import Terrane.Multimap.Core
import Terrane.Multimap.Retention
import Terrane.Provenance.Labels
import Terrane.Provenance.Router
import Terrane.Wal.Segment

/-!
# The unified GitHub Actions cache (WAL + L1 Multimap + Provenance + Compaction Retention)

Serves the GitHub Actions Cache v2 protocol (Twirp `CacheService` + Azure
BlockBlob `comp=block` / `comp=blocklist`) directly over the unified WAL + L1
labeled multimap under `ns = "actions"`, with zero `.terrane/used` side file
and zero blame walk.

## Key layout (`ns = "actions"`)

```text
<64-hex-version>/<escNul(normalizeKey key)>   archive entry (attestedAt = commit timestamp)
```

Because `escNul` preserves and reflects prefixes (`escNul_prefix_iff`),
`restore-keys` run directly via native `Multimap.prefixScan` over L1+L0 and
choose the winner via `Actions.Order.best` using each record's native
`val.attestedAt` timestamp.

## Branch isolation (`Provenance.Labels` + `Provenance.Router`)

Branch scoping is enforced cryptographically by issuer-signed `origin.branch`
labels (`origin_only_from_issuer_root`) and fail-closed selector tiers
(`tier_barrier_blocks_miss_fallback`):

* Baseline jobs select with `baselineSelector baselineBranch`:
  `[origin.branch = baselineBranch, allowFallbackOnMiss = false]`.
* PR jobs select with `prSelector prBranch baselineBranch`:
  `[origin.branch = prBranch, allowFallbackOnMiss = true; origin.branch = baselineBranch, allowFallbackOnMiss = false]`.
* `job_cannot_poison_baseline`: under issuer unforgeability, a PR job whose
  root token never carried `origin.branch = baselineBranch` can NEVER produce
  a variant selected by `baselineSelector baselineBranch`.

## Compaction retention (`actionsRetentionPolicy`)

`actionsRetentionPolicy` integrates directly into `Terrane.Multimap.Retention`
using idle TTL + true LRU byte-quota eviction over `ns = "access"` touches and
`effectiveLastUsed` (`actionsRetention_respects_ttl_and_lru`).
-/

namespace Terrane.Cache.Actions

open Terrane.Ident (ascii)
open Terrane.Provenance (Variant RecallSet isRecalled Selector Tier ScopedLabel)

/-! ## Namespace and content identity -/

/-- Multimap namespace for the unified GitHub Actions cache. -/
def actionsNamespace : Bytes := ascii "actions"

/-- `actionsNamespace` is a valid catalog namespace (`validCatalogNamespace`). -/
theorem actionsNamespace_valid : Wal.validCatalogNamespace actionsNamespace = true := by decide

/-- Domain separation tag for GitHub Actions archive `contentId` digests. -/
def actionsArchiveDomain : Bytes := ascii "terrane-actions-archive-v1"

/-- Domain-separated BLAKE3 digest for a GitHub Actions cache archive. -/
def actionsArchiveContentId (archive : Bytes) : Digest :=
  ⟨Blake3.hash256 (actionsArchiveDomain ++ 0x00 :: archive)⟩

/-! ## Protocol operations and errors -/

/-- One write. -/
inductive Op where
  /-- Bind a completed upload to its `(version, key)`. -/
  | commit (version key : Bytes) (archive : Bytes)
  /-- Remove an entry. -/
  | evict (version key : Bytes)
  deriving DecidableEq, Repr

/-- Why a write is refused. -/
inductive Error where
  /-- The version is not 64 lowercase hexadecimal digits. -/
  | invalidVersion
  /-- The key is empty, longer than 512 bytes, or contains a comma (`,`). -/
  | invalidKey
  /-- The key (case-insensitively) already has an archive for this version. -/
  | alreadyExists
  /-- There is no such entry to remove. -/
  | notFound
  deriving DecidableEq, Repr

/-! ## Unified Catalog State, WAL Micro-Batching, and Multimap Projection -/

/-- Removes `k` from an association list. -/
def eraseKey {α β : Type} [DecidableEq α] (k : α) : List (α × β) → List (α × β)
  | [] => []
  | (k', v') :: rest =>
    if k' = k then eraseKey k rest else (k', v') :: eraseKey k rest

theorem lookup_eraseKey {α β : Type} [DecidableEq α] [BEq α] [LawfulBEq α]
    (k q : α) (xs : List (α × β)) :
    (eraseKey k xs).lookup q = if q = k then none else xs.lookup q := by
  induction xs with
  | nil => simp [eraseKey, List.lookup]
  | cons p rest ih =>
    obtain ⟨k', v'⟩ := p
    simp only [eraseKey]
    by_cases hk : k' = k
    · subst hk
      simp only [↓reduceIte, ih]
      by_cases hq : q = k'
      · subst hq; simp
      · have hB : (q == k') = false := beq_false_of_ne hq
        simp [List.lookup, hq, hB]
    · simp only [hk, ↓reduceIte, List.lookup]
      by_cases hq' : q = k'
      · subst hq'
        have hNe : q ≠ k := hk
        simp [hNe]
      · have hBq' : (q == k') = false := beq_false_of_ne hq'
        simp only [hBq']
        exact ih

theorem nodup_keys_eraseKey {α β : Type} [DecidableEq α] (k : α) {xs : List (α × β)}
    (hNd : (xs.map Prod.fst).Nodup) : ((eraseKey k xs).map Prod.fst).Nodup := by
  induction xs with
  | nil => simp [eraseKey]
  | cons p rest ih =>
    obtain ⟨k', v'⟩ := p
    simp only [List.map_cons, List.nodup_cons] at hNd
    simp only [eraseKey]
    split
    · exact ih hNd.2
    · simp only [List.map_cons, List.nodup_cons]
      refine ⟨?_, ih hNd.2⟩
      intro hIn
      have hSub : k' ∈ (eraseKey k rest).map Prod.fst → k' ∈ rest.map Prod.fst := by
        clear hNd ih hIn
        induction rest with
        | nil => intro ha; simp [eraseKey] at ha
        | cons q qs ih2 =>
          intro ha
          simp only [eraseKey] at ha
          split at ha
          · exact List.mem_cons_of_mem _ (ih2 ha)
          · simp only [List.map_cons, List.mem_cons] at ha ⊢
            rcases ha with rfl | hTl
            · exact .inl rfl
            · exact .inr (ih2 hTl)
      exact hNd.1 (hSub hIn)

/-- Per-entry provenance attribution for a GitHub Actions cache record in `ns = "actions"`. -/
structure ActionsAttribution where
  writerTokenId : Digest := Wal.genesisHash
  originClaims : List Multimap.Label := []
  deriving DecidableEq, Repr

/-- Unified GitHub Actions cache state over `ns = "actions"` + `Wal.MicroBatch`. -/
structure CatalogState where
  /-- Disclosure domain governing canonical WAL hashing and `variantId` derivation. -/
  domain : Domains.Domain := .public
  /-- Committed entries keyed by `(version, normalizedKey)` with `(archive, attestedAt)`. -/
  entries : List ((Bytes × Bytes) × (Bytes × Nat)) := []
  /-- Per-`(version, normalizedKey)` provenance attribution (`writerTokenId`, `originClaims`). -/
  attributions : List ((Bytes × Bytes) × ActionsAttribution) := []
  /-- Active recall/quarantine set enforced fail-closed across all Actions read endpoints. -/
  recalls : Provenance.RecallSet := ⟨[]⟩
  /-- Pending WAL micro-batch staging `ns = "actions"` entries. -/
  batch : Wal.MicroBatch := Wal.MicroBatch.empty 256 65536
  deriving DecidableEq, Repr

/-- Empty GitHub Actions cache state. -/
def CatalogState.empty : CatalogState := {}

/-- Looks up the per-key provenance attribution for `(version, normKey)`. -/
def CatalogState.attrOf (st : CatalogState) (version normKey : Bytes) : ActionsAttribution :=
  (st.attributions.lookup (version, normKey)).getD {}

/-- Canonical CBOR `Format.Layout` for `ns = "actions"` archive `metadata`:
`[contentValue contentRef]`, pointing directly to the `TRNPACK` chunk or
chunked manifest storing the Actions cache archive bytes. -/
def actionsMetaLayout : Format.Layout ContentRef where
  toValue ref := .array [Format.Node.contentValue ref]
  fromValue
    | .array [refV] => Format.Node.readContent refV
    | _ => none

/-- `actionsMetaLayout` is exact. -/
theorem actionsMetaLayout_exact : actionsMetaLayout.Exact := by
  intro v ref h
  unfold actionsMetaLayout at h
  dsimp only at h
  split at h
  · rename_i refV
    simp [actionsMetaLayout, Format.Node.contentValue_of_readContent refV ref h]
  · cases h

/-- Builds one `Wal.WalEntry` in `ns = "actions"`, encoding the archive's
`TRNPACK` `ContentRef` via `actionsMetaLayout` so catalog GC pins every live
Actions archive object. -/
def mkActionsWalEntry (version normKey archive : Bytes) (attestedAt : Nat) : Wal.WalEntry where
  ns := actionsNamespace
  key := actionsKey version normKey
  contentId := actionsArchiveContentId archive
  metadata := actionsMetaLayout.encode (Format.Manifest.store archive).1
  attestedAt := attestedAt

/-- Builds one canonical `Multimap.Record` in `ns = "actions"` matching
`Multimap.recordOfAttributed` (`Wal.computeVariantId`, `Wal.computeUnsignedPayloadHash`,
real `writerTokenId`, canonicalized `originClaims`, `actionsMetaLayout`-encoded
`ContentRef` metadata, and per-entry `attestedAt`). -/
def mkActionsRecord (domain : Domains.Domain) (version normKey archive : Bytes)
    (attestedAt : Nat) (attr : ActionsAttribution := {}) : Multimap.Record :=
  let e := mkActionsWalEntry version normKey archive attestedAt
  let vid := Wal.computeVariantId domain attr.writerTokenId e
  let uph := Wal.computeUnsignedPayloadHash domain e
  { rkey := ⟨actionsNamespace, e.key, vid⟩
    val := {
      contentId := e.contentId
      unsignedPayloadHash := uph
      writerTokenId := attr.writerTokenId
      metadata := e.metadata
      originClaims := Multimap.sortLabels attr.originClaims
      attestedAt := attestedAt
    } }

/-- Projects a canonical `ns = "actions"` `Multimap.Record` to its
`Provenance.Variant` for `Provenance.isRecalled` filtering. -/
def actionsRecordToVariant (rec : Multimap.Record) : Provenance.Variant where
  ns := rec.rkey.ns
  key := rec.rkey.key
  variantId := rec.rkey.variantId
  contentId := rec.val.contentId
  unsignedPayloadHash := rec.val.unsignedPayloadHash
  writerTokenId := rec.val.writerTokenId
  rawSignature := []
  labels := rec.val.originClaims.map fun l => ⟨.origin, l.1, l.2⟩
  attestedAt := rec.val.attestedAt
  metadata := rec.val.metadata
  kind := rec.val.kind

/-- Whether an Actions multimap record is recalled under `st.recalls`. -/
def isActionsRecordRecalled (st : CatalogState) (rec : Multimap.Record) : Bool :=
  Provenance.isRecalled st.recalls (actionsRecordToVariant rec)

/-- Projects `CatalogState` to its canonical L1+L0 `Multimap.Multimap` in `ns = "actions"`. -/
def CatalogState.toMultimap (st : CatalogState) : Multimap.Multimap :=
  Multimap.normalize (st.entries.map fun ((v, k), (arch, ts)) =>
    mkActionsRecord st.domain v k arch ts (st.attrOf v k))

/-- `toMultimap` ALWAYS produces a `Multimap.Canonical` multimap. -/
theorem toMultimap_canonical (st : CatalogState) : Multimap.Canonical st.toMultimap :=
  Multimap.normalize_canonical _

/-- Reads the archive and `attestedAt` timestamp for `(version, normalizeKey key)`. -/
def CatalogState.getEntry (st : CatalogState) (version key : Bytes) : Option (Bytes × Nat) :=
  st.entries.lookup (version, normalizeKey key)

/-- Reads just the archive bytes for `(version, normalizeKey key)`. -/
def CatalogState.getArchive (st : CatalogState) (version key : Bytes) : Option Bytes :=
  (st.getEntry version key).map Prod.fst

/-- Reads the native `attestedAt` stamp for `(version, key)` (`0` when absent). -/
def CatalogState.stampOf (st : CatalogState) (version key : Bytes) : Nat :=
  match st.entries.lookup (version, key) with
  | some (_, ts) => ts
  | none => 0

/-- Soundness invariant: unique `(version, normKey)` keys, every stored version
is a valid 64-hex hash, and every stored key is valid and normalized. -/
structure Sound (st : CatalogState) : Prop where
  entriesNodup : (st.entries.map Prod.fst).Nodup
  entriesValid : ∀ v k arch ts, st.entries.lookup (v, k) = some (arch, ts) →
    validHash v = true ∧ validKey k = true ∧ normalizeKey k = k

theorem empty_sound : Sound CatalogState.empty where
  entriesNodup := List.nodup_nil
  entriesValid _ _ _ _ h := by cases h

/-- Write-once commit of `(version, key, archive)` at `attestedAt`, recording
its provenance attribution and staging a `Wal.WalEntry` in `ns = "actions"`
into `st.batch`. -/
def commit (version key archive : Bytes) (attestedAt : Nat) (st : CatalogState)
    (writerTokenId : Digest := Wal.genesisHash)
    (originClaims : List Multimap.Label := []) :
    Except Error CatalogState :=
  if validHash version then
    if validKey key then
      let norm := normalizeKey key
      match st.entries.lookup (version, norm) with
      | some _ => .error .alreadyExists
      | none =>
        let entry := mkActionsWalEntry version norm archive attestedAt
        let attr : ActionsAttribution := ⟨writerTokenId, Multimap.sortLabels originClaims⟩
        .ok { st with
          entries := ((version, norm), (archive, attestedAt)) :: st.entries
          attributions := ((version, norm), attr) :: st.attributions
          batch := st.batch.stageEntry entry
        }
    else .error .invalidKey
  else .error .invalidVersion

/-- Builds one `EntryKind.tombstone` `Wal.WalEntry` in `ns = "actions"`. -/
def mkActionsTombstoneEntry (version normKey : Bytes) (attestedAt : Nat) : Wal.WalEntry where
  ns := actionsNamespace
  key := actionsKey version normKey
  contentId := Wal.genesisHash
  metadata := []
  attestedAt := attestedAt
  kind := .tombstone

/-- Removes an existing entry `(version, normalizeKey key)` and stages an
`EntryKind.tombstone` WAL entry into `st.batch` at `attestedAt`. -/
def evict (version key : Bytes) (st : CatalogState) (attestedAt : Nat := 0) :
    Except Error CatalogState :=
  let norm := normalizeKey key
  match st.entries.lookup (version, norm) with
  | some _ =>
    let tomb := mkActionsTombstoneEntry version norm attestedAt
    .ok { st with
      entries := eraseKey (version, norm) st.entries
      attributions := eraseKey (version, norm) st.attributions
      batch := st.batch.stageEntry tomb
    }
  | none => .error .notFound

/-- Applies an `Op` at timestamp `attestedAt`, threading optional caller
`writerTokenId` and `originClaims` into `commit`. -/
def apply (op : Op) (attestedAt : Nat) (st : CatalogState)
    (writerTokenId : Digest := Wal.genesisHash)
    (originClaims : List Multimap.Label := []) : Except Error CatalogState :=
  match op with
  | .commit version key archive => commit version key archive attestedAt st writerTokenId originClaims
  | .evict version key => evict version key st attestedAt

theorem commit_preserves_sound {version key archive : Bytes} {ts : Nat} {st st' : CatalogState}
    {writerTokenId : Digest} {originClaims : List Multimap.Label}
    (hs : Sound st)
    (hCom : commit version key archive ts st writerTokenId originClaims = .ok st') : Sound st' := by
  unfold commit at hCom
  dsimp only at hCom
  split at hCom
  · rename_i hV
    split at hCom
    · rename_i hK
      cases hLk : st.entries.lookup (version, normalizeKey key) with
      | some _ => rw [hLk] at hCom; cases hCom
      | none =>
        rw [hLk] at hCom; cases hCom
        refine {
          entriesNodup := ?_
          entriesValid := fun v k arch t hIn => ?_
        }
        · simp only [List.map_cons, List.nodup_cons]
          refine ⟨?_, hs.entriesNodup⟩
          intro hMem
          obtain ⟨⟨p, val⟩, hPin, hEq⟩ := List.mem_map.mp hMem
          dsimp only at hEq
          subst hEq
          have hSome : st.entries.lookup (version, normalizeKey key) = some val := by
            have aux : ∀ (xs : List ((Bytes × Bytes) × (Bytes × Nat))),
                (xs.map Prod.fst).Nodup → ((version, normalizeKey key), val) ∈ xs →
                xs.lookup (version, normalizeKey key) = some val := by
              intro xs hNd hM
              induction xs with
              | nil => cases hM
              | cons hd tl ih =>
                simp only [List.map_cons, List.nodup_cons] at hNd
                rcases List.mem_cons.mp hM with rfl | hTl
                · simp [List.lookup]
                · by_cases hEqHd : (version, normalizeKey key) = hd.1
                  · exfalso
                    exact hNd.1 (hEqHd ▸ List.mem_map_of_mem (f := Prod.fst) hTl)
                  · have hB : ((version, normalizeKey key) == hd.1) = false := beq_false_of_ne hEqHd
                    simp only [List.lookup, hB]
                    exact ih hNd.2 hTl
            exact aux st.entries hs.entriesNodup hPin
          rw [hLk] at hSome; cases hSome
        · simp only [List.lookup] at hIn
          by_cases hEq : (v, k) = (version, normalizeKey key)
          · cases hEq
            simp only [beq_self_eq_true, Option.some.injEq] at hIn
            exact ⟨hV, by rwa [validKey_normalizeKey], normalizeKey_idempotent key⟩
          · have hB : ((v, k) == (version, normalizeKey key)) = false := beq_false_of_ne hEq
            simp only [hB] at hIn
            exact hs.entriesValid v k arch t hIn
    · cases hCom
  · cases hCom

theorem evict_preserves_sound {version key : Bytes} {st st' : CatalogState}
    (hs : Sound st) (hEv : evict version key st = .ok st') : Sound st' := by
  unfold evict at hEv
  dsimp only at hEv
  cases hLk : st.entries.lookup (version, normalizeKey key) with
  | none => rw [hLk] at hEv; cases hEv
  | some _ =>
    rw [hLk] at hEv; cases hEv
    refine {
      entriesNodup := by dsimp only; exact nodup_keys_eraseKey _ hs.entriesNodup
      entriesValid := fun v k arch t hIn => by
        dsimp only at hIn
        rw [lookup_eraseKey] at hIn
        split at hIn
        · cases hIn
        · exact hs.entriesValid v k arch t hIn
    }

/-- **Write-Once Semantics (`commit_first_wins`):**
The first commit of a key decides its content, and any second commit for the
same version and case-insensitively equal key is refused with `.alreadyExists`. -/
theorem commit_first_wins {version key key₂ archive second : Bytes} {ts ts₂ : Nat}
    {st st' : CatalogState} {w₁ w₂ : Digest} {c₁ c₂ : List Multimap.Label}
    (hCom : commit version key archive ts st w₁ c₁ = .ok st')
    (sameKey : normalizeKey key₂ = normalizeKey key) :
    st'.getArchive version key = some archive ∧
      commit version key₂ second ts₂ st' w₂ c₂ = .error .alreadyExists := by
  unfold commit at hCom
  dsimp only at hCom
  split at hCom
  · rename_i hV
    split at hCom
    · rename_i hK
      have hK₂ : validKey key₂ = true := by
        rw [← validKey_normalizeKey, sameKey, validKey_normalizeKey]; exact hK
      cases hLk : st.entries.lookup (version, normalizeKey key) with
      | some _ => rw [hLk] at hCom; cases hCom
      | none =>
        rw [hLk] at hCom; cases hCom
        refine ⟨by simp [CatalogState.getArchive, CatalogState.getEntry, List.lookup], ?_⟩
        simp [commit, hV, hK₂, sameKey, List.lookup]
    · cases hCom
  · cases hCom

/-- **Entry Stability (`entry_stable`):**
An entry changes only by its own eviction. -/
theorem entry_stable {op : Op} {ts : Nat} {st st' : CatalogState} {version key archive : Bytes}
    {writerTokenId : Digest} {originClaims : List Multimap.Label}
    (hNorm : normalizeKey key = key)
    (present : st.getArchive version key = some archive)
    (stepped : apply op ts st writerTokenId originClaims = .ok st')
    (kept : ∀ k, normalizeKey k = key → op ≠ .evict version k) :
    st'.getArchive version key = some archive := by
  cases op with
  | commit v k other =>
    unfold apply commit at stepped
    dsimp only at stepped
    split at stepped
    · split at stepped
      · cases hLk : st.entries.lookup (v, normalizeKey k) with
        | some _ => rw [hLk] at stepped; cases stepped
        | none =>
          rw [hLk] at stepped; cases stepped
          have hNe : (version, normalizeKey key) ≠ (v, normalizeKey k) := by
            intro hEq
            have h1 := (Prod.mk.inj hEq).1
            have h2 := (Prod.mk.inj hEq).2
            simp only [CatalogState.getArchive, CatalogState.getEntry, h1, h2, hLk] at present
            cases present
          have hB : ((version, normalizeKey key) == (v, normalizeKey k)) = false := beq_false_of_ne hNe
          simpa [CatalogState.getArchive, CatalogState.getEntry, List.lookup, hB] using present
      · cases stepped
    · cases stepped
  | evict v k =>
    unfold apply evict at stepped
    dsimp only at stepped
    cases hLk : st.entries.lookup (v, normalizeKey k) with
    | none => rw [hLk] at stepped; cases stepped
    | some _ =>
      rw [hLk] at stepped; cases stepped
      have hNe : (version, normalizeKey key) ≠ (v, normalizeKey k) := by
        intro hEq
        have h1 := (Prod.mk.inj hEq).1
        have h2 := (Prod.mk.inj hEq).2
        exact kept k (h2.symm.trans hNorm) (by rw [h1])
      simp only [CatalogState.getArchive, CatalogState.getEntry] at present ⊢
      rw [lookup_eraseKey]
      simp [hNe, present]

/-! ## Block-addressed staging (Actions Cache v2 / Azure BlockBlob) -/

/-- An upload in progress (Actions Cache v2 / Azure BlockBlob model): the
version and key it was reserved for, and the staged blocks (`blockId → bytes`,
newest write first). -/
structure Upload where
  /-- The version the upload was reserved under. -/
  version : Bytes
  /-- The key the upload was reserved for. -/
  key : Bytes
  /-- Staged blocks as `(blockId, data)` pairs, newest write first. -/
  blocks : List (Bytes × Bytes)
  deriving DecidableEq, Repr

/-- Opens an upload. Refused when the names are invalid or the normalized key
already exists. -/
def reserve (st : CatalogState) (version key : Bytes) : Except Error Upload :=
  if validHash version then
    if validKey key then
      match st.entries.lookup (version, normalizeKey key) with
      | some _ => .error .alreadyExists
      | none => .ok ⟨version, key, []⟩
    else .error .invalidKey
  else .error .invalidVersion

/-- Stages a block (`comp=block`) under `blockId` (last write wins). -/
def Upload.stageBlock (upload : Upload) (blockId data : Bytes) : Upload :=
  { upload with blocks := (blockId, data) :: upload.blocks }

/-- Stages a list of `(blockId, data)` pairs in order. -/
def Upload.stageAll (upload : Upload) (staged : List (Bytes × Bytes)) : Upload :=
  staged.foldl (fun u pair => u.stageBlock pair.1 pair.2) upload

/-- Assembles blocks in the caller's specified `blockList` order (`comp=blocklist`).
Returns `none` if any listed `blockId` is missing. -/
def assembleBlocks (blocks : List (Bytes × Bytes)) : List Bytes → Option Bytes
  | [] => some []
  | blockId :: rest =>
    match blocks.lookup blockId, assembleBlocks blocks rest with
    | some data, some tail => some (data ++ tail)
    | _, _ => none

/-- Assembles staged blocks in `blockList` order. -/
def Upload.assemble (upload : Upload) (blockList : List Bytes) : Option Bytes :=
  assembleBlocks upload.blocks blockList

/-- Completes a block-staged upload (`comp=blocklist` + `FinalizeCacheEntryUpload`). -/
def Upload.commitBlocks (upload : Upload) (blockList : List Bytes) : Option Op :=
  (upload.assemble blockList).map fun archive => .commit upload.version upload.key archive

/-- Completes a block-staged upload and verifies declared byte size. -/
def Upload.commitBlocksSized (upload : Upload) (blockList : List Bytes) (size : Nat) : Option Op :=
  (upload.assemble blockList).bind fun archive =>
    if archive.length = size then some (.commit upload.version upload.key archive) else none

theorem stageBlock_last_wins (upload : Upload) (blockId data₁ data₂ : Bytes) :
    ((upload.stageBlock blockId data₁).stageBlock blockId data₂).blocks.lookup blockId = some data₂ := by
  simp [Upload.stageBlock]

theorem assembleBlocks_congr {b₁ b₂ : List (Bytes × Bytes)}
    (eq : ∀ id, b₁.lookup id = b₂.lookup id) :
    ∀ blockList : List Bytes, assembleBlocks b₁ blockList = assembleBlocks b₂ blockList
  | [] => rfl
  | id :: rest => by simp [assembleBlocks, eq id, assembleBlocks_congr eq rest]

theorem stageBlock_comm (upload : Upload) {id₁ id₂ : Bytes} (diff : id₁ ≠ id₂)
    (data₁ data₂ : Bytes) (blockList : List Bytes) :
    ((upload.stageBlock id₁ data₁).stageBlock id₂ data₂).commitBlocks blockList =
      ((upload.stageBlock id₂ data₂).stageBlock id₁ data₁).commitBlocks blockList := by
  have sameLookup : ∀ id,
      ((upload.stageBlock id₁ data₁).stageBlock id₂ data₂).blocks.lookup id =
        ((upload.stageBlock id₂ data₂).stageBlock id₁ data₁).blocks.lookup id := by
    intro id
    simp only [Upload.stageBlock, List.lookup]
    by_cases h₁ : id == id₁ <;> by_cases h₂ : id == id₂
    · simp only [beq_iff_eq] at h₁ h₂
      exact absurd (h₁.symm.trans h₂) diff
    · simp [h₁, h₂]
    · simp [h₁, h₂]
    · simp [h₁, h₂]
  simp only [Upload.commitBlocks, Upload.assemble, assembleBlocks_congr sameLookup blockList]
  rfl

theorem lookup_perm {l₁ l₂ : List (Bytes × Bytes)} (nodup : (l₁.map Prod.fst).Nodup)
    (perm : l₁.Perm l₂) (key : Bytes) : l₁.lookup key = l₂.lookup key := by
  induction perm with
  | nil => rfl
  | cons head _ ih =>
    simp only [List.map_cons, List.nodup_cons] at nodup
    simp only [List.lookup]
    split
    · rfl
    · exact ih nodup.2
  | swap x y rest =>
    simp only [List.map_cons, List.nodup_cons, List.mem_cons, not_or] at nodup
    have ne : y.1 ≠ x.1 := nodup.1.1
    simp only [List.lookup]
    by_cases hx : key == x.1 <;> by_cases hy : key == y.1
    · simp only [beq_iff_eq] at hx hy
      exact absurd (hy.symm.trans hx) ne
    · simp [hx, hy]
    · simp [hx, hy]
    · simp [hx, hy]
  | trans p₁ p₂ ih₁ ih₂ =>
    have nodupMid : (List.map Prod.fst _).Nodup := (p₁.map Prod.fst).nodup_iff.mp nodup
    exact (ih₁ nodup).trans (ih₂ nodupMid)

theorem stageAll_spec (upload : Upload) (staged : List (Bytes × Bytes)) :
    (upload.stageAll staged).version = upload.version ∧
      (upload.stageAll staged).key = upload.key ∧
      (upload.stageAll staged).blocks = staged.reverse ++ upload.blocks := by
  unfold Upload.stageAll
  induction staged generalizing upload with
  | nil => simp
  | cons pair rest ih =>
    simp only [List.foldl_cons, List.reverse_cons, List.append_assoc, List.singleton_append]
    exact ih (upload.stageBlock pair.1 pair.2)

theorem lookup_append (l₁ l₂ : List (Bytes × Bytes)) (key : Bytes) :
    (l₁ ++ l₂).lookup key = (l₁.lookup key).or (l₂.lookup key) := by
  induction l₁ with
  | nil => rfl
  | cons pair rest ih =>
    simp only [List.cons_append, List.lookup]
    split
    · rfl
    · exact ih

theorem stageAll_perm (upload : Upload) {staged₁ staged₂ : List (Bytes × Bytes)}
    (nodup : (staged₁.map Prod.fst).Nodup) (perm : staged₁.Perm staged₂)
    (blockList : List Bytes) :
    (upload.stageAll staged₁).commitBlocks blockList =
      (upload.stageAll staged₂).commitBlocks blockList := by
  obtain ⟨v₁, k₁, b₁⟩ := stageAll_spec upload staged₁
  obtain ⟨v₂, k₂, b₂⟩ := stageAll_spec upload staged₂
  have sameLookup : ∀ id,
      (upload.stageAll staged₁).blocks.lookup id = (upload.stageAll staged₂).blocks.lookup id := by
    intro id
    rw [b₁, b₂, lookup_append, lookup_append]
    have revPerm : staged₁.reverse.Perm staged₂.reverse :=
      (List.reverse_perm staged₁).trans (perm.trans (List.reverse_perm staged₂).symm)
    have revNodup : (staged₁.reverse.map Prod.fst).Nodup :=
      ((List.reverse_perm staged₁).map Prod.fst).nodup_iff.mpr nodup
    rw [lookup_perm revNodup revPerm id]
  simp only [Upload.commitBlocks, Upload.assemble, v₁, v₂, k₁, k₂,
    assembleBlocks_congr sameLookup blockList]

theorem commitBlocks_missing (upload : Upload) {blockList : List Bytes} {missing : Bytes}
    (listed : missing ∈ blockList) (absent : upload.blocks.lookup missing = none) :
    upload.commitBlocks blockList = none := by
  have fail : assembleBlocks upload.blocks blockList = none := by
    induction blockList with
    | nil => cases listed
    | cons id rest ih =>
      rcases List.mem_cons.mp listed with rfl | inRest
      · simp [assembleBlocks, absent]
      · simp [assembleBlocks, ih inRest]
  simp [Upload.commitBlocks, Upload.assemble, fail]

theorem commitBlocks_write_once {upload : Upload} {blockList : List Bytes} {op : Op}
    {ts ts₂ : Nat} {st st' : CatalogState}
    (committed : upload.commitBlocks blockList = some op)
    (stepped : apply op ts st = .ok st') {key₂ : Bytes}
    (sameKey : normalizeKey key₂ = normalizeKey upload.key) (second : Bytes) :
    ∃ archive, upload.assemble blockList = some archive ∧
      st'.getArchive upload.version upload.key = some archive ∧
      commit upload.version key₂ second ts₂ st' = .error .alreadyExists := by
  simp only [Upload.commitBlocks, Option.map_eq_some_iff] at committed
  obtain ⟨archive, assembled, rfl⟩ := committed
  exact ⟨archive, assembled, commit_first_wins stepped sameKey⟩

/-! ## Native `Multimap.prefixScan` Lookup & Restore-Keys -/

/-- Looks up a non-recalled entry `(version, normKey)`, returning `none` if
absent or recalled under `st.recalls`. -/
def liveEntry (st : CatalogState) (version normKey : Bytes) : Option (Bytes × Nat) :=
  (st.entries.lookup (version, normKey)).bind fun (arch, ts) =>
    let record := mkActionsRecord st.domain version normKey arch ts (st.attrOf version normKey)
    if isActionsRecordRecalled st record then none else some (arch, ts)

/-- Scans all non-recalled normalized keys under `version` matching non-empty
restore prefix `stem` directly via native `Multimap.prefixScan` on
`st.toMultimap` (`ns = "actions"`, prefix
`version ++ "/" ++ escNul (normalizeKey stem)`). -/
def scanRestoreCandidates (st : CatalogState) (version stem : Bytes) : List (Bytes × Nat) :=
  if !validHash version || stem.isEmpty then []
  else
    let scanned := Multimap.prefixScan st.toMultimap actionsNamespace (actionsRestorePrefix version stem)
    scanned.filterMap fun rec =>
      if rec.val.kind != .live || isActionsRecordRecalled st rec then none
      else
        match decodeActionsKey rec.rkey.key with
        | some (v, k) => if v == version then some (k, rec.val.attestedAt) else none
        | none => none

/-- Selects the winning non-recalled candidate for a single restore-key stem
using native `val.attestedAt` timestamps and `Actions.Order.best`. -/
def restoreOne (st : CatalogState) (version stem : Bytes) : Option Bytes :=
  let cands := scanRestoreCandidates st version stem
  best (fun k => (cands.lookup k).getD 0) (cands.map Prod.fst)

/-- Selects the matched non-recalled normalized key for `(version, key, restoreKeys)`:
* invalid primary `key` immediately returns `none`,
* non-recalled exact match on `(version, normalizeKey key)` always wins,
* otherwise tries each restore key in order via `Multimap.prefixScan` + `best`. -/
def matchKey (st : CatalogState) (version key : Bytes) (restoreKeys : List Bytes) : Option Bytes :=
  if !validHash version || !validKey key then none
  else if (liveEntry st version (normalizeKey key)).isSome then some (normalizeKey key)
  else restoreKeys.findSome? fun stem => restoreOne st version stem

/-- Full Actions cache lookup returning `(matchedNormalizedKey, archive)`,
enforcing `st.recalls` fail-closed across both exact and restore-key hits. -/
def lookup (st : CatalogState) (version key : Bytes) (restoreKeys : List Bytes) :
    Option (Bytes × Bytes) :=
  (matchKey st version key restoreKeys).bind fun found =>
    (liveEntry st version found).map fun (arch, _) => (found, arch)

private theorem mem_insert_fresh_actions {x : Multimap.Record} {m : Multimap.Multimap}
    (hClaims : Multimap.sortLabels x.val.originClaims = x.val.originClaims)
    (hFresh : ∀ y ∈ m, y.rkey ≠ x.rkey) :
    ∀ r, r ∈ Multimap.insert x m ↔ r = x ∨ r ∈ m := by
  have hEqX : Multimap.Record.mk x.rkey
      { x.val with originClaims := Multimap.sortLabels x.val.originClaims } = x := by
    cases x with
    | mk rk v =>
      cases v with
      | mk cid uph wtid md oc att kind =>
        dsimp only at hClaims ⊢
        rw [hClaims]
  induction m with
  | nil => intro r; simp [Multimap.insert, hEqX]
  | cons hd tl ih =>
    intro r
    have hNeHd : hd.rkey ≠ x.rkey := hFresh hd List.mem_cons_self
    have hFreshTl : ∀ y ∈ tl, y.rkey ≠ x.rkey := fun y hy => hFresh y (List.mem_cons_of_mem _ hy)
    unfold Multimap.insert
    split
    · simp only [hEqX, List.mem_cons]
    · rename_i hNotLt
      split
      · simp only [List.mem_cons, ih hFreshTl r]
        constructor
        · rintro (rfl | rfl | hTl)
          · exact .inr (.inl rfl)
          · exact .inl rfl
          · exact .inr (.inr hTl)
        · rintro (rfl | rfl | hTl)
          · exact .inr (.inl rfl)
          · exact .inl rfl
          · exact .inr (.inr hTl)
      · rename_i hNotGt
        exfalso
        rcases Multimap.RecordKey.lt_trichotomy x.rkey hd.rkey with h1 | h2 | h3
        · exact hNotLt h1
        · exact hNeHd h2.symm
        · exact hNotGt h3

private theorem mem_normalize_fresh_actions {xs : List Multimap.Record}
    (hClaims : ∀ x ∈ xs, Multimap.sortLabels x.val.originClaims = x.val.originClaims)
    (hUniq : (xs.map Multimap.Record.rkey).Nodup) :
    ∀ r, r ∈ Multimap.normalize xs ↔ r ∈ xs := by
  have step : ∀ (ys : List Multimap.Record) (acc : Multimap.Multimap),
      (∀ x ∈ ys, Multimap.sortLabels x.val.originClaims = x.val.originClaims) →
      (ys.map Multimap.Record.rkey).Nodup →
      (∀ x ∈ ys, ∀ y ∈ acc, y.rkey ≠ x.rkey) →
      ∀ r, r ∈ ys.foldl (fun m x => Multimap.insert x m) acc ↔ r ∈ ys ∨ r ∈ acc := by
    intro ys
    induction ys with
    | nil => intro acc _ _ _ r; simp
    | cons x tl ih =>
      intro acc hCl hNd hDisj r
      simp only [List.map_cons, List.nodup_cons] at hNd
      simp only [List.foldl_cons]
      have hIns := mem_insert_fresh_actions (hCl x List.mem_cons_self) (hDisj x List.mem_cons_self)
      have hDisj' : ∀ a ∈ tl, ∀ y ∈ Multimap.insert x acc, y.rkey ≠ a.rkey := by
        intro a ha y hy
        rcases (hIns y).mp hy with rfl | hyAcc
        · intro hEq
          exact hNd.1 (hEq ▸ List.mem_map_of_mem (f := Multimap.Record.rkey) ha)
        · exact hDisj a (List.mem_cons_of_mem _ ha) y hyAcc
      rw [ih (Multimap.insert x acc) (fun a ha => hCl a (List.mem_cons_of_mem _ ha)) hNd.2 hDisj' r, hIns r]
      simp only [List.mem_cons]
      constructor
      · rintro (hTl | rfl | hAcc)
        · exact .inl (.inr hTl)
        · exact .inl (.inl rfl)
        · exact .inr hAcc
      · rintro ((rfl | hTl) | hAcc)
        · exact .inr (.inl rfl)
        · exact .inl hTl
        · exact .inr (.inr hAcc)
  intro r
  unfold Multimap.normalize
  rw [step xs [] hClaims hUniq (fun _ _ _ h => by cases h) r]
  simp

private theorem lookup_mem_iff_actions {α β : Type} [DecidableEq α] [BEq α] [LawfulBEq α]
    {xs : List (α × β)} (hNd : (xs.map Prod.fst).Nodup) (k : α) (v : β) :
    xs.lookup k = some v ↔ (k, v) ∈ xs := by
  induction xs with
  | nil => simp [List.lookup]
  | cons p rest ih =>
    obtain ⟨k', v'⟩ := p
    simp only [List.map_cons, List.nodup_cons] at hNd
    by_cases hEq : k = k'
    · subst hEq
      simp only [List.lookup, beq_self_eq_true, Option.some.injEq, List.mem_cons, Prod.mk.injEq,
        true_and]
      constructor
      · intro hv; exact .inl hv.symm
      · rintro (rfl | hIn)
        · rfl
        · exact absurd (List.mem_map_of_mem (f := Prod.fst) hIn) hNd.1
    · have hB : (k == k') = false := beq_false_of_ne hEq
      simp only [List.lookup, hB, List.mem_cons, Prod.mk.injEq]
      rw [ih hNd.2]
      constructor
      · intro h; exact .inr h
      · rintro (⟨h1, _⟩ | h2)
        · exact absurd h1 hEq
        · exact h2

private theorem mem_toMultimap_iff (st : CatalogState) (hs : Sound st) (rec : Multimap.Record) :
    rec ∈ st.toMultimap ↔
      ∃ v k arch ts, st.entries.lookup (v, k) = some (arch, ts) ∧
        rec = mkActionsRecord st.domain v k arch ts (st.attrOf v k) := by
  let raw := st.entries.map fun ((v, k), (arch, ts)) =>
    mkActionsRecord st.domain v k arch ts (st.attrOf v k)
  have hClaims : ∀ x ∈ raw, Multimap.sortLabels x.val.originClaims = x.val.originClaims := by
    intro x hx
    obtain ⟨_, _, rfl⟩ := List.mem_map.mp hx
    exact Multimap.sortLabels_idem _
  have hUniq : (raw.map Multimap.Record.rkey).Nodup := by
    have hNodupEntries : st.entries.Nodup := by
      have aux : ∀ {α β : Type} (xs : List (α × β)), (xs.map Prod.fst).Nodup → xs.Nodup := by
        intro α β xs h
        induction xs with
        | nil => exact List.nodup_nil
        | cons x rest ih =>
          simp only [List.map_cons, List.nodup_cons] at h
          exact List.nodup_cons.mpr ⟨fun hIn => h.1 (List.mem_map_of_mem (f := Prod.fst) hIn), ih h.2⟩
      exact aux st.entries hs.entriesNodup
    have hMapInj : ∀ {α β : Type} {f : α → β} {xs : List α}, xs.Nodup →
        (∀ a ∈ xs, ∀ b ∈ xs, f a = f b → a = b) → (xs.map f).Nodup := by
      intro α β f xs hNd hInj
      induction xs with
      | nil => exact List.nodup_nil
      | cons x rest ih =>
        simp only [List.nodup_cons] at hNd
        simp only [List.map_cons, List.nodup_cons, List.mem_map]
        refine ⟨?_, ih hNd.2 (fun a ha b hb => hInj a (List.mem_cons_of_mem _ ha) b (List.mem_cons_of_mem _ hb))⟩
        rintro ⟨y, hy, hEq⟩
        have := hInj y (List.mem_cons_of_mem _ hy) x List.mem_cons_self hEq
        subst this; exact hNd.1 hy
    rw [List.map_map]
    refine hMapInj hNodupEntries fun a ha b hb hEq => ?_
    have hK : actionsKey a.1.1 a.1.2 = actionsKey b.1.1 b.1.2 := congrArg Multimap.RecordKey.key hEq
    have hLkA := (lookup_mem_iff_actions hs.entriesNodup a.1 a.2).mpr ha
    have hLkB := (lookup_mem_iff_actions hs.entriesNodup b.1 b.2).mpr hb
    have hVA := hs.entriesValid a.1.1 a.1.2 a.2.1 a.2.2 hLkA
    have hVB := hs.entriesValid b.1.1 b.1.2 b.2.1 b.2.2 hLkB
    have hPair := actionsKey_injective hVA.1 hVA.2.1 hVB.1 hVB.2.1 hK
    have hKeq : a.1.2 = b.1.2 := by rw [← hVA.2.2, ← hVB.2.2]; exact hPair.2
    have hFst : a.1 = b.1 := Prod.ext hPair.1 hKeq
    rw [hFst, hLkB] at hLkA
    exact Prod.ext hFst (Option.some.inj hLkA).symm
  change rec ∈ Multimap.normalize raw ↔ _
  rw [mem_normalize_fresh_actions hClaims hUniq rec]
  simp only [raw, List.mem_map, Prod.exists]
  constructor
  · rintro ⟨v, k, arch, ts, hIn, rfl⟩
    exact ⟨v, k, arch, ts, (lookup_mem_iff_actions hs.entriesNodup (v, k) (arch, ts)).mpr hIn, rfl⟩
  · rintro ⟨v, k, arch, ts, hLk, rfl⟩
    exact ⟨v, k, arch, ts, (lookup_mem_iff_actions hs.entriesNodup (v, k) (arch, ts)).mp hLk, rfl⟩

private theorem liveEntry_iff {st : CatalogState} {version normKey arch : Bytes} {ts : Nat} :
    liveEntry st version normKey = some (arch, ts) ↔
      st.entries.lookup (version, normKey) = some (arch, ts) ∧
        isActionsRecordRecalled st (mkActionsRecord st.domain version normKey arch ts
          (st.attrOf version normKey)) = false := by
  unfold liveEntry
  cases hLk : st.entries.lookup (version, normKey) with
  | none => simp
  | some pair =>
    simp only [Option.bind_some]
    cases hRec : isActionsRecordRecalled st (mkActionsRecord st.domain version normKey pair.1 pair.2
        (st.attrOf version normKey)) with
    | true =>
      simp only [↓reduceIte, reduceCtorEq, false_iff, not_and]
      intro hEq
      have hP : pair = (arch, ts) := Option.some.inj hEq
      subst hP
      simp [hRec]
    | false =>
      cases pair with
      | mk a t =>
        simp only [Bool.false_eq_true, ↓reduceIte, Option.some.injEq]
        exact ⟨fun hEq => by cases hEq; exact ⟨rfl, hRec⟩, And.left⟩

private theorem scanRestoreCandidates_spec {st : CatalogState} (hs : Sound st)
    {version stem : Bytes} (hv : validHash version = true) (hNe : stem.isEmpty = false) :
    (∀ k ts, (k, ts) ∈ scanRestoreCandidates st version stem ↔
      ∃ arch, liveEntry st version k = some (arch, ts) ∧
        normalizeKey stem <+: normalizeKey k) ∧
    (∀ k, ((scanRestoreCandidates st version stem).lookup k).getD 0 =
      if k ∈ (scanRestoreCandidates st version stem).map Prod.fst then st.stampOf version k else 0) := by
  have hMem : ∀ k ts, (k, ts) ∈ scanRestoreCandidates st version stem ↔
      ∃ arch, liveEntry st version k = some (arch, ts) ∧
        normalizeKey stem <+: normalizeKey k := by
    intro k ts
    unfold scanRestoreCandidates
    simp only [hv, hNe, Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte,
      List.mem_filterMap]
    constructor
    · rintro ⟨rec, hScan, hRes⟩
      have ⟨hInMm, hFilt⟩ := List.mem_filter.mp hScan
      simp only [Bool.and_eq_true, beq_iff_eq] at hFilt
      obtain ⟨v, k', arch, ts', hLk, rfl⟩ := (mem_toMultimap_iff st hs rec).mp hInMm
      have hValid := hs.entriesValid v k' arch ts' hLk
      have hDec := decodeActionsKey_actionsKey hValid.1 hValid.2.1
      rw [hValid.2.2] at hDec
      split at hRes
      · cases hRes
      · rename_i hLiveNotRec
        have hNotRec : isActionsRecordRecalled st (mkActionsRecord st.domain v k' arch ts'
            (st.attrOf v k')) = false := by
          cases hR : isActionsRecordRecalled st (mkActionsRecord st.domain v k' arch ts'
              (st.attrOf v k')) with
          | false => rfl
          | true => exfalso; exact hLiveNotRec (by simp [hR])
        simp only [mkActionsRecord, mkActionsWalEntry, hDec] at hRes hFilt
        split at hRes
        · have hVeq : v = version := beq_iff_eq.mp (by assumption)
          subst hVeq
          simp only [Option.some.injEq, Prod.mk.injEq] at hRes
          obtain ⟨rfl, rfl⟩ := hRes
          have hPre := (Store.bytesPrefix_iff _ _).mp hFilt.2
          have hEscPre : escNul (normalizeKey stem) <+: escNul (normalizeKey k') := by
            obtain ⟨tail, ht⟩ := hPre
            unfold actionsKey actionsRestorePrefix at ht
            have hAssoc : (v ++ [0x2F]) ++ (escNul (normalizeKey stem) ++ tail) =
                (v ++ [0x2F]) ++ escNul (normalizeKey k') := by
              simpa [List.append_assoc, hValid.2.2] using ht.symm
            exact ⟨tail, List.append_cancel_left hAssoc⟩
          exact ⟨arch, liveEntry_iff.mpr ⟨hLk, hNotRec⟩, (escNul_prefix_iff _ _).mpr hEscPre⟩
        · cases hRes
    · rintro ⟨arch, hLive, hPre⟩
      obtain ⟨hLk, hNotRec⟩ := liveEntry_iff.mp hLive
      have hValid := hs.entriesValid version k arch ts hLk
      let r := mkActionsRecord st.domain version k arch ts (st.attrOf version k)
      refine ⟨r, ?_, ?_⟩
      · refine List.mem_filter.mpr ⟨(mem_toMultimap_iff st hs r).mpr ⟨version, k, arch, ts, hLk, rfl⟩, ?_⟩
        simp only [r, mkActionsRecord, mkActionsWalEntry, beq_self_eq_true, Bool.true_and]
        obtain ⟨tail, ht⟩ := (escNul_prefix_iff _ _).mp hPre
        refine (Store.bytesPrefix_iff _ _).mpr ⟨tail, ?_⟩
        simp [actionsRestorePrefix, actionsKey, hValid.2.2, List.append_assoc, ht]
      · have hDec := decodeActionsKey_actionsKey hValid.1 hValid.2.1
        rw [hValid.2.2] at hDec
        have hLiveR : (r.val.kind != .live || isActionsRecordRecalled st r) = false := by
          rw [hNotRec]; rfl
        simp only [hLiveR, Bool.false_eq_true, ↓reduceIte]
        simp [r, mkActionsRecord, mkActionsWalEntry, hDec]
  refine ⟨hMem, fun k => ?_⟩
  by_cases hIn : k ∈ (scanRestoreCandidates st version stem).map Prod.fst
  · simp only [hIn, ↓reduceIte]
    cases hLk : (scanRestoreCandidates st version stem).lookup k with
    | none =>
      exfalso
      obtain ⟨⟨k', ts'⟩, hMemP, hEq⟩ := List.mem_map.mp hIn
      dsimp only at hEq; subst hEq
      have hNotNone : ∀ (xs : List (Bytes × Nat)), (k', ts') ∈ xs → xs.lookup k' ≠ none := by
        intro xs hM
        induction xs with
        | nil => cases hM
        | cons hd tl ih =>
          rcases List.mem_cons.mp hM with rfl | hTl
          · simp [List.lookup]
          · simp only [List.lookup]
            split
            · simp
            · exact ih hTl
      exact hNotNone _ hMemP hLk
    | some ts =>
      have hPairIn : ∀ (xs : List (Bytes × Nat)), xs.lookup k = some ts → (k, ts) ∈ xs := by
        intro xs hL
        induction xs with
        | nil => simp [List.lookup] at hL
        | cons hd tl ih =>
          simp only [List.lookup] at hL
          split at hL
          · rename_i hEq
            simp only [beq_iff_eq] at hEq
            cases hL
            exact hEq ▸ List.mem_cons_self
          · exact List.mem_cons_of_mem _ (ih hL)
      obtain ⟨arch, hLive, _⟩ := (hMem k ts).mp (hPairIn _ hLk)
      have hEnt := (liveEntry_iff.mp hLive).1
      simp [CatalogState.stampOf, hEnt]
  · simp only [hIn, ↓reduceIte]
    cases hLk : (scanRestoreCandidates st version stem).lookup k with
    | none => rfl
    | some ts =>
      exfalso
      have hPairIn : ∀ (xs : List (Bytes × Nat)), xs.lookup k = some ts → (k, ts) ∈ xs := by
        intro xs hL
        induction xs with
        | nil => simp [List.lookup] at hL
        | cons hd tl ih =>
          simp only [List.lookup] at hL
          split at hL
          · rename_i hEq
            simp only [beq_iff_eq] at hEq
            cases hL
            exact hEq ▸ List.mem_cons_self
          · exact List.mem_cons_of_mem _ (ih hL)
      exact hIn (List.mem_map_of_mem (f := Prod.fst) (hPairIn _ hLk))

private theorem restoreOne_eq_best {st : CatalogState} (hs : Sound st)
    {version stem : Bytes} (hv : validHash version = true) (hNe : stem.isEmpty = false) :
    restoreOne st version stem =
      best (st.stampOf version) ((scanRestoreCandidates st version stem).map Prod.fst) := by
  unfold restoreOne
  have hSpec := (scanRestoreCandidates_spec hs hv hNe).2
  have best_congr : ∀ {f g : Bytes → Nat} {xs : List Bytes},
      (∀ x ∈ xs, f x = g x) → best f xs = best g xs := by
    intro f g xs
    induction xs with
    | nil => intro _; rfl
    | cons x rest ih =>
      intro hEq
      have ih' := ih (fun y hy => hEq y (List.mem_cons_of_mem _ hy))
      simp only [best, ih']
      cases hB : best g rest with
      | none => rfl
      | some other =>
        have hO := best_mem hB
        dsimp only
        rw [beats_congr (hEq other (List.mem_cons_of_mem _ hO)) (hEq x List.mem_cons_self)]
  exact best_congr fun x hx => by
    have h := hSpec x
    simp only [hx, ↓reduceIte] at h
    exact h

/-- An invalid primary key always misses (`none`), never falling through to `restoreKeys`. -/
theorem lookup_invalid_key_none (st : CatalogState) (version key : Bytes)
    (restoreKeys : List Bytes) (invalid : validKey key = false) :
    lookup st version key restoreKeys = none := by
  simp [lookup, matchKey, invalid]

/-- An empty restore key `[]` is ignored and cannot match entries as a wildcard. -/
theorem lookup_empty_restore_ignored (st : CatalogState) (version key : Bytes)
    (absent : liveEntry st version (normalizeKey key) = none) :
    lookup st version key [[]] = none := by
  unfold lookup matchKey
  by_cases hOk : (!validHash version || !validKey key) = true
  · simp [hOk]
  · simp [hOk, absent, restoreOne, scanRestoreCandidates, best]

/-- Lookup is case-insensitive on both the primary key and all restore keys. -/
theorem lookup_case_insensitive (st : CatalogState) (version key : Bytes)
    (restoreKeys : List Bytes) :
    lookup st version key restoreKeys =
      lookup st version (normalizeKey key) (restoreKeys.map normalizeKey) := by
  have hScan : ∀ stem, scanRestoreCandidates st version (normalizeKey stem) =
      scanRestoreCandidates st version stem := fun stem => by
    simp [scanRestoreCandidates, actionsRestorePrefix, normalizeKey_isEmpty, normalizeKey_idempotent]
  have hFind : (restoreKeys.map normalizeKey).findSome? (restoreOne st version) =
      restoreKeys.findSome? (restoreOne st version) := by
    induction restoreKeys with
    | nil => rfl
    | cons s rs ih =>
      simp only [List.map_cons, List.findSome?_cons]
      have hR : restoreOne st version (normalizeKey s) = restoreOne st version s := by
        simp [restoreOne, hScan s]
      rw [hR]
      cases restoreOne st version s with
      | some _ => rfl
      | none => exact ih
  simp only [lookup, matchKey, validKey_normalizeKey, normalizeKey_idempotent, hFind]

/-- A non-recalled exact match (case-insensitively) always wins, whatever the restore keys. -/
theorem lookup_exact {st : CatalogState} (hs : Sound st) {version key archive : Bytes} {ts : Nat}
    (restoreKeys : List Bytes)
    (present : liveEntry st version (normalizeKey key) = some (archive, ts)) :
    lookup st version key restoreKeys = some (normalizeKey key, archive) := by
  have hEnt := (liveEntry_iff.mp present).1
  have hValid := hs.entriesValid version (normalizeKey key) archive ts hEnt
  have hV : validHash version = true := hValid.1
  have hK : validKey key = true := by
    have hKn := hValid.2.1
    rwa [validKey_normalizeKey] at hKn
  simp [lookup, matchKey, hV, hK, present]

/-- **Soundness of Native `Multimap.prefixScan` Lookup (`lookup_sound`):**
Every lookup hit returns a non-recalled entry of the requested `version` whose
normalized key either equals `normalizeKey key` or starts with a non-empty
restore key such that no non-recalled matching entry of that version is
preferred to it by `beats`. -/
theorem lookup_sound {st : CatalogState} (hs : Sound st) {version key found archive : Bytes}
    {restoreKeys : List Bytes}
    (hit : lookup st version key restoreKeys = some (found, archive)) :
    st.getArchive version found = some archive ∧
      (found = normalizeKey key ∨ ∃ stem ∈ restoreKeys, stem ≠ [] ∧
        normalizeKey stem <+: normalizeKey found ∧
        ∀ other, normalizeKey stem <+: normalizeKey other →
          (liveEntry st version other).isSome = true →
          beats (st.stampOf version) other found = false) := by
  simp only [lookup, Option.bind_eq_some_iff, Option.map_eq_some_iff, Prod.mk.injEq] at hit
  obtain ⟨matched, settled, ⟨arch, ts⟩, hLive, rfl, rfl⟩ := hit
  have hEnt := (liveEntry_iff.mp hLive).1
  have hValidM := hs.entriesValid version matched arch ts hEnt
  refine ⟨by simp [CatalogState.getArchive, CatalogState.getEntry, hValidM.2.2, hEnt], ?_⟩
  unfold matchKey at settled
  split at settled
  · cases settled
  · rename_i hOk
    split at settled
    · cases settled
      exact .inl rfl
    · obtain ⟨stem, hStemIn, hChosen⟩ := List.exists_of_findSome?_eq_some settled
      have hStemNotEmpty : stem.isEmpty = false := by
        cases hE : stem.isEmpty with
        | false => rfl
        | true => simp [restoreOne, scanRestoreCandidates, hE, best] at hChosen
      have hStemNe : stem ≠ [] := fun h => by subst h; simp at hStemNotEmpty
      have hV : validHash version = true := by
        cases hv : validHash version with
        | true => rfl
        | false => simp [hv] at hOk
      rw [restoreOne_eq_best hs hV hStemNotEmpty] at hChosen
      have hMem := best_mem hChosen
      obtain ⟨⟨k', ts'⟩, hCandIn, hEq⟩ := List.mem_map.mp hMem
      dsimp only at hEq; subst hEq
      obtain ⟨_, _, hPre⟩ := ((scanRestoreCandidates_spec hs hV hStemNotEmpty).1 k' ts').mp hCandIn
      refine .inr ⟨stem, hStemIn, hStemNe, hPre, fun other hOtherPre hOtherEx => ?_⟩
      cases hOLk : liveEntry st version other with
      | none => rw [hOLk] at hOtherEx; simp at hOtherEx
      | some oPair =>
        have hInCand : (other, oPair.2) ∈ scanRestoreCandidates st version stem :=
          ((scanRestoreCandidates_spec hs hV hStemNotEmpty).1 other oPair.2).mpr
            ⟨oPair.1, hOLk, hOtherPre⟩
        exact best_newest hChosen other (List.mem_map_of_mem (f := Prod.fst) hInCand)

/-- **Restore-Key Completeness (`lookup_restores`):**
When the requested key is valid and has no live exact match, a single non-empty
restore key finds an entry iff some non-recalled entry of `version` has a
normalized key starting with `normalizeKey stem`. -/
theorem lookup_restores {st : CatalogState} (hs : Sound st) {version key stem : Bytes}
    (hv : validHash version = true) (hk : validKey key = true) (hNe : stem ≠ [])
    (absent : liveEntry st version (normalizeKey key) = none) :
    (lookup st version key [stem]).isSome = true ↔
      ∃ other, normalizeKey stem <+: normalizeKey other ∧
        (liveEntry st version other).isSome = true := by
  have hNotEmpty : stem.isEmpty = false := by
    cases stem with
    | nil => exact absurd rfl hNe
    | cons _ _ => rfl
  constructor
  · intro hSome
    cases hHit : lookup st version key [stem] with
    | none => simp [hHit] at hSome
    | some pair =>
      obtain ⟨_, hEq | ⟨s, hSIn, _, hPre, _⟩⟩ := lookup_sound hs hHit
      · exfalso
        simp only [lookup, Option.bind_eq_some_iff, Option.map_eq_some_iff] at hHit
        obtain ⟨m, _, ⟨arch, ts⟩, hLive, hPairEq⟩ := hHit
        have hm : m = pair.1 := (Prod.mk.inj hPairEq).1
        rw [hm, hEq, absent] at hLive
        cases hLive
      · simp only [List.mem_singleton] at hSIn
        subst hSIn
        simp only [lookup, Option.bind_eq_some_iff, Option.map_eq_some_iff] at hHit
        obtain ⟨m, _, ⟨arch, ts⟩, hLive, hPairEq⟩ := hHit
        have hm : m = pair.1 := (Prod.mk.inj hPairEq).1
        rw [hm] at hLive
        exact ⟨pair.1, hPre, by rw [hLive]; rfl⟩
  · rintro ⟨other, hPre, hEx⟩
    cases hEnt : liveEntry st version other with
    | none => rw [hEnt] at hEx; simp at hEx
    | some oPair =>
      have hInCand : other ∈ (scanRestoreCandidates st version stem).map Prod.fst :=
        List.mem_map_of_mem (f := Prod.fst)
          (((scanRestoreCandidates_spec hs hv hNotEmpty).1 other oPair.2).mpr ⟨oPair.1, hEnt, hPre⟩)
      cases hBest : best (st.stampOf version) ((scanRestoreCandidates st version stem).map Prod.fst) with
      | none => rw [best_none hBest] at hInCand; cases hInCand
      | some winner =>
        have hWinMem := best_mem hBest
        obtain ⟨⟨w, wTs⟩, hWCand, hWEq⟩ := List.mem_map.mp hWinMem
        dsimp only at hWEq; subst hWEq
        obtain ⟨wArch, hWLk, _⟩ := ((scanRestoreCandidates_spec hs hv hNotEmpty).1 w wTs).mp hWCand
        have hR : restoreOne st version stem = some w := by
          rw [restoreOne_eq_best hs hv hNotEmpty]; exact hBest
        simp [lookup, matchKey, hv, hk, absent, hR, hWLk]

/-- **Actions Recall Fail-Closed Safety (`actions_recalled_entry_never_served`):**
Any Actions cache entry whose canonical `Provenance.Variant` matches `st.recalls`
is NEVER returned by `scanRestoreCandidates` or served by `lookup` (neither as
an exact match nor via any restore key). -/
theorem actions_recalled_entry_never_served {st : CatalogState} (hs : Sound st)
    {version normKey archive : Bytes} {ts : Nat}
    (hLk : st.entries.lookup (version, normKey) = some (archive, ts))
    (hRec : isActionsRecordRecalled st (mkActionsRecord st.domain version normKey archive ts
      (st.attrOf version normKey)) = true) :
    (∀ stem ts', (normKey, ts') ∉ scanRestoreCandidates st version stem) ∧
    (∀ key restoreKeys arch', lookup st version key restoreKeys ≠ some (normKey, arch')) := by
  have hLiveNone : liveEntry st version normKey = none := by
    simp [liveEntry, hLk, hRec]
  refine ⟨?_, ?_⟩
  · intro stem ts' hIn
    by_cases hv : validHash version = true
    · by_cases hE : stem.isEmpty = false
      · obtain ⟨_, hLive, _⟩ := ((scanRestoreCandidates_spec hs hv hE).1 normKey ts').mp hIn
        rw [hLiveNone] at hLive; cases hLive
      · have hET : stem.isEmpty = true := by cases h : stem.isEmpty <;> simp_all
        simp [scanRestoreCandidates, hv, hET] at hIn
    · have hVF : validHash version = false := by cases h : validHash version <;> simp_all
      simp [scanRestoreCandidates, hVF] at hIn
  · intro key restoreKeys arch' hHit
    simp only [lookup, Option.bind_eq_some_iff, Option.map_eq_some_iff, Prod.mk.injEq] at hHit
    obtain ⟨m, _, ⟨_, _⟩, hLive, hm, _⟩ := hHit
    rw [hm, hLiveNone] at hLive
    cases hLive

/-! ## Provenance-Based Branch Isolation (`origin.branch` Tiers) -/

/-- Issuer-signed origin label key identifying the source Git branch of a cache
entry (`origin.branch`). -/
def originBranchKey : Bytes := ascii "origin.branch"

/-- Selector for a baseline branch job (e.g. `main`): selects ONLY variants
carrying issuer-signed `origin.branch = baselineBranch`, with a fail-closed
barrier (`allowFallbackOnMiss = false`, `allowFallbackOnRecall = false`). -/
def baselineSelector (baselineBranch : Bytes) : Selector where
  tiers := [{
    name := ascii "baseline"
    priority := 10
    requiredLabels := [⟨.origin, originBranchKey, baselineBranch⟩]
    allowFallbackOnMiss := false
    allowFallbackOnRecall := false
  }]
  requiredLocal := []
  freshness := .monotonic
  localFloorSeq := 0

/-- Selector for a PR / feature branch job: prefers its own branch
(`origin.branch = prBranch`, `allowFallbackOnMiss = true`) and falls back on
miss to the baseline branch (`origin.branch = baselineBranch`,
`allowFallbackOnMiss = false`). -/
def prSelector (prBranch baselineBranch : Bytes) : Selector where
  tiers := [
    { name := ascii "pr-branch"
      priority := 20
      requiredLabels := [⟨.origin, originBranchKey, prBranch⟩]
      allowFallbackOnMiss := true
      allowFallbackOnRecall := false },
    { name := ascii "baseline"
      priority := 10
      requiredLabels := [⟨.origin, originBranchKey, baselineBranch⟩]
      allowFallbackOnMiss := false
      allowFallbackOnRecall := false }
  ]
  requiredLocal := []
  freshness := .monotonic
  localFloorSeq := 0

/-- **Cryptographic Branch Isolation (`job_cannot_poison_baseline`):**
Directly composes `Provenance.origin_only_from_issuer_root` and
`Provenance.tier_barrier_blocks_miss_fallback`:
under issuer unforgeability (`unforgeable`) and preimage injectivity
(`injective`), if every variant `v ∈ variants` derived its labels via
`Provenance.effectiveLabels` from a WAL segment whose issuer-signed root
authority block NEVER carried `(origin.branch, baselineBranch)` (for example,
every PR job token issued for `pr/N ≠ baselineBranch`), then
`Provenance.select env snap ts variants (baselineSelector baselineBranch) actionsNamespace key = none`!
Neither endorsements, nor local policy labels, nor attenuated job tokens can
ever poison a baseline job's cache lookup. -/
theorem job_cannot_poison_baseline
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {issued : Authz.RootBlock → Prop} {formed : Authz.Preimage → Prop}
    (injective : ∀ a b, formed a → formed b → authScheme.encode a = authScheme.encode b → a = b)
    (unforgeable : ∀ key ∈ issuers, ∀ message signature,
      authScheme.verify key message signature = true →
        ∃ block, issued block ∧ formed (.root block) ∧ message = authScheme.encode (.root block))
    {budget : Wal.Budget} {expectedCatalogId : Bytes} {domain : Domains.Domain} {labelNow : Nat}
    {policies : List Provenance.QuorumPolicy} {localLabels : List (Bytes × Bytes)}
    {env : Provenance.RouterEnv} {snap : Provenance.Snapshot} {ts : Option Provenance.Timestamp}
    {baselineBranch key : Bytes} {variants : List Variant}
    (hDerived : ∀ v ∈ variants, v.ns = actionsNamespace → v.key = key →
      ∃ (ps : Wal.PulledSegment) (entry : Wal.WalEntry)
        (closureDigest : Option Digest) (endorsements : List Provenance.Endorsement),
        formed (.root ps.segment.header.token.root) ∧
        v.labels = Provenance.effectiveLabels sigScheme authScheme issuers budget expectedCatalogId
          domain labelNow policies localLabels ps entry closureDigest endorsements ∧
        (originBranchKey, baselineBranch) ∉ ps.segment.header.token.root.claims) :
    Provenance.select env snap ts variants (baselineSelector baselineBranch) actionsNamespace key = none := by
  let primaryTier : Tier := {
    name := ascii "baseline"
    priority := 10
    requiredLabels := [⟨.origin, originBranchKey, baselineBranch⟩]
    allowFallbackOnMiss := false
    allowFallbackOnRecall := false
  }
  have hTiers : Provenance.sortTiersDesc (baselineSelector baselineBranch).tiers = [primaryTier] := rfl
  refine Provenance.tier_barrier_blocks_miss_fallback hTiers rfl fun v hv hNs hKey => ?_
  obtain ⟨ps, entry, closureDigest, endorsements, hRootFormed, hLabs, hNoClaim⟩ :=
    hDerived v hv hNs hKey
  cases hSat : v.satisfiesTier (baselineSelector baselineBranch).requiredLocal primaryTier with
  | false => rfl
  | true =>
    exfalso
    unfold Variant.satisfiesTier at hSat
    simp only [primaryTier, baselineSelector, Bool.and_eq_true, List.all_eq_true,
      decide_eq_true_eq] at hSat
    have hMem : ScopedLabel.mk .origin originBranchKey baselineBranch ∈ v.labels :=
      hSat.1 _ List.mem_cons_self
    rw [hLabs] at hMem
    have hRoot := Provenance.origin_only_from_issuer_root injective unforgeable hRootFormed hMem
    exact hNoClaim hRoot.2.2.2

/-! ## Compaction-Driven Actions Retention Policy (`actionsRetentionPolicy`) -/

/-- Whether variant `v` carries the issuer-signed `origin.branch = baselineBranch`
provenance label. -/
def isBaselineVariant (baselineBranch : Bytes) (v : Variant) : Bool :=
  v.labels.contains ⟨.origin, originBranchKey, baselineBranch⟩

/-- Unified compaction-driven retention policy for GitHub Actions caches under
`ns = "actions"`: TTL + priority-aware LRU byte quota over `ns = "access"`
touches and `effectiveLastUsed`. When `baselineBranch = some b`, baseline branch
variants receive `evictionPriority = 1` while PR/untrusted variants receive
`evictionPriority = 0`, preventing PR floods from evicting baseline caches under
quota! -/
def actionsRetentionPolicy (ret : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat)
    (baselineBranch : Option Bytes := none) : Multimap.Retention.RetentionPolicy where
  byNs := fun ns => if ns == actionsNamespace then ret else {}
  sizeOf := fun v => if v.kind == .tombstone then 0 else sizeOf v
  protectedByLive := fun _ _ => false
  nsRank := fun ns => if ns == actionsNamespace then 0 else 1
  evictionPriority := fun v =>
    match baselineBranch with
    | none => 0
    | some b => if isBaselineVariant b v then 1 else 0

theorem actionsRetentionPolicy_monotone (ret : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat) (baselineBranch : Option Bytes := none) :
    Multimap.Retention.ProtectedMonotone (actionsRetentionPolicy ret sizeOf baselineBranch) := by
  intro _ _ _ _ h; cases h

private theorem totalBytes_zero_of_all_zero (f : Variant → Nat) :
    ∀ {xs : List Variant}, (∀ u ∈ xs, f u = 0) → Multimap.Retention.totalBytes f xs = 0
  | [], _ => rfl
  | x :: xs, h => by
    simp only [Multimap.Retention.totalBytes, h x List.mem_cons_self,
      totalBytes_zero_of_all_zero f (fun u hu => h u (List.mem_cons_of_mem _ hu))]

/-- **Actions Compaction Retention Respects Idle TTL and True LRU Quota
(`actionsRetention_respects_ttl_and_lru`):**
1. **TTL expiration (with `ns = "access"` LRU touches):** whenever
   `ret.ttl = some ttl`, NO `.live` `ns = "actions"` variant whose
   `effectiveLastUsed (mergeTouches touches) v + ttl ≤ now` survives
   `planCompactionRetention`!
2. **Quota enforcement:** whenever `variants.Nodup` and
   `ret.quotaBytes = some quota`, the surviving `ns = "actions"` variants have
   total payload size `≤ quota` (tombstones carry 0 payload bytes)!
3. **True LRU eviction order (within uniform priority):** within
   `selectQuotaVictims`, NO strictly more recently used (`effectiveLastUsed`)
   `ns = "actions"` variant is ever evicted before a strictly older kept variant! -/
theorem actionsRetention_respects_ttl_and_lru (ret : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat) (recalls : RecallSet)
    (touches : List Multimap.Retention.AccessTouch) (now : Nat)
    {variants : List Variant} (hNodup : variants.Nodup) :
    (∀ ttl v, ret.ttl = some ttl → v ∈ variants → v.ns = actionsNamespace → v.kind = .live →
      Multimap.Retention.effectiveLastUsed (Multimap.Retention.mergeTouches touches) v + ttl ≤ now →
      v ∉ (Multimap.Retention.planCompactionRetention (actionsRetentionPolicy ret sizeOf)
        recalls touches now variants).survivingVariants) ∧
    (∀ quota, ret.quotaBytes = some quota →
      Multimap.Retention.totalBytes (actionsRetentionPolicy ret sizeOf).sizeOf
        ((Multimap.Retention.planCompactionRetention (actionsRetentionPolicy ret sizeOf)
          recalls touches now variants).survivingVariants.filter fun u => u.ns == actionsNamespace) ≤ quota) ∧
    (∀ liveInNs allLive vEvicted vKept,
      vEvicted ∈ Multimap.Retention.selectQuotaVictims (actionsRetentionPolicy ret sizeOf)
        (Multimap.Retention.mergeTouches touches) actionsNamespace liveInNs allLive →
      vKept ∈ liveInNs →
      vKept ∉ Multimap.Retention.selectQuotaVictims (actionsRetentionPolicy ret sizeOf)
        (Multimap.Retention.mergeTouches touches) actionsNamespace liveInNs allLive →
      Multimap.Retention.effectiveLastUsed (Multimap.Retention.mergeTouches touches) vEvicted ≤
        Multimap.Retention.effectiveLastUsed (Multimap.Retention.mergeTouches touches) vKept) := by
  let pol := actionsRetentionPolicy ret sizeOf
  let effPol := Multimap.Retention.effectivePolicy pol
  let tmap := Multimap.Retention.mergeTouches touches
  refine ⟨?_, ?_, ?_⟩
  · intro ttl v hTtl hvMem hvNs hvLive hExp hInSurv
    have hSweepDrop : ∀ (nss : List Bytes) (live : List Variant),
        actionsNamespace ∈ nss →
        v ∉ Multimap.Retention.sweepNamespaces effPol tmap now live nss := by
      intro nss
      induction nss with
      | nil => intro _ hIn; cases hIn
      | cons ns rest ih =>
        intro live hIn hSurv
        rcases List.mem_cons.mp hIn with rfl | hRest
        · have hStep := Multimap.Retention.sweepNamespaces_subset effPol tmap now rest hSurv
          unfold Multimap.Retention.sweepNamespace at hStep
          have hAfter := (List.mem_filter.mp hStep).1
          have hCond := (List.mem_filter.mp hAfter).2
          have hProtF : effPol.protectedByLive live v = false := by
            simp [effPol, Multimap.Retention.effectivePolicy, pol, actionsRetentionPolicy,
              Multimap.Retention.tombstoneGuardsLive, hvLive]
          have hExpT : Multimap.Retention.ttlExpired effPol tmap now v = true := by
            simp only [Multimap.Retention.ttlExpired, effPol, Multimap.Retention.effectivePolicy,
              pol, actionsRetentionPolicy, hvNs, beq_self_eq_true, ↓reduceIte, hTtl, decide_eq_true_eq]
            exact hExp
          simp [hvNs, hProtF, hExpT] at hCond
        · exact ih (Multimap.Retention.sweepNamespace effPol tmap now live ns) hRest hSurv
    unfold Multimap.Retention.planCompactionRetention at hInSurv
    dsimp only at hInSurv
    have hAfterTomb := Multimap.Retention.sweepNamespaces_subset effPol tmap now _ hInSurv
    have hNsIn : actionsNamespace ∈ Multimap.Retention.sortNsByRank effPol
        (Multimap.Retention.distinctNamespaces _) :=
      Multimap.Retention.mem_sortNsByRank.mpr
        (Multimap.Retention.mem_distinctNamespaces.mpr ⟨v, hAfterTomb, hvNs⟩)
    exact hSweepDrop _ _ hNsIn hInSurv
  · intro quota hQuota
    have hPolQ : (pol.byNs actionsNamespace).quotaBytes = some quota := by
      simp [pol, actionsRetentionPolicy, hQuota]
    apply Multimap.Retention.retention_respects_quota pol recalls touches now hNodup
      (actionsRetentionPolicy_monotone ret sizeOf) hPolQ
    have hZero : Multimap.Retention.totalBytes pol.sizeOf
        (((variants.filter fun u => !isRecalled recalls u).filter
          fun u => u.ns == actionsNamespace).filter fun u =>
          effPol.protectedByLive (variants.filter fun u => !isRecalled recalls u) u) = 0 := by
      apply totalBytes_zero_of_all_zero
      intro u hu
      have hP := (List.mem_filter.mp hu).2
      simp only [effPol, Multimap.Retention.effectivePolicy, pol, actionsRetentionPolicy,
        Bool.false_or, Multimap.Retention.tombstoneGuardsLive, Bool.and_eq_true, beq_iff_eq] at hP
      simp [pol, actionsRetentionPolicy, hP.1]
    rw [hZero]
    exact Nat.zero_le quota
  · intro liveInNs allLive vEv vKept hEv hKeptIn hKeptNotEv
    exact Multimap.Retention.retention_lru_order pol tmap actionsNamespace liveInNs allLive
      hEv hKeptIn rfl hKeptNotEv rfl

/-- **PR Flood Cannot Evict Baseline Under Quota (`pr_flood_cannot_evict_baseline_under_quota`):**
Under `actionsRetentionPolicy ret sizeOf (some baselineBranch)` with
`ret.quotaBytes = some quota`, if the total byte size of all baseline-branch
`ns = "actions"` variants in `variants` fits within `quota`, then EVERY
non-recalled, non-tombstoned, non-TTL-expired baseline variant `v ∈ variants`
ALWAYS survives `planCompactionRetention` — NO MATTER HOW MANY PR/untrusted
variants are flooded into `variants` with arbitrarily newer `attestedAt` or
`AccessTouch` timestamps! -/
theorem pr_flood_cannot_evict_baseline_under_quota
    (ret : Multimap.Retention.NsRetention) (sizeOf : Variant → Nat)
    (baselineBranch : Bytes) (recalls : RecallSet)
    (touches : List Multimap.Retention.AccessTouch) (now : Nat)
    (variants : List Variant) {quota : Nat} {v : Variant}
    (hQuota : ret.quotaBytes = some quota)
    (hvMem : v ∈ variants) (hvLive : v.kind = .live) (hvNotRec : isRecalled recalls v = false)
    (hNotSup : ∀ t ∈ variants, isRecalled recalls t = false →
      Multimap.Retention.tombstoneSupersedes t v = false)
    (hvNs : v.ns = actionsNamespace)
    (hvBase : isBaselineVariant baselineBranch v = true)
    (hvFresh : Multimap.Retention.ttlExpired
      (actionsRetentionPolicy ret sizeOf (some baselineBranch))
      (Multimap.Retention.mergeTouches touches) now v = false)
    (hBaseFit :
      Multimap.Retention.totalBytes sizeOf
        (variants.filter fun u =>
          u.ns == actionsNamespace && isBaselineVariant baselineBranch u) ≤ quota) :
    v ∈ (Multimap.Retention.planCompactionRetention
      (actionsRetentionPolicy ret sizeOf (some baselineBranch))
      recalls touches now variants).survivingVariants := by
  let pol := actionsRetentionPolicy ret sizeOf (some baselineBranch)
  let effPol := Multimap.Retention.effectivePolicy pol
  let tmap := Multimap.Retention.mergeTouches touches
  have hSizeLe : ∀ xs : List Variant,
      Multimap.Retention.totalBytes effPol.sizeOf xs ≤ Multimap.Retention.totalBytes sizeOf xs := by
    intro xs
    induction xs with
    | nil => exact Nat.le_refl 0
    | cons u tl ih =>
      simp only [Multimap.Retention.totalBytes]
      have hHd : effPol.sizeOf u ≤ sizeOf u := by
        cases hK : u.kind <;> simp [effPol, Multimap.Retention.effectivePolicy, pol, actionsRetentionPolicy, hK]
      omega
  have hSublistTotal : ∀ {a b : List Variant}, a.Sublist b →
      Multimap.Retention.totalBytes sizeOf a ≤ Multimap.Retention.totalBytes sizeOf b := by
    intro a b hSub
    induction hSub with
    | slnil => exact Nat.le_refl 0
    | cons _ _ ih => simp only [Multimap.Retention.totalBytes]; omega
    | cons_cons _ _ ih => simp only [Multimap.Retention.totalBytes]; omega
  have hKeepStep : ∀ (live : List Variant) (ns : Bytes),
      live.Sublist variants → v ∈ live →
      v ∈ Multimap.Retention.sweepNamespace effPol tmap now live ns := by
    intro live ns hSub hvLive
    by_cases hEqNs : ns = actionsNamespace
    · subst hEqNs
      unfold Multimap.Retention.sweepNamespace
      have hvFreshEff : Multimap.Retention.ttlExpired effPol tmap now v = false := hvFresh
      have hvAfter : v ∈ live.filter fun u =>
          u.ns != actionsNamespace || effPol.protectedByLive live u ||
            !Multimap.Retention.ttlExpired effPol tmap now u :=
        List.mem_filter.mpr ⟨hvLive, by simp [hvFreshEff]⟩
      refine List.mem_filter.mpr ⟨hvAfter, ?_⟩
      simp only [Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not]
      have hPolQ : (effPol.byNs actionsNamespace).quotaBytes = some quota := by
        simp [effPol, Multimap.Retention.effectivePolicy, pol, actionsRetentionPolicy, hQuota]
      have hPv : 1 ≤ effPol.evictionPriority v := by
        simp [effPol, Multimap.Retention.effectivePolicy, pol, actionsRetentionPolicy, hvBase]
      apply Multimap.Retention.selectQuotaVictims_preserves_high_priority effPol tmap
        actionsNamespace _ _ quota 1 hPolQ _ hPv
      let afterTtl := live.filter fun u =>
        u.ns != actionsNamespace || effPol.protectedByLive live u ||
          !Multimap.Retention.ttlExpired effPol tmap now u
      let liveInNs := afterTtl.filter fun u => u.ns == actionsNamespace
      have hProtZero : Multimap.Retention.totalBytes effPol.sizeOf
          (liveInNs.filter fun u => effPol.protectedByLive afterTtl u) = 0 := by
        apply totalBytes_zero_of_all_zero
        intro u hu
        have hP := (List.mem_filter.mp hu).2
        simp only [effPol, Multimap.Retention.effectivePolicy, pol, actionsRetentionPolicy,
          Bool.false_or, Multimap.Retention.tombstoneGuardsLive, Bool.and_eq_true, beq_iff_eq] at hP
        simp [effPol, Multimap.Retention.effectivePolicy, pol, actionsRetentionPolicy, hP.1]
      dsimp only
      rw [hProtZero, Nat.zero_add]
      have hSubBase :
          ((liveInNs.filter fun u => !effPol.protectedByLive afterTtl u).filter
              fun u => decide (1 ≤ effPol.evictionPriority u)).Sublist
            (variants.filter fun u =>
              u.ns == actionsNamespace && isBaselineVariant baselineBranch u) := by
        have hLiveInNsSub : liveInNs.Sublist (variants.filter fun u => u.ns == actionsNamespace) :=
          (List.filter_sublist.trans hSub).filter (fun u => u.ns == actionsNamespace)
        have hUnprotSub : (liveInNs.filter fun u => !effPol.protectedByLive afterTtl u).Sublist
            (variants.filter fun u => u.ns == actionsNamespace) :=
          List.filter_sublist.trans hLiveInNsSub
        have hFilt := hUnprotSub.filter (fun u => decide (1 ≤ effPol.evictionPriority u))
        have hEqPred :
            ((variants.filter fun u => u.ns == actionsNamespace).filter
              fun u => decide (1 ≤ effPol.evictionPriority u)) =
            (variants.filter fun u =>
              u.ns == actionsNamespace && isBaselineVariant baselineBranch u) := by
          rw [List.filter_filter]
          congr 1
          funext u
          cases hB : isBaselineVariant baselineBranch u <;>
            simp [effPol, Multimap.Retention.effectivePolicy, pol, actionsRetentionPolicy, hB, Bool.and_comm]
        rw [hEqPred] at hFilt
        exact hFilt
      exact Nat.le_trans (hSizeLe _) (Nat.le_trans (hSublistTotal hSubBase) hBaseFit)
    · exact Multimap.Retention.sweepNamespace_preserves_other_ns effPol tmap now live hvLive
        (hvNs.symm ▸ fun h => hEqNs h.symm)
  have hKeepAll : ∀ (nss : List Bytes) (live : List Variant),
      live.Sublist variants → v ∈ live →
      v ∈ Multimap.Retention.sweepNamespaces effPol tmap now live nss := by
    intro nss
    induction nss with
    | nil => intro _ _ hv; exact hv
    | cons ns rest ih =>
      intro live hSub hvLive
      rw [Multimap.Retention.sweepNamespaces]
      have hStepSub : (Multimap.Retention.sweepNamespace effPol tmap now live ns).Sublist variants := by
        unfold Multimap.Retention.sweepNamespace
        exact (List.filter_sublist.trans List.filter_sublist).trans hSub
      exact ih _ hStepSub (hKeepStep live ns hSub hvLive)
  unfold Multimap.Retention.planCompactionRetention
  dsimp only
  have hNotAny : (variants.filter fun u => !isRecalled recalls u).any
      (fun t => Multimap.Retention.tombstoneSupersedes t v ||
        Multimap.Retention.tombstoneSubsumesTombstone pol t v) = false := by
    cases hA : (variants.filter fun u => !isRecalled recalls u).any
        (fun t => Multimap.Retention.tombstoneSupersedes t v ||
          Multimap.Retention.tombstoneSubsumesTombstone pol t v) with
    | false => rfl
    | true =>
      obtain ⟨t, htMem, htSup⟩ := List.any_eq_true.mp hA
      obtain ⟨htIn, htRecB⟩ := List.mem_filter.mp htMem
      have htRecF : isRecalled recalls t = false := by simpa using htRecB
      simp [hNotSup t htIn htRecF, Multimap.Retention.tombstoneSubsumesTombstone, hvLive] at htSup
  exact hKeepAll _ _ (List.filter_sublist.trans List.filter_sublist)
    (List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨hvMem, by simp [hvNotRec]⟩, by rw [hNotAny]; rfl⟩)

end Terrane.Cache.Actions
