import Terrane.Authz
import Terrane.Blake3
import Terrane.Cache.Oci.Names
import Terrane.Format.Manifest
import Terrane.Format.Node
import Terrane.Multimap.Core
import Terrane.Multimap.Retention
import Terrane.Wal.Segment

/-!
# The unified OCI Distribution Spec v1.1 registry (WAL + L1 Multimap + Compaction Retention)

Serves the OCI Distribution Spec v1.1 API directly over the unified WAL + L1
labeled multimap under `ns = "oci"`, with zero mutable legacy tree path and
zero `.terrane/used` side file.

## Multimap key layout (`ns = "oci"`)

Four pairwise-disjoint key prefixes (proved injective by `ociKey_injective`
because `:` never appears in `validRepo` or `validTag` and every valid
`sha256:<64-hex>` digest has exact length 71):

```text
b/<64-hex>                                blob (contentId = Ident.fileId blob, metadata = size)
m/<repo>:<sha256:hex>                     manifest or image index (metadata = CBOR ManifestMeta)
t/<repo>:<tag>                            tag (live digest payload vs unified EntryKind.tombstone)
r/<repo>:<subjectDigest>:<referrerDigest> OCI v1.1 referrer index entry
```

## Key guarantees

* `ociKey_injective`, `ociKey_no_zero`, `ociKey_within_budget`: all four key
  families are pairwise disjoint, injective, `0x00`-free, and within
  `Wal.Budget.standard.maxKeyBytes`.
* `blobs_present`, `index_children_present`, `self_subject_rejected`: every
  present manifest's referenced blobs and every image index's child leaf
  manifests exist; self-referential `subject` cycles are always rejected.
* `putManifest_subject_same_segment`: pushing a manifest with `subject = some s`
  stages BOTH `m/<repo>:<digest>` and `r/<repo>:<s>:<digest>` into the same
  `Wal.MicroBatch` segment for atomic visibility.
* `tags_list_exact`, `referrers_exact`: `tagsList` and `referrersList` run
  directly over native `Multimap.prefixScan` in `ns = "oci"` and return exact
  live results (filtering tombstones and absent targets).
* `deleteTag_preserves_manifest`: `deleteTag` emits a unified
  `EntryKind.tombstone` WAL entry leaving every manifest untouched.
* `ociRetentionPolicy`, `ociRetention_preserves_closures`,
  `ociRetention_preserves_subject_referrers`, `ociRetention_corrupt_fail_closed`:
  compaction-driven retention over `Terrane.Multimap.Retention` protecting
  `live tags → manifests → child leaf manifests + subject referrers → blobs`
  and failing closed on corrupt or unparseable trusted OCI metadata.
-/

namespace Terrane.Cache.Oci

open Terrane.Ident (ascii)
open Terrane.Provenance (Variant RecallSet isRecalled)

/-! ## Namespace, domain tags, and multimap keys -/

/-- Multimap namespace for the unified OCI Distribution Spec v1.1 registry. -/
def ociNamespace : Bytes := ascii "oci"

/-- `ociNamespace` is a valid catalog namespace (`validCatalogNamespace`). -/
theorem ociNamespace_valid : Wal.validCatalogNamespace ociNamespace = true := by decide

/-- Domain separation tag for OCI manifest/index `contentId` digests. -/
def ociManifestDomain : Bytes := ascii "terrane-oci-manifest-v1"

/-- Domain separation tag for OCI tag `contentId` digests. -/
def ociTagDomain : Bytes := ascii "terrane-oci-tag-v1"

/-- Domain separation tag for OCI v1.1 referrer index `contentId` digests. -/
def ociReferrerDomain : Bytes := ascii "terrane-oci-referrer-v1"

/-- Content digest for an OCI blob (`Ident.fileId`). -/
def ociBlobContentId (bytes : Bytes) : Digest :=
  Ident.fileId bytes

/-- Domain-separated BLAKE3 digest for an OCI manifest or image index payload. -/
def ociManifestContentId (bytes : Bytes) : Digest :=
  ⟨Blake3.hash256 (ociManifestDomain ++ 0x00 :: bytes)⟩

/-- Domain-separated BLAKE3 digest for a live OCI tag payload (`encodeTagMeta`). -/
def ociTagContentId (payload : Bytes) : Digest :=
  ⟨Blake3.hash256 (ociTagDomain ++ 0x00 :: payload)⟩

/-- Domain-separated BLAKE3 digest for an OCI v1.1 referrer index payload. -/
def ociReferrerContentId (payload : Bytes) : Digest :=
  ⟨Blake3.hash256 (ociReferrerDomain ++ 0x00 :: payload)⟩

/-- Key prefix for OCI blobs (`b/`). -/
def blobKey (hash : Bytes) : Bytes :=
  ascii "b/" ++ hash

/-- Key prefix for OCI manifests and indexes (`m/<repo>:<digest>`). -/
def manifestKey (repo digest : Bytes) : Bytes :=
  ascii "m/" ++ repo ++ [0x3A] ++ digest

/-- Key prefix for OCI tags of `repo` (`t/<repo>:`). -/
def tagPrefix (repo : Bytes) : Bytes :=
  ascii "t/" ++ repo ++ [0x3A]

/-- Key for one OCI tag (`t/<repo>:<tag>`). -/
def tagKey (repo name : Bytes) : Bytes :=
  tagPrefix repo ++ name

/-- Key prefix for OCI v1.1 referrers of `subject` in `repo` (`r/<repo>:<subject>:`). -/
def referrerPrefix (repo subject : Bytes) : Bytes :=
  ascii "r/" ++ repo ++ [0x3A] ++ subject ++ [0x3A]

/-- Key for one OCI v1.1 referrer index entry (`r/<repo>:<subject>:<referrer>`). -/
def referrerKey (repo subject ref : Bytes) : Bytes :=
  referrerPrefix repo subject ++ ref

/-- Structured OCI multimap key across the four pairwise-disjoint key families
in `ns = "oci"`. -/
inductive OciKey where
  /-- Blob key `b/<64-hex>`. -/
  | blob (hash : Bytes)
  /-- Manifest or image index key `m/<repo>:<sha256:hex>`. -/
  | manifest (repo digest : Bytes)
  /-- Tag key `t/<repo>:<tag>`. -/
  | tag (repo name : Bytes)
  /-- Referrer index key `r/<repo>:<subject>:<referrer>`. -/
  | referrer (repo subject ref : Bytes)
  deriving DecidableEq, Repr

/-- Encodes a structured `OciKey` into its `ns = "oci"` byte key. -/
def OciKey.encode : OciKey → Bytes
  | .blob hash => blobKey hash
  | .manifest repo digest => manifestKey repo digest
  | .tag repo name => tagKey repo name
  | .referrer repo subject ref => referrerKey repo subject ref

/-- Syntactic validity predicate for an `OciKey`. -/
def OciKey.Valid : OciKey → Bool
  | .blob hash => validHash hash
  | .manifest repo digest => validRepo repo && (parseDigest digest).isSome
  | .tag repo name => validRepo repo && validTag name
  | .referrer repo subject ref =>
    validRepo repo && (parseDigest subject).isSome && (parseDigest ref).isSome

/-- Splits `bs` at the first `:` (`0x3A`), returning `(before, after)`. -/
def splitFirstColon : Bytes → Option (Bytes × Bytes)
  | [] => none
  | b :: rest =>
    if b = 0x3A then some ([], rest)
    else (splitFirstColon rest).map fun (pre, suf) => (b :: pre, suf)

private theorem splitFirstColon_append {a b : Bytes} (hNo : (0x3A : UInt8) ∉ a) :
    splitFirstColon (a ++ 0x3A :: b) = some (a, b) := by
  induction a with
  | nil => simp [splitFirstColon]
  | cons x xs ih =>
    have hNe : x ≠ 0x3A := fun h => hNo (h ▸ List.mem_cons_self)
    have hRest : (0x3A : UInt8) ∉ xs := fun h => hNo (List.mem_cons_of_mem _ h)
    simp [splitFirstColon, hNe, ih hRest]

/-- Decodes an `ns = "oci"` multimap key into a validated `OciKey`, failing
closed (`none`) on any malformed prefix, repository, tag, or digest. -/
def OciKey.decode (key : Bytes) : Option OciKey :=
  match key with
  | 0x62 :: 0x2F :: hash =>
    if validHash hash then some (.blob hash) else none
  | 0x6D :: 0x2F :: rest =>
    match splitFirstColon rest with
    | some (repo, digest) =>
      if validRepo repo && (parseDigest digest).isSome then some (.manifest repo digest) else none
    | none => none
  | 0x74 :: 0x2F :: rest =>
    match splitFirstColon rest with
    | some (repo, name) =>
      if validRepo repo && validTag name then some (.tag repo name) else none
    | none => none
  | 0x72 :: 0x2F :: rest =>
    match splitFirstColon rest with
    | some (repo, afterRepo) =>
      if afterRepo.length ≥ 72 && afterRepo[71]? == some 0x3A then
        let subj := afterRepo.take 71
        let ref := afterRepo.drop 72
        if validRepo repo && (parseDigest subj).isSome && (parseDigest ref).isSome then
          some (.referrer repo subj ref)
        else none
      else none
    | none => none
  | _ => none

/-- Every valid `OciKey` round-trips cleanly through `OciKey.encode` / `OciKey.decode`. -/
theorem ociKey_decode_encode {k : OciKey} (hk : k.Valid = true) :
    OciKey.decode k.encode = some k := by
  cases k with
  | blob hash =>
    simp [OciKey.Valid, OciKey.encode, blobKey, ascii, OciKey.decode] at hk ⊢
    exact hk
  | manifest repo digest =>
    simp only [OciKey.Valid, Bool.and_eq_true] at hk
    have hClean := (validRepo_clean hk.1).2.1
    have hSplit : splitFirstColon (repo ++ 0x3A :: digest) = some (repo, digest) :=
      splitFirstColon_append hClean
    have hEnc : OciKey.encode (.manifest repo digest) = 0x6D :: 0x2F :: (repo ++ 0x3A :: digest) := by
      simp [OciKey.encode, manifestKey, ascii, List.append_assoc]
    rw [hEnc, OciKey.decode, hSplit]
    simp [hk.1, hk.2]
  | tag repo name =>
    simp only [OciKey.Valid, Bool.and_eq_true] at hk
    have hClean := (validRepo_clean hk.1).2.1
    have hSplit : splitFirstColon (repo ++ 0x3A :: name) = some (repo, name) :=
      splitFirstColon_append hClean
    have hEnc : OciKey.encode (.tag repo name) = 0x74 :: 0x2F :: (repo ++ 0x3A :: name) := by
      simp [OciKey.encode, tagKey, tagPrefix, ascii, List.append_assoc]
    rw [hEnc, OciKey.decode, hSplit]
    simp [hk.1, hk.2]
  | referrer repo subject ref =>
    simp only [OciKey.Valid, Bool.and_eq_true] at hk
    have hClean := (validRepo_clean hk.1.1).2.1
    cases hS : parseDigest subject with
    | none => rw [hS] at hk; simp at hk
    | some sh =>
      have hSLen : subject.length = 71 := (parseDigest_spec hS).2.2.1
      have hSplit : splitFirstColon (repo ++ 0x3A :: (subject ++ 0x3A :: ref)) =
          some (repo, subject ++ 0x3A :: ref) :=
        splitFirstColon_append hClean
      have hEnc : OciKey.encode (.referrer repo subject ref) =
          0x72 :: 0x2F :: (repo ++ 0x3A :: (subject ++ 0x3A :: ref)) := by
        simp [OciKey.encode, referrerKey, referrerPrefix, ascii, List.append_assoc]
      have hLenGe : (subject ++ 0x3A :: ref).length ≥ 72 := by
        simp only [List.length_append, List.length_cons, hSLen]
        omega
      have hAt71 : (subject ++ 0x3A :: ref)[71]? = some 0x3A := by
        rw [List.getElem?_append_right (by omega)]
        simp [hSLen]
      have hTake : (subject ++ 0x3A :: ref).take 71 = subject := by
        rw [← hSLen, List.take_left]
      have hDrop : (subject ++ 0x3A :: ref).drop 72 = ref := by
        have h1 : subject ++ 0x3A :: ref = (subject ++ [0x3A]) ++ ref := by
          simp [List.append_assoc]
        rw [h1]
        have hLen72 : (subject ++ [0x3A]).length = 72 := by simp [hSLen]
        rw [← hLen72, List.drop_left]
      rw [hEnc, OciKey.decode, hSplit]
      simp only [hLenGe, decide_true, hAt71, beq_self_eq_true, Bool.and_self, ↓reduceIte,
        hTake, hDrop, hk.1.1, hk.1.2, hk.2]

/-- **Injectivity and Pairwise Disjointness of All Four OCI Key Families (`ociKey_injective`):**
Distinct valid `OciKey`s (across `b/`, `m/`, `t/`, and `r/`) ALWAYS encode to
distinct byte keys in `ns = "oci"`. -/
theorem ociKey_injective {k₁ k₂ : OciKey} (v₁ : k₁.Valid = true) (v₂ : k₂.Valid = true)
    (same : k₁.encode = k₂.encode) : k₁ = k₂ := by
  have h := ociKey_decode_encode v₁
  rw [same, ociKey_decode_encode v₂] at h
  exact Option.some.inj h.symm

/-- Every valid `OciKey` encoding contains no NUL (`0x00`) byte. -/
theorem ociKey_no_zero {k : OciKey} (hk : k.Valid = true) : (0x00 : UInt8) ∉ k.encode := by
  have validHash_no_zero : ∀ {h : Bytes}, validHash h = true → (0x00 : UInt8) ∉ h := by
    intro h hv hMem
    unfold validHash at hv
    simp only [Bool.and_eq_true, List.all_eq_true] at hv
    exact (isHex_clean (hv.2 0x00 hMem)).2.1 rfl
  cases k with
  | blob hash =>
    simp only [OciKey.Valid] at hk
    intro hMem
    simp only [OciKey.encode, blobKey, List.mem_append] at hMem
    rcases hMem with hP | hH
    · revert hP; decide
    · exact validHash_no_zero hk hH
  | manifest repo digest =>
    simp only [OciKey.Valid, Bool.and_eq_true] at hk
    cases hD : parseDigest digest with
    | none => rw [hD] at hk; simp at hk
    | some _ =>
      have hR := (validRepo_clean hk.1).2.2
      have hDig := (parseDigest_spec hD).2.2.2
      intro hMem
      simp only [OciKey.encode, manifestKey, List.mem_append, List.mem_singleton] at hMem
      rcases hMem with ((hP | hInR) | hC) | hInD
      · revert hP; decide
      · exact hR hInR
      · cases hC
      · exact hDig hInD
  | tag repo name =>
    simp only [OciKey.Valid, Bool.and_eq_true] at hk
    have hR := (validRepo_clean hk.1).2.2
    have hT := (validTag_clean hk.2).2.2
    intro hMem
    simp only [OciKey.encode, tagKey, tagPrefix, List.mem_append, List.mem_singleton] at hMem
    rcases hMem with ((hP | hInR) | hC) | hInT
    · revert hP; decide
    · exact hR hInR
    · cases hC
    · exact hT hInT
  | referrer repo subj ref =>
    simp only [OciKey.Valid, Bool.and_eq_true] at hk
    cases hS : parseDigest subj with
    | none => rw [hS] at hk; simp at hk
    | some _ =>
      cases hF : parseDigest ref with
      | none => rw [hF] at hk; simp at hk
      | some _ =>
        have hR := (validRepo_clean hk.1.1).2.2
        have hSD := (parseDigest_spec hS).2.2.2
        have hFD := (parseDigest_spec hF).2.2.2
        intro hMem
        simp only [OciKey.encode, referrerKey, referrerPrefix, List.mem_append,
          List.mem_singleton] at hMem
        rcases hMem with ((((hP | hInR) | hC1) | hInS) | hC2) | hInF
        · revert hP; decide
        · exact hR hInR
        · cases hC1
        · exact hSD hInS
        · cases hC2
        · exact hFD hInF

/-- Every valid `OciKey` fits comfortably within `Wal.Budget.standard.maxKeyBytes` (2048 B). -/
theorem ociKey_within_budget {k : OciKey} (hk : k.Valid = true) :
    k.encode.length ≤ Wal.Budget.standard.maxKeyBytes := by
  cases k with
  | blob hash =>
    simp only [OciKey.Valid, validHash, Bool.and_eq_true, decide_eq_true_eq] at hk
    simp only [OciKey.encode, blobKey, List.length_append, hk.1, Wal.Budget.standard]
    decide
  | manifest repo digest =>
    simp only [OciKey.Valid, Bool.and_eq_true] at hk
    cases hD : parseDigest digest with
    | none => rw [hD] at hk; simp at hk
    | some _ =>
      have hRLen := (validRepo_clean hk.1).1
      have hDLen := (parseDigest_spec hD).2.2.1
      simp only [OciKey.encode, manifestKey, List.length_append, List.length_singleton,
        hDLen, Wal.Budget.standard]
      have hPLen : (ascii "m/").length = 2 := by decide
      omega
  | tag repo name =>
    simp only [OciKey.Valid, Bool.and_eq_true] at hk
    have hRLen := (validRepo_clean hk.1).1
    have hTLen := (validTag_clean hk.2).1
    simp only [OciKey.encode, tagKey, tagPrefix, List.length_append, List.length_singleton,
      Wal.Budget.standard]
    have hPLen : (ascii "t/").length = 2 := by decide
    omega
  | referrer repo subj ref =>
    simp only [OciKey.Valid, Bool.and_eq_true] at hk
    cases hS : parseDigest subj with
    | none => rw [hS] at hk; simp at hk
    | some _ =>
      cases hF : parseDigest ref with
      | none => rw [hF] at hk; simp at hk
      | some _ =>
        have hRLen := (validRepo_clean hk.1.1).1
        have hSLen := (parseDigest_spec hS).2.2.1
        have hFLen := (parseDigest_spec hF).2.2.1
        simp only [OciKey.encode, referrerKey, referrerPrefix, List.length_append,
          List.length_singleton, hSLen, hFLen, Wal.Budget.standard]
        have hPLen : (ascii "r/").length = 2 := by decide
        omega

/-! ## Canonical metadata layouts (`b/`, `m/`, `t/`, `r/`) -/

/-- Persisted metadata stored alongside a blob under `b/<hash>`, carrying both
its byte size and its `TRNPACK` `ContentRef` (inline chunk or chunked manifest). -/
structure BlobMeta where
  /-- Exact uncompressed blob byte size. -/
  size : Nat
  /-- `TRNPACK` `ContentRef` storing the blob bytes. -/
  contentRef : ContentRef
  deriving DecidableEq, Repr

/-- Canonical `TRNPACK` `BlobMeta` for `bytes` using `Format.Manifest.store`. -/
def inlineBlobMeta (bytes : Bytes) : BlobMeta :=
  ⟨bytes.length, (Format.Manifest.store bytes).1⟩

/-- Persisted metadata stored alongside a manifest or image index under
`m/<repo>:<digest>`. -/
structure ManifestMeta where
  /-- Persisted `Content-Type` (`mediaType`). -/
  mediaType : Bytes
  /-- Referenced blob 64-hex hashes. -/
  blobRefs : List Bytes
  /-- Referenced child manifest digests (`sha256:<64-hex>`) for image indexes. -/
  manifestRefs : List Bytes
  /-- Optional OCI v1.1 `subject` manifest digest. -/
  subject : Option Bytes
  /-- `TRNPACK` `ContentRef` storing the manifest JSON bytes. -/
  contentRef : ContentRef
  deriving DecidableEq, Repr

/-- Canonical CBOR layout for `BlobMeta`: `[uint size, contentValue contentRef]`. -/
def blobMetaLayout : Format.Layout BlobMeta where
  toValue m := .array [.uint m.size, Format.Node.contentValue m.contentRef]
  fromValue
    | .array [.uint sz, refV] =>
      if sz < Cbor.limit then
        (Format.Node.readContent refV).map fun ref => ⟨sz, ref⟩
      else none
    | _ => none

theorem blobMetaLayout_exact : blobMetaLayout.Exact := by
  intro v m h
  unfold blobMetaLayout at h
  dsimp only at h
  split at h
  · rename_i sz refV
    split at h
    · simp only [Option.map_eq_some_iff] at h
      obtain ⟨ref, hRef, rfl⟩ := h
      simp [blobMetaLayout, Format.Node.contentValue_of_readContent refV ref hRef]
    · cases h
  · cases h

/-- Reads a list of CBOR byte strings, failing closed on any non-bytes element. -/
def readCborBytesList : List Cbor.Value → Option (List Bytes)
  | [] => some []
  | .bytes b :: rest => (readCborBytesList rest).map (b :: ·)
  | _ :: _ => none

private theorem readCborBytesList_exact :
    ∀ {xs : List Cbor.Value} {bs : List Bytes},
      readCborBytesList xs = some bs → bs.map Cbor.Value.bytes = xs
  | [], [], _ => rfl
  | [], _ :: _, h => by simp [readCborBytesList] at h
  | .bytes b :: xs, bs, h => by
    simp only [readCborBytesList, Option.map_eq_some_iff] at h
    obtain ⟨tail, hTail, rfl⟩ := h
    simp [readCborBytesList_exact hTail]
  | .uint _ :: _, _, h | .text _ :: _, _, h | .array _ :: _, _, h | .map _ :: _, _, h => by
    simp [readCborBytesList] at h

/-- Canonical CBOR layout for `ManifestMeta`:
`[mediaType, blobRefs, manifestRefs, subjectOpt, contentValue contentRef]`. -/
def manifestMetaLayout : Format.Layout ManifestMeta where
  toValue m := .array [
    .bytes m.mediaType,
    .array (m.blobRefs.map Cbor.Value.bytes),
    .array (m.manifestRefs.map Cbor.Value.bytes),
    match m.subject with
    | none => .array []
    | some s => .array [.bytes s],
    Format.Node.contentValue m.contentRef
  ]
  fromValue
    | .array [.bytes mt, .array bvs, .array mvs, .array svs, refV] =>
      let readSubj : List Cbor.Value → Option (Option Bytes)
        | [] => some none
        | [.bytes s] => if (parseDigest s).isSome then some (some s) else none
        | _ => none
      (readCborBytesList bvs).bind fun brs =>
        (readCborBytesList mvs).bind fun mrs =>
          (readSubj svs).bind fun subj =>
            (Format.Node.readContent refV).bind fun ref =>
              if brs.all validHash && mrs.all (fun d => (parseDigest d).isSome) then
                some ⟨mt, brs, mrs, subj, ref⟩
              else none
    | _ => none

theorem manifestMetaLayout_exact : manifestMetaLayout.Exact := by
  intro v m h
  simp only [manifestMetaLayout] at h ⊢
  split at h
  · rename_i mt bvs mvs svs refV
    simp only [Option.bind_eq_some_iff] at h
    obtain ⟨brs, hBrs, mrs, hMrs, subj, hSubj, ref, hRef, hIf⟩ := h
    split at hIf
    · cases hIf
      have hB := readCborBytesList_exact hBrs
      have hM := readCborBytesList_exact hMrs
      have hC := Format.Node.contentValue_of_readContent refV ref hRef
      cases svs with
      | nil =>
        cases hSubj
        simp [hB, hM, hC]
      | cons s0 srest =>
        cases srest with
        | nil =>
          cases s0 <;> simp at hSubj
          obtain ⟨_, rfl⟩ := hSubj
          simp [hB, hM, hC]
        | cons _ _ => simp at hSubj
    · cases hIf
  · cases h

/-- Encodes a live tag target under `t/<repo>:<tag>` (raw `sha256:<64-hex>`
digest bytes; deletions use unified `EntryKind.tombstone`). -/
def encodeTagMeta (digest : Bytes) : Bytes := digest

/-- Decodes a live tag target, failing closed (`none`) on any invalid digest. -/
def decodeTagMeta (bs : Bytes) : Option Bytes :=
  if (parseDigest bs).isSome then some bs else none

theorem decodeTagMeta_encode {digest : Bytes} (hd : (parseDigest digest).isSome = true) :
    decodeTagMeta (encodeTagMeta digest) = some digest := by
  simp [encodeTagMeta, decodeTagMeta, hd]

/-- Live referrer descriptor metadata `(size, mediaType)` stored under
`r/<repo>:<subject>:<referrer>` (deletions use unified `EntryKind.tombstone`). -/
structure ReferrerMeta where
  size : Nat
  mediaType : Bytes
  deriving DecidableEq, Repr

/-- Encodes `ReferrerMeta`: `seqText size ++ mediaType`. -/
def encodeReferrerMeta (rm : ReferrerMeta) : Bytes :=
  Format.Keys.seqText rm.size ++ rm.mediaType

/-- Decodes `ReferrerMeta`, failing closed (`none`) on any malformed prefix or
out-of-range size (`≥ Format.Keys.seqLimit`). -/
def decodeReferrerMeta (bs : Bytes) : Option ReferrerMeta :=
  if bs.length ≥ 20 then
    (Format.Keys.number (bs.take 20)).bind fun sz =>
      if sz < Format.Keys.seqLimit then some ⟨sz, bs.drop 20⟩ else none
  else none

theorem decodeReferrerMeta_encode {rm : ReferrerMeta} (hSz : rm.size < Format.Keys.seqLimit) :
    decodeReferrerMeta (encodeReferrerMeta rm) = some rm := by
  have hLen20 : (Format.Keys.seqText rm.size).length = 20 := by
    simp [Format.Keys.seqText, Format.Keys.digits_length, Format.Keys.seqWidth]
  have hGe : (Format.Keys.seqText rm.size ++ rm.mediaType).length ≥ 20 := by
    simp only [List.length_append, hLen20]; omega
  have hTake : (Format.Keys.seqText rm.size ++ rm.mediaType).take 20 = Format.Keys.seqText rm.size := by
    rw [← hLen20, List.take_left]
  have hDrop : (Format.Keys.seqText rm.size ++ rm.mediaType).drop 20 = rm.mediaType := by
    rw [← hLen20, List.drop_left]
  have hNum : Format.Keys.number (Format.Keys.seqText rm.size) = some rm.size := by
    unfold Format.Keys.seqText
    exact Format.Keys.number_digits (Nat.lt_trans hSz Format.Keys.seqLimit_lt_pow)
  cases rm
  simp only [encodeReferrerMeta, decodeReferrerMeta, hGe, ↓reduceIte, hTake, hDrop, hNum,
    Option.bind_some, hSz]

/-! ## Protocol types -/

/-- How a request names a manifest. -/
inductive Reference where
  /-- By tag. -/
  | tag (name : Bytes)
  /-- By digest. -/
  | digest (digest : Bytes)
  deriving DecidableEq, Repr

/-- One descriptor returned by the OCI v1.1 Referrers API. -/
structure Referrer where
  /-- The referrer manifest's digest (`sha256:<hex>`). -/
  digest : Bytes
  /-- The referrer manifest's byte length. -/
  size : Nat
  /-- The referrer manifest's persisted `Content-Type`. -/
  mediaType : Bytes
  deriving DecidableEq, Repr

/-- Why a request is refused. The names are the registry's error codes. -/
inductive Error where
  /-- The bytes do not have the digest the request states, or the digest is
  not `sha256:` and 64 hexadecimal digits. -/
  | digestInvalid
  /-- The repository name is not valid. -/
  | nameInvalid
  /-- The tag is not valid. -/
  | tagInvalid
  /-- The manifest references a blob the registry does not hold. -/
  | manifestBlobUnknown
  /-- There is no such manifest (or a referenced child manifest is absent). -/
  | manifestUnknown
  /-- There is no such blob. -/
  | blobUnknown
  /-- The blob or child manifest is referenced and cannot be deleted (or a
  referenced child manifest cannot be overwritten as an index). -/
  | denied
  deriving DecidableEq, Repr

/-- Deterministically parsed manifest metadata extracted from manifest `bytes`. -/
structure ParsedManifest where
  /-- Blob SHA-256 hex hashes referenced by the manifest. -/
  refs : List Bytes
  /-- Child manifest digests referenced by an image index. -/
  manifestRefs : List Bytes
  /-- Optional OCI 1.1 `subject` digest. -/
  subject : Option Bytes
  deriving DecidableEq, Repr

/-- One request on a repository. Digests are in the registry's text form,
`sha256:` and 64 hexadecimal digits. -/
inductive Request where
  /-- `HEAD` of a blob. -/
  | headBlob (digest : Bytes)
  /-- `GET` of a blob. -/
  | getBlob (digest : Bytes)
  /-- The `PUT` that completes a blob upload. -/
  | putBlob (digest : Bytes) (bytes : Bytes)
  /-- A cross-repository mount of a blob from repository `source`. -/
  | mountBlob (source digest : Bytes)
  /-- `HEAD` of a manifest. -/
  | headManifest (reference : Reference)
  /-- `GET` of a manifest. -/
  | getManifest (reference : Reference)
  /-- `PUT` of a manifest or image index, with its `Content-Type`, blob
  digests, child manifest digests, and optional OCI v1.1 `subject` digest. -/
  | putManifest (reference : Reference) (bytes : Bytes) (mediaType : Bytes)
      (refs : List Bytes) (manifestRefs : List Bytes) (subject : Option Bytes)
  /-- The tag list. -/
  | listTags
  /-- OCI v1.1 Referrers API: `GET /v2/<name>/referrers/<digest>`. -/
  | referrers (subject : Bytes)
  /-- `DELETE` of a manifest by digest. -/
  | deleteManifest (digest : Bytes)
  /-- `DELETE` of a tag (`DELETE /v2/<name>/manifests/<tag>`). -/
  | deleteTag (name : Bytes)
  /-- `DELETE` of a blob. -/
  | deleteBlob (digest : Bytes)
  deriving DecidableEq, Repr

/-- A request and the repository name it is addressed to. -/
structure Call where
  /-- The repository name, as in the URL. -/
  repo : Bytes
  /-- The request. -/
  request : Request
  deriving DecidableEq, Repr

/-- The answer to a request. -/
inductive Response where
  /-- The blob exists and has this size. -/
  | found (size : Nat)
  /-- The blob's bytes. -/
  | blob (bytes : Bytes)
  /-- `HEAD` of a manifest: its digest, byte length, and persisted `Content-Type`. -/
  | manifestHead (digest : Bytes) (size : Nat) (mediaType : Bytes)
  /-- `GET` of a manifest: its digest, bytes, and persisted `Content-Type`. -/
  | manifest (digest bytes mediaType : Bytes)
  /-- The repository's tags. -/
  | tags (names : List Bytes)
  /-- OCI v1.1 Referrers descriptors. -/
  | referrers (descriptors : List Referrer)
  /-- The blob or manifest was stored under this digest. -/
  | created (digest : Bytes)
  /-- The blob is available to the repository (`201 Created`); nothing was written. -/
  | mounted
  /-- Cross-repository mount miss: fall back to a regular upload session
  (`202 Accepted` per OCI Distribution Spec v1.1); nothing was written. -/
  | uploadFallback
  /-- The blob, manifest, or tag was deleted. -/
  | deleted
  /-- The request was refused. -/
  | refused (error : Error)
  deriving DecidableEq, Repr

/-- The verb a request's token must grant: `read` for reads, `commit` for
writes and cross-repository mounts. -/
def Request.verb : Request → Authz.Verb
  | .headBlob _ | .getBlob _ | .headManifest _ | .getManifest _ | .listTags | .referrers _ => .read
  | _ => .commit

/-! ## Unified Catalog State, WAL Staging, and Multimap Projection -/

/-- Upserts `(k, v)` into an association list, keeping keys unique. -/
def upsertAssoc {α β : Type} [DecidableEq α] (k : α) (v : β) : List (α × β) → List (α × β)
  | [] => [(k, v)]
  | (k', v') :: rest =>
    if k' = k then (k, v) :: rest else (k', v') :: upsertAssoc k v rest

/-- Removes `k` from an association list. -/
def eraseAssoc {α β : Type} [DecidableEq α] (k : α) : List (α × β) → List (α × β)
  | [] => []
  | (k', v') :: rest =>
    if k' = k then eraseAssoc k rest else (k', v') :: eraseAssoc k rest

theorem lookup_upsertAssoc {α β : Type} [DecidableEq α] [BEq α] [LawfulBEq α]
    (k q : α) (v : β) (xs : List (α × β)) :
    (upsertAssoc k v xs).lookup q = if q = k then some v else xs.lookup q := by
  induction xs with
  | nil =>
    by_cases h : q = k
    · subst h; simp [upsertAssoc]
    · have hB : (q == k) = false := beq_false_of_ne h
      simp [upsertAssoc, List.lookup, h, hB]
  | cons p rest ih =>
    obtain ⟨k', v'⟩ := p
    simp only [upsertAssoc]
    by_cases hk : k' = k
    · subst hk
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

theorem lookup_eraseAssoc {α β : Type} [DecidableEq α] [BEq α] [LawfulBEq α]
    (k q : α) (xs : List (α × β)) :
    (eraseAssoc k xs).lookup q = if q = k then none else xs.lookup q := by
  induction xs with
  | nil => simp [eraseAssoc, List.lookup]
  | cons p rest ih =>
    obtain ⟨k', v'⟩ := p
    simp only [eraseAssoc]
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

theorem nodup_keys_upsertAssoc {α β : Type} [DecidableEq α] {k : α} {v : β} {xs : List (α × β)}
    (hNd : (xs.map Prod.fst).Nodup) : ((upsertAssoc k v xs).map Prod.fst).Nodup := by
  induction xs with
  | nil => simp [upsertAssoc]
  | cons p rest ih =>
    obtain ⟨k', v'⟩ := p
    simp only [List.map_cons, List.nodup_cons] at hNd
    simp only [upsertAssoc]
    by_cases hk : k' = k
    · subst hk
      simp [hNd.1, hNd.2]
    · simp only [hk, ↓reduceIte, List.map_cons, List.nodup_cons]
      refine ⟨?_, ih hNd.2⟩
      intro hIn
      have hMem : k' ∈ rest.map Prod.fst ∨ k' = k := by
        clear hNd ih
        induction rest with
        | nil =>
          simp only [upsertAssoc, List.map_cons, List.map_nil, List.mem_singleton] at hIn
          exact .inr hIn
        | cons q qs ih2 =>
          simp only [upsertAssoc] at hIn
          split at hIn
          · simp only [List.map_cons, List.mem_cons] at hIn
            rcases hIn with rfl | hTl
            · exact .inr rfl
            · exact .inl (List.mem_cons_of_mem _ hTl)
          · simp only [List.map_cons, List.mem_cons] at hIn
            rcases hIn with rfl | hTl
            · exact .inl List.mem_cons_self
            · rcases ih2 hTl with hL | hR
              · exact .inl (List.mem_cons_of_mem _ hL)
              · exact .inr hR
      rcases hMem with hInRest | hEq
      · exact hNd.1 hInRest
      · exact hk hEq

theorem nodup_keys_eraseAssoc {α β : Type} [DecidableEq α] (k : α) {xs : List (α × β)}
    (hNd : (xs.map Prod.fst).Nodup) : ((eraseAssoc k xs).map Prod.fst).Nodup := by
  induction xs with
  | nil => simp [eraseAssoc]
  | cons p rest ih =>
    obtain ⟨k', v'⟩ := p
    simp only [List.map_cons, List.nodup_cons] at hNd
    simp only [eraseAssoc]
    split
    · exact ih hNd.2
    · simp only [List.map_cons, List.nodup_cons]
      refine ⟨?_, ih hNd.2⟩
      intro hIn
      have hSub : k' ∈ (eraseAssoc k rest).map Prod.fst → k' ∈ rest.map Prod.fst := by
        clear hNd ih hIn
        induction rest with
        | nil => intro ha; simp [eraseAssoc] at ha
        | cons q qs ih2 =>
          intro ha
          simp only [eraseAssoc] at ha
          split at ha
          · exact List.mem_cons_of_mem _ (ih2 ha)
          · simp only [List.map_cons, List.mem_cons] at ha ⊢
            rcases ha with rfl | hTl
            · exact .inl rfl
            · exact .inr (ih2 hTl)
      exact hNd.1 (hSub hIn)

/-- Per-entry provenance attribution for an OCI multimap record in `ns = "oci"`. -/
structure OciAttribution where
  attestedAt : Nat := 0
  writerTokenId : Digest := Wal.genesisHash
  originClaims : List Multimap.Label := []
  deriving DecidableEq, Repr

/-- Unified OCI Distribution Spec v1.1 state over `ns = "oci"` + `Wal.MicroBatch`. -/
structure CatalogState where
  /-- Disclosure domain governing canonical WAL hashing and `variantId` derivation. -/
  domain : Domains.Domain := .public
  /-- Live blobs keyed by 64-hex SHA-256 hash (`b/<hash>`). -/
  blobs : List (Bytes × Bytes) := []
  /-- Live manifests and image indexes keyed by `(repo, digest)` (`m/<repo>:<digest>`). -/
  manifests : List ((Bytes × Bytes) × (Bytes × ManifestMeta)) := []
  /-- Live tag bindings keyed by `(repo, tag)` (`t/<repo>:<tag>`). -/
  tags : List ((Bytes × Bytes) × Bytes) := []
  /-- Live OCI v1.1 referrer index records keyed by `(repo, subject, referrer)` (`r/<repo>:<subj>:<ref>`). -/
  referrers : List ((Bytes × Bytes × Bytes) × ReferrerMeta) := []
  /-- Per-key provenance attribution (`attestedAt`, `writerTokenId`, `originClaims`)
  recorded when each OCI key (`b/...`, `m/...`, `t/...`, `r/...`) is written. -/
  attributions : List (Bytes × OciAttribution) := []
  /-- Active recall/quarantine set enforced fail-closed across all OCI read endpoints. -/
  recalls : Provenance.RecallSet := ⟨[]⟩
  /-- Pending WAL micro-batch staging `ns = "oci"` entries before segment flush. -/
  batch : Wal.MicroBatch := Wal.MicroBatch.empty 256 65536
  /-- Monotonic gateway timestamp for WAL entry attestation. -/
  now : Nat := 0
  deriving DecidableEq, Repr

/-- Empty OCI registry state. -/
def CatalogState.empty : CatalogState := {}

/-- Looks up the per-key provenance attribution for an OCI multimap key. -/
def CatalogState.attrOf (st : CatalogState) (key : Bytes) : OciAttribution :=
  (st.attributions.lookup key).getD {}

/-- Builds one live `Wal.WalEntry` in `ns = "oci"`. -/
def mkOciWalEntry (key : Bytes) (cid : Digest) (mmeta : Bytes) (now : Nat) : Wal.WalEntry where
  ns := ociNamespace
  key := key
  contentId := cid
  metadata := mmeta
  attestedAt := now
  kind := .live

/-- Builds one canonical live `Multimap.Record` in `ns = "oci"` matching
`Multimap.recordOfAttributed` (`Wal.computeVariantId`, `Wal.computeUnsignedPayloadHash`,
real `writerTokenId`, canonicalized `originClaims`, and per-entry `attestedAt`). -/
def mkOciRecord (domain : Domains.Domain) (key : Bytes) (cid : Digest) (mmeta : Bytes)
    (attr : OciAttribution := {}) : Multimap.Record :=
  let e := mkOciWalEntry key cid mmeta attr.attestedAt
  let vid := Wal.computeVariantId domain attr.writerTokenId e
  let uph := Wal.computeUnsignedPayloadHash domain e
  { rkey := ⟨ociNamespace, key, vid⟩
    val := {
      contentId := cid
      unsignedPayloadHash := uph
      writerTokenId := attr.writerTokenId
      metadata := mmeta
      originClaims := Multimap.sortLabels attr.originClaims
      attestedAt := attr.attestedAt
      kind := .live
    } }

/-- Projects a canonical `ns = "oci"` `Multimap.Record` to its
`Provenance.Variant` for `Provenance.isRecalled` filtering. -/
def ociRecordToVariant (rec : Multimap.Record) : Provenance.Variant where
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

/-- Whether an OCI multimap record is recalled under `st.recalls`. -/
def isOciRecordRecalled (st : CatalogState) (rec : Multimap.Record) : Bool :=
  Provenance.isRecalled st.recalls (ociRecordToVariant rec)

/-- Builds one first-class `EntryKind.tombstone` `Wal.WalEntry` in `ns = "oci"`. -/
def mkOciTombstoneEntry (key : Bytes) (now : Nat) : Wal.WalEntry where
  ns := ociNamespace
  key := key
  contentId := Wal.genesisHash
  metadata := []
  attestedAt := now
  kind := .tombstone

/-- Projects a `CatalogState` to its canonical L1+L0 `Multimap.Multimap` in
`ns = "oci"`, preserving each entry's individual `attestedAt`, `writerTokenId`,
and `originClaims` without overwriting timestamps with `st.now`. -/
def CatalogState.toMultimap (st : CatalogState) : Multimap.Multimap :=
  let blobRecs := st.blobs.map fun (h, bs) =>
    let k := blobKey h
    mkOciRecord st.domain k (ociBlobContentId bs) (blobMetaLayout.encode (inlineBlobMeta bs)) (st.attrOf k)
  let manRecs := st.manifests.map fun ((repo, d), (bs, mmeta)) =>
    let k := manifestKey repo d
    mkOciRecord st.domain k (ociManifestContentId bs) (manifestMetaLayout.encode mmeta) (st.attrOf k)
  let tagRecs := st.tags.map fun ((repo, t), d) =>
    let k := tagKey repo t
    let payload := encodeTagMeta d
    mkOciRecord st.domain k (ociTagContentId payload) payload (st.attrOf k)
  let refRecs := st.referrers.map fun ((repo, subj, ref), rm) =>
    let k := referrerKey repo subj ref
    let payload := encodeReferrerMeta rm
    mkOciRecord st.domain k (ociReferrerContentId payload) payload (st.attrOf k)
  Multimap.normalize (blobRecs ++ manRecs ++ tagRecs ++ refRecs)

/-- `toMultimap` ALWAYS produces a `Multimap.Canonical` multimap. -/
theorem toMultimap_canonical (st : CatalogState) : Multimap.Canonical st.toMultimap :=
  Multimap.normalize_canonical _

/-! ## Soundness invariant -/

/-- A `CatalogState` is sound when:
* all maps have deduplicated keys,
* every blob is stored under its own SHA-256 hex digest,
* every manifest is stored under a valid repo and its own `digestOf bytes`,
  every blob it references exists, every child manifest an index references
  exists as a leaf manifest in the same repo, and any `subject` is a valid
  digest distinct from its own digest with a matching live referrer record,
* every live tag belongs to a valid repo/tag and targets a present manifest,
* every live referrer record corresponds to a present manifest in the same repo
  carrying that `subject`, size, and `mediaType`. -/
structure Sound (st : CatalogState) : Prop where
  blobsNodup : (st.blobs.map Prod.fst).Nodup
  manifestsNodup : (st.manifests.map Prod.fst).Nodup
  tagsNodup : (st.tags.map Prod.fst).Nodup
  referrersNodup : (st.referrers.map Prod.fst).Nodup
  blobs : ∀ hash bytes, st.blobs.lookup hash = some bytes → hash = sha256Hex bytes
  manifests : ∀ repo digest bytes mmeta, st.manifests.lookup (repo, digest) = some (bytes, mmeta) →
    validRepo repo = true ∧ digest = digestOf bytes ∧
    (∀ h ∈ mmeta.blobRefs, (st.blobs.lookup h).isSome = true) ∧
    (∀ c ∈ mmeta.manifestRefs, ∃ cb cmeta,
      st.manifests.lookup (repo, c) = some (cb, cmeta) ∧ cmeta.manifestRefs = []) ∧
    (∀ s, mmeta.subject = some s →
      (parseDigest s).isSome = true ∧ s ≠ digest ∧ mmeta.manifestRefs = [] ∧
      st.referrers.lookup (repo, s, digest) = some ⟨bytes.length, mmeta.mediaType⟩)
  tags : ∀ repo name d, st.tags.lookup (repo, name) = some d →
    validRepo repo = true ∧ validTag name = true ∧
    (st.manifests.lookup (repo, d)).isSome = true
  referrers : ∀ repo subj ref rm, st.referrers.lookup (repo, subj, ref) = some rm →
    validRepo repo = true ∧ (parseDigest subj).isSome = true ∧ (parseDigest ref).isSome = true ∧
    rm.size < Format.Keys.seqLimit ∧
    ∃ bytes mmeta, st.manifests.lookup (repo, ref) = some (bytes, mmeta) ∧
      mmeta.subject = some subj ∧ bytes.length = rm.size ∧ mmeta.mediaType = rm.mediaType

/-- Empty `CatalogState` is `Sound`. -/
theorem empty_sound : Sound CatalogState.empty where
  blobsNodup := List.nodup_nil
  manifestsNodup := List.nodup_nil
  tagsNodup := List.nodup_nil
  referrersNodup := List.nodup_nil
  blobs _ _ h := by cases h
  manifests _ _ _ _ h := by cases h
  tags _ _ _ h := by cases h
  referrers _ _ _ _ h := by cases h

/-- **Blob Closure Invariant (`blobs_present`):** Every blob referenced by any
present manifest in a sound registry is present in the registry. -/
theorem blobs_present {st : CatalogState} (hs : Sound st)
    {repo digest bytes : Bytes} {mmeta : ManifestMeta} {hash : Bytes}
    (hMan : st.manifests.lookup (repo, digest) = some (bytes, mmeta))
    (hRef : hash ∈ mmeta.blobRefs) :
    (st.blobs.lookup hash).isSome = true :=
  (hs.manifests repo digest bytes mmeta hMan).2.2.1 hash hRef

/-- **Index Child Closure Invariant (`index_children_present`):** Every child
manifest referenced by a present image index in a sound registry is a present
leaf manifest in the same repository. -/
theorem index_children_present {st : CatalogState} (hs : Sound st)
    {repo digest bytes : Bytes} {mmeta : ManifestMeta} {child : Bytes}
    (hMan : st.manifests.lookup (repo, digest) = some (bytes, mmeta))
    (hChild : child ∈ mmeta.manifestRefs) :
    ∃ cb cmeta, st.manifests.lookup (repo, child) = some (cb, cmeta) ∧ cmeta.manifestRefs = [] :=
  (hs.manifests repo digest bytes mmeta hMan).2.2.2.1 child hChild

/-! ## Reads and Native `Multimap.prefixScan` Queries -/

/-- Reads a non-recalled blob by its 64-hex hash, enforcing `st.recalls` fail-closed. -/
def getBlob (st : CatalogState) (hash : Bytes) : Option Bytes :=
  (st.blobs.lookup hash).bind fun bytes =>
    let k := blobKey hash
    let record := mkOciRecord st.domain k (ociBlobContentId bytes)
      (blobMetaLayout.encode (inlineBlobMeta bytes)) (st.attrOf k)
    if isOciRecordRecalled st record then none else some bytes

/-- Resolves a non-recalled live tag target in `repo`, enforcing `st.recalls` fail-closed. -/
def getTag (st : CatalogState) (repo name : Bytes) : Option Bytes :=
  (st.tags.lookup (repo, name)).bind fun digest =>
    let k := tagKey repo name
    let payload := encodeTagMeta digest
    let record := mkOciRecord st.domain k (ociTagContentId payload) payload (st.attrOf k)
    if isOciRecordRecalled st record then none else some digest

/-- Alias for `getTag` matching OCI tag-resolution terminology. -/
abbrev resolveTag (st : CatalogState) (repo name : Bytes) : Option Bytes :=
  getTag st repo name

/-- Reads a non-recalled manifest by digest, returning `(digest, bytes, mediaType)`. -/
def getManifestByDigest (st : CatalogState) (repo digest : Bytes) :
    Option (Bytes × Bytes × Bytes) :=
  (st.manifests.lookup (repo, digest)).bind fun (bytes, mmeta) =>
    let k := manifestKey repo digest
    let record := mkOciRecord st.domain k (ociManifestContentId bytes)
      (manifestMetaLayout.encode mmeta) (st.attrOf k)
    if isOciRecordRecalled st record then none else some (digest, bytes, mmeta.mediaType)

/-- Reads a non-recalled manifest by tag or digest, returning `(digest, bytes, mediaType)`. -/
def getManifest (st : CatalogState) (repo : Bytes) : Reference → Option (Bytes × Bytes × Bytes)
  | .tag name =>
    (resolveTag st repo name).bind fun digest =>
      getManifestByDigest st repo digest
  | .digest digest =>
    getManifestByDigest st repo digest

/-- Lists all non-recalled live tags of `repo` via native `Multimap.prefixScan` over
`ns = "oci"` with prefix `"t/" ++ repo ++ ":"`, filtering out tombstones, recalled
tag or target-manifest records, and tags whose target manifest is absent. -/
def tagsList (st : CatalogState) (repo : Bytes) : List Bytes :=
  if !validRepo repo then []
  else
    let scanned := Multimap.prefixScan st.toMultimap ociNamespace (tagPrefix repo)
    scanned.filterMap fun rec =>
      if rec.val.kind != .live || isOciRecordRecalled st rec then none
      else
        match OciKey.decode rec.rkey.key, decodeTagMeta rec.val.metadata with
        | some (.tag r name), some digest =>
          if r == repo && (getManifestByDigest st repo digest).isSome then some name else none
        | _, _ => none

/-- Lists all non-recalled OCI v1.1 referrer descriptors for `subject` in `repo` via
native `Multimap.prefixScan` over `ns = "oci"` with prefix `"r/" ++ repo ++ ":" ++ subject ++ ":"`,
filtering out tombstones, recalled referrer or manifest records, and absent manifests. -/
def referrersList (st : CatalogState) (repo subject : Bytes) : List Referrer :=
  if !validRepo repo || !(parseDigest subject).isSome then []
  else
    let scanned := Multimap.prefixScan st.toMultimap ociNamespace (referrerPrefix repo subject)
    scanned.filterMap fun rec =>
      if rec.val.kind != .live || isOciRecordRecalled st rec then none
      else
        match OciKey.decode rec.rkey.key, decodeReferrerMeta rec.val.metadata with
        | some (.referrer r subj refDigest), some rm =>
          if r == repo && subj == subject && (getManifestByDigest st repo refDigest).isSome then
            some ⟨refDigest, rm.size, rm.mediaType⟩
          else none
        | _, _ => none

private theorem mem_insert_fresh {x : Multimap.Record} {m : Multimap.Multimap}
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
  | nil =>
    intro r
    simp [Multimap.insert, hEqX]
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

private theorem mem_normalize_fresh {xs : List Multimap.Record}
    (hClaims : ∀ x ∈ xs, Multimap.sortLabels x.val.originClaims = x.val.originClaims)
    (hUniq : (xs.map (fun r => r.rkey)).Nodup) :
    ∀ r, r ∈ Multimap.normalize xs ↔ r ∈ xs := by
  have step : ∀ (ys : List Multimap.Record) (acc : Multimap.Multimap),
      (∀ x ∈ ys, Multimap.sortLabels x.val.originClaims = x.val.originClaims) →
      (ys.map (fun r => r.rkey)).Nodup →
      (∀ x ∈ ys, ∀ y ∈ acc, y.rkey ≠ x.rkey) →
      ∀ r, r ∈ ys.foldl (fun m x => Multimap.insert x m) acc ↔ r ∈ ys ∨ r ∈ acc := by
    intro ys
    induction ys with
    | nil => intro acc _ _ _ r; simp
    | cons x tl ih =>
      intro acc hCl hNd hDisj r
      simp only [List.map_cons, List.nodup_cons] at hNd
      simp only [List.foldl_cons]
      have hIns := mem_insert_fresh (hCl x List.mem_cons_self) (hDisj x List.mem_cons_self)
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

private theorem lookup_mem_iff_nodup {α β : Type} [DecidableEq α] [BEq α] [LawfulBEq α]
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

private theorem nodup_map_inj {α β : Type} {f : α → β} {xs : List α}
    (hNd : xs.Nodup) (hInj : ∀ a ∈ xs, ∀ b ∈ xs, f a = f b → a = b) :
    (xs.map f).Nodup := by
  induction xs with
  | nil => exact List.nodup_nil
  | cons x rest ih =>
    simp only [List.nodup_cons] at hNd
    simp only [List.map_cons, List.nodup_cons, List.mem_map]
    refine ⟨?_, ih hNd.2 (fun a ha b hb => hInj a (List.mem_cons_of_mem _ ha) b (List.mem_cons_of_mem _ hb))⟩
    rintro ⟨y, hy, hEq⟩
    have := hInj y (List.mem_cons_of_mem _ hy) x List.mem_cons_self hEq
    subst this
    exact hNd.1 hy

private theorem nodup_keys_of_fst {α β : Type} {xs : List (α × β)} (hNd : (xs.map Prod.fst).Nodup) :
    xs.Nodup := by
  induction xs with
  | nil => exact List.nodup_nil
  | cons x rest ih =>
    simp only [List.map_cons, List.nodup_cons] at hNd
    refine List.nodup_cons.mpr ⟨fun hIn => hNd.1 (List.mem_map_of_mem (f := Prod.fst) hIn), ih hNd.2⟩

private theorem mem_toMultimap_iff (st : CatalogState) (rec : Multimap.Record)
    (hs : Sound st) :
    rec ∈ st.toMultimap ↔
      (∃ h bs, st.blobs.lookup h = some bs ∧
        rec = mkOciRecord st.domain (blobKey h) (ociBlobContentId bs)
          (blobMetaLayout.encode (inlineBlobMeta bs)) (st.attrOf (blobKey h))) ∨
      (∃ repo d bs mmeta, st.manifests.lookup (repo, d) = some (bs, mmeta) ∧
        rec = mkOciRecord st.domain (manifestKey repo d) (ociManifestContentId bs)
          (manifestMetaLayout.encode mmeta) (st.attrOf (manifestKey repo d))) ∨
      (∃ repo t d, st.tags.lookup (repo, t) = some d ∧
        rec = mkOciRecord st.domain (tagKey repo t) (ociTagContentId (encodeTagMeta d))
          (encodeTagMeta d) (st.attrOf (tagKey repo t))) ∨
      (∃ repo subj ref rm, st.referrers.lookup (repo, subj, ref) = some rm ∧
        rec = mkOciRecord st.domain (referrerKey repo subj ref)
          (ociReferrerContentId (encodeReferrerMeta rm))
          (encodeReferrerMeta rm) (st.attrOf (referrerKey repo subj ref))) := by
  let blobRecs := st.blobs.map fun (h, bs) =>
    let k := blobKey h
    mkOciRecord st.domain k (ociBlobContentId bs) (blobMetaLayout.encode (inlineBlobMeta bs)) (st.attrOf k)
  let manRecs := st.manifests.map fun ((repo, d), (bs, mmeta)) =>
    let k := manifestKey repo d
    mkOciRecord st.domain k (ociManifestContentId bs) (manifestMetaLayout.encode mmeta) (st.attrOf k)
  let tagRecs := st.tags.map fun ((repo, t), d) =>
    let k := tagKey repo t
    let payload := encodeTagMeta d
    mkOciRecord st.domain k (ociTagContentId payload) payload (st.attrOf k)
  let refRecs := st.referrers.map fun ((repo, subj, ref), rm) =>
    let k := referrerKey repo subj ref
    let payload := encodeReferrerMeta rm
    mkOciRecord st.domain k (ociReferrerContentId payload) payload (st.attrOf k)
  let raw := blobRecs ++ manRecs ++ tagRecs ++ refRecs
  have raw_mem_iff : ∀ r, r ∈ raw ↔
      (∃ h bs, st.blobs.lookup h = some bs ∧
        r = mkOciRecord st.domain (blobKey h) (ociBlobContentId bs)
          (blobMetaLayout.encode (inlineBlobMeta bs)) (st.attrOf (blobKey h))) ∨
      (∃ repo d bs mmeta, st.manifests.lookup (repo, d) = some (bs, mmeta) ∧
        r = mkOciRecord st.domain (manifestKey repo d) (ociManifestContentId bs)
          (manifestMetaLayout.encode mmeta) (st.attrOf (manifestKey repo d))) ∨
      (∃ repo t d, st.tags.lookup (repo, t) = some d ∧
        r = mkOciRecord st.domain (tagKey repo t) (ociTagContentId (encodeTagMeta d))
          (encodeTagMeta d) (st.attrOf (tagKey repo t))) ∨
      (∃ repo subj ref rm, st.referrers.lookup (repo, subj, ref) = some rm ∧
        r = mkOciRecord st.domain (referrerKey repo subj ref)
          (ociReferrerContentId (encodeReferrerMeta rm))
          (encodeReferrerMeta rm) (st.attrOf (referrerKey repo subj ref))) := by
    intro r
    simp only [raw, blobRecs, manRecs, tagRecs, refRecs, List.mem_append, List.mem_map, Prod.exists]
    constructor
    · rintro (((⟨h, bs, hIn, rfl⟩ | ⟨repo, d, bs, mmeta, hIn, rfl⟩) | ⟨repo, t, tv, hIn, rfl⟩) |
        ⟨repo, subj, ref, rv, hIn, rfl⟩)
      · exact .inl ⟨h, bs, (lookup_mem_iff_nodup hs.blobsNodup h bs).mpr hIn, rfl⟩
      · exact .inr (.inl ⟨repo, d, bs, mmeta,
          (lookup_mem_iff_nodup hs.manifestsNodup (repo, d) (bs, mmeta)).mpr hIn, rfl⟩)
      · exact .inr (.inr (.inl ⟨repo, t, tv, (lookup_mem_iff_nodup hs.tagsNodup (repo, t) tv).mpr hIn, rfl⟩))
      · exact .inr (.inr (.inr ⟨repo, subj, ref, rv,
          (lookup_mem_iff_nodup hs.referrersNodup (repo, subj, ref) rv).mpr hIn, rfl⟩))
    · rintro (⟨h, bs, hLk, rfl⟩ | ⟨repo, d, bs, mmeta, hLk, rfl⟩ | ⟨repo, t, tv, hLk, rfl⟩ |
        ⟨repo, subj, ref, rv, hLk, rfl⟩)
      · exact .inl (.inl (.inl ⟨h, bs, (lookup_mem_iff_nodup hs.blobsNodup h bs).mp hLk, rfl⟩))
      · exact .inl (.inl (.inr ⟨repo, d, bs, mmeta,
          (lookup_mem_iff_nodup hs.manifestsNodup (repo, d) (bs, mmeta)).mp hLk, rfl⟩))
      · exact .inl (.inr ⟨repo, t, tv, (lookup_mem_iff_nodup hs.tagsNodup (repo, t) tv).mp hLk, rfl⟩)
      · exact .inr ⟨repo, subj, ref, rv,
          (lookup_mem_iff_nodup hs.referrersNodup (repo, subj, ref) rv).mp hLk, rfl⟩
  have hClaims : ∀ x ∈ raw, Multimap.sortLabels x.val.originClaims = x.val.originClaims := by
    intro x hx
    rcases (raw_mem_iff x).mp hx with ⟨_, _, _, rfl⟩ | ⟨_, _, _, _, _, rfl⟩ |
      ⟨_, _, _, _, rfl⟩ | ⟨_, _, _, _, _, rfl⟩ <;> exact Multimap.sortLabels_idem _
  have hDisjApp : ∀ {α : Type} {a b : List α}, a.Nodup → b.Nodup →
      (∀ x ∈ a, x ∉ b) → (a ++ b).Nodup := fun ha hb hd =>
    List.nodup_append.mpr ⟨ha, hb, fun x hx y hy hEq => hd x hx (hEq ▸ hy)⟩
  have hBlobKeys : (blobRecs.map Multimap.Record.rkey).Nodup := by
    rw [List.map_map]
    refine nodup_map_inj (nodup_keys_of_fst hs.blobsNodup) fun a ha b hb hEq => ?_
    have hK : blobKey a.1 = blobKey b.1 := congrArg Multimap.RecordKey.key hEq
    have hA : a.1 = b.1 := List.append_cancel_left hK
    have hLkA := (lookup_mem_iff_nodup hs.blobsNodup a.1 a.2).mpr ha
    have hLkB := (lookup_mem_iff_nodup hs.blobsNodup b.1 b.2).mpr hb
    rw [hA, hLkB] at hLkA
    exact Prod.ext hA (Option.some.inj hLkA).symm
  have hManKeys : (manRecs.map Multimap.Record.rkey).Nodup := by
    rw [List.map_map]
    refine nodup_map_inj (nodup_keys_of_fst hs.manifestsNodup) fun a ha b hb hEq => ?_
    have hK : manifestKey a.1.1 a.1.2 = manifestKey b.1.1 b.1.2 := congrArg Multimap.RecordKey.key hEq
    have hLkA := (lookup_mem_iff_nodup hs.manifestsNodup a.1 a.2).mpr ha
    have hLkB := (lookup_mem_iff_nodup hs.manifestsNodup b.1 b.2).mpr hb
    have hMA := hs.manifests a.1.1 a.1.2 a.2.1 a.2.2 hLkA
    have hMB := hs.manifests b.1.1 b.1.2 b.2.1 b.2.2 hLkB
    have hva : (OciKey.manifest a.1.1 a.1.2).Valid = true := by
      simp [OciKey.Valid, hMA.1, hMA.2.1, parseDigest_digestOf]
    have hvb : (OciKey.manifest b.1.1 b.1.2).Valid = true := by
      simp [OciKey.Valid, hMB.1, hMB.2.1, parseDigest_digestOf]
    have hPair := OciKey.manifest.inj (ociKey_injective hva hvb hK)
    have hA : a.1 = b.1 := Prod.ext hPair.1 hPair.2
    rw [hA, hLkB] at hLkA
    exact Prod.ext hA (Option.some.inj hLkA).symm
  have hTagKeys : (tagRecs.map Multimap.Record.rkey).Nodup := by
    rw [List.map_map]
    refine nodup_map_inj (nodup_keys_of_fst hs.tagsNodup) fun a ha b hb hEq => ?_
    have hK : tagKey a.1.1 a.1.2 = tagKey b.1.1 b.1.2 := congrArg Multimap.RecordKey.key hEq
    have hLkA := (lookup_mem_iff_nodup hs.tagsNodup a.1 a.2).mpr ha
    have hLkB := (lookup_mem_iff_nodup hs.tagsNodup b.1 b.2).mpr hb
    have hTA := hs.tags a.1.1 a.1.2 a.2 hLkA
    have hTB := hs.tags b.1.1 b.1.2 b.2 hLkB
    have hva : (OciKey.tag a.1.1 a.1.2).Valid = true := by simp [OciKey.Valid, hTA.1, hTA.2.1]
    have hvb : (OciKey.tag b.1.1 b.1.2).Valid = true := by simp [OciKey.Valid, hTB.1, hTB.2.1]
    have hPair := OciKey.tag.inj (ociKey_injective hva hvb hK)
    have hA : a.1 = b.1 := Prod.ext hPair.1 hPair.2
    rw [hA, hLkB] at hLkA
    exact Prod.ext hA (Option.some.inj hLkA).symm
  have hRefKeys : (refRecs.map Multimap.Record.rkey).Nodup := by
    rw [List.map_map]
    refine nodup_map_inj (nodup_keys_of_fst hs.referrersNodup) fun a ha b hb hEq => ?_
    have hK : referrerKey a.1.1 a.1.2.1 a.1.2.2 = referrerKey b.1.1 b.1.2.1 b.1.2.2 :=
      congrArg Multimap.RecordKey.key hEq
    have hLkA := (lookup_mem_iff_nodup hs.referrersNodup a.1 a.2).mpr ha
    have hLkB := (lookup_mem_iff_nodup hs.referrersNodup b.1 b.2).mpr hb
    have hRA := hs.referrers a.1.1 a.1.2.1 a.1.2.2 a.2 hLkA
    have hRB := hs.referrers b.1.1 b.1.2.1 b.1.2.2 b.2 hLkB
    have hva : (OciKey.referrer a.1.1 a.1.2.1 a.1.2.2).Valid = true := by
      simp [OciKey.Valid, hRA.1, hRA.2.1, hRA.2.2.1]
    have hvb : (OciKey.referrer b.1.1 b.1.2.1 b.1.2.2).Valid = true := by
      simp [OciKey.Valid, hRB.1, hRB.2.1, hRB.2.2.1]
    obtain ⟨h1, h2, h3⟩ := OciKey.referrer.inj (ociKey_injective hva hvb hK)
    have hA : a.1 = b.1 := Prod.ext h1 (Prod.ext h2 h3)
    rw [hA, hLkB] at hLkA
    exact Prod.ext hA (Option.some.inj hLkA).symm
  have hHeadByte : ∀ {rk : Multimap.RecordKey},
      (rk ∈ blobRecs.map Multimap.Record.rkey → rk.key.head? = some 0x62) ∧
      (rk ∈ manRecs.map Multimap.Record.rkey → rk.key.head? = some 0x6D) ∧
      (rk ∈ tagRecs.map Multimap.Record.rkey → rk.key.head? = some 0x74) ∧
      (rk ∈ refRecs.map Multimap.Record.rkey → rk.key.head? = some 0x72) := by
    intro rk
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro h; simp only [blobRecs, List.map_map, List.mem_map] at h
      obtain ⟨_, _, rfl⟩ := h; rfl
    · intro h; simp only [manRecs, List.map_map, List.mem_map] at h
      obtain ⟨_, _, rfl⟩ := h; rfl
    · intro h; simp only [tagRecs, List.map_map, List.mem_map] at h
      obtain ⟨_, _, rfl⟩ := h; rfl
    · intro h; simp only [refRecs, List.map_map, List.mem_map] at h
      obtain ⟨_, _, rfl⟩ := h; rfl
  have hUniq : (raw.map Multimap.Record.rkey).Nodup := by
    simp only [raw, List.map_append]
    refine hDisjApp (hDisjApp (hDisjApp hBlobKeys hManKeys ?_) hTagKeys ?_) hRefKeys ?_
    · intro x hx hIn
      have h1 := (hHeadByte (rk := x)).1 hx
      have h2 := (hHeadByte (rk := x)).2.1 hIn
      rw [h1] at h2; cases h2
    · intro x hx hIn
      have hT := (hHeadByte (rk := x)).2.2.1 hIn
      rcases List.mem_append.mp hx with hB | hM
      · have h1 := (hHeadByte (rk := x)).1 hB; rw [h1] at hT; cases hT
      · have h1 := (hHeadByte (rk := x)).2.1 hM; rw [h1] at hT; cases hT
    · intro x hx hIn
      have hR := (hHeadByte (rk := x)).2.2.2 hIn
      rcases List.mem_append.mp hx with hBM | hT
      · rcases List.mem_append.mp hBM with hB | hM
        · have h1 := (hHeadByte (rk := x)).1 hB; rw [h1] at hR; cases hR
        · have h1 := (hHeadByte (rk := x)).2.1 hM; rw [h1] at hR; cases hR
      · have h1 := (hHeadByte (rk := x)).2.2.1 hT; rw [h1] at hR; cases hR
  change rec ∈ Multimap.normalize raw ↔ _
  rw [mem_normalize_fresh hClaims hUniq rec]
  exact raw_mem_iff rec

/-- **Exactness of Native `Multimap.prefixScan` Tag Listing (`tags_list_exact`):**
For any sound OCI catalog state and valid `repo`, `name ∈ tagsList st repo` iff
`st` holds a non-recalled live tag `(repo, name) ↦ digest` targeting a
non-recalled present manifest `digest` in `repo`. -/
theorem tags_list_exact {st : CatalogState} (hs : Sound st) {repo name : Bytes}
    (hRepo : validRepo repo = true) :
    name ∈ tagsList st repo ↔
      ∃ digest, resolveTag st repo name = some digest ∧
        (getManifestByDigest st repo digest).isSome = true := by
  unfold tagsList
  simp only [hRepo, Bool.not_true, Bool.false_eq_true, ↓reduceIte, List.mem_filterMap]
  constructor
  · rintro ⟨rec, hScan, hRes⟩
    have hInMm : rec ∈ st.toMultimap := (List.mem_filter.mp hScan).1
    split at hRes
    · cases hRes
    · rename_i hLiveNotRec
      have hNotRec : isOciRecordRecalled st rec = false := by
        cases hR : isOciRecordRecalled st rec with
        | false => rfl
        | true => exfalso; exact hLiveNotRec (by simp [hR])
      cases hDec : OciKey.decode rec.rkey.key with
      | none => simp [hDec] at hRes
      | some ok =>
        cases ok with
        | blob _ | manifest _ _ | referrer _ _ _ => simp [hDec] at hRes
        | tag r t =>
          simp only [hDec] at hRes
          cases hTv : decodeTagMeta rec.val.metadata with
          | none => simp [hTv] at hRes
          | some d =>
            simp only [hTv] at hRes
            split at hRes
            · rename_i hCond
              simp only [Option.some.injEq] at hRes
              subst hRes
              simp only [Bool.and_eq_true, beq_iff_eq] at hCond
              obtain ⟨rfl, hMan⟩ := hCond
              rcases (mem_toMultimap_iff st rec hs).mp hInMm with
                ⟨h, bs, hLk, rfl⟩ | ⟨r', d', bs, mmeta, hLk, rfl⟩ |
                ⟨r', t', d', hLk, rfl⟩ | ⟨r', s', f', rm', hLk, rfl⟩
              · have hv : (OciKey.blob h).Valid = true := by
                  rw [OciKey.Valid, hs.blobs h bs hLk]; exact validHash_sha256Hex bs
                have hDE : OciKey.decode (blobKey h) = some (.blob h) := ociKey_decode_encode hv
                simp only [mkOciRecord] at hDec
                rw [hDE] at hDec; cases hDec
              · have hM := hs.manifests r' d' bs mmeta hLk
                have hv : (OciKey.manifest r' d').Valid = true := by
                  simp [OciKey.Valid, hM.1, hM.2.1, parseDigest_digestOf]
                have hDE : OciKey.decode (manifestKey r' d') = some (.manifest r' d') := ociKey_decode_encode hv
                simp only [mkOciRecord] at hDec
                rw [hDE] at hDec; cases hDec
              · have hT := hs.tags r' t' d' hLk
                have hv : (OciKey.tag r' t').Valid = true := by simp [OciKey.Valid, hT.1, hT.2.1]
                have hDE : OciKey.decode (tagKey r' t') = some (.tag r' t') := ociKey_decode_encode hv
                simp only [mkOciRecord] at hDec
                rw [hDE] at hDec
                cases hDec
                cases hPd : (parseDigest d').isSome with
                | false => simp [mkOciRecord, encodeTagMeta, decodeTagMeta, hPd] at hTv
                | true =>
                  simp [mkOciRecord, encodeTagMeta, decodeTagMeta, hPd] at hTv
                  subst hTv
                  exact ⟨d', by simp [resolveTag, getTag, hLk, hNotRec], hMan⟩
              · have hR := hs.referrers r' s' f' rm' hLk
                have hv : (OciKey.referrer r' s' f').Valid = true := by
                  simp [OciKey.Valid, hR.1, hR.2.1, hR.2.2.1]
                have hDE : OciKey.decode (referrerKey r' s' f') = some (.referrer r' s' f') :=
                  ociKey_decode_encode hv
                simp only [mkOciRecord] at hDec
                rw [hDE] at hDec; cases hDec
            · cases hRes
  · rintro ⟨digest, hTagRes, hMan⟩
    unfold resolveTag getTag at hTagRes
    cases hTag : st.tags.lookup (repo, name) with
    | none => simp [hTag] at hTagRes
    | some d0 =>
      simp only [hTag, Option.bind_some] at hTagRes
      split at hTagRes
      · cases hTagRes
      · rename_i hNotRecTag
        simp only [Option.some.injEq] at hTagRes
        subst hTagRes
        have hNotRecTagF : isOciRecordRecalled st (mkOciRecord st.domain (tagKey repo name)
            (ociTagContentId (encodeTagMeta d0)) (encodeTagMeta d0) (st.attrOf (tagKey repo name))) = false :=
          Bool.eq_false_iff.mpr hNotRecTag
        have hT := hs.tags repo name d0 hTag
        cases hMLk : st.manifests.lookup (repo, d0) with
        | none => simp [getManifestByDigest, hMLk] at hMan
        | some pair =>
          have hMDig : d0 = digestOf pair.1 := (hs.manifests repo d0 pair.1 pair.2 hMLk).2.1
          have hDigValid : (parseDigest d0).isSome = true := by
            rw [hMDig, parseDigest_digestOf]; rfl
          let r := mkOciRecord st.domain (tagKey repo name) (ociTagContentId (encodeTagMeta d0))
            (encodeTagMeta d0) (st.attrOf (tagKey repo name))
          refine ⟨r, ?_, ?_⟩
          · refine List.mem_filter.mpr ⟨(mem_toMultimap_iff st r hs).mpr (.inr (.inr (.inl ⟨repo, name, d0, hTag, rfl⟩))), ?_⟩
            simp only [r, mkOciRecord, tagKey, beq_self_eq_true, Bool.true_and]
            exact (Store.bytesPrefix_iff _ _).mpr ⟨name, rfl⟩
          · have hv : (OciKey.tag repo name).Valid = true := by simp [OciKey.Valid, hT.1, hT.2.1]
            have hDec : OciKey.decode (tagKey repo name) = some (.tag repo name) := ociKey_decode_encode hv
            have hLiveR : (r.val.kind != .live || isOciRecordRecalled st r) = false := by
              rw [hNotRecTagF]; rfl
            simp only [hLiveR, Bool.false_eq_true, ↓reduceIte]
            simp [r, mkOciRecord, hDec, decodeTagMeta_encode hDigValid, hMan]

/-- **Exactness of Native `Multimap.prefixScan` Referrers API (`referrers_exact`):**
For any sound OCI catalog state, valid `repo`, and valid `subject` digest,
`ref ∈ referrersList st repo subject` iff `st` holds a non-recalled referrer
record and non-recalled live manifest in `repo` with digest `ref.digest`, size
`ref.size`, `mediaType = ref.mediaType`, and `subject = some subject`. -/
theorem referrers_exact {st : CatalogState} (hs : Sound st) {repo subject : Bytes}
    {ref : Referrer} (hRepo : validRepo repo = true) (hSubj : (parseDigest subject).isSome = true)
    (hSizeLt : ref.size < Format.Keys.seqLimit) :
    ref ∈ referrersList st repo subject ↔
      ∃ bytes mmeta, st.manifests.lookup (repo, ref.digest) = some (bytes, mmeta) ∧
        (getManifestByDigest st repo ref.digest).isSome = true ∧
        isOciRecordRecalled st (mkOciRecord st.domain (referrerKey repo subject ref.digest)
          (ociReferrerContentId (encodeReferrerMeta ⟨ref.size, ref.mediaType⟩))
          (encodeReferrerMeta ⟨ref.size, ref.mediaType⟩)
          (st.attrOf (referrerKey repo subject ref.digest))) = false ∧
        mmeta.subject = some subject ∧ bytes.length = ref.size ∧ mmeta.mediaType = ref.mediaType := by
  unfold referrersList
  simp only [hRepo, hSubj, Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte,
    List.mem_filterMap]
  constructor
  · rintro ⟨rec, hScan, hRes⟩
    have hInMm : rec ∈ st.toMultimap := (List.mem_filter.mp hScan).1
    split at hRes
    · cases hRes
    · rename_i hLiveNotRec
      have hNotRec : isOciRecordRecalled st rec = false := by
        cases hR : isOciRecordRecalled st rec with
        | false => rfl
        | true => exfalso; exact hLiveNotRec (by simp [hR])
      cases hDec : OciKey.decode rec.rkey.key with
      | none => simp [hDec] at hRes
      | some ok =>
        cases ok with
        | blob _ | manifest _ _ | tag _ _ => simp [hDec] at hRes
        | referrer r s f =>
          simp only [hDec] at hRes
          cases hRv : decodeReferrerMeta rec.val.metadata with
          | none => simp [hRv] at hRes
          | some rm =>
            simp only [hRv] at hRes
            split at hRes
            · rename_i hCond
              simp only [Option.some.injEq] at hRes
              subst hRes
              simp only [Bool.and_eq_true, beq_iff_eq] at hCond
              obtain ⟨⟨rfl, rfl⟩, hManLive⟩ := hCond
              rcases (mem_toMultimap_iff st rec hs).mp hInMm with
                ⟨h, bs, hLk, rfl⟩ | ⟨r', d', bs, mmeta, hLk, rfl⟩ |
                ⟨r', t', d', hLk, rfl⟩ | ⟨r', s', f', rm', hLk, rfl⟩
              · have hv : (OciKey.blob h).Valid = true := by
                  rw [OciKey.Valid, hs.blobs h bs hLk]; exact validHash_sha256Hex bs
                have hDE : OciKey.decode (blobKey h) = some (.blob h) := ociKey_decode_encode hv
                simp only [mkOciRecord] at hDec
                rw [hDE] at hDec; cases hDec
              · have hM := hs.manifests r' d' bs mmeta hLk
                have hv : (OciKey.manifest r' d').Valid = true := by
                  simp [OciKey.Valid, hM.1, hM.2.1, parseDigest_digestOf]
                have hDE : OciKey.decode (manifestKey r' d') = some (.manifest r' d') := ociKey_decode_encode hv
                simp only [mkOciRecord] at hDec
                rw [hDE] at hDec; cases hDec
              · have hT := hs.tags r' t' d' hLk
                have hv : (OciKey.tag r' t').Valid = true := by simp [OciKey.Valid, hT.1, hT.2.1]
                have hDE : OciKey.decode (tagKey r' t') = some (.tag r' t') := ociKey_decode_encode hv
                simp only [mkOciRecord] at hDec
                rw [hDE] at hDec; cases hDec
              · have hR := hs.referrers r' s' f' rm' hLk
                have hv : (OciKey.referrer r' s' f').Valid = true := by
                  simp [OciKey.Valid, hR.1, hR.2.1, hR.2.2.1]
                have hDE : OciKey.decode (referrerKey r' s' f') = some (.referrer r' s' f') :=
                  ociKey_decode_encode hv
                simp only [mkOciRecord] at hDec
                rw [hDE] at hDec
                cases hDec
                simp only [mkOciRecord, decodeReferrerMeta_encode hR.2.2.2.1] at hRv
                cases hRv
                obtain ⟨bytes, mmeta, hMan, hSubjEq, hLenEq, hMtEq⟩ := hR.2.2.2.2
                exact ⟨bytes, mmeta, hMan, hManLive, hNotRec, hSubjEq, hLenEq, hMtEq⟩
            · cases hRes
  · rintro ⟨bytes, mmeta, hMan, hManLive, hNotRecRef, hSubjEq, hLenEq, hMtEq⟩
    have hM := hs.manifests repo ref.digest bytes mmeta hMan
    let rm : ReferrerMeta := ⟨ref.size, ref.mediaType⟩
    have hRefLk : st.referrers.lookup (repo, subject, ref.digest) = some rm := by
      have h := (hM.2.2.2.2 subject hSubjEq).2.2.2
      rwa [hLenEq, hMtEq] at h
    have hRefDigValid : (parseDigest ref.digest).isSome = true := by
      rw [hM.2.1, parseDigest_digestOf]; rfl
    let payload := encodeReferrerMeta rm
    let r := mkOciRecord st.domain (referrerKey repo subject ref.digest) (ociReferrerContentId payload)
      payload (st.attrOf (referrerKey repo subject ref.digest))
    refine ⟨r, ?_, ?_⟩
    · refine List.mem_filter.mpr ⟨(mem_toMultimap_iff st r hs).mpr
        (.inr (.inr (.inr ⟨repo, subject, ref.digest, rm, hRefLk, rfl⟩))), ?_⟩
      simp only [r, mkOciRecord, referrerKey, beq_self_eq_true, Bool.true_and]
      exact (Store.bytesPrefix_iff _ _).mpr ⟨ref.digest, rfl⟩
    · have hv : (OciKey.referrer repo subject ref.digest).Valid = true := by
        simp [OciKey.Valid, hRepo, hSubj, hRefDigValid]
      have hDec : OciKey.decode (referrerKey repo subject ref.digest) =
          some (.referrer repo subject ref.digest) := ociKey_decode_encode hv
      have hDecRv : decodeReferrerMeta payload = some rm := decodeReferrerMeta_encode hSizeLt
      have hLiveR : (r.val.kind != .live || isOciRecordRecalled st r) = false := by
        rw [hNotRecRef]; rfl
      simp only [hLiveR, Bool.false_eq_true, ↓reduceIte]
      simp [r, mkOciRecord, hDec, hDecRv, rm, hManLive]

/-- **OCI Recall Fail-Closed Safety (`oci_recalled_entry_never_served`):**
Any blob, tag, manifest, or referrer whose canonical `Provenance.Variant`
matches `st.recalls` is NEVER served by `getBlob`, `resolveTag`, `getManifest`,
`tagsList`, or `referrersList`. -/
theorem oci_recalled_entry_never_served {st : CatalogState} (hs : Sound st) :
    (∀ hash bytes, st.blobs.lookup hash = some bytes →
      isOciRecordRecalled st (mkOciRecord st.domain (blobKey hash) (ociBlobContentId bytes)
        (blobMetaLayout.encode (inlineBlobMeta bytes)) (st.attrOf (blobKey hash))) = true →
      getBlob st hash = none) ∧
    (∀ repo name digest, st.tags.lookup (repo, name) = some digest →
      isOciRecordRecalled st (mkOciRecord st.domain (tagKey repo name)
        (ociTagContentId (encodeTagMeta digest)) (encodeTagMeta digest)
        (st.attrOf (tagKey repo name))) = true →
      resolveTag st repo name = none ∧
      getManifest st repo (.tag name) = none ∧
      name ∉ tagsList st repo) ∧
    (∀ repo digest bytes mmeta, st.manifests.lookup (repo, digest) = some (bytes, mmeta) →
      isOciRecordRecalled st (mkOciRecord st.domain (manifestKey repo digest)
        (ociManifestContentId bytes) (manifestMetaLayout.encode mmeta)
        (st.attrOf (manifestKey repo digest))) = true →
      getManifest st repo (.digest digest) = none ∧
      (∀ name, st.tags.lookup (repo, name) = some digest →
        getManifest st repo (.tag name) = none ∧ name ∉ tagsList st repo) ∧
      (∀ subject (ref : Referrer), ref.digest = digest →
        ref.size < Format.Keys.seqLimit → ref ∉ referrersList st repo subject)) ∧
    (∀ repo subject (ref : Referrer) rm,
      st.referrers.lookup (repo, subject, ref.digest) = some rm →
      rm = ⟨ref.size, ref.mediaType⟩ →
      ref.size < Format.Keys.seqLimit →
      isOciRecordRecalled st (mkOciRecord st.domain (referrerKey repo subject ref.digest)
        (ociReferrerContentId (encodeReferrerMeta rm)) (encodeReferrerMeta rm)
        (st.attrOf (referrerKey repo subject ref.digest))) = true →
      ref ∉ referrersList st repo subject) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro hash bytes hLk hRec
    simp [getBlob, hLk, hRec]
  · intro repo name digest hLk hRec
    have hRes : resolveTag st repo name = none := by simp [resolveTag, getTag, hLk, hRec]
    refine ⟨hRes, by simp [getManifest, hRes], ?_⟩
    by_cases hRepo : validRepo repo = true
    · intro hIn
      obtain ⟨_, hSome, _⟩ := (tags_list_exact hs hRepo).mp hIn
      rw [hRes] at hSome; cases hSome
    · simp [tagsList, hRepo]
  · intro repo digest bytes mmeta hLk hRec
    have hManNone : getManifestByDigest st repo digest = none := by
      simp [getManifestByDigest, hLk, hRec]
    refine ⟨hManNone, ?_, ?_⟩
    · intro name hTagLk
      refine ⟨?_, ?_⟩
      · unfold getManifest resolveTag getTag
        simp only [hTagLk, Option.bind_some]
        split <;> simp [hManNone]
      · by_cases hRepo : validRepo repo = true
        · intro hIn
          obtain ⟨d', hRes, hManSome⟩ := (tags_list_exact hs hRepo).mp hIn
          have hdEq : d' = digest := by
            unfold resolveTag getTag at hRes
            simp only [hTagLk, Option.bind_some] at hRes
            split at hRes
            · cases hRes
            · exact (Option.some.inj hRes).symm
          subst hdEq
          simp [hManNone] at hManSome
        · simp [tagsList, hRepo]
    · intro subject ref hDigEq hSizeLt
      by_cases hRepo : validRepo repo = true
      · by_cases hSubj : (parseDigest subject).isSome = true
        · intro hIn
          obtain ⟨_, _, _, hManSome, _, _, _, _⟩ := (referrers_exact hs hRepo hSubj hSizeLt).mp hIn
          rw [hDigEq, hManNone] at hManSome
          simp at hManSome
        · simp [referrersList, hRepo, hSubj]
      · simp [referrersList, hRepo]
  · intro repo subject ref rm _ hRmEq hSizeLt hRec
    by_cases hRepo : validRepo repo = true
    · by_cases hSubj : (parseDigest subject).isSome = true
      · intro hIn
        obtain ⟨_, _, _, _, hNotRecRef, _, _, _⟩ := (referrers_exact hs hRepo hSubj hSizeLt).mp hIn
        rw [hRmEq] at hRec
        rw [hRec] at hNotRecRef
        cases hNotRecRef
      · simp [referrersList, hRepo, hSubj]
    · simp [referrersList, hRepo]

/-! ## Unified Write Operations (WAL Micro-Batching & Atomic Referrer Indexing) -/

/-- Whether any manifest in any repository references blob `hash`. -/
def blobReferenced (st : CatalogState) (hash : Bytes) : Bool :=
  st.manifests.any fun entry => entry.2.2.blobRefs.contains hash

/-- Whether any image index in `repo` references `digest` as a child manifest. -/
def manifestReferenced (st : CatalogState) (repo digest : Bytes) : Bool :=
  st.manifests.any fun entry => entry.1.1 == repo && entry.2.2.manifestRefs.contains digest

/-- Validates a manifest reference's syntax, returning `tagInvalid` for an
invalid tag and `digestInvalid` for an invalid digest. -/
def manifestRefRefusal : Reference → Option Error
  | .tag name => if validTag name then none else some .tagInvalid
  | .digest d => if (parseDigest d).isSome then none else some .digestInvalid

/-- Why a `putManifest` write is refused, if it is. -/
def manifestRefusal (st : CatalogState) (repo : Bytes) (reference : Reference)
    (bytes : Bytes) (refs manifestRefs : List Bytes) (subject : Option Bytes) : Option Error :=
  if validRepo repo then
    let named :=
      match reference with
      | .tag name => if validTag name then none else some Error.tagInvalid
      | .digest digest => if digest = digestOf bytes then none else some Error.digestInvalid
    match named with
    | some err => some err
    | none =>
      if !(bytes.length < Format.Keys.seqLimit) then
        some .digestInvalid
      else if !(subject.all fun s => (parseDigest s).isSome && decide (s ≠ digestOf bytes)) then
        some .digestInvalid
      else if subject.isSome && !manifestRefs.isEmpty then
        some .denied
      else if !(refs.all fun hash => validHash hash && (getBlob st hash).isSome) then
        some .manifestBlobUnknown
      else if !(manifestRefs.all fun child => (parseDigest child).isSome) then
        some .digestInvalid
      else if !(manifestRefs.all fun child =>
          decide (child ≠ digestOf bytes) &&
            (getManifestByDigest st repo child).isSome &&
            match st.manifests.lookup (repo, child) with
            | some (_, cmeta) => cmeta.manifestRefs.isEmpty
            | none => false) then
        some .manifestUnknown
      else if !manifestRefs.isEmpty && manifestReferenced st repo (digestOf bytes) then
        some .denied
      else none
  else some .nameInvalid

/-- Stores a blob under `b/<hash>`, recording its per-key provenance attribution
and staging its `ns = "oci"` `WalEntry`. -/
def putBlob (hash bytes : Bytes) (st : CatalogState)
    (writerTokenId : Digest := Wal.genesisHash)
    (originClaims : List Multimap.Label := []) : Except Error CatalogState :=
  if hash = sha256Hex bytes ∧ bytes.length < Cbor.limit then
    let k := blobKey hash
    let entry := mkOciWalEntry k (ociBlobContentId bytes)
      (blobMetaLayout.encode (inlineBlobMeta bytes)) st.now
    let attr : OciAttribution := ⟨st.now, writerTokenId, Multimap.sortLabels originClaims⟩
    .ok { st with
      blobs := upsertAssoc hash bytes st.blobs
      attributions := upsertAssoc k attr st.attributions
      batch := st.batch.stageEntry entry
      now := st.now + 1 }
  else .error .digestInvalid

/-- Stores a manifest or image index under `m/<repo>:<digest>`.
* Rejects with `.denied` if the resulting manifest record is recalled (e.g.,
  content-recalled, unsigned-payload-recalled, or uploaded by a revoked writer
  token), ensuring no tag is ever staged pointing at a content-recalled manifest.
* When `(repo, digest)` is already present:
  - If its existing record is hidden only because its previous writer token was
    revoked (while the new healthy writer's record is not recalled), allows
    re-publication by updating `attributions` at `m/<repo>:<digest>` and staging
    a fresh `m/<repo>:<digest>` WAL entry before any tag entry.
  - Otherwise keeps `m/<repo>:<digest>` immutable (updating only the tag when
    addressed by tag).
* Pushing a new manifest with `subject = some subj` stages BOTH
  `m/<repo>:<digest>` and `r/<repo>:<subj>:<digest>` into the SAME
  `Wal.MicroBatch` segment for atomic visibility! -/
def putManifest (repo : Bytes) (reference : Reference) (bytes mediaType : Bytes)
    (refs manifestRefs : List Bytes) (subject : Option Bytes)
    (st : CatalogState) (writerTokenId : Digest := Wal.genesisHash)
    (originClaims : List Multimap.Label := []) : Except Error CatalogState :=
  match manifestRefusal st repo reference bytes refs manifestRefs subject with
  | some err => .error err
  | none =>
    let d := digestOf bytes
    let mk := manifestKey repo d
    let tagPayload := encodeTagMeta d
    let attr : OciAttribution := ⟨st.now, writerTokenId, Multimap.sortLabels originClaims⟩
    match st.manifests.lookup (repo, d) with
    | some (existingBytes, existingMeta) =>
      let mCid := ociManifestContentId existingBytes
      let mMetaBytes := manifestMetaLayout.encode existingMeta
      let existingRec := mkOciRecord st.domain mk mCid mMetaBytes (st.attrOf mk)
      let newRec := mkOciRecord st.domain mk mCid mMetaBytes attr
      if isOciRecordRecalled st newRec then
        .error .denied
      else
        let (attrs1, batch1) :=
          if isOciRecordRecalled st existingRec then
            let mEntry := mkOciWalEntry mk mCid mMetaBytes st.now
            (upsertAssoc mk attr st.attributions, st.batch.stageEntry mEntry)
          else (st.attributions, st.batch)
        let (tags', attrs', batch') :=
          match reference with
          | .tag name =>
            let tk := tagKey repo name
            let tEntry := mkOciWalEntry tk (ociTagContentId tagPayload) tagPayload st.now
            (upsertAssoc (repo, name) d st.tags, upsertAssoc tk attr attrs1,
              batch1.stageEntry tEntry)
          | .digest _ => (st.tags, attrs1, batch1)
        .ok { st with tags := tags', attributions := attrs', batch := batch', now := st.now + 1 }
    | none =>
      let mmeta : ManifestMeta := ⟨mediaType, refs, manifestRefs, subject, (Format.Manifest.store bytes).1⟩
      let mCid := ociManifestContentId bytes
      let mMetaBytes := manifestMetaLayout.encode mmeta
      let newRec := mkOciRecord st.domain mk mCid mMetaBytes attr
      if isOciRecordRecalled st newRec then
        .error .denied
      else
        let mEntry := mkOciWalEntry mk mCid mMetaBytes st.now
        let attrs1 := upsertAssoc mk attr st.attributions
        let batch1 := st.batch.stageEntry mEntry
        let (refs', attrs2, batch2) :=
          match subject with
          | some subj =>
            let rm : ReferrerMeta := ⟨bytes.length, mediaType⟩
            let rPayload := encodeReferrerMeta rm
            let rk := referrerKey repo subj d
            let rEntry := mkOciWalEntry rk (ociReferrerContentId rPayload) rPayload st.now
            (upsertAssoc (repo, subj, d) rm st.referrers, upsertAssoc rk attr attrs1,
              batch1.stageEntry rEntry)
          | none => (st.referrers, attrs1, batch1)
        let (tags', attrs3, batch3) :=
          match reference with
          | .tag name =>
            let tk := tagKey repo name
            let tEntry := mkOciWalEntry tk (ociTagContentId tagPayload) tagPayload st.now
            (upsertAssoc (repo, name) d st.tags, upsertAssoc tk attr attrs2,
              batch2.stageEntry tEntry)
          | .digest _ => (st.tags, attrs2, batch2)
        .ok { st with
          manifests := upsertAssoc (repo, d) (bytes, mmeta) st.manifests
          referrers := refs'
          tags := tags'
          attributions := attrs3
          batch := batch3
          now := st.now + 1 }

/-- Deletes a manifest by digest. Refused with `.denied` while any image index
in `repo` references it; otherwise removes the manifest, erases all tags of
`repo` pointing at it and its `r/` referrer entry (if any), and stages unified
`EntryKind.tombstone` WAL entries for each deleted key into `st.batch`. -/
def deleteManifest (repo digest : Bytes) (st : CatalogState) : Except Error CatalogState :=
  if validRepo repo then
    if (parseDigest digest).isSome then
      match st.manifests.lookup (repo, digest) with
      | none => .error .manifestUnknown
      | some (_, mmeta) =>
        if manifestReferenced st repo digest then .error .denied
        else
          let manTomb := mkOciTombstoneEntry (manifestKey repo digest) st.now
          let batch0 := st.batch.stageEntry manTomb
          let attrs0 := eraseAssoc (manifestKey repo digest) st.attributions
          let tags' := st.tags.filter fun entry => !(entry.1.1 == repo && entry.2 == digest)
          let deletedTagKeys := st.tags.filterMap fun entry =>
            if entry.1.1 == repo && entry.2 == digest then some (tagKey repo entry.1.2) else none
          let attrs1 := deletedTagKeys.foldl (fun a k => eraseAssoc k a) attrs0
          let batch1 := deletedTagKeys.foldl (fun b k => b.stageEntry (mkOciTombstoneEntry k st.now)) batch0
          let (refs', attrs2, batch2) :=
            match mmeta.subject with
            | some subj =>
              let rk := referrerKey repo subj digest
              let rEntry := mkOciTombstoneEntry rk st.now
              (eraseAssoc (repo, subj, digest) st.referrers, eraseAssoc rk attrs1,
                batch1.stageEntry rEntry)
            | none => (st.referrers, attrs1, batch1)
          .ok { st with
            manifests := eraseAssoc (repo, digest) st.manifests
            tags := tags'
            referrers := refs'
            attributions := attrs2
            batch := batch2
            now := st.now + 1 }
    else .error .digestInvalid
  else .error .nameInvalid

/-- Deletes a tag by erasing `(repo, name)` from `st.tags` and its attribution,
and staging a unified `EntryKind.tombstone` WAL entry under `t/<repo>:<name>`
into `st.batch`, leaving `st.manifests` completely untouched. -/
def deleteTag (repo name : Bytes) (st : CatalogState) : Except Error CatalogState :=
  if validRepo repo then
    if validTag name then
      match getTag st repo name with
      | some _ =>
        let tk := tagKey repo name
        let entry := mkOciTombstoneEntry tk st.now
        .ok { st with
          tags := eraseAssoc (repo, name) st.tags
          attributions := eraseAssoc tk st.attributions
          batch := st.batch.stageEntry entry
          now := st.now + 1 }
      | none => .error .manifestUnknown
    else .error .tagInvalid
  else .error .nameInvalid

/-- Deletes a blob and its attribution, staging a unified `EntryKind.tombstone`
WAL entry for `b/<hash>`. Refused with `.denied` while any manifest in any
repository references it. -/
def deleteBlob (hash : Bytes) (st : CatalogState) : Except Error CatalogState :=
  match st.blobs.lookup hash with
  | none => .error .blobUnknown
  | some _ =>
    if blobReferenced st hash then .error .denied
    else
      let bk := blobKey hash
      let blobTomb := mkOciTombstoneEntry bk st.now
      .ok { st with
        blobs := eraseAssoc hash st.blobs
        attributions := eraseAssoc bk st.attributions
        batch := st.batch.stageEntry blobTomb
        now := st.now + 1 }

/-! ## Core Operational Theorems -/

/-- **Self-Subject Rejection (`self_subject_rejected`):**
`putManifest` ALWAYS refuses any manifest whose `subject` points to its own
digest (`some (digestOf bytes)`), preventing trivial self-referential cycles. -/
theorem self_subject_rejected (repo : Bytes) (reference : Reference)
    (bytes mediaType : Bytes) (refs manifestRefs : List Bytes) (st : CatalogState) :
    ∃ err, putManifest repo reference bytes mediaType refs manifestRefs
      (some (digestOf bytes)) st = .error err := by
  have hRef : ∃ err, manifestRefusal st repo reference bytes refs manifestRefs
      (some (digestOf bytes)) = some err := by
    unfold manifestRefusal
    by_cases hRepo : validRepo repo = true
    · simp only [hRepo, ↓reduceIte]
      split
      · next err _ => exact ⟨err, rfl⟩
      · by_cases hLen : bytes.length < Format.Keys.seqLimit
        · exact ⟨.digestInvalid, by simp [hLen, Option.all]⟩
        · exact ⟨.digestInvalid, by simp [hLen]⟩
    · exact ⟨.nameInvalid, by simp [hRepo]⟩
  obtain ⟨err, hErr⟩ := hRef
  exact ⟨err, by simp [putManifest, hErr]⟩

/-- **Tag Delete Preserves Manifest (`deleteTag_preserves_manifest`):**
Deleting a tag stages a unified `EntryKind.tombstone` WAL entry and leaves
`st.manifests` (and therefore every `getManifest ... (.digest d)` lookup)
completely unchanged. -/
theorem deleteTag_preserves_manifest {repo name : Bytes} {st st' : CatalogState}
    (hDel : deleteTag repo name st = .ok st') :
    st'.manifests = st.manifests ∧
      ∀ r d, getManifest st' r (.digest d) = getManifest st r (.digest d) := by
  unfold deleteTag at hDel
  split at hDel
  · split at hDel
    · cases hG : getTag st repo name with
      | none => rw [hG] at hDel; cases hDel
      | some d =>
        rw [hG] at hDel; cases hDel
        refine ⟨rfl, fun r dg => ?_⟩
        have hNeKey : manifestKey r dg ≠ tagKey repo name := by
          intro hEq
          have hH := congrArg List.head? hEq
          simp [manifestKey, tagKey, tagPrefix, ascii] at hH
        simp only [getManifest, getManifestByDigest, CatalogState.attrOf, lookup_eraseAssoc,
          hNeKey, ↓reduceIte, isOciRecordRecalled]
        rfl
    · cases hDel
  · cases hDel

/-- **Atomic Same-Segment Referrer Visibility (`putManifest_subject_same_segment`):**
When `putManifest` accepts a new manifest with `subject = some subj`, BOTH
`m/<repo>:<digest>` and `r/<repo>:<subj>:<digest>` are staged into the same
`st'.batch.entries` WAL segment. -/
theorem putManifest_subject_same_segment {repo : Bytes} {reference : Reference}
    {bytes mediaType subj : Bytes} {refs manifestRefs : List Bytes} {st st' : CatalogState}
    {writerTokenId : Digest} {originClaims : List Multimap.Label}
    (hFresh : st.manifests.lookup (repo, digestOf bytes) = none)
    (hPut : putManifest repo reference bytes mediaType refs manifestRefs (some subj) st
      writerTokenId originClaims = .ok st') :
    (∃ e ∈ st'.batch.entries, e.ns = ociNamespace ∧ e.key = manifestKey repo (digestOf bytes)) ∧
    (∃ e ∈ st'.batch.entries, e.ns = ociNamespace ∧ e.key = referrerKey repo subj (digestOf bytes)) := by
  unfold putManifest at hPut
  split at hPut
  · cases hPut
  · simp only [hFresh] at hPut
    split at hPut
    · cases hPut
    · cases reference with
      | digest _ =>
        cases hPut
        simp only [Wal.MicroBatch.stageEntry]
        refine ⟨⟨_, List.mem_append_left _ (List.mem_append_right _ List.mem_cons_self), rfl, rfl⟩,
          ⟨_, List.mem_append_right _ List.mem_cons_self, rfl, rfl⟩⟩
      | tag name =>
        cases hPut
        simp only [Wal.MicroBatch.stageEntry]
        refine ⟨⟨_, List.mem_append_left _ (List.mem_append_left _ (List.mem_append_right _ List.mem_cons_self)), rfl, rfl⟩,
          ⟨_, List.mem_append_left _ (List.mem_append_right _ List.mem_cons_self), rfl, rfl⟩⟩

/-- **Content-Recalled Manifest Tagging Refused (`putManifest_rejects_content_recalled_tag`):**
If `(repo, digestOf bytes)` is already stored as `(existingBytes, existingMeta)`
and its content digest `ociManifestContentId existingBytes` is recalled in
`st.recalls`, `putManifest` ALWAYS fails closed with `.error .denied` (when
`manifestRefusal = none`) — never staging a tag pointing to a content-recalled
manifest! -/
theorem putManifest_rejects_content_recalled_tag {repo name : Bytes}
    {bytes mediaType : Bytes} {refs manifestRefs : List Bytes} {subject : Option Bytes}
    {st : CatalogState} {existingBytes : Bytes} {existingMeta : ManifestMeta}
    {writerTokenId : Digest} {originClaims : List Multimap.Label}
    {r : Provenance.RecallEntry}
    (hNoRef : manifestRefusal st repo (.tag name) bytes refs manifestRefs subject = none)
    (hPresent : st.manifests.lookup (repo, digestOf bytes) = some (existingBytes, existingMeta))
    (hRecMem : r ∈ st.recalls.entries)
    (hRecTarget : r.target = .contentDigest (ociManifestContentId existingBytes)) :
    putManifest repo (.tag name) bytes mediaType refs manifestRefs subject st
      writerTokenId originClaims = .error .denied := by
  have hRec : isOciRecordRecalled st
      (mkOciRecord st.domain (manifestKey repo (digestOf bytes))
        (ociManifestContentId existingBytes) (manifestMetaLayout.encode existingMeta)
        ⟨st.now, writerTokenId, Multimap.sortLabels originClaims⟩) = true := by
    simp only [isOciRecordRecalled, Provenance.isRecalled, ociRecordToVariant, mkOciRecord,
      List.any_eq_true]
    exact ⟨r, hRecMem, by simp [Provenance.RecallEntry.matches, hRecTarget]⟩
  simp [putManifest, hNoRef, hPresent, hRec]

/-- **Healthy Writer Re-Publishes Token-Recalled Manifest
(`putManifest_republishes_token_recalled_manifest`):**
When an existing manifest `(repo, digestOf bytes)` is hidden ONLY because its
previous writer token was revoked (`isOciRecordRecalled st existingRec = true`)
while the new healthy writer's record is NOT recalled
(`isOciRecordRecalled st newRec = false`):
1. `putManifest` succeeds with `.ok st'`,
2. updates `st'.attributions` at `m/<repo>:<d>` to the new healthy writer's
   attribution (preserving it even when also updating a tag `t/<repo>:<name>`),
3. stages a fresh `m/<repo>:<d>` WAL entry into `st'.batch.entries` (before any
   tag WAL entry), and
4. restores manifest visibility under `getManifestByDigest`! -/
theorem putManifest_republishes_token_recalled_manifest {repo : Bytes} {reference : Reference}
    {bytes mediaType : Bytes} {refs manifestRefs : List Bytes} {subject : Option Bytes}
    {st : CatalogState} {existingBytes : Bytes} {existingMeta : ManifestMeta}
    {writerTokenId : Digest} {originClaims : List Multimap.Label}
    (hNoRef : manifestRefusal st repo reference bytes refs manifestRefs subject = none)
    (hPresent : st.manifests.lookup (repo, digestOf bytes) = some (existingBytes, existingMeta))
    (hOldRec : isOciRecordRecalled st
      (mkOciRecord st.domain (manifestKey repo (digestOf bytes))
        (ociManifestContentId existingBytes) (manifestMetaLayout.encode existingMeta)
        (st.attrOf (manifestKey repo (digestOf bytes)))) = true)
    (hNewOk : isOciRecordRecalled st
      (mkOciRecord st.domain (manifestKey repo (digestOf bytes))
        (ociManifestContentId existingBytes) (manifestMetaLayout.encode existingMeta)
        ⟨st.now, writerTokenId, Multimap.sortLabels originClaims⟩) = false) :
    ∃ st',
      putManifest repo reference bytes mediaType refs manifestRefs subject st
        writerTokenId originClaims = .ok st' ∧
      st'.attrOf (manifestKey repo (digestOf bytes)) =
        ⟨st.now, writerTokenId, Multimap.sortLabels originClaims⟩ ∧
      (∃ e ∈ st'.batch.entries, e.ns = ociNamespace ∧ e.key = manifestKey repo (digestOf bytes) ∧
        e.kind = .live) ∧
      getManifestByDigest st' repo (digestOf bytes) =
        some (digestOf bytes, existingBytes, existingMeta.mediaType) := by
  let d := digestOf bytes
  let mk := manifestKey repo d
  let mCid := ociManifestContentId existingBytes
  let mMetaBytes := manifestMetaLayout.encode existingMeta
  let attr : OciAttribution := ⟨st.now, writerTokenId, Multimap.sortLabels originClaims⟩
  have hMkAttrTag : ∀ name, mk ≠ tagKey repo name := by
    intro name hEq
    have hHead := congrArg List.head? hEq
    simp [mk, manifestKey, tagKey, Ident.ascii] at hHead
    cases hHead
  cases reference with
  | digest dig =>
    let st' : CatalogState := { st with
      attributions := upsertAssoc mk attr st.attributions
      batch := st.batch.stageEntry (mkOciWalEntry mk mCid mMetaBytes st.now)
      now := st.now + 1 }
    have hAttrEq : st'.attrOf mk = attr := by
      simp only [st', CatalogState.attrOf]
      rw [lookup_upsertAssoc]
      simp
    refine ⟨st', ?_, hAttrEq, ?_, ?_⟩
    · simp [putManifest, hNoRef, hPresent, hNewOk, hOldRec, d, mk, mCid, mMetaBytes, attr, st']
    · refine ⟨mkOciWalEntry mk mCid mMetaBytes st.now, ?_, rfl, rfl, rfl⟩
      simp [st', Wal.MicroBatch.stageEntry]
    · unfold getManifestByDigest
      simp only [st', hPresent]
      have hRecF : isOciRecordRecalled st'
          (mkOciRecord st'.domain mk mCid mMetaBytes (st'.attrOf mk)) = false := by
        rw [hAttrEq]
        exact hNewOk
      simpa [d, mCid] using
        (show (if isOciRecordRecalled st' (mkOciRecord st'.domain mk mCid mMetaBytes (st'.attrOf mk)) = true
            then none else some (d, existingBytes, existingMeta.mediaType)) =
          some (d, existingBytes, existingMeta.mediaType) by simp [hRecF])
  | tag name =>
    let tagPayload := encodeTagMeta d
    let tk := tagKey repo name
    let tEntry := mkOciWalEntry tk (ociTagContentId tagPayload) tagPayload st.now
    let mEntry := mkOciWalEntry mk mCid mMetaBytes st.now
    let st' : CatalogState := { st with
      tags := upsertAssoc (repo, name) d st.tags
      attributions := upsertAssoc tk attr (upsertAssoc mk attr st.attributions)
      batch := (st.batch.stageEntry mEntry).stageEntry tEntry
      now := st.now + 1 }
    have hAttrEq : st'.attrOf mk = attr := by
      simp only [st', CatalogState.attrOf]
      rw [lookup_upsertAssoc]
      have hNe : mk ≠ tk := hMkAttrTag name
      simp only [hNe, ↓reduceIte]
      rw [lookup_upsertAssoc]
      simp
    refine ⟨st', ?_, hAttrEq, ?_, ?_⟩
    · simp [putManifest, hNoRef, hPresent, hNewOk, hOldRec, d, mk, mCid, mMetaBytes,
        attr, tagPayload, tk, tEntry, mEntry, st']
    · refine ⟨mEntry, ?_, rfl, rfl, rfl⟩
      simp [st', Wal.MicroBatch.stageEntry]
    · unfold getManifestByDigest
      simp only [st', hPresent]
      have hRecF : isOciRecordRecalled st'
          (mkOciRecord st'.domain mk mCid mMetaBytes (st'.attrOf mk)) = false := by
        rw [hAttrEq]
        exact hNewOk
      simpa [d, mCid] using
        (show (if isOciRecordRecalled st' (mkOciRecord st'.domain mk mCid mMetaBytes (st'.attrOf mk)) = true
            then none else some (d, existingBytes, existingMeta.mediaType)) =
          some (d, existingBytes, existingMeta.mediaType) by simp [hRecF])

/-- `putBlob` preserves `Sound` for any writer token identity and origin claims. -/
theorem putBlob_preserves_sound {hash bytes : Bytes} {st st' : CatalogState}
    {writerTokenId : Digest} {originClaims : List Multimap.Label}
    (hs : Sound st) (hPut : putBlob hash bytes st writerTokenId originClaims = .ok st') : Sound st' := by
  unfold putBlob at hPut
  split at hPut
  · rename_i hEq
    cases hPut
    refine {
      blobsNodup := by dsimp only; exact nodup_keys_upsertAssoc hs.blobsNodup
      manifestsNodup := hs.manifestsNodup
      tagsNodup := hs.tagsNodup
      referrersNodup := hs.referrersNodup
      blobs := fun h bs hLk => by
        dsimp only at hLk
        rw [lookup_upsertAssoc] at hLk
        split at hLk
        · rename_i hH; cases hLk; exact hH.trans hEq.1
        · exact hs.blobs h bs hLk
      manifests := fun repo d bs mmeta hLk => by
        have hM := hs.manifests repo d bs mmeta hLk
        refine ⟨hM.1, hM.2.1, fun h hRef => ?_, hM.2.2.2.1, hM.2.2.2.2⟩
        dsimp only
        rw [lookup_upsertAssoc]
        split
        · rfl
        · exact hM.2.2.1 h hRef
      tags := hs.tags
      referrers := hs.referrers
    }
  · cases hPut

/-- `putManifest` preserves `Sound` for any writer token identity and origin claims. -/
theorem putManifest_preserves_sound {repo : Bytes} {reference : Reference}
    {bytes mediaType : Bytes} {refs manifestRefs : List Bytes} {subject : Option Bytes}
    {st st' : CatalogState} {writerTokenId : Digest} {originClaims : List Multimap.Label}
    (hs : Sound st)
    (hPut : putManifest repo reference bytes mediaType refs manifestRefs subject st
      writerTokenId originClaims = .ok st') :
    Sound st' := by
  unfold putManifest at hPut
  cases hRef : manifestRefusal st repo reference bytes refs manifestRefs subject with
  | some err => rw [hRef] at hPut; cases hPut
  | none =>
    rw [hRef] at hPut
    dsimp only at hPut
    unfold manifestRefusal at hRef
    split at hRef
    · rename_i hRepo
      cases hNamed :
          (match reference with
            | .tag name => if validTag name then none else some Error.tagInvalid
            | .digest digest => if digest = digestOf bytes then none else some Error.digestInvalid) with
      | some err => rw [hNamed] at hRef; cases hRef
      | none =>
        rw [hNamed] at hRef
        dsimp only at hRef
        have hRefValid : ∀ name, reference = .tag name → validTag name = true := by
          intro name hEq
          subst hEq
          dsimp only at hNamed
          split at hNamed
          · assumption
          · cases hNamed
        split at hRef
        · cases hRef
        · rename_i hLenNot
          have hLen : bytes.length < Format.Keys.seqLimit := by
            cases hL : decide (bytes.length < Format.Keys.seqLimit) with
            | true => exact of_decide_eq_true hL
            | false =>
              exfalso
              exact hLenNot (by simp [of_decide_eq_false hL])
          split at hRef
          · cases hRef
          · rename_i hSubjNot
            have hSubjOk : ∀ s, subject = some s →
                (parseDigest s).isSome = true ∧ s ≠ digestOf bytes := by
              intro s hsEq
              subst hsEq
              have hAll : ((some s).all fun x => (parseDigest x).isSome && decide (x ≠ digestOf bytes)) = true := by
                cases h : ((some s).all fun x => (parseDigest x).isSome && decide (x ≠ digestOf bytes)) with
                | true => rfl
                | false =>
                  exfalso
                  rw [h] at hSubjNot
                  exact hSubjNot rfl
              simp only [Option.all, Bool.and_eq_true, decide_eq_true_eq] at hAll
              exact hAll
            split at hRef
            · cases hRef
            · rename_i hSubjIdxNot
              have hSubjLeaf : ∀ s, subject = some s → manifestRefs = [] := by
                intro s hsEq
                subst hsEq
                cases hMR : manifestRefs with
                | nil => rfl
                | cons _ _ =>
                  exfalso
                  exact hSubjIdxNot (by simp [hMR])
              split at hRef
              · cases hRef
              · rename_i hBlobsNot
                have hBlobsOk : ∀ h ∈ refs, (st.blobs.lookup h).isSome = true := by
                  intro h hh
                  have hAll : (refs.all fun x => validHash x && (getBlob st x).isSome) = true := by
                    cases ha : (refs.all fun x => validHash x && (getBlob st x).isSome) with
                    | true => rfl
                    | false =>
                      exfalso
                      rw [ha] at hBlobsNot
                      exact hBlobsNot rfl
                  have hGB := (Bool.and_eq_true _ _ |>.mp (List.all_eq_true.mp hAll h hh)).2
                  unfold getBlob at hGB
                  cases hLk : st.blobs.lookup h with
                  | none => simp [hLk] at hGB
                  | some _ => rfl
                split at hRef
                · cases hRef
                · split at hRef
                  · cases hRef
                  · rename_i hChildrenNot
                    have hChildrenOk : ∀ c ∈ manifestRefs, c ≠ digestOf bytes ∧
                        ∃ cb cmeta, st.manifests.lookup (repo, c) = some (cb, cmeta) ∧
                          cmeta.manifestRefs = [] := by
                      intro c hc
                      have hAll : (manifestRefs.all fun child =>
                          decide (child ≠ digestOf bytes) &&
                            (getManifestByDigest st repo child).isSome &&
                            match st.manifests.lookup (repo, child) with
                            | some (_, cmeta) => cmeta.manifestRefs.isEmpty
                            | none => false) = true := by
                        cases ha : (manifestRefs.all fun child =>
                            decide (child ≠ digestOf bytes) &&
                              (getManifestByDigest st repo child).isSome &&
                              match st.manifests.lookup (repo, child) with
                              | some (_, cmeta) => cmeta.manifestRefs.isEmpty
                              | none => false) with
                        | true => rfl
                        | false =>
                          exfalso
                          rw [ha] at hChildrenNot
                          exact hChildrenNot rfl
                      have hC := Bool.and_eq_true _ _ |>.mp (List.all_eq_true.mp hAll c hc)
                      have hC1 := Bool.and_eq_true _ _ |>.mp hC.1
                      refine ⟨of_decide_eq_true hC1.1, ?_⟩
                      cases hLk : st.manifests.lookup (repo, c) with
                      | none => rw [hLk] at hC; cases hC.2
                      | some pair =>
                        rw [hLk] at hC
                        exact ⟨pair.1, pair.2, rfl, List.isEmpty_iff.mp hC.2⟩
                    split at hRef
                    · cases hRef
                    · cases hEx : st.manifests.lookup (repo, digestOf bytes) with
                      | some existing =>
                        rw [hEx] at hPut
                        dsimp only at hPut
                        split at hPut
                        · cases hPut
                        · cases reference with
                          | digest _ =>
                            cases hPut
                            exact { hs with }
                          | tag name =>
                            cases hPut
                            have hTagOk := hRefValid name rfl
                            refine {
                              blobsNodup := hs.blobsNodup
                              manifestsNodup := hs.manifestsNodup
                              tagsNodup := by dsimp only; exact nodup_keys_upsertAssoc hs.tagsNodup
                              referrersNodup := hs.referrersNodup
                              blobs := hs.blobs
                              manifests := hs.manifests
                              tags := fun r t tv hLk => by
                                dsimp only at hLk
                                rw [lookup_upsertAssoc] at hLk
                                split at hLk
                                · rename_i hEq
                                  cases hEq; cases hLk
                                  exact ⟨hRepo, hTagOk, by simp [hEx]⟩
                                · exact hs.tags r t tv hLk
                              referrers := hs.referrers
                            }
                      | none =>
                        rw [hEx] at hPut
                        dsimp only at hPut
                        split at hPut; · cases hPut
                        cases hPut
                        refine {
                          blobsNodup := hs.blobsNodup
                          manifestsNodup := by dsimp only; exact nodup_keys_upsertAssoc hs.manifestsNodup
                          tagsNodup := by
                            dsimp only
                            cases reference with
                            | digest _ => exact hs.tagsNodup
                            | tag _ => exact nodup_keys_upsertAssoc hs.tagsNodup
                          referrersNodup := by
                            dsimp only
                            cases subject with
                            | none => exact hs.referrersNodup
                            | some _ => exact nodup_keys_upsertAssoc hs.referrersNodup
                          blobs := hs.blobs
                          manifests := fun r d bs cm hLk => by
                            dsimp only at hLk
                            rw [lookup_upsertAssoc] at hLk
                            split at hLk
                            · rename_i hEq
                              cases hEq; cases hLk
                              refine ⟨hRepo, rfl, hBlobsOk, fun c hc => ?_, fun s hsEq => ?_⟩
                              · obtain ⟨hNeC, cb, cmeta, hCLk, hCEmpty⟩ := hChildrenOk c hc
                                refine ⟨cb, cmeta, ?_, hCEmpty⟩
                                dsimp only
                                rw [lookup_upsertAssoc]
                                have hPairNe : (repo, c) ≠ (repo, digestOf bytes) :=
                                  fun h => hNeC (Prod.mk.inj h).2
                                simp [hPairNe, hCLk]
                              · obtain ⟨hSValid, hSNe⟩ := hSubjOk s hsEq
                                refine ⟨hSValid, hSNe, hSubjLeaf s hsEq, ?_⟩
                                dsimp only at hsEq ⊢
                                rw [hsEq]
                                dsimp only
                                rw [lookup_upsertAssoc]
                                simp
                            · rename_i hNePair
                              have hM := hs.manifests r d bs cm hLk
                              refine ⟨hM.1, hM.2.1, hM.2.2.1, fun c hc => ?_, fun s hsEq => ?_⟩
                              · obtain ⟨cb, cmeta, hCLk, hCEmpty⟩ := hM.2.2.2.1 c hc
                                have hPairNe : (r, c) ≠ (repo, digestOf bytes) := by
                                  intro hEq
                                  cases hEq
                                  rw [hEx] at hCLk
                                  cases hCLk
                                refine ⟨cb, cmeta, ?_, hCEmpty⟩
                                dsimp only
                                rw [lookup_upsertAssoc]
                                simp [hPairNe, hCLk]
                              · obtain ⟨hSValid, hSNe, hSLeaf, hRefLk⟩ := hM.2.2.2.2 s hsEq
                                refine ⟨hSValid, hSNe, hSLeaf, ?_⟩
                                dsimp only
                                cases subject with
                                | none => exact hRefLk
                                | some subj =>
                                  dsimp only
                                  rw [lookup_upsertAssoc]
                                  have hTripNe : (r, s, d) ≠ (repo, subj, digestOf bytes) := by
                                    intro hEq
                                    obtain ⟨h1, h23⟩ := Prod.mk.inj hEq
                                    obtain ⟨_, h3⟩ := Prod.mk.inj h23
                                    exact hNePair (Prod.ext h1 h3)
                                  simp [hTripNe, hRefLk]
                          tags := fun r t tv hLk => by
                            dsimp only at hLk
                            cases reference with
                            | digest _ =>
                              have hT := hs.tags r t tv hLk
                              refine ⟨hT.1, hT.2.1, ?_⟩
                              dsimp only
                              rw [lookup_upsertAssoc]
                              split
                              · rfl
                              · exact hT.2.2
                            | tag name =>
                              have hTagOk := hRefValid name rfl
                              dsimp only at hLk
                              rw [lookup_upsertAssoc] at hLk
                              split at hLk
                              · rename_i hEq
                                cases hEq; cases hLk
                                refine ⟨hRepo, hTagOk, ?_⟩
                                dsimp only
                                rw [lookup_upsertAssoc]
                                simp
                              · have hT := hs.tags r t tv hLk
                                refine ⟨hT.1, hT.2.1, ?_⟩
                                dsimp only
                                rw [lookup_upsertAssoc]
                                split
                                · rfl
                                · exact hT.2.2
                          referrers := fun r subj ref rm hLk => by
                            dsimp only at hLk
                            cases subject with
                            | none =>
                              have hR := hs.referrers r subj ref rm hLk
                              obtain ⟨hSz, bs, cm, hMLk, hSubjEq, hBsLen, hMtEq⟩ := hR.2.2.2
                              have hPairNe : (r, ref) ≠ (repo, digestOf bytes) := by
                                intro hEq; cases hEq; rw [hEx] at hMLk; cases hMLk
                              refine ⟨hR.1, hR.2.1, hR.2.2.1, hSz, bs, cm, ?_, hSubjEq, hBsLen, hMtEq⟩
                              dsimp only
                              rw [lookup_upsertAssoc]
                              simp [hPairNe, hMLk]
                            | some s0 =>
                              dsimp only at hLk
                              rw [lookup_upsertAssoc] at hLk
                              split at hLk
                              · rename_i hEq
                                cases hEq; cases hLk
                                obtain ⟨hSValid, _⟩ := hSubjOk subj rfl
                                have hDigValid : (parseDigest (digestOf bytes)).isSome = true := by
                                  rw [parseDigest_digestOf]; rfl
                                refine ⟨hRepo, hSValid, hDigValid, hLen, bytes,
                                  ⟨mediaType, refs, manifestRefs, some subj, (Format.Manifest.store bytes).1⟩,
                                  ?_, rfl, rfl, rfl⟩
                                dsimp only
                                rw [lookup_upsertAssoc]
                                simp
                              · have hR := hs.referrers r subj ref rm hLk
                                obtain ⟨hSz, bs, cm, hMLk, hSubjEq, hBsLen, hMtEq⟩ := hR.2.2.2
                                have hPairNe : (r, ref) ≠ (repo, digestOf bytes) := by
                                  intro hEq; cases hEq; rw [hEx] at hMLk; cases hMLk
                                refine ⟨hR.1, hR.2.1, hR.2.2.1, hSz, bs, cm, ?_, hSubjEq, hBsLen, hMtEq⟩
                                dsimp only
                                rw [lookup_upsertAssoc]
                                simp [hPairNe, hMLk]
                        }
    · cases hRef

private theorem nodup_keys_filter {α β : Type} (p : α × β → Bool) {xs : List (α × β)}
    (hNd : (xs.map Prod.fst).Nodup) : ((xs.filter p).map Prod.fst).Nodup :=
  hNd.sublist (List.filter_sublist.map Prod.fst)

private theorem lookup_filter_assoc {α β : Type} [DecidableEq α] (p : α × β → Bool)
    {xs : List (α × β)} (hNd : (xs.map Prod.fst).Nodup) (k : α) (v : β)
    (hLk : (xs.filter p).lookup k = some v) :
    xs.lookup k = some v ∧ p (k, v) = true := by
  have hMem : (k, v) ∈ xs.filter p := (lookup_mem_iff_nodup (nodup_keys_filter p hNd) k v).mp hLk
  obtain ⟨hIn, hP⟩ := List.mem_filter.mp hMem
  exact ⟨(lookup_mem_iff_nodup hNd k v).mpr hIn, hP⟩

/-- `deleteManifest` preserves `Sound`. -/
theorem deleteManifest_preserves_sound {repo digest : Bytes} {st st' : CatalogState}
    (hs : Sound st) (hDel : deleteManifest repo digest st = .ok st') : Sound st' := by
  unfold deleteManifest at hDel
  split at hDel
  · rename_i hRepo
    split at hDel
    · rename_i hDig
      cases hLk : st.manifests.lookup (repo, digest) with
      | none => rw [hLk] at hDel; cases hDel
      | some pair =>
        obtain ⟨bytes, mmeta⟩ := pair
        rw [hLk] at hDel
        dsimp only at hDel
        split at hDel
        · cases hDel
        · rename_i hNotRef
          cases hDel
          have hNotChild : ∀ r d bs cm, st.manifests.lookup (r, d) = some (bs, cm) →
              r = repo → digest ∉ cm.manifestRefs := by
            intro r d bs cm hMLk hrEq hIn
            subst hrEq
            have hMem := (lookup_mem_iff_nodup hs.manifestsNodup (r, d) (bs, cm)).mp hMLk
            exact hNotRef (List.any_eq_true.mpr ⟨((r, d), (bs, cm)), hMem,
              by simp [List.contains_eq_mem, hIn]⟩)
          refine {
            blobsNodup := hs.blobsNodup
            manifestsNodup := by dsimp only; exact nodup_keys_eraseAssoc _ hs.manifestsNodup
            tagsNodup := by dsimp only; exact nodup_keys_filter _ hs.tagsNodup
            referrersNodup := by
              dsimp only
              cases mmeta.subject with
              | none => exact hs.referrersNodup
              | some _ => exact nodup_keys_eraseAssoc _ hs.referrersNodup
            blobs := hs.blobs
            manifests := fun r d bs cm hMLk => by
              dsimp only at hMLk
              rw [lookup_eraseAssoc] at hMLk
              split at hMLk
              · cases hMLk
              · rename_i hNePair
                have hM := hs.manifests r d bs cm hMLk
                refine ⟨hM.1, hM.2.1, hM.2.2.1, fun c hc => ?_, fun s hsEq => ?_⟩
                · obtain ⟨cb, cmeta, hCLk, hCEmpty⟩ := hM.2.2.2.1 c hc
                  have hPairNe : (r, c) ≠ (repo, digest) := by
                    intro hEq
                    obtain ⟨hrEq, hcEq⟩ := Prod.mk.inj hEq
                    subst hcEq
                    exact hNotChild r d bs cm hMLk hrEq hc
                  refine ⟨cb, cmeta, ?_, hCEmpty⟩
                  dsimp only
                  rw [lookup_eraseAssoc]
                  simp [hPairNe, hCLk]
                · obtain ⟨hSValid, hSNe, hSLeaf, hRefLk⟩ := hM.2.2.2.2 s hsEq
                  refine ⟨hSValid, hSNe, hSLeaf, ?_⟩
                  dsimp only
                  cases mmeta.subject with
                  | none => exact hRefLk
                  | some subj =>
                    rw [lookup_eraseAssoc]
                    have hTripNe : (r, s, d) ≠ (repo, subj, digest) := by
                      intro hEq
                      obtain ⟨h1, h23⟩ := Prod.mk.inj hEq
                      obtain ⟨_, h3⟩ := Prod.mk.inj h23
                      exact hNePair (Prod.ext h1 h3)
                    simp [hTripNe, hRefLk]
            tags := fun r t d hTLk => by
              dsimp only at hTLk
              have hMem := (lookup_mem_iff_nodup (nodup_keys_filter _ hs.tagsNodup) (r, t) d).mp hTLk
              obtain ⟨hIn, hKeep⟩ := List.mem_filter.mp hMem
              have hOrig := (lookup_mem_iff_nodup hs.tagsNodup (r, t) d).mpr hIn
              have hT := hs.tags r t d hOrig
              refine ⟨hT.1, hT.2.1, ?_⟩
              have hPairNe : (r, d) ≠ (repo, digest) := by
                intro hEq
                obtain ⟨hrEq, hdEq⟩ := Prod.mk.inj hEq
                subst hrEq; subst hdEq
                simp at hKeep
              dsimp only
              rw [lookup_eraseAssoc]
              simp [hPairNe, hT.2.2]
            referrers := fun r subj ref rm hRLk => by
              dsimp only at hRLk
              cases hSubjM : mmeta.subject with
              | none =>
                rw [hSubjM] at hRLk
                have hR := hs.referrers r subj ref rm hRLk
                obtain ⟨hSz, bs, cm, hMLk, hSubjEq, hBsLen, hMtEq⟩ := hR.2.2.2
                have hPairNe : (r, ref) ≠ (repo, digest) := by
                  intro hEq
                  cases hEq
                  rw [hLk] at hMLk; cases hMLk
                  rw [hSubjM] at hSubjEq; cases hSubjEq
                refine ⟨hR.1, hR.2.1, hR.2.2.1, hSz, bs, cm, ?_, hSubjEq, hBsLen, hMtEq⟩
                dsimp only
                rw [lookup_eraseAssoc]
                simp [hPairNe, hMLk]
              | some s0 =>
                rw [hSubjM] at hRLk
                rw [lookup_eraseAssoc] at hRLk
                split at hRLk
                · cases hRLk
                · rename_i hTripNe
                  have hR := hs.referrers r subj ref rm hRLk
                  obtain ⟨hSz, bs, cm, hMLk, hSubjEq, hBsLen, hMtEq⟩ := hR.2.2.2
                  have hPairNe : (r, ref) ≠ (repo, digest) := by
                    intro hEq
                    obtain ⟨hrEq, hrefEq⟩ := Prod.mk.inj hEq
                    subst hrEq; subst hrefEq
                    rw [hLk] at hMLk; cases hMLk
                    rw [hSubjM] at hSubjEq
                    cases hSubjEq
                    exact hTripNe rfl
                  refine ⟨hR.1, hR.2.1, hR.2.2.1, hSz, bs, cm, ?_, hSubjEq, hBsLen, hMtEq⟩
                  dsimp only
                  rw [lookup_eraseAssoc]
                  simp [hPairNe, hMLk]
          }
    · cases hDel
  · cases hDel

/-- `deleteBlob` preserves `Sound`. -/
theorem deleteBlob_preserves_sound {hash : Bytes} {st st' : CatalogState}
    (hs : Sound st) (hDel : deleteBlob hash st = .ok st') : Sound st' := by
  unfold deleteBlob at hDel
  cases hLk : st.blobs.lookup hash with
  | none => rw [hLk] at hDel; cases hDel
  | some _ =>
    rw [hLk] at hDel
    dsimp only at hDel
    split at hDel
    · cases hDel
    · rename_i hNotRef
      cases hDel
      refine {
        blobsNodup := by dsimp only; exact nodup_keys_eraseAssoc _ hs.blobsNodup
        manifestsNodup := hs.manifestsNodup
        tagsNodup := hs.tagsNodup
        referrersNodup := hs.referrersNodup
        blobs := fun h bs hBLk => by
          dsimp only at hBLk
          rw [lookup_eraseAssoc] at hBLk
          split at hBLk
          · cases hBLk
          · exact hs.blobs h bs hBLk
        manifests := fun r d bs cm hMLk => by
          have hM := hs.manifests r d bs cm hMLk
          refine ⟨hM.1, hM.2.1, fun h hh => ?_, hM.2.2.2.1, hM.2.2.2.2⟩
          have hNe : h ≠ hash := by
            intro hEq
            subst hEq
            have hMem := (lookup_mem_iff_nodup hs.manifestsNodup (r, d) (bs, cm)).mp hMLk
            exact hNotRef (List.any_eq_true.mpr ⟨((r, d), (bs, cm)), hMem,
              by simp [List.contains_eq_mem, hh]⟩)
          dsimp only
          rw [lookup_eraseAssoc]
          simp [hNe, hM.2.2.1 h hh]
        tags := hs.tags
        referrers := hs.referrers
      }

/-- `deleteTag` preserves `Sound`. -/
theorem deleteTag_preserves_sound {repo name : Bytes} {st st' : CatalogState}
    (hs : Sound st) (hDel : deleteTag repo name st = .ok st') : Sound st' := by
  unfold deleteTag at hDel
  split at hDel
  · split at hDel
    · cases hG : getTag st repo name with
      | none => rw [hG] at hDel; cases hDel
      | some d =>
        rw [hG] at hDel; cases hDel
        refine {
          blobsNodup := hs.blobsNodup
          manifestsNodup := hs.manifestsNodup
          tagsNodup := by dsimp only; exact nodup_keys_eraseAssoc _ hs.tagsNodup
          referrersNodup := hs.referrersNodup
          blobs := hs.blobs
          manifests := hs.manifests
          tags := fun r t d' hLk => by
            dsimp only at hLk
            rw [lookup_eraseAssoc] at hLk
            split at hLk
            · cases hLk
            · exact hs.tags r t d' hLk
          referrers := hs.referrers
        }
    · cases hDel
  · cases hDel

/-! ## Request Serving (`serve` and `serveParsed`) -/

/-- Applies a write and answers `done` when accepted. -/
def writeResult (res : Except Error CatalogState) (done : Response) (st : CatalogState) :
    Response × CatalogState :=
  match res with
  | .ok st' => (done, st')
  | .error err => (.refused err, st)

/-- Serves one OCI Distribution Spec v1.1 call against a `CatalogState`,
threading caller `writerTokenId` and `originClaims` into write operations. -/
def serve (call : Call) (st : CatalogState)
    (writerTokenId : Digest := Wal.genesisHash)
    (originClaims : List Multimap.Label := []) : Response × CatalogState :=
  if validRepo call.repo then
    let repo := call.repo
    let blobOf := fun (digest : Bytes) (answer : Bytes → Bytes → Response × CatalogState) =>
      match parseDigest digest with
      | some hash =>
        match getBlob st hash with
        | some bytes => answer hash bytes
        | none => (.refused .blobUnknown, st)
      | none => (.refused .digestInvalid, st)
    match call.request with
    | .headBlob digest => blobOf digest fun _ bytes => (.found bytes.length, st)
    | .getBlob digest => blobOf digest fun _ bytes => (.blob bytes, st)
    | .mountBlob source digest =>
      if validRepo source then
        match parseDigest digest with
        | some hash =>
          match getBlob st hash with
          | some _ => (.mounted, st)
          | none => (.uploadFallback, st)
        | none => (.refused .digestInvalid, st)
      else (.refused .nameInvalid, st)
    | .putBlob digest bytes =>
      match parseDigest digest with
      | some hash => writeResult (putBlob hash bytes st writerTokenId originClaims) (.created digest) st
      | none => (.refused .digestInvalid, st)
    | .headManifest reference =>
      match manifestRefRefusal reference with
      | some err => (.refused err, st)
      | none =>
        match getManifest st repo reference with
        | some (digest, bytes, mediaType) => (.manifestHead digest bytes.length mediaType, st)
        | none => (.refused .manifestUnknown, st)
    | .getManifest reference =>
      match manifestRefRefusal reference with
      | some err => (.refused err, st)
      | none =>
        match getManifest st repo reference with
        | some (digest, bytes, mediaType) => (.manifest digest bytes mediaType, st)
        | none => (.refused .manifestUnknown, st)
    | .putManifest reference bytes mediaType refs manifestRefs subject =>
      match refs.mapM parseDigest with
      | some hashes =>
        writeResult (putManifest repo reference bytes mediaType hashes manifestRefs subject st
            writerTokenId originClaims)
          (.created (digestOf bytes)) st
      | none => (.refused .digestInvalid, st)
    | .listTags => (.tags (tagsList st repo), st)
    | .referrers subject =>
      match parseDigest subject with
      | some _ => (.referrers (referrersList st repo subject), st)
      | none => (.refused .digestInvalid, st)
    | .deleteManifest digest =>
      match parseDigest digest with
      | some _ => writeResult (deleteManifest repo digest st) .deleted st
      | none => (.refused .digestInvalid, st)
    | .deleteTag name => writeResult (deleteTag repo name st) .deleted st
    | .deleteBlob digest =>
      match parseDigest digest with
      | some hash => writeResult (deleteBlob hash st) .deleted st
      | none => (.refused .digestInvalid, st)
  else (.refused .nameInvalid, st)

/-- Serves one call while extracting `putManifest`'s `(refs, manifestRefs, subject)`
deterministically from `bytes` via `parse` instead of trusting caller-supplied lists,
threading caller `writerTokenId` and `originClaims` into write operations. -/
def serveParsed (parse : Bytes → Option ParsedManifest) (call : Call) (st : CatalogState)
    (writerTokenId : Digest := Wal.genesisHash)
    (originClaims : List Multimap.Label := []) :
    Response × CatalogState :=
  if validRepo call.repo then
    match call.request with
    | .putManifest reference bytes mediaType _ _ _ =>
      match manifestRefRefusal reference with
      | some err => (.refused err, st)
      | none =>
        match parse bytes with
        | some p =>
          writeResult (putManifest call.repo reference bytes mediaType p.refs p.manifestRefs p.subject st
              writerTokenId originClaims)
            (.created (digestOf bytes)) st
        | none => (.refused .digestInvalid, st)
    | _ => serve call st writerTokenId originClaims
  else (.refused .nameInvalid, st)

/-- `HEAD` of a manifest with invalid tag syntax fails with `tagInvalid` and
leaves `st` unchanged. -/
theorem headManifest_invalid_tag {repo name : Bytes} (st : CatalogState)
    (hRepo : validRepo repo = true) (hTag : validTag name = false) :
    serve ⟨repo, .headManifest (.tag name)⟩ st = (.refused .tagInvalid, st) := by
  simp [serve, hRepo, manifestRefRefusal, hTag]

/-- `GET` of a manifest with invalid tag syntax fails with `tagInvalid` and
leaves `st` unchanged. -/
theorem getManifest_invalid_tag {repo name : Bytes} (st : CatalogState)
    (hRepo : validRepo repo = true) (hTag : validTag name = false) :
    serve ⟨repo, .getManifest (.tag name)⟩ st = (.refused .tagInvalid, st) := by
  simp [serve, hRepo, manifestRefRefusal, hTag]

/-- `serveParsed` ignores caller-supplied `(refs, manifestRefs, subject)` on `putManifest`. -/
theorem serveParsed_ignores_caller_refs (parse : Bytes → Option ParsedManifest)
    (repo : Bytes) (reference : Reference) (bytes mediaType : Bytes)
    (r1 r2 m1 m2 : List Bytes) (s1 s2 : Option Bytes) (st : CatalogState) :
    serveParsed parse ⟨repo, .putManifest reference bytes mediaType r1 m1 s1⟩ st =
      serveParsed parse ⟨repo, .putManifest reference bytes mediaType r2 m2 s2⟩ st := by
  simp [serveParsed]

/-! ## Compaction-Driven OCI Retention Policy (`ociRetentionPolicy`) -/

/-- Decoded live OCI record extracted from a live `Provenance.Variant` in
`ns = "oci"`. Deletions use first-class `EntryKind.tombstone` rather than
ad-hoc metadata sentinels. -/
inductive OciVariantKind where
  /-- Blob `b/<hash>` with decoded byte size. -/
  | blob (hash : Bytes) (size : Nat)
  /-- Manifest or index `m/<repo>:<digest>` with decoded `ManifestMeta`. -/
  | manifest (repo digest : Bytes) (mmeta : ManifestMeta)
  /-- Live tag `t/<repo>:<name>` pointing to `digest`. -/
  | tag (repo name digest : Bytes)
  /-- Live referrer index `r/<repo>:<subject>:<referrer>` with `ReferrerMeta`. -/
  | referrer (repo subject refDigest : Bytes) (rm : ReferrerMeta)
  deriving DecidableEq, Repr

/-- Decodes a live `ns = "oci"` `Provenance.Variant` into its structured
`OciVariantKind`, failing closed (`none`) if EITHER the key or metadata is
corrupt or unparseable. -/
def parseOciVariant (v : Variant) : Option OciVariantKind :=
  match OciKey.decode v.key with
  | some (.blob hash) => (blobMetaLayout.decode v.metadata).map (fun bm => .blob hash bm.size)
  | some (.manifest repo digest) => (manifestMetaLayout.decode v.metadata).map (.manifest repo digest)
  | some (.tag repo name) => (decodeTagMeta v.metadata).map (.tag repo name)
  | some (.referrer repo subj ref) => (decodeReferrerMeta v.metadata).map (.referrer repo subj ref)
  | none => none

/-- Strict 6-stratum DAG rank (`0..5`) of a parsed OCI variant:
* `0`: `.tag` (roots)
* `1`: non-referrer image index (`.manifest` with `subject = none`, `!manifestRefs.isEmpty`)
* `2`: non-referrer leaf image (`.manifest` with `subject = none`, `manifestRefs.isEmpty`)
* `3`: referrer leaf manifest (`.manifest` with `subject = some _`)
* `4`: `.referrer` index record (`r/<repo>:<subject>:<referrer>`)
* `5`: `.blob` (leaves)
Every protection edge in `ociProtectedByLive` strictly increases `ociStratum`,
making self-pinning and cycles of ANY length mathematically impossible! -/
def ociStratum : OciVariantKind → Nat
  | .tag _ _ _ => 0
  | .manifest _ _ mmeta =>
    if mmeta.subject.isSome then 3
    else if mmeta.manifestRefs.isEmpty then 2
    else 1
  | .referrer _ _ _ _ => 4
  | .blob _ _ => 5

/-- Dependency protection predicate for OCI compaction retention over `ns = "oci"`.
Every protection edge strictly increases the 6-stratum (`0..5`) OCI DAG rank
(`ociStratum u < ociStratum v`):
* **Deletion tombstones (`v.kind == .tombstone`) and corrupt variants
  (`parseOciVariant v = none`) NEVER protect themselves** and tombstones NEVER
  trigger `anyTrustedCorrupt`.
* **Trusted-tier fail-closed on corrupt metadata:** if ANY surviving live
  trusted `ns = "oci"` variant (`u.kind == .live && isTrustedVariant u`) fails
  `parseOciVariant`, EVERY parseable live `ns = "oci"` variant is protected.
  Untrusted entries (`isTrustedVariant u = false`, corrupt OR parseable) have
  ZERO effect on `ociProtectedByLive`!
* **Strictly acyclic 6-stratum (`0..5`) dependency protection:**
  * Stratum 0 (`.tag`) protects any target `.manifest` (Strata 1–3) or `.referrer` (Stratum 4).
  * Stratum 1 (non-referrer index) protects its leaf child manifests (Strata 2–3),
    its referrers (Stratum 3 & 4), and its blobs (Stratum 5).
  * Stratum 2 (non-referrer leaf image) protects its referrers (Stratum 3 & 4) and blobs (Stratum 5).
  * Stratum 3 (subject-carrying leaf manifest `M`) protects its own `r/<repo>:<S>:<M>`
    referrer index record (Stratum 4) and its blobs (Stratum 5), preserving `Sound.manifests`
    even when `S` is absent or expires.
  * Untagged fresh indexes and subject images protect their closures within TTL,
    while expired self-references and detached cycles (`M1 ↔ M2`) NEVER self-pin! -/
def ociProtectedByLive (isTrustedVariant : Variant → Bool := fun _ => true)
    (live : List Variant) (v : Variant) : Bool :=
  if v.ns != ociNamespace || v.kind != .live then false
  else
    match parseOciVariant v with
    | none => false
    | some kind =>
      let anyTrustedCorrupt := live.any fun u =>
        u.ns == ociNamespace && u.kind == .live && isTrustedVariant u && (parseOciVariant u).isNone
      if anyTrustedCorrupt then true
      else
        match kind with
        | .tag _ _ _ => false
        | .manifest repo digest mmeta =>
          live.any fun u =>
            u.ns == ociNamespace && u.kind == .live && isTrustedVariant u &&
              match parseOciVariant u with
              | some (.tag r _ target) => r == repo && target == digest
              | some (.manifest r d uMeta) =>
                r == repo && d != digest && uMeta.subject.isNone && (
                  (mmeta.manifestRefs.isEmpty && uMeta.manifestRefs.contains digest) ||
                  (mmeta.subject == some d))
              | _ => false
        | .referrer repo subj ref _ =>
          live.any fun u =>
            u.ns == ociNamespace && u.kind == .live && isTrustedVariant u &&
              match parseOciVariant u with
              | some (.tag r _ target) => r == repo && target == subj
              | some (.manifest r d uMeta) =>
                r == repo &&
                  ((d == subj && uMeta.subject.isNone) ||
                    (d == ref && uMeta.subject == some subj))
              | _ => false
        | .blob hash _ =>
          live.any fun u =>
            u.ns == ociNamespace && u.kind == .live && isTrustedVariant u &&
              match parseOciVariant u with
              | some (.manifest _ _ uMeta) => uMeta.blobRefs.contains hash
              | _ => false

/-- Unified compaction-driven retention policy for OCI under `ns = "oci"`.
Deletion tombstones carry 0 payload bytes for quota accounting, and trusted
variants (`isTrustedVariant v = true`) receive higher `evictionPriority` (`1`)
than untrusted variants (`0`), activating priority-gated anti-resurrection and
untrusted-tombstone non-pinning in `Multimap.Retention`. -/
def ociRetentionPolicy (ociRet : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat)
    (isTrustedVariant : Variant → Bool := fun _ => true) : Multimap.Retention.RetentionPolicy where
  byNs := fun ns => if ns == ociNamespace then ociRet else {}
  sizeOf := fun v => if v.kind == .tombstone then 0 else sizeOf v
  protectedByLive := ociProtectedByLive isTrustedVariant
  nsRank := fun ns => if ns == ociNamespace then 0 else 1
  evictionPriority := fun v => if isTrustedVariant v then 1 else 0

/-- `ociRetentionPolicy`'s protection predicate is monotone in the live set. -/
theorem ociRetentionPolicy_monotone (ociRet : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat)
    (isTrustedVariant : Variant → Bool := fun _ => true) :
    Multimap.Retention.ProtectedMonotone (ociRetentionPolicy ociRet sizeOf isTrustedVariant) := by
  intro l1 l2 hSub v hProt
  unfold ociRetentionPolicy ociProtectedByLive at hProt ⊢
  dsimp only at hProt ⊢
  split at hProt
  · cases hProt
  · rename_i hNs
    simp only [hNs]
    cases hPv : parseOciVariant v with
    | none => rw [hPv] at hProt; cases hProt
    | some kind =>
      rw [hPv] at hProt
      by_cases hC2 : (l2.any fun u =>
          u.ns == ociNamespace && u.kind == .live && isTrustedVariant u && (parseOciVariant u).isNone) = true
      · simp [hC2]
      · have hC1 : (l1.any fun u =>
            u.ns == ociNamespace && u.kind == .live && isTrustedVariant u && (parseOciVariant u).isNone) = false := by
          cases h : l1.any fun u =>
              u.ns == ociNamespace && u.kind == .live && isTrustedVariant u && (parseOciVariant u).isNone with
          | false => rfl
          | true =>
            obtain ⟨u, hu1, huCond⟩ := List.any_eq_true.mp h
            exact absurd (List.any_eq_true.mpr ⟨u, hSub u hu1, huCond⟩) hC2
        simp only [hC1, Bool.false_eq_true, ↓reduceIte] at hProt
        simp only [hC2, Bool.false_eq_true, ↓reduceIte]
        cases kind with
        | tag _ _ _ => cases hProt
        | manifest repo digest mmeta =>
          obtain ⟨u, hu1, huCond⟩ := List.any_eq_true.mp hProt
          exact List.any_eq_true.mpr ⟨u, hSub u hu1, huCond⟩
        | referrer repo subj _ _ =>
          obtain ⟨u, hu1, huCond⟩ := List.any_eq_true.mp hProt
          exact List.any_eq_true.mpr ⟨u, hSub u hu1, huCond⟩
        | blob hash _ =>
          obtain ⟨u, hu1, huCond⟩ := List.any_eq_true.mp hProt
          exact List.any_eq_true.mpr ⟨u, hSub u hu1, huCond⟩

/-- **OCI Compaction Retention Preserves Full Trusted Closure
(`ociRetention_preserves_closures`):**
For ANY non-recalled, non-tombstoned live OCI variant `child ∈ variants`, if a
surviving trusted live `parent` references `child` via:
1. live trusted tag → target manifest, OR
2. live trusted non-referrer image index → distinct leaf child manifest
   (`idxMeta.subject = none`, `childMeta.manifestRefs = []`,
    `childD ∈ idxMeta.manifestRefs`, `idxD ≠ childD`, covering BOTH Stratum-2
    plain leaf manifests AND Stratum-3 `subject`-carrying leaf manifests!), OR
3. live trusted manifest → referenced blob (`hash ∈ manMeta.blobRefs`),
then `child` MUST survive (for both single-pass and fixed-point compaction)! -/
theorem ociRetention_preserves_closures (ociRet : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat) (isTrustedVariant : Variant → Bool := fun _ => true)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant)
    {parent child : Variant}
    (hChildMem : child ∈ variants) (hNotRec : isRecalled recalls child = false)
    (hNotSup : ∀ t ∈ variants, isRecalled recalls t = false →
      Multimap.Retention.tombstoneSupersedes t child = false)
    (hParentNs : parent.ns = ociNamespace) (hParentLive : parent.kind = .live)
    (hParentTrusted : isTrustedVariant parent = true)
    (hChildNs : child.ns = ociNamespace) (hChildLive : child.kind = .live)
    (hEdge :
      (∃ repo name digest mmeta,
        parseOciVariant parent = some (.tag repo name digest) ∧
        parseOciVariant child = some (.manifest repo digest mmeta)) ∨
      (∃ repo idxDigest idxMeta childDigest childMeta,
        parseOciVariant parent = some (.manifest repo idxDigest idxMeta) ∧
        idxMeta.subject = none ∧
        childMeta.manifestRefs = [] ∧
        childDigest ∈ idxMeta.manifestRefs ∧ idxDigest ≠ childDigest ∧
        parseOciVariant child = some (.manifest repo childDigest childMeta)) ∨
      (∃ repo manDigest manMeta hash sz,
        parseOciVariant parent = some (.manifest repo manDigest manMeta) ∧
        hash ∈ manMeta.blobRefs ∧
        parseOciVariant child = some (.blob hash sz))) :
    (parent ∈ (Multimap.Retention.planCompactionRetention
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants →
      child ∈ (Multimap.Retention.planCompactionRetention
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants) ∧
    (parent ∈ (Multimap.Retention.planCompactionRetentionFixpoint
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants →
      child ∈ (Multimap.Retention.planCompactionRetentionFixpoint
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants) := by
  have mkProt : ∀ {live : List Variant}, parent ∈ live →
      ociProtectedByLive isTrustedVariant live child = true := by
    intro live hPIn
    unfold ociProtectedByLive
    simp only [hChildNs, hChildLive, bne_self_eq_false, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
    rcases hEdge with ⟨repo, name, digest, mmeta, hP, hC⟩ |
        ⟨repo, idxD, idxM, cD, cM, hP, hIdxS, hCEmp, hIn, hNe, hC⟩ |
        ⟨repo, mD, mM, h, sz, hP, hIn, hC⟩
    · rw [hC]; dsimp only
      split
      · rfl
      · exact List.any_eq_true.mpr ⟨parent, hPIn, by simp [hParentNs, hParentLive, hParentTrusted, hP]⟩
    · rw [hC]; dsimp only
      split
      · rfl
      · refine List.any_eq_true.mpr ⟨parent, hPIn, ?_⟩
        simp [hParentNs, hParentLive, hParentTrusted, hP, hIdxS, hCEmp, hNe,
          List.contains_eq_mem, hIn]
    · rw [hC]; dsimp only
      split
      · rfl
      · refine List.any_eq_true.mpr ⟨parent, hPIn, ?_⟩
        simp [hParentNs, hParentLive, hParentTrusted, hP, List.contains_eq_mem, hIn]
  have hNotSub : ∀ t ∈ variants, isRecalled recalls t = false →
      Multimap.Retention.tombstoneSubsumesTombstone
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant) t child = false := fun _ _ _ => by
    simp [Multimap.Retention.tombstoneSubsumesTombstone, hChildLive]
  refine ⟨fun hP => ?_, fun hP => ?_⟩
  · exact Multimap.Retention.retention_preserves_protected _ recalls touches now variants
      (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant) hChildMem hNotRec hNotSup hNotSub
      (mkProt hP)
  · exact Multimap.Retention.fixpoint_preserves_protected _ recalls touches now variants
      (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant) hChildMem hNotRec hNotSup hNotSub
      (mkProt hP)

/-- **OCI Compaction Retention Preserves `subject` Referrers
(`ociRetention_preserves_subject_referrers`):**
Whenever a live trusted non-referrer subject manifest `subjVar` (`subjMeta.subject = none`)
survives compaction (tagged OR untagged within TTL!), EVERY non-recalled, non-tombstoned
live referrer manifest `refVar` (with `refMeta.subject = some subjDigest`,
`subjDigest ≠ refDigest`) AND every live `r/<repo>:<subjDigest>:<refDigest>`
index record in `variants` MUST survive (for both single-pass and fixed-point
compaction)! -/
theorem ociRetention_preserves_subject_referrers (ociRet : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat) (isTrustedVariant : Variant → Bool := fun _ => true)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant)
    {subjVar refVar : Variant} {repo subjDigest : Bytes} {subjMeta : ManifestMeta}
    (hRefMem : refVar ∈ variants) (hNotRec : isRecalled recalls refVar = false)
    (hNotSup : ∀ t ∈ variants, isRecalled recalls t = false →
      Multimap.Retention.tombstoneSupersedes t refVar = false)
    (hSubjNs : subjVar.ns = ociNamespace) (hSubjLive : subjVar.kind = .live)
    (hSubjTrusted : isTrustedVariant subjVar = true)
    (hSubjParse : parseOciVariant subjVar = some (.manifest repo subjDigest subjMeta))
    (hSubjNotRef : subjMeta.subject = none)
    (hRefNs : refVar.ns = ociNamespace) (hRefLive : refVar.kind = .live)
    (hRefKind :
      (∃ refDigest refMeta,
        parseOciVariant refVar = some (.manifest repo refDigest refMeta) ∧
        refMeta.subject = some subjDigest ∧ subjDigest ≠ refDigest) ∨
      (∃ refDigest rm,
        parseOciVariant refVar = some (.referrer repo subjDigest refDigest rm))) :
    (subjVar ∈ (Multimap.Retention.planCompactionRetention
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants →
      refVar ∈ (Multimap.Retention.planCompactionRetention
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants) ∧
    (subjVar ∈ (Multimap.Retention.planCompactionRetentionFixpoint
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants →
      refVar ∈ (Multimap.Retention.planCompactionRetentionFixpoint
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants) := by
  have mkProt : ∀ {live : List Variant}, subjVar ∈ live →
      ociProtectedByLive isTrustedVariant live refVar = true := by
    intro live hSIn
    unfold ociProtectedByLive
    simp only [hRefNs, hRefLive, bne_self_eq_false, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
    rcases hRefKind with ⟨refD, refM, hP, hS, hNe⟩ | ⟨refD, rm, hP⟩
    · rw [hP]; dsimp only
      split
      · rfl
      · refine List.any_eq_true.mpr ⟨subjVar, hSIn, ?_⟩
        simp [hSubjNs, hSubjLive, hSubjTrusted, hSubjParse, hSubjNotRef, hS, hNe]
    · rw [hP]; dsimp only
      split
      · rfl
      · refine List.any_eq_true.mpr ⟨subjVar, hSIn, ?_⟩
        simp [hSubjNs, hSubjLive, hSubjTrusted, hSubjParse, hSubjNotRef]
  have hNotSub : ∀ t ∈ variants, isRecalled recalls t = false →
      Multimap.Retention.tombstoneSubsumesTombstone
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant) t refVar = false := fun _ _ _ => by
    simp [Multimap.Retention.tombstoneSubsumesTombstone, hRefLive]
  refine ⟨fun hS => ?_, fun hS => ?_⟩
  · exact Multimap.Retention.retention_preserves_protected _ recalls touches now variants
      (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant) hRefMem hNotRec hNotSup hNotSub
      (mkProt hS)
  · exact Multimap.Retention.fixpoint_preserves_protected _ recalls touches now variants
      (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant) hRefMem hNotRec hNotSup hNotSub
      (mkProt hS)

/-- **Strict DAG Acyclicity (`ociProtected_strict_stratum`):**
Whenever no live trusted corrupt OCI variant exists in `live` and
`ociProtectedByLive isTrustedVariant live v = true` for a parsed variant
`parseOciVariant v = some kv`, there exists a live trusted protector `u ∈ live`
with `parseOciVariant u = some ku` and STRICTLY SMALLER stratum rank
(`ociStratum ku < ociStratum kv`). Consequently, NO self-loop and NO cycle of
ANY length can ever protect its own minimum-stratum member! -/
theorem ociProtected_strict_stratum (isTrustedVariant : Variant → Bool)
    (live : List Variant) {v : Variant} {kv : OciVariantKind}
    (hPv : parseOciVariant v = some kv)
    (hNoCorrupt : ∀ u ∈ live, u.ns = ociNamespace → u.kind = .live →
      isTrustedVariant u = true → (parseOciVariant u).isSome = true)
    (hProt : ociProtectedByLive isTrustedVariant live v = true) :
    ∃ u ∈ live, ∃ ku, u.ns = ociNamespace ∧ u.kind = .live ∧
      isTrustedVariant u = true ∧ parseOciVariant u = some ku ∧
      ociStratum ku < ociStratum kv := by
  unfold ociProtectedByLive at hProt
  split at hProt
  · cases hProt
  · rw [hPv] at hProt
    dsimp only at hProt
    have hClean : (live.any fun u =>
        u.ns == ociNamespace && u.kind == .live && isTrustedVariant u && (parseOciVariant u).isNone) = false := by
      rw [List.any_eq_false]
      intro u hu
      simp only [Bool.and_eq_true, beq_iff_eq, not_and]
      intro hU
      have hS := hNoCorrupt u hu hU.1.1 hU.1.2 hU.2
      cases hP : parseOciVariant u <;> simp [hP] at hS ⊢
    simp only [hClean, Bool.false_eq_true, ↓reduceIte] at hProt
    cases kv with
    | tag _ _ _ => cases hProt
    | manifest repo digest mmeta =>
      obtain ⟨u, huIn, huCond⟩ := List.any_eq_true.mp hProt
      simp only [Bool.and_eq_true, beq_iff_eq] at huCond
      obtain ⟨⟨⟨huNs, huLive⟩, huTrust⟩, huMatch⟩ := huCond
      cases hPu : parseOciVariant u with
      | none => rw [hPu] at huMatch; cases huMatch
      | some ku =>
        rw [hPu] at huMatch
        refine ⟨u, huIn, ku, huNs, huLive, huTrust, hPu, ?_⟩
        cases ku with
        | blob _ _ | referrer _ _ _ _ => cases huMatch
        | tag _ _ _ =>
          simp only [ociStratum]
          split
          · omega
          · split <;> omega
        | manifest r d uMeta =>
          simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, bne_iff_ne,
            List.contains_eq_mem, decide_eq_true_eq] at huMatch
          obtain ⟨⟨⟨_, _⟩, huSubjNone⟩, hDisj⟩ := huMatch
          have huSubjFalse : uMeta.subject.isSome = false := by
            cases hS : uMeta.subject <;> simp [hS] at huSubjNone ⊢
          rcases hDisj with ⟨hmEmp, hMem⟩ | hmSubjEq
          · have huNonEmp : uMeta.manifestRefs.isEmpty = false := by
              cases hR : uMeta.manifestRefs with
              | nil => rw [hR] at hMem; cases hMem
              | cons _ _ => rfl
            simp only [ociStratum, huSubjFalse, huNonEmp, hmEmp, Bool.false_eq_true, ↓reduceIte]
            split <;> omega
          · have hmSubjTrue : mmeta.subject.isSome = true := by simp [hmSubjEq]
            simp only [ociStratum, huSubjFalse, hmSubjTrue, Bool.false_eq_true, ↓reduceIte]
            split <;> omega
    | referrer repo subj ref rm =>
      obtain ⟨u, huIn, huCond⟩ := List.any_eq_true.mp hProt
      simp only [Bool.and_eq_true, beq_iff_eq] at huCond
      obtain ⟨⟨⟨huNs, huLive⟩, huTrust⟩, huMatch⟩ := huCond
      cases hPu : parseOciVariant u with
      | none => rw [hPu] at huMatch; cases huMatch
      | some ku =>
        rw [hPu] at huMatch
        refine ⟨u, huIn, ku, huNs, huLive, huTrust, hPu, ?_⟩
        cases ku with
        | blob _ _ | referrer _ _ _ _ => cases huMatch
        | tag _ _ _ => simp [ociStratum]
        | manifest r d uMeta =>
          simp only [ociStratum]
          split
          · omega
          · split <;> omega
    | blob hash sz =>
      obtain ⟨u, huIn, huCond⟩ := List.any_eq_true.mp hProt
      simp only [Bool.and_eq_true, beq_iff_eq] at huCond
      obtain ⟨⟨⟨huNs, huLive⟩, huTrust⟩, huMatch⟩ := huCond
      cases hPu : parseOciVariant u with
      | none => rw [hPu] at huMatch; cases huMatch
      | some ku =>
        rw [hPu] at huMatch
        refine ⟨u, huIn, ku, huNs, huLive, huTrust, hPu, ?_⟩
        cases ku with
        | blob _ _ | tag _ _ _ | referrer _ _ _ _ => cases huMatch
        | manifest r d uMeta =>
          simp only [ociStratum]
          split
          · omega
          · split <;> omega

/-- **Detached Cycles Are Never Protected (`oci_detached_cycle_not_protected`):**
For ANY untagged detached cycle of manifests `M1 ↔ M2 ↔ ...` — whether a
`manifestRefs` cycle (`M1.manifestRefs = [M2], M2.manifestRefs = [M1]`, all
Stratum 1) OR a `subject` cycle (`M1.subject = some M2, M2.subject = some M1`,
all Stratum 3) — as long as no live trusted `.tag` targets `v` (and for a
`subject` cycle, no external non-referrer manifest has digest `subj`),
`ociProtectedByLive isTrustedVariant live v = false`! -/
theorem oci_detached_cycle_not_protected (isTrustedVariant : Variant → Bool)
    (live : List Variant) {v : Variant} {repo digest : Bytes} {mmeta : ManifestMeta}
    (hPv : parseOciVariant v = some (.manifest repo digest mmeta))
    (hNoCorrupt : ∀ u ∈ live, u.ns = ociNamespace → u.kind = .live →
      isTrustedVariant u = true → (parseOciVariant u).isSome = true)
    (hNoTag : ∀ u ∈ live, u.ns = ociNamespace → u.kind = .live →
      isTrustedVariant u = true →
      ∀ r name target, parseOciVariant u = some (.tag r name target) → (r, target) ≠ (repo, digest))
    (hCycleKind :
      (mmeta.subject = none ∧ !mmeta.manifestRefs.isEmpty) ∨
      (∃ subj, mmeta.subject = some subj ∧
        (∀ u ∈ live, u.ns = ociNamespace → u.kind = .live → isTrustedVariant u = true →
          ∀ r d uMeta, parseOciVariant u = some (.manifest r d uMeta) →
            r = repo → uMeta.subject = none → digest ∉ uMeta.manifestRefs) ∧
        ∀ u ∈ live, u.ns = ociNamespace → u.kind = .live → isTrustedVariant u = true →
          ∀ r d uMeta, parseOciVariant u = some (.manifest r d uMeta) →
            r = repo → d = subj → uMeta.subject.isSome = true)) :
    ociProtectedByLive isTrustedVariant live v = false := by
  cases hP : ociProtectedByLive isTrustedVariant live v with
  | false => rfl
  | true =>
    exfalso
    unfold ociProtectedByLive at hP
    split at hP
    · cases hP
    · rw [hPv] at hP
      dsimp only at hP
      have hClean : (live.any fun u =>
          u.ns == ociNamespace && u.kind == .live && isTrustedVariant u && (parseOciVariant u).isNone) = false := by
        rw [List.any_eq_false]
        intro u hu
        simp only [Bool.and_eq_true, beq_iff_eq, not_and]
        intro hU
        have hS := hNoCorrupt u hu hU.1.1 hU.1.2 hU.2
        cases hPu : parseOciVariant u <;> simp [hPu] at hS ⊢
      simp only [hClean, Bool.false_eq_true, ↓reduceIte] at hP
      obtain ⟨u, huIn, huCond⟩ := List.any_eq_true.mp hP
      simp only [Bool.and_eq_true, beq_iff_eq] at huCond
      obtain ⟨⟨⟨huNs, huLive⟩, huTrust⟩, huMatch⟩ := huCond
      cases hPu : parseOciVariant u with
      | none => rw [hPu] at huMatch; cases huMatch
      | some ku =>
        rw [hPu] at huMatch
        cases ku with
        | blob _ _ | referrer _ _ _ _ => cases huMatch
        | tag r name target =>
          simp only [Bool.and_eq_true, beq_iff_eq] at huMatch
          exact hNoTag u huIn huNs huLive huTrust r name target hPu (Prod.ext huMatch.1 huMatch.2)
        | manifest r d uMeta =>
          simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, bne_iff_ne,
            List.contains_eq_mem, decide_eq_true_eq] at huMatch
          obtain ⟨⟨⟨hrEq, hdNe⟩, huSubjNone⟩, hDisj⟩ := huMatch
          have huSubjEqNone : uMeta.subject = none := Option.isNone_iff_eq_none.mp huSubjNone
          rcases hCycleKind with ⟨hmSubjNone, hmNonEmp⟩ | ⟨subj, hmSubjSome, hNoExtIdx, hSubjIsRef⟩
          · rcases hDisj with ⟨hmEmp, _⟩ | hmEq
            · rw [hmEmp] at hmNonEmp; cases hmNonEmp
            · rw [hmSubjNone] at hmEq; cases hmEq
          · rcases hDisj with ⟨_, hMem⟩ | hmEq
            · exact hNoExtIdx u huIn huNs huLive huTrust r d uMeta hPu hrEq huSubjEqNone hMem
            · rw [hmSubjSome] at hmEq
              have hdEq : subj = d := Option.some.inj hmEq
              have hSome := hSubjIsRef u huIn huNs huLive huTrust r d uMeta hPu hrEq hdEq.symm
              rw [huSubjEqNone] at hSome; cases hSome

/-- **Self-Referential Manifests Cannot Self-Pin (`oci_self_ref_manifest_not_protected`):**
An untagged manifest `M` whose own `manifestRefs` contains its own digest `D`
and/or whose `subject` equals `some D` (and with no other manifest pointing to
`D`) is NEVER protected by `ociProtectedByLive`! -/
theorem oci_self_ref_manifest_not_protected (isTrustedVariant : Variant → Bool)
    (live : List Variant) {v : Variant} {repo digest : Bytes} {mmeta : ManifestMeta}
    (hPv : parseOciVariant v = some (.manifest repo digest mmeta))
    (hNoCorrupt : ∀ u ∈ live, u.ns = ociNamespace → u.kind = .live →
      isTrustedVariant u = true → (parseOciVariant u).isSome = true)
    (hNoTag : ∀ u ∈ live, u.ns = ociNamespace → u.kind = .live →
      isTrustedVariant u = true →
      ∀ r name target, parseOciVariant u = some (.tag r name target) → (r, target) ≠ (repo, digest))
    (hNoOtherParent : ∀ u ∈ live, u.ns = ociNamespace → u.kind = .live →
      isTrustedVariant u = true →
      ∀ r d uMeta, parseOciVariant u = some (.manifest r d uMeta) →
        r = repo → d ≠ digest →
        digest ∉ uMeta.manifestRefs ∧ mmeta.subject ≠ some d) :
    ociProtectedByLive isTrustedVariant live v = false := by
  unfold ociProtectedByLive
  split
  · rfl
  · rw [hPv]; dsimp only
    have hClean : (live.any fun u =>
        u.ns == ociNamespace && u.kind == .live && isTrustedVariant u && (parseOciVariant u).isNone) = false := by
      rw [List.any_eq_false]
      intro u hu
      simp only [Bool.and_eq_true, beq_iff_eq, not_and]
      intro hU
      have hS := hNoCorrupt u hu hU.1.1 hU.1.2 hU.2
      cases hPu : parseOciVariant u <;> simp [hPu] at hS ⊢
    simp only [hClean, Bool.false_eq_true, ↓reduceIte]
    rw [List.any_eq_false]
    intro u hu
    simp only [Bool.and_eq_true, beq_iff_eq, not_and]
    intro hU
    cases hPu : parseOciVariant u with
    | none => simp
    | some ku =>
      cases ku with
      | blob _ _ | referrer _ _ _ _ => simp
      | tag r name target =>
        simp only [Bool.and_eq_true, beq_iff_eq]
        rintro ⟨hr, ht⟩
        exact hNoTag u hu hU.1.1 hU.1.2 hU.2 r name target hPu (Prod.ext hr ht)
      | manifest r d uMeta =>
        simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, bne_iff_ne,
          List.contains_eq_mem, decide_eq_true_eq]
        rintro ⟨⟨⟨hr, hNe⟩, _⟩, ⟨_, hIn⟩ | hSubj⟩
        · exact (hNoOtherParent u hu hU.1.1 hU.1.2 hU.2 r d uMeta hPu hr hNe).1 hIn
        · exact (hNoOtherParent u hu hU.1.1 hU.1.2 hU.2 r d uMeta hPu hr hNe).2 hSubj

/-- **OCI Compaction Retention Fails Closed on Trusted Corrupt Metadata
(`ociRetention_corrupt_fail_closed`):**
If ANY surviving live trusted `ns = "oci"` variant (`isTrustedVariant corrupt = true`,
`corrupt.kind = .live`) fails `parseOciVariant`, then EVERY non-recalled,
non-tombstoned parseable live `ns = "oci"` variant `v ∈ variants` survives! -/
theorem ociRetention_corrupt_fail_closed (ociRet : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat) (isTrustedVariant : Variant → Bool := fun _ => true)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant)
    {corrupt v : Variant}
    (hvMem : v ∈ variants) (hvNotRec : isRecalled recalls v = false)
    (hvNotSup : ∀ t ∈ variants, isRecalled recalls t = false →
      Multimap.Retention.tombstoneSupersedes t v = false)
    (hCorruptNs : corrupt.ns = ociNamespace) (hCorruptLive : corrupt.kind = .live)
    (hCorruptTrusted : isTrustedVariant corrupt = true)
    (hvNs : v.ns = ociNamespace) (hvLive : v.kind = .live)
    (hvValid : (parseOciVariant v).isSome = true)
    (hCorrupt : parseOciVariant corrupt = none) :
    (corrupt ∈ (Multimap.Retention.planCompactionRetention
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants →
      v ∈ (Multimap.Retention.planCompactionRetention
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants) ∧
    (corrupt ∈ (Multimap.Retention.planCompactionRetentionFixpoint
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants →
      v ∈ (Multimap.Retention.planCompactionRetentionFixpoint
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants) := by
  have mkProt : ∀ {live : List Variant}, corrupt ∈ live →
      ociProtectedByLive isTrustedVariant live v = true := by
    intro live hIn
    unfold ociProtectedByLive
    simp only [hvNs, hvLive, bne_self_eq_false, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
    cases hPv : parseOciVariant v with
    | none => rw [hPv] at hvValid; cases hvValid
    | some kind =>
      have hAny : (live.any fun u =>
          u.ns == ociNamespace && u.kind == .live && isTrustedVariant u && (parseOciVariant u).isNone) = true :=
        List.any_eq_true.mpr ⟨corrupt, hIn, by simp [hCorruptNs, hCorruptLive, hCorruptTrusted, hCorrupt]⟩
      simp [hAny]
  have hNotSub : ∀ t ∈ variants, isRecalled recalls t = false →
      Multimap.Retention.tombstoneSubsumesTombstone
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant) t v = false := fun _ _ _ => by
    simp [Multimap.Retention.tombstoneSubsumesTombstone, hvLive]
  refine ⟨fun hC => ?_, fun hC => ?_⟩
  · exact Multimap.Retention.retention_preserves_protected _ recalls touches now variants
      (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant) hvMem hvNotRec hvNotSup hNotSub (mkProt hC)
  · exact Multimap.Retention.fixpoint_preserves_protected _ recalls touches now variants
      (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant) hvMem hvNotRec hvNotSup hNotSub (mkProt hC)

/-- **Untrusted Entries Cannot Pin or Freeze OCI GC
(`untrusted_corrupt_entry_cannot_freeze_oci_gc`):**
1. An unparseable variant `corrupt` (`parseOciVariant corrupt = none`) NEVER
   protects itself (`ociProtectedByLive isTrustedVariant live corrupt = false`).
2. ANY untrusted variant `u` (`isTrustedVariant u = false`, whether corrupt OR
   parseable!) has ZERO effect on `ociProtectedByLive` for ANY variant `v`!
3. Once its idle TTL expires (`effectiveLastUsed + ttl ≤ now`), a live corrupt
   variant `corrupt` is evicted by BOTH `planCompactionRetention` and
   `planCompactionRetentionFixpoint`! -/
theorem untrusted_corrupt_entry_cannot_freeze_oci_gc
    (ociRet : Multimap.Retention.NsRetention) (sizeOf : Variant → Nat)
    (isTrustedVariant : Variant → Bool)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant) {corrupt : Variant}
    (hCorruptNs : corrupt.ns = ociNamespace)
    (hCorruptLive : corrupt.kind = .live)
    (hUntrusted : isTrustedVariant corrupt = false)
    (hCorrupt : parseOciVariant corrupt = none) :
    (∀ live, ociProtectedByLive isTrustedVariant live corrupt = false) ∧
    (∀ live v, ociProtectedByLive isTrustedVariant (corrupt :: live) v =
      ociProtectedByLive isTrustedVariant live v) ∧
    (∀ ttl, ociRet.ttl = some ttl →
      Multimap.Retention.effectiveLastUsed (Multimap.Retention.mergeTouches touches) corrupt + ttl ≤ now →
      corrupt ∉ (Multimap.Retention.planCompactionRetention
          (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
          recalls touches now variants).survivingVariants ∧
      corrupt ∉ (Multimap.Retention.planCompactionRetentionFixpoint
          (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
          recalls touches now variants).survivingVariants) := by
  have hSelfFalse : ∀ live, ociProtectedByLive isTrustedVariant live corrupt = false := fun live => by
    unfold ociProtectedByLive
    simp [hCorruptNs, hCorruptLive, hCorrupt]
  have hInert : ∀ live v, ociProtectedByLive isTrustedVariant (corrupt :: live) v =
      ociProtectedByLive isTrustedVariant live v := by
    intro live v
    unfold ociProtectedByLive
    split
    · rfl
    · cases parseOciVariant v with
      | none => rfl
      | some kind =>
        have hCorruptEq :
            ((corrupt :: live).any fun u =>
              u.ns == ociNamespace && u.kind == .live && isTrustedVariant u && (parseOciVariant u).isNone) =
            (live.any fun u =>
              u.ns == ociNamespace && u.kind == .live && isTrustedVariant u && (parseOciVariant u).isNone) := by
          simp [List.any_cons, hUntrusted]
        dsimp only
        rw [hCorruptEq]
        split
        · rfl
        · cases kind <;> simp [List.any_cons, hUntrusted]
  refine ⟨hSelfFalse, hInert, ?_⟩
  intro ttl hTtl hExp
  have hSingle : corrupt ∉ (Multimap.Retention.planCompactionRetention
      (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
      recalls touches now variants).survivingVariants := by
    intro hcSurv
    unfold Multimap.Retention.planCompactionRetention at hcSurv
    dsimp only at hcSurv
    let pol := ociRetentionPolicy ociRet sizeOf isTrustedVariant
    let effPol := Multimap.Retention.effectivePolicy pol
    let tMap := Multimap.Retention.mergeTouches touches
    let notRec := variants.filter fun u => !isRecalled recalls u
    let afterTomb := notRec.filter fun u =>
      !(notRec.any fun t =>
        Multimap.Retention.tombstoneSupersedes t u ||
          Multimap.Retention.tombstoneSubsumesTombstone pol t u)
    let orderedNss := Multimap.Retention.sortNsByRank effPol (Multimap.Retention.distinctNamespaces afterTomb)
    have hcAfter : corrupt ∈ afterTomb :=
      Multimap.Retention.sweepNamespaces_subset effPol tMap now orderedNss hcSurv
    have hNsIn : ociNamespace ∈ orderedNss :=
      Multimap.Retention.mem_sortNsByRank.mpr
        (Multimap.Retention.mem_distinctNamespaces.mpr ⟨corrupt, hcAfter, hCorruptNs⟩)
    have hDrop : ∀ (nss : List Bytes) (live : List Variant),
        ociNamespace ∈ nss →
        corrupt ∉ Multimap.Retention.sweepNamespaces effPol tMap now live nss := by
      intro nss
      induction nss with
      | nil => intro _ h; cases h
      | cons ns rest ih =>
        intro live hIn hcS
        rw [Multimap.Retention.sweepNamespaces] at hcS
        rcases List.mem_cons.mp hIn with rfl | hRest
        · have hStep := Multimap.Retention.sweepNamespaces_subset effPol tMap now rest hcS
          unfold Multimap.Retention.sweepNamespace at hStep
          have hAfter := (List.mem_filter.mp hStep).1
          have hCond := (List.mem_filter.mp hAfter).2
          have hProtF : effPol.protectedByLive live corrupt = false := by
            show (ociProtectedByLive isTrustedVariant live corrupt ||
              Multimap.Retention.tombstoneGuardsLive pol live corrupt) = false
            simp [hSelfFalse live, Multimap.Retention.tombstoneGuardsLive, hCorruptLive]
          have hTtlT : Multimap.Retention.ttlExpired effPol tMap now corrupt = true := by
            unfold Multimap.Retention.ttlExpired
            simp [effPol, Multimap.Retention.effectivePolicy, pol, ociRetentionPolicy,
              hCorruptNs, hTtl, hExp, tMap]
          simp [hCorruptNs, hProtF, hTtlT] at hCond
        · exact ih (Multimap.Retention.sweepNamespace effPol tMap now live ns) hRest hcS
    exact hDrop orderedNss afterTomb hNsIn hcSurv
  refine ⟨hSingle, fun hcFix => hSingle (Multimap.Retention.fixpoint_subset_single_pass
    (ociRetentionPolicy ociRet sizeOf isTrustedVariant) recalls touches now variants hcFix)⟩

/-- **Unified `EntryKind.tombstone` Never Freezes OCI GC
(`oci_delete_tombstone_not_corrupt_and_evictable`):**
Any first-class OCI deletion tombstone (`v.kind = .tombstone`):
1. Is completely ignored by `ociProtectedByLive` (`false`) regardless of its
   `metadata` bytes — it NEVER trips `anyTrustedCorrupt` and NEVER freezes OCI GC.
2. Has ZERO effect on `ociProtectedByLive` of any other variant (`v :: live` vs `live`).
3. Once every surviving same-key `.live` variant has equal-or-higher trust,
   carries all of `v`'s labels at equal trust (`v.labels ⊆ u.labels`), and is
   strictly newer (`v.attestedAt < u.attestedAt`), and `v`'s idle TTL expires,
   `v` is evicted cleanly by BOTH `planCompactionRetention` and
   `planCompactionRetentionFixpoint`! -/
theorem oci_delete_tombstone_not_corrupt_and_evictable
    (ociRet : Multimap.Retention.NsRetention) (sizeOf : Variant → Nat)
    (isTrustedVariant : Variant → Bool := fun _ => true)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant) {v : Variant}
    (hvNs : v.ns = ociNamespace) (hvTomb : v.kind = .tombstone) :
    (∀ live, ociProtectedByLive isTrustedVariant live v = false) ∧
    (∀ live w, ociProtectedByLive isTrustedVariant (v :: live) w =
      ociProtectedByLive isTrustedVariant live w) ∧
    (∀ ttl, ociRet.ttl = some ttl →
      Multimap.Retention.effectiveLastUsed (Multimap.Retention.mergeTouches touches) v + ttl ≤ now →
      (∀ u ∈ variants, u.kind = .live → u.ns = v.ns → u.key = v.key →
        (isTrustedVariant v = true → isTrustedVariant u = true) ∧
        (isTrustedVariant v = isTrustedVariant u → ∀ l ∈ v.labels, l ∈ u.labels) ∧
        v.attestedAt < u.attestedAt) →
      v ∉ (Multimap.Retention.planCompactionRetention
            (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
            recalls touches now variants).survivingVariants ∧
      v ∉ (Multimap.Retention.planCompactionRetentionFixpoint
            (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
            recalls touches now variants).survivingVariants) := by
  have hSelfFalse : ∀ live, ociProtectedByLive isTrustedVariant live v = false := fun live => by
    unfold ociProtectedByLive
    simp [hvTomb]
  have hInert : ∀ live w, ociProtectedByLive isTrustedVariant (v :: live) w =
      ociProtectedByLive isTrustedVariant live w := by
    intro live w
    unfold ociProtectedByLive
    split
    · rfl
    · cases parseOciVariant w with
      | none => rfl
      | some kind =>
        have hCorruptEq :
            ((v :: live).any fun u =>
              u.ns == ociNamespace && u.kind == .live && isTrustedVariant u && (parseOciVariant u).isNone) =
            (live.any fun u =>
              u.ns == ociNamespace && u.kind == .live && isTrustedVariant u && (parseOciVariant u).isNone) := by
          simp [List.any_cons, hvTomb]
        dsimp only
        rw [hCorruptEq]
        split
        · rfl
        · cases kind <;> simp [List.any_cons, hvTomb]
  refine ⟨hSelfFalse, hInert, ?_⟩
  intro ttl hTtl hExp hNoOlderLive
  have hSingle : v ∉ (Multimap.Retention.planCompactionRetention
      (ociRetentionPolicy ociRet sizeOf isTrustedVariant) recalls touches now variants).survivingVariants := by
    intro hvSurv
    unfold Multimap.Retention.planCompactionRetention at hvSurv
    dsimp only at hvSurv
    let pol := ociRetentionPolicy ociRet sizeOf isTrustedVariant
    let effPol := Multimap.Retention.effectivePolicy pol
    let tMap := Multimap.Retention.mergeTouches touches
    let notRec := variants.filter fun u => !isRecalled recalls u
    let afterTomb := notRec.filter fun u =>
      !(notRec.any fun t =>
        Multimap.Retention.tombstoneSupersedes t u ||
          Multimap.Retention.tombstoneSubsumesTombstone pol t u)
    let orderedNss := Multimap.Retention.sortNsByRank effPol (Multimap.Retention.distinctNamespaces afterTomb)
    have hvAfter : v ∈ afterTomb :=
      Multimap.Retention.sweepNamespaces_subset effPol tMap now orderedNss hvSurv
    have hNsIn : ociNamespace ∈ orderedNss :=
      Multimap.Retention.mem_sortNsByRank.mpr
        (Multimap.Retention.mem_distinctNamespaces.mpr ⟨v, hvAfter, hvNs⟩)
    have hEvictSweep : ∀ (nss : List Bytes) (live : List Variant),
        ociNamespace ∈ nss →
        (∀ u ∈ live, u ∈ variants) →
        v ∉ Multimap.Retention.sweepNamespaces effPol tMap now live nss := by
      intro nss
      induction nss with
      | nil => intro _ h _; cases h
      | cons ns rest ih =>
        intro live hIn hSub hvS
        rw [Multimap.Retention.sweepNamespaces] at hvS
        rcases List.mem_cons.mp hIn with rfl | hInRest
        · have hvStep := Multimap.Retention.sweepNamespaces_subset effPol tMap now rest hvS
          unfold Multimap.Retention.sweepNamespace at hvStep
          have hvAfterTtl := (List.mem_filter.mp hvStep).1
          have hCond := (List.mem_filter.mp hvAfterTtl).2
          have hNoGuard : Multimap.Retention.tombstoneGuardsLive pol live v = false := by
            simp only [Multimap.Retention.tombstoneGuardsLive, Multimap.Retention.tombstoneBeats,
              pol, ociRetentionPolicy, hvTomb, beq_self_eq_true, Bool.true_and, List.any_eq_false]
            intro u hu
            simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, Bool.not_eq_true',
              decide_eq_true_eq, not_and]
            intro hUL hPrio
            have ⟨hTrust, hSubLabels, hGt⟩ := hNoOlderLive u (hSub u hu) hUL.1.1 hUL.1.2 hUL.2
            cases hTv : isTrustedVariant v <;> cases hTu : isTrustedVariant u
            · simp only [hTv, hTu, Bool.false_eq_true, ↓reduceIte] at hPrio
              rcases hPrio with hLt | ⟨_, (h1 | ⟨hEq, _⟩) | hAllF⟩
              · omega
              · omega
              · omega
              · have hAllT : (v.labels.all fun l => u.labels.contains l) = true :=
                  List.all_eq_true.mpr fun l hl =>
                    List.contains_iff_mem.mpr (hSubLabels (by rw [hTv, hTu]) l hl)
                rw [hAllT] at hAllF; cases hAllF
            · simp only [hTv, hTu, Bool.false_eq_true, ↓reduceIte] at hPrio
              rcases hPrio with hLt | ⟨hEq, _⟩ <;> omega
            · exact absurd (hTrust hTv) (by simp [hTu])
            · simp only [hTv, hTu, ↓reduceIte] at hPrio
              rcases hPrio with hLt | ⟨_, (h1 | ⟨hEq, _⟩) | hAllF⟩
              · omega
              · omega
              · omega
              · have hAllT : (v.labels.all fun l => u.labels.contains l) = true :=
                  List.all_eq_true.mpr fun l hl =>
                    List.contains_iff_mem.mpr (hSubLabels (by rw [hTv, hTu]) l hl)
                rw [hAllT] at hAllF; cases hAllF
          have hProtF : effPol.protectedByLive live v = false := by
            show (ociProtectedByLive isTrustedVariant live v ||
              Multimap.Retention.tombstoneGuardsLive pol live v) = false
            rw [hSelfFalse live, hNoGuard]
            rfl
          have hTtlT : Multimap.Retention.ttlExpired effPol tMap now v = true := by
            unfold Multimap.Retention.ttlExpired
            simp [effPol, Multimap.Retention.effectivePolicy, pol, ociRetentionPolicy,
              hvNs, hTtl, hExp, tMap]
          simp [hvNs, hProtF, hTtlT] at hCond
        · exact ih (Multimap.Retention.sweepNamespace effPol tMap now live ns) hInRest
            (fun u hu => hSub u (Multimap.Retention.sweepNamespace_subset effPol tMap now live ns hu)) hvS
    exact hEvictSweep orderedNss afterTomb hNsIn
      (fun u hu => (List.mem_filter.mp (List.mem_filter.mp hu).1).1) hvSurv
  exact ⟨hSingle, fun hvFix => hSingle (Multimap.Retention.fixpoint_subset_single_pass
    (ociRetentionPolicy ociRet sizeOf isTrustedVariant) recalls touches now variants hvFix)⟩

/-- **Stratum-3 Subject Manifest Protects Its Own Referrer Index Record
(`ociRetention_subject_manifest_protects_referrer_index`):**
Whenever a surviving live trusted Stratum-3 manifest `manVar`
(`mmeta.subject = some subjDigest`) is present in `plan.survivingVariants`, its
own Stratum-4 `r/<repo>:<subjDigest>:<manDigest>` referrer index record
`idxVar ∈ variants` MUST survive — even when `subjDigest` is absent or expired! -/
theorem ociRetention_subject_manifest_protects_referrer_index
    (ociRet : Multimap.Retention.NsRetention) (sizeOf : Variant → Nat)
    (isTrustedVariant : Variant → Bool := fun _ => true)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant)
    {manVar idxVar : Variant} {repo subjDigest manDigest : Bytes}
    {mmeta : ManifestMeta} {rm : ReferrerMeta}
    (hIdxMem : idxVar ∈ variants) (hNotRec : isRecalled recalls idxVar = false)
    (hNotSup : ∀ t ∈ variants, isRecalled recalls t = false →
      Multimap.Retention.tombstoneSupersedes t idxVar = false)
    (hManNs : manVar.ns = ociNamespace) (hManLive : manVar.kind = .live)
    (hManTrusted : isTrustedVariant manVar = true)
    (hManParse : parseOciVariant manVar = some (.manifest repo manDigest mmeta))
    (hManSubj : mmeta.subject = some subjDigest)
    (hIdxNs : idxVar.ns = ociNamespace) (hIdxLive : idxVar.kind = .live)
    (hIdxParse : parseOciVariant idxVar = some (.referrer repo subjDigest manDigest rm)) :
    (manVar ∈ (Multimap.Retention.planCompactionRetention
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants →
      idxVar ∈ (Multimap.Retention.planCompactionRetention
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants) ∧
    (manVar ∈ (Multimap.Retention.planCompactionRetentionFixpoint
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants →
      idxVar ∈ (Multimap.Retention.planCompactionRetentionFixpoint
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants) := by
  have mkProt : ∀ {live : List Variant}, manVar ∈ live →
      ociProtectedByLive isTrustedVariant live idxVar = true := by
    intro live hMIn
    unfold ociProtectedByLive
    simp only [hIdxNs, hIdxLive, bne_self_eq_false, Bool.or_self, Bool.false_eq_true, ↓reduceIte,
      hIdxParse]
    split
    · rfl
    · refine List.any_eq_true.mpr ⟨manVar, hMIn, ?_⟩
      simp [hManNs, hManLive, hManTrusted, hManParse, hManSubj]
  have hNotSub : ∀ t ∈ variants, isRecalled recalls t = false →
      Multimap.Retention.tombstoneSubsumesTombstone
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant) t idxVar = false := fun _ _ _ => by
    simp [Multimap.Retention.tombstoneSubsumesTombstone, hIdxLive]
  refine ⟨fun hM => ?_, fun hM => ?_⟩
  · exact Multimap.Retention.retention_preserves_protected _ recalls touches now variants
      (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant) hIdxMem hNotRec hNotSup hNotSub
      (mkProt hM)
  · exact Multimap.Retention.fixpoint_preserves_protected _ recalls touches now variants
      (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant) hIdxMem hNotRec hNotSup hNotSub
      (mkProt hM)

/-- **OCI Untrusted-Tombstone Non-Pinning & Cross-Tier Anti-Resurrection
(`oci_untrusted_tombstone_cannot_pin_trusted`):**
Because `ociRetentionPolicy` assigns `evictionPriority = 1` to trusted variants
and `0` to untrusted variants:
1. An untrusted tombstone `t` (`isTrustedVariant t = false`) can NEVER pin a
   key whose live variants are trusted (`isTrustedVariant v = true`), and is
   evicted once its idle TTL expires.
2. A non-recalled, non-subsumed trusted tombstone `t` (`isTrustedVariant t = true`)
   ALWAYS outlives any surviving untrusted live variant `v` for `(t.ns, t.key)`,
   even when `v.attestedAt > t.attestedAt`! -/
theorem oci_untrusted_tombstone_cannot_pin_trusted
    (ociRet : Multimap.Retention.NsRetention) (sizeOf : Variant → Nat)
    (isTrustedVariant : Variant → Bool)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant) :
    (∀ t, t.kind = .tombstone → t.ns = ociNamespace → isTrustedVariant t = false →
      (∀ v ∈ variants, v.kind = .live → v.ns = t.ns → v.key = t.key → isTrustedVariant v = true) →
      ∀ ttl, ociRet.ttl = some ttl →
        Multimap.Retention.effectiveLastUsed (Multimap.Retention.mergeTouches touches) t + ttl ≤ now →
        t ∉ (Multimap.Retention.planCompactionRetention
          (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
          recalls touches now variants).survivingVariants) ∧
    (∀ t v, t ∈ variants → isRecalled recalls t = false → t.kind = .tombstone →
      isTrustedVariant t = true →
      (∀ u ∈ variants, isRecalled recalls u = false →
        Multimap.Retention.tombstoneSubsumesTombstone
          (ociRetentionPolicy ociRet sizeOf isTrustedVariant) u t = false) →
      v ∈ (Multimap.Retention.planCompactionRetention
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants →
      v.kind = .live → v.ns = t.ns → v.key = t.key → isTrustedVariant v = false →
      t ∈ (Multimap.Retention.planCompactionRetention
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants) := by
  let pol := ociRetentionPolicy ociRet sizeOf isTrustedVariant
  refine ⟨?_, ?_⟩
  · intro t htKind htNs htUntrust hAllTrust ttl hTtl hExp
    have hUnprot : ∀ live, pol.protectedByLive live t = false := fun live => by
      simp [pol, ociRetentionPolicy, ociProtectedByLive, htKind]
    have hHigher : ∀ v ∈ variants, v.kind = .live → v.ns = t.ns → v.key = t.key →
        pol.evictionPriority t < pol.evictionPriority v := by
      intro v hv hL hN hK
      have hTv := hAllTrust v hv hL hN hK
      simp [pol, ociRetentionPolicy, htUntrust, hTv]
    have hByNs : (pol.byNs t.ns).ttl = some ttl := by
      simp [pol, ociRetentionPolicy, htNs, hTtl]
    exact (Multimap.Retention.untrusted_tombstone_cannot_pin_trusted_key pol recalls touches now
      variants htKind hUnprot hHigher).2 ttl hByNs hExp
  · intro t v htMem htNotRec htKind htTrust hNotSub hvSurv hvKind hNs hKey hvUntrust
    have hLower : pol.evictionPriority v < pol.evictionPriority t := by
      simp [pol, ociRetentionPolicy, htTrust, hvUntrust]
    exact Multimap.Retention.trusted_tombstone_blocks_cross_tier_resurrection pol recalls touches
      now variants (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant)
      htMem htNotRec htKind hNotSub hvSurv hvKind hNs hKey hLower

/-- **Fixed-Point OCI Untrusted-Tombstone Non-Pinning & Cross-Tier
Anti-Resurrection (`oci_fixpoint_untrusted_tombstone_cannot_pin_trusted`):**
Extends `oci_untrusted_tombstone_cannot_pin_trusted` to full fixed-point
compaction retention (`planCompactionRetentionFixpoint`). -/
theorem oci_fixpoint_untrusted_tombstone_cannot_pin_trusted
    (ociRet : Multimap.Retention.NsRetention) (sizeOf : Variant → Nat)
    (isTrustedVariant : Variant → Bool)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant) :
    (∀ t, t.kind = .tombstone → t.ns = ociNamespace → isTrustedVariant t = false →
      (∀ v ∈ variants, v.kind = .live → v.ns = t.ns → v.key = t.key → isTrustedVariant v = true) →
      ∀ ttl, ociRet.ttl = some ttl →
        Multimap.Retention.effectiveLastUsed (Multimap.Retention.mergeTouches touches) t + ttl ≤ now →
        t ∉ (Multimap.Retention.planCompactionRetentionFixpoint
          (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
          recalls touches now variants).survivingVariants) ∧
    (∀ t v, t ∈ variants → isRecalled recalls t = false → t.kind = .tombstone →
      isTrustedVariant t = true →
      (∀ u ∈ variants, isRecalled recalls u = false →
        Multimap.Retention.tombstoneSubsumesTombstone
          (ociRetentionPolicy ociRet sizeOf isTrustedVariant) u t = false) →
      v ∈ (Multimap.Retention.planCompactionRetentionFixpoint
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants →
      v.kind = .live → v.ns = t.ns → v.key = t.key → isTrustedVariant v = false →
      t ∈ (Multimap.Retention.planCompactionRetentionFixpoint
        (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
        recalls touches now variants).survivingVariants) := by
  let pol := ociRetentionPolicy ociRet sizeOf isTrustedVariant
  refine ⟨?_, ?_⟩
  · intro t htKind htNs htUntrust hAllTrust ttl hTtl hExp hMemFp
    have hSingle := (oci_untrusted_tombstone_cannot_pin_trusted ociRet sizeOf isTrustedVariant
      recalls touches now variants).1 t htKind htNs htUntrust hAllTrust ttl hTtl hExp
    exact hSingle (Multimap.Retention.fixpoint_subset_single_pass pol recalls touches now variants hMemFp)
  · intro t v ht htNotRec htKind htTrust hNotSub hvSurv hvKind hvNs hvKey hvUntrust
    have hLowerPrio : pol.evictionPriority v < pol.evictionPriority t := by
      simp [pol, ociRetentionPolicy, htTrust, hvUntrust]
    exact Multimap.Retention.fixpoint_trusted_tombstone_blocks_cross_tier_resurrection pol recalls
      touches now variants (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant)
      ht htNotRec htKind hNotSub hvSurv hvKind hvNs hvKey hLowerPrio

end Terrane.Cache.Oci
