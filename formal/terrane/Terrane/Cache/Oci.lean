import Terrane.Authz
import Terrane.Blake3
import Terrane.Cache.Oci.Names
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
t/<repo>:<tag>                            tag ([0] ++ digest live vs [1] tombstone delete)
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
* `deleteTag_preserves_manifest`: `deleteTag` emits a `[1]` tag tombstone
  leaving every manifest untouched.
* `ociRetentionPolicy`, `ociRetention_preserves_closures`,
  `ociRetention_preserves_subject_referrers`, `ociRetention_corrupt_fail_closed`:
  compaction-driven retention over `Terrane.Multimap.Retention` protecting
  `live tags → manifests → nested index children + subject referrers → blobs`
  and failing closed on corrupt or unparseable OCI metadata.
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

/-- Domain-separated BLAKE3 digest for an OCI tag payload (`[0] ++ digest` or `[1]`). -/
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
  deriving DecidableEq, Repr

/-- Canonical CBOR layout for blob size metadata (`uint size`, bounded `< Cbor.limit`). -/
def blobMetaLayout : Format.Layout Nat where
  toValue sz := .uint sz
  fromValue
    | .uint sz => if sz < Cbor.limit then some sz else none
    | _ => none

theorem blobMetaLayout_exact : blobMetaLayout.Exact := by
  intro v sz h
  cases v <;> simp [blobMetaLayout] at h ⊢
  · exact h.2.symm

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
`[mediaType, blobRefs, manifestRefs, subjectOpt]`. -/
def manifestMetaLayout : Format.Layout ManifestMeta where
  toValue m := .array [
    .bytes m.mediaType,
    .array (m.blobRefs.map Cbor.Value.bytes),
    .array (m.manifestRefs.map Cbor.Value.bytes),
    match m.subject with
    | none => .array []
    | some s => .array [.bytes s]
  ]
  fromValue
    | .array [.bytes mt, .array bvs, .array mvs, .array svs] =>
      let readSubj : List Cbor.Value → Option (Option Bytes)
        | [] => some none
        | [.bytes s] => if (parseDigest s).isSome then some (some s) else none
        | _ => none
      (readCborBytesList bvs).bind fun brs =>
        (readCborBytesList mvs).bind fun mrs =>
          (readSubj svs).bind fun subj =>
            if brs.all validHash && mrs.all (fun d => (parseDigest d).isSome) then
              some ⟨mt, brs, mrs, subj⟩
            else none
    | _ => none

theorem manifestMetaLayout_exact : manifestMetaLayout.Exact := by
  intro v m h
  simp only [manifestMetaLayout] at h ⊢
  split at h
  · rename_i mt bvs mvs svs
    simp only [Option.bind_eq_some_iff] at h
    obtain ⟨brs, hBrs, mrs, hMrs, subj, hSubj, hIf⟩ := h
    split at hIf
    · cases hIf
      have hB := readCborBytesList_exact hBrs
      have hM := readCborBytesList_exact hMrs
      cases svs with
      | nil =>
        cases hSubj
        simp [hB, hM]
      | cons s0 srest =>
        cases srest with
        | nil =>
          cases s0 <;> simp at hSubj
          obtain ⟨_, rfl⟩ := hSubj
          simp [hB, hM]
        | cons _ _ => simp at hSubj
    · cases hIf
  · cases h

/-- Value stored under `t/<repo>:<tag>`: live binding `[0] ++ digest` or
tombstone delete `[1]`. -/
inductive TagValue where
  /-- Live tag pointing to `digest`. -/
  | live (digest : Bytes)
  /-- Deleted tag tombstone (`[1]`). -/
  | tombstone
  deriving DecidableEq, Repr

/-- Encodes `TagValue`: `[0] ++ digest` for live, `[1]` for tombstone. -/
def encodeTagValue : TagValue → Bytes
  | .live digest => 0x00 :: digest
  | .tombstone => [0x01]

/-- Decodes `TagValue`, failing closed (`none`) on any other encoding or
invalid manifest digest. -/
def decodeTagValue : Bytes → Option TagValue
  | 0x00 :: digest => if (parseDigest digest).isSome then some (.live digest) else none
  | [0x01] => some .tombstone
  | _ => none

theorem decodeTagValue_live {digest : Bytes} (hd : (parseDigest digest).isSome = true) :
    decodeTagValue (encodeTagValue (.live digest)) = some (.live digest) := by
  simp [encodeTagValue, decodeTagValue, hd]

theorem decodeTagValue_tombstone :
    decodeTagValue (encodeTagValue .tombstone) = some .tombstone := rfl

/-- Value stored under `r/<repo>:<subject>:<referrer>`: live descriptor or
tombstone delete. -/
inductive ReferrerValue where
  /-- Live referrer manifest descriptor `(size, mediaType)`. -/
  | live (size : Nat) (mediaType : Bytes)
  /-- Tombstoned referrer index entry. -/
  | tombstone
  deriving DecidableEq, Repr

/-- Encodes `ReferrerValue`: `[0] ++ seqText size ++ mediaType` for live,
`[1]` for tombstone. -/
def encodeReferrerValue : ReferrerValue → Bytes
  | .live sz mt => 0x00 :: (Format.Keys.seqText sz ++ mt)
  | .tombstone => [0x01]

/-- Decodes `ReferrerValue`, failing closed (`none`) on any malformed prefix or
out-of-range size (`≥ Format.Keys.seqLimit`). -/
def decodeReferrerValue : Bytes → Option ReferrerValue
  | 0x00 :: rest =>
    if rest.length ≥ 20 then
      (Format.Keys.number (rest.take 20)).bind fun sz =>
        if sz < Format.Keys.seqLimit then some (.live sz (rest.drop 20)) else none
    else none
  | [0x01] => some .tombstone
  | _ => none

theorem decodeReferrerValue_live {sz : Nat} {mt : Bytes} (hSz : sz < Format.Keys.seqLimit) :
    decodeReferrerValue (encodeReferrerValue (.live sz mt)) = some (.live sz mt) := by
  have hLen20 : (Format.Keys.seqText sz).length = 20 := by
    simp [Format.Keys.seqText, Format.Keys.digits_length, Format.Keys.seqWidth]
  have hGe : (Format.Keys.seqText sz ++ mt).length ≥ 20 := by
    simp only [List.length_append, hLen20]; omega
  have hTake : (Format.Keys.seqText sz ++ mt).take 20 = Format.Keys.seqText sz := by
    rw [← hLen20, List.take_left]
  have hDrop : (Format.Keys.seqText sz ++ mt).drop 20 = mt := by
    rw [← hLen20, List.drop_left]
  have hNum : Format.Keys.number (Format.Keys.seqText sz) = some sz := by
    unfold Format.Keys.seqText
    exact Format.Keys.number_digits (Nat.lt_trans hSz Format.Keys.seqLimit_lt_pow)
  simp only [encodeReferrerValue, decodeReferrerValue, hGe, ↓reduceIte, hTake, hDrop, hNum,
    Option.bind_some, hSz]

theorem decodeReferrerValue_tombstone :
    decodeReferrerValue (encodeReferrerValue .tombstone) = some .tombstone := rfl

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

/-- Deterministic synthetic `variantId` for an OCI multimap key in `ns = "oci"`. -/
def ociVariantId (key : Bytes) : Digest :=
  ⟨Blake3.hash256 (ociNamespace ++ 0x00 :: key)⟩

/-- Unified OCI Distribution Spec v1.1 state over `ns = "oci"` + `Wal.MicroBatch`. -/
structure CatalogState where
  /-- Live blobs keyed by 64-hex SHA-256 hash (`b/<hash>`). -/
  blobs : List (Bytes × Bytes) := []
  /-- Live manifests and image indexes keyed by `(repo, digest)` (`m/<repo>:<digest>`). -/
  manifests : List ((Bytes × Bytes) × (Bytes × ManifestMeta)) := []
  /-- Tag records (live or `[1]` tombstones) keyed by `(repo, tag)` (`t/<repo>:<tag>`). -/
  tags : List ((Bytes × Bytes) × TagValue) := []
  /-- OCI v1.1 referrer index records keyed by `(repo, subject, referrer)` (`r/<repo>:<subj>:<ref>`). -/
  referrers : List ((Bytes × Bytes × Bytes) × ReferrerValue) := []
  /-- Pending WAL micro-batch staging `ns = "oci"` entries before segment flush. -/
  batch : Wal.MicroBatch := Wal.MicroBatch.empty 256 65536
  /-- Monotonic gateway timestamp for WAL entry attestation. -/
  now : Nat := 0
  deriving DecidableEq, Repr

/-- Empty OCI registry state. -/
def CatalogState.empty : CatalogState := {}

/-- Builds one `Multimap.Record` in `ns = "oci"`. -/
def mkOciRecord (key : Bytes) (cid : Digest) (mmeta : Bytes) (attestedAt : Nat) : Multimap.Record where
  rkey := ⟨ociNamespace, key, ociVariantId key⟩
  val := {
    contentId := cid
    unsignedPayloadHash := cid
    writerTokenId := ⟨Blake3.hash256 ociNamespace⟩
    metadata := mmeta
    originClaims := []
    attestedAt := attestedAt
  }

/-- Builds one `Wal.WalEntry` in `ns = "oci"`. -/
def mkOciWalEntry (key : Bytes) (cid : Digest) (mmeta : Bytes) (now : Nat) : Wal.WalEntry where
  ns := ociNamespace
  key := key
  contentId := cid
  metadata := mmeta
  attestedAt := now

/-- Non-CBOR sentinel metadata byte (`0xFF`, CBOR break) for WAL deletion
tombstones of `m/<repo>:<digest>` and `b/<hash>`, disjoint from every valid
`manifestMetaLayout` and `blobMetaLayout` encoding. -/
def ociDeleteTombstoneMeta : Bytes := [0xFF]

/-- Projects a `CatalogState` to its canonical L1+L0 `Multimap.Multimap` in `ns = "oci"`. -/
def CatalogState.toMultimap (st : CatalogState) : Multimap.Multimap :=
  let blobRecs := st.blobs.map fun (h, bs) =>
    mkOciRecord (blobKey h) (ociBlobContentId bs) (blobMetaLayout.encode bs.length) st.now
  let manRecs := st.manifests.map fun ((repo, d), (bs, mmeta)) =>
    mkOciRecord (manifestKey repo d) (ociManifestContentId bs) (manifestMetaLayout.encode mmeta) st.now
  let tagRecs := st.tags.map fun ((repo, t), tv) =>
    let payload := encodeTagValue tv
    mkOciRecord (tagKey repo t) (ociTagContentId payload) payload st.now
  let refRecs := st.referrers.map fun ((repo, subj, ref), rv) =>
    let payload := encodeReferrerValue rv
    mkOciRecord (referrerKey repo subj ref) (ociReferrerContentId payload) payload st.now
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
      (parseDigest s).isSome = true ∧ s ≠ digest ∧
      st.referrers.lookup (repo, s, digest) = some (.live bytes.length mmeta.mediaType))
  tags : ∀ repo name tv, st.tags.lookup (repo, name) = some tv →
    validRepo repo = true ∧ validTag name = true ∧
    (∀ d, tv = .live d → (st.manifests.lookup (repo, d)).isSome = true)
  referrers : ∀ repo subj ref rv, st.referrers.lookup (repo, subj, ref) = some rv →
    validRepo repo = true ∧ (parseDigest subj).isSome = true ∧ (parseDigest ref).isSome = true ∧
    (∀ sz mt, rv = .live sz mt →
      sz < Format.Keys.seqLimit ∧
      ∃ bytes mmeta, st.manifests.lookup (repo, ref) = some (bytes, mmeta) ∧
        mmeta.subject = some subj ∧ bytes.length = sz ∧ mmeta.mediaType = mt)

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

/-- Reads a blob by its 64-hex hash. -/
def getBlob (st : CatalogState) (hash : Bytes) : Option Bytes :=
  st.blobs.lookup hash

/-- Reads a live tag target in `repo`. Returns `none` for tombstoned (`[1]`) or
absent tags. -/
def getTag (st : CatalogState) (repo name : Bytes) : Option Bytes :=
  match st.tags.lookup (repo, name) with
  | some (.live d) => some d
  | _ => none

/-- Reads a manifest by tag or digest, returning `(digest, bytes, mediaType)`. -/
def getManifest (st : CatalogState) (repo : Bytes) : Reference → Option (Bytes × Bytes × Bytes)
  | .tag name =>
    (getTag st repo name).bind fun digest =>
      (st.manifests.lookup (repo, digest)).map fun (bytes, mmeta) =>
        (digest, bytes, mmeta.mediaType)
  | .digest digest =>
    (st.manifests.lookup (repo, digest)).map fun (bytes, mmeta) =>
      (digest, bytes, mmeta.mediaType)

/-- Lists all live tags of `repo` via native `Multimap.prefixScan` over
`ns = "oci"` with prefix `"t/" ++ repo ++ ":"`, filtering out `[1]` tombstones
and tags whose target manifest is absent. -/
def tagsList (st : CatalogState) (repo : Bytes) : List Bytes :=
  if !validRepo repo then []
  else
    let scanned := Multimap.prefixScan st.toMultimap ociNamespace (tagPrefix repo)
    scanned.filterMap fun rec =>
      match OciKey.decode rec.rkey.key, decodeTagValue rec.val.metadata with
      | some (.tag r name), some (.live digest) =>
        if r == repo && (st.manifests.lookup (repo, digest)).isSome then some name else none
      | _, _ => none

/-- Lists all OCI v1.1 referrer descriptors for `subject` in `repo` via native
`Multimap.prefixScan` over `ns = "oci"` with prefix `"r/" ++ repo ++ ":" ++ subject ++ ":"`,
filtering out tombstones and absent manifests. -/
def referrersList (st : CatalogState) (repo subject : Bytes) : List Referrer :=
  if !validRepo repo || !(parseDigest subject).isSome then []
  else
    let scanned := Multimap.prefixScan st.toMultimap ociNamespace (referrerPrefix repo subject)
    scanned.filterMap fun rec =>
      match OciKey.decode rec.rkey.key, decodeReferrerValue rec.val.metadata with
      | some (.referrer r subj refDigest), some (.live sz mt) =>
        if r == repo && subj == subject && (st.manifests.lookup (repo, refDigest)).isSome then
          some ⟨refDigest, sz, mt⟩
        else none
      | _, _ => none

private theorem mem_insert_fresh {x : Multimap.Record} {m : Multimap.Multimap}
    (hClaims : x.val.originClaims = [])
    (hFresh : ∀ y ∈ m, y.rkey ≠ x.rkey) :
    ∀ r, r ∈ Multimap.insert x m ↔ r = x ∨ r ∈ m := by
  have hEqX : Multimap.Record.mk x.rkey
      { x.val with originClaims := Multimap.sortLabels x.val.originClaims } = x := by
    cases x with
    | mk rk v =>
      cases v with
      | mk cid uph wtid md oc att =>
        dsimp only at hClaims
        subst hClaims
        rfl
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
    (hClaims : ∀ x ∈ xs, x.val.originClaims = [])
    (hUniq : (xs.map (fun r => r.rkey)).Nodup) :
    ∀ r, r ∈ Multimap.normalize xs ↔ r ∈ xs := by
  have step : ∀ (ys : List Multimap.Record) (acc : Multimap.Multimap),
      (∀ x ∈ ys, x.val.originClaims = []) →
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
        rec = mkOciRecord (blobKey h) (ociBlobContentId bs) (blobMetaLayout.encode bs.length) st.now) ∨
      (∃ repo d bs mmeta, st.manifests.lookup (repo, d) = some (bs, mmeta) ∧
        rec = mkOciRecord (manifestKey repo d) (ociManifestContentId bs) (manifestMetaLayout.encode mmeta) st.now) ∨
      (∃ repo t tv, st.tags.lookup (repo, t) = some tv ∧
        rec = mkOciRecord (tagKey repo t) (ociTagContentId (encodeTagValue tv)) (encodeTagValue tv) st.now) ∨
      (∃ repo subj ref rv, st.referrers.lookup (repo, subj, ref) = some rv ∧
        rec = mkOciRecord (referrerKey repo subj ref) (ociReferrerContentId (encodeReferrerValue rv))
          (encodeReferrerValue rv) st.now) := by
  let blobRecs := st.blobs.map fun (h, bs) =>
    mkOciRecord (blobKey h) (ociBlobContentId bs) (blobMetaLayout.encode bs.length) st.now
  let manRecs := st.manifests.map fun ((repo, d), (bs, mmeta)) =>
    mkOciRecord (manifestKey repo d) (ociManifestContentId bs) (manifestMetaLayout.encode mmeta) st.now
  let tagRecs := st.tags.map fun ((repo, t), tv) =>
    let payload := encodeTagValue tv
    mkOciRecord (tagKey repo t) (ociTagContentId payload) payload st.now
  let refRecs := st.referrers.map fun ((repo, subj, ref), rv) =>
    let payload := encodeReferrerValue rv
    mkOciRecord (referrerKey repo subj ref) (ociReferrerContentId payload) payload st.now
  let raw := blobRecs ++ manRecs ++ tagRecs ++ refRecs
  have raw_mem_iff : ∀ r, r ∈ raw ↔
      (∃ h bs, st.blobs.lookup h = some bs ∧
        r = mkOciRecord (blobKey h) (ociBlobContentId bs) (blobMetaLayout.encode bs.length) st.now) ∨
      (∃ repo d bs mmeta, st.manifests.lookup (repo, d) = some (bs, mmeta) ∧
        r = mkOciRecord (manifestKey repo d) (ociManifestContentId bs) (manifestMetaLayout.encode mmeta) st.now) ∨
      (∃ repo t tv, st.tags.lookup (repo, t) = some tv ∧
        r = mkOciRecord (tagKey repo t) (ociTagContentId (encodeTagValue tv)) (encodeTagValue tv) st.now) ∨
      (∃ repo subj ref rv, st.referrers.lookup (repo, subj, ref) = some rv ∧
        r = mkOciRecord (referrerKey repo subj ref) (ociReferrerContentId (encodeReferrerValue rv))
          (encodeReferrerValue rv) st.now) := by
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
  have hClaims : ∀ x ∈ raw, x.val.originClaims = [] := by
    intro x hx
    rcases (raw_mem_iff x).mp hx with ⟨_, _, _, rfl⟩ | ⟨_, _, _, _, _, rfl⟩ |
      ⟨_, _, _, _, rfl⟩ | ⟨_, _, _, _, _, rfl⟩ <;> rfl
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
`st` holds a live (non-tombstoned) tag `(repo, name) ↦ .live d` targeting a
present manifest `d` in `repo`. -/
theorem tags_list_exact {st : CatalogState} (hs : Sound st) {repo name : Bytes}
    (hRepo : validRepo repo = true) :
    name ∈ tagsList st repo ↔
      ∃ digest, st.tags.lookup (repo, name) = some (.live digest) ∧
        (st.manifests.lookup (repo, digest)).isSome = true := by
  unfold tagsList
  simp only [hRepo, Bool.not_true, Bool.false_eq_true, ↓reduceIte, List.mem_filterMap]
  constructor
  · rintro ⟨rec, hScan, hRes⟩
    have hInMm : rec ∈ st.toMultimap := (List.mem_filter.mp hScan).1
    cases hDec : OciKey.decode rec.rkey.key with
    | none => simp [hDec] at hRes
    | some ok =>
      cases ok with
      | blob _ | manifest _ _ | referrer _ _ _ => simp [hDec] at hRes
      | tag r t =>
        simp only [hDec] at hRes
        cases hTv : decodeTagValue rec.val.metadata with
        | none => simp [hTv] at hRes
        | some tv =>
          cases tv with
          | tombstone => simp [hTv] at hRes
          | live d =>
            simp only [hTv] at hRes
            split at hRes
            · rename_i hCond
              simp only [Option.some.injEq] at hRes
              subst hRes
              simp only [Bool.and_eq_true, beq_iff_eq] at hCond
              obtain ⟨rfl, hMan⟩ := hCond
              rcases (mem_toMultimap_iff st rec hs).mp hInMm with
                ⟨h, bs, hLk, rfl⟩ | ⟨r', d', bs, mmeta, hLk, rfl⟩ |
                ⟨r', t', tv', hLk, rfl⟩ | ⟨r', s', f', rv', hLk, rfl⟩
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
              · have hT := hs.tags r' t' tv' hLk
                have hv : (OciKey.tag r' t').Valid = true := by simp [OciKey.Valid, hT.1, hT.2.1]
                have hDE : OciKey.decode (tagKey r' t') = some (.tag r' t') := ociKey_decode_encode hv
                simp only [mkOciRecord] at hDec
                rw [hDE] at hDec
                cases hDec
                cases tv' with
                | tombstone => simp [mkOciRecord, encodeTagValue, decodeTagValue] at hTv
                | live d' =>
                  simp only [mkOciRecord, encodeTagValue, decodeTagValue] at hTv
                  split at hTv
                  · cases hTv; exact ⟨d, hLk, hMan⟩
                  · cases hTv
              · have hR := hs.referrers r' s' f' rv' hLk
                have hv : (OciKey.referrer r' s' f').Valid = true := by
                  simp [OciKey.Valid, hR.1, hR.2.1, hR.2.2.1]
                have hDE : OciKey.decode (referrerKey r' s' f') = some (.referrer r' s' f') :=
                  ociKey_decode_encode hv
                simp only [mkOciRecord] at hDec
                rw [hDE] at hDec; cases hDec
            · cases hRes
  · rintro ⟨digest, hTag, hMan⟩
    have hT := hs.tags repo name (.live digest) hTag
    cases hMLk : st.manifests.lookup (repo, digest) with
    | none => rw [hMLk] at hMan; simp at hMan
    | some pair =>
      have hMDig : digest = digestOf pair.1 := (hs.manifests repo digest pair.1 pair.2 hMLk).2.1
      have hDigValid : (parseDigest digest).isSome = true := by
        rw [hMDig, parseDigest_digestOf]; rfl
      let r := mkOciRecord (tagKey repo name) (ociTagContentId (encodeTagValue (.live digest)))
        (encodeTagValue (.live digest)) st.now
      refine ⟨r, ?_, ?_⟩
      · refine List.mem_filter.mpr ⟨(mem_toMultimap_iff st r hs).mpr (.inr (.inr (.inl ⟨repo, name, .live digest, hTag, rfl⟩))), ?_⟩
        simp only [r, mkOciRecord, tagKey, beq_self_eq_true, Bool.true_and]
        exact (Store.bytesPrefix_iff _ _).mpr ⟨name, rfl⟩
      · have hv : (OciKey.tag repo name).Valid = true := by simp [OciKey.Valid, hT.1, hT.2.1]
        have hDec : OciKey.decode (tagKey repo name) = some (.tag repo name) := ociKey_decode_encode hv
        simp [r, mkOciRecord, hDec, decodeTagValue_live hDigValid, hMan]

/-- **Exactness of Native `Multimap.prefixScan` Referrers API (`referrers_exact`):**
For any sound OCI catalog state, valid `repo`, and valid `subject` digest,
`ref ∈ referrersList st repo subject` iff `st` holds a live manifest in `repo`
with digest `ref.digest`, size `ref.size`, `mediaType = ref.mediaType`, and
`subject = some subject`. -/
theorem referrers_exact {st : CatalogState} (hs : Sound st) {repo subject : Bytes}
    {ref : Referrer} (hRepo : validRepo repo = true) (hSubj : (parseDigest subject).isSome = true)
    (hSizeLt : ref.size < Format.Keys.seqLimit) :
    ref ∈ referrersList st repo subject ↔
      ∃ bytes mmeta, st.manifests.lookup (repo, ref.digest) = some (bytes, mmeta) ∧
        mmeta.subject = some subject ∧ bytes.length = ref.size ∧ mmeta.mediaType = ref.mediaType := by
  unfold referrersList
  simp only [hRepo, hSubj, Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte,
    List.mem_filterMap]
  constructor
  · rintro ⟨rec, hScan, hRes⟩
    have hInMm : rec ∈ st.toMultimap := (List.mem_filter.mp hScan).1
    cases hDec : OciKey.decode rec.rkey.key with
    | none => simp [hDec] at hRes
    | some ok =>
      cases ok with
      | blob _ | manifest _ _ | tag _ _ => simp [hDec] at hRes
      | referrer r s f =>
        simp only [hDec] at hRes
        cases hRv : decodeReferrerValue rec.val.metadata with
        | none => simp [hRv] at hRes
        | some rv =>
          cases rv with
          | tombstone => simp [hRv] at hRes
          | live sz mt =>
            simp only [hRv] at hRes
            split at hRes
            · rename_i hCond
              simp only [Option.some.injEq] at hRes
              subst hRes
              simp only [Bool.and_eq_true, beq_iff_eq] at hCond
              obtain ⟨⟨rfl, rfl⟩, _⟩ := hCond
              rcases (mem_toMultimap_iff st rec hs).mp hInMm with
                ⟨h, bs, hLk, rfl⟩ | ⟨r', d', bs, mmeta, hLk, rfl⟩ |
                ⟨r', t', tv', hLk, rfl⟩ | ⟨r', s', f', rv', hLk, rfl⟩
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
              · have hT := hs.tags r' t' tv' hLk
                have hv : (OciKey.tag r' t').Valid = true := by simp [OciKey.Valid, hT.1, hT.2.1]
                have hDE : OciKey.decode (tagKey r' t') = some (.tag r' t') := ociKey_decode_encode hv
                simp only [mkOciRecord] at hDec
                rw [hDE] at hDec; cases hDec
              · have hR := hs.referrers r' s' f' rv' hLk
                have hv : (OciKey.referrer r' s' f').Valid = true := by
                  simp [OciKey.Valid, hR.1, hR.2.1, hR.2.2.1]
                have hDE : OciKey.decode (referrerKey r' s' f') = some (.referrer r' s' f') :=
                  ociKey_decode_encode hv
                simp only [mkOciRecord] at hDec
                rw [hDE] at hDec
                cases hDec
                cases rv' with
                | tombstone =>
                  simp only [mkOciRecord, decodeReferrerValue_tombstone] at hRv
                  cases hRv
                | live sz' mt' =>
                  have hRSpec := hR.2.2.2 sz' mt' rfl
                  simp only [mkOciRecord, decodeReferrerValue_live hRSpec.1] at hRv
                  cases hRv
                  exact hRSpec.2
            · cases hRes
  · rintro ⟨bytes, mmeta, hMan, hSubjEq, hLenEq, hMtEq⟩
    have hM := hs.manifests repo ref.digest bytes mmeta hMan
    have hRefLk : st.referrers.lookup (repo, subject, ref.digest) =
        some (.live ref.size ref.mediaType) := by
      have h := (hM.2.2.2.2 subject hSubjEq).2.2
      rwa [hLenEq, hMtEq] at h
    have hRefDigValid : (parseDigest ref.digest).isSome = true := by
      rw [hM.2.1, parseDigest_digestOf]; rfl
    let payload := encodeReferrerValue (.live ref.size ref.mediaType)
    let r := mkOciRecord (referrerKey repo subject ref.digest) (ociReferrerContentId payload)
      payload st.now
    refine ⟨r, ?_, ?_⟩
    · refine List.mem_filter.mpr ⟨(mem_toMultimap_iff st r hs).mpr
        (.inr (.inr (.inr ⟨repo, subject, ref.digest, .live ref.size ref.mediaType, hRefLk, rfl⟩))), ?_⟩
      simp only [r, mkOciRecord, referrerKey, beq_self_eq_true, Bool.true_and]
      exact (Store.bytesPrefix_iff _ _).mpr ⟨ref.digest, rfl⟩
    · have hv : (OciKey.referrer repo subject ref.digest).Valid = true := by
        simp [OciKey.Valid, hRepo, hSubj, hRefDigValid]
      have hDec : OciKey.decode (referrerKey repo subject ref.digest) =
          some (.referrer repo subject ref.digest) := ociKey_decode_encode hv
      have hDecRv : decodeReferrerValue payload = some (.live ref.size ref.mediaType) :=
        decodeReferrerValue_live hSizeLt
      simp [r, mkOciRecord, hDec, hDecRv, hMan]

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
      else if !(refs.all fun hash => validHash hash && (st.blobs.lookup hash).isSome) then
        some .manifestBlobUnknown
      else if !(manifestRefs.all fun child => (parseDigest child).isSome) then
        some .digestInvalid
      else if !(manifestRefs.all fun child =>
          decide (child ≠ digestOf bytes) &&
            match st.manifests.lookup (repo, child) with
            | some (_, cmeta) => cmeta.manifestRefs.isEmpty
            | none => false) then
        some .manifestUnknown
      else if !manifestRefs.isEmpty && manifestReferenced st repo (digestOf bytes) then
        some .denied
      else none
  else some .nameInvalid

/-- Stores a blob under `b/<hash>` and stages its `ns = "oci"` `WalEntry`. -/
def putBlob (hash bytes : Bytes) (st : CatalogState) : Except Error CatalogState :=
  if hash = sha256Hex bytes ∧ bytes.length < Cbor.limit then
    let entry := mkOciWalEntry (blobKey hash) (ociBlobContentId bytes)
      (blobMetaLayout.encode bytes.length) st.now
    .ok { st with
      blobs := upsertAssoc hash bytes st.blobs
      batch := st.batch.stageEntry entry
      now := st.now + 1 }
  else .error .digestInvalid

/-- Stores a manifest or image index under `m/<repo>:<digest>`.
* Re-pushing an already-present digest is immutable (updates only the tag when
  addressed by tag).
* Pushing a new manifest with `subject = some subj` stages BOTH
  `m/<repo>:<digest>` and `r/<repo>:<subj>:<digest>` into the SAME
  `Wal.MicroBatch` segment for atomic visibility! -/
def putManifest (repo : Bytes) (reference : Reference) (bytes mediaType : Bytes)
    (refs manifestRefs : List Bytes) (subject : Option Bytes)
    (st : CatalogState) : Except Error CatalogState :=
  match manifestRefusal st repo reference bytes refs manifestRefs subject with
  | some err => .error err
  | none =>
    let d := digestOf bytes
    let tagPayload := encodeTagValue (.live d)
    match st.manifests.lookup (repo, d) with
    | some _ =>
      let (tags', batch') :=
        match reference with
        | .tag name =>
          let tEntry := mkOciWalEntry (tagKey repo name) (ociTagContentId tagPayload) tagPayload st.now
          (upsertAssoc (repo, name) (.live d) st.tags, st.batch.stageEntry tEntry)
        | .digest _ => (st.tags, st.batch)
      .ok { st with tags := tags', batch := batch', now := st.now + 1 }
    | none =>
      let mmeta : ManifestMeta := ⟨mediaType, refs, manifestRefs, subject⟩
      let mEntry := mkOciWalEntry (manifestKey repo d) (ociManifestContentId bytes)
        (manifestMetaLayout.encode mmeta) st.now
      let batch1 := st.batch.stageEntry mEntry
      let (refs', batch2) :=
        match subject with
        | some subj =>
          let rv := ReferrerValue.live bytes.length mediaType
          let rPayload := encodeReferrerValue rv
          let rEntry := mkOciWalEntry (referrerKey repo subj d)
            (ociReferrerContentId rPayload) rPayload st.now
          (upsertAssoc (repo, subj, d) rv st.referrers, batch1.stageEntry rEntry)
        | none => (st.referrers, batch1)
      let (tags', batch3) :=
        match reference with
        | .tag name =>
          let tEntry := mkOciWalEntry (tagKey repo name) (ociTagContentId tagPayload) tagPayload st.now
          (upsertAssoc (repo, name) (.live d) st.tags, batch2.stageEntry tEntry)
        | .digest _ => (st.tags, batch2)
      .ok { st with
        manifests := upsertAssoc (repo, d) (bytes, mmeta) st.manifests
        referrers := refs'
        tags := tags'
        batch := batch3
        now := st.now + 1 }

/-- Deletes a manifest by digest. Refused with `.denied` while any image index
in `repo` references it; otherwise removes the manifest, stages a WAL tombstone
for `m/<repo>:<digest>`, tombstones all tags of `repo` pointing at it (`[1]`),
and tombstones its `r/` referrer entry if it had a `subject`. -/
def deleteManifest (repo digest : Bytes) (st : CatalogState) : Except Error CatalogState :=
  if validRepo repo then
    if (parseDigest digest).isSome then
      match st.manifests.lookup (repo, digest) with
      | none => .error .manifestUnknown
      | some (_, mmeta) =>
        if manifestReferenced st repo digest then .error .denied
        else
          let manTomb := mkOciWalEntry (manifestKey repo digest)
            Wal.genesisHash ociDeleteTombstoneMeta st.now
          let batch0 := st.batch.stageEntry manTomb
          let tombTag := encodeTagValue .tombstone
          let tags' := st.tags.map fun entry =>
            if entry.1.1 == repo && entry.2 == .live digest then (entry.1, .tombstone) else entry
          let tagTombs := st.tags.filterMap fun entry =>
            if entry.1.1 == repo && entry.2 == .live digest then
              some (mkOciWalEntry (tagKey repo entry.1.2) (ociTagContentId tombTag) tombTag st.now)
            else none
          let batch1 := tagTombs.foldl (fun b e => b.stageEntry e) batch0
          let (refs', batch2) :=
            match mmeta.subject with
            | some subj =>
              let rPayload := encodeReferrerValue .tombstone
              let rEntry := mkOciWalEntry (referrerKey repo subj digest)
                (ociReferrerContentId rPayload) rPayload st.now
              (upsertAssoc (repo, subj, digest) .tombstone st.referrers, batch1.stageEntry rEntry)
            | none => (st.referrers, batch1)
          .ok { st with
            manifests := eraseAssoc (repo, digest) st.manifests
            tags := tags'
            referrers := refs'
            batch := batch2
            now := st.now + 1 }
    else .error .digestInvalid
  else .error .nameInvalid

/-- Deletes a tag by emitting a `[1]` tombstone (`TagValue.tombstone`) under
`t/<repo>:<name>` and staging it into `st.batch`, leaving `st.manifests`
completely untouched. -/
def deleteTag (repo name : Bytes) (st : CatalogState) : Except Error CatalogState :=
  if validRepo repo then
    if validTag name then
      match getTag st repo name with
      | some _ =>
        let payload := encodeTagValue .tombstone
        let entry := mkOciWalEntry (tagKey repo name) (ociTagContentId payload) payload st.now
        .ok { st with
          tags := upsertAssoc (repo, name) .tombstone st.tags
          batch := st.batch.stageEntry entry
          now := st.now + 1 }
      | none => .error .manifestUnknown
    else .error .tagInvalid
  else .error .nameInvalid

/-- Deletes a blob and stages a WAL tombstone for `b/<hash>`. Refused with
`.denied` while any manifest in any repository references it. -/
def deleteBlob (hash : Bytes) (st : CatalogState) : Except Error CatalogState :=
  match st.blobs.lookup hash with
  | none => .error .blobUnknown
  | some _ =>
    if blobReferenced st hash then .error .denied
    else
      let blobTomb := mkOciWalEntry (blobKey hash) Wal.genesisHash ociDeleteTombstoneMeta st.now
      .ok { st with
        blobs := eraseAssoc hash st.blobs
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
Deleting a tag emits a `[1]` tombstone and leaves `st.manifests` (and therefore
every `getManifest ... (.digest d)` lookup) completely unchanged. -/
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
        exact ⟨rfl, fun _ _ => rfl⟩
    · cases hDel
  · cases hDel

/-- **Atomic Same-Segment Referrer Visibility (`putManifest_subject_same_segment`):**
When `putManifest` accepts a new manifest with `subject = some subj`, BOTH
`m/<repo>:<digest>` and `r/<repo>:<subj>:<digest>` are staged into the same
`st'.batch.entries` WAL segment. -/
theorem putManifest_subject_same_segment {repo : Bytes} {reference : Reference}
    {bytes mediaType subj : Bytes} {refs manifestRefs : List Bytes} {st st' : CatalogState}
    (hFresh : st.manifests.lookup (repo, digestOf bytes) = none)
    (hPut : putManifest repo reference bytes mediaType refs manifestRefs (some subj) st = .ok st') :
    (∃ e ∈ st'.batch.entries, e.ns = ociNamespace ∧ e.key = manifestKey repo (digestOf bytes)) ∧
    (∃ e ∈ st'.batch.entries, e.ns = ociNamespace ∧ e.key = referrerKey repo subj (digestOf bytes)) := by
  unfold putManifest at hPut
  split at hPut
  · cases hPut
  · simp only [hFresh] at hPut
    cases reference with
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

/-- `putBlob` preserves `Sound`. -/
theorem putBlob_preserves_sound {hash bytes : Bytes} {st st' : CatalogState}
    (hs : Sound st) (hPut : putBlob hash bytes st = .ok st') : Sound st' := by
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

/-- `putManifest` preserves `Sound`. -/
theorem putManifest_preserves_sound {repo : Bytes} {reference : Reference}
    {bytes mediaType : Bytes} {refs manifestRefs : List Bytes} {subject : Option Bytes}
    {st st' : CatalogState} (hs : Sound st)
    (hPut : putManifest repo reference bytes mediaType refs manifestRefs subject st = .ok st') :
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
            · rename_i hBlobsNot
              have hBlobsOk : ∀ h ∈ refs, (st.blobs.lookup h).isSome = true := by
                intro h hh
                have hAll : (refs.all fun x => validHash x && (st.blobs.lookup x).isSome) = true := by
                  cases ha : (refs.all fun x => validHash x && (st.blobs.lookup x).isSome) with
                  | true => rfl
                  | false =>
                    exfalso
                    rw [ha] at hBlobsNot
                    exact hBlobsNot rfl
                exact (Bool.and_eq_true _ _ |>.mp (List.all_eq_true.mp hAll h hh)).2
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
                          match st.manifests.lookup (repo, child) with
                          | some (_, cmeta) => cmeta.manifestRefs.isEmpty
                          | none => false) = true := by
                      cases ha : (manifestRefs.all fun child =>
                          decide (child ≠ digestOf bytes) &&
                            match st.manifests.lookup (repo, child) with
                            | some (_, cmeta) => cmeta.manifestRefs.isEmpty
                            | none => false) with
                      | true => rfl
                      | false =>
                        exfalso
                        rw [ha] at hChildrenNot
                        exact hChildrenNot rfl
                    have hC := Bool.and_eq_true _ _ |>.mp (List.all_eq_true.mp hAll c hc)
                    refine ⟨of_decide_eq_true hC.1, ?_⟩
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
                      cases reference with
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
                              exact ⟨hRepo, hTagOk, fun _ hd => by cases hd; simp [hEx]⟩
                            · exact hs.tags r t tv hLk
                          referrers := hs.referrers
                        }
                    | none =>
                      rw [hEx] at hPut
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
                              refine ⟨hSValid, hSNe, ?_⟩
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
                            · obtain ⟨hSValid, hSNe, hRefLk⟩ := hM.2.2.2.2 s hsEq
                              refine ⟨hSValid, hSNe, ?_⟩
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
                            refine ⟨hT.1, hT.2.1, fun d hd => ?_⟩
                            dsimp only
                            rw [lookup_upsertAssoc]
                            split
                            · rfl
                            · exact hT.2.2 d hd
                          | tag name =>
                            have hTagOk := hRefValid name rfl
                            dsimp only at hLk
                            rw [lookup_upsertAssoc] at hLk
                            split at hLk
                            · rename_i hEq
                              cases hEq; cases hLk
                              refine ⟨hRepo, hTagOk, fun d hd => ?_⟩
                              cases hd
                              dsimp only
                              rw [lookup_upsertAssoc]
                              simp
                            · have hT := hs.tags r t tv hLk
                              refine ⟨hT.1, hT.2.1, fun d hd => ?_⟩
                              dsimp only
                              rw [lookup_upsertAssoc]
                              split
                              · rfl
                              · exact hT.2.2 d hd
                        referrers := fun r subj ref rv hLk => by
                          dsimp only at hLk
                          cases subject with
                          | none =>
                            have hR := hs.referrers r subj ref rv hLk
                            refine ⟨hR.1, hR.2.1, hR.2.2.1, fun sz mt hLive => ?_⟩
                            obtain ⟨hSz, bs, cm, hMLk, hSubjEq, hBsLen, hMtEq⟩ := hR.2.2.2 sz mt hLive
                            have hPairNe : (r, ref) ≠ (repo, digestOf bytes) := by
                              intro hEq; cases hEq; rw [hEx] at hMLk; cases hMLk
                            refine ⟨hSz, bs, cm, ?_, hSubjEq, hBsLen, hMtEq⟩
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
                              refine ⟨hRepo, hSValid, hDigValid, fun sz mt hLive => ?_⟩
                              cases hLive
                              refine ⟨hLen, bytes, ⟨mediaType, refs, manifestRefs, some subj⟩, ?_, rfl, rfl, rfl⟩
                              dsimp only
                              rw [lookup_upsertAssoc]
                              simp
                            · have hR := hs.referrers r subj ref rv hLk
                              refine ⟨hR.1, hR.2.1, hR.2.2.1, fun sz mt hLive => ?_⟩
                              obtain ⟨hSz, bs, cm, hMLk, hSubjEq, hBsLen, hMtEq⟩ := hR.2.2.2 sz mt hLive
                              have hPairNe : (r, ref) ≠ (repo, digestOf bytes) := by
                                intro hEq; cases hEq; rw [hEx] at hMLk; cases hMLk
                              refine ⟨hSz, bs, cm, ?_, hSubjEq, hBsLen, hMtEq⟩
                              dsimp only
                              rw [lookup_upsertAssoc]
                              simp [hPairNe, hMLk]
                      }
    · cases hRef

private theorem map_tags_fst_eq (repo digest : Bytes) (xs : List ((Bytes × Bytes) × TagValue)) :
    (xs.map fun entry =>
      if entry.1.1 == repo && entry.2 == .live digest then (entry.1, .tombstone) else entry).map
        Prod.fst = xs.map Prod.fst := by
  induction xs with
  | nil => rfl
  | cons p rest ih =>
    simp only [List.map_cons]
    split <;> exact congrArg (p.1 :: ·) ih

private theorem lookup_map_tags (repo digest : Bytes) (k : Bytes × Bytes)
    (xs : List ((Bytes × Bytes) × TagValue)) :
    (xs.map fun entry =>
      if entry.1.1 == repo && entry.2 == .live digest then (entry.1, .tombstone) else entry).lookup k =
    match xs.lookup k with
    | none => none
    | some tv => some (if k.1 == repo && tv == .live digest then .tombstone else tv) := by
  induction xs with
  | nil => rfl
  | cons p rest ih =>
    obtain ⟨k', tv'⟩ := p
    simp only [List.map_cons]
    by_cases hCond : (k'.1 == repo && tv' == .live digest) = true
    · simp only [hCond, ↓reduceIte, List.lookup]
      by_cases hEq : k = k'
      · subst hEq; simp [hCond]
      · have hB : (k == k') = false := beq_false_of_ne hEq
        simp only [hB]
        exact ih
    · simp only [hCond, Bool.false_eq_true, ↓reduceIte, List.lookup]
      by_cases hEq : k = k'
      · subst hEq; simp [hCond]
      · have hB : (k == k') = false := beq_false_of_ne hEq
        simp only [hB]
        exact ih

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
            tagsNodup := by dsimp only; rw [map_tags_fst_eq]; exact hs.tagsNodup
            referrersNodup := by
              dsimp only
              cases mmeta.subject with
              | none => exact hs.referrersNodup
              | some _ => exact nodup_keys_upsertAssoc hs.referrersNodup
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
                · obtain ⟨hSValid, hSNe, hRefLk⟩ := hM.2.2.2.2 s hsEq
                  refine ⟨hSValid, hSNe, ?_⟩
                  dsimp only
                  cases mmeta.subject with
                  | none => exact hRefLk
                  | some subj =>
                    rw [lookup_upsertAssoc]
                    have hTripNe : (r, s, d) ≠ (repo, subj, digest) := by
                      intro hEq
                      obtain ⟨h1, h23⟩ := Prod.mk.inj hEq
                      obtain ⟨_, h3⟩ := Prod.mk.inj h23
                      exact hNePair (Prod.ext h1 h3)
                    simp [hTripNe, hRefLk]
            tags := fun r t tv hTLk => by
              dsimp only at hTLk
              rw [lookup_map_tags] at hTLk
              cases hOrig : st.tags.lookup (r, t) with
              | none => rw [hOrig] at hTLk; cases hTLk
              | some origTv =>
                rw [hOrig] at hTLk
                simp only [Option.some.injEq] at hTLk
                have hT := hs.tags r t origTv hOrig
                refine ⟨hT.1, hT.2.1, fun d hd => ?_⟩
                by_cases hCond : (r == repo && origTv == .live digest) = true
                · simp only [hCond, ↓reduceIte] at hTLk
                  rw [← hTLk] at hd
                  cases hd
                · simp only [hCond, Bool.false_eq_true, ↓reduceIte] at hTLk
                  subst hTLk
                  have hPairNe : (r, d) ≠ (repo, digest) := by
                    intro hEq
                    obtain ⟨hrEq, hdEq⟩ := Prod.mk.inj hEq
                    subst hrEq; subst hdEq; subst hd
                    exact hCond (by simp)
                  dsimp only
                  rw [lookup_eraseAssoc]
                  simp [hPairNe, hT.2.2 d hd]
            referrers := fun r subj ref rv hRLk => by
              dsimp only at hRLk
              cases hSubjM : mmeta.subject with
              | none =>
                rw [hSubjM] at hRLk
                have hR := hs.referrers r subj ref rv hRLk
                refine ⟨hR.1, hR.2.1, hR.2.2.1, fun sz mt hLive => ?_⟩
                obtain ⟨hSz, bs, cm, hMLk, hSubjEq, hBsLen, hMtEq⟩ := hR.2.2.2 sz mt hLive
                have hPairNe : (r, ref) ≠ (repo, digest) := by
                  intro hEq
                  cases hEq
                  rw [hLk] at hMLk; cases hMLk
                  rw [hSubjM] at hSubjEq; cases hSubjEq
                refine ⟨hSz, bs, cm, ?_, hSubjEq, hBsLen, hMtEq⟩
                dsimp only
                rw [lookup_eraseAssoc]
                simp [hPairNe, hMLk]
              | some s0 =>
                rw [hSubjM] at hRLk
                rw [lookup_upsertAssoc] at hRLk
                split at hRLk
                · rename_i hEq
                  cases hEq; cases hRLk
                  have hS0Valid := ((hs.manifests repo digest bytes mmeta hLk).2.2.2.2 subj hSubjM).1
                  exact ⟨hRepo, hS0Valid, hDig, fun _ _ h => by cases h⟩
                · rename_i hTripNe
                  have hR := hs.referrers r subj ref rv hRLk
                  refine ⟨hR.1, hR.2.1, hR.2.2.1, fun sz mt hLive => ?_⟩
                  obtain ⟨hSz, bs, cm, hMLk, hSubjEq, hBsLen, hMtEq⟩ := hR.2.2.2 sz mt hLive
                  have hPairNe : (r, ref) ≠ (repo, digest) := by
                    intro hEq
                    obtain ⟨hrEq, hrefEq⟩ := Prod.mk.inj hEq
                    subst hrEq; subst hrefEq
                    rw [hLk] at hMLk; cases hMLk
                    rw [hSubjM] at hSubjEq
                    cases hSubjEq
                    exact hTripNe rfl
                  refine ⟨hSz, bs, cm, ?_, hSubjEq, hBsLen, hMtEq⟩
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
  · rename_i hRepo
    split at hDel
    · rename_i hTag
      cases hG : getTag st repo name with
      | none => rw [hG] at hDel; cases hDel
      | some d =>
        rw [hG] at hDel; cases hDel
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
              exact ⟨hRepo, hTag, fun _ h => by cases h⟩
            · exact hs.tags r t tv hLk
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

/-- Serves one OCI Distribution Spec v1.1 call against a `CatalogState`. -/
def serve (call : Call) (st : CatalogState) : Response × CatalogState :=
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
      | some hash => writeResult (putBlob hash bytes st) (.created digest) st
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
        writeResult (putManifest repo reference bytes mediaType hashes manifestRefs subject st)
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
deterministically from `bytes` via `parse` instead of trusting caller-supplied lists. -/
def serveParsed (parse : Bytes → Option ParsedManifest) (call : Call) (st : CatalogState) :
    Response × CatalogState :=
  if validRepo call.repo then
    match call.request with
    | .putManifest reference bytes mediaType _ _ _ =>
      match manifestRefRefusal reference with
      | some err => (.refused err, st)
      | none =>
        match parse bytes with
        | some p =>
          writeResult (putManifest call.repo reference bytes mediaType p.refs p.manifestRefs p.subject st)
            (.created (digestOf bytes)) st
        | none => (.refused .digestInvalid, st)
    | _ => serve call st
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

/-- Decoded OCI record extracted from a `Provenance.Variant` in `ns = "oci"`. -/
inductive OciVariantKind where
  /-- Blob `b/<hash>` with decoded byte size. -/
  | blob (hash : Bytes) (size : Nat)
  /-- Delete tombstone for blob `b/<hash>` (`ociDeleteTombstoneMeta`). -/
  | blobTombstone (hash : Bytes)
  /-- Manifest or index `m/<repo>:<digest>` with decoded `ManifestMeta`. -/
  | manifest (repo digest : Bytes) (mmeta : ManifestMeta)
  /-- Delete tombstone for manifest `m/<repo>:<digest>` (`ociDeleteTombstoneMeta`). -/
  | manifestTombstone (repo digest : Bytes)
  /-- Tag `t/<repo>:<name>` with decoded `TagValue`. -/
  | tag (repo name : Bytes) (tv : TagValue)
  /-- Referrer index `r/<repo>:<subject>:<referrer>` with decoded `ReferrerValue`. -/
  | referrer (repo subject refDigest : Bytes) (rv : ReferrerValue)
  deriving DecidableEq, Repr

/-- Decodes an `ns = "oci"` `Provenance.Variant` into its structured
`OciVariantKind`, failing closed (`none`) if EITHER the key or metadata is
corrupt or unparseable. Explicit WAL delete tombstones (`ociDeleteTombstoneMeta`)
on blob or manifest keys decode cleanly to `.blobTombstone` / `.manifestTombstone`
so deletions never trigger the corrupt-metadata GC freeze. -/
def parseOciVariant (v : Variant) : Option OciVariantKind :=
  match OciKey.decode v.key with
  | some (.blob hash) =>
    if v.metadata == ociDeleteTombstoneMeta then some (.blobTombstone hash)
    else (blobMetaLayout.decode v.metadata).map (.blob hash)
  | some (.manifest repo digest) =>
    if v.metadata == ociDeleteTombstoneMeta then some (.manifestTombstone repo digest)
    else (manifestMetaLayout.decode v.metadata).map (.manifest repo digest)
  | some (.tag repo name) => (decodeTagValue v.metadata).map (.tag repo name)
  | some (.referrer repo subj ref) => (decodeReferrerValue v.metadata).map (.referrer repo subj ref)
  | none => none

/-- Dependency protection predicate for OCI compaction retention over `ns = "oci"`:
* **Corrupt variants NEVER protect themselves:** if `parseOciVariant v = none`,
  `ociProtectedByLive` returns `false`, so unparseable garbage entries can
  always be evicted by TTL/quota once expired.
* **Trusted-tier fail-closed on corrupt metadata:** if ANY surviving `ns = "oci"`
  variant `u ∈ live` from a trusted/admitted tier (`isTrustedVariant u = true`)
  fails `parseOciVariant`, EVERY parseable `ns = "oci"` variant is protected
  (`true`). Untrusted corrupt entries (`isTrustedVariant u = false`) NEVER
  freeze OCI GC!
* **Delete tombstones are evictable:** `.blobTombstone`, `.manifestTombstone`,
  and `.referrer ... .tombstone` are never protected (`false`).
* **Live tags → manifests:** a live (non-tombstoned) tag `t/<repo>:<name>`
  targeting `digest` protects `m/<repo>:<digest>`.
* **Live indexes → child manifests:** a live manifest/index `m/<repo>:<idx>`
  with `child ∈ mmeta.manifestRefs` protects `m/<repo>:<child>`.
* **Live subjects → referrers:** a live manifest `m/<repo>:<subj>` protects
  every referrer manifest `m/<repo>:<ref>` with `mmeta.subject = some subj` AND
  every referrer index entry `r/<repo>:<subj>:<ref>`.
* **Live manifests → blobs:** a live manifest `m/<repo>:<d>` with
  `hash ∈ mmeta.blobRefs` protects `b/<hash>`. -/
def ociProtectedByLive (isTrustedVariant : Variant → Bool := fun _ => true)
    (live : List Variant) (v : Variant) : Bool :=
  if v.ns != ociNamespace then false
  else
    match parseOciVariant v with
    | none => false
    | some kind =>
      let anyTrustedCorrupt := live.any fun u =>
        u.ns == ociNamespace && isTrustedVariant u && (parseOciVariant u).isNone
      if anyTrustedCorrupt then true
      else
        match kind with
        | .tag _ _ _ => false
        | .blobTombstone _ => false
        | .manifestTombstone _ _ => false
        | .manifest repo digest mmeta =>
          live.any fun u =>
            u.ns == ociNamespace &&
              match parseOciVariant u with
              | some (.tag r _ (.live target)) => r == repo && target == digest
              | some (.manifest r d pMeta) =>
                r == repo &&
                  (pMeta.manifestRefs.contains digest || (mmeta.subject == some d))
              | _ => false
        | .referrer _ _ _ .tombstone => false
        | .referrer repo subj ref (.live _ _) =>
          live.any fun u =>
            u.ns == ociNamespace &&
              match parseOciVariant u with
              | some (.manifest r d mMeta) =>
                r == repo && (d == subj || (d == ref && mMeta.subject == some subj))
              | _ => false
        | .blob hash _ =>
          live.any fun u =>
            u.ns == ociNamespace &&
              match parseOciVariant u with
              | some (.manifest _ _ mMeta) => mMeta.blobRefs.contains hash
              | _ => false

/-- Unified compaction-driven retention policy for OCI under `ns = "oci"`. -/
def ociRetentionPolicy (ociRet : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat)
    (isTrustedVariant : Variant → Bool := fun _ => true) : Multimap.Retention.RetentionPolicy where
  byNs := fun ns => if ns == ociNamespace then ociRet else {}
  sizeOf := sizeOf
  protectedByLive := ociProtectedByLive isTrustedVariant
  nsRank := fun ns => if ns == ociNamespace then 0 else 1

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
      by_cases hC2 : (l2.any fun u => u.ns == ociNamespace && isTrustedVariant u && (parseOciVariant u).isNone) = true
      · simp [hC2]
      · have hC1 : (l1.any fun u => u.ns == ociNamespace && isTrustedVariant u && (parseOciVariant u).isNone) = false := by
          cases h : l1.any fun u => u.ns == ociNamespace && isTrustedVariant u && (parseOciVariant u).isNone with
          | false => rfl
          | true =>
            obtain ⟨u, hu1, huCond⟩ := List.any_eq_true.mp h
            exact absurd (List.any_eq_true.mpr ⟨u, hSub u hu1, huCond⟩) hC2
        simp only [hC1, Bool.false_eq_true, ↓reduceIte] at hProt
        simp only [hC2]
        cases kind with
        | tag _ _ _ => cases hProt
        | blobTombstone _ => cases hProt
        | manifestTombstone _ _ => cases hProt
        | manifest _ _ _ =>
          obtain ⟨u, hu1, huCond⟩ := List.any_eq_true.mp hProt
          exact List.any_eq_true.mpr ⟨u, hSub u hu1, huCond⟩
        | referrer _ _ _ rv =>
          cases rv with
          | tombstone => cases hProt
          | live _ _ =>
            obtain ⟨u, hu1, huCond⟩ := List.any_eq_true.mp hProt
            exact List.any_eq_true.mpr ⟨u, hSub u hu1, huCond⟩
        | blob _ _ =>
          obtain ⟨u, hu1, huCond⟩ := List.any_eq_true.mp hProt
          exact List.any_eq_true.mpr ⟨u, hSub u hu1, huCond⟩

private theorem ociProtected_of_closure {isTrustedVariant : Variant → Bool}
    {live : List Variant} {parent child : Variant}
    (hParentIn : parent ∈ live) (hParentNs : parent.ns = ociNamespace)
    (hChildNs : child.ns = ociNamespace)
    (hEdge :
      (∃ repo name digest mmeta,
        parseOciVariant parent = some (.tag repo name (.live digest)) ∧
        parseOciVariant child = some (.manifest repo digest mmeta)) ∨
      (∃ repo idxDigest idxMeta childDigest childMeta,
        parseOciVariant parent = some (.manifest repo idxDigest idxMeta) ∧
        childDigest ∈ idxMeta.manifestRefs ∧
        parseOciVariant child = some (.manifest repo childDigest childMeta)) ∨
      (∃ repo manDigest manMeta hash sz,
        parseOciVariant parent = some (.manifest repo manDigest manMeta) ∧
        hash ∈ manMeta.blobRefs ∧
        parseOciVariant child = some (.blob hash sz))) :
    ociProtectedByLive isTrustedVariant live child = true := by
  unfold ociProtectedByLive
  simp only [hChildNs, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
  rcases hEdge with ⟨repo, name, digest, mmeta, hP, hC⟩ |
      ⟨repo, idxD, idxM, cD, cM, hP, hIn, hC⟩ |
      ⟨repo, mD, mM, h, sz, hP, hIn, hC⟩
  · rw [hC]; dsimp only
    split
    · rfl
    · refine List.any_eq_true.mpr ⟨parent, hParentIn, ?_⟩
      simp [hParentNs, hP]
  · rw [hC]; dsimp only
    split
    · rfl
    · refine List.any_eq_true.mpr ⟨parent, hParentIn, ?_⟩
      simp [hParentNs, hP, hIn]
  · rw [hC]; dsimp only
    split
    · rfl
    · refine List.any_eq_true.mpr ⟨parent, hParentIn, ?_⟩
      simp [hParentNs, hP, hIn]

/-- **OCI Compaction Retention Preserves Full Closure (`ociRetention_preserves_closures`):**
For ANY non-recalled OCI variant `child ∈ variants`, if a surviving `parent` in
`planCompactionRetentionFixpoint (ociRetentionPolicy ...)` (or single-pass
`planCompactionRetention`) references `child` via:
1. live tag → target manifest, OR
2. live image index → child manifest (`childDigest ∈ idxMeta.manifestRefs`), OR
3. live manifest → referenced blob (`hash ∈ manMeta.blobRefs`),
then `child` MUST survive! -/
theorem ociRetention_preserves_closures (ociRet : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat) (isTrustedVariant : Variant → Bool := fun _ => true)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant)
    {parent child : Variant}
    (hChildMem : child ∈ variants) (hNotRec : isRecalled recalls child = false)
    (hParentNs : parent.ns = ociNamespace) (hChildNs : child.ns = ociNamespace)
    (hEdge :
      (∃ repo name digest mmeta,
        parseOciVariant parent = some (.tag repo name (.live digest)) ∧
        parseOciVariant child = some (.manifest repo digest mmeta)) ∨
      (∃ repo idxDigest idxMeta childDigest childMeta,
        parseOciVariant parent = some (.manifest repo idxDigest idxMeta) ∧
        childDigest ∈ idxMeta.manifestRefs ∧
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
  refine ⟨fun hP => ?_, fun hP => ?_⟩
  · exact Multimap.Retention.retention_preserves_protected _ recalls touches now variants
      (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant) hChildMem hNotRec
      (ociProtected_of_closure hP hParentNs hChildNs hEdge)
  · exact Multimap.Retention.fixpoint_preserves_protected _ recalls touches now variants
      (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant) hChildMem hNotRec
      (ociProtected_of_closure hP hParentNs hChildNs hEdge)

/-- **OCI Compaction Retention Preserves `subject` Referrers (`ociRetention_preserves_subject_referrers`):**
Whenever a subject manifest `subjVar` survives compaction retention, EVERY
non-recalled referrer manifest `refVar` (whose `mmeta.subject = some subjDigest`)
AND every non-recalled `r/<repo>:<subjDigest>:<refDigest>` index record in
`variants` MUST survive (for both single-pass and fixed-point compaction)! -/
theorem ociRetention_preserves_subject_referrers (ociRet : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat) (isTrustedVariant : Variant → Bool := fun _ => true)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant)
    {subjVar refVar : Variant} {repo subjDigest : Bytes} {subjMeta : ManifestMeta}
    (hRefMem : refVar ∈ variants) (hNotRec : isRecalled recalls refVar = false)
    (hSubjNs : subjVar.ns = ociNamespace) (hRefNs : refVar.ns = ociNamespace)
    (hSubjParse : parseOciVariant subjVar = some (.manifest repo subjDigest subjMeta))
    (hRefKind :
      (∃ refDigest refMeta,
        parseOciVariant refVar = some (.manifest repo refDigest refMeta) ∧
        refMeta.subject = some subjDigest) ∨
      (∃ refDigest sz mt,
        parseOciVariant refVar = some (.referrer repo subjDigest refDigest (.live sz mt)))) :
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
    intro live hSubjIn
    unfold ociProtectedByLive
    simp only [hRefNs, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
    rcases hRefKind with ⟨refD, refM, hP, hS⟩ | ⟨refD, sz, mt, hP⟩
    · rw [hP]; dsimp only
      split
      · rfl
      · refine List.any_eq_true.mpr ⟨subjVar, hSubjIn, ?_⟩
        simp [hSubjNs, hSubjParse, hS]
    · rw [hP]; dsimp only
      split
      · rfl
      · refine List.any_eq_true.mpr ⟨subjVar, hSubjIn, ?_⟩
        simp [hSubjNs, hSubjParse]
  refine ⟨fun hS => ?_, fun hS => ?_⟩
  · exact Multimap.Retention.retention_preserves_protected _ recalls touches now variants
      (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant) hRefMem hNotRec (mkProt hS)
  · exact Multimap.Retention.fixpoint_preserves_protected _ recalls touches now variants
      (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant) hRefMem hNotRec (mkProt hS)

/-- **OCI Compaction Retention Fails Closed on Trusted Corrupt Metadata
(`ociRetention_corrupt_fail_closed`):**
If ANY surviving trusted `ns = "oci"` variant (`isTrustedVariant corrupt = true`)
fails `parseOciVariant`, then EVERY non-recalled parseable `ns = "oci"` variant
`v ∈ variants` (`(parseOciVariant v).isSome = true`) survives (zero risk of
deleting live closures due to trusted corrupt metadata, while never letting
unparseable garbage pin itself)! -/
theorem ociRetention_corrupt_fail_closed (ociRet : Multimap.Retention.NsRetention)
    (sizeOf : Variant → Nat) (isTrustedVariant : Variant → Bool := fun _ => true)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant)
    {corrupt v : Variant}
    (hvMem : v ∈ variants) (hvNotRec : isRecalled recalls v = false)
    (hCorruptNs : corrupt.ns = ociNamespace) (hCorruptTrusted : isTrustedVariant corrupt = true)
    (hvNs : v.ns = ociNamespace) (hvValid : (parseOciVariant v).isSome = true)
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
    simp only [hvNs, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
    cases hPv : parseOciVariant v with
    | none => rw [hPv] at hvValid; cases hvValid
    | some kind =>
      have hAny : (live.any fun u => u.ns == ociNamespace && isTrustedVariant u && (parseOciVariant u).isNone) = true :=
        List.any_eq_true.mpr ⟨corrupt, hIn, by simp [hCorruptNs, hCorruptTrusted, hCorrupt]⟩
      simp [hAny]
  refine ⟨fun hC => ?_, fun hC => ?_⟩
  · exact Multimap.Retention.retention_preserves_protected _ recalls touches now variants
      (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant) hvMem hvNotRec (mkProt hC)
  · exact Multimap.Retention.fixpoint_preserves_protected _ recalls touches now variants
      (ociRetentionPolicy_monotone ociRet sizeOf isTrustedVariant) hvMem hvNotRec (mkProt hC)

/-- **Untrusted Corrupt Entries Cannot Freeze OCI GC
(`untrusted_corrupt_entry_cannot_freeze_oci_gc`):**
1. An unparseable variant `corrupt` (`parseOciVariant corrupt = none`) NEVER
   protects itself (`ociProtectedByLive isTrustedVariant live corrupt = false`).
2. An untrusted corrupt entry (`isTrustedVariant corrupt = false`,
   `parseOciVariant corrupt = none`) has ZERO effect on `ociProtectedByLive`
   for any variant `v` (`ociProtectedByLive isTrustedVariant (corrupt :: live) v =
   ociProtectedByLive isTrustedVariant live v`).
3. Once its idle TTL expires (`effectiveLastUsed + ttl ≤ now`), `corrupt` itself
   is evicted by BOTH `planCompactionRetention` and `planCompactionRetentionFixpoint`
   (it cannot self-pin or freeze OCI GC!). -/
theorem untrusted_corrupt_entry_cannot_freeze_oci_gc
    (ociRet : Multimap.Retention.NsRetention) (sizeOf : Variant → Nat)
    (isTrustedVariant : Variant → Bool)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant) {corrupt : Variant}
    (hCorruptNs : corrupt.ns = ociNamespace)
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
    simp [hCorruptNs, hCorrupt]
  have hInert : ∀ live v, ociProtectedByLive isTrustedVariant (corrupt :: live) v =
      ociProtectedByLive isTrustedVariant live v := by
    intro live v
    unfold ociProtectedByLive
    by_cases hVNs : v.ns = ociNamespace
    · simp only [hVNs, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
      cases parseOciVariant v with
      | none => rfl
      | some kind =>
        simp only [List.any_cons, hUntrusted, Bool.and_false, Bool.false_and, Bool.false_or]
        split
        · rfl
        · cases kind with
          | tag _ _ _ => rfl
          | blobTombstone _ => rfl
          | manifestTombstone _ _ => rfl
          | manifest _ _ _ => simp [hCorrupt]
          | referrer _ _ _ rv => cases rv <;> simp [hCorrupt]
          | blob _ _ => simp [hCorrupt]
    · simp [hVNs]
  refine ⟨hSelfFalse, hInert, ?_⟩
  intro ttl hTtl hExp
  have hSingle : corrupt ∉ (Multimap.Retention.planCompactionRetention
      (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
      recalls touches now variants).survivingVariants := by
    intro hcSurv
    unfold Multimap.Retention.planCompactionRetention at hcSurv
    dsimp only at hcSurv
    let pol := ociRetentionPolicy ociRet sizeOf isTrustedVariant
    let tMap := Multimap.Retention.mergeTouches touches
    let notRec := variants.filter fun u => !isRecalled recalls u
    let orderedNss := Multimap.Retention.sortNsByRank pol (Multimap.Retention.distinctNamespaces notRec)
    have hcNotRec : corrupt ∈ notRec :=
      Multimap.Retention.sweepNamespaces_subset pol tMap now orderedNss hcSurv
    have hNsIn : ociNamespace ∈ orderedNss :=
      Multimap.Retention.mem_sortNsByRank.mpr
        (Multimap.Retention.mem_distinctNamespaces.mpr ⟨corrupt, hcNotRec, hCorruptNs⟩)
    have hDrop : ∀ (nss : List Bytes) (live : List Variant),
        ociNamespace ∈ nss →
        corrupt ∉ Multimap.Retention.sweepNamespaces pol tMap now live nss := by
      intro nss
      induction nss with
      | nil => intro _ h; cases h
      | cons ns rest ih =>
        intro live hIn hcS
        rw [Multimap.Retention.sweepNamespaces] at hcS
        rcases List.mem_cons.mp hIn with rfl | hRest
        · have hStep := Multimap.Retention.sweepNamespaces_subset pol tMap now rest hcS
          unfold Multimap.Retention.sweepNamespace at hStep
          have hAfter := (List.mem_filter.mp hStep).1
          have hCond := (List.mem_filter.mp hAfter).2
          have hProtF : pol.protectedByLive live corrupt = false := hSelfFalse live
          have hTtlT : Multimap.Retention.ttlExpired pol tMap now corrupt = true := by
            unfold Multimap.Retention.ttlExpired
            simp [pol, ociRetentionPolicy, hCorruptNs, hTtl, hExp, tMap]
          simp [hCorruptNs, hProtF, hTtlT] at hCond
        · exact ih (Multimap.Retention.sweepNamespace pol tMap now live ns) hRest hcS
    exact hDrop orderedNss notRec hNsIn hcSurv
  refine ⟨hSingle, fun hcFix => hSingle (Multimap.Retention.fixpoint_subset_single_pass
    (ociRetentionPolicy ociRet sizeOf isTrustedVariant) recalls touches now variants hcFix)⟩

/-- **OCI Delete Tombstones Are Clean & Evictable (`oci_delete_tombstone_not_corrupt_and_evictable`):**
A WAL delete tombstone (`v.metadata = ociDeleteTombstoneMeta`) on a blob or
manifest key:
1. Parses cleanly via `parseOciVariant` (never `none`, so it NEVER trips
   `anyTrustedCorrupt` or freezes OCI compaction GC).
2. Is unprotected (`ociProtectedByLive isTrustedVariant live v = false`) whenever
   `live` contains no genuinely corrupt trusted OCI variants.
3. Is evicted by both `planCompactionRetention` and
   `planCompactionRetentionFixpoint` once its idle TTL expires (when all
   surviving trusted OCI variants in `variants` parse cleanly). -/
theorem oci_delete_tombstone_not_corrupt_and_evictable
    (ociRet : Multimap.Retention.NsRetention) (sizeOf : Variant → Nat)
    (isTrustedVariant : Variant → Bool := fun _ => true)
    (recalls : RecallSet) (touches : List Multimap.Retention.AccessTouch)
    (now : Nat) (variants : List Variant) {v : Variant}
    (hvNs : v.ns = ociNamespace)
    (hvMeta : v.metadata = ociDeleteTombstoneMeta)
    (hvKey : (∃ hash, OciKey.decode v.key = some (.blob hash)) ∨
             (∃ repo digest, OciKey.decode v.key = some (.manifest repo digest))) :
    (parseOciVariant v).isSome = true ∧
    (∀ live : List Variant,
      (∀ u ∈ live, u.ns = ociNamespace → isTrustedVariant u = true → (parseOciVariant u).isSome = true) →
      ociProtectedByLive isTrustedVariant live v = false) ∧
    (∀ ttl, ociRet.ttl = some ttl →
      Multimap.Retention.effectiveLastUsed (Multimap.Retention.mergeTouches touches) v + ttl ≤ now →
      (∀ u ∈ variants, u.ns = ociNamespace → isTrustedVariant u = true → (parseOciVariant u).isSome = true) →
      v ∉ (Multimap.Retention.planCompactionRetention
            (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
            recalls touches now variants).survivingVariants ∧
      v ∉ (Multimap.Retention.planCompactionRetentionFixpoint
            (ociRetentionPolicy ociRet sizeOf isTrustedVariant)
            recalls touches now variants).survivingVariants) := by
  have hParse : (∃ hash, parseOciVariant v = some (.blobTombstone hash)) ∨
      (∃ repo digest, parseOciVariant v = some (.manifestTombstone repo digest)) := by
    rcases hvKey with ⟨hash, hk⟩ | ⟨repo, digest, hk⟩
    · left; exact ⟨hash, by simp [parseOciVariant, hk, hvMeta]⟩
    · right; exact ⟨repo, digest, by simp [parseOciVariant, hk, hvMeta]⟩
  have hSome : (parseOciVariant v).isSome = true := by
    rcases hParse with ⟨_, h⟩ | ⟨_, _, h⟩ <;> simp [h]
  have hUnprot : ∀ live : List Variant,
      (∀ u ∈ live, u.ns = ociNamespace → isTrustedVariant u = true → (parseOciVariant u).isSome = true) →
      ociProtectedByLive isTrustedVariant live v = false := by
    intro live hClean
    unfold ociProtectedByLive
    simp only [hvNs, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
    have hNoCorrupt :
        (live.any fun u => u.ns == ociNamespace && isTrustedVariant u && (parseOciVariant u).isNone) = false := by
      cases hAny : live.any fun u => u.ns == ociNamespace && isTrustedVariant u && (parseOciVariant u).isNone with
      | false => rfl
      | true =>
        obtain ⟨u, huIn, huC⟩ := List.any_eq_true.mp hAny
        simp only [Bool.and_eq_true, beq_iff_eq] at huC
        have hS := hClean u huIn huC.1.1 huC.1.2
        cases hP : parseOciVariant u with
        | none => simp [hP] at hS
        | some _ => simp [hP] at huC
    rcases hParse with ⟨_, h⟩ | ⟨_, _, h⟩ <;> simp [h, hNoCorrupt]
  refine ⟨hSome, hUnprot, ?_⟩
  intro ttl hTtl hExp hAllClean
  have hSingle : v ∉ (Multimap.Retention.planCompactionRetention
      (ociRetentionPolicy ociRet sizeOf isTrustedVariant) recalls touches now variants).survivingVariants := by
    intro hvSurv
    unfold Multimap.Retention.planCompactionRetention at hvSurv
    dsimp only at hvSurv
    let pol := ociRetentionPolicy ociRet sizeOf isTrustedVariant
    let tMap := Multimap.Retention.mergeTouches touches
    let notRec := variants.filter fun u => !isRecalled recalls u
    let orderedNss := Multimap.Retention.sortNsByRank pol (Multimap.Retention.distinctNamespaces notRec)
    have hCleanNotRec : ∀ u ∈ notRec, u.ns = ociNamespace → isTrustedVariant u = true →
        (parseOciVariant u).isSome = true :=
      fun u hu => hAllClean u (List.mem_filter.mp hu).1
    have hvNotRec : v ∈ notRec :=
      Multimap.Retention.sweepNamespaces_subset pol tMap now orderedNss hvSurv
    have hNsIn : ociNamespace ∈ orderedNss :=
      Multimap.Retention.mem_sortNsByRank.mpr
        (Multimap.Retention.mem_distinctNamespaces.mpr ⟨v, hvNotRec, hvNs⟩)
    have hEvictSweep : ∀ (nss : List Bytes) (live : List Variant),
        ociNamespace ∈ nss →
        (∀ u ∈ live, u.ns = ociNamespace → isTrustedVariant u = true → (parseOciVariant u).isSome = true) →
        v ∉ Multimap.Retention.sweepNamespaces pol tMap now live nss := by
      intro nss
      induction nss with
      | nil => intro _ h; cases h
      | cons ns rest ih =>
        intro live hIn hCl hvS
        rw [Multimap.Retention.sweepNamespaces] at hvS
        rcases List.mem_cons.mp hIn with rfl | hInRest
        · have hvAfterStep : v ∈ Multimap.Retention.sweepNamespace pol tMap now live ociNamespace :=
            Multimap.Retention.sweepNamespaces_subset pol tMap now rest hvS
          unfold Multimap.Retention.sweepNamespace at hvAfterStep
          have hvAfterTtl := (List.mem_filter.mp hvAfterStep).1
          have hCond := (List.mem_filter.mp hvAfterTtl).2
          have hProtF : pol.protectedByLive live v = false := hUnprot live hCl
          have hTtlT : Multimap.Retention.ttlExpired pol tMap now v = true := by
            unfold Multimap.Retention.ttlExpired
            simp [pol, ociRetentionPolicy, hvNs, hTtl, hExp, tMap]
          simp [hvNs, hProtF, hTtlT] at hCond
        · exact ih (Multimap.Retention.sweepNamespace pol tMap now live ns) hInRest
            (fun u hu => hCl u (Multimap.Retention.sweepNamespace_subset pol tMap now live ns hu)) hvS
    exact hEvictSweep orderedNss notRec hNsIn hCleanNotRec hvSurv
  refine ⟨hSingle, ?_⟩
  intro hvFix
  have hSub := Multimap.Retention.fixpoint_subset_single_pass
    (ociRetentionPolicy ociRet sizeOf isTrustedVariant) recalls touches now variants hvFix
  exact hSingle hSub

end Terrane.Cache.Oci
