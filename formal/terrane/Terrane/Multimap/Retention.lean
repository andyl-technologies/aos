import Terrane.Multimap.Manifest
import Terrane.Provenance.Recall
import Terrane.Provenance.Router

/-!
# Compaction-Driven Retention: TTL, Lock-Free LRU Touches, and Dependency-Ranked Quota Eviction

`Terrane.Multimap.Retention` is the single unified retention engine executed by
`terrane-compact` across ALL namespaces stored in the L1 Prolly multimap (Git
refs, Nix binary cache, REAPI CAS/AC, OCI manifests/blobs, GitHub Actions
caches, and future surfaces):

* **Lock-free LRU access touches (`ns = "access"`):**
  Gateways record read hits by appending immutable `AccessTouch` WAL entries
  under `ns = "access"` with zero compare-and-swap contention. Compaction folds
  all touch batches with `max` (`mergeTouches`), which is associative,
  commutative, and idempotent. Dropping any subset of touch batches can ONLY
  decrease or preserve `effectiveLastUsed` (`lost_touch_safe`) — never keeping
  an entry longer and never corrupting data.
* **Per-namespace TTL & dependency-ranked LRU quota eviction (`RetentionPolicy`):**
  Each namespace specifies an optional `ttl` and optional `quotaBytes`, plus a
  dependency protection predicate `protectedByLive` (e.g., CAS blobs referenced
  by live ActionResults, or OCI manifests/blobs referenced by live tags/indexes/
  referrers).
* **Deterministic compaction pass (`planCompactionRetention`):**
  1. Drops ALL recalled variants unconditionally (`retention_drops_all_recalled`).
  2. Drops unprotected TTL-expired variants (using `effectiveLastUsed` so
     recent `ns = "access"` touches extend lifetime past `attestedAt + ttl`).
  3. Within each over-quota namespace, sorts unprotected survivors ascending by
     `(effectiveLastUsed, variantId)` (true LRU) and evicts oldest first until
     `totalBytes ≤ quotaBytes` or only protected variants remain
     (`retention_lru_order`, `retention_respects_quota`,
     `retention_preserves_protected`).
  4. Prunes orphaned `ns = "access"` touch records whose target variant did not
     survive (`retention_prunes_orphan_touches`).
-/

namespace Terrane.Multimap.Retention

open Terrane.Ident (ascii hexEncode)
open Terrane.Provenance (Variant RecallSet isRecalled)

/-! ## Lock-Free LRU Access Touches (`ns = "access"`) -/

/-- Dedicated multimap namespace storing lock-free LRU access-touch records. -/
def accessNamespace : Bytes := ascii "access"

/-- `accessNamespace` is a valid catalog namespace (`validCatalogNamespace`). -/
theorem accessNamespace_valid : Wal.validCatalogNamespace accessNamespace = true := by decide

/-- One lock-free access touch recorded by a read gateway when serving a variant. -/
structure AccessTouch where
  /-- Namespace of the accessed variant. -/
  targetNs : Bytes
  /-- Key of the accessed variant within `targetNs`. -/
  targetKey : Bytes
  /-- 32-byte `variantId` of the accessed variant. -/
  targetVariantId : Digest
  /-- Server timestamp (`store_now`) of the read hit. -/
  lastUsed : Nat
  deriving DecidableEq, Repr

/-- Whether an `AccessTouch` is canonically well-formed for wire encoding and
multimap indexing. -/
def AccessTouch.wellFormed (t : AccessTouch) : Bool :=
  Wal.validCatalogNamespace t.targetNs &&
    !t.targetKey.contains 0x00 &&
    (t.targetVariantId.bytes.length == 32) &&
    decide (t.lastUsed < Cbor.limit)

/-- Deterministic 64-byte ASCII hex multimap key inside `ns = "access"` for an
`AccessTouch`, guaranteed `0x00`-free and collision-resistant via canonical CBOR
preimage hashing. -/
def accessTouchKey (t : AccessTouch) : Bytes :=
  hexEncode (Blake3.hash256 (Cbor.encode (.array [
    .bytes t.targetNs, .bytes t.targetKey, .bytes t.targetVariantId.bytes
  ])))

/-- Canonical CBOR `Format.Layout` for `AccessTouch`:
`[targetNs, targetKey, targetVariantId, lastUsed]`. -/
def accessTouchLayout : Format.Layout AccessTouch where
  toValue t := .array [
    .bytes t.targetNs,
    .bytes t.targetKey,
    Format.digestValue t.targetVariantId,
    .uint t.lastUsed
  ]
  fromValue
    | .array [.bytes ns, .bytes key, vidV, .uint ts] =>
      (Format.readDigest vidV).bind fun vid =>
        let t : AccessTouch := ⟨ns, key, vid, ts⟩
        if t.wellFormed then some t else none
    | _ => none

theorem accessTouchLayout_exact : accessTouchLayout.Exact := by
  intro v t read
  simp only [accessTouchLayout] at read ⊢
  split at read
  · simp only [Option.bind_eq_some_iff] at read
    obtain ⟨vid, hVid, hIf⟩ := read
    split at hIf
    · cases hIf
      simp [Format.digestValue_of_readDigest hVid]
    · cases hIf
  · cases read

/-- Encodes an `AccessTouch` to canonical CBOR bytes. -/
def encodeAccessTouch (t : AccessTouch) : Bytes := accessTouchLayout.encode t

/-- Decodes an `AccessTouch` from canonical CBOR bytes. -/
def decodeAccessTouch (bs : Bytes) : Option AccessTouch := accessTouchLayout.decode bs

theorem decodeAccessTouch_eq_some_iff (bs : Bytes) (t : AccessTouch) :
    decodeAccessTouch bs = some t ↔ accessTouchLayout.Valid t ∧ encodeAccessTouch t = bs :=
  Format.Layout.decode_eq_some_iff accessTouchLayout_exact bs t

/-- Matches whether `t` targets `(ns, key, variantId)`. -/
def AccessTouch.matchesTarget (t : AccessTouch) (target : Bytes × Bytes × Digest) : Bool :=
  (t.targetNs == target.1) && (t.targetKey == target.2.1) && (t.targetVariantId == target.2.2)

/-- Folds a list of `AccessTouch` records into a per-target `lastUsed` map by
taking `max` across all matching touches (`0` if untouched). Because `Nat.max`
is associative, commutative, and idempotent, touch batches from concurrent
gateways merge without coordination or CAS conflicts. -/
def mergeTouches (touches : List AccessTouch) (target : Bytes × Bytes × Digest) : Nat :=
  match touches with
  | [] => 0
  | t :: rest =>
    let tail := mergeTouches rest target
    if t.matchesTarget target then max t.lastUsed tail else tail

/-- `mergeTouches` distributes over list concatenation as `max` (hence
associative, commutative, and idempotent across concurrent gateway batches). -/
theorem mergeTouches_append (a b : List AccessTouch) (target : Bytes × Bytes × Digest) :
    mergeTouches (a ++ b) target = max (mergeTouches a target) (mergeTouches b target) := by
  induction a with
  | nil => simp [mergeTouches]
  | cons t ts ih =>
    simp only [List.cons_append, mergeTouches, ih]
    split
    · exact (Nat.max_assoc _ _ _).symm
    · rfl

/-- Dropping any subset of `AccessTouch` batches can ONLY decrease or preserve
`mergeTouches`. -/
theorem mergeTouches_mono {kept all : List AccessTouch}
    (hSub : ∀ t ∈ kept, t ∈ all) (target : Bytes × Bytes × Digest) :
    mergeTouches kept target ≤ mergeTouches all target := by
  have hMemLe : ∀ (xs : List AccessTouch) (t : AccessTouch),
      t ∈ xs → t.matchesTarget target = true → t.lastUsed ≤ mergeTouches xs target := by
    intro xs t ht hMatch
    induction xs with
    | nil => cases ht
    | cons x rest ih =>
      simp only [mergeTouches]
      rcases List.mem_cons.mp ht with rfl | hTl
      · simp [hMatch, Nat.le_max_left]
      · have hR := ih hTl
        split
        · exact Nat.le_trans hR (Nat.le_max_right _ _)
        · exact hR
  induction kept with
  | nil => simp [mergeTouches]
  | cons x rest ih =>
    simp only [mergeTouches]
    have hRest : mergeTouches rest target ≤ mergeTouches all target :=
      ih fun t ht => hSub t (List.mem_cons_of_mem _ ht)
    split
    · rename_i hM
      have hX := hMemLe all x (hSub x List.mem_cons_self) hM
      omega
    · exact hRest

/-- Effective last-used timestamp of a variant: the later of its attestation
time and the maximum merged `ns = "access"` touch timestamp. -/
def effectiveLastUsed (touches : (Bytes × Bytes × Digest) → Nat) (v : Variant) : Nat :=
  max v.attestedAt (touches (v.ns, v.key, v.variantId))

/-- **Lost-Touch Safety (`lost_touch_safe`):**
Dropping ANY subset of `AccessTouch` batches (e.g., gateway crash before WAL
flush) can ONLY decrease or preserve `effectiveLastUsed` — it can never extend
retention past policy bounds and never corrupts catalog data. -/
theorem lost_touch_safe {kept all : List AccessTouch}
    (hSub : ∀ t ∈ kept, t ∈ all) (v : Variant) :
    effectiveLastUsed (mergeTouches kept) v ≤ effectiveLastUsed (mergeTouches all) v := by
  unfold effectiveLastUsed
  have hM := mergeTouches_mono hSub (v.ns, v.key, v.variantId)
  omega

/-- Decodes and authenticates one `ns = "access"` touch variant `(v, serverCreatedAt)`:
1. Requires `v.ns = "access"`, `v.kind = .live`, `!isRecalled recalls v` (recalled
   or tombstoned touch variants can never pin targets), and `trustedTouchWriter v = true`
   so untrusted writers cannot pin arbitrary targets via forged access touches.
2. Decodes canonical CBOR `AccessTouch` from `v.metadata`.
3. Clamps `lastUsed` to `min t.lastUsed serverCreatedAt` so future-dated touch
   timestamps can never extend retention past server time. -/
def decodeTrustedAccessTouch (trustedTouchWriter : Variant → Bool)
    (recalls : RecallSet) (v : Variant) (serverCreatedAt : Nat) : Option AccessTouch :=
  if v.ns != accessNamespace || v.kind != .live || isRecalled recalls v || !trustedTouchWriter v then
    none
  else
    (decodeAccessTouch v.metadata).map fun t =>
      { t with lastUsed := min t.lastUsed serverCreatedAt }

/-- Extracts all authenticated, non-recalled, server-clamped `AccessTouch` records
from a list of `(variant, serverCreatedAt)` pairs. -/
def extractAccessTouches (trustedTouchWriter : Variant → Bool)
    (recalls : RecallSet) (touchVariants : List (Variant × Nat)) : List AccessTouch :=
  touchVariants.filterMap fun (v, serverCreatedAt) =>
    decodeTrustedAccessTouch trustedTouchWriter recalls v serverCreatedAt

/-- **Untrusted Access Touches Cannot Pin (`untrusted_access_touch_cannot_pin`):**
Appending any list of `(v, serverCreatedAt)` touch variants from untrusted
writers (`trustedTouchWriter v = false`) leaves `extractAccessTouches`,
`mergeTouches`, and `effectiveLastUsed` completely unchanged! -/
theorem untrusted_access_touch_cannot_pin (trustedTouchWriter : Variant → Bool)
    (recalls : RecallSet) (trusted untrusted : List (Variant × Nat))
    (hUntrusted : ∀ p ∈ untrusted, trustedTouchWriter p.1 = false) :
    extractAccessTouches trustedTouchWriter recalls (trusted ++ untrusted) =
      extractAccessTouches trustedTouchWriter recalls trusted ∧
    (∀ target,
      mergeTouches (extractAccessTouches trustedTouchWriter recalls (trusted ++ untrusted)) target =
        mergeTouches (extractAccessTouches trustedTouchWriter recalls trusted) target) ∧
    (∀ v,
      effectiveLastUsed
          (mergeTouches (extractAccessTouches trustedTouchWriter recalls (trusted ++ untrusted))) v =
        effectiveLastUsed
          (mergeTouches (extractAccessTouches trustedTouchWriter recalls trusted)) v) := by
  have hDrop : extractAccessTouches trustedTouchWriter recalls untrusted = [] := by
    unfold extractAccessTouches
    induction untrusted with
    | nil => rfl
    | cons p rest ih =>
      have hF := hUntrusted p List.mem_cons_self
      have hNone : decodeTrustedAccessTouch trustedTouchWriter recalls p.1 p.2 = none := by
        simp [decodeTrustedAccessTouch, hF]
      simp only [List.filterMap_cons, hNone]
      exact ih fun q hq => hUntrusted q (List.mem_cons_of_mem _ hq)
  have hEq : extractAccessTouches trustedTouchWriter recalls (trusted ++ untrusted) =
      extractAccessTouches trustedTouchWriter recalls trusted := by
    unfold extractAccessTouches at hDrop ⊢
    rw [List.filterMap_append, hDrop, List.append_nil]
  exact ⟨hEq, fun target => by rw [hEq], fun v => by rw [hEq]⟩

/-- **Recalled Access Touches Cannot Pin (`recalled_access_touch_cannot_pin`):**
Appending any list of recalled `(v, serverCreatedAt)` touch variants
(`isRecalled recalls v = true`) leaves `extractAccessTouches`, `mergeTouches`,
and `effectiveLastUsed` completely unchanged! -/
theorem recalled_access_touch_cannot_pin (trustedTouchWriter : Variant → Bool)
    (recalls : RecallSet) (clean recalled : List (Variant × Nat))
    (hRecalled : ∀ p ∈ recalled, isRecalled recalls p.1 = true) :
    extractAccessTouches trustedTouchWriter recalls (clean ++ recalled) =
      extractAccessTouches trustedTouchWriter recalls clean ∧
    (∀ target,
      mergeTouches (extractAccessTouches trustedTouchWriter recalls (clean ++ recalled)) target =
        mergeTouches (extractAccessTouches trustedTouchWriter recalls clean) target) := by
  have hDrop : extractAccessTouches trustedTouchWriter recalls recalled = [] := by
    unfold extractAccessTouches
    induction recalled with
    | nil => rfl
    | cons p rest ih =>
      have hR := hRecalled p List.mem_cons_self
      have hNone : decodeTrustedAccessTouch trustedTouchWriter recalls p.1 p.2 = none := by
        simp [decodeTrustedAccessTouch, hR]
      simp only [List.filterMap_cons, hNone]
      exact ih fun q hq => hRecalled q (List.mem_cons_of_mem _ hq)
  have hEq : extractAccessTouches trustedTouchWriter recalls (clean ++ recalled) =
      extractAccessTouches trustedTouchWriter recalls clean := by
    unfold extractAccessTouches at hDrop ⊢
    rw [List.filterMap_append, hDrop, List.append_nil]
  exact ⟨hEq, fun target => by rw [hEq]⟩

/-- **Future Access Touches Are Server-Clamped (`future_access_touch_clamped`):**
If every `(v, serverCreatedAt)` touch variant has `serverCreatedAt ≤ bound`,
then `mergeTouches (extractAccessTouches trustedTouchWriter recalls touchVariants) target ≤ bound`
regardless of arbitrarily large client-supplied `AccessTouch.lastUsed` values! -/
theorem future_access_touch_clamped (trustedTouchWriter : Variant → Bool)
    (recalls : RecallSet) (touchVariants : List (Variant × Nat)) (bound : Nat)
    (hBound : ∀ p ∈ touchVariants, p.2 ≤ bound) (target : Bytes × Bytes × Digest) :
    mergeTouches (extractAccessTouches trustedTouchWriter recalls touchVariants) target ≤ bound := by
  have hAllLe : ∀ t ∈ extractAccessTouches trustedTouchWriter recalls touchVariants, t.lastUsed ≤ bound := by
    intro t ht
    unfold extractAccessTouches at ht
    obtain ⟨⟨v, srvTs⟩, hIn, hDec⟩ := List.mem_filterMap.mp ht
    unfold decodeTrustedAccessTouch at hDec
    cases hCond : (v.ns != accessNamespace || v.kind != .live || isRecalled recalls v || !trustedTouchWriter v) with
    | true => simp [hCond] at hDec
    | false =>
      simp only [hCond, Bool.false_eq_true, ↓reduceIte] at hDec
      obtain ⟨raw, _, rfl⟩ := Option.map_eq_some_iff.mp hDec
      have hSrv := hBound (v, srvTs) hIn
      exact Nat.le_trans (Nat.min_le_right _ _) hSrv
  have hMergeLe : ∀ (ts : List AccessTouch), (∀ t ∈ ts, t.lastUsed ≤ bound) →
      mergeTouches ts target ≤ bound := by
    intro ts hTs
    induction ts with
    | nil => simp [mergeTouches]
    | cons x rest ih =>
      simp only [mergeTouches]
      have hR := ih fun t ht => hTs t (List.mem_cons_of_mem _ ht)
      split
      · have hX := hTs x List.mem_cons_self
        omega
      · exact hR
  exact hMergeLe _ hAllLe

/-! ## Per-Namespace Retention Policy & Dependency-Ranked LRU Eviction -/

/-- Per-namespace retention bounds: optional idle TTL and optional byte quota. -/
structure NsRetention where
  /-- Optional idle TTL (seconds since `effectiveLastUsed`). `none` disables TTL. -/
  ttl : Option Nat := none
  /-- Optional total byte quota for this namespace. `none` disables quota eviction. -/
  quotaBytes : Option Nat := none
  deriving DecidableEq, Repr

/-- Unified compaction-driven retention policy across all catalog namespaces. -/
structure RetentionPolicy where
  /-- Per-namespace TTL and byte-quota configuration. -/
  byNs : Bytes → NsRetention
  /-- Byte weight of one variant for quota accounting. -/
  sizeOf : Variant → Nat
  /-- Dependency protection predicate: `protectedByLive live v = true` when
  variant `v` is referenced by a surviving dependent in `live` (e.g., a CAS
  blob pinned by a live ActionResult or an OCI blob pinned by a live tag). -/
  protectedByLive : List Variant → Variant → Bool
  /-- Dependency-sweep rank per namespace: lower rank is swept first so that
  evicting a referrer (e.g. rank `0` for `reapi-ac` or OCI tags/indexes)
  immediately unprotects its dependencies (e.g. rank `1` for `reapi-cas` or
  OCI manifests, rank `2` for OCI blobs) within the same compaction pass. -/
  nsRank : Bytes → Nat := fun _ => 0
  /-- Authorization predicate for `ns = "access"` touch writers. Only variants
  satisfying `trustedTouchWriter v = true` may contribute LRU touches. -/
  trustedTouchWriter : Variant → Bool := fun _ => true
  /-- Per-variant eviction priority within a namespace: strictly lower priority
  variants (e.g. PR/untrusted caches) are evicted under quota BEFORE higher
  priority variants (e.g. baseline branch caches), then oldest
  `effectiveLastUsed` first within each priority tier. -/
  evictionPriority : Variant → Nat := fun _ => 0

/-- Default TTL-only retention policy matching `CatalogTiming.variantTtl`
(with no byte quota and no cross-variant protection). -/
def ttlOnlyPolicy (variantTtl : Nat) : RetentionPolicy where
  byNs := fun _ => { ttl := some variantTtl, quotaBytes := none }
  sizeOf := fun _ => 0
  protectedByLive := fun _ _ => false
  nsRank := fun _ => 0

/-- Whether variant `v` has exceeded its namespace's idle TTL at server time
`now`, accounting for `ns = "access"` LRU touches via `effectiveLastUsed`. -/
def ttlExpired (pol : RetentionPolicy) (touches : (Bytes × Bytes × Digest) → Nat)
    (now : Nat) (v : Variant) : Bool :=
  match (pol.byNs v.ns).ttl with
  | none => false
  | some ttl => decide (effectiveLastUsed touches v + ttl ≤ now)

/-- Priority-first LRU ordering on variants:
1. Strictly lower `priority` is evicted first (e.g. PR/untrusted caches before
   baseline branch caches),
2. Within the same priority tier, strictly older `effectiveLastUsed` is evicted
   first (true LRU),
3. Tie-break on lexicographically smaller `variantId.bytes`. -/
def evictLt (priority : Variant → Nat) (touches : (Bytes × Bytes × Digest) → Nat)
    (a b : Variant) : Bool :=
  decide (priority a < priority b) ||
    ((priority a == priority b) &&
      (decide (effectiveLastUsed touches a < effectiveLastUsed touches b) ||
        ((effectiveLastUsed touches a == effectiveLastUsed touches b) &&
          decide (a.variantId.bytes < b.variantId.bytes))))

/-- Inserts `v` into a list sorted ascending by `evictLt priority touches`. -/
def insertByEvict (priority : Variant → Nat) (touches : (Bytes × Bytes × Digest) → Nat)
    (v : Variant) : List Variant → List Variant
  | [] => [v]
  | hd :: tl =>
    if evictLt priority touches v hd then v :: hd :: tl
    else hd :: insertByEvict priority touches v tl

/-- Sorts variants ascending by `(priority, effectiveLastUsed, variantId)`
(lowest priority & oldest first). -/
def sortByEvict (priority : Variant → Nat) (touches : (Bytes × Bytes × Digest) → Nat) :
    List Variant → List Variant
  | [] => []
  | v :: rest => insertByEvict priority touches v (sortByEvict priority touches rest)

/-- Strict total LRU ordering on variants: ascending `effectiveLastUsed`, with
tie-break on `variantId.bytes` (oldest / least recently used first). -/
def lruLt (touches : (Bytes × Bytes × Digest) → Nat) (a b : Variant) : Bool :=
  evictLt (fun _ => 0) touches a b

/-- Inserts `v` into a list sorted ascending by `lruLt touches`. -/
def insertByLru (touches : (Bytes × Bytes × Digest) → Nat) (v : Variant) :
    List Variant → List Variant :=
  insertByEvict (fun _ => 0) touches v

/-- Sorts variants ascending by `(effectiveLastUsed, variantId)` (oldest first). -/
def sortByLru (touches : (Bytes × Bytes × Digest) → Nat) : List Variant → List Variant :=
  sortByEvict (fun _ => 0) touches

/-- Priority-first weak order corresponding to `evictLt`. -/
def evictLe (priority : Variant → Nat) (touches : (Bytes × Bytes × Digest) → Nat)
    (a b : Variant) : Prop :=
  priority a < priority b ∨
    (priority a = priority b ∧ effectiveLastUsed touches a ≤ effectiveLastUsed touches b)

private theorem evictLe_trans {priority : Variant → Nat} {touches : (Bytes × Bytes × Digest) → Nat}
    {a b c : Variant} (hab : evictLe priority touches a b) (hbc : evictLe priority touches b c) :
    evictLe priority touches a c := by
  rcases hab with h1 | ⟨e1, l1⟩ <;> rcases hbc with h2 | ⟨e2, l2⟩
  · exact .inl (Nat.lt_trans h1 h2)
  · exact .inl (e2 ▸ h1)
  · exact .inl (e1 ▸ h2)
  · exact .inr ⟨e1.trans e2, Nat.le_trans l1 l2⟩

private theorem evictLe_of_not_lt {priority : Variant → Nat}
    {touches : (Bytes × Bytes × Digest) → Nat} {a b : Variant}
    (h : evictLt priority touches b a = false) :
    evictLe priority touches a b := by
  simp only [evictLt, Bool.or_eq_false_iff, Bool.and_eq_false_iff, decide_eq_false_iff_not,
    beq_eq_false_iff_ne] at h
  rcases h with ⟨hNotGt, hRest⟩
  by_cases hEq : priority a = priority b
  · refine .inr ⟨hEq, ?_⟩
    rcases hRest with hNe | ⟨hNotLruGt, _⟩
    · exact absurd hEq.symm hNe
    · omega
  · exact .inl (by omega)

private theorem evictLe_of_lt {priority : Variant → Nat}
    {touches : (Bytes × Bytes × Digest) → Nat} {a b : Variant}
    (h : evictLt priority touches a b = true) :
    evictLe priority touches a b := by
  simp only [evictLt, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
  rcases h with hLt | ⟨hEq, hLruLt | ⟨hLruEq, _⟩⟩
  · exact .inl hLt
  · exact .inr ⟨hEq, by omega⟩
  · exact .inr ⟨hEq, by omega⟩

private theorem mem_insertByEvict {priority : Variant → Nat}
    {touches : (Bytes × Bytes × Digest) → Nat} {x v : Variant} {xs : List Variant} :
    x ∈ insertByEvict priority touches v xs ↔ x = v ∨ x ∈ xs := by
  induction xs with
  | nil => simp [insertByEvict]
  | cons hd tl ih =>
    unfold insertByEvict
    split
    · simp
    · simp only [List.mem_cons, ih]
      constructor
      · rintro (rfl | rfl | h); exact .inr (.inl rfl); exact .inl rfl; exact .inr (.inr h)
      · rintro (rfl | rfl | h); exact .inr (.inl rfl); exact .inl rfl; exact .inr (.inr h)

theorem mem_sortByEvict {priority : Variant → Nat}
    {touches : (Bytes × Bytes × Digest) → Nat} {x : Variant} {xs : List Variant} :
    x ∈ sortByEvict priority touches xs ↔ x ∈ xs := by
  induction xs with
  | nil => simp [sortByEvict]
  | cons v rest ih => simp [sortByEvict, mem_insertByEvict, ih]

theorem mem_sortByLru {touches : (Bytes × Bytes × Digest) → Nat} {x : Variant} {xs : List Variant} :
    x ∈ sortByLru touches xs ↔ x ∈ xs :=
  mem_sortByEvict

private theorem pairwise_insertByEvict {priority : Variant → Nat}
    {touches : (Bytes × Bytes × Digest) → Nat} {v : Variant} {xs : List Variant}
    (hP : List.Pairwise (evictLe priority touches) xs) :
    List.Pairwise (evictLe priority touches) (insertByEvict priority touches v xs) := by
  induction xs with
  | nil => simp [insertByEvict]
  | cons hd tl ih =>
    have ⟨hHd, hTl⟩ := List.pairwise_cons.mp hP
    unfold insertByEvict
    cases hLt : evictLt priority touches v hd
    · simp only [Bool.false_eq_true, ↓reduceIte]
      refine List.pairwise_cons.mpr ⟨fun y hy => ?_, ih hTl⟩
      rcases mem_insertByEvict.mp hy with rfl | hInTl
      · exact evictLe_of_not_lt hLt
      · exact hHd y hInTl
    · simp only [↓reduceIte]
      refine List.pairwise_cons.mpr ⟨fun y hy => ?_, hP⟩
      rcases List.mem_cons.mp hy with rfl | hInTl
      · exact evictLe_of_lt hLt
      · exact evictLe_trans (evictLe_of_lt hLt) (hHd y hInTl)

/-- `sortByEvict` produces a list monotonically non-decreasing in
`(priority, effectiveLastUsed)`. -/
theorem sortByEvict_pairwise (priority : Variant → Nat)
    (touches : (Bytes × Bytes × Digest) → Nat) (xs : List Variant) :
    List.Pairwise (evictLe priority touches) (sortByEvict priority touches xs) := by
  induction xs with
  | nil => simp [sortByEvict]
  | cons v rest ih => exact pairwise_insertByEvict ih

/-- `sortByLru` produces a list monotonically non-decreasing in `effectiveLastUsed`. -/
theorem sortByLru_pairwise_le (touches : (Bytes × Bytes × Digest) → Nat) (xs : List Variant) :
    List.Pairwise (fun a b => effectiveLastUsed touches a ≤ effectiveLastUsed touches b)
      (sortByLru touches xs) := by
  have hP := sortByEvict_pairwise (fun _ => 0) touches xs
  exact hP.imp fun h => by
    rcases h with hLt | ⟨_, hLe⟩
    · dsimp only at hLt; omega
    · exact hLe

/-- Total byte weight of a list of variants under `sizeOf`. -/
def totalBytes (sizeOf : Variant → Nat) : List Variant → Nat
  | [] => 0
  | v :: rest => sizeOf v + totalBytes sizeOf rest

theorem totalBytes_append (sizeOf : Variant → Nat) (a b : List Variant) :
    totalBytes sizeOf (a ++ b) = totalBytes sizeOf a + totalBytes sizeOf b := by
  induction a with
  | nil => simp [totalBytes]
  | cons x xs ih => simp [totalBytes, ih, Nat.add_assoc]

private theorem totalBytes_sublist_le (sizeOf : Variant → Nat) :
    ∀ {a b : List Variant}, a.Sublist b → totalBytes sizeOf a ≤ totalBytes sizeOf b
  | _, _, .slnil => Nat.le_refl 0
  | _, _, .cons _ h => by simp only [totalBytes]; have := totalBytes_sublist_le sizeOf h; omega
  | _, _, .cons_cons _ h => by simp only [totalBytes]; have := totalBytes_sublist_le sizeOf h; omega

private theorem totalBytes_filter_insertByEvict (sizeOf : Variant → Nat)
    (priority : Variant → Nat) (touches : (Bytes × Bytes × Digest) → Nat)
    (pred : Variant → Bool) (v : Variant) (xs : List Variant) :
    totalBytes sizeOf ((insertByEvict priority touches v xs).filter pred) =
      (if pred v then sizeOf v else 0) + totalBytes sizeOf (xs.filter pred) := by
  induction xs with
  | nil =>
    cases hP : pred v <;> simp [insertByEvict, hP, totalBytes]
  | cons hd tl ih =>
    unfold insertByEvict
    split
    · cases hP : pred v <;> cases hH : pred hd <;> simp [hP, hH, totalBytes] <;> omega
    · cases hP : pred v <;> cases hH : pred hd <;> simp [hP, hH, totalBytes, ih] <;> omega

private theorem totalBytes_filter_sortByEvict (sizeOf : Variant → Nat)
    (priority : Variant → Nat) (touches : (Bytes × Bytes × Digest) → Nat)
    (pred : Variant → Bool) (xs : List Variant) :
    totalBytes sizeOf ((sortByEvict priority touches xs).filter pred) =
      totalBytes sizeOf (xs.filter pred) := by
  induction xs with
  | nil => rfl
  | cons v rest ih =>
    simp only [sortByEvict, totalBytes_filter_insertByEvict, ih, List.filter_cons]
    cases pred v <;> simp [totalBytes]

private theorem totalBytes_insertByEvict (sizeOf : Variant → Nat)
    (priority : Variant → Nat) (touches : (Bytes × Bytes × Digest) → Nat)
    (v : Variant) (xs : List Variant) :
    totalBytes sizeOf (insertByEvict priority touches v xs) = sizeOf v + totalBytes sizeOf xs := by
  induction xs with
  | nil => simp [insertByEvict, totalBytes]
  | cons hd tl ih =>
    unfold insertByEvict
    split
    · simp [totalBytes]
    · simp [totalBytes, ih]; omega

theorem totalBytes_sortByLru (sizeOf : Variant → Nat)
    (touches : (Bytes × Bytes × Digest) → Nat) (xs : List Variant) :
    totalBytes sizeOf (sortByLru touches xs) = totalBytes sizeOf xs := by
  unfold sortByLru
  induction xs with
  | nil => rfl
  | cons v rest ih => simp [sortByEvict, totalBytes_insertByEvict, totalBytes, ih]

/-- Walks a priority-LRU-sorted list of unprotected candidates (lowest priority &
oldest first), evicting a prefix until `protectedBytes + totalBytes sizeOf remaining ≤ quota`.
Returns `(evictedPrefix, keptSuffix)`. -/
def dropOldestUntilQuota (sizeOf : Variant → Nat) (quota protectedBytes : Nat) :
    List Variant → List Variant × List Variant
  | [] => ([], [])
  | v :: rest =>
    if protectedBytes + totalBytes sizeOf (v :: rest) ≤ quota then
      ([], v :: rest)
    else
      let (ev, kept) := dropOldestUntilQuota sizeOf quota protectedBytes rest
      (v :: ev, kept)

theorem dropOldestUntilQuota_append (sizeOf : Variant → Nat) (quota protectedBytes : Nat)
    (xs : List Variant) :
    (dropOldestUntilQuota sizeOf quota protectedBytes xs).1 ++
      (dropOldestUntilQuota sizeOf quota protectedBytes xs).2 = xs := by
  induction xs with
  | nil => rfl
  | cons v rest ih =>
    unfold dropOldestUntilQuota
    split
    · rfl
    · simp [ih]

theorem dropOldestUntilQuota_respects_quota (sizeOf : Variant → Nat) (quota protectedBytes : Nat)
    (hProtLe : protectedBytes ≤ quota) (xs : List Variant) :
    protectedBytes + totalBytes sizeOf (dropOldestUntilQuota sizeOf quota protectedBytes xs).2 ≤ quota := by
  induction xs with
  | nil => simpa [dropOldestUntilQuota, totalBytes] using hProtLe
  | cons v rest ih =>
    unfold dropOldestUntilQuota
    split
    · assumption
    · exact ih

private theorem dropOldestUntilQuota_not_mem_high_priority
    (sizeOf : Variant → Nat) (priority : Variant → Nat) (quota protBytes p : Nat) :
    ∀ {xs : List Variant},
      List.Pairwise (fun a b => priority a ≤ priority b) xs →
      protBytes + totalBytes sizeOf (xs.filter fun u => decide (p ≤ priority u)) ≤ quota →
      ∀ v, p ≤ priority v → v ∉ (dropOldestUntilQuota sizeOf quota protBytes xs).1
  | [], _, _, _, _ => by simp [dropOldestUntilQuota]
  | hd :: tl, hP, hBound, v, hPv => by
    have ⟨hHdTl, hPTl⟩ := List.pairwise_cons.mp hP
    unfold dropOldestUntilQuota
    split
    · simp
    · rename_i hGt
      simp only [List.mem_cons, not_or]
      constructor
      · intro rfl
        have hAllHigh : (v :: tl).filter (fun u => decide (p ≤ priority u)) = v :: tl := by
          apply List.filter_eq_self.mpr
          intro u hu
          simp only [decide_eq_true_eq]
          rcases List.mem_cons.mp hu with rfl | hInTl
          · exact hPv
          · exact Nat.le_trans hPv (hHdTl u hInTl)
        rw [hAllHigh] at hBound
        exact hGt hBound
      · have hBoundTl : protBytes + totalBytes sizeOf (tl.filter fun u => decide (p ≤ priority u)) ≤ quota := by
          have hSub : (tl.filter fun u => decide (p ≤ priority u)).Sublist
              ((hd :: tl).filter fun u => decide (p ≤ priority u)) := by
            simp only [List.filter_cons]
            split
            · exact List.Sublist.cons _ (List.Sublist.refl _)
            · exact List.Sublist.refl _
          have hLe := totalBytes_sublist_le sizeOf hSub
          omega
        exact dropOldestUntilQuota_not_mem_high_priority sizeOf priority quota protBytes p hPTl hBoundTl v hPv

private theorem pairwise_append_cross {α : Type} {R : α → α → Prop} {a b : List α}
    (hP : List.Pairwise R (a ++ b)) : ∀ x ∈ a, ∀ y ∈ b, R x y := by
  induction a with
  | nil => intro x hx; cases hx
  | cons hd tl ih =>
    simp only [List.cons_append, List.pairwise_cons] at hP
    intro x hx y hy
    rcases List.mem_cons.mp hx with rfl | hInTl
    · exact hP.1 y (List.mem_append_right _ hy)
    · exact ih hP.2 x hInTl y hy

/-- Selects the exact priority-LRU victim list for namespace `ns` given the
non-recalled, post-TTL variants `liveInNs` in `ns` and full live set `allLive`:
never evicts variants where `pol.protectedByLive allLive v = true`, and evicts
lowest `pol.evictionPriority` (then oldest `effectiveLastUsed`) unprotected
variants first until `totalBytes ≤ quotaBytes`. -/
def selectQuotaVictims (pol : RetentionPolicy) (touches : (Bytes × Bytes × Digest) → Nat)
    (ns : Bytes) (liveInNs allLive : List Variant) : List Variant :=
  match (pol.byNs ns).quotaBytes with
  | none => []
  | some quota =>
    let prot := liveInNs.filter fun v => pol.protectedByLive allLive v
    let unprot := liveInNs.filter fun v => !pol.protectedByLive allLive v
    let sorted := sortByEvict pol.evictionPriority touches unprot
    (dropOldestUntilQuota pol.sizeOf quota (totalBytes pol.sizeOf prot) sorted).1

theorem selectQuotaVictims_subset_unprotected (pol : RetentionPolicy)
    (touches : (Bytes × Bytes × Digest) → Nat) (ns : Bytes) (liveInNs allLive : List Variant)
    {v : Variant} (hv : v ∈ selectQuotaVictims pol touches ns liveInNs allLive) :
    v ∈ liveInNs ∧ pol.protectedByLive allLive v = false := by
  unfold selectQuotaVictims at hv
  cases hQ : (pol.byNs ns).quotaBytes with
  | none => rw [hQ] at hv; cases hv
  | some quota =>
    rw [hQ] at hv
    dsimp only at hv
    have hInSorted :
        v ∈ sortByEvict pol.evictionPriority touches (liveInNs.filter fun v => !pol.protectedByLive allLive v) := by
      have hApp := dropOldestUntilQuota_append pol.sizeOf quota
        (totalBytes pol.sizeOf (liveInNs.filter fun v => pol.protectedByLive allLive v))
        (sortByEvict pol.evictionPriority touches (liveInNs.filter fun v => !pol.protectedByLive allLive v))
      rw [← hApp]
      exact List.mem_append_left _ hv
    have hInFilt := mem_sortByEvict.mp hInSorted
    obtain ⟨hMem, hNotProt⟩ := List.mem_filter.mp hInFilt
    simp only [Bool.not_eq_true'] at hNotProt
    exact ⟨hMem, hNotProt⟩

/-- **High-Priority Quota Protection (`selectQuotaVictims_preserves_high_priority`):**
If the total bytes of protected variants plus all unprotected variants with
`pol.evictionPriority u ≥ p` fit within `quota`, then NO variant `v` with
`pol.evictionPriority v ≥ p` is EVER evicted by `selectQuotaVictims` — regardless
of how many lower-priority variants flood the namespace with arbitrarily newer
timestamps! -/
theorem selectQuotaVictims_preserves_high_priority (pol : RetentionPolicy)
    (touches : (Bytes × Bytes × Digest) → Nat) (ns : Bytes)
    (liveInNs allLive : List Variant) (quota p : Nat)
    (hQuota : (pol.byNs ns).quotaBytes = some quota)
    (hFit :
      let prot := liveInNs.filter fun u => pol.protectedByLive allLive u
      let unprot := liveInNs.filter fun u => !pol.protectedByLive allLive u
      let highPrio := unprot.filter fun u => decide (p ≤ pol.evictionPriority u)
      totalBytes pol.sizeOf prot + totalBytes pol.sizeOf highPrio ≤ quota)
    {v : Variant} (hPv : p ≤ pol.evictionPriority v) :
    v ∉ selectQuotaVictims pol touches ns liveInNs allLive := by
  unfold selectQuotaVictims
  rw [hQuota]
  dsimp only
  let prot := liveInNs.filter fun u => pol.protectedByLive allLive u
  let unprot := liveInNs.filter fun u => !pol.protectedByLive allLive u
  let sorted := sortByEvict pol.evictionPriority touches unprot
  have hPrioPairwise : List.Pairwise (fun a b => pol.evictionPriority a ≤ pol.evictionPriority b) sorted :=
    (sortByEvict_pairwise pol.evictionPriority touches unprot).imp fun h => by
      rcases h with hLt | ⟨hEq, _⟩ <;> omega
  have hBound : totalBytes pol.sizeOf prot +
      totalBytes pol.sizeOf (sorted.filter fun u => decide (p ≤ pol.evictionPriority u)) ≤ quota := by
    rw [totalBytes_filter_sortByEvict]
    exact hFit
  exact dropOldestUntilQuota_not_mem_high_priority pol.sizeOf pol.evictionPriority
    quota (totalBytes pol.sizeOf prot) p hPrioPairwise hBound v hPv

/-- Result of one deterministic compaction retention pass. -/
structure RetentionPlan where
  /-- Variants surviving into the new compacted L1 manifest. -/
  survivingVariants : List Variant
  /-- Variants evicted during this compaction pass. -/
  evictedVariants : List Variant
  /-- `ns = "access"` touch records whose target variant survived. -/
  survivingTouches : List AccessTouch
  deriving DecidableEq, Repr

/-- Deduplicates namespace byte strings while preserving order. -/
def distinctNamespaces : List Variant → List Bytes
  | [] => []
  | v :: rest =>
    let tail := distinctNamespaces rest
    if tail.contains v.ns then tail else v.ns :: tail

theorem mem_distinctNamespaces {ns : Bytes} {vs : List Variant} :
    ns ∈ distinctNamespaces vs ↔ ∃ v ∈ vs, v.ns = ns := by
  induction vs with
  | nil => simp [distinctNamespaces]
  | cons hd tl ih =>
    simp only [distinctNamespaces]
    split
    · rename_i hIn
      simp only [List.contains_eq_mem, decide_eq_true_eq] at hIn
      rw [ih]
      constructor
      · rintro ⟨v, hv, rfl⟩; exact ⟨v, List.mem_cons_of_mem _ hv, rfl⟩
      · rintro ⟨v, hv, rfl⟩
        rcases List.mem_cons.mp hv with rfl | hTl
        · exact ih.mp hIn
        · exact ⟨v, hTl, rfl⟩
    · simp only [List.mem_cons, ih]
      constructor
      · rintro (rfl | ⟨v, hv, rfl⟩)
        · exact ⟨hd, .inl rfl, rfl⟩
        · exact ⟨v, .inr hv, rfl⟩
      · rintro ⟨v, hv, rfl⟩
        rcases hv with rfl | hTl
        · exact .inl rfl
        · exact .inr ⟨v, hTl, rfl⟩

/-- Strict ordering on namespaces by ascending `(pol.nsRank ns, ns)`. -/
def nsRankLt (pol : RetentionPolicy) (a b : Bytes) : Bool :=
  decide (pol.nsRank a < pol.nsRank b) ||
    ((pol.nsRank a == pol.nsRank b) && decide (a < b))

/-- Inserts a namespace into a list sorted ascending by `nsRankLt pol`. -/
def insertNsByRank (pol : RetentionPolicy) (ns : Bytes) : List Bytes → List Bytes
  | [] => [ns]
  | hd :: tl =>
    if nsRankLt pol ns hd then ns :: hd :: tl
    else hd :: insertNsByRank pol ns tl

/-- Sorts namespaces ascending by `(pol.nsRank ns, ns)` so lower-rank referrer
namespaces are swept before higher-rank dependency namespaces. -/
def sortNsByRank (pol : RetentionPolicy) : List Bytes → List Bytes
  | [] => []
  | ns :: rest => insertNsByRank pol ns (sortNsByRank pol rest)

private theorem mem_insertNsByRank {pol : RetentionPolicy} {x ns : Bytes} {xs : List Bytes} :
    x ∈ insertNsByRank pol ns xs ↔ x = ns ∨ x ∈ xs := by
  induction xs with
  | nil => simp [insertNsByRank]
  | cons hd tl ih =>
    unfold insertNsByRank
    split
    · simp
    · simp only [List.mem_cons, ih]
      constructor
      · rintro (rfl | rfl | h); exact .inr (.inl rfl); exact .inl rfl; exact .inr (.inr h)
      · rintro (rfl | rfl | h); exact .inr (.inl rfl); exact .inl rfl; exact .inr (.inr h)

theorem mem_sortNsByRank {pol : RetentionPolicy} {x : Bytes} {xs : List Bytes} :
    x ∈ sortNsByRank pol xs ↔ x ∈ xs := by
  induction xs with
  | nil => simp [sortNsByRank]
  | cons ns rest ih => simp [sortNsByRank, mem_insertNsByRank, ih]

/-- Sweeps a single namespace `ns` out of the current live set `live`:
1. Evicts unprotected variants in `ns` whose idle TTL has expired against `live`.
2. Runs `selectQuotaVictims` (true LRU) over unprotected post-TTL variants in `ns`
   to enforce `(pol.byNs ns).quotaBytes`.
Variants outside `ns` are untouched, while evicted referrers in `ns` are
immediately removed from `live` so higher-rank dependency namespaces see the
updated live set within the same compaction pass. -/
def sweepNamespace (pol : RetentionPolicy) (touchMap : (Bytes × Bytes × Digest) → Nat)
    (now : Nat) (live : List Variant) (ns : Bytes) : List Variant :=
  let afterTtl := live.filter fun v =>
    v.ns != ns || pol.protectedByLive live v || !ttlExpired pol touchMap now v
  let victims := selectQuotaVictims pol touchMap ns (afterTtl.filter fun v => v.ns == ns) afterTtl
  afterTtl.filter fun v => !victims.contains v

/-- Sequentially sweeps namespaces in `nss`, threading the shrinking live set
so evicting a lower-rank referrer immediately unprotects its dependencies. -/
def sweepNamespaces (pol : RetentionPolicy) (touchMap : (Bytes × Bytes × Digest) → Nat)
    (now : Nat) (live : List Variant) : List Bytes → List Variant
  | [] => live
  | ns :: rest => sweepNamespaces pol touchMap now (sweepNamespace pol touchMap now live ns) rest

theorem sweepNamespace_subset (pol : RetentionPolicy) (touchMap : (Bytes × Bytes × Digest) → Nat)
    (now : Nat) (live : List Variant) (ns : Bytes) {v : Variant}
    (hv : v ∈ sweepNamespace pol touchMap now live ns) : v ∈ live := by
  unfold sweepNamespace at hv
  exact (List.mem_filter.mp (List.mem_filter.mp hv).1).1

theorem sweepNamespace_nodup (pol : RetentionPolicy) (touchMap : (Bytes × Bytes × Digest) → Nat)
    (now : Nat) {live : List Variant} (hNd : live.Nodup) (ns : Bytes) :
    (sweepNamespace pol touchMap now live ns).Nodup := by
  unfold sweepNamespace
  exact (hNd.filter _).filter _

theorem sweepNamespaces_subset (pol : RetentionPolicy) (touchMap : (Bytes × Bytes × Digest) → Nat)
    (now : Nat) (nss : List Bytes) :
    ∀ {live : List Variant} {v : Variant},
      v ∈ sweepNamespaces pol touchMap now live nss → v ∈ live := by
  induction nss with
  | nil => intro _ _ hv; exact hv
  | cons ns rest ih =>
    intro live v hv
    exact sweepNamespace_subset pol touchMap now live ns (ih hv)

theorem sweepNamespaces_nodup (pol : RetentionPolicy) (touchMap : (Bytes × Bytes × Digest) → Nat)
    (now : Nat) (nss : List Bytes) :
    ∀ {live : List Variant}, live.Nodup → (sweepNamespaces pol touchMap now live nss).Nodup := by
  induction nss with
  | nil => intro _ hNd; exact hNd
  | cons ns rest ih =>
    intro live hNd
    exact ih (sweepNamespace_nodup pol touchMap now hNd ns)

theorem sweepNamespace_preserves_other_ns (pol : RetentionPolicy)
    (touchMap : (Bytes × Bytes × Digest) → Nat) (now : Nat) (live : List Variant)
    {ns : Bytes} {v : Variant} (hv : v ∈ live) (hNe : v.ns ≠ ns) :
    v ∈ sweepNamespace pol touchMap now live ns := by
  unfold sweepNamespace
  have hAfter : v ∈ live.filter fun u =>
      u.ns != ns || pol.protectedByLive live u || !ttlExpired pol touchMap now u :=
    List.mem_filter.mpr ⟨hv, by simp [hNe]⟩
  refine List.mem_filter.mpr ⟨hAfter, ?_⟩
  simp only [Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not]
  intro hVic
  have hInNs := (selectQuotaVictims_subset_unprotected pol touchMap ns _ _ hVic).1
  have hEq : v.ns = ns := beq_iff_eq.mp (List.mem_filter.mp hInNs).2
  exact hNe hEq

/-- Whether a non-recalled `.tombstone` variant `t` dominates and supersedes a
`.live` variant `v` for the same `(ns, key)`:
- `t.kind == .tombstone` and `v.kind == .live`,
- `t.ns == v.ns` and `t.key == v.key`,
- every label carried by `v` is also carried by `t` (`v.labels ⊆ t.labels`), so
  every provenance tier admitting `v` also admits `t` (preventing an untrusted
  writer lacking trusted origin/endorsed labels from deleting a higher-trust
  live entry during compaction),
- `t` strictly beats `v` under `Provenance.variantBetter` (`v.attestedAt < t.attestedAt`
  or `v.attestedAt = t.attestedAt ∧ t.variantId.bytes < v.variantId.bytes`). -/
def tombstoneSupersedes (t v : Variant) : Bool :=
  (t.kind == .tombstone) &&
    (v.kind == .live) &&
    (t.ns == v.ns) &&
    (t.key == v.key) &&
    (v.labels.all fun l => t.labels.contains l) &&
    (decide (v.attestedAt < t.attestedAt) ||
      ((v.attestedAt == t.attestedAt) && decide (t.variantId.bytes < v.variantId.bytes)))

/-- Whether a non-recalled `.tombstone` `t` makes an older `.tombstone` `v`
redundant for `(ns, key)`: `t` carries at least `v`'s `evictionPriority` and
label set (`v.labels ⊆ t.labels`) and strictly beats `v` under `variantBetter`.
Collapsing redundant older tombstones bounds tombstone accumulation per key. -/
def tombstoneSubsumesTombstone (pol : RetentionPolicy) (t v : Variant) : Bool :=
  (t.kind == .tombstone) &&
    (v.kind == .tombstone) &&
    (t.ns == v.ns) &&
    (t.key == v.key) &&
    decide (pol.evictionPriority v ≤ pol.evictionPriority t) &&
    (v.labels.all fun l => t.labels.contains l) &&
    (decide (v.attestedAt < t.attestedAt) ||
      ((v.attestedAt == t.attestedAt) && decide (t.variantId.bytes < v.variantId.bytes)))

/-- Strict variant dominance tie-breaker matching `Provenance.variantBetter t v`:
strictly newer `attestedAt`, or equal `attestedAt` with lexicographically smaller
`variantId.bytes`. -/
def tombstoneBeats (t v : Variant) : Bool :=
  decide (v.attestedAt < t.attestedAt) ||
    ((v.attestedAt == t.attestedAt) && decide (t.variantId.bytes < v.variantId.bytes))

/-- Whether a `.tombstone` variant `t` must remain protected while `live` still
contains a surviving `.live` variant `v` for `(t.ns, t.key)`:
1. **Priority gate (`pol.evictionPriority v ≤ pol.evictionPriority t`):** an
   untrusted/lower-priority writer (`evictionPriority t < evictionPriority v`)
   can NEVER permanently pin tombstones against higher-priority trusted keys.
2. **Same-priority anti-resurrection (`pol.evictionPriority v = pol.evictionPriority t`):**
   guards `t` while either:
   - any beaten `.live` variant `v` (`tombstoneBeats t v`, matching
     `Provenance.variantBetter t v`) survives for `(ns, key)`, OR
   - any `.live` variant `v` that does NOT carry all of `t`'s labels
     (`!(t.labels.all fun l => v.labels.contains l)`, i.e. `t.labels ⊈ v.labels`)
     survives for `(ns, key)` (even if `v.attestedAt > t.attestedAt`), preventing
     compaction under equal-priority policies (such as `ttlOnlyPolicy` or
     multi-tier policies sharing an `evictionPriority`) from evicting a Tier-1
     tombstone and resurrecting a newer Tier-2 live variant via miss fallback.
   Same-or-broader-label newer re-creates (`t.labels ⊆ v.labels && !tombstoneBeats t v`)
   satisfy every tier `t` can match, so they remain unpinned and allow
   superseded tombstones to expire cleanly at TTL.
3. **Cross-tier fallback anti-resurrection (`pol.evictionPriority v < pol.evictionPriority t`):**
   guards higher-priority tombstone `t` while ANY lower-priority `.live` variant
   `v` survives for `(ns, key)` (even if `v.attestedAt > t.attestedAt`), so
   compaction never evicts a higher-tier tombstone and resurrects a lower-tier
   live variant via miss fallback. -/
def tombstoneGuardsLive (pol : RetentionPolicy) (live : List Variant) (t : Variant) : Bool :=
  (t.kind == .tombstone) &&
    live.any fun v =>
      (v.kind == .live) && (v.ns == t.ns) && (v.key == t.key) &&
        (decide (pol.evictionPriority v < pol.evictionPriority t) ||
          ((pol.evictionPriority v == pol.evictionPriority t) &&
            (tombstoneBeats t v || !(t.labels.all fun l => v.labels.contains l))))

/-- Effective compaction retention policy augmenting `pol.protectedByLive` with
`tombstoneGuardsLive pol` so no `.tombstone` is ever evicted while a same-priority
older live variant or any lower-priority live variant for `(ns, key)` still
survives. -/
def effectivePolicy (pol : RetentionPolicy) : RetentionPolicy :=
  { pol with
    protectedByLive := fun live v => pol.protectedByLive live v || tombstoneGuardsLive pol live v }

/-- **Single-Pass Dependency-Ranked Compaction Retention (`planCompactionRetention`):**
1. Evicts EVERY recalled variant unconditionally (regardless of TTL, touches,
   or `protectedByLive`).
2. Collapses/drops every `.live` variant superseded by a non-recalled `.tombstone`
   (`tombstoneSupersedes t v = true`) AND every redundant older `.tombstone`
   subsumed by a newer same-or-higher priority/label `.tombstone`
   (`tombstoneSubsumesTombstone pol t v = true`) BEFORE TTL/quota sweeps.
3. Sorts all surviving namespaces ascending by `(pol.nsRank ns, ns)` and sweeps
   them sequentially under `effectivePolicy pol`, updating the live set after
   each namespace's TTL + priority-LRU quota pass.
4. Prunes every `ns = "access"` touch record whose target variant did not
   survive into `survivingVariants`. -/
def planCompactionRetention (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant) : RetentionPlan :=
  let touchMap := mergeTouches touches
  let notRecalled := variants.filter fun v => !isRecalled recalls v
  let afterTombstones := notRecalled.filter fun v =>
    !(notRecalled.any fun t => tombstoneSupersedes t v || tombstoneSubsumesTombstone pol t v)
  let effPol := effectivePolicy pol
  let orderedNss := sortNsByRank effPol (distinctNamespaces afterTombstones)
  let survivors := sweepNamespaces effPol touchMap now afterTombstones orderedNss
  let evicted := variants.filter fun v => !survivors.contains v
  let keptTouches := touches.filter fun t =>
    survivors.any fun v =>
      (v.ns == t.targetNs) && (v.key == t.targetKey) && (v.variantId == t.targetVariantId)
  ⟨survivors, evicted, keptTouches⟩

/-- Monotonicity of a policy's `protectedByLive` predicate: adding live
variants never removes protection from any variant. -/
def ProtectedMonotone (pol : RetentionPolicy) : Prop :=
  ∀ l1 l2 : List Variant, (∀ x ∈ l1, x ∈ l2) →
    ∀ v, pol.protectedByLive l1 v = true → pol.protectedByLive l2 v = true

theorem effectivePolicy_monotone {pol : RetentionPolicy} (hMono : ProtectedMonotone pol) :
    ProtectedMonotone (effectivePolicy pol) := by
  intro l1 l2 hSub v hProt
  simp only [effectivePolicy, Bool.or_eq_true] at hProt ⊢
  rcases hProt with hP | hT
  · exact .inl (hMono l1 l2 hSub v hP)
  · right
    simp only [tombstoneGuardsLive, Bool.and_eq_true, List.any_eq_true] at hT ⊢
    obtain ⟨hKind, u, huMem, huCond⟩ := hT
    exact ⟨hKind, u, hSub u huMem, huCond⟩

/-! ## Core Retention Theorems -/

/-- **Recalls Override Everything (`retention_drops_all_recalled`):**
No recalled variant EVER survives `planCompactionRetention`, regardless of TTL,
recent `ns = "access"` touches, or `protectedByLive`! -/
theorem retention_drops_all_recalled (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant)
    {v : Variant} (hRec : isRecalled recalls v = true) :
    v ∉ (planCompactionRetention pol recalls touches now variants).survivingVariants := by
  unfold planCompactionRetention
  intro hIn
  have hAfterTomb := sweepNamespaces_subset (effectivePolicy pol) (mergeTouches touches) now _ hIn
  have hNotRec := (List.mem_filter.mp hAfterTomb).1
  have hCond := (List.mem_filter.mp hNotRec).2
  simp [hRec] at hCond

/-- **No Same-Scope Tombstone-Eviction Resurrection (`retention_no_tombstone_resurrection`):**
Whenever a non-recalled `.tombstone` `t ∈ variants` supersedes a `.live` variant
`v` (`tombstoneSupersedes t v = true`), `v` is ALWAYS dropped by
`planCompactionRetention` — even if `t` itself is later TTL-expired or
quota-evicted in the same compaction pass! -/
theorem retention_no_tombstone_resurrection (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant)
    {t v : Variant} (ht : t ∈ variants) (hNotRecT : isRecalled recalls t = false)
    (hSup : tombstoneSupersedes t v = true) :
    v ∉ (planCompactionRetention pol recalls touches now variants).survivingVariants := by
  unfold planCompactionRetention
  intro hIn
  have hAfterTomb := sweepNamespaces_subset (effectivePolicy pol) (mergeTouches touches) now _ hIn
  have hNotSup := (List.mem_filter.mp hAfterTomb).2
  have htIn : t ∈ variants.filter fun u => !isRecalled recalls u :=
    List.mem_filter.mpr ⟨ht, by simp [hNotRecT]⟩
  have hAny : (variants.filter fun u => !isRecalled recalls u).any
      (fun u => tombstoneSupersedes u v || tombstoneSubsumesTombstone pol u v) = true :=
    List.any_eq_true.mpr ⟨t, htIn, by simp [hSup]⟩
  simp [hAny] at hNotSup

/-- **Redundant Older Tombstones Are Collapsed (`retention_collapses_redundant_tombstone`):**
Whenever a non-recalled `.tombstone` `t ∈ variants` subsumes an older `.tombstone`
`v` (`tombstoneSubsumesTombstone pol t v = true`), `v` is dropped before TTL/quota
sweeps, bounding tombstone accumulation per `(ns, key)`. -/
theorem retention_collapses_redundant_tombstone (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant)
    {t v : Variant} (ht : t ∈ variants) (hNotRecT : isRecalled recalls t = false)
    (hSub : tombstoneSubsumesTombstone pol t v = true) :
    v ∉ (planCompactionRetention pol recalls touches now variants).survivingVariants := by
  unfold planCompactionRetention
  intro hIn
  have hAfterTomb := sweepNamespaces_subset (effectivePolicy pol) (mergeTouches touches) now _ hIn
  have hNotSup := (List.mem_filter.mp hAfterTomb).2
  have htIn : t ∈ variants.filter fun u => !isRecalled recalls u :=
    List.mem_filter.mpr ⟨ht, by simp [hNotRecT]⟩
  have hAny : (variants.filter fun u => !isRecalled recalls u).any
      (fun u => tombstoneSupersedes u v || tombstoneSubsumesTombstone pol u v) = true :=
    List.any_eq_true.mpr ⟨t, htIn, by simp [hSub]⟩
  simp [hAny] at hNotSup

/-- **Untrusted Tombstone Isolation (`untrusted_tombstone_cannot_delete_higher_trust_live`):**
If a `.live` variant `v` carries any label `l ∈ v.labels` not present on
tombstone `t` (`l ∉ t.labels`), then `tombstoneSupersedes t v = false` — so an
untrusted writer lacking trusted origin/endorsed labels can never cause
compaction to drop a higher-trust live entry. -/
theorem untrusted_tombstone_cannot_delete_higher_trust_live {t v : Variant}
    {l : Provenance.ScopedLabel} (hlV : l ∈ v.labels) (hlNotT : l ∉ t.labels) :
    tombstoneSupersedes t v = false := by
  have hAllFalse : (v.labels.all fun x => t.labels.contains x) = false := by
    cases h : v.labels.all (fun x => t.labels.contains x) with
    | false => rfl
    | true =>
      have hMem := List.all_eq_true.mp h l hlV
      exact absurd (List.contains_iff_mem.mp hMem) hlNotT
  unfold tombstoneSupersedes
  rw [hAllFalse]
  simp only [Bool.and_false, Bool.false_and]

private theorem sweepNamespaces_preserves_protected (pol : RetentionPolicy)
    (touchMap : (Bytes × Bytes × Digest) → Nat) (now : Nat)
    (hMono : ProtectedMonotone pol) (nss : List Bytes) :
    ∀ {live : List Variant} {v : Variant},
      v ∈ live →
      pol.protectedByLive (sweepNamespaces pol touchMap now live nss) v = true →
      v ∈ sweepNamespaces pol touchMap now live nss := by
  induction nss with
  | nil => intro _ _ hv _; exact hv
  | cons ns rest ih =>
    intro live v hv hProtFinal
    let nextLive := sweepNamespace pol touchMap now live ns
    have hSubRest : ∀ x ∈ sweepNamespaces pol touchMap now nextLive rest, x ∈ nextLive :=
      fun _ hx => sweepNamespaces_subset pol touchMap now rest hx
    have hSubStep : ∀ x ∈ nextLive, x ∈ live :=
      fun _ hx => sweepNamespace_subset pol touchMap now live ns hx
    have hProtNext : pol.protectedByLive nextLive v = true :=
      hMono _ _ hSubRest v hProtFinal
    have hProtLive : pol.protectedByLive live v = true :=
      hMono _ _ hSubStep v hProtNext
    have hvNext : v ∈ nextLive := by
      unfold nextLive sweepNamespace
      let afterTtl := live.filter fun u =>
        u.ns != ns || pol.protectedByLive live u || !ttlExpired pol touchMap now u
      have hSubAfter : ∀ x ∈ nextLive, x ∈ afterTtl := by
        intro x hx
        unfold nextLive sweepNamespace at hx
        exact (List.mem_filter.mp hx).1
      have hProtAfter : pol.protectedByLive afterTtl v = true :=
        hMono _ _ hSubAfter v hProtNext
      have hvAfter : v ∈ afterTtl := List.mem_filter.mpr ⟨hv, by simp [hProtLive]⟩
      refine List.mem_filter.mpr ⟨hvAfter, ?_⟩
      simp only [Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not]
      intro hVic
      have hFalse := (selectQuotaVictims_subset_unprotected pol touchMap ns _ afterTtl hVic).2
      rw [hProtAfter] at hFalse
      cases hFalse
    exact ih hvNext hProtFinal

/-- **Protected Variants Never Evicted (`retention_preserves_protected`):**
Under any monotone protection predicate (`ProtectedMonotone pol`), any
non-recalled, non-tombstoned variant `v ∈ variants` protected by the FINAL
surviving set `plan.survivingVariants` ALWAYS survives `planCompactionRetention`! -/
theorem retention_preserves_protected (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant)
    (hMono : ProtectedMonotone pol)
    {v : Variant} (hv : v ∈ variants) (hNotRec : isRecalled recalls v = false)
    (hNotSup : ∀ t ∈ variants, isRecalled recalls t = false → tombstoneSupersedes t v = false)
    (hNotSub : ∀ t ∈ variants, isRecalled recalls t = false → tombstoneSubsumesTombstone pol t v = false)
    (hProt : pol.protectedByLive
      (planCompactionRetention pol recalls touches now variants).survivingVariants v = true) :
    v ∈ (planCompactionRetention pol recalls touches now variants).survivingVariants := by
  unfold planCompactionRetention at hProt ⊢
  dsimp only at hProt ⊢
  have hInNotRec : v ∈ variants.filter fun u => !isRecalled recalls u :=
    List.mem_filter.mpr ⟨hv, by simp [hNotRec]⟩
  have hNotAny : (variants.filter fun u => !isRecalled recalls u).any
      (fun t => tombstoneSupersedes t v || tombstoneSubsumesTombstone pol t v) = false := by
    cases hA : (variants.filter fun u => !isRecalled recalls u).any
        (fun t => tombstoneSupersedes t v || tombstoneSubsumesTombstone pol t v) with
    | false => rfl
    | true =>
      obtain ⟨t, htMem, htCond⟩ := List.any_eq_true.mp hA
      obtain ⟨htIn, htRecB⟩ := List.mem_filter.mp htMem
      have htRecF : isRecalled recalls t = false := by simpa using htRecB
      rw [hNotSup t htIn htRecF, hNotSub t htIn htRecF] at htCond
      cases htCond
  have hInAfter : v ∈ (variants.filter fun u => !isRecalled recalls u).filter fun u =>
      !((variants.filter fun w => !isRecalled recalls w).any
        fun t => tombstoneSupersedes t u || tombstoneSubsumesTombstone pol t u) :=
    List.mem_filter.mpr ⟨hInNotRec, by simp [hNotAny]⟩
  have hEffProt : (effectivePolicy pol).protectedByLive
      (sweepNamespaces (effectivePolicy pol) (mergeTouches touches) now
        ((variants.filter fun u => !isRecalled recalls u).filter fun u =>
          !((variants.filter fun w => !isRecalled recalls w).any
            fun t => tombstoneSupersedes t u || tombstoneSubsumesTombstone pol t u))
        (sortNsByRank (effectivePolicy pol) (distinctNamespaces
          ((variants.filter fun u => !isRecalled recalls u).filter fun u =>
            !((variants.filter fun w => !isRecalled recalls w).any
              fun t => tombstoneSupersedes t u || tombstoneSubsumesTombstone pol t u))))) v = true := by
    show pol.protectedByLive _ v || tombstoneGuardsLive pol _ v = true
    rw [hProt]
    rfl
  exact sweepNamespaces_preserves_protected (effectivePolicy pol) (mergeTouches touches) now
    (effectivePolicy_monotone hMono) _ hInAfter hEffProt

/-- **Same-Priority Tombstone Anti-Resurrection (`retention_tombstone_outlives_older_live`):**
Under any monotone protection policy, a non-recalled, non-subsumed `.tombstone`
`t ∈ variants` is NEVER evicted while ANY beaten `.live` variant `v`
(`tombstoneBeats t v = true`, matching `Provenance.variantBetter t v`) of
same-or-lower priority (`pol.evictionPriority v ≤ pol.evictionPriority t`) for
`(t.ns, t.key)` still survives in `plan.survivingVariants`! -/
theorem retention_tombstone_outlives_older_live (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant)
    (hMono : ProtectedMonotone pol)
    {t v : Variant} (ht : t ∈ variants) (hNotRecT : isRecalled recalls t = false)
    (htKind : t.kind = .tombstone)
    (hNotSub : ∀ u ∈ variants, isRecalled recalls u = false → tombstoneSubsumesTombstone pol u t = false)
    (hvSurv : v ∈ (planCompactionRetention pol recalls touches now variants).survivingVariants)
    (hvKind : v.kind = .live) (hSameNs : v.ns = t.ns) (hSameKey : v.key = t.key)
    (hPrio : pol.evictionPriority v ≤ pol.evictionPriority t)
    (hBetter : tombstoneBeats t v = true) :
    t ∈ (planCompactionRetention pol recalls touches now variants).survivingVariants := by
  unfold planCompactionRetention at hvSurv ⊢
  dsimp only at hvSurv ⊢
  let notRec := variants.filter fun u => !isRecalled recalls u
  let afterTomb := notRec.filter fun u =>
    !(notRec.any fun x => tombstoneSupersedes x u || tombstoneSubsumesTombstone pol x u)
  let effPol := effectivePolicy pol
  let surv := sweepNamespaces effPol (mergeTouches touches) now afterTomb
    (sortNsByRank effPol (distinctNamespaces afterTomb))
  have htInNotRec : t ∈ notRec :=
    List.mem_filter.mpr ⟨ht, by simp [hNotRecT]⟩
  have htNotSup : notRec.any (fun u => tombstoneSupersedes u t || tombstoneSubsumesTombstone pol u t) = false := by
    cases hA : notRec.any (fun u => tombstoneSupersedes u t || tombstoneSubsumesTombstone pol u t) with
    | false => rfl
    | true =>
      obtain ⟨u, huMem, huCond⟩ := List.any_eq_true.mp hA
      obtain ⟨huIn, huRecB⟩ := List.mem_filter.mp huMem
      have huRecF : isRecalled recalls u = false := by simpa using huRecB
      simp [tombstoneSupersedes, htKind, hNotSub u huIn huRecF] at huCond
  have htInAfter : t ∈ afterTomb :=
    List.mem_filter.mpr ⟨htInNotRec, by simp [htNotSup]⟩
  have hGuard : tombstoneGuardsLive pol surv t = true := by
    simp only [tombstoneGuardsLive, htKind, beq_self_eq_true, Bool.true_and, List.any_eq_true]
    refine ⟨v, hvSurv, ?_⟩
    by_cases hLt : pol.evictionPriority v < pol.evictionPriority t
    · simp [hvKind, hSameNs, hSameKey, hLt]
    · have hEq : pol.evictionPriority v = pol.evictionPriority t := by omega
      simp [hvKind, hSameNs, hSameKey, hEq, hBetter]
  have hEffProt : effPol.protectedByLive surv t = true := by
    show pol.protectedByLive surv t || tombstoneGuardsLive pol surv t = true
    rw [hGuard]
    exact Bool.or_true _
  exact sweepNamespaces_preserves_protected effPol (mergeTouches touches) now
    (effectivePolicy_monotone hMono) _ htInAfter hEffProt

/-- **Cross-Tier Anti-Resurrection (`trusted_tombstone_blocks_cross_tier_resurrection`):**
Under any monotone protection policy, a non-recalled, non-subsumed higher-priority
`.tombstone` `t ∈ variants` is NEVER evicted while ANY lower-priority `.live`
variant `v` (`pol.evictionPriority v < pol.evictionPriority t`) for `(t.ns, t.key)`
still survives — EVEN WHEN `v.attestedAt > t.attestedAt` — preventing compaction
from dropping a higher-tier tombstone and resurrecting a newer lower-tier live
variant via miss fallback! -/
theorem trusted_tombstone_blocks_cross_tier_resurrection (pol : RetentionPolicy)
    (recalls : RecallSet) (touches : List AccessTouch) (now : Nat) (variants : List Variant)
    (hMono : ProtectedMonotone pol)
    {t v : Variant} (ht : t ∈ variants) (hNotRecT : isRecalled recalls t = false)
    (htKind : t.kind = .tombstone)
    (hNotSub : ∀ u ∈ variants, isRecalled recalls u = false → tombstoneSubsumesTombstone pol u t = false)
    (hvSurv : v ∈ (planCompactionRetention pol recalls touches now variants).survivingVariants)
    (hvKind : v.kind = .live) (hSameNs : v.ns = t.ns) (hSameKey : v.key = t.key)
    (hLowerPrio : pol.evictionPriority v < pol.evictionPriority t) :
    t ∈ (planCompactionRetention pol recalls touches now variants).survivingVariants := by
  unfold planCompactionRetention at hvSurv ⊢
  dsimp only at hvSurv ⊢
  let notRec := variants.filter fun u => !isRecalled recalls u
  let afterTomb := notRec.filter fun u =>
    !(notRec.any fun x => tombstoneSupersedes x u || tombstoneSubsumesTombstone pol x u)
  let effPol := effectivePolicy pol
  let surv := sweepNamespaces effPol (mergeTouches touches) now afterTomb
    (sortNsByRank effPol (distinctNamespaces afterTomb))
  have htInNotRec : t ∈ notRec := List.mem_filter.mpr ⟨ht, by simp [hNotRecT]⟩
  have htNotSup : notRec.any (fun u => tombstoneSupersedes u t || tombstoneSubsumesTombstone pol u t) = false := by
    cases hA : notRec.any (fun u => tombstoneSupersedes u t || tombstoneSubsumesTombstone pol u t) with
    | false => rfl
    | true =>
      obtain ⟨u, huMem, huCond⟩ := List.any_eq_true.mp hA
      obtain ⟨huIn, huRecB⟩ := List.mem_filter.mp huMem
      have huRecF : isRecalled recalls u = false := by simpa using huRecB
      simp [tombstoneSupersedes, htKind, hNotSub u huIn huRecF] at huCond
  have htInAfter : t ∈ afterTomb := List.mem_filter.mpr ⟨htInNotRec, by simp [htNotSup]⟩
  have hGuard : tombstoneGuardsLive pol surv t = true := by
    simp only [tombstoneGuardsLive, htKind, beq_self_eq_true, Bool.true_and, List.any_eq_true]
    exact ⟨v, hvSurv, by simp [hvKind, hSameNs, hSameKey, hLowerPrio]⟩
  have hEffProt : effPol.protectedByLive surv t = true := by
    show pol.protectedByLive surv t || tombstoneGuardsLive pol surv t = true
    rw [hGuard]
    exact Bool.or_true _
  exact sweepNamespaces_preserves_protected effPol (mergeTouches touches) now
    (effectivePolicy_monotone hMono) _ htInAfter hEffProt

/-- **Untrusted Tombstone Cannot Pin Trusted Key (`untrusted_tombstone_cannot_pin_trusted_key`):**
If a `.tombstone` `t` has strictly lower `pol.evictionPriority` than every `.live`
variant for `(t.ns, t.key)` in `variants` (and `pol.protectedByLive _ t = false`),
then:
1. `tombstoneGuardsLive pol live t = false` for every subset `live ⊆ variants`, AND
2. Once `t`'s idle TTL expires (`(pol.byNs t.ns).ttl = some ttl`,
   `effectiveLastUsed (mergeTouches touches) t + ttl ≤ now`), `t` is EVICTED by
   `planCompactionRetention`! -/
theorem untrusted_tombstone_cannot_pin_trusted_key (pol : RetentionPolicy)
    (recalls : RecallSet) (touches : List AccessTouch) (now : Nat) (variants : List Variant)
    {t : Variant} (htKind : t.kind = .tombstone)
    (hUnprot : ∀ live, pol.protectedByLive live t = false)
    (hStrictHigher : ∀ v ∈ variants, v.kind = .live → v.ns = t.ns → v.key = t.key →
      pol.evictionPriority t < pol.evictionPriority v) :
    (∀ live, (∀ u ∈ live, u ∈ variants) → tombstoneGuardsLive pol live t = false) ∧
    (∀ ttl, (pol.byNs t.ns).ttl = some ttl →
      effectiveLastUsed (mergeTouches touches) t + ttl ≤ now →
      t ∉ (planCompactionRetention pol recalls touches now variants).survivingVariants) := by
  have hNoGuard : ∀ live, (∀ u ∈ live, u ∈ variants) → tombstoneGuardsLive pol live t = false := by
    intro live hSub
    simp only [tombstoneGuardsLive, htKind, beq_self_eq_true, Bool.true_and, List.any_eq_false]
    intro v hv
    simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq, not_and]
    intro hV hPrio
    have hGt := hStrictHigher v (hSub v hv) hV.1.1 hV.1.2 hV.2
    rcases hPrio with hLt | ⟨hEq, _⟩ <;> omega
  refine ⟨hNoGuard, fun ttl hTtl hExp htSurv => ?_⟩
  unfold planCompactionRetention at htSurv
  dsimp only at htSurv
  let effPol := effectivePolicy pol
  let tMap := mergeTouches touches
  let notRec := variants.filter fun u => !isRecalled recalls u
  let afterTomb := notRec.filter fun u =>
    !(notRec.any fun x => tombstoneSupersedes x u || tombstoneSubsumesTombstone pol x u)
  let orderedNss := sortNsByRank effPol (distinctNamespaces afterTomb)
  have htAfter : t ∈ afterTomb := sweepNamespaces_subset effPol tMap now orderedNss htSurv
  have hNsIn : t.ns ∈ orderedNss :=
    mem_sortNsByRank.mpr (mem_distinctNamespaces.mpr ⟨t, htAfter, rfl⟩)
  have hSweepDrop : ∀ (nss : List Bytes) (live : List Variant),
      t.ns ∈ nss → (∀ u ∈ live, u ∈ variants) →
      t ∉ sweepNamespaces effPol tMap now live nss := by
    intro nss
    induction nss with
    | nil => intro _ h _; cases h
    | cons ns rest ih =>
      intro live hIn hSub htS
      rw [sweepNamespaces] at htS
      rcases List.mem_cons.mp hIn with rfl | hRest
      · have hStep := sweepNamespaces_subset effPol tMap now rest htS
        unfold sweepNamespace at hStep
        have hAfter := (List.mem_filter.mp hStep).1
        have hCond := (List.mem_filter.mp hAfter).2
        have hProtF : effPol.protectedByLive live t = false := by
          show (pol.protectedByLive live t || tombstoneGuardsLive pol live t) = false
          rw [hUnprot live, hNoGuard live hSub]
          rfl
        have hTtlT : ttlExpired effPol tMap now t = true := by
          unfold ttlExpired
          simp [effPol, effectivePolicy, hTtl, hExp, tMap]
        simp [hProtF, hTtlT] at hCond
      · exact ih (sweepNamespace effPol tMap now live ns) hRest
          (fun u hu => hSub u (sweepNamespace_subset effPol tMap now live ns hu)) htS
  exact hSweepDrop orderedNss afterTomb hNsIn
    (fun u hu => (List.mem_filter.mp (List.mem_filter.mp hu).1).1) htSurv

/-- **Equal-Priority Cross-Tier Tombstone Anti-Resurrection
(`equal_priority_cross_tier_tombstone_blocks_resurrection`):**
Under `ttlOnlyPolicy` or ANY monotone policy where two selector tiers share an
`evictionPriority` (`pol.evictionPriority v = pol.evictionPriority t`), a
non-recalled, non-subsumed `.tombstone` `t ∈ variants` carrying a label absent
from `v` (`∃ l ∈ t.labels, l ∉ v.labels`, i.e. `t.labels ⊈ v.labels`) is NEVER
evicted while a surviving `.live` variant `v` for `(t.ns, t.key)` remains —
even when `t.attestedAt < v.attestedAt`!
Consequently, on any two-tier selector `[tier1, tier2]` where `tier1` matches
`t` and no surviving live variant on `(t.ns, t.key)` (in particular not `v`),
`Provenance.selectFromTiers` (via `Provenance.selectTiered`) continues to halt
at `.blocked` (`none`) rather than falling back to `tier2` and resurrecting `v`. -/
theorem equal_priority_cross_tier_tombstone_blocks_resurrection (pol : RetentionPolicy)
    (recalls : RecallSet) (touches : List AccessTouch) (now : Nat) (variants : List Variant)
    (hMono : ProtectedMonotone pol)
    {t v : Variant} (ht : t ∈ variants) (hNotRecT : isRecalled recalls t = false)
    (htKind : t.kind = .tombstone)
    (hNotSub : ∀ u ∈ variants, isRecalled recalls u = false → tombstoneSubsumesTombstone pol u t = false)
    (hvSurv : v ∈ (planCompactionRetention pol recalls touches now variants).survivingVariants)
    (hvKind : v.kind = .live) (hSameNs : v.ns = t.ns) (hSameKey : v.key = t.key)
    (hEqPrio : pol.evictionPriority v = pol.evictionPriority t)
    (hNotSubLabels : ∃ l ∈ t.labels, l ∉ v.labels) :
    let surv := (planCompactionRetention pol recalls touches now variants).survivingVariants
    t ∈ surv ∧
    (∀ (requiredLocal : List Provenance.ScopedLabel) (tier1 tier2 : Provenance.Tier),
      t.satisfiesTier requiredLocal tier1 = true →
      (∀ u ∈ surv, u.ns = t.ns → u.key = t.key →
        u.satisfiesTier requiredLocal tier1 = true → u.kind = .tombstone) →
      Provenance.selectFromTiers requiredLocal recalls
        (surv.filter fun u => u.ns == t.ns && u.key == t.key) [tier1, tier2] = none) := by
  have htSurv : t ∈ (planCompactionRetention pol recalls touches now variants).survivingVariants := by
    unfold planCompactionRetention at hvSurv ⊢
    dsimp only at hvSurv ⊢
    let notRec := variants.filter fun u => !isRecalled recalls u
    let afterTomb := notRec.filter fun u =>
      !(notRec.any fun x => tombstoneSupersedes x u || tombstoneSubsumesTombstone pol x u)
    let effPol := effectivePolicy pol
    let surv := sweepNamespaces effPol (mergeTouches touches) now afterTomb
      (sortNsByRank effPol (distinctNamespaces afterTomb))
    have htInNotRec : t ∈ notRec := List.mem_filter.mpr ⟨ht, by simp [hNotRecT]⟩
    have htNotSup : notRec.any (fun u => tombstoneSupersedes u t || tombstoneSubsumesTombstone pol u t) = false := by
      cases hA : notRec.any (fun u => tombstoneSupersedes u t || tombstoneSubsumesTombstone pol u t) with
      | false => rfl
      | true =>
        obtain ⟨u, huMem, huCond⟩ := List.any_eq_true.mp hA
        obtain ⟨huIn, huRecB⟩ := List.mem_filter.mp huMem
        have huRecF : isRecalled recalls u = false := by simpa using huRecB
        simp [tombstoneSupersedes, htKind, hNotSub u huIn huRecF] at huCond
    have htInAfter : t ∈ afterTomb := List.mem_filter.mpr ⟨htInNotRec, by simp [htNotSup]⟩
    have hGuard : tombstoneGuardsLive pol surv t = true := by
      simp only [tombstoneGuardsLive, htKind, beq_self_eq_true, Bool.true_and, List.any_eq_true]
      exact ⟨v, hvSurv, by simp [hvKind, hSameNs, hSameKey, hEqPrio, hNotSubLabels]⟩
    have hEffProt : effPol.protectedByLive surv t = true := by
      show pol.protectedByLive surv t || tombstoneGuardsLive pol surv t = true
      rw [hGuard]
      exact Bool.or_true _
    exact sweepNamespaces_preserves_protected effPol (mergeTouches touches) now
      (effectivePolicy_monotone hMono) _ htInAfter hEffProt
  refine ⟨htSurv, ?_⟩
  intro requiredLocal tier1 tier2 htMatch hTier1OnlyTomb
  let surv := (planCompactionRetention pol recalls touches now variants).survivingVariants
  let keyVars := surv.filter fun u => u.ns == t.ns && u.key == t.key
  let tierAll := keyVars.filter (Provenance.Variant.satisfiesTier requiredLocal tier1)
  let tierAdm := tierAll.filter fun u => !isRecalled recalls u
  have htInKey : t ∈ keyVars := List.mem_filter.mpr ⟨htSurv, by simp⟩
  have htInAll : t ∈ tierAll := List.mem_filter.mpr ⟨htInKey, htMatch⟩
  have htInAdm : t ∈ tierAdm := List.mem_filter.mpr ⟨htInAll, by simp [hNotRecT]⟩
  have hPickSome : ∃ win, Provenance.pickBestVariant tierAdm = some win := by
    cases hList : tierAdm with
    | nil => rw [hList] at htInAdm; cases htInAdm
    | cons hd tl => exact ⟨_, rfl⟩
  obtain ⟨win, hPick⟩ := hPickSome
  have hWinMem : win ∈ tierAdm := Provenance.pickBestVariant_mem hPick
  have hWinAll : win ∈ tierAll := (List.mem_filter.mp hWinMem).1
  have hWinKey : win ∈ keyVars := (List.mem_filter.mp hWinAll).1
  have hWinMatch : win.satisfiesTier requiredLocal tier1 = true := (List.mem_filter.mp hWinAll).2
  have hWinSurv : win ∈ surv := (List.mem_filter.mp hWinKey).1
  have hWinNsKey : win.ns = t.ns ∧ win.key = t.key := by
    have hCond := (List.mem_filter.mp hWinKey).2
    simpa [Bool.and_eq_true, beq_iff_eq] using hCond
  have hWinTomb : win.kind = .tombstone :=
    hTier1OnlyTomb win hWinSurv hWinNsKey.1 hWinNsKey.2 hWinMatch
  unfold Provenance.selectFromTiers
  apply Provenance.selectTiered_blocked
  change (match Provenance.pickBestVariant tierAdm with
    | some w => match w.kind with | .live => Provenance.TierOutcome.selected w | .tombstone => .blocked
    | none => Provenance.classifyEmptyTier false (!tierAll.isEmpty)) = .blocked
  simp [hPick, hWinTomb]

/-- **Same-Tier Re-Creation Unpins Old Tombstone (`same_tier_newer_live_unpins_tombstone`):**
When every `.live` variant `v ∈ live` on `(t.ns, t.key)` shares `t`'s priority
(`pol.evictionPriority v = pol.evictionPriority t`), carries all of `t`'s labels
(`∀ l ∈ t.labels, l ∈ v.labels`, i.e. `t.labels ⊆ v.labels`), and is strictly
newer (`t.attestedAt < v.attestedAt`), `tombstoneGuardsLive pol live t = false`
— so superseded same-tier (or broader-label) tombstones are NOT permanently
pinned and expire cleanly at TTL! -/
theorem same_tier_newer_live_unpins_tombstone (pol : RetentionPolicy)
    (live : List Variant) {t : Variant}
    (hSameTierNewer : ∀ v ∈ live, v.kind = .live → v.ns = t.ns → v.key = t.key →
      pol.evictionPriority v = pol.evictionPriority t ∧
      (∀ l ∈ t.labels, l ∈ v.labels) ∧
      t.attestedAt < v.attestedAt) :
    tombstoneGuardsLive pol live t = false := by
  cases htKind : t.kind with
  | live => simp [tombstoneGuardsLive, htKind]
  | tombstone =>
    simp only [tombstoneGuardsLive, tombstoneBeats, htKind, beq_self_eq_true, Bool.true_and,
      List.any_eq_false]
    intro v hv
    simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, Bool.not_eq_true',
      decide_eq_true_eq, not_and]
    intro hV hGuard
    obtain ⟨hEqPrio, hSubLabels, hNewer⟩ := hSameTierNewer v hv hV.1.1 hV.1.2 hV.2
    rcases hGuard with hLt | ⟨_, (hGt | ⟨hEqAt, _⟩) | hAllF⟩
    · omega
    · omega
    · omega
    · have hAllT : (t.labels.all fun l => v.labels.contains l) = true :=
        List.all_eq_true.mpr fun l hl => List.contains_iff_mem.mpr (hSubLabels l hl)
      rw [hAllT] at hAllF
      cases hAllF

/-- **Priority-First LRU Eviction Order (`retention_priority_lru_order`):**
Within any namespace `ns`, among unprotected post-TTL candidates, `selectQuotaVictims`
NEVER evicts a strictly higher-priority variant before a kept lower-priority
variant, and within the same priority tier NEVER evicts a strictly more recently
used variant (`effectiveLastUsed`) before a kept older variant! -/
theorem retention_priority_lru_order (pol : RetentionPolicy)
    (touches : (Bytes × Bytes × Digest) → Nat) (ns : Bytes)
    (liveInNs allLive : List Variant)
    {vEvicted vKept : Variant}
    (hEv : vEvicted ∈ selectQuotaVictims pol touches ns liveInNs allLive)
    (hKeptIn : vKept ∈ liveInNs)
    (hKeptUnprot : pol.protectedByLive allLive vKept = false)
    (hKeptNotEv : vKept ∉ selectQuotaVictims pol touches ns liveInNs allLive) :
    evictLe pol.evictionPriority touches vEvicted vKept := by
  unfold selectQuotaVictims at hEv hKeptNotEv
  cases hQ : (pol.byNs ns).quotaBytes with
  | none => rw [hQ] at hEv; cases hEv
  | some quota =>
    rw [hQ] at hEv hKeptNotEv
    dsimp only at hEv hKeptNotEv
    let prot := liveInNs.filter fun v => pol.protectedByLive allLive v
    let unprot := liveInNs.filter fun v => !pol.protectedByLive allLive v
    let sorted := sortByEvict pol.evictionPriority touches unprot
    let splitRes := dropOldestUntilQuota pol.sizeOf quota (totalBytes pol.sizeOf prot) sorted
    have hApp : splitRes.1 ++ splitRes.2 = sorted :=
      dropOldestUntilQuota_append pol.sizeOf quota (totalBytes pol.sizeOf prot) sorted
    have hP : List.Pairwise (evictLe pol.evictionPriority touches)
        (splitRes.1 ++ splitRes.2) := by
      rw [hApp]; exact sortByEvict_pairwise pol.evictionPriority touches unprot
    have hKeptSorted : vKept ∈ sorted :=
      mem_sortByEvict.mpr (List.mem_filter.mpr ⟨hKeptIn, by simp [hKeptUnprot]⟩)
    rw [← hApp, List.mem_append] at hKeptSorted
    rcases hKeptSorted with hInEv | hInKept
    · exact absurd hInEv hKeptNotEv
    · exact pairwise_append_cross hP vEvicted hEv vKept hInKept

/-- **True LRU Eviction Order within Equal Priority (`retention_lru_order`):**
Within any namespace `ns`, among equal-priority unprotected post-TTL candidates,
NO strictly more recently used variant (`effectiveLastUsed`) is EVER evicted by
`selectQuotaVictims` before a strictly older variant that is kept! -/
theorem retention_lru_order (pol : RetentionPolicy)
    (touches : (Bytes × Bytes × Digest) → Nat) (ns : Bytes)
    (liveInNs allLive : List Variant)
    {vEvicted vKept : Variant}
    (hEv : vEvicted ∈ selectQuotaVictims pol touches ns liveInNs allLive)
    (hKeptIn : vKept ∈ liveInNs)
    (hKeptUnprot : pol.protectedByLive allLive vKept = false)
    (hKeptNotEv : vKept ∉ selectQuotaVictims pol touches ns liveInNs allLive)
    (hSamePrio : pol.evictionPriority vEvicted = pol.evictionPriority vKept := by rfl) :
    effectiveLastUsed touches vEvicted ≤ effectiveLastUsed touches vKept := by
  have hOrd := retention_priority_lru_order pol touches ns liveInNs allLive hEv hKeptIn hKeptUnprot hKeptNotEv
  rcases hOrd with hLt | ⟨_, hLe⟩
  · omega
  · exact hLe

private theorem totalBytes_le_of_subset_nodup (sizeOf : Variant → Nat) :
    ∀ {a b : List Variant}, a.Nodup → (∀ x ∈ a, x ∈ b) →
      totalBytes sizeOf a ≤ totalBytes sizeOf b
  | [], _, _, _ => by simp [totalBytes]
  | x :: xs, b, hNd, hSub => by
    have ⟨hxNotIn, hNdXs⟩ := List.nodup_cons.mp hNd
    have hxInB : x ∈ b := hSub x List.mem_cons_self
    have hSplit : ∃ b1 b2, b = b1 ++ x :: b2 := List.append_of_mem hxInB
    obtain ⟨b1, b2, rfl⟩ := hSplit
    have hSubRest : ∀ y ∈ xs, y ∈ b1 ++ b2 := by
      intro y hy
      have hIn := hSub y (List.mem_cons_of_mem _ hy)
      simp only [List.mem_append, List.mem_cons] at hIn ⊢
      rcases hIn with h1 | rfl | h2
      · exact .inl h1
      · exact absurd hy hxNotIn
      · exact .inr h2
    have ih := totalBytes_le_of_subset_nodup sizeOf hNdXs hSubRest
    simp only [totalBytes, totalBytes_append] at ih ⊢
    omega

private theorem sweepNamespace_respects_quota (pol : RetentionPolicy)
    (touchMap : (Bytes × Bytes × Digest) → Nat) (now : Nat)
    {live : List Variant} (hNd : live.Nodup) {ns : Bytes} {quota : Nat}
    (hQuota : (pol.byNs ns).quotaBytes = some quota)
    (hProtLe :
      let afterTtl := live.filter fun v =>
        v.ns != ns || pol.protectedByLive live v || !ttlExpired pol touchMap now v
      let liveInNs := afterTtl.filter fun v => v.ns == ns
      let prot := liveInNs.filter fun v => pol.protectedByLive afterTtl v
      totalBytes pol.sizeOf prot ≤ quota) :
    totalBytes pol.sizeOf ((sweepNamespace pol touchMap now live ns).filter fun u => u.ns == ns) ≤
      quota := by
  let afterTtl := live.filter fun v =>
    v.ns != ns || pol.protectedByLive live v || !ttlExpired pol touchMap now v
  let liveInNs := afterTtl.filter fun v => v.ns == ns
  let prot := liveInNs.filter fun v => pol.protectedByLive afterTtl v
  let unprot := liveInNs.filter fun v => !pol.protectedByLive afterTtl v
  let sorted := sortByEvict pol.evictionPriority touchMap unprot
  let splitRes := dropOldestUntilQuota pol.sizeOf quota (totalBytes pol.sizeOf prot) sorted
  have hQBound : totalBytes pol.sizeOf prot + totalBytes pol.sizeOf splitRes.2 ≤ quota :=
    dropOldestUntilQuota_respects_quota pol.sizeOf quota (totalBytes pol.sizeOf prot) hProtLe sorted
  have hSurvNodup : ((sweepNamespace pol touchMap now live ns).filter fun u => u.ns == ns).Nodup :=
    (sweepNamespace_nodup pol touchMap now hNd ns).filter _
  have hSub : ∀ v ∈ ((sweepNamespace pol touchMap now live ns).filter fun u => u.ns == ns),
      v ∈ prot ++ splitRes.2 := by
    intro v hv
    obtain ⟨hvStep, hVNsB⟩ := List.mem_filter.mp hv
    unfold sweepNamespace at hvStep
    obtain ⟨hvAfter, hNotVicB⟩ := List.mem_filter.mp hvStep
    have hNotVic : v ∉ selectQuotaVictims pol touchMap ns liveInNs afterTtl := by
      simpa only [Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not] using hNotVicB
    have hvLiveNs : v ∈ liveInNs := List.mem_filter.mpr ⟨hvAfter, hVNsB⟩
    by_cases hProt : pol.protectedByLive afterTtl v = true
    · exact List.mem_append_left _ (List.mem_filter.mpr ⟨hvLiveNs, hProt⟩)
    · have hProtF : pol.protectedByLive afterTtl v = false := Bool.eq_false_iff.mpr hProt
      have hvSorted : v ∈ sorted :=
        mem_sortByEvict.mpr (List.mem_filter.mpr ⟨hvLiveNs, by simp [hProtF]⟩)
      have hApp := dropOldestUntilQuota_append pol.sizeOf quota (totalBytes pol.sizeOf prot) sorted
      rw [← hApp, List.mem_append] at hvSorted
      rcases hvSorted with hInEv | hInKept
      · exfalso
        apply hNotVic
        unfold selectQuotaVictims
        rw [hQuota]
        exact hInEv
      · exact List.mem_append_right _ hInKept
  have hLe := totalBytes_le_of_subset_nodup pol.sizeOf hSurvNodup hSub
  rw [totalBytes_append] at hLe
  omega

private theorem sweepNamespaces_respects_quota (pol : RetentionPolicy)
    (touchMap : (Bytes × Bytes × Digest) → Nat) (now : Nat)
    {ns : Bytes} {quota : Nat} (hQuota : (pol.byNs ns).quotaBytes = some quota)
    (nss : List Bytes) :
    ∀ {live : List Variant}, live.Nodup → ns ∈ nss →
      (∀ sub : List Variant, sub.Nodup → (∀ x ∈ sub, x ∈ live) →
        totalBytes pol.sizeOf ((sub.filter fun u => u.ns == ns).filter fun u =>
          pol.protectedByLive sub u) ≤ quota) →
      totalBytes pol.sizeOf ((sweepNamespaces pol touchMap now live nss).filter fun u => u.ns == ns) ≤
        quota := by
  induction nss with
  | nil => intro _ _ hIn _; cases hIn
  | cons hd tl ih =>
    intro live hNd hIn hBound
    rcases List.mem_cons.mp hIn with rfl | hInTl
    · have hStepLe : totalBytes pol.sizeOf
          ((sweepNamespace pol touchMap now live ns).filter fun u => u.ns == ns) ≤ quota := by
        apply sweepNamespace_respects_quota pol touchMap now hNd hQuota
        exact hBound _ (hNd.filter _) (fun _ hx => (List.mem_filter.mp hx).1)
      have hFinalNd :
          ((sweepNamespaces pol touchMap now (sweepNamespace pol touchMap now live ns) tl).filter
            fun u => u.ns == ns).Nodup :=
        (sweepNamespaces_nodup pol touchMap now tl (sweepNamespace_nodup pol touchMap now hNd ns)).filter _
      have hSub : ∀ x ∈
          ((sweepNamespaces pol touchMap now (sweepNamespace pol touchMap now live ns) tl).filter
            fun u => u.ns == ns),
          x ∈ ((sweepNamespace pol touchMap now live ns).filter fun u => u.ns == ns) := by
        intro x hx
        obtain ⟨hxFinal, hxNs⟩ := List.mem_filter.mp hx
        exact List.mem_filter.mpr ⟨sweepNamespaces_subset pol touchMap now tl hxFinal, hxNs⟩
      exact Nat.le_trans (totalBytes_le_of_subset_nodup pol.sizeOf hFinalNd hSub) hStepLe
    · exact ih (sweepNamespace_nodup pol touchMap now hNd hd) hInTl
        (fun sub hSubNd hSub => hBound sub hSubNd fun x hx =>
          sweepNamespace_subset pol touchMap now live hd (hSub x hx))

/-- **Quota Enforcement (`retention_respects_quota`):**
For any deduplicated input `variants.Nodup`, any monotone protection policy,
and any namespace `ns` with `(pol.byNs ns).quotaBytes = some quota`, whenever
the initially protected variants (including live-guarding tombstones under
`effectivePolicy pol`) in `ns` do not exceed `quota`, the surviving variants in
`ns` after `planCompactionRetention` satisfy `totalBytes pol.sizeOf survivingInNs ≤ quota`! -/
theorem retention_respects_quota (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) {variants : List Variant} (hNodup : variants.Nodup)
    (hMono : ProtectedMonotone pol)
    {ns : Bytes} {quota : Nat} (hQuota : (pol.byNs ns).quotaBytes = some quota) :
    let notRecalled := variants.filter fun u => !isRecalled recalls u
    let initProt := (notRecalled.filter fun u => u.ns == ns).filter fun u =>
      (effectivePolicy pol).protectedByLive notRecalled u
    totalBytes pol.sizeOf initProt ≤ quota →
    totalBytes pol.sizeOf
      ((planCompactionRetention pol recalls touches now variants).survivingVariants.filter
        fun u => u.ns == ns) ≤ quota := by
  intro notRecalled initProt hProtLe
  unfold planCompactionRetention
  dsimp only
  let effPol := effectivePolicy pol
  let afterTombstones := notRecalled.filter fun v =>
    !(notRecalled.any fun t => tombstoneSupersedes t v || tombstoneSubsumesTombstone pol t v)
  let orderedNss := sortNsByRank effPol (distinctNamespaces afterTombstones)
  have hEffMono : ProtectedMonotone effPol := effectivePolicy_monotone hMono
  have hEffQuota : (effPol.byNs ns).quotaBytes = some quota := hQuota
  have hAfterNd : afterTombstones.Nodup := (hNodup.filter _).filter _
  by_cases hNsIn : ns ∈ orderedNss
  · apply sweepNamespaces_respects_quota effPol (mergeTouches touches) now hEffQuota orderedNss
      hAfterNd hNsIn
    intro sub hSubNd hSub
    have hSubNotRec : ∀ x ∈ sub, x ∈ notRecalled := fun x hx =>
      (List.mem_filter.mp (hSub x hx)).1
    have hProtSub : ∀ x ∈ ((sub.filter fun u => u.ns == ns).filter fun u =>
        effPol.protectedByLive sub u), x ∈ initProt := by
      intro x hx
      obtain ⟨hxNs, hxProt⟩ := List.mem_filter.mp hx
      obtain ⟨hxInSub, hEqNs⟩ := List.mem_filter.mp hxNs
      exact List.mem_filter.mpr
        ⟨List.mem_filter.mpr ⟨hSubNotRec x hxInSub, hEqNs⟩, hEffMono sub notRecalled hSubNotRec x hxProt⟩
    exact Nat.le_trans (totalBytes_le_of_subset_nodup pol.sizeOf ((hSubNd.filter _).filter _) hProtSub)
      hProtLe
  · have hEmpty : ((sweepNamespaces effPol (mergeTouches touches) now afterTombstones orderedNss).filter
        fun u => u.ns == ns) = [] := by
      cases hList : (sweepNamespaces effPol (mergeTouches touches) now afterTombstones orderedNss).filter
          fun u => u.ns == ns with
      | nil => rfl
      | cons hd tl =>
        exfalso
        have hMem : hd ∈ (sweepNamespaces effPol (mergeTouches touches) now afterTombstones orderedNss).filter
            fun u => u.ns == ns := by rw [hList]; exact List.mem_cons_self
        obtain ⟨hInSurv, hEqNs⟩ := List.mem_filter.mp hMem
        have hInAfter := sweepNamespaces_subset effPol (mergeTouches touches) now orderedNss hInSurv
        apply hNsIn
        exact mem_sortNsByRank.mpr (mem_distinctNamespaces.mpr ⟨hd, hInAfter, beq_iff_eq.mp hEqNs⟩)
    rw [hEmpty]
    simp [totalBytes]

/-- Exact characterization of `planCompactionRetention` under `ttlOnlyPolicy`
on a live-only candidate set (`∀ u ∈ variants, u.kind = .live`): a variant
`v ∈ variants` survives iff it is not recalled and its idle TTL has not expired. -/
theorem planCompactionRetention_ttlOnly_mem (variantTtl : Nat) (recalls : RecallSet)
    (now : Nat) {variants : List Variant} (hAllLive : ∀ u ∈ variants, u.kind = .live)
    {v : Variant} (hv : v ∈ variants) :
    v ∈ (planCompactionRetention (ttlOnlyPolicy variantTtl) recalls [] now variants).survivingVariants ↔
      isRecalled recalls v = false ∧ ¬(v.attestedAt + variantTtl ≤ now) := by
  let effPol := effectivePolicy (ttlOnlyPolicy variantTtl)
  have hTtl : ∀ u, ttlExpired effPol (mergeTouches []) now u =
      decide (u.attestedAt + variantTtl ≤ now) := fun u => by
    simp [effPol, effectivePolicy, ttlExpired, ttlOnlyPolicy, effectiveLastUsed, mergeTouches]
  have hSweep : ∀ (nss : List Bytes) (live : List Variant),
      (∀ u ∈ live, u.kind = .live) →
      ((v ∈ sweepNamespaces effPol (mergeTouches []) now live nss) ↔
        (v ∈ live ∧ (v.ns ∈ nss → ¬(v.attestedAt + variantTtl ≤ now)))) := by
    intro nss
    induction nss with
    | nil => intro live _; simp [sweepNamespaces]
    | cons ns rest ih =>
      intro live hLiveAll
      have hStepLive : ∀ u ∈ sweepNamespace effPol (mergeTouches []) now live ns, u.kind = .live :=
        fun u hu => hLiveAll u (sweepNamespace_subset effPol (mergeTouches []) now live ns hu)
      rw [sweepNamespaces, ih _ hStepLive]
      have hStep : v ∈ sweepNamespace effPol (mergeTouches []) now live ns ↔
          v ∈ live ∧ (v.ns = ns → ¬(v.attestedAt + variantTtl ≤ now)) := by
        unfold sweepNamespace
        dsimp only
        have hVic : selectQuotaVictims effPol (mergeTouches []) ns
            ((live.filter fun u =>
              u.ns != ns || effPol.protectedByLive live u ||
                !ttlExpired effPol (mergeTouches []) now u).filter fun u => u.ns == ns)
            (live.filter fun u =>
              u.ns != ns || effPol.protectedByLive live u ||
                !ttlExpired effPol (mergeTouches []) now u) = [] := by
          simp [selectQuotaVictims, effPol, effectivePolicy, ttlOnlyPolicy]
        rw [hVic]
        simp only [List.mem_filter, List.contains_nil, Bool.not_false, and_true,
          Bool.or_eq_true, Bool.not_eq_true', bne_iff_ne, hTtl v, decide_eq_false_iff_not]
        have hProtF : effPol.protectedByLive live v = false := by
          simp [effPol, effectivePolicy, ttlOnlyPolicy, tombstoneGuardsLive, hAllLive v hv]
        rw [hProtF]
        simp only [Bool.false_eq_true, or_false]
        constructor
        · rintro ⟨hIn, hNe | hNotExp⟩
          · exact ⟨hIn, fun hEq => absurd hEq hNe⟩
          · exact ⟨hIn, fun _ => hNotExp⟩
        · rintro ⟨hIn, hImp⟩
          by_cases hEq : v.ns = ns
          · exact ⟨hIn, .inr (hImp hEq)⟩
          · exact ⟨hIn, .inl hEq⟩
      rw [hStep]
      constructor
      · rintro ⟨⟨hIn, hHd⟩, hTl⟩
        refine ⟨hIn, fun hMem => ?_⟩
        rcases List.mem_cons.mp hMem with rfl | hR
        · exact hHd rfl
        · exact hTl hR
      · rintro ⟨hIn, hAll⟩
        exact ⟨⟨hIn, fun hEq => hAll (hEq ▸ List.mem_cons_self)⟩,
          fun hR => hAll (List.mem_cons_of_mem _ hR)⟩
  unfold planCompactionRetention
  dsimp only
  have hAfterEq : ((variants.filter fun u => !isRecalled recalls u).filter fun u =>
      !((variants.filter fun w => !isRecalled recalls w).any
        fun t => tombstoneSupersedes t u || tombstoneSubsumesTombstone (ttlOnlyPolicy variantTtl) t u)) =
      (variants.filter fun u => !isRecalled recalls u) := by
    apply List.filter_eq_self.mpr
    intro u hu
    simp only [Bool.not_eq_true', List.any_eq_false]
    intro t ht
    have htLive := hAllLive t (List.mem_filter.mp ht).1
    simp [tombstoneSupersedes, tombstoneSubsumesTombstone, htLive]
  rw [hAfterEq, hSweep _ _ (fun u hu => hAllLive u (List.mem_filter.mp hu).1)]
  constructor
  · rintro ⟨hNotRec, hExp⟩
    obtain ⟨_, hRecF⟩ := List.mem_filter.mp hNotRec
    simp only [Bool.not_eq_true'] at hRecF
    refine ⟨hRecF, hExp (mem_sortNsByRank.mpr (mem_distinctNamespaces.mpr ⟨v, hNotRec, rfl⟩))⟩
  · rintro ⟨hRecF, hNotExp⟩
    exact ⟨List.mem_filter.mpr ⟨hv, by simp [hRecF]⟩, fun _ => hNotExp⟩

/-- **Orphan Touch Pruning (`retention_prunes_orphan_touches`):**
Every `ns = "access"` touch surviving `planCompactionRetention` references an
actual surviving variant in `survivingVariants`! -/
theorem retention_prunes_orphan_touches (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant)
    {t : AccessTouch}
    (ht : t ∈ (planCompactionRetention pol recalls touches now variants).survivingTouches) :
    ∃ v ∈ (planCompactionRetention pol recalls touches now variants).survivingVariants,
      v.ns = t.targetNs ∧ v.key = t.targetKey ∧ v.variantId = t.targetVariantId := by
  unfold planCompactionRetention at ht ⊢
  dsimp only at ht ⊢
  obtain ⟨_, hAny⟩ := List.mem_filter.mp ht
  obtain ⟨v, hv, hCond⟩ := List.any_eq_true.mp hAny
  simp only [Bool.and_eq_true, beq_iff_eq] at hCond
  exact ⟨v, hv, hCond.1.1, hCond.1.2, hCond.2⟩

/-! ## Fixed-Point Compaction Retention for Intra-Namespace Dependency Chains -/

/-- Helper loop iterating single-pass `planCompactionRetention` up to `fuel`
steps, stopping early as soon as a pass removes no variants. -/
def fixpointSurviving (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) : Nat → List Variant → List Variant
  | 0, cur => cur
  | fuel + 1, cur =>
    let next := (planCompactionRetention pol recalls touches now cur).survivingVariants
    if next.length == cur.length then next else fixpointSurviving pol recalls touches now fuel next

/-- Iterates `planCompactionRetention` until a fixed point is reached (bounded
by `variants.length + 1` passes). Cascading intra-namespace dependency graphs
(such as OCI tags → indexes → leaf manifests → referrers → blobs inside the
single namespace `ns = "oci"`) are swept completely in one compaction run while
preserving every safety theorem of `planCompactionRetention`. -/
def planCompactionRetentionFixpoint (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant) : RetentionPlan :=
  let survivors := fixpointSurviving pol recalls touches now (variants.length + 1) variants
  let evicted := variants.filter fun v => !survivors.contains v
  let keptTouches := touches.filter fun t =>
    survivors.any fun v =>
      (v.ns == t.targetNs) && (v.key == t.targetKey) && (v.variantId == t.targetVariantId)
  ⟨survivors, evicted, keptTouches⟩

private theorem planCompactionRetention_subset (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant) {v : Variant}
    (hv : v ∈ (planCompactionRetention pol recalls touches now variants).survivingVariants) :
    v ∈ variants := by
  unfold planCompactionRetention at hv
  exact (List.mem_filter.mp (List.mem_filter.mp
    (sweepNamespaces_subset (effectivePolicy pol) (mergeTouches touches) now _ hv)).1).1

private theorem fixpointSurviving_subset (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (fuel : Nat) :
    ∀ {cur : List Variant} {v : Variant},
      v ∈ fixpointSurviving pol recalls touches now fuel cur → v ∈ cur := by
  induction fuel with
  | zero => intro _ _ hv; exact hv
  | succ k ih =>
    intro cur v hv
    unfold fixpointSurviving at hv
    dsimp only at hv
    split at hv
    · exact planCompactionRetention_subset pol recalls touches now cur hv
    · exact planCompactionRetention_subset pol recalls touches now cur (ih hv)

/-- Every survivor of `planCompactionRetentionFixpoint` is also a survivor of the
first single-pass `planCompactionRetention`. -/
theorem fixpoint_subset_single_pass (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant) {v : Variant}
    (hv : v ∈ (planCompactionRetentionFixpoint pol recalls touches now variants).survivingVariants) :
    v ∈ (planCompactionRetention pol recalls touches now variants).survivingVariants := by
  unfold planCompactionRetentionFixpoint at hv
  dsimp only at hv
  unfold fixpointSurviving at hv
  dsimp only at hv
  split at hv
  · exact hv
  · exact fixpointSurviving_subset pol recalls touches now variants.length hv

/-- **Fixed-Point Recalls Override Everything:** No recalled variant EVER
survives `planCompactionRetentionFixpoint`. -/
theorem fixpoint_drops_all_recalled (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant)
    {v : Variant} (hRec : isRecalled recalls v = true) :
    v ∉ (planCompactionRetentionFixpoint pol recalls touches now variants).survivingVariants := by
  unfold planCompactionRetentionFixpoint
  dsimp only
  unfold fixpointSurviving
  dsimp only
  split
  · exact retention_drops_all_recalled pol recalls touches now variants hRec
  · intro hv
    exact retention_drops_all_recalled pol recalls touches now variants hRec
      (fixpointSurviving_subset pol recalls touches now variants.length hv)

private theorem fixpointSurviving_preserves_protected (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (hMono : ProtectedMonotone pol) (fuel : Nat) :
    ∀ {cur : List Variant} {v : Variant},
      v ∈ cur → isRecalled recalls v = false →
      (∀ t ∈ cur, isRecalled recalls t = false → tombstoneSupersedes t v = false) →
      (∀ t ∈ cur, isRecalled recalls t = false → tombstoneSubsumesTombstone pol t v = false) →
      pol.protectedByLive (fixpointSurviving pol recalls touches now fuel cur) v = true →
      v ∈ fixpointSurviving pol recalls touches now fuel cur := by
  induction fuel with
  | zero => intro _ _ hv _ _ _ _; exact hv
  | succ k ih =>
    intro cur v hv hNotRec hNotSup hNotSub hProt
    unfold fixpointSurviving at hProt ⊢
    dsimp only at hProt ⊢
    by_cases hStop : ((planCompactionRetention pol recalls touches now cur).survivingVariants.length == cur.length) = true
    · simp only [hStop, ↓reduceIte] at hProt ⊢
      exact retention_preserves_protected pol recalls touches now cur hMono hv hNotRec hNotSup hNotSub hProt
    · simp only [hStop] at hProt ⊢
      have hProtNext :
          pol.protectedByLive (planCompactionRetention pol recalls touches now cur).survivingVariants v = true :=
        hMono _ _ (fun _ hx => fixpointSurviving_subset pol recalls touches now k hx) v hProt
      have hvNext : v ∈ (planCompactionRetention pol recalls touches now cur).survivingVariants :=
        retention_preserves_protected pol recalls touches now cur hMono hv hNotRec hNotSup hNotSub hProtNext
      exact ih hvNext hNotRec
        (fun t ht hRec => hNotSup t (planCompactionRetention_subset pol recalls touches now cur ht) hRec)
        (fun t ht hRec => hNotSub t (planCompactionRetention_subset pol recalls touches now cur ht) hRec)
        hProt

/-- **Fixed-Point Protected Variants Never Evicted:** Under any monotone
protection predicate, any non-recalled, non-tombstoned variant `v ∈ variants`
protected by the final fixed-point surviving set ALWAYS survives
`planCompactionRetentionFixpoint`! -/
theorem fixpoint_preserves_protected (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant)
    (hMono : ProtectedMonotone pol)
    {v : Variant} (hv : v ∈ variants) (hNotRec : isRecalled recalls v = false)
    (hNotSup : ∀ t ∈ variants, isRecalled recalls t = false → tombstoneSupersedes t v = false)
    (hNotSub : ∀ t ∈ variants, isRecalled recalls t = false → tombstoneSubsumesTombstone pol t v = false)
    (hProt : pol.protectedByLive
      (planCompactionRetentionFixpoint pol recalls touches now variants).survivingVariants v = true) :
    v ∈ (planCompactionRetentionFixpoint pol recalls touches now variants).survivingVariants :=
  fixpointSurviving_preserves_protected pol recalls touches now hMono (variants.length + 1)
    hv hNotRec hNotSup hNotSub hProt

/-- **Fixed-Point No Tombstone Resurrection:** No `.live` variant superseded by
a non-recalled `.tombstone` ever survives `planCompactionRetentionFixpoint`. -/
theorem fixpoint_no_tombstone_resurrection (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant)
    {t v : Variant} (ht : t ∈ variants) (hNotRecT : isRecalled recalls t = false)
    (hSup : tombstoneSupersedes t v = true) :
    v ∉ (planCompactionRetentionFixpoint pol recalls touches now variants).survivingVariants := by
  intro hv
  exact retention_no_tombstone_resurrection pol recalls touches now variants ht hNotRecT hSup
    (fixpoint_subset_single_pass pol recalls touches now variants hv)

/-- **Fixed-Point Orphan Touch Pruning:** Every `ns = "access"` touch surviving
`planCompactionRetentionFixpoint` references an actual surviving variant. -/
theorem fixpoint_prunes_orphan_touches (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant)
    {t : AccessTouch}
    (ht : t ∈ (planCompactionRetentionFixpoint pol recalls touches now variants).survivingTouches) :
    ∃ v ∈ (planCompactionRetentionFixpoint pol recalls touches now variants).survivingVariants,
      v.ns = t.targetNs ∧ v.key = t.targetKey ∧ v.variantId = t.targetVariantId := by
  unfold planCompactionRetentionFixpoint at ht ⊢
  dsimp only at ht ⊢
  obtain ⟨_, hAny⟩ := List.mem_filter.mp ht
  obtain ⟨v, hv, hCond⟩ := List.any_eq_true.mp hAny
  simp only [Bool.and_eq_true, beq_iff_eq] at hCond
  exact ⟨v, hv, hCond.1.1, hCond.1.2, hCond.2⟩

private theorem sweepNamespace_sublist (pol : RetentionPolicy)
    (touchMap : (Bytes × Bytes × Digest) → Nat) (now : Nat)
    (live : List Variant) (ns : Bytes) :
    (sweepNamespace pol touchMap now live ns).Sublist live := by
  unfold sweepNamespace
  exact (List.filter_sublist).trans List.filter_sublist

private theorem sweepNamespaces_sublist (pol : RetentionPolicy)
    (touchMap : (Bytes × Bytes × Digest) → Nat) (now : Nat) (nss : List Bytes) :
    ∀ (live : List Variant), (sweepNamespaces pol touchMap now live nss).Sublist live := by
  induction nss with
  | nil => intro live; exact List.Sublist.refl live
  | cons ns rest ih =>
    intro live
    exact (ih _).trans (sweepNamespace_sublist pol touchMap now live ns)

private theorem planCompactionRetention_sublist (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant) :
    (planCompactionRetention pol recalls touches now variants).survivingVariants.Sublist variants := by
  unfold planCompactionRetention
  exact ((sweepNamespaces_sublist (effectivePolicy pol) (mergeTouches touches) now _ _).trans
    List.filter_sublist).trans List.filter_sublist

private theorem fixpointSurviving_sublist (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (fuel : Nat) :
    ∀ (cur : List Variant), (fixpointSurviving pol recalls touches now fuel cur).Sublist cur := by
  induction fuel with
  | zero => intro cur; exact List.Sublist.refl cur
  | succ k ih =>
    intro cur
    unfold fixpointSurviving
    dsimp only
    split
    · exact planCompactionRetention_sublist pol recalls touches now cur
    · exact (ih _).trans (planCompactionRetention_sublist pol recalls touches now cur)

private theorem fixpointSurviving_trusted_tombstone_blocks_cross_tier_resurrection
    (pol : RetentionPolicy) (recalls : RecallSet) (touches : List AccessTouch) (now : Nat)
    (hMono : ProtectedMonotone pol) :
    ∀ (fuel : Nat) (cur : List Variant) {t v : Variant},
      t ∈ cur → isRecalled recalls t = false → t.kind = .tombstone →
      (∀ u ∈ cur, isRecalled recalls u = false → tombstoneSubsumesTombstone pol u t = false) →
      v ∈ fixpointSurviving pol recalls touches now fuel cur →
      v.kind = .live → v.ns = t.ns → v.key = t.key →
      pol.evictionPriority v < pol.evictionPriority t →
      t ∈ fixpointSurviving pol recalls touches now fuel cur
  | 0, _, _, _, ht, _, _, _, _, _, _, _, _ => ht
  | fuel + 1, cur, t, v, ht, hNotRecT, htKind, hNotSub, hvSurv, hvKind, hSameNs, hSameKey, hLowerPrio => by
    unfold fixpointSurviving at hvSurv ⊢
    dsimp only at hvSurv ⊢
    split at hvSurv
    · rename_i hEq
      simp only [hEq, ↓reduceIte]
      exact trusted_tombstone_blocks_cross_tier_resurrection pol recalls touches now cur hMono
        ht hNotRecT htKind hNotSub hvSurv hvKind hSameNs hSameKey hLowerPrio
    · rename_i hNe
      simp only [hNe]
      have hvNext : v ∈ (planCompactionRetention pol recalls touches now cur).survivingVariants :=
        (fixpointSurviving_sublist pol recalls touches now fuel _).subset hvSurv
      have htNext : t ∈ (planCompactionRetention pol recalls touches now cur).survivingVariants :=
        trusted_tombstone_blocks_cross_tier_resurrection pol recalls touches now cur hMono
          ht hNotRecT htKind hNotSub hvNext hvKind hSameNs hSameKey hLowerPrio
      have hNotSubNext :
          ∀ u ∈ (planCompactionRetention pol recalls touches now cur).survivingVariants,
            isRecalled recalls u = false → tombstoneSubsumesTombstone pol u t = false :=
        fun u hu => hNotSub u ((planCompactionRetention_sublist pol recalls touches now cur).subset hu)
      exact fixpointSurviving_trusted_tombstone_blocks_cross_tier_resurrection pol recalls touches
        now hMono fuel _ htNext hNotRecT htKind hNotSubNext hvSurv hvKind hSameNs hSameKey hLowerPrio

/-- **Fixed-Point Cross-Tier Tombstone Anti-Resurrection
(`fixpoint_trusted_tombstone_blocks_cross_tier_resurrection`):**
Across ALL iterations of `planCompactionRetentionFixpoint`, any non-recalled,
non-subsumed higher-priority `.tombstone` `t ∈ variants` ALWAYS outlives every
surviving lower-priority `.live` variant `v` for `(t.ns, t.key)`, even when
`v.attestedAt > t.attestedAt`! -/
theorem fixpoint_trusted_tombstone_blocks_cross_tier_resurrection (pol : RetentionPolicy)
    (recalls : RecallSet) (touches : List AccessTouch) (now : Nat) (variants : List Variant)
    (hMono : ProtectedMonotone pol)
    {t v : Variant} (ht : t ∈ variants) (hNotRecT : isRecalled recalls t = false)
    (htKind : t.kind = .tombstone)
    (hNotSub : ∀ u ∈ variants, isRecalled recalls u = false → tombstoneSubsumesTombstone pol u t = false)
    (hvSurv : v ∈ (planCompactionRetentionFixpoint pol recalls touches now variants).survivingVariants)
    (hvKind : v.kind = .live) (hSameNs : v.ns = t.ns) (hSameKey : v.key = t.key)
    (hLowerPrio : pol.evictionPriority v < pol.evictionPriority t) :
    t ∈ (planCompactionRetentionFixpoint pol recalls touches now variants).survivingVariants :=
  fixpointSurviving_trusted_tombstone_blocks_cross_tier_resurrection pol recalls touches now hMono
    (variants.length + 1) variants ht hNotRecT htKind hNotSub hvSurv hvKind hSameNs hSameKey hLowerPrio

private theorem fixpointSurviving_is_fixed_point (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (fuel : Nat) :
    ∀ (cur : List Variant), cur.length < fuel →
      let fp := fixpointSurviving pol recalls touches now fuel cur
      (planCompactionRetention pol recalls touches now fp).survivingVariants = fp := by
  induction fuel with
  | zero => intro cur hLt; omega
  | succ k ih =>
    intro cur hLt
    let next := (planCompactionRetention pol recalls touches now cur).survivingVariants
    have hSub : next.Sublist cur := planCompactionRetention_sublist pol recalls touches now cur
    have hLenLe : next.length ≤ cur.length := hSub.length_le
    unfold fixpointSurviving
    dsimp only
    by_cases hEqLen : (next.length == cur.length) = true
    · simp only [next] at hEqLen
      simp only [hEqLen, ↓reduceIte]
      have hEq : next = cur := hSub.eq_of_length (beq_iff_eq.mp hEqLen)
      change (planCompactionRetention pol recalls touches now next).survivingVariants = next
      rw [hEq]
      exact hEq
    · simp only [next] at hEqLen
      simp only [hEqLen]
      have hNeLen : next.length ≠ cur.length := by
        intro h; exact hEqLen (beq_iff_eq.mpr h)
      have hNextLt : next.length < k := by omega
      exact ih next hNextLt

/-- **Fixed-Point Convergence (`fixpoint_is_fixed_point`):**
Running another pass of `planCompactionRetention` on the surviving variants of
`planCompactionRetentionFixpoint` removes zero additional variants — the
returned surviving set is a true fixed point! -/
theorem fixpoint_is_fixed_point (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant) :
    let plan := planCompactionRetentionFixpoint pol recalls touches now variants
    (planCompactionRetention pol recalls touches now plan.survivingVariants).survivingVariants =
      plan.survivingVariants :=
  fixpointSurviving_is_fixed_point pol recalls touches now (variants.length + 1) variants
    (Nat.lt_succ_self variants.length)

/-- **Fixed-Point Quota Enforcement (`fixpoint_respects_quota`):**
Because every subsequent pass monotonically shrinks the surviving set from
pass 1, `planCompactionRetentionFixpoint` preserves the per-namespace quota
bound of `retention_respects_quota`! -/
theorem fixpoint_respects_quota (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) {variants : List Variant}
    (hNd : variants.Nodup) (hMono : ProtectedMonotone pol)
    {ns : Bytes} {quota : Nat} (hQuota : (pol.byNs ns).quotaBytes = some quota)
    (hInitProtLe :
      let notRec := variants.filter fun u => !isRecalled recalls u
      totalBytes pol.sizeOf
        ((notRec.filter fun u => u.ns == ns).filter fun u =>
          (effectivePolicy pol).protectedByLive notRec u) ≤
        quota) :
    totalBytes pol.sizeOf
      ((planCompactionRetentionFixpoint pol recalls touches now variants).survivingVariants.filter
        fun v => v.ns == ns) ≤ quota := by
  have hPass1 :
      totalBytes pol.sizeOf
        ((planCompactionRetention pol recalls touches now variants).survivingVariants.filter
          fun v => v.ns == ns) ≤ quota :=
    retention_respects_quota pol recalls touches now hNd hMono hQuota hInitProtLe
  have hSubPass1 :
      (planCompactionRetentionFixpoint pol recalls touches now variants).survivingVariants.Sublist
        (planCompactionRetention pol recalls touches now variants).survivingVariants := by
    unfold planCompactionRetentionFixpoint
    dsimp only
    unfold fixpointSurviving
    dsimp only
    split
    · exact List.Sublist.refl _
    · exact fixpointSurviving_sublist pol recalls touches now variants.length _
  have hPass1Nd :
      (planCompactionRetention pol recalls touches now variants).survivingVariants.Nodup :=
    hNd.sublist (planCompactionRetention_sublist pol recalls touches now variants)
  have hFpNd :
      ((planCompactionRetentionFixpoint pol recalls touches now variants).survivingVariants.filter
        fun v => v.ns == ns).Nodup :=
    (hPass1Nd.sublist hSubPass1).filter _
  have hSubMem :
      ∀ v ∈ ((planCompactionRetentionFixpoint pol recalls touches now variants).survivingVariants.filter
          fun v => v.ns == ns),
        v ∈ ((planCompactionRetention pol recalls touches now variants).survivingVariants.filter
          fun v => v.ns == ns) := by
    intro v hv
    obtain ⟨hvFp, hvNs⟩ := List.mem_filter.mp hv
    exact List.mem_filter.mpr ⟨hSubPass1.subset hvFp, hvNs⟩
  exact Nat.le_trans (totalBytes_le_of_subset_nodup pol.sizeOf hFpNd hSubMem) hPass1

end Terrane.Multimap.Retention
