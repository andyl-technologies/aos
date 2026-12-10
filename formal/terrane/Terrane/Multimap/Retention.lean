import Terrane.Multimap.Manifest
import Terrane.Provenance.Recall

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

/-- Default TTL-only retention policy matching `CatalogTiming.variantTtl`
(with no byte quota and no cross-variant protection). -/
def ttlOnlyPolicy (variantTtl : Nat) : RetentionPolicy where
  byNs := fun _ => { ttl := some variantTtl, quotaBytes := none }
  sizeOf := fun _ => 0
  protectedByLive := fun _ _ => false

/-- Whether variant `v` has exceeded its namespace's idle TTL at server time
`now`, accounting for `ns = "access"` LRU touches via `effectiveLastUsed`. -/
def ttlExpired (pol : RetentionPolicy) (touches : (Bytes × Bytes × Digest) → Nat)
    (now : Nat) (v : Variant) : Bool :=
  match (pol.byNs v.ns).ttl with
  | none => false
  | some ttl => decide (effectiveLastUsed touches v + ttl ≤ now)

/-- Strict total LRU ordering on variants: ascending `effectiveLastUsed`, with
tie-break on `variantId.bytes` (oldest / least recently used first). -/
def lruLt (touches : (Bytes × Bytes × Digest) → Nat) (a b : Variant) : Bool :=
  decide (effectiveLastUsed touches a < effectiveLastUsed touches b) ||
    ((effectiveLastUsed touches a == effectiveLastUsed touches b) &&
      decide (a.variantId.bytes < b.variantId.bytes))

/-- Inserts `v` into a list sorted ascending by `lruLt touches`. -/
def insertByLru (touches : (Bytes × Bytes × Digest) → Nat) (v : Variant) :
    List Variant → List Variant
  | [] => [v]
  | hd :: tl =>
    if lruLt touches v hd then v :: hd :: tl
    else hd :: insertByLru touches v tl

/-- Sorts variants ascending by `(effectiveLastUsed, variantId)` (oldest first). -/
def sortByLru (touches : (Bytes × Bytes × Digest) → Nat) : List Variant → List Variant
  | [] => []
  | v :: rest => insertByLru touches v (sortByLru touches rest)

private theorem lru_le_of_not_lt {touches : (Bytes × Bytes × Digest) → Nat} {a b : Variant}
    (h : lruLt touches b a = false) :
    effectiveLastUsed touches a ≤ effectiveLastUsed touches b := by
  simp only [lruLt, Bool.or_eq_false_iff, decide_eq_false_iff_not] at h
  omega

private theorem lru_le_of_lt {touches : (Bytes × Bytes × Digest) → Nat} {a b : Variant}
    (h : lruLt touches a b = true) :
    effectiveLastUsed touches a ≤ effectiveLastUsed touches b := by
  simp only [lruLt, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
  rcases h with hLt | ⟨hEq, _⟩ <;> omega

private theorem mem_insertByLru {touches : (Bytes × Bytes × Digest) → Nat}
    {x v : Variant} {xs : List Variant} :
    x ∈ insertByLru touches v xs ↔ x = v ∨ x ∈ xs := by
  induction xs with
  | nil => simp [insertByLru]
  | cons hd tl ih =>
    unfold insertByLru
    split
    · simp
    · simp only [List.mem_cons, ih]
      constructor
      · rintro (rfl | rfl | h); exact .inr (.inl rfl); exact .inl rfl; exact .inr (.inr h)
      · rintro (rfl | rfl | h); exact .inr (.inl rfl); exact .inl rfl; exact .inr (.inr h)

theorem mem_sortByLru {touches : (Bytes × Bytes × Digest) → Nat} {x : Variant} {xs : List Variant} :
    x ∈ sortByLru touches xs ↔ x ∈ xs := by
  induction xs with
  | nil => simp [sortByLru]
  | cons v rest ih => simp [sortByLru, mem_insertByLru, ih]

private theorem pairwise_insertByLru {touches : (Bytes × Bytes × Digest) → Nat}
    {v : Variant} {xs : List Variant}
    (hP : List.Pairwise (fun a b => effectiveLastUsed touches a ≤ effectiveLastUsed touches b) xs) :
    List.Pairwise (fun a b => effectiveLastUsed touches a ≤ effectiveLastUsed touches b)
      (insertByLru touches v xs) := by
  induction xs with
  | nil => simp [insertByLru]
  | cons hd tl ih =>
    have ⟨hHd, hTl⟩ := List.pairwise_cons.mp hP
    unfold insertByLru
    cases hLt : lruLt touches v hd
    · simp only [Bool.false_eq_true, ↓reduceIte]
      refine List.pairwise_cons.mpr ⟨fun y hy => ?_, ih hTl⟩
      rcases mem_insertByLru.mp hy with rfl | hInTl
      · exact lru_le_of_not_lt hLt
      · exact hHd y hInTl
    · simp only [↓reduceIte]
      refine List.pairwise_cons.mpr ⟨fun y hy => ?_, hP⟩
      rcases List.mem_cons.mp hy with rfl | hInTl
      · exact lru_le_of_lt hLt
      · exact Nat.le_trans (lru_le_of_lt hLt) (hHd y hInTl)

/-- `sortByLru` produces a list monotonically non-decreasing in `effectiveLastUsed`. -/
theorem sortByLru_pairwise_le (touches : (Bytes × Bytes × Digest) → Nat) (xs : List Variant) :
    List.Pairwise (fun a b => effectiveLastUsed touches a ≤ effectiveLastUsed touches b)
      (sortByLru touches xs) := by
  induction xs with
  | nil => simp [sortByLru]
  | cons v rest ih => exact pairwise_insertByLru ih

/-- Total byte weight of a list of variants under `sizeOf`. -/
def totalBytes (sizeOf : Variant → Nat) : List Variant → Nat
  | [] => 0
  | v :: rest => sizeOf v + totalBytes sizeOf rest

theorem totalBytes_append (sizeOf : Variant → Nat) (a b : List Variant) :
    totalBytes sizeOf (a ++ b) = totalBytes sizeOf a + totalBytes sizeOf b := by
  induction a with
  | nil => simp [totalBytes]
  | cons x xs ih => simp [totalBytes, ih, Nat.add_assoc]

private theorem totalBytes_insertByLru (sizeOf : Variant → Nat)
    (touches : (Bytes × Bytes × Digest) → Nat) (v : Variant) (xs : List Variant) :
    totalBytes sizeOf (insertByLru touches v xs) = sizeOf v + totalBytes sizeOf xs := by
  induction xs with
  | nil => simp [insertByLru, totalBytes]
  | cons hd tl ih =>
    unfold insertByLru
    split
    · simp [totalBytes]
    · simp [totalBytes, ih]; omega

theorem totalBytes_sortByLru (sizeOf : Variant → Nat)
    (touches : (Bytes × Bytes × Digest) → Nat) (xs : List Variant) :
    totalBytes sizeOf (sortByLru touches xs) = totalBytes sizeOf xs := by
  induction xs with
  | nil => rfl
  | cons v rest ih => simp [sortByLru, totalBytes_insertByLru, totalBytes, ih]

/-- Walks an LRU-sorted list of unprotected candidates (oldest first), evicting
a prefix until `protectedBytes + totalBytes sizeOf remaining ≤ quota`. Returns
`(evictedPrefix, keptSuffix)`. -/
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

/-- Selects the exact LRU victim list for namespace `ns` given the non-recalled,
post-TTL variants `liveInNs` in `ns` and full live set `allLive`: never evicts
variants where `pol.protectedByLive allLive v = true`, and evicts oldest
unprotected variants first until `totalBytes ≤ quotaBytes`. -/
def selectQuotaVictims (pol : RetentionPolicy) (touches : (Bytes × Bytes × Digest) → Nat)
    (ns : Bytes) (liveInNs allLive : List Variant) : List Variant :=
  match (pol.byNs ns).quotaBytes with
  | none => []
  | some quota =>
    let prot := liveInNs.filter fun v => pol.protectedByLive allLive v
    let unprot := liveInNs.filter fun v => !pol.protectedByLive allLive v
    let sorted := sortByLru touches unprot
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
    have hInSorted : v ∈ sortByLru touches (liveInNs.filter fun v => !pol.protectedByLive allLive v) := by
      have hApp := dropOldestUntilQuota_append pol.sizeOf quota
        (totalBytes pol.sizeOf (liveInNs.filter fun v => pol.protectedByLive allLive v))
        (sortByLru touches (liveInNs.filter fun v => !pol.protectedByLive allLive v))
      rw [← hApp]
      exact List.mem_append_left _ hv
    have hInFilt := (mem_sortByLru).mp hInSorted
    obtain ⟨hMem, hNotProt⟩ := List.mem_filter.mp hInFilt
    simp only [Bool.not_eq_true'] at hNotProt
    exact ⟨hMem, hNotProt⟩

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
private def distinctNamespaces : List Variant → List Bytes
  | [] => []
  | v :: rest =>
    let tail := distinctNamespaces rest
    if tail.contains v.ns then tail else v.ns :: tail

private theorem mem_distinctNamespaces {ns : Bytes} {vs : List Variant} :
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

/-- **Single Deterministic Compaction Retention Pass (`planCompactionRetention`):**
1. Evicts EVERY recalled variant unconditionally (regardless of TTL, touches,
   or `protectedByLive`).
2. Evicts unprotected variants whose `effectiveLastUsed + ttl ≤ now`.
3. Within each namespace, runs `selectQuotaVictims` (true LRU over unprotected
   survivors) to enforce `quotaBytes`.
4. Prunes every `ns = "access"` touch record whose target variant did not
   survive into `survivingVariants`. -/
def planCompactionRetention (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant) : RetentionPlan :=
  let touchMap := mergeTouches touches
  let notRecalled := variants.filter fun v => !isRecalled recalls v
  let afterTtl := notRecalled.filter fun v =>
    pol.protectedByLive notRecalled v || !ttlExpired pol touchMap now v
  let nss := distinctNamespaces afterTtl
  let quotaVictims := nss.flatMap fun ns =>
    selectQuotaVictims pol touchMap ns (afterTtl.filter fun v => v.ns == ns) afterTtl
  let survivors := afterTtl.filter fun v => !quotaVictims.contains v
  let evicted := variants.filter fun v => !survivors.contains v
  let keptTouches := touches.filter fun t =>
    survivors.any fun v =>
      (v.ns == t.targetNs) && (v.key == t.targetKey) && (v.variantId == t.targetVariantId)
  ⟨survivors, evicted, keptTouches⟩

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
  simp only [List.mem_filter, Bool.not_eq_true'] at hIn
  rw [hRec] at hIn
  cases hIn.1.1.2

/-- **Protected Variants Never Evicted (`retention_preserves_protected`):**
Any non-recalled variant `v ∈ variants` protected by surviving dependents
(both in `notRecalled` and in the post-TTL live set `afterTtl`) ALWAYS survives
`planCompactionRetention`! -/
theorem retention_preserves_protected (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) (variants : List Variant)
    {v : Variant} (hv : v ∈ variants) (hNotRec : isRecalled recalls v = false) :
    let touchMap := mergeTouches touches
    let notRecalled := variants.filter fun u => !isRecalled recalls u
    let afterTtl := notRecalled.filter fun u =>
      pol.protectedByLive notRecalled u || !ttlExpired pol touchMap now u
    pol.protectedByLive notRecalled v = true →
    pol.protectedByLive afterTtl v = true →
    v ∈ (planCompactionRetention pol recalls touches now variants).survivingVariants := by
  intro touchMap notRecalled afterTtl hProt1 hProt2
  have hvNotRec : v ∈ notRecalled := List.mem_filter.mpr ⟨hv, by simp [hNotRec]⟩
  have hvAfterTtl : v ∈ afterTtl := List.mem_filter.mpr ⟨hvNotRec, by simp [hProt1]⟩
  unfold planCompactionRetention
  dsimp only
  refine List.mem_filter.mpr ⟨hvAfterTtl, ?_⟩
  simp only [Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not, List.mem_flatMap]
  rintro ⟨ns, _, hVic⟩
  have hFalse := (selectQuotaVictims_subset_unprotected pol touchMap ns
    (afterTtl.filter fun u => u.ns == ns) afterTtl hVic).2
  rw [hProt2] at hFalse
  cases hFalse

/-- **True LRU Eviction Order (`retention_lru_order`):**
Within any namespace `ns`, among unprotected post-TTL candidates, NO strictly
more recently used variant (`effectiveLastUsed`) is EVER evicted by
`selectQuotaVictims` before a strictly older variant that is kept! -/
theorem retention_lru_order (pol : RetentionPolicy)
    (touches : (Bytes × Bytes × Digest) → Nat) (ns : Bytes)
    (liveInNs allLive : List Variant)
    {vEvicted vKept : Variant}
    (hEv : vEvicted ∈ selectQuotaVictims pol touches ns liveInNs allLive)
    (hKeptIn : vKept ∈ liveInNs)
    (hKeptUnprot : pol.protectedByLive allLive vKept = false)
    (hKeptNotEv : vKept ∉ selectQuotaVictims pol touches ns liveInNs allLive) :
    effectiveLastUsed touches vEvicted ≤ effectiveLastUsed touches vKept := by
  unfold selectQuotaVictims at hEv hKeptNotEv
  cases hQ : (pol.byNs ns).quotaBytes with
  | none => rw [hQ] at hEv; cases hEv
  | some quota =>
    rw [hQ] at hEv hKeptNotEv
    dsimp only at hEv hKeptNotEv
    let prot := liveInNs.filter fun v => pol.protectedByLive allLive v
    let unprot := liveInNs.filter fun v => !pol.protectedByLive allLive v
    let sorted := sortByLru touches unprot
    let splitRes := dropOldestUntilQuota pol.sizeOf quota (totalBytes pol.sizeOf prot) sorted
    have hApp : splitRes.1 ++ splitRes.2 = sorted :=
      dropOldestUntilQuota_append pol.sizeOf quota (totalBytes pol.sizeOf prot) sorted
    have hP : List.Pairwise (fun a b => effectiveLastUsed touches a ≤ effectiveLastUsed touches b)
        (splitRes.1 ++ splitRes.2) := by
      rw [hApp]; exact sortByLru_pairwise_le touches unprot
    have hKeptSorted : vKept ∈ sorted :=
      mem_sortByLru.mpr (List.mem_filter.mpr ⟨hKeptIn, by simp [hKeptUnprot]⟩)
    rw [← hApp, List.mem_append] at hKeptSorted
    rcases hKeptSorted with hInEv | hInKept
    · exact absurd hInEv hKeptNotEv
    · exact pairwise_append_cross hP vEvicted hEv vKept hInKept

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

/-- **Quota Enforcement (`retention_respects_quota`):**
For any deduplicated input `variants.Nodup` and any namespace `ns` with
`(pol.byNs ns).quotaBytes = some quota`, whenever the protected variants in `ns`
do not themselves exceed `quota`, the surviving variants in `ns` after
`planCompactionRetention` satisfy `totalBytes pol.sizeOf (survivingInNs) ≤ quota`! -/
theorem retention_respects_quota (pol : RetentionPolicy) (recalls : RecallSet)
    (touches : List AccessTouch) (now : Nat) {variants : List Variant} (hNodup : variants.Nodup)
    {ns : Bytes} {quota : Nat} (hQuota : (pol.byNs ns).quotaBytes = some quota) :
    let touchMap := mergeTouches touches
    let notRecalled := variants.filter fun u => !isRecalled recalls u
    let afterTtl := notRecalled.filter fun u =>
      pol.protectedByLive notRecalled u || !ttlExpired pol touchMap now u
    let liveInNs := afterTtl.filter fun u => u.ns == ns
    let prot := liveInNs.filter fun u => pol.protectedByLive afterTtl u
    totalBytes pol.sizeOf prot ≤ quota →
    totalBytes pol.sizeOf
      ((planCompactionRetention pol recalls touches now variants).survivingVariants.filter
        fun u => u.ns == ns) ≤ quota := by
  intro touchMap notRecalled afterTtl liveInNs prot hProtLe
  let unprot := liveInNs.filter fun u => !pol.protectedByLive afterTtl u
  let sorted := sortByLru touchMap unprot
  let splitRes := dropOldestUntilQuota pol.sizeOf quota (totalBytes pol.sizeOf prot) sorted
  have hQBound : totalBytes pol.sizeOf prot + totalBytes pol.sizeOf splitRes.2 ≤ quota :=
    dropOldestUntilQuota_respects_quota pol.sizeOf quota (totalBytes pol.sizeOf prot) hProtLe sorted
  have hSurvNodup :
      ((planCompactionRetention pol recalls touches now variants).survivingVariants.filter
        fun u => u.ns == ns).Nodup := by
    unfold planCompactionRetention
    exact (((hNodup.filter _).filter _).filter _).filter _
  have hSub : ∀ v ∈
      ((planCompactionRetention pol recalls touches now variants).survivingVariants.filter
        fun u => u.ns == ns), v ∈ prot ++ splitRes.2 := by
    intro v hv
    obtain ⟨hvSurv, hVNsB⟩ := List.mem_filter.mp hv
    have hVNs : v.ns = ns := beq_iff_eq.mp hVNsB
    unfold planCompactionRetention at hvSurv
    dsimp only at hvSurv
    obtain ⟨hvAfter, hNotInVicB⟩ := List.mem_filter.mp hvSurv
    have hNotInVic : v ∉ (distinctNamespaces afterTtl).flatMap fun ns' =>
        selectQuotaVictims pol touchMap ns' (afterTtl.filter fun u => u.ns == ns') afterTtl := by
      simpa only [Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not] using hNotInVicB
    have hvLiveNs : v ∈ liveInNs := List.mem_filter.mpr ⟨hvAfter, by simp [hVNs]⟩
    by_cases hProt : pol.protectedByLive afterTtl v = true
    · exact List.mem_append_left _ (List.mem_filter.mpr ⟨hvLiveNs, hProt⟩)
    · have hProtF : pol.protectedByLive afterTtl v = false := Bool.eq_false_iff.mpr hProt
      have hvSorted : v ∈ sorted :=
        mem_sortByLru.mpr (List.mem_filter.mpr ⟨hvLiveNs, by simp [hProtF]⟩)
      have hApp := dropOldestUntilQuota_append pol.sizeOf quota (totalBytes pol.sizeOf prot) sorted
      rw [← hApp, List.mem_append] at hvSorted
      rcases hvSorted with hInEv | hInKept
      · exfalso
        apply hNotInVic
        refine List.mem_flatMap.mpr ⟨ns, mem_distinctNamespaces.mpr ⟨v, hvAfter, hVNs⟩, ?_⟩
        unfold selectQuotaVictims
        rw [hQuota]
        exact hInEv
      · exact List.mem_append_right _ hInKept
  have hLe := totalBytes_le_of_subset_nodup pol.sizeOf hSurvNodup hSub
  rw [totalBytes_append] at hLe
  omega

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

end Terrane.Multimap.Retention
