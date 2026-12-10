import Terrane.Collect
import Terrane.Relation
import Terrane.Multimap.Manifest
import Terrane.Multimap.Retention
import Terrane.Provenance.Recall
import Terrane.Format.KeyListing
import Terrane.Format.Records

/-!
# Unified Multi-Domain Ref + Catalog Garbage Collection

Compaction (`Terrane.Multimap.Manifest`) ONLY creates immutable packs and
numbered L1 manifests and advances per-writer watermarks — it NEVER deletes
WAL segments or old packs inline. Deletion belongs exclusively to the unified
multi-domain garbage collector (`Terrane.Collect.Catalog`), modeled here as a
full labeled transition system (`CatalogEvent` / `CatalogAllowed` /
`CatalogStep` / `Star`) with **ZERO omniscient oracles and ZERO mutable ghost
fields**:

* **Unified Ref + Catalog GC on shared `<domain>/packs/`:**
  * Both Git-style refs (`s.refs`) and catalog roots (`acceptedManifests s`,
    `s.wals`) share `<domain>/packs/` under a single unified mark
    (`CatalogComplete` unions `s.refs ∪ acceptedManifests s ∪ s.wals`) and
    combined timing `CatalogTiming.unified refTm catTm`, eliminating split-brain
    between Ref-GC and Catalog-GC (`unified_ref_catalog_gc_safe`).
* **Multi-domain isolation & cross-domain `public` protection (`Domains.mayReference`):**
  * Packs carry `packDomain : ι → Domains.Domain`; every ref, manifest, WAL,
    writer, and reader is tagged with its `Domains.Domain`, and every domain
    tracks its own `(latestSeq d, compactorEpoch d)`.
  * Every root (ref, manifest, WAL, active writer) may ONLY reference packs in
    a domain permitted by `Domains.mayReference ownerDomain (packDomain p.id)`
    (`catalog_public_closed`, `catalog_private_closed`).
  * Marking `public` packs unions roots from `e/refs/`, `e/manifests/`, and
    `e/wal/` across EVERY domain `e` with `Domains.mayReference e .public = true`
    (`cross_domain_catalog_preserves_public`).
* **Nonce-qualified WAL delta packs & dedicated `gc/trash-wal/` tombstones:**
  * `StoredWal.deltaPacks : List (ι × Bytes)` pairs each delta pack with its
    16-byte nonce (`Format.Keys.nonceBytes`), matching `Wal.SegmentHeader.deltaPacks`.
  * `walDeltaPackTombstoneKey` maps crashed-writer delta packs to
    `Format.Keys.Key.walTombstone` (`gc/trash-wal/<domain>/<writer>/<id>-<nonce>`),
    disjoint from main-store `gc/trash/<domain>/<id>-<nonce>`
    (`walDeltaPackTombstoneKey_disjoint_main_trash`).
* **Real S3 `zombieCompact` + stale-epoch zombie reclamation:**
  * `zombieCompact` models stale-epoch `PUT If-None-Match: *` landing at any
    vacant `seq` (even above `latestSeq d`).
  * `deleteManifest` handles BOTH superseded accepted-epoch manifests AND
    stale-epoch zombie manifests (`m.manifest.compactorEpoch < maxEpochIn s d`
    aged past `tm.grace` once an accepted manifest has aged past `listLag` &
    `grace`, with NO `seq < m'.seq` requirement!), proving
    `zombie_manifest_reclaimable` while preserving `CatalogInv`.
* **Root-expiry-bound token recall & oracle-free anti-resurrection:**
  * `addRecall` for `.tokenId` requires a matching `Authz.RootBlock` witness
    enforcing `root.expiry ≤ tokenExpiry` (`addRecall_token_refuses_attenuated_expiry`,
    `addRecall_token_not_pruned_before_root_expiry`), closing premature pruning
    via attenuated `Caveat.before` timestamps.
-/

namespace Terrane.Collect.Catalog

open Terrane.Store
open Terrane.Multimap

variable {ι α : Type}

/-- Timing parameters governing unified Ref + Catalog GC grace horizons. -/
structure CatalogTiming where
  /-- Maximum lifetime of an in-flight writer session (`writer_ttl`). -/
  writerTtl : Nat
  /-- Maximum lifetime of an active reader session without reloading L1 (`reader_ttl`). -/
  readerTtl : Nat
  /-- Object-store eventual listing lag (`list_lag`). -/
  listLag : Nat
  /-- Grace horizon before a superseded manifest/WAL/pack may be tombstoned,
  and wait period before a tombstoned pack may be deleted. -/
  grace : Nat
  /-- Catalog variant retention TTL after `attestedAt`, enabling non-append-only
  L1 eviction of expired Nix/REAPI cache entries during compaction. -/
  variantTtl : Nat := 30 * 24 * 3600
  deriving DecidableEq, Repr

/-- Valid unified catalog GC timing: `grace` strictly exceeds
`max(writer_ttl, reader_ttl) + 2 * list_lag`. -/
structure CatalogTiming.Valid (tm : CatalogTiming) : Prop where
  grace_exceeds_writer : tm.writerTtl + 2 * tm.listLag < tm.grace
  grace_exceeds_reader : tm.readerTtl + 2 * tm.listLag < tm.grace

/-- Standard production timing: 1h writer TTL, 1h reader TTL, 1h list lag,
24h grace horizon. -/
def CatalogTiming.standard : CatalogTiming where
  writerTtl := 3600
  readerTtl := 3600
  listLag := 3600
  grace := 24 * 3600

theorem CatalogTiming.standard_valid : CatalogTiming.standard.Valid :=
  ⟨by decide, by decide⟩

/-- Phase 1 (root-listing snapshot) duration budget for non-atomic two-phase
catalog mark (`markStart` → `markEnd`), mirroring `Collect.Timing.markBudget`:
`grace - (max writerTtl readerTtl + 2 * listLag)`. -/
def CatalogTiming.markBudget (tm : CatalogTiming) : Nat :=
  tm.grace - (max tm.writerTtl tm.readerTtl + 2 * tm.listLag)

/-- Every valid `CatalogTiming` has a strictly positive Phase 1 mark budget. -/
theorem CatalogTiming.markBudget_pos {tm : CatalogTiming} (valid : tm.Valid) :
    0 < tm.markBudget := by
  have hw := valid.grace_exceeds_writer
  have hr := valid.grace_exceeds_reader
  simp only [CatalogTiming.markBudget]
  omega

/-- Combined Ref-GC + Catalog-GC timing dominating both `Collect.Timing`
(`window + skew`, `listLag`, `delay`) and `CatalogTiming`
(`writerTtl`, `readerTtl`, `listLag`, `grace`) so a single collector on shared
`<domain>/packs/` safely protects both refs and catalog manifests/WALs. -/
def CatalogTiming.unified (refTm : Collect.Timing) (catTm : CatalogTiming) : CatalogTiming where
  writerTtl := max catTm.writerTtl (refTm.window + refTm.skew)
  readerTtl := max catTm.readerTtl (refTm.window + refTm.skew)
  listLag := max catTm.listLag refTm.listLag
  grace := max (max catTm.grace refTm.delay)
    (max (max catTm.writerTtl catTm.readerTtl) (refTm.window + refTm.skew) +
      2 * max catTm.listLag refTm.listLag + 1)

theorem CatalogTiming.unified_valid (refTm : Collect.Timing) (catTm : CatalogTiming) :
    (CatalogTiming.unified refTm catTm).Valid := by
  constructor <;> dsimp [CatalogTiming.unified] <;> omega

theorem CatalogTiming.unified_dominates (refTm : Collect.Timing) (catTm : CatalogTiming) :
    refTm.delay ≤ (CatalogTiming.unified refTm catTm).grace ∧
      catTm.grace ≤ (CatalogTiming.unified refTm catTm).grace ∧
      refTm.listLag ≤ (CatalogTiming.unified refTm catTm).listLag ∧
      catTm.listLag ≤ (CatalogTiming.unified refTm catTm).listLag ∧
      refTm.window + refTm.skew ≤ (CatalogTiming.unified refTm catTm).writerTtl := by
  dsimp [CatalogTiming.unified]
  omega

/-! ## Domain-Scoped Pack Visibility (`Domains.mayReference`) -/

/-- `Domains.mayReference` is transitive: if `a` may reference `b` and `b` may
reference `c`, then `a` may reference `c`. -/
theorem mayReference_trans {a b c : Domains.Domain}
    (hab : Domains.mayReference a b = true) (hbc : Domains.mayReference b c = true) :
    Domains.mayReference a c = true := by
  unfold Domains.mayReference at *
  simp only [Bool.or_eq_true, decide_eq_true_eq] at *
  rcases hbc with rfl | rfl
  · exact .inl rfl
  · exact hab

/-- An object `o` is resolvable from `sourceDomain` iff some non-tombstoned pack `p`
holding `o` lives in a domain `sourceDomain` may reference (`sourceDomain` or `.public`). -/
def ResolvableIn (packDomain : ι → Domains.Domain) (sourceDomain : Domains.Domain)
    (packs : List (Pack ι α)) (o : α) : Prop :=
  ∃ p ∈ packs, Domains.mayReference sourceDomain (packDomain p.id) = true ∧
    p.tombstone = none ∧ o ∈ p.members

/-- An object `o` is readable from `sourceDomain` iff some pack `p` (tombstoned or not)
holding `o` lives in a domain `sourceDomain` may reference (`sourceDomain` or `.public`). -/
def ReadableIn (packDomain : ι → Domains.Domain) (sourceDomain : Domains.Domain)
    (packs : List (Pack ι α)) (o : α) : Prop :=
  ∃ p ∈ packs, Domains.mayReference sourceDomain (packDomain p.id) = true ∧ o ∈ p.members

theorem ReadableIn.toReadable {packDomain : ι → Domains.Domain} {d : Domains.Domain}
    {packs : List (Pack ι α)} {o : α} (h : ReadableIn packDomain d packs o) :
    Readable packs o := by
  obtain ⟨p, hp, _, ho⟩ := h
  exact ⟨p, hp, ho⟩

/-! ## Dedicated WAL Delta-Pack Tombstone Key Grammar (`gc/trash-wal/`) -/

/-- Renders the dedicated WAL delta-pack tombstone key
`gc/trash-wal/<domain>/<writer>/<id>-<nonce>` for crashed-writer WAL delta
packs, guaranteed disjoint from main-store `gc/trash/<domain>/<id>-<nonce>`. -/
def walDeltaPackTombstoneKey (domain : Domains.Domain) (writer : Bytes)
    (packId : Digest) (nonce : Bytes) : Bytes :=
  Format.Keys.render (.walTombstone domain writer packId nonce)

/-- WAL delta-pack tombstones NEVER collide with main-store pack tombstones. -/
theorem walDeltaPackTombstoneKey_disjoint_main_trash
    (d₁ d₂ : Domains.Domain) (writer : Bytes) (id₁ id₂ : Digest) (n₁ n₂ : Bytes)
    (hv₁ : (Format.Keys.Key.walTombstone d₁ writer id₁ n₁).valid = true)
    (hv₂ : (Format.Keys.Key.tombstone d₂ id₂ n₂).valid = true) :
    walDeltaPackTombstoneKey d₁ writer id₁ n₁ ≠ Format.Keys.render (.tombstone d₂ id₂ n₂) := by
  intro hEq
  have hKey := Format.Keys.render_injective hv₁ hv₂ hEq
  cases hKey

/-! ## Multi-Domain Immutable Stored Objects, Observable Accepted Manifests & Events -/

/-- A ref-store root on the shared `<domain>/packs/` store (unifying Ref-GC
`Terrane.Collect` with Catalog-GC!), retaining previously replaced object sets
in `retired` for `tm.grace` so concurrent readers and ref-writers never lose
objects across ref updates or deletions. -/
structure CatalogRef (α : Type) where
  domain : Domains.Domain
  name : Path
  createdAt : Nat
  objects : List α
  /-- Previously held root object lists `(objs, retiredAt)` retained for `tm.grace`. -/
  retired : List (List α × Nat) := []
  deriving DecidableEq, Repr

/-- Active root objects of ref `r` at time `now`: its current `objects` plus
every retired object list replaced less than `tm.grace` ago. -/
def CatalogRef.activeObjects (tm : CatalogTiming) (now : Nat) (r : CatalogRef α) : List α :=
  r.objects ++ (r.retired.filter fun p => decide (now < p.2 + tm.grace)).flatMap Prod.fst

/-- Replaces `r.objects` with `newObjs` at time `now`, preserving `r.createdAt`
and recording `(r.objects, now)` in `r.retired` for `tm.grace` retention. -/
def CatalogRef.replace (r : CatalogRef α) (newObjs : List α) (now : Nat) : CatalogRef α :=
  { r with objects := newObjs, retired := (r.objects, now) :: r.retired }

/-- Membership characterization for `CatalogRef.activeObjects`. -/
theorem CatalogRef.mem_activeObjects {tm : CatalogTiming} {now : Nat} {r : CatalogRef α} {x : α} :
    x ∈ r.activeObjects tm now ↔
      x ∈ r.objects ∨ ∃ objs t, (objs, t) ∈ r.retired ∧ now < t + tm.grace ∧ x ∈ objs := by
  simp only [CatalogRef.activeObjects, List.mem_append, List.mem_flatMap, List.mem_filter,
    decide_eq_true_eq]
  constructor
  · rintro (h | ⟨⟨objs, t⟩, ⟨hMem, hLt⟩, hx⟩)
    · exact .inl h
    · exact .inr ⟨objs, t, hMem, hLt, hx⟩
  · rintro (h | ⟨objs, t, hMem, hLt, hx⟩)
    · exact .inl h
    · exact .inr ⟨(objs, t), ⟨hMem, hLt⟩, hx⟩

/-- An in-flight Git/ref writer session operating in `domain` since server time
`first`, recording objects confirmed via `has` or uploaded (`known`) and ref
targets read from `s.refs` (`seen`). -/
structure RefWriter (α : Type) where
  id : Nat
  domain : Domains.Domain
  first : Nat
  seen : List α := []
  known : List α := []
  deriving DecidableEq, Repr

/-- Combined objects referenced by a `RefWriter` (`seen ++ known`). -/
def RefWriter.objects (rw : RefWriter α) : List α :=
  rw.seen ++ rw.known

/-- An immutable stored L1 manifest tracked by catalog GC (NO mutable
`supersededAt` field and NO ghost `isAccepted` flag!). -/
structure StoredManifest (ι α : Type) where
  manifest : Manifest
  packs : List ι
  objects : List α
  variants : List Provenance.Variant
  createdAt : Nat
  deriving DecidableEq, Repr

/-- An immutable stored WAL segment tracked by catalog GC, tagged with its
disclosure domain and nonce-qualified delta packs (`List (ι × Bytes)`). -/
structure StoredWal (ι α : Type) where
  domain : Domains.Domain
  writer : Bytes
  segment : Wal.Segment
  baseL1Epoch : Nat
  contentIds : List α
  variants : List Provenance.Variant
  /-- Nonce-qualified WAL delta packs `(packId, 16-byte-nonce)`. -/
  deltaPacks : List (ι × Bytes)
  writerStartedAt : Nat
  createdAt : Nat
  deriving DecidableEq, Repr

/-- An active writer session in `domain` deduplicating against domain-visible
`ResolvableIn` packs from `baseL1Epoch` since server time `startedAt`. -/
structure ActiveWriter (α : Type) where
  domain : Domains.Domain
  writerId : Bytes
  tokenId : Digest
  baseL1Epoch : Nat
  startedAt : Nat
  deduped : List α
  deriving DecidableEq, Repr

/-- An active reader session in `domain` holding an accepted manifest at
`(manifestEpoch, manifestSeq)` loaded at server time `loadedAt`. -/
structure ActiveReader where
  domain : Domains.Domain
  manifestEpoch : Nat
  manifestSeq : Nat
  loadedAt : Nat
  deriving DecidableEq, Repr

/-- A unified collector mark snapshot taken at `taken`, observing ONLY listed
objects across `refs`, `acceptedManifests`, and `wals` (never inspecting
`s.writers`). -/
structure CatalogMark (ι α : Type) where
  taken : Nat
  live : List α
  liveDeltaPacks : List (ι × Bytes)
  /-- Pinned live accepted manifests `(domain, compactorEpoch, seq)`. -/
  liveEpochs : List (Domains.Domain × Nat × Nat)
  /-- Pinned WAL base L1 sequences `(domain, baseL1Epoch)`. -/
  liveWalBaseSeqs : List (Domains.Domain × Nat) := []
  deriving DecidableEq, Repr

/-- Full multi-domain unified Ref + Catalog state shared by ref writers,
catalog writers, readers, live compactors, stale-epoch zombies, and GC. -/
structure CatalogState (ι α : Type) where
  packs : List (Pack ι α)
  refs : List (CatalogRef α)
  manifests : List (StoredManifest ι α)
  wals : List (StoredWal ι α)
  writers : List (ActiveWriter α)
  /-- Active ref-writer sessions (`refWriterHas`/`refWriterRead`/`refWriterUpload`/`refCommit`). -/
  refWriters : List (RefWriter α) := []
  readers : List ActiveReader
  /-- Global recall/quarantine set applying across all disclosure domains. -/
  globalRecalls : Provenance.RecallSet := ⟨[]⟩
  /-- Per-domain recall/quarantine sets aligned with each domain's
  `Manifest.recallRoot` (`(effectiveRecalls s d).root`). -/
  domainRecalls : Domains.Domain → Provenance.RecallSet := fun _ => ⟨[]⟩
  /-- Startup conditional-write probe objects `(probeKey, createdAt)` created on
  `createOnly` prefixes and swept by GC after `grace`. -/
  probes : List (Bytes × Nat)
  lease : Nat
  compactorEpoch : Domains.Domain → Nat
  mark : Option (CatalogMark ι α)
  /-- Store time at which the current lease holder started Phase 1 of an
  in-flight non-atomic mark (`markStart`), cleared on `markEnd` and `takeover`. -/
  markStarted : Option Nat := none
  latestSeq : Domains.Domain → Nat
  storeNow : Nat

/-- Effective recall set governing disclosure domain `d`: union of global
recalls and `d`'s per-domain recalls. -/
def effectiveRecalls (s : CatalogState ι α) (d : Domains.Domain) : Provenance.RecallSet :=
  ⟨s.globalRecalls.entries ++ (s.domainRecalls d).entries⟩

/-- Generalized compaction-driven eviction predicate under retention policy `pol`,
lock-free `ns = "access"` touches `touches`, and domain candidate set
`candidates`: a variant `v` is eligible for eviction iff it is actively recalled,
exceeds its namespace idle TTL (`ttlExpired` via `effectiveLastUsed`), OR is
selected for eviction by `Multimap.Retention.planCompactionRetention` (including
true-LRU over-quota unprotected eviction). -/
def EvictableWith (pol : Multimap.Retention.RetentionPolicy)
    (touches : List Multimap.Retention.AccessTouch)
    (s : CatalogState ι α) (d : Domains.Domain)
    (candidates : List Provenance.Variant) (v : Provenance.Variant) : Prop :=
  Provenance.isRecalled (effectiveRecalls s d) v = true ∨
    Multimap.Retention.ttlExpired pol (Multimap.Retention.mergeTouches touches) s.storeNow v = true ∨
    v ∉ (Multimap.Retention.planCompactionRetention pol (effectiveRecalls s d)
      touches s.storeNow candidates).survivingVariants

/-- Default TTL-and-recall eviction predicate (matching `CatalogTiming.variantTtl`
with no `ns = "access"` touches and no byte quota). -/
def Evictable (tm : CatalogTiming) (s : CatalogState ι α) (d : Domains.Domain)
    (v : Provenance.Variant) : Prop :=
  v.attestedAt + tm.variantTtl ≤ s.storeNow ∨
    Provenance.isRecalled (effectiveRecalls s d) v = true

/-- Under the default TTL-only retention policy (`ttlOnlyPolicy tm.variantTtl`,
`touches := []`), `EvictableWith` reduces exactly to `Evictable` on every
candidate `v ∈ candidates`. -/
theorem evictableWith_ttlOnly_iff (tm : CatalogTiming) (s : CatalogState ι α)
    (d : Domains.Domain) {candidates : List Provenance.Variant} {v : Provenance.Variant}
    (hv : v ∈ candidates) :
    EvictableWith (Multimap.Retention.ttlOnlyPolicy tm.variantTtl) [] s d candidates v ↔
      Evictable tm s d v := by
  have hTtl : Multimap.Retention.ttlExpired (Multimap.Retention.ttlOnlyPolicy tm.variantTtl)
      (Multimap.Retention.mergeTouches []) s.storeNow v =
      decide (v.attestedAt + tm.variantTtl ≤ s.storeNow) := by
    simp [Multimap.Retention.ttlExpired, Multimap.Retention.ttlOnlyPolicy,
      Multimap.Retention.effectiveLastUsed, Multimap.Retention.mergeTouches]
  unfold EvictableWith Evictable
  rw [hTtl]
  constructor
  · rintro (hRec | hExp | hNotSurv)
    · exact .inr hRec
    · exact .inl (of_decide_eq_true hExp)
    · by_cases hRec : Provenance.isRecalled (effectiveRecalls s d) v = true
      · exact .inr hRec
      · by_cases hExp : v.attestedAt + tm.variantTtl ≤ s.storeNow
        · exact .inl hExp
        · exfalso
          apply hNotSurv
          have hRecF : Provenance.isRecalled (effectiveRecalls s d) v = false :=
            Bool.eq_false_iff.mpr hRec
          unfold Multimap.Retention.planCompactionRetention
          dsimp only
          refine List.mem_filter.mpr ⟨List.mem_filter.mpr
            ⟨List.mem_filter.mpr ⟨hv, by simp [hRecF]⟩, ?_⟩, ?_⟩
          · rw [hTtl]; simp [hExp]
          · simp only [Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not,
              List.mem_flatMap]
            rintro ⟨ns, _, hVic⟩
            simp [Multimap.Retention.selectQuotaVictims, Multimap.Retention.ttlOnlyPolicy] at hVic
  · rintro (hExp | hRec)
    · exact .inr (.inl (decide_eq_true hExp))
    · exact .inl hRec

/-- Empty initial multi-domain unified state (`latestSeq d = 0`, `compactorEpoch d = 0`). -/
def CatalogState.empty : CatalogState ι α where
  packs := []
  refs := []
  manifests := []
  wals := []
  writers := []
  refWriters := []
  readers := []
  globalRecalls := ⟨[]⟩
  domainRecalls := fun _ => ⟨[]⟩
  probes := []
  lease := 0
  compactorEpoch := fun _ => 0
  mark := none
  markStarted := none
  latestSeq := fun _ => 0
  storeNow := 0

/-- Maximum `compactorEpoch` among all manifests for domain `d` currently in
`s.manifests` (100% observable from S3 listing, matching
`Multimap.resolveLatestManifest`). -/
def maxEpochIn (s : CatalogState ι α) (d : Domains.Domain) : Nat :=
  Multimap.maxCompactorEpoch
    ((s.manifests.filter fun m => m.manifest.domain == d).map (·.manifest))

/-- Purely observable accepted manifests for domain `d` at the highest observed
compactor epoch for `d` (`m.manifest.compactorEpoch = maxEpochIn s d`). -/
def acceptedManifestsIn (s : CatalogState ι α) (d : Domains.Domain) :
    List (StoredManifest ι α) :=
  s.manifests.filter fun m =>
    m.manifest.domain == d && m.manifest.compactorEpoch == maxEpochIn s d

/-- All purely observable accepted manifests across all domains (`m` is at the
highest observed compactor epoch for its own `m.manifest.domain`). -/
def acceptedManifests (s : CatalogState ι α) : List (StoredManifest ι α) :=
  s.manifests.filter fun m => m.manifest.compactorEpoch == maxEpochIn s m.manifest.domain

theorem mem_acceptedIn_iff_mem_accepted {s : CatalogState ι α} {d : Domains.Domain}
    {m : StoredManifest ι α} :
    m ∈ acceptedManifestsIn s d ↔ m ∈ acceptedManifests s ∧ m.manifest.domain = d := by
  simp only [acceptedManifestsIn, acceptedManifests, List.mem_filter, Bool.and_eq_true, beq_iff_eq]
  constructor
  · rintro ⟨hm, hDom, hEp⟩; exact ⟨⟨hm, hDom ▸ hEp⟩, hDom⟩
  · rintro ⟨⟨hm, hEp⟩, hDom⟩; exact ⟨hm, hDom, hDom ▸ hEp⟩

private theorem foldl_max_le (ms : List Manifest) (acc bound : Nat)
    (hAcc : acc ≤ bound) (hAll : ∀ m ∈ ms, m.compactorEpoch ≤ bound) :
    ms.foldl (fun a m => max a m.compactorEpoch) acc ≤ bound := by
  induction ms generalizing acc with
  | nil => exact hAcc
  | cons hd tl ih =>
    simp only [List.foldl_cons]
    have hHd : hd.compactorEpoch ≤ bound := hAll hd List.mem_cons_self
    exact ih (max acc hd.compactorEpoch) (by omega) fun m hm => hAll m (List.mem_cons_of_mem _ hm)

private theorem le_foldl_max_acc (ms : List Manifest) (acc : Nat) :
    acc ≤ ms.foldl (fun a m => max a m.compactorEpoch) acc := by
  induction ms generalizing acc with
  | nil => exact Nat.le_refl _
  | cons hd tl ih =>
    simp only [List.foldl_cons]
    exact Nat.le_trans (Nat.le_max_left _ _) (ih _)

private theorem le_foldl_max_mem (ms : List Manifest) (acc : Nat) {m : Manifest} (hm : m ∈ ms) :
    m.compactorEpoch ≤ ms.foldl (fun a m => max a m.compactorEpoch) acc := by
  induction ms generalizing acc with
  | nil => cases hm
  | cons hd tl ih =>
    simp only [List.foldl_cons]
    rcases List.mem_cons.mp hm with rfl | hTl
    · exact Nat.le_trans (Nat.le_max_right _ _) (le_foldl_max_acc tl _)
    · exact ih _ hTl

private theorem maxCompactorEpoch_le_of_all {ms : List Manifest} {bound : Nat}
    (hAll : ∀ m ∈ ms, m.compactorEpoch ≤ bound) :
    Multimap.maxCompactorEpoch ms ≤ bound :=
  foldl_max_le ms 0 bound (Nat.zero_le _) hAll

private theorem le_maxCompactorEpoch_of_mem {ms : List Manifest} {m : Manifest}
    (hm : m ∈ ms) : m.compactorEpoch ≤ Multimap.maxCompactorEpoch ms :=
  le_foldl_max_mem ms 0 hm

/-- One transition of a unified multi-domain Ref + Catalog participant. -/
inductive CatalogEvent (ι α : Type) where
  /-- Publish or update a ref-store root on shared `<domain>/packs/`. -/
  | putRef (ref : CatalogRef α)
  /-- Delete a ref-store root, retaining its previous objects in `retired` for `tm.grace`. -/
  | deleteRef (domain : Domains.Domain) (name : Path)
  /-- Ref-writer confirms an object `c` is currently resolvable in `domain`. -/
  | refWriterHas (id : Nat) (domain : Domains.Domain) (c : α)
  /-- Ref-writer reads target `c` from an existing ref visible to `domain`. -/
  | refWriterRead (id : Nat) (domain : Domains.Domain) (refName : Path) (c : α)
  /-- Ref-writer uploads a fresh pack into `domain` and records its members as `known`. -/
  | refWriterUpload (id : Nat) (domain : Domains.Domain) (pack : Pack ι α)
  /-- Ref-writer commits `objs` to `(domain, refName)` within `tm.writerTtl`. -/
  | refCommit (id : Nat) (domain : Domains.Domain) (refName : Path) (objs : List α)
  /-- Ref-writer abandons its in-flight session without committing. -/
  | refWriterAbandon (id : Nat)
  | writerStart (domain : Domains.Domain) (writerId : Bytes) (tokenId : Digest) (baseL1Epoch : Nat)
  | writerDedup (domain : Domains.Domain) (writerId : Bytes) (obj : α)
  | writerAppendWal (domain : Domains.Domain) (writerId : Bytes) (seg : Wal.Segment)
      (newDeltaPacks : List (Pack ι α × Bytes)) (contentIds : List α)
      (variants : List Provenance.Variant)
  | writerFinish (domain : Domains.Domain) (writerId : Bytes)
  | readerLoad (domain : Domains.Domain) (manifestSeq : Nat)
  | compact (newPacks : List (Pack ι α)) (newM : StoredManifest ι α)
  /-- Real S3/GCS/R2 `PUT If-None-Match: *` by a stale-epoch zombie compactor
  landing an immutable manifest at any vacant `seq` in `zombieM.manifest.domain`
  without advancing `latestSeq` or `compactorEpoch`. -/
  | zombieCompact (newPacks : List (Pack ι α)) (zombieM : StoredManifest ι α)
  | mark (epoch : Nat) (mk : CatalogMark ι α)
  /-- Begin Phase 1 of a non-atomic two-phase catalog mark, recording the
  snapshot start time `s.storeNow`. -/
  | markStart (epoch : Nat)
  /-- Complete a non-atomic two-phase catalog mark within `tm.markBudget`
  (`s.storeNow < startedAt + tm.markBudget`), stamping `mk.taken := startedAt`. -/
  | markEnd (epoch : Nat) (mk : CatalogMark ι α)
  | tombstonePack (epoch : Nat) (pid : ι)
  | restorePack (epoch : Nat) (pid : ι)
  | deleteWal (epoch : Nat) (domain : Domains.Domain) (writer : Bytes) (seq : Nat)
  | deletePack (epoch : Nat) (pid : ι)
  | deleteManifest (epoch : Nat) (domain : Domains.Domain) (compactorEpoch : Nat) (seq : Nat)
  /-- Add a global (`domain? = none`) or per-domain (`domain? = some d`)
  recall/revocation entry; `.tokenId` entries MUST carry their authentic
  `Authz.RootBlock` proving `root.expiry ≤ tokenExpiry`. -/
  | addRecall (domain? : Option Domains.Domain) (entry : Provenance.RecallEntry)
      (root? : Option Authz.RootBlock)
  /-- Prune drained `.tokenId` recalls from global (`none`) or domain `d` (`some d`). -/
  | pruneRecall (epoch : Nat) (domain? : Option Domains.Domain)
  | createProbe (key : Bytes)
  | deleteProbe (epoch : Nat) (key : Bytes)
  | takeover
  | tick (elapsed : Nat)

/-! ## Liveness, Unified Multi-Domain Mark Completeness & Oracle-Free Drain State -/

/-- An accepted manifest `m ∈ acceptedManifests s` is live in its domain
`d := m.manifest.domain` if EITHER:
1. NO accepted manifest `m'` in `d` with strictly higher `seq` has aged past
   `tm.grace`, OR
2. some stored WAL in `d` pins `w.baseL1Epoch = m.manifest.seq`. -/
def ManifestLive (tm : CatalogTiming) (s : CatalogState ι α) (m : StoredManifest ι α) : Prop :=
  m ∈ acceptedManifests s ∧
    ((∀ m' ∈ acceptedManifestsIn s m.manifest.domain, m.manifest.seq < m'.manifest.seq →
        s.storeNow < m'.createdAt + tm.grace) ∨
     (∃ w ∈ s.wals, w.domain = m.manifest.domain ∧ w.baseL1Epoch = m.manifest.seq))

/-- An object `o` is rooted in `ownerDomain` if reachable from:
1. any ref `r ∈ s.refs` in `ownerDomain` (including objects retired within `tm.grace`),
2. any live accepted manifest `m ∈ acceptedManifestsIn s ownerDomain`,
3. any stored WAL `w ∈ s.wals` in `ownerDomain` (preserved at `.inr (.inr (.inl ...))`), OR
4. an in-TTL active catalog writer `w ∈ s.writers` OR active ref-writer `rw ∈ s.refWriters`
   in `ownerDomain`. -/
def CatalogRootedIn (tm : CatalogTiming) (g : Graph α) (s : CatalogState ι α)
    (ownerDomain : Domains.Domain) (o : α) : Prop :=
  (∃ r ∈ s.refs, r.domain = ownerDomain ∧ Reachable g (r.activeObjects tm s.storeNow) o) ∨
    (∃ m ∈ acceptedManifestsIn s ownerDomain, ManifestLive tm s m ∧ Reachable g m.objects o) ∨
    (∃ w ∈ s.wals, w.domain = ownerDomain ∧ Reachable g w.contentIds o) ∨
    ((∃ w ∈ s.writers, w.domain = ownerDomain ∧ s.storeNow ≤ w.startedAt + tm.writerTtl ∧ o ∈ w.deduped) ∨
     (∃ rw ∈ s.refWriters, rw.domain = ownerDomain ∧ s.storeNow ≤ rw.first + tm.writerTtl ∧
       (o ∈ rw.known ∨ ∃ c ∈ rw.seen, Reachable g [c] o)))

/-- An object `o` is rooted anywhere across the unified Ref + Catalog store. -/
def CatalogRooted (tm : CatalogTiming) (g : Graph α) (s : CatalogState ι α) (o : α) : Prop :=
  ∃ d : Domains.Domain, CatalogRootedIn tm g s d o

/-- A unified mark stamped with `taken` is complete at state `s` if it records
every object, nonce-qualified WAL delta pack, and `(domain, baseL1Epoch)`
reachable from ALL listed:
1. refs (`r ∈ s.refs`, including `r.activeObjects tm s.storeNow`),
2. live accepted manifests (`m ∈ acceptedManifests s`), AND
3. stored WAL segments (`w ∈ s.wals`)
across ALL domains (`createdAt + tm.listLag < s.storeNow`).
Crucially, marking NEVER inspects `s.writers`, `s.refWriters`, unlisted objects,
or zombie manifests! -/
def CatalogCompleteAt (tm : CatalogTiming) (g : Graph α) (s : CatalogState ι α)
    (taken : Nat) (mk : CatalogMark ι α) : Prop :=
  mk.taken = taken ∧
    (∀ r ∈ s.refs, r.createdAt + tm.listLag < s.storeNow →
      ∀ o, Reachable g (r.activeObjects tm s.storeNow) o → o ∈ mk.live) ∧
    (∀ m ∈ acceptedManifests s, m.createdAt + tm.listLag < s.storeNow →
      ManifestLive tm s m →
      (∀ o, Reachable g m.objects o → o ∈ mk.live) ∧
      (m.manifest.domain, m.manifest.compactorEpoch, m.manifest.seq) ∈ mk.liveEpochs) ∧
    (∀ w ∈ s.wals, w.createdAt + tm.listLag < s.storeNow →
      (∀ o, Reachable g w.contentIds o → o ∈ mk.live) ∧
      (∀ dn ∈ w.deltaPacks, dn ∈ mk.liveDeltaPacks) ∧
      (w.domain, w.baseL1Epoch) ∈ mk.liveWalBaseSeqs)

/-- Atomic mark completeness: `CatalogCompleteAt` stamped at `s.storeNow`. -/
def CatalogComplete (tm : CatalogTiming) (g : Graph α) (s : CatalogState ι α)
    (mk : CatalogMark ι α) : Prop :=
  CatalogCompleteAt tm g s s.storeNow mk

/-- Oracle-free recall drain state across ALL domains (used when pruning
`globalRecalls`), extracted strictly from listed L1 manifests, listed L0 WAL
segments (`createdAt + tm.listLag < s.storeNow`), and trusted object-store time. -/
def catalogDrainState (tm : CatalogTiming) (s : CatalogState ι α) : Provenance.DrainState where
  l1Variants :=
    (s.manifests.filter fun m => decide (m.createdAt + tm.listLag < s.storeNow)).flatMap (·.variants)
  listedWalVariants :=
    (s.wals.filter fun w => decide (w.createdAt + tm.listLag < s.storeNow)).flatMap (·.variants)
  now := s.storeNow
  listLag := tm.listLag
  grace := tm.grace

/-- Oracle-free per-domain recall drain state for domain `d` (used when pruning
`domainRecalls d`), scanning ONLY listed L1 manifests and listed L0 WALs in `d`. -/
def catalogDrainStateFor (tm : CatalogTiming) (s : CatalogState ι α) (d : Domains.Domain) :
    Provenance.DrainState where
  l1Variants :=
    (s.manifests.filter fun m =>
      m.manifest.domain == d && decide (m.createdAt + tm.listLag < s.storeNow)).flatMap (·.variants)
  listedWalVariants :=
    (s.wals.filter fun w =>
      w.domain == d && decide (w.createdAt + tm.listLag < s.storeNow)).flatMap (·.variants)
  now := s.storeNow
  listLag := tm.listLag
  grace := tm.grace

/-- Helper: `acceptManifest (some prev) cand = true` implies every writer's
watermark is monotonically non-decreasing from `prev` to `cand`. -/
theorem acceptManifest_watermark_mono {prev cand : Manifest}
    (hAcc : acceptManifest (some prev) cand = true) (w : Bytes) :
    (prev.watermarkOf w).seq ≤ (cand.watermarkOf w).seq := by
  simp only [acceptManifest, Bool.and_eq_true, List.all_eq_true] at hAcc
  unfold Manifest.watermarkOf
  cases hFind : prev.watermarks.find? (fun p => p.1 == w) with
  | none =>
    simp [Wal.Watermark.empty]
  | some pair =>
    have hMem := List.mem_of_find?_eq_some hFind
    have hKey : pair.1 = w := beq_iff_eq.mp (by simpa using List.find?_some hFind)
    have hCond := hAcc.2.2 pair hMem
    simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hCond
    rw [hKey] at hCond
    rcases hCond with hLt | ⟨hEq, _⟩
    · exact Nat.le_of_lt hLt
    · exact Nat.le_of_eq hEq

/-! ## Transition Relation (Multi-Domain, Unified, Oracle-Free & Ghost-Free Guards) -/

/-- Guard condition specifying when `CatalogEvent` `e` is allowed in state `s`.
Enforces `Domains.mayReference` on every ref, ref-writer, manifest, WAL, and
pack deletion; binds surviving variants to their payload roots via
`variantObjects`; enforces unexpired root-token binding on `.writerAppendWal`;
eliminates omniscient `s.wals` oracles on `.compact`; supports two-phase
non-atomic marking (`markStart` / `markEnd` within `tm.markBudget`),
pairwise-distinct WAL `newDeltaPacks`, WAL-to-L1 coverage on `.compact`,
two-case `deleteManifest` (including stale-epoch zombie reclamation), and
cryptographically bound `tokenRecallCoversRoot hash authScheme` +
`entry.wellFormed` + `entry.recalledAt = s.storeNow` on `.addRecall`! -/
def CatalogAllowedWith (evictable : Domains.Domain → Provenance.Variant → Prop)
    (hash : Hash) (authScheme : Authz.Scheme) (tm : CatalogTiming)
    (packDomain : ι → Domains.Domain) (g : Graph α)
    (variantObjects : Provenance.Variant → List α) (s : CatalogState ι α) :
    CatalogEvent ι α → Prop
  | .putRef ref =>
    ref.createdAt = s.storeNow ∧
      ∀ o, Reachable g ref.objects o → ResolvableIn packDomain ref.domain s.packs o
  | .deleteRef _ _ => True
  | .refWriterHas id domain c =>
    ResolvableIn packDomain domain s.packs c ∧
      ∀ rw ∈ s.refWriters, rw.id = id → rw.domain = domain
  | .refWriterRead id domain refName c =>
    (∃ r ∈ s.refs, Domains.mayReference domain r.domain = true ∧ r.name = refName ∧ c ∈ r.objects) ∧
      ∀ rw ∈ s.refWriters, rw.id = id → rw.domain = domain
  | .refWriterUpload id domain pack =>
    pack.tombstone = none ∧ pack.born = s.storeNow ∧
      packDomain pack.id = domain ∧
      (∀ old ∈ s.packs, old.id ≠ pack.id) ∧
      ∀ rw ∈ s.refWriters, rw.id = id → rw.domain = domain
  | .refCommit id domain _ objs =>
    ∃ rw ∈ s.refWriters, rw.id = id ∧ rw.domain = domain ∧
      s.storeNow ≤ rw.first + tm.writerTtl ∧
      ∀ o, Reachable g objs o → (o ∈ rw.known ∨ ∃ c ∈ rw.seen, Reachable g [c] o)
  | .refWriterAbandon _ => True
  | .writerStart domain _ _ baseL1Epoch =>
    ((baseL1Epoch = 0 ∧ ∀ m ∈ s.manifests, m.manifest.domain ≠ domain) ∨
      (∃ m ∈ acceptedManifestsIn s domain, m.manifest.seq = baseL1Epoch)) ∧
      ∀ m' ∈ acceptedManifestsIn s domain, baseL1Epoch < m'.manifest.seq →
        s.storeNow ≤ m'.createdAt + tm.listLag
  | .writerDedup domain _ obj =>
    ResolvableIn packDomain domain s.packs obj
  | .writerAppendWal domain writerId seg newDeltaPacks contentIds variants =>
    (match s.writers.find? fun w => w.domain == domain && w.writerId == writerId with
     | none => False
     | some w =>
       s.storeNow ≤ w.startedAt + tm.writerTtl ∧
         seg.header.baseL1Epoch = w.baseL1Epoch ∧
         ∀ o, Reachable g contentIds o →
           o ∈ w.deduped ∨ ResolvableIn packDomain domain (s.packs ++ newDeltaPacks.map Prod.fst) o) ∧
      (∀ wOld ∈ s.wals, wOld.domain = domain → wOld.writer = writerId →
        wOld.segment.header.seq ≠ seg.header.seq) ∧
      (∀ v ∈ variants, ∀ o, Reachable g (variantObjects v) o → Reachable g contentIds o) ∧
      (Format.Token.Message.root seg.header.token.root).wellFormed = true ∧
      s.storeNow < seg.header.token.root.expiry ∧
      (∀ v ∈ variants, v.writerTokenId = seg.header.token.id hash authScheme) ∧
      (newDeltaPacks.map fun pn => pn.1.id).Nodup ∧
      (∀ pn ∈ newDeltaPacks, pn.1.tombstone = none ∧ pn.1.born = s.storeNow ∧
        packDomain pn.1.id = domain ∧
        pn.2.length = Format.Keys.nonceBytes ∧
        ∀ old ∈ s.packs, old.id ≠ pn.1.id)
  | .writerFinish _ _ => True
  | .readerLoad domain manifestSeq =>
    (∃ m ∈ acceptedManifestsIn s domain, m.manifest.seq = manifestSeq) ∧
      ∀ m' ∈ acceptedManifestsIn s domain, manifestSeq < m'.manifest.seq →
        s.storeNow ≤ m'.createdAt + tm.listLag
  | .compact newPacks newM =>
    let d := newM.manifest.domain
    s.latestSeq d < newM.manifest.seq ∧
      (∀ m ∈ s.manifests, m.manifest.domain = d →
        m.manifest.compactorEpoch = newM.manifest.compactorEpoch →
        m.manifest.seq ≠ newM.manifest.seq) ∧
      s.compactorEpoch d ≤ newM.manifest.compactorEpoch ∧
      newM.createdAt = s.storeNow ∧
      newM.manifest.recallRoot = (effectiveRecalls s d).root ∧
      (∀ v ∈ newM.variants, ∀ o, Reachable g (variantObjects v) o → Reachable g newM.objects o) ∧
      (match (acceptedManifestsIn s d).find? fun m => m.manifest.seq == s.latestSeq d with
       | none =>
         s.latestSeq d = 0 ∧ newM.manifest.wellFormed = true ∧
           (∀ v ∈ newM.variants, ∃ w ∈ s.wals, w.domain = d ∧ v ∈ w.variants ∧
             Provenance.isRecalled (effectiveRecalls s d) v = false)
       | some prev =>
         acceptManifest (some prev.manifest) newM.manifest = true ∧
           (∀ v ∈ prev.variants, v ∈ newM.variants ∨ evictable d v) ∧
           (∀ v ∈ newM.variants, v ∈ prev.variants ∨
             ∃ w ∈ s.wals, w.domain = d ∧ v ∈ w.variants ∧
               Provenance.isRecalled (effectiveRecalls s d) v = false)) ∧
      (∀ w ∈ s.wals, w.domain = d → w.segment.header.seq ≤ (newM.manifest.watermarkOf w.writer).seq →
        ∀ v ∈ w.variants, v ∈ newM.variants ∨ evictable d v) ∧
      (∀ p ∈ newPacks, p.tombstone = none ∧ p.born = s.storeNow ∧
        Domains.mayReference d (packDomain p.id) = true ∧
        ∀ old ∈ s.packs, old.id ≠ p.id) ∧
      (∀ o, Reachable g newM.objects o → ResolvableIn packDomain d (s.packs ++ newPacks) o)
  | .zombieCompact newPacks zombieM =>
    let d := zombieM.manifest.domain
    0 < s.latestSeq d ∧
      0 < zombieM.manifest.compactorEpoch ∧
      zombieM.manifest.compactorEpoch < s.compactorEpoch d ∧
      0 < zombieM.manifest.seq ∧
      zombieM.createdAt = s.storeNow ∧
      (∀ m ∈ s.manifests, m.manifest.domain = d →
        m.manifest.compactorEpoch = zombieM.manifest.compactorEpoch →
        m.manifest.seq ≠ zombieM.manifest.seq) ∧
      (∀ p ∈ newPacks, p.tombstone = none ∧ p.born = s.storeNow ∧
        ∀ old ∈ s.packs, old.id ≠ p.id)
  | .mark epoch mk =>
    epoch = s.lease ∧ CatalogComplete tm g s mk
  | .markStart epoch =>
    epoch = s.lease
  | .markEnd epoch mk =>
    epoch = s.lease ∧
      ∃ startedAt, s.markStarted = some startedAt ∧
        s.storeNow < startedAt + tm.markBudget ∧
        CatalogCompleteAt tm g s startedAt mk
  | .tombstonePack epoch pid =>
    epoch = s.lease ∧
      ∃ mk, s.mark = some mk ∧
        (∃ p ∈ s.packs, p.id = pid) ∧
        ∀ p ∈ s.packs, p.id = pid →
          p.tombstone = none ∧
            p.born + tm.grace ≤ mk.taken ∧
            (∀ nonce, (pid, nonce) ∉ mk.liveDeltaPacks) ∧
            (∀ o ∈ p.members, o ∈ mk.live →
              ∃ q ∈ s.packs, q.id ≠ pid ∧
                Domains.mayReference (packDomain p.id) (packDomain q.id) = true ∧
                q.tombstone = none ∧ o ∈ q.members)
  | .restorePack epoch _ =>
    epoch = s.lease
  | .deleteWal epoch domain writer seq =>
    epoch = s.lease ∧
      ∃ m ∈ acceptedManifestsIn s domain,
        m.createdAt + tm.listLag < s.storeNow ∧
        m.createdAt + tm.grace ≤ s.storeNow ∧
        seq ≤ (m.manifest.watermarkOf writer).seq
  | .deletePack epoch pid =>
    epoch = s.lease ∧
      ∃ mk, s.mark = some mk ∧
        (∀ nonce, (pid, nonce) ∉ mk.liveDeltaPacks) ∧
        ∀ p ∈ s.packs, p.id = pid →
          (∃ t, p.tombstone = some t ∧ t + tm.grace ≤ mk.taken) ∧
            (∀ o ∈ p.members, o ∈ mk.live → ResolvableIn packDomain (packDomain p.id) s.packs o)
  | .deleteManifest epoch domain compactorEpoch seq =>
    epoch = s.lease ∧
      ∃ mk, s.mark = some mk ∧
        (domain, compactorEpoch, seq) ∉ mk.liveEpochs ∧
        (domain, seq) ∉ mk.liveWalBaseSeqs ∧
        ((compactorEpoch = maxEpochIn s domain ∧
          (∀ z ∈ acceptedManifestsIn s domain, ¬ (z.manifest.seq < seq)) ∧
          ∃ m' ∈ acceptedManifestsIn s domain,
            m'.createdAt + tm.listLag < mk.taken ∧
            seq < m'.manifest.seq ∧
            m'.createdAt + tm.grace ≤ mk.taken) ∨
         (compactorEpoch < maxEpochIn s domain ∧
          (∀ m ∈ s.manifests, m.manifest.domain = domain →
            m.manifest.compactorEpoch = compactorEpoch → m.manifest.seq = seq →
              m.createdAt + tm.grace ≤ mk.taken) ∧
          ∃ m' ∈ acceptedManifestsIn s domain,
            m'.createdAt + tm.listLag < mk.taken ∧
            m'.createdAt + tm.grace ≤ mk.taken))
  | .addRecall _ entry root? =>
    entry.wellFormed = true ∧
      entry.recalledAt = s.storeNow ∧
      match entry.target with
      | .tokenId _ _ =>
        ∃ root, root? = some root ∧ Provenance.tokenRecallCoversRoot hash authScheme root entry
      | _ => True
  | .pruneRecall epoch _ => epoch = s.lease
  | .createProbe _ => True
  | .deleteProbe epoch key =>
    epoch = s.lease ∧
      ∀ pr ∈ s.probes, pr.1 = key → pr.2 + tm.grace ≤ s.storeNow
  | .takeover => True
  | .tick _ => True

/-- Default `CatalogAllowed` using the standard TTL-and-recall `Evictable tm s`
predicate. -/
abbrev CatalogAllowed (hash : Hash) (authScheme : Authz.Scheme) (tm : CatalogTiming)
    (packDomain : ι → Domains.Domain) (g : Graph α)
    (variantObjects : Provenance.Variant → List α) (s : CatalogState ι α) :
    CatalogEvent ι α → Prop :=
  CatalogAllowedWith (Evictable tm s) hash authScheme tm packDomain g variantObjects s

/-- Updates `(domain, name)` in `refs` by retiring its previous `objects` at `now`
(preserving `createdAt`) if it already exists, or prepending a fresh `CatalogRef`
created at `now` with `retired := []` otherwise. -/
def replaceRef (refs : List (CatalogRef α)) (domain : Domains.Domain) (name : Path)
    (newObjs : List α) (now : Nat) : List (CatalogRef α) :=
  if refs.any fun r => r.domain == domain && r.name == name then
    refs.map fun r => if r.domain == domain && r.name == name then r.replace newObjs now else r
  else
    ⟨domain, name, now, newObjs, []⟩ :: refs

/-- Records additional `known` objects on ref-writer `id` (creating the session at
`now` if absent, or appending only while within `tm.writerTtl`). -/
def upsertRefWriterKnown (tm : CatalogTiming) (rws : List (RefWriter α)) (id : Nat)
    (domain : Domains.Domain) (objs : List α) (now : Nat) : List (RefWriter α) :=
  if rws.any fun rw => rw.id == id then
    rws.map fun rw =>
      if rw.id == id && decide (now ≤ rw.first + tm.writerTtl) then
        { rw with known := objs ++ rw.known }
      else rw
  else
    ⟨id, domain, now, [], objs⟩ :: rws

/-- Records a `seen` ref target `c` on ref-writer `id` (creating the session at
`now` if absent, or prepending only while within `tm.writerTtl`). -/
def upsertRefWriterSeen (tm : CatalogTiming) (rws : List (RefWriter α)) (id : Nat)
    (domain : Domains.Domain) (c : α) (now : Nat) : List (RefWriter α) :=
  if rws.any fun rw => rw.id == id then
    rws.map fun rw =>
      if rw.id == id && decide (now ≤ rw.first + tm.writerTtl) then
        { rw with seen := c :: rw.seen }
      else rw
  else
    ⟨id, domain, now, [c], []⟩ :: rws

/-- Deterministic state update for `CatalogEvent`. -/
def catalogApply [DecidableEq ι] (tm : CatalogTiming) (s : CatalogState ι α) :
    CatalogEvent ι α → CatalogState ι α
  | .putRef ref =>
    { s with refs := replaceRef s.refs ref.domain ref.name ref.objects s.storeNow }
  | .deleteRef domain name =>
    { s with
      refs := s.refs.map fun r =>
        if r.domain == domain && r.name == name then r.replace [] s.storeNow else r }
  | .refWriterHas id domain c =>
    { s with refWriters := upsertRefWriterKnown tm s.refWriters id domain [c] s.storeNow }
  | .refWriterRead id domain _ c =>
    { s with refWriters := upsertRefWriterSeen tm s.refWriters id domain c s.storeNow }
  | .refWriterUpload id domain pack =>
    { s with
      packs := s.packs ++ [pack]
      refWriters := upsertRefWriterKnown tm s.refWriters id domain pack.members s.storeNow }
  | .refCommit id domain refName objs =>
    { s with
      refs := replaceRef s.refs domain refName objs s.storeNow
      refWriters := s.refWriters.filter fun rw => rw.id != id }
  | .refWriterAbandon id =>
    { s with refWriters := s.refWriters.filter fun rw => rw.id != id }
  | .writerStart domain writerId tokenId baseL1Epoch =>
    { s with writers := ⟨domain, writerId, tokenId, baseL1Epoch, s.storeNow, []⟩ :: s.writers }
  | .writerDedup domain writerId obj =>
    { s with
      writers := s.writers.map fun w =>
        if w.domain == domain && w.writerId == writerId &&
           decide (s.storeNow ≤ w.startedAt + tm.writerTtl) then
          { w with deduped := obj :: w.deduped }
        else w }
  | .writerAppendWal domain writerId seg newDeltaPacks contentIds variants =>
    match s.writers.find? fun w => w.domain == domain && w.writerId == writerId with
    | none => s
    | some w =>
      let newWal : StoredWal ι α :=
        { domain := domain
          writer := writerId
          segment := seg
          baseL1Epoch := w.baseL1Epoch
          contentIds := contentIds
          variants := variants
          deltaPacks := newDeltaPacks.map fun pn => (pn.1.id, pn.2)
          writerStartedAt := w.startedAt
          createdAt := s.storeNow }
      { s with
        packs := s.packs ++ newDeltaPacks.map Prod.fst
        wals := newWal :: s.wals }
  | .writerFinish domain writerId =>
    { s with writers := s.writers.filter fun w => !(w.domain == domain && w.writerId == writerId) }
  | .readerLoad domain manifestSeq =>
    { s with readers := ⟨domain, maxEpochIn s domain, manifestSeq, s.storeNow⟩ :: s.readers }
  | .compact newPacks newM =>
    let d := newM.manifest.domain
    { s with
      packs := s.packs ++ newPacks
      manifests := newM :: s.manifests
      compactorEpoch := fun x => if x == d then newM.manifest.compactorEpoch else s.compactorEpoch x
      latestSeq := fun x => if x == d then newM.manifest.seq else s.latestSeq x }
  | .zombieCompact newPacks zombieM =>
    { s with
      packs := s.packs ++ newPacks
      manifests := zombieM :: s.manifests }
  | .mark _ mk =>
    { s with mark := some mk, markStarted := none }
  | .markStart _ =>
    { s with markStarted := some s.storeNow }
  | .markEnd _ mk =>
    { s with mark := some mk, markStarted := none }
  | .tombstonePack _ pid =>
    { s with
      packs := s.packs.map fun p =>
        if p.id = pid then { p with tombstone := some s.storeNow } else p }
  | .restorePack _ pid =>
    { s with
      packs := s.packs.map fun p =>
        if p.id = pid then { p with tombstone := none } else p }
  | .deleteWal _ domain writer seq =>
    { s with
      wals := s.wals.filter fun w =>
        !(w.domain == domain && w.writer == writer && w.segment.header.seq == seq) }
  | .deletePack _ pid =>
    { s with packs := s.packs.filter fun p => decide (p.id ≠ pid) }
  | .deleteManifest _ domain compactorEpoch seq =>
    { s with
      manifests := s.manifests.filter fun m =>
        !(m.manifest.domain == domain && m.manifest.compactorEpoch == compactorEpoch &&
          m.manifest.seq == seq) }
  | .addRecall none entry _ =>
    { s with globalRecalls := ⟨entry :: s.globalRecalls.entries⟩ }
  | .addRecall (some d) entry _ =>
    { s with domainRecalls := fun x =>
        if x == d then ⟨entry :: (s.domainRecalls d).entries⟩ else s.domainRecalls x }
  | .pruneRecall _ none =>
    { s with globalRecalls := Provenance.pruneRecalls s.globalRecalls (catalogDrainState tm s) }
  | .pruneRecall _ (some d) =>
    { s with domainRecalls := fun x =>
        if x == d then Provenance.pruneRecalls (s.domainRecalls d) (catalogDrainStateFor tm s d)
        else s.domainRecalls x }
  | .createProbe key =>
    { s with probes := (key, s.storeNow) :: s.probes }
  | .deleteProbe _ key =>
    { s with probes := s.probes.filter fun pr => pr.1 != key }
  | .takeover =>
    { s with lease := s.lease + 1, mark := none, markStarted := none }
  | .tick elapsed =>
    { s with storeNow := s.storeNow + elapsed }

/-- One allowed step of the unified multi-domain Ref + Catalog GC protocol. -/
def CatalogStep [DecidableEq ι] (hash : Hash) (authScheme : Authz.Scheme) (tm : CatalogTiming)
    (packDomain : ι → Domains.Domain) (g : Graph α)
    (variantObjects : Provenance.Variant → List α) (s s' : CatalogState ι α) : Prop :=
  ∃ e, CatalogAllowed hash authScheme tm packDomain g variantObjects s e ∧ s' = catalogApply tm s e

/-! ## Domain-Aware Ref-GC Coverage & Ref-Writer Safety Predicates -/

/-- At time `time`, a ref visible to domain `d` (`Domains.mayReference d y.domain`)
old enough for LIST (`y.createdAt + tm.listLag < time`) has an active (current
or grace-retained) root reaching `o`. -/
def RefProt (tm : CatalogTiming) (g : Graph α) (refs : List (CatalogRef α))
    (d : Domains.Domain) (o : α) (time : Nat) : Prop :=
  ∃ y ∈ refs, Domains.mayReference d y.domain = true ∧
    y.createdAt + tm.listLag < time ∧ Reachable g (y.activeObjects tm time) o

/-- A ref created at `created` in domain `d` safely covers `o` at server time
`now`: some domain-visible pack holds `o`, and if that pack has a tombstone at
`time`, then (1) at every moment in `[now, created + tm.listLag]` either the
tombstone is younger than `tm.grace` or an older listed ref protects `o`, and
(2) any mark taken `tm.grace` after `time` holds `o` in `mk.live`. -/
def RefCovered (tm : CatalogTiming) (packDomain : ι → Domains.Domain) (g : Graph α)
    (packs : List (Pack ι α)) (refs : List (CatalogRef α)) (mark : Option (CatalogMark ι α))
    (d : Domains.Domain) (now created : Nat) (o : α) : Prop :=
  ∃ p ∈ packs, Domains.mayReference d (packDomain p.id) = true ∧ o ∈ p.members ∧
    ∀ time, p.tombstone = some time →
      (∀ at_, now ≤ at_ → at_ ≤ created + tm.listLag →
        at_ < time + tm.grace ∨ RefProt tm g refs d o at_) ∧
      ∀ mk, mark = some mk → time + tm.grace ≤ mk.taken → o ∈ mk.live

/-- A ref-writer session begun at `first` in domain `d` has a promise on `o`:
some domain-visible pack holds `o`, and any tombstone on it is not older than `first`. -/
def RefPromised (packDomain : ι → Domains.Domain) (packs : List (Pack ι α))
    (d : Domains.Domain) (first : Nat) (o : α) : Prop :=
  ∃ p ∈ packs, Domains.mayReference d (packDomain p.id) = true ∧ o ∈ p.members ∧
    ∀ time, p.tombstone = some time → first ≤ time

/-- A ref-writer session begun at `first` in domain `d` has commit `c` anchored:
some domain-visible ref holds `c` currently or retired it at or after `first`. -/
def RefAnchored (g : Graph α) (refs : List (CatalogRef α)) (d : Domains.Domain)
    (first : Nat) (c : α) : Prop :=
  ∃ y ∈ refs, Domains.mayReference d y.domain = true ∧
    ∃ v, Reachable g [v] c ∧
      (v ∈ y.objects ∨ ∃ objs time, (objs, time) ∈ y.retired ∧ first ≤ time ∧ v ∈ objs)

/-- `packs'` holds every pack of `packs` with the same `id` and `members` and no
new tombstone that `packs` lacked. -/
def RefEases (packs packs' : List (Pack ι α)) : Prop :=
  ∀ p ∈ packs, ∃ p' ∈ packs', p'.id = p.id ∧ p'.members = p.members ∧
    ∀ time, p'.tombstone = some time → p.tombstone = some time

/-- Ref evolution at `now`: every existing ref remains present with identical
`domain` and `createdAt`, its previous `objects` stay in `objects` or are
recorded in `retired` at `now`, and every prior `retired` entry is preserved. -/
def RefEvolves (now : Nat) (refs refs' : List (CatalogRef α)) : Prop :=
  ∀ y ∈ refs, ∃ y' ∈ refs', y'.domain = y.domain ∧ y'.createdAt = y.createdAt ∧
    (∀ x ∈ y.objects, x ∈ y'.objects ∨ ∃ objs, (objs, now) ∈ y'.retired ∧ x ∈ objs) ∧
    (∀ e ∈ y.retired, e ∈ y'.retired)

theorem RefEases.refl (packs : List (Pack ι α)) : RefEases packs packs :=
  fun p hp => ⟨p, hp, rfl, rfl, fun _ h => h⟩

theorem RefEases.append (packs extra : List (Pack ι α)) : RefEases packs (packs ++ extra) :=
  fun p hp => ⟨p, List.mem_append_left _ hp, rfl, rfl, fun _ h => h⟩

theorem RefEvolves.refl (now : Nat) (refs : List (CatalogRef α)) : RefEvolves now refs refs :=
  fun y hy => ⟨y, hy, rfl, rfl, fun _ hx => .inl hx, fun _ he => he⟩

theorem RefEvolves_replaceRef (refs : List (CatalogRef α)) (domain : Domains.Domain)
    (name : Path) (newObjs : List α) (now : Nat) :
    RefEvolves now refs (replaceRef refs domain name newObjs now) := by
  intro y hy
  unfold replaceRef
  split
  · refine ⟨if y.domain == domain && y.name == name then y.replace newObjs now else y,
      List.mem_map.mpr ⟨y, hy, rfl⟩, ?_⟩
    split
    · exact ⟨rfl, rfl, fun x hx => .inr ⟨y.objects, List.mem_cons_self, hx⟩,
        fun e he => List.mem_cons_of_mem _ he⟩
    · exact ⟨rfl, rfl, fun _ hx => .inl hx, fun _ he => he⟩
  · exact ⟨y, List.mem_cons_of_mem _ hy, rfl, rfl, fun _ hx => .inl hx, fun _ he => he⟩

theorem RefEvolves_deleteRef (refs : List (CatalogRef α)) (domain : Domains.Domain)
    (name : Path) (now : Nat) :
    RefEvolves now refs
      (refs.map fun r => if r.domain == domain && r.name == name then r.replace [] now else r) := by
  intro y hy
  refine ⟨if y.domain == domain && y.name == name then y.replace [] now else y,
    List.mem_map.mpr ⟨y, hy, rfl⟩, ?_⟩
  split
  · exact ⟨rfl, rfl, fun x hx => .inr ⟨y.objects, List.mem_cons_self, hx⟩,
      fun e he => List.mem_cons_of_mem _ he⟩
  · exact ⟨rfl, rfl, fun _ hx => .inl hx, fun _ he => he⟩

theorem RefProt.weaken {tm : CatalogTiming} {g : Graph α} {refs : List (CatalogRef α)}
    {d₁ d₂ : Domains.Domain} {o : α} {time : Nat}
    (hMay : Domains.mayReference d₁ d₂ = true) (h : RefProt tm g refs d₂ o time) :
    RefProt tm g refs d₁ o time := by
  obtain ⟨y, hy, hY, hList, hReach⟩ := h
  exact ⟨y, hy, mayReference_trans hMay hY, hList, hReach⟩

theorem RefProt.evolve {tm : CatalogTiming} {g : Graph α} {now time : Nat}
    {refs refs' : List (CatalogRef α)} {d : Domains.Domain} {o : α}
    (ev : RefEvolves now refs refs') (soon : time < now + tm.grace)
    (h : RefProt tm g refs d o time) : RefProt tm g refs' d o time := by
  obtain ⟨y, hy, hDom, hList, hReach⟩ := h
  obtain ⟨y', hy', hDomEq, hCrEq, hObjs, hRet⟩ := ev y hy
  refine ⟨y', hy', hDomEq.symm ▸ hDom, hCrEq.symm ▸ hList, ?_⟩
  refine hReach.mono fun x hx => ?_
  rw [CatalogRef.mem_activeObjects] at hx ⊢
  rcases hx with hCur | ⟨objs, t, hMem, hLt, hxIn⟩
  · rcases hObjs x hCur with hCur' | ⟨objs, hMem', hxIn'⟩
    · exact .inl hCur'
    · exact .inr ⟨objs, now, hMem', soon, hxIn'⟩
  · exact .inr ⟨objs, t, hRet _ hMem, hLt, hxIn⟩

theorem RefAnchored.evolve {g : Graph α} {now first : Nat}
    {refs refs' : List (CatalogRef α)} {d : Domains.Domain} {c : α}
    (ev : RefEvolves now refs refs') (past : first ≤ now)
    (h : RefAnchored g refs d first c) : RefAnchored g refs' d first c := by
  obtain ⟨y, hy, hDom, v, hReach, hLoc⟩ := h
  obtain ⟨y', hy', hDomEq, _, hObjs, hRet⟩ := ev y hy
  refine ⟨y', hy', hDomEq.symm ▸ hDom, v, hReach, ?_⟩
  rcases hLoc with hCur | ⟨objs, t, hMem, hAfter, hvIn⟩
  · rcases hObjs v hCur with hCur' | ⟨objs, hMem', hvIn'⟩
    · exact .inl hCur'
    · exact .inr ⟨objs, now, hMem', past, hvIn'⟩
  · exact .inr ⟨objs, t, hRet _ hMem, hAfter, hvIn⟩

theorem RefPromised.ease {packDomain : ι → Domains.Domain} {packs packs' : List (Pack ι α)}
    {d : Domains.Domain} {first : Nat} {o : α}
    (ease : RefEases packs packs') (h : RefPromised packDomain packs d first o) :
    RefPromised packDomain packs' d first o := by
  obtain ⟨p, hp, hMay, ho, hTomb⟩ := h
  obtain ⟨p', hp', hId, hMem, hOld⟩ := ease p hp
  exact ⟨p', hp', hId ▸ hMay, hMem ▸ ho, fun t ht => hTomb t (hOld t ht)⟩

theorem RefCovered.transfer {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {packs packs' : List (Pack ι α)} {refs refs' : List (CatalogRef α)}
    {mark mark' : Option (CatalogMark ι α)} {d : Domains.Domain} {now now' created : Nat} {o : α}
    (h : RefCovered tm packDomain g packs refs mark d now created o)
    (ease : RefEases packs packs') (later : now ≤ now') (past : created ≤ now')
    (prot : ∀ at_, now' ≤ at_ → at_ ≤ now' + tm.listLag →
      RefProt tm g refs d o at_ → RefProt tm g refs' d o at_)
    (marks : ∀ mk, mark' = some mk → mark = some mk) :
    RefCovered tm packDomain g packs' refs' mark' d now' created o := by
  obtain ⟨p, hp, hMay, ho, hCov⟩ := h
  obtain ⟨p', hp', hId, hMem, hOld⟩ := ease p hp
  refine ⟨p', hp', hId ▸ hMay, hMem ▸ ho, fun time ht => ?_⟩
  obtain ⟨hBridge, hMark⟩ := hCov time (hOld time ht)
  refine ⟨fun at_ hLo hHi => ?_, fun mk hmk => hMark mk (marks mk hmk)⟩
  rcases hBridge at_ (Nat.le_trans later hLo) hHi with hEarly | hProt
  · exact .inl hEarly
  · exact .inr (prot at_ hLo (by omega) hProt)

theorem RefCovered_of_resolvable {tm : CatalogTiming} {packDomain : ι → Domains.Domain}
    {g : Graph α} {packs : List (Pack ι α)} {refs : List (CatalogRef α)}
    {mark : Option (CatalogMark ι α)} {d : Domains.Domain} {now created : Nat} {o : α}
    (h : ResolvableIn packDomain d packs o) :
    RefCovered tm packDomain g packs refs mark d now created o := by
  obtain ⟨p, hp, hMay, hNone, ho⟩ := h
  exact ⟨p, hp, hMay, ho, fun _ ht => by rw [hNone] at ht; cases ht⟩

theorem RefPromised.covered {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domains.Domain} {g : Graph α} {packs : List (Pack ι α)}
    {refs : List (CatalogRef α)} {mark : Option (CatalogMark ι α)}
    {d : Domains.Domain} {first created now : Nat} {o : α}
    (h : RefPromised packDomain packs d first o)
    (markPast : ∀ mk, mark = some mk → mk.taken ≤ now)
    (past : created ≤ now) (window : now ≤ first + tm.writerTtl) :
    RefCovered tm packDomain g packs refs mark d now created o := by
  have hGraceW := valid.grace_exceeds_writer
  obtain ⟨p, hp, hMay, ho, hTomb⟩ := h
  refine ⟨p, hp, hMay, ho, fun time ht => ⟨fun at_ _ hHi => .inl ?_, fun mk hmk hLate => ?_⟩⟩
  · have := hTomb time ht; omega
  · have := hTomb time ht; have := markPast mk hmk; omega

theorem RefAnchored.covered {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domains.Domain} {g : Graph α} {packs : List (Pack ι α)}
    {refs : List (CatalogRef α)} {mark : Option (CatalogMark ι α)}
    {d : Domains.Domain} {first created now : Nat} {c o : α}
    (rooted : ∀ y ∈ refs, ∀ o', Reachable g (y.activeObjects tm now) o' →
      RefCovered tm packDomain g packs refs mark y.domain now y.createdAt o')
    (h : RefAnchored g refs d first c) (reach : Reachable g [c] o)
    (past : created ≤ now) (window : now ≤ first + tm.writerTtl) :
    RefCovered tm packDomain g packs refs mark d now created o := by
  have hGraceW := valid.grace_exceeds_writer
  obtain ⟨y, hy, hDom, v, hDesc, hLoc⟩ := h
  have hUnder : Reachable g [v] o := hDesc.trans reach
  have hHolds : ∀ at_, at_ ≤ now + tm.listLag → v ∈ y.activeObjects tm at_ := by
    intro at_ hSoon
    rw [CatalogRef.mem_activeObjects]
    rcases hLoc with hCur | ⟨objs, t, hMem, hAfter, hvIn⟩
    · exact .inl hCur
    · exact .inr ⟨objs, t, hMem, by omega, hvIn⟩
  have hReachNow : Reachable g (y.activeObjects tm now) o :=
    hUnder.mono fun x hx => by
      have hxEq : x = v := List.mem_singleton.mp hx
      subst hxEq
      exact hHolds now (by omega)
  obtain ⟨p, hp, hMayY, ho, hCovY⟩ := rooted y hy o hReachNow
  refine ⟨p, hp, mayReference_trans hDom hMayY, ho, fun time ht => ?_⟩
  obtain ⟨hBridgeY, hMarkY⟩ := hCovY time ht
  refine ⟨fun at_ hLo hHi => ?_, hMarkY⟩
  by_cases hListed : y.createdAt + tm.listLag < at_
  · refine .inr ⟨y, hy, hDom, hListed, hUnder.mono fun x hx => ?_⟩
    have hxEq : x = v := List.mem_singleton.mp hx
    subst hxEq
    exact hHolds at_ (by omega)
  · rcases hBridgeY at_ hLo (by omega) with hEarly | hProtY
    · exact .inl hEarly
    · exact .inr (hProtY.weaken hDom)

/-! ## Inductive Safety Invariant -/

/-- Core inductive invariant of unified multi-domain Ref + Catalog GC across all
26 events (including `putRef`/`deleteRef` grace retention, full ref-writer
sessions, variant-object coverage, root-token expiry binding, multi-domain
`compact`, real S3 `zombieCompact`, and stale-epoch zombie reclamation!). -/
structure CatalogInv (hash : Hash) (authScheme : Authz.Scheme) (tm : CatalogTiming)
    (packDomain : ι → Domains.Domain) (g : Graph α)
    (variantObjects : Provenance.Variant → List α) (s : CatalogState ι α) : Prop where
  /-- Every pack was born in the past, and any tombstone lies in `[born, storeNow]`. -/
  packs_time : ∀ p ∈ s.packs,
    p.born ≤ s.storeNow ∧ ∀ t, p.tombstone = some t → p.born ≤ t ∧ t ≤ s.storeNow
  /-- Every ref was created in the past, all retired entries are timestamped in
  the past, and every object reachable from `r.activeObjects tm s.storeNow`
  satisfies domain-aware `RefCovered`. -/
  refs_wf : ∀ r ∈ s.refs,
    r.createdAt ≤ s.storeNow ∧
      (∀ e ∈ r.retired, e.2 ≤ s.storeNow) ∧
      ∀ o, Reachable g (r.activeObjects tm s.storeNow) o →
        RefCovered tm packDomain g s.packs s.refs s.mark r.domain s.storeNow r.createdAt o
  /-- Every active ref-writer began in the past and, while within `tm.writerTtl`,
  has all `known` objects `RefPromised` and all `seen` targets `RefAnchored`. -/
  refWriters_wf : ∀ rw ∈ s.refWriters,
    rw.first ≤ s.storeNow ∧
      (s.storeNow ≤ rw.first + tm.writerTtl →
        (∀ o ∈ rw.known, RefPromised packDomain s.packs rw.domain rw.first o) ∧
        (∀ c ∈ rw.seen, RefAnchored g s.refs rw.domain rw.first c))
  /-- Per domain `d`: before any compaction (`latestSeq d = 0`), no manifests
  for `d` exist; once compacted (`0 < latestSeq d`), the latest accepted
  manifest at `(d, latestSeq d, compactorEpoch d)` is ALWAYS present. -/
  latest_present : ∀ d : Domains.Domain,
    (s.latestSeq d = 0 ∧ ∀ m ∈ s.manifests, m.manifest.domain ≠ d) ∨
      (0 < s.latestSeq d ∧ ∃ m ∈ s.manifests,
        m.manifest.domain = d ∧ m.manifest.seq = s.latestSeq d ∧
        m.manifest.compactorEpoch = s.compactorEpoch d)
  /-- Distinct manifests carry distinct `(domain, compactorEpoch, seq)` keys
  (matching S3 `If-None-Match: *` on `<domain>/manifests/<epoch>-<seq>.manifest`). -/
  manifests_unique_key : ∀ m₁ ∈ s.manifests, ∀ m₂ ∈ s.manifests,
    m₁.manifest.domain = m₂.manifest.domain →
    m₁.manifest.compactorEpoch = m₂.manifest.compactorEpoch →
    m₁.manifest.seq = m₂.manifest.seq → m₁ = m₂
  /-- Every stored manifest has `compactorEpoch ≤ s.compactorEpoch d`,
  `createdAt ≤ storeNow`, and if accepted (`compactorEpoch = s.compactorEpoch d`),
  `0 < seq ≤ s.latestSeq d`. -/
  manifests_wf : ∀ m ∈ s.manifests,
    let d := m.manifest.domain
    m.manifest.compactorEpoch ≤ s.compactorEpoch d ∧
      m.createdAt ≤ s.storeNow ∧
      (m.manifest.compactorEpoch = s.compactorEpoch d →
        0 < m.manifest.seq ∧ m.manifest.seq ≤ s.latestSeq d)
  /-- Sequential ordering and watermark monotonicity across accepted manifests
  in the same domain (allowing non-append-only eviction of expired/recalled
  variants in newer manifests). -/
  manifests_order : ∀ m₁ ∈ s.manifests, ∀ m₂ ∈ s.manifests,
    m₁.manifest.domain = m₂.manifest.domain →
    m₁.manifest.compactorEpoch = s.compactorEpoch m₁.manifest.domain →
    m₂.manifest.compactorEpoch = s.compactorEpoch m₂.manifest.domain →
    m₁.manifest.seq < m₂.manifest.seq →
      m₁.createdAt ≤ m₂.createdAt ∧
        (∀ w, (m₁.manifest.watermarkOf w).seq ≤ (m₂.manifest.watermarkOf w).seq)
  /-- Every object reachable from a live accepted manifest `m` is protected by a
  domain-permitted pack (`Domains.mayReference m.manifest.domain (packDomain p.id)`). -/
  manifest_protected : ∀ m ∈ acceptedManifests s, ManifestLive tm s m →
    ∀ o, Reachable g m.objects o →
      ∃ p ∈ s.packs, Domains.mayReference m.manifest.domain (packDomain p.id) = true ∧
        o ∈ p.members ∧
        (p.tombstone = none ∨ ∃ t, p.tombstone = some t ∧ m.createdAt ≤ t)
  /-- Every surviving variant in any live accepted manifest has all of its
  payload closure objects covered by `m.objects` (preventing eviction from
  dropping live payload roots!). -/
  manifest_variants_covered : ∀ m ∈ acceptedManifests s, ManifestLive tm s m →
    ∀ v ∈ m.variants, ∀ o, Reachable g (variantObjects v) o → Reachable g m.objects o
  /-- Every WAL's timing, `baseL1Epoch` presence & monotonicity across higher
  epochs, and observable `baseL1Epoch` freshness bounds hold. -/
  wals_wf : ∀ w ∈ s.wals,
    w.writerStartedAt ≤ w.createdAt ∧
      w.createdAt ≤ w.writerStartedAt + tm.writerTtl ∧
      w.createdAt ≤ s.storeNow ∧
      w.baseL1Epoch ≤ s.latestSeq w.domain ∧
      (∀ m' ∈ acceptedManifestsIn s w.domain, w.baseL1Epoch < m'.manifest.seq →
        w.writerStartedAt ≤ m'.createdAt + tm.listLag) ∧
      (w.baseL1Epoch = 0 ∨
        ∃ m ∈ s.manifests, m.manifest.domain = w.domain ∧ m.manifest.seq = w.baseL1Epoch ∧
          ∀ m' ∈ acceptedManifestsIn s w.domain,
            m.manifest.compactorEpoch < m'.manifest.compactorEpoch →
            w.baseL1Epoch < m'.manifest.seq)
  /-- Every object reachable from any stored WAL's `contentIds` is protected by
  a domain-permitted pack (`Domains.mayReference w.domain (packDomain p.id)`). -/
  wal_protected : ∀ w ∈ s.wals,
    ∀ o, Reachable g w.contentIds o →
      ∃ p ∈ s.packs, Domains.mayReference w.domain (packDomain p.id) = true ∧
        o ∈ p.members ∧
        (p.tombstone = none ∨ ∃ t, p.tombstone = some t ∧ w.writerStartedAt ≤ t)
  /-- Every variant in a stored WAL has all of its payload closure objects
  covered by `w.contentIds`. -/
  wal_variants_covered : ∀ w ∈ s.wals, ∀ v ∈ w.variants,
    ∀ o, Reachable g (variantObjects v) o → Reachable g w.contentIds o
  /-- Every stored WAL segment was written under a wire-well-formed, unexpired
  root token whose `token.id` matches every variant in `w.variants`. -/
  wal_tokens_wf : ∀ w ∈ s.wals,
    (Format.Token.Message.root w.segment.header.token.root).wellFormed = true ∧
      w.createdAt < w.segment.header.token.root.expiry ∧
      ∀ v ∈ w.variants, v.writerTokenId = w.segment.header.token.id hash authScheme
  /-- Every stored WAL's nonce-qualified delta packs exist in `s.packs` AND
  share the WAL's creation timestamp. -/
  wal_packs_wf : ∀ w ∈ s.wals, ∀ dn ∈ w.deltaPacks,
    (∃ p ∈ s.packs, p.id = dn.1) ∧ (∀ p ∈ s.packs, p.id = dn.1 → p.born = w.createdAt)
  /-- Every active writer has valid `startedAt`, `baseL1Epoch` freshness, and
  (while within `writerTtl`) pinned base manifest & every deduped object
  protected by a domain-permitted pack since `startedAt`. -/
  writers_wf : ∀ w ∈ s.writers,
    w.startedAt ≤ s.storeNow ∧
      w.baseL1Epoch ≤ s.latestSeq w.domain ∧
      (∀ m' ∈ acceptedManifestsIn s w.domain, w.baseL1Epoch < m'.manifest.seq →
        w.startedAt ≤ m'.createdAt + tm.listLag) ∧
      (s.storeNow ≤ w.startedAt + tm.writerTtl →
        (w.baseL1Epoch = 0 ∨
          ∃ m ∈ s.manifests, m.manifest.domain = w.domain ∧ m.manifest.seq = w.baseL1Epoch ∧
            ∀ m' ∈ acceptedManifestsIn s w.domain,
              m.manifest.compactorEpoch < m'.manifest.compactorEpoch →
              w.baseL1Epoch < m'.manifest.seq) ∧
        (∀ o ∈ w.deduped, ∃ p ∈ s.packs,
          Domains.mayReference w.domain (packDomain p.id) = true ∧
          o ∈ p.members ∧
          (p.tombstone = none ∨ ∃ t, p.tombstone = some t ∧ w.startedAt ≤ t)))
  /-- Every active reader loaded in the past, its `manifestSeq ≤ s.latestSeq r.domain`,
  and while within `readerTtl` its manifest `m` is present, respects freshness,
  precedes every strictly higher-epoch accepted manifest in both `seq` and
  `createdAt`, and is never a zombie. -/
  readers_wf : ∀ r ∈ s.readers,
    r.loadedAt ≤ s.storeNow ∧
      r.manifestSeq ≤ s.latestSeq r.domain ∧
      (s.storeNow ≤ r.loadedAt + tm.readerTtl →
        ∃ m ∈ s.manifests, m.manifest.domain = r.domain ∧
          m.manifest.compactorEpoch = r.manifestEpoch ∧
          m.manifest.seq = r.manifestSeq ∧
          (∀ m' ∈ acceptedManifestsIn s r.domain, r.manifestSeq < m'.manifest.seq →
            r.loadedAt ≤ m'.createdAt + tm.listLag) ∧
          (∀ m' ∈ acceptedManifestsIn s r.domain,
            m.manifest.compactorEpoch < m'.manifest.compactorEpoch →
            r.manifestSeq < m'.manifest.seq ∧ m.createdAt ≤ m'.createdAt) ∧
          (∀ m_c ∈ acceptedManifestsIn s r.domain, m_c.manifest.seq < r.manifestSeq →
            m.manifest.compactorEpoch = s.compactorEpoch r.domain))
  /-- Every active recall entry (global or per-domain) is well-formed, recorded
  at or before `s.storeNow`, and for `.tokenId` cryptographically covers an
  authentic wire-well-formed `Authz.RootBlock`. -/
  recalls_wf : ∀ r, (r ∈ s.globalRecalls.entries ∨ ∃ d, r ∈ (s.domainRecalls d).entries) →
    r.wellFormed = true ∧ r.recalledAt ≤ s.storeNow ∧
      match r.target with
      | .tokenId _ _ => ∃ root, Provenance.tokenRecallCoversRoot hash authScheme root r
      | _ => True
  /-- Any recorded collector mark covers every live accepted manifest and stored
  WAL old enough to be listed strictly before `mk.taken` (ref coverage is held
  directly inside `RefCovered` in `refs_wf`!). -/
  mark_wf : ∀ mk, s.mark = some mk →
    mk.taken ≤ s.storeNow ∧
      (∀ m ∈ acceptedManifests s, m.createdAt + tm.listLag < mk.taken →
        ManifestLive tm s m →
        (∀ o, Reachable g m.objects o → o ∈ mk.live) ∧
        (m.manifest.domain, m.manifest.compactorEpoch, m.manifest.seq) ∈ mk.liveEpochs) ∧
      (∀ w ∈ s.wals, w.createdAt + tm.listLag < mk.taken →
        (∀ o, Reachable g w.contentIds o → o ∈ mk.live) ∧
        (∀ dn ∈ w.deltaPacks, dn ∈ mk.liveDeltaPacks) ∧
        (w.domain, w.baseL1Epoch) ∈ mk.liveWalBaseSeqs)
  /-- Every probe object was created at or before `storeNow`. -/
  probes_wf : ∀ pr ∈ s.probes, pr.2 ≤ s.storeNow
  /-- Any in-flight Phase 1 mark started at or before `storeNow`. -/
  markStarted_le : ∀ t, s.markStarted = some t → t ≤ s.storeNow

/-- Under `CatalogInv`, whenever domain `d` has any manifest (`0 < s.latestSeq d`),
the observable `maxEpochIn s d` equals `s.compactorEpoch d`. -/
theorem CatalogInv.maxEpochIn_eq {hash : Hash} {authScheme : Authz.Scheme} {tm : CatalogTiming}
    {packDomain : ι → Domains.Domain} {g : Graph α} {variantObjects : Provenance.Variant → List α}
    {s : CatalogState ι α} (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {d : Domains.Domain} (hPos : 0 < s.latestSeq d) :
    maxEpochIn s d = s.compactorEpoch d := by
  rcases inv.latest_present d with ⟨hZero, _⟩ | ⟨_, mLat, hmLat, hDomLat, _, hEpLat⟩
  · omega
  · have hLe : maxEpochIn s d ≤ s.compactorEpoch d :=
      maxCompactorEpoch_le_of_all fun m hm => by
        obtain ⟨sm, hsm, rfl⟩ := List.mem_map.mp hm
        obtain ⟨hsmIn, hDomEq⟩ := List.mem_filter.mp hsm
        have hEqD : sm.manifest.domain = d := beq_iff_eq.mp hDomEq
        rw [← hEqD]
        exact (inv.manifests_wf sm hsmIn).1
    have hGe : s.compactorEpoch d ≤ maxEpochIn s d := by
      rw [← hEpLat]
      exact le_maxCompactorEpoch_of_mem (List.mem_map.mpr
        ⟨mLat, List.mem_filter.mpr ⟨hmLat, beq_iff_eq.mpr hDomLat⟩, rfl⟩)
    omega

/-- Under `CatalogInv`, `m ∈ acceptedManifestsIn s d` iff `m ∈ s.manifests ∧
m.manifest.domain = d ∧ m.manifest.compactorEpoch = s.compactorEpoch d`. -/
theorem CatalogInv.mem_acceptedIn_iff {hash : Hash} {authScheme : Authz.Scheme} {tm : CatalogTiming}
    {packDomain : ι → Domains.Domain} {g : Graph α} {variantObjects : Provenance.Variant → List α}
    {s : CatalogState ι α} (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {d : Domains.Domain} {m : StoredManifest ι α} :
    m ∈ acceptedManifestsIn s d ↔
      m ∈ s.manifests ∧ m.manifest.domain = d ∧ m.manifest.compactorEpoch = s.compactorEpoch d := by
  rcases inv.latest_present d with ⟨_, hNone⟩ | ⟨hPos, _⟩
  · simp only [acceptedManifestsIn, List.mem_filter, Bool.and_eq_true, beq_iff_eq]
    constructor
    · rintro ⟨hm, hDom, _⟩; exact absurd hDom (hNone m hm)
    · rintro ⟨hm, hDom, _⟩; exact absurd hDom (hNone m hm)
  · simp only [acceptedManifestsIn, List.mem_filter, Bool.and_eq_true, beq_iff_eq,
      inv.maxEpochIn_eq hPos]

/-- Under `CatalogInv`, `m ∈ acceptedManifests s` iff `m ∈ s.manifests ∧
m.manifest.compactorEpoch = s.compactorEpoch m.manifest.domain`. -/
theorem CatalogInv.mem_accepted_iff {hash : Hash} {authScheme : Authz.Scheme} {tm : CatalogTiming}
    {packDomain : ι → Domains.Domain} {g : Graph α} {variantObjects : Provenance.Variant → List α}
    {s : CatalogState ι α} (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {m : StoredManifest ι α} :
    m ∈ acceptedManifests s ↔
      m ∈ s.manifests ∧ m.manifest.compactorEpoch = s.compactorEpoch m.manifest.domain := by
  have h := inv.mem_acceptedIn_iff (d := m.manifest.domain) (m := m)
  rw [mem_acceptedIn_iff_mem_accepted] at h
  simp only [and_true] at h
  simpa using h

/-- **Fresh-Store Bootstrap Theorem:** `CatalogState.empty` satisfies `CatalogInv`
for every hash, auth scheme, timing configuration, pack-domain mapping, object
graph, and variant-object binding! -/
theorem CatalogInv_init (hash : Hash) (authScheme : Authz.Scheme) (tm : CatalogTiming)
    (packDomain : ι → Domains.Domain) (g : Graph α)
    (variantObjects : Provenance.Variant → List α) :
    CatalogInv hash authScheme tm packDomain g variantObjects
      (CatalogState.empty : CatalogState ι α) where
  packs_time := fun _ h => nomatch h
  refs_wf := fun _ h => nomatch h
  refWriters_wf := fun _ h => nomatch h
  latest_present := fun _ => .inl ⟨rfl, fun _ h => nomatch h⟩
  manifests_unique_key := fun _ h => nomatch h
  manifests_wf := fun _ h => nomatch h
  manifests_order := fun _ h => nomatch h
  manifest_protected := fun _ h => nomatch h
  manifest_variants_covered := fun _ h => nomatch h
  wals_wf := fun _ h => nomatch h
  wal_protected := fun _ h => nomatch h
  wal_variants_covered := fun _ h => nomatch h
  wal_tokens_wf := fun _ h => nomatch h
  wal_packs_wf := fun _ h => nomatch h
  writers_wf := fun _ h => nomatch h
  readers_wf := fun _ h => nomatch h
  recalls_wf := fun _ h => by rcases h with h | ⟨_, h⟩ <;> cases h
  mark_wf := fun _ h => nomatch h
  probes_wf := fun _ h => nomatch h
  markStarted_le := fun _ h => nomatch h

/-- **Every object rooted in `d` is `ReadableIn packDomain d`** under `CatalogInv`
(refs including grace-retained retired objects, live accepted manifests, stored
WAL segments, in-TTL active catalog writers, and in-TTL active ref-writers). -/
theorem CatalogInv.rootedIn_readableIn {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (valid : tm.Valid) {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {d : Domains.Domain} {o : α} (hRoot : CatalogRootedIn tm g s d o) :
    ReadableIn packDomain d s.packs o := by
  have hGraceW := valid.grace_exceeds_writer
  rcases hRoot with ⟨r, hr, rfl, hReach⟩ | ⟨m, hm, hLive, hReach⟩ |
      ⟨w, hw, rfl, hReach⟩ | (⟨w, hw, rfl, hTtl, hMem⟩ | ⟨rw, hrw, rfl, hTtl, hObj⟩)
  · obtain ⟨p, hp, hMay, ho, _⟩ := (inv.refs_wf r hr).2.2 o hReach
    exact ⟨p, hp, hMay, ho⟩
  · obtain ⟨hmAcc, hDom⟩ := mem_acceptedIn_iff_mem_accepted.mp hm
    obtain ⟨p, hp, hMay, ho, _⟩ := inv.manifest_protected m hmAcc hLive o hReach
    rw [hDom] at hMay
    exact ⟨p, hp, hMay, ho⟩
  · obtain ⟨p, hp, hMay, ho, _⟩ := inv.wal_protected w hw o hReach
    exact ⟨p, hp, hMay, ho⟩
  · obtain ⟨p, hp, hMay, ho, _⟩ := ((inv.writers_wf w hw).2.2.2 hTtl).2 o hMem
    exact ⟨p, hp, hMay, ho⟩
  · rcases hObj with hKnown | ⟨c, hcSeen, hReachC⟩
    · obtain ⟨p, hp, hMay, ho, _⟩ := ((inv.refWriters_wf rw hrw).2 hTtl).1 o hKnown
      exact ⟨p, hp, hMay, ho⟩
    · obtain ⟨y, hy, hMayY, v, hDesc, hLoc⟩ := ((inv.refWriters_wf rw hrw).2 hTtl).2 c hcSeen
      have hReachNow : Reachable g (y.activeObjects tm s.storeNow) o :=
        (hDesc.trans hReachC).mono fun x hx => by
          have hxEq : x = v := List.mem_singleton.mp hx
          subst hxEq
          rw [CatalogRef.mem_activeObjects]
          rcases hLoc with hCur | ⟨objs, t, hMem, hAfter, hvIn⟩
          · exact .inl hCur
          · exact .inr ⟨objs, t, hMem, by omega, hvIn⟩
      obtain ⟨p, hp, hMayP, ho, _⟩ := (inv.refs_wf y hy).2.2 o hReachNow
      exact ⟨p, hp, mayReference_trans hMayY hMayP, ho⟩

/-- **Every rooted object is readable** under `CatalogInv`. -/
theorem CatalogInv.rooted_readable {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (valid : tm.Valid) {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {o : α} (hRoot : CatalogRooted tm g s o) :
    Readable s.packs o := by
  obtain ⟨_, hIn⟩ := hRoot
  exact (inv.rootedIn_readableIn valid hIn).toReadable

/-- **Live Variant Payload Protection (P0-1):** Every object reachable from
`variantObjects v` of ANY variant `v` surviving in a live accepted manifest OR
in a stored WAL segment is guaranteed `ReadableIn` its owner domain! -/
theorem CatalogInv.live_variant_objects_readable {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {d : Domains.Domain} {v : Provenance.Variant} {o : α}
    (hLiveVar :
      (∃ m ∈ acceptedManifestsIn s d, ManifestLive tm s m ∧ v ∈ m.variants) ∨
      (∃ w ∈ s.wals, w.domain = d ∧ v ∈ w.variants))
    (hReach : Reachable g (variantObjects v) o) :
    ReadableIn packDomain d s.packs o := by
  rcases hLiveVar with ⟨m, hm, hLive, hv⟩ | ⟨w, hw, hDom, hv⟩
  · obtain ⟨hmAcc, hDom⟩ := mem_acceptedIn_iff_mem_accepted.mp hm
    have hObjReach := inv.manifest_variants_covered m hmAcc hLive v hv o hReach
    obtain ⟨p, hp, hMay, ho, _⟩ := inv.manifest_protected m hmAcc hLive o hObjReach
    exact ⟨p, hp, hDom ▸ hMay, ho⟩
  · have hObjReach := inv.wal_variants_covered w hw v hv o hReach
    obtain ⟨p, hp, hMay, ho, _⟩ := inv.wal_protected w hw o hObjReach
    exact ⟨p, hp, hDom ▸ hMay, ho⟩

/-! ## Inductive Step Proof Across All 21 Events -/

private theorem maxEpochIn_cons_other {s : CatalogState ι α} {z : StoredManifest ι α}
    {d : Domains.Domain} (hNe : z.manifest.domain ≠ d) :
    maxEpochIn { s with manifests := z :: s.manifests } d = maxEpochIn s d := by
  unfold maxEpochIn
  have hB : (z.manifest.domain == d) = false := beq_false_of_ne hNe
  simp [hB]

private theorem maxEpochIn_cons_lt {s : CatalogState ι α} {z : StoredManifest ι α}
    {d : Domains.Domain} (hLt : z.manifest.compactorEpoch < maxEpochIn s d) :
    maxEpochIn { s with manifests := z :: s.manifests } d = maxEpochIn s d := by
  by_cases hDom : z.manifest.domain = d
  · have hLe : maxEpochIn { s with manifests := z :: s.manifests } d ≤ maxEpochIn s d :=
      maxCompactorEpoch_le_of_all fun m hm => by
        obtain ⟨sm, hsm, rfl⟩ := List.mem_map.mp hm
        obtain ⟨hsmIn, hD⟩ := List.mem_filter.mp hsm
        rcases List.mem_cons.mp hsmIn with rfl | hOld
        · omega
        · exact le_maxCompactorEpoch_of_mem
            (List.mem_map.mpr ⟨sm, List.mem_filter.mpr ⟨hOld, hD⟩, rfl⟩)
    have hGe : maxEpochIn s d ≤ maxEpochIn { s with manifests := z :: s.manifests } d :=
      maxCompactorEpoch_le_of_all fun m hm => by
        obtain ⟨sm, hsm, rfl⟩ := List.mem_map.mp hm
        obtain ⟨hsmIn, hD⟩ := List.mem_filter.mp hsm
        exact le_maxCompactorEpoch_of_mem
          (List.mem_map.mpr ⟨sm, List.mem_filter.mpr ⟨List.mem_cons_of_mem _ hsmIn, hD⟩, rfl⟩)
    omega
  · exact maxEpochIn_cons_other hDom

private theorem acceptedManifestsIn_zombie {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {newPacks : List (Pack ι α)} {z : StoredManifest ι α}
    (hPos : 0 < s.latestSeq z.manifest.domain)
    (hLt : z.manifest.compactorEpoch < s.compactorEpoch z.manifest.domain) (d : Domains.Domain) :
    acceptedManifestsIn { s with packs := s.packs ++ newPacks, manifests := z :: s.manifests } d =
      acceptedManifestsIn s d := by
  by_cases hDom : z.manifest.domain = d
  · subst hDom
    have hMax : maxEpochIn s z.manifest.domain = s.compactorEpoch z.manifest.domain :=
      inv.maxEpochIn_eq hPos
    have hMax' : maxEpochIn { s with packs := s.packs ++ newPacks, manifests := z :: s.manifests }
        z.manifest.domain = maxEpochIn s z.manifest.domain :=
      maxEpochIn_cons_lt (by omega)
    have hNe : (z.manifest.compactorEpoch == maxEpochIn s z.manifest.domain) = false :=
      beq_false_of_ne (by omega)
    unfold acceptedManifestsIn
    rw [hMax']
    simp [hNe]
  · have hMax' : maxEpochIn { s with packs := s.packs ++ newPacks, manifests := z :: s.manifests } d =
        maxEpochIn s d := maxEpochIn_cons_other hDom
    have hB : (z.manifest.domain == d) = false := beq_false_of_ne hDom
    unfold acceptedManifestsIn
    rw [hMax']
    simp [hB]

private theorem acceptedManifests_zombie {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {newPacks : List (Pack ι α)} {z : StoredManifest ι α}
    (hPos : 0 < s.latestSeq z.manifest.domain)
    (hLt : z.manifest.compactorEpoch < s.compactorEpoch z.manifest.domain) :
    ∀ m, m ∈ acceptedManifests { s with packs := s.packs ++ newPacks, manifests := z :: s.manifests } ↔
      m ∈ acceptedManifests s := by
  intro m
  have h := acceptedManifestsIn_zombie inv (newPacks := newPacks) hPos hLt m.manifest.domain
  constructor
  · intro hm
    have hIn : m ∈ acceptedManifestsIn { s with packs := s.packs ++ newPacks, manifests := z :: s.manifests }
        m.manifest.domain := mem_acceptedIn_iff_mem_accepted.mpr ⟨hm, rfl⟩
    rw [h] at hIn
    exact (mem_acceptedIn_iff_mem_accepted.mp hIn).1
  · intro hm
    have hIn : m ∈ acceptedManifestsIn s m.manifest.domain :=
      mem_acceptedIn_iff_mem_accepted.mpr ⟨hm, rfl⟩
    rw [← h] at hIn
    exact (mem_acceptedIn_iff_mem_accepted.mp hIn).1

/-- Helper: under `CatalogInv`, whenever `deleteManifest epoch domain compactorEpoch seq`
is allowed (EITHER superseded accepted-epoch case OR stale-epoch zombie case!),
there exists an accepted manifest `mSup ∈ acceptedManifestsIn s domain` aged
past `listLag` & `grace`, `(compactorEpoch, seq) ≠ (s.compactorEpoch domain, s.latestSeq domain)`,
and `0 < s.latestSeq domain`. -/
private theorem deleteManifest_survives_latest {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    {evictable : Domains.Domain → Provenance.Variant → Prop}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {epoch : Nat} {domain : Domains.Domain} {compactorEpoch seq : Nat}
    (hAllow : CatalogAllowedWith evictable hash authScheme tm packDomain g variantObjects s
      (.deleteManifest epoch domain compactorEpoch seq)) :
    ∃ mk mSup,
      s.mark = some mk ∧
      (domain, compactorEpoch, seq) ∉ mk.liveEpochs ∧
      (domain, seq) ∉ mk.liveWalBaseSeqs ∧
      mSup ∈ acceptedManifestsIn s domain ∧
      mSup.createdAt + tm.listLag < mk.taken ∧
      mSup.createdAt + tm.grace ≤ mk.taken ∧
      (compactorEpoch ≠ s.compactorEpoch domain ∨ seq ≠ s.latestSeq domain) ∧
      0 < s.latestSeq domain ∧
      ((compactorEpoch = s.compactorEpoch domain ∧ seq < mSup.manifest.seq) ∨
        (compactorEpoch < s.compactorEpoch domain ∧
          ∀ m ∈ s.manifests, m.manifest.domain = domain →
            m.manifest.compactorEpoch = compactorEpoch → m.manifest.seq = seq →
              m.createdAt + tm.grace ≤ mk.taken)) := by
  obtain ⟨_, mk, hmk, hNotLiveEp, hNotLiveWal, hCase⟩ := hAllow
  rcases hCase with ⟨hEpEq, _, mSup, hmSupAcc, hListed, hSeqLt, hGrace⟩ |
      ⟨hEpLt, hZombieAge, mSup, hmSupAcc, hListed, hGrace⟩
  · obtain ⟨hmSup, hDomSup, hEpSup⟩ := inv.mem_acceptedIn_iff.mp hmSupAcc
    have hWfSup := (inv.manifests_wf mSup hmSup).2.2 (by rw [hDomSup]; exact hEpSup)
    rw [hDomSup] at hWfSup
    have hPos : 0 < s.latestSeq domain := by omega
    have hMaxEq : maxEpochIn s domain = s.compactorEpoch domain := inv.maxEpochIn_eq hPos
    rw [hMaxEq] at hEpEq
    exact ⟨mk, mSup, hmk, hNotLiveEp, hNotLiveWal, hmSupAcc, hListed, hGrace, .inr (by omega), hPos,
      .inl ⟨hEpEq, hSeqLt⟩⟩
  · obtain ⟨hmSup, hDomSup, hEpSup⟩ := inv.mem_acceptedIn_iff.mp hmSupAcc
    have hWfSup := (inv.manifests_wf mSup hmSup).2.2 (by rw [hDomSup]; exact hEpSup)
    rw [hDomSup] at hWfSup
    have hPos : 0 < s.latestSeq domain := by omega
    have hMaxEq : maxEpochIn s domain = s.compactorEpoch domain := inv.maxEpochIn_eq hPos
    rw [hMaxEq] at hEpLt
    exact ⟨mk, mSup, hmk, hNotLiveEp, hNotLiveWal, hmSupAcc, hListed, hGrace, .inl (by omega), hPos,
      .inr ⟨hEpLt, hZombieAge⟩⟩

/-- **Oldest-`seq`-First Within Accepted Manifests (`deleteManifest_oldest_seq_first`):**
Whenever `deleteManifest epoch domain compactorEpoch seq` deletes an accepted-epoch
manifest (`compactorEpoch = maxEpochIn s domain`), it deletes strictly oldest-`seq`-first
within `acceptedManifestsIn s domain` (NEVER starved by delayed lower-epoch zombies!),
witnessed by a strictly newer aged accepted manifest `m'`. -/
theorem deleteManifest_oldest_seq_first {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    {epoch : Nat} {domain : Domains.Domain} {compactorEpoch seq : Nat}
    (hAllow : CatalogAllowed hash authScheme tm packDomain g variantObjects s
      (.deleteManifest epoch domain compactorEpoch seq)) :
    compactorEpoch = maxEpochIn s domain →
      (∀ z ∈ acceptedManifestsIn s domain, ¬ (z.manifest.seq < seq)) ∧
      ∃ m' ∈ acceptedManifestsIn s domain, seq < m'.manifest.seq := by
  intro hAccEp
  obtain ⟨_, mk, _, _, _, hCase⟩ := hAllow
  rcases hCase with ⟨_, hOldest, m', hm'Acc, _, hSeqLt, _⟩ | ⟨hEpLt, _⟩
  · exact ⟨hOldest, m', hm'Acc, hSeqLt⟩
  · omega

/-- **Low-`seq` Lower-Epoch Zombies NEVER Starve Accepted-Manifest GC
(`deleteManifest_not_starved_by_low_seq_zombie`):**
Even when a delayed lower-epoch zombie sits at ANY sequence — including a
GC-vacated `z.seq < seq` strictly below the oldest accepted manifest —
`deleteManifest s.lease domain (maxEpochIn s domain) seq` IS allowed as soon as
`seq` is oldest within `acceptedManifestsIn s domain`, not in `mk.liveEpochs`
or `mk.liveWalBaseSeqs`, and superseded by an aged accepted manifest `m'`! -/
theorem deleteManifest_not_starved_by_low_seq_zombie {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    {domain : Domains.Domain} {seq : Nat} {mk : CatalogMark ι α} {m' : StoredManifest ι α}
    (hMarkEq : s.mark = some mk)
    (hNotLiveEp : (domain, maxEpochIn s domain, seq) ∉ mk.liveEpochs)
    (hNotLiveWal : (domain, seq) ∉ mk.liveWalBaseSeqs)
    (hOldestAcc : ∀ z ∈ acceptedManifestsIn s domain, ¬ (z.manifest.seq < seq))
    (hm'Acc : m' ∈ acceptedManifestsIn s domain)
    (hm'List : m'.createdAt + tm.listLag < mk.taken)
    (hSeqLt : seq < m'.manifest.seq)
    (hm'Grace : m'.createdAt + tm.grace ≤ mk.taken) :
    CatalogAllowed hash authScheme tm packDomain g variantObjects s
      (.deleteManifest s.lease domain (maxEpochIn s domain) seq) :=
  ⟨rfl, mk, hMarkEq, hNotLiveEp, hNotLiveWal,
    .inl ⟨rfl, hOldestAcc, m', hm'Acc, hm'List, hSeqLt, hm'Grace⟩⟩

/-- **Oracle-Free Manifest Deletion Never Breaks Any Stored WAL's Pinned Base Manifest
(Across BOTH Superseded Accepted Manifests AND Stale-Epoch Zombie Reclamation!):** -/
theorem deleteManifest_preserves_wal_pin {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    {evictable : Domains.Domain → Provenance.Variant → Prop}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {epoch : Nat} {domain : Domains.Domain} {compactorEpoch seq : Nat}
    (hAllow : CatalogAllowedWith evictable hash authScheme tm packDomain g variantObjects s
      (.deleteManifest epoch domain compactorEpoch seq)) :
    ∀ w ∈ s.wals, w.domain = domain →
      ∀ m ∈ s.manifests, m.manifest.domain = domain → m.manifest.seq = w.baseL1Epoch →
        (∀ m' ∈ acceptedManifestsIn s domain,
          m.manifest.compactorEpoch < m'.manifest.compactorEpoch →
            w.baseL1Epoch < m'.manifest.seq) →
        !(m.manifest.domain == domain && m.manifest.compactorEpoch == compactorEpoch &&
          m.manifest.seq == seq) = true := by
  have hGraceW := valid.grace_exceeds_writer
  obtain ⟨mk, mSup, hmk, _, hNotLiveWal, hmSupAcc, _, hSupGrace, _, _, hCases⟩ :=
    deleteManifest_survives_latest inv hAllow
  obtain ⟨_, _, hMarkW⟩ := inv.mark_wf mk hmk
  obtain ⟨hmSup, hDomSup, hEpSup⟩ := inv.mem_acceptedIn_iff.mp hmSupAcc
  intro w hw hDomW m hm hDomM hSeqM hEpLtSeq
  by_cases hEpEq : m.manifest.compactorEpoch = compactorEpoch
  · by_cases hSeqEq : m.manifest.seq = seq
    · exfalso
      have hWf := inv.wals_wf w hw
      have hBaseLt : w.baseL1Epoch < mSup.manifest.seq := by
        rcases hCases with ⟨_, hSeqLt⟩ | ⟨hEpLt, _⟩
        · omega
        · exact hEpLtSeq mSup hmSupAcc (by omega)
      have hStartLe : w.writerStartedAt ≤ mSup.createdAt + tm.listLag :=
        hWf.2.2.2.2.1 mSup (hDomW.symm ▸ hmSupAcc) hBaseLt
      have hListed : w.createdAt + tm.listLag < mk.taken := by omega
      have hInLive : (w.domain, w.baseL1Epoch) ∈ mk.liveWalBaseSeqs := (hMarkW w hw hListed).2.2
      rw [hDomW, ← hSeqM, hSeqEq] at hInLive
      exact hNotLiveWal hInLive
    · simp [beq_false_of_ne hSeqEq]
  · simp [beq_false_of_ne hEpEq]

private theorem refs_wf_ease {hash : Hash} {authScheme : Authz.Scheme} {tm : CatalogTiming}
    {packDomain : ι → Domains.Domain} {g : Graph α} {variantObjects : Provenance.Variant → List α}
    {s : CatalogState ι α} (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {packs' : List (Pack ι α)} (hEase : RefEases s.packs packs') :
    ∀ r ∈ s.refs, r.createdAt ≤ s.storeNow ∧ (∀ e ∈ r.retired, e.2 ≤ s.storeNow) ∧
      ∀ o, Reachable g (r.activeObjects tm s.storeNow) o →
        RefCovered tm packDomain g packs' s.refs s.mark r.domain s.storeNow r.createdAt o := by
  intro r hr
  have hRf := inv.refs_wf r hr
  exact ⟨hRf.1, hRf.2.1, fun o hReach =>
    (hRf.2.2 o hReach).transfer hEase (Nat.le_refl _) hRf.1 (fun _ _ _ h => h) (fun _ h => h)⟩

private theorem refWriters_wf_ease {hash : Hash} {authScheme : Authz.Scheme} {tm : CatalogTiming}
    {packDomain : ι → Domains.Domain} {g : Graph α} {variantObjects : Provenance.Variant → List α}
    {s : CatalogState ι α} (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {packs' : List (Pack ι α)} (hEase : RefEases s.packs packs') :
    ∀ rw ∈ s.refWriters, rw.first ≤ s.storeNow ∧
      (s.storeNow ≤ rw.first + tm.writerTtl →
        (∀ o ∈ rw.known, RefPromised packDomain packs' rw.domain rw.first o) ∧
        (∀ c ∈ rw.seen, RefAnchored g s.refs rw.domain rw.first c)) := by
  intro rw hrw
  have hWf := inv.refWriters_wf rw hrw
  exact ⟨hWf.1, fun hT => ⟨fun o ho => ((hWf.2 hT).1 o ho).ease hEase, (hWf.2 hT).2⟩⟩

private theorem refs_wf_replace {hash : Hash} {authScheme : Authz.Scheme} {tm : CatalogTiming}
    (valid : tm.Valid) {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {domain : Domains.Domain} {name : Path} {newObjs : List α}
    (hCovNew : ∀ created, created ≤ s.storeNow → ∀ o, Reachable g newObjs o →
      RefCovered tm packDomain g s.packs s.refs s.mark domain s.storeNow created o) :
    let refs' := replaceRef s.refs domain name newObjs s.storeNow
    (∀ r ∈ refs', r.createdAt ≤ s.storeNow ∧ (∀ e ∈ r.retired, e.2 ≤ s.storeNow) ∧
      ∀ o, Reachable g (r.activeObjects tm s.storeNow) o →
        RefCovered tm packDomain g s.packs refs' s.mark r.domain s.storeNow r.createdAt o) ∧
    (∀ rw ∈ s.refWriters, rw.first ≤ s.storeNow ∧
      (s.storeNow ≤ rw.first + tm.writerTtl →
        (∀ o ∈ rw.known, RefPromised packDomain s.packs rw.domain rw.first o) ∧
        (∀ c ∈ rw.seen, RefAnchored g refs' rw.domain rw.first c))) := by
  have hGraceW := valid.grace_exceeds_writer
  intro refs'
  have hEv : RefEvolves s.storeNow s.refs refs' :=
    RefEvolves_replaceRef s.refs domain name newObjs s.storeNow
  have hTransfer : ∀ d created o, created ≤ s.storeNow →
      RefCovered tm packDomain g s.packs s.refs s.mark d s.storeNow created o →
      RefCovered tm packDomain g s.packs refs' s.mark d s.storeNow created o :=
    fun d created o hCr hCov =>
      hCov.transfer (RefEases.refl _) (Nat.le_refl _) hCr
        (fun at_ _ hHi hProt => hProt.evolve hEv (by omega)) (fun _ h => h)
  constructor
  · intro r hr
    unfold refs' replaceRef at hr
    split at hr
    · obtain ⟨r₀, hr₀, rfl⟩ := List.mem_map.mp hr
      have hRf := inv.refs_wf r₀ hr₀
      split
      · rename_i hMatch
        simp only [Bool.and_eq_true, beq_iff_eq] at hMatch
        refine ⟨hRf.1, fun e he => ?_, fun o hReach => ?_⟩
        · rcases List.mem_cons.mp he with rfl | heOld
          · exact Nat.le_refl _
          · exact hRf.2.1 e heOld
        · obtain ⟨x, hxAct, hxO⟩ := hReach.exists_root
          rw [CatalogRef.mem_activeObjects] at hxAct
          rcases hxAct with hxNew | ⟨objs, t, hMemRet, hLt, hxIn⟩
          · exact hTransfer r₀.domain r₀.createdAt o hRf.1
              (hMatch.1.symm ▸ hCovNew r₀.createdAt hRf.1 o (hxO.mono fun y hy => by
                have hyEq : y = x := List.mem_singleton.mp hy
                subst hyEq; exact hxNew))
          · rcases List.mem_cons.mp hMemRet with hEq | hOldRet
            · cases hEq
              have hReachOld : Reachable g (r₀.activeObjects tm s.storeNow) o :=
                hxO.mono fun y hy => by
                  have hyEq : y = x := List.mem_singleton.mp hy
                  subst hyEq; exact CatalogRef.mem_activeObjects.mpr (.inl hxIn)
              exact hTransfer r₀.domain r₀.createdAt o hRf.1 (hRf.2.2 o hReachOld)
            · have hReachOld : Reachable g (r₀.activeObjects tm s.storeNow) o :=
                hxO.mono fun y hy => by
                  have hyEq : y = x := List.mem_singleton.mp hy
                  subst hyEq; exact CatalogRef.mem_activeObjects.mpr (.inr ⟨objs, t, hOldRet, hLt, hxIn⟩)
              exact hTransfer r₀.domain r₀.createdAt o hRf.1 (hRf.2.2 o hReachOld)
      · exact ⟨hRf.1, hRf.2.1, fun o hReach => hTransfer r₀.domain r₀.createdAt o hRf.1 (hRf.2.2 o hReach)⟩
    · rcases List.mem_cons.mp hr with rfl | hrOld
      · refine ⟨Nat.le_refl _, (fun _ h => by cases h), fun o hReach => ?_⟩
        have hReachNew : Reachable g newObjs o := hReach.mono fun x hx => by
          simpa [CatalogRef.activeObjects] using hx
        exact hTransfer domain s.storeNow o (Nat.le_refl _) (hCovNew s.storeNow (Nat.le_refl _) o hReachNew)
      · have hRf := inv.refs_wf r hrOld
        exact ⟨hRf.1, hRf.2.1, fun o hReach => hTransfer r.domain r.createdAt o hRf.1 (hRf.2.2 o hReach)⟩
  · intro rw hrw
    have hWf := inv.refWriters_wf rw hrw
    exact ⟨hWf.1, fun hT => ⟨(hWf.2 hT).1, fun c hc => ((hWf.2 hT).2 c hc).evolve hEv hWf.1⟩⟩

private theorem refs_wf_mark {hash : Hash} {authScheme : Authz.Scheme} {tm : CatalogTiming}
    {packDomain : ι → Domains.Domain} {g : Graph α} {variantObjects : Provenance.Variant → List α}
    {s : CatalogState ι α} (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {taken : Nat} {mk : CatalogMark ι α} (hTakenLe : taken ≤ s.storeNow)
    (hComp : CatalogCompleteAt tm g s taken mk) :
    ∀ r ∈ s.refs, r.createdAt ≤ s.storeNow ∧ (∀ e ∈ r.retired, e.2 ≤ s.storeNow) ∧
      ∀ o, Reachable g (r.activeObjects tm s.storeNow) o →
        RefCovered tm packDomain g s.packs s.refs (some mk) r.domain s.storeNow r.createdAt o := by
  obtain ⟨hMkTaken, hMarkR, _, _⟩ := hComp
  intro r hr
  have hRf := inv.refs_wf r hr
  refine ⟨hRf.1, hRf.2.1, fun o hReach => ?_⟩
  obtain ⟨p, hp, hMay, ho, hCov⟩ := hRf.2.2 o hReach
  refine ⟨p, hp, hMay, ho, fun time ht => ⟨(hCov time ht).1, fun mk' hmk' hLate => ?_⟩⟩
  cases hmk'
  by_cases hListed : r.createdAt + tm.listLag < s.storeNow
  · exact hMarkR r hr hListed o hReach
  · rcases (hCov time ht).1 s.storeNow (Nat.le_refl _) (by omega) with hEarly | hProt
    · omega
    · obtain ⟨y, hy, _, hyList, hyReach⟩ := hProt
      exact hMarkR y hy hyList o hyReach

private theorem not_and3_beq_true {α β γ : Type} [BEq α] [LawfulBEq α] [BEq β] [LawfulBEq β]
    [BEq γ] [LawfulBEq γ] {a₁ a₂ : α} {b₁ b₂ : β} {c₁ c₂ : γ}
    (h : a₁ ≠ a₂ ∨ b₁ ≠ b₂ ∨ c₁ ≠ c₂) :
    (!(a₁ == a₂ && b₁ == b₂ && c₁ == c₂)) = true := by
  rcases h with hA | hB | hC
  · simp [beq_false_of_ne hA]
  · simp [beq_false_of_ne hB]
  · simp [beq_false_of_ne hC]

private theorem filter_other_domain (ms : List (StoredManifest ι α))
    {domain x : Domains.Domain} (compactorEpoch seq : Nat) (hNe : x ≠ domain) :
    (ms.filter fun m =>
      !(m.manifest.domain == domain && m.manifest.compactorEpoch == compactorEpoch &&
        m.manifest.seq == seq)).filter
      (fun m => m.manifest.domain == x) =
    ms.filter (fun m => m.manifest.domain == x) := by
  rw [List.filter_filter]
  congr 1
  funext m
  by_cases hX : m.manifest.domain = x
  · simp [hX, hNe]
  · simp [beq_false_of_ne hX]

/-- **Policy-Parametric Inductive Preservation Theorem (`CatalogInv.step_with`):**
Under `CatalogTiming.Valid`, EVERY allowed `CatalogEvent` under ANY eviction
predicate `evictable` (including `Evictable tm s` and generalized
`EvictableWith pol touches s _ candidates`) preserves `CatalogInv`! -/
theorem CatalogInv.step_with [DecidableEq ι] {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    {evictable : Domains.Domain → Provenance.Variant → Prop} {e : CatalogEvent ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    (hAllow : CatalogAllowedWith evictable hash authScheme tm packDomain g variantObjects s e) :
    CatalogInv hash authScheme tm packDomain g variantObjects (catalogApply tm s e) := by
  have hGraceW := valid.grace_exceeds_writer
  have hGraceR := valid.grace_exceeds_reader
  cases e with
  | putRef ref =>
    obtain ⟨_, hRes⟩ := hAllow
    have hBoth := refs_wf_replace valid inv (domain := ref.domain) (name := ref.name)
      (newObjs := ref.objects) fun _ _ o hReach => RefCovered_of_resolvable (hRes o hReach)
    exact {
      packs_time := inv.packs_time
      refs_wf := hBoth.1
      refWriters_wf := hBoth.2
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := inv.writers_wf
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
  | deleteRef domain name =>
    let refs' := s.refs.map fun r =>
      if r.domain == domain && r.name == name then r.replace [] s.storeNow else r
    have hEv : RefEvolves s.storeNow s.refs refs' :=
      RefEvolves_deleteRef s.refs domain name s.storeNow
    have hTransfer : ∀ d created o, created ≤ s.storeNow →
        RefCovered tm packDomain g s.packs s.refs s.mark d s.storeNow created o →
        RefCovered tm packDomain g s.packs refs' s.mark d s.storeNow created o :=
      fun d created o hCr hCov =>
        hCov.transfer (RefEases.refl _) (Nat.le_refl _) hCr
          (fun at_ _ hHi hProt => hProt.evolve hEv (by omega)) (fun _ h => h)
    refine {
      packs_time := inv.packs_time
      refs_wf := ?_
      refWriters_wf := ?_
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := inv.writers_wf
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
    · intro r hr
      obtain ⟨r₀, hr₀, rfl⟩ := List.mem_map.mp hr
      have hRf := inv.refs_wf r₀ hr₀
      split
      · refine ⟨hRf.1, fun e he => ?_, fun o hReach => ?_⟩
        · rcases List.mem_cons.mp he with rfl | heOld
          · exact Nat.le_refl _
          · exact hRf.2.1 e heOld
        · obtain ⟨x, hxAct, hxO⟩ := hReach.exists_root
          rw [CatalogRef.mem_activeObjects] at hxAct
          rcases hxAct with hNil | ⟨objs, t, hMemRet, hLt, hxIn⟩
          · cases hNil
          · rcases List.mem_cons.mp hMemRet with hEq | hOldRet
            · cases hEq
              have hReachOld : Reachable g (r₀.activeObjects tm s.storeNow) o :=
                hxO.mono fun y hy => by
                  have hyEq : y = x := List.mem_singleton.mp hy
                  subst hyEq; exact CatalogRef.mem_activeObjects.mpr (.inl hxIn)
              exact hTransfer r₀.domain r₀.createdAt o hRf.1 (hRf.2.2 o hReachOld)
            · have hReachOld : Reachable g (r₀.activeObjects tm s.storeNow) o :=
                hxO.mono fun y hy => by
                  have hyEq : y = x := List.mem_singleton.mp hy
                  subst hyEq; exact CatalogRef.mem_activeObjects.mpr (.inr ⟨objs, t, hOldRet, hLt, hxIn⟩)
              exact hTransfer r₀.domain r₀.createdAt o hRf.1 (hRf.2.2 o hReachOld)
      · exact ⟨hRf.1, hRf.2.1, fun o hReach => hTransfer r₀.domain r₀.createdAt o hRf.1 (hRf.2.2 o hReach)⟩
    · intro rw hrw
      have hWf := inv.refWriters_wf rw hrw
      exact ⟨hWf.1, fun hT => ⟨(hWf.2 hT).1, fun c hc => ((hWf.2 hT).2 c hc).evolve hEv hWf.1⟩⟩
  | refWriterHas id domain c =>
    obtain ⟨⟨p₀, hp₀, hMay₀, hNone₀, hc₀⟩, hDomMatch⟩ := hAllow
    refine {
      packs_time := inv.packs_time
      refs_wf := inv.refs_wf
      refWriters_wf := ?_
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := inv.writers_wf
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
    intro rw hrw
    dsimp only [catalogApply, upsertRefWriterKnown] at hrw
    split at hrw
    · obtain ⟨rw₀, hrw₀, rfl⟩ := List.mem_map.mp hrw
      have hWf := inv.refWriters_wf rw₀ hrw₀
      by_cases hCond : (rw₀.id == id && decide (s.storeNow ≤ rw₀.first + tm.writerTtl)) = true
      · simp only [hCond, ite_true]
        simp only [Bool.and_eq_true, beq_iff_eq] at hCond
        have hD := hDomMatch rw₀ hrw₀ hCond.1
        refine ⟨hWf.1, fun hT => ⟨fun o ho => ?_, (hWf.2 hT).2⟩⟩
        rcases List.mem_cons.mp ho with rfl | hoOld
        · exact ⟨p₀, hp₀, hD ▸ hMay₀, hc₀, fun t ht => by rw [hNone₀] at ht; cases ht⟩
        · exact (hWf.2 hT).1 o hoOld
      · simp only [Bool.not_eq_true] at hCond
        simp only [hCond]; exact hWf
    · rcases List.mem_cons.mp hrw with rfl | hrwOld
      · refine ⟨Nat.le_refl _, fun _ => ⟨fun o ho => ?_, fun _ hc => nomatch hc⟩⟩
        have hEq : o = c := List.mem_singleton.mp ho
        subst hEq
        exact ⟨p₀, hp₀, hMay₀, hc₀, fun t ht => by rw [hNone₀] at ht; cases ht⟩
      · exact inv.refWriters_wf rw hrwOld
  | refWriterRead id domain refName c =>
    obtain ⟨⟨r₀, hr₀, hMay₀, _, hc₀⟩, hDomMatch⟩ := hAllow
    have hAnc : ∀ first, RefAnchored g s.refs domain first c :=
      fun _ => ⟨r₀, hr₀, hMay₀, c, .root List.mem_cons_self, .inl hc₀⟩
    refine {
      packs_time := inv.packs_time
      refs_wf := inv.refs_wf
      refWriters_wf := ?_
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := inv.writers_wf
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
    intro rw hrw
    dsimp only [catalogApply, upsertRefWriterSeen] at hrw
    split at hrw
    · obtain ⟨rw₀, hrw₀, rfl⟩ := List.mem_map.mp hrw
      have hWf := inv.refWriters_wf rw₀ hrw₀
      by_cases hCond : (rw₀.id == id && decide (s.storeNow ≤ rw₀.first + tm.writerTtl)) = true
      · simp only [hCond, ite_true]
        simp only [Bool.and_eq_true, beq_iff_eq] at hCond
        have hD := hDomMatch rw₀ hrw₀ hCond.1
        refine ⟨hWf.1, fun hT => ⟨(hWf.2 hT).1, fun x hx => ?_⟩⟩
        rcases List.mem_cons.mp hx with rfl | hxOld
        · exact hD ▸ hAnc rw₀.first
        · exact (hWf.2 hT).2 x hxOld
      · simp only [Bool.not_eq_true] at hCond
        simp only [hCond]; exact hWf
    · rcases List.mem_cons.mp hrw with rfl | hrwOld
      · refine ⟨Nat.le_refl _, fun _ => ⟨(fun _ ho => by cases ho), fun x hx => ?_⟩⟩
        have hEq : x = c := List.mem_singleton.mp hx
        subst hEq
        exact hAnc s.storeNow
      · exact inv.refWriters_wf rw hrwOld
  | refWriterUpload id domain pack =>
    obtain ⟨hNone, hBorn, hPackDom, hFresh, hDomMatch⟩ := hAllow
    have hEase : RefEases s.packs (s.packs ++ [pack]) := RefEases.append s.packs [pack]
    have hPackProm : ∀ first o, o ∈ pack.members →
        RefPromised packDomain (s.packs ++ [pack]) domain first o := by
      intro _ o ho
      refine ⟨pack, List.mem_append_right _ List.mem_cons_self, ?_, ho,
        fun t ht => by rw [hNone] at ht; cases ht⟩
      rw [hPackDom]; unfold Domains.mayReference; simp
    refine {
      packs_time := ?_
      refs_wf := refs_wf_ease inv hEase
      refWriters_wf := ?_
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := fun m hm hLive o hReach => by
        obtain ⟨p, hp, hMay, ho, hProt⟩ := inv.manifest_protected m hm hLive o hReach
        exact ⟨p, List.mem_append_left _ hp, hMay, ho, hProt⟩
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := fun w hw o hReach => by
        obtain ⟨p, hp, hMay, ho, hProt⟩ := inv.wal_protected w hw o hReach
        exact ⟨p, List.mem_append_left _ hp, hMay, ho, hProt⟩
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := ?_
      writers_wf := fun wr hwr => by
        have hWf := inv.writers_wf wr hwr
        refine ⟨hWf.1, hWf.2.1, hWf.2.2.1, fun hT => ⟨(hWf.2.2.2 hT).1, fun o ho => ?_⟩⟩
        obtain ⟨p, hp, hMay, hMem, hProt⟩ := (hWf.2.2.2 hT).2 o ho
        exact ⟨p, List.mem_append_left _ hp, hMay, hMem, hProt⟩
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
    · intro p hp
      rcases List.mem_append.mp hp with hpOld | hpNew
      · exact inv.packs_time p hpOld
      · have hEq : p = pack := List.mem_singleton.mp hpNew
        subst hEq
        exact ⟨Nat.le_of_eq hBorn, fun t ht => by rw [hNone] at ht; cases ht⟩
    · intro rw hrw
      dsimp only [catalogApply, upsertRefWriterKnown] at hrw
      split at hrw
      · obtain ⟨rw₀, hrw₀, rfl⟩ := List.mem_map.mp hrw
        have hWf := inv.refWriters_wf rw₀ hrw₀
        by_cases hCond : (rw₀.id == id && decide (s.storeNow ≤ rw₀.first + tm.writerTtl)) = true
        · simp only [hCond, ite_true]
          simp only [Bool.and_eq_true, beq_iff_eq] at hCond
          have hD := hDomMatch rw₀ hrw₀ hCond.1
          refine ⟨hWf.1, fun hT => ⟨fun o ho => ?_, (hWf.2 hT).2⟩⟩
          rcases List.mem_append.mp ho with hoNew | hoOld
          · exact hD ▸ hPackProm rw₀.first o hoNew
          · exact ((hWf.2 hT).1 o hoOld).ease hEase
        · simp only [Bool.not_eq_true] at hCond
          simp only [hCond]
          exact ⟨hWf.1, fun hT => ⟨fun o ho => ((hWf.2 hT).1 o ho).ease hEase, (hWf.2 hT).2⟩⟩
      · rcases List.mem_cons.mp hrw with rfl | hrwOld
        · exact ⟨Nat.le_refl _, fun _ => ⟨fun o ho => hPackProm s.storeNow o ho, fun _ hc => nomatch hc⟩⟩
        · have hWf := inv.refWriters_wf rw hrwOld
          exact ⟨hWf.1, fun hT => ⟨fun o ho => ((hWf.2 hT).1 o ho).ease hEase, (hWf.2 hT).2⟩⟩
    · intro wal hwal dn hdn
      obtain ⟨⟨pOld, hpOld, hEqOld⟩, hBornOld⟩ := inv.wal_packs_wf wal hwal dn hdn
      refine ⟨⟨pOld, List.mem_append_left _ hpOld, hEqOld⟩, fun p hp hEq => ?_⟩
      rcases List.mem_append.mp hp with hpInOld | hpNew
      · exact hBornOld p hpInOld hEq
      · have hEqP : p = pack := List.mem_singleton.mp hpNew
        subst hEqP
        have hNe := hFresh pOld hpOld
        rw [hEqOld, ← hEq] at hNe
        exact absurd rfl hNe
  | refCommit id domain refName objs =>
    obtain ⟨rw, hrw, _, hRwDom, hTtl, hCover⟩ := hAllow
    have hRwWf := inv.refWriters_wf rw hrw
    have hMarkPast : ∀ mk, s.mark = some mk → mk.taken ≤ s.storeNow :=
      fun mk hmk => (inv.mark_wf mk hmk).1
    have hBoth := refs_wf_replace valid inv (domain := domain) (name := refName) (newObjs := objs)
      fun created hCr o hReach => by
        rcases hCover o hReach with hKnown | ⟨c, hcSeen, hReachC⟩
        · exact (hRwDom ▸ (hRwWf.2 hTtl).1 o hKnown).covered valid hMarkPast hCr hTtl
        · exact (hRwDom ▸ (hRwWf.2 hTtl).2 c hcSeen).covered valid
            (fun y hy => (inv.refs_wf y hy).2.2) hReachC hCr hTtl
    exact {
      packs_time := inv.packs_time
      refs_wf := hBoth.1
      refWriters_wf := fun rw' hrw' => hBoth.2 rw' (List.mem_filter.mp hrw').1
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := inv.writers_wf
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
  | refWriterAbandon id =>
    exact {
      packs_time := inv.packs_time
      refs_wf := inv.refs_wf
      refWriters_wf := fun rw hrw => inv.refWriters_wf rw (List.mem_filter.mp hrw).1
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := inv.writers_wf
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
  | writerStart domain writerId tokenId baseL1Epoch =>
    obtain ⟨hBase, hFresh⟩ := hAllow
    have hBaseLe : baseL1Epoch ≤ s.latestSeq domain := by
      rcases hBase with ⟨rfl, _⟩ | ⟨m₀, hm₀Acc, hSeq₀⟩
      · exact Nat.zero_le _
      · obtain ⟨hm₀, hDom₀, hEp₀⟩ := inv.mem_acceptedIn_iff.mp hm₀Acc
        have hWf := (inv.manifests_wf m₀ hm₀).2.2 (by rw [hDom₀]; exact hEp₀)
        rw [hDom₀, hSeq₀] at hWf
        exact hWf.2
    have hBasePin : baseL1Epoch = 0 ∨
        ∃ m ∈ s.manifests, m.manifest.domain = domain ∧ m.manifest.seq = baseL1Epoch ∧
          ∀ m' ∈ acceptedManifestsIn s domain,
            m.manifest.compactorEpoch < m'.manifest.compactorEpoch →
            baseL1Epoch < m'.manifest.seq := by
      rcases hBase with ⟨hZero, _⟩ | ⟨m₀, hm₀Acc, hSeq₀⟩
      · exact .inl hZero
      · obtain ⟨hm₀, hDom₀, hEp₀⟩ := inv.mem_acceptedIn_iff.mp hm₀Acc
        refine .inr ⟨m₀, hm₀, hDom₀, hSeq₀, fun m' hm' hEpLt => ?_⟩
        obtain ⟨_, _, hEp'⟩ := inv.mem_acceptedIn_iff.mp hm'
        omega
    refine {
      packs_time := inv.packs_time
      refs_wf := inv.refs_wf
      refWriters_wf := inv.refWriters_wf
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := ?_
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
    intro w hw
    rcases List.mem_cons.mp hw with rfl | hwOld
    · exact ⟨Nat.le_refl _, hBaseLe, hFresh, fun _ => ⟨hBasePin, fun _ ho => nomatch ho⟩⟩
    · exact inv.writers_wf w hwOld
  | writerDedup domain writerId obj =>
    obtain ⟨p₀, hp₀, hMay₀, hTomb₀, ho₀⟩ := hAllow
    refine {
      packs_time := inv.packs_time
      refs_wf := inv.refs_wf
      refWriters_wf := inv.refWriters_wf
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := ?_
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
    intro w hw
    obtain ⟨w₀, hw₀, rfl⟩ := List.mem_map.mp hw
    have hWf := inv.writers_wf w₀ hw₀
    by_cases hCond :
        (w₀.domain == domain && w₀.writerId == writerId &&
          decide (s.storeNow ≤ w₀.startedAt + tm.writerTtl)) = true
    · simp only [hCond, ite_true]
      simp only [Bool.and_eq_true, beq_iff_eq] at hCond
      have hDomEq : w₀.domain = domain := hCond.1.1
      refine ⟨hWf.1, hWf.2.1, hWf.2.2.1, fun hTtl => ⟨(hWf.2.2.2 hTtl).1, fun o ho => ?_⟩⟩
      rcases List.mem_cons.mp ho with rfl | hoOld
      · exact ⟨p₀, hp₀, hDomEq ▸ hMay₀, ho₀, .inl hTomb₀⟩
      · exact (hWf.2.2.2 hTtl).2 o hoOld
    · simp only [Bool.not_eq_true] at hCond
      simp only [hCond]
      exact hWf
  | writerAppendWal domain writerId seg newDeltaPacks contentIds variants =>
    obtain ⟨hFind, _hWalSeqFresh, hVarObj, hRootWf, hTokExp, hVarTok, _hDeltaNodup, hNewPacks⟩ := hAllow
    cases hEqFind : s.writers.find? fun w => w.domain == domain && w.writerId == writerId with
    | none => rw [hEqFind] at hFind; exact False.elim hFind
    | some w =>
      rw [hEqFind] at hFind
      obtain ⟨hTtl, _hBaseEq, hContent⟩ := hFind
      have hwMem : w ∈ s.writers := List.mem_of_find?_eq_some hEqFind
      have hwPred := List.find?_some hEqFind
      simp only [Bool.and_eq_true, beq_iff_eq] at hwPred
      have hwDom : w.domain = domain := hwPred.1
      have hwWf := inv.writers_wf w hwMem
      have hEase : RefEases s.packs (s.packs ++ newDeltaPacks.map Prod.fst) :=
        RefEases.append s.packs (newDeltaPacks.map Prod.fst)
      have hOldLiveOfNewLive : ∀ m ∈ acceptedManifests s,
          ManifestLive tm (catalogApply tm s
            (.writerAppendWal domain writerId seg newDeltaPacks contentIds variants)) m →
          ManifestLive tm s m := by
        intro m hm hLive
        simp only [catalogApply, hEqFind, ManifestLive, acceptedManifests, acceptedManifestsIn,
          maxEpochIn] at hLive ⊢
        refine ⟨hm, ?_⟩
        rcases hLive.2 with hAll | ⟨wal, hwal, hDomW, hEpoch⟩
        · exact .inl hAll
        · rcases List.mem_cons.mp hwal with rfl | hwalOld
          · refine .inl fun m' hm' hLt => ?_
            dsimp only at hDomW hEpoch
            rw [← hDomW, ← hwDom] at hm'
            have hStart := hwWf.2.2.1 m' hm' (by omega)
            omega
          · exact .inr ⟨wal, hwalOld, hDomW, hEpoch⟩
      simp only [catalogApply, hEqFind]
      refine {
        packs_time := ?_
        refs_wf := refs_wf_ease inv hEase
        refWriters_wf := refWriters_wf_ease inv hEase
        latest_present := inv.latest_present
        manifests_unique_key := inv.manifests_unique_key
        manifests_wf := inv.manifests_wf
        manifests_order := inv.manifests_order
        manifest_protected := ?_
        manifest_variants_covered := fun m hm hLive =>
          inv.manifest_variants_covered m hm (hOldLiveOfNewLive m hm (by simpa [catalogApply, hEqFind] using hLive))
        wals_wf := ?_
        wal_protected := ?_
        wal_variants_covered := ?_
        wal_tokens_wf := ?_
        wal_packs_wf := ?_
        writers_wf := ?_
        readers_wf := inv.readers_wf
        recalls_wf := inv.recalls_wf
        mark_wf := ?_
        probes_wf := inv.probes_wf
        markStarted_le := inv.markStarted_le }
      · intro p hp
        rcases List.mem_append.mp hp with hpOld | hpNew
        · exact inv.packs_time p hpOld
        · obtain ⟨pn, hpn, rfl⟩ := List.mem_map.mp hpNew
          obtain ⟨hNone, hBorn, _, _, _⟩ := hNewPacks pn hpn
          exact ⟨Nat.le_of_eq hBorn, fun t ht => by rw [hNone] at ht; cases ht⟩
      · intro m hm hLive o hReach
        have hLiveOld := hOldLiveOfNewLive m hm (by simpa [catalogApply, hEqFind] using hLive)
        obtain ⟨p, hp, hMay, ho, hProt⟩ := inv.manifest_protected m hm hLiveOld o hReach
        exact ⟨p, List.mem_append_left _ hp, hMay, ho, hProt⟩
      · intro wal hwal
        rcases List.mem_cons.mp hwal with rfl | hwalOld
        · dsimp only
          rw [← hwDom]
          exact ⟨hwWf.1, hTtl, Nat.le_refl _, hwWf.2.1, hwWf.2.2.1, (hwWf.2.2.2 hTtl).1⟩
        · exact inv.wals_wf wal hwalOld
      · intro wal hwal o hReach
        rcases List.mem_cons.mp hwal with rfl | hwalOld
        · dsimp only
          rcases hContent o hReach with hDedup | ⟨p, hp, hMay, hNone, ho⟩
          · obtain ⟨p, hp, hMay, ho, hProt⟩ := (hwWf.2.2.2 hTtl).2 o hDedup
            exact ⟨p, List.mem_append_left _ hp, hwDom ▸ hMay, ho, hProt⟩
          · exact ⟨p, hp, hMay, ho, .inl hNone⟩
        · obtain ⟨p, hp, hMay, ho, hProt⟩ := inv.wal_protected wal hwalOld o hReach
          exact ⟨p, List.mem_append_left _ hp, hMay, ho, hProt⟩
      · intro wal hwal
        rcases List.mem_cons.mp hwal with rfl | hwalOld
        · exact hVarObj
        · exact inv.wal_variants_covered wal hwalOld
      · intro wal hwal
        rcases List.mem_cons.mp hwal with rfl | hwalOld
        · exact ⟨hRootWf, hTokExp, hVarTok⟩
        · exact inv.wal_tokens_wf wal hwalOld
      · intro wal hwal dn hdn
        rcases List.mem_cons.mp hwal with rfl | hwalOld
        · obtain ⟨qn, hqn, rfl⟩ := List.mem_map.mp hdn
          refine ⟨⟨qn.1, List.mem_append_right _ (List.mem_map.mpr ⟨qn, hqn, rfl⟩), rfl⟩,
            fun p hp hEq => ?_⟩
          rcases List.mem_append.mp hp with hpOld | hpNew
          · exact absurd hEq ((hNewPacks qn hqn).2.2.2.2 p hpOld)
          · obtain ⟨pn, hpn, rfl⟩ := List.mem_map.mp hpNew
            exact (hNewPacks pn hpn).2.1
        · obtain ⟨⟨pOld, hpOld, hEqOld⟩, hBornOld⟩ := inv.wal_packs_wf wal hwalOld dn hdn
          refine ⟨⟨pOld, List.mem_append_left _ hpOld, hEqOld⟩, fun p hp hEq => ?_⟩
          rcases List.mem_append.mp hp with hpInOld | hpNew
          · exact hBornOld p hpInOld hEq
          · obtain ⟨pn, hpn, rfl⟩ := List.mem_map.mp hpNew
            have hNe := (hNewPacks pn hpn).2.2.2.2 pOld hpOld
            rw [hEqOld, ← hEq] at hNe
            exact absurd rfl hNe
      · intro wr hwr
        have hWf := inv.writers_wf wr hwr
        refine ⟨hWf.1, hWf.2.1, hWf.2.2.1, fun hT => ⟨(hWf.2.2.2 hT).1, fun o ho => ?_⟩⟩
        obtain ⟨p, hp, hMay, hMem, hProt⟩ := (hWf.2.2.2 hT).2 o ho
        exact ⟨p, List.mem_append_left _ hp, hMay, hMem, hProt⟩
      · intro mk hmk
        obtain ⟨hTaken, hMarkM, hMarkW⟩ := inv.mark_wf mk hmk
        refine ⟨hTaken, ?_, ?_⟩
        · intro m hm hOld hLive
          have hLiveOld := hOldLiveOfNewLive m hm (by simpa [catalogApply, hEqFind] using hLive)
          exact hMarkM m hm hOld hLiveOld
        · intro wal hwal hOld
          rcases List.mem_cons.mp hwal with rfl | hwalOld
          · dsimp only at hOld; omega
          · exact hMarkW wal hwalOld hOld
  | writerFinish domain writerId =>
    exact {
      packs_time := inv.packs_time
      refs_wf := inv.refs_wf
      refWriters_wf := inv.refWriters_wf
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := fun w hw => inv.writers_wf w (List.mem_filter.mp hw).1
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
  | readerLoad domain manifestSeq =>
    obtain ⟨⟨m₀, hm₀Acc, hSeq₀⟩, hFresh₀⟩ := hAllow
    obtain ⟨hm₀, hDom₀, hEp₀⟩ := inv.mem_acceptedIn_iff.mp hm₀Acc
    have hSeqLe : manifestSeq ≤ s.latestSeq domain := by
      have hWf := (inv.manifests_wf m₀ hm₀).2.2 (by rw [hDom₀]; exact hEp₀)
      rw [hDom₀, hSeq₀] at hWf
      exact hWf.2
    refine {
      packs_time := inv.packs_time
      refs_wf := inv.refs_wf
      refWriters_wf := inv.refWriters_wf
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := inv.writers_wf
      readers_wf := ?_
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
    intro r hr
    rcases List.mem_cons.mp hr with rfl | hrOld
    · have hPosDom : 0 < s.latestSeq domain := by
        have hWf := (inv.manifests_wf m₀ hm₀).2.2 (by rw [hDom₀]; exact hEp₀)
        rw [hDom₀] at hWf; omega
      have hMaxEq : maxEpochIn s domain = s.compactorEpoch domain := inv.maxEpochIn_eq hPosDom
      exact ⟨Nat.le_refl _, hSeqLe, fun _ =>
        ⟨m₀, hm₀, hDom₀, hEp₀.trans hMaxEq.symm, hSeq₀, hFresh₀,
          fun m' hm' hEpLt => by
            dsimp only at hm' ⊢
            obtain ⟨_, _, hEp'⟩ := inv.mem_acceptedIn_iff.mp hm'
            omega,
          fun _ _ _ => hEp₀⟩⟩
    · exact inv.readers_wf r hrOld
  | compact newPacks newM =>
    obtain ⟨hSeqGt, hSeqFresh, hEpMono, hCreated, _hRecRoot, hVarObj, hAcceptPrev, _hWalCov, hNewPacks, hNewRes⟩ := hAllow
    have hEase : RefEases s.packs (s.packs ++ newPacks) := RefEases.append s.packs newPacks
    have hNewMaxEpochD : maxEpochIn (catalogApply tm s (.compact newPacks newM)) newM.manifest.domain =
        newM.manifest.compactorEpoch := by
      have hLe : maxEpochIn (catalogApply tm s (.compact newPacks newM)) newM.manifest.domain ≤
          newM.manifest.compactorEpoch :=
        maxCompactorEpoch_le_of_all fun m hm => by
          obtain ⟨sm, hsm, rfl⟩ := List.mem_map.mp hm
          obtain ⟨hsmIn, hDomEq⟩ := List.mem_filter.mp hsm
          have hEqD : sm.manifest.domain = newM.manifest.domain := beq_iff_eq.mp hDomEq
          rcases List.mem_cons.mp hsmIn with rfl | hsmOld
          · exact Nat.le_refl _
          · have hWf := (inv.manifests_wf sm hsmOld).1
            rw [hEqD] at hWf
            exact Nat.le_trans hWf hEpMono
      have hGe : newM.manifest.compactorEpoch ≤
          maxEpochIn (catalogApply tm s (.compact newPacks newM)) newM.manifest.domain :=
        le_maxCompactorEpoch_of_mem (List.mem_map.mpr
          ⟨newM, List.mem_filter.mpr ⟨List.mem_cons_self, beq_iff_eq.mpr rfl⟩, rfl⟩)
      omega
    have hNewMaxEpochOther : ∀ x, x ≠ newM.manifest.domain →
        maxEpochIn (catalogApply tm s (.compact newPacks newM)) x = maxEpochIn s x := fun x hNe =>
      maxEpochIn_cons_other (fun hEq => hNe hEq.symm)
    have hNewAccInIff : ∀ x m,
        m ∈ acceptedManifestsIn (catalogApply tm s (.compact newPacks newM)) x ↔
        (if x = newM.manifest.domain then
           m = newM ∨ (m ∈ acceptedManifestsIn s newM.manifest.domain ∧
             m.manifest.compactorEpoch = newM.manifest.compactorEpoch)
         else m ∈ acceptedManifestsIn s x) := by
      intro x m
      by_cases hX : x = newM.manifest.domain
      · subst hX
        simp only [↓reduceIte]
        constructor
        · intro hm
          unfold acceptedManifestsIn at hm
          rw [hNewMaxEpochD] at hm
          simp only [catalogApply, List.mem_filter, List.mem_cons, Bool.and_eq_true, beq_iff_eq] at hm
          rcases hm with ⟨rfl | hmOld, hDom, hEp⟩
          · exact .inl rfl
          · have hWf := (inv.manifests_wf m hmOld).1
            rw [hDom] at hWf
            have hEpOld : m.manifest.compactorEpoch = s.compactorEpoch newM.manifest.domain := by omega
            exact .inr ⟨inv.mem_acceptedIn_iff.mpr ⟨hmOld, hDom, hEpOld⟩, hEp⟩
        · rintro (rfl | ⟨hmAcc, hEp⟩)
          · unfold acceptedManifestsIn
            rw [hNewMaxEpochD]
            simp [catalogApply]
          · obtain ⟨hmOld, hDom, _⟩ := inv.mem_acceptedIn_iff.mp hmAcc
            unfold acceptedManifestsIn
            rw [hNewMaxEpochD]
            simp only [catalogApply, List.mem_filter, List.mem_cons, Bool.and_eq_true, beq_iff_eq]
            exact ⟨.inr hmOld, hDom, hEp⟩
      · simp only [hX, ↓reduceIte]
        unfold acceptedManifestsIn
        rw [hNewMaxEpochOther x hX]
        have hNeB : (newM.manifest.domain == x) = false := beq_false_of_ne (fun h => hX h.symm)
        simp [catalogApply, hNeB]
    have hNewAccIff : ∀ m,
        m ∈ acceptedManifests (catalogApply tm s (.compact newPacks newM)) ↔
        m = newM ∨ (m ∈ acceptedManifests s ∧
          (m.manifest.domain = newM.manifest.domain →
            m.manifest.compactorEpoch = newM.manifest.compactorEpoch)) := by
      intro m
      have h := hNewAccInIff m.manifest.domain m
      rw [mem_acceptedIn_iff_mem_accepted] at h
      simp only [and_true] at h
      by_cases hDom : m.manifest.domain = newM.manifest.domain
      · simp only [hDom, ↓reduceIte] at h
        rw [h]
        constructor
        · rintro (rfl | ⟨hmIn, hEp⟩)
          · exact .inl rfl
          · exact .inr ⟨(mem_acceptedIn_iff_mem_accepted.mp hmIn).1, fun _ => hEp⟩
        · rintro (rfl | ⟨hmAcc, hEp⟩)
          · exact .inl rfl
          · exact .inr ⟨mem_acceptedIn_iff_mem_accepted.mpr ⟨hmAcc, hDom⟩, hEp hDom⟩
      · simp only [hDom, ↓reduceIte, mem_acceptedIn_iff_mem_accepted, and_true] at h
        rw [h]
        constructor
        · intro hmAcc; exact .inr ⟨hmAcc, fun hEq => absurd hEq hDom⟩
        · rintro (rfl | ⟨hmAcc, _⟩)
          · exact absurd rfl hDom
          · exact hmAcc
    have hOldAccSub : ∀ m ∈ acceptedManifests (catalogApply tm s (.compact newPacks newM)),
        m ≠ newM → m ∈ acceptedManifests s := fun m hm hNe => by
      rcases (hNewAccIff m).mp hm with rfl | ⟨hmAcc, _⟩
      · exact absurd rfl hNe
      · exact hmAcc
    have hPrevBridge : ∀ m₀ ∈ s.manifests, m₀.manifest.domain = newM.manifest.domain →
        m₀.manifest.seq = s.latestSeq newM.manifest.domain →
        m₀.manifest.compactorEpoch = s.compactorEpoch newM.manifest.domain →
        ∀ w, (m₀.manifest.watermarkOf w).seq ≤ (newM.manifest.watermarkOf w).seq := by
      intro m₀ hm₀ hDom₀ hLat hEp₀
      have hm₀Acc : m₀ ∈ acceptedManifestsIn s newM.manifest.domain :=
        inv.mem_acceptedIn_iff.mpr ⟨hm₀, hDom₀, hEp₀⟩
      cases hFind : (acceptedManifestsIn s newM.manifest.domain).find?
          (fun m => m.manifest.seq == s.latestSeq newM.manifest.domain) with
      | none =>
        have hBad := List.find?_eq_none.mp hFind m₀ hm₀Acc
        simp [hLat] at hBad
      | some prev =>
        rw [hFind] at hAcceptPrev
        obtain ⟨hPrevMem, hPrevDom, hPrevEp⟩ := inv.mem_acceptedIn_iff.mp (List.mem_of_find?_eq_some hFind)
        have hPrevSeq : prev.manifest.seq = s.latestSeq newM.manifest.domain :=
          beq_iff_eq.mp (by simpa using List.find?_some hFind)
        have hEqPrev : m₀ = prev :=
          inv.manifests_unique_key m₀ hm₀ prev hPrevMem (hDom₀.trans hPrevDom.symm)
            (hEp₀.trans hPrevEp.symm) (hLat.trans hPrevSeq.symm)
        subst hEqPrev
        exact fun w => acceptManifest_watermark_mono hAcceptPrev.1 w
    have hOldLiveOfNewLive : ∀ m ∈ acceptedManifests (catalogApply tm s (.compact newPacks newM)),
        m ≠ newM → ManifestLive tm (catalogApply tm s (.compact newPacks newM)) m →
        ManifestLive tm s m := by
      intro m hm hNe hLive
      have hmAcc := hOldAccSub m hm hNe
      refine ⟨hmAcc, ?_⟩
      rcases hLive.2 with hAll | hWal
      · refine .inl fun m' hm' hLt => hAll m' ?_ hLt
        rw [hNewAccInIff m.manifest.domain m']
        by_cases hDom : m.manifest.domain = newM.manifest.domain
        · simp only [hDom, ↓reduceIte]
          have hSameEp : s.compactorEpoch newM.manifest.domain = newM.manifest.compactorEpoch := by
            rcases (hNewAccIff m).mp hm with rfl | ⟨hmOldAcc, hEpFn⟩
            · exact absurd rfl hNe
            · have hEpM := (inv.mem_accepted_iff.mp hmOldAcc).2
              rw [hDom] at hEpM
              exact hEpM.symm.trans (hEpFn hDom)
          rw [hDom] at hm'
          exact .inr ⟨hm', (inv.mem_acceptedIn_iff.mp hm').2.2.trans hSameEp⟩
        · simp only [hDom, ↓reduceIte]; exact hm'
      · exact .inr hWal
    refine {
      packs_time := ?_
      refs_wf := refs_wf_ease inv hEase
      refWriters_wf := refWriters_wf_ease inv hEase
      latest_present := ?_
      manifests_unique_key := ?_
      manifests_wf := ?_
      manifests_order := ?_
      manifest_protected := ?_
      manifest_variants_covered := ?_
      wals_wf := ?_
      wal_protected := fun wal hwal o hReach => by
        obtain ⟨p, hp, hMay, ho, hProt⟩ := inv.wal_protected wal hwal o hReach
        exact ⟨p, List.mem_append_left _ hp, hMay, ho, hProt⟩
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := ?_
      writers_wf := ?_
      readers_wf := ?_
      recalls_wf := inv.recalls_wf
      mark_wf := ?_
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
    · intro p hp
      rcases List.mem_append.mp hp with hpOld | hpNew
      · exact inv.packs_time p hpOld
      · obtain ⟨hNone, hBorn, _, _⟩ := hNewPacks p hpNew
        exact ⟨Nat.le_of_eq hBorn, fun t ht => by rw [hNone] at ht; cases ht⟩
    · intro x
      dsimp only [catalogApply]
      by_cases hX : x = newM.manifest.domain
      · subst hX
        simp only [beq_self_eq_true, ↓reduceIte]
        exact .inr ⟨by omega, newM, List.mem_cons_self, rfl, rfl, rfl⟩
      · have hB : (x == newM.manifest.domain) = false := beq_false_of_ne hX
        simp only [hB]
        rcases inv.latest_present x with ⟨hZero, hNone⟩ | ⟨hPos, mLat, hmLat, hDomLat, hSeqLat, hEpLat⟩
        · refine .inl ⟨hZero, fun m hm => ?_⟩
          rcases List.mem_cons.mp hm with rfl | hmOld
          · exact fun hEq => hX hEq.symm
          · exact hNone m hmOld
        · exact .inr ⟨hPos, mLat, List.mem_cons_of_mem _ hmLat, hDomLat, hSeqLat, hEpLat⟩
    · intro m₁ hm₁ m₂ hm₂ hDomEq hEpEq hEqSeq
      rcases List.mem_cons.mp hm₁ with rfl | hm₁Old <;>
        rcases List.mem_cons.mp hm₂ with rfl | hm₂Old
      · rfl
      · exact absurd hEqSeq.symm (hSeqFresh m₂ hm₂Old hDomEq.symm hEpEq.symm)
      · exact absurd hEqSeq (hSeqFresh m₁ hm₁Old hDomEq hEpEq)
      · exact inv.manifests_unique_key m₁ hm₁Old m₂ hm₂Old hDomEq hEpEq hEqSeq
    · intro m hm
      dsimp only [catalogApply]
      rcases List.mem_cons.mp hm with rfl | hmOld
      · simp only [beq_self_eq_true, ↓reduceIte]
        exact ⟨Nat.le_refl _, Nat.le_of_eq hCreated, fun _ => ⟨by omega, Nat.le_refl _⟩⟩
      · have hWf := inv.manifests_wf m hmOld
        by_cases hDom : m.manifest.domain = newM.manifest.domain
        · simp only [hDom, beq_self_eq_true, ↓reduceIte]
          rw [hDom] at hWf
          refine ⟨by omega, hWf.2.1, fun hEpEq => ?_⟩
          have hEpOld : m.manifest.compactorEpoch = s.compactorEpoch newM.manifest.domain := by omega
          have hLeOld := hWf.2.2 hEpOld
          omega
        · have hB : (m.manifest.domain == newM.manifest.domain) = false := beq_false_of_ne hDom
          simp only [hB]
          exact hWf
    · intro m₁ hm₁ m₂ hm₂ hDomEq hEp₁ hEp₂ hLt
      dsimp only [catalogApply] at hEp₁ hEp₂
      rcases List.mem_cons.mp hm₁ with rfl | hm₁Old
      · rcases List.mem_cons.mp hm₂ with rfl | hm₂Old
        · omega
        · have hDom₂ : m₂.manifest.domain = m₁.manifest.domain := hDomEq.symm
          simp only [hDom₂, beq_self_eq_true, ↓reduceIte] at hEp₂
          have hWf₂ := inv.manifests_wf m₂ hm₂Old
          rw [hDom₂] at hWf₂
          have hEp₂Old : m₂.manifest.compactorEpoch = s.compactorEpoch m₁.manifest.domain := by omega
          have hLe₂ := (hWf₂.2.2 hEp₂Old).2
          omega
      · rcases List.mem_cons.mp hm₂ with rfl | hm₂Old
        · have hDom₁ : m₁.manifest.domain = m₂.manifest.domain := hDomEq
          simp only [hDom₁, beq_self_eq_true, ↓reduceIte] at hEp₁
          have hWf₁ := inv.manifests_wf m₁ hm₁Old
          rw [hDom₁] at hWf₁
          have hEp₁Old : m₁.manifest.compactorEpoch = s.compactorEpoch m₂.manifest.domain := by omega
          have hLe₁ := (hWf₁.2.2 hEp₁Old).2
          by_cases hLat₁ : m₁.manifest.seq = s.latestSeq m₂.manifest.domain
          · have hBr := hPrevBridge m₁ hm₁Old hDom₁ hLat₁ hEp₁Old
            exact ⟨by omega, hBr⟩
          · rcases inv.latest_present m₂.manifest.domain with
                ⟨hZero, _⟩ | ⟨_, mLat, hmLat, hDomLat, hLatSeq, hLatEp⟩
            · omega
            · have hLtLat : m₁.manifest.seq < mLat.manifest.seq := by omega
              have hOrd := inv.manifests_order m₁ hm₁Old mLat hmLat (hDom₁.trans hDomLat.symm)
                (by rw [hDom₁]; exact hEp₁Old) (by rw [hDomLat]; exact hLatEp) hLtLat
              have hBr := hPrevBridge mLat hmLat hDomLat hLatSeq hLatEp
              exact ⟨by omega, fun w => Nat.le_trans (hOrd.2 w) (hBr w)⟩
        · by_cases hDom₁ : m₁.manifest.domain = newM.manifest.domain
          · have hDom₂ : m₂.manifest.domain = newM.manifest.domain := hDomEq.symm.trans hDom₁
            simp only [hDom₁, hDom₂, beq_self_eq_true, ↓reduceIte] at hEp₁ hEp₂
            have hWf₁ := inv.manifests_wf m₁ hm₁Old
            have hWf₂ := inv.manifests_wf m₂ hm₂Old
            rw [hDom₁] at hWf₁; rw [hDom₂] at hWf₂
            have hEp₁Old : m₁.manifest.compactorEpoch = s.compactorEpoch m₁.manifest.domain := by
              rw [hDom₁]; omega
            have hEp₂Old : m₂.manifest.compactorEpoch = s.compactorEpoch m₂.manifest.domain := by
              rw [hDom₂]; omega
            exact inv.manifests_order m₁ hm₁Old m₂ hm₂Old hDomEq hEp₁Old hEp₂Old hLt
          · have hDom₂ : m₂.manifest.domain ≠ newM.manifest.domain := fun h => hDom₁ (hDomEq.trans h)
            have hB₁ : (m₁.manifest.domain == newM.manifest.domain) = false := beq_false_of_ne hDom₁
            have hB₂ : (m₂.manifest.domain == newM.manifest.domain) = false := beq_false_of_ne hDom₂
            simp only [hB₁, hB₂] at hEp₁ hEp₂
            exact inv.manifests_order m₁ hm₁Old m₂ hm₂Old hDomEq hEp₁ hEp₂ hLt
    · intro m hm hLive o hReach
      by_cases hNew : m = newM
      · subst hNew
        obtain ⟨p, hp, hMay, hNone, ho⟩ := hNewRes o hReach
        exact ⟨p, hp, hMay, ho, .inl hNone⟩
      · have hmOld := hOldAccSub m hm hNew
        have hLiveOld := hOldLiveOfNewLive m hm hNew hLive
        obtain ⟨p, hp, hMay, ho, hProt⟩ := inv.manifest_protected m hmOld hLiveOld o hReach
        exact ⟨p, List.mem_append_left _ hp, hMay, ho, hProt⟩
    · intro m hm hLive
      by_cases hNew : m = newM
      · subst hNew; exact hVarObj
      · exact inv.manifest_variants_covered m (hOldAccSub m hm hNew) (hOldLiveOfNewLive m hm hNew hLive)
    · intro wal hwal
      have hWf := inv.wals_wf wal hwal
      dsimp only [catalogApply] at hNewAccInIff ⊢
      by_cases hDomW : wal.domain = newM.manifest.domain
      · simp only [hDomW, beq_self_eq_true, ↓reduceIte]
        rw [hDomW] at hWf
        refine ⟨hWf.1, hWf.2.1, hWf.2.2.1, by omega, ?_, ?_⟩
        · intro m' hm' hLt
          rw [hNewAccInIff newM.manifest.domain m'] at hm'
          simp only [↓reduceIte] at hm'
          rcases hm' with rfl | ⟨hm'Old, _⟩
          · omega
          · exact hWf.2.2.2.2.1 m' hm'Old hLt
        · rcases hWf.2.2.2.2.2 with hZero | ⟨m, hm, hDomM, hSeqM, hEpLtSeq⟩
          · exact .inl hZero
          · refine .inr ⟨m, List.mem_cons_of_mem _ hm, hDomM, hSeqM, fun m' hm' hEpLt => ?_⟩
            rw [hNewAccInIff newM.manifest.domain m'] at hm'
            simp only [↓reduceIte] at hm'
            rcases hm' with rfl | ⟨hm'Old, _⟩
            · omega
            · exact hEpLtSeq m' hm'Old hEpLt
      · have hB : (wal.domain == newM.manifest.domain) = false := beq_false_of_ne hDomW
        simp only [hB, Bool.false_eq_true, ↓reduceIte]
        refine ⟨hWf.1, hWf.2.1, hWf.2.2.1, hWf.2.2.2.1, ?_, ?_⟩
        · intro m' hm' hLt
          rw [hNewAccInIff wal.domain m'] at hm'
          simp only [hDomW, ↓reduceIte] at hm'
          exact hWf.2.2.2.2.1 m' hm' hLt
        · rcases hWf.2.2.2.2.2 with hZero | ⟨m, hm, hDomM, hSeqM, hEpLtSeq⟩
          · exact .inl hZero
          · refine .inr ⟨m, List.mem_cons_of_mem _ hm, hDomM, hSeqM, fun m' hm' hEpLt => ?_⟩
            rw [hNewAccInIff wal.domain m'] at hm'
            simp only [hDomW, ↓reduceIte] at hm'
            exact hEpLtSeq m' hm' hEpLt
    · intro wal hwal dn hdn
      obtain ⟨⟨pOld, hpOld, hEqOld⟩, hBornOld⟩ := inv.wal_packs_wf wal hwal dn hdn
      refine ⟨⟨pOld, List.mem_append_left _ hpOld, hEqOld⟩, fun p hp hEq => ?_⟩
      rcases List.mem_append.mp hp with hpInOld | hpNew
      · exact hBornOld p hpInOld hEq
      · have hNe := (hNewPacks p hpNew).2.2.2 pOld hpOld
        rw [hEqOld, ← hEq] at hNe
        exact absurd rfl hNe
    · intro wr hwr
      have hWf := inv.writers_wf wr hwr
      dsimp only [catalogApply] at hNewAccInIff ⊢
      by_cases hDomW : wr.domain = newM.manifest.domain
      · simp only [hDomW, beq_self_eq_true, ↓reduceIte]
        rw [hDomW] at hWf
        refine ⟨hWf.1, by omega, ?_, fun hT => ⟨?_, fun o ho => ?_⟩⟩
        · intro m' hm' hLt
          rw [hNewAccInIff newM.manifest.domain m'] at hm'
          simp only [↓reduceIte] at hm'
          rcases hm' with rfl | ⟨hm'Old, _⟩
          · omega
          · exact hWf.2.2.1 m' hm'Old hLt
        · rcases (hWf.2.2.2 hT).1 with hZero | ⟨m, hm, hDomM, hSeqM, hEpLtSeq⟩
          · exact .inl hZero
          · refine .inr ⟨m, List.mem_cons_of_mem _ hm, hDomM, hSeqM, fun m' hm' hEpLt => ?_⟩
            rw [hNewAccInIff newM.manifest.domain m'] at hm'
            simp only [↓reduceIte] at hm'
            rcases hm' with rfl | ⟨hm'Old, _⟩
            · omega
            · exact hEpLtSeq m' hm'Old hEpLt
        · obtain ⟨p, hp, hMay, hMem, hProt⟩ := (hWf.2.2.2 hT).2 o ho
          exact ⟨p, List.mem_append_left _ hp, hMay, hMem, hProt⟩
      · have hB : (wr.domain == newM.manifest.domain) = false := beq_false_of_ne hDomW
        simp only [hB, Bool.false_eq_true, ↓reduceIte]
        refine ⟨hWf.1, hWf.2.1, ?_, fun hT => ⟨?_, fun o ho => ?_⟩⟩
        · intro m' hm' hLt
          rw [hNewAccInIff wr.domain m'] at hm'
          simp only [hDomW, ↓reduceIte] at hm'
          exact hWf.2.2.1 m' hm' hLt
        · rcases (hWf.2.2.2 hT).1 with hZero | ⟨m, hm, hDomM, hSeqM, hEpLtSeq⟩
          · exact .inl hZero
          · refine .inr ⟨m, List.mem_cons_of_mem _ hm, hDomM, hSeqM, fun m' hm' hEpLt => ?_⟩
            rw [hNewAccInIff wr.domain m'] at hm'
            simp only [hDomW, ↓reduceIte] at hm'
            exact hEpLtSeq m' hm' hEpLt
        · obtain ⟨p, hp, hMay, hMem, hProt⟩ := (hWf.2.2.2 hT).2 o ho
          exact ⟨p, List.mem_append_left _ hp, hMay, hMem, hProt⟩
    · intro r hr
      have hWf := inv.readers_wf r hr
      dsimp only [catalogApply] at hNewAccInIff ⊢
      by_cases hDomR : r.domain = newM.manifest.domain
      · simp only [hDomR, beq_self_eq_true, ↓reduceIte]
        rw [hDomR] at hWf
        refine ⟨hWf.1, by omega, fun hT => ?_⟩
        obtain ⟨m₀, hm₀, hDom₀, hEp₀, hSeqEq, hFresh, hEpLtSeq, hEpSafe⟩ := hWf.2.2 hT
        have hm₀Cr : m₀.createdAt ≤ s.storeNow := (inv.manifests_wf m₀ hm₀).2.1
        refine ⟨m₀, List.mem_cons_of_mem _ hm₀, hDom₀, hEp₀, hSeqEq, ?_, ?_, ?_⟩
        · intro m' hm' hLt
          rw [hNewAccInIff newM.manifest.domain m'] at hm'
          simp only [↓reduceIte] at hm'
          rcases hm' with rfl | ⟨hm'Old, _⟩
          · omega
          · exact hFresh m' hm'Old hLt
        · intro m' hm' hEpLt
          rw [hNewAccInIff newM.manifest.domain m'] at hm'
          simp only [↓reduceIte] at hm'
          rcases hm' with rfl | ⟨hm'Old, _⟩
          · exact ⟨by omega, by omega⟩
          · exact hEpLtSeq m' hm'Old hEpLt
        · intro m_c hm_c hLt
          rw [hNewAccInIff newM.manifest.domain m_c] at hm_c
          simp only [↓reduceIte] at hm_c
          rcases hm_c with rfl | ⟨hm_cOld, hSameEp⟩
          · omega
          · have hEpC := (inv.mem_acceptedIn_iff.mp hm_cOld).2.2
            have hEpM₀ := hEpSafe m_c hm_cOld hLt
            omega
      · have hB : (r.domain == newM.manifest.domain) = false := beq_false_of_ne hDomR
        simp only [hB, Bool.false_eq_true, ↓reduceIte]
        refine ⟨hWf.1, hWf.2.1, fun hT => ?_⟩
        obtain ⟨m₀, hm₀, hDom₀, hEp₀, hSeqEq, hFresh, hEpLtSeq, hEpSafe⟩ := hWf.2.2 hT
        refine ⟨m₀, List.mem_cons_of_mem _ hm₀, hDom₀, hEp₀, hSeqEq, ?_, ?_, ?_⟩
        · intro m' hm' hLt
          rw [hNewAccInIff r.domain m'] at hm'
          simp only [hDomR, ↓reduceIte] at hm'
          exact hFresh m' hm' hLt
        · intro m' hm' hEpLt
          rw [hNewAccInIff r.domain m'] at hm'
          simp only [hDomR, ↓reduceIte] at hm'
          exact hEpLtSeq m' hm' hEpLt
        · intro m_c hm_c hLt
          rw [hNewAccInIff r.domain m_c] at hm_c
          simp only [hDomR, ↓reduceIte] at hm_c
          exact hEpSafe m_c hm_c hLt
    · intro mk hmk
      obtain ⟨hTaken, hMarkM, hMarkW⟩ := inv.mark_wf mk hmk
      refine ⟨hTaken, ?_, hMarkW⟩
      intro m hm hOld hLive
      by_cases hNew : m = newM
      · subst hNew; omega
      · exact hMarkM m (hOldAccSub m hm hNew) hOld (hOldLiveOfNewLive m hm hNew hLive)
  | zombieCompact newPacks zombieM =>
    obtain ⟨hPos, _, hZombieEp, _, hCreated, hSeqFresh, hNewPacks⟩ := hAllow
    have hEase : RefEases s.packs (s.packs ++ newPacks) := RefEases.append s.packs newPacks
    have hAccInEq : ∀ x, acceptedManifestsIn (catalogApply tm s (.zombieCompact newPacks zombieM)) x =
        acceptedManifestsIn s x :=
      acceptedManifestsIn_zombie inv hPos hZombieEp
    have hAccIff : ∀ m, m ∈ acceptedManifests (catalogApply tm s (.zombieCompact newPacks zombieM)) ↔
        m ∈ acceptedManifests s :=
      acceptedManifests_zombie inv hPos hZombieEp
    have hLiveIff : ∀ m,
        ManifestLive tm (catalogApply tm s (.zombieCompact newPacks zombieM)) m ↔
        ManifestLive tm s m := fun m => by
      unfold ManifestLive
      rw [hAccIff m, hAccInEq m.manifest.domain]
      simp [catalogApply]
    refine {
      packs_time := ?_
      refs_wf := refs_wf_ease inv hEase
      refWriters_wf := refWriters_wf_ease inv hEase
      latest_present := ?_
      manifests_unique_key := ?_
      manifests_wf := ?_
      manifests_order := ?_
      manifest_protected := ?_
      manifest_variants_covered := fun m hm hLive => by
        rw [hAccIff] at hm; rw [hLiveIff] at hLive
        exact inv.manifest_variants_covered m hm hLive
      wals_wf := ?_
      wal_protected := fun wal hwal o hReach => by
        obtain ⟨p, hp, hMay, ho, hProt⟩ := inv.wal_protected wal hwal o hReach
        exact ⟨p, List.mem_append_left _ hp, hMay, ho, hProt⟩
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := ?_
      writers_wf := ?_
      readers_wf := ?_
      recalls_wf := inv.recalls_wf
      mark_wf := ?_
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
    · intro p hp
      rcases List.mem_append.mp hp with hpOld | hpNew
      · exact inv.packs_time p hpOld
      · obtain ⟨hNone, hBorn, _⟩ := hNewPacks p hpNew
        exact ⟨Nat.le_of_eq hBorn, fun t ht => by rw [hNone] at ht; cases ht⟩
    · intro x
      rcases inv.latest_present x with ⟨hZero, hNone⟩ | ⟨hPosX, mLat, hmLat, hDomLat, hSeqLat, hEpLat⟩
      · refine .inl ⟨hZero, fun m hm => ?_⟩
        rcases List.mem_cons.mp hm with rfl | hmOld
        · intro hEq; rw [hEq] at hPos; omega
        · exact hNone m hmOld
      · exact .inr ⟨hPosX, mLat, List.mem_cons_of_mem _ hmLat, hDomLat, hSeqLat, hEpLat⟩
    · intro m₁ hm₁ m₂ hm₂ hDomEq hEpEq hEqSeq
      rcases List.mem_cons.mp hm₁ with rfl | hm₁Old <;>
        rcases List.mem_cons.mp hm₂ with rfl | hm₂Old
      · rfl
      · exact absurd hEqSeq.symm (hSeqFresh m₂ hm₂Old hDomEq.symm hEpEq.symm)
      · exact absurd hEqSeq (hSeqFresh m₁ hm₁Old hDomEq hEpEq)
      · exact inv.manifests_unique_key m₁ hm₁Old m₂ hm₂Old hDomEq hEpEq hEqSeq
    · intro m hm
      dsimp only [catalogApply]
      rcases List.mem_cons.mp hm with rfl | hmOld
      · exact ⟨by omega, Nat.le_of_eq hCreated, fun hEq => by omega⟩
      · exact inv.manifests_wf m hmOld
    · intro m₁ hm₁ m₂ hm₂ hDomEq hEp₁ hEp₂ hLt
      dsimp only [catalogApply] at hEp₁ hEp₂
      rcases List.mem_cons.mp hm₁ with rfl | hm₁Old
      · omega
      · rcases List.mem_cons.mp hm₂ with rfl | hm₂Old
        · omega
        · exact inv.manifests_order m₁ hm₁Old m₂ hm₂Old hDomEq hEp₁ hEp₂ hLt
    · intro m hm hLive o hReach
      rw [hAccIff] at hm
      rw [hLiveIff] at hLive
      obtain ⟨p, hp, hMay, ho, hProt⟩ := inv.manifest_protected m hm hLive o hReach
      exact ⟨p, List.mem_append_left _ hp, hMay, ho, hProt⟩
    · intro wal hwal
      have hWf := inv.wals_wf wal hwal
      refine ⟨hWf.1, hWf.2.1, hWf.2.2.1, hWf.2.2.2.1, ?_, ?_⟩
      · simpa [hAccInEq] using hWf.2.2.2.2.1
      · rcases hWf.2.2.2.2.2 with hZero | ⟨m, hm, hDomM, hSeqM, hEpLtSeq⟩
        · exact .inl hZero
        · refine .inr ⟨m, List.mem_cons_of_mem _ hm, hDomM, hSeqM, ?_⟩
          simpa [hAccInEq] using hEpLtSeq
    · intro wal hwal dn hdn
      obtain ⟨⟨pOld, hpOld, hEqOld⟩, hBornOld⟩ := inv.wal_packs_wf wal hwal dn hdn
      refine ⟨⟨pOld, List.mem_append_left _ hpOld, hEqOld⟩, fun p hp hEq => ?_⟩
      rcases List.mem_append.mp hp with hpInOld | hpNew
      · exact hBornOld p hpInOld hEq
      · have hNe := (hNewPacks p hpNew).2.2 pOld hpOld
        rw [hEqOld, ← hEq] at hNe
        exact absurd rfl hNe
    · intro wr hwr
      have hWf := inv.writers_wf wr hwr
      refine ⟨hWf.1, hWf.2.1, ?_, fun hT => ⟨?_, fun o ho => ?_⟩⟩
      · simpa [hAccInEq] using hWf.2.2.1
      · rcases (hWf.2.2.2 hT).1 with hZero | ⟨m, hm, hDomM, hSeqM, hEpLtSeq⟩
        · exact .inl hZero
        · refine .inr ⟨m, List.mem_cons_of_mem _ hm, hDomM, hSeqM, ?_⟩
          simpa [hAccInEq] using hEpLtSeq
      · obtain ⟨p, hp, hMay, hMem, hProt⟩ := (hWf.2.2.2 hT).2 o ho
        exact ⟨p, List.mem_append_left _ hp, hMay, hMem, hProt⟩
    · intro r hr
      have hWf := inv.readers_wf r hr
      refine ⟨hWf.1, hWf.2.1, fun hT => ?_⟩
      obtain ⟨m₀, hm₀, hDom₀, hEp₀, hSeqEq, hFresh, hEpLtSeq, hEpSafe⟩ := hWf.2.2 hT
      refine ⟨m₀, List.mem_cons_of_mem _ hm₀, hDom₀, hEp₀, hSeqEq, ?_, ?_, ?_⟩
      · simpa [hAccInEq] using hFresh
      · simpa [hAccInEq] using hEpLtSeq
      · rw [hAccInEq]; exact hEpSafe
    · intro mk hmk
      obtain ⟨hTaken, hMarkM, hMarkW⟩ := inv.mark_wf mk hmk
      refine ⟨hTaken, ?_, hMarkW⟩
      intro m hm hOld hLive
      rw [hAccIff] at hm
      rw [hLiveIff] at hLive
      exact hMarkM m hm hOld hLive
  | mark epoch mk =>
    obtain ⟨_, hComp⟩ := hAllow
    have ⟨hTaken, _, hMarkM, hMarkW⟩ := hComp
    refine {
      packs_time := inv.packs_time
      refs_wf := refs_wf_mark inv (Nat.le_refl _) hComp
      refWriters_wf := inv.refWriters_wf
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := inv.writers_wf
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := ?_
      probes_wf := inv.probes_wf
      markStarted_le := fun _ h => by cases h }
    intro mk' hmk'
    cases hmk'
    dsimp only [catalogApply]
    exact ⟨Nat.le_of_eq hTaken,
      fun m hm hOld hLive => hMarkM m hm (by omega) hLive,
      fun w hw hOld => hMarkW w hw (by omega)⟩
  | markStart epoch =>
    exact {
      packs_time := inv.packs_time
      refs_wf := inv.refs_wf
      refWriters_wf := inv.refWriters_wf
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := inv.writers_wf
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := inv.probes_wf
      markStarted_le := fun t ht => by cases ht; exact Nat.le_refl _ }
  | markEnd epoch mk =>
    obtain ⟨_, startedAt, hStarted, _, hComp⟩ := hAllow
    have hStartLe : startedAt ≤ s.storeNow := inv.markStarted_le startedAt hStarted
    have ⟨hTaken, _, hMarkM, hMarkW⟩ := hComp
    refine {
      packs_time := inv.packs_time
      refs_wf := refs_wf_mark inv hStartLe hComp
      refWriters_wf := inv.refWriters_wf
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := inv.writers_wf
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := ?_
      probes_wf := inv.probes_wf
      markStarted_le := fun _ h => by cases h }
    intro mk' hmk'
    cases hmk'
    dsimp only [catalogApply]
    exact ⟨by omega,
      fun m hm hOld hLive => hMarkM m hm (by omega) hLive,
      fun w hw hOld => hMarkW w hw (by omega)⟩
  | tombstonePack epoch pid =>
    refine {
      packs_time := ?_
      refs_wf := ?_
      refWriters_wf := ?_
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := ?_
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := ?_
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := ?_
      writers_wf := ?_
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
    · intro p hp
      obtain ⟨p₀, hp₀, rfl⟩ := List.mem_map.mp hp
      have hT := inv.packs_time p₀ hp₀
      by_cases hEq : p₀.id = pid
      · simp only [hEq, ite_true]
        exact ⟨hT.1, fun t ht => by cases ht; exact ⟨hT.1, Nat.le_refl _⟩⟩
      · simp only [hEq, ite_false]; exact hT
    · intro r hr
      have hRf := inv.refs_wf r hr
      refine ⟨hRf.1, hRf.2.1, fun o hReach => ?_⟩
      obtain ⟨p₀, hp₀, hMay, ho, hCov⟩ := hRf.2.2 o hReach
      refine ⟨if p₀.id = pid then { p₀ with tombstone := some s.storeNow } else p₀,
        List.mem_map.mpr ⟨p₀, hp₀, rfl⟩, by split <;> exact hMay, by split <;> exact ho, ?_⟩
      by_cases hEq : p₀.id = pid
      · simp only [hEq, ite_true]
        intro time ht
        cases ht
        refine ⟨fun at_ _ hHi => .inl (by omega), fun mk hmk hLate => ?_⟩
        have hMkLe := (inv.mark_wf mk hmk).1
        omega
      · simp only [hEq, ite_false]
        exact hCov
    · intro rw hrw
      have hWf := inv.refWriters_wf rw hrw
      refine ⟨hWf.1, fun hT => ⟨fun o ho => ?_, (hWf.2 hT).2⟩⟩
      obtain ⟨p₀, hp₀, hMay, hMem, hTomb⟩ := (hWf.2 hT).1 o ho
      refine ⟨if p₀.id = pid then { p₀ with tombstone := some s.storeNow } else p₀,
        List.mem_map.mpr ⟨p₀, hp₀, rfl⟩, by split <;> exact hMay, by split <;> exact hMem, ?_⟩
      by_cases hEq : p₀.id = pid
      · simp only [hEq, ite_true]
        intro time ht; cases ht; exact hWf.1
      · simp only [hEq, ite_false]; exact hTomb
    · intro m hm hLive o hReach
      obtain ⟨p₀, hp₀, hMay, ho, hProt⟩ := inv.manifest_protected m hm hLive o hReach
      have hCr := (inv.manifests_wf m (inv.mem_accepted_iff.mp hm).1).2.1
      refine ⟨if p₀.id = pid then { p₀ with tombstone := some s.storeNow } else p₀,
        List.mem_map.mpr ⟨p₀, hp₀, rfl⟩, by split <;> exact hMay, by split <;> exact ho, ?_⟩
      by_cases hEq : p₀.id = pid
      · simp only [hEq, ite_true]; exact .inr ⟨s.storeNow, rfl, hCr⟩
      · simp only [hEq, ite_false]; exact hProt
    · intro w hw o hReach
      obtain ⟨p₀, hp₀, hMay, ho, hProt⟩ := inv.wal_protected w hw o hReach
      have hWf := inv.wals_wf w hw
      refine ⟨if p₀.id = pid then { p₀ with tombstone := some s.storeNow } else p₀,
        List.mem_map.mpr ⟨p₀, hp₀, rfl⟩, by split <;> exact hMay, by split <;> exact ho, ?_⟩
      by_cases hEq : p₀.id = pid
      · simp only [hEq, ite_true]; exact .inr ⟨s.storeNow, rfl, by omega⟩
      · simp only [hEq, ite_false]; exact hProt
    · intro w hw dn hdn
      obtain ⟨⟨p₀, hp₀, hEq⟩, hBorn⟩ := inv.wal_packs_wf w hw dn hdn
      refine ⟨⟨if p₀.id = pid then { p₀ with tombstone := some s.storeNow } else p₀,
        List.mem_map.mpr ⟨p₀, hp₀, rfl⟩, by split <;> exact hEq⟩, fun p hp hEqP => ?_⟩
      obtain ⟨q, hq, rfl⟩ := List.mem_map.mp hp
      by_cases hQ : q.id = pid
      · simp only [hQ, ite_true] at hEqP ⊢; exact hBorn q hq (hQ.trans hEqP)
      · simp only [hQ, ite_false] at hEqP ⊢; exact hBorn q hq hEqP
    · intro wr hwr
      have hWf := inv.writers_wf wr hwr
      refine ⟨hWf.1, hWf.2.1, hWf.2.2.1, fun hT => ⟨(hWf.2.2.2 hT).1, fun o ho => ?_⟩⟩
      obtain ⟨p₀, hp₀, hMay, hMem, hProt⟩ := (hWf.2.2.2 hT).2 o ho
      refine ⟨if p₀.id = pid then { p₀ with tombstone := some s.storeNow } else p₀,
        List.mem_map.mpr ⟨p₀, hp₀, rfl⟩, by split <;> exact hMay, by split <;> exact hMem, ?_⟩
      by_cases hEq : p₀.id = pid
      · simp only [hEq, ite_true]; exact .inr ⟨s.storeNow, rfl, hWf.1⟩
      · simp only [hEq, ite_false]; exact hProt
  | restorePack epoch pid =>
    have hEase : RefEases s.packs
        (s.packs.map fun p => if p.id = pid then { p with tombstone := none } else p) := by
      intro p hp
      refine ⟨if p.id = pid then { p with tombstone := none } else p,
        List.mem_map.mpr ⟨p, hp, rfl⟩, by split <;> rfl, by split <;> rfl, ?_⟩
      by_cases hEq : p.id = pid
      · simp [hEq]
      · simp only [hEq, ite_false]; exact fun _ h => h
    refine {
      packs_time := ?_
      refs_wf := refs_wf_ease inv hEase
      refWriters_wf := refWriters_wf_ease inv hEase
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := ?_
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := ?_
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := ?_
      writers_wf := ?_
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
    · intro p hp
      obtain ⟨p₀, hp₀, rfl⟩ := List.mem_map.mp hp
      have hT := inv.packs_time p₀ hp₀
      by_cases hEq : p₀.id = pid
      · simp only [hEq, ite_true]; exact ⟨hT.1, fun t ht => nomatch ht⟩
      · simp only [hEq, ite_false]; exact hT
    · intro m hm hLive o hReach
      obtain ⟨p₀, hp₀, hMay, ho, hProt⟩ := inv.manifest_protected m hm hLive o hReach
      refine ⟨if p₀.id = pid then { p₀ with tombstone := none } else p₀,
        List.mem_map.mpr ⟨p₀, hp₀, rfl⟩, by split <;> exact hMay, by split <;> exact ho, ?_⟩
      by_cases hEq : p₀.id = pid
      · simp [hEq]
      · simp only [hEq, ite_false]; exact hProt
    · intro w hw o hReach
      obtain ⟨p₀, hp₀, hMay, ho, hProt⟩ := inv.wal_protected w hw o hReach
      refine ⟨if p₀.id = pid then { p₀ with tombstone := none } else p₀,
        List.mem_map.mpr ⟨p₀, hp₀, rfl⟩, by split <;> exact hMay, by split <;> exact ho, ?_⟩
      by_cases hEq : p₀.id = pid
      · simp [hEq]
      · simp only [hEq, ite_false]; exact hProt
    · intro w hw dn hdn
      obtain ⟨⟨p₀, hp₀, hEq⟩, hBorn⟩ := inv.wal_packs_wf w hw dn hdn
      refine ⟨⟨if p₀.id = pid then { p₀ with tombstone := none } else p₀,
        List.mem_map.mpr ⟨p₀, hp₀, rfl⟩, by split <;> exact hEq⟩, fun p hp hEqP => ?_⟩
      obtain ⟨q, hq, rfl⟩ := List.mem_map.mp hp
      by_cases hQ : q.id = pid
      · simp only [hQ, ite_true] at hEqP ⊢; exact hBorn q hq (hQ.trans hEqP)
      · simp only [hQ, ite_false] at hEqP ⊢; exact hBorn q hq hEqP
    · intro wr hwr
      have hWf := inv.writers_wf wr hwr
      refine ⟨hWf.1, hWf.2.1, hWf.2.2.1, fun hT => ⟨(hWf.2.2.2 hT).1, fun o ho => ?_⟩⟩
      obtain ⟨p₀, hp₀, hMay, hMem, hProt⟩ := (hWf.2.2.2 hT).2 o ho
      refine ⟨if p₀.id = pid then { p₀ with tombstone := none } else p₀,
        List.mem_map.mpr ⟨p₀, hp₀, rfl⟩, by split <;> exact hMay, by split <;> exact hMem, ?_⟩
      by_cases hEq : p₀.id = pid
      · simp [hEq]
      · simp only [hEq, ite_false]; exact hProt
  | deleteWal epoch domain writer seq =>
    have hMLiveSub : ∀ m,
        ManifestLive tm (catalogApply tm s (.deleteWal epoch domain writer seq)) m →
        ManifestLive tm s m := by
      intro m hLive
      refine ⟨hLive.1, ?_⟩
      rcases hLive.2 with hAll | ⟨w, hw, hDomW, hEp⟩
      · exact .inl hAll
      · exact .inr ⟨w, (List.mem_filter.mp hw).1, hDomW, hEp⟩
    exact {
      packs_time := inv.packs_time
      refs_wf := inv.refs_wf
      refWriters_wf := inv.refWriters_wf
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := fun m hm hLive o hReach =>
        inv.manifest_protected m hm (hMLiveSub m hLive) o hReach
      manifest_variants_covered := fun m hm hLive =>
        inv.manifest_variants_covered m hm (hMLiveSub m hLive)
      wals_wf := fun w hw => inv.wals_wf w (List.mem_filter.mp hw).1
      wal_protected := fun w hw o hReach =>
        inv.wal_protected w (List.mem_filter.mp hw).1 o hReach
      wal_variants_covered := fun w hw => inv.wal_variants_covered w (List.mem_filter.mp hw).1
      wal_tokens_wf := fun w hw => inv.wal_tokens_wf w (List.mem_filter.mp hw).1
      wal_packs_wf := fun w hw dn hdn => inv.wal_packs_wf w (List.mem_filter.mp hw).1 dn hdn
      writers_wf := inv.writers_wf
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := fun mk hmk => by
        obtain ⟨hTaken, hMarkM, hMarkW⟩ := inv.mark_wf mk hmk
        exact ⟨hTaken,
          fun m hm hOld hLive => hMarkM m hm hOld (hMLiveSub m hLive),
          fun w hw hOld => hMarkW w (List.mem_filter.mp hw).1 hOld⟩
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
  | deletePack epoch pid =>
    obtain ⟨_, mk, hmk, hNotLiveDelta, hPidCond⟩ := hAllow
    obtain ⟨hTaken, hMarkM, hMarkW⟩ := inv.mark_wf mk hmk
    have hSurvive : ∀ p ∈ s.packs, p.tombstone = none →
        p ∈ (s.packs.filter fun p => decide (p.id ≠ pid)) := by
      intro p hp hNone
      refine List.mem_filter.mpr ⟨hp, ?_⟩
      simp only [decide_eq_true_eq]
      intro hEq
      obtain ⟨⟨t, ht, _⟩, _⟩ := hPidCond p hp hEq
      rw [hNone] at ht; cases ht
    refine {
      packs_time := fun p hp => inv.packs_time p (List.mem_filter.mp hp).1
      refs_wf := ?_
      refWriters_wf := ?_
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := ?_
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := ?_
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := ?_
      writers_wf := ?_
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
    · intro r hr
      have hRf := inv.refs_wf r hr
      refine ⟨hRf.1, hRf.2.1, fun o hReach => ?_⟩
      obtain ⟨p, hp, hMay, ho, hCov⟩ := hRf.2.2 o hReach
      by_cases hEq : p.id = pid
      · obtain ⟨⟨t, ht, hOld⟩, hLiveRes⟩ := hPidCond p hp hEq
        have hInLive : o ∈ mk.live := (hCov t ht).2 mk hmk hOld
        obtain ⟨q, hq, hMayQ, hqNone, hqo⟩ := hLiveRes o ho hInLive
        exact ⟨q, hSurvive q hq hqNone, mayReference_trans hMay hMayQ, hqo,
          fun _ hBad => by rw [hqNone] at hBad; cases hBad⟩
      · exact ⟨p, List.mem_filter.mpr ⟨hp, by simp [hEq]⟩, hMay, ho, hCov⟩
    · intro rw hrw
      have hWf := inv.refWriters_wf rw hrw
      refine ⟨hWf.1, fun hT => ⟨fun o ho => ?_, (hWf.2 hT).2⟩⟩
      obtain ⟨p, hp, hMay, hMem, hTomb⟩ := (hWf.2 hT).1 o ho
      have hNe : p.id ≠ pid := by
        intro hEq
        obtain ⟨⟨t, ht, hOld⟩, _⟩ := hPidCond p hp hEq
        have hFirstLe : rw.first ≤ t := hTomb t ht
        dsimp only [catalogApply] at hT
        omega
      exact ⟨p, List.mem_filter.mpr ⟨hp, by simp [hNe]⟩, hMay, hMem, hTomb⟩
    · intro m hm hLive o hReach
      obtain ⟨p, hp, hMay, ho, hProt⟩ := inv.manifest_protected m hm hLive o hReach
      by_cases hEq : p.id = pid
      · obtain ⟨⟨t, ht, hOld⟩, hLiveRes⟩ := hPidCond p hp hEq
        have hCrLe : m.createdAt ≤ t := by
          rcases hProt with hNone | ⟨t', ht', hLe⟩
          · rw [hNone] at ht; cases ht
          · rw [ht'] at ht; cases ht; exact hLe
        have hListed : m.createdAt + tm.listLag < mk.taken := by omega
        have hInLive : o ∈ mk.live := (hMarkM m hm hListed hLive).1 o hReach
        obtain ⟨q, hq, hMayQ, hqNone, hqo⟩ := hLiveRes o ho hInLive
        exact ⟨q, hSurvive q hq hqNone, mayReference_trans hMay hMayQ, hqo, .inl hqNone⟩
      · exact ⟨p, List.mem_filter.mpr ⟨hp, by simp [hEq]⟩, hMay, ho, hProt⟩
    · intro w hw o hReach
      obtain ⟨p, hp, hMay, ho, hProt⟩ := inv.wal_protected w hw o hReach
      by_cases hEq : p.id = pid
      · obtain ⟨⟨t, ht, hOld⟩, hLiveRes⟩ := hPidCond p hp hEq
        have hStartLe : w.writerStartedAt ≤ t := by
          rcases hProt with hNone | ⟨t', ht', hLe⟩
          · rw [hNone] at ht; cases ht
          · rw [ht'] at ht; cases ht; exact hLe
        have hWf := inv.wals_wf w hw
        have hListed : w.createdAt + tm.listLag < mk.taken := by omega
        have hInLive : o ∈ mk.live := (hMarkW w hw hListed).1 o hReach
        obtain ⟨q, hq, hMayQ, hqNone, hqo⟩ := hLiveRes o ho hInLive
        exact ⟨q, hSurvive q hq hqNone, mayReference_trans hMay hMayQ, hqo, .inl hqNone⟩
      · exact ⟨p, List.mem_filter.mpr ⟨hp, by simp [hEq]⟩, hMay, ho, hProt⟩
    · intro w hw dn hdn
      obtain ⟨⟨p, hp, hEq⟩, hBorn⟩ := inv.wal_packs_wf w hw dn hdn
      have hNe : p.id ≠ pid := by
        intro hBad
        obtain ⟨⟨t, ht, hOld⟩, _⟩ := hPidCond p hp hBad
        have hBornLeT : p.born ≤ t := ((inv.packs_time p hp).2 t ht).1
        have hBornEq : p.born = w.createdAt := hBorn p hp hEq
        have hListed : w.createdAt + tm.listLag < mk.taken := by omega
        have hInLive : dn ∈ mk.liveDeltaPacks := (hMarkW w hw hListed).2.1 dn hdn
        have hEqPid : dn.1 = pid := hEq.symm.trans hBad
        cases dn with
        | mk pid' nonce =>
          simp only at hEqPid
          subst hEqPid
          exact hNotLiveDelta nonce hInLive
      exact ⟨⟨p, List.mem_filter.mpr ⟨hp, by simp [hNe]⟩, hEq⟩,
        fun q hq => hBorn q (List.mem_filter.mp hq).1⟩
    · intro wr hwr
      have hWf := inv.writers_wf wr hwr
      refine ⟨hWf.1, hWf.2.1, hWf.2.2.1, fun hT => ⟨(hWf.2.2.2 hT).1, fun o ho => ?_⟩⟩
      obtain ⟨p, hp, hMay, hMem, hProt⟩ := (hWf.2.2.2 hT).2 o ho
      have hNe : p.id ≠ pid := by
        intro hEq
        obtain ⟨⟨t, ht, hOld⟩, _⟩ := hPidCond p hp hEq
        rcases hProt with hNone | ⟨t', ht', hLe⟩
        · rw [hNone] at ht; cases ht
        · rw [ht'] at ht; cases ht; dsimp only [catalogApply] at hT; omega
      exact ⟨p, List.mem_filter.mpr ⟨hp, by simp [hNe]⟩, hMay, hMem, hProt⟩
  | deleteManifest epoch domain compactorEpoch seq =>
    obtain ⟨mk, mSup, hmk, hNotLiveEp, _, hmSupAcc, hSupListed, hSupGrace, hNeLat, hPos, hCases⟩ :=
      deleteManifest_survives_latest inv hAllow
    obtain ⟨hTaken, _, _⟩ := inv.mark_wf mk hmk
    obtain ⟨hmSup, hDomSup, hEpSup⟩ := inv.mem_acceptedIn_iff.mp hmSupAcc
    have hWalPin := deleteManifest_preserves_wal_pin valid inv hAllow
    have hNewMaxEpochD :
        maxEpochIn (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) domain =
        s.compactorEpoch domain := by
      rcases inv.latest_present domain with ⟨hZero, _⟩ | ⟨_, mLat, hmLat, hDomLat, hSeqLat, hEpLat⟩
      · omega
      · have hLatSurv :
            mLat ∈ (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)).manifests :=
          List.mem_filter.mpr ⟨hmLat, not_and3_beq_true (by
            rcases hNeLat with hEpNe | hSeqNe
            · exact .inr (.inl (by rw [hEpLat]; exact hEpNe.symm))
            · exact .inr (.inr (by rw [hSeqLat]; exact hSeqNe.symm)))⟩
        have hLe :
            maxEpochIn (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) domain ≤
            s.compactorEpoch domain :=
          maxCompactorEpoch_le_of_all fun m hm => by
            obtain ⟨sm, hsm, rfl⟩ := List.mem_map.mp hm
            obtain ⟨hsmIn, hDomEq⟩ := List.mem_filter.mp hsm
            have hEqD : sm.manifest.domain = domain := beq_iff_eq.mp hDomEq
            rw [← hEqD]
            exact (inv.manifests_wf sm (List.mem_filter.mp hsmIn).1).1
        have hGe : s.compactorEpoch domain ≤
            maxEpochIn (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) domain := by
          rw [← hEpLat]
          exact le_maxCompactorEpoch_of_mem (List.mem_map.mpr
            ⟨mLat, List.mem_filter.mpr ⟨hLatSurv, beq_iff_eq.mpr hDomLat⟩, rfl⟩)
        omega
    have hNewMaxEpochOther : ∀ x, x ≠ domain →
        maxEpochIn (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) x =
        maxEpochIn s x := by
      intro x hNe
      unfold maxEpochIn
      dsimp only [catalogApply]
      rw [filter_other_domain s.manifests compactorEpoch seq hNe]
    have hAccInSub : ∀ x m,
        m ∈ acceptedManifestsIn
          (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) x →
        m ∈ acceptedManifestsIn s x := by
      intro x m hm
      by_cases hX : x = domain
      · subst hX
        unfold acceptedManifestsIn at hm ⊢
        rw [hNewMaxEpochD] at hm
        rw [inv.maxEpochIn_eq hPos]
        simp only [catalogApply, List.mem_filter, Bool.and_eq_true, beq_iff_eq] at hm ⊢
        exact ⟨hm.1.1, hm.2⟩
      · unfold acceptedManifestsIn at hm ⊢
        rw [hNewMaxEpochOther x hX] at hm
        simp only [catalogApply, List.mem_filter, Bool.and_eq_true, beq_iff_eq] at hm ⊢
        exact ⟨hm.1.1, hm.2⟩
    have hAccSub : ∀ m,
        m ∈ acceptedManifests
          (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) →
        m ∈ acceptedManifests s := fun m hm =>
      (mem_acceptedIn_iff_mem_accepted.mp
        (hAccInSub m.manifest.domain m (mem_acceptedIn_iff_mem_accepted.mpr ⟨hm, rfl⟩))).1
    have hSupSurv : !(mSup.manifest.domain == domain &&
        mSup.manifest.compactorEpoch == compactorEpoch && mSup.manifest.seq == seq) = true :=
      not_and3_beq_true (by
        rcases hCases with ⟨_, hSeqLt⟩ | ⟨hEpLt, _⟩
        · exact .inr (.inr (by omega))
        · exact .inr (.inl (by omega)))
    have hSupInNewAcc :
        mSup ∈ acceptedManifestsIn
          (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) domain := by
      unfold acceptedManifestsIn
      rw [hNewMaxEpochD]
      simp only [catalogApply, List.mem_filter, Bool.and_eq_true, beq_iff_eq]
      exact ⟨⟨hmSup, hSupSurv⟩, hDomSup, hEpSup⟩
    have hOldLiveOfNewLive : ∀ m,
        ManifestLive tm (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) m →
        ManifestLive tm s m := by
      intro m hLive
      refine ⟨hAccSub m hLive.1, ?_⟩
      rcases hLive.2 with hAll | hWal
      · refine .inl fun m' hm' hLt => ?_
        by_cases hDel : m'.manifest.domain = domain ∧ m'.manifest.compactorEpoch = compactorEpoch ∧
            m'.manifest.seq = seq
        · rcases hCases with ⟨_, hSeqLt⟩ | ⟨hEpLt, _⟩
          · have hDomM : m.manifest.domain = domain :=
              (inv.mem_acceptedIn_iff.mp hm').2.1.symm.trans hDel.1
            have hLtSup : m.manifest.seq < mSup.manifest.seq := by omega
            have hBad := hAll mSup (hDomM.symm ▸ hSupInNewAcc) hLtSup
            dsimp only [catalogApply] at hBad
            omega
          · obtain ⟨_, hDom', hEp'⟩ := inv.mem_acceptedIn_iff.mp hm'
            have hDomM : m.manifest.domain = domain := hDom'.symm.trans hDel.1
            rw [hDomM] at hEp'
            omega
        · have hm'New : m' ∈ acceptedManifestsIn
              (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq))
              m.manifest.domain := by
            obtain ⟨hm'Mem, hDom', hEp'⟩ := inv.mem_acceptedIn_iff.mp hm'
            have hSurv : !(m'.manifest.domain == domain &&
                m'.manifest.compactorEpoch == compactorEpoch &&
                m'.manifest.seq == seq) = true :=
              not_and3_beq_true (by
                by_cases hD : m'.manifest.domain = domain
                · by_cases hE : m'.manifest.compactorEpoch = compactorEpoch
                  · exact .inr (.inr fun hS => hDel ⟨hD, hE, hS⟩)
                  · exact .inr (.inl hE)
                · exact .inl hD)
            by_cases hDm : m.manifest.domain = domain
            · rw [hDm]
              unfold acceptedManifestsIn
              rw [hNewMaxEpochD]
              simp only [catalogApply, List.mem_filter, Bool.and_eq_true, beq_iff_eq]
              exact ⟨⟨hm'Mem, hSurv⟩, hDom'.trans hDm, hDm ▸ hEp'⟩
            · unfold acceptedManifestsIn
              rw [hNewMaxEpochOther m.manifest.domain hDm]
              simp only [catalogApply, List.mem_filter, Bool.and_eq_true, beq_iff_eq]
              refine ⟨⟨hm'Mem, hSurv⟩, hDom', ?_⟩
              have hIn := hm'
              unfold acceptedManifestsIn at hIn
              simp only [List.mem_filter, Bool.and_eq_true, beq_iff_eq] at hIn
              exact hIn.2.2
          exact hAll m' hm'New hLt
      · exact .inr hWal
    refine {
      packs_time := inv.packs_time
      refs_wf := inv.refs_wf
      refWriters_wf := inv.refWriters_wf
      latest_present := ?_
      manifests_unique_key := fun m₁ hm₁ m₂ hm₂ =>
        inv.manifests_unique_key m₁ (List.mem_filter.mp hm₁).1 m₂ (List.mem_filter.mp hm₂).1
      manifests_wf := fun m hm => inv.manifests_wf m (List.mem_filter.mp hm).1
      manifests_order := fun m₁ hm₁ m₂ hm₂ =>
        inv.manifests_order m₁ (List.mem_filter.mp hm₁).1 m₂ (List.mem_filter.mp hm₂).1
      manifest_protected := fun m hm hLive o hReach =>
        inv.manifest_protected m (hAccSub m hm) (hOldLiveOfNewLive m hLive) o hReach
      manifest_variants_covered := fun m hm hLive =>
        inv.manifest_variants_covered m (hAccSub m hm) (hOldLiveOfNewLive m hLive)
      wals_wf := ?_
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := ?_
      readers_wf := ?_
      recalls_wf := inv.recalls_wf
      mark_wf := fun mk' hmk' => by
        obtain ⟨hT, hM, hW⟩ := inv.mark_wf mk' hmk'
        exact ⟨hT, fun m hm hOld hLive => hM m (hAccSub m hm) hOld (hOldLiveOfNewLive m hLive), hW⟩
      probes_wf := inv.probes_wf
      markStarted_le := inv.markStarted_le }
    · intro x
      rcases inv.latest_present x with ⟨hZero, hNone⟩ | ⟨hPosX, mLat, hmLat, hDomLat, hSeqLat, hEpLat⟩
      · exact .inl ⟨hZero, fun m hm => hNone m (List.mem_filter.mp hm).1⟩
      · refine .inr ⟨hPosX, mLat, List.mem_filter.mpr ⟨hmLat, not_and3_beq_true ?_⟩,
          hDomLat, hSeqLat, hEpLat⟩
        by_cases hX : x = domain
        · rcases hNeLat with hEpNe | hSeqNe
          · exact .inr (.inl (by rw [hEpLat, hX]; exact hEpNe.symm))
          · exact .inr (.inr (by rw [hSeqLat, hX]; exact hSeqNe.symm))
        · exact .inl (by rw [hDomLat]; exact hX)
    · intro w hw
      have hWf := inv.wals_wf w hw
      refine ⟨hWf.1, hWf.2.1, hWf.2.2.1, hWf.2.2.2.1,
        fun m' hm' => hWf.2.2.2.2.1 m' (hAccInSub w.domain m' hm'), ?_⟩
      rcases hWf.2.2.2.2.2 with hZero | ⟨m, hm, hDomM, hSeqM, hEpLtSeq⟩
      · exact .inl hZero
      · refine .inr ⟨m, List.mem_filter.mpr ⟨hm, ?_⟩, hDomM, hSeqM,
          fun m' hm' => hEpLtSeq m' (hAccInSub w.domain m' hm')⟩
        by_cases hDW : w.domain = domain
        · exact hWalPin w hw hDW m hm (hDomM.trans hDW) hSeqM (hDW ▸ hEpLtSeq)
        · exact not_and3_beq_true (.inl (by rw [hDomM]; exact hDW))
    · intro wr hwr
      have hWf := inv.writers_wf wr hwr
      refine ⟨hWf.1, hWf.2.1, fun m' hm' => hWf.2.2.1 m' (hAccInSub wr.domain m' hm'),
        fun hT => ⟨?_, (hWf.2.2.2 hT).2⟩⟩
      rcases (hWf.2.2.2 hT).1 with hZero | ⟨m, hm, hDomM, hSeqM, hEpLtSeq⟩
      · exact .inl hZero
      · refine .inr ⟨m, List.mem_filter.mpr ⟨hm, ?_⟩, hDomM, hSeqM,
          fun m' hm' => hEpLtSeq m' (hAccInSub wr.domain m' hm')⟩
        by_cases hDW : wr.domain = domain
        · refine not_and3_beq_true (by
            by_cases hEpEq : m.manifest.compactorEpoch = compactorEpoch
            · by_cases hSeqEq : m.manifest.seq = seq
              · exfalso
                have hBaseLt : wr.baseL1Epoch < mSup.manifest.seq := by
                  rcases hCases with ⟨_, hSeqLt⟩ | ⟨hEpLt, _⟩
                  · omega
                  · exact hEpLtSeq mSup (hDW.symm ▸ hmSupAcc) (by omega)
                have hStartLe := hWf.2.2.1 mSup (hDW.symm ▸ hmSupAcc) hBaseLt
                dsimp only [catalogApply] at hT
                omega
              · exact .inr (.inr hSeqEq)
            · exact .inr (.inl hEpEq))
        · exact not_and3_beq_true (.inl (by rw [hDomM]; exact hDW))
    · intro r hr
      have hWf := inv.readers_wf r hr
      refine ⟨hWf.1, hWf.2.1, fun hT => ?_⟩
      obtain ⟨m, hm, hDomM, hEpM, hSeqEq, hFresh, hEpLtSeq, hEpSafe⟩ := hWf.2.2 hT
      refine ⟨m, List.mem_filter.mpr ⟨hm, ?_⟩, hDomM, hEpM, hSeqEq,
        fun m' hm' => hFresh m' (hAccInSub r.domain m' hm'),
        fun m' hm' => hEpLtSeq m' (hAccInSub r.domain m' hm'),
        fun m_c hm_c => hEpSafe m_c (hAccInSub r.domain m_c hm_c)⟩
      by_cases hDR : r.domain = domain
      · refine not_and3_beq_true (by
          by_cases hEpEq : m.manifest.compactorEpoch = compactorEpoch
          · by_cases hSeqEq' : m.manifest.seq = seq
            · exfalso
              have hLtSup : r.manifestSeq < mSup.manifest.seq := by
                rcases hCases with ⟨_, hSeqLt⟩ | ⟨hEpLt, _⟩
                · omega
                · exact (hEpLtSeq mSup (hDR.symm ▸ hmSupAcc) (by omega)).1
              have hLoadedLe := hFresh mSup (hDR.symm ▸ hmSupAcc) hLtSup
              dsimp only [catalogApply] at hT
              omega
            · exact .inr (.inr hSeqEq')
          · exact .inr (.inl hEpEq))
      · exact not_and3_beq_true (.inl (by rw [hDomM]; exact hDR))
  | addRecall domain? entry root? =>
    obtain ⟨hEntWf, hEntAt, hEntCov⟩ := hAllow
    have hNewRecWf : entry.wellFormed = true ∧ entry.recalledAt ≤ s.storeNow ∧
        match entry.target with
        | .tokenId _ _ => ∃ root, Provenance.tokenRecallCoversRoot hash authScheme root entry
        | _ => True := by
      refine ⟨hEntWf, Nat.le_of_eq hEntAt, ?_⟩
      cases hT : entry.target with
      | contentDigest _ => trivial
      | unsignedPayload _ => trivial
      | tokenId id exp =>
        rw [hT] at hEntCov
        obtain ⟨root, _, hCov⟩ := hEntCov
        exact ⟨root, hCov⟩
    cases domain? with
    | none =>
      exact {
        packs_time := inv.packs_time
        refs_wf := inv.refs_wf
        refWriters_wf := inv.refWriters_wf
        latest_present := inv.latest_present
        manifests_unique_key := inv.manifests_unique_key
        manifests_wf := inv.manifests_wf
        manifests_order := inv.manifests_order
        manifest_protected := inv.manifest_protected
        manifest_variants_covered := inv.manifest_variants_covered
        wals_wf := inv.wals_wf
        wal_protected := inv.wal_protected
        wal_variants_covered := inv.wal_variants_covered
        wal_tokens_wf := inv.wal_tokens_wf
        wal_packs_wf := inv.wal_packs_wf
        writers_wf := inv.writers_wf
        readers_wf := inv.readers_wf
        recalls_wf := fun r hr => by
          rcases hr with hrG | ⟨d', hrD⟩
          · rcases List.mem_cons.mp hrG with rfl | hrOld
            · exact hNewRecWf
            · exact inv.recalls_wf r (.inl hrOld)
          · exact inv.recalls_wf r (.inr ⟨d', hrD⟩)
        mark_wf := inv.mark_wf
        probes_wf := inv.probes_wf
        markStarted_le := inv.markStarted_le }
    | some d =>
      exact {
        packs_time := inv.packs_time
        refs_wf := inv.refs_wf
        refWriters_wf := inv.refWriters_wf
        latest_present := inv.latest_present
        manifests_unique_key := inv.manifests_unique_key
        manifests_wf := inv.manifests_wf
        manifests_order := inv.manifests_order
        manifest_protected := inv.manifest_protected
        manifest_variants_covered := inv.manifest_variants_covered
        wals_wf := inv.wals_wf
        wal_protected := inv.wal_protected
        wal_variants_covered := inv.wal_variants_covered
        wal_tokens_wf := inv.wal_tokens_wf
        wal_packs_wf := inv.wal_packs_wf
        writers_wf := inv.writers_wf
        readers_wf := inv.readers_wf
        recalls_wf := fun r hr => by
          rcases hr with hrG | ⟨d', hrD⟩
          · exact inv.recalls_wf r (.inl hrG)
          · dsimp only [catalogApply] at hrD
            by_cases hEq : d' = d
            · subst hEq
              simp only [beq_self_eq_true, ↓reduceIte, List.mem_cons] at hrD
              rcases hrD with rfl | hrOld
              · exact hNewRecWf
              · exact inv.recalls_wf r (.inr ⟨d', hrOld⟩)
            · have hB : (d' == d) = false := beq_false_of_ne hEq
              simp only [hB, Bool.false_eq_true, ↓reduceIte] at hrD
              exact inv.recalls_wf r (.inr ⟨d', hrD⟩)
        mark_wf := inv.mark_wf
        probes_wf := inv.probes_wf
        markStarted_le := inv.markStarted_le }
  | pruneRecall _ domain? =>
    cases domain? with
    | none =>
      exact {
        packs_time := inv.packs_time
        refs_wf := inv.refs_wf
        refWriters_wf := inv.refWriters_wf
        latest_present := inv.latest_present
        manifests_unique_key := inv.manifests_unique_key
        manifests_wf := inv.manifests_wf
        manifests_order := inv.manifests_order
        manifest_protected := inv.manifest_protected
        manifest_variants_covered := inv.manifest_variants_covered
        wals_wf := inv.wals_wf
        wal_protected := inv.wal_protected
        wal_variants_covered := inv.wal_variants_covered
        wal_tokens_wf := inv.wal_tokens_wf
        wal_packs_wf := inv.wal_packs_wf
        writers_wf := inv.writers_wf
        readers_wf := inv.readers_wf
        recalls_wf := fun r hr => by
          rcases hr with hrG | ⟨d', hrD⟩
          · exact inv.recalls_wf r (.inl (List.mem_filter.mp hrG).1)
          · exact inv.recalls_wf r (.inr ⟨d', hrD⟩)
        mark_wf := inv.mark_wf
        probes_wf := inv.probes_wf
        markStarted_le := inv.markStarted_le }
    | some d =>
      exact {
        packs_time := inv.packs_time
        refs_wf := inv.refs_wf
        refWriters_wf := inv.refWriters_wf
        latest_present := inv.latest_present
        manifests_unique_key := inv.manifests_unique_key
        manifests_wf := inv.manifests_wf
        manifests_order := inv.manifests_order
        manifest_protected := inv.manifest_protected
        manifest_variants_covered := inv.manifest_variants_covered
        wals_wf := inv.wals_wf
        wal_protected := inv.wal_protected
        wal_variants_covered := inv.wal_variants_covered
        wal_tokens_wf := inv.wal_tokens_wf
        wal_packs_wf := inv.wal_packs_wf
        writers_wf := inv.writers_wf
        readers_wf := inv.readers_wf
        recalls_wf := fun r hr => by
          rcases hr with hrG | ⟨d', hrD⟩
          · exact inv.recalls_wf r (.inl hrG)
          · dsimp only [catalogApply] at hrD
            by_cases hEq : d' = d
            · subst hEq
              simp only [beq_self_eq_true, ↓reduceIte, Provenance.pruneRecalls] at hrD
              exact inv.recalls_wf r (.inr ⟨d', (List.mem_filter.mp hrD).1⟩)
            · have hB : (d' == d) = false := beq_false_of_ne hEq
              simp only [hB, Bool.false_eq_true, ↓reduceIte] at hrD
              exact inv.recalls_wf r (.inr ⟨d', hrD⟩)
        mark_wf := inv.mark_wf
        probes_wf := inv.probes_wf
        markStarted_le := inv.markStarted_le }
  | createProbe key =>
    exact {
      packs_time := inv.packs_time
      refs_wf := inv.refs_wf
      refWriters_wf := inv.refWriters_wf
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := inv.writers_wf
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := fun pr hpr => by
        rcases List.mem_cons.mp hpr with rfl | hOld
        · exact Nat.le_refl _
        · exact inv.probes_wf pr hOld
      markStarted_le := inv.markStarted_le }
  | deleteProbe _ key =>
    exact {
      packs_time := inv.packs_time
      refs_wf := inv.refs_wf
      refWriters_wf := inv.refWriters_wf
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := inv.writers_wf
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := inv.mark_wf
      probes_wf := fun pr hpr => inv.probes_wf pr (List.mem_filter.mp hpr).1
      markStarted_le := inv.markStarted_le }
  | takeover =>
    exact {
      packs_time := inv.packs_time
      refs_wf := fun r hr => by
        have hRf := inv.refs_wf r hr
        exact ⟨hRf.1, hRf.2.1, fun o hReach =>
          (hRf.2.2 o hReach).transfer (RefEases.refl _) (Nat.le_refl _) hRf.1
            (fun _ _ _ h => h) (fun _ h => by cases h)⟩
      refWriters_wf := inv.refWriters_wf
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := inv.manifest_protected
      manifest_variants_covered := inv.manifest_variants_covered
      wals_wf := inv.wals_wf
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := inv.writers_wf
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := fun _ h => by cases h
      probes_wf := inv.probes_wf
      markStarted_le := fun _ h => by cases h }
  | tick elapsed =>
    have hManMono : ∀ m, ManifestLive tm (catalogApply tm s (.tick elapsed)) m → ManifestLive tm s m := by
      intro m h
      refine ⟨h.1, ?_⟩
      rcases h.2 with hAll | hWal
      · exact .inl fun m' hm' hLt => by
          have := hAll m' hm' hLt
          simp only [catalogApply] at this
          omega
      · exact .inr hWal
    refine {
      packs_time := ?_
      refs_wf := ?_
      refWriters_wf := ?_
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := ?_
      manifests_order := inv.manifests_order
      manifest_protected := fun m hm hLive o hReach =>
        inv.manifest_protected m hm (hManMono m hLive) o hReach
      manifest_variants_covered := fun m hm hLive =>
        inv.manifest_variants_covered m hm (hManMono m hLive)
      wals_wf := ?_
      wal_protected := inv.wal_protected
      wal_variants_covered := inv.wal_variants_covered
      wal_tokens_wf := inv.wal_tokens_wf
      wal_packs_wf := inv.wal_packs_wf
      writers_wf := ?_
      readers_wf := ?_
      recalls_wf := ?_
      mark_wf := ?_
      probes_wf := ?_
      markStarted_le := ?_ }
    · intro p hp
      have hT := inv.packs_time p hp
      exact ⟨by simp [catalogApply]; omega,
        fun t ht => ⟨(hT.2 t ht).1, by simp [catalogApply]; have := (hT.2 t ht).2; omega⟩⟩
    · intro r hr
      have hRf := inv.refs_wf r hr
      refine ⟨by simp [catalogApply]; omega, fun e he => by
          have := hRf.2.1 e he; simp [catalogApply]; omega,
        fun o hReach => ?_⟩
      have hReachOld : Reachable g (r.activeObjects tm s.storeNow) o :=
        hReach.mono fun x hx => by
          rw [CatalogRef.mem_activeObjects] at hx ⊢
          rcases hx with hCur | ⟨objs, t, hMem, hLt, hxIn⟩
          · exact .inl hCur
          · simp only [catalogApply] at hLt
            exact .inr ⟨objs, t, hMem, by omega, hxIn⟩
      exact (hRf.2.2 o hReachOld).transfer (RefEases.refl _) (by simp [catalogApply])
        (by simp [catalogApply]; omega) (fun _ _ _ h => h) (fun _ h => h)
    · intro rw hrw
      have hWf := inv.refWriters_wf rw hrw
      exact ⟨by simp [catalogApply]; omega,
        fun hT => hWf.2 (by simp [catalogApply] at hT; omega)⟩
    · intro m hm
      have hWf := inv.manifests_wf m hm
      exact ⟨hWf.1, by simp [catalogApply]; omega, hWf.2.2⟩
    · intro w hw
      have hWf := inv.wals_wf w hw
      exact ⟨hWf.1, hWf.2.1, by simp [catalogApply]; omega, hWf.2.2.2.1, hWf.2.2.2.2.1, hWf.2.2.2.2.2⟩
    · intro wr hwr
      have hWf := inv.writers_wf wr hwr
      exact ⟨by simp [catalogApply]; omega, hWf.2.1, hWf.2.2.1,
        fun hT => hWf.2.2.2 (by simp [catalogApply] at hT; omega)⟩
    · intro r hr
      have hWf := inv.readers_wf r hr
      exact ⟨by simp [catalogApply]; omega, hWf.2.1,
        fun hT => hWf.2.2 (by simp [catalogApply] at hT; omega)⟩
    · intro r hr
      have hWf := inv.recalls_wf r hr
      exact ⟨hWf.1, by simp [catalogApply]; omega, hWf.2.2⟩
    · intro mk hmk
      obtain ⟨hT, hM, hW⟩ := inv.mark_wf mk hmk
      exact ⟨by simp [catalogApply]; omega,
        fun m hm hOld hLive => hM m hm hOld (hManMono m hLive), hW⟩
    · intro pr hpr
      have hP := inv.probes_wf pr hpr
      simp [catalogApply]; omega
    · intro t ht
      have hS := inv.markStarted_le t ht
      simp [catalogApply]; omega

/-- **Inductive Preservation Theorem (`CatalogInv.step`):**
Under `CatalogTiming.Valid`, EVERY allowed `CatalogEvent` (all 26 transitions)
preserves `CatalogInv`! -/
theorem CatalogInv.step [DecidableEq ι] {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s s' : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    (hStep : CatalogStep hash authScheme tm packDomain g variantObjects s s') :
    CatalogInv hash authScheme tm packDomain g variantObjects s' := by
  obtain ⟨_, hAllow, rfl⟩ := hStep
  exact inv.step_with valid hAllow

/-- **Multi-Step Reachability Safety (`CatalogInv.reach`):**
Any state reachable via `Star (CatalogStep hash authScheme tm packDomain g variantObjects)`
from `CatalogState.empty` (or any initial state satisfying `CatalogInv`)
preserves `CatalogInv`! -/
theorem CatalogInv.reach [DecidableEq ι] {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s₀ s₁ : CatalogState ι α}
    (inv₀ : CatalogInv hash authScheme tm packDomain g variantObjects s₀)
    (hStar : Star (CatalogStep hash authScheme tm packDomain g variantObjects) s₀ s₁) :
    CatalogInv hash authScheme tm packDomain g variantObjects s₁ := by
  induction hStar with
  | refl => exact inv₀
  | tail _ hStep ih => exact ih.step valid hStep

/-! ## Unified Ref + Catalog GC & Multi-Domain Isolation Corollaries -/

/-- **Unified Ref + Catalog GC Safety (`unified_ref_catalog_gc_safe`):**
Under combined timing `CatalogTiming.unified refTm catTm` and unified root
marking (`s.refs ∪ acceptedManifests s ∪ s.wals`), ANY state reachable via
`Star (CatalogStep hash authScheme tm packDomain g variantObjects)` preserves
`ReadableIn packDomain d s.packs o` for EVERY object `o` reachable from:
1. any ref `r ∈ s.refs` in domain `d` (including grace-retained retired objects),
2. any live accepted manifest `m ∈ acceptedManifestsIn s d`,
3. any stored WAL `w ∈ s.wals` in domain `d`, AND
4. any in-TTL active catalog writer or ref-writer in domain `d`!
Ref-GC and Catalog-GC can NEVER delete each other's live packs on shared
`<domain>/packs/`. -/
theorem unified_ref_catalog_gc_safe [DecidableEq ι] {hash : Hash} {authScheme : Authz.Scheme}
    (refTm : Collect.Timing) (catTm : CatalogTiming)
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s₀ s : CatalogState ι α}
    (inv₀ : CatalogInv hash authScheme (CatalogTiming.unified refTm catTm) packDomain g variantObjects s₀)
    (hStar : Star (CatalogStep hash authScheme (CatalogTiming.unified refTm catTm) packDomain g variantObjects) s₀ s) :
    ∀ d o, CatalogRootedIn (CatalogTiming.unified refTm catTm) g s d o →
      ReadableIn packDomain d s.packs o := by
  have valid := CatalogTiming.unified_valid refTm catTm
  have inv := inv₀.reach valid hStar
  exact fun d o hRoot => inv.rootedIn_readableIn valid hRoot

/-- **Public Catalog & Ref Closure (`catalog_public_closed`):**
In ANY state satisfying `CatalogInv`, EVERY object rooted in `.public` (via a
public ref, live public manifest, public WAL, or in-TTL public writer/ref-writer)
is held by a **`.public`** pack (`packDomain p.id = .public`) — a public root
NEVER depends on any private domain's pack! -/
theorem catalog_public_closed {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (valid : tm.Valid) {packDomain : ι → Domains.Domain}
    {g : Graph α} {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {o : α} (hRoot : CatalogRootedIn tm g s .public o) :
    ∃ p ∈ s.packs, packDomain p.id = .public ∧ o ∈ p.members := by
  obtain ⟨p, hp, hMay, ho⟩ := inv.rootedIn_readableIn valid hRoot
  unfold Domains.mayReference at hMay
  simp only [Bool.or_eq_true, decide_eq_true_eq] at hMay
  rcases hMay with hPub | hPub <;> exact ⟨p, hp, hPub, ho⟩

/-- **Private Catalog & Ref Closure (`catalog_private_closed`):**
In ANY state satisfying `CatalogInv`, EVERY object rooted in `.private name`
is held ONLY by a pack in `.private name` or `.public` — NEVER by any other
private domain! -/
theorem catalog_private_closed {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (valid : tm.Valid) {packDomain : ι → Domains.Domain}
    {g : Graph α} {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {name : Bytes} {o : α} (hRoot : CatalogRootedIn tm g s (.«private» name) o) :
    ∃ p ∈ s.packs, (packDomain p.id = .«private» name ∨ packDomain p.id = .public) ∧ o ∈ p.members := by
  obtain ⟨p, hp, hMay, ho⟩ := inv.rootedIn_readableIn valid hRoot
  unfold Domains.mayReference at hMay
  simp only [Bool.or_eq_true, decide_eq_true_eq] at hMay
  rcases hMay with hPub | hOwn
  · exact ⟨p, hp, .inr hPub, ho⟩
  · exact ⟨p, hp, .inl hOwn, ho⟩

/-- **Cross-Domain Public Protection (`cross_domain_catalog_preserves_public`):**
When `mk` is a complete unified mark (`CatalogComplete tm g s mk`) covering
`e/refs/`, `e/manifests/`, and `e/wal/` across every domain `e` with
`Domains.mayReference e .public = true`, ANY `.public` pack `p` holding an
object `o` referenced by a listed ref (current or grace-retained), live accepted
manifest, OR stored WAL in ANY domain `e` (including ANY `private/<name>` domain!)
is marked in `mk.live` and CANNOT be tombstoned when `p` is the sole un-tombstoned
`.public` pack holding `o`! -/
theorem cross_domain_catalog_preserves_public {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    {mk : CatalogMark ι α} (hMarkEq : s.mark = some mk)
    (hComp : CatalogComplete tm g s mk)
    {e : Domains.Domain} (_hMay : Domains.mayReference e .public = true)
    {o : α}
    (hListedRoot :
      (∃ r ∈ s.refs, r.domain = e ∧ r.createdAt + tm.listLag < s.storeNow ∧
        Reachable g (r.activeObjects tm s.storeNow) o) ∨
      (∃ m ∈ acceptedManifestsIn s e, m.createdAt + tm.listLag < s.storeNow ∧
        ManifestLive tm s m ∧ Reachable g m.objects o) ∨
      (∃ w ∈ s.wals, w.domain = e ∧ w.createdAt + tm.listLag < s.storeNow ∧ Reachable g w.contentIds o))
    {pid : ι} {p : Pack ι α} (hp : p ∈ s.packs) (hId : p.id = pid)
    (hPub : packDomain pid = .public) (ho : o ∈ p.members)
    (hSolePub : ∀ q ∈ s.packs, q.id ≠ pid → packDomain q.id = .public →
      q.tombstone = none → o ∉ q.members) :
    o ∈ mk.live ∧ ¬ CatalogAllowed hash authScheme tm packDomain g variantObjects s (.tombstonePack s.lease pid) := by
  have hoLive : o ∈ mk.live := by
    rcases hListedRoot with ⟨r, hr, _, hList, hReach⟩ | ⟨m, hm, hList, hLive, hReach⟩ |
        ⟨w, hw, _, hList, hReach⟩
    · exact hComp.2.1 r hr hList o hReach
    · exact (hComp.2.2.1 m (mem_acceptedIn_iff_mem_accepted.mp hm).1 hList hLive).1 o hReach
    · exact (hComp.2.2.2 w hw hList).1 o hReach
  refine ⟨hoLive, fun hAllow => ?_⟩
  obtain ⟨_, mk', hmk', _, hCond⟩ := hAllow
  rw [hMarkEq] at hmk'; cases hmk'
  obtain ⟨q, hq, hNe, hMayQ, hqNone, hqo⟩ := (hCond p hp hId).2.2.2 o ho hoLive
  rw [hId, hPub] at hMayQ
  unfold Domains.mayReference at hMayQ
  simp only [Bool.or_eq_true, decide_eq_true_eq] at hMayQ
  have hQPub : packDomain q.id = .public := by rcases hMayQ with h | h <;> exact h
  exact hSolePub q hq hNe hQPub hqNone hqo

/-! ## Zombie Compactor Fencing, Reclamation & WAL / Token-Recall Corollaries -/

/-- **Zombie Compactor Fencing (`.compact`):** A stale compactor carrying
`newM.manifest.compactorEpoch < s.compactorEpoch newM.manifest.domain` is
ALWAYS refused by `CatalogAllowed (.compact ...)`! -/
theorem zombie_compact_refused {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain}
    {g : Graph α} {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    {newPacks : List (Pack ι α)} {newM : StoredManifest ι α}
    (stale : newM.manifest.compactorEpoch < s.compactorEpoch newM.manifest.domain) :
    ¬ CatalogAllowed hash authScheme tm packDomain g variantObjects s (.compact newPacks newM) := by
  intro hAllow
  have hMono := hAllow.2.2.1
  omega

/-- **Zombie Manifest Cannot Trigger WAL Deletion:**
Even when a stale-epoch zombie compactor physically lands an immutable manifest
`m_z` at a vacant `seq` via `zombieCompact` (with arbitrarily inflated
watermarks!), `m_z` is NEVER in `acceptedManifestsIn s m_z.manifest.domain` and
can NEVER witness `deleteWal`! -/
theorem zombie_manifest_cannot_trigger_wal_delete {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s) {m_z : StoredManifest ι α}
    (hZombie : m_z.manifest.compactorEpoch < s.compactorEpoch m_z.manifest.domain) :
    m_z ∉ acceptedManifestsIn s m_z.manifest.domain ∧
      ∀ epoch writer seq,
        CatalogAllowed hash authScheme tm packDomain g variantObjects s
          (.deleteWal epoch m_z.manifest.domain writer seq) →
          ∃ m ∈ acceptedManifestsIn s m_z.manifest.domain, m ≠ m_z ∧
            m.createdAt + tm.listLag < s.storeNow ∧
            m.createdAt + tm.grace ≤ s.storeNow ∧
            seq ≤ (m.manifest.watermarkOf writer).seq := by
  have hNotAcc : m_z ∉ acceptedManifestsIn s m_z.manifest.domain := by
    intro hIn
    have hEp := (inv.mem_acceptedIn_iff.mp hIn).2.2
    omega
  refine ⟨hNotAcc, fun epoch writer seq hAllow => ?_⟩
  obtain ⟨_, m, hmAcc, hListed, hGrace, hLe⟩ := hAllow
  refine ⟨m, hmAcc, fun hEq => hNotAcc (hEq ▸ hmAcc), hListed, hGrace, hLe⟩

/-- **Stale-Epoch Zombie Manifest Reclamation (`zombie_manifest_reclaimable`):**
For ANY stale-epoch zombie manifest `m_z` (`m_z.manifest.compactorEpoch < s.compactorEpoch d`),
at ANY `m_z.manifest.seq` (vacated `< min(accepted)`, colliding with `latest`, sandwiched, or
`> latestSeq`), once `m_z` has aged past `tm.grace`, an accepted manifest `m'`
in `d` has aged past `listLag` & `grace`, `(d, m_z.manifest.compactorEpoch, m_z.manifest.seq) ∉ mk.liveEpochs`,
and `(d, m_z.manifest.seq) ∉ mk.liveWalBaseSeqs`,
`deleteManifest s.lease d m_z.manifest.compactorEpoch m_z.manifest.seq` IS
allowed, removes `m_z` from `s'.manifests`, AND preserves `CatalogInv`! -/
theorem zombie_manifest_reclaimable [DecidableEq ι] {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (valid : tm.Valid) {packDomain : ι → Domains.Domain}
    {g : Graph α} {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {m_z m' : StoredManifest ι α} {mk : CatalogMark ι α}
    (hZMem : m_z ∈ s.manifests)
    (hZStale : m_z.manifest.compactorEpoch < s.compactorEpoch m_z.manifest.domain)
    (hMarkEq : s.mark = some mk)
    (hNotLiveEp : (m_z.manifest.domain, m_z.manifest.compactorEpoch, m_z.manifest.seq) ∉ mk.liveEpochs)
    (hNotLiveWal : (m_z.manifest.domain, m_z.manifest.seq) ∉ mk.liveWalBaseSeqs)
    (hZGrace : m_z.createdAt + tm.grace ≤ mk.taken)
    (hm'Acc : m' ∈ acceptedManifestsIn s m_z.manifest.domain)
    (hm'List : m'.createdAt + tm.listLag < mk.taken)
    (hm'Grace : m'.createdAt + tm.grace ≤ mk.taken) :
    let ev := CatalogEvent.deleteManifest s.lease m_z.manifest.domain
      m_z.manifest.compactorEpoch m_z.manifest.seq
    let s' := catalogApply tm s ev
    CatalogAllowed hash authScheme tm packDomain g variantObjects s ev ∧
      m_z ∉ s'.manifests ∧
      CatalogInv hash authScheme tm packDomain g variantObjects s' := by
  obtain ⟨hm'Mem, hDom', hEp'⟩ := inv.mem_acceptedIn_iff.mp hm'Acc
  have hPos : 0 < s.latestSeq m_z.manifest.domain := by
    have hWf := (inv.manifests_wf m' hm'Mem).2.2 (by rw [hDom']; exact hEp')
    rw [hDom'] at hWf; omega
  have hMaxEq : maxEpochIn s m_z.manifest.domain = s.compactorEpoch m_z.manifest.domain :=
    inv.maxEpochIn_eq hPos
  have hAllow : CatalogAllowed hash authScheme tm packDomain g variantObjects s
      (.deleteManifest s.lease m_z.manifest.domain m_z.manifest.compactorEpoch m_z.manifest.seq) := by
    refine ⟨rfl, mk, hMarkEq, hNotLiveEp, hNotLiveWal, .inr ⟨?_, ?_, m', hm'Acc, hm'List, hm'Grace⟩⟩
    · rw [hMaxEq]; exact hZStale
    · intro m hm hDom hEp hSeq
      have hEq := inv.manifests_unique_key m hm m_z hZMem hDom hEp hSeq
      subst hEq
      exact hZGrace
  refine ⟨hAllow, ?_, inv.step valid ⟨_, hAllow, rfl⟩⟩
  simp [catalogApply]

/-- **Quiescent-Domain Reclaim of Same-`seq` Stale Zombie (`stale_zombie_same_seq_as_latest_reclaimable_quiescent`):**
Even when a domain is completely quiescent (no new compactions) and its current
latest accepted manifest `live` is actively pinned in `mk.liveEpochs` as
`(d, live.manifest.compactorEpoch, live.manifest.seq) ∈ mk.liveEpochs`, a
stale-epoch zombie `m_z` colliding on the EXACT same sequence
(`m_z.manifest.seq = live.manifest.seq`, `m_z.manifest.compactorEpoch < live.manifest.compactorEpoch`)
IS cleanly reclaimable once aged past `tm.grace` (provided no stored WAL pins
`live.manifest.seq`), because `mk.liveEpochs` distinguishes `(domain, compactorEpoch, seq)`! -/
theorem stale_zombie_same_seq_as_latest_reclaimable_quiescent [DecidableEq ι] {hash : Hash}
    {authScheme : Authz.Scheme} {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {m_z live : StoredManifest ι α} {mk : CatalogMark ι α}
    (hZMem : m_z ∈ s.manifests)
    (hLiveAcc : live ∈ acceptedManifestsIn s m_z.manifest.domain)
    (hSameSeq : m_z.manifest.seq = live.manifest.seq)
    (hZStale : m_z.manifest.compactorEpoch < live.manifest.compactorEpoch)
    (hMarkEq : s.mark = some mk)
    (hLiveOnlyEp : ∀ e ∈ mk.liveEpochs, e.1 = m_z.manifest.domain → e.2.1 = live.manifest.compactorEpoch)
    (hNotLiveWal : (m_z.manifest.domain, live.manifest.seq) ∉ mk.liveWalBaseSeqs)
    (hZGrace : m_z.createdAt + tm.grace ≤ mk.taken)
    (hLiveList : live.createdAt + tm.listLag < mk.taken)
    (hLiveGrace : live.createdAt + tm.grace ≤ mk.taken) :
    let ev := CatalogEvent.deleteManifest s.lease m_z.manifest.domain
      m_z.manifest.compactorEpoch m_z.manifest.seq
    let s' := catalogApply tm s ev
    CatalogAllowed hash authScheme tm packDomain g variantObjects s ev ∧
      m_z ∉ s'.manifests ∧
      live ∈ acceptedManifestsIn s' m_z.manifest.domain ∧
      CatalogInv hash authScheme tm packDomain g variantObjects s' := by
  obtain ⟨hLiveMem, hLiveDom, hLiveEp⟩ := inv.mem_acceptedIn_iff.mp hLiveAcc
  have hNotLiveEp : (m_z.manifest.domain, m_z.manifest.compactorEpoch, m_z.manifest.seq) ∉ mk.liveEpochs := by
    intro hIn
    have hEq : m_z.manifest.compactorEpoch = live.manifest.compactorEpoch := hLiveOnlyEp _ hIn rfl
    omega
  have hRecl := zombie_manifest_reclaimable valid inv hZMem (hLiveEp ▸ hZStale)
    hMarkEq hNotLiveEp (hSameSeq ▸ hNotLiveWal) hZGrace hLiveAcc hLiveList hLiveGrace
  refine ⟨hRecl.1, hRecl.2.1, ?_, hRecl.2.2⟩
  have hInv' := hRecl.2.2
  refine hInv'.mem_acceptedIn_iff.mpr ⟨?_, hLiveDom, ?_⟩
  · refine List.mem_filter.mpr ⟨hLiveMem, ?_⟩
    have hNeEp : (live.manifest.compactorEpoch == m_z.manifest.compactorEpoch) = false :=
      beq_false_of_ne (by omega)
    simp [hNeEp]
  · simpa [catalogApply] using hLiveEp

/-- **Delayed Zombie on GC-Vacated `seq` Is Harmless & Reclaimed (`zombie_on_gc_vacated_seq_reclaimed`):**
Starting from ANY `CatalogInv` state `s` where `handoff` and `live` are accepted
manifests in domain `d` (`handoff.manifest.seq < live.manifest.seq`,
`handoff.manifest.compactorEpoch = live.manifest.compactorEpoch = s.compactorEpoch d`),
a delayed pre-handoff zombie `zombieM` (`0 < zombieM.manifest.compactorEpoch < s.compactorEpoch d`)
landing on a **GC-vacated sequence `0 < zombieM.manifest.seq < handoff.manifest.seq`**:
1. Is admitted by `zombieCompact [] zombieM` (`CatalogAllowed`) and preserves `CatalogInv`;
2. Does NOT brick `Multimap.resolveLatestManifest` (which still returns `some live.manifest`!);
3. After `tick tm.grace` and a complete mark `mk` excluding `(d, zombieM.manifest.compactorEpoch, zombieM.manifest.seq)`
   and `(d, zombieM.manifest.seq)` from `liveWalBaseSeqs`,
   is cleanly reclaimed by `deleteManifest s.lease d zombieM.manifest.compactorEpoch zombieM.manifest.seq`
   while preserving `CatalogInv`! -/
theorem zombie_on_gc_vacated_seq_reclaimed [DecidableEq ι] {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (valid : tm.Valid) {packDomain : ι → Domains.Domain}
    {g : Graph α} {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {expectedCatalogId : Bytes} {isTrusted : Manifest → Bool}
    {handoff live zombieM : StoredManifest ι α}
    (hHAcc : handoff ∈ acceptedManifestsIn s zombieM.manifest.domain)
    (hLAcc : live ∈ acceptedManifestsIn s zombieM.manifest.domain)
    (hHStore : handoff.manifest.catalogId = expectedCatalogId)
    (hHWf : handoff.manifest.wellFormed = true) (hHTrust : isTrusted handoff.manifest = true)
    (hLStore : live.manifest.catalogId = expectedCatalogId)
    (hLWf : live.manifest.wellFormed = true) (hLTrust : isTrusted live.manifest = true)
    (hZStore : zombieM.manifest.catalogId = expectedCatalogId)
    (hZWf : zombieM.manifest.wellFormed = true) (hZTrust : isTrusted zombieM.manifest = true)
    (hZPosEp : 0 < zombieM.manifest.compactorEpoch)
    (hZStale : zombieM.manifest.compactorEpoch < s.compactorEpoch zombieM.manifest.domain)
    (hZPosSeq : 0 < zombieM.manifest.seq)
    (hZVacated : zombieM.manifest.seq < handoff.manifest.seq)
    (hSeqHL : handoff.manifest.seq < live.manifest.seq)
    (hZNotPred : zombieM.manifest.seq ≠ handoff.manifest.prevSeq ∨
      manifestHash zombieM.manifest ≠ handoff.manifest.prevManifestHash)
    (hZFresh : ∀ m ∈ s.manifests, m.manifest.domain = zombieM.manifest.domain →
      m.manifest.compactorEpoch = zombieM.manifest.compactorEpoch →
      m.manifest.seq ≠ zombieM.manifest.seq)
    (hZCreated : zombieM.createdAt = s.storeNow)
    (hAcceptHL : acceptManifest (some handoff.manifest) live.manifest = true) :
    let d := zombieM.manifest.domain
    let s₁ := catalogApply tm s (.zombieCompact [] zombieM)
    let s₂ := catalogApply tm s₁ (.tick tm.grace)
    CatalogAllowed hash authScheme tm packDomain g variantObjects s (.zombieCompact [] zombieM) ∧
      CatalogInv hash authScheme tm packDomain g variantObjects s₁ ∧
      resolveLatestManifest expectedCatalogId d isTrusted (some handoff.manifest)
        [zombieM.manifest, live.manifest] = some live.manifest ∧
      (∀ mk : CatalogMark ι α,
        CatalogAllowed hash authScheme tm packDomain g variantObjects s₂ (.mark s₂.lease mk) →
        (d, zombieM.manifest.compactorEpoch, zombieM.manifest.seq) ∉ mk.liveEpochs →
        (d, zombieM.manifest.seq) ∉ mk.liveWalBaseSeqs →
        let s₃ := catalogApply tm s₂ (.mark s₂.lease mk)
        let delEv := CatalogEvent.deleteManifest s₃.lease d
          zombieM.manifest.compactorEpoch zombieM.manifest.seq
        CatalogAllowed hash authScheme tm packDomain g variantObjects s₃ delEv ∧
          zombieM ∉ (catalogApply tm s₃ delEv).manifests ∧
          CatalogInv hash authScheme tm packDomain g variantObjects (catalogApply tm s₃ delEv)) := by
  obtain ⟨hHMem, hHDom, hHEp⟩ := inv.mem_acceptedIn_iff.mp hHAcc
  obtain ⟨hLMem, hLDom, hLEp⟩ := inv.mem_acceptedIn_iff.mp hLAcc
  have hPos : 0 < s.latestSeq zombieM.manifest.domain := by
    have hWf := (inv.manifests_wf handoff hHMem).2.2 (by rw [hHDom]; exact hHEp)
    rw [hHDom] at hWf; omega
  have hAllowZ : CatalogAllowed hash authScheme tm packDomain g variantObjects s
      (.zombieCompact [] zombieM) :=
    ⟨hPos, hZPosEp, hZStale, hZPosSeq, hZCreated, hZFresh, fun _ h => nomatch h⟩
  have hInv₁ : CatalogInv hash authScheme tm packDomain g variantObjects
      (catalogApply tm s (.zombieCompact [] zombieM)) :=
    inv.step valid ⟨_, hAllowZ, rfl⟩
  have hRes : resolveLatestManifest expectedCatalogId zombieM.manifest.domain isTrusted
      (some handoff.manifest) [zombieM.manifest, live.manifest] = some live.manifest :=
    resolveLatest_ignores_lower_epoch_zombie_any_seq hHStore hHDom hHWf hHTrust
      hZStore rfl hZWf hZTrust hLStore hLDom hLWf hLTrust (hHEp.trans hLEp.symm)
      (by omega) hSeqHL hZNotPred hAcceptHL
  refine ⟨hAllowZ, hInv₁, hRes, ?_⟩
  intro mk hAllowMk hNotLive hNotLiveWal
  let s₂ := catalogApply tm (catalogApply tm s (.zombieCompact [] zombieM)) (.tick tm.grace)
  have hInv₂ : CatalogInv hash authScheme tm packDomain g variantObjects s₂ :=
    hInv₁.step valid ⟨.tick tm.grace, trivial, rfl⟩
  have hInv₃ : CatalogInv hash authScheme tm packDomain g variantObjects
      (catalogApply tm s₂ (.mark s₂.lease mk)) :=
    hInv₂.step valid ⟨.mark s₂.lease mk, hAllowMk, rfl⟩
  have hLAcc₃ : live ∈ acceptedManifestsIn
      (catalogApply tm s₂ (.mark s₂.lease mk)) zombieM.manifest.domain := by
    have hAccZ := acceptedManifestsIn_zombie inv (newPacks := []) (z := zombieM) hPos hZStale
      zombieM.manifest.domain
    simpa [s₂, catalogApply] using hAccZ.symm ▸ hLAcc
  have hMkTaken : mk.taken = s.storeNow + tm.grace := by
    simpa [s₂, catalogApply] using hAllowMk.2.1
  have hLCrLe : live.createdAt ≤ s.storeNow := (inv.manifests_wf live hLMem).2.1
  have hLagLtGrace : tm.listLag < tm.grace := by
    have h1 := valid.grace_exceeds_writer
    omega
  exact zombie_manifest_reclaimable valid hInv₃
    (m_z := zombieM) (m' := live) (mk := mk)
    (by simp [s₂, catalogApply])
    (by simpa [s₂, catalogApply] using hZStale)
    (by simp [s₂, catalogApply])
    hNotLive
    hNotLiveWal
    (by omega)
    hLAcc₃
    (by omega)
    (by omega)

/-- **Deduplication-vs-GC TOCTOU Freedom (Across Arbitrary `deletePack` Steps):**
In ANY state satisfying `CatalogInv`, executing an allowed `deletePack` preserves
`CatalogInv` AND keeps every object deduplicated by an in-TTL active writer AND
every object reachable from any stored WAL segment or ref (current or
grace-retained) `ReadableIn` its owner domain! -/
theorem catalog_gc_no_dedup_toctou [DecidableEq ι] {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (valid : tm.Valid) {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {epoch : Nat} {pid : ι}
    (hAllow : CatalogAllowed hash authScheme tm packDomain g variantObjects s (.deletePack epoch pid)) :
    let s' := catalogApply tm s (.deletePack epoch pid)
    CatalogInv hash authScheme tm packDomain g variantObjects s' ∧
      (∀ w ∈ s'.writers, s'.storeNow ≤ w.startedAt + tm.writerTtl →
        ∀ o ∈ w.deduped, ReadableIn packDomain w.domain s'.packs o) ∧
      (∀ w ∈ s'.wals,
        ∀ o, Reachable g w.contentIds o → ReadableIn packDomain w.domain s'.packs o) ∧
      (∀ r ∈ s'.refs,
        ∀ o, Reachable g (r.activeObjects tm s'.storeNow) o → ReadableIn packDomain r.domain s'.packs o) := by
  intro s'
  have hInv' : CatalogInv hash authScheme tm packDomain g variantObjects s' :=
    inv.step valid ⟨.deletePack epoch pid, hAllow, rfl⟩
  refine ⟨hInv',
    fun w hw hTtl o ho => hInv'.rootedIn_readableIn valid (.inr (.inr (.inr (.inl ⟨w, hw, rfl, hTtl, ho⟩)))),
    fun w hw o hReach => hInv'.rootedIn_readableIn valid (.inr (.inr (.inl ⟨w, hw, rfl, hReach⟩))),
    fun r hr o hReach => hInv'.rootedIn_readableIn valid (.inl ⟨r, hr, rfl, hReach⟩)⟩

/-- **Silent WAL-Gap Freedom under Decoupled GC (Using `CatalogInv`!):** -/
theorem catalog_gc_no_silent_wal_gap [DecidableEq ι] {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (valid : tm.Valid) {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {epoch : Nat} {domain : Domains.Domain} {writer : Bytes} {seq : Nat}
    (hAllow : CatalogAllowed hash authScheme tm packDomain g variantObjects s (.deleteWal epoch domain writer seq)) :
    (∀ r ∈ s.readers, r.domain = domain → s.storeNow ≤ r.loadedAt + tm.readerTtl →
      ∃ m_r ∈ s.manifests, m_r.manifest.domain = domain ∧ m_r.manifest.seq = r.manifestSeq ∧
        seq ≤ (m_r.manifest.watermarkOf writer).seq) ∧
    (∀ (wm₀ wm₁ : Wal.Watermark) (nextPs : Wal.PulledSegment),
      wm₀.seq < wm₁.seq →
      nextPs.segment.header.writerId = writer →
      nextPs.segment.header.seq = wm₁.seq + 1 →
      nextPs.segment.header.prevWalHash = wm₁.walHash →
      Wal.scanWriterChain writer wm₀ [nextPs] = .gapDetected writer (wm₀.seq + 1) ∧
        Wal.scanWriterChain writer wm₁ [nextPs] =
          .ok (Wal.attributeSegment nextPs) ⟨wm₁.seq + 1, Wal.segmentHash nextPs.segment⟩) := by
  have hGraceR := valid.grace_exceeds_reader
  obtain ⟨_, m_c, hm_cAcc, _, hGraceMc, hSeqLeMc⟩ := hAllow
  obtain ⟨hm_c, hDomMc, hEpMc⟩ := inv.mem_acceptedIn_iff.mp hm_cAcc
  constructor
  · intro r hr hDomR hTtl
    obtain ⟨m_r, hm_r, hDomMr, _, hSeqEq, hFresh, hEpLtSeq, hEpSafe⟩ := (inv.readers_wf r hr).2.2 hTtl
    refine ⟨m_r, hm_r, hDomMr.trans hDomR, hSeqEq, ?_⟩
    by_cases hLt : m_r.manifest.seq < m_c.manifest.seq
    · have hLoadedLe := hFresh m_c (hDomR.symm ▸ hm_cAcc) (by omega)
      omega
    · by_cases hEq : m_r.manifest.seq = m_c.manifest.seq
      · have hEpMrLe := (inv.manifests_wf m_r hm_r).1
        rw [hDomMr, hDomR] at hEpMrLe
        have hEpMrEq : m_r.manifest.compactorEpoch = m_c.manifest.compactorEpoch := by
          by_cases hLtEp : m_r.manifest.compactorEpoch < m_c.manifest.compactorEpoch
          · have hSeqLt := (hEpLtSeq m_c (hDomR.symm ▸ hm_cAcc) hLtEp).1
            omega
          · omega
        have hSame := inv.manifests_unique_key m_r hm_r m_c hm_c
          ((hDomMr.trans hDomR).trans hDomMc.symm) hEpMrEq hEq
        rw [hSame]; exact hSeqLeMc
      · have hGt : m_c.manifest.seq < m_r.manifest.seq := by omega
        have hEpMr := hEpSafe m_c (hDomR.symm ▸ hm_cAcc) (by omega)
        have hWmMono := (inv.manifests_order m_c hm_c m_r hm_r
          (hDomMc.trans (hDomMr.trans hDomR).symm)
          (by rw [hDomMc]; exact hEpMc) (by rw [hDomMr]; exact hEpMr) hGt).2 writer
        exact Nat.le_trans hSeqLeMc hWmMono
  · intro wm₀ wm₁ nextPs hAdv hW hSeq hPrev
    exact Wal.stale_l1_trimmed_wal_detected hAdv hW hSeq hPrev

/-- **Root-Expiry Token Recall Enforcement:** `addRecall` refuses any `.tokenId`
recall whose `tokenExpiry` is shorter than `root.expiry` (blocking premature
pruning via an attenuated `Caveat.before` timestamp!). -/
theorem addRecall_token_refuses_attenuated_expiry {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    {domain? : Option Domains.Domain}
    {id : Digest} {attenuatedExp : Nat} {reason : Bytes} {recalledAt : Nat}
    {root : Authz.RootBlock} (hShort : attenuatedExp < root.expiry) :
    ¬ CatalogAllowed hash authScheme tm packDomain g variantObjects s
      (.addRecall domain? ⟨.tokenId id attenuatedExp, reason, recalledAt⟩ (some root)) := by
  intro hAllow
  obtain ⟨_, _, r, hEq, _, hCov⟩ := hAllow
  cases hEq
  have ⟨_, hLe⟩ := hCov id attenuatedExp rfl
  omega

/-- **No Fake-Root Bypass for `addRecall`:** Under collision-free `hash` and the
concrete CBOR token encoding `Format.Token.scheme verify env`, if `realRoot` is
wire-well-formed and `entry` targets `realRoot`'s `tokenId` with an attenuated
expiry `attenuatedExp < realRoot.expiry`, then **no** `root? : Option Authz.RootBlock`
(not even a forged `dummyRoot` with `expiry = 0`!) can satisfy `CatalogAllowed`! -/
theorem addRecall_token_no_fake_root_bypass {hash : Hash} (cf : CollisionFree hash)
    (verify : Authz.Key → Bytes → Authz.Signature → Bool) (env : Format.Token.Envelope)
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    {domain? : Option Domains.Domain}
    {realRoot : Authz.RootBlock} (hRealWf : (Format.Token.Message.root realRoot).wellFormed = true)
    {entry : Provenance.RecallEntry} {attenuatedExp : Nat}
    (hTarget : entry.target =
      .tokenId (hash .token ((Format.Token.scheme verify env).encode (.root realRoot))) attenuatedExp)
    (hAtten : attenuatedExp < realRoot.expiry) :
    ∀ root? : Option Authz.RootBlock,
      ¬ CatalogAllowed hash (Format.Token.scheme verify env) tm packDomain g variantObjects s
        (.addRecall domain? entry root?) := by
  intro root? hAllow
  simp only [CatalogAllowed, CatalogAllowedWith, hTarget] at hAllow
  obtain ⟨_, _, fakeRoot, _, hCov⟩ := hAllow
  exact Provenance.tokenRecallCoversRoot_no_fake_root cf verify env hRealWf hTarget hAtten fakeRoot hCov

/-- Any `.tokenId` recall admitted by `CatalogAllowed (.addRecall domain? entry (some root))`
CANNOT be pruned by `pruneRecall` (either global or per-domain) while
`s.storeNow < root.expiry + max tm.listLag tm.grace`. -/
theorem addRecall_token_not_pruned_before_root_expiry {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    {domain? : Option Domains.Domain}
    {entry : Provenance.RecallEntry} {root : Authz.RootBlock}
    {id : Digest} {exp : Nat}
    (hTarget : entry.target = .tokenId id exp)
    (hAllow : CatalogAllowed hash authScheme tm packDomain g variantObjects s (.addRecall domain? entry (some root)))
    (hBefore : s.storeNow < root.expiry + max tm.listLag tm.grace) :
    Provenance.mayPruneTombstone entry (catalogDrainState tm s) = false ∧
      ∀ d, Provenance.mayPruneTombstone entry (catalogDrainStateFor tm s d) = false := by
  simp only [CatalogAllowed, CatalogAllowedWith, hTarget] at hAllow
  obtain ⟨_, _, r, hEq, _, hCov⟩ := hAllow
  cases hEq
  have ⟨_, hRootLe⟩ := hCov id exp hTarget
  exact ⟨Provenance.token_recall_not_pruned_before_expiry_and_grace entry (catalogDrainState tm s)
      hTarget (.inr (by dsimp [catalogDrainState]; omega)),
    fun d => Provenance.token_recall_not_pruned_before_expiry_and_grace entry
      (catalogDrainStateFor tm s d) hTarget (.inr (by dsimp [catalogDrainStateFor]; omega))⟩

/-! ## Two-Phase L1 Eviction, Recall Draining & Unconditional Anti-Resurrection -/

/-- Helper: `isRecalled (effectiveRecalls s d) v = true` iff `v` is recalled in
either `s.globalRecalls` or `s.domainRecalls d`. -/
theorem isRecalled_effective_iff (s : CatalogState ι α) (d : Domains.Domain) (v : Provenance.Variant) :
    Provenance.isRecalled (effectiveRecalls s d) v = true ↔
      Provenance.isRecalled s.globalRecalls v = true ∨
      Provenance.isRecalled (s.domainRecalls d) v = true := by
  simp [effectiveRecalls, Provenance.isRecalled]

/-- Helper: `pruneRecalls` preserves `isRecalled` whenever `v` is still present
in a listed manifest of `drain` OR in a pre-expiry WAL of `drain`. -/
private theorem pruneRecalls_preserves_if_present
    {rs : Provenance.RecallSet} {drain : Provenance.DrainState} {v : Provenance.Variant}
    (hKeep :
      v ∈ drain.l1Variants ∨
      (∃ wCreated : Nat,
        (∀ r ∈ rs.entries, ∀ id exp, r.target = .tokenId id exp → r.matches v = true →
          wCreated < exp) ∧
        (wCreated + drain.listLag < drain.now → v ∈ drain.listedWalVariants)))
    (hRec : Provenance.isRecalled rs v = true) :
    Provenance.isRecalled (Provenance.pruneRecalls rs drain) v = true := by
  rcases hKeep with hL1 | ⟨wCreated, hBefore, hWalListed⟩
  · exact Provenance.anti_resurrection rs drain (.inl hL1) hRec
  · simp only [Provenance.pruneRecalls, Provenance.isRecalled, List.any_eq_true] at hRec ⊢
    obtain ⟨r, hrMem, hrMatch⟩ := hRec
    have hNotPruned : Provenance.mayPruneTombstone r drain = false := by
      unfold Provenance.mayPruneTombstone
      cases hT : r.target with
      | contentDigest _ => rfl
      | unsignedPayload _ => rfl
      | tokenId id exp =>
        by_cases hExpPassed : exp + max drain.listLag drain.grace ≤ drain.now
        · have hWlt : wCreated < exp := hBefore r hrMem id exp hT hrMatch
          have hLeMax : drain.listLag ≤ max drain.listLag drain.grace := Nat.le_max_left _ _
          have hInWal : v ∈ drain.listedWalVariants := hWalListed (by omega)
          have hFalse : (drain.listedWalVariants.all fun u => !r.matches u) = false :=
            List.all_eq_false.mpr ⟨v, hInWal, by simp [hrMatch]⟩
          simp [hFalse]
        · simpa [Provenance.mayPruneTombstone, hT] using
            Provenance.token_recall_not_pruned_before_expiry_and_grace r drain hT (.inr (by omega))
    exact ⟨r, List.mem_filter.mpr ⟨hrMem, by simp [hNotPruned]⟩, hrMatch⟩

/-- **Oracle-Free Per-Domain Recall Anti-Resurrection (Single Step):**
As long as `v` is present in ANY listed manifest of domain `d` OR in ANY WAL of
domain `d` created before every matching `.tokenId` recall expiry, NO allowed
`CatalogStep` (including both global and per-domain `pruneRecall`) can drop
`Provenance.isRecalled (effectiveRecalls s d) v = true`. -/
theorem catalog_anti_resurrection_step [DecidableEq ι] {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α}
    {s s' : CatalogState ι α} {d : Domains.Domain} {v : Provenance.Variant}
    (hPresent :
      (∃ m ∈ s.manifests, m.manifest.domain = d ∧ m.createdAt + tm.listLag < s.storeNow ∧ v ∈ m.variants) ∨
      (∃ w ∈ s.wals, w.domain = d ∧ v ∈ w.variants ∧
        ∀ r ∈ (effectiveRecalls s d).entries, ∀ id exp, r.target = .tokenId id exp → r.matches v = true →
          w.createdAt < exp))
    (hRecalled : Provenance.isRecalled (effectiveRecalls s d) v = true)
    (hStep : CatalogStep hash authScheme tm packDomain g variantObjects s s') :
    Provenance.isRecalled (effectiveRecalls s' d) v = true := by
  obtain ⟨e, _, rfl⟩ := hStep
  cases e with
  | putRef _ | deleteRef _ _ | refWriterHas _ _ _ | refWriterRead _ _ _ _
  | refWriterUpload _ _ _ | refCommit _ _ _ _ | refWriterAbandon _
  | writerStart _ _ _ _ | writerDedup _ _ _
  | writerFinish _ _ | readerLoad _ _ | compact _ _ | zombieCompact _ _
  | mark _ _ | markStart _ | markEnd _ _ | tombstonePack _ _ | restorePack _ _ | deleteWal _ _ _ _
  | deletePack _ _ | deleteManifest _ _ _ | createProbe _
  | deleteProbe _ _ | takeover | tick _ =>
    exact hRecalled
  | writerAppendWal domain writerId _ _ _ _ =>
    dsimp only [catalogApply]
    cases s.writers.find? fun w => w.domain == domain && w.writerId == writerId <;> exact hRecalled
  | addRecall domain? entry _ =>
    rw [isRecalled_effective_iff] at hRecalled ⊢
    cases domain? with
    | none =>
      rcases hRecalled with hG | hD
      · exact .inl (by
          simp only [catalogApply, Provenance.isRecalled, List.any_cons, Bool.or_eq_true]
          exact .inr hG)
      · exact .inr hD
    | some d' =>
      by_cases hEq : d = d'
      · subst hEq
        rcases hRecalled with hG | hD
        · exact .inl hG
        · exact .inr (by
            simp only [catalogApply, beq_self_eq_true, ↓reduceIte,
              Provenance.isRecalled, List.any_cons, Bool.or_eq_true]
            exact .inr hD)
      · have hB : (d == d') = false := beq_false_of_ne hEq
        simp only [catalogApply, hB, Bool.false_eq_true, ↓reduceIte]
        exact hRecalled
  | pruneRecall _ domain? =>
    rw [isRecalled_effective_iff] at hRecalled ⊢
    cases domain? with
    | none =>
      rcases hRecalled with hG | hD
      · refine .inl (pruneRecalls_preserves_if_present ?_ hG)
        rcases hPresent with ⟨m, hm, _, hListed, hv⟩ | ⟨w, hw, _, hv, hBefore⟩
        · exact .inl (List.mem_flatMap.mpr ⟨m, List.mem_filter.mpr ⟨hm, by simp [hListed]⟩, hv⟩)
        · refine .inr ⟨w.createdAt,
            fun r hr id exp hT hM => hBefore r (List.mem_append_left _ hr) id exp hT hM,
            fun hL => ?_⟩
          dsimp only [catalogDrainState] at hL ⊢
          exact List.mem_flatMap.mpr ⟨w, List.mem_filter.mpr ⟨hw, by simp [hL]⟩, hv⟩
      · exact .inr hD
    | some d' =>
      by_cases hEq : d = d'
      · subst hEq
        rcases hRecalled with hG | hD
        · exact .inl hG
        · simp only [catalogApply, beq_self_eq_true, ↓reduceIte]
          refine .inr (pruneRecalls_preserves_if_present ?_ hD)
          rcases hPresent with ⟨m, hm, hDomM, hListed, hv⟩ | ⟨w, hw, hDomW, hv, hBefore⟩
          · exact .inl (List.mem_flatMap.mpr
              ⟨m, List.mem_filter.mpr ⟨hm, by simp [hDomM, hListed]⟩, hv⟩)
          · refine .inr ⟨w.createdAt,
              fun r hr id exp hT hM => hBefore r (List.mem_append_right _ hr) id exp hT hM,
              fun hL => ?_⟩
            dsimp only [catalogDrainStateFor] at hL ⊢
            exact List.mem_flatMap.mpr ⟨w, List.mem_filter.mpr ⟨hw, by simp [hDomW, hL]⟩, hv⟩
      · have hB : (d == d') = false := beq_false_of_ne hEq
        simp only [catalogApply, hB, Bool.false_eq_true, ↓reduceIte]
        exact hRecalled

/-- Under collision-free `hash` and concrete `Format.Token.scheme verify env`,
any two wire-well-formed `Authz.RootBlock`s whose token IDs collide are equal. -/
private theorem rootBlock_eq_of_tokenId_eq {hash : Hash} (cf : CollisionFree hash)
    (verify : Authz.Key → Bytes → Authz.Signature → Bool) (env : Format.Token.Envelope)
    {r₁ r₂ : Authz.RootBlock}
    (hw₁ : (Format.Token.Message.root r₁).wellFormed = true)
    (hw₂ : (Format.Token.Message.root r₂).wellFormed = true)
    (hEq : hash .token ((Format.Token.scheme verify env).encode (.root r₁)) =
      hash .token ((Format.Token.scheme verify env).encode (.root r₂))) :
    r₁ = r₂ := by
  have hEnc := (cf _ _ _ _ hEq).2
  have hPre : Authz.Preimage.root r₁ = Authz.Preimage.root r₂ :=
    Format.Token.encode_injective verify env hw₁ hw₂ hEnc
  cases hPre
  rfl

/-- Under `CatalogInv` + `CollisionFree hash` + concrete `Format.Token.scheme`,
every stored WAL carrying a variant `v` matched by an active `.tokenId tok exp`
recall was cryptographically written strictly before `exp` (`w.createdAt < exp`),
with ZERO trace axioms! -/
private theorem wal_created_lt_tokenRecall_expiry {hash : Hash} (cf : CollisionFree hash)
    (verify : Authz.Key → Bytes → Authz.Signature → Bool) (env : Format.Token.Envelope)
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash (Format.Token.scheme verify env) tm packDomain g variantObjects s)
    {d : Domains.Domain} {w : StoredWal ι α} {v : Provenance.Variant}
    {r : Provenance.RecallEntry} {tok : Digest} {exp : Nat}
    (hw : w ∈ s.wals) (hv : v ∈ w.variants)
    (hr : r ∈ (effectiveRecalls s d).entries)
    (hTarget : r.target = .tokenId tok exp) (hMatch : r.matches v = true) :
    w.createdAt < exp := by
  have hrIn : r ∈ s.globalRecalls.entries ∨ ∃ d', r ∈ (s.domainRecalls d').entries := by
    simp only [effectiveRecalls, List.mem_append] at hr
    rcases hr with hG | hD
    · exact .inl hG
    · exact .inr ⟨d, hD⟩
  have hRecWf := (inv.recalls_wf r hrIn).2.2
  rw [hTarget] at hRecWf
  obtain ⟨root, hRootWf, hCov⟩ := hRecWf
  obtain ⟨hTokEq, hExpGe⟩ := hCov tok exp hTarget
  obtain ⟨hWalRootWf, hWalLtExp, hWalTok⟩ := inv.wal_tokens_wf w hw
  have hVarTok : v.writerTokenId =
      hash .token ((Format.Token.scheme verify env).encode (.root w.segment.header.token.root)) :=
    hWalTok v hv
  have hMatchEq : v.writerTokenId = tok := by
    simpa [Provenance.RecallEntry.matches, hTarget] using hMatch
  have hRootEq := rootBlock_eq_of_tokenId_eq cf verify env hWalRootWf hRootWf
    (hVarTok.symm.trans (hMatchEq.trans hTokEq))
  rw [hRootEq] at hWalLtExp
  omega

/-- Two-phase anti-resurrection invariant for a variant `v` in domain `d`
supporting non-append-only L1 eviction, compactor epoch bumps, active readers,
AND safe `.tokenId` recall draining — with **ZERO** trace axioms and **ZERO**
pre-recall monotonicity assumption:
* **Phase 1 (Actively recalled):** some recall `r ∈ (effectiveRecalls s d).entries`
  matches `v`, anchored at the recall-time sequence/epoch watermarks `(seq₀, epoch₀)`:
  - every accepted manifest at `seq ≤ seq₀` was created at or before `r.recalledAt`,
  - unidirectional eviction (`v ∉ m₁.variants → v ∉ m₂.variants`) holds strictly
    for post-recall manifests (`seq₀ ≤ m₁.manifest.seq < m₂.manifest.seq`), so
    pre-recall history where `v` was introduced at any `k > 1` is unrestricted,
  - every accepted manifest (or active reader's manifest) in `d` carrying `v` is
    backed by a manifest `m₀ ∈ s.manifests` in `d` carrying `v` that is either
    already listed or created at or before `r.recalledAt` (and anchored at
    `seq₀ ≤ m₀.manifest.seq ∧ epoch₀ ≤ m₀.manifest.compactorEpoch` for
    post-recall manifests `seq₀ < m.manifest.seq`).
* **Phase 2 (ONLY reachable after a `.tokenId` recall actually drained & pruned!):**
  `v.writerTokenId` is cryptographically bound to a wire-well-formed `Authz.RootBlock`
  whose `root.expiry ≤ s.storeNow` (so NO future `.writerAppendWal` can ever
  append `v` again!), AND `v` is completely absent from EVERY accepted manifest
  in `d`, EVERY active reader's manifest in `d` (even across epoch bumps!), AND
  EVERY stored WAL in `d`! -/
def VariantAccounted (hash : Hash) (authScheme : Authz.Scheme) (tm : CatalogTiming)
    (s : CatalogState ι α) (d : Domains.Domain) (v : Provenance.Variant) : Prop :=
  (∃ r ∈ (effectiveRecalls s d).entries, ∃ seq₀ epoch₀ : Nat, r.matches v = true ∧
    seq₀ ≤ s.latestSeq d ∧
    epoch₀ ≤ s.compactorEpoch d ∧
    (epoch₀ < s.compactorEpoch d → ∀ m ∈ acceptedManifestsIn s d, seq₀ < m.manifest.seq) ∧
    (∀ m ∈ acceptedManifestsIn s d, m.manifest.seq ≤ seq₀ → m.createdAt ≤ r.recalledAt) ∧
    (∀ m₁ ∈ acceptedManifestsIn s d, ∀ m₂ ∈ acceptedManifestsIn s d,
      seq₀ ≤ m₁.manifest.seq → m₁.manifest.seq < m₂.manifest.seq →
        v ∉ m₁.variants → v ∉ m₂.variants) ∧
    (∀ m ∈ acceptedManifestsIn s d, v ∈ m.variants →
      ∃ m₀ ∈ s.manifests, m₀.manifest.domain = d ∧ v ∈ m₀.variants ∧
        (m₀.createdAt + tm.listLag < s.storeNow ∨ m₀.createdAt ≤ r.recalledAt) ∧
        (seq₀ < m.manifest.seq → seq₀ ≤ m₀.manifest.seq ∧ epoch₀ ≤ m₀.manifest.compactorEpoch)) ∧
    (∀ rd ∈ s.readers, rd.domain = d → s.storeNow ≤ rd.loadedAt + tm.readerTtl →
      ∀ m ∈ s.manifests, m.manifest.domain = d →
        m.manifest.compactorEpoch = rd.manifestEpoch →
        m.manifest.seq = rd.manifestSeq → v ∈ m.variants →
        ∃ m₀ ∈ s.manifests, m₀.manifest.domain = d ∧ v ∈ m₀.variants ∧
          (m₀.createdAt + tm.listLag < s.storeNow ∨ m₀.createdAt ≤ r.recalledAt))) ∨
  ((∃ root : Authz.RootBlock,
      (Format.Token.Message.root root).wellFormed = true ∧
      v.writerTokenId = hash .token (authScheme.encode (.root root)) ∧
      root.expiry ≤ s.storeNow) ∧
    (∀ m ∈ acceptedManifestsIn s d, v ∉ m.variants) ∧
    (∀ rd ∈ s.readers, rd.domain = d → s.storeNow ≤ rd.loadedAt + tm.readerTtl →
      ∀ m ∈ s.manifests, m.manifest.domain = d →
        m.manifest.compactorEpoch = rd.manifestEpoch →
        m.manifest.seq = rd.manifestSeq → v ∉ m.variants) ∧
    (∀ w ∈ s.wals, w.domain = d → v ∉ w.variants))

/-- **Unconditional Establishment Upon Recall:** Immediately upon recalling `v`
via `addRecall` (at `r.recalledAt = s.storeNow`), `VariantAccounted` holds with
**ZERO** pre-recall monotonicity (`hMono`) assumption and **ZERO** pre-listing
wait — working for any variant introduced at any sequence `k ≥ 1`! -/
theorem VariantAccounted_of_recall {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {d : Domains.Domain} {v : Provenance.Variant} {r : Provenance.RecallEntry}
    (hr : r ∈ (effectiveRecalls s d).entries) (hMatch : r.matches v = true)
    (hRecNow : r.recalledAt = s.storeNow) :
    VariantAccounted hash authScheme tm s d v :=
  .inl ⟨r, hr, s.latestSeq d, s.compactorEpoch d, hMatch, Nat.le_refl _, Nat.le_refl _,
    fun hLt => absurd hLt (Nat.lt_irrefl _),
    fun m hm _ => by
      obtain ⟨hmMem, _, _⟩ := inv.mem_acceptedIn_iff.mp hm
      exact hRecNow ▸ (inv.manifests_wf m hmMem).2.1,
    fun m₁ _ m₂ hm₂ hGe hLt => by
      obtain ⟨hm₂Mem, hDom₂, hEp₂⟩ := inv.mem_acceptedIn_iff.mp hm₂
      have hLe := ((inv.manifests_wf m₂ hm₂Mem).2.2 (hDom₂.symm ▸ hEp₂)).2
      rw [hDom₂] at hLe
      omega,
    fun m hm hvm => by
      obtain ⟨hmMem, hDom, hEp⟩ := inv.mem_acceptedIn_iff.mp hm
      have hLe := ((inv.manifests_wf m hmMem).2.2 (hDom.symm ▸ hEp)).2
      rw [hDom] at hLe
      exact ⟨m, hmMem, hDom, hvm, .inr (hRecNow ▸ (inv.manifests_wf m hmMem).2.1), fun hGt => by omega⟩,
    fun _ _ _ _ m hm hDom _ _ hvm =>
      ⟨m, hm, hDom, hvm, .inr (hRecNow ▸ (inv.manifests_wf m hm).2.1)⟩⟩

/-- **Unconditional Single-Step Preservation of Two-Phase `VariantAccounted`:**
Under `CatalogInv`, `CatalogTiming.Valid`, `CollisionFree hash`, and the
concrete CBOR token encoding `Format.Token.scheme verify env`, EVERY allowed
`CatalogStep` preserves `VariantAccounted` — with **ZERO** `hNoPostDrainWal` or
`hNewRecallPreWal` trace assumptions! -/
theorem VariantAccounted.step [DecidableEq ι] {hash : Hash} (cf : CollisionFree hash)
    (verify : Authz.Key → Bytes → Authz.Signature → Bool) (env : Format.Token.Envelope)
    {tm : CatalogTiming} (valid : tm.Valid) {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α}
    {s s' : CatalogState ι α} {d : Domains.Domain} {v : Provenance.Variant}
    (inv : CatalogInv hash (Format.Token.scheme verify env) tm packDomain g variantObjects s)
    (hAcc : VariantAccounted hash (Format.Token.scheme verify env) tm s d v)
    (hStep : CatalogStep hash (Format.Token.scheme verify env) tm packDomain g variantObjects s s') :
    VariantAccounted hash (Format.Token.scheme verify env) tm s' d v := by
  have hGraceW := valid.grace_exceeds_writer
  obtain ⟨e, hAllow, rfl⟩ := hStep
  rcases hAcc with
    ⟨r, hrMem, seq₀, epoch₀, hrMatch, hSeq₀Le, hEp₀Le, hBump, hPre, hMono, hListAcc, hListRd⟩ |
    ⟨⟨root, hRootWf, hTokEq, hExpLe⟩, hNoMan, hNoRd, hNoWal⟩
  · -- Phase 1: actively recalled by witness `r ∈ (effectiveRecalls s d).entries`
    have hRecTrue : Provenance.isRecalled (effectiveRecalls s d) v = true :=
      List.any_eq_true.mpr ⟨r, hrMem, hrMatch⟩
    cases e with
    | putRef _ | deleteRef _ _ | refWriterHas _ _ _ | refWriterRead _ _ _ _
    | refWriterUpload _ _ _ | refCommit _ _ _ _ | refWriterAbandon _
    | writerStart _ _ _ _ | writerDedup _ _ _ | writerFinish _ _
    | mark _ _ | markStart _ | markEnd _ _ | tombstonePack _ _ | restorePack _ _
    | deleteWal _ _ _ _ | deletePack _ _ | createProbe _ | deleteProbe _ _ | takeover =>
      exact .inl ⟨r, hrMem, seq₀, epoch₀, hrMatch, hSeq₀Le, hEp₀Le, hBump, hPre, hMono, hListAcc, hListRd⟩
    | writerAppendWal domain writerId _ _ _ _ =>
      dsimp only [catalogApply]
      cases s.writers.find? fun w => w.domain == domain && w.writerId == writerId <;>
        exact .inl ⟨r, hrMem, seq₀, epoch₀, hrMatch, hSeq₀Le, hEp₀Le, hBump, hPre, hMono, hListAcc, hListRd⟩
    | readerLoad domain manifestSeq =>
      obtain ⟨⟨m₀, hm₀Acc, hSeq₀⟩, _⟩ := hAllow
      obtain ⟨hm₀Mem, hDom₀, hEp₀⟩ := inv.mem_acceptedIn_iff.mp hm₀Acc
      have hPos₀ : 0 < s.latestSeq domain := by
        have hWf₀ := (inv.manifests_wf m₀ hm₀Mem).2.2 (by rw [hDom₀]; exact hEp₀)
        rw [hDom₀] at hWf₀; omega
      have hMaxEq := inv.maxEpochIn_eq hPos₀
      refine .inl ⟨r, hrMem, seq₀, epoch₀, hrMatch, hSeq₀Le, hEp₀Le, hBump, hPre, hMono, hListAcc,
        fun rd hrd hDomRd hTtl m hm hDomM hEpM hSeqM hvm => ?_⟩
      rcases List.mem_cons.mp hrd with rfl | hrdOld
      · dsimp only at hDomRd hEpM hSeqM
        subst hDomRd
        have hSame := inv.manifests_unique_key m hm m₀ hm₀Mem (hDomM.trans hDom₀.symm)
          (hEpM.trans (hMaxEq.trans hEp₀.symm)) (hSeqM.trans hSeq₀.symm)
        rw [hSame] at hvm
        obtain ⟨mw, hmw, hDomW, hvmW, hTimeW, _⟩ := hListAcc m₀ hm₀Acc hvm
        exact ⟨mw, hmw, hDomW, hvmW, hTimeW⟩
      · exact hListRd rd hrdOld hDomRd hTtl m hm hDomM hEpM hSeqM hvm
    | tick elapsed =>
      refine .inl ⟨r, hrMem, seq₀, epoch₀, hrMatch, hSeq₀Le, hEp₀Le, hBump, hPre, hMono,
        fun m hm hvm => ?_, fun rd hrd hDomRd hTtl m hm hDomM hEpM hSeqM hvm => ?_⟩
      · obtain ⟨m₀, hm₀, hDom₀, hvm₀, hTime, hAnchor⟩ := hListAcc m hm hvm
        refine ⟨m₀, hm₀, hDom₀, hvm₀, ?_, hAnchor⟩
        rcases hTime with hL | hLe
        · exact .inl (by simp [catalogApply]; omega)
        · exact .inr hLe
      · obtain ⟨m₀, hm₀, hDom₀, hvm₀, hTime⟩ :=
          hListRd rd hrd hDomRd (by simp [catalogApply] at hTtl; omega) m hm hDomM hEpM hSeqM hvm
        refine ⟨m₀, hm₀, hDom₀, hvm₀, ?_⟩
        rcases hTime with hL | hLe
        · exact .inl (by simp [catalogApply]; omega)
        · exact .inr hLe
    | addRecall domain? entry root? =>
      have hrMem' : r ∈ (effectiveRecalls (catalogApply tm s (.addRecall domain? entry root?)) d).entries := by
        cases domain? with
        | none =>
          simp only [catalogApply, effectiveRecalls, List.mem_append, List.mem_cons] at hrMem ⊢
          rcases hrMem with hG | hD
          · exact .inl (.inr hG)
          · exact .inr hD
        | some d' =>
          by_cases hEq : d = d'
          · subst hEq
            simp only [catalogApply, effectiveRecalls, beq_self_eq_true, ↓reduceIte,
              List.mem_append, List.mem_cons] at hrMem ⊢
            rcases hrMem with hG | hD
            · exact .inl hG
            · exact .inr (.inr hD)
          · have hB : (d == d') = false := beq_false_of_ne hEq
            simp only [catalogApply, effectiveRecalls, hB, Bool.false_eq_true, ↓reduceIte]
            exact hrMem
      cases domain? <;>
        exact .inl ⟨r, hrMem', seq₀, epoch₀, hrMatch, hSeq₀Le, hEp₀Le, hBump, hPre, hMono, hListAcc, hListRd⟩
    | pruneRecall epoch domain? =>
      by_cases hStill : r ∈ (effectiveRecalls (catalogApply tm s (.pruneRecall epoch domain?)) d).entries
      · cases domain? <;>
          exact .inl ⟨r, hStill, seq₀, epoch₀, hrMatch, hSeq₀Le, hEp₀Le, hBump, hPre, hMono, hListAcc, hListRd⟩
      · -- `r` was ACTUALLY pruned! Derive `mayPruneTombstone r drain = true` and prove Phase 2!
        have hPruned : ∃ drain : Provenance.DrainState,
            Provenance.mayPruneTombstone r drain = true ∧
            drain.now = s.storeNow ∧ drain.listLag = tm.listLag ∧ drain.grace = tm.grace ∧
            (∀ m ∈ s.manifests, m.manifest.domain = d → m.createdAt + tm.listLag < s.storeNow →
              ∀ u ∈ m.variants, u ∈ drain.l1Variants) ∧
            (∀ w ∈ s.wals, w.domain = d → w.createdAt + tm.listLag < s.storeNow →
              ∀ u ∈ w.variants, u ∈ drain.listedWalVariants) := by
          cases domain? with
          | none =>
            simp only [catalogApply, effectiveRecalls, Provenance.pruneRecalls,
              List.mem_append, List.mem_filter, Bool.not_eq_true'] at hrMem hStill
            rcases hrMem with hG | hD
            · have hNotKeep : Provenance.mayPruneTombstone r (catalogDrainState tm s) = true := by
                cases hP : Provenance.mayPruneTombstone r (catalogDrainState tm s)
                · exact absurd (.inl ⟨hG, hP⟩) hStill
                · rfl
              exact ⟨catalogDrainState tm s, hNotKeep, rfl, rfl, rfl,
                fun m hm _ hL u hu => List.mem_flatMap.mpr ⟨m, List.mem_filter.mpr ⟨hm, by simp [hL]⟩, hu⟩,
                fun w hw _ hL u hu => List.mem_flatMap.mpr ⟨w, List.mem_filter.mpr ⟨hw, by simp [hL]⟩, hu⟩⟩
            · exact absurd (.inr hD) hStill
          | some d' =>
            by_cases hEq : d = d'
            · subst hEq
              simp only [catalogApply, effectiveRecalls, beq_self_eq_true, ↓reduceIte,
                Provenance.pruneRecalls, List.mem_append, List.mem_filter, Bool.not_eq_true'] at hrMem hStill
              rcases hrMem with hG | hD
              · exact absurd (.inl hG) hStill
              · have hNotKeep : Provenance.mayPruneTombstone r (catalogDrainStateFor tm s d) = true := by
                  cases hP : Provenance.mayPruneTombstone r (catalogDrainStateFor tm s d)
                  · exact absurd (.inr ⟨hD, hP⟩) hStill
                  · rfl
                exact ⟨catalogDrainStateFor tm s d, hNotKeep, rfl, rfl, rfl,
                  fun m hm hDom hL u hu =>
                    List.mem_flatMap.mpr ⟨m, List.mem_filter.mpr ⟨hm, by simp [hDom, hL]⟩, hu⟩,
                  fun w hw hDom hL u hu =>
                    List.mem_flatMap.mpr ⟨w, List.mem_filter.mpr ⟨hw, by simp [hDom, hL]⟩, hu⟩⟩
            · have hB : (d == d') = false := beq_false_of_ne hEq
              simp only [catalogApply, effectiveRecalls, hB, Bool.false_eq_true, ↓reduceIte] at hStill
              exact absurd hrMem hStill
        obtain ⟨drain, hMayPrune, hDNow, hDLag, hDGrace, hInL1, hInWal⟩ := hPruned
        cases hT : r.target with
        | contentDigest _ => simp [Provenance.mayPruneTombstone, hT] at hMayPrune
        | unsignedPayload _ => simp [Provenance.mayPruneTombstone, hT] at hMayPrune
        | tokenId tok exp =>
          simp only [Provenance.mayPruneTombstone, hT, Bool.and_eq_true, decide_eq_true_eq,
            List.all_eq_true, Bool.not_eq_true'] at hMayPrune
          obtain ⟨⟨⟨hRecAged, hExpAged⟩, hAllL1⟩, hAllWal⟩ := hMayPrune
          rw [hDNow, hDLag, hDGrace] at hRecAged hExpAged
          have hrIn : r ∈ s.globalRecalls.entries ∨ ∃ d', r ∈ (s.domainRecalls d').entries := by
            simp only [effectiveRecalls, List.mem_append] at hrMem
            rcases hrMem with hG | hD
            · exact .inl hG
            · exact .inr ⟨d, hD⟩
          have hRecWf := (inv.recalls_wf r hrIn).2.2
          rw [hT] at hRecWf
          obtain ⟨root, hRootWf, hCov⟩ := hRecWf
          obtain ⟨hTokEq, hExpGe⟩ := hCov tok exp hT
          have hMatchEq : v.writerTokenId = tok := by
            simpa [Provenance.RecallEntry.matches, hT] using hrMatch
          have hNoListedM : ∀ m₀ ∈ s.manifests, m₀.manifest.domain = d →
              m₀.createdAt + tm.listLag < s.storeNow → v ∉ m₀.variants := by
            intro m₀ hm₀ hDom₀ hL₀ hv₀
            have hBad := hAllL1 v (hInL1 m₀ hm₀ hDom₀ hL₀ v hv₀)
            rw [hrMatch] at hBad; cases hBad
          have hNoMan' : ∀ m ∈ acceptedManifestsIn s d, v ∉ m.variants := by
            intro m hm hvm
            obtain ⟨m₀, hm₀, hDom₀, hvm₀, hTime, _⟩ := hListAcc m hm hvm
            rcases hTime with hL | hLe
            · exact hNoListedM m₀ hm₀ hDom₀ hL hvm₀
            · exact hNoListedM m₀ hm₀ hDom₀ (by omega) hvm₀
          have hNoRd' : ∀ rd ∈ s.readers, rd.domain = d → s.storeNow ≤ rd.loadedAt + tm.readerTtl →
              ∀ m ∈ s.manifests, m.manifest.domain = d →
                m.manifest.compactorEpoch = rd.manifestEpoch →
                m.manifest.seq = rd.manifestSeq → v ∉ m.variants := by
            intro rd hrd hDomRd hTtl m hm hDomM hEpM hSeqM hvm
            obtain ⟨m₀, hm₀, hDom₀, hvm₀, hTime⟩ := hListRd rd hrd hDomRd hTtl m hm hDomM hEpM hSeqM hvm
            rcases hTime with hL | hLe
            · exact hNoListedM m₀ hm₀ hDom₀ hL hvm₀
            · exact hNoListedM m₀ hm₀ hDom₀ (by omega) hvm₀
          have hNoWal' : ∀ w ∈ s.wals, w.domain = d → v ∉ w.variants := by
            intro w hw hDomW hvW
            have hWlt : w.createdAt < exp :=
              wal_created_lt_tokenRecall_expiry cf verify env inv hw hvW hrMem hT hrMatch
            have hLeMax : tm.listLag ≤ max tm.listLag tm.grace := Nat.le_max_left _ _
            have hListedW : w.createdAt + tm.listLag < s.storeNow := by omega
            have hBad := hAllWal v (hInWal w hw hDomW hListedW v hvW)
            rw [hrMatch] at hBad; cases hBad
          cases domain? <;>
            exact .inr ⟨⟨root, hRootWf, hMatchEq.trans hTokEq, by dsimp [catalogApply]; omega⟩, hNoMan', hNoRd', hNoWal'⟩
    | zombieCompact newPacks zombieM =>
      obtain ⟨hPos, _, hZombieEp, _, _, hKeyFresh, _⟩ := hAllow
      have hAccInEq := acceptedManifestsIn_zombie inv (newPacks := newPacks) hPos hZombieEp
      refine .inl ⟨r, hrMem, seq₀, epoch₀, hrMatch, hSeq₀Le, hEp₀Le,
        fun hLt m hm => hBump hLt m (hAccInEq d ▸ hm),
        fun m hm => hPre m (hAccInEq d ▸ hm),
        fun m₁ hm₁ m₂ hm₂ => hMono m₁ (hAccInEq d ▸ hm₁) m₂ (hAccInEq d ▸ hm₂),
        fun m hm hvm => ?_, fun rd hrd hDomRd hTtl m hm hDomM hEpM hSeqM hvm => ?_⟩
      · obtain ⟨m₀, hm₀, hDom₀, hvm₀, hTime, hAnchor⟩ := hListAcc m (hAccInEq d ▸ hm) hvm
        exact ⟨m₀, List.mem_cons_of_mem _ hm₀, hDom₀, hvm₀, hTime, hAnchor⟩
      · rcases List.mem_cons.mp hm with rfl | hmOld
        · obtain ⟨m_r, hm_r, hDomMr, hEpMr, hSeqEq, _, _, _⟩ := (inv.readers_wf rd hrd).2.2 hTtl
          exact absurd (hSeqEq.trans hSeqM.symm)
            (hKeyFresh m_r hm_r ((hDomMr.trans hDomRd).trans hDomM.symm) (hEpMr.trans hEpM.symm))
        · obtain ⟨m₀, hm₀, hDom₀, hvm₀, hTime⟩ := hListRd rd hrd hDomRd hTtl m hmOld hDomM hEpM hSeqM hvm
          exact ⟨m₀, List.mem_cons_of_mem _ hm₀, hDom₀, hvm₀, hTime⟩
    | compact newPacks newM =>
      obtain ⟨hSeqGt, hKeyFresh, hEpMono, _, _, _, hAcceptPrev, _, _, _⟩ := hAllow
      have hNewMaxEpochD : maxEpochIn (catalogApply tm s (.compact newPacks newM)) newM.manifest.domain =
          newM.manifest.compactorEpoch := by
        have hLe : maxEpochIn (catalogApply tm s (.compact newPacks newM)) newM.manifest.domain ≤
            newM.manifest.compactorEpoch :=
          maxCompactorEpoch_le_of_all fun x hx => by
            obtain ⟨sm, hsm, rfl⟩ := List.mem_map.mp hx
            obtain ⟨hsmIn, hDomEq⟩ := List.mem_filter.mp hsm
            have hEqD : sm.manifest.domain = newM.manifest.domain := beq_iff_eq.mp hDomEq
            rcases List.mem_cons.mp hsmIn with rfl | hsmOld
            · exact Nat.le_refl _
            · have hWf := (inv.manifests_wf sm hsmOld).1
              rw [hEqD] at hWf
              exact Nat.le_trans hWf hEpMono
        have hGe : newM.manifest.compactorEpoch ≤
            maxEpochIn (catalogApply tm s (.compact newPacks newM)) newM.manifest.domain :=
          le_maxCompactorEpoch_of_mem (List.mem_map.mpr
            ⟨newM, List.mem_filter.mpr ⟨List.mem_cons_self, beq_iff_eq.mpr rfl⟩, rfl⟩)
        omega
      have hListRd' : ∀ rd ∈ s.readers, rd.domain = d → s.storeNow ≤ rd.loadedAt + tm.readerTtl →
          ∀ m ∈ newM :: s.manifests, m.manifest.domain = d →
            m.manifest.compactorEpoch = rd.manifestEpoch →
            m.manifest.seq = rd.manifestSeq → v ∈ m.variants →
            ∃ m₀ ∈ newM :: s.manifests, m₀.manifest.domain = d ∧ v ∈ m₀.variants ∧
              (m₀.createdAt + tm.listLag < s.storeNow ∨ m₀.createdAt ≤ r.recalledAt) := by
        intro rd hrd hDomRd hTtl m hm hDomM hEpM hSeqM hvm
        rcases List.mem_cons.mp hm with rfl | hmOld
        · have hLeRd := (inv.readers_wf rd hrd).2.1
          rw [hDomRd, ← hDomM] at hLeRd
          omega
        · obtain ⟨m₀, hm₀, hDom₀, hvm₀, hTime⟩ := hListRd rd hrd hDomRd hTtl m hmOld hDomM hEpM hSeqM hvm
          exact ⟨m₀, List.mem_cons_of_mem _ hm₀, hDom₀, hvm₀, hTime⟩
      by_cases hDomEq : newM.manifest.domain = d
      · subst hDomEq
        have hOldAcc : ∀ m, m ∈ acceptedManifestsIn (catalogApply tm s (.compact newPacks newM))
            newM.manifest.domain → m = newM ∨ m ∈ acceptedManifestsIn s newM.manifest.domain := by
          intro m hm
          unfold acceptedManifestsIn at hm
          rw [hNewMaxEpochD] at hm
          simp only [catalogApply, List.mem_filter, List.mem_cons, Bool.and_eq_true, beq_iff_eq] at hm
          rcases hm with ⟨rfl | hmOld, hDomM, hEpM⟩
          · exact .inl rfl
          · have hWf := (inv.manifests_wf m hmOld).1
            rw [hDomM] at hWf
            exact .inr (inv.mem_acceptedIn_iff.mpr ⟨hmOld, hDomM, by omega⟩)
        have hNewImpliesPrev : v ∈ newM.variants →
            ∃ prev ∈ acceptedManifestsIn s newM.manifest.domain,
              prev.manifest.seq = s.latestSeq newM.manifest.domain ∧ v ∈ prev.variants := by
          intro hvNew
          cases hFind : (acceptedManifestsIn s newM.manifest.domain).find?
              (fun m => m.manifest.seq == s.latestSeq newM.manifest.domain) with
          | none =>
            rw [hFind] at hAcceptPrev
            obtain ⟨_, _, hFromWal⟩ := hAcceptPrev
            obtain ⟨_, _, _, _, hNotRec⟩ := hFromWal v hvNew
            rw [hRecTrue] at hNotRec; cases hNotRec
          | some prev =>
            rw [hFind] at hAcceptPrev
            have hPrevAcc := List.mem_of_find?_eq_some hFind
            have hPrevSeq : prev.manifest.seq = s.latestSeq newM.manifest.domain :=
              beq_iff_eq.mp (by simpa using List.find?_some hFind)
            rcases hAcceptPrev.2.2 v hvNew with hvPrev | ⟨_, _, _, _, hNotRec⟩
            · exact ⟨prev, hPrevAcc, hPrevSeq, hvPrev⟩
            · rw [hRecTrue] at hNotRec; cases hNotRec
        refine .inl ⟨r, hrMem, seq₀, epoch₀, hrMatch,
          by simp [catalogApply]; omega,
          by simp [catalogApply]; omega,
          ?_, ?_, ?_, ?_, hListRd'⟩
        · intro hEpLt m hm
          simp only [catalogApply, beq_self_eq_true, ↓reduceIte] at hEpLt
          rcases hOldAcc m hm with rfl | hmOld
          · omega
          · by_cases hBumpedNow : s.compactorEpoch newM.manifest.domain < newM.manifest.compactorEpoch
            · unfold acceptedManifestsIn at hm
              rw [hNewMaxEpochD] at hm
              simp only [catalogApply, List.mem_filter, List.mem_cons, Bool.and_eq_true, beq_iff_eq] at hm
              obtain ⟨hmIn, hDomM, hEpM⟩ := hm
              rcases hmIn with rfl | hmOldIn
              · omega
              · have hWf := (inv.manifests_wf m hmOldIn).1
                rw [hDomM] at hWf; omega
            · exact hBump (by omega) m hmOld
        · intro m hm hLeSeq
          rcases hOldAcc m hm with rfl | hmOld
          · omega
          · exact hPre m hmOld hLeSeq
        · intro m₁ hm₁ m₂ hm₂ hGeSeq hLt hNot₁ hv₂
          rcases hOldAcc m₁ hm₁ with rfl | hm₁Old
          · rcases hOldAcc m₂ hm₂ with rfl | hm₂Old
            · omega
            · obtain ⟨hm₂In, hDom₂, hEp₂⟩ := inv.mem_acceptedIn_iff.mp hm₂Old
              have hLe := (inv.manifests_wf m₂ hm₂In).2.2 (hDom₂.symm ▸ hEp₂)
              rw [hDom₂] at hLe; omega
          · rcases hOldAcc m₂ hm₂ with rfl | hm₂Old
            · obtain ⟨prev, hPrevAcc, hPrevSeq, hvPrev⟩ := hNewImpliesPrev hv₂
              obtain ⟨hm₁In, hDom₁, hEp₁⟩ := inv.mem_acceptedIn_iff.mp hm₁Old
              have hLe₁ := ((inv.manifests_wf m₁ hm₁In).2.2 (hDom₁.symm ▸ hEp₁)).2
              rw [hDom₁] at hLe₁
              by_cases hEqLat : m₁.manifest.seq = s.latestSeq m₂.manifest.domain
              · obtain ⟨hPIn, hPDom, hPEp⟩ := inv.mem_acceptedIn_iff.mp hPrevAcc
                have hSame := inv.manifests_unique_key m₁ hm₁In prev hPIn (hDom₁.trans hPDom.symm)
                  (hEp₁.trans hPEp.symm) (hEqLat.trans hPrevSeq.symm)
                rw [hSame] at hNot₁; exact hNot₁ hvPrev
              · exact hMono m₁ hm₁Old prev hPrevAcc hGeSeq (by omega) hNot₁ hvPrev
            · exact hMono m₁ hm₁Old m₂ hm₂Old hGeSeq hLt hNot₁ hv₂
        · intro m hm hvm
          rcases hOldAcc m hm with rfl | hmOld
          · obtain ⟨prev, hPrevAcc, hPrevSeq, hvPrev⟩ := hNewImpliesPrev hvm
            by_cases hPrevGt : seq₀ < prev.manifest.seq
            · obtain ⟨m₀, hm₀, hDom₀, hvm₀, hTime, hAnchor⟩ := hListAcc prev hPrevAcc hvPrev
              exact ⟨m₀, List.mem_cons_of_mem _ hm₀, hDom₀, hvm₀, hTime, fun _ => hAnchor hPrevGt⟩
            · obtain ⟨hPrevIn, hPrevDom, hPrevEp⟩ := inv.mem_acceptedIn_iff.mp hPrevAcc
              exact ⟨prev, List.mem_cons_of_mem _ hPrevIn, hPrevDom, hvPrev,
                .inr (hPre prev hPrevAcc (by omega)), fun _ => ⟨by omega, by omega⟩⟩
          · obtain ⟨m₀, hm₀, hDom₀, hvm₀, hTime, hAnchor⟩ := hListAcc m hmOld hvm
            exact ⟨m₀, List.mem_cons_of_mem _ hm₀, hDom₀, hvm₀, hTime, hAnchor⟩
      · have hMaxOther : maxEpochIn (catalogApply tm s (.compact newPacks newM)) d = maxEpochIn s d :=
          maxEpochIn_cons_other hDomEq
        have hAccOther : acceptedManifestsIn (catalogApply tm s (.compact newPacks newM)) d =
            acceptedManifestsIn s d := by
          unfold acceptedManifestsIn
          rw [hMaxOther]
          have hB : (newM.manifest.domain == d) = false := beq_false_of_ne hDomEq
          simp [catalogApply, hB]
        have hB : (d == newM.manifest.domain) = false := beq_false_of_ne (fun h => hDomEq h.symm)
        refine .inl ⟨r, hrMem, seq₀, epoch₀, hrMatch,
          by simp only [catalogApply, hB, Bool.false_eq_true, ↓reduceIte]; exact hSeq₀Le,
          by simp only [catalogApply, hB, Bool.false_eq_true, ↓reduceIte]; exact hEp₀Le,
          by rw [hAccOther]; simp only [catalogApply, hB, Bool.false_eq_true, ↓reduceIte]; exact hBump,
          by rw [hAccOther]; exact hPre,
          by rw [hAccOther]; exact hMono,
          fun m hm hvm => ?_, hListRd'⟩
        rw [hAccOther] at hm
        obtain ⟨m₀, hm₀, hDom₀, hvm₀, hTime, hAnchor⟩ := hListAcc m hm hvm
        exact ⟨m₀, List.mem_cons_of_mem _ hm₀, hDom₀, hvm₀, hTime, hAnchor⟩
    | deleteManifest epoch domain compactorEpoch seq =>
      obtain ⟨mk, mSup, hmk, _, _, hmSupAcc, hSupListed, _, hKeyNeLat, hPos, hCases⟩ :=
        deleteManifest_survives_latest inv hAllow
      obtain ⟨hTaken, _, _⟩ := inv.mark_wf mk hmk
      obtain ⟨hmSup, hDomSup, hEpSup⟩ := inv.mem_acceptedIn_iff.mp hmSupAcc
      have hNewMaxEpochD : maxEpochIn (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) domain =
          s.compactorEpoch domain := by
        rcases inv.latest_present domain with ⟨hZero, _⟩ | ⟨_, mLat, hmLat, hDomLat, hSeqLat, hEpLat⟩
        · omega
        · have hLatSurv : mLat ∈ (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)).manifests := by
            refine List.mem_filter.mpr ⟨hmLat, ?_⟩
            rcases hKeyNeLat with hEpNe | hSeqNe
            · exact not_and3_beq_true (.inr (.inl (by rw [hEpLat]; exact hEpNe.symm)))
            · exact not_and3_beq_true (.inr (.inr (by rw [hSeqLat]; exact hSeqNe.symm)))
          have hLe : maxEpochIn (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) domain ≤
              s.compactorEpoch domain :=
            maxCompactorEpoch_le_of_all fun x hx => by
              obtain ⟨sm, hsm, rfl⟩ := List.mem_map.mp hx
              obtain ⟨hsmIn, hDomEq⟩ := List.mem_filter.mp hsm
              have hEqD : sm.manifest.domain = domain := beq_iff_eq.mp hDomEq
              rw [← hEqD]
              exact (inv.manifests_wf sm (List.mem_filter.mp hsmIn).1).1
          have hGe : s.compactorEpoch domain ≤
              maxEpochIn (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) domain := by
            rw [← hEpLat]
            exact le_maxCompactorEpoch_of_mem (List.mem_map.mpr
              ⟨mLat, List.mem_filter.mpr ⟨hLatSurv, beq_iff_eq.mpr hDomLat⟩, rfl⟩)
          omega
      have hNewMaxEpochOther : ∀ x, x ≠ domain →
          maxEpochIn (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) x = maxEpochIn s x := by
        intro x hNe
        unfold maxEpochIn
        dsimp only [catalogApply]
        rw [filter_other_domain s.manifests compactorEpoch seq hNe]
      have hAccInSub : ∀ y,
          y ∈ acceptedManifestsIn (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) d →
          y ∈ acceptedManifestsIn s d := by
        intro y hy
        by_cases hX : d = domain
        · subst hX
          unfold acceptedManifestsIn at hy ⊢
          rw [hNewMaxEpochD] at hy
          rw [inv.maxEpochIn_eq hPos]
          simp only [catalogApply, List.mem_filter, Bool.and_eq_true, beq_iff_eq] at hy ⊢
          exact ⟨hy.1.1, hy.2⟩
        · unfold acceptedManifestsIn at hy ⊢
          rw [hNewMaxEpochOther d hX] at hy
          simp only [catalogApply, List.mem_filter, Bool.and_eq_true, beq_iff_eq] at hy ⊢
          exact ⟨hy.1.1, hy.2⟩
      have hSupKeep : mSup.manifest.compactorEpoch ≠ compactorEpoch ∨ mSup.manifest.seq ≠ seq := by
        rcases hCases with ⟨_, hSeqLt⟩ | ⟨hEpLt, _⟩
        · exact .inr (by omega)
        · exact .inl (by omega)
      have hListAcc' : ∀ m ∈ acceptedManifestsIn (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) d,
          v ∈ m.variants →
          ∃ m₀ ∈ (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)).manifests,
            m₀.manifest.domain = d ∧ v ∈ m₀.variants ∧
            (m₀.createdAt + tm.listLag < s.storeNow ∨ m₀.createdAt ≤ r.recalledAt) ∧
            (seq₀ < m.manifest.seq → seq₀ ≤ m₀.manifest.seq ∧ epoch₀ ≤ m₀.manifest.compactorEpoch) := by
        intro m hm hvm
        by_cases hDomEq : domain = d
        · subst hDomEq
          by_cases hGtSeq₀ : seq₀ < m.manifest.seq
          · obtain ⟨m₀, hm₀, hDom₀, hvm₀, hTime₀, hAnchor₀⟩ := hListAcc m (hAccInSub m hm) hvm
            obtain ⟨hSeq₀M₀, hEp₀M₀⟩ := hAnchor₀ hGtSeq₀
            by_cases hM₀Keep : m₀.manifest.compactorEpoch ≠ compactorEpoch ∨ m₀.manifest.seq ≠ seq
            · exact ⟨m₀, List.mem_filter.mpr ⟨hm₀, not_and3_beq_true (.inr hM₀Keep)⟩,
                hDom₀, hvm₀, hTime₀, fun _ => ⟨hSeq₀M₀, hEp₀M₀⟩⟩
            · have hM₀EpEq : m₀.manifest.compactorEpoch = compactorEpoch :=
                Classical.not_not.mp (fun h => hM₀Keep (.inl h))
              have hM₀SeqEq : m₀.manifest.seq = seq :=
                Classical.not_not.mp (fun h => hM₀Keep (.inr h))
              have hSupGeSeq₀ : seq₀ ≤ mSup.manifest.seq := by
                rcases hCases with ⟨_, hSeqLt⟩ | ⟨hEpLt, _⟩
                · omega
                · exact Nat.le_of_lt (hBump (by omega) mSup hmSupAcc)
              by_cases hvSup : v ∈ mSup.variants
              · exact ⟨mSup, List.mem_filter.mpr ⟨hmSup, not_and3_beq_true (.inr hSupKeep)⟩,
                  hDomSup, hvSup, .inl (by omega),
                  fun _ => ⟨hSupGeSeq₀, by omega⟩⟩
              · have hmOld := hAccInSub m hm
                obtain ⟨hmIn, hDomM, hEpM⟩ := inv.mem_acceptedIn_iff.mp hmOld
                have hNeSeq : m.manifest.seq ≠ mSup.manifest.seq := fun hEq => by
                  have hSame := inv.manifests_unique_key m hmIn mSup hmSup (hDomM.trans hDomSup.symm)
                    (hEpM.trans hEpSup.symm) hEq
                  rw [hSame] at hvm; exact hvSup hvm
                have hNotGt : ¬ (mSup.manifest.seq < m.manifest.seq) := fun hGt =>
                  hMono mSup hmSupAcc m hmOld hSupGeSeq₀ hGt hvSup hvm
                have hLtSup : m.manifest.seq < mSup.manifest.seq := by omega
                have hCrLe := (inv.manifests_order m hmIn mSup hmSup (hDomM.trans hDomSup.symm)
                  (by rw [hDomM]; exact hEpM) (by rw [hDomSup]; exact hEpSup) hLtSup).1
                have hmInS' : m ∈ (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)).manifests :=
                  (List.mem_filter.mp hm).1
                exact ⟨m, hmInS', hDomM, hvm, .inl (by omega),
                  fun _ => ⟨by omega, by omega⟩⟩
          · have hmInS' : m ∈ (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)).manifests :=
              (List.mem_filter.mp hm).1
            obtain ⟨_, hDomM, _⟩ := inv.mem_acceptedIn_iff.mp (hAccInSub m hm)
            exact ⟨m, hmInS', hDomM, hvm, .inr (hPre m (hAccInSub m hm) (by omega)),
              fun hGt => absurd hGt hGtSeq₀⟩
        · obtain ⟨m₀, hm₀, hDom₀, hvm₀, hTime, hAnchor⟩ := hListAcc m (hAccInSub m hm) hvm
          exact ⟨m₀, List.mem_filter.mpr ⟨hm₀, not_and3_beq_true (.inl (by rw [hDom₀]; exact fun h => hDomEq h.symm))⟩,
            hDom₀, hvm₀, hTime, hAnchor⟩
      refine .inl ⟨r, hrMem, seq₀, epoch₀, hrMatch, hSeq₀Le, hEp₀Le,
        fun hLt m hm => hBump hLt m (hAccInSub m hm),
        fun m hm => hPre m (hAccInSub m hm),
        fun m₁ hm₁ m₂ hm₂ => hMono m₁ (hAccInSub m₁ hm₁) m₂ (hAccInSub m₂ hm₂),
        hListAcc', fun rd hrd hDomRd hTtl m hm hDomM hEpM hSeqM hvm => ?_⟩
      by_cases hDomEq : domain = d
      · subst hDomEq
        have hmOldIn : m ∈ s.manifests := (List.mem_filter.mp hm).1
        have hEpLe := (inv.manifests_wf m hmOldIn).1
        rw [hDomM] at hEpLe
        by_cases hEpEq : m.manifest.compactorEpoch = s.compactorEpoch domain
        · have hmAccS' : m ∈ acceptedManifestsIn (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) domain := by
            unfold acceptedManifestsIn
            rw [hNewMaxEpochD]
            exact List.mem_filter.mpr ⟨hm, by simp [hDomM, hEpEq]⟩
          obtain ⟨m₀, hm₀, hDom₀, hvm₀, hTime₀, _⟩ := hListAcc' m hmAccS' hvm
          exact ⟨m₀, hm₀, hDom₀, hvm₀, hTime₀⟩
        · obtain ⟨m_r, hm_r, hDomMr, hEpMr, hSeqEq, _, hEpLt, _⟩ := (inv.readers_wf rd hrd).2.2 hTtl
          have hSame := inv.manifests_unique_key m hmOldIn m_r hm_r
            (hDomM.trans (hDomMr.trans hDomRd).symm) (hEpM.trans hEpMr.symm) (hSeqM.trans hSeqEq.symm)
          subst hSame
          have hCrLe := (hEpLt mSup (hDomRd.symm ▸ hmSupAcc) (by omega)).2
          exact ⟨m, hm, hDomM, hvm, .inl (by dsimp [catalogApply]; omega)⟩
      · obtain ⟨m₀, hm₀, hDom₀, hvm₀, hTime⟩ :=
          hListRd rd hrd hDomRd hTtl m (List.mem_filter.mp hm).1 hDomM hEpM hSeqM hvm
        exact ⟨m₀, List.mem_filter.mpr ⟨hm₀, not_and3_beq_true (.inl (by rw [hDom₀]; exact fun h => hDomEq h.symm))⟩,
          hDom₀, hvm₀, hTime⟩
  · -- Phase 2: token cryptographically expired (`root.expiry ≤ s.storeNow`) AND
    -- `v` completely absent from accepted manifests, active readers, and WALs in `d`!
    cases e with
    | putRef _ | deleteRef _ _ | refWriterHas _ _ _ | refWriterRead _ _ _ _
    | refWriterUpload _ _ _ | refCommit _ _ _ _ | refWriterAbandon _
    | writerStart _ _ _ _ | writerDedup _ _ _ | writerFinish _ _
    | mark _ _ | markStart _ | markEnd _ _ | tombstonePack _ _ | restorePack _ _
    | deletePack _ _ | createProbe _ | deleteProbe _ _ | takeover =>
      exact .inr ⟨⟨root, hRootWf, hTokEq, hExpLe⟩, hNoMan, hNoRd, hNoWal⟩
    | tick elapsed =>
      refine .inr ⟨⟨root, hRootWf, hTokEq, by simp [catalogApply]; omega⟩, hNoMan,
        fun rd hrd hDomRd hTtl => hNoRd rd hrd hDomRd (by simp [catalogApply] at hTtl; omega), hNoWal⟩
    | addRecall domain? _ _ | pruneRecall _ domain? =>
      cases domain? <;> exact .inr ⟨⟨root, hRootWf, hTokEq, hExpLe⟩, hNoMan, hNoRd, hNoWal⟩
    | deleteWal _ _ _ _ =>
      exact .inr ⟨⟨root, hRootWf, hTokEq, hExpLe⟩, hNoMan, hNoRd,
        fun w hw => hNoWal w (List.mem_filter.mp hw).1⟩
    | readerLoad domain manifestSeq =>
      obtain ⟨⟨m₀, hm₀Acc, hSeq₀⟩, _⟩ := hAllow
      obtain ⟨hm₀Mem, hDom₀, hEp₀⟩ := inv.mem_acceptedIn_iff.mp hm₀Acc
      have hPos₀ : 0 < s.latestSeq domain := by
        have hWf₀ := (inv.manifests_wf m₀ hm₀Mem).2.2 (by rw [hDom₀]; exact hEp₀)
        rw [hDom₀] at hWf₀; omega
      have hMaxEq := inv.maxEpochIn_eq hPos₀
      refine .inr ⟨⟨root, hRootWf, hTokEq, hExpLe⟩, hNoMan,
        fun rd hrd hDomRd hTtl m hm hDomM hEpM hSeqM => ?_, hNoWal⟩
      rcases List.mem_cons.mp hrd with rfl | hrdOld
      · dsimp only at hDomRd hEpM hSeqM
        subst hDomRd
        have hSame := inv.manifests_unique_key m hm m₀ hm₀Mem (hDomM.trans hDom₀.symm)
          (hEpM.trans (hMaxEq.trans hEp₀.symm)) (hSeqM.trans hSeq₀.symm)
        rw [hSame]
        exact hNoMan m₀ hm₀Acc
      · exact hNoRd rd hrdOld hDomRd hTtl m hm hDomM hEpM hSeqM
    | writerAppendWal domain writerId seg dps cids variants =>
      obtain ⟨_, _, _, hSegRootWf, hSegExp, hVarTok, _, _⟩ := hAllow
      dsimp only [catalogApply]
      cases hFind : s.writers.find? fun w => w.domain == domain && w.writerId == writerId with
      | none => exact .inr ⟨⟨root, hRootWf, hTokEq, hExpLe⟩, hNoMan, hNoRd, hNoWal⟩
      | some w =>
        refine .inr ⟨⟨root, hRootWf, hTokEq, hExpLe⟩, hNoMan, hNoRd, fun wal hwal hDomW => ?_⟩
        rcases List.mem_cons.mp hwal with rfl | hOld
        · intro hvIn
          -- Cryptographic impossibility: `v.writerTokenId` collides with unexpired `seg.header.token.root`!
          have hSegEq : v.writerTokenId =
              hash .token ((Format.Token.scheme verify env).encode (.root seg.header.token.root)) :=
            hVarTok v hvIn
          have hRootEq := rootBlock_eq_of_tokenId_eq cf verify env hSegRootWf hRootWf
            (hSegEq.symm.trans hTokEq)
          rw [hRootEq] at hSegExp
          omega
        · exact hNoWal wal hOld hDomW
    | zombieCompact newPacks zombieM =>
      obtain ⟨hPos, _, hZombieEp, _, _, hKeyFresh, _⟩ := hAllow
      have hAccInEq := acceptedManifestsIn_zombie inv (newPacks := newPacks) hPos hZombieEp
      refine .inr ⟨⟨root, hRootWf, hTokEq, hExpLe⟩, fun m hm => hNoMan m (hAccInEq d ▸ hm),
        fun rd hrd hDomRd hTtl m hm hDomM hEpM hSeqM => ?_, hNoWal⟩
      rcases List.mem_cons.mp hm with rfl | hmOld
      · obtain ⟨m_r, hm_r, hDomMr, hEpMr, hSeqEq, _, _, _⟩ := (inv.readers_wf rd hrd).2.2 hTtl
        exact absurd (hSeqEq.trans hSeqM.symm)
          (hKeyFresh m_r hm_r ((hDomMr.trans hDomRd).trans hDomM.symm) (hEpMr.trans hEpM.symm))
      · exact hNoRd rd hrd hDomRd hTtl m hmOld hDomM hEpM hSeqM
    | compact newPacks newM =>
      obtain ⟨hSeqGt, _, hEpMono, _, _, _, hAcceptPrev, _, _, _⟩ := hAllow
      have hNewMaxEpochD : maxEpochIn (catalogApply tm s (.compact newPacks newM)) newM.manifest.domain =
          newM.manifest.compactorEpoch := by
        have hLe : maxEpochIn (catalogApply tm s (.compact newPacks newM)) newM.manifest.domain ≤
            newM.manifest.compactorEpoch :=
          maxCompactorEpoch_le_of_all fun x hx => by
            obtain ⟨sm, hsm, rfl⟩ := List.mem_map.mp hx
            obtain ⟨hsmIn, hDomEq⟩ := List.mem_filter.mp hsm
            have hEqD : sm.manifest.domain = newM.manifest.domain := beq_iff_eq.mp hDomEq
            rcases List.mem_cons.mp hsmIn with rfl | hsmOld
            · exact Nat.le_refl _
            · have hWf := (inv.manifests_wf sm hsmOld).1
              rw [hEqD] at hWf
              exact Nat.le_trans hWf hEpMono
        have hGe : newM.manifest.compactorEpoch ≤
            maxEpochIn (catalogApply tm s (.compact newPacks newM)) newM.manifest.domain :=
          le_maxCompactorEpoch_of_mem (List.mem_map.mpr
            ⟨newM, List.mem_filter.mpr ⟨List.mem_cons_self, beq_iff_eq.mpr rfl⟩, rfl⟩)
        omega
      have hNoRd' : ∀ rd ∈ s.readers, rd.domain = d → s.storeNow ≤ rd.loadedAt + tm.readerTtl →
          ∀ m ∈ newM :: s.manifests, m.manifest.domain = d →
            m.manifest.compactorEpoch = rd.manifestEpoch →
            m.manifest.seq = rd.manifestSeq → v ∉ m.variants := by
        intro rd hrd hDomRd hTtl m hm hDomM hEpM hSeqM
        rcases List.mem_cons.mp hm with rfl | hmOld
        · have hLeRd := (inv.readers_wf rd hrd).2.1
          rw [hDomRd, ← hDomM] at hLeRd
          omega
        · exact hNoRd rd hrd hDomRd hTtl m hmOld hDomM hEpM hSeqM
      by_cases hDomEq : newM.manifest.domain = d
      · subst hDomEq
        have hNotNew : v ∉ newM.variants := by
          intro hvNew
          cases hFind : (acceptedManifestsIn s newM.manifest.domain).find?
              (fun m => m.manifest.seq == s.latestSeq newM.manifest.domain) with
          | none =>
            rw [hFind] at hAcceptPrev
            obtain ⟨w, hw, hDomW, hvW, _⟩ := hAcceptPrev.2.2 v hvNew
            exact hNoWal w hw hDomW hvW
          | some prev =>
            rw [hFind] at hAcceptPrev
            rcases hAcceptPrev.2.2 v hvNew with hvPrev | ⟨w, hw, hDomW, hvW, _⟩
            · exact hNoMan prev (List.mem_of_find?_eq_some hFind) hvPrev
            · exact hNoWal w hw hDomW hvW
        refine .inr ⟨⟨root, hRootWf, hTokEq, hExpLe⟩, fun m hm => ?_, hNoRd', hNoWal⟩
        unfold acceptedManifestsIn at hm
        rw [hNewMaxEpochD] at hm
        simp only [catalogApply, List.mem_filter, List.mem_cons, Bool.and_eq_true, beq_iff_eq] at hm
        rcases hm with ⟨rfl | hmOld, hDomM, hEpM⟩
        · exact hNotNew
        · have hWf := (inv.manifests_wf m hmOld).1
          rw [hDomM] at hWf
          exact hNoMan m (inv.mem_acceptedIn_iff.mpr ⟨hmOld, hDomM, by omega⟩)
      · have hMaxOther : maxEpochIn (catalogApply tm s (.compact newPacks newM)) d = maxEpochIn s d :=
          maxEpochIn_cons_other hDomEq
        have hAccOther : acceptedManifestsIn (catalogApply tm s (.compact newPacks newM)) d =
            acceptedManifestsIn s d := by
          unfold acceptedManifestsIn
          rw [hMaxOther]
          have hB : (newM.manifest.domain == d) = false := beq_false_of_ne hDomEq
          simp [catalogApply, hB]
        exact .inr ⟨⟨root, hRootWf, hTokEq, hExpLe⟩, by rw [hAccOther]; exact hNoMan, hNoRd', hNoWal⟩
    | deleteManifest epoch domain compactorEpoch seq =>
      obtain ⟨_, _, _, _, _, _, _, _, hKeyNeLat, hPos, _⟩ :=
        deleteManifest_survives_latest inv hAllow
      have hNewMaxEpochD : maxEpochIn (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) domain =
          s.compactorEpoch domain := by
        rcases inv.latest_present domain with ⟨hZero, _⟩ | ⟨_, mLat, hmLat, hDomLat, hSeqLat, hEpLat⟩
        · omega
        · have hLatSurv : mLat ∈ (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)).manifests := by
            refine List.mem_filter.mpr ⟨hmLat, ?_⟩
            rcases hKeyNeLat with hEpNe | hSeqNe
            · exact not_and3_beq_true (.inr (.inl (by rw [hEpLat]; exact hEpNe.symm)))
            · exact not_and3_beq_true (.inr (.inr (by rw [hSeqLat]; exact hSeqNe.symm)))
          have hLe : maxEpochIn (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) domain ≤
              s.compactorEpoch domain :=
            maxCompactorEpoch_le_of_all fun x hx => by
              obtain ⟨sm, hsm, rfl⟩ := List.mem_map.mp hx
              obtain ⟨hsmIn, hDomEq⟩ := List.mem_filter.mp hsm
              have hEqD : sm.manifest.domain = domain := beq_iff_eq.mp hDomEq
              rw [← hEqD]
              exact (inv.manifests_wf sm (List.mem_filter.mp hsmIn).1).1
          have hGe : s.compactorEpoch domain ≤
              maxEpochIn (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) domain := by
            rw [← hEpLat]
            exact le_maxCompactorEpoch_of_mem (List.mem_map.mpr
              ⟨mLat, List.mem_filter.mpr ⟨hLatSurv, beq_iff_eq.mpr hDomLat⟩, rfl⟩)
          omega
      have hNewMaxEpochOther : ∀ x, x ≠ domain →
          maxEpochIn (catalogApply tm s (.deleteManifest epoch domain compactorEpoch seq)) x = maxEpochIn s x := by
        intro x hNe
        unfold maxEpochIn
        dsimp only [catalogApply]
        rw [filter_other_domain s.manifests compactorEpoch seq hNe]
      refine .inr ⟨⟨root, hRootWf, hTokEq, hExpLe⟩, fun m hm => ?_,
        fun rd hrd hDomRd hTtl m hm => hNoRd rd hrd hDomRd hTtl m (List.mem_filter.mp hm).1, hNoWal⟩
      by_cases hX : d = domain
      · subst hX
        unfold acceptedManifestsIn at hm
        rw [hNewMaxEpochD] at hm
        simp only [catalogApply, List.mem_filter, Bool.and_eq_true, beq_iff_eq] at hm
        exact hNoMan m (inv.mem_acceptedIn_iff.mpr ⟨hm.1.1, hm.2.1, hm.2.2⟩)
      · unfold acceptedManifestsIn at hm
        rw [hNewMaxEpochOther d hX] at hm
        simp only [catalogApply, List.mem_filter, Bool.and_eq_true, beq_iff_eq] at hm
        exact hNoMan m (by
          unfold acceptedManifestsIn
          simp only [List.mem_filter, Bool.and_eq_true, beq_iff_eq]
          exact ⟨hm.1.1, hm.2⟩)

/-- **Unconditional Multi-Step Two-Phase Recall Anti-Resurrection (P0-3):**
Starting from ANY `CatalogInv` state where `v` is accounted for in domain `d`,
along ANY arbitrary reachable trace `Star (CatalogStep ...)` — with **ZERO**
external trace axioms (`hNoPostDrainWal` / `hNewRecallPreWal` completely
eliminated!) — EITHER:
1. `v` remains actively recalled in `effectiveRecalls s₁ d` (and thus cannot be
   served), OR
2. `v`'s writing token has permanently expired AND `v` has been completely
   evicted and drained from EVERY accepted manifest, EVERY active reader's
   manifest (even across compactor epoch bumps!), AND EVERY stored WAL in
   domain `d` (so `v` can NEVER be served or resurrected)! -/
theorem catalog_anti_resurrection_reach [DecidableEq ι] {hash : Hash} (cf : CollisionFree hash)
    (verify : Authz.Key → Bytes → Authz.Signature → Bool) (env : Format.Token.Envelope)
    {tm : CatalogTiming} (valid : tm.Valid) {packDomain : ι → Domains.Domain}
    {g : Graph α} {variantObjects : Provenance.Variant → List α}
    {d : Domains.Domain} {v : Provenance.Variant}
    {s₀ s₁ : CatalogState ι α}
    (inv₀ : CatalogInv hash (Format.Token.scheme verify env) tm packDomain g variantObjects s₀)
    (hAcc₀ : VariantAccounted hash (Format.Token.scheme verify env) tm s₀ d v)
    (hStar : Star (CatalogStep hash (Format.Token.scheme verify env) tm packDomain g variantObjects) s₀ s₁) :
    Provenance.isRecalled (effectiveRecalls s₁ d) v = true ∨
      ((∀ m ∈ acceptedManifestsIn s₁ d, v ∉ m.variants) ∧
        (∀ rd ∈ s₁.readers, rd.domain = d → s₁.storeNow ≤ rd.loadedAt + tm.readerTtl →
          ∀ m ∈ s₁.manifests, m.manifest.domain = d →
            m.manifest.compactorEpoch = rd.manifestEpoch →
            m.manifest.seq = rd.manifestSeq → v ∉ m.variants) ∧
        (∀ w ∈ s₁.wals, w.domain = d → v ∉ w.variants)) := by
  have hBoth : CatalogInv hash (Format.Token.scheme verify env) tm packDomain g variantObjects s₁ ∧
      VariantAccounted hash (Format.Token.scheme verify env) tm s₁ d v := by
    induction hStar with
    | refl => exact ⟨inv₀, hAcc₀⟩
    | tail _ hStep ih =>
      exact ⟨ih.1.step valid hStep, ih.2.step cf verify env valid ih.1 hStep⟩
  rcases hBoth.2 with ⟨r, hr, _, _, hMatch, _⟩ | ⟨_, hNoMan, hNoRd, hNoWal⟩
  · exact .inl (List.any_eq_true.mpr ⟨r, hr, hMatch⟩)
  · exact .inr ⟨hNoMan, hNoRd, hNoWal⟩

/-- **L1 Eviction Enables Both Pack GC Reclamation AND `.tokenId` Recall Draining:**
Once a variant `v` (carrying unshared object `o` in pack `p`) has been evicted
from the surviving L1 manifests of domain `d`, every superseded manifest
carrying `v` or `o` has been deleted, no ref/ref-writer/WAL/in-TTL writer roots
`o`, and no remaining manifest/WAL variant in `d` matches a `.tokenId id exp`
recall entry `r`:
1. `o` is NOT `CatalogRooted` (`¬ CatalogRooted tm g s o`), so a trimmed
   complete mark `mk'` excludes `o`, enabling `tombstonePack` (once
   `p.born + tm.grace ≤ mk.taken`) and subsequent `deletePack` to reclaim `p`!
2. Once `r.recalledAt + tm.listLag + tm.grace ≤ s.storeNow` and
   `exp + max tm.listLag tm.grace ≤ s.storeNow`, `r` passes
   `Provenance.mayPruneTombstone r (catalogDrainStateFor tm s d) = true`, so
   `pruneRecall` removes `r` from `domainRecalls d` (whereas `.contentDigest`
   and `.unsignedPayload` recalls still NEVER prune)! -/
theorem l1_eviction_enables_gc_and_recall_drain [DecidableEq ι] [DecidableEq α] {hash : Hash}
    {authScheme : Authz.Scheme} {tm : CatalogTiming} {packDomain : ι → Domains.Domain}
    {g : Graph α} {variantObjects : Provenance.Variant → List α}
    {s : CatalogState ι α} {d : Domains.Domain}
    {p : Pack ι α} {o : α} {r : Provenance.RecallEntry} {id : Digest} {exp : Nat}
    {mk : CatalogMark ι α}
    (hMk : CatalogComplete tm g s mk)
    (hpMem : p ∈ s.packs)
    (hpUnique : ∀ q ∈ s.packs, q.id = p.id → q = p)
    (hpNoTomb : p.tombstone = none)
    (hpOld : p.born + tm.grace ≤ mk.taken)
    (hpOnly : ∀ x ∈ p.members, x = o)
    (hNoRef : ∀ ref ∈ s.refs, ¬ Reachable g (ref.activeObjects tm s.storeNow) o)
    (hNoMan : ∀ m ∈ acceptedManifests s, ManifestLive tm s m → ¬ Reachable g m.objects o)
    (hNoWalObj : ∀ w ∈ s.wals, ¬ Reachable g w.contentIds o)
    (hNoWalDelta : ∀ w ∈ s.wals, ∀ nonce, (p.id, nonce) ∉ w.deltaPacks)
    (hNoWriter : ∀ w ∈ s.writers, s.storeNow ≤ w.startedAt + tm.writerTtl → o ∉ w.deduped)
    (hNoRefWriter : ∀ rw ∈ s.refWriters, s.storeNow ≤ rw.first + tm.writerTtl →
      o ∉ rw.known ∧ ∀ c ∈ rw.seen, ¬ Reachable g [c] o)
    (hTarget : r.target = .tokenId id exp)
    (hRecOld : r.recalledAt + tm.listLag + tm.grace ≤ s.storeNow)
    (hExpPassed : exp + max tm.listLag tm.grace ≤ s.storeNow)
    (hDrainedL1 : ∀ m ∈ s.manifests, m.manifest.domain = d →
      m.createdAt + tm.listLag < s.storeNow → ∀ u ∈ m.variants, r.matches u = false)
    (hDrainedWal : ∀ w ∈ s.wals, w.domain = d →
      w.createdAt + tm.listLag < s.storeNow → ∀ u ∈ w.variants, r.matches u = false) :
    (¬ CatalogRooted tm g s o) ∧
    (∃ mk' : CatalogMark ι α,
      CatalogAllowed hash authScheme tm packDomain g variantObjects s (.mark s.lease mk') ∧
      CatalogAllowed hash authScheme tm packDomain g variantObjects
        (catalogApply tm s (.mark s.lease mk')) (.tombstonePack s.lease p.id)) ∧
    Provenance.mayPruneTombstone r (catalogDrainStateFor tm s d) = true := by
  refine ⟨?_, ?_, ?_⟩
  · rintro ⟨dom, hIn⟩
    rcases hIn with ⟨ref, href, _, hR⟩ | ⟨m, hm, hLive, hR⟩ | ⟨w, hw, _, hR⟩ |
        (⟨w, hw, _, hTtl, hMem⟩ | ⟨rw, hrw, _, hTtl, hObj⟩)
    · exact hNoRef ref href hR
    · exact hNoMan m (mem_acceptedIn_iff_mem_accepted.mp hm).1 hLive hR
    · exact hNoWalObj w hw hR
    · exact hNoWriter w hw hTtl hMem
    · rcases hObj with hK | ⟨c, hc, hR⟩
      · exact (hNoRefWriter rw hrw hTtl).1 hK
      · exact (hNoRefWriter rw hrw hTtl).2 c hc hR
  · let mk' : CatalogMark ι α :=
      { taken := mk.taken
        live := mk.live.filter fun x => decide (x ≠ o)
        liveDeltaPacks := mk.liveDeltaPacks.filter fun dn => decide (dn.1 ≠ p.id)
        liveEpochs := mk.liveEpochs
        liveWalBaseSeqs := mk.liveWalBaseSeqs }
    obtain ⟨hTaken, hRefM, hManM, hWalM⟩ := hMk
    refine ⟨mk', ⟨rfl, hTaken, ?_, ?_, ?_⟩, rfl, mk', rfl, ⟨p, hpMem, rfl⟩, ?_⟩
    · intro ref href hOld x hReach
      have hNeO : x ≠ o := fun hEq => hNoRef ref href (hEq ▸ hReach)
      exact List.mem_filter.mpr ⟨hRefM ref href hOld x hReach, by simp [hNeO]⟩
    · intro m hm hOld hLive
      refine ⟨fun x hReach => ?_, (hManM m hm hOld hLive).2⟩
      have hNeO : x ≠ o := fun hEq => hNoMan m hm hLive (hEq ▸ hReach)
      exact List.mem_filter.mpr ⟨(hManM m hm hOld hLive).1 x hReach, by simp [hNeO]⟩
    · intro w hw hOld
      refine ⟨fun x hReach => ?_, fun dn hdn => ?_, (hWalM w hw hOld).2.2⟩
      · have hNeO : x ≠ o := fun hEq => hNoWalObj w hw (hEq ▸ hReach)
        exact List.mem_filter.mpr ⟨(hWalM w hw hOld).1 x hReach, by simp [hNeO]⟩
      · have hNeP : dn.1 ≠ p.id := fun hEq => hNoWalDelta w hw dn.2 (hEq ▸ hdn)
        exact List.mem_filter.mpr ⟨(hWalM w hw hOld).2.1 dn hdn, by simp [hNeP]⟩
    · intro q hq hqId
      have hEqP : q = p := hpUnique q hq hqId
      subst hEqP
      refine ⟨hpNoTomb, by dsimp only [mk']; omega, ?_, ?_⟩
      · intro nonce hMem
        have hFilt := (List.mem_filter.mp hMem).2
        simp at hFilt
      · intro x hx hInLive
        have hEqO : x = o := hpOnly x hx
        subst hEqO
        have hFilt := (List.mem_filter.mp hInLive).2
        simp at hFilt
  · unfold Provenance.mayPruneTombstone
    rw [hTarget]
    simp only [catalogDrainStateFor, Bool.and_eq_true, List.all_eq_true, Bool.not_eq_true']
    refine ⟨⟨⟨decide_eq_true hRecOld, decide_eq_true hExpPassed⟩, fun u hu => ?_⟩, fun u hu => ?_⟩
    · obtain ⟨m, hmF, hvu⟩ := List.mem_flatMap.mp hu
      obtain ⟨hm, hCond⟩ := List.mem_filter.mp hmF
      simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hCond
      exact hDrainedL1 m hm hCond.1 hCond.2 u hvu
    · obtain ⟨w, hwF, hvu⟩ := List.mem_flatMap.mp hu
      obtain ⟨hw, hCond⟩ := List.mem_filter.mp hwF
      simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hCond
      exact hDrainedWal w hw hCond.1 hCond.2 u hvu

/-! ## Core Fidelity P1-1: Ref-GC Grace Retention & Concurrent Ref-Writer Theorems -/

/-- **`deleteRef` Retains Previous Objects for `tm.grace`:**
Deleting `(domain, name)` at `s.storeNow` does NOT immediately drop its
previously referenced objects from `activeObjects`: every object `x ∈ r.objects`
remains active in `r'.activeObjects tm t` for every `t < s.storeNow + tm.grace`,
and `CatalogInv` is preserved! -/
theorem deleteRef_retains_grace [DecidableEq ι] {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (valid : tm.Valid) {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {r : CatalogRef α} (hr : r ∈ s.refs) :
    let s' := catalogApply tm s (.deleteRef r.domain r.name)
    CatalogInv hash authScheme tm packDomain g variantObjects s' ∧
      ∃ r' ∈ s'.refs, r'.domain = r.domain ∧ r'.name = r.name ∧ r'.objects = [] ∧
        ∀ t, t < s.storeNow + tm.grace → ∀ x ∈ r.objects, x ∈ r'.activeObjects tm t := by
  intro s'
  have hInv' := inv.step valid ⟨.deleteRef r.domain r.name, trivial, rfl⟩
  refine ⟨hInv', r.replace [] s.storeNow, ?_, rfl, rfl, rfl, fun t ht x hx => ?_⟩
  · refine List.mem_map.mpr ⟨r, hr, ?_⟩
    simp
  · exact CatalogRef.mem_activeObjects.mpr (.inr ⟨r.objects, s.storeNow, List.mem_cons_self, ht, hx⟩)

/-- **`putRef` Retires Previous Objects on Existing Ref:**
Updating an existing ref `(ref.domain, ref.name)` via `putRef` preserves its
`createdAt`, switches `objects` to `ref.objects`, and retains the previous
`r.objects` in `r'.activeObjects tm t` for every `t < s.storeNow + tm.grace`! -/
theorem putRef_retires_previous [DecidableEq ι] {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (valid : tm.Valid) {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {r ref : CatalogRef α} (hr : r ∈ s.refs)
    (hDom : r.domain = ref.domain) (hName : r.name = ref.name)
    (hAllow : CatalogAllowed hash authScheme tm packDomain g variantObjects s (.putRef ref)) :
    let s' := catalogApply tm s (.putRef ref)
    CatalogInv hash authScheme tm packDomain g variantObjects s' ∧
      ∃ r' ∈ s'.refs, r'.domain = r.domain ∧ r'.name = r.name ∧
        r'.createdAt = r.createdAt ∧ r'.objects = ref.objects ∧
        ∀ t, t < s.storeNow + tm.grace → ∀ x ∈ r.objects, x ∈ r'.activeObjects tm t := by
  intro s'
  have hInv' := inv.step valid ⟨.putRef ref, hAllow, rfl⟩
  have hAny : (s.refs.any fun x => x.domain == ref.domain && x.name == ref.name) = true :=
    List.any_eq_true.mpr ⟨r, hr, by simp [hDom, hName]⟩
  refine ⟨hInv', r.replace ref.objects s.storeNow, ?_, rfl, rfl, rfl, rfl, fun t ht x hx => ?_⟩
  · dsimp only [s', catalogApply, replaceRef]
    simp only [hAny, ↓reduceIte]
    refine List.mem_map.mpr ⟨r, hr, ?_⟩
    simp [hDom, hName]
  · exact CatalogRef.mem_activeObjects.mpr (.inr ⟨r.objects, s.storeNow, List.mem_cons_self, ht, hx⟩)

/-- **`refCommit` Preserves `CatalogInv` & Committed Object Readability:**
Any allowed `refCommit id domain refName objs` preserves `CatalogInv` and
guarantees every object `o` reachable from `objs` is `ReadableIn packDomain
domain s'.packs o` (even across concurrent tombstoning during the writer's
`writerTtl` window!). -/
theorem refCommit_preserves_inv_and_resolvable [DecidableEq ι] {hash : Hash}
    {authScheme : Authz.Scheme} {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {id : Nat} {domain : Domains.Domain} {refName : Path} {objs : List α}
    (hAllow : CatalogAllowed hash authScheme tm packDomain g variantObjects s
      (.refCommit id domain refName objs)) :
    let s' := catalogApply tm s (.refCommit id domain refName objs)
    CatalogInv hash authScheme tm packDomain g variantObjects s' ∧
      ∀ o, Reachable g objs o → ReadableIn packDomain domain s'.packs o := by
  intro s'
  have hInv' := inv.step valid ⟨.refCommit id domain refName objs, hAllow, rfl⟩
  refine ⟨hInv', fun o hReach => ?_⟩
  have hInRef : ∃ r' ∈ s'.refs, r'.domain = domain ∧ Reachable g (r'.activeObjects tm s'.storeNow) o := by
    dsimp only [s', catalogApply, replaceRef]
    by_cases hAny : (s.refs.any fun r => r.domain == domain && r.name == refName) = true
    · simp only [hAny, ↓reduceIte]
      obtain ⟨r₀, hr₀, hCond⟩ := List.any_eq_true.mp hAny
      simp only [Bool.and_eq_true, beq_iff_eq] at hCond
      refine ⟨r₀.replace objs s.storeNow, List.mem_map.mpr ⟨r₀, hr₀, by simp [hCond.1, hCond.2]⟩,
        hCond.1, hReach.mono fun x hx => CatalogRef.mem_activeObjects.mpr (.inl hx)⟩
    · simp only [hAny]
      exact ⟨⟨domain, refName, s.storeNow, objs, []⟩, List.mem_cons_self, rfl,
        hReach.mono fun x hx => CatalogRef.mem_activeObjects.mpr (.inl hx)⟩
  obtain ⟨r', hr', hDom', hReach'⟩ := hInRef
  exact hInv'.rootedIn_readableIn valid (.inl ⟨r', hr', hDom', hReach'⟩)

/-- **Unified Ref-GC Safety Under Concurrent Ref-Writers (`ref_gc_safe_under_concurrent_refWriter`):**
Across ANY arbitrary multi-step trace `Star (CatalogStep ...)` interleaving
ref-writers (`refWriterHas`/`refWriterRead`/`refWriterUpload`/`refCommit`),
`putRef`/`deleteRef`, catalog writers/compactors, and GC (`mark`/`tombstonePack`/`deletePack`),
EVERY object known to or reachable from a `seen` ref of ANY in-TTL ref-writer
AND EVERY active/grace-retained ref object remains `ReadableIn` its domain! -/
theorem ref_gc_safe_under_concurrent_refWriter [DecidableEq ι] {hash : Hash}
    {authScheme : Authz.Scheme} {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s₀ s : CatalogState ι α}
    (inv₀ : CatalogInv hash authScheme tm packDomain g variantObjects s₀)
    (hStar : Star (CatalogStep hash authScheme tm packDomain g variantObjects) s₀ s) :
    (∀ rw ∈ s.refWriters, s.storeNow ≤ rw.first + tm.writerTtl →
      (∀ o ∈ rw.known, ReadableIn packDomain rw.domain s.packs o) ∧
      (∀ c ∈ rw.seen, ∀ o, Reachable g [c] o → ReadableIn packDomain rw.domain s.packs o)) ∧
    (∀ r ∈ s.refs, ∀ o, Reachable g (r.activeObjects tm s.storeNow) o →
      ReadableIn packDomain r.domain s.packs o) := by
  have inv := inv₀.reach valid hStar
  exact ⟨fun rw hrw hTtl =>
      ⟨fun o ho => inv.rootedIn_readableIn valid (.inr (.inr (.inr (.inr ⟨rw, hrw, rfl, hTtl, .inl ho⟩)))),
       fun c hc o hR => inv.rootedIn_readableIn valid (.inr (.inr (.inr (.inr ⟨rw, hrw, rfl, hTtl, .inr ⟨c, hc, hR⟩⟩))))⟩,
    fun r hr o hR => inv.rootedIn_readableIn valid (.inl ⟨r, hr, rfl, hR⟩)⟩

/-! ## P1-4: Bounded Global Recall Propagation Contract -/

/-- **Global Recall Propagates to Every Domain's Next Compaction:**
Once a global `.contentDigest` or `.unsignedPayload` recall `entry` is added via
`addRecall none entry none`, `entry` remains in `(effectiveRecalls s' d).entries`
for EVERY domain `d` along EVERY reachable trace `Star (CatalogStep ...)`, and
EVERY subsequent allowed `.compact newPacks newM` in ANY domain `d` MUST commit
`newM.manifest.recallRoot = (effectiveRecalls s' d).root` incorporating `entry`! -/
theorem global_recall_propagates_to_next_compact [DecidableEq ι] {hash : Hash}
    {authScheme : Authz.Scheme} {tm : CatalogTiming} {packDomain : ι → Domains.Domain}
    {g : Graph α} {variantObjects : Provenance.Variant → List α}
    {s₀ s₁ : CatalogState ι α} {entry : Provenance.RecallEntry}
    (hPermanent : (∃ d, entry.target = .contentDigest d) ∨ (∃ d, entry.target = .unsignedPayload d))
    (hIn₀ : entry ∈ s₀.globalRecalls.entries)
    (hStar : Star (CatalogStep hash authScheme tm packDomain g variantObjects) s₀ s₁) :
    (∀ d, entry ∈ (effectiveRecalls s₁ d).entries) ∧
      ∀ newPacks newM,
        CatalogAllowed hash authScheme tm packDomain g variantObjects s₁ (.compact newPacks newM) →
        entry ∈ (effectiveRecalls s₁ newM.manifest.domain).entries ∧
          newM.manifest.recallRoot = (effectiveRecalls s₁ newM.manifest.domain).root := by
  have hInGlobal : entry ∈ s₁.globalRecalls.entries := by
    induction hStar with
    | refl => exact hIn₀
    | tail _ hStep ih =>
      obtain ⟨e, _, rfl⟩ := hStep
      cases e with
      | putRef _ | deleteRef _ _ | refWriterHas _ _ _ | refWriterRead _ _ _ _
      | refWriterUpload _ _ _ | refCommit _ _ _ _ | refWriterAbandon _
      | writerStart _ _ _ _ | writerDedup _ _ _ | writerFinish _ _ | readerLoad _ _
      | compact _ _ | zombieCompact _ _ | mark _ _ | markStart _ | markEnd _ _
      | tombstonePack _ _ | restorePack _ _ | deleteWal _ _ _ _ | deletePack _ _
      | deleteManifest _ _ _ _ | createProbe _ | deleteProbe _ _ | takeover | tick _ =>
        exact ih
      | writerAppendWal domain writerId _ _ _ _ =>
        dsimp only [catalogApply]
        split <;> exact ih
      | addRecall domain? _ _ =>
        cases domain? with
        | none => exact List.mem_cons_of_mem _ ih
        | some _ => exact ih
      | pruneRecall _ domain? =>
        cases domain? with
        | none =>
          simp only [catalogApply, Provenance.pruneRecalls, List.mem_filter, Bool.not_eq_true']
          exact ⟨ih, Provenance.content_recall_never_pruned entry _ hPermanent⟩
        | some _ => exact ih
  have hInEff : ∀ d, entry ∈ (effectiveRecalls s₁ d).entries := fun d =>
    List.mem_append_left _ hInGlobal
  exact ⟨hInEff, fun _ newM hAllow => ⟨hInEff _, hAllow.2.2.2.2.1⟩⟩

/-- **Authority Contract for Fresh Snapshots & Active Recalls:**
A `Timestamp` authority obeying `FreshSnapshotRefusesStaleRecalls` in domain `d`
at catalog state `s` will NEVER sign a new `Timestamp` at `t.issuedAt ≥ r.recalledAt`
certifying a well-formed, recall-root-consistent `Snapshot` that omits an active
recall `r ∈ (effectiveRecalls s d).entries`. -/
def FreshSnapshotRefusesStaleRecalls (sigScheme : Format.Commit.Scheme)
    (tsKeys : List Bytes) (expectedCatalogId : Bytes) (d : Domains.Domain)
    (s : CatalogState ι α) : Prop :=
  ∀ r ∈ (effectiveRecalls s d).entries, ∀ (snap : Provenance.Snapshot) (t : Provenance.Timestamp),
    snap.wellFormed = true → snap.recallRoot = snap.recalls.root →
    t.wellFormed = true → t.catalogId = expectedCatalogId → t.domain = d →
    t.signer ∈ tsKeys → sigScheme.verify t.signer t.preimage t.signature = true →
    t.snapshotHash = snap.digest → r.recalledAt ≤ t.issuedAt → r ∈ snap.recalls.entries

/-- Snapshot and Timestamp signing preimages never collide because their domain
separation prefixes (`"terrane-snapshot-v1\0"` vs `"terrane-timestamp-v1\0"`)
differ at byte 8 (`'s'` vs `'t'`). -/
private theorem snapshot_preimage_ne_timestamp_preimage
    (snap : Provenance.Snapshot) (t : Provenance.Timestamp) :
    snap.preimage ≠ t.preimage := by
  intro hEq
  have h8 := congrArg (fun bs => bs[8]?) hEq
  simp [Provenance.Snapshot.preimage, Provenance.Timestamp.preimage,
    Provenance.snapshotDomain, Provenance.timestampDomain, Ident.ascii] at h8

/-- **Non-Vacuity / Satisfiability of `FreshSnapshotRefusesStaleRecalls`:**
Assuming only **second-preimage resistance at `snap₀`** (no distinct well-formed,
root-consistent snapshot hashes to `snap₀.digest` while omitting a recall from
`snap₀.recalls.entries` — avoiding any pigeonhole-unsatisfiable global
injectivity assumption on `Blake3.hash256`), an honest signing scheme certifying
BOTH `snap₀` and `t₀` simultaneously satisfies:
1. `sigScheme.verify snap₀.signer snap₀.preimage snap₀.signature = true`,
2. `sigScheme.verify t₀.signer t₀.preimage t₀.signature = true`,
3. `Provenance.checkFreshness sigScheme [snap₀.signer] [t₀.signer] expectedCatalogId d
    (.strict maxAge) floor now snap₀ (some t₀) = true`, AND
4. `FreshSnapshotRefusesStaleRecalls sigScheme [t₀.signer] expectedCatalogId d s`! -/
theorem freshSnapshotRefusesStaleRecalls_satisfiable
    (expectedCatalogId : Bytes) (d : Domains.Domain) (s : CatalogState ι α)
    (snap₀ : Provenance.Snapshot) (t₀ : Provenance.Timestamp)
    (maxAge floor now : Nat)
    (hSnapWf : snap₀.wellFormed = true)
    (hSnapStore : snap₀.catalogId = expectedCatalogId)
    (hSnapDom : snap₀.domain = d)
    (hSnapRoot : snap₀.recallRoot = snap₀.recalls.root)
    (hFloor : floor ≤ snap₀.manifestSeq)
    (hCovers : ∀ r ∈ (effectiveRecalls s d).entries, r ∈ snap₀.recalls.entries)
    (hTWf : t₀.wellFormed = true)
    (hTStore : t₀.catalogId = expectedCatalogId)
    (hTDom : t₀.domain = d)
    (hTSeq : t₀.snapshotSeq = snap₀.manifestSeq)
    (hTHash : t₀.snapshotHash = snap₀.digest)
    (hIssued : t₀.issuedAt ≤ now)
    (hNotExp : now ≤ t₀.expiresAt)
    (hFreshAge : now ≤ t₀.issuedAt + maxAge)
    (hNoSnapSecondPreimage : ∀ snap : Provenance.Snapshot,
      snap.wellFormed = true → snap.recallRoot = snap.recalls.root →
      snap.digest = snap₀.digest →
      ∀ r ∈ snap₀.recalls.entries, r ∈ snap.recalls.entries) :
    ∃ (sigScheme : Format.Commit.Scheme),
      sigScheme.verify snap₀.signer snap₀.preimage snap₀.signature = true ∧
      sigScheme.verify t₀.signer t₀.preimage t₀.signature = true ∧
      Provenance.checkFreshness sigScheme [snap₀.signer] [t₀.signer] expectedCatalogId d
        (.strict maxAge) floor now snap₀ (some t₀) = true ∧
      FreshSnapshotRefusesStaleRecalls sigScheme [t₀.signer] expectedCatalogId d s := by
  let honestScheme : Format.Commit.Scheme := {
    publicKey := fun _ => snap₀.signer
    sign := fun _ msg => if msg = snap₀.preimage then snap₀.signature else t₀.signature
    verify := fun k msg sig =>
      decide ((k = snap₀.signer ∧ msg = snap₀.preimage ∧ sig = snap₀.signature) ∨
              (k = t₀.signer ∧ msg = t₀.preimage ∧ sig = t₀.signature))
  }
  have hVerSnap : honestScheme.verify snap₀.signer snap₀.preimage snap₀.signature = true := by
    simp [honestScheme]
  have hVerTs : honestScheme.verify t₀.signer t₀.preimage t₀.signature = true := by
    simp [honestScheme]
  have hCheck : Provenance.checkFreshness honestScheme [snap₀.signer] [t₀.signer] expectedCatalogId d
      (.strict maxAge) floor now snap₀ (some t₀) = true := by
    simp [Provenance.checkFreshness, hSnapWf, hSnapStore, hSnapDom, hSnapRoot, hFloor,
      hVerSnap, hTWf, hTStore, hTDom, hTSeq, hTHash, hIssued, hNotExp, hFreshAge, hVerTs]
  refine ⟨honestScheme, hVerSnap, hVerTs, hCheck, ?_⟩
  intro r hr snap t hWf hRoot hTWf' _ _ _ hVer hHash _
  simp only [honestScheme, decide_eq_true_eq] at hVer
  rcases hVer with ⟨_, hPreSnap, _⟩ | ⟨_, hPreTs, _⟩
  · exact absurd hPreSnap.symm (snapshot_preimage_ne_timestamp_preimage snap₀ t)
  · have hTEq := Provenance.Timestamp.preimage_injective hTWf' hTWf hPreTs
    have hDigEq : snap.digest = snap₀.digest := hHash.symm.trans (hTEq.2.2.2.1.trans hTHash)
    exact hNoSnapSecondPreimage snap hWf hRoot hDigEq r (hCovers r hr)

/-- Concrete non-empty-recall witness showing `freshSnapshotRefusesStaleRecalls_satisfiable`
is inhabited by a real state `s₀` with a live recall `r₀ ∈ (effectiveRecalls s₀ .public).entries`,
well-formed `snap₀` and `t₀`, and `Provenance.checkFreshness = true`! -/
theorem freshSnapshotRefusesStaleRecalls_concrete_witness :
    ∃ (s₀ : CatalogState Unit Unit) (r₀ : Provenance.RecallEntry)
      (snap₀ : Provenance.Snapshot) (t₀ : Provenance.Timestamp) (catalogId : Bytes),
      r₀ ∈ (effectiveRecalls s₀ .public).entries ∧
      snap₀.wellFormed = true ∧
      snap₀.catalogId = catalogId ∧
      snap₀.domain = .public ∧
      snap₀.recallRoot = snap₀.recalls.root ∧
      (∀ r ∈ (effectiveRecalls s₀ .public).entries, r ∈ snap₀.recalls.entries) ∧
      t₀.wellFormed = true ∧
      t₀.catalogId = catalogId ∧
      t₀.domain = .public ∧
      t₀.snapshotSeq = snap₀.manifestSeq ∧
      t₀.snapshotHash = snap₀.digest ∧
      ((∀ snap : Provenance.Snapshot,
          snap.wellFormed = true → snap.recallRoot = snap.recalls.root →
          snap.digest = snap₀.digest →
          ∀ r ∈ snap₀.recalls.entries, r ∈ snap.recalls.entries) →
        ∃ sigScheme,
          Provenance.checkFreshness sigScheme [snap₀.signer] [t₀.signer] catalogId .public
            (.strict 60) 1 100 snap₀ (some t₀) = true ∧
          FreshSnapshotRefusesStaleRecalls sigScheme [t₀.signer] catalogId .public s₀) := by
  let catalogId : Bytes := List.replicate 16 0x42
  let d32 : Digest := ⟨List.replicate 32 0x11⟩
  let pk32 : Bytes := List.replicate 32 0x22
  let sig64 : Bytes := List.replicate 64 0x33
  let r₀ : Provenance.RecallEntry := ⟨.contentDigest d32, Ident.ascii "cve", 50⟩
  let rs : Provenance.RecallSet := ⟨[r₀]⟩
  let s₀ : CatalogState Unit Unit :=
    { CatalogState.empty with domainRecalls := fun d => if d == .public then rs else ⟨[]⟩ }
  let snap₀ : Provenance.Snapshot :=
    ⟨catalogId, .public, 1, d32, rs, rs.root, d32, pk32, sig64⟩
  let t₀ : Provenance.Timestamp :=
    ⟨catalogId, .public, 1, snap₀.digest, 90, 150, pk32, sig64⟩
  have hRootLen : rs.root.bytes.length = 32 := Blake3.hash256_length _
  have hDigLen : snap₀.digest.bytes.length = 32 := Blake3.hash256_length _
  have hSnapWf : snap₀.wellFormed = true := by
    simp only [Provenance.Snapshot.wellFormed, Provenance.Snapshot.value, Cbor.Value.wellFormed,
      Cbor.wellFormedItems, hRootLen, snap₀, rs]
    decide
  have hTWf : t₀.wellFormed = true := by
    simp only [Provenance.Timestamp.wellFormed, Provenance.Timestamp.value, Cbor.Value.wellFormed,
      Cbor.wellFormedItems, hDigLen, t₀]
    decide
  refine ⟨s₀, r₀, snap₀, t₀, catalogId, ?_, hSnapWf, rfl, rfl, rfl, ?_, hTWf, rfl, rfl, rfl, rfl, ?_⟩
  · simp [effectiveRecalls, s₀, rs, CatalogState.empty]
  · intro r hr
    simpa [effectiveRecalls, s₀, rs, snap₀, CatalogState.empty] using hr
  · intro hNoColl
    obtain ⟨scheme, _, _, hChk, hAuth⟩ :=
      freshSnapshotRefusesStaleRecalls_satisfiable catalogId .public s₀ snap₀ t₀ 60 1 100
        hSnapWf rfl rfl rfl (by decide)
        (fun r hr => by simpa [effectiveRecalls, s₀, rs, snap₀, CatalogState.empty] using hr)
        hTWf rfl rfl rfl rfl (by decide) (by decide) (by decide) hNoColl
    exact ⟨scheme, hChk, hAuth⟩

/-- **Bounded Freshness for ANY Active Recall (including active `.tokenId` recalls):**
In ANY state `s` where `entry ∈ (effectiveRecalls s domain).entries`:
1. Under `.strict maxAge` and any `Timestamp` authority obeying
   `FreshSnapshotRefusesStaleRecalls` at `s`, once `now > entry.recalledAt + maxAge`,
   NO reader in `domain` can accept any snapshot omitting `entry` (`entry ∉ snap.recalls.entries`),
   with any `Timestamp`.
2. Under `.monotonic`, once the reader advances `localFloorSeq` to `newSeq`, NO
   older snapshot (`preSnap.manifestSeq < newSeq`) can ever be accepted again. -/
theorem active_recall_freshness_bound
    (sigScheme : Format.Commit.Scheme) (snapshotKeys tsKeys : List Bytes)
    (expectedCatalogId : Bytes) (domain : Domains.Domain)
    {s : CatalogState ι α} {entry : Provenance.RecallEntry}
    (hInEff : entry ∈ (effectiveRecalls s domain).entries)
    (hAuth : FreshSnapshotRefusesStaleRecalls sigScheme tsKeys expectedCatalogId domain s) :
    (∀ maxAge floor now (snap : Provenance.Snapshot) (ts : Option Provenance.Timestamp),
      entry ∉ snap.recalls.entries →
      entry.recalledAt + maxAge < now →
      Provenance.checkFreshness sigScheme snapshotKeys tsKeys expectedCatalogId domain
        (.strict maxAge) floor now snap ts = false) ∧
    (∀ newSeq now (preSnap : Provenance.Snapshot) ts,
      preSnap.manifestSeq < newSeq →
      Provenance.checkFreshness sigScheme snapshotKeys tsKeys expectedCatalogId domain
        .monotonic newSeq now preSnap ts = false) := by
  refine ⟨fun maxAge floor now snap ts hMissing hPast => ?_,
    fun newSeq now preSnap ts hOld =>
      Provenance.freshness_no_rollback sigScheme snapshotKeys tsKeys expectedCatalogId
        domain .monotonic newSeq now preSnap ts hOld⟩
  cases ts with
  | none =>
    exact Provenance.strict_missing_timestamp_fails sigScheme snapshotKeys tsKeys
      expectedCatalogId domain maxAge floor now snap
  | some t =>
    cases hChk : Provenance.checkFreshness sigScheme snapshotKeys tsKeys expectedCatalogId
        domain (.strict maxAge) floor now snap (some t) with
    | false => rfl
    | true =>
      exfalso
      simp only [Provenance.checkFreshness, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hChk
      obtain ⟨hSnap, hTs⟩ := hChk
      obtain ⟨⟨⟨⟨⟨⟨hSnapWf, _⟩, _⟩, hSnapRoot⟩, _⟩, _⟩, _⟩ := hSnap
      obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨hTWf, hTStore⟩, hTDom⟩, hTSigIn⟩, _⟩, hTHash⟩, _⟩, _⟩, hTAge⟩, hTVer⟩ := hTs
      have hIssGe : entry.recalledAt ≤ t.issuedAt := by omega
      exact hMissing (hAuth entry hInEff snap t hSnapWf hSnapRoot hTWf hTStore hTDom
        hTSigIn hTVer hTHash hIssGe)

/-- **End-to-End Bounded Global Recall Freshness Contract (`.strict` vs `.monotonic`):**
Starting from ANY state `s₀` where a permanent global recall `entry`
(`.contentDigest` or `.unsignedPayload`) has been added via `addRecall none entry none`,
along ANY reachable trace `Star (CatalogStep ...) s₀ s₁` into state `s₁`:
1. **Strict mode (`FreshnessMode.strict maxAge`):** under any `Timestamp` authority
   obeying `FreshSnapshotRefusesStaleRecalls` at `s₁`, once `now > entry.recalledAt + maxAge`,
   NO reader in ANY domain `d` (even an idle domain with zero writes!) can accept
   any pre-recall `Snapshot` (`entry ∉ snap.recalls.entries`), with any `Timestamp`!
2. **Monotonic mode (`FreshnessMode.monotonic`):** once a domain compacts to
   `newSeq` (incorporating `entry` via `global_recall_propagates_to_next_compact`)
   and the reader advances `localFloorSeq` to `newSeq`, NO pre-recall snapshot
   with `preSnap.manifestSeq < newSeq` can ever be accepted again! -/
theorem global_recall_freshness_bound [DecidableEq ι] {hash : Hash}
    {authScheme : Authz.Scheme} {tm : CatalogTiming} {packDomain : ι → Domains.Domain}
    {g : Graph α} {variantObjects : Provenance.Variant → List α}
    (sigScheme : Format.Commit.Scheme) (snapshotKeys tsKeys : List Bytes)
    (expectedCatalogId : Bytes) (domain : Domains.Domain)
    {s₀ s₁ : CatalogState ι α} {entry : Provenance.RecallEntry}
    (hPermanent : (∃ d, entry.target = .contentDigest d) ∨ (∃ d, entry.target = .unsignedPayload d))
    (hIn₀ : entry ∈ s₀.globalRecalls.entries)
    (hStar : Star (CatalogStep hash authScheme tm packDomain g variantObjects) s₀ s₁)
    (hAuth : FreshSnapshotRefusesStaleRecalls sigScheme tsKeys expectedCatalogId domain s₁) :
    (∀ maxAge floor now (snap : Provenance.Snapshot) (ts : Option Provenance.Timestamp),
      entry ∉ snap.recalls.entries →
      entry.recalledAt + maxAge < now →
      Provenance.checkFreshness sigScheme snapshotKeys tsKeys expectedCatalogId domain
        (.strict maxAge) floor now snap ts = false) ∧
    (∀ newSeq now (preSnap : Provenance.Snapshot) ts,
      preSnap.manifestSeq < newSeq →
      Provenance.checkFreshness sigScheme snapshotKeys tsKeys expectedCatalogId domain
        .monotonic newSeq now preSnap ts = false) :=
  active_recall_freshness_bound sigScheme snapshotKeys tsKeys expectedCatalogId domain
    ((global_recall_propagates_to_next_compact hPermanent hIn₀ hStar).1 domain) hAuth

/-! ## DR Bucket-Copy Restore: Lease Fencing & Catalog Continuity -/

/-- **End-to-End DR Bucket-Copy Restore Theorem (`dr_restore_fences_leases_and_preserves_catalog`):**
When a Terrane bucket with `STORE` record `old` (`old.wellFormed = true`) is
copied byte-for-byte to a DR bucket and restored via `fresh := old.forRestore freshUuid`
(`freshUuid.length = 16`, `freshUuid ≠ old.uuid`):
1. **Store Record Well-Formedness & Identity Separation:**
   `fresh.wellFormed = true`, `fresh.uuid = freshUuid`, and `fresh.catalogId = old.catalogId`.
2. **GC Lease Fencing:**
   Every pre-restore GC collector holding (`mine.store = old.uuid`) is immediately
   refused (`oldGcLease.permits fresh mine now = false`), and any copied GC lease
   (`oldGcLease.store = old.uuid`) is immediately vacant (`Format.Records.vacant fresh now (some oldGcLease) = true`).
3. **Compaction Lease Fencing & Takeover:**
   Every pre-restore compaction lease (`oldCompact.store = old.uuid`) is immediately
   vacant (`Multimap.CompactLease.vacant fresh.uuid now (some oldCompact) = true`)
   and refuses old holders (`oldCompact.permits fresh.uuid holder epoch now = false`);
   a new compactor taking over against `fresh.uuid` receives a lease bound to
   `fresh.uuid` with strictly higher epoch `max oldCompact.epoch observedMaxEpoch + 1`.
4. **Copied Signed Catalog Continuity:**
   Under `expectedCatalogId := fresh.catalogId`, copied WAL segments
   (`Wal.validateSegment`), manifests (`Multimap.resolveLatestManifest`),
   Snapshots + Timestamps (`Provenance.checkFreshness`), and Endorsements
   (`Provenance.validSignersFor` against target with `catalogId := fresh.catalogId`)
   evaluate identically to `old.catalogId` — ZERO re-signing required!
5. **Post-Restore Compaction Chaining:**
   A new manifest `nextM` produced after restore (`nextM.catalogId = fresh.catalogId`,
   `acceptManifest (some copiedM) nextM = true`, `nextM.compactorEpoch ≥ copiedM.compactorEpoch`)
   chains cleanly onto `copiedM` and resolves to `some nextM` under
   `Multimap.resolveLatestManifest fresh.catalogId domain isTrusted (some copiedM) [nextM]`.
6. **Foreign Catalog Replay Still Rejected:**
   Any WAL segment, manifest, or snapshot carrying a foreign `catalogId ≠ old.catalogId`
   remains rejected under `fresh.catalogId`! -/
theorem dr_restore_fences_leases_and_preserves_catalog
    (old : Format.Records.StoreRecord) (freshUuid : Bytes)
    (hOldWf : old.wellFormed = true) (hFreshLen : freshUuid.length = 16)
    (hRenamed : freshUuid ≠ old.uuid)
    (sigScheme : Format.Commit.Scheme) (authScheme : Authz.Scheme)
    (issuers : List Authz.Key) (budget : Wal.Budget) (domain : Domains.Domain)
    (epochs : Domains.Domain → Path → Nat) (now : Nat) :
    let fresh := old.forRestore freshUuid
    -- (1) Well-formedness & identity separation
    fresh.wellFormed = true ∧ fresh.uuid = freshUuid ∧ fresh.catalogId = old.catalogId ∧
    -- (2) GC lease fencing
    (∀ (oldLease : Format.Records.Lease) (mine : Format.Records.Holding),
      oldLease.store = old.uuid → mine.store = old.uuid →
      oldLease.permits fresh mine now = false ∧
      Format.Records.vacant fresh now (some oldLease) = true) ∧
    -- (3) Compaction lease fencing & takeover
    (∀ (oldCompact : Multimap.CompactLease) (holder : Bytes) (epoch : Nat),
      oldCompact.store = old.uuid →
      Multimap.CompactLease.vacant fresh.uuid now (some oldCompact) = true ∧
      oldCompact.permits fresh.uuid holder epoch now = false) ∧
    (∀ (oldCompact : Multimap.CompactLease) (newHolder : Bytes)
      (term margin observedMaxEpoch : Nat),
      oldCompact.store = old.uuid →
      validUtf8 newHolder = true → newHolder.length < Cbor.limit →
      0 < margin → margin < term → now + term < Cbor.limit →
      max oldCompact.epoch observedMaxEpoch + 1 < Cbor.limit →
      Multimap.takeoverLease fresh.uuid (some oldCompact) newHolder now term margin observedMaxEpoch =
        some ⟨fresh.uuid, newHolder, max oldCompact.epoch observedMaxEpoch + 1, now + term, margin⟩) ∧
    -- (4) Copied signed catalog objects validate identically under `fresh.catalogId`
    (∀ ps, Wal.validateSegment sigScheme authScheme issuers budget fresh.catalogId domain epochs ps =
      Wal.validateSegment sigScheme authScheme issuers budget old.catalogId domain epochs ps) ∧
    (∀ isTrusted hint listed,
      Multimap.resolveLatestManifest fresh.catalogId domain isTrusted hint listed =
      Multimap.resolveLatestManifest old.catalogId domain isTrusted hint listed) ∧
    (∀ snapKeys tsKeys mode floor snap ts,
      Provenance.checkFreshness sigScheme snapKeys tsKeys fresh.catalogId domain mode floor now snap ts =
      Provenance.checkFreshness sigScheme snapKeys tsKeys old.catalogId domain mode floor now snap ts) ∧
    (∀ policy ns key cid clos endorsements,
      Provenance.validSignersFor sigScheme now policy ⟨fresh.catalogId, domain, ns, key, cid, clos⟩ endorsements =
      Provenance.validSignersFor sigScheme now policy ⟨old.catalogId, domain, ns, key, cid, clos⟩ endorsements) ∧
    -- (5) Post-restore compactor chains cleanly onto copied manifest
    (∀ (isTrusted : Multimap.Manifest → Bool) (copiedM nextM : Multimap.Manifest),
      copiedM.catalogId = old.catalogId → copiedM.domain = domain →
      copiedM.wellFormed = true → isTrusted copiedM = true →
      nextM.catalogId = fresh.catalogId → nextM.domain = domain →
      nextM.wellFormed = true → isTrusted nextM = true →
      Multimap.acceptManifest (some copiedM) nextM = true →
      Multimap.resolveLatestManifest fresh.catalogId domain isTrusted (some copiedM) [nextM] =
        some nextM) ∧
    -- (6) Foreign catalog replay still rejected
    (∀ ps, ps.segment.header.catalogId ≠ old.catalogId →
      Wal.validateSegment sigScheme authScheme issuers budget fresh.catalogId domain epochs ps = false) ∧
    (∀ isTrusted m, m.catalogId ≠ old.catalogId →
      Multimap.resolveLatestManifest fresh.catalogId domain isTrusted none [m] = none) ∧
    (∀ snapKeys tsKeys mode floor snap ts, snap.catalogId ≠ old.catalogId →
      Provenance.checkFreshness sigScheme snapKeys tsKeys fresh.catalogId domain mode floor now snap ts = false) := by
  intro fresh
  obtain ⟨hFreshWf, hFreshUuid, hFreshCid⟩ := Format.Records.StoreRecord.forRestore_spec hOldWf hFreshLen
  have hUuidNe : fresh.uuid ≠ old.uuid := hFreshUuid ▸ hRenamed
  refine ⟨hFreshWf, hFreshUuid, hFreshCid, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro oldLease mine hLeaseStore hMineStore
    exact ⟨Format.Records.restore_refuses_old hUuidNe hMineStore oldLease now,
      Format.Records.foreign_lease_vacant (by rw [hLeaseStore]; exact Ne.symm hUuidNe) now⟩
  · intro oldCompact holder epoch hStore
    have hNe : oldCompact.store ≠ fresh.uuid := by rw [hStore]; exact Ne.symm hUuidNe
    refine ⟨?_, ?_⟩
    · simp [Multimap.CompactLease.vacant, hNe]
    · simp [Multimap.CompactLease.permits, beq_false_of_ne hNe]
  · intro oldCompact newHolder term margin observedMaxEpoch hStore hUtf hHlen hMpos hMlt hExp hEpLt
    have hNe : oldCompact.store ≠ fresh.uuid := by rw [hStore]; exact Ne.symm hUuidNe
    have hVac : Multimap.CompactLease.vacant fresh.uuid now (some oldCompact) = true := by
      simp [Multimap.CompactLease.vacant, hNe]
    have hFLen : fresh.uuid.length = 16 := hFreshUuid ▸ hFreshLen
    unfold Multimap.takeoverLease
    have hNotLen : (fresh.uuid.length != 16) = false := by simp [hFLen]
    have hNotHlen : ¬ (Cbor.limit ≤ newHolder.length) := by omega
    have hNotM0 : (margin == 0) = false := beq_false_of_ne (by omega)
    have hNotTm : ¬ (term ≤ margin) := by omega
    have hNotExp : ¬ (Cbor.limit ≤ now + term) := by omega
    simp [hNotLen, hUtf, hNotHlen, hNotM0, hNotTm, hNotExp, hVac, hEpLt]
  · intro ps; rw [hFreshCid]
  · intro isTrusted hint listed; rw [hFreshCid]
  · intro snapKeys tsKeys mode floor snap ts; rw [hFreshCid]
  · intro policy ns key cid clos endorsements; rw [hFreshCid]
  · intro isTrusted copiedM nextM hCCid hCDom hCWf hCTr hNCid hNDom hNWf hNTr hAcc
    exact Multimap.resolveLatest_beats_stale_hint (hCCid.trans hFreshCid.symm) hCDom hCWf hCTr
      hNCid hNDom hNWf hNTr hAcc
  · intro ps hNe
    have hNe' : ps.segment.header.catalogId ≠ fresh.catalogId := by rw [hFreshCid]; exact hNe
    simp [Wal.validateSegment, hNe']
  · intro isTrusted m hNe
    have hNe' : m.catalogId ≠ fresh.catalogId := by rw [hFreshCid]; exact hNe
    simp [Multimap.resolveLatestManifest, Multimap.resolveFromTrusted, hNe']
  · intro snapKeys tsKeys mode floor snap ts hNe
    have hNe' : snap.catalogId ≠ fresh.catalogId := by rw [hFreshCid]; exact hNe
    simp [Provenance.checkFreshness, hNe']

/-- **Retention-Policy Eviction Preserves `CatalogInv` (`retention_evictable_preserves_catalogInv`):**
For ANY unified retention policy `pol : Multimap.Retention.RetentionPolicy`,
ANY lock-free `ns = "access"` touch batch `touches`, and ANY `CatalogInv` state
`s`, executing a compaction step `.compact newPacks newM` whose surviving
variants are computed by `Multimap.Retention.planCompactionRetention pol
(effectiveRecalls s d) touches s.storeNow candidates` (dropping recalled,
TTL-expired, and over-quota unprotected LRU variants) preserves `CatalogInv`! -/
theorem retention_evictable_preserves_catalogInv [DecidableEq ι] {hash : Hash}
    {authScheme : Authz.Scheme} {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    (pol : Multimap.Retention.RetentionPolicy) (touches : List Multimap.Retention.AccessTouch)
    {newPacks : List (Pack ι α)} {newM : StoredManifest ι α}
    (hSeqGt : s.latestSeq newM.manifest.domain < newM.manifest.seq)
    (hKeyFresh : ∀ m ∈ s.manifests, m.manifest.domain = newM.manifest.domain →
      m.manifest.compactorEpoch = newM.manifest.compactorEpoch →
      m.manifest.seq ≠ newM.manifest.seq)
    (hEpMono : s.compactorEpoch newM.manifest.domain ≤ newM.manifest.compactorEpoch)
    (hCreated : newM.createdAt = s.storeNow)
    (hRecRoot : newM.manifest.recallRoot = (effectiveRecalls s newM.manifest.domain).root)
    (hVarCov : ∀ v ∈ newM.variants, ∀ o, Reachable g (variantObjects v) o → Reachable g newM.objects o)
    (hPrevMatch :
      let d := newM.manifest.domain
      match (acceptedManifestsIn s d).find? fun m => m.manifest.seq == s.latestSeq d with
      | none =>
        s.latestSeq d = 0 ∧ newM.manifest.wellFormed = true ∧
          (∀ v ∈ newM.variants, ∃ w ∈ s.wals, w.domain = d ∧ v ∈ w.variants)
      | some prev =>
        acceptManifest (some prev.manifest) newM.manifest = true ∧
          (∀ v ∈ newM.variants, v ∈ prev.variants ∨
            ∃ w ∈ s.wals, w.domain = d ∧ v ∈ w.variants))
    (hPlan :
      let d := newM.manifest.domain
      let prevVars := match (acceptedManifestsIn s d).find? fun m => m.manifest.seq == s.latestSeq d with
        | none => []
        | some prev => prev.variants
      let walVars := (s.wals.filter fun w =>
        w.domain == d && decide (w.segment.header.seq ≤ (newM.manifest.watermarkOf w.writer).seq)).flatMap
          (·.variants)
      newM.variants = (Multimap.Retention.planCompactionRetention pol
        (effectiveRecalls s d) touches s.storeNow (prevVars ++ walVars)).survivingVariants)
    (hPacksOk : ∀ p ∈ newPacks, p.tombstone = none ∧ p.born = s.storeNow ∧
      Domains.mayReference newM.manifest.domain (packDomain p.id) = true ∧
      ∀ old ∈ s.packs, old.id ≠ p.id)
    (hResolvable : ∀ o, Reachable g newM.objects o →
      ResolvableIn packDomain newM.manifest.domain (s.packs ++ newPacks) o) :
    let d := newM.manifest.domain
    let prevVars := match (acceptedManifestsIn s d).find? fun m => m.manifest.seq == s.latestSeq d with
      | none => []
      | some prev => prev.variants
    let walVars := (s.wals.filter fun w =>
      w.domain == d && decide (w.segment.header.seq ≤ (newM.manifest.watermarkOf w.writer).seq)).flatMap
        (·.variants)
    (∀ v ∈ prevVars ++ walVars,
      v ∈ newM.variants ∨ EvictableWith pol touches s d (prevVars ++ walVars) v) ∧
      (∀ v ∈ newM.variants, Provenance.isRecalled (effectiveRecalls s d) v = false) ∧
      CatalogInv hash authScheme tm packDomain g variantObjects
        (catalogApply tm s (.compact newPacks newM)) := by
  intro d prevVars walVars
  have hNotRecNew : ∀ v ∈ newM.variants, Provenance.isRecalled (effectiveRecalls s d) v = false := by
    intro v hv
    cases hR : Provenance.isRecalled (effectiveRecalls s d) v with
    | false => rfl
    | true =>
      rw [hPlan] at hv
      exact absurd hv (Multimap.Retention.retention_drops_all_recalled pol
        (effectiveRecalls s d) touches s.storeNow (prevVars ++ walVars) hR)
  have hEvictCov : ∀ v ∈ prevVars ++ walVars,
      v ∈ newM.variants ∨ EvictableWith pol touches s d (prevVars ++ walVars) v := by
    intro v _
    by_cases hvIn : v ∈ newM.variants
    · exact .inl hvIn
    · rw [hPlan] at hvIn
      exact .inr (.inr (.inr hvIn))
  have hAllowPol : CatalogAllowedWith
      (fun d' v => EvictableWith pol touches s d' (prevVars ++ walVars) v)
      hash authScheme tm packDomain g variantObjects s (.compact newPacks newM) := by
    refine ⟨hSeqGt, hKeyFresh, hEpMono, hCreated, hRecRoot, hVarCov, ?_, ?_, hPacksOk, hResolvable⟩
    · dsimp only [d] at hPrevMatch ⊢
      cases hFind : (acceptedManifestsIn s newM.manifest.domain).find?
          (fun m => m.manifest.seq == s.latestSeq newM.manifest.domain) with
      | none =>
        rw [hFind] at hPrevMatch
        exact ⟨hPrevMatch.1, hPrevMatch.2.1, fun v hv =>
          let ⟨w, hw, hDom, hvW⟩ := hPrevMatch.2.2 v hv
          ⟨w, hw, hDom, hvW, hNotRecNew v hv⟩⟩
      | some prev =>
        rw [hFind] at hPrevMatch
        refine ⟨hPrevMatch.1, fun v hvPrev => ?_, fun v hv => ?_⟩
        · exact hEvictCov v (List.mem_append_left _ (by simp [prevVars, d, hFind, hvPrev]))
        · rcases hPrevMatch.2 v hv with hP | ⟨w, hw, hDom, hvW⟩
          · exact .inl hP
          · exact .inr ⟨w, hw, hDom, hvW, hNotRecNew v hv⟩
    · intro w hw hDomW hWmSeq v hvW
      have hvWal : v ∈ walVars :=
        List.mem_flatMap.mpr ⟨w, List.mem_filter.mpr ⟨hw, by simp [d, hDomW, hWmSeq]⟩, hvW⟩
      exact hEvictCov v (List.mem_append_right _ hvWal)
  exact ⟨hEvictCov, hNotRecNew, inv.step_with valid hAllowPol⟩

end Terrane.Collect.Catalog
