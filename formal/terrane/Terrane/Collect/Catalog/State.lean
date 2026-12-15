import Terrane.Store
import Terrane.Domains
import Terrane.Relation
import Terrane.Multimap.Manifest
import Terrane.Multimap.Retention
import Terrane.Provenance.Recall
import Terrane.Format.KeyListing
import Terrane.Format.Records
import Terrane.Format.Node
import Terrane.Nix.Catalog
import Terrane.Cache.Reapi
import Terrane.Cache.Oci
import Terrane.Cache.Actions

/-!
# Unified Multi-Domain Catalog Garbage Collection

Compaction (`Terrane.Multimap.Manifest`) ONLY creates immutable packs and
numbered L1 manifests and advances per-writer watermarks — it NEVER deletes
WAL segments or old packs inline. Deletion belongs exclusively to the sole
multi-domain garbage collector (`Terrane.Collect.Catalog`), modeled here as a
full labeled transition system (`CatalogEvent` / `CatalogAllowed` /
`CatalogStep` / `Star`) with **ZERO omniscient oracles and ZERO mutable ghost
fields**:

* **Single Unified Root Class (`acceptedManifests ∪ wals`):**
  * Every surface (Nix, REAPI, OCI, Actions, Git/filesystem trees) lives in the
    unified WAL + L1 multimap catalog, sharing `<domain>/packs/` under a single
    collector mark (`CatalogComplete` unions `acceptedManifests s ∪ s.wals`) and
    single timing block `CatalogTiming`.
* **Multi-domain isolation & cross-domain `public` protection (`Domains.mayReference`):**
  * Packs carry `packDomain : ι → Domains.Domain`; every manifest, WAL,
    writer, and reader is tagged with its `Domains.Domain`, and every domain
    tracks its own `(latestSeq d, compactorEpoch d)`.
  * Every root (manifest, WAL, active writer) may ONLY reference packs in
    a domain permitted by `Domains.mayReference ownerDomain (packDomain p.id)`
    (`catalog_public_closed`, `catalog_private_closed`).
  * Marking `public` packs unions roots from `e/manifests/` and `e/wal/` across
    EVERY domain `e` with `Domains.mayReference e .public = true`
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

/-- Timing parameters governing unified Catalog GC grace horizons. -/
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
  L1 eviction of expired cache entries during compaction. -/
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
catalog mark (`markStart` → `markEnd`):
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

/-- An immutable stored catalog metadata artifact (hotcache, hotcache shard,
or packDir node) tracked by two-phase tombstone-then-delete catalog GC. -/
structure StoredMeta (ι : Type) where
  id : ι
  born : Nat
  tombstone : Option Nat := none
  deriving DecidableEq, Repr

/-- An immutable stored L1 manifest tracked by catalog GC (NO mutable
`supersededAt` field and NO ghost `isAccepted` flag!). -/
structure StoredManifest (ι α : Type) where
  manifest : Manifest
  packs : List ι
  objects : List α
  variants : List Provenance.Variant
  createdAt : Nat
  /-- Immutable per-manifest catalog metadata artifact keys (hotcache,
  hotcache shards, packDir nodes) pinned while the manifest remains listed and
  reclaimable via two-phase `tombstoneMeta` → `deleteMeta` once the manifest is
  deleted and aged past `tm.grace`. -/
  metaArtifacts : List Bytes := []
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
  /-- Store timestamp when this WAL segment was quarantined by the collector
  after the latest accepted manifest ran past it and observed a genuine
  sequence gap, broken hash chain, or corrupt payload; `none` while
  unquarantined. -/
  quarantinedAt : Option Nat := none
  /-- Whether this WAL segment failed parsing or `Wal.validateSegment` (e.g.
  corrupt body or signature at `seq = wm.seq + 1` with matching `prevWalHash`),
  preventing the compactor from advancing past it. -/
  corrupt : Bool := false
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
objects across `acceptedManifests` and `wals` (never inspecting `s.writers`). -/
structure CatalogMark (ι α : Type) where
  taken : Nat
  live : List α
  liveDeltaPacks : List (ι × Bytes)
  /-- Pinned live accepted manifests `(domain, compactorEpoch, seq)`. -/
  liveEpochs : List (Domains.Domain × Nat × Nat)
  /-- Pinned WAL base L1 sequences `(domain, baseL1Epoch)`. -/
  liveWalBaseSeqs : List (Domains.Domain × Nat) := []
  /-- Pinned immutable catalog metadata artifact keys referenced by ALL listed
  manifests in `s.manifests` (hotcache, hotcache shards, packDir nodes). -/
  liveMeta : List Bytes := []
  deriving DecidableEq, Repr

/-- Full multi-domain unified Catalog state shared by catalog writers, readers,
live compactors, stale-epoch zombies, and GC. -/
structure CatalogState (ι α : Type) where
  packs : List (Pack ι α)
  manifests : List (StoredManifest ι α)
  wals : List (StoredWal ι α)
  writers : List (ActiveWriter α)
  readers : List ActiveReader
  /-- Global recall/quarantine set applying across all disclosure domains. -/
  globalRecalls : Provenance.RecallSet := ⟨[]⟩
  /-- Per-domain recall/quarantine sets aligned with each domain's
  `Manifest.recallRoot` (`(effectiveRecalls s d).root`). -/
  domainRecalls : Domains.Domain → Provenance.RecallSet := fun _ => ⟨[]⟩
  /-- Startup conditional-write probe objects `(probeKey, createdAt)` created on
  `createOnly` prefixes and swept by GC after `grace`. -/
  probes : List (Bytes × Nat)
  /-- Stored immutable catalog metadata artifacts (hotcache, hotcache shards,
  packDir nodes) referenced by manifests and reclaimed via two-phase
  `tombstoneMeta` → `deleteMeta`. -/
  metaObjects : List (StoredMeta Bytes) := []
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

/-- The authoritative latest accepted manifest for domain `d`, selected as the
accepted manifest whose sequence number equals `s.latestSeq d`. -/
def latestAcceptedManifestIn (s : CatalogState ι α) (d : Domains.Domain) :
    Option (StoredManifest ι α) :=
  (acceptedManifestsIn s d).find? fun m => m.manifest.seq == s.latestSeq d

/-- Whether a stored WAL segment `w` belongs to the authoritative live view of
domain `d`: it is in `d`, neither corrupt nor quarantined, and strictly
uncompacted relative to `latestAcceptedManifestIn s d` (when present, its
sequence number strictly exceeds `(prev.manifest.watermarkOf w.writer).seq`). -/
def uncompactedValidWal (s : CatalogState ι α) (d : Domains.Domain)
    (w : StoredWal ι α) : Bool :=
  w.domain == d && !w.corrupt && w.quarantinedAt.isNone &&
    match latestAcceptedManifestIn s d with
    | none => true
    | some prev => decide ((prev.manifest.watermarkOf w.writer).seq < w.segment.header.seq)

/-- Authoritative live candidate variants currently visible in domain `d`: the
latest accepted manifest's variants plus all uncompacted, non-corrupt,
non-quarantined WAL variants in `d`. -/
def domainVariants (s : CatalogState ι α) (d : Domains.Domain) : List Provenance.Variant :=
  let prevVars :=
    match latestAcceptedManifestIn s d with
    | none => []
    | some prev => prev.variants
  let walVars := (s.wals.filter (uncompactedValidWal s d)).flatMap (·.variants)
  prevVars ++ walVars

/-- Generalized compaction-driven eviction predicate under retention policy `pol`,
lock-free `ns = "access"` touches `touches`, and domain candidate set
`candidates`: a variant `v` is eligible for eviction iff it is actively recalled
OR is evicted by `Multimap.Retention.planCompactionRetention` (which strictly
respects `protectedByLive`, per-namespace idle TTL via `effectiveLastUsed`,
anti-resurrection tombstone rules, and dependency-ranked LRU quota sweeps). -/
def EvictableWith (pol : Multimap.Retention.RetentionPolicy)
    (touches : List Multimap.Retention.AccessTouch)
    (s : CatalogState ι α) (d : Domains.Domain)
    (candidates : List Provenance.Variant) (v : Provenance.Variant) : Prop :=
  Provenance.isRecalled (effectiveRecalls s d) v = true ∨
    v ∉ (Multimap.Retention.planCompactionRetention pol (effectiveRecalls s d)
      touches s.storeNow candidates).survivingVariants

/-- Default compaction eviction predicate delegating directly to `EvictableWith`
with `ttlOnlyPolicy tm.variantTtl` over `domainVariants s d`, so default
`CatalogAllowed` / `CatalogStep` automatically inherits
`retention_no_tombstone_resurrection` and `tombstoneGuardsLive`. -/
def Evictable (tm : CatalogTiming) (s : CatalogState ι α) (d : Domains.Domain)
    (v : Provenance.Variant) : Prop :=
  EvictableWith (Multimap.Retention.ttlOnlyPolicy tm.variantTtl) [] s d (domainVariants s d) v

/-- Under the default TTL-only retention policy (`ttlOnlyPolicy tm.variantTtl`,
`touches := []`) on a live-only candidate set, `EvictableWith` reduces exactly
to `v.attestedAt + tm.variantTtl ≤ s.storeNow ∨ isRecalled ... = true`. -/
theorem evictableWith_ttlOnly_iff (tm : CatalogTiming) (s : CatalogState ι α)
    (d : Domains.Domain) {candidates : List Provenance.Variant}
    (hAllLive : ∀ u ∈ candidates, u.kind = .live) {v : Provenance.Variant}
    (hv : v ∈ candidates) :
    EvictableWith (Multimap.Retention.ttlOnlyPolicy tm.variantTtl) [] s d candidates v ↔
      (v.attestedAt + tm.variantTtl ≤ s.storeNow ∨
        Provenance.isRecalled (effectiveRecalls s d) v = true) := by
  unfold EvictableWith
  rw [Multimap.Retention.planCompactionRetention_ttlOnly_mem tm.variantTtl
    (effectiveRecalls s d) s.storeNow hAllLive hv]
  cases hRec : Provenance.isRecalled (effectiveRecalls s d) v <;> simp

/-- Empty initial multi-domain unified state (`latestSeq d = 0`, `compactorEpoch d = 0`). -/
def CatalogState.empty : CatalogState ι α where
  packs := []
  manifests := []
  wals := []
  writers := []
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

theorem maxCompactorEpoch_le_of_all {ms : List Manifest} {bound : Nat}
    (hAll : ∀ m ∈ ms, m.compactorEpoch ≤ bound) :
    Multimap.maxCompactorEpoch ms ≤ bound :=
  foldl_max_le ms 0 bound (Nat.zero_le _) hAll

theorem le_maxCompactorEpoch_of_mem {ms : List Manifest} {m : Manifest}
    (hm : m ∈ ms) : m.compactorEpoch ≤ Multimap.maxCompactorEpoch ms :=
  le_foldl_max_mem ms 0 hm

/-- One transition of a unified multi-domain Catalog participant. -/
inductive CatalogEvent (ι α : Type) where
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
  /-- Quarantine a stuck/corrupt/gapped WAL segment that has remained
  uncompacted past `writerTtl + 2 * listLag` at the latest mark. -/
  | quarantineWal (epoch : Nat) (domain : Domains.Domain) (writer : Bytes) (seq : Nat)
  /-- Reclaim a previously quarantined WAL segment once aged past `tm.grace`
  before `mk.taken`, unpinning its `baseL1Epoch`, `contentIds`, and delta packs
  so domain-wide manifest and pack GC cannot be starved indefinitely. -/
  | deleteQuarantinedWal (epoch : Nat) (domain : Domains.Domain) (writer : Bytes) (seq : Nat)
  | deletePack (epoch : Nat) (pid : ι)
  | deleteManifest (epoch : Nat) (domain : Domains.Domain) (compactorEpoch : Nat) (seq : Nat)
  /-- Tombstone an immutable catalog metadata artifact (hotcache, shard, or
  packDir node) once no listed manifest pins it in `mk.liveMeta` and every
  stored copy is untombstoned and aged past `tm.grace` before `mk.taken`. -/
  | tombstoneMeta (epoch : Nat) (key : Bytes)
  /-- Restore a previously tombstoned immutable catalog metadata artifact
  (clearing its tombstone back to `none`), symmetric to `restorePack`, so a
  subsequent `compact` that structurally shares `key` is never wedged after a
  `listLag` race. -/
  | restoreMeta (epoch : Nat) (key : Bytes)
  /-- Delete a previously tombstoned immutable catalog metadata artifact once no
  listed manifest pins it in `mk.liveMeta` and every stored copy's tombstone has
  aged past `tm.grace` before `mk.taken`. -/
  | deleteMeta (epoch : Nat) (key : Bytes)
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
1. any live accepted manifest `m ∈ acceptedManifestsIn s ownerDomain`,
2. any stored WAL `w ∈ s.wals` in `ownerDomain`, OR
3. an in-TTL active catalog writer `w ∈ s.writers` in `ownerDomain`. -/
def CatalogRootedIn (tm : CatalogTiming) (g : Graph α) (s : CatalogState ι α)
    (ownerDomain : Domains.Domain) (o : α) : Prop :=
  (∃ m ∈ acceptedManifestsIn s ownerDomain, ManifestLive tm s m ∧ Reachable g m.objects o) ∨
    (∃ w ∈ s.wals, w.domain = ownerDomain ∧ Reachable g w.contentIds o) ∨
    (∃ w ∈ s.writers, w.domain = ownerDomain ∧ s.storeNow ≤ w.startedAt + tm.writerTtl ∧ o ∈ w.deduped)

/-- An object `o` is rooted anywhere across the unified Catalog store. -/
def CatalogRooted (tm : CatalogTiming) (g : Graph α) (s : CatalogState ι α) (o : α) : Prop :=
  ∃ d : Domains.Domain, CatalogRootedIn tm g s d o

/-- A unified mark stamped with `taken` is complete at state `s` if it records
every object, nonce-qualified WAL delta pack, and `(domain, baseL1Epoch)`
reachable from ALL listed:
1. live accepted manifests (`m ∈ acceptedManifests s`), AND
2. stored WAL segments (`w ∈ s.wals`)
across ALL domains (`createdAt + tm.listLag < s.storeNow`).
Crucially, marking NEVER inspects `s.writers`, unlisted objects, or zombie
manifests! -/
def CatalogCompleteAt (tm : CatalogTiming) (g : Graph α) (s : CatalogState ι α)
    (taken : Nat) (mk : CatalogMark ι α) : Prop :=
  mk.taken = taken ∧
    (∀ m ∈ acceptedManifests s, m.createdAt + tm.listLag < s.storeNow →
      ManifestLive tm s m →
      (∀ o, Reachable g m.objects o → o ∈ mk.live) ∧
      (m.manifest.domain, m.manifest.compactorEpoch, m.manifest.seq) ∈ mk.liveEpochs) ∧
    (∀ w ∈ s.wals, w.createdAt + tm.listLag < s.storeNow →
      (∀ o, Reachable g w.contentIds o → o ∈ mk.live) ∧
      (∀ dn ∈ w.deltaPacks, dn ∈ mk.liveDeltaPacks) ∧
      (w.domain, w.baseL1Epoch) ∈ mk.liveWalBaseSeqs) ∧
    (∀ m ∈ s.manifests, m.createdAt + tm.listLag < s.storeNow →
      ∀ k ∈ m.metaArtifacts, k ∈ mk.liveMeta)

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
           (∀ v ∈ newM.variants,
             Provenance.isRecalled (effectiveRecalls s d) v = false ∧
               (v ∈ prev.variants ∨
                 ∃ w ∈ s.wals, w.domain = d ∧ v ∈ w.variants))) ∧
      (∀ w ∈ s.wals, w.domain = d → w.segment.header.seq ≤ (newM.manifest.watermarkOf w.writer).seq →
        ∀ v ∈ w.variants, v ∈ newM.variants ∨ evictable d v) ∧
      (∀ p ∈ newPacks, p.tombstone = none ∧ p.born = s.storeNow ∧
        Domains.mayReference d (packDomain p.id) = true ∧
        ∀ old ∈ s.packs, old.id ≠ p.id) ∧
      (∀ o, Reachable g newM.objects o → ResolvableIn packDomain d (s.packs ++ newPacks) o) ∧
      (∀ k ∈ newM.metaArtifacts, ∀ mo ∈ s.metaObjects, mo.id = k → mo.tombstone = none)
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
        ∀ old ∈ s.packs, old.id ≠ p.id) ∧
      (∀ k ∈ zombieM.metaArtifacts, ∀ mo ∈ s.metaObjects, mo.id = k → mo.tombstone = none)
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
  | .quarantineWal epoch domain writer seq =>
    epoch = s.lease ∧
      ∃ mk, s.mark = some mk ∧
        ∃ w ∈ s.wals, w.domain = domain ∧ w.writer = writer ∧ w.segment.header.seq = seq ∧
          w.quarantinedAt = none ∧
          w.createdAt + tm.writerTtl + 2 * tm.listLag < mk.taken ∧
          ∃ m ∈ acceptedManifestsIn s w.domain,
            (∀ m' ∈ acceptedManifestsIn s w.domain, m'.manifest.seq ≤ m.manifest.seq) ∧
            w.createdAt + tm.listLag < m.createdAt ∧
            let wm := m.manifest.watermarkOf w.writer
            wm.seq < w.segment.header.seq ∧
              ((wm.seq + 1 < w.segment.header.seq ∧
                  ¬ ∃ p ∈ s.wals, p.domain = w.domain ∧ p.writer = w.writer ∧
                    p.segment.header.seq = wm.seq + 1) ∨
               (w.segment.header.seq = wm.seq + 1 ∧
                  w.segment.header.prevWalHash ≠ wm.walHash) ∨
               (w.segment.header.seq = wm.seq + 1 ∧
                  w.corrupt = true))
  | .deleteQuarantinedWal epoch domain writer seq =>
    epoch = s.lease ∧
      ∃ mk, s.mark = some mk ∧
        ∃ w ∈ s.wals, w.domain = domain ∧ w.writer = writer ∧ w.segment.header.seq = seq ∧
          ∃ qAt, w.quarantinedAt = some qAt ∧ qAt + tm.grace ≤ mk.taken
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
  | .tombstoneMeta epoch key =>
    epoch = s.lease ∧
      ∃ mk, s.mark = some mk ∧
        key ∉ mk.liveMeta ∧
        (∃ mo ∈ s.metaObjects, mo.id = key) ∧
        ∀ mo ∈ s.metaObjects, mo.id = key →
          mo.tombstone = none ∧ mo.born + tm.grace ≤ mk.taken
  | .restoreMeta epoch key =>
    epoch = s.lease ∧ ∃ mo ∈ s.metaObjects, mo.id = key ∧ mo.tombstone.isSome = true
  | .deleteMeta epoch key =>
    epoch = s.lease ∧
      ∃ mk, s.mark = some mk ∧
        key ∉ mk.liveMeta ∧
        (∃ mo ∈ s.metaObjects, mo.id = key) ∧
        ∀ mo ∈ s.metaObjects, mo.id = key →
          ∃ ts, mo.tombstone = some ts ∧ ts + tm.grace ≤ mk.taken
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

/-- Appends newly created immutable metadata artifacts to `existing`, keeping
existing content-addressed entries (and their original object-store `born`
timestamps) intact when a manifest structurally shares an already-stored
artifact. -/
def appendFreshMeta (existing : List (StoredMeta Bytes)) (keys : List Bytes) (now : Nat) :
    List (StoredMeta Bytes) :=
  existing ++ (keys.filter fun k => !(existing.any fun mo => mo.id == k)).map fun k =>
    { id := k, born := now, tombstone := none }

theorem appendFreshMeta_mem_of_key {existing : List (StoredMeta Bytes)}
    {keys : List Bytes} {now : Nat} {k : Bytes} (hk : k ∈ keys)
    (hNoTomb : ∀ mo ∈ existing, mo.id = k → mo.tombstone = none) :
    ∃ mo ∈ appendFreshMeta existing keys now, mo.id = k ∧ mo.tombstone = none := by
  by_cases hEx : ∃ mo ∈ existing, mo.id = k
  · obtain ⟨mo, hmo, hid⟩ := hEx
    exact ⟨mo, List.mem_append_left _ hmo, hid, hNoTomb mo hmo hid⟩
  · refine ⟨{ id := k, born := now, tombstone := none }, List.mem_append_right _ ?_, rfl, rfl⟩
    refine List.mem_map.mpr ⟨k, List.mem_filter.mpr ⟨hk, ?_⟩, rfl⟩
    simp only [Bool.not_eq_true', List.any_eq_false, beq_iff_eq]
    intro mo hmo hid
    exact hEx ⟨mo, hmo, hid⟩

/-- Deterministic state update for `CatalogEvent`. -/
def catalogApply [DecidableEq ι] (tm : CatalogTiming) (s : CatalogState ι α) :
    CatalogEvent ι α → CatalogState ι α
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
      metaObjects := appendFreshMeta s.metaObjects newM.metaArtifacts s.storeNow
      compactorEpoch := fun x => if x == d then newM.manifest.compactorEpoch else s.compactorEpoch x
      latestSeq := fun x => if x == d then newM.manifest.seq else s.latestSeq x }
  | .zombieCompact newPacks zombieM =>
    { s with
      packs := s.packs ++ newPacks
      manifests := zombieM :: s.manifests
      metaObjects := appendFreshMeta s.metaObjects zombieM.metaArtifacts s.storeNow }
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
  | .quarantineWal _ domain writer seq =>
    { s with
      wals := s.wals.map fun w =>
        if w.domain == domain && w.writer == writer && w.segment.header.seq == seq then
          { w with quarantinedAt := some s.storeNow }
        else w }
  | .deleteQuarantinedWal _ domain writer seq =>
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
  | .tombstoneMeta _ key =>
    { s with
      metaObjects := s.metaObjects.map fun mo =>
        if mo.id == key then { mo with tombstone := some s.storeNow } else mo }
  | .restoreMeta _ key =>
    { s with
      metaObjects := s.metaObjects.map fun mo =>
        if mo.id == key then { mo with tombstone := none } else mo }
  | .deleteMeta _ key =>
    { s with metaObjects := s.metaObjects.filter fun mo => mo.id != key }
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

/-! ## Concrete `TRNPACK` Root Object Extractor (`catalogVariantObjects`) -/

/-- Concrete `TRNPACK` root object-ID extractor for a `Provenance.Variant`
across all Terrane namespaces (`terrane-gc`'s canonical `variantObjects`
instantiation):
- Tombstones (`v.kind ≠ .live`) and `ns = "access"` LRU touches hold zero
  `TRNPACK` objects (`[]`).
- `ns = "refs"` and `ns = "jobs"`: `[v.contentId]` (`CommitId` root in `TRNPACK`).
- `ns = "nix"`: `[contentId wm.payloadContentRef, contentId wm.narContentRef]`
  decoded via `Nix.Catalog.nixBindingWalMetaLayout`.
- `ns = "reapi-cas"`: `[contentId ref]` decoded via `Cache.Reapi.reapiBlobMetaLayout`.
- `ns = "reapi-ac"`: `[contentId ref]` decoded via `Cache.Reapi.reapiActionMetaLayout`.
- `ns = "oci"`: `[contentId bm.contentRef]` for blobs (`b/<hash>`) and
  `[contentId mm.contentRef]` for manifests (`m/<repo>:<digest>`), `[]` for
  inline tag/referrer records.
- `ns = "actions"`: `[contentId ref]` decoded via `Cache.Actions.actionsMetaLayout`. -/
def catalogVariantObjects (v : Provenance.Variant) : List Digest :=
  if v.kind != .live then []
  else if v.ns == Ident.ascii "access" then []
  else if v.ns == Ident.ascii "refs" || v.ns == Ident.ascii "jobs" then
    [v.contentId]
  else if v.ns == Nix.Catalog.nixNamespace then
    match Nix.Catalog.nixBindingWalMetaLayout.decode v.metadata with
    | some wm =>
      [Format.Node.contentId wm.payloadContentRef, Format.Node.contentId wm.narContentRef]
    | none => []
  else if v.ns == Cache.Reapi.reapiCasNamespace then
    match Cache.Reapi.reapiBlobMetaLayout.decode v.metadata with
    | some ref => [Format.Node.contentId ref]
    | none => []
  else if v.ns == Cache.Reapi.reapiAcNamespace then
    match Cache.Reapi.reapiActionMetaLayout.decode v.metadata with
    | some ref => [Format.Node.contentId ref]
    | none => []
  else if v.ns == Cache.Oci.ociNamespace then
    match Cache.Oci.OciKey.decode v.key with
    | some (.blob _) =>
      match Cache.Oci.blobMetaLayout.decode v.metadata with
      | some bm => [Format.Node.contentId bm.contentRef]
      | none => []
    | some (.manifest _ _) =>
      match Cache.Oci.manifestMetaLayout.decode v.metadata with
      | some mm => [Format.Node.contentId mm.contentRef]
      | none => []
    | _ => []
  else if v.ns == Cache.Actions.actionsNamespace then
    match Cache.Actions.actionsMetaLayout.decode v.metadata with
    | some ref => [Format.Node.contentId ref]
    | none => []
  else []

/-- **Concrete `TRNPACK` Coverage Across All Cache & Ref Surfaces
(`catalogVariantObjects_covers_cache_refs`):**
Proves that `catalogVariantObjects` extracts the exact `TRNPACK` root object IDs
for every live variant across `refs`, `jobs`, `nix`, `reapi-cas`, `reapi-ac`,
`oci` (blobs & manifests), and `actions`, and returns `[]` for tombstones and
`access` touches! -/
theorem catalogVariantObjects_covers_cache_refs :
    (∀ v : Provenance.Variant, v.kind = .tombstone → catalogVariantObjects v = []) ∧
    (∀ v : Provenance.Variant, v.ns = Ident.ascii "access" → catalogVariantObjects v = []) ∧
    (∀ v : Provenance.Variant, v.kind = .live →
      (v.ns = Ident.ascii "refs" ∨ v.ns = Ident.ascii "jobs") →
      catalogVariantObjects v = [v.contentId]) ∧
    (∀ (v : Provenance.Variant) (wm : Nix.Catalog.NixBindingWalMeta),
      v.kind = .live → v.ns = Nix.Catalog.nixNamespace →
      Nix.Catalog.nixBindingWalMetaLayout.Valid wm →
      v.metadata = Nix.Catalog.nixBindingWalMetaLayout.encode wm →
      catalogVariantObjects v =
        [Format.Node.contentId wm.payloadContentRef, Format.Node.contentId wm.narContentRef]) ∧
    (∀ (v : Provenance.Variant) (ref : ContentRef),
      v.kind = .live → v.ns = Cache.Reapi.reapiCasNamespace →
      Cache.Reapi.reapiBlobMetaLayout.Valid ref →
      v.metadata = Cache.Reapi.reapiBlobMetaLayout.encode ref →
      catalogVariantObjects v = [Format.Node.contentId ref]) ∧
    (∀ (v : Provenance.Variant) (ref : ContentRef),
      v.kind = .live → v.ns = Cache.Reapi.reapiAcNamespace →
      Cache.Reapi.reapiActionMetaLayout.Valid ref →
      v.metadata = Cache.Reapi.reapiActionMetaLayout.encode ref →
      catalogVariantObjects v = [Format.Node.contentId ref]) ∧
    (∀ (v : Provenance.Variant) (hash : Bytes) (bm : Cache.Oci.BlobMeta),
      v.kind = .live → v.ns = Cache.Oci.ociNamespace →
      Cache.Oci.OciKey.decode v.key = some (.blob hash) →
      Cache.Oci.blobMetaLayout.Valid bm →
      v.metadata = Cache.Oci.blobMetaLayout.encode bm →
      catalogVariantObjects v = [Format.Node.contentId bm.contentRef]) ∧
    (∀ (v : Provenance.Variant) (repo digest : Bytes) (mm : Cache.Oci.ManifestMeta),
      v.kind = .live → v.ns = Cache.Oci.ociNamespace →
      Cache.Oci.OciKey.decode v.key = some (.manifest repo digest) →
      Cache.Oci.manifestMetaLayout.Valid mm →
      v.metadata = Cache.Oci.manifestMetaLayout.encode mm →
      catalogVariantObjects v = [Format.Node.contentId mm.contentRef]) ∧
    (∀ (v : Provenance.Variant) (ref : ContentRef),
      v.kind = .live → v.ns = Cache.Actions.actionsNamespace →
      Cache.Actions.actionsMetaLayout.Valid ref →
      v.metadata = Cache.Actions.actionsMetaLayout.encode ref →
      catalogVariantObjects v = [Format.Node.contentId ref]) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro v hT; simp [catalogVariantObjects, hT]
  · intro v hAcc
    unfold catalogVariantObjects
    split
    · rfl
    · simp [hAcc]
  · intro v hL hNs
    rcases hNs with hR | hJ
    · simp [catalogVariantObjects, hL, hR, Ident.ascii]
    · simp [catalogVariantObjects, hL, hJ, Ident.ascii]
  · intro v wm hL hNs hVal hEnc
    have hDec : Nix.Catalog.nixBindingWalMetaLayout.decode v.metadata = some wm := by
      rw [hEnc]; exact Nix.Catalog.nixBindingWalMetaLayout.decode_encode hVal
    simp [catalogVariantObjects, hL, hNs, Nix.Catalog.nixNamespace, Ident.ascii, hDec]
  · intro v ref hL hNs hVal hEnc
    have hDec : Cache.Reapi.reapiBlobMetaLayout.decode v.metadata = some ref := by
      rw [hEnc]; exact Cache.Reapi.reapiBlobMetaLayout.decode_encode hVal
    simp [catalogVariantObjects, hL, hNs, Cache.Reapi.reapiCasNamespace,
      Nix.Catalog.nixNamespace, Ident.ascii, hDec]
  · intro v ref hL hNs hVal hEnc
    have hDec : Cache.Reapi.reapiActionMetaLayout.decode v.metadata = some ref := by
      rw [hEnc]; exact Cache.Reapi.reapiActionMetaLayout.decode_encode hVal
    simp [catalogVariantObjects, hL, hNs, Cache.Reapi.reapiAcNamespace,
      Cache.Reapi.reapiCasNamespace, Nix.Catalog.nixNamespace, Ident.ascii, hDec]
  · intro v hash bm hL hNs hKey hVal hEnc
    have hDec : Cache.Oci.blobMetaLayout.decode v.metadata = some bm := by
      rw [hEnc]; exact Cache.Oci.blobMetaLayout.decode_encode hVal
    simp [catalogVariantObjects, hL, hNs, Cache.Oci.ociNamespace, Cache.Reapi.reapiAcNamespace,
      Cache.Reapi.reapiCasNamespace, Nix.Catalog.nixNamespace, Ident.ascii, hKey, hDec]
  · intro v repo digest mm hL hNs hKey hVal hEnc
    have hDec : Cache.Oci.manifestMetaLayout.decode v.metadata = some mm := by
      rw [hEnc]; exact Cache.Oci.manifestMetaLayout.decode_encode hVal
    simp [catalogVariantObjects, hL, hNs, Cache.Oci.ociNamespace, Cache.Reapi.reapiAcNamespace,
      Cache.Reapi.reapiCasNamespace, Nix.Catalog.nixNamespace, Ident.ascii, hKey, hDec]
  · intro v ref hL hNs hVal hEnc
    have hDec : Cache.Actions.actionsMetaLayout.decode v.metadata = some ref := by
      rw [hEnc]; exact Cache.Actions.actionsMetaLayout.decode_encode hVal
    simp [catalogVariantObjects, hL, hNs, Cache.Actions.actionsNamespace, Cache.Oci.ociNamespace,
      Cache.Reapi.reapiAcNamespace, Cache.Reapi.reapiCasNamespace,
      Nix.Catalog.nixNamespace, Ident.ascii, hDec]

end Terrane.Collect.Catalog
