import Terrane.Collect.Catalog.State

/-!
# Unified Catalog GC Safety Invariant & Reclamation Corollaries

Inductive safety invariant (`CatalogInv`), multi-domain isolation corollaries,
zombie compactor fencing, quarantined-WAL reclamation, and two-phase catalog
metadata artifact reclamation (including `restoreMeta` recovery after a
`listLag` race).
-/

namespace Terrane.Collect.Catalog

open Terrane.Store
open Terrane.Multimap

variable {ι α : Type}

/-! ## Inductive Safety Invariant -/

/-- Core inductive invariant of unified multi-domain Catalog GC across all
catalog events (variant-object coverage, root-token expiry binding,
multi-domain `compact`, real S3 `zombieCompact`, and stale-epoch zombie
reclamation!). -/
structure CatalogInv (hash : Hash) (authScheme : Authz.Scheme) (tm : CatalogTiming)
    (packDomain : ι → Domains.Domain) (g : Graph α)
    (variantObjects : Provenance.Variant → List α) (s : CatalogState ι α) : Prop where
  /-- Every pack was born in the past, and any tombstone lies in `[born, storeNow]`. -/
  packs_time : ∀ p ∈ s.packs,
    p.born ≤ s.storeNow ∧ ∀ t, p.tombstone = some t → p.born ≤ t ∧ t ≤ s.storeNow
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
        (w.domain, w.baseL1Epoch) ∈ mk.liveWalBaseSeqs) ∧
      (∀ m ∈ s.manifests, m.createdAt + tm.listLag < mk.taken →
        ∀ k ∈ m.metaArtifacts, k ∈ mk.liveMeta)
  /-- Every probe object was created at or before `storeNow`. -/
  probes_wf : ∀ pr ∈ s.probes, pr.2 ≤ s.storeNow
  /-- Every stored immutable catalog metadata artifact was created (and, if
  tombstoned, tombstoned) at or before `storeNow`. -/
  meta_time : ∀ mo ∈ s.metaObjects,
    mo.born ≤ s.storeNow ∧ ∀ ts, mo.tombstone = some ts → mo.born ≤ ts ∧ ts ≤ s.storeNow
  /-- Every metadata artifact referenced by ANY manifest `m ∈ s.manifests`
  (accepted or older-epoch) is retained in `s.metaObjects`, and if tombstoned
  was tombstoned no earlier than `m.createdAt`. -/
  manifest_meta_protected : ∀ m ∈ s.manifests, ∀ k ∈ m.metaArtifacts,
    ∃ mo ∈ s.metaObjects, mo.id = k ∧ ∀ ts, mo.tombstone = some ts → m.createdAt ≤ ts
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
  meta_time := fun _ h => nomatch h
  manifest_meta_protected := fun _ h => nomatch h
  markStarted_le := fun _ h => nomatch h

/-- **Every object rooted in `d` is `ReadableIn packDomain d`** under `CatalogInv`
(live accepted manifests, stored WAL segments, and in-TTL active catalog writers). -/
theorem CatalogInv.rootedIn_readableIn {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (_valid : tm.Valid) {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {d : Domains.Domain} {o : α} (hRoot : CatalogRootedIn tm g s d o) :
    ReadableIn packDomain d s.packs o := by
  rcases hRoot with ⟨m, hm, hLive, hReach⟩ | ⟨w, hw, rfl, hReach⟩ | ⟨w, hw, rfl, hTtl, hMem⟩
  · obtain ⟨hmAcc, hDom⟩ := mem_acceptedIn_iff_mem_accepted.mp hm
    obtain ⟨p, hp, hMay, ho, _⟩ := inv.manifest_protected m hmAcc hLive o hReach
    rw [hDom] at hMay
    exact ⟨p, hp, hMay, ho⟩
  · obtain ⟨p, hp, hMay, ho, _⟩ := inv.wal_protected w hw o hReach
    exact ⟨p, hp, hMay, ho⟩
  · obtain ⟨p, hp, hMay, ho, _⟩ := ((inv.writers_wf w hw).2.2.2 hTtl).2 o hMem
    exact ⟨p, hp, hMay, ho⟩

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

/-! ## Inductive Step Proof Across All 27 Events -/

theorem maxEpochIn_cons_other {s : CatalogState ι α} {z : StoredManifest ι α}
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

theorem acceptedManifestsIn_zombie {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {newPacks : List (Pack ι α)} {z : StoredManifest ι α}
    (hPos : 0 < s.latestSeq z.manifest.domain)
    (hLt : z.manifest.compactorEpoch < s.compactorEpoch z.manifest.domain) (d : Domains.Domain) :
    acceptedManifestsIn
        { s with
          packs := s.packs ++ newPacks
          manifests := z :: s.manifests
          metaObjects := appendFreshMeta s.metaObjects z.metaArtifacts s.storeNow } d =
      acceptedManifestsIn s d := by
  by_cases hDom : z.manifest.domain = d
  · subst hDom
    have hMax : maxEpochIn s z.manifest.domain = s.compactorEpoch z.manifest.domain :=
      inv.maxEpochIn_eq hPos
    have hMax' : maxEpochIn
        { s with
          packs := s.packs ++ newPacks
          manifests := z :: s.manifests
          metaObjects := appendFreshMeta s.metaObjects z.metaArtifacts s.storeNow }
        z.manifest.domain = maxEpochIn s z.manifest.domain :=
      maxEpochIn_cons_lt (by omega)
    have hNe : (z.manifest.compactorEpoch == maxEpochIn s z.manifest.domain) = false :=
      beq_false_of_ne (by omega)
    unfold acceptedManifestsIn
    rw [hMax']
    simp [hNe]
  · have hMax' : maxEpochIn
        { s with
          packs := s.packs ++ newPacks
          manifests := z :: s.manifests
          metaObjects := appendFreshMeta s.metaObjects z.metaArtifacts s.storeNow } d =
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
    ∀ m, m ∈ acceptedManifests
        { s with
          packs := s.packs ++ newPacks
          manifests := z :: s.manifests
          metaObjects := appendFreshMeta s.metaObjects z.metaArtifacts s.storeNow } ↔
      m ∈ acceptedManifests s := by
  intro m
  have h := acceptedManifestsIn_zombie inv (newPacks := newPacks) hPos hLt m.manifest.domain
  constructor
  · intro hm
    have hIn : m ∈ acceptedManifestsIn
        { s with
          packs := s.packs ++ newPacks
          manifests := z :: s.manifests
          metaObjects := appendFreshMeta s.metaObjects z.metaArtifacts s.storeNow }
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
theorem deleteManifest_survives_latest {hash : Hash} {authScheme : Authz.Scheme}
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
  obtain ⟨_, _, hMarkW, _⟩ := inv.mark_wf mk hmk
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

theorem not_and3_beq_true {α β γ : Type} [BEq α] [LawfulBEq α] [BEq β] [LawfulBEq β]
    [BEq γ] [LawfulBEq γ] {a₁ a₂ : α} {b₁ b₂ : β} {c₁ c₂ : γ}
    (h : a₁ ≠ a₂ ∨ b₁ ≠ b₂ ∨ c₁ ≠ c₂) :
    (!(a₁ == a₂ && b₁ == b₂ && c₁ == c₂)) = true := by
  rcases h with hA | hB | hC
  · simp [beq_false_of_ne hA]
  · simp [beq_false_of_ne hB]
  · simp [beq_false_of_ne hC]

theorem filter_other_domain (ms : List (StoredManifest ι α))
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
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
      markStarted_le := inv.markStarted_le }
    intro w hw
    rcases List.mem_cons.mp hw with rfl | hwOld
    · exact ⟨Nat.le_refl _, hBaseLe, hFresh, fun _ => ⟨hBasePin, fun _ ho => nomatch ho⟩⟩
    · exact inv.writers_wf w hwOld
  | writerDedup domain writerId obj =>
    obtain ⟨p₀, hp₀, hMay₀, hTomb₀, ho₀⟩ := hAllow
    refine {
      packs_time := inv.packs_time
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
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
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
        meta_time := inv.meta_time
        manifest_meta_protected := inv.manifest_meta_protected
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
        obtain ⟨hTaken, hMarkM, hMarkW, hMarkMeta⟩ := inv.mark_wf mk hmk
        refine ⟨hTaken, ?_, ?_, hMarkMeta⟩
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
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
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
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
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
    obtain ⟨hSeqGt, hSeqFresh, hEpMono, hCreated, _hRecRoot, hVarObj, hAcceptPrev, _hWalCov,
      hNewPacks, hNewRes, hMetaReuse⟩ := hAllow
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
      meta_time := fun mo hmo => by
        rcases List.mem_append.mp hmo with hOld | hNew
        · exact inv.meta_time mo hOld
        · obtain ⟨_, _, rfl⟩ := List.mem_map.mp hNew
          exact ⟨Nat.le_refl _, fun _ h => by cases h⟩
      manifest_meta_protected := fun m hm k hk => by
        rcases List.mem_cons.mp hm with rfl | hmOld
        · obtain ⟨mo, hmo, hid, hNone⟩ := appendFreshMeta_mem_of_key hk (hMetaReuse k hk)
          exact ⟨mo, hmo, hid, fun _ ht => by rw [hNone] at ht; cases ht⟩
        · obtain ⟨mo, hmo, hid, hTs⟩ := inv.manifest_meta_protected m hmOld k hk
          exact ⟨mo, List.mem_append_left _ hmo, hid, hTs⟩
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
      obtain ⟨hTaken, hMarkM, hMarkW, hMarkMeta⟩ := inv.mark_wf mk hmk
      refine ⟨hTaken, ?_, hMarkW, ?_⟩
      · intro m hm hOld hLive
        by_cases hNew : m = newM
        · subst hNew; omega
        · exact hMarkM m (hOldAccSub m hm hNew) hOld (hOldLiveOfNewLive m hm hNew hLive)
      · intro m hm hOld k hk
        rcases List.mem_cons.mp hm with rfl | hmOld
        · omega
        · exact hMarkMeta m hmOld hOld k hk
  | zombieCompact newPacks zombieM =>
    obtain ⟨hPos, _, hZombieEp, _, hCreated, hSeqFresh, hNewPacks, hMetaReuse⟩ := hAllow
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
      meta_time := fun mo hmo => by
        rcases List.mem_append.mp hmo with hOld | hNew
        · exact inv.meta_time mo hOld
        · obtain ⟨_, _, rfl⟩ := List.mem_map.mp hNew
          exact ⟨Nat.le_refl _, fun _ h => by cases h⟩
      manifest_meta_protected := fun m hm k hk => by
        rcases List.mem_cons.mp hm with rfl | hmOld
        · obtain ⟨mo, hmo, hid, hNone⟩ := appendFreshMeta_mem_of_key hk (hMetaReuse k hk)
          exact ⟨mo, hmo, hid, fun _ ht => by rw [hNone] at ht; cases ht⟩
        · obtain ⟨mo, hmo, hid, hTs⟩ := inv.manifest_meta_protected m hmOld k hk
          exact ⟨mo, List.mem_append_left _ hmo, hid, hTs⟩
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
      obtain ⟨hTaken, hMarkM, hMarkW, hMarkMeta⟩ := inv.mark_wf mk hmk
      refine ⟨hTaken, ?_, hMarkW, ?_⟩
      · intro m hm hOld hLive
        rw [hAccIff] at hm
        rw [hLiveIff] at hLive
        exact hMarkM m hm hOld hLive
      · intro m hm hOld k hk
        rcases List.mem_cons.mp hm with rfl | hmOld
        · omega
        · exact hMarkMeta m hmOld hOld k hk
  | mark epoch mk =>
    obtain ⟨_, hComp⟩ := hAllow
    have ⟨hTaken, hMarkM, hMarkW, hMarkMeta⟩ := hComp
    refine {
      packs_time := inv.packs_time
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
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
      markStarted_le := fun _ h => by cases h }
    intro mk' hmk'
    cases hmk'
    dsimp only [catalogApply]
    exact ⟨Nat.le_of_eq hTaken,
      fun m hm hOld hLive => hMarkM m hm (by omega) hLive,
      fun w hw hOld => hMarkW w hw (by omega),
      fun m hm hOld k hk => hMarkMeta m hm (by omega) k hk⟩
  | markStart epoch =>
    exact {
      packs_time := inv.packs_time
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
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
      markStarted_le := fun t ht => by cases ht; exact Nat.le_refl _ }
  | markEnd epoch mk =>
    obtain ⟨_, startedAt, hStarted, _, hComp⟩ := hAllow
    have hStartLe : startedAt ≤ s.storeNow := inv.markStarted_le startedAt hStarted
    have ⟨hTaken, hMarkM, hMarkW, hMarkMeta⟩ := hComp
    refine {
      packs_time := inv.packs_time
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
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
      markStarted_le := fun _ h => by cases h }
    intro mk' hmk'
    cases hmk'
    dsimp only [catalogApply]
    exact ⟨by omega,
      fun m hm hOld hLive => hMarkM m hm (by omega) hLive,
      fun w hw hOld => hMarkW w hw (by omega),
      fun m hm hOld k hk => hMarkMeta m hm (by omega) k hk⟩
  | tombstonePack epoch pid =>
    refine {
      packs_time := ?_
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
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
      markStarted_le := inv.markStarted_le }
    · intro p hp
      obtain ⟨p₀, hp₀, rfl⟩ := List.mem_map.mp hp
      have hT := inv.packs_time p₀ hp₀
      by_cases hEq : p₀.id = pid
      · simp only [hEq, ite_true]
        exact ⟨hT.1, fun t ht => by cases ht; exact ⟨hT.1, Nat.le_refl _⟩⟩
      · simp only [hEq, ite_false]; exact hT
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
    refine {
      packs_time := ?_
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
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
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
        obtain ⟨hTaken, hMarkM, hMarkW, hMarkMeta⟩ := inv.mark_wf mk hmk
        exact ⟨hTaken,
          fun m hm hOld hLive => hMarkM m hm hOld (hMLiveSub m hLive),
          fun w hw hOld => hMarkW w (List.mem_filter.mp hw).1 hOld,
          hMarkMeta⟩
      probes_wf := inv.probes_wf
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
      markStarted_le := inv.markStarted_le }
  | quarantineWal epoch domain writer seq =>
    have hWalOrig : ∀ w ∈ (catalogApply tm s (.quarantineWal epoch domain writer seq)).wals,
        ∃ w₀ ∈ s.wals,
          w.domain = w₀.domain ∧ w.writer = w₀.writer ∧ w.segment = w₀.segment ∧
          w.baseL1Epoch = w₀.baseL1Epoch ∧ w.contentIds = w₀.contentIds ∧
          w.variants = w₀.variants ∧ w.deltaPacks = w₀.deltaPacks ∧
          w.writerStartedAt = w₀.writerStartedAt ∧ w.createdAt = w₀.createdAt := by
      intro w hw
      simp only [catalogApply, List.mem_map] at hw
      obtain ⟨w₀, hw₀, rfl⟩ := hw
      refine ⟨w₀, hw₀, ?_⟩
      split <;> simp
    have hMLiveSub : ∀ m,
        ManifestLive tm (catalogApply tm s (.quarantineWal epoch domain writer seq)) m →
        ManifestLive tm s m := by
      intro m hLive
      refine ⟨hLive.1, ?_⟩
      rcases hLive.2 with hAll | ⟨w, hw, hDomW, hEp⟩
      · exact .inl hAll
      · obtain ⟨w₀, hw₀, hD, _, _, hB, _, _, _, _, _⟩ := hWalOrig w hw
        exact .inr ⟨w₀, hw₀, hD ▸ hDomW, hB ▸ hEp⟩
    exact {
      packs_time := inv.packs_time
      latest_present := inv.latest_present
      manifests_unique_key := inv.manifests_unique_key
      manifests_wf := inv.manifests_wf
      manifests_order := inv.manifests_order
      manifest_protected := fun m hm hLive o hReach =>
        inv.manifest_protected m hm (hMLiveSub m hLive) o hReach
      manifest_variants_covered := fun m hm hLive =>
        inv.manifest_variants_covered m hm (hMLiveSub m hLive)
      wals_wf := fun w hw => by
        obtain ⟨w₀, hw₀, hD, _, _, hB, _, _, _, hS, hC⟩ := hWalOrig w hw
        have h := inv.wals_wf w₀ hw₀
        rw [hD, hB, hS, hC]
        exact h
      wal_protected := fun w hw o hReach => by
        obtain ⟨w₀, hw₀, hD, _, _, _, hIds, _, _, hS, _⟩ := hWalOrig w hw
        rw [hIds] at hReach
        dsimp only [catalogApply]
        simpa only [hD, hS] using inv.wal_protected w₀ hw₀ o hReach
      wal_variants_covered := fun w hw v hv o hReach => by
        obtain ⟨w₀, hw₀, _, _, _, _, hIds, hVars, _, _, _⟩ := hWalOrig w hw
        rw [hVars] at hv
        rw [hIds]
        exact inv.wal_variants_covered w₀ hw₀ v hv o hReach
      wal_tokens_wf := fun w hw => by
        obtain ⟨w₀, hw₀, _, _, hSeg, _, _, hVars, _, _, hC⟩ := hWalOrig w hw
        simpa only [hSeg, hVars, hC] using inv.wal_tokens_wf w₀ hw₀
      wal_packs_wf := fun w hw dn hdn => by
        obtain ⟨w₀, hw₀, _, _, _, _, _, _, hDP, _, hC⟩ := hWalOrig w hw
        rw [hDP] at hdn
        dsimp only [catalogApply]
        simpa only [hC] using inv.wal_packs_wf w₀ hw₀ dn hdn
      writers_wf := inv.writers_wf
      readers_wf := inv.readers_wf
      recalls_wf := inv.recalls_wf
      mark_wf := fun mk hmk => by
        obtain ⟨hTaken, hMarkM, hMarkW, hMarkMeta⟩ := inv.mark_wf mk hmk
        refine ⟨hTaken,
          fun m hm hOld hLive => hMarkM m hm hOld (hMLiveSub m hLive),
          fun w hw hOld => ?_,
          hMarkMeta⟩
        obtain ⟨w₀, hw₀, hD, _, _, hB, hIds, _, hDP, _, hC⟩ := hWalOrig w hw
        rw [hC] at hOld
        simpa only [hD, hB, hIds, hDP] using hMarkW w₀ hw₀ hOld
      probes_wf := inv.probes_wf
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
      markStarted_le := inv.markStarted_le }
  | deleteQuarantinedWal epoch domain writer seq =>
    have hMLiveSub : ∀ m,
        ManifestLive tm (catalogApply tm s (.deleteQuarantinedWal epoch domain writer seq)) m →
        ManifestLive tm s m := by
      intro m hLive
      refine ⟨hLive.1, ?_⟩
      rcases hLive.2 with hAll | ⟨w, hw, hDomW, hEp⟩
      · exact .inl hAll
      · exact .inr ⟨w, (List.mem_filter.mp hw).1, hDomW, hEp⟩
    exact {
      packs_time := inv.packs_time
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
        obtain ⟨hTaken, hMarkM, hMarkW, hMarkMeta⟩ := inv.mark_wf mk hmk
        exact ⟨hTaken,
          fun m hm hOld hLive => hMarkM m hm hOld (hMLiveSub m hLive),
          fun w hw hOld => hMarkW w (List.mem_filter.mp hw).1 hOld,
          hMarkMeta⟩
      probes_wf := inv.probes_wf
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
      markStarted_le := inv.markStarted_le }
  | deletePack epoch pid =>
    obtain ⟨_, mk, hmk, hNotLiveDelta, hPidCond⟩ := hAllow
    obtain ⟨hTaken, hMarkM, hMarkW, _⟩ := inv.mark_wf mk hmk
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
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
      markStarted_le := inv.markStarted_le }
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
    obtain ⟨hTaken, _, _, _⟩ := inv.mark_wf mk hmk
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
        obtain ⟨hT, hM, hW, hMeta⟩ := inv.mark_wf mk' hmk'
        exact ⟨hT, fun m hm hOld hLive => hM m (hAccSub m hm) hOld (hOldLiveOfNewLive m hLive), hW,
          fun m hm => hMeta m (List.mem_filter.mp hm).1⟩
      probes_wf := inv.probes_wf
      meta_time := inv.meta_time
      manifest_meta_protected := fun m hm =>
        inv.manifest_meta_protected m (List.mem_filter.mp hm).1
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
  | tombstoneMeta epoch key =>
    exact {
      packs_time := inv.packs_time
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
      meta_time := fun mo hmo => by
        obtain ⟨mo₀, hmo₀, rfl⟩ := List.mem_map.mp hmo
        have hT := inv.meta_time mo₀ hmo₀
        by_cases hEq : mo₀.id = key
        · simp only [beq_iff_eq.mpr hEq, ↓reduceIte]
          exact ⟨hT.1, fun ts hts => by cases hts; exact ⟨hT.1, Nat.le_refl _⟩⟩
        · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte]
          exact hT
      manifest_meta_protected := fun m hm k hk => by
        obtain ⟨mo₀, hmo₀, hid₀, hTs₀⟩ := inv.manifest_meta_protected m hm k hk
        refine ⟨if mo₀.id == key then { mo₀ with tombstone := some s.storeNow } else mo₀,
          List.mem_map.mpr ⟨mo₀, hmo₀, rfl⟩, ?_, ?_⟩
        · split <;> exact hid₀
        · intro ts hts
          by_cases hEq : mo₀.id = key
          · simp only [beq_iff_eq.mpr hEq, ↓reduceIte, Option.some.injEq] at hts
            subst hts
            exact (inv.manifests_wf m hm).2.1
          · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte] at hts
            exact hTs₀ ts hts
      markStarted_le := inv.markStarted_le }
  | restoreMeta _ key =>
    exact {
      packs_time := inv.packs_time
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
      meta_time := fun mo hmo => by
        obtain ⟨mo₀, hmo₀, rfl⟩ := List.mem_map.mp hmo
        have hT₀ := inv.meta_time mo₀ hmo₀
        by_cases hEq : mo₀.id = key
        · simp only [beq_iff_eq.mpr hEq, ↓reduceIte]
          exact ⟨hT₀.1, fun _ hts => by cases hts⟩
        · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte]
          exact hT₀
      manifest_meta_protected := fun m hm k hk => by
        obtain ⟨mo₀, hmo₀, hid₀, hTs₀⟩ := inv.manifest_meta_protected m hm k hk
        refine ⟨if mo₀.id == key then { mo₀ with tombstone := none } else mo₀,
          List.mem_map.mpr ⟨mo₀, hmo₀, rfl⟩, ?_, ?_⟩
        · by_cases hEq : mo₀.id = key
          · simp only [beq_iff_eq.mpr hEq, ↓reduceIte]
            exact hid₀
          · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte]
            exact hid₀
        · intro ts hts
          by_cases hEq : mo₀.id = key
          · simp only [beq_iff_eq.mpr hEq, ↓reduceIte] at hts
            cases hts
          · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte] at hts
            exact hTs₀ ts hts
      markStarted_le := inv.markStarted_le }
  | deleteMeta epoch key =>
    obtain ⟨_, mk, hmk, hNotLiveMeta, _, hMetaAge⟩ := hAllow
    obtain ⟨_, _, _, hMarkMeta⟩ := inv.mark_wf mk hmk
    exact {
      packs_time := inv.packs_time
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
      meta_time := fun mo hmo => inv.meta_time mo (List.mem_filter.mp hmo).1
      manifest_meta_protected := fun m hm k hk => by
        obtain ⟨mo, hmo, hid, hTs⟩ := inv.manifest_meta_protected m hm k hk
        refine ⟨mo, List.mem_filter.mpr ⟨hmo, ?_⟩, hid, hTs⟩
        simp only [bne_iff_ne, ne_eq]
        intro hEq
        obtain ⟨ts, hts, hAge⟩ := hMetaAge mo hmo hEq
        have hCreatedLe : m.createdAt ≤ ts := hTs ts hts
        have hListed : m.createdAt + tm.listLag < mk.taken := by
          have := valid.grace_exceeds_writer; omega
        have hInMeta : k ∈ mk.liveMeta := hMarkMeta m hm hListed k hk
        exact hNotLiveMeta (hEq ▸ hid ▸ hInMeta)
      markStarted_le := inv.markStarted_le }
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
        meta_time := inv.meta_time
        manifest_meta_protected := inv.manifest_meta_protected
        markStarted_le := inv.markStarted_le }
    | some d =>
      exact {
        packs_time := inv.packs_time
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
        meta_time := inv.meta_time
        manifest_meta_protected := inv.manifest_meta_protected
        markStarted_le := inv.markStarted_le }
  | pruneRecall _ domain? =>
    cases domain? with
    | none =>
      exact {
        packs_time := inv.packs_time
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
        meta_time := inv.meta_time
        manifest_meta_protected := inv.manifest_meta_protected
        markStarted_le := inv.markStarted_le }
    | some d =>
      exact {
        packs_time := inv.packs_time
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
        meta_time := inv.meta_time
        manifest_meta_protected := inv.manifest_meta_protected
        markStarted_le := inv.markStarted_le }
  | createProbe key =>
    exact {
      packs_time := inv.packs_time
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
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
      markStarted_le := inv.markStarted_le }
  | deleteProbe _ key =>
    exact {
      packs_time := inv.packs_time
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
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
      markStarted_le := inv.markStarted_le }
  | takeover =>
    exact {
      packs_time := inv.packs_time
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
      meta_time := inv.meta_time
      manifest_meta_protected := inv.manifest_meta_protected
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
      meta_time := fun mo hmo => by
        have hT := inv.meta_time mo hmo
        exact ⟨by simp [catalogApply]; omega,
          fun ts hts => ⟨(hT.2 ts hts).1, by simp [catalogApply]; have := (hT.2 ts hts).2; omega⟩⟩
      manifest_meta_protected := inv.manifest_meta_protected
      markStarted_le := ?_ }
    · intro p hp
      have hT := inv.packs_time p hp
      exact ⟨by simp [catalogApply]; omega,
        fun t ht => ⟨(hT.2 t ht).1, by simp [catalogApply]; have := (hT.2 t ht).2; omega⟩⟩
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
      obtain ⟨hT, hM, hW, hMeta⟩ := inv.mark_wf mk hmk
      exact ⟨by simp [catalogApply]; omega,
        fun m hm hOld hLive => hM m hm hOld (hManMono m hLive), hW, hMeta⟩
    · intro pr hpr
      have hP := inv.probes_wf pr hpr
      simp [catalogApply]; omega
    · intro t ht
      have hS := inv.markStarted_le t ht
      simp [catalogApply]; omega

/-- **Inductive Preservation Theorem (`CatalogInv.step`):**
Under `CatalogTiming.Valid`, EVERY allowed `CatalogEvent` (all 27 transitions)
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

/-! ## Unified Catalog GC & Multi-Domain Isolation Corollaries -/

/-- **Unified Catalog GC Safety (`unified_catalog_gc_safe`):**
Under any valid `CatalogTiming` and unified root marking
(`acceptedManifests s ∪ s.wals`), ANY state reachable via
`Star (CatalogStep hash authScheme tm packDomain g variantObjects)` preserves
`ReadableIn packDomain d s.packs o` for EVERY object `o` reachable from:
1. any live accepted manifest `m ∈ acceptedManifestsIn s d`,
2. any stored WAL `w ∈ s.wals` in domain `d`, AND
3. any in-TTL active catalog writer in domain `d`! -/
theorem unified_catalog_gc_safe [DecidableEq ι] {hash : Hash} {authScheme : Authz.Scheme}
    {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s₀ s : CatalogState ι α}
    (inv₀ : CatalogInv hash authScheme tm packDomain g variantObjects s₀)
    (hStar : Star (CatalogStep hash authScheme tm packDomain g variantObjects) s₀ s) :
    ∀ d o, CatalogRootedIn tm g s d o → ReadableIn packDomain d s.packs o := by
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
      (∃ m ∈ acceptedManifestsIn s e, m.createdAt + tm.listLag < s.storeNow ∧
        ManifestLive tm s m ∧ Reachable g m.objects o) ∨
      (∃ w ∈ s.wals, w.domain = e ∧ w.createdAt + tm.listLag < s.storeNow ∧ Reachable g w.contentIds o))
    {pid : ι} {p : Pack ι α} (hp : p ∈ s.packs) (hId : p.id = pid)
    (hPub : packDomain pid = .public) (ho : o ∈ p.members)
    (hSolePub : ∀ q ∈ s.packs, q.id ≠ pid → packDomain q.id = .public →
      q.tombstone = none → o ∉ q.members) :
    o ∈ mk.live ∧ ¬ CatalogAllowed hash authScheme tm packDomain g variantObjects s (.tombstonePack s.lease pid) := by
  have hoLive : o ∈ mk.live := by
    rcases hListedRoot with ⟨m, hm, hList, hLive, hReach⟩ | ⟨w, hw, _, hList, hReach⟩
    · exact (hComp.2.1 m (mem_acceptedIn_iff_mem_accepted.mp hm).1 hList hLive).1 o hReach
    · exact (hComp.2.2.1 w hw hList).1 o hReach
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

/-- **Offline-Compactor, Latest-Manifest & Contiguous-WAL Safety
(`honest_contiguous_wal_never_quarantined_offline_compactor`):**
`quarantineWal` NEVER quarantines an honest, non-corrupt WAL segment whenever
the **latest** accepted manifest `m` in `domain` either predates
`w.createdAt + tm.listLag` (compactor offline / hasn't observed `w` yet) OR sees
`w` as already compacted, contiguous with matching `prevWalHash`, or waiting on
an existing predecessor segment `wm.seq + 1` in `s.wals` — an older retained
manifest `m₁` (`m₁.manifest.seq < m.manifest.seq`) can NEVER falsely quarantine
`w`! -/
theorem honest_contiguous_wal_never_quarantined_offline_compactor {hash : Hash}
    {authScheme : Authz.Scheme} {tm : CatalogTiming}
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    {epoch : Nat} {domain : Domains.Domain} {writer : Bytes} {seq : Nat}
    (hSafe : ∀ w ∈ s.wals, w.domain = domain → w.writer = writer → w.segment.header.seq = seq →
      ∀ m ∈ acceptedManifestsIn s domain,
        (∀ m' ∈ acceptedManifestsIn s domain, m'.manifest.seq ≤ m.manifest.seq) →
        ¬ (w.createdAt + tm.listLag < m.createdAt) ∨
          (w.corrupt = false ∧
            let wm := m.manifest.watermarkOf writer
            seq ≤ wm.seq ∨
              (seq = wm.seq + 1 ∧ w.segment.header.prevWalHash = wm.walHash) ∨
              (wm.seq + 1 < seq ∧ ∃ p ∈ s.wals, p.domain = domain ∧ p.writer = writer ∧
                p.segment.header.seq = wm.seq + 1))) :
    ¬ CatalogAllowed hash authScheme tm packDomain g variantObjects s
        (.quarantineWal epoch domain writer seq) := by
  rintro ⟨_, mk, _, w, hwMem, hDom, hWr, hSeq, _, _, m, hmAcc, hmLatest, hAfter, hWmLt, hStuck⟩
  subst hDom; subst hWr; subst hSeq
  rcases hSafe w hwMem rfl rfl rfl m hmAcc hmLatest with hOffline | ⟨hNotCorrupt, hContig⟩
  · exact hOffline hAfter
  · rcases hContig with hDone | ⟨_, hHashEq⟩ | ⟨_, p, hpMem, hpDom, hpWr, hpSeq⟩
    · omega
    · rcases hStuck with ⟨hGap, _⟩ | ⟨_, hHashNe⟩ | ⟨_, hCorrupt⟩
      · omega
      · exact hHashNe hHashEq
      · rw [hNotCorrupt] at hCorrupt; cases hCorrupt
    · rcases hStuck with ⟨_, hNoPred⟩ | ⟨hNext, _⟩ | ⟨hNext, _⟩
      · exact hNoPred ⟨p, hpMem, hpDom, hpWr, hpSeq⟩
      · omega
      · omega

/-- **No Domain-Wide GC Starvation from Corrupt/Gapped WALs
(`quarantined_wal_reclaimable_no_gc_starvation`):**
A genuinely stuck WAL segment `w ∈ s.wals` (witnessed by the latest post-`listLag`
accepted manifest `m` whose writer watermark could not advance past a genuine
sequence gap, broken `prevWalHash` chain, or corrupt body at `wm.seq + 1`) can
ALWAYS be reclaimed without breaking `CatalogInv`, while strictly honoring a
full `tm.grace` post-quarantine window and a fresh mark taken after quarantine:
1. Once `w.createdAt + tm.writerTtl + 2 * tm.listLag < mk₁.taken`, `quarantineWal`
   is allowed and stamps `w.quarantinedAt := some s.storeNow`.
2. After advancing `tm.grace` via `tick` and taking a fresh complete mark `mk₂`
   at `s.storeNow + tm.grace`, `deleteQuarantinedWal` is allowed, removes
   `(w.domain, w.writer, w.segment.header.seq)` from `s.wals`, and preserves
   `CatalogInv`.
3. Once no remaining WAL in `s₄.wals` pins `mOld.manifest.seq`, `mOld` is no
   longer `ManifestLive`, so oldest-first `deleteManifest` resumes cleanly! -/
theorem quarantined_wal_reclaimable_no_gc_starvation [DecidableEq ι] {hash : Hash}
    {authScheme : Authz.Scheme} {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {w : StoredWal ι α} {mk₁ mk₂ : CatalogMark ι α} {m : StoredManifest ι α}
    (hwMem : w ∈ s.wals) (hUnq : w.quarantinedAt = none)
    (hMarkEq : s.mark = some mk₁)
    (hStuckAge : w.createdAt + tm.writerTtl + 2 * tm.listLag < mk₁.taken)
    (hmAcc : m ∈ acceptedManifestsIn s w.domain)
    (hmLatest : ∀ m' ∈ acceptedManifestsIn s w.domain, m'.manifest.seq ≤ m.manifest.seq)
    (hmAfter : w.createdAt + tm.listLag < m.createdAt)
    (hmWmLt : (m.manifest.watermarkOf w.writer).seq < w.segment.header.seq)
    (hStuckEvidence :
      ((m.manifest.watermarkOf w.writer).seq + 1 < w.segment.header.seq ∧
          ¬ ∃ p ∈ s.wals, p.domain = w.domain ∧ p.writer = w.writer ∧
            p.segment.header.seq = (m.manifest.watermarkOf w.writer).seq + 1) ∨
      (w.segment.header.seq = (m.manifest.watermarkOf w.writer).seq + 1 ∧
          w.segment.header.prevWalHash ≠ (m.manifest.watermarkOf w.writer).walHash) ∨
      (w.segment.header.seq = (m.manifest.watermarkOf w.writer).seq + 1 ∧
          w.corrupt = true))
    (hMk₂ : CatalogComplete tm g
      (catalogApply tm (catalogApply tm s (.quarantineWal s.lease w.domain w.writer w.segment.header.seq))
        (.tick tm.grace)) mk₂) :
    let ev₁ := CatalogEvent.quarantineWal s.lease w.domain w.writer w.segment.header.seq
    let s₁ := catalogApply tm s ev₁
    let s₂ := catalogApply tm s₁ (.tick tm.grace)
    let s₃ := catalogApply tm s₂ (.mark s.lease mk₂)
    let ev₂ := CatalogEvent.deleteQuarantinedWal s.lease w.domain w.writer w.segment.header.seq
    let s₄ := catalogApply tm s₃ ev₂
    CatalogAllowed hash authScheme tm packDomain g variantObjects s ev₁ ∧
      CatalogAllowed hash authScheme tm packDomain g variantObjects s₂ (.mark s.lease mk₂) ∧
      CatalogAllowed hash authScheme tm packDomain g variantObjects s₃ ev₂ ∧
      (∀ w' ∈ s₄.wals, ¬ (w'.domain = w.domain ∧ w'.writer = w.writer ∧
        w'.segment.header.seq = w.segment.header.seq)) ∧
      CatalogInv hash authScheme tm packDomain g variantObjects s₄ ∧
      (∀ mOld mNew : StoredManifest ι α,
        mOld ∈ acceptedManifestsIn s₄ w.domain →
        mNew ∈ acceptedManifestsIn s₄ w.domain →
        mOld.manifest.seq < mNew.manifest.seq →
        mNew.createdAt + tm.grace ≤ s₄.storeNow →
        (∀ w' ∈ s₄.wals, w'.domain = w.domain → w'.baseL1Epoch ≠ mOld.manifest.seq) →
        ¬ ManifestLive tm s₄ mOld) := by
  have hAllow₁ : CatalogAllowed hash authScheme tm packDomain g variantObjects s
      (.quarantineWal s.lease w.domain w.writer w.segment.header.seq) :=
    ⟨rfl, mk₁, hMarkEq, w, hwMem, rfl, rfl, rfl, hUnq, hStuckAge, m, hmAcc, hmLatest, hmAfter,
      hmWmLt, hStuckEvidence⟩
  have inv₁ := inv.step valid ⟨_, hAllow₁, rfl⟩
  have inv₂ := inv₁.step valid ⟨.tick tm.grace, trivial, rfl⟩
  have hAllowMk₂ : CatalogAllowed hash authScheme tm packDomain g variantObjects
      (catalogApply tm (catalogApply tm s (.quarantineWal s.lease w.domain w.writer w.segment.header.seq))
        (.tick tm.grace))
      (.mark s.lease mk₂) :=
    ⟨rfl, hMk₂⟩
  have inv₃ := inv₂.step valid ⟨_, hAllowMk₂, rfl⟩
  have hwQ : { w with quarantinedAt := some s.storeNow } ∈
      (catalogApply tm
        (catalogApply tm
          (catalogApply tm s (.quarantineWal s.lease w.domain w.writer w.segment.header.seq))
          (.tick tm.grace))
        (.mark s.lease mk₂)).wals := by
    simp only [catalogApply, List.mem_map]
    exact ⟨w, hwMem, by simp⟩
  have hTaken₂ : mk₂.taken = s.storeNow + tm.grace := by
    simpa [catalogApply] using hMk₂.1
  have hAllow₂ : CatalogAllowed hash authScheme tm packDomain g variantObjects
      (catalogApply tm
        (catalogApply tm
          (catalogApply tm s (.quarantineWal s.lease w.domain w.writer w.segment.header.seq))
          (.tick tm.grace))
        (.mark s.lease mk₂))
      (.deleteQuarantinedWal s.lease w.domain w.writer w.segment.header.seq) :=
    ⟨rfl, mk₂, rfl, { w with quarantinedAt := some s.storeNow }, hwQ, rfl, rfl, rfl,
      s.storeNow, rfl, by omega⟩
  have inv₄ := inv₃.step valid ⟨_, hAllow₂, rfl⟩
  refine ⟨hAllow₁, hAllowMk₂, hAllow₂, ?_, inv₄, ?_⟩
  · intro w' hw' ⟨hD, hW, hS⟩
    simp only [catalogApply, List.mem_filter, Bool.not_eq_true', Bool.and_eq_false_iff,
      beq_eq_false_iff_ne] at hw'
    rcases hw'.2 with (hNe | hNe) | hNe
    · exact hNe hD
    · exact hNe hW
    · exact hNe hS
  · intro mOld mNew hmOld hmNew hSeqLt hNewGrace hNoOtherPin hLive
    have hDomOld : mOld.manifest.domain = w.domain := (inv₄.mem_acceptedIn_iff.mp hmOld).2.1
    rcases hLive.2 with hAll | ⟨w', hw', hDomW', hBaseW'⟩
    · have hLt := hAll mNew (hDomOld ▸ hmNew) hSeqLt
      omega
    · exact hNoOtherPin w' hw' (hDomW'.trans hDomOld) hBaseW'

/-- **Two-Phase Deleted-Manifest Metadata Reclamation (`deleted_manifest_metadata_reclaimable`):**
Once a manifest is deleted and no remaining manifest in `s.manifests` references
an immutable catalog metadata artifact `key` (hotcache, hotcache shard, or
packDir node), and every stored copy of `key` in `s.metaObjects` is untombstoned
and has aged past `tm.grace` before `mk₁.taken` on a mark `mk₁` with
`key ∉ mk₁.liveMeta`:
1. `tombstoneMeta s.lease key` is allowed and stamps `tombstone := some s.storeNow`.
2. After `tick tm.grace` and a fresh complete mark `mk₂` with `key ∉ mk₂.liveMeta`,
   `deleteMeta s.lease key` is allowed, removes all entries for `key` from
   `s.metaObjects`, and preserves `CatalogInv`! -/
theorem deleted_manifest_metadata_reclaimable [DecidableEq ι] {hash : Hash}
    {authScheme : Authz.Scheme} {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {mk₁ mk₂ : CatalogMark ι α} {key : Bytes}
    (hMarkEq : s.mark = some mk₁)
    (hNotLive₁ : key ∉ mk₁.liveMeta)
    (hPresent : ∃ mo ∈ s.metaObjects, mo.id = key)
    (hAged : ∀ mo ∈ s.metaObjects, mo.id = key →
      mo.tombstone = none ∧ mo.born + tm.grace ≤ mk₁.taken)
    (hMk₂ : CatalogComplete tm g
      (catalogApply tm (catalogApply tm s (.tombstoneMeta s.lease key)) (.tick tm.grace)) mk₂)
    (hNotLive₂ : key ∉ mk₂.liveMeta) :
    let ev₁ := CatalogEvent.tombstoneMeta s.lease key
    let s₁ := catalogApply tm s ev₁
    let s₂ := catalogApply tm s₁ (.tick tm.grace)
    let s₃ := catalogApply tm s₂ (.mark s.lease mk₂)
    let ev₂ := CatalogEvent.deleteMeta s.lease key
    let s₄ := catalogApply tm s₃ ev₂
    CatalogAllowed hash authScheme tm packDomain g variantObjects s ev₁ ∧
      CatalogAllowed hash authScheme tm packDomain g variantObjects s₂ (.mark s.lease mk₂) ∧
      CatalogAllowed hash authScheme tm packDomain g variantObjects s₃ ev₂ ∧
      (∀ mo ∈ s₄.metaObjects, mo.id ≠ key) ∧
      CatalogInv hash authScheme tm packDomain g variantObjects s₄ := by
  have hAllow₁ : CatalogAllowed hash authScheme tm packDomain g variantObjects s
      (.tombstoneMeta s.lease key) :=
    ⟨rfl, mk₁, hMarkEq, hNotLive₁, hPresent, hAged⟩
  have inv₁ := inv.step valid ⟨_, hAllow₁, rfl⟩
  have inv₂ := inv₁.step valid ⟨.tick tm.grace, trivial, rfl⟩
  have hAllowMk₂ : CatalogAllowed hash authScheme tm packDomain g variantObjects
      (catalogApply tm (catalogApply tm s (.tombstoneMeta s.lease key)) (.tick tm.grace))
      (.mark s.lease mk₂) :=
    ⟨rfl, hMk₂⟩
  have inv₃ := inv₂.step valid ⟨_, hAllowMk₂, rfl⟩
  have hTaken₂ : mk₂.taken = s.storeNow + tm.grace := by
    simpa [catalogApply] using hMk₂.1
  have hAllow₂ : CatalogAllowed hash authScheme tm packDomain g variantObjects
      (catalogApply tm
        (catalogApply tm (catalogApply tm s (.tombstoneMeta s.lease key)) (.tick tm.grace))
        (.mark s.lease mk₂))
      (.deleteMeta s.lease key) := by
    refine ⟨rfl, mk₂, rfl, hNotLive₂, ?_, ?_⟩
    · obtain ⟨mo, hmo, hid⟩ := hPresent
      refine ⟨{ mo with tombstone := some s.storeNow }, ?_, hid⟩
      simp only [catalogApply, List.mem_map]
      exact ⟨mo, hmo, by simp [hid]⟩
    · intro mo' hmo' hid'
      simp only [catalogApply, List.mem_map] at hmo'
      obtain ⟨mo₀, _, rfl⟩ := hmo'
      by_cases hEq : mo₀.id = key
      · refine ⟨s.storeNow, ?_, by omega⟩
        simp [hEq]
      · simp [beq_false_of_ne hEq] at hid'
        exact absurd hid' hEq
  have inv₄ := inv₃.step valid ⟨_, hAllow₂, rfl⟩
  refine ⟨hAllow₁, hAllowMk₂, hAllow₂, ?_, inv₄⟩
  intro mo hmo
  simp only [catalogApply, List.mem_filter, bne_iff_ne, ne_eq] at hmo
  exact hmo.2

/-- **Metadata Restoration Unblocks Compaction After a `listLag` Race
(`restoreMeta_unblocks_compaction_after_listLag_race`):**
If a shared metadata artifact `key` was tombstoned by `tombstoneMeta s.lease key`
(for example during a `listLag` race with a concurrent compaction whose manifest
reuses `key`), the active lease holder can immediately execute
`restoreMeta s.lease key` to clear every tombstone on `key`, preserve
`CatalogInv`, and restore `compact`'s `∀ mo ∈ s'.metaObjects, mo.id = key →
mo.tombstone = none` reuse precondition — preventing a permanent compaction
wedge! -/
theorem restoreMeta_unblocks_compaction_after_listLag_race [DecidableEq ι] {hash : Hash}
    {authScheme : Authz.Scheme} {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {s : CatalogState ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    {mk : CatalogMark ι α} {key : Bytes}
    (hMarkEq : s.mark = some mk)
    (hNotLive : key ∉ mk.liveMeta)
    (hPresent : ∃ mo ∈ s.metaObjects, mo.id = key)
    (hAged : ∀ mo ∈ s.metaObjects, mo.id = key →
      mo.tombstone = none ∧ mo.born + tm.grace ≤ mk.taken) :
    let s₁ := catalogApply tm s (.tombstoneMeta s.lease key)
    let ev := CatalogEvent.restoreMeta s.lease key
    let s₂ := catalogApply tm s₁ ev
    CatalogAllowed hash authScheme tm packDomain g variantObjects s (.tombstoneMeta s.lease key) ∧
      CatalogAllowed hash authScheme tm packDomain g variantObjects s₁ ev ∧
      (∀ mo ∈ s₂.metaObjects, mo.id = key → mo.tombstone = none) ∧
      (∃ mo ∈ s₂.metaObjects, mo.id = key ∧ mo.tombstone = none) ∧
      CatalogInv hash authScheme tm packDomain g variantObjects s₂ := by
  have hAllow₁ : CatalogAllowed hash authScheme tm packDomain g variantObjects s
      (.tombstoneMeta s.lease key) :=
    ⟨rfl, mk, hMarkEq, hNotLive, hPresent, hAged⟩
  have inv₁ := inv.step valid ⟨_, hAllow₁, rfl⟩
  have hAllow₂ : CatalogAllowed hash authScheme tm packDomain g variantObjects
      (catalogApply tm s (.tombstoneMeta s.lease key))
      (.restoreMeta s.lease key) := by
    obtain ⟨mo, hmo, hid⟩ := hPresent
    refine ⟨rfl, { mo with tombstone := some s.storeNow }, ?_, hid, rfl⟩
    simp only [catalogApply, List.mem_map]
    exact ⟨mo, hmo, by simp [hid]⟩
  have inv₂ := inv₁.step valid ⟨_, hAllow₂, rfl⟩
  refine ⟨hAllow₁, hAllow₂, ?_, ?_, inv₂⟩
  · intro mo hmo hid
    simp only [catalogApply, List.mem_map] at hmo
    obtain ⟨mo₁, hmo₁, rfl⟩ := hmo
    by_cases hEq : mo₁.id = key
    · simp [hEq]
    · simp only [beq_false_of_ne hEq, Bool.false_eq_true, ↓reduceIte] at hid
      exact absurd hid hEq
  · obtain ⟨mo, hmo, hid⟩ := hPresent
    refine ⟨{ mo with tombstone := none }, ?_, hid, rfl⟩
    simp only [catalogApply, List.mem_map]
    exact ⟨{ mo with tombstone := some s.storeNow }, ⟨mo, hmo, by simp [hid]⟩, by simp [hid]⟩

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
    (hZMetaFresh : ∀ k ∈ zombieM.metaArtifacts, ∀ mo ∈ s.metaObjects, mo.id = k → mo.tombstone = none)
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
    ⟨hPos, hZPosEp, hZStale, hZPosSeq, hZCreated, hZFresh, (fun _ h => nomatch h), hZMetaFresh⟩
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
        ∀ o, Reachable g w.contentIds o → ReadableIn packDomain w.domain s'.packs o) := by
  intro s'
  have hInv' : CatalogInv hash authScheme tm packDomain g variantObjects s' :=
    inv.step valid ⟨.deletePack epoch pid, hAllow, rfl⟩
  refine ⟨hInv',
    fun w hw hTtl o ho => hInv'.rootedIn_readableIn valid (.inr (.inr ⟨w, hw, rfl, hTtl, ho⟩)),
    fun w hw o hReach => hInv'.rootedIn_readableIn valid (.inr (.inl ⟨w, hw, rfl, hReach⟩))⟩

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


end Terrane.Collect.Catalog
