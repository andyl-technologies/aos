import Terrane.Collect.Catalog.Safety

/-!
# Catalog Recall Anti-Resurrection, DR Restore & Retention Bridges

Unconditional multi-step two-phase recall anti-resurrection (`VariantAccounted`,
`catalog_anti_resurrection_reach`, `l1_eviction_enables_gc_and_recall_drain`),
bounded global recall propagation (`FreshSnapshotRefusesStaleRecalls`), DR
bucket-copy restore lease fencing, retention eviction preservation, and lease
takeover / tombstone timestamp bridges.
-/

namespace Terrane.Collect.Catalog

open Terrane.Store
open Terrane.Multimap

variable {ι α : Type}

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
  | writerStart _ _ _ _ | writerDedup _ _ _
  | writerFinish _ _ | readerLoad _ _ | compact _ _ | zombieCompact _ _
  | mark _ _ | markStart _ | markEnd _ _ | tombstonePack _ _ | restorePack _ _
  | deleteWal _ _ _ _ | quarantineWal _ _ _ _ | deleteQuarantinedWal _ _ _ _
  | deletePack _ _ | deleteManifest _ _ _ _ | tombstoneMeta _ _ | restoreMeta _ _ | deleteMeta _ _ | createProbe _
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
    | writerStart _ _ _ _ | writerDedup _ _ _ | writerFinish _ _
    | mark _ _ | markStart _ | markEnd _ _ | tombstonePack _ _ | restorePack _ _
    | deleteWal _ _ _ _ | quarantineWal _ _ _ _ | deleteQuarantinedWal _ _ _ _
    | deletePack _ _ | tombstoneMeta _ _ | restoreMeta _ _ | deleteMeta _ _ | createProbe _ | deleteProbe _ _ | takeover =>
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
            have hNotRec := (hAcceptPrev.2.2 v hvNew).1
            rw [hRecTrue] at hNotRec; cases hNotRec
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
      obtain ⟨hTaken, _, _, _⟩ := inv.mark_wf mk hmk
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
    | writerStart _ _ _ _ | writerDedup _ _ _ | writerFinish _ _
    | mark _ _ | markStart _ | markEnd _ _ | tombstonePack _ _ | restorePack _ _
    | deletePack _ _ | tombstoneMeta _ _ | restoreMeta _ _ | deleteMeta _ _ | createProbe _ | deleteProbe _ _ | takeover =>
      exact .inr ⟨⟨root, hRootWf, hTokEq, hExpLe⟩, hNoMan, hNoRd, hNoWal⟩
    | tick elapsed =>
      refine .inr ⟨⟨root, hRootWf, hTokEq, by simp [catalogApply]; omega⟩, hNoMan,
        fun rd hrd hDomRd hTtl => hNoRd rd hrd hDomRd (by simp [catalogApply] at hTtl; omega), hNoWal⟩
    | addRecall domain? _ _ | pruneRecall _ domain? =>
      cases domain? <;> exact .inr ⟨⟨root, hRootWf, hTokEq, hExpLe⟩, hNoMan, hNoRd, hNoWal⟩
    | deleteWal _ _ _ _ | deleteQuarantinedWal _ _ _ _ =>
      exact .inr ⟨⟨root, hRootWf, hTokEq, hExpLe⟩, hNoMan, hNoRd,
        fun w hw => hNoWal w (List.mem_filter.mp hw).1⟩
    | quarantineWal _ domain writer seq =>
      refine .inr ⟨⟨root, hRootWf, hTokEq, hExpLe⟩, hNoMan, hNoRd, fun w hw hDomW => ?_⟩
      simp only [catalogApply, List.mem_map] at hw
      obtain ⟨w₀, hw₀, rfl⟩ := hw
      by_cases hC : (w₀.domain == domain && w₀.writer == writer && w₀.segment.header.seq == seq) = true
      · simp only [hC, ↓reduceIte] at hDomW ⊢
        exact hNoWal w₀ hw₀ hDomW
      · simp only [hC] at hDomW ⊢
        exact hNoWal w₀ hw₀ hDomW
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
            rcases (hAcceptPrev.2.2 v hvNew).2 with hvPrev | ⟨w, hw, hDomW, hvW⟩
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
    (hNoMan : ∀ m ∈ acceptedManifests s, ManifestLive tm s m → ¬ Reachable g m.objects o)
    (hNoWalObj : ∀ w ∈ s.wals, ¬ Reachable g w.contentIds o)
    (hNoWalDelta : ∀ w ∈ s.wals, ∀ nonce, (p.id, nonce) ∉ w.deltaPacks)
    (hNoWriter : ∀ w ∈ s.writers, s.storeNow ≤ w.startedAt + tm.writerTtl → o ∉ w.deduped)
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
    rcases hIn with ⟨m, hm, hLive, hR⟩ | ⟨w, hw, _, hR⟩ | ⟨w, hw, _, hTtl, hMem⟩
    · exact hNoMan m (mem_acceptedIn_iff_mem_accepted.mp hm).1 hLive hR
    · exact hNoWalObj w hw hR
    · exact hNoWriter w hw hTtl hMem
  · let mk' : CatalogMark ι α :=
      { taken := mk.taken
        live := mk.live.filter fun x => decide (x ≠ o)
        liveDeltaPacks := mk.liveDeltaPacks.filter fun dn => decide (dn.1 ≠ p.id)
        liveEpochs := mk.liveEpochs
        liveWalBaseSeqs := mk.liveWalBaseSeqs
        liveMeta := mk.liveMeta }
    obtain ⟨hTaken, hManM, hWalM, hMetaM⟩ := hMk
    refine ⟨mk', ⟨rfl, hTaken, ?_, ?_, hMetaM⟩, rfl, mk', rfl, ⟨p, hpMem, rfl⟩, ?_⟩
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
      | writerStart _ _ _ _ | writerDedup _ _ _ | writerFinish _ _ | readerLoad _ _
      | compact _ _ | zombieCompact _ _ | mark _ _ | markStart _ | markEnd _ _
      | tombstonePack _ _ | restorePack _ _ | deleteWal _ _ _ _
      | quarantineWal _ _ _ _ | deleteQuarantinedWal _ _ _ _ | deletePack _ _
      | deleteManifest _ _ _ _ | tombstoneMeta _ _ | restoreMeta _ _ | deleteMeta _ _ | createProbe _ | deleteProbe _ _ | takeover | tick _ =>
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
    (issuers : List Authz.Key) (budget : Wal.Budget) (domain : Domains.Domain) (now : Nat) :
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
    (∀ ps, Wal.validateSegment sigScheme authScheme issuers budget fresh.catalogId domain ps =
      Wal.validateSegment sigScheme authScheme issuers budget old.catalogId domain ps) ∧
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
      Wal.validateSegment sigScheme authScheme issuers budget fresh.catalogId domain ps = false) ∧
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
      ResolvableIn packDomain newM.manifest.domain (s.packs ++ newPacks) o)
    (hMetaFresh : ∀ k ∈ newM.metaArtifacts, ∀ mo ∈ s.metaObjects, mo.id = k → mo.tombstone = none) :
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
      exact .inr (.inr hvIn)
  have hAllowPol : CatalogAllowedWith
      (fun d' v => EvictableWith pol touches s d' (prevVars ++ walVars) v)
      hash authScheme tm packDomain g variantObjects s (.compact newPacks newM) := by
    refine ⟨hSeqGt, hKeyFresh, hEpMono, hCreated, hRecRoot, hVarCov, ?_, ?_, hPacksOk, hResolvable, hMetaFresh⟩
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
        refine ⟨hPrevMatch.1, fun v hvPrev => ?_, fun v hv => ⟨hNotRecNew v hv, hPrevMatch.2 v hv⟩⟩
        exact hEvictCov v (List.mem_append_left _ (by simp [prevVars, d, hFind, hvPrev]))
    · intro w hw hDomW hWmSeq v hvW
      have hvWal : v ∈ walVars :=
        List.mem_flatMap.mpr ⟨w, List.mem_filter.mpr ⟨hw, by simp [d, hDomW, hWmSeq]⟩, hvW⟩
      exact hEvictCov v (List.mem_append_right _ hvWal)
  exact ⟨hEvictCov, hNotRecNew, inv.step_with valid hAllowPol⟩

/-! ## Lease Takeover & Tombstone Time Bridge (`Terrane.Format.Records`) -/

/-- A store-level `gc/lease` takeover (`Format.Records.takeover`) is the
collector protocol's `.takeover` step: when `state.lease = lease.epoch`,
the new state's lease epoch equals the new stored lease's epoch. -/
theorem takeover_is_catalogStep [DecidableEq ι] (tm : CatalogTiming)
    (state : CatalogState ι α) (store : Format.Records.StoreRecord)
    (holder : Bytes) (now term : Nat) (lease : Format.Records.Lease)
    (agrees : state.lease = lease.epoch) :
    (catalogApply tm state .takeover).lease =
      (Format.Records.takeover store holder now term (some lease)).epoch := by
  simp [catalogApply, Format.Records.takeover, agrees]

/-- The tombstone timestamp computed by `Format.Records.packView`
(`max tombstone.written modified`) NEVER shortens the `tm.grace` wait:
once `t + tm.grace ≤ mark.taken`, BOTH the store's modification time and
the recorded `tombstone.written` time precede `mark.taken` by at least
`tm.grace`! -/
theorem since_waited_catalog {tm : CatalogTiming} {mark : CatalogMark ι α}
    {id : ι} {members : List α} {born modified t : Nat}
    {tombstone : Format.Records.Tombstone}
    (hTomb : (Format.Records.packView id members born (some (tombstone, modified))).tombstone = some t)
    (hWaited : t + tm.grace ≤ mark.taken) :
    modified + tm.grace ≤ mark.taken ∧ tombstone.written + tm.grace ≤ mark.taken := by
  simp only [Format.Records.packView, Option.map_some, Option.some.injEq,
    Format.Records.Tombstone.since] at hTomb
  omega

end Terrane.Collect.Catalog
