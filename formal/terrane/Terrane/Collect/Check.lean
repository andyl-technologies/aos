import Terrane.Collect.Catalog

/-!
# Deciding the unified catalog collector protocol's steps

`Terrane.Collect.Catalog` states when a `CatalogEvent` is allowed as a
proposition (`CatalogAllowed`). This module decides it. `check` answers for one
event in one `CatalogState`: accepted (`none`), or refused with the first
reason that applies (`Refusal`). It is what a gateway, compactor, and
`terrane-gc` evaluate before acting, and what the reference executable prints.

The conditions that quantify over the object graph (`Reachable g ...`) are
decided by walking the graph with `Store.closure?`, which spends fuel. A walk
that runs out refuses with `outOfFuel`; it never accepts. Apart from that one
answer, `check` is exact: it accepts an event only if `CatalogAllowed` holds
(`check_sound`), and it refuses an event only if `CatalogAllowed` fails
(`check_complete`, `check_exact`).

`replay` runs a list of inputs through `check` and `Catalog.catalogApply`. A
refused step changes nothing. Its result is a state the protocol reaches
(`replay_reaches`), so every theorem of `Terrane.Collect.Catalog` (including
`unified_catalog_gc_safe`) holds of it.

## Theorems

* `computeMark_complete`: a mark computed by `computeMark` satisfies `CatalogCompleteAt`.
* `check_sound`: a step `check` accepts satisfies `CatalogAllowed`.
* `check_complete`: an allowed step is accepted, unless a graph walk ran out of fuel.
* `check_exact`: a refusal for any reason other than `outOfFuel` means `¬ CatalogAllowed`.
* `replay_reaches`: `replay` takes only allowed `CatalogStep` transitions.
-/

namespace Terrane.Collect.Check

open Terrane.Store
open Terrane.Multimap
open Terrane.Collect.Catalog

/-- Why a `CatalogEvent` step is refused. -/
inductive Refusal where
  /-- `writerStart`: `baseL1Epoch` does not match an accepted manifest (or `0` on empty domain). -/
  | badBaseL1
  /-- `writerStart` / `readerLoad`: a strictly newer accepted manifest is already past `listLag`. -/
  | staleBaseL1
  /-- `writerDedup`: no domain-permitted un-tombstoned pack holds the object. -/
  | notResolvable
  /-- `writerAppendWal`: no active writer session for `(domain, writerId)`. -/
  | noWriterSession
  /-- `writerAppendWal`: writer session exceeded `writerTtl`. -/
  | writerExpired
  /-- `writerAppendWal`: segment `baseL1Epoch` disagrees with writer session. -/
  | badWalBaseL1
  /-- `writerAppendWal` / `compact`: a reachable object is not deduplicated or resolvable. -/
  | closureMissing
  /-- `writerAppendWal`: a WAL segment for `(domain, writerId, seq)` already exists. -/
  | duplicateWalSeq
  /-- `writerAppendWal` / `compact`: a variant's `variantObjects` escape the root closure. -/
  | variantNotCovered
  /-- `writerAppendWal`: root token block is not well-formed. -/
  | badTokenRoot
  /-- `writerAppendWal`: root token has expired (`storeNow ≥ root.expiry`). -/
  | tokenExpired
  /-- `writerAppendWal`: a variant's `writerTokenId` does not match the segment token. -/
  | badVariantToken
  /-- `writerAppendWal` / `compact` / `zombieCompact`: a new pack violates uniqueness, domain, nonce, or birth constraints. -/
  | badPack
  /-- `readerLoad`: no accepted manifest in `domain` has the requested `manifestSeq`. -/
  | noSuchManifest
  /-- `compact`: `newM.manifest.seq` is not strictly greater than `latestSeq`. -/
  | badCompactSeq
  /-- `compact` / `zombieCompact`: `(domain, compactorEpoch, seq)` already exists. -/
  | duplicateManifestKey
  /-- `compact`: `newM.manifest.compactorEpoch < s.compactorEpoch d`. -/
  | staleCompactorEpoch
  /-- `compact` / `zombieCompact` / `addRecall`: record timestamp disagrees with `storeNow`. -/
  | badTimestamp
  /-- `compact`: `newM.manifest.recallRoot` disagrees with `(effectiveRecalls s d).root`. -/
  | badRecallRoot
  /-- `compact`: manifest chain, watermark, or variant provenance/eviction rule failed. -/
  | badManifestChain
  /-- `compact`: a covered WAL variant was dropped without being `Evictable`. -/
  | missingWalCoverage
  /-- `zombieCompact`: zombie manifest violates `0 < latestSeq`, `0 < epoch < compactorEpoch`, or `0 < seq`. -/
  | badZombieManifest
  /-- A collector step named an epoch that is not `s.lease`. -/
  | staleLease
  /-- `markEnd`: no in-flight two-phase mark (`markStart`) is active. -/
  | noMarkStarted
  /-- `markEnd`: Phase 1 snapshot exceeded `tm.markBudget`. -/
  | markBudgetExceeded
  /-- `mark` / `markEnd`: mark timestamp or live sets omit a listed root, delta pack, or epoch. -/
  | incompleteMark
  /-- `tombstonePack` / `deletePack` / `deleteManifest`: collector has no mark. -/
  | noMark
  /-- `tombstonePack`: no pack has identifier `pid`. -/
  | noSuchPack
  /-- `tombstonePack`: pack already has a tombstone. -/
  | alreadyTombstoned
  /-- `tombstonePack`: pack was not past `tm.grace` when the mark was taken (`born + grace ≤ mk.taken`). -/
  | staleMark
  /-- `tombstonePack` / `deletePack`: pack is pinned in `mk.liveDeltaPacks`. -/
  | deltaPackLive
  /-- `tombstonePack` / `deletePack`: pack holds a marked object with no live replacement. -/
  | memberNeeded
  /-- `deleteWal`: no aged accepted manifest covers `seq` in `domain`. -/
  | walNotCovered
  /-- `quarantineWal`: no unquarantined WAL matching `(domain, writer, seq)` has
  aged past `writerTtl + 2 * listLag` before `mk.taken`. -/
  | walNotQuarantinable
  /-- `deleteQuarantinedWal`: no quarantined WAL matching `(domain, writer, seq)`
  has aged past `tm.grace` before `mk.taken`. -/
  | walNotQuarantined
  /-- `deletePack`: pack has no tombstone. -/
  | notTombstoned
  /-- `deletePack`: tombstone has not aged `tm.grace` before `mk.taken`. -/
  | waitNotOver
  /-- `deleteManifest`: manifest is pinned in `mk.liveEpochs` or `mk.liveWalBaseSeqs`. -/
  | manifestPinned
  /-- `deleteManifest`: manifest does not satisfy the superseded-accepted or aged-zombie rule. -/
  | manifestNotDeleteable
  /-- `tombstoneMeta` / `deleteMeta`: catalog metadata artifact is still pinned in `mk.liveMeta`. -/
  | metaPinned
  /-- `tombstoneMeta` / `deleteMeta`: no stored catalog metadata artifact matches `key`. -/
  | noSuchMeta
  /-- `tombstoneMeta`: catalog metadata artifact already has a tombstone. -/
  | metaAlreadyTombstoned
  /-- `tombstoneMeta`: catalog metadata artifact has not aged `tm.grace` before `mk.taken`. -/
  | metaTooYoung
  /-- `deleteMeta` / `restoreMeta`: catalog metadata artifact has no tombstone, or (for `deleteMeta`) its tombstone has not aged `tm.grace`. -/
  | metaNotTombstoned
  /-- `compact` / `zombieCompact`: manifest attempted to reuse a tombstoned metadata artifact. -/
  | metaTombstoned
  /-- `addRecall`: recall entry is malformed or missing its authentic `.tokenId` root witness. -/
  | badRecall
  /-- `deleteProbe`: probe has not aged `tm.grace`. -/
  | probeTooYoung
  /-- A graph walk (`Store.closure?`) ran out of fuel. -/
  | outOfFuel
  deriving DecidableEq, Repr

/-- The reason attached to the first check that fails. -/
def firstFailure : List (Bool × Refusal) → Option Refusal
  | [] => none
  | (ok, why) :: rest => if ok then firstFailure rest else some why

/-- A list of checks passes iff its first check holds and the rest pass. -/
theorem firstFailure_cons {ok : Bool} {why : Refusal} {rest : List (Bool × Refusal)} :
    firstFailure ((ok, why) :: rest) = none ↔ ok = true ∧ firstFailure rest = none := by
  cases ok <;> simp [firstFailure]

section Decide

variable {ι α : Type} [DecidableEq ι] [DecidableEq α]

/-- `ResolvableIn` is decidable over finite pack lists. -/
instance (packDomain : ι → Domains.Domain) (d : Domains.Domain) (packs : List (Pack ι α)) (o : α) :
    Decidable (ResolvableIn packDomain d packs o) := by
  unfold ResolvableIn; infer_instance

/-- `ManifestLive` is decidable over finite manifest and WAL lists. -/
instance (tm : CatalogTiming) (s : CatalogState ι α) (m : StoredManifest ι α) :
    Decidable (ManifestLive tm s m) := by
  unfold ManifestLive; infer_instance

/-- `Evictable` is decidable. -/
instance (tm : CatalogTiming) (s : CatalogState ι α) (d : Domains.Domain) (v : Provenance.Variant) :
    Decidable (Evictable tm s d v) := by
  unfold Evictable EvictableWith; infer_instance

/-- Listed live accepted manifests that a complete mark must cover. -/
def listedManifests (tm : CatalogTiming) (s : CatalogState ι α) : List (StoredManifest ι α) :=
  (acceptedManifests s).filter fun m =>
    decide (m.createdAt + tm.listLag < s.storeNow) && decide (ManifestLive tm s m)

/-- All listed manifests (accepted and older-epoch) whose metadata artifacts
must be pinned in `mk.liveMeta`. -/
def listedAllManifests (tm : CatalogTiming) (s : CatalogState ι α) : List (StoredManifest ι α) :=
  s.manifests.filter fun m => decide (m.createdAt + tm.listLag < s.storeNow)

/-- Listed WAL segments that a complete mark must cover. -/
def listedWals (tm : CatalogTiming) (s : CatalogState ι α) : List (StoredWal ι α) :=
  s.wals.filter fun w => decide (w.createdAt + tm.listLag < s.storeNow)

/-- All root objects of listed manifests and listed WALs. -/
def listedRoots (tm : CatalogTiming) (s : CatalogState ι α) : List α :=
  (listedManifests tm s).flatMap (·.objects) ++ (listedWals tm s).flatMap (·.contentIds)

/-- Computes the minimal complete `CatalogMark` stamped at `taken` from `s`
using `closure? g fuel` (returns `none` iff the graph walk runs out of fuel). -/
def computeMark (tm : CatalogTiming) (g : Graph α) (fuel : Nat) (s : CatalogState ι α)
    (taken : Nat) : Option (CatalogMark ι α) :=
  match closure? g fuel (listedRoots tm s) with
  | none => none
  | some live =>
    let lm := listedManifests tm s
    let lam := listedAllManifests tm s
    let lw := listedWals tm s
    some {
      taken := taken
      live := live
      liveDeltaPacks := lw.flatMap (·.deltaPacks)
      liveEpochs := lm.map fun m => (m.manifest.domain, m.manifest.compactorEpoch, m.manifest.seq)
      liveWalBaseSeqs := lw.map fun w => (w.domain, w.baseL1Epoch)
      liveMeta := lam.flatMap (·.metaArtifacts)
    }

/-- Decides `CatalogCompleteAt` given `closure? g fuel (listedRoots tm s) = some reached`. -/
def checkCompleteAt (tm : CatalogTiming) (s : CatalogState ι α) (taken : Nat)
    (reached : List α) (mk : CatalogMark ι α) : Bool :=
  decide (mk.taken = taken) &&
    reached.all (fun o => decide (o ∈ mk.live)) &&
    (listedManifests tm s).all (fun m =>
      decide ((m.manifest.domain, m.manifest.compactorEpoch, m.manifest.seq) ∈ mk.liveEpochs)) &&
    (listedWals tm s).all (fun w =>
      w.deltaPacks.all (fun dn => decide (dn ∈ mk.liveDeltaPacks)) &&
      decide ((w.domain, w.baseL1Epoch) ∈ mk.liveWalBaseSeqs)) &&
    (listedAllManifests tm s).all (fun m =>
      m.metaArtifacts.all (fun k => decide (k ∈ mk.liveMeta)))

/-- Exact equivalence between `checkCompleteAt` and `CatalogCompleteAt` when
`closure? g fuel (listedRoots tm s) = some reached`. -/
theorem checkCompleteAt_iff {tm : CatalogTiming} {g : Graph α} {fuel : Nat}
    {s : CatalogState ι α} {taken : Nat} {reached : List α} {mk : CatalogMark ι α}
    (walked : closure? g fuel (listedRoots tm s) = some reached) :
    checkCompleteAt tm s taken reached mk = true ↔ CatalogCompleteAt tm g s taken mk := by
  have hMemLm : ∀ m, m ∈ listedManifests tm s ↔
      m ∈ acceptedManifests s ∧ m.createdAt + tm.listLag < s.storeNow ∧ ManifestLive tm s m := by
    intro m
    simp [listedManifests]
  have hMemLam : ∀ m, m ∈ listedAllManifests tm s ↔
      m ∈ s.manifests ∧ m.createdAt + tm.listLag < s.storeNow := by
    intro m
    simp [listedAllManifests]
  have hMemLw : ∀ w, w ∈ listedWals tm s ↔ w ∈ s.wals ∧ w.createdAt + tm.listLag < s.storeNow := by
    intro w
    simp [listedWals]
  have hMemRoot : ∀ x, x ∈ listedRoots tm s ↔
      (∃ m ∈ listedManifests tm s, x ∈ m.objects) ∨ (∃ w ∈ listedWals tm s, x ∈ w.contentIds) := by
    intro x
    simp [listedRoots]
  simp only [checkCompleteAt, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true,
    CatalogCompleteAt]
  constructor
  · rintro ⟨⟨⟨⟨hTaken, hLive⟩, hEp⟩, hWal⟩, hMeta⟩
    refine ⟨hTaken, fun m hm hList hMLive => ⟨fun o hReach => ?_, ?_⟩,
      fun w hw hList => ?_, fun m hm hList => ?_⟩
    · have hmL : m ∈ listedManifests tm s := (hMemLm m).mpr ⟨hm, hList, hMLive⟩
      exact hLive o ((closure?_spec walked o).mpr
        (hReach.mono fun x hx => (hMemRoot x).mpr (.inl ⟨m, hmL, hx⟩)))
    · exact hEp m ((hMemLm m).mpr ⟨hm, hList, hMLive⟩)
    · have hwL : w ∈ listedWals tm s := (hMemLw w).mpr ⟨hw, hList⟩
      refine ⟨fun o hReach => ?_, (hWal w hwL).1, (hWal w hwL).2⟩
      exact hLive o ((closure?_spec walked o).mpr
        (hReach.mono fun x hx => (hMemRoot x).mpr (.inr ⟨w, hwL, hx⟩)))
    · exact hMeta m ((hMemLam m).mpr ⟨hm, hList⟩)
  · rintro ⟨hTaken, hMan, hWal, hMeta⟩
    refine ⟨⟨⟨⟨hTaken, fun o ho => ?_⟩, fun m hm => ?_⟩, fun w hw => ?_⟩, fun m hm => ?_⟩
    · obtain ⟨x, hxRoot, hxO⟩ := ((closure?_spec walked o).mp ho).exists_root
      rcases (hMemRoot x).mp hxRoot with ⟨m, hmL, hxm⟩ | ⟨w, hwL, hxw⟩
      · obtain ⟨hm, hList, hMLive⟩ := (hMemLm m).mp hmL
        exact (hMan m hm hList hMLive).1 o (hxO.mono fun y hy => by
          rw [List.mem_singleton.mp hy]; exact hxm)
      · obtain ⟨hw, hList⟩ := (hMemLw w).mp hwL
        exact (hWal w hw hList).1 o (hxO.mono fun y hy => by
          rw [List.mem_singleton.mp hy]; exact hxw)
    · obtain ⟨hm, hList, hMLive⟩ := (hMemLm m).mp hm
      exact (hMan m hm hList hMLive).2
    · obtain ⟨hw, hList⟩ := (hMemLw w).mp hw
      exact ⟨(hWal w hw hList).2.1, (hWal w hw hList).2.2⟩
    · obtain ⟨hm, hList⟩ := (hMemLam m).mp hm
      exact hMeta m hm hList

/-- Any mark returned by `computeMark` satisfies `CatalogCompleteAt`. -/
theorem computeMark_complete {tm : CatalogTiming} {g : Graph α} {fuel : Nat}
    {s : CatalogState ι α} {taken : Nat} {mk : CatalogMark ι α}
    (hComp : computeMark tm g fuel s taken = some mk) :
    CatalogCompleteAt tm g s taken mk := by
  unfold computeMark at hComp
  cases hWalk : closure? g fuel (listedRoots tm s) with
  | none => rw [hWalk] at hComp; cases hComp
  | some live =>
    rw [hWalk] at hComp
    cases hComp
    apply (checkCompleteAt_iff hWalk).mp
    simp only [checkCompleteAt, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true]
    refine ⟨⟨⟨⟨trivial, fun _ ho => ho⟩, fun m hm => List.mem_map_of_mem hm⟩, fun w hw => ?_⟩,
      fun m hm k hk => List.mem_flatMap.mpr ⟨m, hm, hk⟩⟩
    exact ⟨fun dn hdn => List.mem_flatMap.mpr ⟨w, hw, hdn⟩, List.mem_map_of_mem hw⟩

private theorem reachable_sub_iff {g : Graph α} {fuel : Nat} {roots sub : List α}
    {reached : List α} (walked : closure? g fuel roots = some reached) :
    (∀ x ∈ sub, x ∈ reached) ↔ ∀ o, Reachable g sub o → Reachable g roots o := by
  constructor
  · intro hSub o hReach
    obtain ⟨x, hx, hxO⟩ := hReach.exists_root
    have hxReach : Reachable g roots x := (closure?_spec walked x).mp (hSub x hx)
    obtain ⟨r, hr, hrX⟩ := hxReach.exists_root
    exact (hrX.trans hxO).mono fun y hy => by rw [List.mem_singleton.mp hy]; exact hr
  · intro hAll x hx
    exact (closure?_spec walked x).mpr (hAll x (Reachable.root hx))

/-- Decides whether `(∀ nonce, (pid, nonce) ∉ pairs)` holds. -/
private theorem forall_nonce_not_mem_iff {pid : ι} {pairs : List (ι × Bytes)} :
    (∀ nonce : Bytes, (pid, nonce) ∉ pairs) ↔ pairs.all (fun dn => decide (dn.1 ≠ pid)) = true := by
  simp only [List.all_eq_true, decide_eq_true_eq]
  constructor
  · intro h dn hdn hEq
    exact h dn.2 (by cases dn; simp at hEq; subst hEq; exact hdn)
  · intro h nonce hMem
    exact h (pid, nonce) hMem rfl

/-- Decides whether `CatalogEvent` `e` satisfies `CatalogAllowed` in state `s`,
returning `none` when accepted or `some reason` for the first violated guard. -/
def check (hash : Hash) (authScheme : Authz.Scheme) (tm : CatalogTiming)
    (packDomain : ι → Domains.Domain) (g : Graph α)
    (variantObjects : Provenance.Variant → List α) (fuel : Nat)
    (s : CatalogState ι α) : CatalogEvent ι α → Option Refusal
  | .writerStart domain _ _ baseL1Epoch =>
    firstFailure
      [(decide ((baseL1Epoch = 0 ∧ ∀ m ∈ s.manifests, m.manifest.domain ≠ domain) ∨
          (∃ m ∈ acceptedManifestsIn s domain, m.manifest.seq = baseL1Epoch)), .badBaseL1),
       (decide (∀ m' ∈ acceptedManifestsIn s domain, baseL1Epoch < m'.manifest.seq →
          s.storeNow ≤ m'.createdAt + tm.listLag), .staleBaseL1)]
  | .writerDedup domain _ obj =>
    firstFailure [(decide (ResolvableIn packDomain domain s.packs obj), .notResolvable)]
  | .writerAppendWal domain writerId seg newDeltaPacks contentIds variants =>
    match s.writers.find? fun w => w.domain == domain && w.writerId == writerId with
    | none => some .noWriterSession
    | some w =>
      match closure? g fuel contentIds with
      | none => some .outOfFuel
      | some reached =>
        firstFailure
          [(decide (s.storeNow ≤ w.startedAt + tm.writerTtl), .writerExpired),
           (decide (seg.header.baseL1Epoch = w.baseL1Epoch), .badWalBaseL1),
           (reached.all fun o =>
              decide (o ∈ w.deduped ∨
                ResolvableIn packDomain domain (s.packs ++ newDeltaPacks.map Prod.fst) o),
              .closureMissing),
           (decide (∀ wOld ∈ s.wals, wOld.domain = domain → wOld.writer = writerId →
              wOld.segment.header.seq ≠ seg.header.seq), .duplicateWalSeq),
           (variants.all fun v => (variantObjects v).all fun x => decide (x ∈ reached),
              .variantNotCovered),
           ((Format.Token.Message.root seg.header.token.root).wellFormed, .badTokenRoot),
           (decide (s.storeNow < seg.header.token.root.expiry), .tokenExpired),
           (variants.all fun v => decide (v.writerTokenId = seg.header.token.id hash authScheme),
              .badVariantToken),
           (decide ((newDeltaPacks.map fun pn => pn.1.id).Nodup ∧
              ∀ pn ∈ newDeltaPacks, pn.1.tombstone = none ∧ pn.1.born = s.storeNow ∧
                packDomain pn.1.id = domain ∧
                pn.2.length = Format.Keys.nonceBytes ∧
                ∀ old ∈ s.packs, old.id ≠ pn.1.id), .badPack)]
  | .writerFinish _ _ => none
  | .readerLoad domain manifestSeq =>
    firstFailure
      [(decide (∃ m ∈ acceptedManifestsIn s domain, m.manifest.seq = manifestSeq), .noSuchManifest),
       (decide (∀ m' ∈ acceptedManifestsIn s domain, manifestSeq < m'.manifest.seq →
          s.storeNow ≤ m'.createdAt + tm.listLag), .staleBaseL1)]
  | .compact newPacks newM =>
    let d := newM.manifest.domain
    match closure? g fuel newM.objects with
    | none => some .outOfFuel
    | some reached =>
      let prevCheck : Bool :=
        match (acceptedManifestsIn s d).find? fun m => m.manifest.seq == s.latestSeq d with
        | none =>
          decide (s.latestSeq d = 0) && newM.manifest.wellFormed &&
            newM.variants.all fun v =>
              decide (∃ w ∈ s.wals, w.domain = d ∧ v ∈ w.variants ∧
                Provenance.isRecalled (effectiveRecalls s d) v = false)
        | some prev =>
          acceptManifest (some prev.manifest) newM.manifest &&
            prev.variants.all (fun v => decide (v ∈ newM.variants ∨ Evictable tm s d v)) &&
            newM.variants.all fun v =>
              decide (Provenance.isRecalled (effectiveRecalls s d) v = false ∧
                (v ∈ prev.variants ∨
                  ∃ w ∈ s.wals, w.domain = d ∧ v ∈ w.variants))
      firstFailure
        [(decide (s.latestSeq d < newM.manifest.seq), .badCompactSeq),
         (decide (∀ m ∈ s.manifests, m.manifest.domain = d →
            m.manifest.compactorEpoch = newM.manifest.compactorEpoch →
            m.manifest.seq ≠ newM.manifest.seq), .duplicateManifestKey),
         (decide (s.compactorEpoch d ≤ newM.manifest.compactorEpoch), .staleCompactorEpoch),
         (decide (newM.createdAt = s.storeNow), .badTimestamp),
         (decide (newM.manifest.recallRoot = (effectiveRecalls s d).root), .badRecallRoot),
         (newM.variants.all fun v => (variantObjects v).all fun x => decide (x ∈ reached),
            .variantNotCovered),
         (prevCheck, .badManifestChain),
         (decide (∀ w ∈ s.wals, w.domain = d →
            w.segment.header.seq ≤ (newM.manifest.watermarkOf w.writer).seq →
            ∀ v ∈ w.variants, v ∈ newM.variants ∨ Evictable tm s d v), .missingWalCoverage),
         (decide (∀ p ∈ newPacks, p.tombstone = none ∧ p.born = s.storeNow ∧
            Domains.mayReference d (packDomain p.id) = true ∧
            ∀ old ∈ s.packs, old.id ≠ p.id), .badPack),
         (reached.all fun o => decide (ResolvableIn packDomain d (s.packs ++ newPacks) o),
            .closureMissing),
         (decide (∀ k ∈ newM.metaArtifacts, ∀ mo ∈ s.metaObjects, mo.id = k → mo.tombstone = none),
            .metaTombstoned)]
  | .zombieCompact newPacks zombieM =>
    let d := zombieM.manifest.domain
    firstFailure
      [(decide (0 < s.latestSeq d ∧ 0 < zombieM.manifest.compactorEpoch ∧
          zombieM.manifest.compactorEpoch < s.compactorEpoch d ∧ 0 < zombieM.manifest.seq),
          .badZombieManifest),
       (decide (zombieM.createdAt = s.storeNow), .badTimestamp),
       (decide (∀ m ∈ s.manifests, m.manifest.domain = d →
          m.manifest.compactorEpoch = zombieM.manifest.compactorEpoch →
          m.manifest.seq ≠ zombieM.manifest.seq), .duplicateManifestKey),
       (decide (∀ p ∈ newPacks, p.tombstone = none ∧ p.born = s.storeNow ∧
          ∀ old ∈ s.packs, old.id ≠ p.id), .badPack),
       (decide (∀ k ∈ zombieM.metaArtifacts, ∀ mo ∈ s.metaObjects, mo.id = k → mo.tombstone = none),
          .metaTombstoned)]
  | .mark epoch mk =>
    match closure? g fuel (listedRoots tm s) with
    | none => some .outOfFuel
    | some reached =>
      firstFailure
        [(decide (epoch = s.lease), .staleLease),
         (checkCompleteAt tm s s.storeNow reached mk, .incompleteMark)]
  | .markStart epoch =>
    firstFailure [(decide (epoch = s.lease), .staleLease)]
  | .markEnd epoch mk =>
    match s.markStarted with
    | none => firstFailure [(decide (epoch = s.lease), .staleLease), (false, .noMarkStarted)]
    | some startedAt =>
      match closure? g fuel (listedRoots tm s) with
      | none => some .outOfFuel
      | some reached =>
        firstFailure
          [(decide (epoch = s.lease), .staleLease),
           (decide (s.storeNow < startedAt + tm.markBudget), .markBudgetExceeded),
           (checkCompleteAt tm s startedAt reached mk, .incompleteMark)]
  | .tombstonePack epoch pid =>
    match s.mark with
    | none => firstFailure [(decide (epoch = s.lease), .staleLease), (false, .noMark)]
    | some mk =>
      firstFailure
        [(decide (epoch = s.lease), .staleLease),
         (decide (∃ p ∈ s.packs, p.id = pid), .noSuchPack),
         (decide (∀ p ∈ s.packs, p.id = pid → p.tombstone = none), .alreadyTombstoned),
         (decide (∀ p ∈ s.packs, p.id = pid → p.born + tm.grace ≤ mk.taken), .staleMark),
         (mk.liveDeltaPacks.all (fun dn => decide (dn.1 ≠ pid)), .deltaPackLive),
         (decide (∀ p ∈ s.packs, p.id = pid →
            ∀ o ∈ p.members, o ∈ mk.live →
              ∃ q ∈ s.packs, q.id ≠ pid ∧
                Domains.mayReference (packDomain p.id) (packDomain q.id) = true ∧
                q.tombstone = none ∧ o ∈ q.members), .memberNeeded)]
  | .restorePack epoch _ =>
    firstFailure [(decide (epoch = s.lease), .staleLease)]
  | .deleteWal epoch domain writer seq =>
    firstFailure
      [(decide (epoch = s.lease), .staleLease),
       (decide (∃ m ∈ acceptedManifestsIn s domain,
          m.createdAt + tm.listLag < s.storeNow ∧
          m.createdAt + tm.grace ≤ s.storeNow ∧
          seq ≤ (m.manifest.watermarkOf writer).seq), .walNotCovered)]
  | .quarantineWal epoch domain writer seq =>
    match s.mark with
    | none => firstFailure [(decide (epoch = s.lease), .staleLease), (false, .noMark)]
    | some mk =>
      firstFailure
        [(decide (epoch = s.lease), .staleLease),
         (decide (∃ w ∈ s.wals, w.domain = domain ∧ w.writer = writer ∧ w.segment.header.seq = seq ∧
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
                    w.corrupt = true))), .walNotQuarantinable)]
  | .deleteQuarantinedWal epoch domain writer seq =>
    match s.mark with
    | none => firstFailure [(decide (epoch = s.lease), .staleLease), (false, .noMark)]
    | some mk =>
      firstFailure
        [(decide (epoch = s.lease), .staleLease),
         (decide (∃ w ∈ s.wals, w.domain = domain ∧ w.writer = writer ∧ w.segment.header.seq = seq ∧
            ∃ qAt, w.quarantinedAt = some qAt ∧ qAt + tm.grace ≤ mk.taken), .walNotQuarantined)]
  | .deletePack epoch pid =>
    match s.mark with
    | none => firstFailure [(decide (epoch = s.lease), .staleLease), (false, .noMark)]
    | some mk =>
      firstFailure
        [(decide (epoch = s.lease), .staleLease),
         (mk.liveDeltaPacks.all (fun dn => decide (dn.1 ≠ pid)), .deltaPackLive),
         (decide (∀ p ∈ s.packs, p.id = pid → p.tombstone.isSome = true), .notTombstoned),
         (decide (∀ p ∈ s.packs, p.id = pid →
            ∃ t, p.tombstone = some t ∧ t + tm.grace ≤ mk.taken), .waitNotOver),
         (decide (∀ p ∈ s.packs, p.id = pid →
            ∀ o ∈ p.members, o ∈ mk.live → ResolvableIn packDomain (packDomain p.id) s.packs o),
            .memberNeeded)]
  | .deleteManifest epoch domain compactorEpoch seq =>
    match s.mark with
    | none => firstFailure [(decide (epoch = s.lease), .staleLease), (false, .noMark)]
    | some mk =>
      firstFailure
        [(decide (epoch = s.lease), .staleLease),
         (decide ((domain, compactorEpoch, seq) ∉ mk.liveEpochs ∧
            (domain, seq) ∉ mk.liveWalBaseSeqs), .manifestPinned),
         (decide ((compactorEpoch = maxEpochIn s domain ∧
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
              m'.createdAt + tm.grace ≤ mk.taken)), .manifestNotDeleteable)]
  | .tombstoneMeta epoch key =>
    match s.mark with
    | none => firstFailure [(decide (epoch = s.lease), .staleLease), (false, .noMark)]
    | some mk =>
      firstFailure
        [(decide (epoch = s.lease), .staleLease),
         (decide (key ∉ mk.liveMeta), .metaPinned),
         (decide (∃ mo ∈ s.metaObjects, mo.id = key), .noSuchMeta),
         (decide (∀ mo ∈ s.metaObjects, mo.id = key → mo.tombstone = none), .metaAlreadyTombstoned),
         (decide (∀ mo ∈ s.metaObjects, mo.id = key → mo.born + tm.grace ≤ mk.taken), .metaTooYoung)]
  | .restoreMeta epoch key =>
    firstFailure
      [(decide (epoch = s.lease), .staleLease),
       (decide (∃ mo ∈ s.metaObjects, mo.id = key ∧ mo.tombstone.isSome = true), .metaNotTombstoned)]
  | .deleteMeta epoch key =>
    match s.mark with
    | none => firstFailure [(decide (epoch = s.lease), .staleLease), (false, .noMark)]
    | some mk =>
      firstFailure
        [(decide (epoch = s.lease), .staleLease),
         (decide (key ∉ mk.liveMeta), .metaPinned),
         (decide (∃ mo ∈ s.metaObjects, mo.id = key), .noSuchMeta),
         (decide (∀ mo ∈ s.metaObjects, mo.id = key →
            ∃ ts, mo.tombstone = some ts ∧ ts + tm.grace ≤ mk.taken), .metaNotTombstoned)]
  | .addRecall _ entry root? =>
    let tokOk : Bool :=
      match entry.target with
      | .tokenId _ _ =>
        match root? with
        | some root => Provenance.tokenRecallCoversRootBool hash authScheme root entry
        | none => false
      | _ => true
    firstFailure
      [(entry.wellFormed, .badRecall),
       (decide (entry.recalledAt = s.storeNow), .badTimestamp),
       (tokOk, .badRecall)]
  | .pruneRecall epoch _ =>
    firstFailure [(decide (epoch = s.lease), .staleLease)]
  | .createProbe _ => none
  | .deleteProbe epoch key =>
    firstFailure
      [(decide (epoch = s.lease), .staleLease),
       (decide (∀ pr ∈ s.probes, pr.1 = key → pr.2 + tm.grace ≤ s.storeNow), .probeTooYoung)]
  | .takeover => none
  | .tick _ => none

/-- **Soundness (`check_sound`):** Every step accepted by `check` satisfies
`CatalogAllowed`. -/
theorem check_sound {hash : Hash} {authScheme : Authz.Scheme} {tm : CatalogTiming}
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {fuel : Nat}
    {s : CatalogState ι α} {e : CatalogEvent ι α}
    (accepted : check hash authScheme tm packDomain g variantObjects fuel s e = none) :
    CatalogAllowed hash authScheme tm packDomain g variantObjects s e := by
  cases e with
  | writerStart domain writerId tokenId baseL1Epoch =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact ⟨accepted.1, accepted.2.1⟩
  | writerDedup domain writerId obj =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | writerAppendWal domain writerId seg newDeltaPacks contentIds variants =>
    simp only [check] at accepted
    cases hFind : s.writers.find? (fun w => w.domain == domain && w.writerId == writerId) with
    | none => rw [hFind] at accepted; cases accepted
    | some w =>
      rw [hFind] at accepted
      cases hWalk : closure? g fuel contentIds with
      | none => rw [hWalk] at accepted; cases accepted
      | some reached =>
        rw [hWalk] at accepted
        simp only [firstFailure_cons, decide_eq_true_eq, List.all_eq_true] at accepted
        obtain ⟨hTtl, hBase, hClos, hDup, hVar, hRootWf, hExp, hTok, hPacks, _⟩ := accepted
        simp only [CatalogAllowed, CatalogAllowedWith, hFind]
        refine ⟨⟨hTtl, hBase, fun o hR => hClos o ((closure?_spec hWalk o).mpr hR)⟩,
          hDup, fun v hv => (reachable_sub_iff hWalk).mp (hVar v hv),
          hRootWf, hExp, hTok, hPacks.1, hPacks.2⟩
  | writerFinish _ _ => trivial
  | readerLoad domain manifestSeq =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact ⟨accepted.1, accepted.2.1⟩
  | compact newPacks newM =>
    simp only [check] at accepted
    cases hWalk : closure? g fuel newM.objects with
    | none => rw [hWalk] at accepted; cases accepted
    | some reached =>
      rw [hWalk] at accepted
      simp only [firstFailure_cons, decide_eq_true_eq, List.all_eq_true] at accepted
      obtain ⟨hSeq, hKey, hEp, hCr, hRec, hVar, hPrev, hWalCov, hPacks, hClos, hMeta, _⟩ := accepted
      simp only [CatalogAllowed, CatalogAllowedWith]
      refine ⟨hSeq, hKey, hEp, hCr, hRec, fun v hv => (reachable_sub_iff hWalk).mp (hVar v hv),
        ?_, hWalCov, hPacks, fun o hR => hClos o ((closure?_spec hWalk o).mpr hR), hMeta⟩
      cases hFind : (acceptedManifestsIn s newM.manifest.domain).find?
          (fun m => m.manifest.seq == s.latestSeq newM.manifest.domain) with
      | none =>
        rw [hFind] at hPrev
        simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at hPrev
        exact ⟨hPrev.1.1, hPrev.1.2, hPrev.2⟩
      | some prev =>
        rw [hFind] at hPrev
        simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at hPrev
        exact ⟨hPrev.1.1, hPrev.1.2, hPrev.2⟩
  | zombieCompact newPacks zombieM =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    obtain ⟨⟨h1, h2, h3, h4⟩, hCr, hDup, hPacks, hMeta, _⟩ := accepted
    exact ⟨h1, h2, h3, h4, hCr, hDup, hPacks, hMeta⟩
  | mark epoch mk =>
    simp only [check] at accepted
    cases hWalk : closure? g fuel (listedRoots tm s) with
    | none => rw [hWalk] at accepted; cases accepted
    | some reached =>
      rw [hWalk] at accepted
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      exact ⟨accepted.1, (checkCompleteAt_iff hWalk).mp accepted.2.1⟩
  | markStart epoch =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | markEnd epoch mk =>
    simp only [check] at accepted
    cases hSt : s.markStarted with
    | none =>
      rw [hSt] at accepted
      simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    | some startedAt =>
      rw [hSt] at accepted
      cases hWalk : closure? g fuel (listedRoots tm s) with
      | none => rw [hWalk] at accepted; cases accepted
      | some reached =>
        rw [hWalk] at accepted
        simp only [firstFailure_cons, decide_eq_true_eq] at accepted
        exact ⟨accepted.1, startedAt, hSt, accepted.2.1, (checkCompleteAt_iff hWalk).mp accepted.2.2.1⟩
  | tombstonePack epoch pid =>
    simp only [check] at accepted
    cases hMk : s.mark with
    | none =>
      rw [hMk] at accepted
      simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    | some mk =>
      rw [hMk] at accepted
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      obtain ⟨hEp, hEx, hNoTomb, hOld, hDelta, hRep, _⟩ := accepted
      exact ⟨hEp, mk, hMk, hEx, fun p hp hId =>
        ⟨hNoTomb p hp hId, hOld p hp hId, forall_nonce_not_mem_iff.mpr hDelta, hRep p hp hId⟩⟩
  | restorePack epoch pid =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | deleteWal epoch domain writer seq =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact ⟨accepted.1, accepted.2.1⟩
  | quarantineWal epoch domain writer seq =>
    simp only [check] at accepted
    cases hMk : s.mark with
    | none =>
      rw [hMk] at accepted
      simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    | some mk =>
      rw [hMk] at accepted
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      exact ⟨accepted.1, mk, hMk, accepted.2.1⟩
  | deleteQuarantinedWal epoch domain writer seq =>
    simp only [check] at accepted
    cases hMk : s.mark with
    | none =>
      rw [hMk] at accepted
      simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    | some mk =>
      rw [hMk] at accepted
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      exact ⟨accepted.1, mk, hMk, accepted.2.1⟩
  | deletePack epoch pid =>
    simp only [check] at accepted
    cases hMk : s.mark with
    | none =>
      rw [hMk] at accepted
      simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    | some mk =>
      rw [hMk] at accepted
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      obtain ⟨hEp, hDelta, _, hWait, hRes, _⟩ := accepted
      exact ⟨hEp, mk, hMk, forall_nonce_not_mem_iff.mpr hDelta, fun p hp hId =>
        ⟨hWait p hp hId, hRes p hp hId⟩⟩
  | deleteManifest epoch domain compactorEpoch seq =>
    simp only [check] at accepted
    cases hMk : s.mark with
    | none =>
      rw [hMk] at accepted
      simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    | some mk =>
      rw [hMk] at accepted
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      obtain ⟨hEp, ⟨hNotEp, hNotWal⟩, hRule, _⟩ := accepted
      exact ⟨hEp, mk, hMk, hNotEp, hNotWal, hRule⟩
  | tombstoneMeta epoch key =>
    simp only [check] at accepted
    cases hMk : s.mark with
    | none =>
      rw [hMk] at accepted
      simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    | some mk =>
      rw [hMk] at accepted
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      obtain ⟨hEp, hNotLive, hEx, hNoTomb, hAged, _⟩ := accepted
      exact ⟨hEp, mk, hMk, hNotLive, hEx, fun mo hmo hid => ⟨hNoTomb mo hmo hid, hAged mo hmo hid⟩⟩
  | restoreMeta epoch key =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact ⟨accepted.1, accepted.2.1⟩
  | deleteMeta epoch key =>
    simp only [check] at accepted
    cases hMk : s.mark with
    | none =>
      rw [hMk] at accepted
      simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    | some mk =>
      rw [hMk] at accepted
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      obtain ⟨hEp, hNotLive, hEx, hAged, _⟩ := accepted
      exact ⟨hEp, mk, hMk, hNotLive, hEx, hAged⟩
  | addRecall domain? entry root? =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    obtain ⟨hWf, hAt, hTok, _⟩ := accepted
    refine ⟨hWf, hAt, ?_⟩
    cases hTgt : entry.target with
    | contentDigest _ | unsignedPayload _ => trivial
    | tokenId _ _ =>
      rw [hTgt] at hTok
      cases hR : root? with
      | none => rw [hR] at hTok; cases hTok
      | some root =>
        rw [hR] at hTok
        exact ⟨root, rfl, (Provenance.tokenRecallCoversRootBool_iff hash authScheme root entry).mp hTok⟩
  | pruneRecall epoch domain? =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | createProbe _ => trivial
  | deleteProbe epoch key =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact ⟨accepted.1, accepted.2.1⟩
  | takeover => trivial
  | tick _ => trivial

/-- **Completeness (`check_complete`):** Every allowed `CatalogEvent` is
accepted by `check`, unless a `closure?` walk ran out of fuel. -/
theorem check_complete {hash : Hash} {authScheme : Authz.Scheme} {tm : CatalogTiming}
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {fuel : Nat}
    {s : CatalogState ι α} {e : CatalogEvent ι α}
    (allowed : CatalogAllowed hash authScheme tm packDomain g variantObjects s e) :
    check hash authScheme tm packDomain g variantObjects fuel s e = none ∨
      check hash authScheme tm packDomain g variantObjects fuel s e = some .outOfFuel := by
  have empty : firstFailure [] = none := rfl
  cases e with
  | writerStart domain writerId tokenId baseL1Epoch =>
    exact .inl (by
      simp only [check, firstFailure_cons, decide_eq_true_eq]
      exact ⟨allowed.1, allowed.2, empty⟩)
  | writerDedup domain writerId obj =>
    exact .inl (by
      simp only [check, firstFailure_cons, decide_eq_true_eq]
      exact ⟨allowed, empty⟩)
  | writerAppendWal domain writerId seg newDeltaPacks contentIds variants =>
    obtain ⟨hW, hDup, hVar, hRootWf, hExp, hTok, hNd, hPacks⟩ := allowed
    simp only [check]
    cases hFind : s.writers.find? (fun w => w.domain == domain && w.writerId == writerId) with
    | none => rw [hFind] at hW; exact False.elim hW
    | some w =>
      rw [hFind] at hW
      cases hWalk : closure? g fuel contentIds with
      | none => exact .inr rfl
      | some reached =>
        refine .inl ?_
        simp only [firstFailure_cons, decide_eq_true_eq, List.all_eq_true]
        exact ⟨hW.1, hW.2.1, fun o ho => hW.2.2 o ((closure?_spec hWalk o).mp ho),
          hDup, fun v hv => (reachable_sub_iff hWalk).mpr (hVar v hv),
          hRootWf, hExp, hTok, ⟨hNd, hPacks⟩, empty⟩
  | writerFinish _ _ => exact .inl rfl
  | readerLoad domain manifestSeq =>
    exact .inl (by
      simp only [check, firstFailure_cons, decide_eq_true_eq]
      exact ⟨allowed.1, allowed.2, empty⟩)
  | compact newPacks newM =>
    obtain ⟨hSeq, hKey, hEp, hCr, hRec, hVar, hPrev, hWalCov, hPacks, hClos, hMeta⟩ := allowed
    simp only [check]
    cases hWalk : closure? g fuel newM.objects with
    | none => exact .inr rfl
    | some reached =>
      refine .inl ?_
      simp only [firstFailure_cons, decide_eq_true_eq, List.all_eq_true]
      refine ⟨hSeq, hKey, hEp, hCr, hRec, fun v hv => (reachable_sub_iff hWalk).mpr (hVar v hv),
        ?_, hWalCov, hPacks, fun o ho => hClos o ((closure?_spec hWalk o).mp ho), hMeta, empty⟩
      cases hFind : (acceptedManifestsIn s newM.manifest.domain).find?
          (fun m => m.manifest.seq == s.latestSeq newM.manifest.domain) with
      | none =>
        rw [hFind] at hPrev
        simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true]
        exact ⟨⟨hPrev.1, hPrev.2.1⟩, hPrev.2.2⟩
      | some prev =>
        rw [hFind] at hPrev
        simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true]
        exact ⟨⟨hPrev.1, hPrev.2.1⟩, hPrev.2.2⟩
  | zombieCompact newPacks zombieM =>
    obtain ⟨h1, h2, h3, h4, hCr, hDup, hPacks, hMeta⟩ := allowed
    exact .inl (by
      simp only [check, firstFailure_cons, decide_eq_true_eq]
      exact ⟨⟨h1, h2, h3, h4⟩, hCr, hDup, hPacks, hMeta, empty⟩)
  | mark epoch mk =>
    simp only [check]
    cases hWalk : closure? g fuel (listedRoots tm s) with
    | none => exact .inr rfl
    | some reached =>
      refine .inl ?_
      simp only [firstFailure_cons, decide_eq_true_eq]
      exact ⟨allowed.1, (checkCompleteAt_iff hWalk).mpr allowed.2, empty⟩
  | markStart epoch =>
    exact .inl (by
      simp only [check, firstFailure_cons, decide_eq_true_eq]
      exact ⟨allowed, empty⟩)
  | markEnd epoch mk =>
    obtain ⟨hEp, startedAt, hSt, hBudget, hComp⟩ := allowed
    simp only [check, hSt]
    cases hWalk : closure? g fuel (listedRoots tm s) with
    | none => exact .inr rfl
    | some reached =>
      refine .inl ?_
      simp only [firstFailure_cons, decide_eq_true_eq]
      exact ⟨hEp, hBudget, (checkCompleteAt_iff hWalk).mpr hComp, empty⟩
  | tombstonePack epoch pid =>
    obtain ⟨hEp, mk, hMk, hEx, hCond⟩ := allowed
    refine .inl ?_
    simp only [check, hMk, firstFailure_cons, decide_eq_true_eq]
    obtain ⟨p₀, hp₀, hp₀Id⟩ := hEx
    exact ⟨hEp, ⟨p₀, hp₀, hp₀Id⟩,
      fun p hp hId => (hCond p hp hId).1,
      fun p hp hId => (hCond p hp hId).2.1,
      forall_nonce_not_mem_iff.mp (hCond p₀ hp₀ hp₀Id).2.2.1,
      fun p hp hId => (hCond p hp hId).2.2.2, empty⟩
  | restorePack epoch pid =>
    exact .inl (by
      simp only [check, firstFailure_cons, decide_eq_true_eq]
      exact ⟨allowed, empty⟩)
  | deleteWal epoch domain writer seq =>
    exact .inl (by
      simp only [check, firstFailure_cons, decide_eq_true_eq]
      exact ⟨allowed.1, allowed.2, empty⟩)
  | quarantineWal epoch domain writer seq =>
    obtain ⟨hEp, mk, hMk, hW⟩ := allowed
    exact .inl (by
      simp only [check, hMk, firstFailure_cons, decide_eq_true_eq]
      exact ⟨hEp, hW, empty⟩)
  | deleteQuarantinedWal epoch domain writer seq =>
    obtain ⟨hEp, mk, hMk, hW⟩ := allowed
    exact .inl (by
      simp only [check, hMk, firstFailure_cons, decide_eq_true_eq]
      exact ⟨hEp, hW, empty⟩)
  | deletePack epoch pid =>
    obtain ⟨hEp, mk, hMk, hDelta, hCond⟩ := allowed
    refine .inl ?_
    simp only [check, hMk, firstFailure_cons, decide_eq_true_eq]
    refine ⟨hEp, forall_nonce_not_mem_iff.mp hDelta, fun p hp hId => ?_,
      fun p hp hId => (hCond p hp hId).1,
      fun p hp hId => (hCond p hp hId).2, empty⟩
    obtain ⟨t, ht, _⟩ := (hCond p hp hId).1
    simp [ht]
  | deleteManifest epoch domain compactorEpoch seq =>
    obtain ⟨hEp, mk, hMk, hNotEp, hNotWal, hRule⟩ := allowed
    refine .inl ?_
    simp only [check, hMk, firstFailure_cons, decide_eq_true_eq]
    exact ⟨hEp, ⟨hNotEp, hNotWal⟩, hRule, empty⟩
  | tombstoneMeta epoch key =>
    obtain ⟨hEp, mk, hMk, hNotLive, hEx, hCond⟩ := allowed
    refine .inl ?_
    simp only [check, hMk, firstFailure_cons, decide_eq_true_eq]
    exact ⟨hEp, hNotLive, hEx,
      fun mo hmo hid => (hCond mo hmo hid).1,
      fun mo hmo hid => (hCond mo hmo hid).2, empty⟩
  | restoreMeta epoch key =>
    obtain ⟨hEp, hTomb⟩ := allowed
    refine .inl ?_
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    exact ⟨hEp, hTomb, empty⟩
  | deleteMeta epoch key =>
    obtain ⟨hEp, mk, hMk, hNotLive, hEx, hAged⟩ := allowed
    refine .inl ?_
    simp only [check, hMk, firstFailure_cons, decide_eq_true_eq]
    exact ⟨hEp, hNotLive, hEx, hAged, empty⟩
  | addRecall domain? entry root? =>
    obtain ⟨hWf, hAt, hTok⟩ := allowed
    refine .inl ?_
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    refine ⟨hWf, hAt, ?_, empty⟩
    cases hTgt : entry.target with
    | contentDigest _ | unsignedPayload _ => rfl
    | tokenId _ _ =>
      rw [hTgt] at hTok
      obtain ⟨root, hR, hCov⟩ := hTok
      rw [hR]
      exact (Provenance.tokenRecallCoversRootBool_iff hash authScheme root entry).mpr hCov
  | pruneRecall epoch domain? =>
    exact .inl (by
      simp only [check, firstFailure_cons, decide_eq_true_eq]
      exact ⟨allowed, empty⟩)
  | createProbe _ => exact .inl rfl
  | deleteProbe epoch key =>
    exact .inl (by
      simp only [check, firstFailure_cons, decide_eq_true_eq]
      exact ⟨allowed.1, allowed.2, empty⟩)
  | takeover => exact .inl rfl
  | tick _ => exact .inl rfl

/-- **Exactness (`check_exact`):** Any refusal other than `outOfFuel` proves
`¬ CatalogAllowed`. -/
theorem check_exact {hash : Hash} {authScheme : Authz.Scheme} {tm : CatalogTiming}
    {packDomain : ι → Domains.Domain} {g : Graph α}
    {variantObjects : Provenance.Variant → List α} {fuel : Nat}
    {s : CatalogState ι α} {e : CatalogEvent ι α} {why : Refusal}
    (refused : check hash authScheme tm packDomain g variantObjects fuel s e = some why)
    (enough : why ≠ .outOfFuel) :
    ¬ CatalogAllowed hash authScheme tm packDomain g variantObjects s e := by
  intro allowed
  rcases check_complete (fuel := fuel) allowed with accepted | fuelOut
  · rw [refused] at accepted; cases accepted
  · rw [refused] at fuelOut; exact enough (Option.some.inj fuelOut)

/-! ## Executable Replay -/

/-- One input step of a collector replay: either an explicit `CatalogEvent` or
`markAll` (asking the model to compute the minimal complete mark at `s.storeNow`). -/
inductive Input (ι α : Type) where
  | event (e : CatalogEvent ι α)
  | markAll (epoch : Nat)

/-- Evaluates one replay input against `s`, returning `(verdict, nextState)`. -/
def stepOne (hash : Hash) (authScheme : Authz.Scheme) (tm : CatalogTiming)
    (packDomain : ι → Domains.Domain) (g : Graph α)
    (variantObjects : Provenance.Variant → List α) (fuel : Nat)
    (s : CatalogState ι α) : Input ι α → Option Refusal × CatalogState ι α
  | .event e =>
    match check hash authScheme tm packDomain g variantObjects fuel s e with
    | none => (none, catalogApply tm s e)
    | some why => (some why, s)
  | .markAll epoch =>
    match computeMark tm g fuel s s.storeNow with
    | none => (some .outOfFuel, s)
    | some mk =>
      match check hash authScheme tm packDomain g variantObjects fuel s (.mark epoch mk) with
      | none => (none, catalogApply tm s (.mark epoch mk))
      | some why => (some why, s)

/-- Replays a sequence of `Input`s, recording each verdict and advancing state
only on accepted steps. -/
def replay (hash : Hash) (authScheme : Authz.Scheme) (tm : CatalogTiming)
    (packDomain : ι → Domains.Domain) (g : Graph α)
    (variantObjects : Provenance.Variant → List α) (fuel : Nat)
    (s : CatalogState ι α) : List (Input ι α) → List (Option Refusal) × CatalogState ι α
  | [] => ([], s)
  | item :: rest =>
    let (verdict, s') := stepOne hash authScheme tm packDomain g variantObjects fuel s item
    let (verdicts, final) := replay hash authScheme tm packDomain g variantObjects fuel s' rest
    (verdict :: verdicts, final)

private theorem star_trans {σ : Type} {step : σ → σ → Prop} {a b c : σ}
    (h1 : Star step a b) (h2 : Star step b c) : Star step a c := by
  induction h2 with
  | refl => exact h1
  | tail _ hs ih => exact Star.tail ih hs

/-- Every `stepOne` takes zero or one allowed `CatalogStep` transitions. -/
theorem stepOne_reaches (hash : Hash) (authScheme : Authz.Scheme) (tm : CatalogTiming)
    (packDomain : ι → Domains.Domain) (g : Graph α)
    (variantObjects : Provenance.Variant → List α) (fuel : Nat)
    (s : CatalogState ι α) (item : Input ι α) :
    Star (CatalogStep hash authScheme tm packDomain g variantObjects) s
      (stepOne hash authScheme tm packDomain g variantObjects fuel s item).2 := by
  cases item with
  | event e =>
    dsimp only [stepOne]
    cases h : check hash authScheme tm packDomain g variantObjects fuel s e with
    | none => exact Star.tail (Star.refl s) ⟨e, check_sound h, rfl⟩
    | some _ => exact Star.refl s
  | markAll epoch =>
    dsimp only [stepOne]
    cases hC : computeMark tm g fuel s s.storeNow with
    | none => exact Star.refl s
    | some mk =>
      dsimp only
      cases h : check hash authScheme tm packDomain g variantObjects fuel s (.mark epoch mk) with
      | none => exact Star.tail (Star.refl s) ⟨.mark epoch mk, check_sound h, rfl⟩
      | some _ => exact Star.refl s

/-- **Replay Soundness (`replay_reaches`):** Every state produced by `replay`
is reachable via `Star (CatalogStep ...)`, so `CatalogInv.reach` and
`unified_catalog_gc_safe` hold of it! -/
theorem replay_reaches (hash : Hash) (authScheme : Authz.Scheme) (tm : CatalogTiming)
    (packDomain : ι → Domains.Domain) (g : Graph α)
    (variantObjects : Provenance.Variant → List α) (fuel : Nat)
    (steps : List (Input ι α)) (s : CatalogState ι α) :
    Star (CatalogStep hash authScheme tm packDomain g variantObjects) s
      (replay hash authScheme tm packDomain g variantObjects fuel s steps).2 := by
  induction steps generalizing s with
  | nil => exact Star.refl s
  | cons item rest ih =>
    exact star_trans
      (stepOne_reaches hash authScheme tm packDomain g variantObjects fuel s item)
      (ih (stepOne hash authScheme tm packDomain g variantObjects fuel s item).2)

/-- Resolvable objects across all packs in `s.packs` (regardless of domain). -/
def resolvableSet (packs : List (Pack ι α)) : List α :=
  (packs.filter fun p => p.tombstone.isNone).flatMap Pack.members

end Decide

end Terrane.Collect.Check
