import Terrane.Provenance.Recall

/-!
# End-to-End Authenticated Label Router

`select` and `authorizedSelect` connect all underlying layers end-to-end:

1. **Authorization + `Caveat.provenance` (`Authz.authorize` + `selectorAdmittedByToken`):**
   Every catalog read verifies the reader's token chain, possession signature,
   domain read grant, and EVERY `Caveat.provenance` restriction on every tier
   of `Selector`.
2. **Freshness Downgrade Prevention & Authenticated Snapshot (`freshnessPolicyAllowed` + `checkFreshness`):**
   * `RouterEnv.minFreshness : Option Nat` enforces a reader-policy freshness
     floor (when `some maxAllowed`, forbids `.monotonic` and any `.strict age`
     with `maxAllowed < age`, `freshness_downgrade_blocked`).
   * `checkFreshness` enforces CBOR well-formedness, authenticated `Snapshot`
     signatures under `snapshotKeys`, orthogonal `localFloorSeq ≤ snap.manifestSeq`,
     and short-TTL `Timestamp` validation under `.strict maxAge`.
3. **Full End-to-End Validation (`authorizedSelect`):**
   Validates `manifest.wellFormed`, `manifest.domain = env.domain`,
   `snap.domain = env.domain`, `snap.manifestSeq = manifest.seq`,
   `snap.catalogRoot = manifest.treeRoot`, `snap.recallRoot = manifest.recallRoot`,
   `snap.manifestHash = Multimap.manifestHash manifest`,
   `l1Root l1 = manifest.treeRoot`, and `Multimap.isCanonical l1`; pulls and
   validates every writer's L0 WAL chain via `Wal.pullValidSegments` +
   `Wal.scanWriterChain` (failing closed on `.gapDetected` so the caller reloads
   L1, quarantining `.corruptChain`); overlays via `Multimap.overlayAttributed`;
   and derives all three trust scopes canonically via `variantOfRecord`
   (including optional `closureOf` digest binding).
4. **Mandatory Deny-Overrides & Split Per-Tier Fallback Barriers:**
   * Recalled/revoked variants are excluded BEFORE positive tier matching
     (`deny_overrides_all_positive`).
   * `sortTiersDesc` sorts tiers stably descending by `priority`
     (`sortTiersDesc_sorted`, `sortTiersDesc_stable_pair`).
   * Each `Tier` carries **separate** fail-closed barriers
     `allowFallbackOnMiss : Bool := false` and
     `allowFallbackOnRecall : Bool := false` (`tier_barrier_blocks_miss_fallback`,
     `tier_barrier_blocks_recall_fallback`), so permitting fallback on a cache
     miss NEVER accidentally permits falling back to lower-trust tiers after a
     security recall!
5. **Total Deterministic Selection (`select_deterministic`):**
   Within the winning tier, selects by newest `attestedAt` then lexicographically
   smallest `variantId` — independent of underlying list order.
-/

namespace Terrane.Provenance

open Terrane.Domains (Domain)

/-- One permitted trust tier in a reader's `Selector`: a variant matches iff it
carries EVERY required scoped label in `requiredLabels` (plus `requiredLocal`).
Higher `priority` numbers are evaluated first; equal priorities preserve input
order. Fallback on cache miss and fallback after recall are controlled by
SEPARATE explicit barriers, both defaulting to `false` (fail closed!). -/
structure Tier where
  name : Bytes
  requiredLabels : List ScopedLabel
  priority : Nat
  /-- Explicit permission to fall back to subsequent lower-priority tiers when
  this tier has ZERO matching variants (pure miss). Default `false`. -/
  allowFallbackOnMiss : Bool := false
  /-- Explicit permission to fall back to subsequent lower-priority tiers when
  this tier had matching variants that were ALL recalled/revoked. Default `false`. -/
  allowFallbackOnRecall : Bool := false
  deriving DecidableEq, Repr

/-- Reader selection policy over the labeled multimap. -/
structure Selector where
  /-- Explicit ordered list of permitted trust tiers. -/
  tiers : List Tier
  /-- Reader-local required labels that must hold across every tier. -/
  requiredLocal : List ScopedLabel
  /-- Snapshot freshness mode (`strict maxAge` or `monotonic`). -/
  freshness : FreshnessMode
  /-- Orthogonal rollback floor enforced in BOTH `strict` and `monotonic` modes. -/
  localFloorSeq : Nat
  deriving DecidableEq, Repr

/-- Evaluation environment for the label router. -/
structure RouterEnv where
  /-- 16-byte store identity from `STORE`, blocking cross-store replay. -/
  catalogId : Bytes
  domain : Domain
  sigScheme : Format.Commit.Scheme
  authScheme : Authz.Scheme
  issuers : List Authz.Key
  snapshotKeys : List Bytes
  tsKeys : List Bytes
  now : Nat
  /-- Optional reader-policy freshness ceiling: when `some maxAllowed`,
  forbids `.monotonic` and any `.strict age` with `maxAllowed < age`. -/
  minFreshness : Option Nat := none

/-- Whether `mode` satisfies the environment's minimum freshness requirement. -/
def freshnessPolicyAllowed (minFreshness : Option Nat) (mode : FreshnessMode) : Bool :=
  match minFreshness, mode with
  | none, _ => true
  | some _, .monotonic => false
  | some maxAllowed, .strict age => decide (age ≤ maxAllowed)

/-- Whether `v` satisfies every label required by `tier` and `requiredLocal`. -/
def Variant.satisfiesTier (requiredLocal : List ScopedLabel) (tier : Tier) (v : Variant) : Bool :=
  (tier.requiredLabels.all fun l => decide (l ∈ v.labels)) &&
    (requiredLocal.all fun l => decide (l ∈ v.labels))

/-- Deterministic total preference order between two admitted variants in the
same tier: prefers strictly newer `attestedAt`, breaking ties by smaller
lexicographic `variantId.bytes`. -/
def variantBetter (a b : Variant) : Bool :=
  decide (b.attestedAt < a.attestedAt) ||
    (decide (a.attestedAt = b.attestedAt) && decide (a.variantId.bytes < b.variantId.bytes))

/-- Picks the single best variant from a non-empty list according to
`variantBetter`. -/
def pickBestVariant : List Variant → Option Variant
  | [] => none
  | v :: vs =>
    some (vs.foldl (fun best cand => if variantBetter cand best then cand else best) v)

/-- Stable descending insertion sort by `Tier.priority`: placing `t` BEFORE `hd`
whenever `hd.priority ≤ t.priority` guarantees that when processing `a :: b :: ...`
from right to left, an earlier element `a` with `a.priority = b.priority` stays
strictly ahead of `b`! -/
def insertTierDesc (t : Tier) : List Tier → List Tier
  | [] => [t]
  | hd :: tl =>
    if hd.priority ≤ t.priority then t :: hd :: tl
    else hd :: insertTierDesc t tl

/-- Tiers ordered stably descending by `priority`. -/
def sortTiersDesc : List Tier → List Tier
  | [] => []
  | hd :: tl => insertTierDesc hd (sortTiersDesc tl)

/-- Stability proof on equal priorities: `sortTiersDesc [a, b] = [a, b]` when
`a.priority = b.priority`. -/
theorem sortTiersDesc_stable_pair (a b : Tier) (samePrio : a.priority = b.priority) :
    sortTiersDesc [a, b] = [a, b] := by
  simp [sortTiersDesc, insertTierDesc, samePrio]

private theorem mem_insertTierDesc {x t : Tier} {xs : List Tier} :
    x ∈ insertTierDesc t xs ↔ x = t ∨ x ∈ xs := by
  induction xs with
  | nil => simp [insertTierDesc]
  | cons hd tl ih =>
    unfold insertTierDesc
    split
    · simp [List.mem_cons]
    · simp only [List.mem_cons, ih]; constructor
      · rintro (rfl | rfl | h)
        · exact .inr (.inl rfl)
        · exact .inl rfl
        · exact .inr (.inr h)
      · rintro (rfl | rfl | h)
        · exact .inr (.inl rfl)
        · exact .inl rfl
        · exact .inr (.inr h)

/-- `sortTiersDesc` preserves exact tier membership. -/
theorem mem_sortTiersDesc {x : Tier} {ts : List Tier} :
    x ∈ sortTiersDesc ts ↔ x ∈ ts := by
  induction ts with
  | nil => simp [sortTiersDesc]
  | cons hd tl ih => simp [sortTiersDesc, mem_insertTierDesc, ih]

private theorem insertTierDesc_sorted {t : Tier} {xs : List Tier}
    (sorted : xs.Pairwise (fun a b => b.priority ≤ a.priority)) :
    (insertTierDesc t xs).Pairwise (fun a b => b.priority ≤ a.priority) := by
  induction xs with
  | nil => simp [insertTierDesc]
  | cons hd tl ih =>
    have ⟨hHdTl, hTl⟩ := List.pairwise_cons.mp sorted
    unfold insertTierDesc
    split
    · rename_i hLe
      refine List.pairwise_cons.mpr ⟨?_, sorted⟩
      intro y hy
      rcases List.mem_cons.mp hy with rfl | hInTl
      · exact hLe
      · exact Nat.le_trans (hHdTl y hInTl) hLe
    · rename_i hNotLe
      refine List.pairwise_cons.mpr ⟨?_, ih hTl⟩
      intro y hy
      rcases mem_insertTierDesc.mp hy with rfl | hInTl
      · omega
      · exact hHdTl y hInTl

/-- `sortTiersDesc` produces tiers sorted in descending `priority` order. -/
theorem sortTiersDesc_sorted (ts : List Tier) :
    (sortTiersDesc ts).Pairwise (fun a b => b.priority ≤ a.priority) := by
  induction ts with
  | nil => exact List.Pairwise.nil
  | cons hd tl ih => exact insertTierDesc_sorted ih

/-- Outcome of evaluating one provenance tier during tiered resolution. -/
inductive TierOutcome (α : Type) where
  /-- A live, non-recalled, non-suppressed winner was selected in this tier. -/
  | selected (val : α)
  /-- The tier blocked lower-tier fallback unconditionally (e.g. an active
  non-recalled tombstone, explicit delete, or live-unpinned sibling). -/
  | blocked
  /-- No live winner survived, and at least one tier-matching variant was recalled;
  lower-tier fallback is governed by `tier.allowFallbackOnRecall`. -/
  | recalled
  /-- No tier-matching variant survived (and none was recalled); lower-tier
  fallback is governed by `tier.allowFallbackOnMiss`. -/
  | missed
  deriving DecidableEq, Repr

/-- Classifies an empty tier (no surviving live winner) according to the
canonical precedence: `blocked` overrides `recalled`, which overrides `missed`. -/
def classifyEmptyTier {α : Type} (blocked recalled : Bool) : TierOutcome α :=
  if blocked then .blocked
  else if recalled then .recalled
  else .missed

/-- `classifyEmptyTier` never produces `.selected`. -/
theorem classifyEmptyTier_ne_selected {α : Type} (blocked recalled : Bool) (a : α) :
    classifyEmptyTier blocked recalled ≠ .selected a := by
  unfold classifyEmptyTier
  split
  · intro h; cases h
  · split <;> intro h <;> cases h

/-- Active (non-recalled) `EntryKind.tombstone` variants matching `tier` under
`requiredLocal`, used uniformly across all tiered provenance callers. -/
def activeTierTombstones (requiredLocal : List ScopedLabel) (recalls : RecallSet)
    (tier : Tier) (allKeyVariants : List Variant) : List Variant :=
  (allKeyVariants.filter (Variant.satisfiesTier requiredLocal tier)).filter fun v =>
    v.kind == .tombstone && !isRecalled recalls v

/-- Generic tiered provenance selection combinator shared by `Provenance.Router`,
`Refs`, `Nix.Catalog`, `Cache.Reapi`, and `Jobs`. Evaluates tiers strictly in
list order, halting on `.selected` or `.blocked`, and gating fallback on
`tier.allowFallbackOnRecall` / `tier.allowFallbackOnMiss` respectively. -/
def selectTiered {α : Type} (evalTier : Tier → TierOutcome α) : List Tier → Option α
  | [] => none
  | tier :: rest =>
    match evalTier tier with
    | .selected a => some a
    | .blocked    => none
    | .recalled   => if tier.allowFallbackOnRecall then selectTiered evalTier rest else none
    | .missed     => if tier.allowFallbackOnMiss   then selectTiered evalTier rest else none

/-- Any value returned by `selectTiered` was `.selected` by some tier in `tiers`. -/
theorem selectTiered_some {α : Type} {evalTier : Tier → TierOutcome α}
    {tiers : List Tier} {a : α}
    (h : selectTiered evalTier tiers = some a) :
    ∃ tier ∈ tiers, evalTier tier = .selected a := by
  induction tiers with
  | nil => cases h
  | cons tier rest ih =>
    unfold selectTiered at h
    cases hEval : evalTier tier with
    | selected val =>
      simp only [hEval, Option.some.injEq] at h
      subst h
      exact ⟨tier, List.mem_cons_self, hEval⟩
    | blocked =>
      simp only [hEval] at h
      cases h
    | recalled =>
      simp only [hEval] at h
      split at h
      · obtain ⟨t, ht, hSel⟩ := ih h
        exact ⟨t, List.mem_cons_of_mem _ ht, hSel⟩
      · cases h
    | missed =>
      simp only [hEval] at h
      split at h
      · obtain ⟨t, ht, hSel⟩ := ih h
        exact ⟨t, List.mem_cons_of_mem _ ht, hSel⟩
      · cases h

/-- If the highest-priority tier selects `a`, `selectTiered` returns `some a`. -/
theorem selectTiered_selected {α : Type} {evalTier : Tier → TierOutcome α}
    {tier : Tier} {rest : List Tier} {a : α}
    (h : evalTier tier = .selected a) :
    selectTiered evalTier (tier :: rest) = some a := by
  simp [selectTiered, h]

/-- If the highest-priority tier returns `.blocked`, `selectTiered` returns `none`
and never falls back to `rest`. -/
theorem selectTiered_blocked {α : Type} {evalTier : Tier → TierOutcome α}
    {tier : Tier} {rest : List Tier}
    (h : evalTier tier = .blocked) :
    selectTiered evalTier (tier :: rest) = none := by
  simp [selectTiered, h]

/-- An empty tier classified with `blocked = true` (e.g. active tier tombstone)
always blocks lower-tier fallback regardless of `allowFallbackOnMiss` or
`allowFallbackOnRecall`. -/
theorem selectTiered_tombstone_blocks_fallback {α : Type} {evalTier : Tier → TierOutcome α}
    {tier : Tier} {rest : List Tier} {blocked recalled : Bool}
    (hEmpty : evalTier tier = classifyEmptyTier blocked recalled)
    (hBlocked : blocked = true) :
    selectTiered evalTier (tier :: rest) = none := by
  simp [selectTiered, hEmpty, classifyEmptyTier, hBlocked]

/-- When a tier returns `.recalled` with `allowFallbackOnRecall = false`,
`selectTiered` fails closed (`none`) without consulting `rest`. -/
theorem selectTiered_respects_recall_barrier {α : Type} {evalTier : Tier → TierOutcome α}
    {tier : Tier} {rest : List Tier}
    (hRec : evalTier tier = .recalled)
    (hNoFb : tier.allowFallbackOnRecall = false) :
    selectTiered evalTier (tier :: rest) = none := by
  simp [selectTiered, hRec, hNoFb]

/-- When a tier returns `.missed` with `allowFallbackOnMiss = false`,
`selectTiered` fails closed (`none`) without consulting `rest`. -/
theorem selectTiered_respects_miss_barrier {α : Type} {evalTier : Tier → TierOutcome α}
    {tier : Tier} {rest : List Tier}
    (hMiss : evalTier tier = .missed)
    (hNoFb : tier.allowFallbackOnMiss = false) :
    selectTiered evalTier (tier :: rest) = none := by
  simp [selectTiered, hMiss, hNoFb]

/-- Extensionality / order-independence: if two tier evaluators agree on every
tier in `tiers`, `selectTiered` returns the exact same result. -/
theorem selectTiered_order_independent {α : Type} {eval₁ eval₂ : Tier → TierOutcome α}
    {tiers : List Tier}
    (hEq : ∀ t ∈ tiers, eval₁ t = eval₂ t) :
    selectTiered eval₁ tiers = selectTiered eval₂ tiers := by
  induction tiers with
  | nil => rfl
  | cons tier rest ih =>
    simp only [selectTiered, hEq tier List.mem_cons_self]
    cases eval₂ tier with
    | selected _ | blocked => rfl
    | recalled =>
      dsimp only
      split
      · exact ih fun t ht => hEq t (List.mem_cons_of_mem _ ht)
      · rfl
    | missed =>
      dsimp only
      split
      · exact ih fun t ht => hEq t (List.mem_cons_of_mem _ ht)
      · rfl

/-- Evaluates permitted tiers in descending priority order via `selectTiered`,
applying separate fail-closed barriers for pure misses (`allowFallbackOnMiss`)
versus recall evictions (`allowFallbackOnRecall`), and treating winning
`.tombstone` variants as explicit deletions (`.blocked`) that never leak as
`200 OK` and never silently fall back to lower-trust tiers. -/
def selectFromTiers (requiredLocal : List ScopedLabel) (recalls : RecallSet)
    (keyVariants : List Variant) (orderedTiers : List Tier) : Option Variant :=
  selectTiered (fun tier =>
    let tierAll := keyVariants.filter (Variant.satisfiesTier requiredLocal tier)
    let tierAdmitted := tierAll.filter fun v => !isRecalled recalls v
    match pickBestVariant tierAdmitted with
    | some win =>
      match win.kind with
      | .live => .selected win
      | .tombstone => .blocked
    | none =>
      classifyEmptyTier false (!tierAll.isEmpty)) orderedTiers

/-- Effective recall set enforced on catalog reads: compacted snapshot recalls
plus any uncompacted domain/global recalls (`extraRecalls`). -/
def effectiveRecalls (snap : Snapshot) (extraRecalls : RecallSet := ⟨[]⟩) : RecallSet :=
  ⟨snap.recalls.entries ++ extraRecalls.entries⟩

/-- `isRecalled` distributes over `effectiveRecalls`. -/
theorem isRecalled_effectiveRecalls_iff (snap : Snapshot) (extraRecalls : RecallSet) (v : Variant) :
    isRecalled (effectiveRecalls snap extraRecalls) v =
      (isRecalled snap.recalls v || isRecalled extraRecalls v) := by
  simp [effectiveRecalls, isRecalled, List.any_append]

/-- Being non-recalled under `effectiveRecalls` means non-recalled under both
`snap.recalls` and `extraRecalls`. -/
theorem isRecalled_effectiveRecalls_false {snap : Snapshot} {extraRecalls : RecallSet}
    {v : Variant} (h : isRecalled (effectiveRecalls snap extraRecalls) v = false) :
    isRecalled snap.recalls v = false ∧ isRecalled extraRecalls v = false := by
  rw [isRecalled_effectiveRecalls_iff, Bool.or_eq_false_iff] at h
  exact h

/-- Core deterministic authenticated label router over derived `Variant`s,
enforcing both compacted `snap.recalls` and live uncompacted `extraRecalls`. -/
def select (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (variants : List Variant) (sel : Selector) (ns key : Bytes)
    (extraRecalls : RecallSet := ⟨[]⟩) : Option Variant :=
  if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    none
  else if !checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
      sel.freshness sel.localFloorSeq env.now snap ts then
    none
  else
    selectFromTiers sel.requiredLocal (effectiveRecalls snap extraRecalls)
      (variants.filter fun v => v.ns == ns && v.key == key)
      (sortTiersDesc sel.tiers)

/-! ## Bridging `Multimap.Record` + `Wal.scanWriterChain` + `Authz` End-to-End -/

/-- Canonical ref path for catalog reads in namespace `ns` (`["catalog", ns]`,
mirroring `Authz.walRefPath`). Using `some (catalogRefPath ns)` rather than
`ref = none` prevents narrow ref-scoped tokens (e.g. `heads/pr/42`) from
escalating to read an entire domain's catalog! -/
def catalogRefPath (ns : Bytes) : Path :=
  [Ident.ascii "catalog", ns]

/-- Materializes a `Variant` directly from a `Multimap.Record`, deriving ALL
three trust scopes canonically:
- `origin.*` from `r.val.originClaims` (populated exclusively from issuer-signed
  root token claims via `Multimap.recordOfAttributed`),
- `endorsed.*` from `deriveEndorsedLabels` over
  `DigestTarget ⟨env.catalogId, env.domain, ns, key, contentId, closureOf r⟩`,
- `local.*` from per-record reader policy `localLabels r`.
Never trusts raw caller-supplied `Variant.labels`! -/
def variantOfRecord (env : RouterEnv) (policies : List QuorumPolicy)
    (localLabels : Multimap.Record → List (Bytes × Bytes)) (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest)
    (r : Multimap.Record) : Variant :=
  let originLabs := r.val.originClaims.map fun kv => ScopedLabel.mk .origin kv.1 kv.2
  let target : DigestTarget :=
    ⟨env.catalogId, env.domain, r.rkey.ns, r.rkey.key, r.val.contentId, closureOf r⟩
  let endorsedLabs := deriveEndorsedLabels env.sigScheme env.now policies target endorsements
  let localLabs := (localLabels r).map fun kv => ScopedLabel.mk .localPolicy kv.1 kv.2
  { ns := r.rkey.ns
    key := r.rkey.key
    variantId := r.rkey.variantId
    contentId := r.val.contentId
    unsignedPayloadHash := r.val.unsignedPayloadHash
    writerTokenId := r.val.writerTokenId
    rawSignature := []
    labels := originLabs ++ endorsedLabs ++ localLabs
    attestedAt := r.val.attestedAt
    metadata := r.val.metadata
    kind := r.val.kind }

/-- Returns `true` iff every writer identifier in `pulledByWriter` appears at most
once, preventing split-entry equivocation bypasses across duplicate writer
entries (`[(w, [seg1A]), (w, [seg1B])]`). -/
def writersDistinct : List (Bytes × List Wal.ListedWalObject) → Bool
  | [] => true
  | (w, _) :: rest => !(rest.any fun p => p.1 == w) && writersDistinct rest

theorem writersDistinct_iff_nodup :
    ∀ (xs : List (Bytes × List Wal.ListedWalObject)),
      writersDistinct xs = true ↔ (xs.map Prod.fst).Nodup
  | [] => by simp [writersDistinct]
  | (w, segs) :: rest => by
    simp only [writersDistinct, List.map_cons, List.nodup_cons, Bool.and_eq_true,
      Bool.not_eq_true', List.any_eq_false, beq_iff_eq, List.mem_map, writersDistinct_iff_nodup rest]
    constructor
    · rintro ⟨hNo, hRest⟩
      refine ⟨?_, hRest⟩
      rintro ⟨p, hpMem, hpEq⟩
      exact hNo p hpMem hpEq
    · rintro ⟨hNotMem, hRest⟩
      refine ⟨fun p hpMem hEq => hNotMem ⟨p, hpMem, hEq⟩, hRest⟩

private def collectValidatedWalEntriesWithQuarantineGo (sigScheme : Format.Commit.Scheme)
    (authScheme : Authz.Scheme) (issuers : List Authz.Key) (budget : Wal.Budget)
    (expectedCatalogId : Bytes) (domain : Domain)
    (manifest : Multimap.Manifest) (reloadedAfterGap : Bool) :
    List (Bytes × List Wal.ListedWalObject) → Option (List Wal.AttributedEntry × List Bytes)
  | [] => some ([], [])
  | (writer, rawObjs) :: rest =>
    let slots :=
      Wal.pullWriterSlots sigScheme authScheme issuers budget expectedCatalogId domain writer
        rawObjs
    match Wal.scanWriterSlots writer (manifest.watermarkOf writer) slots with
    | .gapDetected _ _ =>
      if reloadedAfterGap then
        -- Persistent gap after L1 reload: quarantine ONLY this writer and record
        -- it in the returned quarantine list for caller observability/metrics!
        match collectValidatedWalEntriesWithQuarantineGo sigScheme authScheme issuers budget
            expectedCatalogId domain manifest reloadedAfterGap rest with
        | none => none
        | some (entries, qs) => some (entries, writer :: qs)
      else
        -- First-pass transient gap: fail closed once so the caller reloads L1.
        none
    | .corruptChain _ _ _ =>
      match collectValidatedWalEntriesWithQuarantineGo sigScheme authScheme issuers budget
          expectedCatalogId domain manifest reloadedAfterGap rest with
      | none => none
      | some (entries, qs) => some (entries, writer :: qs)
    | .ok entries _ =>
      match collectValidatedWalEntriesWithQuarantineGo sigScheme authScheme issuers budget
          expectedCatalogId domain manifest reloadedAfterGap rest with
      | none => none
      | some (more, qs) => some (entries ++ more, qs)

/-- Pulls, validates, and scans per-writer L0 WAL slots above `manifest`'s
watermarks, returning BOTH the verified `AttributedEntry` list AND the explicit
`quarantined : List Bytes` writer list for caller observability/metrics:
- Fails closed (`none`) if `pulledByWriter` contains duplicate writer keys
  (`!writersDistinct pulledByWriter`).
- `.corruptChain _ _ _`: quarantines ONLY that writer immediately and records
  it in `quarantined`.
- `.gapDetected _ _`: fails closed (`none`) on first pass
  (`reloadedAfterGap = false`); on retry after L1 reload
  (`reloadedAfterGap = true`), quarantines ONLY that persistently gapped writer
  and records it in `quarantined`. -/
def collectValidatedWalEntriesWithQuarantine (sigScheme : Format.Commit.Scheme)
    (authScheme : Authz.Scheme) (issuers : List Authz.Key) (budget : Wal.Budget)
    (expectedCatalogId : Bytes) (domain : Domain)
    (manifest : Multimap.Manifest)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (reloadedAfterGap : Bool := false) :
    Option (List Wal.AttributedEntry × List Bytes) :=
  if !writersDistinct pulledByWriter then none
  else collectValidatedWalEntriesWithQuarantineGo sigScheme authScheme issuers budget
    expectedCatalogId domain manifest reloadedAfterGap pulledByWriter

private def collectValidatedWalEntriesGo (sigScheme : Format.Commit.Scheme)
    (authScheme : Authz.Scheme) (issuers : List Authz.Key) (budget : Wal.Budget)
    (expectedCatalogId : Bytes) (domain : Domain)
    (manifest : Multimap.Manifest) (reloadedAfterGap : Bool) :
    List (Bytes × List Wal.ListedWalObject) → Option (List Wal.AttributedEntry)
  | [] => some []
  | (writer, rawObjs) :: rest =>
    let slots :=
      Wal.pullWriterSlots sigScheme authScheme issuers budget expectedCatalogId domain writer
        rawObjs
    match Wal.scanWriterSlots writer (manifest.watermarkOf writer) slots with
    | .gapDetected _ _ =>
      if reloadedAfterGap then
        -- Persistent gap after L1 reload: quarantine ONLY this writer so a
        -- single low-privilege gap-skipping writer can NEVER DoS the domain!
        collectValidatedWalEntriesGo sigScheme authScheme issuers budget expectedCatalogId domain
          manifest reloadedAfterGap rest
      else
        -- First-pass transient gap: fail closed once so the caller reloads L1.
        none
    | .corruptChain _ _ _ =>
      collectValidatedWalEntriesGo sigScheme authScheme issuers budget expectedCatalogId domain
        manifest reloadedAfterGap rest
    | .ok entries _ =>
      match collectValidatedWalEntriesGo sigScheme authScheme issuers budget expectedCatalogId domain
          manifest reloadedAfterGap rest with
      | none => none
      | some more => some (entries ++ more)

private theorem collectValidatedWalEntriesWithQuarantineGo_fst (sigScheme : Format.Commit.Scheme)
    (authScheme : Authz.Scheme) (issuers : List Authz.Key) (budget : Wal.Budget)
    (expectedCatalogId : Bytes) (domain : Domain)
    (manifest : Multimap.Manifest) (reloadedAfterGap : Bool)
    (pulled : List (Bytes × List Wal.ListedWalObject)) :
    (collectValidatedWalEntriesWithQuarantineGo sigScheme authScheme issuers budget
      expectedCatalogId domain manifest reloadedAfterGap pulled).map Prod.fst =
    collectValidatedWalEntriesGo sigScheme authScheme issuers budget
      expectedCatalogId domain manifest reloadedAfterGap pulled := by
  induction pulled with
  | nil => rfl
  | cons hd tl ih =>
    rcases hd with ⟨writer, rawObjs⟩
    simp only [collectValidatedWalEntriesWithQuarantineGo, collectValidatedWalEntriesGo]
    split
    · split
      · cases hRec : collectValidatedWalEntriesWithQuarantineGo sigScheme authScheme issuers budget
            expectedCatalogId domain manifest reloadedAfterGap tl <;>
          simp [← ih, hRec]
      · rfl
    · cases hRec : collectValidatedWalEntriesWithQuarantineGo sigScheme authScheme issuers budget
          expectedCatalogId domain manifest reloadedAfterGap tl <;>
        simp [← ih, hRec]
    · cases hRec : collectValidatedWalEntriesWithQuarantineGo sigScheme authScheme issuers budget
          expectedCatalogId domain manifest reloadedAfterGap tl <;>
        simp [← ih, hRec]

/-- Pulls, validates, and scans per-writer L0 WAL slots above `manifest`'s
watermarks (preserving corrupt-slot presence via `Wal.pullWriterSlots` +
`Wal.scanWriterSlots`!):
- Fails closed (`none`) if `pulledByWriter` contains duplicate writer keys
  (`!writersDistinct pulledByWriter`), preventing split-entry equivocation
  bypasses!
- `.ok entries`: collects verified `AttributedEntry`s (strictly matching
  `(expectedCatalogId, domain)`).
- `.corruptChain _ _ _` (including corrupt bytes at `wm.seq + 1`, corrupt bytes
  at `wm.seq`, and equivocation at `wm.seq`): quarantines ONLY that offending
  writer immediately without blocking honest writers or triggering an L1 reload
  loop.
- `.gapDetected _ _`: when `reloadedAfterGap = false`, fails closed (`none`)
  once so the caller reloads L1; when `reloadedAfterGap = true`, quarantines
  ONLY the persistently gapped writer so a single bad writer can NEVER DoS the
  domain! -/
def collectValidatedWalEntries (sigScheme : Format.Commit.Scheme) (authScheme : Authz.Scheme)
    (issuers : List Authz.Key) (budget : Wal.Budget) (expectedCatalogId : Bytes) (domain : Domain) (manifest : Multimap.Manifest)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (reloadedAfterGap : Bool := false) :
    Option (List Wal.AttributedEntry) :=
  if !writersDistinct pulledByWriter then none
  else collectValidatedWalEntriesGo sigScheme authScheme issuers budget expectedCatalogId domain
    manifest reloadedAfterGap pulledByWriter

/-- `collectValidatedWalEntries` agrees entry-for-entry with the first component
of `collectValidatedWalEntriesWithQuarantine`. -/
theorem collectValidatedWalEntries_eq_fst (sigScheme : Format.Commit.Scheme)
    (authScheme : Authz.Scheme) (issuers : List Authz.Key) (budget : Wal.Budget)
    (expectedCatalogId : Bytes) (domain : Domain)
    (manifest : Multimap.Manifest)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (reloadedAfterGap : Bool := false) :
    (collectValidatedWalEntriesWithQuarantine sigScheme authScheme issuers budget
      expectedCatalogId domain manifest pulledByWriter reloadedAfterGap).map Prod.fst =
    collectValidatedWalEntries sigScheme authScheme issuers budget
      expectedCatalogId domain manifest pulledByWriter reloadedAfterGap := by
  unfold collectValidatedWalEntriesWithQuarantine collectValidatedWalEntries
  split
  · rfl
  · exact collectValidatedWalEntriesWithQuarantineGo_fst ..

/-- Flattens a tier's portable required scoped labels (`origin.*` / `endorsed.*`,
deliberately excluding `requiredLocal`!) to `(qualifiedKey, value)` pairs for
checking against `Authz.Caveat.provenance`. Excluding `requiredLocal` prevents
reader-local labels from satisfying or bypassing token provenance caveats. -/
def tierSelectorLabels (t : Tier) : List (Bytes × Bytes) :=
  (t.requiredLabels.filter fun l => l.scope != .localPolicy).map fun l => (l.qualifiedKey, l.value)

/-- Whether a reader token's `Caveat.provenance` chain permits using `sel`:
`sel.tiers` must be non-empty and EVERY permitted tier in `sel` must satisfy
every `Caveat.provenance` in `token` using ONLY portable `origin.*` /
`endorsed.*` tier requirements (never `sel.requiredLocal`). -/
def selectorAdmittedByToken (token : Authz.Token) (sel : Selector) : Bool :=
  !sel.tiers.isEmpty &&
    sel.tiers.all fun t => token.permitsSelector (tierSelectorLabels t)

/-- Whether `token`'s scope (expiry, root grants, and all attenuation blocks and
caveats) permits reading `(ns, key)` under `env.domain` at `env.now`, without
re-checking a separate per-key possession signature (used during
`authorizedPrefixScan` on `ns = "refs"`, where the caller's single possession
signature already authenticated the outer `catalogScan` request). -/
def catalogKeyPermitted (env : RouterEnv) (token : Authz.Token) (ns key : Bytes) : Bool :=
  match Authz.catalogReadPath ns key with
  | some path => token.scope.permits env.now ⟨env.domain, some path, .read⟩
  | none => false

/-- Whether `token` and `possession` fully authorize reading `(ns, key)` under
`env.domain` at `env.now`: for `ns = "refs"` checks the concrete ref path
(`heads/...`, `tags/...`, `jobs/...`), and for all other valid namespaces checks
`["catalog", ns]`. -/
def catalogKeyAuthorized (env : RouterEnv) (token : Authz.Token)
    (possession : Authz.Signature) (ns key : Bytes) : Bool :=
  match Authz.catalogReadPath ns key with
  | some path =>
    Authz.authorize env.authScheme env.issuers env.now token
      ⟨env.domain, some path, .read⟩ possession
  | none => false

theorem catalogKeyAuthorized_implies_permitted {env : RouterEnv} {token : Authz.Token}
    {possession : Authz.Signature} {ns key : Bytes}
    (h : catalogKeyAuthorized env token possession ns key = true) :
    catalogKeyPermitted env token ns key = true := by
  unfold catalogKeyAuthorized at h
  unfold catalogKeyPermitted
  cases hP : Authz.catalogReadPath ns key with
  | none => rw [hP] at h; cases h
  | some path =>
    rw [hP] at h
    unfold Authz.authorize at h
    simp only [Bool.and_eq_true] at h
    exact h.2

/-- For any valid non-`"refs"` namespace, `Authz.catalogReadPath ns key` is
always `some (catalogRefPath ns)`. -/
theorem catalogReadPath_non_refs {ns : Bytes} (hNs : Wal.validCatalogNamespace ns = true)
    (hNe : ns ≠ Authz.refsSpace) (key : Bytes) :
    Authz.catalogReadPath ns key = some (catalogRefPath ns) := by
  have hNeB : (ns == Authz.refsSpace) = false := beq_false_of_ne hNe
  have hNonEmpty : ns.isEmpty = false := by
    have hUtf8 := Wal.validCatalogNamespace_utf8 hNs
    cases ns with
    | nil => cases hUtf8
    | cons _ _ => rfl
  unfold Authz.catalogReadPath catalogRefPath
  simp only [hNeB, Bool.false_eq_true, ↓reduceIte, hNonEmpty]
  rfl

/-- End-to-end authorized provenance routing for `(ns, key)`, authorizing
`ns = "refs"` per-ref (`heads/...`, `tags/...`, `jobs/...`) and non-`"refs"`
namespaces via `["catalog", ns]` (`catalogKeyAuthorized`). -/
def authorizedSelect (hash : Hash) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest)
    (l1 : Multimap.Multimap)
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest)
    (sel : Selector) (ns key : Bytes)
    (reloadedAfterGap : Bool := false)
    (extraRecalls : RecallSet := ⟨[]⟩) : Option Variant :=
  if !Wal.validCatalogNamespace ns ||
     !Format.Token.wellFormed token ||
     !Format.Token.withinLimits token (Format.Token.encode token).length then
    none
  else if !catalogKeyAuthorized env token possession ns key then
    none
  else if !selectorAdmittedByToken token sel then
    none
  else if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    none
  else if !manifest.wellFormed ||
          manifest.catalogId != env.catalogId ||
          manifest.domain != env.domain ||
          snap.catalogId != env.catalogId ||
          snap.domain != env.domain ||
          snap.manifestSeq != manifest.seq ||
          snap.catalogRoot != manifest.treeRoot ||
          snap.recallRoot != manifest.recallRoot ||
          snap.manifestHash != Multimap.manifestHash manifest ||
          Multimap.multimapRoot l1 != manifest.treeRoot ||
          !Multimap.isCanonical l1 ||
          !Multimap.isValid l1 then
    none
  else
    match collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
        budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
    | none => none
    | some l0Entries =>
      let overlaid := Multimap.overlayAttributed hash env.authScheme l1 l0Entries
      let variants := overlaid.map (variantOfRecord env policies localLabels endorsements closureOf)
      select env snap ts variants sel ns key extraRecalls

/-- Walks tiers in descending priority order and returns ALL non-recalled
variants (both `.live` and `.tombstone`) admitted by the first non-empty
winning tier, respecting `allowFallbackOnRecall` and `allowFallbackOnMiss`.
Used by `GET /v1/<domain>/catalog/<ns>/<key>?all=1` so HTTP clients preserve
multi-head branch resolution, earliest-wins tag resolution, and job cursors. -/
def selectAllFromTiers (req : List ScopedLabel) (recalls : RecallSet)
    (keyVariants : List Variant) : List Tier → List Variant
  | [] => []
  | tier :: rest =>
    let matching := keyVariants.filter (Variant.satisfiesTier req tier)
    let nonRecalled := matching.filter fun v => !isRecalled recalls v
    if !nonRecalled.isEmpty then
      nonRecalled
    else
      let hadRecalled := matching.any (isRecalled recalls)
      if hadRecalled then
        if tier.allowFallbackOnRecall then selectAllFromTiers req recalls keyVariants rest else []
      else
        if tier.allowFallbackOnMiss then selectAllFromTiers req recalls keyVariants rest else []

/-- Selects all non-recalled variants admitted by `sel`'s winning tier for
`(ns, key)`, after verifying snapshot freshness and server freshness policy,
enforcing both compacted `snap.recalls` and live uncompacted `extraRecalls`. -/
def selectAllAdmittedVariants (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (variants : List Variant) (sel : Selector) (ns key : Bytes)
    (extraRecalls : RecallSet := ⟨[]⟩) : Option (List Variant) :=
  if !checkFreshness env.sigScheme env.snapshotKeys env.tsKeys
      env.catalogId env.domain sel.freshness sel.localFloorSeq env.now snap ts then
    none
  else if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    none
  else
    let keyVariants := variants.filter fun v => v.ns == ns && v.key == key
    some (selectAllFromTiers sel.requiredLocal (effectiveRecalls snap extraRecalls)
      keyVariants (sortTiersDesc sel.tiers))

/-- **End-to-End Authorized Multi-Variant Catalog Query (`authorizedSelectAll`):**
Enforces the EXACT same token, per-key `catalogKeyAuthorized`,
`selectorAdmittedByToken`, `freshnessPolicyAllowed`, `Manifest` ↔ `Snapshot` ↔
`l1` binding, and `collectValidatedWalEntries` guards as `authorizedSelect`,
then returns ALL non-recalled variants admitted by the winning tier for
`(ns, key)` (preserving multi-head branches, earliest-wins tags, and max job
cursors over HTTP `?all=1`). -/
def authorizedSelectAll (hash : Hash) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest)
    (l1 : Multimap.Multimap)
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest)
    (sel : Selector) (ns key : Bytes)
    (reloadedAfterGap : Bool := false)
    (extraRecalls : RecallSet := ⟨[]⟩) : Option (List Variant) :=
  if !Wal.validCatalogNamespace ns ||
     !Format.Token.wellFormed token ||
     !Format.Token.withinLimits token (Format.Token.encode token).length then
    none
  else if !catalogKeyAuthorized env token possession ns key then
    none
  else if !selectorAdmittedByToken token sel then
    none
  else if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    none
  else if !manifest.wellFormed ||
          manifest.catalogId != env.catalogId ||
          manifest.domain != env.domain ||
          snap.catalogId != env.catalogId ||
          snap.domain != env.domain ||
          snap.manifestSeq != manifest.seq ||
          snap.catalogRoot != manifest.treeRoot ||
          snap.recallRoot != manifest.recallRoot ||
          snap.manifestHash != Multimap.manifestHash manifest ||
          Multimap.multimapRoot l1 != manifest.treeRoot ||
          !Multimap.isCanonical l1 ||
          !Multimap.isValid l1 then
    none
  else
    match collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
        budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
    | none => none
    | some l0Entries =>
      let overlaid := Multimap.overlayAttributed hash env.authScheme l1 l0Entries
      let variants := overlaid.map (variantOfRecord env policies localLabels endorsements closureOf)
      selectAllAdmittedVariants env snap ts variants sel ns key extraRecalls

/-! ## Helper Lemmas & Central Router Theorems -/

private theorem foldl_pick_mem (init : Variant) (vs : List Variant) :
    vs.foldl (fun best cand => if variantBetter cand best then cand else best) init ∈ init :: vs := by
  induction vs generalizing init with
  | nil => exact List.mem_cons_self
  | cons hd tl ih =>
    simp only [List.foldl_cons]
    split
    · exact List.mem_cons_of_mem _ (ih hd)
    · rcases List.mem_cons.mp (ih init) with hEq | h
      · rw [hEq]; exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ h)

theorem pickBestVariant_mem {vs : List Variant} {v : Variant}
    (picked : pickBestVariant vs = some v) : v ∈ vs := by
  cases vs with
  | nil => cases picked
  | cons hd tl =>
    cases picked
    exact foldl_pick_mem hd tl

theorem variantBetter_irrefl (a : Variant) : variantBetter a a = false := by
  simp [variantBetter, List.lt_irrefl]

theorem variantBetter_trans {a b c : Variant}
    (ab : variantBetter a b = true) (bc : variantBetter b c = true) :
    variantBetter a c = true := by
  simp only [variantBetter, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at ab bc ⊢
  rcases ab with h1 | ⟨h1, h2⟩ <;> rcases bc with g1 | ⟨g1, g2⟩
  · exact .inl (Nat.lt_trans g1 h1)
  · exact .inl (by omega)
  · exact .inl (by omega)
  · exact .inr ⟨h1.trans g1, List.lt_trans h2 g2⟩

private theorem foldl_pick_ge (acc : Variant) (ys : List Variant) :
    let w := ys.foldl (fun best cand => if variantBetter cand best then cand else best) acc
    w = acc ∨ variantBetter w acc = true := by
  induction ys generalizing acc with
  | nil => exact .inl rfl
  | cons y ys' ihy =>
    simp only [List.foldl_cons]
    split
    · rename_i hya
      rcases ihy y with hEq | hGt
      · exact .inr (by rw [hEq]; exact hya)
      · exact .inr (variantBetter_trans hGt hya)
    · exact ihy acc

private theorem foldl_pick_dominates (init : Variant) (vs : List Variant) :
    ∀ x ∈ init :: vs,
      variantBetter x
        (vs.foldl (fun best cand => if variantBetter cand best then cand else best) init) = false := by
  induction vs generalizing init with
  | nil =>
    intro x hx
    rcases List.mem_cons.mp hx with rfl | h
    · exact variantBetter_irrefl x
    · cases h
  | cons hd tl ih =>
    intro x hx
    simp only [List.foldl_cons]
    split
    · rename_i hBetter
      have hIh := ih hd
      rcases List.mem_cons.mp hx with rfl | hxRest
      · cases hCmp : variantBetter x
            (tl.foldl (fun best cand => if variantBetter cand best then cand else best) hd) with
        | false => rfl
        | true =>
          have hTrans := variantBetter_trans hBetter hCmp
          have := hIh hd List.mem_cons_self
          rw [hTrans] at this; cases this
      · exact hIh x hxRest
    · rename_i hNotBetter
      have hIh := ih init
      rcases List.mem_cons.mp hx with rfl | hxRest
      · exact hIh x List.mem_cons_self
      · rcases List.mem_cons.mp hxRest with rfl | hTl
        · cases hCmp : variantBetter x
              (tl.foldl (fun best cand => if variantBetter cand best then cand else best) init) with
          | false => rfl
          | true =>
            rcases foldl_pick_ge init tl with hEq | hGt
            · rw [hEq] at hCmp
              exact absurd hCmp hNotBetter
            · have hHdInit := variantBetter_trans hCmp hGt
              exact absurd hHdInit hNotBetter
        · exact hIh x (List.mem_cons_of_mem _ hTl)

private theorem bytes_trichotomy (a b : Bytes) : a < b ∨ a = b ∨ b < a := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => exact .inr (.inl rfl)
    | cons _ _ => exact .inl (by simp)
  | cons x xs ih =>
    cases b with
    | nil => exact .inr (.inr (by simp))
    | cons y ys =>
      by_cases hxy : x < y
      · exact .inl (List.cons_lt_cons_iff.mpr (.inl hxy))
      · by_cases hyx : y < x
        · exact .inr (.inr (List.cons_lt_cons_iff.mpr (.inl hyx)))
        · have heq : x = y := by
            have h1 : ¬ (x.toNat < y.toNat) := fun h => hxy (UInt8.lt_iff_toNat_lt.mpr h)
            have h2 : ¬ (y.toNat < x.toNat) := fun h => hyx (UInt8.lt_iff_toNat_lt.mpr h)
            exact UInt8.toNat_inj.mp (by omega)
          subst heq
          rcases ih ys with h1 | rfl | h2
          · exact .inl (List.cons_lt_cons_iff.mpr (.inr ⟨rfl, h1⟩))
          · exact .inr (.inl rfl)
          · exact .inr (.inr (List.cons_lt_cons_iff.mpr (.inr ⟨rfl, h2⟩)))

theorem variantBetter_trichotomy {a b : Variant}
    (distinctId : a.variantId ≠ b.variantId) :
    variantBetter a b = true ∨ variantBetter b a = true := by
  rcases Nat.lt_trichotomy a.attestedAt b.attestedAt with hLt | hEq | hGt
  · exact .inr (by simp [variantBetter, hLt])
  · rcases bytes_trichotomy a.variantId.bytes b.variantId.bytes with h1 | h2 | h3
    · exact .inl (by simp [variantBetter, hEq, h1])
    · exfalso
      apply distinctId
      cases hA : a.variantId with
      | mk bs₁ =>
        cases hB : b.variantId with
        | mk bs₂ =>
          rw [hA, hB] at h2
          exact congrArg Digest.mk h2
    · exact .inr (by simp [variantBetter, hEq, h3])
  · exact .inl (by simp [variantBetter, hGt])

theorem pickBestVariant_order_independent {xs ys : List Variant}
    (sameSet : ∀ v, v ∈ xs ↔ v ∈ ys)
    (uniqueIds : ∀ a ∈ xs, ∀ b ∈ xs, a.variantId = b.variantId → a = b) :
    pickBestVariant xs = pickBestVariant ys := by
  cases hxs : pickBestVariant xs with
  | none =>
    cases xs with
    | nil =>
      cases ys with
      | nil => rfl
      | cons y _ => exact absurd ((sameSet y).mpr List.mem_cons_self) (by simp)
    | cons _ _ => simp [pickBestVariant] at hxs
  | some vx =>
    have hvxInX : vx ∈ xs := pickBestVariant_mem hxs
    have hvxInY : vx ∈ ys := (sameSet vx).mp hvxInX
    cases hys : pickBestVariant ys with
    | none =>
      cases ys with
      | nil => cases hvxInY
      | cons _ _ => simp [pickBestVariant] at hys
    | some vy =>
      have hvyInY : vy ∈ ys := pickBestVariant_mem hys
      have hvyInX : vy ∈ xs := (sameSet vy).mpr hvyInY
      have hDomX : variantBetter vy vx = false := by
        cases xs with
        | nil => cases hvxInX
        | cons hd tl =>
          simp only [pickBestVariant, Option.some.injEq] at hxs
          rw [← hxs]
          exact foldl_pick_dominates hd tl vy hvyInX
      have hDomY : variantBetter vx vy = false := by
        cases ys with
        | nil => cases hvyInY
        | cons hd tl =>
          simp only [pickBestVariant, Option.some.injEq] at hys
          rw [← hys]
          exact foldl_pick_dominates hd tl vx hvxInY
      have hSameId : vx.variantId = vy.variantId := by
        by_cases hEq : vx.variantId = vy.variantId
        · exact hEq
        · rcases variantBetter_trichotomy hEq with h1 | h2
          · rw [h1] at hDomY; cases hDomY
          · rw [h2] at hDomX; cases hDomX
      rw [uniqueIds vx hvxInX vy hvyInX hSameId]

private theorem selectFromTiers_mem {req : List ScopedLabel} {recalls : RecallSet}
    {keyVariants : List Variant} {tiers : List Tier} {v : Variant}
    (picked : selectFromTiers req recalls keyVariants tiers = some v) :
    v ∈ keyVariants ∧ isRecalled recalls v = false ∧ v.kind = .live ∧
      ∃ t ∈ tiers, v.satisfiesTier req t = true := by
  obtain ⟨tier, htMem, hSel⟩ := selectTiered_some picked
  dsimp only at hSel
  cases hPick : pickBestVariant
      ((keyVariants.filter (Variant.satisfiesTier req tier)).filter fun w => !isRecalled recalls w) with
  | none =>
    simp only [hPick] at hSel
    exact absurd hSel (classifyEmptyTier_ne_selected _ _ _)
  | some w =>
    simp only [hPick] at hSel
    cases hKind : w.kind with
    | tombstone => simp only [hKind] at hSel; cases hSel
    | live =>
      simp only [hKind, TierOutcome.selected.injEq] at hSel
      subst hSel
      have hF1 := List.mem_filter.mp (pickBestVariant_mem hPick)
      have hF2 := List.mem_filter.mp hF1.1
      have hNotRec : isRecalled recalls w = false := by simpa using hF1.2
      exact ⟨hF2.1, hNotRec, hKind, tier, htMem, hF2.2⟩

/-- **Freshness Downgrade Prevention:** When `env.minFreshness = some maxAllowed`,
requesting `.monotonic` OR `.strict age` with `maxAllowed < age` ALWAYS returns
`none` from `select`! -/
theorem freshness_downgrade_blocked {env : RouterEnv} {maxAllowed : Nat}
    (hFloor : env.minFreshness = some maxAllowed)
    {snap : Snapshot} {ts : Option Timestamp}
    {variants : List Variant} {sel : Selector} {ns key : Bytes}
    (downgraded : sel.freshness = .monotonic ∨
      ∃ age, sel.freshness = .strict age ∧ maxAllowed < age) :
    select env snap ts variants sel ns key = none := by
  have hDisallowed : freshnessPolicyAllowed env.minFreshness sel.freshness = false := by
    rw [hFloor]
    rcases downgraded with hMono | ⟨age, hStrict, hGt⟩
    · simp [freshnessPolicyAllowed, hMono]
    · simp [freshnessPolicyAllowed, hStrict]; omega
  simp [select, hDisallowed]

/-- **Freshness Enforcement:** If `checkFreshness` fails, `select` returns `none`. -/
theorem select_respects_freshness {env : RouterEnv} {snap : Snapshot} {ts : Option Timestamp}
    {variants : List Variant} {sel : Selector} {ns key : Bytes}
    (stale : checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
      sel.freshness sel.localFloorSeq env.now snap ts = false) :
    select env snap ts variants sel ns key = none := by
  unfold select
  split
  · rfl
  · simp [stale]

/-- **Mandatory Deny-Overrides Precedence:** No recalled, quarantined, or
revoked variant is EVER returned by `select`, and every returned variant
satisfies one of the selector's explicitly permitted tiers AND freshness. -/
theorem deny_overrides_all_positive {env : RouterEnv} {snap : Snapshot} {ts : Option Timestamp}
    {variants : List Variant} {sel : Selector} {ns key : Bytes} {extraRecalls : RecallSet}
    {v : Variant}
    (picked : select env snap ts variants sel ns key extraRecalls = some v) :
    freshnessPolicyAllowed env.minFreshness sel.freshness = true ∧
      checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      isRecalled (effectiveRecalls snap extraRecalls) v = false ∧ v ∈ variants ∧ v.ns = ns ∧
      v.key = key ∧ ∃ t ∈ sortTiersDesc sel.tiers, v.satisfiesTier sel.requiredLocal t = true := by
  unfold select at picked
  split at picked
  · cases picked
  · rename_i hPol
    split at picked
    · cases picked
    · rename_i hFresh
      simp only [Bool.not_eq_true', Bool.not_eq_false] at hPol hFresh
      obtain ⟨hMem, hNotRec, _, t, htMem, htSat⟩ := selectFromTiers_mem picked
      simp only [List.mem_filter, Bool.and_eq_true, beq_iff_eq] at hMem
      exact ⟨hPol, hFresh, hNotRec, hMem.1, hMem.2.1, hMem.2.2, t, htMem, htSat⟩

/-- **Fail-Closed Miss Barrier (`allowFallbackOnMiss = false`):**
When the primary tier has `allowFallbackOnMiss = false` and ZERO variants match
it, `select` returns `none` even if lower-priority tiers have matching variants! -/
theorem tier_barrier_blocks_miss_fallback {env : RouterEnv} {snap : Snapshot} {ts : Option Timestamp}
    {variants : List Variant} {sel : Selector} {ns key : Bytes}
    {primary : Tier} {rest : List Tier}
    (hTiers : sortTiersDesc sel.tiers = primary :: rest)
    (barrier : primary.allowFallbackOnMiss = false)
    (primaryMiss : ∀ v ∈ variants, v.ns = ns → v.key = key →
      v.satisfiesTier sel.requiredLocal primary = false) :
    select env snap ts variants sel ns key = none := by
  unfold select
  split
  · rfl
  · split
    · rfl
    · rw [hTiers]
      unfold selectFromTiers
      have hEmpty :
          (variants.filter fun v => v.ns == ns && v.key == key).filter
            (Variant.satisfiesTier sel.requiredLocal primary) = [] := by
        apply List.filter_eq_nil_iff.mpr
        intro v hv
        simp only [List.mem_filter, Bool.and_eq_true, beq_iff_eq] at hv
        have hF := primaryMiss v hv.1 hv.2.1 hv.2.2
        simp [hF]
      refine selectTiered_respects_miss_barrier ?_ barrier
      simp [hEmpty, pickBestVariant, classifyEmptyTier]

/-- **Fail-Closed Recall Barrier (`allowFallbackOnRecall = false`):**
When the primary tier has `allowFallbackOnRecall = false`, at least one variant
matched the primary tier, and ALL matching primary-tier variants were recalled,
`select` returns `none` EVEN IF `allowFallbackOnMiss = true` and lower-priority
tiers have matching non-recalled variants! -/
theorem tier_barrier_blocks_recall_fallback {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {variants : List Variant} {sel : Selector} {ns key : Bytes}
    {primary : Tier} {rest : List Tier} {extraRecalls : RecallSet}
    (hTiers : sortTiersDesc sel.tiers = primary :: rest)
    (barrier : primary.allowFallbackOnRecall = false)
    (hadMatch : ∃ v ∈ variants, v.ns = ns ∧ v.key = key ∧
      v.satisfiesTier sel.requiredLocal primary = true)
    (allRecalled : ∀ v ∈ variants, v.ns = ns → v.key = key →
      v.satisfiesTier sel.requiredLocal primary = true →
      isRecalled (effectiveRecalls snap extraRecalls) v = true) :
    select env snap ts variants sel ns key extraRecalls = none := by
  unfold select
  split
  · rfl
  · split
    · rfl
    · rw [hTiers]
      unfold selectFromTiers
      dsimp only
      have hNonEmpty :
          ((variants.filter fun v => v.ns == ns && v.key == key).filter
            (Variant.satisfiesTier sel.requiredLocal primary)).isEmpty = false := by
        obtain ⟨v, hvMem, hvNs, hvKey, hvSat⟩ := hadMatch
        have hIn : v ∈ (variants.filter fun v => v.ns == ns && v.key == key).filter
            (Variant.satisfiesTier sel.requiredLocal primary) := by
          simp only [List.mem_filter, Bool.and_eq_true, beq_iff_eq]
          exact ⟨⟨hvMem, hvNs, hvKey⟩, hvSat⟩
        cases hEq : (variants.filter fun v => v.ns == ns && v.key == key).filter
            (Variant.satisfiesTier sel.requiredLocal primary) with
        | nil => rw [hEq] at hIn; cases hIn
        | cons _ _ => rfl
      have hAdmEmpty :
          (((variants.filter fun v => v.ns == ns && v.key == key).filter
            (Variant.satisfiesTier sel.requiredLocal primary)).filter
            fun v => !isRecalled (effectiveRecalls snap extraRecalls) v) = [] := by
        apply List.filter_eq_nil_iff.mpr
        intro v hv
        simp only [List.mem_filter, Bool.and_eq_true, beq_iff_eq] at hv
        have hRec := allRecalled v hv.1.1 hv.1.2.1 hv.1.2.2 hv.2
        simp [hRec]
      refine selectTiered_respects_recall_barrier ?_ barrier
      simp only [hAdmEmpty, hNonEmpty, pickBestVariant,
        classifyEmptyTier, Bool.not_false, Bool.false_eq_true, ↓reduceIte]

private theorem isEmpty_eq_of_sameSet {α : Type} {xs ys : List α}
    (same : ∀ x, x ∈ xs ↔ x ∈ ys) : xs.isEmpty = ys.isEmpty := by
  cases xs with
  | nil =>
    cases ys with
    | nil => rfl
    | cons y _ => exact absurd ((same y).mpr List.mem_cons_self) (by simp)
  | cons x _ =>
    cases ys with
    | nil => exact absurd ((same x).mp List.mem_cons_self) (by simp)
    | cons _ _ => rfl

private theorem selectFromTiers_order_independent {req : List ScopedLabel} {recalls : RecallSet}
    {xs ys : List Variant} {tiers : List Tier}
    (sameSet : ∀ v, v ∈ xs ↔ v ∈ ys)
    (uniqueIds : ∀ a ∈ xs, ∀ b ∈ xs, a.variantId = b.variantId → a = b) :
    selectFromTiers req recalls xs tiers = selectFromTiers req recalls ys tiers := by
  refine selectTiered_order_independent fun tier _ => ?_
  have hSameTier : ∀ v, v ∈ xs.filter (Variant.satisfiesTier req tier) ↔
      v ∈ ys.filter (Variant.satisfiesTier req tier) := by
    intro v; simp only [List.mem_filter, sameSet]
  have hSameAdm : ∀ v,
      v ∈ (xs.filter (Variant.satisfiesTier req tier)).filter (fun w => !isRecalled recalls w) ↔
      v ∈ (ys.filter (Variant.satisfiesTier req tier)).filter (fun w => !isRecalled recalls w) := by
    intro v; simp only [List.mem_filter, hSameTier]
  have hPick :
      pickBestVariant ((xs.filter (Variant.satisfiesTier req tier)).filter fun w => !isRecalled recalls w) =
      pickBestVariant ((ys.filter (Variant.satisfiesTier req tier)).filter fun w => !isRecalled recalls w) := by
    refine pickBestVariant_order_independent hSameAdm fun a ha b hb hId => ?_
    exact uniqueIds a (List.mem_filter.mp (List.mem_filter.mp ha).1).1
      b (List.mem_filter.mp (List.mem_filter.mp hb).1).1 hId
  simp only [hPick, isEmpty_eq_of_sameSet hSameTier]

/-- **Deterministic Selection:** Permuting or reordering the underlying
variant list yields the EXACT same selected variant (provided distinct variants
carry distinct `variantId`s). -/
theorem select_deterministic {env : RouterEnv} {snap : Snapshot} {ts : Option Timestamp}
    {xs ys : List Variant} {sel : Selector} {ns key : Bytes}
    (sameSet : ∀ v, v ∈ xs ↔ v ∈ ys)
    (uniqueIds : ∀ a ∈ xs, ∀ b ∈ xs, a.variantId = b.variantId → a = b) :
    select env snap ts xs sel ns key = select env snap ts ys sel ns key := by
  unfold select
  split
  · rfl
  · split
    · rfl
    · refine selectFromTiers_order_independent (fun v => ?_) (fun a ha b hb hId => ?_)
      · simp only [List.mem_filter, sameSet]
      · exact uniqueIds a (List.mem_filter.mp ha).1 b (List.mem_filter.mp hb).1 hId

/-- Appending an attenuation block with `Caveat.provenance` monotonically
narrows the set of selectors a reader token permits. -/
theorem provenance_caveat_monotone (token : Authz.Token) (block : Authz.Block)
    (signature : Authz.Signature) (sel : Selector)
    (admitted : selectorAdmittedByToken (token.append block signature) sel = true) :
    selectorAdmittedByToken token sel = true := by
  simp only [selectorAdmittedByToken, Bool.and_eq_true, List.all_eq_true] at admitted ⊢
  exact ⟨admitted.1, fun t ht =>
    Authz.provenance_attenuation_monotone token block signature _ (admitted.2 t ht)⟩

private theorem collectValidatedWalEntriesGo_none_of_gap {sigScheme : Format.Commit.Scheme}
    {authScheme : Authz.Scheme} {issuers : List Authz.Key} {budget : Wal.Budget}
    {expectedCatalogId : Bytes} {domain : Domain}
    {manifest : Multimap.Manifest}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {writer : Bytes} {rawObjs : List Wal.ListedWalObject} {wGap : Bytes} {exp : Nat}
    (mem : (writer, rawObjs) ∈ pulledByWriter)
    (gap : Wal.scanWriterSlots writer (manifest.watermarkOf writer)
      (Wal.pullWriterSlots sigScheme authScheme issuers budget expectedCatalogId domain writer
        rawObjs) =
      .gapDetected wGap exp) :
    collectValidatedWalEntriesGo sigScheme authScheme issuers budget expectedCatalogId domain
      manifest false pulledByWriter = none := by
  induction pulledByWriter with
  | nil => cases mem
  | cons hd tl ih =>
    rcases List.mem_cons.mp mem with rfl | hTl
    · simp [collectValidatedWalEntriesGo, gap]
    · unfold collectValidatedWalEntriesGo
      have hRest := ih hTl
      dsimp only
      cases Wal.scanWriterSlots hd.1 (manifest.watermarkOf hd.1)
          (Wal.pullWriterSlots sigScheme authScheme issuers budget expectedCatalogId domain hd.1
            hd.2) with
      | gapDetected _ _ => rfl
      | corruptChain _ _ _ => exact hRest
      | ok _ _ => rw [hRest]

private theorem collectValidatedWalEntries_none_of_gap {sigScheme : Format.Commit.Scheme}
    {authScheme : Authz.Scheme} {issuers : List Authz.Key} {budget : Wal.Budget}
    {expectedCatalogId : Bytes} {domain : Domain}
    {manifest : Multimap.Manifest}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {writer : Bytes} {rawObjs : List Wal.ListedWalObject} {wGap : Bytes} {exp : Nat}
    (mem : (writer, rawObjs) ∈ pulledByWriter)
    (gap : Wal.scanWriterSlots writer (manifest.watermarkOf writer)
      (Wal.pullWriterSlots sigScheme authScheme issuers budget expectedCatalogId domain writer
        rawObjs) =
      .gapDetected wGap exp) :
    collectValidatedWalEntries sigScheme authScheme issuers budget expectedCatalogId domain
      manifest pulledByWriter false = none := by
  unfold collectValidatedWalEntries
  split
  · rfl
  · exact collectValidatedWalEntriesGo_none_of_gap mem gap

/-- **Fail-Closed on Duplicate Writer Entries:** If `pulledByWriter` contains
duplicate entries for the same writer (which could otherwise split an
equivocating fork across two calls to `scanWriterSlots`), `authorizedSelect`
fails closed (`none`)! -/
theorem authorizedSelect_duplicate_writer_rejected {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest}
    {l1 : Multimap.Multimap}
    {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement}
    {closureOf : Multimap.Record → Option Digest}
    {sel : Selector} {ns key : Bytes}
    (reloadedAfterGap : Bool := false)
    (dup : ¬ (pulledByWriter.map Prod.fst).Nodup) :
    authorizedSelect hash env token possession manifest l1 budget pulledByWriter
      snap ts policies localLabels endorsements closureOf sel ns key reloadedAfterGap = none := by
  have hFalse : writersDistinct pulledByWriter = false := by
    cases h : writersDistinct pulledByWriter with
    | false => rfl
    | true => exact absurd ((writersDistinct_iff_nodup pulledByWriter).mp h) dup
  unfold authorizedSelect
  split; · rfl
  split; · rfl
  split; · rfl
  split; · rfl
  split; · rfl
  simp [collectValidatedWalEntries, hFalse]

/-- **Fail-Closed on First-Pass WAL Gap:** On first pass (`reloadedAfterGap = false`),
if ANY writer's L0 WAL chain has a missing sequence gap above `manifest`'s
watermark, `authorizedSelect` fails closed (`none`) so the caller reloads the
latest L1 manifest! -/
theorem authorizedSelect_gap_fails_closed {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest}
    {l1 : Multimap.Multimap}
    {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement}
    {closureOf : Multimap.Record → Option Digest}
    {sel : Selector} {ns key : Bytes}
    {writer : Bytes} {rawObjs : List Wal.ListedWalObject} {wGap : Bytes} {exp : Nat}
    (mem : (writer, rawObjs) ∈ pulledByWriter)
    (gap : Wal.scanWriterSlots writer (manifest.watermarkOf writer)
      (Wal.pullWriterSlots env.sigScheme env.authScheme env.issuers budget env.catalogId env.domain
        writer rawObjs) =
      .gapDetected wGap exp) :
    authorizedSelect hash env token possession manifest l1 budget pulledByWriter
      snap ts policies localLabels endorsements closureOf sel ns key false = none := by
  unfold authorizedSelect
  split; · rfl
  split; · rfl
  split; · rfl
  split; · rfl
  split; · rfl
  rw [collectValidatedWalEntries_none_of_gap mem gap]

private theorem writersDistinct_insert_fresh {left right : List (Bytes × List Wal.ListedWalObject)}
    {badWriter : Bytes} {badObjs : List Wal.ListedWalObject}
    (hFresh : badWriter ∉ (left ++ right).map Prod.fst) :
    writersDistinct (left ++ (badWriter, badObjs) :: right) = writersDistinct (left ++ right) := by
  have hBool : writersDistinct (left ++ (badWriter, badObjs) :: right) = true ↔
      writersDistinct (left ++ right) = true := by
    rw [writersDistinct_iff_nodup, writersDistinct_iff_nodup]
    simp only [List.map_append, List.map_cons, List.nodup_append, List.nodup_cons] at hFresh ⊢
    constructor
    · rintro ⟨hL, ⟨_, hR⟩, hDisj⟩
      refine ⟨hL, hR, fun a ha b hb => hDisj a ha b (List.mem_cons_of_mem _ hb)⟩
    · rintro ⟨hL, hR, hDisj⟩
      have hNotL : badWriter ∉ left.map Prod.fst := fun h => hFresh (by simp [h])
      have hNotR : badWriter ∉ right.map Prod.fst := fun h => hFresh (by simp [h])
      refine ⟨hL, ⟨hNotR, hR⟩, fun a ha b hb => ?_⟩
      rcases List.mem_cons.mp hb with rfl | hbR
      · intro hEq; subst hEq; exact hNotL ha
      · exact hDisj a ha b hbR
  cases h1 : writersDistinct (left ++ (badWriter, badObjs) :: right) <;>
    cases h2 : writersDistinct (left ++ right) <;>
    simp_all

private theorem collectValidatedWalEntriesGo_insert_bad (sigScheme : Format.Commit.Scheme)
    (authScheme : Authz.Scheme) (issuers : List Authz.Key) (budget : Wal.Budget)
    (expectedCatalogId : Bytes) (domain : Domain)
    (manifest : Multimap.Manifest) (reloadedAfterGap : Bool)
    (left right : List (Bytes × List Wal.ListedWalObject))
    (badWriter : Bytes) (badObjs : List Wal.ListedWalObject)
    (hQuarantined :
      (∃ seq reason,
        Wal.scanWriterSlots badWriter (manifest.watermarkOf badWriter)
          (Wal.pullWriterSlots sigScheme authScheme issuers budget expectedCatalogId domain
            badWriter badObjs) = .corruptChain badWriter seq reason) ∨
      (reloadedAfterGap = true ∧ ∃ expected,
        Wal.scanWriterSlots badWriter (manifest.watermarkOf badWriter)
          (Wal.pullWriterSlots sigScheme authScheme issuers budget expectedCatalogId domain
            badWriter badObjs) = .gapDetected badWriter expected)) :
    collectValidatedWalEntriesGo sigScheme authScheme issuers budget expectedCatalogId domain
      manifest reloadedAfterGap (left ++ (badWriter, badObjs) :: right) =
    collectValidatedWalEntriesGo sigScheme authScheme issuers budget expectedCatalogId domain
      manifest reloadedAfterGap (left ++ right) := by
  induction left with
  | nil =>
    simp only [List.nil_append, collectValidatedWalEntriesGo]
    rcases hQuarantined with ⟨seq, reason, hCor⟩ | ⟨rfl, expected, hGap⟩
    · simp [hCor]
    · simp [hGap]
  | cons hd tl ih =>
    rcases hd with ⟨w, objs⟩
    simp only [List.cons_append, collectValidatedWalEntriesGo]
    split
    · split
      · exact ih
      · rfl
    · exact ih
    · rw [ih]

/-- **Arbitrary-Position Bad-Writer Quarantine Equivalence (`collectValidatedWalEntries`):**
Inserting a fresh offending writer `(badWriter, badObjs)` at ANY position
`left ++ [(badWriter, badObjs)] ++ right` leaves `collectValidatedWalEntries`
unchanged when `badWriter` produces `.corruptChain` (for any `reloadedAfterGap`)
or `.gapDetected` (when `reloadedAfterGap = true`). -/
theorem collectValidatedWalEntries_insert_bad (sigScheme : Format.Commit.Scheme)
    (authScheme : Authz.Scheme) (issuers : List Authz.Key) (budget : Wal.Budget)
    (expectedCatalogId : Bytes) (domain : Domain)
    (manifest : Multimap.Manifest) (reloadedAfterGap : Bool)
    (left right : List (Bytes × List Wal.ListedWalObject))
    (badWriter : Bytes) (badObjs : List Wal.ListedWalObject)
    (hFresh : badWriter ∉ (left ++ right).map Prod.fst)
    (hQuarantined :
      (∃ seq reason,
        Wal.scanWriterSlots badWriter (manifest.watermarkOf badWriter)
          (Wal.pullWriterSlots sigScheme authScheme issuers budget expectedCatalogId domain
            badWriter badObjs) = .corruptChain badWriter seq reason) ∨
      (reloadedAfterGap = true ∧ ∃ expected,
        Wal.scanWriterSlots badWriter (manifest.watermarkOf badWriter)
          (Wal.pullWriterSlots sigScheme authScheme issuers budget expectedCatalogId domain
            badWriter badObjs) = .gapDetected badWriter expected)) :
    collectValidatedWalEntries sigScheme authScheme issuers budget expectedCatalogId domain
      manifest (left ++ (badWriter, badObjs) :: right) reloadedAfterGap =
    collectValidatedWalEntries sigScheme authScheme issuers budget expectedCatalogId domain
      manifest (left ++ right) reloadedAfterGap := by
  unfold collectValidatedWalEntries
  rw [writersDistinct_insert_fresh hFresh]
  split
  · rfl
  · exact collectValidatedWalEntriesGo_insert_bad sigScheme authScheme issuers budget
      expectedCatalogId domain manifest reloadedAfterGap left right badWriter badObjs
      hQuarantined

/-- **Single Bad Writer Cannot DoS Domain (Arbitrary List Position):**
Inserting an unrelated writer `badWriter` (not in `(left ++ right).map Prod.fst`)
at ANY position `left ++ [(badWriter, badObjs)] ++ right`:
1. If `badWriter` produces `.corruptChain` (corrupt object at `wm.seq + 1` or
   `wm.seq`, broken `prevWalHash`, or equivocation), ONLY `badWriter` is
   quarantined and `authorizedSelect` is COMPLETELY unchanged for EVERY
   `reloaded : Bool` (including first pass `false`)!
2. If `badWriter` produces `.gapDetected` (e.g., skips `wm.seq + 1`), after L1
   reload (`reloadedAfterGap = true`) ONLY `badWriter` is quarantined and
   `authorizedSelect` returns the EXACT same variant as `left ++ right`! -/
theorem single_bad_writer_cannot_dos_domain {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest}
    {l1 : Multimap.Multimap}
    {budget : Wal.Budget}
    {left right : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement}
    {closureOf : Multimap.Record → Option Digest}
    {sel : Selector} {ns key : Bytes}
    {badWriter : Bytes} {badObjs : List Wal.ListedWalObject}
    (hFreshWriter : badWriter ∉ (left ++ right).map Prod.fst) :
    (∀ seq reason,
      Wal.scanWriterSlots badWriter (manifest.watermarkOf badWriter)
        (Wal.pullWriterSlots env.sigScheme env.authScheme env.issuers budget env.catalogId env.domain
          badWriter badObjs) = .corruptChain badWriter seq reason →
      ∀ reloaded : Bool,
        authorizedSelect hash env token possession manifest l1 budget
          (left ++ (badWriter, badObjs) :: right) snap ts policies localLabels endorsements
          closureOf sel ns key reloaded =
        authorizedSelect hash env token possession manifest l1 budget
          (left ++ right) snap ts policies localLabels endorsements
          closureOf sel ns key reloaded) ∧
    (∀ expected,
      Wal.scanWriterSlots badWriter (manifest.watermarkOf badWriter)
        (Wal.pullWriterSlots env.sigScheme env.authScheme env.issuers budget env.catalogId env.domain
          badWriter badObjs) = .gapDetected badWriter expected →
      authorizedSelect hash env token possession manifest l1 budget
        (left ++ (badWriter, badObjs) :: right) snap ts policies localLabels endorsements
        closureOf sel ns key true =
      authorizedSelect hash env token possession manifest l1 budget
        (left ++ right) snap ts policies localLabels endorsements
        closureOf sel ns key true) := by
  constructor
  · intro seq reason hCorrupt reloaded
    unfold authorizedSelect
    rw [collectValidatedWalEntries_insert_bad env.sigScheme env.authScheme env.issuers budget
      env.catalogId env.domain manifest reloaded left right badWriter badObjs
      hFreshWriter (.inl ⟨seq, reason, hCorrupt⟩)]
  · intro expected hGap
    unfold authorizedSelect
    rw [collectValidatedWalEntries_insert_bad env.sigScheme env.authScheme env.issuers budget
      env.catalogId env.domain manifest true left right badWriter badObjs
      hFreshWriter (.inr ⟨rfl, expected, hGap⟩)]

/-- **End-to-End `authorizedSelect` Soundness Theorem:**
Every variant returned by `authorizedSelect` is guaranteed to satisfy:
1. `Format.Token.wellFormed token` AND `Format.Token.withinLimits`,
2. `Authz.authorize` for `(env.domain, some ["catalog", ns], .read)` under `issuers`,
3. `selectorAdmittedByToken token sel` (without counting `requiredLocal`),
4. `freshnessPolicyAllowed env.minFreshness sel.freshness` AND `checkFreshness`,
5. full `Manifest` ↔ `Snapshot` ↔ `l1` ↔ `env.catalogId` binding,
6. `(pulledByWriter.map Prod.fst).Nodup` (no split-entry writer equivocation),
7. `isRecalled (effectiveRecalls snap extraRecalls) v = false`, and
8. satisfaction of a permitted tier in `sortTiersDesc sel.tiers`! -/
theorem authorizedSelect_sound {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest}
    {l1 : Multimap.Multimap}
    {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement}
    {closureOf : Multimap.Record → Option Digest}
    {sel : Selector} {ns key : Bytes} {v : Variant}
    {reloadedAfterGap : Bool} {extraRecalls : RecallSet}
    (picked : authorizedSelect hash env token possession manifest l1 budget pulledByWriter
      snap ts policies localLabels endorsements closureOf sel ns key reloadedAfterGap
      extraRecalls = some v) :
    Format.Token.wellFormed token = true ∧
      Format.Token.withinLimits token (Format.Token.encode token).length = true ∧
      catalogKeyAuthorized env token possession ns key = true ∧
      selectorAdmittedByToken token sel = true ∧
      freshnessPolicyAllowed env.minFreshness sel.freshness = true ∧
      checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      manifest.wellFormed = true ∧
      manifest.catalogId = env.catalogId ∧
      manifest.domain = env.domain ∧
      snap.catalogId = env.catalogId ∧
      snap.domain = env.domain ∧
      snap.manifestSeq = manifest.seq ∧
      snap.catalogRoot = manifest.treeRoot ∧
      snap.recallRoot = manifest.recallRoot ∧
      snap.manifestHash = Multimap.manifestHash manifest ∧
      Multimap.multimapRoot l1 = manifest.treeRoot ∧
      Multimap.isCanonical l1 = true ∧
      Multimap.isValid l1 = true ∧
      (pulledByWriter.map Prod.fst).Nodup ∧
      isRecalled (effectiveRecalls snap extraRecalls) v = false ∧
      ∃ t ∈ sortTiersDesc sel.tiers, v.satisfiesTier sel.requiredLocal t = true := by
  unfold authorizedSelect at picked
  split at picked
  · cases picked
  · rename_i hTok
    split at picked
    · cases picked
    · rename_i hAuth
      split at picked
      · cases picked
      · rename_i hAdm
        split at picked
        · cases picked
        · rename_i hPol
          split at picked
          · cases picked
          · rename_i hBind
            cases hWal : collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
                budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
            | none => rw [hWal] at picked; cases picked
            | some l0Entries =>
              have hDistinct : (pulledByWriter.map Prod.fst).Nodup := by
                unfold collectValidatedWalEntries at hWal
                split at hWal
                · cases hWal
                · rename_i hWd
                  simp only [Bool.not_eq_true', Bool.not_eq_false] at hWd
                  exact (writersDistinct_iff_nodup pulledByWriter).mp hWd
              rw [hWal] at picked
              dsimp only at picked
              have hSel := deny_overrides_all_positive picked
              simp only [Bool.not_eq_true', Bool.or_eq_true, bne_iff_ne, not_or,
                Bool.not_eq_false, Decidable.not_not] at hTok hAuth hAdm hPol hBind
              refine ⟨hTok.1.2, hTok.2, hAuth, hAdm, hPol, hSel.2.1,
                hBind.1.1.1.1.1.1.1.1.1.1.1,
                hBind.1.1.1.1.1.1.1.1.1.1.2,
                hBind.1.1.1.1.1.1.1.1.1.2,
                hBind.1.1.1.1.1.1.1.1.2,
                hBind.1.1.1.1.1.1.1.2,
                hBind.1.1.1.1.1.1.2,
                hBind.1.1.1.1.1.2,
                hBind.1.1.1.1.2,
                hBind.1.1.1.2,
                hBind.1.1.2,
                hBind.1.2,
                hBind.2,
                hDistinct,
                hSel.2.2.1,
                hSel.2.2.2.2.2.2⟩

private theorem catalogReadPath_valid {ns key : Bytes} {p : Path}
    (hNs : Wal.validCatalogNamespace ns = true)
    (hP : Authz.catalogReadPath ns key = some p) :
    Format.Token.pathValid p = true := by
  unfold Authz.catalogReadPath at hP
  split at hP
  · split at hP
    · rename_i first rest hSplit
      split at hP
      · rename_i hCond
        cases hP
        simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at hCond
        have hFirst : validUtf8Name first = true := by
          rcases hCond.2 with (rfl | rfl) | rfl <;> decide
        simp [Format.Token.pathValid, hFirst, hCond.1.2]
      · cases hP
    · cases hP
  · split at hP
    · cases hP
    · cases hP
      have hCat : validUtf8Name Authz.catalogSpace = true := by decide
      have hNsUtf8 : validUtf8Name ns = true := Wal.validCatalogNamespace_utf8 hNs
      simp [Format.Token.pathValid, hCat, hNsUtf8]

/-- Whenever `authorizedSelect` returns `some v`, `Authz.catalogReadPath ns key`
succeeds (`some path`) and the authorization request
`⟨env.domain, some path, .read⟩` satisfies `Format.Token.requestValid`. -/
theorem authorizedSelect_request_valid {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest}
    {l1 : Multimap.Multimap}
    {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement}
    {closureOf : Multimap.Record → Option Digest}
    {sel : Selector} {ns key : Bytes} {v : Variant}
    {reloadedAfterGap : Bool}
    (picked : authorizedSelect hash env token possession manifest l1 budget pulledByWriter
      snap ts policies localLabels endorsements closureOf sel ns key reloadedAfterGap = some v) :
    ∃ path, Authz.catalogReadPath ns key = some path ∧
      Format.Token.requestValid ⟨env.domain, some path, .read⟩ = true := by
  unfold authorizedSelect at picked
  split at picked
  · cases picked
  · rename_i hTok
    split at picked
    · cases picked
    · rename_i hAuth
      split at picked
      · cases picked
      · split at picked
        · cases picked
        · split at picked
          · cases picked
          · rename_i hBind
            simp only [Bool.not_eq_true', Bool.or_eq_true, bne_iff_ne, not_or,
              Bool.not_eq_false, Decidable.not_not] at hTok hAuth hBind
            have hNs : Wal.validCatalogNamespace ns = true := hTok.1.1
            have hManWf : manifest.wellFormed = true := hBind.1.1.1.1.1.1.1.1.1.1.1
            have hDomEq : manifest.domain = env.domain := hBind.1.1.1.1.1.1.1.1.1.2
            have hDom : Format.Token.domainValid env.domain = true := by
              rw [← hDomEq]
              unfold Multimap.Manifest.wellFormed at hManWf
              simp only [Bool.and_eq_true] at hManWf
              exact hManWf.1.1.1.1.1.1.1.1.1.1.1.2
            unfold catalogKeyAuthorized at hAuth
            cases hP : Authz.catalogReadPath ns key with
            | none => rw [hP] at hAuth; cases hAuth
            | some path =>
              exact ⟨path, rfl, by simp [Format.Token.requestValid, hDom, catalogReadPath_valid hNs hP]⟩

/-- Every variant returned by `selectAllFromTiers` belongs to `keyVariants`, is
not recalled, and satisfies some tier in `tiers`. -/
theorem selectAllFromTiers_mem {req : List ScopedLabel} {recalls : RecallSet}
    {keyVariants : List Variant} :
    ∀ {tiers : List Tier} {v : Variant},
      v ∈ selectAllFromTiers req recalls keyVariants tiers →
      v ∈ keyVariants ∧ isRecalled recalls v = false ∧
        ∃ t ∈ tiers, v.satisfiesTier req t = true
  | [], _, hv => by cases hv
  | tier :: rest, v, hv => by
    unfold selectAllFromTiers at hv
    dsimp only at hv
    split at hv
    · simp only [List.mem_filter, Bool.not_eq_true'] at hv
      exact ⟨hv.1.1, hv.2, tier, List.mem_cons_self, hv.1.2⟩
    · split at hv
      · split at hv
        · obtain ⟨hMem, hNotRec, t, ht, hSat⟩ := selectAllFromTiers_mem hv
          exact ⟨hMem, hNotRec, t, List.mem_cons_of_mem _ ht, hSat⟩
        · cases hv
      · split at hv
        · obtain ⟨hMem, hNotRec, t, ht, hSat⟩ := selectAllFromTiers_mem hv
          exact ⟨hMem, hNotRec, t, List.mem_cons_of_mem _ ht, hSat⟩
        · cases hv

/-- **Multi-Variant Recall Barrier (`selectAllFromTiers_respects_recall_barrier`):**
When every matching variant in `tier` is recalled (`nonRecalled = []` and
`matching.any (isRecalled recalls) = true`) and `tier.allowFallbackOnRecall = false`,
`selectAllFromTiers` returns `[]` and NEVER falls back to `rest`. -/
theorem selectAllFromTiers_respects_recall_barrier {req : List ScopedLabel} {recalls : RecallSet}
    {keyVariants : List Variant} {tier : Tier} {rest : List Tier}
    (hNoLive : (keyVariants.filter (Variant.satisfiesTier req tier)).filter
      (fun v => !isRecalled recalls v) = [])
    (hRecalled : (keyVariants.filter (Variant.satisfiesTier req tier)).any
      (isRecalled recalls) = true)
    (hNoFallback : tier.allowFallbackOnRecall = false) :
    selectAllFromTiers req recalls keyVariants (tier :: rest) = [] := by
  simp [selectAllFromTiers, hNoLive, hRecalled, hNoFallback]

/-- **Multi-Variant Miss Barrier (`selectAllFromTiers_respects_miss_barrier`):**
When no variant in `keyVariants` satisfies `tier` and `tier.allowFallbackOnMiss = false`,
`selectAllFromTiers` returns `[]` and NEVER falls back to `rest`. -/
theorem selectAllFromTiers_respects_miss_barrier {req : List ScopedLabel} {recalls : RecallSet}
    {keyVariants : List Variant} {tier : Tier} {rest : List Tier}
    (hEmpty : keyVariants.filter (Variant.satisfiesTier req tier) = [])
    (hNoFallback : tier.allowFallbackOnMiss = false) :
    selectAllFromTiers req recalls keyVariants (tier :: rest) = [] := by
  simp [selectAllFromTiers, hEmpty, hNoFallback]

/-- **Multi-Variant Tombstone Barrier (`selectAllFromTiers_tombstone_blocks_fallback`):**
When a non-recalled `.tombstone` variant `tomb` satisfies `tier`,
`selectAllFromTiers` returns ONLY `tier`'s non-recalled variants (including
`tomb`) and NEVER falls back to `rest` — even when `allowFallbackOnMiss = true`
and `allowFallbackOnRecall = true`! -/
theorem selectAllFromTiers_tombstone_blocks_fallback {req : List ScopedLabel} {recalls : RecallSet}
    {keyVariants : List Variant} {tier : Tier} {rest : List Tier} {tomb : Variant}
    (hMem : tomb ∈ keyVariants) (hSat : tomb.satisfiesTier req tier = true)
    (hNotRec : isRecalled recalls tomb = false) (_hTomb : tomb.kind = .tombstone) :
    selectAllFromTiers req recalls keyVariants (tier :: rest) =
      (keyVariants.filter (Variant.satisfiesTier req tier)).filter
        (fun v => !isRecalled recalls v) ∧
    tomb ∈ selectAllFromTiers req recalls keyVariants (tier :: rest) := by
  have hIn : tomb ∈ (keyVariants.filter (Variant.satisfiesTier req tier)).filter
      (fun v => !isRecalled recalls v) :=
    List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨hMem, hSat⟩, by simp [hNotRec]⟩
  have hNonEmpty : (!((keyVariants.filter (Variant.satisfiesTier req tier)).filter
      (fun v => !isRecalled recalls v)).isEmpty) = true := by
    cases hL : (keyVariants.filter (Variant.satisfiesTier req tier)).filter
        (fun v => !isRecalled recalls v) with
    | nil => rw [hL] at hIn; cases hIn
    | cons _ _ => rfl
  have hEq : selectAllFromTiers req recalls keyVariants (tier :: rest) =
      (keyVariants.filter (Variant.satisfiesTier req tier)).filter
        (fun v => !isRecalled recalls v) := by
    simp only [selectAllFromTiers, hNonEmpty, ite_true]
  exact ⟨hEq, hEq ▸ hIn⟩

/-- **Multi-Variant Soundness (`authorizedSelectAll_sound`):**
Whenever `authorizedSelectAll` returns `some vs`, token validation,
`catalogKeyAuthorized`, `selectorAdmittedByToken`, `freshnessPolicyAllowed`,
`checkFreshness`, manifest/snapshot/`l1` binding, and writer distinctness all
hold, AND every `v ∈ vs` has `v.ns = ns`, `v.key = key`,
`isRecalled (effectiveRecalls snap extraRecalls) v = false`, and satisfies a tier in `sortTiersDesc sel.tiers`! -/
theorem authorizedSelectAll_sound {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest} {l1 : Multimap.Multimap} {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement} {closureOf : Multimap.Record → Option Digest}
    {sel : Selector} {ns key : Bytes} {vs : List Variant} {reloadedAfterGap : Bool}
    {extraRecalls : RecallSet}
    (ok : authorizedSelectAll hash env token possession manifest l1 budget pulledByWriter
      snap ts policies localLabels endorsements closureOf sel ns key reloadedAfterGap
      extraRecalls = some vs) :
    Format.Token.wellFormed token = true ∧
      Format.Token.withinLimits token (Format.Token.encode token).length = true ∧
      catalogKeyAuthorized env token possession ns key = true ∧
      selectorAdmittedByToken token sel = true ∧
      freshnessPolicyAllowed env.minFreshness sel.freshness = true ∧
      checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      manifest.wellFormed = true ∧
      manifest.catalogId = env.catalogId ∧
      manifest.domain = env.domain ∧
      snap.catalogId = env.catalogId ∧
      snap.domain = env.domain ∧
      snap.manifestSeq = manifest.seq ∧
      snap.catalogRoot = manifest.treeRoot ∧
      snap.recallRoot = manifest.recallRoot ∧
      snap.manifestHash = Multimap.manifestHash manifest ∧
      Multimap.multimapRoot l1 = manifest.treeRoot ∧
      Multimap.isCanonical l1 = true ∧
      Multimap.isValid l1 = true ∧
      (pulledByWriter.map Prod.fst).Nodup ∧
      ∀ v ∈ vs, v.ns = ns ∧ v.key = key ∧
        isRecalled (effectiveRecalls snap extraRecalls) v = false ∧
        ∃ t ∈ sortTiersDesc sel.tiers, v.satisfiesTier sel.requiredLocal t = true := by
  unfold authorizedSelectAll at ok
  split at ok
  · cases ok
  · rename_i hTok
    split at ok
    · cases ok
    · rename_i hAuth
      split at ok
      · cases ok
      · rename_i hAdm
        split at ok
        · cases ok
        · rename_i hPol
          split at ok
          · cases ok
          · rename_i hBind
            cases hWal : collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
                budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
            | none => rw [hWal] at ok; cases ok
            | some l0Entries =>
              have hDistinct : (pulledByWriter.map Prod.fst).Nodup := by
                unfold collectValidatedWalEntries at hWal
                split at hWal
                · cases hWal
                · rename_i hWd
                  simp only [Bool.not_eq_true', Bool.not_eq_false] at hWd
                  exact (writersDistinct_iff_nodup pulledByWriter).mp hWd
              rw [hWal] at ok
              unfold selectAllAdmittedVariants at ok
              dsimp only at ok
              split at ok
              · cases ok
              · rename_i hFresh
                cases ok
                simp only [Bool.not_eq_true', Bool.or_eq_true, bne_iff_ne, not_or,
                  Bool.not_eq_false, Decidable.not_not] at hTok hAuth hAdm hPol hBind hFresh
                refine ⟨hTok.1.2, hTok.2, hAuth, hAdm, hPol, hFresh,
                  hBind.1.1.1.1.1.1.1.1.1.1.1,
                  hBind.1.1.1.1.1.1.1.1.1.1.2,
                  hBind.1.1.1.1.1.1.1.1.1.2,
                  hBind.1.1.1.1.1.1.1.1.2,
                  hBind.1.1.1.1.1.1.1.2,
                  hBind.1.1.1.1.1.1.2,
                  hBind.1.1.1.1.1.2,
                  hBind.1.1.1.1.2,
                  hBind.1.1.1.2,
                  hBind.1.1.2,
                  hBind.1.2,
                  hBind.2,
                  hDistinct, fun v hv => ?_⟩
                obtain ⟨hKeyMem, hNotRec, hTier⟩ := selectAllFromTiers_mem hv
                simp only [List.mem_filter, Bool.and_eq_true, beq_iff_eq] at hKeyMem
                exact ⟨hKeyMem.2.1, hKeyMem.2.2, hNotRec, hTier⟩

/-! ## Hotcache-Accelerated Authorized Selection & Observational Equivalence -/

/-- **Hotcache-Accelerated End-to-End Authorized Selection:**
Verifies the exact same token, `catalogKeyAuthorized`, `Caveat.provenance`,
freshness, and `Manifest` ↔ `Snapshot` bindings as `authorizedSelect`, plus
`Multimap.hotcacheDigest hc == manifest.hotcacheHash`, then fetches ONLY the
matching `(ns, key)` L1 records via `Multimap.hotcacheLookup`, merges ONLY the
matching `(ns, key)` validated L0 WAL entries, and runs `select`. Never
downloads or merges unrelated L1 keys! -/
def hotcacheAuthorizedSelect (hash : Hash) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest)
    (hc : Multimap.Hotcache)
    (fetchShard : Digest → Option (List Multimap.Record))
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest)
    (sel : Selector) (ns key : Bytes)
    (reloadedAfterGap : Bool := false)
    (extraRecalls : RecallSet := ⟨[]⟩) : Option Variant :=
  if !Wal.validCatalogNamespace ns ||
     !Format.Token.wellFormed token ||
     !Format.Token.withinLimits token (Format.Token.encode token).length then
    none
  else if !catalogKeyAuthorized env token possession ns key then
    none
  else if !selectorAdmittedByToken token sel then
    none
  else if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    none
  else if !manifest.wellFormed ||
          manifest.catalogId != env.catalogId ||
          manifest.domain != env.domain ||
          snap.catalogId != env.catalogId ||
          snap.domain != env.domain ||
          snap.manifestSeq != manifest.seq ||
          snap.catalogRoot != manifest.treeRoot ||
          snap.recallRoot != manifest.recallRoot ||
          snap.manifestHash != Multimap.manifestHash manifest ||
          Multimap.hotcacheDigest hc != manifest.hotcacheHash then
    none
  else
    match Multimap.hotcacheLookup manifest hc fetchShard ns key,
        collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
          budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
    | some l1KeyRecs, some l0Entries =>
      let l0KeyRecs := Multimap.normalize
        ((l0Entries.filter fun ae => ae.entry.ns == ns && ae.entry.key == key).map
          (Multimap.recordOfAttributed hash env.authScheme))
      let keyRecs := Multimap.merge l1KeyRecs l0KeyRecs
      let keyVariants := keyRecs.map (variantOfRecord env policies localLabels endorsements closureOf)
      select env snap ts keyVariants sel ns key extraRecalls
    | _, _ => none

/-- **Hotcache Authorization Request Validity:** Whenever
`hotcacheAuthorizedSelect` returns `some v`, `Authz.catalogReadPath ns key`
succeeds (`some path`) and `⟨env.domain, some path, .read⟩` satisfies
`Format.Token.requestValid`. -/
theorem hotcacheAuthorizedSelect_request_valid {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest} {hc : Multimap.Hotcache}
    {fetchShard : Digest → Option (List Multimap.Record)}
    {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement} {closureOf : Multimap.Record → Option Digest}
    {sel : Selector} {ns key : Bytes} {v : Variant} {reloadedAfterGap : Bool}
    (picked : hotcacheAuthorizedSelect hash env token possession manifest hc fetchShard budget
      pulledByWriter snap ts policies localLabels endorsements closureOf sel ns key
      reloadedAfterGap = some v) :
    ∃ path, Authz.catalogReadPath ns key = some path ∧
      Format.Token.requestValid ⟨env.domain, some path, .read⟩ = true := by
  unfold hotcacheAuthorizedSelect at picked
  split at picked
  · cases picked
  · rename_i hTok
    split at picked
    · cases picked
    · rename_i hAuth
      split at picked
      · cases picked
      · split at picked
        · cases picked
        · split at picked
          · cases picked
          · rename_i hBind
            simp only [Bool.not_eq_true', Bool.or_eq_true, bne_iff_ne, not_or,
              Bool.not_eq_false, Decidable.not_not] at hTok hAuth hBind
            have hNs : Wal.validCatalogNamespace ns = true := hTok.1.1
            have hManWf : manifest.wellFormed = true := hBind.1.1.1.1.1.1.1.1.1
            have hDomEq : manifest.domain = env.domain := hBind.1.1.1.1.1.1.1.2
            have hDom : Format.Token.domainValid env.domain = true := by
              rw [← hDomEq]
              unfold Multimap.Manifest.wellFormed at hManWf
              simp only [Bool.and_eq_true] at hManWf
              exact hManWf.1.1.1.1.1.1.1.1.1.1.1.2
            unfold catalogKeyAuthorized at hAuth
            cases hP : Authz.catalogReadPath ns key with
            | none => rw [hP] at hAuth; cases hAuth
            | some path =>
              exact ⟨path, rfl, by simp [Format.Token.requestValid, hDom, catalogReadPath_valid hNs hP]⟩

/-- **Forged Hotcache Fail-Closed:** If `hotcacheDigest hc ≠ manifest.hotcacheHash`,
`hotcacheAuthorizedSelect` ALWAYS returns `none`. -/
theorem hotcacheAuthorizedSelect_forged_rejected (hash : Hash) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest) (hc : Multimap.Hotcache)
    (fetchShard : Digest → Option (List Multimap.Record))
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement) (closureOf : Multimap.Record → Option Digest)
    (sel : Selector) (ns key : Bytes) (reloadedAfterGap : Bool := false)
    (forged : Multimap.hotcacheDigest hc ≠ manifest.hotcacheHash) :
    hotcacheAuthorizedSelect hash env token possession manifest hc fetchShard budget
      pulledByWriter snap ts policies localLabels endorsements closureOf sel ns key
      reloadedAfterGap = none := by
  have hBne : (Multimap.hotcacheDigest hc != manifest.hotcacheHash) = true := bne_iff_ne.mpr forged
  unfold hotcacheAuthorizedSelect
  repeat (first | rfl | (split <;> first | rfl | simp [hBne]))

private theorem filter_map_variantOfRecord (env : RouterEnv) (policies : List QuorumPolicy)
    (localLabels : Multimap.Record → List (Bytes × Bytes)) (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest) (rs : List Multimap.Record) (ns key : Bytes) :
    (rs.map (variantOfRecord env policies localLabels endorsements closureOf)).filter
      (fun v => v.ns == ns && v.key == key) =
      (Multimap.lookup rs ns key).map
        (variantOfRecord env policies localLabels endorsements closureOf) := by
  induction rs with
  | nil => rfl
  | cons r rest ih =>
    unfold Multimap.lookup at ih ⊢
    simp only [List.map_cons, List.filter_cons, variantOfRecord]
    by_cases hMatch : (r.rkey.ns == ns && r.rkey.key == key) = true
    · simp only [hMatch, ite_true, List.map_cons]
      exact congrArg _ ih
    · have hF : (r.rkey.ns == ns && r.rkey.key == key) = false := Bool.eq_false_iff.mpr hMatch
      simp [hF, ih]

private theorem lookup_idempotent (rs : List Multimap.Record) (ns key : Bytes) :
    Multimap.lookup (Multimap.lookup rs ns key) ns key = Multimap.lookup rs ns key := by
  induction rs with
  | nil => rfl
  | cons r rest ih =>
    unfold Multimap.lookup at ih ⊢
    simp only [List.filter_cons]
    by_cases hMatch : (r.rkey.ns == ns && r.rkey.key == key) = true
    · simp only [hMatch, ite_true, List.filter_cons]
      exact congrArg _ ih
    · have hF : (r.rkey.ns == ns && r.rkey.key == key) = false := Bool.eq_false_iff.mpr hMatch
      simp [hF, ih]

/-- **End-to-End Hotcache Fast-Path Observational Equivalence (`authorizedSelect`):**
Whenever `(hc, externalShards) = buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize`,
`manifest.treeRoot = multimapRoot l1`, `hotcacheLayout.Valid hc`,
`manifest.hotcacheHash = hotcacheDigest hc`, `isCanonical l1`, `isValid l1`,
`0 < bloomBits`, and `fetchShard` faithfully serves `externalShards`,
`hotcacheAuthorizedSelect` returns the EXACT same `Option Variant` as
`authorizedSelect` for EVERY `(token, possession, pulledByWriter, snap, ts, sel,
ns, key, reloadedAfterGap)`! -/
theorem hotcacheAuthorizedSelect_equiv (hash : Hash) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest) (l1 : Multimap.Multimap)
    (hc : Multimap.Hotcache) (externalShards : List (Digest × List Multimap.Record))
    (bloomBits shardSize : Nat)
    (fetchShard : Digest → Option (List Multimap.Record))
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement) (closureOf : Multimap.Record → Option Digest)
    (sel : Selector) (ns key : Bytes) (reloadedAfterGap : Bool := false)
    (extraRecalls : RecallSet := ⟨[]⟩)
    (hBuilt : Multimap.buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize =
      (hc, externalShards))
    (hRoot : Multimap.multimapRoot l1 = manifest.treeRoot)
    (hHcValid : Multimap.hotcacheLayout.Valid hc)
    (hHcHash : Multimap.hotcacheDigest hc = manifest.hotcacheHash)
    (hCan : Multimap.isCanonical l1 = true)
    (hVal : Multimap.isValid l1 = true)
    (hPos : 0 < bloomBits)
    (hStore : ∀ p ∈ externalShards, fetchShard p.1 = some p.2) :
    hotcacheAuthorizedSelect hash env token possession manifest hc fetchShard budget
      pulledByWriter snap ts policies localLabels endorsements closureOf sel ns key
      reloadedAfterGap extraRecalls =
    authorizedSelect hash env token possession manifest l1 budget
      pulledByWriter snap ts policies localLabels endorsements closureOf sel ns key
      reloadedAfterGap extraRecalls := by
  have hHcEq : hc = (Multimap.buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize).1 := by
    rw [hBuilt]
  have hShEq : externalShards =
      (Multimap.buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize).2 := by
    rw [hBuilt]
  have hLookup : Multimap.hotcacheLookup manifest hc fetchShard ns key =
      some (Multimap.lookup l1 ns key) := by
    rw [hHcEq]
    exact Multimap.hotcache_lookup_equiv manifest l1 hCan hVal hRoot hPos shardSize
      (hHcEq ▸ hHcValid) (hHcEq ▸ hHcHash) (hShEq ▸ hStore) ns key
  have hRootBne : (Multimap.multimapRoot l1 != manifest.treeRoot) = false := by
    simp [hRoot]
  have hHcBne : (Multimap.hotcacheDigest hc != manifest.hotcacheHash) = false := by
    simp [hHcHash]
  have hCanL1 : Multimap.Canonical l1 := Multimap.isCanonical_iff.mp hCan
  unfold hotcacheAuthorizedSelect authorizedSelect
  simp only [hRootBne, hHcBne, hCan, hVal, Bool.not_true, Bool.or_false]
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · split
        · rfl
        · split
          · rfl
          · rw [hLookup]
            cases hWal : collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
                budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
            | none => rfl
            | some l0Entries =>
              dsimp only
              unfold select
              split
              · rfl
              · split
                · rfl
                · rw [filter_map_variantOfRecord, filter_map_variantOfRecord,
                    ← Multimap.lookup_overlayAttributed_eq hash env.authScheme hCanL1 l0Entries ns key,
                    lookup_idempotent]

/-- **Zero-Trust Hotcache Selection Soundness (`hotcacheAuthorizedSelect_hit_matches_authorizedSelect_untrusted`):**
With `pulledByWriter = []` (pure L1 serving, as on the stateless edge) and
ONLY the home gateway's own L1 integrity (`Multimap.multimapRoot l1 = manifest.treeRoot`,
`Multimap.isCanonical l1 = true`, `Multimap.isValid l1 = true`), even a
**completely untrusted / adversarial** `(hc, fetchShard)` CANNOT make
`hotcacheAuthorizedSelect` return a `some v` hit that disagrees with
`authorizedSelect` over `l1` (unless two concrete preimages in
`Multimap.hotcacheLookupPreimages hc fetchShard ns key` and
`Multimap.multimapPreimages l1` collide under `Blake3.hash256`)! -/
theorem hotcacheAuthorizedSelect_hit_matches_authorizedSelect_untrusted
    (hash : Hash) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest) (l1 : Multimap.Multimap)
    (hc : Multimap.Hotcache) (fetchShard : Digest → Option (List Multimap.Record))
    (budget : Wal.Budget)
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement) (closureOf : Multimap.Record → Option Digest)
    (sel : Selector) (ns key : Bytes) (reloadedAfterGap : Bool := false)
    (extraRecalls : RecallSet := ⟨[]⟩)
    {v : Variant}
    (hRoot : Multimap.multimapRoot l1 = manifest.treeRoot)
    (hCan : Multimap.isCanonical l1 = true)
    (hVal : Multimap.isValid l1 = true)
    (hHit : hotcacheAuthorizedSelect hash env token possession manifest hc fetchShard budget
      [] snap ts policies localLabels endorsements closureOf sel ns key reloadedAfterGap
      extraRecalls = some v) :
    authorizedSelect hash env token possession manifest l1 budget
      [] snap ts policies localLabels endorsements closureOf sel ns key reloadedAfterGap
      extraRecalls = some v ∨
      Blake3.CollidesIn Blake3.hash256
        (Multimap.hotcacheLookupPreimages hc fetchShard ns key)
        (Multimap.multimapPreimages l1) := by
  have hRootBne : (Multimap.multimapRoot l1 != manifest.treeRoot) = false := by simp [hRoot]
  have hCanL1 : Multimap.Canonical l1 := Multimap.isCanonical_iff.mp hCan
  unfold hotcacheAuthorizedSelect at hHit
  unfold authorizedSelect
  simp only [hRootBne, hCan, hVal, Bool.not_true, Bool.or_false]
  split at hHit
  · cases hHit
  · rename_i h1
    split at hHit
    · cases hHit
    · rename_i h2
      split at hHit
      · cases hHit
      · rename_i h3
        split at hHit
        · cases hHit
        · rename_i h4
          split at hHit
          · cases hHit
          · rename_i h5
            have h5Auth : ¬ ((!manifest.wellFormed || manifest.catalogId != env.catalogId ||
                manifest.domain != env.domain || snap.catalogId != env.catalogId ||
                snap.domain != env.domain || snap.manifestSeq != manifest.seq ||
                snap.catalogRoot != manifest.treeRoot || snap.recallRoot != manifest.recallRoot ||
                snap.manifestHash != Multimap.manifestHash manifest) = true) := by
              intro hBad
              exact h5 (by simp [hBad])
            cases hLook : Multimap.hotcacheLookup manifest hc fetchShard ns key with
            | none => rw [hLook] at hHit; cases hHit
            | some l1Slice =>
              rw [hLook] at hHit
              cases hWal : collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
                  budget env.catalogId env.domain manifest [] reloadedAfterGap with
              | none => rw [hWal] at hHit; cases hHit
              | some l0Entries =>
                rw [hWal] at hHit
                have hL0Nil : l0Entries = [] := by
                  simp only [collectValidatedWalEntries, collectValidatedWalEntriesGo,
                    writersDistinct, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
                    Option.some.injEq] at hWal
                  exact hWal.symm
                subst hL0Nil
                have hNonEmpty : l1Slice ≠ [] := by
                  intro hEmpty
                  subst hEmpty
                  simp only [Multimap.normalize, Multimap.merge, select] at hHit
                  split at hHit
                  · cases hHit
                  · split at hHit
                    · cases hHit
                    · simp only [List.map_nil, List.filter_nil] at hHit
                      obtain ⟨tier, _, hEv⟩ := selectTiered_some hHit
                      simp [pickBestVariant, classifyEmptyTier] at hEv
                rcases Multimap.hotcacheLookup_sound_untrusted hRoot hVal hLook hNonEmpty with
                  hSliceEq | hCol
                · left
                  rw [hSliceEq] at hHit
                  dsimp only at hHit ⊢
                  simp only [h1, h2, h3, h4, h5Auth, Bool.false_eq_true, ↓reduceIte]
                  unfold select at hHit ⊢
                  split at hHit
                  · cases hHit
                  · rename_i hP; simp only [hP, Bool.false_eq_true, ↓reduceIte]
                    split at hHit
                    · cases hHit
                    · rename_i hF; simp only [hF, Bool.false_eq_true, ↓reduceIte]
                      rw [filter_map_variantOfRecord]
                      rw [filter_map_variantOfRecord] at hHit
                      rw [Multimap.fullTreeLookup,
                        ← Multimap.lookup_overlayAttributed_eq hash env.authScheme hCanL1 [] ns key,
                        lookup_idempotent] at hHit
                      exact hHit
                · exact .inr hCol

/-! ## Authorized Prefix-Scan Routing (`selectPrefix` & `authorizedPrefixScan`) -/

/-- Inserts a byte key into an ascending deduplicated key list. -/
def insertKeySorted (k : Bytes) : List Bytes → List Bytes
  | [] => [k]
  | hd :: tl =>
    if k < hd then k :: hd :: tl
    else if k == hd then hd :: tl
    else hd :: insertKeySorted k tl

/-- Returns the strictly ascending, deduplicated list of byte keys. -/
def sortedUniqueKeys : List Bytes → List Bytes
  | [] => []
  | k :: rest => insertKeySorted k (sortedUniqueKeys rest)

private theorem mem_insertKeySorted {x k : Bytes} {ks : List Bytes} :
    x ∈ insertKeySorted k ks ↔ x = k ∨ x ∈ ks := by
  induction ks with
  | nil => simp [insertKeySorted]
  | cons hd tl ih =>
    unfold insertKeySorted
    by_cases hlt : k < hd
    · simp [hlt]
    · by_cases heq : k == hd
      · have hEq : k = hd := beq_iff_eq.mp heq
        subst hEq
        simp only [hlt, ↓reduceIte, beq_self_eq_true, List.mem_cons]
        constructor
        · rintro (rfl | h); exact .inl rfl; exact .inr (.inr h)
        · rintro (rfl | rfl | h); exact .inl rfl; exact .inl rfl; exact .inr h
      · simp only [hlt, heq, Bool.false_eq_true, ↓reduceIte, List.mem_cons, ih]
        constructor
        · rintro (rfl | rfl | h); exact .inr (.inl rfl); exact .inl rfl; exact .inr (.inr h)
        · rintro (rfl | rfl | h); exact .inr (.inl rfl); exact .inl rfl; exact .inr (.inr h)

theorem mem_sortedUniqueKeys {x : Bytes} {ks : List Bytes} :
    x ∈ sortedUniqueKeys ks ↔ x ∈ ks := by
  induction ks with
  | nil => simp [sortedUniqueKeys]
  | cons k rest ih =>
    simp only [sortedUniqueKeys, mem_insertKeySorted, ih, List.mem_cons]

/-- Prefix-scan provenance routing: groups all candidate variants matching
`(ns, keyPrefix)` by exact `v.key` in strictly ascending key order and runs
`select` per key, returning sorted `(key, winningVariant)` pairs (powering
`refs` listing, OCI `tags/list` / `referrers`, and Actions `restore-keys`). -/
def selectPrefix (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (variants : List Variant) (sel : Selector) (ns keyPrefix : Bytes)
    (extraRecalls : RecallSet := ⟨[]⟩) :
    List (Bytes × Variant) :=
  let keys := sortedUniqueKeys
    ((variants.filter fun v => v.ns == ns && Store.bytesPrefix keyPrefix v.key).map Variant.key)
  keys.filterMap fun k =>
    (select env snap ts variants sel ns k extraRecalls).map fun v => (k, v)

/-- Upfront token gate for `authorizedPrefixScan`: verifies full
`Authz.authorize` on `⟨env.domain, none, .read⟩` for `ns = "refs"` (matching
`Wire.Route.required (.catalogScan d "refs" ...)`, followed by per-key
`catalogKeyPermitted` filtering on every returned ref so a single HTTP scan
possession signature works while unreadable refs never leak) and on
`⟨env.domain, some ["catalog", ns], .read⟩` for all other namespaces. -/
def prefixScanTokenOk (env : RouterEnv) (token : Authz.Token)
    (possession : Authz.Signature) (ns : Bytes) : Bool :=
  if ns == Authz.refsSpace then
    Authz.authorize env.authScheme env.issuers env.now token
      ⟨env.domain, none, .read⟩ possession
  else
    Authz.authorize env.authScheme env.issuers env.now token
      ⟨env.domain, some (catalogRefPath ns), .read⟩ possession

/-- **End-to-End Authorized Prefix-Scan Routing (`authorizedPrefixScan`):**
Enforces the EXACT same token, authorization (`["catalog", ns]` upfront for
non-`"refs"` namespaces; `⟨env.domain, none, .read⟩` upfront + per-key
`catalogKeyPermitted` filtering for `ns = "refs"` so unreadable refs NEVER
leak!), `selectorAdmittedByToken`, `freshnessPolicyAllowed`, `Manifest` ↔
`Snapshot` ↔ `l1` binding, and `collectValidatedWalEntries` guards as
`authorizedSelect`, then runs `selectPrefix` over `(ns, keyPrefix)` (failing
closed `none` on any authorization, binding, freshness-policy, or WAL-gap
failure). -/
def authorizedPrefixScan (hash : Hash) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest)
    (l1 : Multimap.Multimap)
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest)
    (sel : Selector) (ns keyPrefix : Bytes)
    (reloadedAfterGap : Bool := false)
    (extraRecalls : RecallSet := ⟨[]⟩) : Option (List (Bytes × Variant)) :=
  if !Wal.validCatalogNamespace ns ||
     !Format.Token.wellFormed token ||
     !Format.Token.withinLimits token (Format.Token.encode token).length then
    none
  else if !prefixScanTokenOk env token possession ns then
    none
  else if !selectorAdmittedByToken token sel then
    none
  else if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    none
  else if !checkFreshness env.sigScheme env.snapshotKeys env.tsKeys
        env.catalogId env.domain sel.freshness sel.localFloorSeq env.now snap ts then
    none
  else if !manifest.wellFormed ||
          manifest.catalogId != env.catalogId ||
          manifest.domain != env.domain ||
          snap.catalogId != env.catalogId ||
          snap.domain != env.domain ||
          snap.manifestSeq != manifest.seq ||
          snap.catalogRoot != manifest.treeRoot ||
          snap.recallRoot != manifest.recallRoot ||
          snap.manifestHash != Multimap.manifestHash manifest ||
          Multimap.multimapRoot l1 != manifest.treeRoot ||
          !Multimap.isCanonical l1 ||
          !Multimap.isValid l1 then
    none
  else
    match collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
        budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
    | none => none
    | some l0Entries =>
      let overlaid := Multimap.overlayAttributed hash env.authScheme l1 l0Entries
      let variants := overlaid.map (variantOfRecord env policies localLabels endorsements closureOf)
      let rows := selectPrefix env snap ts variants sel ns keyPrefix extraRecalls
      let authorizedRows :=
        if ns == Authz.refsSpace then
          rows.filter fun p => catalogKeyPermitted env token ns p.1
        else rows
      some authorizedRows

/-- **Authorized Prefix-Scan Authorization, Freshness & Binding Soundness:**
Whenever `authorizedPrefixScan` returns `some rows`, the token is wire-valid,
`prefixScanTokenOk` holds (full `Authz.authorize` on the scan request), every
returned `(k, v) ∈ rows` passes `catalogKeyPermitted env token ns k`,
`selectorAdmittedByToken`, `freshnessPolicyAllowed`, and `checkFreshness` hold,
the manifest and snapshot match `env.catalogId`/`env.domain`/`l1`, and
`pulledByWriter` has distinct writer IDs! -/
theorem authorizedPrefixScan_authz_sound {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest} {l1 : Multimap.Multimap} {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement} {closureOf : Multimap.Record → Option Digest}
    {sel : Selector} {ns keyPrefix : Bytes} {reloadedAfterGap : Bool}
    {rows : List (Bytes × Variant)}
    (ok : authorizedPrefixScan hash env token possession manifest l1 budget pulledByWriter
      snap ts policies localLabels endorsements closureOf sel ns keyPrefix reloadedAfterGap = some rows) :
    Wal.validCatalogNamespace ns = true ∧
      Format.Token.wellFormed token = true ∧
      Format.Token.withinLimits token (Format.Token.encode token).length = true ∧
      prefixScanTokenOk env token possession ns = true ∧
      (∀ p ∈ rows, catalogKeyPermitted env token ns p.1 = true) ∧
      selectorAdmittedByToken token sel = true ∧
      freshnessPolicyAllowed env.minFreshness sel.freshness = true ∧
      checkFreshness env.sigScheme env.snapshotKeys env.tsKeys
        env.catalogId env.domain sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      manifest.wellFormed = true ∧
      manifest.catalogId = env.catalogId ∧
      manifest.domain = env.domain ∧
      snap.catalogId = env.catalogId ∧
      snap.domain = env.domain ∧
      snap.manifestSeq = manifest.seq ∧
      snap.catalogRoot = manifest.treeRoot ∧
      snap.recallRoot = manifest.recallRoot ∧
      snap.manifestHash = Multimap.manifestHash manifest ∧
      Multimap.multimapRoot l1 = manifest.treeRoot ∧
      (pulledByWriter.map Prod.fst).Nodup := by
  unfold authorizedPrefixScan at ok
  split at ok
  · cases ok
  · rename_i hTok
    split at ok
    · cases ok
    · rename_i hAuth
      split at ok
      · cases ok
      · rename_i hAdm
        split at ok
        · cases ok
        · rename_i hPol
          split at ok
          · cases ok
          · rename_i hFresh
            split at ok
            · cases ok
            · rename_i hBind
              cases hWal : collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
                  budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
              | none => rw [hWal] at ok; cases ok
              | some l0Entries =>
                have hDistinct : (pulledByWriter.map Prod.fst).Nodup := by
                  unfold collectValidatedWalEntries at hWal
                  split at hWal
                  · cases hWal
                  · rename_i hWd
                    simp only [Bool.not_eq_true', Bool.not_eq_false] at hWd
                    exact (writersDistinct_iff_nodup pulledByWriter).mp hWd
                rw [hWal] at ok
                cases ok
                simp only [Bool.not_eq_true', Bool.or_eq_true, bne_iff_ne, not_or,
                  Bool.not_eq_false, Decidable.not_not] at hTok hAuth hAdm hPol hFresh hBind
                have hAllPerm : ∀ p ∈ (if ns == Authz.refsSpace then
                    (selectPrefix env snap ts
                      ((Multimap.overlayAttributed hash env.authScheme l1 l0Entries).map
                        (variantOfRecord env policies localLabels endorsements closureOf))
                      sel ns keyPrefix).filter (fun p => catalogKeyPermitted env token ns p.1)
                  else
                    selectPrefix env snap ts
                      ((Multimap.overlayAttributed hash env.authScheme l1 l0Entries).map
                        (variantOfRecord env policies localLabels endorsements closureOf))
                      sel ns keyPrefix), catalogKeyPermitted env token ns p.1 = true := by
                  intro p hp
                  by_cases hRefs : ns = Authz.refsSpace
                  · subst hRefs
                    simp only [beq_self_eq_true, ite_true, List.mem_filter] at hp
                    exact hp.2
                  · have hRefsF : (ns == Authz.refsSpace) = false := beq_false_of_ne hRefs
                    simp only [prefixScanTokenOk, hRefsF, Bool.false_eq_true, ite_false] at hAuth
                    have hKeyAuth : catalogKeyAuthorized env token possession ns p.1 = true := by
                      simp [catalogKeyAuthorized, catalogReadPath_non_refs hTok.1.1 hRefs, hAuth]
                    exact catalogKeyAuthorized_implies_permitted hKeyAuth
                exact ⟨hTok.1.1, hTok.1.2, hTok.2, hAuth, hAllPerm, hAdm, hPol, hFresh,
                  hBind.1.1.1.1.1.1.1.1.1.1.1, hBind.1.1.1.1.1.1.1.1.1.1.2,
                  hBind.1.1.1.1.1.1.1.1.1.2, hBind.1.1.1.1.1.1.1.1.2,
                  hBind.1.1.1.1.1.1.1.2, hBind.1.1.1.1.1.1.2,
                  hBind.1.1.1.1.1.2, hBind.1.1.1.1.2,
                  hBind.1.1.1.2, hBind.1.1.2, hDistinct⟩

/-- **Fail-Closed Rejection of Stale, Rolled-Back, or Forged Snapshots:**
When `checkFreshness` fails (forged signature, expired or missing `.strict`
timestamp, or rollback below `localFloorSeq`), `authorizedPrefixScan` returns
`none` rather than an authenticated empty list `some []`! -/
theorem authorizedPrefixScan_rejects_stale_or_forged_snapshot {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest} {l1 : Multimap.Multimap} {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement} {closureOf : Multimap.Record → Option Digest}
    {sel : Selector} {ns keyPrefix : Bytes} {reloadedAfterGap : Bool}
    (hBad : checkFreshness env.sigScheme env.snapshotKeys env.tsKeys
      env.catalogId env.domain sel.freshness sel.localFloorSeq env.now snap ts = false) :
    authorizedPrefixScan hash env token possession manifest l1 budget pulledByWriter
      snap ts policies localLabels endorsements closureOf sel ns keyPrefix reloadedAfterGap =
      none := by
  unfold authorizedPrefixScan
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · split
        · rfl
        · simp [hBad]

/-- Every `(k, v)` returned by `authorizedPrefixScan` matches `keyPrefix`, is
permitted by `catalogKeyPermitted`, and equals `select` on the same validated
overlaid variants (independent of per-key possession signatures). -/
theorem authorizedPrefixScan_mem_select {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest} {l1 : Multimap.Multimap} {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement} {closureOf : Multimap.Record → Option Digest}
    {sel : Selector} {ns keyPrefix : Bytes} {reloadedAfterGap : Bool}
    {extraRecalls : RecallSet}
    {rows : List (Bytes × Variant)}
    (ok : authorizedPrefixScan hash env token possession manifest l1 budget pulledByWriter
      snap ts policies localLabels endorsements closureOf sel ns keyPrefix reloadedAfterGap
      extraRecalls = some rows) :
    ∃ l0Entries,
      collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
        budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap = some l0Entries ∧
      ∀ k v, (k, v) ∈ rows ↔
        Store.bytesPrefix keyPrefix k = true ∧
        catalogKeyPermitted env token ns k = true ∧
        select env snap ts
          ((Multimap.overlayAttributed hash env.authScheme l1 l0Entries).map
            (variantOfRecord env policies localLabels endorsements closureOf))
          sel ns k extraRecalls = some v := by
  unfold authorizedPrefixScan at ok
  split at ok
  · cases ok
  · rename_i hTok
    split at ok
    · cases ok
    · rename_i hAuth
      split at ok
      · cases ok
      · split at ok
        · cases ok
        · split at ok
          · cases ok
          · split at ok
            · cases ok
            · cases hWal : collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
                  budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
              | none => rw [hWal] at ok; cases ok
              | some l0Entries =>
                rw [hWal] at ok
                cases ok
                refine ⟨l0Entries, rfl, fun k v => ?_⟩
                have hNs : Wal.validCatalogNamespace ns = true := by
                  simp only [Bool.not_eq_true', Bool.or_eq_true, not_or, Bool.not_eq_false] at hTok
                  exact hTok.1.1
                by_cases hRefs : ns = Authz.refsSpace
                · subst hRefs
                  simp only [beq_self_eq_true, ite_true, List.mem_filter, selectPrefix,
                    List.mem_filterMap, Option.map_eq_some_iff, Prod.mk.injEq,
                    mem_sortedUniqueKeys, List.mem_map, Bool.and_eq_true, beq_iff_eq]
                  constructor
                  · rintro ⟨⟨k', ⟨w, ⟨_, hWNs, hWPre⟩, rfl⟩, v', hSel, rfl, rfl⟩, hPerm⟩
                    exact ⟨hWPre, hPerm, hSel⟩
                  · rintro ⟨hPre, hPerm, hSel⟩
                    obtain ⟨_, _, _, hvMem, hVNs, hVKey, _⟩ := deny_overrides_all_positive hSel
                    obtain ⟨r, hrMem, hrEq⟩ := List.mem_map.mp hvMem
                    exact ⟨⟨k, ⟨v, ⟨⟨r, hrMem, hrEq⟩, hVNs, hVKey.symm ▸ hPre⟩, hVKey⟩,
                      v, hSel, rfl, rfl⟩, hPerm⟩
                · have hRefsF : (ns == Authz.refsSpace) = false := beq_false_of_ne hRefs
                  simp only [Bool.not_eq_true', Bool.not_eq_false, prefixScanTokenOk, hRefsF,
                    Bool.false_eq_true, ite_false] at hAuth
                  have hKeyPerm : catalogKeyPermitted env token ns k = true := by
                    have hKeyAuth : catalogKeyAuthorized env token possession ns k = true := by
                      simp [catalogKeyAuthorized, catalogReadPath_non_refs hNs hRefs, hAuth]
                    exact catalogKeyAuthorized_implies_permitted hKeyAuth
                  simp only [hRefsF, Bool.false_eq_true, ite_false, hKeyPerm, true_and,
                    selectPrefix, List.mem_filterMap, Option.map_eq_some_iff, Prod.mk.injEq,
                    mem_sortedUniqueKeys, List.mem_map, List.mem_filter,
                    Bool.and_eq_true, beq_iff_eq]
                  constructor
                  · rintro ⟨k', ⟨w, ⟨_, hWNs, hWPre⟩, rfl⟩, v', hSel, rfl, rfl⟩
                    exact ⟨hWPre, hSel⟩
                  · rintro ⟨hPre, hSel⟩
                    obtain ⟨_, _, _, hvMem, hVNs, hVKey, _⟩ := deny_overrides_all_positive hSel
                    obtain ⟨r, hrMem, hrEq⟩ := List.mem_map.mp hvMem
                    exact ⟨k, ⟨v, ⟨⟨r, hrMem, hrEq⟩, hVNs, hVKey.symm ▸ hPre⟩, hVKey⟩,
                      v, hSel, rfl, rfl⟩

/-- **Authorized Prefix-Scan Exact Agreement with `authorizedSelect`:**
Whenever `authorizedPrefixScan` returns `some rows`, for any key `k` and any
possession signature `possK` valid for `(ns, k)` (equal to `possession` itself
for every non-`"refs"` namespace, or signed over `⟨env.domain, some path, .read⟩`
for `ns = "refs"`):
`(k, v) ∈ rows ↔ Store.bytesPrefix keyPrefix k = true ∧ authorizedSelect ... possK ... ns k = some v`! -/
theorem authorizedPrefixScan_agrees_with_select {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest} {l1 : Multimap.Multimap} {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement} {closureOf : Multimap.Record → Option Digest}
    {sel : Selector} {ns keyPrefix : Bytes} {reloadedAfterGap : Bool}
    {rows : List (Bytes × Variant)}
    (ok : authorizedPrefixScan hash env token possession manifest l1 budget pulledByWriter
      snap ts policies localLabels endorsements closureOf sel ns keyPrefix reloadedAfterGap = some rows)
    (k : Bytes) (possK : Authz.Signature)
    (hPossK : ∀ p, Authz.catalogReadPath ns k = some p →
      env.authScheme.verify token.holder
        (env.authScheme.encode (.request token.lastSignature ⟨env.domain, some p, .read⟩))
        possK = true) :
    ∀ v, (k, v) ∈ rows ↔
      Store.bytesPrefix keyPrefix k = true ∧
      authorizedSelect hash env token possK manifest l1 budget pulledByWriter
        snap ts policies localLabels endorsements closureOf sel ns k reloadedAfterGap = some v := by
  have hAuthOk := authorizedPrefixScan_authz_sound ok
  have hVerified : token.verified env.authScheme env.issuers = true := by
    have hScan := hAuthOk.2.2.2.1
    unfold prefixScanTokenOk at hScan
    split at hScan <;>
      · unfold Authz.authorize at hScan
        simp only [Bool.and_eq_true] at hScan
        exact hScan.1.1
  obtain ⟨l0Entries, hWal, hMemIff⟩ := authorizedPrefixScan_mem_select ok
  unfold authorizedPrefixScan at ok
  unfold authorizedSelect
  split at ok
  · cases ok
  · rename_i hTok
    split at ok
    · cases ok
    · split at ok
      · cases ok
      · rename_i hAdm
        split at ok
        · cases ok
        · rename_i hPol
          split at ok
          · cases ok
          · split at ok
            · cases ok
            · rename_i hBind
              intro v
              rw [hMemIff k v]
              simp only [hTok, hAdm, hPol, hBind, hWal]
              constructor
              · rintro ⟨hPre, hPerm, hSel⟩
                have hKeyAuth : catalogKeyAuthorized env token possK ns k = true := by
                  unfold catalogKeyPermitted at hPerm
                  unfold catalogKeyAuthorized
                  cases hP : Authz.catalogReadPath ns k with
                  | none => simp [hP] at hPerm
                  | some p =>
                    simp only [hP] at hPerm ⊢
                    unfold Authz.authorize
                    simp [hVerified, hPossK p hP, hPerm]
                simp [hKeyAuth, hSel, hPre]
              · rintro ⟨hPre, hAuthSel⟩
                by_cases hKeyAuth : catalogKeyAuthorized env token possK ns k = true
                · simp only [hKeyAuth, Bool.not_true, Bool.false_eq_true, ite_false] at hAuthSel
                  exact ⟨hPre, catalogKeyAuthorized_implies_permitted hKeyAuth, hAuthSel⟩
                · have hF : catalogKeyAuthorized env token possK ns k = false :=
                    Bool.eq_false_iff.mpr hKeyAuth
                  simp [hF] at hAuthSel

/-- **Per-Ref Read Authorization (Positive):** A ref-scoped token authorized to
read `some refPath` (for any valid `heads/...`, `tags/...`, or `jobs/...` ref
key `refKey` with `Authz.catalogReadPath "refs" refKey = some refPath`, such as
a `walJobBlock` token on `baseline`/`branch` or a `heads/main=read` token)
passes `catalogKeyAuthorized` on `(ns = "refs", key = refKey)` WITHOUT needing
domain-wide `["catalog", "refs"]` access! -/
theorem ref_scoped_token_reads_own_ref {env : RouterEnv} {token : Authz.Token}
    {possession : Authz.Signature} {refKey : Bytes} {refPath : Path}
    (hPath : Authz.catalogReadPath Authz.refsSpace refKey = some refPath)
    (hAuth : Authz.authorize env.authScheme env.issuers env.now token
      ⟨env.domain, some refPath, .read⟩ possession = true) :
    catalogKeyAuthorized env token possession Authz.refsSpace refKey = true := by
  simp [catalogKeyAuthorized, hPath, hAuth]

/-- **Per-Ref Read Authorization (Negative):** A token NOT authorized on
`otherPath` (where `Authz.catalogReadPath "refs" otherKey = some otherPath`)
is DENIED by BOTH `catalogKeyAuthorized` AND `authorizedSelect` /
`hotcacheAuthorizedSelect` on `(ns = "refs", key = otherKey)`! -/
theorem ref_scoped_token_cannot_read_other_ref {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest} {l1 : Multimap.Multimap}
    {hc : Multimap.Hotcache} {fetchShard : Digest → Option (List Multimap.Record)}
    {budget : Wal.Budget} {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement} {closureOf : Multimap.Record → Option Digest}
    {sel : Selector} {otherKey : Bytes} {otherPath : Path} {reloadedAfterGap : Bool}
    (hPath : Authz.catalogReadPath Authz.refsSpace otherKey = some otherPath)
    (hDenied : Authz.authorize env.authScheme env.issuers env.now token
      ⟨env.domain, some otherPath, .read⟩ possession = false) :
    catalogKeyAuthorized env token possession Authz.refsSpace otherKey = false ∧
      authorizedSelect hash env token possession manifest l1 budget pulledByWriter
        snap ts policies localLabels endorsements closureOf sel Authz.refsSpace otherKey
        reloadedAfterGap = none ∧
      hotcacheAuthorizedSelect hash env token possession manifest hc fetchShard budget
        pulledByWriter snap ts policies localLabels endorsements closureOf sel Authz.refsSpace
        otherKey reloadedAfterGap = none := by
  have hKeyF : catalogKeyAuthorized env token possession Authz.refsSpace otherKey = false := by
    simp [catalogKeyAuthorized, hPath, hDenied]
  refine ⟨hKeyF, ?_, ?_⟩
  · unfold authorizedSelect
    split
    · rfl
    · simp [hKeyF]
  · unfold hotcacheAuthorizedSelect
    split
    · rfl
    · simp [hKeyF]

/-- **Authorized Prefix-Scan Never Returns Recalled Variants:**
For every `(k, v)` returned by `authorizedPrefixScan`, `isRecalled (effectiveRecalls snap extraRecalls) v = false`,
`v.ns = ns`, `v.key = k`, and `Store.bytesPrefix keyPrefix k = true`. -/
theorem authorizedPrefixScan_never_returns_recalled {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest} {l1 : Multimap.Multimap} {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement} {closureOf : Multimap.Record → Option Digest}
    {sel : Selector} {ns keyPrefix : Bytes} {reloadedAfterGap : Bool}
    {extraRecalls : RecallSet}
    {rows : List (Bytes × Variant)}
    (ok : authorizedPrefixScan hash env token possession manifest l1 budget pulledByWriter
      snap ts policies localLabels endorsements closureOf sel ns keyPrefix reloadedAfterGap
      extraRecalls = some rows)
    {k : Bytes} {v : Variant} (mem : (k, v) ∈ rows) :
    isRecalled (effectiveRecalls snap extraRecalls) v = false ∧
      v.ns = ns ∧ v.key = k ∧ Store.bytesPrefix keyPrefix k = true := by
  obtain ⟨_, _, hMemIff⟩ := authorizedPrefixScan_mem_select ok
  obtain ⟨hPre, _, hSel⟩ := (hMemIff k v).mp mem
  obtain ⟨_, _, hNotRec, _, hVNs, hVKey, _⟩ := deny_overrides_all_positive hSel
  exact ⟨hNotRec, hVNs, hVKey, hPre⟩

/-- **Tombstones Never Leak (`select_never_returns_tombstone`):**
`select` NEVER returns a variant with `kind = .tombstone` (every `some v` has
`v.kind = .live`). -/
theorem select_never_returns_tombstone {env : RouterEnv} {snap : Snapshot} {ts : Option Timestamp}
    {variants : List Variant} {sel : Selector} {ns key : Bytes} {v : Variant}
    (picked : select env snap ts variants sel ns key = some v) :
    v.kind = .live := by
  unfold select at picked
  split at picked
  · cases picked
  · split at picked
    · cases picked
    · exact (selectFromTiers_mem picked).2.2.1

/-- **Tombstones Block Lower-Tier Fallback (`tombstone_blocks_lower_tier_fallback`):**
When the winning non-recalled variant in the top tier `tier` is a `.tombstone`,
`selectFromTiers` returns `none` and NEVER falls back to `rest` — even when
`tier.allowFallbackOnMiss = true` and `tier.allowFallbackOnRecall = true`! -/
theorem tombstone_blocks_lower_tier_fallback {req : List ScopedLabel} {recalls : RecallSet}
    {keyVariants : List Variant} {tier : Tier} {rest : List Tier} {tomb : Variant}
    (hPick : pickBestVariant
      ((keyVariants.filter (Variant.satisfiesTier req tier)).filter fun w => !isRecalled recalls w) =
      some tomb)
    (hTomb : tomb.kind = .tombstone) :
    selectFromTiers req recalls keyVariants (tier :: rest) = none := by
  refine selectTiered_blocked ?_
  simp only [hPick, hTomb]

/-- **Authorized Select Never Returns Tombstones (`authorizedSelect_never_returns_tombstone`):**
Every variant returned by `authorizedSelect` carries `kind = .live`. -/
theorem authorizedSelect_never_returns_tombstone {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest} {l1 : Multimap.Multimap} {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement} {closureOf : Multimap.Record → Option Digest}
    {sel : Selector} {ns key : Bytes} {reloadedAfterGap : Bool} {v : Variant}
    (picked : authorizedSelect hash env token possession manifest l1 budget pulledByWriter
      snap ts policies localLabels endorsements closureOf sel ns key reloadedAfterGap = some v) :
    v.kind = .live := by
  unfold authorizedSelect at picked
  split at picked
  · cases picked
  · split at picked
    · cases picked
    · split at picked
      · cases picked
      · split at picked
        · cases picked
        · split at picked
          · cases picked
          · cases hWal : collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
                budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
            | none => rw [hWal] at picked; cases picked
            | some l0 =>
              rw [hWal] at picked
              exact select_never_returns_tombstone picked

/-- **Authorized Prefix-Scan Never Returns Tombstones (`authorizedPrefixScan_never_returns_tombstone`):**
Every `(k, v)` returned by `authorizedPrefixScan` carries `v.kind = .live`. -/
theorem authorizedPrefixScan_never_returns_tombstone {hash : Hash} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest} {l1 : Multimap.Multimap} {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement} {closureOf : Multimap.Record → Option Digest}
    {sel : Selector} {ns keyPrefix : Bytes} {reloadedAfterGap : Bool}
    {rows : List (Bytes × Variant)}
    (ok : authorizedPrefixScan hash env token possession manifest l1 budget pulledByWriter
      snap ts policies localLabels endorsements closureOf sel ns keyPrefix reloadedAfterGap = some rows)
    {k : Bytes} {v : Variant} (mem : (k, v) ∈ rows) :
    v.kind = .live := by
  obtain ⟨_, _, hMemIff⟩ := authorizedPrefixScan_mem_select ok
  exact select_never_returns_tombstone ((hMemIff k v).mp mem).2.2

end Terrane.Provenance
