import Terrane.Collect.Catalog
import Terrane.Provenance.Router

/-!
# Cross-Domain Catalog Promotion (`private/<name>` → `public`)

Promotes a verified, live catalog variant `v` (Nix realization or REAPI
ActionResult) from a source disclosure domain `srcDomain` (typically
`private/<name>`) into a target disclosure domain `dstDomain` (typically
`public`) without violating domain isolation (`Domains.public_closed`),
provenance authenticity (`origin.*` non-spoofing), recall enforcement across
ALL three recall target classes (`.contentDigest`, `.unsignedPayload`,
`.tokenId`), or unified Ref + Catalog GC safety (`CatalogInv`).

## Mandatory Promotion Invariants

1. **Source existence, cryptographic binding & zero recall laundering
   (`promote_blocks_recalled_content`, `promote_blocks_recalled_unsigned_payload`,
   `promote_blocks_recalled_token`):**
   `req.srcVariant` MUST actually exist in the authoritative live view of
   `req.srcDomain` (the latest accepted manifest at `s.latestSeq req.srcDomain`
   or an uncompacted valid WAL satisfying `uncompactedValidWal`), MUST
   cryptographically match `req.srcEntry` under `req.srcDomain` (`unsignedPayloadHash`
   and `variantId`), and MUST NOT be recalled in EITHER
   `effectiveRecalls s req.srcDomain` OR `effectiveRecalls s req.dstDomain`!
2. **Complete payload closure copy before publication (`promote_preserves_public_closed`):**
   `req.closureRoots` MUST cover every object reachable from BOTH
   `variantObjects req.srcVariant` AND `variantObjects dstVar`, and every
   reachable object MUST be `ResolvableIn packDomain req.dstDomain` (copied into
   `dstDomain` packs or already in `public`) BEFORE the target WAL segment is
   appended — eliminating zero-copy bypasses and ensuring `public` never
   references a `private/<name>` pack!
3. **Exact single-entry WAL segment, delta-pack binding & authentic provenance
   (`promote_origin_claims_authentic`, `promotedVariant_agrees_with_attributed`):**
   `req.dstSegment` MUST pass `Wal.validateSegment`, carry an unexpired,
   wire-well-formed promoter root token matching the active writer's `tokenId`,
   contain ONLY `[req.srcEntry]` (no hidden extra entries), commit its header
   `deltaPacks` to `req.copiedDeltaPacks`, authenticate any attached
   `dstEndorsements` under `trustedEndorsers`, derive `attestedAt :=
   Wal.effectiveAttestedAt req.srcEntry s.storeNow` (`min req.srcEntry.attestedAt
   s.storeNow`), and carry ONLY the promoter token's issuer-signed `origin.*`
   claims!
4. **Unified GC & content equivalence (`promote_is_catalogStep`,
   `promote_preserves_catalogInv`, `promote_preserves_content_equivalence`):**
   `promoteApply` reduces directly to a valid `Collect.Catalog.CatalogStep`,
   preserving `CatalogInv` while guaranteeing the promoted target variant has
   identical `(ns, key, contentId, metadata)` and every reachable closure object
   is readable in `dstDomain`.
-/

namespace Terrane.Domains.CatalogPromote

open Terrane.Store
open Terrane.Collect.Catalog
open Terrane.Provenance

variable {ι α : Type}

/-- A cross-domain catalog promotion request from `srcDomain` to `dstDomain`. -/
structure PromotionRequest (ι α : Type) where
  /-- Source disclosure domain (e.g. `private/<name>`). -/
  srcDomain : Domain
  /-- Target disclosure domain (e.g. `public`). -/
  dstDomain : Domain
  /-- Existing live source-domain catalog variant being promoted. -/
  srcVariant : Variant
  /-- Underlying WAL entry carrying `(ns, key, contentId, metadata)`. -/
  srcEntry : Wal.WalEntry
  /-- Reachable payload closure roots of `srcVariant` (Nix closure / REAPI CAS outputs). -/
  closureRoots : List α
  /-- Authorized promoter's writer identifier under `<dstDomain>/wal/<promoterWriterId>/`. -/
  promoterWriterId : Bytes
  /-- Authorized promoter's root token in `dstDomain` (with authentic promoter `origin.*` claims). -/
  promoterToken : Authz.Token
  /-- Fresh single-entry `dstDomain` WAL segment signed by `promoterToken`. -/
  dstSegment : Wal.Segment
  /-- Nonce-qualified payload closure packs copied into `dstDomain` before publishing. -/
  copiedDeltaPacks : List (Pack ι α × Bytes)
  /-- Optional authenticated `dstDomain`-bound endorsements attached alongside promotion. -/
  dstEndorsements : List Endorsement := []

/-- Constructs the target-domain `Variant` produced by promoting `req`:
- re-derives `variantId` and `unsignedPayloadHash` strictly under `req.dstDomain`,
- preserves `(ns, key, contentId, metadata)` identically,
- clamps `attestedAt := Wal.effectiveAttestedAt req.srcEntry serverNow`
  (`min req.srcEntry.attestedAt serverNow`) to match `Multimap.recordOfAttributed`,
- binds `writerTokenId` and `origin.*` labels strictly to `req.promoterToken`
  (never copying or forging the original private writer's `origin.*` claims!). -/
def promotedVariant (hash : Hash) (authScheme : Authz.Scheme)
    (req : PromotionRequest ι α) (serverNow : Nat) : Variant :=
  let tokId := req.promoterToken.id hash authScheme
  let vid := Wal.computeVariantId req.dstDomain tokId req.srcEntry
  let uph := Wal.computeUnsignedPayloadHash req.dstDomain req.srcEntry
  let originLabs := (Multimap.sortLabels req.promoterToken.root.claims).map fun kv =>
    ScopedLabel.mk .origin kv.1 kv.2
  { ns := req.srcEntry.ns
    key := req.srcEntry.key
    variantId := vid
    contentId := req.srcEntry.contentId
    unsignedPayloadHash := uph
    writerTokenId := tokId
    rawSignature := []
    labels := originLabs
    attestedAt := Wal.effectiveAttestedAt req.srcEntry serverNow
    metadata := req.srcEntry.metadata
    kind := .live }

/-- Predicate checking whether a cross-domain catalog promotion request `req` is
permitted in unified catalog state `s`. `computeClosureDigest` deterministically
computes the fail-closed closure digest (`Option Digest`) of `req.closureRoots`
so any endorsement carrying `e.target.closureDigest = some d` MUST match
`computeClosureDigest req.closureRoots = some d` (failing closed whenever
closure digest computation returns `none`). -/
def PromotionAllowed [DecidableEq ι] (hash : Hash) (sigScheme : Format.Commit.Scheme)
    (authScheme : Authz.Scheme) (issuers : List Authz.Key) (trustedEndorsers : List Bytes)
    (budget : Wal.Budget) (catalogId : Bytes)
    (tm : CatalogTiming) (packDomain : ι → Domain) (packDigest : ι → Digest)
    (g : Graph α) (variantObjects : Variant → List α)
    (computeClosureDigest : List α → Option Digest)
    (s : CatalogState ι α) (req : PromotionRequest ι α) : Prop :=
  let dstVar := promotedVariant hash authScheme req s.storeNow
  -- 1. Source variant is in the authoritative live view of `req.srcDomain`
  ((∃ m ∈ acceptedManifestsIn s req.srcDomain,
      m.manifest.seq = s.latestSeq req.srcDomain ∧ req.srcVariant ∈ m.variants) ∨
   (∃ w ∈ s.wals,
      Collect.Catalog.uncompactedValidWal s req.srcDomain w = true ∧ req.srcVariant ∈ w.variants)) ∧
  -- 2. Source variant and entry agree on payload identity AND cryptographic hashes under `srcDomain`
    req.srcVariant.ns = req.srcEntry.ns ∧
    req.srcVariant.key = req.srcEntry.key ∧
    req.srcVariant.contentId = req.srcEntry.contentId ∧
    req.srcVariant.metadata = req.srcEntry.metadata ∧
    req.srcVariant.unsignedPayloadHash = Wal.computeUnsignedPayloadHash req.srcDomain req.srcEntry ∧
    req.srcVariant.variantId = Wal.computeVariantId req.srcDomain req.srcVariant.writerTokenId req.srcEntry ∧
  -- 3. Recall-laundering block across BOTH source and target domains
    isRecalled (effectiveRecalls s req.srcDomain) req.srcVariant = false ∧
    isRecalled (effectiveRecalls s req.dstDomain) req.srcVariant = false ∧
    isRecalled (effectiveRecalls s req.dstDomain) dstVar = false ∧
  -- 4. Authentic single-entry signed `dstDomain` WAL segment + unexpired root token + exact deltaPacks
    req.dstSegment.header.catalogId = catalogId ∧
    req.dstSegment.header.domain = req.dstDomain ∧
    req.dstSegment.header.writerId = req.promoterWriterId ∧
    req.dstSegment.header.token = req.promoterToken ∧
    (Format.Token.Message.root req.promoterToken.root).wellFormed = true ∧
    s.storeNow < req.promoterToken.root.expiry ∧
    Wal.validateSegment sigScheme authScheme issuers budget catalogId req.dstDomain
      { segment := req.dstSegment, keySeq := req.dstSegment.header.seq, serverCreatedAt := s.storeNow } = true ∧
    req.dstSegment.entries = [req.srcEntry] ∧
    req.dstSegment.header.deltaPacks = req.copiedDeltaPacks.map (fun pn => (packDigest pn.1.id, pn.2)) ∧
  -- 5. Optional endorsements are strictly authenticated and bound to `(catalogId, dstDomain, ns, key, contentId, computeClosureDigest req.closureRoots)`
    (∀ e ∈ req.dstEndorsements,
      e.wellFormed = true ∧
      e.liveAt s.storeNow = true ∧
      e.target.catalogId = catalogId ∧
      e.target.domain = req.dstDomain ∧
      e.target.ns = req.srcEntry.ns ∧
      e.target.key = req.srcEntry.key ∧
      e.target.contentId = req.srcEntry.contentId ∧
      (∀ d, e.target.closureDigest = some d → computeClosureDigest req.closureRoots = some d) ∧
      e.endorser ∈ trustedEndorsers ∧
      sigScheme.verify e.endorser (endorsementPreimage e) e.signature = true) ∧
  -- 6. Active promoter writer (matching `tokenId` and `baseL1Epoch`) + unique WAL seq + complete payload closure copy into `dstDomain` packs
    (match s.writers.find? fun w => w.domain == req.dstDomain && w.writerId == req.promoterWriterId with
     | none => False
     | some w =>
       w.tokenId = req.promoterToken.id hash authScheme ∧
         s.storeNow ≤ w.startedAt + tm.writerTtl ∧
         req.dstSegment.header.baseL1Epoch = w.baseL1Epoch ∧
         (∀ o, Reachable g req.closureRoots o ↔ Reachable g (variantObjects req.srcVariant) o) ∧
         (∀ o, Reachable g req.closureRoots o ↔ Reachable g (variantObjects dstVar) o) ∧
         (∀ o, Reachable g req.closureRoots o →
           ResolvableIn packDomain req.dstDomain (s.packs ++ req.copiedDeltaPacks.map Prod.fst) o)) ∧
    (∀ wOld ∈ s.wals, wOld.domain = req.dstDomain → wOld.writer = req.promoterWriterId →
      wOld.segment.header.seq ≠ req.dstSegment.header.seq) ∧
    (req.copiedDeltaPacks.map fun pn => pn.1.id).Nodup ∧
    (∀ pn ∈ req.copiedDeltaPacks, pn.1.tombstone = none ∧ pn.1.born = s.storeNow ∧
      packDomain pn.1.id = req.dstDomain ∧
      pn.2.length = Format.Keys.nonceBytes ∧
      ∀ old ∈ s.packs, old.id ≠ pn.1.id) ∧
  -- 7. Live-only promotion: never promote a `.tombstone` or a variant superseded by a live tombstone in the authoritative live view of `srcDomain`
    (req.srcVariant.kind = .live ∧
      req.srcEntry.kind = .live ∧
      (∀ m ∈ acceptedManifestsIn s req.srcDomain, m.manifest.seq = s.latestSeq req.srcDomain →
        ∀ t ∈ m.variants, isRecalled (effectiveRecalls s req.srcDomain) t = false →
          Multimap.Retention.tombstoneSupersedes t req.srcVariant = false) ∧
      (∀ w ∈ s.wals, Collect.Catalog.uncompactedValidWal s req.srcDomain w = true →
        ∀ t ∈ w.variants, isRecalled (effectiveRecalls s req.srcDomain) t = false →
          Multimap.Retention.tombstoneSupersedes t req.srcVariant = false))

/-- Applies an approved cross-domain promotion by appending the promoter's
`dstDomain` WAL segment and copied payload closure packs to `s`. -/
def promoteApply [DecidableEq ι] (hash : Hash) (authScheme : Authz.Scheme)
    (tm : CatalogTiming) (s : CatalogState ι α) (req : PromotionRequest ι α) :
    CatalogState ι α :=
  catalogApply tm s (.writerAppendWal req.dstDomain req.promoterWriterId req.dstSegment
    req.copiedDeltaPacks req.closureRoots [promotedVariant hash authScheme req s.storeNow])

/-- Every allowed cross-domain promotion is a genuine `CatalogStep` in the
unified multi-domain Ref + Catalog GC protocol. -/
theorem promote_is_catalogStep [DecidableEq ι] {hash : Hash} {sigScheme : Format.Commit.Scheme}
    {authScheme : Authz.Scheme} {issuers : List Authz.Key} {trustedEndorsers : List Bytes}
    {budget : Wal.Budget} {catalogId : Bytes}
    {tm : CatalogTiming} {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Option Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    (hAllow : PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget catalogId tm
      packDomain packDigest g variantObjects computeClosureDigest s req) :
    CatalogStep hash authScheme tm packDomain g variantObjects s
      (promoteApply hash authScheme tm s req) := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, hSegTok, hRootWf, hTokExp, _, _, _, _,
    hWriter, hWalSeqFresh, hNodup, hPacks, _⟩ := hAllow
  refine ⟨.writerAppendWal req.dstDomain req.promoterWriterId req.dstSegment
      req.copiedDeltaPacks req.closureRoots [promotedVariant hash authScheme req s.storeNow],
    ⟨?_, hWalSeqFresh, ?_, hSegTok ▸ hRootWf, hSegTok ▸ hTokExp, ?_, hNodup, hPacks⟩, rfl⟩
  · cases hFind : s.writers.find? fun w => w.domain == req.dstDomain && w.writerId == req.promoterWriterId with
    | none => rw [hFind] at hWriter; exact False.elim hWriter
    | some w =>
      rw [hFind] at hWriter
      exact ⟨hWriter.2.1, hWriter.2.2.1, fun o hReach => .inr (hWriter.2.2.2.2.2 o hReach)⟩
  · intro v hv o hReach
    have hvEq : v = promotedVariant hash authScheme req s.storeNow := List.mem_singleton.mp hv
    subst hvEq
    cases hFind : s.writers.find? fun w => w.domain == req.dstDomain && w.writerId == req.promoterWriterId with
    | none => rw [hFind] at hWriter; exact False.elim hWriter
    | some w =>
      rw [hFind] at hWriter
      exact (hWriter.2.2.2.2.1 o).mpr hReach
  · intro v hv
    have hvEq : v = promotedVariant hash authScheme req s.storeNow := List.mem_singleton.mp hv
    subst hvEq
    simp [promotedVariant, hSegTok]

/-- **Promotion Preserves `CatalogInv`:** Promoting a variant from `srcDomain` to
`dstDomain` preserves the full unified Ref + Catalog GC inductive invariant. -/
theorem promote_preserves_catalogInv [DecidableEq ι] {hash : Hash} {sigScheme : Format.Commit.Scheme}
    {authScheme : Authz.Scheme} {issuers : List Authz.Key} {trustedEndorsers : List Bytes}
    {budget : Wal.Budget} {catalogId : Bytes}
    {tm : CatalogTiming} (valid : tm.Valid) {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Option Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    (hAllow : PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget catalogId tm
      packDomain packDigest g variantObjects computeClosureDigest s req) :
    CatalogInv hash authScheme tm packDomain g variantObjects
      (promoteApply hash authScheme tm s req) :=
  inv.step valid (promote_is_catalogStep hAllow)

/-- **Promotion Preserves `Domains.public_closed` (Including Full `variantObjects` Coverage):**
When promoting from any `private/<name>` domain into `public` (`req.dstDomain = .public`),
EVERY object reachable from ANY public root after promotion — including EVERY
object in `variantObjects req.srcVariant` and `req.closureRoots` — is readable
exclusively from `.public` packs, NEVER from a private pack! -/
theorem promote_preserves_public_closed [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {catalogId : Bytes} {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Option Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    (hAllow : PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget catalogId tm
      packDomain packDigest g variantObjects computeClosureDigest s req)
    (hPublic : req.dstDomain = .public) :
    (∀ o, CatalogRootedIn tm g (promoteApply hash authScheme tm s req) .public o →
      ∃ p ∈ (promoteApply hash authScheme tm s req).packs, packDomain p.id = .public ∧ o ∈ p.members) ∧
    (∀ o, Reachable g req.closureRoots o →
      ∃ p ∈ (promoteApply hash authScheme tm s req).packs, packDomain p.id = .public ∧ o ∈ p.members) ∧
    (∀ o, Reachable g (variantObjects req.srcVariant) o →
      ∃ p ∈ (promoteApply hash authScheme tm s req).packs, packDomain p.id = .public ∧ o ∈ p.members) := by
  have inv' := promote_preserves_catalogInv valid inv hAllow
  have hPubClosed : ∀ o, CatalogRootedIn tm g (promoteApply hash authScheme tm s req) .public o →
      ∃ p ∈ (promoteApply hash authScheme tm s req).packs, packDomain p.id = .public ∧ o ∈ p.members := by
    intro o hRoot
    obtain ⟨p, hp, hMay, ho⟩ := inv'.rootedIn_readableIn valid hRoot
    exact ⟨p, hp, by simpa [Domains.mayReference] using hMay, ho⟩
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hWriter, _, _, _, _⟩ := hAllow
  cases hFind : s.writers.find? fun w => w.domain == req.dstDomain && w.writerId == req.promoterWriterId with
  | none => rw [hFind] at hWriter; exact False.elim hWriter
  | some w =>
    rw [hFind] at hWriter
    have hClosPub : ∀ o, Reachable g req.closureRoots o →
        ∃ p ∈ (promoteApply hash authScheme tm s req).packs, packDomain p.id = .public ∧ o ∈ p.members := by
      intro o hReach
      let wal : StoredWal ι α :=
        { domain := req.dstDomain
          writer := req.promoterWriterId
          segment := req.dstSegment
          baseL1Epoch := w.baseL1Epoch
          contentIds := req.closureRoots
          variants := [promotedVariant hash authScheme req s.storeNow]
          deltaPacks := req.copiedDeltaPacks.map fun pn => (pn.1.id, pn.2)
          writerStartedAt := w.startedAt
          createdAt := s.storeNow }
      have hWalRoot : CatalogRootedIn tm g (promoteApply hash authScheme tm s req) .public o :=
        .inr (.inl ⟨wal, by simp [wal, promoteApply, catalogApply, hFind], hPublic, hReach⟩)
      exact hPubClosed o hWalRoot
    exact ⟨hPubClosed, hClosPub, fun o hReach => hClosPub o ((hWriter.2.2.2.1 o).mpr hReach)⟩

/-- **Zero Cross-Domain Recall Laundering (General / `.contentDigest`):**
If `req.srcVariant` is recalled in `effectiveRecalls s req.srcDomain` (including
ANY `.contentDigest` recall on `req.srcVariant.contentId` in `srcDomain`!) OR in
`effectiveRecalls s req.dstDomain`, promotion is unconditionally refused! -/
theorem promote_blocks_recalled_content [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {catalogId : Bytes} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Option Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    (hRecalled :
      isRecalled (effectiveRecalls s req.srcDomain) req.srcVariant = true ∨
      isRecalled (effectiveRecalls s req.dstDomain) req.srcVariant = true) :
    ¬ PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget catalogId tm
      packDomain packDigest g variantObjects computeClosureDigest s req := by
  intro hAllow
  obtain ⟨_, _, _, _, _, _, _, hNotSrc, hNotDst, _⟩ := hAllow
  rcases hRecalled with hSrc | hDst
  · rw [hNotSrc] at hSrc; cases hSrc
  · rw [hNotDst] at hDst; cases hDst

/-- **Zero Cross-Domain `.unsignedPayload` Recall Laundering (P0-4):**
If the source domain has an `.unsignedPayload` recall targeting
`Wal.computeUnsignedPayloadHash req.srcDomain req.srcEntry`, promotion into ANY
target domain is unconditionally refused (binding `req.srcVariant.unsignedPayloadHash`
cryptographically so a forged `srcVariant` cannot evade the recall)! -/
theorem promote_blocks_recalled_unsigned_payload [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {catalogId : Bytes} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Option Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    {r : RecallEntry}
    (hr : r ∈ (effectiveRecalls s req.srcDomain).entries)
    (hTarget : r.target = .unsignedPayload (Wal.computeUnsignedPayloadHash req.srcDomain req.srcEntry)) :
    ¬ PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget catalogId tm
      packDomain packDigest g variantObjects computeClosureDigest s req := by
  intro hAllow
  obtain ⟨_, _, _, _, _, hUph, _, hNotSrc, _⟩ := hAllow
  have hRec : isRecalled (effectiveRecalls s req.srcDomain) req.srcVariant = true :=
    List.any_eq_true.mpr ⟨r, hr, by simp [RecallEntry.matches, hTarget, hUph]⟩
  rw [hNotSrc] at hRec
  cases hRec

/-- **Zero Cross-Domain `.tokenId` Recall Laundering (P0-4):**
If the source domain has a `.tokenId` recall targeting `req.srcVariant.writerTokenId`,
promotion into ANY target domain is unconditionally refused! -/
theorem promote_blocks_recalled_token [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {catalogId : Bytes} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Option Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    {r : RecallEntry} {exp : Nat}
    (hr : r ∈ (effectiveRecalls s req.srcDomain).entries)
    (hTarget : r.target = .tokenId req.srcVariant.writerTokenId exp) :
    ¬ PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget catalogId tm
      packDomain packDigest g variantObjects computeClosureDigest s req := by
  intro hAllow
  obtain ⟨_, _, _, _, _, _, _, hNotSrc, _⟩ := hAllow
  have hRec : isRecalled (effectiveRecalls s req.srcDomain) req.srcVariant = true :=
    List.any_eq_true.mpr ⟨r, hr, by simp [RecallEntry.matches, hTarget]⟩
  rw [hNotSrc] at hRec
  cases hRec

/-- Soundness contract on a fail-closed closure-digest function
`computeClosureDigest : List α → Option Digest`:
1. **Reachability invariance:** whenever `computeClosureDigest` succeeds on two
   root lists `r₁, r₂` with the exact same reachable object set under `g`, it
   produces the SAME digest (so reordering, duplicating, or listing redundant
   reachable objects cannot perturb the digest);
2. **Exact closure binding:** whenever two root lists both produce `some d`,
   they have the exact same reachable object set under `g` (ruling out constant
   or degenerate digest functions: `closureDigestSound_rejects_constant`). -/
def ClosureDigestSound (g : Graph α) (computeClosureDigest : List α → Option Digest) : Prop :=
  (∀ (r₁ r₂ : List α) (d₁ d₂ : Digest),
    computeClosureDigest r₁ = some d₁ →
    computeClosureDigest r₂ = some d₂ →
    (∀ o, Reachable g r₁ o ↔ Reachable g r₂ o) →
      d₁ = d₂) ∧
  (∀ (r₁ r₂ : List α) (d : Digest),
    computeClosureDigest r₁ = some d →
    computeClosureDigest r₂ = some d →
      ∀ o, Reachable g r₁ o ↔ Reachable g r₂ o)

/-- Non-vacuity sanity check: no constant function satisfies
`ClosureDigestSound` on any graph with two root lists of differing reachability. -/
theorem closureDigestSound_rejects_constant (d : Digest) :
    ¬ ClosureDigestSound (⟨fun (_ : Nat) => []⟩ : Graph Nat) (fun _ => some d) := by
  intro hSound
  have hSame := hSound.2 [] [0] d rfl rfl
  have hIn : Reachable (⟨fun (_ : Nat) => []⟩ : Graph Nat) [0] 0 := .root List.mem_cons_self
  have hEmpty : Reachable (⟨fun (_ : Nat) => []⟩ : Graph Nat) [] 0 := (hSame 0).mpr hIn
  cases hEmpty with
  | root hm => cases hm
  | ref _ hEdge => cases hEdge

/-- Domain separation tag for canonical closure digests, disjoint from all
existing `Terrane.*` domain tags. -/
def closureDigestDomain : Bytes :=
  Ident.ascii "terrane-closure-v1"

/-- Inserts `x` into a strictly ascending list of byte strings, dropping duplicates. -/
def insertDedupBytes (x : Bytes) : List Bytes → List Bytes
  | [] => [x]
  | y :: ys =>
    if x < y then x :: y :: ys
    else if y < x then y :: insertDedupBytes x ys
    else y :: ys

/-- Sorts and deduplicates a list of byte strings in strictly ascending unsigned
byte order (`· < ·`). -/
def sortDedupBytes : List Bytes → List Bytes
  | [] => []
  | x :: xs => insertDedupBytes x (sortDedupBytes xs)

private theorem mem_insertDedupBytes (x z : Bytes) (xs : List Bytes) :
    z ∈ insertDedupBytes x xs ↔ z = x ∨ z ∈ xs := by
  induction xs with
  | nil => simp [insertDedupBytes]
  | cons y ys ih =>
    simp only [insertDedupBytes]
    split
    · simp [List.mem_cons]
    · next hNotLt =>
      split
      · simp only [List.mem_cons, ih]
        exact ⟨fun h => by rcases h with rfl | rfl | hy <;> simp [*],
          fun h => by rcases h with rfl | rfl | hy <;> simp [*]⟩
      · next hNotGt =>
        have hEq : x = y := List.le_antisymm (List.not_lt.mp hNotGt) (List.not_lt.mp hNotLt)
        subst hEq
        simp [List.mem_cons]

private theorem insertDedupBytes_sorted (x : Bytes) {xs : List Bytes}
    (hSorted : xs.Pairwise (· < ·)) :
    (insertDedupBytes x xs).Pairwise (· < ·) := by
  induction xs with
  | nil => simp [insertDedupBytes]
  | cons y ys ih =>
    obtain ⟨hBelow, hTail⟩ := List.pairwise_cons.mp hSorted
    simp only [insertDedupBytes]
    split
    · next hLt =>
      refine List.pairwise_cons.mpr ⟨fun z hz => ?_, List.pairwise_cons.mpr ⟨hBelow, hTail⟩⟩
      rcases List.mem_cons.mp hz with rfl | hYs
      · exact hLt
      · exact List.lt_trans hLt (hBelow z hYs)
    · next hNotLt =>
      split
      · next hGt =>
        refine List.pairwise_cons.mpr ⟨fun z hz => ?_, ih hTail⟩
        rcases (mem_insertDedupBytes x z ys).mp hz with rfl | hYs
        · exact hGt
        · exact hBelow z hYs
      · exact List.pairwise_cons.mpr ⟨hBelow, hTail⟩

private theorem mem_sortDedupBytes (z : Bytes) (xs : List Bytes) :
    z ∈ sortDedupBytes xs ↔ z ∈ xs := by
  induction xs with
  | nil => simp [sortDedupBytes]
  | cons x xs ih =>
    simp only [sortDedupBytes, mem_insertDedupBytes, ih, List.mem_cons]

private theorem sortDedupBytes_sorted (xs : List Bytes) :
    (sortDedupBytes xs).Pairwise (· < ·) := by
  induction xs with
  | nil => simp [sortDedupBytes]
  | cons x xs ih => exact insertDedupBytes_sorted x ih

private theorem pairwise_lt_eq_of_mem_iff {xs ys : List Bytes}
    (hx : xs.Pairwise (· < ·)) (hy : ys.Pairwise (· < ·))
    (hMem : ∀ z, z ∈ xs ↔ z ∈ ys) : xs = ys := by
  induction xs generalizing ys with
  | nil =>
    cases ys with
    | nil => rfl
    | cons y _ => exact absurd ((hMem y).mpr List.mem_cons_self) List.not_mem_nil
  | cons x xs ih =>
    cases ys with
    | nil => exact absurd ((hMem x).mp List.mem_cons_self) List.not_mem_nil
    | cons y ys =>
      obtain ⟨hBelowX, hTailX⟩ := List.pairwise_cons.mp hx
      obtain ⟨hBelowY, hTailY⟩ := List.pairwise_cons.mp hy
      have hXIn : x ∈ y :: ys := (hMem x).mp List.mem_cons_self
      have hYIn : y ∈ x :: xs := (hMem y).mpr List.mem_cons_self
      have hXY : x = y := by
        rcases List.mem_cons.mp hXIn with rfl | hXInYs
        · rfl
        · rcases List.mem_cons.mp hYIn with rfl | hYInXs
          · rfl
          · exact absurd (List.lt_trans (hBelowY x hXInYs) (hBelowX y hYInXs)) (List.lt_irrefl y)
      subst hXY
      congr 1
      refine ih hTailX hTailY fun z => ⟨fun hz => ?_, fun hz => ?_⟩
      · rcases List.mem_cons.mp ((hMem z).mp (List.mem_cons_of_mem _ hz)) with rfl | hIn
        · exact absurd (hBelowX z hz) (List.lt_irrefl z)
        · exact hIn
      · rcases List.mem_cons.mp ((hMem z).mpr (List.mem_cons_of_mem _ hz)) with rfl | hIn
        · exact absurd (hBelowY z hz) (List.lt_irrefl z)
        · exact hIn

/-- Normative wire preimage for a canonical closure digest:
`"terrane-closure-v1" ++ [0x00] ++ CBOR([bytes(m₀), bytes(m₁), ...])`
where `members` is sorted strictly ascending and deduplicated. -/
def closurePreimage (members : List Bytes) : Bytes :=
  closureDigestDomain ++ [0x00] ++ Cbor.encode (.array (members.map .bytes))

/-- Fail-closed canonical closure digest under an arbitrary byte-string hash
function `h`. -/
def closureDigestOfWith [DecidableEq α] (h : Bytes → Bytes) (g : Graph α) (fuel : List α → Nat)
    (enc : α → Bytes) (roots : List α) : Option Digest :=
  match Store.closure? g (fuel roots) roots with
  | none => none
  | some cl =>
    let members := sortDedupBytes (cl.map enc)
    if decide (members.length < Cbor.limit) &&
        members.all (fun b => decide (b.length < Cbor.limit)) then
      some ⟨h (closurePreimage members)⟩
    else none

/-- Fail-closed canonical BLAKE3-256 closure digest (`closureDigestOfWith Blake3.hash256`). -/
def closureDigestOf [DecidableEq α] (g : Graph α) (fuel : List α → Nat) (enc : α → Bytes)
    (roots : List α) : Option Digest :=
  closureDigestOfWith Blake3.hash256 g fuel enc roots

/-- Out-of-fuel closure computation fails closed with `none` (never aliasing
an uncomputed closure to the empty closure `roots = []`). -/
theorem closureDigestOf_none_of_closure_none [DecidableEq α] (g : Graph α) (fuel : List α → Nat)
    (enc : α → Bytes) (roots : List α) (hNone : Store.closure? g (fuel roots) roots = none) :
    closureDigestOf g fuel enc roots = none := by
  simp [closureDigestOf, closureDigestOfWith, hNone]

private theorem cbor_array_bytes_wellFormed {ms : List Bytes}
    (hLen : ms.length < Cbor.limit)
    (hElemLen : ∀ b ∈ ms, b.length < Cbor.limit) :
    Cbor.Value.wellFormed (.array (ms.map .bytes)) = true := by
  have hItems : ∀ (ls : List Bytes), (∀ b ∈ ls, b.length < Cbor.limit) →
      Cbor.wellFormedItems (ls.map .bytes) = true := by
    intro ls
    induction ls with
    | nil => intro _; rfl
    | cons b bs ih =>
      intro hB
      simp only [List.map_cons, Cbor.wellFormedItems, Cbor.Value.wellFormed, Bool.and_eq_true,
        decide_eq_true_eq]
      exact ⟨hB b List.mem_cons_self, ih fun x hx => hB x (List.mem_cons_of_mem _ hx)⟩
  have hDepth : Cbor.depthItems (ms.map .bytes) ≤ 1 :=
    Cbor.depthItems_map_le .bytes ms 1 fun _ _ => by simp [Cbor.Value.depth]
  simp only [Cbor.Value.wellFormed, List.length_map, Bool.and_eq_true, decide_eq_true_eq]
  exact ⟨⟨hLen, by simp [Cbor.maxCborDepth]; omega⟩, hItems ms hElemLen⟩

/-- **Non-Vacuous Closure-Digest Soundness (`closureDigestOfWith_sound`):**
Under any injective byte-string hash `h` (`Blake3.HashInjective h`, inhabited
by `Blake3.hashInjective_id`) and any injective encoding `enc`, `closureDigestOfWith h`
satisfies both closure-digest soundness laws with ZERO pigeonhole vacuities:
1. Reachable-set equivalence (`∀ o, Reachable g r₁ o ↔ Reachable g r₂ o`)
   implies identical digests `d₁ = d₂` (independent of root ordering,
   duplicates, or fuel choice);
2. Equal digests `d₁ = d₂` imply identical reachable sets! -/
theorem closureDigestOfWith_sound [DecidableEq α] {h : Bytes → Bytes} (hinj : Blake3.HashInjective h)
    (g : Graph α) (enc : α → Bytes) (hEncInj : ∀ a b, enc a = enc b → a = b) :
    (∀ (fuel₁ fuel₂ : List α → Nat) (r₁ r₂ : List α) (d₁ d₂ : Digest),
      closureDigestOfWith h g fuel₁ enc r₁ = some d₁ →
      closureDigestOfWith h g fuel₂ enc r₂ = some d₂ →
      (∀ o, Reachable g r₁ o ↔ Reachable g r₂ o) →
        d₁ = d₂) ∧
    (∀ (fuel₁ fuel₂ : List α → Nat) (r₁ r₂ : List α) (d : Digest),
      closureDigestOfWith h g fuel₁ enc r₁ = some d →
      closureDigestOfWith h g fuel₂ enc r₂ = some d →
        (∀ o, Reachable g r₁ o ↔ Reachable g r₂ o)) := by
  constructor
  · intro fuel₁ fuel₂ r₁ r₂ d₁ d₂ h1 h2 hSameReach
    unfold closureDigestOfWith at h1 h2
    cases hCl₁ : Store.closure? g (fuel₁ r₁) r₁ with
    | none => simp [hCl₁] at h1
    | some cl₁ =>
      cases hCl₂ : Store.closure? g (fuel₂ r₂) r₂ with
      | none => simp [hCl₂] at h2
      | some cl₂ =>
        rw [hCl₁] at h1; rw [hCl₂] at h2
        simp only at h1 h2
        split at h1
        · split at h2
          · simp only [Option.some.injEq] at h1 h2
            have hSpec₁ := Store.closure?_spec hCl₁
            have hSpec₂ := Store.closure?_spec hCl₂
            have hMemEq : ∀ b, b ∈ sortDedupBytes (cl₁.map enc) ↔ b ∈ sortDedupBytes (cl₂.map enc) := by
              intro b
              simp only [mem_sortDedupBytes, List.mem_map]
              constructor
              · rintro ⟨o, ho, rfl⟩
                exact ⟨o, (hSpec₂ o).mpr ((hSameReach o).mp ((hSpec₁ o).mp ho)), rfl⟩
              · rintro ⟨o, ho, rfl⟩
                exact ⟨o, (hSpec₁ o).mpr ((hSameReach o).mpr ((hSpec₂ o).mp ho)), rfl⟩
            have hListEq : sortDedupBytes (cl₁.map enc) = sortDedupBytes (cl₂.map enc) :=
              pairwise_lt_eq_of_mem_iff (sortDedupBytes_sorted _) (sortDedupBytes_sorted _) hMemEq
            rw [← h1, ← h2, hListEq]
          · cases h2
        · cases h1
  · intro fuel₁ fuel₂ r₁ r₂ d h1 h2
    unfold closureDigestOfWith at h1 h2
    cases hCl₁ : Store.closure? g (fuel₁ r₁) r₁ with
    | none => simp [hCl₁] at h1
    | some cl₁ =>
      cases hCl₂ : Store.closure? g (fuel₂ r₂) r₂ with
      | none => simp [hCl₂] at h2
      | some cl₂ =>
        rw [hCl₁] at h1; rw [hCl₂] at h2
        simp only at h1 h2
        split at h1
        · next hOk₁ =>
          split at h2
          · next hOk₂ =>
            simp only [Option.some.injEq] at h1 h2
            simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at hOk₁ hOk₂
            have hSpec₁ := Store.closure?_spec hCl₁
            have hSpec₂ := Store.closure?_spec hCl₂
            let ms₁ := sortDedupBytes (cl₁.map enc)
            let ms₂ := sortDedupBytes (cl₂.map enc)
            have hHashEq : h (closurePreimage ms₁) = h (closurePreimage ms₂) := by
              have hEq : (⟨h (closurePreimage ms₁)⟩ : Digest) =
                  ⟨h (closurePreimage ms₂)⟩ := h1.trans h2.symm
              exact congrArg Digest.bytes hEq
            have hPreEq : closurePreimage ms₁ = closurePreimage ms₂ := hinj hHashEq
            intro o
            have hCborEq : Cbor.encode (.array (ms₁.map .bytes)) =
                Cbor.encode (.array (ms₂.map .bytes)) := by
              simpa [closurePreimage] using hPreEq
            have hValEq := Cbor.encode_injective
              (cbor_array_bytes_wellFormed hOk₁.1 hOk₁.2)
              (cbor_array_bytes_wellFormed hOk₂.1 hOk₂.2) hCborEq
            have hMapEq : ms₁.map Cbor.Value.bytes = ms₂.map Cbor.Value.bytes :=
              Cbor.Value.array.inj hValEq
            have hMsEq : ms₁ = ms₂ := by
              have hInj : ∀ (a b : List Bytes), a.map Cbor.Value.bytes = b.map Cbor.Value.bytes → a = b := by
                intro a
                induction a with
                | nil => intro b hb; cases b <;> simp_all
                | cons x xs ih =>
                  intro b hb
                  cases b with
                  | nil => simp at hb
                  | cons y ys =>
                    simp only [List.map_cons, List.cons.injEq, Cbor.Value.bytes.injEq] at hb
                    rw [hb.1, ih ys hb.2]
              exact hInj ms₁ ms₂ hMapEq
            constructor
            · intro hR₁
              have hIn₁ : enc o ∈ ms₁ :=
                (mem_sortDedupBytes _ _).mpr (List.mem_map.mpr ⟨o, (hSpec₁ o).mpr hR₁, rfl⟩)
              have hIn₂ : enc o ∈ ms₂ := hMsEq ▸ hIn₁
              obtain ⟨o', ho', hEncEq⟩ := List.mem_map.mp ((mem_sortDedupBytes _ _).mp hIn₂)
              have hoEq : o' = o := hEncInj o' o hEncEq
              exact (hSpec₂ o).mp (hoEq ▸ ho')
            · intro hR₂
              have hIn₂ : enc o ∈ ms₂ :=
                (mem_sortDedupBytes _ _).mpr (List.mem_map.mpr ⟨o, (hSpec₂ o).mpr hR₂, rfl⟩)
              have hIn₁ : enc o ∈ ms₁ := hMsEq.symm ▸ hIn₂
              obtain ⟨o', ho', hEncEq⟩ := List.mem_map.mp ((mem_sortDedupBytes _ _).mp hIn₁)
              have hoEq : o' = o := hEncInj o' o hEncEq
              exact (hSpec₁ o).mp (hoEq ▸ ho')
          · cases h2
        · cases h1

/-- Non-vacuous specialization of `closureDigestOfWith_sound` directly to `α := Digest`
with `enc := Digest.bytes`. -/
theorem closureDigestOfWith_digest_sound {h : Bytes → Bytes} (hinj : Blake3.HashInjective h)
    (g : Graph Digest) :
    (∀ (fuel₁ fuel₂ : List Digest → Nat) (r₁ r₂ : List Digest) (d₁ d₂ : Digest),
      closureDigestOfWith h g fuel₁ Digest.bytes r₁ = some d₁ →
      closureDigestOfWith h g fuel₂ Digest.bytes r₂ = some d₂ →
      (∀ o, Reachable g r₁ o ↔ Reachable g r₂ o) →
        d₁ = d₂) ∧
    (∀ (fuel₁ fuel₂ : List Digest → Nat) (r₁ r₂ : List Digest) (d : Digest),
      closureDigestOfWith h g fuel₁ Digest.bytes r₁ = some d →
      closureDigestOfWith h g fuel₂ Digest.bytes r₂ = some d →
        (∀ o, Reachable g r₁ o ↔ Reachable g r₂ o)) :=
  closureDigestOfWith_sound hinj g Digest.bytes fun a b hEq => by cases a; cases b; cases hEq; rfl

/-- `closureDigestOfWith h g fuel enc` directly inhabits `ClosureDigestSound` for any
injective byte-string hash `h` and injective encoding `enc`. -/
theorem closureDigestOfWith_sound_contract [DecidableEq α] {h : Bytes → Bytes}
    (hinj : Blake3.HashInjective h) (g : Graph α) (fuel : List α → Nat)
    (enc : α → Bytes) (hEncInj : ∀ a b, enc a = enc b → a = b) :
    ClosureDigestSound g (closureDigestOfWith h g fuel enc) :=
  let ⟨hInv, hBind⟩ := closureDigestOfWith_sound hinj g enc hEncInj
  ⟨fun r₁ r₂ d₁ d₂ h1 h2 hReach => hInv fuel fuel r₁ r₂ d₁ d₂ h1 h2 hReach,
   fun r₁ r₂ d h1 h2 => hBind fuel fuel r₁ r₂ d h1 h2⟩

/-- Non-vacuous specialization of `closureDigestOfWith_sound_contract` directly to
`α := Digest` with `enc := Digest.bytes`. -/
theorem closureDigestOfWith_digest_sound_contract {h : Bytes → Bytes}
    (hinj : Blake3.HashInjective h) (g : Graph Digest) (fuel : List Digest → Nat) :
    ClosureDigestSound g (closureDigestOfWith h g fuel Digest.bytes) :=
  closureDigestOfWith_sound_contract hinj g fuel Digest.bytes fun a b hEq => by
    cases a; cases b; cases hEq; rfl

/-- Concrete uninhabited-hypothesis sanity witness: `closureDigestOfWith id` unconditionally
inhabits `ClosureDigestSound` for every graph `g` and fuel function `fuel`. -/
theorem closureDigestOfWith_id_digest_sound_contract (g : Graph Digest) (fuel : List Digest → Nat) :
    ClosureDigestSound g (closureDigestOfWith id g fuel Digest.bytes) :=
  closureDigestOfWith_digest_sound_contract Blake3.hashInjective_id g fuel

/-- Exact-preimage collision corollary for concrete BLAKE3 `closureDigestOf`:
equal closure digests either prove identical reachable sets or yield an explicit
BLAKE3 collision between the two exact canonical closure preimages. -/
theorem closureDigestOf_eq_or_collides [DecidableEq α] (g : Graph α) (enc : α → Bytes)
    (hEncInj : ∀ a b, enc a = enc b → a = b)
    {fuel₁ fuel₂ : List α → Nat} {r₁ r₂ : List α} {cl₁ cl₂ : List α} {d : Digest}
    (hCl₁ : Store.closure? g (fuel₁ r₁) r₁ = some cl₁)
    (hCl₂ : Store.closure? g (fuel₂ r₂) r₂ = some cl₂)
    (h1 : closureDigestOf g fuel₁ enc r₁ = some d)
    (h2 : closureDigestOf g fuel₂ enc r₂ = some d) :
    (∀ o, Reachable g r₁ o ↔ Reachable g r₂ o) ∨
      Blake3.Collides Blake3.hash256
        (closurePreimage (sortDedupBytes (cl₁.map enc)))
        (closurePreimage (sortDedupBytes (cl₂.map enc))) := by
  unfold closureDigestOf closureDigestOfWith at h1 h2
  rw [hCl₁] at h1; rw [hCl₂] at h2
  simp only at h1 h2
  split at h1
  · next hOk₁ =>
    split at h2
    · next hOk₂ =>
      simp only [Option.some.injEq] at h1 h2
      have hHashEq : Blake3.hash256 (closurePreimage (sortDedupBytes (cl₁.map enc))) =
          Blake3.hash256 (closurePreimage (sortDedupBytes (cl₂.map enc))) :=
        congrArg Digest.bytes (h1.trans h2.symm)
      by_cases hPre : closurePreimage (sortDedupBytes (cl₁.map enc)) =
          closurePreimage (sortDedupBytes (cl₂.map enc))
      · refine .inl fun o => ?_
        have hId1 : closureDigestOfWith id g fuel₁ enc r₁ =
            some ⟨closurePreimage (sortDedupBytes (cl₁.map enc))⟩ := by
          simp [closureDigestOfWith, hCl₁, hOk₁]
        have hId2 : closureDigestOfWith id g fuel₂ enc r₂ =
            some ⟨closurePreimage (sortDedupBytes (cl₁.map enc))⟩ := by
          simp [closureDigestOfWith, hCl₂, hOk₂, hPre]
        exact (closureDigestOfWith_sound Blake3.hashInjective_id g enc hEncInj).2
          fuel₁ fuel₂ r₁ r₂ _ hId1 hId2 o
      · exact .inr ⟨hPre, hHashEq⟩
    · cases h2
  · cases h1

/-- **Canonical Closure Digest Under Reachable-Set Equivalence:**
Under `ClosureDigestSound g computeClosureDigest`, whenever an allowed
promotion has `computeClosureDigest req.closureRoots = some d`, `d` agrees
canonically with `computeClosureDigest (variantObjects req.srcVariant)` and
`computeClosureDigest (variantObjects (promotedVariant ...))` (whenever they
succeed), AND every attached endorsement carrying `e.target.closureDigest =
some dEnd` has `dEnd = d` and agrees with both canonical digests. -/
theorem promote_closure_digest_canonical [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {catalogId : Bytes} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Option Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α} {d : Digest}
    (hSound : ClosureDigestSound g computeClosureDigest)
    (hAllow : PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget catalogId tm
      packDomain packDigest g variantObjects computeClosureDigest s req)
    (hDig : computeClosureDigest req.closureRoots = some d) :
    let dstVar := promotedVariant hash authScheme req s.storeNow
    (∀ dSrc, computeClosureDigest (variantObjects req.srcVariant) = some dSrc → d = dSrc) ∧
    (∀ dDst, computeClosureDigest (variantObjects dstVar) = some dDst → d = dDst) ∧
    (∀ e ∈ req.dstEndorsements, ∀ dEnd, e.target.closureDigest = some dEnd →
      dEnd = d ∧
      (∀ dSrc, computeClosureDigest (variantObjects req.srcVariant) = some dSrc → dEnd = dSrc) ∧
      (∀ dDst, computeClosureDigest (variantObjects dstVar) = some dDst → dEnd = dDst)) := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hEnds, hWriter, _, _, _, _⟩ := hAllow
  cases hFind : s.writers.find? fun w => w.domain == req.dstDomain && w.writerId == req.promoterWriterId with
  | none => rw [hFind] at hWriter; exact False.elim hWriter
  | some w =>
    rw [hFind] at hWriter
    have hEqSrc : ∀ dSrc, computeClosureDigest (variantObjects req.srcVariant) = some dSrc → d = dSrc :=
      fun dSrc hSrc => hSound.1 req.closureRoots (variantObjects req.srcVariant) d dSrc hDig hSrc hWriter.2.2.2.1
    have hEqDst : ∀ dDst, computeClosureDigest (variantObjects (promotedVariant hash authScheme req s.storeNow)) =
        some dDst → d = dDst :=
      fun dDst hDst =>
        hSound.1 req.closureRoots (variantObjects (promotedVariant hash authScheme req s.storeNow))
          d dDst hDig hDst hWriter.2.2.2.2.1
    refine ⟨hEqSrc, hEqDst, fun e he dEnd hd => ?_⟩
    have hReqEq : computeClosureDigest req.closureRoots = some dEnd :=
      (hEnds e he).2.2.2.2.2.2.2.1 dEnd hd
    have hD : dEnd = d := Option.some.inj (hReqEq.symm.trans hDig)
    exact ⟨hD, fun dSrc hSrc => hD.trans (hEqSrc dSrc hSrc), fun dDst hDst => hD.trans (hEqDst dDst hDst)⟩

/-- **Rejects Endorsements Pinned to a Different Reachable Closure:**
Under `ClosureDigestSound g computeClosureDigest`, if any attached endorsement
`e ∈ req.dstEndorsements` pins `e.target.closureDigest = some dOther` where
`computeClosureDigest otherRoots = some dOther` and `otherRoots` does NOT have
the same reachable closure under `g` as `variantObjects req.srcVariant`, then
promotion is unconditionally refused! -/
theorem promote_rejects_different_reachable_closure [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {catalogId : Bytes} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Option Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    {e : Endorsement} {otherRoots : List α} {dOther : Digest}
    (hSound : ClosureDigestSound g computeClosureDigest)
    (he : e ∈ req.dstEndorsements)
    (hOther : computeClosureDigest otherRoots = some dOther)
    (hDig : e.target.closureDigest = some dOther)
    (hDiffClosure : ¬ ∀ o, Reachable g otherRoots o ↔ Reachable g (variantObjects req.srcVariant) o) :
    ¬ PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget catalogId tm
      packDomain packDigest g variantObjects computeClosureDigest s req := by
  intro hAllow
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hEnds, hWriter, _, _, _, _⟩ := hAllow
  have hReqDig : computeClosureDigest req.closureRoots = some dOther :=
    (hEnds e he).2.2.2.2.2.2.2.1 dOther hDig
  cases hFind : s.writers.find? fun w => w.domain == req.dstDomain && w.writerId == req.promoterWriterId with
  | none => rw [hFind] at hWriter; exact False.elim hWriter
  | some w =>
    rw [hFind] at hWriter
    have hSame := hSound.2 otherRoots req.closureRoots dOther hOther hReqDig
    exact hDiffClosure fun o => (hSame o).trans (hWriter.2.2.2.1 o)

/-- **Closure-Digest Binding & Fail-Closed Refusal on Promotion Endorsements:**
If any attached endorsement `e ∈ req.dstEndorsements` binds
`e.target.closureDigest = some d` while `computeClosureDigest req.closureRoots ≠
some d` (either a mismatched digest OR fail-closed `none`), promotion is
unconditionally refused! -/
theorem promote_rejects_mismatched_closure_digest [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {catalogId : Bytes} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Option Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    {e : Endorsement} {d : Digest}
    (he : e ∈ req.dstEndorsements)
    (hDig : e.target.closureDigest = some d)
    (hMismatch : computeClosureDigest req.closureRoots ≠ some d) :
    ¬ PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget catalogId tm
      packDomain packDigest g variantObjects computeClosureDigest s req := by
  intro hAllow
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hEnds, _⟩ := hAllow
  exact hMismatch ((hEnds e he).2.2.2.2.2.2.2.1 d hDig)

/-- **Authentic Promoter `origin.*` Non-Spoofing:** Every `origin.*` label on
`promotedVariant` comes strictly from the promoter's issuer-signed root token
claims (`req.promoterToken.root.claims`) — never copied from the private source
variant's labels. -/
theorem promote_origin_claims_authentic (hash : Hash) (authScheme : Authz.Scheme)
    (req : PromotionRequest ι α) (serverNow : Nat) (l : ScopedLabel)
    (hl : l ∈ (promotedVariant hash authScheme req serverNow).labels) :
    l.scope = .origin ∧ (l.key, l.value) ∈ req.promoterToken.root.claims := by
  simp only [promotedVariant, List.mem_map] at hl
  obtain ⟨kv, hKvMem, rfl⟩ := hl
  have hInClaims : kv ∈ req.promoterToken.root.claims := by
    have hSort : ∀ (ls : List Multimap.Label), kv ∈ Multimap.sortLabels ls → kv ∈ ls := by
      intro ls
      induction ls with
      | nil => intro h; cases h
      | cons hd tl ih =>
        intro h
        unfold Multimap.sortLabels at h
        have hMemMerge : ∀ (a b : List Multimap.Label), kv ∈ Multimap.mergeLabels a b →
            kv ∈ a ∨ kv ∈ b := by
          intro a
          induction a with
          | nil => intro b hb; exact .inr (by simpa [Multimap.mergeLabels] using hb)
          | cons x xs iha =>
            intro b
            induction b with
            | nil => intro hx; exact .inl (by simpa [Multimap.mergeLabels] using hx)
            | cons y ys ihb =>
              intro hM
              unfold Multimap.mergeLabels at hM
              split at hM
              · rcases List.mem_cons.mp hM with rfl | hTl
                · exact .inl List.mem_cons_self
                · rcases iha (y :: ys) hTl with h1 | h2
                  · exact .inl (List.mem_cons_of_mem _ h1)
                  · exact .inr h2
              · split at hM
                · rcases List.mem_cons.mp hM with rfl | hTl
                  · exact .inr List.mem_cons_self
                  · rcases ihb hTl with h1 | h2
                    · exact .inl h1
                    · exact .inr (List.mem_cons_of_mem _ h2)
                · rcases List.mem_cons.mp hM with rfl | hTl
                  · exact .inl List.mem_cons_self
                  · rcases iha ys hTl with h1 | h2
                    · exact .inl (List.mem_cons_of_mem _ h1)
                    · exact .inr (List.mem_cons_of_mem _ h2)
        rcases hMemMerge [hd] (Multimap.sortLabels tl) h with hHd | hTl
        · exact List.mem_cons.mpr (.inl (List.mem_singleton.mp hHd))
        · exact List.mem_cons.mpr (.inr (ih hTl))
    exact hSort _ hKvMem
  exact ⟨rfl, hInClaims⟩

/-- **`promotedVariant` Agrees with `Wal.attributeSegment` + `Multimap.recordOfAttributed` (P1-1):**
When `req.dstSegment` carries `[req.srcEntry]` under `(req.dstDomain, req.promoterToken)`,
pulling and attributing `req.dstSegment` at `serverNow` via `Wal.attributeSegment`
and converting via `Multimap.recordOfAttributed` yields a single record whose
`rkey` and `val` fields (`ns`, `key`, `variantId`, `contentId`,
`unsignedPayloadHash`, `writerTokenId`, `metadata`, `attestedAt = min
req.srcEntry.attestedAt serverNow`, and `originClaims`) match `promotedVariant`
identically! -/
theorem promotedVariant_agrees_with_attributed (hash : Hash) (authScheme : Authz.Scheme)
    (req : PromotionRequest ι α) (serverNow : Nat)
    (hDom : req.dstSegment.header.domain = req.dstDomain)
    (hTok : req.dstSegment.header.token = req.promoterToken)
    (hEntries : req.dstSegment.entries = [req.srcEntry])
    (hEntryLive : req.srcEntry.kind = .live) :
    let ps : Wal.PulledSegment :=
      { segment := req.dstSegment, keySeq := req.dstSegment.header.seq, serverCreatedAt := serverNow }
    let recs := (Wal.attributeSegment ps).map (Multimap.recordOfAttributed hash authScheme)
    let dstVar := promotedVariant hash authScheme req serverNow
    ∃ rec, recs = [rec] ∧
      rec.rkey.ns = dstVar.ns ∧
      rec.rkey.key = dstVar.key ∧
      rec.rkey.variantId = dstVar.variantId ∧
      rec.val.contentId = dstVar.contentId ∧
      rec.val.unsignedPayloadHash = dstVar.unsignedPayloadHash ∧
      rec.val.writerTokenId = dstVar.writerTokenId ∧
      rec.val.metadata = dstVar.metadata ∧
      rec.val.attestedAt = dstVar.attestedAt ∧
      rec.val.attestedAt = Wal.effectiveAttestedAt req.srcEntry serverNow ∧
      rec.val.kind = dstVar.kind ∧
      rec.val.originClaims.map (fun kv => ScopedLabel.mk .origin kv.1 kv.2) = dstVar.labels := by
  refine ⟨Multimap.recordOfAttributed hash authScheme
      { domain := req.dstDomain
        writerId := req.dstSegment.header.writerId
        seq := req.dstSegment.header.seq
        segmentHash := Wal.segmentHash req.dstSegment
        serverCreatedAt := serverNow
        token := req.promoterToken
        signer := req.dstSegment.header.signer
        entry := req.srcEntry
        effectiveAttestedAt := Wal.effectiveAttestedAt req.srcEntry serverNow },
    ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · simp [Wal.attributeSegment, hEntries, hDom, hTok]
  · rfl
  · rfl
  · rfl
  · rfl
  · rfl
  · rfl
  · rfl
  · rfl
  · rfl
  · simp [Multimap.recordOfAttributed, Multimap.recordOfAttributedWith, promotedVariant, hEntryLive]
  · rfl

/-- **Tombstone Promotion Blocked (`promote_blocks_tombstone`):**
Promotion is unconditionally refused if `req.srcVariant` is a `.tombstone`, if
`req.srcEntry` is a `.tombstone`, OR if ANY non-recalled superseding `.tombstone`
exists for `req.srcVariant` in the authoritative live view (latest accepted
manifest or uncompacted valid WAL) of `req.srcDomain`! -/
theorem promote_blocks_tombstone [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {catalogId : Bytes} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Option Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    (hTomb :
      req.srcVariant.kind = .tombstone ∨
      req.srcEntry.kind = .tombstone ∨
      (∃ m ∈ acceptedManifestsIn s req.srcDomain, m.manifest.seq = s.latestSeq req.srcDomain ∧
        ∃ t ∈ m.variants, isRecalled (effectiveRecalls s req.srcDomain) t = false ∧
          Multimap.Retention.tombstoneSupersedes t req.srcVariant = true) ∨
      (∃ w ∈ s.wals, Collect.Catalog.uncompactedValidWal s req.srcDomain w = true ∧
        ∃ t ∈ w.variants, isRecalled (effectiveRecalls s req.srcDomain) t = false ∧
          Multimap.Retention.tombstoneSupersedes t req.srcVariant = true)) :
    ¬ PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget catalogId tm
      packDomain packDigest g variantObjects computeClosureDigest s req := by
  intro hAllow
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _,
    hVarLive, hEntryLive, hNoManTomb, hNoWalTomb⟩ := hAllow
  rcases hTomb with hV | hE | ⟨m, hm, hmSeq, t, ht, hNotRec, hSup⟩ | ⟨w, hw, hValid, t, ht, hNotRec, hSup⟩
  · rw [hVarLive] at hV; cases hV
  · rw [hEntryLive] at hE; cases hE
  · rw [hNoManTomb m hm hmSeq t ht hNotRec] at hSup; cases hSup
  · rw [hNoWalTomb w hw hValid t ht hNotRec] at hSup; cases hSup

/-- **Superseded Manifest Resurrection Blocked (`promote_blocks_superseded_manifest_resurrection`):**
If `req.srcVariant` appears ONLY in superseded manifests (`m.manifest.seq < s.latestSeq req.srcDomain`,
even if still `ManifestLive` because of a slow writer's `baseL1Epoch` pin!) and
not in the latest accepted manifest or any uncompacted valid WAL of
`req.srcDomain`, promotion is unconditionally refused! -/
theorem promote_blocks_superseded_manifest_resurrection [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {catalogId : Bytes} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Option Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    (hOnlySuperseded : ∀ m ∈ acceptedManifestsIn s req.srcDomain,
      req.srcVariant ∈ m.variants → m.manifest.seq < s.latestSeq req.srcDomain)
    (hNoValidWal : ∀ w ∈ s.wals,
      Collect.Catalog.uncompactedValidWal s req.srcDomain w = true →
      req.srcVariant ∉ w.variants) :
    ¬ PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget catalogId tm
      packDomain packDigest g variantObjects computeClosureDigest s req := by
  intro hAllow
  rcases hAllow.1 with ⟨m, hm, hSeq, hIn⟩ | ⟨w, hw, hValid, hIn⟩
  · have hLt := hOnlySuperseded m hm hIn
    omega
  · exact hNoValidWal w hw hValid hIn

/-- **Corrupt, Quarantined, or Compacted WAL Promotion Blocked
(`promote_blocks_corrupt_or_quarantined_wal`):**
If `req.srcVariant` is absent from the latest accepted manifest of
`req.srcDomain` AND every WAL `w ∈ s.wals` in `req.srcDomain` containing
`req.srcVariant` is corrupt (`w.corrupt = true`), quarantined
(`w.quarantinedAt.isSome = true`), or already compacted
(`w.segment.header.seq ≤ (prev.manifest.watermarkOf w.writer).seq`), promotion
is unconditionally refused! -/
theorem promote_blocks_corrupt_or_quarantined_wal [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {catalogId : Bytes} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Option Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    (hNotInLatest : ∀ m ∈ acceptedManifestsIn s req.srcDomain,
      m.manifest.seq = s.latestSeq req.srcDomain → req.srcVariant ∉ m.variants)
    (hOnlyBadWal : ∀ w ∈ s.wals, w.domain = req.srcDomain → req.srcVariant ∈ w.variants →
      w.corrupt = true ∨
      w.quarantinedAt.isSome = true ∨
      (∃ prev, Collect.Catalog.latestAcceptedManifestIn s req.srcDomain = some prev ∧
        w.segment.header.seq ≤ (prev.manifest.watermarkOf w.writer).seq)) :
    ¬ PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget catalogId tm
      packDomain packDigest g variantObjects computeClosureDigest s req := by
  intro hAllow
  rcases hAllow.1 with ⟨m, hm, hSeq, hIn⟩ | ⟨w, hw, hValid, hIn⟩
  · exact hNotInLatest m hm hSeq hIn
  · unfold Collect.Catalog.uncompactedValidWal at hValid
    simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hValid
    obtain ⟨⟨⟨hDom, hNotCorrupt⟩, hNotQuar⟩, hUncomp⟩ := hValid
    rcases hOnlyBadWal w hw hDom hIn with hCorr | hQuar | ⟨prev, hLatest, hComp⟩
    · rw [hCorr] at hNotCorrupt; cases hNotCorrupt
    · cases hQ : w.quarantinedAt with
      | none => simp [hQ] at hQuar
      | some _ => simp [hQ] at hNotQuar
    · rw [hLatest] at hUncomp
      simp only [decide_eq_true_eq] at hUncomp
      omega

/-- **Content & Closure Equivalence Across Promotion:**
Promoting `req` preserves the exact `(ns, key, contentId, metadata)` of
`req.srcVariant`, re-derives `variantId` and `unsignedPayloadHash` for
`req.dstDomain`, clamps `attestedAt := Wal.effectiveAttestedAt req.srcEntry s.storeNow`,
and guarantees every object `o` reachable from `req.closureRoots` (and hence
from `variantObjects req.srcVariant`) is readable in `req.dstDomain` in the
post-promotion store! -/
theorem promote_preserves_content_equivalence [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {catalogId : Bytes} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Option Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    (hAllow : PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget catalogId tm
      packDomain packDigest g variantObjects computeClosureDigest s req) :
    let dstVar := promotedVariant hash authScheme req s.storeNow
    dstVar.ns = req.srcVariant.ns ∧
    dstVar.key = req.srcVariant.key ∧
    dstVar.contentId = req.srcVariant.contentId ∧
    dstVar.metadata = req.srcVariant.metadata ∧
    dstVar.attestedAt = Wal.effectiveAttestedAt req.srcEntry s.storeNow ∧
    dstVar.variantId = Wal.computeVariantId req.dstDomain (req.promoterToken.id hash authScheme) req.srcEntry ∧
    dstVar.unsignedPayloadHash = Wal.computeUnsignedPayloadHash req.dstDomain req.srcEntry ∧
    (∀ o, Reachable g req.closureRoots o →
      ReadableIn packDomain req.dstDomain (promoteApply hash authScheme tm s req).packs o) ∧
    (∀ o, Reachable g (variantObjects req.srcVariant) o →
      ReadableIn packDomain req.dstDomain (promoteApply hash authScheme tm s req).packs o) := by
  obtain ⟨_, hNs, hKey, hCid, hMeta, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hWriter, _, _, _, _⟩ := hAllow
  refine ⟨hNs.symm, hKey.symm, hCid.symm, hMeta.symm, rfl, rfl, rfl, ?_, ?_⟩
  · intro o hReach
    cases hFind : s.writers.find? fun w => w.domain == req.dstDomain && w.writerId == req.promoterWriterId with
    | none => rw [hFind] at hWriter; exact False.elim hWriter
    | some w =>
      rw [hFind] at hWriter
      obtain ⟨p, hp, hMay, _, ho⟩ := hWriter.2.2.2.2.2 o hReach
      exact ⟨p, by simpa [promoteApply, catalogApply, hFind] using hp, hMay, ho⟩
  · intro o hReach
    cases hFind : s.writers.find? fun w => w.domain == req.dstDomain && w.writerId == req.promoterWriterId with
    | none => rw [hFind] at hWriter; exact False.elim hWriter
    | some w =>
      rw [hFind] at hWriter
      obtain ⟨p, hp, hMay, _, ho⟩ := hWriter.2.2.2.2.2 o ((hWriter.2.2.2.1 o).mpr hReach)
      exact ⟨p, by simpa [promoteApply, catalogApply, hFind] using hp, hMay, ho⟩

end Terrane.Domains.CatalogPromote
