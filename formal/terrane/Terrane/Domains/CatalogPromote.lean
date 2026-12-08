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
   `req.srcVariant` MUST actually exist in a live accepted manifest or stored
   WAL of `req.srcDomain`, MUST cryptographically match `req.srcEntry` under
   `req.srcDomain` (`unsignedPayloadHash` and `variantId`), and MUST NOT be
   recalled in EITHER `effectiveRecalls s req.srcDomain` OR `effectiveRecalls s req.dstDomain`!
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
open Terrane.Collect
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
    metadata := req.srcEntry.metadata }

/-- Predicate checking whether a cross-domain catalog promotion request `req` is
permitted in unified catalog state `s`. `computeClosureDigest` deterministically
computes the closure digest of `req.closureRoots` so any endorsement carrying
`e.target.closureDigest = some d` MUST bind the actual promoted closure rather
than an unconstrained caller-supplied digest. -/
def PromotionAllowed [DecidableEq ι] (hash : Hash) (sigScheme : Format.Commit.Scheme)
    (authScheme : Authz.Scheme) (issuers : List Authz.Key) (trustedEndorsers : List Bytes)
    (budget : Wal.Budget) (storeId : Bytes) (epochs : Domain → Path → Nat)
    (tm : CatalogTiming) (packDomain : ι → Domain) (packDigest : ι → Digest)
    (g : Graph α) (variantObjects : Variant → List α)
    (computeClosureDigest : List α → Digest)
    (s : CatalogState ι α) (req : PromotionRequest ι α) : Prop :=
  let dstVar := promotedVariant hash authScheme req s.storeNow
  -- 1. Source variant is actually live in `s` under `req.srcDomain`
  ((∃ m ∈ acceptedManifestsIn s req.srcDomain, ManifestLive tm s m ∧ req.srcVariant ∈ m.variants) ∨
   (∃ w ∈ s.wals, w.domain = req.srcDomain ∧ req.srcVariant ∈ w.variants)) ∧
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
    req.dstSegment.header.storeId = storeId ∧
    req.dstSegment.header.domain = req.dstDomain ∧
    req.dstSegment.header.writerId = req.promoterWriterId ∧
    req.dstSegment.header.token = req.promoterToken ∧
    (Format.Token.Message.root req.promoterToken.root).wellFormed = true ∧
    s.storeNow < req.promoterToken.root.expiry ∧
    Wal.validateSegment sigScheme authScheme issuers budget storeId req.dstDomain
      epochs { segment := req.dstSegment, keySeq := req.dstSegment.header.seq, serverCreatedAt := s.storeNow } = true ∧
    req.dstSegment.entries = [req.srcEntry] ∧
    req.dstSegment.header.deltaPacks = req.copiedDeltaPacks.map (fun pn => (packDigest pn.1.id, pn.2)) ∧
  -- 5. Optional endorsements are strictly authenticated and bound to `(storeId, dstDomain, ns, key, contentId, computeClosureDigest req.closureRoots)`
    (∀ e ∈ req.dstEndorsements,
      e.wellFormed = true ∧
      e.liveAt s.storeNow = true ∧
      e.target.storeId = storeId ∧
      e.target.domain = req.dstDomain ∧
      e.target.ns = req.srcEntry.ns ∧
      e.target.key = req.srcEntry.key ∧
      e.target.contentId = req.srcEntry.contentId ∧
      (∀ d, e.target.closureDigest = some d → d = computeClosureDigest req.closureRoots) ∧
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
      ∀ old ∈ s.packs, old.id ≠ pn.1.id)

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
    {budget : Wal.Budget} {storeId : Bytes} {epochs : Domain → Path → Nat}
    {tm : CatalogTiming} {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    (hAllow : PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget storeId epochs tm
      packDomain packDigest g variantObjects computeClosureDigest s req) :
    CatalogStep hash authScheme tm packDomain g variantObjects s
      (promoteApply hash authScheme tm s req) := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, hSegTok, hRootWf, hTokExp, _, _, _, _,
    hWriter, hWalSeqFresh, hNodup, hPacks⟩ := hAllow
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
    {budget : Wal.Budget} {storeId : Bytes} {epochs : Domain → Path → Nat}
    {tm : CatalogTiming} (valid : tm.Valid) {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    (hAllow : PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget storeId epochs tm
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
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {storeId : Bytes}
    {epochs : Domain → Path → Nat} {tm : CatalogTiming} (valid : tm.Valid)
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    (inv : CatalogInv hash authScheme tm packDomain g variantObjects s)
    (hAllow : PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget storeId epochs tm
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
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hWriter, _, _, _⟩ := hAllow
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
        .inr (.inr (.inl ⟨wal, by simp [wal, promoteApply, catalogApply, hFind], hPublic, hReach⟩))
      exact hPubClosed o hWalRoot
    exact ⟨hPubClosed, hClosPub, fun o hReach => hClosPub o ((hWriter.2.2.2.1 o).mpr hReach)⟩

/-- **Zero Cross-Domain Recall Laundering (General / `.contentDigest`):**
If `req.srcVariant` is recalled in `effectiveRecalls s req.srcDomain` (including
ANY `.contentDigest` recall on `req.srcVariant.contentId` in `srcDomain`!) OR in
`effectiveRecalls s req.dstDomain`, promotion is unconditionally refused! -/
theorem promote_blocks_recalled_content [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {storeId : Bytes}
    {epochs : Domain → Path → Nat} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    (hRecalled :
      isRecalled (effectiveRecalls s req.srcDomain) req.srcVariant = true ∨
      isRecalled (effectiveRecalls s req.dstDomain) req.srcVariant = true) :
    ¬ PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget storeId epochs tm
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
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {storeId : Bytes}
    {epochs : Domain → Path → Nat} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    {r : RecallEntry}
    (hr : r ∈ (effectiveRecalls s req.srcDomain).entries)
    (hTarget : r.target = .unsignedPayload (Wal.computeUnsignedPayloadHash req.srcDomain req.srcEntry)) :
    ¬ PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget storeId epochs tm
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
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {storeId : Bytes}
    {epochs : Domain → Path → Nat} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    {r : RecallEntry} {exp : Nat}
    (hr : r ∈ (effectiveRecalls s req.srcDomain).entries)
    (hTarget : r.target = .tokenId req.srcVariant.writerTokenId exp) :
    ¬ PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget storeId epochs tm
      packDomain packDigest g variantObjects computeClosureDigest s req := by
  intro hAllow
  obtain ⟨_, _, _, _, _, _, _, hNotSrc, _⟩ := hAllow
  have hRec : isRecalled (effectiveRecalls s req.srcDomain) req.srcVariant = true :=
    List.any_eq_true.mpr ⟨r, hr, by simp [RecallEntry.matches, hTarget]⟩
  rw [hNotSrc] at hRec
  cases hRec

/-- Soundness contract on a closure-digest function `computeClosureDigest`:
1. **Reachability invariance:** any two root lists `r₁, r₂` with the exact same
   reachable object set under `g` produce the SAME digest (so reordering,
   duplicating, or listing redundant reachable objects cannot perturb the
   digest);
2. **Exact closure binding:** any two root lists producing the same digest
   either have the exact same reachable object set under `g` or constructively
   exhibit a `Blake3Collision` (ruling out degenerate or constant digest
   functions). -/
def ClosureDigestSound (g : Graph α) (computeClosureDigest : List α → Digest) : Prop :=
  (∀ r₁ r₂ : List α,
    (∀ o, Reachable g r₁ o ↔ Reachable g r₂ o) →
      computeClosureDigest r₁ = computeClosureDigest r₂) ∧
  (∀ r₁ r₂ : List α,
    computeClosureDigest r₁ = computeClosureDigest r₂ →
      (∀ o, Reachable g r₁ o ↔ Reachable g r₂ o) ∨ Blake3Collision)

/-- **Canonical Closure Digest Under Reachable-Set Equivalence:**
Under `ClosureDigestSound g computeClosureDigest`, every allowed promotion binds
`computeClosureDigest req.closureRoots` canonically to BOTH
`computeClosureDigest (variantObjects req.srcVariant)` and
`computeClosureDigest (variantObjects (promotedVariant ...))`, AND every
attached endorsement carrying `e.target.closureDigest = some d` equals both
canonical digests (independent of root ordering or duplicates in `req.closureRoots`). -/
theorem promote_closure_digest_canonical [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {storeId : Bytes}
    {epochs : Domain → Path → Nat} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    (hSound : ClosureDigestSound g computeClosureDigest)
    (hAllow : PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget storeId epochs tm
      packDomain packDigest g variantObjects computeClosureDigest s req) :
    let dstVar := promotedVariant hash authScheme req s.storeNow
    computeClosureDigest req.closureRoots = computeClosureDigest (variantObjects req.srcVariant) ∧
    computeClosureDigest req.closureRoots = computeClosureDigest (variantObjects dstVar) ∧
    (∀ e ∈ req.dstEndorsements, ∀ d, e.target.closureDigest = some d →
      d = computeClosureDigest (variantObjects req.srcVariant) ∧
      d = computeClosureDigest (variantObjects dstVar)) := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hEnds, hWriter, _, _, _⟩ := hAllow
  cases hFind : s.writers.find? fun w => w.domain == req.dstDomain && w.writerId == req.promoterWriterId with
  | none => rw [hFind] at hWriter; exact False.elim hWriter
  | some w =>
    rw [hFind] at hWriter
    have hEqSrc : computeClosureDigest req.closureRoots =
        computeClosureDigest (variantObjects req.srcVariant) :=
      hSound.1 req.closureRoots (variantObjects req.srcVariant) hWriter.2.2.2.1
    have hEqDst : computeClosureDigest req.closureRoots =
        computeClosureDigest (variantObjects (promotedVariant hash authScheme req s.storeNow)) :=
      hSound.1 req.closureRoots (variantObjects (promotedVariant hash authScheme req s.storeNow))
        hWriter.2.2.2.2.1
    refine ⟨hEqSrc, hEqDst, fun e he d hd => ?_⟩
    have hD := (hEnds e he).2.2.2.2.2.2.2.1 d hd
    exact ⟨hD.trans hEqSrc, hD.trans hEqDst⟩

/-- **Rejects Endorsements Pinned to a Different Reachable Closure:**
Under `ClosureDigestSound g computeClosureDigest`, if any attached endorsement
`e ∈ req.dstEndorsements` pins `e.target.closureDigest = some (computeClosureDigest otherRoots)`
where `otherRoots` does NOT have the same reachable closure under `g` as
`variantObjects req.srcVariant`, then either promotion is refused or a
`Blake3Collision` is constructively exhibited! -/
theorem promote_rejects_different_reachable_closure [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {storeId : Bytes}
    {epochs : Domain → Path → Nat} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    {e : Endorsement} {otherRoots : List α}
    (hSound : ClosureDigestSound g computeClosureDigest)
    (he : e ∈ req.dstEndorsements)
    (hDig : e.target.closureDigest = some (computeClosureDigest otherRoots))
    (hDiffClosure : ¬ ∀ o, Reachable g otherRoots o ↔ Reachable g (variantObjects req.srcVariant) o) :
    (¬ PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget storeId epochs tm
      packDomain packDigest g variantObjects computeClosureDigest s req) ∨ Blake3Collision := by
  by_cases hAllow : PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget
      storeId epochs tm packDomain packDigest g variantObjects computeClosureDigest s req
  · have hCanon := promote_closure_digest_canonical hSound hAllow
    have hEq := (hCanon.2.2 e he (computeClosureDigest otherRoots) hDig).1
    rcases hSound.2 otherRoots (variantObjects req.srcVariant) hEq with hSame | hColl
    · exact absurd hSame hDiffClosure
    · exact .inr hColl
  · exact .inl hAllow

/-- **Closure-Digest Binding on Promotion Endorsements:**
If any attached endorsement `e ∈ req.dstEndorsements` binds `e.target.closureDigest = some d`
where `d ≠ computeClosureDigest req.closureRoots`, promotion is unconditionally refused —
preventing an attacker from attaching a clean-closure endorsement to a compromised closure! -/
theorem promote_rejects_mismatched_closure_digest [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {storeId : Bytes}
    {epochs : Domain → Path → Nat} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    {e : Endorsement} {d : Digest}
    (he : e ∈ req.dstEndorsements)
    (hDig : e.target.closureDigest = some d)
    (hMismatch : d ≠ computeClosureDigest req.closureRoots) :
    ¬ PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget storeId epochs tm
      packDomain packDigest g variantObjects computeClosureDigest s req := by
  intro hAllow
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hEnds, _⟩ := hAllow
  have hEq := (hEnds e he).2.2.2.2.2.2.2.1 d hDig
  exact hMismatch hEq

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
    (hEntries : req.dstSegment.entries = [req.srcEntry]) :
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
      rec.val.attestedAt = min req.srcEntry.attestedAt serverNow ∧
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
    ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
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
  · rfl

/-- **Content & Closure Equivalence Across Promotion:**
Promoting `req` preserves the exact `(ns, key, contentId, metadata)` of
`req.srcVariant`, re-derives `variantId` and `unsignedPayloadHash` for
`req.dstDomain`, clamps `attestedAt := min req.srcEntry.attestedAt s.storeNow`,
and guarantees every object `o` reachable from `req.closureRoots` (and hence
from `variantObjects req.srcVariant`) is readable in `req.dstDomain` in the
post-promotion store! -/
theorem promote_preserves_content_equivalence [DecidableEq ι] {hash : Hash}
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {trustedEndorsers : List Bytes} {budget : Wal.Budget} {storeId : Bytes}
    {epochs : Domain → Path → Nat} {tm : CatalogTiming}
    {packDomain : ι → Domain} {packDigest : ι → Digest}
    {g : Graph α} {variantObjects : Variant → List α} {computeClosureDigest : List α → Digest}
    {s : CatalogState ι α} {req : PromotionRequest ι α}
    (hAllow : PromotionAllowed hash sigScheme authScheme issuers trustedEndorsers budget storeId epochs tm
      packDomain packDigest g variantObjects computeClosureDigest s req) :
    let dstVar := promotedVariant hash authScheme req s.storeNow
    dstVar.ns = req.srcVariant.ns ∧
    dstVar.key = req.srcVariant.key ∧
    dstVar.contentId = req.srcVariant.contentId ∧
    dstVar.metadata = req.srcVariant.metadata ∧
    dstVar.attestedAt = min req.srcEntry.attestedAt s.storeNow ∧
    dstVar.variantId = Wal.computeVariantId req.dstDomain (req.promoterToken.id hash authScheme) req.srcEntry ∧
    dstVar.unsignedPayloadHash = Wal.computeUnsignedPayloadHash req.dstDomain req.srcEntry ∧
    (∀ o, Reachable g req.closureRoots o →
      ReadableIn packDomain req.dstDomain (promoteApply hash authScheme tm s req).packs o) ∧
    (∀ o, Reachable g (variantObjects req.srcVariant) o →
      ReadableIn packDomain req.dstDomain (promoteApply hash authScheme tm s req).packs o) := by
  obtain ⟨_, hNs, hKey, hCid, hMeta, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hWriter, _, _, _⟩ := hAllow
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
