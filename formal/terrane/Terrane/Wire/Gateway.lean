import Terrane.Wire.Gateway.Model

/-!
# The gateway

`terraned` answers each request with `handle`, defined with its handlers,
its configuration, and its effects in `Terrane.Wire.Gateway.Model`. This
module proves what an implementer and a client may rely on: who is
answered, what an answer can depend on, what is written and when, and how
each answer follows the abstract models (`Terrane.Authz`, `Terrane.Domains`,
`Terrane.Wal.Segment`, `Terrane.Provenance.Router`, `Terrane.Format.Pack`).

Theorems:

* `credentials_sound`: an accepted request was allowed by `Authz.authorize`,
  is fresh, and (for every non-WAL route) targets a readable domain.
* `handle_cases`: the three shapes of `handle`.
* `answered_authorized`: an answer other than `absent` means the route is
  the store descriptor or the request was accepted.
* `refused_no_effect`: a request that is not accepted writes nothing and
  leaves the replay state alone.
* `replay_refused`: an accepted request presented again is refused.
* `handle_agree`: stores that agree on the token's readable domains give
  the same result.
* `has_observe`, `index_observe`, `index_stored`, `pack_observe`,
  `packGet_rejects_invalid_range`, `presign_issued`,
  `presign_rejects_invalid_range`, `packSizeOf_indexFor`.
* `reads_no_effect`: only `packPut`, `walAppend`, `endorse`, and `recall` write.
* `verified_sound`, `packPut_effects`, `pack_put_verified`: a pack is stored
  only if `Format.Pack.verify` accepted the uploaded bytes with the derived
  index.
* `wal_append_verified`, `walAppend_requires_create_condition`,
  `walAppend_operations_immutable`: a WAL segment is appended only with
  `If-None-Match: *` and after `Wal.decodeSegment` + `Wal.validateSegment`.
* `catalog_read_sound`, `catalog_read_never_recalled`: every `catalogGet`
  answer is backed by `Provenance.authorizedSelect` and is never recalled.
* `prefix_scan_sound`, `prefix_scan_never_recalled`: every `catalogScan` page
  is backed by `Provenance.authorizedPrefixScan`, respects `limit` and
  `after`, and returns no recalled variant.
* `manifest_freshness_verified`: `catalogManifest` checks `checkFreshness` and
  manifest-snapshot binding before answering.
* `endorse_verified`, `recall_wellFormed`: provenance writes verify signatures
  and structural bounds.
* `readThrough_monotone`: `readThroughOnMiss` advances or preserves manifest
  sequence and marks the cache fresh.
* `operations_allowed`, `operations_domain`, `serve_effects_domain`: every
  object-store operation respects its key class and route domain.
-/

namespace Terrane.Wire.Gateway

open Terrane.Domains (Domain)
open Terrane.Format.Token (Proof Replay Envelope)
open Terrane.Format
open Terrane.Provenance

/-! ## Credential theorems -/

/-- Passing gateway credential checks implies the token is wire well-formed
(`Format.Token.wellFormed`). -/
theorem passes_implies_wellFormed {reader : Reader}
    {replay : Replay} {now : Nat} {request : Request} {needed : Authz.Request}
    {token : Authz.Token} {proof : Proof}
    (ok : passes reader replay now request needed token proof = true) :
    Format.Token.wellFormed token = true := by
  simp only [passes, Bool.and_eq_true] at ok
  exact ok.1.1.1

/-- An accepted request carried a wire well-formed token. -/
theorem credentials_wellFormed {reader : Reader} {state : State} {now : Nat} {request : Request}
    {route : Route} {token : Authz.Token} {proof : Proof}
    (passed : credentials reader state now request route = some (token, proof)) :
    Format.Token.wellFormed token = true := by
  unfold credentials at passed
  split at passed
  · dsimp only at passed
    split at passed
    · next ok =>
      cases passed
      simp only [Bool.and_eq_true] at ok
      exact passes_implies_wellFormed ok.1
    · cases passed
  · cases passed

/-- An accepted request carried a token and a proof, satisfied wire DoS limits,
was fresh and new, was allowed by `Authz.authorize` for what its route requires,
was NOT actively revoked in the target domain's active recall set, and (for
every non-WAL route) targets a domain the token may read. -/
theorem credentials_sound {reader : Reader} {state : State} {now : Nat} {request : Request}
    {route : Route} {token : Authz.Token} {proof : Proof}
    (passed : credentials reader state now request route = some (token, proof)) :
    ∃ needed, route.required = some needed ∧ request.token = some token ∧
      request.proof = some proof ∧
      Format.Token.withinLimits token (Format.Token.encode token).length = true ∧
      state.replay.accepts now proof.timestamp proof.nonce = true ∧
      Authz.authorize (Format.Token.scheme reader.verify (request.envelope proof)) reader.issuers
        now token needed proof.signature = true ∧
      ((activeShelfFor state needed.domain).catalog.activeRecalls reader needed.domain).isTokenRevoked
        (token.id reader.hash (Format.Token.scheme reader.verify (request.envelope proof))) = false ∧
      (route.isWalRoute = false → needed.domain ∈ token.readable) := by
  unfold credentials at passed
  split at passed
  · next needed held shown isRequired hasToken hasProof =>
    dsimp only at passed
    split at passed
    · next ok =>
      cases passed
      simp only [Bool.and_eq_true, Bool.not_eq_true'] at ok
      obtain ⟨hPass, hNotRev⟩ := ok
      simp only [passes, Bool.and_eq_true] at hPass
      exact ⟨needed, isRequired, hasToken, hasProof, hPass.1.1.2, hPass.1.2, hPass.2, hNotRev,
        fun hNonWal =>
          Authz.authorized_readable (domain := needed.domain) (ref := needed.ref)
            (verb := needed.verb) (required_nonWal_of_not_walRoute isRequired hNonWal) hPass.2⟩
    · cases passed
  · cases passed

/-- **Active Caller Token Revocation (`revoked_caller_token_refused`):**
If the presenting caller's token ID is actively revoked in the target domain's
effective `RecallSet` (combining `config.globalRecalls`, `catalog.recalls`, and
authenticated `snap.recalls`), the gateway refuses the request BEFORE executing
any route (reads, `packPut`, `walPackPut`, `walAppend`, `endorse`, `recall`),
with zero side effects and unchanged replay state. -/
theorem revoked_caller_token_refused (config : Config) (state : State) (now : Nat)
    (request : Request) {route : Route} {needed : Authz.Request}
    {token : Authz.Token} {proof : Proof}
    (hParse : parse request.method request.path request.query = some route)
    (hNotStore : route ≠ .store)
    (hReq : route.required = some needed)
    (hTok : request.token = some token)
    (hProof : request.proof = some proof)
    (hRev : ((activeShelfFor state needed.domain).catalog.activeRecalls config.toReader
      needed.domain).isTokenRevoked
        (token.id config.hash (Format.Token.scheme config.verify (request.envelope proof))) = true) :
    handle config state now request = refusal state.replay := by
  have hCred : credentials config.toReader state now request route = none := by
    simp [credentials, hReq, hTok, hProof, hRev]
  simp [handle, hParse, hNotStore, hCred]

/-- `handle` has three shapes: a refusal; the store descriptor; or, for an
accepted request, the handler's response and effects with the nonce
recorded. -/
theorem handle_cases (config : Config) (state : State) (now : Nat) (request : Request) :
    handle config state now request = refusal state.replay ∨
      (parse request.method request.path request.query = some .store ∧
        handle config state now request = ⟨⟨.ok, .info config.info⟩, [], state.replay⟩) ∨
      ∃ route token proof,
        parse request.method request.path request.query = some route ∧
        credentials config.toReader state now request route = some (token, proof) ∧
        handle config state now request =
          ⟨(serve config token.readable (maskedForRoute token.readable route state.shelves)
              (state.backing.map (maskedForRoute token.readable route)) now token proof
              request route).1,
            (serve config token.readable (maskedForRoute token.readable route state.shelves)
              (state.backing.map (maskedForRoute token.readable route)) now token proof
              request route).2,
            state.replay.record now proof.timestamp proof.nonce⟩ := by
  unfold handle
  cases parsed : parse request.method request.path request.query with
  | none => exact .inl rfl
  | some route =>
    by_cases isStore : route = .store
    · subst isStore
      exact .inr (.inl ⟨rfl, by simp⟩)
    · cases passed : credentials config.toReader state now request route with
      | none => exact .inl (by simp only [isStore, ↓reduceIte, passed])
      | some pair =>
        obtain ⟨token, proof⟩ := pair
        exact .inr (.inr ⟨route, token, proof, rfl, passed,
          by simp only [isStore, ↓reduceIte, passed]⟩)

/-- An answer other than `absent` means the request asked for the store
descriptor or was accepted, and so was allowed by `Authz.authorize`
(`credentials_sound`). -/
theorem answered_authorized {config : Config} {state : State} {now : Nat} {request : Request}
    (answered : (handle config state now request).response.outcome ≠ .absent) :
    parse request.method request.path request.query = some .store ∨
      ∃ route token proof,
        parse request.method request.path request.query = some route ∧
        credentials config.toReader state now request route = some (token, proof) := by
  rcases handle_cases config state now request with refused | ⟨isStore, -⟩ |
    ⟨route, token, proof, parsed, passed, -⟩
  · rw [refused] at answered
    exact absurd rfl answered
  · exact .inl isStore
  · exact .inr ⟨route, token, proof, parsed, passed⟩

/-- A request that is not accepted has no effect: nothing is written to the
store and the replay state is unchanged. -/
theorem refused_no_effect {config : Config} {state : State} {now : Nat} {request : Request}
    (refused : ∀ route, parse request.method request.path request.query = some route →
      credentials config.toReader state now request route = none) :
    (handle config state now request).effects = [] ∧
      (handle config state now request).replay = state.replay := by
  rcases handle_cases config state now request with same | ⟨-, same⟩ |
    ⟨route, token, proof, parsed, passed, -⟩
  · rw [same]
    exact ⟨rfl, rfl⟩
  · rw [same]
    exact ⟨rfl, rfl⟩
  · rw [refused route parsed] at passed
    cases passed

/-- An accepted request presented again is refused, whatever the store
holds by then and whatever else the gateway accepted or forgot in between. -/
theorem replay_refused {config : Config} {state later : State} {now then_ : Nat}
    {request : Request} {route : Route} {token : Authz.Token} {proof : Proof}
    (passed : credentials config.toReader state now request route = some (token, proof))
    (run : Star Replay.Step (state.replay.record now proof.timestamp proof.nonce, now)
      (later.replay, then_))
    (other : Route) :
    credentials config.toReader later then_ request other = none := by
  obtain ⟨_, -, hasToken, hasProof, -⟩ := credentials_sound passed
  have stale := Replay.replay_refused run
  unfold credentials
  split
  · next needed held shown _ hasToken' hasProof' =>
    rw [hasToken] at hasToken'
    rw [hasProof] at hasProof'
    cases hasToken'
    cases hasProof'
    simp [passes, stale]
  · rfl

private theorem lookup_filter_eq_key {α β : Type} [BEq α] [LawfulBEq α]
    (k : α) (xs : List (α × β)) :
    (xs.filter fun p => p.1 == k).lookup k = xs.lookup k := by
  induction xs with
  | nil => rfl
  | cons p rest ih =>
    obtain ⟨k', v⟩ := p
    by_cases hEq : k = k'
    · subst hEq; simp [List.lookup]
    · have hB1 : (k' == k) = false := beq_false_of_ne (Ne.symm hEq)
      have hB2 : (k == k') = false := beq_false_of_ne hEq
      simp [List.lookup, hB1, hB2, ih]

/-- Projecting a domain shelf down to `writer` preserves `walSlotOccupied writer seq`
(both uncompacted L0 WAL slots AND compacted L1 watermarks for `writer`), so even
a WAL-write-only token (`domain ∉ token.readable`) enforces `412 conflict` on
duplicate or already-compacted sequence numbers! -/
theorem walWriterProjection_preserves_slot_occupied (shelf : Shelf) (writer : Bytes) (seq : Nat) :
    (shelf.walWriterProjection writer).catalog.walSlotOccupied writer seq =
      shelf.catalog.walSlotOccupied writer seq := by
  unfold Shelf.walWriterProjection DomainCatalog.walSlotOccupied
    DomainCatalog.hasWalSlot DomainCatalog.writerWatermark DomainCatalog.writerWatermarkEntry
    DomainCatalog.walWriterProjection
  dsimp only
  rw [lookup_filter_eq_key]
  change (shelf.catalog.hasWalSlot writer seq ||
      decide (seq ≤ (match (if (shelf.catalog.writerWatermarkEntry writer).seq == 0 then none
        else some (DomainCatalog.writerWatermarkManifest writer
          (shelf.catalog.writerWatermarkEntry writer))) with
        | none => Wal.Watermark.empty
        | some m => m.watermarkOf writer).seq)) =
    (shelf.catalog.hasWalSlot writer seq ||
      decide (seq ≤ (shelf.catalog.writerWatermarkEntry writer).seq))
  cases hWm : ((shelf.catalog.writerWatermarkEntry writer).seq == 0) with
  | true =>
    have hZero : (shelf.catalog.writerWatermarkEntry writer).seq = 0 := beq_iff_eq.mp hWm
    simp [hZero, Wal.Watermark.empty]
  | false =>
    simp [DomainCatalog.writerWatermarkManifest, Multimap.Manifest.watermarkOf]

/-- **Zero Global Manifest Metadata Leak (`walWriterProjection_no_global_manifest_leak`):**
Two domain catalogs that agree ONLY on `writer`'s own compacted watermark
`(seq, walHash)`, `writer`'s own L0 WAL inbox, and `cacheFresh` have identical
`walWriterProjection writer`, regardless of global manifest `seq`, `treeRoot`,
`packDirRoot`, `recallRoot`, `hotcacheHash`, `compactorEpoch`, `createdAt`,
other writers, L1 records, snapshots, endorsements, or recalls. -/
theorem walWriterProjection_no_global_manifest_leak (writer : Bytes) (c₁ c₂ : DomainCatalog)
    (hWm : c₁.writerWatermarkEntry writer = c₂.writerWatermarkEntry writer)
    (hWals : (c₁.wals.filter fun p => p.1 == writer) = (c₂.wals.filter fun p => p.1 == writer))
    (hFresh : c₁.cacheFresh = c₂.cacheFresh) :
    c₁.walWriterProjection writer = c₂.walWriterProjection writer := by
  simp [DomainCatalog.walWriterProjection, hWm, hWals, hFresh]

private theorem lookup_filter_eq {α β : Type} [BEq α] [LawfulBEq α] (k : α) :
    ∀ (xs : List (α × β)), (xs.filter fun p => p.1 == k).lookup k = xs.lookup k
  | [] => rfl
  | (a, b) :: tl => by
    by_cases h : a = k
    · subst h; simp [List.lookup]
    · have hF : (a == k) = false := beq_false_of_ne h
      have hF' : (k == a) = false := beq_false_of_ne (Ne.symm h)
      simp [hF, List.lookup, hF', lookup_filter_eq k tl]

/-- `walWriterProjection writer` preserves `DomainCatalog.walNextExpected writer`
exactly, so a WAL-write-only token calling `GET /v1/<domain>/wal/<writer>`
receives the exact `(nextSeq, expectedPrevWalHash)` without seeing any global
manifest metadata or any other writer's WALs. -/
theorem walWriterProjection_preserves_walNextExpected (writer : Bytes) (catalog : DomainCatalog) :
    (catalog.walWriterProjection writer).walNextExpected writer =
      catalog.walNextExpected writer := by
  have hObjs : ((catalog.walWriterProjection writer).wals.lookup writer).getD [] =
      (catalog.wals.lookup writer).getD [] := by
    simp [DomainCatalog.walWriterProjection, lookup_filter_eq]
  unfold DomainCatalog.walNextExpected
  rw [hObjs]
  by_cases hSeq0 : (catalog.writerWatermarkEntry writer).seq = 0
  · have hProjWm : (catalog.walWriterProjection writer).writerWatermarkEntry writer =
        Wal.Watermark.empty := by
      unfold DomainCatalog.walWriterProjection DomainCatalog.writerWatermarkEntry at *
      simp [hSeq0]
    simp [hProjWm, hSeq0, Wal.Watermark.empty]
  · have hProjWm : (catalog.walWriterProjection writer).writerWatermarkEntry writer =
        catalog.writerWatermarkEntry writer := by
      have hB : ((catalog.writerWatermarkEntry writer).seq == 0) = false := beq_false_of_ne hSeq0
      unfold DomainCatalog.walWriterProjection
      dsimp only
      rw [ite_eq_right (fun h => absurd (beq_iff_eq.mp h) hSeq0)]
      simp [DomainCatalog.writerWatermarkEntry, DomainCatalog.writerWatermarkManifest,
        Multimap.Manifest.watermarkOf]
    rw [hProjWm]

/-- **WAL Head Matches `walNextExpected` (`walHead_matches_nextExpected`):**
`GET /v1/<domain>/wal/<writer>` (`serveRead ... (.walHead domain writer)`)
returns:
- `400 invalid` if `(Authz.writerIdClaimKey, writer) ∉ token.root.claims`,
- `200 OK` with `Body.walHead nextSeq prevHash` iff
  `(shelves domain).catalog.walNextExpected writer = some (nextSeq, prevHash)`,
- `412 conflict` iff `(shelves domain).catalog.walNextExpected writer = none`
  (gapped or corrupt chain). -/
theorem walHead_matches_nextExpected (reader : Reader) (readable' : List Domain)
    (shelves : Domain → Shelf) (backing : Option (Domain → Shelf))
    (now : Nat) (token : Authz.Token) (proof : Proof) (request : Request)
    (domain : Domain) (writer : Bytes)
    (hClaim : (Authz.writerIdClaimKey, writer) ∈ token.root.claims) :
    let shelf := match backing with
      | none => shelves domain
      | some b => readThroughOnMiss (shelves domain) (b domain)
    (∀ nextSeq prevHash,
      shelf.catalog.walNextExpected writer = some (nextSeq, prevHash) →
      serveRead reader readable' shelves backing now token proof request
        (.walHead domain writer) = ⟨.ok, .walHead nextSeq prevHash⟩) ∧
    (shelf.catalog.walNextExpected writer = none →
      serveRead reader readable' shelves backing now token proof request
        (.walHead domain writer) = ⟨.conflict, .none⟩) := by
  cases backing <;> dsimp only
  · constructor
    · intro nextSeq prevHash hNext
      simp [serveRead, serveWalHead, hClaim, hNext]
    · intro hNone
      simp [serveRead, serveWalHead, hClaim, hNone]
  · constructor
    · intro nextSeq prevHash hNext
      simp [serveRead, serveWalHead, hClaim, hNext]
    · intro hNone
      simp [serveRead, serveWalHead, hClaim, hNone]

/-- **WAL-Write-Only Read-Through (`walHead_readThrough_for_wal_write_only_token`):**
When a WAL-write-only token (`domain ∉ token.readable`) queries
`GET /v1/<domain>/wal/<writer>` against a stale cached shelf
(`cacheFresh = false`) backed by `b`, `DomainCatalog.walWriterProjection`
preserves `cacheFresh = false` so `serveWalHead` reads through to `b` and
returns `b`'s `(nextSeq, expectedPrevWalHash)`. -/
theorem walHead_readThrough_for_wal_write_only_token (config : Config) {state : State}
    {now : Nat} {request : Request} {domain : Domain} {writer : Bytes}
    {token : Authz.Token} {proof : Proof} {b : Domain → Shelf}
    {nextSeq : Nat} {prevHash : Digest}
    (hParse : parse request.method request.path request.query = some (.walHead domain writer))
    (hCred : credentials config.toReader state now request (.walHead domain writer) =
      some (token, proof))
    (hNotReadable : domain ∉ token.readable)
    (hClaim : (Authz.writerIdClaimKey, writer) ∈ token.root.claims)
    (hStale : (state.shelves domain).catalog.cacheFresh = false)
    (hBack : state.backing = some b)
    (hNext : (b domain).catalog.walNextExpected writer = some (nextSeq, prevHash)) :
    (handle config state now request).response = ⟨.ok, .walHead nextSeq prevHash⟩ := by
  have hNeStore : (Route.walHead domain writer = .store) = false := by simp
  have hProjNext : ((b domain).walWriterProjection writer).catalog.walNextExpected writer =
      some (nextSeq, prevHash) := by
    rw [Shelf.walWriterProjection, walWriterProjection_preserves_walNextExpected, hNext]
  have hFreshNext :
      ({ ((b domain).walWriterProjection writer).catalog with cacheFresh := true }).walNextExpected
        writer =
      ((b domain).walWriterProjection writer).catalog.walNextExpected writer := rfl
  simp only [handle, hParse, hNeStore, ↓reduceIte, hCred, serve, serveRead, serveWalHead,
    hClaim, decide_true, Bool.not_true, Bool.false_eq_true, hBack, Option.map_some,
    maskedForRoute, hNotReadable, readThroughOnMiss, Shelf.walWriterProjection,
    DomainCatalog.walWriterProjection, hStale]
  change (match ({ ((b domain).walWriterProjection writer).catalog with
        cacheFresh := true }).walNextExpected writer with
      | some (nextSeq, prevHash) => Response.mk .ok (.walHead nextSeq prevHash)
      | none => Response.mk .conflict .none) = ⟨.ok, .walHead nextSeq prevHash⟩
  rw [hFreshNext, hProjNext]

/-- Non-interference on the wire across ALL 15 routes. Two gateways with the
same replay state whose stores (and optional backing stores) agree on:
1. every domain the request's token may read (for all non-WAL routes), AND
2. the caller's own `(domain, writer)` WAL projection and per-caller
   `isTokenRevoked` bit on `domain` (for `.walHead`, `.walAppend`, and
   `.walPackPut` routes, disclosing zero cross-domain, cross-writer, or
   non-caller revocation data)
return the exact same response and effects. -/
theorem handle_agree (config : Config) {s t : State} (now : Nat) (request : Request)
    (sameReplay : s.replay = t.replay)
    (agree : ∀ token, request.token = some token →
      ∀ domain, domain ∈ token.readable → s.shelves domain = t.shelves domain)
    (agreeWal : ∀ d w,
      (parse request.method request.path request.query = some (.walHead d w) ∨
        parse request.method request.path request.query = some (.walAppend d w) ∨
        ∃ p, parse request.method request.path request.query = some (.walPackPut d w p)) →
      (s.shelves d).walWriterProjection w = (t.shelves d).walWriterProjection w)
    (agreeWalRecalls : ∀ d w token proof,
      request.token = some token → request.proof = some proof →
      (parse request.method request.path request.query = some (.walHead d w) ∨
        parse request.method request.path request.query = some (.walAppend d w) ∨
        ∃ p, parse request.method request.path request.query = some (.walPackPut d w p)) →
      ((activeShelfFor s d).catalog.activeRecalls config.toReader d).isTokenRevoked
        (token.id config.hash (Format.Token.scheme config.verify (request.envelope proof))) =
      ((activeShelfFor t d).catalog.activeRecalls config.toReader d).isTokenRevoked
        (token.id config.hash (Format.Token.scheme config.verify (request.envelope proof))))
    (agreeBacking :
      (s.backing = none ∧ t.backing = none) ∨
      (∃ bs bt, s.backing = some bs ∧ t.backing = some bt ∧
        (∀ token, request.token = some token →
          ∀ domain, domain ∈ token.readable → bs domain = bt domain) ∧
        (∀ d w,
          (parse request.method request.path request.query = some (.walHead d w) ∨
            parse request.method request.path request.query = some (.walAppend d w) ∨
            ∃ p, parse request.method request.path request.query = some (.walPackPut d w p)) →
          (bs d).walWriterProjection w = (bt d).walWriterProjection w))) :
    handle config s now request = handle config t now request := by
  have sameMask : ∀ (route : Route) (token : Authz.Token) (shS shT : Domain → Shelf),
      parse request.method request.path request.query = some route →
      request.token = some token →
      (∀ domain, domain ∈ token.readable → shS domain = shT domain) →
      (∀ d w, (route = .walHead d w ∨ route = .walAppend d w ∨ ∃ p, route = .walPackPut d w p) →
        (shS d).walWriterProjection w = (shT d).walWriterProjection w) →
      maskedForRoute token.readable route shS = maskedForRoute token.readable route shT := by
    intro route token shS shT _ _ hDom hWal
    cases route with
    | walHead d w =>
      funext dom
      simp only [maskedForRoute]
      by_cases hR : dom ∈ token.readable
      · simp [hR, hDom dom hR]
      · simp only [hR, ↓reduceIte]
        split
        · rename_i hEq; rw [hEq]; exact hWal d w (.inl rfl)
        · rfl
    | walAppend d w =>
      funext dom
      simp only [maskedForRoute]
      by_cases hR : dom ∈ token.readable
      · simp [hR, hDom dom hR]
      · simp only [hR, ↓reduceIte]
        split
        · rename_i hEq; rw [hEq]; exact hWal d w (.inr (.inl rfl))
        · rfl
    | walPackPut d w p =>
      funext dom
      simp only [maskedForRoute]
      by_cases hR : dom ∈ token.readable
      · simp [hR, hDom dom hR]
      · simp only [hR, ↓reduceIte]
        split
        · rename_i hEq; rw [hEq]; exact hWal d w (.inr (.inr ⟨p, rfl⟩))
        · rfl
    | store | has _ | packGet _ _ | packPut _ _ | index _ _ | presign _
    | catalogGet _ _ _ _ | catalogScan _ _ _ _ _ | catalogManifest _ | endorse _ | «recall» _
    | globalRecall =>
      funext dom
      by_cases known : dom ∈ token.readable <;> simp [maskedForRoute, masked, known, hDom]
  unfold handle
  cases hParse : parse request.method request.path request.query with
  | none => simp [sameReplay]
  | some route =>
    by_cases isStore : route = .store
    · simp [isStore, sameReplay]
    · have sameCredentials : credentials config.toReader s now request route =
          credentials config.toReader t now request route := by
        unfold credentials
        cases hReq : route.required with
        | none => rfl
        | some needed =>
          cases hTok : request.token with
          | none => rfl
          | some token =>
            cases hPrf : request.proof with
            | none => rfl
            | some proof =>
              dsimp only
              rw [sameReplay]
              by_cases hPass : passes config.toReader t.replay now request needed token proof = true
              · have hSameRev :
                    ((activeShelfFor s needed.domain).catalog.activeRecalls config.toReader
                      needed.domain).isTokenRevoked
                      (token.id config.hash
                        (Format.Token.scheme config.verify (request.envelope proof))) =
                    ((activeShelfFor t needed.domain).catalog.activeRecalls config.toReader
                      needed.domain).isTokenRevoked
                      (token.id config.hash
                        (Format.Token.scheme config.verify (request.envelope proof))) := by
                  by_cases hWal : route.isWalRoute = true
                  · cases route with
                    | walHead d w =>
                      simp only [Route.required, Option.some.injEq] at hReq
                      subst hReq
                      exact agreeWalRecalls d w token proof hTok hPrf (.inl hParse)
                    | walAppend d w =>
                      simp only [Route.required, Option.some.injEq] at hReq
                      subst hReq
                      exact agreeWalRecalls d w token proof hTok hPrf (.inr (.inl hParse))
                    | walPackPut d w p =>
                      simp only [Route.required, Option.some.injEq] at hReq
                      subst hReq
                      exact agreeWalRecalls d w token proof hTok hPrf (.inr (.inr ⟨p, hParse⟩))
                    | _ => simp [Route.isWalRoute] at hWal
                  · have hNonWal : route.isWalRoute = false := by
                      cases hW : route.isWalRoute with
                      | false => rfl
                      | true => exact absurd hW hWal
                    have hAuth : Authz.authorize
                        (Format.Token.scheme config.verify (request.envelope proof))
                        config.issuers now token needed proof.signature = true := by
                      simp only [passes, Bool.and_eq_true] at hPass
                      exact hPass.2
                    have hDomRead : needed.domain ∈ token.readable :=
                      Authz.authorized_readable (domain := needed.domain) (ref := needed.ref)
                        (verb := needed.verb) (required_nonWal_of_not_walRoute hReq hNonWal) hAuth
                    have hShEq : s.shelves needed.domain = t.shelves needed.domain :=
                      agree token hTok needed.domain hDomRead
                    rcases agreeBacking with ⟨hsN, htN⟩ | ⟨bs, bt, hsS, htS, hBDom, _⟩
                    · simp [activeShelfFor, hsN, htN, hShEq]
                    · simp [activeShelfFor, hsS, htS, hShEq, hBDom token hTok needed.domain hDomRead]
                simp [hPass, hSameRev]
              · have hF : passes config.toReader t.replay now request needed token proof = false :=
                  Bool.eq_false_iff.mpr hPass
                simp [hF]
      simp only [isStore, ↓reduceIte, sameCredentials, sameReplay]
      cases passed : credentials config.toReader t now request route with
      | none => rfl
      | some pair =>
        obtain ⟨token, proof⟩ := pair
        obtain ⟨_, -, held, -⟩ := credentials_sound passed
        have hShelves : maskedForRoute token.readable route s.shelves =
            maskedForRoute token.readable route t.shelves :=
          sameMask route token s.shelves t.shelves hParse held (agree token held)
            (fun d w hW => agreeWal d w (by rcases hW with rfl | rfl | ⟨p, rfl⟩ <;> simp [hParse]))
        have hBack : s.backing.map (maskedForRoute token.readable route) =
            t.backing.map (maskedForRoute token.readable route) := by
          rcases agreeBacking with ⟨hs, ht⟩ | ⟨bs, bt, hs, ht, hBDom, hBWal⟩
          · rw [hs, ht]
          · rw [hs, ht]
            simp only [Option.map_some, Option.some.injEq]
            exact sameMask route token bs bt hParse held (hBDom token held)
              (fun d w hW => hBWal d w (by rcases hW with rfl | rfl | ⟨p, rfl⟩ <;> simp [hParse]))
        simp [hShelves, hBack]

/-! ## Existence & Pack Read Answers -/

variable {reader : Reader} {readable' : List Domain} {shelves : Domain → Shelf}
  {backing : Option (Domain → Shelf)} {now : Nat}
  {token : Authz.Token} {proof : Proof} {request : Request}

/-- The bitmap of a `has` response is `Domains.observe`'s answer for the
caller's readable domains, over the live packs. -/
theorem has_observe {domain : Domain} {present : List Bool}
    (answered : serveRead reader readable' shelves backing now token proof request (.has domain) =
      ⟨.ok, .bitmap present⟩) :
    ∃ ids, decodeWith idsOf request.body = some ids ∧
      Domains.observe reader.children reader.fuel readable' (view true shelves) (.has domain ids) =
        .bits present := by
  simp only [serveRead] at answered
  split at answered
  · cases answered
  · next ids decoded =>
    simp only [Response.mk.injEq, Body.bitmap.injEq, true_and] at answered
    refine ⟨ids, decoded, ?_⟩
    rw [← answered]
    simp [Reader.ask, Domains.observe, Domains.answer, presentOf]

/-- An index is served only when `Domains.observe` reports the pack for the
caller's readable domains. -/
theorem index_observe {domain : Domain} {pack : Digest}
    (answered :
      (serveRead reader readable' shelves backing now token proof request (.index domain pack)).outcome = .ok) :
    ∃ members, Domains.observe reader.children reader.fuel readable' (view false shelves)
      (.index domain pack) = .members (some members) := by
  simp only [serveRead, Reader.ask, Domains.observe, Domains.answer, membersOf] at answered ⊢
  split at answered
  · next _ _ members _ found _ => exact ⟨members, by rw [found]⟩
  · simp [absent] at answered

/-- The index served is the one stored under the pack's identifier (either as a
main-store pack or a live L0 WAL delta pack). -/
theorem index_stored {domain : Domain} {pack : Digest} {outcome : Outcome} {stored : Pack.Index}
    (answered : serveRead reader readable' shelves backing now token proof request (.index domain pack) =
      ⟨outcome, .index stored⟩) :
    ∃ found, (shelves domain).findReadablePack pack = some found ∧ found.index = stored := by
  simp only [serveRead] at answered
  split at answered
  · next _ found _ hFind =>
    cases answered
    exact ⟨found, hFind, rfl⟩
  · simp [absent] at answered

/-- A pack is served exactly when `Domains.observe` reports it for the caller's
readable domains, a readable pack upload (main or live L0 WAL) exists in
`shelves domain`, and any requested byte range is valid. -/
theorem pack_observe (domain : Domain) (pack : Digest) :
    (serveRead reader readable' shelves backing now token proof request (.packGet domain pack)).outcome.success =
        true ↔
      (∃ found, (shelves domain).findReadablePack pack = some found ∧
        ∀ off len, request.range = some (off, len) →
          validByteRange (packSizeOf found.index) off len = true) ∧
      ∃ members, Domains.observe reader.children reader.fuel readable' (view false shelves)
        (.index domain pack) = .members (some members) := by
  simp only [serveRead, Reader.ask, Domains.observe, Domains.answer, membersOf]
  split
  · next members found hObs hFind =>
    cases hR : request.range with
    | none =>
      simp only [Outcome.success, true_iff]
      exact ⟨⟨found, hFind, fun _ _ h => by cases h⟩, members, by rw [hObs]⟩
    | some pair =>
      rcases pair with ⟨off, len⟩
      cases hValid : validByteRange (packSizeOf found.index) off len with
      | true =>
        simp only [hValid, ite_true, Outcome.success, true_iff]
        refine ⟨⟨found, hFind, fun o l h => ?_⟩, members, by rw [hObs]⟩
        cases h; exact hValid
      | false =>
        simp only [hValid, Bool.false_eq_true, ite_false, Outcome.success, false_iff]
        rintro ⟨⟨f', hFind', hOk⟩, _⟩
        rw [hFind] at hFind'
        cases hFind'
        rw [hOk off len rfl] at hValid
        cases hValid
  · next hNo =>
    simp only [absent, Outcome.success, Bool.false_eq_true, false_iff]
    rintro ⟨⟨found, hFind, _⟩, members, hObs⟩
    exact hNo members found (Domains.Answer.members.inj hObs) hFind

/-- Any empty, `u64`-overflowing, or past-EOF byte range on `packGet` is refused. -/
theorem packGet_rejects_invalid_range (domain : Domain) (pack : Digest) {off len : Nat}
    (hRange : request.range = some (off, len))
    (hBad : len = 0 ∨ Cbor.limit ≤ off + len ∨
      ∀ found, (shelves domain).findReadablePack pack = some found →
        packSizeOf found.index < off + len) :
    (serveRead reader readable' shelves backing now token proof request (.packGet domain pack)).outcome.success =
      false := by
  simp only [serveRead, hRange]
  split
  · next _ found _ hFind =>
    have hInv : validByteRange (packSizeOf found.index) off len = false := by
      simp only [validByteRange, Bool.and_eq_false_iff, decide_eq_false_iff_not]
      rcases hBad with rfl | hOv | hEof
      · exact .inl (.inl (by omega))
      · exact .inl (.inr (by omega))
      · have hGt := hEof found hFind
        exact .inr (by omega)
    simp [hInv, Outcome.success]
  · rfl

/-- A zero-length byte range on `packGet` is always refused. -/
theorem packGet_rejects_empty_range (domain : Domain) (pack : Digest) {off : Nat}
    (hZero : request.range = some (off, 0)) :
    (serveRead reader readable' shelves backing now token proof request (.packGet domain pack)).outcome.success =
      false :=
  packGet_rejects_invalid_range domain pack hZero (.inl rfl)

/-- A presigned URL is issued only for an existing main or live L0 WAL pack in
a readable domain with a satisfiable range and 15-minute expiry. -/
theorem presign_issued {domain : Domain} {outcome : Outcome} {links : List (Option Link)}
    (answered : serveRead reader readable' shelves backing now token proof request (.presign domain) =
      ⟨outcome, .links links⟩)
    {link : Link} (issued : some link ∈ links) :
    domain ∈ readable' ∧ link.expires = now + 900 ∧
      ∃ (range : Range) (found : FoundPack),
        (shelves domain).findReadablePack range.pack = some found ∧
        validPresignRange (packSizeOf found.index) range.offset range.length = true ∧
        link.url = reader.signFoundPack domain range.pack found link.expires := by
  simp only [serveRead] at answered
  split at answered
  · cases answered
  · next ranges _ =>
    split at answered
    · simp only [Response.mk.injEq, Body.links.injEq] at answered
      rw [← answered.2] at issued
      obtain ⟨range, -, made⟩ := List.mem_map.mp issued
      obtain ⟨key, foundKey, bound⟩ := Option.bind_eq_some_iff.mp made
      obtain ⟨found, hPack, hValid⟩ := Option.bind_eq_some_iff.mp bound
      split at hValid
      · next hRng =>
        cases hValid
        simp only [Reader.ask, Domains.observe, Domains.answer, Domains.Query.domain, keyOf] at foundKey
        by_cases known : domain ∈ readable'
        · simp only [known, ↓reduceIte, Domains.Store.masked, Option.map_eq_some_iff] at foundKey
          obtain ⟨_, _, rfl⟩ := foundKey
          exact ⟨known, rfl, range, found, hPack, hRng, rfl⟩
        · simp [known, Domains.Store.empty, Domains.Shelf.empty, Domains.Shelf.index] at foundKey
      · cases hValid
    · cases answered

/-- **Immediate Readability of Uncompacted L0 WAL Delta Packs
(`l0_wal_pack_immediately_readable`):**
Immediately after applying `Effect.putWalPack domain writer pack nonce bytes index`
(before any `terrane-compact` run), provided `(writer, pack, nonce)` is not
tombstoned and `domain ∈ readable'`:
1. `Shelf.view` exposes `(pack, index.rows.map (·.id))` in BOTH `live = true`
   and `live = false` views;
2. `serveRead` on `.packGet domain pack` (with `range = none`) succeeds
   immediately (`⟨.ok, .pack domain pack none⟩`); AND
3. `serveRead` on `.index domain pack` returns `⟨.ok, .index index⟩` when no
   main pack already shadows `pack`. -/
theorem l0_wal_pack_immediately_readable {domain : Domain} {writer : Bytes}
    {pack : Digest} {nonce bytes : Bytes} {index : Pack.Index}
    (hRead : domain ∈ readable')
    (hNoTomb : (shelves domain).walPackTombstoned writer pack nonce = false)
    (hNoMain : (shelves domain).findPack pack = none)
    (hNoRange : request.range = none) :
    let shelves' := apply now shelves (.putWalPack domain writer pack nonce bytes index)
    (pack, index.rows.map (·.id)) ∈ ((shelves' domain).view true).packs ∧
    serveRead reader readable' shelves' backing now token proof request (.packGet domain pack) =
      ⟨.ok, .pack domain pack none⟩ ∧
    serveRead reader readable' shelves' backing now token proof request (.index domain pack) =
      ⟨.ok, .index index⟩ := by
  intro shelves'
  have hDomEq : shelves' domain =
      { shelves domain with walPacks := ((writer, pack, nonce), index) :: (shelves domain).walPacks } := by
    simp [shelves', apply, update]
  have hTombEq : (shelves' domain).walPackTombstoned writer pack nonce = false := by
    rw [hDomEq]; exact hNoTomb
  have hLiveMem : (pack, index.rows.map (·.id)) ∈ (shelves' domain).liveWalMembers := by
    unfold Shelf.liveWalMembers
    rw [List.mem_map]
    refine ⟨((writer, pack, nonce), index), List.mem_filter.mpr ⟨?_, ?_⟩, rfl⟩
    · rw [hDomEq]; exact List.mem_cons_self
    · simp [hTombEq]
  have hViewTrue : (pack, index.rows.map (·.id)) ∈ ((shelves' domain).view true).packs :=
    List.mem_append_right _ hLiveMem
  have hWalMem : (pack, index.rows.map (·.id)) ∈ (shelves' domain).walMembers := by
    unfold Shelf.walMembers
    rw [List.mem_map]
    exact ⟨((writer, pack, nonce), index), by rw [hDomEq]; exact List.mem_cons_self, rfl⟩
  have hViewFalse : (pack, index.rows.map (·.id)) ∈ ((shelves' domain).view false).packs :=
    List.mem_append_right _ hWalMem
  have hFindMain : (shelves' domain).findPack pack = none := by
    have hEq : (shelves' domain).findPack pack = (shelves domain).findPack pack := by
      rw [hDomEq]; rfl
    rw [hEq, hNoMain]
  have hFind : (shelves' domain).findReadablePack pack = some (.wal writer nonce index) := by
    unfold Shelf.findReadablePack
    rw [hFindMain]
    have hHead : ((shelves' domain).walPacks.find? fun row =>
        row.1.2.1 == pack && !(shelves' domain).walPackTombstoned row.1.1 row.1.2.1 row.1.2.2) =
        some ((writer, pack, nonce), index) := by
      have hWalHead : (shelves' domain).walPacks =
          ((writer, pack, nonce), index) :: (shelves domain).walPacks := by
        rw [hDomEq]
      rw [hWalHead]
      simp [List.find?, hTombEq]
    simp [hHead]
  have hLookup : (((shelves' domain).view false).packs.lookup pack).isSome = true := by
    cases hLk : ((shelves' domain).view false).packs.lookup pack with
    | some _ => rfl
    | none =>
      exfalso
      have hNe := List.lookup_eq_none_iff.mp hLk (pack, index.rows.map (·.id)) hViewFalse
      simp at hNe
  obtain ⟨mems, hMems⟩ := Option.isSome_iff_exists.mp hLookup
  have hObs : membersOf (reader.ask readable' (view false shelves') (.index domain pack)) =
      some mems := by
    simp [Reader.ask, Domains.observe, Domains.answer, Domains.Query.domain,
      Domains.Store.masked, hRead, view, Domains.Shelf.index, hMems, membersOf]
  refine ⟨hViewTrue, ?_, ?_⟩
  · simp [serveRead, hObs, hFind, hNoRange]
  · simp [serveRead, hObs, hFind, FoundPack.index]

/-- **Two-Phase GC Grace Safety for Tombstoned WAL Delta Packs
(`tombstoned_wal_pack_still_readable_during_grace`):**
Even after phase-1 GC writes a tombstone (`walPackTombstoned writer pack nonce = true`),
as long as the WAL delta pack remains stored in `walPacks` during the grace
window:
1. `(pack, index.rows.map (·.id)) ∈ ((shelves domain).view false).packs` (`Readable`),
2. `(shelves domain).findReadablePack pack` still locates a readable upload (`some found`),
3. `serveRead ... (.packGet domain pack)` returns `200 OK` (`⟨.ok, .pack domain pack none⟩`),
4. `serveRead ... (.index domain pack)` returns `200 OK` (`⟨.ok, .index found.index⟩`), AND
5. if `((writer, pack, nonce), index)` is the sole stored WAL upload for `pack`,
   it is excluded from `liveWalMembers` (`has` / writer dedup stops reusing it). -/
theorem tombstoned_wal_pack_still_readable_during_grace {domain : Domain} {writer : Bytes}
    {pack : Digest} {nonce : Bytes} {index : Pack.Index}
    (hRead : domain ∈ readable')
    (hStored : ((writer, pack, nonce), index) ∈ (shelves domain).walPacks)
    (hTomb : (shelves domain).walPackTombstoned writer pack nonce = true)
    (hNoMain : (shelves domain).findPack pack = none)
    (hNoRange : request.range = none) :
    (pack, index.rows.map (·.id)) ∈ ((shelves domain).view false).packs ∧
    ((writer, pack, nonce), index) ∉
      (shelves domain).walPacks.filter
        (fun row => !(shelves domain).walPackTombstoned row.1.1 row.1.2.1 row.1.2.2) ∧
    (∃ found, (shelves domain).findReadablePack pack = some found ∧
      serveRead reader readable' shelves backing now token proof request (.packGet domain pack) =
        ⟨.ok, .pack domain pack none⟩ ∧
      serveRead reader readable' shelves backing now token proof request (.index domain pack) =
        ⟨.ok, .index found.index⟩) ∧
    ((∀ row ∈ (shelves domain).walPacks, row.1.2.1 = pack →
        (shelves domain).walPackTombstoned row.1.1 row.1.2.1 row.1.2.2 = true) →
      ∀ ms, (pack, ms) ∉ (shelves domain).liveWalMembers) := by
  have hWalMem : (pack, index.rows.map (·.id)) ∈ (shelves domain).walMembers := by
    unfold Shelf.walMembers
    rw [List.mem_map]
    exact ⟨((writer, pack, nonce), index), hStored, rfl⟩
  have hViewFalse : (pack, index.rows.map (·.id)) ∈ ((shelves domain).view false).packs :=
    List.mem_append_right _ hWalMem
  have hNotLiveEntry : ((writer, pack, nonce), index) ∉
      (shelves domain).walPacks.filter
        (fun row => !(shelves domain).walPackTombstoned row.1.1 row.1.2.1 row.1.2.2) := by
    simp [List.mem_filter, hTomb]
  have hLookup : (((shelves domain).view false).packs.lookup pack).isSome = true := by
    cases hLk : ((shelves domain).view false).packs.lookup pack with
    | some _ => rfl
    | none =>
      exfalso
      have hNe := List.lookup_eq_none_iff.mp hLk (pack, index.rows.map (·.id)) hViewFalse
      simp at hNe
  obtain ⟨mems, hMems⟩ := Option.isSome_iff_exists.mp hLookup
  have hObs : membersOf (reader.ask readable' (view false shelves) (.index domain pack)) =
      some mems := by
    simp [Reader.ask, Domains.observe, Domains.answer, Domains.Query.domain,
      Domains.Store.masked, hRead, view, Domains.Shelf.index, hMems, membersOf]
  have hFindSome : ∃ found, (shelves domain).findReadablePack pack = some found := by
    unfold Shelf.findReadablePack
    rw [hNoMain]
    cases hLive : (shelves domain).walPacks.find? fun row =>
        row.1.2.1 == pack && !(shelves domain).walPackTombstoned row.1.1 row.1.2.1 row.1.2.2 with
    | some row => exact ⟨.wal row.1.1 row.1.2.2 row.2, rfl⟩
    | none =>
      cases hAny : (shelves domain).walPacks.find? fun row => row.1.2.1 == pack with
      | some row => exact ⟨.wal row.1.1 row.1.2.2 row.2, rfl⟩
      | none =>
        exfalso
        have hNot := (List.find?_eq_none.mp hAny) ((writer, pack, nonce), index) hStored
        simp at hNot
  obtain ⟨found, hFound⟩ := hFindSome
  refine ⟨hViewFalse, hNotLiveEntry, ⟨found, hFound, ?_, ?_⟩, ?_⟩
  · simp [serveRead, hObs, hFound, hNoRange]
  · simp [serveRead, hObs, hFound]
  · intro hAllTomb ms hIn
    unfold Shelf.liveWalMembers at hIn
    obtain ⟨row, hRowF, hRowEq⟩ := List.mem_map.mp hIn
    obtain ⟨hRowMem, hNotT⟩ := List.mem_filter.mp hRowF
    have hPackEq : row.1.2.1 = pack := (Prod.mk.inj hRowEq).1
    have hT := hAllTomb row hRowMem hPackEq
    simp [hT] at hNotT

/-- `presign` rejects invalid ranges with `invalid` and never signs past-EOF
offsets for either main-store packs or live L0 WAL delta packs. -/
theorem presign_rejects_invalid_range (domain : Domain) {ranges : List Range}
    (decoded : decodeWith rangesOf request.body = some ranges) :
    (∀ r ∈ ranges, r.length = 0 ∨ Pack.limit < r.length ∨ Cbor.limit ≤ r.offset + r.length →
      serveRead reader readable' shelves backing now token proof request (.presign domain) = ⟨.invalid, .none⟩) ∧
    (∀ r ∈ ranges, ∀ found, (shelves domain).findReadablePack r.pack = some found →
      packSizeOf found.index ≤ r.offset →
      (keyOf (reader.ask readable' (view false shelves) (.presign domain r.pack))).bind
        (fun key => ((shelves key.1).findReadablePack key.2).bind fun fp =>
          if validPresignRange (packSizeOf fp.index) r.offset r.length then
            some (Link.mk (reader.signFoundPack key.1 key.2 fp (now + presignLifetime))
              (now + presignLifetime))
          else none) = none) := by
  constructor
  · intro r hr hBad
    have hAllFalse : ranges.all (fun x => decide (0 < x.length) && decide (x.length ≤ Pack.limit) &&
        decide (x.offset + x.length < Cbor.limit)) = false := by
      refine List.all_eq_false.mpr ⟨r, hr, ?_⟩
      simp only [Bool.and_eq_true, decide_eq_true_eq, not_and]
      rcases hBad with hZero | hOver | hOv
      · intro hPos _; omega
      · intro hPos _; omega
      · intro _ _; omega
    simp [serveRead, decoded, hAllFalse]
  · intro r _ found hFind hEof
    simp only [Reader.ask, Domains.observe, Domains.answer, Domains.Query.domain, keyOf]
    by_cases known : domain ∈ readable'
    · simp only [known, ↓reduceIte, Domains.Store.masked]
      cases ((view false shelves domain).index r.pack) with
      | none => rfl
      | some _ =>
        have hInv : validPresignRange (packSizeOf found.index) r.offset r.length = false := by
          simp only [validPresignRange, Bool.and_eq_false_iff, decide_eq_false_iff_not]
          exact .inr (by omega)
        simp [hFind, hInv]
    · simp [known, Domains.Store.empty, Domains.Shelf.empty, Domains.Shelf.index]

private theorem foldl_packSizeOf_rowsFrom :
    ∀ (bodies : List Pack.Body) (offset : Nat),
      (∀ b ∈ bodies, b.wellFormed = true) →
      (Pack.rowsFrom offset bodies).foldl
        (fun acc row => max acc (row.offset + Pack.frameHeaderSize + row.length)) offset =
        offset + (bodies.flatMap Pack.frame).length
  | [], offset, _ => by simp [Pack.rowsFrom]
  | b :: rest, offset, wf => by
    have hbWf : b.wellFormed = true := wf b List.mem_cons_self
    have hFrameLen : (Pack.frame b).length = 38 + b.stored.length := Pack.frame_length hbWf
    have hMax : max offset (offset + Pack.frameHeaderSize + b.stored.length) =
        offset + 38 + b.stored.length := by
      simp only [Pack.frameHeaderSize]
      omega
    simp only [Pack.rowsFrom, List.foldl_cons, hMax]
    rw [foldl_packSizeOf_rowsFrom rest (offset + 38 + b.stored.length)
      (fun x hx => wf x (List.mem_cons_of_mem _ hx))]
    simp only [List.flatMap_cons, List.length_append, hFrameLen]
    omega

/-- For any well-formed scanned pack, `packSizeOf (Pack.indexFor hash pack bodies)`
equals the exact byte length `pack.length` of the serialized pack. -/
theorem packSizeOf_indexFor (hash : Hash) {pack : Bytes} {bodies : List Pack.Body}
    (scanned : Pack.scan pack = some bodies) :
    packSizeOf (Pack.indexFor hash pack bodies) = pack.length := by
  have hBuild : Pack.header (Pack.flagOf bodies) ++ bodies.flatMap Pack.frame = pack :=
    Pack.build_of_scan scanned
  have hHdrLen : (Pack.header (Pack.flagOf bodies)).length = 8 := Pack.header_length _
  have hFold := foldl_packSizeOf_rowsFrom bodies 8 (fun b hb => Pack.body_wellFormed scanned hb)
  unfold packSizeOf Pack.indexFor
  simp only [Pack.packHeaderSize]
  rw [hFold, ← hBuild, List.length_append, hHdrLen]

/-! ## Catalog Read & Prefix Scan Soundness -/

private theorem selectOnShelf_sound {shelf : Shelf} {sel : Selector} {domain : Domain} {ns key : Bytes}
    {reloaded : Bool} {v : Variant}
    (hSel : selectOnShelf reader shelf now token proof request sel domain ns key reloaded = some v) :
    ∃ manifest snap,
      shelf.catalog.manifest = some manifest ∧
      shelf.catalog.snapshot = some snap ∧
      authorizedSelect reader.hash (reader.routerEnv domain now request proof)
        token proof.signature manifest shelf.catalog.l1
        reader.budget shelf.catalog.wals snap shelf.catalog.timestamp
        reader.policies reader.localLabels shelf.catalog.endorsements
        reader.closureOf sel ns key reloaded (uncompactedRecalls reader shelf.catalog) = some v ∧
      isRecalled snap.recalls v = false ∧
      isRecalled (uncompactedRecalls reader shelf.catalog) v = false := by
  unfold selectOnShelf at hSel
  cases hM : shelf.catalog.manifest with
  | none => simp [hM] at hSel
  | some manifest =>
    cases hS : shelf.catalog.snapshot with
    | none => simp [hM, hS] at hSel
    | some snap =>
      simp only [hM, hS] at hSel
      have ⟨hRecSnap, hRecExtra⟩ := isRecalled_effectiveRecalls_false
        (authorizedSelect_sound hSel).2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1
      exact ⟨manifest, snap, rfl, rfl, hSel, hRecSnap, hRecExtra⟩

/-- Every `catalogGet` response is backed by `Provenance.authorizedSelect` over
an authenticated manifest, snapshot, L1 multimap, and L0 WAL overlay (either on
the cached/read-through shelf or after a `.gapDetected` retry against `backing`),
and returns a variant that is authenticated, fresh, selector-admitted, and
never recalled (neither in `snap.recalls` nor in uncompacted `reader.globalRecalls`
/ `shelf.catalog.recalls`). -/
theorem catalog_read_sound {domain : Domain} {ns key : Bytes} {row : CatalogRow}
    (answered : serveRead reader readable' shelves backing now token proof request
      (.catalogGet domain ns key) = ⟨.ok, .catalogRow row⟩) :
    ∃ (sel : Selector) (shelf : Shelf) (reloaded : Bool) (manifest : Multimap.Manifest)
      (snap : Snapshot) (v : Variant),
      request.parsedSelector reader = some sel ∧
      shelf.catalog.manifest = some manifest ∧
      shelf.catalog.snapshot = some snap ∧
      authorizedSelect reader.hash (reader.routerEnv domain now request proof)
        token proof.signature manifest shelf.catalog.l1
        reader.budget shelf.catalog.wals snap shelf.catalog.timestamp
        reader.policies reader.localLabels shelf.catalog.endorsements
        reader.closureOf sel ns key reloaded (uncompactedRecalls reader shelf.catalog) = some v ∧
      row = variantToRow key v ∧
      isRecalled snap.recalls v = false ∧
      isRecalled (uncompactedRecalls reader shelf.catalog) v = false := by
  simp only [serveRead, serveCatalogGet] at answered
  cases hPSel : request.parsedSelector reader with
  | none => simp [hPSel] at answered
  | some sel =>
    simp only [hPSel] at answered
    let shelf₁ := match backing with | none => shelves domain | some b => readThroughOnMiss (shelves domain) (b domain)
    cases h1 : selectOnShelf reader shelf₁ now token proof request sel domain ns key false with
    | some v =>
      change (match selectOnShelf reader shelf₁ now token proof request sel domain ns key false with | some v => _ | none => _) = _ at answered
      simp only [h1, Response.mk.injEq, Body.catalogRow.injEq, true_and] at answered
      obtain ⟨m, s, hM, hS, hA, hRecSnap, hRecExtra⟩ := selectOnShelf_sound h1
      exact ⟨sel, shelf₁, false, m, s, v, rfl, hM, hS, hA, answered.symm, hRecSnap, hRecExtra⟩
    | none =>
      change (match selectOnShelf reader shelf₁ now token proof request sel domain ns key false with | some v => _ | none => _) = _ at answered
      simp only [h1] at answered
      cases hBack : backing with
      | none => simp [hBack, absent] at answered
      | some b =>
        simp only [hBack] at answered
        split at answered
        · let ref := { b domain with catalog := { (b domain).catalog with cacheFresh := true } }
          cases h2 : selectOnShelf reader ref now token proof request sel domain ns key true with
          | none =>
            change (match selectOnShelf reader ref now token proof request sel domain ns key true with | some v => _ | none => _) = _ at answered
            simp [h2, absent] at answered
          | some v =>
            change (match selectOnShelf reader ref now token proof request sel domain ns key true with | some v => _ | none => _) = _ at answered
            simp only [h2, Response.mk.injEq, Body.catalogRow.injEq, true_and] at answered
            obtain ⟨m, s, hM, hS, hA, hRecSnap, hRecExtra⟩ := selectOnShelf_sound h2
            exact ⟨sel, ref, true, m, s, v, rfl, hM, hS, hA, answered.symm, hRecSnap, hRecExtra⟩
        · simp [absent] at answered

/-- **Immediate Uncompacted Recall Enforcement (`gateway_immediate_recall_hides_variant`):**
An uncompacted recall in `reader.globalRecalls` OR `shelf.catalog.recalls`
immediately hides any matching variant `v` on `catalogGet` (even when
`terrane-compact` is offline and `snap.recalls` has not yet compacted the recall):
neither `selectOnShelf` nor `serveRead ... (.catalogGet ...)` can ever return `v`. -/
theorem gateway_immediate_recall_hides_variant {shelf : Shelf} {sel : Selector}
    {domain : Domain} {ns key : Bytes} {reloaded : Bool} {v : Variant}
    (hRecalled : isRecalled reader.globalRecalls v = true ∨
      isRecalled shelf.catalog.recalls v = true) :
    selectOnShelf reader shelf now token proof request sel domain ns key reloaded ≠ some v := by
  intro hSel
  obtain ⟨_, _, _, _, _, _, hExtra⟩ := selectOnShelf_sound hSel
  have hUncomp : isRecalled (uncompactedRecalls reader shelf.catalog) v = true := by
    simp only [uncompactedRecalls, isRecalled, List.any_append, Bool.or_eq_true]
    exact hRecalled
  rw [hUncomp] at hExtra
  cases hExtra

/-- **Multi-Variant Catalog Query Soundness (`catalogGet_allVariants_sound`):**
Every `200 OK` response from `GET /v1/<domain>/catalog/<ns>/<key>?all=1`
(`Route.catalogGet domain ns key true`) passed `Provenance.authorizedSelectAll`
(token validation, per-key `catalogKeyAuthorized`, `selectorAdmittedByToken`,
`freshnessPolicyAllowed`, `checkFreshness`, manifest/snapshot binding, and
deny-overrides recalls including uncompacted domain/global recalls) and returns
ALL tier-admitted non-recalled variants in `Body.catalogVariants`. -/
theorem catalogGet_allVariants_sound {domain : Domain} {ns key : Bytes}
    {rows : List CatalogVariantRow}
    (answered : serveRead reader readable' shelves backing now token proof request
      (.catalogGet domain ns key true) = ⟨.ok, .catalogVariants rows⟩) :
    ∃ (sel : Selector) (shelf : Shelf) (reloaded : Bool) (manifest : Multimap.Manifest)
      (snap : Snapshot) (vs : List Variant),
      request.parsedSelector reader = some sel ∧
      shelf.catalog.manifest = some manifest ∧
      shelf.catalog.snapshot = some snap ∧
      authorizedSelectAll reader.hash (reader.routerEnv domain now request proof)
        token proof.signature manifest shelf.catalog.l1
        reader.budget shelf.catalog.wals snap shelf.catalog.timestamp
        reader.policies reader.localLabels shelf.catalog.endorsements
        reader.closureOf sel ns key reloaded (uncompactedRecalls reader shelf.catalog) = some vs ∧
      rows = vs.map variantToVariantRow ∧
      ∀ v ∈ vs, v.ns = ns ∧ v.key = key ∧ isRecalled snap.recalls v = false ∧
        isRecalled (uncompactedRecalls reader shelf.catalog) v = false ∧
        ∃ t ∈ sortTiersDesc sel.tiers, v.satisfiesTier sel.requiredLocal t = true := by
  have hSelectAllSound : ∀ {sh : Shelf} {sel : Selector} {reloaded : Bool} {vs : List Variant},
      selectAllOnShelf reader sh now token proof request sel domain ns key reloaded = some vs →
      ∃ m s, sh.catalog.manifest = some m ∧ sh.catalog.snapshot = some s ∧
        authorizedSelectAll reader.hash (reader.routerEnv domain now request proof)
          token proof.signature m sh.catalog.l1 reader.budget sh.catalog.wals s
          sh.catalog.timestamp reader.policies reader.localLabels sh.catalog.endorsements
          reader.closureOf sel ns key reloaded (uncompactedRecalls reader sh.catalog) = some vs ∧
        ∀ v ∈ vs, v.ns = ns ∧ v.key = key ∧ isRecalled s.recalls v = false ∧
          isRecalled (uncompactedRecalls reader sh.catalog) v = false ∧
          ∃ t ∈ sortTiersDesc sel.tiers, v.satisfiesTier sel.requiredLocal t = true := by
    intro sh sel reloaded vs hAll
    unfold selectAllOnShelf at hAll
    cases hM : sh.catalog.manifest with
    | none => simp [hM] at hAll
    | some m =>
      cases hS : sh.catalog.snapshot with
      | none => simp [hM, hS] at hAll
      | some s =>
        simp only [hM, hS] at hAll
        have hSnd := authorizedSelectAll_sound hAll
        refine ⟨m, s, rfl, rfl, hAll, fun v hv => ?_⟩
        obtain ⟨hNs, hKey, hEff, hTier⟩ := hSnd.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2 v hv
        have ⟨hSnap, hExtra⟩ := isRecalled_effectiveRecalls_false hEff
        exact ⟨hNs, hKey, hSnap, hExtra, hTier⟩
  simp only [serveRead, serveCatalogGet, ite_true] at answered
  cases hPSel : request.parsedSelector reader with
  | none => simp [hPSel] at answered
  | some sel =>
    simp only [hPSel] at answered
    let shelf₁ := match backing with | none => shelves domain | some b => readThroughOnMiss (shelves domain) (b domain)
    cases h1 : selectAllOnShelf reader shelf₁ now token proof request sel domain ns key false with
    | some vs =>
      change (match selectAllOnShelf reader shelf₁ now token proof request sel domain ns key false with | some vs => _ | none => _) = _ at answered
      simp only [h1, Response.mk.injEq, Body.catalogVariants.injEq, true_and] at answered
      obtain ⟨m, s, hM, hS, hA, hRec⟩ := hSelectAllSound h1
      exact ⟨sel, shelf₁, false, m, s, vs, rfl, hM, hS, hA, answered.symm, hRec⟩
    | none =>
      change (match selectAllOnShelf reader shelf₁ now token proof request sel domain ns key false with | some vs => _ | none => _) = _ at answered
      simp only [h1] at answered
      cases hBack : backing with
      | none => simp [hBack, absent] at answered
      | some b =>
        simp only [hBack] at answered
        split at answered
        · let ref := { b domain with catalog := { (b domain).catalog with cacheFresh := true } }
          cases h2 : selectAllOnShelf reader ref now token proof request sel domain ns key true with
          | none =>
            change (match selectAllOnShelf reader ref now token proof request sel domain ns key true with | some vs => _ | none => _) = _ at answered
            simp [h2, absent] at answered
          | some vs =>
            change (match selectAllOnShelf reader ref now token proof request sel domain ns key true with | some vs => _ | none => _) = _ at answered
            simp only [h2, Response.mk.injEq, Body.catalogVariants.injEq, true_and] at answered
            obtain ⟨m, s, hM, hS, hA, hRec⟩ := hSelectAllSound h2
            exact ⟨sel, ref, true, m, s, vs, rfl, hM, hS, hA, answered.symm, hRec⟩
        · simp [absent] at answered

/-- **Multi-Head Branch & Earliest-Wins Tag Preservation Over HTTP `?all=1`
(`catalogGet_allVariants_preserves_multi_head_and_tag_semantics`):**
When the top priority tier `t` admits two distinct non-recalled variants
`v₁, v₂ ∈ keyVariants` (for example, an earlier tag `v₁` with
`v₁.attestedAt < v₂.attestedAt`, or two concurrent branch heads `v₁, v₂` on
`heads/main`), `selectAllFromTiers` returns BOTH `v₁` and `v₂` (never
dropping earlier tags or sibling heads to a single newest-`attestedAt` winner),
so HTTP clients querying `GET /v1/<domain>/catalog/<ns>/<key>?all=1` observe
both `variantToVariantRow v₁` and `variantToVariantRow v₂`! -/
theorem catalogGet_allVariants_preserves_multi_head_and_tag_semantics
    {req : List ScopedLabel} {recalls : RecallSet} {keyVariants : List Variant}
    {t : Tier} {rest : List Tier} {v₁ v₂ : Variant}
    (h1Mem : v₁ ∈ keyVariants) (h2Mem : v₂ ∈ keyVariants)
    (h1Sat : v₁.satisfiesTier req t = true) (h2Sat : v₂.satisfiesTier req t = true)
    (h1NotRec : isRecalled recalls v₁ = false) (h2NotRec : isRecalled recalls v₂ = false) :
    let out := selectAllFromTiers req recalls keyVariants (t :: rest)
    v₁ ∈ out ∧ v₂ ∈ out ∧
      variantToVariantRow v₁ ∈ out.map variantToVariantRow ∧
      variantToVariantRow v₂ ∈ out.map variantToVariantRow := by
  intro out
  have h1In : v₁ ∈ (keyVariants.filter (Variant.satisfiesTier req t)).filter
      (fun v => !isRecalled recalls v) :=
    List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨h1Mem, h1Sat⟩, by simp [h1NotRec]⟩
  have h2In : v₂ ∈ (keyVariants.filter (Variant.satisfiesTier req t)).filter
      (fun v => !isRecalled recalls v) :=
    List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨h2Mem, h2Sat⟩, by simp [h2NotRec]⟩
  have hNonEmpty : (!((keyVariants.filter (Variant.satisfiesTier req t)).filter
      (fun v => !isRecalled recalls v)).isEmpty) = true := by
    cases hList : (keyVariants.filter (Variant.satisfiesTier req t)).filter
        (fun v => !isRecalled recalls v) with
    | nil => rw [hList] at h1In; cases h1In
    | cons _ _ => rfl
  have hOutEq : out = (keyVariants.filter (Variant.satisfiesTier req t)).filter
      (fun v => !isRecalled recalls v) := by
    simp only [out, selectAllFromTiers, hNonEmpty, ite_true]
  rw [hOutEq]
  exact ⟨h1In, h2In, List.mem_map.mpr ⟨v₁, h1In, rfl⟩, List.mem_map.mpr ⟨v₂, h2In, rfl⟩⟩

/-- **Read-Through & Gap Retry (`catalogGet_readThrough_on_gap`):**
When the cached shelf (`cacheFresh = true`) misses due to a genuine WAL
`.gapDetected` (`shelfHasWalGap = true`) and `backing = some b` serves the key
with `reloadedAfterGap := true`, `serveCatalogGet` transparently returns
`200 OK` instead of a false `404`! -/
theorem catalogGet_readThrough_on_gap {b : Domain → Shelf} {sel : Selector} {domain : Domain}
    {ns key : Bytes} {v : Variant}
    (hPSel : request.parsedSelector reader = some sel)
    (hFresh : (shelves domain).catalog.cacheFresh = true)
    (hGap : shelfHasWalGap reader (shelves domain) now proof request domain = true)
    (hMiss₁ : selectOnShelf reader (shelves domain) now token proof
      request sel domain ns key false = none)
    (hHit₂ : selectOnShelf reader
      { b domain with catalog := { (b domain).catalog with cacheFresh := true } } now token proof
      request sel domain ns key true = some v) :
    serveCatalogGet reader shelves (some b) now token proof request domain ns key =
      ⟨.ok, .catalogRow (variantToRow key v)⟩ := by
  simp [serveCatalogGet, hPSel, readThroughOnMiss, hFresh, hGap, hMiss₁, hHit₂]

/-- **Stale-Shelf Persistent WAL-Gap Quarantine (`catalogGet_stale_shelf_quarantines_persistent_gap`):**
When the cached shelf is stale (`cacheFresh = false`) and `backing = some b`
provides a freshly loaded shelf `refreshed` that itself has a persistent WAL gap
(`shelfHasWalGap reader refreshed = true`), `serveCatalogGet` retries
`refreshed` with `reloadedAfterGap := true` so the persistently gapped writer is
quarantined instead of failing closed with `404`! -/
theorem catalogGet_stale_shelf_quarantines_persistent_gap {b : Domain → Shelf}
    {sel : Selector} {domain : Domain} {ns key : Bytes} {v : Variant}
    (hPSel : request.parsedSelector reader = some sel)
    (hStale : (shelves domain).catalog.cacheFresh = false)
    (hGap : shelfHasWalGap reader
      { b domain with catalog := { (b domain).catalog with cacheFresh := true } }
      now proof request domain = true)
    (hMiss₁ : selectOnShelf reader
      { b domain with catalog := { (b domain).catalog with cacheFresh := true } }
      now token proof request sel domain ns key false = none)
    (hHit₂ : selectOnShelf reader
      { b domain with catalog := { (b domain).catalog with cacheFresh := true } }
      now token proof request sel domain ns key true = some v) :
    serveCatalogGet reader shelves (some b) now token proof request domain ns key =
      ⟨.ok, .catalogRow (variantToRow key v)⟩ := by
  simp [serveCatalogGet, hPSel, readThroughOnMiss, hStale, hGap, hMiss₁, hHit₂]

/-- **Stale-Shelf Persistent WAL-Gap Quarantine on Scan (`catalogScan_stale_shelf_quarantines_persistent_gap`):**
When the cached shelf is stale (`cacheFresh = false`) and `backing = some b`
provides a freshly loaded shelf `refreshed` with a persistent WAL gap,
`serveCatalogScan` retries `refreshed` with `reloadedAfterGap := true` instead
of failing closed with `404`. -/
theorem catalogScan_stale_shelf_quarantines_persistent_gap {b : Domain → Shelf}
    {sel : Selector} {domain : Domain} {ns pre : Bytes} {limit : Nat}
    {after : Option Bytes} {pairs : List (Bytes × Variant)}
    (hPSel : request.parsedSelector reader = some sel)
    (hStale : (shelves domain).catalog.cacheFresh = false)
    (hGap : shelfHasWalGap reader
      { b domain with catalog := { (b domain).catalog with cacheFresh := true } }
      now proof request domain = true)
    (hMiss₁ : scanOnShelf reader
      { b domain with catalog := { (b domain).catalog with cacheFresh := true } }
      now token proof request sel domain ns pre false = none)
    (hHit₂ : scanOnShelf reader
      { b domain with catalog := { (b domain).catalog with cacheFresh := true } }
      now token proof request sel domain ns pre true = some pairs) :
    serveCatalogScan reader shelves (some b) now token proof request domain ns pre limit after =
      paginateScan pairs limit after := by
  simp [serveCatalogScan, hPSel, readThroughOnMiss, hStale, hGap, hMiss₁, hHit₂]

/-- **No Premature WAL Quarantine on Backing (`catalogGet_no_premature_quarantine`):**
If no WAL gap occurred on the resolved shelf
(`shelfHasWalGap reader (readThroughOnMiss (shelves domain) (b domain)) = false`),
then a `none` from `selectOnShelf ... false` returns `absent` immediately without
ever invoking `reloadedAfterGap := true` on `backing`! -/
theorem catalogGet_no_premature_quarantine {b : Domain → Shelf} {sel : Selector} {domain : Domain}
    {ns key : Bytes}
    (hPSel : request.parsedSelector reader = some sel)
    (hNoGap : shelfHasWalGap reader (readThroughOnMiss (shelves domain) (b domain))
      now proof request domain = false)
    (hMiss₁ : selectOnShelf reader (readThroughOnMiss (shelves domain) (b domain)) now token proof
      request sel domain ns key false = none) :
    serveCatalogGet reader shelves (some b) now token proof request domain ns key = absent := by
  simp [serveCatalogGet, hPSel, hMiss₁, hNoGap]

private theorem paginateScan_sound {pairs : List (Bytes × Variant)} {limit : Nat}
    {after : Option Bytes} {rows : List CatalogRow} {nextAfter : Option Bytes}
    {snap : Snapshot} {extra : RecallSet} {pre : Bytes}
    (hPag : paginateScan pairs limit after = ⟨.ok, .catalogScan rows nextAfter⟩)
    (hPairRec : ∀ p ∈ pairs, isRecalled snap.recalls p.2 = false ∧
      isRecalled extra p.2 = false ∧ Store.bytesPrefix pre p.1 = true) :
    rows.length ≤ limit ∧
      ∀ row ∈ rows,
        (∀ cursor, after = some cursor → cursor < row.key) ∧
        ∃ v, (row.key, v) ∈ pairs ∧ row = variantToRow row.key v ∧
          isRecalled snap.recalls v = false ∧ isRecalled extra v = false ∧
          Store.bytesPrefix pre row.key = true := by
  unfold paginateScan at hPag
  simp only [Response.mk.injEq, Body.catalogScan.injEq, true_and] at hPag
  obtain ⟨hRows, -⟩ := hPag
  let filtered := match after with | none => pairs | some cursor => pairs.filter fun p => decide (cursor < p.1)
  refine ⟨?_, ?_⟩
  · rw [← hRows, List.length_map, List.length_take]
    exact Nat.min_le_left _ _
  · intro row hMem
    rw [← hRows, List.mem_map] at hMem
    obtain ⟨⟨k, v⟩, hTake, rfl⟩ := hMem
    have hFilt : (k, v) ∈ filtered := List.mem_of_mem_take hTake
    have hInPairs : (k, v) ∈ pairs := by
      cases after with
      | none => exact hFilt
      | some cursor => exact (List.mem_filter.mp hFilt).1
    have hRec := hPairRec (k, v) hInPairs
    refine ⟨fun cursor hAft => ?_, v, hInPairs, rfl, hRec.1, hRec.2.1, hRec.2.2⟩
    subst hAft
    exact of_decide_eq_true (List.mem_filter.mp hFilt).2

private theorem scanOnShelf_sound {shelf : Shelf} {sel : Selector} {domain : Domain} {ns pre : Bytes}
    {reloaded : Bool} {pairs : List (Bytes × Variant)}
    (hScan : scanOnShelf reader shelf now token proof request sel domain ns pre reloaded = some pairs) :
    ∃ manifest snap,
      shelf.catalog.manifest = some manifest ∧
      shelf.catalog.snapshot = some snap ∧
      authorizedPrefixScan reader.hash (reader.routerEnv domain now request proof)
        token proof.signature manifest shelf.catalog.l1
        reader.budget shelf.catalog.wals snap shelf.catalog.timestamp
        reader.policies reader.localLabels shelf.catalog.endorsements
        reader.closureOf sel ns pre reloaded (uncompactedRecalls reader shelf.catalog) = some pairs ∧
      ∀ p ∈ pairs, isRecalled snap.recalls p.2 = false ∧
        isRecalled (uncompactedRecalls reader shelf.catalog) p.2 = false ∧
        Store.bytesPrefix pre p.1 = true := by
  unfold scanOnShelf at hScan
  cases hM : shelf.catalog.manifest with
  | none => simp [hM] at hScan
  | some manifest =>
    cases hS : shelf.catalog.snapshot with
    | none => simp [hM, hS] at hScan
    | some snap =>
      simp only [hM, hS] at hScan
      refine ⟨manifest, snap, rfl, rfl, hScan, fun p hp => ?_⟩
      have hRec := authorizedPrefixScan_never_returns_recalled hScan hp
      have ⟨hSnapRec, hExtraRec⟩ := isRecalled_effectiveRecalls_false hRec.1
      exact ⟨hSnapRec, hExtraRec, hRec.2.2.2⟩

/-- Every `catalogScan` response is backed by `Provenance.authorizedPrefixScan`,
enforces `rows.length ≤ limit`, filters strictly past `after` when supplied,
and returns only variants whose keys start with `pre` and are never recalled
(neither in `snap.recalls` nor in uncompacted `reader.globalRecalls` /
`shelf.catalog.recalls`). -/
theorem prefix_scan_sound {domain : Domain} {ns pre : Bytes} {limit : Nat}
    {after : Option Bytes} {rows : List CatalogRow} {nextAfter : Option Bytes}
    (answered : serveRead reader readable' shelves backing now token proof request
      (.catalogScan domain ns pre limit after) = ⟨.ok, .catalogScan rows nextAfter⟩) :
    ∃ (sel : Selector) (shelf : Shelf) (reloaded : Bool) (manifest : Multimap.Manifest)
      (snap : Snapshot) (pairs : List (Bytes × Variant)),
      request.parsedSelector reader = some sel ∧
      shelf.catalog.manifest = some manifest ∧
      shelf.catalog.snapshot = some snap ∧
      authorizedPrefixScan reader.hash (reader.routerEnv domain now request proof)
        token proof.signature manifest shelf.catalog.l1
        reader.budget shelf.catalog.wals snap shelf.catalog.timestamp
        reader.policies reader.localLabels shelf.catalog.endorsements
        reader.closureOf sel ns pre reloaded (uncompactedRecalls reader shelf.catalog) = some pairs ∧
      rows.length ≤ limit ∧
      ∀ row ∈ rows,
        (∀ cursor, after = some cursor → cursor < row.key) ∧
        ∃ v, (row.key, v) ∈ pairs ∧ row = variantToRow row.key v ∧
          isRecalled snap.recalls v = false ∧
          isRecalled (uncompactedRecalls reader shelf.catalog) v = false ∧
          Store.bytesPrefix pre row.key = true := by
  simp only [serveRead, serveCatalogScan] at answered
  cases hPSel : request.parsedSelector reader with
  | none => simp [hPSel] at answered
  | some sel =>
    simp only [hPSel] at answered
    let shelf₁ := match backing with | none => shelves domain | some b => readThroughOnMiss (shelves domain) (b domain)
    cases h1 : scanOnShelf reader shelf₁ now token proof request sel domain ns pre false with
    | some pairs =>
      change (match scanOnShelf reader shelf₁ now token proof request sel domain ns pre false with | some pairs => _ | none => _) = _ at answered
      simp only [h1] at answered
      obtain ⟨m, s, hM, hS, hA, hRec⟩ := scanOnShelf_sound h1
      obtain ⟨hLen, hAll⟩ := paginateScan_sound answered hRec
      exact ⟨sel, shelf₁, false, m, s, pairs, rfl, hM, hS, hA, hLen, hAll⟩
    | none =>
      change (match scanOnShelf reader shelf₁ now token proof request sel domain ns pre false with | some pairs => _ | none => _) = _ at answered
      simp only [h1] at answered
      cases hBack : backing with
      | none => simp [hBack, absent] at answered
      | some b =>
        simp only [hBack] at answered
        split at answered
        · let ref := { b domain with catalog := { (b domain).catalog with cacheFresh := true } }
          cases h2 : scanOnShelf reader ref now token proof request sel domain ns pre true with
          | none =>
            change (match scanOnShelf reader ref now token proof request sel domain ns pre true with | some pairs => _ | none => _) = _ at answered
            simp [h2, absent] at answered
          | some pairs =>
            change (match scanOnShelf reader ref now token proof request sel domain ns pre true with | some pairs => _ | none => _) = _ at answered
            simp only [h2] at answered
            obtain ⟨m, s, hM, hS, hA, hRec⟩ := scanOnShelf_sound h2
            obtain ⟨hLen, hAll⟩ := paginateScan_sound answered hRec
            exact ⟨sel, ref, true, m, s, pairs, rfl, hM, hS, hA, hLen, hAll⟩
        · simp [absent] at answered

/-- `catalogManifest` only answers `ok` when freshness policy, `checkFreshness`,
and full manifest-snapshot binding hold on the resolved shelf (`readThroughOnMiss`
when `backing` is configured), returning `m.hotcacheHash` and
`verifiedTimestampNow` (never echoing an unverified timestamp). -/
theorem manifest_freshness_verified {domain : Domain} {summary : ManifestSummary}
    (answered : serveRead reader readable' shelves backing now token proof request
      (.catalogManifest domain) = ⟨.ok, .manifest summary⟩) :
    let shelf := match backing with | none => shelves domain | some b => readThroughOnMiss (shelves domain) (b domain)
    ∃ sel m snap,
      request.parsedSelector reader = some sel ∧
      shelf.catalog.manifest = some m ∧
      shelf.catalog.snapshot = some snap ∧
      freshnessPolicyAllowed reader.minFreshness sel.freshness = true ∧
      checkFreshness reader.sigScheme reader.snapshotKeys reader.tsKeys
        reader.catalogId domain sel.freshness sel.localFloorSeq now snap
        shelf.catalog.timestamp = true ∧
      summary = ⟨m.compactorEpoch, m.seq, m.hotcacheHash, snap.manifestSeq,
        verifiedTimestampNow reader domain now snap shelf.catalog.timestamp⟩ := by
  simp only [serveRead, serveCatalogManifest] at answered
  cases hPSel : request.parsedSelector reader with
  | none => simp [hPSel] at answered
  | some sel =>
    simp only [hPSel] at answered
    let shelf := match backing with | none => shelves domain | some b => readThroughOnMiss (shelves domain) (b domain)
    change (match shelf.catalog.manifest, shelf.catalog.snapshot with
      | some m, some snap =>
        if freshnessPolicyAllowed reader.minFreshness sel.freshness &&
           checkFreshness reader.sigScheme reader.snapshotKeys reader.tsKeys
             reader.catalogId domain sel.freshness sel.localFloorSeq now snap shelf.catalog.timestamp &&
           m.wellFormed &&
           m.catalogId == reader.catalogId &&
           m.domain == domain &&
           snap.catalogId == reader.catalogId &&
           snap.domain == domain &&
           snap.manifestSeq == m.seq &&
           snap.catalogRoot == m.treeRoot &&
           snap.recallRoot == m.recallRoot &&
           snap.manifestHash == Multimap.manifestHash m then
          Response.mk .ok (.manifest ⟨m.compactorEpoch, m.seq, m.hotcacheHash, snap.manifestSeq,
            verifiedTimestampNow reader domain now snap shelf.catalog.timestamp⟩)
        else absent
      | _, _ => absent) = ⟨.ok, .manifest summary⟩ at answered
    cases hM : shelf.catalog.manifest with
    | none => simp [hM, absent] at answered
    | some m =>
      cases hS : shelf.catalog.snapshot with
      | none => simp [hM, hS, absent] at answered
      | some snap =>
        rw [hM, hS] at answered
        dsimp only at answered
        by_cases hCond : (freshnessPolicyAllowed reader.minFreshness sel.freshness &&
           checkFreshness reader.sigScheme reader.snapshotKeys reader.tsKeys
             reader.catalogId domain sel.freshness sel.localFloorSeq now snap shelf.catalog.timestamp &&
           m.wellFormed &&
           m.catalogId == reader.catalogId &&
           m.domain == domain &&
           snap.catalogId == reader.catalogId &&
           snap.domain == domain &&
           snap.manifestSeq == m.seq &&
           snap.catalogRoot == m.treeRoot &&
           snap.recallRoot == m.recallRoot &&
           snap.manifestHash == Multimap.manifestHash m) = true
        · simp only [hCond, ↓reduceIte, Response.mk.injEq, Body.manifest.injEq, true_and] at answered
          simp only [Bool.and_eq_true] at hCond
          exact ⟨sel, m, snap, rfl, hM, hS, hCond.1.1.1.1.1.1.1.1.1.1,
            hCond.1.1.1.1.1.1.1.1.1.2, answered.symm⟩
        · simp [hCond, absent] at answered

/-! ## Read-Through Monotonicity -/

/-- Refreshing a cached shelf from an authoritative backing shelf whose manifest
sequence is at least the cached sequence produces a fresh shelf whose manifest
sequence is at least the cached sequence (and never regresses). -/
theorem readThrough_monotone {cached backingShelf : Shelf}
    (hAdv : cached.manifestSeq ≤ backingShelf.manifestSeq) :
    (readThroughOnMiss cached backingShelf).catalog.cacheFresh = true ∧
      cached.manifestSeq ≤ (readThroughOnMiss cached backingShelf).manifestSeq := by
  unfold readThroughOnMiss
  split
  · next hFresh => exact ⟨hFresh, Nat.le_refl _⟩
  · exact ⟨rfl, hAdv⟩

/-! ## Write Theorems -/

/-- Only `packPut`, `walAppend`, `walPackPut`, `endorse`, `recall`, and
`globalRecall` write to the store. -/
theorem reads_no_effect (config : Config) (readable : List Domain) (shelves : Domain → Shelf)
    (backing : Option (Domain → Shelf))
    (now : Nat) (token : Authz.Token) (proof : Proof) (request : Request) {route : Route}
    (notPack : ∀ domain pack, route ≠ .packPut domain pack)
    (notWal : ∀ domain writer, route ≠ .walAppend domain writer)
    (notWalPack : ∀ domain writer pack, route ≠ .walPackPut domain writer pack)
    (notEndorse : ∀ domain, route ≠ .endorse domain)
    (notRecall : ∀ domain, route ≠ .recall domain)
    (notGlobalRecall : route ≠ .globalRecall) :
    serve config readable shelves backing now token proof request route =
      (serveRead config.toReader readable shelves backing now token proof request route, []) := by
  cases route <;> first
    | rfl
    | exact absurd rfl (notPack _ _)
    | exact absurd rfl (notWal _ _)
    | exact absurd rfl (notWalPack _ _ _)
    | exact absurd rfl (notEndorse _)
    | exact absurd rfl (notRecall _)
    | exact absurd rfl notGlobalRecall

/-- The index rows of framed bodies list the bodies' identifiers in order. -/
theorem rowsFrom_ids : ∀ (offset : Nat) (bodies : List Pack.Body),
    (Pack.rowsFrom offset bodies).map (·.id) = bodies.map (·.id)
  | _, [] => rfl
  | offset, b :: rest => by simp [Pack.rowsFrom, rowsFrom_ids _ rest]

/-- An upload that passes was accepted by `Format.Pack.verify` with the
derived index, and every body hashes to its identifier. -/
theorem verified_sound {config : Config} {pack : Digest} {bytes : Bytes} {index : Pack.Index}
    (passed : verified config pack bytes = some index) :
    Pack.indexOf Ident.id bytes = some index ∧
      ∃ bodies, Pack.verify Ident.id config.decompress pack bytes (Pack.encodeIndex index) =
          .ok bodies ∧
        index.rows.map (·.id) = bodies.map (·.id) ∧
        ∀ b ∈ bodies, ∃ content,
          b.content config.decompress = some content ∧ Ident.id b.kind content = b.id := by
  obtain ⟨derived, accepted⟩ := Option.filter_eq_some_iff.mp passed
  refine ⟨derived, ?_⟩
  split at accepted
  · next bodies ok =>
    refine ⟨bodies, ok, ?_, fun b mem => Pack.verify_sound ok mem⟩
    have scanned := (Pack.verify_ok_iff.mp ok).1
    simp only [Pack.indexOf, scanned, Option.map_some, Option.some.injEq] at derived
    rw [← derived]
    exact rowsFrom_ids 8 bodies
  · cases accepted

/-- Every effect of `servePackPut` stores the pack under `config.packNonce`
only after `verified` succeeded and no live upload exists. -/
theorem packPut_effects {config : Config} {domain : Domain} {pack : Digest} {effect : Effect}
    (mem : effect ∈ (servePackPut config shelves now request domain pack).2) :
    ∃ index, effect = .putPack domain pack config.packNonce request.body index ∧
      verified config pack request.body = some index ∧
      (shelves domain).findLivePack pack = none ∧
      (shelves domain).tombstones.lookup (pack, config.packNonce) = none := by
  unfold servePackPut at mem
  split at mem
  · simp at mem
  · split at mem
    · simp at mem
    · split at mem
      · simp at mem
      · next index passed =>
        split at mem
        · simp at mem
        · next noLive =>
          split at mem
          · simp at mem
          · next noTomb =>
            split at mem
            · simp at mem
            · simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
              refine ⟨index, mem, passed, noLive, ?_⟩
              cases hL : (shelves domain).tombstones.lookup (pack, config.packNonce) with
              | none => rfl
              | some _ => simp [hL] at noTomb

/-- A pack is stored by the gateway only when `Format.Pack.verify` accepted it. -/
theorem pack_put_verified {config : Config} {domain : Domain} {pack : Digest} {nonce : Bytes}
    {bytes : Bytes} {index : Pack.Index}
    (mem : Effect.putPack domain pack nonce bytes index ∈
      (servePackPut config shelves now request domain pack).2) :
    nonce = config.packNonce ∧ bytes = request.body ∧
      ∃ bodies, Pack.verify Ident.id config.decompress pack bytes (Pack.encodeIndex index) =
          .ok bodies ∧
        ∀ b ∈ bodies, ∃ content,
          b.content config.decompress = some content ∧ Ident.id b.kind content = b.id := by
  obtain ⟨idx, hEq, hVer, -, -⟩ := packPut_effects mem
  cases hEq
  obtain ⟨-, bodies, hOk, -, hSound⟩ := verified_sound hVer
  exact ⟨rfl, rfl, bodies, hOk, hSound⟩

/-- Every effect of `serveWalAppend` requires `If-None-Match: *`
(`Condition.create`), strict caller-token binding (`seg.header.token = token`,
`seg.header.signer = token.holder`), passes `Wal.decodeSegment` +
`Wal.validateSegment` for `(config.catalogId, domain, writer, seg.header.seq, now)`,
and only appends when `(writer, seq)` is neither occupied in L0 WALs nor already
compacted (`walSlotOccupied writer seq = false`). -/
theorem wal_append_verified {config : Config} {domain : Domain} {writer : Bytes} {effect : Effect}
    (mem : effect ∈ (serveWalAppend config shelves now token proof request domain writer).2) :
    Condition.parse request.ifNoneMatch = some .create ∧
      ∃ seg,
        effect = .putWal domain writer seg.header.seq request.body seg ∧
        Wal.decodeSegment request.body config.budget = some seg ∧
        seg.header.domain = domain ∧
        seg.header.writerId = writer ∧
        seg.header.token = token ∧
        seg.header.signer = token.holder ∧
        Wal.validateSegment config.sigScheme (Format.Token.scheme config.verify (request.envelope proof))
          config.issuers config.budget config.catalogId domain ⟨seg, seg.header.seq, now⟩ = true ∧
        (shelves domain).catalog.walSlotOccupied writer seg.header.seq = false ∧
        walAppendChecksOk config shelves now token proof request domain writer seg = true := by
  unfold serveWalAppend at mem
  split at mem
  · simp at mem
  · split at mem
    · simp at mem
    · next hCond =>
      have hCreate : Condition.parse request.ifNoneMatch = some .create := by
        simpa using hCond
      cases hDec : Wal.decodeSegment request.body config.budget with
      | none => simp [hDec] at mem
      | some seg =>
        simp only [hDec] at mem
        split at mem
        · next hVal =>
          simp only [Bool.and_eq_true, beq_iff_eq] at hVal
          split at mem
          · simp at mem
          · next hNoSlot =>
            have hSlotFalse : (shelves domain).catalog.walSlotOccupied writer seg.header.seq = false := by
              cases hS : (shelves domain).catalog.walSlotOccupied writer seg.header.seq with
              | false => rfl
              | true => exact absurd hS hNoSlot
            split at mem
            · simp at mem
            · next hChecksNotFalse =>
              have hChecksTrue : walAppendChecksOk config shelves now token proof request domain writer seg = true := by
                cases hC : walAppendChecksOk config shelves now token proof request domain writer seg with
                | true => rfl
                | false => exact absurd (by simp [hC]) hChecksNotFalse
              split at mem
              · simp at mem
              · simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
                exact ⟨hCreate, seg, mem, rfl, hVal.1.1.1.1, hVal.1.1.1.2, hVal.1.1.2, hVal.1.2,
                  hVal.2, hSlotFalse, hChecksTrue⟩
        · simp at mem

/-- A WAL append without `If-None-Match: *` writes nothing and returns
`preconditionRequired` (when the store is writable). -/
theorem walAppend_requires_create_condition {config : Config} {domain : Domain} {writer : Bytes}
    (hWritable : config.writable = true)
    (hNotCreate : Condition.parse request.ifNoneMatch ≠ some .create) :
    serveWalAppend config shelves now token proof request domain writer =
      (⟨.preconditionRequired, .none⟩, []) := by
  have hNe : (Condition.parse request.ifNoneMatch != some .create) = true := by
    simp [hNotCreate]
  simp [serveWalAppend, hWritable, hNe]

/-- Every effect of `serveWalPackPut` requires `(Authz.writerIdClaimKey, writer)`
in `token.root.claims`, stores the writer-scoped delta pack under
`config.packNonce` only after `verified` succeeded, only when no live upload
exists for `(writer, pack)`, and returns `201 Created` carrying
`Body.walPackPutResponse config.packNonce`. -/
theorem walPackPut_effects {config : Config} {domain : Domain} {writer : Bytes} {pack : Digest}
    {effect : Effect}
    (mem : effect ∈ (serveWalPackPut config shelves now token request domain writer pack).2) :
    (Authz.writerIdClaimKey, writer) ∈ token.root.claims ∧
      (serveWalPackPut config shelves now token request domain writer pack).1 =
        ⟨.created, .walPackPutResponse config.packNonce⟩ ∧
      ∃ index, effect = .putWalPack domain writer pack config.packNonce request.body index ∧
        verified config pack request.body = some index ∧
        (shelves domain).findLiveWalPack writer pack = none := by
  unfold serveWalPackPut at mem ⊢
  split at mem
  · simp at mem
  · next hW =>
    split at mem
    · simp at mem
    · next hClaim =>
      have hMemClaim : (Authz.writerIdClaimKey, writer) ∈ token.root.claims := by
        simpa using hClaim
      split at mem
      · simp at mem
      · next hMax =>
        split at mem
        · simp at mem
        · next index passed =>
          split at mem
          · simp at mem
          · next noLive =>
            split at mem
            · simp at mem
            · next hNoTomb =>
              split at mem
              · simp at mem
              · next hRoom =>
                simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
                refine ⟨hMemClaim, ?_, index, mem, passed, noLive⟩
                simp [hW, hClaim, hMax, hNoTomb, hRoom]

/-- A writer-scoped WAL delta pack is stored only when `token` binds
`(Authz.writerIdClaimKey, writer)`, `Format.Pack.verify` accepted it, and the
response returns `201 Created` with `Body.walPackPutResponse config.packNonce`. -/
theorem walPackPut_verified {config : Config} {domain : Domain} {writer : Bytes} {pack : Digest}
    {nonce : Bytes} {bytes : Bytes} {index : Pack.Index}
    (mem : Effect.putWalPack domain writer pack nonce bytes index ∈
      (serveWalPackPut config shelves now token request domain writer pack).2) :
    (Authz.writerIdClaimKey, writer) ∈ token.root.claims ∧
      nonce = config.packNonce ∧ bytes = request.body ∧
      (serveWalPackPut config shelves now token request domain writer pack).1 =
        ⟨.created, .walPackPutResponse config.packNonce⟩ ∧
      ∃ bodies, Pack.verify Ident.id config.decompress pack bytes (Pack.encodeIndex index) =
          .ok bodies ∧
        ∀ b ∈ bodies, ∃ content,
          b.content config.decompress = some content ∧ Ident.id b.kind content = b.id := by
  obtain ⟨hClaim, hResp, idx, hEq, hVer, -⟩ := walPackPut_effects mem
  cases hEq
  obtain ⟨-, bodies, hOk, -, hSound⟩ := verified_sound hVer
  exact ⟨hClaim, rfl, rfl, hResp, bodies, hOk, hSound⟩

/-- Deduplicating `PUT /v1/<domain>/wal/<writer>/packs/<id>` against an already
live `(writer, pack)` upload emits zero side effects and returns `200 OK`
carrying the existing upload's 16-byte nonce `existing.1` so the writer can
reference `(pack, existing.1)` in its next `SegmentHeader.deltaPacks`. -/
theorem walPackPut_dedup_returns_existing_nonce {config : Config} {domain : Domain}
    {writer : Bytes} {pack : Digest} {index : Pack.Index} {existing : Bytes × Pack.Index}
    (hWritable : config.writable = true)
    (hClaim : (Authz.writerIdClaimKey, writer) ∈ token.root.claims)
    (hSize : request.body.length ≤ config.maxPack)
    (hVer : verified config pack request.body = some index)
    (hLive : (shelves domain).findLiveWalPack writer pack = some existing) :
    serveWalPackPut config shelves now token request domain writer pack =
      (⟨.ok, .walPackPutResponse existing.1⟩, []) := by
  have hNotGt : ¬(config.maxPack < request.body.length) := Nat.not_lt.mpr hSize
  simp [serveWalPackPut, hWritable, hClaim, hNotGt, hVer, hLive]

/-- Every object-store operation generated by a validated `serveWalPackPut`
effect is an immutable, valid `WalKey.deltaPack` or `WalKey.deltaIndex`. -/
theorem walPackPut_operations_immutable {config : Config} {domain : Domain} {writer : Bytes}
    {pack : Digest}
    (hWf : (Route.walPackPut domain writer pack).wellFormed = true)
    (hNonce : config.packNonce.length = Keys.nonceBytes)
    {effect : Effect} {op : Operation}
    (hEff : effect ∈ (serveWalPackPut config shelves now token request domain writer pack).2)
    (hOp : op ∈ effect.operations) :
    op.allowed = true := by
  obtain ⟨-, -, idx, rfl, -, -⟩ := walPackPut_effects hEff
  simp only [Route.wellFormed, Bool.and_eq_true, beq_iff_eq] at hWf
  simp only [Effect.operations, List.mem_cons, List.not_mem_nil, or_false] at hOp
  rcases hOp with rfl | rfl <;>
    simp [Operation.allowed, Wal.WalKey.keyClass, Wal.WalKey.valid, hWf.1.1, hWf.1.2, hWf.2, hNonce]

/-- Every effect of `serveEndorse` carries a well-formed, live,
catalogId/domain-bound, policy-authorized (matching `labelKey`, `labelValue`,
and `authorizedEndorsers`), cryptographically verified `Endorsement`. -/
theorem endorse_verified {config : Config} {domain : Domain} {effect : Effect}
    (mem : effect ∈ (serveEndorse config now request domain).2) :
    ∃ e, effect = .putEndorsement domain e ∧
      decodeEndorsement request.body = some e ∧
      e.wellFormed = true ∧ e.liveAt now = true ∧
      e.target.catalogId = config.catalogId ∧
      e.target.domain = domain ∧
      (∃ p ∈ config.policies,
        p.labelKey = e.labelKey ∧ p.labelValue = e.labelValue ∧
        e.endorser ∈ p.authorizedEndorsers) ∧
      config.sigScheme.verify e.endorser (endorsementPreimage e) e.signature = true := by
  unfold serveEndorse at mem
  split at mem
  · simp at mem
  · split at mem
    · simp at mem
    · cases hDec : decodeEndorsement request.body with
      | none => simp [hDec] at mem
      | some e =>
        simp only [hDec] at mem
        split at mem
        · next hOk =>
          simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
          simp only [Bool.and_eq_true, beq_iff_eq, List.any_eq_true, List.contains_eq_mem,
            decide_eq_true_eq] at hOk
          obtain ⟨p, hpMem, ⟨hK, hV⟩, hEnd⟩ := hOk.1.2
          exact ⟨e, mem, rfl, hOk.1.1.1.1.1, hOk.1.1.1.1.2, hOk.1.1.1.2, hOk.1.1.2,
            ⟨p, hpMem, hK, hV, hEnd⟩, hOk.2⟩
        · simp at mem

/-- Every effect of `serveRecall` decodes canonical CBOR `recallRequestLayout`
(`request.body`, covered by `Envelope.bodyHash`), carries a well-formed
`RecallEntry` bounded symmetrically by `Wal.maxAttestSkew`
(`now ≤ r.recalledAt + Wal.maxAttestSkew` and
`r.recalledAt ≤ now + Wal.maxAttestSkew`), and for any `.tokenId` recall
verifies cryptographic root-block expiry coverage
(`Provenance.tokenRecallCoversRoot`). -/
theorem recall_wellFormed {config : Config} {domain : Domain} {effect : Effect}
    (mem : effect ∈ (serveRecall config now proof request domain).2) :
    ∃ r root?, effect = .putRecall domain r ∧
      decodeRecallRequest request.body = some (r, root?) ∧ r.wellFormed = true ∧
      now ≤ r.recalledAt + Wal.maxAttestSkew ∧
      r.recalledAt ≤ now + Wal.maxAttestSkew ∧
      (∀ id exp, r.target = .tokenId id exp →
        ∃ root, root? = some root ∧
          tokenRecallCoversRoot config.hash
            (Format.Token.scheme config.verify (request.envelope proof)) root r) := by
  unfold serveRecall at mem
  split at mem
  · simp at mem
  · split at mem
    · simp at mem
    · cases hDec : decodeRecallRequest request.body with
      | none => simp [hDec] at mem
      | some pair =>
        obtain ⟨r, root?⟩ := pair
        simp only [hDec] at mem
        cases hTgt : r.target with
        | contentDigest _ | unsignedPayload _ =>
          simp only [hTgt] at mem
          split at mem
          · next hOk =>
            simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
            simp only [Bool.and_eq_true, decide_eq_true_eq] at hOk
            exact ⟨r, root?, mem, rfl, hOk.1.1.1, hOk.1.1.2, hOk.1.2,
              fun _ _ hEq => by rw [hTgt] at hEq; cases hEq⟩
          · simp at mem
        | tokenId id exp =>
          simp only [hTgt] at mem
          cases hReq : root? with
          | none => simp [hReq] at mem
          | some root =>
            simp only [hReq] at mem
            split at mem
            · next hOk =>
              simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
              simp only [Bool.and_eq_true, decide_eq_true_eq] at hOk
              refine ⟨r, some root, mem, rfl, hOk.1.1.1, hOk.1.1.2, hOk.1.2, fun id' exp' hEq => ?_⟩
              refine ⟨root, rfl, ?_⟩
              exact (tokenRecallCoversRootBool_iff config.hash
                (Format.Token.scheme config.verify (request.envelope proof)) root r).mp hOk.2
            · simp at mem

/-- Every global recall effect emitted by `serveGlobalRecall` carries a
canonical CBOR `recallRequestLayout`-decoded, well-formed `RecallEntry` with
symmetric `recalledAt` skew and cryptographic root-block expiry coverage for
`.tokenId` recalls. -/
theorem globalRecall_wellFormed {config : Config} {effect : Effect}
    (mem : effect ∈ (serveGlobalRecall config now proof request).2) :
    ∃ r root?, effect = .putGlobalRecall r ∧
      decodeRecallRequest request.body = some (r, root?) ∧ r.wellFormed = true ∧
      now ≤ r.recalledAt + Wal.maxAttestSkew ∧
      r.recalledAt ≤ now + Wal.maxAttestSkew ∧
      (∀ id exp, r.target = .tokenId id exp →
        ∃ root, root? = some root ∧
          tokenRecallCoversRoot config.hash
            (Format.Token.scheme config.verify (request.envelope proof)) root r) := by
  unfold serveGlobalRecall at mem
  split at mem
  · simp at mem
  · split at mem
    · simp at mem
    · cases hDec : decodeRecallRequest request.body with
      | none => simp [hDec] at mem
      | some pair =>
        obtain ⟨r, root?⟩ := pair
        simp only [hDec] at mem
        cases hTgt : r.target with
        | contentDigest _ | unsignedPayload _ =>
          simp only [hTgt] at mem
          split at mem
          · next hOk =>
            simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
            simp only [Bool.and_eq_true, decide_eq_true_eq] at hOk
            exact ⟨r, root?, mem, rfl, hOk.1.1.1, hOk.1.1.2, hOk.1.2,
              fun _ _ hEq => by rw [hTgt] at hEq; cases hEq⟩
          · simp at mem
        | tokenId id exp =>
          simp only [hTgt] at mem
          cases hReq : root? with
          | none => simp [hReq] at mem
          | some root =>
            simp only [hReq] at mem
            split at mem
            · next hOk =>
              simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
              simp only [Bool.and_eq_true, decide_eq_true_eq] at hOk
              refine ⟨r, some root, mem, rfl, hOk.1.1.1, hOk.1.1.2, hOk.1.2, fun id' exp' hEq => ?_⟩
              refine ⟨root, rfl, ?_⟩
              exact (tokenRecallCoversRootBool_iff config.hash
                (Format.Token.scheme config.verify (request.envelope proof)) root r).mp hOk.2
            · simp at mem

/-! ## Operation Class & Domain Alignment -/

/-- **Write-Route Backing Read-Through (`serve_write_routes_readThrough_backing`):**
`serve` forwards `backing` through `resolveShelves` (`readThroughOnMiss`) to all
three store-reading write handlers (`servePackPut`, `serveWalAppend`, and
`serveWalPackPut`), so stale cached shelves (`cacheFresh = false`) never cause
false dedup, watermark, delta-pack, or closure mismatches when `backing` is set. -/
theorem serve_write_routes_readThrough_backing {config : Config} {readable : List Domain}
    {b : Domain → Shelf} {domain : Domain} {writer : Bytes} {pack : Digest} :
    serve config readable shelves (some b) now token proof request (.packPut domain pack) =
      servePackPut config (resolveShelves shelves (some b)) now request domain pack ∧
    serve config readable shelves (some b) now token proof request (.walAppend domain writer) =
      serveWalAppend config (resolveShelves shelves (some b)) now token proof request domain writer ∧
    serve config readable shelves (some b) now token proof request (.walPackPut domain writer pack) =
      serveWalPackPut config (resolveShelves shelves (some b)) now token request domain writer pack :=
  ⟨rfl, rfl, rfl⟩

/-- **Stale-Shelf `walAppend` Sees Backing Watermark (`handle_walAppend_readThrough_stale_cache`):**
Even for a WAL-write-only token (`domain ∉ token.readable`), when the cached
shelf is stale (`(state.shelves domain).catalog.cacheFresh = false`) and
`state.backing = some b`, `handle` reads through `b`'s `walWriterProjection`
(preserving `cacheFresh = false` through `walWriterProjection`) so
`serveWalAppend` checks `walSlotOccupied` and `walNextExpected` against the
fresh authoritative backing state! -/
theorem handle_walAppend_readThrough_stale_cache {state : State}
    {b : Domain → Shelf} {domain : Domain} {writer : Bytes}
    (hBacking : state.backing = some b)
    (hNotReadable : domain ∉ token.readable)
    (hStale : (state.shelves domain).catalog.cacheFresh = false) :
    (resolveShelves
      (maskedForRoute token.readable (.walAppend domain writer) state.shelves)
      (state.backing.map (maskedForRoute token.readable (.walAppend domain writer)))) domain =
      { (b domain).walWriterProjection writer with
        catalog := { ((b domain).walWriterProjection writer).catalog with cacheFresh := true } } := by
  simp [hBacking, resolveShelves, maskedForRoute, hNotReadable, readThroughOnMiss,
    Shelf.walWriterProjection, DomainCatalog.walWriterProjection, hStale]

/-- Every effect emitted by `serve` affects only the route's own domain (or
`none` for store-wide `globalRecall` / `putGlobalRecall`). -/
theorem serve_effects_domain {config : Config} {readable : List Domain} {route : Route}
    {effect : Effect}
    (mem : effect ∈ (serve config readable shelves backing now token proof request route).2) :
    route.domain? = effect.domain? := by
  cases route with
  | packPut domain pack =>
    obtain ⟨_, rfl, -⟩ := packPut_effects (now := now) mem
    rfl
  | walAppend domain writer =>
    obtain ⟨-, _, rfl, -⟩ := wal_append_verified mem
    rfl
  | walPackPut domain writer pack =>
    obtain ⟨-, -, _, rfl, -⟩ := walPackPut_effects (now := now) mem
    rfl
  | endorse domain =>
    obtain ⟨_, rfl, -⟩ := endorse_verified mem
    rfl
  | «recall» domain =>
    obtain ⟨_, _, rfl, -⟩ := recall_wellFormed mem
    rfl
  | globalRecall =>
    obtain ⟨_, _, rfl, -⟩ := globalRecall_wellFormed mem
    rfl
  | store | has _ | packGet _ _ | index _ _ | presign _ | walHead _ _
  | catalogGet _ _ _ _ | catalogScan _ _ _ _ _ | catalogManifest _ =>
    simp [serve] at mem

/-- Every object-store operation generated by an effect belongs to that effect's
domain (or `none` for store-wide `putGlobalRecall`). -/
theorem operations_domain {effect : Effect} {op : Operation} (mem : op ∈ effect.operations) :
    op.domain? = effect.domain? := by
  cases effect with
  | putPack domain pack nonce bytes index =>
    simp only [Effect.operations, List.mem_cons, List.not_mem_nil, or_false] at mem
    rcases mem with rfl | rfl <;> rfl
  | putWal domain writer seq bytes seg =>
    simp only [Effect.operations, List.mem_cons, List.not_mem_nil, or_false] at mem
    subst mem; rfl
  | putWalPack domain writer pack nonce bytes index =>
    simp only [Effect.operations, List.mem_cons, List.not_mem_nil, or_false] at mem
    rcases mem with rfl | rfl <;> rfl
  | putEndorsement domain e =>
    simp only [Effect.operations, List.mem_cons, List.not_mem_nil, or_false] at mem
    subst mem; rfl
  | putRecall domain r =>
    simp only [Effect.operations, List.mem_cons, List.not_mem_nil, or_false] at mem
    subst mem; rfl
  | putGlobalRecall r =>
    simp only [Effect.operations, List.mem_cons, List.not_mem_nil, or_false] at mem
    subst mem; rfl

/-- Every object-store operation generated by a validated `serveGlobalRecall`
effect is an immutable, valid `CatalogKey.globalRecall` create-if-absent
operation under `provenance/recalls/<id64>.cbor`. -/
theorem globalRecall_operations_immutable {config : Config}
    {effect : Effect} {op : Operation}
    (hEff : effect ∈ (serveGlobalRecall config now proof request).2)
    (hOp : op ∈ effect.operations) :
    op.allowed = true := by
  obtain ⟨r, -, rfl, -, -, -, -, -⟩ := globalRecall_wellFormed hEff
  simp only [Effect.operations, List.mem_cons, List.not_mem_nil, or_false] at hOp
  subst hOp
  simp [Operation.allowed, Keys.CatalogKey.keyClass, Keys.CatalogKey.valid, Blake3.hash256_length]

/-- Every object-store operation generated by a validated `serveWalAppend` effect
is an immutable, valid `WalKey.segment` create-if-absent operation. -/
theorem walAppend_operations_immutable {config : Config} {domain : Domain} {writer : Bytes}
    (hWf : (Route.walAppend domain writer).wellFormed = true)
    {effect : Effect} {op : Operation}
    (hEff : effect ∈ (serveWalAppend config shelves now token proof request domain writer).2)
    (hOp : op ∈ effect.operations) :
    op.allowed = true := by
  obtain ⟨-, seg, rfl, -, -, -, -, -, hVal, -⟩ := wal_append_verified hEff
  simp only [Effect.operations, List.mem_cons, List.not_mem_nil, or_false] at hOp
  subst hOp
  simp only [Route.wellFormed, Bool.and_eq_true] at hWf
  simp only [Wal.validateSegment, Bool.and_eq_true] at hVal
  have hPos : 0 < seg.header.seq := of_decide_eq_true hVal.1.1.1.1.1.1.1.1.1.1.2
  have hLim : seg.header.seq < Format.Keys.seqLimit := of_decide_eq_true hVal.1.1.1.1.1.1.1.1.1.2
  simp [Operation.allowed, Wal.WalKey.keyClass, Wal.WalKey.valid, hWf.1, hWf.2, hPos, hLim]

/-- Every object-store operation generated by a validated `serveEndorse` effect is
an immutable, valid `CatalogKey.endorsement` create-if-absent operation. -/
theorem endorse_operations_immutable {config : Config} {domain : Domain}
    (hDom : Keys.domainValid domain = true)
    {effect : Effect} {op : Operation}
    (hEff : effect ∈ (serveEndorse config now request domain).2)
    (hOp : op ∈ effect.operations) :
    op.allowed = true := by
  obtain ⟨e, rfl, -, hWf, -⟩ := endorse_verified hEff
  simp only [Effect.operations, List.mem_cons, List.not_mem_nil, or_false] at hOp
  subst hOp
  simp only [Endorsement.wellFormed, Bool.and_eq_true, beq_iff_eq] at hWf
  simp [Operation.allowed, Keys.CatalogKey.keyClass, Keys.CatalogKey.valid, hDom,
    hWf.1.1.1.2, Blake3.hash256_length]

/-- Every object-store operation generated by a validated `serveRecall` effect is
an immutable, valid `CatalogKey.recall` create-if-absent operation. -/
theorem recall_operations_immutable {config : Config} {domain : Domain}
    (hDom : Keys.domainValid domain = true)
    {effect : Effect} {op : Operation}
    (hEff : effect ∈ (serveRecall config now proof request domain).2)
    (hOp : op ∈ effect.operations) :
    op.allowed = true := by
  obtain ⟨r, -, rfl, -, -, -, -, -⟩ := recall_wellFormed hEff
  simp only [Effect.operations, List.mem_cons, List.not_mem_nil, or_false] at hOp
  subst hOp
  simp [Operation.allowed, Keys.CatalogKey.keyClass, Keys.CatalogKey.valid, hDom,
    Blake3.hash256_length]

end Terrane.Wire.Gateway
