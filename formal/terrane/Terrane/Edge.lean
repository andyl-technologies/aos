import Terrane.Wire.Gateway

/-!
# The edge reader

`terrane-edge` is the stateless read subset of the gateway, built to run in a
WebAssembly worker next to the bucket. It serves six routes and routes every
other request to the home gateway (`421 notServed(home)`):

```text
GET  /v1/store                          the store descriptor
GET  /v1/<domain>/packs/<id>            307 to a presigned bucket URL
GET  /v1/<domain>/packs/<id>.idx        the pack's index
POST /v1/<domain>/presign               ranges -> bucket URLs
GET  /v1/<domain>/catalog/_manifest     active signed manifest summary
GET  /v1/<domain>/catalog/<ns>/<key>    authenticated stateless L1 Hotcache hit (or 421 on miss)
```

## Authenticated Stateless L1 Hotcache for `catalogGet`

A WASM edge worker has no local disk and does not scan uncompacted L0 WAL
inboxes. On `GET /v1/<domain>/catalog/<ns>/<key>`:

1. If `catalog.wals` is non-empty, the edge immediately returns
   `421 notServed(home)` (`elsewhere home`) so `terraned` merges L0 + L1.
2. Otherwise (`catalog.wals = []`), the edge authenticates L1 records directly
   against the verified manifest (`m.hotcacheHash` via
   `Provenance.hotcacheAuthorizedSelect` when `cat.hotcache = some (hc, shards)`,
   or `m.treeRoot` via `Provenance.authorizedSelect` on `cat.l1` when
   `cat.hotcache = none`), deriving labels canonically via `variantOfRecord` and
   running full `Provenance.select` (`sortTiersDesc`, `allowFallbackOnMiss = false`,
   `allowFallbackOnRecall = false`, `pickBestVariant`, deny-overrides recalls,
   `selectorAdmittedByToken`, `freshnessPolicyAllowed`, and `checkFreshness`).
3. On any L1 miss or unverified/stale manifest/snapshot/hotcache, the edge
   returns `421 notServed(home)` (`elsewhere home`), routing the caller
   transparently to `terraned`.

## What the edge never serves

* `POST /v1/<domain>/has`: raw buckets have no global object-to-pack index.
* `GET /v1/<domain>/catalog/<ns>?...` (`catalogScan`): prefix scans require
  L0 WAL + L1 Prolly merging.
* `GET /v1/<domain>/catalog/<ns>/<key>?all=1` (`catalogGet ... true`):
  multi-variant queries require the home gateway's full L1 + L0 overlay.
* `GET /v1/<domain>/wal/<writer>` (`walHead`): writer chain inspection routes
  to the home gateway.
* All writes (`packPut`, `walAppend`, `walPackPut`, `endorse`, `recall`,
  `globalRecall`).

Theorems:

* `unserved_elsewhere`, `has_not_served`, `catalogScan_not_served`: unserved
  routes (including `has`, `catalogScan`, and all writes) return `421 notServed(home)`.
* `served_no_effect`: the home gateway writes nothing on any route the edge serves.
* `matches_home`: on `store`, `index`, and `presign`, the edge answers
  identically to the home gateway with an empty replay state.
* `hotcache_matches_home`, `hotcache_matches_home_of_noCollision`: zero-trust
  equivalence — whenever the edge returns `200 OK` on `catalogGet` (even with
  an untrusted `(hc, shards)`), assuming ONLY home L1 integrity, its answer is
  provably IDENTICAL to `Gateway.handle`, or two concrete preimages in
  `edgeHotcachePreimages` and `Multimap.multimapPreimages l1` collide under
  `Blake3.hash256` (`Blake3.CollidesIn`).
* `pack_redirect`: `packGet` returns a 307 redirect iff the home gateway would
  have served the pack, `400 invalid` on an invalid `Range` header (matching
  `Gateway`), and `absent` otherwise.
* `hotcache_hit_sound`: an edge `catalogGet` `200 OK` honors `FreshnessMode`,
  `selectorAdmittedByToken`, manifest-snapshot binding, full `Provenance.select`,
  and deny-overrides recalls.
* `handle_agree`: stores that agree on the token's readable domains get the
  exact same answer from the edge.
-/

namespace Terrane.Edge

open Terrane.Domains (Domain)
open Terrane.Format.Token (Proof Replay)
open Terrane.Provenance
open Terrane.Wire
open Terrane.Wire.Gateway

/-- Whether the edge handles a route (6 read routes, single-variant `catalogGet`
only). `has`, `walHead`, `catalogGet ... true` (`?all=1`), `catalogScan`, and
all six write routes (`packPut`, `walAppend`, `walPackPut`, `endorse`, `recall`,
`globalRecall`) are routed to the home gateway (`421 notServed(home)`). -/
def served : Route → Bool
  | .store | .packGet _ _ | .index _ _ | .presign _
  | .catalogManifest _ | .catalogGet _ _ _ false => true
  | .has _ | .walHead _ _ | .catalogGet _ _ _ true | .catalogScan _ _ _ _ _
  | .packPut _ _ | .walAppend _ _ | .walPackPut _ _ _ | .endorse _ | .recall _
  | .globalRecall => false

/-- The answer for anything the edge does not serve: the home gateway's address. -/
def elsewhere (home : Bytes) : Response := ⟨.notServed home, .none⟩

/-- Authenticated stateless L1 Hotcache lookup on the edge for `catalogGet`.
Only serves when `cat.wals.isEmpty`; runs full `hotcacheAuthorizedSelect`
(committed to `m.hotcacheHash`) when `cat.hotcache = some (hc, shards)` or full
`authorizedSelect` (committed to `m.treeRoot` on `cat.l1`) when `cat.hotcache = none`.
Returns `elsewhere home` (`421`) on any miss, pending L0 WAL overlay, or
unverified/stale manifest/snapshot/hotcache. -/
def serveHotcacheGet (reader : Reader) (home : Bytes) (shelves : Domain → Shelf)
    (now : Nat) (token : Authz.Token) (proof : Proof) (request : Request)
    (domain : Domain) (ns key : Bytes) : Response :=
  match request.parsedSelector reader with
  | none => ⟨.invalid, .none⟩
  | some sel =>
    let cat := (shelves domain).catalog
    if !cat.wals.isEmpty then elsewhere home
    else
      match cat.manifest, cat.snapshot with
      | some manifest, some snap =>
        let env := reader.routerEnv domain now request proof
        let extra := uncompactedRecalls reader cat
        let picked :=
          match cat.hotcache with
          | some (hc, shards) =>
            hotcacheAuthorizedSelect reader.hash env token proof.signature manifest hc
              (Multimap.shardStoreOf shards) reader.budget [] snap cat.timestamp
              reader.policies reader.localLabels cat.endorsements reader.closureOf sel ns key
              false extra
          | none =>
            authorizedSelect reader.hash env token proof.signature manifest cat.l1
              reader.budget [] snap cat.timestamp reader.policies reader.localLabels
              cat.endorsements reader.closureOf sel ns key false extra
        match picked with
        | none => elsewhere home
        | some v => ⟨.ok, .catalogRow (variantToRow key v)⟩
      | _, _ => elsewhere home

/-- The edge's answer to an accepted request for a served route.
* On `packGet`, preserves `400 invalid` for invalid `Range` headers (matching
  `Gateway`) and issues a `307` redirect to a presigned bucket URL for either a
  main-store pack or a live L0 WAL delta pack on success.
* On `catalogManifest`, routes stale/missing manifests to the home gateway via
  `421 notServed(home)` (`elsewhere home`), consistent with `catalogGet`. -/
def answer (reader : Reader) (home : Bytes) (readable : List Domain) (shelves : Domain → Shelf)
    (now : Nat) (token : Authz.Token) (proof : Proof) (request : Request) : Route → Response
  | .packGet domain pack =>
    let gw := serveRead reader readable shelves none now token proof request (.packGet domain pack)
    if gw.outcome.success then
      match (shelves domain).findReadablePack pack with
      | some found =>
        ⟨.redirect (reader.signFoundPack domain pack found (now + presignLifetime)), .none⟩
      | none => absent
    else if gw.outcome == .invalid then ⟨.invalid, .none⟩
    else absent
  | .catalogGet domain ns key false =>
    serveHotcacheGet reader home shelves now token proof request domain ns key
  | .catalogGet _ _ _ true => elsewhere home
  | .catalogManifest domain =>
    match request.parsedSelector reader with
    | none => ⟨.invalid, .none⟩
    | some _ =>
      let gw := serveCatalogManifest reader shelves none now request domain
      if gw.outcome.success then gw else elsewhere home
  | route => serveRead reader readable shelves none now token proof request route

/-- The edge reader. `shelves` is the store as GET and LIST return it. -/
def handle (reader : Reader) (home : Bytes) (shelves : Domain → Shelf) (now : Nat)
    (request : Request) : Response :=
  match parse request.method request.path request.query with
  | none => elsewhere home
  | some route =>
    if !served route then elsewhere home
    else if route = .store then ⟨.ok, .info reader.info⟩
    else
      match credentials reader ⟨shelves, Replay.empty, none⟩ now request route with
      | none => absent
      | some (token, proof) =>
        answer reader home token.readable (masked token.readable shelves) now token proof
          request route

variable {reader : Reader} {home : Bytes} {shelves : Domain → Shelf} {now : Nat}
  {request : Request}

/-- Anything the edge does not serve is answered `421 notServed(home)`. -/
theorem unserved_elsewhere
    (unserved : ∀ route, parse request.method request.path request.query = some route →
      served route = false) :
    handle reader home shelves now request = elsewhere home := by
  unfold handle
  cases parsed : parse request.method request.path request.query with
  | none => rfl
  | some route => simp [unserved route parsed]

/-- `POST /v1/<domain>/has` is routed to `terraned` via `421 notServed(home)`. -/
theorem has_not_served {domain : Domain}
    (parsed : parse request.method request.path request.query = some (.has domain)) :
    handle reader home shelves now request = elsewhere home :=
  unserved_elsewhere fun route h => by
    rw [parsed] at h; cases h; rfl

/-- `GET /v1/<domain>/catalog/<ns>?...` (`catalogScan`) is routed to `terraned`
via `421 notServed(home)` because prefix scans require L0 + L1 merging. -/
theorem catalogScan_not_served {domain : Domain} {ns pre : Bytes} {limit : Nat}
    {after : Option Bytes}
    (parsed : parse request.method request.path request.query =
      some (.catalogScan domain ns pre limit after)) :
    handle reader home shelves now request = elsewhere home :=
  unserved_elsewhere fun route h => by
    rw [parsed] at h; cases h; rfl

/-- The home gateway writes nothing when handling any route the edge serves. -/
theorem served_no_effect (config : Config) (readable : List Domain) (token : Authz.Token)
    (proof : Proof) {route : Route} (isServed : served route = true) :
    serve config readable shelves none now token proof request route =
      (serveRead config.toReader readable shelves none now token proof request route, []) := by
  apply reads_no_effect
  · intro _ _ same; rw [same] at isServed; cases isServed
  · intro _ _ same; rw [same] at isServed; cases isServed
  · intro _ _ _ same; rw [same] at isServed; cases isServed
  · intro _ same; rw [same] at isServed; cases isServed
  · intro _ same; rw [same] at isServed; cases isServed
  · intro same; rw [same] at isServed; cases isServed

private theorem maskedForRoute_of_served (readable : List Domain) {route : Route}
    (isServed : served route = true) (s : Domain → Shelf) :
    maskedForRoute readable route s = masked readable s := by
  cases route <;> first | rfl | cases isServed

/-- On `store`, `index`, and `presign`, the edge answers identically to the
home gateway with an empty replay state. -/
theorem matches_home (config : Config) {route : Route}
    (parsed : parse request.method request.path request.query = some route)
    (isServed : served route = true)
    (notPack : ∀ domain pack, route ≠ .packGet domain pack)
    (notCatGet : ∀ domain ns key, route ≠ .catalogGet domain ns key)
    (notCatManifest : ∀ domain, route ≠ .catalogManifest domain) :
    handle config.toReader home shelves now request =
      (Gateway.handle config ⟨shelves, Replay.empty, none⟩ now request).response := by
  unfold handle Gateway.handle
  simp only [parsed, isServed, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  by_cases isStore : route = .store
  · simp [isStore]
  · simp only [isStore, ↓reduceIte]
    cases credentials config.toReader ⟨shelves, Replay.empty, none⟩ now request route with
    | none => rfl
    | some pair =>
      obtain ⟨token, proof⟩ := pair
      simp only [Option.map_none, maskedForRoute_of_served token.readable isServed shelves,
        served_no_effect config token.readable token proof isServed]
      cases route with
      | packGet _ _ => exact absurd rfl (notPack _ _)
      | catalogGet _ _ _ allVariants =>
        cases allVariants
        · exact absurd rfl (notCatGet _ _ _)
        · cases isServed
      | catalogManifest _ => exact absurd rfl (notCatManifest _)
      | _ => first | rfl | cases isServed

/-- A `packGet` is answered with a 307 redirect to a presigned URL (for either a
main-store pack or a live L0 WAL delta pack) iff the home gateway would have
served the pack, `400 invalid` when the home gateway rejected an invalid `Range`
header, and `absent` otherwise. -/
theorem pack_redirect (config : Config) {domain : Domain} {pack : Digest}
    (parsed : parse request.method request.path request.query = some (.packGet domain pack)) :
    let gw := (Gateway.handle config ⟨shelves, Replay.empty, none⟩ now request).response
    handle config.toReader home shelves now request =
      if gw.outcome.success then
        match (shelves domain).findReadablePack pack with
        | some found =>
          ⟨.redirect (config.signFoundPack domain pack found (now + presignLifetime)), .none⟩
        | none => absent
      else if gw.outcome == .invalid then ⟨.invalid, .none⟩
      else absent := by
  unfold handle Gateway.handle
  simp only [parsed, served, Bool.not_true, Bool.false_eq_true, ↓reduceIte, reduceCtorEq]
  cases passed : credentials config.toReader ⟨shelves, Replay.empty, none⟩ now request (.packGet domain pack) with
  | none => simp [refusal, absent, Outcome.success]
  | some pair =>
    obtain ⟨token, proof⟩ := pair
    obtain ⟨needed, req, -, -, -, -, -, -, hRead⟩ := credentials_sound passed
    have known : domain ∈ token.readable := by
      have hDom := hRead rfl
      simp only [Route.required, Option.some.injEq] at req
      subst req
      exact hDom
    simp only [Option.map_none, maskedForRoute,
      served_no_effect config token.readable token proof (route := .packGet domain pack) rfl,
      answer, masked, known, ↓reduceIte]

/-- Exact finite list of BLAKE3 preimages hashed by the edge's Hotcache path
on `(domain, ns, key)` (empty when `catalog.hotcache = none`, since the edge
then runs `authorizedSelect` directly over `l1` with zero Hotcache hashing). -/
def edgeHotcachePreimages (shelves : Domain → Shelf) (domain : Domain)
    (ns key : Bytes) : List Bytes :=
  match (shelves domain).catalog.hotcache with
  | none => []
  | some (hc, shards) =>
    Multimap.hotcacheLookupPreimages hc (Multimap.shardStoreOf shards) ns key

/-- **Zero-Trust Edge Hotcache Equivalence with Home Gateway (`hotcache_matches_home`):**
Because `Multimap.hotcacheLookup` directly authenticates `hc.shards` against
`manifest.treeRoot` via the canonical Prolly Merkle tree (`Multimap.shardTreeRoot`),
NO `hFaithfulHc` trust assumption on the edge's `(hc, shards)` is needed!
Assuming ONLY the home gateway's own L1 integrity (`multimapRoot l1 = manifest.treeRoot`,
`isCanonical l1`, `isValid l1`), whenever `Edge.handle` answers `200 OK` on
`catalogGet domain ns key` — even with a **completely untrusted / adversarial**
`(hc, shards)` — its response is PROVABLY IDENTICAL to
`(Gateway.handle config ⟨shelves, Replay.empty, none⟩ now request).response`,
or two concrete preimages in `edgeHotcachePreimages shelves domain ns key` and
`Multimap.multimapPreimages (shelves domain).catalog.l1` collide under
`Blake3.hash256` (`Blake3.CollidesIn`). -/
theorem hotcache_matches_home (config : Config) {domain : Domain} {ns key : Bytes}
    {row : CatalogRow}
    (parsed : parse request.method request.path request.query = some (.catalogGet domain ns key))
    (hHomeL1 : ∀ manifest,
      (shelves domain).catalog.manifest = some manifest →
      Multimap.multimapRoot (shelves domain).catalog.l1 = manifest.treeRoot ∧
      Multimap.isCanonical (shelves domain).catalog.l1 = true ∧
      Multimap.isValid (shelves domain).catalog.l1 = true)
    (hit : handle config.toReader home shelves now request = ⟨.ok, .catalogRow row⟩) :
    (Gateway.handle config ⟨shelves, Replay.empty, none⟩ now request).response =
      ⟨.ok, .catalogRow row⟩ ∨
      Blake3.CollidesIn Blake3.hash256
        (edgeHotcachePreimages shelves domain ns key)
        (Multimap.multimapPreimages (shelves domain).catalog.l1) := by
  unfold handle at hit
  unfold Gateway.handle
  simp only [parsed, served, Bool.not_true, Bool.false_eq_true, ↓reduceIte, reduceCtorEq] at hit ⊢
  cases passed : credentials config.toReader ⟨shelves, Replay.empty, none⟩ now request
      (.catalogGet domain ns key) with
  | none => rw [passed] at hit; simp [absent] at hit
  | some pair =>
    obtain ⟨token, proof⟩ := pair
    rw [passed] at hit
    obtain ⟨needed, req, -, -, -, -, -, -, hRead⟩ := credentials_sound passed
    have known : domain ∈ token.readable := by
      have hDom := hRead rfl
      dsimp only [Route.required] at req
      rw [Option.map_eq_some_iff] at req
      obtain ⟨_, _, hReqEq⟩ := req
      subst hReqEq
      exact hDom
    simp only [Option.map_none, maskedForRoute,
      served_no_effect config token.readable token proof (route := .catalogGet domain ns key) rfl,
      serveRead, serveCatalogGet, selectOnShelf, masked, known, ↓reduceIte]
    simp only [answer, serveHotcacheGet, masked, known, ↓reduceIte] at hit
    cases hPSel : request.parsedSelector config.toReader with
    | none => simp [hPSel] at hit
    | some sel =>
      simp only [hPSel] at hit ⊢
      cases hWalsEmpty : (shelves domain).catalog.wals.isEmpty with
      | false => simp [hWalsEmpty, elsewhere] at hit
      | true =>
        have hWalsNil : (shelves domain).catalog.wals = [] := List.isEmpty_iff.mp hWalsEmpty
        simp only [hWalsEmpty, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hit
        rw [hWalsNil]
        cases hM : (shelves domain).catalog.manifest with
        | none => simp [hM, elsewhere] at hit
        | some manifest =>
          cases hS : (shelves domain).catalog.snapshot with
          | none => simp [hM, hS, elsewhere] at hit
          | some snap =>
            simp only [hM, hS] at hit ⊢
            cases hHc : (shelves domain).catalog.hotcache with
            | none =>
              simp only [hHc] at hit
              cases hSel : authorizedSelect config.hash (config.toReader.routerEnv domain now request proof)
                  token proof.signature manifest (shelves domain).catalog.l1 config.budget []
                  snap (shelves domain).catalog.timestamp config.policies config.localLabels
                  (shelves domain).catalog.endorsements config.closureOf sel ns key false
                  (uncompactedRecalls config.toReader (shelves domain).catalog) with
              | none => simp [hSel, elsewhere] at hit
              | some v => simp [hSel] at hit ⊢; exact .inl hit
            | some hcPair =>
              obtain ⟨hc, shards⟩ := hcPair
              simp only [hHc] at hit
              cases hSelHc : hotcacheAuthorizedSelect config.hash
                  (config.toReader.routerEnv domain now request proof)
                  token proof.signature manifest hc (Multimap.shardStoreOf shards) config.budget []
                  snap (shelves domain).catalog.timestamp config.policies config.localLabels
                  (shelves domain).catalog.endorsements config.closureOf sel ns key false
                  (uncompactedRecalls config.toReader (shelves domain).catalog) with
              | none => simp [hSelHc, elsewhere] at hit
              | some v =>
                simp only [hSelHc] at hit
                obtain ⟨hRoot, hCan, hVal⟩ := hHomeL1 manifest hM
                rcases hotcacheAuthorizedSelect_hit_matches_authorizedSelect_untrusted
                    config.hash (config.toReader.routerEnv domain now request proof)
                    token proof.signature manifest (shelves domain).catalog.l1 hc
                    (Multimap.shardStoreOf shards) config.budget snap
                    (shelves domain).catalog.timestamp config.policies config.localLabels
                    (shelves domain).catalog.endorsements config.closureOf sel ns key false
                    (uncompactedRecalls config.toReader (shelves domain).catalog)
                    hRoot hCan hVal hSelHc with hGwSel | hCol
                · rw [hGwSel]
                  exact .inl hit
                · exact .inr (by simp only [edgeHotcachePreimages, hHc]; exact hCol)

/-- Direct corollary of `hotcache_matches_home` when no concrete BLAKE3
collision occurs between the edge's finite Hotcache preimages and the home L1
multimap's finite preimages: zero trust in `(hc, shards)`, exact agreement
with `Gateway.handle` (and decidable, non-vacuous `hNoColl`). -/
theorem hotcache_matches_home_of_noCollision (config : Config) {domain : Domain} {ns key : Bytes}
    {row : CatalogRow}
    (parsed : parse request.method request.path request.query = some (.catalogGet domain ns key))
    (hHomeL1 : ∀ manifest,
      (shelves domain).catalog.manifest = some manifest →
      Multimap.multimapRoot (shelves domain).catalog.l1 = manifest.treeRoot ∧
      Multimap.isCanonical (shelves domain).catalog.l1 = true ∧
      Multimap.isValid (shelves domain).catalog.l1 = true)
    (hNoColl : ¬ Blake3.CollidesIn Blake3.hash256
      (edgeHotcachePreimages shelves domain ns key)
      (Multimap.multimapPreimages (shelves domain).catalog.l1))
    (hit : handle config.toReader home shelves now request = ⟨.ok, .catalogRow row⟩) :
    (Gateway.handle config ⟨shelves, Replay.empty, none⟩ now request).response =
      ⟨.ok, .catalogRow row⟩ := by
  rcases hotcache_matches_home config parsed hHomeL1 hit with hEq | hColl
  · exact hEq
  · exact absurd hColl hNoColl

/-- Whenever the edge's authenticated L1 Hotcache serves `200 OK` on `catalogGet`,
`cat.wals = []`, `selectorAdmittedByToken`, `freshnessPolicyAllowed`,
`checkFreshness`, full manifest-snapshot binding, and deny-overrides recall
exclusion all hold (for BOTH `cat.hotcache = none` and `some (hc, shards)`). -/
theorem hotcache_hit_sound {domain : Domain} {ns key : Bytes} {token : Authz.Token}
    {proof : Proof} {row : CatalogRow}
    (hit : serveHotcacheGet reader home shelves now token proof request domain ns key =
      ⟨.ok, .catalogRow row⟩) :
    ∃ sel m snap v,
      request.parsedSelector reader = some sel ∧
      (shelves domain).catalog.manifest = some m ∧
      (shelves domain).catalog.snapshot = some snap ∧
      (shelves domain).catalog.wals = [] ∧
      selectorAdmittedByToken token sel = true ∧
      freshnessPolicyAllowed reader.minFreshness sel.freshness = true ∧
      checkFreshness reader.sigScheme reader.snapshotKeys reader.tsKeys
        reader.catalogId domain sel.freshness sel.localFloorSeq now snap
        (shelves domain).catalog.timestamp = true ∧
      isRecalled snap.recalls v = false ∧
      isRecalled (uncompactedRecalls reader (shelves domain).catalog) v = false ∧
      row = variantToRow key v := by
  unfold serveHotcacheGet at hit
  cases hPSel : request.parsedSelector reader with
  | none => simp [hPSel] at hit
  | some sel =>
    simp only [hPSel] at hit
    cases hWalsEmpty : (shelves domain).catalog.wals.isEmpty with
    | false => simp [hWalsEmpty, elsewhere] at hit
    | true =>
      have hWalsNil : (shelves domain).catalog.wals = [] := List.isEmpty_iff.mp hWalsEmpty
      simp only [hWalsEmpty, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hit
      cases hM : (shelves domain).catalog.manifest with
      | none => simp [hM, elsewhere] at hit
      | some m =>
        cases hS : (shelves domain).catalog.snapshot with
        | none => simp [hM, hS, elsewhere] at hit
        | some snap =>
          simp only [hM, hS] at hit
          cases hHc : (shelves domain).catalog.hotcache with
          | none =>
            simp only [hHc] at hit
            cases hSel : authorizedSelect reader.hash (reader.routerEnv domain now request proof)
                token proof.signature m (shelves domain).catalog.l1 reader.budget []
                snap (shelves domain).catalog.timestamp reader.policies reader.localLabels
                (shelves domain).catalog.endorsements reader.closureOf sel ns key false
                (uncompactedRecalls reader (shelves domain).catalog) with
            | none => simp [hSel, elsewhere] at hit
            | some v =>
              simp only [hSel, Response.mk.injEq, Body.catalogRow.injEq, true_and] at hit
              have hSnd := authorizedSelect_sound hSel
              have ⟨hRecSnap, hRecExtra⟩ := isRecalled_effectiveRecalls_false
                hSnd.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1
              exact ⟨sel, m, snap, v, rfl, rfl, rfl, hWalsNil, hSnd.2.2.2.1, hSnd.2.2.2.2.1,
                hSnd.2.2.2.2.2.1, hRecSnap, hRecExtra, hit.symm⟩
          | some hcPair =>
            obtain ⟨hc, shards⟩ := hcPair
            simp only [hHc] at hit
            cases hSel : hotcacheAuthorizedSelect reader.hash (reader.routerEnv domain now request proof)
                token proof.signature m hc (Multimap.shardStoreOf shards) reader.budget []
                snap (shelves domain).catalog.timestamp reader.policies reader.localLabels
                (shelves domain).catalog.endorsements reader.closureOf sel ns key false
                (uncompactedRecalls reader (shelves domain).catalog) with
            | none => simp [hSel, elsewhere] at hit
            | some v =>
              simp only [hSel, Response.mk.injEq, Body.catalogRow.injEq, true_and] at hit
              unfold hotcacheAuthorizedSelect at hSel
              split at hSel
              · cases hSel
              · split at hSel
                · cases hSel
                · split at hSel
                  · cases hSel
                  · rename_i hAdm
                    split at hSel
                    · cases hSel
                    · rename_i hFreshPol
                      split at hSel
                      · cases hSel
                      · split at hSel
                        · have hSelSnd := deny_overrides_all_positive hSel
                          have ⟨hRecSnap, hRecExtra⟩ := isRecalled_effectiveRecalls_false hSelSnd.2.2.1
                          simp only [Bool.not_eq_true', Bool.not_eq_false] at hAdm hFreshPol
                          exact ⟨sel, m, snap, v, rfl, rfl, rfl, hWalsNil, hAdm, hFreshPol,
                            hSelSnd.2.1, hRecSnap, hRecExtra, hit.symm⟩
                        · cases hSel

/-- **Active Caller Token Revocation on Edge (`revoked_caller_token_refused`):**
If the presenting caller's token ID is actively revoked in the target domain's
effective `RecallSet` (combining `reader.globalRecalls`, `catalog.recalls`, and
authenticated `snap.recalls`), the edge refuses any authenticated served route
with `absent`. -/
theorem revoked_caller_token_refused {route : Route} {needed : Authz.Request}
    {token : Authz.Token} {proof : Proof}
    (hParse : parse request.method request.path request.query = some route)
    (hServed : served route = true)
    (hNotStore : route ≠ .store)
    (hReq : route.required = some needed)
    (hTok : request.token = some token)
    (hProof : request.proof = some proof)
    (hRev : ((shelves needed.domain).catalog.activeRecalls reader needed.domain).isTokenRevoked
        (token.id reader.hash (Format.Token.scheme reader.verify (request.envelope proof))) = true) :
    handle reader home shelves now request = absent := by
  have hCred : credentials reader ⟨shelves, Replay.empty, none⟩ now request route = none := by
    simp [credentials, activeShelfFor, hReq, hTok, hProof, hRev]
  simp [handle, hParse, hServed, hNotStore, hCred]

/-- Stores that agree on every domain the request's token may read get the
exact same answer from the edge: it discloses nothing the gateway would not. -/
theorem handle_agree (reader : Reader) (home : Bytes) {s t : Domain → Shelf} (now : Nat)
    (request : Request)
    (agree : ∀ token, request.token = some token →
      ∀ domain, domain ∈ token.readable → s domain = t domain) :
    handle reader home s now request = handle reader home t now request := by
  have same : ∀ token, request.token = some token →
      masked token.readable s = masked token.readable t := by
    intro token held
    funext domain
    by_cases known : domain ∈ token.readable <;> simp [masked, known, agree token held]
  unfold handle
  cases parse request.method request.path request.query with
  | none => rfl
  | some route =>
    by_cases isServed : served route = true
    · by_cases isStore : route = .store
      · simp [isStore]
      · have hNonWal : route.isWalRoute = false := by
          cases route <;> first | rfl | cases isServed
        have sameCredentials : credentials reader ⟨s, Replay.empty, none⟩ now request route =
            credentials reader ⟨t, Replay.empty, none⟩ now request route := by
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
                by_cases hPass : passes reader Replay.empty now request needed token proof = true
                · have hAuth : Authz.authorize
                      (Format.Token.scheme reader.verify (request.envelope proof))
                      reader.issuers now token needed proof.signature = true := by
                    simp only [passes, Bool.and_eq_true] at hPass
                    exact hPass.2
                  have hDomRead : needed.domain ∈ token.readable :=
                    Authz.authorized_readable (domain := needed.domain) (ref := needed.ref)
                      (verb := needed.verb) (required_nonWal_of_not_walRoute hReq hNonWal) hAuth
                  have hShEq : s needed.domain = t needed.domain :=
                    agree token hTok needed.domain hDomRead
                  simp [hPass, activeShelfFor, hShEq]
                · have hF : passes reader Replay.empty now request needed token proof = false :=
                    Bool.eq_false_iff.mpr hPass
                  simp [hF]
        simp only [isServed, Bool.not_true, Bool.false_eq_true, ↓reduceIte, isStore,
          sameCredentials]
        cases passed : credentials reader ⟨t, Replay.empty, none⟩ now request route with
        | none => rfl
        | some pair =>
          obtain ⟨token, proof⟩ := pair
          obtain ⟨_, -, held, -⟩ := credentials_sound passed
          simp [same token held]
    · simp [isServed]

end Terrane.Edge
