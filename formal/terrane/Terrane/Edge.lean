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
GET  /v1/<domain>/catalog/manifest      active signed manifest summary
GET  /v1/<domain>/catalog/<ns>/<key>    stateless L1 Hotcache hit (or 421 on miss)
```

## Stateless L1 Hotcache for `catalogGet`

A WASM edge worker has no local disk and does not scan uncompacted L0 WAL
inboxes. On `GET /v1/<domain>/catalog/<ns>/<key>`:

1. The edge validates credentials, `selectorAdmittedByToken`,
   `freshnessPolicyAllowed`, and `checkFreshness` (honoring `FreshnessMode`:
   both `.strict maxAge` and `.monotonic` with `localFloorSeq`), plus
   manifest-snapshot binding (`catalogId`, `domain`, `manifestSeq`,
   `catalogRoot`, `recallRoot`, `manifestHash`).
2. Only when `catalog.wals` is empty (no uncompacted L0 overlay needed) AND
   the L1 Hotcache (`catalog.hotcache`) contains a matching entry for `(ns, key)`
   that is NOT recalled in `snap.recalls` and satisfies the caller's selector,
   the edge returns `200 OK` with `.catalogRow`.
3. On any L1 Hotcache miss, non-empty L0 WAL overlay, or unverified/stale
   snapshot, the edge returns `421 notServed(home)` (`elsewhere home`),
   routing the caller transparently to `terraned` (which merges L0 + L1 and
   runs `readThroughOnMiss`).

## What the edge never serves

* `POST /v1/<domain>/has`: raw buckets have no global object-to-pack index.
* `GET /v1/<domain>/catalog/<ns>?...` (`catalogScan`): prefix scans require
  L0 WAL + L1 Prolly merging.
* All writes (`packPut`, `walAppend`, `endorse`, `recall`).

Theorems:

* `unserved_elsewhere`, `has_not_served`, `catalogScan_not_served`: unserved
  routes (including `has`, `catalogScan`, and all writes) return `421 notServed(home)`.
* `served_no_effect`: the home gateway writes nothing on any route the edge serves.
* `matches_home`: on `store`, `index`, `presign`, and `catalogManifest`, the
  edge answers identically to the home gateway with an empty replay state.
* `pack_redirect`: `packGet` returns a 307 redirect iff the home gateway would
  have served the pack, and `absent` otherwise.
* `hotcache_hit_sound`: an edge `catalogGet` `200 OK` honors `FreshnessMode`,
  `selectorAdmittedByToken`, manifest-snapshot binding, and deny-overrides recalls.
* `handle_agree`: stores that agree on the token's readable domains get the
  exact same answer from the edge.
-/

namespace Terrane.Edge

open Terrane.Domains (Domain)
open Terrane.Format.Token (Proof Replay)
open Terrane.Provenance
open Terrane.Wire
open Terrane.Wire.Gateway

/-- Whether the edge handles a route (6 read routes). `has`, `catalogScan`, and
all four write routes (`packPut`, `walAppend`, `endorse`, `recall`) are routed
to the home gateway (`421 notServed(home)`). -/
def served : Route → Bool
  | .store | .packGet _ _ | .index _ _ | .presign _
  | .catalogManifest _ | .catalogGet _ _ _ => true
  | .has _ | .catalogScan _ _ _ _ _
  | .packPut _ _ | .walAppend _ _ | .endorse _ | .recall _ => false

/-- The answer for anything the edge does not serve: the home gateway's address. -/
def elsewhere (home : Bytes) : Response := ⟨.notServed home, .none⟩

/-- Stateless L1 Hotcache lookup on the edge for `catalogGet`. Honors
`FreshnessMode`, `selectorAdmittedByToken`, manifest-snapshot binding, and
deny-overrides recalls; returns `elsewhere home` (`421`) on any miss, pending
L0 WAL overlay, or unverified/stale snapshot. -/
def serveHotcacheGet (reader : Reader) (home : Bytes) (shelves : Domain → Shelf)
    (now : Nat) (token : Authz.Token) (request : Request)
    (domain : Domain) (ns key : Bytes) : Response :=
  let cat := (shelves domain).catalog
  let sel := request.effectiveSelector reader
  match cat.manifest, cat.snapshot with
  | some m, some snap =>
    if cat.wals.isEmpty &&
       selectorAdmittedByToken token sel &&
       freshnessPolicyAllowed reader.minFreshness sel.freshness &&
       checkFreshness reader.sigScheme reader.snapshotKeys reader.tsKeys
         reader.catalogId domain sel.freshness sel.localFloorSeq now snap cat.timestamp &&
       m.wellFormed &&
       m.catalogId == reader.catalogId &&
       m.domain == domain &&
       snap.catalogId == reader.catalogId &&
       snap.domain == domain &&
       snap.manifestSeq == m.seq &&
       snap.catalogRoot == m.treeRoot &&
       snap.recallRoot == m.recallRoot &&
       snap.manifestHash == Multimap.manifestHash m then
      match cat.hotcache.lookup (ns, key) with
      | none => elsewhere home
      | some v =>
        if !isRecalled snap.recalls v &&
           sel.tiers.any (fun t => Variant.satisfiesTier sel.requiredLocal t v) then
          ⟨.ok, .catalogRow (variantToRow key v)⟩
        else elsewhere home
    else elsewhere home
  | _, _ => elsewhere home

/-- The edge's answer to an accepted request for a served route. -/
def answer (reader : Reader) (home : Bytes) (readable : List Domain) (shelves : Domain → Shelf)
    (now : Nat) (token : Authz.Token) (proof : Proof) (request : Request) : Route → Response
  | .packGet domain pack =>
    if (serveRead reader readable shelves now token proof request (.packGet domain pack)).outcome.success
    then
      match (shelves domain).findPack pack with
      | some (nonce, _) =>
        ⟨.redirect (reader.sign (.pack domain pack nonce) (now + presignLifetime)), .none⟩
      | none => absent
    else absent
  | .catalogGet domain ns key =>
    serveHotcacheGet reader home shelves now token request domain ns key
  | route => serveRead reader readable shelves now token proof request route

/-- The edge reader. `shelves` is the store as GET and LIST return it. -/
def handle (reader : Reader) (home : Bytes) (shelves : Domain → Shelf) (now : Nat)
    (request : Request) : Response :=
  match parse request.method request.path request.query with
  | none => elsewhere home
  | some route =>
    if !served route then elsewhere home
    else if route = .store then ⟨.ok, .info reader.info⟩
    else
      match credentials reader ⟨shelves, Replay.empty⟩ now request route with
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
    serve config readable shelves now token proof request route =
      (serveRead config.toReader readable shelves now token proof request route, []) := by
  apply reads_no_effect
  · intro _ _ same; rw [same] at isServed; cases isServed
  · intro _ _ same; rw [same] at isServed; cases isServed
  · intro _ same; rw [same] at isServed; cases isServed
  · intro _ same; rw [same] at isServed; cases isServed

/-- On `store`, `index`, `presign`, and `catalogManifest`, the edge answers
identically to the home gateway with an empty replay state. -/
theorem matches_home (config : Config) {route : Route}
    (parsed : parse request.method request.path request.query = some route)
    (isServed : served route = true)
    (notPack : ∀ domain pack, route ≠ .packGet domain pack)
    (notCatGet : ∀ domain ns key, route ≠ .catalogGet domain ns key) :
    handle config.toReader home shelves now request =
      (Gateway.handle config ⟨shelves, Replay.empty⟩ now request).response := by
  unfold handle Gateway.handle
  simp only [parsed, isServed, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  by_cases isStore : route = .store
  · simp [isStore]
  · simp only [isStore, ↓reduceIte]
    cases credentials config.toReader ⟨shelves, Replay.empty⟩ now request route with
    | none => rfl
    | some pair =>
      obtain ⟨token, proof⟩ := pair
      simp only [served_no_effect config token.readable token proof isServed]
      cases route <;> first
        | rfl
        | exact absurd rfl (notPack _ _)
        | exact absurd rfl (notCatGet _ _ _)

/-- A `packGet` is answered with a 307 redirect to a presigned URL iff the home
gateway would have served the pack, and `absent` otherwise. -/
theorem pack_redirect (config : Config) {domain : Domain} {pack : Digest}
    (parsed : parse request.method request.path request.query = some (.packGet domain pack)) :
    handle config.toReader home shelves now request =
      if (Gateway.handle config ⟨shelves, Replay.empty⟩ now request).response.outcome.success then
        match (shelves domain).findPack pack with
        | some (nonce, _) =>
          ⟨.redirect (config.sign (.pack domain pack nonce) (now + presignLifetime)), .none⟩
        | none => absent
      else absent := by
  unfold handle Gateway.handle
  simp only [parsed, served, Bool.not_true, Bool.false_eq_true, ↓reduceIte, reduceCtorEq]
  cases passed : credentials config.toReader ⟨shelves, Replay.empty⟩ now request (.packGet domain pack) with
  | none => simp [refusal, absent, Outcome.success]
  | some pair =>
    obtain ⟨token, proof⟩ := pair
    obtain ⟨needed, req, -, -, -, -, -, hRead⟩ := credentials_sound passed
    have known : domain ∈ token.readable := by
      have hNonWal : ∀ d w, Route.packGet domain pack ≠ .walAppend d w := by
        intro _ _ h; cases h
      have hDom := hRead hNonWal
      simp only [Route.required, Option.some.injEq] at req
      subst req
      exact hDom
    simp only [served_no_effect config token.readable token proof (route := .packGet domain pack) rfl,
      answer, masked, known, ↓reduceIte]

/-- Whenever the edge's stateless L1 Hotcache serves `200 OK` on `catalogGet`,
`selectorAdmittedByToken`, `freshnessPolicyAllowed`, `checkFreshness`, empty L0
WAL overlay, and deny-overrides recall exclusion all hold. -/
theorem hotcache_hit_sound {domain : Domain} {ns key : Bytes} {token : Authz.Token}
    {row : CatalogRow}
    (hit : serveHotcacheGet reader home shelves now token request domain ns key =
      ⟨.ok, .catalogRow row⟩) :
    ∃ m snap v,
      (shelves domain).catalog.manifest = some m ∧
      (shelves domain).catalog.snapshot = some snap ∧
      (shelves domain).catalog.wals = [] ∧
      selectorAdmittedByToken token (request.effectiveSelector reader) = true ∧
      freshnessPolicyAllowed reader.minFreshness (request.effectiveSelector reader).freshness = true ∧
      checkFreshness reader.sigScheme reader.snapshotKeys reader.tsKeys
        reader.catalogId domain (request.effectiveSelector reader).freshness
        (request.effectiveSelector reader).localFloorSeq now snap
        (shelves domain).catalog.timestamp = true ∧
      (shelves domain).catalog.hotcache.lookup (ns, key) = some v ∧
      isRecalled snap.recalls v = false ∧
      row = variantToRow key v := by
  unfold serveHotcacheGet at hit
  cases hM : (shelves domain).catalog.manifest with
  | none => simp [hM, elsewhere] at hit
  | some m =>
    cases hS : (shelves domain).catalog.snapshot with
    | none => simp [hM, hS, elsewhere] at hit
    | some snap =>
      simp only [hM, hS] at hit
      split at hit
      · next hCond =>
        simp only [Bool.and_eq_true] at hCond
        cases hLook : (shelves domain).catalog.hotcache.lookup (ns, key) with
        | none => simp [hLook, elsewhere] at hit
        | some v =>
          simp only [hLook] at hit
          split at hit
          · next hVar =>
            simp only [Response.mk.injEq, Body.catalogRow.injEq, true_and] at hit
            simp only [Bool.and_eq_true, Bool.not_eq_true'] at hVar
            have hWals : (shelves domain).catalog.wals = [] :=
              List.isEmpty_iff.mp hCond.1.1.1.1.1.1.1.1.1.1.1.1
            exact ⟨m, snap, v, rfl, rfl, hWals,
              hCond.1.1.1.1.1.1.1.1.1.1.1.2,
              hCond.1.1.1.1.1.1.1.1.1.1.2,
              hCond.1.1.1.1.1.1.1.1.1.2,
              rfl, hVar.1, hit.symm⟩
          · simp [elsewhere] at hit
      · simp [elsewhere] at hit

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
      · have sameCredentials : credentials reader ⟨s, Replay.empty⟩ now request route =
            credentials reader ⟨t, Replay.empty⟩ now request route := by
          unfold credentials
          rfl
        simp only [isServed, Bool.not_true, Bool.false_eq_true, ↓reduceIte, isStore,
          sameCredentials]
        cases passed : credentials reader ⟨t, Replay.empty⟩ now request route with
        | none => rfl
        | some pair =>
          obtain ⟨token, proof⟩ := pair
          obtain ⟨_, -, held, -⟩ := credentials_sound passed
          simp [same token held]
    · simp [isServed]

end Terrane.Edge
