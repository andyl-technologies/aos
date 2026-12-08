import Terrane.Wire.Gateway

/-!
# The edge reader

`terrane-edge` is the read subset of the gateway, built to run in a
WebAssembly worker next to the bucket. It serves five routes and sends every
other request to the home gateway:

```text
GET  /v1/store                     the store descriptor
GET  /v1/<domain>/refs/<name>      the ref record
GET  /v1/<domain>/packs/<id>.idx   the pack's index
POST /v1/<domain>/presign          ranges -> bucket URLs
GET  /v1/<domain>/packs/<id>       307 to a presigned bucket URL
```

A worker has no disk, no long-lived memory, and should not carry pack bytes
through itself. So the edge never proxies a pack: it answers a pack GET with
a redirect to a presigned URL, valid for `presignLifetime`, and the client
reads the bytes from the bucket and verifies them against the identifier as
it does for every tier.

**Why `POST /v1/<domain>/has` stays on `terraned`.** Raw object-store buckets
have no global object-to-pack index: answering `has` requires consulting the
index of every live pack in the domain (and `public`). A stateless WASM edge
worker has no local disk or persistent in-memory index cache to maintain that
mapping, so `POST /v1/<domain>/has` is not served by the edge and is answered
with `421 notServed(home)` (`has_not_served`), routing callers to `terraned`.

## What the edge is allowed to use

`handle` takes a `Gateway.Reader` (the signature algorithm and issuer keys
for token verification, the object graph, URL signing, the store
descriptor), the clock, and the store as GET and LIST on the bucket return
it. It returns a response and nothing else. It has no write-side
configuration, no effect list, and no replay state to update, so by
construction it performs no PUT, no conditional PUT, no DELETE, and takes no
lease. `matches_home` and `served_no_effect` tie this to the gateway: on the
routes it serves, the edge answers exactly what the home gateway would, and
the home gateway would have written nothing either.

## Freshness without memory

The edge checks the request's timestamp against its clock but cannot
remember nonces, so it checks a request against `Replay.empty`. A captured read
request can be presented again within the skew window and gets the same
answer its sender got. This is accepted for reads: they change nothing, and
the answer goes to whoever already holds the signed request. Every write
goes to the home gateway, which does remember.

## Everything else

A request for any other route, or for a URL that is no route at all, is
answered `notServed` with the home gateway's address, before any token is
looked at.

Theorems:

* `unserved_elsewhere`, `has_not_served`: a route the edge does not serve
  (including `POST /v1/<domain>/has`) is answered with the home gateway's
  address.
* `served_no_effect`: the home gateway writes nothing on a route the edge
  serves.
* `matches_home`: on every served route but pack GET the edge's answer is
  the answer of a home gateway with an empty replay state.
* `pack_redirect`: a pack GET is answered with a redirect to a presigned URL
  exactly when the home gateway would have served the pack, and `absent`
  otherwise.
* `handle_agree`: stores that agree on the token's readable domains get the
  same answer from the edge.
-/

namespace Terrane.Edge

open Terrane.Domains (Domain)
open Terrane.Format.Token (Replay)
open Terrane.Wire
open Terrane.Wire.Gateway

/-- Whether the edge serves a route. `POST /v1/<domain>/has` is intentionally
unserved: raw bucket storage has no global object-to-pack index, so `has`
stays on `terraned` and the stateless edge answers `421 notServed(home)`. -/
def served : Route → Bool
  | .store | .refGet _ _ | .index _ _ | .presign _ | .packGet _ _ => true
  | .has _ | .packPut _ _ | .refPut _ _ | .refList _ _ | .log _ _ _ => false

/-- The answer for anything the edge does not serve: the home gateway's
address. -/
def elsewhere (home : Bytes) : Response := ⟨.notServed home, .none⟩

/-- The edge's answer to an accepted request for a served route. A pack GET
is answered with a redirect where the gateway would send the bytes; every
other route is answered by the gateway's own read handler. -/
def answer (reader : Reader) (readable : List Domain) (shelves : Domain → Shelf) (now : Nat)
    (token : Authz.Token) (request : Request) : Route → Response
  | .packGet domain pack =>
    if (serveRead reader readable shelves now token request (.packGet domain pack)).outcome.success
    then
      match (shelves domain).findPack pack with
      | some (nonce, _) =>
        ⟨.redirect (reader.sign (.pack domain pack nonce) (now + presignLifetime)), .none⟩
      | none => absent
    else absent
  | route => serveRead reader readable shelves now token request route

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
      | some (token, _) =>
        answer reader token.readable (masked token.readable shelves) now token request route

variable {reader : Reader} {home : Bytes} {shelves : Domain → Shelf} {now : Nat}
  {request : Request}

/-- Anything the edge does not serve is answered with the home gateway's
address: `has`, writes, listings, logs, and URLs that are no route. -/
theorem unserved_elsewhere
    (unserved : ∀ route, parse request.method request.path request.query = some route →
      served route = false) :
    handle reader home shelves now request = elsewhere home := by
  unfold handle
  cases parsed : parse request.method request.path request.query with
  | none => rfl
  | some route => simp [unserved route parsed]

/-- `POST /v1/<domain>/has` is not served on the stateless WASM edge and is
answered `421 notServed(home)` so callers route `has` to `terraned`. -/
theorem has_not_served {domain : Domain}
    (parsed : parse request.method request.path request.query = some (.has domain)) :
    handle reader home shelves now request = elsewhere home :=
  unserved_elsewhere fun route h => by
    rw [parsed] at h
    cases h
    rfl

/-- The home gateway writes nothing when it handles a route the edge
serves: the edge loses no effect by having none. -/
theorem served_no_effect (config : Config) (readable : List Domain) (token : Authz.Token)
    {route : Route} (isServed : served route = true) :
    serve config readable shelves now token request route =
      (serveRead config.toReader readable shelves now token request route, []) := by
  apply reads_no_effect <;> intro _ _ same <;> rw [same] at isServed <;> cases isServed

/-- On every served route but pack GET, the edge answers exactly what a home
gateway with the same configuration, the same store, and an empty replay
state answers. -/
theorem matches_home (config : Config) {route : Route}
    (parsed : parse request.method request.path request.query = some route)
    (isServed : served route = true) (notPack : ∀ domain pack, route ≠ .packGet domain pack) :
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
      simp only [served_no_effect config token.readable token isServed]
      cases route <;> first
        | rfl
        | exact absurd rfl (notPack _ _)

/-- A pack GET is answered with a redirect to a URL presigned for that pack
exactly when the home gateway would have served the pack, and `absent`
otherwise. The URL expires `presignLifetime` after the request. -/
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
    obtain ⟨needed, req, -, -, -, -, -, known⟩ := credentials_sound passed
    simp only [Route.required, Option.some.injEq] at req
    subst req
    simp only [served_no_effect config token.readable token (route := .packGet domain pack) rfl,
      answer, masked, known, ↓reduceIte]

/-- Stores that agree on every domain the request's token may read get the
same answer from the edge: it discloses nothing the gateway would not. -/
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
          split
          · next needed token proof _ held _ => simp [same token held]
          · rfl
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
