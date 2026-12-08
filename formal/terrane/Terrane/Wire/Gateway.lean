import Terrane.Wire.Gateway.Model
import Terrane.History

/-!
# The gateway

`terraned` answers each request with `handle`, defined with its handlers,
its configuration, and its effects in `Terrane.Wire.Gateway.Model`. This
module proves what an implementer and a client may rely on: who is
answered, what an answer can depend on, what is written and when, and how
each answer follows the abstract models (`Terrane.Authz`, `Terrane.Domains`,
`Terrane.Refs`, `Terrane.Collect`, `Terrane.Format.Pack`).

Theorems:

* `credentials_sound`: an accepted request was allowed by `Authz.authorize`,
  is fresh, and is in a readable domain.
* `handle_cases`: the three shapes of `handle`.
* `answered_authorized`: an answer other than `absent` means the route is
  the store descriptor or the request was accepted.
* `refused_no_effect`: a request that is not accepted writes nothing and
  leaves the replay state alone.
* `replay_refused`: an accepted request presented again is refused.
* `handle_agree`: stores that agree on the token's readable domains give
  the same result.
* `has_observe`, `index_observe`, `pack_observe`, `listing_observe`: the
  existence answers are `Domains.observe`'s. The index served is the stored
  one (`index_stored`).
* `presign_issued`: URLs are issued only for existing packs of the named,
  readable domain and expire within 15 minutes.
* `reads_no_effect`: only pack PUT and ref PUT write.
* `verified_sound`, `packPut_effects`, `pack_put_verified`: a pack is
  stored only if `Format.Pack.verify` accepted the uploaded bytes with the
  derived index, so every body hashes to its identifier
  (`Format.Pack.verify_sound`).
* `recent_young`: the tombstone rule is `Collect.young`.
* `packPut_stored`, `pack_put_resolvable`, `has_resolvable`,
  `packPut_pending`: after `ok` or `created` the pack is there without a
  tombstone, `has` reports its members, and what `has` reports present the
  closure condition of a ref write counts as held; `pending` means an old
  tombstone and no write.
* `operations_allowed`, `operations_domain`, `serve_effects_domain`: every
  request is one its key's class permits, on a key of the route's domain.
* `serve_keys_valid`: every key written is a valid key.
* `conflicted_outcome`, `conflict_disclosed`, `refPut_body`: a ref PUT
  shows a stored record only to a token that may read that ref, and its
  body is otherwise the caller's own record or nothing.
* `refPath_injective`, `lookup_commits`, `ref_observe`, `refGet_record`:
  ref GET serves the record whose commit `Domains.observe` answers for the
  ref query.
* `writeRef_effects`, `refPut_effects`, `ref_put_checked`, `closed_commit`,
  `refPut_requires_valid_commit`, `decideRefPut_invalid_commit`: a ref is
  written only if `Refs.check` accepted the write, the closure condition
  held, and any commit target passed `config.commitValid` (otherwise
  refused with `invalid`).
* `apply_swapRef_packs`, `apply_appendLog_packs`: no other effect makes
  anything resolvable.
* `decimalFrom_eq`, `etag_tag`: the entity tag is the record's tag in
  quotes.
-/

namespace Terrane.Wire.Gateway

open Terrane.Domains (Domain)
open Terrane.Format.Token (Proof Replay Envelope)
open Terrane.Format

/-! ## Credential theorems -/

/-- Passing gateway credential checks implies the token is wire well-formed
(`Format.Token.wellFormed`). -/
theorem passes_implies_wellFormed {reader : Reader} {shelves : Domain → Shelf}
    {replay : Replay} {now : Nat} {request : Request} {needed : Authz.Request}
    {token : Authz.Token} {proof : Proof}
    (ok : passes reader shelves replay now request needed token proof = true) :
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
  · split at passed
    · next ok =>
      cases passed
      exact passes_implies_wellFormed ok
    · cases passed
  · cases passed

/-- Every gateway route's required authorization request targets either
main-store objects (`ref = none`) or a branch/tag ref (`heads/...`, `tags/...`),
never the WAL writer namespace (`wal/...`). -/
theorem route_required_nonWal {route : Route} {needed : Authz.Request}
    (req : route.required = some needed) : Authz.isWalRef needed.ref = false := by
  cases route with
  | refGet _ name | refPut _ name | log _ name _ =>
    simp only [Route.required, Option.some.injEq] at req
    subst req
    rcases name with ⟨space, path⟩
    cases space <;> (simp only [refPath, Authz.isWalRef, Authz.isWalPath]; decide)
  | _ =>
    simp only [Route.required, Option.some.injEq] at req
    try cases req
    try rfl

/-- An accepted request carried a token and a proof, satisfied wire DoS limits,
was fresh and new, was allowed by `Authz.authorize` for what its route requires,
and is about a domain the token may read. -/
theorem credentials_sound {reader : Reader} {state : State} {now : Nat} {request : Request}
    {route : Route} {token : Authz.Token} {proof : Proof}
    (passed : credentials reader state now request route = some (token, proof)) :
    ∃ needed, route.required = some needed ∧ request.token = some token ∧
      request.proof = some proof ∧
      Format.Token.withinLimits token (Format.Token.encode token).length = true ∧
      state.replay.accepts now proof.timestamp proof.nonce = true ∧
      Authz.authorize (Format.Token.scheme reader.verify (request.envelope proof)) reader.issuers
        now (epochs (masked token.readable state.shelves)) token needed proof.signature = true ∧
      needed.domain ∈ token.readable := by
  unfold credentials at passed
  split at passed
  · next needed held shown isRequired hasToken hasProof =>
    split at passed
    · next ok =>
      cases passed
      simp only [passes, Bool.and_eq_true] at ok
      exact ⟨needed, isRequired, hasToken, hasProof, ok.1.1.2, ok.1.2, ok.2,
        Authz.authorized_readable (domain := needed.domain) (ref := needed.ref)
          (verb := needed.verb) (route_required_nonWal isRequired) ok.2⟩
    · cases passed
  · cases passed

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
          ⟨(serve config token.readable (masked token.readable state.shelves) now token request
              route).1,
            (serve config token.readable (masked token.readable state.shelves) now token request
              route).2,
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
holds by then and whatever else the gateway accepted or forgot in between:
it is answered `absent` and writes nothing. -/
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

/-- Non-interference on the wire. Two gateways with the same replay state
whose stores agree on every domain the request's token may read return the
same response and the same effects. No answer, refusal, or error carries
anything about a domain the caller may not read. -/
theorem handle_agree (config : Config) {s t : State} (now : Nat) (request : Request)
    (sameReplay : s.replay = t.replay)
    (agree : ∀ token, request.token = some token →
      ∀ domain, domain ∈ token.readable → s.shelves domain = t.shelves domain) :
    handle config s now request = handle config t now request := by
  have same : ∀ token, request.token = some token →
      masked token.readable s.shelves = masked token.readable t.shelves := by
    intro token held
    funext domain
    by_cases known : domain ∈ token.readable <;> simp [masked, known, agree token held]
  unfold handle
  cases parse request.method request.path request.query with
  | none => simp [sameReplay]
  | some route =>
    by_cases isStore : route = .store
    · simp [isStore, sameReplay]
    · have sameCredentials : credentials config.toReader s now request route =
          credentials config.toReader t now request route := by
        unfold credentials
        split
        · next needed token proof _ held _ => simp [same token held, sameReplay]
        · rfl
      simp only [isStore, ↓reduceIte, sameCredentials, sameReplay]
      cases passed : credentials config.toReader t now request route with
      | none => rfl
      | some pair =>
        obtain ⟨token, proof⟩ := pair
        obtain ⟨_, -, held, -⟩ := credentials_sound passed
        simp [same token held]

/-! ## Existence answers -/

variable {reader : Reader} {readable' : List Domain} {shelves : Domain → Shelf} {now : Nat}
  {token : Authz.Token} {request : Request}

/-- The bitmap of a `has` response is `Domains.observe`'s answer for the
caller's readable domains, over the packs without a tombstone. -/
theorem has_observe {domain : Domain} {present : List Bool}
    (answered : serveRead reader readable' shelves now token request (.has domain) =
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
      (serveRead reader readable' shelves now token request (.index domain pack)).outcome = .ok) :
    ∃ members, Domains.observe reader.children reader.fuel readable' (view false shelves)
      (.index domain pack) = .members (some members) := by
  simp only [serveRead, Reader.ask, Domains.observe, Domains.answer, membersOf] at answered ⊢
  split at answered
  · next members _ _ found _ => exact ⟨members, by rw [found]⟩
  · simp [absent] at answered

/-- The index served is the one stored under the pack's identifier and upload
nonce: the one the gateway derived from the pack when it was uploaded. -/
theorem index_stored {domain : Domain} {pack : Digest} {outcome : Outcome} {stored : Pack.Index}
    (answered : serveRead reader readable' shelves now token request (.index domain pack) =
      ⟨outcome, .index stored⟩) :
    ∃ nonce, (shelves domain).findPack pack = some (nonce, stored) := by
  simp only [serveRead] at answered
  split at answered
  · next _ nonce _ _ found =>
    cases answered
    exact ⟨nonce, found⟩
  · simp [absent] at answered

/-- A pack is served exactly when `Domains.observe` reports it for the
caller's readable domains, the pack upload exists in `shelves domain`, and any
requested byte range is non-empty, `u64`-safe, and within `packSizeOf stored`. -/
theorem pack_observe (domain : Domain) (pack : Digest) :
    (serveRead reader readable' shelves now token request (.packGet domain pack)).outcome.success =
        true ↔
      (∃ nonce stored, (shelves domain).findPack pack = some (nonce, stored) ∧
        ∀ off len, request.range = some (off, len) → validByteRange (packSizeOf stored) off len = true) ∧
      ∃ members, Domains.observe reader.children reader.fuel readable' (view false shelves)
        (.index domain pack) = .members (some members) := by
  simp only [serveRead, Reader.ask, Domains.observe, Domains.answer, membersOf]
  split
  · next members nonce stored hObs hFind =>
    cases hR : request.range with
    | none =>
      simp only [Outcome.success, true_iff]
      exact ⟨⟨nonce, stored, hFind, fun _ _ h => by cases h⟩, members, by rw [hObs]⟩
    | some pair =>
      rcases pair with ⟨off, len⟩
      cases hValid : validByteRange (packSizeOf stored) off len with
      | true =>
        simp only [hValid, ite_true, Outcome.success, true_iff]
        refine ⟨⟨nonce, stored, hFind, fun o l h => ?_⟩, members, by rw [hObs]⟩
        cases h; exact hValid
      | false =>
        simp only [hValid, Bool.false_eq_true, ite_false, Outcome.success, false_iff]
        rintro ⟨⟨n', s', hFind', hOk⟩, _⟩
        rw [hFind] at hFind'
        cases hFind'
        rw [hOk off len rfl] at hValid
        cases hValid
  · next hNo =>
    simp only [absent, Outcome.success, Bool.false_eq_true, false_iff]
    rintro ⟨⟨nonce, stored, hFind, _⟩, members, hObs⟩
    exact hNo members nonce stored (Domains.Answer.members.inj hObs) hFind

/-- Any empty (`len = 0`), `u64`-overflowing (`Cbor.limit ≤ off + len`), or
past-EOF (`packSizeOf stored < off + len`) byte range on `packGet` is refused
(never succeeding). -/
theorem packGet_rejects_invalid_range (domain : Domain) (pack : Digest) {off len : Nat}
    (hRange : request.range = some (off, len))
    (hBad : len = 0 ∨ Cbor.limit ≤ off + len ∨
      ∀ nonce stored, (shelves domain).findPack pack = some (nonce, stored) →
        packSizeOf stored < off + len) :
    (serveRead reader readable' shelves now token request (.packGet domain pack)).outcome.success =
      false := by
  simp only [serveRead, hRange]
  split
  · next _ nonce stored _ hFind =>
    have hInv : validByteRange (packSizeOf stored) off len = false := by
      simp only [validByteRange, Bool.and_eq_false_iff, decide_eq_false_iff_not]
      rcases hBad with rfl | hOv | hEof
      · exact .inl (.inl (by omega))
      · exact .inl (.inr (by omega))
      · have hGt := hEof nonce stored hFind
        exact .inr (by omega)
    simp [hInv, Outcome.success]
  · rfl

/-- A zero-length byte range on `packGet` is refused with `invalid` (when the
pack exists) or `absent` (when it does not), never succeeding. -/
theorem packGet_rejects_empty_range (domain : Domain) (pack : Digest) {off : Nat}
    (hZero : request.range = some (off, 0)) :
    (serveRead reader readable' shelves now token request (.packGet domain pack)).outcome.success =
      false :=
  packGet_rejects_invalid_range domain pack hZero (.inl rfl)

/-- Every row of a listing is a row of `Domains.observe`'s answer for the
caller's readable domains, and one the token may read. -/
theorem listing_observe {domain : Domain} {pre : Path} {rows : List (Path × Digest)}
    (answered : serveRead reader readable' shelves now token request (.refList domain pre) =
      ⟨.ok, .listing rows⟩) :
    ∃ all, Domains.observe reader.children reader.fuel readable' (view false shelves)
        (.refs domain pre) = .names all ∧
      ∀ row, row ∈ rows ↔ row ∈ all ∧
        token.scope.permits now (epochs shelves) ⟨domain, some row.1, .read⟩ = true := by
  simp only [serveRead, Response.mk.injEq, Body.listing.injEq, true_and] at answered
  subst answered
  refine ⟨rowsOf (reader.ask readable' (view false shelves) (.refs domain pre)), ?_, fun row => ?_⟩
  · simp [Reader.ask, Domains.observe, Domains.answer, rowsOf]
  · simp only [List.mem_filter]

/-- A presigned URL is issued only for a pack upload that exists in the named
domain, only when the caller may read that domain, only when the requested
range is satisfiable (`validPresignRange`: non-empty, `≤ Pack.limit`, `u64`-safe,
and starting before `packSizeOf stored`), addresses that upload's stored
`(packId, nonce)` key (with no fallback nonce), and expires `presignLifetime`
(15 minutes) after the request. -/
theorem presign_issued {domain : Domain} {outcome : Outcome} {links : List (Option Link)}
    (answered : serveRead reader readable' shelves now token request (.presign domain) =
      ⟨outcome, .links links⟩)
    {link : Link} (issued : some link ∈ links) :
    domain ∈ readable' ∧ link.expires = now + 900 ∧
      ∃ (range : Range) (nonce : Bytes) (stored : Pack.Index),
        (shelves domain).findPack range.pack = some (nonce, stored) ∧
        validPresignRange (packSizeOf stored) range.offset range.length = true ∧
        link.url = reader.sign (.pack domain range.pack nonce) link.expires := by
  simp only [serveRead] at answered
  split at answered
  · cases answered
  · next ranges _ =>
    split at answered
    · simp only [Response.mk.injEq, Body.links.injEq] at answered
      rw [← answered.2] at issued
      obtain ⟨range, -, made⟩ := List.mem_map.mp issued
      obtain ⟨key, found, bound⟩ := Option.bind_eq_some_iff.mp made
      obtain ⟨pair, hPack, hValid⟩ := Option.bind_eq_some_iff.mp bound
      split at hValid
      · next hRng =>
        cases hValid
        simp only [Reader.ask, Domains.observe, Domains.answer, Domains.Query.domain, keyOf] at found
        by_cases known : domain ∈ readable'
        · simp only [known, ↓reduceIte, Domains.Store.masked, Option.map_eq_some_iff] at found
          obtain ⟨_, _, rfl⟩ := found
          exact ⟨known, rfl, range, pair.1, pair.2, hPack, hRng, rfl⟩
        · simp [known, Domains.Store.empty, Domains.Shelf.empty, Domains.Shelf.index] at found
      · cases hValid
    · cases answered

/-- `presign` rejects any request containing an empty (`length = 0`),
over-limit (`Pack.limit < length`), or `u64`-overflowing
(`Cbor.limit ≤ offset + length`) range with `invalid` (`400`), and never issues
a presigned link for a past-EOF starting offset (`packSizeOf stored ≤ offset`). -/
theorem presign_rejects_invalid_range (domain : Domain) {ranges : List Range}
    (decoded : decodeWith rangesOf request.body = some ranges) :
    (∀ r ∈ ranges, r.length = 0 ∨ Pack.limit < r.length ∨ Cbor.limit ≤ r.offset + r.length →
      serveRead reader readable' shelves now token request (.presign domain) = ⟨.invalid, .none⟩) ∧
    (∀ r ∈ ranges, ∀ nonce stored, (shelves domain).findPack r.pack = some (nonce, stored) →
      packSizeOf stored ≤ r.offset →
      (keyOf (reader.ask readable' (view false shelves) (.presign domain r.pack))).bind
        (fun key => ((shelves key.1).findPack key.2).bind fun pair =>
          if validPresignRange (packSizeOf pair.2) r.offset r.length then
            some (Link.mk (reader.sign (.pack key.1 key.2 pair.1) (now + presignLifetime))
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
  · intro r _ nonce stored hFind hEof
    simp only [Reader.ask, Domains.observe, Domains.answer, Domains.Query.domain, keyOf]
    by_cases known : domain ∈ readable'
    · simp only [known, ↓reduceIte, Domains.Store.masked]
      cases ((view false shelves domain).index r.pack) with
      | none => rfl
      | some _ =>
        have hInv : validPresignRange (packSizeOf stored) r.offset r.length = false := by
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

/-! ## Writes -/

/-- Only pack PUT and ref PUT write to the store. -/
theorem reads_no_effect (config : Config) (readable : List Domain) (shelves : Domain → Shelf)
    (now : Nat) (token : Authz.Token) (request : Request) {route : Route}
    (notPack : ∀ domain pack, route ≠ .packPut domain pack)
    (notRef : ∀ domain name, route ≠ .refPut domain name) :
    serve config readable shelves now token request route =
      (serveRead config.toReader readable shelves now token request route, []) := by
  cases route <;> first
    | rfl
    | exact absurd rfl (notPack _ _)
    | exact absurd rfl (notRef _ _)

/-- The index rows of framed bodies list the bodies' identifiers in order. -/
theorem rowsFrom_ids : ∀ (offset : Nat) (bodies : List Pack.Body),
    (Pack.rowsFrom offset bodies).map (·.id) = bodies.map (·.id)
  | _, [] => rfl
  | offset, b :: rest => by simp [Pack.rowsFrom, rowsFrom_ids _ rest]

/-- An upload that passes was accepted by `Format.Pack.verify` with the
index derived from its own bytes, and that index lists exactly the bodies
`verify` returned. By `Format.Pack.verify_sound` each of them decodes to
bytes that hash to its identifier. -/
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

/-- The gateway's tombstone rule is the collector protocol's: an upload may
remove a tombstone exactly when `Collect.young` holds of the pack as the
protocol sees it. -/
theorem recent_young (timing : Collect.Timing) (now : Nat) (id : Digest) (members : List Digest)
    (born : Nat) (mark : Records.Tombstone × Nat) :
    Collect.young timing now (Records.packView id members born (some mark)) =
      recent timing now mark := by
  obtain ⟨value, modified⟩ := mark
  rfl

/-- Every effect of a pack PUT stores that pack under the fresh per-upload
nonce `config.packNonce`, with the uploaded bytes and derived index; `servePackPut`
never deletes tombstones or reuses an older `<id>-<nonce>` key. -/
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

/-- The effects of a pack PUT are either empty or storing the pack under a
fresh `config.packNonce` when no live upload of `pack` exists. -/
theorem packPut_cases {config : Config} {domain : Domain} {pack : Digest} {response : Response}
    {effects : List Effect}
    (served : servePackPut config shelves now request domain pack = (response, effects)) :
    effects = [] ∨
      ∃ index, effects = [.putPack domain pack config.packNonce request.body index] ∧
        (shelves domain).findLivePack pack = none := by
  unfold servePackPut at served
  split at served
  · cases served; exact .inl rfl
  · split at served
    · cases served; exact .inl rfl
    · split at served
      · cases served; exact .inl rfl
      · next index _ =>
        split at served
        · cases served; exact .inl rfl
        · next noLive =>
          split at served
          · cases served; exact .inl rfl
          · split at served
            · cases served; exact .inl rfl
            · cases served; exact .inr ⟨index, rfl, noLive⟩

/-- A pair found by `lookup` is in the list. -/
theorem mem_of_lookup {α β : Type} [BEq α] [LawfulBEq α] : ∀ {rows : List (α × β)} {key : α}
    {value : β}, rows.lookup key = some value → (key, value) ∈ rows
  | [], _, _, found => by simp at found
  | (first, held) :: rest, key, value, found => by
    by_cases same : key = first
    · subst same
      simp only [List.lookup_cons, beq_self_eq_true, Option.some.injEq] at found
      subst found
      exact List.mem_cons_self
    · have differs : (key == first) = false := by simpa using same
      simp only [List.lookup_cons, differs] at found
      exact List.mem_cons_of_mem _ (mem_of_lookup found)

/-- A key is not found among the rows that remain when its rows are
removed. -/
theorem lookup_removed {α β : Type} [BEq α] [LawfulBEq α] (key : α) : ∀ rows : List (α × β),
    (rows.filter fun row => row.1 != key).lookup key = none
  | [] => rfl
  | (first, held) :: rest => by
    by_cases same : first = key
    · simp [same, lookup_removed key rest]
    · have differs : (key == first) = false := by simpa using fun h : key = first => same h.symm
      simp [same, List.lookup_cons, differs, lookup_removed key rest]

/-- A pack upload returned by `findLivePack` is stored in `shelf.packs` and has
no tombstone. -/
theorem findLivePack_spec {shelf : Shelf} {pack : Digest} {nonce : Bytes} {index : Pack.Index}
    (found : shelf.findLivePack pack = some (nonce, index)) :
    ((pack, nonce), index) ∈ shelf.packs ∧ shelf.live (pack, nonce) = true := by
  unfold Shelf.findLivePack at found
  obtain ⟨row, hFind, hMap⟩ := Option.map_eq_some_iff.mp found
  have hMem := List.mem_of_find?_eq_some hFind
  have hPred := List.find?_some hFind
  simp only [Bool.and_eq_true, beq_iff_eq] at hPred
  cases hMap
  rcases row with ⟨⟨p, n⟩, idx⟩
  simp only at hPred ⊢
  rcases hPred with ⟨rfl, hLive⟩
  exact ⟨hMem, hLive⟩

/-- A pack upload that is stored without a tombstone makes every object its
index lists present to `has`. -/
theorem live_holds {shelf : Shelf} {pack : Digest} {nonce : Bytes} {index : Pack.Index}
    {x : Digest} (stored : ((pack, nonce), index) ∈ shelf.packs)
    (live : shelf.live (pack, nonce) = true)
    (listed : x ∈ index.rows.map (·.id)) : (shelf.view true).holds x = true := by
  have row : (pack, index.rows.map (·.id)) ∈ shelf.liveMembers :=
    List.mem_map.mpr ⟨((pack, nonce), index), List.mem_filter.mpr ⟨stored, live⟩, rfl⟩
  simp only [Domains.Shelf.holds, Shelf.view, ↓reduceIte, List.any_eq_true]
  exact ⟨_, row, by simpa using listed⟩

/-- After a pack PUT answered `ok` or `created`, a live (un-tombstoned) upload
of `pack` is present; when no live upload existed beforehand, the new upload is
stored under `config.packNonce` with the derived index. -/
theorem packPut_stored {config : Config} {domain : Domain} {pack : Digest} {response : Response}
    {effects : List Effect}
    (served : servePackPut config shelves now request domain pack = (response, effects))
    (accepted : response.outcome = .ok ∨ response.outcome = .created) :
    ∃ nonce index, (effects.foldl apply shelves domain).findLivePack pack = some (nonce, index) ∧
      ((shelves domain).findLivePack pack = none →
        nonce = config.packNonce ∧ verified config pack request.body = some index) := by
  unfold servePackPut at served
  split at served
  · cases served; simp at accepted
  · split at served
    · cases served; simp at accepted
    · split at served
      · cases served; simp at accepted
      · next index passed =>
        split at served
        · next pair found =>
          cases served
          exact ⟨pair.1, pair.2, found, fun gone => by simp [gone] at found⟩
        · next noLive =>
          split at served
          · cases served; simp at accepted
          · next noTomb =>
            split at served
            · cases served; simp at accepted
            · cases served
              have hNone : (shelves domain).tombstones.lookup (pack, config.packNonce) = none := by
                cases hL : (shelves domain).tombstones.lookup (pack, config.packNonce) with
                | none => rfl
                | some _ => simp [hL] at noTomb
              refine ⟨config.packNonce, index, ?_, fun _ => ⟨rfl, passed⟩⟩
              simp only [List.foldl_cons, List.foldl_nil, apply, update, ↓reduceIte,
                Shelf.findLivePack, Shelf.live, List.find?_cons, beq_self_eq_true, Bool.true_and,
                hNone, Option.isNone_none, Option.map_some]

/-- What `has` reports present, the closure condition of a ref write counts
as held. A `has` answer that reports an object present means the domain is
one the caller may read and the object is visible to that domain in the
store `closed` consults (`Domains.Store.visible` of the same masked view),
so a ref write whose commit needs the object does not fail on it. -/
theorem has_resolvable {domain : Domain} {x : Digest}
    (present : reader.ask readable' (view true shelves) (.has domain [x]) = .bits [true]) :
    domain ∈ readable' ∧
      ((view true shelves).masked readable').visible domain x = true := by
  simp only [Reader.ask, Domains.observe, Domains.answer, Domains.Query.domain] at present
  by_cases known : domain ∈ readable'
  · simp only [known, ↓reduceIte, List.map_cons, List.map_nil, Domains.Answer.bits.injEq,
      List.cons.injEq, and_true] at present
    exact ⟨known, by simp [Domains.Store.visible, present]⟩
  · simp [known, Domains.Store.empty, Domains.Shelf.empty, Domains.Shelf.holds] at present

/-- After a pack PUT answered `ok` or `created`, `has` reports every member
of the pack present to a caller who may read the domain, and each is then
resolvable for that caller's ref write (`has_resolvable`). `faithful` says
any live upload already stored under the identifier has the index of the
uploaded bytes, which holds of every store this gateway wrote when the hash is
collision-free: both were verified against the same identifier. -/
theorem pack_put_resolvable {config : Config} {domain : Domain} {pack : Digest}
    {response : Response} {effects : List Effect} {index : Pack.Index}
    (served : servePackPut config shelves now request domain pack = (response, effects))
    (accepted : response.outcome = .ok ∨ response.outcome = .created)
    (passed : verified config pack request.body = some index)
    (faithful : ∀ nonce stored,
      (shelves domain).findLivePack pack = some (nonce, stored) → stored = index)
    (known : domain ∈ readable') {x : Digest} (listed : x ∈ index.rows.map (·.id)) :
    reader.ask readable' (view true (effects.foldl apply shelves)) (.has domain [x]) =
        .bits [true] ∧
      ((view true (effects.foldl apply shelves)).masked readable').visible domain x = true := by
  obtain ⟨nonce, stored, found, fresh⟩ := packPut_stored served accepted
  have same : stored = index := by
    cases before : (shelves domain).findLivePack pack with
    | none => exact Option.some.inj ((fresh before).2.symm.trans passed)
    | some oldPair =>
      have kept : (effects.foldl apply shelves domain).findLivePack pack = some oldPair := by
        rcases packPut_cases served with hNil | ⟨_, _, noLive⟩
        · rw [hNil]; exact before
        · simp [noLive] at before
      rw [kept] at found
      have hPairEq := Option.some.inj found
      have hSnd : stored = oldPair.2 := (congrArg Prod.snd hPairEq).symm
      rw [hSnd]
      exact faithful oldPair.1 oldPair.2 before
  subst same
  obtain ⟨hMem, hLive⟩ := findLivePack_spec found
  have held := live_holds hMem hLive listed
  have reported : reader.ask readable' (view true (effects.foldl apply shelves))
      (.has domain [x]) = .bits [true] := by
    simp only [Reader.ask, Domains.observe, Domains.answer, Domains.Query.domain, known,
      ↓reduceIte, Domains.Store.masked, List.map_cons, List.map_nil]
    exact congrArg (fun bit => Domains.Answer.bits [bit]) held
  exact ⟨reported, (has_resolvable reported).2⟩

/-- A pack PUT answered `pending` wrote nothing: no live upload of `pack`
existed and the candidate `(pack, config.packNonce)` key itself collided with
an existing tombstone. -/
theorem packPut_pending {config : Config} {domain : Domain} {pack : Digest}
    (pending : (servePackPut config shelves now request domain pack).1.outcome = .pending) :
    (servePackPut config shelves now request domain pack).2 = [] ∧
      (shelves domain).findLivePack pack = none ∧
      ∃ mark, (shelves domain).tombstones.lookup (pack, config.packNonce) = some mark := by
  unfold servePackPut at pending ⊢
  split
  · simp_all
  · split
    · simp_all
    · split
      · simp_all
      · split
        · simp_all
        · next noLive =>
          split
          · next hSome =>
            obtain ⟨mark, hMark⟩ := Option.isSome_iff_exists.mp hSome
            exact ⟨rfl, noLive, mark, hMark⟩
          · split <;> simp_all

/-- Every effect of an attempted compare-and-swap belongs to a write that
`Refs.check` accepted. -/
theorem writeRef_effects {config : Config} {current : Option Refs.Record} {domain : Domain}
    {write : Refs.Write} {lost : Response} {effect : Effect}
    (mem : effect ∈ (writeRef config current domain write lost).2) :
    Refs.check config.timing.delay current write = .written ∧
      (effect = .swapRef domain write.name write.expected write.new ∨
        effect = .appendLog domain write.name (logEntry config write.new)) := by
  unfold writeRef at mem
  split at mem
  · next written =>
    simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
    exact ⟨written, mem⟩
  all_goals simp at mem

/-- Every effect of a ref PUT is the swap or the log entry of a write that
`Refs.check` accepted against the record read, for a record that was the
request's body, passed the closure condition, and named a valid commit
target. -/
theorem refPut_effects {config : Config} {readable : List Domain} {domain : Domain}
    {name : Refs.Name} {effect : Effect}
    (mem : effect ∈ (serveRefPut config readable shelves now token request domain name).2) :
    ∃ expected new,
      (effect = .swapRef domain name expected new ∨
        effect = .appendLog domain name (logEntry config new)) ∧
      Refs.check config.timing.delay ((shelves domain).record name)
        ⟨name, expected, new, fence token (refPath name),
          ancestry config ((shelves domain).record name) new, now⟩ = .written ∧
      closed config.toReader readable shelves domain new.target = true ∧
      validCommitTarget config new.target = true ∧
      RefRecord.decode request.body = some new := by
  unfold serveRefPut at mem
  split at mem
  · simp at mem
  · split at mem
    · simp at mem
    · simp at mem
    · next condition new _ decoded =>
      unfold decideRefPut at mem
      split at mem
      · simp at mem
      · next expected _ =>
        split at mem
        · simp at mem
        · split at mem
          · simp at mem
          · split at mem
            · simp at mem
            · next isClosed commitOk =>
              obtain ⟨written, which⟩ := writeRef_effects mem
              exact ⟨expected, new, which, written, by simpa using isClosed,
                by simpa using commitOk, decoded⟩

/-- A pack is stored only by a pack PUT, under the identifier of the URL,
with the fresh upload nonce and the bytes uploaded, and only when
`Format.Pack.verify` accepted those bytes with the index the gateway derived
and stored. Every body of a stored pack therefore hashes to the identifier
its index lists (`verified_sound`), and a pack that fails verification makes
nothing resolvable. -/
theorem pack_put_verified {config : Config} {readable : List Domain} {route : Route}
    {domain : Domain} {pack : Digest} {nonce bytes : Bytes} {index : Pack.Index}
    (stored : .putPack domain pack nonce bytes index ∈
      (serve config readable shelves now token request route).2) :
    route = .packPut domain pack ∧ nonce = config.packNonce ∧ bytes = request.body ∧
      Pack.indexOf Ident.id bytes = some index ∧
      ∃ bodies, Pack.verify Ident.id config.decompress pack bytes (Pack.encodeIndex index) =
          .ok bodies ∧
        index.rows.map (·.id) = bodies.map (·.id) ∧
        ∀ b ∈ bodies, ∃ content,
          b.content config.decompress = some content ∧ Ident.id b.kind content = b.id := by
  cases route <;> simp only [serve, List.not_mem_nil] at stored
  case packPut =>
    obtain ⟨derived, same, passed, -⟩ := packPut_effects stored
    cases same
    exact ⟨rfl, rfl, rfl, verified_sound passed⟩
  case refPut =>
    obtain ⟨_, _, which, -⟩ := refPut_effects stored
    rcases which with same | same <;> cases same

/-- When the closure condition holds for a commit, `Domains.observe`
accepted the ref write, so `Domains.publish_step` applies: the write is a
step of the disclosure model and keeps the reference rule. -/
theorem closed_commit {readable : List Domain} {domain : Domain} {id : Digest}
    (holds : closed reader readable shelves domain (.commit id) = true) :
    Domains.observe reader.children reader.fuel readable (view true shelves)
      (.publish domain id) = .accepted true := by
  simp only [closed, Reader.ask, Domains.observe, Domains.answer, acceptedOf] at holds ⊢
  rw [holds]

/-- A ref record is swapped only by a ref PUT, only for the name in the URL,
only when `Refs.check` accepted the write against the record the gateway
read, only when the closure condition held, and only when any commit target
passed `config.commitValid`. -/
theorem ref_put_checked {config : Config} {readable : List Domain} {route : Route}
    {domain : Domain} {name : Refs.Name} {expected : Option Refs.Record} {new : Refs.Record}
    (swapped : .swapRef domain name expected new ∈
      (serve config readable shelves now token request route).2) :
    route = .refPut domain name ∧
      Refs.check config.timing.delay ((shelves domain).record name)
        ⟨name, expected, new, fence token (refPath name),
          ancestry config ((shelves domain).record name) new, now⟩ = .written ∧
      closed config.toReader readable shelves domain new.target = true ∧
      validCommitTarget config new.target = true ∧
      RefRecord.decode request.body = some new := by
  cases route <;> simp only [serve, List.not_mem_nil] at swapped
  case packPut =>
    obtain ⟨_, same, -⟩ := packPut_effects swapped
    cases same
  case refPut =>
    obtain ⟨_, _, which, written, isClosed, commitOk, decoded⟩ := refPut_effects swapped
    rcases which with same | same <;> cases same
    exact ⟨rfl, written, isClosed, commitOk, decoded⟩

/-- A ref PUT that targets a commit writes only when `config.commitValid`
accepts that commit identifier (its stored object is a well-formed commit
whose strict Ed25519 signature verifies). -/
theorem refPut_requires_valid_commit {config : Config} {readable : List Domain} {route : Route}
    {domain : Domain} {name : Refs.Name} {expected : Option Refs.Record} {new : Refs.Record}
    {id : Digest}
    (swapped : .swapRef domain name expected new ∈
      (serve config readable shelves now token request route).2)
    (target : new.target = .commit id) :
    config.commitValid id = true := by
  have valid := (ref_put_checked swapped).2.2.2.1
  rw [target] at valid
  exact valid

/-- A `create` (`If-None-Match: *`) against an existing ref immediately returns
the precondition conflict response before checking `admin` (for raised epochs),
closure, or commit validity, and writes nothing. -/
theorem decideRefPut_create_existing_conflict (config : Config) (readable : List Domain)
    (shelves : Domain → Shelf) (now : Nat) (token : Authz.Token) (domain : Domain)
    (name : Refs.Name) (existing new : Refs.Record) :
    decideRefPut config readable shelves now token domain name (some existing) .create new =
      (conflicted shelves now token domain name (some existing), []) :=
  rfl

/-- When condition, epoch-bump authorization, and closure all pass, a ref PUT
targeting a forged or non-commit object (`config.commitValid id = false`) is
refused with `invalid` (`400`) and writes nothing. -/
theorem decideRefPut_invalid_commit {config : Config} {readable : List Domain}
    {domain : Domain} {name : Refs.Name} {current : Option Refs.Record}
    {condition : Condition} {expected : Option Refs.Record} {new : Refs.Record} {id : Digest}
    (matched : Condition.expected current condition = some expected)
    (epochOk : decide (Refs.epochOf current < new.epoch) = false ∨
      token.scope.permits now (epochs shelves) ⟨domain, some (refPath name), .admin⟩ = true)
    (isClosed : closed config.toReader readable shelves domain new.target = true)
    (target : new.target = .commit id)
    (invalid : config.commitValid id = false) :
    decideRefPut config readable shelves now token domain name current condition new =
      (⟨.invalid, .none⟩, []) := by
  have noAdminBlock :
      (decide (Refs.epochOf current < new.epoch) &&
        !token.scope.permits now (epochs shelves) ⟨domain, some (refPath name), .admin⟩) = false := by
    rcases epochOk with same | admin
    · simp [same]
    · simp [admin]
  rw [target] at isClosed
  simp [decideRefPut, matched, noAdminBlock, target, isClosed, validCommitTarget, invalid]

/-- Swapping a ref record changes no pack and no tombstone, so it makes
nothing resolvable. -/
theorem apply_swapRef_packs (shelves : Domain → Shelf) (domain : Domain) (name : Refs.Name)
    (expected : Option Refs.Record) (new : Refs.Record) (other : Domain) :
    (apply shelves (.swapRef domain name expected new) other).packs = (shelves other).packs ∧
      (apply shelves (.swapRef domain name expected new) other).tombstones =
        (shelves other).tombstones := by
  by_cases same : other = domain
  · subst same
    simp [apply, update]
  · simp [apply, update, same]

/-- Writing a log entry changes no pack and no tombstone. -/
theorem apply_appendLog_packs (shelves : Domain → Shelf) (domain : Domain) (name : Refs.Name)
    (entry : Records.LogEntry) (other : Domain) :
    (apply shelves (.appendLog domain name entry) other).packs = (shelves other).packs ∧
      (apply shelves (.appendLog domain name entry) other).tombstones =
        (shelves other).tombstones := by
  by_cases same : other = domain
  · subst same
    simp [apply, update]
  · simp [apply, update, same]

/-! ## Requests to the object store -/

/-- Every request an effect sends is one its key's class permits: a create
of an immutable key, a swap of a ref, or the removal of a tombstone. -/
theorem operations_allowed (effect : Effect) :
    ∀ operation, operation ∈ effect.operations → operation.allowed = true := by
  cases effect <;> simp [Effect.operations, Operation.allowed, Keys.Key.keyClass,
    Records.LogEntry.key]

/-- Every request an effect sends names a key of the effect's domain. -/
theorem operations_domain (effect : Effect) :
    ∀ operation, operation ∈ effect.operations → owner operation.key = some effect.domain := by
  cases effect <;> simp [Effect.operations, Operation.key, owner, Keys.Key.domain?,
    Effect.domain, Records.LogEntry.key]

/-- Every effect of a request changes the domain its URL names. With
`operations_domain`, every key the gateway writes lies under the prefix of
the route's domain, or is the tombstone of one of that domain's packs. -/
theorem serve_effects_domain {config : Config} {readable : List Domain} {route : Route}
    {effect : Effect} (mem : effect ∈ (serve config readable shelves now token request route).2) :
    route.domain = some effect.domain := by
  cases route <;> simp only [serve, List.not_mem_nil] at mem
  case packPut =>
    obtain ⟨_, same, -⟩ := packPut_effects mem
    subst same
    rfl
  case refPut =>
    obtain ⟨_, _, which, -⟩ := refPut_effects mem
    rcases which with same | same <;> subst same <;> rfl

/-- A pack found in a shelf whose nonces are all 16 bytes has a 16-byte nonce. -/
theorem Shelf.findPack_nonce_length {shelf : Shelf} (valid : shelf.noncesValid = true)
    {pack : Digest} {nonce : Bytes} {idx : Pack.Index}
    (found : shelf.findPack pack = some (nonce, idx)) :
    nonce.length = Keys.nonceBytes := by
  have hMem : ((pack, nonce), idx) ∈ shelf.packs := by
    unfold Shelf.findPack at found
    cases hLive : shelf.findLivePack pack with
    | some hit =>
      rw [hLive] at found
      cases found
      exact (findLivePack_spec hLive).1
    | none =>
      rw [hLive] at found
      obtain ⟨row, hFind, hMap⟩ := Option.map_eq_some_iff.mp found
      have hM := List.mem_of_find?_eq_some hFind
      have hP := List.find?_some hFind
      simp only [beq_iff_eq] at hP
      cases hMap
      have hRow : row = ((pack, row.1.2), row.2) := by
        cases row with
        | mk k v =>
          cases k with
          | mk p n =>
            simp only at hP
            subst hP
            rfl
      rwa [← hRow]
  simp only [Shelf.noncesValid, List.all_eq_true, beq_iff_eq] at valid
  exact valid ((pack, nonce), idx) hMem

/-- Every key the gateway writes is a valid key, so `Format.Keys.render`
gives its text and `Format.Keys.parse` reads it back. The route is
well-formed because it was parsed (`Wire.parse_wellFormed`); the upload nonce
is 16 bytes (`Keys.nonceBytes`); and the log key's sequence number is below
`Keys.seqLimit` (`Cbor.limit`) because the record was decoded from the request
body and so is representable. -/
theorem serve_keys_valid {config : Config} {readable : List Domain} {route : Route}
    {effect : Effect} (wf : route.wellFormed = true)
    (uploadNonce : config.packNonce.length = Keys.nonceBytes)
    (mem : effect ∈ (serve config readable shelves now token request route).2) :
    ∀ operation, operation ∈ effect.operations → operation.key.valid = true := by
  cases route <;> simp only [serve, List.not_mem_nil] at mem
  case packPut domain pack =>
    simp only [Route.wellFormed, Bool.and_eq_true] at wf
    have domainOk : Keys.domainValid domain = true := wf.1
    obtain ⟨_, same, -⟩ := packPut_effects mem
    subst same
    simp [Effect.operations, Operation.key, Keys.Key.valid, domainOk, wf.2, uploadNonce]
  case refPut domain name =>
    simp only [Route.wellFormed, Bool.and_eq_true] at wf
    have domainOk : Keys.domainValid domain = true := wf.1
    obtain ⟨_, new, which, hWritten, -, -, decoded⟩ := refPut_effects mem
    have small : new.seq < Keys.seqLimit := (RefRecord.encode_of_decode decoded).2.seq
    have posSeq : 0 < new.seq := by
      have hSeq : new.seq = Refs.seqOf ((shelves domain).record name) + 1 :=
        Refs.allowed_seq (Refs.check_written.mp hWritten).2.2.2.1
      omega
    rcases which with same | same <;> subst same <;>
      simp [Effect.operations, Operation.key, Keys.Key.valid, Records.LogEntry.key, logEntry,
        domainOk, wf.2, posSeq, small]

/-- Integration theorem: instantiating `Config.descends` with `History.descends h`
(for a sound commit history `h`) makes `Gateway.ancestry` agree directly with
commit ancestry: `ancestry` holds iff both records name commits and `new`'s
commit descends from `old`'s replaced commit (no swapped argument order). -/
theorem ancestry_history_descends {τ : Type} {h : History.History τ} (sound : History.Sound h)
    {config : Config} (hDesc : config.descends = History.descends h)
    (old new : Refs.Record) :
    ancestry config (some old) new = true ↔
      ∃ replaced id, old.target = .commit replaced ∧ new.target = .commit id ∧
        (replaced = id ∨ History.Ancestor h.store replaced id) := by
  unfold ancestry
  cases hNew : new.target with
  | deleted => simp
  | commit id =>
    cases hOld : old.target with
    | deleted => simp [hOld]
    | commit replaced =>
      simp only [hOld, hDesc, History.descends_iff sound, Refs.Target.commit.injEq]
      constructor
      · intro hAnc
        exact ⟨replaced, id, rfl, rfl, hAnc⟩
      · rintro ⟨_, _, rfl, rfl, hAnc⟩
        exact hAnc

/-- The log entry of a stored record carries a token and time exactly when
the record names a commit. -/
theorem logEntry_agrees (config : Config) (new : Refs.Record) :
    (logEntry config new).agrees = true := by
  unfold logEntry Records.LogEntry.agrees commitOf
  cases new.target <;> rfl

/-! ## What a ref write discloses -/

/-- The answer to a lost write shows a record only to a token that may read
the ref, and then it is the current record. -/
theorem conflicted_outcome {domain : Domain} {name : Refs.Name} {current shown : Option Refs.Record}
    (answered : (conflicted shelves now token domain name current).outcome = .conflict shown) :
    token.scope.permits now (epochs shelves) ⟨domain, some (refPath name), .read⟩ = true ∧
      shown = current := by
  unfold conflicted at answered
  split at answered
  · next permitted => exact ⟨permitted, (Outcome.conflict.inj answered).symm⟩
  · cases answered

/-- An attempted compare-and-swap answers `conflict` only with the answer
it was given for a lost write. -/
theorem writeRef_conflict {config : Config} {current : Option Refs.Record} {domain : Domain}
    {write : Refs.Write} {lost : Response} {shown : Option Refs.Record}
    (answered : (writeRef config current domain write lost).1.outcome = .conflict shown) :
    lost.outcome = .conflict shown := by
  unfold writeRef at answered
  split at answered
  · cases current <;> simp at answered
  · exact answered
  all_goals simp [absent] at answered

/-- Conflict disclosure. A ref PUT answers with a stored record only when
the caller's token permits `read` of that very ref, and the record is then
the ref's current one. With `handle_agree`, every byte of every response is
a function of state the token may read. -/
theorem conflict_disclosed {config : Config} {readable : List Domain} {domain : Domain}
    {name : Refs.Name} {shown : Option Refs.Record}
    (answered : (serveRefPut config readable shelves now token request domain name).1.outcome =
      .conflict shown) :
    token.scope.permits now (epochs shelves) ⟨domain, some (refPath name), .read⟩ = true ∧
      shown = (shelves domain).record name := by
  unfold serveRefPut at answered
  split at answered
  · cases answered
  · split at answered
    · cases answered
    · cases answered
    · unfold decideRefPut at answered
      split at answered
      · exact conflicted_outcome answered
      · split at answered
        · cases answered
        · split at answered
          · cases answered
          · split at answered
            · cases answered
            · exact conflicted_outcome (writeRef_conflict answered)

/-- The body of a ref PUT response is empty or the record the caller sent.
The only stored state a ref PUT ever returns is therefore the record of
`conflict_disclosed`. -/
theorem refPut_body {config : Config} {readable : List Domain} {domain : Domain}
    {name : Refs.Name} :
    (serveRefPut config readable shelves now token request domain name).1.body = .none ∨
      ∃ new, RefRecord.decode request.body = some new ∧
        (serveRefPut config readable shelves now token request domain name).1.body =
          .record new := by
  have lost : ∀ current,
      (conflicted shelves now token domain name current).body = .none := by
    intro current
    unfold conflicted
    split <;> rfl
  unfold serveRefPut
  split
  · exact .inl rfl
  · split
    · exact .inl rfl
    · exact .inl rfl
    · next condition new _ decoded =>
      unfold decideRefPut
      split
      · exact .inl (lost _)
      · split
        · exact .inl rfl
        · split
          · exact .inl rfl
          · split
            · exact .inl rfl
            · unfold writeRef
              split
              · exact .inr ⟨new, decoded, rfl⟩
              · exact .inl (lost _)
              all_goals exact .inl rfl

/-! ## Ref GET -/

/-- Different ref names have different paths. -/
theorem refPath_injective {a b : Refs.Name} (same : refPath a = refPath b) : a = b := by
  obtain ⟨spaceA, pathA⟩ := a
  obtain ⟨spaceB, pathB⟩ := b
  simp only [refPath, List.cons.injEq] at same
  have space : some spaceA = some spaceB := by
    rw [← Refs.Space.parse_text spaceA, same.1, Refs.Space.parse_text]
  cases space
  cases same.2
  rfl

/-- A name that is not among the rows is not found. -/
theorem lookup_absent {α β : Type} [BEq α] [LawfulBEq α] {key : α} : ∀ {rows : List (α × β)},
    key ∉ rows.map (·.1) → rows.lookup key = none
  | [], _ => rfl
  | (first, held) :: rest, missing => by
    simp only [List.map_cons, List.mem_cons, not_or] at missing
    have differs : (key == first) = false := by simpa using missing.1
    simp only [List.lookup_cons, differs]
    exact lookup_absent missing.2

/-- Looking a ref's path up among the commits `Domains` sees gives the
commit of the record stored under the name, when each name has one record. -/
theorem lookup_commits : ∀ (refs : List (Refs.Name × Refs.Record)) (name : Refs.Name),
    (refs.map (·.1)).Nodup →
    (refs.filterMap fun row => (commitOf row.2).map fun id => (refPath row.1, id)).lookup
        (refPath name) = (refs.lookup name).bind commitOf
  | [], _, _ => rfl
  | (first, record) :: rest, name, unique => by
    simp only [List.map_cons, List.nodup_cons] at unique
    have tail := lookup_commits rest name unique.2
    by_cases same : name = first
    · subst same
      cases target : commitOf record with
      | some id => simp [target]
      | none =>
        simp [target, tail, lookup_absent unique.1]
    · have other : (refPath name == refPath first) = false := by
        simpa using fun h => same (refPath_injective h)
      have differs : (name == first) = false := by simpa using same
      cases target : commitOf record <;>
        simp [target, List.lookup_cons, other, differs, tail]

/-- Ref GET is `Domains.observe` for the ref query. For a domain the caller
may read, `Domains.observe` answers a query for the ref's path with the
commit of the record stored under the name, or nothing when there is no
record or the ref is deleted. `unique` is the store's own rule that a name
has one record. -/
theorem ref_observe {domain : Domain} (name : Refs.Name) (known : domain ∈ readable')
    (unique : ((shelves domain).refs.map (·.1)).Nodup) :
    Domains.observe reader.children reader.fuel readable' (view false shelves)
        (.ref domain (refPath name)) =
      .commit (((shelves domain).record name).bind commitOf) := by
  simp only [Domains.observe, Domains.answer, Domains.Query.domain, known, ↓reduceIte,
    Domains.Store.masked, view, Domains.Shelf.ref, Shelf.view, Shelf.record]
  rw [lookup_commits _ _ unique]

/-- The record a ref GET serves is the record stored under the name, so by
`ref_observe` the commit it names is `Domains.observe`'s answer; and a ref
GET is answered `absent` exactly when no record is stored. -/
theorem refGet_record {domain : Domain} {name : Refs.Name} :
    ((serveRead reader readable' shelves now token request (.refGet domain name)).outcome =
        .absent ↔ (shelves domain).record name = none) ∧
      ∀ record,
        (serveRead reader readable' shelves now token request (.refGet domain name)).body =
          .record record → (shelves domain).record name = some record := by
  simp only [serveRead]
  cases (shelves domain).record name with
  | none => simp [absent]
  | some stored =>
    by_cases same : request.ifNoneMatch = some (etag stored.seq)
    · simp [same]
    · simp [same]

/-! ## The entity tag -/

/-- The digits `Format.RefRecord` writes are the digits of `Wire.decimal`. -/
theorem decimalFrom_eq : ∀ (fuel n : Nat) (rest : Bytes), n < fuel →
    RefRecord.decimalFrom fuel n rest = decimal n ++ rest
  | 0, _, _, below => by omega
  | fuel + 1, n, rest, below => by
    unfold RefRecord.decimalFrom decimal
    split
    · rfl
    · rw [decimalFrom_eq fuel (n / 10) _ (by omega)]
      simp

/-- The entity tag the gateway sends and compares is the record's tag of
`Format.RefRecord` in double quotes. -/
theorem etag_tag (record : Refs.Record) :
    etag record.seq = 0x22 :: RefRecord.tag record ++ [0x22] := by
  simp [etag, RefRecord.tag, RefRecord.decimal, decimalFrom_eq _ _ _ (Nat.lt_succ_self _)]

end Terrane.Wire.Gateway
