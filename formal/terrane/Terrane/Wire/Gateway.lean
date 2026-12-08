import Terrane.Wire.Gateway.Model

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

/-- An accepted request carried a token and a proof, was fresh and new, was
allowed by `Authz.authorize` for what its route requires, and is about a
domain the token may read. -/
theorem credentials_sound {reader : Reader} {state : State} {now : Nat} {request : Request}
    {route : Route} {token : Authz.Token} {proof : Proof}
    (passed : credentials reader state now request route = some (token, proof)) :
    ∃ needed, route.required = some needed ∧ request.token = some token ∧
      request.proof = some proof ∧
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
      exact ⟨needed, isRequired, hasToken, hasProof, ok.1, ok.2,
        Authz.authorized_readable (domain := needed.domain) (ref := needed.ref)
          (verb := needed.verb) ok.2⟩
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
  · next members _ found _ => exact ⟨members, by rw [found]⟩
  · simp [absent] at answered

/-- The index served is the one stored under the pack's identifier: the one
the gateway derived from the pack when it was uploaded. -/
theorem index_stored {domain : Domain} {pack : Digest} {outcome : Outcome} {stored : Pack.Index}
    (answered : serveRead reader readable' shelves now token request (.index domain pack) =
      ⟨outcome, .index stored⟩) :
    (shelves domain).packs.lookup pack = some stored := by
  simp only [serveRead] at answered
  split at answered
  · next found =>
    cases answered
    exact found
  · simp [absent] at answered

/-- A pack is served exactly when `Domains.observe` reports it for the
caller's readable domains. -/
theorem pack_observe (domain : Domain) (pack : Digest) :
    (serveRead reader readable' shelves now token request (.packGet domain pack)).outcome.success =
        true ↔
      ∃ members, Domains.observe reader.children reader.fuel readable' (view false shelves)
        (.index domain pack) = .members (some members) := by
  simp only [serveRead, Reader.ask, Domains.observe, Domains.answer, membersOf]
  split <;> cases request.range <;> simp_all [absent, Outcome.success]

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

/-- A presigned URL is issued only for a pack that exists in the named
domain, only when the caller may read that domain, addresses exactly that
pack, and expires `presignLifetime` (15 minutes) after the request. -/
theorem presign_issued {domain : Domain} {outcome : Outcome} {links : List (Option Link)}
    (answered : serveRead reader readable' shelves now token request (.presign domain) =
      ⟨outcome, .links links⟩)
    {link : Link} (issued : some link ∈ links) :
    domain ∈ readable' ∧ link.expires = now + 900 ∧
      ∃ range : Range, ((shelves domain).members.lookup range.pack).isSome = true ∧
        link.url = reader.sign (.pack domain range.pack ((shelves domain).nonceOf range.pack))
          link.expires := by
  simp only [serveRead] at answered
  split at answered
  · cases answered
  · next ranges _ =>
    simp only [Response.mk.injEq, Body.links.injEq] at answered
    rw [← answered.2] at issued
    obtain ⟨range, -, made⟩ := List.mem_map.mp issued
    obtain ⟨key, found, rfl⟩ := Option.map_eq_some_iff.mp made
    simp only [Reader.ask, Domains.observe, Domains.answer, Domains.Query.domain, keyOf] at found
    by_cases known : domain ∈ readable'
    · simp only [known, ↓reduceIte, Domains.Store.masked, Option.map_eq_some_iff] at found
      obtain ⟨members, indexed, rfl⟩ := found
      refine ⟨known, rfl, range, ?_, rfl⟩
      have listed : (shelves domain).members.lookup range.pack = some members := indexed
      simp [listed]
    · simp [known, Domains.Store.empty, Domains.Shelf.empty, Domains.Shelf.index] at found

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

/-- Every effect of a pack PUT is the storing of that pack, with the fresh
upload nonce, the bytes uploaded, and the index verification derived, or the
removal of that pack's young tombstone. -/
theorem packPut_effects {config : Config} {domain : Domain} {pack : Digest} {effect : Effect}
    (mem : effect ∈ (servePackPut config shelves now request domain pack).2) :
    (∃ index, effect = .putPack domain pack config.packNonce request.body index ∧
        verified config pack request.body = some index ∧
        (shelves domain).packs.lookup pack = none) ∨
      (effect = .restore domain pack ((shelves domain).nonceOf pack) ∧
        ∃ mark, (shelves domain).tombstones.lookup pack = some mark ∧
          recent config.timing now mark = true) := by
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
        · next mark _ marked =>
          split at mem
          · next young =>
            simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
            exact .inr ⟨mem, mark, marked, young⟩
          · simp at mem
        · simp at mem
        · next missing _ =>
          split at mem
          · simp at mem
          · simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
            exact .inl ⟨index, mem, passed, missing⟩

/-- The effects of a pack PUT are nothing, the removal of the pack's
tombstone, or the storing of the pack when it was not there. -/
theorem packPut_cases {config : Config} {domain : Domain} {pack : Digest} {response : Response}
    {effects : List Effect}
    (served : servePackPut config shelves now request domain pack = (response, effects)) :
    effects = [] ∨ effects = [.restore domain pack ((shelves domain).nonceOf pack)] ∨
      ∃ index, effects = [.putPack domain pack config.packNonce request.body index] ∧
        (shelves domain).packs.lookup pack = none := by
  unfold servePackPut at served
  split at served
  · cases served
    exact .inl rfl
  · split at served
    · cases served
      exact .inl rfl
    · split at served
      · cases served
        exact .inl rfl
      · next index _ =>
        split at served
        · cases served
          exact .inl rfl
        · split at served
          · cases served
            exact .inr (.inl rfl)
          · cases served
            exact .inl rfl
        · cases served
          exact .inl rfl
        · next missing _ =>
          split at served
          · cases served
            exact .inl rfl
          · cases served
            exact .inr (.inr ⟨index, rfl, missing⟩)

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

/-- A pack that is there without a tombstone makes every object its index
lists present to `has`. -/
theorem live_holds {shelf : Shelf} {pack : Digest} {index : Pack.Index} {x : Digest}
    (found : shelf.packs.lookup pack = some index) (live : shelf.live pack = true)
    (listed : x ∈ index.rows.map (·.id)) : (shelf.view true).holds x = true := by
  have row : (pack, index.rows.map (·.id)) ∈ shelf.members :=
    List.mem_map.mpr ⟨(pack, index), mem_of_lookup found, rfl⟩
  simp only [Domains.Shelf.holds, Shelf.view, ↓reduceIte, List.any_eq_true, List.mem_filter]
  exact ⟨_, ⟨row, live⟩, by simpa using listed⟩

/-- After a pack PUT answered `ok` or `created`, the pack is there and has
no tombstone; it is the uploaded pack's derived index when the upload
stored it. -/
theorem packPut_stored {config : Config} {domain : Domain} {pack : Digest} {response : Response}
    {effects : List Effect}
    (served : servePackPut config shelves now request domain pack = (response, effects))
    (accepted : response.outcome = .ok ∨ response.outcome = .created) :
    ∃ index, (effects.foldl apply shelves domain).packs.lookup pack = some index ∧
      (effects.foldl apply shelves domain).live pack = true ∧
      ((shelves domain).packs.lookup pack = none →
        verified config pack request.body = some index) := by
  unfold servePackPut at served
  split at served
  · cases served
    simp at accepted
  · split at served
    · cases served
      simp at accepted
    · split at served
      · cases served
        simp at accepted
      · next index passed =>
        split at served
        · next stored found unmarked =>
          cases served
          exact ⟨stored, found, by simp [Shelf.live, unmarked], fun gone => by simp [gone] at found⟩
        · next stored mark found marked =>
          split at served
          · cases served
            refine ⟨stored, ?_, ?_, fun gone => by simp [gone] at found⟩
            · simpa [apply, update] using found
            · simp [apply, update, Shelf.live, lookup_removed]
          · cases served
            simp at accepted
        · cases served
          simp at accepted
        · next missing unmarked =>
          split at served
          · cases served
            simp at accepted
          · cases served
            exact ⟨index, by simp [apply, update], by simp [apply, update, Shelf.live, unmarked],
              fun _ => passed⟩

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
a pack already stored under the identifier has the index of the uploaded
bytes, which holds of every store this gateway wrote when the hash is
collision-free: both were verified against the same identifier. -/
theorem pack_put_resolvable {config : Config} {domain : Domain} {pack : Digest}
    {response : Response} {effects : List Effect} {index : Pack.Index}
    (served : servePackPut config shelves now request domain pack = (response, effects))
    (accepted : response.outcome = .ok ∨ response.outcome = .created)
    (passed : verified config pack request.body = some index)
    (faithful : ∀ stored, (shelves domain).packs.lookup pack = some stored → stored = index)
    (known : domain ∈ readable') {x : Digest} (listed : x ∈ index.rows.map (·.id)) :
    reader.ask readable' (view true (effects.foldl apply shelves)) (.has domain [x]) =
        .bits [true] ∧
      ((view true (effects.foldl apply shelves)).masked readable').visible domain x = true := by
  obtain ⟨stored, found, live, fresh⟩ := packPut_stored served accepted
  have same : stored = index := by
    cases before : (shelves domain).packs.lookup pack with
    | none => exact Option.some.inj ((fresh before).symm.trans passed)
    | some old =>
      have kept : (effects.foldl apply shelves domain).packs.lookup pack = some old := by
        rcases packPut_cases served with none | restored | put
        · rw [none]
          exact before
        · rw [restored]
          simpa [apply, update] using before
        · obtain ⟨_, _, missing⟩ := put
          simp [missing] at before
      rw [kept] at found
      rw [← Option.some.inj found]
      exact faithful old before
  subst same
  have held := live_holds found live listed
  have reported : reader.ask readable' (view true (effects.foldl apply shelves))
      (.has domain [x]) = .bits [true] := by
    simp only [Reader.ask, Domains.observe, Domains.answer, Domains.Query.domain, known,
      ↓reduceIte, Domains.Store.masked, List.map_cons, List.map_nil]
    exact congrArg (fun bit => Domains.Answer.bits [bit]) held
  exact ⟨reported, (has_resolvable reported).2⟩

/-- A pack PUT answered `pending` wrote nothing: the pack sits under a
tombstone the upload may not remove, or a tombstone outlived its pack. The
client asks `has` again and uploads what is still missing. -/
theorem packPut_pending {config : Config} {domain : Domain} {pack : Digest}
    (pending : (servePackPut config shelves now request domain pack).1.outcome = .pending) :
    (servePackPut config shelves now request domain pack).2 = [] ∧
      ∃ mark, (shelves domain).tombstones.lookup pack = some mark ∧
        ((shelves domain).packs.lookup pack = none ∨ recent config.timing now mark = false) := by
  unfold servePackPut at pending ⊢
  split
  · simp_all
  · split
    · simp_all
    · split
      · simp_all
      · split
        · simp_all
        · next mark _ marked =>
          split
          · simp_all
          · next old => exact ⟨rfl, mark, marked, .inr (by simpa using old)⟩
        · next mark missing marked => exact ⟨rfl, mark, marked, .inl missing⟩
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
    rcases packPut_effects stored with ⟨derived, same, passed, -⟩ | ⟨same, -⟩
    · cases same
      exact ⟨rfl, rfl, rfl, verified_sound passed⟩
    · cases same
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
    rcases packPut_effects swapped with ⟨_, same, -⟩ | ⟨same, -⟩ <;> cases same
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
    rcases packPut_effects mem with ⟨_, same, -⟩ | ⟨same, -⟩ <;> subst same <;> rfl
  case refPut =>
    obtain ⟨_, _, which, -⟩ := refPut_effects mem
    rcases which with same | same <;> subst same <;> rfl

/-- A shelf whose recorded nonces are all 16 bytes returns a 16-byte nonce
for every pack (either its recorded nonce or `defaultNonce`). -/
theorem Shelf.nonceOf_length {shelf : Shelf} (valid : shelf.noncesValid = true) (pack : Digest) :
    (shelf.nonceOf pack).length = Keys.nonceBytes := by
  unfold Shelf.nonceOf
  cases found : shelf.packNonces.lookup pack with
  | none => simp [defaultNonce]
  | some nonce =>
    have mem := mem_of_lookup found
    simp only [Shelf.noncesValid, List.all_eq_true, beq_iff_eq] at valid
    exact valid (pack, nonce) mem

/-- Every key the gateway writes is a valid key, so `Format.Keys.render`
gives its text and `Format.Keys.parse` reads it back. The route is
well-formed because it was parsed (`Wire.parse_wellFormed`); the upload and
stored pack nonces are 16 bytes (`Keys.nonceBytes`); and the log key's
sequence number is below `Keys.seqLimit` (`Cbor.limit`) because the record
was decoded from the request body and so is representable. -/
theorem serve_keys_valid {config : Config} {readable : List Domain} {route : Route}
    {effect : Effect} (wf : route.wellFormed = true)
    (uploadNonce : config.packNonce.length = Keys.nonceBytes)
    (storedNonces : ∀ domain, (shelves domain).noncesValid = true)
    (mem : effect ∈ (serve config readable shelves now token request route).2) :
    ∀ operation, operation ∈ effect.operations → operation.key.valid = true := by
  cases route <;> simp only [serve, List.not_mem_nil] at mem
  case packPut domain pack =>
    simp only [Route.wellFormed, Bool.and_eq_true] at wf
    have domainOk : Keys.domainValid domain = true := wf.1
    have storedOk : ((shelves domain).nonceOf pack).length = Keys.nonceBytes :=
      Shelf.nonceOf_length (storedNonces domain) pack
    rcases packPut_effects mem with ⟨_, same, -⟩ | ⟨same, -⟩ <;> subst same <;>
      simp [Effect.operations, Operation.key, Keys.Key.valid, domainOk, wf.2, uploadNonce, storedOk]
  case refPut domain name =>
    simp only [Route.wellFormed, Bool.and_eq_true] at wf
    have domainOk : Keys.domainValid domain = true := wf.1
    obtain ⟨_, new, which, -, -, -, decoded⟩ := refPut_effects mem
    have small : new.seq < Keys.seqLimit := (RefRecord.encode_of_decode decoded).2.seq
    rcases which with same | same <;> subst same <;>
      simp [Effect.operations, Operation.key, Keys.Key.valid, Records.LogEntry.key, logEntry,
        domainOk, wf.2, small]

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
