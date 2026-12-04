import Terrane.Wire
import Terrane.Wire.Errors
import Terrane.Format.Token
import Terrane.Format.RefRecord

/-!
# The gateway

`terraned` answers each request with `handle`: a pure function of the store
as the gateway reads it, its replay state, its clock, and the request. The
result is a response, the writes to send to the object store, and the replay
state afterwards. Nothing else is consulted and nothing else changes.

## Order of work

1. Parse the request line (`Wire.parse`). A URL that is no route is answered
   `absent`.
2. `GET /v1/store` is answered without a token.
3. Every other route needs a token and a proof (`credentials`): the timestamp
   is fresh and the nonce new (`Replay.accepts`), and `Authz.authorize`
   allows the route's `Route.required` under the signature scheme built from
   this request's own envelope. Anything less is answered `absent`, changes
   nothing, and is not recorded.
4. The handler (`serve`) sees the store with every domain the token may not
   read replaced by the empty domain (`masked`). Its answers are therefore a
   function of the readable domains alone (`handle_agree`).
5. The nonce is recorded.

## Readable domains

The domains a token may read are `Authz.Token.readable`: those in which
every block holds a grant that permits `read`. Whatever ref the grant names,
it opens the domain's objects: content is separated by domain, never by ref.
Every accepted request is about a readable domain
(`Authz.authorized_readable`), because every verb implies `read`.

## Handlers

* `has` answers `Domains.observe` over the packs without a tombstone.
* Pack GET, index GET, and presign answer `Domains.observe` over all packs:
  a tombstone hides nothing from readers. A presigned URL addresses one
  pack, is made only for a pack of the named domain, and expires
  `presignLifetime` (900 s) after the request.
* Ref GET returns the record, or `notModified` when `If-None-Match` names
  its `seq`. A listing shows the refs of `Domains.observe` that the token
  may read.
* Pack PUT runs the pack verification it is given as a parameter
  (`Config.verifyPack`: the members of a pack whose every body hashes to its
  listed identifier and whose bytes hash to the name, else `none`) and
  stores the pack and its index only then. A pack already present is
  answered `ok` and written nowhere.
* Ref PUT requires exactly one condition, reads the current record, turns
  the condition into the expected record (`Condition.expected`), requires
  `admin` when the new record raises the epoch, requires every object
  reachable from the new commit to be resolvable in the ref's domain or in
  `public` (`closed`, by `Domains.observe`), computes itself whether the new
  commit descends from the replaced one (`ancestry`), and then decides with
  `Refs.check`. An accepted write is one compare-and-swap followed by one
  log entry.

## Effects

`Effect` is everything the gateway ever writes: a pack with its index
(create-if-absent), a ref record (compare-and-swap), a log entry
(create-if-absent). Read routes are handled by `serveRead`, which takes only
the read half of the configuration (`Reader`) and returns no effects.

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
  existence answers are `Domains.observe`'s.
* `presign_issued`: URLs are issued only for existing packs of the named,
  readable domain and expire within 15 minutes.
* `reads_no_effect`: only pack PUT and ref PUT write.
* `packPut_effects`, `pack_put_verified`: a pack is stored only if
  verification passed, with the members verification returned.
* `writeRef_effects`, `refPut_effects`, `ref_put_checked`, `closed_commit`:
  a ref is written only if `Refs.check` accepted the write and the closure
  condition held.
* `apply_swapRef_packs`, `apply_appendLog_packs`: no other effect makes
  anything resolvable.
* `decimalFrom_eq`, `etag_tag`: the entity tag is the record's tag in
  quotes.
-/

namespace Terrane.Wire.Gateway

open Terrane.Domains (Domain)
open Terrane.Format.Token (Proof Replay Envelope)
open Terrane.Format

/-! ## The store as the gateway reads it -/

/-- What one domain holds, as the gateway reads it from the bucket. -/
structure Shelf where
  /-- Every pack of the domain: its identifier and the objects its index
  lists. -/
  packs : List (Digest × List Digest)
  /-- The packs the collector has marked. -/
  tombstones : List Digest
  /-- The ref records, each name at most once. -/
  refs : List (Refs.Name × Refs.Record)
  /-- The ref log entries, newest first. -/
  logs : List (Refs.Name × Refs.Record)

/-- A domain that holds nothing. -/
def Shelf.empty : Shelf := ⟨[], [], [], []⟩

/-- The record of a ref, or `none` when the name was never written. -/
def Shelf.record (shelf : Shelf) (name : Refs.Name) : Option Refs.Record :=
  shelf.refs.lookup name

/-- A domain as `Domains` sees it. With `live` set, packs with a tombstone
are left out: that is the view `has` and the ref-write check use. Without
it every pack counts: that is the view readers use. Deleted refs name no
commit and are left out of both. -/
def Shelf.view (shelf : Shelf) (live : Bool) : Domains.Shelf where
  packs :=
    if live then shelf.packs.filter fun row => !shelf.tombstones.contains row.1 else shelf.packs
  refs := shelf.refs.filterMap fun row =>
    match row.2.target with
    | .commit id => some (refPath row.1, id)
    | .deleted => none

/-- A store as `Domains` sees it. -/
def view (live : Bool) (shelves : Domain → Shelf) : Domains.Store :=
  fun domain => (shelves domain).view live

/-- The store as one caller may see it: every domain outside `readable` is
the empty domain. -/
def masked (readable : List Domain) (shelves : Domain → Shelf) : Domain → Shelf :=
  fun domain => if domain ∈ readable then shelves domain else Shelf.empty

/-- The gateway's state: the store and its replay memory. -/
structure State where
  /-- What each domain holds. -/
  shelves : Domain → Shelf
  /-- The requests accepted within the freshness window. -/
  replay : Replay

/-- The epoch of every ref, as `Authz` asks for it: by domain and by the
components of the name. A name that is not a ref name has epoch 0. -/
def epochs (shelves : Domain → Shelf) : Domain → Path → Nat :=
  fun domain path =>
    match Refs.Name.parse (Refs.join path) with
    | some name => Refs.epochOf ((shelves domain).record name)
    | none => 0

/-! ## Configuration, requests, responses -/

/-- What handling a read needs from outside: the signature algorithm, the
issuer keys, the object graph, and URL signing. -/
structure Reader where
  /-- Whether a signature is valid for a message under a key. -/
  verify : Authz.Key → Bytes → Authz.Signature → Bool
  /-- The configured issuer keys. -/
  issuers : List Authz.Key
  /-- The identifiers an object's bytes name. -/
  children : Digest → List Digest
  /-- The bound on a closure walk; more than the height of any object. -/
  fuel : Nat
  /-- A URL the bucket accepts for reading one pack of one domain until the
  given time. -/
  sign : Domain → Digest → Nat → Bytes
  /-- The store descriptor: the content of the `STORE` key. -/
  info : Bytes

/-- Everything a gateway is configured with. -/
structure Config extends Reader where
  /-- Pack verification: the objects a pack holds when the pack's bytes hash
  to the identifier and every body hashes to its listed identifier, else
  `none`. -/
  verifyPack : Digest → Bytes → Option (List Digest)
  /-- Whether the store was opened for writing. -/
  writable : Bool
  /-- The largest pack accepted, in bytes. -/
  maxPack : Nat
  /-- The bytes left under the store's quota. -/
  room : Nat
  /-- The collector's wait, in seconds: how long a ref record keeps a commit
  it stopped reaching (`Refs.retiredAfter`). -/
  delay : Nat
  /-- Whether the first commit is the second or has it as an ancestor
  (`History.descends` over the stored commits). -/
  descends : Digest → Digest → Bool

/-- A request as the gateway receives it. -/
structure Request where
  /-- The method. -/
  method : Method
  /-- The target up to `?`, as sent. -/
  path : Bytes
  /-- The target after `?`, as sent; empty when there is none. -/
  query : Bytes
  /-- The token of the `Authorization` header (`Format.Token.parseAuthorization`);
  `none` when the header is missing or does not hold a token. -/
  token : Option Authz.Token
  /-- The proof of the `Terrane-Proof` header (`Format.Token.Proof.parse`);
  `none` when it is missing or malformed. -/
  proof : Option Proof
  /-- The `If-Match` header. -/
  ifMatch : Option Bytes
  /-- The `If-None-Match` header. -/
  ifNoneMatch : Option Bytes
  /-- The `Range` header: first byte and length. -/
  range : Option (Nat × Nat)
  /-- The body. -/
  body : Bytes

/-- The target the possession signature covers: the path, and `?` and the
query when there is one. -/
def Request.target (request : Request) : Bytes :=
  request.path ++ if request.query = [] then [] else 0x3F :: request.query

/-- The envelope the possession signature is checked against. -/
def Request.envelope (request : Request) (proof : Proof) : Envelope :=
  Envelope.of request.method.text request.target request.body proof

/-- The body of a response, before it is written as bytes. -/
inductive Body where
  /-- No body, or the failure body of the outcome. -/
  | none
  /-- The store descriptor. -/
  | info (bytes : Bytes)
  /-- One bit per identifier of a `has` request. -/
  | bitmap (present : List Bool)
  /-- The bytes of a stored pack, or of one range of it. -/
  | pack (domain : Domain) (id : Digest) (range : Option (Nat × Nat))
  /-- The bytes of a stored pack index. -/
  | index (domain : Domain) (id : Digest)
  /-- A ref record. Sent with `ETag: "<seq>"`. -/
  | record (record : Refs.Record)
  /-- A ref listing. -/
  | listing (rows : List (Path × Digest))
  /-- Ref log entries, newest first. -/
  | log (records : List Refs.Record)
  /-- One answer per range of a `presign` request. -/
  | links (links : List (Option Link))
  deriving DecidableEq, Repr

/-- A response. -/
structure Response where
  /-- The outcome: status, failure body, headers. -/
  outcome : Outcome
  /-- The body of a success. -/
  body : Body
  deriving DecidableEq, Repr

/-- The bytes of a body the gateway composes; `none` for a pack or an index,
which are sent as stored. -/
def Body.bytes : Body → Option Bytes
  | .none => some []
  | .info content => some content
  | .bitmap present => some (Cbor.encode (bitsValue present))
  | .pack _ _ _ | .index _ _ => Option.none
  | .record stored => some (RefRecord.encode stored)
  | .listing rows => some (Cbor.encode (listingValue rows))
  | .log records =>
    some (Cbor.encode (.array (records.map fun record => .bytes (RefRecord.encode record))))
  | .links answers => some (Cbor.encode (linksValue answers))

/-- The bytes of a response body: the failure body of the outcome when it
has one, else the body's own bytes. -/
def Response.bytes (response : Response) : Option Bytes :=
  match response.outcome.body RefRecord.encode with
  | some failure => some (Cbor.encode failure)
  | Option.none => response.body.bytes

/-- A write the gateway sends to the object store. -/
inductive Effect where
  /-- Store a verified pack and its index, each with create-if-absent. -/
  | putPack (domain : Domain) (pack : Digest) (members : List Digest)
  /-- Replace a ref record with one compare-and-swap against `expected`. -/
  | swapRef (domain : Domain) (name : Refs.Name) (expected : Option Refs.Record)
      (new : Refs.Record)
  /-- Write the log entry of an accepted ref write, with create-if-absent,
  after the swap succeeded. -/
  | appendLog (domain : Domain) (name : Refs.Name) (record : Refs.Record)
  deriving DecidableEq, Repr

/-- The store with one domain replaced. -/
def update (shelves : Domain → Shelf) (domain : Domain) (shelf : Shelf) : Domain → Shelf :=
  fun other => if other = domain then shelf else shelves other

/-- The store after an effect. -/
def apply (shelves : Domain → Shelf) : Effect → Domain → Shelf
  | .putPack domain pack members =>
    update shelves domain
      { shelves domain with packs := (pack, members) :: (shelves domain).packs }
  | .swapRef domain name _ new =>
    update shelves domain
      { shelves domain with
        refs := (name, new) :: (shelves domain).refs.filter fun row => row.1 != name }
  | .appendLog domain name record =>
    update shelves domain { shelves domain with logs := (name, record) :: (shelves domain).logs }

/-- What `handle` returns. -/
structure Result where
  /-- The response to send. -/
  response : Response
  /-- The writes to send to the object store, in order. -/
  effects : List Effect
  /-- The replay state afterwards. -/
  replay : Replay

/-! ## Credentials -/

/-- Whether a request with a token and a proof may be acted on: it is fresh
and new, and `Authz` allows what the route requires. `shelves` is the store
as the token may see it. -/
def passes (reader : Reader) (shelves : Domain → Shelf) (replay : Replay) (now : Nat)
    (request : Request) (needed : Authz.Request) (token : Authz.Token) (proof : Proof) : Bool :=
  replay.accepts now proof.timestamp proof.nonce &&
    Authz.authorize (Format.Token.scheme reader.verify (request.envelope proof)) reader.issuers now
      (epochs shelves) token needed proof.signature

/-- The token and proof of a request that may be acted on, or `none` when
the request is refused. -/
def credentials (reader : Reader) (state : State) (now : Nat) (request : Request) (route : Route) :
    Option (Authz.Token × Proof) :=
  match route.required, request.token, request.proof with
  | some needed, some token, some proof =>
    if passes reader (masked token.readable state.shelves) state.replay now request needed
        token proof then
      some (token, proof)
    else none
  | _, _, _ => none

/-! ## Handlers -/

/-- The answer `Domains.observe` gives a caller with these readable
domains. -/
def Reader.ask (reader : Reader) (readable : List Domain) (store : Domains.Store)
    (query : Domains.Query) : Domains.Answer :=
  Domains.observe reader.children reader.fuel readable store query

/-- The bits of a `has` answer. -/
def presentOf : Domains.Answer → List Bool
  | .bits present => present
  | _ => []

/-- The members of an index answer. -/
def membersOf : Domains.Answer → Option (List Digest)
  | .members ids => ids
  | _ => none

/-- The bucket key of a presign answer. -/
def keyOf : Domains.Answer → Option (Domain × Digest)
  | .url key => key
  | _ => none

/-- The rows of a listing answer. -/
def rowsOf : Domains.Answer → List (Path × Digest)
  | .names rows => rows
  | _ => []

/-- The verdict of a ref-write check. -/
def acceptedOf : Domains.Answer → Bool
  | .accepted ok => ok
  | _ => false

/-- How long a presigned URL is valid, in seconds. -/
def presignLifetime : Nat := 900

/-- The answer `absent`, with no body. -/
def absent : Response := ⟨.absent, .none⟩

/-- Handles a route that only reads. `shelves` is the store as the token
may see it. -/
def serveRead (reader : Reader) (readable : List Domain) (shelves : Domain → Shelf) (now : Nat)
    (token : Authz.Token) (request : Request) : Route → Response
  | .store => ⟨.ok, .info reader.info⟩
  | .has domain =>
    match decodeWith idsOf request.body with
    | none => ⟨.invalid, .none⟩
    | some ids =>
      ⟨.ok, .bitmap (presentOf (reader.ask readable (view true shelves) (.has domain ids)))⟩
  | .packGet domain pack =>
    match membersOf (reader.ask readable (view false shelves) (.index domain pack)) with
    | some _ =>
      ⟨if request.range.isSome then .partialContent else .ok, .pack domain pack request.range⟩
    | none => absent
  | .index domain pack =>
    match membersOf (reader.ask readable (view false shelves) (.index domain pack)) with
    | some _ => ⟨.ok, .index domain pack⟩
    | none => absent
  | .presign domain =>
    match decodeWith rangesOf request.body with
    | none => ⟨.invalid, .none⟩
    | some ranges =>
      ⟨.ok, .links (ranges.map fun range =>
        (keyOf (reader.ask readable (view false shelves) (.presign domain range.pack))).map
          fun key => ⟨reader.sign key.1 key.2 (now + presignLifetime), now + presignLifetime⟩)⟩
  | .refGet domain name =>
    match (shelves domain).record name with
    | none => absent
    | some record =>
      if request.ifNoneMatch = some (etag record.seq) then ⟨.notModified, .none⟩
      else ⟨.ok, .record record⟩
  | .refList domain pre =>
    ⟨.ok, .listing ((rowsOf (reader.ask readable (view false shelves) (.refs domain pre))).filter
      fun row => token.scope.permits now (epochs shelves) ⟨domain, some row.1, .read⟩)⟩
  | .log domain name start =>
    ⟨.ok, .log (((shelves domain).logs.filter fun row =>
      row.1 == name && decide (start ≤ row.2.seq)).map (·.2))⟩
  | .packPut _ _ | .refPut _ _ => absent

/-- Handles a pack upload. -/
def servePackPut (config : Config) (shelves : Domain → Shelf) (request : Request)
    (domain : Domain) (pack : Digest) : Response × List Effect :=
  if !config.writable then (⟨.readOnly, .none⟩, [])
  else if config.maxPack < request.body.length then (⟨.tooLarge, .none⟩, [])
  else
    match config.verifyPack pack request.body with
    | none => (⟨.invalid, .none⟩, [])
    | some members =>
      if ((shelves domain).packs.lookup pack).isSome then (⟨.ok, .none⟩, [])
      else if config.room < request.body.length then (⟨.quota, .none⟩, [])
      else (⟨.created, .none⟩, [.putPack domain pack members])

/-- The record a conditional write expects, or `none` when the condition
already fails against the current record: a swap that names another `seq`,
or any swap of a name without a record. A `create` expects no record. -/
def Condition.expected (current : Option Refs.Record) : Condition → Option (Option Refs.Record)
  | .create => some none
  | .swap seq =>
    match current with
    | some record => if record.seq = seq then some (some record) else none
    | none => none

/-- The epoch a token is fenced on for a ref: the value of its first
`epoch` caveat that names the ref. -/
def fence (token : Authz.Token) (path : Path) : Option Nat :=
  token.links.findSome? fun link =>
    link.block.caveats.findSome? fun caveat =>
      match caveat with
      | .epoch name value => if name = path then some value else none
      | _ => none

/-- Whether a write keeps the replaced commit reachable: both records name
a commit and the new one descends from the old. The gateway computes this
itself and never takes the writer's word for it. -/
def ancestry (config : Config) (current : Option Refs.Record) (new : Refs.Record) : Bool :=
  match current, new.target with
  | some old, .commit id =>
    match old.target with
    | .commit replaced => config.descends id replaced
    | .deleted => false
  | _, _ => false

/-- The closure condition of a ref write: every object reachable from the
new commit is resolvable in the ref's domain or in `public`, as far as the
caller may read them. A `deleted` target names nothing. -/
def closed (reader : Reader) (readable : List Domain) (shelves : Domain → Shelf) (domain : Domain) :
    Refs.Target → Bool
  | .deleted => true
  | .commit id => acceptedOf (reader.ask readable (view true shelves) (.publish domain id))

/-- Attempts the compare-and-swap of a ref write that passed every earlier
check, and answers by `Refs.check`. An accepted write is one swap and one
log entry. -/
def writeRef (delay : Nat) (current : Option Refs.Record) (domain : Domain) (write : Refs.Write) :
    Response × List Effect :=
  match Refs.check delay current write with
  | .written =>
    (⟨if current.isSome then .ok else .created, .record write.new⟩,
      [.swapRef domain write.name write.expected write.new,
        .appendLog domain write.name write.new])
  | .conflict => (⟨.conflict current, .none⟩, [])
  | .fenced => (absent, [])
  | .badName => (⟨.invalid, .none⟩, [])
  | .invalid => (⟨.invalid, .none⟩, [])

/-- Decides a ref write whose condition and new record were read, against
the current record. In order: the condition, `admin` for a raised epoch, the
closure condition, then the compare-and-swap. -/
def decideRefPut (config : Config) (readable : List Domain) (shelves : Domain → Shelf) (now : Nat)
    (token : Authz.Token) (domain : Domain) (name : Refs.Name) (current : Option Refs.Record)
    (condition : Condition) (new : Refs.Record) : Response × List Effect :=
  match Condition.expected current condition with
  | none => (⟨.conflict current, .none⟩, [])
  | some expected =>
    if decide (Refs.epochOf current < new.epoch) &&
        !token.scope.permits now (epochs shelves) ⟨domain, some (refPath name), .admin⟩ then
      (absent, [])
    else if !closed config.toReader readable shelves domain new.target then (absent, [])
    else
      writeRef config.delay current domain
        ⟨name, expected, new, fence token (refPath name), ancestry config current new, now⟩

/-- Handles a ref write. -/
def serveRefPut (config : Config) (readable : List Domain) (shelves : Domain → Shelf) (now : Nat)
    (token : Authz.Token) (request : Request) (domain : Domain) (name : Refs.Name) :
    Response × List Effect :=
  if !config.writable then (⟨.readOnly, .none⟩, [])
  else
    match Condition.parse request.ifMatch request.ifNoneMatch, RefRecord.decode request.body with
    | none, _ => (⟨.preconditionRequired, .none⟩, [])
    | some _, none => (⟨.invalid, .none⟩, [])
    | some condition, some new =>
      decideRefPut config readable shelves now token domain name ((shelves domain).record name)
        condition new

/-- Handles an accepted request. -/
def serve (config : Config) (readable : List Domain) (shelves : Domain → Shelf) (now : Nat)
    (token : Authz.Token) (request : Request) (route : Route) : Response × List Effect :=
  match route with
  | .packPut domain pack => servePackPut config shelves request domain pack
  | .refPut domain name => serveRefPut config readable shelves now token request domain name
  | route => (serveRead config.toReader readable shelves now token request route, [])

/-- The result of a refused request: `absent`, no write, the replay state
unchanged. -/
def refusal (replay : Replay) : Result := ⟨absent, [], replay⟩

/-- The gateway. -/
def handle (config : Config) (state : State) (now : Nat) (request : Request) : Result :=
  match parse request.method request.path request.query with
  | none => refusal state.replay
  | some route =>
    if route = .store then ⟨⟨.ok, .info config.info⟩, [], state.replay⟩
    else
      match credentials config.toReader state now request route with
      | none => refusal state.replay
      | some (token, proof) =>
        let served :=
          serve config token.readable (masked token.readable state.shelves) now token request
            route
        ⟨served.1, served.2, state.replay.record now proof.timestamp proof.nonce⟩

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

/-- An index is served exactly when `Domains.observe` reports the pack for
the caller's readable domains. -/
theorem index_observe (domain : Domain) (pack : Digest) :
    (serveRead reader readable' shelves now token request (.index domain pack)).outcome = .ok ↔
      ∃ members, Domains.observe reader.children reader.fuel readable' (view false shelves)
        (.index domain pack) = .members (some members) := by
  simp only [serveRead, Reader.ask, Domains.observe, Domains.answer, membersOf]
  split <;> simp_all [absent]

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
      ∃ range : Range, ((shelves domain).packs.lookup range.pack).isSome = true ∧
        link.url = reader.sign domain range.pack link.expires := by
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
      have listed : (shelves domain).packs.lookup range.pack = some members := indexed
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

/-- Every effect of a pack PUT is the storing of that pack with the members
verification returned. -/
theorem packPut_effects {config : Config} {domain : Domain} {pack : Digest} {effect : Effect}
    (mem : effect ∈ (servePackPut config shelves request domain pack).2) :
    ∃ members, effect = .putPack domain pack members ∧
      config.verifyPack pack request.body = some members := by
  unfold servePackPut at mem
  split at mem
  · simp at mem
  · split at mem
    · simp at mem
    · split at mem
      · simp at mem
      · next members verified =>
        split at mem
        · simp at mem
        · split at mem
          · simp at mem
          · simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
            exact ⟨members, mem, verified⟩

/-- Every effect of an attempted compare-and-swap belongs to a write that
`Refs.check` accepted. -/
theorem writeRef_effects {delay : Nat} {current : Option Refs.Record} {domain : Domain}
    {write : Refs.Write} {effect : Effect}
    (mem : effect ∈ (writeRef delay current domain write).2) :
    Refs.check delay current write = .written ∧
      (effect = .swapRef domain write.name write.expected write.new ∨
        effect = .appendLog domain write.name write.new) := by
  unfold writeRef at mem
  split at mem
  · next written =>
    simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
    exact ⟨written, mem⟩
  all_goals simp at mem

/-- Every effect of a ref PUT is the swap or the log entry of a write that
`Refs.check` accepted against the record read, for a record that was the
request's body and passed the closure condition. -/
theorem refPut_effects {config : Config} {readable : List Domain} {domain : Domain}
    {name : Refs.Name} {effect : Effect}
    (mem : effect ∈ (serveRefPut config readable shelves now token request domain name).2) :
    ∃ expected new,
      (effect = .swapRef domain name expected new ∨ effect = .appendLog domain name new) ∧
      Refs.check config.delay ((shelves domain).record name)
        ⟨name, expected, new, fence token (refPath name),
          ancestry config ((shelves domain).record name) new, now⟩ = .written ∧
      closed config.toReader readable shelves domain new.target = true ∧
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
          · next isClosed =>
            obtain ⟨written, which⟩ := writeRef_effects mem
            exact ⟨expected, new, which, written, by simpa using isClosed, decoded⟩

/-- A pack is stored only by a pack PUT whose verification passed, under
the identifier of the URL, with exactly the members verification returned.
A pack that fails verification makes nothing resolvable. -/
theorem pack_put_verified {config : Config} {readable : List Domain} {route : Route}
    {domain : Domain} {pack : Digest} {members : List Digest}
    (stored : .putPack domain pack members ∈
      (serve config readable shelves now token request route).2) :
    route = .packPut domain pack ∧ config.verifyPack pack request.body = some members := by
  cases route <;> simp only [serve, List.not_mem_nil] at stored
  case packPut =>
    obtain ⟨verified, same, passed⟩ := packPut_effects stored
    cases same
    exact ⟨rfl, passed⟩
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
read, and only when the closure condition held. -/
theorem ref_put_checked {config : Config} {readable : List Domain} {route : Route}
    {domain : Domain} {name : Refs.Name} {expected : Option Refs.Record} {new : Refs.Record}
    (swapped : .swapRef domain name expected new ∈
      (serve config readable shelves now token request route).2) :
    route = .refPut domain name ∧
      Refs.check config.delay ((shelves domain).record name)
        ⟨name, expected, new, fence token (refPath name),
          ancestry config ((shelves domain).record name) new, now⟩ = .written ∧
      closed config.toReader readable shelves domain new.target = true ∧
      RefRecord.decode request.body = some new := by
  cases route <;> simp only [serve, List.not_mem_nil] at swapped
  case packPut =>
    obtain ⟨_, same, -⟩ := packPut_effects swapped
    cases same
  case refPut =>
    obtain ⟨_, _, which, written, isClosed, decoded⟩ := refPut_effects swapped
    rcases which with same | same <;> cases same
    exact ⟨rfl, written, isClosed, decoded⟩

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
    (record : Refs.Record) (other : Domain) :
    (apply shelves (.appendLog domain name record) other).packs = (shelves other).packs ∧
      (apply shelves (.appendLog domain name record) other).tombstones =
        (shelves other).tombstones := by
  by_cases same : other = domain
  · subst same
    simp [apply, update]
  · simp [apply, update, same]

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
