import Terrane.Wire
import Terrane.Wire.Body
import Terrane.Wire.Errors
import Terrane.Format.Token
import Terrane.Format.RefRecord
import Terrane.Format.PackIndex
import Terrane.Format.Records

/-!
# The gateway: what it does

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
* Pack PUT carries the pack and nothing else. The gateway derives the index
  (`Format.Pack.indexOf`) and runs `Format.Pack.verify` on the uploaded
  bytes and that index (`verified`); zstd decompression is the one
  parameter. If a live (un-tombstoned) upload of that pack already exists
  in the domain, nothing is written and the answer is `ok`. Otherwise —
  including when every previous upload of that pack is tombstoned — the
  gateway NEVER deletes tombstones or reuses `<id>-<old_nonce>`: it uploads
  a fresh copy under a fresh 16-byte per-upload nonce (`config.packNonce`,
  forming non-reusable `<id>-<nonce>` storage keys), answering `pending`
  only if `(pack, config.packNonce)` itself collides with a tombstoned
  upload, or `quota` if the store has insufficient room.
* Ref PUT requires exactly one condition, reads the current record, turns
  the condition into the expected record (`Condition.expected`), requires
  `admin` when the new record raises the epoch, requires every object
  reachable from the new commit to be resolvable in the ref's domain or in
  `public` (`closed`, by `Domains.observe`), requires a commit target to pass
  `config.commitValid` (`validCommitTarget`: object kind is `.commit`,
  canonical CBOR decodes, and strict Ed25519 signature verifies — checked
  only after `closed` so callers cannot probe unreadable domains), computes
  itself whether the new commit descends from the replaced one (`ancestry`),
  and then decides with `Refs.check`. An accepted write is one
  compare-and-swap followed by one log entry. A write that loses is answered
  with the current record only when the token permits `read` of that ref
  (`conflicted`), and `absent` otherwise.

## Effects

`Effect` is everything the gateway can write: a pack with its index
(`putPack`), a ref record (`swapRef`), and a log entry (`appendLog`).
`Effect.restore` and `recent` are retained for backwards compatibility with
historical effect encoders and `recent_young`, and are NEVER emitted by
`servePackPut` (which always uses a fresh per-upload nonce instead of
removing tombstones). `Effect.operations` gives the requests each effect
sends to the object store. Every request names a `Format.Keys.Key`, so the
text of every key is `Format.Keys.render`'s, under the prefix
`Format.Keys.domainPrefix` of the route's domain; the URL spells the domain
with the same components (`Wire.Route.components_domain`,
`Wire.key_domain`). Read routes are handled by `serveRead`, which takes only
the read half of the configuration (`Reader`) and returns no effects.

## Theorems

This module holds definitions only. Every theorem about them is in
`Terrane.Wire.Gateway`.
-/

namespace Terrane.Wire.Gateway

open Terrane.Domains (Domain)
open Terrane.Format.Token (Proof Replay Envelope)
open Terrane.Format

/-! ## The store as the gateway reads it -/

/-- What one domain holds, as the gateway reads it from the bucket. Packs and
tombstones are keyed by `(packId, nonce)` matching the non-reusable object-store
keys `<domain>/packs/<id>-<nonce>.pack` and `gc/trash/<domain>/<id>-<nonce>`. -/
structure Shelf where
  /-- Every pack upload of the domain: its `(packId, nonce)` key and stored index. -/
  packs : List ((Digest × Bytes) × Pack.Index)
  /-- The tombstones of the domain's packs: the `(packId, nonce)` key, the
  tombstone value, and that key's modification time as the store reports it. -/
  tombstones : List ((Digest × Bytes) × Records.Tombstone × Nat)
  /-- The ref records, each name at most once. -/
  refs : List (Refs.Name × Refs.Record)
  /-- The ref log entries, newest first. -/
  logs : List (Refs.Name × Refs.Record)

/-- A domain that holds nothing. -/
def Shelf.empty : Shelf := ⟨[], [], [], []⟩

/-- Whether every stored pack nonce in this domain has the 16-byte length
`Keys.nonceBytes`. -/
def Shelf.noncesValid (shelf : Shelf) : Bool :=
  shelf.packs.all fun row => row.1.2.length == Keys.nonceBytes

/-- The record of a ref, or `none` when the name was never written. -/
def Shelf.record (shelf : Shelf) (name : Refs.Name) : Option Refs.Record :=
  shelf.refs.lookup name

/-- Whether a specific `(packId, nonce)` upload has no tombstone. -/
def Shelf.live (shelf : Shelf) (key : Digest × Bytes) : Bool :=
  (shelf.tombstones.lookup key).isNone

/-- Finds a live (un-tombstoned) upload `(nonce, index)` for `pack`, if one
exists in this domain. -/
def Shelf.findLivePack (shelf : Shelf) (pack : Digest) : Option (Bytes × Pack.Index) :=
  (shelf.packs.find? fun row => row.1.1 == pack && shelf.live row.1).map fun row => (row.1.2, row.2)

/-- Finds an upload `(nonce, index)` for `pack`, preferring a live upload over a
tombstoned one. Returns `none` when no upload for `pack` is stored. -/
def Shelf.findPack (shelf : Shelf) (pack : Digest) : Option (Bytes × Pack.Index) :=
  match shelf.findLivePack pack with
  | some hit => some hit
  | none => (shelf.packs.find? fun row => row.1.1 == pack).map fun row => (row.1.2, row.2)

/-- Every pack of the domain with the objects its index lists. -/
def Shelf.members (shelf : Shelf) : List (Digest × List Digest) :=
  shelf.packs.map fun row => (row.1.1, row.2.rows.map (·.id))

/-- Every live (un-tombstoned) pack upload of the domain with the objects its
index lists. -/
def Shelf.liveMembers (shelf : Shelf) : List (Digest × List Digest) :=
  (shelf.packs.filter fun row => shelf.live row.1).map fun row => (row.1.1, row.2.rows.map (·.id))

/-- The commit a record names, or `none` for a deleted ref. -/
def commitOf (record : Refs.Record) : Option Digest :=
  match record.target with
  | .commit id => some id
  | .deleted => none

/-- A domain as `Domains` sees it. With `live` set, tombstoned `(packId, nonce)`
uploads are left out: that is the view `has` and the ref-write check use.
Without it every stored upload counts: that is the view readers use. Deleted
refs name no commit and are left out of both. -/
def Shelf.view (shelf : Shelf) (live : Bool) : Domains.Shelf where
  packs := if live then shelf.liveMembers else shelf.members
  refs := shelf.refs.filterMap fun row => (commitOf row.2).map fun id => (refPath row.1, id)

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
  /-- A URL the bucket accepts for reading one key until the given time. -/
  sign : Keys.Key → Nat → Bytes
  /-- The store descriptor: the content of the `STORE` key. -/
  info : Bytes

/-- Everything a gateway is configured with. -/
structure Config extends Reader where
  /-- zstd decompression of one body's stored bytes; `none` when they are
  not a zstd frame. -/
  decompress : Bytes → Option Bytes
  /-- Whether the store was opened for writing. -/
  writable : Bool
  /-- The largest pack accepted, in bytes. -/
  maxPack : Nat
  /-- The bytes left under the store's quota. -/
  room : Nat
  /-- The collector's constants. `delay` is how long a ref record keeps a
  commit it stopped reaching (`Refs.retiredAfter`) and, less `skew`, how old
  a tombstone an upload may remove. -/
  timing : Collect.Timing
  /-- Whether the second commit is the first or has the first as an ancestor
  (`History.descends h old new` over the stored commits). -/
  descends : Digest → Digest → Bool
  /-- The token identifier and the time recorded in a stored commit
  (`Format.Commit`), for the ref log. Consulted only for a commit the
  closure condition found resolvable. -/
  stamp : Digest → Digest × Nat
  /-- Fresh 16-byte random nonce drawn for a pack upload, forming its
  non-reusable `.pack` and `.idx` keys (`<id>-<nonce>`). -/
  packNonce : Bytes
  /-- Whether a resolvable target identifier names a stored commit object
  whose canonical CBOR decodes as a `Format.Commit` and whose strict RFC 8032
  Ed25519 signature verifies against its `signerKey`. Consulted only for a
  commit target that `closed` found resolvable in the caller's masked store,
  so callers cannot probe objects outside their readable domains. -/
  commitValid : Digest → Bool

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
  /-- A stored pack index. -/
  | index (stored : Pack.Index)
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

/-- The bytes of a body the gateway composes; `none` for a pack, which is
sent as stored. -/
def Body.bytes : Body → Option Bytes
  | .none => some []
  | .info content => some content
  | .bitmap present => some (Cbor.encode (bitsValue present))
  | .pack _ _ _ => Option.none
  | .index stored => some (Pack.encodeIndex stored)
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

/-- A change the gateway makes to the store. -/
inductive Effect where
  /-- Store a verified pack and the index derived from it under a fresh
  per-upload nonce. -/
  | putPack (domain : Domain) (pack : Digest) (nonce : Bytes) (bytes : Bytes) (index : Pack.Index)
  /-- Remove the young tombstone of a pack that was uploaded again. -/
  | restore (domain : Domain) (pack : Digest) (nonce : Bytes)
  /-- Replace a ref record with one compare-and-swap against `expected`. -/
  | swapRef (domain : Domain) (name : Refs.Name) (expected : Option Refs.Record)
      (new : Refs.Record)
  /-- Write the log entry of an accepted ref write, after the swap
  succeeded. -/
  | appendLog (domain : Domain) (name : Refs.Name) (entry : Records.LogEntry)
  deriving DecidableEq, Repr

/-- One request to the object store. -/
inductive Operation where
  /-- Write the value if the key is absent. -/
  | create (key : Keys.Key) (value : Bytes)
  /-- Write the value if the key holds `expected`; `none` expects the key
  to be absent. -/
  | swap (key : Keys.Key) (expected : Option Bytes) (value : Bytes)
  /-- Remove the key. -/
  | delete (key : Keys.Key)
  deriving DecidableEq, Repr

/-- The key a request names. Its text is `Format.Keys.render`'s. -/
def Operation.key : Operation → Keys.Key
  | .create key _ | .swap key _ _ | .delete key => key

/-- Whether a request is one the gateway may send to a key of that class:
it creates immutable keys, swaps swap keys, and deletes tombstones. -/
def Operation.allowed : Operation → Bool
  | .create key _ => key.keyClass == some .immutable
  | .swap key _ _ => key.keyClass == some .swap
  | .delete key => key.keyClass == some .tombstone

/-- The requests an effect sends, in order. A pack is written before its
index, so an index is never visible without its pack. -/
def Effect.operations : Effect → List Operation
  | .putPack domain pack nonce bytes index =>
    [.create (.pack domain pack nonce) bytes,
      .create (.index domain pack nonce) (Pack.encodeIndex index)]
  | .restore domain pack nonce => [.delete (.tombstone domain pack nonce)]
  | .swapRef domain name expected new =>
    [.swap (.ref domain name) (expected.map RefRecord.encode) (RefRecord.encode new)]
  | .appendLog domain name entry =>
    [.create (entry.key domain name) (Records.encodeLogEntry entry)]

/-- The domain an effect changes. -/
def Effect.domain : Effect → Domain
  | .putPack domain _ _ _ _ | .restore domain _ _ | .swapRef domain _ _ _ | .appendLog domain _ _ =>
    domain

/-- The domain whose content a key belongs to: the domain of its prefix, or
for a tombstone the domain of the pack it marks. -/
def owner : Keys.Key → Option Domain
  | .tombstone domain _ _ => some domain
  | key => key.domain?

/-- The store with one domain replaced. -/
def update (shelves : Domain → Shelf) (domain : Domain) (shelf : Shelf) : Domain → Shelf :=
  fun other => if other = domain then shelf else shelves other

/-- The store after an effect. -/
def apply (shelves : Domain → Shelf) : Effect → Domain → Shelf
  | .putPack domain pack nonce _ index =>
    update shelves domain
      { shelves domain with
        packs := ((pack, nonce), index) :: (shelves domain).packs }
  | .restore domain pack nonce =>
    update shelves domain
      { shelves domain with
        tombstones := (shelves domain).tombstones.filter fun row => row.1 != (pack, nonce) }
  | .swapRef domain name _ new =>
    update shelves domain
      { shelves domain with
        refs := (name, new) :: (shelves domain).refs.filter fun row => row.1 != name }
  | .appendLog domain name entry =>
    update shelves domain
      { shelves domain with logs := (name, entry.record) :: (shelves domain).logs }

/-- What `handle` returns. -/
structure Result where
  /-- The response to send. -/
  response : Response
  /-- The writes to send to the object store, in order. -/
  effects : List Effect
  /-- The replay state afterwards. -/
  replay : Replay

/-! ## Credentials -/

/-- Whether a request with a token and a proof may be acted on: the token is
wire well-formed (`Format.Token.wellFormed`), obeys wire DoS bounds
(`Format.Token.withinLimits`), the proof is fresh and new, and `Authz` allows
what the route requires. `shelves` is the store as the token may see it. -/
def passes (reader : Reader) (shelves : Domain → Shelf) (replay : Replay) (now : Nat)
    (request : Request) (needed : Authz.Request) (token : Authz.Token) (proof : Proof) : Bool :=
  Format.Token.wellFormed token &&
    Format.Token.withinLimits token (Format.Token.encode token).length &&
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

/-- Exact byte length of a pack described by its stored `Pack.Index` (8-byte
header plus all indexed frames). -/
def packSizeOf (index : Pack.Index) : Nat :=
  index.rows.foldl (fun acc row => max acc (row.offset + Pack.frameHeaderSize + row.length))
    Pack.packHeaderSize

/-- Whether a byte range `(off, len)` is non-empty (`0 < len`), free of `u64`
overflow (`off + len < Cbor.limit`), and fully within `packSize`
(`off + len ≤ packSize`), as required for direct gateway `packGet` slicing. -/
def validByteRange (packSize off len : Nat) : Bool :=
  decide (0 < len) && decide (off + len < Cbor.limit) && decide (off + len ≤ packSize)

/-- Whether a `presign` byte range `(off, len)` is satisfiable per RFC 9110
section 14.1.2: non-empty (`0 < len`), bounded by `Pack.limit`, free of `u64`
overflow (`off + len < Cbor.limit`), and starting within the pack
(`off < packSize`). Object-store Range GETs clamp `last-pos` to `packSize - 1`
when `off < packSize` while rejecting `off ≥ packSize` as
`416 Range Not Satisfiable`. -/
def validPresignRange (packSize off len : Nat) : Bool :=
  decide (0 < len) && decide (len ≤ Pack.limit) &&
    decide (off + len < Cbor.limit) && decide (off < packSize)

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
    match membersOf (reader.ask readable (view false shelves) (.index domain pack)),
      (shelves domain).findPack pack with
    | some _, some (_, stored) =>
      match request.range with
      | none => ⟨.ok, .pack domain pack none⟩
      | some (off, len) =>
        if validByteRange (packSizeOf stored) off len then
          ⟨.partialContent, .pack domain pack (some (off, len))⟩
        else ⟨.invalid, .none⟩
    | _, _ => absent
  | .index domain pack =>
    match membersOf (reader.ask readable (view false shelves) (.index domain pack)),
      (shelves domain).findPack pack with
    | some _, some (_, stored) => ⟨.ok, .index stored⟩
    | _, _ => absent
  | .presign domain =>
    match decodeWith rangesOf request.body with
    | none => ⟨.invalid, .none⟩
    | some ranges =>
      if ranges.all (fun r => decide (0 < r.length) && decide (r.length ≤ Pack.limit) &&
          decide (r.offset + r.length < Cbor.limit)) then
        ⟨.ok, .links (ranges.map fun range =>
          (keyOf (reader.ask readable (view false shelves) (.presign domain range.pack))).bind
            fun key =>
              ((shelves key.1).findPack key.2).bind fun pair =>
                if validPresignRange (packSizeOf pair.2) range.offset range.length then
                  some ⟨reader.sign (.pack key.1 key.2 pair.1) (now + presignLifetime),
                    now + presignLifetime⟩
                else none)⟩
      else ⟨.invalid, .none⟩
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

/-- The index of an uploaded pack, when the upload passes verification:
`Format.Pack.indexOf` of the bytes, kept only if `Format.Pack.verify`
accepts the bytes with that index under the identifier of the URL. -/
def verified (config : Config) (pack : Digest) (bytes : Bytes) : Option Pack.Index :=
  (Pack.indexOf Ident.id bytes).filter fun index =>
    match Pack.verify Ident.id config.decompress pack bytes (Pack.encodeIndex index) with
    | .ok _ => true
    | .error _ => false

/-- Whether an upload may remove a tombstone: it will stay younger than
`delay` for at least `skew`. The tombstone's time is `Tombstone.since`, the
later of the time written in it and the key's modification time. -/
def recent (timing : Collect.Timing) (now : Nat) (mark : Records.Tombstone × Nat) : Bool :=
  decide (now + timing.skew < mark.1.since mark.2 + timing.delay)

/-- Handles a pack upload. If a live (un-tombstoned) upload of `pack` already
exists in `domain`, the request is an idempotent `ok`. Otherwise—including when
previous uploads of `pack` are tombstoned—the gateway never deletes tombstones
or reuses `<id>-<old_nonce>`; it uploads a fresh copy under `config.packNonce`
(failing with `pending` only if `(pack, config.packNonce)` itself collides with
a tombstoned upload, or `quota` if the store has insufficient room). -/
def servePackPut (config : Config) (shelves : Domain → Shelf) (_now : Nat) (request : Request)
    (domain : Domain) (pack : Digest) : Response × List Effect :=
  if !config.writable then (⟨.readOnly, .none⟩, [])
  else if config.maxPack < request.body.length then (⟨.tooLarge, .none⟩, [])
  else
    match verified config pack request.body with
    | none => (⟨.invalid, .none⟩, [])
    | some index =>
      match (shelves domain).findLivePack pack with
      | some _ => (⟨.ok, .none⟩, [])
      | none =>
        if (shelves domain).tombstones.lookup (pack, config.packNonce) |>.isSome then
          (⟨.pending, .none⟩, [])
        else if config.room < request.body.length then (⟨.quota, .none⟩, [])
        else (⟨.created, .none⟩, [.putPack domain pack config.packNonce request.body index])

/-- The record a conditional write expects, or `none` when the condition
already fails against the current record: a `create` (`If-None-Match: *`)
against an existing ref, a swap that names another `seq`, or any swap of a
name without a record. -/
def Condition.expected (current : Option Refs.Record) : Condition → Option (Option Refs.Record)
  | .create =>
    match current with
    | none => some none
    | some _ => none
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
    | .commit replaced => config.descends replaced id
    | .deleted => false
  | _, _ => false

/-- The closure condition of a ref write: every object reachable from the
new commit is resolvable in the ref's domain or in `public`, as far as the
caller may read them. A `deleted` target names nothing. -/
def closed (reader : Reader) (readable : List Domain) (shelves : Domain → Shelf) (domain : Domain) :
    Refs.Target → Bool
  | .deleted => true
  | .commit id => acceptedOf (reader.ask readable (view true shelves) (.publish domain id))

/-- The answer to a ref write that lost: the current record when the token
permits `read` of that ref, and `absent` otherwise. A token that may write
a ref may read it (`Authz.Verb.implies_read`), so a writer always learns
what to retry against; the check is made here so that no record is shown
on any other ground. -/
def conflicted (shelves : Domain → Shelf) (now : Nat) (token : Authz.Token) (domain : Domain)
    (name : Refs.Name) (current : Option Refs.Record) : Response :=
  if token.scope.permits now (epochs shelves) ⟨domain, some (refPath name), .read⟩ then
    ⟨.conflict current, .none⟩
  else absent

/-- The log entry of a stored record: the record, and for a commit the
token identifier and time recorded in it. -/
def logEntry (config : Config) (new : Refs.Record) : Records.LogEntry :=
  ⟨new, (commitOf new).map config.stamp⟩

/-- Attempts the compare-and-swap of a ref write that passed every earlier
check, and answers by `Refs.check`. An accepted write is one swap and one
log entry; a write that lost is answered `lost`. -/
def writeRef (config : Config) (current : Option Refs.Record) (domain : Domain)
    (write : Refs.Write) (lost : Response) : Response × List Effect :=
  match Refs.check config.timing.delay current write with
  | .written =>
    (⟨if current.isSome then .ok else .created, .record write.new⟩,
      [.swapRef domain write.name write.expected write.new,
        .appendLog domain write.name (logEntry config write.new)])
  | .conflict => (lost, [])
  | .fenced => (absent, [])
  | .badName => (⟨.invalid, .none⟩, [])
  | .invalid => (⟨.invalid, .none⟩, [])

/-- Whether the target of a ref write is a valid commit object: a deletion
names no object; a commit target must pass `config.commitValid` (its stored
object has kind `.commit`, decodes as canonical CBOR, and verifies under
strict RFC 8032 Ed25519). -/
def validCommitTarget (config : Config) : Refs.Target → Bool
  | .deleted => true
  | .commit id => config.commitValid id

/-- Decides a ref write whose condition and new record were read, against
the current record. In order: the condition, `admin` for a raised epoch, the
closure condition, commit signature/kind validation (only on resolvable
targets), then the compare-and-swap. -/
def decideRefPut (config : Config) (readable : List Domain) (shelves : Domain → Shelf) (now : Nat)
    (token : Authz.Token) (domain : Domain) (name : Refs.Name) (current : Option Refs.Record)
    (condition : Condition) (new : Refs.Record) : Response × List Effect :=
  match Condition.expected current condition with
  | none => (conflicted shelves now token domain name current, [])
  | some expected =>
    if decide (Refs.epochOf current < new.epoch) &&
        !token.scope.permits now (epochs shelves) ⟨domain, some (refPath name), .admin⟩ then
      (absent, [])
    else if !closed config.toReader readable shelves domain new.target then (absent, [])
    else if !validCommitTarget config new.target then (⟨.invalid, .none⟩, [])
    else
      writeRef config current domain
        ⟨name, expected, new, fence token (refPath name), ancestry config current new, now⟩
        (conflicted shelves now token domain name current)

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
  | .packPut domain pack => servePackPut config shelves now request domain pack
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

end Terrane.Wire.Gateway
