import Terrane.Wire
import Terrane.Wire.Body
import Terrane.Wire.Errors
import Terrane.Format.Token
import Terrane.Format.PackIndex
import Terrane.Format.Records
import Terrane.Collect.Catalog
import Terrane.Provenance.Router
import Terrane.Wal.Segment
import Terrane.Wal.Keys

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
3. Every other route needs a token and a proof (`credentials`): the token is
   wire well-formed and within wire DoS limits, the timestamp is fresh and the
   nonce new (`Replay.accepts`), and `Authz.authorize` allows the route's
   `Route.required` under the signature scheme built from this request's own
   envelope. Anything less is answered `absent`, changes nothing, and is not
   recorded.
4. The handler (`serve`) sees the store with every domain the token may not
   read replaced by the empty domain (`masked`). Its answers are therefore a
   function of the readable domains alone (`handle_agree`).
5. The nonce is recorded.

## Unified WAL + L1 Catalog Handlers

* `has` answers `Domains.observe` over live (un-tombstoned) packs.
* `packGet`, `index`, and `presign` answer `Domains.observe` over all stored
  packs: tombstones hide nothing from readers.
* `packPut` derives the index (`Format.Pack.indexOf`), verifies the pack
  (`Format.Pack.verify`), and uploads under a fresh 16-byte per-upload nonce
  (`<id>-<nonce>`), never deleting tombstones or reusing nonces.
* `walAppend` requires `If-None-Match: *` (`Condition.create`), decodes and
  validates the signed `Wal.Segment` against `config.catalogId`, `domain`,
  `writer`, `config.budget`, and `now`, rejects duplicate slots in the caller's
  masked view with `conflict`, and emits a create-if-absent `putWal` effect.
* `catalogGet` delegates directly to `Provenance.authorizedSelect` over the
  domain's authenticated L1 manifest + snapshot + timestamp + L0 WAL overlay
  + endorsements + recalls.
* `catalogScan` delegates directly to `Provenance.authorizedPrefixScan` and
  applies canonical `(after, limit)` keyset pagination.
* `catalogManifest` checks snapshot/timestamp freshness under the caller's
  `FreshnessMode` and returns the active `ManifestSummary`.
* `endorse` verifies the signed `Provenance.Endorsement` and emits a
  `putEndorsement` effect.
* `recall` (admin-only per `Route.required`) validates `Provenance.RecallEntry`
  and emits a permanent `putRecall` effect.
* `readThroughOnMiss` models refreshing a stale domain catalog cache from an
  authoritative backing shelf.

## Theorems

This module holds definitions only. Every theorem about them is in
`Terrane.Wire.Gateway`.
-/

namespace Terrane.Wire.Gateway

open Terrane.Domains (Domain)
open Terrane.Format.Token (Proof Replay Envelope)
open Terrane.Format
open Terrane.Provenance

/-! ## The store as the gateway reads it -/

/-- The unified WAL + L1 Prolly catalog and provenance state of one domain. -/
structure DomainCatalog where
  /-- Active signed L1 catalog manifest, if published. -/
  manifest : Option Multimap.Manifest
  /-- Signed TUF-style Snapshot authenticating the L1 manifest and recall roots. -/
  snapshot : Option Snapshot
  /-- Signed short-lived Timestamp authenticating the Snapshot. -/
  timestamp : Option Timestamp
  /-- Canonical L1 labeled multimap backing `manifest.treeRoot`. -/
  l1 : Multimap.Multimap
  /-- Optional authenticated L1 Hotcache + external shard store committed in
  `manifest.hotcacheHash` for stateless Edge fast-path lookups. -/
  hotcache : Option (Multimap.Hotcache × List (Digest × List Multimap.Record))
  /-- Uncompacted L0 WAL objects grouped by writer ID. -/
  wals : List (Bytes × List Wal.ListedWalObject)
  /-- Positive provenance endorsements. -/
  endorsements : List Endorsement
  /-- Monotone permanent recall set. -/
  recalls : RecallSet
  /-- Whether this cached catalog snapshot is fresh with respect to backing storage. -/
  cacheFresh : Bool
  deriving DecidableEq, Repr

/-- An empty domain catalog. -/
def DomainCatalog.empty : DomainCatalog :=
  ⟨none, none, none, [], none, [], [], ⟨[]⟩, true⟩

/-- Whether a writer's L0 WAL inbox in `catalog` already holds a slot at `seq`. -/
def DomainCatalog.hasWalSlot (catalog : DomainCatalog) (writer : Bytes) (seq : Nat) : Bool :=
  match catalog.wals.lookup writer with
  | none => false
  | some objs => objs.any fun obj => obj.keySeq == seq

/-- Compacted watermark entry `(seq, walHash)` recorded for `writer` in the
active L1 manifest (`Wal.Watermark.empty` when no manifest is published). -/
def DomainCatalog.writerWatermarkEntry (catalog : DomainCatalog) (writer : Bytes) :
    Wal.Watermark :=
  match catalog.manifest with
  | none => Wal.Watermark.empty
  | some m => m.watermarkOf writer

/-- Highest compacted WAL sequence number recorded for `writer` in the active L1
manifest (`0` when no manifest is published or `writer` has no watermark yet). -/
def DomainCatalog.writerWatermark (catalog : DomainCatalog) (writer : Bytes) : Nat :=
  (catalog.writerWatermarkEntry writer).seq

/-- Whether `(writer, seq)` is already occupied — either by an uncompacted L0
WAL slot in `catalog.wals` OR already compacted into `catalog.manifest`
(`seq ≤ writerWatermark writer`). -/
def DomainCatalog.walSlotOccupied (catalog : DomainCatalog) (writer : Bytes) (seq : Nat) : Bool :=
  catalog.hasWalSlot writer seq || decide (seq ≤ catalog.writerWatermark writer)

/-- Finds the listed WAL object with the highest `keySeq` in `objs`. -/
def maxListedWalObj : List Wal.ListedWalObject → Option Wal.ListedWalObject
  | [] => none
  | o :: rest =>
    match maxListedWalObj rest with
    | none => some o
    | some best => if best.keySeq < o.keySeq then some o else some best

/-- Walks contiguous L0 WAL segments from `curSeq` for `steps` slots, verifying
each slot exists uniquely (failing closed on equivocating duplicate-`keySeq`
slots identically to `Wal.scanWriterSlots`), parses cleanly, matches `curSeq`,
and links its `prevWalHash` to the previous slot's `Wal.segmentHash` (returning
`none` on any gap, duplicate slot, corrupt slot, or broken hash chain). -/
private def walkWalChain (objs : List Wal.ListedWalObject) :
    Nat → Nat → Digest → Option (Nat × Digest)
  | 0, nextSeq, prevHash => some (nextSeq, prevHash)
  | steps + 1, curSeq, expectedPrev =>
    match objs.filter fun o => o.keySeq == curSeq with
    | [obj] =>
      match obj.parsed with
      | some ps =>
        if ps.segment.header.seq == curSeq &&
           ps.segment.header.prevWalHash == expectedPrev then
          walkWalChain objs steps (curSeq + 1) (Wal.segmentHash ps.segment)
        else none
      | none => none
    | _ => none

/-- Expected `(nextSeq, expectedPrevWalHash)` for the next contiguous append
by `writer` in `catalog`. When `0 < wm.seq`, first verifies that any listed
object at `keySeq == wm.seq` is unique, parses cleanly, and matches `wm.walHash`
(parity with `Wal.scanWriterSlots`'s watermark equivocation and corruption
checks). Then walks contiguously from `wm.seq + 1` up to `top.keySeq`, returning
`none` on any gap, duplicate slot, unparseable slot, or broken `prevWalHash` link. -/
def DomainCatalog.walNextExpected (catalog : DomainCatalog) (writer : Bytes) :
    Option (Nat × Digest) :=
  let wm := catalog.writerWatermarkEntry writer
  let startHash := if 0 < wm.seq then wm.walHash else Wal.genesisHash
  let objs := (catalog.wals.lookup writer).getD []
  let wmOk : Bool :=
    if 0 < wm.seq then
      match objs.filter fun o => o.keySeq == wm.seq with
      | [] => true
      | [obj] =>
        match obj.parsed with
        | some ps =>
          ps.segment.header.seq == wm.seq && Wal.segmentHash ps.segment == wm.walHash
        | none => false
      | _ => false
    else true
  if !wmOk then none
  else
    match maxListedWalObj objs with
    | some top =>
      if wm.seq < top.keySeq then
        walkWalChain objs (top.keySeq - wm.seq) (wm.seq + 1) startHash
      else
        some (wm.seq + 1, startHash)
    | none =>
      some (wm.seq + 1, startHash)

/-- Canonical constant placeholder `Manifest` carrying ONLY `writer`'s own
compacted watermark `wm` (zero global manifest metadata: constant `catalogId`,
`domain`, `seq`, `prevSeq`, `prevManifestHash`, `treeRoot`, `packDirRoot`,
`recallRoot`, `hotcacheHash`, `compactorEpoch`, and `createdAt`). -/
def DomainCatalog.writerWatermarkManifest (writer : Bytes) (wm : Wal.Watermark) :
    Multimap.Manifest where
  catalogId := []
  domain := .public
  seq := 0
  prevSeq := 0
  prevManifestHash := Wal.genesisHash
  treeRoot := Wal.genesisHash
  packDirRoot := Wal.genesisHash
  watermarks := [(writer, wm)]
  recallRoot := Wal.genesisHash
  hotcacheHash := Wal.genesisHash
  compactorEpoch := 0
  createdAt := 0

/-- Projects `catalog` down to ONLY `writer`'s own WAL inbox (`wals`), own
compacted watermark `(seq, walHash)` (`catalog.writerWatermarkEntry writer`),
and cache-freshness bit (`cacheFresh`, so `readThroughOnMiss` still refreshes
stale cached shelves on `serveWalHead`), hiding every other writer, ALL global
manifest metadata (`seq`, `treeRoot`, `packDirRoot`, `recallRoot`,
`hotcacheHash`, `compactorEpoch`, `createdAt`, etc.), all L1 records,
snapshots, endorsements, and recalls. -/
def DomainCatalog.walWriterProjection (writer : Bytes) (catalog : DomainCatalog) : DomainCatalog where
  manifest :=
    let wm := catalog.writerWatermarkEntry writer
    if wm.seq == 0 then none else some (DomainCatalog.writerWatermarkManifest writer wm)
  snapshot := none
  timestamp := none
  l1 := []
  hotcache := none
  wals := catalog.wals.filter fun p => p.1 == writer
  endorsements := []
  recalls := ⟨[]⟩
  cacheFresh := catalog.cacheFresh

/-- Adds a newly accepted WAL segment to a writer's L0 WAL inbox list. -/
def DomainCatalog.insertWal (catalog : DomainCatalog) (writer : Bytes) (seq : Nat)
    (serverCreatedAt : Nat) (seg : Wal.Segment) : DomainCatalog :=
  let obj : Wal.ListedWalObject := ⟨seq, some ⟨seg, seq, serverCreatedAt⟩⟩
  let existing := (catalog.wals.lookup writer).getD []
  let rest := catalog.wals.filter fun row => row.1 != writer
  { catalog with wals := (writer, obj :: existing) :: rest }

/-- What one domain holds, as the gateway reads it from the bucket. Packs and
tombstones are keyed by `(packId, nonce)` matching the non-reusable object-store
keys `<domain>/packs/<id>-<nonce>.pack` and `gc/trash/<domain>/<id>-<nonce>`. -/
structure Shelf where
  /-- Every pack upload of the domain: its `(packId, nonce)` key and stored index. -/
  packs : List ((Digest × Bytes) × Pack.Index)
  /-- The tombstones of the domain's packs: the `(packId, nonce)` key, the
  tombstone value, and that key's modification time as the store reports it. -/
  tombstones : List ((Digest × Bytes) × Records.Tombstone × Nat)
  /-- Unified WAL + L1 catalog and provenance state for this domain. -/
  catalog : DomainCatalog
  /-- Writer-scoped WAL delta packs: `(writer, packId, nonce)` and stored index. -/
  walPacks : List ((Bytes × Digest × Bytes) × Pack.Index) := []
  /-- Tombstones on writer-scoped WAL delta packs: `(writer, packId, nonce, tombstoneTime)`.
  Filters tombstoned uploads out of `has`, `walPackPut` dedup, and new WAL
  segment references (closing the dedup-vs-GC TOCTOU) while keeping them
  readable via `packGet` / `index` / `presign` until phase-2 deletion. -/
  walTombstones : List (Bytes × Digest × Bytes × Nat) := []
  deriving DecidableEq, Repr

/-- A domain that holds nothing. -/
def Shelf.empty : Shelf := ⟨[], [], DomainCatalog.empty, [], []⟩

/-- Whether a specific `(writer, packId, nonce)` WAL delta pack upload carries
a collector tombstone in `shelf.walTombstones`. -/
def Shelf.walPackTombstoned (shelf : Shelf) (writer : Bytes) (pack : Digest) (nonce : Bytes) :
    Bool :=
  shelf.walTombstones.any fun t => t.1 == writer && t.2.1 == pack && t.2.2.1 == nonce

/-- Finds a live (non-tombstoned) writer-scoped WAL delta pack upload
`(nonce, index)` for `(writer, pack)` in this domain. -/
def Shelf.findLiveWalPack (shelf : Shelf) (writer : Bytes) (pack : Digest) :
    Option (Bytes × Pack.Index) :=
  (shelf.walPacks.find? fun row =>
    row.1.1 == writer && row.1.2.1 == pack &&
      !shelf.walPackTombstoned row.1.1 row.1.2.1 row.1.2.2).map
    fun row => (row.1.2.2, row.2)

/-- Finds an exact live (non-tombstoned) writer-scoped WAL delta pack upload
for `(writer, pack, nonce)` in this domain. -/
def Shelf.findLiveWalPackExact (shelf : Shelf) (writer : Bytes) (pack : Digest) (nonce : Bytes) :
    Option Pack.Index :=
  (shelf.walPacks.find? fun row =>
    row.1.1 == writer && row.1.2.1 == pack && row.1.2.2 == nonce &&
      !shelf.walPackTombstoned row.1.1 row.1.2.1 row.1.2.2).map Prod.snd

/-- Projects a domain shelf down to ONLY `writer`'s own WAL inbox, watermark,
and writer-scoped delta packs/tombstones (zero visibility into main packs,
main tombstones, L1 multimap, or other writers). -/
def Shelf.walWriterProjection (writer : Bytes) (shelf : Shelf) : Shelf where
  packs := []
  tombstones := []
  catalog := shelf.catalog.walWriterProjection writer
  walPacks := shelf.walPacks.filter fun row => row.1.1 == writer
  walTombstones := shelf.walTombstones.filter fun row => row.1 == writer

/-- Whether every stored pack nonce in this domain has the 16-byte length
`Keys.nonceBytes`. -/
def Shelf.noncesValid (shelf : Shelf) : Bool :=
  shelf.packs.all fun row => row.1.2.length == Keys.nonceBytes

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

/-- Every stored L0 WAL delta pack of the domain (live OR tombstoned during
two-phase GC grace) with the objects its index lists, so active readers
continue reading tombstoned WAL delta packs until phase-2 deletion. -/
def Shelf.walMembers (shelf : Shelf) : List (Digest × List Digest) :=
  shelf.walPacks.map fun row => (row.1.2.1, row.2.rows.map (·.id))

/-- Every live (un-tombstoned) L0 WAL delta pack of the domain with the objects
its index lists, so `has` / writer dedup skips tombstoned WAL delta packs while
uncompacted live delta packs remain immediately resolvable before compaction. -/
def Shelf.liveWalMembers (shelf : Shelf) : List (Digest × List Digest) :=
  (shelf.walPacks.filter fun row =>
    !shelf.walPackTombstoned row.1.1 row.1.2.1 row.1.2.2).map fun row =>
    (row.1.2.1, row.2.rows.map (·.id))

/-- Result of locating a readable pack upload in a domain shelf: either a
main-store pack under `<domain>/packs/` or an L0 WAL delta pack under
`<domain>/wal/<writer>/packs/` (live or tombstoned during grace). -/
inductive FoundPack where
  | main (nonce : Bytes) (index : Pack.Index)
  | wal (writer : Bytes) (nonce : Bytes) (index : Pack.Index)
  deriving DecidableEq, Repr

/-- The `Pack.Index` of a located pack upload. -/
def FoundPack.index : FoundPack → Pack.Index
  | .main _ idx => idx
  | .wal _ _ idx => idx

/-- Finds a readable pack upload for `pack`, checking main-store packs first,
then preferring a live (un-tombstoned) L0 WAL delta pack, and falling back to
a tombstoned L0 WAL delta pack during two-phase GC grace (mirroring
`Shelf.findPack`). -/
def Shelf.findReadablePack (shelf : Shelf) (pack : Digest) : Option FoundPack :=
  match shelf.findPack pack with
  | some (nonce, idx) => some (.main nonce idx)
  | none =>
    match shelf.walPacks.find? fun row =>
        row.1.2.1 == pack && !shelf.walPackTombstoned row.1.1 row.1.2.1 row.1.2.2 with
    | some row => some (.wal row.1.1 row.1.2.2 row.2)
    | none =>
      (shelf.walPacks.find? fun row => row.1.2.1 == pack).map
        fun row => .wal row.1.1 row.1.2.2 row.2

/-- Extracts live `Domains.CatalogRoot` entries from the domain's L1 multimap
(filtering out first-class `EntryKind.tombstone` records). -/
def l1CatalogRoots (l1 : Multimap.Multimap) : List Domains.CatalogRoot :=
  l1.filterMap fun row =>
    if row.2.kind == .live then some ⟨row.1.ns, row.1.key, row.2.contentId⟩ else none

/-- Extracts live `Domains.CatalogRoot` entries from parsed L0 WAL segments
(filtering out first-class `EntryKind.tombstone` entries). -/
def walCatalogRoots (wals : List (Bytes × List Wal.ListedWalObject)) : List Domains.CatalogRoot :=
  wals.flatMap fun (_, objs) =>
    objs.flatMap fun obj =>
      match obj.parsed with
      | none => []
      | some ps => ps.segment.entries.filterMap fun e =>
          if e.kind == .live then some ⟨e.ns, e.key, e.contentId⟩ else none

/-- A domain as `Domains` sees it. With `live` set (`has` / writer dedup),
tombstoned main and WAL delta `(packId, nonce)` uploads are excluded; with
`live = false` (readers), EVERY stored main and WAL delta upload remains
readable throughout the two-phase GC grace window! -/
def Shelf.view (shelf : Shelf) (live : Bool) : Domains.Shelf where
  packs := if live then shelf.liveMembers ++ shelf.liveWalMembers
           else shelf.members ++ shelf.walMembers
  manifests := l1CatalogRoots shelf.catalog.l1
  wals := walCatalogRoots shelf.catalog.wals

/-- A store as `Domains` sees it. -/
def view (live : Bool) (shelves : Domain → Shelf) : Domains.Store :=
  fun domain => (shelves domain).view live

/-- The store as one caller may see it: every domain outside `readable` is
the empty domain. -/
def masked (readable : List Domain) (shelves : Domain → Shelf) : Domain → Shelf :=
  fun domain => if domain ∈ readable then shelves domain else Shelf.empty

/-- Route-aware store mask:
* For writer-scoped WAL routes (`.walHead d w`, `.walAppend d w`, and
  `.walPackPut d w _`), exposes full `shelves domain` for domains in `readable`
  (enabling `domain ∪ public` closure validation on `serveWalAppend` without
  leaking any domain the token cannot already read), and for `d ∉ readable`
  exposes ONLY `(d, w)`'s own WAL inbox, compacted watermark, and writer-scoped
  delta packs via `Shelf.walWriterProjection w`.
* For every other route, equals `masked readable shelves`. -/
def maskedForRoute (readable : List Domain) (route : Route) (shelves : Domain → Shelf) :
    Domain → Shelf :=
  match route with
  | .walHead d w | .walAppend d w | .walPackPut d w _ =>
    fun domain =>
      if domain ∈ readable then shelves domain
      else if domain = d then (shelves domain).walWriterProjection w
      else Shelf.empty
  | _ => masked readable shelves

/-- Refreshes a cached domain shelf from an authoritative backing shelf when
`cached.catalog.cacheFresh = false`, setting `cacheFresh := true`. -/
def readThroughOnMiss (cached backing : Shelf) : Shelf :=
  if cached.catalog.cacheFresh then cached
  else
    { backing with catalog := { backing.catalog with cacheFresh := true } }

/-- Manifest sequence number of a domain shelf (`0` when no manifest is published). -/
def Shelf.manifestSeq (shelf : Shelf) : Nat :=
  match shelf.catalog.manifest with
  | none => 0
  | some m => m.seq

/-- The gateway's state: the store, its replay memory, and an optional
authoritative backing store consulted by `readThroughOnMiss` / `.gapDetected`
retries. -/
structure State where
  /-- What each domain holds (cached view). -/
  shelves : Domain → Shelf
  /-- The requests accepted within the freshness window. -/
  replay : Replay
  /-- Optional authoritative backing store for read-through refresh and WAL-gap
  retry (`reloadedAfterGap := true`). -/
  backing : Option (Domain → Shelf) := none

/-! ## Configuration, requests, responses -/

/-- What handling a read needs from outside: store identity, verification
schemes, issuer/snapshot/timestamp keys, the object graph, URL signing, and
provenance routing policy. -/
structure Reader where
  /-- 16-byte store identity from `STORE`, blocking cross-store replay. -/
  catalogId : Bytes
  /-- Cryptographic hash function used by L0/L1 overlay attribution. -/
  hash : Hash
  /-- Whether a signature is valid for a message under an `Authz.Key`. -/
  verify : Authz.Key → Bytes → Authz.Signature → Bool
  /-- Signature verification scheme for WAL segments, manifests, snapshots,
  timestamps, and endorsements. -/
  sigScheme : Format.Commit.Scheme
  /-- The configured issuer keys. -/
  issuers : List Authz.Key
  /-- Authorized Snapshot signing keys. -/
  snapshotKeys : List Bytes
  /-- Authorized Timestamp signing keys. -/
  tsKeys : List Bytes
  /-- The identifiers an object's bytes name. -/
  children : Digest → List Digest
  /-- The bound on a closure walk; more than the height of any object. -/
  fuel : Nat
  /-- A URL the bucket accepts for reading one key until the given time. -/
  sign : Keys.Key → Nat → Bytes
  /-- The store descriptor: the content of the `STORE` key. -/
  info : Bytes
  /-- Pull-time WAL validation resource budget. -/
  budget : Wal.Budget
  /-- Active positive endorsement quorum policies. -/
  policies : List QuorumPolicy
  /-- Per-record reader-local label extractor. -/
  localLabels : Multimap.Record → List (Bytes × Bytes)
  /-- Optional closure digest extractor for endorsement target binding. -/
  closureOf : Multimap.Record → Option Digest
  /-- Default provenance selector used when a request omits an explicit selector. -/
  defaultSelector : Selector
  /-- Optional minimum freshness ceiling enforced on all catalog reads. -/
  minFreshness : Option Nat := none
  /-- Store-wide permanent recalls (including active `.tokenId` caller revocations)
  enforced across all domains before executing any route. -/
  globalRecalls : RecallSet := ⟨[]⟩
  /-- Presigned URL generator for live L0 WAL delta packs under
  `<domain>/wal/<writer>/packs/`. -/
  signWal : Wal.WalKey → Nat → Bytes := fun k _ => Wal.WalKey.render k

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
  /-- Fresh 16-byte random nonce drawn for a pack upload, forming its
  non-reusable `.pack` and `.idx` keys (`<id>-<nonce>`). -/
  packNonce : Bytes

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
  /-- The `If-None-Match` header (only `*` is accepted for create-if-absent WAL appends). -/
  ifNoneMatch : Option Bytes
  /-- The `Range` header: first byte and length. -/
  range : Option (Nat × Nat)
  /-- The body. -/
  body : Bytes
  /-- Optional canonical CBOR `Provenance.Selector` bytes (`selectorLayout`)
  supplied by the caller and bound into `Terrane-Proof` via `Envelope.selectorHash`.
  Empty means "use `reader.defaultSelector`". -/
  selectorBytes : Bytes := []

/-- Parses the request's provenance selector: returns `some reader.defaultSelector`
when `selectorBytes` is empty, otherwise decodes `selectorBytes` strictly via
`decodeSelector` (returning `none` on malformed bytes). -/
def Request.parsedSelector (reader : Reader) (request : Request) : Option Selector :=
  if request.selectorBytes.isEmpty then some reader.defaultSelector
  else decodeSelector request.selectorBytes

/-- The target the possession signature covers: the path, and `?` and the
query when there is one. -/
def Request.target (request : Request) : Bytes :=
  request.path ++ if request.query = [] then [] else 0x3F :: request.query

/-- The envelope the possession signature is checked against, binding method,
target, SHA-256 body hash, proof timestamp/nonce, and any explicit
`selectorBytes` via `Envelope.selectorHash`. -/
def Request.envelope (request : Request) (proof : Proof) : Envelope :=
  Envelope.of request.method.text request.target request.body proof request.selectorBytes

/-- Builds the `Provenance.RouterEnv` for one authenticated request in `domain`. -/
def Reader.routerEnv (reader : Reader) (domain : Domain) (now : Nat)
    (request : Request) (proof : Proof) : RouterEnv where
  catalogId := reader.catalogId
  domain := domain
  sigScheme := reader.sigScheme
  authScheme := Format.Token.scheme reader.verify (request.envelope proof)
  issuers := reader.issuers
  snapshotKeys := reader.snapshotKeys
  tsKeys := reader.tsKeys
  now := now
  minFreshness := reader.minFreshness

/-- The body of a response, before it is written as bytes. -/
inductive Body where
  /-- No body, or the failure body of the outcome. -/
  | none
  /-- The store descriptor (`GET /v1/store`). -/
  | info (bytes : Bytes)
  /-- One bit per identifier of a `has` request. -/
  | bitmap (present : List Bool)
  /-- The bytes of a stored pack, or of one range of it. -/
  | pack (domain : Domain) (id : Digest) (range : Option (Nat × Nat))
  /-- A stored pack index. -/
  | index (stored : Pack.Index)
  /-- One answer per range of a `presign` request. -/
  | links (links : List (Option Link))
  /-- One selected catalog variant (`GET /v1/<domain>/catalog/<ns>/<key>`). -/
  | catalogRow (row : CatalogRow)
  /-- All tier-admitted non-recalled variants (`GET /v1/<domain>/catalog/<ns>/<key>?all=1`). -/
  | catalogVariants (rows : List CatalogVariantRow)
  /-- One page of a catalog prefix scan (`GET /v1/<domain>/catalog/<ns>?...`). -/
  | catalogScan (rows : List CatalogRow) (nextAfter : Option Bytes)
  /-- Summary of the active catalog manifest (`GET /v1/<domain>/catalog/_manifest`). -/
  | manifest (summary : ManifestSummary)
  /-- Server-assigned 16-byte nonce for `PUT /v1/<domain>/wal/<writer>/packs/<id>`. -/
  | walPackPutResponse (nonce : Bytes)
  /-- Expected `(nextSeq, expectedPrevWalHash)` for `GET /v1/<domain>/wal/<writer>`. -/
  | walHead (nextSeq : Nat) (expectedPrevWalHash : Digest)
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
  | .links answers => some (Cbor.encode (linksValue answers))
  | .catalogRow row => some (Cbor.encode (catalogRowValue row))
  | .catalogVariants rows => some (encodeCatalogVariants rows)
  | .catalogScan rows nextAfter => some (Cbor.encode (catalogScanValue rows nextAfter))
  | .manifest summary => some (Cbor.encode (manifestSummaryValue summary))
  | .walPackPutResponse nonce => some (encodeWalPackPutResponse nonce)
  | .walHead nextSeq prevHash => some (encodeWalHead (nextSeq, prevHash))

/-- The bytes of a response body: the failure body of the outcome when it
has one, else the body's own bytes. -/
def Response.bytes (response : Response) : Option Bytes :=
  match response.outcome.body with
  | some failure => some (Cbor.encode failure)
  | Option.none => response.body.bytes

/-! ## Effects and Object-Store Operations -/

/-- A change the gateway makes to the store. Every gateway write is strictly
create-if-absent / append-only. -/
inductive Effect where
  /-- Store a verified pack and the index derived from it under a fresh
  per-upload nonce. -/
  | putPack (domain : Domain) (pack : Digest) (nonce : Bytes) (bytes : Bytes) (index : Pack.Index)
  /-- Append a verified, signed WAL segment with `If-None-Match: *`. -/
  | putWal (domain : Domain) (writer : Bytes) (seq : Nat) (bytes : Bytes) (segment : Wal.Segment)
  /-- Store a verified writer-scoped WAL delta pack and its derived index under
  `<domain>/wal/<writer>/packs/<aa>/<id>-<nonce>.{pack,idx}`. -/
  | putWalPack (domain : Domain) (writer : Bytes) (pack : Digest) (nonce : Bytes)
      (bytes : Bytes) (index : Pack.Index)
  /-- Persist a verified signed provenance endorsement. -/
  | putEndorsement (domain : Domain) (endorsement : Endorsement)
  /-- Persist a domain-scoped permanent recall entry (admin-only). -/
  | putRecall (domain : Domain) (entry : RecallEntry)
  /-- Persist a store-wide global permanent recall entry under
  `provenance/recalls/<id64>.cbor` (admin-only on `.public`). -/
  | putGlobalRecall (entry : RecallEntry)
  deriving DecidableEq, Repr

/-- One request to the object store. Every gateway write is an immutable
create-if-absent operation across main-store keys, WAL keys, or catalog/provenance
keys (`CatalogKey.endorsement` / `CatalogKey.recall`). -/
inductive Operation where
  /-- Create an immutable main-store object key if absent. -/
  | create (key : Keys.Key) (value : Bytes)
  /-- Create an immutable WAL key if absent (`If-None-Match: *`). -/
  | createWal (key : Wal.WalKey) (value : Bytes)
  /-- Create an immutable catalog/provenance object key if absent
  (`CatalogKey.endorsement` or `CatalogKey.recall`). -/
  | createCatalog (key : Keys.CatalogKey) (value : Bytes)
  deriving DecidableEq, Repr

/-- Whether an object-store operation is permitted by key-class policy:
`create` only targets immutable `Keys.Key`s, `createWal` only targets valid
immutable `Wal.WalKey`s, and `createCatalog` only targets valid immutable
`Keys.CatalogKey`s. -/
def Operation.allowed : Operation → Bool
  | .create key _ => key.keyClass == some .immutable
  | .createWal key _ => key.keyClass == some .immutable && key.valid
  | .createCatalog key _ => key.keyClass == .immutable && key.valid

/-- The domain an operation belongs to (`none` for store-wide keys such as
`CatalogKey.globalRecall`). -/
def Operation.domain? : Operation → Option Domain
  | .create key _ => key.domain?
  | .createWal key _ => some key.domain
  | .createCatalog key _ => key.domain?

/-- The requests an effect sends, in order. A pack is written before its
index, so an index is never visible without its pack. -/
def Effect.operations : Effect → List Operation
  | .putPack domain pack nonce bytes index =>
    [.create (.pack domain pack nonce) bytes,
      .create (.index domain pack nonce) (Pack.encodeIndex index)]
  | .putWal domain writer seq bytes _ =>
    [.createWal (.segment domain writer seq) bytes]
  | .putWalPack domain writer pack nonce bytes index =>
    [.createWal (.deltaPack domain writer pack nonce) bytes,
      .createWal (.deltaIndex domain writer pack nonce) (Pack.encodeIndex index)]
  | .putEndorsement domain e =>
    let bytes := encodeEndorsement e
    [.createCatalog (.endorsement domain e.target.contentId ⟨Blake3.hash256 bytes⟩) bytes]
  | .putRecall domain r =>
    let bytes := encodeRecallEntry r
    [.createCatalog (.recall domain ⟨Blake3.hash256 bytes⟩) bytes]
  | .putGlobalRecall r =>
    let bytes := encodeRecallEntry r
    [.createCatalog (.globalRecall ⟨Blake3.hash256 bytes⟩) bytes]

/-- The domain an effect changes (`none` for store-wide `putGlobalRecall`). -/
def Effect.domain? : Effect → Option Domain
  | .putPack domain _ _ _ _ | .putWal domain _ _ _ _ | .putWalPack domain _ _ _ _ _
  | .putEndorsement domain _ | .putRecall domain _ => some domain
  | .putGlobalRecall _ => none

/-- The store with one domain replaced. -/
def update (shelves : Domain → Shelf) (domain : Domain) (shelf : Shelf) : Domain → Shelf :=
  fun other => if other = domain then shelf else shelves other

/-- The store after an effect at time `now`. -/
def apply (now : Nat) (shelves : Domain → Shelf) : Effect → Domain → Shelf
  | .putPack domain pack nonce _ index =>
    update shelves domain
      { shelves domain with
        packs := ((pack, nonce), index) :: (shelves domain).packs }
  | .putWal domain writer seq _ seg =>
    update shelves domain
      { shelves domain with
        catalog := (shelves domain).catalog.insertWal writer seq now seg }
  | .putWalPack domain writer pack nonce _ index =>
    update shelves domain
      { shelves domain with
        walPacks := ((writer, pack, nonce), index) :: (shelves domain).walPacks }
  | .putEndorsement domain e =>
    update shelves domain
      { shelves domain with
        catalog := { (shelves domain).catalog with
          endorsements := e :: (shelves domain).catalog.endorsements } }
  | .putRecall domain r =>
    update shelves domain
      { shelves domain with
        catalog := { (shelves domain).catalog with
          recalls := ⟨r :: (shelves domain).catalog.recalls.entries⟩ } }
  | .putGlobalRecall _ => shelves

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
what the route requires. Note that with `Caveat.epoch` retired, credential
checks depend only on the request, clock, replay memory, and issuer keys —
never on store contents. -/
def passes (reader : Reader) (replay : Replay) (now : Nat)
    (request : Request) (needed : Authz.Request) (token : Authz.Token) (proof : Proof) : Bool :=
  Format.Token.wellFormed token &&
    Format.Token.withinLimits token (Format.Token.encode token).length &&
    replay.accepts now proof.timestamp proof.nonce &&
    Authz.authorize (Format.Token.scheme reader.verify (request.envelope proof)) reader.issuers now
      token needed proof.signature

/-- Authoritative shelf for `domain` in `state`, applying `readThroughOnMiss`
when the cached shelf is stale and `state.backing` is present. -/
def activeShelfFor (state : State) (domain : Domain) : Shelf :=
  match state.backing with
  | none => state.shelves domain
  | some b => readThroughOnMiss (state.shelves domain) (b domain)

/-- Effective active recall set for `domain`: combines `reader.globalRecalls`,
uncompacted `cat.recalls`, and `snap.recalls` when `cat.snapshot = some snap`
passes cryptographic `checkFreshness` authentication under `reader.snapshotKeys`.
An unauthenticated/forged snapshot NEVER injects bogus revocations. -/
def DomainCatalog.activeRecalls (reader : Reader) (domain : Domain) (cat : DomainCatalog) :
    RecallSet :=
  let snapRecalls :=
    match cat.snapshot with
    | some snap =>
      if checkFreshness reader.sigScheme reader.snapshotKeys []
          reader.catalogId domain .monotonic 0 0 snap none then
        snap.recalls.entries
      else []
    | none => []
  ⟨reader.globalRecalls.entries ++ cat.recalls.entries ++ snapRecalls⟩

/-- The token and proof of a request that may be acted on, or `none` when
the request is refused (including when the presenting caller's token ID is
actively revoked in `globalRecalls`, `catalog.recalls`, or an authenticated
`snap.recalls` for the target domain). -/
def credentials (reader : Reader) (state : State) (now : Nat) (request : Request) (route : Route) :
    Option (Authz.Token × Proof) :=
  match route.required, request.token, request.proof with
  | some needed, some token, some proof =>
    let authScheme := Format.Token.scheme reader.verify (request.envelope proof)
    let tokId := token.id reader.hash authScheme
    let activeRecalls := (activeShelfFor state needed.domain).catalog.activeRecalls reader needed.domain
    if passes reader state.replay now request needed token proof &&
       !activeRecalls.isTokenRevoked tokId then
      some (token, proof)
    else none
  | _, _, _ => none

/-! ## Read Handlers -/

/-- The answer `Domains.observe` gives a caller with these readable domains. -/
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
section 14.1.2. -/
def validPresignRange (packSize off len : Nat) : Bool :=
  decide (0 < len) && decide (len ≤ Pack.limit) &&
    decide (off + len < Cbor.limit) && decide (off < packSize)

/-- Converts a selected `Provenance.Variant` at `key` into a wire `CatalogRow`. -/
def variantToRow (key : Bytes) (v : Variant) : CatalogRow :=
  ⟨key, v.contentId, v.variantId, v.metadata⟩

/-- Converts a `Provenance.Variant` into a full `CatalogVariantRow` for
multi-variant `GET /v1/<domain>/catalog/<ns>/<key>?all=1`. -/
def variantToVariantRow (v : Variant) : CatalogVariantRow :=
  ⟨v.variantId, v.contentId, v.kind, v.attestedAt, v.metadata, v.labels⟩

/-- Uncompacted domain and global recalls that must take effect immediately on
every catalog read (even when `terrane-compact` has not yet emitted a new
snapshot). -/
def uncompactedRecalls (reader : Reader) (cat : DomainCatalog) : RecallSet :=
  ⟨reader.globalRecalls.entries ++ cat.recalls.entries⟩

/-- Evaluates `Provenance.authorizedSelect` against one domain shelf with
explicit `reloadedAfterGap` and parsed selector `sel`, enforcing both compacted
`snap.recalls` and uncompacted `reader.globalRecalls` / `cat.recalls`. -/
def selectOnShelf (reader : Reader) (shelf : Shelf) (now : Nat)
    (token : Authz.Token) (proof : Proof) (request : Request) (sel : Selector)
    (domain : Domain) (ns key : Bytes) (reloadedAfterGap : Bool) : Option Variant :=
  let cat := shelf.catalog
  match cat.manifest, cat.snapshot with
  | some manifest, some snap =>
    let env := reader.routerEnv domain now request proof
    authorizedSelect reader.hash env token proof.signature manifest cat.l1
      reader.budget cat.wals snap cat.timestamp reader.policies reader.localLabels
      cat.endorsements reader.closureOf sel ns key reloadedAfterGap
      (uncompactedRecalls reader cat)
  | _, _ => none

/-- Evaluates `Provenance.authorizedSelectAll` against one domain shelf with
explicit `reloadedAfterGap` and parsed selector `sel`, enforcing both compacted
`snap.recalls` and uncompacted `reader.globalRecalls` / `cat.recalls`. -/
def selectAllOnShelf (reader : Reader) (shelf : Shelf) (now : Nat)
    (token : Authz.Token) (proof : Proof) (request : Request) (sel : Selector)
    (domain : Domain) (ns key : Bytes) (reloadedAfterGap : Bool) : Option (List Variant) :=
  let cat := shelf.catalog
  match cat.manifest, cat.snapshot with
  | some manifest, some snap =>
    let env := reader.routerEnv domain now request proof
    authorizedSelectAll reader.hash env token proof.signature manifest cat.l1
      reader.budget cat.wals snap cat.timestamp reader.policies reader.localLabels
      cat.endorsements reader.closureOf sel ns key reloadedAfterGap
      (uncompactedRecalls reader cat)
  | _, _ => none

/-- Whether `shelf`'s L0 WAL overlay detects a genuine `.gapDetected` against
its manifest watermarks (requiring a single L1 manifest reload from `backing`
before `reloadedAfterGap := true` may quarantine a persistently gapped writer). -/
def shelfHasWalGap (reader : Reader) (shelf : Shelf) (now : Nat)
    (proof : Proof) (request : Request) (domain : Domain) : Bool :=
  match shelf.catalog.manifest with
  | none => false
  | some manifest =>
    let env := reader.routerEnv domain now request proof
    (collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
      reader.budget env.catalogId env.domain manifest shelf.catalog.wals false).isNone &&
      writersDistinct shelf.catalog.wals

/-- Handles a `GET /v1/<domain>/catalog/<ns>/<key>[?all=1]` lookup via
`Provenance.authorizedSelect` (default single winner) or
`Provenance.authorizedSelectAll` (`allVariants = true`, returning all
tier-admitted non-recalled variants for multi-head branches, earliest-wins tags,
and job cursors), rejecting malformed `selectorBytes` with `400 invalid`,
wiring `readThroughOnMiss` when the cached shelf is stale (`!cacheFresh`), and
retrying once against `backing` with `reloadedAfterGap := true` whenever
`backing = some b` and the resolved shelf `shelf₁` detects a WAL `.gapDetected`
(so both fresh cached shelves and freshly read-through backing shelves
quarantine a persistently gapped writer instead of failing closed with 404). -/
def serveCatalogGet (reader : Reader) (shelves : Domain → Shelf)
    (backing : Option (Domain → Shelf)) (now : Nat)
    (token : Authz.Token) (proof : Proof) (request : Request)
    (domain : Domain) (ns key : Bytes) (allVariants : Bool := false) : Response :=
  match request.parsedSelector reader with
  | none => ⟨.invalid, .none⟩
  | some sel =>
    let cached := shelves domain
    let shelf₁ := match backing with
      | none => cached
      | some b => readThroughOnMiss cached (b domain)
    if allVariants then
      match selectAllOnShelf reader shelf₁ now token proof request sel domain ns key false with
      | some vs => ⟨.ok, .catalogVariants (vs.map variantToVariantRow)⟩
      | none =>
        if shelfHasWalGap reader shelf₁ now proof request domain then
          match backing with
          | none => absent
          | some b =>
            let refreshed := { b domain with catalog := { (b domain).catalog with cacheFresh := true } }
            match selectAllOnShelf reader refreshed now token proof request sel domain ns key true with
            | some vs => ⟨.ok, .catalogVariants (vs.map variantToVariantRow)⟩
            | none => absent
        else absent
    else
      match selectOnShelf reader shelf₁ now token proof request sel domain ns key false with
      | some v => ⟨.ok, .catalogRow (variantToRow key v)⟩
      | none =>
        if shelfHasWalGap reader shelf₁ now proof request domain then
          match backing with
          | none => absent
          | some b =>
            let refreshed := { b domain with catalog := { (b domain).catalog with cacheFresh := true } }
            match selectOnShelf reader refreshed now token proof request sel domain ns key true with
            | some v => ⟨.ok, .catalogRow (variantToRow key v)⟩
            | none => absent
        else absent

/-- Evaluates `Provenance.authorizedPrefixScan` against one domain shelf with
explicit `reloadedAfterGap` and parsed selector `sel`, enforcing both compacted
`snap.recalls` and uncompacted `reader.globalRecalls` / `cat.recalls`. -/
def scanOnShelf (reader : Reader) (shelf : Shelf) (now : Nat)
    (token : Authz.Token) (proof : Proof) (request : Request) (sel : Selector)
    (domain : Domain) (ns pre : Bytes) (reloadedAfterGap : Bool) : Option (List (Bytes × Variant)) :=
  let cat := shelf.catalog
  match cat.manifest, cat.snapshot with
  | some manifest, some snap =>
    let env := reader.routerEnv domain now request proof
    authorizedPrefixScan reader.hash env token proof.signature manifest cat.l1
      reader.budget cat.wals snap cat.timestamp reader.policies reader.localLabels
      cat.endorsements reader.closureOf sel ns pre reloadedAfterGap
      (uncompactedRecalls reader cat)
  | _, _ => none

/-- Applies keyset pagination `(after, limit)` to sorted prefix-scan results. -/
def paginateScan (pairs : List (Bytes × Variant)) (limit : Nat) (after : Option Bytes) : Response :=
  let filtered :=
    match after with
    | none => pairs
    | some cursor => pairs.filter fun p => decide (cursor < p.1)
  let page := filtered.take limit
  let nextAfter :=
    if filtered.length > limit then page.getLast?.map Prod.fst else none
  ⟨.ok, .catalogScan (page.map fun (k, v) => variantToRow k v) nextAfter⟩

/-- Handles a `GET /v1/<domain>/catalog/<ns>?prefix=...&n=...[&after=...]` scan
via `Provenance.authorizedPrefixScan` with deterministic keyset pagination,
`readThroughOnMiss` refresh, and `.gapDetected` retry (`reloadedAfterGap := true`)
whenever `backing = some b` and the resolved shelf `shelf₁` detects a WAL gap. -/
def serveCatalogScan (reader : Reader) (shelves : Domain → Shelf)
    (backing : Option (Domain → Shelf)) (now : Nat)
    (token : Authz.Token) (proof : Proof) (request : Request)
    (domain : Domain) (ns pre : Bytes) (limit : Nat) (after : Option Bytes) : Response :=
  match request.parsedSelector reader with
  | none => ⟨.invalid, .none⟩
  | some sel =>
    let cached := shelves domain
    let shelf₁ := match backing with
      | none => cached
      | some b => readThroughOnMiss cached (b domain)
    match scanOnShelf reader shelf₁ now token proof request sel domain ns pre false with
    | some pairs => paginateScan pairs limit after
    | none =>
      if shelfHasWalGap reader shelf₁ now proof request domain then
        match backing with
        | none => absent
        | some b =>
          let refreshed := { b domain with catalog := { (b domain).catalog with cacheFresh := true } }
          match scanOnShelf reader refreshed now token proof request sel domain ns pre true with
          | some pairs => paginateScan pairs limit after
          | none => absent
      else absent

/-- Returns `some t.issuedAt` ONLY when `ts = some t` passes full signature,
key, catalogId, domain, snapshot-binding, and expiry verification; otherwise
`none` (so an unverified/stale timestamp under `.monotonic` is never echoed). -/
def verifiedTimestampNow (reader : Reader) (domain : Domain) (now : Nat)
    (snap : Snapshot) : Option Timestamp → Option Nat
  | none => none
  | some t =>
    if t.wellFormed &&
       decide (t.catalogId = reader.catalogId) &&
       decide (t.domain = domain) &&
       decide (t.signer ∈ reader.tsKeys) &&
       (t.snapshotSeq == snap.manifestSeq) &&
       (t.snapshotHash == snap.digest) &&
       decide (t.issuedAt ≤ now) &&
       decide (now ≤ t.expiresAt) &&
       reader.sigScheme.verify t.signer t.preimage t.signature then
      some t.issuedAt
    else none

/-- Handles `GET /v1/<domain>/catalog/_manifest`, refreshing from `backing` via
`readThroughOnMiss` when the cached shelf is stale, and verifying
snapshot/timestamp freshness and manifest-snapshot binding before returning
`ManifestSummary` with `m.hotcacheHash` and verified `timestampNow`. -/
def serveCatalogManifest (reader : Reader) (shelves : Domain → Shelf)
    (backing : Option (Domain → Shelf)) (now : Nat)
    (request : Request) (domain : Domain) : Response :=
  match request.parsedSelector reader with
  | none => ⟨.invalid, .none⟩
  | some sel =>
    let shelf := match backing with
      | none => shelves domain
      | some b => readThroughOnMiss (shelves domain) (b domain)
    let cat := shelf.catalog
    match cat.manifest, cat.snapshot with
    | some m, some snap =>
      if freshnessPolicyAllowed reader.minFreshness sel.freshness &&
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
        ⟨.ok, .manifest ⟨m.compactorEpoch, m.seq, m.hotcacheHash, snap.manifestSeq,
          verifiedTimestampNow reader domain now snap cat.timestamp⟩⟩
      else absent
    | _, _ => absent

/-- Signs a presigned bucket URL for a located main or live L0 WAL pack. -/
def Reader.signFoundPack (reader : Reader) (domain : Domain) (pack : Digest)
    (found : FoundPack) (expires : Nat) : Bytes :=
  match found with
  | .main nonce _ => reader.sign (.pack domain pack nonce) expires
  | .wal writer nonce _ => reader.signWal (.deltaPack domain writer pack nonce) expires

/-- Handles `GET /v1/<domain>/wal/<writer>`: verifies `(writer_id, writer)` in
`token.root.claims`, refreshes stale cached shelves via `readThroughOnMiss`
when `backing` is configured, and returns `(nextSeq, expectedPrevWalHash)` from
`DomainCatalog.walNextExpected writer` (via `walWriterProjection`, leaking ZERO
global manifest state or other writers' WALs!), or `412 conflict` when the
writer's WAL chain is gapped or corrupt. -/
def serveWalHead (shelves : Domain → Shelf) (backing : Option (Domain → Shelf))
    (token : Authz.Token) (domain : Domain) (writer : Bytes) : Response :=
  if !decide ((Authz.writerIdClaimKey, writer) ∈ token.root.claims) then
    ⟨.invalid, .none⟩
  else
    let shelf := match backing with
      | none => shelves domain
      | some b => readThroughOnMiss (shelves domain) (b domain)
    match shelf.catalog.walNextExpected writer with
    | some (nextSeq, prevHash) => ⟨.ok, .walHead nextSeq prevHash⟩
    | none => ⟨.conflict, .none⟩

/-- Handles a route that only reads. `shelves` is the store as the token
may see it (with optional masked `backing` for read-through catalog refreshes). -/
def serveRead (reader : Reader) (readable : List Domain) (shelves : Domain → Shelf)
    (backing : Option (Domain → Shelf)) (now : Nat)
    (token : Authz.Token) (proof : Proof) (request : Request) : Route → Response
  | .store => ⟨.ok, .info reader.info⟩
  | .has domain =>
    match decodeWith idsOf request.body with
    | none => ⟨.invalid, .none⟩
    | some ids =>
      ⟨.ok, .bitmap (presentOf (reader.ask readable (view true shelves) (.has domain ids)))⟩
  | .packGet domain pack =>
    match membersOf (reader.ask readable (view false shelves) (.index domain pack)),
      (shelves domain).findReadablePack pack with
    | some _, some found =>
      match request.range with
      | none => ⟨.ok, .pack domain pack none⟩
      | some (off, len) =>
        if validByteRange (packSizeOf found.index) off len then
          ⟨.partialContent, .pack domain pack (some (off, len))⟩
        else ⟨.invalid, .none⟩
    | _, _ => absent
  | .index domain pack =>
    match membersOf (reader.ask readable (view false shelves) (.index domain pack)),
      (shelves domain).findReadablePack pack with
    | some _, some found => ⟨.ok, .index found.index⟩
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
              ((shelves key.1).findReadablePack key.2).bind fun found =>
                if validPresignRange (packSizeOf found.index) range.offset range.length then
                  some ⟨reader.signFoundPack key.1 key.2 found (now + presignLifetime),
                    now + presignLifetime⟩
                else none)⟩
      else ⟨.invalid, .none⟩
  | .walHead domain writer =>
    serveWalHead shelves backing token domain writer
  | .catalogGet domain ns key allVariants =>
    serveCatalogGet reader shelves backing now token proof request domain ns key allVariants
  | .catalogScan domain ns pre limit after =>
    serveCatalogScan reader shelves backing now token proof request domain ns pre limit after
  | .catalogManifest domain =>
    serveCatalogManifest reader shelves backing now request domain
  | .packPut _ _ | .walAppend _ _ | .walPackPut _ _ _ | .endorse _ | .recall _ | .globalRecall =>
    absent

/-! ## Write Handlers -/

/-- The index of an uploaded pack, when the upload passes verification. -/
def verified (config : Config) (pack : Digest) (bytes : Bytes) : Option Pack.Index :=
  (Pack.indexOf Ident.id bytes).filter fun index =>
    match Pack.verify Ident.id config.decompress pack bytes (Pack.encodeIndex index) with
    | .ok _ => true
    | .error _ => false

/-- Handles a pack upload under a fresh 16-byte per-upload nonce. -/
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

/-- Checks WAL append chain continuity (`walNextExpected`), live non-tombstoned
`deltaPacks` presence, and `domain ∪ public` closure resolution (when
`config.closureOf` returns `some`). -/
def walAppendChecksOk (config : Config) (shelves : Domain → Shelf) (now : Nat)
    (_token : Authz.Token) (proof : Proof) (request : Request)
    (domain : Domain) (writer : Bytes) (seg : Wal.Segment) : Bool :=
  let authScheme := Format.Token.scheme config.verify (request.envelope proof)
  let chainOk : Bool :=
    match (shelves domain).catalog.walNextExpected writer with
    | some (expSeq, expPrev) =>
      seg.header.seq == expSeq && seg.header.prevWalHash == expPrev
    | none => false
  let deltaPacksOk : Bool :=
    seg.header.deltaPacks.all fun (dpId, dpNonce) =>
      ((shelves domain).findLiveWalPackExact writer dpId dpNonce).isSome
  let closureOk : Bool :=
    (Wal.attributeSegment ⟨seg, seg.header.seq, now⟩).all fun ae =>
      if ae.entry.kind == .live then
        let r := Multimap.recordOfAttributed config.hash authScheme ae
        match config.closureOf r with
        | none => true
        | some root =>
          config.ask [domain, .public] (view true shelves) (.publish domain root) ==
            .accepted true
      else true
  chainOk && deltaPacksOk && closureOk

/-- Handles `POST /v1/<domain>/wal/<writer>` with mandatory `If-None-Match: *`
(`Condition.create`), strict caller-token binding (`seg.header.token == token`),
full `Wal.decodeSegment` + `Wal.validateSegment` verification (including
per-entry namespace/ref authorization), duplicate/compacted-slot `412 conflict`
detection, contiguous `(seq, prevWalHash)` chain verification against the
writer's known slot/watermark, live (non-tombstoned) `deltaPacks` verification,
and `domain ∪ public` closure resolution when `config.closureOf` returns `some`. -/
def serveWalAppend (config : Config) (shelves : Domain → Shelf) (now : Nat)
    (token : Authz.Token) (proof : Proof) (request : Request)
    (domain : Domain) (writer : Bytes) : Response × List Effect :=
  if !config.writable then (⟨.readOnly, .none⟩, [])
  else if Condition.parse request.ifNoneMatch != some .create then
    (⟨.preconditionRequired, .none⟩, [])
  else
    match Wal.decodeSegment request.body config.budget with
    | none => (⟨.invalid, .none⟩, [])
    | some seg =>
      let authScheme := Format.Token.scheme config.verify (request.envelope proof)
      if seg.header.domain == domain &&
         seg.header.writerId == writer &&
         seg.header.token == token &&
         seg.header.signer == token.holder &&
         Wal.validateSegment config.sigScheme authScheme config.issuers config.budget
           config.catalogId domain ⟨seg, seg.header.seq, now⟩ then
        if (shelves domain).catalog.walSlotOccupied writer seg.header.seq then
          (⟨.conflict, .none⟩, [])
        else if !walAppendChecksOk config shelves now token proof request domain writer seg then
          (⟨.invalid, .none⟩, [])
        else if config.room < request.body.length then
          (⟨.quota, .none⟩, [])
        else
          (⟨.created, .none⟩, [.putWal domain writer seg.header.seq request.body seg])
      else (⟨.invalid, .none⟩, [])

/-- Handles `PUT /v1/<domain>/wal/<writer>/packs/<id>`: verifies that `token`
binds `(Authz.writerIdClaimKey, writer)` in its root claims (matching
`Wal.validateSegment` so a broad ref-scoped token cannot write into another
writer's delta-pack prefix), verifies the delta pack via `Format.Pack.verify`,
guards against `walTombstones` dedup-vs-GC TOCTOU (returning `.pending` on
nonce collision with a tombstoned upload), and writes `WalKey.deltaPack` +
`WalKey.deltaIndex` under `<domain>/wal/<writer>/packs/`. -/
def serveWalPackPut (config : Config) (shelves : Domain → Shelf) (_now : Nat)
    (token : Authz.Token) (request : Request) (domain : Domain) (writer : Bytes) (pack : Digest) :
    Response × List Effect :=
  if !config.writable then (⟨.readOnly, .none⟩, [])
  else if !decide ((Authz.writerIdClaimKey, writer) ∈ token.root.claims) then
    (⟨.invalid, .none⟩, [])
  else if config.maxPack < request.body.length then (⟨.tooLarge, .none⟩, [])
  else
    match verified config pack request.body with
    | none => (⟨.invalid, .none⟩, [])
    | some index =>
      match (shelves domain).findLiveWalPack writer pack with
      | some existing => (⟨.ok, .walPackPutResponse existing.1⟩, [])
      | none =>
        if (shelves domain).walPackTombstoned writer pack config.packNonce then
          (⟨.pending, .none⟩, [])
        else if config.room < request.body.length then (⟨.quota, .none⟩, [])
        else
          (⟨.created, .walPackPutResponse config.packNonce⟩,
            [.putWalPack domain writer pack config.packNonce request.body index])

/-- Handles `POST /v1/<domain>/provenance/endorse`, enforcing `catalogId`,
`domain`, matching `(labelKey, labelValue)` + authorized-endorser membership in
`config.policies`, liveness, and cryptographic signature verification. -/
def serveEndorse (config : Config) (now : Nat) (request : Request) (domain : Domain) :
    Response × List Effect :=
  if !config.writable then (⟨.readOnly, .none⟩, [])
  else if config.room < request.body.length then (⟨.quota, .none⟩, [])
  else
    match decodeEndorsement request.body with
    | none => (⟨.invalid, .none⟩, [])
    | some e =>
      if e.wellFormed && e.liveAt now &&
         e.target.catalogId == config.catalogId &&
         e.target.domain == domain &&
         (config.policies.any fun p =>
           p.labelKey == e.labelKey && p.labelValue == e.labelValue &&
           p.authorizedEndorsers.contains e.endorser) &&
         config.sigScheme.verify e.endorser (endorsementPreimage e) e.signature then
        (⟨.created, .none⟩, [.putEndorsement domain e])
      else (⟨.invalid, .none⟩, [])

/-- Handles `POST /v1/<domain>/provenance/recall` (admin-only via HTTP
`Terrane-Proof` per `Route.required`), decoding canonical CBOR
`recallRequestLayout` (`[RecallEntry, [] | [Authz.RootBlock]]`, covered by
`Envelope.bodyHash`), enforcing structural well-formedness, symmetric clock
skew (`now ≤ r.recalledAt + Wal.maxAttestSkew` and
`r.recalledAt ≤ now + Wal.maxAttestSkew`), and cryptographic root-block expiry
coverage (`Provenance.tokenRecallCoversRootBool`) for `.tokenId` recalls. -/
def serveRecall (config : Config) (now : Nat) (proof : Proof) (request : Request) (domain : Domain) :
    Response × List Effect :=
  if !config.writable then (⟨.readOnly, .none⟩, [])
  else if config.room < request.body.length then (⟨.quota, .none⟩, [])
  else
    match decodeRecallRequest request.body with
    | none => (⟨.invalid, .none⟩, [])
    | some (r, root?) =>
      let rootOk := match r.target with
        | .tokenId _ _ =>
          match root? with
          | none => false
          | some root =>
            let authScheme := Format.Token.scheme config.verify (request.envelope proof)
            tokenRecallCoversRootBool config.hash authScheme root r
        | _ => true
      if r.wellFormed &&
         decide (now ≤ r.recalledAt + Wal.maxAttestSkew) &&
         decide (r.recalledAt ≤ now + Wal.maxAttestSkew) &&
         rootOk then
        (⟨.created, .none⟩, [.putRecall domain r])
      else (⟨.invalid, .none⟩, [])

/-- Handles `POST /v1/provenance/recall` (admin-only on `.public` via HTTP
`Terrane-Proof` per `Route.required`), enforcing the exact same canonical CBOR
`recallRequestLayout`, symmetric clock skew, and `.tokenId` root-block expiry
verification as `serveRecall`, and emitting `.putGlobalRecall r` (persisting
`CatalogKey.globalRecall` under `provenance/recalls/<id64>.cbor`). -/
def serveGlobalRecall (config : Config) (now : Nat) (proof : Proof) (request : Request) :
    Response × List Effect :=
  if !config.writable then (⟨.readOnly, .none⟩, [])
  else if config.room < request.body.length then (⟨.quota, .none⟩, [])
  else
    match decodeRecallRequest request.body with
    | none => (⟨.invalid, .none⟩, [])
    | some (r, root?) =>
      let rootOk := match r.target with
        | .tokenId _ _ =>
          match root? with
          | none => false
          | some root =>
            let authScheme := Format.Token.scheme config.verify (request.envelope proof)
            tokenRecallCoversRootBool config.hash authScheme root r
        | _ => true
      if r.wellFormed &&
         decide (now ≤ r.recalledAt + Wal.maxAttestSkew) &&
         decide (r.recalledAt ≤ now + Wal.maxAttestSkew) &&
         rootOk then
        (⟨.created, .none⟩, [.putGlobalRecall r])
      else (⟨.invalid, .none⟩, [])

/-- Resolves cached domain shelves against an optional authoritative backing store
via `readThroughOnMiss`, so write handlers (`servePackPut`, `serveWalAppend`,
`serveWalPackPut`) never validate dedup, watermarks, delta packs, or closure
checks against stale cached shelves (`cacheFresh = false`) when `backing` is
configured. -/
def resolveShelves (shelves : Domain → Shelf) (backing : Option (Domain → Shelf)) :
    Domain → Shelf :=
  match backing with
  | none => shelves
  | some b => fun d => readThroughOnMiss (shelves d) (b d)

/-- Handles an accepted request. -/
def serve (config : Config) (readable : List Domain) (shelves : Domain → Shelf)
    (backing : Option (Domain → Shelf)) (now : Nat)
    (token : Authz.Token) (proof : Proof) (request : Request) (route : Route) :
    Response × List Effect :=
  let writeShelves := resolveShelves shelves backing
  match route with
  | .packPut domain pack => servePackPut config writeShelves now request domain pack
  | .walAppend domain writer => serveWalAppend config writeShelves now token proof request domain writer
  | .walPackPut domain writer pack => serveWalPackPut config writeShelves now token request domain writer pack
  | .endorse domain => serveEndorse config now request domain
  | .recall domain => serveRecall config now proof request domain
  | .globalRecall => serveGlobalRecall config now proof request
  | route => (serveRead config.toReader readable shelves backing now token proof request route, [])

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
        let visible := maskedForRoute token.readable route state.shelves
        let visibleBacking := state.backing.map (maskedForRoute token.readable route)
        let served :=
          serve config token.readable visible visibleBacking now token proof request route
        ⟨served.1, served.2, state.replay.record now proof.timestamp proof.nonce⟩

end Terrane.Wire.Gateway
