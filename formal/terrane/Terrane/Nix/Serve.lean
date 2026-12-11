import Terrane.Authz
import Terrane.Format.Manifest
import Terrane.Nix.Catalog

/-!
# Serving the Nix binary cache over the unified WAL/L1 catalog

`terraned` answers the binary-cache HTTP protocol of stock Nix clients directly
over `Terrane.Nix.Catalog` and `Wal.MicroBatch` (zero mutable legacy tree path).

## Requests

```text
GET|HEAD /nix-cache-info           StoreDir, WantMassQuery: 1, Priority
GET|HEAD /<hash>.narinfo           the served narinfo (Narinfo.serve)
GET|HEAD /nar/<narhash>.nar        the archive, uncompressed (verified against NarHash)
PUT      /nar/<hash>.nar           upload an uncompressed archive
PUT      /nar/<hash>.nar.zst       upload a zstd-compressed archive
PUT      /nar/<hash>.nar.xz        upload an xz-compressed archive
PUT      /<hash>.narinfo           upload a narinfo, or add signatures via WAL
DELETE   /<hash>.narinfo           tombstone a store path binding (superseding WAL entry)
```

## Unified WAL / L1 semantics

* **Reads (`GET` / `HEAD`)** resolve through live (non-recalled) `Nix.Catalog`
  entries (L1 fast path + content-store read-through on miss). `GET /nar/<narhash>.nar`
  verifies the stored NAR against both `NarHash` (SHA-256) and `narContentId` (BLAKE3).
* **Uploads (`PUT`)** arrive as `(nar, narinfo)` in either order with bounded
  gateway-local staging (`maxStagedPerKey`, `maxStagedInfos`, `maxStagedNars`,
  and `stagingLimit` expiry via `tick`). When a valid pair completes, the gateway
  checks `isEntryRecalled` upfront (failing closed with HTTP 410 `.recalled` on
  permanently recalled bindings) and emits a canonical `Wal.WalEntry`
  (`ns = "nix"`, `key = storePath.hash`, `contentId = narContentId nar`,
  `metadata = mkNixWalMeta ...`) into its `Wal.MicroBatch`.
* **Signature additions (`PUT /<hash>.narinfo` on an existing path)** matching
  the stored `Narinfo.fingerprint` emit a new `Wal.WalEntry` reusing the existing
  `narContentId` — zero pack upload!
* **Deletions (`DELETE /<hash>.narinfo`)** emit a first-class
  `EntryKind.tombstone` WAL entry (`deleted := true`) into `st.batch` and remove
  the binding from `st.catalog` without polluting permanent `st.recalls`
  (`delete_emits_tombstone`), leaving other store paths that share the same NAR
  archive intact, permitting subsequent clean re-uploads, and ensuring
  `Nix.Catalog` honors deletes automatically via `Provenance.select`.

## Theorems

* `target_path`, `path_of_target`, `verb_route`, `route_target`
* `putNar_staged`, `refused_unchanged`, `putNarinfo_rejects_invalid_signature`
* `putNarinfo_addSignature_reuses_contentId`, `delete_emits_tombstone`,
  `commitPut_rejects_recalled`
* `upload_either_order`
* `staged_per_key_bounded`, `staged_global_bounded`, `tick_recent`
-/

namespace Terrane.Nix.Serve

open Terrane.Ident (ascii)
open Terrane.Nix
open Terrane.Nix.Catalog

/-! ## HTTP methods, compression, targets, and routing -/

/-- An HTTP method the Nix binary cache answers. -/
inductive Method where
  /-- `GET`. -/
  | get
  /-- `HEAD`. -/
  | head
  /-- `PUT`. -/
  | put
  /-- `DELETE`. -/
  | delete
  deriving DecidableEq, Repr

/-- Supported NAR upload compressions. The cache serves uncompressed `.nar`
archives and accepts `.nar`, `.nar.zst`, and `.nar.xz` uploads. -/
inductive Compression where
  /-- Uncompressed `.nar`. -/
  | none
  /-- Zstandard-compressed `.nar.zst`. -/
  | zstd
  /-- XZ-compressed `.nar.xz`. -/
  | xz
  deriving DecidableEq, Repr

/-- The filename suffix of a compression format. -/
def Compression.suffix : Compression → Bytes
  | .none => ascii ".nar"
  | .zstd => ascii ".nar.zst"
  | .xz => ascii ".nar.xz"

/-- Default decompressor that accepts uncompressed `.nar` bodies verbatim and
refuses compressed encodings. Gateways supply real zstd/xz decoders. -/
def plainDecompress : Compression → Bytes → Option Bytes
  | .none, body => some body
  | .zstd, _ => none
  | .xz, _ => none

/-- What a request path names. -/
inductive Target where
  /-- `/nix-cache-info`. -/
  | cacheInfo
  /-- `/<hash>.narinfo`. -/
  | narinfo (hash : Bytes)
  /-- `/nar/<hash>.nar`, `/nar/<hash>.nar.zst`, or `/nar/<hash>.nar.xz`. -/
  | nar (narHash : Bytes) (compression : Compression := .none)
  deriving DecidableEq, Repr

/-- A routed HTTP request the cache answers. -/
inductive Request where
  /-- Fetch a target. -/
  | get (target : Target)
  /-- Ask whether a target is present. -/
  | head (target : Target)
  /-- Upload an archive under its wire hash, compression, and uploader token identity. -/
  | putNar (fileHash : Bytes) (compression : Compression) (body : Bytes)
      (writerTokenId : Digest := Wal.genesisHash)
  /-- Upload a narinfo under its store-path hash part and uploader token identity. -/
  | putNarinfo (hash : Bytes) (body : Bytes)
      (writerTokenId : Digest := Wal.genesisHash)
  /-- Recall / delete the store path with a hash part. -/
  | delete (hash : Bytes)
  deriving DecidableEq, Repr

/-- The request path of a target. -/
def Target.path : Target → Bytes
  | .cacheInfo => ascii "/nix-cache-info"
  | .narinfo hash => 0x2F :: (hash ++ ascii ".narinfo")
  | .nar narHash comp => ascii "/nar/" ++ (narHash ++ comp.suffix)

/-- Whether a target is well-formed (32 nix-base32 chars for narinfos, 52 for NARs). -/
def Target.valid : Target → Bool
  | .cacheInfo => true
  | .narinfo hash => hash.length == StorePath.hashLength && hash.all Base32.isChar
  | .nar narHash _ => narHash.length == Base32.length 32 && narHash.all Base32.isChar

/-- Parses a request path into its unique valid protocol target, if any. -/
def target (path : Bytes) : Option Target :=
  let narHash := (path.drop 5).take (Base32.length 32)
  [Target.cacheInfo, .narinfo ((path.drop 1).take StorePath.hashLength),
      .nar narHash .none, .nar narHash .zstd, .nar narHash .xz].find? fun candidate =>
    candidate.valid && candidate.path == path

/-- Routes a method, path, body, and caller token identity into a `Request`, or `none`. -/
def route (method : Method) (path body : Bytes)
    (writerTokenId : Digest := Wal.genesisHash) : Option Request :=
  match method, target path with
  | .get, some found => some (.get found)
  | .head, some found => some (.head found)
  | .put, some (.nar narHash comp) => some (.putNar narHash comp body writerTokenId)
  | .put, some (.narinfo hash) => some (.putNarinfo hash body writerTokenId)
  | .delete, some (.narinfo hash) => some (.delete hash)
  | _, _ => none

/-- Every valid protocol target's path parses back to that target. -/
theorem target_path {found : Target} (valid : found.valid = true) : target found.path = some found := by
  have info : (ascii "/nix-cache-info").length = 15 := by decide
  have suffix : (ascii ".narinfo").length = 8 := by decide
  have start : (ascii "/nar/").length = 5 := by decide
  have endNone : (Compression.none.suffix).length = 4 := by decide
  have endZstd : (Compression.zstd.suffix).length = 8 := by decide
  have endXz : (Compression.xz.suffix).length = 7 := by decide
  have whole : Base32.length 32 = 52 := by decide
  cases found with
  | cacheInfo => decide
  | narinfo hash =>
    simp only [Target.valid, Bool.and_eq_true, beq_iff_eq, StorePath.hashLength] at valid
    have notInfo : ascii "/nix-cache-info" ≠ 0x2F :: (hash ++ ascii ".narinfo") := fun same => by
      have sized := congrArg List.length same
      simp [info, suffix, valid.1] at sized
    have front : (hash ++ ascii ".narinfo").take 32 = hash := List.take_left' valid.1
    simp [target, Target.path, Target.valid, StorePath.hashLength, notInfo, front, valid.1, valid.2]
  | nar narHash comp =>
    simp only [Target.valid, Bool.and_eq_true, beq_iff_eq] at valid
    have sized : narHash.length = 52 := valid.1
    have body : (ascii "/nar/" ++ (narHash ++ comp.suffix)).drop 5 = narHash ++ comp.suffix :=
      List.drop_left' start
    have front : (narHash ++ comp.suffix).take 52 = narHash := List.take_left' sized
    have notNarinfo : ∀ hash : Bytes, hash.length ≤ 32 →
        0x2F :: (hash ++ ascii ".narinfo") ≠ ascii "/nar/" ++ (narHash ++ comp.suffix) := by
      intro hash short same
      have long := congrArg List.length same
      cases comp <;> simp [suffix, start, endNone, endZstd, endXz, sized] at long <;> omega
    cases comp with
    | none =>
      have notInfo : ascii "/nix-cache-info" ≠ ascii "/nar/" ++ (narHash ++ Compression.none.suffix) := fun same => by
        have long := congrArg List.length same
        simp [info, start, endNone, sized] at long
      simp [target, Target.path, Target.valid, notInfo, notNarinfo _ (List.length_take_le _ _),
        body, front, whole, sized, valid.2, StorePath.hashLength]
    | zstd =>
      have notInfo : ascii "/nix-cache-info" ≠ ascii "/nar/" ++ (narHash ++ Compression.zstd.suffix) := fun same => by
        have long := congrArg List.length same
        simp [info, start, endZstd, sized] at long
      have notNone : ascii "/nar/" ++ (narHash ++ Compression.none.suffix) ≠
          ascii "/nar/" ++ (narHash ++ Compression.zstd.suffix) := fun same => by
        have long := congrArg List.length same
        simp [start, endNone, endZstd, sized] at long
      simp [target, Target.path, Target.valid, notInfo, notNarinfo _ (List.length_take_le _ _),
        notNone, body, front, whole, sized, valid.2, StorePath.hashLength]
    | xz =>
      have notInfo : ascii "/nix-cache-info" ≠ ascii "/nar/" ++ (narHash ++ Compression.xz.suffix) := fun same => by
        have long := congrArg List.length same
        simp [info, start, endXz, sized] at long
      have notNone : ascii "/nar/" ++ (narHash ++ Compression.none.suffix) ≠
          ascii "/nar/" ++ (narHash ++ Compression.xz.suffix) := fun same => by
        have long := congrArg List.length same
        simp [start, endNone, endXz, sized] at long
      have notZstd : ascii "/nar/" ++ (narHash ++ Compression.zstd.suffix) ≠
          ascii "/nar/" ++ (narHash ++ Compression.xz.suffix) := fun same => by
        have long := congrArg List.length same
        simp [start, endZstd, endXz, sized] at long
      simp [target, Target.path, Target.valid, notInfo, notNarinfo _ (List.length_take_le _ _),
        notNone, notZstd, body, front, whole, sized, valid.2, StorePath.hashLength]

/-- A parsed target is valid and reconstructs the original path. -/
theorem path_of_target {path : Bytes} {found : Target} (parsed : target path = some found) :
    found.path = path ∧ found.valid = true := by
  have chosen := List.find?_some parsed
  simp only [Bool.and_eq_true, beq_iff_eq] at chosen
  exact ⟨chosen.2, chosen.1⟩

/-- The authorization verb required for a request. -/
def verb : Request → Authz.Verb
  | .get _ => .read
  | .head _ => .read
  | .putNar _ _ _ _ => .commit
  | .putNarinfo _ _ _ => .commit
  | .delete _ => .commit

/-- `GET` and `HEAD` require `read`; `PUT` and `DELETE` require `commit`. -/
theorem verb_route {method : Method} {path body : Bytes} {writerTokenId : Digest} {found : Request}
    (routed : route method path body writerTokenId = some found) :
    verb found = if method = .get ∨ method = .head then .read else .commit := by
  unfold route at routed
  split at routed <;> simp at routed <;> subst routed <;> simp [verb]

/-- Every routed request comes from a valid path target. -/
theorem route_target {method : Method} {path body : Bytes} {writerTokenId : Digest} {found : Request}
    (routed : route method path body writerTokenId = some found) : ∃ named, target path = some named := by
  unfold route at routed
  split at routed <;> simp at routed <;> exact ⟨_, by assumption⟩

/-- An HTTP answer from the Nix binary cache. -/
inductive Response where
  /-- The body of a `GET`. Status 200. -/
  | ok (body : Bytes)
  /-- A `HEAD` of a present target. Status 200. -/
  | present
  /-- An accepted `PUT` or `DELETE`. Status 200. -/
  | done
  /-- Target not present. Status 404. -/
  | absent
  /-- Request refused with a specific error. -/
  | refused (error : Error)
  /-- Method / path combination unsupported. Status 405. -/
  | unsupported
  deriving DecidableEq, Repr

/-- The HTTP status code of a response. -/
def Response.status : Response → Nat
  | .ok _ => 200
  | .present => 200
  | .done => 200
  | .absent => 404
  | .refused .absent => 404
  | .refused .referenced => 409
  | .refused (.missingReference _) => 409
  | .refused .recalled => 410
  | .refused .stagingFull => 429
  | .refused _ => 400
  | .unsupported => 405

/-! ## Unified WAL/L1 Catalog State & Staging -/

/-- Canonical unsigned-payload digest identifying one Nix catalog `WalEntry`,
matching `Wal.computeUnsignedPayloadHash` / `Provenance.isRecalled` 1-for-1. -/
def bindingPayloadDigest (domain : Domains.Domain) (entry : Wal.WalEntry) : Digest :=
  Wal.computeUnsignedPayloadHash domain entry

/-- One Nix store path binding tracked in the gateway's L1 + L0 WAL catalog view. -/
structure CatalogEntry where
  /-- Parsed store path. -/
  storePath : StorePath
  /-- Raw narinfo text (appended with `Sig:` lines on signature updates). -/
  narinfo : Bytes
  /-- Domain-separated BLAKE3 `narContentId nar`. -/
  contentId : Digest
  /-- `TRNPACK` `ContentRef` (inline chunk or chunked manifest) of the NAR bytes. -/
  narContentRef : ContentRef
  /-- SHA-256 nix-base32 `NarHash` committed by the narinfo. -/
  narHash : Bytes
  /-- Uncompressed NAR byte size. -/
  narSize : Nat
  /-- Content-pinned references `(refPath, refContentId)`. -/
  refs : List (StorePath × Digest)
  /-- `Wal.computeUnsignedPayloadHash` digests of emitted WAL variants for this
  binding (matched against permanent `Provenance.RecallEntry` records). -/
  payloadHashes : List Digest
  /-- Writer token identity (`Authz.Token.id`) that produced this binding
  (matched against `.tokenId` recall entries in `isEntryRecalled`). -/
  writerTokenId : Digest := Wal.genesisHash
  /-- Co-signer token identities appended via `commitAddSignatures` or merged into
  a staged narinfo via `stageInfo` (also checked against `.tokenId` recall
  entries in `isEntryRecalled` so post-hoc revocation of any co-signer hides the
  co-signed narinfo). -/
  cosignerTokenIds : List Digest := []
  /-- Whether this binding has been superseded by an HTTP `DELETE` tombstone
  `WalEntry` (may be superseded again by a later `PUT`). -/
  deleted : Bool := false
  /-- `attestedAt` timestamp of the most recent HTTP `DELETE` tombstone for this
  store path (`none` while never deleted or after a subsequent live `PUT`), so
  a same-second re-PUT emits `attestedAt := max state.now (tDel + 1)` and
  deterministically beats the tombstone under `Provenance.variantBetter`. -/
  deletedAt : Option Nat := none
  deriving DecidableEq, Repr

/-- One gateway-local staged narinfo:
`(narinfoText, stagedAt, writerTokenId, cosignerTokenIds)`. -/
abbrev StagedInfo := Bytes × Nat × Digest × List Digest

/-- Gateway state for serving a Nix binary cache over the unified WAL/L1 path. -/
structure State where
  /-- Catalog entries in the L1 + L0 overlay (sorted by `storePath.hash`). -/
  entries : List CatalogEntry
  /-- Backing content-addressed NAR payload store keyed by `narContentId nar`. -/
  narsByContent : List (Digest × Bytes)
  /-- Exposure WAL micro-batch accumulating canonical `ns = "nix"` `WalEntry` writes. -/
  batch : Wal.MicroBatch
  /-- Permanent cryptographic recall entries (`Provenance.RecallEntry`). -/
  recalls : List Provenance.RecallEntry
  /-- Bounded gateway-local staged archives `(narHash, nar, stagedAt, writerTokenId)`, newest first. -/
  nars : List (Bytes × Bytes × Nat × Digest)
  /-- Bounded gateway-local staged narinfos `(text, stagedAt, writerTokenId, cosignerTokenIds)`,
  oldest first. -/
  infos : List StagedInfo
  /-- Gateway clock in seconds as of the last `tick`. -/
  now : Nat
  /-- Disclosure domain of this Nix exposure (bound into `Wal.computeUnsignedPayloadHash`). -/
  domain : Domains.Domain := .public
  deriving DecidableEq, Repr

/-- Empty initial Nix serving state. -/
def State.empty (maxEntries maxBytes : Nat := 256) (domain : Domains.Domain := .public) : State where
  entries := []
  narsByContent := []
  batch := Wal.MicroBatch.empty maxEntries maxBytes
  recalls := []
  nars := []
  infos := []
  now := 0
  domain := domain

/-- Whether a catalog entry is excluded by any active permanent recall entry
(using `Wal.computeUnsignedPayloadHash`, `contentId`, and `writerTokenId`,
matching `Provenance.isRecalled`). -/
def isEntryRecalled (recalls : List Provenance.RecallEntry) (e : CatalogEntry) : Bool :=
  recalls.any fun r =>
    match r.target with
    | .unsignedPayload d => e.payloadHashes.contains d
    | .contentDigest d => e.contentId == d
    | .tokenId id _ => id == e.writerTokenId || e.cosignerTokenIds.contains id

/-- Live (non-deleted, non-recalled) catalog entries visible to reads and
reference checks. -/
def liveEntries (state : State) : List CatalogEntry :=
  state.entries.filter fun e => !e.deleted && !isEntryRecalled state.recalls e

/-- Finds the live catalog entry for store path hash `hash`. -/
def findLive (state : State) (hash : Bytes) : Option CatalogEntry :=
  (liveEntries state).find? fun e => e.storePath.hash == hash

/-- Whether a live (non-recalled) binding exists for `hash`. -/
def holdsLive (state : State) (hash : Bytes) : Bool :=
  (findLive state hash).isSome

/-- Reads and checks the live narinfo for `hash`. -/
def liveRecord (cfg : Config) (state : State) (hash : Bytes) :
    Option (CatalogEntry × Narinfo × Narinfo.Facts) :=
  match findLive state hash with
  | none => none
  | some e =>
    match Narinfo.read cfg.storeDir e.narinfo with
    | .ok (info, facts) => some (e, info, facts)
    | .error _ => none

/-- Serves `GET /<hash>.narinfo` from live catalog entries. -/
def serveNarinfo (state : State) (hash : Bytes) : Option Bytes :=
  (findLive state hash).bind fun e => (Narinfo.parse e.narinfo).map Narinfo.serve

/-- Serves `GET /nar/<narhash>.nar` by locating a live catalog entry naming
`narHash`, reading the NAR from `narsByContent`, and verifying BOTH its
domain-separated `narContentId` AND its SHA-256 `NarHash`! -/
def serveNar (state : State) (narHash : Bytes) : Option Bytes :=
  (liveEntries state).findSome? fun e =>
    if e.narHash == narHash then
      match state.narsByContent.find? fun p => p.1 == e.contentId with
      | some (_, nar) =>
        if narContentId nar == e.contentId &&
           Base32.encode (Sha256.hash nar) == narHash &&
           nar.length == e.narSize then
          some nar
        else none
      | none => none
    else none

/-- Answers a `GET` or `HEAD` target from the unified Nix catalog state. -/
def fetch (cfg : Config) (state : State) : Target → Option Bytes
  | .cacheInfo => some (cacheInfo cfg)
  | .narinfo hash => serveNarinfo state hash
  | .nar narHash .none => serveNar state narHash
  | .nar _ .zstd => none
  | .nar _ .xz => none

/-- Projects all live catalog entries into a read-only virtual `/nix/store`
`Node` tree via `Catalog.written` (no mutable tree surface). -/
def projectTree (cfg : Config) (c : Content) (state : State) : Node :=
  (liveEntries state).foldl
    (fun tree e =>
      match state.narsByContent.find? fun p => p.1 == e.contentId with
      | none => tree
      | some (_, nar) =>
        match admit cfg e.narinfo nar with
        | .ok (_, facts, lit) => written c tree facts e.narinfo lit
        | .error _ => tree)
    (.dir [])

/-- Inserts or replaces a `CatalogEntry` sorted ascending by `storePath.hash`. -/
def upsertEntry (e : CatalogEntry) : List CatalogEntry → List CatalogEntry
  | [] => [e]
  | hd :: tl =>
    if e.storePath.hash == hd.storePath.hash then e :: tl
    else if e.storePath.hash < hd.storePath.hash then e :: hd :: tl
    else hd :: upsertEntry e tl

/-- Inserts or updates a `(contentId, nar)` pair in `narsByContent` sorted
ascending by `contentId.bytes`. -/
def upsertNar (cid : Digest) (nar : Bytes) : List (Digest × Bytes) → List (Digest × Bytes)
  | [] => [(cid, nar)]
  | hd :: tl =>
    if cid == hd.1 then (cid, nar) :: tl
    else if cid.bytes < hd.1.bytes then (cid, nar) :: hd :: tl
    else hd :: upsertNar cid nar tl

/-- Resolves content-pinned references `(refPath, refContentId)` against live
catalog entries: pins genuine self-references (`ref == facts.path`) to
`selfCid`, resolves present live dependencies to their `contentId`, and omits
unuploaded dangling references (permitted only when `cfg.allowDangling = true`)
rather than fabricating a bogus self-pin. -/
def resolvePinnedRefs (state : State) (facts : Narinfo.Facts) (selfCid : Digest) :
    List (StorePath × Digest) :=
  facts.references.filterMap fun ref =>
    if ref == facts.path then some (ref, selfCid)
    else (findLive state ref.hash).map fun dep => (ref, dep.contentId)

/-- Encodes the canonical `NixBindingWalMeta` bytes carried in `WalEntry.metadata`
for a Nix realization: binds `payloadContentRef` (the `TRNPACK` `ContentRef` of
`nixBindingPayloadLayout.encode ⟨storePath, narinfo, refs, narRef⟩`),
`narContentRef`, and the 32-byte `nixBindingMetadataDigest`. -/
def mkNixWalMeta (storePath : StorePath) (narinfo : Bytes)
    (refs : List (StorePath × Digest)) (narRef : ContentRef) : Bytes :=
  let payload : NixBindingPayload := ⟨storePath, narinfo, refs, narRef⟩
  let payloadRef := (Format.Manifest.store (nixBindingPayloadLayout.encode payload)).1
  let metaDigest := nixBindingMetadataDigest storePath narinfo refs
  nixBindingWalMetaLayout.encode ⟨payloadRef, narRef, metaDigest⟩

/-- Effective `attestedAt` for a Nix `commitPut` on `hash`: strictly greater than
any prior `commitDelete` tombstone timestamp (`max state.now (tDel + 1)`) so a
same-second re-PUT after `DELETE` deterministically beats the tombstone under
`Provenance.variantBetter`. -/
def effectivePutAt (state : State) (hash : Bytes) : Nat :=
  match (state.entries.find? fun e => e.storePath.hash == hash && e.deleted).bind (·.deletedAt) with
  | some tDel => max state.now (tDel + 1)
  | none => state.now

/-- Commits one validated `(narinfo, nar)` binding into the unified WAL/L1
state: checks permanent `state.recalls` upfront (failing closed with `.recalled`
rather than returning `200 OK` and leaking staged NARs), emits a canonical
`ns = "nix"` `WalEntry` carrying `mkNixWalMeta` (with `attestedAt := effectivePutAt`
strictly after any prior tombstone on `hash`) into `state.batch`, upserts the
live `CatalogEntry` (preserving both `writerTokenId` and any staged
`cosignerTokenIds`), and stores `(cid, nar)` in `narsByContent`. -/
def commitPut (cfg : Config) (text nar : Bytes) (state : State)
    (writerTokenId : Digest := Wal.genesisHash)
    (cosignerTokenIds : List Digest := []) : Except Error State :=
  match admit cfg text nar with
  | .error refusal => .error refusal
  | .ok (_, facts, _) =>
    if holdsLive state facts.path.hash then .ok state
    else
      match missing cfg (holdsLive state) facts with
      | some base => .error (.missingReference base)
      | none =>
        let cid := narContentId nar
        let narRef := (Format.Manifest.store nar).1
        let refs := resolvePinnedRefs state facts cid
        let meta_ := mkNixWalMeta facts.path text refs narRef
        let walEntry : Wal.WalEntry := {
          ns := nixNamespace
          key := facts.path.hash
          contentId := cid
          metadata := meta_
          attestedAt := effectivePutAt state facts.path.hash
        }
        let ph := bindingPayloadDigest state.domain walEntry
        let catEntry : CatalogEntry := {
          storePath := facts.path
          narinfo := text
          contentId := cid
          narContentRef := narRef
          narHash := facts.narHash
          narSize := facts.narSize
          refs := refs
          payloadHashes := [ph]
          writerTokenId := writerTokenId
          cosignerTokenIds := cosignerTokenIds
          deleted := false
          deletedAt := none
        }
        if isEntryRecalled state.recalls catEntry then .error .recalled
        else
          .ok { state with
            entries := upsertEntry catEntry state.entries
            narsByContent := upsertNar cid nar state.narsByContent
            batch := state.batch.stageEntry walEntry [] }

/-- Whether another live store path refers to `hash`. -/
def referencedLive (cfg : Config) (state : State) (hash : Bytes) : Bool :=
  (liveEntries state).any fun e =>
    e.storePath.hash != hash &&
      match Narinfo.read cfg.storeDir e.narinfo with
      | .ok (_, facts) => facts.references.any fun ref => ref.hash == hash
      | .error _ => false

/-- Executes HTTP `DELETE /<hash>.narinfo` by emitting a first-class
`EntryKind.tombstone` `WalEntry` (`ns = "nix"`, `key = hash`,
`contentId = Wal.genesisHash`, `metadata = []`, `kind = .tombstone`) into
`state.batch` and marking the entry `deleted := true, deletedAt := some state.now`.
Permanent cryptographic quarantine remains separate in `state.recalls`, so
re-uploading the same `(nar, narinfo)` later emits `attestedAt > state.now` and
cleanly supersedes the tombstone under `Provenance.variantBetter`. -/
def commitDelete (cfg : Config) (hash : Bytes) (state : State) : Except Error State :=
  match findLive state hash with
  | none => .error .absent
  | some held =>
    if !cfg.allowDangling && referencedLive cfg state hash then .error .referenced
    else
      let tombEntry : Wal.WalEntry := {
        ns := nixNamespace
        key := hash
        contentId := Wal.genesisHash
        metadata := []
        attestedAt := state.now
        kind := .tombstone
      }
      .ok { state with
        entries := upsertEntry { held with deleted := true, deletedAt := some state.now } state.entries
        batch := state.batch.stageEntry tombEntry [] }

/-- Computes new `Sig:` lines from `uploaded` that `held` lacks when both share
the same signed `Narinfo.fingerprint`. -/
def newSignatures (cfg : Config) (state : State) (hash : Bytes) (uploaded : Narinfo) :
    List Bytes :=
  match liveRecord cfg state hash with
  | none => []
  | some (_, held, _) =>
    let had := Narinfo.values Narinfo.keySig held.lines
    let offered := Narinfo.values Narinfo.keySig uploaded.lines
    if Narinfo.fingerprint cfg.storeDir uploaded.lines =
        Narinfo.fingerprint cfg.storeDir held.lines then
      (offered.filter (!had.contains ·)).eraseDups
    else []

/-- Appends new `Sig:` lines to an existing live binding by emitting a single
new `Wal.WalEntry` reusing `held.contentId` (zero pack / NAR upload!), checking
both the uploader's active `writerTokenId` and the updated entry against
`state.recalls`. -/
def commitAddSignatures (cfg : Config) (hash : Bytes) (sigs : List Bytes) (state : State)
    (writerTokenId : Digest := Wal.genesisHash) :
    Except Error State :=
  match liveRecord cfg state hash with
  | none => .error .absent
  | some (held, info, _) =>
    if !sigs.all Narinfo.validSignature then .error .badSignature
    else if (Provenance.RecallSet.mk state.recalls).isTokenRevoked writerTokenId then .error .recalled
    else
      let updatedInfo := sigs.foldl Narinfo.addSignature info
      let newText := updatedInfo.text
      let newMeta := mkNixWalMeta held.storePath newText held.refs held.narContentRef
      let walEntry : Wal.WalEntry := {
        ns := nixNamespace
        key := held.storePath.hash
        contentId := held.contentId
        metadata := newMeta
        attestedAt := state.now
      }
      let newPh := bindingPayloadDigest state.domain walEntry
      let updatedEntry : CatalogEntry := {
        held with
        narinfo := newText
        payloadHashes := held.payloadHashes ++ [newPh]
        cosignerTokenIds := held.cosignerTokenIds ++ [writerTokenId]
        deleted := false
      }
      if isEntryRecalled state.recalls updatedEntry then .error .recalled
      else
        .ok { state with
          entries := upsertEntry updatedEntry state.entries
          batch := state.batch.stageEntry walEntry [] }

/-! ## Bounded Staging, Settlement & Age Eviction -/

/-- How long an upload may stay staged, in seconds: one hour. -/
def stagingLimit : Nat := 3600

/-- Advances the clock to `now` and drops staged archives and narinfos older
than `stagingLimit`. Leaves catalog entries, `narsByContent`, `batch`, and
`recalls` completely untouched. -/
def tick (now : Nat) (state : State) : State :=
  { state with
    now := now
    nars := state.nars.filter fun item => now < item.2.2.1 + stagingLimit
    infos := state.infos.filter fun item => now < item.2.1 + stagingLimit }

/-- Drops every staged archive whose `NarHash` is already served live. -/
def prune (state : State) : State :=
  { state with nars := state.nars.filter fun item => (serveNar state item.1).isNone }

/-- Whether a staged narinfo text names `narHash`. -/
def names (cfg : Config) (narHash : Bytes) (text : Bytes) : Bool :=
  match Narinfo.read cfg.storeDir text with
  | .ok (_, facts) => facts.narHash = narHash
  | .error _ => false

/-- Stages an uncompressed archive deduplicated by `narHash`, preserving an
earlier entry's staging timestamp on re-upload. -/
def stageNar (nars : List (Bytes × Bytes × Nat × Digest)) (narHash nar : Bytes) (now : Nat)
    (writerTokenId : Digest := Wal.genesisHash) :
    List (Bytes × Bytes × Nat × Digest) :=
  let ts :=
    match nars.find? (·.1 == narHash) with
    | some (_, _, prevTs, _) => prevTs
    | none => now
  (narHash, nar, ts, writerTokenId) :: nars.filter (·.1 ≠ narHash)

/-- Base staging key `(storePathHash, narHash)` of a staged narinfo text. -/
def infoBaseKey (cfg : Config) (text : Bytes) : Option (Bytes × Bytes) :=
  match Narinfo.read cfg.storeDir text with
  | .ok (_, facts) => some (facts.path.hash, facts.narHash)
  | .error _ => none

/-- Number of staged narinfos queued for `(pathHash, narHash)`. -/
def stagedCountFor (cfg : Config) (infos : List StagedInfo)
    (pathHash narHash : Bytes) : Nat :=
  (infos.filter fun item => infoBaseKey cfg item.1 == some (pathHash, narHash)).length

/-- Deduplication key `(storePathHash, narHash, signedFingerprint)` of a staged narinfo. -/
def infoKey (cfg : Config) (text : Bytes) : Option (Bytes × Bytes × Option Bytes) :=
  match Narinfo.read cfg.storeDir text with
  | .ok (info, facts) => some (facts.path.hash, facts.narHash, Narinfo.fingerprint cfg.storeDir info.lines)
  | .error _ => none

/-- Whether staging `text` respects `cfg.maxStagedPerKey` and `cfg.maxStagedInfos`. -/
def canStageInfo (cfg : Config) (infos : List StagedInfo) (text : Bytes) : Bool :=
  match infoKey cfg text with
  | some k =>
    if infos.any fun item => infoKey cfg item.1 == some k then true
    else decide (stagedCountFor cfg infos k.1 k.2.1 < cfg.maxStagedPerKey) &&
      decide (infos.length < cfg.maxStagedInfos)
  | none =>
    if infos.any fun item => item.1 == text then true
    else decide (infos.length < cfg.maxStagedInfos)

/-- Whether staging an archive under `narHash` respects `cfg.maxStagedNars`. -/
def canStageNar (cfg : Config) (nars : List (Bytes × Bytes × Nat × Digest))
    (narHash : Bytes) : Bool :=
  if nars.any (·.1 == narHash) then true
  else decide (nars.length < cfg.maxStagedNars)

/-- Merges valid `Sig:` lines from `incoming` into an existing staged narinfo
with the same signed `Narinfo.fingerprint`. -/
def mergeStagedInfo (cfg : Config) (existing incoming : Bytes) : Bytes :=
  match Narinfo.read cfg.storeDir existing, Narinfo.read cfg.storeDir incoming with
  | .ok (held, _), .ok (uploaded, _) =>
    if Narinfo.fingerprint cfg.storeDir uploaded.lines =
        Narinfo.fingerprint cfg.storeDir held.lines then
      let had := Narinfo.values Narinfo.keySig held.lines
      let offered := Narinfo.values Narinfo.keySig uploaded.lines
      let extras := (offered.filter fun s => Narinfo.validSignature s && !had.contains s).eraseDups
      (extras.foldl Narinfo.addSignature held).text
    else existing
  | _, _ => incoming

/-- Replaces the first staged narinfo matching `pred` in-place and drops later duplicates. -/
def replaceFirstInfo (pred : StagedInfo → Bool)
    (update : StagedInfo → StagedInfo) :
    List StagedInfo → List StagedInfo
  | [] => []
  | item :: rest =>
    if pred item then update item :: rest.filter (!pred ·)
    else item :: replaceFirstInfo pred update rest

/-- Stages a waiting narinfo deduplicated by `(storePathHash, narHash, signedFingerprint)`,
recording every distinct uploader `writerTokenId` whose `Sig:` lines are merged
into the staged narinfo so revoking any staged co-signer recalls the entry upon
and after commit. -/
def stageInfo (cfg : Config) (infos : List StagedInfo) (text : Bytes) (now : Nat)
    (writerTokenId : Digest := Wal.genesisHash) :
    List StagedInfo :=
  match infoKey cfg text with
  | some k =>
    let pred : StagedInfo → Bool := fun item => infoKey cfg item.1 == some k
    if infos.any pred then
      replaceFirstInfo pred
        (fun (prev, prevTs, prevTok, prevCos) =>
          let merged := mergeStagedInfo cfg prev text
          let nextCos :=
            if merged != prev && writerTokenId != prevTok && !prevCos.contains writerTokenId then
              prevCos ++ [writerTokenId]
            else prevCos
          (merged, prevTs, prevTok, nextCos)) infos
    else infos ++ [(text, now, writerTokenId, [])]
  | none =>
    let pred : StagedInfo → Bool := fun item => item.1 == text
    if infos.any pred then
      replaceFirstInfo pred (fun (_, prevTs, prevTok, prevCos) => (text, prevTs, prevTok, prevCos)) infos
    else infos ++ [(text, now, writerTokenId, [])]

/-- One settlement pass over waiting narinfos for a single arriving `nar`,
preserving each staged narinfo's original uploader `writerTokenId` and all
merged `cosignerTokenIds`. -/
def settleWaitingPass (cfg : Config) (nar : Bytes)
    (waiting : List StagedInfo) (state : State) :
    State × List StagedInfo × Bool :=
  waiting.foldl
    (fun (accState, kept, progressed) item =>
      match commitPut cfg item.1 nar accState item.2.2.1 item.2.2.2 with
      | .ok nextState => (nextState, kept, true)
      | .error (.missingReference _) => (accState, kept ++ [item], progressed)
      | .error _ => (accState, kept, progressed))
    (state, [], false)

/-- Iterates `settleWaitingPass` to a fixed point. -/
def settleWaitingLoop (cfg : Config) (nar : Bytes) :
    Nat → List StagedInfo → State → State × List StagedInfo
  | 0, waiting, state => (state, waiting)
  | fuel + 1, waiting, state =>
    let (state', kept, progressed) := settleWaitingPass cfg nar waiting state
    if progressed then settleWaitingLoop cfg nar fuel kept state'
    else (state', kept)

/-- Settles waiting staged narinfos for `nar` to a fixed point. -/
def settleWaiting (cfg : Config) (nar : Bytes)
    (waiting : List StagedInfo) (state : State) :
    State × List StagedInfo :=
  settleWaitingLoop cfg nar (waiting.length + 1) waiting state

/-- One settlement pass over all waiting `infos`, looking up each narinfo's
archive from staged `nars` or live `serveNar` and preserving each staged
narinfo's uploader `writerTokenId` and merged `cosignerTokenIds`. -/
def settleStagedPass (cfg : Config) (nars : List (Bytes × Bytes × Nat × Digest))
    (infos : List StagedInfo) (state : State) :
    State × List StagedInfo × Bool :=
  infos.foldl
    (fun (accState, kept, progressed) item =>
      match Narinfo.read cfg.storeDir item.1 with
      | .error _ => (accState, kept, progressed)
      | .ok (_, facts) =>
        match ((nars.lookup facts.narHash).map (·.1)).or (serveNar accState facts.narHash) with
        | none => (accState, kept ++ [item], progressed)
        | some body =>
          match commitPut cfg item.1 body accState item.2.2.1 item.2.2.2 with
          | .ok nextState => (nextState, kept, true)
          | .error (.missingReference _) => (accState, kept ++ [item], progressed)
          | .error _ => (accState, kept, progressed))
    (state, [], false)

/-- Iterates `settleStagedPass` to a fixed point. -/
def settleStagedLoop (cfg : Config) (nars : List (Bytes × Bytes × Nat × Digest)) :
    Nat → List StagedInfo → State → State × List StagedInfo
  | 0, infos, state => (state, infos)
  | fuel + 1, infos, state =>
    let (state', kept, progressed) := settleStagedPass cfg nars infos state
    if progressed then settleStagedLoop cfg nars fuel kept state'
    else (state', kept)

/-- Re-settles all waiting staged narinfos after a commit to a fixed point. -/
def settleStaged (cfg : Config) (nars : List (Bytes × Bytes × Nat × Digest))
    (infos : List StagedInfo) (state : State) :
    State × List StagedInfo :=
  settleStagedLoop cfg nars (infos.length + 1) infos state

/-- Answers a routed HTTP request against the unified WAL/L1 Nix catalog state. -/
def handle (cfg : Config)
    (decompress : Compression → Bytes → Option Bytes := plainDecompress) :
    Request → State → Response × State
  | .get found, state =>
    match fetch cfg state found with
    | some body => (.ok body, state)
    | none => (.absent, state)
  | .head found, state =>
    (if (fetch cfg state found).isSome then .present else .absent, state)
  | .delete hash, state =>
    match commitDelete cfg hash state with
    | .ok next => (.done, prune next)
    | .error refusal => (.refused refusal, state)
  | .putNar fileHash comp body writerTokenId, state =>
    if Base32.encode (Sha256.hash body) ≠ fileHash then (.refused .hashMismatch, state)
    else
      match decompress comp body with
      | none => (.refused .badCompression, state)
      | some nar =>
        if (Nar.parse nar).isNone then (.refused .notCanonical, state)
        else
          let narHash := Base32.encode (Sha256.hash nar)
          match state.infos.filter (names cfg narHash ·.1) with
          | [] =>
            if (serveNar state narHash).isSome then (.done, state)
            else if canStageNar cfg state.nars narHash then
              (.done, { state with nars := stageNar state.nars narHash nar state.now writerTokenId })
            else (.refused .stagingFull, state)
          | waiting =>
            let (state1, kept1) := settleWaiting cfg nar waiting state
            if (serveNar state1 narHash).isNone && !canStageNar cfg state.nars narHash then
              (.refused .stagingFull, state)
            else
              let otherInfos := state.infos.filter (!names cfg narHash ·.1)
              let stagedNars :=
                if (serveNar state1 narHash).isSome then state1.nars
                else stageNar state1.nars narHash nar state.now writerTokenId
              let (state2, infos2) := settleStaged cfg stagedNars (otherInfos ++ kept1) state1
              (.done, prune { state2 with nars := stagedNars, infos := infos2 })
  | .putNarinfo hash text writerTokenId, state =>
    match Narinfo.read cfg.storeDir text with
    | .error problem => (.refused (.narinfo problem), state)
    | .ok (uploaded, facts) =>
      if facts.path.hash ≠ hash then (.refused .wrongName, state)
      else if !(Narinfo.values Narinfo.keySig uploaded.lines).all Narinfo.validSignature then
        (.refused .badSignature, state)
      else
        match newSignatures cfg state hash uploaded with
        | first :: more =>
          match commitAddSignatures cfg hash (first :: more) state writerTokenId with
          | .ok next => (.done, prune next)
          | .error refusal => (.refused refusal, state)
        | [] =>
          if holdsLive state hash then (.done, state)
          else
            match ((state.nars.lookup facts.narHash).map (·.1)).or (serveNar state facts.narHash) with
            | some body =>
              match commitPut cfg text body state writerTokenId with
              | .error refusal => (.refused refusal, state)
              | .ok state1 =>
                let (state2, infos2) := settleStaged cfg state1.nars state1.infos state1
                (.done, prune { state2 with infos := infos2 })
            | none =>
              if canStageInfo cfg state.infos text then
                (.done, { state with infos := stageInfo cfg state.infos text state.now writerTokenId })
              else (.refused .stagingFull, state)

/-- Answers a raw HTTP request (method, path, body, and optional uploader token identity). -/
def request (cfg : Config) (method : Method) (path body : Bytes) (state : State)
    (decompress : Compression → Bytes → Option Bytes := plainDecompress)
    (writerTokenId : Digest := Wal.genesisHash) :
    Response × State :=
  match route method path body writerTokenId with
  | some found => handle cfg decompress found state
  | none => (if method = .get ∨ method = .head then .absent else .unsupported, state)

/-! ## Core HTTP Serving, WAL Micro-Batch & Staging Bounds Theorems -/

/-- An archive upload with no narinfo waiting leaves catalog entries,
`narsByContent`, `batch`, and `recalls` untouched. -/
theorem putNar_staged (cfg : Config) (decompress : Compression → Bytes → Option Bytes)
    {fileHash body : Bytes} {comp : Compression} {state : State}
    (noneWaiting : ∀ item ∈ state.infos,
      names cfg (Base32.encode (Sha256.hash ((decompress comp body).getD []))) item.1 = false) :
    let next := (handle cfg decompress (.putNar fileHash comp body) state).2
    next.entries = state.entries ∧
      next.narsByContent = state.narsByContent ∧
      next.batch = state.batch ∧
      next.recalls = state.recalls := by
  dsimp only
  simp only [handle]
  split
  · exact ⟨rfl, rfl, rfl, rfl⟩
  · cases hDec : decompress comp body with
    | none => exact ⟨rfl, rfl, rfl, rfl⟩
    | some nar =>
      dsimp only
      split
      · exact ⟨rfl, rfl, rfl, rfl⟩
      · have hFilt : state.infos.filter (fun x => names cfg (Base32.encode (Sha256.hash nar)) x.1) = [] := by
          rw [List.filter_eq_nil_iff]
          intro item hMem
          have hF := noneWaiting item hMem
          simp [hDec] at hF
          simp [hF]
        rw [hFilt]
        dsimp only
        split
        · exact ⟨rfl, rfl, rfl, rfl⟩
        · split <;> exact ⟨rfl, rfl, rfl, rfl⟩

/-- Any refused request leaves the entire gateway state completely unchanged. -/
theorem refused_unchanged (cfg : Config) (decompress : Compression → Bytes → Option Bytes)
    {req : Request} {state next : State} {err : Error}
    (h : handle cfg decompress req state = (.refused err, next)) :
    next = state := by
  cases req with
  | get _ =>
    simp only [handle] at h
    split at h <;> cases h
  | head _ =>
    simp only [handle] at h
    split at h <;> cases h
  | delete hash =>
    simp only [handle] at h
    cases hDel : commitDelete cfg hash state with
    | ok _ => rw [hDel] at h; cases h
    | error _ => rw [hDel] at h; cases h; rfl
  | putNar fileHash comp body writerTokenId =>
    simp only [handle] at h
    split at h
    · cases h; rfl
    · cases hDec : decompress comp body with
      | none => rw [hDec] at h; cases h; rfl
      | some nar =>
        rw [hDec] at h
        dsimp only at h
        split at h
        · cases h; rfl
        · cases hW : state.infos.filter (fun x => names cfg (Base32.encode (Sha256.hash nar)) x.1) with
          | nil =>
            rw [hW] at h; dsimp only at h
            split at h
            · cases h
            · split at h <;> cases h; rfl
          | cons _ _ =>
            rw [hW] at h; dsimp only at h
            split at h
            · cases h; rfl
            · cases h
  | putNarinfo hash text writerTokenId =>
    simp only [handle] at h
    cases hRead : Narinfo.read cfg.storeDir text with
    | error _ => rw [hRead] at h; cases h; rfl
    | ok pair =>
      rw [hRead] at h
      dsimp only at h
      split at h
      · cases h; rfl
      · split at h
        · cases h; rfl
        · cases hSigs : newSignatures cfg state hash pair.1 with
          | cons first more =>
            rw [hSigs] at h; dsimp only at h
            cases hAdd : commitAddSignatures cfg hash (first :: more) state writerTokenId with
            | ok _ => rw [hAdd] at h; cases h
            | error _ => rw [hAdd] at h; cases h; rfl
          | nil =>
            rw [hSigs] at h; dsimp only at h
            split at h
            · cases h
            · cases hBody : ((state.nars.lookup pair.2.narHash).map (·.1)).or (serveNar state pair.2.narHash) with
              | some body =>
                rw [hBody] at h; dsimp only at h
                cases hPut : commitPut cfg text body state writerTokenId with
                | error _ => rw [hPut] at h; cases h; rfl
                | ok _ => rw [hPut] at h; cases h
              | none =>
                rw [hBody] at h; dsimp only at h
                split at h <;> cases h; rfl

/-- Malformed `Sig:` lines are rejected upfront with `.refused .badSignature`
leaving state untouched, regardless of whether the NAR has arrived yet. -/
theorem putNarinfo_rejects_invalid_signature (cfg : Config)
    (decompress : Compression → Bytes → Option Bytes)
    {hash text sig : Bytes} {uploaded : Narinfo} {facts : Narinfo.Facts} {state : State}
    (hRead : Narinfo.read cfg.storeDir text = .ok (uploaded, facts))
    (hHash : facts.path.hash = hash)
    (hSigIn : sig ∈ Narinfo.values Narinfo.keySig uploaded.lines)
    (hBad : Narinfo.validSignature sig = false) :
    handle cfg decompress (.putNarinfo hash text) state = (.refused .badSignature, state) := by
  have hNotAll : (Narinfo.values Narinfo.keySig uploaded.lines).all Narinfo.validSignature = false := by
    cases hAll : (Narinfo.values Narinfo.keySig uploaded.lines).all Narinfo.validSignature with
    | false => rfl
    | true =>
      have hT := List.all_eq_true.mp hAll sig hSigIn
      rw [hBad] at hT; cases hT
  simp [handle, hRead, hHash, hNotAll]

/-- Adding signatures to an existing live path emits a single new `WalEntry`
into `state.batch` reusing `held.contentId` and leaves `state.narsByContent`
completely untouched (zero pack / NAR re-upload!). -/
theorem putNarinfo_addSignature_reuses_contentId (cfg : Config) {hash : Bytes}
    {sigs : List Bytes} {state next : State} {held : CatalogEntry}
    {info : Narinfo} {facts : Narinfo.Facts} {writerTokenId : Digest}
    (hLive : liveRecord cfg state hash = some (held, info, facts))
    (hOk : commitAddSignatures cfg hash sigs state writerTokenId = .ok next) :
    next.narsByContent = state.narsByContent ∧
      ∃ e, next.batch.entries = state.batch.entries ++ [e] ∧
        e.ns = nixNamespace ∧ e.key = held.storePath.hash ∧ e.contentId = held.contentId := by
  unfold commitAddSignatures at hOk
  rw [hLive] at hOk
  dsimp only at hOk
  split at hOk
  · cases hOk
  · split at hOk
    · cases hOk
    · split at hOk
      · cases hOk
      · cases hOk
        exact ⟨rfl, _, rfl, rfl, rfl, rfl⟩

/-- An accepted HTTP `DELETE /<hash>.narinfo` emits a first-class
`EntryKind.tombstone` `WalEntry` (`kind = .tombstone`, `contentId = Wal.genesisHash`)
into `state.batch` without mutating permanent `state.recalls`, so re-uploading
the same `(nar, narinfo)` later cleanly supersedes the tombstone. -/
theorem delete_emits_tombstone (cfg : Config) {hash : Bytes} {state next : State}
    {held : CatalogEntry}
    (hFind : findLive state hash = some held)
    (hOk : commitDelete cfg hash state = .ok next) :
    next.recalls = state.recalls ∧
      (∃ e, next.batch.entries = state.batch.entries ++ [e] ∧
        e.ns = nixNamespace ∧ e.key = hash ∧
        e.contentId = Wal.genesisHash ∧ e.kind = .tombstone ∧
        e.attestedAt = state.now) ∧
      { held with deleted := true, deletedAt := some state.now } ∈ next.entries := by
  unfold commitDelete at hOk
  rw [hFind] at hOk
  dsimp only at hOk
  split at hOk
  · cases hOk
  · cases hOk
    refine ⟨rfl, ⟨_, rfl, rfl, rfl, rfl, rfl, rfl⟩, ?_⟩
    clear hFind
    induction state.entries with
    | nil => simp [upsertEntry]
    | cons hd tl ih =>
      unfold upsertEntry
      split
      · simp
      · split
        · simp
        · exact List.mem_cons_of_mem _ ih

private theorem bindingPayloadDigest_attestedAt_indep (domain : Domains.Domain)
    (e : Wal.WalEntry) (t : Nat) :
    bindingPayloadDigest domain { e with attestedAt := t } = bindingPayloadDigest domain e :=
  rfl

/-- **Same-Second Re-PUT Deterministically Beats Prior `DELETE` Tombstone
(`commitPut_after_delete_beats_tombstone`):**
If `commitDelete` emitted a tombstone on `facts.path.hash` at `tDel` (recording
`deleted := true, deletedAt := some tDel` as the matching entry in `state.entries`),
then any subsequent `commitPut` (even at the exact same wall-clock second
`state.now = tDel`!) emits a live `WalEntry` whose `attestedAt` satisfies
`tDel < liveEntry.attestedAt`, so `Provenance.variantBetter` deterministically
prefers the re-PUT live realization over the tombstone! -/
theorem commitPut_after_delete_beats_tombstone (cfg : Config) {text nar : Bytes}
    {info : Narinfo} {facts : Narinfo.Facts} {lit : Nar.Lit}
    {state next : State} {held : CatalogEntry} {tDel : Nat}
    {writerTokenId : Digest} {cosignerTokenIds : List Digest}
    (hAdmit : admit cfg text nar = .ok (info, facts, lit))
    (hFresh : holdsLive state facts.path.hash = false)
    (hMiss : missing cfg (holdsLive state) facts = none)
    (hDelEntry : state.entries.find? (fun e => e.storePath.hash == facts.path.hash && e.deleted) =
      some held)
    (hDelAt : held.deletedAt = some tDel)
    (hPut : commitPut cfg text nar state writerTokenId cosignerTokenIds = .ok next) :
    ∃ liveEntry, next.batch.entries = state.batch.entries ++ [liveEntry] ∧
      liveEntry.ns = nixNamespace ∧ liveEntry.key = facts.path.hash ∧
      liveEntry.kind = .live ∧ tDel < liveEntry.attestedAt := by
  unfold commitPut at hPut
  rw [hAdmit] at hPut
  dsimp only at hPut
  rw [hFresh, hMiss] at hPut
  simp only [Bool.false_eq_true, ↓reduceIte] at hPut
  split at hPut
  · cases hPut
  · cases hPut
    refine ⟨_, rfl, rfl, rfl, rfl, ?_⟩
    simp only [effectivePutAt, hDelEntry, Option.bind_some, hDelAt]
    omega

/-- Permanent recall entries in `state.recalls` fail closed on `commitPut` with
`.error .recalled` (never silently returning `200 OK` and leaking staged NARs). -/
theorem commitPut_rejects_recalled (cfg : Config) {text nar : Bytes}
    {info : Narinfo} {facts : Narinfo.Facts} {lit : Nar.Lit} {state : State}
    (hAdmit : admit cfg text nar = .ok (info, facts, lit))
    (hFresh : holdsLive state facts.path.hash = false)
    (hMiss : missing cfg (holdsLive state) facts = none)
    (hRec :
      let cid := narContentId nar
      let narRef := (Format.Manifest.store nar).1
      let refs := resolvePinnedRefs state facts cid
      let walEntry : Wal.WalEntry := {
        ns := nixNamespace, key := facts.path.hash, contentId := cid,
        metadata := mkNixWalMeta facts.path text refs narRef, attestedAt := state.now
      }
      isEntryRecalled state.recalls {
        storePath := facts.path, narinfo := text, contentId := cid,
        narContentRef := narRef,
        narHash := facts.narHash, narSize := facts.narSize, refs := refs,
        payloadHashes := [bindingPayloadDigest state.domain walEntry], deleted := false
      } = true) :
    commitPut cfg text nar state = .error .recalled := by
  unfold commitPut
  rw [hAdmit]
  dsimp only
  rw [hFresh, hMiss]
  simp only [Bool.false_eq_true, ↓reduceIte]
  have hPh :
      bindingPayloadDigest state.domain {
        ns := nixNamespace, key := facts.path.hash, contentId := narContentId nar,
        metadata := mkNixWalMeta facts.path text
          (resolvePinnedRefs state facts (narContentId nar)) (Format.Manifest.store nar).1,
        attestedAt := effectivePutAt state facts.path.hash
      } =
      bindingPayloadDigest state.domain {
        ns := nixNamespace, key := facts.path.hash, contentId := narContentId nar,
        metadata := mkNixWalMeta facts.path text
          (resolvePinnedRefs state facts (narContentId nar)) (Format.Manifest.store nar).1,
        attestedAt := state.now
      } := rfl
  rw [hPh]
  simp [hRec]

/-- **Token Recall Enforcement (`nix_serve_honors_token_recall`):**
When `state.recalls` contains a `.tokenId tokId exp` recall entry:
1. Every catalog entry written by `tokId` satisfies `isEntryRecalled = true`
   and is excluded from `liveEntries state`.
2. Any `commitPut` with `writerTokenId = tokId` (when not already held live and
   with no missing references) fails closed with `.error .recalled`. -/
theorem nix_serve_honors_token_recall (state : State) {r : Provenance.RecallEntry}
    {tokId : Digest} {exp : Nat}
    (hMem : r ∈ state.recalls) (hTarget : r.target = .tokenId tokId exp) :
    (∀ e, e.writerTokenId = tokId →
      isEntryRecalled state.recalls e = true ∧ e ∉ liveEntries state) ∧
    (∀ (cfg : Config) {text nar : Bytes} {info : Narinfo} {facts : Narinfo.Facts} {lit : Nar.Lit},
      admit cfg text nar = .ok (info, facts, lit) →
      holdsLive state facts.path.hash = false →
      missing cfg (holdsLive state) facts = none →
      commitPut cfg text nar state tokId = .error .recalled) := by
  have hRecOf : ∀ e : CatalogEntry, e.writerTokenId = tokId →
      isEntryRecalled state.recalls e = true := by
    intro e hTok
    simp only [isEntryRecalled, List.any_eq_true]
    exact ⟨r, hMem, by simp [hTarget, hTok]⟩
  refine ⟨?_, ?_⟩
  · intro e hTok
    have hRec := hRecOf e hTok
    refine ⟨hRec, ?_⟩
    simp [liveEntries, hRec]
  · intro cfg text nar info facts lit hAdmit hFresh hMiss
    unfold commitPut
    rw [hAdmit]
    dsimp only
    rw [hFresh, hMiss]
    simp only [Bool.false_eq_true, ↓reduceIte]
    have hRec : isEntryRecalled state.recalls {
      storePath := facts.path
      narinfo := text
      contentId := narContentId nar
      narContentRef := (Format.Manifest.store nar).1
      narHash := facts.narHash
      narSize := facts.narSize
      refs := resolvePinnedRefs state facts (narContentId nar)
      payloadHashes := [bindingPayloadDigest state.domain {
        ns := nixNamespace, key := facts.path.hash, contentId := narContentId nar,
        metadata := mkNixWalMeta facts.path text
          (resolvePinnedRefs state facts (narContentId nar))
          (Format.Manifest.store nar).1,
        attestedAt := effectivePutAt state facts.path.hash
      }]
      writerTokenId := tokId
      cosignerTokenIds := []
      deleted := false
      deletedAt := none
    } = true := hRecOf _ rfl
    simp [hRec]

/-- **Co-Signer Token Recall Enforcement (`nix_serve_honors_cosigner_token_recall`):**
When `state.recalls` contains a `.tokenId tokId exp` recall entry:
1. Every catalog entry co-signed by `tokId` (`tokId ∈ e.cosignerTokenIds`)
   satisfies `isEntryRecalled state.recalls e = true` and is excluded from
   `liveEntries state`.
2. Any `commitAddSignatures` with `writerTokenId = tokId` over a live record
   and valid signatures fails closed with `.error .recalled`. -/
theorem nix_serve_honors_cosigner_token_recall (state : State) {r : Provenance.RecallEntry}
    {tokId : Digest} {exp : Nat}
    (hMem : r ∈ state.recalls) (hTarget : r.target = .tokenId tokId exp) :
    (∀ e, tokId ∈ e.cosignerTokenIds →
      isEntryRecalled state.recalls e = true ∧ e ∉ liveEntries state) ∧
    (∀ (cfg : Config) {hash : Bytes} {sigs : List Bytes}
      {held : CatalogEntry} {info : Narinfo} {facts : Narinfo.Facts},
      liveRecord cfg state hash = some (held, info, facts) →
      sigs.all Narinfo.validSignature = true →
      commitAddSignatures cfg hash sigs state tokId = .error .recalled) := by
  refine ⟨?_, ?_⟩
  · intro e hCos
    have hRec : isEntryRecalled state.recalls e = true := by
      simp only [isEntryRecalled, List.any_eq_true]
      exact ⟨r, hMem, by simp [hTarget, hCos]⟩
    refine ⟨hRec, ?_⟩
    simp [liveEntries, hRec]
  · intro cfg hash sigs held info facts hLive hSigs
    have hTokRev : (Provenance.RecallSet.mk state.recalls).isTokenRevoked tokId = true := by
      simp only [Provenance.RecallSet.isTokenRevoked, List.any_eq_true]
      exact ⟨r, hMem, by simp [hTarget]⟩
    unfold commitAddSignatures
    rw [hLive]
    simp [hSigs, hTokRev]

private theorem find_upsertNar (cid : Digest) (nar : Bytes) :
    ∀ xs : List (Digest × Bytes), (upsertNar cid nar xs).find? (fun p => p.1 == cid) = some (cid, nar)
  | [] => by simp [upsertNar]
  | hd :: tl => by
    unfold upsertNar
    cases hEq : (cid == hd.1) with
    | true => simp
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      split
      · simp
      · have hNe : (hd.1 == cid) = false := by
          cases hRev : (hd.1 == cid) with
          | false => rfl
          | true =>
            have : cid = hd.1 := (beq_iff_eq.mp hRev).symm
            simp [this] at hEq
        simp [hNe, find_upsertNar cid nar tl]

private theorem mem_upsertEntry (e : CatalogEntry) :
    ∀ xs : List CatalogEntry, e ∈ upsertEntry e xs
  | [] => by simp [upsertEntry]
  | hd :: tl => by
    unfold upsertEntry
    split
    · simp
    · split
      · simp
      · exact List.mem_cons_of_mem _ (mem_upsertEntry e tl)

/-- **Staged Co-Signer Revocation Recalls Committed Entry
(`staged_cosigner_revocation_recalls_committed_entry`):**
When uploader 1 stages `text₁` with `tok₁` and uploader 2 (`tok₂ ≠ tok₁`) merges
additional `Sig:` lines via `stageInfo` (`mergeStagedInfo cfg text₁ text₂ ≠ text₁`):
1. `stageInfo` records `tok₂` in the staged entry's `cosignerTokenIds`.
2. When that staged entry commits via `commitPut`, the resulting `CatalogEntry`
   retains `tok₂ ∈ e.cosignerTokenIds`, so revoking `tok₂` in `recalls` both
   blocks commit (`.error .recalled`) and hides any already-committed entry
   from `liveEntries`! -/
theorem staged_cosigner_revocation_recalls_committed_entry (cfg : Config)
    {text₁ text₂ nar : Bytes} {k : Bytes × Bytes × Option Bytes}
    {ts₁ ts₂ : Nat} {tok₁ tok₂ : Digest}
    (hK1 : infoKey cfg text₁ = some k) (hK2 : infoKey cfg text₂ = some k)
    (hMerged : mergeStagedInfo cfg text₁ text₂ ≠ text₁)
    (hDiffTok : tok₂ ≠ tok₁) :
    let staged1 := stageInfo cfg [] text₁ ts₁ tok₁
    let staged2 := stageInfo cfg staged1 text₂ ts₂ tok₂
    staged2 = [(mergeStagedInfo cfg text₁ text₂, ts₁, tok₁, [tok₂])] ∧
    (∀ (state next : State) {info : Narinfo} {facts : Narinfo.Facts} {lit : Nar.Lit},
      admit cfg (mergeStagedInfo cfg text₁ text₂) nar = .ok (info, facts, lit) →
      holdsLive state facts.path.hash = false →
      missing cfg (holdsLive state) facts = none →
      commitPut cfg (mergeStagedInfo cfg text₁ text₂) nar state tok₁ [tok₂] = .ok next →
      ∃ e ∈ next.entries, tok₂ ∈ e.cosignerTokenIds ∧
        ∀ (r : Provenance.RecallEntry) (exp : Nat), r.target = .tokenId tok₂ exp →
          isEntryRecalled (r :: next.recalls) e = true ∧
          e ∉ liveEntries { next with recalls := r :: next.recalls }) := by
  refine ⟨?_, ?_⟩
  · simp [stageInfo, hK1, hK2, replaceFirstInfo, hMerged, hDiffTok]
  · intro state next info facts lit hAdmit hFresh hMiss hPut
    unfold commitPut at hPut
    rw [hAdmit] at hPut
    dsimp only at hPut
    rw [hFresh, hMiss] at hPut
    simp only [Bool.false_eq_true, ↓reduceIte] at hPut
    split at hPut
    · cases hPut
    · cases hPut
      let ce : CatalogEntry := {
        storePath := facts.path, narinfo := mergeStagedInfo cfg text₁ text₂,
        contentId := narContentId nar, narContentRef := (Format.Manifest.store nar).1,
        narHash := facts.narHash, narSize := facts.narSize,
        refs := resolvePinnedRefs state facts (narContentId nar),
        payloadHashes := [bindingPayloadDigest state.domain {
          ns := nixNamespace, key := facts.path.hash, contentId := narContentId nar,
          metadata := mkNixWalMeta facts.path (mergeStagedInfo cfg text₁ text₂)
            (resolvePinnedRefs state facts (narContentId nar)) (Format.Manifest.store nar).1,
          attestedAt := effectivePutAt state facts.path.hash
        }],
        writerTokenId := tok₁, cosignerTokenIds := [tok₂], deleted := false, deletedAt := none
      }
      refine ⟨ce, mem_upsertEntry ce state.entries, List.mem_cons_self, fun r exp hTgt => ?_⟩
      have hRec : isEntryRecalled (r :: state.recalls) ce = true := by
        simp [isEntryRecalled, ce, hTgt]
      exact ⟨hRec, by simp [liveEntries, hRec]⟩

private theorem serveNar_after_commitPut {cfg : Config} {text nar : Bytes}
    {info : Narinfo} {facts : Narinfo.Facts} {lit : Nar.Lit} {state next : State}
    {writerTokenId : Digest}
    (hAdmit : admit cfg text nar = .ok (info, facts, lit))
    (hFresh : holdsLive state facts.path.hash = false)
    (hMiss : missing cfg (holdsLive state) facts = none)
    (hOk : commitPut cfg text nar state writerTokenId = .ok next) :
    (serveNar next facts.narHash).isSome = true := by
  obtain ⟨_, _, hSha, hLen⟩ := admit_ok hAdmit
  unfold commitPut at hOk
  rw [hAdmit] at hOk
  dsimp only at hOk
  rw [hFresh, hMiss] at hOk
  simp only [Bool.false_eq_true, ↓reduceIte] at hOk
  split at hOk
  · cases hOk
  · rename_i hNotRec
    have hNotRecF := Bool.eq_false_iff.mpr hNotRec
    cases hOk
    let cid := narContentId nar
    let narRef := (Format.Manifest.store nar).1
    let refs := resolvePinnedRefs state facts cid
    let walEntry : Wal.WalEntry := {
      ns := nixNamespace, key := facts.path.hash, contentId := cid,
      metadata := mkNixWalMeta facts.path text refs narRef,
      attestedAt := effectivePutAt state facts.path.hash
    }
    let catEntry : CatalogEntry := {
      storePath := facts.path
      narinfo := text
      contentId := cid
      narContentRef := narRef
      narHash := facts.narHash
      narSize := facts.narSize
      refs := refs
      payloadHashes := [bindingPayloadDigest state.domain walEntry]
      writerTokenId := writerTokenId
      deleted := false
    }
    have hInLive : catEntry ∈ liveEntries { state with
        entries := upsertEntry catEntry state.entries
        narsByContent := upsertNar cid nar state.narsByContent
        batch := state.batch.stageEntry walEntry [] } := by
      refine List.mem_filter.mpr ⟨mem_upsertEntry catEntry state.entries, ?_⟩
      simpa [catEntry, walEntry, cid, narRef, refs] using hNotRecF
    unfold serveNar
    refine List.findSome?_isSome_iff.mpr ⟨catEntry, hInLive, ?_⟩
    dsimp only [catEntry, cid]
    simp only [beq_self_eq_true, ↓reduceIte]
    rw [find_upsertNar]
    simp [hSha, hLen]

/-- **Upload Order Independence (`upload_either_order`):**
For a new (or previously tombstoned) store path starting from clean staging
(`state.nars = []`, `state.infos = []`) whose archive is not yet served,
whenever `commitPut cfg text nar state tokInfo = .ok committed`, uploading the
uncompressed NAR under `tokNar` then the narinfo under `tokInfo` produces the
EXACT same gateway state (attributed to `tokInfo`, with identical `entries`,
`narsByContent`, WAL `batch`, `recalls`, and empty staging) as uploading the
narinfo under `tokInfo` then the NAR under `tokNar`! -/
theorem upload_either_order (cfg : Config) {text nar : Bytes}
    {info : Narinfo} {facts : Narinfo.Facts} {lit : Nar.Lit} {state committed : State}
    (tokNar tokInfo : Digest)
    (hNarsEmpty : state.nars = [])
    (hInfosEmpty : state.infos = [])
    (hCapNar : 0 < cfg.maxStagedNars)
    (hCapKey : 0 < cfg.maxStagedPerKey)
    (hCapInfo : 0 < cfg.maxStagedInfos)
    (hAdmit : admit cfg text nar = .ok (info, facts, lit))
    (hFresh : holdsLive state facts.path.hash = false)
    (hUnserved : serveNar state facts.narHash = none)
    (hMiss : missing cfg (holdsLive state) facts = none)
    (hCommit : commitPut cfg text nar state tokInfo = .ok committed) :
    let stepNarFirst :=
      let s1 := (handle cfg plainDecompress (.putNar facts.narHash .none nar tokNar) state).2
      (handle cfg plainDecompress (.putNarinfo facts.path.hash text tokInfo) s1).2
    let stepInfoFirst :=
      let s1 := (handle cfg plainDecompress (.putNarinfo facts.path.hash text tokInfo) state).2
      (handle cfg plainDecompress (.putNar facts.narHash .none nar tokNar) s1).2
    stepNarFirst = committed ∧ stepInfoFirst = committed := by
  obtain ⟨hRead, hParse, hSha, hLen⟩ := admit_ok hAdmit
  have hSigsOk := admit_validSignatures hAdmit
  have hLiveRecNone : liveRecord cfg state facts.path.hash = none := by
    unfold liveRecord
    have hFindNone : findLive state facts.path.hash = none := by
      simpa [holdsLive, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none] using hFresh
    simp [hFindNone]
  have hNewSigsNil : newSignatures cfg state facts.path.hash info = [] := by
    simp [newSignatures, hLiveRecNone]
  let cid := narContentId nar
  let narRef := (Format.Manifest.store nar).1
  let refs := resolvePinnedRefs state facts cid
  let walEntry : Wal.WalEntry := {
    ns := nixNamespace, key := facts.path.hash, contentId := cid,
    metadata := mkNixWalMeta facts.path text refs narRef,
    attestedAt := effectivePutAt state facts.path.hash
  }
  let catEntry : CatalogEntry := {
    storePath := facts.path, narinfo := text, contentId := cid,
    narContentRef := narRef,
    narHash := facts.narHash, narSize := facts.narSize, refs := refs,
    payloadHashes := [bindingPayloadDigest state.domain walEntry],
    writerTokenId := tokInfo, cosignerTokenIds := [], deleted := false, deletedAt := none
  }
  have hNotRec : isEntryRecalled state.recalls catEntry = false := by
    unfold commitPut at hCommit
    rw [hAdmit] at hCommit; dsimp only at hCommit
    rw [hFresh, hMiss] at hCommit; simp only [Bool.false_eq_true, ↓reduceIte] at hCommit
    split at hCommit
    · cases hCommit
    · rename_i hF; exact Bool.eq_false_iff.mpr hF
  have hCommittedEq : committed =
      { state with
        entries := upsertEntry catEntry state.entries
        narsByContent := upsertNar cid nar state.narsByContent
        batch := state.batch.stageEntry walEntry [] } := by
    unfold commitPut at hCommit
    rw [hAdmit] at hCommit
    dsimp only at hCommit
    rw [hFresh, hMiss] at hCommit
    simp only [Bool.false_eq_true, ↓reduceIte] at hCommit
    change (if isEntryRecalled state.recalls catEntry = true then Except.error Error.recalled else _) = _ at hCommit
    rw [hNotRec] at hCommit
    simp only [Bool.false_eq_true, ↓reduceIte, Except.ok.injEq] at hCommit
    exact hCommit.symm
  have hCommittedStaging : committed.nars = [] ∧ committed.infos = [] := by
    rw [hCommittedEq]; exact ⟨hNarsEmpty, hInfosEmpty⟩
  have hNarServed : (serveNar committed facts.narHash).isSome = true :=
    serveNar_after_commitPut hAdmit hFresh hMiss hCommit
  have hServeNoneF : (serveNar committed facts.narHash).isNone = false := by
    cases hS : serveNar committed facts.narHash with
    | none => simp [hS] at hNarServed
    | some _ => rfl
  have hNarFirst :
      (handle cfg plainDecompress (.putNarinfo facts.path.hash text tokInfo)
        (handle cfg plainDecompress (.putNar facts.narHash .none nar tokNar) state).2).2 = committed := by
    have hS1 : (handle cfg plainDecompress (.putNar facts.narHash .none nar tokNar) state).2 =
        { state with nars := [(facts.narHash, nar, state.now, tokNar)] } := by
      simp [handle, hSha, plainDecompress, hParse, hInfosEmpty, hUnserved,
        canStageNar, hNarsEmpty, hCapNar, stageNar]
    rw [hS1]
    have hCommitOnS1 : commitPut cfg text nar
        { state with nars := [(facts.narHash, nar, state.now, tokNar)] } tokInfo =
        .ok { committed with nars := [(facts.narHash, nar, state.now, tokNar)] } := by
      unfold commitPut
      rw [hAdmit]
      dsimp only
      have hHoldsEq : holdsLive { state with nars := [(facts.narHash, nar, state.now, tokNar)] } =
          holdsLive state := rfl
      rw [hHoldsEq, hFresh, hMiss]
      simp only [Bool.false_eq_true, ↓reduceIte]
      change (if isEntryRecalled state.recalls catEntry = true then Except.error Error.recalled else _) = _
      rw [hNotRec]
      simp only [Bool.false_eq_true, ↓reduceIte, Except.ok.injEq]
      rw [hCommittedEq]
      rfl
    have hLookup : (([(facts.narHash, nar, state.now, tokNar)] :
        List (Bytes × Bytes × Nat × Digest)).lookup facts.narHash).map (·.1) = some nar := by
      simp [List.lookup]
    have hSettleEmpty : settleStaged cfg [(facts.narHash, nar, state.now, tokNar)] []
        { committed with nars := [(facts.narHash, nar, state.now, tokNar)], infos := [] } =
        ({ committed with nars := [(facts.narHash, nar, state.now, tokNar)], infos := [] }, []) := by
      simp [settleStaged, settleStagedLoop, settleStagedPass]
    simp only [handle, hRead, ne_eq, not_true_eq_false, ↓reduceIte, hSigsOk, Bool.not_true]
    change (match newSignatures cfg state facts.path.hash info with
      | first :: more =>
        (match commitAddSignatures cfg facts.path.hash (first :: more)
            { state with nars := [(facts.narHash, nar, state.now, tokNar)] } tokInfo with
          | .ok next => (Response.done, prune next)
          | .error refusal =>
            (Response.refused refusal, { state with nars := [(facts.narHash, nar, state.now, tokNar)] }))
      | [] =>
        if holdsLive state facts.path.hash = true then
          (Response.done, { state with nars := [(facts.narHash, nar, state.now, tokNar)] })
        else match (([(facts.narHash, nar, state.now, tokNar)] :
            List (Bytes × Bytes × Nat × Digest)).lookup facts.narHash).map (fun p : Bytes × Nat × Digest => p.1)
            |>.or (serveNar state facts.narHash) with
          | some body =>
            match commitPut cfg text body
                { state with nars := [(facts.narHash, nar, state.now, tokNar)] } tokInfo with
            | .error refusal =>
              (Response.refused refusal, { state with nars := [(facts.narHash, nar, state.now, tokNar)] })
            | .ok state1 =>
              let (state2, infos2) := settleStaged cfg state1.nars state1.infos state1
              (Response.done, prune { state2 with infos := infos2 })
          | none =>
            if canStageInfo cfg state.infos text then
              (Response.done, { state with
                nars := [(facts.narHash, nar, state.now, tokNar)]
                infos := stageInfo cfg state.infos text state.now tokInfo })
            else (Response.refused .stagingFull,
              { state with nars := [(facts.narHash, nar, state.now, tokNar)] })).2 = committed
    rw [hNewSigsNil, hFresh, hLookup, Option.some_or]
    dsimp only
    rw [hCommitOnS1]
    dsimp only
    rw [hCommittedStaging.2, hSettleEmpty]
    simp only [Bool.false_eq_true, ↓reduceIte, prune]
    have hServeP : (serveNar
        { committed with
          nars := [(facts.narHash, nar, state.now, tokNar)]
          infos := [] } facts.narHash).isNone = false :=
      hServeNoneF
    simp only [List.filter_cons, hServeP, Bool.false_eq_true, ↓reduceIte, List.filter_nil]
    cases committed with
    | mk entries nbc batch recalls nars infos now domain =>
      simp only at hCommittedStaging
      obtain ⟨rfl, rfl⟩ := hCommittedStaging
      rfl
  have hInfoFirst :
      (handle cfg plainDecompress (.putNar facts.narHash .none nar tokNar)
        (handle cfg plainDecompress (.putNarinfo facts.path.hash text tokInfo) state).2).2 = committed := by
    have hS1 : (handle cfg plainDecompress (.putNarinfo facts.path.hash text tokInfo) state).2 =
        { state with infos := [(text, state.now, tokInfo, [])] } := by
      simp [handle, hRead, hSigsOk, hNewSigsNil, hFresh, hNarsEmpty, hUnserved,
        stageInfo, infoKey, hInfosEmpty, canStageInfo, stagedCountFor, hCapKey, hCapInfo]
    rw [hS1]
    have hNames : names cfg facts.narHash text = true := by simp [names, hRead]
    have hCommitOnS1 : commitPut cfg text nar
        { state with infos := [(text, state.now, tokInfo, [])] } tokInfo =
        .ok { committed with infos := [(text, state.now, tokInfo, [])] } := by
      unfold commitPut
      rw [hAdmit]
      dsimp only
      have hHoldsEq : holdsLive { state with infos := [(text, state.now, tokInfo, [])] } =
          holdsLive state := rfl
      rw [hHoldsEq, hFresh, hMiss]
      simp only [Bool.false_eq_true, ↓reduceIte]
      change (if isEntryRecalled state.recalls catEntry = true then Except.error Error.recalled else _) = _
      rw [hNotRec]
      simp only [Bool.false_eq_true, ↓reduceIte, Except.ok.injEq]
      rw [hCommittedEq]
      rfl
    have hSettle : settleWaiting cfg nar [(text, state.now, tokInfo, [])]
        { state with infos := [(text, state.now, tokInfo, [])] } =
        ({ committed with infos := [(text, state.now, tokInfo, [])] }, []) := by
      simp [settleWaiting, settleWaitingLoop, settleWaitingPass, hCommitOnS1]
    simp only [handle, hSha, ne_eq, not_true_eq_false, ↓reduceIte, plainDecompress, hParse,
      Option.isNone_some, Bool.false_eq_true, List.filter_cons, hNames, List.filter_nil, hSettle]
    have hServeN : (serveNar { committed with infos := [(text, state.now, tokInfo, [])] }
        facts.narHash).isNone = false :=
      hServeNoneF
    have hServeS : (serveNar { committed with infos := [(text, state.now, tokInfo, [])] }
        facts.narHash).isSome = true :=
      hNarServed
    rw [hServeN, hServeS, hCommittedStaging.1]
    simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte, Bool.not_true, List.nil_append,
      settleStaged, settleStagedLoop, settleStagedPass, List.foldl_nil, prune]
    cases committed with
    | mk entries nbc batch recalls nars infos now domain =>
      simp only at hCommittedStaging
      obtain ⟨rfl, rfl⟩ := hCommittedStaging
      rfl
  exact ⟨hNarFirst, hInfoFirst⟩

/-! ## Staging Bounds & Expiry Invariants -/

/-- Per-`(storePathHash, narHash)` staging bound invariant. -/
def StagedPerKeyBounded (cfg : Config) (infos : List StagedInfo) : Prop :=
  ∀ pathHash narHash, stagedCountFor cfg infos pathHash narHash ≤ cfg.maxStagedPerKey

/-- Global staging cardinality bound invariant. -/
def StagedGlobalBounded (cfg : Config) (state : State) : Prop :=
  state.infos.length ≤ cfg.maxStagedInfos ∧ state.nars.length ≤ cfg.maxStagedNars

private theorem length_replaceFirstInfo_le (pred : StagedInfo → Bool)
    (update : StagedInfo → StagedInfo) :
    ∀ xs : List StagedInfo, (replaceFirstInfo pred update xs).length ≤ xs.length
  | [] => Nat.le_refl 0
  | item :: rest => by
    unfold replaceFirstInfo
    split
    · simp only [List.length_cons]
      exact Nat.succ_le_succ (List.length_filter_le _ _)
    · simp only [List.length_cons]
      exact Nat.succ_le_succ (length_replaceFirstInfo_le pred update rest)

private theorem length_filter_filter_le {α : Type} (p q : α → Bool) :
    ∀ xs : List α, ((xs.filter q).filter p).length ≤ (xs.filter p).length
  | [] => Nat.le_refl 0
  | y :: ys => by
    have ih := length_filter_filter_le p q ys
    cases hq : q y <;> cases hp : p y <;>
      simp only [List.filter_cons, hq, hp, Bool.false_eq_true, ↓reduceIte, List.length_cons] <;> omega

private theorem count_replaceFirstInfo_le (pred p : StagedInfo → Bool)
    (update : StagedInfo → StagedInfo)
    (hPres : ∀ x, pred x = true → p (update x) = p x) :
    ∀ xs : List StagedInfo,
      ((replaceFirstInfo pred update xs).filter p).length ≤ (xs.filter p).length
  | [] => Nat.le_refl 0
  | item :: rest => by
    unfold replaceFirstInfo
    cases hPr : pred item with
    | true =>
      simp only [↓reduceIte, List.filter_cons, hPres item hPr]
      have hSub := length_filter_filter_le p (!pred ·) rest
      cases hp : p item <;> simp only [Bool.false_eq_true, ↓reduceIte, List.length_cons] <;> omega
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, List.filter_cons]
      have ih := count_replaceFirstInfo_le pred p update hPres rest
      cases hp : p item <;> simp only [Bool.false_eq_true, ↓reduceIte, List.length_cons] <;> omega

private theorem infoBaseKey_mergeStagedInfo (cfg : Config) (existing incoming : Bytes)
    {k : Bytes × Bytes × Option Bytes}
    (hEx : infoKey cfg existing = some k) (hInc : infoKey cfg incoming = some k) :
    infoBaseKey cfg (mergeStagedInfo cfg existing incoming) = infoBaseKey cfg existing := by
  unfold infoKey at hEx hInc
  cases hR1 : Narinfo.read cfg.storeDir existing with
  | error _ => simp [hR1] at hEx
  | ok p1 =>
    cases hR2 : Narinfo.read cfg.storeDir incoming with
    | error _ => simp [hR2] at hInc
    | ok p2 =>
      rw [hR1] at hEx; rw [hR2] at hInc
      simp only [Option.some.injEq] at hEx hInc
      have hEq : (p1.2.path.hash, p1.2.narHash, Narinfo.fingerprint cfg.storeDir p1.1.lines) =
          (p2.2.path.hash, p2.2.narHash, Narinfo.fingerprint cfg.storeDir p2.1.lines) :=
        hEx.trans hInc.symm
      have hFp : Narinfo.fingerprint cfg.storeDir p2.1.lines =
          Narinfo.fingerprint cfg.storeDir p1.1.lines := (Prod.mk.inj (Prod.mk.inj hEq).2).2.symm
      have hTextEq : p1.1.text = existing := by
        unfold Narinfo.read at hR1
        cases hP : Narinfo.parse existing with
        | none => simp [hP] at hR1
        | some pr =>
          simp only [hP] at hR1
          cases hC : Narinfo.check cfg.storeDir pr.lines with
          | error _ => simp [hC] at hR1
          | ok _ =>
            simp only [hC, Except.ok.injEq] at hR1
            have h1 : pr = p1.1 := congrArg Prod.fst hR1
            exact h1 ▸ (Narinfo.parse_sound hP).1
      have hReadFold : ∀ (sigs : List Bytes) (info : Narinfo),
          Narinfo.read cfg.storeDir info.text = .ok (info, p1.2) →
          (∀ s ∈ sigs, Narinfo.CleanValue s) →
          Narinfo.read cfg.storeDir (sigs.foldl Narinfo.addSignature info).text =
            .ok (sigs.foldl Narinfo.addSignature info, p1.2) := by
        intro sigs
        induction sigs with
        | nil => intro info hR _; exact hR
        | cons s ss ih =>
          intro info hR hClean
          exact ih _ (Narinfo.read_addSignature hR (hClean s List.mem_cons_self))
            (fun x hx => hClean x (List.mem_cons_of_mem _ hx))
      have hCleanExtras : ∀ s ∈
          ((Narinfo.values Narinfo.keySig p2.1.lines).filter fun s =>
            Narinfo.validSignature s && !(Narinfo.values Narinfo.keySig p1.1.lines).contains s).eraseDups,
          Narinfo.CleanValue s := by
        intro s hs
        have hFilt := List.mem_filter.mp (List.mem_eraseDups.mp hs)
        exact Narinfo.validSignature_oneLine (Bool.and_eq_true _ _ |>.mp hFilt.2).1
      have hMergedRead := hReadFold _ p1.1 (hTextEq ▸ hR1) hCleanExtras
      simp only [mergeStagedInfo, hR1, hR2, hFp, ↓reduceIte, infoBaseKey, hMergedRead]

/-- Staging a narinfo when `canStageInfo` permits it preserves `StagedPerKeyBounded`. -/
theorem staged_per_key_bounded (cfg : Config) {infos : List StagedInfo}
    {text : Bytes} {now : Nat} {writerTokenId : Digest}
    (hBound : StagedPerKeyBounded cfg infos)
    (hCan : canStageInfo cfg infos text = true) :
    StagedPerKeyBounded cfg (stageInfo cfg infos text now writerTokenId) := by
  intro pathHash narHash
  unfold canStageInfo at hCan
  unfold stageInfo
  cases hK : infoKey cfg text with
  | some k =>
    rw [hK] at hCan
    dsimp only at hCan ⊢
    split at hCan
    · rename_i hAny
      simp only [hAny, ↓reduceIte]
      unfold stagedCountFor
      refine Nat.le_trans (count_replaceFirstInfo_le _ _ _ ?_ infos) (hBound pathHash narHash)
      intro x hx
      simp only [beq_iff_eq] at hx
      rw [infoBaseKey_mergeStagedInfo cfg x.1 text hx hK]
    · rename_i hNotAny
      have hNotAnyF : (infos.any fun item => infoKey cfg item.1 == some k) = false :=
        Bool.eq_false_iff.mpr hNotAny
      simp only [hNotAnyF, Bool.false_eq_true, ↓reduceIte]
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hCan
      have hBase : infoBaseKey cfg text = some (k.1, k.2.1) := by
        unfold infoKey at hK; unfold infoBaseKey
        cases hR : Narinfo.read cfg.storeDir text with
        | error _ => simp [hR] at hK
        | ok p => rw [hR] at hK; cases hK; rfl
      unfold stagedCountFor
      rw [List.filter_append, List.length_append]
      simp only [List.filter_cons, hBase, List.filter_nil]
      by_cases hEq : (k.1, k.2.1) = (pathHash, narHash)
      · obtain ⟨rfl, rfl⟩ := Prod.mk.inj hEq
        simp only [beq_self_eq_true, ↓reduceIte, List.length_singleton]
        exact hCan.1
      · have hB : (some (k.1, k.2.1) == some (pathHash, narHash)) = false := by
          simp [hEq]
        rw [hB]
        simpa [stagedCountFor] using hBound pathHash narHash
  | none =>
    rw [hK] at hCan
    dsimp only at hCan ⊢
    split at hCan
    · rename_i hAny
      simp only [hAny, ↓reduceIte]
      unfold stagedCountFor
      refine Nat.le_trans (count_replaceFirstInfo_le _ _ _ ?_ infos) (hBound pathHash narHash)
      intro x hx
      simp only [beq_iff_eq] at hx
      rw [hx]
    · rename_i hNotAny
      have hNotAnyF : (infos.any fun item => item.1 == text) = false :=
        Bool.eq_false_iff.mpr hNotAny
      simp only [hNotAnyF, Bool.false_eq_true, ↓reduceIte]
      have hBase : infoBaseKey cfg text = none := by
        unfold infoKey at hK; unfold infoBaseKey
        cases hR : Narinfo.read cfg.storeDir text with
        | error _ => rfl
        | ok _ => simp [hR] at hK
      unfold stagedCountFor
      rw [List.filter_append, List.length_append]
      simpa [hBase, stagedCountFor] using hBound pathHash narHash

private theorem length_stageNar_le (cfg : Config) {nars : List (Bytes × Bytes × Nat × Digest)}
    {narHash nar : Bytes} {now : Nat} {writerTokenId : Digest}
    (hBound : nars.length ≤ cfg.maxStagedNars)
    (hCan : canStageNar cfg nars narHash = true) :
    (stageNar nars narHash nar now writerTokenId).length ≤ cfg.maxStagedNars := by
  unfold canStageNar at hCan
  unfold stageNar
  split at hCan
  · rename_i hAny
    obtain ⟨item, hMem, hEq⟩ := List.any_eq_true.mp hAny
    have hEq' : item.1 = narHash := beq_iff_eq.mp hEq
    have hLt : (nars.filter (·.1 ≠ narHash)).length < nars.length := by
      have hDrop : ∀ xs : List (Bytes × Bytes × Nat × Digest),
          item ∈ xs → (xs.filter (·.1 ≠ narHash)).length < xs.length := by
        intro xs
        induction xs with
        | nil => intro h; cases h
        | cons hd tl ih =>
          intro h
          simp only [List.filter_cons, List.length_cons]
          rcases List.mem_cons.mp h with rfl | hTl
          · simp [hEq']
            exact Nat.lt_succ_of_le (List.length_filter_le _ _)
          · have hI := ih hTl
            cases hNe : decide (hd.1 ≠ narHash) <;>
              simp only [Bool.false_eq_true, ↓reduceIte, List.length_cons] <;> omega
      exact hDrop nars hMem
    simp only [List.length_cons]
    omega
  · simp only [decide_eq_true_eq] at hCan
    simp only [List.length_cons]
    have hLe := List.length_filter_le
      (fun x : Bytes × Bytes × Nat × Digest => decide (x.1 ≠ narHash)) nars
    omega

/-- Staging a narinfo or archive when `canStageInfo`/`canStageNar` permits it
preserves `StagedGlobalBounded`. -/
theorem staged_global_bounded (cfg : Config) {state : State}
    (hBound : StagedGlobalBounded cfg state) :
    (∀ text tokId, canStageInfo cfg state.infos text = true →
      StagedGlobalBounded cfg
        { state with infos := stageInfo cfg state.infos text state.now tokId }) ∧
    (∀ narHash nar tokId, canStageNar cfg state.nars narHash = true →
      StagedGlobalBounded cfg
        { state with nars := stageNar state.nars narHash nar state.now tokId }) := by
  constructor
  · intro text tokId hCan
    refine ⟨?_, hBound.2⟩
    unfold canStageInfo at hCan
    unfold stageInfo
    cases hK : infoKey cfg text with
    | some k =>
      rw [hK] at hCan; dsimp only at hCan ⊢
      split at hCan
      · rename_i hAny; simp only [hAny, ↓reduceIte]
        exact Nat.le_trans (length_replaceFirstInfo_le _ _ state.infos) hBound.1
      · rename_i hNot
        have hNotF : (state.infos.any fun item => infoKey cfg item.1 == some k) = false :=
          Bool.eq_false_iff.mpr hNot
        simp only [hNotF, Bool.false_eq_true, ↓reduceIte]
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hCan
        simp; omega
    | none =>
      rw [hK] at hCan; dsimp only at hCan ⊢
      split at hCan
      · rename_i hAny; simp only [hAny, ↓reduceIte]
        exact Nat.le_trans (length_replaceFirstInfo_le _ _ state.infos) hBound.1
      · rename_i hNot
        have hNotF : (state.infos.any fun item => item.1 == text) = false :=
          Bool.eq_false_iff.mpr hNot
        simp only [hNotF, Bool.false_eq_true, ↓reduceIte]
        simp only [decide_eq_true_eq] at hCan
        simp; omega
  · intro narHash nar tokId hCan
    exact ⟨hBound.1, length_stageNar_le cfg hBound.2 hCan⟩

/-- `tick` leaves catalog entries, `narsByContent`, `batch`, and `recalls`
untouched, and every surviving staged archive and narinfo is strictly younger
than `stagingLimit`. -/
theorem tick_recent (now : Nat) (state : State) :
    let next := tick now state
    next.entries = state.entries ∧
      next.narsByContent = state.narsByContent ∧
      next.batch = state.batch ∧
      next.recalls = state.recalls ∧
      (∀ item ∈ next.nars, now < item.2.2.1 + stagingLimit) ∧
      (∀ item ∈ next.infos, now < item.2.1 + stagingLimit) := by
  refine ⟨rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro item hMem
    exact of_decide_eq_true (List.mem_filter.mp hMem).2
  · intro item hMem
    exact of_decide_eq_true (List.mem_filter.mp hMem).2

end Terrane.Nix.Serve

