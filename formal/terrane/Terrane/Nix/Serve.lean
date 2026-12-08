import Terrane.Authz
import Terrane.Nix.Cache

/-!
# Serving the Nix binary cache

`terraned` answers the binary-cache HTTP protocol of stock Nix clients over
the surface of `Terrane.Nix.Cache`. This module fixes which request each
method and path make, which token verb each needs, and how an upload that
arrives as two requests becomes one surface write.

## Requests

```text
GET|HEAD /nix-cache-info           StoreDir, WantMassQuery: 1, Priority
GET|HEAD /<hash>.narinfo           the served narinfo (Narinfo.serve)
GET|HEAD /nar/<narhash>.nar        the archive, uncompressed
PUT      /nar/<hash>.nar           upload an uncompressed archive
PUT      /nar/<hash>.nar.zst       upload a zstd-compressed archive
PUT      /nar/<hash>.nar.xz        upload an xz-compressed archive
PUT      /<hash>.narinfo           upload a narinfo, or add signatures
DELETE   /<hash>.narinfo           delete a store path
```

`<hash>` is 32 base-32 characters for narinfos and 52 for NAR archives. `GET`
and `HEAD` need the `read` verb on the surface's ref; `PUT` and `DELETE` need
`commit` (`verb`). `HEAD` answers as `GET` does, without the body. Any other
path is absent for `GET` and `HEAD` and unsupported for `PUT` and `DELETE`.

A client may upload uncompressed (`.nar`) or compressed (`.nar.zst`, `.nar.xz`).
The gateway checks that the wire body hashes to the 52-character `<hash>` in
the request path, decompresses it via the abstract `decompress` parameter,
parses the canonical uncompressed NAR, and stages or binds it under the
uncompressed `NarHash`. The cache always serves uncompressed `.nar` archives.

## Upload

A store path arrives as two requests, in either order. An uploaded archive's
wire body must hash to the 52-character hash in the request path; it is
decompressed when `.nar.zst` or `.nar.xz`, parsed (`Nar.parse`, which accepts
only the canonical form), and *staged* under its uncompressed `NarHash`. A
staged archive is not in the tree and is not served. An uploaded narinfo is
checked (`Narinfo.check`), must be uploaded under its own hash part, and is
then bound to its archive by `NarHash`: the staged one, or one the tree
already serves under that hash (a stock client skips the archive upload when
`HEAD` finds it). Binding is the surface write `Op.put`. A narinfo that
arrives before its archive is staged, and bound when the archive arrives.
Staging is the gateway's own memory: it may be dropped at any time, and a
client then uploads again.

Staging does not grow without bound. An archive the tree already serves is
never staged: its `PUT` succeeds and the body is dropped. Every commit drops
the staged archives whose hash it made served (`prune`). In addition to
age-based eviction (`tick` drops every staged archive and staged narinfo that
has waited `stagingLimit`, one hour), staging enforces hard cardinality caps:
at most `Config.maxStagedPerKey` conflicting narinfo fingerprints per
`(storePathHash, narHash)` (`staged_per_key_bounded`), at most
`Config.maxStagedInfos` total staged narinfos, and at most `Config.maxStagedNars`
total staged archives (`staged_global_bounded`), refusing excess uploads with
`.refused .stagingFull` (HTTP `429`) without mutating state.

## Adding signatures

A `PUT` of a narinfo for a path the cache holds, whose signed `Narinfo.fingerprint`
(store path, `NarHash`, `NarSize`, and sorted `References`) equals the stored
narinfo's, unions the uploaded `Sig` lines that the stored narinfo lacks
(`Op.addSignature`, once per new signature, in one commit), without requiring
the uploader to repeat already-stored signatures or match transport fields
(`URL`, `Compression`, `FileHash`, `FileSize`, `Deriver`). The path is served
throughout. Any other narinfo for a path the cache holds is accepted and
changes nothing, like every `put` of a present path.

A refused request changes neither the tree nor the staging state.

## Theorems

* `target_path`, `path_of_target`: every path the protocol defines parses to
  its target, and nothing else parses.
* `verb_route`, `route_target`: a routed request needs `read` for `GET` and
  `HEAD` and `commit` for `PUT` and `DELETE`, and is for a path with a
  target.
* `putNar_staged`: an archive with no narinfo waiting changes no tree.
* `refused_unchanged`: a refused request changes nothing.
* `putNarinfo_rejects_invalid_signature`: malformed `Sig:` lines are rejected
  upfront with `.refused .badSignature` across all upload orderings.
* `handle_wellFormed`: every request leaves the tree well formed.
* `upload_either_order`: for a new path, archive then narinfo, and narinfo
  then archive, give the tree of the one surface write.
* `staged_unserved`, `handle_unserved`: after any request sequence, no
  staged archive has a NAR hash a present path serves. Staging holds only
  archives still waiting for a narinfo.
* `staged_per_key_bounded`, `handle_staged_per_key_bounded`: no
  `(storePathHash, narHash)` pair ever exceeds `Config.maxStagedPerKey` staged
  narinfos.
* `staged_global_bounded`, `handle_staged_global_bounded`: total staged
  narinfos and total staged archives never exceed `Config.maxStagedInfos` and
  `Config.maxStagedNars`.
* `tick_unserved`, `tick_recent`: dropping aged uploads touches no tree, and
  afterwards nothing staged (archives or narinfos) is older than `stagingLimit`.
-/

namespace Terrane.Nix.Cache

open Ident (ascii)

variable {cfg : Config} {c : Content} {tree : Node}

/-! ## Requests and staging -/

/-- An HTTP method the cache answers. -/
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

/-- Default decompressor that accepts uncompressed `.nar` bodies as-is and
refuses compressed encodings. Gateways supply real zstd/xz decoders. -/
def plainDecompress : Compression → Bytes → Option Bytes
  | .none, body => some body
  | .zstd, _ => none
  | .xz, _ => none

/-- What a path names. -/
inductive Target where
  /-- `/nix-cache-info`. -/
  | cacheInfo
  /-- `/<hash>.narinfo`. -/
  | narinfo (hash : Bytes)
  /-- `/nar/<hash>.nar`, `/nar/<hash>.nar.zst`, or `/nar/<hash>.nar.xz`. -/
  | nar (narHash : Bytes) (compression : Compression := .none)
  deriving DecidableEq, Repr

/-- A request the cache answers. -/
inductive Request where
  /-- Fetch a target. -/
  | get (target : Target)
  /-- Ask whether a target is there. -/
  | head (target : Target)
  /-- Upload an archive under its wire hash and compression. -/
  | putNar (fileHash : Bytes) (compression : Compression) (body : Bytes)
  /-- Upload a narinfo under its hash part. -/
  | putNarinfo (hash : Bytes) (body : Bytes)
  /-- Delete the store path with a hash part. -/
  | delete (hash : Bytes)

/-- The request path of a target. -/
def Target.path : Target → Bytes
  | .cacheInfo => ascii "/nix-cache-info"
  | .narinfo hash => 0x2F :: (hash ++ ascii ".narinfo")
  | .nar narHash comp => ascii "/nar/" ++ (narHash ++ comp.suffix)

/-- Whether a target is one the protocol defines: a hash part is 32 base-32
characters and a NAR hash is 52. -/
def Target.valid : Target → Bool
  | .cacheInfo => true
  | .narinfo hash => hash.length == StorePath.hashLength && hash.all Base32.isChar
  | .nar narHash _ => narHash.length == Base32.length 32 && narHash.all Base32.isChar

/-- The target of a request path: the valid target whose path it is. Only
five targets can have a given path: `/nix-cache-info`, the narinfo of the
32 bytes after `/`, and the uncompressed, zstd, or xz archive of the 52 bytes
after `/nar/`. -/
def target (path : Bytes) : Option Target :=
  let narHash := (path.drop 5).take (Base32.length 32)
  [Target.cacheInfo, .narinfo ((path.drop 1).take StorePath.hashLength),
      .nar narHash .none, .nar narHash .zstd, .nar narHash .xz].find? fun candidate =>
    candidate.valid && candidate.path == path

/-- The request a method, path, and body make, or none when the cache has
no such request. -/
def route (method : Method) (path body : Bytes) : Option Request :=
  match method, target path with
  | .get, some found => some (.get found)
  | .head, some found => some (.head found)
  | .put, some (.nar narHash comp) => some (.putNar narHash comp body)
  | .put, some (.narinfo hash) => some (.putNarinfo hash body)
  | .delete, some (.narinfo hash) => some (.delete hash)
  | _, _ => none

/-- Every path the protocol defines parses to its target. -/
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

/-- Nothing else parses: a path that has a target is that target's path, and
the target is one the protocol defines. -/
theorem path_of_target {path : Bytes} {found : Target} (parsed : target path = some found) :
    found.path = path ∧ found.valid = true := by
  have chosen := List.find?_some parsed
  simp only [Bool.and_eq_true, beq_iff_eq] at chosen
  exact ⟨chosen.2, chosen.1⟩

/-- The verb a request needs on the surface's ref. -/
def verb : Request → Authz.Verb
  | .get _ => .read
  | .head _ => .read
  | .putNar _ _ _ => .commit
  | .putNarinfo _ _ => .commit
  | .delete _ => .commit

/-- `GET` and `HEAD` need `read`; `PUT` and `DELETE` need `commit`. -/
theorem verb_route {method : Method} {path body : Bytes} {found : Request}
    (routed : route method path body = some found) :
    verb found = if method = .get ∨ method = .head then .read else .commit := by
  unfold route at routed
  split at routed <;> simp at routed <;> subst routed <;> simp [verb]

/-- A routed request is for the target of its path, and a path without a
target makes no request. -/
theorem route_target {method : Method} {path body : Bytes} {found : Request}
    (routed : route method path body = some found) : ∃ named, target path = some named := by
  unfold route at routed
  split at routed <;> simp at routed <;> exact ⟨_, by assumption⟩

/-- The gateway's state for one cache: the tree of the surface's ref, and
the uploads not yet bound. Staging is not in the tree, is not served, and
may be dropped at any time; a client then uploads again. -/
structure State where
  /-- The tree. -/
  tree : Node
  /-- Staged archives, newest first: the NAR hash, the archive, and the
  time it was staged. -/
  nars : List (Bytes × Bytes × Nat)
  /-- Staged narinfo texts waiting for their archive, oldest first, each with
  the time it was staged. -/
  infos : List (Bytes × Nat)
  /-- The gateway's clock, in seconds, as of its last `tick`. -/
  now : Nat

/-- An answer. -/
inductive Response where
  /-- The body of a `GET`. Status 200. -/
  | ok (body : Bytes)
  /-- A `HEAD` of something that is there. Status 200. -/
  | present
  /-- An accepted `PUT` or `DELETE`. Status 200. -/
  | done
  /-- Nothing is there. Status 404. -/
  | absent
  /-- The request is refused. -/
  | refused (error : Error)
  /-- The cache has no such request. Status 405. -/
  | unsupported
  deriving DecidableEq, Repr

/-- The HTTP status of an answer. -/
def Response.status : Response → Nat
  | .ok _ => 200
  | .present => 200
  | .done => 200
  | .absent => 404
  | .refused .absent => 404
  | .refused .referenced => 409
  | .refused (.missingReference _) => 409
  | .refused .stagingFull => 429
  | .refused _ => 400
  | .unsupported => 405

/-- What a target holds. The cache serves uncompressed `.nar` archives only. -/
def fetch (cfg : Config) (c : Content) (tree : Node) : Target → Option Bytes
  | .cacheInfo => some (cacheInfo cfg)
  | .narinfo hash => getNarinfo c tree hash
  | .nar narHash .none => getNar cfg c tree narHash
  | .nar _ .zstd => none
  | .nar _ .xz => none

/-- A sequence of writes, stopping at the first refusal. -/
def applyAll (cfg : Config) (c : Content) : List Op → Node → Except Error Node
  | [], tree => .ok tree
  | op :: ops, tree =>
    match apply cfg c op tree with
    | .ok next => applyAll cfg c ops next
    | .error refusal => .error refusal

/-- How long an upload may stay staged, in seconds: one hour. -/
def stagingLimit : Nat := 3600

/-- The clock advances to `now`, and every staged archive and staged narinfo
that has waited `stagingLimit` or longer is dropped. The tree is untouched.
The gateway takes this step before each request and at least once a minute
when idle, so staging holds at most the uploads of the last hour. A client
whose staged upload was dropped sees its path absent and uploads again. -/
def tick (now : Nat) (state : State) : State :=
  { state with
    now := now
    nars := state.nars.filter fun item => now < item.2.2 + stagingLimit
    infos := state.infos.filter fun item => now < item.2 + stagingLimit }

/-- Drops every staged archive whose NAR hash the tree serves. Such an
archive waits for nothing: a narinfo that names its hash binds to the
served archive. -/
def prune (cfg : Config) (c : Content) (state : State) : State :=
  { state with nars := state.nars.filter fun item => (getNar cfg c state.tree item.1).isNone }

/-- Commits writes as one change of the tree: `next` with the new tree and
its staging pruned when every write is accepted, and otherwise the refusal
and `old`, unchanged. -/
def commit (cfg : Config) (c : Content) (ops : List Op) (next old : State) : Response × State :=
  match applyAll cfg c ops old.tree with
  | .ok tree => (.done, prune cfg c { next with tree := tree })
  | .error refusal => (.refused refusal, old)

/-- Whether a staged narinfo text names a NAR hash. -/
def names (cfg : Config) (narHash : Bytes) (text : Bytes) : Bool :=
  match Narinfo.read cfg.storeDir text with
  | .ok (_, facts) => facts.narHash = narHash
  | .error _ => false

/-- The signatures an uploaded narinfo adds to the stored one for its hash
part: none unless the path is present and the two narinfos cover the same
signed `Narinfo.fingerprint` (store path, `NarHash`, `NarSize`, and sorted
`References`, independent of transport fields such as `URL`, `Compression`,
`FileHash`, `FileSize`, or `Deriver`). Then they are the uploaded signatures
the stored narinfo lacks, in order, each once, without requiring the uploader
to repeat already-stored signatures. -/
def newSignatures (cfg : Config) (c : Content) (tree : Node) (hash : Bytes) (uploaded : Narinfo) :
    List Bytes :=
  match record cfg c tree hash with
  | none => []
  | some (held, _) =>
    let had := Narinfo.values Narinfo.keySig held.lines
    let offered := Narinfo.values Narinfo.keySig uploaded.lines
    if Narinfo.fingerprint cfg.storeDir uploaded.lines =
        Narinfo.fingerprint cfg.storeDir held.lines then
      (offered.filter (!had.contains ·)).eraseDups
    else []

/-- Stages an uncompressed archive deduplicated by `narHash`, preserving an
earlier entry's staging timestamp on re-upload so repeated uploads cannot
indefinitely pin an entry past `stagingLimit`. -/
def stageNar (nars : List (Bytes × Bytes × Nat)) (narHash nar : Bytes) (now : Nat) :
    List (Bytes × Bytes × Nat) :=
  let ts :=
    match nars.find? (·.1 == narHash) with
    | some (_, _, prevTs) => prevTs
    | none => now
  (narHash, nar, ts) :: nars.filter (·.1 ≠ narHash)

/-- Base staging key `(storePathHash, narHash)` of a staged narinfo text, used
to bound how many conflicting fingerprints may be staged concurrently for the
same store path and NAR hash (`Config.maxStagedPerKey`). -/
def infoBaseKey (cfg : Config) (text : Bytes) : Option (Bytes × Bytes) :=
  match Narinfo.read cfg.storeDir text with
  | .ok (_, facts) => some (facts.path.hash, facts.narHash)
  | .error _ => none

/-- Number of staged narinfos currently queued for `(pathHash, narHash)`. -/
def stagedCountFor (cfg : Config) (infos : List (Bytes × Nat)) (pathHash narHash : Bytes) : Nat :=
  (infos.filter fun item => infoBaseKey cfg item.1 == some (pathHash, narHash)).length

/-- Deduplication key `(storePathHash, narHash, signedFingerprint)` of a staged
narinfo text. Including `Narinfo.fingerprint` ensures conflicting narinfos
(e.g., a bogus `NarSize` vs. a valid `NarSize` uploaded before `putNar`)
coexist in `state.infos` rather than letting a bogus upload shadow a valid one. -/
def infoKey (cfg : Config) (text : Bytes) : Option (Bytes × Bytes × Option Bytes) :=
  match Narinfo.read cfg.storeDir text with
  | .ok (info, facts) => some (facts.path.hash, facts.narHash, Narinfo.fingerprint cfg.storeDir info.lines)
  | .error _ => none

/-- Whether staging `text` stays within both `cfg.maxStagedPerKey` and
`cfg.maxStagedInfos`: merging into an already-staged entry with the same
`(storePathHash, narHash, signedFingerprint)` is always permitted (it updates
in-place without adding an entry), whereas adding a new entry requires both
`stagedCountFor cfg infos pathHash narHash < cfg.maxStagedPerKey` and
`infos.length < cfg.maxStagedInfos`. -/
def canStageInfo (cfg : Config) (infos : List (Bytes × Nat)) (text : Bytes) : Bool :=
  match infoKey cfg text with
  | some k =>
    if infos.any fun item => infoKey cfg item.1 == some k then true
    else decide (stagedCountFor cfg infos k.1 k.2.1 < cfg.maxStagedPerKey) &&
      decide (infos.length < cfg.maxStagedInfos)
  | none =>
    if infos.any fun item => item.1 == text then true
    else decide (infos.length < cfg.maxStagedInfos)

/-- Whether staging an uncompressed archive under `narHash` stays within
`cfg.maxStagedNars`: replacing an already-staged archive with the same
`narHash` is always permitted (preserving its slot and timestamp), whereas a
new `narHash` requires `nars.length < cfg.maxStagedNars`. -/
def canStageNar (cfg : Config) (nars : List (Bytes × Bytes × Nat)) (narHash : Bytes) : Bool :=
  if nars.any (·.1 == narHash) then true
  else decide (nars.length < cfg.maxStagedNars)

/-- Merges an incoming staged narinfo with an existing staged narinfo sharing
the same `(storePathHash, narHash, signedFingerprint)` key before the NAR
arrives:
* When both narinfos share the same signed `Narinfo.fingerprint`, any new
  well-formed `Sig:` lines (`Narinfo.validSignature`) from `incoming` are
  appended (deduplicated) onto `existing` via `Narinfo.addSignature` so earlier
  staged signatures are never lost and malformed signatures are never folded in.
* When their non-signature signed fields conflict, `existing` is kept rather
  than silently clobbering an earlier staged entry. -/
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

/-- Replaces the first staged narinfo matching `pred` in-place (preserving its
relative position and oldest-first ordering) and drops any later duplicates
matching `pred`. -/
def replaceFirstInfo (pred : Bytes × Nat → Bool) (update : Bytes × Nat → Bytes × Nat) :
    List (Bytes × Nat) → List (Bytes × Nat)
  | [] => []
  | item :: rest =>
    if pred item then update item :: rest.filter (!pred ·)
    else item :: replaceFirstInfo pred update rest

/-- Stages a waiting narinfo deduplicated by `(storePathHash, narHash,
signedFingerprint)` (or exact text if unparseable):
* Entries with conflicting `Narinfo.fingerprint`s coexist in `infos` (up to
  `cfg.maxStagedPerKey` per `(storePathHash, narHash)`) until `putNar` settles
  the valid one and evicts permanently invalid ones.
* Merging into an existing entry with the same key unions valid `Sig:` lines
  **in-place** while preserving the existing entry's position (oldest-first)
  and original staging timestamp so repeated uploads cannot indefinitely pin
  entries past `stagingLimit`. -/
def stageInfo (cfg : Config) (infos : List (Bytes × Nat)) (text : Bytes) (now : Nat) :
    List (Bytes × Nat) :=
  match infoKey cfg text with
  | some k =>
    let pred : Bytes × Nat → Bool := fun item => infoKey cfg item.1 == some k
    if infos.any pred then
      replaceFirstInfo pred (fun (prev, prevTs) => (mergeStagedInfo cfg prev text, prevTs)) infos
    else infos ++ [(text, now)]
  | none =>
    let pred : Bytes × Nat → Bool := fun item => item.1 == text
    if infos.any pred then
      replaceFirstInfo pred (fun (_, prevTs) => (text, prevTs)) infos
    else infos ++ [(text, now)]

private theorem read_foldl_addSignature {storeDir : Bytes} :
    ∀ (sigs : List Bytes) (info : Narinfo) (facts : Narinfo.Facts),
      Narinfo.read storeDir info.text = .ok (info, facts) →
      (∀ s ∈ sigs, Narinfo.CleanValue s) →
      Narinfo.read storeDir (sigs.foldl Narinfo.addSignature info).text =
        .ok (sigs.foldl Narinfo.addSignature info, facts) ∧
      Narinfo.values Narinfo.keySig (sigs.foldl Narinfo.addSignature info).lines =
        Narinfo.values Narinfo.keySig info.lines ++ sigs
  | [], info, facts, hRead, _ => ⟨hRead, by simp⟩
  | sig :: rest, info, facts, hRead, hClean => by
    have hNext := Narinfo.read_addSignature hRead (hClean sig List.mem_cons_self)
    have hRest := read_foldl_addSignature rest (Narinfo.addSignature info sig) facts hNext
      (fun s hs => hClean s (List.mem_cons_of_mem _ hs))
    refine ⟨hRest.1, ?_⟩
    simp only [List.foldl_cons, hRest.2, Narinfo.values_addSignature, List.append_assoc,
      List.singleton_append]

private theorem sigs_no_newline {storeDir text : Bytes} {info : Narinfo} {facts : Narinfo.Facts}
    (hRead : Narinfo.read storeDir text = .ok (info, facts)) :
    ∀ s ∈ Narinfo.values Narinfo.keySig info.lines, Narinfo.CleanValue s := by
  unfold Narinfo.read at hRead
  cases hParse : Narinfo.parse text with
  | none => simp [hParse] at hRead
  | some parsed =>
    simp only [hParse] at hRead
    cases hChk : Narinfo.check storeDir parsed.lines with
    | error _ => simp [hChk] at hRead
    | ok _ =>
      simp only [hChk, Except.ok.injEq, Prod.mk.injEq] at hRead
      obtain ⟨rfl, _⟩ := hRead
      have hClean := (Narinfo.parse_sound hParse).2
      intro s hs
      simp only [Narinfo.values, List.mem_map, List.mem_filter] at hs
      obtain ⟨line, ⟨hLine, _⟩, rfl⟩ := hs
      exact (hClean line hLine).2.2

/-- Merging two matching staged narinfos with the same `Narinfo.fingerprint`
preserves every earlier `Sig:` line from `existing` AND includes every valid
`Sig:` line (`Narinfo.validSignature`) from `incoming`, while remaining a valid
narinfo with the same `Facts`. -/
theorem mergeStagedInfo_preserves_signatures (cfg : Config) {existing incoming : Bytes}
    {held uploaded : Narinfo} {facts₁ facts₂ : Narinfo.Facts}
    (hHeld : Narinfo.read cfg.storeDir existing = .ok (held, facts₁))
    (hUp : Narinfo.read cfg.storeDir incoming = .ok (uploaded, facts₂))
    (hFp : Narinfo.fingerprint cfg.storeDir uploaded.lines =
      Narinfo.fingerprint cfg.storeDir held.lines) :
    ∃ merged,
      Narinfo.read cfg.storeDir (mergeStagedInfo cfg existing incoming) = .ok (merged, facts₁) ∧
      (∀ s ∈ Narinfo.values Narinfo.keySig held.lines,
        s ∈ Narinfo.values Narinfo.keySig merged.lines) ∧
      (∀ s ∈ Narinfo.values Narinfo.keySig uploaded.lines,
        Narinfo.validSignature s = true →
        s ∈ Narinfo.values Narinfo.keySig merged.lines) := by
  have hTextEq : held.text = existing := by
    unfold Narinfo.read at hHeld
    cases hP : Narinfo.parse existing with
    | none => simp [hP] at hHeld
    | some p =>
      simp only [hP] at hHeld
      cases hC : Narinfo.check cfg.storeDir p.lines with
      | error _ => simp [hC] at hHeld
      | ok _ =>
        simp only [hC, Except.ok.injEq, Prod.mk.injEq] at hHeld
        exact hHeld.1 ▸ (Narinfo.parse_sound hP).1
  let had := Narinfo.values Narinfo.keySig held.lines
  let offered := Narinfo.values Narinfo.keySig uploaded.lines
  let extras := (offered.filter fun s => Narinfo.validSignature s && !had.contains s).eraseDups
  have hCleanExtras : ∀ s ∈ extras, Narinfo.CleanValue s := by
    intro s hs
    have hMem := (List.mem_eraseDups.mp hs)
    exact sigs_no_newline hUp s (List.mem_filter.mp hMem).1
  have hFold := read_foldl_addSignature extras held facts₁ (hTextEq ▸ hHeld) hCleanExtras
  refine ⟨extras.foldl Narinfo.addSignature held, ?_, ?_, ?_⟩
  · simpa [mergeStagedInfo, hHeld, hUp, hFp, had, offered, extras] using hFold.1
  · intro s hs
    rw [hFold.2]
    exact List.mem_append_left _ hs
  · intro s hs hValidSig
    rw [hFold.2]
    by_cases hIn : s ∈ had
    · exact List.mem_append_left _ hIn
    · refine List.mem_append_right _ (List.mem_eraseDups.mpr ?_)
      simp [List.mem_filter, offered, hs, hValidSig, hIn]

private theorem mem_replaceFirstInfo_of_filter_head? {pred : Bytes × Nat → Bool}
    {update : Bytes × Nat → Bytes × Nat} {x : Bytes × Nat} :
    ∀ (infos : List (Bytes × Nat)),
      (infos.filter pred).head? = some x →
      update x ∈ replaceFirstInfo pred update infos
  | [], h => by simp at h
  | item :: rest, h => by
    unfold replaceFirstInfo
    cases hP : pred item with
    | true =>
      simp only [List.filter_cons, hP, ↓reduceIte, List.head?_cons, Option.some.injEq] at h
      subst h
      simp
    | false =>
      simp only [List.filter_cons, hP, Bool.false_eq_true, ↓reduceIte] at h ⊢
      exact List.mem_cons_of_mem _ (mem_replaceFirstInfo_of_filter_head? rest h)

/-- Staging a second narinfo with the same `(storePathHash, narHash,
signedFingerprint)` as an earlier staged entry preserves all earlier signatures,
adds all valid new ones, and preserves the earlier staging timestamp `t` in-place
(so repeated uploads cannot refresh TTL past `stagingLimit` or reorder entries). -/
theorem stageInfo_preserves_signatures (cfg : Config) (infos : List (Bytes × Nat))
    {prev text : Bytes} {t now : Nat}
    {held uploaded : Narinfo} {facts₁ facts₂ : Narinfo.Facts}
    (hHeld : Narinfo.read cfg.storeDir prev = .ok (held, facts₁))
    (hUp : Narinfo.read cfg.storeDir text = .ok (uploaded, facts₂))
    (hFp : Narinfo.fingerprint cfg.storeDir uploaded.lines =
      Narinfo.fingerprint cfg.storeDir held.lines)
    (hHead : (infos.filter fun item =>
        infoKey cfg item.1 == some (facts₂.path.hash, facts₂.narHash, Narinfo.fingerprint cfg.storeDir uploaded.lines)).head? =
      some (prev, t)) :
    ∃ mergedText merged,
      (mergedText, t) ∈ stageInfo cfg infos text now ∧
      Narinfo.read cfg.storeDir mergedText = .ok (merged, facts₁) ∧
      (∀ s ∈ Narinfo.values Narinfo.keySig held.lines,
        s ∈ Narinfo.values Narinfo.keySig merged.lines) ∧
      (∀ s ∈ Narinfo.values Narinfo.keySig uploaded.lines,
        Narinfo.validSignature s = true →
        s ∈ Narinfo.values Narinfo.keySig merged.lines) := by
  have hInfoKey : infoKey cfg text =
      some (facts₂.path.hash, facts₂.narHash, Narinfo.fingerprint cfg.storeDir uploaded.lines) := by
    simp [infoKey, hUp]
  obtain ⟨merged, hRead, hOld, hNew⟩ :=
    mergeStagedInfo_preserves_signatures cfg hHeld hUp hFp
  let pred : Bytes × Nat → Bool := fun item =>
    infoKey cfg item.1 == some (facts₂.path.hash, facts₂.narHash, Narinfo.fingerprint cfg.storeDir uploaded.lines)
  have hAny : infos.any pred = true := by
    cases hFilt : infos.filter pred with
    | nil => simp [pred, hFilt] at hHead
    | cons hd tl =>
      have hMem : hd ∈ infos.filter pred := hFilt ▸ List.mem_cons_self
      exact List.any_eq_true.mpr ⟨hd, (List.mem_filter.mp hMem).1, (List.mem_filter.mp hMem).2⟩
  refine ⟨mergeStagedInfo cfg prev text, merged, ?_, hRead, hOld, hNew⟩
  simp only [stageInfo, hInfoKey]
  have hAny' : (infos.any pred) = true := hAny
  simp only [pred] at hAny'
  rw [hAny']
  simp only [↓reduceIte]
  exact mem_replaceFirstInfo_of_filter_head? infos hHead

/-- One settlement pass over staged narinfos for a single `nar`.
* A narinfo accepted by `apply (.put text nar)` commits into `tree`, leaves
  staging, and sets `progressed := true`.
* A narinfo refused with `.missingReference _` stays staged (its dependency may
  commit later in this pass or in a subsequent pass).
* A narinfo refused for any permanent error (such as `.sizeMismatch` or
  `.narinfo _`) is evicted so a poisoned staged entry cannot DoS valid waiters. -/
def settleWaitingPass (cfg : Config) (c : Content) (nar : Bytes)
    (waiting : List (Bytes × Nat)) (tree : Node) : Node × List (Bytes × Nat) × Bool :=
  waiting.foldl
    (fun (accTree, kept, progressed) item =>
      match apply cfg c (.put item.1 nar) accTree with
      | .ok nextTree => (nextTree, kept, true)
      | .error (.missingReference _) => (accTree, kept ++ [item], progressed)
      | .error _ => (accTree, kept, progressed))
    (tree, [], false)

/-- Iterates `settleWaitingPass` until a fixed point (no narinfo commits in a
pass) or `fuel` runs out. -/
def settleWaitingLoop (cfg : Config) (c : Content) (nar : Bytes) :
    Nat → List (Bytes × Nat) → Node → Node × List (Bytes × Nat)
  | 0, waiting, tree => (tree, waiting)
  | fuel + 1, waiting, tree =>
    let (tree', kept, progressed) := settleWaitingPass cfg c nar waiting tree
    if progressed then settleWaitingLoop cfg c nar fuel kept tree'
    else (tree', kept)

/-- Settles waiting staged narinfos for `nar` to a fixed point (`waiting.length + 1`
passes), so reverse-ordered dependent narinfos sharing a `narHash` all settle
cleanly in one `putNar` call without stranding dependents. -/
def settleWaiting (cfg : Config) (c : Content) (nar : Bytes)
    (waiting : List (Bytes × Nat)) (tree : Node) : Node × List (Bytes × Nat) :=
  settleWaitingLoop cfg c nar (waiting.length + 1) waiting tree

/-- One settlement pass over all waiting `infos`, looking up each narinfo's
archive from either staged `nars` or already-served `getNar cfg c accTree`. -/
def settleStagedPass (cfg : Config) (c : Content) (nars : List (Bytes × Bytes × Nat))
    (infos : List (Bytes × Nat)) (tree : Node) : Node × List (Bytes × Nat) × Bool :=
  infos.foldl
    (fun (accTree, kept, progressed) item =>
      match Narinfo.read cfg.storeDir item.1 with
      | .error _ => (accTree, kept, progressed)
      | .ok (_, facts) =>
        match ((nars.lookup facts.narHash).map (·.1)).or (getNar cfg c accTree facts.narHash) with
        | none => (accTree, kept ++ [item], progressed)
        | some body =>
          match apply cfg c (.put item.1 body) accTree with
          | .ok nextTree => (nextTree, kept, true)
          | .error (.missingReference _) => (accTree, kept ++ [item], progressed)
          | .error _ => (accTree, kept, progressed))
    (tree, [], false)

/-- Iterates `settleStagedPass` to a fixed point (bounded by `fuel`). -/
def settleStagedLoop (cfg : Config) (c : Content) (nars : List (Bytes × Bytes × Nat)) :
    Nat → List (Bytes × Nat) → Node → Node × List (Bytes × Nat)
  | 0, infos, tree => (tree, infos)
  | fuel + 1, infos, tree =>
    let (tree', kept, progressed) := settleStagedPass cfg c nars infos tree
    if progressed then settleStagedLoop cfg c nars fuel kept tree'
    else (tree', kept)

/-- Re-settles all waiting staged narinfos after a commit (using both staged
`nars` and archives served by `tree`) to a fixed point (`infos.length + 1`
passes). -/
def settleStaged (cfg : Config) (c : Content) (nars : List (Bytes × Bytes × Nat))
    (infos : List (Bytes × Nat)) (tree : Node) : Node × List (Bytes × Nat) :=
  settleStagedLoop cfg c nars (infos.length + 1) infos tree

/-- Answers a request.

An uploaded archive's wire body must hash to the 52-character hash in its path
BEFORE decompression or NAR parsing (`putNar_checks_fileHash_first`).
Compressed uploads (`.nar.zst`, `.nar.xz`) are then decompressed via
`decompress`, and the resulting uncompressed NAR must be canonical
(`Nar.parse`). Its uncompressed `NarHash` settles any staged narinfos that name
it to a fixed point (`settleWaiting`, committing valid ones across dependency
chains, keeping those waiting on a missing reference, and evicting permanently
invalid ones), and then retries any other waiting narinfos unblocked by those
commits (`settleStaged`). If the resulting tree still does not serve that
`NarHash`, the verified archive stays staged (deduplicated by `narHash`).

A narinfo must pass its check, be uploaded under its own hash part, and carry
only well-formed `Sig:` lines (`Narinfo.validSignature`) — any malformed `Sig:`
is rejected upfront with `.refused .badSignature` (`putNarinfo_rejects_invalid_signature`)
regardless of upload order. If the path is already present (`holds state.tree hash`),
any new `Sig` lines matching the stored signed `Narinfo.fingerprint` are unioned
into the stored narinfo in one commit (`newSignatures`); otherwise `putNarinfo`
short-circuits cleanly without staging a bogus duplicate entry
(`putNarinfo_existing_no_stage`). If the path is not yet present, it binds to a
staged or served archive with its `NarHash` and re-settles any waiting narinfos
unblocked by the commit, or else stages itself deduplicated by
`(storePathHash, narHash, signedFingerprint)` (bounded per `(storePathHash,
narHash)` by `cfg.maxStagedPerKey`, refusing excess conflicting fingerprints
with `.refused .stagingFull` / HTTP `429`). Every commit prunes staging so no
served archive remains staged. -/
def handle (cfg : Config) (c : Content)
    (decompress : Compression → Bytes → Option Bytes := plainDecompress) :
    Request → State → Response × State
  | .get found, state =>
    match fetch cfg c state.tree found with
    | some body => (.ok body, state)
    | none => (.absent, state)
  | .head found, state => (if (fetch cfg c state.tree found).isSome then .present else .absent, state)
  | .delete hash, state => commit cfg c [.delete hash] state state
  | .putNar fileHash comp body, state =>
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
            if (getNar cfg c state.tree narHash).isSome then (.done, state)
            else if canStageNar cfg state.nars narHash then
              (.done, { state with nars := stageNar state.nars narHash nar state.now })
            else (.refused .stagingFull, state)
          | waiting =>
            let (tree1, kept1) := settleWaiting cfg c nar waiting state.tree
            if (getNar cfg c tree1 narHash).isNone && !canStageNar cfg state.nars narHash then
              (.refused .stagingFull, state)
            else
              let otherInfos := state.infos.filter (!names cfg narHash ·.1)
              let stagedNars :=
                if (getNar cfg c tree1 narHash).isSome then state.nars
                else stageNar state.nars narHash nar state.now
              let (tree2, infos2) := settleStaged cfg c stagedNars (otherInfos ++ kept1) tree1
              let settled : State :=
                { state with tree := tree2, nars := stagedNars, infos := infos2 }
              (.done, prune cfg c settled)
  | .putNarinfo hash text, state =>
    match Narinfo.read cfg.storeDir text with
    | .error problem => (.refused (.narinfo problem), state)
    | .ok (uploaded, facts) =>
      if facts.path.hash ≠ hash then (.refused .wrongName, state)
      else if !(Narinfo.values Narinfo.keySig uploaded.lines).all Narinfo.validSignature then
        (.refused .badSignature, state)
      else
        match newSignatures cfg c state.tree hash uploaded with
        | first :: more => commit cfg c ((first :: more).map (Op.addSignature hash)) state state
        | [] =>
          if holds state.tree hash then (.done, state)
          else
            match ((state.nars.lookup facts.narHash).map (·.1)).or (getNar cfg c state.tree facts.narHash) with
            | some body =>
              match applyAll cfg c [.put text body] state.tree with
              | .error refusal => (.refused refusal, state)
              | .ok tree1 =>
                let (tree2, infos2) := settleStaged cfg c state.nars state.infos tree1
                (.done, prune cfg c { state with tree := tree2, infos := infos2 })
            | none =>
              if canStageInfo cfg state.infos text then
                (.done, { state with infos := stageInfo cfg state.infos text state.now })
              else (.refused .stagingFull, state)

/-- Answers an HTTP request. A path the cache does not know is absent for
`GET` and `HEAD` and unsupported otherwise. -/
def request (cfg : Config) (c : Content) (method : Method) (path body : Bytes) (state : State)
    (decompress : Compression → Bytes → Option Bytes := plainDecompress) :
    Response × State :=
  match route method path body with
  | some found => handle cfg c decompress found state
  | none => (if method = .get ∨ method = .head then .absent else .unsupported, state)

/-- `applyAll` is the surface's `run`. -/
theorem applyAll_run (cfg : Config) (c : Content) (ops : List Op) (tree : Node) :
    applyAll cfg c ops tree = Surface.run (surface cfg c) ops tree := by
  induction ops generalizing tree with
  | nil => rfl
  | cons op ops ih =>
    simp only [applyAll, Surface.run, surface]
    cases apply cfg c op tree with
    | ok next => exact ih next
    | error refusal => rfl

/-- A commit leaves a well-formed tree. -/
theorem commit_wellFormed (ops : List Op) (next old : State)
    (wf : WellFormed cfg c old.tree) : WellFormed cfg c (commit cfg c ops next old).2.tree := by
  unfold commit
  cases ran : applyAll cfg c ops old.tree with
  | error refusal => exact wf
  | ok tree => exact Surface.run_preserves (lawful cfg c) ops wf (applyAll_run cfg c ops old.tree ▸ ran)

/-- One settlement pass over waiting narinfos preserves tree well-formedness. -/
theorem settleWaitingPass_wellFormed (nar : Bytes) (waiting : List (Bytes × Nat)) (tree : Node)
    (wf : WellFormed cfg c tree) : WellFormed cfg c (settleWaitingPass cfg c nar waiting tree).1 := by
  have hStep : ∀ (ws : List (Bytes × Nat)) (acc : Node × List (Bytes × Nat) × Bool),
      WellFormed cfg c acc.1 →
      WellFormed cfg c (ws.foldl
        (fun (accTree, kept, progressed) item =>
          match apply cfg c (.put item.1 nar) accTree with
          | .ok nextTree => (nextTree, kept, true)
          | .error (.missingReference _) => (accTree, kept ++ [item], progressed)
          | .error _ => (accTree, kept, progressed))
        acc).1 := by
    intro ws
    induction ws with
    | nil => intro acc hAcc; exact hAcc
    | cons item rest ih =>
      intro acc hAcc
      simp only [List.foldl_cons]
      cases hApp : apply cfg c (.put item.1 nar) acc.1 with
      | ok nextTree =>
        exact ih _ (Surface.run_preserves (lawful cfg c) [.put item.1 nar] hAcc
          (by simp [Surface.run, surface, hApp]))
      | error e =>
        cases e <;> exact ih _ hAcc
  exact hStep waiting (tree, [], false) wf

/-- Fixed-point `settleWaitingLoop` preserves tree well-formedness. -/
theorem settleWaitingLoop_wellFormed (nar : Bytes) :
    ∀ (fuel : Nat) (waiting : List (Bytes × Nat)) (tree : Node),
      WellFormed cfg c tree → WellFormed cfg c (settleWaitingLoop cfg c nar fuel waiting tree).1
  | 0, _, _, wf => wf
  | fuel + 1, waiting, tree, wf => by
    unfold settleWaitingLoop
    have hPass := settleWaitingPass_wellFormed (cfg := cfg) (c := c) nar waiting tree wf
    cases hEq : settleWaitingPass cfg c nar waiting tree with
    | mk tree' rest =>
      cases rest with
      | mk kept progressed =>
        rw [hEq] at hPass
        cases progressed
        · exact hPass
        · exact settleWaitingLoop_wellFormed nar fuel kept tree' hPass

/-- Settling waiting staged narinfos preserves tree well-formedness. -/
theorem settleWaiting_wellFormed (nar : Bytes) (waiting : List (Bytes × Nat)) (tree : Node)
    (wf : WellFormed cfg c tree) : WellFormed cfg c (settleWaiting cfg c nar waiting tree).1 :=
  settleWaitingLoop_wellFormed nar (waiting.length + 1) waiting tree wf

/-- One pass of `settleStagedPass` preserves tree well-formedness. -/
theorem settleStagedPass_wellFormed (nars : List (Bytes × Bytes × Nat)) (infos : List (Bytes × Nat))
    (tree : Node) (wf : WellFormed cfg c tree) :
    WellFormed cfg c (settleStagedPass cfg c nars infos tree).1 := by
  have hStep : ∀ (ws : List (Bytes × Nat)) (acc : Node × List (Bytes × Nat) × Bool),
      WellFormed cfg c acc.1 →
      WellFormed cfg c (ws.foldl
        (fun (accTree, kept, progressed) item =>
          match Narinfo.read cfg.storeDir item.1 with
          | .error _ => (accTree, kept, progressed)
          | .ok (_, facts) =>
            match ((nars.lookup facts.narHash).map (·.1)).or (getNar cfg c accTree facts.narHash) with
            | none => (accTree, kept ++ [item], progressed)
            | some body =>
              match apply cfg c (.put item.1 body) accTree with
              | .ok nextTree => (nextTree, kept, true)
              | .error (.missingReference _) => (accTree, kept ++ [item], progressed)
              | .error _ => (accTree, kept, progressed))
        acc).1 := by
    intro ws
    induction ws with
    | nil => intro acc hAcc; exact hAcc
    | cons item rest ih =>
      intro acc hAcc
      simp only [List.foldl_cons]
      cases hRead : Narinfo.read cfg.storeDir item.1 with
      | error _ => exact ih _ hAcc
      | ok pair =>
        rcases pair with ⟨uploaded, facts⟩
        simp only []
        cases hBody : ((nars.lookup facts.narHash).map (·.1)).or (getNar cfg c acc.1 facts.narHash) with
        | none => exact ih _ hAcc
        | some body =>
          simp only []
          cases hApp : apply cfg c (.put item.1 body) acc.1 with
          | ok nextTree =>
            exact ih _ (Surface.run_preserves (lawful cfg c) [.put item.1 body] hAcc
              (by simp [Surface.run, surface, hApp]))
          | error e =>
            cases e <;> exact ih _ hAcc
  exact hStep infos (tree, [], false) wf

/-- Fixed-point `settleStagedLoop` preserves tree well-formedness. -/
theorem settleStagedLoop_wellFormed (nars : List (Bytes × Bytes × Nat)) :
    ∀ (fuel : Nat) (infos : List (Bytes × Nat)) (tree : Node),
      WellFormed cfg c tree → WellFormed cfg c (settleStagedLoop cfg c nars fuel infos tree).1
  | 0, _, _, wf => wf
  | fuel + 1, infos, tree, wf => by
    unfold settleStagedLoop
    have hPass := settleStagedPass_wellFormed (cfg := cfg) (c := c) nars infos tree wf
    cases hEq : settleStagedPass cfg c nars infos tree with
    | mk tree' rest =>
      cases rest with
      | mk kept progressed =>
        rw [hEq] at hPass
        cases progressed
        · exact hPass
        · exact settleStagedLoop_wellFormed nars fuel kept tree' hPass

/-- Re-settling staged narinfos after a commit preserves tree well-formedness. -/
theorem settleStaged_wellFormed (nars : List (Bytes × Bytes × Nat)) (infos : List (Bytes × Nat))
    (tree : Node) (wf : WellFormed cfg c tree) :
    WellFormed cfg c (settleStaged cfg c nars infos tree).1 :=
  settleStagedLoop_wellFormed nars (infos.length + 1) infos tree wf

/-- Every request leaves the tree well formed: staging never reaches the
tree except through the surface's writes. -/
theorem handle_wellFormed (decompress : Compression → Bytes → Option Bytes) (found : Request)
    (state : State) (wf : WellFormed cfg c state.tree) :
    WellFormed cfg c (handle cfg c decompress found state).2.tree := by
  cases found with
  | get found => simp only [handle]; split <;> exact wf
  | head found => exact wf
  | delete hash => exact commit_wellFormed _ _ _ wf
  | putNar fileHash comp body =>
    simp only [handle]
    repeat' split
    all_goals first
      | exact wf
      | exact commit_wellFormed _ _ _ wf
      | exact settleStaged_wellFormed _ _ _ (settleWaiting_wellFormed _ _ _ wf)
  | putNarinfo hash text =>
    simp only [handle]
    repeat' split
    all_goals first
      | exact wf
      | exact commit_wellFormed _ _ _ wf
      | (rename_i hApp
         exact settleStaged_wellFormed _ _ _
           (Surface.run_preserves (lawful cfg c) _ wf (applyAll_run cfg c _ state.tree ▸ hApp)))

/-- An uploaded archive whose uncompressed `NarHash` no staged narinfo names
is staged and nothing else: the tree, and so everything the cache serves, is
unchanged. -/
theorem putNar_staged (decompress : Compression → Bytes → Option Bytes)
    (fileHash : Bytes) (comp : Compression) (body : Bytes) (state : State)
    (unnamed : ∀ nar, decompress comp body = some nar →
      state.infos.filter (names cfg (Base32.encode (Sha256.hash nar)) ·.1) = []) :
    (handle cfg c decompress (.putNar fileHash comp body) state).2.tree = state.tree := by
  simp only [handle]
  split
  · rfl
  · cases decomp : decompress comp body with
    | none => rfl
    | some nar =>
      simp only [unnamed nar decomp]
      repeat' split
      all_goals rfl

/-- A refused commit changes nothing. -/
theorem commit_refused {ops : List Op} {next old : State} {error : Error}
    (refused : (commit cfg c ops next old).1 = .refused error) : (commit cfg c ops next old).2 = old := by
  unfold commit at refused ⊢
  cases ran : applyAll cfg c ops old.tree with
  | ok tree => simp [ran] at refused
  | error refusal => rfl

/-- A refused request changes neither the tree nor the staging state. -/
theorem refused_unchanged {decompress : Compression → Bytes → Option Bytes} {found : Request}
    {state : State} {error : Error}
    (refused : (handle cfg c decompress found state).1 = .refused error) :
    (handle cfg c decompress found state).2 = state := by
  generalize answered : handle cfg c decompress found state = answer at refused ⊢
  cases found with
  | get found =>
    simp only [handle] at answered
    split at answered <;> subst answered <;> rfl
  | head found =>
    subst answered
    rfl
  | delete hash =>
    subst answered
    exact commit_refused refused
  | putNar fileHash comp body =>
    simp only [handle] at answered
    split at answered
    · subst answered; rfl
    · split at answered
      · subst answered; rfl
      · split at answered
        · subst answered; rfl
        · split at answered
          · split at answered
            · subst answered; simp at refused
            · split at answered
              · subst answered; simp at refused
              · subst answered; rfl
          · split at answered
            · subst answered; rfl
            · subst answered; simp at refused
  | putNarinfo hash text =>
    simp only [handle] at answered
    split at answered
    · subst answered; rfl
    · split at answered
      · subst answered; rfl
      · split at answered
        · subst answered; rfl
        · split at answered
          · subst answered; exact commit_refused refused
          · split at answered
            · subst answered; simp at refused
            · split at answered
              · split at answered
                · subst answered; rfl
                · subst answered; simp at refused
              · split at answered
                · subst answered; simp at refused
                · subst answered; rfl

/-- `putNarinfo` rejects any narinfo containing a malformed `Sig:` line with
`.refused .badSignature` without mutating `state`, consistently across initial
pre-NAR uploads, staged merges, and post-commit signature updates. -/
theorem putNarinfo_rejects_invalid_signature (decompress : Compression → Bytes → Option Bytes)
    {hash text : Bytes} {uploaded : Narinfo} {facts : Narinfo.Facts} {sig : Bytes} {state : State}
    (parsed : Narinfo.read cfg.storeDir text = .ok (uploaded, facts))
    (rightName : facts.path.hash = hash)
    (hasSig : sig ∈ Narinfo.values Narinfo.keySig uploaded.lines)
    (badSig : Narinfo.validSignature sig = false) :
    handle cfg c decompress (.putNarinfo hash text) state = (.refused .badSignature, state) := by
  have hNotAll : (Narinfo.values Narinfo.keySig uploaded.lines).all Narinfo.validSignature = false := by
    cases hAll : (Narinfo.values Narinfo.keySig uploaded.lines).all Narinfo.validSignature with
    | false => rfl
    | true =>
      have hOk := List.all_eq_true.mp hAll sig hasSig
      rw [badSig] at hOk
      cases hOk
  simp [handle, parsed, rightName, hNotAll]

/-- `putNar` checks `Base32.encode (Sha256.hash body) = fileHash` BEFORE
invoking `decompress` or `Nar.parse`, returning `.refused .hashMismatch` for
any mismatched wire body regardless of `decompress`. -/
theorem putNar_checks_fileHash_first (decompress : Compression → Bytes → Option Bytes)
    {fileHash : Bytes} (comp : Compression) {body : Bytes} (state : State)
    (mismatch : Base32.encode (Sha256.hash body) ≠ fileHash) :
    handle cfg c decompress (.putNar fileHash comp body) state = (.refused .hashMismatch, state) := by
  simp [handle, mismatch]

/-- Per-narinfo settlement isolates valid staged narinfos from permanently
invalid ones: if a staged `badText` fails `apply (.put badText nar)` with a
permanent error (such as `.sizeMismatch`) and a staged `goodText` succeeds,
settling `[bad, good]` commits `goodText` into the tree and evicts `badText`
from staging rather than rolling back the batch. -/
theorem putNar_isolates_invalid_staged_narinfo {badText goodText nar : Bytes} {t1 t2 : Nat}
    {tree tree' : Node} {err : Error}
    (permErr : ∀ base, err ≠ .missingReference base)
    (hBad : apply cfg c (.put badText nar) tree = .error err)
    (hGood : apply cfg c (.put goodText nar) tree = .ok tree') :
    settleWaiting cfg c nar [(badText, t1), (goodText, t2)] tree = (tree', []) := by
  unfold settleWaiting settleWaitingLoop settleWaitingPass
  simp only [List.length_cons, List.length_nil, List.foldl_cons, List.foldl_nil, hBad]
  cases err with
  | missingReference base => exact absurd rfl (permErr base)
  | _ => simp [hGood, settleWaitingLoop, settleWaitingPass]

/-- **No First-Writer-Wins Pre-Staging Poisoning:**
If a bogus narinfo `badText` (same `(path.hash, narHash)` but conflicting
`Narinfo.fingerprint`, failing `apply (.put badText nar)` with a permanent error
such as `.sizeMismatch`) is staged BEFORE a valid narinfo `goodText`, both
coexist in `state.infos`, and when `putNar` arrives, `badText` is evicted and
`goodText` commits cleanly into `tree'` with staging empty! -/
theorem bogus_staged_narinfo_does_not_block_valid {decompress : Compression → Bytes → Option Bytes}
    {comp : Compression} {wireHash wireBody badText goodText nar : Bytes}
    {badInfo goodInfo : Narinfo} {badFacts goodFacts : Narinfo.Facts} {lit : Nar.Lit}
    {tree tree' : Node} {err : Error} (now : Nat)
    (hBadRead : Narinfo.read cfg.storeDir badText = .ok (badInfo, badFacts))
    (hBadSigs : (Narinfo.values Narinfo.keySig badInfo.lines).all Narinfo.validSignature = true)
    (hGoodSigs : (Narinfo.values Narinfo.keySig goodInfo.lines).all Narinfo.validSignature = true)
    (hCap : 2 ≤ cfg.maxStagedPerKey)
    (hCapInfos : 2 ≤ cfg.maxStagedInfos)
    (hBadHash : badFacts.path.hash = goodFacts.path.hash)
    (hBadNarHash : badFacts.narHash = goodFacts.narHash)
    (hDiffFp : Narinfo.fingerprint cfg.storeDir badInfo.lines ≠
      Narinfo.fingerprint cfg.storeDir goodInfo.lines)
    (hWire : Base32.encode (Sha256.hash wireBody) = wireHash)
    (hDecomp : decompress comp wireBody = some nar)
    (hAdmit : admit cfg goodText nar = .ok (goodInfo, goodFacts, lit))
    (hBadErr : apply cfg c (.put badText nar) tree = .error err)
    (hPermErr : ∀ base, err ≠ .missingReference base)
    (hGoodApply : apply cfg c (.put goodText nar) tree = .ok tree')
    (hServedAfter : (getNar cfg c tree' goodFacts.narHash).isSome = true)
    (hFresh : holds tree goodFacts.path.hash = false)
    (hUnserved : getNar cfg c tree goodFacts.narHash = none) :
    let s1 := (handle cfg c decompress (.putNarinfo goodFacts.path.hash badText) ⟨tree, [], [], now⟩).2
    let s2 := (handle cfg c decompress (.putNarinfo goodFacts.path.hash goodText) s1).2
    let s3 := (handle cfg c decompress (.putNar wireHash comp wireBody) s2).2
    s3 = ⟨tree', [], [], now⟩ := by
  obtain ⟨hGoodRead, hParsed, hHashed, _⟩ := admit_ok hAdmit
  have hUnread : record cfg c tree goodFacts.path.hash = none := by
    cases hR : record cfg c tree goodFacts.path.hash with
    | none => rfl
    | some found => simp [record_holds hR] at hFresh
  have hKeyNe : infoKey cfg badText ≠ infoKey cfg goodText := by
    simp only [infoKey, hBadRead, hGoodRead, ne_eq, Option.some.injEq, Prod.mk.injEq]
    intro hEq
    exact hDiffFp hEq.2.2
  have hKeyBeqF : (infoKey cfg badText == infoKey cfg goodText) = false := beq_false_of_ne hKeyNe
  have hCap0 : 0 < cfg.maxStagedPerKey := by omega
  have hCap1 : 1 < cfg.maxStagedPerKey := by omega
  have hCapI0 : 0 < cfg.maxStagedInfos := by omega
  have hCapI1 : 1 < cfg.maxStagedInfos := by omega
  have hS1 : (handle cfg c decompress (.putNarinfo goodFacts.path.hash badText) ⟨tree, [], [], now⟩).2 =
      ⟨tree, [], [(badText, now)], now⟩ := by
    simp [handle, hBadRead, hBadHash, hBadSigs, hBadNarHash, newSignatures, hUnread, hFresh,
      hUnserved, canStageInfo, stagedCountFor, stageInfo, infoKey, hCap0, hCapI0]
  have hS2 : (handle cfg c decompress (.putNarinfo goodFacts.path.hash goodText)
      ⟨tree, [], [(badText, now)], now⟩).2 =
      ⟨tree, [], [(badText, now), (goodText, now)], now⟩ := by
    have hKGood : infoKey cfg goodText =
        some (goodFacts.path.hash, goodFacts.narHash, Narinfo.fingerprint cfg.storeDir goodInfo.lines) := by
      simp [infoKey, hGoodRead]
    have hBeq : (infoKey cfg badText == some (goodFacts.path.hash, goodFacts.narHash,
        Narinfo.fingerprint cfg.storeDir goodInfo.lines)) = false := by
      rw [← hKGood]
      exact hKeyBeqF
    have hCan2 : canStageInfo cfg [(badText, now)] goodText = true := by
      simp [canStageInfo, hKGood, hBeq, stagedCountFor, infoBaseKey, hBadRead, hBadHash,
        hBadNarHash, hCap1, hCapI1]
    simp only [handle, hGoodRead, ne_eq, not_true_eq_false, ↓reduceIte, hGoodSigs, Bool.not_true,
      Bool.false_eq_true, newSignatures, hUnread, hFresh, List.lookup_nil, Option.map_none,
      hUnserved, Option.or_self, hCan2, stageInfo, hKGood, List.any_cons, List.any_nil, hBeq,
      Bool.or_false, List.cons_append, List.nil_append]
  have hSettle : settleWaiting cfg c nar [(badText, now), (goodText, now)] tree = (tree', []) :=
    putNar_isolates_invalid_staged_narinfo hPermErr hBadErr hGoodApply
  have hServedNotNone : (getNar cfg c tree' goodFacts.narHash).isNone = false := by
    cases hG : getNar cfg c tree' goodFacts.narHash <;> simp_all
  dsimp only
  rw [hS1, hS2]
  simp only [handle, hWire, hDecomp, hParsed, ne_eq, not_true_eq_false, ↓reduceIte,
    Option.isNone_some, Bool.false_eq_true, hHashed, List.filter_cons,
    List.filter_nil, names, hBadRead, hGoodRead, hBadNarHash, decide_true, Bool.not_true,
    hSettle, hServedNotNone, hServedAfter, Bool.false_and, List.append_nil, settleStaged,
    settleStagedLoop, settleStagedPass, List.foldl_nil, prune]

/-- Reverse-ordered dependent narinfos sharing the same `narHash` both settle
cleanly in a single `settleWaiting` call: when `depText` depends on `baseText`
and was staged first, pass 1 commits `baseText` while keeping `depText`, and
pass 2 commits `depText` into `tree2` leaving staging empty. -/
theorem settleWaiting_fixes_reverse_deps {depText baseText nar baseHash : Bytes} {t1 t2 : Nat}
    {tree tree1 tree2 : Node}
    (hDepBefore : apply cfg c (.put depText nar) tree = .error (.missingReference baseHash))
    (hBase : apply cfg c (.put baseText nar) tree = .ok tree1)
    (hDepAfter : apply cfg c (.put depText nar) tree1 = .ok tree2) :
    settleWaiting cfg c nar [(depText, t1), (baseText, t2)] tree = (tree2, []) := by
  simp [settleWaiting, settleWaitingLoop, settleWaitingPass, hDepBefore, hBase, hDepAfter]

/-- When a store path `hash` is already present in `state.tree` and an uploaded
narinfo carries valid signatures and adds no new signatures (for example, it
carries a conflicting fingerprint), `putNarinfo` short-circuits cleanly and
never stages the bogus narinfo in `state.infos`. -/
theorem putNarinfo_existing_no_stage (decompress : Compression → Bytes → Option Bytes)
    {hash text : Bytes} {uploaded : Narinfo} {facts : Narinfo.Facts} {state : State}
    (parsed : Narinfo.read cfg.storeDir text = .ok (uploaded, facts))
    (rightName : facts.path.hash = hash)
    (validSigs : (Narinfo.values Narinfo.keySig uploaded.lines).all Narinfo.validSignature = true)
    (present : holds state.tree hash = true)
    (noNewSigs : newSignatures cfg c state.tree hash uploaded = []) :
    handle cfg c decompress (.putNarinfo hash text) state = (.done, state) := by
  simp [handle, parsed, rightName, validSigs, noNewSigs, present]

/-- Upload order does not matter, for both uncompressed and compressed
archives. With nothing staged and the archive not already served, uploading
a new path's archive (under any supported compression that decompresses to
`nar` and matches its wire hash) and then its narinfo, or the narinfo and then
the archive, both end with the tree of the one surface write and nothing
staged. -/
theorem upload_either_order {decompress : Compression → Bytes → Option Bytes}
    {comp : Compression} {wireHash wireBody text nar : Bytes} {info : Narinfo}
    {facts : Narinfo.Facts} {lit : Nar.Lit} {tree' : Node} (now : Nat)
    (wireHashed : Base32.encode (Sha256.hash wireBody) = wireHash)
    (decompressed : decompress comp wireBody = some nar)
    (admitted : admit cfg text nar = .ok (info, facts, lit))
    (validSigs : (Narinfo.values Narinfo.keySig info.lines).all Narinfo.validSignature = true)
    (hCap : 1 ≤ cfg.maxStagedPerKey)
    (hCapInfos : 1 ≤ cfg.maxStagedInfos)
    (hCapNars : 1 ≤ cfg.maxStagedNars)
    (applied : apply cfg c (.put text nar) tree = .ok tree')
    (servedAfter : (getNar cfg c tree' facts.narHash).isSome = true)
    (fresh : holds tree facts.path.hash = false) (unserved : getNar cfg c tree facts.narHash = none) :
    (handle cfg c decompress (.putNarinfo facts.path.hash text)
        (handle cfg c decompress (.putNar wireHash comp wireBody) ⟨tree, [], [], now⟩).2).2 =
          ⟨tree', [], [], now⟩ ∧
      (handle cfg c decompress (.putNar wireHash comp wireBody)
        (handle cfg c decompress (.putNarinfo facts.path.hash text) ⟨tree, [], [], now⟩).2).2 =
          ⟨tree', [], [], now⟩ := by
  obtain ⟨checked, parsed, hashed, _⟩ := admit_ok admitted
  have unread : record cfg c tree facts.path.hash = none := by
    cases read : record cfg c tree facts.path.hash with
    | none => rfl
    | some found => simp [record_holds read] at fresh
  have hCap0 : 0 < cfg.maxStagedPerKey := by omega
  have hCapI0 : 0 < cfg.maxStagedInfos := by omega
  have hCapN0 : 0 < cfg.maxStagedNars := by omega
  constructor
  · have hNotNone : getNar cfg c tree' facts.narHash ≠ none := by
      intro hEq; rw [hEq] at servedAfter; simp at servedAfter
    simp [handle, wireHashed, decompressed, parsed, hashed, checked, validSigs, canStageNar,
      hCapN0, stageNar, applyAll, applied, settleStaged, settleStagedLoop, settleStagedPass,
      newSignatures, unread, fresh, unserved, prune, hNotNone]
  · have hServedNotNone : (getNar cfg c tree' facts.narHash).isNone = false := by
      cases hG : getNar cfg c tree' facts.narHash <;> simp_all
    simp [handle, wireHashed, decompressed, parsed, hashed, checked, validSigs, canStageInfo,
      stagedCountFor, hCap0, hCapI0, stageInfo, infoKey, settleWaiting, settleWaitingLoop,
      settleWaitingPass, settleStaged, settleStagedLoop, settleStagedPass, applied, List.lookup,
      unserved, names, newSignatures, unread, fresh, servedAfter, hServedNotNone, prune]

/-! ## What staging holds -/

/-- Staging holds only archives still waiting for a narinfo: no staged
archive has a NAR hash the tree serves. -/
def Unserved (cfg : Config) (c : Content) (state : State) : Prop :=
  ∀ item ∈ state.nars, getNar cfg c state.tree item.1 = none

/-- Pruned staging holds no served archive. -/
theorem prune_unserved (cfg : Config) (c : Content) (state : State) : Unserved cfg c (prune cfg c state) := by
  intro item staged
  have kept := (List.mem_filter.mp staged).2
  simpa [prune] using kept

/-- A commit leaves no served archive staged. -/
theorem commit_unserved (ops : List Op) (next : State) {old : State} (clean : Unserved cfg c old) :
    Unserved cfg c (commit cfg c ops next old).2 := by
  unfold commit
  cases applyAll cfg c ops old.tree with
  | ok tree => exact prune_unserved cfg c _
  | error refusal => exact clean

/-- No request leaves a served archive staged. -/
theorem handle_unserved (decompress : Compression → Bytes → Option Bytes) (found : Request)
    {state : State} (clean : Unserved cfg c state) :
    Unserved cfg c (handle cfg c decompress found state).2 := by
  cases found with
  | get found => simp only [handle]; split <;> exact clean
  | head found => exact clean
  | delete hash => exact commit_unserved _ _ clean
  | putNar fileHash comp body =>
    simp only [handle]
    split
    · exact clean
    · split
      · exact clean
      · split
        · exact clean
        · split
          · split
            · exact clean
            · next unservedNow =>
              split
              · intro item staged
                dsimp only [stageNar] at staged
                rcases List.mem_cons.mp staged with new | old
                · subst new
                  simpa using unservedNow
                · exact clean item (List.mem_filter.mp old).1
              · exact clean
          · split
            · exact clean
            · exact prune_unserved cfg c _
  | putNarinfo hash text =>
    simp only [handle]
    repeat' split
    all_goals first | exact clean | exact commit_unserved _ _ clean | exact prune_unserved cfg c _

/-- Dropping aged uploads leaves no served archive staged, and does not
touch the tree. -/
theorem tick_unserved (now : Nat) {state : State} (clean : Unserved cfg c state) :
    Unserved cfg c (tick now state) ∧ (tick now state).tree = state.tree :=
  ⟨fun item staged => clean item (List.mem_filter.mp staged).1, rfl⟩

/-- After a tick, every staged archive AND every staged narinfo has waited
less than `stagingLimit`. Staging therefore holds at most the uploads of the
last hour, however many never get their other half. -/
theorem tick_recent (now : Nat) (state : State) :
    (∀ item ∈ (tick now state).nars, now < item.2.2 + stagingLimit) ∧
      (∀ item ∈ (tick now state).infos, now < item.2 + stagingLimit) :=
  ⟨fun _ staged => by simpa using (List.mem_filter.mp staged).2,
   fun _ staged => by simpa using (List.mem_filter.mp staged).2⟩

/-- Every `(pathHash, narHash)` pair has at most `cfg.maxStagedPerKey` staged
narinfos waiting in `state.infos`. -/
def StagedPerKeyBounded (cfg : Config) (state : State) : Prop :=
  ∀ pathHash narHash, stagedCountFor cfg state.infos pathHash narHash ≤ cfg.maxStagedPerKey

private theorem filter_partition_length {α : Type} (p q : α → Bool) :
    ∀ (xs : List α),
      ((xs.filter (!p ·)).filter q).length + ((xs.filter p).filter q).length =
        (xs.filter q).length
  | [] => by simp
  | x :: xs => by
    have ih := filter_partition_length p q xs
    cases hp : p x <;> cases hq : q x <;>
      simp only [List.filter_cons, hp, hq, Bool.not_true, Bool.not_false, Bool.false_eq_true,
        ↓reduceIte, List.length_cons] <;> omega

private theorem settleWaitingPass_filter_le (nar : Bytes) (q : Bytes × Nat → Bool)
    (waiting : List (Bytes × Nat)) (tree : Node) :
    (((settleWaitingPass cfg c nar waiting tree).2.1).filter q).length ≤
      (waiting.filter q).length := by
  have hStep : ∀ (ws : List (Bytes × Nat)) (acc : Node × List (Bytes × Nat) × Bool),
      ((ws.foldl
        (fun (accTree, kept, progressed) item =>
          match apply cfg c (.put item.1 nar) accTree with
          | .ok nextTree => (nextTree, kept, true)
          | .error (.missingReference _) => (accTree, kept ++ [item], progressed)
          | .error _ => (accTree, kept, progressed))
        acc).2.1.filter q).length ≤
        (acc.2.1.filter q).length + (ws.filter q).length := by
    intro ws
    induction ws with
    | nil => intro acc; simp
    | cons item rest ih =>
      intro acc
      rcases acc with ⟨accTree, kept, progressed⟩
      simp only [List.foldl_cons]
      cases hApp : apply cfg c (.put item.1 nar) accTree with
      | ok nextTree =>
        have h := ih (nextTree, kept, true)
        cases hq : q item <;>
          simp only [List.filter_cons, hq, Bool.false_eq_true, ↓reduceIte, List.length_cons] at h ⊢ <;> omega
      | error e =>
        cases e with
        | missingReference _ =>
          have h := ih (accTree, kept ++ [item], progressed)
          cases hq : q item <;>
            simp only [List.filter_append, List.filter_cons, List.filter_nil, hq,
              Bool.false_eq_true, ↓reduceIte, List.length_append, List.length_cons,
              List.length_nil] at h ⊢ <;> omega
        | _ =>
          have h := ih (accTree, kept, progressed)
          cases hq : q item <;>
            simp only [List.filter_cons, hq, Bool.false_eq_true, ↓reduceIte, List.length_cons] at h ⊢ <;> omega
  simpa [settleWaitingPass] using hStep waiting (tree, [], false)

private theorem settleWaitingLoop_filter_le (nar : Bytes) (q : Bytes × Nat → Bool) :
    ∀ (fuel : Nat) (waiting : List (Bytes × Nat)) (tree : Node),
      (((settleWaitingLoop cfg c nar fuel waiting tree).2).filter q).length ≤
        (waiting.filter q).length
  | 0, _, _ => Nat.le_refl _
  | fuel + 1, waiting, tree => by
    unfold settleWaitingLoop
    have hPass := settleWaitingPass_filter_le (cfg := cfg) (c := c) nar q waiting tree
    cases hEq : settleWaitingPass cfg c nar waiting tree with
    | mk tree' rest =>
      cases rest with
      | mk kept progressed =>
        rw [hEq] at hPass
        cases progressed
        · exact hPass
        · exact Nat.le_trans (settleWaitingLoop_filter_le nar q fuel kept tree') hPass

private theorem settleStagedPass_filter_le (nars : List (Bytes × Bytes × Nat))
    (q : Bytes × Nat → Bool) (infos : List (Bytes × Nat)) (tree : Node) :
    (((settleStagedPass cfg c nars infos tree).2.1).filter q).length ≤
      (infos.filter q).length := by
  have hStep : ∀ (ws : List (Bytes × Nat)) (acc : Node × List (Bytes × Nat) × Bool),
      ((ws.foldl
        (fun (accTree, kept, progressed) item =>
          match Narinfo.read cfg.storeDir item.1 with
          | .error _ => (accTree, kept, progressed)
          | .ok (_, facts) =>
            match ((nars.lookup facts.narHash).map (·.1)).or (getNar cfg c accTree facts.narHash) with
            | none => (accTree, kept ++ [item], progressed)
            | some body =>
              match apply cfg c (.put item.1 body) accTree with
              | .ok nextTree => (nextTree, kept, true)
              | .error (.missingReference _) => (accTree, kept ++ [item], progressed)
              | .error _ => (accTree, kept, progressed))
        acc).2.1.filter q).length ≤
        (acc.2.1.filter q).length + (ws.filter q).length := by
    intro ws
    induction ws with
    | nil => intro acc; simp
    | cons item rest ih =>
      intro acc
      rcases acc with ⟨accTree, kept, progressed⟩
      simp only [List.foldl_cons]
      cases hRead : Narinfo.read cfg.storeDir item.1 with
      | error _ =>
        have h := ih (accTree, kept, progressed)
        cases hq : q item <;>
          simp only [List.filter_cons, hq, Bool.false_eq_true, ↓reduceIte, List.length_cons] at h ⊢ <;> omega
      | ok pair =>
        rcases pair with ⟨uploaded, facts⟩
        simp only []
        cases hBody : ((nars.lookup facts.narHash).map (·.1)).or (getNar cfg c accTree facts.narHash) with
        | none =>
          have h := ih (accTree, kept ++ [item], progressed)
          cases hq : q item <;>
            simp only [List.filter_append, List.filter_cons, List.filter_nil, hq,
              Bool.false_eq_true, ↓reduceIte, List.length_append, List.length_cons,
              List.length_nil] at h ⊢ <;> omega
        | some body =>
          simp only []
          cases hApp : apply cfg c (.put item.1 body) accTree with
          | ok nextTree =>
            have h := ih (nextTree, kept, true)
            cases hq : q item <;>
              simp only [List.filter_cons, hq, Bool.false_eq_true, ↓reduceIte, List.length_cons] at h ⊢ <;> omega
          | error e =>
            cases e with
            | missingReference _ =>
              have h := ih (accTree, kept ++ [item], progressed)
              cases hq : q item <;>
                simp only [List.filter_append, List.filter_cons, List.filter_nil, hq,
                  Bool.false_eq_true, ↓reduceIte, List.length_append, List.length_cons,
                  List.length_nil] at h ⊢ <;> omega
            | _ =>
              have h := ih (accTree, kept, progressed)
              cases hq : q item <;>
                simp only [List.filter_cons, hq, Bool.false_eq_true, ↓reduceIte, List.length_cons] at h ⊢ <;> omega
  simpa [settleStagedPass] using hStep infos (tree, [], false)

private theorem settleStagedLoop_filter_le (nars : List (Bytes × Bytes × Nat))
    (q : Bytes × Nat → Bool) :
    ∀ (fuel : Nat) (infos : List (Bytes × Nat)) (tree : Node),
      (((settleStagedLoop cfg c nars fuel infos tree).2).filter q).length ≤
        (infos.filter q).length
  | 0, _, _ => Nat.le_refl _
  | fuel + 1, infos, tree => by
    unfold settleStagedLoop
    have hPass := settleStagedPass_filter_le (cfg := cfg) (c := c) nars q infos tree
    cases hEq : settleStagedPass cfg c nars infos tree with
    | mk tree' rest =>
      cases rest with
      | mk kept progressed =>
        rw [hEq] at hPass
        cases progressed
        · exact hPass
        · exact Nat.le_trans (settleStagedLoop_filter_le nars q fuel kept tree') hPass

private theorem replaceFirstInfo_filter_le {pred q : Bytes × Nat → Bool}
    {update : Bytes × Nat → Bytes × Nat}
    (hPres : ∀ item, pred item = true → q (update item) = q item) :
    ∀ (infos : List (Bytes × Nat)),
      ((replaceFirstInfo pred update infos).filter q).length ≤ (infos.filter q).length
  | [] => by simp [replaceFirstInfo]
  | item :: rest => by
    unfold replaceFirstInfo
    cases hp : pred item with
    | true =>
      simp only [↓reduceIte, List.filter_cons, hPres item hp]
      have hSub : ((rest.filter (!pred ·)).filter q).length ≤ (rest.filter q).length := by
        have hPart := filter_partition_length pred q rest
        omega
      cases hq : q item <;>
        simp only [Bool.false_eq_true, ↓reduceIte, List.length_cons] <;> omega
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, List.filter_cons]
      have ih := replaceFirstInfo_filter_le hPres rest
      cases hq : q item <;>
        simp only [Bool.false_eq_true, ↓reduceIte, List.length_cons] <;> omega

private theorem mergeStagedInfo_infoBaseKey (cfg : Config) {prev text : Bytes}
    {k : Bytes × Bytes × Option Bytes}
    (hPrev : infoKey cfg prev = some k)
    (hText : infoKey cfg text = some k) :
    infoBaseKey cfg (mergeStagedInfo cfg prev text) = infoBaseKey cfg prev := by
  unfold infoKey at hPrev hText
  cases hR1 : Narinfo.read cfg.storeDir prev with
  | error _ => simp [hR1] at hPrev
  | ok p1 =>
    rcases p1 with ⟨held, facts₁⟩
    simp only [hR1, Option.some.injEq] at hPrev
    cases hR2 : Narinfo.read cfg.storeDir text with
    | error _ => simp [hR2] at hText
    | ok p2 =>
      rcases p2 with ⟨uploaded, facts₂⟩
      simp only [hR2, Option.some.injEq] at hText
      have hFp : Narinfo.fingerprint cfg.storeDir uploaded.lines =
          Narinfo.fingerprint cfg.storeDir held.lines := by
        have hEq := hText.trans hPrev.symm
        exact congrArg (fun t => t.2.2) hEq
      obtain ⟨merged, hMerged, _, _⟩ := mergeStagedInfo_preserves_signatures cfg hR1 hR2 hFp
      simp [infoBaseKey, hMerged, hR1]

private theorem stageInfo_count_le (cfg : Config) {infos : List (Bytes × Nat)} {text : Bytes}
    {now : Nat}
    (hBnd : ∀ pathHash narHash, stagedCountFor cfg infos pathHash narHash ≤ cfg.maxStagedPerKey)
    (hCan : canStageInfo cfg infos text = true) :
    ∀ pathHash narHash,
      stagedCountFor cfg (stageInfo cfg infos text now) pathHash narHash ≤ cfg.maxStagedPerKey := by
  intro pathHash narHash
  let q : Bytes × Nat → Bool := fun item => infoBaseKey cfg item.1 == some (pathHash, narHash)
  unfold stageInfo
  cases hK : infoKey cfg text with
  | some k =>
    simp only [canStageInfo, hK] at hCan
    cases hAny : infos.any (fun item => infoKey cfg item.1 == some k) with
    | true =>
      simp only [hAny, ↓reduceIte]
      have hPres : ∀ item, (infoKey cfg item.1 == some k) = true →
          q (mergeStagedInfo cfg item.1 text, item.2) = q item := by
        intro item hPred
        have hItemK : infoKey cfg item.1 = some k := beq_iff_eq.mp hPred
        simp only [q, mergeStagedInfo_infoBaseKey cfg hItemK hK]
      exact Nat.le_trans (replaceFirstInfo_filter_le hPres infos) (hBnd pathHash narHash)
    | false =>
      simp only [hAny, Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true, decide_eq_true_eq] at hCan ⊢
      have hBase : infoBaseKey cfg text = some (k.1, k.2.1) := by
        unfold infoKey at hK
        cases hR : Narinfo.read cfg.storeDir text with
        | error _ => simp [hR] at hK
        | ok pair =>
          rcases pair with ⟨info, facts⟩
          simp only [hR, Option.some.injEq] at hK
          subst hK
          simp [infoBaseKey, hR]
      simp only [stagedCountFor, List.filter_append, List.length_append, List.filter_cons,
        List.filter_nil, hBase]
      by_cases hMatch : (k.1, k.2.1) = (pathHash, narHash)
      · rcases Prod.mk.inj hMatch with ⟨rfl, rfl⟩
        simp only [beq_self_eq_true, ↓reduceIte, List.length_cons, List.length_nil]
        exact hCan.1
      · have hF : (some (k.1, k.2.1) == some (pathHash, narHash)) = false :=
          beq_false_of_ne (fun h => hMatch (Option.some.inj h))
        simp only [hF, Bool.false_eq_true, ↓reduceIte, List.length_nil, Nat.add_zero]
        exact hBnd pathHash narHash
  | none =>
    have hBaseNone : infoBaseKey cfg text = none := by
      unfold infoKey at hK
      cases hR : Narinfo.read cfg.storeDir text with
      | error _ => simp [infoBaseKey, hR]
      | ok _ => simp [hR] at hK
    cases hAny : infos.any (fun item => item.1 == text) with
    | true =>
      simp only [hAny, ↓reduceIte]
      have hPres : ∀ item, (item.1 == text) = true → q (text, item.2) = q item := by
        intro item hPred
        have hEq : item.1 = text := beq_iff_eq.mp hPred
        simp [q, hEq]
      exact Nat.le_trans (replaceFirstInfo_filter_le hPres infos) (hBnd pathHash narHash)
    | false =>
      simp only [hAny, Bool.false_eq_true, ↓reduceIte, stagedCountFor, List.filter_append,
        List.length_append, List.filter_cons, List.filter_nil, hBaseNone, reduceCtorEq,
        beq_iff_eq, List.length_nil, Nat.add_zero]
      exact hBnd pathHash narHash

/-- Every request preserves `StagedPerKeyBounded`: no `(storePathHash, narHash)`
pair can ever exceed `cfg.maxStagedPerKey` staged conflicting narinfos. -/
theorem handle_staged_per_key_bounded (decompress : Compression → Bytes → Option Bytes)
    (found : Request) {state : State} (bounded : StagedPerKeyBounded cfg state) :
    StagedPerKeyBounded cfg (handle cfg c decompress found state).2 := by
  cases found with
  | get _ => simp only [handle]; split <;> exact bounded
  | head _ => exact bounded
  | delete _ =>
    simp only [handle, commit]
    cases applyAll cfg c _ state.tree <;> exact bounded
  | putNar fileHash comp body =>
    simp only [handle]
    split
    · exact bounded
    · split
      · exact bounded
      · split
        · exact bounded
        · next nar _ _ =>
          let narHash := Base32.encode (Sha256.hash nar)
          cases hWait : state.infos.filter (names cfg narHash ·.1) with
          | nil =>
            dsimp only
            split
            · exact bounded
            · split <;> exact bounded
          | cons hd tl =>
            dsimp only
            split
            · exact bounded
            · intro pathHash narHash'
              let q : Bytes × Nat → Bool := fun item => infoBaseKey cfg item.1 == some (pathHash, narHash')
              let waitRes := settleWaiting cfg c nar (hd :: tl) state.tree
              let otherInfos := state.infos.filter (!names cfg narHash ·.1)
              let stagedNars :=
                if (getNar cfg c waitRes.1 narHash).isSome then state.nars
                else stageNar state.nars narHash nar state.now
              have hS2 : (((settleStaged cfg c stagedNars (otherInfos ++ waitRes.2) waitRes.1).2).filter q).length ≤
                  ((otherInfos ++ waitRes.2).filter q).length :=
                settleStagedLoop_filter_le stagedNars q _ _ _
              have hW : (waitRes.2.filter q).length ≤ ((hd :: tl).filter q).length :=
                settleWaitingLoop_filter_le nar q _ _ _
              have hPart := filter_partition_length (fun item : Bytes × Nat => names cfg narHash item.1) q state.infos
              have hBnd : (state.infos.filter q).length ≤ cfg.maxStagedPerKey := bounded pathHash narHash'
              rw [hWait] at hPart
              simp only [List.filter_append, List.length_append] at hS2
              have hOtherEq : (otherInfos.filter q).length =
                  ((state.infos.filter (!names cfg narHash ·.1)).filter q).length := rfl
              have hGoal : (((settleStaged cfg c stagedNars (otherInfos ++ waitRes.2) waitRes.1).2).filter q).length ≤
                  cfg.maxStagedPerKey := by
                omega
              simpa [prune, stagedCountFor, q, waitRes, otherInfos, stagedNars] using hGoal
  | putNarinfo hash text =>
    simp only [handle]
    split
    · exact bounded
    · split
      · exact bounded
      · split
        · exact bounded
        · split
          · simp only [commit]
            cases applyAll cfg c _ state.tree <;> exact bounded
          · split
            · exact bounded
            · split
              · split
                · exact bounded
                · intro pathHash narHash
                  exact Nat.le_trans
                    (settleStagedLoop_filter_le (cfg := cfg) (c := c) _ _ _ _ _)
                    (bounded pathHash narHash)
              · split
                · next hCan => exact stageInfo_count_le cfg bounded hCan
                · exact bounded

/-- Global staging capacity invariant: total staged narinfos and total staged
archives stay within `cfg.maxStagedInfos` and `cfg.maxStagedNars`. -/
def StagedGlobalBounded (cfg : Config) (state : State) : Prop :=
  state.infos.length ≤ cfg.maxStagedInfos ∧ state.nars.length ≤ cfg.maxStagedNars

private theorem filter_length_lt_of_mem_false {α : Type} {p : α → Bool} {xs : List α} {a : α}
    (hMem : a ∈ xs) (hFalse : p a = false) : (xs.filter p).length < xs.length := by
  induction xs with
  | nil => cases hMem
  | cons hd tl ih =>
    simp only [List.filter_cons, List.length_cons]
    rcases List.mem_cons.mp hMem with rfl | hTl
    · simp only [hFalse, Bool.false_eq_true, ↓reduceIte]
      have hLe := List.length_filter_le p tl
      omega
    · have hLt := ih hTl
      split
      · simp only [List.length_cons]; omega
      · omega

private theorem filter_const_true {α : Type} : ∀ xs : List α, xs.filter (fun _ => true) = xs
  | [] => rfl
  | x :: xs => congrArg (x :: ·) (filter_const_true xs)

private theorem stageNar_length_le (cfg : Config) {nars : List (Bytes × Bytes × Nat)}
    {narHash nar : Bytes} {now : Nat}
    (hBnd : nars.length ≤ cfg.maxStagedNars)
    (hCan : canStageNar cfg nars narHash = true) :
    (stageNar nars narHash nar now).length ≤ cfg.maxStagedNars := by
  unfold stageNar
  simp only [List.length_cons]
  unfold canStageNar at hCan
  cases hAny : nars.any (·.1 == narHash) with
  | true =>
    obtain ⟨item, hMem, hEq⟩ := List.any_eq_true.mp hAny
    have hFalse : (fun x : Bytes × Bytes × Nat => decide (x.1 ≠ narHash)) item = false := by
      simp [beq_iff_eq.mp hEq]
    have hLt := filter_length_lt_of_mem_false
      (p := fun x : Bytes × Bytes × Nat => decide (x.1 ≠ narHash)) hMem hFalse
    omega
  | false =>
    simp only [hAny, Bool.false_eq_true, ↓reduceIte, decide_eq_true_eq] at hCan
    have hLe := List.length_filter_le (fun x : Bytes × Bytes × Nat => decide (x.1 ≠ narHash)) nars
    omega

private theorem stageInfo_length_le (cfg : Config) {infos : List (Bytes × Nat)}
    {text : Bytes} {now : Nat}
    (hBnd : infos.length ≤ cfg.maxStagedInfos)
    (hCan : canStageInfo cfg infos text = true) :
    (stageInfo cfg infos text now).length ≤ cfg.maxStagedInfos := by
  let qTrue : Bytes × Nat → Bool := fun _ => true
  unfold stageInfo
  cases hK : infoKey cfg text with
  | some k =>
    simp only [canStageInfo, hK] at hCan
    cases hAny : infos.any (fun item => infoKey cfg item.1 == some k) with
    | true =>
      simp only [hAny, ↓reduceIte]
      have hSub := replaceFirstInfo_filter_le (q := qTrue)
        (pred := fun item => infoKey cfg item.1 == some k)
        (update := fun (prev, prevTs) => (mergeStagedInfo cfg prev text, prevTs))
        (fun _ _ => rfl) infos
      simp only [qTrue, filter_const_true] at hSub
      exact Nat.le_trans hSub hBnd
    | false =>
      simp only [hAny, Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true, decide_eq_true_eq] at hCan ⊢
      simp only [List.length_append, List.length_cons, List.length_nil]
      exact hCan.2
  | none =>
    simp only [canStageInfo, hK] at hCan
    cases hAny : infos.any (fun item => item.1 == text) with
    | true =>
      simp only [hAny, ↓reduceIte]
      have hSub := replaceFirstInfo_filter_le (q := qTrue)
        (pred := fun item => item.1 == text)
        (update := fun (_, prevTs) => (text, prevTs))
        (fun _ _ => rfl) infos
      simp only [qTrue, filter_const_true] at hSub
      exact Nat.le_trans hSub hBnd
    | false =>
      simp only [hAny, Bool.false_eq_true, ↓reduceIte, decide_eq_true_eq] at hCan ⊢
      simp only [List.length_append, List.length_cons, List.length_nil]
      exact hCan

private theorem prune_global_bounded {state : State} (bounded : StagedGlobalBounded cfg state) :
    StagedGlobalBounded cfg (prune cfg c state) :=
  ⟨bounded.1, Nat.le_trans (List.length_filter_le _ _) bounded.2⟩

/-- Every request preserves `StagedGlobalBounded`: total staged narinfos never
exceed `cfg.maxStagedInfos` and total staged archives never exceed
`cfg.maxStagedNars`. -/
theorem handle_staged_global_bounded (decompress : Compression → Bytes → Option Bytes)
    (found : Request) {state : State} (bounded : StagedGlobalBounded cfg state) :
    StagedGlobalBounded cfg (handle cfg c decompress found state).2 := by
  let qTrue : Bytes × Nat → Bool := fun _ => true
  cases found with
  | get _ => simp only [handle]; split <;> exact bounded
  | head _ => exact bounded
  | delete _ =>
    simp only [handle, commit]
    cases applyAll cfg c _ state.tree with
    | error _ => exact bounded
    | ok _ => exact prune_global_bounded bounded
  | putNar fileHash comp body =>
    simp only [handle]
    split
    · exact bounded
    · split
      · exact bounded
      · split
        · exact bounded
        · next nar _ _ =>
          let narHash := Base32.encode (Sha256.hash nar)
          cases hWait : state.infos.filter (names cfg narHash ·.1) with
          | nil =>
            dsimp only
            split
            · exact bounded
            · split
              · next hCan => exact ⟨bounded.1, stageNar_length_le cfg bounded.2 hCan⟩
              · exact bounded
          | cons hd tl =>
            dsimp only
            split
            · exact bounded
            · next hNotFull =>
              let waitRes := settleWaiting cfg c nar (hd :: tl) state.tree
              let otherInfos := state.infos.filter (!names cfg narHash ·.1)
              let stagedNars :=
                if (getNar cfg c waitRes.1 narHash).isSome then state.nars
                else stageNar state.nars narHash nar state.now
              have hNars : stagedNars.length ≤ cfg.maxStagedNars := by
                dsimp only [stagedNars]
                split
                · exact bounded.2
                · next hNotSome =>
                  have hIsNone : (getNar cfg c waitRes.1 narHash).isNone = true := by
                    cases hG : getNar cfg c waitRes.1 narHash <;> simp_all
                  have hCan : canStageNar cfg state.nars narHash = true := by
                    cases hC : canStageNar cfg state.nars narHash with
                    | true => rfl
                    | false =>
                      have hBoth : ((getNar cfg c (settleWaiting cfg c nar (hd :: tl) state.tree).fst
                            (Base32.encode (Sha256.hash nar))).isNone &&
                          !canStageNar cfg state.nars (Base32.encode (Sha256.hash nar))) = true := by
                        simpa [waitRes, narHash] using And.intro hIsNone hC
                      exact absurd hBoth hNotFull
                  exact stageNar_length_le cfg bounded.2 hCan
              have hS2 := settleStagedLoop_filter_le (cfg := cfg) (c := c) stagedNars qTrue
                ((otherInfos ++ waitRes.2).length + 1) (otherInfos ++ waitRes.2) waitRes.1
              have hW := settleWaitingLoop_filter_le (cfg := cfg) (c := c) nar qTrue
                ((hd :: tl).length + 1) (hd :: tl) state.tree
              have hPart := filter_partition_length (fun item : Bytes × Nat => names cfg narHash item.1)
                qTrue state.infos
              rw [hWait] at hPart
              simp only [qTrue, filter_const_true, List.length_append] at hS2 hW hPart
              have hInfos : (settleStaged cfg c stagedNars (otherInfos ++ waitRes.2) waitRes.1).2.length ≤
                  cfg.maxStagedInfos := by
                have hBnd := bounded.1
                have hOtherEq : otherInfos.length =
                    (state.infos.filter (!names cfg narHash ·.1)).length := rfl
                have hWEq : waitRes.2.length =
                    (settleWaitingLoop cfg c nar ((hd :: tl).length + 1) (hd :: tl) state.tree).2.length := rfl
                unfold settleStaged
                simp only [List.length_append]
                omega
              exact prune_global_bounded (cfg := cfg) (c := c) ⟨hInfos, hNars⟩
  | putNarinfo hash text =>
    simp only [handle]
    split
    · exact bounded
    · split
      · exact bounded
      · split
        · exact bounded
        · split
          · simp only [commit]
            cases applyAll cfg c _ state.tree with
            | error _ => exact bounded
            | ok _ => exact prune_global_bounded bounded
          · split
            · exact bounded
            · split
              · split
                · exact bounded
                · next tree1 _ =>
                  apply prune_global_bounded
                  refine ⟨?_, bounded.2⟩
                  have hS := settleStagedLoop_filter_le (cfg := cfg) (c := c) state.nars qTrue
                    (state.infos.length + 1) state.infos tree1
                  simp only [qTrue, filter_const_true] at hS
                  exact Nat.le_trans hS bounded.1
              · split
                · next hCan => exact ⟨stageInfo_length_le cfg bounded.1 hCan, bounded.2⟩
                · exact bounded

/-- The state after a sequence of requests. -/
def handleAll (cfg : Config) (c : Content) (requests : List Request) (state : State)
    (decompress : Compression → Bytes → Option Bytes := plainDecompress) : State :=
  requests.foldl (fun before found => (handle cfg c decompress found before).2) state

/-- After any sequence of requests from empty staging, total staged narinfos
stay within `cfg.maxStagedInfos` and total staged archives stay within
`cfg.maxStagedNars`. -/
theorem staged_global_bounded (requests : List Request) (tree : Node) (now : Nat)
    (decompress : Compression → Bytes → Option Bytes := plainDecompress) :
    StagedGlobalBounded cfg (handleAll cfg c requests ⟨tree, [], [], now⟩ decompress) := by
  have step : ∀ (requests : List Request) (state : State), StagedGlobalBounded cfg state →
      StagedGlobalBounded cfg (handleAll cfg c requests state decompress) := by
    intro requests
    induction requests with
    | nil => exact fun _ b => b
    | cons found rest ih =>
      exact fun state b => ih _ (handle_staged_global_bounded decompress found b)
  exact step requests _ ⟨Nat.zero_le _, Nat.zero_le _⟩

/-- After any sequence of requests from empty staging, every `(storePathHash,
narHash)` pair holds at most `cfg.maxStagedPerKey` staged narinfos. -/
theorem staged_per_key_bounded (requests : List Request) (tree : Node) (now : Nat)
    (decompress : Compression → Bytes → Option Bytes := plainDecompress) :
    StagedPerKeyBounded cfg (handleAll cfg c requests ⟨tree, [], [], now⟩ decompress) := by
  have step : ∀ (requests : List Request) (state : State), StagedPerKeyBounded cfg state →
      StagedPerKeyBounded cfg (handleAll cfg c requests state decompress) := by
    intro requests
    induction requests with
    | nil => exact fun _ b => b
    | cons found rest ih =>
      exact fun state b => ih _ (handle_staged_per_key_bounded decompress found b)
  exact step requests _ (fun _ _ => by simp [stagedCountFor])

/-- After any sequence of requests from a state with nothing staged, every
staged archive's hash is served by no present path. -/
theorem staged_unserved (requests : List Request) (tree : Node) (now : Nat)
    (decompress : Compression → Bytes → Option Bytes := plainDecompress) :
    Unserved cfg c (handleAll cfg c requests ⟨tree, [], [], now⟩ decompress) := by
  have step : ∀ (requests : List Request) (state : State), Unserved cfg c state →
      Unserved cfg c (handleAll cfg c requests state decompress) := by
    intro requests
    induction requests with
    | nil => exact fun _ clean => clean
    | cons found rest ih => exact fun state clean => ih _ (handle_unserved decompress found clean)
  exact step requests _ (fun _ staged => nomatch staged)

end Terrane.Nix.Cache
