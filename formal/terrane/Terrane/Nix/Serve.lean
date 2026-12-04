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
never staged: its `PUT` succeeds and the body is dropped. Every commit
drops the staged archives whose hash it made served (`prune`). An upload
whose other half never arrives is dropped once it has waited `stagingLimit`
(one hour) by `tick`, which the gateway takes before each request.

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
* `handle_wellFormed`: every request leaves the tree well formed.
* `upload_either_order`: for a new path, archive then narinfo, and narinfo
  then archive, give the tree of the one surface write.
* `staged_unserved`, `handle_unserved`: after any request sequence, no
  staged archive has a NAR hash a present path serves. Staging holds only
  archives still waiting for a narinfo.
* `tick_unserved`, `tick_recent`: dropping aged uploads touches no tree, and
  afterwards nothing staged is older than `stagingLimit`.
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

/-- Answers a request.

An uploaded archive's wire body must hash to the 52-character hash in its path;
compressed uploads (`.nar.zst`, `.nar.xz`) are decompressed via `decompress`,
and the resulting uncompressed NAR must be canonical (`Nar.parse`). Its
uncompressed `NarHash` is used to bind any staged narinfos that name it (in
one commit, oldest first, refused if any is); otherwise an archive the tree
already serves under that `NarHash` is accepted and dropped, and any other is
staged. A narinfo must pass its check and be uploaded under its own hash part.
If the path is already present and shares the stored narinfo's signed
`Narinfo.fingerprint`, any new `Sig` lines are unioned into the stored narinfo
in one commit (`newSignatures`). Otherwise it is bound to the staged archive
with its `NarHash`, or else to the archive the tree already serves under that
hash; with neither, it is staged. Every commit prunes staging, so a staged
archive whose hash became served is dropped with it. -/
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
    match decompress comp body with
    | none => (.refused .badCompression, state)
    | some nar =>
      if (Nar.parse nar).isNone then (.refused .notCanonical, state)
      else if Base32.encode (Sha256.hash body) ≠ fileHash then (.refused .hashMismatch, state)
      else
        let narHash := Base32.encode (Sha256.hash nar)
        match state.infos.filter (names cfg narHash ·.1) with
        | [] =>
          if (getNar cfg c state.tree narHash).isSome then (.done, state)
          else (.done, { state with nars := (narHash, nar, state.now) :: state.nars })
        | waiting =>
          commit cfg c (waiting.map (Op.put ·.1 nar))
            { state with infos := state.infos.filter (!names cfg narHash ·.1) } state
  | .putNarinfo hash text, state =>
    match Narinfo.read cfg.storeDir text with
    | .error problem => (.refused (.narinfo problem), state)
    | .ok (uploaded, facts) =>
      if facts.path.hash ≠ hash then (.refused .wrongName, state)
      else
        match newSignatures cfg c state.tree hash uploaded with
        | first :: more => commit cfg c ((first :: more).map (Op.addSignature hash)) state state
        | [] =>
          match ((state.nars.lookup facts.narHash).map (·.1)).or (getNar cfg c state.tree facts.narHash) with
          | some body =>
            commit cfg c [.put text body]
              { state with nars := state.nars.filter (·.1 ≠ facts.narHash) } state
          | none => (.done, { state with infos := state.infos ++ [(text, state.now)] })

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
    all_goals first | exact wf | exact commit_wellFormed _ _ _ wf
  | putNarinfo hash text =>
    simp only [handle]
    repeat' split
    all_goals first | exact wf | exact commit_wellFormed _ _ _ wf

/-- An uploaded archive whose uncompressed `NarHash` no staged narinfo names
is staged and nothing else: the tree, and so everything the cache serves, is
unchanged. -/
theorem putNar_staged (decompress : Compression → Bytes → Option Bytes)
    (fileHash : Bytes) (comp : Compression) (body : Bytes) (state : State)
    (unnamed : ∀ nar, decompress comp body = some nar →
      state.infos.filter (names cfg (Base32.encode (Sha256.hash nar)) ·.1) = []) :
    (handle cfg c decompress (.putNar fileHash comp body) state).2.tree = state.tree := by
  simp only [handle]
  cases decomp : decompress comp body with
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
    · subst answered
      rfl
    · split at answered
      · subst answered
        rfl
      · split at answered
        · subst answered
          rfl
        · split at answered
          · split at answered <;> subst answered <;> simp at refused
          · subst answered
            exact commit_refused refused
  | putNarinfo hash text =>
    simp only [handle] at answered
    split at answered
    · subst answered
      rfl
    · split at answered
      · subst answered
        rfl
      · split at answered
        · subst answered
          exact commit_refused refused
        · split at answered
          · subst answered
            exact commit_refused refused
          · subst answered
            simp at refused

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
    (applied : apply cfg c (.put text nar) tree = .ok tree')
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
  constructor
  · simp [handle, wireHashed, decompressed, parsed, hashed, checked, commit, applyAll, applied,
      newSignatures, unread, unserved, prune]
  · simp [handle, wireHashed, decompressed, parsed, hashed, checked, commit, applyAll, applied,
      List.lookup, unserved, names, newSignatures, unread, prune]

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
              intro item staged
              rcases List.mem_cons.mp staged with new | old
              · subst new
                simpa using unservedNow
              · exact clean item old
          · exact commit_unserved _ _ clean
  | putNarinfo hash text =>
    simp only [handle]
    repeat' split
    all_goals first | exact clean | exact commit_unserved _ _ clean

/-- Dropping aged uploads leaves no served archive staged, and does not
touch the tree. -/
theorem tick_unserved (now : Nat) {state : State} (clean : Unserved cfg c state) :
    Unserved cfg c (tick now state) ∧ (tick now state).tree = state.tree :=
  ⟨fun item staged => clean item (List.mem_filter.mp staged).1, rfl⟩

/-- After a tick, every staged archive has waited less than
`stagingLimit`. Staging therefore holds at most the uploads of the last
hour, however many never get their other half. -/
theorem tick_recent (now : Nat) (state : State) :
    ∀ item ∈ (tick now state).nars, now < item.2.2 + stagingLimit := by
  intro item staged
  simpa using (List.mem_filter.mp staged).2

/-- The state after a sequence of requests. -/
def handleAll (cfg : Config) (c : Content) (requests : List Request) (state : State)
    (decompress : Compression → Bytes → Option Bytes := plainDecompress) : State :=
  requests.foldl (fun before found => (handle cfg c decompress found before).2) state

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
