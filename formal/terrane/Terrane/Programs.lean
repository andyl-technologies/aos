import Terrane.Host.Seal

/-!
# The programs

Terrane is nine programs. This module is the table of them (`programs`):
for each, what it does, which modules specify it, which `terrane-model`
commands it must reproduce, the user it runs as, and what it must never
hold. The root documentation is generated from this table.

The split follows what each program is trusted with:

* A program that parses untrusted input holds as little as possible.
  `terrane-fuse` answers every process that can reach the mount; it holds no
  token, opens no socket, and cannot write the cache it serves from.
* A program that can make a name mean a file does nothing else.
  `terrane-seal` is the only writer of `sealed/`; it has no network and no
  token, so nothing it is given can make it fetch or publish.
* The gateway decides who may write, and so must not be able to write as
  anyone else. `terraned` holds issuer public keys only: it can check a
  token and cannot make one. It sees clients' tokens and request signatures
  and never a client's holder key, so it cannot sign a request or a commit
  as a client: every commit a client publishes is signed by that client.
  The one key the gateway signs WAL segments with is its own. A writable
  protocol surface (an upload to the Nix, REAPI, OCI, or Actions cache)
  appends WAL segments with the token and holder key of its exposure
  (`Config.Exposure.tokenFile`). That token is issued to the exposure, so
  each such WAL segment records the exposure's token and subject and is
  attributable to the exposure, never to the client that sent the upload.
* Only the collector deletes packs, and the collector never appends WAL segments.

An implementation conforms when each program reproduces every checked-in
vector of the commands listed for it: given the input, the program's own
code computes the expected output.

Module and command names are strings, so the model cannot compare them with
its own source tree. Two things keep the table complete. Inside the model,
every command is assigned to a program and no name is listed twice. Outside
it, the `terrane-model` command `programs` prints the table, with
`modules` the sorted `allModules` and `commands` the sorted `allCommands`;
the project's check compares the first with the files under `Terrane/` and
the second with the directories under `vectors/`, and fails on any
difference. A module is therefore assigned to a program or to `shared`, the
modules every program builds on, or the check fails.

Theorems:

* `programs_distinct`, `modelCommands_distinct`: no program name and no
  command name is listed twice.
* `vectors_known`, `vectors_distinct`: a program lists only known commands,
  each once.
* `every_command_covered`: every command is reproduced by some program.
* `every_program_specified`: every program names at least one module and at
  least one command.
* `shared_apart`, `modules_distinct`: a shared module is listed by no
  program, and a program lists each module once.
* `sealer_isolated`, `fuse_isolated`, `gateway_holds_no_client_key`: the
  three restrictions the design rests on.
* `one_sealed_writer`, `one_cache_writer`: exactly one program may write
  `sealed/` and exactly one the rest of the cache, the same two programs as
  `Host.Dir.writer`.
* `one_collector`: exactly one daemon may delete from a store, and it may
  not append WAL segments.
* `daemon_users_distinct`: no two daemons run as the same user.
-/

namespace Terrane.Programs

/-- Who a program runs as. -/
inductive Identity where
  /-- The user who started it. It has that user's files and no others. -/
  | caller
  /-- A system user that exists for this program alone. -/
  | system (user : String)
  /-- No host user: a WebAssembly worker with no filesystem. -/
  | worker
  deriving DecidableEq, Repr

/-- Something a program can be kept from holding. -/
inductive Capability where
  /-- Opening or accepting any network connection. A Unix socket to another
  Terrane program on the same machine is not network. -/
  | network
  /-- A token issued to this program, with its private holder key. -/
  | token
  /-- The private holder key of a token issued to someone else: the key that
  signs a client's requests and commits. A program denied this never acts
  or commits in a client's name. -/
  | clientKey
  /-- An issuer's private key. -/
  | issuerKey
  /-- Credentials that write packs or indexes to a home store. -/
  | storeWrite
  /-- Credentials that append WAL segments to a domain. -/
  | walWrite
  /-- Credentials that delete from a store. -/
  | storeDelete
  /-- Write permission in the cache directories `chunks/`, `quarantine/`,
  and `state/`. -/
  | cacheWrite
  /-- Write permission in the cache directories `sealed/`, `staging/`, and
  `pending/`. -/
  | sealedWrite
  /-- The Snapshot authority Ed25519 signing key (`terrane-compact` only). -/
  | snapshotKey
  /-- The Timestamp authority Ed25519 signing key (`terrane-compact` only). -/
  | timestampKey
  deriving DecidableEq, Repr

/-- One program. -/
structure Program where
  /-- The executable's name. -/
  name : String
  /-- What it does. -/
  role : String
  /-- Who it runs as. -/
  identity : Identity
  /-- The modules of this model that specify it. -/
  modules : List String
  /-- The `terrane-model` commands whose vectors it must reproduce. -/
  vectors : List String
  /-- What it must never hold. The deployment enforces each item outside the
  program: by the user it runs as, by file modes, by its network namespace,
  and by which files it is given. -/
  denied : List Capability
  deriving DecidableEq, Repr

/-- The commands programs reproduce, each named for its directory under
`vectors/`. -/
def modelCommands : List String :=
  ["actions", "authorize", "blake3", "blame", "cache", "catalog", "cbor", "checkout", "chunk",
   "cli", "collect", "commit", "composefs", "config", "content", "diff", "domains", "edge",
   "evict", "fuse", "gateway", "gear", "ident", "index", "keys", "manifest", "merge", "mergebase",
   "mount", "multimap", "nar", "narinfo", "nixbase32", "nixcache", "node", "oci", "overlay",
   "pack", "packindex", "pattern", "procedure", "provenance", "publish", "realize", "reapi",
   "reclaim", "records", "recover", "refs", "retention", "route", "seal", "sha256",
   "shape", "shards", "status", "store", "storepath", "tiers", "token", "treeid", "trust",
   "trustview", "view", "wal"]

/-- The command that prints this table. The project's check replays it; no
program reproduces it. -/
def tableCommand : String := "programs"

/-- Every command of `terrane-model`. The project's check compares this,
sorted, with the directories under `vectors/`. -/
def allCommands : List String :=
  modelCommands ++ [tableCommand]

/-- The modules every program builds on: the shared types, the hash, the
canonical encoding, identifiers, the notion of a stored layout, and this
table. -/
def shared : List String :=
  ["Terrane.Base", "Terrane.Relation", "Terrane.Blake3", "Terrane.Cbor", "Terrane.Ident",
   "Terrane.Format.Layout", "Terrane.Programs"]

/-- The command line. -/
def terrane : Program where
  name := "terrane"
  role := "Command line: init, commit, checkout, fork, merge, fold, diff, log, blame, tag, " ++
    "delete, promote, endorse, recall, push, pull, mount, unmount, token, compact, gc, restore, job, status."
  identity := .caller
  modules :=
    ["Terrane.Cli", "Terrane.Config", "Terrane.Procedure", "Terrane.Checkout", "Terrane.Chunker",
     "Terrane.Content",
     "Terrane.Tree", "Terrane.Prolly", "Terrane.Algebra", "Terrane.History", "Terrane.Refs",
     "Terrane.Store", "Terrane.Collect.Catalog", "Terrane.Collect.Catalog.State",
     "Terrane.Collect.Catalog.Safety", "Terrane.Collect.Catalog.AntiResurrection",
     "Terrane.Collect.Check",
     "Terrane.Tiers", "Terrane.Authz", "Terrane.Authz.Pattern", "Terrane.Domains",
     "Terrane.Domains.CatalogPromote",
     "Terrane.Trust", "Terrane.Trust.View", "Terrane.Surface", "Terrane.Overlay", "Terrane.Mount",
     "Terrane.Composefs",
     "Terrane.Realize", "Terrane.Wire", "Terrane.Wire.Body", "Terrane.Wire.Errors",
     "Terrane.Format.Gear", "Terrane.Format.Manifest", "Terrane.Format.Node",
     "Terrane.Format.TreeId", "Terrane.Format.TreeLoad", "Terrane.Format.Commit",
     "Terrane.Format.Pack", "Terrane.Format.PackIndex",
     "Terrane.Format.Keys", "Terrane.Format.KeyListing", "Terrane.Format.Records",
     "Terrane.Format.Token", "Terrane.Format.Index", "Terrane.Cache.Layout",
     "Terrane.Wal.Keys", "Terrane.Wal.Segment", "Terrane.Wal.Overlay",
     "Terrane.Multimap.Core", "Terrane.Multimap.Manifest", "Terrane.Multimap.Retention",
     "Terrane.Provenance.Labels", "Terrane.Provenance.Recall", "Terrane.Provenance.Router"]
  vectors :=
    ["cli", "procedure", "checkout", "blake3", "cbor", "ident", "chunk", "gear", "content",
     "manifest", "node", "treeid", "shape", "diff", "merge", "mergebase", "blame", "commit",
     "refs", "publish", "pack", "packindex", "keys", "records", "store", "tiers",
     "authorize", "pattern", "token", "overlay", "mount", "view", "composefs", "realize", "index",
     "retention", "route", "status", "wal", "multimap", "provenance"]
  denied := [.cacheWrite, .sealedWrite, .snapshotKey, .timestampKey]

/-- The gateway. -/
def terraned : Program where
  name := "terraned"
  role := "Gateway: the HTTP protocol in front of a store, authorization, and the protocol " ++
    "surfaces (Nix binary cache, REAPI cache, OCI registry, GitHub Actions cache)."
  identity := .system "terraned"
  modules :=
    ["Terrane.Config", "Terrane.Wire", "Terrane.Wire.Body", "Terrane.Wire.Errors",
     "Terrane.Wire.Gateway", "Terrane.Wire.Gateway.Model", "Terrane.Store", "Terrane.Refs",
     "Terrane.History", "Terrane.Collect.Catalog", "Terrane.Collect.Catalog.State",
     "Terrane.Collect.Catalog.Safety", "Terrane.Collect.Catalog.AntiResurrection",
     "Terrane.Collect.Check", "Terrane.Authz", "Terrane.Authz.Pattern",
     "Terrane.Authz.Disclosure", "Terrane.Domains", "Terrane.Domains.CatalogPromote", "Terrane.Trust", "Terrane.Trust.View",
     "Terrane.Tiers", "Terrane.Surface", "Terrane.Nar", "Terrane.Sha256", "Terrane.Nix.Base32",
     "Terrane.Nix.StorePath", "Terrane.Nix.Narinfo", "Terrane.Nix.Serve",
     "Terrane.Nix.Catalog",
     "Terrane.Cache.Layout", "Terrane.Cache.Store", "Terrane.Cache.Reapi",
     "Terrane.Cache.Oci", "Terrane.Cache.Oci.Names",
     "Terrane.Cache.Actions", "Terrane.Cache.Actions.Key", "Terrane.Cache.Actions.Order",
     "Terrane.Chunker", "Terrane.Content", "Terrane.Tree", "Terrane.Prolly", "Terrane.Algebra",
     "Terrane.Format.Gear", "Terrane.Format.Manifest", "Terrane.Format.Node",
     "Terrane.Format.TreeId", "Terrane.Format.TreeLoad", "Terrane.Format.Commit",
     "Terrane.Format.Pack", "Terrane.Format.PackIndex",
     "Terrane.Format.Keys", "Terrane.Format.KeyListing", "Terrane.Format.Records",
     "Terrane.Format.Token",
     "Terrane.Wal.Keys", "Terrane.Wal.Segment", "Terrane.Wal.Overlay",
     "Terrane.Multimap.Core", "Terrane.Multimap.Manifest", "Terrane.Multimap.Retention",
     "Terrane.Provenance.Labels", "Terrane.Provenance.Recall", "Terrane.Provenance.Router"]
  vectors :=
    ["config", "blake3", "sha256", "cbor", "ident", "chunk", "gear", "content", "manifest",
     "node", "treeid", "shape", "commit", "refs", "publish", "collect", "pack",
     "packindex", "keys", "records", "store", "tiers", "authorize", "pattern", "token", "trust",
     "trustview", "domains", "nar", "view", "route", "status", "gateway", "nixbase32",
     "storepath", "narinfo", "nixcache", "reapi", "oci", "actions",
     "wal", "multimap", "provenance", "catalog"]
  denied := [.clientKey, .issuerKey, .storeDelete, .cacheWrite, .sealedWrite, .snapshotKey,
    .timestampKey]

/-- The collector. -/
def collector : Program where
  name := "terrane-gc"
  role := "The unified catalog collector: marks from every L1 manifest and L0 WAL segment, " ++
    "tombstones and deletes unreachable packs, old manifests, and compacted WAL segments."
  identity := .system "terrane-gc"
  modules :=
    ["Terrane.Config", "Terrane.Domains", "Terrane.Jobs",
     "Terrane.Collect.Check", "Terrane.Collect.Catalog", "Terrane.Collect.Catalog.State",
     "Terrane.Collect.Catalog.Safety", "Terrane.Collect.Catalog.AntiResurrection",
     "Terrane.Procedure", "Terrane.Store",
     "Terrane.Refs", "Terrane.Nix.Catalog",
     "Terrane.Cache.Reapi", "Terrane.Cache.Oci", "Terrane.Cache.Actions",
     "Terrane.Format.Manifest", "Terrane.Format.Node", "Terrane.Format.Commit",
     "Terrane.Format.Pack", "Terrane.Format.PackIndex",
     "Terrane.Format.Keys", "Terrane.Format.KeyListing", "Terrane.Format.Records",
     "Terrane.Wal.Keys", "Terrane.Wal.Segment", "Terrane.Wal.Overlay",
     "Terrane.Multimap.Core", "Terrane.Multimap.Manifest", "Terrane.Multimap.Retention",
     "Terrane.Provenance.Labels", "Terrane.Provenance.Recall"]
  vectors :=
    ["config", "collect", "catalog", "procedure", "blake3", "cbor", "ident", "refs", "manifest",
     "node", "commit", "pack", "packindex", "keys", "records", "store", "wal",
     "multimap", "provenance"]
  denied := [.token, .clientKey, .issuerKey, .walWrite, .cacheWrite, .sealedWrite,
    .snapshotKey, .timestampKey]

/-- The optional maintenance/compaction daemon. Compacts writer WAL segments
into immutable L1 manifests and refreshes short-TTL snapshot Timestamps; never
deletes WAL segments or old packs inline and never appends writer WALs. -/
def compactor : Program where
  name := "terrane-compact"
  role := "Optional maintenance/compaction daemon: folds validated WAL segments into " ++
    "immutable numbered L1 manifests, updates watermarks and Hotcaches, and refreshes " ++
    "short-TTL snapshot Timestamps; never deletes WALs or packs."
  identity := .system "terrane-compact"
  modules :=
    ["Terrane.Config", "Terrane.Store", "Terrane.Tree", "Terrane.Prolly",
     "Terrane.Authz", "Terrane.Authz.Pattern", "Terrane.Domains",
     "Terrane.Cache.Reapi", "Terrane.Cache.Oci", "Terrane.Cache.Actions",
     "Terrane.Format.Pack", "Terrane.Format.PackIndex",
     "Terrane.Format.Keys", "Terrane.Format.KeyListing", "Terrane.Format.Records",
     "Terrane.Format.Token", "Terrane.Format.Commit",
     "Terrane.Wal.Keys", "Terrane.Wal.Segment", "Terrane.Wal.Overlay",
     "Terrane.Multimap.Core", "Terrane.Multimap.Manifest", "Terrane.Multimap.Retention",
     "Terrane.Provenance.Labels", "Terrane.Provenance.Recall", "Terrane.Provenance.Router"]
  vectors :=
    ["config", "wal", "multimap", "provenance", "keys", "records", "store", "token",
     "pack", "packindex", "retention", "catalog"]
  denied := [.token, .clientKey, .issuerKey, .walWrite, .storeDelete, .cacheWrite, .sealedWrite]

/-- The host cache daemon. -/
def cached : Program where
  name := "terrane-cached"
  role := "Host cache: verifies and holds chunks on one machine, leases, eviction, quota."
  identity := .system "terrane-cache"
  modules :=
    ["Terrane.Config", "Terrane.Host.System", "Terrane.Host.Cache", "Terrane.Host.Evict",
     "Terrane.Host.Recover", "Terrane.Host.Seal", "Terrane.Tiers", "Terrane.Content",
     "Terrane.Format.PackIndex", "Terrane.Format.Keys"]
  vectors :=
    ["config", "cache", "evict", "reclaim", "recover", "tiers", "blake3", "ident", "packindex",
     "keys"]
  denied := [.clientKey, .issuerKey, .storeWrite, .walWrite, .storeDelete, .sealedWrite,
    .snapshotKey, .timestampKey]

/-- The sealer. -/
def sealer : Program where
  name := "terrane-seal"
  role := "The only writer of the sealed directory: turns a verified file into an " ++
    "immutable fs-verity file."
  identity := .system "terrane-seal"
  modules :=
    ["Terrane.Config", "Terrane.Host.Seal", "Terrane.Host.Recover", "Terrane.Host.System"]
  vectors :=
    ["seal", "recover", "config"]
  denied :=
    [.network, .token, .clientKey, .issuerKey, .storeWrite, .walWrite, .storeDelete, .cacheWrite,
     .snapshotKey, .timestampKey]

/-- The FUSE server. -/
def fuse : Program where
  name := "terrane-fuse"
  role := "Read-only FUSE server over a structural index and sealed files."
  identity := .system "terrane-fuse"
  modules :=
    ["Terrane.Config", "Terrane.Fuse", "Terrane.Fuse.Theorems", "Terrane.Mount",
     "Terrane.Surface", "Terrane.Tree", "Terrane.Content", "Terrane.Format.Index",
     "Terrane.Format.Index.Read", "Terrane.Format.Index.Check", "Terrane.Format.Index.Limits",
     "Terrane.Wire.Errors"]
  vectors :=
    ["fuse", "index", "mount", "view", "status", "config"]
  denied :=
    [.network, .token, .clientKey, .issuerKey, .storeWrite, .walWrite, .storeDelete, .cacheWrite,
     .sealedWrite, .snapshotKey, .timestampKey]

/-- The tree-job runner. -/
def job : Program where
  name := "terrane-job"
  role := "Runs one shard of a tree job: applies a command to each key of its shard and " ++
    "records its cursor in the ns=jobs WAL catalog."
  identity := .caller
  modules :=
    ["Terrane.Config", "Terrane.Jobs", "Terrane.Procedure", "Terrane.Store", "Terrane.Algebra",
     "Terrane.Tree", "Terrane.Prolly", "Terrane.History", "Terrane.Refs",
     "Terrane.Authz", "Terrane.Wire", "Terrane.Wire.Body", "Terrane.Wire.Errors",
     "Terrane.Format.Token", "Terrane.Format.Node", "Terrane.Format.TreeId",
     "Terrane.Format.Commit", "Terrane.Format.Pack", "Terrane.Format.PackIndex",
     "Terrane.Format.Keys", "Terrane.Format.Records",
     "Terrane.Wal.Keys", "Terrane.Wal.Segment", "Terrane.Wal.Overlay",
     "Terrane.Multimap.Core", "Terrane.Multimap.Manifest",
     "Terrane.Provenance.Labels", "Terrane.Provenance.Recall", "Terrane.Provenance.Router"]
  vectors :=
    ["shards", "procedure", "merge", "refs", "publish", "blake3", "cbor", "ident", "node",
     "treeid", "commit", "pack", "packindex", "keys", "wal"]
  denied := [.issuerKey, .storeDelete, .cacheWrite, .sealedWrite, .snapshotKey, .timestampKey]

/-- The edge reader. -/
def edge : Program where
  name := "terrane-edge"
  role := "The stateless 6-route read subset of the gateway (with L1 Hotcache), " ++
    "runnable in a WebAssembly worker."
  identity := .worker
  modules :=
    ["Terrane.Config", "Terrane.Edge", "Terrane.Wire", "Terrane.Wire.Body", "Terrane.Wire.Errors",
     "Terrane.Authz", "Terrane.Authz.Pattern", "Terrane.Authz.Disclosure", "Terrane.Domains",
     "Terrane.Tiers", "Terrane.Format.Token", "Terrane.Format.PackIndex",
     "Terrane.Format.Keys", "Terrane.Format.Records", "Terrane.Wal.Keys",
     "Terrane.Multimap.Core", "Terrane.Multimap.Manifest",
     "Terrane.Provenance.Labels", "Terrane.Provenance.Recall", "Terrane.Provenance.Router"]
  vectors :=
    ["edge", "route", "status", "authorize", "pattern", "domains", "token", "tiers", "blake3",
     "cbor", "ident", "store", "keys", "packindex", "provenance"]
  denied :=
    [.clientKey, .issuerKey, .storeWrite, .walWrite, .storeDelete, .cacheWrite, .sealedWrite,
     .snapshotKey, .timestampKey]

/-- Every program. -/
def programs : List Program :=
  [terrane, terraned, collector, compactor, cached, sealer, fuse, job, edge]

/-- Without repeats, keeping the first occurrence of each name. -/
def unique : List String → List String
  | [] => []
  | name :: rest => name :: (unique rest).filter (· != name)

/-- Every module the table assigns: the shared ones, then each program's.
The project's check compares this, sorted, with the files under `Terrane/`. -/
def allModules : List String :=
  unique (shared ++ programs.flatMap (·.modules))

/-- Whether a program may hold a capability. -/
def Program.mayHold (program : Program) (capability : Capability) : Bool :=
  !program.denied.contains capability

/-- The system user a program runs as, when it has one of its own. -/
def Program.user (program : Program) : Option String :=
  match program.identity with
  | .system user => some user
  | _ => none

/-- No two programs have the same name. -/
theorem programs_distinct : (programs.map (·.name)).Nodup := by decide

/-- No command is listed twice. -/
theorem modelCommands_distinct : modelCommands.Nodup := by decide

/-- The table's own command is not one a program reproduces. -/
theorem allCommands_distinct : allCommands.Nodup := by decide

/-- A program lists only commands that exist. -/
theorem vectors_known : ∀ program ∈ programs, ∀ command ∈ program.vectors,
    command ∈ modelCommands := by decide

/-- A program lists each of its commands once. -/
theorem vectors_distinct : ∀ program ∈ programs, program.vectors.Nodup := by decide

/-- No program lists a shared module: a module is shared or assigned, not
both. -/
theorem shared_apart : ∀ program ∈ programs, ∀ name ∈ program.modules, name ∉ shared := by
  decide

/-- A program lists each of its modules once. -/
theorem modules_distinct : ∀ program ∈ programs, program.modules.Nodup := by decide

/-- Every command is reproduced by at least one program, so no part of the
model is without an implementation that must match it. -/
theorem every_command_covered : ∀ command ∈ modelCommands,
    ∃ program ∈ programs, command ∈ program.vectors := by decide

/-- Every program is specified by at least one module and must reproduce at
least one command. -/
theorem every_program_specified : ∀ program ∈ programs,
    program.modules ≠ [] ∧ program.vectors ≠ [] := by decide

/-- The sealer has no network and no token. -/
theorem sealer_isolated : sealer.mayHold .network = false ∧ sealer.mayHold .token = false := by
  decide

/-- The FUSE server has no token, no network, and no write access to any
part of the cache. -/
theorem fuse_isolated :
    fuse.mayHold .token = false ∧ fuse.mayHold .network = false ∧
      fuse.mayHold .cacheWrite = false ∧ fuse.mayHold .sealedWrite = false := by
  decide

/-- The gateway never holds a client's holder key and never an issuer's
private key: it cannot sign as a client and cannot make a token. It may hold
tokens of its own, one per writable exposure, and commits with those. -/
theorem gateway_holds_no_client_key :
    terraned.mayHold .token = true ∧
      terraned.mayHold .clientKey = false ∧ terraned.mayHold .issuerKey = false := by
  decide

/-- Only the sealer may write `sealed/`, `staging/`, and `pending/`: the
program `Host.Dir.writer` names for them. -/
theorem one_sealed_writer :
    (∀ program ∈ programs, program.mayHold .sealedWrite = true → program = sealer) ∧
      sealer.mayHold .sealedWrite = true ∧ Host.Dir.sealed.writer = .seal ∧
      Host.Dir.staging.writer = .seal ∧ Host.Dir.pending.writer = .seal := by
  decide

/-- Only the cache daemon may write `chunks/`, `quarantine/`, and `state/`:
the program `Host.Dir.writer` names for them. -/
theorem one_cache_writer :
    (∀ program ∈ programs, program.mayHold .cacheWrite = true → program = cached) ∧
      cached.mayHold .cacheWrite = true ∧ Host.Dir.chunks.writer = .cached ∧
      Host.Dir.quarantine.writer = .cached ∧ Host.Dir.state.writer = .cached := by
  decide

/-- Among the daemons only the collector may delete from a store, and the
collector may not append WAL segments. -/
theorem one_collector :
    (∀ program ∈ programs, program.user.isSome = true →
      program.mayHold .storeDelete = true → program = collector) ∧
      collector.mayHold .storeDelete = true ∧ collector.mayHold .walWrite = false := by
  refine ⟨fun p hp hUser hDel => ?_, by decide, by decide⟩
  simp only [programs, List.mem_cons, List.not_mem_nil, or_false] at hp
  rcases hp with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · simp [terrane, Program.user] at hUser
  · simp [terraned, Program.mayHold] at hDel
  · rfl
  · simp [compactor, Program.mayHold] at hDel
  · simp [cached, Program.mayHold] at hDel
  · simp [sealer, Program.mayHold] at hDel
  · simp [fuse, Program.mayHold] at hDel
  · simp [job, Program.user] at hUser
  · simp [edge, Program.user] at hUser

/-- No two daemons run as the same user, so file ownership tells them
apart. -/
theorem daemon_users_distinct : (programs.filterMap (·.user)).Nodup := by decide

/-- The optional maintenance/compaction daemon never holds `storeDelete` or
`walWrite`, enforcing strict decoupling between compaction, writer WAL appends,
and garbage collection. -/
theorem compactor_never_deletes :
    compactor.mayHold .storeDelete = false ∧ compactor.mayHold .walWrite = false := by decide

/-- Only `terrane-compact` holds the Snapshot and Timestamp authority signing
keys, and `terrane-compact` holds no client/exposure `.token`. -/
theorem one_compactor_signing_keys :
    (∀ program ∈ programs,
      (program.mayHold .snapshotKey = true → program = compactor) ∧
      (program.mayHold .timestampKey = true → program = compactor)) ∧
    compactor.mayHold .snapshotKey = true ∧
    compactor.mayHold .timestampKey = true ∧
    compactor.mayHold .token = false := by
  refine ⟨fun p hp => ?_, by decide, by decide, by decide⟩
  simp only [programs, List.mem_cons, List.not_mem_nil, or_false] at hp
  rcases hp with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact ⟨by simp [terrane, Program.mayHold], by simp [terrane, Program.mayHold]⟩
  · exact ⟨by simp [terraned, Program.mayHold], by simp [terraned, Program.mayHold]⟩
  · exact ⟨by simp [collector, Program.mayHold], by simp [collector, Program.mayHold]⟩
  · exact ⟨fun _ => rfl, fun _ => rfl⟩
  · exact ⟨by simp [cached, Program.mayHold], by simp [cached, Program.mayHold]⟩
  · exact ⟨by simp [sealer, Program.mayHold], by simp [sealer, Program.mayHold]⟩
  · exact ⟨by simp [fuse, Program.mayHold], by simp [fuse, Program.mayHold]⟩
  · exact ⟨by simp [job, Program.mayHold], by simp [job, Program.mayHold]⟩
  · exact ⟨by simp [edge, Program.mayHold], by simp [edge, Program.mayHold]⟩

end Terrane.Programs
