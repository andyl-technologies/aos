import Terrane.Host.Seal

/-!
# The programs

Terrane is eight programs. This module is the table of them (`programs`):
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
  anyone. `terraned` holds issuer public keys only: it can check a token and
  cannot make one. It sees tokens and request signatures and never a
  client's holder key, so it holds no key that signs a client's commits:
  every commit a client publishes is signed by that client. A writable
  protocol surface the gateway serves commits under the exposure's own
  token (`Config.Exposure.tokenFile`), which is issued to that exposure
  alone and names it as the author.
* Only the collector deletes packs, and the collector never moves a ref.

An implementation conforms when each program reproduces every checked-in
vector of the commands listed for it: given the input, the program's own
code computes the expected output.

Theorems:

* `programs_distinct`, `modelCommands_distinct`: no program name and no
  command name is listed twice.
* `vectors_known`, `vectors_distinct`: a program lists only known commands,
  each once.
* `every_command_covered`: every command is reproduced by some program.
* `every_program_specified`: every program names at least one module and at
  least one command.
* `sealer_isolated`, `fuse_isolated`, `gateway_signs_nothing`: the three
  restrictions the design rests on.
* `one_sealed_writer`, `one_cache_writer`: exactly one program may write
  `sealed/` and exactly one the rest of the cache, the same two programs as
  `Host.Dir.writer`.
* `one_collector`: exactly one daemon may delete from a store, and it may
  not write a ref.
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
  /-- A token or the private holder key that goes with one. -/
  | token
  /-- A client's private holder key: the key that signs the commits a client
  makes. A program denied this never signs a commit in a client's name. -/
  | commitKey
  /-- An issuer's private key. -/
  | issuerKey
  /-- Credentials that write packs or indexes to a home store. -/
  | storeWrite
  /-- Credentials that write refs. -/
  | refWrite
  /-- Credentials that delete from a store. -/
  | storeDelete
  /-- Write permission in the cache directories `chunks/`, `quarantine/`,
  and `state/`. -/
  | cacheWrite
  /-- Write permission in the cache directories `sealed/`, `staging/`, and
  `pending/`. -/
  | sealedWrite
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

/-- Every command of `terrane-model`, each named for its directory under
`vectors/`. -/
def modelCommands : List String :=
  ["blake3", "sha256", "cbor", "ident", "chunk", "content", "diff", "merge", "shape",
   "mergebase", "blame", "refs", "shards", "publish", "collect", "tiers", "authorize",
   "pattern", "trust", "trustview", "domains", "seal", "cache", "evict", "reclaim", "recover",
   "overlay", "nar", "mount", "view", "gear", "manifest", "node", "treeid", "commit",
   "refrecord", "store", "nixbase32", "storepath", "narinfo", "nixcache", "cli", "config",
   "procedure", "checkout"]

/-- The command line. -/
def terrane : Program where
  name := "terrane"
  role := "Command line: init, commit, checkout, fork, merge, fold, diff, log, blame, tag, " ++
    "delete, push, pull, mount, unmount, token, gc, job, status."
  identity := .caller
  modules :=
    ["Terrane.Cli", "Terrane.Procedure", "Terrane.Checkout", "Terrane.Ident", "Terrane.Cbor",
     "Terrane.Chunker", "Terrane.Content", "Terrane.Tree", "Terrane.Prolly", "Terrane.Algebra",
     "Terrane.History", "Terrane.Refs", "Terrane.Publish", "Terrane.Collect", "Terrane.Tiers",
     "Terrane.Authz", "Terrane.Surface", "Terrane.Overlay", "Terrane.Mount", "Terrane.Wire",
     "Terrane.Format.Gear", "Terrane.Format.Manifest", "Terrane.Format.Node",
     "Terrane.Format.Commit", "Terrane.Format.Pack", "Terrane.Format.RefRecord",
     "Terrane.Format.Token"]
  vectors :=
    ["cli", "procedure", "checkout", "blake3", "cbor", "ident", "chunk", "content", "shape",
     "diff", "merge", "mergebase", "blame", "refs", "publish", "tiers", "authorize", "pattern",
     "overlay", "mount", "view", "gear", "manifest", "node", "treeid", "commit", "refrecord",
     "store"]
  denied := [.cacheWrite, .sealedWrite]

/-- The gateway. -/
def terraned : Program where
  name := "terraned"
  role := "Gateway: the HTTP protocol in front of a store, authorization, and the protocol " ++
    "surfaces (Nix binary cache, REAPI cache, OCI registry, GitHub Actions cache)."
  identity := .system "terraned"
  modules :=
    ["Terrane.Config", "Terrane.Wire", "Terrane.Wire.Gateway", "Terrane.Wire.Errors",
     "Terrane.Store", "Terrane.Refs", "Terrane.Publish",
     "Terrane.Collect", "Terrane.Collect.Check", "Terrane.Authz", "Terrane.Authz.Pattern",
     "Terrane.Authz.Disclosure", "Terrane.Domains", "Terrane.Trust", "Terrane.Trust.View",
     "Terrane.Tiers", "Terrane.Surface", "Terrane.Nar", "Terrane.Nix.Cache",
     "Terrane.Nix.Narinfo", "Terrane.Nix.StorePath", "Terrane.Nix.Base32", "Terrane.Cache.Reapi",
     "Terrane.Cache.Oci", "Terrane.Cache.Actions", "Terrane.Chunker", "Terrane.Content",
     "Terrane.Format.Gear", "Terrane.Format.Manifest", "Terrane.Format.Node",
     "Terrane.Format.Commit", "Terrane.Format.Pack", "Terrane.Format.RefRecord",
     "Terrane.Format.Token", "Terrane.Ident", "Terrane.Cbor"]
  vectors :=
    ["config", "blake3", "sha256", "cbor", "ident", "chunk", "content", "refs", "publish",
     "collect", "tiers", "authorize", "pattern", "trust", "trustview", "domains", "nar", "view",
     "gear", "manifest", "node", "treeid", "commit", "refrecord", "store", "nixbase32",
     "storepath", "narinfo", "nixcache"]
  denied := [.commitKey, .issuerKey, .storeDelete, .cacheWrite, .sealedWrite]

/-- The collector. -/
def collector : Program where
  name := "terrane-gc"
  role := "The collector: marks from every ref, tombstones and deletes packs no ref " ++
    "reaches, and compacts mostly dead packs."
  identity := .system "terrane-gc"
  modules :=
    ["Terrane.Config", "Terrane.Collect", "Terrane.Collect.Protocol", "Terrane.Collect.Check",
     "Terrane.Procedure", "Terrane.Store", "Terrane.Refs", "Terrane.Format.Manifest",
     "Terrane.Format.Node", "Terrane.Format.Commit", "Terrane.Format.Pack",
     "Terrane.Format.RefRecord", "Terrane.Ident", "Terrane.Cbor"]
  vectors :=
    ["config", "collect", "procedure", "blake3", "cbor", "ident", "refs", "manifest", "node",
     "commit", "refrecord", "store"]
  denied := [.token, .commitKey, .issuerKey, .refWrite, .cacheWrite, .sealedWrite]

/-- The host cache daemon. -/
def cached : Program where
  name := "terrane-cached"
  role := "Host cache: verifies and holds chunks on one machine, leases, eviction, quota."
  identity := .system "terrane-cache"
  modules :=
    ["Terrane.Config", "Terrane.Host.System", "Terrane.Host.Cache", "Terrane.Host.Evict",
     "Terrane.Host.Recover", "Terrane.Host.Seal", "Terrane.Tiers", "Terrane.Ident"]
  vectors := ["config", "cache", "evict", "reclaim", "recover", "tiers", "blake3", "ident"]
  denied := [.commitKey, .issuerKey, .storeWrite, .refWrite, .storeDelete, .sealedWrite]

/-- The sealer. -/
def sealer : Program where
  name := "terrane-seal"
  role := "The only writer of the sealed directory: turns a verified file into an " ++
    "immutable fs-verity file."
  identity := .system "terrane-seal"
  modules := ["Terrane.Host.Seal", "Terrane.Host.Recover", "Terrane.Config"]
  vectors := ["seal", "recover", "config"]
  denied :=
    [.network, .token, .commitKey, .issuerKey, .storeWrite, .refWrite, .storeDelete, .cacheWrite]

/-- The FUSE server. -/
def fuse : Program where
  name := "terrane-fuse"
  role := "Read-only FUSE server over a structural index and sealed files."
  identity := .system "terrane-fuse"
  modules :=
    ["Terrane.Fuse", "Terrane.Mount", "Terrane.Surface", "Terrane.Format.Index", "Terrane.Tree",
     "Terrane.Config"]
  vectors := ["mount", "view", "config"]
  denied :=
    [.network, .token, .commitKey, .issuerKey, .storeWrite, .refWrite, .storeDelete, .cacheWrite,
     .sealedWrite]

/-- The tree-job runner. -/
def job : Program where
  name := "terrane-job"
  role := "Runs one shard of a tree job: applies a command to each key of its shard and " ++
    "records its cursor in commits on the job ref."
  identity := .caller
  modules :=
    ["Terrane.Jobs", "Terrane.Procedure", "Terrane.Algebra", "Terrane.Refs", "Terrane.Publish",
     "Terrane.Format.Node", "Terrane.Format.Commit", "Terrane.Format.RefRecord", "Terrane.Ident",
     "Terrane.Cbor"]
  vectors :=
    ["shards", "procedure", "merge", "refs", "publish", "blake3", "cbor", "ident", "node",
     "treeid", "commit", "refrecord"]
  denied := [.issuerKey, .storeDelete, .cacheWrite, .sealedWrite]

/-- The edge reader. -/
def edge : Program where
  name := "terrane-edge"
  role := "The read subset of the gateway, runnable in a WebAssembly worker."
  identity := .worker
  modules :=
    ["Terrane.Wire", "Terrane.Wire.Errors", "Terrane.Authz", "Terrane.Authz.Pattern",
     "Terrane.Authz.Disclosure", "Terrane.Domains", "Terrane.Tiers", "Terrane.Format.RefRecord",
     "Terrane.Format.Token", "Terrane.Ident", "Terrane.Cbor"]
  vectors :=
    ["authorize", "pattern", "domains", "tiers", "blake3", "cbor", "ident", "refrecord", "store"]
  denied :=
    [.commitKey, .issuerKey, .storeWrite, .refWrite, .storeDelete, .cacheWrite, .sealedWrite]

/-- Every program. -/
def programs : List Program :=
  [terrane, terraned, collector, cached, sealer, fuse, job, edge]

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

/-- A program lists only commands that exist. -/
theorem vectors_known : ∀ program ∈ programs, ∀ command ∈ program.vectors,
    command ∈ modelCommands := by decide

/-- A program lists each of its commands once. -/
theorem vectors_distinct : ∀ program ∈ programs, program.vectors.Nodup := by decide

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

/-- The gateway holds no key that signs a client's commits and no key that
issues tokens. -/
theorem gateway_signs_nothing :
    terraned.mayHold .commitKey = false ∧ terraned.mayHold .issuerKey = false := by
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
collector may not write a ref. -/
theorem one_collector :
    (∀ program ∈ programs, program.user.isSome = true →
      program.mayHold .storeDelete = true → program = collector) ∧
      collector.mayHold .storeDelete = true ∧ collector.mayHold .refWrite = false := by
  decide

/-- No two daemons run as the same user, so file ownership tells them
apart. -/
theorem daemon_users_distinct : (programs.filterMap (·.user)).Nodup := by decide

end Terrane.Programs
