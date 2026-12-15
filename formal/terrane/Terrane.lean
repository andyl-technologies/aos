import Terrane.Algebra
import Terrane.Authz.Disclosure
import Terrane.Authz
import Terrane.Authz.Pattern
import Terrane.Base
import Terrane.Blake3
import Terrane.Cache.Actions.Key
import Terrane.Cache.Actions
import Terrane.Cache.Actions.Order
import Terrane.Cache.Layout
import Terrane.Cache.Oci
import Terrane.Cache.Oci.Names
import Terrane.Cache.Reapi
import Terrane.Cache.Store
import Terrane.Cbor
import Terrane.Checkout
import Terrane.Chunker
import Terrane.Cli
import Terrane.Collect.Catalog
import Terrane.Collect.Catalog.AntiResurrection
import Terrane.Collect.Catalog.Safety
import Terrane.Collect.Catalog.State
import Terrane.Collect.Check
import Terrane.Composefs
import Terrane.Config
import Terrane.Content
import Terrane.Domains
import Terrane.Domains.CatalogPromote
import Terrane.Edge
import Terrane.Format.Commit
import Terrane.Format.Gear
import Terrane.Format.Index.Check
import Terrane.Format.Index
import Terrane.Format.Index.Limits
import Terrane.Format.Index.Read
import Terrane.Format.KeyListing
import Terrane.Format.Keys
import Terrane.Format.Layout
import Terrane.Format.Manifest
import Terrane.Format.Node
import Terrane.Format.PackIndex
import Terrane.Format.Pack
import Terrane.Format.Records
import Terrane.Format.Token
import Terrane.Format.TreeId
import Terrane.Format.TreeLoad
import Terrane.Fuse
import Terrane.Fuse.Theorems
import Terrane.History
import Terrane.Host.Cache
import Terrane.Host.Evict
import Terrane.Host.Recover
import Terrane.Host.Seal
import Terrane.Host.System
import Terrane.Ident
import Terrane.Jobs
import Terrane.Mount
import Terrane.Multimap.Core
import Terrane.Multimap.Manifest
import Terrane.Multimap.Retention
import Terrane.Nar
import Terrane.Nix.Base32
import Terrane.Nix.Catalog
import Terrane.Nix.Narinfo
import Terrane.Nix.Serve
import Terrane.Nix.StorePath
import Terrane.Overlay
import Terrane.Procedure
import Terrane.Programs
import Terrane.Prolly
import Terrane.Provenance.Labels
import Terrane.Provenance.Recall
import Terrane.Provenance.Router
import Terrane.Realize
import Terrane.Refs
import Terrane.Relation
import Terrane.Sha256
import Terrane.Store
import Terrane.Surface
import Terrane.Tiers
import Terrane.Tree
import Terrane.Trust
import Terrane.Trust.View
import Terrane.Wal.Keys
import Terrane.Wal.Overlay
import Terrane.Wal.Segment
import Terrane.Wire.Body
import Terrane.Wire.Errors
import Terrane.Wire.Gateway
import Terrane.Wire.Gateway.Model
import Terrane.Wire

/-!
# Terrane: reference

Terrane is a content-addressed store with a filesystem namespace that behaves
like a version-control branch. Bytes live in an object store, a bucket or a
local directory, with no database beside it. A namespace is a Merkle tree, a
view of it is a ref to a commit, and forking, merging, and diffing cost time
proportional to what changed.

This library is Terrane's specification, and the only one. An implementation
is built from it alone: every format, name, order of operations, and decision
is a definition here, and every guarantee is a theorem about those
definitions. Each module's opening comment states its design and lists its
theorems.

## The five nouns

| Noun | What it is | Specified by |
| --- | --- | --- |
| Chunk | A run of file bytes cut by content. | `Chunker`, `Format.Gear` |
| File content | One chunk, or a manifest listing chunks. Its identity is a function of the bytes alone. | `Content`, `Format.Manifest` |
| Tree | A canonical directory of regular files (with an execute bit), symlinks, and nested directories. Each directory is its own search tree. | `Tree`, `Algebra`, `Prolly`, `Format.Node` |
| Commit | A tree, its parents, and a signature. | `History`, `Format.Commit` |
| Ref | A branch, tag, or job name stored as signed `RefOp` rows in the `ns = "refs"` WAL/L1 multimap. | `Refs`, `Wal.Segment`, `Multimap.Core` |

## What to build

`Terrane.Programs.programs` is the table of programs: for each, its role, the
modules that specify it, the `terrane-model` commands whose vectors it must
reproduce, the user it runs as, and what it must never hold.

| Program | Role |
| --- | --- |
| `terrane` | Command line: commit, checkout, fork, merge, fold, diff, log, blame, tag, delete, promote, endorse, recall, push, pull, mount, token, compact, gc. |
| `terraned` | Gateway: the 15-route HTTP protocol in front of a store, authorization, and the protocol surfaces. |
| `terrane-gc` | The unified catalog collector. |
| `terrane-compact` | Optional maintenance/compaction daemon: compacts WAL segments into immutable L1 manifests and refreshes short-TTL snapshot Timestamps; never deletes WALs or old packs. |
| `terrane-cached` | Host cache: verified chunks and sealed files on one machine, leases, eviction, quota. |
| `terrane-seal` | The only writer of the sealed directory. |
| `terrane-fuse` | Read-only FUSE server over a structural index and sealed files. |
| `terrane-job` | Runs one shard of a tree job. |
| `terrane-edge` | The stateless 6-route read subset of the gateway (with L1 Hotcache), runnable in a WebAssembly worker. |

## How to read it

1. `Base`, `Ident`, `Cbor`: digests, the hash with its domains, and the one
   canonical encoding everything structured is written in.
2. `Chunker`, `Content`, `Tree`, `Algebra`, `Prolly`: what a file and a tree
   are, and diff and three-way merge.
3. `History`, `Refs`: commits, merge bases, blame, and multi-writer CRDT ref
   resolution over the `ns = "refs"` labeled multimap (`activeHeads`,
   `resolveBranch`, `resolveTag`).
4. `Store`, `Collect.Catalog`, `Collect.Check`, `Tiers`: the object-store
   primitives assumed and the single unified multi-domain catalog collector.
5. `Authz`, `Trust`, `Domains`: tokens, who may do what, whose content a view
   shows, and what a caller can learn about content it may not read.
6. `Format.*`: the bytes of every stored object and every key.
7. `Wire`, `Wire.Gateway`, `Edge`: the 15-route HTTP protocol, the gateway's
   decision for each request, and the stateless edge reader.
8. `Host.*`: the cache on one machine, sealing, eviction, and recovery.
9. `Surface`, `Overlay`, `Mount`, `Format.Index`, `Fuse`, `Composefs`,
   `Realize`: how a tree is mounted, read-only and writable.
10. `Nar`, `Nix.*`, `Cache.*`: the Nix binary cache, the REAPI cache, the OCI
    registry, the GitHub Actions cache, and unified WAL/L1 catalog projections
    (`Nix.Catalog`, `Nix.Serve`, `Cache.Reapi`, `Cache.Oci`, `Cache.Actions`).
11. `Wal.*`, `Multimap.*`, `Collect.Catalog`, `Provenance.*`: prefix-scoped
    storage, writer-scoped immutable hash-chained WALs, L0+L1 overlay with
    silent WAL-gap freedom, conflict-free labeled multimaps, Hotcache,
    optional server-time compaction decoupled from GC, disjoint Biscuit-style
    trust scopes, digest-bound quorum endorsements, and TUF-style atomic
    recall/freshness routing.
12. `Cli`, `Config`, `Procedure`, `Checkout`, `Jobs`: the command line, the
    daemons' configuration, each command's ordered WAL effects, and tree jobs.

## The guarantees, in brief

- **Identity.** Equal bytes give an equal file reference, and equal trees an
  equal root, whatever sequence of edits produced them. Given no hash
  collisions, an equal root means an equal tree, which is why diff and merge
  may skip a subtree after one comparison (`Content.store_ref_injective`,
  `Prolly.shape_unique`, `Format.Node.rootId_injective`).
- **Merge.** Merge is a pure function of three trees and a policy. It keeps a
  side unchanged where the other did not change, never fails under `ours` or
  `theirs`, and under `fail` refuses exactly when some path conflicts
  (`Algebra.merge_*`).
- **Refs.** Refs live in the `ns = "refs"` labeled multimap as immutable signed
  `RefOp` rows: concurrent writers preserve every active head, a merge commit
  collapses its superseded parents into one head, a single linear writer has
  one head, and deletes suppress only superseded predecessors
  (`Refs.merge_collapses_heads`, `Refs.single_writer_linear`,
  `Refs.delete_suppresses_superseded`).
- **Publication.** Every delta pack and index is uploaded strictly before the
  create-if-absent `appendWal`: a crash at any point leaves either no WAL
  segment visible or every referenced delta pack already durable
  (`Procedure.walPublish_crash_safe`).
- **Collection.** Every object reachable from every L1 manifest and L0 WAL
  segment stays readable across any interleaving of writers, compactors, and
  the unified collector, closing both the silent WAL-gap race and the
  dedup-vs-GC TOCTOU race (`Collect.Catalog.CatalogInv.reach`,
  `Collect.Catalog.catalog_gc_no_dedup_toctou`,
  `Collect.Catalog.catalog_gc_no_silent_wal_gap`).
- **Access.** A request is allowed only by a grant an issuer signed, narrowed
  by every later block, and only with proof the caller holds the token's key.
  A job token that may commit only its own branch cannot advance the baseline
  (`Authz.authorize_iff`, `attenuation_monotone`,
  `job_cannot_advance_baseline`).
- **Disclosure.** Two stores that agree on what a caller may read give that
  caller identical responses to every request, so nothing about another
  domain can be learned, including whether content exists
  (`Domains.observe_agree`, `Wire.Gateway.handle_agree`).
- **Verification.** A client accepts only bytes that hash to the id it asked
  for, whatever tier answered; a verified pack never makes a wrong object
  resolvable; loading a tree returns that tree or nothing (`Tiers.read_exact`,
  `Format.Pack.verify_sound`, `Format.Node.load_exact`).
- **Host cache.** A sealed name always denotes a complete, immutable file
  whose content matches its name; a pinned entry is never deleted; space in
  use never exceeds the limit; recovery restores every invariant from any
  state a crash can leave (`Host.Seal.reachable_inv`,
  `Host.System.reachable_inv`, `Host.Recover.recover_inv`).
- **Mounts.** Committing a writable mount publishes exactly what its
  processes saw; no path escapes a view's subdirectory; the FUSE mount and
  the image mount present the same tree (`Overlay.commit_eq_merged`,
  `Surface.resolve_confined`, `Realize.same_view`).
- **Protocol surfaces.** All four protocol surfaces — Nix (`Nix.Catalog`,
  `Nix.Serve`), REAPI (`Cache.Reapi`), OCI (`Cache.Oci`), and GitHub Actions
  (`Cache.Actions`) — run directly over the unified WAL + L1 multimap,
  `Multimap.prefixScan`, provenance selectors, and compaction-driven retention
  (`Multimap.Retention`); a Nix client's verification of a served archive
  passes and existing signatures stay valid; an action result is served only
  with all its transitive outputs; a present OCI manifest's blobs and index
  children are present; and PR jobs cannot poison baseline Actions caches
  (`Nix.Serve.upload_either_order`, `Narinfo.fingerprint_rewrite`,
  `Cache.Reapi.getActionResult_transitive_complete`, `Cache.Oci.blobs_present`,
  `Cache.Oci.ociRetention_preserves_closures`,
  `Cache.Actions.job_cannot_poison_baseline`).
- **Writer-scoped WAL & Multimap Catalog.** Prefix-routed `ScopedStore`
  confines writers to `<domain>/wal/<writer_id>/` and probes under the
  caller's writable prefix; hash-chained WAL scanning deterministically detects
  any missing sequence number; labeled multimap merge is associative,
  commutative, and idempotent with Hotcache lookup equivalence; compaction
  never deletes inline and is not a liveness dependency; catalog GC closes both
  the silent WAL-gap race and the deduplication-vs-GC TOCTOU race
  (`Store.ScopedStore.confined`, `Wal.silent_wal_gap_freedom`,
  `Wal.equivocation_detected_not_gap`, `Multimap.merge_assoc`,
  `Multimap.hotcache_lookup_equiv`, `Multimap.compactor_never_deletes`,
  `Collect.Catalog.CatalogInv.reach`, `Collect.Catalog.catalog_gc_no_dedup_toctou`,
  `Collect.Catalog.catalog_gc_no_silent_wal_gap`,
  `Collect.Catalog.catalog_anti_resurrection_reach`).
- **Authenticated Label Routing & Catalog Projections.** `origin.*`,
  `endorsed.*`, and `local.*` trust scopes are disjoint; endorsements bind
  strictly to immutable digests with optional $t$-of-$n$ distinct-signer
  quorums; recalls override all positive matches, resist signature
  malleability, enforce authenticated TUF-style freshness with orthogonal
  rollback floors, and prevent WAL resurrection; content-pinned Nix closure
  canonicalization preserves pinned multi-realization coexistence, closes
  input-addressed mix-and-match, and projects into a `Terrane.Nix.Catalog.WellFormed`
  tree matching the virtual `/nix/store` view; REAPI catalog selection guarantees
  arbitrary-depth transitive CAS completeness
  (`Provenance.origin_only_from_issuer_root`, `Provenance.endorsement_digest_bound`,
  `Provenance.deny_overrides_all_positive`, `Provenance.anti_resurrection`,
  `Provenance.tier_barrier_blocks_fallback`, `Provenance.authorizedSelect_sound`,
  `Nix.Catalog.canonicalize_content_pinned`, `Nix.Catalog.buildCacheTree_wellFormed`,
  `Nix.Catalog.http_virtual_store_equiv`,
  `Cache.Reapi.getActionResult_transitive_complete`,
  `Cache.Reapi.reapiRetention_preserves_action_completeness`).

## What is assumed

A theorem here is about these definitions. Facts about the platform enter as
definitions or as hypotheses of the theorems that need them, never as axioms;
`TerraneAudit` fails the build if any declaration depends on an axiom beyond
Lean's standard three. An implementation must confirm each fact below with a
test against the real system.

| Fact | Where the model relies on it |
| --- | --- |
| BLAKE3 and SHA-256 have no collisions an adversary can find. | `CollisionFree`; every theorem that says an id determines its content. |
| A signature verifies only for the message its key signed. | `Authz.authorize_issued`; `Format.Commit.Scheme.Binding`. |
| zstd decompresses what it compressed. | `Format.Pack.Body.content`. |
| The object store gives read-after-write, create-if-absent, and compare-and-swap, and its clock is monotone (`store_now`, e.g. HTTP `Date:`). | `Store.Bucket.apply`; `Store.probe` / `Store.ScopedStore.probePrefix` check conditional writes at startup; `Multimap.CompactLease` anchors lease expiry strictly to `store_now`. |
| A LIST returns every key older than one hour. | `Collect.Catalog.CatalogTiming.listLag`. |
| A writer's clock is within 300 seconds of the store's. | `Collect.Catalog.CatalogTiming.skew`; `Format.Token.Replay`. |
| A mark reads active manifests and WAL inboxes consistently, and the collector's lease check is atomic with the destructive request it guards. | `Collect.Catalog.CatalogAllowed`. |
| A file with fs-verity enabled cannot be written, and verity cannot be enabled while a writer has the file open. | `Host.Seal.File`. |
| `link` never replaces a name, rename within one filesystem is atomic, and synced data and names survive a crash. | `Host.Seal.Op`; `Host.Cache.Op`. |
| The kernel refuses writes beyond a project's hard limit, and only the denied system calls move a file between projects. | `Host.System.kernel`. |
| overlayfs presents an upper entry over a lower one, a whiteout as absent, and an opaque directory without its lower entries; with layers passed as descriptors it interprets no path text (Linux 6.13). | `Overlay.merged`; `Mount.Config`. |
| Mounting a new tree beneath a mount and detaching the top never shows an empty directory. | `Realize.replace`. |
| `mkcomposefs` builds the same image from the same dump, and overlayfs over that image presents each line's attributes and its sealed file's bytes. | `Realize.imageSees`. |
| A descriptor the cache returns for an id is that id's sealed file. | `Fuse.Env.Sound`. |

## Limits

- The vectors, not a proof, connect these definitions to an implementation,
  and only on the inputs they list.
- The executable hash functions are checked against independent
  implementations by vectors; their conformance to the published algorithms
  is not proved.
- The model fixes what each program does and in what order, not how long it
  takes. Performance is a property of the implementation.
- The modules are joined where a property spans them (`Collect.Catalog`,
  `Host.System`, `Wire.Gateway`, `Authz.Disclosure`). There is no single
  state machine over every module.
- Timing through shared storage (whether a pack was already cached) is not
  modeled. Separate domains share no packs, so what remains is the timing of
  the caller's own domain and of `public`.
- The edge reader keeps no state, so a captured signed read can be replayed
  to it for the freshness window. It still must be authorized.

## Not in Terrane

Erasure coding, raw block-device stores, quorum refs, multi-region homes and
replication, cost-based routing, match-and-rewrite rulesets, attribute index
trees, git and block-device surfaces, and format migrations. Conflicts are a
merge result and are never stored in a tree. Trees carry no owners, times,
hard links, extended attributes, or access lists.

## Conformance vectors

`terrane-model COMMAND INPUT` reads one JSON input and prints the model's
answer, computed by the definitions the theorems are about. `vectors/COMMAND/`
holds `NAME.input.json` and `NAME.expected.json` pairs. An implementation of
each program replays the vectors of the commands `Terrane.Programs` lists for
it and must produce the same output, and where the output is a list of
effects, in the same order. Each `Reference` module documents its commands'
inputs and outputs. To add a vector, write the input, generate the expected
file with `terrane-model`, and review it before committing.

## Building and checking

`nix-build -A checks.formal.terrane` builds the project, which checks every
proof and treats every warning as an error, runs the axiom audit, and replays
the vectors. To iterate:

```text
lean=$(nix-build -A pkgs.lean4 --no-out-link)
cd formal/terrane
PATH="$lean/bin:$PATH" lake build
.lake/build/bin/terrane-model merge vectors/merge/NAME.input.json
```

Change a definition and its theorems in the same commit as the design change
they describe. A new platform fact becomes a definition or a hypothesis,
never an `axiom`, and gets a row in the table above.
-/

namespace Terrane

/-- Complete inventory of all `"terrane-*-v1"` BLAKE3/signature domain separation
tags across the entire Terrane specification. -/
def allDomainTags : List Bytes :=
  [ Ident.domain .chunk
  , Ident.domain .manifest
  , Ident.domain .node
  , Ident.domain .commit
  , Ident.domain .pack
  , Ident.domain .token
  , Ident.fileDomain
  , Format.Node.boundaryDomain
  , Format.Gear.seed.dropLast
  , Format.Token.Message.domain (.root ⟨[], [], 0, [], []⟩)
  , Format.Token.Message.domain (.block [] ⟨[], [], []⟩)
  , Format.Token.Message.domain (.request [] ⟨.public, none, .read⟩ ⟨[], [], [], 0, [], []⟩)
  , Wal.segmentSigDomain
  , Wal.segmentIdDomain
  , Wal.merkleLeafDomain
  , Wal.unsignedPayloadDomain
  , Wal.variantIdDomain
  , Multimap.multimapRootDomain
  , Multimap.multimapInnerDomain
  , Multimap.manifestDomain
  , Multimap.shardDomain
  , Multimap.hotcacheDomain
  , Multimap.packDirShardDomain
  , Multimap.packDirRootDomain
  , Provenance.endorsementDomain
  , Provenance.recallDomain
  , Provenance.snapshotDomain
  , Provenance.timestampDomain
  , Nix.Catalog.narContentDomain
  , Nix.Catalog.nixBindingMetaDomain
  , Cache.Reapi.casBlobContentDomain
  , Cache.Reapi.actionResultContentDomain
  , Cache.Oci.ociManifestDomain
  , Cache.Oci.ociTagDomain
  , Cache.Oci.ociReferrerDomain
  , Cache.Actions.actionsArchiveDomain
  , Domains.CatalogPromote.closureDigestDomain
  , Refs.refOpMetaDomain
  ]

/-- **Global Domain-Tag Disjointness:** All 38 `"terrane-*-v1"` domain separation
tags across the entire library are pairwise distinct (closing the
`"terrane-manifest-v1"` collision between `Ident.Kind.manifest` and
`Multimap.manifestDomain` and guaranteeing no two object/signature domains ever
collide). -/
theorem all_domain_tags_pairwise_distinct : allDomainTags.Nodup := by
  decide

/-- No `"terrane-*-v1"` domain tag contains an embedded NUL (`0x00`) separator
byte, ensuring `tag ++ 0x00 :: payload` is unambiguously prefix-delimited. -/
theorem all_domain_tags_no_zero : ∀ tag ∈ allDomainTags, (0 : UInt8) ∉ tag := by
  decide

end Terrane
