# Operating Terrane

Terrane is AOS's content-addressed object store with branchable filesystem
trees and a unified labeled-multimap catalog. All bytes live in an object
store — a local POSIX directory (`file://`) or an S3/R2/GCS bucket (`s3://`,
`gs://`) — with no external database beside it. Every filesystem tree is a
history-independent Prolly Merkle tree, and every mutable namespace (CRDT refs,
sharded job cursors, artifact-cache entries, and LRU access touches) is
appended as signed L0 write-ahead log (WAL) segments and compacted into L1
Prolly multimap shards with cryptographic provenance, quorum endorsements, and
fail-closed recalls.

Terrane is currently an early-preview system whose binary formats and wire
protocol are pinned by the Lean 4 formal specification
([`formal/terrane/Terrane.lean`](../../../formal/terrane/Terrane.lean)) and
verified against 862 conformance vectors. Read [Support boundaries](support.md)
before planning a deployment: this guide documents shipped behavior and calls
out kernel, storage, and operational boundaries explicitly.

## The model

Terrane stores two complementary structures inside one object store:

```text
Immutable Content  = Chunks + File Manifests + Prolly Directory Nodes + Signed Commits
                     (packed into immutable TRNPACK + TRNPKIDX objects)

Unified Catalog    = Signed L0 WAL Segments  -->  Compacted L1 Prolly Multimap Shards
                     (per-writer inboxes)         + Hotcache + Signed Snapshot & Timestamp
```

- **Filesystem trees** use a minimal, deterministic tree model (regular files
  with an owner-execute bit, symlinks up to 4,095 bytes, and nested
  directories). Identical trees always hash to the same `blake3:<64-hex>` root
  digest regardless of edit history, so diff, merge, and deduplication skip
  unchanged subtrees in O(1).
- **Disclosure domains** isolate every object and route into `public` or
  `private/<name>` (`1..=63` characters from `[a-z0-9.-]`). Unauthorized domain
  requests return existence-hiding `404 Not Found`.
- **Unified catalog namespaces** store every mutable mapping under one WAL + L1
  multimap substrate: `refs` (branches/tags), `jobs` (sharded job cursors),
  `nix`, `reapi-ac`/`reapi-cas`, `oci`, `actions` (artifact caches), and
  `access` (LRU touches).
- **Provenance and recalls** attach issuer-signed `origin.*` claims and
  policy-bound quorum `endorsed.*` labels to every variant, while fail-closed
  recalls (`content`, `payload`, `token`) override all positive selectors and
  block cross-domain promotion laundering.

## Terms

These terms recur throughout the guide:

- **Digest / Object ID**: domain-separated BLAKE3-256 hash written as
  `blake3:<64 lowercase hexadecimal digits>`.
- **Store / Catalog ID**: `STORE` holds a 16-byte store UUID (rotated by
  `terrane restore`) and a persistent 16-byte `catalogId` (32 lowercase hex
  digits) bound into every WAL segment, endorsement, snapshot, and timestamp.
- **Disclosure domain**: `public` or `private/<name>`. A private domain may
  reference objects in itself and `public`; `public` may never reference a
  private domain.
- **View and Rev**: a `Rev` is a commit digest (`blake3:...`) or a ref
  (`heads/...`, `tags/...`, `jobs/...`). A `View` adds an optional `:SUBDIR`
  suffix (such as `heads/main:bin`).
- **L0 WAL**: per-writer sequential signed segments
  (`<domain>/wal/<writer>/<seq20>.wal`) chained by `prev_wal_hash` and written
  with create-if-absent (`If-None-Match: *`).
- **L1 Multimap & Hotcache**: immutable Prolly shards compacted from L0 WALs by
  `terrane-compact`, paired with a Bloom-filtered `Hotcache` and signed
  `Snapshot` / `Timestamp` records.
- **Capability token**: offline-attenuable Ed25519 token chain stored with its
  holder private key in a mode-`0600` CBOR bundle.
- **Selector & Freshness**: a tiered provenance filter (`--selector`) and
  snapshot freshness mode (`monotonic` or `strict:<seconds>`) controlling which
  catalog variant a read admits.
- **Recall**: an immutable, fail-closed deny record targeting a content digest
  (`content`), an unsigned WAL payload (`payload`), or a root capability token
  (`token`).
- **Fail closed**: refuse the operation rather than falling back to unverified,
  stale, recalled, or unauthorized state.

## When to use it

Terrane is a good fit when you need to:

- store, branch, merge, diff, and serve large directory trees directly on an
  object store with no database to operate;
- enforce cryptographic origin claims, multi-party quorum endorsements, and
  immediate recalls across reads and cross-domain promotions;
- mount verified, deduplicated trees lazily on Linux hosts via FUSE 7.40
  passthrough or composefs (`verity=require`) with kernel page-cache sharing
  and bounded ext4 project-quota disk usage;
- run resumable, sharded map-and-fold tree jobs backed by WAL checkpoints; or
- serve Nix binary caches, REAPI v2 CAS/AC, OCI Distribution v1.1 registries,
  or GitHub Actions Cache v2 from one unified catalog and garbage collector.

Terrane is not a POSIX lock server, a general-purpose relational database, or a
replacement for Git's full commit/author/reflog workflow. Filesystem trees carry
only minimal file metadata (contents, symlink target, and owner execute bit
`0100`); arbitrary POSIX permissions, ownership, xattrs, FIFOs, sockets, and
device nodes are rejected on ingest.

## Prerequisites

- A Linux host supported by the repository flake (`x86_64-linux` or
  `aarch64-linux`).
- Nix with flakes enabled (or an AOS host with `aos.terrane.enable = true`).
- For direct object-store writes (`init`, `terraned`, `terrane-compact`,
  `terrane-gc`): a local POSIX filesystem or an S3/R2/GCS bucket supporting
  conditional creates (`If-None-Match: *` / `x-goog-if-generation-match: 0`)
  and conditional swaps (`If-Match` / `x-goog-if-generation-match: <gen>`).
- For host caching and mounts (`terrane-cached`, `terrane-seal`,
  `terrane-fuse`, composefs): Linux kernel with `CONFIG_FS_VERITY=y` and
  `CONFIG_FUSE_PASSTHROUGH=y` (verified by `checks.build.kernel-config`), and
  an ext4 filesystem formatted with `-O verity,project,quota` and mounted with
  `prjquota`.

## Build the packages

From the repository root, enter the development shell with `nix develop` (or
direnv) and build the native eight-binary suite:

```sh
aos-dev build package terrane
```

This creates `./result/bin/` containing all eight native executables:
`terrane`, `terraned`, `terrane-gc`, `terrane-compact`, `terrane-cached`,
`terrane-seal`, `terrane-fuse`, and `terrane-job`.

To build the deployable Cloudflare Worker edge reader (`./result/shim.mjs` and
`./result/index.wasm`):

```sh
aos-dev build package terrane-edge-dist
```

## Nine-program map

Terrane splits authority across nine programs (eight native binaries plus one
WebAssembly edge worker) so no single process holds both write/delete store
credentials and host-cache/signing authority:

| Program | Account (UID) | Store mode | Role |
| --- | --- | --- | --- |
| `terrane` | Caller | Direct or Gateway | 29-command client CLI; holds the caller's `0600` token bundle |
| `terraned` | `terraned` (`420`) | `CreateOnly` | HTTP/1.1 + HTTP/2 gateway (15 routes), `/healthz`, `/metrics`, and opt-in Nix/REAPI/OCI/Actions surfaces |
| `terrane-gc` | `terrane-gc` (`421`) | `ReadWrite` | Sole program permitted to delete objects; runs lease-fenced two-mark catalog GC |
| `terrane-cached` | `terrane-cache` (`422`) | `ReadOnly` | Host content cache daemon (S3-FIFO eviction, durable leases, `TSYNC` seccomp) |
| `terrane-seal` | `terrane-seal` (`423`) | None | Network-less fs-verity sealer (`staging/`, `sealed/`, `pending/`, `TSYNC` seccomp) |
| `terrane-fuse` | `terrane-fuse` (`424`) | None | Network-less read-only FUSE 7.40 passthrough mount server (`pinned` / `following`) |
| `terrane-compact` | `terrane-compact` (`425`) | `CreateSwap` | Non-deleting L0 WAL -> L1 multimap compactor; sole holder of `0400` Snapshot and Timestamp signing keys (`TSYNC` seccomp) |
| `terrane-job` | Caller | Direct or Gateway | Sharded resumable tree-job runner (`ns = "jobs"` WAL checkpoints + `--fold`) |
| `terrane-edge` | Cloudflare Worker | Read-only R2 | Stateless `wasm32` zero-trust Hotcache reader (6 read routes, `421` fallback) |

## Guide map

Start with the [quickstart](quickstart.md) for a complete local end-to-end
walkthrough from `terrane init` through compaction, endorsements, recalls, and
garbage collection.

**Start here**

- [Quickstart](quickstart.md) runs a complete local workflow covering trees,
  tokens, `terraned`, `terrane-compact`, provenance selectors, recalls, and
  `terrane-gc`.
- [Support boundaries](support.md) defines what is packaged, supported
  backends, Linux kernel prerequisites, native vs WASM edge differences, and
  fail-closed boundaries.

**Store and govern trees**

- [Trees and refs](trees-and-refs.md) explains the filesystem tree model,
  `View`/`Rev` syntax, CRDT `ns = "refs"`, `fork`/`merge`/`fold`/`tag`/`delete`,
  and `push`/`pull`.
- [Tokens and provenance](tokens-and-provenance.md) covers disclosure domains,
  `0600` token bundles, `token issue`/`attenuate`/`show`, `wal/<writer>` grants,
  claims, provenance caveats, `endorse` & quorums, `--selector`/`--freshness`,
  cross-domain `promote`, and `recall`.

**Mount and cache on Linux hosts**

- [Mounts and host cache](mounts-and-cache.md) covers ext4 `-O
  verity,project,quota` + `prjquota`, `terrane-cached --setup-root`, UIDs
  `422..424`, FUSE 7.40 passthrough, composefs `--image`, `--mode following`
  (`SIGHUP`), writable overlayfs mounts, and AOS sandbox integration.

**Operate services, surfaces, jobs, and edge**

- [Services and protocol surfaces](services-and-surfaces.md) covers
  `modules/services/terrane.nix`, UIDs `420..425`, key custody for
  `snapshotKeyFile`/`tsKeyFile`, running `terraned`/`terrane-compact`/`terrane-gc`,
  disaster recovery (`restore`), and opt-in `nix`/`reapi`/`oci`/`actions`
  exposures.
- [Sharded tree jobs](jobs.md) explains `terrane-job`, `terrane job run` /
  `status`, `ns = "jobs"` WAL `CursorRecord` checkpoints, crash/resume, and
  `--fold --into`.
- [Cloudflare edge worker](edge-worker.md) covers `pkgs.terrane-edge-dist`,
  Wrangler bindings and secrets, the 6 served routes vs `421` fallback, and
  zero-trust Hotcache verification.

**Reference and troubleshooting**

- [Reference](reference.md) is the reference hub and value-convention table,
  linking to the [CLI reference](reference-cli.md) and the
  [configuration reference](reference-config.md).
- [Troubleshooting](troubleshooting.md) maps startup probe failures, `404`
  authz rejections, edge `421` fallbacks, WAL gap quarantine,
  `VerityDigestMismatch`, FUSE mount-namespace issues, `CatalogTiming` errors,
  and recall-blocked promotions to concrete fixes.

## Feature coverage map

| Goal | Start here | Exhaustive details |
| --- | --- | --- |
| Decide whether a backend or kernel feature is supported | [Support boundaries](support.md) | [Configuration reference](reference-config.md) |
| Run a first local store + gateway + compactor + GC pass | [Quickstart](quickstart.md) | [CLI reference](reference-cli.md) |
| Branch, merge, diff, blame, tag, or replicate trees | [Trees and refs](trees-and-refs.md) | [CLI reference](reference-cli.md#commands) |
| Issue/attenuate tokens, endorse, promote, or recall | [Tokens and provenance](tokens-and-provenance.md) | [Authz and provenance](../../engineering/terrane/authz-and-provenance.md) |
| Set up fs-verity host cache, FUSE 7.40, composefs, or writable mounts | [Mounts and host cache](mounts-and-cache.md) | [Mounts and FUSE](../../engineering/terrane/mounts-and-fuse.md) |
| Deploy AOS systemd services and Nix/REAPI/OCI/Actions caches | [Services and protocol surfaces](services-and-surfaces.md) | [Configuration reference](reference-config.md) |
| Run resumable sharded tree jobs | [Sharded tree jobs](jobs.md) | [CLI reference](reference-cli.md#terrane-job) |
| Deploy the Cloudflare Worker edge reader | [Cloudflare edge worker](edge-worker.md) | [Wire protocol and edge worker](../../engineering/terrane/wire-and-edge.md) |
| Diagnose an error or exit code | [Troubleshooting](troubleshooting.md) | [CLI reference](reference-cli.md#exit-codes) |

## Stability and source of truth

Terrane is under active development. The authoritative contracts are:

- the Lean 4 formal model at
  [`formal/terrane/Terrane.lean`](../../../formal/terrane/Terrane.lean);
- the CLI parser at
  [`crates/terrane/terrane-cli/src/parser.rs`](../../../crates/terrane/terrane-cli/src/parser.rs)
  and daemon `--help` output on `terraned`, `terrane-compact`, `terrane-gc`,
  `terrane-cached`, `terrane-seal`, `terrane-fuse`, and `terrane-job`; and
- the AOS system module at
  [`modules/services/terrane.nix`](../../../modules/services/terrane.nix).

For implementation internals and qualification gates, continue to the
[Terrane engineering guide](../../engineering/terrane/README.md).
