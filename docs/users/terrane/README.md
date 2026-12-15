# Terrane

Terrane is a **versioned, deduplicated filesystem store that lives directly in a
local directory (`file://`) or an object-storage bucket (`s3://`, `gs://`)**,
with no database server to operate.

Think of it as Git for large directory trees and build or container artifacts
backed directly by object storage — with optional **lazy Linux mounts** (FUSE or
composefs) and **drop-in artifact caches** (OCI containers, Bazel/REAPI, GitHub
Actions, and Nix) sharing the same bucket.

> Terrane is an early-preview system. Read [Support boundaries](support.md)
> before planning a production deployment to see what is packaged, which
> backends and Linux kernel features are required, and where Terrane fails
> closed.

## See it in 30 seconds

On a local directory or bucket, Terrane needs no daemons, no config files, and
no signing keys to get started:

```sh
terrane init --store file:///tmp/my-store
terrane commit --store file:///tmp/my-store --ref heads/main --message "initial" ./my-dir
terrane fork --store file:///tmp/my-store --from heads/main heads/experiment
terrane diff --store file:///tmp/my-store heads/main heads/experiment
terrane checkout --store file:///tmp/my-store heads/main:bin /tmp/out-bin
```

Identical files and unchanged subdirectories are deduplicated automatically and
never uploaded twice. Follow the [Quickstart](quickstart.md) for a full
two-minute hands-on walkthrough.

## How you use Terrane

Adopt only the layers your use case needs:

1. **Direct CLI against a folder or bucket (zero daemons)**  
   Point `terrane` at a `file://`, `s3://`, or `gs://` URL to initialize a
   store, commit directory snapshots, branch, diff, merge, tag, check out full
   trees or single subdirectories, and sync (`push`/`pull`) between stores.
2. **Lazy Linux mounts (`terrane mount`)**  
   Instead of downloading and unpacking gigabytes onto a machine before a job
   runs, mount any branch, tag, commit, or subdirectory directly on Linux via
   FUSE passthrough or composefs. Hosts fetch only the files they actually read,
   verify them with kernel fs-verity, keep disk usage under a hard quota, and
   can optionally mount writable (`--writable`) so edits commit straight back.
3. **Shared gateway for teams, CI, and fleets (`terraned`)**  
   Put the stateless `terraned` HTTPS gateway in front of your bucket when
   multiple users or machines share a store. That adds:
   - scoped capability tokens and isolated `public` / `private/<name>` domains;
   - cryptographic provenance and approvals (for example, serving only trees
     endorsed by QA) plus instant emergency recalls;
   - drop-in artifact cache endpoints backed by the **same** bucket and garbage
     collector: **OCI Distribution v1.1** (containers), **REAPI v2**
     (Bazel/remote execution), **GitHub Actions Cache v2**, and **Nix binary
     cache**; and
   - an optional read-only Cloudflare Worker (`terrane-edge`) in front of R2
     for fast global reads.
4. **Embedded Rust libraries**  
   Applications can link Terrane's storage, pack, checkout, index, and
   host-cache crates (`terrane-store`, `terrane-pack`, `terrane-checkout`,
   `terrane-index`, `terrane-host-ipc`) directly rather than shelling out. AOS's
   local sandbox (`aos sandbox`) uses Terrane this way to mount base root trees
   lazily and publish or restore portable sandbox snapshots.

## Where Terrane fits (and where it doesn't)

**Good fits:**

- **Sandbox, VM, and container rootfs & workspace snapshots**: store versioned
  base images and snapshots deduplicated at the chunk level, and mount them
  lazily on Linux hosts without unpacking gigabytes up front.
- **Large directory trees, datasets, and build outputs**: branch, diff, merge,
  and replicate multi-gigabyte trees (sysroots, datasets, model weights, build
  artifacts) where Git struggles and plain object-storage buckets lack atomic
  snapshots, branching, and deduplication.
- **One bucket for all CI and fleet caches**: serve OCI images, Bazel/REAPI
  caches, GitHub Actions caches, and Nix binary caches from a single S3, R2, or
  GCS bucket with shared deduplication, access control, approvals, and recalls
  — without operating Postgres or Redis.
- **Resumable batch jobs over large trees**: fan out transforms across shards
  of a directory tree with `terrane-job`, checkpoint progress in the store,
  resume after failures, and fold results back into one commit.

**Not a fit:**

- Terrane is not a POSIX lock server, a relational database, or a replacement
  for Git's source-code workflow (patches, staging areas, reflogs, author
  history).
- Filesystem trees store a **minimal, deterministic metadata set**: regular
  file bytes plus the owner-execute bit (`0100`, checked out as `0644` or
  `0755`), symlinks (up to 4,095 bytes), and sorted nested directories.
  Arbitrary POSIX ownership, timestamps, permissions, extended attributes,
  hard links, FIFOs, sockets, and device nodes are rejected on ingest.

## Core concepts

Six concepts cover almost everything you interact with as a user:

- **Store**: Where Terrane keeps its objects — either a direct backend
  (`file:///...`, `s3://...`, `gs://...`) or a shared gateway
  (`https://...`).
- **Tree & Commit**: A tree is an immutable, chunk-deduplicated snapshot of a
  directory. Identical trees always hash to the exact same `blake3:<64-hex>`
  digest regardless of edit history, so diff, merge, and replication skip
  unchanged subtrees in O(1). A commit wraps a tree root with its parent
  commits, timestamp, message, and signature.
- **Ref & View**: A **Rev** names a snapshot — either a commit digest
  (`blake3:...`) or a ref (`heads/<branch>`, `tags/<name>`, `jobs/<name>`). A
  **View** adds an optional `:subdir` suffix (such as `tags/v1.0:bin`) so you
  can check out, diff, or mount just part of a tree.
- **Domain**: An isolation boundary inside a store: `public` or
  `private/<name>`. A private domain may reference objects in `public`, but
  `public` may never reference a private domain. Unauthorized requests on a
  gateway return `404 Not Found` to hide whether a domain or ref exists.
- **Token, Provenance & Recall**: Optional signed capability tokens (`--token`)
  scope who can read or write which refs and carry origin claims. On a shared
  gateway, readers can filter by origin or quorum approvals (`--selector`), and
  an operator can publish a `recall` that immediately blocks a tainted artifact
  or revoked token everywhere.
- **Compaction & Garbage Collection**: For shared or long-lived stores,
  `terrane-compact` periodically folds append-only write logs into indexed
  catalog shards for fast reads, and `terrane-gc` safely reclaims unreferenced
  objects after a grace period.

## Getting Terrane

From the repository root inside `nix develop` (or direnv), build the native
Terrane binaries:

```sh
aos-dev build package terrane
export PATH="$PWD/result/bin:$PATH"
```

On AOS hosts, enable `aos.terrane.enable = true` in your host configuration to
install the binaries and manage the background services declaratively (see
[Services and protocol surfaces](services-and-surfaces.md)).

To build the optional Cloudflare Worker edge reader (`./result/shim.mjs` and
`./result/index.wasm`), run `aos-dev build package terrane-edge-dist`.

## Programs at a glance

Terrane splits client work, serving, maintenance, and host caching into focused
programs so each process holds only the permissions it needs. For local CLI use
you only run `terrane`:

| Program | When you need it | What it does |
| --- | --- | --- |
| `terrane` | Always | Client CLI for committing, branching, diffing, checking out, mounting, tokens, approvals, recalls, and syncing |
| `terraned` | Shared teams, CI, or caches | Stateless HTTPS gateway providing access control, provenance routing, and opt-in OCI/REAPI/Actions/Nix cache surfaces |
| `terrane-compact` | Shared or long-lived stores | Background compactor that merges write logs into fast indexed catalog snapshots (never deletes data) |
| `terrane-gc` | Shared or long-lived stores | Sole program that deletes unreferenced objects, using a grace period before removal |
| `terrane-cached` | Lazy Linux mounts | Host-side chunk and file cache with bounded disk quota |
| `terrane-seal` | Lazy Linux mounts | Network-less helper that seals cached files with kernel fs-verity |
| `terrane-fuse` | Lazy Linux mounts | Read-only FUSE passthrough mount server backed by `terrane-cached` |
| `terrane-job` | Batch tree transforms | Resumable, sharded map-and-fold runner over directory trees |
| `terrane-edge` | Global R2 read caching | Optional read-only Cloudflare Worker in front of R2 |

See [Services and protocol surfaces](services-and-surfaces.md) for service
accounts, key custody, and declarative AOS systemd units.

## Guide map

**Start here**

- [Quickstart](quickstart.md) — Part 1: two-minute local workflow with zero
  keys or daemons (`init`, `commit`, `fork`, `diff`, `merge`, `tag`,
  `checkout`, `push`). Part 2 (optional): add tokens, `terraned`, compaction,
  endorsements, recalls, and garbage collection.
- [Support boundaries](support.md) — Packaged features, supported storage
  backends, Linux kernel requirements, native vs. edge worker differences, and
  fail-closed limits.

**Store and mount trees**

- [Trees and refs](trees-and-refs.md) — Day-to-day CLI guide: tree semantics,
  `Rev`/`View` syntax, committing, branching, diffing, merging, tagging,
  checking out, and `push`/`pull`.
- [Mounts and host cache](mounts-and-cache.md) — Choosing between `checkout`,
  FUSE mounts, composefs images, and writable overlayfs mounts; host cache
  setup on AOS and non-AOS Linux hosts.
- [Sharded tree jobs](jobs.md) — Running parallel, crash-resumable transforms
  across large directory trees and folding shard outputs back into one commit.

**Share across teams and fleets**

- [Tokens and provenance](tokens-and-provenance.md) — Disclosure domains,
  issuing and attenuating capability tokens, quorum endorsements, `--selector`
  routing, cross-domain `promote`, and emergency `recall`.
- [Services and protocol surfaces](services-and-surfaces.md) — Choosing a
  service topology, configuring `modules/services/terrane.nix`, managing
  signing keys, disaster recovery (`restore`), and enabling OCI, REAPI, GitHub
  Actions, and Nix cache surfaces.
- [Cloudflare edge worker](edge-worker.md) — Building and deploying
  `terrane-edge` on Cloudflare Workers in front of an R2 bucket.

**Reference and troubleshooting**

- [Reference](reference.md) — Hub linking to the
  [CLI reference](reference-cli.md) (all 29 commands, flags, exit codes, and
  environment variables) and the
  [configuration reference](reference-config.md) (`config.toml`, Nix options,
  and `--selector` grammar).
- [Troubleshooting](troubleshooting.md) — Diagnosing common CLI errors, gateway
  rejections, mount issues, compaction/GC failures, and recalls.

## Stability and source of truth

Terrane is under active development. The authoritative contracts are:

- the Lean 4 formal model at
  [`formal/terrane/Terrane.lean`](../../../formal/terrane/Terrane.lean);
- the CLI parser at
  [`crates/terrane/terrane-cli/src/parser.rs`](../../../crates/terrane/terrane-cli/src/parser.rs)
  and `--help` output on each binary; and
- the AOS system module at
  [`modules/services/terrane.nix`](../../../modules/services/terrane.nix).

For architecture internals, wire formats, and qualification gates, continue to
the [Terrane engineering guide](../../engineering/terrane/README.md).
