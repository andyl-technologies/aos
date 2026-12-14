# CLI, procedures, checkout, and jobs

This page covers Layer 10 control-plane crates (`terrane-config`,
`terrane-procedure`, `terrane-checkout`, `terrane-jobs`, `terrane-cli`).

## Strict configuration validation (`terrane-config`)

`crates/terrane/terrane-config` parses both camelCase TOML (`parse_config_toml`,
`#[serde(deny_unknown_fields, rename_all = "camelCase")]`) and JSON
(`parse_config_json`), rejecting unknown keys at every object level, and runs
`problems(&config)` before any daemon touches a store or socket:

- **Tiers**: non-empty, last tier strictly `home = true`, no earlier `home =
  true`, `shared` forbidden as home, URL scheme matches `kind`.
- **Caches**: `[cache]` and `[[caches]]` mutually exclusive; `[[caches]]`
  enforces unique domains, unique positive `projectId`, unique non-nested clean
  absolute directories; legacy `[cache]` rejects mounted exposures across
  multiple domains (`legacyCacheMultiDomain`).
- **Timing**: positive TTLs/grace satisfying `writerTtl + 2 * listLag < grace`
  and `readerTtl + 2 * listLag < grace` (`graceTooShort`).
- **Catalog, compactor, GC, exposures**: validates `catalogId` (16 B), unique
  32 B `issuers`/`snapshotKeys`/`tsKeys`, `0 < margin < term` lease bounds,
  `minFreshness` compatibility across `defaultSelector` and all exposure
  selectors/freshnesses, unique `(labelKey, labelValue)` quorum rules with
  `1 <= threshold <= len(authorizedEndorsers)`, unique boundary-valid route
  prefixes (`""` or trailing `/`), and `retention`/`quotaBytes` restricted to
  expiring surfaces (`nix`, `reapi`, `oci`, `actions`).

## 17-effect procedure planner (`terrane-procedure`)

`crates/terrane/terrane-procedure/src/lib.rs` models every mutating command as
a deterministic four-phase plan (`before` -> `ask (Has)` -> `copy (Fetch)` ->
`uploads (PutDeltaPack + PutDeltaIndex)` -> `finish`), proving crash safety
(`Procedure.walPublish_crash_safe`):

1. `Probe(Site)` — conditional-write startup probe on fresh `PROBE/<nonce>`.
2. `CreateStore(Site)` — create `STORE` with 16-byte UUID if absent.
3. `Prepare(Vec<A>)` — local chunking/node encoding.
4. `ReadRef { site, ref_name }` — resolve active heads in `ns = "refs"`.
5. `Fetch { site, objects }` — fetch and digest-verify objects.
6. `Sign(A)` — sign commit locally with holder key.
7. `Has { site, objects }` — single batch presence query.
8. `PutDeltaPack { site, members }` — upload writer-scoped delta pack (data
   packs strictly before metadata packs via `pack_plan`).
9. `PutDeltaIndex { site, members }` — upload sibling `.idx` (stripped by
   `for_transport(Transport::Gateway, ...)` because `terraned` derives `.idx`
   server-side).
10. `AppendWal { site, ref_name, op }` — create-if-absent `RefOp::Advance` /
    `Delete` WAL segment.
11. `AppendCatalogWal { site, ns, key, target }` — cross-domain promotion WAL.
12. `PutEndorsement { site, target, label_key, label_value }` — endorsement write.
13. `PutRecall { site, target, global }` — domain or global recall write.
14. `PutShard { site, members }` — immutable L1 Prolly shard upload.
15. `PutManifest { site, manifest_seq }` — immutable L1 manifest upload.
16. `PutSnapshot { site, epoch, seq }` — signed Snapshot upload (`terrane-compact`).
17. `PutTimestamp { site, seq }` — signed Timestamp refresh (`terrane-compact`).

`restore_with_catalog` swaps `STORE` to a fresh UUID (preserving `catalog_id`)
and clears `gc/lease`, `gc/trash/*`, `gc/trash-wal/*`, `gc/trash-meta/*`,
`gc/quarantine-wal/*`, and `<domain>/leases/compact`. `cycle` plans the full
two-mark GC sequence enforcing `Tick(timing.grace)` before any deletion.

## Descriptor-relative checkout and ingest (`terrane-checkout`)

`crates/terrane/terrane-checkout` is `#![forbid(unsafe_code)]`, using
`rustix::fs` (`openat`, `mkdirat`, `symlinkat`, `fchmod`, `fstat`, `statat`,
`readlinkat`) with iterative heap stacks (supporting 1,500+ directory depth):

- **TOCTOU-free target probe (`probe_target_open`)**: opens the target once
  with `openat(CWD, target, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
  Refuses `ENOTDIR`, `ELOOP` (including a symlink to an empty directory), and
  non-empty directories before any write; reuses the opened FD directly when
  empty.
- **Parent-first creation & bounded FD stack (`MAX_OPEN_DIR_FDS = 64`)**:
  creates directories (`mkdirat` `0755` -> `openat(O_NOFOLLOW)` -> `fchmod`),
  files (verifies `bytes.len() == declared_size`, creates `O_CREAT | O_EXCL |
  O_NOFOLLOW` mode `0600`, writes, then `fchmod` to `0644`/`0755`), and
  symlinks (`symlinkat`). Deep trees close oldest ancestor FDs and reopen
  strictly via `openat(..., O_DIRECTORY | O_NOFOLLOW)`.
- **Ingest (`scan_directory`)**: `statat(SYMLINK_NOFOLLOW)` + `openat(O_NOFOLLOW
  | O_NONBLOCK)` (defeating FIFO swap races) + `fstat` re-check of
  `RegularFile`, enforcing `MAX_SCAN_FILE_BYTES = 256 MiB` both on `st_size`
  and via `.take(max_bytes + 1)`. Refuses FIFOs, sockets, devices, and invalid
  names.

## 29-command CLI (`terrane-cli`)

`crates/terrane/terrane-cli/src/parser.rs` implements a zero-ambiguity,
long-flags-only parser over 7 global flags and 29 commands (`Failure::{Usage=2,
Refused=3, Conflict=4, NotFound=5, Unavailable=6, Corrupt=7}`), validating all
value kinds and cardinality limits (`MAX_CLAIMS = 64`, `MAX_GRANTS_PER_BLOCK =
64`) before opening any store. Token bundles are opened with `O_NOFOLLOW |
O_CLOEXEC` and refused if `(mode & 0o077) != 0`. Gateway reads cache verified
packs under `TERRANE_PACK_CACHE` -> `XDG_CACHE_HOME` -> `HOME` ->
`/tmp/terrane-gateway-packs-<euid>` (`0700`).

## WAL-backed sharded jobs (`terrane-jobs` / `terrane-job`)

`crates/terrane/terrane-jobs` implements contiguous key partitioning (`shards(n,
keys)`, sizes differing by at most 1) over a pinned `base_commit`:

- **Keys & writer IDs**: `ns = "jobs"`, `MAX_JOB_NAME_BYTES = 230`, key
  `<job>/<shard:020>`, WAL writer `job-<job>-<shard:020>` (fold writer
  `job-fold-<job>`), shard ref `jobs/<job>/<shard>`.
- **`CursorRecord` CBOR**: `[job, shard, totalShards, baseCommit(32B), cursor]`.
- **Atomic checkpoint**: uploads writer-scoped data then metadata delta packs,
  then appends **one** signed `WalSegment` carrying both the `ns = "jobs"`
  `CursorRecord` and `ns = "refs"` `RefOp::Advance` (zero `.terrane` files inside
  the tree).
- **Crash/resume & fold**: loads the highest valid non-recalled checkpoint from
  L1+L0 `ns = "jobs"`, checks `(job, base_commit, total_shards)`, resumes from
  `max(--cursor, persisted_cursor)`, persists partial progress even when a
  child worker exits non-zero (exit `1` in `terrane-job`, exit `3` in
  `terrane job run`), and folds completed shards via sequential `MergePolicy::Fail`
  three-way merge (`fold_all`).
