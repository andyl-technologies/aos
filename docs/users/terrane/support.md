# Support boundaries

This page distinguishes Terrane features that are packaged and qualified
against live Linux kernels from narrower workflows, backend prerequisites, and
deliberate fail-closed refusals. Read it before designing a deployment.

## Support vocabulary

| Status | Meaning |
| --- | --- |
| Packaged | Built hermetically by `pkgs.terrane` (`//crates/terrane:package`) or `pkgs.terrane-edge-dist` and shipped in `modules/services/terrane.nix`. |
| Qualified (VM) | Exercised end-to-end inside a live KVM microVM or full systemd AOS server VM (`checks.vm.terrane-*`). |
| Model-verified | Proved in Lean 4 (`formal/terrane/`, 2,670 theorems) and replayed in `terrane-conformance` (862 vectors). |
| Refused (fail closed) | Deliberately rejected at parse, startup, admission, or runtime rather than degraded silently. |

## Component support matrix

| Component | Status | Host architecture / runtime | Boundary |
| --- | --- | --- | --- |
| `terrane` CLI (29 commands) | Packaged, Qualified (VM) | `x86_64-linux`, `aarch64-linux` | Long flags only; no short flags or abbreviations. Direct store required for `init`, `compact`, `gc`, `restore`. |
| `terraned` HTTP/1.1 + HTTP/2 gateway | Packaged, Qualified (VM) | `x86_64-linux`, `aarch64-linux` | `OpenMode::CreateOnly`. Cannot use another gateway (`https://`) as its `home = true` tier. |
| `terrane-compact` L0 -> L1 compactor | Packaged, Qualified (VM) | `x86_64-linux`, `aarch64-linux` | `OpenMode::CreateSwap`; never deletes. Requires distinct `snapshotKeyFile` and `tsKeyFile`. |
| `terrane-gc` two-mark collector | Packaged, Qualified (VM) | `x86_64-linux`, `aarch64-linux` | `OpenMode::ReadWrite`; sole deleter. Requires direct `file://`, `s3://`, or `gs://` store. |
| `terrane-cached` + `terrane-seal` host cache | Packaged, Qualified (VM) | Linux with ext4 `verity,project,quota` | Requires `CONFIG_FS_VERITY=y`, `prjquota` mount option, and root pre-start `--setup-root`. |
| `terrane-fuse` FUSE 7.40 passthrough | Packaged, Qualified (VM) | Linux 6.9+ (`CONFIG_FUSE_PASSTHROUGH=y`) | Read-only mounts (`pinned` or `following` via `SIGHUP`). Must run in the host mount namespace (`RestrictAddressFamilies=AF_UNIX`, no `PrivateNetwork`/`ProtectSystem`). |
| Composefs (`terrane mount --image`) & writable overlayfs (`--writable`) | Packaged, Qualified (VM) | Linux with EROFS, overlayfs `verity=require`, `userxattr` | `--image` is strictly read-only. `--writable` requires `redirect_dir=nofollow,metacopy=off,index=off,userxattr`. |
| Protocol surfaces (`nix`, `reapi`, `oci`, `actions`) | Packaged, Qualified (VM) | Served inside `terraned` | Opt-in via `[[exposures]]`; unconfigured surfaces are not mounted. |
| `terrane-job` sharded job runner | Packaged, Qualified (VM) | `x86_64-linux`, `aarch64-linux` | Contiguous key partitioning over pinned base commit; checkpoints in `ns = "jobs"` WAL. |
| `terrane-edge` Cloudflare Worker | Packaged (`pkgs.terrane-edge-dist`) | `wasm32-unknown-unknown` (Cloudflare Workers + R2) | Read-only R2 binding; serves 6 routes and returns `421` to home gateway for all others and whenever uncompacted WALs exist. |
| AOS Sandbox integration (`aos.sandbox.terrane`) | Packaged, Qualified (VM) | AOS Linux host (`checks.vm.sandbox-terrane`) | Read-only attachments (`write = false` proved in `Sandbox.Attach.terrane_read_only`); private domains fall back from FUSE to XFS staging. |

## Storage backends and conditional-write requirements

Terrane has no external database. Its safety relies on atomic conditional
create and conditional swap primitives in the backing store, verified by
mandatory startup probes (`Terrane.Store`):

| Backend URL | Config `kind` | Conditional create | Conditional swap | Supported roles |
| --- | --- | --- | --- | --- |
| `file:///abs/path` | `directory` or `shared` | 256-shard `flock` + `linkat` (`EEXIST`) | 256-shard `flock` + ETag verify + `renameat` | `directory`: home or read-through tier (`terraned`, `terrane-compact`, `terrane-gc`, `terrane-cached`, `terrane`). `shared`: read-through tier only (forbidden as `home = true`). |
| `s3://bucket[/prefix]` | `bucket` | `PutObject` with `If-None-Match: *` (`412`/`409` -> `Taken`) | `PutObject` with `If-Match: <etag>` (`412`/`409` -> `Mismatch`) | Home or read-through tier on S3, Cloudflare R2, MinIO, or any S3-compatible store passing the startup probe. |
| `gs://bucket[/prefix]` | `bucket` | `PutObject` with `x-goog-if-generation-match: 0` | `PutObject` with `x-goog-if-generation-match: <gen>` | Home or read-through tier on Google Cloud Storage XML API (default endpoint `https://storage.googleapis.com`). |
| `https://host[:port]` | `gateway` | `POST /v1/<domain>/wal/<writer>` with `If-None-Match: *` | Not exposed to clients | Client CLI (`terrane`), `terrane-job`, `terrane-cached` upstream, and read-through tiers. Cannot be the `home = true` tier of `terraned`, `terrane-compact`, or `terrane-gc`. |

Plaintext `http://` is rejected by `terrane` CLI URL parsing (`Kind::StoreUrl`
requires `https://`) and by `terrane-cached` on non-loopback hosts unless
`--allow-insecure-http` is passed explicitly.

If a backend fails its role-specific startup probe (`probe_create_only` for
`terraned`, `probe_create_swap` for `terrane-compact`, `probe_store` for
`terrane-gc`), the daemon **fails closed** to `OpenMode::ReadOnly` and refuses
to start rather than risking silent WAL corruption or split-brain leases.

## Linux kernel and filesystem prerequisites

The AOS kernel is verified by `checks.build.kernel-config`
([`tests/build/kernel-config.nix`](../../../tests/build/kernel-config.nix)) to
enable:

- `CONFIG_FS_VERITY=y` — required by `terrane-seal` (`FS_IOC_ENABLE_VERITY` /
  `FS_IOC_MEASURE_VERITY`) and composefs (`verity=require`).
- `CONFIG_FUSE_PASSTHROUGH=y` — required by `terrane-fuse --passthrough`
  (Linux 6.9+ FUSE 7.40 `FUSE_DEV_IOC_BACKING_OPEN` / `BACKING_CLOSE`).

Additional host prerequisites for the cache and mount stack:

- **ext4 with `verity,project,quota` and `-o prjquota`**: `terrane-cached
  --setup-root` checks `EXT4_SUPER_MAGIC`, binds a non-zero `project_id` with
  `FS_XFLAG_PROJINHERIT`, and enforces hard byte and inode limits via
  `quotactl_fd`. While `aos-linux-fsverity` permits `ext4`, `f2fs`, and `btrfs`
  for verity ioctls, the packaged host-cache quota setup strictly requires
  **ext4**.
- **FUSE device & overlayfs**: `/dev/fuse` for `terrane-fuse`; `erofs` and
  `overlay` (`verity=require`, `userxattr`) for composefs and writable mounts.
- **Classic seccomp-bpf with `SECCOMP_FILTER_FLAG_TSYNC`**: required on Linux
  by `terrane-seal`, `terrane-cached`, and `terrane-compact` (`x86_64` and
  `aarch64`).

## Native gateway versus WebAssembly edge worker

| Capability | Native `terraned` | WASM `terrane-edge` |
| --- | --- | --- |
| Wire routes served | All 15 `/v1` routes + `/healthz` + `/metrics` | 6 read-only routes (`Store`, `PackGet`, `Index`, `Presign`, `CatalogManifest`, single-winner `CatalogGet`) |
| Uncompacted L0 WAL overlay | Merges L0 WAL over L1 multimap live | Returns `421 Misdirected Request` (`notServed(home)`) whenever any `<domain>/wal/` segment exists |
| Writes (`PUT`/`POST` packs, WAL, endorse, recall) | Served (`CreateOnly` home store) | Returns `421` before inspecting tokens; R2 binding has zero write/delete methods |
| Replay protection | Stateful bounded `ReplayCache` (65,536 entries, monotonic clock) | Stateless timestamp skew check (`<= 300 s`); zero mutable state |
| Protocol surfaces (`nix`, `reapi`, `oci`, `actions`) | Opt-in via `[[exposures]]` | Not served |
| Range requests on `PackGet` | Serves `206 Partial Content` directly or `307` SigV4 redirect | Always `307 Temporary Redirect` to SigV4 presigned bucket URL (900 s TTL) |

## Explicit fail-closed boundaries

Terrane refuses the following operations unconditionally rather than silently
degrading:

- **Unsupported filesystem entries**: FIFOs, Unix sockets, block/character device
  nodes (other than overlayfs `0:0` whiteouts in writable upperdirs), files
  larger than `MAX_SCAN_FILE_BYTES` (256 MiB during directory scan), symlinks
  longer than `4095` bytes, and invalid entry names (`.`, `..`, NUL, `/`,
  `> 255` bytes) are rejected on ingest.
- **Insecure token bundles**: any token bundle readable/writable by group or
  others (`(mode & 0o077) != 0`), or accessed through a symlink (`O_NOFOLLOW`),
  is refused with exit code `3`.
- **Reserved CBOR and token tags**: non-canonical CBOR, major types `1`/`6`/`7`
  (negative integers, tags, floats, booleans, null), depth `> 32`, and retired
  token caveat tag `2` are rejected unconditionally.
- **Existence hiding**: unauthenticated, expired, revoked, malformed-proof, or
  out-of-scope requests on any `/v1/<domain>/...` route return `404 Not Found`
  (never `401` or `403` on the core `/v1` wire protocol).
- **Recall and anti-laundering barriers**: a recalled `ContentDigest`,
  `UnsignedPayload`, or `TokenId` overrides all positive provenance labels and
  blocks `terrane promote` from copying tainted closures into another domain.
- **Tag immutability**: `commit`, `merge`, `fold`, `delete`, and overwriting
  `tag` or `promote` against an existing `tags/<name>` are refused.
- **Unknown configuration keys**: both TOML and JSON configuration parsers
  reject unknown keys at every table level (`#[serde(deny_unknown_fields)]`).
- **Compactor & GC timing invariants**: `terrane-compact` refuses identical
  `snapshotKeyFile` and `tsKeyFile` paths; `terrane-gc` and config validation
  refuse any `[timing]` violating `writerTtl + 2 * listLag < grace` or
  `readerTtl + 2 * listLag < grace`.
- **Multi-domain legacy `[cache]`**: a single `[cache]` block cannot serve
  mounted exposures across more than one disclosure domain; use `[[caches]]`
  with distinct `directory` (non-nested) and distinct `projectId` per domain.
