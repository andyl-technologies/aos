# Terrane integration and in-sandbox builds

When `aos.terrane.enable` is set on a host running `aos.sandbox`, local
sandboxes integrate directly with Terrane's content-addressed, branchable
filesystem tree store. `aos.sandbox.terrane.enable` defaults to
`config.aos.terrane.enable`, and `aos.sandbox.terrane.issuers` defaults to
`config.aos.terrane.issuers`.

## Architecture and trust boundary

All Terrane reads, cryptographic verifications, and signed publications occur
on the host side inside `aos-sandboxd`, `aos-sbx-rootfs`, and `aos-sbx-bind`:

- **Dedicated static `aos-sbx-init` crate.** Confined PID 1 lives in its own
  minimal crate (`crates/sandbox/aos-sbx-init`) with zero runtime store
  references (`allowedReferences = []`). The host daemon and helpers
  (`crates/sandbox/aos-sandbox`) link the Terrane store/pack/checkout/index/IPC
  crates (`terrane-store`, `terrane-pack` with hardened RFC 8878 Zstd,
  `terrane-checkout`, `terrane-index`, `terrane-host-ipc`).
- **Terrane base root trees (`--base terrane:[<domain>:]<ref>`).** `aos-sbx-rootfs`
  supports verified Terrane base trees alongside `/nix/store/` root trees.
  Issuer verification fails closed (`allow_local_daemon_signer = false`,
  requiring non-empty `policy.terrane.issuers`). For `public` bases when
  `/dev/fuse` and `terrane-cached` are available, `aos-sbx-rootfs` mounts
  `terrane-fuse --uid <uid_first> --gid <uid_first>` directly on `lower_mapped`
  so FUSE tree inodes report the sandbox slot's mapped UID/GID without requiring
  `MOUNT_ATTR_IDMAP`; private domains and FUSE-less hosts fall back to
  XFS materialization under `<STATE_ROOT>/.bases/terrane-<digest>` + ID-mapped
  bind mount.
- **Portable Terrane snapshots (`snapshot publish` & `restore --from-terrane`).**
  `snapshot_terrane.rs` archives local XFS snapshots into a schema-versioned
  Terrane tree (`aos.sandbox.terrane-snapshot/v1`) containing `manifest.json`,
  sanitized `work/` and `upper/` trees, and `upper-meta.json` recording overlayfs
  whiteouts (`S_IFCHR(0, 0)`), `trusted.overlay.opaque` xattrs, and guest
  `uid`/`gid`/`mode`. On restore, every relative path is validated under Linux
  `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` before replaying whiteouts,
  opaque xattrs, and ownership/modes.
- **Real `terrane-store` + demand-driven `.idx` / `ObjectStore::get_range` frame loading.**
  `terrane_bridge.rs` reads and writes directly through `terrane_store::FsStore`,
  caches each pack's sibling `.idx` at most once per resolve operation (shared
  across commit-DAG ancestor loading, Prolly tree loading, and narrowed subpath
  file content loading), and fetches only the exact needed frame byte ranges via
  `ObjectStore::get_range` (falling back cleanly to verified full-pack
  `ObjectStore::get` reads when a sibling `.idx` is absent). Both raw and Zstd
  frames are verified with `HardenedZstdCodec` and domain-separated BLAKE3
  object digests, and publications append immutable signed L0 WAL segments
  (`WalKey::Segment`) for `ns = "refs"`.
- **Issuer trust enforcement.** When `aos.sandbox.terrane.issuers` is
  configured, resolved commits fail closed if their Ed25519 signing key is not
  in the trusted issuer set (or the host daemon's local signer key).
- **Host-cache lease pinning, FUSE 7.40 lazy mounts, & debounced LRU access
  tracking.** `aos-sbx-bind` acquires a durable `terrane-cached` lease over
  `terrane-host-ipc` pinning all sealed files in a mounted Terrane tree so
  S3-FIFO eviction never drops active sandbox files. For `public` attachments
  when `/dev/fuse` and `terrane-fuse` are available, `aos-sbx-bind` launches a
  detached `terrane-fuse` FUSE 7.40 server over the validated `.trnindex`
  structural index (serving fs-verity-sealed files lazily from `terrane-cached`
  with kernel page-cache sharing and `allow_other`), swapping in new commits via
  `MOVE_MOUNT_BENEATH` before tearing down the prior FUSE server and releasing
  the old lease. `terrane-cached` records 60-second bucketed last-access
  timestamps into `<cache_root>/state/access-log.txt` for LRU retention sweeps
  alongside `terrane-gc`'s online two-mark pack collector.
- **XFS-backed staging fallback (zero `/run` tmpfs RAM bloat).** For private
  domains or hosts without `/dev/fuse`, materialized fallback trees stage under
  `/var/lib/aos-sandbox/<id>/terrane-trees/` (on XFS disk, charged to the
  sandbox's project quota) and prune obsolete commit directories automatically
  on refresh, detach, and stop.

## Unified read-only `/nix/store`, guest `systemd` PID 1, and `aos-build-broker`

Sandboxes run with zero `nix-daemon` inside the guest (`aos-sandbox-nix-daemon`,
`nix-daemon.service`, and `nixbld1..32` are retired) and no host `nix-daemon`
proxy (`aos-sbx-nixproxy` is retired). See [Build broker and nesting](build-broker.md)
for the complete zero-`nix-daemon` execution architecture.

- **Static seccomp trampoline + two PID 1 modes.** `aos-sbx-init`
  (statically linked with `allowedReferences = []`) installs the 3-rule BPF
  seccomp filter first. In `InitMode::Systemd`, it forks its `exec.sock` (FD 3)
  command/PTY agent into `/sys/fs/cgroup/aos-agent.scope` and `execve`s
  `/lib/systemd/systemd` as PID 1. In `InitMode::Ephemeral` (`--ephemeral`),
  it remains PID 1, signals `READY=1` directly over `NOTIFY_SOCKET`, and serves
  build commands with minimal startup overhead.
- **Host build broker (`/run/host/build.sock` & `/run/host/reapi.sock`).**
  Guest `/etc/nix/nix.conf`, `/etc/systemd/system.conf`, `/etc/profile`,
  `apply-host-config`, and `host-config-ctl` route Nix commands to
  `NIX_REMOTE=unix:///run/host/build.sock`, served by `aos-build-broker` with
  an immutable per-sandbox `BuildScope`, `0700` `/run/aos-sandbox/<id>` runtime
  directories, `SO_PEERCRED` slot UID range binding (`--allowed-uid-range`),
  domain-partitioned `.broker-store/<domain>/`, default-deny direct guest
  `ActionCache/UpdateActionResult` writes, and host-side
  `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` output promotion.
  Upstream REAPI CAS access targets `terraned`'s dedicated `0660` socket at
  `/run/terraned/reapi/reapi.sock` (`2750` `terraned:terrane-reapi`, GID `426`,
  non-overlapping with `terrane-compact` `425`, with `SO_PEERCRED` UID/GID
  allowlist), backed by durable multi-domain `terraned` REAPI WAL persistence
  (`ns = "reapi-cas"` and `ns = "reapi-ac"`) and streaming L2 ByteStream
  transfers in `TerraneFetchBlobStore`. Promoted Nix build outputs emit native
  signed `ns = "nix"` `WalSegment` records and `TRNPACK` delta packs under
  `<wal_dir>` (writer `aos-build-broker`, retiring the ad-hoc
  `aos-nix-binding:v1:*` ActionCache shim) while uploading verified NAR blobs to
  REAPI CAS for L2 hits.
- **Scoped read-only `/nix/store` + atomic `terrane-fuse` reloads.**
  `aos-sbx-store` supports `StoreMode::Broker` (strictly read-only `/nix/store`
  without writable `nix-store-upper/` or SQLite DB seeding), and
  `scoped_store.rs` synthesizes reference-closed `.trnindex` views over
  per-domain `(terrane-cached, terrane-seal)` pairs (`domains/public`,
  `domains/private/<name>`). To guarantee atomic `MOVE_MOUNT_BENEATH` reloads
  into running containers without detaching PID 1 or leaking cache leases:
  - The host stages an `MS_SHARED` parent mount at `/run/aos-sandbox/<id>/nix`,
    mounts `terrane-fuse --mode following` on the child `/run/aos-sandbox/<id>/nix/store`,
    binds `--bind-ro=/run/aos-sandbox/<id>/nix:/nix` into `systemd-nspawn`, and
    relocates `aos-sbx-init` to `/run/host/init` outside `/nix/store`.
  - Active FUSE state (including `fusePid` and delegated `leaseId`) is persisted
    in `/run/aos-sandbox/<id>/scoped-store.json`. On live reload, the host calls
    `CacheRequest::ExtendLease` on the running daemon's existing `leaseId`
    **before** atomically replacing `.trnindex` and sending `SIGHUP`, so newly
    exposed store files are already pinned under `terrane-fuse`'s startup
    `--lease` without acquiring a second orphaned lease.
  - `Sandbox.Unit.argv_no_host_nix_daemon` guarantees that neither a direct host
    `/nix/store` bind mount nor the legacy host `/nix/var/nix/daemon-socket/socket`
    is ever bound into any sandbox; every read-write `--bind` targets only the
    sandbox's own isolated `Runtime.store` or its per-sandbox attenuated
    `child.sock`, `build.sock`, and `reapi.sock` sockets.

## Formal invariants

The Sandbox Lean model (`formal/sandbox/`) verifies:

| Module | Theorem | Property |
| --- | --- | --- |
| `Sandbox.Spec` | `valid_terrane_attachments` | Every Terrane attachment uses canonical `public` or `private/<name>` disclosure domains, a valid ref or digest, clean subpath, and `write = false`. |
| `Sandbox.HostPolicy` | `permits_terrane` | Host policy accepts a Terrane attachment only when Terrane is enabled, a store URL is configured, and the domain is permitted. |
| `Sandbox.Attach` | `terrane_read_only` | `openOne` refuses every writable Terrane mount (`write = true`) regardless of host policy. |
| `Sandbox.Unit` | `argv_no_host_nix_daemon` | `Unit.argv` never emits `--bind-ro=/nix/store` or a host `nix-daemon` bind mount; read-write `--bind` options target only `Runtime.store` and the sandbox's own `child.sock`, `build.sock`, or `reapi.sock`. |

## Host configuration

```nix
aos.terrane = {
  enable = true;
  issuers = ["<64-hex-ed25519-pubkey>"];
  cache.enable = true;
  collector.enable = true;
};

aos.sandbox = {
  enable = true;
  # `aos.sandbox.terrane.enable` and `.issuers` inherit from `aos.terrane`.
  terrane.domains = ["public" "private/team-a"];
};
```

End-to-end KVM verification lives in `tests/vm/sandbox-terrane.nix`
(`checks.vm.sandbox-terrane`).
