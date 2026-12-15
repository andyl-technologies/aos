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
- **Real `terrane-store` + `.idx` index filtering.** `terrane_bridge.rs` reads
  and writes directly through `terrane_store::FsStore`, uses sibling `.idx`
  indexes to demand-load only the packs needed for the resolved commit closure,
  verifies both raw and Zstd frames with `HardenedZstdCodec`, and appends
  immutable signed L0 WAL segments (`WalKey::Segment`) for `ns = "refs"` on
  publication.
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

## Unified local `/nix/store`, guest `systemd` PID 1, and in-sandbox `nix-daemon`

Every sandbox uses one unified, self-contained Nix store model and boots guest
`systemd` as PID 1 — there is no host `nix-daemon` proxy (`aos-sbx-nixproxy` is
retired) and no `--store` mode switching:

- **Static seccomp trampoline + guest `systemd` PID 1.** `aos-sbx-init`
  (statically linked with `allowedReferences = []`) installs the 3-rule BPF
  seccomp filter first, forks its `exec.sock` (FD 3) command/PTY agent into
  `/sys/fs/cgroup/aos-agent.scope` (preventing cgroupv2 `EBUSY` on root
  `cgroup.subtree_control`), closes FD 3, and `execve`s `/lib/systemd/systemd`
  as PID 1. `systemd-nspawn` runs with `--notify-ready=yes` (host `Type=notify`
  waits until guest `multi-user.target` is ready) and
  `--kill-signal=SIGRTMIN+3` (clean guest `poweroff.target` on `stop`).
- **Multi-user guest services and in-sandbox `nix-daemon`.** The default base
  root tree (`pkgs.aos-sandbox-base`) ships `root`, `sandbox` (UID 1000),
  `systemd-journal`, `nixbld1..32` (UIDs 30001..30032, group `nixbld` GID
  30000), and `nobody`, alongside `systemd-journald` and socket-activated
  `nix-daemon.socket` / `nix-daemon.service`. `nix-daemon.service` runs under
  `PrivateMounts=yes` via `aos-sandbox-nix-daemon`, which unmounts container
  `/proc/*` submounts only inside its private mount namespace and launches
  `nix-daemon` inside an identity-mapped (`0..65535`) child user namespace so
  per-derivation `sandbox = true` builds (`sandbox-fallback = false`,
  `build-users-group = nixbld`) can mount isolated per-build `procfs` and
  configure loopback inside their own nested build namespaces while keeping
  outer sandbox `/proc` masks intact, `CAP_NET_ADMIN` absent on the sandbox's
  outer network namespace, and all seccomp rules (`NETLINK_NETFILTER` blocked)
  enforced.
- **Writable XFS-quota `/nix/store` + live closure propagation.**
  `aos-sbx-store` mounts a writable, XFS-quota-charged `/nix/store` staging
  directory (`/run/aos-sandbox/<id>/store`, owned by container `0:30000` mode
  `1775`, slave-bound into the container via `--bind=...:/nix/store`), mounts
  registered read-only closure dependencies and base closures
  (`/etc/aos-sandbox-roots`) underneath it with `MS_SHARED` live propagation,
  seeds `/nix/var/nix/db/db.sqlite`, and **never binds the host `nix-daemon`
  socket** (proved unconditionally in `Sandbox.Unit.argv_no_host_nix_daemon`).
- All in-sandbox builds execute inside the sandbox's own cgroup (`MemoryMax`,
  `CPUQuota`, `TasksMax`), XFS project quota (`maxDisk`), and network namespace
  (`nftables` egress rules, including Fixed-Output Derivations). Nothing a
  sandbox builds can mutate the host `/nix/store`, and removing the sandbox
  reclaims 100% of un-promoted transient build artifacts immediately.
- Outputs that should outlive the sandbox are promoted explicitly to Terrane
  (`aos sandbox export terrane`) or immutable workspace exports.

## Formal invariants

The Sandbox Lean model (`formal/sandbox/`) verifies:

| Module | Theorem | Property |
| --- | --- | --- |
| `Sandbox.Spec` | `valid_terrane_attachments` | Every Terrane attachment uses canonical `public` or `private/<name>` disclosure domains, a valid ref or digest, clean subpath, and `write = false`. |
| `Sandbox.HostPolicy` | `permits_terrane` | Host policy accepts a Terrane attachment only when Terrane is enabled, a store URL is configured, and the domain is permitted. |
| `Sandbox.Attach` | `terrane_read_only` | `openOne` refuses every writable Terrane mount (`write = true`) regardless of host policy. |
| `Sandbox.Unit` | `argv_no_host_nix_daemon` | `Unit.argv` never emits `--bind=...:/nix/var/nix/daemon-socket/socket` for any spec. |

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
