# Terrane integration and in-sandbox builds

When `aos.terrane.enable` is set on a host running `aos.sandbox`, local
sandboxes integrate directly with Terrane's content-addressed, branchable
filesystem tree store. `aos.sandbox.terrane.enable` defaults to
`config.aos.terrane.enable`, and `aos.sandbox.terrane.issuers` defaults to
`config.aos.terrane.issuers`.

## Architecture and trust boundary

All Terrane reads, cryptographic verifications, and signed publications occur
on the host side inside `aos-sandboxd` and `aos-sbx-bind`:

- **Dedicated static `aos-sbx-init` crate.** Confined PID 1 lives in its own
  minimal crate (`crates/sandbox/aos-sbx-init`) with zero runtime store
  references (`allowedReferences = []`). The host daemon and helpers
  (`crates/sandbox/aos-sandbox`) link the full Terrane stack (`terrane-store`,
  `terrane-pack` with hardened RFC 8878 Zstd, `terrane-checkout`,
  `terrane-index`, `terrane-host-ipc`, `terrane-trust`, `terrane-authz`).
- **Real `terrane-store` + `.idx` index filtering.** `terrane_bridge.rs` reads
  and writes directly through `terrane_store::FsStore`, uses sibling `.idx`
  indexes to demand-load only the packs needed for the resolved commit closure,
  verifies both raw and Zstd frames with `HardenedZstdCodec`, and writes
  immutable `StoreKey::Log` ref-log provenance entries on publication.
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

## Unified local `/nix/store` and in-sandbox builds

Every sandbox uses one unified, self-contained Nix store model — there is no
host `nix-daemon` proxy (`aos-sbx-nixproxy` is retired) and no `--store` mode
switching:

- `aos-sbx-store` mounts a writable, XFS-quota-charged `/nix/store` and
  `/nix/var` directly inside the sandbox, bind-mounts registered read-only
  closure dependencies into `/nix/store/<hash>-<name>` with `MS_SHARED` live
  propagation, seeds the sandbox-local Nix SQLite database from the lower
  closure, and **never binds the host `nix-daemon` socket** (proved
  unconditionally in `Sandbox.Unit.argv_no_host_nix_daemon`).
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
