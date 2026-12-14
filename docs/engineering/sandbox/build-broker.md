# Unified build broker, hierarchical nesting, and Terrane provenance caches

AOS runs interactive sandboxes, nested sandboxes, Nix derivation realizations,
and Bazel REAPI v2 actions on one host-enforced execution model with no
`nix-daemon` anywhere (neither on the host nor inside sandboxes).

## Architecture

```text
Host Control Plane (zero host or guest nix-daemon)
  aos-sandboxd      -> host policy, slot allocator, hierarchical tree, child.sock
  aos-build-broker  -> Nix worker protocol (/run/host/build.sock) + REAPI v2 execution
  terraned          -> Unix-socket REAPI v2 sidecar + per-writer WAL buffer
  terrane-cached    -> isolated per-domain (terrane-cached, terrane-seal) pairs

cgroupv2: aos-sandbox.slice/aos-sandbox-sbx-<P>.slice/
  Sandbox P         -> guest systemd PID 1, RO /nix/store, /run/host/sandbox.sock,
                       /run/host/build.sock
  Child OS C1       -> full systemd, attenuated depth/domain/network/disk
  Build worker B1   -> ephemeral direct aos-sbx-init PID 1, offline unless FOD
  REAPI worker B2   -> ephemeral direct aos-sbx-init PID 1, RO scoped store
```

## Hierarchical nesting (`Sandbox.Nesting`)

Running a nested `aos-sandboxd` inside a user namespace cannot configure XFS
project quotas, `nftables`/`veth`, or `FUSE_DEV_IOC_BACKING_OPEN` passthrough.
Instead, the host daemon manages a capability-attenuated tree with flat kernel
execution:

- **Host-only global socket.** `/run/aos-sandbox/daemon.sock` unconditionally
  refuses every peer UID in the sandbox UID range (`Sandbox.Authz.sandbox_peer_refused`).
- **Per-sandbox attenuated socket.** When `spec.nesting.max_depth > 0`,
  `aos-sandboxd` listens on `/run/aos-sandbox/<P>/child.sock`, bind-mounted into
  `P` at `/run/host/sandbox.sock`. Caller identity is bound to the listening
  socket rather than guest-supplied claims.
- **Monotonic attenuation.** Every child request over `child.sock` is checked
  by `aos_sandbox_core::nesting::check_child_attenuated` (verified by
  `formal/sandbox/Sandbox/Nesting.lean`):
  - `child.max_depth < parent.max_depth` and active descendants `< parent.max_children`.
  - `child` joins `aos-sandbox-sbx-<P>.slice` and deducts `child.disk` from
    `parent.disk_pool`.
  - `child` cannot request `AttachSource::Host`, `SecretSource::File`, host
    `sockets`, or `network.publish`.
  - `child.network.dns` implies `parent.network.dns`, and every egress allow
    rule lies within a parent allow rule. Offline sandboxes (`allow = []`,
    `!dns`) configure loopback in an empty netns without allocating a veth pair
    or nftables chain.
  - Disclosure domain follows the Terrane lattice: `public` spawns only
    `public`; `private/<name>` spawns `private/<name>` or `public`, never a
    distinct `private/<other>`.
- **Subtree visibility and cascade teardown.** A sandbox peer observes only
  strict descendants (`is_strict_ancestor`). Stop and remove acquire locks
  top-down and tear down descendants bottom-up (`cascade_teardown_order`).

## Ephemeral direct-PID-1 build mode and scoped `/nix/store`

Build workers and REAPI actions do not need guest `systemd`, `dbus`, or
`journald`:

- **`InitMode::Ephemeral`.** Passing `--ephemeral` (`AOS_SBX_INIT_MODE=ephemeral`)
  keeps `aos-sbx-init` as PID 1 after installing the mandatory seccomp filter,
  signals `READY=1` directly over `NOTIFY_SOCKET`, and serves `exec.sock`
  immediately.
- **Per-domain cache isolation.** `aos.terrane.cache.domains` deploys one
  `(terrane-cached, terrane-seal)` pair per disclosure domain under
  `/run/terrane/domains/<slug>/{cache,seal}.sock` with disjoint storage tiers
  and unique ext4 project IDs. `terrane-cached` enforces root-only
  `delegate_uid` on `AcquireLease`, paginated `ExtendLease` up to 1,048,576
  keys, lease-gated `MeasureVerity`, mandatory `--reader-uid`, and `404`-only
  existence hiding in `terraned`.
- **Synthesized per-sandbox `.trnindex`.** `scoped_store.rs` verifies closure
  completeness (`store_plan::is_closed`), compiles a virtual `/nix/store`
  `.trnindex` via `terrane-catalog::nix_catalog::build_virtual_store_tree`,
  acquires a root-delegated paginated lease on the domain's cache socket, and
  mounts read-only `terrane-fuse --passthrough --mode following`, reloading via
  `SIGHUP` (`MOVE_MOUNT_BENEATH`). Probing any path outside the closure returns
  `ENOENT` in memory with zero cache IPC.

## Unified build broker (`aos-build-broker`)

`crates/sandbox/aos-build-broker` replaces both host and guest `nix-daemon`
(`aos-sandbox-nix-daemon`, `nixbld1..32`, writable `nix-store-upper/`, and
`nix-store --dump-db | --load-db`):

- **Immutable per-socket `BuildScope`.** Each listener binds a scope
  `(parent_sandbox_id, domain, closure_paths, session_built, selector_tier)`.
  Nix worker protocol operations (`IsValidPath`, `QueryPathInfo`,
  `QueryValidPaths`, `QueryMissing`, `AddToStore*`, `BuildPaths*`,
  `BuildDerivation`) answer strictly within that scope, returning absent for
  anything outside it.
- **Output tainting and host promotion.** Output taint is computed as the
  lattice join of all input domains (`D_drv <= D_S`); a sandbox that reads
  `private/<name>` can never publish into `public`. After a worker exits,
  `promote.rs` scans `<worker>/output` under `openat2(RESOLVE_BENEATH |
  RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`, independently serializes
  canonical NAR bytes, computes `NarHash`, `NarSize`, and allowed `References`,
  verifies FOD `outputHash`, and emits a `terrane-catalog` WAL entry under
  `D_drv`.
- **Terrane CAS-backed fetch store & live provenance promotion.**
  `aos-net-proxy` supports [`TerraneFetchBlobStore`](../../../crates/sandbox/aos-net-proxy/src/terrane_store.rs)
  (`aos.sandbox.netProxy.terraneReapiSocket`), composing a bounded local L1
  `DiskFetchBlobStore` (for streaming staging and `SCM_RIGHTS` read-only FD
  handoff) with `terraned`'s domain-partitioned REAPI v2 CAS + ActionCache
  (independently re-verifying SHA-256, SHA-512, and BLAKE3 digests on every L2
  read). `aos-build-broker` feeds real `BuildScope` reference NAR digests,
  `selector_tier`, and wall-clock `attested_at` timestamps into
  `promote_output` and emits canonical CBOR `WalEntry` records + verified NAR
  blobs through `TerraneCatalogPublisher` (`TerraneWalCatalogPublisher`).
- **Live HTTP/2 gRPC REAPI v2 & Bazel RemoteAsset.** `aos-build-broker` serves
  REAPI v2 (`Capabilities`, `ContentAddressableStorage`, `ActionCache`,
  `ByteStream`, `Execution`, `Operations`) and `RemoteAsset/FetchBlob`
  (fail-closed without `checksum.sri`) over `/run/host/reapi.sock`, sharing
  one `Arc<RwLock<BuildScope>>` with `/run/host/build.sock` and validating
  every `**/closure.json` entry against `Scope(S)` before running an ephemeral
  direct-PID-1 child sandbox. `terraned` exposes a domain-partitioned
  Unix-socket HTTP/2 gRPC REAPI v2 listener (`--reapi-unix-socket`,
  `aos.terrane.gateway.reapiUnixSocket`) with `:authority` normalization and
  async WAL micro-batching; `accache` connects directly over
  `ACCACHE_REAPI_SOCKET`.

## Host configuration

```nix
aos.terrane = {
  enable = true;
  gateway.reapiUnixSocket = "/run/aos-reapi.sock";
  cache.domains = {
    public = { projectId = 1001; };
    "private/team-a" = { projectId = 1002; };
  };
};

aos.sandbox = {
  enable = true;
  buildBroker = {
    enable = true;
    retireHostNixDaemon = true;
  };
};
```


## Shared Host Network Trust Boundary (`aos-net-proxy`)

All sandbox-originated outbound HTTP/HTTPS traffic and content-addressed
fixed-output fetches are consolidated into one unprivileged, seccomp-confined
host daemon (`aos-net-proxy`), removing direct network clients from
`aos-build-broker` and eliminating per-sandbox proxy processes:

1. **Credential-free `SO_MARK` `HTTP CONNECT` & plain HTTP proxy**:
   - The host `inet aos_sbx` nftables table stamps
     `meta mark set (0x80000000 | sandbox_id)` in chain `h_<ID>` on packets
     arriving from `sbx<ID>` targeting `<gateway>:<listenPort>` (with
     `net.ipv4.tcp_fwmark_accept=1`).
   - `aos-net-proxy` authenticates every accepted TCP socket via
     `getsockopt(SOL_SOCKET, SO_MARK)` with zero credentials inside sandboxes,
     looks up the live policy pushed by `aos-sandboxd` over
     `/run/aos-net-proxy/admin.sock`, enforces hostname allowlists + taint +
     DNS + IP pinning, verifies TLS `ClientHello` SNI == `CONNECT` host before
     forwarding any payload byte upstream, and kills active tunnels immediately
     on live `aos-sandbox deny` or `stop`.
2. **Domain-partitioned content-addressed fetch (`/run/aos-net-proxy/fetch.sock`)**:
   - `aos-build-broker` routes `builtin:fetchurl` derivations (and REAPI
     `RemoteAsset/FetchBlob`) to `aos-net-proxy` over host-only `fetch.sock`
     with `SO_PEERCRED` verification and `SCM_RIGHTS` read-only FD handoff.
   - Flat FODs (`VerifiedFlat`) complete with zero ephemeral worker spawns,
     domain-scoped CAS deduplication, domain+policy singleflight, multi-URL
     failover, and optional host-pinned `mirror-by-hash` mode (safe for
     `private/*` sandboxes).
   - Archive-unpacking FODs (`unpack=1` / `r:*`) execute in two stages:
     Stage 1 streams an unlinked raw archive FD (`UnverifiedRawForUnpack`)
     through `aos-net-proxy`; Stage 2 unpacks inside a strictly offline
     ephemeral worker and verifies the exact `r:<alg>` NAR digest on the host
     via `openat2(RESOLVE_BENEATH)`.
   - Shell-builder FODs receive only the Lean-verified attenuated network
     computed by `attenuate_proxy_network` against the parent sandbox's live
     `broker-network.json`.
