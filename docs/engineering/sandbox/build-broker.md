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
- **Per-sandbox attenuated socket (`0700` runtime dir + strict verb allowlist).**
  Each sandbox's runtime directory `/run/aos-sandbox/<P>` is created with mode
  `0700` so unprivileged host users cannot traverse or connect to per-sandbox
  sockets. When `spec.nesting.max_depth > 0`, `aos-sandboxd` listens on
  `/run/aos-sandbox/<P>/child.sock`, bind-mounted into `P` at
  `/run/host/sandbox.sock`. Caller identity is bound to the listening socket
  rather than guest-supplied claims, `SO_PEERCRED` verifies the peer UID lies
  within `P`'s shifted slot UID range, and `child.sock` enforces a strict
  nesting verb allowlist (refusing host-only verbs such as `share`, `access`,
  `repair`, `export`, or host attachment/secret operations).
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

- **Immutable per-socket `BuildScope` and `SO_PEERCRED` slot UID binding.**
  Each listener binds a scope
  `(parent_sandbox_id, domain, closure_paths, session_built, selector_tier)`
  and enforces `--allowed-uid-range <first>:<span` via `SO_PEERCRED` on both
  `build.sock` and `reapi.sock`, rejecting host UID `0` and any peer outside
  the owning sandbox's shifted slot UID range. Nix worker protocol operations
  (`IsValidPath`, `QueryPathInfo`, `QueryValidPaths`, `QueryMissing`,
  `AddToStore*`, `BuildPaths*`, `BuildDerivation`) answer strictly within that
  scope, returning absent for anything outside it.
- **Output tainting, domain-partitioned `.broker-store`, and host promotion.**
  Output taint is computed as the lattice join of all input domains
  (`D_drv <= D_S`); a sandbox that reads `private/<name>` can never publish
  into `public`. Promoted outputs are stored under domain-partitioned
  `/var/lib/aos-sandbox/.broker-store/<domain>/` so distinct disclosure domains
  never collide on store paths or leak outputs into `public`. After a worker
  exits, `promote.rs` scans `<worker>/output` under `openat2(RESOLVE_BENEATH |
  RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`, independently serializes
  canonical NAR bytes, computes `NarHash`, `NarSize`, and allowed `References`,
  verifies FOD `outputHash`, and emits a `terrane-catalog` WAL entry under
  `D_drv`.
- **Streaming Terrane CAS-backed fetch store & native signed `ns = "nix"` WAL promotion.**
  `aos-net-proxy` supports [`TerraneFetchBlobStore`](../../../crates/sandbox/aos-net-proxy/src/terrane_store.rs)
  (`aos.sandbox.netProxy.terraneReapiSocket`), composing a bounded local L1
  `DiskFetchBlobStore` (for streaming staging and `SCM_RIGHTS` read-only FD
  handoff) with `terraned`'s domain-partitioned REAPI v2 CAS + ActionCache.
  L2 ByteStream uploads and downloads stream directly to/from temporary files
  with bounded chunk buffers (avoiding whole-blob heap buffering) and
  independently re-verify SHA-256, SHA-512, and BLAKE3 digests on every L2
  read. `aos-build-broker` feeds real `BuildScope` reference NAR digests,
  `selector_tier`, and wall-clock `attested_at` timestamps into
  `promote_output` and publishes through `TerraneCatalogPublisher`
  (`TerraneWalCatalogPublisher`):
  - When `wal_dir` is configured, `TerraneWalCatalogPublisher` opens it as a
    canonical Terrane `FsStore` (creating a `STORE` record and a persistent
    `0600` Ed25519 signing key at `<wal_dir>/.broker-signer.key`), chunks both
    the verified NAR and the canonical CBOR `NixBindingPayload` into verified
    `TRNPACK` delta packs (`<domain>/wal/aos-build-broker/packs/...` + sibling
    `.idx`), and commits a signed `ns = "nix"` `WalSegment`
    (`<domain>/wal/aos-build-broker/<seq20>.wal`) with writer
    `aos-build-broker` and `NixBindingWalMeta`.
  - When an upstream REAPI client is configured, `TerraneWalCatalogPublisher`
    uploads the verified NAR blob to upstream REAPI CAS for L2 cache hits; the
    legacy ad-hoc `aos-nix-binding:v1:*` ActionCache JSON shim is retired.
- **Live HTTP/2 gRPC REAPI v2, default-deny guest `ActionCache` writes, & Bazel RemoteAsset.**
  `aos-build-broker` serves REAPI v2 (`Capabilities`,
  `ContentAddressableStorage`, `ActionCache`, `ByteStream`, `Execution`,
  `Operations`) and `RemoteAsset/FetchBlob` (fail-closed without
  `checksum.sri`) over `/run/host/reapi.sock`, sharing one
  `Arc<RwLock<BuildScope>>` with `/run/host/build.sock` and validating every
  `**/closure.json` entry against `Scope(S)` before running an ephemeral
  direct-PID-1 child sandbox. Direct guest `ActionCache/UpdateActionResult`
  writes are denied by default (`PERMISSION_DENIED`) so guests cannot poison
  broker-verified results; authoritative `ActionCache` entries are populated by
  broker-verified `Execution/Execute` (an explicit
  `--allow-guest-action-cache-write` opt-in isolates guest writes under a
  sandbox-namespaced key).
- **Hardened `terraned` REAPI Unix socket & durable multi-domain REAPI WAL.**
  `terraned` exposes its domain-partitioned Unix-socket HTTP/2 gRPC REAPI v2
  listener in a dedicated `2750` subdirectory (`/run/terraned/reapi/reapi.sock`,
  owned by `terraned:terrane-reapi`, GID `426`, non-overlapping with
  `terrane-compact` UID/GID `425`, and never directly under `/run` so
  `ProtectSystem=strict` is never weakened by `ReadWritePaths=/run`). The
  socket defaults to mode `0660` (`--reapi-unix-mode`, world permission bits
  forbidden) and verifies every peer via `SO_PEERCRED` against
  `--reapi-unix-allowed-uid` / `--reapi-unix-allowed-gid` (defaulting to root
  UID `0` and, when enabled, `aos-net-proxy`'s static UID `962`). `terraned`
  performs `:authority` normalization and durable multi-domain WAL persistence
  under `ns = "reapi-cas"` and `ns = "reapi-ac"` so CAS blobs and ActionCache
  results in both `public` and `private/*` domains survive `terraned.service`
  restarts; `accache` connects directly over `ACCACHE_REAPI_SOCKET`.

## Host configuration

```nix
aos.terrane = {
  enable = true;
  issuers = ["<64-hex-ed25519-pubkey>"];
  gateway = {
    reapiUnixSocket = "/run/terraned/reapi/reapi.sock";
    reapiUnixMode = "0660";
    reapiUnixGroup = "terrane-reapi";
    # Defaults to [0] plus `aos.sandbox.netProxy.uid` when `aos-net-proxy` targets the socket.
    reapiUnixAllowedUids = [0 962];
  };
  cache.domains = {
    public = {
      domain = "public";
      projectId = 1001;
    };
    private-team-a = {
      domain = "private/team-a";
      projectId = 1002;
    };
  };
};

aos.sandbox = {
  enable = true;
  buildBroker = {
    enable = true;
    reapiSocketPath = "/run/terraned/reapi/reapi.sock";
    retireHostNixDaemon = true;
  };
  netProxy = {
    enable = true;
    terraneReapiSocket = "/run/terraned/reapi/reapi.sock";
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
     DNS + IP pinning, rejects IP-literal `CONNECT` targets when
     `requireSniMatch = true`, rejects `https://` targets on plain HTTP
     `GET`/`HEAD`, verifies TLS `ClientHello` SNI == `CONNECT` host before
     forwarding any payload byte upstream, and kills active tunnels immediately
     on live `aos-sandbox deny` or `stop`.
   - Setting `network.proxyOnly = true` (or `aos.sandbox.sandboxes.<name>.proxyOnly = true`)
     omits external `Target::Internet` and `Target::Cidr` forwarding rules from
     `e_<ID>` while retaining gateway DNS (`:53`) and `SO_MARK` proxy (`:3128`)
     access in `h_<ID>`, preventing direct raw-IP bypasses of `hostAllowlist`,
     `deniedHostSuffixes`, and TLS SNI enforcement (`Sandbox.Firewall.proxyOnly_denies_external`
     and `Sandbox.Nesting.child_attenuated_proxyOnly_monotonic`).
   - `aos-net-proxy.service` runs unprivileged (`aos-net-proxy`, UID 962) with
     `PrivateDevices=yes`, `ProtectProc=invisible`, `MemoryMax` (default 512
     MiB), `LimitNOFILE` (default 4096), `AF_INET6` gated strictly on
     `allowIpv6`, and supplementary group membership in `terrane-reapi` when
     `terraneReapiSocket` is configured (rejecting any socket directly under
     `/run` or contradictory `mode = "cache-only"` with `connectAllowed = true`).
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
