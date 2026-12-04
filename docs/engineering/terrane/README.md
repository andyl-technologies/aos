# Terrane implementation architecture

Terrane is a content-addressed object store with branchable filesystem trees,
specified in Lean 4 under [`formal/terrane/`](../../../formal/terrane/Terrane.lean)
and implemented in Rust under `crates/terrane/`. Every Rust implementation crate
enforces `#![forbid(unsafe_code)]` (except narrow kernel-API wrappers in
`terrane-mount`, `terrane-fuse`, `terrane-seal`, and `crates/linux/aos-linux-*`),
uses deterministic `BTreeMap`/`BTreeSet` collections, avoids `.unwrap()`/`.expect()`
in production code, and reproduces 100% of the checked-in formal conformance
vectors.

## Crate architecture

The 29 Terrane crates under `crates/terrane/` are organized in strict acyclic
layers:

| Layer | Crates | Responsibility |
| --- | --- | --- |
| Core & encoding | `terrane-cbor`, `terrane-core`, `terrane-format`, `terrane-pack` | Strict 5-type CBOR, BLAKE3/SHA-256 object IDs, FastCDC chunking, Prolly trees, commit/ref/key/record codecs, pack framing & indexes |
| Authz, trust & wire | `terrane-authz`, `terrane-trust`, `terrane-wire`, `terrane-edge` | Attenuated Ed25519 capability tokens, disclosure domain isolation, raw-URI HTTP routes, pure gateway & read-only Wasm edge semantics, SigV4 presigning |
| Storage, publish & GC | `terrane-store`, `terrane-tiers`, `terrane-publish`, `terrane-gc` | Conditional-write startup probe, FS/S3/GCS (`gs://` + `x-goog-if-generation-match`)/HTTP backends, read-through tiers, crash-safe publish sessions, two-mark lease-fenced collector |
| Host cache & mounts | `terrane-host-model`, `terrane-host-ipc`, `terrane-seal`, `terrane-cached`, `terrane-index`, `terrane-mount`, `terrane-fuse` | Quota/eviction/recovery models, `SCM_RIGHTS` + `SO_PEERCRED` IPC, fs-verity sealer, S3-FIFO host cache, structural index, composefs/overlayfs (`redirect_dir=nofollow,metacopy=off,index=off,userxattr`)/FUSE (`MOVE_MOUNT_BENEATH` `--mode following` + `SIGHUP`) realization |
| Protocol surfaces | `terrane-nar`, `terrane-cache-core`, `terrane-surfaces` | Opt-in fail-closed Nix binary cache (NAR/narinfo), REAPI v2 CAS/AC, OCI Distribution v1.1 registry, GitHub Actions Cache v2, retention cuts |
| Config, CLI, jobs & gateway | `terrane-config`, `terrane-procedure`, `terrane-checkout`, `terrane-jobs`, `terraned`, `terrane-cli` | Daemon configuration validator, 4-phase command procedures, descriptor-relative checkout/ingest, sharded tree jobs, Axum HTTP/2 gateway (`GET /healthz`, `GET /metrics`, `TERRANE_REFRESH_INTERVAL_SECS` `refresh_from_store`), hand-written CLI |
| Conformance | `terrane-conformance` | Formal vector loader, JSON translators, 62-suite replay tests, and 100% completeness gate |

## Eight-program privilege split

`Terrane.Programs` splits Terrane into eight programs according to least
privilege:

1. **`terrane`** (caller) — client CLI (`crates/terrane/terrane-cli`). Holds the
   caller's mode-`0600` token bundle; never writes host cache directories.
2. **`terraned`** (system user `terraned`, UID 420) — HTTP/2 gateway and
   protocol surfaces (`crates/terrane/terraned`). Holds issuer public keys and
   explicit opt-in `[[exposures]]` (protocol surfaces fail closed unless
   declared); never holds client holder keys, issuer private keys, or
   store-delete credentials. Preserves raw request URIs without framework URL
   decoding, enforces `Cache-Control: private, no-store` on every `private/*`
   domain, exposes `GET /healthz` and `GET /metrics` outside `/v1/`, and
   periodically hydrates peer writes via `refresh_from_store`
   (`TERRANE_REFRESH_INTERVAL_SECS`).
3. **`terrane-gc`** (system user `terrane-gc`, UID 421) — two-mark collector
   (`crates/terrane/terrane-gc`). Sole daemon allowed to delete packs from a
   `file://`, `s3://`, or `gs://` (`--gs-bucket`/`--gs-prefix` with
   `x-goog-if-generation-match`) store; never writes refs.
4. **`terrane-cached`** (system user `terrane-cache`, UID 422) — host cache
   daemon (`crates/terrane/terrane-cached`). Sole writer of `chunks/`,
   `quarantine/`, and `state/`; supports `file://`, `s3://`, `gs://`, and
   gateway upstreams plus read-only `--tier` local directories, hands off
   verified files to `terrane-seal` over Unix sockets, and runs under its
   `TSYNC` seccomp allowlist.
5. **`terrane-seal`** (system user `terrane-seal`, UID 423) — fs-verity sealer
   (`crates/terrane/terrane-seal`). Sole writer of `sealed/`, `staging/`, and
   `pending/`; runs without network access or tokens under its default-deny
   seccomp allowlist.
6. **`terrane-fuse`** (system user `terrane-fuse`, UID 424) — read-only FUSE
   server (`crates/terrane/terrane-fuse`). Serves mounts from structural indexes
   and sealed files without network access, tokens, or cache write permission;
   supports `--mode pinned` and `--mode following` (atomic `MOVE_MOUNT_BENEATH`
   index replacement on `SIGHUP`).
7. **`terrane-job`** (caller) — sharded resumable tree-job runner
   (`crates/terrane/terrane-jobs`). Runs one shard pinned to a base commit and
   records canonical CBOR cursor records.
8. **`terrane-edge`** (WebAssembly worker) — stateless read-only edge reader
   (`crates/terrane/terrane-edge`). Compiles cleanly to `wasm32-unknown-unknown`
   with zero write or delete store operations.

## Formal conformance loop

`terrane-conformance` replays every checked-in vector pair under
[`formal/terrane/vectors/`](../../../formal/terrane/vectors/BUILD.bazel) across
`pr3_vectors.rs` through `pr10_vectors.rs`, and `tests/completeness_gate.rs`
fails closed if any of the 62 `modelCommands` in
`formal/terrane/vectors/programs/table.expected.json` or any of the 597 model
vector pairs (+ `programs/table` = 598 total) is missing, unpaired, or untested.
Both `terrane-conformance` (all 9 integration tests) and `terrane-host-ipc`
(`unix_ipc`) are wired as first-class Bazel `rust_test` targets.

## AOS packaging, service integration, and qualification

- `crates/terrane/BUILD.bazel` defines `//crates/terrane:package`, bundling all
  seven native executables (`terrane`, `terraned`, `terrane-gc`,
  `terrane-cached`, `terrane-seal`, `terrane-fuse`, `terrane-job`) in the
  `apache-host` license domain.
- [`pkgs/tools/terrane.nix`](../../../pkgs/tools/terrane.nix) delegates directly
  to `mkAosBazelPackage` with `runtimeDeps = [gcc-libs zstd]`, enabling `-c opt`
  optimization and `x86_64-linux` / `aarch64-linux` cross-compilation, and runs
  a qualification command probe exercising `--help` on all six help-capable
  binaries plus an invalid-command exit-2 probe on `terrane`.
- [`pkgs/tools/terrane-edge-dist.nix`](../../../pkgs/tools/terrane-edge-dist.nix)
  compiles `//crates/terrane/terrane-edge:wasm_package` for
  `wasm32-unknown-unknown` via Bazel and runs `wasm-bindgen` + `esbuild` to
  produce the deployable Cloudflare Worker bundle (`shim.mjs` and `index.wasm`).
- [`modules/services/terrane.nix`](../../../modules/services/terrane.nix)
  provides the opt-in Dendritic system module (`options.aos.terrane.*`):
  - Installs `pkgs.terrane` and `pkgs.composefs` into `environment.systemPackages`.
  - Provisions the five system accounts (`terraned`, `terrane-gc`,
    `terrane-cache`, `terrane-seal`, `terrane-fuse`), `/etc/terrane/config.toml`,
    and `/etc/tmpfiles.d/terrane.conf` (including `fuseMount.mountpoint` when
    enabled), validating unique 64-hex issuers, `storeKind`/`storeLocation`
    alignment (`file:///...`, `s3://...`, `gs://...`, or path-free
    `https://host[:port][/]`), `extraTiers` (wiring local `directory`/`shared`
    tiers to `terrane-cached --tier` + `ReadOnlyPaths=`), opt-in `exposures`
    (rejecting writable/following commit views), and `environmentFile` scoped
    exclusively to `terraned`, `terrane-gc`, and `terrane-cached`.
  - Runs root pre-start quota and directory initialization via
    `terrane-cache-setup.service` (`terrane-cached --setup-root` with
    `--project-id`, `--seal-uid 423`, `--cache-uid 422`, `--cache-gid 422`),
    followed by `terrane-seal` and `terrane-cached` (`BindsTo=` / `PartOf=`,
    `UMask=0007` on `terraned`, `terrane-gc`, and `terrane-cached`), each
    unprivileged daemon hardened with scoped `ReadWritePaths=`,
    `ProtectSystem=strict`, `CapabilityBoundingSet=""`, `PrivateDevices=yes`,
    `NoNewPrivileges=yes`, `LockPersonality=yes`,
    `MemoryDenyWriteExecute=yes`, `SystemCallArchitectures=native`, and
    `RestrictAddressFamilies=` (`AF_UNIX`-only + `PrivateNetwork=yes` on
    `terrane-seal`; `AF_UNIX`-only without `PrivateNetwork` on `terrane-fuse`
    so systemd does not create a private mount namespace).
  - Gates `terrane-fuse` behind `options.aos.terrane.fuseMount` (`enable`,
    `indexPath`, `mountpoint`, `mode = "pinned" | "following"` with
    `ExecReload=` `SIGHUP`, `leaseId`) with `DeviceAllow=/dev/fuse rw`,
    `AmbientCapabilities=CAP_SYS_ADMIN`, and zero mount-namespace directives so
    mounts propagate into the host mount namespace.
- Qualification checks:
  - `checks.build.bazel.terrane` ([`tests/build/bazel.nix`](../../../tests/build/bazel.nix))
    runs all 29 Terrane crate unit test suites (including
    `terrane-cached:terrane_cached_test`, `terrane-gc:terrane_gc_test`,
    `terrane-jobs:terrane_jobs_test`), integration suites
    (`terrane-store:s3_live`, `terrane-cli:cli_e2e_test`,
    `terraned:gateway_http_test`, `terrane-host-ipc:unix_ipc`), the 3
    `aos-linux-*` unit suites, all 9 `terrane-conformance` vector suites
    (including `completeness_gate`), and `//crates/terrane:package`.
  - `checks.build.kernel-config`
    ([`tests/build/kernel-config.nix`](../../../tests/build/kernel-config.nix))
    asserts `CONFIG_FS_VERITY=y` and `CONFIG_FUSE_PASSTHROUGH=y`.
  - `checks.vm.terrane-kernel-primitives`
    ([`tests/vm/terrane-kernel-primitives.nix`](../../../tests/vm/terrane-kernel-primitives.nix))
    boots the AOS kernel in a headless Firecracker KVM microVM to qualify ext4
    `-O verity,project,quota` + `prjquota`, `terrane-cached --setup-root` quota
    enforcement (`EDQUOT`/`ENOSPC`), live `terrane-seal` + `terrane-cached`
    under `TSYNC` seccomp with kernel `FS_IOC_ENABLE_VERITY` /
    `FS_IOC_MEASURE_VERITY`, live `terrane-fuse --passthrough` (`--mode following`
    + `SIGHUP` `MOVE_MOUNT_BENEATH` reload), writable overlayfs
    (`redirect_dir=nofollow,metacopy=off,index=off,userxattr`) multi-commit
    `baseCommit` advancement, crash recovery, and `mkcomposefs` + EROFS +
    overlayfs `verity=require` (including negative `EIO` digest-mismatch
    enforcement) + `userxattr`.
  - `checks.vm.terrane-end-to-end-services`
    ([`tests/vm/terrane-end-to-end-services.nix`](../../../tests/vm/terrane-end-to-end-services.nix))
    qualifies live TLS HTTP/2 `terraned` with explicit opt-in `[[exposures]]`
    (Nix, REAPI v2 gRPC `GetCapabilities`, OCI, Actions), `/healthz`,
    `/metrics`, `TERRANE_REFRESH_INTERVAL_SECS` `refresh_from_store`, full
    HTTPS CLI workflow (`commit`, `fork`, `merge`, `diff`, `tag`, `checkout`),
    resumable `terrane-job` shards, `terrane-gc --once` with cross-domain
    `private/team -> public` retention, and `pkgs.terrane-edge-dist`.
  - `checks.vm.terrane-systemd-stack`
    ([`tests/vm/terrane-systemd-stack.nix`](../../../tests/vm/terrane-systemd-stack.nix))
    boots a full systemd AOS server VM with `aos.terrane.enable = true` and
    `fuseMount.enable = true`, verifying all module units active, UIDs
    `420..424`, `Seccomp: 2`, `PrivateNetwork=yes` on `terrane-seal`,
    `RestrictAddressFamilies=AF_UNIX` on `terrane-fuse`, `UMask=0007`
    shared-group store access without manual `chmod`, live TLS gateway commit,
    host-visible systemd-managed `terrane-fuse.service`, and `BindsTo=`/`PartOf=`
    restart coupling.
