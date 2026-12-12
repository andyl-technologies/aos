# Terrane implementation architecture

Terrane is a content-addressed object store with branchable filesystem trees
and a unified L0 WAL / L1 Prolly labeled-multimap catalog, specified in Lean 4
under [`formal/terrane/`](../../../formal/terrane/Terrane.lean) and implemented
in Rust under `crates/terrane/`. Every Rust implementation crate enforces
`#![forbid(unsafe_code)]` (except narrow kernel-API wrappers in `terrane-mount`,
`terrane-fuse`, `terrane-seal`, and `crates/linux/aos-linux-*`), uses
deterministic `BTreeMap`/`BTreeSet` collections, avoids `.unwrap()`/`.expect()`
in production code, and reproduces 100% of the checked-in formal conformance
vectors.

## Crate architecture

The 30 Terrane crates under `crates/terrane/` are organized in strict acyclic
layers:

| Layer | Crates | Responsibility |
| --- | --- | --- |
| Core & encoding | `terrane-cbor`, `terrane-core`, `terrane-format`, `terrane-pack` | Strict 5-type CBOR (`MAX_CBOR_DEPTH = 32`, UTF-8 text), BLAKE3/SHA-256 object IDs, FastCDC chunking, Prolly trees & CRDT `RefOp`, commit/key/WAL/catalog/record codecs (`StoreRecord.catalog_id`), pack framing & indexes |
| Authz, trust & catalog | `terrane-authz`, `terrane-trust`, `terrane-catalog` | Attenuated Ed25519 capability tokens (`RootBlock.claims`, `Caveat::Provenance`, `Terrane-Selector` header), disclosure domains, WASM-clean L0 WAL, L1 Prolly labeled multimap, Hotcache + `pack-dir`, endorsements/quorums/recalls, compaction retention, and catalog GC/promotion state machines |
| Wire & edge | `terrane-wire`, `terrane-edge` | Raw-URI 15-route HTTP protocol, pure gateway state machine with active token revocation and stale-shelf gap quarantine, stateless 6-route WebAssembly zero-trust Hotcache edge worker, and SigV4 presigning |
| Storage, tiers, compaction & GC | `terrane-store`, `terrane-tiers`, `terrane-compact`, `terrane-gc` | `ReadWrite` / `CreateSwap` / `CreateOnly` / `ReadOnly` startup probes, FS/S3/GCS (`gs://` + `x-goog-if-generation-match`)/HTTP backends, read-through tiers (home-only catalog writes), non-deleting L0->L1 compactor (`terrane-compact`), and lease-fenced two-mark catalog collector (`terrane-gc`) |
| Host cache & mounts | `terrane-host-model`, `terrane-host-ipc`, `terrane-seal`, `terrane-cached`, `terrane-index`, `terrane-mount`, `terrane-fuse` | Quota/eviction/verity-recovery models, `SCM_RIGHTS` + `SO_PEERCRED` IPC, fs-verity sealer, S3-FIFO host cache, structural index, composefs/overlayfs (`redirect_dir=nofollow,metacopy=off,index=off,userxattr`)/FUSE (`Timeout::Unlimited`, backing-fd reuse, `MOVE_MOUNT_BENEATH` `--mode following` + `SIGHUP`) realization |
| Protocol surfaces | `terrane-nar`, `terrane-cache-core`, `terrane-surfaces` | Opt-in fail-closed WAL + L1 multimap Nix binary cache (NAR/narinfo), REAPI v2 CAS/AC, OCI Distribution v1.1 registry, and GitHub Actions Cache v2 with `ContentRef` emission and compaction retention |
| Config, CLI, jobs & gateway | `terrane-config`, `terrane-procedure`, `terrane-checkout`, `terrane-jobs`, `terraned`, `terrane-cli` | Daemon configuration validator (`[catalog]`, `[compactor]`, `[gc]`, `[timing]`), 17-effect command procedures, descriptor-relative checkout/ingest, WAL-backed sharded tree jobs (`ns = "jobs"`), Axum HTTP/2 gateway (`GET /healthz`, `GET /metrics`, `refresh_from_store`, `ns = "access"` touches), 29-command CLI |
| Conformance | `terrane-conformance` | Formal vector loader, JSON translators, 65-suite replay across 10 test binaries, and 100% completeness gate (862/862 vectors) |

## Nine-program privilege split

`Terrane.Programs` splits Terrane into nine programs (8 native binaries + 1
WebAssembly worker) according to least privilege:

1. **`terrane`** (caller) — client CLI (`crates/terrane/terrane-cli`). Holds the
   caller's mode-`0600` token bundle; never writes host cache directories.
2. **`terraned`** (system user `terraned`, UID 420) — HTTP/2 gateway and
   protocol surfaces (`crates/terrane/terraned`). Opens the home store in
   `OpenMode::CreateOnly` (no swap/delete); holds issuer, Snapshot, Timestamp,
   and endorser public keys plus opt-in `[[exposures]]`; enforces raw-URI
   parsing, `Cache-Control: private, no-store` on `private/*`, active token
   revocation, `GET /healthz` (`packs`, `wal_segments`), `GET /metrics`, and
   periodic `refresh_from_store`.
3. **`terrane-gc`** (system user `terrane-gc`, UID 421) — two-mark catalog
   collector (`crates/terrane/terrane-gc`). Sole daemon opening stores in
   `OpenMode::ReadWrite` with `DELETE` privileges; runs two-phase pack and
   metadata tombstoning, evidence-based WAL quarantine, and drained token-recall
   pruning.
4. **`terrane-cached`** (system user `terrane-cache`, UID 422) — host cache
   daemon (`crates/terrane/terrane-cached`). Sole writer of `chunks/`,
   `quarantine/`, and `state/`; hands off verified files to `terrane-seal` over
   Unix sockets under `terrane_cached_profile()` `TSYNC` seccomp.
5. **`terrane-seal`** (system user `terrane-seal`, UID 423) — fs-verity sealer
   (`crates/terrane/terrane-seal`). Sole writer of `staging/`, `sealed/`, and
   `pending/`; runs without network access or tokens under
   `terrane_seal_profile()` seccomp.
6. **`terrane-fuse`** (system user `terrane-fuse`, UID 424) — read-only FUSE
   server (`crates/terrane/terrane-fuse`). Serves mounts from structural indexes
   and sealed files without network access, tokens, or cache write permission;
   supports `--mode pinned` and `--mode following` (`MOVE_MOUNT_BENEATH` on
   `SIGHUP`).
7. **`terrane-compact`** (system user `terrane-compact`, UID 425) — non-deleting
   L0 WAL to L1 catalog compactor (`crates/terrane/terrane-compact`). Opens the
   store strictly in `OpenMode::CreateSwap` (zero `DELETE` capability), holds
   exclusive mode-`0400` read access to distinct Snapshot and Timestamp Ed25519
   signing seeds, folds validated L0 WALs into L1 Prolly multimap shards,
   executes compaction retention, signs `Snapshot`/`Timestamp`, and runs under
   `terrane_compact_profile()` `TSYNC` seccomp (client sockets only; denies
   `bind`/`listen`/`accept`/`accept4` and all verity ioctls).
8. **`terrane-job`** (caller) — sharded resumable tree-job runner
   (`crates/terrane/terrane-jobs`). Runs one shard pinned to a base commit and
   checkpoints canonical CBOR `CursorRecord`s via `ns = "jobs"` WAL segments.
9. **`terrane-edge`** (WebAssembly worker) — stateless read-only zero-trust
   Hotcache edge reader (`crates/terrane/terrane-edge`). Compiles cleanly to
   `wasm32-unknown-unknown` with zero write, swap, or delete store operations.

## Formal conformance loop

`terrane-conformance` replays every checked-in vector pair under
[`formal/terrane/vectors/`](../../../formal/terrane/vectors/BUILD.bazel) across
`pr3_vectors.rs` through `pr10_vectors.rs` plus `catalog_vectors.rs`, and
`tests/completeness_gate.rs` fails closed if any of the **65** `modelCommands`
in `formal/terrane/vectors/programs/table.expected.json` or any of the **861**
model vector pairs (+ `programs/table` = **862** total across **66**
directories) is missing, unpaired, or untested. All 10 `terrane-conformance`
test binaries and `terrane-host-ipc:unix_ipc` are wired as first-class Bazel
`rust_test` targets.

## AOS packaging, service integration, and qualification

- `crates/terrane/BUILD.bazel` defines `//crates/terrane:package`, bundling all
  **eight** native executables (`terrane`, `terraned`, `terrane-gc`,
  `terrane-compact`, `terrane-cached`, `terrane-seal`, `terrane-fuse`,
  `terrane-job`) in the `apache-host` license domain.
- [`pkgs/tools/terrane.nix`](../../../pkgs/tools/terrane.nix) delegates directly
  to `mkAosBazelPackage` with `runtimeDeps = [gcc-libs zstd]`, enabling `-c opt`
  optimization and `x86_64-linux` / `aarch64-linux` cross-compilation, and runs
  a qualification command probe exercising `--help` on all help-capable binaries
  plus an invalid-command exit-2 probe on `terrane`.
- [`pkgs/tools/terrane-edge-dist.nix`](../../../pkgs/tools/terrane-edge-dist.nix)
  compiles `//crates/terrane/terrane-edge:wasm_package` for
  `wasm32-unknown-unknown` via Bazel and runs `wasm-bindgen` + `esbuild` to
  produce the deployable Cloudflare Worker bundle (`shim.mjs` and `index.wasm`).
- [`modules/services/terrane.nix`](../../../modules/services/terrane.nix)
  provides the opt-in Dendritic system module (`options.aos.terrane.*`):
  - Installs `pkgs.terrane` and `pkgs.composefs` into `environment.systemPackages`.
  - Provisions all six system accounts (`terraned` 420, `terrane-gc` 421,
    `terrane-cache` 422, `terrane-seal` 423, `terrane-fuse` 424,
    `terrane-compact` 425), `/etc/terrane/config.toml` (rendering `[timing]`,
    `[gateway]`, `[[exposures]]`, `[catalog]`, `[compactor]`, `[gc]`, and
    `[cache]`), and `/etc/tmpfiles.d/terrane.conf`, with evaluation-time
    assertions mirroring `Terrane.Config`.
  - Runs `terrane-cache-setup.service`, `terrane-seal`, and `terrane-cached`
    (`BindsTo=` / `PartOf=`), hardened `terrane-compact.service` (`ReadOnlyPaths=`
    for signing keys, `TSYNC` `terrane_compact_profile()`), `terrane-gc.service`
    (`--config /etc/terrane/config.toml`), `terraned.service`, and optional
    `terrane-fuse.service` (`mode = "pinned" | "following"`).
- Qualification checks:
  - `checks.build.bazel.terrane` ([`tests/build/bazel.nix`](../../../tests/build/bazel.nix)):
    all 30 Terrane crate unit suites, integration suites, all 3 `aos-linux-*`
    unit suites, all 10 `terrane-conformance` targets (`862/862` vectors +
    `completeness_gate`), and `//crates/terrane:package`.
  - `checks.build.kernel-config`
    ([`tests/build/kernel-config.nix`](../../../tests/build/kernel-config.nix)):
    `CONFIG_FS_VERITY=y` and `CONFIG_FUSE_PASSTHROUGH=y`.
  - `checks.vm.terrane-kernel-primitives`
    ([`tests/vm/terrane-kernel-primitives.nix`](../../../tests/vm/terrane-kernel-primitives.nix)):
    ext4 verity + project quota, `terrane-seal`/`terrane-cached` under `TSYNC`
    seccomp, `terrane-fuse --passthrough` (`--mode following` + `SIGHUP`),
    writable overlayfs, crash recovery, and composefs `verity=require`.
  - `checks.vm.terrane-end-to-end-services`
    ([`tests/vm/terrane-end-to-end-services.nix`](../../../tests/vm/terrane-end-to-end-services.nix)):
    live TLS HTTP/2 `terraned` with `[catalog]` + opt-in Nix/REAPI/OCI/Actions
    surfaces, HTTPS CLI workflow, `terrane-compact --once` +
    `GET /v1/public/catalog/_manifest`, `endorse`/`--selector`/`promote`/`recall`,
    `terrane-job` WAL cursor resume + fold, `terrane-gc --once`, and
    `pkgs.terrane-edge-dist`.
  - `checks.vm.terrane-systemd-stack`
    ([`tests/vm/terrane-systemd-stack.nix`](../../../tests/vm/terrane-systemd-stack.nix)):
    full systemd AOS server VM verifying all 8 boot-time units, UIDs `420..425`,
    `Seccomp: 2` on `terrane-seal`/`terrane-cached`/`terrane-compact`, mode-`0400`
    key isolation, live HTTPS commit -> `terrane-compact.service` L1 compaction ->
    `_manifest` -> `endorse`/`recall`, `terrane-fuse.service` (UID `424`),
    `BindsTo=`/`PartOf=` coupling, and clean shutdown across all 6 daemons.
