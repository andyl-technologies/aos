# Crate structure

Terrane comprises **32** Rust crates under `crates/terrane/` plus **3** shared
Linux kernel-API crates under `crates/linux/` (`aos-linux-fsverity`,
`aos-linux-project-quota`, `aos-linux-seccomp`). All 32 Terrane crates are
Apache-2.0 licensed, built via Bazel (`//crates/terrane/...`), use
deterministic `BTreeMap`/`BTreeSet` collections, and forbid `.unwrap()` /
`.expect()` in production code.

`terrane-sdk` (`//crates/terrane/terrane-sdk`) is the **sole public Rust
library crate** in `crates/terrane/`; every other library crate is restricted
by Bazel visibility package groups.

## Crate inventory

| Layer | Crate | Artifact | Bazel visibility | Unsafe fence | Subsystem page |
| --- | --- | --- | --- | --- | --- |
| L1 | `terrane-cbor` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [data-model-and-formats.md](data-model-and-formats.md) |
| L1–L2 | `terrane-core` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [data-model-and-formats.md](data-model-and-formats.md) |
| L3 | `terrane-format` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [data-model-and-formats.md](data-model-and-formats.md) |
| L3 | `terrane-pack` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [data-model-and-formats.md](data-model-and-formats.md) |
| L3 | `terrane-index` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [data-model-and-formats.md](data-model-and-formats.md) |
| L4 | `terrane-authz` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [authz-and-provenance.md](authz-and-provenance.md) |
| L4 | `terrane-trust` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [authz-and-provenance.md](authz-and-provenance.md) |
| L4 | `terrane-catalog` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [catalog-compaction-and-gc.md](catalog-compaction-and-gc.md), [authz-and-provenance.md](authz-and-provenance.md) |
| L5 | `terrane-wire` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [wire-and-edge.md](wire-and-edge.md) |
| L5 | `terrane-edge` | lib + `wasm32` cdylib + `wasm_package` | `terrane_internal` (`wasm_package` public) | `#![forbid(unsafe_code)]` | [wire-and-edge.md](wire-and-edge.md) |
| L6 | `terrane-store` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [catalog-compaction-and-gc.md](catalog-compaction-and-gc.md) |
| L6 | `terrane-tiers` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [catalog-compaction-and-gc.md](catalog-compaction-and-gc.md) |
| L6 | `terrane-compact` | lib + bin `terrane-compact` | `compactor_only` (bin `terrane_internal`) | `#![forbid(unsafe_code)]` | [catalog-compaction-and-gc.md](catalog-compaction-and-gc.md) |
| L6 | `terrane-gc` | lib + bin `terrane-gc` | `gc_only` (bin `terrane_internal`) | `#![forbid(unsafe_code)]` | [catalog-compaction-and-gc.md](catalog-compaction-and-gc.md) |
| L7 | `aos-linux-fsverity` (`crates/linux/aos-linux-fsverity`) | lib | public | narrow `unsafe` ioctls | [host-cache-and-sealing.md](host-cache-and-sealing.md) |
| L7 | `aos-linux-project-quota` (`crates/linux/aos-linux-project-quota`) | lib | public | narrow `unsafe` ioctl/quotactl | [host-cache-and-sealing.md](host-cache-and-sealing.md) |
| L7 | `aos-linux-seccomp` (`crates/linux/aos-linux-seccomp`) | lib | public | narrow `unsafe` seccomp/prctl | [host-cache-and-sealing.md](host-cache-and-sealing.md) |
| L8 | `terrane-host-model` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [host-cache-and-sealing.md](host-cache-and-sealing.md) |
| L8 | `terrane-host-ipc` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` (uses `rustix` + narrow `SO_PEERCRED` wrapper) | [host-cache-and-sealing.md](host-cache-and-sealing.md) |
| L8 | `terrane-seal` | lib + bin `terrane-seal` | `terrane_internal` | narrow `unsafe` signal handler | [host-cache-and-sealing.md](host-cache-and-sealing.md) |
| L8 | `terrane-cached` | lib + bin `terrane-cached` | `terrane_internal` | `#![forbid(unsafe_code)]` | [host-cache-and-sealing.md](host-cache-and-sealing.md) |
| L8 | `terrane-mount` | lib | `terrane_internal` | narrow `unsafe` mount/loop/xattr syscalls | [mounts-and-fuse.md](mounts-and-fuse.md) |
| L8 | `terrane-fuse` | lib + bin `terrane-fuse` | `terrane_internal` | narrow `unsafe` FUSE/passthrough/signal syscalls | [mounts-and-fuse.md](mounts-and-fuse.md) |
| L9 | `terrane-nar` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [protocol-surfaces.md](protocol-surfaces.md) |
| L9 | `terrane-cache-core` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [protocol-surfaces.md](protocol-surfaces.md) |
| L9 | `terrane-surfaces` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [protocol-surfaces.md](protocol-surfaces.md) |
| L10 | `terrane-config` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [cli-procedures-and-jobs.md](cli-procedures-and-jobs.md) |
| L10 | `terrane-procedure` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [cli-procedures-and-jobs.md](cli-procedures-and-jobs.md) |
| L10 | `terrane-checkout` | lib | `terrane_internal` | `#![forbid(unsafe_code)]` | [cli-procedures-and-jobs.md](cli-procedures-and-jobs.md) |
| L10 | `terrane-sdk` | lib (6 feature-sliced Bazel targets) | `//visibility:public` | `#![forbid(unsafe_code)]` | [architecture.md](architecture.md) |
| L10 | `terrane-jobs` | lib + bin `terrane-job` | `terrane_internal` | `#![forbid(unsafe_code)]` | [cli-procedures-and-jobs.md](cli-procedures-and-jobs.md) |
| L10 | `terraned` | lib + bin `terraned` | `terrane_internal` | `#![forbid(unsafe_code)]` | [wire-and-edge.md](wire-and-edge.md), [protocol-surfaces.md](protocol-surfaces.md) |
| L10 | `terrane-cli` | lib + bin `terrane` | `terrane_internal` | `#![forbid(unsafe_code)]` | [cli-procedures-and-jobs.md](cli-procedures-and-jobs.md) |
| test | `terrane-conformance` | lib + 12 integration tests | `terrane_internal` | `#![forbid(unsafe_code)]` | [testing-and-gates.md](testing-and-gates.md) |
| bench | `terrane-bench` | lib + bin + `regression_gates` | `terrane_internal` | `#![forbid(unsafe_code)]` | [testing-and-gates.md](testing-and-gates.md) |

## Exact production dependency graph

Internal `terrane-*` and `aos-linux-*` production `[dependencies]` edges
verified from each crate's `Cargo.toml`:

```text
terrane-cbor         -> (none)
terrane-core         -> terrane-cbor
terrane-format       -> terrane-cbor, terrane-core
terrane-index        -> terrane-core
terrane-nar          -> terrane-core
terrane-checkout     -> terrane-core
terrane-host-model   -> terrane-core
terrane-cache-core   -> terrane-core, terrane-format
terrane-pack         -> terrane-core, terrane-format
terrane-trust        -> terrane-core, terrane-format
terrane-authz        -> terrane-cbor, terrane-core, terrane-format
terrane-host-ipc     -> terrane-cbor, terrane-core, terrane-format, terrane-host-model
terrane-mount        -> terrane-core, terrane-host-model, terrane-index
terrane-seal         -> terrane-config, terrane-core, terrane-host-ipc,
                        terrane-host-model, aos-linux-fsverity, aos-linux-seccomp
terrane-catalog      -> terrane-authz, terrane-cbor, terrane-core, terrane-format,
                        terrane-trust
terrane-config       -> terrane-catalog, terrane-core, terrane-format
terrane-procedure    -> terrane-catalog, terrane-config, terrane-core, terrane-format
terrane-surfaces     -> terrane-authz, terrane-cache-core, terrane-catalog,
                        terrane-cbor, terrane-core, terrane-format, terrane-nar
terrane-wire         -> terrane-authz, terrane-catalog, terrane-cbor, terrane-core,
                        terrane-format, terrane-pack, terrane-trust
terrane-edge         -> terrane-authz, terrane-catalog, terrane-cbor, terrane-core,
                        terrane-format, terrane-pack, terrane-wire
terrane-store        -> terrane-authz, terrane-catalog, terrane-cbor, terrane-core,
                        terrane-format, terrane-pack, terrane-wire
terrane-sdk          -> terrane-cbor, terrane-core, terrane-format, plus feature-gated
                        optional deps: aos-linux-fsverity, terrane-authz,
                        terrane-catalog, terrane-checkout, terrane-config,
                        terrane-host-ipc, terrane-index, terrane-mount, terrane-nar,
                        terrane-pack, terrane-store, terrane-surfaces, terrane-wire
terrane-tiers        -> terrane-core, terrane-sdk, terrane-store
terrane-fuse         -> aos-linux-seccomp, terrane-config, terrane-core,
                        terrane-index, terrane-mount, terrane-sdk (host-cache+index only),
                        terrane-wire
terrane-cached       -> terrane-cbor, terrane-config, terrane-core, terrane-format,
                        terrane-host-ipc, terrane-host-model, terrane-store,
                        terrane-tiers, aos-linux-fsverity, aos-linux-project-quota,
                        aos-linux-seccomp
terrane-compact      -> terrane-authz, terrane-catalog, terrane-config, terrane-core,
                        terrane-format, terrane-pack, terrane-store, terrane-surfaces,
                        aos-linux-seccomp (Linux)
terrane-gc           -> terrane-authz, terrane-catalog, terrane-config, terrane-core,
                        terrane-format, terrane-pack, terrane-store, terrane-surfaces
terrane-jobs         -> terrane-cbor, terrane-sdk
terraned             -> terrane-authz, terrane-catalog, terrane-cbor, terrane-config,
                        terrane-core, terrane-edge, terrane-format, terrane-nar,
                        terrane-pack, terrane-store, terrane-surfaces, terrane-wire
terrane-cli          -> terrane-authz, terrane-config, terrane-core, terrane-format,
                        terrane-gc, terrane-jobs, terrane-mount, terrane-sdk,
                        terrane-store
```

Outside `crates/terrane/`, AOS sandbox crates (`aos-sandbox` and
`aos-build-broker`) depend **exclusively** on `terrane-sdk`
(`//crates/terrane/terrane-sdk:terrane_sdk_local`).

`terrane-conformance` depends on the 24 library crates tested by the formal
vector suites (plus daemon libraries in `daemon_conformance` only), and
`terrane-bench` links the engine and daemon libraries for `TrackingAllocator`
regression gates.

## Public SDK boundary and Bazel visibility lockdown

[`crates/terrane/BUILD.bazel`](../../../crates/terrane/BUILD.bazel) enforces
least-privilege crate visibility across three package groups:

- **`//crates/terrane:terrane_internal`** (`//crates/terrane/...`): default
  visibility for internal Terrane libraries and binaries.
- **`//crates/terrane:compactor_only`** (`terrane-compact`,
  `terrane-conformance`, `terrane-bench`): locks `terrane-compact`'s library
  so `terrane-cli` and `terrane-sdk` cannot link compactor internals (the
  `terrane-compact` binary itself is `terrane_internal` for packaging and CLI
  e2e subprocess invocation).
- **`//crates/terrane:gc_only`** (`terrane-gc`, `terrane-cli`,
  `terrane-conformance`, `terrane-bench`): locks `terrane-gc`'s library so
  only the collector and CLI admin path can link delete authority (a `testonly`
  alias `terrane_gc_for_tests` permits compactor unit tests without granting
  production linkage).
- **`//visibility:public`**: reserved exclusively for
  `crates/terrane/terrane-sdk` (the sole public Rust library),
  `//crates/terrane:package` (the 8-binary native suite), and
  `//crates/terrane/terrane-edge:wasm_package` (the Cloudflare Worker dist
  artifact).

`terrane-sdk` exposes six orthogonal Bazel targets matching its Cargo feature
matrix:

| Bazel target (`//crates/terrane/terrane-sdk:...`) | Cargo features | Primary consumers |
| --- | --- | --- |
| `:terrane_sdk_types` | `auth`, `serde` | Transport-free schema and policy crates |
| `:terrane_sdk_host_cache` | `host-cache`, `index` | `terrane-fuse` (zero `tokio`, `reqwest`, `terrane-store`, or `terrane-authz`) |
| `:terrane_sdk` | `auth`, `gateway`, `serde` | Default remote HTTP gateway applications |
| `:terrane_sdk_local` | `gateway`, `direct-fs`, `trees`, `host-cache`, `index`, `mount`, `surfaces`, `archive`, `serde` | `aos-sandbox`, `aos-build-broker` |
| `:terrane_sdk_full` | `full` (adds `direct-s3`, `direct-gcs`) | `terrane-cli`, `terrane-jobs`, `terrane-tiers` |
| `:terrane_sdk_test_support` (`testonly`) | `full`, `test-support` | Unit/integration tests using `TestStore`, `FaultInjector`, and `TestHostCache` |

## Architectural boundary rules

- **Sole public library boundary**: non-Terrane crates under `crates/` may
  depend on Terrane only via `terrane-sdk`. `terrane-sdk` never depends on
  privileged daemon or host-model crates (`terrane-compact`, `terrane-gc`,
  `terrane-host-model`, `terrane-seal`, `terrane-cached`, `terrane-fuse`,
  `terraned`), and never exposes internal crate re-exports,
  `issue_token_ed25519`, `FencedLease`, `OpenMode::ReadWrite`,
  `OpenMode::CreateSwap`, or `TypedStore::from_parts`. All five invariants are
  enforced fail-closed by `terrane-conformance:capability_audit`.
- **Network-less `terrane-fuse` SDK slice**: `terrane-fuse` depends strictly
  on `terrane_sdk_host_cache` (`default-features = false`, features limited to
  `host-cache` and `index`), preserving zero `tokio`, `reqwest`,
  `terrane-store`, or `terrane-authz` linkage.
- **WASM-clean edge closure**: [`pkgs/tools/terrane-edge-dist.nix`](../../../pkgs/tools/terrane-edge-dist.nix)
  compiles the exact 9-crate closure (`terrane-cbor`, `terrane-core`,
  `terrane-format`, `terrane-pack` with `default-features = false` on WASM,
  `terrane-authz`, `terrane-trust`, `terrane-catalog`, `terrane-wire`,
  `terrane-edge`) to `wasm32-unknown-unknown`. None of these nine crates may
  depend on `tokio`, `rustix`, `aws-sdk-s3`, `axum`, or `aos-linux-*`.
- **Single delete authority**: only `terrane-gc` opens a store in
  `OpenMode::ReadWrite` (`TypedStore::open`); `terraned` uses
  `open_create_only` and `terrane-compact` uses `open_create_swap`.
- **Cross-crate reuse**: `terraned` reuses `terrane-edge::SigV4Config` for
  presigned pack URLs; `terrane-gc` imports `terrane-surfaces::catalog_variant_objects`
  so GC traces every protocol surface's `ContentRef` roots identically.
- **Unsafe isolation**: unsafe Linux syscalls live exclusively in
  `aos-linux-fsverity`, `aos-linux-project-quota`, `aos-linux-seccomp`,
  `terrane-mount`, `terrane-fuse`, and signal-handling shims in `terrane-seal`.
  All codecs, state machines, authz, catalog, checkout, SDK, gateway,
  compactor, and GC crates are safe Rust.
