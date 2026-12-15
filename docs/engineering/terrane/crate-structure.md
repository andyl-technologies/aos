# Crate structure

Terrane comprises **30** Rust crates under `crates/terrane/` plus **3** shared
Linux kernel-API crates under `crates/linux/` (`aos-linux-fsverity`,
`aos-linux-project-quota`, `aos-linux-seccomp`). All 30 Terrane crates are
Apache-2.0 licensed, built via Bazel (`//crates/terrane/...`), use
deterministic `BTreeMap`/`BTreeSet` collections, and forbid `.unwrap()` /
`.expect()` in production code.

## Crate inventory

| Layer | Crate | Artifact | Unsafe fence | Subsystem page |
| --- | --- | --- | --- | --- |
| L1 | `terrane-cbor` | lib | `#![forbid(unsafe_code)]` | [data-model-and-formats.md](data-model-and-formats.md) |
| L1–L2 | `terrane-core` | lib | `#![forbid(unsafe_code)]` | [data-model-and-formats.md](data-model-and-formats.md) |
| L3 | `terrane-format` | lib | `#![forbid(unsafe_code)]` | [data-model-and-formats.md](data-model-and-formats.md) |
| L3 | `terrane-pack` | lib | `#![forbid(unsafe_code)]` | [data-model-and-formats.md](data-model-and-formats.md) |
| L3 | `terrane-index` | lib | `#![forbid(unsafe_code)]` | [data-model-and-formats.md](data-model-and-formats.md) |
| L4 | `terrane-authz` | lib | `#![forbid(unsafe_code)]` | [authz-and-provenance.md](authz-and-provenance.md) |
| L4 | `terrane-trust` | lib | `#![forbid(unsafe_code)]` | [authz-and-provenance.md](authz-and-provenance.md) |
| L4 | `terrane-catalog` | lib | `#![forbid(unsafe_code)]` | [catalog-compaction-and-gc.md](catalog-compaction-and-gc.md), [authz-and-provenance.md](authz-and-provenance.md) |
| L5 | `terrane-wire` | lib | `#![forbid(unsafe_code)]` | [wire-and-edge.md](wire-and-edge.md) |
| L5 | `terrane-edge` | lib + `wasm32` cdylib | `#![forbid(unsafe_code)]` | [wire-and-edge.md](wire-and-edge.md) |
| L6 | `terrane-store` | lib | `#![forbid(unsafe_code)]` | [catalog-compaction-and-gc.md](catalog-compaction-and-gc.md) |
| L6 | `terrane-tiers` | lib | `#![forbid(unsafe_code)]` | [catalog-compaction-and-gc.md](catalog-compaction-and-gc.md) |
| L6 | `terrane-compact` | lib + bin `terrane-compact` | `#![forbid(unsafe_code)]` | [catalog-compaction-and-gc.md](catalog-compaction-and-gc.md) |
| L6 | `terrane-gc` | lib + bin `terrane-gc` | `#![forbid(unsafe_code)]` | [catalog-compaction-and-gc.md](catalog-compaction-and-gc.md) |
| L7 | `aos-linux-fsverity` (`crates/linux/aos-linux-fsverity`) | lib | narrow `unsafe` ioctls | [host-cache-and-sealing.md](host-cache-and-sealing.md) |
| L7 | `aos-linux-project-quota` (`crates/linux/aos-linux-project-quota`) | lib | narrow `unsafe` ioctl/quotactl | [host-cache-and-sealing.md](host-cache-and-sealing.md) |
| L7 | `aos-linux-seccomp` (`crates/linux/aos-linux-seccomp`) | lib | narrow `unsafe` seccomp/prctl | [host-cache-and-sealing.md](host-cache-and-sealing.md) |
| L8 | `terrane-host-model` | lib | `#![forbid(unsafe_code)]` | [host-cache-and-sealing.md](host-cache-and-sealing.md) |
| L8 | `terrane-host-ipc` | lib | `#![forbid(unsafe_code)]` (uses `rustix` + narrow `SO_PEERCRED` wrapper) | [host-cache-and-sealing.md](host-cache-and-sealing.md) |
| L8 | `terrane-seal` | lib + bin `terrane-seal` | narrow `unsafe` signal handler | [host-cache-and-sealing.md](host-cache-and-sealing.md) |
| L8 | `terrane-cached` | lib + bin `terrane-cached` | `#![forbid(unsafe_code)]` | [host-cache-and-sealing.md](host-cache-and-sealing.md) |
| L8 | `terrane-mount` | lib | narrow `unsafe` mount/loop/xattr syscalls | [mounts-and-fuse.md](mounts-and-fuse.md) |
| L8 | `terrane-fuse` | lib + bin `terrane-fuse` | narrow `unsafe` FUSE/passthrough/signal syscalls | [mounts-and-fuse.md](mounts-and-fuse.md) |
| L9 | `terrane-nar` | lib | `#![forbid(unsafe_code)]` | [protocol-surfaces.md](protocol-surfaces.md) |
| L9 | `terrane-cache-core` | lib | `#![forbid(unsafe_code)]` | [protocol-surfaces.md](protocol-surfaces.md) |
| L9 | `terrane-surfaces` | lib | `#![forbid(unsafe_code)]` | [protocol-surfaces.md](protocol-surfaces.md) |
| L10 | `terrane-config` | lib | `#![forbid(unsafe_code)]` | [cli-procedures-and-jobs.md](cli-procedures-and-jobs.md) |
| L10 | `terrane-procedure` | lib | `#![forbid(unsafe_code)]` | [cli-procedures-and-jobs.md](cli-procedures-and-jobs.md) |
| L10 | `terrane-checkout` | lib | `#![forbid(unsafe_code)]` | [cli-procedures-and-jobs.md](cli-procedures-and-jobs.md) |
| L10 | `terrane-jobs` | lib + bin `terrane-job` | `#![forbid(unsafe_code)]` | [cli-procedures-and-jobs.md](cli-procedures-and-jobs.md) |
| L10 | `terraned` | lib + bin `terraned` | `#![forbid(unsafe_code)]` | [wire-and-edge.md](wire-and-edge.md), [protocol-surfaces.md](protocol-surfaces.md) |
| L10 | `terrane-cli` | lib + bin `terrane` | `#![forbid(unsafe_code)]` | [cli-procedures-and-jobs.md](cli-procedures-and-jobs.md) |
| test | `terrane-conformance` | lib + 10 integration tests | `#![forbid(unsafe_code)]` | [testing-and-gates.md](testing-and-gates.md) |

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
terrane-seal         -> terrane-core, terrane-host-ipc, terrane-host-model,
                        aos-linux-fsverity, aos-linux-seccomp
terrane-catalog      -> terrane-authz, terrane-cbor, terrane-core, terrane-format,
                        terrane-trust
terrane-config       -> terrane-catalog, terrane-core, terrane-format
terrane-procedure    -> terrane-catalog, terrane-config, terrane-core, terrane-format
terrane-surfaces     -> terrane-authz, terrane-cache-core, terrane-catalog,
                        terrane-cbor, terrane-core, terrane-format, terrane-nar
terrane-wire         -> terrane-authz, terrane-catalog, terrane-cbor, terrane-core,
                        terrane-format, terrane-pack, terrane-trust
terrane-edge         -> terrane-authz, terrane-catalog, terrane-core, terrane-format,
                        terrane-pack, terrane-wire
terrane-store        -> terrane-authz, terrane-catalog, terrane-core, terrane-format,
                        terrane-pack, terrane-wire
terrane-tiers        -> terrane-core, terrane-store
terrane-fuse         -> terrane-core, terrane-host-ipc, terrane-host-model,
                        terrane-index, terrane-mount, terrane-wire, aos-linux-fsverity
terrane-cached       -> terrane-cbor, terrane-core, terrane-format, terrane-host-ipc,
                        terrane-host-model, terrane-store, terrane-tiers,
                        aos-linux-fsverity, aos-linux-project-quota, aos-linux-seccomp
terrane-compact      -> terrane-authz, terrane-catalog, terrane-config, terrane-core,
                        terrane-format, terrane-pack, terrane-store,
                        aos-linux-seccomp (Linux)
terrane-gc           -> terrane-authz, terrane-catalog, terrane-config, terrane-core,
                        terrane-format, terrane-pack, terrane-store, terrane-surfaces
terrane-jobs         -> terrane-authz, terrane-catalog, terrane-cbor, terrane-config,
                        terrane-core, terrane-format, terrane-pack, terrane-store
terraned             -> terrane-authz, terrane-catalog, terrane-config, terrane-core,
                        terrane-edge, terrane-format, terrane-pack, terrane-store,
                        terrane-surfaces, terrane-wire
terrane-cli          -> terrane-authz, terrane-catalog, terrane-cbor, terrane-checkout,
                        terrane-compact, terrane-config, terrane-core, terrane-format,
                        terrane-fuse, terrane-gc, terrane-index, terrane-jobs,
                        terrane-mount, terrane-pack, terrane-procedure, terrane-store,
                        terrane-wire
```

`terrane-conformance` depends on the 24 library crates tested by the formal
vector suites (excluding the binary-only/runtime wrappers `terrane-edge`,
`terraned`, `terrane-compact`, `terrane-cached`, and `terrane-seal`).

## Architectural boundary rules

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
  All codecs, state machines, authz, catalog, checkout, gateway, compactor, and
  GC crates are safe Rust.
