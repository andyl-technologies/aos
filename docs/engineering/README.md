# AOS engineering

This section explains how AOS is built: implementation details, design
rationale, architecture, and the internal contracts between components. It is
for people changing the source tree. Running AOS is covered in the
[user documentation](../users/README.md), and managing installation media,
releases, and forks is covered in the [maintainer documentation](../maintainers/README.md).

Pages are organized by component or feature. Each page describes the code as it
is; when the code changes, the page changes with it. A design decision is
recorded in the page for the component it affects, in the same change that
makes it. The [code style guide](code-style.md#documentation) gives the rules.

## Start here

1. Read [`AGENTS.md`](../../AGENTS.md) for the build rules every change must
   follow, then [code style](code-style.md).
2. Read [build system](build/README.md) and
   [development builds](build/development-builds.md) to build and test a
   change.
3. Read [Rust workspace](rust-workspace.md) to find the crate that owns a
   piece of Rust code.
4. Go to the section below for the component you are changing. Each directory
   has a `README.md` that maps its pages and names the code it describes.

## Repository map

| Path | Contents | Described in |
| --- | --- | --- |
| `stdenv/` | Source bootstrap, GCC toolchain tiers, and the standard build environment | [Build system](build/README.md) |
| `lib/` | The Nix library: module evaluation, effects, `mkDerivation`, image and test builders, and the downstream API | [Build system](build/README.md), [runtime abilities](abilities/README.md) |
| `pkgs/` | Package expressions, with `_`-prefixed directories for the modules and helpers a package owns | [Code style](code-style.md#nix) |
| `modules/` | Auto-discovered system modules, organized by feature | [Code style](code-style.md#nix) |
| `systems/` | System variants that compose modules, and test fixtures | [Boot chain](boot/README.md) |
| `crates/` | The Rust workspace: the `aos`, `apm`, and `apr` CLIs, Hub, Crucible, Terrane, and their libraries | [Rust workspace](rust-workspace.md) |
| `api/proto/` | Protocol sources for the build and Hub APIs | [Rust workspace](rust-workspace.md#portable-data-and-native-effects) |
| `qualification/` | The Nix-evaluated release qualification contract | [Release model](release-publishing/release-model.md) |
| `tests/` | Check derivations; `tests/fleet/` holds the multi-VM tests | [Image-boot testing](boot/image-boot-testing.md) |
| `templates/` | The downstream flake template | [Downstream quickstart](downstream/quickstart.md) |
| `tools/` | Development scripts, including `aos-dev` | [Development builds](build/development-builds.md) |
| `default.nix`, `flake.nix` | The package set, systems, and the `checks` tree; the flake exports them | [Downstream flake API](downstream/flake-api.md) |

## Repository-wide

- [Code style](code-style.md) covers Rust APIs and implementation, Dendritic Nix
  modules, package expressions, comments, tests, embedded shell, and
  documentation.
- [Rust workspace](rust-workspace.md) covers crate naming, ownership, directory
  groups, dependency direction, and the inventory of workspace packages.

## Build system

- [Build system](build/README.md) indexes the source bootstrap, GCC toolchain
  ladder, stdenv, language builders, Rust builds, first-party Bazel workspace,
  development builds, package builder notes, and build concurrency.

## Downstream builds

- [Downstream builds](downstream/README.md) indexes the quickstart, the
  versioned downstream flake API contract, and downstream binary-cache setup.

## Boot and trust

- [Boot chain](boot/README.md) indexes Secure Boot, measured boot and `/var`
  sealing, recovery UKIs, the unattended USB installer, and UEFI image-boot
  testing.

## Host configuration

- [Host configuration](host-configuration.md) covers the image and host
  boundary, metadata acquisition and authorization, storage commit, pure
  on-host evaluation, and journaled configuration generations.

## Packages and runtime abilities

- [Runtime abilities](abilities/README.md) indexes the package module model,
  evaluation descriptors, deferred execution, handlers, and generations.
- [Packages](packages/README.md) indexes package service confinement, PCR 15
  attestation, and generated package reference documentation.
- [Package maintenance](package-maintenance/README.md) indexes `aos maintain`,
  the `mkUpstream` update contract, and deterministic update/vulnerability
  assessment.

## Local sandboxes

- [Local sandboxes](sandbox/README.md) indexes the single-host sandbox design,
  its components, and the store mount model.
- [Formal model](sandbox/formal-model.md) covers the Lean specification, its
  theorems and platform assumptions, and the conformance vectors.
- [Terrane integration](sandbox/terrane-integration.md) covers native Terrane
  tree attachments, NAR-sanitized sandbox publication, atomic live refresh, and
  workspace seeding.
- [Build broker and nesting](sandbox/build-broker.md) covers hierarchical
  nested sandboxes, ephemeral direct-PID-1 build workers, per-domain Terrane
  caches, REAPI v2 Unix sidecars, and the zero-`nix-daemon` build broker.

## Terrane

- [Terrane engineering](terrane/README.md) indexes the full implementation
  suite: 10-layer architecture, glossary, 30-crate structure, binary and key
  formats, unified WAL/L1 catalog compaction and two-mark GC, capability tokens
  and provenance, 15-route wire protocol and WASM edge worker, fs-verity host
  caching, FUSE 7.40 and composefs/overlayfs mounts, Nix/REAPI/OCI/Actions
  protocol surfaces, CLI procedures and sharded jobs, packaging, and
  qualification gates.
- [Terrane content-addressed tree store](terrane.md) is the single-page
  executive overview summarizing all ten layers and qualification checks.
- [`formal/terrane/Terrane.lean`](../../formal/terrane/Terrane.lean) is the
  Lean 4 specification of Terrane's formats, state machines, and security
  theorems (91 modules, 2,670 theorems, 862 conformance vectors).

## OCI containers

- [OCI containers](oci-containers/README.md) indexes container image builds,
  closure layers, runtime initialization, distribution, publication, and GC.

## Package registry

- [Package registry](registry/README.md) indexes the signed sha256 git registry
  architecture, repository and HTTP layouts, signing and trust, store
  realisation graphs, channels, packs and deltas, Nix binary-cache outputs,
  `apr` publishing, release stages, web surface, and implementation crates.

## AOS Hub

- [AOS Hub](hub/README.md) indexes the multi-tenant registry and binary-cache
  host: surface topology, domain model, delivery, tenancy and auth, retention
  and GC, OCI GC, configuration changes, control plane, and runtimes.
- [Formal model](hub/formal-model.md) covers the Lean 4 specification of the Hub
  as a distributed system, its [platform assumptions](hub/formal-model-assumptions.md),
  headline theorem summary, Rust-replayed conformance vectors, and known limits.
- [Hybrid runtime topology](hub/hybrid/README.md) covers the Native +
  Cloudflare Workers hybrid mode, the [storage work protocol](hub/hybrid/storage-work-protocol.md),
  and [state, deployment, and operations](hub/hybrid/deployment-and-state.md).

## Release publishing

- [Canonical release publishing](release-publishing/README.md) indexes the
  release model, pipeline from planning through qualification and publication,
  and security/key boundaries.

## Crucible

- [Crucible engineering](crucible/README.md) indexes the deterministic multi-VM
  simulation harness: foundations, Lean 4 formal model and oracle protocol,
  QEMU integration, bounded host RAM paging, the CNP/1 node contract, boundary
  protocols, event/assertion semantics, session control plane, exploration and
  time-travel debugging, and determinism gates.
- [Campaigns](crucible/campaigns/README.md) indexes persistent, adaptive
  exploration of one scenario lineage, choice protocol, hot fork, Run Arena and
  journals, storage, observability, and performance baselines.
- [Signal-driven fault model](crucible/fault-model/README.md) indexes signal
  programs, bindings, fault taxonomy, network/storage/QEMU adapters, replay,
  and resource limits.

## Legal

The [license map](../legal/licensing.md) is the normative policy for file
licenses and the Crucible/QEMU process boundary.
