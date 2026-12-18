# Terrane engineering

Terrane is AOS's content-addressed object store with branchable filesystem
trees and a unified L0 write-ahead log (WAL) / L1 Prolly labeled-multimap
catalog. All state lives in an object store — an S3/R2/GCS bucket or a local
POSIX directory — with no external database beside it. Every filesystem tree is
a history-independent Prolly Merkle tree, every mutable namespace (`refs`,
`jobs`, `nix`, `reapi-ac`, `reapi-cas`, `oci`, `actions`, `access`) is written
as signed sequential L0 WAL segments and compacted into L1 Prolly multimap
shards with provenance-aware routing, quorum endorsements, and fail-closed
recalls.

The Lean 4 formal model under [`formal/terrane/Terrane.lean`](../../../formal/terrane/Terrane.lean)
(91 modules, 2,670 theorems, 38 pairwise-distinct domain tags, audited against
Lean's standard three axioms) is the single specification. These pages describe
how the Rust implementation under `crates/terrane/` and `crates/linux/`, the
packages under `pkgs/tools/terrane*.nix`, the system module at
[`modules/services/terrane.nix`](../../../modules/services/terrane.nix), and
the qualification checks under `tests/` work and why. Operator and user
documentation lives in [`docs/users/terrane/`](../../users/terrane/README.md);
a single-page executive summary lives in [terrane.md](../terrane.md).

Core implementation invariants across all 32 crates under `crates/terrane/`:

- **Sole public Rust SDK boundary (`terrane-sdk`)**: `crates/terrane/terrane-sdk`
  is the only public Rust library target in `crates/terrane/` (used by
  `aos-sandbox`, `aos-build-broker`, `terrane-cli`, `terrane-jobs`,
  `terrane-tiers`, `terrane-fuse`'s network-less host-cache client, and
  external applications). All internal crates are locked down via Bazel
  package groups (`terrane_internal`, `compactor_only`, `gc_only`) and
  audited by `terrane-conformance:capability_audit`.
- **Zero `.unwrap()` / `.expect()` in production code** and deterministic
  `BTreeMap` / `BTreeSet` iteration everywhere.
- **Strict `#![forbid(unsafe_code)]`** everywhere except narrow kernel-API
  wrappers in `terrane-mount`, `terrane-fuse`, `terrane-seal`, and the three
  Linux syscall crates (`aos-linux-fsverity`, `aos-linux-project-quota`,
  `aos-linux-seccomp`).
- **Nine-program least-privilege split (`Terrane.Programs`)**: eight native
  binaries (`terrane`, `terraned`, `terrane-gc`, `terrane-compact`,
  `terrane-cached`, `terrane-seal`, `terrane-fuse`, `terrane-job`) plus one
  WebAssembly worker (`terrane-edge`), isolated across six dedicated system
  accounts (`UID 420..425`), four store open modes (`ReadOnly`, `CreateOnly`,
  `CreateSwap`, `ReadWrite`), and four `TSYNC` seccomp-bpf allowlists.
- **100% formal conformance completeness**: `terrane-conformance` replays all
  **876** checked-in vector pairs (**875** model vectors across **65**
  `modelCommands` plus `programs/table` across **66** directories) and fails
  closed if any command or vector pair is missing, unpaired, or untested.

## Layers

```text
  L10 SDK, config,           terrane-sdk (sole public Rust library),
      procedures, jobs       terrane-config, terrane-procedure, terrane-checkout,
      & daemons              terrane-jobs (terrane-job), terraned (terraned),
                             terrane-cli (terrane), terrane-conformance,
                             terrane-bench
  L9  protocol surfaces      terrane-nar, terrane-cache-core, terrane-surfaces
  L8  host cache, sealing    terrane-host-model, terrane-host-ipc,
      & mounts               terrane-seal (terrane-seal),
                             terrane-cached (terrane-cached),
                             terrane-mount, terrane-fuse (terrane-fuse)
  L7  Linux kernel wrappers  aos-linux-fsverity, aos-linux-project-quota,
                             aos-linux-seccomp
  L6  storage, tiers,        terrane-store, terrane-tiers,
      compaction & GC        terrane-compact (terrane-compact),
                             terrane-gc (terrane-gc)
  L5  wire & edge reader     terrane-wire, terrane-edge (WASM worker)
  L4  authz, trust & catalog terrane-authz, terrane-trust, terrane-catalog
  L3  binary & key formats   terrane-format, terrane-pack, terrane-index
  L2  content, Prolly & refs terrane-core (chunker, content, tree, prolly,
                             algebra, history, refs)
  L1  primitives & CBOR      terrane-cbor, terrane-core (base, ident, blake3,
                             sha256)
```

Dependencies flow strictly downward without cycles; see
[crate structure](crate-structure.md) for the exact production `[dependencies]`
table, WASM-clean closure, and unsafe fence.

## Reading order

For a first pass through the implementation, read these five pages in order:

1. [Architecture](architecture.md) for the nine programs, privilege split,
   data flows, and store open modes.
2. [Glossary](glossary.md) for exact terminology; keep it open while reading
   the rest.
3. [Data model and formats](data-model-and-formats.md) for canonical CBOR,
   domain-separated IDs, FastCDC, Prolly trees, packs, indexes, and bucket keys.
4. [Catalog compaction and GC](catalog-compaction-and-gc.md) for L0 WAL,
   L1 Prolly multimap, Hotcache, `terrane-compact`, and two-mark `terrane-gc`.
5. [Testing and gates](testing-and-gates.md) for the formal audit, 876-vector
   conformance gate, `capability_audit`, 62-target Bazel suite, and live KVM VM
   qualification checks.

After that, go straight to the page for the subsystem you are modifying;
[crate structure](crate-structure.md) maps every crate to its page.

## Pages

Foundations:

- [Architecture](architecture.md): 10-layer system overview, nine-program
  privilege split, public `terrane-sdk` boundary, UID/GID map, and end-to-end
  read/write/compaction/GC flows.
- [Glossary](glossary.md): canonical definitions for Terrane concepts, keys,
  labels, and failure classes.
- [Crate structure](crate-structure.md): all 32 `crates/terrane/*` crates and
  3 `crates/linux/aos-linux-*` crates, Bazel visibility lockdown, `terrane-sdk`
  targets, dependency graph, WASM closure, and unsafe fence.

Storage, catalog, and security:

- [Data model and formats](data-model-and-formats.md): strict 5-type CBOR,
  38 domain tags, FastCDC gear-hash chunking, Prolly trees, CRDT refs,
  `TRNPACK`/`TRNPKIDX`/`TRNINDEX`, and object-store key layouts.
- [Catalog compaction and GC](catalog-compaction-and-gc.md): conditional-write
  startup probes (`probe_create_only`, `probe_create_swap`, `probe_store`),
  `terrane-tiers`, L0 WAL validation, L1 Prolly multimap, Hotcache, `pack-dir`,
  6-step `terrane-compact`, and lease-fenced two-mark `terrane-gc`.
- [Authz and provenance](authz-and-provenance.md): attenuated Ed25519
  capability tokens, `Terrane-Proof` and `Terrane-Selector`, replay cache,
  disclosure domains, endorsements, quorums, recalls, and anti-laundering
  cross-domain promotion.
- [Wire protocol and edge worker](wire-and-edge.md): raw-URI 15-route HTTP
  protocol, 14 closed wire outcomes, `terraned` HTTP/2 gateway (`/healthz`,
  `/metrics`, `refresh_from_store`, `ns = "access"` touches), and zero-trust
  WASM `terrane-edge`.

Host cache, mounts, and protocol surfaces:

- [Host cache and sealing](host-cache-and-sealing.md): ext4 project quotas
  (`aos-linux-project-quota`), `terrane-cached --setup-root`, fs-verity sealing
  (`aos-linux-fsverity`), `SCM_RIGHTS` + `SO_PEERCRED` IPC, S3-FIFO eviction,
  durable `boot_id`-anchored leases, crash recovery, and `TSYNC` seccomp-bpf
  profiles (`aos-linux-seccomp`).
- [Mounts and FUSE](mounts-and-fuse.md): pure-Rust FUSE 7.40 passthrough
  (`terrane-fuse`), backing-fd refcounting, `Timeout::Unlimited`, `--mode
  following` `MOVE_MOUNT_BENEATH` swaps, composefs 11-field dumps with EROFS +
  overlayfs `verity=require`, and writable overlayfs upperdir commit.
- [Protocol surfaces](protocol-surfaces.md): unified WAL + L1 multimap Nix
  binary cache, REAPI v2 CAS/AC, OCI Distribution v1.1 registry, and GitHub
  Actions Cache v2 — endpoints, `ContentRef` pinning, recall barriers, and
  compaction retention strata.

Control plane, packaging, and qualification:

- [CLI procedures and jobs](cli-procedures-and-jobs.md): strict config parser,
  17-effect procedure planner, descriptor-relative `openat` checkout/ingest,
  29-command CLI, and WAL-backed sharded `terrane-job` runner.
- [Packaging](packaging.md): `//crates/terrane:package`, `pkgs.terrane`,
  `pkgs.terrane-edge-dist`, `modules/services/terrane.nix` unit topology and
  systemd hardening, and smoke probes.
- [Testing and gates](testing-and-gates.md): Lean 4 `TerraneAudit`, 876-vector
  `completeness_gate`, `capability_audit`, deterministic `terrane-sdk` test
  doubles, 62-target Bazel suite, kernel-config assertions, and the 10 KVM VM
  qualification suites plus sandbox integration.
