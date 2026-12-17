# Testing and qualification gates

Terrane pairs a machine-checked Lean 4 formal specification with a fail-closed
876-vector Rust conformance gate, daemon-level conformance replay, an automated
capability-isolation audit, `TrackingAllocator` benchmark regression gates, a
56-target Bazel unit and integration suite, kernel configuration assertions,
and 10 live KVM VM qualification suites.

## Qualification gates

All Terrane qualification checks are wired into `default.nix` (`checks.*`) and
run hermetically from source without host tools or network access:

| Gate (`nix-build -A ...`) | Flake check (`checks.x86_64-linux.*`) | Scope & pass criterion |
| --- | --- | --- |
| `checks.formal.terrane` | `formal-terrane` | Offline `lake build` (`-DwarningAsError=true`, `autoImplicit=false`, zero `sorry`) across all **91** `formal/terrane/Terrane/*.lean` modules (**38** domain tags), `TerraneAudit` axiom audit (only `propext`, `Classical.choice`, `Quot.sound`), and full `terrane-model` replay of all **876** vector pairs (`jq -S` exact match + zero orphans + exact `programs/table` module/command match). |
| `checks.build.bazel.terrane-tests` | `build-bazel-terrane-tests` | Runs all **56** Bazel test targets: all 3 `crates/linux/aos-linux-*` suites (including live kernel `TSYNC` seccomp tests), all 40 unit, integration, and benchmark regression targets across the 31 `crates/terrane/*` crates (`cli_e2e_test`, `unix_ipc`, `s3_live`, `gateway_http_test`, daemon `*_bin_test`, `terrane-bench:regression_gates`), and all 13 `terrane-conformance` targets (`completeness_gate`, `daemon_conformance`, `capability_audit`, plus 9 vector suites and unit tests). |
| `checks.build.bazel.terrane` | `build-bazel-terrane` | Runs `terrane-tests`, builds `//crates/terrane:package` (`-c opt`), and executes binary `--help` + exit-2 CLI probes. |
| `checks.build.kernel-config` | `build-kernel-config` | Verifies `CONFIG_FS_VERITY=y` and `CONFIG_FUSE_PASSTHROUGH=y` in `${pkgs.linux}/boot/config-*` (`tests/build/kernel-config.nix`). |
| `checks.vm.terrane-kernel-primitives` | *(via `nix-build -A`)* | Firecracker KVM VM (`tests/vm/terrane-kernel-primitives.nix`): ext4 `-O verity,project,quota` + `-o prjquota`, `terrane-cached --setup-root` & `EDQUOT`/`ENOSPC` as UID `422`, `terrane-seal` + `terrane-cached` under `TSYNC` seccomp (`Seccomp: 2`), `terrane-cached` eviction past `> 512` items with `> 256` pinned, `terrane-fuse --passthrough` (`--mode following` + `SIGHUP` `MOVE_MOUNT_BENEATH` + lease renewal past `2 * --lease-ttl`), `terrane-seal` `> 8` idle connections + `SyncRecoverPage`, `> 256 MiB` (`260 MiB`) streaming commit/checkout with bounded RSS, and `mkcomposefs` + EROFS + overlayfs `verity=require`. |
| `checks.vm.terrane-end-to-end-services` | *(via `nix-build -A`)* | Firecracker KVM VM (`tests/vm/terrane-end-to-end-services.nix`): live TLS HTTP/2 (`h2`) `terraned` verifying gRPC `grpc-status: 0` strictly in trailing `HEADERS`, round-trip write/read/restart across Nix (zstd `.narinfo` + `.nar.zst`), REAPI v2 (`output_symlinks` + `> 4 MiB` `ByteStream`), OCI v1.1 (`Content-Range` + `416` + `Range 206`), and Actions v2 (Twirp + unauth SAS + `206`), `> 64 MiB` cumulative packs + `130 MiB` object across restart, `terrane-compact` + `endorse`/`promote`/`recall` anti-laundering, `terrane-job` checkpoint resume + fold, `quotaBytes`/`idle_ttl` pack reclamation in `terrane-gc`, and live `pkgs.terrane-edge-dist` WASM execution in `pkgs.nodejs`. |
| `checks.vm.terrane-systemd-stack` | *(via `nix-build -A`)* | Full AOS systemd server VM (`tests/vm/terrane-systemd-stack.nix`): boots `modules/services/terrane.nix` with per-role `0400` `EnvironmentFile`, `ReadOnlyPaths`, and `InaccessiblePaths` isolation, `Type=notify` + `MemoryMax` cgroups across all Terrane units, UIDs `420..425`, `Seccomp: 2` on `terrane-seal`/`terrane-cached`/`terrane-compact`/`terrane-fuse`, `--require-verity` on `terrane-fuse.service`, multi-domain `[[caches]]` + `terrane-compact --all-domains`, `BindsTo=`/`PartOf=` coupling, and clean shutdown. |
| `checks.vm.sandbox-terrane` | *(via `nix-build -A`)* | Full AOS systemd VM (`tests/vm/sandbox-terrane.nix`): Terrane base roots, distinct `private/a.b` vs `private/a-b` socket isolation & disclosure-lattice refusal, lazy FUSE attachments with zero leaked leases after teardown, UID/GID parity, setuid/setgid stripping on snapshot/restore, and `terrane-gc --issuer-key`. |
| `checks.vm.sandbox-reapi-terrane` | *(via `nix-build -A`)* | Full AOS systemd VM (`tests/vm/sandbox-reapi-terrane.nix`): live HTTP/2 gRPC REAPI v2 execution over Unix sockets, trailing `HEADERS` `grpc-status`, `ActionResult` `output_symlinks` & `execution_metadata`, `> 4 MiB` `ByteStream/Write` + `<= 2 MiB` chunked `ByteStream/Read`, HPACK `> 4096` rejection, `SO_PEERCRED` refusal, and cross-tenant `private/*` isolation. |
| `checks.vm.terrane-ci-scale` | *(via `nix-build -A`)* | Full AOS systemd VM (`tests/vm/terrane-ci-scale.nix`): runs `terraned`, `terrane-compact`, and `terrane-gc` under strict `MemoryMax=256M` cgroups on a 2 GiB ext4 volume, pushes `> 256 MiB` cumulative packs (`280 MiB`) plus a single `> 200 MiB` (`210 MiB`) incompressible artifact, restarts `terraned`, runs refresh + compaction + GC, and verifies 100% SHA-256 read integrity, zero OOM kills, and bounded `VmHWM` / `memory.peak`. |
| `checks.vm.terrane-stock-clients` | *(via `nix-build -A`)* | Firecracker KVM VM (`tests/vm/terrane-stock-clients.nix`): stock AOS-built `bazel` (`pkgs.bazel`) building a `> 10 MiB` (`12 MiB`) CAS blob + output symlink against `terraned` REAPI v2 (Unix socket + TCP/TLS Bearer) with verified `remote cache hit`; stock AOS-built `nix` (`pkgs.nix`) copying a `> 150 MiB` (`160 MiB`) closure via `--loopback-nix-listener` with zstd `.narinfo`/`.nar.zst` and `nix store verify`; full OCI Distribution v1.1 (`Content-Range`, `Range`, `MountBlob`, `tags/list` `Link`, `referrers?artifactType=`) and GitHub Actions Cache v2 (Twirp + unauth SAS + `Range`). |
| `checks.vm.terrane-retention-gc-chaos` | *(via `nix-build -A`)* | Firecracker KVM VM (`tests/vm/terrane-retention-gc-chaos.nix`): verifies payload-byte `quotaBytes` + `idle_ttl` eviction + online sparse-pack repacking shrinks store bytes on disk, `reapi-ac -> reapi-cas` & `nix` `References:` closure protection, plus all 5 chaos scenarios (pinned `seq = 1` tail-only manifest aging, orphaned snapshot-less `seq = 1` recovery + GC cleanup, corrupt WAL isolation + quarantine, S3 conditional-PUT post-commit 503 disambiguation with strictly 1 PUT attempt, and concurrent `terrane-gc` + `terrane-compact` with zero data loss). |
| `checks.vm.terrane-ha-resilience` | *(via `nix-build -A`)* | Firecracker KVM VM (`tests/vm/terrane-ha-resilience.nix`): holds `1,200` concurrent idle keep-alive + slowloris sockets without wedging healthy traffic (plus slowloris timeout reaping), drives `> 500 req/s` authenticated Ed25519 `Terrane-Proof` traffic through `ShardedReplayCache` while slow uploads are in flight, verifies 2 `terraned` replicas behind a strict round-robin proxy (cross-replica OCI staging + refresh convergence), and asserts `< 20 KiB` 600-level nested `.nar.zst` returns HTTP 4xx with zero crash. |
| `checks.vm.terrane-host-cache-soak` | *(via `nix-build -A`)* | Firecracker KVM VM (`tests/vm/terrane-host-cache-soak.nix`): evicts `> 5,000` items (`5,200` unpinned + `300` pinned) in `terrane-cached` under tight `12 MiB` ext4 `prjquota` (proving `O(1)` S3-FIFO + incremental lease journal + zero livelock), runs `terrane-fuse --passthrough` past `2 * --lease-ttl` verifying automatic lease renewal, and pushes brand-new packs to `terraned` after `terrane-cached` boots verifying dynamic pack discovery without restarting `terrane-cached`. |

Running gates locally inside `nix develop`:

```sh
nix-build -A checks.formal.terrane --no-out-link
nix-build -A checks.build.bazel.terrane-tests --no-out-link
nix-build -A checks.build.bazel.terrane --no-out-link
nix-build -A checks.build.kernel-config --no-out-link

# KVM-backed live VM suites (requires Linux host with /dev/kvm):
nix-build -A checks.vm.terrane-kernel-primitives --no-out-link
nix-build -A checks.vm.terrane-end-to-end-services --no-out-link
nix-build -A checks.vm.terrane-systemd-stack --no-out-link
nix-build -A checks.vm.sandbox-terrane --no-out-link
nix-build -A checks.vm.sandbox-reapi-terrane --no-out-link
nix-build -A checks.vm.terrane-ci-scale --no-out-link
nix-build -A checks.vm.terrane-stock-clients --no-out-link
nix-build -A checks.vm.terrane-retention-gc-chaos --no-out-link
nix-build -A checks.vm.terrane-ha-resilience --no-out-link
nix-build -A checks.vm.terrane-host-cache-soak --no-out-link
```

## Formal specification and axiom audit (`formal/terrane/`)

`formal/terrane/lakefile.toml` builds `Terrane`, `TerraneAudit`, and
`terrane-model` offline with `autoImplicit = false` and `warningAsError = true`:

- **`TerraneAudit` (`formal/terrane/TerraneAudit.lean`)**: `#audit_terrane_axioms`
  inspects every declaration prefixed `Terrane`, failing the build if zero
  declarations are found or if any theorem depends on an axiom outside
  `{propext, Classical.choice, Quot.sound}`.
- **Domain tag proofs (`formal/terrane/Terrane.lean`)**:
  `all_domain_tags_pairwise_distinct` and `all_domain_tags_no_zero` over all
  38 `"terrane-*-v1"` tags.
- **Program capability proofs (`formal/terrane/Terrane/Programs.lean`)**:
  18 theorems including `sealer_isolated`, `fuse_isolated`,
  `gateway_holds_no_client_key`, `one_sealed_writer`, `one_cache_writer`,
  `one_collector`, `daemon_users_distinct`, `compactor_never_deletes`, and
  `one_compactor_signing_keys`.
- **Platform hypotheses**: kernel properties (`FS_IOC_ENABLE_VERITY`,
  `prjquota`, `FUSE_PASSTHROUGH`, `MOVE_MOUNT_BENEATH`, `TSYNC` seccomp) are
  explicit Lean hypotheses discharged empirically by
  `checks.vm.terrane-kernel-primitives`, `checks.vm.terrane-systemd-stack`,
  and `checks.vm.terrane-host-cache-soak`.

## 876-vector Rust conformance, daemon replay, and capability audit (`terrane-conformance`)

`crates/terrane/terrane-conformance` wires **13** Bazel `rust_test` targets
against `//formal/terrane:all_vectors`:

| Test target | Suites covered | Count |
| --- | --- | --- |
| `pr3_vectors` | `blake3`, `sha256`, `cbor`, `ident`, `gear`, `chunk`, `content`, `shape`, `diff`, `merge`, `mergebase`, `blame`, `refs` | 13 |
| `pr4_vectors` | `manifest`, `node`, `treeid`, `commit`, `keys`, `records`, `pack`, `packindex` | 8 |
| `pr5_vectors` | `pattern`, `authorize`, `token`, `domains`, `trust`, `trustview`, `route`, `status`, `gateway`, `edge` | 10 |
| `pr6_vectors` | `store`, `tiers`, `publish`, `collect` | 4 |
| `pr7_vectors` | `seal`, `cache`, `evict`, `reclaim`, `recover` | 5 |
| `pr8_vectors` | `index`, `view`, `composefs`, `overlay`, `mount`, `realize`, `fuse` | 7 |
| `pr9_vectors` | `nar`, `nixbase32`, `storepath`, `narinfo`, `nixcache`, `reapi`, `oci`, `actions`, `retention` | 9 |
| `pr10_vectors` | `cli`, `config`, `procedure`, `checkout`, `shards` | 5 |
| `catalog_vectors` | `wal`, `multimap`, `provenance`, `catalog` | 4 |
| `completeness_gate` | Asserts exact 65/65 `modelCommands` coverage (0 duplicates, 0 missing, 0 unknown), every program's `.vectors` subset, 66 vector directories, and exact pairing of all **876** `*.input.json` / `*.expected.json` files (**875** model vectors + `programs/table`). | Gate |
| `daemon_conformance` | Replays formal vectors directly through live daemon types (`TerranedService`, `Compactor`, `Collector` over `MemoryBucket` and `FsStore`, `EdgeRuntime`, `IndexedQueues`, and `HostCacheDaemon`). | Daemon |
| `capability_audit` | Audits `formal/terrane/Terrane/Programs.lean` against `modules/services/terrane.nix` and `terrane-cli` with fail-closed negative-control self-tests proving least-privilege isolation cannot drift. | Audit |
| `terrane_conformance_test` | Harness and fixture loader unit tests. | Unit |

Any new formal model command or vector pair added under `formal/terrane/`
causes `completeness_gate` to fail closed until replayed by a Rust test suite.

## Benchmark regression gates (`terrane-bench`)

`crates/terrane/terrane-bench` (`terrane_bench_test` and `regression_gates`,
wired into `checks.build.bazel.terrane-tests`) enforces fail-closed latency and
heap-allocation regression budgets via `TrackingAllocator` across:

- All four protocol surfaces (Nix NAR/narinfo, REAPI v2 CAS/AC, OCI v1.1, and
  GitHub Actions Cache v2)
- `terrane-edge` `/presign` and `_latest` miss paths
- Authz token verification and `ShardedReplayCache` concurrent throughput
- 16,000-key host cache `O(1)` S3-FIFO eviction and incremental lease journal
- 50,000-entry compaction retention (`ProtectionIndex`) and `pack-dir` scaling
- 1,000-manifest two-mark catalog GC

## Package smoke probes and documentation checks

- `pkgs/tools/terrane.nix` and `pkgs/tools/terrane-edge-dist.nix` define
  `smokeTest` (`lib.qualification.commandProbe`) for release qualification.
- Documentation links, anchors, and backticked repository paths are checked by
  `python3 tests/docs/_check-links-and-paths.py .`, and retired design-record
  prohibitions are enforced by `checks.eval-suites.design-record-references`.
