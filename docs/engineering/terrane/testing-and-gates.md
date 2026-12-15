# Testing and qualification gates

Terrane pairs a machine-checked Lean 4 formal specification with a fail-closed
862-vector Rust conformance gate, a 52-target Bazel unit and integration suite,
kernel configuration assertions, and live KVM VM qualification suites.

## Qualification gates

All Terrane qualification checks are wired into `default.nix` (`checks.*`) and
run hermetically from source without host tools or network access:

| Gate (`nix-build -A ...`) | Flake check (`checks.x86_64-linux.*`) | Scope & pass criterion |
| --- | --- | --- |
| `checks.formal.terrane` | `formal-terrane` | Offline `lake build` (`-DwarningAsError=true`, `autoImplicit=false`, zero `sorry`) across all **91** `formal/terrane/Terrane/*.lean` modules (**2,670** theorems, **38** domain tags), `TerraneAudit` axiom audit (only `propext`, `Classical.choice`, `Quot.sound`), and full `terrane-model` replay of all **862** vector pairs (`jq -S` exact match + zero orphans + exact `programs/table` module/command match). |
| `checks.build.bazel.terrane-tests` | `build-bazel-terrane-tests` | Runs all **52** Bazel test targets: all 3 `crates/linux/aos-linux-*` suites (including live kernel `terrane_compact_profile` `TSYNC` tests), all 38 unit/integration tests across the 30 `crates/terrane/*` crates (`cli_e2e_test`, `unix_ipc`, `s3_live`, `gateway_http_test`, daemon `*_bin_test`), and all 11 `terrane-conformance` targets. |
| `checks.build.bazel.terrane` | `build-bazel-terrane` | Runs `terrane-tests`, builds `//crates/terrane:package` (`-c opt`), and executes the binary `--help` + exit-2 CLI probes. |
| `checks.build.kernel-config` | `build-kernel-config` | Verifies `CONFIG_FS_VERITY=y` and `CONFIG_FUSE_PASSTHROUGH=y` in `${pkgs.linux}/boot/config-*` (`tests/build/kernel-config.nix`). |
| `checks.vm.terrane-kernel-primitives` | *(via `nix-build -A`)* | Firecracker KVM VM (`tests/vm/terrane-kernel-primitives.nix`): live ext4 `-O verity,project,quota` + `-o prjquota`, `terrane-cached --setup-root` & `EDQUOT`/`ENOSPC` enforcement as UID `422`, `terrane-seal` + `terrane-cached` under `TSYNC` seccomp (`Seccomp: 2` on all threads), `terrane-fuse --passthrough` (`--mode following` + `SIGHUP` `MOVE_MOUNT_BENEATH`), `terrane mount --writable` multi-commit advancement, crash recovery, and `mkcomposefs` + EROFS + overlayfs `verity=require`. |
| `checks.vm.terrane-end-to-end-services` | *(via `nix-build -A`)* | Firecracker KVM VM (`tests/vm/terrane-end-to-end-services.nix`): live TLS HTTP/2 (`h2`) `terraned` with `[catalog]`, QA quorum rule, and all 4 opt-in surfaces (`nix`, `reapi`, `oci`, `actions`), HTTPS CLI workflow, `terrane-compact --once` takeover + `_manifest`, `endorse` -> `--selector` -> `promote` -> `recall` anti-laundering, `refresh_from_store`, `terrane-job` crash/resume + `--fold`, `terrane-gc --once` orphan tombstoning, and `pkgs.terrane-edge-dist` WASM audit. |
| `checks.vm.terrane-systemd-stack` | *(via `nix-build -A`)* | Full AOS systemd server VM (`tests/vm/terrane-systemd-stack.nix`): boots `modules/services/terrane.nix` with all 8 boot-time units `active`, UIDs `420..425`, `Seccomp: 2` on all threads of `terrane-seal`/`terrane-cached`/`terrane-compact`, mode-`0400` signing key isolation (UID `420` denied), live HTTPS commit -> `terrane-compact.service` L1 compaction -> `endorse`/`recall`, `terrane-fuse.service` (UID `424`), `BindsTo=`/`PartOf=` restart coupling, and clean `systemctl stop` across all 6 daemons. |
| `checks.vm.sandbox-terrane` | *(via `nix-build -A`)* | KVM VM (`tests/vm/sandbox-terrane.nix`): Terrane base roots, lazy FUSE attachments with host-cache lease pinning, and portable `aos.sandbox.terrane-snapshot/v1` publish/restore. |

Running gates locally inside `nix develop`:

```sh
nix-build -A checks.formal.terrane --no-out-link
nix-build -A checks.build.bazel.terrane --no-out-link
nix-build -A checks.build.kernel-config --no-out-link

# KVM-backed live VM suites (requires Linux host with /dev/kvm):
nix-build -A checks.vm.terrane-kernel-primitives --no-out-link
nix-build -A checks.vm.terrane-end-to-end-services --no-out-link
nix-build -A checks.vm.terrane-systemd-stack --no-out-link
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
  `checks.vm.terrane-kernel-primitives` and `checks.vm.terrane-systemd-stack`.

## 862-vector Rust conformance completeness gate (`terrane-conformance`)

`crates/terrane/terrane-conformance` wires **10** Bazel `rust_test` integration
targets against `//formal/terrane:all_vectors`:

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
| `completeness_gate` | Asserts exact 65/65 `modelCommands` coverage (0 duplicates, 0 missing, 0 unknown), every program's `.vectors` subset, 66 vector directories, and exact pairing of all **862** `*.input.json` / `*.expected.json` files (**861** model vectors + `programs/table`). | Gate |

Any new formal model command or vector pair added under `formal/terrane/`
causes `completeness_gate` to fail closed until replayed by a Rust test suite.

## Package smoke probes and documentation checks

- `pkgs/tools/terrane.nix` and `pkgs/tools/terrane-edge-dist.nix` define
  `smokeTest` (`lib.qualification.commandProbe`) for release qualification.
- Documentation links, anchors, and backticked repository paths are checked by
  `python3 tests/docs/_check-links-and-paths.py .`, and retired design-record
  prohibitions are enforced by `checks.eval-suites.design-record-references`.
