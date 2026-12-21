# First-party Bazel workspace

This page describes the hermetic Bazel foundation for first-party Rust and
native C/C++ builds (`MODULE.bazel`, `pkgs/build-support/_bazel/`, and
`tools/bazel/`).

## Division of responsibility

Nix owns the source bootstrap, compiler and library derivations, pinned module
source archives, installation fixup, runtime closures, and qualification.
Bazel owns the configured first-party compilation and test graph inside
network-isolated Nix sandboxes and in direct host development builds.

- `MODULE.bazel`, `third_party/bazel/modules.json`, and
  `pkgs/toolchain/bazel.nix` are the sources of truth for pinned Bazel, rule,
  and module versions. Every Bzlmod module and rule helper input is fetched from
  hashed source archives in `third_party/bazel/modules.json` and
  `third_party/bazel/rule-inputs.json`, stripped of bundled compiled binaries
  by `tools/bazel/metadata/source_only.py`, and overridden locally.
- `pkgs/build-support/_bazel/toolchains.nix` exposes source-built AOS `rustc`,
  `rustdoc`, `clippy-driver`, `rustfmt`, `rust-analyzer`, `rust-lld`, GCC,
  binutils, glibc, Bash, and Python as `@aos_tools` (including the
  `wasm32-unknown-unknown` Rust target selectable via
  `--platforms=//tools/bazel/toolchains:wasm32`), with a realized compiler
  closure manifest (`closure.json`) participating in action inputs.
  `pkgs/build-support/_bazel/cross-toolchains.nix` (`mkAosBazelCrossToolchains`)
  extends `@aos_tools` with cross-compilation Rust and C/C++ toolchains
  (selectable via `--platforms=//tools/bazel/toolchains:linux_aarch64`) while
  keeping host/execution tools (proc-macros and build scripts) on the native
  platform.
- `pkgs/build-support/_bazel/rust-helper.nix` builds the pinned `rules_rust`
  `cargo_toml_variable_extractor` helper once in Nix rather than rebuilding it
  in every empty output base.
- `pkgs/build-support/_bazel/cargo-deps.nix` (`mkAosBazelCargoDeps`) renders
  external Rust crate dependency graphs offline at Nix build time from
  `Cargo.lock`, manifest skeletons, and Nix-vendored Cargo sources
  (`fetchCargoVendor` or `fetchCargoDeps`), using the source-built
  `cargo-bazel` generator: `@aos_crates` for the main native workspace (with
  per-crate SPDX license-domain classification and fail-closed transitive
  promotion so permissive/GPL targets can only link GPL-compatible permissive
  third-party crates), `@aos_wasm_crates` for the wasm-clean feature graph, and
  `@accache_crates` for the standalone `crates/accache` workspace. No generated
  third-party `BUILD` files or per-profile lockfiles are committed to Git, and
  `.rs` implementation edits never invalidate rendered crate repositories.
- `pkgs/build-support/_bazel/native-libraries.nix` (`mkAosBazelNativeLibraries`)
  exposes source-built AOS native C libraries (`openssl`, `libssh2`, `sqlite`,
  `zstd`, `zlib`, `libbpf`, and `json_c`) with isolated `pkg-config` wrappers
  and realized closure manifests as `@aos_native`, wired into `*-sys` crates via
  `cargo-bazel` annotations in `pkgs/build-support/_bazel/default.nix`.
  `pkgs/build-support/_bazel/static-libraries.nix` (`mkAosBazelStaticLibraries`)
  exposes `@aos_static` (`static_runtime` with static glibc archives, unwinder
  shim, static `sqlite`, and static `zstd`) for `rust_static_binary` targets
  without affecting dynamic execution-platform tools.
  `pkgs/build-support/_bazel/bpf-tools.nix` (`mkAosBazelBpfTools`) exposes
  source-built AOS `clang`, `llvm-strip`, kernel headers, and `libbpf` headers
  as `@aos_bpf_tools` for `aos_bpf_object` targets (`tools/bazel/rules/bpf.bzl`).
  `@aos_runtime_tools` provides Nix-built build/runtime helpers such as
  `protoc`, CA certificates, and boot tools.
- `tools/bazel/rules/` wraps Rust and C/C++ compilation with explicit AOS
  license-domain enforcement (`apache-host`, `permissive-protocol`, `gpl-qemu`),
  workspace Clippy lint configuration (`//tools/bazel/rules:workspace_lints`
  and `clippy.toml` / `rustfmt.toml`), developer parity macros (`aos_rust_clippy`,
  `aos_rust_doc`, `aos_rust_doc_test`, `aos_rust_integration_test` in
  `tools/bazel/rules/test.bzl`), and versioned `aos_package` export manifests
  verified by `mkAosBazelPackage`.
- `pkgs/build-support/_bazel/package.nix` (`mkAosBazelPackage`) builds and
  installs every first-party Linux Rust crate and helper into ordinary AOS
  derivations across both native and `aarch64-linux` cross builds (and can also
  install directly from an existing `mkAosBazelBuild` when `build` is supplied):
  the `aos` / `apm` / `apr` CLIs, `accache`, `aos-reapi-local`, native
  activation and runtime providers (including static ELF providers and CO-RE
  eBPF programs), Hub services (`aos-hub`, `aos-hub-dialect-tests`, and the
  `wasm32` `aos-hub-console-dist` / `aos-hub-upload-dist` /
  `aos-hub-worker-dist` asset pipelines), and
  the Crucible components (`crucible-controller`, `crucible-debug-gateway`,
  `crucible-qemu-plugin`, `crucible-guest`, `crucible-fleet-store`, and
  `aos-ability-crucible`) while enforcing the Apache/GPL process and closure
  boundary. Darwin cross-compilation fallbacks (`aos`, `aos-hub`) and
  third-party Rust packages continue to use `mkCargoPackage` /
  `mkAosCargoPackage` (see [rust-builds.md](rust-builds.md)).
- `tools/bazel/metadata/export_rust_project.py`, `tools/bazel/launcher.py`
  (`--rust-project-output`), and `aos-dev bazel rust-project` run
  `@rules_rust//rust:defs.bzl%rust_analyzer_aspect` offline to emit a
  `rust-project.json` pointing `rust-analyzer` at the AOS `rust-src` sysroot,
  proc-macro dylibs, build-script `OUT_DIR`s, and workspace crates.

## Isolation, caching, and local backend injection

`tools/bazel/launcher.py` runs Bazel with an allowlisted Nix-only environment,
explicit local module/repository overrides, an empty local registry,
`--repository_disable_download`, `--lockfile_mode=error`,
`--incompatible_strict_action_env`, normalized `--repo_env` / `--action_env` /
`--host_action_env` settings, and `--sandbox_block_path` blocking `/bin/sh`,
`/usr/bin`, and `/usr/local/bin`. On the host, Bazel also runs with
`--sandbox_default_allow_network=false`; under `--nix-sandbox`, Nix already
isolates the network namespace and Bazel reuses it.

Job concurrency (`--jobs` and `--local_resources=cpu`) defaults dynamically from
an explicit workspace `jobs` setting, `NIX_BUILD_CORES` (when positive), or all
available host CPUs (when unset or `0`), while keeping `NIX_BUILD_CORES` out of
Bazel's sanitized action environment so action cache keys stay identical across
hosts and sandboxes. Local memory resources scale with host RAM
(`--local_resources=memory=HOST_RAM*.75`), the JVM heap scales with host RAM,
sandbox cleanup scales with `--experimental_sandbox_async_tree_delete_idle_threads=auto`,
and Rust builds enable `rules_rust` pipelined compilation
(`--@rules_rust//rust/settings:pipelined_compilation=true`). Native and cross
C/C++ toolchains stage only their `closure.json` reference manifests into
`cc_inputs` (since tool and header paths point to immutable Nix store entries),
avoiding thousands of redundant symlinks per action sandbox, and heavy
C/assembly `*-sys` `cargo_build_script` targets receive constant `NUM_JOBS` and
`CMAKE_BUILD_PARALLEL_LEVEL` annotations so they compile in parallel without
making action cache keys host-dependent.

- **Plain `nix build` and `--release`**: run strictly offline in a private
  `$TMPDIR` output base with no shared cache and no remote endpoints.
- **`aos-dev build`**: mounts `/aos-build-cache/bazel` (and, when a local REAPI
  v2 daemon such as `pkgs.aos-reapi-local` started via
  `aos-dev cache bazel-remote start` is listening,
  `/aos-build-cache/bazel-remote.sock`) into the Nix sandbox and passes
  `--cache` / `--remote-socket` (plus optional `--remote-exec`) to
  `launcher.py`.
- **`aos-dev bazel <args>` and `bazel-shell.nix`**: `aos-dev bazel` runs a
  bounded persistent Bazel server on the host inside a shadow workspace so edit
  loops stay warm while sharing the exact same local disk cache or REAPI Unix
  socket with Nix sandbox builds. `bazel-shell.nix` exposes `aos-bazel` as the
  primary entry point and wraps `bazel` itself with `JAVA_HOME`, a Nix-only
  `PATH`, `--nosystem_rc`, `--nohome_rc`, `--repository_disable_download`, and
  host-tool/network sandbox isolation so direct invocations cannot download
  binaries or fall back to host tools.

## Verification

```sh
nix-build -A checks.build.bazel.all --no-out-link
aos-dev build check build.bazel.all --no-out-link
aos-dev bazel build //tools/bazel/tests/fixture:package
aos-dev bazel rust-project //crates/...
```

`checks.build.bazel.all` runs offline fixture compilation and execution
(`runtime`), Rust unit tests (`unit`), self-contained cross-output-base disk
cache reuse verification (`disk-cache`), real first-party Rust workspace tests
and `@aos_crates` cache reuse (`workspace-rust`), format/activation/release/boot
tests and `aos-release-signer` packaging (`formats-and-boot`), native C-library
bindings, CLI crate tests, and `aos`/`apm`/`apr` packaging (`cli-and-native`),
activation providers and the standalone `accache` workspace
(`activation-and-accache`), Hub backend/UI crates, `aos-hub-native` packaging,
and offline `wasm32-unknown-unknown` compilation for Hub/registry web targets
(`hub-and-web`), Crucible crates, packaged binaries/plugin, negative
license-boundary checks, and full workspace `BUILD.bazel` completeness
(`crucible`), `aarch64-linux` cross-compilation, static ELF binaries, and
eBPF CO-RE object/loader builds (`cross-static-ebpf`), Clippy, rustdoc,
doctests, `tests/` integration tests, and `rust-project.json` export
(`dev-parity`), local REAPI v2 Unix-socket remote cache and execution via
`aos-reapi-local` (`local-reapi`), and launcher/package/renderer policy tests
(`policy`). When
`sharedBazelCacheDir` is configured, `checks.build.bazel.cache` also proves
cache reuse across separate Nix derivations.
