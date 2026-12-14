##! Static/eBPF, AArch64 cross-compilation, and developer-parity Bazel checks.
{
  pkgs,
  workspaces,
  crucible-guest-package,
  crossAarch64Pkgs ? null,
}: let
  inherit
    (workspaces)
    activationAndAccacheWorkspace
    devParityWorkspace
    ;
in rec {
  static-and-ebpf-build = pkgs.mkAosBazelBuild {
    pname = "aos-bazel-static-and-ebpf-build";
    workspace = activationAndAccacheWorkspace;
    targets = [
      "//crates/activation/aos-activation-bpf:lsm_package"
      "//crates/activation/aos-activation-bpf:network_package"
      "//crates/activation/aos-activation-nix-store:package"
    ];
  };

  nix-store-provider-package = pkgs.mkAosBazelPackage {
    pname = "aos-activation-nix-store";
    version = "0.1.0";
    build = static-and-ebpf-build;
    packageLabel = "//crates/activation/aos-activation-nix-store:package";
    runtimeDeps = [];
  };

  ebpf-lsm-package = pkgs.mkAosBazelPackage {
    pname = "aos-ebpf-lsm-policy";
    version = "0.1.0";
    build = static-and-ebpf-build;
    packageLabel = "//crates/activation/aos-activation-bpf:lsm_package";
    runtimeDeps = [pkgs.gcc-libs pkgs.libbpf pkgs.json-c];
  };

  ebpf-net-package = pkgs.mkAosBazelPackage {
    pname = "aos-ebpf-net-policy";
    version = "0.1.0";
    build = static-and-ebpf-build;
    packageLabel = "//crates/activation/aos-activation-bpf:network_package";
    runtimeDeps = [pkgs.gcc-libs pkgs.libbpf pkgs.json-c];
  };

  cross-aarch64-build =
    if crossAarch64Pkgs == null
    then null
    else let
      crossToolchains = pkgs.mkAosBazelCrossToolchains {
        crossPkgs = crossAarch64Pkgs;
      };
      crossWorkspace = pkgs.mkAosBazelWorkspace {
        root = ../..;
        toolchains = crossToolchains;
        sourceDirectories = [
          "tools/bazel/toolchains"
          "tools/bazel/rules"
          "tools/bazel/tests/fixture"
          "crates/core/aos-core"
          "crates/boot/aos-boot-identity"
        ];
        analysisTargets = [
          "//tools/bazel/tests/fixture:package"
          "//crates/boot/aos-boot-identity:package"
        ];
      };
    in
      pkgs.mkAosBazelBuild {
        pname = "aos-bazel-cross-aarch64-build";
        workspace = crossWorkspace;
        bazelFlags = ["--platforms=//tools/bazel/toolchains:linux_aarch64"];
        targets = [
          "//tools/bazel/tests/fixture:package"
          "//crates/boot/aos-boot-identity:package"
        ];
      };

  cross-static-ebpf =
    pkgs.runCommand "aos-bazel-cross-static-ebpf-check" {
      buildDeps =
        [
          pkgs.binutils
          pkgs.python3
          crucible-guest-package
          nix-store-provider-package
          ebpf-lsm-package
          ebpf-net-package
        ]
        ++ pkgs.lib.optional (cross-aarch64-build != null) cross-aarch64-build;
    } (
      ''
        READELF=${pkgs.lib.escapeShellArg "${pkgs.binutils}/bin/readelf"}
        PYTHON3=${pkgs.lib.escapeShellArg "${pkgs.python3}/bin/python3"}
        CRUCIBLE_GUEST_PKG=${pkgs.lib.escapeShellArg "${crucible-guest-package}"}
        NIX_STORE_PROVIDER_PKG=${pkgs.lib.escapeShellArg "${nix-store-provider-package}"}
        EBPF_LSM_PKG=${pkgs.lib.escapeShellArg "${ebpf-lsm-package}"}
        EBPF_NET_PKG=${pkgs.lib.escapeShellArg "${ebpf-net-package}"}
        CROSS_AARCH64_PACKAGES=${pkgs.lib.escapeShellArg (
          if cross-aarch64-build != null
          then "${cross-aarch64-build}/packages"
          else ""
        )}
        VERIFY_CROSS_AARCH64_PY=${pkgs.lib.escapeShellArg (
          if cross-aarch64-build != null
          then "${../../tools/bazel/tests/verify_cross_aarch64_elf.py}"
          else ""
        )}
      ''
      + builtins.readFile ./_bazel-cross-static-ebpf.sh
    );

  dev-parity-workspace = devParityWorkspace;

  dev-parity-clippy-and-doc = pkgs.mkAosBazelBuild {
    pname = "aos-bazel-dev-parity-clippy-and-doc";
    workspace = dev-parity-workspace;
    targets = [
      "//crates/artifacts/aos-nar:aos_nar_clippy"
      "//crates/artifacts/aos-nar:aos_nar_doc"
      "//crates/boot/aos-boot-identity:aos_boot_identity_clippy"
      "//crates/boot/aos-boot-identity:aos_boot_identity_doc"
      "//crates/cli/aos-cli:aos_cli_doc"
      "//crates/core/aos-core:aos_core_clippy"
      "//crates/core/aos-core:aos_core_doc"
      "//crates/crucible/crucible-qemu-protocol:crucible_qemu_protocol_clippy"
      "//crates/crucible/crucible-qemu-protocol:crucible_qemu_protocol_doc"
      "//crates/packages/aos-build-api:aos_build_api_clippy"
      "//crates/packages/aos-build-api:aos_build_api_doc"
      "//crates/packages/aos-nix-cache:aos_nix_cache_doc"
    ];
  };

  dev-parity-tests = pkgs.mkAosBazelCheck {
    pname = "aos-bazel-dev-parity-tests";
    workspace = dev-parity-workspace;
    targets = [
      "//crates/artifacts/aos-nar:aos_nar_doc_test"
      "//crates/boot/aos-boot-identity:aos_boot_identity_doc_test"
      "//crates/boot/aos-boot-identity:uki_cli_test"
      "//crates/cli/aos-cli:aos_cli_doc_test"
      "//crates/cli/aos-cli:cli_separation_test"
      "//crates/core/aos-core:aos_core_doc_test"
      "//crates/crucible/crucible-qemu-protocol:crucible_qemu_protocol_doc_test"
      "//crates/packages/aos-build-api:aos_build_api_doc_test"
      "//crates/packages/aos-build-api:decode_limits_test"
      "//crates/packages/aos-nix-cache:aos_nix_cache_doc_test"
      "//crates/packages/aos-nix-cache:conditional_writes_test"
    ];
  };

  dev-parity =
    pkgs.runCommand "aos-bazel-dev-parity-check" {
      buildDeps = [
        pkgs.bazel
        pkgs.openjdk
        pkgs.python3
        dev-parity-clippy-and-doc
        dev-parity-tests
      ];
    } ''
      mkdir -p "$TMPDIR/ws"
      cp -a ${dev-parity-workspace.source}/. "$TMPDIR/ws/"
      chmod -R u+w "$TMPDIR/ws"
      cp ${dev-parity-workspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/ws/MODULE.bazel.lock"

      ${pkgs.python3}/bin/python3 ${../../tools/bazel/launcher.py} \
        --config ${dev-parity-workspace.configuration} --workspace "$TMPDIR/ws" \
        --output-base "$TMPDIR/out-ra" --nix-sandbox \
        --rust-project-output "$TMPDIR/rust-project.json" \
        -- //crates/core/aos-core:aos_core //crates/packages/aos-build-api:aos_build_api //crates/boot/aos-boot-identity:aos_boot_identity

      ${pkgs.python3}/bin/python3 ${../../tools/bazel/tests/verify_rust_project.py} \
        "$TMPDIR/rust-project.json" "$TMPDIR/ws"

      mkdir -p "$out"
      cp "$TMPDIR/rust-project.json" "$out/rust-project.json"
    '';
}
