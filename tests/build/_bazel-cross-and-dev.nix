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
    } ''
      assert_static_elf() {
        bin="$1"
        test -x "$bin"
        if ${pkgs.binutils}/bin/readelf -l "$bin" | grep -Fq 'INTERP'; then
          echo "expected static ELF without PT_INTERP: $bin" >&2
          exit 1
        fi
        if ${pkgs.binutils}/bin/readelf -d "$bin" 2>/dev/null | grep -Fq '(NEEDED)'; then
          echo "expected static ELF without NEEDED entries: $bin" >&2
          exit 1
        fi
      }

      assert_static_elf ${crucible-guest-package}/bin/crucible-guest
      assert_static_elf ${nix-store-provider-package}/bin/aos-nix-store-provider
      assert_static_elf ${ebpf-lsm-package}/bin/aos-ebpf-lsm-provider
      assert_static_elf ${ebpf-net-package}/bin/aos-ebpf-net-policy-provider

      ${crucible-guest-package}/bin/crucible-guest --help > "$TMPDIR/crucible-guest.help"
      grep -Fq 'verbs:' "$TMPDIR/crucible-guest.help"

      if ${nix-store-provider-package}/bin/aos-nix-store-provider --invalid-probe 2>"$TMPDIR/nix-store.err"; then
        echo "aos-nix-store-provider unexpectedly accepted invalid arguments" >&2
        exit 1
      fi
      test -s "$TMPDIR/nix-store.err"

      assert_bpf_object() {
        obj="$1"
        test -f "$obj"
        ${pkgs.binutils}/bin/readelf -h "$obj" | grep -Fq 'Linux BPF'
        ${pkgs.binutils}/bin/readelf -S "$obj" | grep -Fq '.BTF'
        if ${pkgs.binutils}/bin/readelf -S "$obj" | grep -Fq '.debug_info'; then
          echo "expected DWARF stripped from eBPF object: $obj" >&2
          exit 1
        fi
      }

      assert_bpf_object ${ebpf-lsm-package}/lib/bpf/aos-ebpf-lsm-task-audit.bpf.o
      assert_bpf_object ${ebpf-net-package}/lib/bpf/aos-ebpf-net-policy.bpf.o

      cat > "$TMPDIR/lsm-policy.json" <<'JSON'
      {
        "version": 1,
        "name": "aos-lsm-task-audit",
        "programs": ["aos_lsm_file_mprotect"]
      }
      JSON
      ${ebpf-lsm-package}/libexec/aos-ebpf-lsm-loader validate \
        --policy "$TMPDIR/lsm-policy.json" \
        --object ${ebpf-lsm-package}/lib/bpf/aos-ebpf-lsm-task-audit.bpf.o

      cat > "$TMPDIR/net-policy.json" <<'JSON'
      {
        "version": 1,
        "package": "sample",
        "mode": "private",
        "securityLabel": "aos-pkg-sample",
        "tcp": {"bind": [8000], "connect": [443]},
        "ebpf": {
          "identity": "aos-pkg-sample",
          "hooks": ["socket_bind", "socket_connect"],
          "tcp": {"bind": [8000], "connect": [443]}
        }
      }
      JSON
      ${ebpf-net-package}/libexec/aos-ebpf-net-policy-loader validate \
        --policy "$TMPDIR/net-policy.json" \
        --object ${ebpf-net-package}/lib/bpf/aos-ebpf-net-policy.bpf.o

      ${pkgs.lib.optionalString (cross-aarch64-build != null) ''
        ${pkgs.python3}/bin/python3 ${../../tools/bazel/tests/verify_cross_aarch64_elf.py} \
          ${cross-aarch64-build}/packages ${pkgs.binutils}/bin/readelf
      ''}

      mkdir -p "$out"
      printf 'PASS\n' > "$out/result"
    '';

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
