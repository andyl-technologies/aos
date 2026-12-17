##! Crucible Bazel build, license-boundary, and workspace-completeness checks.
{
  pkgs,
  crucibleWorkspace,
}: rec {
  crucible-tests = pkgs.mkAosBazelCheck {
    pname = "aos-bazel-crucible-tests";
    workspace = crucibleWorkspace;
    bazelFlags = ["-c" "opt"];
    targets = [
      "//crates/activation/aos-activation-crucible:aos_activation_crucible_test"
      "//crates/crucible/crucible-campaign:crucible_campaign_test"
      "//crates/crucible/crucible-cli:crucible_cli_test"
      "//crates/crucible/crucible-control-api:crucible_control_api_test"
      "//crates/crucible/crucible-control-client:crucible_control_client_test"
      "//crates/crucible/crucible-control-server:crucible_control_server_test"
      "//crates/crucible/crucible-daemon:crucible_daemon_test"
      "//crates/crucible/crucible-determinism:crucible_determinism_test"
      "//crates/crucible/crucible-device:crucible_device_test"
      "//crates/crucible/crucible-engine:crucible_engine_test"
      "//crates/crucible/crucible-guest:crucible_guest_test"
      "//crates/crucible/crucible-node-format:crucible_node_format_test"
      "//crates/crucible/crucible-node-transport:crucible_node_transport_test"
      "//crates/crucible/crucible-qemu-debug-gateway:crucible_debug_gateway_bin_test"
      "//crates/crucible/crucible-qemu-debug-gateway:crucible_qemu_debug_gateway_test"
      "//crates/crucible/crucible-qemu-host:crucible_qemu_host_test"
      "//crates/crucible/crucible-qemu-plugin:crucible_qemu_plugin_test"
      "//crates/crucible/crucible-qemu-protocol:crucible_qemu_protocol_test"
      "//crates/crucible/crucible-qemu-shmem:crucible_qemu_shmem_test"
      "//crates/crucible/crucible-ram:crucible_ram_test"
      "//crates/crucible/crucible-session:crucible_session_test"
      "//crates/crucible/crucible-sqlite-heap:crucible_sqlite_heap_test"
      "//crates/crucible/crucible-store:crucible_store_test"
      "//crates/crucible/crucible-store-s3:crucible_store_s3_test"
      "//crates/crucible/crucible-symbolize:crucible_symbolize_test"
      "//crates/crucible/crucible-test-support:crucible_test_support_test"
    ];
  };

  crucible-formal-conformance = pkgs.mkAosBazelCheck {
    pname = "aos-bazel-crucible-formal-conformance";
    workspace = crucibleWorkspace;
    bazelFlags = [
      "-c"
      "opt"
      "--test_env=CRUCIBLE_MODEL=${pkgs.crucible-model}/bin/crucible-model"
      "--test_env=SPATIAL_PACING_ORACLE=${pkgs.crucible-model}/bin/spatial-pacing-oracle"
      "--test_env=CRUCIBLE_FORMAL_REQUIRE_MODEL=1"
    ];
    targets = [
      "//crates/crucible/crucible-campaign:formal_conformance_vectors"
      "//crates/crucible/crucible-control-server:formal_conformance_vectors"
      "//crates/crucible/crucible-daemon:formal_conformance_vectors"
      "//crates/crucible/crucible-determinism:formal_conformance_vectors"
      "//crates/crucible/crucible-device:formal_conformance_vectors"
      "//crates/crucible/crucible-engine:formal_conformance_vectors"
      "//crates/crucible/crucible-engine:formal_fault_adapters_conformance"
      "//crates/crucible/crucible-engine:formal_signal_eval_conformance"
      "//crates/crucible/crucible-engine:formal_trace_export"
      "//crates/crucible/crucible-engine:formal_world_reducer_conformance"
      "//crates/crucible/crucible-node-format:formal_conformance_vectors"
      "//crates/crucible/crucible-node-transport:formal_conformance_vectors"
      "//crates/crucible/crucible-qemu-debug-gateway:formal_conformance_vectors"
      "//crates/crucible/crucible-qemu-host:formal_conformance_vectors"
      "//crates/crucible/crucible-qemu-protocol:formal_conformance_vectors"
      "//crates/crucible/crucible-qemu-shmem:formal_conformance_vectors"
      "//crates/crucible/crucible-ram:formal_conformance_vectors"
      "//crates/crucible/crucible-session:formal_conformance_vectors"
      "//crates/crucible/crucible-session:formal_oracle_debugger"
      "//crates/crucible/crucible-store:formal_conformance_vectors"
    ];
  };

  crucible-build = pkgs.mkAosBazelBuild {
    pname = "aos-bazel-crucible-build";
    workspace = crucibleWorkspace;
    targets = [
      "//crates/activation/aos-activation-crucible:package"
      "//crates/crucible/crucible-cli:package"
      "//crates/crucible/crucible-guest:package"
      "//crates/crucible/crucible-qemu-debug-gateway:package"
      "//crates/crucible/crucible-qemu-plugin:package"
      "//crates/crucible/crucible-qemu-protocol:license_check"
      "//crates/crucible/crucible-qemu-shmem:license_check"
      "//crates/crucible/crucible-store:package"
    ];
  };

  crucible-cli-package = pkgs.mkAosBazelPackage {
    pname = "crucible-cli";
    version = "0.1.0";
    build = crucible-build;
    packageLabel = "//crates/crucible/crucible-cli:package";
    runtimeDeps = [
      pkgs.gcc-libs
      pkgs.openssl
      pkgs.sqlite
      pkgs.zstd
      pkgs.zlib
    ];
  };

  crucible-guest-package = pkgs.mkAosBazelPackage {
    pname = "crucible-guest";
    version = "0.1.0";
    build = crucible-build;
    packageLabel = "//crates/crucible/crucible-guest:package";
    runtimeDeps = [];
  };

  crucible-fleet-store-package = pkgs.mkAosBazelPackage {
    pname = "crucible-store";
    version = "0.1.0";
    build = crucible-build;
    packageLabel = "//crates/crucible/crucible-store:package";
    runtimeDeps = [
      pkgs.gcc-libs
      pkgs.sqlite
      pkgs.zstd
    ];
  };

  crucible-debug-gateway-package = pkgs.mkAosBazelPackage {
    pname = "crucible-qemu-debug-gateway";
    version = "0.1.0";
    build = crucible-build;
    packageLabel = "//crates/crucible/crucible-qemu-debug-gateway:package";
    runtimeDeps = [pkgs.gcc-libs];
  };

  crucible-qemu-plugin-package = pkgs.mkAosBazelPackage {
    pname = "crucible-qemu-plugin";
    version = "0.1.0";
    build = crucible-build;
    packageLabel = "//crates/crucible/crucible-qemu-plugin:package";
    runtimeDeps = [pkgs.gcc-libs];
  };

  crucible-license-boundary =
    pkgs.runCommand "aos-bazel-crucible-license-boundary-check" {
      buildDeps = [pkgs.bazel pkgs.openjdk pkgs.python3];
    } ''
      mkdir -p "$TMPDIR/ws"
      cp -a ${crucibleWorkspace.source}/. "$TMPDIR/ws/"
      chmod -R u+w "$TMPDIR/ws"
      cp ${crucibleWorkspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/ws/MODULE.bazel.lock"

      mkdir -p "$TMPDIR/ws/license_probe"
      printf 'pub fn probe() {}\n' > "$TMPDIR/ws/license_probe/lib.rs"
      cp ${../../tools/bazel/tests/fixtures/license_probe.BUILD.bazel} \
        "$TMPDIR/ws/license_probe/BUILD.bazel"

      for target in \
        //license_probe:check_apache_links_gpl \
        //license_probe:check_permissive_links_apache \
        //license_probe:check_permissive_links_gpl \
        //license_probe:check_gpl_links_apache \
        //license_probe:check_gpl_links_apache_crate; do
        if ${pkgs.python3}/bin/python3 ${../../tools/bazel/launcher.py} \
          --config ${crucibleWorkspace.configuration} --workspace "$TMPDIR/ws" \
          --output-base "$TMPDIR/out-license" --nix-sandbox \
          -- build --nobuild "$target" >"$TMPDIR/probe.out" 2>"$TMPDIR/probe.err"; then
          echo "license boundary unexpectedly allowed $target" >&2
          exit 1
        fi
        grep -Fq 'AOS license boundary:' "$TMPDIR/probe.err" || {
          echo "missing license boundary diagnostic for $target:" >&2
          cat "$TMPDIR/probe.err" >&2
          exit 1
        }
      done

      mkdir -p "$out"
      printf 'PASS\n' > "$out/result"
    '';

  workspace-completeness =
    pkgs.runCommand "aos-bazel-workspace-completeness-check" {
      buildDeps = [pkgs.python3];
      cratesManifests = builtins.path {
        path = ../../crates;
        name = "aos-bazel-completeness-manifests";
        filter = path: type: let
          base = baseNameOf path;
        in
          type
          == "directory"
          && !(builtins.elem base ["target" ".git" "node_modules"])
          || base == "Cargo.toml"
          || base == "BUILD.bazel";
      };
    } ''
      ${pkgs.python3}/bin/python3 - "$cratesManifests" <<'PY'
      import sys
      import tomllib
      from pathlib import Path

      root = Path(sys.argv[1])
      main_members = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["members"]
      missing_main = [m for m in main_members if not (root / m / "BUILD.bazel").is_file()]
      accache_members = tomllib.loads((root / "accache/Cargo.toml").read_text())["workspace"]["members"]
      missing_accache = [m for m in accache_members if not (root / "accache" / m / "BUILD.bazel").is_file()]
      if missing_main or missing_accache:
          raise SystemExit(f"missing BUILD.bazel files: main={missing_main} accache={missing_accache}")
      print(f"verified {len(main_members)} workspace crates + {len(accache_members)} accache crates")
      PY
      mkdir -p "$out"
      printf 'PASS\n' > "$out/result"
    '';

  crucible =
    pkgs.runCommand "aos-bazel-crucible-check" {
      buildDeps = [
        pkgs.python3
        crucible-tests
        crucible-formal-conformance
        crucible-cli-package
        crucible-guest-package
        crucible-fleet-store-package
        crucible-debug-gateway-package
        crucible-qemu-plugin-package
        crucible-license-boundary
        workspace-completeness
      ];
    } ''
      ${crucible-cli-package}/bin/crucible --help > "$TMPDIR/crucible.help"
      grep -Fq 'Usage:' "$TMPDIR/crucible.help"

      ${crucible-guest-package}/bin/crucible-guest --help > "$TMPDIR/crucible-guest.help"
      grep -Fq 'verbs:' "$TMPDIR/crucible-guest.help"

      if ${crucible-debug-gateway-package}/bin/crucible-debug-gateway 2>"$TMPDIR/gateway.err"; then
        echo "crucible-debug-gateway unexpectedly succeeded without arguments" >&2
        exit 1
      fi
      grep -Fq 'crucible-debug-gateway:' "$TMPDIR/gateway.err"

      ${crucible-fleet-store-package}/bin/crucible-fleet-store probe "$TMPDIR/fleet-probe"

      ${pkgs.python3}/bin/python3 - \
        ${crucible-qemu-plugin-package}/lib/qemu/plugins/crucible-qemu-plugin.so \
        ${crucible-qemu-plugin-package}/nix-support/bazel-package.json \
        ${crucible-debug-gateway-package}/nix-support/bazel-package.json \
        ${crucible-cli-package}/nix-support/bazel-package.json <<'PY'
      import json
      import sys
      from pathlib import Path

      plugin = Path(sys.argv[1]).read_bytes()
      assert plugin.startswith(b"\x7fELF") and b"qemu_plugin_install" in plugin
      assert json.loads(Path(sys.argv[2]).read_text())["license_domain"] == "gpl-qemu"
      assert json.loads(Path(sys.argv[3]).read_text())["license_domain"] == "gpl-qemu"
      assert json.loads(Path(sys.argv[4]).read_text())["license_domain"] == "apache-host"
      PY

      mkdir -p "$out"
      cp ${crucible-cli-package}/nix-support/bazel-package.json "$out/cli-manifest.json"
      cp ${crucible-qemu-plugin-package}/nix-support/bazel-package.json "$out/plugin-manifest.json"
    '';
}
