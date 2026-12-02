##! Qualification entry points for the first-party Bazel workspace foundation.
{
  pkgs,
  sharedBazelCacheDir ? null,
}: let
  workspace = pkgs.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = ["tools/bazel/toolchains" "tools/bazel/rules" "tools/bazel/tests/fixture"];
  };
  rustWorkspace = pkgs.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = [
      "tools/bazel/toolchains"
      "tools/bazel/rules"
      "crates/core/aos-core"
      "crates/boot/aos-boot-identity"
      "crates/linux/aos-linux-project-quota"
      "crates/artifacts/aos-nar"
    ];
    analysisTargets = [
      "//crates/core/aos-core:aos_core"
      "//crates/boot/aos-boot-identity:package"
      "//crates/linux/aos-linux-project-quota:aos_linux_project_quota"
      "//crates/artifacts/aos-nar:aos_nar"
    ];
  };
  formatsAndBootWorkspace = pkgs.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = [
      "tools/bazel/toolchains"
      "tools/bazel/rules"
      "crates/core/aos-core"
      "crates/boot/aos-boot-identity"
      "crates/boot/aos-boot-media"
      "crates/boot/aos-storage-layout"
      "crates/boot/aos-recovery"
      "crates/boot/aos-configuration-image"
      "crates/boot/aos-installer"
      "crates/artifacts/aos-artifact-evidence"
      "crates/artifacts/aos-oci-types"
      "crates/modules/aos-module-format"
      "crates/modules/aos-module-docs"
      "crates/activation/aos-activation"
      "crates/packages/aos-deployment-format"
      "crates/registry/aos-registry-format"
      "crates/release/aos-release-format"
      "crates/release/aos-image-finalizer"
      "crates/release/aos-release-signer"
    ];
    analysisTargets = [
      "//crates/artifacts/aos-artifact-evidence:aos_artifact_evidence_test"
      "//crates/artifacts/aos-oci-types:aos_oci_types_test"
      "//crates/modules/aos-module-format:aos_module_format_test"
      "//crates/modules/aos-module-docs:aos_module_docs_test"
      "//crates/activation/aos-activation:aos_activation_test"
      "//crates/packages/aos-deployment-format:aos_deployment_format_test"
      "//crates/registry/aos-registry-format:aos_registry_format_test"
      "//crates/release/aos-release-format:aos_release_format_test"
      "//crates/release/aos-image-finalizer:package"
      "//crates/release/aos-release-signer:package"
      "//crates/boot/aos-storage-layout:aos_storage_layout_test"
      "//crates/boot/aos-boot-media:aos_boot_media_test"
      "//crates/boot/aos-recovery:package"
      "//crates/boot/aos-configuration-image:package"
      "//crates/boot/aos-installer:package"
    ];
  };
  cliWorkspace = pkgs.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = [
      "api/proto"
      "tools/bazel/toolchains"
      "tools/bazel/rules"
      "crates/activation/aos-activation"
      "crates/artifacts/aos-artifact-evidence"
      "crates/artifacts/aos-nar"
      "crates/artifacts/aos-oci"
      "crates/artifacts/aos-oci-types"
      "crates/bindings/libssh2-sys"
      "crates/boot/aos-boot-identity"
      "crates/boot/aos-boot-media"
      "crates/boot/aos-boot-runtime"
      "crates/boot/aos-configuration-image"
      "crates/boot/aos-platform-metadata"
      "crates/boot/aos-storage-layout"
      "crates/cli/aos-cli"
      "crates/cli/aos-cli-ui"
      "crates/cli/aos-closure-analysis"
      "crates/cli/aos-nix-docs"
      "crates/core/aos-core"
      "crates/hub/aos-hub-api"
      "crates/hub/aos-hub-client"
      "crates/linux/aos-systemd-client"
      "crates/modules/aos-module-docs"
      "crates/modules/aos-module-format"
      "crates/nix/aos-nix"
      "crates/packages/aos-build-api"
      "crates/packages/aos-build-client"
      "crates/packages/aos-build-server"
      "crates/packages/aos-deployment"
      "crates/packages/aos-deployment-format"
      "crates/packages/aos-nix-cache"
      "crates/packages/aos-package-manager"
      "crates/registry/aos-registry-authoring"
      "crates/registry/aos-registry-client"
      "crates/registry/aos-registry-format"
      "crates/release/aos-image-finalizer"
      "crates/release/aos-package-maintenance"
      "crates/release/aos-release-coordinator"
      "crates/release/aos-release-format"
      "crates/transfer/aos-transfer"
    ];
    analysisTargets = [
      "//crates/boot/aos-boot-runtime:package"
      "//crates/boot/aos-configuration-image:aos-configuration-boot"
      "//crates/boot/aos-platform-metadata:package"
      "//crates/cli/aos-cli:package"
      "//crates/linux/aos-systemd-client:aos_systemd_client"
    ];
  };
  activationAndAccacheWorkspace = pkgs.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = [
      "tools/bazel/toolchains"
      "tools/bazel/rules"
      "crates/accache/accache"
      "crates/accache/accache-frontend"
      "crates/activation/aos-activation"
      "crates/activation/aos-activation-bpf-lsm"
      "crates/activation/aos-activation-bpf-network"
      "crates/activation/aos-activation-config-files"
      "crates/activation/aos-activation-filesystem"
      "crates/activation/aos-activation-kubernetes"
      "crates/activation/aos-activation-nftables"
      "crates/activation/aos-activation-nix-store"
      "crates/activation/aos-activation-storage"
      "crates/activation/aos-activation-sysctl"
      "crates/activation/aos-activation-systemd"
      "crates/artifacts/aos-artifact-evidence"
      "crates/artifacts/aos-nar"
      "crates/boot/aos-storage-layout"
      "crates/core/aos-core"
      "crates/linux/aos-systemd-client"
      "crates/modules/aos-module-format"
      "crates/nix/aos-nix"
    ];
    analysisTargets = [
      "//crates/accache/accache:package"
      "//crates/activation/aos-activation-nftables:package"
      "//crates/activation/aos-activation-storage:package"
      "//crates/activation/aos-activation-systemd:package"
    ];
  };
  hubAndWebWorkspace = pkgs.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = [
      "api/proto"
      "tools/bazel/toolchains"
      "tools/bazel/rules"
      "crates/activation/aos-activation"
      "crates/artifacts/aos-artifact-evidence"
      "crates/artifacts/aos-nar"
      "crates/artifacts/aos-oci"
      "crates/artifacts/aos-oci-types"
      "crates/bindings/libssh2-sys"
      "crates/boot/aos-boot-identity"
      "crates/boot/aos-boot-media"
      "crates/boot/aos-storage-layout"
      "crates/cli/aos-cli-ui"
      "crates/core/aos-core"
      "crates/hub/aos-hub-api"
      "crates/hub/aos-hub-client"
      "crates/hub/aos-hub-console"
      "crates/hub/aos-hub-db"
      "crates/hub/aos-hub-model"
      "crates/hub/aos-hub-native"
      "crates/hub/aos-hub-service"
      "crates/hub/aos-hub-ui"
      "crates/hub/aos-hub-worker"
      "crates/modules/aos-module-docs"
      "crates/modules/aos-module-format"
      "crates/nix/aos-nix"
      "crates/packages/aos-deployment"
      "crates/packages/aos-deployment-format"
      "crates/packages/aos-nix-cache"
      "crates/registry/aos-registry-authoring"
      "crates/registry/aos-registry-client"
      "crates/registry/aos-registry-format"
      "crates/registry/aos-registry-web"
      "crates/release/aos-release-format"
      "crates/transfer/aos-transfer"
    ];
    analysisTargets = [
      "//crates/hub/aos-hub-console:aos_hub_console"
      "//crates/hub/aos-hub-native:package"
      "//crates/hub/aos-hub-worker:aos_hub_worker"
      "//crates/registry/aos-registry-web:aos_registry_web"
    ];
  };
in
  rec {
    toolchains = pkgs.aosBazelToolchains;
    crates = pkgs.aosBazelCrates;
    fixtures = pkgs.mkAosBazelBuild {
      pname = "aos-bazel-fixtures";
      inherit workspace;
      targets = ["//tools/bazel/tests/fixture:package"];
    };
    package = pkgs.mkAosBazelPackage {
      pname = "aos-bazel-fixture";
      version = "1.0.0";
      build = fixtures;
      packageLabel = "//tools/bazel/tests/fixture:package";
      runtimeDeps = [pkgs.gcc-libs];
    };
    runtime = pkgs.runCommand "aos-bazel-fixture-runtime" {} ''
      test "$(${package}/bin/rust-fixture)" = 'answer=42'
      test "$(${package}/bin/cpp-fixture)" = 'answer=42'
      mkdir -p "$out"
      cp ${package}/nix-support/bazel-package.json "$out/manifest.json"
    '';
    unit = pkgs.mkAosBazelCheck {
      pname = "aos-bazel-fixture-unit";
      inherit workspace;
      targets = ["//tools/bazel/tests/fixture:rust_test"];
    };
    rust-tests = pkgs.mkAosBazelCheck {
      pname = "aos-bazel-rust-workspace-tests";
      workspace = rustWorkspace;
      targets = [
        "//crates/core/aos-core:aos_core_test"
        "//crates/boot/aos-boot-identity:aos_boot_identity_test"
        "//crates/linux/aos-linux-project-quota:aos_linux_project_quota_test"
        "//crates/artifacts/aos-nar:aos_nar_test"
      ];
    };
    boot-identity-build = pkgs.mkAosBazelBuild {
      pname = "aos-bazel-boot-identity-build";
      workspace = rustWorkspace;
      targets = ["//crates/boot/aos-boot-identity:package"];
    };
    boot-identity-package = pkgs.mkAosBazelPackage {
      pname = "aos-boot-identity";
      version = "0.1.0";
      build = boot-identity-build;
      packageLabel = "//crates/boot/aos-boot-identity:package";
      runtimeDeps = [pkgs.gcc-libs];
    };
    formats-and-boot-tests = pkgs.mkAosBazelCheck {
      pname = "aos-bazel-formats-and-boot-tests";
      workspace = formatsAndBootWorkspace;
      targets = [
        "//crates/artifacts/aos-artifact-evidence:aos_artifact_evidence_test"
        "//crates/artifacts/aos-oci-types:aos_oci_types_test"
        "//crates/artifacts/aos-oci-types:golden_test"
        "//crates/artifacts/aos-oci-types:reference_vectors_test"
        "//crates/modules/aos-module-format:aos_module_format_test"
        "//crates/modules/aos-module-docs:aos_module_docs_test"
        "//crates/activation/aos-activation:aos_activation_test"
        "//crates/packages/aos-deployment-format:aos_deployment_format_test"
        "//crates/registry/aos-registry-format:aos_registry_format_test"
        "//crates/release/aos-release-format:aos_release_format_test"
        "//crates/release/aos-image-finalizer:aos_image_finalizer_test"
        "//crates/release/aos-release-signer:aos_release_signer_test"
        "//crates/boot/aos-storage-layout:aos_storage_layout_test"
        "//crates/boot/aos-boot-media:aos_boot_media_test"
        "//crates/boot/aos-recovery:aos_recovery_test"
        "//crates/boot/aos-configuration-image:aos_configuration_image_test"
        "//crates/boot/aos-installer:aos_installer_test"
      ];
    };
    formats-and-boot-packages = pkgs.mkAosBazelBuild {
      pname = "aos-bazel-formats-and-boot-packages";
      workspace = formatsAndBootWorkspace;
      targets = [
        "//crates/release/aos-image-finalizer:package"
        "//crates/release/aos-release-signer:package"
        "//crates/boot/aos-recovery:package"
        "//crates/boot/aos-configuration-image:package"
        "//crates/boot/aos-installer:package"
      ];
    };
    release-signer-package = pkgs.mkAosBazelPackage {
      pname = "aos-release-signer";
      version = "0.1.0";
      build = formats-and-boot-packages;
      packageLabel = "//crates/release/aos-release-signer:package";
      runtimeDeps = [pkgs.gcc-libs];
    };
    formats-and-boot =
      pkgs.runCommand "aos-bazel-formats-and-boot-check" {
        buildDeps = [formats-and-boot-tests release-signer-package];
      } ''
        ${release-signer-package}/bin/aos-release-signer --help > "$TMPDIR/signer.help"
        grep -Fq 'aos-release-signer' "$TMPDIR/signer.help"
        mkdir -p "$out"
        cp ${release-signer-package}/nix-support/bazel-package.json "$out/manifest.json"
      '';
    cli-tests = pkgs.mkAosBazelCheck {
      pname = "aos-bazel-cli-and-native-tests";
      workspace = cliWorkspace;
      targets = [
        "//crates/artifacts/aos-oci:aos_oci_test"
        "//crates/boot/aos-boot-runtime:aos_boot_runtime_test"
        "//crates/boot/aos-platform-metadata:aos_platform_metadata_test"
        "//crates/cli/aos-cli:aos_cli_test"
        "//crates/cli/aos-cli-ui:aos_cli_ui_test"
        "//crates/cli/aos-closure-analysis:aos_closure_analysis_test"
        "//crates/cli/aos-nix-docs:aos_nix_docs_test"
        "//crates/hub/aos-hub-api:aos_hub_api_test"
        "//crates/hub/aos-hub-client:aos_hub_client_test"
        "//crates/linux/aos-systemd-client:aos_systemd_client_test"
        "//crates/nix/aos-nix:aos_nix_test"
        "//crates/packages/aos-build-api:aos_build_api_test"
        "//crates/packages/aos-build-client:aos_build_client_test"
        "//crates/packages/aos-build-server:aos_build_server_test"
        "//crates/packages/aos-deployment:aos_deployment_session_test"
        "//crates/packages/aos-deployment:aos_deployment_test"
        "//crates/packages/aos-nix-cache:aos_nix_cache_test"
        "//crates/packages/aos-package-manager:aos_package_manager_test"
        "//crates/registry/aos-registry-authoring:aos_registry_authoring_test"
        "//crates/registry/aos-registry-client:aos_registry_client_test"
        "//crates/release/aos-package-maintenance:aos_package_maintenance_test"
        "//crates/release/aos-release-coordinator:aos_release_coordinator_test"
        "//crates/transfer/aos-transfer:aos_transfer_test"
      ];
    };
    cli-build = pkgs.mkAosBazelBuild {
      pname = "aos-bazel-cli-build";
      workspace = cliWorkspace;
      targets = [
        "//crates/boot/aos-boot-runtime:package"
        "//crates/boot/aos-configuration-image:aos-configuration-boot"
        "//crates/boot/aos-platform-metadata:package"
        "//crates/cli/aos-cli:package"
      ];
    };
    cli-package = pkgs.mkAosBazelPackage {
      pname = "aos-cli";
      version = "0.1.0";
      build = cli-build;
      packageLabel = "//crates/cli/aos-cli:package";
      runtimeDeps = [
        pkgs.gcc-libs
        pkgs.openssl
        pkgs.libssh2
        pkgs.sqlite
        pkgs.zstd
        pkgs.zlib
      ];
    };
    cli-and-native =
      pkgs.runCommand "aos-bazel-cli-and-native-check" {
        buildDeps = [cli-tests cli-package];
      } ''
        ${cli-package}/bin/aos --help > "$TMPDIR/aos.help"
        ${cli-package}/bin/apm --help > "$TMPDIR/apm.help"
        ${cli-package}/bin/apr --help > "$TMPDIR/apr.help"
        grep -Fq 'Usage: aos' "$TMPDIR/aos.help"
        grep -Fq 'Usage: apm' "$TMPDIR/apm.help"
        grep -Fq 'Usage: apr' "$TMPDIR/apr.help"
        mkdir -p "$out"
        cp ${cli-package}/nix-support/bazel-package.json "$out/manifest.json"
      '';
    activation-and-accache-tests = pkgs.mkAosBazelCheck {
      pname = "aos-bazel-activation-and-accache-tests";
      workspace = activationAndAccacheWorkspace;
      targets = [
        "//crates/accache/accache:accache_test"
        "//crates/accache/accache-frontend:accache_frontend_test"
        "//crates/activation/aos-activation-bpf-lsm:aos_activation_bpf_lsm_test"
        "//crates/activation/aos-activation-bpf-network:aos_activation_bpf_network_test"
        "//crates/activation/aos-activation-config-files:aos_activation_config_files_test"
        "//crates/activation/aos-activation-filesystem:aos_activation_filesystem_test"
        "//crates/activation/aos-activation-kubernetes:aos_activation_kubernetes_test"
        "//crates/activation/aos-activation-nftables:aos_activation_nftables_test"
        "//crates/activation/aos-activation-nix-store:aos_activation_nix_store_test"
        "//crates/activation/aos-activation-storage:aos_activation_storage_test"
        "//crates/activation/aos-activation-sysctl:aos_activation_sysctl_test"
        "//crates/activation/aos-activation-systemd:aos_systemd_credential_encrypt_test"
        "//crates/activation/aos-activation-systemd:aos_systemd_native_resource_provider_test"
      ];
    };
    activation-and-accache-build = pkgs.mkAosBazelBuild {
      pname = "aos-bazel-activation-and-accache-build";
      workspace = activationAndAccacheWorkspace;
      targets = [
        "//crates/accache/accache:package"
        "//crates/activation/aos-activation-bpf-lsm:package"
        "//crates/activation/aos-activation-bpf-network:package"
        "//crates/activation/aos-activation-config-files:package"
        "//crates/activation/aos-activation-filesystem:package"
        "//crates/activation/aos-activation-kubernetes:package"
        "//crates/activation/aos-activation-nftables:package"
        "//crates/activation/aos-activation-nix-store:package"
        "//crates/activation/aos-activation-storage:package"
        "//crates/activation/aos-activation-sysctl:package"
        "//crates/activation/aos-activation-systemd:package"
      ];
    };
    accache-package = pkgs.mkAosBazelPackage {
      pname = "accache";
      version = "0.1.0";
      build = activation-and-accache-build;
      packageLabel = "//crates/accache/accache:package";
      runtimeDeps = [pkgs.gcc-libs];
    };
    activation-nftables-package = pkgs.mkAosBazelPackage {
      pname = "aos-activation-nftables";
      version = "0.1.0";
      build = activation-and-accache-build;
      packageLabel = "//crates/activation/aos-activation-nftables:package";
      runtimeDeps = [pkgs.gcc-libs];
    };
    activation-and-accache =
      pkgs.runCommand "aos-bazel-activation-and-accache-check" {
        buildDeps = [activation-and-accache-tests accache-package activation-nftables-package];
      } ''
        ${accache-package}/bin/accache > "$TMPDIR/accache.help"
        grep -Fq 'Usage:' "$TMPDIR/accache.help"
        ${activation-nftables-package}/bin/aos-network-ruleset-provider --version > "$TMPDIR/nft.version"
        grep -Fq 'aos-network-ruleset-provider' "$TMPDIR/nft.version"
        mkdir -p "$out"
        cp ${accache-package}/nix-support/bazel-package.json "$out/accache-manifest.json"
        cp ${activation-nftables-package}/nix-support/bazel-package.json "$out/nftables-manifest.json"
      '';
    hub-and-web-tests = pkgs.mkAosBazelCheck {
      pname = "aos-bazel-hub-and-web-tests";
      workspace = hubAndWebWorkspace;
      targets = [
        "//crates/hub/aos-hub-console:aos_hub_console_test"
        "//crates/hub/aos-hub-db:aos_hub_db_test"
        "//crates/hub/aos-hub-model:aos_hub_model_test"
        "//crates/hub/aos-hub-native:aos_hub_native_test"
        "//crates/hub/aos-hub-service:aos_hub_service_test"
        "//crates/hub/aos-hub-ui:aos_hub_ui_test"
        "//crates/hub/aos-hub-worker:aos_hub_worker_test"
        "//crates/registry/aos-registry-web:aos_registry_web_test"
      ];
    };
    hub-native-build = pkgs.mkAosBazelBuild {
      pname = "aos-bazel-hub-native-build";
      workspace = hubAndWebWorkspace;
      targets = [
        "//crates/hub/aos-hub-native:package"
      ];
    };
    hub-native-package = pkgs.mkAosBazelPackage {
      pname = "aos-hub-native";
      version = "0.1.0";
      build = hub-native-build;
      packageLabel = "//crates/hub/aos-hub-native:package";
      runtimeDeps = [
        pkgs.gcc-libs
        pkgs.openssl
        pkgs.libssh2
        pkgs.sqlite
        pkgs.zstd
        pkgs.zlib
      ];
    };
    hub-and-web-wasm = pkgs.mkAosBazelBuild {
      pname = "aos-bazel-hub-and-web-wasm";
      workspace = hubAndWebWorkspace;
      bazelFlags = ["--platforms=//tools/bazel/toolchains:wasm32"];
      targets = [
        "//crates/hub/aos-hub-console:aos_hub_console_wasm"
        "//crates/hub/aos-hub-worker:aos_hub_worker_wasm"
        "//crates/registry/aos-registry-web:aos_registry_web_wasm"
      ];
    };
    hub-and-web =
      pkgs.runCommand "aos-bazel-hub-and-web-check" {
        buildDeps = [hub-and-web-tests hub-native-package hub-and-web-wasm];
      } ''
        ${hub-native-package}/bin/aos-hub --help > "$TMPDIR/aos-hub.help"
        ${hub-native-package}/bin/aos-hub-egress --help > "$TMPDIR/aos-hub-egress.help"
        grep -Fq 'Usage:' "$TMPDIR/aos-hub.help"
        grep -Fq 'Usage:' "$TMPDIR/aos-hub-egress.help"
        mkdir -p "$out"
        cp ${hub-native-package}/nix-support/bazel-package.json "$out/manifest.json"
      '';
    # Verify real first-party Rust crates compile, pass unit tests, install via
    # mkAosBazelPackage, and reuse third-party @aos_crates actions from disk cache.
    workspace-rust =
      pkgs.runCommand "aos-bazel-rust-workspace-check" {
        buildDeps = [pkgs.bazel pkgs.openjdk pkgs.python3 rust-tests];
      } ''
        if ${boot-identity-package}/bin/aos-boot-identity unexpected extra 2>"$TMPDIR/boot-id.err"; then
          echo "aos-boot-identity unexpectedly accepted invalid arguments" >&2
          exit 1
        fi
        grep -Fq 'usage:' "$TMPDIR/boot-id.err"

        mkdir -p "$TMPDIR/disk-cache" "$TMPDIR/ws-a" "$TMPDIR/ws-b"
        cp -a ${rustWorkspace.source}/. "$TMPDIR/ws-a/"
        cp -a ${rustWorkspace.source}/. "$TMPDIR/ws-b/"
        chmod -R u+w "$TMPDIR/ws-a" "$TMPDIR/ws-b"
        cp ${rustWorkspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/ws-a/MODULE.bazel.lock"
        cp ${rustWorkspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/ws-b/MODULE.bazel.lock"

        # Touch a first-party Rust source file; third-party @aos_crates compile
        # actions must still hit the shared disk cache in a fresh output base.
        printf '\n// cache reuse probe\n' >> "$TMPDIR/ws-b/crates/core/aos-core/src/lib.rs"

        ${pkgs.python3}/bin/python3 ${../../tools/bazel/launcher.py} \
          --config ${rustWorkspace.configuration} --workspace "$TMPDIR/ws-a" \
          --output-base "$TMPDIR/out-a" --nix-sandbox --cache "$TMPDIR/disk-cache" \
          -- build //crates/core/aos-core:aos_core \
          --execution_log_json_file="$TMPDIR/exec-a.json"

        ${pkgs.python3}/bin/python3 ${../../tools/bazel/launcher.py} \
          --config ${rustWorkspace.configuration} --workspace "$TMPDIR/ws-b" \
          --output-base "$TMPDIR/out-b" --nix-sandbox --cache "$TMPDIR/disk-cache" \
          -- build //crates/core/aos-core:aos_core \
          --execution_log_json_file="$TMPDIR/exec-b.json"

        ${pkgs.python3}/bin/python3 - "$TMPDIR/exec-b.json" <<'PY'
        import json, sys
        from pathlib import Path

        text = Path(sys.argv[1]).read_text()
        decoder = json.JSONDecoder()
        events = []
        while text.strip():
            text = text.lstrip()
            event, length = decoder.raw_decode(text)
            events.append(event)
            text = text[length:]

        rustc = [e for e in events if e.get("mnemonic") == "Rustc"]
        aos_core = [e for e in rustc if e.get("targetLabel") == "//crates/core/aos-core:aos_core"]
        external = [e for e in rustc if "aos_crates" in e.get("targetLabel", "")]
        if len(aos_core) != 1 or aos_core[0].get("cacheHit"):
            raise SystemExit(f"expected edited aos-core to recompile, got {aos_core}")
        if not external:
            raise SystemExit("expected third-party @aos_crates Rustc actions in execution log")
        misses = [e["targetLabel"] for e in external if not e.get("cacheHit")]
        if misses:
            raise SystemExit(f"expected all @aos_crates Rustc actions to hit disk cache, misses: {misses}")
        PY

        mkdir -p "$out"
        printf 'PASS\n' > "$out/result"
      '';
    # Self-contained cross-output-base disk cache proof that runs inside a
    # single offline Nix check without requiring host sandbox cache mounts.
    disk-cache =
      pkgs.runCommand "aos-bazel-disk-cache-check" {
        buildDeps = [pkgs.bazel pkgs.openjdk pkgs.python3];
      } ''
        mkdir -p "$TMPDIR/disk-cache" "$TMPDIR/producer-ws" "$TMPDIR/consumer-ws"
        cp -a ${workspace.source}/. "$TMPDIR/producer-ws/"
        cp -a ${workspace.source}/. "$TMPDIR/consumer-ws/"
        chmod -R u+w "$TMPDIR/producer-ws" "$TMPDIR/consumer-ws"
        cp ${workspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/producer-ws/MODULE.bazel.lock"
        cp ${workspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/consumer-ws/MODULE.bazel.lock"

        ${pkgs.python3}/bin/python3 - "$TMPDIR/consumer-ws" <<'PY'
        from pathlib import Path
        import sys

        root = Path(sys.argv[1]) / "tools/bazel/tests/fixture"
        for filename, original, replacement in [
            ("main.rs", "fixture_library::answer()", "fixture_library::answer() + 1"),
            ("main.cc", "fixture_answer()", "fixture_answer() + 1"),
        ]:
            path = root / filename
            text = path.read_text()
            if text.count(original) != 1:
                raise ValueError(f"fixture edit no longer applies: {filename}")
            path.write_text(text.replace(original, replacement))
        PY

        run_build() {
          name="$1"
          ws="$2"
          cache_arg="$3"
          out_dir="$TMPDIR/results/$name"
          mkdir -p "$out_dir/evidence"
          ${pkgs.python3}/bin/python3 ${../../tools/bazel/launcher.py} \
            --config ${workspace.configuration} --workspace "$ws" \
            --output-base "$TMPDIR/out-$name" --nix-sandbox \
            $cache_arg \
            -- build //tools/bazel/tests/fixture:package \
            --execution_log_json_file="$out_dir/evidence/execution.json" \
            --build_event_json_file="$out_dir/evidence/events.json"
          ${pkgs.python3}/bin/python3 ${../../tools/bazel/metadata/export_packages.py} \
            --events "$out_dir/evidence/events.json" --output "$out_dir/packages"
        }

        run_build producer "$TMPDIR/producer-ws" "--cache $TMPDIR/disk-cache"
        run_build consumer "$TMPDIR/consumer-ws" "--cache $TMPDIR/disk-cache"
        run_build uncached "$TMPDIR/consumer-ws" ""

        ${pkgs.python3}/bin/python3 ${../../tools/bazel/tests/verify_cache.py} \
          --producer "$TMPDIR/results/producer" \
          --consumer "$TMPDIR/results/consumer" \
          --uncached "$TMPDIR/results/uncached" \
          --output "$out"
      '';
    policy =
      pkgs.runCommand "aos-bazel-policy-checks" {
        buildDeps = [pkgs.python3];
        src = builtins.path {
          path = ../../tools/bazel;
          name = "aos-bazel-policy-tests";
          filter = path: type:
            type
            == "directory"
            && baseNameOf path != "__pycache__"
            || pkgs.lib.hasSuffix ".py" (baseNameOf path);
        };
      } ''
        PYTHONDONTWRITEBYTECODE=1 ${pkgs.python3}/bin/python3 -m unittest discover \
          -s "$src/tests" -p 'test_*.py'
        mkdir -p "$out"
        printf 'PASS\n' > "$out/result"
      '';
    all = pkgs.runCommand "aos-bazel-checks" {buildDeps = [runtime unit disk-cache workspace-rust formats-and-boot cli-and-native activation-and-accache hub-and-web policy];} ''
      mkdir -p "$out"
      printf 'PASS\n' > "$out/result"
    '';
  }
  // pkgs.lib.optionalAttrs (sharedBazelCacheDir != null) {
    cache = import ./_bazel-cache.nix {inherit pkgs workspace;};
  }
