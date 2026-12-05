##! Qualification entry points for the first-party Bazel workspace foundation.
{
  pkgs,
  crossAarch64Pkgs ? null,
  sharedBazelCacheDir ? null,
}: let
  ebpfSecurityFiles = [
    "pkgs/security/BUILD.bazel"
    "pkgs/security/aos-ebpf-lsm-policy.bpf.c"
    "pkgs/security/aos-ebpf-lsm-policy.c"
    "pkgs/security/aos-ebpf-net-policy.bpf.c"
    "pkgs/security/aos-ebpf-net-policy.c"
  ];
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
      "crates/hub/aos-hub-cutover"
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
      "crates/release/aos-advisory"
      "crates/release/aos-assessment"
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
      "crates/activation/aos-activation-bpf"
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
    extraFiles = ebpfSecurityFiles;
    analysisTargets = [
      "//crates/accache/accache:package"
      "//crates/activation/aos-activation-bpf:lsm_package"
      "//crates/activation/aos-activation-bpf:network_package"
      "//crates/activation/aos-activation-nftables:package"
      "//crates/activation/aos-activation-nix-store:package"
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
      "crates/hub/aos-hub-cutover"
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
      "crates/release/aos-assessment"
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
  crucibleWorkspace = pkgs.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = [
      "tools/bazel/toolchains"
      "tools/bazel/rules"
      "tests/crucible/fixtures"
      "crates/activation/aos-activation"
      "crates/activation/aos-activation-crucible"
      "crates/artifacts/aos-artifact-evidence"
      "crates/core/aos-core"
      "crates/crucible/crucible-campaign"
      "crates/crucible/crucible-cli"
      "crates/crucible/crucible-control-api"
      "crates/crucible/crucible-control-client"
      "crates/crucible/crucible-control-server"
      "crates/crucible/crucible-daemon"
      "crates/crucible/crucible-determinism"
      "crates/crucible/crucible-device"
      "crates/crucible/crucible-engine"
      "crates/crucible/crucible-guest"
      "crates/crucible/crucible-qemu-debug-gateway"
      "crates/crucible/crucible-qemu-host"
      "crates/crucible/crucible-qemu-plugin"
      "crates/crucible/crucible-qemu-protocol"
      "crates/crucible/crucible-qemu-shmem"
      "crates/crucible/crucible-session"
      "crates/crucible/crucible-store"
      "crates/crucible/crucible-store-s3"
      "crates/crucible/crucible-test-support"
      "crates/linux/aos-linux-project-quota"
      "crates/modules/aos-module-format"
    ];
    analysisTargets = [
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
  terraneWorkspace = pkgs.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = [
      "tools/bazel/toolchains"
      "tools/bazel/rules"
      "formal/terrane/vectors"
      "crates/linux/aos-linux-fsverity"
      "crates/linux/aos-linux-project-quota"
      "crates/linux/aos-linux-seccomp"
      "crates/terrane"
    ];
    extraFiles = ["formal/terrane/BUILD.bazel"];
    analysisTargets = [
      "//crates/terrane:package"
      "//crates/terrane/terrane-conformance:completeness_gate"
      "//crates/terrane/terrane-host-ipc:unix_ipc"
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
        "//crates/hub/aos-hub-cutover:aos_hub_cutover_test"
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
        "//crates/release/aos-advisory:aos_advisory_test"
        "//crates/release/aos-assessment:aos_assessment_test"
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
        "//crates/activation/aos-activation-bpf:aos_activation_bpf_test"
        "//crates/activation/aos-activation-config-files:aos_activation_config_files_test"
        "//crates/activation/aos-activation-filesystem:aos_activation_filesystem_test"
        "//crates/activation/aos-activation-kubernetes:aos_activation_kubernetes_test"
        "//crates/activation/aos-activation-nftables:aos_activation_nftables_test"
        "//crates/activation/aos-activation-nix-store:aos_activation_nix_store_test"
        "//crates/activation/aos-activation-storage:aos_activation_storage_test"
        "//crates/activation/aos-activation-sysctl:aos_activation_sysctl_test"
        "//crates/activation/aos-activation-systemd:aos_activation_systemd_test"
        "//crates/activation/aos-activation-systemd:aos_systemd_credential_encrypt_test"
        "//crates/activation/aos-activation-systemd:aos_systemd_native_resource_provider_test"
      ];
    };
    activation-and-accache-build = pkgs.mkAosBazelBuild {
      pname = "aos-bazel-activation-and-accache-build";
      workspace = activationAndAccacheWorkspace;
      targets = [
        "//crates/accache/accache:package"
        "//crates/activation/aos-activation-bpf:lsm_package"
        "//crates/activation/aos-activation-bpf:network_package"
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
        "//crates/crucible/crucible-qemu-debug-gateway:crucible_debug_gateway_bin_test"
        "//crates/crucible/crucible-qemu-debug-gateway:crucible_qemu_debug_gateway_test"
        "//crates/crucible/crucible-qemu-host:crucible_qemu_host_test"
        "//crates/crucible/crucible-qemu-plugin:crucible_qemu_plugin_test"
        "//crates/crucible/crucible-qemu-protocol:crucible_qemu_protocol_test"
        "//crates/crucible/crucible-qemu-shmem:crucible_qemu_shmem_test"
        "//crates/crucible/crucible-session:crucible_session_test"
        "//crates/crucible/crucible-store:crucible_store_test"
        "//crates/crucible/crucible-store-s3:crucible_store_s3_test"
        "//crates/crucible/crucible-test-support:crucible_test_support_test"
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
        cat > "$TMPDIR/ws/license_probe/BUILD.bazel" <<'BUILD'
        load("//tools/bazel/rules:compile.bzl", "rust_library")
        load("//tools/bazel/rules:license.bzl", "aos_license_check")

        rust_library(
            name = "apache_links_gpl",
            srcs = ["lib.rs"],
            crate_root = "lib.rs",
            license_domain = "apache-host",
            deps = ["//crates/crucible/crucible-qemu-debug-gateway:crucible_qemu_debug_gateway"],
        )

        aos_license_check(
            name = "check_apache_links_gpl",
            license_domain = "apache-host",
            roots = [":apache_links_gpl"],
        )

        rust_library(
            name = "permissive_links_apache",
            srcs = ["lib.rs"],
            crate_root = "lib.rs",
            license_domain = "permissive-protocol",
            deps = ["//crates/crucible/crucible-determinism:crucible_determinism"],
        )

        aos_license_check(
            name = "check_permissive_links_apache",
            license_domain = "permissive-protocol",
            roots = [":permissive_links_apache"],
        )

        rust_library(
            name = "permissive_links_gpl",
            srcs = ["lib.rs"],
            crate_root = "lib.rs",
            license_domain = "permissive-protocol",
            deps = ["//crates/crucible/crucible-qemu-debug-gateway:crucible_qemu_debug_gateway"],
        )

        aos_license_check(
            name = "check_permissive_links_gpl",
            license_domain = "permissive-protocol",
            roots = [":permissive_links_gpl"],
        )

        rust_library(
            name = "gpl_links_apache",
            srcs = ["lib.rs"],
            crate_root = "lib.rs",
            license_domain = "gpl-qemu",
            deps = ["//crates/crucible/crucible-determinism:crucible_determinism"],
        )

        aos_license_check(
            name = "check_gpl_links_apache",
            license_domain = "gpl-qemu",
            roots = [":gpl_links_apache"],
        )

        rust_library(
            name = "gpl_links_apache_crate",
            srcs = ["lib.rs"],
            crate_root = "lib.rs",
            license_domain = "gpl-qemu",
            deps = ["@aos_crates//:ciborium"],
        )

        aos_license_check(
            name = "check_gpl_links_apache_crate",
            license_domain = "gpl-qemu",
            roots = [":gpl_links_apache_crate"],
        )
        BUILD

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
    terrane-tests = pkgs.mkAosBazelCheck {
      pname = "aos-bazel-terrane-tests";
      workspace = terraneWorkspace;
      targets = [
        "//crates/linux/aos-linux-fsverity:aos_linux_fsverity_test"
        "//crates/linux/aos-linux-project-quota:aos_linux_project_quota_test"
        "//crates/linux/aos-linux-seccomp:aos_linux_seccomp_test"
        "//crates/terrane/terrane-authz:terrane_authz_test"
        "//crates/terrane/terrane-cache-core:terrane_cache_core_test"
        "//crates/terrane/terrane-cached:terrane_cached_test"
        "//crates/terrane/terrane-cbor:terrane_cbor_test"
        "//crates/terrane/terrane-checkout:terrane_checkout_test"
        "//crates/terrane/terrane-cli:cli_e2e_test"
        "//crates/terrane/terrane-cli:terrane_cli_test"
        "//crates/terrane/terrane-config:terrane_config_test"
        "//crates/terrane/terrane-conformance:terrane_conformance_test"
        "//crates/terrane/terrane-conformance:pr3_vectors"
        "//crates/terrane/terrane-conformance:pr4_vectors"
        "//crates/terrane/terrane-conformance:pr5_vectors"
        "//crates/terrane/terrane-conformance:pr6_vectors"
        "//crates/terrane/terrane-conformance:pr7_vectors"
        "//crates/terrane/terrane-conformance:pr8_vectors"
        "//crates/terrane/terrane-conformance:pr9_vectors"
        "//crates/terrane/terrane-conformance:pr10_vectors"
        "//crates/terrane/terrane-conformance:completeness_gate"
        "//crates/terrane/terrane-core:terrane_core_test"
        "//crates/terrane/terrane-edge:terrane_edge_test"
        "//crates/terrane/terrane-format:terrane_format_test"
        "//crates/terrane/terrane-fuse:terrane_fuse_test"
        "//crates/terrane/terrane-gc:terrane_gc_test"
        "//crates/terrane/terrane-host-ipc:terrane_host_ipc_test"
        "//crates/terrane/terrane-host-ipc:unix_ipc"
        "//crates/terrane/terrane-host-model:terrane_host_model_test"
        "//crates/terrane/terrane-index:terrane_index_test"
        "//crates/terrane/terrane-jobs:terrane_jobs_test"
        "//crates/terrane/terrane-mount:terrane_mount_test"
        "//crates/terrane/terrane-nar:terrane_nar_test"
        "//crates/terrane/terrane-pack:terrane_pack_test"
        "//crates/terrane/terrane-procedure:terrane_procedure_test"
        "//crates/terrane/terrane-publish:terrane_publish_test"
        "//crates/terrane/terrane-seal:terrane_seal_test"
        "//crates/terrane/terrane-store:terrane_store_test"
        "//crates/terrane/terrane-surfaces:terrane_surfaces_test"
        "//crates/terrane/terrane-tiers:terrane_tiers_test"
        "//crates/terrane/terrane-trust:terrane_trust_test"
        "//crates/terrane/terrane-wire:terrane_wire_test"
        "//crates/terrane/terraned:gateway_http_test"
        "//crates/terrane/terraned:terraned_test"
      ];
    };
    terrane-build = pkgs.mkAosBazelBuild {
      pname = "aos-bazel-terrane-build";
      workspace = terraneWorkspace;
      bazelFlags = ["-c" "opt"];
      targets = ["//crates/terrane:package"];
    };
    terrane-package = pkgs.mkAosBazelPackage {
      pname = "terrane";
      version = "0.1.0";
      build = terrane-build;
      packageLabel = "//crates/terrane:package";
      runtimeDeps = [pkgs.gcc-libs pkgs.zstd];
    };
    terrane =
      pkgs.runCommand "aos-bazel-terrane-check" {
        buildDeps = [terrane-tests terrane-package];
      } ''
        for bin in terrane-job terraned terrane-gc terrane-cached terrane-seal terrane-fuse; do
          ${terrane-package}/bin/"$bin" --help > "$TMPDIR/$bin.help"
          grep -Fq 'Usage:' "$TMPDIR/$bin.help"
        done
        rc=0
        ${terrane-package}/bin/terrane not-a-command > "$TMPDIR/terrane.out" 2> "$TMPDIR/terrane.err" || rc=$?
        test "$rc" -eq 2
        mkdir -p "$out"
        cp ${terrane-package}/nix-support/bazel-package.json "$out/manifest.json"
      '';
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
          ${pkgs.python3}/bin/python3 - ${cross-aarch64-build}/packages ${pkgs.binutils}/bin/readelf <<'PY'
          import json
          import subprocess
          import sys
          from pathlib import Path

          packages_dir = Path(sys.argv[1])
          readelf = sys.argv[2]
          expected_bins = {
              "bin/cpp-fixture",
              "bin/rust-fixture",
              "bin/aos-boot-identity",
          }
          found = set()
          for manifest_path in sorted(packages_dir.glob("*/manifest.json")):
              manifest = json.loads(manifest_path.read_text())
              for item in manifest["artifacts"]:
                  dest = item["destination"]
                  if dest in expected_bins:
                      artifact = manifest_path.parent / "files" / dest
                      header = subprocess.check_output([readelf, "-h", str(artifact)], text=True)
                      if "AArch64" not in header:
                          raise SystemExit(f"expected AArch64 ELF for {dest}, got:\n{header}")
                      found.add(dest)
          if found != expected_bins:
              raise SystemExit(f"missing expected cross artifacts: {sorted(expected_bins - found)}")
          PY
        ''}

        mkdir -p "$out"
        printf 'PASS\n' > "$out/result"
      '';
    dev-parity-workspace = pkgs.mkAosBazelWorkspace {
      root = ../..;
      sourceDirectories = [
        "api/proto"
        "tools/bazel/metadata"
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
        "crates/boot/aos-platform-metadata"
        "crates/boot/aos-recovery"
        "crates/boot/aos-storage-layout"
        "crates/cli/aos-cli"
        "crates/cli/aos-cli-ui"
        "crates/cli/aos-closure-analysis"
        "crates/cli/aos-nix-docs"
        "crates/core/aos-core"
        "crates/crucible/crucible-qemu-protocol"
        "crates/crucible/crucible-test-support"
        "crates/hub/aos-hub-api"
        "crates/hub/aos-hub-client"
        "crates/hub/aos-hub-cutover"
        "crates/linux/aos-linux-project-quota"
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
        "crates/release/aos-advisory"
        "crates/release/aos-assessment"
        "crates/release/aos-image-finalizer"
        "crates/release/aos-package-maintenance"
        "crates/release/aos-release-coordinator"
        "crates/release/aos-release-format"
        "crates/transfer/aos-transfer"
      ];
      analysisTargets = [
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

        ${pkgs.python3}/bin/python3 - "$TMPDIR/rust-project.json" "$TMPDIR/ws" <<'PY'
        import json
        import sys
        from pathlib import Path

        project = json.loads(Path(sys.argv[1]).read_text())
        ws = Path(sys.argv[2]).resolve()
        sysroot = Path(project["sysroot"])
        sysroot_src = Path(project["sysroot_src"])
        assert sysroot.is_dir(), f"missing sysroot: {sysroot}"
        assert sysroot_src.is_dir(), f"missing sysroot_src: {sysroot_src}"
        assert (sysroot_src / "core/src/lib.rs").is_file(), f"missing core lib.rs under {sysroot_src}"

        crates = project["crates"]
        by_name = {c["display_name"]: c for c in crates}
        for name in ["aos_core", "aos_build_api", "aos_boot_identity"]:
            assert name in by_name, f"missing workspace crate {name} in rust-project.json"
            entry = by_name[name]
            assert entry["is_workspace_member"], f"expected {name} to be workspace member"
            assert Path(entry["root_module"]).is_file(), f"missing root_module for {name}: {entry['root_module']}"
            assert entry["root_module"].startswith(str(ws)), f"root_module not under workspace: {entry['root_module']}"

        assert by_name["aos_build_api"]["env"].get("OUT_DIR"), "expected build-script OUT_DIR on aos_build_api"
        assert any(c.get("is_proc_macro") and c.get("proc_macro_dylib_path") for c in crates), \
            "expected proc-macro crate with dylib path in rust-project.json"
        for crate in crates:
            for dep in crate["deps"]:
                assert 0 <= dep["crate"] < len(crates), f"out-of-range dep index in {crate['display_name']}: {dep}"
        PY

        mkdir -p "$out"
        cp "$TMPDIR/rust-project.json" "$out/rust-project.json"
      '';
    reapi-workspace = pkgs.mkAosBazelWorkspace {
      root = ../..;
      sourceDirectories = [
        "tools/bazel/toolchains"
        "tools/bazel/rules"
        "crates/packages/aos-reapi-local"
      ];
      analysisTargets = [
        "//crates/packages/aos-reapi-local:aos_reapi_local_clippy"
        "//crates/packages/aos-reapi-local:aos_reapi_local_doc"
        "//crates/packages/aos-reapi-local:package"
      ];
    };
    reapi-unit-tests = pkgs.mkAosBazelCheck {
      pname = "aos-bazel-reapi-unit-tests";
      workspace = reapi-workspace;
      targets = [
        "//crates/packages/aos-reapi-local:aos_reapi_local_test"
        "//crates/packages/aos-reapi-local:aos_reapi_local_doc_test"
      ];
    };
    reapi-lint-and-doc = pkgs.mkAosBazelBuild {
      pname = "aos-bazel-reapi-lint-and-doc";
      workspace = reapi-workspace;
      targets = [
        "//crates/packages/aos-reapi-local:aos_reapi_local_clippy"
        "//crates/packages/aos-reapi-local:aos_reapi_local_doc"
      ];
    };
    local-reapi =
      pkgs.runCommand "aos-bazel-local-reapi-check" {
        buildDeps = [
          pkgs.bazel
          pkgs.openjdk
          pkgs.python3
          pkgs.aos-reapi-local
          reapi-unit-tests
          reapi-lint-and-doc
        ];
      } ''
        mkdir -p "$TMPDIR/reapi-cache" "$TMPDIR/producer-ws" "$TMPDIR/consumer-ws" "$TMPDIR/exec-ws"
        cp -a ${workspace.source}/. "$TMPDIR/producer-ws/"
        cp -a ${workspace.source}/. "$TMPDIR/consumer-ws/"
        cp -a ${workspace.source}/. "$TMPDIR/exec-ws/"
        chmod -R u+w "$TMPDIR/producer-ws" "$TMPDIR/consumer-ws" "$TMPDIR/exec-ws"
        cp ${workspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/producer-ws/MODULE.bazel.lock"
        cp ${workspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/consumer-ws/MODULE.bazel.lock"
        cp ${workspace.preparedLock}/MODULE.bazel.lock "$TMPDIR/exec-ws/MODULE.bazel.lock"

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

        sock="$TMPDIR/reapi.sock"
        ${pkgs.aos-reapi-local}/bin/aos-reapi-local \
          --socket "$sock" \
          --cache-dir "$TMPDIR/reapi-cache" \
          --enable-execution \
          --jobs 4 \
          >"$TMPDIR/reapi.log" 2>&1 &
        reapi_pid=$!
        trap 'kill "$reapi_pid" 2>/dev/null || true; wait "$reapi_pid" 2>/dev/null || true' EXIT

        for _ in $(seq 1 100); do
          test -S "$sock" && break
          kill -0 "$reapi_pid" 2>/dev/null || { cat "$TMPDIR/reapi.log" >&2; exit 1; }
          sleep 0.05
        done
        test -S "$sock"

        run_build() {
          name="$1"
          ws="$2"
          extra_args="$3"
          out_dir="$TMPDIR/results/$name"
          mkdir -p "$out_dir/evidence"
          ${pkgs.python3}/bin/python3 ${../../tools/bazel/launcher.py} \
            --config ${workspace.configuration} --workspace "$ws" \
            --output-base "$TMPDIR/out-$name" --nix-sandbox \
            $extra_args \
            -- build //tools/bazel/tests/fixture:package \
            --execution_log_json_file="$out_dir/evidence/execution.json" \
            --build_event_json_file="$out_dir/evidence/events.json"
          ${pkgs.python3}/bin/python3 ${../../tools/bazel/metadata/export_packages.py} \
            --events "$out_dir/evidence/events.json" --output "$out_dir/packages"
        }

        # 1. Verify remote cache (--remote_cache=unix://...) hit reuse and exact outputs.
        run_build producer "$TMPDIR/producer-ws" "--remote-socket $sock"
        run_build consumer "$TMPDIR/consumer-ws" "--remote-socket $sock"
        run_build uncached "$TMPDIR/consumer-ws" ""

        ${pkgs.python3}/bin/python3 ${../../tools/bazel/tests/verify_cache.py} \
          --producer "$TMPDIR/results/producer" \
          --consumer "$TMPDIR/results/consumer" \
          --uncached "$TMPDIR/results/uncached" \
          --output "$TMPDIR/cache-verify"

        # 2. Verify remote execution (--remote_executor=unix://...) on a fresh CAS.
        kill "$reapi_pid" 2>/dev/null || true
        wait "$reapi_pid" 2>/dev/null || true
        rm -rf "$TMPDIR/reapi-cache-exec" "$sock"
        mkdir -p "$TMPDIR/reapi-cache-exec"

        ${pkgs.aos-reapi-local}/bin/aos-reapi-local \
          --socket "$sock" \
          --cache-dir "$TMPDIR/reapi-cache-exec" \
          --enable-execution \
          --jobs 4 \
          >"$TMPDIR/reapi-exec.log" 2>&1 &
        reapi_pid=$!

        for _ in $(seq 1 100); do
          test -S "$sock" && break
          kill -0 "$reapi_pid" 2>/dev/null || { cat "$TMPDIR/reapi-exec.log" >&2; exit 1; }
          sleep 0.05
        done
        test -S "$sock"

        run_build remote-exec-1 "$TMPDIR/exec-ws" "--remote-socket $sock --remote-exec"
        run_build remote-exec-2 "$TMPDIR/exec-ws" "--remote-socket $sock --remote-exec"

        ${pkgs.python3}/bin/python3 - \
          "$TMPDIR/results/remote-exec-1" \
          "$TMPDIR/results/remote-exec-2" <<'PY'
        import json
        import subprocess
        import sys
        from pathlib import Path

        def load_events(path: Path) -> list[dict]:
            text = path.read_text()
            decoder = json.JSONDecoder()
            events = []
            while text.strip():
                text = text.lstrip()
                event, length = decoder.raw_decode(text)
                events.append(event)
                text = text[length:]
            return events

        first_dir = Path(sys.argv[1])
        second_dir = Path(sys.argv[2])
        first_events = load_events(first_dir / "evidence/execution.json")
        second_events = load_events(second_dir / "evidence/execution.json")

        remote_runs = [e for e in first_events if e.get("runner") == "remote"]
        assert remote_runs, f"expected actions executed with runner=remote, got runners={ {e.get('runner') for e in first_events} }"

        second_hits = [e for e in second_events if e.get("cacheHit") and e.get("mnemonic") in {"Rustc", "CppCompile", "CppLink"}]
        assert second_hits, "expected remote cache hits on second remote-exec build"

        manifests = list((first_dir / "packages").glob("*/manifest.json"))
        assert len(manifests) == 1, f"expected one fixture package, got {manifests}"
        pkg_files = manifests[0].parent / "files"
        for binary in ["bin/rust-fixture", "bin/cpp-fixture"]:
            out = subprocess.check_output([str(pkg_files / binary)], text=True).strip()
            assert out == "answer=42", f"unexpected output from {binary}: {out!r}"
        PY

        mkdir -p "$out"
        printf 'PASS\n' > "$out/result"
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
    all = pkgs.runCommand "aos-bazel-checks" {buildDeps = [runtime unit disk-cache workspace-rust formats-and-boot cli-and-native activation-and-accache hub-and-web crucible terrane cross-static-ebpf dev-parity local-reapi policy];} ''
      mkdir -p "$out"
      printf 'PASS\n' > "$out/result"
    '';
  }
  // pkgs.lib.optionalAttrs (sharedBazelCacheDir != null) {
    cache = import ./_bazel-cache.nix {inherit pkgs workspace;};
  }
