##! Shared Bazel workspace definitions for the first-party build qualification suite.
{pkgs}: let
  ebpfSecurityFiles = [
    "pkgs/security/BUILD.bazel"
    "pkgs/security/aos-ebpf-lsm-policy.bpf.c"
    "pkgs/security/aos-ebpf-lsm-policy.c"
    "pkgs/security/aos-ebpf-net-policy.bpf.c"
    "pkgs/security/aos-ebpf-net-policy.c"
  ];
in {
  workspace = pkgs.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = ["tools/bazel/toolchains" "tools/bazel/rules" "tools/bazel/tests/fixture"];
  };

  rustWorkspace = pkgs.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = [
      "tools/bazel/toolchains"
      "tools/bazel/rules"
      "crates/core/aos-archive"
      "crates/core/aos-core"
      "crates/core/aos-crypto"
      "crates/core/aos-fs"
      "crates/core/aos-proc"
      "crates/boot/aos-boot-identity"
      "crates/linux/aos-linux-project-quota"
      "crates/artifacts/aos-nar"
    ];
    analysisTargets = [
      "//crates/core/aos-archive:aos_archive_full"
      "//crates/core/aos-core:aos_core"
      "//crates/core/aos-crypto:aos_crypto"
      "//crates/core/aos-proc:aos_proc"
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
      "crates/core/aos-archive"
      "crates/core/aos-core"
      "crates/core/aos-crypto"
      "crates/core/aos-proc"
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
      "crates/core/aos-archive"
      "crates/core/aos-core"
      "crates/core/aos-crypto"
      "crates/core/aos-fs"
      "crates/core/aos-http"
      "crates/core/aos-proc"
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
      "crates/packages/aos-image-rollout"
      "crates/packages/aos-nix-cache"
      "crates/packages/aos-package-attestation"
      "crates/packages/aos-package-docs-lsp"
      "crates/packages/aos-package-manager"
      "crates/registry/aos-registry-authoring"
      "crates/registry/aos-registry-client"
      "crates/registry/aos-registry-format"
      "crates/release/aos-advisory"
      "crates/release/aos-assessment"
      "crates/release/aos-image-finalizer"
      "crates/release/aos-maintain-engine"
      "crates/release/aos-package-maintenance"
      "crates/release/aos-release-coordinator"
      "crates/release/aos-release-engine"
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
      "crates/core/aos-archive"
      "crates/core/aos-core"
      "crates/core/aos-proc"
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
      "formal/hub/vectors"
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
      "crates/core/aos-archive"
      "crates/core/aos-core"
      "crates/core/aos-crypto"
      "crates/core/aos-fs"
      "crates/core/aos-http"
      "crates/core/aos-proc"
      "crates/hub/aos-hub-api"
      "crates/hub/aos-hub-client"
      "crates/hub/aos-hub-console"
      "crates/hub/aos-hub-db"
      "crates/hub/aos-hub-model"
      "crates/hub/aos-hub-native"
      "crates/hub/aos-hub-service"
      "crates/hub/aos-hub-ui"
      "crates/hub/aos-hub-upload"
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
      "//crates/hub/aos-hub-upload:aos_hub_upload"
      "//crates/hub/aos-hub-worker:aos_hub_worker"
      "//crates/registry/aos-registry-web:aos_registry_web"
    ];
  };

  crucibleWorkspace = pkgs.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = [
      "formal/crucible/vectors"
      "tools/bazel/toolchains"
      "tools/bazel/rules"
      "tests/crucible/fixtures"
      "crates/activation/aos-activation"
      "crates/activation/aos-activation-crucible"
      "crates/artifacts/aos-artifact-evidence"
      "crates/core/aos-core"
      "crates/core/aos-crypto"
      "crates/core/aos-fs"
      "crates/core/aos-http"
      "crates/core/aos-proc"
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
      "crates/crucible/crucible-node-format"
      "crates/crucible/crucible-node-transport"
      "crates/crucible/crucible-qemu-debug-gateway"
      "crates/crucible/crucible-qemu-host"
      "crates/crucible/crucible-qemu-plugin"
      "crates/crucible/crucible-qemu-protocol"
      "crates/crucible/crucible-qemu-shmem"
      "crates/crucible/crucible-ram"
      "crates/crucible/crucible-session"
      "crates/crucible/crucible-sqlite-heap"
      "crates/crucible/crucible-store"
      "crates/crucible/crucible-store-s3"
      "crates/crucible/crucible-symbolize"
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
      "//crates/crucible/crucible-store:crucible_store"
    ];
  };

  devParityWorkspace = pkgs.mkAosBazelWorkspace {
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
      "crates/core/aos-archive"
      "crates/core/aos-core"
      "crates/core/aos-crypto"
      "crates/core/aos-fs"
      "crates/core/aos-http"
      "crates/core/aos-proc"
      "crates/crucible/crucible-qemu-protocol"
      "crates/crucible/crucible-test-support"
      "crates/hub/aos-hub-api"
      "crates/hub/aos-hub-client"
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
      "crates/packages/aos-image-rollout"
      "crates/packages/aos-nix-cache"
      "crates/packages/aos-package-attestation"
      "crates/packages/aos-package-docs-lsp"
      "crates/packages/aos-package-manager"
      "crates/registry/aos-registry-authoring"
      "crates/registry/aos-registry-client"
      "crates/registry/aos-registry-format"
      "crates/release/aos-advisory"
      "crates/release/aos-assessment"
      "crates/release/aos-image-finalizer"
      "crates/release/aos-maintain-engine"
      "crates/release/aos-package-maintenance"
      "crates/release/aos-release-coordinator"
      "crates/release/aos-release-engine"
      "crates/release/aos-release-format"
      "crates/transfer/aos-transfer"
    ];
    analysisTargets = [
      "//crates/artifacts/aos-nar:aos_nar_clippy"
      "//crates/artifacts/aos-nar:aos_nar_doc"
      "//crates/boot/aos-boot-identity:aos_boot_identity_clippy"
      "//crates/boot/aos-boot-identity:aos_boot_identity_doc"
      "//crates/cli/aos-cli:aos_cli_doc"
      "//crates/core/aos-archive:aos_archive_clippy"
      "//crates/core/aos-archive:aos_archive_doc"
      "//crates/core/aos-core:aos_core_clippy"
      "//crates/core/aos-core:aos_core_doc"
      "//crates/core/aos-crypto:aos_crypto_clippy"
      "//crates/core/aos-crypto:aos_crypto_doc"
      "//crates/core/aos-proc:aos_proc_clippy"
      "//crates/core/aos-proc:aos_proc_doc"
      "//crates/crucible/crucible-qemu-protocol:crucible_qemu_protocol_clippy"
      "//crates/crucible/crucible-qemu-protocol:crucible_qemu_protocol_doc"
      "//crates/packages/aos-build-api:aos_build_api_clippy"
      "//crates/packages/aos-build-api:aos_build_api_doc"
      "//crates/packages/aos-nix-cache:aos_nix_cache_doc"
    ];
  };

  reapiWorkspace = pkgs.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = [
      "tools/bazel/toolchains"
      "tools/bazel/rules"
      "crates/core/aos-core"
      "crates/core/aos-proc"
      "crates/packages/aos-reapi-local"
    ];
    analysisTargets = [
      "//crates/packages/aos-reapi-local:aos_reapi_local_clippy"
      "//crates/packages/aos-reapi-local:aos_reapi_local_doc"
      "//crates/packages/aos-reapi-local:package"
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
      "crates/sandbox"
      "crates/terrane"
    ];
    extraFiles = [
      "formal/terrane/BUILD.bazel"
      "formal/terrane/Terrane/Programs.lean"
      "pkgs/tools/_terrane/BUILD.bazel"
      "pkgs/tools/_terrane/module.nix"
    ];
    analysisTargets = [
      "//crates/terrane:package"
      "//crates/terrane/terrane-conformance:completeness_gate"
      "//crates/terrane/terrane-host-ipc:unix_ipc"
      "//crates/terrane/terrane-sdk:terrane_sdk_clippy"
      "//crates/terrane/terrane-sdk:terrane_sdk_doc"
      "//crates/terrane/terrane-sdk:terrane_sdk_doc_test"
      "//crates/terrane/terrane-sdk:terrane_sdk_test"
    ];
  };
}
