##! Fixture and first-party Rust workspace Bazel build/test suites.
{
  pkgs,
  workspaces,
}: let
  inherit
    (workspaces)
    workspace
    rustWorkspace
    formatsAndBootWorkspace
    cliWorkspace
    activationAndAccacheWorkspace
    hubAndWebWorkspace
    terraneWorkspace
    ;
in rec {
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
      "//crates/core/aos-archive:aos_archive_test"
      "//crates/core/aos-core:aos_core_test"
      "//crates/core/aos-crypto:aos_crypto_test"
      "//crates/core/aos-proc:aos_proc_test"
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
      "//crates/core/aos-http:aos_http_test"
      "//crates/hub/aos-hub-api:aos_hub_api_test"
      "//crates/hub/aos-hub-client:aos_hub_client_test"
      "//crates/linux/aos-systemd-client:aos_systemd_client_test"
      "//crates/nix/aos-nix:aos_nix_test"
      "//crates/packages/aos-build-api:aos_build_api_test"
      "//crates/packages/aos-build-client:aos_build_client_test"
      "//crates/packages/aos-build-server:aos_build_server_test"
      "//crates/packages/aos-deployment:aos_deployment_session_test"
      "//crates/packages/aos-deployment:aos_deployment_test"
      "//crates/packages/aos-image-rollout:aos_image_rollout_test"
      "//crates/packages/aos-nix-cache:aos_nix_cache_test"
      "//crates/packages/aos-package-attestation:aos_package_attestation_test"
      "//crates/packages/aos-package-docs-lsp:aos_package_docs_lsp_test"
      "//crates/packages/aos-package-manager:aos_package_manager_test"
      "//crates/registry/aos-registry-authoring:aos_registry_authoring_test"
      "//crates/registry/aos-registry-client:aos_registry_client_test"
      "//crates/release/aos-advisory:aos_advisory_test"
      "//crates/release/aos-assessment:aos_assessment_test"
      "//crates/release/aos-maintain-engine:aos_maintain_engine_test"
      "//crates/release/aos-package-maintenance:aos_package_maintenance_test"
      "//crates/release/aos-release-coordinator:aos_release_coordinator_test"
      "//crates/release/aos-release-engine:aos_release_engine_test"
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
    bazelFlags = [
      "-c"
      "opt"
      "--@rules_rust//rust/settings:extra_rustc_flag=-Cdebug-assertions=on"
    ];
    targets = [
      "//crates/hub/aos-hub-upload:aos_hub_upload_test"
      "//crates/hub/aos-hub-db:aos_hub_db_test"
      "//crates/hub/aos-hub-model:aos_hub_model_test"
      "//crates/hub/aos-hub-model:formal_conformance_vectors"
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
    bazelFlags = [
      "-c"
      "opt"
      "--platforms=//tools/bazel/toolchains:wasm32"
      "--@rules_rust//rust/settings:lto=fat"
      "--@rules_rust//rust/settings:codegen_units=1"
      "--@rules_rust//rust/settings:extra_rustc_flag=-Copt-level=z"
      "--@rules_rust//rust/settings:extra_rustc_flag=-Cpanic=abort"
      "--@rules_rust//rust/settings:extra_rustc_flag=-Cstrip=symbols"
    ];
    targets = [
      "//crates/hub/aos-hub-upload:aos_hub_upload_wasm"
      "//crates/hub/aos-hub-upload:wasm_size_budget"
      "//crates/hub/aos-hub-worker:aos_hub_worker_wasm_hybrid"
      "//crates/hub/aos-hub-worker:wasm_hybrid_size_budget"
      "//crates/hub/aos-hub-worker:aos_hub_worker_wasm"
      "//crates/hub/aos-hub-worker:wasm_size_budget"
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
  terrane-tests = pkgs.mkAosBazelCheck {
    pname = "aos-bazel-terrane-tests";
    workspace = terraneWorkspace;
    bazelFlags = [
      "--test_env=SSL_CERT_FILE=${pkgs.ca-certificates}/etc/ssl/certs/ca-certificates.crt"
    ];
    targets = [
      "//crates/linux/aos-linux-fsverity:aos_linux_fsverity_test"
      "//crates/linux/aos-linux-project-quota:aos_linux_project_quota_test"
      "//crates/linux/aos-linux-seccomp:aos_linux_seccomp_test"
      "//crates/terrane/terrane-authz:terrane_authz_test"
      "//crates/terrane/terrane-bench:regression_gates"
      "//crates/terrane/terrane-bench:terrane_bench_test"
      "//crates/terrane/terrane-cache-core:terrane_cache_core_test"
      "//crates/terrane/terrane-cached:terrane_cached_bin_test"
      "//crates/terrane/terrane-cached:terrane_cached_test"
      "//crates/terrane/terrane-catalog:terrane_catalog_test"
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
      "//crates/terrane/terrane-compact:terrane_compact_bin_test"
      "//crates/terrane/terrane-compact:terrane_compact_test"
      "//crates/terrane/terrane-conformance:pr9_vectors"
      "//crates/terrane/terrane-conformance:pr10_vectors"
      "//crates/terrane/terrane-conformance:catalog_vectors"
      "//crates/terrane/terrane-conformance:capability_audit"
      "//crates/terrane/terrane-conformance:completeness_gate"
      "//crates/terrane/terrane-conformance:daemon_conformance"
      "//crates/terrane/terrane-core:terrane_core_test"
      "//crates/terrane/terrane-edge:terrane_edge_test"
      "//crates/terrane/terrane-format:terrane_format_test"
      "//crates/terrane/terrane-fuse:terrane_fuse_bin_test"
      "//crates/terrane/terrane-fuse:terrane_fuse_test"
      "//crates/terrane/terrane-gc:terrane_gc_bin_test"
      "//crates/terrane/terrane-gc:terrane_gc_test"
      "//crates/terrane/terrane-host-ipc:terrane_host_ipc_test"
      "//crates/terrane/terrane-host-ipc:unix_ipc"
      "//crates/terrane/terrane-host-model:terrane_host_model_test"
      "//crates/terrane/terrane-index:terrane_index_test"
      "//crates/terrane/terrane-jobs:terrane_job_bin_test"
      "//crates/terrane/terrane-jobs:terrane_jobs_test"
      "//crates/terrane/terrane-mount:terrane_mount_test"
      "//crates/terrane/terrane-nar:terrane_nar_test"
      "//crates/terrane/terrane-pack:terrane_pack_test"
      "//crates/terrane/terrane-procedure:terrane_procedure_test"
      "//crates/terrane/terrane-sdk:sdk_pr3_features_test"
      "//crates/terrane/terrane-sdk:sdk_public_api_test"
      "//crates/terrane/terrane-sdk:terrane_sdk_clippy"
      "//crates/terrane/terrane-sdk:terrane_sdk_doc"
      "//crates/terrane/terrane-sdk:terrane_sdk_doc_test"
      "//crates/terrane/terrane-sdk:terrane_sdk_test"
      "//crates/terrane/terrane-seal:terrane_seal_test"
      "//crates/terrane/terrane-store:s3_live"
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
      for bin in terrane-job terraned terrane-gc terrane-compact terrane-cached terrane-seal terrane-fuse; do
        ${terrane-package}/bin/"$bin" --help > "$TMPDIR/$bin.help"
        grep -Fq 'Usage:' "$TMPDIR/$bin.help"
      done
      rc=0
      ${terrane-package}/bin/terrane not-a-command > "$TMPDIR/terrane.out" 2> "$TMPDIR/terrane.err" || rc=$?
      test "$rc" -eq 2
      mkdir -p "$out"
      cp ${terrane-package}/nix-support/bazel-package.json "$out/manifest.json"
    '';
}
