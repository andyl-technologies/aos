##! Shared first-party Bazel interfaces; upstream Bazel builders remain separate.
{
  pkgs,
  lib,
  aosWorkspaceVendor,
  addBuilderOverrides,
  sharedBazelCacheDir ? null,
  sharedBazelRemoteSocket ? null,
  sharedBazelRemoteExec ? false,
}: rec {
  mkAosBazelToolchains = import ./toolchains.nix {inherit pkgs lib;};
  mkAosBazelCrossToolchains = import ./cross-toolchains.nix {inherit pkgs lib;};
  mkAosBazelBpfTools = import ./bpf-tools.nix {inherit pkgs lib;};
  mkAosBazelNativeLibraries = import ./native-libraries.nix {inherit pkgs lib;};
  mkAosBazelStaticLibraries = import ./static-libraries.nix {inherit pkgs lib;};
  mkAosBazelCargoDeps = import ./cargo-deps.nix {
    inherit pkgs lib;
    defaultCargoVendor = aosWorkspaceVendor;
  };
  aosBazelModules = import ./modules.nix {inherit pkgs lib;};
  aosBazelToolchains = mkAosBazelToolchains {};
  aosBazelCrates = let
    # Constant parallelism settings keep cargo_build_script action cache keys
    # deterministic across hosts while avoiding rules_rust's NUM_JOBS=1 default
    # for C/assembly *-sys crates.
    parallelBuildScriptEnv = {
      NUM_JOBS = "16";
      CMAKE_BUILD_PARALLEL_LEVEL = "16";
    };
  in
    mkAosBazelCargoDeps {
      licenseDomain = "spdx";
      annotations = {
        "aws-lc-rs *" = {
          build_script_env = parallelBuildScriptEnv;
        };
        "aws-lc-sys *" = {
          build_script_env = parallelBuildScriptEnv;
        };
        "blake3 *" = {
          build_script_env = parallelBuildScriptEnv;
        };
        "libmimalloc-sys *" = {
          build_script_env = parallelBuildScriptEnv;
        };
        "lzma-sys *" = {
          build_script_env = parallelBuildScriptEnv;
        };
        "ring *" = {
          build_script_env = parallelBuildScriptEnv;
        };
        "openssl-sys *" = {
          link_deps = [
            "@aos_native//:openssl"
            "@aos_native//:openssl_crypto"
          ];
          build_script_data = [
            "@aos_native//:openssl_files"
            "@aos_native//:openssl_crypto_files"
          ];
          build_script_tools = [
            "@aos_native//:openssl/pkg-config"
            "@aos_native//:openssl_pkg_config_tools"
          ];
          build_script_env = {
            OPENSSL_NO_VENDOR = "1";
            OPENSSL_STATIC = "0";
            PKG_CONFIG = "$(execpath @aos_native//:openssl/pkg-config)";
          };
        };
        "libsqlite3-sys *" = {
          link_deps = ["@aos_native//:sqlite"];
          build_script_data = ["@aos_native//:sqlite_files"];
          build_script_tools = [
            "@aos_native//:sqlite/pkg-config"
            "@aos_native//:sqlite_pkg_config_tools"
          ];
          build_script_env =
            parallelBuildScriptEnv
            // {
              LIBSQLITE3_SYS_USE_PKG_CONFIG = "1";
              PKG_CONFIG = "$(execpath @aos_native//:sqlite/pkg-config)";
            };
        };
        "libz-sys *" = {
          link_deps = ["@aos_native//:zlib"];
          build_script_data = ["@aos_native//:zlib_files"];
          build_script_tools = [
            "@aos_native//:zlib/pkg-config"
            "@aos_native//:zlib_pkg_config_tools"
          ];
          build_script_env =
            parallelBuildScriptEnv
            // {
              LIBZ_SYS_STATIC = "0";
              PKG_CONFIG = "$(execpath @aos_native//:zlib/pkg-config)";
            };
        };
        "zstd-sys *" = {
          link_deps = ["@aos_native//:zstd"];
          build_script_data = ["@aos_native//:zstd_files"];
          build_script_tools = [
            "@aos_native//:zstd/pkg-config"
            "@aos_native//:zstd_pkg_config_tools"
          ];
          build_script_env =
            parallelBuildScriptEnv
            // {
              ZSTD_SYS_USE_PKG_CONFIG = "1";
              PKG_CONFIG = "$(execpath @aos_native//:zstd/pkg-config)";
            };
        };
        "ssh2 *" = {
          deps = ["@@//crates/bindings/libssh2-sys:libssh2_sys"];
        };
        "libgit2-sys *" = {
          deps = ["@@//crates/bindings/libssh2-sys:libssh2_sys"];
          build_script_link_deps = ["@@//crates/bindings/libssh2-sys:libssh2_sys"];
          build_script_env = parallelBuildScriptEnv;
        };
      };
    };
  mkAosBazelNativeLibrariesFor = targetPkgs: let
    builder =
      if targetPkgs.stdenv.isCross
      then pkgs.buildPackages.mkAosBazelNativeLibraries
      else mkAosBazelNativeLibraries;
  in
    builder {
      platform = targetPkgs.stdenv.hostPlatform;
      libraries = {
        sqlite = {
          package = targetPkgs.sqlite;
          libraryFile = "lib/libsqlite3.so";
          pkgConfigFiles = ["lib/pkgconfig/sqlite3.pc"];
        };
        zstd = {
          package = targetPkgs.zstd;
          libraryFile = "lib/libzstd.so";
          pkgConfigFiles = ["lib/pkgconfig/libzstd.pc"];
          # zstd-sys unconditionally asks pkg-config for --static; point its
          # libdir at the shared-only variant so it links multithreaded libzstd.so.
          pkgConfigSharedLibdir = true;
        };
        zlib = {
          package = targetPkgs.zlib;
          libraryFile = "lib/libz.so";
          pkgConfigFiles = ["lib/pkgconfig/zlib.pc"];
        };
        openssl_crypto = {
          package = targetPkgs.openssl;
          libraryFile = "lib/libcrypto.so";
          pkgConfigFiles = ["lib/pkgconfig/libcrypto.pc"];
        };
        openssl = {
          package = targetPkgs.openssl;
          libraryFile = "lib/libssl.so";
          pkgConfigFiles = [
            "lib/pkgconfig/libssl.pc"
            "lib/pkgconfig/openssl.pc"
          ];
          pkgConfigDependencies = ["openssl_crypto"];
          prefixEnvironmentVariable = "OPENSSL_DIR";
        };
        libssh2 = {
          package = targetPkgs.libssh2;
          libraryFile = "lib/libssh2.so";
          pkgConfigFiles = ["lib/pkgconfig/libssh2.pc"];
          pkgConfigDependencies = ["openssl_crypto" "zlib"];
          prefixEnvironmentVariable = "AOS_LIBSSH2_PREFIX";
        };
        libbpf = {
          package = targetPkgs.libbpf;
          libraryFile = "lib/libbpf.so";
          pkgConfigFiles = ["lib/pkgconfig/libbpf.pc"];
        };
        json_c = {
          package = targetPkgs.json-c;
          libraryFile = "lib/libjson-c.so";
          pkgConfigFiles = ["lib/pkgconfig/json-c.pc"];
        };
      };
    };
  aosBazelNativeLibraries = mkAosBazelNativeLibrariesFor pkgs;
  mkAosBazelStaticLibrariesFor = targetPkgs: let
    builder =
      if targetPkgs.stdenv.isCross
      then pkgs.buildPackages.mkAosBazelStaticLibraries
      else mkAosBazelStaticLibraries;
  in
    builder {
      inherit targetPkgs;
      libraries = {
        sqlite = {
          package = targetPkgs.sqliteStatic;
          linkage = "static";
          libraryFile = "lib/libsqlite3.a";
          pkgConfigFiles = ["lib/pkgconfig/sqlite3.pc"];
        };
        zstd = {
          package = targetPkgs.zstd;
          linkage = "static";
          libraryFile = "lib/libzstd.a";
          pkgConfigFiles = ["lib/pkgconfig/libzstd.pc"];
        };
      };
    };
  aosBazelStaticLibraries = mkAosBazelStaticLibrariesFor pkgs;
  aosBazelBpfTools = mkAosBazelBpfTools {};
  mkAosBazelRuntimeTools = {
    runtimePkgs ? pkgs,
    extraEnvFiles ? {},
    hubConsoleDist ? null,
    hubUploadDist ? null,
  }: let
    buildHostPkgs = pkgs.buildPackages;
    defaultEnvFiles = {
      "configuration_image.env" = ''
        AOS_MKFS_EROFS=${buildHostPkgs.erofs-utils}/bin/mkfs.erofs
        AOS_FSCK_EROFS=${buildHostPkgs.erofs-utils}/bin/fsck.erofs
        AOS_MOUNT=${buildHostPkgs.util-linux}/bin/mount
        AOS_UMOUNT=${buildHostPkgs.util-linux}/bin/umount
        AOS_PACKAGE_RUNTIME=/run/aos/aos-package-runtime
      '';
      "configuration_provider.env" = "";
      "crucible_plugin.env" = "";
      "hub_worker.env" = "";
      "nftables.env" = "";
      "zfs.env" = "";
    };
    envFiles = defaultEnvFiles // extraEnvFiles;
    writeEnvFiles = lib.concatStringsSep "\n" (lib.mapAttrsToList (
        name: content:
          if content == ""
          then ''touch "$out/${name}"''
          else ''
            cat > "$out/${name}" <<'AOS_ENV_EOF'
            ${content}
            AOS_ENV_EOF
          ''
      )
      envFiles);
    exportedEnvFiles = builtins.concatStringsSep "\n" (map (name: "        ${builtins.toJSON name},") (builtins.attrNames envFiles));
    hubConsoleAssets = [
      "hub-console/hub-console.js"
      "hub-console/hub-console_bg.wasm"
      "hub-console/hub-console_bg.wasm.gz"
      "hub-console/hub-console.css"
    ];
    stageHubConsole = lib.optionalString (hubConsoleDist != null) ''
      mkdir -p "$out/hub-console"
      ln -s ${hubConsoleDist}/hub-console.js "$out/hub-console/hub-console.js"
      ln -s ${hubConsoleDist}/hub-console_bg.wasm "$out/hub-console/hub-console_bg.wasm"
      ln -s ${hubConsoleDist}/hub-console_bg.wasm.gz "$out/hub-console/hub-console_bg.wasm.gz"
      ln -s ${hubConsoleDist}/hub-console.css "$out/hub-console/hub-console.css"
    '';
    hubConsoleEnvBzl =
      if hubConsoleDist != null
      then ''
        HUB_CONSOLE_BUILD_SCRIPT_DATA = [
            "@aos_runtime_tools//:hub-console/hub-console.js",
            "@aos_runtime_tools//:hub-console/hub-console_bg.wasm",
            "@aos_runtime_tools//:hub-console/hub-console_bg.wasm.gz",
            "@aos_runtime_tools//:hub-console/hub-console.css",
        ]
        HUB_CONSOLE_BUILD_SCRIPT_ENV = {
            "AOS_HUB_CONSOLE_JS": "$(execpath @aos_runtime_tools//:hub-console/hub-console.js)",
            "AOS_HUB_CONSOLE_WASM": "$(execpath @aos_runtime_tools//:hub-console/hub-console_bg.wasm)",
            "AOS_HUB_CONSOLE_WASM_GZ": "$(execpath @aos_runtime_tools//:hub-console/hub-console_bg.wasm.gz)",
            "AOS_HUB_CONSOLE_CSS": "$(execpath @aos_runtime_tools//:hub-console/hub-console.css)",
        }
      ''
      else ''
        HUB_CONSOLE_BUILD_SCRIPT_DATA = []
        HUB_CONSOLE_BUILD_SCRIPT_ENV = {}
      '';
    hubUploadAssets = lib.optionals (hubUploadDist != null) [
      "hub-upload/hub-upload.js"
      "hub-upload/hub-upload_bg.wasm"
      "hub-upload/hub-upload_bg.wasm.gz"
    ];
    stageHubUpload = lib.optionalString (hubUploadDist != null) ''
      mkdir -p "$out/hub-upload"
      ln -s ${hubUploadDist}/hub-upload.js "$out/hub-upload/hub-upload.js"
      ln -s ${hubUploadDist}/hub-upload_bg.wasm "$out/hub-upload/hub-upload_bg.wasm"
      ln -s ${hubUploadDist}/hub-upload_bg.wasm.gz "$out/hub-upload/hub-upload_bg.wasm.gz"
    '';
    hubUploadEnvBzl =
      if hubUploadDist != null
      then ''
        HUB_UPLOAD_BUILD_SCRIPT_DATA = [
            "@aos_runtime_tools//:hub-upload/hub-upload.js",
            "@aos_runtime_tools//:hub-upload/hub-upload_bg.wasm",
            "@aos_runtime_tools//:hub-upload/hub-upload_bg.wasm.gz",
        ]
        HUB_UPLOAD_BUILD_SCRIPT_ENV = {
            "AOS_HUB_UPLOAD_JS": "$(execpath @aos_runtime_tools//:hub-upload/hub-upload.js)",
            "AOS_HUB_UPLOAD_WASM": "$(execpath @aos_runtime_tools//:hub-upload/hub-upload_bg.wasm)",
            "AOS_HUB_UPLOAD_WASM_GZ": "$(execpath @aos_runtime_tools//:hub-upload/hub-upload_bg.wasm.gz)",
        }
      ''
      else ''
        HUB_UPLOAD_BUILD_SCRIPT_DATA = []
        HUB_UPLOAD_BUILD_SCRIPT_ENV = {}
      '';
    exportedHubUploadFiles = builtins.concatStringsSep "\n" (map (name: "        ${builtins.toJSON name},") hubUploadAssets);
    exportedHubConsoleFiles = lib.optionalString (hubConsoleDist != null) (
      builtins.concatStringsSep "\n" (map (name: "        ${builtins.toJSON name},") hubConsoleAssets)
    );
    hubConsoleFilegroupSrcs =
      if hubConsoleDist != null
      then builtins.concatStringsSep "\n" (map (name: "        ${builtins.toJSON name},") hubConsoleAssets)
      else "";
  in
    buildHostPkgs.runCommand "aos-bazel-runtime-tools" {} ''
      mkdir -p "$out/bin"
      ln -s ${buildHostPkgs.protobuf}/bin/protoc "$out/bin/protoc"
      ${writeEnvFiles}
      ${stageHubConsole}
      ${stageHubUpload}
      cat > "$out/tools.bzl" <<'BZL'
      NIX_STORE = "${buildHostPkgs.nix}/bin/nix-store"
      SSL_CERT_FILE = "${buildHostPkgs.ca-certificates}/etc/ssl/certs/ca-certificates.crt"
      TEST_TOOLS_PATH = "${buildHostPkgs.nix}/bin:${buildHostPkgs.git-minimal}/bin:${buildHostPkgs.openssh}/bin:${buildHostPkgs.zstd}/bin:${buildHostPkgs.bash}/bin:${buildHostPkgs.coreutils}/bin:${buildHostPkgs.findutils}/bin:${buildHostPkgs.grep}/bin:${buildHostPkgs.sed}/bin:${buildHostPkgs.procps-ng}/bin"
      ${hubConsoleEnvBzl}
      ${hubUploadEnvBzl}
      BZL
      cat > "$out/BUILD.bazel" <<'BUILD'
      exports_files(
          [
              "bin/protoc",
              "tools.bzl",
      ${exportedEnvFiles}
      ${exportedHubConsoleFiles}
      ${exportedHubUploadFiles}
          ],
          visibility = ["//visibility:public"],
      )

      filegroup(
          name = "hub_console_assets",
          srcs = [
      ${hubConsoleFilegroupSrcs}
          ],
          visibility = ["//visibility:public"],
      )
      BUILD
      touch "$out/REPO.bazel"
    '';
  aosBazelRuntimeTools = mkAosBazelRuntimeTools {};
  aosBazelWasmCrates = mkAosBazelCargoDeps {
    name = "aos-bazel-wasm-crates";
    repositoryName = "aos_wasm_crates";
    stripDevDependencies = true;
    workspaceMembers = [
      "artifacts/aos-artifact-evidence"
      "artifacts/aos-nar"
      "artifacts/aos-oci-types"
      "core/aos-archive"
      "core/aos-core"
      "core/aos-crypto"
      "core/aos-sshsig"
      "hub/aos-hub-api"
      "hub/aos-hub-console"
      "hub/aos-hub-db"
      "hub/aos-hub-model"
      "hub/aos-hub-service"
      "hub/aos-hub-ui"
      "hub/aos-hub-upload"
      "hub/aos-hub-worker"
      "modules/aos-module-docs"
      "modules/aos-module-format"
      "registry/aos-registry-format"
      "registry/aos-registry-web"
      "release/aos-assessment"
      "release/aos-release-format"
      "terrane/terrane-authz"
      "terrane/terrane-catalog"
      "terrane/terrane-cbor"
      "terrane/terrane-core"
      "terrane/terrane-edge"
      "terrane/terrane-format"
      "terrane/terrane-pack"
      "terrane/terrane-trust"
      "terrane/terrane-wire"
    ];
  };
  accacheDeps = import ../../tools/_accache-deps.nix {
    inherit lib;
    fetchCargoDeps = pkgs.buildPackages.fetchCargoDeps;
  };
  accacheBazelCrates = mkAosBazelCargoDeps {
    name = "accache-bazel-crates";
    repositoryName = "accache_crates";
    workspaceRoot = ../../../crates/accache;
    cargoVendor = accacheDeps.cargoDeps;
    excludeDirs = [];
    platforms = [
      "x86_64-unknown-linux-gnu"
      "aarch64-unknown-linux-gnu"
    ];
  };
  aosBazelRepositories =
    (import ./repositories.nix {
      inherit pkgs lib;
      modules = aosBazelModules;
    })
    // {
      accache_crates = accacheBazelCrates;
      aos_bpf_tools = aosBazelBpfTools;
      aos_crates = aosBazelCrates;
      aos_native = aosBazelNativeLibraries;
      aos_runtime_tools = aosBazelRuntimeTools;
      aos_static = aosBazelStaticLibraries;
      aos_wasm_crates = aosBazelWasmCrates;
    };
  aosBazelCrossRepositories =
    if pkgs.stdenv.isCross && pkgs.stdenv.hostPlatform.isLinux
    then
      pkgs.buildPackages.aosBazelRepositories
      // {
        aos_bpf_tools = pkgs.buildPackages.mkAosBazelBpfTools {
          linuxHeaders = pkgs.linux-headers;
          libbpf = pkgs.libbpf;
        };
        aos_native = mkAosBazelNativeLibrariesFor pkgs;
        aos_runtime_tools = mkAosBazelRuntimeTools {runtimePkgs = pkgs;};
        aos_static = mkAosBazelStaticLibrariesFor pkgs;
      }
    else null;
  mkAosBazelWorkspace = import ./workspace.nix {
    inherit pkgs lib;
    modules = aosBazelModules;
    defaultToolchains = aosBazelToolchains;
    defaultRepositories = aosBazelRepositories;
  };
  mkAosBazelBuild = import ./build.nix {
    inherit pkgs lib sharedBazelCacheDir sharedBazelRemoteSocket sharedBazelRemoteExec;
  };
  mkAosBazelCheck = arguments: mkAosBazelBuild (arguments // {command = "test";});
  defaultWorkspaceSources = {
    sourceDirectories = ["api/proto" "crates" "formal/terrane/vectors" "tests/crucible/fixtures" "tools/bazel"];
    extraFiles = [
      "formal/terrane/BUILD.bazel"
      "pkgs/security/BUILD.bazel"
      "pkgs/security/aos-ebpf-lsm-policy.bpf.c"
      "pkgs/security/aos-ebpf-lsm-policy.c"
      "pkgs/security/aos-ebpf-net-policy.bpf.c"
      "pkgs/security/aos-ebpf-net-policy.c"
    ];
  };
  aosBazelWorkspace = mkAosBazelWorkspace ({
      root = ../../..;
    }
    // defaultWorkspaceSources);
  aosBazelCrossWorkspace =
    if pkgs.stdenv.isCross && pkgs.stdenv.hostPlatform.isLinux
    then
      pkgs.buildPackages.mkAosBazelWorkspace ({
          root = ../../..;
          toolchains = pkgs.buildPackages.mkAosBazelCrossToolchains {
            crossPkgs = pkgs;
          };
          repositories = aosBazelCrossRepositories;
        }
        // defaultWorkspaceSources)
    else null;
  mkAosBazelPackage = import ./package.nix {
    inherit
      pkgs
      lib
      addBuilderOverrides
      defaultWorkspaceSources
      aosBazelWorkspace
      aosBazelCrossWorkspace
      aosBazelRepositories
      aosBazelCrossRepositories
      mkAosBazelRuntimeTools
      mkAosBazelWorkspace
      mkAosBazelBuild
      ;
  };
  mkAosBazelShell = {workspace ? aosBazelWorkspace}:
    (import ./development.nix {inherit pkgs lib workspace;}).shell;
  aosBazelLauncher =
    (import ./development.nix {
      inherit pkgs lib;
      workspace = aosBazelWorkspace;
    })
    .launcher;
}
