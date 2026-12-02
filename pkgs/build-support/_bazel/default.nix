##! Shared first-party Bazel interfaces; upstream Bazel builders remain separate.
{
  pkgs,
  lib,
  aosWorkspaceVendor,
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
  aosBazelCrates = mkAosBazelCargoDeps {
    licenseDomain = "spdx";
    annotations = {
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
        build_script_env = {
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
        build_script_env = {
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
        build_script_env = {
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
      };
    };
  };
  aosBazelNativeLibraries = mkAosBazelNativeLibraries {
    libraries = {
      sqlite = {
        package = pkgs.sqlite;
        libraryFile = "lib/libsqlite3.so";
        pkgConfigFiles = ["lib/pkgconfig/sqlite3.pc"];
      };
      zstd = {
        package = pkgs.zstd;
        libraryFile = "lib/libzstd.so";
        pkgConfigFiles = ["lib/pkgconfig/libzstd.pc"];
      };
      zlib = {
        package = pkgs.zlib;
        libraryFile = "lib/libz.so";
        pkgConfigFiles = ["lib/pkgconfig/zlib.pc"];
      };
      openssl_crypto = {
        package = pkgs.openssl;
        libraryFile = "lib/libcrypto.so";
        pkgConfigFiles = ["lib/pkgconfig/libcrypto.pc"];
      };
      openssl = {
        package = pkgs.openssl;
        libraryFile = "lib/libssl.so";
        pkgConfigFiles = [
          "lib/pkgconfig/libssl.pc"
          "lib/pkgconfig/openssl.pc"
        ];
        pkgConfigDependencies = ["openssl_crypto"];
        prefixEnvironmentVariable = "OPENSSL_DIR";
      };
      libssh2 = {
        package = pkgs.libssh2;
        libraryFile = "lib/libssh2.so";
        pkgConfigFiles = ["lib/pkgconfig/libssh2.pc"];
        pkgConfigDependencies = ["openssl_crypto" "zlib"];
        prefixEnvironmentVariable = "AOS_LIBSSH2_PREFIX";
      };
      libbpf = {
        package = pkgs.libbpf;
        libraryFile = "lib/libbpf.so";
        pkgConfigFiles = ["lib/pkgconfig/libbpf.pc"];
      };
      json_c = {
        package = pkgs.json-c;
        libraryFile = "lib/libjson-c.so";
        pkgConfigFiles = ["lib/pkgconfig/json-c.pc"];
      };
    };
  };
  aosBazelStaticLibraries = mkAosBazelStaticLibraries {
    libraries = {
      sqlite = {
        package = pkgs.sqliteStatic;
        linkage = "static";
        libraryFile = "lib/libsqlite3.a";
        pkgConfigFiles = ["lib/pkgconfig/sqlite3.pc"];
      };
      zstd = {
        package = pkgs.zstd;
        linkage = "static";
        libraryFile = "lib/libzstd.a";
        pkgConfigFiles = ["lib/pkgconfig/libzstd.pc"];
      };
    };
  };
  aosBazelBpfTools = mkAosBazelBpfTools {};
  aosBazelRuntimeTools = pkgs.runCommand "aos-bazel-runtime-tools" {} ''
    mkdir -p "$out/bin"
    ln -s ${pkgs.buildPackages.protobuf}/bin/protoc "$out/bin/protoc"
    cat > "$out/configuration_image.env" <<'ENV'
    AOS_MKFS_EROFS=${pkgs.erofs-utils}/bin/mkfs.erofs
    AOS_FSCK_EROFS=${pkgs.erofs-utils}/bin/fsck.erofs
    AOS_MOUNT=${pkgs.util-linux}/bin/mount
    AOS_UMOUNT=${pkgs.util-linux}/bin/umount
    ENV
    cat > "$out/tools.bzl" <<'BZL'
    NIX_STORE = "${pkgs.nix}/bin/nix-store"
    SSL_CERT_FILE = "${pkgs.ca-certificates}/etc/ssl/certs/ca-certificates.crt"
    TEST_TOOLS_PATH = "${pkgs.nix}/bin:${pkgs.git-minimal}/bin:${pkgs.openssh}/bin:${pkgs.zstd}/bin:${pkgs.bash}/bin:${pkgs.coreutils}/bin:${pkgs.findutils}/bin:${pkgs.grep}/bin:${pkgs.sed}/bin:${pkgs.procps-ng}/bin"
    BZL
    cat > "$out/BUILD.bazel" <<'BUILD'
    exports_files(
        [
            "bin/protoc",
            "configuration_image.env",
            "tools.bzl",
        ],
        visibility = ["//visibility:public"],
    )
    BUILD
    touch "$out/REPO.bazel"
  '';
  aosBazelWasmCrates = mkAosBazelCargoDeps {
    name = "aos-bazel-wasm-crates";
    repositoryName = "aos_wasm_crates";
    stripDevDependencies = true;
    workspaceMembers = [
      "artifacts/aos-artifact-evidence"
      "artifacts/aos-oci-types"
      "core/aos-core"
      "hub/aos-hub-api"
      "hub/aos-hub-console"
      "hub/aos-hub-db"
      "hub/aos-hub-model"
      "hub/aos-hub-service"
      "hub/aos-hub-ui"
      "hub/aos-hub-worker"
      "modules/aos-module-docs"
      "modules/aos-module-format"
      "registry/aos-registry-format"
      "registry/aos-registry-web"
      "release/aos-release-format"
    ];
  };
  accacheBazelCrates = mkAosBazelCargoDeps {
    name = "accache-bazel-crates";
    repositoryName = "accache_crates";
    workspaceRoot = ../../../crates/accache;
    cargoVendor = pkgs.accache.passthru.cargoDeps;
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
  mkAosBazelWorkspace = import ./workspace.nix {
    inherit pkgs lib;
    modules = aosBazelModules;
    defaultToolchains = aosBazelToolchains;
    defaultRepositories = aosBazelRepositories;
  };
  mkAosBazelBuild = import ./build.nix {
    inherit pkgs lib sharedBazelCacheDir sharedBazelRemoteSocket sharedBazelRemoteExec;
  };
  mkAosBazelPackage = import ./package.nix {inherit pkgs lib;};
  mkAosBazelCheck = arguments: mkAosBazelBuild (arguments // {command = "test";});
  aosBazelWorkspace = mkAosBazelWorkspace {
    root = ../../..;
    sourceDirectories = ["api/proto" "crates" "tests/crucible/fixtures" "tools/bazel"];
    extraFiles = [
      "pkgs/security/BUILD.bazel"
      "pkgs/security/aos-ebpf-lsm-policy.bpf.c"
      "pkgs/security/aos-ebpf-lsm-policy.c"
      "pkgs/security/aos-ebpf-net-policy.bpf.c"
      "pkgs/security/aos-ebpf-net-policy.c"
    ];
  };
  mkAosBazelShell = {workspace ? aosBazelWorkspace}:
    (import ./development.nix {inherit pkgs lib workspace;}).shell;
  aosBazelLauncher =
    (import ./development.nix {
      inherit pkgs lib;
      workspace = aosBazelWorkspace;
    }).launcher;
}
