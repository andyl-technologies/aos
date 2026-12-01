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
  mkAosBazelNativeLibraries = import ./native-libraries.nix {inherit pkgs lib;};
  mkAosBazelStaticLibraries = import ./static-libraries.nix {inherit pkgs lib;};
  mkAosBazelCargoDeps = import ./cargo-deps.nix {
    inherit pkgs lib;
    defaultCargoVendor = aosWorkspaceVendor;
  };
  aosBazelModules = import ./modules.nix {inherit pkgs lib;};
  aosBazelToolchains = mkAosBazelToolchains {};
  aosBazelCrates = mkAosBazelCargoDeps {};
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
    };
  };
  aosBazelRuntimeTools = pkgs.runCommand "aos-bazel-runtime-tools" {} ''
    mkdir -p "$out"
    cat > "$out/configuration_image.env" <<'ENV'
    AOS_MKFS_EROFS=${pkgs.erofs-utils}/bin/mkfs.erofs
    AOS_FSCK_EROFS=${pkgs.erofs-utils}/bin/fsck.erofs
    AOS_MOUNT=${pkgs.util-linux}/bin/mount
    AOS_UMOUNT=${pkgs.util-linux}/bin/umount
    ENV
    cat > "$out/BUILD.bazel" <<'BUILD'
    exports_files(["configuration_image.env"], visibility = ["//visibility:public"])
    BUILD
    touch "$out/REPO.bazel"
  '';
  aosBazelRepositories =
    (import ./repositories.nix {
      inherit pkgs lib;
      modules = aosBazelModules;
    })
    // {
      aos_crates = aosBazelCrates;
      aos_native = aosBazelNativeLibraries;
      aos_runtime_tools = aosBazelRuntimeTools;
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
    sourceDirectories = ["crates" "tools/bazel"];
  };
  mkAosBazelShell = {workspace ? aosBazelWorkspace}:
    (import ./development.nix {inherit pkgs lib workspace;}).shell;
  aosBazelLauncher =
    (import ./development.nix {
      inherit pkgs lib;
      workspace = aosBazelWorkspace;
    }).launcher;
}
