{
  pkgs,
  system,
  crossSystem,
}: let
  compilerShared = import ../.. {
    inherit system crossSystem;
    sharedAccacheDir = "/custom/compiler-cache";
    sharedAccacheStateDir = "/custom/compiler-state";
  };
  plain = import ../.. {inherit system crossSystem;};
  shared = import ../.. {
    inherit system crossSystem;
    sharedGoCacheDir = "/aos-build-cache/go";
    sharedBazelCacheDir = "/aos-build-cache/bazel";
  };
  rustShared = import ../.. {
    inherit system crossSystem;
    sharedRustTargetDir = "/aos-build-cache/rust";
    sharedRustIncremental = true;
  };
  rustIncrementalOnly = import ../.. {
    inherit system crossSystem;
    sharedRustIncremental = true;
  };
  goOnly = import ../.. {
    inherit system crossSystem;
    sharedGoCacheDir = "/custom/go-cache";
  };
  bazelOnly = import ../.. {
    inherit system crossSystem;
    sharedBazelCacheDir = "/custom/bazel-cache";
  };
  bazelRemoteOnly = import ../.. {
    inherit system crossSystem;
    sharedBazelRemoteSocket = "/aos-build-cache/bazel-remote.sock";
  };
  bazelRemoteExec = import ../.. {
    inherit system crossSystem;
    sharedBazelRemoteSocket = "/custom/bazel-remote.sock";
    sharedBazelRemoteExec = true;
  };
  rustTargetOnly = import ../.. {
    inherit system crossSystem;
    sharedRustTargetDir = "/custom/rust-cache";
  };
  crossPlain = import ../.. {
    inherit system;
    crossSystem = "aarch64-linux";
  };
  crossShared = import ../.. {
    inherit system;
    crossSystem = "aarch64-linux";
    sharedGoCacheDir = "/aos-build-cache/go";
    sharedBazelCacheDir = "/aos-build-cache/bazel";
  };
  cacheMountProbe = import ../../tools/dev/cache-mount-smoke.nix {
    goCacheDir = "/aos-build-cache/go";
    bazelCacheDir = "/aos-build-cache/bazel";
    rustCacheDir = "/aos-build-cache/rust";
  };
in
  assert builtins.all (name:
    builtins.isString plain.pkgs.${name}.pname
    && plain.pkgs.${name}.pname != ""
    && plain.pkgs.${name}.pname == rustShared.pkgs.${name}.pname
    && plain.pkgs.${name}.version == rustShared.pkgs.${name}.version)
  ["bash" "coreutils" "gnumake" "sed" "grep" "findutils" "gawk" "diffutils" "tar" "gzip" "patch"];
  assert builtins.all (name: plain.pkgs.${name}.drvPath == compilerShared.pkgs.${name}.drvPath)
  ["accache" "aos-reapi-local" "rust" "go" "llvm" "gcc-libs" "openjdk" "bazel"];
  # Shipped Linux `aos` is built through Bazel; Cargo/accache cache identity is
  # verified on `aos.passthru.tests` (which runs the Cargo workspace suite).
  assert plain.pkgs.aos.drvPath == compilerShared.pkgs.aos.drvPath;
  assert plain.pkgs.aos.drvPath == goOnly.pkgs.aos.drvPath;
  assert plain.pkgs.aos.drvPath == rustShared.pkgs.aos.drvPath;
  assert plain.pkgs.aos.drvPath != shared.pkgs.aos.drvPath;
  assert plain.pkgs.aos.drvPath != bazelOnly.pkgs.aos.drvPath;
  assert plain.pkgs.aos.drvPath != bazelRemoteOnly.pkgs.aos.drvPath;
  assert plain.pkgs.aos.drvPath != bazelRemoteExec.pkgs.aos.drvPath;
  assert plain.pkgs.aos.passthru.bazelBuild.drvPath != bazelOnly.pkgs.aos.passthru.bazelBuild.drvPath;
  assert plain.pkgs.aos.passthru.bazelBuild.drvPath != bazelRemoteOnly.pkgs.aos.passthru.bazelBuild.drvPath;
  assert bazelRemoteOnly.pkgs.aos.passthru.bazelBuild.drvPath != bazelRemoteExec.pkgs.aos.passthru.bazelBuild.drvPath;
  assert compilerShared.pkgs.aos.passthru.tests.ACCACHE_DIR == "/custom/compiler-cache";
  assert compilerShared.pkgs.aos.passthru.tests.ACCACHE_STATE_DIR == "/custom/compiler-state";
  assert !(plain.pkgs.aos ? ACCACHE_MANIFEST);
  assert !(plain.pkgs.aos.passthru.tests ? ACCACHE_MANIFEST);
  assert !(compilerShared.pkgs.rust ? ACCACHE_MANIFEST);
  assert plain.pkgs.dwarves.drvPath != compilerShared.pkgs.dwarves.drvPath;
  assert plain.pkgs.boringssl.drvPath != compilerShared.pkgs.boringssl.drvPath;
  assert !(plain.pkgs.dwarves ? ACCACHE_MANIFEST);
  assert !(plain.pkgs.boringssl ? ACCACHE_MANIFEST);
  assert compilerShared.pkgs.dwarves.ACCACHE_DIR == "/custom/compiler-cache";
  assert compilerShared.pkgs.boringssl.ACCACHE_STATE_DIR == "/custom/compiler-state";
  assert compilerShared.pkgs.dwarves.CMAKE_C_COMPILER_LAUNCHER == "${compilerShared.pkgs.accache}/bin/accache";
  assert !(compilerShared.pkgs.dwarves ? RUSTC_WRAPPER);
  assert cacheMountProbe.builder == "${plain.stdenv.bootstrap.bash}/bin/bash";
  assert plain.stdenv.cc.drvPath == shared.stdenv.cc.drvPath;
  assert plain.pkgs.gcc-libs.drvPath == shared.pkgs.gcc-libs.drvPath;
  assert !(shared.pkgs.gcc-libs ? GOCACHE);
  assert plain.pkgs.zlib.drvPath == shared.pkgs.zlib.drvPath;
  assert !(plain.pkgs.zlib ? GOCACHE);
  assert !(shared.pkgs.zlib ? GOCACHE);
  assert plain.pkgs.rust.drvPath == shared.pkgs.rust.drvPath;
  assert !(plain.pkgs.rust ? GOCACHE);
  assert !(plain.pkgs.rust ? RUSTC_WRAPPER);
  assert !(shared.pkgs.rust ? GOCACHE);
  assert plain.pkgs."rust-1_75".drvPath == shared.pkgs."rust-1_75".drvPath;
  assert !(shared.pkgs."rust-1_74" ? GOCACHE);
  assert plain.pkgs.llvm.drvPath == shared.pkgs.llvm.drvPath;
  assert !(shared.pkgs.llvm ? GOCACHE);
  assert !(plain.pkgs.go ? GOCACHE);
  assert plain.pkgs.go.drvPath == shared.pkgs.go.drvPath;
  assert !(shared.pkgs.go ? GOCACHE);
  assert plain.pkgs.bazel.drvPath == shared.pkgs.bazel.drvPath;
  assert !(shared.pkgs.bazel ? AOS_BAZEL_DISK_CACHE);
  assert plain.pkgs.openjdk.drvPath == shared.pkgs.openjdk.drvPath;
  assert !(shared.pkgs.openjdk ? GOCACHE);
  assert !(shared.pkgs.aos ? RUSTC_WRAPPER);
  assert !(shared.pkgs.aos ? CARGO_TARGET_DIR);
  assert !(shared.pkgs.aos ? CARGO_INCREMENTAL);
  assert shared.pkgs.gopls.GOCACHE == "/aos-build-cache/go";
  assert shared.pkgs.envoy.AOS_BAZEL_DISK_CACHE == "/aos-build-cache/bazel";
  assert goOnly.pkgs.gopls.GOCACHE == "/custom/go-cache";
  assert !(goOnly.pkgs.envoy ? AOS_BAZEL_DISK_CACHE);
  assert bazelOnly.pkgs.envoy.AOS_BAZEL_DISK_CACHE == "/custom/bazel-cache";
  assert !(bazelOnly.pkgs.envoy ? AOS_BAZEL_REMOTE_SOCKET);
  assert !(bazelOnly.pkgs.gopls ? GOCACHE);
  assert !(plain.pkgs.envoy ? AOS_BAZEL_REMOTE_SOCKET);
  assert !(plain.pkgs.envoy ? AOS_BAZEL_REMOTE_EXEC);
  assert bazelRemoteOnly.pkgs.envoy.AOS_BAZEL_REMOTE_SOCKET == "/aos-build-cache/bazel-remote.sock";
  assert !(bazelRemoteOnly.pkgs.envoy ? AOS_BAZEL_REMOTE_EXEC);
  assert !(bazelRemoteOnly.pkgs.envoy ? AOS_BAZEL_DISK_CACHE);
  assert !(bazelRemoteOnly.pkgs.gopls ? GOCACHE);
  assert bazelRemoteExec.pkgs.envoy.AOS_BAZEL_REMOTE_SOCKET == "/custom/bazel-remote.sock";
  assert bazelRemoteExec.pkgs.envoy.AOS_BAZEL_REMOTE_EXEC == "1";
  assert builtins.all (name: plain.pkgs.${name}.drvPath == bazelRemoteOnly.pkgs.${name}.drvPath)
  ["accache" "aos-reapi-local" "rust" "go" "llvm" "gcc-libs" "openjdk" "bazel"];
  assert builtins.all (name: plain.pkgs.${name}.drvPath == bazelRemoteExec.pkgs.${name}.drvPath)
  ["accache" "aos-reapi-local" "rust" "go" "llvm" "gcc-libs" "openjdk" "bazel"];
  assert !(bazelRemoteOnly.pkgs.bazel ? AOS_BAZEL_REMOTE_SOCKET);
  assert !(bazelRemoteExec.pkgs.bazel ? AOS_BAZEL_REMOTE_SOCKET);
  assert builtins.match "/custom/rust-cache/aos-[0-9a-f]+" rustTargetOnly.pkgs.aos.passthru.tests.CARGO_TARGET_DIR != null;
  assert !(rustTargetOnly.pkgs.aos.passthru.tests ? CARGO_INCREMENTAL);
  assert plain.pkgs.rust.drvPath == rustShared.pkgs.rust.drvPath;
  assert plain.pkgs.go.drvPath == rustShared.pkgs.go.drvPath;
  assert plain.pkgs.llvm.drvPath == rustShared.pkgs.llvm.drvPath;
  assert plain.pkgs.gcc-libs.drvPath == rustShared.pkgs.gcc-libs.drvPath;
  assert plain.pkgs.openjdk.drvPath == rustShared.pkgs.openjdk.drvPath;
  assert plain.pkgs.aos.passthru.tests.drvPath != rustShared.pkgs.aos.passthru.tests.drvPath;
  assert plain.pkgs.aos.passthru.cargoArtifacts.drvPath == rustShared.pkgs.aos.passthru.cargoArtifacts.drvPath;
  assert !(rustShared.pkgs.aos.passthru.tests ? RUSTC_WRAPPER);
  assert builtins.match "/aos-build-cache/rust/aos-[0-9a-f]+" rustShared.pkgs.aos.passthru.tests.CARGO_TARGET_DIR != null;
  assert rustShared.pkgs.aos.passthru.tests.CARGO_INCREMENTAL == "1";
  assert !(rustIncrementalOnly.pkgs.aos.passthru.tests ? CARGO_TARGET_DIR);
  assert rustIncrementalOnly.pkgs.aos.passthru.tests.CARGO_INCREMENTAL == "1";
  assert crossPlain.pkgs.rust.drvPath == crossShared.pkgs.rust.drvPath;
  assert crossPlain.pkgs.go.drvPath == crossShared.pkgs.go.drvPath;
  assert crossPlain.pkgs.llvm.drvPath == crossShared.pkgs.llvm.drvPath;
  assert crossPlain.pkgs.gcc-libs.drvPath == crossShared.pkgs.gcc-libs.drvPath;
  assert crossPlain.pkgs.zlib.drvPath == crossShared.pkgs.zlib.drvPath;
    pkgs.mkDerivation {
      pname = "aos-dev-cache-identity-check";
      version = "0";
      src = null;
      phases = [
        {
          name = "check";
          script = ''
            mkdir -p "$out"
            echo PASS > "$out/result"
          '';
        }
      ];
    }
