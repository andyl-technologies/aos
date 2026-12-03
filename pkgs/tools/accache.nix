##! accache — daemonless local compiler action cache.
{
  lib,
  fetchCargoDeps,
  mkAosBazelFirstPartyPackage,
  gcc-libs,
}: let
  deps = import ./_accache-deps.nix {inherit lib fetchCargoDeps;};
  version = "0.1.0";
in
  mkAosBazelFirstPartyPackage {
    platformSupport = {
      build = [
        {
          abi = ["gnu"];
          os = ["linux"];
        }
      ];
      host = [
        {
          abi = ["gnu"];
          cpu = ["x86_64" "aarch64"];
          os = ["linux"];
        }
      ];
      target = [];
      role = "build-input";
    };
    pname = "accache";
    inherit version;
    # The compiler cache wrapper must never depend on shared caches during its own build.
    sharedBuildCache = false;
    sourceDirectories = [
      "tools/bazel/toolchains"
      "tools/bazel/rules"
      "crates/accache"
    ];
    analysisTargets = ["//crates/accache/accache:package"];
    packageLabel = "//crates/accache/accache:package";
    runtimeDeps = [gcc-libs];
    passthru = {inherit (deps) cargoDeps;};
    meta = {
      description = "Daemonless compiler action cache for Nix build contracts";
      license = "Apache-2.0";
      mainProgram = "accache";
    };
  }
