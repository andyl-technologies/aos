##! pkgs/build-support/_language-builders.nix — Language-specific package builders and dependency fetchers.
##!
##! Thin composition facade re-exporting the focused builders under `_builders/`.
{
  lib,
  stdenv,
  self,
  resolvedBuildPackages,
  ordinaryToolchainPackages,
  mkDerivation,
  rawMkDerivation,
  bootstrapTools,
  phases,
  packageVersions,
  runtimeDependencySupport,
  spliceBuildDependency,
  isToolchainName,
  aosWorkspaceSliceFor,
  sharedGoCacheDir,
  sharedBazelCacheDir,
  sharedBazelRemoteSocket,
  sharedBazelRemoteExec,
  sharedRustTargetDir,
  sharedRustIncremental,
  sharedAccacheDir,
  sharedAccacheStateDir,
}: let
  common = import ./_builders/_common.nix {inherit lib;};

  fetchNpmDeps = args:
    lib.fetchNpmDeps (
      args
      // {
        nodejs = resolvedBuildPackages.nodejs;
        python3 = resolvedBuildPackages.python3;
        caCertificates = resolvedBuildPackages.ca-certificates;
        inherit bootstrapTools;
        extraPaths =
          [
            stdenv.coreutils
            stdenv.tar
            stdenv.gzip
            stdenv.bash
            stdenv.gnumake
            stdenv.sed
            stdenv.grep
            stdenv.gawk
            stdenv.findutils
          ]
          ++ lib.optional (args.requiresGit or true) resolvedBuildPackages.git;
        extraLibPaths = args.extraLibPaths or [];
      }
    );

  # Explicit application opt-in for C/C++ builders. mkCargoPackage uses the
  # same manifest primitive below; toolchain packages never acquire a wrapper.
  mkAccacheEnvironment = import ./_accache.nix {
    inherit lib;
    mkDerivation = rawMkDerivation;
    jq = resolvedBuildPackages.jq;
    accache =
      if ordinaryToolchainPackages != null
      then ordinaryToolchainPackages.accache
      else resolvedBuildPackages.accache;
  };

  cargoBuilders = import ./_builders/cargo.nix {
    inherit
      lib
      stdenv
      self
      resolvedBuildPackages
      mkDerivation
      bootstrapTools
      phases
      runtimeDependencySupport
      spliceBuildDependency
      isToolchainName
      aosWorkspaceSliceFor
      mkAccacheEnvironment
      sharedRustTargetDir
      sharedRustIncremental
      sharedAccacheDir
      sharedAccacheStateDir
      common
      ;
  };

  goBuilders = import ./_builders/go.nix {
    inherit
      lib
      stdenv
      resolvedBuildPackages
      mkDerivation
      bootstrapTools
      phases
      isToolchainName
      sharedGoCacheDir
      common
      ;
  };

  bazelBuilders = import ./_builders/bazel.nix {
    inherit
      lib
      stdenv
      resolvedBuildPackages
      mkDerivation
      bootstrapTools
      phases
      packageVersions
      spliceBuildDependency
      isToolchainName
      sharedBazelCacheDir
      sharedBazelRemoteSocket
      sharedBazelRemoteExec
      common
      ;
  };

  autotoolsBuilders = import ./_builders/autotools.nix {
    inherit
      lib
      stdenv
      resolvedBuildPackages
      mkDerivation
      common
      ;
  };

  cmakeBuilders = import ./_builders/cmake.nix {
    inherit
      lib
      stdenv
      resolvedBuildPackages
      mkDerivation
      common
      ;
  };

  mesonBuilders = import ./_builders/meson.nix {
    inherit
      lib
      stdenv
      resolvedBuildPackages
      mkDerivation
      common
      ;
  };

  pythonBuilders = import ./_builders/python.nix {
    inherit
      lib
      stdenv
      self
      resolvedBuildPackages
      mkDerivation
      packageVersions
      common
      ;
    inherit (mesonBuilders) mkMesonPackage;
  };
in {
  inherit fetchNpmDeps mkAccacheEnvironment;
  inherit (common) addBuilderOverrides;
  inherit
    (cargoBuilders)
    fetchCargoDeps
    fetchCargoVendor
    mkCargoPackage
    mkAosCargoPackage
    mkCargoArtifacts
    mkCargoNextestCheck
    ;
  inherit (goBuilders) fetchGoModules mkGoPackage;
  inherit (bazelBuilders) fetchBazelDeps mkBazelPackage;
  inherit (autotoolsBuilders) mkAutotoolsPackage;
  inherit (cmakeBuilders) mkCmakePackage;
  inherit (mesonBuilders) mkMesonPackage;
  inherit (pythonBuilders) mkPythonPackage;
}
