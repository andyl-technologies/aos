##! aos-reapi-local — local REAPI v2 Unix-domain-socket cache and execution daemon.
{
  lib,
  stdenv,
  buildPackages,
  hostPackages,
  mkAosBazelWorkspace,
  mkAosBazelBuild,
  mkAosBazelPackage,
  gcc-libs,
}: let
  version = "0.1.0";
  workspace =
    if stdenv.isCross
    then
      buildPackages.mkAosBazelWorkspace {
        root = ../..;
        toolchains = buildPackages.mkAosBazelCrossToolchains {
          crossPkgs = hostPackages;
        };
        sourceDirectories = [
          "tools/bazel/toolchains"
          "tools/bazel/rules"
          "crates/packages/aos-reapi-local"
        ];
        analysisTargets = ["//crates/packages/aos-reapi-local:package"];
      }
    else
      mkAosBazelWorkspace {
        root = ../..;
        sourceDirectories = [
          "tools/bazel/toolchains"
          "tools/bazel/rules"
          "crates/packages/aos-reapi-local"
        ];
        analysisTargets = ["//crates/packages/aos-reapi-local:package"];
      };
  bazelBuilder =
    if stdenv.isCross
    then buildPackages.mkAosBazelBuild
    else mkAosBazelBuild;
  build = bazelBuilder {
    pname = "aos-reapi-local-build";
    inherit version workspace;
    # The local REAPI daemon must never depend on itself during its own build.
    sharedBuildCache = false;
    bazelFlags = lib.optionals stdenv.isCross [
      "--platforms=//tools/bazel/toolchains:linux_${
        if stdenv.hostPlatform.isAarch64
        then "aarch64"
        else "x86_64"
      }"
    ];
    targets = ["//crates/packages/aos-reapi-local:package"];
  };
in
  mkAosBazelPackage {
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
    pname = "aos-reapi-local";
    inherit version build;
    packageLabel = "//crates/packages/aos-reapi-local:package";
    runtimeDeps = [gcc-libs];
    meta = {
      description = "Local REAPI v2 Unix-domain-socket cache and isolated execution daemon";
      license = "Apache-2.0";
      mainProgram = "aos-reapi-local";
    };
  }
