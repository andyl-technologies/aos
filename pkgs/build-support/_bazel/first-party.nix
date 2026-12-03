##! Builds and installs a first-party AOS package via Bazel (native or Linux cross).
{
  pkgs,
  lib,
  aosBazelWorkspace,
  aosBazelCrossWorkspace,
  aosBazelRepositories,
  aosBazelCrossRepositories,
  mkAosBazelRuntimeTools,
  mkAosBazelWorkspace,
  mkAosBazelBuild,
  mkAosBazelPackage,
}: args @ {
  pname,
  version,
  packageLabel,
  packageName ? pname,
  packageVersion ? version,
  extraPackages ? [],
  targets ? [packageLabel] ++ map (spec: spec.label) extraPackages,
  sharedBuildCache ? true,
  bazelFlags ? [],
  extraRuntimeEnv ? {},
  hubConsoleDist ? null,
  workspace ? null,
  sourceDirectories ? null,
  extraFiles ? [],
  repositories ? null,
  analysisTargets ? null,
  ...
}: let
  isCross = pkgs.stdenv.isCross;
  targetCpu =
    if pkgs.stdenv.hostPlatform.isAarch64
    then "aarch64"
    else if pkgs.stdenv.hostPlatform.isx86_64
    then "x86_64"
    else throw "mkAosBazelFirstPartyPackage: unsupported Linux CPU '${pkgs.stdenv.hostPlatform.system}'";
  defaultWorkspace =
    if isCross
    then aosBazelCrossWorkspace
    else aosBazelWorkspace;
  defaultRepos =
    if isCross
    then aosBazelCrossRepositories
    else aosBazelRepositories;
  workspaceBuilder =
    if isCross
    then pkgs.buildPackages.mkAosBazelWorkspace
    else mkAosBazelWorkspace;
  bazelBuilder =
    if isCross
    then pkgs.buildPackages.mkAosBazelBuild
    else mkAosBazelBuild;
  resolvedRepositories =
    if repositories != null
    then repositories
    else if extraRuntimeEnv != {} || hubConsoleDist != null
    then
      defaultRepos
      // {
        aos_runtime_tools = mkAosBazelRuntimeTools {
          runtimePkgs = pkgs;
          extraEnvFiles = extraRuntimeEnv;
          inherit hubConsoleDist;
        };
      }
    else defaultRepos;
  resolvedWorkspace =
    if workspace != null
    then workspace
    else if sourceDirectories == null && extraFiles == [] && repositories == null && extraRuntimeEnv == {} && hubConsoleDist == null
    then defaultWorkspace
    else
      workspaceBuilder ({
          root = ../../..;
          sourceDirectories =
            if sourceDirectories != null
            then sourceDirectories
            else ["api/proto" "crates" "tests/crucible/fixtures" "tools/bazel"];
          extraFiles =
            if sourceDirectories != null
            then extraFiles
            else
              [
                "pkgs/security/BUILD.bazel"
                "pkgs/security/aos-ebpf-lsm-policy.bpf.c"
                "pkgs/security/aos-ebpf-lsm-policy.c"
                "pkgs/security/aos-ebpf-net-policy.bpf.c"
                "pkgs/security/aos-ebpf-net-policy.c"
              ]
              ++ extraFiles;
          toolchains = defaultWorkspace.toolchains;
          repositories = resolvedRepositories;
        }
        // lib.optionalAttrs (analysisTargets != null) {inherit analysisTargets;});
  effectiveBazelFlags =
    ["-c" "opt"]
    ++ lib.optionals isCross ["--platforms=//tools/bazel/toolchains:linux_${targetCpu}"]
    ++ bazelFlags;
  build = bazelBuilder {
    pname = "${pname}-bazel-build";
    inherit version sharedBuildCache targets;
    workspace = resolvedWorkspace;
    bazelFlags = effectiveBazelFlags;
  };
  packageArgs = builtins.removeAttrs args [
    "targets"
    "sharedBuildCache"
    "bazelFlags"
    "extraRuntimeEnv"
    "hubConsoleDist"
    "workspace"
    "sourceDirectories"
    "extraFiles"
    "repositories"
    "analysisTargets"
  ];
in
  mkAosBazelPackage (packageArgs
    // {
      inherit pname version build packageLabel packageName packageVersion extraPackages;
    })
