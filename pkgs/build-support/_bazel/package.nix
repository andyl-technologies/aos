##! Builds (when `build == null`) and installs an AOS package via Bazel.
{
  pkgs,
  lib,
  aosWorkspaceVendor,
  addBuilderOverrides,
  defaultWorkspaceSources,
  aosBazelWorkspace,
  aosBazelCrossWorkspace,
  aosBazelRepositories,
  aosBazelCrossRepositories,
  mkAosBazelRuntimeTools,
  mkAosBazelWorkspace,
  mkAosBazelBuild,
}: let
  inherit (import ../_builders/_common.nix {inherit lib;}) appendEvidenceSources;

  mkAosBazelPackage = args @ {
    pname,
    version,
    src ? null,
    packageLabel,
    catalogName ? null,
    build ? null,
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
    buildDeps ? [],
    runtimeDeps ? [],
    propagatedDeps ? [],
    meta ? {},
    platformSupport ? null,
    smokeTest ? null,
    module ? null,
    moduleDeps ? [],
    outputs ? null,
    outputPackages ? null,
    outputChecks ? null,
    disallowedReferences ? null,
    disallowedRequisites ? null,
    nukeRefsKeep ? null,
    NIX_LDFLAGS ? null,
    dontStrip ? null,
    dontPatchELF ? null,
    checks ? null,
    passthru ? {},
    preInstall ? "",
    postInstall ? "",
  }: let
    resolvedBuild =
      if build != null
      then
        assert bazelFlags
        == []
        && extraRuntimeEnv == {}
        && hubConsoleDist == null
        && workspace == null
        && sourceDirectories == null
        && extraFiles == []
        && repositories == null
        && analysisTargets == null; build
      # First-party Bazel cross workspaces are Linux-only; Darwin targets use
      # Cargo recipes. Keep Linux-only Bazel packages evaluable as fail-closed
      # derivations on Darwin so cross-platform module closures (for example
      # `documentationArtifact` / `qualificationArtifact` on `openssh` or `aos`)
      # do not crash on a null cross workspace during release inventory eval.
      else if !pkgs.stdenv.hostPlatform.isLinux && workspace == null
      then null
      else let
        isCross = pkgs.stdenv.isCross;
        targetCpu =
          if pkgs.stdenv.hostPlatform.isAarch64
          then "aarch64"
          else if pkgs.stdenv.hostPlatform.isx86_64
          then "x86_64"
          else throw "mkAosBazelPackage: unsupported Linux CPU '${pkgs.stdenv.hostPlatform.system}'";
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
                  else defaultWorkspaceSources.sourceDirectories;
                extraFiles =
                  if sourceDirectories != null
                  then extraFiles
                  else defaultWorkspaceSources.extraFiles ++ extraFiles;
                toolchains = defaultWorkspace.toolchains;
                repositories = resolvedRepositories;
              }
              // lib.optionalAttrs (analysisTargets != null) {inherit analysisTargets;});
        effectiveBazelFlags =
          ["-c" "opt"]
          ++ lib.optionals isCross ["--platforms=//tools/bazel/toolchains:linux_${targetCpu}"]
          ++ bazelFlags;
      in
        bazelBuilder {
          pname = "${pname}-bazel-build";
          inherit version sharedBuildCache targets;
          workspace = resolvedWorkspace;
          bazelFlags = effectiveBazelFlags;
        };

    installSpecs =
      [
        {
          label = packageLabel;
          name = packageName;
          version = packageVersion;
        }
      ]
      ++ extraPackages;

    installCommands =
      lib.concatMapStringsSep "\n" (spec: ''
        ${pkgs.buildPackages.python3}/bin/python3 ${../../../tools/bazel/metadata/install_package.py} \
          --build ${resolvedBuild} --label ${lib.escapeShellArg spec.label} \
          --name ${lib.escapeShellArg spec.name} --version ${lib.escapeShellArg spec.version} \
          --output "$out"
      '')
      installSpecs;

    # Bazel-built packages compile from the immutable workspace source tree and
    # the workspace's vendored Cargo dependencies rather than a per-package src.
    # Retain both in the release source-evidence contract alongside any
    # caller-supplied sources.
    resolvedWorkspace =
      if resolvedBuild != null && resolvedBuild ? passthru && resolvedBuild.passthru ? bazelSelection
      then resolvedBuild.passthru.bazelSelection.workspace
      else null;
    workspaceRepos =
      if resolvedWorkspace != null
      then resolvedWorkspace.repositories or {}
      else {};
    defaultCargoEvidence =
      if workspaceRepos ? aos_crates && workspaceRepos.aos_crates ? passthru && workspaceRepos.aos_crates.passthru ? evidenceSources
      then workspaceRepos.aos_crates.passthru.evidenceSources
      else [
        (
          if pkgs.stdenv.isCross
          then pkgs.buildPackages.aosWorkspaceVendor
          else aosWorkspaceVendor
        )
      ];
    bazelEvidenceSources =
      lib.optional (src != null) src
      ++ lib.optionals (resolvedBuild != null) (
        [resolvedBuild.src]
        ++ (
          if passthru ? cargoDeps && passthru.cargoDeps != aosWorkspaceVendor
          then [passthru.cargoDeps]
          else defaultCargoEvidence
        )
      );
  in
    addBuilderOverrides mkAosBazelPackage args (
      pkgs.mkDerivation ({
          inherit pname version src runtimeDeps propagatedDeps meta;
          sharedBuildCache = false;
          buildDeps = [pkgs.buildPackages.python3] ++ buildDeps;
          # Dynamic Bazel-linked binaries link libgcc_s from the AOS GCC runtime
          # toolchain; preserve it during reference scrubbing without polluting
          # each recipe's declared runtimeDeps (static binaries hold no reference).
          nukeRefsKeep =
            (
              if nukeRefsKeep != null
              then nukeRefsKeep
              else []
            )
            ++ [pkgs.gcc-libs];
          passthru =
            appendEvidenceSources passthru bazelEvidenceSources
            // lib.optionalAttrs (resolvedBuild != null) {bazelBuild = resolvedBuild;};
          phases = [
            {
              name = "install";
              script =
                if resolvedBuild == null
                then ''
                  echo "mkAosBazelPackage: '${pname}' cannot be built for unsupported platform '${pkgs.stdenv.hostPlatform.system}'" >&2
                  exit 1
                ''
                else ''
                  ${preInstall}
                  ${installCommands}
                  ${postInstall}
                '';
            }
          ];
        }
        // lib.optionalAttrs (catalogName != null) {inherit catalogName;}
        // lib.optionalAttrs (platformSupport != null) {inherit platformSupport;}
        // lib.optionalAttrs (smokeTest != null) {inherit smokeTest;}
        // lib.optionalAttrs (module != null) {inherit module moduleDeps;}
        // lib.optionalAttrs (outputs != null) {inherit outputs;}
        // lib.optionalAttrs (outputPackages != null) {inherit outputPackages;}
        // lib.optionalAttrs (outputChecks != null) {inherit outputChecks;}
        // lib.optionalAttrs (disallowedReferences != null) {inherit disallowedReferences;}
        // lib.optionalAttrs (disallowedRequisites != null) {inherit disallowedRequisites;}
        // lib.optionalAttrs (NIX_LDFLAGS != null) {inherit NIX_LDFLAGS;}
        // lib.optionalAttrs (dontStrip != null) {inherit dontStrip;}
        // lib.optionalAttrs (dontPatchELF != null) {inherit dontPatchELF;}
        // lib.optionalAttrs (checks != null) {inherit checks;})
    );
in
  mkAosBazelPackage
