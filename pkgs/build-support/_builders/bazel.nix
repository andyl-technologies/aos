##! pkgs/build-support/_builders/bazel.nix — Bazel package builder and dependency fetcher.
{
  lib,
  stdenv,
  resolvedBuildPackages,
  mkDerivation,
  bootstrapTools,
  phases,
  packageVersions,
  spliceBuildDependency,
  isToolchainName,
  sharedBazelCacheDir,
  sharedBazelRemoteSocket,
  sharedBazelRemoteExec,
  common,
}: let
  inherit (common) addBuilderOverrides appendEvidenceSources;

  bazelSpecificAttrs = [
    "bazelDeps"
    "bazel"
    "jdk"
    "tools"
    "caCertificates"
    "bazelTarget"
    "bazelFlags"
    "bazelBuildFlags"
    "bazelFetchFlags"
    "scrubMap"
    "depsHash"
    "fetchPostPatch"
    "fetchEnv"
    "postFetch"
    "removeRepos"
    "populateBCR"
    "captureModuleLock"
    "installPhase"
    "preBazelBuild"
    "bazelShellExtraLibDirs"
  ];

  # Bazel repository helpers and downloaded executable repair always run on the
  # build machine.
  bazelBootstrapTools =
    if stdenv.isCross
    then resolvedBuildPackages.cc
    else bootstrapTools;

  bazelBuildStdenv =
    if stdenv.isCross
    then resolvedBuildPackages.stdenv
    else stdenv;

  # Immutable store directory with legacy glibc soname symlinks for Bazel Rust
  # link actions.
  bazelRustLinkLibs =
    resolvedBuildPackages.runCommand "bazel-rust-link-libs"
    {
      allowSubstitutes = false;
      preferLocalBuild = true;
    }
    ''
      mkdir -p "$out"
      INTERP=$(cat "${bazelBootstrapTools}/nix-support/dynamic-linker")
      BT_LIB=$(dirname "$INTERP")
      for compat_lib in util:1 rt:1 dl:2 pthread:0; do
        compat_name="''${compat_lib%%:*}"
        compat_soname="''${compat_lib##*:}"
        if [ -e "$BT_LIB/lib$compat_name.so.$compat_soname" ]; then
          ln -sf "$BT_LIB/lib$compat_name.so.$compat_soname" "$out/lib$compat_name.so"
        fi
      done
    '';

  fetchBazelDeps = args:
    lib.fetchBazelDeps (
      args
      // {
        bootstrapTools = bazelBootstrapTools;
        caCertificates = args.caCertificates or resolvedBuildPackages.ca-certificates;
      }
    );

  mkBazelPackage = args: let
    allowSharedBazel =
      (args.sharedBuildCache or true)
      && !isToolchainName (args.pname or args.name or "");
    sharedBazelBuild = sharedBazelCacheDir != null && allowSharedBazel;
    sharedBazelRemote = sharedBazelRemoteSocket != null && allowSharedBazel;
    bazel = args.bazel or resolvedBuildPackages.bazel;
    jdk = args.jdk or resolvedBuildPackages.openjdk;
    tools = args.tools or [];
    caCerts = args.caCertificates or resolvedBuildPackages.ca-certificates;
    bazelTarget = args.bazelTarget or (throw "mkBazelPackage: bazelTarget required");
    bazelFlags = args.bazelFlags or [];
    bazelBuildFlags = args.bazelBuildFlags or [];
    scrubMap = args.scrubMap or {};
    installPhase = args.installPhase or (throw "mkBazelPackage: installPhase required");
    bazelShellExtraLibDirs = args.bazelShellExtraLibDirs or [];
    bazelActionTools = lib.unique (
      tools
      ++ bazelBuildStdenv.initialPath
      ++ [bazelBootstrapTools]
    );
    bazelActionPath = builtins.concatStringsSep ":" (
      builtins.map (d: "${builtins.toString d}/bin") bazelActionTools
    );
    bazelBuildTools = lib.unique (
      bazelActionTools
      ++ [
        jdk
        bazel
        resolvedBuildPackages.patchelf
        resolvedBuildPackages.nuke-references
      ]
      ++ stdenv.initialPath
      ++ builtins.map spliceBuildDependency (args.buildDeps or [])
    );
    bazelBashWrapper =
      resolvedBuildPackages.runCommand "${args.pname or "bazel"}-bash-with-path"
      {
        allowSubstitutes = false;
        preferLocalBuild = true;
      }
      ''
        mkdir -p "$out/bin"
        INTERP=$(cat "${bazelBootstrapTools}/nix-support/dynamic-linker")
        BT_LIB=$(dirname "$INTERP")
        LIB_DIRS="${lib.concatMapStrings (d: "${toString d}:") bazelShellExtraLibDirs}$BT_LIB"
        {
          printf '#!%s\n' "${bazelBuildStdenv.bash}/bin/bash"
          printf "export PATH='%s'\n" ${lib.escapeShellArg bazelActionPath}
          printf 'export LD_LIBRARY_PATH="%s''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"\n' "$LIB_DIRS"
          printf 'exec %s "$@"\n' "${bazelBuildStdenv.bash}/bin/bash"
        } > "$out/bin/bash-with-path"
        chmod +x "$out/bin/bash-with-path"
        "${bazelBuildStdenv.bash}/bin/bash" -n "$out/bin/bash-with-path"
      '';

    deps =
      args.bazelDeps
      or (fetchBazelDeps {
        name = "${args.pname or "bazel"}-deps-${(packageVersions.normalize (args.version or "0")).version}";
        inherit (args) src;
        hash = args.depsHash or lib.fakeHash;
        inherit bazel jdk tools;
        caCertificates = caCerts;
        postPatch = args.postPatch or "";
        fetchPostPatch = args.fetchPostPatch or "";
        inherit bazelTarget bazelFlags;
        bazelFetchFlags = args.bazelFetchFlags or [];
        env = args.fetchEnv or {};
        inherit scrubMap;
        postFetch = args.postFetch or "";
        removeRepos =
          args.removeRepos
          or [
            "bazel_tools"
            "embedded_jdk"
            "local_config_cc"
            "local_jdk"
          ];
        populateBCR = args.populateBCR or true;
        captureModuleLock = args.captureModuleLock or false;
      });

    restArgs = removeAttrs args bazelSpecificAttrs;
  in
    addBuilderOverrides mkBazelPackage args (
      mkDerivation (
        restArgs
        // lib.optionalAttrs sharedBazelBuild {
          AOS_BAZEL_DISK_CACHE = sharedBazelCacheDir;
        }
        // lib.optionalAttrs sharedBazelRemote (
          {
            AOS_BAZEL_REMOTE_SOCKET = sharedBazelRemoteSocket;
          }
          // lib.optionalAttrs sharedBazelRemoteExec {
            AOS_BAZEL_REMOTE_EXEC = "1";
          }
        )
        // {
          buildDeps =
            [
              bazel
              jdk
              resolvedBuildPackages.patchelf
            ]
            ++ tools
            ++ (args.buildDeps or []);
          passthru = appendEvidenceSources (args.passthru or {}) [
            args.src
            deps
          ];
          phases = phases.bazelPhases {
            bazelDeps = deps;
            inherit bazel jdk;
            tools = bazelActionTools;
            buildPathTools = bazelBuildTools;
            bashWrapper = bazelBashWrapper;
            rustLinkLibs = bazelRustLinkLibs;
            bootstrapTools = bazelBootstrapTools;
            patchelf = resolvedBuildPackages.patchelf;
            bash = bazelBuildStdenv.bash;
            caCertificates = caCerts;
            inherit bazelTarget bazelFlags bazelBuildFlags;
            inherit scrubMap;
            preBuild = args.preBazelBuild or "";
            inherit installPhase;
          };
        }
      )
    );
in {
  inherit fetchBazelDeps mkBazelPackage;
}
