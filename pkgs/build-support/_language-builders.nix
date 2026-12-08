##! pkgs/build-support/_language-builders.nix — Language-specific package builders and dependency fetchers.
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
  # Wire fetchers with AOS toolchains (using lazy self-reference).
  fetchCargoDeps = args:
    lib.fetchCargoDeps (
      args
      // {
        cargo = resolvedBuildPackages.rust;
        inherit bootstrapTools;
        extraPaths = [
          stdenv.coreutils
          stdenv.tar
          stdenv.gzip
          resolvedBuildPackages.xz
          stdenv.patch
          stdenv.bash
        ];
        # Packaged fetch tools resolve their own runtime libraries. Retain an
        # explicit caller override without imposing one on every subprocess.
        extraLibPaths = args.extraLibPaths or [];
      }
    );

  fetchCargoVendor = args:
    lib.fetchCargoVendor (
      args
      // {
        cargo = resolvedBuildPackages.rust;
        python3 = resolvedBuildPackages.python3;
        git = resolvedBuildPackages.git;
        caCertificates = resolvedBuildPackages.ca-certificates;
        inherit bootstrapTools;
        extraPaths = [
          stdenv.coreutils
          stdenv.tar
          stdenv.gzip
          stdenv.sed
          resolvedBuildPackages.xz
          stdenv.bash
        ];
        extraLibPaths = args.extraLibPaths or [];
      }
    );

  fetchGoModules = args:
    lib.fetchGoModules (
      args
      // {
        go = resolvedBuildPackages.go;
        inherit bootstrapTools;
        extraPaths = [
          stdenv.coreutils
          stdenv.tar
          stdenv.gzip
          stdenv.bash
        ];
      }
    );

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

  cargoSpecificAttrs = [
    "cargoDeps"
    "cargoArtifacts"
    "cargoRoot"
    "cargoWorkspaceMembers"
    "cargoEnv"
    "cargoBuildCommands"
    "installCargoArtifacts"
    "cargoArtifactContract"
    "cargoNextest"
    "cargoNextestProfile"
    "cargoNextestOpenFilesLimit"
    "cargoNextestMaxTestThreads"
    "nextestFlags"
    "cargoFlags"
    "buildType"
    "checkType"
    "cargoTestFlags"
    "buildFeatures"
    "buildNoDefaultFeatures"
    "installBins"
    "installLibs"
    "doCheck"
    "doParallelCheck"
    "gitDeps"
  ];

  goSpecificAttrs = [
    "goModules"
    "goPackage"
    "goOutput"
    "goTargets"
    "goEnv"
    "cgoEnabled"
    "ldflags"
    "tags"
    "doCheck"
    "goTestFlags"
    "doParallelCheck"
    "sourceRoot"
    "postUnpack"
  ];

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

  autotoolsSpecificAttrs = [
    "configureFlags"
    "configureScript"
    "autoreconf"
    "makeFlags"
    "buildFlags"
    "installFlags"
    "installTargets"
    "sourceRoot"
    "postUnpack"
    "unpackCmd"
    "extraBuildDeps"
    "doBuild"
    "doCheck"
    "doCrossCheck"
    "checkTarget"
    "checkFlags"
    "checkPhase"
    "dontDisableStatic"
    "env"
  ];

  cmakeSpecificAttrs = [
    "cmakeFlags"
    "cmakeConfigureFlags"
    "cmakeGenerator"
    "cmakeBuildType"
    "cmakeInstallLibdir"
    "sourceDir"
    "buildDir"
    "sourceRoot"
    "postUnpack"
    "extraBuildDeps"
    "doBuild"
    "doCheck"
    "doCrossCheck"
    "checkPhase"
    "ctestFlags"
  ];

  mesonSpecificAttrs = [
    "mesonFlags"
    "mesonBuildType"
    "mesonLibdir"
    "buildDir"
    "sourceRoot"
    "postUnpack"
    "extraBuildDeps"
    "doCheck"
    "doCrossCheck"
    "checkPhase"
    "mesonTestFlags"
  ];

  pythonSpecificAttrs = [
    "python"
    "buildPython"
    "buildMode"
    "sourceRoot"
    "postUnpack"
    "extraBuildDeps"
    "buildPythonDeps"
    "pythonDeps"
    "installModules"
    "licenseFiles"
    "distInfo"
    "setupFlags"
    "crossExtension"
    "postInstall"
    "installCheck"
    "crossInstallCheck"
    "doCheck"
    "checkPhase"
    "mesonFlags"
    "mesonBuildType"
    "mesonLibdir"
    "mesonTestFlags"
    "doCrossCheck"
  ];

  joinFlags = flags:
    if builtins.isList flags
    then builtins.concatStringsSep " " flags
    else flags;

  mkUnpackPhase = {
    sourceRoot ? null,
    postUnpack ? "",
  }: {
    name = "unpack";
    script =
      ''
        if [ -d "$src" ]; then
          cp -r "$src" source
          chmod -R u+w source
        elif [ -f "$src" ]; then
          case "$src" in
            *.tar.gz|*.tgz)   tar xzf "$src" ;;
            *.tar.bz2|*.tbz2) tar xjf "$src" ;;
            *.tar.xz|*.txz)   tar xJf "$src" ;;
            *.tar.zst)        tar --zstd -xf "$src" ;;
            *.tar)            tar xf "$src" ;;
            *.zip)            unzip "$src" ;;
            *)                echo "Unknown archive format: $src"; exit 1 ;;
          esac
        else
          echo "Source not found: $src"
          exit 1
        fi
      ''
      + (
        if sourceRoot != null
        then ''
          cd ${sourceRoot}
        ''
        else ''
          if [ -d source ]; then
            cd source
          else
            ndirs=$(ls -d */ 2>/dev/null | wc -l)
            if [ "$ndirs" -eq 1 ]; then
              cd "$(ls -d */)"
            fi
          fi
        ''
      )
      + lib.optionalString (postUnpack != "") "\n${postUnpack}\n";
  };

  pythonVersionFor = python: let
    parts = builtins.match "([0-9]+\\.[0-9]+).*" (python.version or "");
  in
    if parts != null
    then builtins.head parts
    else throw "mkPythonPackage: could not parse major.minor from python version '${python.version or ""}'";

  # Re-thread `overrideAttrs` (and `override`) through a language wrapper so
  # wrapper-level args take effect when overridden (`doCheck`, `cargoTestFlags`,
  # `goTestFlags`, `bazelTarget`, etc.).
  addBuilderOverrides = builder: args: drv:
    drv
    // {
      override = f:
        builder (
          if builtins.isFunction f
          then f args
          else args // f
        );
      overrideAttrs = f:
        builder (
          args
          // (
            if builtins.isFunction f
            then f args
            else f
          )
        );
    };

  # Language builders consume dependency source bundles in addition to the
  # package's primary source. Keep both in the release evidence contract even
  # though these evaluation-only attributes do not enter the runtime closure.
  appendEvidenceSources = passthru: sources:
    passthru
    // {
      evidenceSources = (passthru.evidenceSources or []) ++ sources;
    };

  mkCargoPackage = args: let
    # Cross-building a Rust package needs a compiler that executes on the
    # Linux builder while carrying the selected target standard library.
    cargoBuildTool =
      if stdenv.isCross
      then
        if self.rust ? passthru && self.rust.passthru ? buildTool
        then self.rust.passthru.buildTool
        else throw "mkCargoPackage: cross Rust package does not expose passthru.buildTool"
      else resolvedBuildPackages.rust;
    cargoBuildTargetPrefix =
      lib.toUpper (builtins.replaceStrings ["-"] ["_"] stdenv.buildPlatform.config);
    cargoBuildCcPrefix = builtins.replaceStrings ["-"] ["_"] stdenv.buildPlatform.config;
    cargoTargetPrefix =
      lib.toUpper (builtins.replaceStrings ["-"] ["_"] stdenv.hostPlatform.config);
    cargoTargetRustflagsName = "CARGO_TARGET_${cargoTargetPrefix}_RUSTFLAGS";
    cargoEffectiveEnv =
      (args.cargoEnv or {})
      // lib.optionalAttrs (stdenv.isCross && stdenv.hostPlatform.isDarwin) {
        "${cargoTargetRustflagsName}" = builtins.concatStringsSep " " (
          builtins.filter
          (flag: flag != "")
          [
            (args.${cargoTargetRustflagsName} or "")
            ((args.cargoEnv or {}).${cargoTargetRustflagsName} or "")
            (args.RUSTFLAGS or "")
            "--remap-path-prefix=/build=."
          ]
        );
      };
    cargoBuildToolchain =
      if stdenv.isCross
      then
        resolvedBuildPackages.mkDerivation {
          pname = "cargo-native-build-toolchain";
          version = "0";
          src = null;
          runtimeDeps = [resolvedBuildPackages.cc];
          phases = [
            {
              name = "install";
              script = ''
                mkdir -p "$out/bin"

                write_wrapper() {
                  tool=$1
                  wrapper=$2
                  {
                    printf '%s\n' '#!${resolvedBuildPackages.bash}/bin/bash'
                    printf '%s\n' \
                      'unset AOS_CROSS_COMPILING AOS_GOARCH AOS_GOOS' \
                      'unset AOS_HARDENING_DISABLE AOS_HARDENING_ENABLE' \
                      'unset AOS_OBJECT_FORMAT AOS_RUST_TARGET' \
                      'unset AOS_TARGET_ARCH AOS_TARGET_PLATFORM' \
                      'unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH' \
                      'unset LIBRARY_PATH MACOSX_DEPLOYMENT_TARGET SDKROOT' \
                      'unset NIX_CFLAGS_COMPILE NIX_CFLAGS_LINK NIX_LDFLAGS'
                    printf 'exec %s "$@"\n' "$tool"
                  } > "$out/bin/$wrapper"
                  chmod +x "$out/bin/$wrapper"
                }

                write_wrapper ${resolvedBuildPackages.cc}/bin/cc cc
                write_wrapper ${resolvedBuildPackages.cc}/bin/c++ c++
                write_wrapper ${resolvedBuildPackages.cc}/bin/ar ar
                write_wrapper ${resolvedBuildPackages.cc}/bin/ranlib ranlib
              '';
            }
          ];
        }
      else resolvedBuildPackages.cc;
    # Cargo build scripts and proc macros execute on buildPlatform even when
    # their package is compiled for hostPlatform. Give the `cc` crate explicit
    # native tools for that role; the target-specific linker variables exported
    # by the cross stdenv continue to select the cross compiler for host output.
    cargoBuildToolchainEnv = lib.optionalAttrs stdenv.isCross {
      "CARGO_TARGET_${cargoBuildTargetPrefix}_LINKER" = "${cargoBuildToolchain}/bin/cc";
      "CARGO_TARGET_${cargoBuildTargetPrefix}_AR" = "${cargoBuildToolchain}/bin/ar";
      "CC_${cargoBuildCcPrefix}" = "${cargoBuildToolchain}/bin/cc";
      "CXX_${cargoBuildCcPrefix}" = "${cargoBuildToolchain}/bin/c++";
      "AR_${cargoBuildCcPrefix}" = "${cargoBuildToolchain}/bin/ar";
      "RANLIB_${cargoBuildCcPrefix}" = "${cargoBuildToolchain}/bin/ranlib";
    };
    cargoArtifactContract =
      {
        schema = "aos.cargo-artifact-contract/v1";
        system = stdenv.hostPlatform.system;
        rust = builtins.unsafeDiscardStringContext (toString cargoBuildTool);
        buildType = args.buildType or "release";
        checkType = args.checkType or (args.buildType or "release");
        buildFeatures = args.buildFeatures or [];
        buildNoDefaultFeatures = args.buildNoDefaultFeatures or false;
        cargoEnv = cargoEffectiveEnv;
        nativeInputs =
          map
          (dep: builtins.unsafeDiscardStringContext (toString dep))
          (
            builtins.map spliceBuildDependency (args.buildDeps or [])
            ++ runtimeDependencySupport.inputs (args.runtimeDeps or [])
          );
      }
      // (args.cargoArtifactContract or {});
    inheritedArtifacts = args.cargoArtifacts or null;
    sharedCargoTarget =
      sharedRustTargetDir
      != null
      && (args.sharedBuildCache or true)
      && !(args.installCargoArtifacts or false)
      && !isToolchainName (args.pname or args.name or "");
    cargoTargetKey = builtins.hashString "sha256" (builtins.toJSON {
      cachePermissionsVersion = 1;
      inherit cargoArtifactContract;
      cargoDeps = toString args.cargoDeps;
      cargoRoot = args.cargoRoot or ".";
      cargoFlags = args.cargoFlags or "";
      cargoBuildCommands = args.cargoBuildCommands or [];
      gitDeps = args.gitDeps or [];
      rustFlags = args.RUSTFLAGS or "";
      cc = toString stdenv.cc;
      inherit cargoBuildToolchainEnv;
    });
    cargoTargetDir = "${sharedRustTargetDir}/${args.pname or args.name or "cargo"}-${builtins.substring 0 20 cargoTargetKey}";
    cargoSourceId = builtins.hashString "sha256" (builtins.toJSON {
      source = toString args.src;
      patches = map toString (args.patches or []);
      postUnpack = args.postUnpack or "";
      prePatch = args.prePatch or "";
      postPatch = args.postPatch or "";
      preConfigure = args.preConfigure or "";
      postConfigure = args.postConfigure or "";
      preBuild = args.preBuild or "";
    });
    incrementalCargoBuild =
      sharedRustIncremental
      && (args.sharedBuildCache or true)
      && !(args.installCargoArtifacts or false)
      && !isToolchainName (args.pname or args.name or "");
    effectiveArtifacts =
      if sharedCargoTarget
      then null
      else inheritedArtifacts;
    cacheRustActions =
      sharedAccacheDir
      != null
      && sharedAccacheStateDir != null
      && (args.sharedBuildCache or true)
      && !isToolchainName (args.pname or args.name or "")
      && (args.pname or "") != "accache";
    rustActionEnvironment = mkAccacheEnvironment {
      compilers = {"${builtins.unsafeDiscardStringContext (toString cargoBuildTool)}/bin/rustc" = "rust";};
      roots =
        [cargoBuildTool]
        ++ builtins.map spliceBuildDependency (args.buildDeps or [])
        ++ runtimeDependencySupport.inputs (args.runtimeDeps or []);
      cacheDir = sharedAccacheDir;
      stateDir = sharedAccacheStateDir;
      llvmOptions = args.accacheLlvmOptions or {};
    };
    cargoBuildOnlyReferences =
      [args.cargoDeps cargoBuildTool]
      ++ lib.optional stdenv.isCross cargoBuildToolchain
      ++ lib.optional (effectiveArtifacts != null) effectiveArtifacts;
    artifactsCompatible =
      inheritedArtifacts
      == null
      || !(inheritedArtifacts ? passthru.cargoArtifactContract)
      || inheritedArtifacts.passthru.cargoArtifactContract == cargoArtifactContract;
    incompatibleArtifactFields =
      if inheritedArtifacts == null || !(inheritedArtifacts ? passthru.cargoArtifactContract)
      then []
      else let
        inheritedContract = inheritedArtifacts.passthru.cargoArtifactContract;
        fields = lib.unique (builtins.attrNames inheritedContract ++ builtins.attrNames cargoArtifactContract);
      in
        builtins.filter (field:
          !(builtins.hasAttr field inheritedContract)
          || !(builtins.hasAttr field cargoArtifactContract)
          || inheritedContract.${field} != cargoArtifactContract.${field})
        fields;
    cargoArgs =
      builtins.intersectAttrs (builtins.listToAttrs (
        map (n: {
          name = n;
          value = true;
        })
        cargoSpecificAttrs
      ))
      (args
        // {
          inherit cargoArtifactContract;
          cargoEnv = cargoEffectiveEnv;
          cargoArtifacts = effectiveArtifacts;
        })
      // lib.optionalAttrs sharedCargoTarget {
        inherit cargoSourceId;
        cargoCacheLock = resolvedBuildPackages.util-linux;
      };
    restArgs = removeAttrs args cargoSpecificAttrs;
  in
    if !artifactsCompatible
    then throw "mkCargoPackage (${args.pname or args.name or "unnamed"}): cargoArtifacts compatibility contract does not match the consumer (differing fields: ${builtins.concatStringsSep ", " incompatibleArtifactFields})"
    else
      addBuilderOverrides mkCargoPackage args (
        mkDerivation (
          restArgs
          // cargoBuildToolchainEnv
          // lib.optionalAttrs cacheRustActions rustActionEnvironment
          // lib.optionalAttrs sharedCargoTarget {
            CARGO_TARGET_DIR = cargoTargetDir;
          }
          // lib.optionalAttrs incrementalCargoBuild {
            CARGO_INCREMENTAL = "1";
          }
          // {
            buildDeps =
              [cargoBuildTool resolvedBuildPackages.jq]
              ++ lib.optional sharedCargoTarget resolvedBuildPackages.util-linux
              ++ (
                if args.cargoNextest or false
                then [resolvedBuildPackages.cargo-nextest]
                else []
              )
              ++ (args.buildDeps or []);
            phases = phases.cargoPhases cargoArgs;
            passthru =
              appendEvidenceSources (args.passthru or {}) [
                args.src
                args.cargoDeps
              ]
              // {inherit cargoArtifactContract;};
            disallowedReferences =
              (args.disallowedReferences or [])
              ++ lib.optionals (!(args.installCargoArtifacts or false)) cargoBuildOnlyReferences;
          }
        )
      );

  mkAosCargoPackage = args:
    if args ? src
    then throw "mkAosCargoPackage derives src from its Cargo package selectors"
    else
      addBuilderOverrides mkAosCargoPackage args (
        mkCargoPackage (
          (removeAttrs args ["aosWorkspaceIntegrationInputs"])
          // (removeAttrs (aosWorkspaceSliceFor args) ["configureWorkspace"])
        )
      );

  mkCargoArtifacts = args:
    mkCargoPackage (
      args
      // {
        pname = args.pname or "cargo-artifacts";
        installBins = false;
        installLibs = false;
        installCargoArtifacts = true;
        sharedBuildCache = false;
        passthru = (args.passthru or {}) // {isCargoArtifacts = true;};
        doCheck = false;
        dontStrip = true;
        dontPatchELF = true;
        dontNukeRefs = true;
      }
    );

  mkCargoNextestCheck = args:
    mkCargoPackage (
      args
      // {
        pname = args.pname or "cargo-nextest-check";
        cargoNextest = true;
        installBins = false;
        installLibs = false;
        doCheck = true;
        buildDeps = args.buildDeps or [];
      }
    );

  mkGoPackage = args: let
    sharedGoBuild =
      sharedGoCacheDir
      != null
      && (args.sharedBuildCache or true)
      && !isToolchainName (args.pname or args.name or "");
    goArgs =
      builtins.intersectAttrs (builtins.listToAttrs (
        map (n: {
          name = n;
          value = true;
        })
        goSpecificAttrs
      ))
      args;
    goTargetModules =
      lib.concatMap (target: lib.optional ((target.goModules or null) != null) target.goModules)
      (args.goTargets or []);
    goArgsWithDefaults =
      goArgs
      // lib.optionalAttrs ((args.goTargets or null) == null) {
        goOutput = args.goOutput or args.pname or (throw "mkGoPackage: goOutput or pname required");
      };
    restArgs = removeAttrs args goSpecificAttrs;
  in
    addBuilderOverrides mkGoPackage args (
      mkDerivation (
        restArgs
        // lib.optionalAttrs sharedGoBuild {
          GOCACHE = sharedGoCacheDir;
        }
        // {
          buildDeps = [resolvedBuildPackages.go] ++ (args.buildDeps or []);
          phases = phases.goPhases goArgsWithDefaults;
          passthru = appendEvidenceSources (args.passthru or {}) (
            [args.src]
            ++ lib.optional ((args.goModules or null) != null) args.goModules
            ++ goTargetModules
          );
          disallowedReferences = args.disallowedReferences or [resolvedBuildPackages.go];
        }
      )
    );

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

  mkAutotoolsPackage = args: let
    configureScript = args.configureScript or "./configure";
    autoreconf = args.autoreconf or false;
    dontDisableStatic = args.dontDisableStatic or false;
    configureFlagsStr = joinFlags (args.configureFlags or []);
    makeFlagsStr = joinFlags (args.makeFlags or []);
    buildFlagsStr = joinFlags (args.buildFlags or []);
    installFlagsStr = joinFlags (args.installFlags or []);
    installTargetsStr = joinFlags (args.installTargets or "install");
    doBuild = args.doBuild or true;
    checkPhase = args.checkPhase or null;
    doCheck = args.doCheck or (checkPhase != null);
    doCrossCheck = args.doCrossCheck or false;
    checkTarget = args.checkTarget or "check";
    checkFlagsStr = joinFlags (args.checkFlags or []);
    unpackCmd = args.unpackCmd or null;
    sourceRoot = args.sourceRoot or null;
    postUnpack = args.postUnpack or "";

    autotoolsUnpackPhase =
      if unpackCmd == null
      then mkUnpackPhase {inherit sourceRoot postUnpack;}
      else {
        name = "unpack";
        script =
          ''
            ${unpackCmd}
          ''
          + (
            if sourceRoot != null
            then ''
              cd ${sourceRoot}
            ''
            else ''
              if [ -d source ]; then
                cd source
              else
                ndirs=$(ls -d */ 2>/dev/null | wc -l)
                if [ "$ndirs" -eq 1 ]; then
                  cd "$(ls -d */)"
                fi
              fi
            ''
          )
          + lib.optionalString (postUnpack != "") "\n${postUnpack}\n";
      };

    configureCommand = builtins.concatStringsSep " " (
      [
        ''"''${CONFIG_SHELL:-${stdenv.shell}}"''
        configureScript
        "$configureFlags"
        ''--prefix="$out"''
      ]
      ++ lib.optional (!dontDisableStatic) "--disable-static"
      ++ lib.optional (configureFlagsStr != "") configureFlagsStr
    );

    autotoolsPhases =
      [
        autotoolsUnpackPhase
        {
          name = "configure";
          script = ''
            ${lib.optionalString autoreconf "autoreconf -fi\n"}${configureCommand}
          '';
        }
      ]
      ++ lib.optional doBuild {
        name = "build";
        script = ''
          make -j"$NIX_BUILD_CORES"${lib.optionalString (makeFlagsStr != "") " ${makeFlagsStr}"}${lib.optionalString (buildFlagsStr != "") " ${buildFlagsStr}"}
        '';
      }
      ++ lib.optional (doCheck && (!stdenv.isCross || doCrossCheck)) {
        name = "check";
        script =
          if checkPhase != null
          then checkPhase
          else ''
            make ${checkTarget}${lib.optionalString (makeFlagsStr != "") " ${makeFlagsStr}"}${lib.optionalString (checkFlagsStr != "") " ${checkFlagsStr}"}
          '';
      }
      ++ [
        {
          name = "install";
          script = ''
            make ${installTargetsStr}${lib.optionalString (makeFlagsStr != "") " ${makeFlagsStr}"}${lib.optionalString (installFlagsStr != "") " ${installFlagsStr}"}
          '';
        }
      ];

    restArgs = removeAttrs args autotoolsSpecificAttrs;
  in
    addBuilderOverrides mkAutotoolsPackage args (
      mkDerivation (
        restArgs
        // (args.env or {})
        // {
          buildDeps =
            [resolvedBuildPackages.gnumake]
            ++ lib.optionals autoreconf [
              resolvedBuildPackages.autoconf
              resolvedBuildPackages.automake
              resolvedBuildPackages.libtool
            ]
            ++ (args.extraBuildDeps or [])
            ++ (args.buildDeps or []);
          phases = args.phases or autotoolsPhases;
        }
      )
    );

  mkCmakePackage = args: let
    cmakeGenerator = args.cmakeGenerator or null;
    cmakeBuildType = args.cmakeBuildType or "Release";
    cmakeInstallLibdir = args.cmakeInstallLibdir or "lib";
    sourceDir = args.sourceDir or ".";
    buildDir = args.buildDir or "build";
    doBuild = args.doBuild or true;
    checkPhase = args.checkPhase or null;
    doCheck = args.doCheck or (checkPhase != null);
    doCrossCheck = args.doCrossCheck or false;
    ctestFlags = joinFlags (args.ctestFlags or []);
    cmakeFlagsStr = joinFlags (args.cmakeFlags or []);
    cmakeConfigureFlagsStr = joinFlags (args.cmakeConfigureFlags or []);
    generatorDep =
      if cmakeGenerator == "Ninja"
      then resolvedBuildPackages.ninja
      else resolvedBuildPackages.gnumake;
    configureCommand = builtins.concatStringsSep " " (
      [
        "cmake"
        "-S"
        sourceDir
        "-B"
        buildDir
      ]
      ++ lib.optionals (cmakeGenerator != null) ["-G" (lib.escapeShellArg cmakeGenerator)]
      ++ [
        "-DCMAKE_INSTALL_PREFIX=\"$out\""
      ]
      ++ lib.optional (cmakeInstallLibdir != null) "-DCMAKE_INSTALL_LIBDIR=${cmakeInstallLibdir}"
      ++ lib.optional (cmakeBuildType != null) "-DCMAKE_BUILD_TYPE=${cmakeBuildType}"
      ++ ["$cmakeFlags"]
      ++ lib.optional (cmakeConfigureFlagsStr != "") cmakeConfigureFlagsStr
    );
    cmakePhases =
      [
        (mkUnpackPhase {
          sourceRoot = args.sourceRoot or null;
          postUnpack = args.postUnpack or "";
        })
        {
          name = "configure";
          script = ''
            ${configureCommand}
          '';
        }
      ]
      ++ lib.optional doBuild {
        name = "build";
        script = ''
          cmake --build ${buildDir} --parallel "$NIX_BUILD_CORES"
        '';
      }
      ++ lib.optional (doCheck && (!stdenv.isCross || doCrossCheck)) {
        name = "check";
        script =
          if checkPhase != null
          then checkPhase
          else ''
            ctest --test-dir ${buildDir} --output-on-failure${lib.optionalString (ctestFlags != "") " ${ctestFlags}"}
          '';
      }
      ++ [
        {
          name = "install";
          script = ''
            cmake --install ${buildDir}
          '';
        }
      ];
    restArgs = removeAttrs args cmakeSpecificAttrs;
  in
    addBuilderOverrides mkCmakePackage args (
      mkDerivation (
        restArgs
        // {
          buildDeps =
            [resolvedBuildPackages.cmake generatorDep]
            ++ (args.extraBuildDeps or [])
            ++ (args.buildDeps or []);
          cmakeFlags = cmakeFlagsStr;
          phases = args.phases or cmakePhases;
        }
      )
    );

  mkMesonPackage = args: let
    mesonBuildType = args.mesonBuildType or "release";
    mesonLibdir = args.mesonLibdir or "lib";
    buildDir = args.buildDir or "build";
    checkPhase = args.checkPhase or null;
    doCheck = args.doCheck or (checkPhase != null);
    doCrossCheck = args.doCrossCheck or false;
    mesonTestFlags = joinFlags (args.mesonTestFlags or []);
    mesonFlagsStr = joinFlags (args.mesonFlags or []);
    mesonSitePackages = "${resolvedBuildPackages.meson}/lib/python3/site-packages";
    configureCommand = builtins.concatStringsSep " " (
      [
        "PYTHONPATH=\"${mesonSitePackages}''\${PYTHONPATH:+:\$PYTHONPATH}\""
        "meson setup ${buildDir}"
        "$mesonFlags"
        "--prefix=\"$out\""
      ]
      ++ lib.optional (mesonLibdir != null) "--libdir=${mesonLibdir}"
      ++ lib.optional (mesonBuildType != null) "--buildtype=${mesonBuildType}"
    );
    mesonPhases =
      [
        (mkUnpackPhase {
          sourceRoot = args.sourceRoot or null;
          postUnpack = args.postUnpack or "";
        })
        {
          name = "configure";
          script = ''
            ${configureCommand}
          '';
        }
        {
          name = "build";
          script = ''
            PYTHONPATH="${mesonSitePackages}''${PYTHONPATH:+:$PYTHONPATH}" \
              ninja -C ${buildDir} -j"$NIX_BUILD_CORES"
          '';
        }
      ]
      ++ lib.optional (doCheck && (!stdenv.isCross || doCrossCheck)) {
        name = "check";
        script =
          if checkPhase != null
          then checkPhase
          else ''
            PYTHONPATH="${mesonSitePackages}''${PYTHONPATH:+:$PYTHONPATH}" \
              meson test -C ${buildDir} --print-errorlogs${lib.optionalString (mesonTestFlags != "") " ${mesonTestFlags}"}
          '';
      }
      ++ [
        {
          name = "install";
          script = ''
            PYTHONPATH="${mesonSitePackages}''${PYTHONPATH:+:$PYTHONPATH}" \
              meson install -C ${buildDir}
          '';
        }
      ];
    restArgs = removeAttrs args mesonSpecificAttrs;
  in
    addBuilderOverrides mkMesonPackage args (
      mkDerivation (
        restArgs
        // {
          buildDeps =
            [
              resolvedBuildPackages.meson
              resolvedBuildPackages.ninja
              resolvedBuildPackages.pkg-config
              resolvedBuildPackages.python3
            ]
            ++ (args.extraBuildDeps or [])
            ++ (args.buildDeps or []);
          mesonFlags = mesonFlagsStr;
          phases = args.phases or mesonPhases;
        }
      )
    );

  mkPythonPackage = args: let
    python = args.python or self.python3;
    buildPython = args.buildPython or resolvedBuildPackages.python3;
    pythonMajorMinor = pythonVersionFor python;
    sitePackages = "lib/python${pythonMajorMinor}/site-packages";
    buildMode = args.buildMode or "copy";
    pname = args.pname or (throw "mkPythonPackage: pname required");
    pythonDeps = args.pythonDeps or [];
    buildPythonDeps = args.buildPythonDeps or [];
    installModules = args.installModules or [];
    licenseFiles = args.licenseFiles or [];
    distInfo = args.distInfo or null;
    setupFlags = joinFlags (args.setupFlags or []);
    crossExtension = args.crossExtension or false;
    postInstall = args.postInstall or "";
    installCheck = args.installCheck or "";
    crossInstallCheck = args.crossInstallCheck or "";
    checkPhase = args.checkPhase or null;
    doCheck = args.doCheck or (checkPhase != null);
    doCrossCheck = args.doCrossCheck or false;
    releaseVersion = (packageVersions.normalize (args.version or "0")).version;

    licenseInstallScript = lib.optionalString (licenseFiles != []) ''
      mkdir -p "$out/share/licenses/${pname}"
      ${builtins.concatStringsSep "\n" (map (f: ''cp ${f} "$out/share/licenses/${pname}/"'') licenseFiles)}
    '';

    distInfoScript = lib.optionalString (distInfo != null) (let
      distName = distInfo.name or pname;
      distVersion = distInfo.version or releaseVersion;
      distDir = "$site/${distName}-${distVersion}.dist-info";
      metadataText =
        distInfo.metadata
        or ''
          Metadata-Version: 2.1
          Name: ${distName}
          Version: ${distVersion}
        '';
    in ''
      metadata="${distDir}"
      mkdir -p "$metadata"
      ${
        if distInfo.fromPkgInfo or false
        then ''cp PKG-INFO "$metadata/METADATA"''
        else ''
          cat > "$metadata/METADATA" <<'EOF'
          ${metadataText}
          EOF
        ''
      }
      ${lib.optionalString ((distInfo.licenseFile or null) != null) ''
        cp ${distInfo.licenseFile} "$metadata/"
      ''}
      ${lib.optionalString (distInfo.installer or false) ''
        touch "$metadata/INSTALLER"
      ''}
      ${lib.optionalString ((distInfo.topLevel or null) != null) ''
        printf '%s\n' ${lib.escapeShellArg distInfo.topLevel} > "$metadata/top_level.txt"
      ''}
    '');

    effectiveInstallCheck =
      if stdenv.isCross
      then crossInstallCheck
      else installCheck;

    extensionLinker =
      if stdenv.hostPlatform.isDarwin
      then "$CC -bundle -Wl,-undefined,dynamic_lookup"
      else "$CC -shared";

    crossExtensionEnv = lib.optionalString (crossExtension && stdenv.isCross) ''
      set -- ${python}/lib/python${pythonMajorMinor}/_sysconfigdata_*.py
      test "$#" -eq 1 && test -f "$1"
      export _PYTHON_SYSCONFIGDATA_NAME="$(basename "$1" .py)"
      export _PYTHON_SYSCONFIGDATA_PATH=${python}/lib/python${pythonMajorMinor}
      export _PYTHON_HOST_PLATFORM=${
        if stdenv.hostPlatform.isDarwin
        then "darwin"
        else "linux"
      }-${
        if stdenv.hostPlatform.isAarch64
        then "aarch64"
        else "x86_64"
      }
      export CPPFLAGS="''${CPPFLAGS:-} -I${python}/include/python${pythonMajorMinor}"
      export LDSHARED="${extensionLinker}"
    '';

    setuptoolsDep = resolvedBuildPackages.setuptools;
    setupPythonPath = builtins.concatStringsSep ":" (
      ["${setuptoolsDep}/${sitePackages}"]
      ++ map (d: "${d}/${sitePackages}") buildPythonDeps
    );

    pythonPhases =
      if buildMode == "copy"
      then
        [
          (mkUnpackPhase {
            sourceRoot = args.sourceRoot or null;
            postUnpack = args.postUnpack or "";
          })
        ]
        ++ lib.optional (doCheck && (!stdenv.isCross || doCrossCheck)) {
          name = "check";
          script = checkPhase;
        }
        ++ [
          {
            name = "install";
            script = ''
              site="$out/${sitePackages}"
              mkdir -p "$site"
              ${builtins.concatStringsSep "\n" (map (m: ''cp -R ${m} "$site/"'') installModules)}
              ${licenseInstallScript}
              ${distInfoScript}
              ${postInstall}
              ${effectiveInstallCheck}
            '';
          }
        ]
      else if buildMode == "wheel"
      then [
        (mkUnpackPhase {
          sourceRoot = args.sourceRoot or null;
          postUnpack = args.postUnpack or "";
        })
        {
          name = "build";
          script = ''
            PYTHONPATH=${setuptoolsDep}/${sitePackages} \
              ${buildPython}/bin/python3 -c \
                'from setuptools.build_meta import build_wheel; build_wheel("dist")'
          '';
        }
        {
          name = "install";
          script = ''
            site="$out/${sitePackages}"
            mkdir -p "$site"
            ${buildPython}/bin/python3 - <<'PY'
            import os
            from pathlib import Path
            from zipfile import ZipFile

            wheel, = Path("dist").glob("*.whl")
            with ZipFile(wheel) as archive:
                archive.extractall(Path(os.environ["out"]) / "${sitePackages}")
            PY
            ${licenseInstallScript}
            ${postInstall}
            ${effectiveInstallCheck}
          '';
        }
      ]
      else if buildMode == "setuptools"
      then
        [
          (mkUnpackPhase {
            sourceRoot = args.sourceRoot or null;
            postUnpack = args.postUnpack or "";
          })
          {
            name = "build";
            script = ''
              ${crossExtensionEnv}
              export PYTHONPATH=${setupPythonPath}
              ${buildPython}/bin/python3 setup.py${lib.optionalString (setupFlags != "") " ${setupFlags}"} build
            '';
          }
          {
            name = "install";
            script = ''
              site="$out/${sitePackages}"
              export PYTHONPATH=${setupPythonPath}
              ${buildPython}/bin/python3 setup.py${lib.optionalString (setupFlags != "") " ${setupFlags}"} install --prefix="$out"
              ${licenseInstallScript}
              ${postInstall}
              ${effectiveInstallCheck}
            '';
          }
        ]
        ++ lib.optional (doCheck && (!stdenv.isCross || doCrossCheck)) {
          name = "check";
          script = checkPhase;
        }
      else if buildMode == "custom"
      then
        if builtins.isFunction (args.phases or null)
        then
          args.phases {
            inherit pythonMajorMinor sitePackages python buildPython;
          }
        else args.phases
      else throw "mkPythonPackage (${pname}): unsupported buildMode '${buildMode}'";

    restArgs = removeAttrs args (
      if buildMode == "custom"
      then builtins.filter (a: a != "postInstall") pythonSpecificAttrs
      else pythonSpecificAttrs
    );
  in
    if buildMode == "meson"
    then
      addBuilderOverrides mkPythonPackage args (
        mkMesonPackage (
          (removeAttrs args [
            "python"
            "buildPython"
            "buildMode"
            "buildPythonDeps"
            "pythonDeps"
            "installModules"
            "licenseFiles"
            "distInfo"
            "setupFlags"
            "crossExtension"
            "installCheck"
            "crossInstallCheck"
          ])
          // {
            PYTHON_VERSION = pythonMajorMinor;
            PYTHON_SITE_PACKAGES = sitePackages;
            runtimeDeps = lib.unique ([python] ++ pythonDeps ++ (args.runtimeDeps or []));
            propagatedDeps = lib.unique ([python] ++ pythonDeps ++ (args.propagatedDeps or []));
          }
        )
      )
    else
      addBuilderOverrides mkPythonPackage args (
        mkDerivation (
          restArgs
          // {
            PYTHON_VERSION = pythonMajorMinor;
            PYTHON_SITE_PACKAGES = sitePackages;
            buildDeps =
              [buildPython]
              ++ lib.optional (buildMode == "wheel" || buildMode == "setuptools") setuptoolsDep
              ++ buildPythonDeps
              ++ (args.extraBuildDeps or [])
              ++ (args.buildDeps or []);
            runtimeDeps = lib.unique ([python] ++ pythonDeps ++ (args.runtimeDeps or []));
            propagatedDeps = lib.unique ([python] ++ pythonDeps ++ (args.propagatedDeps or []));
            phases = pythonPhases;
          }
        )
      );
in {
  inherit
    fetchCargoDeps
    fetchCargoVendor
    fetchGoModules
    fetchNpmDeps
    fetchBazelDeps
    mkAccacheEnvironment
    addBuilderOverrides
    mkCargoPackage
    mkAosCargoPackage
    mkCargoArtifacts
    mkCargoNextestCheck
    mkGoPackage
    mkBazelPackage
    mkAutotoolsPackage
    mkCmakePackage
    mkMesonPackage
    mkPythonPackage
    ;
}
