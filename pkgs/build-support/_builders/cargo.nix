##! pkgs/build-support/_builders/cargo.nix — Cargo package builders and dependency fetchers.
{
  lib,
  stdenv,
  self,
  resolvedBuildPackages,
  mkDerivation,
  bootstrapTools,
  phases,
  runtimeDependencySupport,
  spliceBuildDependency,
  isToolchainName,
  aosWorkspaceSliceFor,
  mkAccacheEnvironment,
  sharedRustTargetDir,
  sharedRustIncremental,
  sharedAccacheDir,
  sharedAccacheStateDir,
  common,
}: let
  inherit (common) addBuilderOverrides appendEvidenceSources;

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
          runtimeDeps = [resolvedBuildPackages.bash resolvedBuildPackages.cc];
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
in {
  inherit
    fetchCargoDeps
    fetchCargoVendor
    mkCargoPackage
    mkAosCargoPackage
    mkCargoArtifacts
    mkCargoNextestCheck
    ;
}
