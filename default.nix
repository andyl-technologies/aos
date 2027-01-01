# default.nix — ANDYL OS
#
# The single entry point for everything AOS: library, packages, systems,
# modules, and checks. The flake wraps this for Nix flake consumers and
# adds dev-only things (devShell, formatter).
#
# Usage:
#   nix-build -A pkgs.coreutils                     Build a package
#   nix-build -A stdenv                              Build the production stdenv
#   nix-build -A systems.server.build.toplevel       Build the server system
#   nix-build -A systems.server.checks.boot-basics   Run a module check
#   nix-build -A systems.server.checks.system-boot   Run a system-level check
#   nix-build -A allChecks                           Run all tests
#   nix-build -A checks.eval-core                    Run fast core evaluation checks
#   nix-build -A checks.eval                         Run all native evaluation suites
#   nix-build -A checks.eval-suites.<suite>          Run one deeper evaluation suite
#
# Structure:
#   stdenv/        — Bootstrap chain + toolchain ladder + stdenv (self-contained)
#   pkgs/          — Package definitions
#   lib/           — Library functions (derivations, modules, types, build helpers)
#   modules/       — NixOS-style configuration modules (including tests)
#   systems/       — Golden image definitions (auto-discovered)
#   qualification/ — Release qualification contract and scenario catalog
#   tests/         — Repository check tree and fleet/build suites
{
  system ? builtins.currentSystem,
  crossSystem ? null,
  releasePlatforms ? null,
  releaseVersion ? null,
  containerPublicationInputsOverride ? null,
  sharedImageCacheDir ? null,
  sharedGoCacheDir ? null,
  sharedBazelCacheDir ? null,
  sharedBazelRemoteSocket ? null,
  sharedBazelRemoteExec ? false,
  sharedRustTargetDir ? null,
  sharedRustIncremental ? false,
  sharedAccacheDir ? null,
  sharedAccacheStateDir ? null,
  # Internal evaluation-sharing hooks used by host-coordinated release checks
  # and executors to avoid re-evaluating identical native/firmware package sets.
  sharedBuildPackages ? null,
  sharedFirmwarePackages ? null,
  sharedReleaseQualification ? null,
}:
assert (sharedAccacheDir == null) == (sharedAccacheStateDir == null);
assert !sharedBazelRemoteExec || sharedBazelRemoteSocket != null;
assert releaseVersion == null || (builtins.isString releaseVersion && releaseVersion != ""); let
  anySharedCache =
    sharedGoCacheDir
    != null
    || sharedBazelCacheDir != null
    || sharedBazelRemoteSocket != null
    || sharedRustTargetDir != null
    || sharedRustIncremental
    || sharedAccacheDir != null;

  lib = import ./lib {
    inherit system;
    # Every Nix builder executes on buildPlatform, including during a cross
    # build. Never select a target bash as the derivation builder.
    bash = buildStdenv.bash;
  };

  buildPlatform = lib.platform;
  hostPlatform =
    if crossSystem != null
    then lib.mkPlatform crossSystem
    else buildPlatform;
  selectedReleasePlatforms =
    if releasePlatforms == null
    then [hostPlatform]
    else releasePlatforms;
  requireReleasePlatforms = value:
    if releasePlatforms == null
    then throw "release evaluation requires an explicit releasePlatforms selection"
    else value;
  # An explicit target equal to the builder is still a native build. Release
  # commands name every platform, including the one executing their tools.
  isCrossBuild = hostPlatform.system != buildPlatform.system;

  # The native stdenv and package set provide tools that execute on the build
  # machine. A cross stdenv uses those tools while producing hostPlatform
  # outputs; Darwin selects its dedicated Linux-hosted cross environment below.
  buildStdenv = import ./stdenv {
    inherit buildPlatform;
    hostPlatform = buildPlatform;
    targetPlatform = buildPlatform;
  };

  # Toolchain outputs stay ordinary in development mode, while other build
  # dependencies join the shared-cache package set. This lets expensive
  # intermediate packages reuse compiler work without restarting the ladder.
  ordinaryBuildPackages =
    if sharedBuildPackages != null
    then sharedBuildPackages
    else if !isCrossBuild && !anySharedCache && releasePlatforms == null
    then pkgs
    else
      import ./pkgs {
        inherit lib;
        stdenv = buildStdenv;
      };
  buildPackages =
    if !isCrossBuild
    then pkgs
    else ordinaryBuildPackages;
  ordinaryToolchainPackages =
    if !anySharedCache
    then null
    else if !isCrossBuild
    then ordinaryBuildPackages
    else
      (import ./. {
        inherit system crossSystem;
      })
      .pkgs;

  stdenv =
    if !isCrossBuild
    then buildStdenv
    else if hostPlatform.isDarwin
    then
      import ./stdenv/darwin-cross.nix {
        inherit
          lib
          buildStdenv
          buildPackages
          buildPlatform
          hostPlatform
          ;
        targetPlatform = hostPlatform;
      }
    else
      import ./stdenv/linux-cross {
        inherit
          lib
          buildStdenv
          buildPackages
          buildPlatform
          hostPlatform
          ;
        targetPlatform = hostPlatform;
      };

  # UEFI firmware is freestanding guest code, independent of the host OS that
  # runs QEMU. Darwin package builds therefore use the matching Linux-target
  # GNU toolchain instead of producing Mach-O firmware inputs.
  firmwarePackages =
    if !hostPlatform.isDarwin
    then null
    else if hostPlatform.isAarch64
    then
      if !anySharedCache && sharedFirmwarePackages != null
      then sharedFirmwarePackages
      else let
        firmwarePlatform = lib.mkPlatform "aarch64-linux";
        firmwareStdenv = import ./stdenv/linux-cross {
          inherit
            lib
            buildStdenv
            buildPackages
            buildPlatform
            ;
          hostPlatform = firmwarePlatform;
          targetPlatform = firmwarePlatform;
        };
        ordinaryFirmwareToolchainPackages =
          if anySharedCache
          then
            (import ./. {
              inherit system;
              crossSystem = "aarch64-linux";
              sharedBuildPackages = ordinaryBuildPackages;
            })
            .pkgs
          else null;
      in
        import ./pkgs {
          inherit
            lib
            buildPackages
            sharedGoCacheDir
            sharedBazelCacheDir
            sharedBazelRemoteSocket
            sharedBazelRemoteExec
            sharedRustTargetDir
            sharedRustIncremental
            sharedAccacheDir
            sharedAccacheStateDir
            ;
          ordinaryToolchainPackages = ordinaryFirmwareToolchainPackages;
          stdenv = firmwareStdenv;
        }
    else buildPackages;

  # Host packages produce artifacts for hostPlatform. Package definitions use
  # pkgs.buildPackages for generators, compilers, and other executable build
  # dependencies, and ordinary package arguments for host libraries.
  pkgs = import ./pkgs {
    inherit
      lib
      stdenv
      buildPackages
      firmwarePackages
      sharedImageCacheDir
      sharedGoCacheDir
      sharedBazelCacheDir
      sharedBazelRemoteSocket
      sharedBazelRemoteExec
      sharedRustTargetDir
      sharedRustIncremental
      sharedAccacheDir
      sharedAccacheStateDir
      ordinaryToolchainPackages
      ;
    releasePlatforms = selectedReleasePlatforms;
  };

  allPackages = pkgs.mkDerivation {
    pname = "aos-all-packages";
    version = "0";
    src = null;
    buildDeps = map (name: pkgs.${name}) pkgs.packageNames;
    phases = [
      {
        name = "assemble";
        script = ''
          mkdir -p "$out"
          echo PASS > "$out/result"
        '';
      }
    ];
  };

  # Auto-discovered module list and golden-image system constructors.
  modules = import ./modules;
  systemSupport = import ./lib/build/mk-system.nix {
    inherit lib pkgs modules releaseVersion;
  };
  inherit
    (systemSupport)
    mkSystem
    mkFixtureSystem
    mkPackageFixtureSystem
    mkAbilityQualificationProjection
    serverSystemState
    serverSystem
    discoverSystems
    ;

  containerImages = discoverSystems.server.build.containers;
  containerDefinitions = lib.mapAttrs (_: image: image.definition) containerImages;

  # Testing harness and release qualification scenario catalog.
  testing = import ./lib/testing {inherit pkgs lib;};
  qualificationSupport = import ./qualification/scenarios.nix {
    inherit lib pkgs hostPlatform testing mkFixtureSystem discoverSystems serverSystemState sharedReleaseQualification;
  };
  inherit
    (qualificationSupport)
    nativeAdapterMatrix
    nativeOperationSpec
    releaseQualification
    releaseQualificationScenarios
    releaseQualificationCaseScenarios
    releaseQualificationExecutor
    ;

  # An x86_64 Linux maintainer host also installs the hosted aarch64-linux
  # executor so release qualification can run aarch64 guests under TCG.
  hostedAarch64 =
    if crossSystem == null && hostPlatform.system == "x86_64-linux"
    then
      import ./. {
        inherit system releaseVersion;
        crossSystem = "aarch64-linux";
        releasePlatforms =
          if releasePlatforms != null && builtins.elem "aarch64-linux" releasePlatforms
          then releasePlatforms
          else [
            "x86_64-linux"
            "aarch64-linux"
            "x86_64-darwin"
            "aarch64-darwin"
          ];
        sharedBuildPackages = ordinaryBuildPackages;
        sharedReleaseQualification = releaseQualification;
      }
    else null;
  hostedExecutors = lib.optionalAttrs (hostedAarch64 != null) {
    aarch64-linux = hostedAarch64.releaseQualificationExecutor;
  };
  releaseTooling = import ./pkgs/tools/aos/_release-tooling.nix {
    inherit lib;
    inherit (pkgs) runCommand runtimeShell;
    aos = pkgs.aos;
    releaseSigner = pkgs.aos-release-signer;
    executors = {${hostPlatform.system} = releaseQualificationExecutor;} // hostedExecutors;
  };

  # The versioned builder contract for downstream flakes.
  downstreamLib = import ./lib/downstream-api.nix {inherit pkgs;};

  checks = import ./tests/checks.nix {
    inherit
      lib
      pkgs
      buildPackages
      system
      crossSystem
      buildPlatform
      hostPlatform
      isCrossBuild
      sharedBazelCacheDir
      containerPublicationInputsOverride
      testing
      mkSystem
      mkFixtureSystem
      mkPackageFixtureSystem
      mkAbilityQualificationProjection
      serverSystem
      discoverSystems
      containerImages
      downstreamLib
      nativeAdapterMatrix
      nativeOperationSpec
      releaseQualification
      releaseQualificationScenarios
      releaseQualificationCaseScenarios
      releaseTooling
      hostedAarch64
      ordinaryBuildPackages
      ;
  };
in {
  inherit
    lib
    pkgs
    stdenv
    buildStdenv
    buildPackages
    modules
    mkSystem
    mkAbilityQualificationProjection
    containerImages
    containerDefinitions
    releaseQualification
    releaseQualificationExecutor
    releaseTooling
    allPackages
    downstreamLib
    checks
    ;

  # nix-build does not descend through arbitrary nested check attrsets. An
  # explicit list reaches every gate while stopping at derivations, whose
  # passthru attributes are metadata rather than additional checks.
  allChecks = lib.uniqueBy (check: check.drvPath) (
    lib.collect (value: builtins.isAttrs value && lib.isDerivation value) {
      repository = checks;
      systems = lib.mapAttrs (_: sys: sys.checks) discoverSystems;
    }
  );

  # Pure, fail-closed release eligibility data. The release coordinator reads
  # this value with strict JSON evaluation before resolving any derivation.
  releasePackageInventory = requireReleasePlatforms (
    pkgs.platformSupport.releaseInventory pkgs.allPackageNames
  );
  releasePackageDerivations = requireReleasePlatforms (
    pkgs.platformSupport.releaseDerivations {
      system = hostPlatform.system;
      packages = pkgs;
      names = pkgs.allPackageNames;
    }
  );
  releasePackageDerivationRoots = requireReleasePlatforms (
    pkgs.platformSupport.releaseDerivationRoots {
      system = hostPlatform.system;
      packages = pkgs;
      names = pkgs.allPackageNames;
    }
  );

  # Pure package-maintenance content. Git and local-clone identities are added
  # only by the local controller after strict canonical evaluation.
  maintenanceInventory = pkgs.maintenanceInventory;

  # Auto-discovered golden image systems.
  # Each system has .config, .options, .build, and .checks.
  systems = discoverSystems;
}
