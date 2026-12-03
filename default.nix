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
# Architecture:
#   Check derivations are produced inside the module system via
#   modules/base/checks.nix, which transforms system.checks specs
#   into system.build.checks derivations. Each system variant
#   (server, edge) gets its own set of checks accessible as
#   systems.<name>.checks.<check-name>.
#
# Structure:
#   stdenv/  — Bootstrap chain + toolchain ladder + stdenv (self-contained)
#   pkgs/    — Package definitions
#   lib/     — Library functions (derivations, modules, types, etc.)
#   modules/ — NixOS-style configuration modules (including tests)
#   systems/ — Golden image definitions (auto-discovered)
{
  system ? builtins.currentSystem,
  crossSystem ? null,
  releasePlatforms ? null,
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
}:
assert (sharedAccacheDir == null) == (sharedAccacheStateDir == null);
assert !sharedBazelRemoteExec || sharedBazelRemoteSocket != null; let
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
  ordinaryBuildPackages = import ./pkgs {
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
  # GNU toolchain instead of producing Mach-O firmware inputs. x86_64 reuses
  # the native build package set; aarch64 needs the existing Linux cross set.
  firmwarePackages =
    if !hostPlatform.isDarwin
    then null
    else if hostPlatform.isAarch64
    then let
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

  # Auto-discovered module list.
  modules = import ./modules;

  # Build a system from a system definition module (or list of modules).
  #
  # Accepts three calling conventions:
  #   mkSystem ./path.nix                              — single module path
  #   mkSystem [ ./a.nix ./b.nix ]                     — list of modules
  #   mkSystem { modules = [...]; specialArgs = {}; }   — full attrset
  #
  # Inline modules support evaluation-only callers. Exported image outputs
  # require source-backed module paths because the in-image evaluator must
  # replay the exact same module graph. The private fixture constructor below
  # admits ephemeral test overlays that never become deployable config input.
  mkSystemState = {allowInlineModules ? false}: args: let
    moduleList =
      if builtins.isList args
      then args
      else if builtins.isAttrs args && args ? modules
      then args.modules
      else [args];
    specialArgs =
      if builtins.isAttrs args && args ? specialArgs
      then args.specialArgs
      else {};
    # A caller-provided package set binds the exact retained artifacts used by
    # both image construction and the native deployment descriptors.
    effectivePkgs = specialArgs.pkgs or pkgs;
    systemName =
      if builtins.isAttrs args && args ? systemName
      then args.systemName
      else "system";
    moduleSpecialArgs = specialArgs // {inherit systemName;};
    # The on-host resolver supplies the verified `host.nix`
    # store path here as an operator-provenance module, so its bare defs are
    # lifted to the reserved priority-75 band (see `lib/modules.nix`
    # `operatorModules`). Defaults `[]` — no caller sets it yet, so every
    # existing system evaluates identically.
    operatorModules =
      if builtins.isAttrs args && args ? operatorModules
      then args.operatorModules
      else [];
    # Generation-pinned supplemental modules are a distinct resolver lane:
    # equal operator priority, separately attributable runtime provenance.
    runtimeModules =
      if builtins.isAttrs args && args ? runtimeModules
      then args.runtimeModules
      else [];
    packageModules =
      if builtins.isAttrs args && args ? packageModules
      then args.packageModules
      else [];
    inlineSystemModules = builtins.filter (module: !builtins.isPath module) moduleList;
    systemModules =
      if inlineSystemModules == []
      then moduleList
      else if allowInlineModules
      then builtins.filter builtins.isPath moduleList
      else
        throw
        "mkSystem: image assembly requires every system module to be a source path; received ${toString (builtins.length inlineSystemModules)} inline module(s)";
    # Resolve the static package selection before admitting package modules.
    # This pass chooses the module set only; the final evaluation below remains
    # the sole authoritative configuration fixed point.
    selectionEvaluation = lib.evalModules {
      modules =
        modules
        ++ builtins.seq systemModules moduleList
        ++ [
          {
            aos.activation.stages.initrd.configurationBuilders = [
              (stage: {
                # Early provisioning projects storage policy from the original
                # host sources. Host payload admission belongs to host activation.
                packages =
                  lib.optional (builtins.any (record: record.name == "aos-storage-provisioning-provider") (lib.packageModules.closure stage.packages))
                  (import ./pkgs/boot/_aos-host-evaluation-input/build.nix {
                    pkgs = effectivePkgs;
                    evaluationInput = hostProjectionInput;
                  });
                configuration = [];
              })
            ];
          }
        ];
      inherit pkgs lib operatorModules runtimeModules packageModules;
      specialArgs = moduleSpecialArgs;
    };
    hostProjectionInput = lib.build.evaluationInput (
      abilityEvaluation.hostStageSpecialArgs.evaluationInput.nativeEvaluationInputs
      // {
        inherit lib;
        pkgs = effectivePkgs;
        system = effectivePkgs.stdenv.hostPlatform.system;
        retainPayloads = false;
      }
    );
    evaluationInputFor = stage: {
      evaluationInput = lib.build.evaluationInput {
        inherit lib;
        pkgs = effectivePkgs;
        system = effectivePkgs.stdenv.hostPlatform.system;
        inherit (stage) packages packageArtifacts scope configuration runtimeConfiguration supplementalInputs osRelease;
      };
    };
    abilityEvaluation = import ./lib/build/evaluate-stages.nix {
      stageSpecialArgsFor = evaluationInputFor;
      inherit
        lib
        pkgs
        modules
        moduleList
        selectionEvaluation
        packageModules
        operatorModules
        runtimeModules
        moduleSpecialArgs
        systemName
        ;
    };
    inherit
      (abilityEvaluation)
      hostPackages
      hostPackageArtifacts
      hostStageSpecialArgs
      initrdStageSpecialArgs
      initrdPackages
      initrdPackageArtifacts
      finalPackageModules
      hostAbilityEvaluation
      hostConfigurationSources
      initrdConfigurationSources
      hostScope
      initrdPackageModules
      initrdScope
      initrdAbilityEvaluation
      ;
  in let
    finalHostEvaluation = lib.evalModules {
      modules =
        modules
        ++ moduleList
        ++ [
          {
            aos.activation.scope = hostScope;
          }
        ];
      inherit pkgs lib runtimeModules;
      operatorModules = operatorModules ++ hostConfigurationSources;
      packageModules = finalPackageModules;
      specialArgs =
        moduleSpecialArgs
        // hostStageSpecialArgs
        // {
          initrdEvaluationInput = initrdStageSpecialArgs.evaluationInput;
          packageModulesAvailable = true;
          inherit hostConfigurationSources initrdConfigurationSources;
          inherit hostPackages hostPackageArtifacts initrdPackages initrdPackageArtifacts initrdPackageModules initrdAbilityEvaluation;
          hostPackageModules = finalPackageModules;
        };
    };
  in {
    qualificationProjection = abilityEvaluation.qualificationProjection;
    system =
      finalHostEvaluation
      // {
        qualificationProjection = abilityEvaluation.qualificationProjection;
        # Extensions are ephemeral evaluation overlays. Rebuild every
        # resolver stage while allowing the caller's inline module values.
        extendModules = extension: let
          extraModules = extension.modules or [];
        in
          (mkSystemState {allowInlineModules = true;} (
            {
              modules = moduleList ++ extraModules;
              inherit
                specialArgs
                operatorModules
                runtimeModules
                packageModules
                systemName
                ;
            }
            // builtins.removeAttrs extension ["modules"]
          ))
          .system;
      };
  };
  mkSystem = args: (mkSystemState {} args).system;
  # Repository fixtures may layer ephemeral values that are never accepted as
  # deployable configuration sources. Replay tests use source-backed modules.
  mkFixtureSystem = args:
    (mkSystemState {allowInlineModules = true;} args).system;
  # Package integration checks inspect provider-neutral declarations through
  # the current manager provider. Supply the common build's kernel package and
  # the explicit manager selection without pulling in a complete image payload.
  mkPackageFixtureSystem = args:
    mkFixtureSystem (
      args
      // {
        modules =
          [
            ./systems/_ability-providers.nix
            ./systems/_artifact-backend.nix
            ./systems/_kernel.nix
            ./systems/_system-manager.nix
          ]
          ++ (args.modules or []);
      }
    );
  mkAbilityQualificationProjection = args:
    (mkSystemState {} args).qualificationProjection;

  # Auto-discover system definitions from ./systems/*.nix
  discoverSystems = let
    entries = builtins.readDir ./systems;
    nixFiles = builtins.filter (
      name:
        entries.${name}
        == "regular"
        && builtins.match ".*\\.nix" name != null
        && builtins.substring 0 1 name != "_"
    ) (builtins.attrNames entries);
  in
    builtins.listToAttrs (
      map (name: {
        name = lib.removeSuffix ".nix" name;
        value = let
          variant = ./systems + "/${name}";
          evaluated =
            if name == "server"
            then serverSystem
            else
              mkSystem {
                modules = [variant];
                systemName = lib.removeSuffix ".nix" name;
              };
        in {
          config = evaluated.config;
          options = evaluated.options;
          # Re-expose `extendModules` so callers holding a discovered system
          # (e.g. the fleet harness, which bakes per-VM identity via
          # `environment.etc`) can overlay a fragment without rebuilding the
          # module list. Retains this variant's native stage sources.
          inherit (evaluated) extendModules;
          # Installer media for writing to a USB stick; pass hostConfiguration
          # to place a host.nix on its AOS-META partition.
          installerMedia = {hostConfiguration ? null}:
            lib.build.installerMedia {
              system = evaluated;
              inherit hostConfiguration;
            };
          build = {
            toplevel = evaluated.config.system.build.toplevel;
            kernel = evaluated.config.system.build.kernel;
            initrd = evaluated.config.system.build.initrd;
            image = evaluated.config.system.build.image;
            # Null unless the variant defers signing to the release finalizer,
            # in which case it replaces `image` as the variant's only output.
            unsignedImageAssembly = evaluated.config.system.build.unsignedImageAssembly;
            containers = evaluated.config.system.build.containers;
            defaultContainer = evaluated.config.system.build.defaultContainer;
          };
          # VM test derivations — produced inside the module system by
          # modules/base/checks.nix, not by external collection scripts.
          checks = evaluated.config.system.build.checks;
        };
      })
      nixFiles
    );

  # ---------------------------------------------------------------------------
  # Test infrastructure
  # ---------------------------------------------------------------------------

  # The default system used for eval/build checks and package integration tests.
  serverSystemState = mkSystemState {} {
    modules = [./systems/server.nix];
    systemName = "server";
  };
  serverSystem = serverSystemState.system;
  renderedEvalSuites = import ./lib/testing/eval.nix {
    inherit pkgs lib;
    mkDeployableSystem = mkSystem;
    mkSystem = mkFixtureSystem;
    system = serverSystem;
  };
  configProvenanceChecks = import ./lib/testing/config-provenance.nix {inherit pkgs;};
  # Single-VM checks use a writable ext4 test disk assembled by
  # lib/testing/vm.nix. Evaluate their system with the matching root contract;
  # the production server system remains EROFS + dm-verity and is exercised by
  # the image and fleet checks that construct its authenticated partition set.
  serverVmSystem = mkSystem {
    modules = [./systems/_server-vm.nix];
    systemName = "server-vm";
  };
  containerImages = discoverSystems.server.build.containers;
  containerDefinitions = lib.mapAttrs (_: image: image.definition) containerImages;

  # Testing harness (headless mode for package integration tests)
  testing = import ./lib/testing {inherit pkgs lib;};
  qualificationPackageNamesByPlatform = builtins.listToAttrs (
    map (platform: {
      name = platform;
      value =
        pkgs.platformSupport.publicationEligibleNames
        platform
        pkgs.allPackageNames;
    })
    pkgs.platformSupport.platforms
  );
  nativeAdapterMatrix = import ./qualification/modules/_native-adapter-matrix.nix {
    inherit lib;
    projection = serverSystemState.qualificationProjection;
    regressions = [
      "checks.fleet.runtime-module-composition"
      "checks.fleet.k3s-control-plane-worker"
      "checks.fleet.ability-native-power-loss"
      "checks.fleet.system-image-rollback"
    ];
  };
  releaseQualification = import ./qualification {
    inherit lib nativeAdapterMatrix nativeOperationSpec;
    # Classification covers the whole inventory, including inapplicable roots.
    packageNames = pkgs.allPackageNames;
    # The package inventory blocks exactly these platforms' cells.
    inherit (pkgs.platformSupport) deferredPlatforms;
  };
  qualificationExecutorIdentity = "aos-${hostPlatform.system}-qualification-v1";
  qualificationReportScenario = testing.mkQualificationReportScenario {
    name = "aos-qualification-${hostPlatform.system}-report";
    identity = qualificationExecutorIdentity;
    reportRoot = "/run/aos-release/qualification-reports/${hostPlatform.system}";
  };
  qualificationPackageScenario = testing.mkQualificationPackageScenario {
    name = "aos-qualification-${hostPlatform.system}-package-function";
    identity = qualificationExecutorIdentity;
    packageNames = qualificationPackageNamesByPlatform.${hostPlatform.system};
    checks = qualificationRequirementChecks "package-function";
    trustKeys = discoverSystems."aos-experimental".config.aos.release.trustKeys;
  };
  containerLifecycleScenario =
    if hostPlatform.isLinux
    then
      testing.mkQualificationContainerScenario {
        name = "aos-qualification-${hostPlatform.system}-container-lifecycle";
        identity = qualificationExecutorIdentity;
      }
    else null;
  imageLifecycleScenario =
    if hostPlatform.isLinux
    then
      testing.mkQualificationImageScenario {
        name = "aos-qualification-${hostPlatform.system}-image-lifecycle";
        identity = qualificationExecutorIdentity;
        checks = qualificationClaimChecks "disk-${hostPlatform.system}-functional";
        packageChecks = qualificationRequirementChecks "package-function";
      }
    else null;
  nativeAbilityScenarioIds = [
    "ability-crucible-baseline"
    "ability-native-adapter-matrix"
    "ability-native-recovery"
  ];
  qualificationRequirementChecks = scenarioId:
    (builtins.head (
      builtins.filter (
        requirement: requirement.id == scenarioId
      )
      releaseQualification.requirements
    ))
    .checks;
  qualificationClaimChecks = claimId: let
    claim = builtins.head (
      builtins.filter (
        candidate: candidate.id == claimId
      )
      releaseQualification.claims
    );
  in
    lib.concatMap qualificationRequirementChecks claim.requirements;
  mkNativeAbilityScenario = {
    scenarioId,
    source,
    cohorts ? null,
  }: let
    spec = import source {
      inherit lib pkgs;
      mkSystem = mkFixtureSystem;
      qualificationImage = true;
    };
  in
    testing.mkQualificationAbilityScenario ({
        name = "aos-qualification-${scenarioId}";
        identity = qualificationExecutorIdentity;
        inherit scenarioId;
        checks = qualificationRequirementChecks scenarioId;
        testScript = spec.qualification.testScript or spec.testScript;
        stagingHubUrl = spec.qualification.stagingHubUrl or null;
        inherit (spec.qualification) candidateRuntimeCompanions extraClosures setupBody selectedEvaluation adoptionEvaluation;
      }
      // lib.optionalAttrs (cohorts != null) {inherit cohorts;});
  nativeServiceCohort = import ./tests/fleet/ability-native-cancellation-systemd.nix {
    inherit lib pkgs;
    mkSystem = mkFixtureSystem;
    qualificationImage = true;
  };
  nativeFilesystemCohort = import ./tests/fleet/native-filesystem-operation-cohort.nix {
    inherit lib pkgs;
    mkSystem = mkFixtureSystem;
    qualificationImage = true;
  };
  nativeKubernetesCohort = import ./tests/fleet/native-kubernetes-operation-cohort.nix {
    inherit lib pkgs;
    mkSystem = mkFixtureSystem;
    qualificationImage = true;
  };
  nativeImageCohort = import ./tests/fleet/_native-image-rollout-cohorts.nix {
    inherit lib pkgs;
    mkSystem = mkFixtureSystem;
    systems = discoverSystems;
    qualificationImage = true;
  };
  nativeOperationRegistration = import ./qualification/modules/_native-operation-cohorts.nix {
    inherit lib;
    # This is the required semantic coverage, independent of any one image's
    # enabled graph. Each cohort supplies its own exact retained evaluation.
    requiredOperations = [
      {
        ability = "serviceManagement";
        name = "realize";
      }
      {
        ability = "identity";
        name = "group";
      }
      {
        ability = "identity";
        name = "principal";
      }
      {
        ability = "identity";
        name = "membership";
      }
      {
        ability = "filesystem";
        name = "directory";
      }
      {
        ability = "filesystem";
        name = "allocate";
      }
      {
        ability = "filesystem";
        name = "persistentAllocate";
      }
      {
        ability = "filesystem";
        name = "entry";
      }
      {
        ability = "configuration";
        name = "file";
      }
      {
        ability = "networkPolicy";
        name = "ruleset";
      }
      {
        ability = "kubernetes";
        name = "ensure";
      }
      {
        ability = "k3sConfiguration";
        name = "ensure";
      }
      {
        ability = "imageRollout";
        name = "ensure";
      }
      {
        ability = "imageSelection";
        name = "ensure";
      }
      {
        ability = "imageRetirement";
        name = "ensure";
      }
    ];
    cohorts = [nativeServiceCohort nativeFilesystemCohort nativeKubernetesCohort] ++ nativeImageCohort.cohorts;
  };
  nativeOperationSpec = nativeOperationRegistration.nativeOperationSpec;

  nativeAbilityScenarios = lib.optionalAttrs (hostPlatform.system == "x86_64-linux") {
    ability-crucible-baseline = mkNativeAbilityScenario {
      scenarioId = "ability-crucible-baseline";
      source = ./tests/fleet/ability-crucible-baseline.nix;
    };
    ability-native-adapter-matrix = testing.mkQualificationAbilityScenario {
      name = "aos-qualification-ability-native-adapter-matrix";
      identity = qualificationExecutorIdentity;
      scenarioId = "ability-native-adapter-matrix";
      checks = qualificationRequirementChecks "ability-native-adapter-matrix";
      inherit nativeOperationSpec;
      nativeOperationCohorts = nativeOperationRegistration.cohorts;
    };
    ability-native-recovery = mkNativeAbilityScenario {
      scenarioId = "ability-native-recovery";
      source = ./tests/fleet/runtime-module-composition.nix;
    };
  };
  recoveryPackageRule = builtins.head (
    builtins.filter (rule: rule.name == "aos-recovery") releaseQualification.package_rules
  );
  mkQualificationRecoveryPackageScenario = import ./qualification/providers/recovery/qualification-recovery-package.nix {inherit pkgs;};
  recoveryPackageScenario =
    if hostPlatform.isLinux
    then
      mkQualificationRecoveryPackageScenario {
        name = "aos-qualification-${hostPlatform.system}-aos-recovery";
        packageExecutable = "${qualificationPackageScenario}/bin/aos-qualification-${hostPlatform.system}-package-function";
        imageExecutable = "${imageLifecycleScenario}/bin/aos-qualification-${hostPlatform.system}-image-lifecycle";
        systemVariant = recoveryPackageRule.execution.system_variant;
      }
    else null;
  mkQualificationK3sPackageScenario = import ./qualification/providers/k3s/qualification-k3s-package.nix {inherit pkgs lib;};
  k3sPackageScenarios = lib.optionalAttrs hostPlatform.isLinux (
    builtins.listToAttrs (map (rule: let
        name = "aos-qualification-${hostPlatform.system}-${rule.name}-fleet";
        scenario = mkQualificationK3sPackageScenario {
          inherit name;
          identity = qualificationExecutorIdentity;
          packageChecks = qualificationRequirementChecks "package-function";
          packageExecutable = "${qualificationPackageScenario}/bin/aos-qualification-${hostPlatform.system}-package-function";
          systemVariant = rule.execution.system_variant;
          topology = rule.execution.topology;
        };
      in {
        name = "package-function/${rule.name}/${hostPlatform.system}";
        value = "${scenario}/bin/${name}";
      }) (builtins.filter (rule:
        rule ? execution && rule.execution.kind == "k3s-fleet")
      releaseQualification.package_rules))
  );
  qualificationTargetIds = map (target: target.id) (
    builtins.filter (target: target.platform == hostPlatform.system) releaseQualification.targets
  );
  qualificationRequirementScenarioIds = map (requirement: requirement.id) (
    builtins.filter (
      requirement:
        requirement.scope
        == "packages"
        || (
          hostPlatform.system
          == "x86_64-linux"
          && requirement.scope == "release"
          && requirement.phase != "build"
        )
    )
    releaseQualification.requirements
  );
  qualificationClaimScenarioIds = map (claim: "claim-${claim.id}") (
    builtins.filter (claim: builtins.elem claim.target qualificationTargetIds) releaseQualification.claims
  );
  qualificationScenarioIds = qualificationRequirementScenarioIds ++ qualificationClaimScenarioIds;
  qualificationReportScenarios = builtins.listToAttrs (map (scenarioId: {
      name = scenarioId;
      value = "${qualificationReportScenario}/bin/aos-qualification-${hostPlatform.system}-report";
    })
    (builtins.filter (
        scenarioId:
          scenarioId
          != "package-function"
          && !(builtins.elem scenarioId nativeAbilityScenarioIds)
      )
      qualificationScenarioIds));
  qualificationAutomatedScenarios =
    {
      # Package cases must execute the staged-byte lifecycle and reviewed
      # probe. Missing catalog entries fail inside this native scenario.
      package-function = "${qualificationPackageScenario}/bin/aos-qualification-${hostPlatform.system}-package-function";
    }
    // lib.optionalAttrs hostPlatform.isLinux {
      "claim-disk-${hostPlatform.system}-functional" = "${imageLifecycleScenario}/bin/aos-qualification-${hostPlatform.system}-image-lifecycle";
    }
    // lib.mapAttrs (
      scenarioId: scenario: "${scenario}/bin/aos-qualification-${scenarioId}"
    )
    nativeAbilityScenarios
    // lib.optionalAttrs (hostPlatform.system == "x86_64-linux") {
      # ARM64 container qualification imports a report with the outer x86 host,
      # TCG guest and container layers; the local runner observes only two.
      "claim-container-${hostPlatform.system}-functional" = "${containerLifecycleScenario}/bin/aos-qualification-${hostPlatform.system}-container-lifecycle";
    };
  # Keep the scenario catalog available to policy checks without forcing the
  # executor derivation and every VM scenario during pure evaluation.
  releaseQualificationScenarios =
    qualificationReportScenarios
    // qualificationAutomatedScenarios;
  releaseQualificationCaseScenarios =
    k3sPackageScenarios
    // lib.optionalAttrs hostPlatform.isLinux {
      "package-function/aos-recovery/${hostPlatform.system}" = "${recoveryPackageScenario}/bin/aos-qualification-${hostPlatform.system}-aos-recovery";
    };
  releaseQualificationExecutor = testing.mkQualificationExecutor {
    name = "aos-qualification-${hostPlatform.system}";
    platform = hostPlatform.system;
    identity = qualificationExecutorIdentity;
    scenarios = releaseQualificationScenarios;
    caseScenarios = releaseQualificationCaseScenarios;
    scenarioFixtures = builtins.listToAttrs (lib.mapAttrsToList (scenarioId: scenario: {
        # Attribute names are lookup keys; the scenario and fixture values
        # retain the executable and archive roots in the executor closure.
        name = builtins.unsafeDiscardStringContext "${scenario}/bin/aos-qualification-${scenarioId}";
        value = scenario.passthru.qualification.fixtureArchiveRoot;
      })
      nativeAbilityScenarios);
    workRoot = "/var/lib/aos-release/qualification/${hostPlatform.system}";
    timeoutSeconds = 21600;
  };
  # The closure a maintainer machine installs: the CLI, the file-backed
  # release signer, and the executor for the platform it can qualify natively.
  # `aos maintain release` discovers its own closure, signer, and executors
  # from this layout, so none appears in the maintainer configuration.
  #
  # An x86_64 Linux maintainer host also installs the hosted aarch64-linux
  # executor: the contract qualifies aarch64 images and containers inside a
  # QEMU TCG `virt` guest on an x86_64 host, so that executor runs natively
  # here while its scenarios target aarch64 (the same cross evaluation the
  # flake exposes as `qualification-executor-aarch64-linux`).
  hostedExecutors = lib.optionalAttrs (crossSystem == null && hostPlatform.system == "x86_64-linux") {
    aarch64-linux =
      (import ./. {
        inherit system;
        crossSystem = "aarch64-linux";
      })
      .releaseQualificationExecutor;
  };
  releaseTooling = import ./pkgs/tools/aos/_release-tooling.nix {
    inherit lib;
    inherit (pkgs) runCommand runtimeShell;
    aos = pkgs.aos;
    releaseSigner = pkgs.aos-release-signer;
    executors = {${hostPlatform.system} = releaseQualificationExecutor;} // hostedExecutors;
  };

  prefixAttrs = prefix: attrs:
    builtins.listToAttrs (
      map (name: {
        name = "${prefix}-${name}";
        value = attrs.${name};
      }) (builtins.attrNames attrs)
    );

  # ---------------------------------------------------------------------------
  # APM/APR VM tests (headless Firecracker, registry + tracking + packages)
  # ---------------------------------------------------------------------------
  apmTests = import ./tests/vm/apm {inherit testing pkgs;};
  hubNativeOperationsTest = import ./tests/vm/hub-native-operations.nix {
    inherit testing pkgs;
  };
  hubSettingsTest = import ./tests/vm/hub-settings.nix {
    inherit testing pkgs;
  };

  # ---------------------------------------------------------------------------
  # Package integration checks (Firecracker-based, defined on packages)
  # ---------------------------------------------------------------------------
  packageChecks = builtins.foldl' (
    acc: name: let
      pkg = pkgs.${name};
    in
      if builtins.isAttrs pkg && pkg ? checks && builtins.isFunction pkg.checks
      then
        acc
        // prefixAttrs name (
          pkg.checks (builtins.intersectAttrs (builtins.functionArgs pkg.checks) {
            inherit testing pkgs;
            mkSystem = mkPackageFixtureSystem;
            self = pkg;
          })
        )
      else acc
  ) {} (builtins.attrNames pkgs);

  apmInstallAtBootCheck = import ./lib/testing/apm-install-at-boot.nix {
    inherit pkgs testing;
    mkSystem = mkFixtureSystem;
  };
  selinuxBaseCheck = import ./lib/testing/selinux-base.nix {
    inherit pkgs lib testing;
    mkSystem = mkFixtureSystem;
  };
  homesEnabledCheck = import ./lib/testing/homes.nix {
    inherit lib pkgs testing;
    mkSystem = mkFixtureSystem;
  };

  # Stdenv cross-cutting integration check
  stdenvChecks = {
    cross-cutting-c-pipeline = testing.mkVMTest {
      name = "cross-cutting-c-pipeline";
      rootfsDeps = [pkgs.binutils];
      testScript = ''
        cat > /tmp/pipeline.c << 'EOF'
        #include <stdio.h>
        int add(int a, int b) { return a + b; }
        int main(void) {
            int result = add(3, 4);
            printf("3 + 4 = %d\n", result);
            if (result != 7) return 1;
            return 0;
        }
        EOF

        echo "==> Stage 1: Preprocessing (gcc -E)"
        gcc -E /tmp/pipeline.c -o /tmp/pipeline.i

        echo "==> Stage 2: Compile to assembly (gcc -S)"
        gcc -S /tmp/pipeline.i -o /tmp/pipeline.s

        echo "==> Stage 3: Assemble to object (gcc -c)"
        gcc -c /tmp/pipeline.s -o /tmp/pipeline.o

        echo "==> Stage 4: Link to binary"
        gcc /tmp/pipeline.o -o /tmp/pipeline

        echo "==> Stage 5: Run the binary"
        /tmp/pipeline
        echo "C compilation pipeline: PASS"
      '';
    };
  };

  # ---------------------------------------------------------------------------
  # Fleet tests (multi-VM, inherently span multiple systems)
  # ---------------------------------------------------------------------------
  fleetHarness = import ./lib/testing/fleet.nix {inherit pkgs lib;};

  discoverFleetTests = let
    fleetSpec = import ./lib/testing/fleet-spec.nix {inherit lib pkgs;};

    entries = builtins.readDir ./tests/fleet;
    fleetFiles = builtins.filter (
      n:
        entries.${n}
        == "regular"
        && builtins.match ".*\\.nix" n != null
        && builtins.substring 0 1 n != "_"
    ) (builtins.attrNames entries);

    loadSpec = filename: let
      specModule = import (./tests/fleet + "/${filename}");
      availableArgs = {
        inherit lib pkgs mkAbilityQualificationProjection;
        mkSystem = mkFixtureSystem;
        inherit (testing) dataUrl mkDarlingFleetSpec mkDarlingFleetSuite;
        systems = discoverSystems;
        # Fleet checks consume the exact local-platform production subject and
        # unsigned signing inputs without importing flake self recursively.
        containerPublicationInputs =
          if containerPublicationInputsOverride != null
          then containerPublicationInputsOverride
          else containerImages.aos.publicationInputs;
      };
      raw = specModule (
        lib.filterAttrs (name: _: builtins.hasAttr name (builtins.functionArgs specModule))
        availableArgs
      );
      eval = lib.evalModules {
        modules = [
          {options.spec = lib.mkOption {type = fleetSpec.fleetSpecType;};}
          {config.spec = raw;}
        ];
      };
    in
      eval.config.spec;
  in
    builtins.listToAttrs (
      map (filename: {
        name = lib.removeSuffix ".nix" filename;
        value = fleetHarness.mkFleetTest (loadSpec filename);
      })
      fleetFiles
    );

  crucibleChecksBase = import ./tests/crucible {
    inherit pkgs lib mkSystem testing;
  };

  # The shared Crucible VM/fleet check substrate. It assembles the whole
  # Crucible closure (patched QEMU + plugin + CLI + kernel + fixtures) as
  # hermetic inputs and runs the built CLI under TCG with NO `kvm` system
  # feature. The canonical Phase 4 gate and the real-VM performance checks ride
  # this same runner.
  crucibleFleetRunner = import ./tests/crucible/_fleet-runner.nix {inherit pkgs lib;};

  crucibleFleetChecks = {
    # Preserve the established fleet check name as the same derivation as the
    # canonical Phase 4 gate.
    crucible-e2e-determinism = crucibleChecks.phase4.gates.e2eDeterminism;

    # Real-process performance check for Crucible: times hermetic
    # `crucible --backend qemu` processes under TCG against the AOS-built
    # kernel/root fixture alongside exact checkpoint delta restore latency.
    crucible-perf = let
      checkpointDeltaFlight = crucibleChecks.phase2.qemuCheckpointDeltaFlight;
    in
      crucibleFleetRunner.mkCrucibleFleetCheck {
        name = "crucible-perf";
        gateResults = [checkpointDeltaFlight];
        runPhaseScript = ''
          restore_result="${checkpointDeltaFlight}/result"
          grep -q '^PASS$' "$restore_result"
          grep -q '^restore_latency_measurement=descriptor-restore-through-cont-ack$' \
            "$restore_result"
          direct_restore_us="$(sed -n 's/^direct_restore_to_runnable_us=//p' "$restore_result")"
          delta_restore_us="$(sed -n 's/^delta_restore_to_runnable_us=//p' "$restore_result")"
          test -n "$direct_restore_us"
          test -n "$delta_restore_us"
          restore_ms=$(( (delta_restore_us + 999) / 1000 ))
          restore_source=exact-descriptor-delta-restore-through-cont-ack

          crucible_bin="$CRUCIBLE/bin/crucible"
          scenario="happy-path.scn"

          run_once() {
            # One real CLI process execution with a live QEMU/plugin probe.
            "$crucible_bin" \
              --backend qemu \
              --seed 31 \
              --store "$FLEET_STORE" \
              --artifact-dir "$FLEET_ARTIFACTS" \
              verify "$scenario" --runs 2 \
              > "$1" 2>&1
          }

          now_ns() { date +%s%N; }

          # --- Throughput: scenarios per wall-clock second over a
          # fixed sequential batch of real CLI process runs. ---
          batch=8
          t_start=$(now_ns)
          i=0
          while [ "$i" -lt "$batch" ]; do
            run_once "$FLEET_WORKDIR/thr-$i.out"
            grep -q '"kind":"final_outcome".*status=passed' "$FLEET_WORKDIR/thr-$i.out"
            i=$((i + 1))
          done
          t_end=$(now_ns)
          seq_ms=$(( (t_end - t_start) / 1000000 ))
          [ "$seq_ms" -gt 0 ] || seq_ms=1
          # scenarios per hour = batch * 3600_000 / seq_ms (integer).
          throughput_per_hour=$(( batch * 3600000 / seq_ms ))
          available_cores="$(nproc)"
          [ "$available_cores" -gt 0 ] || available_cores=1

          # --- Parallelism proxy: real host speedup of N concurrent
          # CLI processes versus the sequential batch. More cores must not make
          # the same work slower; the realized speedup is reported, never
          # asserted against an absolute target on a shared builder. ---
          p_start=$(now_ns)
          j=0
          while [ "$j" -lt "$batch" ]; do
            run_once "$FLEET_WORKDIR/par-$j.out" &
            j=$((j + 1))
          done
          wait
          p_end=$(now_ns)
          par_ms=$(( (p_end - p_start) / 1000000 ))
          [ "$par_ms" -gt 0 ] || par_ms=1
          j=0
          while [ "$j" -lt "$batch" ]; do
            grep -q '"kind":"final_outcome".*status=passed' "$FLEET_WORKDIR/par-$j.out"
            j=$((j + 1))
          done
          # Realized speedup x100 (integer): sequential_ms * 100 / parallel_ms.
          speedup_x100=$(( seq_ms * 100 / par_ms ))
          parallel_workers="$batch"
          if [ "$parallel_workers" -gt "$available_cores" ]; then
            parallel_workers="$available_cores"
          fi
          throughput_per_core_hour=$(( batch * 3600000 / (par_ms * parallel_workers) ))
          # Structural assertion: concurrency must not slow the identical work
          # down by more than a generous margin (parallel is never > 3x the
          # sequential wall-clock). This catches a real concurrency pathology
          # without pinning an absolute speedup on a noisy shared host.
          test "$par_ms" -le $(( seq_ms * 3 ))

          # --- Logical fleet sweep: run 1, 2, 4, and 8 independent
          # explorer-host processes against the shared content-addressed store.
          # The live ratio assertion requires at least 50% of ideal scaling
          # until available host cores saturate; the sweep also records
          # aggregate/per-core throughput and per-host store growth.
          fleet_sweep="$FLEET_WORKDIR/fleet-sweep.txt"
          : > "$fleet_sweep"
          one_host_per_hour=0
          for hosts in 1 2 4 8; do
            store_line_before="$(du -sk "$FLEET_STORE")"
            store_kib_before="''${store_line_before%%	*}"
            fleet_start="$(now_ns)"
            host=0
            while [ "$host" -lt "$hosts" ]; do
              run_once "$FLEET_WORKDIR/fleet-$hosts-$host.out" &
              host=$((host + 1))
            done
            wait
            fleet_end="$(now_ns)"
            host=0
            while [ "$host" -lt "$hosts" ]; do
              grep -q '"kind":"final_outcome".*status=passed' \
                "$FLEET_WORKDIR/fleet-$hosts-$host.out"
              host=$((host + 1))
            done
            store_line_after="$(du -sk "$FLEET_STORE")"
            store_kib_after="''${store_line_after%%	*}"
            fleet_ms=$(( (fleet_end - fleet_start) / 1000000 ))
            [ "$fleet_ms" -gt 0 ] || fleet_ms=1
            fleet_per_hour=$(( hosts * 3600000 / fleet_ms ))
            active_host_cores="$hosts"
            if [ "$active_host_cores" -gt "$available_cores" ]; then
              active_host_cores="$available_cores"
            fi
            fleet_per_core_hour=$((fleet_per_hour / active_host_cores))
            if [ "$hosts" -eq 1 ]; then
              one_host_per_hour="$fleet_per_hour"
            elif [ "$hosts" -le "$available_cores" ]; then
              # Before host-core saturation, aggregate throughput must retain
              # at least half of ideal linear scaling from the live one-host
              # baseline. This is deliberately a ratio, not an absolute
              # wall-clock threshold.
              minimum_linear=$((one_host_per_hour * hosts / 2))
              test "$fleet_per_hour" -ge "$minimum_linear"
            fi
            store_delta_kib=$((store_kib_after - store_kib_before))
            store_per_host_kib=$((store_delta_kib / hosts))
            {
              echo "fleet_hosts_''${hosts}_wall_ms=$fleet_ms"
              echo "fleet_hosts_''${hosts}_scenarios_per_hour=$fleet_per_hour"
              echo "fleet_hosts_''${hosts}_scenarios_per_core_hour=$fleet_per_core_hour"
              echo "fleet_hosts_''${hosts}_store_kib_per_host=$store_per_host_kib"
            } >> "$fleet_sweep"
          done

          # --- Idle compression (real): the same scenario at the
          # QEMU-backed workflow runs in bounded wall-clock; record it. ---
          idle_ms=$seq_ms

          {
            echo "throughput_per_hour=$throughput_per_hour"
            echo "throughput_per_core_hour=$throughput_per_core_hour"
            echo "available_cores=$available_cores"
            echo "parallel_workers=$parallel_workers"
            echo "sequential_batch_ms=$seq_ms"
            echo "parallel_batch_ms=$par_ms"
            echo "realized_speedup_x100=$speedup_x100"
            echo "restore_latency_ms=$restore_ms"
            echo "restore_source=$restore_source"
            echo "idle_batch_ms=$idle_ms"
            echo "batch_size=$batch"
          } > "$FLEET_WORKDIR/perf-numbers.txt"
          cat "$fleet_sweep" >> "$FLEET_WORKDIR/perf-numbers.txt"
          cat "$FLEET_WORKDIR/perf-numbers.txt"
        '';
        resultLines = [
          "gate=gate:perf-bench"
          "fleet_surface=true"
          "measurement_scope=real-cli-process-with-live-qemu-tcg-probe"
          "real_guest_boot=closure-owned-qemu-plugin-kernel-root"
          "cli_backend=qemu-tcg-live-probe-plus-deterministic-session"
          "terminal_icount=16000000"
          "throughput_per_hour=$throughput_per_hour"
          "throughput_per_core_hour=$throughput_per_core_hour"
          "available_cores=$available_cores"
          "parallel_workers=$parallel_workers"
          "sequential_batch_ms=$seq_ms"
          "parallel_batch_ms=$par_ms"
          "realized_speedup_x100=$speedup_x100"
          "restore_latency_ms=$restore_ms"
          "restore_source=$restore_source"
          "direct_restore_to_runnable_us=$direct_restore_us"
          "delta_restore_to_runnable_us=$delta_restore_us"
          "idle_batch_ms=$idle_ms"
          "batch_size=$batch"
          "$(cat \"$fleet_sweep\")"
          "metric_throughput=real-process-wall-clock-batch"
          "metric_parallelism=real-process-concurrent-speedup"
          "metric_restore_latency=exact-descriptor-restore-through-runnable-cont"
          "metric_coverage_ips=checks.crucible.phase0.coverageOverhead"
          "metric_fleet_sweep=logical-host-concurrency-on-reference-runner"
          "lib_testing_runner=tests/crucible/_fleet-runner.nix"
        ];
      };
  };

  crucibleChecks = crucibleChecksBase;
in rec {
  inherit lib pkgs stdenv buildStdenv buildPackages modules mkSystem mkAbilityQualificationProjection containerImages containerDefinitions releaseQualificationExecutor releaseTooling allPackages;

  # The versioned builder contract for downstream flakes. The flake exports it
  # per system as `lib.<system>`; docs/engineering/downstream/flake-api.md
  # documents every name.
  downstreamLib = import ./lib/downstream-api.nix {inherit pkgs;};

  # nix-build does not descend through arbitrary nested check attrsets. An
  # explicit list reaches every gate while stopping at derivations, whose
  # passthru attributes are metadata rather than additional checks.
  allChecks = lib.uniqueBy (check: check.drvPath) (
    lib.collect (value: builtins.isAttrs value && lib.isDerivation value) {
      repository = checks;
      systems = lib.mapAttrs (_: system: system.checks) discoverSystems;
    }
  );

  # Pure, fail-closed release eligibility data. The release coordinator reads
  # this value with strict JSON evaluation before resolving any derivation.
  releasePackageInventory = requireReleasePlatforms (
    pkgs.platformSupport.releaseInventory pkgs.allPackageNames
  );
  inherit releaseQualification;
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

  # Checks hierarchy — module checks come from systems, everything else
  # stays at the top level.
  checks = rec {
    vm-artifact-reuse = import ./tests/build/vm-artifact-headless.nix {inherit pkgs lib;};
    bootstrap.kotlin-java = import ./pkgs/toolchain/_kotlin-bootstrap-2011.nix {
      inherit (buildPackages) mkDerivation;
      inherit (lib) fetchgit fetchurl;
      inherit buildPackages;
    };
    bootstrap.kotlin-november = import ./pkgs/toolchain/_kotlin-bootstrap-november-2013.nix {
      inherit (buildPackages) mkDerivation;
      inherit (lib) fetchgit fetchurl;
      inherit buildPackages;
    };
    bootstrap.kotlin-stdlib-december = import ./pkgs/toolchain/_kotlin-stdlib-december-2013.nix {
      inherit (buildPackages) mkDerivation;
      inherit (lib) fetchgit fetchurl;
      inherit buildPackages;
    };
    bootstrap.kotlin-december = import ./pkgs/toolchain/_kotlin-bootstrap-december-2013.nix {
      inherit (buildPackages) mkDerivation;
      inherit (lib) fetchgit fetchurl;
      inherit buildPackages;
    };
    bootstrap.kotlin-stdlib-january = import ./pkgs/toolchain/_kotlin-stdlib-january-2014.nix {
      inherit (buildPackages) mkDerivation;
      inherit (lib) fetchgit fetchurl;
      inherit buildPackages;
    };
    bootstrap.kotlin-february = import ./pkgs/toolchain/_kotlin-bootstrap-february-2014.nix {
      inherit (buildPackages) mkDerivation;
      inherit (lib) fetchgit fetchurl;
      inherit buildPackages;
    };
    bootstrap.kotlin-stdlib-february = import ./pkgs/toolchain/_kotlin-stdlib-february-2014.nix {
      inherit (buildPackages) mkDerivation;
      inherit (lib) fetchgit fetchurl;
      inherit buildPackages;
    };
    image-matrix = testing.mkImageMatrix {
      systems = discoverSystems;
      sourceIdentity = toString pkgs.aos.passthru.integrationSource;
      evalCheck = image-cross-platform;
    };
    image-cross-platform = pkgs.mkDerivation {
      pname = "aos-image-cross-platform-check";
      version = "0";
      src = null;
      phases = [
        {
          name = "check";
          script = ''
            : ${builtins.toString (import ./lib/testing/image-platform.nix)}
            mkdir -p "$out"
            echo PASS > "$out/result"
          '';
        }
      ];
    };
    image-assertions = import ./lib/testing/image-assertions.nix {inherit pkgs lib;};
    qualification = import ./tests/qualification {
      inherit pkgs lib build fleet container nativeAdapterMatrix nativeOperationSpec;
      inherit releaseQualificationScenarios releaseQualificationCaseScenarios;
    };
    rust = {
      cargo-artifacts = import ./tests/cargo-artifacts {inherit pkgs;};
      aos = pkgs.aos.passthru.tests;
      aos-test-targets = pkgs.aos.passthru.testTargets;
      systemd-native-unit-parser = import ./tests/abilities/systemd-native-unit-parser.nix {inherit pkgs;};
      crucible-controller = pkgs.crucible-controller;
      crucible-qemu-plugin = pkgs.crucible-qemu-plugin;
      crucible-guest = pkgs.crucible-guest;
    };
    advisories = import ./tests/advisory-gate {inherit pkgs;};
    # Pure ability suites evaluate focused module fixed points. Full image
    # construction belongs to the build and qualification checks.
    ability-suites = import ./tests/abilities {inherit pkgs lib;};
    effects = import ./tests/effects {inherit pkgs;};
    abilities = pkgs.mkDerivation {
      pname = "aos-ability-checks";
      version = "0";
      src = null;
      buildDeps = builtins.attrValues ability-suites;
      phases = [
        {
          name = "check";
          script = ''
            mkdir -p "$out"
            echo PASS > "$out/result"
          '';
        }
      ];
    };
    package-maintenance = import ./tests/packages/maintenance.nix {inherit pkgs lib;};
    # The flake exports `downstreamLib` as `lib.<system>` and `pkgs` as
    # `legacyPackages.<system>`; the checks receive the same values in that
    # shape without evaluating the flake.
    downstream = import ./tests/downstream {
      inherit pkgs lib;
      system = hostPlatform.system;
      aos = {
        lib.${hostPlatform.system} = downstreamLib;
        legacyPackages.${hostPlatform.system} = pkgs;
      };
      # The flake's outputs cover every system, so only the coordinator's
      # native evaluation checks them; a cross copy would repeat the work.
      flakeOutputs =
        if isCrossBuild
        then null
        else (import ./flake.nix).outputs {};
    };
    # The core remains a quick authoring gate. The public eval aggregate below
    # also reaches native policy, provider, stage and provenance coverage.
    eval-core = pkgs.mkDerivation {
      pname = "aos-eval-core-checks";
      version = "0";
      src = null;
      buildDeps = [
        ability-suites.authoring
        image-assertions
        package-maintenance
      ];
      phases = [
        {
          name = "check";
          script = ''
            mkdir -p $out
            echo PASS > $out/result
          '';
        }
      ];
    };
    eval-suites = {
      core = eval-core;
      # Design decisions live in docs/engineering/; the retired RFC series
      # must not return as a directory, a path, or a record citation.
      design-record-references = import ./tests/docs/design-record-references.nix {inherit pkgs lib;};
      abilities-package-services = ability-suites.package-services;
      abilities-provider-realization = ability-suites.provider-realization;
      abilities-native-resources = ability-suites.native-resources;
      abilities-system-selection = ability-suites.system-selection;
      abilities-system-packages = ability-suites.system-packages;
      effects = effects;
      baseline-policy = import ./tests/abilities/baseline-policy.nix {inherit pkgs lib;};
      downstream-api = downstream.api-docs;
      downstream-fixture = downstream.fixture-eval;
      downstream-toolchain-release = downstream.toolchain-release;
      downstream-toolchain-cache-check = downstream.toolchain-cache-check;
      config-provenance = configProvenanceChecks.suites;
      rendered-evaluation = builtins.removeAttrs renderedEvalSuites ["rendered-system"];
      system-images = import ./lib/testing/system-image-evaluation.nix {
        inherit pkgs lib;
        systems = discoverSystems;
      };
    };
    eval = pkgs.mkDerivation {
      pname = "aos-native-evaluation-checks";
      version = "0";
      src = null;
      # Collect leaf suites, stopping at derivations; aliases cannot introduce
      # recursion or schedule the same check more than once.
      buildDeps = lib.uniqueBy (check: check.drvPath) (
        lib.collect (value: builtins.isAttrs value && lib.isDerivation value) eval-suites
      );
      phases = [
        {
          name = "check";
          script = ''
            mkdir -p "$out"
            echo PASS > "$out/result"
          '';
        }
      ];
    };
    build = let
      toolchain-boundaries = import ./tests/build/toolchain-boundaries.nix {
        pkgs = buildPackages;
        inherit buildPlatform;
        # Linux qualification includes its architecture-transition tiers.
        # Darwin uses the native build ladder and a separate hosted toolchain.
        hostPlatform =
          if hostPlatform.isLinux
          then hostPlatform
          else buildPlatform;
      };
      native-sandbox-boundary = import ./tests/build/native-sandbox-boundary.nix {
        pkgs = buildPackages;
      };
      aos-dev-cli = import ./tests/build/aos-dev-cli.nix {inherit pkgs;};
      bazel = import ./tests/build/bazel.nix {
        pkgs = buildPackages;
        crossAarch64Pkgs =
          if crossSystem == null && buildPlatform.system == "x86_64-linux"
          then
            (import ./. {
              inherit system;
              crossSystem = "aarch64-linux";
            }).pkgs
          else null;
        inherit sharedBazelCacheDir;
      };
      aos-cloud-vm = import ./tests/build/aos-cloud-vm.nix {inherit pkgs;};
      accache = import ./tests/build/accache.nix {
        inherit lib;
        pkgs = buildPackages;
      };
      vm-artifacts = import ./tests/build/vm-artifacts.nix {inherit pkgs lib;};
      image-reproducibility = import ./tests/build/image-reproducibility.nix {inherit pkgs lib;};
      aos-dev-cache-identity = import ./tests/build/aos-dev-cache-identity.nix {
        inherit pkgs system crossSystem;
      };
      bazel-local-backend = import ./tests/build/bazel-local-backend.nix {
        inherit pkgs lib system crossSystem;
      };
      bootstrap-seed =
        if buildPlatform.isLinux && buildPlatform.isx86_64
        then import ./tests/build/bootstrap-seed.nix {pkgs = buildPackages;}
        else null;
      artifact-consumption =
        if hostPlatform.isLinux && hostPlatform.is64bit
        then import ./tests/build/artifact-consumption.nix {inherit pkgs lib;}
        else null;
      critical-pkgs = import ./tests/build/critical-pkgs.nix {inherit pkgs lib;};
      cross-platform-foundation = import ./tests/build/cross-platform-foundation.nix {
        pkgs = buildPackages;
      };
      darwin-cross-smoke = import ./tests/build/darwin-cross-smoke.nix {
        pkgs = buildPackages;
      };
      darwin-language-toolchains = import ./tests/build/darwin-language-toolchains.nix {
        pkgs = buildPackages;
      };
      darwin-interpreters = import ./tests/build/darwin-interpreters.nix {
        pkgs = buildPackages;
      };
      darwin-package-matrix = import ./tests/build/darwin-package-matrix.nix {
        pkgs = buildPackages;
      };
      gcc-config-shell = import ./tests/build/mk-gcc-config-shell.nix {inherit pkgs lib;};
      hardening-probe = import ./tests/build/hardening-probe.nix {inherit pkgs lib;};
      kernel-config = import ./tests/build/kernel-config.nix {inherit pkgs lib;};
      rootfs-kernel-modules = import ./tests/build/rootfs-kernel-modules.nix {inherit pkgs lib;};
      python-bytecode = import ./tests/build/python-bytecode.nix {pkgs = buildPackages;};
      linux-cross-smoke = import ./tests/build/linux-cross-smoke.nix {
        pkgs = buildPackages;
      };
      linux-hosted-toolchain = import ./tests/build/linux-hosted-toolchain.nix {
        pkgs = buildPackages;
      };
      linux-hosted-llvm = builtins.listToAttrs (map (version: {
        name = "llvm-${version}";
        value = import ./tests/build/linux-hosted-toolchain.nix {
          pkgs = buildPackages;
          llvmVersion = version;
        };
      }) ["17" "18" "19" "20" "21" "22"]);
      linux-hosted-rust = builtins.listToAttrs (map (name: {
        inherit name;
        value = import ./tests/build/linux-hosted-toolchain.nix {
          pkgs = buildPackages;
          rustPackage = name;
        };
      }) ["rust-1_74" "rust"]);
      linux-workerd = import ./tests/build/linux-workerd.nix {
        pkgs = buildPackages;
      };
      package-platform-support = import ./tests/build/package-platform-support.nix {
        pkgs = buildPackages;
      };
      package-platform-declarations = import ./tests/build/package-platform-declarations.nix {
        pkgs = buildPackages;
      };
      release-inventory-boundary = import ./tests/build/release-inventory-boundary.nix {
        inherit pkgs;
        platform = pkgs.stdenv.hostPlatform.system;
        releasePackageInventory = pkgs.platformSupport.releaseInventory pkgs.allPackageNames;
      };
      runtime-python-outputs = import ./tests/build/runtime-python-outputs.nix {
        pkgs = buildPackages;
      };
      propagated-dependency-closure = import ./tests/build/propagated-dependency-closure.nix {
        pkgs = buildPackages;
      };
      structured-attrs-export = import ./tests/build/structured-attrs-export.nix {
        pkgs = buildPackages;
      };
      external-image-assembly = import ./tests/build/external-image-assembly.nix {
        inherit pkgs lib;
        mkSystem = mkFixtureSystem;
      };
      initrd-module-hardlinks = import ./tests/build/initrd-module-hardlinks.nix {inherit pkgs lib;};
      esp-population = import ./tests/build/esp-population.nix {inherit pkgs;};
      initrd-stage-contract = import ./tests/build/initrd-stage-contract.nix {
        inherit pkgs lib;
        mkSystem = mkFixtureSystem;
      };
      native-stage-replay = let
        checks = import ./tests/build/native-stage-replay.nix {
          inherit lib;
          config = serverSystem.config;
        };
      in
        assert builtins.all (value: value) (builtins.attrValues checks);
          pkgs.writeTextFile {
            name = "aos-native-stage-replay";
            destination = "/result.json";
            text = builtins.toJSON checks;
          };
      native-profile-replay = let
        checks = import ./tests/build/native-profile-replay.nix {
          inherit lib;
          system = serverSystem;
        };
        checkAll = value:
          if builtins.isAttrs value
          then builtins.all checkAll (builtins.attrValues value)
          else value == true;
      in
        assert checkAll checks;
          pkgs.writeTextFile {
            name = "aos-native-profile-replay";
            destination = "/result.json";
            text = builtins.toJSON checks;
          };
      initrd-native-inputs = serverSystem.config.system.build.initrdDeploymentBundle;
      host-native-inputs = serverSystem.config.system.build.hostDeploymentBundle;
      native-module-roots = import ./tests/build/native-module-roots.nix {
        inherit pkgs;
        system = serverSystem;
      };
      systemd-verity = import ./tests/abilities/systemd-verity.nix {inherit pkgs lib;};
      # Experimental variants leave signing to the release finalizer, so Nix has no
      # final image for the signed-artifact budget check. Keep the exemption
      # explicit: any other missing check must stop whole-check evaluation.
      imageBudgetExemptSystemNames = [
        "aos-experimental"
        "aos-experimental-staging"
      ];
      systemsMissingImageBudgets = builtins.filter (
        name: !(discoverSystems.${name}.checks ? image-budget)
      ) (builtins.attrNames discoverSystems);
      invalidImageBudgetExemptions =
        builtins.filter (
          name:
            !discoverSystems.${name}.config.aos.boot.secureBoot.externalFinalization.enable
            || discoverSystems.${name}.build.unsignedImageAssembly == null
        )
        imageBudgetExemptSystemNames;
      imageBudgetSystems =
        if systemsMissingImageBudgets != imageBudgetExemptSystemNames
        then
          throw ''
            golden image budget inventory mismatch: expected exemptions ${builtins.toJSON imageBudgetExemptSystemNames}, found ${builtins.toJSON systemsMissingImageBudgets}
          ''
        else if invalidImageBudgetExemptions != []
        then
          throw ''
            golden image budget exemptions must produce an external-finalization assembly: ${builtins.toJSON invalidImageBudgetExemptions}
          ''
        else builtins.removeAttrs discoverSystems imageBudgetExemptSystemNames;
      golden-image-budgets = lib.mapAttrs (_: system: system.checks.image-budget) imageBudgetSystems;
    in
      {
        inherit toolchain-boundaries native-sandbox-boundary aos-dev-cli bazel aos-cloud-vm aos-dev-cache-identity bazel-local-backend accache python-bytecode;
        inherit image-reproducibility;
        inherit vm-artifacts artifact-consumption native-module-roots critical-pkgs cross-platform-foundation darwin-cross-smoke darwin-interpreters darwin-language-toolchains darwin-package-matrix external-image-assembly gcc-config-shell esp-population hardening-probe host-native-inputs initrd-native-inputs initrd-module-hardlinks initrd-stage-contract native-stage-replay native-profile-replay kernel-config rootfs-kernel-modules linux-cross-smoke linux-hosted-toolchain linux-hosted-llvm linux-hosted-rust linux-workerd package-platform-declarations package-platform-support propagated-dependency-closure release-inventory-boundary runtime-python-outputs structured-attrs-export systemd-verity golden-image-budgets;
        # These checks inspect realized closures, so keep them out of the pure evaluation layer.
        inherit config-eval config-materialize boot-configuration native-projection-input image-metadata darling-harness;
        config-manifest = config-manifest;
        config-provenance = configProvenanceChecks.suites;
        rendered-evaluation = builtins.removeAttrs renderedEvalSuites ["rendered-system"];
        rendered-system = renderedEvalSuites.rendered-system;
        system-structure = system-structure-variants;
        # Single target that pulls in the whole build-check group.
        all = pkgs.mkDerivation {
          pname = "aos-build-checks-all";
          version = "0";
          src = null;
          buildDeps =
            (
              if bootstrap-seed != null
              then [bootstrap-seed]
              else []
            )
            ++ lib.optional (artifact-consumption != null) artifact-consumption
            ++ [vm-artifacts toolchain-boundaries.all native-sandbox-boundary aos-dev-cli bazel.all aos-cloud-vm aos-dev-cache-identity bazel-local-backend accache python-bytecode native-module-roots critical-pkgs cross-platform-foundation darwin-cross-smoke darwin-interpreters darwin-language-toolchains darwin-package-matrix.all external-image-assembly gcc-config-shell esp-population initrd-module-hardlinks initrd-stage-contract native-stage-replay native-profile-replay kernel-config rootfs-kernel-modules linux-hosted-toolchain linux-workerd package-platform-declarations package-platform-support propagated-dependency-closure release-inventory-boundary runtime-python-outputs structured-attrs-export systemd-verity config-eval config-materialize boot-configuration native-projection-input image-metadata darling-harness config-manifest configProvenanceChecks.all renderedEvalSuites.rendered-system]
            ++ builtins.attrValues (builtins.removeAttrs renderedEvalSuites ["rendered-system"])
            ++ builtins.attrValues hardening-probe
            ++ builtins.attrValues linux-hosted-llvm
            ++ builtins.attrValues linux-hosted-rust
            ++ builtins.attrValues golden-image-budgets
            ++ builtins.attrValues system-structure-variants;
          phases = [
            {
              name = "check";
              script = ''
                # Retain the cross-built AArch64 smoke output without treating
                # it as an executable build tool for this x86_64 aggregate.
                test -e ${linux-cross-smoke}
                mkdir -p $out
                echo "PASS" > $out/result
              '';
            }
          ];
        };
      }
      // lib.optionalAttrs (bootstrap-seed != null) {inherit bootstrap-seed;};
    tla = import ./lib/testing/tla.nix {inherit pkgs lib;};
    trivial-builders = import ./lib/testing/trivial-builders.nix {inherit pkgs lib;};
    module-args = import ./lib/testing/module-args.nix {inherit pkgs lib;};
    module-enforcement = import ./lib/testing/module-enforcement.nix {inherit pkgs lib;};
    package-documentation = import ./tests/packages/documentation.nix {
      inherit pkgs lib;
      system = serverSystem;
    };
    # Real isolated-store evaluation and first-host adoption exercise the
    # public APIs against source-built fixtures without requiring a VM.
    native-projection-input = import ./tests/build/native-projection-input.nix {inherit pkgs lib;};
    image-metadata = import ./tests/effects/image-metadata.nix {inherit pkgs;};
    boot-configuration = import ./lib/testing/boot-configuration.nix {
      inherit pkgs lib;
      mkSystem = mkFixtureSystem;
    };
    config-eval = import ./lib/testing/config-eval.nix {
      inherit pkgs lib;
      mkSystem = mkFixtureSystem;
    };
    config-manifest = import ./lib/testing/config-manifest.nix {
      inherit pkgs lib;
      system = discoverSystems.server;
    };
    config-provenance = configProvenanceChecks.all;
    nginx-config = import ./tests/packages/nginx-config.nix {
      inherit pkgs lib;
      mkSystem = mkFixtureSystem;
      serverModule = ./systems/server.nix;
    };
    registry-hub = import ./tests/packages/registry-hub.nix {
      inherit pkgs lib;
      mkSystem = mkFixtureSystem;
      serverModule = ./systems/server.nix;
    };
    config-source-gc = import ./lib/testing/config-source-gc.nix {inherit pkgs lib;};
    container = rec {
      phase0 = import ./tests/containers/phase0.nix {
        inherit pkgs lib;
        bakedRoots = discoverSystems.server.config.aos.containers.definitions.aos.packageRoots;
      };
      eval = import ./tests/containers/eval.nix {
        inherit pkgs lib;
        mkSystem = mkFixtureSystem;
        serverModule = ./systems/server.nix;
        experimentalModule = ./systems/aos-experimental.nix;
        aosSystem = hostPlatform.system;
      };
      oci-builders = import ./tests/containers/oci-builders.nix {inherit pkgs lib;};
      evidence-platforms = import ./tests/containers/evidence-platforms.nix {inherit pkgs;};
      evidence = import ./tests/containers/evidence.nix {
        inherit pkgs lib;
        inherit (containerImages.aos.checks) evidence evidenceRepeat;
        image = containerImages.aos.ociIndex;
      };
      runtime = import ./tests/containers/runtime.nix {
        inherit pkgs lib;
        containerImage = containerImages.aos;
        aosSystem = hostPlatform.system;
        bakedRoots = discoverSystems.server.config.aos.containers.definitions.aos.packageRoots;
        # These are negative exact-path assertions, not test dependencies. Drop
        # string context so proving their absence does not build or retain the
        # bootable system artifacts the container deliberately excludes.
        forbiddenRuntimeRoots =
          map
          (root: builtins.unsafeDiscardStringContext (builtins.toString root))
          [
            discoverSystems.server.config.system.build.kernel
            discoverSystems.server.config.system.build.initrd
            discoverSystems.server.config.system.build.toplevel
          ];
        systemIdentity = {
          inherit
            (discoverSystems.server.config.aos.system)
            name
            version
            stateVersion
            moduleAbi
            ;
        };
      };
      aos-runtime-closure = containerImages.aos.checks.runtimeAudit;
      shell = import ./tests/containers/shell.nix {inherit pkgs lib;};
      production-reproducibility = containerImages.aos.checks.reproducibility;
      all = import ./tests/containers/default.nix {
        inherit pkgs;
        checks = [
          phase0
          eval
          oci-builders
          evidence-platforms
          evidence
          runtime
          shell
          aos-runtime-closure
          production-reproducibility
        ];
      };
    };
    config-materialize = import ./lib/testing/config-materialize.nix {
      inherit pkgs lib;
      mkSystem = mkFixtureSystem;
    };
    # Complete non-KVM on-host configuration gate. The image lifecycle and
    # degraded-network contracts are exercised by the fleet aggregate below.
    runtime-config-all = pkgs.mkDerivation {
      pname = "runtime-config-all";
      version = "0";
      src = null;
      buildDeps =
        [
          pkgs.aos
          config-eval
          boot-configuration
          config-manifest
          config-materialize
          eval
          module-args
          module-enforcement
          package-documentation
          registry-hub
          nginx-config
          integration.envoy-ability-module-contract
          integration.cloudcore-config
          integration.conntrack-tools-config
          integration.containerd-config-module-contract
          integration.edgecore-config
          integration.etcd-ability-module-contract
          integration.garage-config-module-contract
          integration.krb5-config
          integration.mariadb-config-module-contract
          integration.openldap-config
          integration.postgresql-ability-module-contract
          integration.rsync-config
          config-source-gc
          config-provenance
          system-structure
          systemd-credentials
          systemd-generate
          systemd-lib
          systemd-verity
        ]
        ++ builtins.attrValues lint;
      phases = [
        {
          name = "check";
          script = ''
            mkdir -p $out
            echo PASS > $out/result
          '';
        }
      ];
    };
    darling-harness = import ./lib/testing/darling-check.nix {inherit pkgs lib;};
    fleet-spec = import ./lib/testing/fleet-spec-check.nix {inherit pkgs lib;};
    systemd-lib = import ./tests/abilities/systemd-lib.nix {inherit pkgs lib;};
    systemd-generate = import ./tests/abilities/systemd-generate.nix {inherit pkgs lib;};
    crucible = crucibleChecks;
    system-structure-variants = lib.mapAttrs (variant: system:
      import ./lib/testing/system-structure.nix {
        inherit pkgs lib variant system;
      })
    discoverSystems;
    system-structure = pkgs.mkDerivation {
      pname = "aos-system-structure-all";
      version = "0";
      src = null;
      buildDeps = builtins.attrValues system-structure-variants;
      phases = [
        {
          name = "check";
          script = ''
            mkdir -p $out
            echo PASS > $out/result
          '';
        }
      ];
    };
    systemd-credentials = import ./tests/abilities/systemd-credentials.nix {inherit pkgs lib;};
    systemd-verity = build.systemd-verity;
    selinux-base = selinuxBaseCheck;
    apm-install-at-boot = apmInstallAtBootCheck;
    lint = import ./tests/packages/lint.nix {inherit pkgs lib;};
    # Module-level VM checks (from server system, for backwards compat)
    vm =
      serverVmSystem.config.system.build.checks
      // {
        apm = apmTests;
        hub-native-operations = hubNativeOperationsTest;
        native-configuration-lower = import ./tests/vm/configuration-lower.nix {inherit pkgs testing;};
        hub-settings = hubSettingsTest;
        apm-install-at-boot = apmInstallAtBootCheck;
        homes-enabled = homesEnabledCheck;
        selinux-base = selinuxBaseCheck;
      };
    integration = packageChecks // stdenvChecks;
    fleet = let
      base = discoverFleetTests // crucibleFleetChecks;
      runtimeConfigNames = [
        "ability-native-power-loss"
        "apm-desired-sequencing"
        "apm-sysroot-lock"
        "apm-system-upgrade"
        "config-degraded-boot"
        "config-generation-gc-roots"
        "config-image-generation-axes"
        "config-secret-reference"
        "install-from-image"
        "k3s-combined-worker"
        "k3s-control-plane-worker"
        "kubelet-runtime-config"
        "measured-boot"
        "on-host-config-eval"
        "package-attestation-quote"
        "provisioning-boot"
        "runtime-config-role"
        "runtime-module-composition"
        "system-image-rollback"
      ];
      runtimeConfigFleet = builtins.map (name: base.${name}) runtimeConfigNames;
    in
      base
      // {
        # Keep the first Darling gate stable for callers while the canonical
        # suite expands runtime coverage. Both attrs point to one KVM build.
        darling-darwin-c-smoke = base.darling-x86-runtime-smoke;
        runtime-config-all = pkgs.mkDerivation {
          pname = "runtime-config-fleet-all";
          version = "0";
          src = null;
          buildDeps = runtimeConfigFleet;
          phases = [
            {
              name = "check";
              script = ''
                mkdir -p $out
                echo PASS > $out/result
              '';
            }
          ];
        };
      };
  };
}
