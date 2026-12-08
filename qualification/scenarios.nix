##! qualification/scenarios.nix — Release qualification scenario catalog and executor assembly.
{
  lib,
  pkgs,
  hostPlatform,
  testing,
  mkFixtureSystem,
  discoverSystems,
  serverSystemState,
}: let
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

  nativeAdapterMatrix = import ./modules/_native-adapter-matrix.nix {
    inherit lib;
    projection = serverSystemState.qualificationProjection;
    regressions = [
      "checks.fleet.runtime-module-composition"
      "checks.fleet.k3s-control-plane-worker"
      "checks.fleet.ability-native-power-loss"
      "checks.fleet.system-image-rollback"
    ];
  };

  releaseQualification = import ./default.nix {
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

  nativeServiceCohort = import ../tests/fleet/ability-native-cancellation-systemd.nix {
    inherit lib pkgs;
    mkSystem = mkFixtureSystem;
    qualificationImage = true;
  };

  nativeFilesystemCohort = import ../tests/fleet/native-filesystem-operation-cohort.nix {
    inherit lib pkgs;
    mkSystem = mkFixtureSystem;
    qualificationImage = true;
  };

  nativeKubernetesCohort = import ../tests/fleet/native-kubernetes-operation-cohort.nix {
    inherit lib pkgs;
    mkSystem = mkFixtureSystem;
    qualificationImage = true;
  };

  nativeImageCohort = import ../tests/fleet/_native-image-rollout-cohorts.nix {
    inherit lib pkgs;
    mkSystem = mkFixtureSystem;
    systems = discoverSystems;
    qualificationImage = true;
  };

  nativeOperationRegistration = import ./modules/_native-operation-cohorts.nix {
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
      source = ../tests/fleet/ability-crucible-baseline.nix;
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
      source = ../tests/fleet/runtime-module-composition.nix;
    };
  };

  recoveryPackageRule = builtins.head (
    builtins.filter (rule: rule.name == "aos-recovery") releaseQualification.package_rules
  );

  mkQualificationRecoveryPackageScenario = import ./providers/recovery/qualification-recovery-package.nix {inherit pkgs;};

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

  mkQualificationK3sPackageScenario = import ./providers/k3s/qualification-k3s-package.nix {inherit pkgs lib;};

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
in {
  inherit
    nativeAdapterMatrix
    nativeOperationSpec
    releaseQualification
    releaseQualificationScenarios
    releaseQualificationCaseScenarios
    releaseQualificationExecutor
    ;
}
