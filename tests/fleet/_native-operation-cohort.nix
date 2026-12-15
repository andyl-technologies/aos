##! Runs live native operation flights against an admitted published image.
{
  lib,
  mkSystem,
  pkgs,
  requiredOperations,
  scenarioIds ? null,
  fixture,
  name,
  domainScript,
  extraRuntimeModules ? [],
  extraClosures ? [],
  guestOracleSource ? "",
}: let
  observerFixture = import ./_ability-execution-observer.nix {inherit lib pkgs;};
  observerSource = builtins.toFile "${name}-observer.nix" ''
    { ... }: { ${observerFixture.hostModule} }
  '';
  authoredSources = fixture.scenarioSources or [./_reference-native-configuration.nix];
  selectedFixture = import ./_native-fixture-selection.nix {inherit lib;} {
    inherit runtimeSystem adoptionSystem;
    scenarioSources = authoredSources ++ [observerSource];
    inherit adoptionSources;
  };
  scenarioSources = selectedFixture.sources;
  # The bundle retains the original authored sources used by scenario replay.
  # Image-only probe modules cannot supply authority for replayed effects.
  runtimeModules = builtins.filter (module: !(builtins.elem module authoredSources)) fixture.runtimeModules;
  runtimeSystem = mkSystem (runtimeModules
    ++ [observerFixture.module]
    ++ extraRuntimeModules
    ++ [
      {
        aos.activation.stages.host.configuration = scenarioSources;
      }
    ]);
  baselineSources =
    if (fixture.baselineSources or []) == []
    then []
    else
      (import ./_native-fixture-selection.nix {inherit lib;} {
        inherit runtimeSystem;
        scenarioSources = fixture.baselineSources;
      })
      .sources;
  adoptionSources =
    if fixture ? adoptionSources
    then
      (import ./_native-fixture-selection.nix {inherit lib;} {
        inherit runtimeSystem;
        scenarioSources = fixture.adoptionSources ++ [observerSource];
      })
      .sources
    else scenarioSources ++ baselineSources;
  sourceRoot = source: let
    locator = builtins.toString source;
    matched = builtins.match "^(/nix/store/[0-9abcdfghijklmnpqrsvwxyz]{32}-[^/]+)(/.*)?$" locator;
  in
    if matched == null
    then throw "Native scenario sources must belong to immutable store roots."
    else builtins.appendContext (builtins.head matched) (builtins.getContext locator);
  # Adoption retains the fixture catalog even when the VM boots an independently
  # published predecessor image. Blocking scenario instances remain inactive.
  adoptionSystem =
    if baselineSources == []
    then runtimeSystem
    else
      mkSystem (runtimeModules
        ++ [observerFixture.module]
        ++ extraRuntimeModules
        ++ [
          {
            aos.activation.stages.host = {
              configuration = adoptionSources;
              # Future scenario sources are admitted for later operator imports
              # without enabling their effects during baseline adoption.
              supplementalInputs = lib.unique (map sourceRoot scenarioSources);
            };
          }
        ]);
  baselineRuntimeSystem = fixture.baselineRuntimeSystem or adoptionSystem;
  fullScenarioPolicy = builtins.fromJSON (builtins.readFile ../../qualification/native-adapter-scenarios.json);
  scenarioPolicy =
    fullScenarioPolicy
    // {
      scenarios = builtins.filter (scenario: scenarioIds == null || builtins.elem scenario.id scenarioIds) fullScenarioPolicy.scenarios;
    };
  nativeAdapterMatrix = import ../../qualification/modules/_native-adapter-matrix.nix {
    inherit lib requiredOperations scenarioPolicy;
    projection = runtimeSystem.qualificationProjection;
    regressions = ["checks.fleet.${name}"];
  };
  qualifiedCells = nativeAdapterMatrix.spec.applicability.applicable_cell_ids;
  matrixSpec = pkgs.writeTextFile {
    name = "${name}-matrix-spec";
    destination = "/matrix-spec.json";
    text = builtins.toJSON nativeAdapterMatrix.spec;
  };
  cohortCells = pkgs.writeTextFile {
    name = "${name}-cells";
    destination = "/cells.json";
    text = builtins.toJSON qualifiedCells;
  };
in
  assert qualifiedCells != []; {
    inherit name nativeAdapterMatrix runtimeSystem baselineRuntimeSystem adoptionSystem;
    timeout = 21600;
    bootTimeout = 600;
    machines.runtime =
      (fixture.machineOptions or {})
      // {
        system = baselineRuntimeSystem;
        extraClosures = fixture.extraClosures ++ extraClosures ++ [matrixSpec cohortCells runtimeSystem.config.system.build.hostDeploymentBundle adoptionSystem.config.system.build.hostDeploymentBundle];
        varSizeMiB = (fixture.machineOptions or {}).varSizeMiB or 16384;
        memoryMiB = (fixture.machineOptions or {}).memoryMiB or 4096;
      };

    testScript =
      fixture.testPrelude
      + ''
        OBSERVER_CONTROLLER = ${builtins.toJSON "${observerFixture.controller}/bin/aos-ability-boundary-controller"}
        OBSERVER_HOST_MODULE = ${builtins.toJSON observerFixture.hostModule}
        SYSTEMCTL = ${builtins.toJSON "${pkgs.systemd}/bin/systemctl"}
        SYSTEMD_RUN = ${builtins.toJSON "${pkgs.systemd}/bin/systemd-run"}
        IP = ${builtins.toJSON "${pkgs.iproute2}/sbin/ip"}
        SS = ${builtins.toJSON "${pkgs.iproute2}/sbin/ss"}
        NFT = ${builtins.toJSON "${pkgs.nftables}/sbin/nft"}
        KUBECTL = ${builtins.toJSON "${pkgs.kubectl}/bin/kubectl"}
        SELECTED_EVALUATION_BUNDLE = ${builtins.toJSON "${runtimeSystem.config.system.build.hostDeploymentBundle}"}
        MATRIX_SPEC_PATH = ${builtins.toJSON "${matrixSpec}/matrix-spec.json"}
        COHORT_CELLS_PATH = ${builtins.toJSON "${cohortCells}/cells.json"}
        NATIVE_FILESYSTEM_ORACLE_SOURCE = ${builtins.toJSON guestOracleSource}
        NATIVE_ACTIVATION_EVIDENCE_MODEL_SOURCE = ${builtins.toJSON (builtins.readFile ./_native_activation_evidence_model.py)}
        NATIVE_ACTIVATION_EVIDENCE_SOURCE = ${builtins.toJSON (builtins.readFile ./native-activation-evidence.py)}
        NATIVE_ACTIVATION_FLIGHT_SOURCE = ${builtins.toJSON (builtins.readFile ./native-activation-flight.py)}
        NATIVE_REFERENCE_FLIGHTS_COMMON_SOURCE = ${builtins.toJSON (builtins.readFile ./_native_reference_flights_common.py)}
      ''
      + builtins.readFile ./_native-operation-cohort-prelude.py
      + "\n"
      + domainScript
      + "\n"
      + ''
        (
            NATIVE_ADAPTER_MATRIX_COHORT_SUBJECTS,
            NATIVE_ADAPTER_MATRIX_COHORT_EVIDENCE,
            NATIVE_ADAPTER_MATRIX_PROBES,
        ) = NATIVE_BUILDER.finish()
      '';

    qualification = {
      matrixSpec = nativeAdapterMatrix.spec;
      inherit qualifiedCells;
      inherit (selectedFixture.qualification) selectedEvaluation adoptionEvaluation candidateRuntimeCompanions;
      extraClosures = fixture.qualificationExtraClosures ++ extraClosures ++ selectedFixture.qualification.extraClosures ++ [matrixSpec cohortCells];
      setupBody = "";
    };
  }
