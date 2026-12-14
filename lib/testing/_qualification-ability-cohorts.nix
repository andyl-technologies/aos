##! Normalizes and validates cohorts, fixture roots, and contract digests for native ability scenarios.
{
  pkgs,
  lib,
}: {
  name,
  scenarioId,
  checks,
  testScript,
  setupBody,
  extraClosures,
  candidateRuntimeCompanions,
  selectedEvaluation,
  adoptionEvaluation,
  stagingHubUrl,
  nativeOperationSpec,
  nativeOperationCohorts,
  cohorts,
}: let
  fixtureScriptRoot = pkgs.writeTextFile {
    name = "${name}-fleet-script";
    destination = "/script.py";
    text = testScript;
  };
  fixtureScript = "${fixtureScriptRoot}/script.py";

  nativeOperationSpecRoot =
    if nativeOperationSpec == null
    then null
    else
      pkgs.writeTextFile {
        name = "${name}-native-adapter-matrix";
        destination = "/matrix-spec.json";
        text = builtins.toJSON nativeOperationSpec;
      };
  nativeOperationSpecPath =
    if nativeOperationSpecRoot == null
    then ""
    else "${nativeOperationSpecRoot}/matrix-spec.json";

  setupModuleRoot = pkgs.writeTextFile {
    name = "${name}-setup";
    destination = "/module.nix";
    text = ''
      { lib, pkgs, ... }: {
        ${setupBody}
      }
    '';
  };
  setupModule = "${setupModuleRoot}/module.nix";

  additionalCohorts = map (cohort: let
    scriptRoot = pkgs.writeTextFile {
      name = "${name}-${cohort.id}-fleet-script";
      destination = "/script.py";
      text = cohort.testScript;
    };
    setupRoot = pkgs.writeTextFile {
      name = "${name}-${cohort.id}-setup";
      destination = "/module.nix";
      text = ''
        { pkgs, ... }: {
          ${cohort.setupBody}
        }
      '';
    };
  in
    {
      requiredInputs = cohort.requiredInputs or [];
      execution =
        cohort.execution
        or {
          bootInput = "candidate-image";
          fixtureRole = null;
          recordsGuestKernel = true;
        };
      report = cohort.report or {kind = "matrix";};
    }
    // cohort
    // {
      inherit scriptRoot setupRoot;
      script = "${scriptRoot}/script.py";
      setup = "${setupRoot}/module.nix";
    })
  nativeOperationCohorts;

  allCandidateRuntimeCompanions =
    candidateRuntimeCompanions
    ++ lib.concatMap (cohort: cohort.candidateRuntimeCompanions) additionalCohorts;

  cohortInput = cohort: script: setup: qualifiedCells:
    {
      inherit (cohort) id requiredInputs execution report;
      inherit script setup qualifiedCells;
    }
    // lib.optionalAttrs (cohort.report.kind == "matrix") {
      matrixSpec = cohort.matrixSpec;
    }
    // lib.optionalAttrs (cohort ? selectedEvaluation) {
      inherit (cohort) selectedEvaluation adoptionEvaluation;
    };

  matrixCohortInputs = map (cohort:
    cohortInput cohort cohort.script cohort.setup cohort.qualifiedCells)
  additionalCohorts;

  scenarioCohortInputs = map (cohort:
    cohortInput (cohort // lib.optionalAttrs (selectedEvaluation != null) {inherit selectedEvaluation adoptionEvaluation;}) fixtureScript setupModule [])
  cohorts;

  qualificationCohorts =
    if nativeOperationSpec == null
    then scenarioCohortInputs
    else matrixCohortInputs;

  requiresStagingHub =
    builtins.any (
      cohort: builtins.elem "predecessor-image" cohort.requiredInputs
    )
    qualificationCohorts;

  selectedEvaluationCohorts = builtins.filter (cohort: cohort ? selectedEvaluation) qualificationCohorts;

  selectedEvaluationRoots = lib.concatMap (cohort: let
    selections = [cohort.selectedEvaluation cohort.adoptionEvaluation];
    sourceRoot = locator: let
      match = builtins.match "^(/nix/store/[0-9abcdfghijklmnpqrsvwxyz]{32}-[^/]+)(/.*)?$" locator;
    in
      if match == null
      then throw "Qualification scenario source must belong to an immutable store root."
      # Regex captures discard Nix string context. Carry the original source
      # dependency into the explicit root so it is realized and retained.
      else builtins.appendContext (builtins.head match) (builtins.getContext locator);
  in
    lib.concatMap (selection: [selection.locator] ++ map sourceRoot selection.scenario_sources) selections)
  selectedEvaluationCohorts;

  fixtureEvaluations = pkgs.writeTextFile {
    name = "${name}-fixture-evaluations";
    destination = "/evaluations.json";
    text = builtins.toJSON (builtins.listToAttrs (map (cohort: {
        name = cohort.id;
        value = {
          selected_evaluation = cohort.selectedEvaluation;
          adoption_evaluation = cohort.adoptionEvaluation;
        };
      })
      selectedEvaluationCohorts));
  };

  fixtureRoots = lib.unique (
    map builtins.toString (
      [fixtureScriptRoot setupModuleRoot fixtureEvaluations pkgs.aos.testSupport]
      ++ selectedEvaluationRoots
      ++ lib.concatMap (cohort: [cohort.scriptRoot cohort.setupRoot]) additionalCohorts
      ++ lib.optional (nativeOperationSpecRoot != null) nativeOperationSpecRoot
      ++ extraClosures
      ++ lib.concatMap (cohort: cohort.extraClosures) additionalCohorts
    )
  );

  fixtureContractDigest = "sha256:${builtins.hashString "sha256" (builtins.toJSON (
    {
      inherit scenarioId checks setupBody;
      candidateRuntimeCompanions = allCandidateRuntimeCompanions;
      roots = fixtureRoots;
      script = testScript;
    }
    // {
      inherit qualificationCohorts;
    }
    // lib.optionalAttrs (nativeOperationSpec != null) {
      inherit nativeOperationSpec;
    }
  ))}";

  validated = assert builtins.elem scenarioId [
    "ability-crucible-baseline"
    "ability-native-activation"
    "ability-native-adapter-matrix"
    "ability-native-recovery"
  ];
  assert (nativeOperationSpec != null) == (scenarioId == "ability-native-adapter-matrix");
  assert qualificationCohorts != [];
  assert nativeOperationSpec != null || testScript != "";
  assert builtins.all (cohort:
    builtins.sort builtins.lessThan (builtins.attrNames cohort)
    == (
      if cohort.report.kind == "matrix"
      then ["adoptionEvaluation" "execution" "id" "matrixSpec" "qualifiedCells" "report" "requiredInputs" "script" "selectedEvaluation" "setup"]
      else ["adoptionEvaluation" "execution" "id" "qualifiedCells" "report" "requiredInputs" "script" "selectedEvaluation" "setup"]
    )
    && cohort.id != ""
    && builtins.all (input: builtins.elem input ["predecessor-image"]) cohort.requiredInputs
    && builtins.length cohort.requiredInputs == builtins.length (lib.unique cohort.requiredInputs)
    && builtins.sort builtins.lessThan (builtins.attrNames cohort.execution) == ["bootInput" "fixtureRole" "recordsGuestKernel"]
    && builtins.elem cohort.execution.bootInput ["candidate-image" "predecessor-image"]
    && (cohort.execution.fixtureRole == null || cohort.execution.fixtureRole != "")
    && builtins.isBool cohort.execution.recordsGuestKernel
    && builtins.elem cohort.execution.bootInput (["candidate-image"] ++ cohort.requiredInputs)
    && builtins.elem cohort.report.kind ["matrix" "ordinary" "release-transition"]
    && (
      if cohort.report.kind == "release-transition"
      then
        builtins.sort builtins.lessThan (builtins.attrNames cohort.report)
        == ["evidenceVariable" "expectedEvidence" "kind"]
        && cohort.report.evidenceVariable != ""
        && cohort.execution.fixtureRole != null
        && cohort.execution.bootInput == "predecessor-image"
        && builtins.sort builtins.lessThan (builtins.attrNames cohort.report.expectedEvidence)
        == ["branch" "outcome" "retired"]
        && cohort.report.expectedEvidence.branch == cohort.execution.fixtureRole
        && cohort.report.expectedEvidence.outcome != ""
        && builtins.isBool cohort.report.expectedEvidence.retired
      else builtins.attrNames cohort.report == ["kind"]
    ))
  qualificationCohorts;
  assert nativeOperationSpec
  == null
  || builtins.all (cohort: cohort.report.kind == "matrix") qualificationCohorts;
  assert !(builtins.any (cohort: cohort.report.kind == "release-transition") qualificationCohorts)
  || builtins.all (cohort: cohort.report.kind == "release-transition") qualificationCohorts;
  assert (nativeOperationCohorts != []) == (nativeOperationSpec != null);
  assert nativeOperationSpec
  == null
  || map (cohort: {
    inherit (cohort) id;
    matrix_spec = cohort.matrixSpec;
    selected_evaluation = cohort.selectedEvaluation;
    adoption_evaluation = cohort.adoptionEvaluation;
  })
  matrixCohortInputs
  == nativeOperationSpec.cohorts;
  assert builtins.all (cohort:
    cohort.qualifiedCells
    == cohort.matrixSpec.applicability.applicable_cell_ids
    && cohort.qualifiedCells != [])
  matrixCohortInputs;
  assert builtins.length matrixCohortInputs == builtins.length (lib.unique (map (cohort: cohort.id) matrixCohortInputs));
  assert builtins.all (cohort:
    (cohort.id
      != ""
      && cohort.qualifiedCells != []
      && cohort.testScript != ""
      && cohort.candidateRuntimeCompanions != [])
    || throw "native adapter matrix cohort '${cohort.id}' is incomplete: ${toString (builtins.length cohort.qualifiedCells)} cells, ${toString (builtins.length cohort.candidateRuntimeCompanions)} companions, ${toString (builtins.stringLength cohort.testScript)} script bytes")
  nativeOperationCohorts;
  assert checks != [];
  assert (stagingHubUrl != null) == requiresStagingHub;
  assert stagingHubUrl == null || builtins.match "https://[^/]+/?" stagingHubUrl != null; true;
in {
  inherit
    fixtureScript
    nativeOperationSpecPath
    setupModule
    allCandidateRuntimeCompanions
    qualificationCohorts
    fixtureEvaluations
    fixtureRoots
    fixtureContractDigest
    validated
    ;
}
