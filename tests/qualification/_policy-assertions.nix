##! Pure evaluation assertions for the qualification policy contract and module composition.
{
  lib,
  fixtures,
  nativeAdapterMatrix,
  nativeOperationSpec,
}: let
  inherit
    (fixtures)
    packageNames
    contract
    deferredPlatforms
    fixture
    deferredFixture
    defer
    nestedSource
    sourceRoot
    generatedArchive
    generatedSourceEvidence
    generatedSourceRoot
    containerReport
    executor
    packageExecutor
    rejectsPackageExecutor
    composed
    configured
    rejects
    ;

  names = map (rule: rule.name) contract.package_rules;
  phases = map (gate: gate.phase) contract.requirements;
  byField = field: rows: builtins.listToAttrs (map (row: lib.nameValuePair row.${field} row) rows);
  profiles = byField "name" contract.profiles;
  fitnessKinds = byField "kind" contract.fitness;
  destinationKeys = map (row: "${row.surface}/${row.registry_tier}/${row.channel}") contract.destinations;
  ringPartitions = profile: map (ring: ring.partitions) profile.rollout.rings;

  imageRecovery = builtins.head (
    builtins.filter (requirement: requirement.id == "image-update-recovery") contract.requirements
  );
  abilityRequirements = builtins.listToAttrs (map (requirement: {
    name = requirement.id;
    value = requirement;
  }) (builtins.filter (requirement: lib.hasPrefix "ability-" requirement.id) contract.requirements));

  nativeAdapterChecks = abilityRequirements.ability-native-adapter-matrix.checks;
  nativeCells = nativeAdapterMatrix.spec.cells;
  applicableNativeIds = nativeAdapterMatrix.spec.applicability.applicable_cell_ids;
  inapplicableNativeIds = map (entry: entry.cell_id) nativeAdapterMatrix.spec.applicability.inapplicable_cells;
  partitionedNativeIds = builtins.sort builtins.lessThan (applicableNativeIds ++ inapplicableNativeIds);
  nativeRoleRevocationCells = builtins.filter (cell:
    builtins.match "revoke-(caller|provider|enforcement|assignment)-(before-acquisition|after-acquisition|before-external-effect)"
    cell.scenario.id
    != null)
  nativeCells;
  nativeFailureControlCells = builtins.filter (cell: let
    scenario = cell.scenario.id;
  in
    builtins.elem scenario ["expire-attempt-deadline" "fail-cleanup" "fail-release"])
  nativeCells;
  recoveryPackage = builtins.head (
    builtins.filter (rule: rule.name == "aos-recovery") contract.package_rules
  );
in
  # Container report wiring, deferral, and OCI source evidence
  assert lib.hasInfix "cat scenario-report.json" (containerReport true);
  assert !(lib.hasInfix "release step qualification respond" (containerReport true));
  assert lib.hasInfix "release step qualification respond" (containerReport false);
  assert lib.hasInfix "AOS_QUALIFICATION_LIFECYCLE_CYCLES=" (containerReport true);
  assert lib.hasInfix "lifecycle_cycles" (builtins.readFile ../../lib/testing/qualification-container.bash);
  assert !(fixture ? deferred_platforms);
  assert deferredFixture == defer ["aarch64-linux"] fixture;
  assert (contract.deferred_platforms or []) == builtins.sort builtins.lessThan deferredPlatforms;
  assert builtins.match "^/nix/store/[0-9a-z]{32}-[^/]+$" (builtins.toString sourceRoot) != null;
  assert builtins.readFile (sourceRoot + "/server.nix") == builtins.readFile (nestedSource + "/server.nix");
  assert generatedSourceRoot == builtins.toString generatedArchive;
  assert builtins.getContext generatedSourceRoot == builtins.getContext (builtins.toString generatedArchive);
  assert (builtins.head (builtins.head generatedSourceEvidence.catalog).sources).path == builtins.unsafeDiscardStringContext generatedSourceRoot;
  # Ability requirements and native adapter matrix closure
  assert names == builtins.sort builtins.lessThan packageNames;
  assert imageRecovery.regressions != [];
  assert builtins.all (requirement:
    requirement.checks
    != []
    && requirement.regressions != []
    && builtins.length requirement.checks == builtins.length (lib.unique requirement.checks)
    && builtins.length requirement.regressions == builtins.length (lib.unique requirement.regressions)
    && builtins.all (regression: builtins.match "checks[.][A-Za-z0-9._-]+" regression != null) requirement.regressions)
  (builtins.attrValues abilityRequirements);
  assert abilityRequirements.ability-native-adapter-matrix.production_only;
  assert builtins.length applicableNativeIds
  == builtins.length (lib.unique applicableNativeIds);
  assert builtins.length inapplicableNativeIds
  == builtins.length (lib.unique inapplicableNativeIds);
  assert builtins.all (id: !builtins.elem id inapplicableNativeIds) applicableNativeIds;
  assert partitionedNativeIds == map (cell: cell.id) nativeCells;
  assert abilityRequirements.ability-native-adapter-matrix.native_operation_spec == nativeOperationSpec;
  assert builtins.all (cell: builtins.elem "dependent-effects-not-executed" cell.postconditions) nativeRoleRevocationCells;
  assert builtins.all (cell: builtins.elem "dependent-effects-not-executed" cell.postconditions) nativeFailureControlCells;
  assert builtins.all (cell: !(cell ? evidence)) nativeAdapterMatrix.spec.cells;
  assert builtins.elem nativeAdapterMatrix.check nativeAdapterChecks;
  assert builtins.any (check:
    builtins.match "container-execution-surface-sha256-[0-9a-f]{64}" check != null)
  nativeAdapterChecks;
  assert builtins.all (requirement:
    requirement.phase
    == "staging"
    && requirement.scope == "release"
    && requirement.method == "automated"
    && requirement.invalidated_by == ["subject" "policy" "executor" "environment"])
  (builtins.attrValues abilityRequirements);
  assert rejects {
    qualification.requirements.ability-native-adapter-matrix.production_only = lib.mkForce false;
  };
  # Package rules, targets, executors, and support trains
  assert builtins.all (rule: rule.inherit_dependency_obligations) contract.package_rules;
  assert recoveryPackage.role == "system-integrity";
  assert recoveryPackage.execution
  == {
    kind = "recovery-image";
    system_variant = "aos-experimental";
  };
  assert builtins.all (rule:
    (rule.execution or null) == null || rule.execution.system_variant == "aos-experimental")
  contract.package_rules;
  assert builtins.all (phase: builtins.elem phase phases) ["build" "staging" "rollout" "complete"];
  assert builtins.all (target:
    builtins.length target.environment.layers
    == (
      if target.id == "container-aarch64-linux"
      then 3
      else 2
    ))
  contract.targets;
  assert builtins.match "^/nix/store/[0-9a-z]{32}-[^/]+/scenarios.json$" executor.passthru.qualification.registryPath != null;
  assert executor.passthru.qualification.platform == "x86_64-linux";
  assert executor.passthru.qualification.caseScenarios == {};
  assert executor.passthru.qualification.scenarios.package-function == "/nix/store/00000000000000000000000000000000-scenario/bin/run";
  assert packageExecutor.passthru.qualification.platform == "x86_64-linux";
  assert packageExecutor.passthru.qualification.packageNames == ["gzip"];
  assert packageExecutor.passthru.qualification.probes == ["gzip"];
  assert builtins.match "^/nix/store/[0-9a-z]{32}-[^/]+/probes.json$" packageExecutor.passthru.qualification.probeRegistry != null;
  assert rejectsPackageExecutor ["gzip" "gzip"];
  # Each released Linux platform retains both image and container claims.
  assert builtins.length contract.claims == 4 * (2 - builtins.length deferredPlatforms);
  assert contract.support.default
  == {
    kind = "standard";
    superseded_after_trains = 2;
  };
  assert contract.support.trains == {};
  assert composed.config.qualification.export.support.trains
  == {
    "2026.9" = {
      kind = "lts";
      supported_until = "2028-09-30";
    };
  };
  assert rejects {qualification.support.trains."2026.09" = {};};
  assert rejects {qualification.support.trains."2026.9".supported_until = "2028-13-01";};
  assert rejects {qualification.support.trains."2026.9".kind = "lts";};
  assert rejects {qualification.support.default.superseded_after_trains = 0;};
  # Module composition, schema, profiles, fitness, and destinations
  assert builtins.all (claim: claim.blocks_release && builtins.elem claim.minimum_assurance ["A2" "A3"]) contract.claims;
  assert composed.options.qualification.targets._type == "option";
  assert configured.requirements.image-installation.measurements.reboot_cycles.minimum == 12;
  assert configured.targets.disk-x86_64-linux.environment.resources.memory_mib == 12288;
  assert configured.packageRules.fixture.role == "system-integrity";
  assert builtins.elem "fixture-extra-check" configured.requirements.image-lifecycle.checks;
  assert !builtins.hasAttr "fixture-functional" configured.claims;
  assert configured.claims.fixture-reviewed.minimum_assurance == "A1";
  assert rejects {qualification.images.rebootCycles = 9;};
  assert rejects {qualification.claims.disk-x86_64-linux-qualified.blocks_release = lib.mkForce false;};
  assert rejects {
    qualification.claims.invalid = {
      target = "absent";
      requirements = ["container-lifecycle"];
      minimum_assurance = "A3";
      phase = "staging";
      blocks_release = false;
    };
  };
  assert rejects {qualification.qemu.unknown = true;};
  assert rejects {qualification.deferredPlatforms = lib.mkForce ["aarch64-linux" "x86_64-linux"];};
  assert rejects {qualification.deferredPlatforms = lib.mkForce ["x86_64-darwin"];};
  assert rejects {
    qualification.deferredPlatforms = lib.mkForce ["aarch64-linux"];
    qualification.targets.disk-aarch64-linux.required = lib.mkForce true;
  };
  assert contract.schema_version == "aos.release.qualification-contract/v2";
  assert contract.id == "aos-system-v2";
  assert builtins.all (requirement: lib.hasPrefix "ability-" requirement.id || !(requirement ? production_only)) contract.requirements;
  assert !(builtins.any (requirement: builtins.elem requirement.id ["operator-recovery" "production-recovery"]) contract.requirements);
  assert builtins.attrNames profiles == ["build" "functional" "smoke" "soak"];
  assert builtins.length contract.destinations == 8;
  assert builtins.attrNames fitnessKinds == ["alert-delivery" "authority-recovery" "hub-restore" "key-rotation" "storage-restore"];
  assert profiles.build.requirements == ["build-integrity"];
  assert profiles.build.claims == "none";
  assert profiles.smoke.change_scoped && profiles.smoke.claims == "functional" && profiles.smoke.fitness == {};
  assert profiles.functional.review_threshold == 1;
  assert builtins.attrNames profiles.functional.fitness == ["alert-delivery" "authority-recovery" "hub-restore" "storage-restore"];
  assert profiles.soak.claims == "qualified";
  assert profiles.soak.soak_seconds == 604800;
  assert ringPartitions profiles.soak == [4 32 128 256];
  assert profiles.soak.require_complete_matrix;
  assert profiles.soak.override
  == {
    soak_seconds = true;
    rings = true;
  };
  assert builtins.all (profile: profile.name == "soak" || !(profile.override.soak_seconds || profile.override.rings)) contract.profiles;
  assert builtins.all (profile: ringPartitions profile == [256] || profile.name == "soak") contract.profiles;
  assert builtins.all (kind: kind.checks != [] && kind.bindings != []) contract.fitness;
  assert !(builtins.any (key: builtins.elem key ["testing/candidate" "testing/stable"]) (map (row: "${row.registry_tier}/${row.channel}") contract.destinations));
  assert builtins.elem "production/production/stable" destinationKeys;
  assert builtins.elem "staging/production/edge" destinationKeys;
  assert builtins.elem "production/production/edge" destinationKeys;
  assert builtins.all (row:
    row.channel
    != "edge"
    || row.profile
    == (
      if row.surface == "production" && row.registry_tier == "production"
      then "smoke"
      else "build"
    ))
  contract.destinations;
  assert builtins.all (row: builtins.hasAttr row.profile profiles) contract.destinations;
  assert builtins.all (row:
    row.after == lib.optional (row.surface == "production" && row.registry_tier == "production") "staging")
  contract.destinations;
  assert rejects {qualification.profiles.build.requirements = lib.mkForce ["staging-delivery"];};
  assert rejects {qualification.profiles.soak.soak_seconds = lib.mkForce 1;};
  assert rejects {
    qualification.profiles.invalid = {
      description = "Qualified claims without observation.";
      requirements = ["build-integrity" "rollout-observation"];
      claims = "qualified";
      soak_seconds = 0;
      review_threshold = 1;
    };
  };
  assert rejects {
    qualification.profiles.build.rollout.rings = lib.mkForce [
      {
        partitions = 128;
        observe_seconds = 0;
      }
    ];
  };
  assert rejects {qualification.profiles.functional.fitness.unknown.max_age_seconds = 86400;};
  assert rejects {
    qualification.destinations."production/testing/candidate" = {
      surface = "production";
      registry_tier = "testing";
      channel = "candidate";
      profile = "smoke";
      after = ["staging"];
    };
  };
  assert rejects {qualification.destinations."production/production/candidate".profile = lib.mkForce "smoke";};
  assert rejects {qualification.destinations."production/production/edge".profile = lib.mkForce "build";};
  assert rejects {qualification.destinations."production/production/edge".after = lib.mkForce [];}; true
