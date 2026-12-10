##! Checks policy closure and the Rust fixture against the authoritative Nix data.
{
  pkgs,
  lib,
  nativeAdapterMatrix,
  nativeOperationSpec,
}: let
  packageNames = pkgs.allPackageNames;
  contract = import ../../qualification {
    inherit lib nativeAdapterMatrix nativeOperationSpec;
    inherit packageNames;
  };
  packageFunctionRequirement = builtins.head (
    builtins.filter (requirement: requirement.id == "package-function") contract.requirements
  );
  deferredPlatforms = import ../../qualification/deferred-platforms.nix;
  fixturePackages = ["aos" "nginx" "containerd" "runc"];
  # A complete native contract isolates the platform deferral transformation.
  fixture = import ../../qualification {
    inherit lib nativeAdapterMatrix nativeOperationSpec;
    packageNames = fixturePackages;
    deferredPlatforms = [];
  };
  deferredFixture = import ../../qualification {
    inherit lib nativeAdapterMatrix nativeOperationSpec;
    packageNames = fixturePackages;
    deferredPlatforms = ["aarch64-linux"];
  };
  # Deferral keeps every target with its environment, makes the deferred
  # ones optional, and drops exactly their claims.
  defer = platforms: complete: let
    deferredTarget = target: builtins.elem target.platform platforms;
    deferredIds = map (target: target.id) (builtins.filter deferredTarget complete.targets);
  in
    complete
    // {
      deferred_platforms = platforms;
      targets = map (target:
        target
        // lib.optionalAttrs (deferredTarget target) {
          required = false;
        })
      complete.targets;
      claims = builtins.filter (claim: !(builtins.elem claim.target deferredIds)) complete.claims;
    };
  sourceTree = builtins.path {
    path = ../../qualification;
    name = "qualification-source-fixture";
  };
  nestedSource = /. + builtins.unsafeDiscardStringContext (sourceTree + "/modules");
  sourceFixture = {
    type = "derivation";
    outPath = "/nix/store/00000000000000000000000000000000-source-fixture";
    drvPath = "/nix/store/00000000000000000000000000000000-source-fixture.drv";
    src = nestedSource;
    pname = "source-fixture";
    version = "1";
  };
  sourceEvidence = pkgs.mkOciPackageEvidence {
    packageSet = {
      packageNames = ["fixture"];
      fixture = sourceFixture;
    };
  };
  sourceRoot = builtins.head sourceEvidence.sourcePaths;
  generatedArchive = pkgs.runCommand "qualification-generated-source-fixture" {} ''
    echo 'This fixture must not be realized during evidence evaluation.' >&2
    exit 1
  '';
  generatedSourceEvidence = pkgs.mkOciPackageEvidence {
    packageSet = {
      packageNames = ["fixture"];
      fixture = sourceFixture // {src = "${generatedArchive}/source.tar";};
    };
  };
  generatedSourceRoot = builtins.head generatedSourceEvidence.sourcePaths;
  testing = import ../../lib/testing {inherit pkgs lib;};
  containerReport = reportOnly:
    (import ../../lib/testing/qualification-container.nix {
      inherit lib;
      pkgs =
        pkgs
        // {
          # A guest report producer must not depend on the host response binder.
          aos =
            if reportOnly
            then throw "guest report uses aos"
            else pkgs.aos;
          writeShellScriptBin = _: script: script;
        };
    }) {
      name = "container-report-fixture";
      identity = "container-report-fixture";
      inherit reportOnly;
    };

  probeFixture = lib.qualification.commandProbe {
    primary = {
      input = "A C source file that prints one fixed line.";
      operation = "Compile the source and execute the resulting program.";
      expected = "The compiled program prints fixture followed by a newline.";
      files."fixture.c" = ''
        #include <stdio.h>

        int main(void) {
            return fputs("fixture\n", stdout) == EOF;
        }
      '';
      steps = [
        {
          argv = ["@cc@" "fixture.c" "-o" "fixture"];
          exit_code = 0;
          stdout.exact = "";
          stderr.exact = "";
        }
        {
          argv = ["@work@/primary/fixture"];
          exit_code = 0;
          stdout.exact = "fixture\n";
          stderr.exact = "";
        }
      ];
      artifacts = [];
    };
    badInput = {
      input = "A path that does not exist.";
      operation = "Attempt to read the absent input.";
      expected = "The operation rejects the missing file with status 7 and a fixed diagnostic.";
      files = {};
      steps = [
        {
          argv = [
            "@python@"
            "-c"
            "import sys; from pathlib import Path; missing = not Path('absent').exists(); sys.stderr.write('missing input\\n' if missing else 'unexpected input\\n'); raise SystemExit(7 if missing else 0)"
          ];
          exit_code = 7;
          stdout.exact = "";
          stderr.exact = "missing input\n";
          observes_rejection = true;
        }
      ];
      artifacts = [];
    };
  };
  declarativeProbe = testing.mkQualificationPackageProbe {
    name = "fixture";
    spec = import ../../lib/testing/qualification-package-spec.nix {inherit lib;} {
      packageName = "fixture";
      packageProbe = probeFixture;
    };
  };
  declarativeProbeCheck = pkgs.runCommand "qualification-package-declarative-probe-check" {} ''
    mkdir -p work/home work/tmp work/profile
    export HOME=$PWD/work/home
    export USER=aos-qualification
    export TMPDIR=$PWD/work/tmp
    export LC_ALL=C
    buildPath=$PATH
    export PATH=
    export AOS_QUALIFICATION_PACKAGE=fixture
    export AOS_QUALIFICATION_PLATFORM=x86_64-linux
    export AOS_QUALIFICATION_PACKAGE_OUTPUTS='{"out":"/nix/store/00000000000000000000000000000000-fixture"}'
    export AOS_QUALIFICATION_PACKAGE_CLOSURE='["/nix/store/00000000000000000000000000000000-fixture"]'
    export AOS_QUALIFICATION_PACKAGE_PROFILE=$PWD/work/profile
    export AOS_QUALIFICATION_PROBE_REPORT=$PWD/work/result.json
    export AOS_QUALIFICATION_PROBE_WORK=$PWD/work
    export AOS_QUALIFICATION_CC=${pkgs.cc}/bin/cc
    export AOS_QUALIFICATION_PYTHON=${pkgs.python3}/bin/python3

    ${declarativeProbe}
    export PATH=$buildPath
    ${pkgs.python3}/bin/python3 - "$AOS_QUALIFICATION_PROBE_REPORT" <<'PY'
    import json
    import pathlib
    import sys

    report = pathlib.Path(sys.argv[1]).read_bytes()
    parsed = json.loads(report)
    assert report == json.dumps(
        parsed, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode() + b"\n"
    assert parsed["primary"]["observed"].startswith("step1=exit:0")
    assert parsed["bad_input"]["observed"].startswith("step1=exit:7")
    PY
    ${pkgs.coreutils}/bin/cp "$AOS_QUALIFICATION_PROBE_REPORT" $out/result.json
  '';
  executor = testing.mkQualificationExecutor {
    name = "qualification-executor-contract-fixture";
    platform = "x86_64-linux";
    identity = "fixture-executor";
    scenarios.package-function = "/nix/store/00000000000000000000000000000000-scenario/bin/run";
    workRoot = "/var/lib/aos-release/qualification-fixture";
  };
  packageExecutor = testing.mkQualificationPackageScenario {
    name = "qualification-package-scenario-fixture";
    identity = "fixture-executor";
    packageNames = ["gzip"];
    checks = packageFunctionRequirement.checks;
    trustKeys = ["andyl-experimental:Ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="];
  };
  rejectsPackageExecutor = packageNames:
    !(builtins.tryEval (builtins.deepSeq (testing.mkQualificationPackageScenario {
        name = "qualification-package-scenario-invalid";
        identity = "fixture-executor";
        inherit packageNames;
        checks = packageFunctionRequirement.checks;
        trustKeys = ["andyl-experimental:Ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="];
      })
      true))
    .success;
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
  # The detail checker reads only these fields; serializing the full contract
  # would add every referenced image and package to this policy check's closure.
  abilityCheckDetailsInput = {
    requirements = map (requirement: {
      inherit (requirement) id checks;
    }) (builtins.filter (requirement: lib.hasPrefix "ability-native-" requirement.id) contract.requirements);
  };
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
  composed = import ../../qualification/_eval.nix {
    inherit lib nativeAdapterMatrix nativeOperationSpec;
    packageNames = ["aos" "fixture"];
    modules = [
      {
        qualification.images.rebootCycles = 12;
        qualification.qemu.memory_mib = 12288;
        qualification.integrityPackages = lib.mkAfter ["fixture"];
        qualification.requirements.image-lifecycle.checks = lib.mkAfter ["fixture-extra-check"];
        qualification.targets.fixture = {
          platform = "x86_64-linux";
          kind = "container";
          required = false;
          environment = {
            boot = "linux-container";
            layers = [
              {
                platform = "x86_64-linux";
                backend = {
                  kind = "physical";
                  physical = {};
                };
              }
              {
                platform = "x86_64-linux";
                backend = {
                  kind = "container";
                  container.runtime = "containerd-runc";
                };
              }
            ];
          };
        };
        qualification.support.trains."2026.9" = {
          kind = "lts";
          supported_until = "2028-09-30";
        };
        qualification.claims.fixture-reviewed = {
          target = "fixture";
          requirements = ["container-lifecycle"];
          minimum_assurance = "A1";
          phase = "staging";
          blocks_release = false;
        };
      }
    ];
  };
  configured = composed.config.qualification;
  rejects = module:
    !(builtins.tryEval (builtins.deepSeq (import ../../qualification {
        inherit lib nativeAdapterMatrix nativeOperationSpec;
        packageNames = ["aos"];
        modules = [module];
      })
      true))
    .success;
in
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
      if row.surface == "staging"
      then "build"
      else "smoke"
    ))
  contract.destinations;
  assert builtins.all (row: builtins.hasAttr row.profile profiles) contract.destinations;
  assert builtins.all (row: row.after == lib.optional (row.surface == "production") "staging") contract.destinations;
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
    pkgs.writeTextFile {
      name = "aos-qualification-policy-check";
      destination = "/check-details-input.json";
      text = builtins.toJSON abilityCheckDetailsInput;
      checkPhase = ''
        test -f ${declarativeProbeCheck}/result.json
        ${pkgs.python3}/bin/python3 \
          ${./ability-check-details.py} \
          $out/check-details-input.json \
          ${../../lib/testing/qualification-ability.py}
      '';
    }
