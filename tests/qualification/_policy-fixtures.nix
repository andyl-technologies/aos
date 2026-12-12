##! Builds policy evaluation fixtures and probe checks shared by `tests/qualification/policy.nix`.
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

  # The detail checker reads only these fields; serializing the full contract
  # would add every referenced image and package to this policy check's closure.
  abilityCheckDetailsInput = {
    requirements = map (requirement: {
      inherit (requirement) id checks;
    }) (builtins.filter (requirement: lib.hasPrefix "ability-native-" requirement.id) contract.requirements);
  };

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
in {
  inherit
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
    declarativeProbeCheck
    executor
    packageExecutor
    rejectsPackageExecutor
    abilityCheckDetailsInput
    composed
    configured
    rejects
    ;
}
