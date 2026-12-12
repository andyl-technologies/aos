##! Executes one native ability contract or adapter cohort against an exact published server image.
{
  pkgs,
  lib,
}: {
  name,
  identity,
  scenarioId,
  checks,
  testScript ? "",
  setupBody ? "",
  extraClosures ? [],
  candidateRuntimeCompanions ? [],
  selectedEvaluation ? null,
  adoptionEvaluation ? null,
  stagingHubUrl ? null,
  nativeOperationSpec ? null,
  nativeOperationCohorts ? [],
  cohorts ? [
    {
      id = "ability";
      requiredInputs = [];
      execution = {
        bootInput = "candidate-image";
        fixtureRole = null;
        recordsGuestKernel = true;
      };
      report = {kind = "ordinary";};
    }
  ],
}: let
  platform = pkgs.stdenv.hostPlatform.system;

  cohortPlan = import ./_qualification-ability-cohorts.nix {inherit pkgs lib;} {
    inherit
      name
      scenarioId
      checks
      testScript
      setupBody
      extraClosures
      candidateRuntimeCompanions
      selectedEvaluation
      adoptionEvaluation
      stagingHubUrl
      nativeOperationSpec
      nativeOperationCohorts
      cohorts
      ;
  };

  supportPack = import ./_qualification-ability-support.nix {inherit pkgs lib;} {
    inherit name;
    inherit (cohortPlan) fixtureRoots fixtureEvaluations;
    hasNativeOperationSpec = nativeOperationSpec != null;
  };

  qemu = "${pkgs.qemu}/bin/qemu-system-x86_64";
  runtimePath = lib.makeBinPath [
    pkgs.bash
    pkgs.coreutils
    pkgs.e2fsprogs
    pkgs.findutils
    pkgs.gptfdisk
    pkgs.jq
    pkgs.nix
    pkgs.openssh
    pkgs.qemu
    pkgs.swtpm
    pkgs.zstd
  ];

  executable = pkgs.writeShellScriptBin name ''
    set -euo pipefail

    export PATH=${lib.escapeShellArg runtimePath}
    export HOME=$PWD/home
    export TMPDIR=$PWD/tmp
    export LC_ALL=C
    export PYTHONPATH=${lib.escapeShellArg "${supportPack.aosQualificationSupport}/share/aos-release"}
    export AOS_QUALIFICATION_PLATFORM=${lib.escapeShellArg platform}
    export AOS_QUALIFICATION_IDENTITY=${lib.escapeShellArg identity}
    export AOS_QUALIFICATION_SCENARIO_ID=${lib.escapeShellArg scenarioId}
    export AOS_QUALIFICATION_CHECKS=${lib.escapeShellArg (builtins.toJSON checks)}
    export AOS_QUALIFICATION_FIXTURE_CONTRACT=${lib.escapeShellArg cohortPlan.fixtureContractDigest}
    export AOS_QUALIFICATION_FIXTURE_DRIVER=${lib.escapeShellArg "${pkgs.aos.testSupport}/bin/aos-release-fleet-fixture"}
    export AOS_QUALIFICATION_FIXTURE_ARCHIVE=${lib.escapeShellArg supportPack.fixtureArchive}
    export AOS_QUALIFICATION_FIXTURE_INVENTORY=${lib.escapeShellArg supportPack.fixtureInventoryPath}
    export AOS_QUALIFICATION_FIXTURE_EVALUATIONS=${lib.escapeShellArg supportPack.fixtureEvaluationsPath}
    export AOS_QUALIFICATION_CANDIDATE_RUNTIME_COMPANIONS=${lib.escapeShellArg (builtins.toJSON cohortPlan.allCandidateRuntimeCompanions)}
    export AOS_QUALIFICATION_STAGING_HUB_URL=${lib.escapeShellArg (
      if stagingHubUrl == null
      then ""
      else stagingHubUrl
    )}
    export AOS_QUALIFICATION_FIXTURE_SCRIPT=${lib.escapeShellArg cohortPlan.fixtureScript}
    export AOS_QUALIFICATION_NATIVE_OPERATION_SPEC=${lib.escapeShellArg cohortPlan.nativeOperationSpecPath}
    export AOS_QUALIFICATION_COHORTS=${lib.escapeShellArg (builtins.toJSON cohortPlan.qualificationCohorts)}
    export AOS_QUALIFICATION_NATIVE_ADAPTER_COHORT_SUPPORT=${lib.escapeShellArg supportPack.matrixCohortSupportPath}
    export AOS_QUALIFICATION_SETUP_MODULE=${lib.escapeShellArg cohortPlan.setupModule}
    export AOS_QUALIFICATION_IMAGE_SUPPORT=${lib.escapeShellArg "${supportPack.support}/share/aos-release/qualification-image.py"}
    export AOS_QUALIFICATION_EVALUATOR=${lib.escapeShellArg "${pkgs.aos}/bin/aos"}
    export AOS_QUALIFICATION_NATIVE_CUSTODY_SUPPORT=${lib.escapeShellArg "${supportPack.nativeCustodySupport}/share/aos-release/qualification-native-custody.py"}
    export AOS_QUALIFICATION_NATIVE_IMAGE_SUPPORT=${lib.escapeShellArg "${supportPack.nativeImageSupport}/share/aos-release/qualification-native-image.py"}
    export AOS_QUALIFICATION_NAR_SUPPORT=${lib.escapeShellArg "${supportPack.narSupport}/share/aos-release/qualification-nar.py"}
    export AOS_QUALIFICATION_QEMU=${lib.escapeShellArg qemu}
    export AOS_QUALIFICATION_QEMU_IMG=${lib.escapeShellArg "${pkgs.qemu}/bin/qemu-img"}
    export AOS_QUALIFICATION_FIRMWARE_CODE=${lib.escapeShellArg "${pkgs.edk2}/FV/OVMF_CODE.fd"}
    export AOS_QUALIFICATION_FIRMWARE_VARS=${lib.escapeShellArg "${pkgs.edk2}/FV/OVMF_VARS.fd"}
    export AOS_QUALIFICATION_SWTPM=${lib.escapeShellArg "${pkgs.swtpm}/bin/swtpm"}
    export AOS_QUALIFICATION_SGDISK=${lib.escapeShellArg "${pkgs.gptfdisk}/bin/sgdisk"}
    export AOS_QUALIFICATION_MKE2FS=${lib.escapeShellArg "${pkgs.e2fsprogs}/sbin/mke2fs"}
    export AOS_QUALIFICATION_ZSTD=${lib.escapeShellArg "${pkgs.zstd}/bin/zstd"}
    export AOS_QUALIFICATION_SSH=${lib.escapeShellArg "${pkgs.openssh}/bin/ssh"}
    export AOS_QUALIFICATION_SCP=${lib.escapeShellArg "${pkgs.openssh}/bin/scp"}
    export AOS_QUALIFICATION_SSH_KEYGEN=${lib.escapeShellArg "${pkgs.openssh}/bin/ssh-keygen"}
    export AOS_QUALIFICATION_OPENSSL=${lib.escapeShellArg "${pkgs.openssl}/bin/openssl"}
    export AOS_QUALIFICATION_OBJCOPY=${lib.escapeShellArg "${pkgs.binutils}/bin/objcopy"}
    export AOS_QUALIFICATION_NIX_STORE=${lib.escapeShellArg "${pkgs.nix}/bin/nix-store"}

    umask 077
    mkdir -p "$HOME" "$TMPDIR"
    rm -f scenario-report.json qualification-response.json qualification-response.log
    cleanup_failed_response() {
      status=$?
      if [ "$status" -ne 0 ]; then
        rm -f scenario-report.json qualification-response.json
      fi
    }
    trap cleanup_failed_response EXIT

    # The coordinator retains the same request as request.json. Draining its
    # bounded stdin writer prevents a large request from blocking execution.
    cat >/dev/null

    if ! ${pkgs.python3}/bin/python3 \
        ${supportPack.scenario}/share/aos-release/qualification-ability.py \
        > scenario-execution.log 2>&1; then
      tail -c 65536 scenario-execution.log >&2
      exit 1
    fi

    if ${pkgs.aos}/bin/aos release qualification respond \
      --request request.json \
      --scenarios scenario-registry.json \
      --report scenario-report.json \
      --identity ${lib.escapeShellArg identity} \
      > qualification-response.json \
      2> qualification-response.log; then
      cat qualification-response.json
    else
      status=$?
      rm -f scenario-report.json qualification-response.json
      tail -c 65536 qualification-response.log >&2
      exit "$status"
    fi
  '';
in
  assert platform == "x86_64-linux";
  assert identity != "";
  assert cohortPlan.validated;
    executable
    // {
      passthru =
        (executable.passthru or {})
        // {
          qualification = {
            inherit checks scenarioId;
            inherit
              (cohortPlan)
              fixtureContractDigest
              fixtureRoots
              fixtureScript
              nativeOperationSpecPath
              setupModule
              ;
            inherit
              (supportPack)
              fixtureArchive
              fixtureArchiveRoot
              fixtureInventoryPath
              fixtureEvaluationsPath
              matrixCohortSupport
              narSupport
              nativeImageSupport
              nativeCustodySupport
              ;
            imageVariant = "server";
            publishedGuestTools = true;
          };
        };
    }
