##! tests/containers/production-multi-platform.nix -- Production OCI qualification
##!
##! Proves that the real AOS platform artifacts compose into one index holding
##! exactly the released platforms and that a fully independent
##! equivalent-input pipeline reproduces every unsigned publication byte.
{
  lib,
  pkgs,
  name,
  referenceName,
  primaryIndex,
  repeatIndex,
  evidence,
  evidenceRepeat,
  publicationInputs,
  publicationInputsRepeat,
  schedulerSystem,
  # Released platforms sorted by Nix system: `{system, architecture, execution}`.
  platforms,
  platformChecks,
}: let
  systems = map (platform: platform.system) platforms;
  architectures = builtins.sort builtins.lessThan (map (platform: platform.architecture) platforms);
in
  pkgs.mkDerivation {
    pname = "aos-container-${name}-multi-platform-qualification";
    version = "1";
    src = null;
    buildDeps =
      [
        pkgs.coreutils
        pkgs.diffutils
        pkgs.findutils
        pkgs.jq
        pkgs.aos-deployment-check
        pkgs.tar
        primaryIndex
        repeatIndex
        evidence
        evidenceRepeat
        publicationInputs
        publicationInputsRepeat
      ]
      ++ platformChecks;
    outputChecks.out = {};
    unsafeDiscardReferences.out = true;
    phases = [
      {
        name = "qualify";
        script =
          ''
            PRIMARY_INDEX="${primaryIndex}"
            REPEAT_INDEX="${repeatIndex}"
            EVIDENCE="${evidence}"
            EVIDENCE_REPEAT="${evidenceRepeat}"
            PUBLICATION_INPUTS="${publicationInputs}"
            PUBLICATION_INPUTS_REPEAT="${publicationInputsRepeat}"
            DEPLOYMENT_CHECK_BIN="${pkgs.aos-deployment-check}/bin/aos-deployment-check"
            JQ_BIN="${pkgs.jq}/bin/jq"
            REFERENCE_NAME=${lib.escapeShellArg referenceName}
            SCHEDULER_SYSTEM=${lib.escapeShellArg schedulerSystem}
            SYSTEMS_JSON=${lib.escapeShellArg (builtins.toJSON systems)}
            ARCHITECTURES_JSON=${lib.escapeShellArg (builtins.toJSON architectures)}
            ARCHITECTURES_LABEL=${lib.escapeShellArg (lib.concatStringsSep "+" architectures)}
            PLATFORMS_JSON=${lib.escapeShellArg (builtins.toJSON platforms)}
            ${builtins.readFile ../../pkgs/containers/_aos-oci-backend/oci/deployment-validation.sh}
          ''
          + builtins.readFile ./_production-multi-platform.bash;
      }
    ];
    meta.description = "Production ${lib.concatStringsSep " and " architectures} OCI artifact qualification";
  }
