##! tests/containers/evidence.nix -- OCI evidence graph and signing seam
{
  pkgs,
  lib,
  evidence,
  evidenceRepeat,
  image,
}: let
  mediaTypes = {
    deployment = "application/vnd.aos.artifact.deployment.v1+json";
    closure = "application/vnd.aos.nix-closure.v1+json";
    sbom = "application/spdx+json";
    source = "application/vnd.aos.source-closure.v1+json";
    license = "application/vnd.aos.license-report.v1+json";
    provenance = "application/vnd.in-toto+json";
  };
  artifactRoles = map (role: "${role}=${mediaTypes.${role}}") (builtins.attrNames mediaTypes);
in
  pkgs.mkDerivation {
    pname = "aos-container-evidence-check";
    version = "1";
    src = null;
    buildDeps = [pkgs.aos pkgs.coreutils pkgs.diffutils pkgs.findutils pkgs.grep pkgs.gzip pkgs.jq pkgs.tar evidence evidenceRepeat image];
    outputChecks.out = {};
    phases = [
      {
        name = "check";
        script =
          ''
            EVIDENCE="${evidence}"
            EVIDENCE_REPEAT="${evidenceRepeat}"
            IMAGE="${image}"
            AOS_BIN="${pkgs.aos}/bin/aos"
            ARTIFACT_ROLES=(${lib.concatMapStringsSep " " lib.escapeShellArg artifactRoles})
          ''
          + builtins.readFile ./_evidence.bash;
      }
    ];
    meta.description = "Deterministic unsigned OCI container evidence check";
  }
