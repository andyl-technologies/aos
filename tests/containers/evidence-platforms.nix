##! Checks exact closure-layer bindings for single- and multi-platform evidence.
{pkgs}: let
  buildPackages = pkgs.buildPackages or pkgs;
in
  buildPackages.mkDerivation {
    pname = "aos-container-evidence-platform-bindings";
    version = "1";
    src = null;
    buildDeps = [buildPackages.coreutils buildPackages.diffutils buildPackages.jq];
    outputChecks.out = {};

    phases = [
      {
        name = "check";
        script =
          ''
            EVIDENCE_PLATFORMS_SCRIPT="${pkgs.ociTools.evidencePlatformsScript}"
          ''
          + builtins.readFile ./_evidence-platforms.bash;
      }
    ];
  }
