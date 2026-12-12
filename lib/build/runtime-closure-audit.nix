##! runtime-closure-audit — fail-closed image payload policy
##!
##! Audits the complete set of store roots copied into an image. This is
##! intentionally separate from filesystem compression and partition sizing:
##! a compact build-time dependency is still an invalid runtime payload.
{
  pkgs,
  lib,
  name,
  roots,
  maxClosureMiB,
  maxDevelopmentPayloadMiB,
  allowTestArtifacts ? false,
  testArtifactRoots ? [],
}: let
  buildPackages = pkgs.buildPackages or pkgs;
  mib = 1048576;
  checkedTestArtifactRoots = assert allowTestArtifacts || testArtifactRoots == []; testArtifactRoots;
in
  buildPackages.mkDerivation {
    pname = "aos-${name}-runtime-closure-audit";
    version = "1";
    src = null;

    outputChecks = {};
    exportReferencesGraph = {
      runtime = roots;
      testArtifacts = checkedTestArtifactRoots;
    };
    buildDeps = [buildPackages.coreutils buildPackages.jq];
    dontStrip = true;
    dontNukeRefs = true;

    AUDIT_NAME = name;
    MAX_CLOSURE_MIB = toString maxClosureMiB;
    MAX_DEVELOPMENT_PAYLOAD_MIB = toString maxDevelopmentPayloadMiB;
    MAX_CLOSURE_BYTES = toString (maxClosureMiB * mib);
    MAX_DEVELOPMENT_PAYLOAD_BYTES = toString (maxDevelopmentPayloadMiB * mib);
    ALLOW_TEST_ARTIFACTS =
      if allowTestArtifacts
      then "1"
      else "0";

    phases = [
      {
        name = "audit";
        script = builtins.readFile ./_runtime-closure-audit.sh;
      }
    ];

    meta.description = "Runtime closure hygiene audit for the ${name} image";
  }
