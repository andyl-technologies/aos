##! aos-recovery — bounded console application for the signed recovery initrd
{
  lib,
  mkAosCargoPackage,
  aosWorkspaceVendor,
  buildPackages,
  jq,
  stdenv,
}: let
  buildJq =
    if stdenv.isCross
    then buildPackages.jq
    else jq;
in
  mkAosCargoPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "aos-recovery";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The staged recovery executable.";
        operation = "Verify its executable format and bounded console identity.";
        expected = "The package contains the recovery console executable used by the boot scenario.";
        script = "import pathlib\nbinary = pathlib.Path(\"@out@/bin/aos-recovery\").read_bytes()\nassert binary.startswith(bytes([0x7f]) + b\"ELF\")\nassert b\"AOS signed recovery environment\" in binary\nprint(\"aos-recovery identity passed\")\n";
        stdout = "aos-recovery identity passed\n";
      };
      badInput = {
        input = "A request for an undeclared recovery helper.";
        operation = "Resolve the absent helper beneath the staged output.";
        expected = "The package exposes only its declared recovery executable.";
        script = "import pathlib, sys\nif pathlib.Path(\"@out@/bin/aos-recovery-shell\").exists():\n    raise SystemExit(2)\nsys.stderr.write(\"undeclared recovery helper rejected\\n\")\nraise SystemExit(7)\n";
        stderr = "undeclared recovery helper rejected\n";
      };
    };

    version = "0.1.0";
    cargoDeps = aosWorkspaceVendor;
    cargoRoot = "crates";
    cargoFlags = "-p aos-recovery --bin aos-recovery";
    cargoTestFlags = "-p aos-boot-media -p aos-recovery";
    doCheck = true;
    AOS_RECOVERY_TEST_JQ = "${buildJq}/bin/jq";

    buildDeps = [buildJq];
    runtimeDeps = [];
    propagatedDeps = [];

    meta = {
      description = "Run the bounded AOS signed-recovery console";
      license = "Apache-2.0";
    };
  }
