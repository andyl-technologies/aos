##! Longhorn Engine — Block device data plane
{
  lib,
  mkGoPackage,
  fetchurl,
  zlib,
  libqcow,
}: let
  version = "1.8.1";
in
  mkGoPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "longhorn-engine";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The packaged longhorn-engine command-line interface.";
        operation = "Request its offline command inventory.";
        expected = "The command describes its supported invocation contract.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/bin/longhorn-engine\"] + [\"--help\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"controller\" in (result.stdout + result.stderr).lower(), (result.returncode, result.stdout, result.stderr)\nprint(\"longhorn-engine primary passed\")\n";
        stdout = "longhorn-engine primary passed\n";
      };
      badInput = {
        input = "A longhorn-engine invocation naming an unsupported command.";
        operation = "Parse the unknown command without starting a service.";
        expected = "The command rejects the unsupported operation.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/longhorn-engine\"] + [\"aos-invalid-command\"], capture_output=True, text=True)\nassert result.returncode != 0 and \"unrecognized command\" in (result.stdout + result.stderr).lower(), (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"longhorn-engine rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "longhorn-engine rejected invalid input\n";
      };
    };

    # Pin the coordinated Longhorn release; supported upgrades cannot skip minors.
    # https://longhorn.io/docs/1.12.1/deploy/upgrade/
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://github.com/longhorn/longhorn-engine/archive/v${version}/longhorn-engine-${version}.tar.gz"
      ];
      hash = "sha256-y5xSKdDfVtoZncdjadhxSpokmakfJ8H2VHbT1dhz2hI=";
    };

    runtimeDeps = [zlib libqcow];
    cgoEnabled = true;
    ldflags = "-s -w -X main.Version=${version}";
    doCheck = false;

    checks = {
      testing,
      self,
      pkgs,
    }: {
      version = testing.mkToolCheck {
        pname = "tool-longhorn-engine";
        tool = self;
        command = ''longhorn-engine version --client-only | ${pkgs.jq}/bin/jq -e '.clientVersion.version == "${version}" and .serverVersion == null' '';
        extraDeps = [pkgs.jq];
      };
    };

    meta = {
      description = "Longhorn Engine — block device data plane";
      homepage = "https://longhorn.io";
      license = "Apache-2.0";
    };
  }
