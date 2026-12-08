##! Longhorn Instance Manager — Engine and replica process manager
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
    pname = "longhorn-instance-manager";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The packaged longhorn-instance-manager command-line interface.";
        operation = "Request its offline command inventory.";
        expected = "The command describes its supported invocation contract.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/bin/longhorn-instance-manager\"] + [\"--help\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"instance-manager\" in (result.stdout + result.stderr).lower(), (result.returncode, result.stdout, result.stderr)\nprint(\"longhorn-instance-manager primary passed\")\n";
        stdout = "longhorn-instance-manager primary passed\n";
      };
      badInput = {
        input = "A longhorn-instance-manager invocation naming an unsupported command.";
        operation = "Parse the unknown command without starting a service.";
        expected = "The command rejects the unsupported operation.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/longhorn-instance-manager\"] + [\"aos-invalid-command\"], capture_output=True, text=True)\nassert result.returncode != 0 and \"no help topic\" in (result.stdout + result.stderr).lower(), (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"longhorn-instance-manager rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "longhorn-instance-manager rejected invalid input\n";
      };
    };

    # Pin the coordinated Longhorn release; supported upgrades cannot skip minors.
    # https://longhorn.io/docs/1.12.1/deploy/upgrade/
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://github.com/longhorn/longhorn-instance-manager/archive/v${version}/longhorn-instance-manager-${version}.tar.gz"
      ];
      hash = "sha256-DA/MwHcPNtWrySn2ZaWbWmKc/MspHsZxrAAuUPqmYpA=";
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
        pname = "tool-longhorn-instance-manager";
        tool = self;
        command = ''longhorn-instance-manager version --client-only | ${pkgs.jq}/bin/jq -e '.clientVersion.version == "${version}" and .serverVersion == null' '';
        extraDeps = [pkgs.jq];
      };
    };

    meta = {
      description = "Longhorn Instance Manager — engine and replica process manager";
      homepage = "https://longhorn.io";
      license = "Apache-2.0";
    };
  }
