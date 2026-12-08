##! Hubble — Cilium observability CLI
{
  lib,
  mkGoPackage,
  fetchurl,
}: let
  version = "1.19.4";
in
  mkGoPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "hubble";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "A request for Hubble's Bash completion program.";
        operation = "Generate the completion program without contacting Hubble Relay.";
        expected = "Hubble returns a Bash function wired to its completion endpoint.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/bin/hubble\", \"completion\", \"bash\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"__start_hubble\" in result.stdout and \"complete -o default\" in result.stdout, (result.returncode, result.stdout, result.stderr)\nprint(\"hubble operation passed\")\n";
        stdout = "hubble operation passed\n";
      };
      badInput = {
        input = "A Hubble invocation naming an unknown top-level command.";
        operation = "Parse the unsupported command without contacting Hubble Relay.";
        expected = "Hubble rejects the unknown command.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/hubble\", \"aos-invalid-command\"], capture_output=True, text=True)\nassert result.returncode != 0, (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"hubble rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "hubble rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://github.com/cilium/hubble/archive/v${version}/hubble-${version}.tar.gz"
      ];
      hash = "sha256-gujQYujyz+7K7aGfMANQ1rRT1tFYTyER9qd2NyKZQ2Y=";
    };

    runtimeDeps = [];
    ldflags = "-s -w -X github.com/cilium/hubble/pkg/version.Version=v${version}";
    doCheck = false;

    checks = {
      testing,
      self,
      pkgs,
    }: {
      version = testing.mkToolCheck {
        pname = "tool-hubble";
        tool = self;
        command = "hubble version";
      };
    };

    meta = {
      description = "Hubble — Cilium network observability CLI";
      homepage = "https://github.com/cilium/hubble";
      license = "Apache-2.0";
    };
  }
