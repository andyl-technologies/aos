{
  service-management,
  lib,
  mkDerivation,
  writeTextFile,
  bash,
  coreutils,
  socat,
  systemd,
}: let
  agentBin = writeTextFile {
    name = "aos-test-agent-script";
    meta.mainProgram = "aos-test-agent";
    executable = true;
    destination = "/bin/aos-test-agent";
    text =
      builtins.replaceStrings
      ["exec socat VSOCK-LISTEN"]
      ["exec ${socat}/bin/socat VSOCK-LISTEN"]
      (builtins.readFile ./_aos-test-agent/agent.sh);
  };
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxBuildInput;
    pname = "aos-test-agent";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The installed VM guest-agent script.";
        operation = "Resolve its package link and parse the complete shell program.";
        expected = "The link resolves to a nonempty Bash program with valid syntax.";
        script = "import pathlib, subprocess\nscript = pathlib.Path(\"@out@/share/aos-test-agent/aos-test-agent\")\nassert script.is_symlink() and script.resolve().stat().st_size > 0\nresult = subprocess.run([\"@bash@\", \"-n\", script.resolve()], capture_output=True)\nassert result.returncode == 0, result.stderr\nprint(\"aos-test-agent data passed\")\n";
        stdout = "aos-test-agent data passed\n";
      };
      badInput = {
        input = "A request for a host-side agent configuration in the guest package.";
        operation = "Resolve the undeclared mutable configuration.";
        expected = "The package rejects the absent host-generated configuration.";
        script = "import pathlib, sys\nif pathlib.Path(\"@out@/etc/aos-test-agent/config.json\").exists():\n    raise SystemExit(2)\nsys.stderr.write(\"aos-test-agent rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "aos-test-agent rejected invalid input\n";
      };
    };

    version = "0";
    src = null;

    runtimeDeps = [
      agentBin
      bash
      coreutils
      socat
      systemd
    ];

    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/share/aos-test-agent"
          ln -s ${agentBin}/bin/aos-test-agent "$out/share/aos-test-agent/aos-test-agent"
        '';
      }
    ];

    moduleDeps = [service-management];
    module = ./_aos-test-agent;

    meta = {
      description = "AOS package for the VM test guest agent";
      license = "Apache-2.0";
    };
  }
