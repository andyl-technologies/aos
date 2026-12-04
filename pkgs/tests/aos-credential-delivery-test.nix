{
  service-management,
  aos-filesystem-provider,
  lib,
  mkDerivation,
  writeTextFile,
  bash,
  coreutils,
}: let
  consumer = writeTextFile {
    name = "aos-credential-delivery-test-consumer";
    executable = true;
    destination = "/bin/aos-credential-delivery-test-consumer";
    text = ''
      #!${bash}/bin/bash
      set -euo pipefail

      credential=$1
      state_dir=$2
      ${coreutils}/bin/mkdir -p "$state_dir"
      attempts=0
      if [ -s "$state_dir/attempt-count" ]; then
        attempts=$(${coreutils}/bin/cat "$state_dir/attempt-count")
      fi
      attempts=$((attempts + 1))
      ${coreutils}/bin/printf '%s\n' "$attempts" > "$state_dir/attempt-count"
      test -s "$credential"
      count=0
      if [ -s "$state_dir/start-count" ]; then
        count=$(${coreutils}/bin/cat "$state_dir/start-count")
      fi
      count=$((count + 1))
      ${coreutils}/bin/printf '%s\n' "$count" > "$state_dir/start-count"
      ${coreutils}/bin/cat "$credential" > "$state_dir/observed"
      ${coreutils}/bin/stat -c '%a' "$credential" > "$state_dir/delivery-mode"
    '';
  };
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxBuildInput;
    pname = "aos-credential-delivery-test";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The installed credential-delivery consumer script.";
        operation = "Parse the script and inspect its credential and state contracts.";
        expected = "The consumer is valid Bash and references the declared join-token credential and state files.";
        script = "import pathlib, subprocess\nscript = pathlib.Path(\"@out@/bin/aos-credential-delivery-test-consumer\").resolve()\nresult = subprocess.run([\"@bash@\", \"-n\", script], capture_output=True)\nsource = script.read_text()\nassert result.returncode == 0 and \"credential=$1\" in source\nassert \"attempt-count\" in source and \"delivery-mode\" in source\nprint(\"aos-credential-delivery-test data passed\")\n";
        stdout = "aos-credential-delivery-test data passed\n";
      };
      badInput = {
        input = "A request for a credential embedded in the immutable package output.";
        operation = "Resolve the forbidden packaged secret payload.";
        expected = "The package contains only the consumer and rejects an embedded credential.";
        script = "import pathlib, sys\nif pathlib.Path(\"@out@/share/credentials/join-token\").exists():\n    raise SystemExit(2)\nsys.stderr.write(\"aos-credential-delivery-test rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "aos-credential-delivery-test rejected invalid input\n";
      };
    };

    version = "0";
    src = null;

    runtimeDeps = [consumer bash coreutils];

    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin"
          ln -s ${consumer}/bin/aos-credential-delivery-test-consumer \
            "$out/bin/aos-credential-delivery-test-consumer"
        '';
      }
    ];

    moduleDeps = [service-management aos-filesystem-provider];
    module = ./_aos-credential-delivery-test;

    meta = {
      description = "Fleet fixture for typed credential delivery";
      license = "Apache-2.0";
    };
  }
