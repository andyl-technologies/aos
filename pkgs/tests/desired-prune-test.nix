{
  service-management,
  aos-filesystem-provider,
  lib,
  mkDerivation,
  writeShellScriptBin,
}: let
  start = writeShellScriptBin "desired-prune-test-start" ''
    set -eu

    state_dir=$1
    mkdir -p "$state_dir"
    printf pruned > "$state_dir/started"
  '';
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxBuildInput;
    pname = "desired-prune-test";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The desired-pruning test package payload.";
        operation = "Read the installed package identity bytes.";
        expected = "The package contains its exact desired-prune-test marker.";
        script = "import pathlib\nassert pathlib.Path(\"@out@/share/desired-prune-test/payload.txt\").read_bytes() == b\"desired-prune-test\"\nprint(\"desired-prune-test data passed\")\n";
        stdout = "desired-prune-test data passed\n";
      };
      badInput = {
        input = "A request for mutable service state inside the immutable package output.";
        operation = "Resolve the nonexistent state marker beneath the package output.";
        expected = "The immutable package rejects the absent runtime-state path.";
        script = "import pathlib, sys\nif pathlib.Path(\"@out@/var/lib/aos-pkg-desired-prune-test/started\").exists():\n    raise SystemExit(2)\nsys.stderr.write(\"desired-prune-test rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "desired-prune-test rejected invalid input\n";
      };
    };

    version = "1.0.0";
    src = null;

    runtimeDeps = [start];

    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/share/desired-prune-test"
          printf desired-prune-test > "$out/share/desired-prune-test/payload.txt"
          mkdir -p "$out/bin"
          ln -s ${start}/bin/desired-prune-test-start "$out/bin/desired-prune-test-start"
        '';
      }
    ];

    moduleDeps = [service-management aos-filesystem-provider];
    module = ./_desired-prune-test;

    meta = {
      description = "AOS desired package prune sequencing test payload";
      license = "Apache-2.0";
    };
  }
