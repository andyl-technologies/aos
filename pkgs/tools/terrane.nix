##! terrane — content-addressed tree store CLI, gateway, and host daemons.
{
  lib,
  mkAosBazelPackage,
  aos-configuration-provider,
  aos-filesystem-provider,
  composefs,
  coreutils,
  gcc-libs,
  service-management,
  systemd,
  zstd,
}: let
  version = "0.1.0";
in
  mkAosBazelPackage {
    platformSupport = {
      build = [
        {
          abi = ["gnu"];
          os = ["linux"];
        }
      ];
      host = [
        {
          abi = ["gnu"];
          cpu = ["x86_64" "aarch64"];
          os = ["linux"];
        }
      ];
      target = [];
      role = "public-package";
    };
    pname = "terrane";
    inherit version;
    packageLabel = "//crates/terrane:package";
    module = ./_terrane;
    moduleDeps = [
      service-management
      systemd
      aos-configuration-provider
      aos-filesystem-provider
    ];
    runtimeDeps = [composefs coreutils gcc-libs systemd zstd];
    smokeTest = lib.qualification.commandProbe {
      "primary" = {
        "artifacts" = [];
        "expected" = "The Terrane suite installs all eight native binaries and runs --help cleanly on all seven help-capable executables.";
        "files" = {};
        "input" = "The packaged Terrane binary directory.";
        "operation" = "Verify all eight Terrane executables exist and execute --help on all seven help-capable binaries.";
        "steps" = [
          {
            "argv" = [
              "@python@"
              "-c"
              "import os, subprocess\nbins = ['terrane', 'terraned', 'terrane-gc', 'terrane-compact', 'terrane-cached', 'terrane-seal', 'terrane-fuse', 'terrane-job']\nfor name in bins:\n    path = os.path.join('@out@', 'bin', name)\n    assert os.path.isfile(path) and os.access(path, os.X_OK), path\nhelp_bins = ['terrane-job', 'terraned', 'terrane-gc', 'terrane-compact', 'terrane-cached', 'terrane-seal', 'terrane-fuse']\nfor name in help_bins:\n    res = subprocess.run([os.path.join('@out@', 'bin', name), '--help'], capture_output=True, text=True)\n    assert res.returncode == 0 and 'Usage:' in res.stdout, (name, res.returncode, res.stdout, res.stderr)\nprint('terrane suite passed')\n"
            ];
            "exit_code" = 0;
            "stderr" = {
              "exact" = "";
            };
            "stdout" = {
              "exact" = "terrane suite passed\n";
            };
          }
        ];
      };
      "badInput" = {
        "artifacts" = [];
        "expected" = "The terrane CLI rejects an unknown command with usage exit code 2.";
        "files" = {};
        "input" = "An invalid terrane CLI invocation containing an unknown subcommand.";
        "operation" = "Invoke terrane with an unknown command.";
        "steps" = [
          {
            "argv" = [
              "@python@"
              "-c"
              "import subprocess, sys\nres = subprocess.run(['@out@/bin/terrane', 'not-a-command'], capture_output=True, text=True)\nassert res.returncode == 2, (res.returncode, res.stdout, res.stderr)\nsys.stderr.write('terrane rejected invalid command\\n')\nraise SystemExit(2)\n"
            ];
            "exit_code" = 2;
            "observes_rejection" = true;
            "stderr" = {
              "exact" = "terrane rejected invalid command\n";
            };
            "stdout" = {
              "exact" = "";
            };
          }
        ];
      };
    };
    meta = {
      description = "Terrane content-addressed tree store CLI, gateway, collector, and host daemons";
      license = "Apache-2.0";
      mainProgram = "terrane";
    };
  }
