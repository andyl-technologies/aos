##! aos-ability-boundary-observer - native fleet execution-boundary fixture
{
  service-management,
  aos-filesystem-provider,
  lib,
  mkDerivation,
  writeTextFile,
  python3,
}: let
  settings = import ./_aos-ability-boundary-observer/settings.nix;
  controller = writeTextFile {
    name = "aos-ability-boundary-controller";
    destination = "/bin/aos-ability-boundary-controller";
    executable = true;
    text = ''
      #!${python3}/bin/python3
      import os
      import sys

      arguments = sys.argv[1:]
      if not arguments or arguments[0] != "--state-root":
          arguments = ["--state-root", ${builtins.toJSON settings.stateRoot}, *arguments]

      os.execv(
          ${builtins.toJSON "${python3}/bin/python3"},
          [
              ${builtins.toJSON "${python3}/bin/python3"},
              ${builtins.toJSON "${./_aos-ability-boundary-observer.py}"},
              *arguments,
          ],
      )
    '';
  };
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxBuildInput;
    pname = "aos-ability-boundary-observer";
    version = "0.1.0";
    src = null;

    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "The package-owned controller executable.";
        operation = "Invoke its version command.";
        expected = "The installed boundary controller reports its package protocol version.";
        argv = ["@out@/bin/aos-ability-boundary-controller" "--version"];
        stdout = "aos-ability-boundary-observer 1\n";
        stderr = "";
      };
      badInput = {
        input = "A relative fixture state path.";
        operation = "Attempt to start the controller with that path.";
        expected = "The controller rejects a non-absolute state root before performing work.";
        argv = ["@out@/bin/aos-ability-boundary-controller" "serve" "--socket" "relative"];
        exitCode = 2;
        stdout = "";
        stderr = "aos-ability-boundary-observer rejected invalid input: socket path must be absolute and normalized\n";
      };
    };

    runtimeDeps = [controller python3];

    phases = [
      {
        name = "check";
        script = ''
          ${python3}/bin/python3 \
            ${./_aos-ability-boundary-observer-tests.py} \
            ${./_aos-ability-boundary-observer.py}
        '';
      }
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin"
          ln -s ${controller}/bin/aos-ability-boundary-controller \
            "$out/bin/aos-ability-boundary-controller"
        '';
      }
      {
        # Source-level protocol tests do not exercise the retained launcher.
        name = "check-installed";
        script = ''
          "$out/bin/aos-ability-boundary-controller" --version
        '';
      }
    ];

    moduleDeps = [service-management aos-filesystem-provider];
    module = ./_aos-ability-boundary-observer;

    meta = {
      description = "Fleet fixture for observing native ability execution boundaries";
      license = "Apache-2.0";
      mainProgram = "aos-ability-boundary-controller";
    };
  }
