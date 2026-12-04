##! docker-compose — Multi-container application CLI plugin
{
  lib,
  mkGoPackage,
  fetchGoModules,
  fetchurl,
}: let
  # Compose 5.4 requires a Go patch release newer than the self-hosted AOS
  # toolchain; 5.3.1 retains the complete feature set on Go 1.26.0.
  version = "5.5.1";
  src = fetchurl {
    urls = ["https://github.com/docker/compose/archive/refs/tags/v${version}.tar.gz"];
    hash = "sha256-MRB3ZiaY/Y40dpqJT51SQL77FzCZDvqO1Y4PqHJdLYQ=";
  };
  goModules = fetchGoModules {
    inherit src;
    hash = "sha256-lC1UiV0bO8YxxP3w2hKAdk1HwvlQvgqNwucQjkNf9yI=";
  };
in
  mkGoPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "docker-compose";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "A Compose file defining one service from a fixed image.";
        operation = "Normalize the Compose model as JSON without contacting a daemon.";
        expected = "Compose emits a model containing the declared service image and command.";
        script = "import json, subprocess\nresult = subprocess.run([\"@out@/bin/docker-compose\", \"-f\", \"compose.yaml\", \"config\", \"--format\", \"json\"], capture_output=True, text=True)\nassert result.returncode == 0\nmodel = json.loads(result.stdout)\nworker = model[\"services\"][\"worker\"]\nassert worker[\"image\"] == \"example.test/worker:1\"\nassert worker[\"command\"] == [\"printf\", \"qualified\"]\nprint(\"docker-compose operation passed\")\n";
        files = {
          "compose.yaml" = "services:\n  worker:\n    image: example.test/worker:1\n    command: [\"printf\", \"qualified\"]\n";
        };
        stdout = "docker-compose operation passed\n";
      };
      badInput = {
        input = "A Compose file whose services member is a scalar.";
        operation = "Ask Compose to normalize the malformed model.";
        expected = "Compose rejects the invalid services shape without contacting a daemon.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/docker-compose\", \"-f\", \"compose.yaml\", \"config\"], capture_output=True)\nif result.returncode == 0:\n    raise SystemExit(2)\nsys.stderr.write(\"docker-compose rejected invalid input\\n\")\nraise SystemExit(7)\n";
        files = {
          "compose.yaml" = "services: invalid\n";
        };
        stderr = "docker-compose rejected invalid input\n";
      };
    };

    inherit src goModules;
    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";
    goPackage = "./cmd";
    goOutput = "docker-compose";
    ldflags = "-s -w -X github.com/docker/compose/v5/internal.Version=${version}";
    doCheck = false;

    postInstall = ''
      mkdir -p "$out/libexec/docker/cli-plugins"
      ln -s "$out/bin/docker-compose" "$out/libexec/docker/cli-plugins/docker-compose"
    '';

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-docker-compose";
        tool = self;
        command = "docker-compose version";
      };
    };

    meta = {
      description = "Defines and runs multi-container Docker applications";
      homepage = "https://github.com/docker/compose";
      license = "Apache-2.0";
      mainProgram = "docker-compose";
    };
  }
