##! crictl — CLI for CRI-compatible container runtimes
{
  lib,
  mkGoPackage,
  fetchurl,
}: let
  version = "1.35.0";
in
  mkGoPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "crictl";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "A local crictl configuration naming a Unix CRI endpoint.";
        operation = "Load and print the configuration without contacting the endpoint.";
        expected = "Crictl accepts the schema and reports the configured runtime endpoint.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/bin/crictl\", \"--config\", \"crictl.yaml\", \"config\"], capture_output=True, text=True)\nassert result.returncode == 0, result.stderr\nassert \"runtime-endpoint: unix:///run/containerd/containerd.sock\" in result.stdout\nprint(\"crictl operation passed\")\n";
        files = {
          "crictl.yaml" = "runtime-endpoint: unix:///run/containerd/containerd.sock\nimage-endpoint: unix:///run/containerd/containerd.sock\ntimeout: 10\ndebug: false\npull-image-on-create: false\ndisable-pull-on-run: false\n";
        };
        stdout = "crictl operation passed\n";
      };
      badInput = {
        input = "A crictl configuration containing an unterminated sequence.";
        operation = "Load the malformed configuration.";
        expected = "Crictl rejects the malformed YAML before contacting a runtime.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/crictl\", \"--config\", \"crictl.yaml\", \"config\"], capture_output=True)\nif result.returncode == 0:\n    raise SystemExit(2)\nsys.stderr.write(\"crictl rejected invalid input\\n\")\nraise SystemExit(7)\n";
        files = {
          "crictl.yaml" = "runtime-endpoint: [unterminated\n";
        };
        stderr = "crictl rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://github.com/kubernetes-sigs/cri-tools/archive/v${version}/cri-tools-${version}.tar.gz"
      ];
      hash = "sha256-DtqivUptRPwEBuG09FQh4Xsv99SbLXbleroV7vJVgL0=";
    };

    goPackage = "./cmd/crictl";
    goOutput = "crictl";
    ldflags = "-s -w -X github.com/kubernetes-sigs/cri-tools/pkg/version.Version=v${version}";
    doCheck = false;

    checks = {
      testing,
      self,
      pkgs,
    }: {
      version = testing.mkToolCheck {
        pname = "tool-crictl";
        tool = self;
        command = "crictl --version";
      };
    };

    meta = {
      description = "crictl — CLI for CRI-compatible container runtimes";
      homepage = "https://github.com/kubernetes-sigs/cri-tools";
      license = "Apache-2.0";
    };
  }
