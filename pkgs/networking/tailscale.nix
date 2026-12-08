##! tailscale — Mesh VPN client and coordination daemon
{
  lib,
  mkGoPackage,
  aos-runtime-checks,
  fetchurl,
  fetchGoModules,
  buildPackages,
  getent,
  iproute2,
  iptables,
  procps-ng,
  service-management,
}: let
  # Newer releases require a Go patch release newer than the self-hosted AOS
  # compiler. Keep the newest release whose declared toolchain floor is met.
  version = "1.102.3";
  src = fetchurl {
    urls = ["https://github.com/tailscale/tailscale/archive/refs/tags/v${version}.tar.gz"];
    hash = "sha256-DpTZYcMc59M+i3zkrG/b7IPuVlh4Tu1p63/OMAcp1xc=";
  };
  goModules = fetchGoModules {
    inherit src;
    hash = "sha256-tZaxUYDEj3xJ2jxhQTv970MhwK+3cM7nQZunae2nW2s=";
  };
in
  mkGoPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "tailscale";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The installed Tailscale client build metadata.";
        operation = "Read the client, long, and Go version tuple without contacting tailscaled.";
        expected = "The client reports a nonempty semantic release version and its Go toolchain.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/bin/tailscale\", \"version\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"long version:\" in result.stdout and \"go version:\" in result.stdout\nprint(\"tailscale operation passed\")\n";
        stdout = "tailscale operation passed\n";
      };
      badInput = {
        input = "A status request with an invalid boolean value for JSON output.";
        operation = "Parse the status flags before connecting to the daemon socket.";
        expected = "The Tailscale client rejects the malformed boolean value.";
        script = "import sys\nimport subprocess\nresult = subprocess.run([\"@out@/bin/tailscale\", \"--socket\", \"missing.sock\", \"status\", \"--json=qualification-invalid\"], capture_output=True, text=True)\nassert result.returncode != 0 and \"invalid boolean value\" in result.stderr\n\nsys.stderr.write(\"tailscale rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "tailscale rejected invalid input\n";
      };
    };

    inherit src;
    # A major-only range also admits odd-minor unstable releases.
    # https://tailscale.com/docs/reference/tailscale-client-versions
    version = "=${version}";

    module = ./_tailscale;
    moduleDeps = [aos-runtime-checks service-management];

    runtimeDeps = [getent iproute2 iptables procps-ng];
    propagatedDeps = [];
    disallowedReferences = [buildPackages.go goModules];

    inherit goModules;
    ldflags = "-s -w -X tailscale.com/version.longStamp=${version} -X tailscale.com/version.shortStamp=${version}";
    doCheck = false;
    goTargets = [
      {
        outputName = "tailscaled";
        subPackage = "./cmd/tailscaled";
        tags = ["ts_include_cli"];
      }
      {
        outputName = "derper";
        subPackage = "./cmd/derper";
      }
      {
        outputName = "derpprobe";
        subPackage = "./cmd/derpprobe";
      }
      {
        outputName = "get-authkey";
        subPackage = "./cmd/get-authkey";
      }
    ];
    postInstall = ''
      ln -s tailscaled "$out/bin/tailscale"
    '';

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-tailscale";
        tool = self;
        command = "tailscale version && tailscaled --version && derper --help >/dev/null";
      };
    };

    meta = {
      description = "Mesh VPN client, daemon, and DERP relay";
      homepage = "https://tailscale.com/";
      license = "BSD-3-Clause";
      mainProgram = "tailscale";
    };
  }
