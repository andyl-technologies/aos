##! containerd — Container runtime
{
  mkDerivation,
  fetchurl,
  buildPackages,
  gnumake,
  runc,
  lib,
  service-management,
  aos-filesystem-provider,
  kmod,
}: let
  version = "2.3.5";
  mkGoEnv = import ../build-support/_go-env.nix;
  mkMakePackage = import ../build-support/_make-package.nix {
    inherit lib mkDerivation gnumake;
  };
  payload = mkMakePackage {
    pname = "containerd-payload";
    inherit version;
    src = fetchurl {
      urls = [
        "https://github.com/containerd/containerd/archive/v${version}/containerd-${version}.tar.gz"
      ];
      hash = "sha256-qZpNypgGEGT/TLNdJ9HsI0VxfpEIyCIyn87JHccr/5Y=";
    };
    extraBuildDeps = [buildPackages.go];
    runtimeDeps = [runc];
    disallowedReferences = [buildPackages.go];
    sourceRoot = "containerd-${version}";
    preBuild = mkGoEnv {
      cgoEnabled = false;
      goFlags = "-trimpath";
      gopathImportPath = "github.com/containerd/containerd";
    };
    buildFlags = [
      ''SHELL="$CONFIG_SHELL"''
      "VERSION=v${version}"
      "REVISION=v${version}"
      "STATIC=1"
      ''GO_BUILD_FLAGS="-trimpath"''
    ];
    buildTargets = ["binaries"];
    installPhase = ''
      mkdir -p $out/bin
      install -m 755 bin/* $out/bin/
    '';
  };
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "containerd";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The packaged containerd daemon's release identity.";
        operation = "Request its version without starting the daemon.";
        expected = "Containerd returns success and reports its packaged version.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/bin/containerd\", \"--version\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"containerd\" in (result.stdout + result.stderr).lower(), (result.returncode, result.stdout, result.stderr)\nprint(\"containerd operation passed\")\n";
        stdout = "containerd operation passed\n";
      };
      badInput = {
        input = "A containerd invocation containing an unknown global option.";
        operation = "Parse the invalid option before daemon initialization.";
        expected = "Containerd rejects the unsupported option.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/containerd\", \"--aos-invalid-option\"], capture_output=True, text=True)\nassert result.returncode != 0, (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"containerd rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "containerd rejected invalid input\n";
      };
    };

    inherit version;

    src = null;
    runtimeDeps = [payload runc];
    propagatedDeps = [];

    module = ./_containerd-config;
    moduleDeps = [service-management aos-filesystem-provider kmod];

    passthru.evidenceSources = [
      ./containerd.nix
      payload.src
    ];

    phases = [
      {
        name = "install";
        script = ''
          mkdir -p $out/bin
          for program in ${payload}/bin/*; do
            ln -s "$program" "$out/bin/$(basename "$program")"
          done
          # containerd resolves its default OCI runtime by executable name.
          # Retain that declared runtime inside the standalone package closure.
          ln -s ${runc}/sbin/runc $out/bin/runc
        '';
      }
    ];

    checks = {
      testing,
      self,
      pkgs,
      mkSystem,
    }: {
      version = testing.mkToolCheck {
        pname = "tool-containerd";
        tool = self;
        command = "containerd --version";
      };
      config-module-contract = import ./_containerd-tests/contract.nix {
        inherit pkgs lib self mkSystem;
      };
      runtime-contract = import ./_containerd-tests/lifecycle.nix {
        inherit testing self;
        inherit (pkgs) coreutils grep iproute2;
      };
    };

    meta = {
      description = "containerd — industry-standard container runtime";
      homepage = "https://containerd.io";
      license = "Apache-2.0";
    };
  }
