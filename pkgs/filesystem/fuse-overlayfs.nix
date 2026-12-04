##! fuse-overlayfs — Overlay filesystem implementation for FUSE
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  autoconf,
  automake,
  libtool,
  pkg-config,
  fuse3,
}: let
  version = "1.17";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "fuse-overlayfs";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The packaged fuse-overlayfs implementation's release identity.";
        operation = "Request its version without mounting a filesystem.";
        expected = "Fuse-overlayfs returns success and reports its version.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/bin/fuse-overlayfs\", \"--version\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"fuse-overlayfs\" in (result.stdout + result.stderr).lower(), (result.returncode, result.stdout, result.stderr)\nprint(\"fuse-overlayfs operation passed\")\n";
        stdout = "fuse-overlayfs operation passed\n";
      };
      badInput = {
        input = "A fuse-overlayfs invocation containing an unknown option.";
        operation = "Parse the invalid option without mounting a filesystem.";
        expected = "Fuse-overlayfs rejects the unsupported option.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/fuse-overlayfs\", \"--aos-invalid-option\"], capture_output=True, text=True)\nassert result.returncode != 0, (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"fuse-overlayfs rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "fuse-overlayfs rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = ["https://github.com/containers/fuse-overlayfs/archive/refs/tags/v${version}.tar.gz"];
      hash = "sha256-zv/+z7sAGyeE8ZrzRPJ+rgezGk+qONNFtzivlrK+xZ4=";
    };

    buildDeps = [gnumake autoconf automake libtool pkg-config];
    runtimeDeps = [fuse3];
    propagatedDeps = [];

    preConfigure = ''
      export ACLOCAL_PATH="${pkg-config}/share/aclocal"
      autoreconf -fiv
    '';

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-fuse-overlayfs";
        tool = self;
        command = "fuse-overlayfs --version";
      };
    };

    meta = {
      description = "Overlay filesystem implementation for unprivileged containers";
      homepage = "https://github.com/containers/fuse-overlayfs";
      license = "GPL-3.0-only";
      mainProgram = "fuse-overlayfs";
    };
  }
