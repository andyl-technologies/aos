##! ethtool — Utility for querying/controlling network device driver and hardware
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  pkg-config,
  libmnl,
}: let
  version = "7.1";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "ethtool";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The packaged network-device inspection executable.";
        operation = "Request the tool's version without changing a device.";
        expected = "Ethtool identifies itself and returns success.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/sbin/ethtool\", \"--version\"], capture_output=True, text=True)\nassert result.returncode == 0 and result.stdout.startswith(\"ethtool version \")\nprint(\"ethtool data passed\")\n";
        stdout = "ethtool data passed\n";
      };
      badInput = {
        input = "A command-line option that ethtool does not define.";
        operation = "Invoke ethtool with the unknown option.";
        expected = "Ethtool rejects the unrecognized option.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/sbin/ethtool\", \"--aos-invalid-option\"], capture_output=True)\nif result.returncode == 0:\n    raise SystemExit(2)\nsys.stderr.write(\"ethtool rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "ethtool rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        "https://mirrors.kernel.org/pub/software/network/ethtool/ethtool-${version}.tar.xz"
      ];
      hash = "sha256-TXjCbtwCVbyS9LmVtf1mEI11/5Zu1GlPYCWm03C8JJY=";
    };

    buildDeps = [pkg-config];
    runtimeDeps = [libmnl];
    propagatedDeps = [];

    dontDisableStatic = true;
    configureFlags = ["--sbindir=$out/sbin"];

    meta = {
      description = "ethtool — utility for controlling network drivers and hardware";
      homepage = "https://mirrors.edge.kernel.org/pub/software/network/ethtool/";
      license = "GPL-2.0-only";
    };

    checks = {
      testing,
      self,
      pkgs,
    }: {
      version = testing.mkToolCheck {
        pname = "tool-ethtool";
        tool = self;
        command = "ethtool --version";
      };
    };
  }
