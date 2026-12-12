##! lvm2 — Logical Volume Manager 2 tools
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  pkg-config,
  libaio,
  util-linux,
  device-mapper,
}: let
  version = "2.03.42";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "lvm2";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The LVM command inventory.";
        operation = "Request help without scanning or changing block devices.";
        expected = "LVM lists its configuration, physical-volume, volume-group, and logical-volume commands.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/sbin/lvm\"] + [\"help\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"available lvm commands\" in result.stderr.lower() and \"pvcreate\" in result.stderr and \"lvcreate\" in result.stderr, (result.returncode, result.stdout, result.stderr)\nprint(\"lvm2 primary passed\")\n";
        stdout = "lvm2 primary passed\n";
      };
      badInput = {
        input = "An LVM invocation naming a command that does not exist.";
        operation = "Resolve the unsupported command without scanning block devices.";
        expected = "LVM rejects the unknown command.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/sbin/lvm\"] + [\"aos-invalid-command\"], capture_output=True, text=True)\nassert result.returncode != 0 and \"no such command\" in result.stderr.lower(), (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"lvm2 rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "lvm2 rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        "https://sourceware.org/ftp/lvm2/LVM2.${version}.tgz"
        "https://mirrors.kernel.org/sourceware/lvm2/LVM2.${version}.tgz"
      ];
      hash = "sha256-NScD71ty67ItTyUChKKbif5k1ASca/ZMaT+a9IbICB4=";
    };

    buildDeps = [pkg-config];
    runtimeDeps = [
      libaio
      util-linux
      device-mapper
    ];
    propagatedDeps = [
      device-mapper
    ];

    dontDisableStatic = true;
    configureFlags = [
      "--prefix=/"
      "--enable-pkgconfig"
      "--enable-cmdlib"
      "--enable-dmeventd=none"
      "--with-thin=none"
      "--with-cache=none"
      "--disable-selinux"
      "--disable-readline"
      "--disable-editline"
    ];
    installFlags = [''DESTDIR="$out"''];

    meta = {
      description = "Logical Volume Manager 2 tools";
      homepage = "https://sourceware.org/lvm2/";
      license = "GPL-2.0-only";
    };
  }
