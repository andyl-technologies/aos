##! efibootmgr — EFI boot entry manager
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  pkg-config,
  efivar,
  popt,
}: let
  version = "18";
  mkMakePackage = import ../build-support/_make-package.nix {
    inherit lib mkDerivation gnumake;
  };
in
  mkMakePackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "efibootmgr";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The packaged EFI boot-entry manager executable.";
        operation = "Request the tool's version without accessing EFI variables.";
        expected = "Efibootmgr identifies version 18 and returns success.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/sbin/efibootmgr\", \"--version\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"18\" in result.stdout\nprint(\"efibootmgr data passed\")\n";
        stdout = "efibootmgr data passed\n";
      };
      badInput = {
        input = "A boot-entry number containing non-hexadecimal characters.";
        operation = "Parse the invalid boot-number argument.";
        expected = "Efibootmgr rejects the malformed identifier before accessing firmware state.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/sbin/efibootmgr\", \"--bootnum\", \"not-hex\"], capture_output=True)\nif result.returncode == 0:\n    raise SystemExit(2)\nsys.stderr.write(\"efibootmgr rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "efibootmgr rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = ["https://github.com/rhboot/efibootmgr/archive/refs/tags/${version}.tar.gz"];
      hash = "sha256-RChn0S+FJQNKQE/IrzA226jh/JcJmK8khsO5QN+tCHQ=";
    };

    extraBuildDeps = [pkg-config];
    runtimeDeps = [efivar popt];
    propagatedDeps = [];

    makeFlags = [
      "EFIDIR=aos"
      "PKG_CONFIG=pkg-config"
    ];
    installFlags = [
      "DESTDIR="
      ''prefix="$out"''
    ];

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-efibootmgr";
        tool = self;
        command = "efibootmgr --version";
      };
    };

    meta = {
      description = "Userspace manager for UEFI boot entries";
      homepage = "https://github.com/rhboot/efibootmgr";
      license = "GPL-2.0-only";
      mainProgram = "efibootmgr";
    };
  }
