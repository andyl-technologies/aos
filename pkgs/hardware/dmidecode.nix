##! dmidecode — SMBIOS and DMI hardware information decoder
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
}: let
  version = "3.7";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "dmidecode";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The packaged SMBIOS decoder executable.";
        operation = "Request its format-aware decoder version.";
        expected = "Dmidecode reports version 3.7 without accessing host firmware tables.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/sbin/dmidecode\", \"--version\"], capture_output=True, text=True)\nassert result.returncode == 0 and result.stdout == \"3.7\\n\"\nprint(\"dmidecode operation passed\")\n";
        stdout = "dmidecode operation passed\n";
      };
      badInput = {
        input = "A file that is not a valid dmidecode binary dump.";
        operation = "Decode the malformed dump through the from-dump path.";
        expected = "Dmidecode rejects the truncated binary input.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/sbin/dmidecode\", \"--from-dump\", \"invalid.dump\"], capture_output=True)\nif result.returncode == 0:\n    raise SystemExit(2)\nsys.stderr.write(\"dmidecode rejected invalid input\\n\")\nraise SystemExit(7)\n";
        files = {
          "invalid.dump" = "not an SMBIOS dump\n";
        };
        stderr = "dmidecode rejected invalid input\n";
      };
    };

    inherit version;
    src = fetchurl {
      urls = ["https://download.savannah.gnu.org/releases/dmidecode/dmidecode-${version}.tar.xz"];
      hash = "sha256-LDrtEshaHmqUENQG1eQXxFVGbcG8fIkni7Ms98rZHoo=";
    };
    buildDeps = [gnumake];
    runtimeDeps = [];
    propagatedDeps = [];
    phases = [
      {
        name = "unpack";
        script = ''
          tar xf "$src"
          cd dmidecode-${version}
        '';
      }
      {
        name = "build";
        script = ''make -j"$NIX_BUILD_CORES" CC="$CC"'';
      }
      {
        name = "install";
        script = ''
          make install prefix="$out"
          "$out/sbin/dmidecode" --version | grep -qx '${version}'
        '';
      }
    ];
    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-dmidecode";
        tool = self;
        command = "dmidecode --version | grep -qx '${version}'";
      };
    };
    meta = {
      description = "Reports system hardware information from SMBIOS and DMI tables";
      homepage = "https://www.nongnu.org/dmidecode/";
      license = "GPL-2.0-or-later";
      mainProgram = "dmidecode";
    };
  }
