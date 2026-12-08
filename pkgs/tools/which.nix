##! which — show the full path of shell commands
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  stdenv,
}: let
  version = "2.25";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "which";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "The absolute path of the packaged which executable.";
        operation = "Resolve the already-absolute executable name.";
        expected = "Which returns the same executable path exactly.";
        argv = ["@out@/bin/which" "@out@/bin/which"];
        stderr = "";
      };
      badInput = {
        input = "A command name absent from the qualification profile.";
        operation = "Search for the nonexistent command.";
        expected = "Which reports the failed lookup with status 1.";
        argv = ["@out@/bin/which" "qualification-command-does-not-exist"];
        stdout = "";
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        "https://gnu.mirror.constant.com/which/which-${version}.tar.gz"
        "https://mirrors.kernel.org/gnu/which/which-${version}.tar.gz"
      ];
      hash = "sha256-HLg+T3AuYLghGrXsTCr7qxsd7IAglFan0vr3WE7SJeo=";
    };

    runtimeDeps = [];
    propagatedDeps = [];

    dontDisableStatic = true;
    postUnpack = lib.optionalString stdenv.hostPlatform.isDarwin ''
      # Darwin unistd.h declares getopt with its full prototype;
      # the bundled empty-parameter declaration conflicts in C23.
      sed -i '/^extern int getopt();$/i #ifndef __APPLE__' getopt.h
      sed -i '/^extern int getopt();$/a #endif' getopt.h
      grep -Fq '#ifndef __APPLE__' getopt.h
    '';

    checks = {
      testing,
      self,
      pkgs,
    }: {
      lookup = testing.mkVMTest {
        name = "tool-which-lookup";
        rootfsDeps = [
          self
          pkgs.coreutils
        ];
        testScript = ''
          RESULT=$(which bash)
          test -n "$RESULT"
          test -x "$RESULT"
          echo "==> which lookup: bash found at $RESULT"
        '';
      };
    };

    meta = {
      description = "which — show the full path of shell commands";
      homepage = "https://www.gnu.org/software/which/";
      license = "GPL-3.0-or-later";
    };
  }
