##! bash-completion — Programmable completion functions for Bash
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  autoconf,
  automake,
}: let
  version = "2.18.0";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "bash-completion";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The installed programmable-completion engine.";
        operation = "Load it in a clean Bash process and resolve its core completion helpers.";
        expected = "Bash loads the engine and exposes its command and word completion functions.";
        script = "import subprocess\nscript = 'source \"@out@/share/bash-completion/bash_completion\"; declare -F _init_completion >/dev/null; declare -F _command >/dev/null'\nresult = subprocess.run([\"@bash@\", \"--noprofile\", \"--norc\", \"-c\", script], capture_output=True)\nassert result.returncode == 0, result.stderr\nprint(\"bash-completion data passed\")\n";
        stdout = "bash-completion data passed\n";
      };
      badInput = {
        input = "A request for a completion helper that the installed engine does not define.";
        operation = "Load the engine and resolve the absent helper name.";
        expected = "Bash reports that the requested completion function is unavailable.";
        script = "import subprocess, sys\nscript = 'source \"@out@/share/bash-completion/bash_completion\"; declare -F _aos_nonexistent_completion'\nresult = subprocess.run([\"@bash@\", \"--noprofile\", \"--norc\", \"-c\", script], capture_output=True)\nif result.returncode == 0:\n    raise SystemExit(2)\nsys.stderr.write(\"bash-completion rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "bash-completion rejected invalid input\n";
      };
    };

    # Keep the exact release until a broader upstream compatibility policy is verified.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://github.com/scop/bash-completion/releases/download/${version}/bash-completion-${version}.tar.xz"
      ];
      hash = "sha256-iLz4UST3f3Ty8vi80WrEOC2AeoJ+3nQqZJQMcRauoz8=";
    };

    buildDeps = [autoconf automake];
    runtimeDeps = [];
    propagatedDeps = [];

    dontDisableStatic = true;
    configureFlags = ["--without-cowsay" "--without-gnuplot"];

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-bash-completion";
        tool = self;
        command = "test -r ${self}/share/bash-completion/bash_completion";
      };
    };

    meta = {
      description = "Programmable completion functions for Bash";
      homepage = "https://github.com/scop/bash-completion";
      license = "GPL-2.0-or-later";
    };
  }
