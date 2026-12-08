##! aos-selinux-run - Enter a SELinux context before exec
{
  lib,
  mkDerivation,
}:
mkDerivation {
  platformSupport = lib.packagePlatform.presets.linuxPublic;
  pname = "aos-selinux-run";
  smokeTest = lib.qualification.pythonScriptProbe {
    primary = {
      input = "A request for the SELinux transition wrapper's command contract.";
      operation = "Invoke its help path without attempting a security transition.";
      expected = "The wrapper returns success and describes the required context and command boundary.";
      script = "import subprocess\nresult = subprocess.run([\"@out@/bin/aos-selinux-run\", \"--help\"], capture_output=True, text=True)\nassert result.returncode == 0\nassert result.stdout == \"usage: aos-selinux-run --context CONTEXT -- COMMAND [ARG...]\\n\"\nprint(\"aos-selinux-run operation passed\")\n";
      stdout = "aos-selinux-run operation passed\n";
    };
    badInput = {
      input = "A transition request with a context but no command after the separator.";
      operation = "Parse the incomplete transition request.";
      expected = "The wrapper rejects the request before touching the SELinux process attribute.";
      script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/aos-selinux-run\", \"--context\", \"aos_test_t\", \"--\"], capture_output=True, text=True)\nassert result.returncode == 2 and \"missing command after --\" in result.stderr\nsys.stderr.write(\"aos-selinux-run rejected invalid input\\n\")\nraise SystemExit(7)\n";
      stderr = "aos-selinux-run rejected invalid input\n";
    };
  };

  version = "0";
  src = null;

  buildDeps = [];
  runtimeDeps = [];
  propagatedDeps = [];

  phases = [
    {
      name = "build";
      script = ''
        mkdir -p $out/bin
        $CC -O2 -Wall -Wextra -Werror \
          -o $out/bin/aos-selinux-run ${./aos-selinux-run.c}
      '';
    }
  ];

  passthru.evidenceSources = [
    (builtins.path {
      path = ./aos-selinux-run.nix;
      name = "aos-selinux-run.nix";
    })
    (builtins.path {
      path = ./aos-selinux-run.c;
      name = "aos-selinux-run.c";
    })
  ];

  meta = {
    description = "Enter a SELinux context before exec";
    license = "MIT";
  };
}
