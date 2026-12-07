##! bottom — Graphical process and system monitor
{
  lib,
  mkCargoPackage,
  fetchCargoDeps,
  fetchurl,
}: let
  # Bottom 0.14 requires Rust 1.95 or newer.
  version = "0.14.9";
  src = fetchurl {
    urls = ["https://github.com/ClementTsang/bottom/archive/refs/tags/${version}.tar.gz"];
    hash = "sha256-HbuUDHY/tYO34cffoWW3PtmgunEucsyXMRxbHAmNW3I=";
  };
  cargoDeps = fetchCargoDeps {
    inherit src;
    hash = "sha256-98cmahv5kYjNHW8lEWDTtWzOPnnX4RTdq3ZQ9Xm4Zb0=";
  };
in
  mkCargoPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "bottom";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The packaged terminal monitor executable.";
        operation = "Request its version through the noninteractive command path.";
        expected = "Bottom identifies itself and returns success without opening the terminal UI.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/bin/btm\", \"--version\"], capture_output=True, text=True)\nassert result.returncode == 0 and result.stdout.startswith(\"bottom \")\nprint(\"bottom operation passed\")\n";
        stdout = "bottom operation passed\n";
      };
      badInput = {
        input = "A command-line option that bottom does not define.";
        operation = "Invoke bottom with the unknown option.";
        expected = "Bottom rejects the option before entering its terminal UI.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/btm\", \"--aos-invalid-option\"], capture_output=True)\nif result.returncode == 0:\n    raise SystemExit(2)\nsys.stderr.write(\"bottom rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "bottom rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";
    inherit src cargoDeps;
    doCheck = false;
    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-bottom";
        tool = self;
        command = "btm --version";
      };
    };
    meta = {
      description = "Graphical process and system monitor";
      homepage = "https://github.com/ClementTsang/bottom";
      license = "MIT";
      mainProgram = "btm";
    };
  }
