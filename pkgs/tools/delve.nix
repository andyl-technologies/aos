##! delve — Debugger for the Go programming language
{
  lib,
  mkGoPackage,
  fetchGoModules,
  fetchurl,
}: let
  version = "1.27.1";
  src = fetchurl {
    urls = ["https://github.com/go-delve/delve/archive/refs/tags/v${version}.tar.gz"];
    hash = "sha256-3Knsbyw5KgBEmtdIs6Ip6Suk76Z/TnWC8sxFl0Qpko8=";
  };
  goModules = fetchGoModules {
    inherit src;
    hash = "sha256-0duSFR3yiYQzjQc4UzZHPpELaIEf/hE4t/9rPb0TBXo=";
  };
in
  mkGoPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "delve";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The packaged Delve debugger's release identity.";
        operation = "Request its version without attaching to a process.";
        expected = "Delve returns success and identifies its debugger version.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/bin/dlv\", \"version\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"Delve Debugger\" in (result.stdout + result.stderr), (result.returncode, result.stdout, result.stderr)\nprint(\"delve operation passed\")\n";
        stdout = "delve operation passed\n";
      };
      badInput = {
        input = "A Delve invocation naming an unknown command.";
        operation = "Parse the unsupported command without attaching to a process.";
        expected = "Delve rejects the unsupported command.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/dlv\", \"aos-invalid-command\"], capture_output=True, text=True)\nassert result.returncode != 0, (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"delve rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "delve rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";
    inherit src goModules;
    goPackage = "./cmd/dlv";
    goOutput = "dlv";
    cgoEnabled = true;
    doCheck = false;
    hardeningDisable = ["fortify"];
    postInstall = ''ln -s dlv "$out/bin/dlv-dap"'';
    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-delve";
        tool = self;
        command = "dlv version";
      };
    };
    meta = {
      description = "Debugger for the Go programming language";
      homepage = "https://github.com/go-delve/delve";
      license = "MIT";
      mainProgram = "dlv";
    };
  }
