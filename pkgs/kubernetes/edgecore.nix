##! EdgeCore — KubeEdge edge-side agent
{
  lib,
  mkGoPackage,
  kubeedgeSource,
  service-management,
  kmod,
  aos-kernel-tunable-provider,
}: let
  inherit (kubeedgeSource) version src;
in
  mkGoPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "edgecore";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The packaged edgecore command-line interface.";
        operation = "Request its offline help text.";
        expected = "The command returns success and documents its invocation contract.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/bin/edgecore\", \"--help\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"usage\" in (result.stdout + result.stderr).lower(), (result.returncode, result.stdout, result.stderr)\nprint(\"edgecore operation passed\")\n";
        stdout = "edgecore operation passed\n";
      };
      badInput = {
        input = "A edgecore invocation containing an unsupported option.";
        operation = "Parse the invalid option without starting the service.";
        expected = "The command rejects the unsupported option before runtime initialization.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/edgecore\", \"--aos-invalid-option\"], capture_output=True, text=True)\nassert result.returncode != 0, (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"edgecore rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "edgecore rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";
    inherit src;

    runtimeDeps = [];

    module = ./_edgecore-config;
    moduleDeps = [service-management kmod aos-kernel-tunable-provider];

    goPackage = "./edge/cmd/edgecore";
    # KubeEdge uses a Go workspace (go.work) but the vendor dir was
    # created from go.mod replace directives. Disable workspace mode
    # so -mod=vendor uses go.mod consistently with vendor/modules.txt.
    goEnv = {
      GOWORK = "off";
    };
    ldflags = "-s -w -X github.com/kubeedge/kubeedge/pkg/version.Version=v${version}";
    doCheck = false;

    checks = {
      testing,
      self,
      ...
    }: {
      version = testing.mkToolCheck {
        pname = "tool-edgecore";
        tool = self;
        command = "edgecore --help";
      };
    };

    meta = {
      description = "EdgeCore — KubeEdge edge-side agent";
      homepage = "https://kubeedge.io";
      license = "Apache-2.0";
    };
  }
