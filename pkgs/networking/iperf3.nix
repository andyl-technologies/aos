##! iperf3 — Network throughput measurement tool
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  openssl,
  lksctp-tools,
}: let
  version = "3.21";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "iperf3";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The packaged iperf3 option inventory.";
        operation = "Request help without opening a network connection.";
        expected = "Iperf3 documents its client, server, port, and duration options.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/bin/iperf3\"] + [\"--help\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"--client\" in result.stdout and \"--server\" in result.stdout and \"--time\" in result.stdout, (result.returncode, result.stdout, result.stderr)\nprint(\"iperf3 primary passed\")\n";
        stdout = "iperf3 primary passed\n";
      };
      badInput = {
        input = "An iperf3 invocation containing an unsupported option.";
        operation = "Parse the invalid option without opening a network connection.";
        expected = "Iperf3 rejects the unsupported option.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/iperf3\"] + [\"--aos-invalid-option\"], capture_output=True, text=True)\nassert result.returncode != 0 and \"unrecognized option\" in result.stderr.lower(), (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"iperf3 rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "iperf3 rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = ["https://downloads.es.net/pub/iperf/iperf-${version}.tar.gz"];
      hash = "sha256-ZW5EBevWIBId587KPq9DqI956huFfQQaagsTFIAazdg=";
    };

    runtimeDeps = [openssl lksctp-tools];
    propagatedDeps = [];

    dontDisableStatic = true;
    configureFlags = ["--with-openssl=${openssl}"];

    postInstall = ''ln -s iperf3 "$out/bin/iperf"'';

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-iperf3";
        tool = self;
        command = "iperf3 --version";
      };
    };

    meta = {
      description = "Measures TCP, UDP, and SCTP network throughput";
      homepage = "https://software.es.net/iperf/";
      license = "BSD-3-Clause";
      mainProgram = "iperf3";
    };
  }
