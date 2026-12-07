##! opkssh — OpenPubkey SSH authentication
##!
##! Enables SSH authentication using OpenID Connect (OIDC) identities.
##! Users authenticate via their identity provider (Google, Azure, GitLab)
##! and receive ephemeral SSH keys containing PK Tokens. The SSH daemon
##! verifies these tokens via an AuthorizedKeysCommand.
{
  lib,
  service-management,
  openssh,
  aos-filesystem-provider,
  mkGoPackage,
  fetchurl,
  fetchGoModules,
}: let
  version = "0.16.0";
in
  mkGoPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "opkssh";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The packaged opkssh command-line interface.";
        operation = "Request its offline help text.";
        expected = "The command returns success and documents its invocation contract.";
        script = "import subprocess\nresult = subprocess.run([\"@out@/bin/opkssh\", \"--help\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"usage\" in (result.stdout + result.stderr).lower(), (result.returncode, result.stdout, result.stderr)\nprint(\"opkssh operation passed\")\n";
        stdout = "opkssh operation passed\n";
      };
      badInput = {
        input = "A opkssh invocation containing an unsupported option.";
        operation = "Parse the invalid option without accessing a device or service.";
        expected = "The command rejects the unsupported option before performing external I/O.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/opkssh\", \"aos-invalid-command\"], capture_output=True, text=True)\nassert result.returncode != 0, (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"opkssh rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "opkssh rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://github.com/openpubkey/opkssh/archive/v${version}/opkssh-${version}.tar.gz"
      ];
      hash = "sha256-t8Mmsk1v6XBW1Fny1e9+r7JYkLcCeVN3RqNoRn/i3Ds=";
    };

    goModules = fetchGoModules {
      src = fetchurl {
        urls = [
          "https://github.com/openpubkey/opkssh/archive/v${version}/opkssh-${version}.tar.gz"
        ];
        hash = "sha256-t8Mmsk1v6XBW1Fny1e9+r7JYkLcCeVN3RqNoRn/i3Ds=";
      };
      hash = "sha256-p9FvUta7eqkc8y8zzhwnAVAKEbdX4aWE6L6f/F+hEKQ=";
    };

    goPackage = ".";
    goOutput = "opkssh";
    ldflags = "-s -w -X main.Version=${version}";
    doCheck = false;
    module = ./_opkssh;
    moduleDeps = [service-management openssh aos-filesystem-provider];

    checks = {
      testing,
      self,
      pkgs,
    }: {
      version = testing.mkToolCheck {
        pname = "tool-opkssh";
        tool = self;
        command = "opkssh --version";
      };
    };

    meta = {
      description = "opkssh — SSH authentication using OpenID Connect identities";
      homepage = "https://github.com/openpubkey/opkssh";
      license = "Apache-2.0";
    };
  }
