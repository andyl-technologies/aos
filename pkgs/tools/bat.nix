##! bat — cat clone with syntax highlighting
{
  lib,
  mkCargoPackage,
  fetchCargoDeps,
  fetchurl,
  zlib,
  less,
}: let
  version = "0.26.1";
  src = fetchurl {
    urls = ["https://github.com/sharkdp/bat/archive/refs/tags/v${version}.tar.gz"];
    hash = "sha256-RHTeh+CElT7vwRIM+QWnn3K7v4UJHjDPN8khTq/Kqck=";
  };
  cargoDeps = fetchCargoDeps {
    inherit src;
    hash = "sha256-MaJTLx7QR/aMch+DP+eVrhplV3pKau2MKL77KBLNo5I=";
  };
in
  mkCargoPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "bat";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A two-line text file.";
        operation = "Render the file with decorations, paging, and color disabled.";
        expected = "Bat preserves the exact file bytes.";
        argv = [
          "@out@/bin/bat"
          "--plain"
          "--color=never"
          "--paging=never"
          "@work@/primary/sample.txt"
        ];
        files = {
          "sample.txt" = "alpha\nbeta\n";
        };
        stdout = "alpha\nbeta\n";
        stderr = "";
      };
      badInput = {
        input = "A path that does not exist.";
        operation = "Ask bat to render the missing file.";
        expected = "Bat rejects the missing input with status 1.";
        argv = [
          "@out@/bin/bat"
          "--plain"
          "--color=never"
          "--paging=never"
          "@work@/bad-input/missing.txt"
        ];
        stdout = "";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";
    inherit src cargoDeps;

    runtimeDeps = [zlib less];
    doCheck = false;

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-bat";
        tool = self;
        command = "bat --version";
      };
    };

    meta = {
      description = "Cat clone with syntax highlighting and Git integration";
      homepage = "https://github.com/sharkdp/bat";
      license = "Apache-2.0 OR MIT";
      mainProgram = "bat";
    };
  }
