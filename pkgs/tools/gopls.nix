##! gopls — Official Go language server
{
  lib,
  mkGoPackage,
  fetchGoModules,
  fetchurl,
  buildPackages,
  bash,
  go,
  stdenv,
}: let
  version = "0.23.0";
  src = fetchurl {
    urls = ["https://github.com/golang/tools/archive/refs/tags/gopls/v${version}.tar.gz"];
    hash = "sha256-G6QYdbkY23PGpAmtj1Urhfct/upD/7VBt5gyL/a0FSs=";
  };
  goModules = fetchGoModules {
    inherit src;
    sourceRoot = "tools-gopls-v${version}/gopls";
    hash = "sha256-jQtTmUSar1QgMxgrnfslfTFX37ypK36p27mzJdDHWHM=";
  };
in
  mkGoPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "gopls";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A self-contained Go module with a type-correct source file.";
        operation = "Analyze the source with gopls check.";
        expected = "Gopls accepts the module without diagnostics.";
        argv = ["@out@/bin/gopls" "check" "main.go"];
        files = {
          "go.mod" = "module example.test/qualification\n\ngo 1.22\n";
          "main.go" = "package main\n\nimport \"fmt\"\n\nfunc main() {\n    values := []int{19, 23}\n    fmt.Println(values[0] + values[1])\n}\n";
        };
        stdout = "";
        stderr = "";
        timeoutSeconds = 120;
      };
      badInput = {
        input = "A Go source file with an incomplete short variable declaration.";
        operation = "Analyze the malformed source with gopls check.";
        expected = "Gopls emits a syntax diagnostic and returns status 1.";
        argv = ["@out@/bin/gopls" "check" "invalid.go"];
        files = {
          "go.mod" = "module example.test/qualification\n\ngo 1.22\n";
          "invalid.go" = "package qualification\n\nfunc broken() { value := ; _ = value }\n";
        };
        stdout = "";
        timeoutSeconds = 120;
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";
    inherit src goModules;
    postPatch = ''cd gopls'';
    goPackage = ".";
    goOutput = "gopls";
    ldflags = "-s -w -X main.version=v${version}";
    doCheck = false;
    runtimeDeps = [bash go];
    # Retain the target Go toolchain, while cross builds still reject native Go.
    disallowedReferences =
      if stdenv.isCross
      then [buildPackages.go]
      else [];
    postInstall = ''
      # Workspace loading runs Go commands even when no compilation is requested.
      mkdir -p "$out/libexec"
      mv "$out/bin/gopls" "$out/libexec/gopls"
      cat > "$out/bin/gopls" <<EOF
      #!${bash}/bin/bash
      export PATH="${go}/bin\''${PATH:+:}\$PATH"
      exec "$out/libexec/gopls" "\$@"
      EOF
      chmod +x "$out/bin/gopls"
    '';

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-gopls";
        tool = self;
        command = "gopls version";
      };
    };
    meta = {
      description = "Official language server for Go";
      homepage = "https://go.dev/gopls/";
      license = "BSD-3-Clause";
      mainProgram = "gopls";
    };
  }
