##! alejandra — The uncompromising Nix code formatter
{
  lib,
  mkCargoPackage,
  fetchurl,
  fetchCargoDeps,
}: let
  version = "4.0.0";
  src = fetchurl {
    urls = [
      "https://github.com/kamadorueda/alejandra/archive/refs/tags/${version}.tar.gz"
    ];
    hash = "sha256-8/mYnD+2pW4gUL9TKWkvrjKitUvnwGUqo5Sv5GYOu3Q=";
  };
in
  mkCargoPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "alejandra";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "An unformatted Nix attribute set.";
        operation = "Format the Nix expression in place.";
        expected = "Alejandra accepts the expression and writes its canonical layout.";
        argv = ["@out@/bin/alejandra" "@work@/primary/expression.nix"];
        files = {
          "expression.nix" = "{a=1;b=[2 3];}\n";
        };
        artifacts = [
          {
            path = "expression.nix";
            text = "{\n  a = 1;\n  b = [2 3];\n}\n";
          }
        ];
        stdout = "";
        stderr = "";
      };
      badInput = {
        input = "A Nix expression with an unterminated list.";
        operation = "Attempt to format the malformed expression.";
        expected = "Alejandra rejects the syntax error.";
        argv = ["@out@/bin/alejandra" "@work@/bad-input/invalid.nix"];
        files = {
          "invalid.nix" = "{ value = [ 1 2; }\n";
        };
      };
    };

    inherit version src;

    cargoDeps = fetchCargoDeps {
      inherit src;
      hash = "sha256-CXZMZ5PIyJt7AKabAMbMVAnwZ1eFA/3fvyOtCizAaaQ=";
    };

    doCheck = false;

    meta = {
      description = "alejandra — the uncompromising Nix code formatter";
      homepage = "https://github.com/kamadorueda/alejandra";
      license = "Unlicense";
      mainProgram = "alejandra";
    };
  }
