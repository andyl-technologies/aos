##! uutils red — experimental Rust stream editor.
{
  lib,
  mkCargoPackage,
  fetchCargoDeps,
  fetchurl,
}:
import ./_uutils-package.nix {
  inherit lib mkCargoPackage fetchCargoDeps fetchurl;
} {
  repo = "red";
  version = "1.0.2";
  tag = "v1.0.2";
  srcHash = "sha256-NNnRTxRQAoMGRoCB1ukR70lo5l1uCnYotTFB3OXrqu0=";
  cargoHash = "sha256-NTvl0fCq3zNB6KcUTEpXoTJiG43mTjnBCnUcC3OB7SI=";
  cargoDepsSourceRoot = "red-1.0.2/red";
  description = "Experimental Rust stream editor";
  mainProgram = "red";
  toolCheck = self: {
    command = "printf 'one\\n' | ${self}/bin/red 's/one/two/'";
    expectedOutput = "two";
  };
  extraAttrs = {
    cargoRoot = "red";
  };
}
