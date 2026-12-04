##! Go 1.20 — third Go bootstrap stage, built with Go 1.17
{
  lib,
  mkDerivation,
  fetchurl,
  go-1_17,
  stdenv,
  buildPackages,
}:
import ./_go-bootstrap.nix {
  inherit lib mkDerivation fetchurl stdenv buildPackages;
} {
  pname = "go-1_20";
  version = "1.20.14";
  srcHash = "sha256-Gu8yGg4+OLfpHS1+tkBAZmyr3Md9OD3jyVItDWm2f04=";
  prevGo = go-1_17;
  description = "Go 1.20 bootstrap toolchain";
}
