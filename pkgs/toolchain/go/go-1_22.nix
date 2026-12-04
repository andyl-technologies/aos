##! Go 1.22 — fourth Go bootstrap stage, built with Go 1.20
{
  lib,
  mkDerivation,
  fetchurl,
  go-1_20,
  stdenv,
  buildPackages,
}:
import ./_go-bootstrap.nix {
  inherit lib mkDerivation fetchurl stdenv buildPackages;
} {
  pname = "go-1_22";
  version = "1.22.12";
  srcHash = "sha256-ASp+HzfzYsCRjB36MzRFisLaFijEuc9NnKAtuYbhfXE=";
  prevGo = go-1_20;
  description = "Go 1.22 bootstrap toolchain";
}
