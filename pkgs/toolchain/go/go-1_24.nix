##! Go 1.24 — fifth Go bootstrap stage, built with Go 1.22
{
  lib,
  mkDerivation,
  fetchurl,
  go-1_22,
  stdenv,
  buildPackages,
}:
import ./_go-bootstrap.nix {
  inherit lib mkDerivation fetchurl stdenv buildPackages;
} {
  pname = "go-1_24";
  version = "1.24.13";
  srcHash = "sha256-Y5piBMJIaxN98etueO4+0Dj5h30OS1pGXnlqIVP4WNc=";
  prevGo = go-1_22;
  description = "Go 1.24 bootstrap toolchain";
}
