##! Go 1.17 — second Go bootstrap stage, built with Go 1.4
{
  lib,
  mkDerivation,
  fetchurl,
  go-1_4,
  stdenv,
  buildPackages,
}:
import ./_go-bootstrap.nix {
  inherit lib mkDerivation fetchurl stdenv buildPackages;
} {
  pname = "go-1_17";
  version = "1.17.13";
  srcHash = "sha256-oaSLI6+yBvlee7qpuJjZZfkIJvbx0fwMHXhK2gzTAP0=";
  prevGo = go-1_4;
  description = "Go 1.17 bootstrap toolchain";
}
