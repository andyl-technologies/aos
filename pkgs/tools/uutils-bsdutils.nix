##! uutils bsdutils — Rust BSD utility implementations.
{
  lib,
  mkCargoPackage,
  fetchCargoDeps,
  fetchurl,
}:
import ./_uutils-package.nix {
  inherit lib mkCargoPackage fetchCargoDeps fetchurl;
} {
  repo = "bsdutils";
  version = "0.0.1";
  revision = "3ba11da4ddf49141b2266cec1f956f79db84d3b3";
  srcHash = "sha256-5P4YvGgZIOnjO69hl3Mxfub3FEjlOm7f4Kl9UFOx9A0=";
  cargoHash = "sha256-k/BZ8NZJAF4dgowBHGP54hbytCBQUFTeI88pA4CI/Cg=";
  description = "Rust BSD utilities (currently renice)";
  mainProgram = "renice";
  toolCheck = self: {
    command = "${self}/bin/renice --help >/dev/null";
  };
  extraAttrs = {
    cargoFlags = "--bin bsdutils";
    postInstall = ''
      # This upstream revision currently provides renice.
      ln -s bsdutils "$out/bin/renice"
    '';
  };
}
