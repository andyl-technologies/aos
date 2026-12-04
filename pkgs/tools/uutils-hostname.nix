##! uutils hostname — Rust hostname utility.
{
  lib,
  mkCargoPackage,
  fetchCargoDeps,
  fetchurl,
}:
import ./_uutils-package.nix {
  inherit lib mkCargoPackage fetchCargoDeps fetchurl;
} {
  repo = "hostname";
  version = "0.0.1";
  revision = "f92ca23956382e6a2d29e241a235ad6559687a5c";
  srcHash = "sha256-0KasoiI8tZYeCm+LSd0IJQW24JefUyDlrPnnouxVJfk=";
  cargoHash = "sha256-KukXPO1EfajAz0bqAW1U1huT8mrm1e0CB82fjKPEjOI=";
  description = "Rust hostname utility";
  mainProgram = "hostname";
  toolCheck = self: {
    command = ''
      name=$(${self}/bin/hostname)
      test -n "$name"
      printf 'hostname-read\n'
    '';
    expectedOutput = "hostname-read";
  };
  extraAttrs = {
    cargoFlags = "--bin hostname";
  };
}
