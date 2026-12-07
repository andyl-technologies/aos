##! uutils tar — Rust tar archiver.
{
  lib,
  mkCargoPackage,
  fetchCargoVendor,
  fetchurl,
}:
import ./_uutils-package.nix {
  inherit lib mkCargoPackage fetchCargoVendor fetchurl;
} {
  repo = "tar";
  version = "0.0.1";
  revision = "ad4ce760660ccbcb81b86dfc558e95fbc59c064f";
  srcHash = "sha256-vk+e3ariK9iJOT5i81Jpe31+wGJm5lN23rF7TP9nzf8=";
  useCargoVendor = true;
  cargoHash = "sha256-RFGQsZVqk7PDT6qo+43lgC37VRhGVUn4QiXEjLdX35Q=";
  description = "Rust tar archiver";
  mainProgram = "tar";
  toolCheck = self: {
    command = ''
      cd /tmp
      printf 'payload' > uutils-tar-source
      ${self}/bin/tar -cf uutils-tar-archive.tar uutils-tar-source
      rm uutils-tar-source
      ${self}/bin/tar -xf uutils-tar-archive.tar
      cat uutils-tar-source
    '';
    expectedOutput = "payload";
  };
  extraAttrs = {
    cargoFlags = "--bin tarapp";
    postInstall = ''
      ln -s tarapp "$out/bin/tar"
    '';
  };
}
