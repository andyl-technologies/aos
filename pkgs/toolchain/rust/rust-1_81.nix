##! Rust 1.81.0 — bootstrap chain intermediate (built with rust-1_80)
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  cmake,
  ninja,
  pkg-config,
  python3,
  bash,
  which,
  curl,
  openssl,
  zlib,
  stdenv,
  buildPackages,
  rust-1_80,
  llvm-18,
}: let
  mkRustBootstrap = import ./_rust-bootstrap.nix {
    inherit
      lib
      fetchurl
      mkDerivation
      gnumake
      cmake
      ninja
      pkg-config
      python3
      bash
      which
      curl
      openssl
      zlib
      stdenv
      buildPackages
      ;
  };
in
  mkRustBootstrap {
    version = "1.81.0";
    srcHash = "sha256-hyRI/r3/MuUMPJCn4V+bstsTHRPFiP6QcbDtiIN8z6c=";
    changeId = 127866;
    prevRust = rust-1_80;
    llvm = llvm-18;
  }
