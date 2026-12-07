##! Rust 1.77.2 — bootstrap chain intermediate (built with rust-1_76)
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
  rust-1_76,
  llvm-17,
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
    version = "1.77.2";
    srcHash = "sha256-xhRX749ZZjj928dxZ3iy9rmf8SUTo7DxOZTDvFIWOMM=";
    changeId = 102579;
    prevRust = rust-1_76;
    llvm = llvm-17;
  }
