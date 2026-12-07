##! LLVM — compiler infrastructure (default = LLVM 22)
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  cmake,
  ninja,
  python3,
  zlib,
  zstd,
  libxml2,
  libedit,
  bootstrapTools,
  stdenv,
  buildPackages,
}: let
  target = import ./llvm-22.nix {
    inherit
      lib
      mkDerivation
      fetchurl
      gnumake
      cmake
      ninja
      python3
      zlib
      zstd
      libxml2
      libedit
      bootstrapTools
      stdenv
      buildPackages
      ;
  };
in
  target.overrideAttrs (_: {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
  })
