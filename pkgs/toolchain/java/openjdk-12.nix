##! OpenJDK 12 — bootstrap chain intermediate (built with openjdk-11)
{
  lib,
  mkDerivation,
  fetchurl,
  stdenv,
  buildPackages,
  gnumake,
  autoconf,
  bash,
  which,
  zip,
  unzip,
  gawk,
  coreutils,
  zlib,
  alsa-lib,
  binutils,
  cups,
  file,
  fontconfig,
  freetype,
  xorg-stubs,
  bootstrapTools,
  krb5,
  java-native-foundation,
  openjdk-11,
}: let
  mkOpenJDKBootstrap = import ./_openjdk-bootstrap.nix {
    inherit
      lib
      fetchurl
      mkDerivation
      stdenv
      buildPackages
      gnumake
      autoconf
      bash
      which
      zip
      unzip
      gawk
      coreutils
      zlib
      alsa-lib
      binutils
      cups
      file
      fontconfig
      freetype
      xorg-stubs
      bootstrapTools
      krb5
      ;
  };
in
  mkOpenJDKBootstrap {
    major = 12;
    version = "12.0.2";
    build = "10";
    srcHash = "sha256-hJT6Om/+9ZDIa0AzeUIvMlEBvIZgdVfLJ8Z3TVlxC4Q=";
    prevJdk = openjdk-11;
    extraDarwinFrameworks = [java-native-foundation];
    # GCC rejects the duplicated using declaration in the AArch64 interpreter.
    extraPatches =
      if stdenv.hostPlatform.isLinux && stdenv.hostPlatform.isAarch64
      then [./openjdk-patches/remove-duplicate-aarch64-using-jdk10.patch]
      else [];
  }
