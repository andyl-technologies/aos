##! OpenJDK 10 — bootstrap chain intermediate (built with openjdk-9)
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
  openjdk-9,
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
    major = 10;
    version = "10.0.2";
    build = "13";
    srcHash = "sha256-Oc4SONWyBm/+HBoJ2HwXB2Ywn+GCkPJ6SrfRWETTTcE=";
    prevJdk = openjdk-9;
    extraDarwinFrameworks = [java-native-foundation];
    # JDK-8299435 records the matching javac failure: jrtfs iterates a mutable
    # ImageReader child list. Resolving entries during that traversal can
    # extend the same list, even in a single-job build.
    extraPatches =
      [./openjdk-patches/snapshot-jrt-directory-children-jdk10.patch]
      # GCC rejects the duplicated using declaration in the AArch64 interpreter.
      ++ (
        if stdenv.hostPlatform.isLinux && stdenv.hostPlatform.isAarch64
        then [./openjdk-patches/remove-duplicate-aarch64-using-jdk10.patch]
        else []
      );
  }
