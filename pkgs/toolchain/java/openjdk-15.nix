##! OpenJDK 15 — bootstrap chain intermediate (built with openjdk-14)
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
  openjdk-14,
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
    major = 15;
    version = "15.0.10";
    build = "5";
    srcHash = "sha256-eq6rSmhHHmMNker1VA0GfI/9XwIwMb4IK4iXY8H5Tzo=";
    prevJdk = openjdk-14;
    # The single sjavac service can exit while highly parallel module builds
    # are still connected. Direct javac retains make-level parallelism.
    extraConfigureFlags = ["--disable-javac-server"];
  }
