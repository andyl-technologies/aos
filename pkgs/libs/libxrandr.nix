##! X11 resize, rotate and reflection extension library
{
  mkAutotoolsPackage,
  libxcb,
  libxau,
  libxdmcp,
  fetchurl,
  buildPackages,
  stdenv,
  lib,
  xorgproto,
  libx11,
  libxext,
  libxrender,
}: let
  mkXorgPackage = import ./_xorg-package.nix {
    inherit lib mkAutotoolsPackage fetchurl buildPackages stdenv;
  };
in
  mkXorgPackage {
    pname = "libxrandr";
    upstreamName = "libXrandr";
    version = "1.5.4";
    hash = "sha256-GtWwZTdfSoWRWqYGEcxkB8BgSSohTX+dryFL51LDtNM=";

    runtimeDeps = [xorgproto libx11 libxext libxrender];
    # Libtool archives carry the complete static-link transport closure.
    # Preserve those library references through the runtime scrub phase.
    propagatedDeps = [libxcb libxau libxdmcp xorgproto libx11 libxext libxrender];

    malloc0ReturnsNull = true;

    description = "X11 resize, rotate and reflection extension library";
  }
