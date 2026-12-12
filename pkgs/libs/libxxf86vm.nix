##! X11 video mode extension library
{
  mkAutotoolsPackage,
  libxcb,
  libxau,
  libxdmcp,
  fetchurl,
  buildPackages,
  lib,
  xorgproto,
  libx11,
  libxext,
}: let
  mkXorgPackage = import ./_xorg-package.nix {
    inherit lib mkAutotoolsPackage fetchurl buildPackages;
  };
in
  mkXorgPackage {
    pname = "libxxf86vm";
    upstreamName = "libXxf86vm";
    version = "1.1.6";
    hash = "sha256-lq9BTHPOHVRJrQS+f58n+oMw+ES23ahD7yLj4b77PuM=";

    runtimeDeps = [xorgproto libx11 libxext];
    # Libtool archives carry the complete static-link transport closure.
    # Preserve those library references through the runtime scrub phase.
    propagatedDeps = [libxcb libxau libxdmcp xorgproto libx11 libxext];

    description = "X11 video mode extension library";
  }
