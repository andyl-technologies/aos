##! X11 rendering extension library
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
}: let
  mkXorgPackage = import ./_xorg-package.nix {
    inherit lib mkAutotoolsPackage fetchurl buildPackages;
  };
in
  mkXorgPackage {
    pname = "libxrender";
    upstreamName = "libXrender";
    version = "0.9.12";
    hash = "sha256-uDISjaSLOcjWCCJEgXQ0A60Wkb9OVU5L6cF03xcdG5c=";

    runtimeDeps = [xorgproto libx11];
    # Libtool archives carry the complete static-link transport closure.
    # Preserve those library references through the runtime scrub phase.
    propagatedDeps = [libxcb libxau libxdmcp xorgproto libx11];

    description = "X11 rendering extension library";
  }
