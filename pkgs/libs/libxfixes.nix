##! X11 region and cursor extension library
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
    pname = "libxfixes";
    upstreamName = "libXfixes";
    version = "6.0.1";
    hash = "sha256-tpX5PNJJlCGrAtInREWOZQzMiMHUyBMNYCACE6vALVg=";

    runtimeDeps = [xorgproto libx11];
    # Libtool archives carry the complete static-link transport closure.
    # Preserve those library references through the runtime scrub phase.
    propagatedDeps = [libxcb libxau libxdmcp libx11];

    description = "X11 region and cursor extension library";
  }
