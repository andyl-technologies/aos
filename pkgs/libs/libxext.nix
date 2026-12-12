##! X11 extension client library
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
}: let
  mkXorgPackage = import ./_xorg-package.nix {
    inherit lib mkAutotoolsPackage fetchurl buildPackages stdenv;
  };
in
  mkXorgPackage {
    pname = "libxext";
    upstreamName = "libXext";
    version = "1.3.6";
    hash = "sha256-7bWfojmU5AX9xbQAr99YIK5hYLlPNePcPaRFehbol1M=";

    runtimeDeps = [xorgproto libx11];
    # Libtool archives carry the complete static-link transport closure.
    # Preserve those library references through the runtime scrub phase.
    propagatedDeps = [libxcb libxau libxdmcp libx11];

    malloc0ReturnsNull = true;

    description = "X11 extension client library";
  }
