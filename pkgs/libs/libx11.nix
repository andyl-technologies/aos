##! X11 client library with XCB transport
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
  xtrans,
}: let
  mkXorgPackage = import ./_xorg-package.nix {
    inherit lib mkAutotoolsPackage fetchurl buildPackages stdenv;
  };
in
  mkXorgPackage {
    pname = "libx11";
    upstreamName = "libX11";
    version = "1.8.10";
    hash = "sha256-Kzs9rZNH20HcpWvrfbWHjyg73hFC8E2fjkeK9DXf3FM=";

    extraBuildDeps = [
      buildPackages.perl
      buildPackages.xmlto
      buildPackages.libxslt
      buildPackages.xorg-util-macros
    ];
    runtimeDeps = [xorgproto xtrans libxcb];
    # Libtool archives carry the complete static-link transport closure.
    # Preserve those library references through the runtime scrub phase.
    propagatedDeps = [libxcb libxau libxdmcp xorgproto];

    malloc0ReturnsNull = true;
    # Xlib feeds text to the preprocessor on stdin, whereas gcc -E
    # requires an explicit input operand. Keep the selected compiler.
    preConfigure = ''
      export RAWCPP="$CC -E -x c -"
    '';

    description = "X11 client library with XCB transport";
  }
