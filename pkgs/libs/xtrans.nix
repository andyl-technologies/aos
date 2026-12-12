##! X11 transport interface headers
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  buildPackages,
}: let
  mkXorgPackage = import ./_xorg-package.nix {
    inherit lib mkAutotoolsPackage fetchurl buildPackages;
  };
in
  mkXorgPackage {
    # The installed transport sources and pkg-config metadata contain no host machine code.
    platformSupport = lib.packagePlatform.presets.anyHostPublic;
    pname = "xtrans";
    version = "1.5.2";
    hash = "sha256-XFy/40dkqRMdBI8DwxwZ5X+0xoLWdxPqtqZVQbTf+Gw=";

    doCrossCheck = true;
    pkgconfigLink = "xtrans.pc";

    description = "X11 transport interface headers";
  }
