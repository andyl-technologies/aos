##! Xorg Autoconf macros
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
    # The installed Autoconf macros and pkg-config metadata contain no host machine code.
    platformSupport = lib.packagePlatform.presets.anyHostPublic;
    pname = "xorg-util-macros";
    category = "util";
    upstreamName = "util-macros";
    version = "1.20.2";
    hash = "sha256-msJp66JPZy19ezV05L5fMz0T8Ep3EjA7GCGypRrILo4=";

    doCrossCheck = true;
    pkgconfigLink = "xorg-macros.pc";

    description = "Xorg Autoconf macros";
  }
