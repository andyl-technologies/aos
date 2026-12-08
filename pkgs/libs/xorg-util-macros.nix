##! Xorg Autoconf macros
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  buildPackages,
}: let
  version = "1.20.2";
in
  mkAutotoolsPackage {
    # The installed Autoconf macros and pkg-config metadata contain no host machine code.
    platformSupport = lib.packagePlatform.presets.anyHostPublic;

    pname = "xorg-util-macros";
    inherit version;

    src = fetchurl {
      urls = ["https://www.x.org/releases/individual/util/util-macros-${version}.tar.xz"];
      hash = "sha256-msJp66JPZy19ezV05L5fMz0T8Ep3EjA7GCGypRrILo4=";
    };

    buildDeps = [buildPackages.pkg-config];
    runtimeDeps = [];
    propagatedDeps = [];

    dontDisableStatic = true;
    doCheck = true;
    doCrossCheck = true;
    postInstall = ''
      mkdir -p "$out/lib/pkgconfig"
      ln -s ../../share/pkgconfig/xorg-macros.pc "$out/lib/pkgconfig/xorg-macros.pc"
      mkdir -p "$out/share/licenses/xorg-util-macros"
      cp COPYING "$out/share/licenses/xorg-util-macros/"
    '';

    meta = {
      description = "Xorg Autoconf macros";
      homepage = "https://www.x.org/";
      license = "MIT";
    };
  }
