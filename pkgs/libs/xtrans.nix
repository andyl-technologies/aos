##! X11 transport interface headers
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  pkg-config,
}: let
  version = "1.5.2";
in
  mkAutotoolsPackage {
    # The installed transport sources and pkg-config metadata contain no host machine code.
    platformSupport = lib.packagePlatform.presets.anyHostPublic;

    pname = "xtrans";
    inherit version;

    src = fetchurl {
      urls = ["https://www.x.org/releases/individual/lib/xtrans-${version}.tar.xz"];
      hash = "sha256-XFy/40dkqRMdBI8DwxwZ5X+0xoLWdxPqtqZVQbTf+Gw=";
    };

    buildDeps = [pkg-config];
    runtimeDeps = [];
    propagatedDeps = [];

    dontDisableStatic = true;
    doCheck = true;
    doCrossCheck = true;
    postInstall = ''
      mkdir -p "$out/lib/pkgconfig"
      ln -s ../../share/pkgconfig/xtrans.pc "$out/lib/pkgconfig/xtrans.pc"
      mkdir -p "$out/share/licenses/xtrans"
      cp COPYING "$out/share/licenses/xtrans/"
    '';

    meta = {
      description = "X11 transport interface headers";
      homepage = "https://www.x.org/";
      license = "MIT";
    };
  }
