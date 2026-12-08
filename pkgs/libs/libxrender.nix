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
  version = "0.9.12";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "libxrender";
    inherit version;

    src = fetchurl {
      urls = ["https://www.x.org/releases/individual/lib/libXrender-${version}.tar.xz"];
      hash = "sha256-uDISjaSLOcjWCCJEgXQ0A60Wkb9OVU5L6cF03xcdG5c=";
    };

    buildDeps = [buildPackages.pkg-config];
    runtimeDeps = [xorgproto libx11];
    # Libtool archives carry the complete static-link transport closure.
    # Preserve those library references through the runtime scrub phase.
    propagatedDeps = [libxcb libxau libxdmcp xorgproto libx11];

    dontDisableStatic = true;
    doCheck = true;
    postInstall = ''
      mkdir -p "$out/share/licenses/libxrender"
      cp COPYING "$out/share/licenses/libxrender/"
    '';

    meta = {
      description = "X11 rendering extension library";
      homepage = "https://www.x.org/";
      license = "MIT";
    };
  }
