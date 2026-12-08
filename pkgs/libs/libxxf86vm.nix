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
  version = "1.1.6";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "libxxf86vm";
    inherit version;

    src = fetchurl {
      urls = ["https://www.x.org/releases/individual/lib/libXxf86vm-${version}.tar.xz"];
      hash = "sha256-lq9BTHPOHVRJrQS+f58n+oMw+ES23ahD7yLj4b77PuM=";
    };

    buildDeps = [buildPackages.pkg-config];
    runtimeDeps = [xorgproto libx11 libxext];
    # Libtool archives carry the complete static-link transport closure.
    # Preserve those library references through the runtime scrub phase.
    propagatedDeps = [libxcb libxau libxdmcp xorgproto libx11 libxext];

    dontDisableStatic = true;
    doCheck = true;
    postInstall = ''
      mkdir -p "$out/share/licenses/libxxf86vm"
      cp COPYING "$out/share/licenses/libxxf86vm/"
    '';

    meta = {
      description = "X11 video mode extension library";
      homepage = "https://www.x.org/";
      license = "MIT";
    };
  }
