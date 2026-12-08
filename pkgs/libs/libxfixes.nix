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
  version = "6.0.1";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "libxfixes";
    inherit version;

    src = fetchurl {
      urls = ["https://www.x.org/releases/individual/lib/libXfixes-${version}.tar.xz"];
      hash = "sha256-tpX5PNJJlCGrAtInREWOZQzMiMHUyBMNYCACE6vALVg=";
    };

    buildDeps = [buildPackages.pkg-config];
    runtimeDeps = [xorgproto libx11];
    # Libtool archives carry the complete static-link transport closure.
    # Preserve those library references through the runtime scrub phase.
    propagatedDeps = [libxcb libxau libxdmcp libx11];

    dontDisableStatic = true;
    doCheck = true;
    postInstall = ''
      mkdir -p "$out/share/licenses/libxfixes"
      cp COPYING "$out/share/licenses/libxfixes/"
    '';

    meta = {
      description = "X11 region and cursor extension library";
      homepage = "https://www.x.org/";
      license = "MIT";
    };
  }
