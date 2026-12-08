##! X11 resize, rotate and reflection extension library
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
  libxext,
  libxrender,
}: let
  version = "1.5.4";

  # XORG_CHECK_MALLOC_ZERO runs a target program, so cross builds state the
  # answer a native build would detect. glibc's realloc(p, 0) frees and
  # returns NULL, while Darwin returns a minimum-sized allocation.
  malloc0Flags =
    lib.optional stdenv.isCross
    (
      if stdenv.hostPlatform.isDarwin
      then "--disable-malloc0returnsnull"
      else "--enable-malloc0returnsnull"
    );
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "libxrandr";
    inherit version;

    src = fetchurl {
      urls = ["https://www.x.org/releases/individual/lib/libXrandr-${version}.tar.xz"];
      hash = "sha256-GtWwZTdfSoWRWqYGEcxkB8BgSSohTX+dryFL51LDtNM=";
    };

    buildDeps = [buildPackages.pkg-config];
    runtimeDeps = [xorgproto libx11 libxext libxrender];
    # Libtool archives carry the complete static-link transport closure.
    # Preserve those library references through the runtime scrub phase.
    propagatedDeps = [libxcb libxau libxdmcp xorgproto libx11 libxext libxrender];

    dontDisableStatic = true;
    configureFlags = malloc0Flags;
    doCheck = true;
    postInstall = ''
      mkdir -p "$out/share/licenses/libxrandr"
      cp COPYING "$out/share/licenses/libxrandr/"
    '';

    meta = {
      description = "X11 resize, rotate and reflection extension library";
      homepage = "https://www.x.org/";
      license = "MIT";
    };
  }
