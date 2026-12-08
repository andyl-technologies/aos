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
  version = "1.3.6";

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
    pname = "libxext";
    inherit version;

    src = fetchurl {
      urls = ["https://www.x.org/releases/individual/lib/libXext-${version}.tar.xz"];
      hash = "sha256-7bWfojmU5AX9xbQAr99YIK5hYLlPNePcPaRFehbol1M=";
    };

    buildDeps = [buildPackages.pkg-config];
    runtimeDeps = [xorgproto libx11];
    # Libtool archives carry the complete static-link transport closure.
    # Preserve those library references through the runtime scrub phase.
    propagatedDeps = [libxcb libxau libxdmcp libx11];

    dontDisableStatic = true;
    configureFlags = malloc0Flags;
    doCheck = true;
    postInstall = ''
      mkdir -p "$out/share/licenses/libxext"
      cp COPYING "$out/share/licenses/libxext/"
    '';

    meta = {
      description = "X11 extension client library";
      homepage = "https://www.x.org/";
      license = "MIT";
    };
  }
