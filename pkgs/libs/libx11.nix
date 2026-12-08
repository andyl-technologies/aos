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
  version = "1.8.10";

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
    pname = "libx11";
    inherit version;

    src = fetchurl {
      urls = ["https://www.x.org/releases/individual/lib/libX11-${version}.tar.xz"];
      hash = "sha256-Kzs9rZNH20HcpWvrfbWHjyg73hFC8E2fjkeK9DXf3FM=";
    };

    buildDeps = [buildPackages.pkg-config buildPackages.perl buildPackages.xmlto buildPackages.libxslt buildPackages.xorg-util-macros];
    runtimeDeps = [xorgproto xtrans libxcb];
    # Libtool archives carry the complete static-link transport closure.
    # Preserve those library references through the runtime scrub phase.
    propagatedDeps = [libxcb libxau libxdmcp xorgproto];

    dontDisableStatic = true;
    # Xlib feeds text to the preprocessor on stdin, whereas gcc -E
    # requires an explicit input operand. Keep the selected compiler.
    preConfigure = ''
      export RAWCPP="$CC -E -x c -"
    '';
    configureFlags = malloc0Flags;
    doCheck = true;
    postInstall = ''
      mkdir -p "$out/share/licenses/libx11"
      cp COPYING "$out/share/licenses/libx11/"
    '';

    meta = {
      description = "X11 client library with XCB transport";
      homepage = "https://www.x.org/";
      license = "MIT";
    };
  }
