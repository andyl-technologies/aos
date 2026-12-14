##! Shared builder for leaf X.Org autotools packages.
##! Underscore prefix = not auto-discovered. Imported by leaf X.Org package definitions.
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  buildPackages,
  stdenv ? null,
}: {
  pname,
  version,
  versionPin ? false,
  hash,
  description,
  category ? "lib",
  upstreamName ? pname,
  platformSupport ? lib.packagePlatform.presets.linuxAndDarwinPublic,
  smokeTest ? null,
  extraBuildDeps ? [],
  runtimeDeps ? [],
  propagatedDeps ? [],
  env ? {},
  malloc0ReturnsNull ? false,
  preConfigure ? "",
  configureFlags ? [],
  dontDisableStatic ? true,
  doCheck ? true,
  doCrossCheck ? false,
  pkgconfigLink ? null,
  extraPostInstall ? "",
  license ? "MIT",
}: let
  # XORG_CHECK_MALLOC_ZERO runs a target program, so cross builds state the
  # answer a native build would detect. glibc's realloc(p, 0) frees and
  # returns NULL, while Darwin returns a minimum-sized allocation.
  malloc0Flags = lib.optional (malloc0ReturnsNull && stdenv.isCross) (
    if stdenv.hostPlatform.isDarwin
    then "--disable-malloc0returnsnull"
    else "--enable-malloc0returnsnull"
  );
in
  mkAutotoolsPackage (
    {
      inherit
        platformSupport
        pname
        runtimeDeps
        propagatedDeps
        dontDisableStatic
        doCheck
        doCrossCheck
        ;

      version =
        if versionPin
        then "=${version}"
        else version;

      src = fetchurl {
        urls = [
          "https://www.x.org/releases/individual/${category}/${upstreamName}-${version}.tar.xz"
        ];
        inherit hash;
      };

      buildDeps = [buildPackages.pkg-config] ++ extraBuildDeps;
      configureFlags = malloc0Flags ++ configureFlags;

      postInstall =
        lib.optionalString (pkgconfigLink != null) ''
          mkdir -p "$out/lib/pkgconfig"
          ln -s ../../share/pkgconfig/${pkgconfigLink} "$out/lib/pkgconfig/${pkgconfigLink}"
        ''
        + ''
          mkdir -p "$out/share/licenses/${pname}"
          cp COPYING "$out/share/licenses/${pname}/"
        ''
        + extraPostInstall;

      meta = {
        inherit description license;
        homepage = "https://www.x.org/";
      };
    }
    // lib.optionalAttrs (smokeTest != null) {inherit smokeTest;}
    // lib.optionalAttrs (env != {}) {inherit env;}
    // lib.optionalAttrs (preConfigure != "") {inherit preConfigure;}
  )
