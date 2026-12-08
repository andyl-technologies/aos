##! Shared-memory X11 synchronization fences
{
  mkAutotoolsPackage,
  lib,
  fetchurl,
  buildPackages,
  xorgproto,
}: let
  version = "1.3.3";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "libxshmfence";
    inherit version;

    src = fetchurl {
      urls = ["https://www.x.org/releases/individual/lib/libxshmfence-${version}.tar.xz"];
      hash = "sha256-1KTfCWq6lv6gLAKe46ROEaR+t/chPBpym+g+hew/3hA=";
    };

    buildDeps = [buildPackages.pkg-config];
    runtimeDeps = [xorgproto];
    propagatedDeps = [xorgproto];

    dontDisableStatic = true;
    doCheck = true;
    postInstall = ''
      mkdir -p "$out/share/licenses/libxshmfence"
      cp COPYING "$out/share/licenses/libxshmfence/"
    '';

    meta = {
      description = "Shared-memory X11 synchronization fences";
      homepage = "https://www.x.org/";
      license = "MIT";
    };
  }
