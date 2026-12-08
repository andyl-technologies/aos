##! X font encoding library; a data-free build bootstraps the encoding indexer.
{
  lib,
  mkMesonPackage,
  fetchurl,
  xorgproto,
  zlib,
  encodings ? null,
}: let
  version = "1.1.9";
in
  mkMesonPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "libfontenc";
    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";
    src = fetchurl {
      urls = ["https://www.x.org/releases/individual/lib/libfontenc-${version}.tar.xz"];
      hash = "1qkky8647gmv2qcy07444r76cgxbrcvd49qxzvah625ibiq950wx";
    };
    runtimeDeps =
      [xorgproto zlib]
      ++ lib.optional (encodings != null) encodings;
    propagatedDeps = [xorgproto zlib];
    mesonFlags = [
      "-Ddefault_library=both"
      "-Dwith-encodingsdir=${
        if encodings == null
        then "${builtins.placeholder "out"}/share/fonts/X11/encodings"
        else "${encodings}/share/fonts/X11/encodings"
      }"
    ];
    doCheck = true;
    postInstall = ''
      mkdir -p "$out/share/licenses/libfontenc"
      cp COPYING "$out/share/licenses/libfontenc/"
    '';
    meta = {
      description = "X font encoding library";
      homepage = "https://www.x.org/";
      license = "MIT";
    };
  }
