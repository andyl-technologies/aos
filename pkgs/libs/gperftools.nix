##! gperftools — Fast memory allocation and performance analysis tools
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
}: let
  version = "2.18.1";
in
  mkAutotoolsPackage {
    # Installation requires the ELF libtcmalloc_minimal.so output.
    platformSupport = lib.packagePlatform.presets.linuxPublic;

    pname = "gperftools";
    inherit version;

    src = fetchurl {
      urls = [
        "https://github.com/gperftools/gperftools/releases/download/gperftools-${version}/gperftools-${version}.tar.gz"
      ];
      hash = "sha256-0Y2RkXX55NdArOa1Lw9PkShBYMRU6Rs2/9ZFYoKgIgY=";
    };

    runtimeDeps = [];
    propagatedDeps = [];

    dontDisableStatic = true;
    configureFlags = [
      "--enable-shared"
      "--enable-static"
    ];
    postInstall = ''
      test -f "$out/lib/libtcmalloc_minimal.so"
    '';

    meta = {
      description = "Fast memory allocation and performance analysis tools";
      homepage = "https://github.com/gperftools/gperftools";
      license = "BSD-3-Clause";
    };
  }
