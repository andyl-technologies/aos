##! opus — Low-latency speech and audio codec
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  pkg-config,
  doxygen,
  graphviz,
  perl,
  stdenv,
  buildPackages,
}: let
  version = "1.6.1";
in
  mkAutotoolsPackage {
    # The package checks the ELF libopus SONAME.
    platformSupport = lib.packagePlatform.presets.linuxPublic;

    pname = "opus";
    inherit version;

    src = fetchurl {
      urls = ["https://downloads.xiph.org/releases/opus/opus-${version}.tar.gz"];
      hash = "sha256-b/y1kyB76SWE3xWzJGbtZLvsmRCfAHyCIF8BlFckEaE=";
    };

    buildDeps =
      if stdenv.isCross
      then [
        buildPackages.pkg-config
        buildPackages.doxygen
        buildPackages.graphviz
        buildPackages.perl
      ]
      else [pkg-config doxygen graphviz perl];
    runtimeDeps = [];

    dontDisableStatic = true;
    # Release sources include the neural model data. Build the production
    # recovery and speech enhancements without fetching weights at build
    # time; applications retain their runtime complexity controls.
    configureFlags = [
      "--enable-shared"
      "--enable-static"
      "--enable-custom-modes"
      "--enable-opus-custom-api"
      "--enable-deep-plc"
      "--enable-dred"
      "--enable-osce"
    ];
    doCheck = true;
    checkFlags = [''-j"$NIX_BUILD_CORES"''];
    postInstall = ''
      mkdir -p "$out/share/licenses/opus"
      cp COPYING "$out/share/licenses/opus/COPYING"
    '';

    checks = {
      testing,
      self,
      ...
    }: {
      soname = testing.mkSONAMECheck {
        pkg = self;
        libs = ["libopus.so"];
      };
    };

    meta = {
      description = "Low-latency speech and audio codec with neural recovery";
      homepage = "https://opus-codec.org/";
      license = "BSD-3-Clause";
    };
  }
