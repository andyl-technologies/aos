##! usbredir — USB redirection protocol libraries and utilities
{
  lib,
  mkMesonPackage,
  fetchurl,
  glib,
  libusb1,
  stdenv,
}: let
  version = "0.15.0";
in
  mkMesonPackage {
    # The package checks the ELF USB redirection library SONAMEs.
    platformSupport = lib.packagePlatform.presets.linuxPublic;

    pname = "usbredir";
    inherit version;

    src = fetchurl {
      urls = ["https://www.spice-space.org/download/usbredir/usbredir-${version}.tar.xz"];
      hash = "sha256-bcKjgCd2iKBoGRJF2sKrcGOlUpmdisOtjoQcEP8FCWE=";
    };

    extraBuildDeps =
      lib.optional (!stdenv.isCross) glib.tools
      ++ [glib.dev];
    runtimeDeps = [glib libusb1];
    propagatedDeps = [libusb1];

    preConfigure = ''
      # GLib's headers, pkg-config files and linker names live in its dev
      # output. Cross builds keep these target paths and native build tools.
      export PKG_CONFIG_PATH="${glib.dev}/lib/pkgconfig''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
      export LDFLAGS="''${LDFLAGS:-} -L${glib.dev}/lib"
    '';
    mesonFlags = [
      "-Dtools=enabled"
      "-Dtests=enabled"
    ];
    doCheck = true;
    mesonTestFlags = ["--no-rebuild"];

    checks = {
      testing,
      self,
      ...
    }: {
      soname = testing.mkSONAMECheck {
        pkg = self;
        libs = ["libusbredirparser.so" "libusbredirhost.so"];
      };
    };

    meta = {
      description = "USB redirection protocol libraries and redirect utilities";
      homepage = "https://www.spice-space.org/usbredir.html";
      license = "LGPL-2.1-or-later";
    };
  }
