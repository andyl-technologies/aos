##! Wayland client/server libraries, scanner and EGL integration
{
  mkMesonPackage,
  gcc-libs,
  buildPackages,
  stdenv,
  lib,
  fetchurl,
  libxml2,
  expat,
  libffi,
}: let
  version = "1.23.1";
in
  mkMesonPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "wayland";
    inherit version;

    src = fetchurl {
      urls = ["https://gitlab.freedesktop.org/wayland/wayland/-/releases/${version}/downloads/wayland-${version}.tar.xz"];
      hash = "sha256-hk+yqDmeLQ7DnVbp2bdTwJN3W+rcYCLOgfRBkpqB5e0=";
    };

    extraBuildDeps =
      [
        buildPackages.doxygen
        buildPackages.graphviz
        buildPackages.xmlto
        buildPackages.libxslt
        buildPackages.docbook-xsl
        buildPackages.docbook-xml
      ]
      ++ lib.optionals stdenv.isCross [buildPackages.wayland];
    XML_CATALOG_FILES = "${buildPackages.docbook-xsl}/share/xml/docbook/stylesheet/catalog.xml ${buildPackages.docbook-xml}/share/xml/docbook/schema/dtd/4.5/catalog.xml";

    runtimeDeps = [expat libffi libxml2 gcc-libs];
    propagatedDeps = [expat libffi libxml2];

    postUnpack = ''
      sed -i "1s|.*|#!${buildPackages.python3}/bin/python3|" doc/doxygen/gen-doxygen.py
    '';

    # glibc loads libgcc_s when pthread cancellation unwinds. Retain
    # that runtime even when ordinary code has no explicit reference.
    mesonFlags = [
      "-Dc_link_args=-Wl,--push-state,--no-as-needed,-l:libgcc_s.so.1,--pop-state"
    ];
    doCheck = true;

    postInstall = ''
      mkdir -p "$out/share/licenses/wayland"
      cp COPYING "$out/share/licenses/wayland/"
    '';

    meta = {
      description = "Wayland client/server libraries, scanner and EGL integration";
      homepage = "https://wayland.freedesktop.org/";
      license = "MIT";
    };
  }
