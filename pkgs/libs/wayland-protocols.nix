##! wayland-protocols - source-built Wayland protocol infrastructure
{
  mkMesonPackage,
  fetchurl,
  buildPackages,
  stdenv,
  lib,
  wayland,
}: let
  version = "1.43";
in
  mkMesonPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "wayland-protocols";
    inherit version;

    src = fetchurl {
      urls = ["https://gitlab.freedesktop.org/wayland/wayland-protocols/-/releases/${version}/downloads/wayland-protocols-${version}.tar.xz"];
      hash = "sha256-ujw0Jd0nxXtSkek9upe+EkeWAeALyrJNJkcZSMtkNlM=";
    };

    extraBuildDeps = [buildPackages.wayland wayland];
    runtimeDeps = [];
    propagatedDeps = [];

    postUnpack = ''
      sed -i '1c#!${buildPackages.python3}/bin/python3' tests/replace.py
      sed -i '1c#!${buildPackages.bash}/bin/bash -e' tests/scan.sh
    '';

    # The protocol tests link against the host wayland-client and only run in
    # the native check phase. Cross builds skip that phase, so do not build them.
    mesonFlags =
      ["-Dc_link_args=-Wl,-rpath,${wayland}/lib"]
      ++ lib.optional stdenv.isCross "-Dtests=false";
    doCheck = true;

    postInstall = ''
      mkdir -p "$out/lib/pkgconfig"
      ln -s ../../share/pkgconfig/wayland-protocols.pc "$out/lib/pkgconfig/wayland-protocols.pc"
      mkdir -p "$out/share/licenses/wayland-protocols"
      cp COPYING "$out/share/licenses/wayland-protocols/"
    '';

    meta = {
      description = "Additional Wayland protocol definitions";
      homepage = "https://wayland.freedesktop.org/";
      license = "MIT";
    };
  }
