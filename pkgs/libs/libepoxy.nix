##! OpenGL and EGL function pointer dispatch library
{
  mkMesonPackage,
  fetchurl,
  lib,
  libx11,
  libglvnd,
}: let
  version = "1.5.10";
in
  mkMesonPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "libepoxy";
    inherit version;

    src = fetchurl {
      urls = ["https://download.gnome.org/sources/libepoxy/1.5/libepoxy-${version}.tar.xz"];
      hash = "sha256-ByzaS1ndCYu6jCNjpiRymdsfqJQR3CIci4G47oGS5iM=";
    };

    runtimeDeps = [libx11 libglvnd];
    propagatedDeps = [libx11 libglvnd];

    postUnpack = ''
      patchShebangs src/gen_dispatch.py test
    '';

    mesonFlags = [
      "-Dglx=yes"
      "-Degl=yes"
      "-Dx11=true"
    ];
    doCheck = true;

    postInstall = ''
      mkdir -p "$out/share/licenses/libepoxy"
      cp COPYING "$out/share/licenses/libepoxy/"
    '';

    meta = {
      description = "OpenGL and EGL function pointer dispatch library";
      homepage = "https://github.com/anholt/libepoxy";
      license = "MIT";
    };
  }
