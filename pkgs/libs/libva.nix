##! Video acceleration API with DRM, X11, GLX and Wayland transports
{
  mkMesonPackage,
  fetchurl,
  buildPackages,
  lib,
  libdrm,
  libx11,
  libxext,
  libxfixes,
  libxcb,
  libglvnd,
  wayland,
  mathjax,
}: let
  version = "2.24.1";
in
  mkMesonPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "libva";
    inherit version;
    src = fetchurl {
      urls = ["https://github.com/intel/libva/releases/download/${version}/libva-${version}.tar.bz2"];
      hash = "sha256-7sYFC1KHbyKb016d8XzTGgZ4Xhjm95kMRFtYRihIPWc=";
    };

    extraBuildDeps = [buildPackages.wayland buildPackages.doxygen mathjax];
    runtimeDeps = [libdrm libx11 libxext libxfixes libxcb libglvnd wayland];
    propagatedDeps = [libdrm libx11 libxext libxfixes libxcb libglvnd wayland];

    postUnpack = ''
      # Render every formula offline in the installed HTML documentation.
      # Doxygen's default bitmap path otherwise requires a TeX toolchain.
      sed -i \
        -e 's/^USE_MATHJAX .*/USE_MATHJAX = YES/' \
        -e 's/^MATHJAX_FORMAT .*/MATHJAX_FORMAT = SVG/' \
        -e 's|^MATHJAX_RELPATH .*|MATHJAX_RELPATH = mathjax|' \
        doc/Doxyfile.in
    '';

    mesonFlags = [
      "-Dwith_x11=yes"
      "-Dwith_glx=yes"
      "-Dwith_wayland=yes"
      "-Denable_docs=true"
    ];
    doCheck = true;

    postInstall = ''
      cp -R ${mathjax}/share/mathjax "$out/share/doc/libva/html-out/mathjax"
      mkdir -p "$out/share/licenses/libva"
      cp COPYING "$out/share/licenses/libva/"
    '';

    meta = {
      description = "Video acceleration API with DRM, X11, GLX and Wayland support";
      homepage = "https://github.com/intel/libva";
      license = "MIT";
    };
  }
