##! Vendor-neutral OpenGL, GLX, EGL, and GLES dispatch libraries
{
  mkMesonPackage,
  fetchurl,
  lib,
  libx11,
  libxext,
  xorgproto,
}: let
  version = "1.7.0";
in
  mkMesonPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "libglvnd";
    inherit version;

    src = fetchurl {
      urls = ["https://gitlab.freedesktop.org/glvnd/libglvnd/-/archive/v${version}/libglvnd-v${version}.tar.gz"];
      hash = "sha256-K24VsGqvtMC24jSBJICMvZspHGRymeqrouMgL1H/Lz0=";
    };

    runtimeDeps = [libx11 libxext xorgproto];
    propagatedDeps = [libx11 libxext xorgproto];

    mesonFlags = [
      "-Dx11=enabled"
      "-Dglx=enabled"
    ];
    # GLX test executables require a running X server. They remain
    # built and belong to the separate display integration check.
    doCheck = true;
    mesonTestFlags = ["--no-suite" "glx"];

    postInstall = ''
      mkdir -p "$out/share/licenses/libglvnd"
      cp include/GL/gl.h include/EGL/eglplatform.h include/KHR/khrplatform.h \
        include/glvnd/GLdispatchABI.h "$out/share/licenses/libglvnd/"
      cp src/util/cJSON/LICENSE "$out/share/licenses/libglvnd/cJSON-LICENSE"
      cp src/util/uthash/LICENSE "$out/share/licenses/libglvnd/uthash-LICENSE"
    '';

    meta = {
      description = "Vendor-neutral OpenGL, GLX, EGL, and GLES dispatch libraries";
      homepage = "https://gitlab.freedesktop.org/glvnd/libglvnd";
      license = "MIT AND Apache-2.0 AND BSD-1-Clause";
    };
  }
