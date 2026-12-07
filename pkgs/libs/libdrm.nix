##! Userspace kernel DRM interfaces and driver libraries
{
  mkMesonPackage,
  fetchurl,
  buildPackages,
  lib,
  libpciaccess,
}: let
  version = "2.4.124";
in
  mkMesonPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "libdrm";
    inherit version;

    src = fetchurl {
      urls = ["https://dri.freedesktop.org/libdrm/libdrm-${version}.tar.xz"];
      hash = "sha256-rDYpP2HKSq+vSxaip6//MSqk9cN8n715fenjwIY8o3k=";
    };

    extraBuildDeps = [buildPackages.docutils];
    runtimeDeps = [libpciaccess];
    propagatedDeps = [libpciaccess];

    mesonFlags = ["-Dman-pages=enabled"];
    # Compile the upstream tests for every target. Execution requires a
    # native package; DRM device tests cannot use an implicit host runner.
    doCheck = true;

    postInstall = ''
      mkdir -p "$out/share/licenses/libdrm"
      cp xf86drm.h xf86drmMode.h "$out/share/licenses/libdrm/"
    '';

    meta = {
      description = "Userspace kernel DRM interfaces and driver libraries";
      homepage = "https://gitlab.freedesktop.org/mesa/drm";
      license = "MIT";
    };
  }
