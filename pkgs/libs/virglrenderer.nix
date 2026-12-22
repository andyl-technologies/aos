##! VirGL and Venus host graphics renderer
{
  mkMesonPackage,
  fetchurl,
  buildPackages,
  stdenv,
  lib,
  check,
  libdrm,
  libepoxy,
  libglvnd,
  libva,
  libx11,
  mesa,
  vulkan-loader,
}: let
  version = "1.3.0";

  # The test suite links the host check library and only runs in the native
  # check phase. Cross builds skip that phase, so do not configure the tests.
  buildTests =
    if stdenv.isCross
    then "false"
    else "true";
in
  mkMesonPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "virglrenderer";
    inherit version;

    src = fetchurl {
      urls = ["https://gitlab.freedesktop.org/virgl/virglrenderer/-/archive/${version}/virglrenderer-${version}.tar.gz"];
      hash = "sha256-BlvFbonm9jH5YQHNYuugdI5I64iLQ07chuidBTledvM=";
    };

    extraBuildDeps = [
      buildPackages.python3-pyyaml
      check
    ];
    runtimeDeps = [libdrm libepoxy libglvnd libva libx11 mesa vulkan-loader];
    PYTHONPATH = "${buildPackages.meson}/lib/python3/site-packages:${buildPackages.python3-pyyaml}/lib/python3.14/site-packages";

    preConfigure = ''
      # The packaged `meson` wrapper overwrites PYTHONPATH with only meson's
      # own site-packages, hiding PyYAML during `meson setup`.
      mkdir -p .aos-build-tools
      cat > .aos-build-tools/meson <<MESON_SHIM
      #!$CONFIG_SHELL
      exec ${buildPackages.python3}/bin/python3 -m mesonbuild.mesonmain "\$@"
      MESON_SHIM
      chmod 0755 .aos-build-tools/meson
      export PATH="$PWD/.aos-build-tools:$PATH"
    '';

    mesonFlags = [
      "--wrap-mode=nodownload"
      "-Dplatforms=egl,glx"
      "-Dvenus=true"
      "-Dvulkan-dload=false"
      "-Dvideo=true"
      "-Dtests=${buildTests}"
      "-Dunstable-apis=true"
    ];

    checkPhase = ''
      # Check and EGL are loaded dynamically by upstream's test runner.
      # Pin the source-built Mesa vendor and software renderer so the
      # suite exercises EGL without requiring a display or DRM device.
      export LD_LIBRARY_PATH="${check}/lib:${libglvnd}/lib:${mesa}/lib"
      export __EGL_VENDOR_LIBRARY_FILENAMES=${mesa}/share/glvnd/egl_vendor.d/50_mesa.json
      export LIBGL_DRIVERS_PATH=${mesa}/lib/dri
      export LIBGL_ALWAYS_SOFTWARE=1
      export VRENDTEST_USE_EGL_SURFACELESS=1
      ${buildPackages.python3}/bin/python3 -m mesonbuild.mesonmain test -C build --print-errorlogs
    '';

    postInstall = ''
      mkdir -p "$out/share/licenses/virglrenderer"
      cp COPYING "$out/share/licenses/virglrenderer/"
    '';

    meta = {
      description = "VirGL and Venus host graphics renderer with EGL, GLX and video support";
      homepage = "https://gitlab.freedesktop.org/virgl/virglrenderer";
      license = "MIT";
    };
  }
