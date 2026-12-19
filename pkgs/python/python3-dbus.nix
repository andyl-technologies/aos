##! python3-dbus — Python bindings for the reference D-Bus implementation
{
  lib,
  mkPythonPackage,
  stdenv,
  buildPackages,
  fetchurl,
  python3,
  bash,
  dbus,
  systemd,
  glib,
}: let
  version = "1.3.2";
  pythonMajorMinor = builtins.head (builtins.match "([0-9]+\\.[0-9]+).*" python3.version);
  isLinuxCross = stdenv.isCross && stdenv.hostPlatform.isLinux;
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;

  # Cross-built Linux tests run their target programs under user-mode
  # emulation; the check phase explains the resulting test policy.
  mesonTestFlags =
    if isLinuxCross
    then ["--timeout-multiplier=20" "--exclude" "import-repeatedly"]
    else ["--timeout-multiplier=10"];
in
  mkPythonPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "python3-dbus";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "The D-Bus signature a{sv} for a string-to-variant dictionary.";
        operation = "Parse and iterate the signature through dbus.Signature.";
        expected = "The signature contains one complete array type and round-trips unchanged.";
        argv = ["@python@" "probe.py"];
        files = {
          "probe.py" = "import glob\nimport sys\n\nlocations = glob.glob(\"@out@/lib/python*/site-packages\")\nif len(locations) != 1:\n    raise RuntimeError(\"package does not expose one site-packages directory\")\nsys.path.insert(0, locations[0])\n\nimport dbus\nsignature = dbus.Signature(\"a{sv}\")\nassert str(signature) == \"a{sv}\"\nassert len(list(signature)) == 1\n\nprint(\"python3-dbus primary passed\")\n";
        };
        stdout = "python3-dbus primary passed\n";
        stderr = "";
      };
      badInput = {
        input = "A D-Bus array signature with no element type.";
        operation = "Parse the incomplete signature through dbus.Signature.";
        expected = "dbus-python raises ValueError.";
        argv = ["@python@" "probe.py"];
        files = {
          "probe.py" = "import glob\nimport sys\n\nlocations = glob.glob(\"@out@/lib/python*/site-packages\")\nif len(locations) != 1:\n    raise RuntimeError(\"package does not expose one site-packages directory\")\nsys.path.insert(0, locations[0])\n\nimport dbus\ntry:\n    dbus.Signature(\"a\")\nexcept ValueError:\n    pass\nelse:\n    raise RuntimeError(\"dbus-python accepted an incomplete signature\")\n\nprint(\"python3-dbus rejected invalid input\", file=sys.stderr)\nraise SystemExit(7)\n";
        };
        exitCode = 7;
        stdout = "";
        stderr = "python3-dbus rejected invalid input\n";
      };
    };

    # Keep the exact release until a broader upstream compatibility policy is verified.
    version = "=${version}";

    src = fetchurl {
      urls = ["https://dbus.freedesktop.org/releases/dbus-python/dbus-python-${version}.tar.gz"];
      hash = "sha256-rWeBkwhhi1BpU3viN/jmjKHH/Mle5KEh/mhFsUGCSPg=";
    };

    buildMode = "meson";
    mesonLibdir = null;
    # dbus-1.pc exposes libsystemd through Requires.private on Linux, including
    # for compile flags, so consumers must provide it while resolving D-Bus.
    extraBuildDeps = [bash dbus glib.dev] ++ lib.optional stdenv.hostPlatform.isLinux systemd;
    pythonDeps = [dbus glib];

    postUnpack = ''
      sed -i '1s|.*|#!${bash}/bin/bash|' test/run-test.sh
      find test -type f -name '*.py' -exec \
        sed -i '1s|^#!.*python.*$|#!${python3}/bin/python3|' {} +
    '';

    preConfigure =
      lib.optionalString stdenv.isCross ''
        # Native Python and D-Bus tools also expose pkg-config files. Resolve
        # the extension's libraries from target metadata before those tools.
        export PKG_CONFIG_PATH="${python3}/lib/pkgconfig:${dbus}/lib/pkgconfig:${glib.dev}/lib/pkgconfig${lib.optionalString stdenv.hostPlatform.isLinux ":${systemd}/lib/pkgconfig"}''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
        # GLib's unversioned linker symlinks live in its development output.
        export LDFLAGS="-L${glib.dev}/lib''${LDFLAGS:+ $LDFLAGS}"
      ''
      + lib.optionalString isDarwinCross ''
        # Meson executes the configured Python to introspect sysconfig, so run
        # native Python with the Darwin target's sysconfigdata module.
        set -- ${python3}/lib/python${pythonMajorMinor}/_sysconfigdata_*.py
        test "$#" -eq 1 && test -f "$1"
        export _PYTHON_SYSCONFIGDATA_NAME="$(basename "$1" .py)"
        export _PYTHON_SYSCONFIGDATA_PATH="${python3}/lib/python${pythonMajorMinor}"
      ''
      + lib.optionalString isLinuxCross ''
        # The embedding test has no interpreter executable from which to
        # locate its standard library. Keep native Python on the build PATH
        # while directing target test processes to the target installation.
        sed -i "/^test_env = environment()/a test_env.set('PYTHONHOME', '${python3}')" \
          test/meson.build
      '';

    mesonFlags =
      [
        "-Dpython=${
          if isDarwinCross
          then buildPackages.python3
          else python3
        }/bin/python3"
        "-Dtests=${
          if isDarwinCross
          then "false"
          else "true"
        }"
        "-Dinstalled_tests=false"
        "-Ddoc=false"
      ]
      ++ lib.optionals isDarwinCross [
        "-Dpython.platlibdir=lib/python${pythonMajorMinor}/site-packages"
        "-Dpython.purelibdir=lib/python${pythonMajorMinor}/site-packages"
      ];

    # Reinitializing Python 100 times can exceed Meson's 30-second default on
    # a loaded native builder; emulated cross builds exclude import-repeatedly
    # and run every other test.
    doCheck = true;
    doCrossCheck = !isDarwinCross;
    inherit mesonTestFlags;

    postInstall =
      lib.optionalString isLinuxCross ''
        # Meson replaces cross-linker RUNPATHs during installation. Target
        # extension modules must locate their own direct library dependencies.
        for extension in "$out/$PYTHON_SITE_PACKAGES/"_dbus*.so; do
          patchelf --add-rpath "${dbus}/lib:${glib}/lib" "$extension"
        done
      ''
      + lib.optionalString (!isDarwinCross) ''
        PYTHONPATH="$out/$PYTHON_SITE_PACKAGES" ${python3}/bin/python3 -c \
          'import dbus; assert dbus.__version__ == "${version}"'
      '';

    meta = {
      description = "Python bindings for the reference D-Bus implementation";
      homepage = "https://dbus.freedesktop.org/doc/dbus-python/";
      license = "MIT";
    };
  }
