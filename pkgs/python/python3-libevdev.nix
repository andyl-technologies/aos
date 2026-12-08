##! Python bindings for the AOS input device library.
{
  lib,
  mkPythonPackage,
  fetchurl,
  python3,
  libevdev,
}: let
  version = "0.13.1";
  pythonMajorMinor = builtins.head (builtins.match "([0-9]+\\.[0-9]+).*" python3.version);
  sitePackages = "lib/python${pythonMajorMinor}/site-packages";
  probeScript = ''
    import sys

    sys.path.insert(0, sys.argv[1])
    import libevdev

    if sys.argv[2] == "invalid":
        try:
            libevdev.Device(fd=-1)
        except libevdev.InvalidFileError:
            print("python3-libevdev rejected invalid descriptor")
        else:
            raise SystemExit(1)
    else:
        device = libevdev.Device()
        device.name = "AOS input capability"
        device.enable(libevdev.EV_KEY.KEY_A)
        assert device.has(libevdev.EV_KEY.KEY_A)
        assert not device.has(libevdev.EV_KEY.KEY_B)
        print("python3-libevdev event descriptor passed")
  '';
in
  mkPythonPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "python3-libevdev";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "An in-memory input device with one enabled key.";
        operation = "Use the installed Python binding to configure and inspect the device.";
        expected = "The enabled key is present and a different key is absent.";
        argv = ["@python@" "-c" probeScript "@out@/${sitePackages}" "valid"];
        stdout = "python3-libevdev event descriptor passed\n";
        stderr = "";
      };
      badInput = {
        input = "An invalid input-device file descriptor.";
        operation = "Construct a device through the installed Python binding.";
        expected = "The binding rejects it with InvalidFileError.";
        argv = ["@python@" "-c" probeScript "@out@/${sitePackages}" "invalid"];
        exitCode = 0;
        stdout = "python3-libevdev rejected invalid descriptor\n";
        stderr = "";
      };
    };
    # Keep the exact release until a broader upstream compatibility policy is verified.
    version = "=${version}";
    src = fetchurl {
      urls = ["https://files.pythonhosted.org/packages/86/ff/4f8ab38330965168be742b772bcd151a7a052ea17b2481c43a607875d4ed/libevdev-${version}.tar.gz"];
      hash = "13ay87cyka8hlyaid7mxwcw91fpsfdmws5qirfg7nxh12k6njcyw";
    };
    pythonDeps = [libevdev];
    postUnpack = ''
      # ctypes must resolve the packaged library without an ambient loader path.
      sed -i 's|ctypes.CDLL("libevdev.so.2"|ctypes.CDLL("${libevdev}/lib/libevdev.so.2"|g' libevdev/_clib.py
    '';
    installModules = ["libevdev"];
    licenseFiles = ["COPYING"];
    distInfo = {
      name = "libevdev";
      fromPkgInfo = true;
    };
    installCheck = ''
      PYTHONPATH="$site" ${python3}/bin/python3 - <<'PY'
      import libevdev

      assert libevdev.EV_KEY.KEY_A.value == 30
      device = libevdev.Device()
      device.name = "AOS input capability check"
      device.enable(libevdev.EV_KEY.KEY_A)
      assert device.has(libevdev.EV_KEY.KEY_A)
      assert not device.has(libevdev.EV_KEY.KEY_B)
      PY
    '';
    meta = {
      description = "Python bindings for libevdev input devices";
      homepage = "https://gitlab.freedesktop.org/libevdev/python-libevdev";
      license = "MIT";
    };
  }
