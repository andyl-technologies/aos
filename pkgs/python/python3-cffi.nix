##! python3-cffi — Foreign-function interface for Python
{
  mkPythonPackage,
  fetchurl,
  buildPackages,
  python3,
  pkg-config,
  libffi,
  python3-pycparser,
  lib,
}: let
  version = "2.1.1";
in
  mkPythonPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;

    pname = "python3-cffi";
    inherit version;

    src = fetchurl {
      urls = [
        "https://files.pythonhosted.org/packages/source/c/cffi/cffi-${version}.tar.gz"
      ];
      hash = "sha256-3TH1LqEIZRO7nfMPj87puJGDI64Gej1beLyCagAHEr4=";
    };

    buildMode = "setuptools";
    crossExtension = true;
    buildPythonDeps = [buildPackages.python3-pycparser];
    extraBuildDeps = [pkg-config];
    pythonDeps = [libffi python3-pycparser];

    postPatch = ''
      # Setuptools 75 predates the string form of PEP 639 licenses.
      sed -i 's/license = "MIT-0"/license = { text = "MIT-0" }/' pyproject.toml
      sed -i '/^license-files =/d' pyproject.toml
    '';

    installCheck = ''
      PYTHONPATH="$site:${python3-pycparser}/$PYTHON_SITE_PACKAGES" \
        ${python3}/bin/python3 -c \
          'from cffi import FFI; assert FFI().typeof("int").cname == "int"'
    '';
    # A foreign extension cannot be imported on the builder; check that the
    # backend was installed under the target interpreter's ABI suffix instead.
    crossInstallCheck = ''
      suffix=$(
        ${buildPackages.python3}/bin/python3 -c \
          'import sysconfig; print(sysconfig.get_config_var("EXT_SUFFIX"))'
      )
      test -f "$site/_cffi_backend$suffix"
    '';

    meta = {
      description = "Foreign-function interface for calling C code from Python";
      homepage = "https://cffi.readthedocs.io/";
      license = "MIT-0";
    };
  }
