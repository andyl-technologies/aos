##! Python YAML parser and emitter with the libyaml acceleration module
{
  mkPythonPackage,
  fetchurl,
  buildPackages,
  libyaml,
  lib,
}: let
  version = "6.0.3";
in
  mkPythonPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;

    pname = "python3-pyyaml";
    inherit version;

    src = fetchurl {
      urls = ["https://files.pythonhosted.org/packages/source/p/pyyaml/pyyaml-${version}.tar.gz"];
      hash = "sha256-12YjNzQh3yL7TPiBcCDLt+8VxyW51eRfF+GJv8OEGQ8=";
    };

    buildMode = "setuptools";
    crossExtension = true;
    setupFlags = ["--with-libyaml"];
    buildPythonDeps = [buildPackages.cython];
    pythonDeps = [libyaml];
    PYYAML_FORCE_CYTHON = "1";
    licenseFiles = ["LICENSE"];

    checkPhase = ''
      PYTHONPATH="$out/$PYTHON_SITE_PACKAGES" \
        ${buildPackages.python3}/bin/python3 -c \
        'import yaml; assert yaml.__with_libyaml__; assert yaml.load("graphics: true", Loader=yaml.CSafeLoader) == {"graphics": True}'
    '';

    meta = {
      description = "YAML parser and emitter for Python, accelerated by libyaml";
      homepage = "https://pyyaml.org/";
      license = "MIT";
    };
  }
