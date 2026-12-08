##! python3-pycparser — C parser implemented in Python
{
  lib,
  mkPythonPackage,
  fetchurl,
  buildPackages,
}: let
  version = "3.0";
  installCheck = ''
    PYTHONPATH="$site" ${buildPackages.python3}/bin/python3 -c \
      'from pycparser import c_parser; c_parser.CParser().parse("int value;")'
  '';
in
  mkPythonPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;

    pname = "python3-pycparser";
    inherit version;

    src = fetchurl {
      urls = [
        "https://files.pythonhosted.org/packages/source/p/pycparser/pycparser-${version}.tar.gz"
      ];
      hash = "sha256-YA9J0hcwSlkCrDw34Sgcn+lOTQSJ3mQ6lQTFzf38ayk=";
    };

    buildMode = "setuptools";
    postPatch = ''
      # Setuptools 75 predates the string form of PEP 639 licenses.
      sed -i 's/license = "BSD-3-Clause"/license = { text = "BSD-3-Clause" }/' pyproject.toml
      sed -i '/^license-files =/d' pyproject.toml
    '';
    inherit installCheck;
    crossInstallCheck = installCheck;

    meta = {
      description = "C parser implemented in Python";
      homepage = "https://github.com/eliben/pycparser";
      license = "BSD-3-Clause";
    };
  }
