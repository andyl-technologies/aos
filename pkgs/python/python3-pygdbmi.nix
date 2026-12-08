##! python3-pygdbmi — GDB machine-interface parser for Python
{
  lib,
  mkPythonPackage,
  fetchurl,
  buildPackages,
}: let
  version = "0.11.0.0";
  installCheck = ''
    PYTHONPATH="$site" ${buildPackages.python3}/bin/python3 - <<'PYTHON'
    import importlib.metadata
    import pygdbmi.gdbcontroller

    assert importlib.metadata.version("pygdbmi") == "${version}"
    PYTHON
  '';
in
  mkPythonPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;

    pname = "python3-pygdbmi";
    inherit version;

    src = fetchurl {
      urls = [
        "https://files.pythonhosted.org/packages/source/p/pygdbmi/pygdbmi-${version}.tar.gz"
      ];
      hash = "sha256-eihr4vzyVlDZ9m4RrcRulyzweKRmhkpwDNRHOa0mH7A=";
    };

    installModules = ["pygdbmi"];
    distInfo = {
      name = "pygdbmi";
      licenseFile = "LICENSE";
      topLevel = "pygdbmi";
      metadata = ''
        Metadata-Version: 2.1
        Name: pygdbmi
        Version: ${version}
        License: MIT
      '';
    };
    inherit installCheck;
    crossInstallCheck = installCheck;

    meta = {
      description = "GDB machine-interface parser for Python";
      homepage = "https://github.com/cs01/pygdbmi";
      license = "MIT";
    };
  }
