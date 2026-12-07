##! python3-dnspython — DNS toolkit for Python
{
  lib,
  mkPythonPackage,
  fetchurl,
  buildPackages,
}: let
  version = "2.8.0";
in
  mkPythonPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;

    pname = "python3-dnspython";
    inherit version;

    src = fetchurl {
      urls = ["https://github.com/rthalley/dnspython/archive/refs/tags/v${version}.tar.gz"];
      hash = "sha256-iyHGS9eA1GGqlsXggtt4U3xnWBO1jvV1MFaQemAu8s4=";
    };

    installModules = ["dns"];
    installCheck = ''
      PYTHONPATH="$site" ${buildPackages.python3}/bin/python3 -c \
        'import dns; assert dns.__version__ == "${version}"'
    '';
    crossInstallCheck = ''
      PYTHONPATH="$site" ${buildPackages.python3}/bin/python3 -c \
        'import dns; assert dns.__version__ == "${version}"'
    '';

    meta = {
      description = "DNS toolkit for Python";
      homepage = "https://www.dnspython.org/";
      license = "ISC";
    };
  }
