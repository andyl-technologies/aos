##! packaging — Core Python package-version and metadata utilities
{
  lib,
  mkPythonPackage,
  fetchurl,
  buildPackages,
}: let
  version = "26.3";
  verifyInstalled = ''
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$site" ${buildPackages.python3}/bin/python3 -c \
      'import packaging; assert packaging.__version__ == "${version}"'
  '';
in
  mkPythonPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "packaging";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "The normalized version text 1.2.3 and a lower prerelease.";
        operation = "Parse and compare both values through packaging.version.Version.";
        expected = "Version ordering places 1.2.3 after 1.2.3rc1.";
        argv = ["@python@" "probe.py"];
        files = {
          "probe.py" = "import glob\nimport sys\n\nlocations = glob.glob(\"@out@/lib/python*/site-packages\")\nif len(locations) != 1:\n    raise RuntimeError(\"package does not expose one site-packages directory\")\nsys.path.insert(0, locations[0])\n\nfrom packaging.version import Version\nassert Version(\"1.2.3\") > Version(\"1.2.3rc1\")\nassert str(Version(\"01.2.3\")) == \"1.2.3\"\n\nprint(\"packaging primary passed\")\n";
        };
        stdout = "packaging primary passed\n";
        stderr = "";
      };
      badInput = {
        input = "A version string containing no valid release segment.";
        operation = "Parse the malformed value through Version.";
        expected = "packaging raises InvalidVersion.";
        argv = ["@python@" "probe.py"];
        files = {
          "probe.py" = "import glob\nimport sys\n\nlocations = glob.glob(\"@out@/lib/python*/site-packages\")\nif len(locations) != 1:\n    raise RuntimeError(\"package does not expose one site-packages directory\")\nsys.path.insert(0, locations[0])\n\nfrom packaging.version import InvalidVersion, Version\ntry:\n    Version(\"qualification is not a version\")\nexcept InvalidVersion:\n    pass\nelse:\n    raise RuntimeError(\"packaging accepted an invalid version\")\n\nprint(\"packaging rejected invalid input\", file=sys.stderr)\nraise SystemExit(7)\n";
        };
        exitCode = 7;
        stdout = "";
        stderr = "packaging rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        "https://files.pythonhosted.org/packages/source/p/packaging/packaging-${version}.tar.gz"
      ];
      hash = "sha256-lO3CVkJK84di6zEwbu0ovrnw78UKiDdJLJ1v1gBK7Xk=";
    };

    installModules = ["src/packaging"];
    distInfo = {
      name = "packaging";
      metadata = ''
        Metadata-Version: 2.4
        Name: packaging
        Version: ${version}
        Requires-Python: >=3.9
      '';
      installer = true;
    };

    postInstall = ''
      cp LICENSE LICENSE.APACHE LICENSE.BSD "$site/packaging-${version}.dist-info/"
    '';

    installCheck = verifyInstalled;
    crossInstallCheck = verifyInstalled;

    meta = {
      description = "Core utilities for Python package versions and metadata";
      homepage = "https://packaging.pypa.io/";
      license = "Apache-2.0 OR BSD-2-Clause";
    };
  }
