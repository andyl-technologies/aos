##! python3-pyparsing — Declarative text parsers and syntax diagrams
{
  lib,
  mkPythonPackage,
  fetchurl,
  buildPackages,
  python3-jinja2,
  python3-railroad-diagrams,
}: let
  installCheck = ''
    # Preserve the optional diagram API and its actual dependencies rather
    # than packaging only the parser subset used by a particular generator.
    PYTHONPATH="$site:${buildPackages.python3-jinja2}/$PYTHON_SITE_PACKAGES:${buildPackages.python3-markupsafe}/$PYTHON_SITE_PACKAGES:${buildPackages.python3-railroad-diagrams}/$PYTHON_SITE_PACKAGES" \
      ${buildPackages.python3}/bin/python3 -P - <<'PYTHON'
    import importlib.metadata
    import pyparsing
    import pyparsing.diagram

    assert importlib.metadata.version("pyparsing") == "3.3.3"
    assert pyparsing.Word(pyparsing.alphas).parse_string("token")[0] == "token"
    PYTHON
  '';
in
  mkPythonPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;

    pname = "python3-pyparsing";
    version = "3.3.3";

    src = fetchurl {
      urls = [
        "https://files.pythonhosted.org/packages/e4/11/b213bebff182584360cb8d17c72c1677fec5c5c228de439e63bcf8ab1c8f/pyparsing-3.3.3.tar.gz"
      ];
      hash = "928ae7e20211f3b6f3915a72f06a0cfd29ab9d24279dd6346b6b1a7146397d36";
    };

    extraBuildDeps = [
      buildPackages.python3-jinja2
      buildPackages.python3-markupsafe
      buildPackages.python3-railroad-diagrams
    ];
    pythonDeps = [python3-jinja2 python3-railroad-diagrams];

    doCrossCheck = true;
    checkPhase = ''
      ${buildPackages.python3}/bin/python3 -m unittest tests.test_simple_unit
    '';

    installModules = ["pyparsing"];
    licenseFiles = ["LICENSE"];
    distInfo = {
      name = "pyparsing";
      fromPkgInfo = true;
      licenseFile = "LICENSE";
    };
    inherit installCheck;
    crossInstallCheck = installCheck;

    meta = {
      description = "Declarative text parsing and railroad syntax diagrams";
      homepage = "https://github.com/pyparsing/pyparsing";
      license = "MIT";
    };
  }
