##! distlib — Low-level Python packaging library
{
  lib,
  mkPythonPackage,
  fetchurl,
}: let
  version = "0.3.9";
in
  mkPythonPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "distlib";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "A distribution name requiring canonical package-name normalization.";
        operation = "Import distlib from the package output and normalize the name through its public utility API.";
        expected = "Distlib converts runs of punctuation to the canonical hyphenated lowercase name.";
        script = "import pathlib, sys\nmodule = next(pathlib.Path(\"@out@\").rglob(\"distlib/__init__.py\"))\nsys.path.insert(0, str(module.parent.parent))\nfrom distlib.util import normalize_name\nassert normalize_name(\"AOS.Sample_Package\") == \"aos-sample-package\"\nprint(\"distlib api passed\")\n";
        stdout = "distlib api passed\n";
      };
      badInput = {
        input = "A version string containing spaces and no valid release segment.";
        operation = "Construct a normalized version through distlib's version API.";
        expected = "Distlib rejects the invalid normalized-version syntax.";
        script = "import pathlib, sys\nmodule = next(pathlib.Path(\"@out@\").rglob(\"distlib/__init__.py\"))\nsys.path.insert(0, str(module.parent.parent))\nfrom distlib.version import NormalizedVersion, UnsupportedVersionError\ntry:\n    NormalizedVersion(\"not a version\")\nexcept UnsupportedVersionError:\n    sys.stderr.write(\"distlib rejected invalid input\\n\")\n    raise SystemExit(7)\nraise SystemExit(2)\n";
        stderr = "distlib rejected invalid input\n";
      };
    };

    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://files.pythonhosted.org/packages/source/d/distlib/distlib-${version}.tar.gz"
      ];
      hash = "sha256-pg8g3qZGuKM/Pndy903AstB3LSg37hNCoAZFyB7flAM=";
    };

    installModules = ["distlib"];
    distInfo = {
      name = "distlib";
      installer = true;
      topLevel = "distlib";
    };

    meta = {
      description = "distlib — low-level Python packaging library";
      homepage = "https://distlib.readthedocs.io/";
      license = "Python-2.0";
    };
  }
