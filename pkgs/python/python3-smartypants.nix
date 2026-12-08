##! smartypants Python module built from its source distribution.
{
  lib,
  mkPythonPackage,
  fetchurl,
  python3,
}:
mkPythonPackage {
  platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
  pname = "python3-smartypants";
  smokeTest = lib.qualification.commandProbe {
    primary = {
      input = "Quoted text with a double hyphen.";
      operation = "Transform the text through the installed smartypants module.";
      expected = "Quotes and the dash become typographic HTML entities.";
      files = {};
      artifacts = [];
      steps = [
        {
          argv = [
            "@python@"
            "-c"
            ''
              from smartypants import smartypants

              assert smartypants('"Hello" -- AOS') == "&#8220;Hello&#8221; &#8212; AOS"
              print("smartypants typography passed")
            ''
          ];
          exit_code = 0;
          stdout.exact = "smartypants typography passed\n";
          stderr.exact = "";
        }
        {
          argv = ["@out@/bin/smartypants"];
          stdin = "\"Hello\" -- AOS\n";
          exit_code = 0;
          stdout.exact = "&#8220;Hello&#8221; &#8212; AOS\n";
          stderr.exact = "";
        }
      ];
    };
    badInput = {
      input = "A non-text value.";
      operation = "Pass the value to the installed smartypants module.";
      expected = "The module rejects it with TypeError.";
      files = {};
      artifacts = [];
      steps = [
        {
          argv = [
            "@python@"
            "-c"
            ''
              from smartypants import smartypants

              try:
                  smartypants(None)
              except TypeError:
                  print("smartypants rejected non-text input")
              else:
                  raise SystemExit(1)
            ''
          ];
          exit_code = 0;
          observes_rejection = true;
          stdout.exact = "smartypants rejected non-text input\n";
          stderr.exact = "";
        }
      ];
    };
  };
  # Keep the exact release until a broader upstream compatibility policy is verified.
  version = "=2.0.2";
  src = fetchurl {
    urls = ["https://files.pythonhosted.org/packages/6c/8f/a033f78196d9467b402d100ec40b95166d43fa2642693f23f771473d8195/smartypants-2.0.2.tar.gz"];
    hash = "39d64ce1d7cc6964b698297bdf391bc12c3251b7f608e6e55d857cd7c5f800c6";
  };
  installModules = ["smartypants.py"];
  licenseFiles = ["COPYING"];
  postInstall = ''
    mkdir -p "$out/bin"
    cp smartypants "$out/bin/smartypants"
    sed -i '1c#!${python3}/bin/python3' "$out/bin/smartypants"
    sed -i "/^import sys$/a sys.path.insert(0, \"${builtins.placeholder "out"}/$PYTHON_SITE_PACKAGES\")" "$out/bin/smartypants"
    chmod +x "$out/bin/smartypants"
  '';
  meta = {
    description = "smartypants Python module";
    homepage = "https://pypi.org/project/smartypants/";
    license = "BSD-3-Clause";
  };
}
