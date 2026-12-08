##! jinja2 Python module built from its source distribution.
{
  lib,
  mkPythonPackage,
  fetchurl,
  buildPackages,
  python3-markupsafe,
}:
mkPythonPackage {
  platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
  pname = "python3-jinja2";
  smokeTest = lib.qualification.pythonScriptProbe {
    primary = {
      input = "A template variable containing HTML markup.";
      operation = "Render the template with Jinja2 autoescaping enabled.";
      expected = "The markup is escaped in the rendered output.";
      script = ''
        from jinja2 import Environment

        template = Environment(autoescape=True).from_string("Hello {{ name }}")
        assert template.render(name="<AOS>") == "Hello &lt;AOS&gt;"
        print("jinja2 escaped template passed")
      '';
      stdout = "jinja2 escaped template passed\n";
    };
    badInput = {
      input = "A template with an unterminated expression.";
      operation = "Parse the malformed template through Jinja2.";
      expected = "Jinja2 rejects it with TemplateSyntaxError.";
      script = ''
        from jinja2 import Environment, TemplateSyntaxError

        try:
            Environment().from_string("{{ name")
        except TemplateSyntaxError:
            print("jinja2 rejected malformed template")
        else:
            raise SystemExit(1)
      '';
      exitCode = 0;
      stdout = "jinja2 rejected malformed template\n";
      stderr = "";
    };
  };
  # Pallets feature releases can remove previously deprecated public APIs.
  # https://palletsprojects.com/versions
  version = "=3.1.6";
  src = fetchurl {
    urls = ["https://files.pythonhosted.org/packages/df/bf/f7da0350254c0ed7c72f3e33cef02e048281fec7ecec5f032d4aac52226b/jinja2-3.1.6.tar.gz"];
    hash = "0137fb05990d35f1275a587e9aee6d56da821fc83491a0fb838183be43f66d6d";
  };
  pythonDeps = [python3-markupsafe];
  installModules = ["src/jinja2"];
  licenseFiles = ["LICENSE.txt"];
  # Publish the sdist's core metadata so importlib.metadata consumers,
  # such as ansible-core's version check, can find the distribution.
  distInfo = {
    name = "jinja2";
    fromPkgInfo = true;
    licenseFile = "LICENSE.txt";
    installer = true;
  };
  installCheck = ''
    PYTHONPATH="$site" ${buildPackages.python3}/bin/python3 -c \
      'import importlib.metadata; assert importlib.metadata.version("jinja2") == "3.1.6"'
  '';
  crossInstallCheck = ''
    PYTHONPATH="$site" ${buildPackages.python3}/bin/python3 -c \
      'import importlib.metadata; assert importlib.metadata.version("jinja2") == "3.1.6"'
  '';
  meta = {
    description = "jinja2 Python module";
    homepage = "https://pypi.org/project/jinja2/";
    license = "BSD-3-Clause";
  };
}
