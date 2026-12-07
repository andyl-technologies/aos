##! python3-pygments — Syntax highlighting library for Python
{
  lib,
  mkDerivation,
  fetchurl,
  python3,
  buildPackages,
}: let
  version = "2.20.0";
  sitePackages = "lib/python3.14/site-packages";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "python3-pygments";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A Python assignment token stream.";
        operation = "Lex the source with Pygments' Python lexer.";
        expected = "The tokens include the name answer and integer literal 42.";
        argv = ["@python@" "probe.py"];
        files = {
          "probe.py" = "import glob\nimport sys\n\nlocations = glob.glob(\"@out@/lib/python*/site-packages\")\nif len(locations) != 1:\n    raise RuntimeError(\"package does not expose one Python site-packages directory\")\nsys.path.insert(0, locations[0])\n\nfrom pygments import lex\nfrom pygments.lexers import PythonLexer\nfrom pygments.token import Name, Number\ntokens = list(lex(\"answer = 42\\n\", PythonLexer()))\nassert (Name, \"answer\") in tokens\nassert (Number.Integer, \"42\") in tokens\n\nprint(\"python3-pygments primary passed\")\n";
        };
        stdout = "python3-pygments primary passed\n";
        stderr = "";
      };
      badInput = {
        input = "A lexer alias that is not registered.";
        operation = "Resolve the unknown alias through get_lexer_by_name.";
        expected = "Pygments rejects the alias by raising ClassNotFound.";
        argv = ["@python@" "probe.py"];
        files = {
          "probe.py" = "import glob\nimport sys\n\nlocations = glob.glob(\"@out@/lib/python*/site-packages\")\nif len(locations) != 1:\n    raise RuntimeError(\"package does not expose one Python site-packages directory\")\nsys.path.insert(0, locations[0])\n\nfrom pygments.lexers import get_lexer_by_name\nfrom pygments.util import ClassNotFound\ntry:\n    get_lexer_by_name(\"qualification-lexer-does-not-exist\")\nexcept ClassNotFound:\n    pass\nelse:\n    raise RuntimeError(\"Pygments accepted an unknown lexer\")\n\nprint(\"python3-pygments rejected invalid input\", file=sys.stderr)\nraise SystemExit(7)\n";
        };
        exitCode = 7;
        stdout = "";
        stderr = "python3-pygments rejected invalid input\n";
      };
    };

    # Keep the exact release until a broader upstream compatibility policy is verified.
    version = "=${version}";

    src = fetchurl {
      urls = ["https://files.pythonhosted.org/packages/source/p/pygments/pygments-${version}.tar.gz"];
      hash = "sha256-Z1fNA3aAU/+Z8wOcGjbWwKoLJjQ4/KsXUgswowOoK18=";
    };

    buildDeps = [buildPackages.python3];
    runtimeDeps = [python3];
    propagatedDeps = [python3];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf "$src"
          cd pygments-${version}
        '';
      }
      {
        name = "install";
        script = ''
          mkdir -p "$out/${sitePackages}" "$out/bin"
          cp -R pygments "$out/${sitePackages}/"
          cat > "$out/bin/pygmentize" <<'PY'
          #!${python3}/bin/python3
          import sys
          sys.path.insert(0, "${builtins.placeholder "out"}/${sitePackages}")
          from pygments.cmdline import main
          raise SystemExit(main(sys.argv))
          PY
          chmod 0755 "$out/bin/pygmentize"
          # Check the installed Python launcher without executing a foreign
          # target interpreter on the build platform.
          ${buildPackages.python3}/bin/python3 "$out/bin/pygmentize" -V
        '';
      }
    ];

    meta = {
      description = "Generic syntax highlighter written in Python";
      homepage = "https://pygments.org/";
      license = "BSD-2-Clause";
      mainProgram = "pygmentize";
    };
  }
