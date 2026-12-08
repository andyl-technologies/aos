##! python3-markdown — Markdown parser for Python
{
  lib,
  mkPythonPackage,
  fetchurl,
  python3,
}: let
  version = "3.10.2";
in
  mkPythonPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "python3-markdown";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A Markdown heading and emphasized answer.";
        operation = "Render the source through markdown.markdown.";
        expected = "The renderer emits the expected h1 and emphasis elements.";
        argv = ["@python@" "probe.py"];
        files = {
          "probe.py" = "import glob\nimport sys\n\nlocations = glob.glob(\"@out@/lib/python*/site-packages\")\nif len(locations) != 1:\n    raise RuntimeError(\"package does not expose one Python site-packages directory\")\nsys.path.insert(0, locations[0])\n\nimport markdown\nassert markdown.markdown(\"# Result\\n\\n*42*\") == \"<h1>Result</h1>\\n<p><em>42</em></p>\"\n\nprint(\"python3-markdown primary passed\")\n";
        };
        stdout = "python3-markdown primary passed\n";
        stderr = "";
      };
      badInput = {
        input = "An extension module name that cannot be imported.";
        operation = "Configure the renderer with the nonexistent extension.";
        expected = "Markdown rejects configuration by raising ModuleNotFoundError.";
        argv = ["@python@" "probe.py"];
        files = {
          "probe.py" = "import glob\nimport sys\n\nlocations = glob.glob(\"@out@/lib/python*/site-packages\")\nif len(locations) != 1:\n    raise RuntimeError(\"package does not expose one Python site-packages directory\")\nsys.path.insert(0, locations[0])\n\nimport markdown\ntry:\n    markdown.markdown(\"text\", extensions=[\"qualification_extension_does_not_exist\"])\nexcept ModuleNotFoundError:\n    pass\nelse:\n    raise RuntimeError(\"Markdown accepted a missing extension\")\n\nprint(\"python3-markdown rejected invalid input\", file=sys.stderr)\nraise SystemExit(7)\n";
        };
        exitCode = 7;
        stdout = "";
        stderr = "python3-markdown rejected invalid input\n";
      };
    };

    # Python-Markdown permits incompatible changes in minor releases.
    # https://python-markdown.github.io/contributing/#versions
    version = "=${version}";

    src = fetchurl {
      urls = ["https://github.com/Python-Markdown/markdown/archive/refs/tags/${version}.tar.gz"];
      hash = "sha256-n0y1JAlIOVg/2vdIDl2puf6SxFvIxYKGFV4tFLdNTx4=";
    };

    # Build through the declared backend so extension entry points and
    # distribution metadata remain synchronized with upstream.
    buildMode = "wheel";
    postInstall = ''
      mkdir -p "$out/bin"
      cat > "$out/bin/markdown_py" <<PY
      #!${python3}/bin/python3
      import sys
      sys.path.insert(0, "${builtins.placeholder "out"}/$PYTHON_SITE_PACKAGES")
      from markdown.__main__ import run
      run()
      PY
      chmod 0755 "$out/bin/markdown_py"
    '';
    installCheck = ''
      # These import checks execute the installed interpreter on native builds.
      PYTHONPATH="$site" ${python3}/bin/python3 -c \
        'import markdown; assert markdown.markdown("# Title") == "<h1>Title</h1>"'
      # Short extension names resolve through installed entry-point metadata.
      PYTHONPATH="$site" ${python3}/bin/python3 - <<'PY'
      import importlib.metadata
      import markdown

      extensions = importlib.metadata.entry_points(group="markdown.extensions")
      assert {"codehilite", "fenced_code", "toc", "tables"} <= {entry.name for entry in extensions}
      for entry in extensions:
          entry.load()
      rendered = markdown.markdown("# Title\n\n```python\nprint(1)\n```", extensions=["codehilite", "fenced_code", "toc"])
      assert '<h1 id="title">Title</h1>' in rendered
      assert "print(1)" in rendered
      PY
    '';

    meta = {
      description = "Python implementation of the Markdown markup language";
      homepage = "https://python-markdown.github.io/";
      license = "BSD-3-Clause";
      mainProgram = "markdown_py";
    };
  }
