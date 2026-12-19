##! gtk-doc — Documentation generator for GObject-based libraries
{
  lib,
  mkMesonPackage,
  fetchurl,
  stdenv,
  buildPackages,
  gettext,
  python3,
  bash,
  python3-lxml,
  python3-pygments,
  libxslt,
  docbook-xml,
  docbook-xsl,
}: let
  version = "1.36.1";
  pythonMajorMinor = builtins.head (builtins.match "([0-9]+\\.[0-9]+).*" python3.version);
  sitePackages = "lib/python${pythonMajorMinor}/site-packages";
  buildPython =
    if stdenv.isCross
    then buildPackages.python3
    else python3;
  buildLxml =
    if stdenv.isCross
    then buildPackages.python3-lxml
    else python3-lxml;
  buildPygments =
    if stdenv.isCross
    then buildPackages.python3-pygments
    else python3-pygments;
  buildPythonMajorMinor = builtins.head (builtins.match "([0-9]+\\.[0-9]+).*" buildPython.version);
  buildSitePackages = "lib/python${buildPythonMajorMinor}/site-packages";
  buildPythonPath = "${buildLxml}/${buildSitePackages}:${buildPygments}/${buildSitePackages}";
in
  mkMesonPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "gtk-doc";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "A public C header containing one documented function declaration.";
        operation = "Scan the header and inspect gtk-doc's declaration inventory.";
        expected = "Gtk-doc records the public function in the generated declaration list.";
        script = "import pathlib, subprocess\nresult = subprocess.run([\"@out@/bin/gtkdoc-scan\", \"--module=probe\", \"--source-dir=.\"], capture_output=True)\nassert result.returncode == 0, result.stderr\ndeclarations = pathlib.Path(\"probe-decl-list.txt\").read_text()\nassert \"probe_answer\" in declarations\nprint(\"gtk-doc operation passed\")\n";
        files = {
          "probe.h" = "/**\n * probe_answer:\n *\n * Returns: the answer\n */\nint probe_answer(void);\n";
        };
        stdout = "gtk-doc operation passed\n";
      };
      badInput = {
        input = "A gtkdoc-scan option that is not defined.";
        operation = "Invoke the scanner with the unknown option.";
        expected = "Gtk-doc rejects the unknown option before scanning sources.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/gtkdoc-scan\", \"--aos-invalid-option\"], capture_output=True)\nif result.returncode == 0:\n    raise SystemExit(2)\nsys.stderr.write(\"gtk-doc rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "gtk-doc rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://gitlab.gnome.org/GNOME/gtk-doc/-/archive/${version}/gtk-doc-${version}.tar.gz"
      ];
      hash = "sha256-nl9t0hLKLDG9DugEupZy8A0wytEsA/mrqdFen3QTTcQ=";
    };

    extraBuildDeps = [
      gettext
      buildPython
      buildLxml
      buildPygments
      libxslt
      docbook-xml
      docbook-xsl
    ];
    runtimeDeps = [
      python3
      bash
      python3-lxml
      python3-pygments
      libxslt
      docbook-xml
      docbook-xsl
    ];
    propagatedDeps = [python3-lxml python3-pygments docbook-xml docbook-xsl];

    mesonLibdir = null;
    preConfigure = ''
      mkdir -p .aos-build-tools
      cat > .aos-build-tools/python3 <<EOF
      #!$CONFIG_SHELL
      export PYTHONPATH="${buildPythonPath}''${PYTHONPATH:+:\$PYTHONPATH}"
      exec ${buildPython}/bin/python3 "\$@"
      EOF
      chmod 0755 .aos-build-tools/python3
      export PATH="$PWD/.aos-build-tools:$PATH"
      export PYTHONPATH="${buildPythonPath}''${PYTHONPATH:+:$PYTHONPATH}"
      export XML_CATALOG_FILES="${docbook-xml}/share/xml/docbook/schema/dtd/4.5/catalog.xml ${docbook-xsl}/share/xml/docbook/stylesheet/catalog.xml"
    '';
    mesonFlags = [
      "-Dtests=false"
      "-Dyelp_manual=false"
    ];
    postInstall =
      ''
        mkdir -p "$out/libexec/gtk-doc"
        cat > "$out/libexec/gtk-doc/python3" <<'EOF'
        #!${bash}/bin/bash
        export PYTHONPATH=${python3-lxml}/${sitePackages}:${python3-pygments}/${sitePackages}
        export XML_CATALOG_FILES="${docbook-xml}/share/xml/docbook/schema/dtd/4.5/catalog.xml ${docbook-xsl}/share/xml/docbook/stylesheet/catalog.xml"
        exec ${python3}/bin/python3 "$@"
        EOF
        chmod 0755 "$out/libexec/gtk-doc/python3"
        find "$out/bin" -type f | while read file; do
          if head -1 "$file" | grep -q 'python3$'; then
            sed -i '1s|.*|#!${builtins.placeholder "out"}/libexec/gtk-doc/python3|' "$file"
          fi
        done
        sed -i '1s|.*|#!${bash}/bin/bash|' "$out/bin/gtkdocize"
      ''
      + lib.optionalString (!stdenv.isCross) ''
        "$out/bin/gtkdoc-scan" --version
      '';

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-gtk-doc";
        tool = self;
        command = "gtkdoc-scan --version && gtkdoc-mkhtml --version";
      };
    };

    meta = {
      description = "Tools for extracting documentation from GObject-based C libraries";
      homepage = "https://gitlab.gnome.org/GNOME/gtk-doc";
      license = "GPL-2.0-or-later";
      mainProgram = "gtkdoc-scan";
    };
  }
