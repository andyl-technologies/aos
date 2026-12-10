##! DocBook transformation frontend and conditional XML filter.
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  buildPackages,
  bash,
  coreutils,
  findutils,
  grep,
  sed,
  util-linux,
  libxml2,
  libxslt,
  docbook-xml,
  docbook-xml-4-2,
  docbook-xsl,
  zip,
}: let
  version = "0.0.29";
  catalogs = "${docbook-xml-4-2}/share/xml/docbook/schema/dtd/4.2/catalog.xml ${docbook-xml}/share/xml/docbook/schema/dtd/4.5/catalog.xml ${docbook-xsl}/share/xml/docbook/stylesheet/catalog.xml";
  runtimeTools = [coreutils findutils grep sed util-linux libxml2 libxslt zip];
  runtimePath = builtins.concatStringsSep ":" (map (package: "${package}/bin") runtimeTools);
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "xmlto";
    smokeTest = lib.qualification.commandProbe {
      primary = {
        input = "A DocBook article containing one title and paragraph.";
        operation = "Transform the article to HTML with the installed xmlto frontend.";
        expected = "The generated HTML contains the title and paragraph.";
        files."probe.xml" = ''
          <?xml version="1.0"?>
          <!DOCTYPE article PUBLIC "-//OASIS//DTD DocBook XML V4.5//EN" "http://www.oasis-open.org/docbook/xml/4.5/docbookx.dtd">
          <article><title>AOS Probe</title><para>The answer is 42.</para></article>
        '';
        artifacts = [];
        steps = [
          {
            argv = ["@out@/bin/xmlto" "html" "probe.xml"];
            exit_code = 0;
          }
          {
            argv = [
              "@python@"
              "-c"
              ''
                from pathlib import Path

                html = Path("index.html").read_text()
                assert "AOS Probe" in html
                assert "The answer is 42." in html
                print("xmlto transformed DocBook article")
              ''
            ];
            exit_code = 0;
            stdout.exact = "xmlto transformed DocBook article\n";
            stderr.exact = "";
          }
        ];
      };
      badInput = {
        input = "An XML article with mismatched tags.";
        operation = "Validate and transform the malformed article.";
        expected = "Xmlto rejects the malformed XML before transformation.";
        files."broken.xml" = "<article><title>Broken</article>\n";
        artifacts = [];
        steps = [
          {
            argv = ["@out@/bin/xmlto" "html" "broken.xml"];
            exit_code = 14;
            observes_rejection = true;
            stdout.exact = "";
          }
        ];
      };
    };
    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";
    src = fetchurl {
      urls = ["https://releases.pagure.org/xmlto/xmlto-${version}.tar.bz2"];
      hash = "08ag445xn2hisk28bxdfmva8ig49czc7lpgqqhk0817ry3ldh030";
    };
    extraBuildDeps = [buildPackages.flex buildPackages.bash buildPackages.util-linux buildPackages.libxslt buildPackages.libxml2];
    runtimeDeps = [bash docbook-xml docbook-xml-4-2 docbook-xsl] ++ runtimeTools;

    autoreconf = true;
    dontDisableStatic = true;
    # Configure-time utilities execute on the builder. Rebind the
    # installed frontend to target tools after documentation generation.
    env = {
      XML_CATALOG_FILES = catalogs;
      XMLTO_BASH_PATH = "${buildPackages.bash}/bin/bash";
      GETOPT = "${buildPackages.util-linux}/bin/getopt";
      XMLLINT = "${buildPackages.libxml2}/bin/xmllint";
      XSLTPROC = "${buildPackages.libxslt}/bin/xsltproc";
    };

    postUnpack = ''
      sed -i '1s|^#!.*|#!${buildPackages.bash}/bin/bash|' xmlif/test/run-test
    '';

    doCheck = true;

    postInstall = ''
      mkdir -p "$out/libexec" "$out/share/licenses/xmlto"
      mv "$out/bin/xmlto" "$out/libexec/xmlto"
      sed -i \
        -e 's|${buildPackages.bash}/bin/bash|${bash}/bin/bash|g' \
        -e 's|${buildPackages.util-linux}/bin/getopt|${util-linux}/bin/getopt|g' \
        -e 's|${buildPackages.libxml2}/bin/xmllint|${libxml2}/bin/xmllint|g' \
        -e 's|${buildPackages.libxslt}/bin/xsltproc|${libxslt}/bin/xsltproc|g' \
        "$out/libexec/xmlto"
      cat > "$out/bin/xmlto" <<EOF_WRAPPER
      #!${bash}/bin/bash
      export PATH="${runtimePath}:\$PATH"
      export XML_CATALOG_FILES="${catalogs}\''${XML_CATALOG_FILES:+ \$XML_CATALOG_FILES}"
      exec "$out/libexec/xmlto" "\$@"
      EOF_WRAPPER
      chmod +x "$out/bin/xmlto"
      cp COPYING "$out/share/licenses/xmlto/"
    '';
    meta = {
      description = "Convert XML documents using DocBook stylesheets and format processors";
      homepage = "https://pagure.io/xmlto";
      license = "GPL-2.0-or-later";
      mainProgram = "xmlto";
    };
  }
