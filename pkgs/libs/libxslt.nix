##! libxslt — XSLT processing library (includes xsltproc)
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  libxml2,
  bash,
  stdenv,
}: let
  version = "1.1.45";
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "libxslt";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "An XML answer element and an XSLT stylesheet selecting its text.";
        operation = "Transform the document into plain text through xsltproc.";
        expected = "The output artifact contains the exact selected value 42.";
        argv = ["@out@/bin/xsltproc" "-o" "answer.txt" "transform.xsl" "input.xml"];
        files = {
          "input.xml" = "<root><answer>42</answer></root>\n";
          "transform.xsl" = "<xsl:stylesheet version=\"1.0\"\n  xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">\n  <xsl:output method=\"text\"/>\n  <xsl:template match=\"/\"><xsl:value-of select=\"root/answer\"/><xsl:text>&#10;</xsl:text></xsl:template>\n</xsl:stylesheet>\n";
        };
        artifacts = [
          {
            path = "answer.txt";
            text = "42\n";
          }
        ];
        stdout = "";
        stderr = "";
      };
      badInput = {
        input = "An XSLT stylesheet with an unclosed template element.";
        operation = "Parse and apply the malformed stylesheet through xsltproc.";
        expected = "xsltproc exits with its stylesheet parse-error status.";
        argv = ["@out@/bin/xsltproc" "invalid.xsl" "input.xml"];
        files = {
          "input.xml" = "<root/>\n";
          "invalid.xsl" = "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">\n  <xsl:template match=\"/\">\n</xsl:stylesheet>\n";
        };
        exitCode = 4;
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://download.gnome.org/sources/libxslt/${builtins.concatStringsSep "." (builtins.genList (i: builtins.elemAt (builtins.splitVersion version) i) 2)}/libxslt-${version}.tar.xz"
      ];
      hash = "sha256-ms/mhBnE0GpFxVAyGzISdi2S9BRlBiyk6hnmMu5dIW4=";
    };

    runtimeDeps = [libxml2] ++ lib.optional stdenv.hostPlatform.isDarwin bash;

    preConfigure = lib.optionalString isDarwinCross ''
      export CFLAGS="$CFLAGS -ffile-prefix-map=$PWD=. -fdebug-prefix-map=$PWD=."

      # xml2-config is installed for the target. Its prefix data is
      # correct, but configure must interpret it with a native shell.
      mkdir -p .aos-build-tools
      cat > .aos-build-tools/xml2-config <<EOF
      #!$CONFIG_SHELL
      exec "$CONFIG_SHELL" ${libxml2}/bin/xml2-config "\$@"
      EOF
      chmod +x .aos-build-tools/xml2-config
      export XML_CONFIG="$PWD/.aos-build-tools/xml2-config"
    '';

    configureFlags = [
      "--enable-shared"
      "--with-libxml-prefix=${libxml2}"
      "--without-python"
      "--without-crypto"
    ];

    postInstall = lib.optionalString stdenv.hostPlatform.isDarwin ''
      sed -i "1s|^#!.*|#!${bash}/bin/bash|" "$out/bin/xslt-config"
    '';

    meta = {
      description = "libxslt — XSLT C library (includes xsltproc)";
      homepage = "https://gitlab.gnome.org/GNOME/libxslt";
      license = "MIT";
    };
  }
