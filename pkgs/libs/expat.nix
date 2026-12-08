##! Expat — XML parsing library
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  stdenv,
}: let
  version = "2.8.4";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "expat";
    smokeTest = lib.qualification.cCompileProbe {
      compileFlags = ["-I@out@/include" "-L@out@/lib" "-Wl,-rpath,@out@/lib" "-lexpat"];
      compileStderr = "";
      primary = {
        input = "A well-formed XML document with nested elements.";
        operation = "Parse the complete document with XML_Parse.";
        expected = "The public API returns the expected value and the consumer prints the fixed success line.";
        source = "#include <stdio.h>\n#include <string.h>\n#include <expat.h>\n\nint main(void) {\n    const char document[] = \"<root><value>42</value></root>\";\n    XML_Parser parser = XML_ParserCreate(NULL);\n    if (parser == NULL || XML_Parse(parser, document, (int)strlen(document), XML_TRUE) != XML_STATUS_OK) {\n        XML_ParserFree(parser);\n        return 2;\n    }\n    XML_ParserFree(parser);\n    return puts(\"expat api passed\") == EOF;\n}\n";
        output = "primary-consumer";
        stdout = "expat api passed\n";
      };
      badInput = {
        input = "An XML document whose closing tag does not match its opening tag.";
        operation = "Parse the malformed complete document with XML_Parse.";
        expected = "The public API reports rejection and the consumer exits with the fixed rejection status and diagnostic.";
        source = "#include <stdio.h>\n#include <string.h>\n#include <expat.h>\n\nint main(void) {\n    const char document[] = \"<root><value>42</root>\";\n    XML_Parser parser = XML_ParserCreate(NULL);\n    if (parser == NULL) {\n        return 2;\n    }\n    enum XML_Status status = XML_Parse(parser, document, (int)strlen(document), XML_TRUE);\n    XML_ParserFree(parser);\n    if (status != XML_STATUS_ERROR) {\n        return 3;\n    }\n    fputs(\"expat rejected invalid input\\n\", stderr);\n    return 7;\n}\n";
        output = "bad-input-consumer";
        stderr = "expat rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        "https://github.com/libexpat/libexpat/releases/download/R_${
          builtins.replaceStrings ["."] ["_"] version
        }/expat-${version}.tar.xz"
      ];
      hash = "sha256-ZWrhzI2jtOpRO7TiVPM+YkOTgITA7GI52oczdrCZhac=";
    };

    runtimeDeps = [];
    propagatedDeps = [];

    preConfigure = lib.optionalString (stdenv.isCross && stdenv.hostPlatform.isDarwin) ''
      export CFLAGS="$CFLAGS \
        -ffile-prefix-map=$PWD=. \
        -fdebug-prefix-map=$PWD=."
    '';
    configureFlags = [
      "--enable-shared"
      "--without-docbook"
    ];

    checks = {
      testing,
      self,
      pkgs,
    }: {
      link = testing.mkLinkCheck {
        pname = "lib-expat";
        library = self;
        libs = ["-lexpat"];
        testSource = ''
          #include <expat.h>
          #include <stdio.h>
          int main() {
            printf("expat version: %s\n", XML_ExpatVersion());
            return 0;
          }
        '';
      };
    };

    meta = {
      description = "Expat — XML parsing C library";
      homepage = "https://libexpat.github.io/";
      license = "MIT";
    };
  }
