##! X Display Manager Control Protocol library and specification.
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  buildPackages,
  xorgproto,
  docbook-xml-4-3,
  docbook-xsl,
}: let
  mkXorgPackage = import ./_xorg-package.nix {
    inherit lib mkAutotoolsPackage fetchurl buildPackages;
  };
  probeSource = ''
    #include <stdio.h>
    #include <string.h>
    #include <X11/Xdmcp.h>

    int main(int argc, char **argv) {
        BYTE bytes[2] = {0};
        XdmcpBuffer buffer = {bytes, 2, 0, 0};
        CARD16 value = 0;

        if (argc > 1 && strcmp(argv[1], "bad") == 0) {
            buffer.count = 1;
            if (XdmcpReadCARD16(&buffer, &value)) return 2;
            puts("libxdmcp rejected truncated field");
            return 0;
        }

        if (!XdmcpWriteCARD16(&buffer, 0x1234)) return 3;
        buffer.count = buffer.pointer;
        buffer.pointer = 0;
        if (!XdmcpReadCARD16(&buffer, &value) || value != 0x1234) return 4;
        puts("libxdmcp field round trip passed");
        return 0;
    }
  '';
  compileProbe = {
    argv = [
      "@cc@"
      "-I@out@/include"
      "probe.c"
      "-L@out@/lib"
      "-Wl,-rpath,@out@/lib"
      "-lXdmcp"
      "-o"
      "probe"
    ];
    exit_code = 0;
  };
in
  mkXorgPackage {
    pname = "libxdmcp";
    upstreamName = "libXdmcp";
    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "1.1.5";
    versionPin = true;
    hash = "1312l8x3asib77wgf123w3nbabnky61mb6pnmmqapbf350l259fq";

    smokeTest = lib.qualification.commandProbe {
      primary = {
        input = "A two-byte X display manager protocol field.";
        operation = "Write and read it through libXdmcp's buffer API.";
        expected = "The decoded field equals the original value.";
        files."probe.c" = probeSource;
        artifacts = [];
        steps = [
          compileProbe
          {
            argv = ["./probe"];
            exit_code = 0;
            stdout.exact = "libxdmcp field round trip passed\n";
            stderr.exact = "";
          }
        ];
      };
      badInput = {
        input = "A truncated protocol field containing only one byte.";
        operation = "Attempt to read a two-byte field from the short buffer.";
        expected = "LibXdmcp rejects the truncated field.";
        files."probe.c" = probeSource;
        artifacts = [];
        steps = [
          compileProbe
          {
            argv = ["./probe" "bad"];
            exit_code = 0;
            observes_rejection = true;
            stdout.exact = "libxdmcp rejected truncated field\n";
            stderr.exact = "";
          }
        ];
      };
    };

    extraBuildDeps = [buildPackages.xmlto buildPackages.libxslt buildPackages.xorg-sgml-doctools];
    runtimeDeps = [xorgproto];
    propagatedDeps = [xorgproto];

    env.XML_CATALOG_FILES = "${docbook-xml-4-3}/share/xml/docbook/schema/dtd/4.3/catalog.xml ${docbook-xsl}/share/xml/docbook/stylesheet/catalog.xml";
    configureFlags = [
      "--enable-shared"
      "--enable-static"
      "--enable-docs"
      "--with-xmlto"
      "--with-xsltproc"
    ];

    description = "X Display Manager Control Protocol library";
  }
