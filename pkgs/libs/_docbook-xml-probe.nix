##! Shared qualification probe for the DocBook XML DTD releases.
{
  lib,
  version,
}: let
  dtdRoot = "@out@/share/xml/docbook/schema/dtd/${version}";
in
  lib.qualification.pythonScriptProbe {
    primary = {
      input = "The DocBook ${version} XML catalog and document type definition.";
      operation = "Parse the catalog and inspect the book element declaration.";
      expected = "The catalog is well-formed and the DTD declares the DocBook book element.";
      script = ''
        import pathlib
        import xml.etree.ElementTree as ET

        root = pathlib.Path("${dtdRoot}")
        ET.parse(root / "catalog.xml")
        assert "<!ELEMENT book" in (root / "dbhierx.mod").read_text(errors="replace")
        print("docbook-xml data passed")
      '';
      stdout = "docbook-xml data passed\n";
    };

    badInput = {
      input = "A request for an element declaration absent from DocBook ${version}.";
      operation = "Search the installed DTD for the nonexistent declaration.";
      expected = "The DTD lookup rejects the unknown element.";
      script = ''
        import pathlib
        import sys

        source = pathlib.Path("${dtdRoot}/dbhierx.mod").read_text(errors="replace")
        if "<!ELEMENT aos-nonexistent" in source:
            raise SystemExit(2)
        sys.stderr.write("docbook-xml rejected invalid input\n")
        raise SystemExit(7)
      '';
      stderr = "docbook-xml rejected invalid input\n";
    };
  }
