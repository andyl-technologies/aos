##! Shared builder for DocBook XML 4.x document type definitions.
{
  lib,
  mkDerivation,
  fetchurl,
  buildPackages,
}: {
  version,
  hash,
}:
mkDerivation {
  platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
  pname = "docbook-xml";
  smokeTest = import ./_docbook-xml-probe.nix {inherit lib version;};
  inherit version;

  src = fetchurl {
    urls = [
      "https://www.oasis-open.org/docbook/xml/${version}/docbook-xml-${version}.zip"
    ];
    inherit hash;
  };

  buildDeps = [buildPackages.unzip];
  runtimeDeps = [];
  propagatedDeps = [];

  phases = [
    {
      name = "unpack";
      script = ''
        mkdir source
        unzip -q "$src" -d source
        cd source
      '';
    }
    {
      name = "install";
      script = ''
        target="$out/share/xml/docbook/schema/dtd/${version}"
        mkdir -p "$target"
        cp -R . "$target"
        test -f "$target/docbookx.dtd"
        test -f "$target/catalog.xml"
      '';
    }
  ];

  meta = {
    description = "DocBook XML ${version} document type definition";
    homepage = "https://docbook.org/xml/${version}/";
    license = "DocBook";
  };
}
