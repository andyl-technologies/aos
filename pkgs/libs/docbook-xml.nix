##! docbook-xml — DocBook XML 4.5 document type definition
{
  lib,
  mkDerivation,
  fetchurl,
  buildPackages,
}:
import ./_docbook-xml.nix {inherit lib mkDerivation fetchurl buildPackages;} {
  version = "4.5";
  hash = "sha256-Tk4DeiuDyYxslIGDkNS90/bhD27GLdeRiFlOJhkNx7Q=";
}
