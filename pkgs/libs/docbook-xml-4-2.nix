##! docbook-xml — DocBook XML 4.2 document type definition
{
  lib,
  mkDerivation,
  fetchurl,
  buildPackages,
}:
import ./_docbook-xml.nix {inherit lib mkDerivation fetchurl buildPackages;} {
  version = "4.2";
  hash = "18hgwvmywh6a5jh38szjmg3hg2r4v5lb6r3ydc3rd8cp9wg61i5c";
}
