##! docbook-xml — DocBook XML 4.3 document type definition
{
  lib,
  mkDerivation,
  fetchurl,
  buildPackages,
}:
import ./_docbook-xml.nix {inherit lib mkDerivation fetchurl buildPackages;} {
  version = "4.3";
  hash = "0r1l2if1z4wm2v664sqdizm4gak6db1kx9y50jq89m3gxaa8l1i3";
}
